//! Transport fragmentation for messages larger than one Noise message (protocol 1.4).
//!
//! Every encrypted transport message is one Noise message, so its plaintext is at most
//! [`MAX_NOISE_PLAINTEXT_LEN`] (65,519) bytes. Before 1.4 a larger serialized
//! [`NetworkMessage`] was dropped by the writer, so a single block or transaction over
//! about 64 KB could not reach any peer (block serving stopped before it; gossip dropped
//! it). From 1.4 the writer splits such a message into [`NetworkMessage::Fragment`]s,
//! each of which fits one Noise message, and the reader reassembles them, up to
//! [`MAX_REASSEMBLED_BYTES`] (the existing 1 MiB inbound decode cap).
//!
//! Framing is canonical and strict, so a peer cannot make the reader hold more than one
//! partial message or spend work on a malformed sequence:
//! - only a message over the Noise cap is fragmented (`total_len` above the cap);
//! - every fragment but the last carries exactly [`FRAGMENT_DATA_LEN`] bytes, the last
//!   carries the rest, and `count` is exactly `ceil(total_len / FRAGMENT_DATA_LEN)`;
//! - fragments of one message arrive consecutively, in order, with the same `seq`,
//!   `count` and `total_len`; any other message in between is a protocol error;
//! - a reassembled message that is itself a fragment is a protocol error (decoded by
//!   the caller).
//!
//! A sender only fragments toward a peer that advertised [`ProtocolVersion::FRAGMENTS`]
//! (an older peer cannot decode the variant). Memory: one partial buffer per
//! connection, grown as data arrives, never above [`MAX_REASSEMBLED_BYTES`].
//!
//! [`ProtocolVersion::FRAGMENTS`]: crate::protocol::ProtocolVersion::FRAGMENTS

use crate::noise::MAX_NOISE_PLAINTEXT_LEN;
use crate::protocol::{NetworkMessage, MAX_INBOUND_MESSAGE_BYTES};

/// Largest message the reader reassembles (the 1 MiB inbound decode cap).
pub const MAX_REASSEMBLED_BYTES: usize = MAX_INBOUND_MESSAGE_BYTES as usize;

/// Bytes of a serialized `Fragment` around its data with bincode fixint: the enum tag (4),
/// seq (4), index (2), count (2), total_len (4) and the data length prefix (8), 24 in all.
/// Checked against bincode in the tests.
pub const FRAGMENT_HEADER_LEN: usize = 24;

/// Data bytes in every fragment but the last.
pub const FRAGMENT_DATA_LEN: usize = MAX_NOISE_PLAINTEXT_LEN - FRAGMENT_HEADER_LEN;

/// Most fragments one message can have.
pub const MAX_FRAGMENTS: usize = MAX_REASSEMBLED_BYTES.div_ceil(FRAGMENT_DATA_LEN);

/// Most fragment frames a connection may deliver per second (about 10 MiB/s of reassembled
/// messages, ten full-size ones). Counted apart from the per-connection message limit, so a
/// fragmented message costs one message there, not up to [`MAX_FRAGMENTS`].
pub const MAX_FRAGMENT_FRAMES_PER_SEC: u32 = 160;

/// Whether a decrypted plaintext is a [`NetworkMessage::Fragment`] (bincode fixint: the
/// first 4 bytes are the little-endian variant index).
pub fn is_fragment_frame(plaintext: &[u8]) -> bool {
    use std::sync::OnceLock;
    static TAG: OnceLock<[u8; 4]> = OnceLock::new();
    let tag = TAG.get_or_init(|| {
        let probe = NetworkMessage::Fragment {
            seq: 0,
            index: 0,
            count: 0,
            total_len: 0,
            data: Vec::new(),
        };
        let mut t = [0u8; 4];
        if let Ok(b) = bincode::serialize(&probe) {
            if let Some(head) = b.get(..4) {
                t.copy_from_slice(head);
            }
        }
        t
    });
    plaintext.get(..4) == Some(tag.as_slice())
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FragmentError {
    #[error("message of {0} bytes needs no fragmentation or exceeds the reassembly cap")]
    TotalLen(usize),
    #[error("fragment count {count} does not match total length {total_len}")]
    Count { count: u16, total_len: u32 },
    #[error("fragment {index} arrived out of sequence")]
    OutOfSequence { index: u16 },
    #[error("fragment {index} carries {len} bytes, expected {want}")]
    DataLen { index: u16, len: usize, want: usize },
    #[error("a message arrived while a fragmented message was incomplete")]
    Interleaved,
}

fn expected_count(total_len: usize) -> usize {
    total_len.div_ceil(FRAGMENT_DATA_LEN)
}

fn expected_data_len(total_len: usize, index: usize) -> usize {
    let start = index.saturating_mul(FRAGMENT_DATA_LEN);
    total_len.saturating_sub(start).min(FRAGMENT_DATA_LEN)
}

/// Splits a serialized message into fragments with sequence number `seq`.
/// Errors if it fits one Noise message (send it whole) or exceeds the reassembly cap.
pub fn split(ser: &[u8], seq: u32) -> Result<Vec<NetworkMessage>, FragmentError> {
    let total = ser.len();
    if total <= MAX_NOISE_PLAINTEXT_LEN || total > MAX_REASSEMBLED_BYTES {
        return Err(FragmentError::TotalLen(total));
    }
    let count = expected_count(total);
    let count16 = u16::try_from(count).map_err(|_| FragmentError::TotalLen(total))?;
    let total32 = u32::try_from(total).map_err(|_| FragmentError::TotalLen(total))?;
    Ok(ser
        .chunks(FRAGMENT_DATA_LEN)
        .enumerate()
        .map(|(i, chunk)| NetworkMessage::Fragment {
            seq,
            index: i as u16,
            count: count16,
            total_len: total32,
            data: chunk.to_vec(),
        })
        .collect())
}

struct Partial {
    seq: u32,
    count: u16,
    total_len: u32,
    next: u16,
    buf: Vec<u8>,
}

/// Per-connection reassembly state.
#[derive(Default)]
pub struct Reassembler {
    cur: Option<Partial>,
}

impl Reassembler {
    /// Whether a fragmented message is incomplete. A non-fragment message arriving now
    /// is a protocol error ([`FragmentError::Interleaved`]).
    pub fn in_progress(&self) -> bool {
        self.cur.is_some()
    }

    /// Adds one fragment. `Ok(Some(bytes))` when the message is complete, `Ok(None)`
    /// while more are expected. Any error leaves the reassembler empty; the caller
    /// treats it as a protocol violation and drops the connection.
    pub fn push(
        &mut self,
        seq: u32,
        index: u16,
        count: u16,
        total_len: u32,
        data: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, FragmentError> {
        let r = self.push_inner(seq, index, count, total_len, data);
        if r.is_err() {
            self.cur = None;
        }
        r
    }

    fn push_inner(
        &mut self,
        seq: u32,
        index: u16,
        count: u16,
        total_len: u32,
        data: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, FragmentError> {
        let total = total_len as usize;
        if total <= MAX_NOISE_PLAINTEXT_LEN || total > MAX_REASSEMBLED_BYTES {
            return Err(FragmentError::TotalLen(total));
        }
        if usize::from(count) != expected_count(total) {
            return Err(FragmentError::Count { count, total_len });
        }
        let want = expected_data_len(total, usize::from(index));
        if index >= count || data.len() != want {
            return Err(FragmentError::DataLen {
                index,
                len: data.len(),
                want,
            });
        }
        if index == 0 {
            if self.cur.is_some() {
                return Err(FragmentError::Interleaved);
            }
            // total is checked against MAX_REASSEMBLED_BYTES above, so this reserves at
            // most 1 MiB once (no doubling past it).
            let mut buf = Vec::with_capacity(total);
            buf.extend_from_slice(&data);
            self.cur = Some(Partial {
                seq,
                count,
                total_len,
                next: 1,
                buf,
            });
        } else {
            let p = self
                .cur
                .as_mut()
                .ok_or(FragmentError::OutOfSequence { index })?;
            if p.seq != seq || p.count != count || p.total_len != total_len || p.next != index {
                return Err(FragmentError::OutOfSequence { index });
            }
            p.buf.extend_from_slice(&data);
            p.next = p.next.saturating_add(1);
        }
        let done = self.cur.as_ref().is_some_and(|p| p.next == p.count);
        if done {
            let p = self
                .cur
                .take()
                .ok_or(FragmentError::OutOfSequence { index })?;
            debug_assert_eq!(p.buf.len(), total);
            return Ok(Some(p.buf));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unpack(m: &NetworkMessage) -> (u32, u16, u16, u32, Vec<u8>) {
        match m {
            NetworkMessage::Fragment {
                seq,
                index,
                count,
                total_len,
                data,
            } => (*seq, *index, *count, *total_len, data.clone()),
            other => panic!("not a fragment: {}", other.kind()),
        }
    }

    fn payload(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 % 251) as u8).collect()
    }

    #[test]
    fn fragment_frames_are_recognised_by_tag() {
        let f = split(&payload(70_000), 3).unwrap();
        assert!(is_fragment_frame(&bincode::serialize(&f[0]).unwrap()));
        let ping = NetworkMessage::Ping { nonce: 1 };
        assert!(!is_fragment_frame(&bincode::serialize(&ping).unwrap()));
        assert!(!is_fragment_frame(&[]));
    }

    #[test]
    fn header_len_matches_bincode() {
        for n in [0usize, 1, FRAGMENT_DATA_LEN] {
            let m = NetworkMessage::Fragment {
                seq: 7,
                index: 1,
                count: 3,
                total_len: 100_000,
                data: vec![0u8; n],
            };
            assert_eq!(
                bincode::serialize(&m).unwrap().len(),
                FRAGMENT_HEADER_LEN + n
            );
        }
    }

    #[test]
    fn every_fragment_fits_one_noise_message() {
        let frags = split(&payload(MAX_REASSEMBLED_BYTES), 1).unwrap();
        assert_eq!(frags.len(), MAX_FRAGMENTS);
        for f in &frags {
            assert!(bincode::serialize(f).unwrap().len() <= MAX_NOISE_PLAINTEXT_LEN);
        }
    }

    #[test]
    fn round_trip_at_every_boundary() {
        let sizes = [
            MAX_NOISE_PLAINTEXT_LEN + 1,
            FRAGMENT_DATA_LEN * 2,
            FRAGMENT_DATA_LEN * 2 + 1,
            600_000,
            MAX_REASSEMBLED_BYTES,
        ];
        for (seq, n) in sizes.into_iter().enumerate() {
            let p = payload(n);
            let mut r = Reassembler::default();
            let frags = split(&p, seq as u32).unwrap();
            let last = frags.len() - 1;
            for (i, f) in frags.iter().enumerate() {
                let (s, idx, c, t, d) = unpack(f);
                let out = r.push(s, idx, c, t, d).unwrap();
                assert_eq!(out.is_some(), i == last, "size {n} fragment {i}");
                if let Some(b) = out {
                    assert_eq!(b, p, "size {n}");
                }
            }
            assert!(!r.in_progress());
        }
    }

    #[test]
    fn small_or_oversize_messages_are_not_fragmented() {
        assert!(split(&payload(MAX_NOISE_PLAINTEXT_LEN), 0).is_err());
        assert!(split(&payload(MAX_REASSEMBLED_BYTES + 1), 0).is_err());
        let mut r = Reassembler::default();
        let small = MAX_NOISE_PLAINTEXT_LEN as u32;
        assert_eq!(
            r.push(0, 0, 1, small, payload(small as usize)),
            Err(FragmentError::TotalLen(small as usize))
        );
        let big = MAX_REASSEMBLED_BYTES as u32 + 1;
        assert!(r.push(0, 0, 18, big, payload(FRAGMENT_DATA_LEN)).is_err());
    }

    #[test]
    fn malformed_sequences_are_rejected_and_reset() {
        let p = payload(200_000);
        let frags: Vec<_> = split(&p, 9).unwrap().iter().map(unpack).collect();
        let push = |r: &mut Reassembler, f: &(u32, u16, u16, u32, Vec<u8>)| {
            r.push(f.0, f.1, f.2, f.3, f.4.clone())
        };
        // Starts mid-message.
        let mut r = Reassembler::default();
        assert!(push(&mut r, &frags[1]).is_err());
        // Skips a fragment.
        let mut r = Reassembler::default();
        push(&mut r, &frags[0]).unwrap();
        assert!(push(&mut r, &frags[2]).is_err());
        assert!(!r.in_progress(), "an error resets the partial");
        // Repeats a fragment.
        let mut r = Reassembler::default();
        push(&mut r, &frags[0]).unwrap();
        assert!(push(&mut r, &frags[0]).is_err());
        // Changes seq, count or total_len mid-message.
        for k in 0..3 {
            let mut r = Reassembler::default();
            push(&mut r, &frags[0]).unwrap();
            let mut f = frags[1].clone();
            match k {
                0 => f.0 ^= 1,
                1 => f.2 += 1,
                _ => f.3 += 1,
            }
            assert!(push(&mut r, &f).is_err(), "variant {k}");
        }
        // Wrong data length (short, long, empty) on a non-last fragment.
        for delta in [-1i64, 1, -(FRAGMENT_DATA_LEN as i64)] {
            let mut r = Reassembler::default();
            let mut f = frags[0].clone();
            f.4.resize((FRAGMENT_DATA_LEN as i64 + delta) as usize, 0);
            assert!(push(&mut r, &f).is_err(), "delta {delta}");
        }
        // Wrong count for the total.
        let mut r = Reassembler::default();
        let mut f = frags[0].clone();
        f.2 += 1;
        assert!(push(&mut r, &f).is_err());
        // Index past count.
        let mut r = Reassembler::default();
        let mut f = frags[0].clone();
        f.1 = f.2;
        assert!(push(&mut r, &f).is_err());
        // A second message started before the first finished.
        let mut r = Reassembler::default();
        push(&mut r, &frags[0]).unwrap();
        assert_eq!(push(&mut r, &frags[0]), Err(FragmentError::Interleaved));
    }
}
