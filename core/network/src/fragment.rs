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
//! (an older peer cannot decode the variant).
//!
//! Memory and time bounds:
//! - one partial buffer per connection, grown as data arrives (doubling, capped at the
//!   message's `total_len`), never above [`MAX_REASSEMBLED_BYTES`];
//! - fragment 0 reserves `total_len` in a node-wide [`ReassemblyBudget`]: at most
//!   [`MAX_PEER_REASSEMBLY_BYTES`] per remote address (over it the connection is
//!   penalised and dropped, [`FragmentError::PeerBudget`]) and at most
//!   [`MAX_TOTAL_REASSEMBLY_BYTES`] across all peers (over it the message is read and
//!   discarded without buffering, and the peer is not blamed: an honest block fanning in
//!   from every peer at once can reach it);
//! - a partial must complete within [`REASSEMBLY_TIMEOUT`] of fragment 0, or it is dropped,
//!   its reservation released, and the connection penalised and dropped
//!   ([`FragmentError::Timeout`]). The reader arms a timer on [`Reassembler::deadline`], so
//!   a peer that stops sending mid-message is caught even if it never sends again.
//!
//! Time is passed in (`now`), never read here, so the bounds are tested without sleeping.
//!
//! [`ProtocolVersion::FRAGMENTS`]: crate::protocol::ProtocolVersion::FRAGMENTS

use crate::noise::MAX_NOISE_PLAINTEXT_LEN;
use crate::protocol::{NetworkMessage, MAX_INBOUND_MESSAGE_BYTES};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

/// How long a fragmented message may take from fragment 0 to its last fragment. A full
/// 1 MiB message is 17 frames; at the frame rate limit that is about 0.1 s, so 20 s only
/// trips on a peer that stalls (or a link under 52 KB/s).
pub const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(20);

/// Most bytes partial messages from one remote address may reserve at once (two full
/// messages: a peer and a reconnect, or two nodes behind one address).
pub const MAX_PEER_REASSEMBLY_BYTES: usize = 2 * MAX_REASSEMBLED_BYTES;

/// Most bytes partial messages may reserve node-wide (64 full messages, above the default
/// `max_peers` of 50, so a block fanning in from every peer at once is still buffered).
pub const MAX_TOTAL_REASSEMBLY_BYTES: usize = 64 * MAX_REASSEMBLED_BYTES;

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
    #[error("fragmented message not completed within the reassembly timeout")]
    Timeout,
    #[error("peer reassembly budget exceeded: {reserved} bytes reserved, {want} more requested")]
    PeerBudget { reserved: usize, want: usize },
}

impl FragmentError {
    /// Whether the error is abuse the caller penalises in the peer score (a stalled
    /// partial, or a peer over its memory budget), beyond dropping the connection as for
    /// every fragment error.
    pub fn penalised(&self) -> bool {
        matches!(self, Self::Timeout | Self::PeerBudget { .. })
    }
}

/// Node-wide accounting of the bytes reserved by partial messages. Shared by every
/// connection of a transport; each [`Reassembler`] reserves `total_len` at fragment 0
/// and releases it when the message completes, fails, expires or the connection closes.
#[derive(Debug)]
pub struct ReassemblyBudget {
    per_peer_cap: usize,
    total_cap: usize,
    state: Mutex<BudgetState>,
}

#[derive(Debug, Default)]
struct BudgetState {
    total: usize,
    per_peer: HashMap<IpAddr, usize>,
}

enum Refusal {
    PeerBudget { reserved: usize },
    Global,
}

impl ReassemblyBudget {
    /// A budget with the default caps ([`MAX_PEER_REASSEMBLY_BYTES`],
    /// [`MAX_TOTAL_REASSEMBLY_BYTES`]).
    pub fn new() -> Arc<Self> {
        Self::with_caps(MAX_PEER_REASSEMBLY_BYTES, MAX_TOTAL_REASSEMBLY_BYTES)
    }

    /// A budget with explicit caps. Crate-only: a cap below [`MAX_REASSEMBLED_BYTES`]
    /// would penalise every honest peer that sends a fragmented message.
    pub(crate) fn with_caps(per_peer_cap: usize, total_cap: usize) -> Arc<Self> {
        Arc::new(Self {
            per_peer_cap,
            total_cap,
            state: Mutex::new(BudgetState::default()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BudgetState> {
        // The state is two counters updated together under the lock; a panic elsewhere
        // cannot leave them half-written, so a poisoned lock is still consistent.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Bytes reserved node-wide.
    pub fn reserved(&self) -> usize {
        self.lock().total
    }

    /// Bytes reserved by partial messages from `peer`.
    pub fn reserved_by(&self, peer: IpAddr) -> usize {
        self.lock().per_peer.get(&peer).copied().unwrap_or(0)
    }

    fn try_reserve(self: &Arc<Self>, peer: IpAddr, n: usize) -> Result<Reservation, Refusal> {
        let mut st = self.lock();
        let mine = st.per_peer.get(&peer).copied().unwrap_or(0);
        if mine.saturating_add(n) > self.per_peer_cap {
            return Err(Refusal::PeerBudget { reserved: mine });
        }
        if st.total.saturating_add(n) > self.total_cap {
            return Err(Refusal::Global);
        }
        st.total = st.total.saturating_add(n);
        st.per_peer.insert(peer, mine.saturating_add(n));
        Ok(Reservation {
            budget: Arc::clone(self),
            peer,
            bytes: n,
        })
    }

    fn release(&self, peer: IpAddr, n: usize) {
        let mut st = self.lock();
        st.total = st.total.saturating_sub(n);
        let left = st
            .per_peer
            .get(&peer)
            .copied()
            .unwrap_or(0)
            .saturating_sub(n);
        if left == 0 {
            st.per_peer.remove(&peer);
        } else {
            st.per_peer.insert(peer, left);
        }
    }
}

/// Bytes reserved in a [`ReassemblyBudget`], released on drop.
#[derive(Debug)]
struct Reservation {
    budget: Arc<ReassemblyBudget>,
    peer: IpAddr,
    bytes: usize,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.release(self.peer, self.bytes);
    }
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
    deadline: Instant,
    /// The bytes so far, or `None` while discarding a message the node-wide budget
    /// had no room for (framing is still checked).
    buf: Option<Vec<u8>>,
    _reservation: Option<Reservation>,
}

/// Per-connection reassembly state.
pub struct Reassembler {
    budget: Arc<ReassemblyBudget>,
    peer: IpAddr,
    cur: Option<Partial>,
    discarded: u64,
}

impl Reassembler {
    /// Reassembly for a connection from `peer`, reserving in the shared `budget`.
    pub fn new(budget: Arc<ReassemblyBudget>, peer: IpAddr) -> Self {
        Self {
            budget,
            peer,
            cur: None,
            discarded: 0,
        }
    }

    /// Whether a fragmented message is incomplete. A non-fragment message arriving now
    /// is a protocol error ([`FragmentError::Interleaved`]).
    pub fn in_progress(&self) -> bool {
        self.cur.is_some()
    }

    /// When the incomplete message expires ([`REASSEMBLY_TIMEOUT`] after its fragment 0),
    /// if one is in progress. The reader waits on it alongside the socket.
    pub fn deadline(&self) -> Option<Instant> {
        self.cur.as_ref().map(|p| p.deadline)
    }

    /// Drops the incomplete message, releasing its reservation, if its deadline has
    /// passed at `now`: `Err(Timeout)` (the caller penalises and drops the connection).
    pub fn expire(&mut self, now: Instant) -> Result<(), FragmentError> {
        if self.deadline().is_some_and(|d| now >= d) {
            self.cur = None;
            return Err(FragmentError::Timeout);
        }
        Ok(())
    }

    /// Messages read and discarded because the node-wide budget was full.
    pub fn discarded(&self) -> u64 {
        self.discarded
    }

    #[cfg(test)]
    fn buffered_capacity(&self) -> usize {
        self.cur
            .as_ref()
            .and_then(|p| p.buf.as_ref())
            .map_or(0, Vec::capacity)
    }

    /// Adds one fragment received at `now`. `Ok(Some(bytes))` when the message is
    /// complete, `Ok(None)` while more are expected (or when a message discarded for the
    /// node-wide budget completes). Any error leaves the reassembler empty and releases
    /// its reservation; the caller treats it as a protocol violation and drops the
    /// connection, and also penalises the peer when [`FragmentError::penalised`].
    pub fn push(
        &mut self,
        seq: u32,
        index: u16,
        count: u16,
        total_len: u32,
        data: Vec<u8>,
        now: Instant,
    ) -> Result<Option<Vec<u8>>, FragmentError> {
        let r = self.push_inner(seq, index, count, total_len, data, now);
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
        now: Instant,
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
            let (buf, reservation) = match self.budget.try_reserve(self.peer, total) {
                Ok(r) => {
                    // Grown as data arrives (see `append`), never reserved up front.
                    (Some(data), Some(r))
                }
                Err(Refusal::PeerBudget { reserved }) => {
                    return Err(FragmentError::PeerBudget {
                        reserved,
                        want: total,
                    });
                }
                Err(Refusal::Global) => {
                    tracing::warn!(
                        "reassembly budget full ({} bytes reserved node-wide): discarding a \
                         {total}-byte message from {}",
                        self.budget.reserved(),
                        self.peer
                    );
                    (None, None)
                }
            };
            self.cur = Some(Partial {
                seq,
                count,
                total_len,
                next: 1,
                // Overflow is unreachable for a real clock; expire at once if it happens.
                deadline: now.checked_add(REASSEMBLY_TIMEOUT).unwrap_or(now),
                buf,
                _reservation: reservation,
            });
        } else {
            let p = self
                .cur
                .as_mut()
                .ok_or(FragmentError::OutOfSequence { index })?;
            if now >= p.deadline {
                return Err(FragmentError::Timeout);
            }
            if p.seq != seq || p.count != count || p.total_len != total_len || p.next != index {
                return Err(FragmentError::OutOfSequence { index });
            }
            if let Some(buf) = p.buf.as_mut() {
                append(buf, &data, total);
            }
            p.next = p.next.saturating_add(1);
        }
        let done = self.cur.as_ref().is_some_and(|p| p.next == p.count);
        if done {
            let p = self
                .cur
                .take()
                .ok_or(FragmentError::OutOfSequence { index })?;
            // Dropping `p` releases its reservation.
            return Ok(match p.buf {
                Some(buf) => {
                    debug_assert_eq!(buf.len(), total);
                    Some(buf)
                }
                None => {
                    self.discarded = self.discarded.saturating_add(1);
                    None
                }
            });
        }
        Ok(None)
    }
}

/// Appends `data`, growing the capacity by doubling but never past `total` (so a
/// message's buffer never exceeds the bytes reserved for it).
fn append(buf: &mut Vec<u8>, data: &[u8], total: usize) {
    let need = buf.len().saturating_add(data.len());
    if need > buf.capacity() {
        let target = buf
            .capacity()
            .saturating_mul(2)
            .max(need)
            .min(total.max(need));
        buf.reserve_exact(target.saturating_sub(buf.len()));
    }
    buf.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::time::{Duration, Instant};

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

    fn reasm() -> Reassembler {
        Reassembler::new(ReassemblyBudget::new(), ip(1))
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
            let mut r = reasm();
            let frags = split(&p, seq as u32).unwrap();
            let last = frags.len() - 1;
            for (i, f) in frags.iter().enumerate() {
                let (s, idx, c, t, d) = unpack(f);
                let out = r.push(s, idx, c, t, d, Instant::now()).unwrap();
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
        let mut r = reasm();
        let small = MAX_NOISE_PLAINTEXT_LEN as u32;
        assert_eq!(
            r.push(0, 0, 1, small, payload(small as usize), Instant::now()),
            Err(FragmentError::TotalLen(small as usize))
        );
        let big = MAX_REASSEMBLED_BYTES as u32 + 1;
        assert!(r
            .push(0, 0, 18, big, payload(FRAGMENT_DATA_LEN), Instant::now())
            .is_err());
    }

    #[test]
    fn malformed_sequences_are_rejected_and_reset() {
        let p = payload(200_000);
        let frags: Vec<_> = split(&p, 9).unwrap().iter().map(unpack).collect();
        let push = |r: &mut Reassembler, f: &(u32, u16, u16, u32, Vec<u8>)| {
            r.push(f.0, f.1, f.2, f.3, f.4.clone(), Instant::now())
        };
        // Starts mid-message.
        let mut r = reasm();
        assert!(push(&mut r, &frags[1]).is_err());
        // Skips a fragment.
        let mut r = reasm();
        push(&mut r, &frags[0]).unwrap();
        assert!(push(&mut r, &frags[2]).is_err());
        assert!(!r.in_progress(), "an error resets the partial");
        // Repeats a fragment.
        let mut r = reasm();
        push(&mut r, &frags[0]).unwrap();
        assert!(push(&mut r, &frags[0]).is_err());
        // Changes seq, count or total_len mid-message.
        for k in 0..3 {
            let mut r = reasm();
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
            let mut r = reasm();
            let mut f = frags[0].clone();
            f.4.resize((FRAGMENT_DATA_LEN as i64 + delta) as usize, 0);
            assert!(push(&mut r, &f).is_err(), "delta {delta}");
        }
        // Wrong count for the total.
        let mut r = reasm();
        let mut f = frags[0].clone();
        f.2 += 1;
        assert!(push(&mut r, &f).is_err());
        // Index past count.
        let mut r = reasm();
        let mut f = frags[0].clone();
        f.1 = f.2;
        assert!(push(&mut r, &f).is_err());
        // A second message started before the first finished.
        let mut r = reasm();
        push(&mut r, &frags[0]).unwrap();
        assert_eq!(push(&mut r, &frags[0]), Err(FragmentError::Interleaved));
    }

    // ---- Hardening: reassembly deadline and memory budgets (REVIEWER-3 on #625) ----

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    fn frags_of(n: usize, seq: u32) -> Vec<(u32, u16, u16, u32, Vec<u8>)> {
        split(&payload(n), seq)
            .unwrap()
            .iter()
            .map(unpack)
            .collect()
    }

    fn push_at(
        r: &mut Reassembler,
        f: &(u32, u16, u16, u32, Vec<u8>),
        now: Instant,
    ) -> Result<Option<Vec<u8>>, FragmentError> {
        r.push(f.0, f.1, f.2, f.3, f.4.clone(), now)
    }

    #[test]
    fn a_stalled_partial_expires_and_releases_its_bytes() {
        let budget = ReassemblyBudget::new();
        let mut r = Reassembler::new(budget.clone(), ip(1));
        let frags = frags_of(MAX_REASSEMBLED_BYTES, 1);
        let t0 = Instant::now();
        assert_eq!(push_at(&mut r, &frags[0], t0), Ok(None));
        assert_eq!(budget.reserved(), MAX_REASSEMBLED_BYTES);
        assert_eq!(r.deadline(), Some(t0 + REASSEMBLY_TIMEOUT));
        // Just before the deadline the partial stands.
        let early = t0 + REASSEMBLY_TIMEOUT - Duration::from_millis(1);
        assert_eq!(r.expire(early), Ok(()));
        assert!(r.in_progress());
        // At the deadline it is dropped and its reservation released.
        assert_eq!(
            r.expire(t0 + REASSEMBLY_TIMEOUT),
            Err(FragmentError::Timeout)
        );
        assert!(!r.in_progress());
        assert_eq!(r.deadline(), None);
        assert_eq!(budget.reserved(), 0);
        assert_eq!(budget.reserved_by(ip(1)), 0);
        assert!(FragmentError::Timeout.penalised());
    }

    #[test]
    fn a_fragment_after_the_deadline_is_refused() {
        let budget = ReassemblyBudget::new();
        let mut r = Reassembler::new(budget.clone(), ip(1));
        let frags = frags_of(200_000, 2);
        let t0 = Instant::now();
        push_at(&mut r, &frags[0], t0).unwrap();
        assert_eq!(
            push_at(&mut r, &frags[1], t0 + REASSEMBLY_TIMEOUT),
            Err(FragmentError::Timeout)
        );
        assert!(!r.in_progress());
        assert_eq!(budget.reserved(), 0);
        // A message delivered inside the window completes and releases its bytes.
        let mut r = Reassembler::new(budget.clone(), ip(1));
        let last = frags.len() - 1;
        for (i, f) in frags.iter().enumerate() {
            let t = t0 + Duration::from_millis(10 * i as u64);
            let out = push_at(&mut r, f, t).unwrap();
            assert_eq!(out.is_some(), i == last);
        }
        assert_eq!(budget.reserved(), 0);
    }

    #[test]
    fn one_peer_cannot_reserve_past_its_budget() {
        let budget = ReassemblyBudget::new();
        let t0 = Instant::now();
        let frags = frags_of(MAX_REASSEMBLED_BYTES, 3);
        let per_peer = MAX_PEER_REASSEMBLY_BYTES / MAX_REASSEMBLED_BYTES;
        assert!(per_peer >= 1);
        // Connections from one address, each holding a full-size partial.
        let mut held = Vec::new();
        for _ in 0..per_peer {
            let mut r = Reassembler::new(budget.clone(), ip(7));
            assert_eq!(push_at(&mut r, &frags[0], t0), Ok(None));
            held.push(r);
        }
        assert_eq!(budget.reserved_by(ip(7)), per_peer * MAX_REASSEMBLED_BYTES);
        // One more from the same address is over its budget: refused, nothing reserved.
        let mut extra = Reassembler::new(budget.clone(), ip(7));
        let e = push_at(&mut extra, &frags[0], t0).unwrap_err();
        assert!(matches!(e, FragmentError::PeerBudget { .. }), "{e:?}");
        assert!(e.penalised());
        assert!(!extra.in_progress());
        assert_eq!(budget.reserved_by(ip(7)), per_peer * MAX_REASSEMBLED_BYTES);
        // Another address is unaffected.
        let mut other = Reassembler::new(budget.clone(), ip(8));
        assert_eq!(push_at(&mut other, &frags[0], t0), Ok(None));
        // Closing a connection (dropping its reassembler) releases its partial.
        drop(held.pop());
        assert_eq!(
            budget.reserved_by(ip(7)),
            (per_peer - 1) * MAX_REASSEMBLED_BYTES
        );
        let mut again = Reassembler::new(budget.clone(), ip(7));
        assert_eq!(push_at(&mut again, &frags[0], t0), Ok(None));
        drop((held, extra, other, again));
        assert_eq!(budget.reserved(), 0);
    }

    #[test]
    fn the_global_cap_discards_without_blaming_the_peer() {
        // Room for one full message node-wide.
        let budget = ReassemblyBudget::with_caps(MAX_PEER_REASSEMBLY_BYTES, MAX_REASSEMBLED_BYTES);
        let t0 = Instant::now();
        let frags = frags_of(MAX_REASSEMBLED_BYTES, 4);
        let mut a = Reassembler::new(budget.clone(), ip(1));
        push_at(&mut a, &frags[0], t0).unwrap();
        // A second peer's message does not fit: it is read and discarded, not buffered,
        // and the connection is not penalised (the fan-in of an honest block can do this).
        let mut b = Reassembler::new(budget.clone(), ip(2));
        let last = frags.len() - 1;
        for (i, f) in frags.iter().enumerate() {
            assert_eq!(push_at(&mut b, f, t0), Ok(None), "fragment {i}");
            assert_eq!(b.in_progress(), i != last);
        }
        assert_eq!(b.discarded(), 1);
        assert_eq!(budget.reserved(), MAX_REASSEMBLED_BYTES);
        // Framing is still enforced while discarding.
        let mut c = Reassembler::new(budget.clone(), ip(3));
        push_at(&mut c, &frags[0], t0).unwrap();
        assert!(push_at(&mut c, &frags[2], t0).is_err());
        // Once the first completes, the next message is buffered again.
        for f in &frags[1..] {
            push_at(&mut a, f, t0).unwrap();
        }
        assert_eq!(budget.reserved(), 0);
        let mut d = Reassembler::new(budget.clone(), ip(2));
        for f in &frags {
            if let Some(out) = push_at(&mut d, f, t0).unwrap() {
                assert_eq!(out, payload(MAX_REASSEMBLED_BYTES));
            }
        }
        assert_eq!(d.discarded(), 0);
    }

    #[test]
    fn the_buffer_grows_as_data_arrives() {
        let budget = ReassemblyBudget::new();
        let mut r = Reassembler::new(budget, ip(1));
        let frags = frags_of(MAX_REASSEMBLED_BYTES, 5);
        push_at(&mut r, &frags[0], Instant::now()).unwrap();
        let cap = r.buffered_capacity();
        assert!(
            cap < MAX_REASSEMBLED_BYTES / 4,
            "fragment 0 allocated {cap} bytes up front"
        );
    }
}
