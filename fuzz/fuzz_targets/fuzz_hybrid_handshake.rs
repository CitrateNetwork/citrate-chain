#![no_main]
//! TOK1B hybrid P2P handshake (Noise_XXpsk3 + X-Wing PSK).
//!
//! Properties, for every input:
//!   * no panic in the payload parsers or in either handshake end;
//!   * a responder fed attacker bytes as message 1 and message 3 never
//!     completes a session (an attacker without the initiator's keys cannot
//!     produce a valid transcript);
//!   * two honest ends whose handshake frames are XORed with the input
//!     complete BOTH sides only when the XOR mask is all zero.
use citrate_network::noise::{
    handshake_initiator_with, handshake_responder_with, parse_hybrid_m1_payload,
    parse_hybrid_m2_payload, HandshakeMode,
};
use citrate_network::NoiseKeypair;
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const NET: u32 = 40204;
const GENESIS: [u8; 32] = [0x42; 32];

async fn send(s: &mut DuplexStream, f: &[u8]) -> bool {
    let len = (f.len() as u32).to_be_bytes();
    s.write_all(&len).await.is_ok() && s.write_all(f).await.is_ok() && s.flush().await.is_ok()
}

async fn recv(s: &mut DuplexStream) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).await.ok()?;
    let n = u32::from_be_bytes(len) as usize;
    if n > 65_535 {
        return None;
    }
    let mut f = vec![0u8; n];
    s.read_exact(&mut f).await.ok()?;
    Some(f)
}

/// Attacker bytes as messages 1 and 3 against an honest hybrid responder.
async fn attacker_initiator(data: &[u8]) {
    let mode = HandshakeMode::hybrid(NET, &GENESIS);
    let Ok(rkp) = NoiseKeypair::generate() else {
        return;
    };
    let (mut a, mut b) = tokio::io::duplex(1 << 17);
    let (m1, m3) = data.split_at(data.len() / 2);
    let (m1, m3) = (m1.to_vec(), m3.to_vec());
    let attacker = async move {
        if send(&mut a, &m1).await && recv(&mut a).await.is_some() {
            let _ = send(&mut a, &m3).await;
        }
        drop(a);
    };
    // Each end owns its stream and drops it when done, so the other sees EOF.
    let responder = async move {
        let r = handshake_responder_with(&mut b, &rkp, &mode).await;
        drop(b);
        r
    };
    let (_, res) = tokio::join!(attacker, responder);
    assert!(
        res.is_err(),
        "a responder completed a session from attacker bytes"
    );
}

/// Honest ends, every frame XORed with the input (cycled).
async fn mutated_relay(data: &[u8]) {
    let mode = HandshakeMode::hybrid(NET, &GENESIS);
    let (Ok(ikp), Ok(rkp)) = (NoiseKeypair::generate(), NoiseKeypair::generate()) else {
        return;
    };
    let (mut ia, mut ib) = tokio::io::duplex(1 << 17);
    let (mut ra, mut rb) = tokio::io::duplex(1 << 17);
    let mask = data.to_vec();
    let relay = async move {
        let mut mutated = false;
        let mut pos = 0usize;
        for i in 0..3 {
            let (from, to) = if i == 1 {
                (&mut ra, &mut ib)
            } else {
                (&mut ib, &mut ra)
            };
            let Some(mut f) = recv(from).await else { break };
            if !mask.is_empty() {
                for byte in f.iter_mut() {
                    let m = mask[pos % mask.len()];
                    mutated |= m != 0;
                    *byte ^= m;
                    pos += 1;
                }
            }
            if !send(to, &f).await {
                break;
            }
        }
        drop(ib);
        drop(ra);
        mutated
    };
    let mode_r = mode.clone();
    let initiator = async move {
        let r = handshake_initiator_with(&mut ia, &ikp, &mode).await;
        drop(ia);
        r
    };
    let responder = async move {
        let r = handshake_responder_with(&mut rb, &rkp, &mode_r).await;
        drop(rb);
        r
    };
    let (mutated, c, s) = tokio::join!(relay, initiator, responder);
    if mutated {
        assert!(
            !(c.is_ok() && s.is_ok()),
            "a mutated transcript gave two sessions"
        );
    } else {
        assert!(
            c.is_ok() && s.is_ok(),
            "an unmutated hybrid handshake failed"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let _ = parse_hybrid_m1_payload(rest);
    let _ = parse_hybrid_m2_payload(rest);
    let Ok(rt) = tokio::runtime::Builder::new_current_thread().build() else {
        return;
    };
    match sel % 2 {
        0 => rt.block_on(attacker_initiator(rest)),
        _ => rt.block_on(mutated_relay(rest)),
    }
});
