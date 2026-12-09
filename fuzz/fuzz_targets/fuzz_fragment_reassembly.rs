#![no_main]
//! Protocol 1.4 fragment reassembly under adversarial sequences (#625 hardening).
//!
//! The input drives a small state machine over a few connections (reassemblers) from two
//! remote addresses sharing one `ReassemblyBudget`: deliver the next genuine fragment,
//! deliver a mutated one, advance the clock, expire, or close a connection. Invariants:
//! - the budget never exceeds its per-address or node-wide caps;
//! - a completed message equals the payload that was split (unless a mutated fragment
//!   was accepted into it);
//! - an error leaves the connection empty;
//! - once every connection is closed, nothing stays reserved.
use citrate_network::fragment::{
    split, Reassembler, ReassemblyBudget, MAX_PEER_REASSEMBLY_BYTES, MAX_REASSEMBLED_BYTES,
    MAX_TOTAL_REASSEMBLY_BYTES, REASSEMBLY_TIMEOUT,
};
use citrate_network::noise::MAX_NOISE_PLAINTEXT_LEN;
use citrate_network::NetworkMessage;
use libfuzzer_sys::fuzz_target;
use std::net::IpAddr;
use std::time::{Duration, Instant};

fn fields(m: &NetworkMessage) -> Option<(u32, u16, u16, u32, Vec<u8>)> {
    match m {
        NetworkMessage::Fragment {
            seq,
            index,
            count,
            total_len,
            data,
        } => Some((*seq, *index, *count, *total_len, data.clone())),
        _ => None,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 || data.len() > 512 {
        return;
    }
    let span = MAX_REASSEMBLED_BYTES - MAX_NOISE_PLAINTEXT_LEN;
    let len = MAX_NOISE_PLAINTEXT_LEN
        + 1
        + (u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize % span);
    let payload: Vec<u8> = (0..len).map(|i| (i * 131 % 251) as u8).collect();
    let Ok(msgs) = split(&payload, 1) else { return };
    let frags: Vec<_> = msgs.iter().filter_map(fields).collect();

    let addrs = [IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2])];
    let budget = ReassemblyBudget::new();
    // (connection, next genuine fragment, address, a mutated fragment was accepted)
    let mut conns: Vec<(Option<Reassembler>, usize, IpAddr, bool)> = (0..4)
        .map(|i| {
            let a = addrs[i % 2];
            (Some(Reassembler::new(budget.clone(), a)), 0usize, a, false)
        })
        .collect();
    let t0 = Instant::now();
    let mut now = t0;

    for op in data[4..].chunks(2) {
        let (code, arg) = (op[0], *op.get(1).unwrap_or(&0));
        let c = usize::from(code >> 6);
        let (slot, next, addr, tainted) = &mut conns[c];
        let Some(r) = slot.as_mut() else {
            if code & 0x3 == 3 {
                *slot = Some(Reassembler::new(budget.clone(), *addr));
                *next = 0;
                *tainted = false;
            }
            continue;
        };
        match code & 0x7 {
            // Deliver the next genuine fragment.
            0 | 1 => {
                let f = &frags[*next % frags.len()];
                match r.push(f.0, f.1, f.2, f.3, f.4.clone(), now) {
                    Ok(Some(out)) => {
                        if !*tainted {
                            assert_eq!(out, payload, "completed message differs");
                        }
                        *next = 0;
                        *tainted = false;
                    }
                    Ok(None) => *next += 1,
                    Err(_) => {
                        assert!(!r.in_progress(), "error left a partial");
                        *next = 0;
                        *tainted = false;
                    }
                }
            }
            // Deliver a mutated fragment.
            2 => {
                let mut f = frags[usize::from(arg) % frags.len()].clone();
                match arg % 5 {
                    0 => f.0 ^= 1,
                    1 => f.1 = f.1.wrapping_add(1),
                    2 => f.2 = f.2.wrapping_add(1),
                    3 => f.3 = f.3.wrapping_add(u32::from(arg)),
                    _ => {
                        f.4.pop();
                    }
                }
                match r.push(f.0, f.1, f.2, f.3, f.4, now) {
                    Err(_) => {
                        assert!(!r.in_progress(), "error left a partial");
                        *next = 0;
                        *tainted = false;
                    }
                    Ok(Some(_)) => {
                        *next = 0;
                        *tainted = false;
                    }
                    Ok(None) => *tainted = true,
                }
            }
            // Advance the clock (up to about 1.3 timeouts) and expire.
            3 | 4 => {
                now += REASSEMBLY_TIMEOUT / 200 * u32::from(arg);
                if r.expire(now).is_err() {
                    assert!(!r.in_progress());
                    *next = 0;
                    *tainted = false;
                }
                if let Some(d) = r.deadline() {
                    assert!(d > now, "a live partial is past its deadline");
                }
            }
            // Close the connection.
            _ => {
                *slot = None;
                *next = 0;
                *tainted = false;
            }
        }
        for a in addrs {
            assert!(budget.reserved_by(a) <= MAX_PEER_REASSEMBLY_BYTES);
        }
        assert!(budget.reserved() <= MAX_TOTAL_REASSEMBLY_BYTES);
        assert!(now.duration_since(t0) < Duration::from_secs(1 << 30));
    }
    drop(conns);
    assert_eq!(budget.reserved(), 0, "reservation leaked");
});
