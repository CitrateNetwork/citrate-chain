#![no_main]
// ADR_PQ_ACCOUNTS_2026-12-07 (3.1): the 0x0123 ML-DSA-65 verify precompile.
//
// Properties, on every input:
//   1. never panics; with unbounded gas it never errors;
//   2. output is exactly the 32-byte 0/1 word, and gas_used == gas_for_len(len);
//   3. deterministic (two calls agree);
//   4. mutation: XOR-ing the fuzz bytes into a known-valid input at a
//      fuzz-chosen offset never yields an accepted input unless it is
//      byte-identical to the original (no malleability in pk, sig, ctx or msg).
use std::sync::OnceLock;

use citrate_execution::precompiles::mldsa65;
use libcrux_ml_dsa::ml_dsa_65::{generate_key_pair, sign};
use libfuzzer_sys::fuzz_target;

fn valid() -> &'static Vec<u8> {
    static V: OnceLock<Vec<u8>> = OnceLock::new();
    V.get_or_init(|| {
        let kp = generate_key_pair([0x31; 32]);
        let ctx = b"citrate-pq-account/v1/userop";
        let msg = [0x5c; 32];
        let sig = match sign(&kp.signing_key, &msg, ctx, [0x32; 32]) {
            Ok(s) => s,
            Err(_) => std::process::abort(),
        };
        match mldsa65::encode_input(kp.verification_key.as_ref(), sig.as_ref(), ctx, &msg) {
            Some(v) => v,
            None => std::process::abort(),
        }
    })
}

fn check(input: &[u8]) -> bool {
    let r = match mldsa65::execute(input, u64::MAX) {
        Ok(r) => r,
        Err(_) => panic!("unbounded gas must never error"),
    };
    assert!(r.success);
    assert_eq!(r.gas_used, mldsa65::gas_for_len(input.len()));
    assert_eq!(r.output.len(), 32);
    assert!(r.output[..31].iter().all(|b| *b == 0));
    assert!(r.output[31] <= 1);
    let again = mldsa65::execute(input, u64::MAX).map(|x| x.output);
    assert_eq!(again.ok(), Some(r.output.clone()), "deterministic");
    r.output[31] == 1
}

fuzz_target!(|data: &[u8]| {
    // 1-3 on the raw input.
    let _ = check(data);

    // 4: structured mutation of a valid input.
    let base = valid();
    if data.len() < 3 {
        return;
    }
    let off = usize::from(u16::from_le_bytes([data[0], data[1]])) % base.len();
    let mut m = base.clone();
    for (i, b) in data[2..].iter().enumerate() {
        if let Some(slot) = m.get_mut(off + i) {
            *slot ^= *b;
        }
    }
    let accepted = check(&m);
    assert!(!accepted || m == *base, "mutated input accepted");
});
