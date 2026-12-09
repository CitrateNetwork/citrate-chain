#![no_main]
// B21: the 0x0131 STARK_VERIFY precompile (AIR_MEMBERSHIP_V2).
//
// Properties, on every input:
//   1. never panics; with unbounded gas it never errors;
//   2. output is exactly the 32-byte 0/1 word, and gas_used == gas_for_len(len);
//   3. deterministic (two calls agree);
//   4. mutation: XOR-ing the fuzz bytes into a known-valid input (header, public
//      values or proof) at a fuzz-chosen offset never yields an accepted input unless
//      it is byte-identical to the original.
use std::sync::OnceLock;

use citrate_execution::precompiles::stark_verify;
use citrate_stark::membership::{felts, prove, Statement, Witness, DIGEST};
use libfuzzer_sys::fuzz_target;

fn valid() -> &'static Vec<u8> {
    static V: OnceLock<Vec<u8>> = OnceLock::new();
    V.get_or_init(|| {
        let w = Witness {
            s: felts([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
            sibs: core::array::from_fn(|i| felts(core::array::from_fn::<u32, DIGEST, _>(|j| (i * DIGEST + j) as u32 + 100))),
            dirs: core::array::from_fn(|i| i % 3 == 1),
        };
        let st = Statement::for_witness(&w, felts([11, 22, 33, 44, 55, 66, 77, 88, 99, 110, 121]), felts([1, 2, 3, 4, 5, 6, 7, 8]));
        match prove(&w, &st) {
            Ok(p) => stark_verify::encode_membership_input(&st, &p),
            Err(_) => std::process::abort(),
        }
    })
}

fn check(input: &[u8]) -> bool {
    let r = match stark_verify::execute(input, u64::MAX) {
        Ok(r) => r,
        Err(_) => panic!("unbounded gas must never error"),
    };
    assert!(r.success);
    assert_eq!(r.gas_used, stark_verify::gas_for_len(input.len()));
    assert_eq!(r.output.len(), 32);
    assert!(r.output[..31].iter().all(|b| *b == 0));
    assert!(r.output[31] <= 1);
    let again = stark_verify::execute(input, u64::MAX).map(|x| x.output);
    assert_eq!(again.ok(), Some(r.output.clone()), "deterministic");
    r.output[31] == 1
}

fuzz_target!(|data: &[u8]| {
    let _ = check(data);
    let base = valid();
    if data.len() < 4 {
        return;
    }
    // Offsets biased to the header and public values half the time.
    let raw = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let off = if raw & 1 == 0 { (raw >> 1) % (4 + stark_verify::MEMBERSHIP_PV_LEN) } else { (raw >> 1) % base.len() };
    let mut m = base.clone();
    for (i, b) in data[4..].iter().enumerate() {
        if let Some(slot) = m.get_mut(off + i) {
            *slot ^= *b;
        }
    }
    let accepted = check(&m);
    assert!(!accepted || m == *base, "mutated input accepted");
});
