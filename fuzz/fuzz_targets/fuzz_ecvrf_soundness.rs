#![no_main]
//! TOK1B C2-6: ECVRF-P256 proof parsing and soundness (RFC 9381), beyond
//! `fuzz_vrf_proof` (which only checks that parsing and verify do not panic).
//!
//! Invariants (TOK1B INV-C1: the committee draw is a verifiable VRF function;
//! INV-C5: each VRF key binds one identity, so one key must not yield a second
//! valid output for the same input):
//!   1. canonical round trip: `from_bytes_canonical(b)` Ok implies
//!      `to_bytes() == b`, and a canonical parse is also a lenient parse with
//!      the same re-encoding;
//!   2. completeness: `prove(sk, alpha)` verifies for alpha with the prover's
//!      output, and its encoding parses canonically;
//!   3. soundness under mutation: flipping any one bit of an honest proof never
//!      yields a proof that verifies with a different output, or with the same
//!      output under a different public key; a proof never verifies for a
//!      different alpha;
//!   4. uniqueness: the output depends only on (key, alpha), so proving twice
//!      gives the same output.
//!
//! Input: [0..32] secret seed, [32] alpha length, [33..33+len] alpha, then
//! [next] mutation bit index (two bytes LE, taken mod 912), rest: a raw
//! candidate proof for invariant 1.
use citrate_consensus::ecvrf::{self, EcvrfProof};
use libfuzzer_sys::fuzz_target;

const PROOF_BITS: usize = 114 * 8;

fn check_round_trip(bytes: &[u8]) {
    if let Ok(p) = EcvrfProof::from_bytes_canonical(bytes) {
        assert_eq!(p.to_bytes(), bytes, "canonical parse must re-encode to its input");
        let lenient = EcvrfProof::from_bytes(bytes).unwrap_or_else(|e| panic!("lenient refused: {e}"));
        assert_eq!(lenient.to_bytes(), bytes, "lenient and canonical parses disagree");
    }
}

fuzz_target!(|data: &[u8]| {
    check_round_trip(data);
    let Some((seed, rest)) = data.split_first_chunk::<32>() else {
        return;
    };
    let Some((&alen, rest)) = rest.split_first() else {
        return;
    };
    let alen = usize::from(alen).min(rest.len());
    let (alpha, rest) = rest.split_at(alen);
    let (bit, raw) = match rest.split_first_chunk::<2>() {
        Some((b, raw)) => (usize::from(u16::from_le_bytes(*b)) % PROOF_BITS, raw),
        None => (0, &[][..]),
    };
    check_round_trip(raw);

    let Ok((proof, beta)) = ecvrf::prove(seed, alpha) else {
        return;
    };
    let bytes = proof.to_bytes();
    let parsed = EcvrfProof::from_bytes_canonical(&bytes).unwrap_or_else(|e| panic!("honest proof: {e}"));
    let out = ecvrf::verify(alpha, &parsed).unwrap_or_else(|e| panic!("honest proof must verify: {e}"));
    assert_eq!(out, beta, "verify output differs from prove output");
    let (_, beta2) = ecvrf::prove(seed, alpha).unwrap_or_else(|e| panic!("second prove: {e}"));
    assert_eq!(beta, beta2, "VRF output must be unique per (key, alpha)");

    let mut other_alpha = alpha.to_vec();
    other_alpha.push(0x5A);
    assert!(ecvrf::verify(&other_alpha, &parsed).is_err(), "proof verified for another alpha");

    let mut mutated = bytes.clone();
    if let Some(byte) = mutated.get_mut(bit / 8) {
        *byte ^= 1 << (bit % 8);
    }
    for decoded in [EcvrfProof::from_bytes(&mutated), EcvrfProof::from_bytes_canonical(&mutated)] {
        let Ok(m) = decoded else { continue };
        if let Ok(forged) = ecvrf::verify(alpha, &m) {
            assert_eq!(forged, beta, "one-bit mutation gave a second valid output");
            assert_eq!(m.pk_p256, parsed.pk_p256, "one-bit mutation verified under another key");
        }
    }
});
