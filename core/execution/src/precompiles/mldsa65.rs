// citrate/core/execution/src/precompiles/mldsa65.rs
//
// ML-DSA-65 (FIPS 204) Signature-Verification Precompile for EVM
// Address 0x0123 — crypto sub-page (0x0120–0x012F).
//
// Gives contract code a post-quantum signature check, so smart accounts can
// require an ML-DSA-65 signature (PQ smart accounts, PQ guardian recovery,
// the validator ML-DSA proof of possession). Design record:
// ADR_PQ_ACCOUNTS_2026-12-07, section 3.1.
//
// Activation: bridged into REVM ONLY on a TOK1B genesis
// (`citrate_consensus::tok1b_hardening::active()`), from block 0. On every
// other genesis 0x0123 keeps its current behaviour (an empty account before
// `pba_hardening_height`, a reserved always-failing address after it). See
// `revm_adapter::register_citrate_precompiles`.
//
// Backend: libcrux-ml-dsa, the same exact version and feature set citrate-pqc
// pins (portable only; every libcrux-ml-dsa RustSec advisory is fixed at or
// below that version). Pure ML-DSA, external interface with a context string
// (FIPS 204 Algorithm 3), no pre-hash.
//
// Consensus-critical (@rule8): the result is folded into EVM state, so it must
// be deterministic on every node build and must never panic. Malformed input
// returns the "false" word with `success: true`, mirroring ECRECOVER and
// 0x0120; `Err` only for insufficient gas.

// PANIC-S1 G2: precompile reachable from the REVM bridge; panic-free outside tests.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::string_slice
    )
)]

use anyhow::{anyhow, Result};
use libcrux_ml_dsa::ml_dsa_65::{
    verify as mldsa65_verify, MLDSA65Signature, MLDSA65VerificationKey,
};

use super::PrecompileResult;

/// 0x0123: ML-DSA-65 signature verification. Canonical WP-B0 layout: byte 18 =
/// 0x01 (Citrate family), byte 19 = 0x23 (crypto sub-page). Reachable from
/// Solidity as `address(0x0123)`.
pub const MLDSA65_VERIFY: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x23,
];

/// ML-DSA-65 public key length (FIPS 204 Table 2).
pub const PUBLIC_KEY_LEN: usize = 1952;
/// ML-DSA-65 signature length (FIPS 204 Table 2).
pub const SIGNATURE_LEN: usize = 3309;
/// FIPS 204 bounds the context string to 255 bytes.
pub const MAX_CONTEXT_LEN: usize = 255;
/// Message cap. Accounts sign 32-byte digests; the cap keeps the O(len)
/// SHAKE-256 cost inside the charged gas and makes a longer message invalid
/// (the false word), not an error.
pub const MAX_MESSAGE_LEN: usize = 8 * 1024;

/// Fixed part of the input: pk || sig || ctx_len.
const HEADER_LEN: usize = PUBLIC_KEY_LEN + SIGNATURE_LEN + 1;
/// Longest input that can be valid.
pub const MAX_INPUT_LEN: usize = HEADER_LEN + MAX_CONTEXT_LEN + MAX_MESSAGE_LEN;

/// Base gas for one verification. Calibrated on a build host against
/// ECRECOVER (3,000 gas) with a 2x margin; the measurement is in
/// `docs/precompiles/MLDSA65_VERIFY.md`.
pub const MLDSA65_VERIFY_BASE_GAS: u64 = 14_000;
/// Gas per 32-byte word of input (copying + SHAKE-256 absorption).
pub const MLDSA65_VERIFY_PER_WORD_GAS: u64 = 12;

/// Gas charged for an input of `len` bytes: `BASE + PER_WORD * ceil(len / 32)`.
/// Saturating, so it is total on every `len` and never overflows.
pub fn gas_for_len(len: usize) -> u64 {
    let words = (len as u64).div_ceil(32);
    MLDSA65_VERIFY_BASE_GAS.saturating_add(MLDSA65_VERIFY_PER_WORD_GAS.saturating_mul(words))
}

fn true_word() -> Vec<u8> {
    let mut out = [0u8; 32];
    out[31] = 1;
    out.to_vec()
}

fn false_word() -> Vec<u8> {
    vec![0u8; 32]
}

/// Precompile 0x0123: ML-DSA-65 signature verification.
///
/// Input: `pk (1952) || sig (3309) || ctx_len (1) || ctx (ctx_len) || msg`.
///
/// Output: a 32-byte word, `0x…01` if ML-DSA.Verify(pk, msg, sig, ctx) holds,
/// `0x…00` otherwise (including every malformed input).
///
/// Gas: [`gas_for_len`] of the whole input. `Err` only when `gas_limit` is
/// below that; every other path is `Ok` with `success: true`.
pub fn execute(input: &[u8], gas_limit: u64) -> Result<PrecompileResult> {
    let cost = gas_for_len(input.len());
    if gas_limit < cost {
        return Err(anyhow!("Insufficient gas for ML-DSA-65 verify"));
    }
    let ok = verify(input);
    Ok(PrecompileResult {
        output: if ok { true_word() } else { false_word() },
        gas_used: cost,
        success: true,
    })
}

/// Parsed view of a well-formed input.
struct Parsed<'a> {
    pk: &'a [u8; PUBLIC_KEY_LEN],
    sig: &'a [u8; SIGNATURE_LEN],
    ctx: &'a [u8],
    msg: &'a [u8],
}

/// Split the input at fixed offsets. `None` for any malformed input.
fn parse(input: &[u8]) -> Option<Parsed<'_>> {
    if input.len() > MAX_INPUT_LEN {
        return None;
    }
    let (pk, rest) = input.split_first_chunk::<PUBLIC_KEY_LEN>()?;
    let (sig, rest) = rest.split_first_chunk::<SIGNATURE_LEN>()?;
    let (ctx_len, rest) = rest.split_first()?;
    let ctx_len = usize::from(*ctx_len);
    if rest.len() < ctx_len {
        return None;
    }
    let (ctx, msg) = rest.split_at_checked(ctx_len)?;
    if msg.len() > MAX_MESSAGE_LEN {
        return None;
    }
    Some(Parsed { pk, sig, ctx, msg })
}

/// Pure verification predicate. `true` iff the input is well formed and the
/// signature verifies. Never panics.
pub fn verify(input: &[u8]) -> bool {
    let Some(p) = parse(input) else {
        return false;
    };
    mldsa65_verify(
        &MLDSA65VerificationKey::new(*p.pk),
        p.msg,
        p.ctx,
        &MLDSA65Signature::new(*p.sig),
    )
    .is_ok()
}

/// Encode a precompile input. Returns `None` if `ctx` or `msg` is over its cap
/// (the precompile would return false for it anyway). Used by tests, tooling
/// and the wallet; contracts build the same bytes with `abi.encodePacked`.
pub fn encode_input(
    pk: &[u8; PUBLIC_KEY_LEN],
    sig: &[u8; SIGNATURE_LEN],
    ctx: &[u8],
    msg: &[u8],
) -> Option<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len()).ok()?;
    if msg.len() > MAX_MESSAGE_LEN {
        return None;
    }
    let mut out = Vec::with_capacity(
        HEADER_LEN
            .saturating_add(ctx.len())
            .saturating_add(msg.len()),
    );
    out.extend_from_slice(pk);
    out.extend_from_slice(sig);
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(msg);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use libcrux_ml_dsa::ml_dsa_65::{generate_key_pair, sign};

    fn keypair(seed: u8) -> libcrux_ml_dsa::ml_dsa_65::MLDSA65KeyPair {
        generate_key_pair([seed; 32])
    }

    fn signed(seed: u8, ctx: &[u8], msg: &[u8]) -> ([u8; PUBLIC_KEY_LEN], [u8; SIGNATURE_LEN]) {
        let kp = keypair(seed);
        let sig = sign(&kp.signing_key, msg, ctx, [seed ^ 0x5a; 32]).expect("sign");
        (*kp.verification_key.as_ref(), *sig.as_ref())
    }

    fn input(seed: u8, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        let (pk, sig) = signed(seed, ctx, msg);
        encode_input(&pk, &sig, ctx, msg).expect("encodable")
    }

    #[test]
    fn address_is_0x0123() {
        let mut want = [0u8; 20];
        want[18] = 0x01;
        want[19] = 0x23;
        assert_eq!(MLDSA65_VERIFY, want);
    }

    #[test]
    fn valid_signature_returns_true_word() {
        let i = input(1, b"citrate-pq-account/v1/userop", &[0xAB; 32]);
        let r = execute(&i, 1_000_000).expect("enough gas");
        assert!(r.success);
        assert_eq!(r.output, true_word());
        assert_eq!(r.gas_used, gas_for_len(i.len()));
    }

    #[test]
    fn empty_context_and_empty_message_are_supported() {
        let i = input(2, b"", b"");
        assert!(verify(&i));
    }

    #[test]
    fn wrong_message_context_or_key_is_false() {
        let ctx = b"ctx".as_slice();
        let (pk, sig) = signed(3, ctx, b"hello");
        assert!(verify(
            &encode_input(&pk, &sig, ctx, b"hello").expect("enc")
        ));
        assert!(!verify(
            &encode_input(&pk, &sig, ctx, b"hellp").expect("enc")
        ));
        assert!(!verify(
            &encode_input(&pk, &sig, b"cty", b"hello").expect("enc")
        ));
        assert!(!verify(
            &encode_input(&pk, &sig, b"", b"hello").expect("enc")
        ));
        let (other_pk, _) = signed(4, ctx, b"hello");
        assert!(!verify(
            &encode_input(&other_pk, &sig, ctx, b"hello").expect("enc")
        ));
    }

    #[test]
    fn every_single_bit_flip_in_signature_header_is_rejected() {
        let i = input(5, b"x", &[7u8; 32]);
        // Flip one bit in each of the first 64 signature bytes and the last 64.
        let sig_start = PUBLIC_KEY_LEN;
        let idx: Vec<usize> = (sig_start..sig_start + 64)
            .chain(sig_start + SIGNATURE_LEN - 64..sig_start + SIGNATURE_LEN)
            .collect();
        for k in idx {
            let mut m = i.clone();
            m[k] ^= 0x01;
            assert!(!verify(&m), "bit flip at {k} accepted");
        }
    }

    #[test]
    fn malformed_inputs_are_false_not_errors() {
        let good = input(6, b"abc", b"msg");
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![0u8; PUBLIC_KEY_LEN],
            vec![0u8; PUBLIC_KEY_LEN + SIGNATURE_LEN],
            good[..HEADER_LEN - 1].to_vec(),
            // ctx_len says 3 but only 2 bytes follow.
            good[..HEADER_LEN + 2].to_vec(),
            // ctx_len = 255 with nothing after.
            {
                let mut v = good[..HEADER_LEN].to_vec();
                v[HEADER_LEN - 1] = 255;
                v
            },
            // Truncated message (one byte short): signature no longer matches.
            good[..good.len() - 1].to_vec(),
            // One trailing byte: becomes part of msg, signature no longer matches.
            [good.as_slice(), &[0u8]].concat(),
        ];
        for (n, c) in cases.iter().enumerate() {
            let r = execute(c, 10_000_000).expect("never an error with enough gas");
            assert!(r.success, "case {n}");
            assert_eq!(r.output, false_word(), "case {n}");
            assert_eq!(r.gas_used, gas_for_len(c.len()), "case {n}");
        }
    }

    #[test]
    fn message_over_cap_is_false_even_if_signed() {
        let msg = vec![9u8; MAX_MESSAGE_LEN + 1];
        let (pk, sig) = signed(7, b"", &msg);
        let mut i = Vec::new();
        i.extend_from_slice(&pk);
        i.extend_from_slice(&sig);
        i.push(0);
        i.extend_from_slice(&msg);
        assert!(!verify(&i));
        assert!(encode_input(&pk, &sig, b"", &msg).is_none());
        // At the cap it verifies.
        let msg = vec![9u8; MAX_MESSAGE_LEN];
        assert!(verify(&input(7, b"", &msg)));
    }

    #[test]
    fn insufficient_gas_is_the_only_error() {
        let i = input(8, b"", b"m");
        let need = gas_for_len(i.len());
        assert!(execute(&i, need - 1).is_err());
        assert!(execute(&i, need).is_ok());
        // Malformed input also charges and errors only on gas.
        assert!(execute(&[1, 2, 3], gas_for_len(3) - 1).is_err());
    }

    #[test]
    fn gas_schedule_is_base_plus_per_word() {
        assert_eq!(gas_for_len(0), MLDSA65_VERIFY_BASE_GAS);
        assert_eq!(gas_for_len(1), MLDSA65_VERIFY_BASE_GAS + 12);
        assert_eq!(gas_for_len(32), MLDSA65_VERIFY_BASE_GAS + 12);
        assert_eq!(gas_for_len(33), MLDSA65_VERIFY_BASE_GAS + 24);
        // A 32-byte-digest account check: pk + sig + 1 + 28-byte ctx + 32.
        let typical = PUBLIC_KEY_LEN + SIGNATURE_LEN + 1 + 28 + 32;
        assert_eq!(gas_for_len(typical), MLDSA65_VERIFY_BASE_GAS + 12 * 167);
        // Total on every length (saturating, never panics).
        assert!(gas_for_len(usize::MAX) >= MLDSA65_VERIFY_BASE_GAS);
    }

    #[test]
    fn deterministic_across_calls() {
        let i = input(9, b"d", b"same");
        let a = execute(&i, 1_000_000).expect("gas");
        let b = execute(&i, 1_000_000).expect("gas");
        assert_eq!(a.output, b.output);
        assert_eq!(a.gas_used, b.gas_used);
    }
}
