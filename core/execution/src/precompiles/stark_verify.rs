// citrate/core/execution/src/precompiles/stark_verify.rs
//
// STARK_VERIFY precompile, address 0x0131 (verification page 0x0130-0x013F).
//
// Verifies a hash-based STARK (crates/citrate-stark: Plonky3 uni-stark over KoalaBear,
// hiding FRI, Keccak 384-bit Merkle, SHA3-384 transcript) for one of a closed set of
// AIRs. Everything that determines soundness is fixed in the node and never taken from
// the caller or the proof: the AIR (by id), its trace height, the FRI parameter set
// (citrate_stark::PARAMS_B_PROVEN) and the transcript domain tag, which names the AIR id,
// the parameter set and the height. No elliptic curve or pairing is involved.
//
// Activation: bridged into REVM only on a TOK1B genesis, from block 0, through the same
// gate as 0x0123 (`precompiles::pq_precompiles_active`, i.e.
// `citrate_consensus::tok1b_hardening::active()`). On every other genesis 0x0131 keeps
// its current behaviour (an empty account, or a reserved always-failing address once
// `pba_hardening_height` is active).
//
// Consensus-critical (@rule8): the result is folded into EVM state, so it must be
// deterministic and must not panic. Malformed input of any kind returns the "false"
// word with `success: true` (as ECRECOVER, 0x0120 and 0x0123 do); `Err` only for
// insufficient gas, which is charged on the input length before any parsing.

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

use std::sync::OnceLock;

use anyhow::{anyhow, Result};
use citrate_stark::membership::{self, MembershipAir, Statement};
use citrate_stark::params::{verifier_config, Config};
use citrate_stark::{AirId, PARAMS_B_PROVEN};

use super::PrecompileResult;

/// 0x0131: STARK verification. Byte 18 = 0x01 (Citrate family), byte 19 = 0x31
/// (verification page). Reachable from Solidity as `address(0x0131)`.
pub const STARK_VERIFY: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x31,
];

/// Base gas per call. Covers one verification at the pinned parameters (about 17 ms
/// single-threaded on build host 2, uncached symbolic AIR) at the ECRECOVER rate of
/// about 15 to 20 gas per microsecond; calibration in docs/precompiles/STARK_VERIFY.md.
pub const STARK_VERIFY_BASE_GAS: u64 = 350_000;
/// Gas per input byte (hashing and FRI work scale with the proof, about 10 ns/byte).
pub const STARK_VERIFY_PER_BYTE_GAS: u64 = 1;

/// Input header: the AIR id as a big-endian u32.
pub const AIR_ID_LEN: usize = 4;
/// Public values of AIR_MEMBERSHIP_V2: 43 big-endian u32 limbs.
pub const MEMBERSHIP_PV_LEN: usize = membership::NUM_PV * 4;
/// Largest input that can be valid: header + public values + the largest proof.
pub const MAX_INPUT_LEN: usize = AIR_ID_LEN + MEMBERSHIP_PV_LEN + membership::MAX_PROOF_BYTES;

/// Gas for an input of `len` bytes: `BASE + PER_BYTE * len`, saturating.
pub fn gas_for_len(len: usize) -> u64 {
    STARK_VERIFY_BASE_GAS.saturating_add(STARK_VERIFY_PER_BYTE_GAS.saturating_mul(len as u64))
}

fn word(ok: bool) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    if let Some(last) = out.last_mut() {
        *last = u8::from(ok);
    }
    out
}

/// The verifier configuration and AIR for AIR_MEMBERSHIP_V2, built once per process.
fn membership_verifier() -> &'static (Config, MembershipAir) {
    static V: OnceLock<(Config, MembershipAir)> = OnceLock::new();
    V.get_or_init(|| {
        (
            verifier_config(
                &PARAMS_B_PROVEN,
                &AirId::MembershipV2.domain_tag(&PARAMS_B_PROVEN),
            ),
            MembershipAir::new(),
        )
    })
}

/// Precompile 0x0131: STARK verification.
///
/// Input: `air_id (u32 BE) || public values || proof`. The only registered id is 2
/// (AIR_MEMBERSHIP_V2); id 1 (AIR_MEMBERSHIP_V1) was retired before genesis and is never
/// registered, so it returns the false word like any unknown id. For `air_id = 2` the
/// public values are 43 big-endian u32 limbs, each below the KoalaBear modulus: root (12),
/// nullifier (12), scope (11), message (8); the proof is the postcard encoding of a
/// `citrate_stark::params::Proof`, at most 1 MiB.
///
/// Output: a 32-byte word, `0x…01` if the proof verifies, `0x…00` otherwise (unknown
/// AIR id, short input, oversize input, non-canonical limb, undecodable proof, wrong
/// height, rejected proof).
///
/// Gas: [`gas_for_len`] of the whole input, charged before any work.
pub fn execute(input: &[u8], gas_limit: u64) -> Result<PrecompileResult> {
    let cost = gas_for_len(input.len());
    if gas_limit < cost {
        return Err(anyhow!("Insufficient gas for STARK verify"));
    }
    Ok(PrecompileResult {
        output: word(verify(input)),
        gas_used: cost,
        success: true,
    })
}

/// Pure verification predicate over the raw input (no gas). Total: never panics.
pub fn verify(input: &[u8]) -> bool {
    if input.len() > MAX_INPUT_LEN {
        return false;
    }
    let Some((id, rest)) = input.split_first_chunk::<AIR_ID_LEN>() else {
        return false;
    };
    match AirId::from_u32(u32::from_be_bytes(*id)) {
        Some(AirId::MembershipV2) => verify_membership(rest),
        None => false,
    }
}

fn verify_membership(rest: &[u8]) -> bool {
    let Some((pv_bytes, proof)) = rest.split_at_checked(MEMBERSHIP_PV_LEN) else {
        return false;
    };
    let limbs: Option<Vec<u32>> = pv_bytes
        .chunks_exact(4)
        .map(|c| <[u8; 4]>::try_from(c).ok().map(u32::from_be_bytes))
        .collect();
    let Some(st) = limbs.as_deref().and_then(Statement::from_u32s) else {
        return false;
    };
    let (cfg, air) = membership_verifier();
    membership::verify_with(&st, proof, cfg, air).is_ok()
}

/// Encodes a 0x0131 input for AIR_MEMBERSHIP_V2 (tests, fuzz seeds, tooling).
pub fn encode_membership_input(st: &Statement, proof: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(
        MAX_INPUT_LEN.min(proof.len().saturating_add(AIR_ID_LEN + MEMBERSHIP_PV_LEN)),
    );
    v.extend_from_slice(&(AirId::MembershipV2 as u32).to_be_bytes());
    for limb in st.to_u32s() {
        v.extend_from_slice(&limb.to_be_bytes());
    }
    v.extend_from_slice(proof);
    v
}
