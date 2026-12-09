//! Hash-based STARK proofs for Citrate (B21).
//!
//! This crate owns the one parameter set that precompile 0x0131 (STARK_VERIFY) accepts
//! and the transcript domain tags that bind a proof to an AIR id and that parameter set.
//! The proving stack is a vendored, pinned copy of Plonky3 (`third_party/plonky3`,
//! rev 0d803737): `p3-uni-stark` over KoalaBear with a degree-8 challenge extension,
//! hiding FRI (`HidingFriPcs`, `MerkleTreeHidingMmcs`) for zero knowledge, Keccak-f[1600]
//! Merkle commitments with 384-bit digests and a SHA3-384 Fiat-Shamir transcript.
//!
//! Soundness rests on hash collision resistance and Reed-Solomon proximity only. No
//! elliptic curve or pairing is reachable from this crate (enforced in CI by
//! `scripts/ci/plonky3_vendor_check.sh`).
//!
//! The parameter set is fixed here and nowhere else: a verifier never takes FRI
//! parameters, trace heights or domain tags from a proof or a caller.

#![forbid(unsafe_code)]

pub mod member;
pub mod membership;
pub mod params;
pub mod poseidon2;
pub mod transcript;

pub use params::{AirId, PARAMS_B_PROVEN, PLONKY3_REV, ParamSet};
