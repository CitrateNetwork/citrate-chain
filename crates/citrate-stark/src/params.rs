//! The pinned STARK configuration ("B-proven", STARK spike 2026-12-07 Section 5).
//!
//! | Knob | Value |
//! |---|---|
//! | Base field | KoalaBear, p = 2^31 - 2^24 + 1 |
//! | Challenge field | KoalaBear^8 (binomial extension, ~248 bits) |
//! | Merkle commitments | Keccak-f[1600] sponge, 384-bit digests, 8-limb salt (hiding) |
//! | Fiat-Shamir | SHA3-384, seeded with the AIR's domain tag |
//! | FRI | rate 1/8 (log_blowup 3), 140 queries, arity 2, final poly length 1 |
//! | Grinding | 20-bit query PoW, 10-bit batch PoW (not counted toward the bits below) |
//!
//! Security (Plonky3's `p3-security` calculator, membership AIR at height 512, grinding NOT
//! counted): 192 bits classical in the proven (Johnson-bound) regime, capped by the 384-bit
//! commitment collision term; 101.3 bits against a quantum adversary under the conservative
//! accounting (terms halved, collision at 384/3). That figure needs the independent FRI
//! batching coefficients of vendored patch 0001. Per-term numbers, both regimes, and the
//! derivation: docs/precompiles/STARK_SOUNDNESS.md (asserted by tests/membership_security.rs).
//! A different parameter set is a different domain tag, and the verifier accepts only this one.

use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::KeccakF;
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::SeedableRng;
use rand::rngs::StdRng;

use crate::transcript::Sha3_384Hash;

/// Upstream Plonky3 revision of `third_party/plonky3` (also in its VENDOR.toml).
pub const PLONKY3_REV: &str = "0d803737b681774186cd283b1fd2d8e493655c82";

pub type F = KoalaBear;
/// Degree of the challenge extension.
pub const EXT_DEGREE: usize = 8;
pub type Challenge = BinomialExtensionField<F, EXT_DEGREE>;
/// Merkle digest width in u64 words (6 x 64 = 384 bits).
pub const DIGEST_U64: usize = 6;
/// Random field elements hashed into every hiding Merkle leaf.
pub const SALT_ELEMS: usize = 8;
pub type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, DIGEST_U64>;
pub type FieldHash = SerializingHasher<U64Hash>;
pub type Compress = CompressionFunctionFromHasher<U64Hash, 2, DIGEST_U64>;
pub type ValMmcs = MerkleTreeHidingMmcs<
    [F; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    FieldHash,
    Compress,
    StdRng,
    2,
    DIGEST_U64,
    SALT_ELEMS,
>;
pub type ChallengeMmcs = ExtensionMmcs<F, Challenge, ValMmcs>;
pub type Challenger = SerializingChallenger32<F, HashChallenger<u8, Sha3_384Hash, 48>>;
pub type Dft = p3_dft::Radix2DitParallel<F>;
pub type Pcs = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs, StdRng>;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;
pub type Proof = p3_uni_stark::Proof<Config>;

/// FRI and grinding knobs of a parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParamSet {
    /// Short name, part of every domain tag made under this set.
    pub name: &'static str,
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
    pub commit_pow_bits: usize,
    pub batch_pow_bits: usize,
    pub ood_pow_bits: usize,
    pub log_final_poly_len: usize,
    pub max_log_arity: usize,
    pub cap_height: usize,
}

/// The only parameter set 0x0131 accepts at genesis.
pub const PARAMS_B_PROVEN: ParamSet = ParamSet {
    // KB<ext>-K<digest bits>-<transcript>-R<1/rate>-Q<queries>-QP<query PoW>-BP<batch PoW>
    // -A<arity>-IB (independent batching coefficients, vendored patch 0001). Pinned to the
    // values by tests/vendored_stack.rs::parameter_set_name_is_derived_from_its_values.
    name: "KB8-K384-SHA3_384-R8-Q140-QP20-BP10-A2-IB",
    log_blowup: 3,
    num_queries: 140,
    query_pow_bits: 20,
    commit_pow_bits: 0,
    batch_pow_bits: 10,
    ood_pow_bits: 0,
    log_final_poly_len: 0,
    max_log_arity: 1,
    cap_height: 0,
};

/// AIRs that 0x0131 can verify. The discriminant is the on-wire AIR id; ids are never
/// reused, and an AIR change is a new id (a governed upgrade), not an edit.
///
/// Retired ids (never registered on any chain, never to be reused):
/// - 1 = AIR_MEMBERSHIP_V1 (Poseidon2-16, 8-limb digests). Retired before genesis by lead
///   decision 2 (2026-12-08): its ~248-bit leaf hash gave about 83 quantum bits of
///   collision resistance (the double-mint path). `from_u32(1)` is `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum AirId {
    /// Anonymous membership: Poseidon2-24 sponge (12-limb digests, capacity-tagged
    /// domains), Merkle path of depth 20, nullifier, message binding.
    MembershipV2 = 2,
}

/// AIR ids retired before genesis; `AirId::from_u32` refuses them.
pub const RETIRED_AIR_IDS: &[u32] = &[1];

impl AirId {
    pub const fn name(self) -> &'static str {
        match self {
            Self::MembershipV2 => "AIR_MEMBERSHIP_V2",
        }
    }

    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            2 => Some(Self::MembershipV2),
            _ => None,
        }
    }

    /// The pinned trace height for this AIR (log2). Never taken from a proof.
    pub const fn log_trace_height(self) -> usize {
        match self {
            // 43 used rows; the hiding budget (N >= 2 * (140 + 8 * points)) needs 512.
            Self::MembershipV2 => 9,
        }
    }

    /// Fiat-Shamir domain tag: binds the precompile, the AIR id and the parameter set.
    /// The transcript itself binds only the AIR's shape, not its constraints, so this tag
    /// is what stops a proof for one AIR verifying under another of the same shape.
    pub fn domain_tag(self, params: &ParamSet) -> Vec<u8> {
        format!(
            "CITRATE/0x0131/{}/{}/{}/H{}",
            self as u32,
            self.name(),
            params.name,
            1usize << self.log_trace_height()
        )
        .into_bytes()
    }
}

fn fri_params(p: &ParamSet, mmcs: ChallengeMmcs) -> FriParameters<ChallengeMmcs> {
    FriParameters {
        log_blowup: p.log_blowup,
        log_final_poly_len: p.log_final_poly_len,
        max_log_arity: p.max_log_arity,
        num_queries: p.num_queries,
        batch_proof_of_work_bits: p.batch_pow_bits,
        commit_proof_of_work_bits: p.commit_pow_bits,
        query_proof_of_work_bits: p.query_pow_bits,
        mmcs,
    }
}

fn make_config(p: &ParamSet, domain_tag: &[u8], r1: StdRng, r2: StdRng) -> Config {
    let u64_hash = U64Hash::new(KeccakF {});
    let val_mmcs = ValMmcs::new(
        FieldHash::new(u64_hash),
        Compress::new(u64_hash),
        p.cap_height,
        r1,
    );
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let pcs = Pcs::new(
        Dft::default(),
        val_mmcs,
        fri_params(p, challenge_mmcs),
        EXT_DEGREE,
        r2,
    );
    let challenger = Challenger::new(HashChallenger::new(domain_tag.to_vec(), Sha3_384Hash));
    Config::new(pcs, challenger).with_ood_proof_of_work_bits(p.ood_pow_bits)
}

/// Prover configuration. The hiding masks and Merkle salts come from the OS RNG; a
/// predictable seed would strip zero knowledge, so there is no seeded production variant.
pub fn prover_config(p: &ParamSet, domain_tag: &[u8]) -> Config {
    make_config(
        p,
        domain_tag,
        rand::make_rng::<StdRng>(),
        rand::make_rng::<StdRng>(),
    )
}

/// Verifier configuration. Verification draws no randomness; the RNG slots exist only
/// because the PCS type carries them, so a fixed seed is used.
pub fn verifier_config(p: &ParamSet, domain_tag: &[u8]) -> Config {
    make_config(
        p,
        domain_tag,
        StdRng::seed_from_u64(0),
        StdRng::seed_from_u64(1),
    )
}

/// Deterministic prover configuration for tests only (reproducible fixtures).
#[doc(hidden)]
pub fn seeded_prover_config_for_tests(p: &ParamSet, domain_tag: &[u8], seed: u64) -> Config {
    make_config(
        p,
        domain_tag,
        StdRng::seed_from_u64(seed),
        StdRng::seed_from_u64(seed ^ 0x9e37_79b9),
    )
}

/// FRI parameters of a set with a throwaway MMCS, for the soundness calculator.
pub fn fri_parameters_for_analysis(p: &ParamSet) -> FriParameters<ChallengeMmcs> {
    let u64_hash = U64Hash::new(KeccakF {});
    let mmcs = ValMmcs::new(
        FieldHash::new(u64_hash),
        Compress::new(u64_hash),
        p.cap_height,
        StdRng::seed_from_u64(0),
    );
    fri_params(p, ChallengeMmcs::new(mmcs))
}
