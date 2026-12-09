//! Consensus ML-DSA-65 signatures (PR-S1; ADR_CONSENSUS_PQ 4.1/4.3, owner round 3 items 2
//! and 4).
//!
//! On a TOK1B genesis every block and every checkpoint vote carries an Ed25519 signature AND
//! an ML-DSA-65 (FIPS 204) signature by the validator's registered PQ key, both required.
//! This module is the PQ half: the validator's key, the three signed messages, and their
//! verifiers. Admission and carriage (block seal column family, wire variants, vote
//! certificates) are PR-S3; the registry read of the full public key is PR-S2.
//!
//! | Use | FIPS 204 context | Message |
//! |---|---|---|
//! | Block seal | [`BLOCK_CONTEXT`] | [`block_seal_message`]: `"CITRATE-BLOCK-PQ-V1" \|\| chain_id LE \|\| genesis_hash \|\| block_hash` |
//! | Checkpoint vote | [`VOTE_CONTEXT`] | the unchanged 173-byte v2 vote message ([`crate::checkpoint::canonical_vote_message`]) |
//! | Registry bind PoP | [`POP_CONTEXT`] | the 32-byte bind digest D ([`bind_keys_digest`], ValidatorRegistryV2 `bindKeysDigest`) |
//!
//! Every signature is pure ML-DSA (external interface) under its own context string, so no
//! signature made for one use verifies for another.
//!
//! **Library.** `libcrux-ml-dsa =0.0.12`, portable only, the same pin and verifier as the
//! 0x0123 precompile (chain#616) and citrate-pqc.
//!
//! **Signing is hedged** (FIPS 204 default): each signature draws 32 fresh bytes from the OS
//! CSPRNG. A deterministic variant exists only for the vector tests of this module.
//!
//! **Secrets.** The key is held as its 32-byte FIPS 204 KeyGen seed in a `Zeroizing` buffer
//! and expanded per signature; the expanded signing key and the per-signature randomness
//! are wiped after use. Residual (recorded): libcrux takes the seed and the randomness by
//! value and keeps intermediate values on its own stack frames, which this crate cannot
//! wipe; the same holds for ed25519-dalek's expanded key in `crypto::sign_block`.

use crate::checkpoint::{canonical_vote_message, VoteBinding};
use crate::types::Hash;
use libcrux_ml_dsa::ml_dsa_65::{
    generate_key_pair, sign as mldsa65_sign, verify as mldsa65_verify, MLDSA65Signature,
    MLDSA65VerificationKey,
};
use rand::RngCore as _;
use std::fmt;
use zeroize::{Zeroize as _, Zeroizing};

/// ML-DSA-65 public key length (FIPS 204 Table 2).
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
/// ML-DSA-65 signature length (FIPS 204 Table 2).
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// ML-DSA KeyGen seed length (FIPS 204 Algorithm 1, xi).
pub const MLDSA65_SEED_LEN: usize = 32;

/// FIPS 204 context of a block seal.
pub const BLOCK_CONTEXT: &[u8] = b"citrate-consensus/v1/block";
/// FIPS 204 context of a checkpoint vote.
pub const VOTE_CONTEXT: &[u8] = b"citrate-consensus/v1/vote";
/// FIPS 204 context of the registry bind proof of possession (ValidatorRegistryV2
/// `PQ_POP_CONTEXT`).
pub const POP_CONTEXT: &[u8] = b"citrate-validator-pq-pop/v1";
/// Domain prefix of the block seal message.
pub const BLOCK_SEAL_DOMAIN: &[u8; 19] = b"CITRATE-BLOCK-PQ-V1";
/// Length of [`block_seal_message`].
pub const BLOCK_SEAL_MESSAGE_LEN: usize = 19 + 8 + 32 + 32;

/// ValidatorRegistryV2 `BIND_KEYS_TYPEHASH` type string (chain#548, owner round 6 item 7: no
/// BLS key).
pub const BIND_KEYS_TYPE: &str = "BindKeys(uint256 chainId,address registry,uint256 tokenId,bytes32 nodeId,bytes32 edKey,bytes32 vrfKeyHash,bytes32 mldsaPkHash,uint256 nonce)";
/// ValidatorRegistryV2 `BIND_INSTITUTION_KEYS_TYPEHASH` type string.
pub const BIND_INSTITUTION_KEYS_TYPE: &str = "BindInstitutionKeys(uint256 chainId,address registry,bytes32 ownerGroup,bytes32 nodeId,bytes32 edKey,bytes32 vrfKeyHash,bytes32 mldsaPkHash,uint256 nonce)";

/// An ML-DSA-65 public key.
pub type MlDsa65PublicKey = [u8; MLDSA65_PUBLIC_KEY_LEN];
/// An ML-DSA-65 signature.
pub type MlDsa65Signature = [u8; MLDSA65_SIGNATURE_LEN];

/// Why a consensus PQ operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PqConsensusError {
    #[error("the OS random number generator failed")]
    Rng,
    #[error("ML-DSA-65 signing failed")]
    Signing,
    #[error("an ML-DSA-65 seed is {0} bytes, expected 32")]
    SeedLength(usize),
}

/// A validator's ML-DSA-65 consensus key: its 32-byte KeyGen seed (wiped on drop) and the
/// public key it determines. `Debug` is redacted.
pub struct ConsensusPqKey {
    seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>,
    public_key: Box<MlDsa65PublicKey>,
}

impl fmt::Debug for ConsensusPqKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConsensusPqKey(<redacted>)")
    }
}

impl ConsensusPqKey {
    /// A fresh key from the OS CSPRNG (K2: each validator generates its own).
    pub fn generate() -> Result<Self, PqConsensusError> {
        let mut seed = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
        rand::rngs::OsRng
            .try_fill_bytes(seed.as_mut())
            .map_err(|_| PqConsensusError::Rng)?;
        Ok(Self::from_seed(seed))
    }

    /// The key a persisted seed determines.
    pub fn from_seed(seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>) -> Self {
        let mut kp = generate_key_pair(*seed);
        kp.signing_key.as_ref_mut().zeroize();
        let public_key = Box::new(*kp.verification_key.as_ref());
        Self { seed, public_key }
    }

    /// The key a persisted seed file's bytes determine; any length but 32 is refused.
    pub fn from_seed_bytes(bytes: &[u8]) -> Result<Self, PqConsensusError> {
        if bytes.len() != MLDSA65_SEED_LEN {
            return Err(PqConsensusError::SeedLength(bytes.len()));
        }
        // Copy straight into the wiped buffer (no unwiped stack array in between).
        let mut seed = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
        seed.copy_from_slice(bytes);
        Ok(Self::from_seed(seed))
    }

    /// The seed, for writing the 0600 key file only. Never log or print it.
    pub fn seed_for_key_file(&self) -> &[u8; MLDSA65_SEED_LEN] {
        &self.seed
    }

    /// The public key (1952 bytes).
    pub fn public_key(&self) -> &MlDsa65PublicKey {
        &self.public_key
    }

    /// The block seal: ML-DSA-65 over [`block_seal_message`] under [`BLOCK_CONTEXT`].
    pub fn sign_block_seal(
        &self,
        chain_id: u64,
        genesis_hash: &Hash,
        block_hash: &Hash,
    ) -> Result<MlDsa65Signature, PqConsensusError> {
        self.sign(
            BLOCK_CONTEXT,
            &block_seal_message(chain_id, genesis_hash, block_hash),
        )
    }

    /// The vote signature: ML-DSA-65 over the unchanged v2 vote message under
    /// [`VOTE_CONTEXT`].
    pub fn sign_vote(
        &self,
        chain_id: u64,
        genesis_hash: &Hash,
        height: u64,
        block_hash: &Hash,
        binding: &VoteBinding,
    ) -> Result<MlDsa65Signature, PqConsensusError> {
        self.sign(
            VOTE_CONTEXT,
            &canonical_vote_message(chain_id, genesis_hash, height, block_hash, binding),
        )
    }

    /// The registry bind proof of possession: ML-DSA-65 over the 32-byte bind digest D under
    /// [`POP_CONTEXT`].
    pub fn sign_bind_pop(
        &self,
        bind_digest: &[u8; 32],
    ) -> Result<MlDsa65Signature, PqConsensusError> {
        self.sign(POP_CONTEXT, bind_digest)
    }

    /// Hedged signing: fresh randomness from the OS CSPRNG for every signature.
    fn sign(&self, ctx: &[u8], msg: &[u8]) -> Result<MlDsa65Signature, PqConsensusError> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng
            .try_fill_bytes(rnd.as_mut())
            .map_err(|_| PqConsensusError::Rng)?;
        self.sign_with_rnd(ctx, msg, &rnd)
    }

    /// ML-DSA.Sign with the given randomness. Private: production signing is hedged
    /// ([`Self::sign`]); the vector tests pass the vectors' rnd.
    fn sign_with_rnd(
        &self,
        ctx: &[u8],
        msg: &[u8],
        rnd: &Zeroizing<[u8; 32]>,
    ) -> Result<MlDsa65Signature, PqConsensusError> {
        let mut kp = generate_key_pair(*self.seed);
        let sig = mldsa65_sign(&kp.signing_key, msg, ctx, **rnd);
        kp.signing_key.as_ref_mut().zeroize();
        sig.map(|s| *s.as_ref())
            .map_err(|_| PqConsensusError::Signing)
    }
}

/// `"CITRATE-BLOCK-PQ-V1" || chain_id (u64 LE) || genesis_hash || block_hash` (91 bytes).
pub fn block_seal_message(
    chain_id: u64,
    genesis_hash: &Hash,
    block_hash: &Hash,
) -> [u8; BLOCK_SEAL_MESSAGE_LEN] {
    let mut m = [0u8; BLOCK_SEAL_MESSAGE_LEN];
    m[..19].copy_from_slice(BLOCK_SEAL_DOMAIN);
    m[19..27].copy_from_slice(&chain_id.to_le_bytes());
    m[27..59].copy_from_slice(genesis_hash.as_bytes());
    m[59..].copy_from_slice(block_hash.as_bytes());
    m
}

fn verify(pk: &MlDsa65PublicKey, ctx: &[u8], msg: &[u8], sig: &MlDsa65Signature) -> bool {
    mldsa65_verify(
        &MLDSA65VerificationKey::new(*pk),
        msg,
        ctx,
        &MLDSA65Signature::new(*sig),
    )
    .is_ok()
}

/// Whether `sig` is `pk`'s block seal for (chain, genesis, block).
pub fn verify_block_seal(
    pk: &MlDsa65PublicKey,
    chain_id: u64,
    genesis_hash: &Hash,
    block_hash: &Hash,
    sig: &MlDsa65Signature,
) -> bool {
    verify(
        pk,
        BLOCK_CONTEXT,
        &block_seal_message(chain_id, genesis_hash, block_hash),
        sig,
    )
}

/// Whether `sig` is `pk`'s vote signature over the v2 vote message.
pub fn verify_vote(
    pk: &MlDsa65PublicKey,
    chain_id: u64,
    genesis_hash: &Hash,
    height: u64,
    block_hash: &Hash,
    binding: &VoteBinding,
    sig: &MlDsa65Signature,
) -> bool {
    verify(
        pk,
        VOTE_CONTEXT,
        &canonical_vote_message(chain_id, genesis_hash, height, block_hash, binding),
        sig,
    )
}

/// Whether `sig` is `pk`'s proof of possession over the bind digest.
pub fn verify_bind_pop(
    pk: &MlDsa65PublicKey,
    bind_digest: &[u8; 32],
    sig: &MlDsa65Signature,
) -> bool {
    verify(pk, POP_CONTEXT, bind_digest, sig)
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    Keccak256::digest(data).into()
}

fn word_u64(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_addr(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

/// `mldsaPkHash = keccak256(pk)` (ValidatorRegistryV2 `KeySet.mldsaPkHash`).
pub fn mldsa_pk_hash(pk: &[u8]) -> [u8; 32] {
    keccak256(pk)
}

/// `vrfKeyHash = keccak256(abi.encode(uint256 x, uint256 y))` of the P-256 VRF key.
pub fn vrf_key_hash(vrf_x: &[u8; 32], vrf_y: &[u8; 32]) -> [u8; 32] {
    let mut enc = [0u8; 64];
    enc[..32].copy_from_slice(vrf_x);
    enc[32..].copy_from_slice(vrf_y);
    keccak256(&enc)
}

/// The affine `(x, y)` of a SEC1-encoded P-256 VRF public key (compressed or not), as the
/// registry's `uint256[4] vrf` takes them; `None` if it is not a point on the curve.
pub fn vrf_xy_from_sec1(pk: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    use p256::elliptic_curve::sec1::{FromEncodedPoint as _, ToEncodedPoint as _};
    let ep = p256::EncodedPoint::from_bytes(pk).ok()?;
    let point: Option<p256::AffinePoint> = p256::AffinePoint::from_encoded_point(&ep).into();
    let un = point?.to_encoded_point(false);
    let (x, y) = (un.x()?, un.y()?);
    Some(((*x).into(), (*y).into()))
}

#[allow(clippy::too_many_arguments)]
fn bind_digest(
    type_str: &str,
    chain_id: u64,
    registry: &[u8; 20],
    holder: &[u8; 32],
    node_id: &[u8; 32],
    ed_key: &[u8; 32],
    vrf_key_hash: &[u8; 32],
    mldsa_pk_hash: &[u8; 32],
    nonce: u64,
) -> [u8; 32] {
    let mut enc = Vec::with_capacity(9 * 32);
    enc.extend_from_slice(&keccak256(type_str.as_bytes()));
    enc.extend_from_slice(&word_u64(chain_id));
    enc.extend_from_slice(&word_addr(registry));
    enc.extend_from_slice(holder);
    enc.extend_from_slice(node_id);
    enc.extend_from_slice(ed_key);
    enc.extend_from_slice(vrf_key_hash);
    enc.extend_from_slice(mldsa_pk_hash);
    enc.extend_from_slice(&word_u64(nonce));
    keccak256(&enc)
}

/// ValidatorRegistryV2 `bindKeysDigest(tokenId, nodeId, edKey, vrfKeyHash, mldsaPkHash,
/// nonce)` at `chain_id` and `registry`; `token_id` is the uint256 as a big-endian word. The
/// Ed25519, VRF and ML-DSA keys all sign this one digest.
#[allow(clippy::too_many_arguments)]
pub fn bind_keys_digest(
    chain_id: u64,
    registry: &[u8; 20],
    token_id: &[u8; 32],
    node_id: &[u8; 32],
    ed_key: &[u8; 32],
    vrf_key_hash: &[u8; 32],
    mldsa_pk_hash: &[u8; 32],
    nonce: u64,
) -> [u8; 32] {
    bind_digest(
        BIND_KEYS_TYPE,
        chain_id,
        registry,
        token_id,
        node_id,
        ed_key,
        vrf_key_hash,
        mldsa_pk_hash,
        nonce,
    )
}

/// ValidatorRegistryV2 `bindInstitutionKeysDigest(ownerGroup, ...)`: the institution twin of
/// [`bind_keys_digest`].
#[allow(clippy::too_many_arguments)]
pub fn bind_institution_keys_digest(
    chain_id: u64,
    registry: &[u8; 20],
    owner_group: &[u8; 32],
    node_id: &[u8; 32],
    ed_key: &[u8; 32],
    vrf_key_hash: &[u8; 32],
    mldsa_pk_hash: &[u8; 32],
    nonce: u64,
) -> [u8; 32] {
    bind_digest(
        BIND_INSTITUTION_KEYS_TYPE,
        chain_id,
        registry,
        owner_group,
        node_id,
        ed_key,
        vrf_key_hash,
        mldsa_pk_hash,
        nonce,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).expect("hex")
    }

    /// Wycheproof `mldsa_65_sign_seed_test.json` (C2SP c0cfeee0, see
    /// tests/fixtures/mldsa65/SOURCES.md) through this module's key and signing path:
    /// KeyGen from the seed gives the listed public key, every external-interface case signs
    /// to the listed signature with the listed rnd (zero when absent) and verifies, a
    /// context over 255 bytes is refused, and a seed of the wrong length is refused. Cases
    /// flagged `Internal` exercise ML-DSA.Sign_internal (mu input), which this module never
    /// calls; they are counted and skipped.
    #[test]
    fn wycheproof_sign_seed_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/mldsa65/mldsa_65_sign_seed_test.json"
        );
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("fixture")).expect("json");
        let (mut signed, mut refused, mut bad_seeds, mut internal) = (0, 0, 0, 0);
        for g in doc["testGroups"].as_array().expect("groups") {
            let seed = unhex(g["privateSeed"].as_str().expect("seed"));
            let key = match ConsensusPqKey::from_seed_bytes(&seed) {
                Ok(k) => k,
                Err(PqConsensusError::SeedLength(n)) => {
                    assert_ne!(n, 32);
                    for t in g["tests"].as_array().expect("tests") {
                        assert_eq!(t["result"], "invalid", "tc {}", t["tcId"]);
                    }
                    bad_seeds += 1;
                    continue;
                }
                Err(e) => panic!("{e}"),
            };
            assert_eq!(
                key.public_key().as_slice(),
                unhex(g["publicKey"].as_str().expect("pk")).as_slice(),
                "KeyGen from the seed"
            );
            for t in g["tests"].as_array().expect("tests") {
                let flags: Vec<&str> = t["flags"]
                    .as_array()
                    .map(|f| f.iter().filter_map(|x| x.as_str()).collect())
                    .unwrap_or_default();
                if flags.contains(&"Internal") {
                    internal += 1;
                    continue;
                }
                let msg = unhex(t["msg"].as_str().expect("msg"));
                let ctx = unhex(t["ctx"].as_str().unwrap_or(""));
                let mut rnd = Zeroizing::new([0u8; 32]);
                if let Some(r) = t["rnd"].as_str() {
                    rnd.copy_from_slice(&unhex(r));
                }
                let got = key.sign_with_rnd(&ctx, &msg, &rnd);
                if t["result"] == "valid" {
                    let sig = got.unwrap_or_else(|e| panic!("tc {}: {e}", t["tcId"]));
                    assert_eq!(
                        sig.as_slice(),
                        unhex(t["sig"].as_str().expect("sig")).as_slice(),
                        "tc {}",
                        t["tcId"]
                    );
                    assert!(
                        verify(key.public_key(), &ctx, &msg, &sig),
                        "tc {}",
                        t["tcId"]
                    );
                    signed += 1;
                } else {
                    assert!(got.is_err(), "tc {} must be refused", t["tcId"]);
                    refused += 1;
                }
            }
        }
        assert_eq!(internal, 17, "Internal (mu) cases skipped");
        assert_eq!(bad_seeds, 3, "wrong-length seeds refused");
        assert!(refused >= 1, "an over-long context is refused");
        assert!(signed >= 80, "{signed} external signing cases");
    }

    /// Hedging: the production path never uses a fixed rnd. With the zero rnd the
    /// signature is the deterministic FIPS 204 variant; the hedged path differs from it.
    #[test]
    fn production_signing_is_not_the_deterministic_variant() {
        let k = ConsensusPqKey::from_seed(Zeroizing::new([9; 32]));
        let det = k
            .sign_with_rnd(POP_CONTEXT, &[1; 32], &Zeroizing::new([0; 32]))
            .expect("det");
        let hedged = k.sign_bind_pop(&[1; 32]).expect("hedged");
        assert_ne!(det, hedged);
        assert!(verify_bind_pop(k.public_key(), &[1; 32], &hedged));
    }
}
