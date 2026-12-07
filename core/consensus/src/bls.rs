// citrate/core/consensus/src/bls.rs
//
// TOK1B CONS-S2 C2-3: BLS12-381 aggregation of checkpoint votes.
//
// Scheme: the IETF BLS signature "proof of possession" ciphersuite, min-pk
// variant (public keys in G1, 48 bytes compressed; signatures in G2, 96 bytes
// compressed), the key format interface X7 fixed for `bindKeys`:
//   signatures:          BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_
//   proof of possession: BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_
// Library: blst (the audited library already compiled into the node through
// revm-precompile -> c-kzg). Its secret-key operations are constant time and
// its `SecretKey` zeroizes on drop. Classical by design: crosswalk X15 (D-6)
// keeps consensus BLS and VRF keys out of the PQ scope.
//
// Invariant enforced in the types (TOK1B INV-C4, spec CommitteeFinality
// INV_C4): an aggregate is only ever verified against keys that passed a proof
// of possession. `PopVerifiedKey` has no constructor other than
// `verify_possession`, and the aggregate verifiers take only that type, so a
// rogue key (one chosen as a function of other members' keys, with no known
// secret) cannot reach `fast_aggregate_verify`.
//
// The signed message is the checkpoint vote's canonical message
// (`checkpoint::canonical_vote_message`): chain id, genesis hash, epoch,
// height, block hash, state root and accepted root are all bound in.

use std::collections::HashSet;
use std::fmt;

use blst::min_pk::Signature as BlstSignature;
use blst::min_pk::{AggregateSignature, PublicKey as BlstPublicKey, SecretKey as BlstSecretKey};
use blst::BLST_ERROR;
use thiserror::Error;

/// Hash-to-curve domain for vote signatures.
pub const SIG_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
/// Hash-to-curve domain for proofs of possession.
pub const POP_DST: &[u8] = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
/// Key-derivation info string (IETF KeyGen `key_info`) for consensus keys.
pub const KEYGEN_INFO: &[u8] = b"citrate/bls-consensus-key/v1";
/// Compressed G1 public key length.
pub const PUBLIC_KEY_LEN: usize = 48;
/// Compressed G2 signature length.
pub const SIGNATURE_LEN: usize = 96;
/// Minimum input key material for `BlsSecretKey::from_seed` (IETF KeyGen).
pub const MIN_SEED_LEN: usize = 32;

/// BLS errors. None of them carries secret material.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BlsError {
    #[error("seed shorter than 32 bytes")]
    ShortSeed,
    #[error("public key is not a canonical, non-identity G1 point in the subgroup")]
    InvalidPublicKey,
    #[error("signature is not a canonical, non-identity G2 point in the subgroup")]
    InvalidSignature,
    #[error("proof of possession does not verify")]
    InvalidProofOfPossession,
    #[error("nothing to aggregate")]
    EmptyAggregate,
    #[error("aggregate signature does not verify")]
    AggregateMismatch,
    #[error("signer bitmap has {got} bytes, committee needs {want}")]
    BitmapLength { got: usize, want: usize },
    #[error("signer bitmap sets a bit beyond the committee")]
    BitmapTrailingBits,
    #[error("committee lists one aggregation key twice")]
    DuplicateCommitteeKey,
    #[error("signed weight overflows")]
    WeightOverflow,
    #[error("signed weight {signed} below the quorum {quorum}")]
    BelowQuorum { signed: u128, quorum: u128 },
}

/// A consensus BLS secret key. blst zeroizes the scalar on drop; this wrapper
/// adds no copy of it and never prints it.
pub struct BlsSecretKey(BlstSecretKey);

impl fmt::Debug for BlsSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlsSecretKey(<redacted>)")
    }
}

impl BlsSecretKey {
    /// IETF KeyGen from at least 32 bytes of key material.
    pub fn from_seed(ikm: &[u8]) -> Result<Self, BlsError> {
        if ikm.len() < MIN_SEED_LEN {
            return Err(BlsError::ShortSeed);
        }
        BlstSecretKey::key_gen(ikm, KEYGEN_INFO)
            .map(Self)
            .map_err(|_| BlsError::ShortSeed)
    }

    /// The compressed public key (48 bytes), as bound by `bindKeys` (X7).
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.sk_to_pk().compress()
    }

    /// Proof of possession: a signature over the compressed public key in the PoP domain.
    pub fn prove_possession(&self) -> [u8; SIGNATURE_LEN] {
        let pk = self.public_key();
        self.0.sign(&pk, POP_DST, &[]).compress()
    }

    /// Sign a checkpoint vote's canonical message.
    pub fn sign(&self, msg: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.0.sign(msg, SIG_DST, &[]).compress()
    }
}

/// An aggregation public key whose proof of possession verified (INV-C4).
#[derive(Clone)]
pub struct PopVerifiedKey {
    bytes: [u8; PUBLIC_KEY_LEN],
    key: BlstPublicKey,
}

impl PopVerifiedKey {
    /// The compressed key bytes.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.bytes
    }
}

impl PartialEq for PopVerifiedKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Eq for PopVerifiedKey {}

impl fmt::Debug for PopVerifiedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PopVerifiedKey({})", hex::encode(self.bytes))
    }
}

fn parse_public_key(bytes: &[u8]) -> Result<BlstPublicKey, BlsError> {
    // Exactly the 48-byte compressed form: blst also accepts the 96-byte
    // uncompressed form, which would give one key two encodings.
    if bytes.len() != PUBLIC_KEY_LEN {
        return Err(BlsError::InvalidPublicKey);
    }
    let key = BlstPublicKey::key_validate(bytes).map_err(|_| BlsError::InvalidPublicKey)?;
    if key.compress().as_slice() != bytes {
        return Err(BlsError::InvalidPublicKey);
    }
    Ok(key)
}

fn parse_signature(bytes: &[u8]) -> Result<BlstSignature, BlsError> {
    if bytes.len() != SIGNATURE_LEN {
        return Err(BlsError::InvalidSignature);
    }
    // Group check and identity check on every individual or aggregate signature.
    let sig = BlstSignature::sig_validate(bytes, true).map_err(|_| BlsError::InvalidSignature)?;
    if sig.compress().as_slice() != bytes {
        return Err(BlsError::InvalidSignature);
    }
    Ok(sig)
}

/// Verify a key's proof of possession. The only way to obtain a `PopVerifiedKey`.
/// Every node runs this on the PoP stored by `bindKeys` (X7): no EIP-2537 on
/// the Citrate EVM, so a key set with an invalid PoP gets consensus weight 0.
pub fn verify_possession(public_key: &[u8], pop: &[u8]) -> Result<PopVerifiedKey, BlsError> {
    let key = parse_public_key(public_key)?;
    let sig = parse_signature(pop).map_err(|_| BlsError::InvalidProofOfPossession)?;
    match sig.verify(false, public_key, POP_DST, &[], &key, false) {
        BLST_ERROR::BLST_SUCCESS => {
            let mut bytes = [0u8; PUBLIC_KEY_LEN];
            bytes.copy_from_slice(public_key);
            Ok(PopVerifiedKey { bytes, key })
        }
        _ => Err(BlsError::InvalidProofOfPossession),
    }
}

/// Aggregate individual vote signatures into one 96-byte signature.
pub fn aggregate(signatures: &[[u8; SIGNATURE_LEN]]) -> Result<[u8; SIGNATURE_LEN], BlsError> {
    let parsed = signatures
        .iter()
        .map(|s| parse_signature(s))
        .collect::<Result<Vec<_>, _>>()?;
    let refs: Vec<&BlstSignature> = parsed.iter().collect();
    if refs.is_empty() {
        return Err(BlsError::EmptyAggregate);
    }
    AggregateSignature::aggregate(&refs, false)
        .map(|agg| agg.to_signature().compress())
        .map_err(|_| BlsError::InvalidSignature)
}

/// Verify an aggregate signature by `signers` over one message.
pub fn verify_aggregate(
    msg: &[u8],
    signers: &[&PopVerifiedKey],
    signature: &[u8],
) -> Result<(), BlsError> {
    if signers.is_empty() {
        return Err(BlsError::EmptyAggregate);
    }
    let sig = parse_signature(signature)?;
    let keys: Vec<&BlstPublicKey> = signers.iter().map(|k| &k.key).collect();
    match sig.fast_aggregate_verify(false, msg, SIG_DST, &keys) {
        BLST_ERROR::BLST_SUCCESS => Ok(()),
        _ => Err(BlsError::AggregateMismatch),
    }
}

/// Quorum fraction numerator: 0.673 of the reference weight (owner 2026-11-30 06:45Z, Q6 = a).
pub const QUORUM_NUM: u128 = 673;
/// Quorum fraction denominator.
pub const QUORUM_DEN: u128 = 1000;

/// The least signed weight that finalizes a checkpoint: signed x QUORUM_DEN >
/// reference x QUORUM_NUM (strict, as salt-economics `quorum_num / quorum_den`).
///
/// The reference is the EXPECTED committee weight under private VRF
/// self-selection (`committee.committee_size`, 51,000), never the realized
/// committee's weight; in the full-set regime (eligible weight below the
/// committee size, every validator votes) it is the eligible weight. The Q14
/// bound (realized + faulty < 2 x quorum, owner 2026-11-30 05:20Z) is only a
/// safety bound with this reference: a quorum over the REALIZED weight lets a
/// small draw finalize on proportionally few faulty signatures
/// (specs/tla/tok1b/CommitteeSortition.tla, CommitteeFinality.tla).
/// `None` on overflow.
pub fn committee_quorum(
    expected_weight: u128,
    full_set: bool,
    eligible_weight: u128,
) -> Option<u128> {
    let reference = if full_set {
        eligible_weight
    } else {
        expected_weight
    };
    reference
        .checked_mul(QUORUM_NUM)
        .map(|x| x / QUORUM_DEN)
        .and_then(|x| x.checked_add(1))
}

/// Bitmap bytes for a committee of `n` members (bit i of byte i/8 = member i).
pub fn bitmap_len(n: usize) -> usize {
    n.div_ceil(8)
}

/// Verify an aggregate checkpoint certificate against a committee (in its
/// selection order, with weights) and a quorum from [`committee_quorum`], and
/// return the signed weight. Never pass a quorum computed from the realized
/// committee weight (for example `checkpoint::quorum_stake` of its total).
///
/// Rejects: signed weight below `quorum` (checked before the pairing), a bitmap of the wrong length or with bits beyond the committee
/// (one certificate, one encoding), an empty signer set, a committee listing a
/// key twice (its weight would count twice, INV-C5), and any signature that
/// does not verify for exactly the marked members.
pub fn verify_certificate(
    msg: &[u8],
    committee: &[(PopVerifiedKey, u128)],
    bitmap: &[u8],
    signature: &[u8],
    quorum: u128,
) -> Result<u128, BlsError> {
    let want = bitmap_len(committee.len());
    if bitmap.len() != want {
        return Err(BlsError::BitmapLength {
            got: bitmap.len(),
            want,
        });
    }
    let mut seen = HashSet::with_capacity(committee.len());
    if !committee.iter().all(|(k, _)| seen.insert(k.bytes)) {
        return Err(BlsError::DuplicateCommitteeKey);
    }
    let mut signers = Vec::new();
    let mut weight: u128 = 0;
    for (i, byte) in bitmap.iter().enumerate() {
        for bit in 0..8u32 {
            if byte.checked_shr(bit).map_or(0, |b| b & 1) == 0 {
                continue;
            }
            let idx = i
                .checked_mul(8)
                .and_then(|b| b.checked_add(usize::try_from(bit).ok()?));
            let member = idx.and_then(|j| committee.get(j));
            let Some((key, w)) = member else {
                return Err(BlsError::BitmapTrailingBits);
            };
            weight = weight.checked_add(*w).ok_or(BlsError::WeightOverflow)?;
            signers.push(key);
        }
    }
    if weight < quorum {
        return Err(BlsError::BelowQuorum {
            signed: weight,
            quorum,
        });
    }
    verify_aggregate(msg, &signers, signature)?;
    Ok(weight)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sk(i: u8) -> BlsSecretKey {
        BlsSecretKey::from_seed(&[i; 32]).expect("32-byte seed")
    }

    fn verified(k: &BlsSecretKey) -> PopVerifiedKey {
        verify_possession(&k.public_key(), &k.prove_possession()).expect("own PoP verifies")
    }

    const MSG: &[u8] = b"CITRATE-CHECKPOINT-V2 test message";

    #[test]
    fn keygen_is_deterministic_and_needs_32_bytes() {
        assert_eq!(sk(1).public_key(), sk(1).public_key());
        assert_ne!(sk(1).public_key(), sk(2).public_key());
        assert_eq!(
            BlsSecretKey::from_seed(&[1u8; 31]).err(),
            Some(BlsError::ShortSeed)
        );
        assert_eq!(format!("{:?}", sk(1)), "BlsSecretKey(<redacted>)");
    }

    #[test]
    fn pop_binds_the_key_and_the_domain() {
        let (a, b) = (sk(1), sk(2));
        assert!(verify_possession(&a.public_key(), &a.prove_possession()).is_ok());
        // b's PoP presented for a's key.
        assert_eq!(
            verify_possession(&a.public_key(), &b.prove_possession()).err(),
            Some(BlsError::InvalidProofOfPossession)
        );
        // A vote-domain signature over the key bytes is not a PoP (domain separation).
        let wrong_domain = a.sign(&a.public_key());
        assert_eq!(
            verify_possession(&a.public_key(), &wrong_domain).err(),
            Some(BlsError::InvalidProofOfPossession)
        );
    }

    #[test]
    fn identity_and_malformed_points_are_refused() {
        let mut inf_pk = [0u8; PUBLIC_KEY_LEN];
        inf_pk[0] = 0xc0;
        let mut inf_sig = [0u8; SIGNATURE_LEN];
        inf_sig[0] = 0xc0;
        let a = sk(1);
        assert_eq!(
            verify_possession(&inf_pk, &a.prove_possession()).err(),
            Some(BlsError::InvalidPublicKey)
        );
        assert_eq!(
            verify_possession(&a.public_key(), &inf_sig).err(),
            Some(BlsError::InvalidProofOfPossession)
        );
        assert_eq!(
            aggregate(&[inf_sig]).err(),
            Some(BlsError::InvalidSignature)
        );
        assert_eq!(
            verify_possession(&[0xff; PUBLIC_KEY_LEN], &a.prove_possession()).err(),
            Some(BlsError::InvalidPublicKey)
        );
        assert_eq!(
            verify_possession(&a.public_key()[..47], &a.prove_possession()).err(),
            Some(BlsError::InvalidPublicKey)
        );
        // The compression flag cleared: not the canonical 48-byte form.
        let mut uncompressed_flag = a.public_key();
        uncompressed_flag[0] &= 0x7f;
        assert!(verify_possession(&uncompressed_flag, &a.prove_possession()).is_err());
    }

    #[test]
    fn aggregate_verifies_for_exactly_its_signers_and_message() {
        let keys: Vec<BlsSecretKey> = (1..=4).map(sk).collect();
        let pks: Vec<PopVerifiedKey> = keys.iter().map(verified).collect();
        let sigs: Vec<[u8; SIGNATURE_LEN]> = keys.iter().take(3).map(|k| k.sign(MSG)).collect();
        let agg = aggregate(&sigs).expect("aggregate");
        let three: Vec<&PopVerifiedKey> = pks.iter().take(3).collect();
        assert!(verify_aggregate(MSG, &three, &agg).is_ok());
        assert_eq!(
            verify_aggregate(b"other", &three, &agg).err(),
            Some(BlsError::AggregateMismatch)
        );
        let two: Vec<&PopVerifiedKey> = pks.iter().take(2).collect();
        assert_eq!(
            verify_aggregate(MSG, &two, &agg).err(),
            Some(BlsError::AggregateMismatch)
        );
        let all: Vec<&PopVerifiedKey> = pks.iter().collect();
        assert_eq!(
            verify_aggregate(MSG, &all, &agg).err(),
            Some(BlsError::AggregateMismatch)
        );
        assert_eq!(aggregate(&[]).err(), Some(BlsError::EmptyAggregate));
        assert_eq!(
            verify_aggregate(MSG, &[], &agg).err(),
            Some(BlsError::EmptyAggregate)
        );
    }

    #[test]
    fn certificate_counts_weight_and_has_one_encoding() {
        let keys: Vec<BlsSecretKey> = (1..=9).map(sk).collect();
        let committee: Vec<(PopVerifiedKey, u128)> = keys
            .iter()
            .zip(1u128..)
            .map(|(k, w)| (verified(k), w))
            .collect();
        // Members 0, 2 and 8 sign: weights 1 + 3 + 9.
        let sigs: Vec<[u8; SIGNATURE_LEN]> = [0usize, 2, 8]
            .iter()
            .map(|&i| keys.get(i).expect("member").sign(MSG))
            .collect();
        let agg = aggregate(&sigs).expect("aggregate");
        let bitmap = [0b0000_0101u8, 0b0000_0001];
        assert_eq!(
            verify_certificate(MSG, &committee, &bitmap, &agg, 13),
            Ok(13)
        );
        assert_eq!(
            verify_certificate(MSG, &committee, &bitmap[..1], &agg, 0).err(),
            Some(BlsError::BitmapLength { got: 1, want: 2 })
        );
        assert_eq!(
            verify_certificate(MSG, &committee, &[0b0000_0101, 0b0000_0011], &agg, 0).err(),
            Some(BlsError::BitmapTrailingBits)
        );
        // A bitmap claiming a member who did not sign.
        assert_eq!(
            verify_certificate(MSG, &committee, &[0b0000_0111, 0b0000_0001], &agg, 0).err(),
            Some(BlsError::AggregateMismatch)
        );
        let mut dup = committee.clone();
        if let Some(first) = committee.first() {
            dup.push(first.clone());
        }
        assert_eq!(
            verify_certificate(MSG, &dup, &[0b0000_0101, 0b0000_0001], &agg, 0).err(),
            Some(BlsError::DuplicateCommitteeKey)
        );
        assert_eq!(
            verify_certificate(MSG, &committee, &[0, 0], &agg, 0).err(),
            Some(BlsError::EmptyAggregate)
        );
    }

    #[test]
    fn quorum_is_0673_of_expected_weight_strict() {
        // 51,000 x 0.673 = 34,323 exactly; strict: 34,323 x 1000 is not > 34,323,000.
        assert_eq!(committee_quorum(51_000, false, 999_999), Some(34_324));
        assert_eq!(committee_quorum(1_000, false, 0), Some(674));
        // Full-set regime: the eligible weight is the reference.
        assert_eq!(committee_quorum(51_000, true, 9), Some(7));
        // Strictly above two thirds for every reference.
        for r in 1u128..=3_000 {
            let q = committee_quorum(r, false, 0).expect("no overflow");
            assert!(3 * q > 2 * r, "quorum {q} not above 2/3 of {r}");
            assert!(q * QUORUM_DEN > r * QUORUM_NUM && (q - 1) * QUORUM_DEN <= r * QUORUM_NUM);
        }
        assert_eq!(committee_quorum(u128::MAX, false, 0), None);
    }

    /// Review of #549 (TOK-REV-7 P1): a certificate that has 2/3 of the REALIZED
    /// committee but not 0.673 of the EXPECTED weight is refused.
    #[test]
    fn realized_two_thirds_below_expected_quorum_is_refused() {
        let keys: Vec<BlsSecretKey> = (1..=9).map(sk).collect();
        let committee: Vec<(PopVerifiedKey, u128)> =
            keys.iter().map(|k| (verified(k), 1)).collect();
        // 7 of a realized 9 (> 2/3 of 9) sign; the expected committee weight is 12.
        let sigs: Vec<[u8; SIGNATURE_LEN]> = keys.iter().take(7).map(|k| k.sign(MSG)).collect();
        let agg = aggregate(&sigs).expect("aggregate");
        let bitmap = [0b0111_1111u8, 0];
        let realized = crate::checkpoint::quorum_stake(9);
        assert!(
            7 >= realized,
            "7 of 9 meets the realized-weight quorum ({realized})"
        );
        let q = committee_quorum(12, false, 9).expect("quorum");
        assert_eq!(q, 9);
        assert_eq!(
            verify_certificate(MSG, &committee, &bitmap, &agg, q),
            Err(BlsError::BelowQuorum {
                signed: 7,
                quorum: 9
            })
        );
        // Full-set regime (9 eligible, below the committee size): quorum 7 and it passes.
        let q_full = committee_quorum(12, true, 9).expect("quorum");
        assert_eq!(
            verify_certificate(MSG, &committee, &bitmap, &agg, q_full),
            Ok(7)
        );
    }

    /// Ethereum consensus BLS vectors v0.1.2 (same suite and DSTs), CC0, fixtures in
    /// tests/fixtures/bls12381_eth_v0.1.2. Deliberate deviations: this module refuses
    /// the identity (infinity) as a key and as an individual or aggregated signature,
    /// where the deserialization and aggregate vectors accept it.
    #[test]
    fn eth_vectors() {
        const V: &[(&str, &str, &str)] = &[
        ("sign", "sign_case_11b8c7cad5238946.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/sign/sign_case_11b8c7cad5238946.json")),
        ("sign", "sign_case_142f678a8d05fcd1.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/sign/sign_case_142f678a8d05fcd1.json")),
        ("sign", "sign_case_37286e1a6d1f6eb3.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/sign/sign_case_37286e1a6d1f6eb3.json")),
        ("sign", "sign_case_7055381f640f2c1d.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/sign/sign_case_7055381f640f2c1d.json")),
        ("sign", "sign_case_84d45c9c7cca6b92.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/sign/sign_case_84d45c9c7cca6b92.json")),
        ("sign", "sign_case_8cd3d4d0d9a5b265.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/sign/sign_case_8cd3d4d0d9a5b265.json")),
        ("sign", "sign_case_c82df61aa3ee60fb.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/sign/sign_case_c82df61aa3ee60fb.json")),
        ("sign", "sign_case_d0e28d7e76eb6e9c.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/sign/sign_case_d0e28d7e76eb6e9c.json")),
        ("sign", "sign_case_f2ae1097e7d0e18b.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/sign/sign_case_f2ae1097e7d0e18b.json")),
        ("sign", "sign_case_zero_privkey.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/sign/sign_case_zero_privkey.json")),
        ("verify", "verify_infinity_pubkey_and_infinity_signature.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_infinity_pubkey_and_infinity_signature.json")),
        ("verify", "verify_tampered_signature_case_195246ee3bd3b6ec.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_tampered_signature_case_195246ee3bd3b6ec.json")),
        ("verify", "verify_tampered_signature_case_2ea479adf8c40300.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_tampered_signature_case_2ea479adf8c40300.json")),
        ("verify", "verify_tampered_signature_case_2f09d443ab8a3ac2.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_tampered_signature_case_2f09d443ab8a3ac2.json")),
        ("verify", "verify_tampered_signature_case_3208262581c8fc09.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_tampered_signature_case_3208262581c8fc09.json")),
        ("verify", "verify_tampered_signature_case_6b3b17f6962a490c.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_tampered_signature_case_6b3b17f6962a490c.json")),
        ("verify", "verify_tampered_signature_case_6eeb7c52dfd9baf0.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_tampered_signature_case_6eeb7c52dfd9baf0.json")),
        ("verify", "verify_tampered_signature_case_8761a0b7e920c323.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_tampered_signature_case_8761a0b7e920c323.json")),
        ("verify", "verify_tampered_signature_case_d34885d766d5f705.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_tampered_signature_case_d34885d766d5f705.json")),
        ("verify", "verify_tampered_signature_case_e8a50c445c855360.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_tampered_signature_case_e8a50c445c855360.json")),
        ("verify", "verify_valid_case_195246ee3bd3b6ec.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_valid_case_195246ee3bd3b6ec.json")),
        ("verify", "verify_valid_case_2ea479adf8c40300.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_valid_case_2ea479adf8c40300.json")),
        ("verify", "verify_valid_case_2f09d443ab8a3ac2.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_valid_case_2f09d443ab8a3ac2.json")),
        ("verify", "verify_valid_case_3208262581c8fc09.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_valid_case_3208262581c8fc09.json")),
        ("verify", "verify_valid_case_6b3b17f6962a490c.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_valid_case_6b3b17f6962a490c.json")),
        ("verify", "verify_valid_case_6eeb7c52dfd9baf0.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_valid_case_6eeb7c52dfd9baf0.json")),
        ("verify", "verify_valid_case_8761a0b7e920c323.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_valid_case_8761a0b7e920c323.json")),
        ("verify", "verify_valid_case_d34885d766d5f705.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_valid_case_d34885d766d5f705.json")),
        ("verify", "verify_valid_case_e8a50c445c855360.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_valid_case_e8a50c445c855360.json")),
        ("verify", "verify_wrong_pubkey_case_195246ee3bd3b6ec.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_wrong_pubkey_case_195246ee3bd3b6ec.json")),
        ("verify", "verify_wrong_pubkey_case_2ea479adf8c40300.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_wrong_pubkey_case_2ea479adf8c40300.json")),
        ("verify", "verify_wrong_pubkey_case_2f09d443ab8a3ac2.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_wrong_pubkey_case_2f09d443ab8a3ac2.json")),
        ("verify", "verify_wrong_pubkey_case_3208262581c8fc09.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_wrong_pubkey_case_3208262581c8fc09.json")),
        ("verify", "verify_wrong_pubkey_case_6b3b17f6962a490c.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_wrong_pubkey_case_6b3b17f6962a490c.json")),
        ("verify", "verify_wrong_pubkey_case_6eeb7c52dfd9baf0.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_wrong_pubkey_case_6eeb7c52dfd9baf0.json")),
        ("verify", "verify_wrong_pubkey_case_8761a0b7e920c323.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_wrong_pubkey_case_8761a0b7e920c323.json")),
        ("verify", "verify_wrong_pubkey_case_d34885d766d5f705.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_wrong_pubkey_case_d34885d766d5f705.json")),
        ("verify", "verify_wrong_pubkey_case_e8a50c445c855360.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verify_wrong_pubkey_case_e8a50c445c855360.json")),
        ("verify", "verifycase_one_privkey_47117849458281be.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/verify/verifycase_one_privkey_47117849458281be.json")),
        ("fast_aggregate_verify", "fast_aggregate_verify_extra_pubkey_4f079f946446fabf.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/fast_aggregate_verify/fast_aggregate_verify_extra_pubkey_4f079f946446fabf.json")),
        ("fast_aggregate_verify", "fast_aggregate_verify_extra_pubkey_5a38e6b4017fe4dd.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/fast_aggregate_verify/fast_aggregate_verify_extra_pubkey_5a38e6b4017fe4dd.json")),
        ("fast_aggregate_verify", "fast_aggregate_verify_extra_pubkey_a698ea45b109f303.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/fast_aggregate_verify/fast_aggregate_verify_extra_pubkey_a698ea45b109f303.json")),
        ("fast_aggregate_verify", "fast_aggregate_verify_infinity_pubkey.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/fast_aggregate_verify/fast_aggregate_verify_infinity_pubkey.json")),
        ("fast_aggregate_verify", "fast_aggregate_verify_na_pubkeys_and_infinity_signature.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/fast_aggregate_verify/fast_aggregate_verify_na_pubkeys_and_infinity_signature.json")),
        ("fast_aggregate_verify", "fast_aggregate_verify_na_pubkeys_and_na_signature.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/fast_aggregate_verify/fast_aggregate_verify_na_pubkeys_and_na_signature.json")),
        ("fast_aggregate_verify", "fast_aggregate_verify_tampered_signature_3d7576f3c0e3570a.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/fast_aggregate_verify/fast_aggregate_verify_tampered_signature_3d7576f3c0e3570a.json")),
        ("fast_aggregate_verify", "fast_aggregate_verify_tampered_signature_5e745ad0c6199a6c.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/fast_aggregate_verify/fast_aggregate_verify_tampered_signature_5e745ad0c6199a6c.json")),
        ("fast_aggregate_verify", "fast_aggregate_verify_tampered_signature_652ce62f09290811.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/fast_aggregate_verify/fast_aggregate_verify_tampered_signature_652ce62f09290811.json")),
        ("fast_aggregate_verify", "fast_aggregate_verify_valid_3d7576f3c0e3570a.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/fast_aggregate_verify/fast_aggregate_verify_valid_3d7576f3c0e3570a.json")),
        ("fast_aggregate_verify", "fast_aggregate_verify_valid_5e745ad0c6199a6c.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/fast_aggregate_verify/fast_aggregate_verify_valid_5e745ad0c6199a6c.json")),
        ("fast_aggregate_verify", "fast_aggregate_verify_valid_652ce62f09290811.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/fast_aggregate_verify/fast_aggregate_verify_valid_652ce62f09290811.json")),
        ("aggregate", "aggregate_0x0000000000000000000000000000000000000000000000000000000000000000.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/aggregate/aggregate_0x0000000000000000000000000000000000000000000000000000000000000000.json")),
        ("aggregate", "aggregate_0x5656565656565656565656565656565656565656565656565656565656565656.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/aggregate/aggregate_0x5656565656565656565656565656565656565656565656565656565656565656.json")),
        ("aggregate", "aggregate_0xabababababababababababababababababababababababababababababababab.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/aggregate/aggregate_0xabababababababababababababababababababababababababababababababab.json")),
        ("aggregate", "aggregate_infinity_signature.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/aggregate/aggregate_infinity_signature.json")),
        ("aggregate", "aggregate_na_signatures.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/aggregate/aggregate_na_signatures.json")),
        ("aggregate", "aggregate_single_signature.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/aggregate/aggregate_single_signature.json")),
        ("deserialization_G1", "deserialization_fails_infinity_with_false_b_flag.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G1/deserialization_fails_infinity_with_false_b_flag.json")),
        ("deserialization_G1", "deserialization_fails_infinity_with_true_b_flag.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G1/deserialization_fails_infinity_with_true_b_flag.json")),
        ("deserialization_G1", "deserialization_fails_not_in_G1.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G1/deserialization_fails_not_in_G1.json")),
        ("deserialization_G1", "deserialization_fails_not_in_curve.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G1/deserialization_fails_not_in_curve.json")),
        ("deserialization_G1", "deserialization_fails_too_few_bytes.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G1/deserialization_fails_too_few_bytes.json")),
        ("deserialization_G1", "deserialization_fails_too_many_bytes.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G1/deserialization_fails_too_many_bytes.json")),
        ("deserialization_G1", "deserialization_fails_with_b_flag_and_a_flag_true.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G1/deserialization_fails_with_b_flag_and_a_flag_true.json")),
        ("deserialization_G1", "deserialization_fails_with_b_flag_and_x_nonzero.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G1/deserialization_fails_with_b_flag_and_x_nonzero.json")),
        ("deserialization_G1", "deserialization_fails_with_wrong_c_flag.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G1/deserialization_fails_with_wrong_c_flag.json")),
        ("deserialization_G1", "deserialization_fails_x_equal_to_modulus.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G1/deserialization_fails_x_equal_to_modulus.json")),
        ("deserialization_G1", "deserialization_fails_x_greater_than_modulus.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G1/deserialization_fails_x_greater_than_modulus.json")),
        ("deserialization_G1", "deserialization_succeeds_correct_point.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G1/deserialization_succeeds_correct_point.json")),
        ("deserialization_G1", "deserialization_succeeds_infinity_with_true_b_flag.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G1/deserialization_succeeds_infinity_with_true_b_flag.json")),
        ("deserialization_G2", "deserialization_fails_infinity_with_false_b_flag.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_fails_infinity_with_false_b_flag.json")),
        ("deserialization_G2", "deserialization_fails_infinity_with_true_b_flag.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_fails_infinity_with_true_b_flag.json")),
        ("deserialization_G2", "deserialization_fails_not_in_G2.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_fails_not_in_G2.json")),
        ("deserialization_G2", "deserialization_fails_not_in_curve.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_fails_not_in_curve.json")),
        ("deserialization_G2", "deserialization_fails_too_few_bytes.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_fails_too_few_bytes.json")),
        ("deserialization_G2", "deserialization_fails_too_many_bytes.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_fails_too_many_bytes.json")),
        ("deserialization_G2", "deserialization_fails_with_b_flag_and_a_flag_true.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_fails_with_b_flag_and_a_flag_true.json")),
        ("deserialization_G2", "deserialization_fails_with_b_flag_and_x_nonzero.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_fails_with_b_flag_and_x_nonzero.json")),
        ("deserialization_G2", "deserialization_fails_with_wrong_c_flag.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_fails_with_wrong_c_flag.json")),
        ("deserialization_G2", "deserialization_fails_xim_equal_to_modulus.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_fails_xim_equal_to_modulus.json")),
        ("deserialization_G2", "deserialization_fails_xim_greater_than_modulus.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_fails_xim_greater_than_modulus.json")),
        ("deserialization_G2", "deserialization_fails_xre_equal_to_modulus.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_fails_xre_equal_to_modulus.json")),
        ("deserialization_G2", "deserialization_fails_xre_greater_than_modulus.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_fails_xre_greater_than_modulus.json")),
        ("deserialization_G2", "deserialization_succeeds_correct_point.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_succeeds_correct_point.json")),
        ("deserialization_G2", "deserialization_succeeds_infinity_with_true_b_flag.json", include_str!("../tests/fixtures/bls12381_eth_v0.1.2/deserialization_G2/deserialization_succeeds_infinity_with_true_b_flag.json")),
        ];
        fn hx(v: &serde_json::Value) -> Vec<u8> {
            let s = v.as_str().expect("hex string");
            hex::decode(s.trim_start_matches("0x")).expect("hex")
        }
        fn key(bytes: &[u8]) -> Option<PopVerifiedKey> {
            // Test-only: the vectors carry no PoP; parse exactly as verify_possession does.
            let key = parse_public_key(bytes).ok()?;
            let mut b = [0u8; PUBLIC_KEY_LEN];
            b.copy_from_slice(bytes);
            Some(PopVerifiedKey { bytes: b, key })
        }
        fn verifies(msg: &[u8], pks: &[serde_json::Value], sig: &[u8]) -> bool {
            let keys: Option<Vec<PopVerifiedKey>> = pks.iter().map(|p| key(&hx(p))).collect();
            let Some(keys) = keys else { return false };
            let refs: Vec<&PopVerifiedKey> = keys.iter().collect();
            verify_aggregate(msg, &refs, sig).is_ok()
        }
        let infinity = |name: &str| name.contains("infinity");
        let mut n = 0usize;
        for (dir, name, text) in V {
            let j: serde_json::Value = serde_json::from_str(text).expect("vector json");
            let (input, output) = (&j["input"], &j["output"]);
            match *dir {
                "sign" => {
                    let got = BlstSecretKey::from_bytes(&hx(&input["privkey"]))
                        .ok()
                        .map(|k| {
                            k.sign(&hx(&input["message"]), SIG_DST, &[])
                                .compress()
                                .to_vec()
                        });
                    let want = if output.is_null() {
                        None
                    } else {
                        Some(hx(output))
                    };
                    assert_eq!(got, want, "{dir}/{name}");
                }
                "verify" => {
                    let got = verifies(
                        &hx(&input["message"]),
                        &[input["pubkey"].clone()],
                        &hx(&input["signature"]),
                    );
                    assert_eq!(got, output.as_bool().expect("bool"), "{dir}/{name}");
                }
                "fast_aggregate_verify" => {
                    let pks = input["pubkeys"].as_array().expect("pubkeys");
                    let got = verifies(&hx(&input["message"]), pks, &hx(&input["signature"]));
                    assert_eq!(got, output.as_bool().expect("bool"), "{dir}/{name}");
                }
                "aggregate" => {
                    let sigs: Vec<[u8; SIGNATURE_LEN]> = input
                        .as_array()
                        .expect("signatures")
                        .iter()
                        .map(|s| hx(s).try_into().expect("96 bytes"))
                        .collect();
                    let got = aggregate(&sigs).ok().map(|a| a.to_vec());
                    if infinity(name) {
                        assert_eq!(got, None, "{dir}/{name}: identity signatures are refused");
                    } else {
                        let want = if output.is_null() {
                            None
                        } else {
                            Some(hx(output))
                        };
                        assert_eq!(got, want, "{dir}/{name}");
                    }
                }
                "deserialization_G1" => {
                    let ok = parse_public_key(&hx(&input["pubkey"])).is_ok();
                    let want = output.as_bool().expect("bool") && !infinity(name);
                    assert_eq!(ok, want, "{dir}/{name}");
                }
                "deserialization_G2" => {
                    let ok = parse_signature(&hx(&input["signature"])).is_ok();
                    let want = output.as_bool().expect("bool") && !infinity(name);
                    assert_eq!(ok, want, "{dir}/{name}");
                }
                other => panic!("unexpected vector dir {other}"),
            }
            n += 1;
        }
        assert_eq!(n, V.len());
        assert!(n >= 85, "all copied vectors ran ({n})");
    }

    /// TOK1B Q6 cost measurement (owner 2026-11-30 05:20Z: 12 s checkpoint steps).
    /// Not a gate: `cargo test --release -p citrate-consensus bls::tests::q6_cost -- --ignored --nocapture`.
    /// Prints per committee size: pubkey aggregation, signature aggregation,
    /// one fast_aggregate_verify (pubkey aggregation + 2 pairings), and one
    /// single-signature verify (the per-vote cost of naive gossip checking).
    #[test]
    #[ignore]
    fn q6_cost() {
        use std::time::Instant;
        let max = 15_000usize;
        let t = Instant::now();
        let keys: Vec<BlsSecretKey> = (0..max)
            .map(|i| {
                let mut seed = [0u8; 32];
                seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
                BlsSecretKey::from_seed(&seed).expect("seed")
            })
            .collect();
        // Test-only: build the PoP-verified type directly (PoP cost measured once below).
        let pks: Vec<PopVerifiedKey> = keys
            .iter()
            .map(|k| PopVerifiedKey {
                bytes: k.public_key(),
                key: k.0.sk_to_pk(),
            })
            .collect();
        let sigs: Vec<[u8; SIGNATURE_LEN]> = keys.iter().map(|k| k.sign(MSG)).collect();
        println!("setup {} keys + sigs: {:?}", max, t.elapsed());
        let k0 = keys.first().expect("key");
        let t = Instant::now();
        for _ in 0..20 {
            verify_possession(&k0.public_key(), &k0.prove_possession()).expect("pop");
        }
        println!("pop verify (incl. prove): {:?} each", t.elapsed() / 20);
        let one = pks.first().expect("pk");
        let s0 = sigs.first().expect("sig");
        let t = Instant::now();
        for _ in 0..50 {
            verify_aggregate(MSG, &[one], s0).expect("single");
        }
        println!("single verify: {:?} each", t.elapsed() / 50);
        for n in [10_000usize, 11_000, 15_000] {
            let ss: Vec<[u8; SIGNATURE_LEN]> = sigs.iter().take(n).copied().collect();
            let t = Instant::now();
            let agg = aggregate(&ss).expect("aggregate");
            let t_sig = t.elapsed();
            let signers: Vec<&PopVerifiedKey> = pks.iter().take(n).collect();
            let blst_pks: Vec<&BlstPublicKey> = signers.iter().map(|k| &k.key).collect();
            let t = Instant::now();
            blst::min_pk::AggregatePublicKey::aggregate(&blst_pks, false).expect("pk agg");
            let t_pk = t.elapsed();
            let t = Instant::now();
            verify_aggregate(MSG, &signers, &agg).expect("verify");
            let t_ver = t.elapsed();
            let committee: Vec<(PopVerifiedKey, u128)> =
                pks.iter().take(n).map(|k| (k.clone(), 1u128)).collect();
            let bitmap = vec![0xffu8; bitmap_len(n)];
            let mut bm = bitmap.clone();
            let rem = n % 8;
            if rem != 0 {
                if let Some(last) = bm.last_mut() {
                    *last = (1u8 << rem) - 1;
                }
            }
            let t = Instant::now();
            let w = verify_certificate(MSG, &committee, &bm, &agg, 0).expect("cert");
            let t_cert = t.elapsed();
            assert_eq!(w, n as u128);
            println!(
                "n={n}: sig agg {t_sig:?} (parse+group-check each), pk agg {t_pk:?}, fast_aggregate_verify {t_ver:?}, verify_certificate {t_cert:?}, bitmap {} B, sig 96 B",
                bitmap_len(n)
            );
        }
    }
}
