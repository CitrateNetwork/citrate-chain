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

/// Bitmap bytes for a committee of `n` members (bit i of byte i/8 = member i).
pub fn bitmap_len(n: usize) -> usize {
    n.div_ceil(8)
}

/// Verify an aggregate checkpoint certificate against a committee (in its
/// selection order, with weights) and return the signed weight. The caller
/// compares it with `checkpoint::quorum_stake` of the committee's total.
///
/// Rejects: a bitmap of the wrong length or with bits beyond the committee
/// (one certificate, one encoding), an empty signer set, a committee listing a
/// key twice (its weight would count twice, INV-C5), and any signature that
/// does not verify for exactly the marked members.
pub fn verify_certificate(
    msg: &[u8],
    committee: &[(PopVerifiedKey, u128)],
    bitmap: &[u8],
    signature: &[u8],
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
        assert_eq!(verify_certificate(MSG, &committee, &bitmap, &agg), Ok(13));
        assert_eq!(
            verify_certificate(MSG, &committee, &bitmap[..1], &agg).err(),
            Some(BlsError::BitmapLength { got: 1, want: 2 })
        );
        assert_eq!(
            verify_certificate(MSG, &committee, &[0b0000_0101, 0b0000_0011], &agg).err(),
            Some(BlsError::BitmapTrailingBits)
        );
        // A bitmap claiming a member who did not sign.
        assert_eq!(
            verify_certificate(MSG, &committee, &[0b0000_0111, 0b0000_0001], &agg).err(),
            Some(BlsError::AggregateMismatch)
        );
        let mut dup = committee.clone();
        if let Some(first) = committee.first() {
            dup.push(first.clone());
        }
        assert_eq!(
            verify_certificate(MSG, &dup, &[0b0000_0101, 0b0000_0001], &agg).err(),
            Some(BlsError::DuplicateCommitteeKey)
        );
        assert_eq!(
            verify_certificate(MSG, &committee, &[0, 0], &agg).err(),
            Some(BlsError::EmptyAggregate)
        );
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
            let w = verify_certificate(MSG, &committee, &bm, &agg).expect("cert");
            let t_cert = t.elapsed();
            assert_eq!(w, n as u128);
            println!(
                "n={n}: sig agg {t_sig:?} (parse+group-check each), pk agg {t_pk:?}, fast_aggregate_verify {t_ver:?}, verify_certificate {t_cert:?}, bitmap {} B, sig 96 B",
                bitmap_len(n)
            );
        }
    }
}
