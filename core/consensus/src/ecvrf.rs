// citrate/core/consensus/src/ecvrf.rs
//
// WP-S.2: ECVRF-P256-SHA256-TAI implementation per RFC 9381.
// Provides verifiable random function using NIST P-256 curve.

use hmac::{Hmac, Mac};
use p256::elliptic_curve::ops::ReduceNonZero;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::PrimeField;
use p256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Create an HMAC-SHA256 instance from the given key.
///
/// HMAC-SHA256 accepts any key length, so `new_from_slice` is infallible for
/// a well-formed byte slice.  We surface this as a helper to avoid `.expect()`
/// in hot paths while keeping the code readable.
#[inline]
// INVARIANT: HMAC (RFC 2104) accepts a key of any length; `new_from_slice` only
// errors for fixed-key-length MACs. Pinned by test_ecvrf_prove_verify.
#[allow(clippy::unreachable)]
fn hmac_sha256(key: &[u8]) -> HmacSha256 {
    HmacSha256::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC-SHA256 accepts any key length"))
}

/// ECVRF suite string for P256-SHA256-TAI (RFC 9381 Section 5.5).
const SUITE_STRING: u8 = 0x01;

/// Challenge length in bytes (n = 128 bits / 8).
const C_LEN: usize = 16;

/// Proof: pk_p256(33) || Gamma(33) || c(16) || s(32) = 114 bytes.
/// The P-256 public key is included so the verifier can verify without
/// needing the prover's secret key material.
const PROOF_LEN: usize = 114;

/// ECVRF proof structure.
#[derive(Debug, Clone)]
pub struct EcvrfProof {
    /// P-256 public key of the prover (for verification).
    pub pk_p256: Vec<u8>,
    pub gamma: AffinePoint,
    pub c: [u8; C_LEN],
    pub s: Scalar,
}

impl EcvrfProof {
    /// Encode proof as 114 bytes: pk_p256(33) || Gamma(33) || c(16) || s(32).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(PROOF_LEN);
        buf.extend_from_slice(&self.pk_p256);
        let gamma_compressed = self.gamma.to_encoded_point(true);
        buf.extend_from_slice(gamma_compressed.as_bytes());
        buf.extend_from_slice(&self.c);
        buf.extend_from_slice(&self.s.to_bytes());
        buf
    }

    /// Decode proof from 114 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EcvrfError> {
        if bytes.len() != PROOF_LEN {
            return Err(EcvrfError::InvalidProofLength(bytes.len()));
        }

        // Length is exactly PROOF_LEN (checked above), so each split succeeds;
        // split_at_checked keeps that proof in the types instead of in indexing.
        let bad_len = || EcvrfError::InvalidProofLength(bytes.len());
        let (pk_part, rest) = bytes.split_at_checked(33).ok_or_else(bad_len)?;
        let (gamma_bytes, rest) = rest.split_at_checked(33).ok_or_else(bad_len)?;
        let (c_bytes, s_bytes) = rest.split_at_checked(16).ok_or_else(bad_len)?;
        let pk_p256 = pk_part.to_vec();

        let gamma = decode_point(gamma_bytes)?;

        let mut c = [0u8; C_LEN];
        c.copy_from_slice(c_bytes);

        let s_field = p256::FieldBytes::from_slice(s_bytes);
        let s_opt: Option<Scalar> = Scalar::from_repr(*s_field).into();
        let s = s_opt.ok_or(EcvrfError::InvalidScalar)?;

        Ok(Self {
            pk_p256,
            gamma,
            c,
            s,
        })
    }

    /// Decode a proof whose curve points are in canonical form (RFC 9381
    /// §5.5 `string_to_point` for P-256): both the key and Gamma must be the
    /// exact SEC1 compressed bytes the point re-encodes to, tag 0x02/0x03.
    /// Any other 33-byte SEC1 form of a point is rejected with
    /// [`EcvrfError::NonCanonicalEncoding`], so one proof has one byte string.
    ///
    /// [`Self::to_bytes`] always emits this form, so every proof made by
    /// [`prove`] decodes here. Consensus applies this decoder from the
    /// `vrf_encoding` activation height; below it, [`Self::from_bytes`].
    pub fn from_bytes_canonical(bytes: &[u8]) -> Result<Self, EcvrfError> {
        let proof = Self::from_bytes(bytes)?;
        let pk = decode_point(&proof.pk_p256)?;
        if !is_canonical_compressed(&pk, &proof.pk_p256) {
            return Err(EcvrfError::NonCanonicalEncoding);
        }
        let gamma_bytes = bytes
            .get(33..66)
            .ok_or(EcvrfError::InvalidProofLength(bytes.len()))?;
        if !is_canonical_compressed(&proof.gamma, gamma_bytes) {
            return Err(EcvrfError::NonCanonicalEncoding);
        }
        Ok(proof)
    }
}

/// Decode a 33-byte SEC1 point. Accepts every form the SEC1 decoder accepts;
/// [`is_canonical_compressed`] narrows that to the one canonical form.
fn decode_point(bytes: &[u8]) -> Result<AffinePoint, EcvrfError> {
    let encoded = EncodedPoint::from_bytes(bytes).map_err(|_| EcvrfError::InvalidPoint)?;
    let point: Option<AffinePoint> = AffinePoint::from_encoded_point(&encoded).into();
    point.ok_or(EcvrfError::InvalidPoint)
}

/// Whether `bytes` are exactly the SEC1 compressed encoding of `point`.
fn is_canonical_compressed(point: &AffinePoint, bytes: &[u8]) -> bool {
    point.to_encoded_point(true).as_bytes() == bytes
}

/// ECVRF errors.
#[derive(Debug, thiserror::Error)]
pub enum EcvrfError {
    #[error("invalid proof length: {0}")]
    InvalidProofLength(usize),

    #[error("invalid elliptic curve point")]
    InvalidPoint,

    #[error("invalid scalar value")]
    InvalidScalar,

    #[error("hash to curve failed")]
    HashToCurveFailed,

    #[error("invalid secret key")]
    InvalidSecretKey,

    #[error("curve point not in canonical compressed form")]
    NonCanonicalEncoding,
}

/// Derive a P-256 scalar from 32 bytes of key material.
/// Reduces mod n (the curve order) to ensure validity.
fn secret_to_scalar(secret: &[u8; 32]) -> Scalar {
    // Hash the secret to get uniform bytes, then reduce mod n.
    let mut hasher = Sha256::new();
    hasher.update(b"ECVRF-P256-KEY-DERIVATION");
    hasher.update(secret);
    let hash = hasher.finalize();
    let field_bytes = p256::FieldBytes::from_slice(&hash);
    // reduce_nonzero_bytes: reduce mod n and ensure non-zero
    Scalar::reduce_nonzero_bytes(field_bytes)
}

/// Derive the P-256 public key (point) from a scalar.
fn scalar_to_pubkey_point(sk: &Scalar) -> ProjectivePoint {
    ProjectivePoint::GENERATOR * sk
}

/// RFC 9381 Section 5.4.1.1: ECVRF_hash_to_try_and_increment.
/// Hash alpha to a curve point using try-and-increment.
fn hash_to_try_and_increment(pk_bytes: &[u8], alpha: &[u8]) -> Result<ProjectivePoint, EcvrfError> {
    for ctr in 0u8..=255 {
        let mut hasher = Sha256::new();
        hasher.update([SUITE_STRING]);
        hasher.update([0x01]); // hash_to_curve flag
        hasher.update(pk_bytes);
        hasher.update(alpha);
        hasher.update([ctr]);
        hasher.update([0x00]); // trailing zero per RFC
        let hash_result = hasher.finalize();

        // Try to decompress as a point with 0x02 prefix (even y)
        let mut compressed = [0u8; 33];
        compressed[0] = 0x02;
        compressed[1..33].copy_from_slice(&hash_result);

        let encoded = match EncodedPoint::from_bytes(compressed) {
            Ok(ep) => ep,
            Err(_) => continue,
        };

        let point_opt: Option<AffinePoint> = AffinePoint::from_encoded_point(&encoded).into();
        if let Some(affine) = point_opt {
            return Ok(ProjectivePoint::from(affine));
        }
    }

    Err(EcvrfError::HashToCurveFailed)
}

/// RFC 9381 Section 5.4.3: ECVRF_hash_points.
/// Hashes a sequence of curve points to produce a challenge scalar (first C_LEN bytes).
fn hash_points(points: &[ProjectivePoint]) -> [u8; C_LEN] {
    let mut hasher = Sha256::new();
    hasher.update([SUITE_STRING]);
    hasher.update([0x02]); // hash_points flag
    for p in points {
        let affine = p.to_affine();
        let encoded = affine.to_encoded_point(true);
        hasher.update(encoded.as_bytes());
    }
    hasher.update([0x00]); // trailing zero per RFC
    let hash = hasher.finalize();

    // SHA-256 output is 32 bytes >= C_LEN (16).
    hash.first_chunk::<C_LEN>().copied().unwrap_or([0u8; C_LEN])
}

/// Convert a C_LEN-byte challenge to a Scalar.
fn challenge_to_scalar(c: &[u8; C_LEN]) -> Scalar {
    let mut padded = [0u8; 32];
    // Place c in the least significant bytes (big-endian)
    padded[32 - C_LEN..].copy_from_slice(c);
    let field_bytes = p256::FieldBytes::from_slice(&padded);
    let opt: Option<Scalar> = Scalar::from_repr(*field_bytes).into();
    // RM-B1 / WP-B5.6 (audit L-03): pre-fix used `unwrap_or(Scalar::ZERO)`
    // here. The fallback to zero scalar in the verification equation
    // `c * pk` produces the identity element — a forger-passes case
    // if reachable. `c` is C_LEN = 16 bytes which is always < curve
    // order (P-256 order is ~256 bits), so `from_repr` ALWAYS
    // succeeds. `.expect()` documents the invariant and panics
    // loudly if a future C_LEN bump invalidates it.
    // INVARIANT: c is C_LEN = 16 bytes < the P-256 group order, so from_repr always
    // succeeds; a zero-scalar fallback would be a forger-passes bug, so fail loud.
    // Pinned by test_ecvrf_prove_verify and test_ecvrf_tampered_proof_fails.
    #[allow(clippy::expect_used)]
    let c = opt.expect("c is C_LEN bytes (≤ 16); always fits in P-256 scalar field");
    c
}

/// RFC 6979-style deterministic nonce generation using HMAC-DRBG.
///
/// M-05: HMAC-DRBG state `(k, v)` and the secret-key bytes are wrapped in
/// `Zeroizing<>` so the buffers are erased when this function returns.
/// The returned `Scalar` is owned by the caller, who is responsible for
/// dropping it under `Zeroizing` (p256's `Scalar` implements `Zeroize`
/// via the `zeroize` feature flag, so a stack drop also wipes).
fn nonce_generation(sk: &Scalar, h_point: &ProjectivePoint) -> Scalar {
    // sk_bytes mirrors the secret scalar; wipe on scope exit.
    let sk_bytes: Zeroizing<p256::FieldBytes> = Zeroizing::new(sk.to_bytes());
    let h_encoded = h_point.to_affine().to_encoded_point(true);
    let h_bytes = h_encoded.as_bytes();

    // HMAC-DRBG state `(k, v)` per RFC 6979 §3.2 — both wiped on drop.
    let mut v: Zeroizing<[u8; 32]> = Zeroizing::new([0x01u8; 32]);
    let mut k: Zeroizing<[u8; 32]> = Zeroizing::new([0x00u8; 32]);

    // Step D
    let mut mac = hmac_sha256(k.as_ref());
    mac.update(v.as_ref());
    mac.update(&[0x00]);
    mac.update(sk_bytes.as_ref());
    mac.update(h_bytes);
    *k = mac.finalize().into_bytes().into();

    // Step E
    let mut mac = hmac_sha256(k.as_ref());
    mac.update(v.as_ref());
    *v = mac.finalize().into_bytes().into();

    // Step F
    let mut mac = hmac_sha256(k.as_ref());
    mac.update(v.as_ref());
    mac.update(&[0x01]);
    mac.update(sk_bytes.as_ref());
    mac.update(h_bytes);
    *k = mac.finalize().into_bytes().into();

    // Step G
    let mut mac = hmac_sha256(k.as_ref());
    mac.update(v.as_ref());
    *v = mac.finalize().into_bytes().into();

    // Step H: generate candidates until we get a valid scalar
    loop {
        let mut mac = hmac_sha256(k.as_ref());
        mac.update(v.as_ref());
        *v = mac.finalize().into_bytes().into();

        let field_bytes = p256::FieldBytes::from_slice(v.as_ref());
        let opt: Option<Scalar> = Scalar::from_repr(*field_bytes).into();
        if let Some(scalar) = opt {
            if scalar != Scalar::ZERO {
                return scalar;
            }
        }

        // Update k, v for next iteration
        let mut mac = hmac_sha256(k.as_ref());
        mac.update(v.as_ref());
        mac.update(&[0x00]);
        *k = mac.finalize().into_bytes().into();

        let mut mac = hmac_sha256(k.as_ref());
        mac.update(v.as_ref());
        *v = mac.finalize().into_bytes().into();
    }
}

/// RFC 9381 Section 5.2: ECVRF_proof_to_hash.
/// Converts Gamma to a 32-byte VRF output (beta string).
pub fn proof_to_hash(gamma: &AffinePoint) -> [u8; 32] {
    // For P-256, cofactor h=1, so cofactor_mult is identity
    let encoded = gamma.to_encoded_point(true);
    let mut hasher = Sha256::new();
    hasher.update([SUITE_STRING]);
    hasher.update([0x03]); // proof_to_hash flag
    hasher.update(encoded.as_bytes());
    hasher.update([0x00]); // trailing zero per RFC
    hasher.finalize().into()
}

/// RFC 9381 Section 5.1: ECVRF_prove.
///
/// Generates an ECVRF proof and output for the given secret key and alpha string.
/// The `secret` is 32 bytes of key material (e.g., the node's ed25519 private key bytes),
/// which is deterministically derived to a P-256 scalar.
///
/// **Caller contract (M-05)**: the `secret` slice is borrowed; callers
/// MUST hold their copy in a `Zeroizing<[u8; 32]>` (or equivalent) so
/// the bytes are erased when their owner is dropped. This function
/// wraps the *derived* `Scalar` and the nonce locally, but cannot
/// reach back into the caller's buffer.
pub fn prove(secret: &[u8; 32], alpha: &[u8]) -> Result<(EcvrfProof, [u8; 32]), EcvrfError> {
    // M-05: the derived scalar is the actual signing material. p256's
    // Scalar implements Zeroize via the `zeroize` feature; wrapping in
    // Zeroizing<Scalar> is a belt-and-suspenders that also forces drop
    // ordering.
    let sk: Zeroizing<Scalar> = Zeroizing::new(secret_to_scalar(secret));
    let pk_point = scalar_to_pubkey_point(&sk);
    let pk_affine = pk_point.to_affine();
    let pk_encoded = pk_affine.to_encoded_point(true);
    let pk_bytes = pk_encoded.as_bytes();

    // Step 1: Hash to curve
    let h = hash_to_try_and_increment(pk_bytes, alpha)?;

    // Step 2: Gamma = sk * H
    let gamma_proj = h * *sk;
    let gamma = gamma_proj.to_affine();

    // Step 3: Nonce k — derived from sk, also a secret. Wrap.
    let k: Zeroizing<Scalar> = Zeroizing::new(nonce_generation(&sk, &h));

    // Step 4: U = k * B (generator)
    let u = ProjectivePoint::GENERATOR * *k;

    // Step 5: V = k * H
    let v = h * *k;

    // Step 6: Challenge c = hash_points(H, Gamma, U, V) — public.
    let c = hash_points(&[h, gamma_proj, u, v]);

    // Step 7: s = (k + c * sk) mod q — published in the proof, not secret.
    let c_scalar = challenge_to_scalar(&c);
    let s = *k + c_scalar * *sk;

    // Step 8: beta = proof_to_hash(Gamma)
    let beta = proof_to_hash(&gamma);

    Ok((
        EcvrfProof {
            pk_p256: pk_bytes.to_vec(),
            gamma,
            c,
            s,
        },
        beta,
    ))
}

/// RFC 9381 Section 5.3: ECVRF_verify.
///
/// Verifies an ECVRF proof and returns the VRF output (beta) if valid.
/// Uses the P-256 public key embedded in the proof.
pub fn verify(alpha: &[u8], proof: &EcvrfProof) -> Result<[u8; 32], EcvrfError> {
    let pk_bytes_33 = &proof.pk_p256;

    // Decode public key
    let pk_proj = ProjectivePoint::from(decode_point(pk_bytes_33)?);

    // Step 1: Hash to curve
    let h = hash_to_try_and_increment(pk_bytes_33, alpha)?;

    let gamma_proj = ProjectivePoint::from(proof.gamma);
    let c_scalar = challenge_to_scalar(&proof.c);

    // Step 2: U = s * B - c * Y (where Y = pk)
    let s_b: ProjectivePoint = ProjectivePoint::GENERATOR * proof.s;
    let c_y: ProjectivePoint = pk_proj * c_scalar;
    let u = s_b - c_y;

    // Step 3: V = s * H - c * Gamma
    let s_h: ProjectivePoint = h * proof.s;
    let c_gamma: ProjectivePoint = gamma_proj * c_scalar;
    let v = s_h - c_gamma;

    // Step 4: c' = hash_points(H, Gamma, U, V)
    let c_prime = hash_points(&[h, gamma_proj, u, v]);

    // Step 5: Check c == c'
    if proof.c != c_prime {
        return Err(EcvrfError::InvalidPoint); // proof failed verification
    }

    // Return beta = proof_to_hash(Gamma)
    Ok(proof_to_hash(&proof.gamma))
}

/// Derive the compressed P-256 public key bytes (33 bytes) from a 32-byte secret.
/// This is the public key that peers need for verification.
pub fn derive_public_key(secret: &[u8; 32]) -> Vec<u8> {
    let sk = secret_to_scalar(secret);
    let pk = scalar_to_pubkey_point(&sk).to_affine();
    pk.to_encoded_point(true).as_bytes().to_vec()
}

// ─────────────────────────────────────────────────────────────────────────────
// RFC 9381 ECVRF-P256-SHA256-TAI (suite_string 0x01), the TOK1B block VRF.
//
// Used ONLY on a TOK1B genesis (`crate::tok1b_hardening`). The functions above are the
// pre-TOK1B construction and stay byte-for-byte as they were, so every existing genesis
// judges its blocks exactly as before.
//
// Differences from the construction above (both make that one non-conformant):
//   * the challenge hashes FIVE points, the public key Y first (RFC 9381 §5.4.3 and
//     §5.1 step 6); the construction above omits Y;
//   * the nonce is RFC 6979 §3.2 with m = h_string, so the DRBG takes
//     bits2octets(SHA-256(h_string)), not h_string itself (§5.4.2.1).
// And the proof does not carry a key: pi = Gamma(33) || c(16) || s(32), 81 bytes. The
// verifier is given the key (on a TOK1B genesis: the VRF key bound to the proposer in the
// validator registry), so a proposer cannot pick a fresh key per slot and grind outputs.
//
// Key generation is outside RFC 9381: the node's VRF secret scalar is
// `secret_to_scalar(seed)` (the same derivation as above), and its bound public key is
// `derive_public_key(seed)`. From x onwards everything is RFC 9381 (SK = x for this suite).
// Conformance is pinned by the RFC 9381 Appendix B.1 vectors (Examples 10, 11, 12).
// ─────────────────────────────────────────────────────────────────────────────

/// RFC 9381 proof length for ECVRF-P256-SHA256-TAI: ptLen + cLen + qLen = 33 + 16 + 32.
pub const RFC9381_PROOF_LEN: usize = 81;

/// An RFC 9381 proof (Gamma, c, s). No key inside.
#[derive(Debug, Clone)]
pub struct Rfc9381Proof {
    pub gamma: AffinePoint,
    pub c: [u8; C_LEN],
    pub s: Scalar,
}

impl Rfc9381Proof {
    /// pi_string = point_to_string(Gamma) || int_to_string(c, 16) || int_to_string(s, 32).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(RFC9381_PROOF_LEN);
        buf.extend_from_slice(self.gamma.to_encoded_point(true).as_bytes());
        buf.extend_from_slice(&self.c);
        buf.extend_from_slice(&self.s.to_bytes());
        buf
    }

    /// ECVRF_decode_proof (RFC 9381 §5.4.4): exact length, Gamma a canonical compressed
    /// point, s < q.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EcvrfError> {
        if bytes.len() != RFC9381_PROOF_LEN {
            return Err(EcvrfError::InvalidProofLength(bytes.len()));
        }
        let bad_len = || EcvrfError::InvalidProofLength(bytes.len());
        let (gamma_bytes, rest) = bytes.split_at_checked(33).ok_or_else(bad_len)?;
        let (c_bytes, s_bytes) = rest.split_at_checked(C_LEN).ok_or_else(bad_len)?;
        let gamma = string_to_point(gamma_bytes)?;
        let mut c = [0u8; C_LEN];
        c.copy_from_slice(c_bytes);
        let s_opt: Option<Scalar> =
            Scalar::from_repr(*p256::FieldBytes::from_slice(s_bytes)).into();
        let s = s_opt.ok_or(EcvrfError::InvalidScalar)?;
        Ok(Self { gamma, c, s })
    }
}

/// RFC 9381 §5.5 string_to_point for P-256, canonical: the exact SEC1 compressed bytes.
fn string_to_point(bytes: &[u8]) -> Result<AffinePoint, EcvrfError> {
    let point = decode_point(bytes)?;
    if !is_canonical_compressed(&point, bytes) {
        return Err(EcvrfError::NonCanonicalEncoding);
    }
    Ok(point)
}

/// The 33-byte SEC1 compressed key for an affine key given as big-endian (x, y), the form
/// ValidatorRegistryV2 stores (`vrfX`, `vrfY`). `Err` if (x, y) is not on P-256.
pub fn compress_affine_key(x: &[u8; 32], y: &[u8; 32]) -> Result<[u8; 33], EcvrfError> {
    let encoded = EncodedPoint::from_affine_coordinates(x.into(), y.into(), false);
    let point = decode_point(encoded.as_bytes())?;
    let mut out = [0u8; 33];
    out.copy_from_slice(point.to_encoded_point(true).as_bytes());
    Ok(out)
}

/// RFC 6979 §3.2 nonce with m = h_string, x = the VRF secret scalar (RFC 9381 §5.4.2.1).
///
/// qlen = hlen = 256 for P-256 with SHA-256, so bits2int(h1) is h1 read big-endian and
/// bits2octets(h1) is that integer reduced mod q, as 32 bytes.
fn nonce_rfc6979(x: &Scalar, h_string: &[u8]) -> Scalar {
    use p256::elliptic_curve::ops::Reduce;
    let h1 = Sha256::digest(h_string);
    let h1_octets =
        <Scalar as Reduce<p256::U256>>::reduce_bytes(p256::FieldBytes::from_slice(&h1)).to_bytes();
    let x_octets: Zeroizing<p256::FieldBytes> = Zeroizing::new(x.to_bytes());

    // RFC 6979 §3.2 steps b-g. (K, V) wiped on drop.
    let mut v: Zeroizing<[u8; 32]> = Zeroizing::new([0x01u8; 32]);
    let mut k: Zeroizing<[u8; 32]> = Zeroizing::new([0x00u8; 32]);
    for sep in [0x00u8, 0x01] {
        let mut mac = hmac_sha256(k.as_ref());
        mac.update(v.as_ref());
        mac.update(&[sep]);
        mac.update(x_octets.as_ref());
        mac.update(&h1_octets);
        *k = mac.finalize().into_bytes().into();
        let mut mac = hmac_sha256(k.as_ref());
        mac.update(v.as_ref());
        *v = mac.finalize().into_bytes().into();
    }
    // Step h: qlen = 256 = one HMAC block per candidate; accept 1 <= k < q.
    loop {
        let mut mac = hmac_sha256(k.as_ref());
        mac.update(v.as_ref());
        *v = mac.finalize().into_bytes().into();
        let candidate: Option<Scalar> =
            Scalar::from_repr(*p256::FieldBytes::from_slice(v.as_ref())).into();
        if let Some(nonce) = candidate.filter(|c| *c != Scalar::ZERO) {
            return nonce;
        }
        let mut mac = hmac_sha256(k.as_ref());
        mac.update(v.as_ref());
        mac.update(&[0x00]);
        *k = mac.finalize().into_bytes().into();
        let mut mac = hmac_sha256(k.as_ref());
        mac.update(v.as_ref());
        *v = mac.finalize().into_bytes().into();
    }
}

/// ECVRF_prove (RFC 9381 §5.1) with the secret scalar x.
pub fn prove_rfc9381(x: &Scalar, alpha: &[u8]) -> Result<(Rfc9381Proof, [u8; 32]), EcvrfError> {
    if *x == Scalar::ZERO {
        return Err(EcvrfError::InvalidSecretKey);
    }
    let y = scalar_to_pubkey_point(x);
    let pk_string = y.to_affine().to_encoded_point(true);
    let h = hash_to_try_and_increment(pk_string.as_bytes(), alpha)?;
    let h_string = h.to_affine().to_encoded_point(true);
    let gamma = h * x;
    let k: Zeroizing<Scalar> = Zeroizing::new(nonce_rfc6979(x, h_string.as_bytes()));
    // ECVRF_challenge_generation(Y, H, Gamma, k*B, k*H) (RFC 9381 §5.1 step 6).
    let c = hash_points(&[y, h, gamma, ProjectivePoint::GENERATOR * *k, h * *k]);
    let s = *k + challenge_to_scalar(&c) * x;
    let gamma = gamma.to_affine();
    let beta = proof_to_hash(&gamma);
    Ok((Rfc9381Proof { gamma, c, s }, beta))
}

/// [`prove_rfc9381`] for the node's VRF key derived from its 32-byte seed. The matching
/// public key (the one bound in the registry) is [`derive_public_key`]`(seed)`.
pub fn prove_rfc9381_from_seed(
    seed: &[u8; 32],
    alpha: &[u8],
) -> Result<(Rfc9381Proof, [u8; 32]), EcvrfError> {
    let x: Zeroizing<Scalar> = Zeroizing::new(secret_to_scalar(seed));
    prove_rfc9381(&x, alpha)
}

/// ECVRF_verify (RFC 9381 §5.3) with validate_key = TRUE. `pk_string` is the verifier's
/// key (never one taken from the proof). Returns beta on VALID.
pub fn verify_rfc9381(pk_string: &[u8], alpha: &[u8], pi: &[u8]) -> Result<[u8; 32], EcvrfError> {
    let y = ProjectivePoint::from(string_to_point(pk_string)?);
    // ECVRF_validate_key: cofactor 1, so Y must not be the identity.
    if y == ProjectivePoint::IDENTITY {
        return Err(EcvrfError::InvalidPoint);
    }
    let proof = Rfc9381Proof::from_bytes(pi)?;
    let h = hash_to_try_and_increment(pk_string, alpha)?;
    let gamma = ProjectivePoint::from(proof.gamma);
    let c = challenge_to_scalar(&proof.c);
    let u = ProjectivePoint::GENERATOR * proof.s - y * c;
    let v = h * proof.s - gamma * c;
    // c' = ECVRF_challenge_generation(Y, H, Gamma, U, V) (RFC 9381 §5.3 step 10).
    if hash_points(&[y, h, gamma, u, v]) != proof.c {
        return Err(EcvrfError::InvalidPoint);
    }
    Ok(proof_to_hash(&proof.gamma))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Prove over an explicit key byte string (the prover's steps with the
    /// key encoding chosen by the caller), for decoder tests.
    fn prove_with_key_bytes(secret: &[u8; 32], pk_bytes: &[u8], alpha: &[u8]) -> EcvrfProof {
        let sk = secret_to_scalar(secret);
        let h = hash_to_try_and_increment(pk_bytes, alpha).expect("hash to curve");
        let gamma = h * sk;
        let k = nonce_generation(&sk, &h);
        let c = hash_points(&[h, gamma, ProjectivePoint::GENERATOR * k, h * k]);
        let s = k + challenge_to_scalar(&c) * sk;
        EcvrfProof {
            pk_p256: pk_bytes.to_vec(),
            gamma: gamma.to_affine(),
            c,
            s,
        }
    }

    /// The key carried in the proof is part of the hashed input, so a second
    /// byte string for the same key yields a second, different VRF output
    /// for one (key, alpha). The canonical decoder admits one key encoding.
    #[test]
    fn canonical_decoder_refuses_a_compact_key_encoding() {
        let alpha = b"key encoding";
        for i in 0u8..=255 {
            let secret = [i; 32];
            let canonical = derive_public_key(&secret);
            let mut compact = canonical.clone();
            compact[0] = 0x05;
            let same_point = decode_point(&compact)
                .ok()
                .zip(decode_point(&canonical).ok())
                .is_some_and(|(a, b)| a == b);
            if !same_point {
                continue;
            }
            let honest = prove_with_key_bytes(&secret, &canonical, alpha);
            let twin = prove_with_key_bytes(&secret, &compact, alpha);
            let beta_honest = verify(alpha, &honest).expect("honest verifies");
            let decoded_twin = EcvrfProof::from_bytes(&twin.to_bytes()).expect("lenient decode");
            let beta_twin = verify(alpha, &decoded_twin).expect("previous decoder accepts");
            assert_ne!(beta_honest, beta_twin, "two outputs for one key and alpha");

            assert!(EcvrfProof::from_bytes_canonical(&honest.to_bytes()).is_ok());
            assert!(matches!(
                EcvrfProof::from_bytes_canonical(&twin.to_bytes()),
                Err(EcvrfError::NonCanonicalEncoding)
            ));
            return;
        }
        panic!("no secret in 0..=255 gave a compact key twin");
    }

    /// Point decode sites in the non-test part of `src` that are not one of
    /// the allowed helpers. Every point taken from proof bytes must go
    /// through `decode_point` so the canonical check covers it.
    fn point_decode_sites_outside_helpers(src: &str) -> Vec<String> {
        const ALLOWED: [&str; 2] = ["decode_point", "hash_to_try_and_increment"];
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let mut current_fn = String::new();
        let mut out = Vec::new();
        for line in prod.lines() {
            let t = line.trim_start();
            if t.starts_with("//") {
                continue;
            }
            if let Some(rest) = t.strip_prefix("pub fn ").or_else(|| t.strip_prefix("fn ")) {
                current_fn = rest.split('(').next().unwrap_or("").to_string();
            }
            if t.contains("from_encoded_point(") && !ALLOWED.contains(&current_fn.as_str()) {
                out.push(format!("{current_fn}: {t}"));
            }
        }
        out
    }

    /// Tripwire: no curve point is decoded outside the shared helper.
    #[test]
    fn point_decoding_goes_through_the_shared_helper() {
        let sites = point_decode_sites_outside_helpers(include_str!("ecvrf.rs"));
        assert!(sites.is_empty(), "inline point decode: {sites:?}");
    }

    /// Negative control: the scan flags an inline decode inside a decoder.
    #[test]
    fn point_decode_scan_flags_an_inline_decode() {
        let inline = "impl EcvrfProof {\n    pub fn from_bytes(bytes: &[u8]) -> R {\n        \
                      let p = AffinePoint::from_encoded_point(&e);\n    }\n}\n";
        assert_eq!(point_decode_sites_outside_helpers(inline).len(), 1);
        let helper =
            "fn decode_point(b: &[u8]) -> R {\n    AffinePoint::from_encoded_point(&e)\n}\n";
        assert!(point_decode_sites_outside_helpers(helper).is_empty());
    }

    /// Soundness: a proof for a key must be impossible to build WITHOUT its secret.
    ///
    /// Forgery attempt: take a victim's public key, pick an arbitrary Gamma (which
    /// fixes the VRF output), a random nonce k, and set s = k, U = k*B, V = k*H,
    /// c = H(H, Gamma, U, V). Verification computes U' = s*B - c*Y and
    /// V' = s*H - c*Gamma, which differ from U, V for any non-zero c, so the
    /// recomputed challenge mismatches and the proof is rejected. If the challenge
    /// scalar ever collapsed to zero (a `from_repr` fallback, a truncation bug),
    /// the c*Y / c*Gamma terms would vanish and this forgery would VERIFY: anyone
    /// could claim any VRF output for any validator. This test pins that.
    #[test]
    fn panic_s1_forged_proof_without_secret_is_rejected() {
        let victim_pk = derive_public_key(&[42u8; 32]);
        let alpha = b"slot 1234";
        let h = hash_to_try_and_increment(&victim_pk, alpha).expect("hash to curve");
        let k = secret_to_scalar(&[7u8; 32]); // attacker-chosen nonce
        let gamma = scalar_to_pubkey_point(&secret_to_scalar(&[9u8; 32])); // attacker-chosen output
        let u = ProjectivePoint::GENERATOR * k;
        let v = h * k;
        let c = hash_points(&[h, gamma, u, v]);
        let forged = EcvrfProof {
            pk_p256: victim_pk,
            gamma: gamma.to_affine(),
            c,
            s: k,
        };
        assert!(
            verify(alpha, &forged).is_err(),
            "a proof built without the secret key must not verify"
        );
    }

    #[test]
    fn panic_s1_challenge_scalar_is_never_zero_for_a_real_proof() {
        let (proof, _) = prove(&[42u8; 32], b"alpha").expect("prove");
        assert_ne!(challenge_to_scalar(&proof.c), Scalar::ZERO);
    }

    #[test]
    fn panic_s1_proof_decode_rejects_every_wrong_length() {
        for len in [0usize, 1, 32, 33, 66, 82, 113, 115, 228] {
            assert!(
                matches!(EcvrfProof::from_bytes(&vec![0u8; len]), Err(EcvrfError::InvalidProofLength(l)) if l == len),
                "len {len}"
            );
        }
    }

    /// Generate proof, verify succeeds.
    #[test]
    fn test_ecvrf_prove_verify() {
        let secret = [42u8; 32];
        let alpha = b"test alpha string";

        let (proof, beta) = prove(&secret, alpha).expect("prove should succeed");

        let verified_beta = verify(alpha, &proof).expect("verify should succeed");

        assert_eq!(beta, verified_beta);
    }

    /// Tampered proof fails verification.
    #[test]
    fn test_ecvrf_tampered_proof_fails() {
        let secret = [42u8; 32];
        let alpha = b"test alpha string";

        let (mut proof, _) = prove(&secret, alpha).unwrap();

        // Tamper with the challenge
        proof.c[0] ^= 0xFF;

        assert!(verify(alpha, &proof).is_err());
    }

    /// Wrong public key fails verification.
    #[test]
    fn test_ecvrf_wrong_pubkey_fails() {
        let secret = [42u8; 32];
        let wrong_secret = [99u8; 32];
        let alpha = b"test alpha string";

        let (mut proof, _) = prove(&secret, alpha).unwrap();

        // Replace pk_p256 with a different key's public key
        proof.pk_p256 = derive_public_key(&wrong_secret);

        assert!(verify(alpha, &proof).is_err());
    }

    /// Determinism: same (sk, alpha) → same (proof, output).
    #[test]
    fn test_ecvrf_determinism() {
        let secret = [42u8; 32];
        let alpha = b"determinism test";

        let (proof1, beta1) = prove(&secret, alpha).unwrap();
        let (proof2, beta2) = prove(&secret, alpha).unwrap();

        assert_eq!(beta1, beta2);
        assert_eq!(proof1.c, proof2.c);
        assert_eq!(proof1.s, proof2.s);
        assert_eq!(proof1.to_bytes(), proof2.to_bytes());
    }

    /// Proof serialization round-trip.
    #[test]
    fn test_ecvrf_proof_serialization() {
        let secret = [42u8; 32];
        let alpha = b"serialization test";

        let (proof, beta) = prove(&secret, alpha).unwrap();

        let bytes = proof.to_bytes();
        assert_eq!(bytes.len(), PROOF_LEN);

        let decoded = EcvrfProof::from_bytes(&bytes).unwrap();

        // Verify decoded proof still validates
        let verified_beta = verify(alpha, &decoded).unwrap();
        assert_eq!(beta, verified_beta);
    }

    /// Different alpha strings produce different outputs.
    #[test]
    fn test_ecvrf_different_alpha_different_output() {
        let secret = [42u8; 32];

        let (_, beta1) = prove(&secret, b"alpha one").unwrap();
        let (_, beta2) = prove(&secret, b"alpha two").unwrap();

        assert_ne!(beta1, beta2);
    }

    /// RFC 9381 Appendix B.1 (ECVRF-P256-SHA256-TAI), Examples 10, 11, 12, verbatim:
    /// (SK = x, PK, alpha, H, k, U, V, pi, beta).
    const RFC9381_B1: [[&str; 9]; 3] = [
        [
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
            "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
            "73616d706c65",
            "0272a877532e9ac193aff4401234266f59900a4a9e3fc3cfc6a4b7e467a15d06d4",
            "0d90591273453d2dc67312d39914e3a93e194ab47a58cd598886897076986f77",
            "02bb6a034f67643c6183c10f8b41dc4babf88bff154b674e377d90bde009c21672",
            "02893ebee7af9a0faa6da810da8a91f9d50e1dc071240c9706726820ff919e8394",
            "035b5c726e8c0e2c488a107c600578ee75cb702343c153cb1eb8dec77f4b5071b4a53f0a46f018bc2c56e58d383f2305e0975972c26feea0eb122fe7893c15af376b33edf7de17c6ea056d4d82de6bc02f",
            "a3ad7b0ef73d8fc6655053ea22f9bede8c743f08bbed3d38821f0e16474b505e",
        ],
        [
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
            "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
            "74657374",
            "02173119b4fff5e6f8afed4868a29fe8920f1b54c2cf89cc7b301d0d473de6b974",
            "5852353a868bdce26938cde1826723e58bf8cb06dd2fed475213ea6f3b12e961",
            "022779a2cafcb65414c4a04a4b4d2adf4c50395f57995e89e6de823250d91bc48e",
            "033b4a14731672e82339f03b45ff6b5b13dee7ada38c9bf1d6f8f61e2ce5921119",
            "034dac60aba508ba0c01aa9be80377ebd7562c4a52d74722e0abae7dc3080ddb56c19e067b15a8a8174905b13617804534214f935b94c2287f797e393eb0816969d864f37625b443f30f1a5a33f2b3c854",
            "a284f94ceec2ff4b3794629da7cbafa49121972671b466cab4ce170aa365f26d",
        ],
        [
            "2ca1411a41b17b24cc8c3b089cfd033f1920202a6c0de8abb97df1498d50d2c8",
            "03596375e6ce57e0f20294fc46bdfcfd19a39f8161b58695b3ec5b3d16427c274d",
            "4578616d706c65207573696e67204543445341206b65792066726f6d20417070656e646978204c2e342e32206f6620414e53492e58392d36322d32303035",
            "0258055c26c4b01d01c00fb57567955f7d39cd6f6e85fd37c58f696cc6b7aa761d",
            "5689e2e08e1110b4dda293ac21667eac6db5de4a46a519c73d533f69be2f4da3",
            "020f465cd0ec74d2e23af0abde4c07e866ae4e5138bded5dd1196b8843f380db84",
            "036cb6f811428fc4904370b86c488f60c280fa5b496d2f34ff8772f60ed24b2d1d",
            "03d03398bf53aa23831d7d1b2937e005fb0062cbefa06796579f2a1fc7e7b8c667d091c00b0f5c3619d10ecea44363b5a599cadc5b2957e223fec62e81f7b4825fc799a771a3d7334b9186bdbee87316b1",
            "90871e06da5caa39a3c61578ebb844de8635e27ac0b13e829997d0d95dd98c19",
        ],
    ];

    fn hx(s: &str) -> Vec<u8> {
        hex::decode(s).expect("vector hex")
    }

    fn x_of(v: &[&str; 9]) -> Scalar {
        let x: Option<Scalar> = Scalar::from_repr(*p256::FieldBytes::from_slice(&hx(v[0]))).into();
        x.expect("RFC SK is a scalar")
    }

    fn enc(p: &ProjectivePoint) -> Vec<u8> {
        p.to_affine().to_encoded_point(true).as_bytes().to_vec()
    }

    /// Encode-to-curve (TAI with salt = PK) and the public key already match the RFC.
    #[test]
    fn rfc9381_b1_public_key_and_encode_to_curve() {
        for v in &RFC9381_B1 {
            let x = x_of(v);
            assert_eq!(enc(&scalar_to_pubkey_point(&x)), hx(v[1]), "PK");
            let h = hash_to_try_and_increment(&hx(v[1]), &hx(v[2])).expect("TAI");
            assert_eq!(enc(&h), hx(v[3]), "H");
        }
    }

    /// The RFC 6979 nonce k, and so U = k*B and V = k*H.
    #[test]
    fn rfc9381_b1_nonce() {
        for v in &RFC9381_B1 {
            let x = x_of(v);
            let k = nonce_rfc6979(&x, &hx(v[3]));
            assert_eq!(hex::encode(k.to_bytes()), v[4], "k");
            let h = ProjectivePoint::from(decode_point(&hx(v[3])).expect("H"));
            assert_eq!(enc(&(ProjectivePoint::GENERATOR * k)), hx(v[5]), "U");
            assert_eq!(enc(&(h * k)), hx(v[6]), "V");
        }
    }

    /// prove gives pi and beta byte-for-byte; verify accepts pi under PK and returns beta.
    #[test]
    fn rfc9381_b1_prove_and_verify() {
        for v in &RFC9381_B1 {
            let x = x_of(v);
            let (proof, beta) = prove_rfc9381(&x, &hx(v[2])).expect("prove");
            assert_eq!(hex::encode(proof.to_bytes()), v[7], "pi");
            assert_eq!(hex::encode(beta), v[8], "beta");
            let verified = verify_rfc9381(&hx(v[1]), &hx(v[2]), &hx(v[7])).expect("verify RFC pi");
            assert_eq!(hex::encode(verified), v[8], "verified beta");
        }
    }

    /// The verifier's key decides: the RFC pi does not verify under another key, for
    /// another alpha, or with any single bit of pi flipped.
    #[test]
    fn rfc9381_verify_rejects_another_key_alpha_or_bit() {
        let v = &RFC9381_B1[0];
        let other_pk = derive_public_key(&[9u8; 32]);
        assert!(verify_rfc9381(&other_pk, &hx(v[2]), &hx(v[7])).is_err());
        assert!(verify_rfc9381(&hx(v[1]), b"other alpha", &hx(v[7])).is_err());
        let pi = hx(v[7]);
        for i in 0..pi.len() * 8 {
            let mut bad = pi.clone();
            bad[i / 8] ^= 1 << (i % 8);
            assert!(
                verify_rfc9381(&hx(v[1]), &hx(v[2]), &bad).is_err(),
                "bit {i}"
            );
        }
    }

    /// A non-canonical key encoding, a wrong-length proof and s >= q are INVALID.
    #[test]
    fn rfc9381_decoding_is_strict() {
        let v = &RFC9381_B1[0];
        let mut pk = hx(v[1]);
        pk[0] = 0x05; // the hybrid-style tag the lenient SEC1 decoder may accept
        assert!(verify_rfc9381(&pk, &hx(v[2]), &hx(v[7])).is_err());
        assert!(verify_rfc9381(&hx(v[1]), &hx(v[2]), &hx(v[7])[..80]).is_err());
        let mut pi = hx(v[7]);
        pi[49..].copy_from_slice(&[0xff; 32]); // s = 2^256 - 1 >= q
        assert!(matches!(
            Rfc9381Proof::from_bytes(&pi),
            Err(EcvrfError::InvalidScalar)
        ));
    }

    /// Seeded keys: prove_rfc9381_from_seed verifies under derive_public_key(seed), the
    /// key the node binds in the registry, and under no other.
    #[test]
    fn rfc9381_seeded_key_round_trip() {
        let seed = [0x42u8; 32];
        let alpha = b"tok1b slot alpha";
        let (proof, beta) = prove_rfc9381_from_seed(&seed, alpha).expect("prove");
        let pi = proof.to_bytes();
        assert_eq!(pi.len(), RFC9381_PROOF_LEN);
        let pk = derive_public_key(&seed);
        assert_eq!(verify_rfc9381(&pk, alpha, &pi).expect("verify"), beta);
        assert!(verify_rfc9381(&derive_public_key(&[0x43; 32]), alpha, &pi).is_err());
    }

    /// The registry's (vrfX, vrfY) form compresses to the same key; off-curve is refused.
    #[test]
    fn compress_affine_key_matches_and_refuses_off_curve() {
        let pk = derive_public_key(&[0x42u8; 32]);
        let point = decode_point(&pk).expect("pk");
        let unc = point.to_encoded_point(false);
        let x: [u8; 32] = unc.x().expect("x").as_slice().try_into().expect("32");
        let y: [u8; 32] = unc.y().expect("y").as_slice().try_into().expect("32");
        assert_eq!(compress_affine_key(&x, &y).expect("on curve").to_vec(), pk);
        let mut y_bad = y;
        y_bad[31] ^= 1;
        assert!(compress_affine_key(&x, &y_bad).is_err());
    }

    // M-05 regression: p256 Scalar must implement Zeroize so that the
    // signing scalars derived inside `prove` actually erase on drop.
    // This is a type-level assertion — a future bump to a p256 version
    // that drops the Zeroize impl breaks compilation.
    #[test]
    fn test_m05_scalar_implements_zeroize() {
        fn assert_impls_zeroize<T: zeroize::Zeroize>(_: &T) {}
        let s = Scalar::ZERO;
        assert_impls_zeroize(&s);
    }

    // M-05 regression: prove() runs end-to-end and produces stable output.
    // Cross-check that wrapping sk and k in Zeroizing<> didn't perturb
    // the determinism guarantee.
    #[test]
    fn test_m05_zeroizing_does_not_perturb_proof_determinism() {
        let secret = [0xABu8; 32];
        let alpha = b"m-05 determinism check";
        let (proof1, beta1) = prove(&secret, alpha).expect("prove");
        let (proof2, beta2) = prove(&secret, alpha).expect("prove repeat");
        assert_eq!(beta1, beta2, "M-05: ECVRF must remain deterministic");
        assert_eq!(
            proof1.s, proof2.s,
            "M-05: signature scalar s must remain deterministic"
        );
    }
}
