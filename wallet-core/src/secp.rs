//! secp256k1 secret-key operations on libsecp256k1.
//!
//! Every operation in this module that takes the secret scalar as input
//! (public-key derivation, ECDSA signing, ECDH, BIP32 child tweaks) runs in
//! Bitcoin Core's libsecp256k1 through the `secp256k1` bindings. Upstream
//! documents its secret-dependent code as constant time (no secret-dependent
//! branches or memory access), and the signing context is blinded with fresh
//! OS randomness (`seeded_randomize`) when each thread first uses it.
//!
//! Public-input operations (signature verification, public-key recovery)
//! may stay on `k256`, because they handle no secret.
//!
//! ## Output equivalence
//!
//! Signing is deterministic: RFC 6979 nonces (HMAC-SHA256, no extra data)
//! with low-`s` normalization. That is the same nonce derivation and
//! normalization `k256` used, so a given key and 32-byte prehash produce the
//! same `(r, s, recovery_id)` bytes as before. The differential tests below
//! pin this against `k256` (a dev-dependency only).
//!
//! ## Zeroization
//!
//! [`Secp256k1Key`] is not `Copy`. Its `Drop` erases the scalar
//! (`SecretKey::non_secure_erase`, a volatile overwrite), and every secret
//! byte array it hands out is wrapped in [`Zeroizing`]. The upstream
//! `SecretKey` type is `Copy`, so this module never returns one: it stays
//! inside the wrapper.

use crate::error::WalletError;
use rand::RngCore;
use secp256k1::ecdsa::RecoveryId;
use secp256k1::{All, Message, PublicKey, Secp256k1, SecretKey};
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

thread_local! {
    /// One randomized libsecp256k1 context per thread. Randomizing the
    /// context blinds the scalar multiplication against side channels (it
    /// does not change any output).
    static CONTEXT: Secp256k1<All> = {
        let mut ctx = Secp256k1::new();
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut seed[..]);
        ctx.seeded_randomize(&seed);
        ctx
    };
}

/// A 32-byte prehash, signed as-is. Going through `ThirtyTwoByteHash`
/// makes the `Message` conversion infallible (no length check to fail).
struct Prehash([u8; 32]);

impl secp256k1::ThirtyTwoByteHash for Prehash {
    fn into_32(self) -> [u8; 32] {
        self.0
    }
}

fn message(prehash: &[u8; 32]) -> Message {
    Message::from(Prehash(*prehash))
}

fn with_ctx<R>(f: impl FnOnce(&Secp256k1<All>) -> R) -> R {
    CONTEXT.with(f)
}

/// A secp256k1 secret key held for libsecp256k1 operations.
///
/// The scalar is erased on drop. `Debug` never prints it.
pub struct Secp256k1Key {
    sk: SecretKey,
}

impl Drop for Secp256k1Key {
    fn drop(&mut self) {
        self.sk.non_secure_erase();
    }
}

impl Clone for Secp256k1Key {
    fn clone(&self) -> Self {
        Self { sk: self.sk }
    }
}

impl fmt::Debug for Secp256k1Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secp256k1Key(<redacted>)")
    }
}

/// True when `bytes` is a valid secp256k1 secret scalar (32 bytes, in
/// `[1, n)`). The range check runs in libsecp256k1 (`ec_seckey_verify`).
pub fn is_valid_secret(bytes: &[u8]) -> bool {
    SecretKey::from_slice(bytes)
        .map(|mut sk| sk.non_secure_erase())
        .is_ok()
}

impl Secp256k1Key {
    /// Load a key from its 32-byte big-endian scalar. Fails on a wrong
    /// length, zero, or a value at or above the group order.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, WalletError> {
        SecretKey::from_slice(bytes)
            .map(|sk| Self { sk })
            .map_err(|_| WalletError::KeyGeneration("invalid secp256k1 secret key".into()))
    }

    /// Generate a fresh key from the OS RNG.
    pub fn random() -> Self {
        loop {
            let mut bytes = Zeroizing::new([0u8; 32]);
            rand::rngs::OsRng.fill_bytes(&mut bytes[..]);
            if let Ok(key) = Self::from_slice(&bytes[..]) {
                return key;
            }
        }
    }

    /// Wrap a key produced by the BIP32 ladder. The caller's copy is
    /// erased.
    pub(crate) fn from_secret_key(sk: &mut SecretKey) -> Self {
        let key = Self { sk: *sk };
        sk.non_secure_erase();
        key
    }

    /// The raw 32-byte scalar, wiped when the returned buffer drops.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.sk.secret_bytes())
    }

    /// The public key (public data).
    pub fn public_key(&self) -> PublicKey {
        with_ctx(|ctx| PublicKey::from_secret_key(ctx, &self.sk))
    }

    /// Uncompressed SEC1 public key: `0x04 ‖ x ‖ y` (65 bytes).
    pub fn public_key_uncompressed(&self) -> [u8; 65] {
        self.public_key().serialize_uncompressed()
    }

    /// Compressed SEC1 public key (33 bytes).
    pub fn public_key_compressed(&self) -> [u8; 33] {
        self.public_key().serialize()
    }

    /// The 20-byte EVM address: `keccak256(x ‖ y)[12..32]`.
    pub fn address_bytes(&self) -> [u8; 20] {
        let pubkey = self.public_key_uncompressed();
        let hash: [u8; 32] = Keccak256::digest(pubkey.get(1..).unwrap_or_default()).into();
        let [_, _, _, _, _, _, _, _, _, _, _, _, address @ ..] = hash;
        address
    }

    /// The EVM address as lowercase `0x`-prefixed hex.
    pub fn address(&self) -> String {
        format!("0x{}", hex::encode(self.address_bytes()))
    }

    /// Recoverable ECDSA over an exact 32-byte prehash (no further
    /// hashing). Returns `(r, s, recovery_id)`; `s` is low-`s` and
    /// `recovery_id` is the 0/1 parity `ecrecover` uses.
    pub fn sign_prehash_recoverable(
        &self,
        prehash: &[u8; 32],
    ) -> Result<([u8; 32], [u8; 32], u8), WalletError> {
        let msg = message(prehash);
        let sig = with_ctx(|ctx| ctx.sign_ecdsa_recoverable(&msg, &self.sk));
        let (rec_id, compact) = sig.serialize_compact();
        let (r, s) = split_compact(&compact)?;
        Ok((r, s, recovery_byte(rec_id)?))
    }

    /// Non-recoverable ECDSA over an exact 32-byte prehash: compact
    /// `r ‖ s` (64 bytes, low-`s`).
    pub fn sign_prehash(&self, prehash: &[u8; 32]) -> [u8; 64] {
        let msg = message(prehash);
        with_ctx(|ctx| ctx.sign_ecdsa(&msg, &self.sk)).serialize_compact()
    }

    /// ECDSA over `SHA-256(data)`: compact `r ‖ s`. This is what the
    /// `k256` `Signer::sign` trait method produced for a secp256k1 key.
    pub fn sign_sha256(&self, data: &[u8]) -> [u8; 64] {
        let digest: [u8; 32] = Sha256::digest(data).into();
        self.sign_prehash(&digest)
    }

    /// ECDH: the x-coordinate of `secret · peer` (32 bytes), wiped on drop.
    ///
    /// This is the raw x-coordinate, the same bytes `k256`'s
    /// `diffie_hellman(..).raw_secret_bytes()` returned. It is not
    /// libsecp256k1's hashed `SharedSecret`, so existing sealed data keeps
    /// opening. Callers must run it through a KDF before use as a key.
    pub fn ecdh_x(&self, peer_sec1: &[u8]) -> Result<Zeroizing<[u8; 32]>, WalletError> {
        let peer = PublicKey::from_slice(peer_sec1)
            .map_err(|_| WalletError::KeyGeneration("invalid secp256k1 public key".into()))?;
        let mut point = secp256k1::ecdh::shared_secret_point(&peer, &self.sk);
        let mut x = Zeroizing::new([0u8; 32]);
        if let Some(head) = point.first_chunk::<32>() {
            x.copy_from_slice(head);
        }
        point.zeroize();
        Ok(x)
    }
}

fn split_compact(compact: &[u8; 64]) -> Result<([u8; 32], [u8; 32]), WalletError> {
    compact
        .split_first_chunk::<32>()
        .and_then(|(r, rest)| Some((*r, *rest.first_chunk::<32>()?)))
        .ok_or_else(|| WalletError::SigningFailed("malformed secp256k1 signature".into()))
}

fn recovery_byte(rec_id: RecoveryId) -> Result<u8, WalletError> {
    u8::try_from(rec_id.to_i32())
        .map_err(|_| WalletError::SigningFailed("secp256k1 recovery id out of range".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    use k256::ecdsa::{RecoveryId as KRecoveryId, Signature as KSignature};

    fn k256_key(key: &Secp256k1Key) -> k256::ecdsa::SigningKey {
        k256::ecdsa::SigningKey::from_slice(&key.secret_bytes()[..]).expect("same scalar")
    }

    fn digest(i: u32) -> [u8; 32] {
        Sha256::digest(format!("citrate secp equivalence {i}").as_bytes()).into()
    }

    #[test]
    fn recoverable_signatures_match_k256_byte_for_byte() {
        for i in 0..256u32 {
            let key = Secp256k1Key::random();
            let prehash = digest(i);
            let (r, s, v) = key.sign_prehash_recoverable(&prehash).expect("sign");
            let (ks, kv): (KSignature, KRecoveryId) = k256_key(&key)
                .sign_prehash_recoverable(&prehash)
                .expect("k256");
            let kb = ks.to_bytes();
            assert_eq!(&r[..], &kb[..32], "r differs at {i}");
            assert_eq!(&s[..], &kb[32..], "s differs at {i}");
            assert_eq!(v, kv.to_byte(), "recovery id differs at {i}");
        }
    }

    #[test]
    fn plain_and_sha256_signatures_match_k256() {
        use k256::ecdsa::signature::Signer;
        for i in 0..64u32 {
            let key = Secp256k1Key::random();
            let prehash = digest(i);
            let ks: KSignature = k256_key(&key).sign_prehash(&prehash).expect("k256");
            assert_eq!(key.sign_prehash(&prehash)[..], ks.to_bytes()[..]);
            let data = format!("payload {i}");
            let kd: KSignature = k256_key(&key).sign(data.as_bytes());
            assert_eq!(key.sign_sha256(data.as_bytes())[..], kd.to_bytes()[..]);
        }
    }

    #[test]
    fn public_key_and_address_match_k256() {
        for _ in 0..64 {
            let key = Secp256k1Key::random();
            let vk = *k256_key(&key).verifying_key();
            assert_eq!(
                key.public_key_uncompressed()[..],
                vk.to_encoded_point(false).as_bytes()[..]
            );
            assert_eq!(
                key.public_key_compressed()[..],
                vk.to_encoded_point(true).as_bytes()[..]
            );
        }
    }

    #[test]
    fn ecdh_x_matches_k256_raw_x_coordinate() {
        for _ in 0..64 {
            let a = Secp256k1Key::random();
            let b = Secp256k1Key::random();
            let ka = k256::SecretKey::from_slice(&a.secret_bytes()[..]).expect("a");
            let kb_pub = k256::PublicKey::from_sec1_bytes(&b.public_key_uncompressed()).expect("b");
            let kx = k256::ecdh::diffie_hellman(ka.to_nonzero_scalar(), kb_pub.as_affine());
            let x = a.ecdh_x(&b.public_key_uncompressed()).expect("ecdh");
            assert_eq!(x[..], kx.raw_secret_bytes()[..]);
            // Symmetric, and the compressed peer encoding gives the same x.
            let y = b.ecdh_x(&a.public_key_compressed()).expect("ecdh");
            assert_eq!(x[..], y[..]);
        }
    }

    /// Fixed known answer for ECDH, computed outside Rust (affine double-and-add
    /// over secp256k1 in Python): a = 0x11..11, b = 0x22..22. The output is the
    /// raw x-coordinate of a·B, the bytes k256's `raw_secret_bytes()` returned,
    /// so the KDF input of every existing sealed payload is unchanged.
    #[test]
    fn ecdh_x_known_answer() {
        let a = Secp256k1Key::from_slice(&[0x11u8; 32]).expect("a");
        let b = Secp256k1Key::from_slice(&[0x22u8; 32]).expect("b");
        assert_eq!(
            hex::encode(a.public_key_compressed()),
            "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"
        );
        assert_eq!(
            hex::encode(b.public_key_compressed()),
            "02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27"
        );
        let want = "77e0510d5042e2f5e9e59c977b81eeed590cf7d20c1c51da451a8eaa9fdc45ff";
        let x = a.ecdh_x(&b.public_key_compressed()).expect("ecdh a.B");
        assert_eq!(hex::encode(&x[..]), want);
        let y = b.ecdh_x(&a.public_key_uncompressed()).expect("ecdh b.A");
        assert_eq!(hex::encode(&y[..]), want);
        // The earlier k256 construction gives the same bytes.
        let ka = k256::SecretKey::from_slice(&[0x11u8; 32]).expect("k256 a");
        let kb = k256::PublicKey::from_sec1_bytes(&b.public_key_compressed()).expect("k256 B");
        let kx = k256::ecdh::diffie_hellman(ka.to_nonzero_scalar(), kb.as_affine());
        assert_eq!(hex::encode(kx.raw_secret_bytes()), want);
    }

    #[test]
    fn eip155_spec_key_signs_the_spec_vector() {
        // EIP-155 example: key 0x4646..46, signing hash daf5a7..8e53.
        let key = Secp256k1Key::from_slice(&[0x46u8; 32]).expect("key");
        let prehash: [u8; 32] =
            hex::decode("daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53")
                .expect("hex")
                .try_into()
                .expect("32");
        let (r, s, v) = key.sign_prehash_recoverable(&prehash).expect("sign");
        assert_eq!(
            hex::encode(r),
            "28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276"
        );
        assert_eq!(
            hex::encode(s),
            "67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        );
        assert_eq!(v, 0); // v = 37 on chain 1 = 0 + 1*2 + 35
        assert_eq!(key.address(), "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f");
    }

    #[test]
    fn invalid_scalars_are_rejected() {
        assert!(Secp256k1Key::from_slice(&[0u8; 32]).is_err());
        assert!(Secp256k1Key::from_slice(&[0xffu8; 32]).is_err());
        assert!(Secp256k1Key::from_slice(&[1u8; 31]).is_err());
        assert!(!is_valid_secret(&[0u8; 32]));
        assert!(is_valid_secret(&[1u8; 32]));
        // n itself is out of range; n - 1 is the largest valid scalar.
        let n = hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
            .expect("hex");
        assert!(!is_valid_secret(&n));
        let mut n_minus_1 = n.clone();
        n_minus_1[31] = 0x40;
        assert!(is_valid_secret(&n_minus_1));
    }

    #[test]
    fn drop_erases_the_scalar() {
        let mut slot =
            std::mem::ManuallyDrop::new(Secp256k1Key::from_slice(&[0x42u8; 32]).expect("key"));
        // Run the destructor in place, then read the bytes it left behind.
        // SAFETY: the value lives inline in `slot` (no heap), so its bytes
        // stay readable after the destructor runs; it is only inspected
        // afterwards, never used as a key or dropped a second time.
        unsafe { std::mem::ManuallyDrop::drop(&mut slot) };
        assert_ne!(
            slot.sk.secret_bytes(),
            [0x42u8; 32],
            "scalar must be erased on drop"
        );
    }

    #[test]
    fn debug_never_prints_the_scalar() {
        let key = Secp256k1Key::from_slice(&[0x42u8; 32]).expect("key");
        let shown = format!("{key:?}");
        assert!(!shown.contains("4242"));
        assert!(shown.contains("redacted"));
    }
}
