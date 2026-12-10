//! Post-quantum smart accounts: ML-DSA-65 keys, `PQAccount` configuration,
//! factory address derivation, ERC-4337 v0.7 UserOp hashing and the account's
//! signature encoding (ADR_PQ_ACCOUNTS_2026-12-07, wallet piece W1).
//!
//! Every byte here must match the contracts in
//! `contracts/src/aa/pq/{PQAccount,PQAccountFactory}.sol` and the 0x0123
//! precompile (`core/execution/src/precompiles/mldsa65.rs`):
//!
//! - keys: ML-DSA-65 (FIPS 204) from a 32-byte seed (`KeyGen_internal`), the
//!   same `libcrux-ml-dsa =0.0.12` portable backend the chain verifies with;
//! - signing: pure ML-DSA with one of the account's fixed context strings,
//!   hedged randomness from the OS;
//! - [`AccountConfig::config_hash`] = `PQAccount.configHash`;
//! - [`factory_salt`] / [`predict_account_address`] = `PQAccountFactory.salt` /
//!   `getAddress` (Solady ERC-1167 clone, CREATE2);
//! - [`user_op_hash`] = EntryPoint v0.7 `getUserOpHash`;
//! - [`encode_signature`] = `abi.encode(PQSig[] pq, bytes[] ecdsaSigs)` (per-signer pairs).
//!
//! Seeds are sealed at rest (native builds) by [`seal_seed`] with the keystore's
//! Argon2id + AES-256-GCM path (`citrate_security::Aead`, AAD-bound to the
//! account and key hash). The seed is the only secret; it is zeroized on drop.

use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

use crate::error::WalletError;

/// ML-DSA-65 public key length (FIPS 204).
pub const PUBLIC_KEY_LEN: usize = 1952;
/// ML-DSA-65 signature length (FIPS 204).
pub const SIGNATURE_LEN: usize = 3309;

/// FIPS 204 context for UserOperation signatures (`PQAccount.CTX_USEROP`).
pub const CTX_USEROP: &[u8] = b"citrate-pq-account/v1/userop";
/// FIPS 204 context for ERC-1271 signatures (`PQAccount.CTX_1271`).
pub const CTX_1271: &[u8] = b"citrate-pq-account/v1/1271";
/// FIPS 204 context for guardian recovery signatures (`PQAccount.CTX_RECOVERY`).
pub const CTX_RECOVERY: &[u8] = b"citrate-pq-account/v1/recovery";

fn keccak(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// `PQAccount.CONFIG_TAG` = keccak256("citrate.pq-account.config.v1").
pub fn config_tag() -> [u8; 32] {
    keccak(b"citrate.pq-account.config.v1")
}

/// `PQAccount.ERC1271_TYPEHASH`.
pub fn erc1271_typehash() -> [u8; 32] {
    keccak(b"citrate.pq-account.erc1271.v1")
}

/// `PQAccount.RECOVERY_TYPEHASH`.
pub fn recovery_typehash() -> [u8; 32] {
    keccak(b"citrate.pq-account.recovery.v1")
}

// ------------------------------------------------------------------ keys

/// The only contexts an account key ever signs under (sharp-edges finding,
/// 2026-12-08): a PQ account key can never produce a signature for the release
/// dual-signature context or any other protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqContext {
    /// ERC-4337 UserOperation hash ([`CTX_USEROP`]).
    UserOp,
    /// ERC-1271 digest ([`CTX_1271`]).
    Erc1271,
    /// Guardian recovery digest ([`CTX_RECOVERY`]).
    Recovery,
}

impl PqContext {
    /// The FIPS 204 context string.
    pub fn bytes(self) -> &'static [u8] {
        match self {
            PqContext::UserOp => CTX_USEROP,
            PqContext::Erc1271 => CTX_1271,
            PqContext::Recovery => CTX_RECOVERY,
        }
    }
}

/// Expanded ML-DSA-65 signing-key length (FIPS 204).
const SIGNING_KEY_LEN: usize = 4032;

/// Expand a seed into a zeroizing signing key and the public key
/// (`KeyGen_internal`). The expanded key never lives in a non-wiping buffer
/// (zeroize-audit finding, 2026-12-08).
fn expand(seed: &[u8; 32]) -> (Zeroizing<[u8; SIGNING_KEY_LEN]>, [u8; PUBLIC_KEY_LEN]) {
    let mut sk = Zeroizing::new([0u8; SIGNING_KEY_LEN]);
    let mut pk = [0u8; PUBLIC_KEY_LEN];
    // The seed is passed by value (libcrux API); that copy lives only in the
    // callee's frame for the duration of key generation.
    libcrux_ml_dsa::ml_dsa_65::portable::generate_key_pair_mut(*seed, &mut sk, &mut pk);
    (sk, pk)
}

/// An ML-DSA-65 key held as its 32-byte seed. The expanded signing key is
/// rebuilt per signature in a zeroizing buffer and wiped right after.
pub struct PqKey {
    seed: Zeroizing<[u8; 32]>,
    public_key: [u8; PUBLIC_KEY_LEN],
}

impl PqKey {
    /// A fresh key from OS randomness.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, seed.as_mut());
        Self::from_seed(&seed)
    }

    /// FIPS 204 `ML-DSA.KeyGen_internal(seed)`: deterministic for a seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (_sk, public_key) = expand(seed);
        Self {
            seed: Zeroizing::new(*seed),
            public_key,
        }
    }

    /// The 1952-byte public key.
    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public_key
    }

    /// keccak256(public key): the value `PQAccount` stores per signer.
    pub fn public_key_hash(&self) -> [u8; 32] {
        keccak(&self.public_key)
    }

    /// The seed, for sealing. Zeroized on drop.
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.seed)
    }

    /// Sign a 32-byte digest under one of the account contexts, with hedged
    /// randomness (FIPS 204 hedged mode).
    pub fn sign_digest(
        &self,
        ctx: PqContext,
        digest: &[u8; 32],
    ) -> Result<[u8; SIGNATURE_LEN], WalletError> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, rnd.as_mut());
        self.sign_digest_with_randomness(ctx, digest, &rnd)
    }

    /// [`Self::sign_digest`] with caller-supplied randomness (known-answer tests).
    pub fn sign_digest_with_randomness(
        &self,
        ctx: PqContext,
        digest: &[u8; 32],
        rnd: &[u8; 32],
    ) -> Result<[u8; SIGNATURE_LEN], WalletError> {
        let (sk, _pk) = expand(&self.seed);
        let mut sig = [0u8; SIGNATURE_LEN];
        libcrux_ml_dsa::ml_dsa_65::portable::sign_mut(&sk, digest, ctx.bytes(), *rnd, &mut sig)
            .map_err(|e| WalletError::SigningFailed(format!("ML-DSA-65 sign: {e:?}")))?;
        Ok(sig)
    }

    /// One `PQSig` entry for signer slot `index`.
    pub fn sign_part(
        &self,
        index: u8,
        ctx: PqContext,
        digest: &[u8; 32],
    ) -> Result<PqSigPart, WalletError> {
        Ok(PqSigPart {
            index,
            public_key: self.public_key.to_vec(),
            signature: self.sign_digest(ctx, digest)?.to_vec(),
            ecdsa: Vec::new(),
        })
    }
}

/// Verify an ML-DSA-65 signature exactly as the 0x0123 precompile does
/// (used by the wallet to check a co-signer's part before submitting).
pub fn verify_digest(public_key: &[u8], ctx: &[u8], digest: &[u8; 32], signature: &[u8]) -> bool {
    use libcrux_ml_dsa::ml_dsa_65::{verify, MLDSA65Signature, MLDSA65VerificationKey};
    let (Ok(pk), Ok(sig)) = (
        <[u8; PUBLIC_KEY_LEN]>::try_from(public_key),
        <[u8; SIGNATURE_LEN]>::try_from(signature),
    ) else {
        return false;
    };
    verify(
        &MLDSA65VerificationKey::new(pk),
        digest,
        ctx,
        &MLDSA65Signature::new(sig),
    )
    .is_ok()
}

// ------------------------------------------------------------------ config

/// `PQAccount.Mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// ML-DSA signatures only.
    PqOnly = 0,
    /// ML-DSA AND a secp256k1 co-signature.
    Hybrid = 1,
}

/// `PQAccount.Config`. `signers` and `guardians` are keccak256 of ML-DSA-65
/// public keys; [`AccountConfig::normalized`] sorts them as the contract requires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountConfig {
    pub signers: Vec<[u8; 32]>,
    /// HYBRID: each signer's own classical (secp256k1) key, same order as `signers`
    /// (a hybrid pair per signer); PQ_ONLY: empty.
    pub signer_cosigners: Vec<[u8; 20]>,
    pub threshold: u8,
    pub mode: Mode,
    pub guardians: Vec<[u8; 32]>,
    /// D1: each guardian's classical co-signer (same order as `guardians`); a
    /// guardian approval needs its ML-DSA signature AND this key's signature.
    pub guardian_cosigners: Vec<[u8; 20]>,
    pub guardian_threshold: u8,
    pub recovery_delay: u32,
}

/// Contract limits (`PQAccount.MAX_SIGNERS`, `MAX_GUARDIANS`, delays).
pub const MAX_SIGNERS: usize = 16;
pub const MAX_GUARDIANS: usize = 16;
/// Owner round 5: 14 days minimum.
pub const MIN_RECOVERY_DELAY: u32 = 14 * 86_400;
pub const MAX_RECOVERY_DELAY: u32 = 90 * 86_400;

impl AccountConfig {
    /// A single-key account with no guardians. Without guardians a lost key is
    /// unrecoverable: wallets must warn (PQB-12), and a genesis holder is refused
    /// ([`Self::validate_genesis_holder`]).
    pub fn single(signer: [u8; 32], mode: Mode, signer_cosigner: Option<[u8; 20]>) -> Self {
        Self {
            signers: vec![signer],
            signer_cosigners: signer_cosigner.into_iter().collect(),
            threshold: 1,
            mode,
            guardians: Vec::new(),
            guardian_cosigners: Vec::new(),
            guardian_threshold: 0,
            recovery_delay: 0,
        }
    }

    /// Sort and keep the lists the way `PQAccount` requires (strictly
    /// increasing). Duplicates stay and are refused by [`Self::validate`].
    pub fn normalized(mut self) -> Self {
        fn sort_pairs(keys: &mut Vec<[u8; 32]>, cos: &mut Vec<[u8; 20]>) {
            if cos.len() == keys.len() {
                let mut pairs: Vec<([u8; 32], [u8; 20])> =
                    keys.iter().copied().zip(cos.iter().copied()).collect();
                pairs.sort_unstable_by_key(|p| p.0);
                *keys = pairs.iter().map(|p| p.0).collect();
                *cos = pairs.iter().map(|p| p.1).collect();
            } else {
                keys.sort_unstable();
            }
        }
        sort_pairs(&mut self.signers, &mut self.signer_cosigners);
        sort_pairs(&mut self.guardians, &mut self.guardian_cosigners);
        self
    }

    /// Owner round 3 (2026-12-08): a genesis allocation holder is HYBRID, 3-of-5
    /// signers, 3 hybrid guardians with a 2-of-3 or 3-of-3 guardian threshold, and a
    /// 14-day recovery timelock. Also runs [`Self::validate`].
    pub fn validate_genesis_holder(&self) -> Result<(), WalletError> {
        self.validate()?;
        let bad = |what: &str| {
            Err(WalletError::KeyGeneration(format!(
                "not a genesis holder config: {what}"
            )))
        };
        if self.mode != Mode::Hybrid {
            return bad("mode must be HYBRID");
        }
        if self.signers.len() != 5 || self.threshold != 3 {
            return bad("signers must be 3-of-5");
        }
        if self.guardians.len() != 3 || self.guardian_threshold < 2 {
            return bad("needs 3 hybrid guardians, threshold >= 2");
        }
        if self.recovery_delay != 14 * 86_400 {
            return bad("recovery timelock must be 14 days");
        }
        Ok(())
    }

    /// [`Self::validate_genesis_holder`] for the holder committed under book label `label`.
    /// Lead decision 2026-12-09 (soak; citrate-pqc#30, #31): each label in
    /// [`GENESIS_SINGLE_SIGNER_LABELS`] (`role:InitialAttestor`, the identity service's SBT
    /// attestor key; `role:FLCoordinator` and `role:FLCommitter`, CUTOVER G-16) is exactly ONE
    /// hybrid signer pair, threshold 1, with the same 3 hybrid guardians (threshold >= 2) and
    /// 14-day timelock. Every other label is the 3-of-5 shape.
    pub fn validate_genesis_holder_for(&self, label: &str) -> Result<(), WalletError> {
        if !GENESIS_SINGLE_SIGNER_LABELS.contains(&label) {
            return self.validate_genesis_holder();
        }
        self.validate()?;
        let bad = |what: &str| {
            Err(WalletError::KeyGeneration(format!(
                "not a genesis holder config: {what}"
            )))
        };
        if self.mode != Mode::Hybrid {
            return bad("mode must be HYBRID");
        }
        if self.signers.len() != 1 || self.threshold != 1 {
            return bad("a single-signer role must be 1 hybrid signer (threshold 1)");
        }
        if self.guardians.len() != 3 || self.guardian_threshold < 2 {
            return bad("needs 3 hybrid guardians, threshold >= 2");
        }
        if self.recovery_delay != 14 * 86_400 {
            return bad("recovery timelock must be 14 days");
        }
        Ok(())
    }

    /// The same rules as `PQAccount._validateConfig`, with the same codes, so
    /// the wallet refuses a config before it costs gas.
    pub fn validate(&self) -> Result<(), WalletError> {
        let bad = |code: u8| {
            Err(WalletError::KeyGeneration(format!(
                "invalid PQ account config ({code})"
            )))
        };
        let ns = self.signers.len();
        if ns == 0 || ns > MAX_SIGNERS {
            return bad(1);
        }
        if !strictly_increasing_nonzero(&self.signers) {
            return bad(2);
        }
        if self.threshold == 0 || usize::from(self.threshold) > ns {
            return bad(3);
        }
        let zero = [0u8; 20];
        match self.mode {
            Mode::Hybrid => {
                if self.signer_cosigners.len() != ns {
                    return bad(4);
                }
                // One index at a time, as the contract: the first failing index decides.
                for (i, c) in self.signer_cosigners.iter().enumerate() {
                    if *c == zero {
                        return bad(13);
                    }
                    if self.signer_cosigners.iter().take(i).any(|p| p == c) {
                        return bad(15);
                    }
                }
            }
            Mode::PqOnly if !self.signer_cosigners.is_empty() => return bad(5),
            Mode::PqOnly => {}
        }
        let ng = self.guardians.len();
        if ng > MAX_GUARDIANS {
            return bad(6);
        }
        let mut prev: Option<&[u8; 32]> = None;
        for g in &self.guardians {
            if *g == [0u8; 32] || prev.is_some_and(|p| g <= p) {
                return bad(7);
            }
            if self.signers.contains(g) {
                return bad(10);
            }
            prev = Some(g);
        }
        if self.guardian_cosigners.len() != ng {
            return bad(11);
        }
        if self.guardian_cosigners.contains(&zero) {
            return bad(12);
        }
        // Rule 16: each hybrid guardian has its own classical key.
        let mut seen = self.guardian_cosigners.clone();
        seen.sort_unstable();
        seen.dedup();
        if seen.len() != ng {
            return bad(16);
        }
        // Rule 17: signer and guardian roles use disjoint classical keys.
        if self
            .guardian_cosigners
            .iter()
            .any(|g| self.signer_cosigners.contains(g))
        {
            return bad(17);
        }
        if ng == 0 {
            if self.guardian_threshold != 0 {
                return bad(8);
            }
            if self.recovery_delay != 0 {
                return bad(9);
            }
        } else {
            if self.guardian_threshold == 0 || usize::from(self.guardian_threshold) > ng {
                return bad(8);
            }
            // Owner round 5: a single guardian (e.g. the opt-in Citrate recovery
            // service) is never enough.
            if self.guardian_threshold < 2 {
                return bad(14);
            }
            if !(MIN_RECOVERY_DELAY..=MAX_RECOVERY_DELAY).contains(&self.recovery_delay) {
                return bad(9);
            }
        }
        Ok(())
    }

    /// `PQAccount.configHash(cfg)`: keccak256(abi.encode(CONFIG_TAG, signers,
    /// signerCosigners, threshold, uint8(mode), guardians, guardianCosigners,
    /// guardianThreshold, recoveryDelay)).
    pub fn config_hash(&self) -> [u8; 32] {
        let b32 = |v: &[[u8; 32]]| {
            let mut t = word_usize(v.len()).to_vec();
            for x in v {
                t.extend_from_slice(x);
            }
            t
        };
        let addr = |v: &[[u8; 20]]| {
            let mut t = word_usize(v.len()).to_vec();
            for x in v {
                t.extend_from_slice(&word_address(x));
            }
            t
        };
        let tails = [
            b32(&self.signers),
            addr(&self.signer_cosigners),
            b32(&self.guardians),
            addr(&self.guardian_cosigners),
        ];
        let mut offs = [0usize; 4];
        let mut off = 9usize * 32;
        for (k, t) in tails.iter().enumerate() {
            if let Some(slot) = offs.get_mut(k) {
                *slot = off;
            }
            off = off.saturating_add(t.len());
        }
        let [o_s, o_sc, o_g, o_gc] = offs;
        let mut out = Vec::with_capacity(off);
        out.extend_from_slice(&config_tag());
        out.extend_from_slice(&word_usize(o_s));
        out.extend_from_slice(&word_usize(o_sc));
        out.extend_from_slice(&word_u64(u64::from(self.threshold)));
        out.extend_from_slice(&word_u64(self.mode as u64));
        out.extend_from_slice(&word_usize(o_g));
        out.extend_from_slice(&word_usize(o_gc));
        out.extend_from_slice(&word_u64(u64::from(self.guardian_threshold)));
        out.extend_from_slice(&word_u64(u64::from(self.recovery_delay)));
        for t in &tails {
            out.extend_from_slice(t);
        }
        keccak(&out)
    }
}

fn strictly_increasing_nonzero(v: &[[u8; 32]]) -> bool {
    v.iter().all(|x| *x != [0u8; 32]) && v.iter().zip(v.iter().skip(1)).all(|(a, b)| a < b)
}

// ------------------------------------------------------------------ addresses

/// `PQAccountFactory.salt(cfg, userSalt)` = keccak256(configHash || userSalt).
pub fn factory_salt(config_hash: &[u8; 32], user_salt: &[u8; 32]) -> [u8; 32] {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(config_hash);
    b[32..].copy_from_slice(user_salt);
    keccak(&b)
}

/// keccak256 of the Solady ERC-1167 clone init code for `implementation`
/// (`LibClone.initCodeHash`).
pub fn clone_init_code_hash(implementation: &[u8; 20]) -> [u8; 32] {
    const PREFIX: [u8; 20] = [
        0x60, 0x2c, 0x3d, 0x81, 0x60, 0x09, 0x3d, 0x39, 0xf3, 0x3d, 0x3d, 0x3d, 0x3d, 0x36, 0x3d,
        0x3d, 0x37, 0x36, 0x3d, 0x73,
    ];
    const SUFFIX: [u8; 13] = [
        0x5a, 0xf4, 0x3d, 0x3d, 0x93, 0x80, 0x3e, 0x60, 0x2a, 0x57, 0xfd, 0x5b, 0xf3,
    ];
    let mut code = Vec::with_capacity(53);
    code.extend_from_slice(&PREFIX);
    code.extend_from_slice(implementation);
    code.extend_from_slice(&SUFFIX);
    keccak(&code)
}

/// CREATE2 address: keccak256(0xff || deployer || salt || initCodeHash)[12..].
pub fn create2_address(
    deployer: &[u8; 20],
    salt: &[u8; 32],
    init_code_hash: &[u8; 32],
) -> [u8; 20] {
    let mut b = Vec::with_capacity(85);
    b.push(0xff);
    b.extend_from_slice(deployer);
    b.extend_from_slice(salt);
    b.extend_from_slice(init_code_hash);
    let h = keccak(&b);
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[12..]);
    a
}

/// `PQAccountFactory.getAddress(cfg, userSalt)`, offline.
pub fn predict_account_address(
    factory: &[u8; 20],
    implementation: &[u8; 20],
    config: &AccountConfig,
    user_salt: &[u8; 32],
) -> [u8; 20] {
    let salt = factory_salt(&config.config_hash(), user_salt);
    create2_address(factory, &salt, &clone_init_code_hash(implementation))
}

// ------------------------------------------------------------------ digests

/// `PQAccount.erc1271Digest(hash)` for `account` on `chain_id`.
pub fn erc1271_digest(account: &[u8; 20], chain_id: u64, hash: &[u8; 32]) -> [u8; 32] {
    let mut b = Vec::with_capacity(128);
    b.extend_from_slice(&erc1271_typehash());
    b.extend_from_slice(&word_address(account));
    b.extend_from_slice(&word_u64(chain_id));
    b.extend_from_slice(hash);
    keccak(&b)
}

/// `PQAccount.recoveryDigest(newConfigHash)` at `config_nonce`.
pub fn recovery_digest(
    account: &[u8; 20],
    chain_id: u64,
    config_nonce: u64,
    new_config_hash: &[u8; 32],
) -> [u8; 32] {
    let mut b = Vec::with_capacity(160);
    b.extend_from_slice(&recovery_typehash());
    b.extend_from_slice(&word_address(account));
    b.extend_from_slice(&word_u64(chain_id));
    b.extend_from_slice(&word_u64(config_nonce));
    b.extend_from_slice(new_config_hash);
    keccak(&b)
}

/// ERC-4337 v0.7 PackedUserOperation (the fields that enter the hash, plus
/// the signature).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackedUserOp {
    pub sender: [u8; 20],
    /// uint256 nonce, big-endian.
    pub nonce: [u8; 32],
    pub init_code: Vec<u8>,
    pub call_data: Vec<u8>,
    /// verificationGasLimit (high 128) || callGasLimit (low 128).
    pub account_gas_limits: [u8; 32],
    /// uint256 preVerificationGas, big-endian.
    pub pre_verification_gas: [u8; 32],
    /// maxPriorityFeePerGas (high 128) || maxFeePerGas (low 128).
    pub gas_fees: [u8; 32],
    pub paymaster_and_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Pack two u128 values as `high << 128 | low` (accountGasLimits, gasFees).
pub fn pack_u128_pair(high: u128, low: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[..16].copy_from_slice(&high.to_be_bytes());
    w[16..].copy_from_slice(&low.to_be_bytes());
    w
}

/// EntryPoint v0.7 `getUserOpHash`: keccak256(abi.encode(keccak256(encode(op)),
/// entryPoint, chainId)).
pub fn user_op_hash(op: &PackedUserOp, entry_point: &[u8; 20], chain_id: u64) -> [u8; 32] {
    let mut enc = Vec::with_capacity(256);
    enc.extend_from_slice(&word_address(&op.sender));
    enc.extend_from_slice(&op.nonce);
    enc.extend_from_slice(&keccak(&op.init_code));
    enc.extend_from_slice(&keccak(&op.call_data));
    enc.extend_from_slice(&op.account_gas_limits);
    enc.extend_from_slice(&op.pre_verification_gas);
    enc.extend_from_slice(&op.gas_fees);
    enc.extend_from_slice(&keccak(&op.paymaster_and_data));
    let inner = keccak(&enc);
    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&inner);
    outer.extend_from_slice(&word_address(entry_point));
    outer.extend_from_slice(&word_u64(chain_id));
    keccak(&outer)
}

/// One `PQAccount.PQSig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqSigPart {
    pub index: u8,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
    /// HYBRID: the EIP-191 signature of this signer's own classical key over the
    /// same digest; empty for PQ_ONLY.
    pub ecdsa: Vec<u8>,
}

/// `abi.encode(PQSig[] pq, bytes[] ecdsaSigs)`. Parts are sorted by index (the
/// contract requires strictly increasing indices) and each part's `ecdsa` travels in
/// the same position of `ecdsaSigs`. If every part has an empty `ecdsa` (PQ_ONLY),
/// `ecdsaSigs` is the empty array.
pub fn encode_signature(parts: &[PqSigPart]) -> Vec<u8> {
    let mut sorted: Vec<&PqSigPart> = parts.iter().collect();
    sorted.sort_by_key(|p| p.index);

    let elems: Vec<Vec<u8>> = sorted
        .iter()
        .map(|p| {
            let pk = enc_bytes(&p.public_key);
            let sig = enc_bytes(&p.signature);
            let mut e =
                Vec::with_capacity(96usize.saturating_add(pk.len()).saturating_add(sig.len()));
            e.extend_from_slice(&word_u64(u64::from(p.index)));
            e.extend_from_slice(&word_usize(96));
            e.extend_from_slice(&word_usize(96usize.saturating_add(pk.len())));
            e.extend_from_slice(&pk);
            e.extend_from_slice(&sig);
            e
        })
        .collect();
    let hybrid = sorted.iter().any(|p| !p.ecdsa.is_empty());
    let ecs: Vec<Vec<u8>> = if hybrid {
        sorted.iter().map(|p| enc_bytes(&p.ecdsa)).collect()
    } else {
        Vec::new()
    };

    let dyn_array = |items: &[Vec<u8>]| {
        let mut arr = word_usize(items.len()).to_vec();
        let mut off = 32usize.saturating_mul(items.len());
        for e in items {
            arr.extend_from_slice(&word_usize(off));
            off = off.saturating_add(e.len());
        }
        for e in items {
            arr.extend_from_slice(e);
        }
        arr
    };
    let a = dyn_array(&elems);
    let b = dyn_array(&ecs);
    let mut out = Vec::with_capacity(64usize.saturating_add(a.len()).saturating_add(b.len()));
    out.extend_from_slice(&word_usize(64));
    out.extend_from_slice(&word_usize(64usize.saturating_add(a.len())));
    out.extend_from_slice(&a);
    out.extend_from_slice(&b);
    out
}

// ------------------------------------------------------------------ ABI words

fn word_u64(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_usize(v: usize) -> [u8; 32] {
    word_u64(v as u64)
}

fn word_address(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

/// ABI `bytes`: length word, data, zero padding to a word boundary.
fn enc_bytes(data: &[u8]) -> Vec<u8> {
    let padded = data.len().div_ceil(32).saturating_mul(32);
    let total = padded.saturating_add(32);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&word_usize(data.len()));
    out.extend_from_slice(data);
    out.resize(total, 0);
    out
}

// ------------------------------------------------------------------ sealing

/// An ML-DSA-65 seed sealed at rest: Argon2id (keystore KDF v2) + AES-256-GCM
/// through `citrate_security::Aead`, AAD-bound to the account address and the
/// key's public-key hash, so a sealed blob cannot be moved onto another
/// account or key record.
#[cfg(feature = "native")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SealedPqSeed {
    pub account: String,
    pub public_key_hash: String,
    pub ciphertext: String,
    pub salt: String,
    pub nonce: String,
    pub kdf_version: u32,
}

#[cfg(feature = "native")]
fn seal_aad(kdf_version: u32, account: &str, pk_hash_hex: &str) -> Vec<u8> {
    let mut aad = b"citrate-wallet/pq-seed/v1|".to_vec();
    aad.extend_from_slice(&kdf_version.to_be_bytes());
    aad.push(b'|');
    aad.extend_from_slice(account.to_ascii_lowercase().as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(pk_hash_hex.as_bytes());
    aad
}

/// Seal `key`'s seed for `account` under `password`.
#[cfg(feature = "native")]
pub fn seal_seed(key: &PqKey, account: &str, password: &str) -> Result<SealedPqSeed, WalletError> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let salt: [u8; 16] = rand::random();
    let nonce: [u8; 12] = rand::random();
    let kdf_version = crate::keys::KDF_VERSION_CURRENT;
    let mut dk: Zeroizing<[u8; 32]> = Zeroizing::new([0u8; 32]);
    crate::keys::argon2_for_version(kdf_version)?
        .hash_password_into(password.as_bytes(), &salt, dk.as_mut())
        .map_err(|e| WalletError::Encryption(format!("Argon2 failed: {e}")))?;
    let aead = citrate_security::Aead::new(&dk)
        .map_err(|e| WalletError::Encryption(format!("AEAD init failed: {e}")))?;
    let pk_hash_hex = hex::encode(key.public_key_hash());
    let seed = key.seed();
    let ct = aead
        .seal(
            &nonce,
            seed.as_ref(),
            &seal_aad(kdf_version, account, &pk_hash_hex),
        )
        .map_err(|e| WalletError::Encryption(format!("AEAD seal failed: {e}")))?;
    Ok(SealedPqSeed {
        account: account.to_ascii_lowercase(),
        public_key_hash: pk_hash_hex,
        ciphertext: b64.encode(ct),
        salt: b64.encode(salt),
        nonce: b64.encode(nonce),
        kdf_version,
    })
}

/// Open a sealed seed and rebuild the key; refuses a blob whose key does not
/// hash to the recorded public-key hash.
#[cfg(feature = "native")]
pub fn open_seed(sealed: &SealedPqSeed, password: &str) -> Result<PqKey, WalletError> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let de = |s: &str, what: &str| {
        b64.decode(s)
            .map_err(|e| WalletError::Decryption(format!("invalid {what} base64: {e}")))
    };
    let ct = de(&sealed.ciphertext, "ciphertext")?;
    let salt = de(&sealed.salt, "salt")?;
    let nonce: [u8; 12] = de(&sealed.nonce, "nonce")?
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::Decryption("nonce must be 12 bytes".into()))?;
    let mut dk: Zeroizing<[u8; 32]> = Zeroizing::new([0u8; 32]);
    crate::keys::argon2_for_version(sealed.kdf_version)?
        .hash_password_into(password.as_bytes(), &salt, dk.as_mut())
        .map_err(|e| WalletError::Decryption(format!("Argon2 failed: {e}")))?;
    let aead = citrate_security::Aead::new(&dk)
        .map_err(|e| WalletError::Decryption(format!("AEAD init failed: {e}")))?;
    let pt = Zeroizing::new(
        aead.open(
            &nonce,
            &ct,
            &seal_aad(sealed.kdf_version, &sealed.account, &sealed.public_key_hash),
        )
        .map_err(|_| WalletError::InvalidPassword)?,
    );
    if pt.len() != 32 {
        return Err(WalletError::Decryption(
            "sealed seed must be 32 bytes".into(),
        ));
    }
    let mut seed: Zeroizing<[u8; 32]> = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(pt.as_slice());
    let key = PqKey::from_seed(&seed);
    if hex::encode(key.public_key_hash()) != sealed.public_key_hash {
        return Err(WalletError::Decryption(
            "sealed seed does not match its key hash".into(),
        ));
    }
    Ok(key)
}

// ------------------------------------------------------------------ genesis holder check

/// Runtime code of a Solady ERC-1167 clone of `implementation` (what the factory
/// deploys at every account address).
pub fn clone_runtime_code(implementation: &[u8; 20]) -> Vec<u8> {
    // Solady LibClone ERC-1167 runtime (44 bytes): the init code is
    // 602c3d8160093d39f3 || this.
    let mut code = Vec::with_capacity(44);
    code.extend_from_slice(&[
        0x3d, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x3d, 0x37, 0x36, 0x3d, 0x73,
    ]);
    code.extend_from_slice(implementation);
    code.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x3d, 0x93, 0x80, 0x3e, 0x60, 0x2a, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    code
}

/// Length of the Solady ERC-1167 clone runtime the factory deploys at every account.
pub const CLONE_RUNTIME_LEN: usize = 44;

/// `keccak256(base) + i`: the slot of element `i` of a dynamic array whose length is at
/// `base` (wrapping, as the EVM does).
fn array_slot(base: &[u8; 32], i: usize) -> [u8; 32] {
    let mut w = keccak(base);
    let mut carry = i as u128;
    for b in w.iter_mut().rev() {
        if carry == 0 {
            break;
        }
        let sum = u128::from(*b).wrapping_add(carry & 0xff);
        *b = (sum & 0xff) as u8;
        carry = (carry >> 8).wrapping_add(sum >> 8);
    }
    w
}

/// The non-zero storage words `PQAccount.initialize(cfg)` leaves in a fresh clone, sorted by
/// slot. Storage layout of `PQAccount` (chain#618, `forge inspect PQAccount storageLayout`;
/// `PQAccountGolden.t.sol::test_storage_layout_golden` asserts the same words on the real
/// contract). Byte n counts from the low-order end of the word, as Solidity packs:
///
/// | slot | contents |
/// |---|---|
/// | 0 | `_signers` length; elements at keccak256(0) + i |
/// | 1 | `threshold` (byte 0), `mode` (byte 1) |
/// | 2 | `_signerCosigners` length; elements at keccak256(2) + i |
/// | 3 | `_guardians` length; elements at keccak256(3) + i |
/// | 4 | `_guardianCosigners` length; elements at keccak256(4) + i |
/// | 5 | `guardianThreshold` (byte 0), `recoveryDelay` (bytes 1..5), `configNonce` = 1 (bytes 5..13), `_initialized` = 1 (byte 13) |
/// | 6, 7 | `pendingRecoveryHash`, `recoveryExecuteAfter`: zero |
pub fn expected_genesis_storage(cfg: &AccountConfig) -> Vec<([u8; 32], [u8; 32])> {
    let mut out: std::collections::BTreeMap<[u8; 32], [u8; 32]> = std::collections::BTreeMap::new();
    let mut put = |k: [u8; 32], v: [u8; 32]| {
        if v != [0u8; 32] {
            out.insert(k, v);
        }
    };
    let lists: [(u64, Vec<[u8; 32]>); 4] = [
        (0, cfg.signers.clone()),
        (2, cfg.signer_cosigners.iter().map(word_address).collect()),
        (3, cfg.guardians.clone()),
        (4, cfg.guardian_cosigners.iter().map(word_address).collect()),
    ];
    for (base, items) in &lists {
        let b = word_u64(*base);
        put(b, word_usize(items.len()));
        for (i, item) in items.iter().enumerate() {
            put(array_slot(&b, i), *item);
        }
    }
    // Slot 1: threshold (byte 0) | mode (byte 1); byte n is word index 31 - n.
    let mut w1 = [0u8; 32];
    w1[31] = cfg.threshold;
    w1[30] = cfg.mode as u8;
    put(word_u64(1), w1);
    // Slot 5: guardianThreshold | recoveryDelay | configNonce = 1 | _initialized = true.
    let mut w5 = [0u8; 32];
    w5[31] = cfg.guardian_threshold;
    w5[27..31].copy_from_slice(&cfg.recovery_delay.to_be_bytes());
    w5[19..27].copy_from_slice(&1u64.to_be_bytes());
    w5[18] = 1;
    put(word_u64(5), w5);
    out.into_iter().collect()
}

/// One block-0 allocation holder as the genesis builder sees it.
#[derive(Clone, Copy)]
pub struct GenesisHolder<'a> {
    /// The funded address in the allocation book.
    pub address: [u8; 20],
    /// The runtime code the builder placed at `address`, as the chain stores it (the
    /// 44-byte clone, possibly followed by zero padding).
    pub code: &'a [u8],
    /// The block-0 storage the builder placed at `address`, as (slot, value) words. A zero
    /// value is the same as an absent slot; a slot listed twice is refused.
    pub storage: &'a [([u8; 32], [u8; 32])],
    /// The committed account config and the CREATE2 user salt from the ceremony book.
    pub config: &'a AccountConfig,
    pub user_salt: [u8; 32],
}

/// The one genesis-holder book label allowed a single hybrid signer pair (threshold 1).
pub const GENESIS_SINGLE_SIGNER_LABEL: &str = "role:InitialAttestor";

/// The genesis-holder book labels allowed a single hybrid signer pair (threshold 1): the SBT
/// attestor and, for the FL coordinator service (CUTOVER G-16, citrate-pqc#31), the FL
/// coordinator and committer roles. Hot keys with limited authority, unfunded at genesis.
pub const GENESIS_SINGLE_SIGNER_LABELS: [&str; 3] = [
    GENESIS_SINGLE_SIGNER_LABEL,
    "role:FLCoordinator",
    "role:FLCommitter",
];

/// [`check_genesis_holder`] for the holder committed under book label `label`: the same
/// checks, with the config shape of [`AccountConfig::validate_genesis_holder_for`].
pub fn check_genesis_holder_for_label(
    factory: &[u8; 20],
    implementation: &[u8; 20],
    implementation_code: &[u8],
    pinned_implementation_code_hash: &[u8; 32],
    holder: &GenesisHolder<'_>,
    label: &str,
) -> Result<(), WalletError> {
    holder.config.validate_genesis_holder_for(label)?;
    check_holder_body(
        factory,
        implementation,
        implementation_code,
        pinned_implementation_code_hash,
        holder,
    )
}

/// GenesisCheck PQ-HOLDERS for one holder (owner round 3 + D1, REVIEWER-2 on #541):
/// the implementation's runtime code hashes to the pinned value, the holder address is
/// exactly the factory's CREATE2 address for its committed config and salt, the first 44
/// bytes of the code at the holder are the clone of that implementation (zero padding only
/// after them), the block-0 storage is exactly what `initialize(config)` writes
/// ([`expected_genesis_storage`]), and the config is the genesis shape with distinct
/// classical co-signers (rules 15, 16, 17). Fails closed with a reason.
pub fn check_genesis_holder(
    factory: &[u8; 20],
    implementation: &[u8; 20],
    implementation_code: &[u8],
    pinned_implementation_code_hash: &[u8; 32],
    holder: &GenesisHolder<'_>,
) -> Result<(), WalletError> {
    holder.config.validate_genesis_holder()?;
    check_holder_body(
        factory,
        implementation,
        implementation_code,
        pinned_implementation_code_hash,
        holder,
    )
}

/// Everything [`check_genesis_holder`] checks except the config shape.
fn check_holder_body(
    factory: &[u8; 20],
    implementation: &[u8; 20],
    implementation_code: &[u8],
    pinned_implementation_code_hash: &[u8; 32],
    holder: &GenesisHolder<'_>,
) -> Result<(), WalletError> {
    let bad = |what: String| Err(WalletError::KeyGeneration(format!("PQ-HOLDERS: {what}")));
    if keccak(implementation_code) != *pinned_implementation_code_hash {
        return bad("PQAccount implementation code hash does not match the pin".into());
    }
    let want = predict_account_address(factory, implementation, holder.config, &holder.user_salt);
    if want != holder.address {
        return bad(format!(
            "holder 0x{} is not the factory address 0x{} for its committed config",
            hex::encode(holder.address),
            hex::encode(want)
        ));
    }
    // Only the first 44 bytes are the clone; a chain that pads code appends zero bytes.
    let clone_ok = holder
        .code
        .split_at_checked(CLONE_RUNTIME_LEN)
        .is_some_and(|(head, tail)| {
            head == clone_runtime_code(implementation).as_slice() && tail.iter().all(|b| *b == 0)
        });
    if !clone_ok {
        return bad(format!(
            "code at 0x{} is not the PQAccount clone",
            hex::encode(holder.address)
        ));
    }
    // The stored config is exactly what initialize(config) writes, and nothing else.
    let mut got: std::collections::BTreeMap<[u8; 32], [u8; 32]> = std::collections::BTreeMap::new();
    for (k, v) in holder.storage {
        if got.insert(*k, *v).is_some() {
            return bad(format!(
                "storage at 0x{} lists slot 0x{} twice",
                hex::encode(holder.address),
                hex::encode(k)
            ));
        }
    }
    got.retain(|_, v| *v != [0u8; 32]);
    let want: std::collections::BTreeMap<[u8; 32], [u8; 32]> =
        expected_genesis_storage(holder.config)
            .into_iter()
            .collect();
    if got != want {
        return bad(format!(
            "stored config at 0x{} is not the committed config",
            hex::encode(holder.address)
        ));
    }
    Ok(())
}
