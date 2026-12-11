//! ADR_PQ_ACCOUNTS_2026-12-07 (W1): wallet-core reproduces the PQ account
//! contracts byte for byte. Every constant below is asserted by
//! `contracts/test/aa/pq/PQAccountGolden.t.sol` against the real `PQAccount`,
//! Solady `LibClone` and the EntryPoint v0.7 runtime, so the two sides cannot
//! drift. The ML-DSA-65 key-generation answer is NIST ACVP ML-DSA-keyGen-FIPS204
//! tcId 26 (the vector citrate-pqc vendors).

use citrate_wallet_core::pq_account::{
    encode_signature, erc1271_digest, pack_u128_pair, predict_account_address, recovery_digest,
    user_op_hash, verify_digest, AccountConfig, Mode, PackedUserOp, PqContext, PqKey, PqSigPart,
    CTX_1271, CTX_RECOVERY, CTX_USEROP, PUBLIC_KEY_LEN, SIGNATURE_LEN,
};
use sha3::{Digest, Keccak256};

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).expect("hex").try_into().expect("32 bytes")
}

fn h20(s: &str) -> [u8; 20] {
    hex::decode(s).expect("hex").try_into().expect("20 bytes")
}

fn golden_config() -> AccountConfig {
    AccountConfig {
        signers: vec![[0x11; 32], [0x22; 32]],
        signer_cosigners: vec![
            h20("000000000000000000000000000000000000c051"),
            h20("000000000000000000000000000000000000c052"),
        ],
        threshold: 2,
        mode: Mode::Hybrid,
        guardians: vec![[0x33; 32], [0x44; 32]],
        guardian_cosigners: vec![
            h20("0000000000000000000000000000000000006a01"),
            h20("0000000000000000000000000000000000006a02"),
        ],
        guardian_threshold: 2,
        recovery_delay: 14 * 86_400,
    }
}

const ACCOUNT: &str = "acc0000000000000000000000000000000000001";
const CHAIN: u64 = 40204;

#[test]
fn config_hash_matches_contract() {
    let c = golden_config();
    c.validate().expect("valid");
    assert_eq!(
        hex::encode(c.config_hash()),
        "99815600fe3815718a957b2c2ca12d8af08ef684cc9322a4c152cb2540975c8b"
    );
}

#[test]
fn factory_address_matches_contract() {
    let mut salt = [0u8; 32];
    salt[31] = 1;
    let a = predict_account_address(
        &h20("fac7000000000000000000000000000000000001"),
        &h20("1111111111111111111111111111111111111111"),
        &golden_config(),
        &salt,
    );
    assert_eq!(hex::encode(a), "5ad411c52af440461adc66c13078afb6801ba843");
}

#[test]
fn erc1271_and_recovery_digests_match_contract() {
    let hello: [u8; 32] = Keccak256::digest(b"hello").into();
    assert_eq!(
        hex::encode(erc1271_digest(&h20(ACCOUNT), CHAIN, &hello)),
        "a3665ec1bc9b62c7b0fe5e71dcf84cf95bbf694131ce0a3ba0efc0e5348da15b"
    );
    assert_eq!(
        hex::encode(recovery_digest(
            &h20(ACCOUNT),
            CHAIN,
            0,
            &golden_config().config_hash()
        )),
        "e27001220f184c8a2ea08d07d7c0680513d4d44cf0056e9dab927c7dbab5beed"
    );
}

#[test]
fn user_op_hash_matches_entrypoint_v07() {
    let mut nonce = [0u8; 32];
    nonce[31] = 5;
    let mut pvg = [0u8; 32];
    pvg[24..].copy_from_slice(&100_000u64.to_be_bytes());
    let op = PackedUserOp {
        sender: h20(ACCOUNT),
        nonce,
        init_code: vec![0xaa, 0xbb],
        call_data: vec![0xb6, 0x1d, 0x27, 0xf6],
        account_gas_limits: pack_u128_pair(2_000_000, 500_000),
        pre_verification_gas: pvg,
        gas_fees: pack_u128_pair(1_000_000_000, 2_000_000_000),
        paymaster_and_data: Vec::new(),
        signature: Vec::new(),
    };
    assert_eq!(
        hex::encode(user_op_hash(
            &op,
            &h20("0000000071727de22e5e9d8baf0edac6f37da032"),
            CHAIN
        )),
        "e5b26d710d79216df9dbbebb6ab998c262432cffe76fc12d494fbfd270973fdf"
    );
}

#[test]
fn signature_encoding_matches_abi_encode() {
    let parts = [
        // Given out of order: the encoder sorts by index as the contract requires.
        PqSigPart {
            index: 1,
            public_key: vec![0u8; 33],
            signature: vec![0xff],
            ecdsa: vec![0xd1],
        },
        PqSigPart {
            index: 0,
            public_key: vec![1, 2, 3, 4],
            signature: vec![0x0a, 0x0b],
            ecdsa: vec![0xc0, 0xc0, 0xc0],
        },
    ];
    let enc = encode_signature(&parts);
    assert_eq!(enc.len(), 864);
    assert_eq!(
        hex::encode(Keccak256::digest(&enc)),
        "79d6a00a1d619335a5c2984b2ec29989b1faa198199df4c03edc78f6c33b4f5d"
    );
}

#[test]
fn keygen_matches_acvp_tc26() {
    let key = PqKey::from_seed(&h32(
        "a991fd42b071d49c48ae3e75c647459e0daad1e1ba356a04801912d3294bcff8",
    ));
    assert_eq!(key.public_key().len(), PUBLIC_KEY_LEN);
    assert_eq!(
        hex::encode(&key.public_key()[..16]),
        "36db0b5dce98bd190cb139e80b71b49c"
    );
    assert_eq!(
        hex::encode(key.public_key_hash()),
        "65e76553456f2ea9a44b190ecfa22c2bc317ca2c1112a4b33b9100b990e29176"
    );
}

#[test]
fn sign_verifies_only_under_its_context_and_digest() {
    let key = PqKey::from_seed(&[7u8; 32]);
    let d = [0x42u8; 32];
    let sig = key.sign_digest(PqContext::UserOp, &d).expect("sign");
    assert_eq!(sig.len(), SIGNATURE_LEN);
    assert!(verify_digest(key.public_key(), CTX_USEROP, &d, &sig));
    assert!(!verify_digest(key.public_key(), CTX_1271, &d, &sig));
    assert!(!verify_digest(key.public_key(), CTX_RECOVERY, &d, &sig));
    assert!(!verify_digest(
        key.public_key(),
        CTX_USEROP,
        &[0x43; 32],
        &sig
    ));
    let other = PqKey::from_seed(&[8u8; 32]);
    assert!(!verify_digest(other.public_key(), CTX_USEROP, &d, &sig));
    // Hedged signing: two signatures differ, both verify.
    let sig2 = key.sign_digest(PqContext::UserOp, &d).expect("sign");
    assert_ne!(sig.to_vec(), sig2.to_vec());
    assert!(verify_digest(key.public_key(), CTX_USEROP, &d, &sig2));
    // Only the three account contexts exist (PqContext); nothing else can be signed.
    assert_eq!(PqContext::Recovery.bytes(), CTX_RECOVERY);
}

#[test]
fn config_validation_mirrors_contract_codes() {
    let code = |c: &AccountConfig| match c.validate() {
        Ok(()) => 0,
        Err(e) => {
            let s = e.to_string();
            s[s.rfind('(').expect("code") + 1..s.rfind(')').expect("code")]
                .parse::<u8>()
                .expect("numeric code")
        }
    };
    let ok = golden_config();
    assert_eq!(code(&ok), 0);
    let mut c = ok.clone();
    c.signers.clear();
    assert_eq!(code(&c), 1);
    let mut c = ok.clone();
    c.signers.reverse();
    assert_eq!(code(&c), 2);
    assert_eq!(code(&c.clone().normalized()), 0, "normalized sorts");
    let mut c = ok.clone();
    c.threshold = 3;
    assert_eq!(code(&c), 3);
    let mut c = ok.clone();
    c.signer_cosigners.pop();
    assert_eq!(code(&c), 4);
    let mut c = ok.clone();
    c.signer_cosigners[1] = [0; 20];
    assert_eq!(code(&c), 13);
    let mut c = ok.clone();
    c.signer_cosigners[1] = c.signer_cosigners[0];
    assert_eq!(code(&c), 15);
    let mut c = ok.clone();
    c.guardian_threshold = 1;
    assert_eq!(code(&c), 14);
    let mut c = ok.clone();
    c.mode = Mode::PqOnly;
    assert_eq!(code(&c), 5);
    let mut c = ok.clone();
    c.guardian_threshold = 0;
    assert_eq!(code(&c), 8);
    let mut c = ok.clone();
    c.recovery_delay = 86_400;
    assert_eq!(code(&c), 9);
    let mut c = ok.clone();
    c.guardians[0] = [0x22; 32];
    c.guardians.sort_unstable();
    assert_eq!(code(&c), 10);
    let mut c = ok.clone();
    c.guardian_cosigners.clear();
    assert_eq!(code(&c), 11);
    let mut c = ok.clone();
    c.guardian_cosigners[0] = [0; 20];
    assert_eq!(code(&c), 12);
    // Rule 16: two guardians may not share one classical key.
    let mut c = ok.clone();
    c.guardian_cosigners[1] = c.guardian_cosigners[0];
    assert_eq!(code(&c), 16);
    // Rule 17: a classical key is never both a signer and a guardian co-signer.
    let mut c = ok.clone();
    c.guardian_cosigners[1] = c.signer_cosigners[0];
    assert_eq!(code(&c), 17);
    // Rule order matches the contract: zero (12) before duplicate (16) before cross-set (17).
    let mut c = ok.clone();
    c.guardian_cosigners = vec![c.signer_cosigners[0], [0; 20]];
    assert_eq!(code(&c), 12);
    let mut c = ok.clone();
    c.guardian_cosigners = vec![c.signer_cosigners[0], c.signer_cosigners[0]];
    assert_eq!(code(&c), 16);
    // The contract checks signers and guardians one index at a time, so with several broken
    // rules the first failing index decides (sharp-edges pass, 2026-12-08).
    let mut c = ok.clone();
    c.signers = vec![[0x11; 32], [0x22; 32], [0x23; 32]];
    c.signer_cosigners = vec![[0xa1; 20], [0xa1; 20], [0; 20]];
    assert_eq!(code(&c), 15, "duplicate at index 1 before zero at index 2");
    let mut c = ok.clone();
    c.guardians = vec![[0x22; 32], [0x21; 32]];
    assert_eq!(
        code(&c),
        10,
        "guardian 0 is a signer before guardian 1 is out of order"
    );
}

/// `PQAccountGolden.t.sol::test_storage_layout_golden` asserts the same words against the
/// real clone after `initialize`.
#[test]
fn genesis_storage_matches_contract_layout() {
    use citrate_wallet_core::pq_account::expected_genesis_storage;
    let c = golden_config();
    let got: std::collections::BTreeMap<[u8; 32], [u8; 32]> =
        expected_genesis_storage(&c).into_iter().collect();
    let word = |v: u128| {
        let mut w = [0u8; 32];
        w[16..].copy_from_slice(&v.to_be_bytes());
        w
    };
    let elem = |base: u128, i: u128| {
        let start = Keccak256::digest(word(base));
        let mut w: [u8; 32] = start.into();
        // keccak256(slot) + i, i small: add into the low bytes with carry.
        let mut carry = i;
        for b in w.iter_mut().rev() {
            let s = u128::from(*b) + (carry & 0xff);
            *b = (s & 0xff) as u8;
            carry = (carry >> 8) + (s >> 8);
            if carry == 0 {
                break;
            }
        }
        w
    };
    let addr = |a: [u8; 20]| {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(&a);
        w
    };
    let mut want = std::collections::BTreeMap::new();
    for base in [0u128, 2, 3, 4] {
        want.insert(word(base), word(2));
    }
    for i in 0..2usize {
        want.insert(elem(0, i as u128), c.signers[i]);
        want.insert(elem(2, i as u128), addr(c.signer_cosigners[i]));
        want.insert(elem(3, i as u128), c.guardians[i]);
        want.insert(elem(4, i as u128), addr(c.guardian_cosigners[i]));
    }
    want.insert(word(1), word(0x0102));
    want.insert(word(5), word(0x0100_0000_0000_0000_0100_1275_0002));
    assert_eq!(got, want);
}

#[test]
fn genesis_holder_shape_is_enforced() {
    let g = |i: u8| [i; 32];
    let holder = AccountConfig {
        signers: (1..=5).map(g).collect(),
        signer_cosigners: (0xc1..=0xc5).map(|b| [b; 20]).collect(),
        threshold: 3,
        mode: Mode::Hybrid,
        guardians: (6..=8).map(g).collect(),
        guardian_threshold: 2,
        recovery_delay: 14 * 86_400,
        guardian_cosigners: vec![[0x61; 20], [0x62; 20], [0x63; 20]],
    };
    holder
        .validate_genesis_holder()
        .expect("owner round 3 shape");
    let mut c = holder.clone();
    c.guardians.clear();
    c.guardian_cosigners.clear();
    c.guardian_threshold = 0;
    c.recovery_delay = 0;
    assert!(
        c.validate_genesis_holder().is_err(),
        "guardian-less holder refused (PQB-12)"
    );
    let mut c = holder.clone();
    c.recovery_delay = 13 * 86_400;
    assert!(c.validate_genesis_holder().is_err(), "14-day timelock");
    let mut c = holder.clone();
    c.threshold = 2;
    assert!(c.validate_genesis_holder().is_err(), "3-of-5");
    let single = AccountConfig::single([1; 32], Mode::Hybrid, Some([0xc0; 20]));
    single
        .validate()
        .expect("a user account may have no guardians");
    assert!(single.validate_genesis_holder().is_err());
}

/// Lead decision 2026-12-09 (soak; citrate-pqc#30): `role:InitialAttestor` is the ONE
/// genesis holder with a single hybrid signer pair (threshold 1); its guardians stay 3 hybrid
/// pairs, 2-of-3, 14-day delay. Every other label stays 3-of-5.
#[test]
fn only_the_initial_attestor_label_may_be_one_of_one() {
    use citrate_wallet_core::pq_account::GENESIS_SINGLE_SIGNER_LABELS;
    // CUTOVER G-16 / citrate-pqc#31: the FL coordinator and committer roles are hot, limited
    // authority, 1-of-1 like the attestor.
    assert_eq!(
        GENESIS_SINGLE_SIGNER_LABELS.to_vec(),
        vec![
            "role:InitialAttestor",
            "role:FLCoordinator",
            "role:FLCommitter"
        ]
    );
    let g = |i: u8| [i; 32];
    let att = AccountConfig {
        signers: vec![g(1)],
        signer_cosigners: vec![[0xc1; 20]],
        threshold: 1,
        mode: Mode::Hybrid,
        guardians: (6..=8).map(g).collect(),
        guardian_threshold: 2,
        recovery_delay: 14 * 86_400,
        guardian_cosigners: vec![[0x61; 20], [0x62; 20], [0x63; 20]],
    };
    att.validate_genesis_holder_for("role:InitialAttestor")
        .expect("the attestor: 1 hybrid signer, 2-of-3 hybrid guardians, 14 days");
    for fl in ["role:FLCoordinator", "role:FLCommitter"] {
        att.validate_genesis_holder_for(fl)
            .expect("the FL roles: the same 1-of-1 shape");
    }
    assert!(
        att.validate_genesis_holder().is_err(),
        "unlabelled: still 3-of-5"
    );
    for other in [
        "role:Guardian",
        "role:Emergency",
        "role:PaymasterOwner",
        "RESERVE_A",
        "producer:0",
        "beneficiary:TeamVesting",
        "role:initialattestor",
        "",
    ] {
        assert!(
            att.validate_genesis_holder_for(other).is_err(),
            "{other:?} may not be 1-of-1"
        );
    }
    // The attestor's shape is exact: not 3-of-5, not PQ-only, guardians and delay unchanged.
    let five = AccountConfig {
        signers: (1..=5).map(g).collect(),
        signer_cosigners: (0xc1..=0xc5).map(|b| [b; 20]).collect(),
        threshold: 3,
        ..att.clone()
    };
    five.validate_genesis_holder_for("RESERVE_A")
        .expect("3-of-5 elsewhere");
    assert!(
        five.validate_genesis_holder_for("role:InitialAttestor")
            .is_err(),
        "exactly 1-of-1"
    );
    for fl in ["role:FLCoordinator", "role:FLCommitter"] {
        assert!(
            five.validate_genesis_holder_for(fl).is_err(),
            "{fl}: exactly 1-of-1"
        );
    }
    let mut two = five.clone();
    two.threshold = 2;
    assert!(
        two.validate_genesis_holder_for("RESERVE_A").is_err(),
        "threshold < 3 refused"
    );
    let mut c = att.clone();
    c.mode = Mode::PqOnly;
    c.signer_cosigners.clear();
    assert!(
        c.validate_genesis_holder_for("role:InitialAttestor")
            .is_err(),
        "hybrid"
    );
    let mut c = att.clone();
    c.guardians.pop();
    c.guardian_cosigners.pop();
    assert!(
        c.validate_genesis_holder_for("role:InitialAttestor")
            .is_err(),
        "3 guardians"
    );
    let mut c = att.clone();
    c.recovery_delay = 15 * 86_400;
    assert!(
        c.validate_genesis_holder_for("role:InitialAttestor")
            .is_err(),
        "14 days"
    );
    let mut c = att.clone();
    c.guardian_threshold = 1;
    assert!(
        c.validate_genesis_holder_for("role:InitialAttestor")
            .is_err(),
        "2-of-3"
    );
}

#[test]
fn the_labelled_holder_check_admits_the_attestor_only() {
    use citrate_wallet_core::pq_account::{
        check_genesis_holder, check_genesis_holder_for_label, clone_runtime_code,
        expected_genesis_storage, GenesisHolder,
    };
    let g = |i: u8| [i; 32];
    let cfg = AccountConfig {
        signers: vec![g(1)],
        signer_cosigners: vec![[0xc1; 20]],
        threshold: 1,
        mode: Mode::Hybrid,
        guardians: (6..=8).map(g).collect(),
        guardian_threshold: 2,
        recovery_delay: 14 * 86_400,
        guardian_cosigners: vec![[0x61; 20], [0x62; 20], [0x63; 20]],
    };
    let factory = h20("fac7000000000000000000000000000000000001");
    let implementation = h20("1111111111111111111111111111111111111111");
    let impl_code = b"pqaccount runtime (placeholder bytes for the pin test)".to_vec();
    let pin: [u8; 32] = Keccak256::digest(&impl_code).into();
    let salt = [9u8; 32];
    let code = clone_runtime_code(&implementation);
    let storage = expected_genesis_storage(&cfg);
    let h = GenesisHolder {
        address: predict_account_address(&factory, &implementation, &cfg, &salt),
        code: &code,
        storage: &storage,
        config: &cfg,
        user_salt: salt,
    };
    check_genesis_holder_for_label(
        &factory,
        &implementation,
        &impl_code,
        &pin,
        &h,
        "role:InitialAttestor",
    )
    .expect("the attestor");
    assert!(check_genesis_holder_for_label(
        &factory,
        &implementation,
        &impl_code,
        &pin,
        &h,
        "role:Guardian"
    )
    .is_err());
    assert!(
        check_genesis_holder(&factory, &implementation, &impl_code, &pin, &h).is_err(),
        "unlabelled: strict"
    );
}

#[cfg(feature = "native")]
#[test]
fn sealed_seed_round_trip_and_binding() {
    use citrate_wallet_core::pq_account::{open_seed, seal_seed};
    // Passwords are drawn per run (no credential literal in the repository; CodeQL
    // rust/hard-coded-cryptographic-value), the wrong one distinct from the right one.
    let pw = hex::encode(rand::random::<[u8; 16]>());
    let wrong = loop {
        let w = hex::encode(rand::random::<[u8; 16]>());
        if w != pw {
            break w;
        }
    };
    let key = PqKey::from_seed(&[9u8; 32]);
    let sealed = seal_seed(&key, "0xACC0000000000000000000000000000000000001", &pw).expect("seal");
    assert!(!sealed.ciphertext.contains(&hex::encode([9u8; 32])));
    let back = open_seed(&sealed, &pw).expect("open");
    assert_eq!(back.public_key_hash(), key.public_key_hash());
    assert!(open_seed(&sealed, &wrong).is_err(), "wrong password");
    let mut moved = sealed.clone();
    moved.account = "0xacc0000000000000000000000000000000000002".into();
    assert!(open_seed(&moved, &pw).is_err(), "AAD binds the account");
    let mut swapped = sealed;
    swapped.public_key_hash = hex::encode(PqKey::from_seed(&[10u8; 32]).public_key_hash());
    assert!(open_seed(&swapped, &pw).is_err(), "AAD binds the key hash");
}

#[test]
fn genesis_holder_check_pins_code_and_create2_address() {
    use citrate_wallet_core::pq_account::{
        check_genesis_holder, clone_runtime_code, expected_genesis_storage, GenesisHolder,
    };
    let g = |i: u8| [i; 32];
    let cfg = AccountConfig {
        signers: (1..=5).map(g).collect(),
        signer_cosigners: (0xc1..=0xc5).map(|b| [b; 20]).collect(),
        threshold: 3,
        mode: Mode::Hybrid,
        guardians: (6..=8).map(g).collect(),
        guardian_threshold: 2,
        recovery_delay: 14 * 86_400,
        guardian_cosigners: vec![[0x61; 20], [0x62; 20], [0x63; 20]],
    };
    let factory = h20("fac7000000000000000000000000000000000001");
    let implementation = h20("1111111111111111111111111111111111111111");
    let impl_code = b"pqaccount runtime (placeholder bytes for the pin test)".to_vec();
    let pin: [u8; 32] = Keccak256::digest(&impl_code).into();
    let salt = [9u8; 32];
    let addr = predict_account_address(&factory, &implementation, &cfg, &salt);
    let code = clone_runtime_code(&implementation);
    assert_eq!(code.len(), 44);
    // The runtime is the tail of the Solady init code whose hash the factory uses.
    let mut init = vec![0x60, 0x2c, 0x3d, 0x81, 0x60, 0x09, 0x3d, 0x39, 0xf3];
    init.extend_from_slice(&code);
    assert_eq!(
        <[u8; 32]>::from(Keccak256::digest(&init)),
        citrate_wallet_core::pq_account::clone_init_code_hash(&implementation)
    );
    let storage = expected_genesis_storage(&cfg);
    let ok = GenesisHolder {
        address: addr,
        code: &code,
        storage: &storage,
        config: &cfg,
        user_salt: salt,
    };
    check_genesis_holder(&factory, &implementation, &impl_code, &pin, &ok).expect("valid holder");

    // The chain may store code padded with zero bytes: only the first 44 bytes are the clone.
    let mut padded = code.clone();
    padded.extend_from_slice(&[0u8; 33]);
    let p = GenesisHolder {
        code: &padded,
        ..ok
    };
    check_genesis_holder(&factory, &implementation, &impl_code, &pin, &p).expect("zero padding");
    let mut tail = padded.clone();
    tail[50] = 0x5b;
    let t = GenesisHolder { code: &tail, ..ok };
    assert!(
        check_genesis_holder(&factory, &implementation, &impl_code, &pin, &t).is_err(),
        "non-zero bytes after the clone"
    );
    let short = GenesisHolder {
        code: &code[..43],
        ..ok
    };
    assert!(check_genesis_holder(&factory, &implementation, &impl_code, &pin, &short).is_err());

    // The block-0 stored config must be exactly what initialize(cfg) writes.
    let mut extra = storage.clone();
    extra.push(([0xee; 32], [1; 32]));
    let x = GenesisHolder {
        storage: &extra,
        ..ok
    };
    assert!(
        check_genesis_holder(&factory, &implementation, &impl_code, &pin, &x).is_err(),
        "extra storage slot"
    );
    let mut other = cfg.clone();
    other.signers[4] = [0x09; 32];
    let other_storage = expected_genesis_storage(&other);
    let y = GenesisHolder {
        storage: &other_storage,
        ..ok
    };
    assert!(
        check_genesis_holder(&factory, &implementation, &impl_code, &pin, &y).is_err(),
        "stored signers differ from the committed config"
    );
    let missing = &storage[1..];
    let z = GenesisHolder {
        storage: missing,
        ..ok
    };
    assert!(check_genesis_holder(&factory, &implementation, &impl_code, &pin, &z).is_err());
    let mut zero_written = storage.clone();
    zero_written.push(([0xef; 32], [0; 32]));
    let zw = GenesisHolder {
        storage: &zero_written,
        ..ok
    };
    check_genesis_holder(&factory, &implementation, &impl_code, &pin, &zw)
        .expect("an explicit zero word is the same as an absent slot");

    // Distinct co-signers: a shared guardian classical key is refused even when the
    // address, code and storage all match that (bad) config.
    let mut shared = cfg.clone();
    shared.guardian_cosigners[2] = shared.guardian_cosigners[0];
    let shared_addr = predict_account_address(&factory, &implementation, &shared, &salt);
    let shared_storage = expected_genesis_storage(&shared);
    let sh = GenesisHolder {
        address: shared_addr,
        code: &code,
        storage: &shared_storage,
        config: &shared,
        user_salt: salt,
    };
    assert!(
        check_genesis_holder(&factory, &implementation, &impl_code, &pin, &sh).is_err(),
        "two guardians share a classical key"
    );
    let mut cross = cfg.clone();
    cross.guardian_cosigners[1] = cross.signer_cosigners[3];
    let cross_addr = predict_account_address(&factory, &implementation, &cross, &salt);
    let cross_storage = expected_genesis_storage(&cross);
    let cr = GenesisHolder {
        address: cross_addr,
        code: &code,
        storage: &cross_storage,
        config: &cross,
        user_salt: salt,
    };
    assert!(
        check_genesis_holder(&factory, &implementation, &impl_code, &pin, &cr).is_err(),
        "a classical key in both sets"
    );

    let wrong_pin = [0u8; 32];
    assert!(check_genesis_holder(&factory, &implementation, &impl_code, &wrong_pin, &ok).is_err());
    let moved = GenesisHolder {
        address: [0x77; 20],
        ..ok
    };
    assert!(
        check_genesis_holder(&factory, &implementation, &impl_code, &pin, &moved).is_err(),
        "address not CREATE2-derived"
    );
    let eoa = GenesisHolder { code: &[], ..ok };
    assert!(
        check_genesis_holder(&factory, &implementation, &impl_code, &pin, &eoa).is_err(),
        "no code (EOA)"
    );
    let mut weak = cfg.clone();
    weak.recovery_delay = 30 * 86_400;
    let weak_addr = predict_account_address(&factory, &implementation, &weak, &salt);
    let weak_storage = expected_genesis_storage(&weak);
    let w = GenesisHolder {
        address: weak_addr,
        code: &code,
        storage: &weak_storage,
        config: &weak,
        user_salt: salt,
    };
    assert!(
        check_genesis_holder(&factory, &implementation, &impl_code, &pin, &w).is_err(),
        "not the genesis shape"
    );
}
