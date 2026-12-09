//! PR-S1 (ADR_CONSENSUS_PQ 4.1, owner round 3 item 2): the consensus ML-DSA-65 signer.
//!
//! Each validator holds an ML-DSA-65 key next to its Ed25519 `proposer.key`. Blocks carry a
//! seal over `"CITRATE-BLOCK-PQ-V1" || chain_id LE || genesis_hash || block_hash`, checkpoint
//! votes an ML-DSA-65 signature over the unchanged 173-byte v2 vote message, and the
//! registry bind digest D (ValidatorRegistryV2 `bindKeysDigest`) carries an ML-DSA-65 proof
//! of possession. Each use has its own FIPS 204 context, so no signature crosses uses.

use citrate_consensus::checkpoint::{canonical_vote_message, VoteBinding};
use citrate_consensus::pq_consensus::{
    bind_institution_keys_digest, bind_keys_digest, block_seal_message, mldsa_pk_hash,
    verify_bind_pop, verify_block_seal, verify_vote, vrf_key_hash, ConsensusPqKey, BLOCK_CONTEXT,
    MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN, POP_CONTEXT, VOTE_CONTEXT,
};
use citrate_consensus::types::Hash;
use zeroize::Zeroizing;

fn key(b: u8) -> ConsensusPqKey {
    ConsensusPqKey::from_seed(Zeroizing::new([b; 32]))
}

fn binding() -> VoteBinding {
    VoteBinding {
        epoch: 9,
        state_root: Hash::new([0x5a; 32]),
        accepted_root: Hash::new([0x6b; 32]),
    }
}

#[test]
fn contexts_and_sizes_are_the_adr_values() {
    assert_eq!(BLOCK_CONTEXT, b"citrate-consensus/v1/block");
    assert_eq!(VOTE_CONTEXT, b"citrate-consensus/v1/vote");
    assert_eq!(POP_CONTEXT, b"citrate-validator-pq-pop/v1");
    assert_eq!(MLDSA65_PUBLIC_KEY_LEN, 1952);
    assert_eq!(MLDSA65_SIGNATURE_LEN, 3309);
    let m = block_seal_message(40204, &Hash::new([1; 32]), &Hash::new([2; 32]));
    assert_eq!(m.len(), 19 + 8 + 32 + 32);
    assert_eq!(&m[..19], b"CITRATE-BLOCK-PQ-V1");
    assert_eq!(&m[19..27], &40204u64.to_le_bytes());
    assert_eq!(&m[27..59], &[1u8; 32]);
    assert_eq!(&m[59..], &[2u8; 32]);
}

#[test]
fn block_seal_signs_and_verifies_and_binds_chain_genesis_and_hash() {
    let k = key(1);
    let (g, h) = (Hash::new([0x11; 32]), Hash::new([0x22; 32]));
    let sig = k.sign_block_seal(40204, &g, &h).expect("sign");
    let pk = k.public_key();
    assert!(verify_block_seal(pk, 40204, &g, &h, &sig));
    assert!(!verify_block_seal(pk, 40205, &g, &h, &sig), "other chain");
    assert!(
        !verify_block_seal(pk, 40204, &Hash::new([0x12; 32]), &h, &sig),
        "other genesis"
    );
    assert!(
        !verify_block_seal(pk, 40204, &g, &Hash::new([0x23; 32]), &sig),
        "other block"
    );
    assert!(
        !verify_block_seal(key(2).public_key(), 40204, &g, &h, &sig),
        "other key"
    );
    let mut bad = sig;
    bad[0] ^= 1;
    assert!(!verify_block_seal(pk, 40204, &g, &h, &bad), "tampered");
}

#[test]
fn vote_signature_covers_the_unchanged_173_byte_vote_message() {
    let k = key(3);
    let (g, h) = (Hash::new([0x31; 32]), Hash::new([0x32; 32]));
    let sig = k.sign_vote(40204, &g, 77, &h, &binding()).expect("sign");
    let pk = k.public_key();
    assert!(verify_vote(pk, 40204, &g, 77, &h, &binding(), &sig));
    assert_eq!(
        canonical_vote_message(40204, &g, 77, &h, &binding()).len(),
        173,
        "layout unchanged"
    );
    assert!(
        !verify_vote(pk, 40204, &g, 78, &h, &binding(), &sig),
        "height"
    );
    let mut other = binding();
    other.epoch = 10;
    assert!(!verify_vote(pk, 40204, &g, 77, &h, &other, &sig), "epoch");
    assert!(!verify_vote(pk, 1, &g, 77, &h, &binding(), &sig), "chain");
}

#[test]
fn no_signature_crosses_uses() {
    let k = key(4);
    let pk = k.public_key();
    let (g, h) = (Hash::new([0x41; 32]), Hash::new([0x42; 32]));
    // A block seal is not a vote, and neither is a proof of possession.
    let seal = k.sign_block_seal(40204, &g, &h).expect("seal");
    assert!(!verify_vote(pk, 40204, &g, 0, &h, &binding(), &seal));
    let d = [0x43u8; 32];
    assert!(!verify_bind_pop(pk, &d, &seal));
    let pop = k.sign_bind_pop(&d).expect("pop");
    assert!(verify_bind_pop(pk, &d, &pop));
    assert!(!verify_block_seal(pk, 40204, &g, &h, &pop));
    let vote = k.sign_vote(40204, &g, 0, &h, &binding()).expect("vote");
    assert!(!verify_block_seal(pk, 40204, &g, &h, &vote));
    assert!(!verify_bind_pop(pk, &d, &vote));
}

#[test]
fn signing_is_hedged_two_signatures_over_one_message_differ() {
    let k = key(5);
    let (g, h) = (Hash::new([0x51; 32]), Hash::new([0x52; 32]));
    let a = k.sign_block_seal(40204, &g, &h).expect("a");
    let b = k.sign_block_seal(40204, &g, &h).expect("b");
    assert_ne!(a, b, "fresh randomness per signature (FIPS 204 hedged)");
    assert!(verify_block_seal(k.public_key(), 40204, &g, &h, &a));
    assert!(verify_block_seal(k.public_key(), 40204, &g, &h, &b));
}

#[test]
fn keys_come_from_a_32_byte_seed_and_generate_fresh() {
    assert_eq!(key(6).public_key(), key(6).public_key(), "seed-determined");
    assert_ne!(key(6).public_key(), key(7).public_key());
    assert!(ConsensusPqKey::from_seed_bytes(&[0u8; 31]).is_err());
    assert!(ConsensusPqKey::from_seed_bytes(&[0u8; 33]).is_err());
    assert_eq!(
        ConsensusPqKey::from_seed_bytes(&[6u8; 32])
            .expect("32 bytes")
            .public_key(),
        key(6).public_key()
    );
    let a = ConsensusPqKey::generate().expect("csprng");
    let b = ConsensusPqKey::generate().expect("csprng");
    assert_ne!(a.public_key(), b.public_key());
    // Debug never prints the seed.
    let dbg = format!("{:?}", key(6));
    assert!(dbg.contains("redacted"), "{dbg}");
    assert!(!dbg.contains(&"06".repeat(8)), "{dbg}");
}

/// Byte-for-byte equal to ValidatorRegistryV2 (chain#548) `bindKeysDigest` /
/// `bindInstitutionKeysDigest`. The type hashes and `vrfKeyHash = keccak256(abi.encode(x, y))`
/// are pinned to foundry `cast keccak` / `cast abi-encode` golden values over the contract's
/// type strings (build host 2, 2026-12-08). The digest is checked against an independent
/// `abi.encode` of the nine words at a bind nonce drawn at run time (no fixed nonce).
#[test]
fn bind_digests_match_the_registry_encoding() {
    use citrate_consensus::pq_consensus::{BIND_INSTITUTION_KEYS_TYPE, BIND_KEYS_TYPE};
    use sha3::{Digest, Keccak256};
    let keccak = |b: &[u8]| -> [u8; 32] { Keccak256::digest(b).into() };
    assert_eq!(
        hex::encode(keccak(BIND_KEYS_TYPE.as_bytes())),
        "533a6df219719783b4f2371e0a7bb1ba727f6d4feefffe43768f116ca46888d8"
    );
    assert_eq!(
        hex::encode(keccak(BIND_INSTITUTION_KEYS_TYPE.as_bytes())),
        "b0c77db802a39db136e72f01a4504499b15666de75716f76d247a1853cf1b1af"
    );
    let vh = vrf_key_hash(&[0x44; 32], &[0x55; 32]);
    assert_eq!(
        hex::encode(vh),
        "60c25b70d66af589f985b3cf4732585b8f7ecea5df88cb12368650edfe7e6f50"
    );
    // mldsaPkHash = keccak256(pk).
    assert_eq!(
        hex::encode(mldsa_pk_hash(&[0u8; 3])),
        "99ff0d9125e1fc9531a11262e15aeb2c60509a078c4cc4c64cefdfb06ff68647"
    );
    let nonce = rand::random::<u64>();
    let word = |v: u64| {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&v.to_be_bytes());
        w
    };
    let mut registry = [0u8; 32];
    registry[12..].copy_from_slice(&[0x11; 20]);
    let mut token = [0u8; 32];
    token[31] = 7;
    let encode = |type_str: &str, holder: &[u8; 32]| {
        let mut e = Vec::new();
        for w in [
            keccak(type_str.as_bytes()),
            word(40204),
            registry,
            *holder,
            [0x22; 32],
            [0x33; 32],
            vh,
            [0x66; 32],
            word(nonce),
        ] {
            e.extend_from_slice(&w);
        }
        keccak(&e)
    };
    let d = bind_keys_digest(
        40204,
        &[0x11; 20],
        &token,
        &[0x22; 32],
        &[0x33; 32],
        &vh,
        &[0x66; 32],
        nonce,
    );
    assert_eq!(d, encode(BIND_KEYS_TYPE, &token));
    let di = bind_institution_keys_digest(
        40204,
        &[0x11; 20],
        &[0x77; 32],
        &[0x22; 32],
        &[0x33; 32],
        &vh,
        &[0x66; 32],
        nonce,
    );
    assert_eq!(di, encode(BIND_INSTITUTION_KEYS_TYPE, &[0x77; 32]));
    assert_ne!(
        d, di,
        "the two typehashes separate token and institution binds"
    );
}

/// Whole-digest goldens: the Rust bind digests equal ValidatorRegistryV2's for fixed inputs.
/// The inputs and expected digests are loaded from tests/fixtures/vr2_bind_digest_vectors.json
/// (foundry `cast` over the contract's type strings), so the expected values are independent
/// of the code under test.
#[test]
fn bind_digests_match_the_registry_golden_fixture() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/vr2_bind_digest_vectors.json"
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("fixture")).expect("json");
    let w32 = |v: &serde_json::Value| -> [u8; 32] {
        hex::decode(&v.as_str().expect("hex")[2..])
            .expect("hex")
            .try_into()
            .expect("32 bytes")
    };
    let mut seen = Vec::new();
    for v in doc["vectors"].as_array().expect("vectors") {
        let registry: [u8; 20] = hex::decode(&v["registry"].as_str().expect("registry")[2..])
            .expect("hex")
            .try_into()
            .expect("20 bytes");
        let chain_id = v["chain_id"].as_u64().expect("chain id");
        let nonce = v["nonce"].as_u64().expect("nonce");
        let vh = vrf_key_hash(&w32(&v["vrf_x"]), &w32(&v["vrf_y"]));
        assert_eq!(vh, w32(&v["expected_vrf_key_hash"]));
        let args = (
            &w32(&v["holder"]),
            &w32(&v["node_id"]),
            &w32(&v["ed_key"]),
            &w32(&v["mldsa_pk_hash"]),
        );
        let d = match v["kind"].as_str().expect("kind") {
            "bindKeys" => bind_keys_digest(
                chain_id, &registry, args.0, args.1, args.2, &vh, args.3, nonce,
            ),
            "bindInstitutionKeys" => bind_institution_keys_digest(
                chain_id, &registry, args.0, args.1, args.2, &vh, args.3, nonce,
            ),
            other => panic!("unknown kind {other}"),
        };
        assert_eq!(d, w32(&v["expected_digest"]), "{}", v["kind"]);
        seen.push(v["kind"].as_str().expect("kind").to_string());
    }
    assert_eq!(
        seen,
        ["bindKeys", "bindInstitutionKeys"],
        "both digests covered"
    );
}
