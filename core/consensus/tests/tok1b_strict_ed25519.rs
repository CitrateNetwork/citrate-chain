//! TOK1B strict ed25519 (block signatures and the 0x0120 precompile on a TOK1B genesis).
//!
//! Vectors (vendored, provenance in tests/data/ed25519/PROVENANCE.md):
//!   * Wycheproof ed25519_test.json (C2SP/wycheproof testvectors_v1): the strict rule
//!     accepts exactly the `valid` vectors. `invalid` and both `acceptable` classes
//!     (small-order and mixed-order public keys) are rejected.
//!   * ed25519-speccheck cases.json ("Taming the many EdDSAs"): the twelve edge cases
//!     (small-order A or R, mixed-order A, non-canonical A, R or S). The strict rule
//!     rejects all twelve.
//!
//! Every other genesis keeps its existing block rule: the default process path is pinned
//! to equal the legacy path on every vector.

use citrate_consensus::crypto::{verify_block_signature_with_rule, verify_ed25519_strict};
use citrate_consensus::{Block, BlockBuilder, Hash, PublicKey, Signature};
use serde_json::Value;

const WYCHEPROOF: &str = include_str!("data/ed25519/wycheproof_ed25519_test.json");
const SPECCHECK: &str = include_str!("data/ed25519/speccheck_cases.json");

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("vector hex decodes")
}

/// Fixed-length views; a wrong length is a rejected signature (the block and precompile
/// formats are fixed 32 + 64 bytes).
fn strict(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match (<&[u8; 32]>::try_from(pk), <&[u8; 64]>::try_from(sig)) {
        (Ok(pk), Ok(sig)) => verify_ed25519_strict(pk, msg, sig),
        _ => false,
    }
}

struct Vector {
    id: String,
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
    result: String,
    flags: Vec<String>,
}

fn wycheproof() -> Vec<Vector> {
    let doc: Value = serde_json::from_str(WYCHEPROOF).expect("wycheproof json");
    let mut out = Vec::new();
    for group in doc["testGroups"].as_array().expect("testGroups") {
        let pk = unhex(group["publicKey"]["pk"].as_str().expect("pk"));
        for t in group["tests"].as_array().expect("tests") {
            out.push(Vector {
                id: format!("wycheproof tcId {}", t["tcId"]),
                pk: pk.clone(),
                msg: unhex(t["msg"].as_str().expect("msg")),
                sig: unhex(t["sig"].as_str().expect("sig")),
                result: t["result"].as_str().expect("result").to_string(),
                flags: t["flags"]
                    .as_array()
                    .expect("flags")
                    .iter()
                    .map(|f| f.as_str().expect("flag").to_string())
                    .collect(),
            });
        }
    }
    assert_eq!(out.len(), 210, "the pinned Wycheproof file has 210 vectors");
    out
}

fn speccheck() -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let doc: Value = serde_json::from_str(SPECCHECK).expect("speccheck json");
    let cases: Vec<_> = doc
        .as_array()
        .expect("cases")
        .iter()
        .map(|c| {
            (
                unhex(c["pub_key"].as_str().expect("pub_key")),
                unhex(c["message"].as_str().expect("message")),
                unhex(c["signature"].as_str().expect("signature")),
            )
        })
        .collect();
    assert_eq!(cases.len(), 12, "the pinned speccheck file has 12 cases");
    cases
}

#[test]
fn wycheproof_strict_rule_accepts_exactly_the_valid_vectors() {
    let mut wrong = Vec::new();
    for v in wycheproof() {
        let want = v.result == "valid";
        if strict(&v.pk, &v.msg, &v.sig) != want {
            wrong.push(format!("{} ({}, {:?})", v.id, v.result, v.flags));
        }
    }
    assert!(
        wrong.is_empty(),
        "strict rule disagrees with Wycheproof: {wrong:#?}"
    );
}

#[test]
fn wycheproof_mixed_and_small_order_keys_are_rejected() {
    let mut n = 0;
    for v in wycheproof() {
        if v.flags
            .iter()
            .any(|f| f == "MixedOrderPublicKey" || f == "SmallOrderPublicKey")
        {
            n += 1;
            assert!(
                !strict(&v.pk, &v.msg, &v.sig),
                "{} {:?} accepted",
                v.id,
                v.flags
            );
        }
    }
    assert_eq!(n, 30, "21 + 1 mixed-order and 8 small-order key vectors");
}

#[test]
fn speccheck_strict_rule_rejects_every_edge_case() {
    for (i, (pk, msg, sig)) in speccheck().iter().enumerate() {
        assert!(
            !strict(pk, msg, sig),
            "speccheck case {i} accepted by the strict rule"
        );
    }
}

fn block_with(pk: &[u8], hash32: &[u8], sig: &[u8]) -> Block {
    let mut block = BlockBuilder::new().build_unhashed();
    block.header.proposer_pubkey = PublicKey::new(pk.try_into().expect("32-byte key"));
    block.header.block_hash = Hash::new(hash32.try_into().expect("32-byte hash"));
    block.signature = Signature::new(sig.try_into().expect("64-byte signature"));
    block
}

#[test]
fn block_signature_rule_switches_only_with_the_tok1b_flag() {
    // An honest block passes both rules.
    use ed25519_dalek::Signer;
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32]);
    let hash = [0x11u8; 32];
    let honest = block_with(
        key.verifying_key().as_bytes(),
        &hash,
        &key.sign(&hash).to_bytes(),
    );
    assert!(matches!(
        verify_block_signature_with_rule(&honest, false),
        Ok(true)
    ));
    assert!(matches!(
        verify_block_signature_with_rule(&honest, true),
        Ok(true)
    ));

    // The TOK1B block rule refuses every speccheck edge case (all messages are 32 bytes,
    // like a block hash), and with no TOK1B genesis published the process path is exactly
    // the legacy path on every one of them.
    assert!(!citrate_consensus::tok1b_hardening::active());
    for (i, (pk, msg, sig)) in speccheck().iter().enumerate() {
        let block = block_with(pk, msg, sig);
        assert!(
            !matches!(verify_block_signature_with_rule(&block, true), Ok(true)),
            "case {i}"
        );
        assert_eq!(
            format!(
                "{:?}",
                citrate_consensus::crypto::verify_block_signature(&block)
            ),
            format!("{:?}", verify_block_signature_with_rule(&block, false)),
            "case {i}: default path differs from the legacy path"
        );
    }
}

fn vote_with(voter: [u8; 32], signature: [u8; 64]) -> citrate_consensus::CheckpointVote {
    citrate_consensus::CheckpointVote {
        height: 12,
        block_hash: Hash::new([0x12; 32]),
        binding: citrate_consensus::checkpoint::VoteBinding {
            epoch: 1,
            state_root: Hash::new([0x34; 32]),
            accepted_root: Hash::new([0x56; 32]),
        },
        voter: PublicKey::new(voter),
        signature: Signature::new(signature),
    }
}

#[test]
fn checkpoint_vote_signature_rule_switches_only_with_the_tok1b_flag() {
    use citrate_consensus::checkpoint::verify_vote_message_signature;
    use ed25519_dalek::Signer;
    let message = b"canonical vote message bytes";

    // Identity key, R = identity, s = 0: refused by the TOK1B rule for any message.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut sig = [0u8; 64];
    sig[0] = 1;
    assert!(verify_vote_message_signature(&vote_with(identity, sig), message, true).is_err());

    // An honest vote passes both rules.
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x77; 32]);
    let honest = vote_with(key.verifying_key().to_bytes(), key.sign(message).to_bytes());
    assert!(verify_vote_message_signature(&honest, message, true).is_ok());
    assert!(verify_vote_message_signature(&honest, message, false).is_ok());

    // Every speccheck case is refused by the TOK1B vote rule.
    for (i, (pk, msg, sig)) in speccheck().iter().enumerate() {
        let vote = vote_with(
            pk.as_slice().try_into().expect("32"),
            sig.as_slice().try_into().expect("64"),
        );
        assert!(
            verify_vote_message_signature(&vote, msg, true).is_err(),
            "case {i}"
        );
    }
}
