//! citrate-wallet-extension#22 (CONSUMER-VERIFIERS): the extension verifies the identity
//! token's detached ML-DSA-65 half (citrate-identity#80, `citrate_pq_sig`) with the WASM export
//! `mldsa65_verify(pk, msg, sig)`: pure ML-DSA-65 (FIPS 204 Algorithm 3), EMPTY context, a
//! message of any length (the JWS signing input). Run natively with the exports compiled in:
//! `cargo test -p citrate-wallet-sdk --no-default-features --features wasm`.
#![cfg(feature = "wasm")]

use citrate_wallet_sdk::wasm::{mldsa65_public_key, mldsa65_verify, MLDSA65_VERIFY_MAX_MESSAGE};
use libcrux_ml_dsa::ml_dsa_65::portable::{generate_key_pair, sign};

fn keypair(seed: u8) -> (libcrux_ml_dsa::ml_dsa_65::MLDSA65KeyPair, Vec<u8>) {
    let kp = generate_key_pair([seed; 32]);
    let pk = kp.verification_key.as_ref().to_vec();
    (kp, pk)
}

/// A JWS-shaped signing input longer than one SHAKE block and not a 32-byte digest.
fn jws_input() -> Vec<u8> {
    let mut m = b"eyJhbGciOiJSUzI1NiIsImtpZCI6ImNpdHJhdGUtcnNhLTMwNzIifQ.".to_vec();
    m.extend(std::iter::repeat_n(b'A', 1500));
    m
}

#[test]
fn verifies_an_empty_context_signature_over_a_long_message() {
    let (kp, pk) = keypair(3);
    let msg = jws_input();
    let sig = sign(&kp.signing_key, &msg, b"", [7u8; 32]).expect("sign");
    assert!(mldsa65_verify(&pk, &msg, sig.as_ref()));
    // the same key the wallet-core seed path derives
    assert_eq!(mldsa65_public_key(&[3u8; 32]).expect("pk"), pk);
}

#[test]
fn refuses_tamper_another_key_and_a_non_empty_context() {
    let (kp, pk) = keypair(4);
    let msg = jws_input();
    let sig = sign(&kp.signing_key, &msg, b"", [8u8; 32]).expect("sign");
    let mut bad = msg.clone();
    bad[10] ^= 1;
    assert!(!mldsa65_verify(&pk, &bad, sig.as_ref()), "tampered message");
    let mut bad_sig = sig.as_ref().to_vec();
    bad_sig[100] ^= 1;
    assert!(!mldsa65_verify(&pk, &msg, &bad_sig), "tampered signature");
    let (_, other) = keypair(5);
    assert!(!mldsa65_verify(&other, &msg, sig.as_ref()), "another key");
    // A signature under any context (e.g. a PQ account context) is not an empty-context one.
    let ctx_sig = sign(
        &kp.signing_key,
        &msg,
        b"citrate-pq-account/v1/1271",
        [9u8; 32],
    )
    .expect("sign");
    assert!(
        !mldsa65_verify(&pk, &msg, ctx_sig.as_ref()),
        "context-bound signature"
    );
}

#[test]
fn wrong_lengths_and_oversized_messages_are_false() {
    let (kp, pk) = keypair(6);
    let msg = jws_input();
    let sig = sign(&kp.signing_key, &msg, b"", [1u8; 32]).expect("sign");
    assert!(!mldsa65_verify(&pk[..1951], &msg, sig.as_ref()));
    assert!(!mldsa65_verify(&pk, &msg, &sig.as_ref()[..3308]));
    let huge = vec![0u8; MLDSA65_VERIFY_MAX_MESSAGE + 1];
    let huge_sig = sign(&kp.signing_key, &huge, b"", [2u8; 32]).expect("sign");
    assert!(
        !mldsa65_verify(&pk, &huge, huge_sig.as_ref()),
        "over the cap"
    );
    let edge = vec![0u8; MLDSA65_VERIFY_MAX_MESSAGE];
    let edge_sig = sign(&kp.signing_key, &edge, b"", [2u8; 32]).expect("sign");
    assert!(mldsa65_verify(&pk, &edge, edge_sig.as_ref()), "at the cap");
}

/// Cross-implementation: a signature made by Node 24's OpenSSL 3.5 ML-DSA-65 (the primitive
/// the extension's tests inject as a stand-in, and what identity signs tokens with) verifies
/// under the WASM export with the empty context, and a context-bound one does not.
#[test]
fn accepts_node24_openssl_signatures() {
    let raw = include_str!("fixtures/mldsa65_pure_node24.json");
    let v: serde_json::Value = serde_json::from_str(raw).expect("fixture json");
    let field = |k: &str| hex::decode(v[k].as_str().expect(k)).expect("hex");
    let (pk, msg) = (field("pk"), field("msg"));
    assert!(mldsa65_verify(&pk, &msg, &field("sig_empty_ctx")));
    assert!(!mldsa65_verify(&pk, &msg, &field("sig_ctx_1271")));
}
