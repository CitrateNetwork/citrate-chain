//! citrate-wallet-extension#22: the vector below was signed by citrate-identity's own token
//! signer, `pqCosignCompact` in `src/dual-jws.ts` (the code that issues `citrate_pq_sig`), with a
//! throwaway ML-DSA-65 key. It is the detached entry `<protected>.<signature>` over
//! ASCII(protected || "." || payload) of an RS256 compact id_token: pure ML-DSA-65, empty
//! context. `mldsa65_verify` must accept it as issued and refuse any change to it.
//! Run: `cargo test -p citrate-wallet-sdk --no-default-features --features wasm`.
#![cfg(feature = "wasm")]

use citrate_wallet_sdk::wasm::{mldsa65_verify, mldsa65_verify_digest};

struct Vector {
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
    detached: String,
}

fn vector() -> Vector {
    let raw = include_str!("fixtures/mldsa65_identity_dual_jws.json");
    let v: serde_json::Value = serde_json::from_str(raw).expect("fixture json");
    let field = |k: &str| hex::decode(v[k].as_str().expect(k)).expect("hex");
    Vector {
        pk: field("pk"),
        msg: field("msg"),
        sig: field("sig"),
        detached: v["citrate_pq_sig"]
            .as_str()
            .expect("citrate_pq_sig")
            .to_owned(),
    }
}

#[test]
fn the_vector_is_a_detached_entry_over_the_jws_signing_input() {
    let v = vector();
    assert_eq!(v.pk.len(), 1952, "ML-DSA-65 public key");
    assert_eq!(v.sig.len(), 3309, "ML-DSA-65 signature");
    // The signed message is ASCII(<the entry's protected header> "." <payload>).
    let (prot, _sig_b64) = v.detached.split_once('.').expect("<protected>.<signature>");
    let msg = std::str::from_utf8(&v.msg).expect("ascii signing input");
    let (msg_prot, payload) = msg.split_once('.').expect("<protected>.<payload>");
    assert_eq!(msg_prot, prot);
    assert!(!payload.is_empty() && !payload.contains('.'));
}

#[test]
fn identity_signer_output_verifies() {
    let v = vector();
    assert!(mldsa65_verify(&v.pk, &v.msg, &v.sig));
}

#[test]
fn identity_signer_output_refuses_any_change() {
    let v = vector();
    for i in [0, v.msg.len() / 2, v.msg.len() - 1] {
        let mut m = v.msg.clone();
        m[i] ^= 1;
        assert!(!mldsa65_verify(&v.pk, &m, &v.sig), "message byte {i}");
    }
    for i in [0, 1000, v.sig.len() - 1] {
        let mut s = v.sig.clone();
        s[i] ^= 1;
        assert!(!mldsa65_verify(&v.pk, &v.msg, &s), "signature byte {i}");
    }
    let mut pk = v.pk.clone();
    pk[40] ^= 1;
    assert!(!mldsa65_verify(&pk, &v.msg, &v.sig), "public key");
    // The account path (context-bound, 32-byte digest) never accepts a token signature.
    assert!(!mldsa65_verify_digest(
        &v.pk,
        b"citrate-pq-account/v1/1271",
        &v.msg[..32],
        &v.sig
    ));
}
