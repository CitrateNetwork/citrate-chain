//! ADR_PQ_ACCOUNTS_2026-12-07 (W2): the ML-DSA-65 WASM exports agree with
//! citrate-wallet-core::pq_account (and so with the 0x0123 precompile, which
//! shares its backend and pin and whose known answers wallet-core pins).
//! Run natively with the exports compiled in:
//! `cargo test -p citrate-wallet-sdk --no-default-features --features wasm`.
#![cfg(feature = "wasm")]

use citrate_wallet_core::pq_account::{verify_digest, PqContext, PqKey, CTX_1271, CTX_USEROP};
use citrate_wallet_sdk::wasm::{mldsa65_public_key, mldsa65_sign_digest, mldsa65_verify_digest};

#[test]
fn public_key_matches_wallet_core_and_acvp_tc26() {
    let seed = hex::decode("a991fd42b071d49c48ae3e75c647459e0daad1e1ba356a04801912d3294bcff8")
        .expect("hex");
    let pk = mldsa65_public_key(&seed).expect("pk");
    let seed32: [u8; 32] = seed.as_slice().try_into().expect("32");
    assert_eq!(
        pk.as_slice(),
        PqKey::from_seed(&seed32).public_key().as_slice()
    );
    assert_eq!(hex::encode(&pk[..16]), "36db0b5dce98bd190cb139e80b71b49c");
}

#[test]
fn signatures_cross_verify_with_wallet_core() {
    let seed = [5u8; 32];
    let pk = mldsa65_public_key(&seed).expect("pk");
    let d = [0x99u8; 32];
    let sig = mldsa65_sign_digest(&seed, CTX_USEROP, &d).expect("sign");
    assert_eq!(sig.len(), 3309);
    assert!(
        verify_digest(&pk, CTX_USEROP, &d, &sig),
        "wallet-core accepts the wasm signature"
    );
    assert!(mldsa65_verify_digest(&pk, CTX_USEROP, &d, &sig));
    assert!(
        !mldsa65_verify_digest(&pk, CTX_1271, &d, &sig),
        "context-bound"
    );
    let core_sig = PqKey::from_seed(&seed)
        .sign_digest(PqContext::Erc1271, &d)
        .expect("sign");
    assert!(
        mldsa65_verify_digest(&pk, CTX_1271, &d, &core_sig),
        "wasm accepts wallet-core's"
    );
    assert!(
        !mldsa65_verify_digest(&pk[..100], CTX_1271, &d, &core_sig),
        "short key is false"
    );
    assert!(
        !mldsa65_verify_digest(&pk, CTX_1271, &d[..31], &core_sig),
        "short digest is false"
    );
}

#[test]
fn only_the_account_contexts_can_be_signed() {
    use citrate_wallet_sdk::wasm::mldsa65_is_account_context;
    for ctx in [
        CTX_USEROP,
        CTX_1271,
        citrate_wallet_core::pq_account::CTX_RECOVERY,
    ] {
        assert!(mldsa65_is_account_context(ctx));
    }
    // The release dual-signature context, an empty context and a prefix are refused.
    for ctx in [
        &b"citrate-pqc/dual-sig/v1"[..],
        b"",
        b"citrate-pq-account/v1/",
    ] {
        assert!(!mldsa65_is_account_context(ctx));
    }
}
