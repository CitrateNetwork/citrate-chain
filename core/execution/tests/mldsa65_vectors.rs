// citrate/core/execution/tests/mldsa65_vectors.rs
//
// ADR_PQ_ACCOUNTS_2026-12-07 (3.1): known-answer tests for the 0x0123
// ML-DSA-65 verify precompile, through the exact byte layout contracts send
// (`pk || sig || ctx_len || ctx || msg`).
//
// Data sources (Rule 7): the same files citrate-pqc vendors and checks
// (citrate-pqc a4cb712 `vectors/`), copied verbatim; provenance and SHA-256 in
// `tests/fixtures/mldsa65/SOURCES.md`.
//   - NIST ACVP-Server ML-DSA-sigVer-FIPS204, ML-DSA-65 external/pure subset;
//   - C2SP Wycheproof `mldsa_65_verify_test.json`.
// The counts are the same counts citrate-pqc's `tests/sig_kat.rs` asserts, so
// the chain and the wallet/release stack accept exactly the same signatures.
//
// This binary never publishes the TOK1B flag, so it also proves the off-TOK1B
// default: 0x0123 is not a REVM precompile on an existing genesis.

use citrate_execution::precompiles::mldsa65::{self, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use citrate_execution::revm_adapter::is_revm_precompile_at;
use citrate_execution::types::Address;
use serde::Deserialize;

fn fixture(name: &str) -> String {
    let p = format!(
        "{}/tests/fixtures/mldsa65/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&p).expect("vendored vector file")
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("vector hex")
}

/// The precompile input for (pk, msg, ctx, sig), or `None` when the case
/// cannot be expressed in the layout because the context is over 255 bytes
/// (FIPS 204 rejects it; the one-byte length field cannot carry it).
/// Mis-sized keys and signatures are sent as the raw concatenation, which the
/// precompile must parse as SOME statement and reject.
fn precompile_input(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Option<(Vec<u8>, bool)> {
    let ctx_len = u8::try_from(ctx.len()).ok()?;
    if let (Ok(pk), Ok(sig)) = (
        <&[u8; PUBLIC_KEY_LEN]>::try_from(pk),
        <&[u8; SIGNATURE_LEN]>::try_from(sig),
    ) {
        return mldsa65::encode_input(pk, sig, ctx, msg).map(|i| (i, true));
    }
    Some(([pk, sig, &[ctx_len], ctx, msg].concat(), false))
}

/// Run one case through the precompile. A context over 255 bytes is not
/// expressible (the FIPS 204 encoding `0 || len || ctx || M` would make it a
/// different, shorter-context statement), so it counts as rejected.
fn run(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Some((input, well_formed)) = precompile_input(pk, msg, ctx, sig) else {
        assert!(ctx.len() > mldsa65::MAX_CONTEXT_LEN || msg.len() > mldsa65::MAX_MESSAGE_LEN);
        return false;
    };
    let r = mldsa65::execute(&input, u64::MAX).expect("unbounded gas never errors");
    assert!(r.success);
    assert_eq!(r.output.len(), 32);
    assert!(r.output[..31].iter().all(|b| *b == 0));
    let ok = r.output[31] == 1;
    assert!(
        well_formed || !ok,
        "a mis-sized key or signature must never verify (pk {}, sig {})",
        pk.len(),
        sig.len()
    );
    ok
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Acvp {
    test_groups: Vec<AcvpGroup>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcvpGroup {
    parameter_set: String,
    signature_interface: String,
    pre_hash: String,
    tests: Vec<AcvpCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcvpCase {
    tc_id: u32,
    test_passed: bool,
    pk: String,
    message: String,
    context: String,
    signature: String,
}

#[test]
fn acvp_sigver_mldsa65_external_pure() {
    let f: Acvp = serde_json::from_str(&fixture("sigVer-ML-DSA-65.json")).expect("acvp json");
    let (mut n, mut passed) = (0usize, 0usize);
    for g in f.test_groups {
        assert_eq!(g.parameter_set, "ML-DSA-65");
        assert_eq!(
            (g.signature_interface.as_str(), g.pre_hash.as_str()),
            ("external", "pure")
        );
        for t in g.tests {
            let ok = run(
                &unhex(&t.pk),
                &unhex(&t.message),
                &unhex(&t.context),
                &unhex(&t.signature),
            );
            assert_eq!(ok, t.test_passed, "ACVP tc {}", t.tc_id);
            n += 1;
            passed += usize::from(ok);
        }
    }
    assert_eq!((n, passed), (15, 3), "same counts as citrate-pqc sig_kat");
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Wyche {
    test_groups: Vec<WycheGroup>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WycheGroup {
    public_key: String,
    tests: Vec<WycheCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WycheCase {
    tc_id: u32,
    msg: String,
    sig: String,
    #[serde(default)]
    ctx: Option<String>,
    result: String,
}

#[test]
fn wycheproof_mldsa65_verify() {
    let f: Wyche =
        serde_json::from_str(&fixture("mldsa_65_verify_test.json")).expect("wycheproof json");
    let (mut valid, mut invalid) = (0usize, 0usize);
    for g in &f.test_groups {
        let pk = unhex(&g.public_key);
        for t in &g.tests {
            let ctx = t.ctx.as_deref().map(unhex).unwrap_or_default();
            let ok = run(&pk, &unhex(&t.msg), &ctx, &unhex(&t.sig));
            match t.result.as_str() {
                "valid" => {
                    assert!(ok, "Wycheproof tc {} must verify", t.tc_id);
                    valid += 1;
                }
                "invalid" => {
                    assert!(!ok, "Wycheproof tc {} must not verify", t.tc_id);
                    invalid += 1;
                }
                other => panic!("tc {}: unexpected result {other}", t.tc_id),
            }
        }
    }
    assert_eq!(
        (valid, invalid),
        (79, 131),
        "same counts as citrate-pqc sig_kat"
    );
}

#[test]
fn not_a_revm_precompile_off_tok1b() {
    let a = Address(mldsa65::MLDSA65_VERIFY);
    assert!(!citrate_consensus::tok1b_hardening::active());
    for h in [0u64, 1, 1_000_000] {
        assert!(!is_revm_precompile_at(&a, h), "height {h}");
    }
}
