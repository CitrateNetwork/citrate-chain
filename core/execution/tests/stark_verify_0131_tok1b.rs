// citrate/core/execution/tests/stark_verify_0131_tok1b.rs
//
// B21: the 0x0131 STARK_VERIFY precompile through the production REVM path on a TOK1B
// genesis (same gate and harness as 0x0123, mldsa65_activation_tok1b.rs).
//
// Proves: live from block 0 on a TOK1B genesis (with and without the PBA hardening);
// a valid AIR_MEMBERSHIP_V2 proof returns 1 at exactly the scheduled gas; every
// malformed or mismatched input returns the false word without failing the frame;
// one gas short fails the frame; the CREATE path sees the same set; neighbours
// unchanged. The TOK1B flag is process-wide, so this file is its own test binary and
// every test publishes the same value (true). The off-TOK1B side is in
// `precompiles::tests::executor_refuses_stark_verify_off_tok1b`.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use citrate_execution::activation::set_pba_hardening_height;
use citrate_execution::precompiles::stark_verify::{self, gas_for_len};
use citrate_execution::precompiles::{execute_pq, PQ_PRECOMPILE_ADDRESSES};
use citrate_execution::revm_adapter::{
    execute_contract_call_with_context, execute_contract_create, is_revm_precompile_at,
    BlockContext, ValueSemantics,
};
use citrate_execution::types::Address;
use citrate_execution::StateDB;
use citrate_stark::membership::{
    felts, prove, Statement, Witness, DIGEST, MAX_PROOF_BYTES, PV_MSG, PV_NULL, PV_ROOT, PV_SCOPE,
};
use primitive_types::U256;

const PBA_ACTIVATION: u64 = 50;
const AFTER_PBA: u64 = 100;
const ADDR: [u8; 20] = stark_verify::STARK_VERIFY;

fn activate() {
    set_pba_hardening_height(Some(PBA_ACTIVATION));
    citrate_consensus::tok1b_hardening::publish_for_tests(true);
}

fn fixture() -> &'static (Statement, Vec<u8>) {
    static F: OnceLock<(Statement, Vec<u8>)> = OnceLock::new();
    F.get_or_init(|| {
        let w = Witness {
            s: felts([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
            sibs: core::array::from_fn(|i| {
                felts(core::array::from_fn::<u32, DIGEST, _>(|j| {
                    (i * DIGEST + j) as u32 + 100
                }))
            }),
            dirs: core::array::from_fn(|i| i % 3 == 1),
        };
        let st = Statement::for_witness(
            &w,
            felts([11, 22, 33, 44, 55, 66, 77, 88, 99, 110, 121]),
            felts([0xC17, 40204, 0, 0, 0, 0, 0, 1]),
        );
        let proof = prove(&w, &st).expect("prove");
        (st, proof)
    })
}

fn valid_input() -> Vec<u8> {
    let (st, proof) = fixture();
    stark_verify::encode_membership_input(st, proof)
}

/// Forwarder runtime: CALLDATACOPY, GAS, STATICCALL target, GAS, return
/// `success (32) || gas span (32) || returndata` (as in mldsa65_activation_tok1b.rs).
fn forwarder(target: [u8; 20], gas: Option<u32>) -> Vec<u8> {
    let mut c = vec![0x36, 0x5f, 0x5f, 0x37, 0x5a];
    c.extend_from_slice(&[0x5f, 0x5f, 0x36, 0x5f, 0x73]);
    c.extend_from_slice(&target);
    match gas {
        Some(g) => {
            c.push(0x63);
            c.extend_from_slice(&g.to_be_bytes());
        }
        None => c.push(0x5a),
    }
    c.push(0xfa);
    c.extend_from_slice(&[0x5a, 0x90, 0x5f, 0x52, 0x90, 0x03, 0x60, 0x20, 0x52]);
    c.extend_from_slice(&[0x3d, 0x5f, 0x60, 0x40, 0x3e]);
    c.extend_from_slice(&[0x3d, 0x60, 0x40, 0x01, 0x5f, 0xf3]);
    c
}

struct CallOut {
    success: bool,
    span: u64,
    ret: Vec<u8>,
}

fn call(target: [u8; 20], calldata: Vec<u8>, block_number: u64, gas: Option<u32>) -> CallOut {
    let state_db = Arc::new(StateDB::new());
    let caller = Address([0x11u8; 20]);
    let fwd = Address([0x22u8; 20]);
    state_db
        .accounts
        .set_balance(caller, U256::from(10u64).pow(U256::from(18u64)));
    state_db.set_code(fwd, forwarder(target, gas));
    let ctx = BlockContext {
        coinbase: [0x42; 20],
        prevrandao: [0u8; 32],
        block_hashes: HashMap::new(),
        gas_limit: None,
    };
    let (output, _gas, _logs) = execute_contract_call_with_context(
        state_db,
        caller,
        fwd,
        calldata,
        U256::zero(),
        30_000_000,
        U256::from(1_000_000_000u64),
        40204,
        block_number,
        1_000_000,
        ctx,
        None,
        None,
        None,
        ValueSemantics::RevmAuthoritative,
    )
    .expect("forwarder executes");
    assert!(output.len() >= 64);
    let mut span = [0u8; 8];
    span.copy_from_slice(&output[56..64]);
    CallOut {
        success: output[31] == 1,
        span: u64::from_be_bytes(span),
        ret: output[64..].to_vec(),
    }
}

fn word(v: u8) -> Vec<u8> {
    let mut w = vec![0u8; 32];
    w[31] = v;
    w
}

fn short(a: u16) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[18] = (a >> 8) as u8;
    out[19] = (a & 0xff) as u8;
    out
}

/// Forwarder overhead around a warm precompile, measured on IDENTITY (15 + 3/word).
fn overhead(input_len: usize, block: u64) -> u64 {
    let id = call(short(0x0004), vec![0u8; input_len], block, None);
    assert!(id.success);
    id.span - (15 + 3 * (input_len as u64).div_ceil(32))
}

#[test]
fn live_from_block_zero_on_tok1b() {
    activate();
    assert!(PQ_PRECOMPILE_ADDRESSES.contains(&ADDR));
    let a = Address(ADDR);
    for h in [0, 1, AFTER_PBA] {
        assert!(is_revm_precompile_at(&a, h), "height {h}");
    }
}

#[test]
fn valid_proof_returns_one_and_charges_the_schedule() {
    activate();
    let input = valid_input();
    assert_eq!(
        execute_pq(&Address(ADDR), &input, u64::MAX)
            .expect("routed")
            .output,
        word(1)
    );
    for h in [1, AFTER_PBA] {
        let out = call(ADDR, input.clone(), h, None);
        assert!(out.success, "height {h}");
        assert_eq!(out.ret, word(1), "height {h}");
        assert_eq!(
            out.span - overhead(input.len(), h),
            gas_for_len(input.len()),
            "height {h}: exact scheduled gas"
        );
    }
}

#[test]
fn mismatched_or_malformed_inputs_return_zero_not_a_failed_frame() {
    activate();
    let (st, proof) = fixture();
    let good = valid_input();
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("3 bytes", vec![0, 0, 0]),
        ("header only", good[..4].to_vec()),
        ("short public values", good[..4 + 100].to_vec()),
        (
            "no proof",
            good[..4 + stark_verify::MEMBERSHIP_PV_LEN].to_vec(),
        ),
        ("truncated proof", good[..good.len() - 1].to_vec()),
        ("trailing byte", [good.as_slice(), &[0]].concat()),
    ];
    // 1 = AIR_MEMBERSHIP_V1, retired before genesis and never registered.
    for id in [0u32, 1, 3, u32::MAX] {
        let mut v = good.clone();
        v[..4].copy_from_slice(&id.to_be_bytes());
        cases.push(("unknown AIR id", v));
    }
    // Non-canonical limb: root[0] + p (aliases root[0]).
    let mut v = good.clone();
    let limb = u32::from_be_bytes(v[4..8].try_into().unwrap());
    if let Some(alias) = limb.checked_add(0x7f00_0001) {
        v[4..8].copy_from_slice(&alias.to_be_bytes());
        cases.push(("non-canonical limb", v));
    }
    // Statement changed (each public field).
    for (name, at) in [
        ("root", PV_ROOT),
        ("nullifier", PV_NULL + 11),
        ("scope", PV_SCOPE + 10),
        ("message", PV_MSG),
    ] {
        let mut s2 = st.clone();
        let mut u = s2.to_u32s();
        u[at] = (u[at] + 1) % 0x7f00_0001;
        s2 = Statement::from_u32s(&u).unwrap();
        cases.push((name, stark_verify::encode_membership_input(&s2, proof)));
    }
    // Oversize: one byte over the cap (charged, then refused before decoding).
    cases.push((
        "oversize",
        vec![0u8; 4 + stark_verify::MEMBERSHIP_PV_LEN + MAX_PROOF_BYTES + 1],
    ));
    for (name, input) in cases {
        let out = call(ADDR, input, AFTER_PBA, None);
        assert!(out.success, "{name}: frame must not fail");
        assert_eq!(out.ret, word(0), "{name}: must return the false word");
    }
}

/// Cross-repo golden (B21): a 0x0131 input made by Citrate Core's in-app prover
/// (crates/citrate-stark/tests/vectors/core_proof_v2.bin, see member_api.rs) verifies
/// through the precompile itself, on the REVM path.
#[test]
fn core_made_golden_proof_verifies_through_0x0131() {
    activate();
    let input = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/citrate-stark/tests/vectors/core_proof_v2.bin"
    ))
    .expect("core_proof_v2.bin");
    assert!(stark_verify::verify(&input), "predicate");
    let out = call(ADDR, input.clone(), AFTER_PBA, None);
    assert!(out.success);
    assert_eq!(out.ret, word(1), "REVM path");
    // One flipped proof byte is refused.
    let mut bad = input;
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(call(ADDR, bad, AFTER_PBA, None).ret, word(0));
}

#[test]
fn short_gas_fails_the_frame() {
    activate();
    let input = valid_input();
    let need = u32::try_from(gas_for_len(input.len())).expect("fits");
    let out = call(ADDR, input.clone(), AFTER_PBA, Some(need - 1));
    assert!(!out.success, "one gas short fails closed");
    assert!(out.ret.is_empty());
    let out = call(ADDR, input, AFTER_PBA, Some(need));
    assert!(out.success);
    assert_eq!(out.ret, word(1));
}

#[test]
fn neighbours_unchanged() {
    activate();
    // 0x0132 stays reserved (fails after PBA); 0x0123 is the other TOK1B precompile.
    assert!(!call(short(0x0132), vec![0u8; 8], AFTER_PBA, None).success);
    assert!(call(short(0x0123), vec![0u8; 8], AFTER_PBA, None).success);
}

/// Init code: STATICCALL target with `data` from its tail; deploy
/// `success (32) || returndata word (32)`.
fn probe_init_code(target: [u8; 20], data: &[u8]) -> Vec<u8> {
    let len = u32::try_from(data.len()).expect("small");
    let mut c = Vec::new();
    c.push(0x63);
    c.extend_from_slice(&len.to_be_bytes());
    c.push(0x61);
    let off_at = c.len();
    c.extend_from_slice(&[0, 0]);
    c.extend_from_slice(&[0x5f, 0x39]);
    // STATICCALL(gas, target, 0, len, out=len, 32): output word right after the input.
    c.extend_from_slice(&[0x60, 0x20, 0x63]);
    c.extend_from_slice(&len.to_be_bytes());
    c.push(0x63);
    c.extend_from_slice(&len.to_be_bytes());
    c.extend_from_slice(&[0x5f, 0x73]);
    c.extend_from_slice(&target);
    c.extend_from_slice(&[0x5a, 0xfa]);
    // MSTORE(len - 32, success): store success just before the output word,
    // then RETURN(len - 32, 64).
    c.push(0x63);
    c.extend_from_slice(&(len - 32).to_be_bytes());
    c.extend_from_slice(&[0x52, 0x60, 0x40, 0x63]);
    c.extend_from_slice(&(len - 32).to_be_bytes());
    c.push(0xf3);
    let off = u16::try_from(c.len()).expect("small");
    c[off_at..off_at + 2].copy_from_slice(&off.to_be_bytes());
    c.extend_from_slice(data);
    c
}

#[test]
fn constructor_code_sees_the_precompile() {
    // EIP-3860 caps init code at 48 KiB, so a real proof cannot ride in init code;
    // a malformed 64-byte input proves the CREATE path reaches 0x0131 (a non-precompile
    // empty account would also "succeed" but return no data, so the word is checked).
    activate();
    let data = vec![0u8; 64];
    let state_db = Arc::new(StateDB::new());
    let deployer = Address([0x55u8; 20]);
    state_db
        .accounts
        .set_balance(deployer, U256::from(10u64).pow(U256::from(18u64)));
    let (_addr, code, _gas) = execute_contract_create(
        state_db,
        deployer,
        probe_init_code(ADDR, &data),
        U256::zero(),
        10_000_000,
        U256::from(1_000_000_000u64),
        40204,
        AFTER_PBA,
        1_000_000,
    )
    .expect("probe deploys");
    assert_eq!(code.len(), 64);
    assert_eq!(code[31], 1, "STATICCALL succeeded");
    assert_eq!(&code[32..64], word(0).as_slice(), "false word from 0x0131");
}

/// Gas calibration (run on a build host, release):
/// `cargo test --release -p citrate-execution --test stark_verify_0131_tok1b -- --ignored --nocapture`.
#[test]
#[ignore]
fn calibrate_gas_against_ecrecover() {
    use std::time::Instant;
    activate();
    let input = valid_input();
    let mut ex = citrate_execution::precompiles::PrecompileExecutor::new();
    let a = Address(ADDR);
    let _ = ex.execute(&a, &input, u64::MAX).unwrap();
    let mut t = vec![];
    for _ in 0..30 {
        let s = Instant::now();
        let r = ex.execute(&a, &input, u64::MAX).unwrap();
        t.push(s.elapsed().as_secs_f64() * 1e6);
        assert_eq!(r.output, word(1));
    }
    t.sort_by(|x, y| x.partial_cmp(y).unwrap());
    // geth's ecrecover vector.
    let mut e = vec![0u8; 128];
    e[..32].copy_from_slice(&hex32(
        "456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3",
    ));
    e[63] = 28;
    e[64..96].copy_from_slice(&hex32(
        "9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac8038825608",
    ));
    e[96..].copy_from_slice(&hex32(
        "4f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada",
    ));
    let ec = Address(short(0x0001));
    let mut te = vec![];
    for _ in 0..200 {
        let s = Instant::now();
        let _ = ex.execute(&ec, &e, u64::MAX).unwrap();
        te.push(s.elapsed().as_secs_f64() * 1e6);
    }
    te.sort_by(|x, y| x.partial_cmp(y).unwrap());
    let (v, r) = (t[t.len() / 2], te[te.len() / 2]);
    let gas_per_us = 3000.0 / r;
    println!(
        "0x0131 verify median {v:.0} us over {} B input; ecrecover median {r:.1} us => {gas_per_us:.1} gas/us; \
         0x0131 at that rate = {:.0} gas; scheduled = {}",
        input.len(),
        v * gas_per_us,
        gas_for_len(input.len())
    );
}

fn hex32(s: &str) -> [u8; 32] {
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    o
}
