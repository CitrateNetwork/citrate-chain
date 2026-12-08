// citrate/core/execution/tests/mldsa65_activation_tok1b.rs
//
// ADR_PQ_ACCOUNTS_2026-12-07 (3.1): the 0x0123 ML-DSA-65 verify precompile
// through the production REVM path on a TOK1B genesis.
//
// Real EVM bytecode (a forwarder) STATICCALLs 0x0123 through
// `execute_contract_call_with_context`, the entry point block execution and
// `eth_call` use; constructor code reaches it through `execute_contract_create`.
// Proves: live from block 0 on a TOK1B genesis (with and without the PBA
// hardening), the exact scheduled gas, fail-closed on short gas, the false
// word on a bad signature, and that the CREATE path sees the same set.
//
// The TOK1B flag is process-wide, so this file is its own test binary and every
// test publishes the SAME value (true). The off-TOK1B side is proved in
// `mldsa65_vectors.rs` and `agent_precompiles_activation.rs` (0x0123 reserved).

use std::collections::HashMap;
use std::sync::Arc;

use citrate_execution::activation::set_pba_hardening_height;
use citrate_execution::precompiles::mldsa65::{self, gas_for_len};
use citrate_execution::revm_adapter::{
    execute_contract_call_with_context, execute_contract_create, is_revm_precompile_at,
    BlockContext, ValueSemantics,
};
use citrate_execution::types::Address;
use citrate_execution::StateDB;
use libcrux_ml_dsa::ml_dsa_65::{generate_key_pair, sign};
use primitive_types::U256;

const PBA_ACTIVATION: u64 = 50;
const BEFORE_PBA: u64 = 0;
const AFTER_PBA: u64 = 100;
const ADDR: [u8; 20] = mldsa65::MLDSA65_VERIFY;

fn activate() {
    set_pba_hardening_height(Some(PBA_ACTIVATION));
    citrate_consensus::tok1b_hardening::publish_for_tests(true);
}

fn signed_input(seed: u8, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    let kp = generate_key_pair([seed; 32]);
    let sig = sign(&kp.signing_key, msg, ctx, [seed.wrapping_add(1); 32]).expect("sign");
    mldsa65::encode_input(kp.verification_key.as_ref(), sig.as_ref(), ctx, msg).expect("encode")
}

/// Forwarder runtime: CALLDATACOPY, GAS, STATICCALL target, GAS, return
/// `success (32) || gas span (32) || returndata`.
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
        20_000_000,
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
    let a = Address(ADDR);
    for h in [BEFORE_PBA, 1, AFTER_PBA] {
        assert!(is_revm_precompile_at(&a, h), "height {h}");
    }
}

#[test]
fn valid_signature_returns_one_and_charges_the_schedule() {
    activate();
    let input = signed_input(1, b"citrate-pq-account/v1/userop", &[0x42; 32]);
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
fn bad_signature_returns_zero_not_a_failed_frame() {
    activate();
    let mut input = signed_input(2, b"", b"m");
    let last = input.len() - 1;
    input[last] ^= 1; // flip a message bit
    let out = call(ADDR, input, AFTER_PBA, None);
    assert!(out.success);
    assert_eq!(out.ret, word(0));
    // Malformed (too short) is also the false word.
    let out = call(ADDR, vec![0xAB; 64], AFTER_PBA, None);
    assert!(out.success);
    assert_eq!(out.ret, word(0));
}

#[test]
fn short_gas_fails_the_frame() {
    activate();
    let input = signed_input(3, b"", &[1u8; 32]);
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
    // 0x0124 stays reserved (fails after PBA), 0x0120 still answers.
    assert!(!call(short(0x0124), vec![0u8; 8], AFTER_PBA, None).success);
    assert!(call(short(0x0120), vec![0u8; 8], AFTER_PBA, None).success);
}

/// Init code: STATICCALL target with `data` from its tail; deploy
/// `success (32) || returndata word (32)`.
fn probe_init_code(target: [u8; 20], data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).expect("small");
    let mut c = Vec::new();
    c.push(0x61);
    c.extend_from_slice(&len.to_be_bytes());
    c.push(0x61);
    let off_at = c.len();
    c.extend_from_slice(&[0, 0]);
    c.extend_from_slice(&[0x5f, 0x39]);
    // STATICCALL(gas, target, 0, len, 32, 32): output word at memory 32.
    c.extend_from_slice(&[0x60, 0x20, 0x60, 0x20, 0x61]);
    c.extend_from_slice(&len.to_be_bytes());
    c.extend_from_slice(&[0x5f, 0x73]);
    c.extend_from_slice(&target);
    c.extend_from_slice(&[0x5a, 0xfa]);
    // MSTORE(0, success) RETURN(0, 64)
    c.extend_from_slice(&[0x5f, 0x52, 0x60, 0x40, 0x5f, 0xf3]);
    let off = u16::try_from(c.len()).expect("small");
    c[off_at..off_at + 2].copy_from_slice(&off.to_be_bytes());
    c.extend_from_slice(data);
    c
}

#[test]
fn constructor_code_sees_the_precompile() {
    activate();
    let data = signed_input(4, b"ctor", &[9u8; 32]);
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
    assert_eq!(&code[32..64], word(1).as_slice(), "signature verified");
}
