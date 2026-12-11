// citrate/core/execution/tests/tok1b_retired_pairing_verifiers_off.rs
//
// B21 G4/G5, the other side: on every genesis that is not TOK1B (r1007 replay, devnets) the
// TOK1B retirement of 0x06 / 0x07 / 0x08 / 0x0a / 0x0108 / 0x0130 does not apply, so their
// behaviour is exactly what it was. The TOK1B flag is process-wide and never published in this binary (default false).

use citrate_execution::precompiles::{
    execute_pure_at, retired_on_this_genesis, TOK1B_RETIRED_PRECOMPILE_ADDRESSES,
};
use citrate_execution::revm_adapter::{
    execute_contract_call_with_context, is_revm_precompile_at, BlockContext, ValueSemantics,
};
use citrate_execution::types::Address;
use citrate_execution::StateDB;
use primitive_types::U256;
use std::collections::HashMap;
use std::sync::Arc;

fn short(a: u8) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[19] = a;
    out
}

/// STATICCALL `target` from a forwarder contract; returns (success, returndata).
fn staticcall(target: [u8; 20], calldata: Vec<u8>) -> (bool, Vec<u8>) {
    let mut c = vec![0x36, 0x5f, 0x5f, 0x37, 0x5f, 0x5f, 0x36, 0x5f, 0x73];
    c.extend_from_slice(&target);
    c.extend_from_slice(&[0x5a, 0xfa, 0x5f, 0x52, 0x3d, 0x5f, 0x60, 0x20, 0x3e]);
    c.extend_from_slice(&[0x3d, 0x60, 0x20, 0x01, 0x5f, 0xf3]);
    let state = Arc::new(StateDB::new());
    let caller = Address([0x11u8; 20]);
    let fwd = Address([0x22u8; 20]);
    state
        .accounts
        .set_balance(caller, U256::from(10u64).pow(U256::from(18u64)));
    state.set_code(fwd, c);
    let ctx = BlockContext {
        coinbase: [0x42; 20],
        prevrandao: [0u8; 32],
        block_hashes: HashMap::new(),
        gas_limit: None,
    };
    let (out, _, _) = execute_contract_call_with_context(
        state,
        caller,
        fwd,
        calldata,
        U256::zero(),
        20_000_000,
        U256::from(1_000_000_000u64),
        40204,
        100,
        1_000_000,
        ctx,
        None,
        None,
        None,
        ValueSemantics::RevmAuthoritative,
    )
    .expect("forwarder executes");
    (out[31] == 1, out[32..].to_vec())
}

/// Off TOK1B the standard BN254 precompiles answer exactly as before (point at infinity for
/// add / mul, true for zero pairs), and 0x0a (KZG) is not registered in this build (a call
/// reaches an empty account, as on r1007).
#[test]
fn standard_bn254_is_unchanged_and_kzg_absent_off_tok1b() {
    assert!(!citrate_consensus::tok1b_hardening::active());
    assert_eq!(
        staticcall(short(0x06), vec![0u8; 128]),
        (true, vec![0u8; 64])
    );
    assert_eq!(
        staticcall(short(0x07), vec![0u8; 96]),
        (true, vec![0u8; 64])
    );
    let mut one = vec![0u8; 32];
    one[31] = 1;
    assert_eq!(staticcall(short(0x08), Vec::new()), (true, one));
    assert!(!is_revm_precompile_at(&Address(short(0x0a)), 100));
    assert_eq!(staticcall(short(0x0a), vec![0u8; 192]), (true, Vec::new()));
}

#[test]
fn nothing_is_retired_off_tok1b() {
    assert!(!citrate_consensus::tok1b_hardening::active());
    for a in TOK1B_RETIRED_PRECOMPILE_ADDRESSES {
        assert!(!retired_on_this_genesis(&a));
        for hardened in [false, true] {
            // Whatever the pre-existing result is (a feature-absent error, a decode error or
            // a verdict), it is never the TOK1B retirement.
            if let Err(e) = execute_pure_at(&Address(a), &[0u8; 64], 10_000_000, hardened) {
                assert!(!e.to_string().contains("TOK1B"), "{e}");
            }
        }
    }
}
