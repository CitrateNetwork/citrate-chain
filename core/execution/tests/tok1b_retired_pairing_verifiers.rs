// citrate/core/execution/tests/tok1b_retired_pairing_verifiers.rs
//
// B21 (ADR_BN254_DEPRECATION G4/G5, owner-approved 2026-12-07): on a TOK1B genesis the
// pairing-curve proof verifiers 0x0108 (Halo2-KZG) and 0x0130 (Nova/HyperKZG CommD fold) are
// reserved, always-failing addresses from block 0, whatever the build features; 0x0131 (STARK
// verify) replaces them. Real EVM bytecode (a forwarder) STATICCALLs each address through
// `execute_contract_call_with_context`, the entry point block execution and `eth_call` use.
//
// The TOK1B flag is process-wide, so this file is its own test binary and every test publishes
// the SAME value (true). The off-TOK1B side (r1007 replay unchanged) is
// `tok1b_retired_pairing_verifiers_off.rs`.

use std::collections::HashMap;
use std::sync::Arc;

use citrate_execution::activation::set_pba_hardening_height;
use citrate_execution::precompiles::{
    execute_pure_at, retired_on_this_genesis, PrecompileExecutor,
    TOK1B_RETIRED_PRECOMPILE_ADDRESSES,
};
use citrate_execution::revm_adapter::{
    execute_contract_call_with_context, is_revm_precompile_at, BlockContext, ValueSemantics,
};
use citrate_execution::types::Address;
use citrate_execution::StateDB;
use primitive_types::U256;

const PBA_ACTIVATION: u64 = 50;

fn activate() {
    set_pba_hardening_height(Some(PBA_ACTIVATION));
    citrate_consensus::tok1b_hardening::publish_for_tests(true);
}

fn short(a: u16) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[18] = (a >> 8) as u8;
    out[19] = (a & 0xff) as u8;
    out
}

/// Forwarder runtime: CALLDATACOPY, STATICCALL target with all gas, return
/// `success (32) || returndata`.
fn forwarder(target: [u8; 20]) -> Vec<u8> {
    let mut c = vec![0x36, 0x5f, 0x5f, 0x37]; // CALLDATACOPY(0, 0, size)
    c.extend_from_slice(&[0x5f, 0x5f, 0x36, 0x5f, 0x73]); // out 0,0; in size, 0; PUSH20
    c.extend_from_slice(&target);
    c.extend_from_slice(&[0x5a, 0xfa]); // GAS, STATICCALL
    c.extend_from_slice(&[0x5f, 0x52]); // MSTORE(0, success)
    c.extend_from_slice(&[0x3d, 0x5f, 0x60, 0x20, 0x3e]); // RETURNDATACOPY(32, 0, size)
    c.extend_from_slice(&[0x3d, 0x60, 0x20, 0x01, 0x5f, 0xf3]); // RETURN(0, 32 + size)
    c
}

fn call_succeeds(target: [u8; 20], calldata: Vec<u8>, block_number: u64) -> bool {
    let state_db = Arc::new(StateDB::new());
    let caller = Address([0x11u8; 20]);
    let fwd = Address([0x22u8; 20]);
    state_db
        .accounts
        .set_balance(caller, U256::from(10u64).pow(U256::from(18u64)));
    state_db.set_code(fwd, forwarder(target));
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
    assert!(output.len() >= 32);
    output[31] == 1
}

#[test]
fn the_retired_set_is_bn254_kzg_and_the_pairing_verifiers() {
    // Owner decision 2026-12-11: the standard BN254 precompiles (0x06 add, 0x07 mul,
    // 0x08 pairing) and the KZG point evaluation 0x0a join 0x0108 / 0x0130.
    assert_eq!(
        TOK1B_RETIRED_PRECOMPILE_ADDRESSES,
        [
            short(0x0006),
            short(0x0007),
            short(0x0008),
            short(0x000a),
            short(0x0108),
            short(0x0130)
        ]
    );
}

/// Valid inputs that the standard precompiles accept off TOK1B: the BN254 point at infinity
/// (add, mul), zero pairs (pairing returns true), and 192 bytes for KZG.
fn valid_input(a: u8) -> Vec<u8> {
    match a {
        0x06 => vec![0u8; 128],
        0x07 => vec![0u8; 96],
        0x08 => Vec::new(),
        _ => vec![0u8; 192],
    }
}

#[test]
fn standard_bn254_and_kzg_fail_every_call_from_block_zero_on_tok1b() {
    activate();
    for a in [0x06u8, 0x07, 0x08, 0x0a] {
        let addr = short(u16::from(a));
        assert!(retired_on_this_genesis(&addr), "0x{a:02x} retired");
        for h in [0u64, 1, PBA_ACTIVATION, 10_000] {
            assert!(
                is_revm_precompile_at(&Address(addr), h),
                "0x{a:02x} is a (reserved) precompile at {h}: a call fails, never a silent \
                 success on an empty account"
            );
            assert!(
                !call_succeeds(addr, valid_input(a), h),
                "0x{a:02x} must fail at height {h}"
            );
        }
        let mut ex = PrecompileExecutor::new();
        let e = ex
            .execute(&Address(addr), &valid_input(a), 10_000_000)
            .expect_err("retired")
            .to_string();
        assert!(e.contains("retired on the TOK1B genesis"), "0x{a:02x}: {e}");
    }
}

#[test]
fn the_other_standard_precompiles_stay_live_on_tok1b() {
    activate();
    // ecrecover, sha256, ripemd160, identity, modexp, blake2f.
    for a in [0x01u16, 0x02, 0x03, 0x04, 0x05, 0x09] {
        assert!(!retired_on_this_genesis(&short(a)), "0x{a:02x}");
        assert!(is_revm_precompile_at(&Address(short(a)), PBA_ACTIVATION));
    }
    // identity echoes its input.
    assert!(call_succeeds(short(0x04), vec![7u8; 32], PBA_ACTIVATION));
}

#[test]
fn pairing_verifiers_fail_every_call_from_block_zero_on_tok1b() {
    activate();
    for a in TOK1B_RETIRED_PRECOMPILE_ADDRESSES {
        assert!(retired_on_this_genesis(&a));
        for h in [0u64, 1, PBA_ACTIVATION, 10_000] {
            assert!(
                is_revm_precompile_at(&Address(a), h),
                "0x{} is a (reserved) precompile at {h}",
                hex::encode(&a[18..])
            );
            for input in [vec![], vec![0u8; 64], vec![0xab; 1024]] {
                assert!(
                    !call_succeeds(a, input.clone(), h),
                    "0x{} must fail at height {h}",
                    hex::encode(&a[18..])
                );
            }
        }
    }
}

#[test]
fn the_direct_routes_refuse_too() {
    activate();
    for a in TOK1B_RETIRED_PRECOMPILE_ADDRESSES {
        for hardened in [false, true] {
            let e = execute_pure_at(&Address(a), &[0u8; 64], 10_000_000, hardened)
                .expect_err("retired")
                .to_string();
            assert!(e.contains("retired on the TOK1B genesis"), "{e}");
        }
    }
    let mut ex = PrecompileExecutor::new();
    let e = ex
        .execute(&Address(short(0x0108)), &[0u8; 64], 10_000_000)
        .expect_err("retired")
        .to_string();
    assert!(e.contains("retired on the TOK1B genesis"), "{e}");
}

#[test]
fn neighbours_stay_live_on_tok1b() {
    activate();
    // 0x0107 (TENSOR_COMMIT) and 0x0109 (MERKLE_VERIFY_TENSOR) are hash precompiles and stay.
    for a in [short(0x0107), short(0x0109)] {
        assert!(!retired_on_this_genesis(&a));
        assert!(is_revm_precompile_at(&Address(a), PBA_ACTIVATION));
    }
}
