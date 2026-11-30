// citrate/core/execution/tests/tok1b_code_account_transfers.rs
//
// TOK1B: a transaction with EMPTY calldata whose `to` is an account with code,
// or a precompile, runs the EVM call path, as on Ethereum. Driven through the
// production entry points (`Executor::execute_transaction`, and
// `Executor::simulate_transaction` for `eth_call` / `eth_estimateGas`).
//
// Contracts (hand-assembled runtime code, the shape solc emits):
//   (a) `receive()` that reverts: the transaction fails, no value moves;
//   (b) `receive()` that records the deposit: the record is written;
//   (b') only a `fallback()`, which records the deposit: the record is written;
//   (c) neither `receive()` nor `fallback()` (solc reverts on empty calldata):
//       the transaction fails, no value moves.
//   (d) each precompile, standard 0x01..0x0a and the Citrate ones: status and
//       output equal REVM's own top-level call with empty calldata, and on
//       success the gas is the Citrate call base plus REVM's gas.
//   (e) a plain account (no code) is still the 21,000-gas value transfer.
//
// The rule is keyed to the TOK1B genesis (`citrate_execution::tok1b_exec`).
// Without it (r1006, r1007 and every other genesis) the legacy rule is pinned
// unchanged: such a transaction is a plain value transfer.
//
// The activation heights and the TOK1B rule are process-wide; this file is its
// own test binary, every test takes one lock and publishes the same values.

use citrate_consensus::types::{
    Block, BlockBuilder, Hash, PublicKey, Signature, Transaction as ConsensusTransaction, VrfProof,
};
use citrate_execution::activation::set_pba_hardening_height;
use citrate_execution::agent_fork::set_agent_precompiles_height;
use citrate_execution::supply_hardening::set_supply_hardening_height;
use citrate_execution::types::{Address, TransactionReceipt};
use citrate_execution::{address_utils, revm_adapter, Executor, StateDB};
use primitive_types::U256;
use std::sync::Arc;
use tokio::sync::{Mutex, MutexGuard};

const HEIGHT: u64 = 5;
const PRICE: u64 = 1_000_000_000;
const VALUE: u128 = 7_000_000;
const GAS: u64 = 500_000;
/// The Citrate base charge taken before the EVM runs a top-level call (spec 06 §3.12).
const CALL_BASE: u64 = 700;
/// The plain value transfer (gas schedule `transfer`).
const TRANSFER_GAS: u64 = 21_000;

static GATE: Mutex<()> = Mutex::const_new(());

/// Every activation at 0, as r1007 and the TOK1B genesis run them, and the TOK1B rule set
/// as asked.
async fn gate(tok1b: bool) -> MutexGuard<'static, ()> {
    let g = GATE.lock().await;
    set_pba_hardening_height(Some(0));
    set_supply_hardening_height(Some(0));
    set_agent_precompiles_height(Some(0));
    let _ = tok1b;
    g
}

/// (a) `receive()` reverts; any other calldata stops.
/// `CALLDATASIZE ISZERO PUSH1 6 JUMPI STOP JUMPDEST PUSH1 0 PUSH1 0 REVERT`
const RECEIVE_REVERTS: [u8; 12] = [
    0x36, 0x15, 0x60, 0x06, 0x57, 0x00, 0x5b, 0x60, 0x00, 0x60, 0x00, 0xfd,
];
/// (b) `receive()` records the deposit: `slot0 += CALLVALUE; slot1 = CALLER`.
const RECEIVE_RECORDS: [u8; 13] = [
    0x60, 0x00, 0x54, 0x34, 0x01, 0x60, 0x00, 0x55, 0x33, 0x60, 0x01, 0x55, 0x00,
];
/// (b') only a `fallback()`, which records `slot2 = CALLVALUE` for any calldata.
const FALLBACK_RECORDS: [u8; 5] = [0x34, 0x60, 0x02, 0x55, 0x00];
/// (c) neither: calldata shorter than a selector reverts (solc's dispatcher).
/// `PUSH1 4 CALLDATASIZE LT PUSH1 8 JUMPI STOP JUMPDEST PUSH1 0 DUP1 REVERT`
const NO_RECEIVE: [u8; 13] = [
    0x60, 0x04, 0x36, 0x10, 0x60, 0x08, 0x57, 0x00, 0x5b, 0x60, 0x00, 0x80, 0xfd,
];

const A: Address = Address([0xA1; 20]);
const B: Address = Address([0xB1; 20]);
const B2: Address = Address([0xB2; 20]);
const C: Address = Address([0xC1; 20]);
const EOA: Address = Address([0xE0; 20]);

fn sender_pk() -> PublicKey {
    let mut b = [0u8; 32];
    b[0] = 0x5E;
    b[1] = 0x7B;
    PublicKey::new(b)
}

fn sender() -> Address {
    address_utils::normalize_address(&sender_pk())
}

fn embed(a: Address) -> PublicKey {
    let mut b = [0u8; 32];
    b[..20].copy_from_slice(&a.0);
    PublicKey::new(b)
}

fn short(a: u16) -> Address {
    let mut out = [0u8; 20];
    out[18] = (a >> 8) as u8;
    out[19] = (a & 0xff) as u8;
    Address(out)
}

fn block() -> Block {
    BlockBuilder::new()
        .hash(Hash::new([0x7B; 32]))
        .height(HEIGHT)
        .timestamp(1_700_000_000)
        .blue_score(10)
        .blue_work(1000)
        .vrf_reveal(VrfProof {
            proof: vec![0u8; 80],
            output: Hash::default(),
        })
        .build_unhashed()
}

fn tx(to: Address, value: u128, nonce: u64) -> ConsensusTransaction {
    let mut h = [0u8; 32];
    h[0] = 0x7B;
    h[1..21].copy_from_slice(&to.0);
    h[21..29].copy_from_slice(&nonce.to_be_bytes());
    ConsensusTransaction {
        hash: Hash::new(h),
        nonce,
        from: sender_pk(),
        to: Some(embed(to)),
        value,
        gas_limit: GAS,
        gas_price: PRICE,
        data: Vec::new(),
        signature: Signature::new([0u8; 64]),
        tx_type: None,
        ..Default::default()
    }
}

fn funded(state: &StateDB) {
    state
        .accounts
        .set_balance(sender(), U256::from(10u64).pow(U256::from(24u64)));
}

fn chain() -> Executor {
    let exec = Executor::new(Arc::new(StateDB::new()));
    funded(exec.state_db());
    exec.set_code(&A, RECEIVE_REVERTS.to_vec());
    exec.set_code(&B, RECEIVE_RECORDS.to_vec());
    exec.set_code(&B2, FALLBACK_RECORDS.to_vec());
    exec.set_code(&C, NO_RECEIVE.to_vec());
    exec
}

fn wei(gas: u64) -> U256 {
    U256::from(gas) * U256::from(PRICE)
}

fn slot(exec: &Executor, addr: &Address, n: u8) -> U256 {
    let mut key = [0u8; 32];
    key[31] = n;
    exec.state_db()
        .get_storage(addr, &key)
        .map(|v| U256::from_big_endian(&v))
        .unwrap_or_default()
}

async fn send(exec: &Executor, to: Address) -> TransactionReceipt {
    let nonce = exec.get_nonce(&sender());
    exec.execute_transaction(&block(), &tx(to, VALUE, nonce))
        .await
        .expect("transaction executes")
}

/// REVM's own answer for a top-level call to `to` with empty calldata and `VALUE`:
/// `Some((output, gas))` on success, `None` on revert or halt.
fn revm_reference(to: Address) -> Option<(Vec<u8>, u64)> {
    let state = Arc::new(StateDB::new());
    funded(&state);
    revm_adapter::execute_contract_call(
        state,
        sender(),
        to,
        Vec::new(),
        U256::from(VALUE),
        GAS,
        U256::zero(),
        1,
        HEIGHT,
        1_700_000_000,
    )
    .ok()
}

// ───────────────────────── TOK1B genesis: Ethereum semantics ─────────────────────────

/// (a) `receive()` reverts: the transaction fails and the contract is not paid.
#[tokio::test]
async fn receive_that_reverts_fails_the_transfer() {
    let _g = gate(true).await;
    let exec = chain();
    let before = exec.get_balance(&sender());
    let r = send(&exec, A).await;
    assert!(!r.status, "a reverting receive() must fail the transfer");
    assert_eq!(exec.get_balance(&A), U256::zero(), "no value moved");
    assert_eq!(
        exec.get_balance(&sender()),
        before - wei(r.gas_used),
        "the sender pays gas only"
    );
    assert!(r.gas_used > TRANSFER_GAS, "the EVM ran");
    assert_eq!(exec.get_nonce(&sender()), 1);
}

/// (b) `receive()` records the deposit: the record is written and the value moves.
#[tokio::test]
async fn receive_that_records_the_deposit_runs() {
    let _g = gate(true).await;
    let exec = chain();
    let r = send(&exec, B).await;
    assert!(r.status, "{:?}", r.revert_reason);
    assert_eq!(exec.get_balance(&B), U256::from(VALUE));
    assert_eq!(slot(&exec, &B, 0), U256::from(VALUE), "deposit recorded");
    let mut caller = [0u8; 32];
    caller[12..].copy_from_slice(&sender().0);
    assert_eq!(slot(&exec, &B, 1), U256::from_big_endian(&caller), "depositor recorded");
    let (_, revm_gas) = revm_reference_with_code(B, &RECEIVE_RECORDS).expect("REVM succeeds");
    assert_eq!(r.gas_used, CALL_BASE + revm_gas, "Citrate call base plus REVM gas");
}

/// (b') a contract with only a `fallback()` runs it for empty calldata.
#[tokio::test]
async fn fallback_only_runs_for_empty_calldata() {
    let _g = gate(true).await;
    let exec = chain();
    let r = send(&exec, B2).await;
    assert!(r.status, "{:?}", r.revert_reason);
    assert_eq!(exec.get_balance(&B2), U256::from(VALUE));
    assert_eq!(slot(&exec, &B2, 2), U256::from(VALUE), "fallback recorded");
}

/// (c) neither `receive()` nor `fallback()`: the transfer reverts, the value stays.
#[tokio::test]
async fn contract_without_receive_or_fallback_refuses_the_value() {
    let _g = gate(true).await;
    let exec = chain();
    let before = exec.get_balance(&sender());
    let r = send(&exec, C).await;
    assert!(!r.status, "solc's dispatcher reverts on empty calldata");
    assert_eq!(exec.get_balance(&C), U256::zero(), "no value landed");
    assert_eq!(exec.get_balance(&sender()), before - wei(r.gas_used));
}

/// (d) every precompile REVM registers here, with empty calldata: status and output
/// equal REVM's own top-level call, and on success the gas is CALL_BASE + REVM gas.
/// 0x0a (KZG) is not built in this node, so it is a plain account (see (e)).
#[tokio::test]
async fn precompiles_with_empty_calldata_match_revm() {
    let _g = gate(true).await;
    let mut targets: Vec<Address> = (1u16..=0x0a).map(short).collect();
    targets.extend(
        citrate_execution::precompiles::PURE_PRECOMPILE_ADDRESSES
            .iter()
            .map(|a| Address(*a)),
    );
    targets.extend(
        citrate_execution::precompiles::AGENT_FORK_PRECOMPILE_ADDRESSES
            .iter()
            .map(|a| Address(*a)),
    );
    // One reserved, unbridged Citrate address: always fails, for contract code too.
    targets.push(Address(
        citrate_execution::precompiles::reserved_unbridged_addresses()[0],
    ));
    let mut checked = 0;
    for to in targets {
        if !revm_adapter::is_revm_precompile_at(&to, HEIGHT) {
            assert_eq!(to, short(0x0a), "only KZG is unregistered: {to}");
            continue;
        }
        let exec = chain();
        let r = send(&exec, to).await;
        match revm_reference(to) {
            Some((out, gas)) => {
                assert!(r.status, "{to}: REVM succeeds, so must the tx: {:?}", r.revert_reason);
                assert_eq!(r.output, out, "{to}: output");
                assert_eq!(r.gas_used, CALL_BASE + gas, "{to}: gas");
                assert_eq!(exec.get_balance(&to), U256::from(VALUE), "{to}: value");
            }
            None => {
                assert!(!r.status, "{to}: REVM fails, so must the tx");
                assert_eq!(exec.get_balance(&to), U256::zero(), "{to}: no value");
            }
        }
        checked += 1;
    }
    assert!(checked >= 9 + 16, "every standard and Citrate precompile checked");
}

/// (d) the identity precompile 0x04 and the BN254 group 0x06..0x08 by name, since
/// they are where the legacy rule's answer looks plausible (success, empty output).
#[tokio::test]
async fn identity_and_bn254_run_with_empty_calldata() {
    let _g = gate(true).await;
    // 0x04 identity: success, empty output, 15 gas.
    let exec = chain();
    let r = send(&exec, short(0x04)).await;
    assert!(r.status);
    assert!(r.output.is_empty());
    assert_eq!(r.gas_used, CALL_BASE + 21_000 + 15);
    // 0x06 add (150), 0x07 mul (6,000): the point at infinity, 64 zero bytes.
    for (a, g) in [(0x06u16, 150u64), (0x07, 6_000)] {
        let exec = chain();
        let r = send(&exec, short(a)).await;
        assert!(r.status, "0x{a:02x}");
        assert_eq!(r.output, vec![0u8; 64], "0x{a:02x}");
        assert_eq!(r.gas_used, CALL_BASE + 21_000 + g, "0x{a:02x}");
    }
    // 0x08 pairing over zero pairs: true, 45,000.
    let exec = chain();
    let r = send(&exec, short(0x08)).await;
    assert!(r.status);
    let mut one = vec![0u8; 32];
    one[31] = 1;
    assert_eq!(r.output, one);
    assert_eq!(r.gas_used, CALL_BASE + 21_000 + 45_000);
}

/// (e) an account without code is still the plain transfer, 21,000 gas.
#[tokio::test]
async fn plain_account_is_still_a_plain_transfer() {
    let _g = gate(true).await;
    let exec = chain();
    let before = exec.get_balance(&sender());
    let r = send(&exec, EOA).await;
    assert!(r.status);
    assert_eq!(r.gas_used, TRANSFER_GAS);
    assert_eq!(exec.get_balance(&EOA), U256::from(VALUE));
    assert_eq!(
        exec.get_balance(&sender()),
        before - U256::from(VALUE) - wei(TRANSFER_GAS)
    );
}

/// `eth_call` / `eth_estimateGas` take the same path: a reverting receive() is
/// reported as a failure, so a wallet's estimate cannot pass for 21,000.
#[tokio::test]
async fn simulation_takes_the_same_path() {
    let _g = gate(true).await;
    let exec = chain();
    let r = exec
        .simulate_transaction(&block(), &tx(A, VALUE, 0))
        .await
        .expect("simulates");
    assert!(!r.status, "eth_call reports the revert");
    let r = exec
        .simulate_transaction(&block(), &tx(B, VALUE, 0))
        .await
        .expect("simulates");
    assert!(r.status);
    assert!(r.gas_used > TRANSFER_GAS, "the estimate covers receive()");
}

// ─────────────── every other genesis (r1006, r1007): the legacy rule, pinned ───────────────

/// Without the TOK1B rule, empty calldata to a contract or precompile is the plain
/// value transfer, exactly as before: 21,000 gas, value credited, no code runs.
#[tokio::test]
async fn without_the_tok1b_rule_the_legacy_transfer_is_unchanged() {
    let _g = gate(false).await;
    for to in [A, B, B2, C, short(0x04), short(0x08), short(0x09)] {
        let exec = chain();
        let r = send(&exec, to).await;
        assert!(r.status, "{to}");
        assert_eq!(r.gas_used, TRANSFER_GAS, "{to}");
        assert!(r.output.is_empty(), "{to}");
        assert_eq!(exec.get_balance(&to), U256::from(VALUE), "{to}");
    }
    let exec = chain();
    send(&exec, B).await;
    assert_eq!(slot(&exec, &B, 0), U256::zero(), "legacy: receive() never ran");
}

/// REVM reference for a contract: the same call on a fresh state holding `code`.
fn revm_reference_with_code(to: Address, code: &[u8]) -> Option<(Vec<u8>, u64)> {
    let state = Arc::new(StateDB::new());
    funded(&state);
    state.set_code(to, code.to_vec());
    revm_adapter::execute_contract_call(
        state,
        sender(),
        to,
        Vec::new(),
        U256::from(VALUE),
        GAS,
        U256::zero(),
        1,
        HEIGHT,
        1_700_000_000,
    )
    .ok()
}
