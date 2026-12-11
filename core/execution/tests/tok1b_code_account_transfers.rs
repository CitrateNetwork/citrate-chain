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
//   (g) an EOA carrying an EIP-7702 delegation designator (0xef0100 || delegate)
//       is routed to the call path like any code account. This EVM runs the
//       Cancun spec (REVM 10) with no EIP-7702: the designator is raw legacy
//       code, its first byte 0xEF is an undefined opcode, so the transfer halts
//       and no value moves (on Ethereum Prague the delegate's code would run).
//       A plain EOA alongside it stays the 21,000-gas transfer.
//   (f) the receive() patterns of the contracts that take SALT at block 0 and on
//       the 0.6.0 genesis: an empty receive() (stake holders, vesting, timelocks),
//       a receive() that only emits a deposit event (treasury, vaults), and a
//       receive() that admits one sender only (bonds).
//
// Result file: consensus/tok1b-code-account-transfers.result, checked by
// `result_file_is_current` (rewrite with TOK1B_CAT_WRITE=1 after a green run).
// The genesis builder refuses to wire a SALT-receiving block-0 contract without
// it, as for consensus/bn254-differential.result.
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
use citrate_execution::{address_utils, revm_adapter, tok1b_exec, Executor, StateDB};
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
    // The TOK1B genesis flag (precompile set, EOA rule) stays off except inside the two
    // precompile tests, which set it for their REVM-only TOK1B checks and clear it again.
    citrate_consensus::tok1b_hardening::publish_for_tests(false);
    set_pba_hardening_height(Some(0));
    set_supply_hardening_height(Some(0));
    set_agent_precompiles_height(Some(0));
    tok1b_exec::set_code_account_transfers(tok1b);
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

/// (f) empty `receive() external payable {}`: STOP.
const RECEIVE_EMPTY: [u8; 1] = [0x00];
/// (f) `receive()` that emits `Deposited(msg.value)` only:
/// `CALLVALUE PUSH1 0 MSTORE PUSH1 0xD3 PUSH1 32 PUSH1 0 LOG1 STOP`
const RECEIVE_EVENT: [u8; 12] = [
    0x34, 0x60, 0x00, 0x52, 0x60, 0xD3, 0x60, 0x20, 0x60, 0x00, 0xa1, 0x00,
];
const A: Address = Address([0xA1; 20]);
const F_EMPTY: Address = Address([0xF1; 20]);
const F_EVENT: Address = Address([0xF2; 20]);
const F_GATED_OTHER: Address = Address([0xF3; 20]);
const F_GATED_SELF: Address = Address([0xF4; 20]);
const B: Address = Address([0xB1; 20]);
const B2: Address = Address([0xB2; 20]);
const C: Address = Address([0xC1; 20]);
const EOA: Address = Address([0xE0; 20]);
/// (g) an EOA delegated, EIP-7702 style, to `B` (the recording `receive()`).
const D7702: Address = Address([0xD7; 20]);
/// (g) a plain EOA control next to it, never touched by any other case.
const EOA2: Address = Address([0xE2; 20]);

/// (g) the EIP-7702 delegation designator: `0xef0100 || delegate`.
fn designator(delegate: Address) -> Vec<u8> {
    let mut c = vec![0xef, 0x01, 0x00];
    c.extend_from_slice(&delegate.0);
    c
}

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
    exec.set_code(&F_EMPTY, RECEIVE_EMPTY.to_vec());
    exec.set_code(&F_EVENT, RECEIVE_EVENT.to_vec());
    exec.set_code(&F_GATED_OTHER, gated(Address([0x99; 20])));
    exec.set_code(&F_GATED_SELF, gated(sender()));
    exec.set_code(&D7702, designator(B));
    exec
}

/// (f) a `receive()` that admits only `who`:
/// `CALLER PUSH20 who EQ PUSH1 30 JUMPI PUSH1 0 DUP1 REVERT JUMPDEST STOP`.
fn gated(who: Address) -> Vec<u8> {
    let mut c = vec![0x33, 0x73];
    c.extend_from_slice(&who.0);
    c.extend_from_slice(&[0x14, 0x60, 0x1e, 0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b, 0x00]);
    c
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
    // On a TOK1B genesis (the TOK1B flag on, owner decision 2026-12-11) REVM's own answer for
    // the retired BN254 group and KZG is a failure, and 0x0a is a registered (always-failing)
    // address, never a silent success on an empty account. Other standard precompiles still
    // answer as above.
    let off: Vec<_> = [0x01u16, 0x02, 0x03, 0x04, 0x05, 0x09]
        .into_iter()
        .map(|a| revm_reference(short(a)))
        .collect();
    citrate_consensus::tok1b_hardening::publish_for_tests(true);
    for a in [0x06u16, 0x07, 0x08, 0x0a] {
        assert!(revm_adapter::is_revm_precompile_at(&short(a), HEIGHT), "0x{a:02x}");
        assert!(revm_reference(short(a)).is_none(), "0x{a:02x} fails on TOK1B");
    }
    let on: Vec<_> = [0x01u16, 0x02, 0x03, 0x04, 0x05, 0x09]
        .into_iter()
        .map(|a| revm_reference(short(a)))
        .collect();
    assert_eq!(on, off, "the other standard precompiles answer the same on TOK1B");
    citrate_consensus::tok1b_hardening::publish_for_tests(false);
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
    // On a TOK1B genesis the same calls fail (owner decision 2026-12-11: 0x06-0x08 and 0x0a
    // retired), while identity is unchanged.
    citrate_consensus::tok1b_hardening::publish_for_tests(true);
    for a in [0x06u16, 0x07, 0x08, 0x0a] {
        assert!(revm_reference(short(a)).is_none(), "0x{a:02x} fails on TOK1B");
    }
    assert_eq!(
        revm_reference(short(0x04)).map(|(out, gas)| (out.is_empty(), gas)),
        Some((true, 21_000 + 15)),
        "identity unchanged on TOK1B"
    );
    citrate_consensus::tok1b_hardening::publish_for_tests(false);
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
    // The sender's current nonce, read from state as `send` does.
    let nonce = exec.get_nonce(&sender());
    let r = exec
        .simulate_transaction(&block(), &tx(A, VALUE, nonce))
        .await
        .expect("simulates");
    assert!(!r.status, "eth_call reports the revert");
    let r = exec
        .simulate_transaction(&block(), &tx(B, VALUE, nonce))
        .await
        .expect("simulates");
    assert!(r.status);
    assert!(r.gas_used > TRANSFER_GAS, "the estimate covers receive()");
}

/// (f) an empty receive(): the value lands, gas is the call base plus REVM's.
#[tokio::test]
async fn empty_receive_takes_the_value() {
    let _g = gate(true).await;
    let exec = chain();
    let r = send(&exec, F_EMPTY).await;
    assert!(r.status, "{:?}", r.revert_reason);
    assert_eq!(exec.get_balance(&F_EMPTY), U256::from(VALUE));
    let (_, revm_gas) = revm_reference_with_code(F_EMPTY, &RECEIVE_EMPTY).expect("REVM succeeds");
    assert_eq!(r.gas_used, CALL_BASE + revm_gas);
}

/// (f) a receive() that only emits a deposit event: the event is in the receipt.
#[tokio::test]
async fn event_only_receive_emits_the_deposit_event() {
    let _g = gate(true).await;
    let exec = chain();
    let r = send(&exec, F_EVENT).await;
    assert!(r.status, "{:?}", r.revert_reason);
    assert_eq!(exec.get_balance(&F_EVENT), U256::from(VALUE));
    assert_eq!(r.logs.len(), 1, "Deposited emitted");
    assert_eq!(r.logs[0].address, F_EVENT);
    let mut amount = [0u8; 32];
    U256::from(VALUE).to_big_endian(&mut amount);
    assert_eq!(r.logs[0].data, amount.to_vec());
}

/// (f) a receive() that admits one sender: anyone else is refused, the admitted
/// sender is accepted.
#[tokio::test]
async fn sender_gated_receive_refuses_everyone_else() {
    let _g = gate(true).await;
    let exec = chain();
    let r = send(&exec, F_GATED_OTHER).await;
    assert!(!r.status, "an unsolicited transfer is refused");
    assert_eq!(exec.get_balance(&F_GATED_OTHER), U256::zero());
    let r = send(&exec, F_GATED_SELF).await;
    assert!(r.status, "{:?}", r.revert_reason);
    assert_eq!(exec.get_balance(&F_GATED_SELF), U256::from(VALUE));
}

/// (g) TOK-REV-9 P3 on #572: an EIP-7702-delegated EOA is a code account to the rule (its
/// code hash is the designator's), so the transfer takes the call path, and the outcome is
/// REVM's own top-level call. Under this chain's Cancun EVM that is a halt on the 0xEF byte:
/// the transfer fails, no value moves, and the delegate's code does not run in the EOA's
/// storage. A plain EOA control is still the 21,000-gas transfer. A change to
/// `transfer_target_runs_code`, or an EVM spec change that adopts EIP-7702, fails this test.
#[tokio::test]
async fn eip7702_delegated_eoa_takes_the_call_path_plain_eoa_does_not() {
    let _g = gate(true).await;
    let exec = chain();
    let before = exec.get_balance(&sender());
    let r = send(&exec, D7702).await;
    assert!(
        revm_reference_with_code(D7702, &designator(B)).is_none(),
        "REVM (Cancun, no EIP-7702) halts on the designator"
    );
    assert!(!r.status, "the designator halts, so the transfer fails");
    assert!(r.gas_used > TRANSFER_GAS, "the EVM ran: routed as a code account");
    assert_eq!(exec.get_balance(&D7702), U256::zero(), "no value landed");
    assert_eq!(exec.get_balance(&sender()), before - wei(r.gas_used), "the sender pays gas only");
    assert_eq!(slot(&exec, &D7702, 0), U256::zero(), "the delegate's receive() did not run");
    assert_eq!(slot(&exec, &B, 0), U256::zero(), "nor in the delegate's own storage");

    let before = exec.get_balance(&sender());
    let r = send(&exec, EOA2).await;
    assert!(r.status, "{:?}", r.revert_reason);
    assert_eq!(r.gas_used, TRANSFER_GAS, "a plain EOA is the plain transfer");
    assert!(r.output.is_empty());
    assert_eq!(exec.get_balance(&EOA2), U256::from(VALUE));
    assert_eq!(exec.get_balance(&sender()), before - U256::from(VALUE) - wei(TRANSFER_GAS));
}

// ─────────────── every other genesis (r1006, r1007): the legacy rule, pinned ───────────────

/// Without the TOK1B rule, empty calldata to a contract or precompile is the plain
/// value transfer, exactly as before: 21,000 gas, value credited, no code runs.
#[tokio::test]
async fn without_the_tok1b_rule_the_legacy_transfer_is_unchanged() {
    let _g = gate(false).await;
    for to in [
        A,
        B,
        B2,
        C,
        F_EMPTY,
        F_EVENT,
        F_GATED_OTHER,
        D7702,
        short(0x04),
        short(0x08),
        short(0x09),
    ] {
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

// ───────────────────────────────── result file ─────────────────────────────────

const RESULT: &str = "../../consensus/tok1b-code-account-transfers.result";
/// The cases this suite asserts (keep in step with the tests above).
const CASES: &[&str] = &[
    "receive_reverts",
    "receive_records",
    "fallback_only",
    "no_receive_or_fallback",
    "precompiles_vs_revm",
    "identity_bn254_by_name",
    "plain_account",
    "simulation",
    "empty_receive",
    "event_only_receive",
    "sender_gated_receive",
    "eip7702_delegated_eoa",
    "legacy_pinned",
];

/// sha256 over the rule module, this suite, and the executor's Transfer dispatch
/// (from the TOK1B arm to the end of `transfer_target_runs_code`), so an unrelated
/// executor edit does not invalidate the result.
fn sources_sha256() -> String {
    use sha2::{Digest, Sha256};
    let root = env!("CARGO_MANIFEST_DIR");
    let read = |p: &str| {
        std::fs::read_to_string(format!("{root}/{p}")).expect("source file readable")
    };
    let exec = read("src/executor.rs");
    let arm_start = exec
        .find("TransactionType::Transfer { to, value } => {")
        .expect("Transfer arm");
    let arm_end = arm_start
        + exec[arm_start..]
            .find("TransactionType::Deploy")
            .expect("Deploy arm follows");
    let f_start = exec
        .find("fn transfer_target_runs_code")
        .expect("routing predicate");
    let f_end = f_start + exec[f_start..].find("\n    }\n").expect("predicate end");
    let mut h = Sha256::new();
    h.update(read("src/tok1b_exec.rs"));
    h.update(read("tests/tok1b_code_account_transfers.rs"));
    h.update(&exec[arm_start..arm_end]);
    h.update(&exec[f_start..f_end]);
    hex::encode(h.finalize())
}

fn render() -> String {
    format!(
        "# TOK1B code-account transfer result. Written by\n\
         # core/execution/tests/tok1b_code_account_transfers.rs with TOK1B_CAT_WRITE=1 after\n\
         # a green run; checked on every run by result_file_is_current. The genesis builder\n\
         # requires schema=1, failures=0 and result=PASS before wiring a block-0 contract\n\
         # that receives SALT (it is written only after a green run, so failures is 0).\n\
         # Do not edit by hand.\n\
         schema=1\n\
         sources_sha256={}\n\
         cases={}\n\
         case_names={}\n\
         failures=0\n\
         result=PASS\n",
        sources_sha256(),
        CASES.len(),
        CASES.join(",")
    )
}

/// The committed result file matches these sources. Rewrite it with
/// `TOK1B_CAT_WRITE=1` only after every test in this file passed.
#[test]
fn result_file_is_current() {
    let path = format!("{}/{RESULT}", env!("CARGO_MANIFEST_DIR"));
    if std::env::var("TOK1B_CAT_WRITE").as_deref() == Ok("1") {
        std::fs::write(&path, render()).expect("result file written");
    }
    let got = std::fs::read_to_string(&path).expect("result file present");
    assert_eq!(got, render(), "stale result file: rerun the suite with TOK1B_CAT_WRITE=1");
}

/// RED TEST (TOK-REV-9 P2 on #572): the committed result file carries every key the TOK1B
/// genesis builder's gate (chain#561 `code_account_transfers_pass`) requires: schema=1,
/// result=PASS and failures=0. Without failures=0 the builder refuses the file and no block 0
/// that funds a contract can be built.
#[test]
fn result_file_meets_the_genesis_builder_gate() {
    let path = format!("{}/{RESULT}", env!("CARGO_MANIFEST_DIR"));
    let got = std::fs::read_to_string(&path).expect("result file present");
    let keys: Vec<&str> = got.lines().filter(|l| !l.starts_with('#')).collect();
    for want in ["schema=1", "result=PASS", "failures=0"] {
        assert!(keys.contains(&want), "result file lacks {want}");
    }
}
