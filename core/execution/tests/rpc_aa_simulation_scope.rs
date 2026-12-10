// RPC-AA (2026-12-09): the scope of the RPC simulation changes.
//
// `eth_call` / `eth_estimateGas` (Executor::simulate_rpc_call) now skip the
// EIP-3607 sender-has-code check, as geth does, and apply geth state overrides.
// Neither may leak into transaction semantics:
//   * block execution (`execute_transaction`) keeps EIP-3607;
//   * the admission simulation (`simulate_transaction`, which the mempool's
//     fee-exempt guard runs) keeps EIP-3607;
//   * overrides never reach the node's state db or its shared code map.
use citrate_consensus::types::{BlockBuilder, PublicKey, Signature, Transaction};
use citrate_execution::executor::Executor;
use citrate_execution::sim_override::{AccountOverride, StateOverrides, StorageOverride};
use citrate_execution::types::Address;
use citrate_execution::StateDB;
use primitive_types::U256;
use std::sync::Arc;

/// CALLER PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
const RETURN_CALLER: [u8; 9] = [0x33, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
const CONTRACT: Address = Address([0x55; 20]);

fn pk(a: Address) -> PublicKey {
    let mut b = [0u8; 32];
    b[..20].copy_from_slice(&a.0);
    PublicKey::new(b)
}

/// A transaction at `nonce`. Callers pass the sender's state nonce, read from
/// the executor at run time (see `state_nonce`): it is an account sequence
/// number, not a cryptographic nonce.
fn tx_from(from: Address, to: Address, nonce: u64) -> Transaction {
    let mut tx = Transaction {
        nonce,
        from: pk(from),
        to: Some(pk(to)),
        value: 0,
        gas_limit: 200_000,
        gas_price: 1,
        data: vec![0x01],
        signature: Signature::new([0u8; 64]),
        tx_type: None,
        ..Default::default()
    };
    tx.determine_type();
    tx
}

fn executor() -> Executor {
    let ex = Executor::new(Arc::new(StateDB::new()));
    ex.set_code(&CONTRACT, RETURN_CALLER.to_vec());
    ex.set_balance(&CONTRACT, U256::from(10u64).pow(U256::from(24u64)));
    ex
}

/// The sender's current account nonce in the executor's state.
fn state_nonce(ex: &Executor, sender: &Address) -> u64 {
    ex.get_nonce(sender)
}

fn block() -> citrate_consensus::types::Block {
    BlockBuilder::new().height(1).timestamp(1).build_unhashed()
}

fn succeeded<E: std::fmt::Debug>(
    r: &Result<citrate_execution::types::TransactionReceipt, E>,
) -> bool {
    matches!(r, Ok(rc) if rc.status)
}

#[tokio::test]
async fn rpc_call_simulation_skips_eip3607_like_geth() {
    let ex = executor();
    let r = ex
        .simulate_rpc_call(
            &block(),
            &tx_from(CONTRACT, CONTRACT, state_nonce(&ex, &CONTRACT)),
            &StateOverrides::default(),
        )
        .await;
    assert!(
        succeeded(&r),
        "eth_call from a contract must simulate: {r:?}"
    );
    let out = r.unwrap().output;
    assert_eq!(&out[12..32], &CONTRACT.0, "CALLER must be the contract");
}

#[tokio::test]
async fn admission_simulation_keeps_eip3607() {
    // The mempool's fee-exempt guard judges admission with simulate_transaction.
    let ex = executor();
    let r = ex
        .simulate_transaction(
            &block(),
            &tx_from(CONTRACT, CONTRACT, state_nonce(&ex, &CONTRACT)),
        )
        .await;
    assert!(
        !succeeded(&r),
        "the admission simulation must refuse a sender with code: {r:?}"
    );
}

#[tokio::test]
async fn block_execution_keeps_eip3607_after_rpc_simulations() {
    let ex = executor();
    let tx = tx_from(CONTRACT, CONTRACT, state_nonce(&ex, &CONTRACT));
    let before = ex.state_db().accounts.get_account(&CONTRACT);

    // An RPC simulation from the contract succeeds ...
    let sim = ex
        .simulate_rpc_call(&block(), &tx, &StateOverrides::default())
        .await;
    assert!(succeeded(&sim), "{sim:?}");
    // ... and block execution of the same transaction is still refused.
    let real = ex.execute_transaction(&block(), &tx).await;
    assert!(
        !succeeded(&real),
        "block execution must refuse a sender with code (EIP-3607): {real:?}"
    );
    // The node's db is no simulation copy and never skips the check.
    assert!(!ex.state_db().is_simulation());
    assert!(!ex.state_db().skips_eip3607());
    // The refused transaction did not run (CALLER-returning code wrote nothing
    // either way, but the code hash and storage must be untouched).
    let after = ex.state_db().accounts.get_account(&CONTRACT);
    assert_eq!(before.code_hash, after.code_hash);
}

#[tokio::test]
async fn overrides_never_reach_the_node_state() {
    let ex = executor();
    let target = Address([0xaa; 20]);
    let code = vec![0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
    let mut slot = [0u8; 32];
    slot[31] = 1;
    let mut o = StateOverrides::default();
    o.accounts.insert(
        target.0,
        AccountOverride {
            balance: Some(U256::from(77u64)),
            nonce: Some(9),
            code: Some(code.clone()),
            storage: Some(StorageOverride::Diff(
                [(slot, [3u8; 32])].into_iter().collect(),
            )),
        },
    );
    o.accounts.insert(
        CONTRACT.0,
        AccountOverride {
            storage: Some(StorageOverride::Replace(Default::default())),
            ..Default::default()
        },
    );
    let eoa = Address([0x66; 20]);
    let r = ex
        .simulate_rpc_call(&block(), &tx_from(eoa, target, state_nonce(&ex, &eoa)), &o)
        .await;
    assert!(succeeded(&r), "{r:?}");
    assert_eq!(r.unwrap().output[31], 42);

    let acct = ex.state_db().accounts.get_account(&target);
    assert_eq!(acct.balance, U256::zero());
    assert_eq!(acct.nonce, 0);
    assert_eq!(acct.code_hash, citrate_consensus::types::Hash::default());
    assert!(ex.state_db().get_storage(&target, &slot).is_none());
    let hash = {
        use sha3::{Digest, Keccak256};
        citrate_consensus::types::Hash::new(Keccak256::digest(&code).into())
    };
    assert!(
        ex.state_db().get_code(&hash).is_none(),
        "override code leaked into the shared code map"
    );
    // The sender was funded on the copy only.
    assert_eq!(ex.state_db().accounts.get_balance(&eoa), U256::zero());
}

#[tokio::test]
async fn overrides_beyond_the_bounds_are_refused() {
    let ex = executor();
    let mut o = StateOverrides::default();
    for i in 0..=citrate_execution::sim_override::MAX_OVERRIDE_ACCOUNTS {
        let mut a = [0u8; 20];
        a[0] = (i % 256) as u8;
        a[1] = (i / 256) as u8;
        o.accounts.insert(a, AccountOverride::default());
    }
    let sender = Address([0x66; 20]);
    let r = ex
        .simulate_rpc_call(
            &block(),
            &tx_from(sender, CONTRACT, state_nonce(&ex, &sender)),
            &o,
        )
        .await;
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn only_a_simulation_copy_takes_override_code_or_skips_eip3607() {
    let db = StateDB::new();
    assert!(!db.is_simulation() && !db.skips_eip3607());
    assert!(!db.isolated_clone().is_simulation());
    assert!(!db.set_simulation_code(CONTRACT, vec![0x00]));
    assert!(!db.clear_simulation_storage(&CONTRACT));
    assert_eq!(
        db.accounts.get_code_hash(&CONTRACT),
        citrate_consensus::types::Hash::default()
    );

    let admission = db.simulation_clone(false);
    assert!(admission.is_simulation() && !admission.skips_eip3607());
    let rpc = db.simulation_clone(true);
    assert!(rpc.is_simulation() && rpc.skips_eip3607());
    assert!(rpc.set_simulation_code(CONTRACT, vec![0x00]));
    assert_ne!(
        rpc.accounts.get_code_hash(&CONTRACT),
        citrate_consensus::types::Hash::default()
    );
    assert_eq!(
        db.accounts.get_code_hash(&CONTRACT),
        citrate_consensus::types::Hash::default()
    );
}
