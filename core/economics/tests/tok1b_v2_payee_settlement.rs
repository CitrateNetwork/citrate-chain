// citrate/core/economics/tests/tok1b_v2_payee_settlement.rs
//
// D1 payee (owner decision 2026-12-10): on the TOK1B genesis the payee of a proposer's
// consensus share, and the identity its per-identity beta cap (INV-E9) counts, is the owner
// of the ValidatorRegistryV2 operator token its validator key is bound to:
//
//   proposer ed25519 key -> keyHolderOf(key) = KEY_TOKEN(tokenId) -> keySetOf(tokenId) live
//   with this key -> MemberSBTv2.ownerOf(tokenId).
//
// The policy is always on with the TOK1B emission rule (the profile names the registry; a
// profile without one is refused). It fails closed: no registry entry, an institution key, a
// key set that is not live or holds another key, no owner, an unsealed registry, an owner
// without code, or a coinbase that is not that owner -> no payout, and the share stays in the
// pool (forfeited), as for a codeless coinbase (R6.9). The block is never rejected for it.
// The registry is read at the parent state: a transaction in the accepting block cannot
// change who its settlement pays.
//
// These tests run the real executor settlement (`Executor::execute_mergeset`) with the real
// rule built from a TOK1B profile, as tok1b_supply_cap.rs does.

mod common;

use std::sync::{Arc, Mutex};

use citrate_consensus::acceptance::{InclusionColor, ACCEPT_GAS_LIMIT};
use citrate_consensus::tok1b_profile::{ProfileError, Tok1bEmissionProfile};
use citrate_consensus::types::{Block, BlockBuilder, Hash, PublicKey, Signature, Transaction};
use citrate_economics::generated as g;
use citrate_economics::tok1b_emission::Tok1bRule;
use citrate_execution::acceptance::AcceptedBlock;
use citrate_execution::executor::Emission;
use citrate_execution::tok1b_settlement::{
    self as ts, set_tok1b_emission_rule, slot, Tok1bEmissionRule,
};
use citrate_execution::types::{Address, ExecutionError, TransactionReceipt};
use citrate_execution::{Executor, StateDB};
use common::{bind_institution_key, bind_operator, clear_owner, rotate, seal, unbind, V2};
use primitive_types::U256;

static LOCK: Mutex<()> = Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct Uninstall;
impl Drop for Uninstall {
    fn drop(&mut self) {
        set_tok1b_emission_rule(None);
    }
}

const POOL: [u8; 20] = [0xE1; 20];
const BETA_START: u64 = 1_700_000_000;
/// The proposer key of the selected parent in every test here.
const KEY: [u8; 32] = [0x50; 32];
const TOKEN: u64 = 42;
/// Producer PQAccount stand-ins: code whose receive() records the value (slot0 += value).
const OWNER: [u8; 20] = [0xAC; 20];
const OTHER: [u8; 20] = [0xAD; 20];
/// An account without code.
const EOA: [u8; 20] = [0xAB; 20];

/// One hour between accepting blocks: the owner stays far below its INV-E9 beta cap through
/// every test here (at monthly steps it reaches the cap within a few blocks, after which a
/// "not paid" assertion proves nothing).
const STEP: u64 = 3_600;

fn beta_cap() -> u128 {
    citrate_economics::tok1b_split::identity_cap(
        citrate_economics::tok1b_split::beta_pool().expect("beta pool"),
    )
    .expect("cap")
}

#[allow(dead_code)]
fn month() -> u64 {
    u64::try_from(g::UNITS_SECONDS_PER_MONTH).expect("month fits u64")
}

fn allocation() -> u128 {
    g::ALLOCATION
        .iter()
        .find(|(id, _, _)| *id == "EMISSION_POOL")
        .map(|(_, _, v)| *v)
        .expect("EMISSION_POOL bucket")
}

fn profile() -> Tok1bEmissionProfile {
    Tok1bEmissionProfile {
        emission_pool_holder: POOL,
        beta_start_secs: BETA_START,
        mainnet_t0_secs: None,
        clock_window: u32::try_from(g::EMISSION_CLOCK_MEDIAN_WINDOW).expect("window fits"),
        validator_registry_v2: V2,
    }
}

fn install() {
    let rule: Arc<dyn Tok1bEmissionRule> =
        Arc::new(Tok1bRule::from_profile(&profile()).expect("valid TOK1B profile"));
    set_tok1b_emission_rule(Some(rule));
}

/// Block 0: the pool holds its bucket, the registry is sealed, the stand-ins have code.
fn genesis() -> Executor {
    let e = Executor::new(Arc::new(StateDB::new()));
    e.set_balance(&Address(POOL), U256::from(allocation()));
    let recorder = vec![0x34, 0x60, 0x00, 0x54, 0x01, 0x60, 0x00, 0x55, 0x00];
    e.set_code(&Address(OWNER), recorder.clone());
    e.set_code(&Address(OTHER), recorder);
    seal(&e);
    e
}

fn block(tag: u8, height: u64, ts_secs: u64, coinbase: [u8; 20], proposer: [u8; 32]) -> Block {
    let mut b = BlockBuilder::new()
        .hash(Hash::new([tag; 32]))
        .height(height)
        .timestamp(ts_secs)
        .coinbase(coinbase)
        .proposer(PublicKey::new(proposer))
        .transactions(Vec::new())
        .build_unhashed();
    b.header.gas_limit = ACCEPT_GAS_LIMIT;
    b
}

fn legacy_emission(
    _h: u64,
    _t: &[Transaction],
    _r: &[TransactionReceipt],
) -> Result<Emission, ExecutionError> {
    Ok(Emission {
        validator: U256::from(1_000u64),
        treasury: Address([0x11; 20]),
        treasury_amount: U256::from(250u64),
    })
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    struct Unpark(std::thread::Thread);
    impl std::task::Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = std::task::Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = std::task::Context::from_waker(&waker);
    let mut f = std::pin::pin!(f);
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::park();
    }
}

/// Settle accepting block C at `height` whose selected parent (the one blue recipient) was
/// proposed by `KEY` with `coinbase` and carries `txs`.
fn settle(
    e: &Executor,
    height: u64,
    coinbase: [u8; 20],
    txs: Vec<Transaction>,
) -> Result<(), ExecutionError> {
    let ts_secs = BETA_START + height * STEP;
    let mut sp = block(
        0x50,
        height.saturating_sub(1).max(1),
        ts_secs,
        coinbase,
        KEY,
    );
    sp.transactions = txs;
    let c = block(0x60, height, ts_secs, [0x77; 20], [0x60; 32]);
    let members = [AcceptedBlock {
        block: &sp,
        color: InclusionColor::SelectedParent,
    }];
    block_on(e.execute_mergeset(&c.header, &members, &legacy_emission, Default::default()))
        .map(|_| ())
}

/// The emission clock is the median of the last `window` accepting-block timestamps (all at
/// the beta start before the first block), so it moves, and something is released, only once
/// more than half the window holds newer timestamps. Settle heights `from..=to`.
fn settle_range(e: &Executor, from: u64, to: u64, coinbase: [u8; 20]) {
    for h in from..=to {
        settle(e, h, coinbase, vec![]).expect("not a block rejection");
    }
}

/// Past the first half window: releases have started.
const WARM: u64 = 8;

fn slot_value(e: &Executor, n: u64) -> u128 {
    e.state_db()
        .get_storage(&Address(POOL), &ts::slot_key(n))
        .and_then(|b| ts::unword(&b))
        .unwrap_or(0)
}

fn balance(e: &Executor, a: [u8; 20]) -> u128 {
    e.get_balance(&Address(a)).as_u128()
}

fn beta_received(e: &Executor, a: [u8; 20]) -> u128 {
    e.state_db()
        .get_storage(&Address(POOL), &ts::beta_received_key(&Address(a)))
        .and_then(|b| ts::unword(&b))
        .unwrap_or(0)
}

/// Nothing was paid to anyone, the pool was not debited, and the released consensus share
/// was kept as forfeited (non-vacuous: something was released).
fn assert_unpaid(e: &Executor, what: &str) {
    for a in [OWNER, OTHER, EOA] {
        assert_eq!(balance(e, a), 0, "{what}: {a:?} was paid");
        assert_eq!(beta_received(e, a), 0, "{what}: beta counted for {a:?}");
    }
    assert_eq!(
        balance(e, POOL),
        allocation(),
        "{what}: the pool was debited"
    );
    assert_eq!(slot_value(e, slot::PAID_OUT), 0, "{what}: paid out");
    assert!(
        slot_value(e, slot::FORFEITED) > 0,
        "{what}: the share was released and kept as forfeited"
    );
}

/// The operator owner named as the coinbase is paid, and its beta is counted under its own
/// address (the INV-E9 identity).
#[test]
fn the_operator_owner_is_paid_and_is_the_capped_identity() {
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    bind_operator(&e, KEY, TOKEN, OWNER);
    settle_range(&e, 1, WARM, OWNER);
    let paid = balance(&e, OWNER);
    assert!(paid > 0, "the operator owner was paid");
    assert_eq!(slot_value(&e, slot::PAID_OUT), paid);
    assert_eq!(
        balance(&e, POOL),
        allocation() - paid,
        "debited, never minted"
    );
    assert_eq!(
        beta_received(&e, OWNER),
        paid,
        "all beta before T0, counted for the owner"
    );
}

#[test]
fn a_proposer_without_a_v2_key_is_not_paid() {
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    settle_range(&e, 1, WARM, OWNER);
    assert_unpaid(&e, "unknown key");
}

#[test]
fn an_institution_group_key_is_not_paid() {
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    bind_institution_key(&e, KEY);
    settle_range(&e, 1, WARM, OWNER);
    assert_unpaid(&e, "institution key");
}

#[test]
fn a_key_set_that_is_not_live_is_not_paid() {
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    bind_operator(&e, KEY, TOKEN, OWNER);
    unbind(&e, TOKEN);
    settle_range(&e, 1, WARM, OWNER);
    assert_unpaid(&e, "unbound key set");
}

#[test]
fn a_rotated_out_key_is_not_paid() {
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    bind_operator(&e, KEY, TOKEN, OWNER);
    rotate(&e, TOKEN, [0x51; 32]);
    settle_range(&e, 1, WARM, OWNER);
    assert_unpaid(&e, "rotated key");
}

#[test]
fn a_token_without_an_owner_is_not_paid() {
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    bind_operator(&e, KEY, TOKEN, OWNER);
    clear_owner(&e, TOKEN);
    settle_range(&e, 1, WARM, OWNER);
    assert_unpaid(&e, "no owner");
}

#[test]
fn an_owner_without_code_is_not_paid() {
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    bind_operator(&e, KEY, TOKEN, EOA);
    settle_range(&e, 1, WARM, EOA);
    assert_unpaid(&e, "codeless owner");
}

/// A producer cannot redirect its share: a coinbase other than the operator owner (even an
/// account with code) is not paid, and the owner is not paid either.
#[test]
fn a_coinbase_other_than_the_operator_owner_is_not_paid() {
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    bind_operator(&e, KEY, TOKEN, OWNER);
    settle_range(&e, 1, WARM, OTHER);
    assert_unpaid(&e, "coinbase != owner");
}

#[test]
fn an_unsealed_registry_pays_no_one() {
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    bind_operator(&e, KEY, TOKEN, OWNER);
    common::unseal(&e);
    settle_range(&e, 1, WARM, OWNER);
    assert_unpaid(&e, "unsealed registry");
}

/// A funded sender's call into the registry address, whose stand-in code writes `code`'s
/// store: the accepting block's own transaction changes the registry state.
fn registry_call(code: Vec<u8>, e: &Executor) -> Transaction {
    e.set_code(&Address(V2), code);
    let sender = PublicKey::new([0x21; 32]);
    e.set_balance(
        &citrate_execution::address_utils::normalize_address(&sender),
        U256::from(1_000_000_000_000_000_000u128),
    );
    let mut to = [0u8; 32];
    to[..20].copy_from_slice(&V2);
    Transaction {
        hash: Hash::new([0xF1; 32]),
        nonce: 0,
        from: sender,
        to: Some(PublicKey::new(to)),
        value: 0,
        gas_limit: 100_000,
        gas_price: 1_000_000_000,
        data: vec![0xAA],
        signature: Signature::new([1; 64]),
        chain_id: Some(40204),
        ecdsa_verified: true,
        ..Default::default()
    }
}

/// Read at the parent: a transaction in the accepting block that unseals the registry does
/// not stop that block's payout (the payee was fixed before any transaction ran) ...
#[test]
fn the_payee_is_read_at_the_parent_state_unseal_in_block() {
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    bind_operator(&e, KEY, TOKEN, OWNER);
    // isSealed := 0 (PUSH1 0 PUSH1 3 SSTORE STOP).
    settle_range(&e, 1, WARM, OWNER);
    let before = balance(&e, OWNER);
    assert!(before > 0, "releases have started (non-vacuous)");
    let tx = registry_call(vec![0x60, 0x00, 0x60, 0x03, 0x55, 0x00], &e);
    settle(&e, WARM + 1, OWNER, vec![tx]).expect("settles");
    let sealed = e
        .state_db()
        .get_storage(&Address(V2), &ts::v2_layout::slot_word(3))
        .unwrap_or_default();
    assert!(
        sealed.iter().all(|b| *b == 0),
        "the transaction ran and unsealed"
    );
    assert!(
        balance(&e, OWNER) > before,
        "paid in the unsealing block: resolved at the parent state"
    );
    let after = balance(&e, OWNER);
    assert!(
        after < beta_cap(),
        "still below the beta cap: the next block would pay"
    );
    let forfeited = slot_value(&e, slot::FORFEITED);
    settle(&e, WARM + 2, OWNER, vec![]).expect("settles");
    assert_eq!(
        balance(&e, OWNER),
        after,
        "unsealed from then on: no payout"
    );
    assert!(
        slot_value(&e, slot::FORFEITED) > forfeited,
        "the next block's share was released and forfeited, not capped away"
    );
}

/// ... and one that seals it does not pay in that block, only from the next.
#[test]
fn the_payee_is_read_at_the_parent_state_seal_in_block() {
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    bind_operator(&e, KEY, TOKEN, OWNER);
    common::unseal(&e);
    // isSealed := 1 at byte offset 20 (PUSH21 0x01<<160 PUSH1 3 SSTORE STOP).
    let mut code = vec![0x74, 0x01];
    code.extend_from_slice(&[0u8; 20]);
    code.extend_from_slice(&[0x60, 0x03, 0x55, 0x00]);
    settle_range(&e, 1, WARM, OWNER);
    assert_eq!(balance(&e, OWNER), 0, "unsealed: never paid");
    assert!(
        slot_value(&e, slot::FORFEITED) > 0,
        "releases have started (non-vacuous)"
    );
    let tx = registry_call(code, &e);
    settle(&e, WARM + 1, OWNER, vec![tx]).expect("settles");
    assert_eq!(
        balance(&e, OWNER),
        0,
        "not paid: the parent registry was unsealed"
    );
    settle(&e, WARM + 2, OWNER, vec![]).expect("settles");
    assert!(
        balance(&e, OWNER) > 0,
        "paid once the parent state is sealed"
    );
}

/// The policy cannot be left off: a TOK1B profile without a registry is refused (the node
/// does not start), and the rule carries the profile's registry.
#[test]
fn a_profile_without_a_registry_is_refused_and_the_rule_carries_it() {
    let mut p = profile();
    p.validator_registry_v2 = [0u8; 20];
    assert_eq!(p.validate(), Err(ProfileError::ZeroValidatorRegistry));
    assert!(Tok1bRule::from_profile(&p).is_err());
    let rule = Tok1bRule::from_profile(&profile()).expect("valid");
    assert_eq!(Tok1bEmissionRule::validator_registry(&rule), Address(V2));
    assert!(profile()
        .render()
        .contains(&format!("validator_registry_v2=0x{}", hex::encode(V2))));
}

/// Lead decision 2026-12-10 (REVIEWER-C2): the payee must hold a LIVE operator token at the
/// parent state (MemberSBTv2 isLive: Active and attested at the paying block's time).
#[test]
fn a_suspended_or_lapsed_operator_token_is_not_paid() {
    for status in [0u8, 2, 3] {
        let _l = lock();
        let _u = Uninstall;
        install();
        let e = genesis();
        bind_operator(&e, KEY, TOKEN, OWNER);
        common::set_status(&e, TOKEN, status);
        settle_range(&e, 1, WARM, OWNER);
        assert_unpaid(&e, &format!("status {status}"));
    }
}

#[test]
fn an_expired_attestation_is_not_paid_from_its_expiry() {
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    bind_operator(&e, KEY, TOKEN, OWNER);
    // Attested until the timestamp of block WARM + 1: paid through WARM, not from WARM + 1
    // (isLive is `now < attestedUntil`).
    common::set_attested_until(&e, TOKEN, BETA_START + (WARM + 1) * STEP);
    settle_range(&e, 1, WARM, OWNER);
    let paid = balance(&e, OWNER);
    assert!(paid > 0, "paid while attested");
    let forfeited = slot_value(&e, slot::FORFEITED);
    settle_range(&e, WARM + 1, WARM + 3, OWNER);
    assert_eq!(
        balance(&e, OWNER),
        paid,
        "not paid once the attestation expired"
    );
    assert!(
        slot_value(&e, slot::FORFEITED) > forfeited,
        "the share stayed in the pool"
    );
}

#[test]
fn a_token_with_no_attestation_is_not_paid() {
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    bind_operator(&e, KEY, TOKEN, OWNER);
    let base = ts::v2_layout::sbt_until_slot(&ts::v2_layout::slot_word(TOKEN));
    e.state_db()
        .set_storage(Address(common::SBT), base.to_vec(), vec![0u8; 32]);
    settle_range(&e, 1, WARM, OWNER);
    assert_unpaid(&e, "no attestation checkpoint");
}

/// Lead decision 2026-12-10: the owner-has-code check reads the PARENT state too. An owner
/// address that only gets code inside the paying block (CREATE by a transaction in it) is
/// not paid in that block; from the next block it is.
#[test]
fn an_owner_given_code_inside_the_block_is_not_paid_in_that_block() {
    use sha3::{Digest, Keccak256};
    let _l = lock();
    let _u = Uninstall;
    install();
    let e = genesis();
    let sender = PublicKey::new([0x22; 32]);
    let from = citrate_execution::address_utils::normalize_address(&sender);
    e.set_balance(&from, U256::from(1_000_000_000_000_000_000u128));
    // CREATE address of (sender, nonce 0): keccak256(rlp([sender, 0]))[12..].
    let mut rlp = vec![0xd6, 0x94];
    rlp.extend_from_slice(&from.0);
    rlp.push(0x80);
    let h = Keccak256::digest(&rlp);
    let mut created = [0u8; 20];
    created.copy_from_slice(&h[12..]);
    bind_operator(&e, KEY, TOKEN, created);
    settle_range(&e, 1, WARM, created);
    assert_eq!(balance(&e, created), 0, "no code: never paid");
    // Init code returning the recorder runtime (slot0 += msg.value).
    let runtime = [0x34u8, 0x60, 0x00, 0x54, 0x01, 0x60, 0x00, 0x55, 0x00];
    let mut init = vec![
        0x60, 0x09, 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60, 0x09, 0x60, 0x00, 0xf3,
    ];
    init.extend_from_slice(&runtime);
    let deploy = Transaction {
        hash: Hash::new([0xF2; 32]),
        nonce: 0,
        from: sender,
        to: None,
        value: 0,
        gas_limit: 1_000_000,
        gas_price: 1_000_000_000,
        data: init,
        signature: Signature::new([1; 64]),
        chain_id: Some(40204),
        ecdsa_verified: true,
        ..Default::default()
    };
    let forfeited = slot_value(&e, slot::FORFEITED);
    settle(&e, WARM + 1, created, vec![deploy]).expect("settles");
    assert!(
        e.get_code_hash(&Address(created)) != citrate_consensus::types::Hash::default(),
        "the transaction deployed code at the owner address"
    );
    assert_eq!(
        balance(&e, created),
        0,
        "not paid: no code at the parent state"
    );
    assert!(
        slot_value(&e, slot::FORFEITED) > forfeited,
        "the share stayed in the pool"
    );
    settle(&e, WARM + 2, created, vec![]).expect("settles");
    assert!(balance(&e, created) > 0, "paid from the next block");
}
