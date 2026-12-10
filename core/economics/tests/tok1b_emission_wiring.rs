// citrate/core/economics/tests/tok1b_emission_wiring.rs
//
// TOK1B ECON-S1 E1-1 part 2 and E1-2: the emission rule wired into the executor's settlement
// (`Executor::execute_mergeset`, the one path the producer and every applier run), on the
// real executor with the real rule built from a TOK1B emission profile.
//
//   * emission is debited from the EMISSION_POOL holder, never minted (INV-S1);
//   * only the consensus share leaves the pool; the participation share stays in it
//     (owner 2026-11-30 05:20Z, Q16);
//   * payout rule: a reward to an account with code runs its code (the contract records
//     it) or, if the contract refuses, stays in the pool; it is never stranded; an account
//     without code is never paid (owner R6.9) and its share stays in the pool;
//   * E1-2: a block that would raise the tracked supply above the cap, or push pool outflow
//     above the EMISSION_POOL allocation, is rejected;
//   * the rule refuses a profile whose window is not the generated one or whose T0 is
//     before the minimum beta;
//   * with no rule installed (r1005..r1007) settlement is the legacy one, unchanged.
//
// The installed rule is process-wide, so every test here holds `LOCK`.

mod common;

use std::sync::{Arc, Mutex};

use citrate_consensus::acceptance::{InclusionColor, ACCEPT_GAS_LIMIT};
use citrate_consensus::hardening::{R1006_GENESIS, R1007_GENESIS};
use citrate_consensus::tok1b_profile::Tok1bEmissionProfile;
use citrate_consensus::types::{Block, BlockBuilder, Hash, PublicKey, Transaction};
use citrate_economics::generated as g;
use citrate_economics::tok1b_emission::{init_for_genesis, RuleError, Tok1bRule};
use citrate_execution::acceptance::AcceptedBlock;
use citrate_execution::executor::Emission;
use citrate_execution::tok1b_settlement::{
    self as ts, set_tok1b_emission_rule, slot, tok1b_emission_rule, Tok1bEmissionRule,
};
use citrate_execution::types::{Address, ExecutionError, TransactionReceipt};
use citrate_execution::{Executor, StateDB};
use primitive_types::U256;

static LOCK: Mutex<()> = Mutex::new(());

/// The test lock; a test that failed while holding it does not fail the others.
fn lock() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

const POOL: [u8; 20] = [0xE1; 20];
const BETA_START: u64 = 1_700_000_000;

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
        validator_registry_v2: common::V2,
    }
}

fn install() -> Arc<dyn Tok1bEmissionRule> {
    install_with(profile())
}

fn install_with(p: Tok1bEmissionProfile) -> Arc<dyn Tok1bEmissionRule> {
    let rule: Arc<dyn Tok1bEmissionRule> =
        Arc::new(Tok1bRule::from_profile(&p).expect("valid TOK1B profile"));
    set_tok1b_emission_rule(Some(rule.clone()));
    rule
}

struct Uninstall;
impl Drop for Uninstall {
    fn drop(&mut self) {
        set_tok1b_emission_rule(None);
    }
}

fn block(tag: u8, height: u64, ts_secs: u64, coinbase: [u8; 20]) -> Block {
    let mut b = BlockBuilder::new()
        .hash(Hash::new([tag; 32]))
        .height(height)
        .timestamp(ts_secs)
        .coinbase(coinbase)
        .proposer(PublicKey::new([tag; 32]))
        .transactions(Vec::new())
        .build_unhashed();
    b.header.gas_limit = ACCEPT_GAS_LIMIT;
    b
}

/// A legacy emission function: a fixed validator credit and treasury credit.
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

fn pool_executor() -> Executor {
    let e = payee_executor();
    e.set_balance(&Address(POOL), U256::from(allocation()));
    e
}

/// Drive a future to completion on this thread (the settlement path awaits no I/O and no
/// timer; this crate has no async runtime among its dependencies).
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

/// Settle one accepting block C at `height` with timestamp `ts_secs`, whose selected parent
/// (the one blue recipient) has `coinbase`.
fn settle(
    e: &Executor,
    height: u64,
    ts_secs: u64,
    coinbase: [u8; 20],
) -> Result<(), ExecutionError> {
    // D1: the selected parent's proposer key is bound to `coinbase` as its operator owner.
    common::bind_operator(e, [0x50; 32], 0x50, coinbase);
    let sp = block(0x50, height.saturating_sub(1).max(1), ts_secs, coinbase);
    let c = block(0x60, height, ts_secs, [0x77; 20]);
    let members = [AcceptedBlock {
        block: &sp,
        color: InclusionColor::SelectedParent,
    }];
    block_on(e.execute_mergeset(&c.header, &members, &legacy_emission, Default::default()))
        .map(|_| ())
}

fn slot_value(e: &Executor, n: u64) -> Option<u128> {
    e.state_db()
        .get_storage(&Address(POOL), &ts::slot_key(n))
        .and_then(|b| ts::unword(&b))
}

/// Released but kept in the pool: the participation reserve plus the forfeited total.
fn retained(e: &Executor) -> u128 {
    slot_value(e, slot::PARTICIPATION_RESERVED).unwrap_or(0)
        + slot_value(e, slot::FORFEITED).unwrap_or(0)
}

fn balance(e: &Executor, a: [u8; 20]) -> u128 {
    e.get_balance(&Address(a)).as_u128()
}

/// An account without code: credited by the legacy settlement only. On the TOK1B path it may
/// not hold SALT (owner R6.9) and is never paid.
const EOA: [u8; 20] = [0xAB; 20];
/// The coinbase the TOK1B tests pay: an account with code whose `receive()` accepts and
/// records the value (slot0 += msg.value), as a producer PQAccount does.
const PAYEE: [u8; 20] = [0xAC; 20];

/// A fresh executor with the payee's code deployed.
fn payee_executor() -> Executor {
    let e = Executor::new(Arc::new(StateDB::new()));
    e.set_code(
        &Address(PAYEE),
        vec![0x34, 0x60, 0x00, 0x54, 0x01, 0x60, 0x00, 0x55, 0x00],
    );
    common::seal(&e);
    e
}

/// Owner R6.9 (lead decision 2026-12-09): with the rule installed, a coinbase without code is
/// never paid and the pool is never debited for it; its share is forfeited.
#[test]
fn a_codeless_coinbase_is_never_paid_and_the_pool_keeps_the_share() {
    let _l = lock();
    let _u = Uninstall;
    let _rule = install();
    let e = pool_executor();
    for i in 1..=6u64 {
        settle(&e, i, BETA_START + 2 * month(), EOA).expect("TOK1B settlement");
    }
    assert_eq!(balance(&e, EOA), 0);
    assert_eq!(balance(&e, POOL), allocation());
    assert_eq!(slot_value(&e, slot::PAID_OUT), Some(0));
    let forfeited = slot_value(&e, slot::FORFEITED).expect("forfeited written");
    let reserve = slot_value(&e, slot::PARTICIPATION_RESERVED).expect("reserve written");
    assert!(forfeited > 0 && reserve > 0);
}

#[test]
fn no_rule_on_r1005_r1007_and_the_legacy_settlement_is_unchanged() {
    let _l = lock();
    let _u = Uninstall;
    for genesis in [Some(&R1006_GENESIS), Some(&R1007_GENESIS), None] {
        assert_eq!(init_for_genesis(40204, genesis), Ok(false));
        assert!(tok1b_emission_rule().is_none());
    }
    // Legacy: the coinbase and the treasury placeholder are credited by the emission
    // function (a mint), and the pool account is untouched.
    let e = pool_executor();
    settle(&e, 5, BETA_START + month(), EOA).expect("legacy settlement");
    assert_eq!(balance(&e, EOA), 1_000);
    assert_eq!(balance(&e, [0x11; 20]), 250);
    assert_eq!(balance(&e, POOL), allocation());
    assert_eq!(slot_value(&e, slot::CLOCK), None);
}

#[test]
fn emission_is_debited_from_the_pool_and_never_minted() {
    let _l = lock();
    let _u = Uninstall;
    let rule = install();
    let e = pool_executor();
    // Eleven blocks one month apart: the median clock moves, the pool pays.
    let mut total_out: u128 = 0;
    for i in 1..=11u64 {
        settle(&e, i, BETA_START + i * month(), PAYEE).expect("TOK1B settlement");
        let pool = balance(&e, POOL);
        let got = balance(&e, PAYEE);
        // Conservation: every grain the recipient holds left the pool.
        assert_eq!(pool + got, allocation(), "block {i}: nothing minted");
        total_out = got;
    }
    assert!(total_out > 0, "the median clock advanced and the pool paid");
    // No treasury skim and no legacy credit.
    assert_eq!(balance(&e, [0x11; 20]), 0);
    assert_eq!(slot_value(&e, slot::PAID_OUT), Some(total_out));
    assert_eq!(
        slot_value(&e, slot::TRACKED_SUPPLY),
        Some(rule.supply_cap())
    );
}

#[test]
fn the_participation_share_stays_in_the_pool() {
    let _l = lock();
    let _u = Uninstall;
    let _rule = install();
    let e = pool_executor();
    // Window 11 starts full of beta-start stamps: six blocks move the median. One day of
    // beta keeps the consensus share below the INV-E9 per-identity cap (tested apart in
    // tok1b_supply_cap.rs), so this test sees the split alone.
    for i in 1..=6u64 {
        settle(&e, i, BETA_START + 86_400, PAYEE).expect("TOK1B settlement");
    }
    let paid = balance(&e, PAYEE);
    let reserve = slot_value(&e, slot::PARTICIPATION_RESERVED).expect("reserve written");
    // An eligible account with accepting code, below its beta cap, is paid in full:
    // nothing is forfeited.
    assert_eq!(slot_value(&e, slot::FORFEITED), Some(0));
    let retained = reserve;
    let released = paid + retained;
    assert!(released > 0);
    // Consensus share = floor(released x bps / 10,000) per block, so paid <= 60% and the
    // remainder (40% plus rounding) is retained in the pool.
    assert!(paid * 10_000 <= released * g::EMISSION_CONSENSUS_SHARE_BPS);
    assert!(retained * 10_000 >= released * (10_000 - g::EMISSION_CONSENSUS_SHARE_BPS));
    assert_eq!(balance(&e, POOL), allocation() - paid);
}

/// TOK-REV-7 on chain#537: the retained participation share must not re-enter the balance
/// the schedule is limited by. A small pool run to exhaustion pays consensus at most its
/// share of everything released, and the retained total is the rest, still in the pool.
#[test]
fn at_exhaustion_the_retained_share_is_never_released_again() {
    let _l = lock();
    let _u = Uninstall;
    let _rule = install();
    let e = payee_executor();
    let small: u128 = 1_000_000_000_000_000_000_000; // far below one month of beta release
    e.set_balance(&Address(POOL), U256::from(small));
    for i in 1..=24u64 {
        settle(&e, i, BETA_START + i * month(), PAYEE).expect("TOK1B settlement");
    }
    let paid = balance(&e, PAYEE);
    let retained = retained(&e);
    assert_eq!(
        paid + retained,
        small,
        "the whole pool was released exactly once"
    );
    assert!(paid * 10_000 <= small * g::EMISSION_CONSENSUS_SHARE_BPS);
    assert_eq!(
        balance(&e, POOL),
        retained,
        "the retained share is still in the pool"
    );
    // Further blocks release nothing more: the available balance is pool - retained = 0.
    settle(&e, 25, BETA_START + 30 * month(), PAYEE).expect("TOK1B settlement");
    assert_eq!(balance(&e, PAYEE), paid);
}

/// A value sent into the pool never raises the release past the EMISSION_POOL allocation:
/// at exhaustion everything released equals the allocation exactly, the deposit stays in the
/// pool, and later blocks settle without paying (none is rejected).
#[test]
fn a_deposit_into_the_pool_never_raises_the_release_past_the_allocation() {
    let _l = lock();
    let _u = Uninstall;
    let min = u64::try_from(g::BETA_DURATION_MIN_MONTHS).expect("fits");
    let mut p = profile();
    p.mainnet_t0_secs = Some(BETA_START + min * month());
    let _rule = install_with(p);
    let e = payee_executor();
    let deposit: u128 = 7_000_000_000_000_000_000_000_000;
    e.set_balance(&Address(POOL), U256::from(allocation() + deposit));
    // Ten thousand years on: the schedule owes more than the whole allocation.
    let far = BETA_START + 120_000 * month();
    for i in 1..=8u64 {
        settle(&e, i, far, PAYEE).expect("settles at exhaustion");
    }
    let paid = balance(&e, PAYEE);
    assert_eq!(slot_value(&e, slot::PAID_OUT), Some(paid));
    assert_eq!(
        paid + retained(&e),
        allocation(),
        "released == allocation exactly"
    );
    assert!(paid * 10_000 <= allocation() * g::EMISSION_CONSENSUS_SHARE_BPS);
    assert_eq!(balance(&e, POOL), allocation() + deposit - paid);
    settle(&e, 9, far + month(), PAYEE).expect("no block is rejected after exhaustion");
    assert_eq!(balance(&e, PAYEE), paid);
}

#[test]
fn a_reward_to_a_code_account_runs_its_code_and_is_not_stranded() {
    let _l = lock();
    let _u = Uninstall;
    let _rule = install();
    let e = pool_executor();
    // receive(): slot0 += msg.value  (CALLVALUE PUSH1 0 SLOAD ADD PUSH1 0 SSTORE STOP)
    let recorder = [0xC1; 20];
    e.set_code(
        &Address(recorder),
        vec![0x34, 0x60, 0x00, 0x54, 0x01, 0x60, 0x00, 0x55, 0x00],
    );
    for i in 1..=6u64 {
        settle(&e, i, BETA_START + 2 * month(), recorder).expect("TOK1B settlement");
    }
    let held = balance(&e, recorder);
    assert!(held > 0, "the contract was paid");
    // The contract's own accounting saw every grain it holds.
    let recorded = e
        .state_db()
        .get_storage(&Address(recorder), &[0u8; 32])
        .map(|b| U256::from_big_endian(&b).as_u128());
    assert_eq!(
        recorded,
        Some(held),
        "a balance write would leave the contract's record at zero (stranded)"
    );
    assert_eq!(balance(&e, POOL) + held, allocation());
}

#[test]
fn a_code_account_that_refuses_leaves_the_reward_in_the_pool() {
    let _l = lock();
    let _u = Uninstall;
    let _rule = install();
    let e = pool_executor();
    // receive() reverts: revert(0, 0)
    let refuser = [0xC2; 20];
    e.set_code(&Address(refuser), vec![0x60, 0x00, 0x60, 0x00, 0xfd]);
    for i in 1..=6u64 {
        settle(&e, i, BETA_START + 2 * month(), refuser).expect("TOK1B settlement");
    }
    assert_eq!(balance(&e, refuser), 0, "never credited past its code");
    assert_eq!(
        balance(&e, POOL),
        allocation(),
        "the share stayed in the pool"
    );
    // The refused consensus share is forfeited; the participation share is reserved apart.
    let forfeited = slot_value(&e, slot::FORFEITED).expect("forfeited written");
    let reserve = slot_value(&e, slot::PARTICIPATION_RESERVED).expect("reserve written");
    assert!(forfeited > 0 && reserve > 0);
    let released = forfeited + reserve;
    assert!(forfeited * 10_000 <= released * g::EMISSION_CONSENSUS_SHARE_BPS);
    // A reserved precompile address is never paid either.
    let mut pre = [0u8; 20];
    pre[19] = 0x01;
    settle(&e, 7, BETA_START + 3 * month(), pre).expect("TOK1B settlement");
    assert_eq!(balance(&e, pre), 0);
}

#[test]
fn a_block_over_the_supply_cap_is_rejected_and_outflow_stops_at_the_allocation() {
    let _l = lock();
    let _u = Uninstall;
    let rule = install();
    // Tracked supply already above the cap: the block is rejected.
    let e = pool_executor();
    let over = rule.supply_cap() + 1;
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&over.to_be_bytes());
    let mut k = [0u8; 32];
    k[24..].copy_from_slice(&slot::TRACKED_SUPPLY.to_be_bytes());
    e.set_genesis_storage(&Address(POOL), k, w);
    let err = settle(&e, 1, BETA_START + month(), PAYEE).expect_err("supply above the cap");
    assert!(format!("{err:?}").contains("cap"), "{err:?}");

    // Cumulative outflow at the allocation: blocks still settle (a value sent into the pool
    // must not halt the chain), and nothing more is paid out.
    let e = pool_executor();
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&allocation().to_be_bytes());
    let mut k = [0u8; 32];
    k[24..].copy_from_slice(&slot::PAID_OUT.to_be_bytes());
    e.set_genesis_storage(&Address(POOL), k, w);
    for i in 1..=6u64 {
        settle(&e, i, BETA_START + 2 * month(), PAYEE).expect("settles, pays nothing");
    }
    assert_eq!(balance(&e, PAYEE), 0);
    assert_eq!(slot_value(&e, slot::PAID_OUT), Some(allocation()));

    // A pool holder with code is refused.
    let e = pool_executor();
    e.set_code(&Address(POOL), vec![0x00]);
    settle(&e, 1, BETA_START + month(), PAYEE).expect_err("pool holder with code");
}

#[test]
fn the_clock_never_goes_back() {
    let _l = lock();
    let _u = Uninstall;
    let _rule = install();
    let e = pool_executor();
    for i in 1..=6u64 {
        settle(&e, i, BETA_START + 3 * month(), PAYEE).expect("settle");
    }
    let c1 = slot_value(&e, slot::CLOCK).expect("clock");
    assert!(c1 > u128::from(BETA_START));
    let paid = balance(&e, PAYEE);
    // Producers stamp earlier times: the median may fall, the clock does not, nothing pays.
    for i in 7..=12u64 {
        settle(&e, i, BETA_START + month(), PAYEE).expect("settle");
    }
    assert_eq!(slot_value(&e, slot::CLOCK), Some(c1));
    assert_eq!(balance(&e, PAYEE), paid);
}

#[test]
fn the_rule_refuses_a_window_other_than_the_generated_one_and_an_early_t0() {
    let mut p = profile();
    p.clock_window = 3;
    assert!(matches!(
        Tok1bRule::from_profile(&p),
        Err(RuleError::WindowNotGenerated { profile: 3, .. })
    ));
    let mut p = profile();
    p.mainnet_t0_secs = Some(BETA_START + month());
    assert!(matches!(
        Tok1bRule::from_profile(&p),
        Err(RuleError::T0BeforeMinimumBeta { .. })
    ));
    let mut p = profile();
    let min = u64::try_from(g::BETA_DURATION_MIN_MONTHS).expect("fits");
    p.mainnet_t0_secs = Some(BETA_START + min * month());
    assert!(Tok1bRule::from_profile(&p).is_ok());
    let rule = Tok1bRule::from_profile(&profile()).expect("valid");
    assert_eq!(rule.supply_cap(), g::MAX_SUPPLY_GRAINS);
    assert_eq!(rule.pool_allocation(), allocation());
}

/// Every TOK1B emission profile compiled into this release (TOK-GEN-B adds the TOK1B
/// genesis entry) builds a valid rule; an entry the rule refuses fails here, before a node
/// could refuse to start on it.
#[test]
fn every_compiled_profile_builds_a_rule() {
    for (_, _, p) in citrate_consensus::tok1b_profile::TOK1B_EMISSION_PROFILES {
        let r = Tok1bRule::from_profile(p).expect("compiled profile builds the rule");
        assert_ne!(r.pool_holder(), Address([0; 20]));
    }
}
