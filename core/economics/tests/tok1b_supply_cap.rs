// citrate/core/economics/tests/tok1b_supply_cap.rs
//
// Crosswalk X17 (owner round 7 item 10): on the TOK1B genesis block 0 already holds the whole
// 1e27-grain cap, so total supply can NEVER exceed the 1B SALT cap. Emission is debited from
// the keyless EMISSION_POOL holder; no block mints SALT, and no block pays out more than the
// pool holds. These tests run the real executor settlement (`Executor::execute_mergeset`, the
// one path the producer and every applier run) with the real rule built from a TOK1B profile:
//
//   * a property test over many randomly shaped accepting blocks (time steps forward, back
//     and far ahead; one to four blue members; red members; recipients without code, with
//     accepting code, with refusing code, with code that sends the reward back into the pool,
//     a reserved precompile address and the pool holder itself): after EVERY block the sum of
//     all balances is exactly the cap, the tracked supply is the cap, and the pool has
//     released at most its allocation;
//   * a devnet-shaped run of 2,000 blocks two seconds apart (the soak block time);
//   * the pool holder named as a coinbase neither mints nor halts the chain;
//   * a coinbase without code keeps its share in the pool (owner R6.9): no debit, no payout;
//   * a TOK1B genesis with no emission rule installed never falls back to the legacy minting
//     settlement, and a node refuses to start on a TOK1B genesis without an emission profile.
//
// The installed rule and the TOK1B flag are process-wide, so every test here holds `LOCK`.
//
// D1 payee (owner decision 2026-12-10): the payee is the ValidatorRegistryV2 operator owner of
// the proposer's key. `settle_mergeset` binds each member's proposer key to its coinbase in the
// block-0 registry (common::bind_operator) before the block runs, so the coinbase is always the
// operator owner here; tok1b_v2_payee_settlement.rs covers every other case.

mod common;

use std::sync::{Arc, Mutex};

use citrate_consensus::acceptance::{InclusionColor, ACCEPT_GAS_LIMIT};
use citrate_consensus::tok1b_profile::Tok1bEmissionProfile;
use citrate_consensus::types::{Block, BlockBuilder, Hash, PublicKey, Transaction};
use citrate_economics::generated as g;
use citrate_economics::tok1b_emission::{
    check_mainnet_t0_against_clock, resolve_rule, RuleError, Tok1bRule,
};
use citrate_execution::acceptance::AcceptedBlock;
use citrate_execution::executor::Emission;
use citrate_execution::tok1b_settlement::{
    self as ts, set_tok1b_emission_rule, slot, Tok1bEmissionRule,
};
use citrate_execution::types::{Address, ExecutionError, TransactionReceipt};
use citrate_execution::{Executor, StateDB};
use primitive_types::U256;
use proptest::prelude::*;

static LOCK: Mutex<()> = Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Uninstalls the rule and clears the TOK1B flag when a test ends, even on failure.
struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        set_tok1b_emission_rule(None);
        citrate_consensus::tok1b_hardening::publish_for_tests(false);
    }
}

const POOL: [u8; 20] = [0xE1; 20];
/// Every other block-0 bucket, folded into one account: block 0 holds exactly the cap.
const REST: [u8; 20] = [0xB0; 20];
const TREASURY_PLACEHOLDER: [u8; 20] = [0x11; 20];
const ACCEPTING_COINBASE: [u8; 20] = [0x77; 20];
const BETA_START: u64 = 1_700_000_000;

const EOAS: [[u8; 20]; 3] = [[0xA1; 20], [0xA2; 20], [0xA3; 20]];
const RECORDER: [u8; 20] = [0xC1; 20];
const REFUSER: [u8; 20] = [0xC2; 20];
const FORWARDER: [u8; 20] = [0xC3; 20];
/// A second accepting recorder: a second beta identity.
const RECORDER2: [u8; 20] = [0xC4; 20];

fn precompile() -> [u8; 20] {
    let mut p = [0u8; 20];
    p[19] = 0x01;
    p
}

fn month() -> u64 {
    u64::try_from(g::UNITS_SECONDS_PER_MONTH).expect("month fits u64")
}

fn cap() -> u128 {
    g::MAX_SUPPLY_GRAINS
}

fn allocation() -> u128 {
    g::ALLOCATION
        .iter()
        .find(|(id, _, _)| *id == "EMISSION_POOL")
        .map(|(_, _, v)| *v)
        .expect("EMISSION_POOL bucket")
}

fn profile(t0: Option<u64>) -> Tok1bEmissionProfile {
    Tok1bEmissionProfile {
        emission_pool_holder: POOL,
        beta_start_secs: BETA_START,
        mainnet_t0_secs: t0,
        clock_window: u32::try_from(g::EMISSION_CLOCK_MEDIAN_WINDOW).expect("window fits"),
        validator_registry_v2: common::V2,
    }
}

/// The earliest mainnet T0 the rule accepts: the halving schedule runs, so a run far
/// enough ahead exhausts the pool.
fn earliest_t0() -> u64 {
    let min = u64::try_from(g::BETA_DURATION_MIN_MONTHS).expect("fits");
    BETA_START + min * month()
}

fn install(t0: Option<u64>) {
    let rule: Arc<dyn Tok1bEmissionRule> =
        Arc::new(Tok1bRule::from_profile(&profile(t0)).expect("valid TOK1B profile"));
    set_tok1b_emission_rule(Some(rule));
}

/// Block 0 of the TOK1B shape: the pool holds its bucket, everything else the rest of the
/// cap, and the recipients' code is deployed.
fn genesis_executor() -> Executor {
    let e = Executor::new(Arc::new(StateDB::new()));
    e.set_balance(&Address(POOL), U256::from(allocation()));
    e.set_balance(&Address(REST), U256::from(cap() - allocation()));
    // receive(): slot0 += msg.value  (CALLVALUE PUSH1 0 SLOAD ADD PUSH1 0 SSTORE STOP)
    e.set_code(
        &Address(RECORDER),
        vec![0x34, 0x60, 0x00, 0x54, 0x01, 0x60, 0x00, 0x55, 0x00],
    );
    // receive() reverts: revert(0, 0)
    e.set_code(&Address(REFUSER), vec![0x60, 0x00, 0x60, 0x00, 0xfd]);
    // receive(): CALL(gas, POOL, msg.value, 0, 0, 0, 0); STOP: the reward goes back.
    let mut fwd = vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x34, 0x73];
    fwd.extend_from_slice(&POOL);
    fwd.extend_from_slice(&[0x5a, 0xf1, 0x00]);
    e.set_code(&Address(FORWARDER), fwd);
    e.set_code(
        &Address(RECORDER2),
        vec![0x34, 0x60, 0x00, 0x54, 0x01, 0x60, 0x00, 0x55, 0x00],
    );
    common::seal(&e);
    e
}

/// Every account a settlement here can move value to or from.
fn universe() -> Vec<[u8; 20]> {
    let mut v = vec![
        POOL,
        REST,
        TREASURY_PLACEHOLDER,
        ACCEPTING_COINBASE,
        RECORDER,
        REFUSER,
        FORWARDER,
        RECORDER2,
        precompile(),
    ];
    v.extend_from_slice(&EOAS);
    v
}

fn balance(e: &Executor, a: [u8; 20]) -> u128 {
    let b = e.get_balance(&Address(a));
    assert!(b <= U256::from(u128::MAX), "balance above u128");
    b.as_u128()
}

fn total_supply(e: &Executor) -> u128 {
    universe()
        .iter()
        .map(|a| balance(e, *a))
        .fold(0u128, |acc, b| {
            acc.checked_add(b).expect("supply sum fits u128")
        })
}

fn slot_value(e: &Executor, n: u64) -> Option<u128> {
    e.state_db()
        .get_storage(&Address(POOL), &ts::slot_key(n))
        .and_then(|b| ts::unword(&b))
}

/// A legacy emission function (what r1005..r1007 credit): a mint. The TOK1B path never
/// calls it.
fn legacy_emission(
    _h: u64,
    _t: &[Transaction],
    _r: &[TransactionReceipt],
) -> Result<Emission, ExecutionError> {
    Ok(Emission {
        validator: U256::from(1_000_000_000_000_000_000u128),
        treasury: Address(TREASURY_PLACEHOLDER),
        treasury_amount: U256::from(250_000_000_000_000_000u128),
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

fn member_block(tag: u8, height: u64, ts_secs: u64, coinbase: [u8; 20]) -> Block {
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

/// Settle one accepting block C at `height` with timestamp `ts_secs` whose mergeset is the
/// selected parent (blue), further blue members and red members, with these coinbases.
fn settle_mergeset(
    e: &Executor,
    height: u64,
    ts_secs: u64,
    blues: &[[u8; 20]],
    reds: &[[u8; 20]],
) -> Result<(), ExecutionError> {
    let h = height.saturating_sub(1).max(1);
    let mut blocks = Vec::new();
    for (i, cb) in blues.iter().enumerate() {
        let tag = 0x10u8.wrapping_add(u8::try_from(i).unwrap_or(0));
        common::bind_operator(e, [tag; 32], u64::from(tag), *cb);
        blocks.push((member_block(tag, h, ts_secs, *cb), i == 0, false));
    }
    for (i, cb) in reds.iter().enumerate() {
        let tag = 0x30u8.wrapping_add(u8::try_from(i).unwrap_or(0));
        common::bind_operator(e, [tag; 32], u64::from(tag), *cb);
        blocks.push((member_block(tag, h, ts_secs, *cb), false, true));
    }
    let members: Vec<AcceptedBlock<'_>> = blocks
        .iter()
        .map(|(b, sp, red)| AcceptedBlock {
            block: b,
            color: if *sp {
                InclusionColor::SelectedParent
            } else if *red {
                InclusionColor::Red
            } else {
                InclusionColor::Blue
            },
        })
        .collect();
    let c = member_block(0x60, height, ts_secs, ACCEPTING_COINBASE);
    block_on(e.execute_mergeset(&c.header, &members, &legacy_emission, Default::default()))
        .map(|_| ())
}

/// The X17 invariants, checked after every block.
fn check_supply(e: &Executor, at: &str) {
    assert_eq!(
        total_supply(e),
        cap(),
        "{at}: total supply moved off the 1B cap (minted or burned)"
    );
    assert_eq!(
        slot_value(e, slot::TRACKED_SUPPLY).unwrap_or(cap()),
        cap(),
        "{at}: tracked supply bound"
    );
    let paid_out = slot_value(e, slot::PAID_OUT).unwrap_or(0);
    let reserve = slot_value(e, slot::PARTICIPATION_RESERVED).unwrap_or(0);
    let forfeited = slot_value(e, slot::FORFEITED).unwrap_or(0);
    assert!(
        paid_out + reserve + forfeited <= allocation(),
        "{at}: released past the EMISSION_POOL allocation"
    );
    assert!(
        balance(e, POOL) >= reserve + forfeited,
        "{at}: the pool no longer holds what it retained"
    );
    assert_eq!(
        balance(e, TREASURY_PLACEHOLDER),
        0,
        "{at}: a legacy treasury skim"
    );
    assert_eq!(
        balance(e, REST),
        cap() - allocation(),
        "{at}: settlement touched another bucket"
    );
    // Owner R6.9 (lead decision 2026-12-09): an address that may not hold SALT (no code, not
    // an exempt address) is never paid; its share stays in the pool.
    for a in EOAS {
        assert_eq!(balance(e, a), 0, "{at}: a codeless coinbase was paid");
    }
    // INV-E9 (owner round 8, D1): no identity's cumulative beta exceeds 0.5% of the beta pool.
    for a in [RECORDER, RECORDER2, FORWARDER, REFUSER] {
        assert!(
            beta_received(e, a) <= beta_cap(),
            "{at}: identity {a:?} above its beta cap"
        );
    }
}

/// INV-E9: the per-identity cap, 0.5% of the beta pool (generated constants).
fn beta_cap() -> u128 {
    citrate_economics::tok1b_split::identity_cap(
        citrate_economics::tok1b_split::beta_pool().expect("beta pool"),
    )
    .expect("cap")
}

/// The cumulative beta an identity (payee) has received, as the settlement records it.
fn beta_received(e: &Executor, a: [u8; 20]) -> u128 {
    e.state_db()
        .get_storage(&Address(POOL), &ts::beta_received_key(&Address(a)))
        .and_then(|b| ts::unword(&b))
        .unwrap_or(0)
}

/// What an accepting recorder's own code has recorded (slot 0: every grain it received).
fn recorded(e: &Executor, a: [u8; 20]) -> u128 {
    e.state_db()
        .get_storage(&Address(a), &[0u8; 32])
        .map(|b| U256::from_big_endian(&b).as_u128())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Eoa(usize),
    Recorder,
    Recorder2,
    Refuser,
    Forwarder,
    Precompile,
    PoolItself,
}

impl Kind {
    fn address(self) -> [u8; 20] {
        match self {
            Self::Eoa(i) => EOAS[i % EOAS.len()],
            Self::Recorder => RECORDER,
            Self::Recorder2 => RECORDER2,
            Self::Refuser => REFUSER,
            Self::Forwarder => FORWARDER,
            Self::Precompile => precompile(),
            Self::PoolItself => POOL,
        }
    }
}

fn kind() -> impl Strategy<Value = Kind> {
    prop_oneof![
        4 => (0usize..3).prop_map(Kind::Eoa),
        3 => Just(Kind::Recorder),
        2 => Just(Kind::Recorder2),
        1 => Just(Kind::Refuser),
        1 => Just(Kind::Forwarder),
        1 => Just(Kind::Precompile),
        1 => Just(Kind::PoolItself),
    ]
}

/// The producer timestamp step of one accepting block.
#[derive(Debug, Clone, Copy)]
enum Step {
    /// Seconds ahead (the devnet block time and its jitter).
    Seconds(u64),
    /// Up to three months ahead.
    Far(u64),
    /// Back in time (a skewed producer clock).
    Back(u64),
    /// Up to a thousand years ahead (exhaustion when T0 is set).
    Ages(u64),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        6 => (0u64..=6).prop_map(Step::Seconds),
        3 => (1u64..=7_889_400).prop_map(Step::Far),
        2 => (1u64..=2_629_800).prop_map(Step::Back),
        1 => (1u64..=31_557_600_000).prop_map(Step::Ages),
    ]
}

#[derive(Debug, Clone)]
struct AcceptingBlock {
    step: Step,
    blues: Vec<Kind>,
    reds: Vec<Kind>,
}

fn accepting_block() -> impl Strategy<Value = AcceptingBlock> {
    (
        step(),
        prop::collection::vec(kind(), 1..=4),
        prop::collection::vec(kind(), 0..=2),
    )
        .prop_map(|(step, blues, reds)| AcceptingBlock { step, blues, reds })
}

fn run_chain(t0: Option<u64>, chain: &[AcceptingBlock]) {
    install(t0);
    let e = genesis_executor();
    check_supply(&e, "block 0");
    let mut now = BETA_START;
    for (i, b) in chain.iter().enumerate() {
        now = match b.step {
            Step::Seconds(s) | Step::Far(s) | Step::Ages(s) => now.saturating_add(s),
            Step::Back(s) => now.saturating_sub(s).max(BETA_START),
        };
        let height = u64::try_from(i).expect("fits") + 1;
        let blues: Vec<[u8; 20]> = b.blues.iter().map(|k| k.address()).collect();
        let reds: Vec<[u8; 20]> = b.reds.iter().map(|k| k.address()).collect();
        settle_mergeset(&e, height, now, &blues, &reds)
            .unwrap_or_else(|err| panic!("block {height} {b:?} rejected: {err:?}"));
        check_supply(&e, &format!("block {height} {b:?}"));
        if t0.is_none() {
            // Beta only: everything a recorder ever received is beta.
            for a in [RECORDER, RECORDER2] {
                assert!(
                    recorded(&e, a) <= beta_cap(),
                    "block {height}: identity {a:?} received {} > cap {}",
                    recorded(&e, a),
                    beta_cap()
                );
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// X17: over any sequence of accepting blocks, nothing is minted, nothing is released
    /// past the pool's allocation, and total supply stays exactly the cap (beta release
    /// only, no T0).
    #[test]
    fn supply_stays_exactly_the_cap_in_beta(
        chain in prop::collection::vec(accepting_block(), 1..300)
    ) {
        let _l = lock();
        let _r = Reset;
        run_chain(None, &chain);
    }

    /// The same with mainnet T0 at its earliest: the halving schedule runs and a jump of
    /// ages exhausts the pool; supply still never moves.
    #[test]
    fn supply_stays_exactly_the_cap_through_exhaustion(
        chain in prop::collection::vec(accepting_block(), 1..300)
    ) {
        let _l = lock();
        let _r = Reset;
        run_chain(Some(earliest_t0()), &chain);
    }
}

/// The soak shape: 2,000 accepting blocks two seconds apart, one to three producers whose
/// coinbases are accounts without code and accounts with code. The pool pays every block's
/// consensus share and total supply is the cap at every height.
#[test]
fn two_thousand_devnet_blocks_keep_supply_at_the_cap() {
    let _l = lock();
    let _r = Reset;
    install(None);
    let e = genesis_executor();
    let producers = [EOAS[0], RECORDER, EOAS[1]];
    let mut now = BETA_START;
    for height in 1..=2_000u64 {
        now += 2;
        let n = usize::try_from(height % 3).expect("fits") + 1;
        let blues: Vec<[u8; 20]> = producers.iter().take(n).copied().collect();
        settle_mergeset(&e, height, now, &blues, &[]).expect("settles");
        check_supply(&e, &format!("height {height}"));
    }
    let paid: u128 = [EOAS[0], RECORDER, EOAS[1]]
        .iter()
        .map(|a| balance(&e, *a))
        .sum();
    assert!(paid > 0, "the median clock advanced and the pool paid");
    assert_eq!(balance(&e, POOL), allocation() - paid);
    assert_eq!(slot_value(&e, slot::PAID_OUT), Some(paid));
}

/// A producer that names the pool holder itself as its coinbase: the share is not paid
/// (it would only move inside the pool), the block settles, and supply stays at the cap.
#[test]
fn the_pool_as_a_coinbase_neither_mints_nor_halts() {
    let _l = lock();
    let _r = Reset;
    install(None);
    let e = genesis_executor();
    for height in 1..=12u64 {
        settle_mergeset(&e, height, BETA_START + height * month(), &[POOL], &[])
            .expect("a pool coinbase does not reject the accepting block");
        check_supply(&e, &format!("height {height}"));
    }
    assert_eq!(slot_value(&e, slot::PAID_OUT), Some(0));
    assert!(slot_value(&e, slot::FORFEITED).unwrap_or(0) > 0);
    assert_eq!(balance(&e, POOL), allocation());
}

/// A TOK1B genesis whose emission rule is missing must never settle by the legacy minting
/// path: the accepting block is refused and no balance moves.
#[test]
fn a_tok1b_genesis_without_an_emission_rule_refuses_to_settle() {
    let _l = lock();
    let _r = Reset;
    set_tok1b_emission_rule(None);
    citrate_consensus::tok1b_hardening::publish_for_tests(true);
    let e = genesis_executor();
    let err = settle_mergeset(&e, 1, BETA_START + month(), &[EOAS[0]], &[])
        .expect_err("no legacy mint on a TOK1B genesis");
    assert!(format!("{err:?}").contains("X17"), "{err:?}");
    check_supply(&e, "after the refused block");
    assert_eq!(balance(&e, EOAS[0]), 0);
}

/// Node start-up: on a TOK1B genesis a missing emission profile is an error (the node must
/// not start with a minting emission); off TOK1B it is the legacy rule; a profile builds
/// the rule either way.
#[test]
fn a_tok1b_genesis_without_an_emission_profile_refuses_to_start() {
    assert!(matches!(
        resolve_rule(None, true),
        Err(RuleError::NoProfileOnTok1bGenesis)
    ));
    assert!(matches!(resolve_rule(None, false), Ok(None)));
    assert!(matches!(
        resolve_rule(Some(profile(None)), true),
        Ok(Some(_))
    ));
    assert!(matches!(
        resolve_rule(Some(profile(None)), false),
        Ok(Some(_))
    ));
}

/// The per-block reward path (`settle_block_rewards`, basic credits) is a mint as well: on a
/// TOK1B genesis it refuses any non-zero basic credit, so it can never raise supply past the
/// cap either.
#[test]
fn a_tok1b_genesis_never_credits_a_legacy_basic_reward() {
    let _l = lock();
    let _r = Reset;
    citrate_consensus::tok1b_hardening::publish_for_tests(true);
    let e = genesis_executor();
    let credits = [(Address(EOAS[0]), U256::from(1u64))];
    let err = block_on(e.settle_block_rewards(
        1,
        EOAS[0],
        [0x55; 32],
        citrate_execution::block_rewards::CANONICAL_BASE_FEE_PER_GAS,
        &[],
        &[],
        &credits,
    ))
    .expect_err("no basic reward mint on a TOK1B genesis");
    assert!(format!("{err:?}").contains("X17"), "{err:?}");
    check_supply(&e, "after the refused basic credit");
    // Zero credits (nothing minted) still settle.
    block_on(e.settle_block_rewards(
        1,
        EOAS[0],
        [0x55; 32],
        citrate_execution::block_rewards::CANONICAL_BASE_FEE_PER_GAS,
        &[],
        &[],
        &[(Address(EOAS[0]), U256::zero())],
    ))
    .expect("a zero credit mints nothing");
}

/// Owner R6.9 (lead decision 2026-12-09): a coinbase that may not hold SALT (no code, not an
/// exempt address) is never paid. Its consensus share is never debited from the pool: the
/// pool balance, the paid-out total and the tracked supply all keep their no-payout values,
/// and the share is recorded as forfeited.
#[test]
fn a_codeless_coinbase_keeps_its_share_in_the_pool() {
    let _l = lock();
    let _r = Reset;
    install(None);
    let e = genesis_executor();
    for height in 1..=12u64 {
        settle_mergeset(&e, height, BETA_START + height * month(), &[EOAS[0]], &[])
            .expect("a codeless coinbase does not reject the accepting block");
        check_supply(&e, &format!("height {height}"));
    }
    assert_eq!(balance(&e, EOAS[0]), 0, "never paid");
    assert_eq!(balance(&e, POOL), allocation(), "never debited");
    assert_eq!(slot_value(&e, slot::PAID_OUT), Some(0), "nothing paid out");
    assert_eq!(slot_value(&e, slot::TRACKED_SUPPLY), Some(cap()));
    assert!(
        slot_value(&e, slot::FORFEITED).unwrap_or(0) > 0,
        "the share was released and kept as forfeited"
    );
}

/// Spec review D2: the priority-fee vest is the one mint the TOK1B settlement can make
/// (`creditReward`, bounded by the priority fees the block's senders paid). With a §R' reward
/// policy active, an accepting block whose member carries fee-paying transactions vests a
/// share; total supply never rises above the cap, and the tracked bound is exactly
/// cap + vest - priority fees and stays an upper bound of the real total.
#[test]
fn the_priority_fee_vest_with_a_reward_policy_never_lifts_supply_past_the_cap() {
    use citrate_consensus::types::Signature;
    use citrate_execution::block_rewards::{
        compute_priority_pool, EpochRewardPolicy, CANONICAL_BASE_FEE_PER_GAS, REWARD_MINTER_ADDRESS,
    };
    let _l = lock();
    let _r = Reset;
    install(None);
    let e = genesis_executor();
    const REGISTRY: [u8; 20] = [0x99; 20];
    const SHARE_BPS: u64 = 2_500;
    let proposer = [0x10u8; 32]; // the first blue member's proposer (tag 0x10)
    common::bind_operator(&e, proposer, 0x10, RECORDER);
    let mut staker_of = std::collections::HashMap::new();
    staker_of.insert(proposer, RECORDER);
    *e.reward_policy_handle().write() = Some(EpochRewardPolicy {
        epoch: 0,
        snapshot_height: 0,
        activation_height: 0,
        registry: REGISTRY,
        reward_minter: REWARD_MINTER_ADDRESS,
        priority_fee_share_bps: SHARE_BPS,
        block_subsidy: U256::zero(),
        staker_of,
    });
    // Two senders funded out of the rest of block 0, so the total stays exactly the cap.
    let senders = [PublicKey::new([0x21; 32]), PublicKey::new([0x22; 32])];
    let to = PublicKey::new([0x23; 32]);
    let fund: u128 = 1_000_000_000_000_000_000_000; // 1,000 SALT each
    let addr = citrate_execution::address_utils::normalize_address;
    for s in &senders {
        e.set_balance(&addr(s), U256::from(fund));
    }
    e.set_balance(&Address(REST), U256::from(cap() - allocation() - 2 * fund));
    let mut extra: Vec<[u8; 20]> = senders.iter().map(|s| addr(s).0).collect();
    extra.extend([addr(&to).0, REGISTRY, REWARD_MINTER_ADDRESS]);
    let total = |e: &Executor| -> u128 {
        let rest = cap() - allocation() - 2 * fund;
        let mut t = total_supply(e) - balance(e, REST) + rest;
        assert_eq!(balance(e, REST), rest);
        for a in &extra {
            t += balance(e, *a);
        }
        t
    };
    assert_eq!(total(&e), cap(), "block 0 sits at the cap");

    let txs: Vec<Transaction> = senders
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let tip = 1_000_000_000u64 * (u64::try_from(i).expect("fits") + 1);
            let mut h = [0u8; 32];
            h[0] = 0xF0 + u8::try_from(i).expect("fits");
            let mut tx = Transaction {
                hash: Hash::new(h),
                nonce: 0,
                from: *s,
                to: Some(to),
                value: 1_000,
                gas_limit: 100_000,
                gas_price: CANONICAL_BASE_FEE_PER_GAS + tip,
                data: vec![],
                signature: Signature::new([0u8; 64]),
                tx_type: None,
                eth_tx_type: 2,
                max_fee_per_gas: Some(CANONICAL_BASE_FEE_PER_GAS + tip),
                max_priority_fee_per_gas: Some(tip),
                ..Default::default()
            };
            tx.determine_type();
            tx
        })
        .collect();
    let mut member = member_block(0x10, 1, BETA_START + month(), RECORDER);
    member.transactions = txs;
    let mut c = member_block(0x60, 2, BETA_START + month(), ACCEPTING_COINBASE);
    c.header.base_fee_per_gas = CANONICAL_BASE_FEE_PER_GAS;
    let members = [AcceptedBlock {
        block: &member,
        color: InclusionColor::SelectedParent,
    }];
    let out =
        block_on(e.execute_mergeset(&c.header, &members, &legacy_emission, Default::default()))
            .expect("the accepting block settles with the policy active");
    assert_eq!(out.receipts.len(), 2, "both fee-paying transactions ran");

    let priority = compute_priority_pool(&out.executed, &out.receipts, CANONICAL_BASE_FEE_PER_GAS)
        .expect("priority pool")
        .as_u128();
    let vest = balance(&e, REGISTRY);
    assert!(priority > 0, "the transactions paid priority fees");
    assert!(vest > 0, "the share vested (non-vacuous)");
    assert!(vest <= priority, "the vest never exceeds the fees burned");
    let tracked = slot_value(&e, slot::TRACKED_SUPPLY).expect("tracked written");
    assert_eq!(
        tracked,
        cap() + vest - priority,
        "tracked = cap + minted - burned"
    );
    let real = total(&e);
    assert!(real <= cap(), "real total supply {real} above the cap");
    assert!(
        real <= tracked,
        "the tracked bound is an upper bound of the real total"
    );
}

/// Spec review D4 (lead decision 2026-12-09: a node start-up refusal, no consensus state): a
/// compiled mainnet T0 earlier than the emission clock the chain has already reached would
/// skip the base schedule between T0 and that clock. The node reads the clock from the pool
/// holder's state at start-up and refuses to start; before any TOK1B settlement (no clock),
/// with no T0, or with T0 at or after the clock, it starts.
#[test]
fn a_compiled_mainnet_t0_before_the_chain_clock_refuses_start_up() {
    let word = |v: u64| ts::word(u128::from(v));
    let t0 = earliest_t0();
    assert!(matches!(
        check_mainnet_t0_against_clock(Some(t0), Some(&word(t0 + 1)[..])),
        Err(RuleError::T0BeforeChainClock { .. })
    ));
    assert!(check_mainnet_t0_against_clock(Some(t0), Some(&word(t0)[..])).is_ok());
    assert!(check_mainnet_t0_against_clock(Some(t0), Some(&word(t0 - 1)[..])).is_ok());
    assert!(check_mainnet_t0_against_clock(Some(t0), None).is_ok());
    assert!(check_mainnet_t0_against_clock(None, Some(&word(u64::MAX)[..])).is_ok());
    assert!(matches!(
        check_mainnet_t0_against_clock(Some(t0), Some(&[0u8; 3])),
        Err(RuleError::ClockSlotMalformed)
    ));
    let err = check_mainnet_t0_against_clock(Some(t0), Some(&word(t0 + 7)[..]))
        .expect_err("refused")
        .to_string();
    assert!(err.contains("D4") && err.contains(&t0.to_string()), "{err}");
}

/// INV-E9 (owner round 8 turns FL payouts on in the soak; spec review D1): no identity's
/// cumulative beta exceeds BETA_PER_IDENTITY_CAP_BPS of the beta pool. Two payees share
/// monthly blocks through the whole beta: each is paid exactly up to its cap, the excess is
/// not redistributed (it stays in the pool, forfeited), and supply is conserved.
#[test]
fn no_identity_receives_more_than_its_beta_cap() {
    let _l = lock();
    let _r = Reset;
    install(None);
    let e = genesis_executor();
    for height in 1..=14u64 {
        settle_mergeset(
            &e,
            height,
            BETA_START + height * month(),
            &[RECORDER, RECORDER2],
            &[],
        )
        .expect("settles");
        check_supply(&e, &format!("height {height}"));
    }
    for a in [RECORDER, RECORDER2] {
        assert_eq!(recorded(&e, a), beta_cap(), "paid exactly up to the cap");
        assert_eq!(balance(&e, a), beta_cap());
        assert_eq!(beta_received(&e, a), beta_cap());
    }
    assert_eq!(slot_value(&e, slot::PAID_OUT), Some(2 * beta_cap()));
    assert_eq!(balance(&e, POOL), allocation() - 2 * beta_cap());
    assert!(
        slot_value(&e, slot::FORFEITED).unwrap_or(0) > 0,
        "the capped excess stayed in the pool"
    );
}

/// The cap counts BETA only (INV-E9): after mainnet T0 the base schedule is paid to an
/// identity that already holds its whole beta cap.
#[test]
fn the_cap_counts_beta_only_and_base_emission_after_t0_is_still_paid() {
    let _l = lock();
    let _r = Reset;
    install(Some(earliest_t0()));
    let e = genesis_executor();
    for height in 1..=24u64 {
        settle_mergeset(&e, height, BETA_START + height * month(), &[RECORDER], &[])
            .expect("settles");
        check_supply(&e, &format!("height {height}"));
    }
    assert_eq!(beta_received(&e, RECORDER), beta_cap());
    assert!(
        recorded(&e, RECORDER) > beta_cap(),
        "base emission after T0 is paid on top of the capped beta"
    );
}
