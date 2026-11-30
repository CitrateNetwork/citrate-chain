//! TOK1B ECON-S1 E1-1: the one time-based emission rule (core/economics/src/tok1b_emission.rs).
//!
//! Each test names the invariant (planset 03) and the TLA+ configuration it mirrors
//! (specs/tla/tok1b/EmissionClock*.cfg, refining Emission*.cfg of SPEC-S1 T1-2). Every amount
//! is derived from the generated constants (core/economics/src/generated.rs, from
//! economics/salt-economics.toml); no SALT amount is written here.

use citrate_economics::generated as g;
use citrate_economics::tok1b_emission::{
    advance_clock, base_owed, beta_owed, block_emission, epoch_amount, EmissionError,
    EmissionParams, EmissionSchedule,
};

fn p() -> EmissionParams {
    EmissionParams::tok1b().expect("generated constants fit")
}

fn month() -> u64 {
    u64::try_from(g::UNITS_SECONDS_PER_MONTH).expect("month fits u64")
}

fn period() -> u64 {
    u64::try_from(g::EMISSION_HALVING_PERIOD_MONTHS * g::UNITS_SECONDS_PER_MONTH)
        .expect("period fits u64")
}

const START: u64 = 1_900_000_000;

fn beta_only() -> EmissionSchedule {
    EmissionSchedule {
        beta_start: START,
        mainnet_t0: None,
    }
}

fn mainnet_at(months_after_start: u64) -> EmissionSchedule {
    EmissionSchedule {
        beta_start: START,
        mainnet_t0: Some(START + months_after_start * month()),
    }
}

/// Independent of the generated table: epoch k releases max(First / 2^k, floor x years per
/// epoch) (Emission.tla ExpectedEpoch).
fn expected_epoch_grains(k: u32) -> u128 {
    let first = g::EMISSION_FIRST_EPOCH_SALT * g::GRAINS_PER_SALT;
    let years = g::EMISSION_HALVING_PERIOD_MONTHS / 12;
    let floor = g::EMISSION_FLOOR_SALT_PER_YEAR * g::GRAINS_PER_SALT * years;
    let halved = if k >= 127 { 0 } else { first >> k };
    halved.max(floor)
}

#[test]
fn params_come_from_the_generated_constants() {
    let p = p();
    assert_eq!(p.halving_period_secs, period());
    assert_eq!(p.seconds_per_month, month());
    assert_eq!(
        p.beta_per_month_grains,
        g::BETA_RELEASE_SALT_PER_MONTH * g::GRAINS_PER_SALT
    );
    assert_eq!(
        p.beta_max_months,
        u64::try_from(g::BETA_DURATION_MAX_MONTHS).expect("fits")
    );
    for k in 0..12u32 {
        assert_eq!(epoch_amount(&p, k), expected_epoch_grains(k), "epoch {k}");
    }
}

/// INV-E2; EmissionClock_early.negative.cfg (and Emission_early.negative.cfg): a halving
/// clock that starts before T0 is a bug. Without T0, no base emission ever.
#[test]
fn no_halving_emission_before_t0() {
    let p = p();
    let s = beta_only();
    for years in [0u64, 1, 2, 5, 30] {
        let clock = START + years * 12 * month();
        assert_eq!(base_owed(&p, &s, clock).expect("owed"), 0, "{years} years");
    }
    let e = block_emission(&p, &s, START, START + 3 * period(), u128::MAX).expect("emission");
    assert_eq!(e.base, 0);
    // T0 set later: still nothing from the base schedule at or before T0.
    let s = mainnet_at(5);
    let t0 = s.mainnet_t0.expect("t0");
    assert_eq!(base_owed(&p, &s, t0).expect("owed"), 0);
    assert_eq!(base_owed(&p, &s, t0 - 1).expect("owed"), 0);
    assert!(base_owed(&p, &s, t0 + 3_600).expect("owed") > 0);
}

/// INV-E7: the beta release is flat per month from the pool, off the halving clock, and ends
/// at T0 or after the maximum beta duration, whichever is first.
#[test]
fn beta_release_is_flat_and_bounded() {
    let p = p();
    let s = beta_only();
    let per_month = p.beta_per_month_grains;
    assert_eq!(beta_owed(&p, &s, START).expect("owed"), 0);
    assert_eq!(beta_owed(&p, &s, START + month()).expect("owed"), per_month);
    assert_eq!(
        beta_owed(&p, &s, START + 3 * month()).expect("owed"),
        3 * per_month
    );
    let max = u128::from(p.beta_max_months) * per_month;
    assert_eq!(beta_owed(&p, &s, START + 40 * month()).expect("owed"), max);
    let s = mainnet_at(4);
    assert_eq!(
        beta_owed(&p, &s, START + 9 * month()).expect("owed"),
        4 * per_month
    );
    // Before the beta start nothing is owed.
    assert_eq!(beta_owed(&p, &s, START - 1).expect("owed"), 0);
}

/// INV-E1, INV-E3: whole epochs after T0 pay the schedule; later years pay the floor.
#[test]
fn base_schedule_halves_per_epoch_then_holds_the_floor() {
    let p = p();
    let s = mainnet_at(6);
    let t0 = s.mainnet_t0.expect("t0");
    let mut cum = 0u128;
    for k in 0..8u32 {
        cum += expected_epoch_grains(k);
        let at = t0 + u64::from(k + 1) * period();
        assert_eq!(base_owed(&p, &s, at).expect("owed"), cum, "after epoch {k}");
    }
    // Half an epoch in: half the first epoch (floored).
    let half = base_owed(&p, &s, t0 + period() / 2).expect("owed");
    assert_eq!(
        half,
        expected_epoch_grains(0) * u128::from(period() / 2) / u128::from(period())
    );
    // Far future: epochs never fall below the floor epoch.
    assert_eq!(epoch_amount(&p, 1_000), expected_epoch_grains(1_000));
}

/// INV-E4; EmissionClock_exhaust.cfg: payment is limited by the pool and stops exactly at
/// exhaustion; beta is paid before base inside one block.
#[test]
fn emission_stops_exactly_at_pool_exhaustion() {
    let p = p();
    let s = mainnet_at(4);
    let t0 = s.mainnet_t0.expect("t0");
    let full = block_emission(&p, &s, START, t0 + period(), u128::MAX).expect("emission");
    let pool = full.total() - 7;
    let e = block_emission(&p, &s, START, t0 + period(), pool).expect("emission");
    assert_eq!(e.total(), pool);
    assert_eq!(e.beta, full.beta);
    let next = block_emission(&p, &s, t0 + period(), t0 + 2 * period(), 0).expect("emission");
    assert_eq!(next.total(), 0);
}

/// PaidMatchesOwed (EmissionClock.cfg): per-block payments telescope, so any sequence of
/// clocks pays exactly the schedule at the last clock, limited by the pool.
#[test]
fn per_block_payments_telescope_to_the_schedule() {
    let p = p();
    let s = mainnet_at(5);
    let initial_pool = g::ALLOCATION
        .iter()
        .find(|(id, _, _)| *id == "EMISSION_POOL")
        .map(|(_, _, w)| *w)
        .expect("emission pool bucket");
    let mut pool = initial_pool;
    let mut clock = START;
    let mut paid = 0u128;
    // Deterministic pseudo-random block intervals from 0 s to about 3 days, over 13 years.
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let end = START + 13 * 12 * month();
    while clock < end {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let next = (clock + x % 260_000).min(end);
        let e = block_emission(&p, &s, clock, next, pool).expect("emission");
        pool -= e.total();
        paid += e.total();
        clock = next;
    }
    let owed = beta_owed(&p, &s, clock).expect("beta") + base_owed(&p, &s, clock).expect("base");
    assert_eq!(paid, owed.min(initial_pool));
    assert_eq!(
        pool + paid,
        initial_pool,
        "INV-S1: grains only leave the pool"
    );
}

/// EmissionClock_rawts.negative.cfg: the clock is the median of the window and never moves
/// backwards; a payment for a clock that goes back is refused.
#[test]
fn the_clock_is_a_monotone_median() {
    assert_eq!(advance_clock(100, &[90, 120, 130]).expect("median"), 120);
    assert_eq!(advance_clock(125, &[90, 120, 130]).expect("median"), 125);
    assert_eq!(advance_clock(0, &[5, 1, 3]).expect("median"), 3);
    // One producer far in the future does not move the median.
    assert_eq!(
        advance_clock(100, &[101, u64::MAX, 102]).expect("median"),
        102
    );
    assert_eq!(advance_clock(0, &[]), Err(EmissionError::BadWindow(0)));
    assert_eq!(advance_clock(0, &[1, 2]), Err(EmissionError::BadWindow(2)));
    let p = p();
    assert_eq!(
        block_emission(&p, &beta_only(), START + 10, START + 9, u128::MAX),
        Err(EmissionError::ClockWentBack {
            from: START + 10,
            to: START + 9
        })
    );
}

/// A schedule whose T0 is before the beta start is refused, not silently reordered.
#[test]
fn t0_before_beta_start_is_refused() {
    let s = EmissionSchedule {
        beta_start: START,
        mainnet_t0: Some(START - 1),
    };
    assert_eq!(
        beta_owed(&p(), &s, START + month()),
        Err(EmissionError::T0BeforeBetaStart)
    );
}

/// SALT SUPPLY SCALE rule: dividing every amount by 1,000 divides every emission by exactly
/// 1,000, and the smallest live payment (one second at the floor rate) stays above zero.
#[test]
fn amounts_scale_exactly_with_the_supply_scale() {
    let big = p();
    let small = EmissionParams {
        epoch_schedule_grains: big
            .epoch_schedule_grains
            .iter()
            .map(|a| a / 1_000)
            .collect(),
        floor_epoch_grains: big.floor_epoch_grains / 1_000,
        beta_per_month_grains: big.beta_per_month_grains / 1_000,
        ..big.clone()
    };
    for a in big.epoch_schedule_grains.iter() {
        assert_eq!(a % 1_000, 0);
    }
    let s = mainnet_at(5);
    let t0 = s.mainnet_t0.expect("t0");
    for (from, to) in [
        (START, START + month()),
        (START, t0 + period()),
        (t0, t0 + 3 * period()),
        (t0 + 4 * period(), t0 + 5 * period()),
    ] {
        let b = block_emission(&big, &s, from, to, u128::MAX).expect("big");
        let m = block_emission(&small, &s, from, to, u128::MAX).expect("small");
        assert_eq!(b.beta, m.beta * 1_000, "beta {from}..{to}");
        assert_eq!(b.base, m.base * 1_000, "base {from}..{to}");
    }
    let late = t0 + 10 * period();
    let one_second = block_emission(&small, &s, late, late + 1, u128::MAX).expect("one s");
    assert!(one_second.base > 0, "floor rate per second rounds to zero");
}
