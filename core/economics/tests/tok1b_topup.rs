//! TOK1B ECON-S1 E1-3: the security top-up ceiling (core/economics/src/tok1b_topup.rs).
//!
//! Mirrors Emission.tla (SPEC-S1 T1-2, chain#518): `TopupCapped` (INV-E5; negative
//! Emission_topup.negative.cfg, top-up above the ceiling) and `NoTopupWhenStale` (INV-E8;
//! negative Emission_stale.negative.cfg). Amounts derive from the generated constants.

use citrate_economics::generated as g;
use citrate_economics::tok1b_topup::{topup, OracleReading, TopupError};

fn grains(salt: u128) -> u128 {
    salt * g::GRAINS_PER_SALT
}

fn fresh() -> OracleReading {
    OracleReading {
        fresh: true,
        venues: u32::try_from(g::EMISSION_TOPUP_MIN_VENUES).expect("fits"),
    }
}

/// The period's base emission for the tests: the first epoch's release (any base works).
fn base() -> u128 {
    grains(g::EMISSION_SCHEDULE_SALT[0])
}

/// INV-E5; Emission_topup.negative.cfg: a top-up above the base for the period is a bug.
/// Whatever the demand, the top-up is at most base x TOPUP_MAX_BPS_OF_BASE / 10,000.
#[test]
fn topup_never_exceeds_the_ceiling() {
    let base = base();
    let ceiling = base * g::EMISSION_TOPUP_MAX_BPS_OF_BASE / 10_000;
    for demand in [0, 1, base / 2, ceiling, ceiling + 1, base * 3, u128::MAX] {
        let t = topup(base, demand, u128::MAX, fresh()).expect("topup");
        assert!(t <= ceiling, "demand {demand}: {t} > {ceiling}");
        assert_eq!(t, demand.min(ceiling), "demand {demand}");
        // Total emission for the period is at most 2 x base (paper G.6).
        assert!(base + t <= 2 * base);
    }
}

/// INV-E8; Emission_stale.negative.cfg: no top-up from a stale reading or from fewer than
/// TOPUP_MIN_VENUES independent venues.
#[test]
fn no_topup_when_the_oracle_is_stale_or_thin() {
    let base = base();
    let stale = OracleReading {
        fresh: false,
        ..fresh()
    };
    assert_eq!(topup(base, base, u128::MAX, stale).expect("topup"), 0);
    let thin = OracleReading {
        venues: fresh().venues - 1,
        ..fresh()
    };
    assert_eq!(topup(base, base, u128::MAX, thin).expect("topup"), 0);
    assert_eq!(topup(base, base, u128::MAX, fresh()).expect("topup"), base);
}

/// INV-E4: the top-up comes from the pool after the base is paid, never beyond it.
#[test]
fn topup_is_limited_by_what_the_pool_holds_after_the_base() {
    let base = base();
    assert_eq!(topup(base, base, base + 5, fresh()).expect("topup"), 5);
    assert_eq!(topup(base, base, base, fresh()).expect("topup"), 0);
    assert_eq!(
        topup(base, base, base - 1, fresh()),
        Err(TopupError::PoolBelowBase)
    );
}

/// SALT SUPPLY SCALE rule: dividing base, demand and pool by 1,000 divides the top-up by
/// exactly 1,000.
#[test]
fn topup_scales_with_the_supply_scale() {
    let base = base();
    for demand in [base / 4, base, base * 2] {
        let big = topup(base, demand, base * 3, fresh()).expect("big");
        let small = topup(base / 1_000, demand / 1_000, base * 3 / 1_000, fresh()).expect("small");
        assert_eq!(big, small * 1_000, "demand {demand}");
    }
}
