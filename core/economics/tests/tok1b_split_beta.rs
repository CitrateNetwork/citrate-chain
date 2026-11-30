//! TOK1B ECON-S1 E1-4: the 60/40 split and beta tier accounting
//! (core/economics/src/tok1b_split.rs).
//!
//! Mirrors Emission.tla (SPEC-S1 T1-2, chain#518): `SplitExact` (INV-E6) and
//! `BetaPerIdentityCapped` (INV-E9; negative Emission_betacap.negative.cfg). Tier multipliers
//! are an input (Citrate Labs sets them and may change them, paper E.9); amounts derive from
//! the generated constants.

use citrate_economics::generated as g;
use citrate_economics::tok1b_split::{
    allocate_beta, identity_cap, split, BetaClaim, SplitError, TierTable,
};

fn grains(salt: u128) -> u128 {
    salt * g::GRAINS_PER_SALT
}

fn month_release() -> u128 {
    grains(g::BETA_RELEASE_SALT_PER_MONTH)
}

/// Five tiers with increasing multipliers in basis points (test input, not a constant).
fn tiers() -> TierTable {
    TierTable::new(vec![10_000, 20_000, 40_000, 80_000, 120_000]).expect("tiers")
}

/// INV-E6: the consensus and participation shares sum to the emission, exactly.
#[test]
fn split_is_exact_for_every_amount() {
    for total in [
        0u128,
        1,
        2,
        3,
        7,
        9_999,
        10_001,
        month_release(),
        u128::MAX / 10_000,
    ] {
        let s = split(total).expect("split");
        assert_eq!(s.consensus + s.participation, total, "{total}");
        assert_eq!(
            s.consensus,
            total * g::EMISSION_CONSENSUS_SHARE_BPS / 10_000,
            "{total}"
        );
    }
}

/// INV-E9; Emission_betacap.negative.cfg: no identity's cumulative beta exceeds
/// BETA_PER_IDENTITY_CAP_BPS of the beta released so far. The clamped excess is not
/// redistributed; it stays in the emission pool.
#[test]
fn beta_per_identity_cap_holds_and_excess_stays_in_the_pool() {
    let released = month_release();
    let cap = identity_cap(released).expect("cap");
    assert_eq!(cap, released * g::BETA_PER_IDENTITY_CAP_BPS / 10_000);
    // Two identities: one at the top tier alone would take far more than the cap.
    let claims = vec![
        BetaClaim {
            identity: 1,
            tier: 4,
            received: 0,
        },
        BetaClaim {
            identity: 2,
            tier: 0,
            received: 0,
        },
    ];
    let a = allocate_beta(released, released, &claims, &tiers()).expect("allocate");
    for (c, amt) in claims.iter().zip(a.amounts.iter()) {
        assert!(c.received + amt <= cap, "identity {}", c.identity);
    }
    let paid: u128 = a.amounts.iter().sum();
    assert_eq!(
        paid + a.returned_to_pool,
        released,
        "every grain accounted for"
    );
    assert!(
        a.returned_to_pool > 0,
        "the clamped excess stays in the pool"
    );
    // An identity already at its cap receives nothing more.
    let full = vec![BetaClaim {
        identity: 1,
        tier: 4,
        received: cap,
    }];
    let a = allocate_beta(released, released, &full, &tiers()).expect("allocate");
    assert_eq!(a.amounts, vec![0]);
    assert_eq!(a.returned_to_pool, released);
}

/// Tiers count verified work only: the share follows the tier multiplier, a higher tier never
/// receives less than a lower one, and per-tier totals sum to what was paid.
#[test]
fn tier_accounting_follows_the_multipliers() {
    let released = month_release() * 1_000;
    let release = month_release();
    let claims: Vec<BetaClaim> = (0..400u64)
        .map(|i| BetaClaim {
            identity: i,
            tier: (i % 5) as u8,
            received: 0,
        })
        .collect();
    let a = allocate_beta(release, released, &claims, &tiers()).expect("allocate");
    for w in claims.windows(2).zip(a.amounts.windows(2)) {
        let (c, amt) = w;
        if c[1].tier > c[0].tier {
            assert!(amt[1] >= amt[0]);
        }
    }
    let by_tier: u128 = a.per_tier.iter().sum();
    let paid: u128 = a.amounts.iter().sum();
    assert_eq!(by_tier, paid);
    assert_eq!(paid + a.returned_to_pool, release);
}

#[test]
fn bad_inputs_are_refused() {
    assert_eq!(TierTable::new(vec![]), Err(SplitError::NoTiers));
    assert_eq!(
        TierTable::new(vec![10_000, 0]),
        Err(SplitError::ZeroMultiplier(1))
    );
    let claims = vec![BetaClaim {
        identity: 1,
        tier: 9,
        received: 0,
    }];
    assert_eq!(
        allocate_beta(month_release(), month_release(), &claims, &tiers()),
        Err(SplitError::UnknownTier(9))
    );
    let dup = vec![
        BetaClaim {
            identity: 1,
            tier: 0,
            received: 0,
        },
        BetaClaim {
            identity: 1,
            tier: 1,
            received: 0,
        },
    ];
    assert_eq!(
        allocate_beta(month_release(), month_release(), &dup, &tiers()),
        Err(SplitError::DuplicateIdentity(1))
    );
    assert_eq!(
        allocate_beta(month_release(), month_release() - 1, &[], &tiers()),
        Err(SplitError::ReleaseAboveReleased)
    );
}

/// SALT SUPPLY SCALE rule: dividing every amount by 1,000 divides every allocation by
/// exactly 1,000, and the smallest live allocation stays above zero.
#[test]
fn allocations_scale_with_the_supply_scale() {
    let release = month_release();
    // Tiers 0,0,1,2,3 weigh 1+1+2+4+8 = 16 units, so every share divides exactly.
    let claims: Vec<BetaClaim> = [0u8, 0, 1, 2, 3]
        .iter()
        .enumerate()
        .map(|(i, t)| BetaClaim {
            identity: i as u64,
            tier: *t,
            received: 0,
        })
        .collect();
    let big = allocate_beta(release, release * 1_000, &claims, &tiers()).expect("big");
    let small = allocate_beta(release / 1_000, release, &claims, &tiers()).expect("small");
    for (b, s) in big.amounts.iter().zip(small.amounts.iter()) {
        assert_eq!(*b, s * 1_000);
        assert!(*s > 0);
    }
}
