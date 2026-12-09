//! TOK1B ECON-S1 E1-4: the 60/40 split and beta tier accounting
//! (core/economics/src/tok1b_split.rs).
//!
//! Mirrors Emission.tla (SPEC-S1 T1-2, chain#518): `SplitExact` (INV-E6) and
//! `BetaPerIdentityCapped` (INV-E9; negative Emission_betacap.negative.cfg). Tier multipliers
//! are an input (Citrate Labs sets them and may change them, paper E.9); amounts derive from
//! the generated constants.

use citrate_economics::generated as g;
use citrate_economics::tok1b_split::{
    allocate_beta, beta_pool, identity_cap, period_payout, split, BetaClaim, SplitError, TierTable,
};

/// Whole SALT (the token) to grains. The parameter is a token amount, not a cryptographic
/// salt (CodeQL rust/hard-coded-cryptographic-value matches the name).
fn grains(whole_tokens: u128) -> u128 {
    whole_tokens * g::GRAINS_PER_SALT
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

/// Owner decision 2026-11-30 05:20Z (Q16): the participation share is not paid. Only the
/// consensus share leaves the emission pool; the pool balance keeps the participation share,
/// period after period, and a pool too small for the consensus share is refused.
#[test]
fn participation_share_stays_unpaid_in_the_pool() {
    let pool0 = g::ALLOCATION
        .iter()
        .find(|(id, _, _)| *id == "EMISSION_POOL")
        .map(|(_, _, w)| *w)
        .expect("emission pool bucket");
    let period = grains(g::EMISSION_SCHEDULE_SALT[0]);
    let mut pool = pool0;
    let mut retained = 0u128;
    let mut paid = 0u128;
    for _ in 0..5 {
        let (p, after) = period_payout(period, pool).expect("payout");
        let s = split(period).expect("split");
        assert_eq!(p.consensus_paid, s.consensus);
        assert_eq!(p.participation_retained, s.participation);
        assert!(p.participation_retained > 0);
        // The pool falls by the consensus share only: it keeps the participation share.
        assert_eq!(after, pool - s.consensus);
        assert_eq!(after, pool - period + p.participation_retained);
        retained += p.participation_retained;
        paid += p.consensus_paid;
        pool = after;
    }
    assert_eq!(
        pool + paid,
        pool0,
        "nothing but the consensus share left the pool"
    );
    assert_eq!(pool, pool0 - 5 * period + retained);
    assert_eq!(
        period_payout(period, split(period).expect("split").consensus - 1),
        Err(SplitError::PoolBelowPayout)
    );
}

/// INV-E9; Emission_betacap.negative.cfg: no identity's cumulative beta exceeds
/// BETA_PER_IDENTITY_CAP_BPS of the beta pool (the maximum beta release, the same quantity
/// Emission.tla counts claims against). The clamped excess is not redistributed; it stays in
/// the emission pool.
#[test]
fn beta_per_identity_cap_holds_and_excess_stays_in_the_pool() {
    let pool = beta_pool().expect("beta pool");
    assert_eq!(pool, month_release() * g::BETA_DURATION_MAX_MONTHS);
    let cap = identity_cap(pool).expect("cap");
    assert_eq!(cap, pool * g::BETA_PER_IDENTITY_CAP_BPS / 10_000);
    let released = month_release();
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
    let a = allocate_beta(released, pool, &claims, &tiers()).expect("allocate");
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
    let a = allocate_beta(released, pool, &full, &tiers()).expect("allocate");
    assert_eq!(a.amounts, vec![0]);
    assert_eq!(a.returned_to_pool, released);
}

/// INV-E9 across releases: with `received` read back from the ledger after every release
/// (as the wiring must), no identity's cumulative beta ever exceeds the cap, and the beta
/// paid never exceeds the beta pool.
#[test]
fn cumulative_beta_stays_within_the_cap_across_releases() {
    let pool = beta_pool().expect("beta pool");
    let cap = identity_cap(pool).expect("cap");
    let months = usize::try_from(g::BETA_DURATION_MAX_MONTHS).expect("months");
    // Few identities, so the cap binds after the first release.
    let mut ledger: Vec<u128> = vec![0; 7];
    let mut paid_total = 0u128;
    for _ in 0..months {
        let claims: Vec<BetaClaim> = ledger
            .iter()
            .enumerate()
            .map(|(i, r)| BetaClaim {
                identity: i as u64,
                tier: (i % 5) as u8,
                received: *r,
            })
            .collect();
        let a = allocate_beta(month_release(), pool, &claims, &tiers()).expect("allocate");
        for (r, amt) in ledger.iter_mut().zip(a.amounts.iter()) {
            *r += amt;
            assert!(*r <= cap, "cumulative {r} above cap {cap}");
        }
        paid_total += a.amounts.iter().sum::<u128>();
    }
    assert!(
        ledger.iter().all(|r| *r == cap),
        "every identity reaches the cap"
    );
    assert!(paid_total <= pool);
}

/// Tiers count verified work only: the share follows the tier multiplier, a higher tier never
/// receives less than a lower one, and per-tier totals sum to what was paid.
#[test]
fn tier_accounting_follows_the_multipliers() {
    let pool = beta_pool().expect("beta pool");
    let release = month_release();
    let claims: Vec<BetaClaim> = (0..400u64)
        .map(|i| BetaClaim {
            identity: i,
            tier: (i % 5) as u8,
            received: 0,
        })
        .collect();
    let a = allocate_beta(release, pool, &claims, &tiers()).expect("allocate");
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
        allocate_beta(
            month_release(),
            beta_pool().expect("pool"),
            &claims,
            &tiers()
        ),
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
        allocate_beta(month_release(), beta_pool().expect("pool"), &dup, &tiers()),
        Err(SplitError::DuplicateIdentity(1))
    );
    assert_eq!(
        allocate_beta(
            beta_pool().expect("pool") + 1,
            beta_pool().expect("pool"),
            &[],
            &tiers()
        ),
        Err(SplitError::ReleaseAboveBetaPool)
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
    // A pool large enough that the cap does not bind, so the pro-rata split is what scales.
    let pool = beta_pool().expect("beta pool") * 100;
    let big = allocate_beta(release, pool, &claims, &tiers()).expect("big");
    let small = allocate_beta(release / 1_000, pool / 1_000, &claims, &tiers()).expect("small");
    for (b, s) in big.amounts.iter().zip(small.amounts.iter()) {
        assert_eq!(*b, s * 1_000);
        assert!(*s > 0);
    }
}
