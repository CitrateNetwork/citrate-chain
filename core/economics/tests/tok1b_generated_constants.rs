//! TOK1B ECON-S0 E0-2: the generated constants (core/economics/src/generated.rs, from
//! economics/salt-economics.toml) satisfy the genesis invariants they encode. The parity
//! tripwire (scripts/ci/econ_parity_tripwire.sh) proves the file equals the TOML; this test
//! proves the compiled values are internally consistent.

use citrate_economics::generated as g;

#[test]
fn max_supply_is_one_billion_salt_in_grains() {
    // INV-S1 / 04 F1: 1e27 grains.
    assert_eq!(g::SUPPLY_MAX_SUPPLY_SALT, 1_000_000_000);
    assert_eq!(g::MAX_SUPPLY_GRAINS, 1_000_000_000 * g::GRAINS_PER_SALT);
    assert_eq!(g::GRAINS_PER_SALT, 10u128.pow(18));
}

#[test]
fn genesis_buckets_sum_to_max_supply() {
    // INV-S2.
    let bps: u128 = g::ALLOCATION.iter().map(|(_, b, _)| *b).sum();
    let grains: u128 = g::ALLOCATION.iter().map(|(_, _, w)| *w).sum();
    assert_eq!(bps, 10_000);
    assert_eq!(grains, g::MAX_SUPPLY_GRAINS);
    for (name, b, w) in g::ALLOCATION {
        assert_eq!(w, g::MAX_SUPPLY_GRAINS / 10_000 * b, "bucket {name}");
    }
}

#[test]
fn shares_sum_exactly() {
    // INV-E6, INV-F1.
    assert_eq!(
        g::EMISSION_CONSENSUS_SHARE_BPS + g::EMISSION_PARTICIPATION_SHARE_BPS,
        10_000
    );
    assert_eq!(
        g::FEES_BURN_SHARE_BPS + g::FEES_STAKERS_SHARE_BPS + g::FEES_TREASURY_SHARE_BPS,
        10_000
    );
}

#[test]
fn emission_schedule_halves_to_the_floor_and_fits_the_pool() {
    // INV-E1, INV-E3, INV-E4.
    let years = g::EMISSION_HALVING_PERIOD_MONTHS / 12;
    let floor = g::EMISSION_FLOOR_SALT_PER_YEAR * years;
    assert_eq!(g::EMISSION_SCHEDULE_SALT[0], g::EMISSION_FIRST_EPOCH_SALT);
    for w in g::EMISSION_SCHEDULE_SALT.windows(2) {
        assert_eq!(w[1], core::cmp::max(w[0] / 2, floor));
    }
    let pool = g::ALLOCATION
        .iter()
        .find(|(n, _, _)| *n == "EMISSION_POOL")
        .map(|(_, _, w)| *w / g::GRAINS_PER_SALT)
        .expect("EMISSION_POOL bucket present");
    let total: u128 = g::EMISSION_SCHEDULE_SALT.iter().sum();
    assert!(
        total * 2 <= pool,
        "schedule with maximum top-up exceeds the pool"
    );
}

#[test]
fn total_supply_is_the_tok1b_canon() {
    // TOK1B E0-5 (red first): the node's supply cap must be the generated 1B SALT canon,
    // not the 1T SALT of the r1007 testnet. Flips green in the owner-merged genesis PR.
    assert_eq!(citrate_economics::TOTAL_SUPPLY, g::SUPPLY_MAX_SUPPLY_SALT);
}

#[test]
fn open_constants_fail_closed() {
    // salt-economics.toml [open.key.*]: no value until the owner sets one, and require()
    // refuses every one of them (consumers E1-1, E1-3, E2-1, E2-4, C2-4).
    assert!(!g::OPEN_CONSTANTS.is_empty());
    for (name, value) in g::OPEN_CONSTANTS {
        assert_eq!(
            value, None,
            "{name} must stay unset until the owner decides"
        );
        assert_eq!(g::require(value, name), Err(g::OpenConstant(name)));
    }
    assert_eq!(
        g::require(g::ORACLE_STALENESS_SECONDS, "ORACLE_STALENESS_SECONDS")
            .unwrap_err()
            .to_string(),
        "economics constant ORACLE_STALENESS_SECONDS is [open]: no owner value yet"
    );
    assert_eq!(g::require(Some(7), "X"), Ok(7));
}
