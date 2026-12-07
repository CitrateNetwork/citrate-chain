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
        g::require(
            g::EMISSION_TOPUP_TRIGGER_FLOOR_MIN,
            "EMISSION_TOPUP_TRIGGER_FLOOR_MIN"
        )
        .unwrap_err()
        .to_string(),
        "economics constant EMISSION_TOPUP_TRIGGER_FLOOR_MIN is [open]: no owner value yet"
    );
    assert_eq!(g::require(Some(7), "X"), Ok(7));
}

#[test]
fn security_floor_bounds_fail_closed_until_the_ceremony() {
    // Owner 2026-11-30 06:45Z: the E4 security-floor bounds are genesis ceremony inputs and are
    // never written in a repo file. Fails (red) the moment either one gets a value here.
    for (name, value) in [
        (
            "EMISSION_TOPUP_TRIGGER_FLOOR_MIN",
            g::EMISSION_TOPUP_TRIGGER_FLOOR_MIN,
        ),
        (
            "EMISSION_TOPUP_TRIGGER_FLOOR_MAX",
            g::EMISSION_TOPUP_TRIGGER_FLOOR_MAX,
        ),
    ] {
        assert_eq!(value, None, "{name} is a ceremony input, never a constant");
        assert!(g::require(value, name).is_err());
        assert!(g::OPEN_CONSTANTS.contains(&(name, None)));
    }
}

#[test]
fn owner_values_hold_their_relations() {
    // Owner 2026-11-30 06:45Z (Q10, Q6).
    const { assert!(g::GRANT_POOL_UNBONDING_SECONDS > g::COMMITTEE_EVIDENCE_WINDOW_SECONDS) };
    const { assert!(g::COMMITTEE_QUORUM_BPS * 3 > 2 * 10_000) };
    const { assert!(g::GOVERNANCE_QUORUM_BPS < g::ATTESTOR_GOVERNANCE_SHARE_CAP_BPS) };
    assert_eq!(g::EMISSION_CLOCK_MEDIAN_WINDOW % 2, 1);
    let grant_grains = g::GRANT_POOL_GRANT_SALT * g::GRAINS_PER_SALT;
    let pool = g::ALLOCATION
        .iter()
        .find(|(n, _, _)| *n == "NODE_GRANT_POOL")
        .map(|(_, _, w)| *w)
        .expect("NODE_GRANT_POOL bucket present");
    assert!(grant_grains > 0 && grant_grains <= pool);
    assert_eq!(pool / grant_grains, 150_000);
}

/// Option A on #548: the generated slot length (economics/salt-economics.toml [genesis]) is the
/// node's slot (core/consensus/src/slots.rs, owner decision O2 2026-11-09), so a contract that
/// turns COMMITTEE_EVIDENCE_WINDOW_SECONDS into blocks uses the chain's real block cadence.
#[test]
fn generated_slot_seconds_is_the_node_slot() {
    assert_eq!(
        u64::try_from(g::GENESIS_SLOT_SECONDS).expect("fits u64"),
        citrate_consensus::slots::SLOT_DURATION_SECS
    );
    assert_eq!(g::COMMITTEE_EVIDENCE_WINDOW_SECONDS % g::GENESIS_SLOT_SECONDS, 0);
}
