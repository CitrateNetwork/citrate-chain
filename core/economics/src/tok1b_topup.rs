// citrate/core/economics/src/tok1b_topup.rs
//
// TOK1B ECON-S1 E1-3: the E4 security top-up ceiling, TOK1B genesis only.
//
// The security top-up adds emission from the pool when validation rewards fall under a
// governed floor (D-4). This module is its ceiling, which holds whatever the demand is:
//   * INV-E5: the top-up for a period is at most base x TOPUP_MAX_BPS_OF_BASE / 10,000 (the
//     base emission of that period), so total emission is at most 2 x base (paper G.6);
//   * INV-E8: no top-up unless the oracle reading is fresh and comes from at least
//     TOPUP_MIN_VENUES independent venues;
//   * INV-E4: the top-up comes from what the pool holds after the base is paid.
// The demand (how far rewards fall under the governed floor at the 90-day TWAP) is an input:
// its trigger needs the governed floor bounds and the oracle staleness bound, which are not
// yet in economics/salt-economics.toml, and the oracle consumer of ECON-S2 E2-4.
//
// Mirrors Emission.tla (SPEC-S1 T1-2): TopupCapped, NoTopupWhenStale.

use crate::generated as g;

/// One oracle reading as the top-up trigger sees it. `fresh` is decided by the oracle
/// consumer against the staleness bound (ECON-S2 E2-4); `venues` is the number of
/// independent venues in the TWAP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OracleReading {
    pub fresh: bool,
    pub venues: u32,
}

/// Errors of the top-up rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopupError {
    /// The pool holds less than the base the period already pays (the caller must pay the
    /// base first, limited by the pool).
    PoolBelowBase,
    /// The ceiling overflowed (not reachable with the generated constants).
    Overflow,
}

impl std::fmt::Display for TopupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PoolBelowBase => write!(f, "emission pool below the period's base emission"),
            Self::Overflow => write!(f, "top-up ceiling overflow"),
        }
    }
}

impl std::error::Error for TopupError {}

/// The top-up for a period with base emission `base`, trigger demand `demand` and pool
/// balance `pool` (before the base is paid): min(demand, ceiling, pool - base), or 0 when the
/// reading is stale or thin.
pub fn topup(
    base: u128,
    demand: u128,
    pool: u128,
    reading: OracleReading,
) -> Result<u128, TopupError> {
    let after_base = pool.checked_sub(base).ok_or(TopupError::PoolBelowBase)?;
    if !reading.fresh || u128::from(reading.venues) < g::EMISSION_TOPUP_MIN_VENUES {
        return Ok(0);
    }
    let ceiling = base
        .checked_mul(g::EMISSION_TOPUP_MAX_BPS_OF_BASE)
        .and_then(|v| v.checked_div(10_000))
        .ok_or(TopupError::Overflow)?;
    Ok(demand.min(ceiling).min(after_base))
}
