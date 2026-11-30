// citrate/core/economics/src/tok1b_split.rs
//
// TOK1B ECON-S1 E1-4: the consensus/participation split of each period's emission and the
// beta tier accounting, TOK1B genesis only.
//
//   * INV-E6: consensus = floor(total x CONSENSUS_SHARE_BPS / 10,000), participation = the
//     rest, so the two sum to the emission exactly (Emission.tla SplitExact). Owner decision
//     2026-11-30 05:20Z (Q16): only the consensus share is paid; the participation share
//     stays unpaid in the emission pool, with no payee and no transfer, until its duties
//     exist (CONS-S2, I3-9). See `period_payout`.
//   * INV-E9: a beta release is allocated by work-contribution tier; no identity's cumulative
//     beta exceeds BETA_PER_IDENTITY_CAP_BPS of the beta pool, the fixed maximum beta release
//     BETA_RELEASE_PER_MONTH x BETA_DURATION_MAX_MONTHS (planset 03 INV-E9 and the toml:
//     "0.5% of the beta pool"; Emission.tla BetaPerIdentityCapped counts claims in basis
//     points of that same pool). An allocation clamped by the cap is not redistributed: the
//     excess, and the rounding remainder, stay in the emission pool.
//   * Tier multipliers are an input (paper E.9: Citrate Labs sets the tiers and may change
//     them; they count verified work only). Data source for a node: the governed tier table
//     posted with the beta (ECON-S1 wiring); nothing here fixes a multiplier.

use crate::generated as g;

/// Errors of the split and the beta allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitError {
    /// An amount overflowed (not reachable with supply-bounded amounts).
    Overflow,
    /// The tier table is empty.
    NoTiers,
    /// A tier multiplier is zero (index).
    ZeroMultiplier(usize),
    /// A claim names a tier that is not in the table.
    UnknownTier(u8),
    /// The same identity appears twice in one allocation.
    DuplicateIdentity(u64),
    /// This release is larger than the whole beta pool.
    ReleaseAboveBetaPool,
    /// The emission pool holds less than the consensus share to be paid.
    PoolBelowPayout,
}

impl std::fmt::Display for SplitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Overflow => write!(f, "split arithmetic overflow"),
            Self::NoTiers => write!(f, "beta tier table is empty"),
            Self::ZeroMultiplier(i) => write!(f, "beta tier {i} has a zero multiplier"),
            Self::UnknownTier(t) => write!(f, "beta tier {t} is not in the table"),
            Self::DuplicateIdentity(id) => write!(f, "identity {id} claims twice"),
            Self::ReleaseAboveBetaPool => write!(f, "release above the beta pool"),
            Self::PoolBelowPayout => write!(f, "emission pool below the consensus payout"),
        }
    }
}

impl std::error::Error for SplitError {}

/// One period's emission split (INV-E6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Split {
    /// Block production and finality committees.
    pub consensus: u128,
    /// Verification and availability.
    pub participation: u128,
}

/// Split `total` into the consensus and participation shares; they sum to `total` exactly.
pub fn split(total: u128) -> Result<Split, SplitError> {
    let consensus = total
        .checked_mul(g::EMISSION_CONSENSUS_SHARE_BPS)
        .and_then(|v| v.checked_div(10_000))
        .ok_or(SplitError::Overflow)?;
    let participation = total.checked_sub(consensus).ok_or(SplitError::Overflow)?;
    Ok(Split {
        consensus,
        participation,
    })
}

/// What a period's emission pays out of the emission pool, and what it leaves there.
///
/// Owner decision 2026-11-30 05:20Z (Q16): the participation share (INV-E6, 40%) stays
/// UNPAID in the emission pool until its duties (verification and availability; CONS-S2,
/// I3-9) exist. It has no payee and no transfer: this type carries no recipient for it, and
/// the pool debit for the period is the consensus share only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeriodPayout {
    /// Paid to the consensus recipients (block production and finality committees).
    pub consensus_paid: u128,
    /// Not paid and not moved: it remains in the emission pool's balance.
    pub participation_retained: u128,
}

/// The payout of a period whose emission is `total`, from a pool holding `pool` grains:
/// returns the payout and the pool balance after the period. Only the consensus share
/// leaves the pool; the participation share stays in it (owner 2026-11-30 05:20Z).
pub fn period_payout(total: u128, pool: u128) -> Result<(PeriodPayout, u128), SplitError> {
    let s = split(total)?;
    let pool_after = pool
        .checked_sub(s.consensus)
        .ok_or(SplitError::PoolBelowPayout)?;
    Ok((
        PeriodPayout {
            consensus_paid: s.consensus,
            participation_retained: s.participation,
        },
        pool_after,
    ))
}

/// Beta tier multipliers in basis points, tier 0 first (an input, never a constant).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierTable {
    mult_bps: Vec<u128>,
}

impl TierTable {
    /// A table of non-zero multipliers.
    pub fn new(mult_bps: Vec<u128>) -> Result<Self, SplitError> {
        if mult_bps.is_empty() {
            return Err(SplitError::NoTiers);
        }
        if let Some(i) = mult_bps.iter().position(|m| *m == 0) {
            return Err(SplitError::ZeroMultiplier(i));
        }
        Ok(Self { mult_bps })
    }

    fn mult(&self, tier: u8) -> Result<u128, SplitError> {
        self.mult_bps
            .get(usize::from(tier))
            .copied()
            .ok_or(SplitError::UnknownTier(tier))
    }

    /// Number of tiers.
    pub fn len(&self) -> usize {
        self.mult_bps.len()
    }

    /// Always false: a table has at least one tier.
    pub fn is_empty(&self) -> bool {
        self.mult_bps.is_empty()
    }
}

/// One identity's claim on a beta release: its tier for the period and what it has
/// received in earlier releases.
///
/// `received` MUST be the identity's cumulative beta read from the ledger state (the
/// per-identity beta total the settlement writes), never a value from the request: the cap
/// is applied to it, so a stale or zero `received` would let an identity pass the cap across
/// releases. The duplicate check below only covers one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BetaClaim {
    /// The membership token id.
    pub identity: u64,
    pub tier: u8,
    pub received: u128,
}

/// The outcome of one beta allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BetaAllocation {
    /// Per claim, in claim order.
    pub amounts: Vec<u128>,
    /// Paid per tier, tier 0 first (the tier accounting carried to beta close).
    pub per_tier: Vec<u128>,
    /// Not allocated (cap clamps and rounding): stays in the emission pool.
    pub returned_to_pool: u128,
}

/// The beta pool: the maximum beta release, BETA_RELEASE_PER_MONTH x BETA_DURATION_MAX_MONTHS,
/// in grains (from the generated constants).
pub fn beta_pool() -> Result<u128, SplitError> {
    g::BETA_RELEASE_SALT_PER_MONTH
        .checked_mul(g::GRAINS_PER_SALT)
        .and_then(|v| v.checked_mul(g::BETA_DURATION_MAX_MONTHS))
        .ok_or(SplitError::Overflow)
}

/// The per-identity cap for a beta pool of `beta_pool` grains (INV-E9).
pub fn identity_cap(beta_pool: u128) -> Result<u128, SplitError> {
    beta_pool
        .checked_mul(g::BETA_PER_IDENTITY_CAP_BPS)
        .and_then(|v| v.checked_div(10_000))
        .ok_or(SplitError::Overflow)
}

/// Allocate one beta `release` to `claims` pro rata to their tier multipliers, each clamped
/// so its cumulative beta stays within the identity cap of `beta_pool` (the node passes
/// [`beta_pool`]; a test may pass a scaled pool).
pub fn allocate_beta(
    release: u128,
    beta_pool: u128,
    claims: &[BetaClaim],
    tiers: &TierTable,
) -> Result<BetaAllocation, SplitError> {
    if release > beta_pool {
        return Err(SplitError::ReleaseAboveBetaPool);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut weight: u128 = 0;
    for c in claims {
        if !seen.insert(c.identity) {
            return Err(SplitError::DuplicateIdentity(c.identity));
        }
        weight = weight
            .checked_add(tiers.mult(c.tier)?)
            .ok_or(SplitError::Overflow)?;
    }
    let cap = identity_cap(beta_pool)?;
    let mut amounts = Vec::with_capacity(claims.len());
    let mut per_tier = vec![0u128; tiers.len()];
    let mut paid: u128 = 0;
    for c in claims {
        let raw = release
            .checked_mul(tiers.mult(c.tier)?)
            .and_then(|v| v.checked_div(weight))
            .ok_or(SplitError::Overflow)?;
        let amt = raw.min(cap.saturating_sub(c.received));
        if let Some(t) = per_tier.get_mut(usize::from(c.tier)) {
            *t = t.checked_add(amt).ok_or(SplitError::Overflow)?;
        }
        paid = paid.checked_add(amt).ok_or(SplitError::Overflow)?;
        amounts.push(amt);
    }
    Ok(BetaAllocation {
        amounts,
        per_tier,
        returned_to_pool: release.checked_sub(paid).ok_or(SplitError::Overflow)?,
    })
}
