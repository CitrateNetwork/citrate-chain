// citrate/core/economics/src/tok1b_emission.rs
//
// TOK1B ECON-S1 E1-1: the ONE time-based emission rule of the TOK1B genesis.
//
// WHAT IT REPLACES (on the TOK1B genesis only)
//   The r1005..r1007 reward path mints a per-height subsidy halved by an integer shift
//   (`RewardCalculator`, `block_reward >> halvings`) and skims a treasury slice to the
//   `0x11..11` placeholder address, and the validator registry pays a second flat
//   `blockSubsidy` through `creditReward`. On the TOK1B genesis both become this one rule:
//   a per-second schedule from `salt-economics.toml`, paid out of the EMISSION_POOL bucket
//   (never minted, INV-S1). The legacy path stays unchanged for every genesis without a
//   TOK1B emission profile (`citrate_consensus::tok1b_profile`), so r1006/r1007 replay and
//   produce exactly as before.
//
// THE RULE (specs/tla/tok1b/EmissionClock.tla; refines Emission.tla of SPEC-S1 T1-2)
//   * The emission clock of a block is max(previous clock, median of the last W producer
//     timestamps): monotone, and one producer cannot move it.
//   * Owed(c) = beta(c) + base(c):
//       beta: BETA_RELEASE per month from the beta start, flat, until T0, for at most
//             BETA_DURATION_MAX months (INV-E7);
//       base: from T0 only (INV-E2); halving epoch k releases its schedule amount (the
//             generated EMISSION_SCHEDULE, then the floor epoch) spread evenly over the
//             epoch (INV-E1, INV-E3).
//   * A block pays Owed(clock') - Owed(clock), beta first, limited by the pool balance, so
//     per-block payments telescope to Owed(clock) and stop exactly at exhaustion (INV-E4).
//
// Every amount comes from `crate::generated` (economics/salt-economics.toml); nothing here
// writes a SALT amount.

use crate::generated as g;

/// Errors of the emission rule. Each one rejects the block's settlement deterministically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmissionError {
    /// The clock window is empty or of even length (a median needs an odd count).
    BadWindow(usize),
    /// A payment was requested for a clock that moved backwards.
    ClockWentBack { from: u64, to: u64 },
    /// The schedule's T0 is before the beta start.
    T0BeforeBetaStart,
    /// A generated constant does not fit the type the rule computes in.
    ConstantOutOfRange(&'static str),
    /// An intermediate value overflowed (not reachable with the generated constants).
    Overflow(&'static str),
}

impl std::fmt::Display for EmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadWindow(n) => write!(
                f,
                "emission clock window of {n} timestamps (need odd, >= 1)"
            ),
            Self::ClockWentBack { from, to } => {
                write!(f, "emission clock went back from {from} to {to}")
            }
            Self::T0BeforeBetaStart => write!(f, "mainnet T0 is before the beta start"),
            Self::ConstantOutOfRange(n) => write!(f, "generated constant {n} out of range"),
            Self::Overflow(w) => write!(f, "emission arithmetic overflow: {w}"),
        }
    }
}

impl std::error::Error for EmissionError {}

/// The schedule parameters in grains and seconds. [`EmissionParams::tok1b`] builds them from
/// the generated constants; the fields are public so the supply-scale test can derive a
/// scaled copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmissionParams {
    /// One month (`units.seconds_per_month`).
    pub seconds_per_month: u64,
    /// One halving epoch (`emission.halving_period_months` months).
    pub halving_period_secs: u64,
    /// Base release per halving epoch, from T0 (`EMISSION_SCHEDULE_SALT` in grains).
    pub epoch_schedule_grains: Vec<u128>,
    /// Release of every epoch after the table (`floor_salt_per_year` x years per epoch).
    pub floor_epoch_grains: u128,
    /// Flat beta release per month (`beta.release_salt_per_month` in grains).
    pub beta_per_month_grains: u128,
    /// Longest beta (`beta.duration_max_months`).
    pub beta_max_months: u64,
}

impl EmissionParams {
    /// The TOK1B parameters, from `crate::generated` (economics/salt-economics.toml), or
    /// which generated constant does not fit. The node builds them once at start-up and
    /// refuses to start on an error.
    pub fn tok1b() -> Result<Self, EmissionError> {
        let to_u64 = |v: u128, name: &'static str| {
            u64::try_from(v).map_err(|_| EmissionError::ConstantOutOfRange(name))
        };
        let seconds_per_month = to_u64(g::UNITS_SECONDS_PER_MONTH, "UNITS_SECONDS_PER_MONTH")?;
        let months = to_u64(
            g::EMISSION_HALVING_PERIOD_MONTHS,
            "EMISSION_HALVING_PERIOD_MONTHS",
        )?;
        let halving_period_secs = seconds_per_month
            .checked_mul(months)
            .ok_or(EmissionError::ConstantOutOfRange("halving period seconds"))?;
        let grains = |salt: u128, name: &'static str| {
            salt.checked_mul(g::GRAINS_PER_SALT)
                .ok_or(EmissionError::ConstantOutOfRange(name))
        };
        let epoch_schedule_grains = g::EMISSION_SCHEDULE_SALT
            .iter()
            .map(|s| grains(*s, "EMISSION_SCHEDULE_SALT"))
            .collect::<Result<Vec<_>, _>>()?;
        let years_per_epoch = g::EMISSION_HALVING_PERIOD_MONTHS
            .checked_div(12)
            .ok_or(EmissionError::ConstantOutOfRange("years per epoch"))?;
        let floor_epoch_grains = grains(
            g::EMISSION_FLOOR_SALT_PER_YEAR,
            "EMISSION_FLOOR_SALT_PER_YEAR",
        )?
        .checked_mul(years_per_epoch)
        .ok_or(EmissionError::ConstantOutOfRange("floor epoch"))?;
        Ok(Self {
            seconds_per_month,
            halving_period_secs,
            epoch_schedule_grains,
            floor_epoch_grains,
            beta_per_month_grains: grains(
                g::BETA_RELEASE_SALT_PER_MONTH,
                "BETA_RELEASE_SALT_PER_MONTH",
            )?,
            beta_max_months: to_u64(g::BETA_DURATION_MAX_MONTHS, "BETA_DURATION_MAX_MONTHS")?,
        })
    }
}

/// When the clocks start: the beta start (the TOK1B genesis) and mainnet T0, which is unset
/// until mainnet activation (data source: the genesis's compiled
/// `citrate_consensus::tok1b_profile::Tok1bEmissionProfile`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmissionSchedule {
    pub beta_start: u64,
    pub mainnet_t0: Option<u64>,
}

impl EmissionSchedule {
    fn checked_t0(&self) -> Result<Option<u64>, EmissionError> {
        match self.mainnet_t0 {
            Some(t0) if t0 < self.beta_start => Err(EmissionError::T0BeforeBetaStart),
            t => Ok(t),
        }
    }
}

/// What one block pays out of the emission pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlockEmission {
    /// Beta release (INV-E7).
    pub beta: u128,
    /// Base schedule release (INV-E1).
    pub base: u128,
}

impl BlockEmission {
    /// Beta plus base. Never more than the pool balance the block was given.
    pub fn total(&self) -> u128 {
        self.beta.saturating_add(self.base)
    }
}

/// The release of halving epoch `k` after T0: the schedule table, then the floor epoch.
pub fn epoch_amount(p: &EmissionParams, k: u32) -> u128 {
    usize::try_from(k)
        .ok()
        .and_then(|i| p.epoch_schedule_grains.get(i).copied())
        .unwrap_or(p.floor_epoch_grains)
}

/// The emission clock after a block whose window holds the last W producer timestamps
/// (including its own): max(previous clock, median). The window length is odd and >= 1.
pub fn advance_clock(prev_clock: u64, window: &[u64]) -> Result<u64, EmissionError> {
    let n = window.len();
    if n == 0 || n.checked_rem(2) != Some(1) {
        return Err(EmissionError::BadWindow(n));
    }
    let mut sorted = window.to_vec();
    sorted.sort_unstable();
    let median = sorted
        .get(n.checked_div(2).unwrap_or_default())
        .copied()
        .ok_or(EmissionError::BadWindow(n))?;
    Ok(prev_clock.max(median))
}

/// Cumulative beta release at clock `c` (INV-E7): flat per month from the beta start, ending
/// at T0 or after the maximum beta duration.
pub fn beta_owed(p: &EmissionParams, s: &EmissionSchedule, c: u64) -> Result<u128, EmissionError> {
    let t0 = s.checked_t0()?;
    let end = match t0 {
        Some(t0) => c.min(t0),
        None => c,
    };
    let elapsed = u128::from(end.saturating_sub(s.beta_start));
    let month = u128::from(p.seconds_per_month);
    let max = u128::from(p.beta_max_months)
        .checked_mul(month)
        .ok_or(EmissionError::Overflow("beta duration"))?;
    p.beta_per_month_grains
        .checked_mul(elapsed.min(max))
        .ok_or(EmissionError::Overflow("beta owed"))?
        .checked_div(month)
        .ok_or(EmissionError::Overflow("beta month is zero"))
}

/// Cumulative base release at clock `c` (INV-E1, INV-E2, INV-E3): zero without T0 or at or
/// before it; then whole epochs plus the current epoch pro rata (floored).
pub fn base_owed(p: &EmissionParams, s: &EmissionSchedule, c: u64) -> Result<u128, EmissionError> {
    let Some(t0) = s.checked_t0()? else {
        return Ok(0);
    };
    let d = u128::from(c.saturating_sub(t0));
    let period = u128::from(p.halving_period_secs);
    let k = d
        .checked_div(period)
        .ok_or(EmissionError::Overflow("halving period is zero"))?;
    let rem = d
        .checked_rem(period)
        .ok_or(EmissionError::Overflow("halving period is zero"))?;
    // Whole epochs: the table entries below k, then floor epochs for the rest.
    let table_len = u128::try_from(p.epoch_schedule_grains.len())
        .map_err(|_| EmissionError::Overflow("table length"))?;
    let in_table = k.min(table_len);
    let in_table_n =
        usize::try_from(in_table).map_err(|_| EmissionError::Overflow("table index"))?;
    let mut whole: u128 = 0;
    for a in p.epoch_schedule_grains.iter().take(in_table_n) {
        whole = whole
            .checked_add(*a)
            .ok_or(EmissionError::Overflow("table sum"))?;
    }
    let floor_epochs = k.saturating_sub(table_len);
    whole = p
        .floor_epoch_grains
        .checked_mul(floor_epochs)
        .and_then(|f| whole.checked_add(f))
        .ok_or(EmissionError::Overflow("floor epochs"))?;
    let current = u32::try_from(k).map_or(p.floor_epoch_grains, |k| epoch_amount(p, k));
    let partial = current
        .checked_mul(rem)
        .ok_or(EmissionError::Overflow("partial epoch"))?
        .checked_div(period)
        .ok_or(EmissionError::Overflow("halving period is zero"))?;
    whole
        .checked_add(partial)
        .ok_or(EmissionError::Overflow("base owed"))
}

/// What a block whose emission clock moves from `from` to `to` pays, limited by `pool`
/// (the EMISSION_POOL holder's balance before the block): beta first, then base.
pub fn block_emission(
    p: &EmissionParams,
    s: &EmissionSchedule,
    from: u64,
    to: u64,
    pool: u128,
) -> Result<BlockEmission, EmissionError> {
    if to < from {
        return Err(EmissionError::ClockWentBack { from, to });
    }
    let db = beta_owed(p, s, to)?.saturating_sub(beta_owed(p, s, from)?);
    let d_base = base_owed(p, s, to)?.saturating_sub(base_owed(p, s, from)?);
    let beta = db.min(pool);
    let base = d_base.min(pool.saturating_sub(beta));
    Ok(BlockEmission { beta, base })
}

// ── E1-1 part 2: the rule the executor runs (TOK1B genesis only) ─────────────────────────
//
// The node builds a `Tok1bRule` from the genesis's compiled TOK1B emission profile
// (`citrate_consensus::tok1b_profile::emission_profile_for_genesis`) and publishes it with
// `citrate_execution::tok1b_settlement::set_tok1b_emission_rule`. A genesis without a profile
// (r1005..r1007) installs nothing and keeps the legacy settlement.

/// Why a TOK1B emission profile cannot be run. The node refuses to start on any of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleError {
    /// The profile's own consistency check failed.
    Profile(citrate_consensus::tok1b_profile::ProfileError),
    /// The profile's clock window differs from `emission.clock_median_window` (owner
    /// 2026-11-30 06:45Z: 11).
    WindowNotGenerated { profile: u32, generated: u128 },
    /// Mainnet T0 is earlier than the beta start plus `beta.duration_min_months` (paper
    /// E.9; EmissionClock.tla `Activate`).
    T0BeforeMinimumBeta { t0: u64, earliest: u64 },
    /// A generated constant does not fit, or the parameters cannot be built.
    Params(EmissionError),
    /// The genesis is a TOK1B genesis (its block 0 holds the whole cap) but has no emission
    /// profile: the legacy settlement would mint past the cap (crosswalk X17).
    NoProfileOnTok1bGenesis,
    /// Spec review D4: the compiled mainnet T0 is earlier than the emission clock the chain has
    /// already reached, so the base schedule between T0 and that clock would never be
    /// released (and beta paid after T0 not deducted). Refused at node start-up.
    T0BeforeChainClock { t0: u64, clock: u128 },
    /// The emission clock slot of the pool holder is not a 32-byte word.
    ClockSlotMalformed,
}

impl std::fmt::Display for RuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Profile(e) => write!(f, "TOK1B emission profile: {e}"),
            Self::WindowNotGenerated { profile, generated } => write!(
                f,
                "TOK1B emission clock window {profile} != generated \
                 EMISSION_CLOCK_MEDIAN_WINDOW {generated}"
            ),
            Self::T0BeforeMinimumBeta { t0, earliest } => write!(
                f,
                "TOK1B mainnet T0 {t0} is before the minimum beta end {earliest}"
            ),
            Self::Params(e) => write!(f, "TOK1B emission parameters: {e}"),
            Self::T0BeforeChainClock { t0, clock } => write!(
                f,
                "TOK1B compiled mainnet T0 {t0} is earlier than the chain's emission clock \
                 {clock}: the base schedule between them would be skipped, so the node refuses \
                 to start (D4); ship a T0 at or after the clock at activation"
            ),
            Self::ClockSlotMalformed => {
                write!(
                    f,
                    "TOK1B emission clock slot of the pool holder is malformed"
                )
            }
            Self::NoProfileOnTok1bGenesis => write!(
                f,
                "TOK1B genesis without a TOK1B emission profile: block 0 holds the 1B cap and \
                 the legacy settlement mints, so the node refuses to start (X17)"
            ),
        }
    }
}

impl std::error::Error for RuleError {}

/// The TOK1B emission rule of one genesis, as the executor's settlement runs it.
#[derive(Debug, Clone)]
pub struct Tok1bRule {
    params: EmissionParams,
    schedule: EmissionSchedule,
    pool_holder: [u8; 20],
    /// D1: the ValidatorRegistryV2 whose operator owners are the payees.
    validator_registry: [u8; 20],
    window: u32,
    supply_cap: u128,
    pool_allocation: u128,
}

impl Tok1bRule {
    /// Build the rule from a compiled profile and the generated constants, or refuse.
    pub fn from_profile(
        profile: &citrate_consensus::tok1b_profile::Tok1bEmissionProfile,
    ) -> Result<Self, RuleError> {
        profile.validate().map_err(RuleError::Profile)?;
        if u128::from(profile.clock_window) != g::EMISSION_CLOCK_MEDIAN_WINDOW {
            return Err(RuleError::WindowNotGenerated {
                profile: profile.clock_window,
                generated: g::EMISSION_CLOCK_MEDIAN_WINDOW,
            });
        }
        let params = EmissionParams::tok1b().map_err(RuleError::Params)?;
        if let Some(t0) = profile.mainnet_t0_secs {
            let min_months = u64::try_from(g::BETA_DURATION_MIN_MONTHS).map_err(|_| {
                RuleError::Params(EmissionError::ConstantOutOfRange(
                    "BETA_DURATION_MIN_MONTHS",
                ))
            })?;
            let earliest = params
                .seconds_per_month
                .checked_mul(min_months)
                .and_then(|d| profile.beta_start_secs.checked_add(d))
                .ok_or(RuleError::Params(EmissionError::Overflow(
                    "minimum beta end",
                )))?;
            if t0 < earliest {
                return Err(RuleError::T0BeforeMinimumBeta { t0, earliest });
            }
        }
        let pool_allocation = g::ALLOCATION
            .iter()
            .find(|(id, _, _)| *id == "EMISSION_POOL")
            .map(|(_, _, grains)| *grains)
            .ok_or(RuleError::Params(EmissionError::ConstantOutOfRange(
                "ALLOCATION EMISSION_POOL",
            )))?;
        Ok(Self {
            params,
            schedule: EmissionSchedule {
                beta_start: profile.beta_start_secs,
                mainnet_t0: profile.mainnet_t0_secs,
            },
            pool_holder: profile.emission_pool_holder,
            validator_registry: profile.validator_registry_v2,
            window: profile.clock_window,
            supply_cap: g::MAX_SUPPLY_GRAINS,
            pool_allocation,
        })
    }

    /// One block's release (see [`citrate_execution::tok1b_settlement::Tok1bEmissionRule::step`]):
    /// the clock advances over the window, the schedule delta is released (beta first, then
    /// base, limited by `pool_available`), and the consensus share (INV-E6, `tok1b_split`)
    /// is the part paid out.
    pub fn release(
        &self,
        prev_clock: u64,
        window: &[u64],
        pool_available: u128,
    ) -> Result<citrate_execution::tok1b_settlement::Tok1bRelease, String> {
        let new_clock = advance_clock(prev_clock, window).map_err(|e| e.to_string())?;
        let e = block_emission(
            &self.params,
            &self.schedule,
            prev_clock,
            new_clock,
            pool_available,
        )
        .map_err(|e| e.to_string())?;
        let released = e.total();
        let split = crate::tok1b_split::split(released).map_err(|e| e.to_string())?;
        Ok(citrate_execution::tok1b_settlement::Tok1bRelease {
            new_clock,
            released,
            consensus: split.consensus,
            beta: e.beta,
        })
    }
}

impl citrate_execution::tok1b_settlement::Tok1bEmissionRule for Tok1bRule {
    fn pool_holder(&self) -> citrate_execution::types::Address {
        citrate_execution::types::Address(self.pool_holder)
    }
    fn beta_start(&self) -> u64 {
        self.schedule.beta_start
    }
    fn window(&self) -> usize {
        usize::try_from(self.window).unwrap_or(0)
    }
    fn supply_cap(&self) -> u128 {
        self.supply_cap
    }
    fn pool_allocation(&self) -> u128 {
        self.pool_allocation
    }
    fn validator_registry(&self) -> citrate_execution::types::Address {
        citrate_execution::types::Address(self.validator_registry)
    }
    fn beta_identity_cap(&self) -> u128 {
        // Built from generated constants at rule construction time would be equivalent; a
        // constant that cannot be computed caps every identity at zero (fail closed).
        crate::tok1b_split::beta_pool()
            .and_then(crate::tok1b_split::identity_cap)
            .unwrap_or(0)
    }
    fn step(
        &self,
        prev_clock: u64,
        window: &[u64],
        pool_available: u128,
    ) -> Result<citrate_execution::tok1b_settlement::Tok1bRelease, String> {
        self.release(prev_clock, window, pool_available)
    }
}

/// The rule for a genesis with emission profile `profile`; `tok1b_genesis` says whether the
/// genesis is a TOK1B genesis (`citrate_consensus::tok1b_hardening::is_tok1b_genesis`). No
/// profile: no rule (the legacy settlement), EXCEPT on a TOK1B genesis, where it is an error
/// (X17: its block 0 holds the whole cap, so a minting settlement would exceed it).
pub fn resolve_rule(
    profile: Option<citrate_consensus::tok1b_profile::Tok1bEmissionProfile>,
    tok1b_genesis: bool,
) -> Result<Option<Tok1bRule>, RuleError> {
    match profile {
        Some(p) => Tok1bRule::from_profile(&p).map(Some),
        None if tok1b_genesis => Err(RuleError::NoProfileOnTok1bGenesis),
        None => Ok(None),
    }
}

/// Resolve and publish the TOK1B emission rule for the genesis this node loaded, before any
/// execution component runs. Returns whether it is on. A genesis without a profile publishes
/// nothing (the legacy settlement) unless it is a TOK1B genesis, which is an error; a profile
/// the rule refuses is an error (the node must not start).
pub fn init_for_genesis(chain_id: u64, genesis: Option<&[u8; 32]>) -> Result<bool, RuleError> {
    let profile = genesis
        .and_then(|g| citrate_consensus::tok1b_profile::emission_profile_for_genesis(chain_id, g));
    let tok1b = citrate_consensus::tok1b_hardening::is_tok1b_genesis(chain_id, genesis);
    let rule = resolve_rule(profile, tok1b);
    // Nothing stays published from an earlier resolution if this one fails.
    citrate_execution::tok1b_settlement::set_tok1b_emission_rule(None);
    match rule? {
        None => Ok(false),
        Some(rule) => {
            citrate_execution::tok1b_settlement::set_tok1b_emission_rule(Some(
                std::sync::Arc::new(rule),
            ));
            Ok(true)
        }
    }
}

/// Spec review D4 (lead decision 2026-12-09; a start-up check, not a consensus rule): at
/// activation, a compiled mainnet T0 must not be earlier than the emission clock the chain has
/// already reached. `clock_word` is the pool holder's clock slot as stored (`None` before the
/// first TOK1B settlement, when the clock is still the beta start).
pub fn check_mainnet_t0_against_clock(
    t0: Option<u64>,
    clock_word: Option<&[u8]>,
) -> Result<(), RuleError> {
    let (Some(t0), Some(w)) = (t0, clock_word) else {
        return Ok(());
    };
    let clock =
        citrate_execution::tok1b_settlement::unword(w).ok_or(RuleError::ClockSlotMalformed)?;
    if clock > u128::from(t0) {
        return Err(RuleError::T0BeforeChainClock { t0, clock });
    }
    Ok(())
}
