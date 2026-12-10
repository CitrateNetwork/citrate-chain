// citrate/core/economics/src/lib.rs

// PANIC-S1 G2: production code in this crate may not panic (tests excepted).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::string_slice
    )
)]

pub mod dynamic_pricing;
pub mod enhanced_rewards;
pub mod estimator;
/// TOK1B constants generated from economics/salt-economics.toml (scripts/econ/econ_gen.py).
pub mod generated;
pub mod genesis;
pub mod governance;
pub mod institutional;
pub mod nonce_floor;
pub mod r1006;
pub mod r1007;
pub mod revenue_sharing;
pub mod rewards;
pub mod slashing;
pub mod tok1b;
/// TOK1B ECON-S1 E1-1: the one time-based emission rule (TOK1B genesis only).
pub mod tok1b_emission;
/// TOK1B ECON-S1 E1-4: the 60/40 split and beta tier accounting (TOK1B genesis only).
pub mod tok1b_split;
/// TOK1B GenesisCheck over every block-0 state write: funded-address classes, code pins, the
/// GenesisCheck result gate (owner decision 2026-12-08T15:30Z).
pub mod tok1b_block0;
#[rustfmt::skip]
pub mod tok1b_cut;
pub mod tok1b_inputs;
/// TOK1B GenesisCheck PQ-HOLDERS and the per-genesis tables (B22).
pub mod tok1b_pq;
/// TOK1B GenesisCheck: the builder re-verifies every block-0 validator's ML-DSA-65 proof of
/// possession from the ceremony book.
pub mod tok1b_validators;
pub mod token;
pub mod unified_economics;

pub use dynamic_pricing::{
    DynamicPricingConfig, DynamicPricingManager, OperationType, PriceChange, PriceTrend,
    PricingUpdate, UtilizationMetrics,
};
pub use enhanced_rewards::{
    AIContribution, EnhancedRewardConfig, NetworkHealth, ValidatorPerformance,
};
pub use estimator::{
    EstimationParams, InstitutionalRewardEstimator, MonthlyProjection, RewardEstimation,
};
pub use genesis::{GenesisAccount, GenesisConfig};
pub use governance::{
    GovernanceConfig, GovernanceManager, MarketplaceAction, Proposal, ProposalStatus, ProposalType,
    ProposalUpdate, Vote, VoteType, VotingDelegation,
};
pub use institutional::{
    InstitutionalOperatorProfile, InstitutionalRewardBreakdown, InstitutionalRewardCalculator,
    InstitutionalRewardConfig, InstitutionalRewardType,
};
pub use revenue_sharing::{
    PerformanceMetrics, RevenueDistribution, RevenueEvent, RevenuePool, RevenueShareConfig,
    RevenueShareManager, StakeholderContribution, StakeholderType,
};
pub use rewards::{BlockReward, RewardCalculator, RewardConfig};
pub use slashing::{
    InstitutionalSlashingConfig, InstitutionalSlashingManager, OperatorSlashingState,
    SlashingOffense, SlashingRecord,
};
pub use token::{Token, TokenConfig, DECIMALS};
pub use unified_economics::{
    BlockEconomicUpdate, EconomicState, UnifiedEconomicsConfig, UnifiedEconomicsManager,
    VotingPower,
};

use primitive_types::U256;

/// Native token symbol
pub const TOKEN_SYMBOL: &str = "SALT";

/// Native token name
pub const TOKEN_NAME: &str = "Citrate";

/// Total supply cap: 1 billion SALT, the TOK1B genesis (supply.max_supply_salt in
/// economics/salt-economics.toml, generated as [`generated::SUPPLY_MAX_SUPPLY_SALT`]; the
/// const assertion below fails the build on any drift). `TokenConfig::default` and
/// `GenesisConfig::validate` derive the wei cap from it. The 1T SALT profiles of the
/// r1005..r1007 testnets are refused by a build with this cap
/// ([`genesis::retired_profile`]).
pub const TOTAL_SUPPLY: u128 = 1_000_000_000;
const _: () = assert!(TOTAL_SUPPLY == generated::SUPPLY_MAX_SUPPLY_SALT);

/// 10^DECIMALS: wei per SALT.
#[cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic
    )
)]
/// `a × b ÷ d` for non-consensus economics (RPC estimates, policy math): the
/// product saturates instead of overflowing and a zero divisor yields zero, so no
/// input can panic the caller. Consensus reward math (`rewards.rs`) does NOT use
/// this; it rejects on overflow (PANIC-S1 D3).
pub fn mul_div(a: U256, b: U256, d: U256) -> U256 {
    a.saturating_mul(b).checked_div(d).unwrap_or_default()
}

/// `n` whole SALT in wei, saturating.
pub fn salt(n: u64) -> U256 {
    U256::from(n).saturating_mul(wei_per_salt())
}

pub fn wei_per_salt() -> U256 {
    // 10^18 < 2^60: the checked form cannot fail; it just keeps that a proof.
    U256::from(10u8)
        .checked_pow(U256::from(DECIMALS))
        .unwrap_or(U256::MAX)
}

/// Convert SALT amount to wei (smallest unit).
///
/// Total: u64::MAX * 10^18 < 2^124, far below U256::MAX, so the multiply can
/// never overflow for any `u64` input.
#[cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic
    )
)]
pub fn latt_to_wei(latt: u64) -> U256 {
    U256::from(latt)
        .checked_mul(wei_per_salt())
        .unwrap_or(U256::MAX)
}

/// Convert wei to whole SALT, or `None` if the SALT amount does not fit a `u64`
/// (above ~1.8e19 SALT, far beyond the 1e12 SALT total supply). PANIC-S1: the
/// old `as_u64()` panicked on such input; callers must now handle it.
#[cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic
    )
)]
pub fn wei_to_latt(wei: U256) -> Option<u64> {
    let salt = wei.checked_div(wei_per_salt())?;
    u64::try_from(salt).ok()
}

#[cfg(test)]
mod panic_s1_tests {
    use super::*;

    #[test]
    fn wei_to_latt_is_total() {
        assert_eq!(wei_to_latt(latt_to_wei(12_345)), Some(12_345));
        assert_eq!(wei_to_latt(U256::zero()), Some(0));
        assert_eq!(
            wei_to_latt(U256::MAX),
            None,
            "beyond u64 SALT is None, never a panic"
        );
        assert_eq!(latt_to_wei(u64::MAX), U256::from(u64::MAX) * wei_per_salt());
    }
}
