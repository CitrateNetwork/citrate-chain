// citrate/core/execution/src/lib.rs

// Re-export modules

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
pub mod acceptance;
pub mod activation;
pub mod agent_fork;
pub mod exact_code;
pub mod mpt_state_root;
pub mod storage_root_hardening;
pub mod supply_hardening;
pub mod tok1b_exec;
/// TOK1B ECON-S1 E1-1 part 2, E1-2: emission settlement on the TOK1B genesis only.
pub mod tok1b_settlement;

/// PBA-L1a-003: consensus-affecting cargo features of THIS build of the
/// execution crate. Dependent binaries assert on these at compile time (a
/// feature can be switched on through `--features citrate-execution/<f>`
/// without touching the binary's own feature list).
pub mod build_features {
    /// `halo2-substrate`: live 0x0108 verifier.
    pub const HALO2_SUBSTRATE: bool = cfg!(feature = "halo2-substrate");
    /// `commd-fold-verify`: live 0x0130 verifier.
    pub const COMMD_FOLD_VERIFY: bool = cfg!(feature = "commd-fold-verify");

    /// Execution behaviours that differ from the chain-40204 fleet build and
    /// switch on ONLY at `pba_hardening_height` (below it, execution is
    /// byte-identical to the fleet). Reported by the node's consensus
    /// manifest so fleet builds can be diffed rule by rule.
    pub const ACTIVATION_GATED: &[&str] = &[
        "0x0130 fold-verify precompile (verifier live)",
        "0x0109 merkle proof index/depth check",
        "0x0110 gas priced on n x dim",
        "reserved precompile addresses fail",
        "in-block model inference disabled",
    ];
}
pub mod address_utils;
pub mod block_rewards;
pub mod crypto;
pub mod executor;
pub mod inference;
pub mod metrics;
pub mod parallel;
pub mod precompiles;
pub mod revm_adapter;
pub mod sim_override;
pub mod state;
pub mod tensor;
pub mod trace;
pub mod types;

// Multi-Version Concurrency Control (MVCC) primitives. Unconditional
// as of Sprint P950-A-3 (2026-04-21): the former `mvcc` feature flag
// has been removed, and the executor's tokio::sync::Mutex-serialized
// path is deleted. See specs/tla/consensus/ExecutorMVCC.tla for the
// verified design.
pub mod mvcc;
/// ZK proof circuits (Groth16 + arkworks).
///
/// **EXPERIMENTAL**: Circuit implementations use simplified/placeholder logic.
/// Production Groth16 verification is gated behind the `zkp_production` feature
/// in `core/mcp`. The circuits here (inference proof, state transition, gradient
/// proof) use hardcoded parameters and placeholder commitments.
///
/// See `core/mcp/src/verification.rs` for the feature-gated dispatch.
pub mod zkp;

// Integration tests
#[cfg(test)]
mod address_derivation_integration_test;

pub use types::{
    AccessPolicy, AccountState, Address, ExecutionError, GasSchedule, JobId, JobStatus, Log,
    ModelId, ModelMetadata, ModelState, TrainingJob, TransactionReceipt, TransactionType,
    UsageStats,
};

// Re-export Hash from consensus for MCP to use
pub use citrate_consensus::types::Hash;

pub use state::{AccountManager, StateDB, StateRoot, Trie};

pub use executor::{ExecutionContext, Executor, InferenceService, DEFAULT_CHAIN_ID};
pub use inference::metal_runtime::{MetalCapabilities, MetalRuntime};
pub use parallel::ParallelExecutor;
pub use precompiles::{PrecompileExecutor, PrecompileResult};
