// PANIC-S1 G2: production code in this crate may not panic. Every panic class is
// denied outside tests; a genuine invariant needs an item-level #[allow] with an
// `// INVARIANT:` comment (enforced by scripts/ci/panic_invariant_tripwire.sh).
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
// citrate/core/consensus/src/lib.rs

pub mod acceptance;
pub mod block_sidecars;
pub mod chain_selection;
pub mod checkpoint;
pub mod checkpoint_gadget;
pub mod clock_epoch;
pub mod crypto;
pub mod dag_store;
pub mod ecvrf;
pub mod finality;
pub mod genesis_params;
pub mod ghostdag;
pub mod hardening;
pub mod native_sig;
pub mod ordering;
pub mod pq_consensus;
pub mod slots;
pub mod tip_selection;
#[rustfmt::skip]
pub mod tok1b_cut;
pub mod tok1b_eoa;
pub mod tok1b_hardening;
pub mod tok1b_profile;
pub mod tx_auth;
pub mod tx_size;
pub mod types;
pub mod vrf;
pub mod vrf_encoding;

pub use chain_selection::{ChainSelectionError, ChainSelector, ChainState, ReorgEvent};
pub use checkpoint::{CheckpointConfig, CheckpointError, CheckpointManager, CheckpointVote};
pub use dag_store::{DagStats, DagStore, DagStoreError, KvStore};
pub use ecvrf::{EcvrfError, EcvrfProof};
pub use finality::{FinalityConfig, FinalityError, FinalityEvent, FinalityStatus, FinalityTracker};
pub use ghostdag::{GhostDag, GhostDagError};
pub use ordering::{
    consensus_ordered_mergeset, OrderedBlockRange, OrderedMember, OrderingError, TotalOrdering,
    TransactionRef,
};
pub use tip_selection::{ParentSelector, SelectionStrategy, TipSelectionError, TipSelector};
pub use types::*;
pub use vrf::{LeaderElection, Validator, VrfError, VrfProposerSelector};
