// citrate/node/src/canonical_apply.rs
//
// EXECUTE-ON-RECEIVE — step 2: the applied-tip pointer + fast-path driver.
//
// The node has historically had NO execute-on-receive: received blocks were
// DAG-admitted and their bytes persisted, but their transactions were never
// executed, so world state advanced ONLY via local production. This module
// closes that gap for the common case — linear canonical growth — by wiring
// `Executor::apply_block` into the receive path behind a persisted "applied
// tip" pointer.
//
// Design & invariants: docs/consensus/EXECUTE_ON_RECEIVE_state_application.md.
// Reroll activation (v2 headers): docs/consensus/REROLL_ADDENDUM_*.md.
//
// Concurrency: `apply_block` takes an executor snapshot, executes, verifies the
// state root, then persists-or-restores. It is therefore NOT safe to run
// concurrently with the producer's own execute→persist (a snapshot could
// capture, and a restore roll back, the producer's in-flight state). A single
// `Arc<Mutex<AppliedTip>>` serializes ALL state-advancing operations: the
// node's drain task (`drive_drain`, woken by admission through
// `request_drain`) and the producer, which holds the SAME lock (via
// `advance_lock()`) across its build critical section, updating the tip inline
// before releasing it. Received blocks are never executed on the P2P message
// loop (r1007 devnet, 2026-11-08: one slow apply there shed NewBlock and
// tripped the stall watchdog); `apply_received` remains for callers that apply
// one block directly (tools, tests).
//
// Reward reproducibility: a receiver can only reproduce a block's `state_root`
// if it credits the exact same block rewards the producer did. The enhanced
// economics reward path reads node-local, non-consensus state (staking manager,
// f64 reputation, dynamic pricing) and is NOT reproducible — so under
// execute-on-receive (v2 headers) the producer MUST use the deterministic basic
// reward path, which is a pure function of `header.height` + `transactions`.
// This module recomputes that same basic reward to build the credit list.

// PANIC-S1 G2: block production / apply / sync path (T1); panic-free outside tests.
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

use std::sync::Arc;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;

use citrate_consensus::dag_store::DagStore;
use citrate_consensus::ghostdag::GhostDag;
use citrate_consensus::types::{Block, Hash};
use citrate_economics::{RewardCalculator, RewardConfig};
use citrate_execution::executor::{ReceiptIndexBatch, ReceiptReconcileMarker};
use citrate_execution::state::state_db::StoragePreImage;
use citrate_execution::state::StateSnapshot;
use citrate_execution::types::ExecutionError;
use citrate_execution::Executor;
use citrate_storage::chain::StoredReceipt;
use citrate_storage::StorageManager;
#[cfg(test)]
use primitive_types::U256;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

/// Reorg (undo) window: the deepest fork point, below the applied tip, the
/// applied chain can be switched across in place. It equals the DAG prune
/// retention (ADR-2026-11-03 CV-7a, spec 06 §4.2: undo window = PRUNING_DEPTH
/// = 10,000), so any fork the DAG store still holds is revertible; before
/// S3-4 it was 100 against a 10,000 retention, and a pruned node forked deeper
/// than 100 was wedged for good (root cause H6). A fork deeper than this is
/// `BeyondReorgWindow`: the from-genesis rebuild on an unpruned node, and on a
/// pruned one the dead-branch marker and the guarded cold resync (CV-7b/c).
///
/// The most recent [`SNAPSHOT_RING_DEPTH`] heights are reverted from the
/// in-memory snapshot ring; deeper fork points are rebuilt from the undo
/// records the store keeps for every height of the window
/// ([`revert_from_undo`]), checked against the fork block's state root.
///
/// IMPORTANT: this bounds the REVERT distance (how far below the applied tip a
/// fork point may sit). It does NOT bound the FORWARD reapply length — a
/// shallow fork point beneath a long winning branch (the drain lagged the
/// fork-choice tip) is cheap to revert and must reorg, not wedge. See
/// `MAX_REORG_FORWARD` and `reorg_to`.
pub(crate) const MAX_REORG_DEPTH: u64 = 10_000;

/// Heights of full in-memory state snapshots the reorg ring keeps (the most
/// recent ones). A snapshot copies every resident account (about 144 bytes
/// each, `reorg_ring_memory_at_the_undo_window`), so a ring as deep as the
/// undo window would hold 10,000 copies of the account map (1.4 GB per 1,000
/// resident accounts). Deeper reverts read the undo records from disk instead.
pub(crate) const SNAPSHOT_RING_DEPTH: u64 = 100;

// The store keeps one undo record per applied height for exactly this window,
// so a deep fork point (and a restart's ring) can be rebuilt from disk (see
// `revert_from_undo`, `restore_reorg_window`).
const _: () = assert!(MAX_REORG_DEPTH == citrate_storage::state::REORG_UNDO_DEPTH);
const _: () = assert!(SNAPSHOT_RING_DEPTH <= MAX_REORG_DEPTH);
// Undo window = prune retention (CV-7a): the default retention is the window,
// and no retention below it is accepted.
const _: () = assert!(MAX_REORG_DEPTH == crate::dag_prune::DEFAULT_RETAIN_BLOCKS);
const _: () = assert!(crate::dag_prune::MIN_RETAIN_BLOCKS >= MAX_REORG_DEPTH);

/// Memory guard on a single in-memory reorg's FORWARD reapply: the winning branch
/// (fork point → new tip) is collected into a `Vec<Block>` and re-executed under
/// the advance lock, so an unbounded gap between the applied tip and a far-ahead
/// fork-choice head would balloon memory and hold the lock a long time. Beyond
/// this, `reorg_to` returns `BeyondReorgWindow` and the runtime driver falls back
/// to the memory-light (hash-only) from-genesis spine rebuild (`recover_to_head`).
/// The branch is collected as hashes (blocks are read one at a time during the
/// reapply), so this bounds lock time more than memory. Twice the undo window,
/// so a fork point anywhere inside the window is reachable under a winning
/// branch that is up to a window longer than the abandoned one; the 2026-08-09
/// wedge (winning branch 513) sits well inside it.
const MAX_REORG_FORWARD: u64 = 2 * MAX_REORG_DEPTH;

/// [`MAX_REORG_FORWARD`], or a test's override on this thread.
fn reorg_forward_cap() -> u64 {
    #[cfg(test)]
    if let Some(n) = test_reorg_forward::get() {
        return n.max(1);
    }
    MAX_REORG_FORWARD
}

/// The two points of a reorg's working-set transition a test can observe.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReorgWindow {
    /// The transition is held; memory and store are still on the old branch.
    BeforeRestore,
    /// Memory is at the fork point; the store is still on the old branch.
    AfterRestore,
}

/// Test-only per-thread observer of [`ReorgWindow`] points in `reorg_to`, so
/// a test can read state exactly inside the transition (no sleeps).
#[cfg(test)]
pub(crate) mod test_reorg_window {
    use super::ReorgWindow;
    use std::cell::RefCell;
    type Hook = Box<dyn Fn(ReorgWindow)>;
    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }
    /// Observe this thread's reorg windows until the returned guard drops.
    pub(crate) fn set(hook: impl Fn(ReorgWindow) + 'static) -> Reset {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
        Reset
    }
    pub(crate) fn fire(at: ReorgWindow) {
        HOOK.with(|h| {
            if let Some(f) = h.borrow().as_ref() {
                f(at)
            }
        });
    }
    pub(crate) struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            HOOK.with(|h| *h.borrow_mut() = None);
        }
    }
}

/// Test-only per-thread override of the forward branch cap, so tests can reach
/// the far-ahead paths with a few hundred blocks.
#[cfg(test)]
pub(crate) mod test_reorg_forward {
    use std::cell::Cell;
    thread_local! {
        static CAP: Cell<Option<u64>> = const { Cell::new(None) };
    }
    pub(crate) fn set(n: Option<u64>) {
        CAP.with(|c| c.set(n));
    }
    pub(crate) fn get() -> Option<u64> {
        CAP.with(|c| c.get())
    }
}

/// Wall-clock budget for rebuilding the reorg window at start-up
/// (`restore_reorg_window`). Past it the window stops where it got to: a
/// shorter window, never a wrong one, and a start that is not held up.
const REORG_WINDOW_RESTORE_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// [`REORG_WINDOW_RESTORE_BUDGET`], or a test's override on this thread.
fn restore_budget() -> std::time::Duration {
    #[cfg(test)]
    if let Some(d) = test_restore_budget::get() {
        return d;
    }
    REORG_WINDOW_RESTORE_BUDGET
}

/// Test-only per-thread override of the window restore budget.
#[cfg(test)]
pub(crate) mod test_restore_budget {
    use std::cell::Cell;
    thread_local! {
        static BUDGET: Cell<Option<std::time::Duration>> = const { Cell::new(None) };
    }
    pub(crate) fn set(d: Option<std::time::Duration>) {
        BUDGET.with(|c| c.set(d));
    }
    pub(crate) fn get() -> Option<std::time::Duration> {
        BUDGET.with(|c| c.get())
    }
}

/// How long the receive path waits for the advance lock before it re-checks
/// whether a rebuild has started (see [`CanonicalApplicator::apply_received`]).
/// Test-only since RC-1: the node executes received blocks on the drain task.
#[cfg(test)]
const RECEIVE_LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// Upper bound on the blocks a from-genesis spine rebuild (`recover_to_head`)
/// walks, and on the blocks the interrupted-rebuild receipt cleanup walks.
const MAX_RECOVERY_SPINE: usize = 20_000_000;

/// Receipt removals committed per batch by the interrupted-rebuild cleanup and
/// by the spine rebuild's reset, so a long abandoned span never becomes one
/// unbounded write batch. Each chunk is idempotent; the cleanup clears the
/// marker only with the last one.
const RECEIPT_RECONCILE_CHUNK: usize = 100_000;

/// [`RECEIPT_RECONCILE_CHUNK`], or a test's override on this thread.
fn receipt_reconcile_chunk() -> usize {
    #[cfg(test)]
    if let Some(n) = test_receipt_chunk::get() {
        return n.max(1);
    }
    RECEIPT_RECONCILE_CHUNK
}

/// Test-only per-thread override of the receipt removal chunk size, so tests
/// can drive the multi-chunk paths with a handful of transactions.
#[cfg(test)]
pub(crate) mod test_receipt_chunk {
    use std::cell::Cell;
    thread_local! {
        static CHUNK: Cell<Option<usize>> = const { Cell::new(None) };
    }
    pub(crate) fn set(n: Option<usize>) {
        CHUNK.with(|c| c.set(n));
    }
    pub(crate) fn get() -> Option<usize> {
        CHUNK.with(|c| c.get())
    }
}

/// RC-1c (r1007 devnet, gf-p1-k1000-1, 2026-11-10): block execution is
/// synchronous CPU work inside an async task, and the apply loops (forward drain,
/// reorg re-apply, spine replay) had no await between blocks. A 425-block reorg
/// after a partition heal held one runtime worker for minutes, and the P2P
/// message loop, queued on that worker, did not run until the stall watchdog
/// exited the node. Every apply loop yields after each block, so no task waits
/// longer than one block's execution for its worker.
async fn yield_between_blocks() {
    tokio::task::yield_now().await;
}

/// RC-6: how far above the applied tip fork choice's head may be for the producer
/// to advance to it under its own lock before building. One drain pass behind is
/// one or two heights; the F2 gate refuses to seal beyond `CATCHUP_REFUSE_GAP` (3)
/// anyway, so a larger gap is the drain task's to close.
pub(crate) const PRODUCER_ADVANCE_MAX_HEIGHTS: u64 = 4;

/// Treasury address that receives the treasury slice of each block reward.
/// Mirrors the producer's `settle_block_rewards` basic-credit list and
/// `RewardConfig.treasury_address`.
const TREASURY_ADDR: [u8; 20] = [0x11; 20];

// C1-R: the storage reads of the reorg, rebuild and receipt-index paths. Each one
// returns the store's error to its caller; none of them turns a read error into
// "absent", because "absent" decides what gets removed, restored or skipped.
// The one exception is a stored receipt that does not DECODE (see
// `read_receipt`): the receipt index is RPC data, so it must never decide
// whether the node follows fork choice.
// Under `cfg(test)` each read first consults the fault-injection table in
// `read_faults`, so tests can fail any one of these reads.

fn read_block(storage: &StorageManager, h: &Hash) -> anyhow::Result<Option<Block>> {
    #[cfg(test)]
    read_faults::check(read_faults::Site::Block, Some(h))?;
    storage
        .blocks
        .get_block(h)
        .map_err(|e| anyhow::anyhow!("could not read block {h}: {e}"))
}

/// The stored receipt of `tx`, for the receipt-index reconcile of a reorg or
/// rebuild. A value that does not decode reads as `None` with a `warn!`: the
/// caller still removes the `(block, tx)` entry (the store deletes an
/// undecodable receipt with its marker) and leaves it out of any abort's restore
/// set, so the reorg or rebuild proceeds. A storage READ error stays an `Err`:
/// the same operation reads and writes state on that store, so it cannot
/// proceed safely on a failing store anyway, and it is retried on the next
/// fork-choice trigger or start.
fn read_receipt(
    storage: &StorageManager,
    tx: &Hash,
) -> anyhow::Result<Option<citrate_execution::types::TransactionReceipt>> {
    #[cfg(test)]
    read_faults::check(read_faults::Site::Receipt, Some(tx))?;
    match storage.transactions.get_stored_receipt(tx) {
        Ok(StoredReceipt::Decoded(r)) => Ok(Some(*r)),
        Ok(StoredReceipt::Absent) => Ok(None),
        Ok(StoredReceipt::Undecodable(e)) => {
            warn!("C1-R: the stored receipt of {tx} does not decode ({e}); it is dropped from the receipt index");
            Ok(None)
        }
        Err(e) => Err(anyhow::anyhow!("could not read the receipt of {tx}: {e}")),
    }
}

fn read_reconcile_marker(storage: &StorageManager) -> anyhow::Result<Option<(Hash, u64)>> {
    #[cfg(test)]
    read_faults::check(read_faults::Site::Marker, None)?;
    storage
        .transactions
        .get_receipt_reconcile_marker()
        .map_err(|e| anyhow::anyhow!("could not read the receipt rebuild marker: {e}"))
}

/// Visit every block→transaction index entry, streamed in key order (the
/// entries of one block arrive together). A read error, or an `Err` from
/// `visit`, ends the scan with that error.
fn read_receipt_index(
    storage: &StorageManager,
    visit: impl FnMut(Hash, Hash) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    #[cfg(test)]
    read_faults::check(read_faults::Site::ReceiptIndex, None)?;
    storage
        .transactions
        .for_each_receipt_index_entry(visit)
        .map_err(|e| anyhow::anyhow!("could not read the receipt index: {e}"))
}

/// r1007 S3-3b: the transactions an accepting block executed, from the
/// receipt index (`t‖block‖tx` markers written with its receipts). A read
/// error is an `Err`.
fn read_executed_under(storage: &StorageManager, block: &Hash) -> anyhow::Result<Vec<Hash>> {
    #[cfg(test)]
    read_faults::check(read_faults::Site::ReceiptIndex, None)?;
    storage
        .transactions
        .get_block_transactions(block)
        .map_err(|e| anyhow::anyhow!("could not read the receipt index of {block}: {e}"))
}

fn read_applied_tip(storage: &StorageManager) -> anyhow::Result<Option<(Hash, u64)>> {
    #[cfg(test)]
    read_faults::check(read_faults::Site::AppliedTip, None)?;
    storage
        .blocks
        .get_applied_tip()
        .map_err(|e| anyhow::anyhow!("could not read the applied tip: {e}"))
}

/// Test-only read-fault table for the reads above. Per thread (each test runs on
/// its own thread and the applicator's reads run on it), so parallel tests do not
/// see each other's faults.
#[cfg(test)]
pub(crate) mod read_faults {
    use super::Hash;
    use std::cell::RefCell;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Site {
        Block,
        Receipt,
        Marker,
        AppliedTip,
        ReceiptIndex,
    }

    /// Fail reads at `site` (of `key` only, when set) after letting `skip`
    /// matching reads through.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Fault {
        pub site: Site,
        pub key: Option<Hash>,
        pub skip: u32,
    }

    thread_local! {
        static FAULTS: RefCell<Vec<Fault>> = const { RefCell::new(Vec::new()) };
        static HITS: RefCell<u32> = const { RefCell::new(0) };
    }

    pub(crate) fn set(faults: Vec<Fault>) {
        FAULTS.with(|f| *f.borrow_mut() = faults);
        HITS.with(|h| *h.borrow_mut() = 0);
    }

    pub(crate) fn clear() {
        set(Vec::new());
    }

    /// How many reads failed since the last `set`.
    pub(crate) fn hits() -> u32 {
        HITS.with(|h| *h.borrow())
    }

    pub(crate) fn check(site: Site, key: Option<&Hash>) -> anyhow::Result<()> {
        let hit = FAULTS.with(|f| {
            for fault in f.borrow_mut().iter_mut() {
                if fault.site != site || (fault.key.is_some() && fault.key.as_ref() != key) {
                    continue;
                }
                if fault.skip > 0 {
                    fault.skip = fault.skip.saturating_sub(1);
                    continue;
                }
                return true;
            }
            false
        });
        if hit {
            HITS.with(|h| {
                let mut n = h.borrow_mut();
                *n = n.saturating_add(1);
            });
            anyhow::bail!("injected read fault at {site:?} {key:?}");
        }
        Ok(())
    }
}

/// Canonical block-reward parameters. **Single source of truth** shared by the
/// producer (basic reward path) and the receive-side driver, so both credit
/// byte-identical rewards and the receiver reproduces the producer's
/// `state_root`. If these ever diverge, execute-on-receive rejects every block.
pub fn canonical_reward_config() -> RewardConfig {
    RewardConfig {
        block_reward: 10, // 10 SALT per block
        halving_interval: 2_100_000,
        inference_bonus: 1,        // 0.01 SALT per inference
        model_deployment_bonus: 1, // 1 SALT per model deployment
        treasury_percentage: 10,
        treasury_address: citrate_execution::types::Address(TREASURY_ADDR),
    }
}

/// The block reward for `block` under the rule in force at its height — the
/// ONE selection the producer and every receive path share.
///
/// Below `supply_hardening_height` (`citrate_execution::supply_hardening`) the
/// legacy rule applies unchanged, so historical blocks replay to the mints
/// they were produced with. At/after it the bonus arms are computed from the
/// block's executed `receipts` (positionally aligned with
/// `block.transactions`), halved with the base subsidy and capped at it.
pub fn canonical_block_reward(
    calculator: &RewardCalculator,
    block: &Block,
    receipts: &[citrate_execution::types::TransactionReceipt],
) -> Result<citrate_economics::BlockReward, citrate_economics::rewards::RewardError> {
    canonical_block_reward_at(
        calculator,
        block,
        receipts,
        citrate_execution::supply_hardening::supply_hardening_height(),
    )
}

/// [`canonical_block_reward`] under an explicit activation height (pure).
pub fn canonical_block_reward_at(
    calculator: &RewardCalculator,
    block: &Block,
    receipts: &[citrate_execution::types::TransactionReceipt],
    supply_hardening_height: Option<u64>,
) -> Result<citrate_economics::BlockReward, citrate_economics::rewards::RewardError> {
    calculator.calculate_block_reward(
        block,
        receipts,
        citrate_execution::supply_hardening::active_at(
            supply_hardening_height,
            block.header.height,
        ),
    )
}

/// r1007 S3-3b (spec 06 §3.8 step 3): the emission R(h) of the accepting
/// block at `height`: the canonical block reward for a block at that height
/// whose executed list is `txs` (the bonus arms count executed transactions),
/// as the validator part (attributed among the accepted blues by the
/// executor) and the treasury part. The ONE rule the producer and every
/// applier share.
pub fn canonical_emission(
    calculator: &RewardCalculator,
    height: u64,
    txs: &[citrate_consensus::types::Transaction],
    receipts: &[citrate_execution::types::TransactionReceipt],
) -> Result<citrate_execution::executor::Emission, ExecutionError> {
    let virtual_block = citrate_consensus::types::BlockBuilder::new()
        .height(height)
        .transactions(txs.to_vec())
        .build_unhashed();
    let reward = canonical_block_reward(calculator, &virtual_block, receipts)
        .map_err(|e| ExecutionError::RewardSettlement(e.to_string()))?;
    Ok(citrate_execution::executor::Emission {
        validator: reward.validator_reward,
        treasury: citrate_execution::types::Address(TREASURY_ADDR),
        treasury_amount: reward.treasury_reward,
    })
}

/// Spec 06 §3.10: whether applying a chain block failed because of the
/// block's own data, so it is disqualified from the chain: a commitment that
/// did not reproduce. A node-local failure (`ApplyInputUnavailable`, storage,
/// an unmaterialized reward policy) is never one.
pub(crate) fn is_block_fault(e: &ExecutionError) -> bool {
    matches!(
        e,
        ExecutionError::StateRootMismatch { .. }
            | ExecutionError::AcceptanceCommitmentMismatch { .. }
    )
}

/// The block whose post-execution world state the executor currently reflects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppliedTip {
    pub hash: Hash,
    pub height: u64,
}

/// The applied tip plus a bounded ring of state snapshots — one per applied
/// block within the reorg window, keyed by height — so a reorg can revert world
/// state to the fork point. Guarded by the shared state-advance lock, so the
/// producer and the receive path mutate it atomically.
pub struct AppliedState {
    tip: AppliedTip,
    /// height → (that block's hash, executor state AS-OF that block). Pruned to
    /// the most recent `SNAPSHOT_RING_DEPTH` heights; deeper fork points inside
    /// the reorg window are rebuilt from the store's undo records. One entry per
    /// applied height on the current applied chain.
    snapshots: BTreeMap<u64, (Hash, StateSnapshot)>,
}

impl AppliedState {
    /// The block whose post-execution world state the executor currently
    /// reflects. MP-S1: the producer reads this under the same lock it holds
    /// across its build, so it can refuse to seal a block whose declared parent
    /// is NOT the state it actually holds. See `producer.rs::produce_block`.
    pub fn tip(&self) -> AppliedTip {
        self.tip
    }

    /// Record the state snapshot for a freshly-applied block and advance the tip,
    /// pruning snapshots that fall out of the reorg window.
    fn record(&mut self, hash: Hash, height: u64, snapshot: StateSnapshot) {
        self.tip = AppliedTip { hash, height };
        self.snapshots.insert(height, (hash, snapshot));
        let floor = height.saturating_sub(SNAPSHOT_RING_DEPTH);
        self.snapshots.retain(|h, _| *h >= floor);
    }
}

/// Fork-choice hook: yields the DAG's currently selected (best) tip, or `None`.
/// A boxed async closure so production wires `GhostDag::select_tip` while tests
/// inject a fixed tip — avoiding an async-trait dependency.
type ForkChoice = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Option<Hash>> + Send>> + Send + Sync>;

/// Fork-choice weight of a block (GhostDAG blue score in production), `None`
/// when fork choice does not know the block. See
/// [`CanonicalApplicator::rebuild_target`].
type ForkWeight =
    Arc<dyn Fn(Hash) -> Pin<Box<dyn Future<Output = Option<u64>> + Send>> + Send + Sync>;

/// Why [`CanonicalApplicator::rebuild_target`] refused a from-genesis rebuild.
/// Every refusal leaves the node exactly as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebuildRefusal {
    /// The head is a block of the applied chain (the tip or an ancestor): there
    /// is no fork, whatever the reorg ring or the DAG store still holds.
    OnAppliedChain { height: u64 },
    /// The head descends from the applied tip: the drain reaches it forward.
    DescendsFromTip,
    /// The head's ancestry has a block this node does not hold before it meets
    /// the applied chain. A missing (or pruned) ancestor is not divergence.
    MissingAncestor { missing: Hash },
    /// The head itself is not in the block store yet: GhostDAG admits a block
    /// (so fork choice can select it) a moment before its header is written
    /// (RC-10). Nothing is concluded; the caller retries on its next poll. Not
    /// a refusal.
    HeadNotStored { head: Hash },
    /// Fork choice does not rank the head above the applied tip (higher score;
    /// on equal scores fork choice's ForkChoiceKey, r1007 G8), or does not
    /// score the head at all:
    /// nothing justifies abandoning the tip.
    NotHeavier { head: u64, tip: u64 },
    /// A storage read failed; nothing was concluded.
    Unreadable(String),
}

impl std::fmt::Display for RebuildRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OnAppliedChain { height } => {
                write!(
                    f,
                    "the head is the applied chain's own block at height {height}"
                )
            }
            Self::DescendsFromTip => write!(f, "the head descends from the applied tip"),
            Self::MissingAncestor { missing } => write!(
                f,
                "the head's ancestry is missing block {missing} before it meets the applied chain"
            ),
            Self::HeadNotStored { head } => {
                write!(f, "the head {head} is not in the block store yet")
            }
            Self::NotHeavier { head, tip } => write!(
                f,
                "the head (weight {head}) does not outrank the applied tip (weight {tip})"
            ),
            Self::Unreadable(e) => write!(f, "storage read failed: {e}"),
        }
    }
}

/// What a from-genesis rebuild would do, established before anything changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebuildPlan {
    /// The highest block shared by the applied chain and the head's ancestry.
    pub fork: AppliedTip,
    /// Applied blocks the switch abandons (`tip.height - fork.height`).
    pub abandoned: u64,
}

/// Registry snapshot-sync hook: given a snapshot-boundary height and the applied
/// snapshot block's header timestamp (TOK1B vote label input, `citrate_consensus::
/// clock_epoch`; `None` if the block could not be read), rebuild the proposer
/// selector and return the validator count (or an error string). A boxed async
/// closure so production wires `RegistrySync::sync_for_snapshot` while tests inject a
/// counter.
#[allow(clippy::type_complexity)]
type RegistrySyncHook = Arc<
    dyn Fn(u64, Option<u64>) -> Pin<Box<dyn Future<Output = Result<usize, String>> + Send>>
        + Send
        + Sync,
>;

/// VALIDATOR-S1 §R' policy-only resync hook: given a snapshot-boundary height,
/// re-materialize ONLY the reward-policy half of the epoch snapshot against the
/// executor's current state (no selector mutation, no durable persist), returning
/// `Err` on a materialization failure. Used by `reorg_to` to keep the reward policy
/// current DURING the in-memory branch reapply (the reapplied blocks' state roots
/// are settled against it) while the selector stays deferred + abort-safe. Wired
/// from the SAME `RegistrySync` as `RegistrySyncHook`.
type RegistryPolicyResyncHook =
    Arc<dyn Fn(u64) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> + Send + Sync>;

/// Outcome of a reorg attempt.
#[derive(Debug)]
pub enum ReorgOutcome {
    /// Reverted to the fork point and re-applied the winning branch to `new_tip`.
    Reorged {
        new_tip: Hash,
        height: u64,
        /// Blocks rolled off the abandoned branch (fork_point..old_tip).
        reverted: u64,
        /// Blocks applied on the winning branch (fork_point..new_tip).
        applied: u64,
    },
    /// `new_tip` is already the applied tip — nothing to do.
    NoChange,
    /// The reorg cannot be done in place: the fork point is deeper than the
    /// reorg window (`MAX_REORG_DEPTH` below the applied tip), or below the ring
    /// with an undo record missing or not reproducing the fork block's root, or
    /// the forward branch exceeds `MAX_REORG_FORWARD`. This is NOT a refusal — the
    /// winning branch is valid and heavier; it just needs the memory-light
    /// from-genesis spine rebuild (`recover_to_head`) instead of an in-memory
    /// revert+reapply. World state is left byte-identical (nothing was mutated).
    /// The runtime driver (`drive_drain`) falls back to the rebuild automatically.
    BeyondReorgWindow {
        new_tip: Hash,
        /// The height at which the downward walk fell below the retained window
        /// (or where the forward cap tripped) — for diagnostics.
        stopped_at: u64,
    },
    /// Refused or failed: fork point below the finalized floor, a missing block,
    /// or a bad block on the winning branch. World state is left byte-identical to
    /// before the attempt (invariant I3).
    Rejected(String),
}

/// How many times [`CanonicalApplicator::verify_certified_floor`] re-walks when
/// the applied chain moved (other than forward) during a check.
pub const FLOOR_VERIFY_ATTEMPTS: usize = 3;

/// Bound, in blocks, on the under-lock re-confirmation walk of
/// [`CanonicalApplicator::verify_certified_floor`]: a tip that advanced further
/// than this during the check is re-walked from scratch instead.
pub const FLOOR_RECHECK_MAX_STEPS: u64 = 256;

/// One descending walk of an applied chain's selected-parent ancestry
/// (`StorageManager.blocks.get_header`), answering "which block is at height
/// `h` on this chain?" for a sequence of STRICTLY DESCENDING heights in a
/// single pass: total header reads <= `tip.height + 1` however many heights
/// are asked. Heights must strictly decrease between calls; a call that does
/// not is answered `Err` (never a wrong `Ok`).
pub struct AppliedWalk<'a> {
    storage: &'a StorageManager,
    tip: AppliedTip,
    /// The block the walk stands on and its verified height, once read.
    at: Option<(Hash, u64)>,
    /// Hash to read next (the tip, then selected parents).
    next: Hash,
    /// Heights must stay strictly below this (and below the previous read).
    max_height: u64,
    /// Last height asked (strict descent check).
    last_target: Option<u64>,
    /// The walk failed; every later call returns this error.
    failed: Option<String>,
}

impl<'a> AppliedWalk<'a> {
    fn new(storage: &'a StorageManager, tip: AppliedTip) -> Self {
        Self {
            storage,
            tip,
            at: None,
            next: tip.hash,
            max_height: tip.height,
            last_target: None,
            failed: None,
        }
    }

    /// The block at `target` on the walked chain: `Ok(None)` when the chain
    /// steps over `target` or `target` is above the tip.
    pub fn hash_at(&mut self, target: u64) -> Result<Option<Hash>, String> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.last_target.is_some_and(|last| target >= last) {
            return Err(format!(
                "applied walk asked for height {target} after {:?} (must descend)",
                self.last_target
            ));
        }
        self.last_target = Some(target);
        if target > self.tip.height {
            return Ok(None);
        }
        loop {
            let (hash, height) = match self.at {
                Some(at) => at,
                None => {
                    let cursor = self.next;
                    let header = match self.storage.blocks.get_header(&cursor) {
                        Ok(Some(h)) => h,
                        Ok(None) => {
                            return Err(
                                self.fail(format!("header {cursor} missing on the applied chain"))
                            )
                        }
                        Err(e) => return Err(self.fail(format!("header {cursor}: {e}"))),
                    };
                    if header.height > self.max_height {
                        return Err(self.fail(format!(
                            "header {cursor} at height {} is not below its child (max {})",
                            header.height, self.max_height
                        )));
                    }
                    self.next = header.selected_parent_hash;
                    let at = (cursor, header.height);
                    self.at = Some(at);
                    at
                }
            };
            if height == target {
                return Ok(Some(hash));
            }
            if height < target || height == 0 {
                return Ok(None);
            }
            // Step to the selected parent (strictly lower: checked on read).
            self.max_height = height.saturating_sub(1);
            self.at = None;
        }
    }

    fn fail(&mut self, e: String) -> String {
        self.failed = Some(e.clone());
        e
    }
}

/// Outcome of [`CanonicalApplicator::verify_certified_floor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloorCheck {
    /// The certified block IS the block at its height on this node's applied
    /// chain (and, if raising was requested, the floor now covers it).
    Match,
    /// This node's applied chain holds a different block at the certified
    /// height (`canonical: Some`), or steps over that height (`canonical: None`).
    Mismatch { canonical: Option<Hash> },
    /// The applied tip is still below the certified height.
    NotYetApplied { applied_height: u64 },
    /// The check could not complete (a header missing from the store, or the
    /// applied chain kept moving). Nothing was concluded or raised.
    Unverifiable(String),
}

/// Result of attempting to apply a received block on the fast path.
/// Test-only since RC-1 (see [`CanonicalApplicator::apply_received`]).
#[cfg(test)]
#[derive(Debug)]
pub enum ApplyOutcome {
    /// Executed, `state_root` verified, applied tip advanced + persisted.
    Applied { root: Hash, height: u64 },
    /// Does not linearly extend the applied tip (a gap ahead, or a sibling /
    /// fork). State untouched — deferred to a later driver step (gap-extend /
    /// reorg, design doc §4). Not an error.
    Deferred,
    /// `state_root` mismatch or a transaction hard-errored: the block is
    /// invalid. State untouched (reverted). The peer should be scored down.
    Rejected(String),
    /// Already applied (block == current tip, or below it). No-op.
    AlreadyApplied,
}

/// F3: RAII guard that clears `rebuild_in_progress` when it drops — on a normal
/// return AND during a panic unwind or task cancellation. `maybe_runtime_rebuild`
/// holds one across `recover_to_head`, so a panic mid-rebuild can no longer leave the
/// flag stuck true (which would wedge the #126-gated producer until a node restart).
struct RebuildInProgressGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for RebuildInProgressGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

/// Execute-on-receive driver. Owns the shared applied-state lock (tip + reorg
/// snapshot ring), the deterministic reward calculator, and an optional
/// fork-choice source; drives `Executor::apply_block`.
pub struct CanonicalApplicator {
    executor: Arc<Executor>,
    storage: Arc<StorageManager>,
    reward_calculator: RewardCalculator,
    /// Serializes state advancement (see module docs). Holds the applied tip +
    /// the reorg snapshot ring.
    lock: Arc<Mutex<AppliedState>>,
    /// Fork-choice hook (GhostDAG in production). When set, after the forward
    /// drain the driver reorgs the applied tip toward the selected tip. `None`
    /// disables reorg (steps 2–3 behavior only). Wired under `CITRATE_BLOCK_V2`.
    fork_choice: Option<ForkChoice>,
    /// Fork-choice weight source (`GhostDag::fork_choice_score`), wired with
    /// `with_fork_choice`. `None` (a fixed fork-choice cell) leaves the explicit
    /// `recover_to_head` ranking to fork choice itself (see
    /// [`Self::rebuild_target`]); the node's own triggers then refuse (see
    /// [`Self::weight`]).
    fork_weight: Option<ForkWeight>,
    /// Last finalized height — the reorg floor (I4: never revert below finality).
    /// Defaults to 0 (genesis). Raised only under the advance lock, and only to a
    /// certified height whose certified hash is this node's block there:
    /// `verify_certified_floor` (Stage 1c, enforcement pin ON — at finalization
    /// and on the verifier poll) and [`Self::effective_floor`] (a registered
    /// certificate that has since become canonical). Never lowered.
    finalized_height: Arc<AtomicU64>,
    /// Finalized certificates `(height, hash)` registered by the Enforced floor
    /// verifier ([`Self::register_certified`]) that the floor does not cover
    /// yet: their blocks were not confirmed on this node's applied chain when
    /// checked (mismatch, not yet applied, unverifiable), or were loaded from
    /// the store at boot above the highest one that is
    /// (`FloorVerifier::restore_certified_floor`). Every reorg consults them
    /// under the advance lock ([`Self::effective_floor`]): the highest one whose
    /// certified block IS canonical by then raises the floor before the reorg is
    /// judged — so a certified block that becomes canonical is protected at
    /// once, not at the verifier's next poll. Always empty in Legacy / Observed
    /// mode.
    ///
    /// NO COUNT BOUND, deliberately (review of #335 @ 5236d2b: keeping only the
    /// highest 64 could drop the one certificate whose block is canonical here,
    /// leaving it unprotected). An entry leaves the set only when the floor
    /// reaches its height ([`Self::settle_certified`]), and that is the only
    /// safe subsumption: the floor is raised only to a certified block that is
    /// canonical here, and a reorg is judged by HEIGHT (fork point >= floor), so
    /// every block at or below the floor is protected whichever certificate
    /// covered it — a lower certificate adds nothing. A higher certificate does
    /// NOT subsume a lower one while it is not canonical here (the lower one
    /// may be the only protection for its block), so nothing above the floor
    /// is ever dropped. Size: at most the verified quorum certificates above
    /// the floor (one per checkpoint height; two at one height only if quorums
    /// conflicted), ~40 bytes each. It grows only while this node is off the
    /// certified chain, i.e. halted, and empties as soon as the highest one is
    /// canonical. Entries come only from certificates the verifier checked
    /// (quorum + signatures), so no peer can grow it without a quorum.
    certified_pending: parking_lot::Mutex<BTreeSet<(u64, Hash)>>,
    /// The height this node has actually APPLIED, published for readers outside
    /// the advance lock. The sync manager judges completion against this: the
    /// height of the last block RECEIVED is not evidence of holding its ancestry
    /// (wedge #85 — see `SyncManager::sync_is_complete`).
    applied_height: Arc<AtomicU64>,
    /// VALIDATOR-S1 registry snapshot-sync. When set, after applying a RECEIVED
    /// or REORGED block at a snapshot boundary S(E) the driver rebuilds the shared
    /// proposer selector from `ValidatorRegistry.activeSet()` as-of that state —
    /// so a non-producing node (or any node that receives / reorgs to S(E) from a
    /// peer) loads epoch-E membership, not just the producer. Complements the
    /// producer's own hook, which covers locally-produced S(E) blocks; the two
    /// cover disjoint block sources (produced blocks are recorded, never drained),
    /// so there is no double-sync. `None` disables it.
    registry_sync: Option<RegistrySyncHook>,
    /// VALIDATOR-S1 §R' (reorg): the policy-only resync used INSIDE the reorg
    /// reapply loop at each crossed S(E), so the reapplied blocks' state roots are
    /// settled against the epoch-correct reward policy. Wired together with
    /// `registry_sync`; `None` disables it. See [`RegistryPolicyResyncHook`].
    registry_policy_resync: Option<RegistryPolicyResyncHook>,
    /// VALIDATOR-S1 §R' (reorg PRE-SEED hardening, 2026-08-25): install the policy
    /// governing the FORK POINT before the reapply, from the DURABLE persisted S(E)
    /// snapshot (byte-identical to the producer's) rather than recomputing it from the
    /// executor's current (fork-point) state — which would diverge if the registry
    /// changed between S(E) and the fork point. Backed by `RegistrySync::
    /// seed_governing_policy`; `None` disables it (falls back to `registry_policy_resync`).
    registry_policy_seed: Option<RegistryPolicyResyncHook>,
    /// RUNTIME REORG FALLBACK (2026-08-09). The genesis world state + block hash,
    /// so `drive_drain` can rebuild the applied state from genesis via the canonical
    /// spine when a fork-choice head is `BeyondReorgWindow` (deeper than the retained
    /// snapshot ring). Set once at startup via `set_genesis`; `recover_to_head` needs
    /// exactly these. Empty until wired — the fallback then only logs (a restart-time
    /// recovery still covers it), never rebuilds toward a wrong genesis.
    genesis: OnceLock<(StateSnapshot, Hash)>,
    /// Guards against overlapping runtime spine rebuilds (each is a long, lock-held
    /// operation). Set while `maybe_runtime_rebuild` runs; a concurrent trigger is a
    /// no-op. See `drive_drain`. `Arc` so the producer can observe it (#126 catch-up
    /// gate): a node mid-rebuild must not seal (its applied tip is being rewritten).
    rebuild_in_progress: Arc<AtomicBool>,
    /// "DAG hydration complete" signal (restart-liveness fix, 2026-08-11). Wired from
    /// `GhostDag::dag_hydrated_handle` in `with_fork_choice`. The runtime deep-fork
    /// rebuild (`maybe_runtime_rebuild`) gates on THIS instead of a block-height
    /// heuristic: a genuinely-canonical `select_tip` head is frequently at a LOWER
    /// height than a longer losing branch, so `head_height < latest_stored` deferred
    /// the rebuild forever and wedged the miner. `None` (tests without fork-choice, or
    /// a fixed-tip stub) means "treat as hydrated" so the rebuild is not gated.
    dag_hydrated: Option<Arc<AtomicBool>>,
    /// The DAG store whose pruning floor bounds the runtime from-genesis
    /// rebuild (see [`Self::with_dag_prune_floor`]). `None`: not wired.
    dag_prune_floor: Option<Arc<DagStore>>,
    /// The last fork-choice head a from-genesis rebuild was refused for, so the
    /// refusal is logged once per head rather than on every 1 s drain tick.
    refused_rebuild_head: parking_lot::Mutex<Option<Hash>>,
    /// CV-7b (H6): set while the durable dead-branch marker
    /// (`citrate_storage::chain::wedge`) is recorded: the applied tip is held
    /// on a branch fork choice has left and this node cannot switch from (the
    /// fork point is below the reorg window on a pruned DAG store). Seeded
    /// from the store at construction, so it survives a restart. The producer
    /// refuses to seal while it is set (`dead_branch_handle`).
    dead_branch: Arc<AtomicBool>,
    /// The node's mempool. After a reorg the transactions of the abandoned
    /// blocks that the winning branch did not execute are re-injected here
    /// (`reinject_abandoned`). `None`: no pool (tests, tools).
    mempool: Option<Arc<citrate_sequencer::mempool::Mempool>>,
    /// Wakes the drain task ([`Self::drive_drain`]'s loop in `start_node`) when
    /// admission has stored a block (`request_drain`). Admission never executes:
    /// execution held the P2P message loop for the whole apply (r1007 devnet,
    /// 2026-11-08), so one slow apply shed every peer's NewBlock and tripped
    /// the stall watchdog. `Notify` coalesces: blocks admitted while a pass is
    /// running are covered by one more pass toward the then-current head.
    drain_wake: Arc<tokio::sync::Notify>,
    /// r1007 S3-3b: the GHOSTDAG engine that orders an accepting block's
    /// mergeset (`mergeset::accepted_members`). Wired with `with_fork_choice`.
    /// `None`: only blocks without merge parents can be applied (their
    /// mergeset is their selected parent by definition); a merging block is
    /// refused rather than executed in a guessed order.
    ghostdag: Option<Arc<GhostDag>>,
    /// r1007 S3-3b (spec 06 §3.7): the BLOCKHASH window of the last chain
    /// block this applicator accepted, so the next one reads one header.
    recent_chain: crate::mergeset::RecentChain,
    /// REORG-LOG-066: picks the log level and counters for each committed tip
    /// swap (bounded left-tip history; see `reorg_swap_log`). Observability
    /// only: written after a reorg commits, never read by fork choice, apply,
    /// reorg or the mempool. Only touched under the advance lock.
    reorg_swaps: parking_lot::Mutex<crate::reorg_swap_log::ReorgSwapObserver>,
}

impl CanonicalApplicator {
    /// Construct the driver, seeding the applied tip from the persisted pointer.
    ///
    /// If no pointer exists (fresh genesis, or a store written before this
    /// feature), seed from the latest persisted block: a producer has already
    /// executed+persisted state through its latest height, so "state is applied
    /// through `latest_height`" is the correct default. A pure receiver that has
    /// only genesis seeds to (genesis_hash, 0).
    pub fn new(executor: Arc<Executor>, storage: Arc<StorageManager>) -> Self {
        let durable_tip = read_applied_tip(&storage).unwrap_or_else(|e| {
            // Seeding falls back to the latest stored block (as for a store with
            // no pointer). The receipt cleanup below re-reads the pointer itself
            // and does not run on this guess.
            warn!("execute-on-receive: {e}; seeding the applied tip from the latest block");
            None
        });
        let tip = durable_tip
            .map(|(hash, height)| AppliedTip { hash, height })
            .unwrap_or_else(|| {
                let height = storage.blocks.get_latest_height().unwrap_or(0);
                let hash = storage
                    .blocks
                    .get_block_by_height(height)
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                AppliedTip { hash, height }
            });
        info!(
            "execute-on-receive: applied tip seeded at {} @ height {}",
            tip.hash, tip.height
        );
        // chain#421: bring the canonical height index (by-number RPC reads) to the
        // durable applied tip before serving. Tip writes keep it current from here;
        // a data dir from a binary without the index is rebuilt once, here. A
        // failure only delays that: the first by-number read retries it.
        if let Err(e) = storage.blocks.sync_canonical_index() {
            warn!("execute-on-receive: canonical height index not synced at start: {e}");
        }
        // C1-R: a from-genesis rebuild that stopped mid-replay may have left the
        // receipts of its old applied chain above the durable tip. Make the receipt
        // index match the durable applied chain before anything reads or extends it.
        // A failure (a read or a write) keeps the marker; the cleanup repeats on
        // the next start or before the next from-genesis rebuild (which refuses
        // to run until it completes).
        let cleaned = Self::interrupted_rebuild_cleanup(&storage).and_then(|batches| {
            batches.iter().enumerate().try_for_each(|(i, b)| {
                executor.persist_receipt_index_at_startup(b).map_err(|e| {
                    anyhow::anyhow!(
                        "write {} of {} failed (the rebuild marker is kept): {e}",
                        i.saturating_add(1),
                        batches.len()
                    )
                })
            })
        });
        if let Err(e) = cleaned {
            warn!(
                "C1-R: receipt cleanup after an unfinished rebuild did not complete: {e}; it is retried on the next start or rebuild"
            );
        }
        // Seed the reorg ring with the current state as-of the seeded tip: the
        // executor reflects this tip's state at construction, so it is the base a
        // reorg can revert to before any new block is applied. Below it, the ring
        // is rebuilt from the undo records for the last `SNAPSHOT_RING_DEPTH`
        // heights (deeper fork points inside the `MAX_REORG_DEPTH` window are
        // rebuilt from the records when a reorg needs them), so a restarted node
        // reverts a fork inside the window exactly as a node that never stopped
        // (no replay from genesis, which a pruned node refuses).
        let at_tip = executor.state_snapshot();
        let restored = restore_reorg_window(&storage, tip, &at_tip);
        if let Some((lowest, _, _)) = restored.last() {
            info!(
                "execute-on-receive: reorg window restored from undo records: heights {} to {}",
                lowest, tip.height
            );
        }
        let mut snapshots = BTreeMap::new();
        snapshots.insert(tip.height, (tip.hash, at_tip));
        for (height, hash, snap) in restored {
            snapshots.insert(height, (hash, snap));
        }
        let seeded_height = tip.height;
        // CV-7b: a dead-branch marker recorded before a restart still holds.
        let dead_branch = match citrate_storage::chain::wedge::read(&storage.db) {
            Ok(Some(w)) => {
                warn!(
                    "SYNCSTATE wedged (recorded {}): applied tip {} @ {} is on a dead branch \
                     {} block(s) above the fork point {} @ {}; not serving it as current",
                    w.since_unix,
                    w.dead_tip,
                    w.dead_tip_height,
                    w.fork_depth(),
                    w.fork_point,
                    w.fork_height
                );
                true
            }
            Ok(None) => false,
            // Unreadable: fail toward "not serving / not sealing" rather than
            // presenting a possibly dead branch as current.
            Err(e) => {
                warn!(
                    "SYNCSTATE: dead-branch marker unreadable ({e}); treating the node as wedged"
                );
                true
            }
        };
        Self {
            executor,
            storage,
            reward_calculator: RewardCalculator::new(canonical_reward_config()),
            lock: Arc::new(Mutex::new(AppliedState { tip, snapshots })),
            fork_choice: None,
            fork_weight: None,
            finalized_height: Arc::new(AtomicU64::new(0)),
            certified_pending: parking_lot::Mutex::new(BTreeSet::new()),
            applied_height: Arc::new(AtomicU64::new(seeded_height)),
            registry_sync: None,
            registry_policy_resync: None,
            registry_policy_seed: None,
            genesis: OnceLock::new(),
            rebuild_in_progress: Arc::new(AtomicBool::new(false)),
            dag_hydrated: None,
            dag_prune_floor: None,
            refused_rebuild_head: parking_lot::Mutex::new(None),
            dead_branch: Arc::new(AtomicBool::new(dead_branch)),
            mempool: None,
            drain_wake: Arc::new(tokio::sync::Notify::new()),
            ghostdag: None,
            recent_chain: crate::mergeset::RecentChain::default(),
            reorg_swaps: parking_lot::Mutex::new(crate::reorg_swap_log::ReorgSwapObserver::new()),
        }
    }

    /// RC-6: the producer's catch-up, run under the advance lock it holds for its
    /// build (`state` is that lock's contents). Moves the applied tip to fork choice's
    /// head (an extension or a shallow switch, via [`Self::reorg_to`]) when the head is
    /// at most [`PRODUCER_ADVANCE_MAX_HEIGHTS`] above the applied tip; anything further
    /// is left to the drain task, and the producer's F2 gate refuses meanwhile.
    /// Returns whether the applied tip moved. Never fails the build: a declined or
    /// out-of-window reorg leaves the tip as it was.
    pub async fn advance_to_head_locked(&self, state: &mut AppliedState) -> bool {
        let Some(fc) = &self.fork_choice else {
            return false;
        };
        let Some(best) = fc().await else {
            return false;
        };
        if best == state.tip.hash {
            return false;
        }
        let head_height = match read_block(&self.storage, &best) {
            Ok(Some(b)) => b.header.height,
            _ => return false,
        };
        if head_height
            > state
                .tip
                .height
                .saturating_add(PRODUCER_ADVANCE_MAX_HEIGHTS)
        {
            return false;
        }
        match self.reorg_to(state, best).await {
            ReorgOutcome::Reorged {
                new_tip,
                height,
                reverted,
                applied,
            } => {
                debug!(
                    "producer: advanced to fork-choice head {new_tip} @ {height} before building (reverted {reverted}, applied {applied})"
                );
                self.publish_applied_height(state);
                true
            }
            _ => false,
        }
    }

    /// Admission stored a block: wake the drain task, which applies it (with
    /// every other block admitted since its last pass) and follows fork choice.
    /// Never waits; the caller is the P2P message loop.
    pub fn request_drain(&self) {
        self.drain_wake.notify_one();
    }

    /// The wake [`Self::request_drain`] signals. The node's drain task waits on
    /// it alongside its 1 s tick.
    pub fn drain_wake(&self) -> Arc<tokio::sync::Notify> {
        self.drain_wake.clone()
    }

    /// Wire the genesis world state + block hash used by the RUNTIME reorg fallback
    /// (`drive_drain` → `recover_to_head`) for forks deeper than the retained ring.
    /// Idempotent: the first call wins (a second is ignored). Call once at startup,
    /// after genesis is reconstructed, before the drain loop does real work.
    pub fn set_genesis(&self, genesis_state: StateSnapshot, genesis_hash: Hash) {
        let _ = self.genesis.set((genesis_state, genesis_hash));
    }

    /// Attach the fork-choice authority (GhostDAG). Enables reorg: after the
    /// forward drain, the driver reorgs the applied tip toward `select_tip()`.
    ///
    /// Also captures GhostDAG's "DAG hydration complete" signal, so the runtime
    /// deep-fork rebuild fires only once the tip set is authoritative after a
    /// restart (see `dag_hydrated` + `maybe_runtime_rebuild`).
    /// Test-only fork choice: the head is whatever `head` holds (`None` = no
    /// head, which every fork-choice path treats as "nothing to follow").
    #[cfg(test)]
    pub(crate) fn with_fork_choice_cell(
        mut self,
        head: Arc<parking_lot::Mutex<Option<Hash>>>,
    ) -> Self {
        self.fork_choice = Some(Arc::new(move || {
            let h = *head.lock();
            Box::pin(async move { h })
        }));
        self
    }

    /// Attach the node's mempool so a reorg returns the abandoned blocks'
    /// still-valid transactions to it (see `reinject_abandoned`).
    pub fn with_mempool(mut self, mempool: Arc<citrate_sequencer::mempool::Mempool>) -> Self {
        self.mempool = Some(mempool);
        self
    }

    /// After a successful reorg from `old_tip` to the winning `branch` (fork
    /// point `fork`): give the mempool back every transaction of the abandoned
    /// blocks (fork, old_tip] that the winning branch does not carry, oldest
    /// block first so a sender's nonces arrive in order.
    ///
    /// Why: every producer seals every slot and merged blocks are not executed
    /// (register H8), so a tx in a block that loses the slot is executed by no
    /// one. The producer had removed it from its pool when it sealed the block;
    /// without this it was gone (until a restart, or the wallet's resend after
    /// the pool forgot it). The pool re-validates each tx against the new tip's
    /// state, which the executor holds now (the caller holds the applied-tip
    /// lock), so a tx whose nonce the winning branch spent is refused there.
    ///
    /// Source: the abandoned blocks' bodies in `storage.blocks` (they stay
    /// stored after a reorg); `carried` is the hashes of the transactions in
    /// the winning branch's bodies, collected as the reapply read them (since
    /// S3-4 the branch is held as hashes and read one block at a time).
    async fn reinject_abandoned(
        &self,
        old_tip: AppliedTip,
        fork: AppliedTip,
        carried: &std::collections::HashSet<Hash>,
    ) {
        let Some(mempool) = self.mempool.as_ref() else {
            return;
        };
        let mut abandoned: Vec<Vec<citrate_consensus::types::Transaction>> = Vec::new();
        let mut cursor = old_tip.hash;
        // The abandoned run is old_tip.height - fork.height blocks long (at most
        // MAX_REORG_DEPTH from reorg_to, which refuses deeper reverts; at most
        // MAX_RECOVERY_SPINE from the from-genesis rebuild).
        let depth = old_tip.height.saturating_sub(fork.height);
        for _ in 0..depth {
            if cursor == fork.hash {
                break;
            }
            match read_block(&self.storage, &cursor) {
                Ok(Some(b)) => {
                    cursor = b.header.selected_parent_hash;
                    // r1007 S3-3b: an abandoned chain block un-accepts its
                    // mergeset too; those blocks' txs return unless the new
                    // branch executed them (`carried`, then the pool's own
                    // nonce check against the new tip).
                    let mut txs = self.member_txs(&b).await;
                    txs.extend(b.transactions);
                    abandoned.push(txs);
                }
                Ok(None) => break,
                Err(e) => {
                    warn!("execute-on-receive: re-injection walk stopped at {cursor}: {e}");
                    break;
                }
            }
        }
        let txs: Vec<citrate_consensus::types::Transaction> = abandoned
            .into_iter()
            .rev()
            .flatten()
            .filter(|t| !carried.contains(&t.hash))
            .collect();
        if txs.is_empty() {
            return;
        }
        let offered = txs.len();
        let pooled = mempool.reinject_transactions(txs).await;
        info!(
            "execute-on-receive: reorg abandoned {offered} tx(s) the winning branch does not carry; \
             {pooled} re-injected into the mempool (the rest are spent or invalid on the new tip)"
        );
    }

    pub fn with_fork_choice(mut self, ghostdag: Arc<GhostDag>) -> Self {
        self.dag_hydrated = Some(ghostdag.dag_hydrated_handle());
        self.ghostdag = Some(ghostdag.clone());
        let weights = ghostdag.clone();
        self.fork_weight = Some(Arc::new(move |h: Hash| {
            let g = weights.clone();
            Box::pin(async move { g.fork_choice_score(&h).await })
        }));
        self.fork_choice = Some(Arc::new(move || {
            let g = ghostdag.clone();
            Box::pin(async move { g.select_tip().await.ok() })
        }));
        self
    }

    /// Wire the DAG store whose pruning floor bounds the runtime from-genesis
    /// rebuild.
    ///
    /// The rebuild (`maybe_runtime_rebuild` -> `recover_to_head`) resets the
    /// durable applied tip and world state to GENESIS, then replays the head's
    /// spine under the advance lock. After a restart the reorg ring holds only
    /// the tip's snapshot, so ANY fork-choice head whose fork point is below
    /// the restart tip (even one block) lands here. On a long chain the replay
    /// cannot finish before the P2P-stall watchdog exits the process, and the
    /// node restarts from whatever height the replay had reached (r1006 prod-5,
    /// 2026-10-28: tip 99,591, restarted at 2,331).
    ///
    /// On a node whose DAG store has been pruned (`dag_prune`), the rebuild is
    /// refused: moving the applied tip below the pruning floor contradicts the
    /// premise pruning rests on (nothing more than `MAX_REORG_DEPTH` below the
    /// applied tip is ever reorged onto). The node keeps its applied tip and
    /// logs the refusal once per head; an operator resync is the recovery for
    /// a pruned node genuinely stranded on a fork. Unpruned nodes keep the
    /// rebuild.
    pub fn with_dag_prune_floor(mut self, dag_store: Arc<DagStore>) -> Self {
        self.dag_prune_floor = Some(dag_store);
        self
    }

    /// Test-only: inject the "DAG hydration complete" signal directly (production
    /// wires it from GhostDAG via `with_fork_choice`).
    #[cfg(test)]
    pub fn with_hydration_signal(mut self, flag: Arc<AtomicBool>) -> Self {
        self.dag_hydrated = Some(flag);
        self
    }

    /// Shared handle to the finalized-height floor, for the caller to update as
    /// BFT checkpoints finalize. Reorgs never revert below this height (I4).
    pub fn finalized_height_handle(&self) -> Arc<AtomicU64> {
        self.finalized_height.clone()
    }

    /// Shared handle to the APPLIED height (see the field docs). Wired into the
    /// sync manager so "am I synced?" is answered from this node's own chain.
    pub fn applied_height_handle(&self) -> Arc<AtomicU64> {
        self.applied_height.clone()
    }

    /// Publish the applied tip height for out-of-lock readers. Call while
    /// holding the advance lock, after the tip may have moved.
    fn publish_applied_height(&self, state: &AppliedState) {
        self.applied_height
            .store(state.tip.height, Ordering::SeqCst);
    }

    /// Attach the VALIDATOR-S1 registry snapshot-sync (see the field docs). The
    /// driver then re-syncs the proposer selector at each applied/reorged S(E).
    pub fn with_registry_sync(
        mut self,
        registry_sync: Arc<crate::registry_sync::RegistrySync>,
    ) -> Self {
        let rs_full = registry_sync.clone();
        self.registry_sync = Some(Arc::new(move |height, ts| {
            let rs = rs_full.clone();
            Box::pin(async move { rs.sync_for_snapshot(height, ts).await })
        }));
        // The policy-only resync used inside `reorg_to`'s reapply loop, from the
        // SAME RegistrySync so it reads byte-identical policy inputs.
        let rs_resync = registry_sync.clone();
        self.registry_policy_resync = Some(Arc::new(move |height| {
            let rs = rs_resync.clone();
            Box::pin(async move { rs.resync_policy_only(height).await })
        }));
        // The reorg PRE-SEED hook: prefer the durable persisted S(E) snapshot over a
        // recompute-from-current-state, so seeding the fork-point-governing policy
        // cannot drift from the producer's when the registry changed mid-epoch.
        self.registry_policy_seed = Some(Arc::new(move |height| {
            let rs = registry_sync.clone();
            Box::pin(async move { rs.seed_governing_policy(height).await })
        }));
        self
    }

    /// VALIDATOR-S1: if `height` is a snapshot boundary S(E), rebuild the shared
    /// proposer selector from the registry against the just-applied state (so
    /// epoch-E membership is loaded before epoch-E blocks are admitted). Called
    /// after applying a received or reorged block. No-op unless a registry sync is
    /// attached and `height` is a boundary. Runs under the applied-state lock, so
    /// the selector update is atomic with advancing past S(E). `timestamp` is the
    /// applied block's header timestamp (`None` only when the caller could not read
    /// the block; the set is then recorded untimed, no TOK1B label).
    async fn maybe_sync_registry(&self, height: u64, timestamp: Option<u64>) {
        if let Some(hook) = &self.registry_sync {
            if let Some(epoch) = crate::registry_sync::snapshot_epoch_at(height) {
                match hook(height, timestamp).await {
                    Ok(n) => info!(
                        "VALIDATOR-S1: synced validator set for epoch {} at snapshot height {} ({} validators) [receive/reorg path]",
                        epoch, height, n
                    ),
                    Err(e) => warn!(
                        "VALIDATOR-S1: registry snapshot sync failed at height {} (epoch {}): {}",
                        height, epoch, e
                    ),
                }
            }
        }
    }

    fn finalized_height(&self) -> u64 {
        self.finalized_height.load(Ordering::SeqCst)
    }

    /// Register a finalized certificate `(height, hash)` whose block the reorg
    /// floor does not cover yet (see the `certified_pending` field: nothing is
    /// dropped until the floor covers it). A pair at or below the floor is
    /// ignored. Called only by the Enforced floor verifier, with certificates
    /// it has verified.
    pub fn register_certified(&self, height: u64, hash: Hash) {
        if height <= self.finalized_height() {
            return;
        }
        self.certified_pending.lock().insert((height, hash));
    }

    /// Raise the floor, under the advance lock, to the highest registered
    /// certificate whose block is on the applied chain (any depth: heights
    /// below the snapshot ring are checked by one header walk), exactly as the
    /// next reorg decision would. Used at boot after the stored certificates
    /// are registered, so the floor is restored before any block admission,
    /// drain or recovery. Returns the floor.
    pub async fn settle_registered_floor(&self) -> u64 {
        let state = self.lock.lock().await;
        self.effective_floor(&state, true)
    }

    /// A single descending walk of the applied chain ending at `tip` (see
    /// [`AppliedWalk`]).
    pub fn walk_applied(&self, tip: AppliedTip) -> AppliedWalk<'_> {
        AppliedWalk::new(&self.storage, tip)
    }

    /// The registered certificates the floor does not cover yet, ascending
    /// (tests / diagnostics).
    #[cfg(test)]
    pub fn certified_pending(&self) -> Vec<(u64, Hash)> {
        self.certified_pending.lock().iter().copied().collect()
    }

    /// Drop the registered certificates the floor now covers.
    fn settle_certified(&self, floor: u64) {
        self.certified_pending.lock().retain(|(h, _)| *h > floor);
    }

    /// The reorg floor for a reorg judged under the advance lock (`state`):
    /// the floor, raised first to the highest registered certificate
    /// (`certified_pending`) whose certified block is now at its height on the
    /// applied chain — the same `(height, hash)` check as
    /// `verify_certified_floor`, in the same critical section as the reorg
    /// decision. Heights inside the snapshot ring are read from it; with
    /// `walk_below_ring` (the spine-rebuild path, whose fork point can be below
    /// the ring) older ones are checked by ONE descending header walk shared by
    /// all of them ([`AppliedWalk`]), which stops at the first match.
    fn effective_floor(&self, state: &AppliedState, walk_below_ring: bool) -> u64 {
        let floor = self.finalized_height();
        let candidates: Vec<(u64, Hash)> = {
            let pending = self.certified_pending.lock();
            if pending.is_empty() {
                return floor;
            }
            pending
                .iter()
                .rev()
                .filter(|(h, _)| *h > floor && *h <= state.tip.height)
                .copied()
                .collect()
        };
        let mut walk = walk_below_ring.then(|| AppliedWalk::new(&self.storage, state.tip));
        for (height, hash) in candidates {
            let here = match state.snapshots.get(&height) {
                Some((h, _)) => Some(*h),
                None => match walk.as_mut() {
                    // An unreadable chain proves no match; keep checking the
                    // ring-held candidates (nothing is dropped either way).
                    Some(w) => w.hash_at(height).ok().flatten(),
                    None => None,
                },
            };
            if here != Some(hash) {
                continue;
            }
            self.finalized_height.fetch_max(height, Ordering::SeqCst);
            let raised = self.finalized_height();
            self.settle_certified(raised);
            info!(
                "finality floor: certified block {} @ {} is canonical on this node; reorg \
                 floor raised to it",
                hash, height
            );
            return raised;
        }
        floor
    }

    /// The block at `target` on the applied chain ending at `tip`, walking
    /// selected parents through the persisted headers
    /// (`StorageManager.blocks.get_header`). `Ok(None)` when the chain steps
    /// over `target` (a selected parent more than one height below its child)
    /// or `target` is above `tip`. Headers are immutable by hash, so the walk
    /// needs no lock: it describes the chain ending at `tip` whatever happens to
    /// the applied tip meanwhile.
    fn applied_hash_at_height(&self, tip: AppliedTip, target: u64) -> Result<Option<Hash>, String> {
        if target > tip.height {
            return Ok(None);
        }
        let mut cursor = tip.hash;
        let mut max_height = tip.height;
        // Heights strictly decrease, so `tip.height - target + 1` reads suffice.
        let mut reads_left = tip.height.saturating_sub(target).saturating_add(1);
        while reads_left > 0 {
            reads_left = reads_left.saturating_sub(1);
            let header = self
                .storage
                .blocks
                .get_header(&cursor)
                .map_err(|e| format!("header {cursor}: {e}"))?
                .ok_or_else(|| format!("header {cursor} missing on the applied chain"))?;
            let h = header.height;
            if h > max_height {
                return Err(format!(
                    "header {cursor} at height {h} is not below its child (max {max_height})"
                ));
            }
            if h == target {
                return Ok(Some(cursor));
            }
            if h < target || h == 0 {
                return Ok(None);
            }
            max_height = h.saturating_sub(1);
            cursor = header.selected_parent_hash;
        }
        Err(format!(
            "walk from {} @ {} did not reach height {target}",
            tip.hash, tip.height
        ))
    }

    /// Stage 1c (spec §4.5): is the finality certificate's `(height, hash)` the
    /// block at `height` on THIS node's applied chain — and, if `raise`, raise
    /// the reorg floor to `height` atomically with that answer.
    ///
    /// The selected-parent walk (header reads, possibly long at boot) runs
    /// OUTSIDE the advance lock so it never stalls the producer. The verdict is
    /// then re-confirmed UNDER the lock: the applied tip must still be the walked
    /// tip, or a forward extension of it (the walked tip is on the current tip's
    /// selected-parent chain, checked within [`FLOOR_RECHECK_MAX_STEPS`]). Only
    /// then is the floor raised, before the lock is released — so no reorg can
    /// slip between "the certified block is canonical here" and "the floor
    /// protects it" (no TOCTOU). If the chain moved otherwise, the check is
    /// retried up to [`FLOOR_VERIFY_ATTEMPTS`] times, then `Unverifiable`.
    ///
    /// A chain that steps over `height` is a `Mismatch { canonical: None }`:
    /// the certified block is not on it.
    pub async fn verify_certified_floor(&self, height: u64, hash: Hash, raise: bool) -> FloorCheck {
        for _ in 0..FLOOR_VERIFY_ATTEMPTS {
            let walked = self.applied_tip().await;
            if height > walked.height {
                return FloorCheck::NotYetApplied {
                    applied_height: walked.height,
                };
            }
            let at = match self.applied_hash_at_height(walked, height) {
                Ok(at) => at,
                Err(e) => return FloorCheck::Unverifiable(e),
            };
            let state = self.lock.lock().await;
            let now = state.tip;
            let unchanged = now == walked
                || (now.height > walked.height
                    && now.height.saturating_sub(walked.height) <= FLOOR_RECHECK_MAX_STEPS
                    && matches!(
                        self.applied_hash_at_height(now, walked.height),
                        Ok(Some(h)) if h == walked.hash
                    ));
            if !unchanged {
                drop(state);
                debug!(
                    "finality floor: applied tip moved {} @ {} -> {} @ {} during the certificate \
                     check at {}; re-checking",
                    walked.hash, walked.height, now.hash, now.height, height
                );
                continue;
            }
            if at != Some(hash) {
                return FloorCheck::Mismatch { canonical: at };
            }
            if raise {
                self.finalized_height.fetch_max(height, Ordering::SeqCst);
                self.settle_certified(height);
            }
            drop(state);
            return FloorCheck::Match;
        }
        FloorCheck::Unverifiable(format!(
            "the applied chain kept moving during {FLOOR_VERIFY_ATTEMPTS} attempts"
        ))
    }

    /// Walk `start`'s selected-parent ancestry down to `target` height and return the hash of
    /// the ancestor at that height (`None` if a block is missing or `target` is above `start`).
    /// Used by the I4 finality guard on the spine-rebuild path (CHAIN-B-A002).
    ///
    /// A storage read error is returned, never read as "missing": the caller is a
    /// finality guard, and a skipped guard is not a passed one.
    fn ancestor_hash_at_height(&self, start: Hash, target: u64) -> anyhow::Result<Option<Hash>> {
        let mut cursor = start;
        loop {
            let Some(block) = read_block(&self.storage, &cursor)? else {
                return Ok(None);
            };
            let h = block.header.height;
            if h == target {
                return Ok(Some(cursor));
            }
            if h < target || h == 0 {
                return Ok(None);
            }
            cursor = block.selected_parent();
        }
    }

    /// Whether `head`'s selected-parent ancestry passes through `ancestor` (at
    /// `ancestor_height`). Used by the I4 finality guard (CHAIN-B-A002) to confirm a
    /// spine-rebuild target still contains the currently-finalized block.
    /// A storage read error is returned (never read as "does not descend").
    fn head_descends_from(
        &self,
        head: Hash,
        ancestor: Hash,
        ancestor_height: u64,
    ) -> anyhow::Result<bool> {
        let mut cursor = head;
        loop {
            if cursor == ancestor {
                return Ok(true);
            }
            let Some(block) = read_block(&self.storage, &cursor)? else {
                return Ok(false);
            };
            if block.header.height <= ancestor_height {
                // Reached (or passed) the finalized height without hitting `ancestor`.
                return Ok(cursor == ancestor);
            }
            cursor = block.selected_parent();
        }
    }

    /// Whether the applied tip lies on `head`'s selected-parent chain: the node
    /// is only behind `head`, and the drain reaches it by applying forward. A
    /// storage read error answers `false` (logged): the caller then takes the
    /// rebuild path, which reads the same blocks and aborts on the same error.
    pub async fn applied_tip_is_ancestor_of(&self, head: Hash) -> bool {
        let tip = self.applied_tip().await;
        self.head_descends_from(head, tip.hash, tip.height)
            .unwrap_or_else(|e| {
                warn!("execute-on-receive: ancestry check toward {head} failed: {e}");
                false
            })
    }

    /// The block at `height` on the applied chain ending at `state.tip`, or
    /// `None` above the tip or where the chain steps over `height`.
    ///
    /// The reorg ring answers the last `SNAPSHOT_RING_DEPTH` heights, but after a
    /// restart only as far down as the undo records rebuilt it (possibly the
    /// tip alone). Below it the canonical height index answers (rewritten with
    /// every durable tip write) when it describes this very tip; otherwise the
    /// stored headers are walked. A block being absent from the ring, or from
    /// the (pruned) DAG store, never makes it "not applied".
    fn applied_block_at(&self, state: &AppliedState, height: u64) -> Result<Option<Hash>, String> {
        if height > state.tip.height {
            return Ok(None);
        }
        if let Some((h, _)) = state.snapshots.get(&height) {
            return Ok(Some(*h));
        }
        let index_tip = self
            .storage
            .blocks
            .canonical_index_tip()
            .map_err(|e| format!("canonical index: {e}"))?;
        if index_tip == Some((state.tip.hash, state.tip.height)) {
            return self
                .storage
                .blocks
                .get_canonical_block_by_height(height)
                .map_err(|e| format!("canonical index at {height}: {e}"));
        }
        self.applied_hash_at_height(state.tip, height)
    }

    /// Whether `hash` (at `height`) is a block of the applied chain.
    fn is_applied(&self, state: &AppliedState, hash: Hash, height: u64) -> Result<bool, String> {
        Ok(self.applied_block_at(state, height)? == Some(hash))
    }

    /// Whether fork choice ranks `head` above the applied `tip`, in its own
    /// total order (`GhostDag::select_tip`: the largest ForkChoiceKey
    /// `(blue_work, vrf_output, hash)`, r1007 G8). Fork choice already picked `head` among every block
    /// it scores, so a tip it does not score (a dropped stale branch, a sibling
    /// the by-height rehydration never registered) is ranked below it, as is
    /// every tip when no weight source is wired (a fixed fork-choice cell).
    /// Header-claimed scores are never used (SECREM-01 CONS-2).
    async fn outranks_tip(&self, head: Hash, tip: Hash) -> Result<(), RebuildRefusal> {
        let Some(weight) = &self.fork_weight else {
            return Ok(());
        };
        let Some(h) = weight(head).await else {
            return Err(RebuildRefusal::NotHeavier { head: 0, tip: 0 });
        };
        let Some(t) = weight(tip).await else {
            return Ok(());
        };
        // The tie-break is what converges a node restarted on the losing one of
        // two equal-score siblings (2026-08-06). r1007 G8: on equal scores the
        // order is fork choice's ForkChoiceKey (blue work, VRF output, hash),
        // read from the two committed headers. An unreadable header refuses.
        let key = |hash: Hash| {
            self.storage
                .blocks
                .get_block(&hash)
                .ok()
                .flatten()
                .map(|b| citrate_consensus::types::ForkChoiceKey::of_header(&b.header))
        };
        let tie_won = h == t && matches!((key(head), key(tip)), (Some(a), Some(b)) if a > b);
        if h > t || tie_won {
            Ok(())
        } else {
            Err(RebuildRefusal::NotHeavier { head: h, tip: t })
        }
    }

    /// The precondition of every from-genesis rebuild, checked under the
    /// advance lock BEFORE anything is changed (the rebuild's first write moves
    /// the durable applied tip to genesis, and a process that stops mid-replay
    /// keeps whatever height the replay reached).
    ///
    /// A rebuild toward `head` is allowed only when `head`'s ancestry is fully
    /// stored down to a block of the applied chain (the fork point), that fork
    /// point is BELOW the applied tip (otherwise there is nothing to abandon; a
    /// genesis tip is the exception, where the replay is a plain forward apply),
    /// and `head` outranks the applied tip in fork choice's order. The depth of
    /// the switch is NOT capped at `MAX_REORG_DEPTH`: a node that sealed a long
    /// branch of its own (r1006, 3,300+ blocks) must still be able to rejoin a
    /// heavier chain. The finality floor (I4) bounds it in `recover_to_head`.
    pub(crate) async fn rebuild_target(
        &self,
        state: &AppliedState,
        head: Hash,
        genesis_hash: Hash,
    ) -> Result<RebuildPlan, RebuildRefusal> {
        let unreadable = RebuildRefusal::Unreadable;
        let tip = state.tip;
        let mut cursor = head;
        let fork = loop {
            // Genesis (stored, or the unstored `Hash::default` sentinel) is the
            // base of every chain this node can rebuild.
            if cursor == genesis_hash {
                break AppliedTip {
                    hash: cursor,
                    height: 0,
                };
            }
            let header = match self.storage.blocks.get_header(&cursor) {
                Ok(Some(h)) => h,
                // RC-10: fork choice can name a block whose header is still
                // being written. That is "not known yet", never a missing
                // ancestor.
                Ok(None) if cursor == head => {
                    return Err(RebuildRefusal::HeadNotStored { head: cursor })
                }
                Ok(None) => return Err(RebuildRefusal::MissingAncestor { missing: cursor }),
                Err(e) => return Err(unreadable(format!("header {cursor}: {e}"))),
            };
            let height = header.height;
            if self.is_applied(state, cursor, height).map_err(unreadable)? {
                break AppliedTip {
                    hash: cursor,
                    height,
                };
            }
            if height == 0 {
                // A height-0 block that is not this chain's genesis.
                return Err(RebuildRefusal::MissingAncestor { missing: cursor });
            }
            cursor = header.selected_parent_hash;
        };
        if fork.hash == head {
            return Err(RebuildRefusal::OnAppliedChain {
                height: fork.height,
            });
        }
        // From a genesis tip the replay abandons nothing (it is the forward
        // apply, trusted); above it, the drain reaches a descendant forward.
        if fork.hash == tip.hash && tip.height > 0 {
            return Err(RebuildRefusal::DescendsFromTip);
        }
        self.outranks_tip(head, tip.hash).await?;
        Ok(RebuildPlan {
            fork,
            abandoned: tip.height.saturating_sub(fork.height),
        })
    }

    /// For a fork-choice head that DESCENDS from the applied tip but lies past
    /// the forward cap: the block on its ancestry at most `reorg_forward_cap()
    /// - 1` above the tip, which `reorg_to` reaches by applying forward from the
    /// tip (no revert). `Ok(None)` when `head` does not descend from the tip.
    fn forward_step_toward(
        &self,
        state: &AppliedState,
        head: Hash,
    ) -> anyhow::Result<Option<Hash>> {
        let tip = state.tip;
        if !self.head_descends_from(head, tip.hash, tip.height)? {
            return Ok(None);
        }
        let limit = tip
            .height
            .saturating_add(reorg_forward_cap().saturating_sub(1));
        let mut cursor = head;
        while let Some(block) = read_block(&self.storage, &cursor)? {
            if block.header.height <= limit {
                return Ok((cursor != tip.hash).then_some(cursor));
            }
            cursor = block.selected_parent();
        }
        Ok(None)
    }

    /// The shared state-advance lock (applied tip + reorg snapshot ring). The
    /// producer acquires this across its execute→persist critical section so
    /// production never races the receive path, and records the sealed block via
    /// [`record_produced`] before release.
    pub fn advance_lock(&self) -> Arc<Mutex<AppliedState>> {
        self.lock.clone()
    }

    /// #126 (producer catch-up gate): a handle to the "spine rebuild in progress" flag.
    /// The producer refuses to seal while this is set — a rebuild is rewriting the
    /// applied tip from genesis, so the executor's live state is transiently NOT the
    /// state of any committable tip.
    pub fn rebuild_in_progress_handle(&self) -> Arc<AtomicBool> {
        self.rebuild_in_progress.clone()
    }

    /// CV-7b: set while the applied tip is held on a dead branch (see the
    /// `dead_branch` field). The producer refuses to seal while it is set.
    pub fn dead_branch_handle(&self) -> Arc<AtomicBool> {
        self.dead_branch.clone()
    }

    /// CV-7b: the durable dead-branch marker, or `None` when the applied tip
    /// is not held on a dead branch. Source: `citrate_storage::chain::wedge`
    /// in this node's chain database.
    pub fn wedge(&self) -> anyhow::Result<Option<citrate_storage::chain::wedge::WedgeRecord>> {
        citrate_storage::chain::wedge::read(&self.storage.db)
    }

    /// CV-7b: record that the switch from the applied tip to `head` was
    /// refused for good (`RefusePruned`): the applied branch above `fork` is
    /// dead. Idempotent per (dead tip, head): an unchanged record is not
    /// rewritten, and the first refusal's time is kept.
    fn record_dead_branch(&self, state: &AppliedState, head: Hash, fork: AppliedTip, why: &str) {
        let head_height = match read_block(&self.storage, &head) {
            Ok(Some(b)) => b.header.height,
            _ => 0,
        };
        self.record_dead_branch_at(state, head, head_height, fork, why);
    }

    /// Dead-branch evidence (`dead_branch.rs`): record the marker for the
    /// applied branch above `fork`, toward the certified block `head` @
    /// `head_height` (which this node need not hold), if and only if the
    /// applied tip is still `expected_tip` (the tip the evidence was judged
    /// against) and `fork` is still on the applied chain. Under the advance
    /// lock, so no block can be applied between the check and the write.
    /// Returns whether the marker is recorded.
    pub async fn record_dead_branch_on_evidence(
        &self,
        expected_tip: Hash,
        fork: AppliedTip,
        head: Hash,
        head_height: u64,
        why: &str,
    ) -> bool {
        let state = self.lock.lock().await;
        if state.tip.hash != expected_tip || fork.height >= state.tip.height {
            return false;
        }
        // On the applied chain: the canonical height index (one read; the
        // executed chain's block at that height, as ancestor sync judges it).
        match self
            .storage
            .blocks
            .get_canonical_block_by_height(fork.height)
        {
            Ok(Some(h)) if h == fork.hash => {}
            _ => return false,
        }
        self.record_dead_branch_at(&state, head, head_height, fork, why);
        self.dead_branch.load(Ordering::SeqCst)
    }

    /// Dead-branch evidence: clear a marker that evidence recorded (its reason
    /// starts with `prefix`) once the applied tip is no longer its dead tip:
    /// the branch it called dead was extended after all (a wedged node seals
    /// nothing, so any move is another producer's block). A marker the
    /// applicator recorded itself (`RefusePruned`) is left alone. Returns
    /// whether a marker was cleared.
    pub async fn clear_evidence_dead_branch(&self, prefix: &str) -> bool {
        let state = self.lock.lock().await;
        let record = match citrate_storage::chain::wedge::read(&self.storage.db) {
            Ok(Some(r)) => r,
            _ => return false,
        };
        if !record.reason.starts_with(prefix) || state.tip.hash == record.dead_tip {
            return false;
        }
        match citrate_storage::chain::wedge::clear(&self.storage.db) {
            Ok(()) => {
                self.dead_branch.store(false, Ordering::SeqCst);
                info!(
                    "SYNCSTATE: the applied tip moved to {} @ {} after the dead-branch evidence \
                     marked {} @ {}; its branch is not dead, marker cleared",
                    state.tip.hash, state.tip.height, record.dead_tip, record.dead_tip_height
                );
                true
            }
            Err(e) => {
                warn!("SYNCSTATE: could not clear the dead-branch marker: {e}");
                false
            }
        }
    }

    fn record_dead_branch_at(
        &self,
        state: &AppliedState,
        head: Hash,
        head_height: u64,
        fork: AppliedTip,
        why: &str,
    ) {
        let previous = citrate_storage::chain::wedge::read(&self.storage.db)
            .ok()
            .flatten();
        let since_unix = match &previous {
            Some(p) if p.dead_tip == state.tip.hash => p.since_unix,
            _ => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        };
        let record = citrate_storage::chain::wedge::WedgeRecord {
            dead_tip: state.tip.hash,
            dead_tip_height: state.tip.height,
            fork_point: fork.hash,
            fork_height: fork.height,
            head,
            head_height,
            reason: why.to_string(),
            since_unix,
        };
        if previous.as_ref() == Some(&record) {
            self.dead_branch.store(true, Ordering::SeqCst);
            return;
        }
        match citrate_storage::chain::wedge::write(&self.storage.db, &record) {
            Ok(()) => warn!(
                "SYNCSTATE wedged: applied tip {} @ {} is on a dead branch {} block(s) above the \
                 fork point {} @ {} (fork-choice head {} @ {}); this node stops serving, \
                 advertising and sealing on it. Reason: {why}",
                record.dead_tip,
                record.dead_tip_height,
                record.fork_depth(),
                record.fork_point,
                record.fork_height,
                record.head,
                record.head_height
            ),
            Err(e) => warn!("SYNCSTATE: could not record the dead-branch marker: {e}"),
        }
        self.dead_branch.store(true, Ordering::SeqCst);
    }

    /// CV-7b: clear the dead-branch marker once the applied tip has left the
    /// dead branch (a reorg, a rebuild, or a rollback took it below or off the
    /// recorded dead tip). A tip still at or above the dead tip on the same
    /// branch keeps it. Called under the advance lock.
    fn reconcile_dead_branch(&self, state: &AppliedState) {
        if !self.dead_branch.load(Ordering::SeqCst) {
            return;
        }
        let record = match citrate_storage::chain::wedge::read(&self.storage.db) {
            Ok(Some(r)) => r,
            Ok(None) => {
                self.dead_branch.store(false, Ordering::SeqCst);
                return;
            }
            Err(_) => return,
        };
        let still_on_it = state.tip.hash == record.dead_tip
            || (state.tip.height > record.dead_tip_height
                && matches!(
                    self.ancestor_hash_at_height(state.tip.hash, record.dead_tip_height),
                    Ok(Some(h)) if h == record.dead_tip
                ));
        if still_on_it {
            return;
        }
        match citrate_storage::chain::wedge::clear(&self.storage.db) {
            Ok(()) => {
                self.dead_branch.store(false, Ordering::SeqCst);
                info!(
                    "SYNCSTATE: applied tip {} @ {} has left the dead branch (was {} @ {}); \
                     marker cleared",
                    state.tip.hash, state.tip.height, record.dead_tip, record.dead_tip_height
                );
            }
            Err(e) => warn!("SYNCSTATE: could not clear the dead-branch marker: {e}"),
        }
    }

    /// #126 (producer catch-up gate): a handle to the "DAG hydration complete" signal
    /// (`None` when no fork-choice is wired — tests / fixed-tip stubs — meaning "treat
    /// as hydrated"). The producer refuses to seal until this is set, so a node still
    /// hydrating its DAG after a restart cannot produce on a not-yet-authoritative tip.
    pub fn dag_hydrated_handle(&self) -> Option<Arc<AtomicBool>> {
        self.dag_hydrated.clone()
    }

    /// Current applied tip (locks briefly).
    pub async fn applied_tip(&self) -> AppliedTip {
        self.lock.lock().await.tip
    }

    /// r1007 S3-3b: apply chain block `block` by executing its ordered
    /// mergeset on the current state (post(SP(block))) and checking its
    /// commitments (`Executor::apply_accepting_block`). `persist` commits state,
    /// receipts and the applied tip atomically; `verify` false is the trusted
    /// replay of a from-genesis rebuild (the final root is checked once).
    /// Spec 06 §3.10 (D11): disqualify `hash` from the selected chain when
    /// `e` is a fault of the block's own data, found by executing its mergeset:
    /// a commitment that does not reproduce. Node-local failures (a missing
    /// member body, storage, an unmaterialized reward policy) never
    /// disqualify; the node retries. Returns whether it disqualified.
    async fn disqualify_on(&self, hash: Hash, e: &ExecutionError) -> bool {
        if !is_block_fault(e) {
            return false;
        }
        match &self.ghostdag {
            Some(g) => {
                g.disqualify(&hash).await;
                true
            }
            None => false,
        }
    }

    pub(crate) async fn accept_block(
        &self,
        block: &Block,
        persist: bool,
        verify: bool,
    ) -> Result<(Hash, citrate_execution::acceptance::MergesetExecution), ExecutionError> {
        let members = crate::mergeset::accepted_members(
            &self.storage,
            self.ghostdag.as_deref(),
            &block.header,
            None,
        )
        .await
        .map_err(ExecutionError::ApplyInputUnavailable)?;
        let block_hashes = if block.header.selected_parent_hash == Hash::default() {
            std::collections::HashMap::new()
        } else {
            self.recent_chain
                .block_hashes(
                    &self.storage,
                    block.header.selected_parent_hash,
                    block.header.height.saturating_sub(1),
                )
                .map_err(ExecutionError::ApplyInputUnavailable)?
        };
        let calc = &self.reward_calculator;
        let emission =
            |height: u64,
             txs: &[citrate_consensus::types::Transaction],
             receipts: &[citrate_execution::types::TransactionReceipt]| {
                canonical_emission(calc, height, txs, receipts)
            };
        self.executor
            .apply_accepting_block(
                block,
                &crate::mergeset::as_accepted(&members),
                &emission,
                block_hashes,
                persist,
                verify,
            )
            .await
    }

    /// r1007 S3-3b / spec 06 §9.4: after the applied chain executed `exec`,
    /// drop every executed tx from the pool (whichever block included it) and
    /// offer the skipped occurrences back (a nonce gap or the gas budget can
    /// make them valid later; the pool re-validates each against the new tip).
    async fn sync_mempool_after_accept(
        &self,
        members_txs: &[citrate_consensus::types::Transaction],
        exec: &citrate_execution::acceptance::MergesetExecution,
    ) {
        let Some(mempool) = self.mempool.as_ref() else {
            return;
        };
        for tx in &exec.executed {
            let _ = mempool.remove_included(&tx.hash).await;
        }
        let skipped: std::collections::HashSet<Hash> = exec
            .occurrences
            .iter()
            .filter(|o| {
                matches!(
                    o.outcome,
                    citrate_execution::acceptance::OccurrenceOutcome::Skipped(r)
                        if r != citrate_execution::acceptance::SkipReason::Invalid
                )
            })
            .map(|o| o.tx_hash)
            .collect();
        let executed: std::collections::HashSet<Hash> =
            exec.executed.iter().map(|t| t.hash).collect();
        let offer: Vec<citrate_consensus::types::Transaction> = members_txs
            .iter()
            .filter(|t| skipped.contains(&t.hash) && !executed.contains(&t.hash))
            .cloned()
            .collect();
        if !offer.is_empty() {
            let n = offer.len();
            let pooled = mempool.reinject_transactions(offer).await;
            debug!("mergeset: {n} skipped tx(s) offered back to the pool, {pooled} pooled");
        }
    }

    /// The bodies' transactions of `block`'s accepted members (for the pool
    /// re-offer of skipped occurrences). Read-only; a miss yields nothing.
    async fn member_txs(&self, block: &Block) -> Vec<citrate_consensus::types::Transaction> {
        match crate::mergeset::accepted_members(
            &self.storage,
            self.ghostdag.as_deref(),
            &block.header,
            None,
        )
        .await
        {
            Ok(m) => m.into_iter().flat_map(|(b, _)| b.transactions).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Persist the applied-tip pointer + this block's verified state root (crash
    /// recovery / fast startup). Non-fatal on failure — logged, not returned.
    fn persist_applied(&self, block_hash: &Hash, height: u64, state_root: &Hash) {
        // SRP-S3b: the applied-tip pointer is advanced ATOMICALLY with the state batch
        // inside `Executor::apply_block` (persist_state_changes_with_tip) — that is the
        // crash-consistency guarantee. This re-writes the SAME tip via the block store: an
        // idempotent no-op in production (same value, right after the atomic commit, so it
        // can never create a state-ahead-of-tip window), and the durable tip write for
        // tests whose executor has no persistent state store. Also persists the block's
        // state root (a separate fast-start/diagnostic pointer).
        if let Err(e) = self.storage.blocks.put_applied_tip(block_hash, height) {
            warn!(
                "execute-on-receive: applied block {} @ {} but failed to persist tip: {}",
                block_hash, height, e
            );
        }
        if let Err(e) = self.storage.state.put_state_root(block_hash, state_root) {
            warn!(
                "execute-on-receive: failed to persist state root for {}: {}",
                block_hash, e
            );
        }
    }

    /// The single persisted block that directly extends the applied `tip` on the
    /// selected chain: a child of `tip.hash` whose `selected_parent` is `tip.hash`
    /// and which sits exactly one height above it.
    /// - `Ok(Some(block))` — a unique linear extension is persisted.
    /// - `Ok(None)` — none persisted (chain tip, or an out-of-order gap not yet filled).
    /// - `Err(())` — MULTIPLE selected-parent children at that height (a fork /
    ///   equivocation): linear extension is ambiguous, defer to fork-choice (step 4).
    ///
    /// `get_children` returns blocks listing `tip` as ANY parent (selected or
    /// merge); the `selected_parent` filter keeps only the linear canonical chain.
    fn next_persisted_extension(&self, tip: &AppliedTip) -> Result<Option<Block>, ()> {
        let children = match self.storage.blocks.get_children(&tip.hash) {
            Ok(c) => c,
            Err(e) => {
                warn!(
                    "execute-on-receive: get_children({}) failed: {}",
                    tip.hash, e
                );
                return Ok(None);
            }
        };
        // A child that cannot be read is not "no child": skipping it could make a
        // fork look like a unique extension. Do not advance on this pass.
        let mut extensions: Vec<Block> = Vec::new();
        for h in children {
            match read_block(&self.storage, &h) {
                Ok(Some(b)) => {
                    if b.selected_parent() == tip.hash
                        && Some(b.header.height) == tip.height.checked_add(1)
                    {
                        extensions.push(b);
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    warn!("execute-on-receive: {e}; not advancing past {}", tip.hash);
                    return Ok(None);
                }
            }
        }
        match extensions.len() {
            0 => Ok(None),
            1 => Ok(extensions.pop()),
            _ => Err(()),
        }
    }

    /// Walk the applied tip FORWARD through already-persisted descendants on the
    /// selected chain, executing + state-root-verifying each, until no persisted
    /// block extends it (chain tip), a fork is hit, or a block is rejected.
    ///
    /// Subsumes the step-2 direct extension (one iteration) AND step-3 gap-extend:
    /// because every received block is persisted (`put_block`) before the driver
    /// runs, the instant an out-of-order gap is filled the whole contiguous suffix
    /// drains in a single call. Must be called with the lock held (mutates the live
    /// `tip`). Blocks applied before a rejection are valid + committed; the chain
    /// simply cannot advance past the offending block until fork-choice (step 4)
    /// routes around it.
    async fn drain_forward(&self, state: &mut AppliedState) -> DrainOutcome {
        let mut applied: Vec<Hash> = Vec::new();
        loop {
            let block = match self.next_persisted_extension(&state.tip) {
                Ok(Some(b)) => b,
                Ok(None) => break,
                Err(()) => {
                    debug!(
                        "execute-on-receive: fork above applied tip {} @ {} — deferring to reorg (step 4)",
                        state.tip.hash, state.tip.height
                    );
                    break;
                }
            };
            let block_hash = block.header.block_hash;
            let height = block.header.height;
            // r1007 S3-3b: the chain block executes its accepted mergeset.
            let apply_result = self.accept_block(&block, true, true).await;
            match apply_result {
                Ok((_root, exec)) => {
                    let members_txs = self.member_txs(&block).await;
                    self.sync_mempool_after_accept(&members_txs, &exec).await;
                    state.record(block_hash, height, self.executor.state_snapshot());
                    self.persist_applied(&block_hash, height, &block.state_root);
                    applied.push(block_hash);
                    info!(
                        "execute-on-receive: applied block {} @ height {} (root verified)",
                        block_hash, height
                    );
                    // SRP-S4 injective fingerprint (env-gated): log per-block so a
                    // continuously-running node and a cold-sync can be diffed at a wedge
                    // height even though their consensus roots agree. Diagnostic only.
                    if std::env::var("CITRATE_SRP_FINGERPRINT").is_ok() {
                        warn!(
                            "SRP-FP applied @ {} root={} fp={}",
                            height,
                            block.state_root,
                            self.executor.state_db().full_state_fingerprint()
                        );
                    }
                    // VALIDATOR-S1: re-sync the selector if this crossed a snapshot boundary.
                    self.maybe_sync_registry(height, Some(block.header.timestamp))
                        .await;
                    // RC-1c: one block's execution is the most this task holds its
                    // runtime worker for (see `yield_between_blocks`).
                    yield_between_blocks().await;
                }
                Err(ExecutionError::StateRootMismatch { expected, got }) => {
                    warn!(
                        "execute-on-receive: REJECT block {} @ {} — state root mismatch (claimed {}, computed {})",
                        block_hash, height, expected, got
                    );
                    self.disqualify_on(
                        block_hash,
                        &ExecutionError::StateRootMismatch { expected, got },
                    )
                    .await;
                    // SRP-S4: dump the injective per-account digest of the state that
                    // produced the DIVERGENT computed root, so a diff vs a healthy node's
                    // digest at this height NAMES the account (env-gated, diagnostic only).
                    if std::env::var("CITRATE_SRP_FINGERPRINT").is_ok() {
                        warn!(
                            "SRP-FP REJECT @ {} fp={}",
                            height,
                            self.executor.state_db().full_state_fingerprint()
                        );
                        for line in self.executor.state_db().full_state_digest_lines() {
                            warn!("SRP-FP-DIGEST @ {} {}", height, line);
                        }
                    }
                    return DrainOutcome {
                        applied,
                        rejected: Some((
                            block_hash,
                            format!("state root mismatch: claimed {expected}, computed {got}"),
                        )),
                    };
                }
                Err(e) => {
                    warn!(
                        "execute-on-receive: REJECT block {} @ {} — execution error: {}",
                        block_hash, height, e
                    );
                    self.disqualify_on(block_hash, &e).await;
                    return DrainOutcome {
                        applied,
                        rejected: Some((block_hash, format!("execution error: {e}"))),
                    };
                }
            }
        }
        DrainOutcome {
            applied,
            rejected: None,
        }
    }

    /// Abort a reorg: memory and the §R' policy cell back to `pre_state`, and
    /// the store (at the fork point, `base_snapshot`) reconciled back to it with
    /// `pre_tip` and the abandoned receipts, as ONE working-set transition, so
    /// an external read waits for both halves instead of seeing memory on the
    /// old branch with the store still at the fork point.
    fn revert_to_pre_reorg(
        &self,
        pre_state: StateSnapshot,
        pre_policy: Option<citrate_execution::block_rewards::EpochRewardPolicy>,
        base_snapshot: &StateSnapshot,
        pre_tip: AppliedTip,
        restore_index: &ReceiptIndexBatch,
        new_tip: Hash,
    ) {
        let _transition = self.executor.state_transition();
        self.executor.state_restore(pre_state);
        self.executor.restore_reward_policy(pre_policy);
        if let Err(re) = self.executor.reconcile_store_from_with_index(
            base_snapshot,
            Some((pre_tip.hash, pre_tip.height)),
            restore_index,
        ) {
            warn!(
                "execute-on-receive: reorg to {} abort — store restore to pre_state failed: {re}",
                new_tip
            );
        }
    }

    /// Reorg the applied chain to `new_tip`: revert world state to the fork point
    /// (the deepest applied block on both the current and the target chain), then
    /// re-apply + state-root-verify the winning branch forward to `new_tip`.
    ///
    /// The fork point is found by walking `new_tip`'s selected-parent ancestry
    /// until it meets a retained applied block `(height, hash)` in the snapshot
    /// ring — which both locates the divergence and guarantees a snapshot to
    /// revert to. Guards (each leaves world state byte-identical — invariant I3):
    /// - fork point older than the retained window (`MAX_REORG_DEPTH`) → `Rejected`
    ///   (too deep to revert; treated like a finality violation);
    /// - fork point below the finalized floor → `Rejected` (I4: never revert past
    ///   finality);
    /// - a missing or bad block on the winning branch → `Rejected`, and the ENTIRE
    ///   attempt is rolled back to the pre-reorg state (an outer full snapshot).
    ///
    /// Must be called with the lock held (mutates the live `AppliedState`).
    pub async fn reorg_to(&self, state: &mut AppliedState, new_tip: Hash) -> ReorgOutcome {
        if new_tip == state.tip.hash {
            return ReorgOutcome::NoChange;
        }
        // SRP-S3c: NEVER reorg to a block already on the applied chain. Such a block is an
        // ANCESTOR of (or equal to) the current applied tip, so reorging to it would REVERT
        // committed blocks — a backwards reorg, which fork-choice must never do (it only ever
        // ADVANCES to a strictly heavier tip). After a miner restart, `select_tip` transiently
        // returned an already-applied ancestor as "best"; without this guard, `reorg_to`
        // `state_restore`d the executor back to that fork-point snapshot, FREEZING the
        // producer's sealed state root (every subsequent block re-sealed the fork-point root
        // while balances advanced) and wedging the fleet (block-174). If the block's height
        // is unknown (not persisted), fall through to the normal fork-point walk.
        // A read ERROR is not "not persisted": decline the reorg (nothing changed yet).
        let new_tip_block = match read_block(&self.storage, &new_tip) {
            Ok(b) => b,
            Err(e) => {
                warn!("execute-on-receive: reorg to {new_tip} declined: {e}");
                return ReorgOutcome::Rejected(format!("reorg to {new_tip}: {e}"));
            }
        };
        // The ring alone cannot answer this: after a restart it may hold only
        // the tip (no undo records), so an older applied block (or one below the DAG pruning point)
        // would read as a fork and walk past the ring into `BeyondReorgWindow`
        // and a from-genesis rebuild TOWARD THE NODE'S OWN ANCESTOR (r1006,
        // 2026-10-28). `is_applied` falls back to the canonical height index.
        if let Some(nb) = new_tip_block {
            let applied = match self.is_applied(state, new_tip, nb.header.height) {
                Ok(a) => a,
                Err(e) => {
                    return ReorgOutcome::Rejected(format!("reorg to {new_tip}: {e}"));
                }
            };
            if applied {
                debug!(
                    "execute-on-receive: fork-choice tip {} @ {} is already on the applied chain (ancestor of tip {} @ {}) — declining backwards reorg",
                    new_tip, nb.header.height, state.tip.hash, state.tip.height
                );
                return ReorgOutcome::NoChange;
            }
        }
        // Outer safety net: a byte-exact snapshot of the current state + tip so a
        // failed reapply is fully undone (I3). This is the pre-reorg applied tip.
        let pre_state = self.executor.state_snapshot();
        let pre_tip = state.tip;
        // VALIDATOR-S1 §R': the reward-policy cell is NOT part of `state_snapshot`,
        // yet the in-loop reapply below re-materializes it at each crossed S(E). Capture
        // it here so EVERY abort arm can restore it — a failed reorg must never leave the
        // shared policy mutated (it would fork the next block the producer/receiver settles).
        let pre_policy = self.executor.capture_reward_policy();

        // Walk new_tip's selected-parent ancestry down to the fork point (the
        // first ancestor that is a retained applied block), collecting the branch.
        //
        // DEPTH BOUND (2026-08-09 wedge fix). The fork point must be a RETAINED
        // applied block: the ring keeps heights >= `tip.height - MAX_REORG_DEPTH`.
        // Bound the DOWNWARD walk by that REVERT floor — NOT by the branch length.
        // The old `branch.len() >= MAX_REORG_DEPTH` check conflated the (cheap,
        // snapshot-free) FORWARD reapply with the (snapshot-bounded) revert: when
        // the drain lagged the fork-choice tip, a fork point only 1 block below the
        // applied tip sat under a 513-block winning branch, and the length cap
        // rejected a 1-deep reorg — freezing the producer for ~11.7h until a manual
        // restart. Now: a shallow fork point beneath a long winning branch reorgs;
        // only a fork point genuinely below the retained window is `BeyondReorgWindow`
        // (→ the runtime spine rebuild), and the forward length is bounded separately
        // by `MAX_REORG_FORWARD` purely to cap this Vec's memory.
        //
        // S3-4 (CV-7a): the revert floor is the undo window (`MAX_REORG_DEPTH`
        // = the prune retention), not the in-memory ring. A fork point below the
        // ring is recognised on the applied chain by one descending header walk
        // (`AppliedWalk`), and its state is rebuilt from the undo records below.
        let revert_floor = state.tip.height.saturating_sub(MAX_REORG_DEPTH);
        let ring_low = state
            .snapshots
            .keys()
            .next()
            .copied()
            .unwrap_or(state.tip.height);
        let mut below_ring = AppliedWalk::new(&self.storage, state.tip);
        // new_tip .. fork_point+1, as (hash, height, claimed state root).
        // (hash, height, state root, header timestamp): the timestamp feeds the
        // registry re-sync at a crossed S(E) (TOK1B vote label, after the commit).
        let mut branch: Vec<(Hash, u64, Hash, u64)> = Vec::new();
        let mut cursor = new_tip;
        let fork = loop {
            let block = match read_block(&self.storage, &cursor) {
                Ok(Some(b)) => b,
                Err(e) => {
                    // Nothing has changed yet; a read error is never a missing block
                    // (which could pass for the genesis sentinel).
                    return ReorgOutcome::Rejected(format!("reorg to {new_tip}: {e}"));
                }
                Ok(None) => {
                    // The genesis base is a sentinel (`Hash::default` @ height 0)
                    // seeded into the ring at construction with no stored block. A
                    // branch that forks at genesis walks down to it — that is the
                    // fork point, and its snapshot is the base to revert to.
                    if let Some((h0, _)) = state.snapshots.get(&0) {
                        if *h0 == cursor {
                            break AppliedTip {
                                hash: cursor,
                                height: 0,
                            };
                        }
                    }
                    // The sentinel below the ring: the fork point is genesis
                    // and it has no stored block to check a rebuilt state
                    // against, so the switch is the from-genesis rebuild.
                    if cursor == Hash::default() {
                        return ReorgOutcome::BeyondReorgWindow {
                            new_tip,
                            stopped_at: 0,
                        };
                    }
                    return ReorgOutcome::Rejected(format!(
                        "reorg to {new_tip}: missing block {cursor} on branch"
                    ));
                }
            };
            let h = block.header.height;
            if let Some((hash, _)) = state.snapshots.get(&h) {
                if *hash == cursor {
                    break AppliedTip {
                        hash: cursor,
                        height: h,
                    }; // fork point (the base)
                }
            } else if h < ring_low && h > revert_floor && h <= state.tip.height {
                // Below the ring, inside the window: on the applied chain?
                match below_ring.hash_at(h) {
                    Ok(Some(applied)) if applied == cursor => {
                        break AppliedTip {
                            hash: cursor,
                            height: h,
                        };
                    }
                    Ok(_) => {}
                    Err(e) => {
                        // The applied chain cannot be followed below the ring
                        // (a header missing, e.g. the tip purged at start-up):
                        // no fork point can be proven here, so the switch is
                        // the rebuild path's, as for any fork below the ring
                        // before S3-4. Nothing has changed yet.
                        debug!(
                            "execute-on-receive: reorg to {new_tip}: applied chain unreadable below the ring at {h}: {e}"
                        );
                        return ReorgOutcome::BeyondReorgWindow {
                            new_tip,
                            stopped_at: h,
                        };
                    }
                }
            }
            // NB: do NOT bail on `block.is_genesis()` — that is true for any
            // first block (its selected_parent is the genesis sentinel), and we
            // must still step to that sentinel, which the `None` arm above turns
            // into the genesis fork point.
            //
            // Below the retained window: no snapshot can exist for this height or
            // any deeper, so the revert base is gone — this reorg can only be done
            // by the from-genesis spine rebuild. (We checked the snapshot at `h`
            // just above, so a fork point exactly AT the floor is still handled.)
            if h <= revert_floor {
                return ReorgOutcome::BeyondReorgWindow {
                    new_tip,
                    stopped_at: h,
                };
            }
            // Memory guard: bound the forward branch Vec. A far-ahead fork-choice
            // head (huge drain lag / long outage) is rebuilt via the hash-only
            // spine path instead of collecting tens of thousands of full blocks.
            if branch.len() as u64 >= reorg_forward_cap() {
                return ReorgOutcome::BeyondReorgWindow {
                    new_tip,
                    stopped_at: h,
                };
            }
            cursor = block.selected_parent();
            branch.push((
                block.header.block_hash,
                h,
                block.state_root,
                block.header.timestamp,
            ));
        };

        // I4: never revert below the finalized floor (including a registered
        // certificate whose block has become canonical since it was checked).
        let floor = self.effective_floor(state, false);
        if fork.height < floor {
            return ReorgOutcome::Rejected(format!(
                "reorg fork point height {} below finalized height {}",
                fork.height, floor
            ));
        }

        // C1-R: the receipts of the abandoned applied blocks (fork point, pre_tip]
        // leave the receipt index in the SAME batch that moves the durable tip to the
        // fork point; every abort below puts them back with the tip it restores.
        // Both are prepared in full BEFORE anything is changed: a read error (or an
        // incomplete walk) declines the reorg with memory, store, receipts and tip
        // untouched, so no abort below can ever restore from a partial copy.
        let fork_height = fork.height;
        let (abandon_index, restore_index) = match self.abandoned_receipt_index(
            pre_tip.hash,
            pre_tip.height,
            usize::try_from(MAX_REORG_DEPTH).unwrap_or(usize::MAX),
            |b| b.header.height > fork_height,
        ) {
            Ok((abandon, restore, Some(base))) if base == fork => (abandon, restore),
            Ok((_, _, base)) => {
                return ReorgOutcome::Rejected(format!(
                    "reorg to {new_tip}: the applied chain from {} does not reach the fork point {} @ {} (walk ended at {base:?})",
                    pre_tip.hash, fork.hash, fork.height
                ));
            }
            Err(e) => {
                warn!("execute-on-receive: reorg to {new_tip} declined: {e}");
                return ReorgOutcome::Rejected(format!("reorg to {new_tip}: {e}"));
            }
        };

        // Revert IN-MEMORY state to the fork point. `base_snapshot` is RETAINED
        // (cloned into `state_restore`) because it is also the reconcile baseline for
        // both the success (forward) and abort (restore) store writes below.
        // Below the ring the fork-point state is rebuilt from the undo records
        // (S3-4), checked against the fork block's state root; a record that is
        // missing or does not reproduce it leaves the reorg to the rebuild /
        // dead-branch path, with nothing changed.
        let base_snapshot = match state.snapshots.get(&fork.height) {
            Some((_, snap)) => snap.clone(),
            None => match state.snapshots.iter().next() {
                Some((low_h, (low_hash, low_snap))) if *low_h > fork.height => {
                    match revert_from_undo(
                        &self.storage,
                        AppliedTip {
                            hash: *low_hash,
                            height: *low_h,
                        },
                        low_snap,
                        fork,
                    ) {
                        Ok(snap) => {
                            info!(
                                "execute-on-receive: reorg to {new_tip}: fork point {} @ {} rebuilt from {} undo record(s) below the ring",
                                fork.hash,
                                fork.height,
                                low_h.saturating_sub(fork.height)
                            );
                            snap
                        }
                        Err(e) => {
                            warn!(
                                "execute-on-receive: reorg to {new_tip}: fork point {} @ {} cannot be rebuilt from the undo records: {e}",
                                fork.hash, fork.height
                            );
                            return ReorgOutcome::BeyondReorgWindow {
                                new_tip,
                                stopped_at: fork.height,
                            };
                        }
                    }
                }
                _ => {
                    return ReorgOutcome::Rejected(format!(
                        "reorg fork point snapshot missing at height {}",
                        fork.height
                    ));
                }
            },
        };
        // The restore and the store revert below are ONE working-set transition:
        // an external read (mempool admission, candidate selection, RPC) waits
        // until both are done, so it never sees memory at the fork point with the
        // store still on the abandoned branch (and, being a read only, it never
        // changes the working set either way).
        let reverted = {
            let _transition = self.executor.state_transition();
            #[cfg(test)]
            test_reorg_window::fire(ReorgWindow::BeforeRestore);
            self.executor.state_restore(base_snapshot.clone());
            #[cfg(test)]
            test_reorg_window::fire(ReorgWindow::AfterRestore);

            // REORG-STORE-FIX (consensus fork remediation). The durable store is a FLAT
            // latest-state KV: an account/slot ABSENT from the in-memory fork-point working
            // set falls THROUGH to the store on read (`Executor::get_balance`/`get_nonce`/
            // `get_code_hash` and the REVM adapter `basic`/`storage`). Immediately after the
            // in-memory revert above, the store STILL holds the LOSING branch (`pre_state`),
            // so a reapply read of any account the fork point never resident-cached but the
            // losing branch persisted would return the losing value — settling the winning
            // block against stale state → state-root mismatch → the reorg ABORTS and the
            // node REJECTS a valid heavier branch its peers accepted (a partition/fork). This
            // is generic (it also bites NORMAL-TX reorgs), and §R' registry credits trigger
            // it reliably (the registry is credited on both branches but untouched at the
            // fork point).
            //
            // Fix: revert the durable store to the FORK POINT *before* reapply, so every
            // read-through resolves against fork-point state — uniformly for balance / nonce
            // / code / storage. `reconcile_store_from(baseline)` writes the diff from
            // `baseline` to CURRENT in-memory state; with memory just restored to the fork
            // point and the store == `pre_state`, `reconcile_store_from(&pre_state)` rewrites
            // the store from the losing branch back to the fork point (put changed accounts
            // /slots at their fork-point value, delete losing-branch-created ones). On
            // SUCCESS the store is reconciled forward to the winning branch (baseline = the
            // fork point); on EVERY abort it is reconciled back to `pre_state` — so an
            // aborted reorg still leaves the store byte-identical to before the attempt
            // (HIGH-2 / invariant I2). Only committed branch states (fork point / pre_state /
            // winning) are ever written — never an un-rollback-able candidate.
            // #126: land the FORK-POINT tip in the SAME fsync'd batch as the fork-point
            // state, so a crash during the (in-memory-only) reapply below leaves durable
            // state and durable tip both AT THE FORK POINT — never torn. On success the tip
            // advances to the winning tip (below); on abort it is restored to pre_tip.
            self.executor.reconcile_store_from_with_index(
                &pre_state,
                Some((fork.hash, fork.height)),
                &abandon_index,
            )
        };
        if let Err(e) = reverted {
            // The reconcile is a single atomic batch (unchanged on failure).
            // Restore in-memory state + the §R' policy cell and best-effort re-reconcile
            // the store back to pre_state (with pre_tip), then decline the reorg — world
            // state is left as before the attempt (invariant I3).
            self.revert_to_pre_reorg(
                pre_state.clone(),
                pre_policy.clone(),
                &base_snapshot,
                pre_tip,
                &restore_index,
                new_tip,
            );
            warn!(
                "execute-on-receive: reorg to {} aborted — could not revert store to fork point {} @ {}: {} (reverted to {})",
                new_tip, fork.hash, fork.height, e, pre_tip.hash
            );
            return ReorgOutcome::Rejected(format!(
                "reorg store-revert to fork point failed at height {}: {e}",
                fork.height
            ));
        }

        // Re-apply the winning branch forward IN-MEMORY ONLY (`apply_block_no_persist`).
        // Per-block writes are still NOT persisted (an abort must leave nothing of the
        // candidate branch on disk); the store — currently AT THE FORK POINT — is
        // reconciled ONCE, to the winning branch, only after the whole reorg succeeds.
        // Snapshots commit to the ring on success only.
        branch.reverse(); // fork_point+1 .. new_tip

        // The last `SNAPSHOT_RING_DEPTH` reapplied states (for the ring) and one
        // undo record per reapplied block inside the window at the new tip,
        // computed as the reapply goes, so a branch as long as the window never
        // holds more than a ring's worth of full snapshots.
        let ring_cap = usize::try_from(SNAPSHOT_RING_DEPTH).unwrap_or(usize::MAX);
        let mut new_snaps: std::collections::VecDeque<(u64, Hash, StateSnapshot)> =
            std::collections::VecDeque::new();
        let mut undo: Vec<citrate_execution::executor::BlockUndo> = Vec::new();
        let undo_floor = branch
            .last()
            .map(|(_, h, _, _)| *h)
            .unwrap_or(fork.height)
            .saturating_sub(MAX_REORG_DEPTH);
        let mut prev: (Hash, u64, StateSnapshot) = (fork.hash, fork.height, base_snapshot.clone());
        let mut tip = fork;

        // VALIDATOR-S1 §R' — ACTIVATION-BOUNDARY FIX (chain 40204 cold-sync wedge at
        // 2000, 2026-08-11). The forward path keeps the epoch policy governing a height
        // RESIDENT continuously from the last snapshot boundary S(E); the reorg reapply
        // re-materializes it ONLY when the reapply window CROSSES an S(E) (the in-loop
        // resync below, gated on `snapshot_epoch_at(h).is_some()`). But the validator
        // activation height (2000) is NOT a snapshot boundary — with EPOCH=1000,
        // LAG=200 the boundaries straddling it are S(2)=1800 and S(3)=2800. A reorg
        // whose window crosses activation but no S(E) (fork point >= the last S(E))
        // therefore never re-materializes the governing policy, so the first
        // §R'-active block settles against whatever cell happened to be resident (a
        // stale or unmaterialized epoch) → its state root can't be reproduced → the
        // reorg aborts at that block forever. Restore the forward-path invariant: seed
        // the epoch policy governing the FORK POINT (as-of the greatest S(E) <=
        // fork.height) BEFORE the reapply, so it holds regardless of which boundaries
        // the window includes. Policy-only (selector stays deferred + abort-safe);
        // `pre_policy` is already captured, so every abort arm still restores it.
        // PRE-SEED via the durable-first hook (`seed_governing_policy`): install the
        // fork-point-governing S(E) policy from the PER-EPOCH durable snapshot, which is
        // byte-identical to the producer's and survives a boundary-crossing reorg (the
        // latest-only snapshot alone would be a newer epoch). It recomputes from the
        // reverted fork-point state ONLY when no durable snapshot for S(E) exists — a
        // pre-upgrade store or a reorg past the retention window — and that path is logged
        // (`seed_governing_policy`). Falls back to the recompute hook entirely when the seed
        // hook is unwired (e.g. tests that inject only `registry_policy_resync`).
        if let Some(hook) = self
            .registry_policy_seed
            .as_ref()
            .or(self.registry_policy_resync.as_ref())
        {
            if let Some(gov) = crate::registry_sync::greatest_snapshot_at(fork.height) {
                if let Err(e) = hook(gov).await {
                    self.revert_to_pre_reorg(
                        pre_state.clone(),
                        pre_policy.clone(),
                        &base_snapshot,
                        pre_tip,
                        &restore_index,
                        new_tip,
                    );
                    warn!(
                        "execute-on-receive: reorg to {} aborted — governing-epoch policy seed at S({}) failed: {} (reverted to {})",
                        new_tip, gov, e, pre_tip.hash
                    );
                    return ReorgOutcome::Rejected(format!(
                        "reorg governing-epoch policy seed failed at S({gov}): {e}"
                    ));
                }
            }
        }

        // C1-R: the winning branch's receipts, committed with its state + tip below.
        let mut win_index = ReceiptIndexBatch::default();
        // The winning branch's tx hashes, for the re-injection after the commit.
        let mut carried: std::collections::HashSet<Hash> = std::collections::HashSet::new();
        for (branch_hash, _, _, _) in &branch {
            let block = match read_block(&self.storage, branch_hash) {
                Ok(Some(b)) => b,
                other => {
                    let e = match other {
                        Err(e) => e.to_string(),
                        _ => "not stored".to_string(),
                    };
                    self.revert_to_pre_reorg(
                        pre_state.clone(),
                        pre_policy.clone(),
                        &base_snapshot,
                        pre_tip,
                        &restore_index,
                        new_tip,
                    );
                    warn!(
                        "execute-on-receive: reorg to {new_tip} aborted — branch block {branch_hash} unreadable: {e} (reverted to {})",
                        pre_tip.hash
                    );
                    return ReorgOutcome::Rejected(format!(
                        "reorg to {new_tip}: branch block {branch_hash}: {e}"
                    ));
                }
            };
            let block = &block;
            // r1007 S3-3b: the winning chain block executes its accepted
            // mergeset; what it executed is what the new branch carries.
            let apply_result = self.accept_block(block, false, true).await;
            // RC-1c: a reorg re-applies up to the undo window (10,000 blocks) under
            // the advance lock; give the runtime a turn after each one.
            yield_between_blocks().await;
            match apply_result {
                Ok((_, exec)) => {
                    carried.extend(exec.executed.iter().map(|t| t.hash));
                    win_index.extend(ReceiptIndexBatch::for_accepting_block(block, &exec));
                    let h = block.header.height;
                    let hh = block.header.block_hash;
                    tip = AppliedTip {
                        hash: hh,
                        height: h,
                    };
                    let snap = self.executor.state_snapshot();
                    if h > undo_floor {
                        let (accounts, storage) = snap.pre_images_since(&prev.2);
                        undo.push(citrate_execution::executor::BlockUndo {
                            height: h,
                            hash: hh,
                            parent: Some((prev.0, prev.1)),
                            accounts,
                            storage,
                            models_jobs: Some(snap.model_job_pre_images_since(&prev.2)),
                        });
                    }
                    if new_snaps.len() >= ring_cap {
                        new_snaps.pop_front();
                    }
                    new_snaps.push_back((h, hh, snap.clone()));
                    prev = (hh, h, snap);
                    // VALIDATOR-S1 §R': if this reapplied block is a snapshot boundary
                    // S(E), re-materialize the REWARD-POLICY half NOW (against the just-
                    // reapplied new-branch state), so every subsequent reapplied block's
                    // state root is settled against the epoch-E policy — mirroring the
                    // forward path. The selector stays deferred (post-commit) to remain
                    // abort-safe. A materialization failure is treated as a bad reapply.
                    if crate::registry_sync::snapshot_epoch_at(h).is_some() {
                        if let Some(hook) = &self.registry_policy_resync {
                            if let Err(e) = hook(h).await {
                                // The store was reverted to the fork point before reapply;
                                // reconcile it back to pre_state (with pre_tip in the same
                                // atomic batch) so the abort leaves the durable store AND
                                // durable tip byte-identical to before the reorg (I2).
                                // memory == pre_state, store == fork point (== base_snapshot).
                                self.revert_to_pre_reorg(
                                    pre_state.clone(),
                                    pre_policy.clone(),
                                    &base_snapshot,
                                    pre_tip,
                                    &restore_index,
                                    new_tip,
                                );
                                warn!(
                                    "execute-on-receive: reorg to {} aborted — reward-policy resync at S({}) failed: {} (reverted to {})",
                                    new_tip, h, e, pre_tip.hash
                                );
                                return ReorgOutcome::Rejected(format!(
                                    "reorg reward-policy resync failed at height {h}: {e}"
                                ));
                            }
                        }
                    }
                }
                Err(e) => {
                    // Abort: byte-exact in-memory restore (incl. dirty-code, captured
                    // in the snapshot); the re-apply did NOT persist per-block, so the
                    // ring/tip/pointer never moved (review finding E). Restore the §R'
                    // policy cell (mutated in-loop above), then reconcile the durable
                    // store — reverted to the fork point before reapply — back to
                    // pre_state, so a failed reorg leaves BOTH in-memory state AND the
                    // store byte-identical to before the attempt (invariants I2/I3).
                    // memory == pre_state, store == fork point (== base_snapshot).
                    self.revert_to_pre_reorg(
                        pre_state,
                        pre_policy.clone(),
                        &base_snapshot,
                        pre_tip,
                        &restore_index,
                        new_tip,
                    );
                    warn!(
                        "execute-on-receive: reorg to {} aborted at {} — {} (reverted to {})",
                        new_tip, block.header.block_hash, e, pre_tip.hash
                    );
                    // Spec 06 §3.10: a branch block whose commitments do not
                    // reproduce is disqualified, so fork choice stops naming it.
                    self.disqualify_on(block.header.block_hash, &e).await;
                    return ReorgOutcome::Rejected(format!(
                        "reorg reapply failed at {}: {e}",
                        block.header.block_hash
                    ));
                }
            }
        }

        // Success. The store currently reflects the FORK POINT (reverted before
        // reapply); reconcile it FORWARD to the now-current winning-branch state —
        // writing the account+storage diff and deleting abandoned-created accounts — so
        // RocksDB matches memory and a restart-after-reorg hydrates correctly. Baseline
        // is `base_snapshot` (the fork point == what the store now holds), NOT pre_state.
        // #126: on the store-backed path the winning tip now lands in the SAME fsync'd
        // batch as the winning-branch state (see `reconcile_store_from` →
        // `write_reorg_batch_sync`), so durable state and the durable applied tip can
        // never be torn across a crash. That atomic write is the crash-consistency
        // guarantee — the previously-sole, non-fsync `put_applied_tip` that followed this
        // reconcile (and came AFTER a state batch that OMITTED the tip) was the bug. The
        // `put_applied_tip` below is kept only as a redundant idempotent re-write (and as
        // the durable write for store-less test executors); see its comment.
        // The undo records of the winning branch's blocks inside the window,
        // computed from the states the reapply produced, commit with it, so a
        // restart (and a later deep reorg) keeps the window on the new branch.
        drop(prev);
        if let Err(e) = self.executor.reconcile_store_from_with_undo(
            &base_snapshot,
            Some((tip.hash, tip.height)),
            &win_index,
            &undo,
        ) {
            // The batch is atomic, so the store (and its receipts and tip) is still
            // at the fork point. Adopting the winning branch in memory only would
            // leave memory ahead of a store that never received it; abort exactly
            // like a failed reapply instead: memory back to pre_state, store back
            // to pre_state with pre_tip and the abandoned receipts restored.
            self.revert_to_pre_reorg(
                pre_state,
                pre_policy,
                &base_snapshot,
                pre_tip,
                &restore_index,
                new_tip,
            );
            warn!(
                "execute-on-receive: reorg to {} aborted — store commit of the winning branch failed: {} (reverted to {})",
                new_tip, e, pre_tip.hash
            );
            return ReorgOutcome::Rejected(format!("reorg store commit to {new_tip} failed: {e}"));
        }
        // Persist the new branch's state roots + re-sync the selector at any S(E)
        // the reorg crossed (deferred to here so an abort writes nothing durable).
        for (block_hash, height, state_root, timestamp) in &branch {
            if let Err(e) = self.storage.state.put_state_root(block_hash, state_root) {
                warn!(
                    "execute-on-receive: failed to persist state root for {}: {}",
                    block_hash, e
                );
            }
            self.maybe_sync_registry(*height, Some(*timestamp)).await;
        }

        // Commit: adopt the new tip, drop every abandoned-branch snapshot (all
        // heights above the fork point), merge the new-branch snapshots and
        // prune the ring, then persist the pointer once.
        state.tip = tip;
        let fork_height = fork.height;
        state.snapshots.retain(|h, _| *h <= fork_height);
        for (h, hh, snap) in new_snaps {
            state.snapshots.insert(h, (hh, snap));
        }
        let floor = tip.height.saturating_sub(SNAPSHOT_RING_DEPTH);
        state
            .snapshots
            .retain(|h, _| *h <= tip.height && *h >= floor);
        // #126: on the store-backed (production) path the durable applied tip was
        // ALREADY advanced ATOMICALLY with the reconciled state inside the fsync'd
        // `write_reorg_batch_sync` above (the state store and block store share one
        // RocksDB, so `APPLIED_TIP_KEY` is the same key) — that is the crash-consistency
        // guarantee, and it is the ONLY durable tip advance that matters on that path.
        // This re-write is therefore an IDEMPOTENT no-op in production (same value, right
        // after the atomic commit, so it can NEVER create a state-ahead-of-tip window —
        // the pre-fix bug was this being the SOLE, non-atomic tip write AFTER a batch that
        // omitted the tip). It remains the durable tip write ONLY for a store-less executor
        // (tests), whose reconcile is a no-op and which has no separate durable state to
        // tear from. Exactly the pattern used by `persist_applied` / `record_produced` on
        // the linear path.
        if let Err(e) = self.storage.blocks.put_applied_tip(&tip.hash, tip.height) {
            warn!(
                "execute-on-receive: reorged to {} @ {} but failed to re-persist tip: {}",
                tip.hash, tip.height, e
            );
        }
        // REORG-LOG-066: level + counters only, after the commit above. A
        // depth-1 same-height sibling swap (the 1 s multi-producer norm) is
        // DEBUG; depth 2 / cross-height INFO; depth >= 3 or the first return
        // at a height to a tip left earlier there WARN (later returns at that
        // height take their shape's level and are counted).
        let swap = self.reorg_swaps.lock().observe(
            (pre_tip.hash, pre_tip.height),
            (tip.hash, tip.height),
            pre_tip.height.saturating_sub(fork.height),
        );
        crate::metrics::record_reorg_swap(&swap);
        let reorg_line = format!(
            "execute-on-receive: REORG {} @ {} → {} @ {} (reverted {}, applied {})",
            pre_tip.hash,
            pre_tip.height,
            tip.hash,
            tip.height,
            pre_tip.height.saturating_sub(fork.height),
            branch.len()
        );
        match swap.level {
            crate::reorg_swap_log::SwapLevel::Debug => debug!("{reorg_line}"),
            crate::reorg_swap_log::SwapLevel::Info => info!("{reorg_line}"),
            crate::reorg_swap_log::SwapLevel::Warn if swap.first_return => warn!(
                "{reorg_line}; returned to a tip this node left earlier at height {}",
                tip.height
            ),
            crate::reorg_swap_log::SwapLevel::Warn => warn!("{reorg_line}; deep reorg"),
        }
        self.reinject_abandoned(pre_tip, fork, &carried).await;
        ReorgOutcome::Reorged {
            new_tip: tip.hash,
            height: tip.height,
            reverted: pre_tip.height.saturating_sub(fork.height),
            applied: branch.len() as u64,
        }
    }

    /// Apply a received, DAG-admitted block, extending the applied tip as far as
    /// the persisted selected chain allows, then (if a fork-choice source is
    /// attached) reorging toward the DAG's selected tip.
    ///
    /// Common case (step 2): the block directly extends the tip → applied +
    /// state-root-verified. Out-of-order (step 3, gap-extend): the block arrived
    /// ahead of its intermediates and was deferred; a later arrival fills the gap
    /// and the drain cascades the whole suffix. Fork (step 4): when the drain
    /// stalls at a fork and the DAG selects a heavier branch, `reorg_to` reverts
    /// to the fork point and re-applies the winner. A bad `state_root` anywhere is
    /// rejected with world state left byte-identical.
    ///
    /// The outcome is classified for the RECEIVED block: `Applied` iff it ended up
    /// on the applied chain (via drain or reorg); `Rejected` iff it was reached and
    /// rejected; otherwise `Deferred`.
    ///
    /// Test-only since RC-1 (r1007/cnv-heal-apply-off-loop): the node never
    /// executes on the P2P loop; admission stores the block and wakes the drain
    /// task. The fixtures still drive the applicator through this entry point.
    #[cfg(test)]
    pub async fn apply_received(&self, block: &Block) -> ApplyOutcome {
        // The receive path runs inside the P2P message handler. A from-genesis
        // rebuild holds the advance lock for its whole replay; waiting for it
        // here stalled the handler until the stall watchdog exited the node
        // mid-replay (r1006, 2026-10-28). The block is already stored, so it is
        // deferred to the drain, which applies it once the rebuild is over.
        let mut state = loop {
            if self.rebuild_in_progress.load(Ordering::SeqCst) {
                return ApplyOutcome::Deferred;
            }
            match tokio::time::timeout(RECEIVE_LOCK_POLL, self.lock.lock()).await {
                Ok(guard) => break guard,
                Err(_) => continue,
            }
        };
        if self.rebuild_in_progress.load(Ordering::SeqCst) {
            return ApplyOutcome::Deferred;
        }

        let block_hash = block.header.block_hash;
        let height = block.header.height;

        // Echo of the exact applied tip, or a block already on the applied chain.
        // NB (F3): we do NOT short-circuit on `height <= tip.height` alone — an
        // equal-or-lower-height block that is NOT on our applied chain is a
        // competing fork sibling, and fork choice below may select it (a heavier
        // equal-height branch). Only a block that is genuinely already applied is
        // a no-op here.
        if block_hash == state.tip.hash || self.on_applied_chain(&state, block_hash, height) {
            return ApplyOutcome::AlreadyApplied;
        }

        let out = self.drain_forward(&mut state).await;

        // Step 4: after the linear drain, follow fork choice. If the DAG selects a
        // tip that isn't ours, reorg toward it (a no-op extension when our tip is
        // an ancestor of it; a revert+reapply when it's on a heavier branch).
        if let Some(fc) = &self.fork_choice {
            if let Some(best) = fc().await {
                if best != state.tip.hash {
                    match self.reorg_to(&mut state, best).await {
                        ReorgOutcome::Reorged {
                            new_tip,
                            height,
                            reverted,
                            applied,
                        } => {
                            info!(
                                "execute-on-receive: fork-choice reorged to {new_tip} @ {height} (reverted {reverted}, applied {applied})"
                            );
                        }
                        ReorgOutcome::NoChange => {}
                        ReorgOutcome::BeyondReorgWindow {
                            new_tip,
                            stopped_at,
                        } => {
                            // Too deep for an in-memory revert on the receive path.
                            // Do NOT rebuild inline (it would hold the receive lock
                            // for the whole from-genesis replay); the periodic
                            // `drive_drain` fallback owns the spine rebuild.
                            debug!(
                                "execute-on-receive: fork-choice head {new_tip} is beyond the reorg window (stopped at {stopped_at}); deferring to the drain's spine rebuild"
                            );
                        }
                        ReorgOutcome::Rejected(why) => {
                            debug!(
                                "execute-on-receive: fork-choice reorg to {best} declined: {why}"
                            );
                        }
                    }
                }
            }
        }

        self.publish_applied_height(&state);

        // Classify for the received block against the FINAL (post-reorg) applied
        // chain — NOT the pre-reorg `out.applied` (F1): a block the drain applied
        // could have been reverted by the subsequent fork-choice reorg, so only
        // the ring reflects whether it actually ended up on the applied chain.
        if self.on_applied_chain(&state, block_hash, height) {
            ApplyOutcome::Applied {
                root: block.state_root,
                height,
            }
        } else if let Some((bad, why)) = &out.rejected {
            if *bad == block_hash {
                ApplyOutcome::Rejected(format!("{bad}: {why}"))
            } else {
                ApplyOutcome::Deferred
            }
        } else {
            if !out.applied.is_empty() {
                debug!(
                    "execute-on-receive: extended tip to {} @ {} ({} block(s)); {} still deferred",
                    state.tip.hash,
                    state.tip.height,
                    out.applied.len(),
                    block_hash
                );
            }
            ApplyOutcome::Deferred
        }
    }

    /// Periodic self-heal: walk the applied tip forward through blocks that are
    /// ALREADY persisted but not yet applied, then follow fork choice. Returns the
    /// number of blocks applied this tick.
    ///
    /// Why this is needed: the receive/sync ingest persists a block (`put_block`)
    /// BEFORE applying it, and only invokes `apply_received` for blocks it has not
    /// already stored (`if !have_block`). So a block that is stored but unapplied —
    /// because it was stored on a prior sync round, arrived via gossip, or was left
    /// stored-ahead across a restart — is never handed to the drain again, and the
    /// applied tip freezes while the stored height climbs. That is the fresh-node /
    /// boot catch-up wedge: blocks 8..head download and store, but the applied tip
    /// stays at the join point forever (handoffs/NODE_SYNC_INVESTIGATION_2026-07-19b).
    ///
    /// This tick, driven on a timer independent of new arrivals, drains every
    /// persisted child of the applied tip so the node advances to head. Idempotent
    /// and cheap: a no-op when there is no persisted extension (a producer already
    /// at its tip, or a fully-synced follower). Shares the same advance lock as the
    /// producer and receive-path, so it never races the executor.
    pub async fn drive_drain(&self) -> usize {
        // A fork-choice head deeper than the retained reorg window cannot be reached
        // by an in-memory revert; the runtime fallback rebuilds from genesis via the
        // canonical spine. That rebuild re-locks `self.lock`, so it MUST run after
        // this scope drops the guard — record the trigger and act below.
        let mut rebuild_toward: Option<Hash> = None;
        let applied_count = {
            let mut state = self.lock.lock().await;
            let out = self.drain_forward(&mut state).await;
            if let Some(fc) = &self.fork_choice {
                if let Some(best) = fc().await {
                    if best != state.tip.hash {
                        match self.reorg_to(&mut state, best).await {
                            ReorgOutcome::Reorged {
                                new_tip,
                                height,
                                reverted,
                                applied,
                            } => {
                                // REORG-LOG-066: the depth-1 same-height
                                // swap is DEBUG here too; the `reorg_to`
                                // line carries any WARN.
                                match crate::reorg_swap_log::drain_line_level(
                                    reverted, applied,
                                ) {
                                    crate::reorg_swap_log::SwapLevel::Debug => debug!(
                                        "periodic drain: fork-choice reorged to {new_tip} @ {height} (reverted {reverted}, applied {applied})"
                                    ),
                                    _ => info!(
                                        "periodic drain: fork-choice reorged to {new_tip} @ {height} (reverted {reverted}, applied {applied})"
                                    ),
                                }
                            }
                            ReorgOutcome::NoChange => {}
                            ReorgOutcome::BeyondReorgWindow {
                                new_tip,
                                stopped_at,
                            } => match self.forward_step_toward(&state, new_tip) {
                                // The head extends the applied chain: apply
                                // forward in bounded steps. A from-genesis rebuild
                                // would first move the durable tip to genesis.
                                Ok(Some(step)) => {
                                    let out = self.reorg_to(&mut state, step).await;
                                    info!(
                                        "periodic drain: fork-choice head {new_tip} extends the applied chain beyond the forward cap; stepped toward it via {step}: {out:?}"
                                    );
                                }
                                // Every precondition of the rebuild (strictly
                                // heavier head, a real fork, the prune floor) is
                                // checked under the advance lock before the reset
                                // (`recover_guarded`).
                                Ok(None) => {
                                    debug!(
                                        "periodic drain: fork-choice head {new_tip} is beyond the in-memory reorg window (stopped at {stopped_at}, applied tip {} @ {}) — considering a from-genesis spine rebuild",
                                        state.tip.hash, state.tip.height
                                    );
                                    rebuild_toward = Some(new_tip);
                                }
                                Err(e) => warn!(
                                    "periodic drain: fork-choice head {new_tip} is beyond the in-memory reorg window and its ancestry could not be read: {e}"
                                ),
                            },
                            ReorgOutcome::Rejected(why) => {
                                debug!(
                                    "periodic drain: fork-choice reorg to {best} declined: {why}"
                                );
                            }
                        }
                    }
                }
            }
            self.publish_applied_height(&state);
            self.reconcile_dead_branch(&state);
            if !out.applied.is_empty() {
                info!(
                    "periodic drain: applied {} persisted block(s), tip now {} @ {}",
                    out.applied.len(),
                    state.tip.hash,
                    state.tip.height
                );
            }
            out.applied.len()
        }; // advance lock dropped here

        // RUNTIME REORG FALLBACK (2026-08-09). The lock is released; a deep fork now
        // self-heals without a manual restart by rebuilding the applied state along
        // the fork-choice head's canonical spine (same machinery as startup recovery).
        if let Some(head) = rebuild_toward {
            self.maybe_runtime_rebuild(head).await;
        }
        applied_count
    }

    /// The DAG pruning floor, or 0 when no DAG store is wired or it has never
    /// been pruned (see [`Self::with_dag_prune_floor`]).
    async fn dag_prune_floor(&self) -> u64 {
        match &self.dag_prune_floor {
            Some(dag) => crate::dag_prune::pruned_below(dag).await,
            None => 0,
        }
    }

    /// A block's weight for [`rebuild_decision`], for the head and the applied
    /// tip alike: fork choice's own score ([`GhostDag::fork_choice_score`]),
    /// so both sides are compared on the same scale. `None` when fork choice
    /// cannot score it, or no weight source is wired; the decision then
    /// refuses. A header-claimed score is never used (SECREM-01 CONS-2).
    async fn weight(&self, hash: Hash) -> Option<u64> {
        match &self.fork_weight {
            Some(w) => w(hash).await,
            None => None,
        }
    }

    /// Log a refused from-genesis rebuild, once per fork-choice head.
    fn refuse_rebuild(&self, head: Hash, why: &str, tip: AppliedTip) {
        let mut last = self.refused_rebuild_head.lock();
        if *last == Some(head) {
            debug!("canonical recovery: from-genesis rebuild toward {head} still refused: {why}");
            return;
        }
        *last = Some(head);
        warn!(
            "canonical recovery: NOT rebuilding from genesis toward {head} (applied tip {} @ {}): \
             {why}. The applied tip is kept and sync continues forward.",
            tip.hash, tip.height
        );
    }

    /// Runtime fallback for a fork-choice head that `reorg_to` reported as
    /// `BeyondReorgWindow` (deeper than the retained snapshot ring, or a forward
    /// branch past `MAX_REORG_FORWARD`). Rebuilds the applied state from genesis via
    /// `recover_to_head` — memory-light (hash-only spine) and atomic. Guarded so at
    /// most one rebuild runs at a time; a no-op (with a one-time warning) if genesis
    /// was never wired via `set_genesis` (a restart-time recovery still covers it).
    ///
    /// Must be called WITHOUT the advance lock held (`recover_to_head` re-locks).
    pub(crate) async fn maybe_runtime_rebuild(&self, head: Hash) {
        // HYDRATION GUARD (rewritten 2026-08-11). The DAG store hydrates its in-memory
        // tips ASYNCHRONOUSLY after boot, so for the first seconds fork-choice surfaces
        // a partial tip set; rebuilding toward a partially-loaded head would REGRESS
        // the applied state (the 2026-08-10 deploy drove the tip from 178,341 → 301).
        //
        // The FIRST guard used `head_height < latest_stored` as a proxy for "still
        // hydrating". That heuristic is WRONG: GhostDAG `select_tip` ranks by
        // blue_score, not height, so a genuinely-canonical head is frequently at a
        // LOWER height than a longer LOSING branch — and `get_latest_height` is a
        // monotonic max over ALL branches, pinned high by a miner's own losing branch.
        // So on the 2026-08-11 restart the guard was permanently true, deferred the
        // rebuild forever, and the miner wedged. Gate on an EXPLICIT "DAG hydration
        // complete" signal instead (set once `GhostDag::reconcile_tips_from_dag_store`
        // has made the tip set authoritative). Once hydrated we TRUST `select_tip`'s
        // head regardless of its height — safe because `recover_to_head` is atomic and
        // self-validating (verifies the reconstructed genesis root AND the final head
        // root, rolling back byte-identically on any mismatch, so a wrong head can
        // never regress committed state). When no signal is wired (tests), proceed.
        if let Some(flag) = &self.dag_hydrated {
            if !flag.load(Ordering::SeqCst) {
                debug!(
                    "runtime reorg: fork-choice head {head} — DAG hydration not yet complete; deferring the spine rebuild"
                );
                return;
            }
        }
        let (genesis_state, genesis_hash) = match self.genesis.get() {
            Some(g) => g.clone(),
            None => {
                warn!(
                    "runtime reorg: a fork-choice head is beyond the reorg window but genesis was not wired (set_genesis) — cannot rebuild at runtime; a node RESTART will recover it"
                );
                return;
            }
        };
        // One rebuild at a time, and the `rebuild_in_progress` flag (with its F3
        // RAII guard): both are owned by `recover_to_head` now, so the startup
        // recovery is covered too.
        warn!("runtime reorg: rebuilding applied state from genesis via the canonical spine (deep-fork self-heal)");
        match self
            .recover_automatic(genesis_state, genesis_hash, head)
            .await
        {
            Ok(true) => info!("runtime reorg: spine rebuild converged to the fork-choice head"),
            Ok(false) => {
                warn!("runtime reorg: spine rebuild made no change (already at head, or aborted)")
            }
            Err(e) => warn!("runtime reorg: spine rebuild failed (continuing on current tip): {e}"),
        }
    }

    /// STARTUP RECOVERY for the same-height-sibling wedge (2026-08-06; chain 40204
    /// halted at 90,998 then 91,109). When a node RESTARTS with its persisted
    /// applied tip on a NON-canonical sibling and its ring holds only the tip's
    /// snapshot (no undo records below it), it can never converge on its own:
    /// `reorg_to(head)` walks the winning branch to the fork point (the tip's
    /// PARENT) and finds no snapshot to revert to — every 1s `drive_drain` tick
    /// re-attempts and is rejected. With the undo records `new` rebuilds the ring
    /// for the last `MAX_REORG_DEPTH` heights, and such a fork is reverted in
    /// place (see `recover_automatic`); this rebuild remains for forks below it.
    ///
    /// This rebuilds deterministically from the node's OWN stored blocks (no
    /// network / cold-sync): reset the executor to genesis, then re-apply the
    /// canonical chain forward with the SAME `drain_forward` + fork-choice reorg
    /// loop the live path uses. Applying forward repopulates the ring, so the reorg
    /// at each historical fork finds its fork-point snapshot and converges — landing
    /// on the fork-choice head. Only then is the durable store reconciled from the
    /// pre-recovery (losing) state, so a crash mid-rebuild leaves the prior state
    /// intact (the applied-tip pointer is only advanced by the forward apply/reorg,
    /// and the final store reconcile is the last step).
    ///
    /// No-op (`Ok(false)`) when there is no fork choice attached or the applied tip
    /// is already the head — so a normal restart pays nothing. `Ok(true)` when a
    /// rebuild ran and reached the head. `genesis_state`/`genesis_hash` are the
    /// world state and block hash at height 0, supplied by the caller (which owns
    /// the genesis config); the executor is reset to exactly this before replay.
    ///
    /// Test-only since 2026-10-28: the node's own triggers go through
    /// [`Self::recover_automatic`], which adds the strictly-heavier and prune-floor
    /// rules. This entry keeps fork choice's own order (equal scores to the
    /// larger ForkChoiceKey, r1007 G8), so tests can pin the rebuild mechanics
    /// directly.
    #[cfg(test)]
    pub async fn recover_to_head(
        &self,
        genesis_state: StateSnapshot,
        genesis_hash: Hash,
    ) -> anyhow::Result<bool> {
        self.recover_guarded(genesis_state, genesis_hash, None)
            .await
    }

    /// The from-genesis rebuild as the node triggers it on its own: the
    /// runtime drain fallback (`maybe_runtime_rebuild`) and the start-up
    /// recovery in `start_node`. On top of [`Self::recover_to_head`]'s
    /// preconditions ([`Self::rebuild_target`]):
    /// - fork choice must still name `expected`;
    /// - the head must be STRICTLY heavier than the applied tip
    ///   ([`rebuild_decision`]): a sibling that wins only the smaller-hash
    ///   tie-break never resets the applied chain to genesis; the node keeps its
    ///   tip and converges forward (or rebuilds once the other branch is
    ///   heavier);
    /// - on a DAG-pruned node, never when the fork point is below the snapshot
    ///   window (see [`Self::with_dag_prune_floor`]).
    ///
    /// A fork point inside the snapshot window (rebuilt after a restart from the
    /// undo records) is reverted in place by [`Self::reorg_to`] instead: no
    /// reset to genesis. Refusals are logged once per head.
    pub(crate) async fn recover_automatic(
        &self,
        genesis_state: StateSnapshot,
        genesis_hash: Hash,
        expected: Hash,
    ) -> anyhow::Result<bool> {
        self.recover_guarded(genesis_state, genesis_hash, Some(expected))
            .await
    }

    /// `expected`: `None` for [`Self::recover_to_head`], `Some(head)` for
    /// [`Self::recover_automatic`].
    async fn recover_guarded(
        &self,
        genesis_state: StateSnapshot,
        genesis_hash: Hash,
        expected: Option<Hash>,
    ) -> anyhow::Result<bool> {
        // One rebuild at a time. A rebuild holds the advance lock for its whole
        // replay; the flag also tells the producer not to seal (#126) and the
        // receive path not to wait for the lock (`apply_received`).
        if self.rebuild_in_progress.swap(true, Ordering::SeqCst) {
            return Ok(false);
        }
        // F3: clear `rebuild_in_progress` on EVERY exit path via an RAII guard, on a
        // normal return AND during a panic unwind or task cancellation.
        let _rebuild_guard = RebuildInProgressGuard {
            flag: self.rebuild_in_progress.clone(),
        };
        self.recover_to_head_inner(genesis_state, genesis_hash, expected)
            .await
    }

    async fn recover_to_head_inner(
        &self,
        genesis_state: StateSnapshot,
        genesis_hash: Hash,
        expected: Option<Hash>,
    ) -> anyhow::Result<bool> {
        let head = match &self.fork_choice {
            Some(fc) => match fc().await {
                Some(h) => h,
                None => return Ok(false),
            },
            None => return Ok(false),
        };
        if expected.is_some_and(|e| e != head) {
            debug!("canonical recovery: fork-choice head moved to {head} since the rebuild was scheduled; not rebuilding");
            return Ok(false);
        }
        let mut state = self.lock.lock().await;
        // C1-R: settle any receipts an earlier, unfinished rebuild left above the
        // durable tip before this rebuild records its own marker. The writes go
        // through the executor's store (the same fsync'd path as the rebuild). If
        // the cleanup does not complete, ABORT before changing anything: recording
        // this rebuild's marker would overwrite the earlier one, and the receipts
        // only that marker reaches would stay visible for good.
        let batches = Self::interrupted_rebuild_cleanup(&self.storage).map_err(|e| {
            anyhow::anyhow!(
                "C1-R: receipt cleanup before the rebuild failed (rebuild aborted): {e}"
            )
        })?;
        for (i, batch) in batches.iter().enumerate() {
            self.executor.persist_receipt_index(batch).await.map_err(|e| {
                anyhow::anyhow!(
                    "C1-R: receipt cleanup write {} of {} failed (the rebuild marker is kept; rebuild aborted): {e}",
                    i.saturating_add(1),
                    batches.len()
                )
            })?;
        }
        if state.tip.hash == head {
            return Ok(false);
        }
        // NO REWIND BELOW A VERIFIED TIP (r1006, 2026-10-28). The reset below moves
        // the durable applied tip to genesis; a process that stops mid-replay keeps
        // the height the replay reached. Before anything changes, establish that
        // the head outranks the tip in fork choice, really forks off the applied chain,
        // and has an ancestry this node holds — not its own ancestor, not a descendant
        // the drain reaches forward, not a branch whose missing (or pruned) ancestor
        // only looks like divergence, and not a branch fork choice ranks below it.
        let plan = match self.rebuild_target(&state, head, genesis_hash).await {
            Ok(plan) => plan,
            // RC-10: the head is admitted but not stored yet. No refusal is
            // recorded or logged; the next poll sees it stored.
            Err(RebuildRefusal::HeadNotStored { .. }) => {
                debug!(
                    "canonical recovery: fork-choice head {head} is not in the block store yet; retrying on the next poll"
                );
                return Ok(false);
            }
            Err(why) => {
                if expected.is_some() {
                    self.refuse_rebuild(head, &why.to_string(), state.tip);
                } else {
                    warn!(
                        "canonical recovery: not rebuilding toward {head} (applied tip {} @ {}): {why}",
                        state.tip.hash, state.tip.height
                    );
                }
                return Ok(false);
            }
        };
        if expected.is_some() {
            // The node's own triggers: strictly heavier, and never below the
            // floor of a pruned DAG store (see `recover_automatic`). "Below the
            // snapshot window" is the fork point having no ring snapshot, which
            // is what forces the from-genesis path; a fork point inside the ring
            // under a branch past the forward cap is not refused for pruning.
            let below_ring = !state.snapshots.contains_key(&plan.fork.height);
            let floor = self.dag_prune_floor().await;
            let head_w = self.weight(head).await;
            let tip_w = self.weight(state.tip.hash).await;
            // A read error is never "not held".
            let tip_held = self
                .storage
                .blocks
                .has_block(&state.tip.hash)
                .unwrap_or(true);
            match rebuild_decision(below_ring, floor, head_w, tip_w, tip_held) {
                RebuildDecision::Rebuild => {}
                refused => {
                    // H6: a pruned node forked below its reorg window can
                    // never switch on its own. Mark the branch dead (CV-7b);
                    // the guarded cold resync (cold_resync.rs) recovers it.
                    if matches!(refused, RebuildDecision::RefusePruned { .. }) {
                        self.record_dead_branch(&state, head, plan.fork, &refused.to_string());
                    }
                    self.refuse_rebuild(head, &refused.to_string(), state.tip);
                    return Ok(false);
                }
            }
            // A fork point inside the ring is reverted in place, as the drain
            // does: the durable tip never goes below it. A winning branch past
            // the forward cap goes on to the rebuild. So does a rejected
            // in-place reorg on an unpruned node (a reapply that does not
            // reproduce a root, a failed commit, a gap in the receipt walk:
            // `reorg_to` leaves state as it was), as before the ring was
            // rebuilt from undo records; the rebuild keeps its own guards. A
            // rejection stops here on a pruned node (no rebuild from genesis)
            // and when the fork point is below the finalized floor.
            if !below_ring {
                match self.reorg_to(&mut state, head).await {
                    ReorgOutcome::Reorged { .. } => {
                        self.publish_applied_height(&state);
                        return Ok(true);
                    }
                    ReorgOutcome::BeyondReorgWindow { .. } => {}
                    ReorgOutcome::NoChange => return Ok(false),
                    ReorgOutcome::Rejected(why) => {
                        let finalized = self.effective_floor(&state, false);
                        if floor > 0 || plan.fork.height < finalized {
                            warn!(
                                "canonical recovery: bounded reorg toward {head} declined: {why}"
                            );
                            return Ok(false);
                        }
                        warn!(
                            "canonical recovery: bounded reorg toward {head} declined ({why}); \
                             falling back to the rebuild"
                        );
                    }
                }
            }
        }
        info!(
            "canonical recovery: fork-choice head {head} outranks the applied tip {} @ {}; fork point {} @ {} ({} applied block(s) abandoned)",
            state.tip.hash, state.tip.height, plan.fork.hash, plan.fork.height, plan.abandoned
        );
        // I4 (CHAIN-B-A002): NEVER revert past finality on the spine-rebuild path either.
        // `reorg_to` checks `fork.height < finalized_height()`, but the deep-reorg escape
        // hatch (`BeyondReorgWindow` → `maybe_runtime_rebuild` → here) reset world state to
        // genesis and replayed to `head` with NO finality reference — so the DEEPER the
        // reorg, the FEWER guards applied. Mirror the guard here: the block this node has
        // applied at the finalized height must still lie on `head`'s ancestry; if it does
        // not, this rebuild would abandon finalized history, so refuse it and raise a
        // consensus alarm instead of self-healing onto a finality-violating fork. (Inert
        // while `finalized_height()` is 0 — no checkpoint proposed yet — so this changes no
        // honest-traffic outcome today; it is the floor the guard needs once finality wires.)
        let floor = self.effective_floor(&state, true);
        if floor > 0 && floor <= state.tip.height {
            // A read error aborts the rebuild: the guard is never skipped on one.
            let finalized = self
                .ancestor_hash_at_height(state.tip.hash, floor)
                .map_err(|e| anyhow::anyhow!("I4 guard: {e} (rebuild aborted)"))?;
            if let Some(finalized_hash) = finalized {
                let descends = self
                    .head_descends_from(head, finalized_hash, floor)
                    .map_err(|e| anyhow::anyhow!("I4 guard: {e} (rebuild aborted)"))?;
                if !descends {
                    warn!(
                        "CONSENSUS ALARM (I4/CHAIN-B-A002): refusing spine rebuild to head {} — \
                         it does not descend from the finalized block {} @ {} (applied tip {} @ {}). \
                         A deep reorg below finality was blocked; NOT self-healing.",
                        head, finalized_hash, floor, state.tip.hash, state.tip.height
                    );
                    return Ok(false);
                }
            }
        }
        warn!(
            "canonical recovery: applied tip {} @ {} is NOT the fork-choice head {} — \
             rebuilding state from genesis (same-height-sibling wedge remediation)",
            state.tip.hash, state.tip.height, head
        );
        // C1-R: every read the rebuild and its rollback depend on happens HERE,
        // before anything is changed. A read error returns `Err` with memory, store,
        // receipts, tip and ring untouched; no abort below reads storage to decide
        // what to restore.
        let read_err = |e: anyhow::Error| anyhow::anyhow!("C1-R: {e} (rebuild aborted)");
        let genesis_block = read_block(&self.storage, &genesis_hash).map_err(read_err)?;

        // The canonical spine to replay (see the replay loop below for why the head's
        // own ancestry is used), ascending. A block that is not stored ends the walk
        // (the replay then cannot reach the head and rolls back); a read error aborts.
        let mut spine: Vec<Hash> = Vec::new();
        let mut spine_heights: Vec<u64> = Vec::new();
        let mut cursor = head;
        let mut reached_genesis = false;
        while let Some(block) = read_block(&self.storage, &cursor).map_err(read_err)? {
            if block.header.height == 0 {
                reached_genesis = cursor == genesis_hash;
                break; // reached genesis (the reset base) — do not re-apply it
            }
            spine.push(cursor);
            spine_heights.push(block.header.height);
            cursor = block.selected_parent();
            if spine.len() >= MAX_RECOVERY_SPINE {
                break;
            }
        }
        // An unstored genesis is the ring's sentinel base (`Hash::default`).
        reached_genesis = reached_genesis || (cursor == genesis_hash && genesis_block.is_none());
        if !reached_genesis {
            // The replay could not reach the head from this genesis. Refuse BEFORE
            // the reset rather than reset, replay part of it and roll back.
            warn!(
                "canonical recovery: the spine of {head} does not reach genesis {genesis_hash} (stopped at {cursor}); not rebuilding"
            );
            return Ok(false);
        }
        spine.reverse(); // ascending height: genesis+1 .. head
        spine_heights.reverse();

        // C1-R: the receipts of the applied blocks NOT on the spine (the losing
        // segment above the common ancestor) leave the receipt index in the SAME
        // batch as the genesis reset; the spine replay re-writes the spine's own
        // receipts per block. `common` is the highest pre-recovery block that is also
        // on the spine; every abort removes the receipts the replay wrote above it
        // and puts the losing segment's back.
        //
        // The shared prefix (genesis, common] keeps its receipts while the durable
        // tip is below it. The reset batch therefore also records `pre_tip` as the
        // rebuild marker: if the process stops before the replay passes the prefix,
        // the next start removes every receipt of that old chain that is not on the
        // durable applied chain (`interrupted_rebuild_cleanup`), whatever
        // branch fork choice picks then. Success and every abort clear the marker.
        let pre_tip = state.tip;
        let spine_set: std::collections::HashSet<Hash> = spine.iter().copied().collect();
        let (abandon_index, restore_index, common) = self
            .abandoned_receipt_index(pre_tip.hash, pre_tip.height, MAX_RECOVERY_SPINE, |b| {
                b.header.height > 0 && !spine_set.contains(&b.header.block_hash)
            })
            .map_err(read_err)?;
        // Without a known base, the old chain's walk ended at a block that is not
        // stored: the start-up hardening purge removed it (and its receipts) and
        // left the applied tip on it. The old chain's blocks below it still hold
        // receipts, but nothing links them to `pre_tip` any more, so the walk
        // cannot find them. Reconcile the whole receipt index against the spine
        // instead: every entry of a block that is not on the spine leaves in the
        // reset batch, and every abort puts the receipts back.
        let (abandon_index, restore_index) = match common {
            Some(_) => (abandon_index, restore_index),
            None => {
                warn!(
                    "canonical recovery: the applied chain from {} @ {} is not fully stored; reconciling the receipt index against the spine",
                    pre_tip.hash, pre_tip.height
                );
                Self::off_chain_receipt_index(&self.storage, |block| {
                    *block == genesis_hash || spine_set.contains(block)
                })
                .map_err(read_err)?
            }
        };
        // Every spine block is then treated as possibly new; the receipt check
        // below keeps the ones the old chain already had.
        let common_height = common.map(|c| c.height).unwrap_or(0);
        // The removals an abort needs: the receipts the replay writes fresh for
        // spine blocks above `common`, keyed by spine position. A receipt that
        // already names its spine block was there before the rebuild (the replay
        // rewrites it identically), so the abort keeps it.
        let mut new_removals: Vec<(usize, Vec<(Hash, Hash)>)> = Vec::new();
        for (i, (h, height)) in spine.iter().zip(&spine_heights).enumerate() {
            if *height <= common_height {
                continue;
            }
            let block = read_block(&self.storage, h)
                .map_err(read_err)?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "C1-R: spine block {h} vanished during preparation (rebuild aborted)"
                    )
                })?;
            // r1007 S3-3b: the receipts the replay writes under this spine
            // block are those of the txs its accepted mergeset executes, so
            // every tx of its members may gain a receipt under it.
            let members = crate::mergeset::accepted_members(
                &self.storage,
                self.ghostdag.as_deref(),
                &block.header,
                None,
            )
            .await
            .map_err(|e| anyhow::anyhow!("C1-R: mergeset of spine block {h}: {e}"))?;
            let mut removals = Vec::new();
            for tx in members.iter().flat_map(|(b, _)| b.transactions.iter()) {
                let existing = read_receipt(&self.storage, &tx.hash).map_err(read_err)?;
                if existing.map(|r| r.block_hash) != Some(*h) {
                    removals.push((*h, tx.hash));
                }
            }
            new_removals.push((i, removals));
        }
        let rollback_index = |applied_through: usize| {
            let mut idx = ReceiptIndexBatch::default();
            for (_, removals) in new_removals.iter().filter(|(i, _)| *i < applied_through) {
                idx.removals.extend(removals.iter().copied());
            }
            idx.extend(restore_index.clone());
            // Back on pre_tip with its receipts restored: nothing is left above the
            // durable tip, so the rebuild marker goes in the same batch.
            idx.with_marker(ReceiptReconcileMarker::Clear)
        };

        // Capture the pre-recovery world state + ring so the whole operation is
        // ATOMIC: it either fully converges on the head and commits, or it aborts
        // leaving the node byte-identical to how it started. The store currently
        // reflects `pre` (the losing applied tip).
        let pre = self.executor.state_snapshot();
        let pre_snapshots = std::mem::take(&mut state.snapshots);

        // Reset BOTH in-memory world state AND the durable store to genesis. The
        // store must be reset too: it is a flat latest-state KV, and an account
        // absent from the in-memory working set falls THROUGH to the store on read
        // (REORG-STORE-FIX). Without resetting it, re-execution from "genesis" would
        // read the LOSING tip's values for any account genesis doesn't hold, and the
        // very first re-applied block's state root would diverge. `reconcile_store_
        // from(&pre)` writes the diff pre(losing)->current(genesis) into the store, so
        // every read-through now resolves to genesis.
        self.executor.state_restore(genesis_state.clone());
        // #126: reset the durable tip to genesis in the SAME fsync'd batch as the
        // genesis-state reset, so a crash mid-rebuild leaves durable state and durable
        // tip both AT GENESIS (consistent — the node just re-syncs from genesis) rather
        // than a genesis store under a stale higher tip (torn → fork on restart). The
        // forward spine replay below re-advances the tip atomically per block.
        //
        // C1-R: the reset batch carries at most one chunk of the losing segment's
        // receipt removals (all of them, for any losing segment of up to
        // RECEIPT_RECONCILE_CHUNK transactions), so it stays bounded however deep
        // the fork is. The rest are written in chunks right after it. That is
        // safe across a crash: the reset batch records `pre_tip` as the rebuild
        // marker, and the cleanup a restart runs for it removes every receipt of
        // the old chain that is not on the durable applied chain, a superset of
        // the removals still pending.
        let mut removal_chunks = abandon_index
            .removals
            .chunks(receipt_reconcile_chunk())
            .map(<[(Hash, Hash)]>::to_vec);
        let reset_index = ReceiptIndexBatch {
            removals: removal_chunks.next().unwrap_or_default(),
            ..ReceiptIndexBatch::default()
        }
        .with_marker(ReceiptReconcileMarker::Set(pre_tip.hash, pre_tip.height));
        let residual_removals: Vec<Vec<(Hash, Hash)>> = removal_chunks.collect();
        drop(abandon_index);
        if let Err(e) = self.executor.reconcile_store_from_with_index(
            &pre,
            Some((genesis_hash, 0)),
            &reset_index,
        ) {
            // The reset batch is atomic: the store is still at `pre`. Put memory and
            // the ring back with it.
            self.executor.state_restore(pre);
            state.snapshots = pre_snapshots;
            return Err(anyhow::anyhow!(
                "canonical recovery: genesis reset failed (nothing changed): {e}"
            ));
        }
        // VALIDATE the reconstructed genesis against the persisted genesis block. A
        // wrong reconstruction (chain-id / genesis-profile drift) aborts here; restore
        // both memory and store to the pre-recovery state first.
        if let Some(g0) = &genesis_block {
            let rebuilt_root = self.executor.calculate_state_root();
            if rebuilt_root != g0.state_root {
                let genesis_now = self.executor.state_snapshot();
                self.executor.state_restore(pre);
                state.snapshots = pre_snapshots;
                // #126: restore the durable tip to pre_tip alongside the reverse reconcile.
                self.executor
                    .reconcile_store_from_with_index(
                        &genesis_now,
                        Some((pre_tip.hash, pre_tip.height)),
                        &rollback_index(0),
                    )
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "canonical recovery: genesis root mismatch, and restoring the store to {} failed: {e}",
                            pre_tip.hash
                        )
                    })?;
                warn!(
                    "canonical recovery: reconstructed genesis root {} != persisted block-0 root {} — \
                     aborting without changes (genesis config drift?)",
                    rebuilt_root, g0.state_root
                );
                return Ok(false);
            }
        }
        // C1-R: the losing segment's remaining receipt removals, one bounded
        // batch each. A failed write rolls back to `pre_tip` exactly like a
        // genesis mismatch: memory, store, receipts (the restore set puts back
        // whatever the reset or an earlier chunk removed) and tip.
        for (i, chunk) in residual_removals.iter().enumerate() {
            let batch = ReceiptIndexBatch {
                removals: chunk.clone(),
                ..ReceiptIndexBatch::default()
            };
            if let Err(e) = self.executor.persist_receipt_index(&batch).await {
                let genesis_now = self.executor.state_snapshot();
                self.executor.state_restore(pre);
                state.snapshots = pre_snapshots;
                self.executor
                    .reconcile_store_from_with_index(
                        &genesis_now,
                        Some((pre_tip.hash, pre_tip.height)),
                        &rollback_index(0),
                    )
                    .map_err(|e2| {
                        anyhow::anyhow!(
                            "canonical recovery: receipt removal write {} failed ({e}), and restoring the store to {} failed: {e2}",
                            i.saturating_add(2),
                            pre_tip.hash
                        )
                    })?;
                return Err(anyhow::anyhow!(
                    "canonical recovery: receipt removal write {} failed (rolled back to {} @ {}): {e}",
                    i.saturating_add(2),
                    pre_tip.hash,
                    pre_tip.height
                ));
            }
        }
        drop(residual_removals);
        state.tip = AppliedTip {
            hash: genesis_hash,
            height: 0,
        };
        state.snapshots = BTreeMap::new();
        state.snapshots.insert(0, (genesis_hash, genesis_state));

        // Re-apply the CANONICAL SPINE forward. We follow the head's own
        // selected-parent ancestry rather than draining the chain-store child index:
        // a from-genesis replay via drain_forward would stop at the FIRST historical
        // fork (there are many across 91k blocks) and then ask `reorg_to(head)` to
        // bridge tens of thousands of blocks — far beyond MAX_REORG_DEPTH, so it is
        // rejected ("no common applied ancestor"). The head's ancestry IS the
        // canonical chain by definition, so walking it and applying each block
        // reproduces canonical state with no reorg and no depth limit. `state.record`
        // keeps the ring bounded to the last MAX_REORG_DEPTH heights, so the rebuilt
        // ring ends populated across the recent window (future live reorgs work).
        let mut replayed: usize = 0;
        // The head's tx hashes above the fork point, for the re-injection of the
        // abandoned blocks' txs once the rebuild has converged (as `reorg_to`).
        let mut carried: std::collections::HashSet<Hash> = std::collections::HashSet::new();
        for h in &spine {
            let block = match read_block(&self.storage, h) {
                Ok(Some(b)) => b,
                Ok(None) => break, // missing block — reach check below rolls back
                Err(e) => {
                    warn!("canonical recovery: {e} — aborting rebuild");
                    break; // the reach check below rolls back
                }
            };
            // TRUSTED replay: skip the per-block full-trie root recompute (the ~O(N^2)
            // wall that made a from-genesis rebuild take hours). Correctness is
            // recovered by verifying the FINAL head root once, below.
            let apply_result = self.accept_block(&block, true, false).await;
            match apply_result {
                Ok((_, exec)) => {
                    replayed = replayed.saturating_add(1);
                    if block.header.height > plan.fork.height {
                        carried.extend(exec.executed.iter().map(|t| t.hash));
                    }
                    // Record the block's CLAIMED root (trusted) in the ring; the ring
                    // snapshot is the executor state, which is correct regardless.
                    let snap = self.executor.state_snapshot();
                    state.record(block.header.block_hash, block.header.height, snap);
                    self.persist_applied(
                        &block.header.block_hash,
                        block.header.height,
                        &block.state_root,
                    );
                    self.maybe_sync_registry(block.header.height, Some(block.header.timestamp))
                        .await;
                    // RC-1c: a spine replay can be tens of thousands of blocks.
                    yield_between_blocks().await;
                }
                Err(e) => {
                    warn!(
                        "canonical recovery: re-apply of {} @ {} failed: {} — aborting rebuild",
                        block.header.block_hash, block.header.height, e
                    );
                    break;
                }
            }
        }

        // The trusted replay skipped per-block verification, so validate the ENTIRE
        // rebuild with a SINGLE final root check: a wrong block anywhere in the spine
        // yields a wrong final state root. Converged iff we reached the head AND its
        // state root reproduces.
        let head_block = if state.tip.hash == head {
            match read_block(&self.storage, &head) {
                Ok(b) => b,
                Err(e) => {
                    warn!("canonical recovery: {e} — cannot verify the head root");
                    None
                }
            }
        } else {
            None
        };
        let head_root_ok = head_block
            .as_ref()
            .map(|hb| self.executor.calculate_state_root() == hb.state_root)
            .unwrap_or(false);
        if !head_root_ok {
            // Did not converge — exceptional after the genesis validation above (would
            // require a corrupt/missing stored block or a divergent replay). Roll the
            // durable store BACK to the pre-recovery state via a reverse reconcile,
            // restore the in-memory tip + ring, and abort so the node is exactly as it
            // started.
            let partial = self.executor.state_snapshot();
            self.executor.state_restore(pre);
            // #126: restore the durable tip to pre_tip alongside the reverse reconcile.
            let restored = self.executor.reconcile_store_from_with_index(
                &partial,
                Some((pre_tip.hash, pre_tip.height)),
                &rollback_index(replayed),
            );
            state.tip = pre_tip;
            state.snapshots = pre_snapshots;
            self.publish_applied_height(&state);
            restored.map_err(|e| {
                anyhow::anyhow!(
                    "canonical recovery: did not reach head {head}, and restoring the store to {} failed: {e}",
                    pre_tip.hash
                )
            })?;
            warn!(
                "canonical recovery: did not reach head {} (stopped at {} @ {}) — rolled back to prior state",
                head, pre_tip.hash, pre_tip.height
            );
            return Ok(false);
        }

        // Converged. The durable store already equals the canonical state: it was
        // reset to genesis before replay, and each spine block's `apply_block`
        // persisted its changes forward — so no losing-branch residue remains and no
        // final reconcile is needed.
        if let Some(head_block) = &head_block {
            self.persist_applied(&state.tip.hash, state.tip.height, &head_block.state_root);
        }
        // C1-R: the replay rewrote the whole shared prefix, so the receipt index
        // matches the applied chain again; drop the rebuild marker. If this write is
        // lost, the next start's cleanup finds nothing left to remove and clears it.
        if let Err(e) = self
            .executor
            .persist_receipt_index(
                &ReceiptIndexBatch::default().with_marker(ReceiptReconcileMarker::Clear),
            )
            .await
        {
            warn!("canonical recovery: could not clear the receipt rebuild marker: {e}");
        }
        self.publish_applied_height(&state);
        info!(
            "canonical recovery: converged to fork-choice head {} @ {}",
            state.tip.hash, state.tip.height
        );
        // The rebuild switched branches as a reorg does: the abandoned blocks
        // (plan.fork, pre_tip] go back to the pool, re-validated against the
        // head's state (the executor holds it; the advance lock is held).
        self.reinject_abandoned(pre_tip, plan.fork, &carried).await;
        Ok(true)
    }

    /// Whether `(hash, height)` is the applied block at that height on the current
    /// applied chain (i.e., it was applied — possibly via reorg — and retained).
    #[cfg(test)]
    fn on_applied_chain(&self, state: &AppliedState, hash: Hash, height: u64) -> bool {
        height <= state.tip.height
            && state
                .snapshots
                .get(&height)
                .map(|(h, _)| *h == hash)
                .unwrap_or(false)
    }

    /// C1-R: the receipt-index changes for blocks that stop being executed. Walks
    /// `from`'s selected-parent ancestry (`from` sits at `from_height`) while
    /// `abandoned(block)` holds and returns:
    /// - `removals`: every `(block, tx)` of those blocks, for the batch that moves
    ///   the durable applied tip off them;
    /// - `restore`: the receipts currently stored for them, for an abort that
    ///   moves the tip back onto them;
    /// - the first ancestor that is NOT abandoned (the common base), or `None`
    ///   when an unstored block above height 0 ended the walk. An unstored block
    ///   at height 0 is the genesis sentinel and is the base.
    ///
    /// Read-only. A storage read error, or more than `max_blocks` abandoned
    /// blocks, is an `Err`, so no caller ever commits a partial removal set or
    /// rolls back with a partial restore set because a read failed. An unstored
    /// block is not an error here: the start-up hardening purge removes invalid
    /// blocks together with their receipts, and the applied tip can sit on them.
    /// A caller that needs the walk to reach a known base checks `base`.
    fn abandoned_receipt_index(
        &self,
        from: Hash,
        from_height: u64,
        max_blocks: usize,
        abandoned: impl Fn(&Block) -> bool,
    ) -> anyhow::Result<(ReceiptIndexBatch, ReceiptIndexBatch, Option<AppliedTip>)> {
        let mut removals = ReceiptIndexBatch::default();
        let mut restore = ReceiptIndexBatch::default();
        let mut cursor = from;
        let mut expected_height = from_height;
        let mut walked: usize = 0;
        let base = loop {
            let Some(block) = read_block(&self.storage, &cursor)? else {
                if expected_height == 0 {
                    break Some(AppliedTip {
                        hash: cursor,
                        height: 0,
                    });
                }
                warn!(
                    "C1-R: abandoned-receipt walk from {from} ended at unstored block {cursor} @ {expected_height}"
                );
                break None;
            };
            if !abandoned(&block) {
                break Some(AppliedTip {
                    hash: cursor,
                    height: block.header.height,
                });
            }
            if walked >= max_blocks {
                anyhow::bail!(
                    "C1-R: abandoned-receipt walk from {from} passed {walked} blocks without reaching a kept ancestor"
                );
            }
            if block.header.height == 0 {
                anyhow::bail!(
                    "C1-R: abandoned-receipt walk from {from} reached genesis without a kept ancestor"
                );
            }
            walked = walked.saturating_add(1);
            // r1007 S3-3b: a chain block's receipts are those of the txs it
            // EXECUTED (its accepted mergeset), indexed under it.
            for tx in read_executed_under(&self.storage, &cursor)? {
                removals.removals.push((cursor, tx));
                if let Some(r) = read_receipt(&self.storage, &tx)? {
                    if r.block_hash == cursor {
                        restore.receipts.push(r);
                    }
                }
            }
            expected_height = block.header.height.saturating_sub(1);
            cursor = block.selected_parent();
        };
        Ok((removals, restore, base))
    }

    /// C1-R: the receipt-index changes that drop every indexed block for which
    /// `keep` is false, for when the old applied chain cannot be walked. Scans
    /// the block→transaction index once. Returns the removals and, for an abort,
    /// the receipts currently stored for those blocks. Read-only; a read error
    /// is an `Err`, so no caller commits a partial set.
    fn off_chain_receipt_index(
        storage: &StorageManager,
        keep: impl Fn(&Hash) -> bool,
    ) -> anyhow::Result<(ReceiptIndexBatch, ReceiptIndexBatch)> {
        let mut removals = ReceiptIndexBatch::default();
        let mut restore = ReceiptIndexBatch::default();
        read_receipt_index(storage, |block, tx| {
            if keep(&block) {
                return Ok(());
            }
            removals.removals.push((block, tx));
            if let Some(r) = read_receipt(storage, &tx)? {
                if r.block_hash == block {
                    restore.receipts.push(r);
                }
            }
            Ok(())
        })?;
        Ok((removals, restore))
    }

    /// C1-R: finish the receipt side of a from-genesis rebuild that stopped before
    /// it converged (see [`ReceiptReconcileMarker`]). No-op without a marker.
    ///
    /// Removes the receipts and block markers of every block on the marked old
    /// chain that is not on the durable applied chain ending at `durable`, then
    /// clears the marker. The walk descends both chains from their tips to their
    /// common ancestor, so it costs the span the rebuild had left to replay, never
    /// a scan of all stored receipts. This returns the batches to commit, in
    /// order: bounded, idempotent removal chunks, each written as one fsync'd
    /// batch, with the marker clear in the SAME batch as the last chunk, so the
    /// clear becomes durable only together with the cleanup's final write. A
    /// caller stops at the first failed write and leaves the rest unwritten: the
    /// marker is then still in place and the cleanup runs again on the next start
    /// or rebuild. A storage READ failure is returned as `Err` (no batches), for
    /// the same reason. Blocks re-applied later rewrite their receipts as usual.
    ///
    /// The durable applied tip is read from the store here, not taken from the
    /// caller: the receipts to keep are those of the chain the store says is
    /// applied. A marker with no durable tip is an error (the marker is only ever
    /// set in the same batch as a tip). A durable tip that is not stored (the
    /// start-up hardening purge removed it) leaves nothing to compare against:
    /// this returns no batches and keeps the marker, and the rebuild that a
    /// removed tip forces reconciles the index against its spine.
    fn interrupted_rebuild_cleanup(
        storage: &StorageManager,
    ) -> anyhow::Result<Vec<ReceiptIndexBatch>> {
        let marker = match read_reconcile_marker(storage)? {
            Some(m) => m,
            None => return Ok(Vec::new()),
        };
        let durable = match read_applied_tip(storage)? {
            Some((hash, height)) => AppliedTip { hash, height },
            None => anyhow::bail!(
                "the receipt rebuild marker is set ({} @ {}) but no applied tip is stored",
                marker.0,
                marker.1
            ),
        };
        if durable.height > 0 && read_block(storage, &durable.hash)?.is_none() {
            warn!(
                "C1-R: unfinished rebuild from {} @ {}: the durable applied tip {} @ {} is not stored; the receipt cleanup waits for the rebuild",
                marker.0, marker.1, durable.hash, durable.height
            );
            return Ok(Vec::new());
        }
        let removals = Self::interrupted_rebuild_removals(storage, marker, durable)?;
        info!(
            "C1-R: unfinished rebuild from {} @ {}: removing {} receipt entr(y/ies) off the durable applied chain at {} @ {}",
            marker.0,
            marker.1,
            removals.len(),
            durable.hash,
            durable.height
        );
        let mut batches: Vec<ReceiptIndexBatch> = removals
            .chunks(receipt_reconcile_chunk())
            .map(|chunk| ReceiptIndexBatch {
                removals: chunk.to_vec(),
                ..ReceiptIndexBatch::default()
            })
            .collect();
        match batches.pop() {
            Some(last) => batches.push(last.with_marker(ReceiptReconcileMarker::Clear)),
            None => batches
                .push(ReceiptIndexBatch::default().with_marker(ReceiptReconcileMarker::Clear)),
        }
        Ok(batches)
    }

    /// The `(block, tx)` removals for [`Self::interrupted_rebuild_cleanup`]:
    /// every transaction of every block on the chain ending at `old` that is not on
    /// the chain ending at `durable`. Read-only. A storage read error, or a walk
    /// longer than `MAX_RECOVERY_SPINE`, is returned as an error, so the marker
    /// is never cleared on a walk a failure cut short. A block that is not stored
    /// ends the walk on that side (the genesis sentinel, or a block the start-up
    /// hardening purge removed together with its receipts).
    ///
    /// When the purge removed a block of the old chain, the old chain's blocks
    /// below it can no longer be reached from the marker, yet still hold
    /// receipts. Then every index entry above the durable tip goes instead (see
    /// [`Self::receipt_index_above`]); that is a superset of what the walk
    /// would have found.
    fn interrupted_rebuild_removals(
        storage: &StorageManager,
        old: (Hash, u64),
        durable: AppliedTip,
    ) -> anyhow::Result<Vec<(Hash, Hash)>> {
        let load = |h: &Hash| read_block(storage, h);
        let mut out = Vec::new();
        let (mut old_hash, mut old_height) = old;
        let (mut cur_hash, mut cur_height) = (durable.hash, durable.height);
        let mut steps: usize = 0;
        while old_hash != cur_hash && steps < MAX_RECOVERY_SPINE {
            steps = steps.saturating_add(1);
            if old_height >= cur_height {
                // Above the durable tip, or a different block at the same height:
                // not on the durable applied chain.
                let Some(b) = load(&old_hash)? else {
                    // Not stored: the genesis sentinel (the walk is done), or a
                    // block the start-up hardening purge removed together with
                    // its receipts. Its stored ancestors cannot be reached from
                    // here, so fall back to the index scan.
                    if old_height > 0 {
                        warn!(
                            "C1-R: receipt cleanup: old-chain block {old_hash} @ {old_height} is not stored; removing every receipt above the durable tip"
                        );
                        return Self::receipt_index_above(storage, durable.height);
                    }
                    break;
                };
                out.extend(
                    read_executed_under(storage, &old_hash)?
                        .into_iter()
                        .map(|tx| (old_hash, tx)),
                );
                if b.header.height == 0 {
                    break;
                }
                old_hash = b.selected_parent();
                // Consensus: a block's height is its selected parent's plus one.
                old_height = b.header.height.saturating_sub(1);
            } else {
                let Some(b) = load(&cur_hash)? else {
                    if cur_height > 0 {
                        warn!(
                            "C1-R: receipt cleanup: applied-chain block {cur_hash} @ {cur_height} is not stored; the walk ends there"
                        );
                    }
                    break;
                };
                if b.header.height == 0 {
                    break;
                }
                cur_hash = b.selected_parent();
                cur_height = b.header.height.saturating_sub(1);
            }
        }
        if old_hash != cur_hash && steps >= MAX_RECOVERY_SPINE {
            // A partial walk must not clear the marker: it would leave the rest
            // of the old chain's receipts out of reach for good.
            anyhow::bail!(
                "C1-R: receipt cleanup walk from {} stopped after {} blocks before the common ancestor",
                old.0,
                steps
            );
        }
        Ok(out)
    }

    /// C1-R: every block→transaction index entry of a block above
    /// `durable_height`, or of a block that is not stored. None of them can be
    /// on the durable applied chain: it ends at `durable_height`, and its blocks
    /// are stored. Entries at or below the tip are kept: the rebuild that set
    /// the marker removed every receipt off its spine in its reset batch and
    /// rewrote the spine up to the durable tip. Read-only; a read error is an
    /// `Err`.
    fn receipt_index_above(
        storage: &StorageManager,
        durable_height: u64,
    ) -> anyhow::Result<Vec<(Hash, Hash)>> {
        // The scan is in key order, so one block's entries are contiguous:
        // remembering the last block's verdict reads each block once without
        // a chain-wide cache.
        let mut last: Option<(Hash, bool)> = None;
        let mut out = Vec::new();
        read_receipt_index(storage, |block, tx| {
            let remove = match last {
                Some((b, r)) if b == block => r,
                _ => {
                    let r = read_block(storage, &block)?
                        .map(|b| b.header.height > durable_height)
                        .unwrap_or(true);
                    last = Some((block, r));
                    r
                }
            };
            if remove {
                out.push((block, tx));
            }
            Ok(())
        })?;
        Ok(out)
    }
}

/// Result of draining the applied tip forward (private to the driver). Always
/// reports the blocks applied (in order); `rejected` names the first block that
/// failed verification, if any (blocks in `applied` are valid + committed).
struct DrainOutcome {
    applied: Vec<Hash>,
    /// Read by the test-only receive entry point (`apply_received`); the drain
    /// task logs a rejection where it happens.
    #[cfg_attr(not(test), allow(dead_code))]
    rejected: Option<(Hash, String)>,
}

/// Update the applied state to a block the producer just authored (executed +
/// persisted itself). Called by the producer WHILE it holds `advance_lock()`, so
/// it takes the already-held guard rather than re-locking (the tokio Mutex is not
/// reentrant). Captures the executor's post-block state into the reorg ring (so a
/// later reorg can revert to a locally-produced block) and persists the pointer.
pub fn record_produced(
    state: &mut AppliedState,
    storage: &StorageManager,
    executor: &Executor,
    block: &Block,
) {
    let hash = block.header.block_hash;
    let height = block.header.height;
    state.record(hash, height, executor.state_snapshot());
    // SRP-S3b: the durable applied-tip is advanced ATOMICALLY with the state batch by the
    // producer's `persist_state_changes_with_tip` (see produce_block) — the crash-consistency
    // guarantee. This re-writes the SAME tip value: idempotent in production (right after the
    // atomic commit, so no state-ahead-of-tip window is possible), and the durable tip write
    // for tests whose executor has no persistent state store.
    if let Err(e) = storage.blocks.put_applied_tip(&hash, height) {
        warn!(
            "execute-on-receive: produced block {} @ {} but failed to persist applied tip: {}",
            hash, height, e
        );
    }
}

/// The state root of `snap` as the post-state of the block at `height`, and
/// the snapshot as a running node would hold it after that block (account
/// storage roots folded in, nothing dirty).
fn rooted(snap: StateSnapshot, height: u64) -> (Hash, StateSnapshot) {
    let scratch = citrate_execution::StateDB::new();
    scratch.restore(snap);
    scratch.set_root_height(height);
    let root = scratch.calculate_state_root();
    scratch.accounts.clear_dirty();
    let _ = scratch.take_dirty_storage();
    (root, scratch.snapshot())
}

/// A storage pre-image as a node restarted at the reverted height would have
/// hydrated it: below the storage-root hardening height only 32-byte slots,
/// values cut or padded to 32 bytes (`legacy_hydration_view`).
fn hydrated_pre_images(storage: &[StoragePreImage], full: bool) -> Vec<StoragePreImage> {
    use citrate_storage::state::{legacy_hydration_view, StorageBytes};
    if full {
        return storage.to_vec();
    }
    storage
        .iter()
        .filter_map(|(addr, key, value)| match value {
            Some(v) => legacy_hydration_view(vec![(
                (*addr, StorageBytes(key.clone())),
                StorageBytes(v.clone()),
            )])
            .pop()
            .map(|((a, k), v)| (a, k.into_vec(), Some(v.into_vec()))),
            None => (key.len() == 32).then(|| (*addr, key.clone(), None)),
        })
        .collect()
}

/// The reorg ring below the tip a restarted node can rebuild: walking down
/// from `tip`, each height's undo record applied to the state above it gives
/// the state of the parent block. Every rebuilt height is checked before it is
/// used: the record names the block the walk is on and its parent, the parent
/// block is stored at the height below, and the rebuilt state reproduces that
/// block's state root. The walk stops at the first height that fails (a
/// missing record only shortens the window; it never yields a wrong state),
/// where the storage-root hydration rule changes, or `SNAPSHOT_RING_DEPTH`
/// below the tip (deeper heights are rebuilt on demand by
/// [`revert_from_undo`], never held in memory). Nothing is rebuilt unless `at_tip` reproduces the tip's own root.
/// Returned highest first.
///
/// LIMIT (models and training jobs): they are outside the state root, are not
/// persisted to the flat store and are not loaded at start-up, so `at_tip`
/// holds none after a restart. The records' model/job pre-images then only
/// restore what changed inside the window: a model created inside it reverts
/// correctly, but one created before it is absent at every rebuilt height
/// where it was not changed (and present, with its earlier value, below a
/// height that changed it). The root check cannot see this. Model/job parity
/// across a restart needs the start-up load (tracked separately; see
/// `pre_window_model_updated_in_the_window_survives_a_restart_reorg`).
fn restore_reorg_window(
    storage: &StorageManager,
    tip: AppliedTip,
    at_tip: &StateSnapshot,
) -> Vec<(u64, Hash, StateSnapshot)> {
    use citrate_execution::storage_root_hardening::{active_at, storage_root_hardening_height};
    let mut out = Vec::new();
    if tip.height == 0 {
        return out;
    }
    // The budget covers the whole restore, the tip's own root check included.
    let started = std::time::Instant::now();
    let budget = restore_budget();
    let mut block = match read_block(storage, &tip.hash) {
        Ok(Some(b)) => b,
        Ok(None) => return out,
        Err(e) => {
            warn!("reorg window: not restored: {e}");
            return out;
        }
    };
    if rooted(at_tip.clone(), tip.height).0 != block.state_root {
        debug!(
            "reorg window: the executor does not hold the state of the applied tip @ {}; not restored",
            tip.height
        );
        return out;
    }
    let activation = storage_root_hardening_height();
    let full = active_at(activation, tip.height.saturating_add(1));
    let floor = tip.height.saturating_sub(SNAPSHOT_RING_DEPTH);
    let mut above = at_tip.clone();
    while block.header.height > floor {
        let height = block.header.height;
        if started.elapsed() > budget {
            warn!(
                "reorg window: restore stopped at {height} after {:?} (budget {budget:?})",
                started.elapsed()
            );
            break;
        }
        let Some(below) = height.checked_sub(1) else {
            break;
        };
        let stop = |why: String| {
            debug!("reorg window: restored down to {height}: {why}");
        };
        let record = match storage.state.get_reorg_undo(height) {
            Ok(Some(r)) => r,
            Ok(None) => {
                stop("no undo record".into());
                break;
            }
            Err(e) => {
                warn!("reorg window: undo record at {height} unreadable: {e}");
                break;
            }
        };
        let parent_hash = block.selected_parent();
        if record.hash != block.header.block_hash || record.height != height {
            stop(format!(
                "the record names {} @ {}",
                record.hash, record.height
            ));
            break;
        }
        if record.parent != Some((parent_hash, below)) {
            stop("the record names another parent, or none".into());
            break;
        }
        if active_at(activation, height) != full {
            stop("the storage-root hydration rule changes below".into());
            break;
        }
        let Some(models_jobs) = record.models_jobs.as_ref() else {
            stop("the record has no model/job pre-images".into());
            break;
        };
        let parent = match read_block(storage, &parent_hash) {
            Ok(Some(b)) if b.header.height == below => b,
            Ok(_) => {
                stop(format!("parent {parent_hash} is not stored at {below}"));
                break;
            }
            Err(e) => {
                warn!("reorg window: {e}");
                break;
            }
        };
        let pre = hydrated_pre_images(&record.storage, full);
        let reverted = above
            .with_pre_images(&record.accounts, &pre, below)
            .with_model_job_pre_images(models_jobs);
        let (root, snap) = rooted(reverted, below);
        if root != parent.state_root {
            warn!(
                "reorg window: the state rebuilt for {} @ {below} does not reproduce its root; restored down to {height}",
                parent_hash
            );
            break;
        }
        out.push((below, parent_hash, snap.clone()));
        above = snap;
        block = parent;
    }
    if !out.is_empty() {
        info!(
            "reorg window: rebuilt {} height(s) below the applied tip in {:?}",
            out.len(),
            started.elapsed()
        );
    }
    out
}

/// S3-4 (ADR-2026-11-03 CV-7a, spec 06 §4.2): the state of the applied
/// block `fork`, rebuilt from the state `from_state` of the applied block
/// `from` above it and the undo records of every height in
/// `fork.height+1 ..= from.height`, read from the store (disk-backed: nothing
/// deeper than the snapshot ring is held in memory).
///
/// Each record is checked the way [`restore_reorg_window`] checks it: it names
/// the block the walk is on (a selected-parent walk of the stored headers from
/// `from`) and that block's parent one height below, it carries model/job
/// pre-images, and the storage-root hydration rule does not change across the
/// range. The pre-images are merged lowest-height-wins (the value before the
/// first block above `fork` changed it) and applied once, and the result must
/// reproduce the fork block's committed state root. Any failure is an `Err`
/// and nothing is changed: a missing record never yields a wrong state.
///
/// Data source: `StateStore::get_reorg_undo` (`CF_METADATA reorg_undo:`),
/// `BlockStore::get_header` / `get_block` (`CF_HEADERS`, `CF_BLOCKS`).
///
/// LIMIT (models and training jobs) as in [`restore_reorg_window`].
fn revert_from_undo(
    storage: &StorageManager,
    from: AppliedTip,
    from_state: &StateSnapshot,
    fork: AppliedTip,
) -> Result<StateSnapshot, String> {
    use citrate_execution::state::state_db::{AccountPreImage, StoragePreImage};
    use citrate_execution::storage_root_hardening::{active_at, storage_root_hardening_height};
    use std::collections::HashMap;
    if fork.height >= from.height {
        return Err(format!(
            "fork point {} is not below {}",
            fork.height, from.height
        ));
    }
    let fork_block = read_block(storage, &fork.hash)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("fork block {} not stored", fork.hash))?;
    if fork_block.header.height != fork.height {
        return Err(format!(
            "fork block {} is stored at {}, not {}",
            fork.hash, fork_block.header.height, fork.height
        ));
    }
    let activation = storage_root_hardening_height();
    let full = active_at(activation, from.height.saturating_add(1));
    let mut accounts: HashMap<citrate_execution::types::Address, AccountPreImage> = HashMap::new();
    let mut slots: HashMap<(citrate_execution::types::Address, Vec<u8>), StoragePreImage> =
        HashMap::new();
    let mut models = HashMap::new();
    let mut jobs = HashMap::new();
    let mut cursor = from.hash;
    let mut height = from.height;
    while height > fork.height {
        let below = height
            .checked_sub(1)
            .ok_or_else(|| "walk passed genesis".to_string())?;
        let record = storage
            .state
            .get_reorg_undo(height)
            .map_err(|e| format!("undo record at {height}: {e}"))?
            .ok_or_else(|| format!("no undo record at {height}"))?;
        if record.hash != cursor || record.height != height {
            return Err(format!(
                "the record at {height} names {} @ {}, not {cursor}",
                record.hash, record.height
            ));
        }
        let header = storage
            .blocks
            .get_header(&cursor)
            .map_err(|e| format!("header {cursor}: {e}"))?
            .ok_or_else(|| format!("header {cursor} not stored"))?;
        if header.height != height {
            return Err(format!(
                "header {cursor} is at {}, not {height}",
                header.height
            ));
        }
        let parent = header.selected_parent_hash;
        if record.parent != Some((parent, below)) {
            return Err(format!(
                "the record at {height} names another parent, or none"
            ));
        }
        if active_at(activation, height) != full {
            return Err(format!(
                "the storage-root hydration rule changes at {height}"
            ));
        }
        let models_jobs = record
            .models_jobs
            .as_ref()
            .ok_or_else(|| format!("the record at {height} has no model/job pre-images"))?;
        // Descending heights: a later (lower) record's pre-image wins.
        for pre in &record.accounts {
            accounts.insert(pre.0, pre.clone());
        }
        for pre in hydrated_pre_images(&record.storage, full) {
            slots.insert((pre.0, pre.1.clone()), pre);
        }
        for (id, m) in &models_jobs.models {
            models.insert(*id, m.clone());
        }
        for (id, j) in &models_jobs.jobs {
            jobs.insert(*id, j.clone());
        }
        cursor = parent;
        height = below;
    }
    if cursor != fork.hash {
        return Err(format!(
            "the applied chain from {} reaches {cursor} at {}, not the fork point {}",
            from.hash, fork.height, fork.hash
        ));
    }
    let accounts: Vec<AccountPreImage> = accounts.into_values().collect();
    let slots: Vec<StoragePreImage> = slots.into_values().collect();
    let models_jobs = citrate_execution::executor::ModelJobUndo {
        models: models.into_iter().collect(),
        jobs: jobs.into_iter().collect(),
    };
    let reverted = from_state
        .with_pre_images(&accounts, &slots, fork.height)
        .with_model_job_pre_images(&models_jobs);
    let (root, snap) = rooted(reverted, fork.height);
    if root != fork_block.state_root {
        return Err(format!(
            "the rebuilt state does not reproduce the root of {} @ {} (got {root}, block has {})",
            fork.hash, fork.height, fork_block.state_root
        ));
    }
    Ok(snap)
}

/// Whether a from-genesis rebuild the node triggers itself
/// ([`CanonicalApplicator::recover_automatic`]) may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RebuildDecision {
    Rebuild,
    /// The DAG store is pruned below `floor` and the fork point is below the
    /// snapshot window.
    RefusePruned {
        floor: u64,
    },
    /// The head is not strictly heavier than the applied tip, or fork choice
    /// cannot score one of them.
    RefuseNotHeavier {
        head: Option<u64>,
        tip: Option<u64>,
    },
}

impl std::fmt::Display for RebuildDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rebuild => write!(f, "rebuild allowed"),
            Self::RefusePruned { floor } => write!(
                f,
                "the fork point is below the snapshot window on a node whose DAG store is \
                 pruned below height {floor}; if this node stays off the network's chain, \
                 resync it from a snapshot or an empty data dir"
            ),
            Self::RefuseNotHeavier { head, tip } => write!(
                f,
                "the head (blue score {head:?}) is not strictly heavier than the applied tip \
                 (blue score {tip:?})"
            ),
        }
    }
}

/// The rebuild policy. `below_ring`: the fork point is below the snapshot
/// window (not only the forward-branch memory cap); `prune_floor`: the DAG
/// pruning floor (0 = unpruned); `head`/`tip`: fork choice's blue scores,
/// both from the same source. Either one unknown refuses (fails closed),
/// except an applied tip that is not held at all (`tip_held == false`).
///
/// Weight is the blue score: GhostDAG fork choice (`select_tip`) ranks tips by
/// blue score and breaks ties by the ForkChoiceKey (r1007 G8), and a header's blue work is
/// a pure function of its blue score (`blue_work_for_score`, enforced at
/// admission), so "strictly heavier by blue work" and "strictly higher blue
/// score" are the same test. The hash tie-break is not weight: a head that
/// wins only on it never justifies resetting the applied chain to genesis.
pub(crate) fn rebuild_decision(
    below_ring: bool,
    prune_floor: u64,
    head: Option<u64>,
    tip: Option<u64>,
    tip_held: bool,
) -> RebuildDecision {
    match (head, tip) {
        (Some(hw), Some(tw)) if hw > tw => {}
        // The applied-tip pointer names a block this node no longer holds at
        // all: the start-up hardening purge removed it (a local action; no
        // peer can remove a stored block). There is no applied branch left to
        // weigh or protect, and the rebuild is the only way back.
        (Some(_), None) if !tip_held => {}
        _ => return RebuildDecision::RefuseNotHeavier { head, tip },
    }
    if below_ring && prune_floor > 0 {
        return RebuildDecision::RefusePruned { floor: prune_floor };
    }
    RebuildDecision::Rebuild
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use citrate_consensus::dag_store::DagStore;
    use citrate_consensus::types::{BlockBuilder, PublicKey, Signature, Transaction, VrfProof};
    use citrate_execution::revm_adapter::BlockContext;
    use citrate_execution::types::Address;
    use citrate_execution::StateDB;
    use citrate_storage::pruning::PruningConfig;

    const CB: [u8; 20] = [0x33; 20];
    const VRF_OUT: [u8; 32] = [0x5A; 32];

    /// Rebuild policy: only toward a STRICTLY heavier head, on every node; on
    /// a pruned node, never when the fork point is below the snapshot window,
    /// but the forward-branch memory cap alone does not refuse.
    #[test]
    fn rebuild_decision_requires_a_strictly_heavier_head() {
        use RebuildDecision::*;
        let nh = |head, tip| RefuseNotHeavier { head, tip };
        // Unpruned.
        assert_eq!(rebuild_decision(true, 0, Some(11), Some(10), true), Rebuild);
        assert_eq!(
            rebuild_decision(true, 0, Some(10), Some(10), true),
            nh(Some(10), Some(10)),
            "an equal-weight head (tie-break winner) never rebuilds"
        );
        assert_eq!(
            rebuild_decision(true, 0, Some(9), Some(10), true),
            nh(Some(9), Some(10))
        );
        assert_eq!(
            rebuild_decision(false, 0, Some(10), Some(10), true),
            nh(Some(10), Some(10)),
            "the forward-cap arm is weight-checked too"
        );
        // A weight fork choice cannot give, for either side, fails closed.
        assert_eq!(
            rebuild_decision(true, 0, None, Some(10), true),
            nh(None, Some(10))
        );
        assert_eq!(rebuild_decision(true, 0, None, None, true), nh(None, None));
        assert_eq!(
            rebuild_decision(true, 0, Some(11), None, true),
            nh(Some(11), None),
            "an applied tip fork choice cannot score never loses to a rival"
        );
        // A dangling applied-tip pointer (the block was purged at start-up).
        assert_eq!(rebuild_decision(true, 0, Some(11), None, false), Rebuild);
        assert_eq!(rebuild_decision(true, 0, None, None, false), nh(None, None));
        // Pruned: below the window refuses; the forward cap alone does not.
        assert_eq!(
            rebuild_decision(true, 500, Some(11), Some(10), true),
            RefusePruned { floor: 500 }
        );
        assert_eq!(
            rebuild_decision(false, 500, Some(11), Some(10), true),
            Rebuild,
            "the MAX_REORG_FORWARD arm is not a reorg below the floor"
        );
        assert_eq!(
            rebuild_decision(false, 500, Some(10), Some(10), true),
            nh(Some(10), Some(10))
        );
    }

    /// Build an empty (reward-only) v2 block with an explicit VRF output.
    /// `vrf` only distinguishes block HASHES (it feeds prevrandao, which
    /// reward-only blocks never read) — so two branches can share a state root
    /// while forking, exactly as sibling blocks from different producers do.
    pub(crate) fn mk_block_vrf(
        height: u64,
        parent: Hash,
        state_root: Hash,
        vrf: [u8; 32],
    ) -> Block {
        let b = BlockBuilder::new()
            .version(2)
            .height(height)
            .parent(parent)
            .coinbase(CB)
            // r1007 G9: one slot per height (a timestamp shared with the parent is invalid).
            .timestamp(1000 + height)
            .vrf_reveal(VrfProof {
                proof: vec![],
                output: Hash::new(vrf),
            })
            .transactions(vec![])
            .state_root(state_root)
            .build_unhashed();
        finish_fixture(b)
    }

    /// The GHOSTDAG header values of a linear fixture block whose builder left
    /// them unset: its selected parent's blue score + 1 (a parent at the zero
    /// hash is a score-0 root), unit work. Explicitly scored blocks keep
    /// theirs, as does a block whose parent no fixture registered.
    fn set_linear_ghostdag(b: &mut Block) {
        if b.header.height == 0 || b.header.blue_score != 0 {
            return;
        }
        let sp = b.header.selected_parent_hash;
        let parent_score = if sp == Hash::default() {
            Some(0)
        } else {
            sealed_registry()
                .lock()
                .get(&sp)
                .map(|p| p.header.blue_score)
        };
        if let Some(ps) = parent_score {
            let score = ps + 1;
            b.header.blue_score = score;
            b.header.blue_work = citrate_consensus::types::blue_work_for_score(score);
        }
    }

    /// r1007 S3-3b: a fixture block with the commitments of an accepted
    /// mergeset that carries no transaction (the reward-only fixture chains),
    /// the ACCEPT gas limit and its hash, registered for [`seal_mergeset`].
    pub(crate) fn finish_fixture(mut b: Block) -> Block {
        // The fixture registry below is process-wide and keyed by block hash.
        // Below the PBA activation the hash commits to `tx_root` but not to the
        // body, and fixture txs carry no `hash`, so two tests sealing the same
        // height on the same parent with DIFFERENT own transactions used to get
        // the same block hash: the second overwrote the first in the registry,
        // and the first test then sealed its next block on the other test's
        // body (a replay that does not reproduce, a branch that does not
        // apply), only when the two tests ran at the same time. Commit the
        // fixture's own transactions (the post-activation content root), so a
        // different body is a different block. Empty blocks keep the default.
        if !b.transactions.is_empty() && b.tx_root == Hash::default() {
            b.tx_root = citrate_consensus::tx_auth::tx_root_v2(&b.transactions);
        }
        b.header.gas_limit = citrate_consensus::acceptance::ACCEPT_GAS_LIMIT;
        set_linear_ghostdag(&mut b);
        b.accepted_root = citrate_execution::acceptance::accepted_root(&[]);
        b.receipt_root = citrate_execution::acceptance::receipt_root(&[]);
        // r1007 G10: a proposer of its own (from its content), so honest siblings
        // in one slot are not equivocation. A fixture that names its proposer
        // keeps it.
        if b.header.proposer_pubkey == citrate_consensus::types::PublicKey::default() {
            b.header.proposer_pubkey =
                citrate_consensus::types::PublicKey::new(*b.compute_hash().as_bytes());
        }
        b.header.block_hash = b.compute_hash();
        sealed_registry()
            .lock()
            .insert(b.header.block_hash, b.clone());
        b
    }

    /// A-branch block (canonical VRF). Transactions are exercised by the
    /// executor's own `apply_block` tests; here we isolate the DRIVER.
    pub(crate) fn mk_block(height: u64, parent: Hash, state_root: Hash) -> Block {
        mk_block_vrf(height, parent, state_root, VRF_OUT)
    }

    /// B-branch block — distinct VRF so it forks from the A-branch at the same
    /// height with an identical (reward-only) state root but a different hash.
    pub(crate) fn mk_block_b(height: u64, parent: Hash, state_root: Hash) -> Block {
        mk_block_vrf(height, parent, state_root, [0x5B; 32])
    }

    /// r1007 S3-3b: every fixture block sealed by [`seal_mergeset`], by hash,
    /// so a child can find its selected parent's body (its accepted mergeset).
    pub(crate) fn sealed_registry(
    ) -> &'static parking_lot::Mutex<std::collections::HashMap<Hash, Block>> {
        static SEALED: std::sync::OnceLock<
            parking_lot::Mutex<std::collections::HashMap<Hash, Block>>,
        > = std::sync::OnceLock::new();
        SEALED.get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()))
    }

    /// r1007 S3-3b (ADR CV-4a): seal a fixture block the way the producer does.
    /// `template` carries its own transactions (NOT executed now: its chain
    /// child accepts them). On `exec`, which must hold post(SP), execute the
    /// block's accepted mergeset (its selected parent, registered by an
    /// earlier seal; nothing when the parent is the zero hash) through the
    /// production `Executor::execute_mergeset` with the canonical emission,
    /// then commit state_root, accepted_root, receipt_root, gas_used and the
    /// ACCEPT gas limit, and rehash. Advances `exec` to post(block).
    pub(crate) async fn seal_mergeset(exec: &Executor, template: Block) -> Block {
        seal_mergeset_with(exec, template).await.0
    }

    /// [`seal_mergeset`], also returning the mergeset execution (receipts,
    /// occurrences) the block committed.
    pub(crate) async fn seal_mergeset_with(
        exec: &Executor,
        mut template: Block,
    ) -> (Block, citrate_execution::acceptance::MergesetExecution) {
        let sp = template.header.selected_parent_hash;
        let members: crate::mergeset::Members = if sp == Hash::default() {
            Vec::new()
        } else {
            let parent = sealed_registry()
                .lock()
                .get(&sp)
                .cloned()
                .unwrap_or_else(|| panic!("fixture parent {sp} was not sealed by seal_mergeset"));
            vec![(
                parent,
                citrate_consensus::acceptance::InclusionColor::SelectedParent,
            )]
        };
        assert!(
            template.header.merge_parent_hashes.is_empty(),
            "seal_mergeset seals linear fixture blocks only"
        );
        template.header.gas_limit = citrate_consensus::acceptance::ACCEPT_GAS_LIMIT;
        set_linear_ghostdag(&mut template);
        let calc = RewardCalculator::new(canonical_reward_config());
        let emission = |h: u64,
                        t: &[citrate_consensus::types::Transaction],
                        r: &[citrate_execution::types::TransactionReceipt]| {
            canonical_emission(&calc, h, t, r)
        };
        // BLOCKHASH: the fixture chain's ancestors below the block (§3.7).
        let mut block_hashes = std::collections::HashMap::new();
        {
            let reg = sealed_registry().lock();
            let mut cursor = sp;
            while let Some(b) = reg.get(&cursor) {
                if template.header.height.saturating_sub(b.header.height) > 256 {
                    break;
                }
                block_hashes.insert(b.header.height, *cursor.as_bytes());
                if b.header.height == 0 {
                    break;
                }
                cursor = b.header.selected_parent_hash;
            }
        }
        let accepted = exec
            .execute_mergeset(
                &template.header,
                &crate::mergeset::as_accepted(&members),
                &emission,
                block_hashes,
            )
            .await
            .expect("fixture mergeset executes");
        template.header.gas_used = accepted.gas_used;
        template.state_root = accepted.state_root;
        template.accepted_root = accepted.accepted_root;
        template.receipt_root = accepted.receipt_root;
        template.header.block_hash = template.compute_hash();
        sealed_registry()
            .lock()
            .insert(template.header.block_hash, template.clone());
        let mut accepted = accepted;
        accepted.stamp(template.header.block_hash, template.header.height);
        (template, accepted)
    }

    /// Re-seal the registered block `hash` on `exec` (a second producer
    /// replaying a shared block): same template, same parent, so on the same
    /// pre-state it reproduces the block exactly. Advances `exec`.
    pub(crate) async fn replay_sealed(exec: &Executor, hash: Hash) -> Block {
        let b = sealed_registry()
            .lock()
            .get(&hash)
            .cloned()
            .unwrap_or_else(|| panic!("block {hash} was not sealed by a fixture"));
        let again = seal_mergeset(exec, b).await;
        assert_eq!(
            again.header.block_hash, hash,
            "the replay reproduces the block"
        );
        again
    }

    /// Reward credits the driver applies for `block`: (validator part
    /// credited to CB, treasury part). r1007 S3-3b (spec 06 §3.8): the
    /// validator part of R(h) goes to the blue blocks of the accepted
    /// mergeset that have a proposer, here the selected parent (every fixture
    /// block's coinbase is CB); a block whose selected parent is the zero hash
    /// accepts nothing, so its validator part is not minted.
    pub(crate) fn reward_for(block: &Block) -> (U256, U256) {
        let r = RewardCalculator::new(canonical_reward_config())
            .calculate_reward(block)
            .expect("canonical reward");
        let validator = if block.header.selected_parent_hash == Hash::default() {
            U256::zero()
        } else {
            r.validator_reward
        };
        (validator, r.treasury_reward)
    }

    /// S3-3c: the replay harness restates the block-reward rule so it never
    /// imports the node (spec 06 §8.3). It must be this rule.
    #[test]
    fn replay_reference_reward_rule_matches_the_node() {
        assert_eq!(
            serde_json::to_value(citrate_replay_ref::reference_reward_config()).expect("reference"),
            serde_json::to_value(canonical_reward_config()).expect("node"),
        );
    }

    /// Post-execution state root a reward-only block must produce, computed on a
    /// throwaway executor (mirrors `apply_block`: set context → credit rewards →
    /// root). Isolated so the test asserts the driver reproduces the producer.
    fn expected_root(block: &Block) -> Hash {
        let exec = Executor::new(Arc::new(StateDB::new()));
        exec.set_block_context(BlockContext {
            coinbase: CB,
            prevrandao: VRF_OUT,
            block_hashes: std::collections::HashMap::new(),
            gas_limit: None,
        });
        let (validator, treasury) = reward_for(block);
        for (addr, amt) in [(Address(CB), validator), (Address(TREASURY_ADDR), treasury)] {
            if amt > U256::zero() {
                let bal = exec.get_balance(&addr);
                exec.set_balance(&addr, bal + amt);
            }
        }
        exec.calculate_state_root()
    }

    pub(crate) fn fresh() -> (Arc<Executor>, Arc<StorageManager>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let exec = Arc::new(Executor::new(Arc::new(StateDB::new())));
        (exec, storage, dir)
    }

    /// Persist a block exactly as the receive path does (`put_block` precedes the
    /// driver), so the drain can find it via the DAG parent→children index.
    pub(crate) fn persist(storage: &StorageManager, block: &Block) {
        storage.blocks.put_block(block).expect("put_block");
    }

    /// Seed a test node with the real height-0 genesis state. A production
    /// node applies genesis during startup; `CanonicalApplicator::new` only
    /// seeds its in-memory ring from the durable applied-tip pointer. Tests
    /// that exercise the configured-genesis admission path must reproduce both
    /// pieces of startup wiring instead of sending genesis through
    /// `apply_received` as if it were a post-genesis block.
    async fn seed_genesis(
        storage: &StorageManager,
        dag: &DagStore,
        ghostdag: &GhostDag,
        genesis: &Block,
    ) {
        persist(storage, genesis);
        storage
            .blocks
            .put_applied_tip(&genesis.header.block_hash, 0)
            .expect("persist genesis applied tip");
        dag.set_configured_genesis(genesis.header.block_hash);
        dag.set_slot_origin(&genesis.header)
            .expect("r1007 G9: bind the slot origin from genesis, as start_node does");
        dag.store_block(genesis.clone())
            .await
            .expect("genesis into DAG");
        ghostdag.add_block(genesis).await.expect("genesis admitted");
    }

    /// Build a linked chain of `n` reward-only blocks from genesis, each carrying
    /// the correct CUMULATIVE post-execution state root (computed on a mirror
    /// executor). `blocks[i].parent == blocks[i-1].hash`.
    pub(crate) fn chain(n: u64) -> Vec<Block> {
        let exec = Executor::new(Arc::new(StateDB::new()));
        let mut blocks = Vec::new();
        let mut parent = Hash::default();
        for h in 1..=n {
            exec.set_block_context(BlockContext {
                coinbase: CB,
                prevrandao: VRF_OUT,
                block_hashes: std::collections::HashMap::new(),
                gas_limit: None,
            });
            let tmpl = mk_block(h, parent, Hash::default());
            let (v, t) = reward_for(&tmpl);
            for (addr, amt) in [(Address(CB), v), (Address(TREASURY_ADDR), t)] {
                if amt > U256::zero() {
                    let bal = exec.get_balance(&addr);
                    exec.set_balance(&addr, bal + amt);
                }
            }
            let root = exec.calculate_state_root();
            let blk = mk_block(h, parent, root);
            parent = blk.header.block_hash;
            blocks.push(blk);
        }
        blocks
    }

    #[tokio::test]
    async fn applies_linear_extension_and_advances_tip() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());

        // Fresh store: applied tip seeds at (default, 0).
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: Hash::default(),
                height: 0
            }
        );

        // A block at height 1 extending the genesis tip, claiming the correct root.
        let template = mk_block(1, Hash::default(), Hash::default());
        let root = expected_root(&template);
        let block = mk_block(1, Hash::default(), root);
        let (validator, treasury) = reward_for(&block);
        persist(&storage, &block);

        match app.apply_received(&block).await {
            ApplyOutcome::Applied { height, root: got } => {
                assert_eq!(height, 1);
                assert_eq!(got, root, "driver must reproduce the claimed state root");
            }
            other => panic!("expected Applied, got {other:?}"),
        }

        // Tip advanced (in-memory + persisted) and rewards credited to real executor.
        let tip = app.applied_tip().await;
        assert_eq!(tip.hash, block.header.block_hash);
        assert_eq!(tip.height, 1);
        assert_eq!(
            storage.blocks.get_applied_tip().expect("read tip"),
            Some((block.header.block_hash, 1))
        );
        assert_eq!(
            exec.get_balance(&Address(CB)),
            validator,
            "validator reward"
        );
        assert_eq!(
            exec.get_balance(&Address(TREASURY_ADDR)),
            treasury,
            "treasury reward"
        );

        // Re-delivering the same block is a no-op (already applied).
        assert!(matches!(
            app.apply_received(&block).await,
            ApplyOutcome::AlreadyApplied
        ));
    }

    #[tokio::test]
    async fn rejects_bad_state_root_and_leaves_state_and_tip_untouched() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let root_before = exec.calculate_state_root();

        // Height 1 extends the tip, but claims a bogus root.
        let block = mk_block(1, Hash::default(), Hash::new([0xFF; 32]));
        persist(&storage, &block);
        match app.apply_received(&block).await {
            ApplyOutcome::Rejected(_) => {}
            other => panic!("expected Rejected, got {other:?}"),
        }

        // Invariant: tip unchanged, world state byte-identical, nothing persisted.
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: Hash::default(),
                height: 0
            }
        );
        assert_eq!(exec.calculate_state_root(), root_before, "state reverted");
        assert_eq!(
            exec.get_balance(&Address(CB)),
            U256::zero(),
            "reward reverted"
        );
        assert_eq!(storage.blocks.get_applied_tip().expect("read tip"), None);
    }

    #[tokio::test]
    async fn defers_non_linear_blocks() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec, storage.clone());

        // Gap ahead: height 3 while the tip is height 0 (intermediates missing).
        let gap = mk_block(3, Hash::default(), Hash::default());
        persist(&storage, &gap);
        assert!(matches!(
            app.apply_received(&gap).await,
            ApplyOutcome::Deferred
        ));

        // Right height, wrong parent (a fork/sibling off the applied chain).
        let fork = mk_block(1, Hash::new([0xAB; 32]), Hash::default());
        persist(&storage, &fork);
        assert!(matches!(
            app.apply_received(&fork).await,
            ApplyOutcome::Deferred
        ));

        // Tip never moved.
        assert_eq!(app.applied_tip().await.height, 0);
    }

    /// Step 3: a block that arrives ahead of its intermediates is deferred, and
    /// the drain cascades the whole contiguous suffix once the gap is filled.
    #[tokio::test]
    async fn gap_extend_cascades_when_missing_intermediate_arrives() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let c = chain(3);
        let (v, t) = reward_for(&c[1]); // identical per-block reward at these heights

        // b3 arrives first — ahead of b1/b2 → deferred, tip stays at genesis.
        persist(&storage, &c[2]);
        assert!(matches!(
            app.apply_received(&c[2]).await,
            ApplyOutcome::Deferred
        ));
        assert_eq!(app.applied_tip().await.height, 0);

        // b1 arrives — extends genesis; b2 still missing so it stops at height 1.
        persist(&storage, &c[0]);
        assert!(matches!(
            app.apply_received(&c[0]).await,
            ApplyOutcome::Applied { .. }
        ));
        assert_eq!(app.applied_tip().await.height, 1);

        // b2 arrives — fills the gap; the drain cascades b2 AND the already-persisted b3.
        persist(&storage, &c[1]);
        assert!(matches!(
            app.apply_received(&c[1]).await,
            ApplyOutcome::Applied { .. }
        ));
        let tip = app.applied_tip().await;
        assert_eq!(tip.height, 3, "gap-extend must cascade to the chain tip");
        assert_eq!(tip.hash, c[2].header.block_hash);

        // Three blocks' rewards accumulated; pointer persisted at the chain tip.
        // r1007 S3-3b: block 1 accepts no rewarded block (its parent is the zero hash), so CB earns R(h) from block 2 on.
        assert_eq!(exec.get_balance(&Address(CB)), v * U256::from(2u64));
        assert_eq!(
            exec.get_balance(&Address(TREASURY_ADDR)),
            t * U256::from(3u64)
        );
        assert_eq!(
            storage.blocks.get_applied_tip().expect("read tip"),
            Some((c[2].header.block_hash, 3))
        );
    }

    /// Counts how often a task that yields in a loop gets polled while `work` runs
    /// on the same single-threaded runtime: 0 when `work` never yields.
    async fn polls_of_another_task_during<F: std::future::Future>(work: F) -> (F::Output, u64) {
        let ticks = Arc::new(AtomicU64::new(0));
        let t = ticks.clone();
        let other = tokio::spawn(async move {
            loop {
                t.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        });
        let out = work.await;
        let polled = ticks.load(Ordering::Relaxed);
        other.abort();
        (out, polled)
    }

    /// RED (r1007 devnet gf-p1-k1000-1, 2026-11-10, RC-1c). With execution moved
    /// to the drain task, the P2P message loop still stopped for 60 s on three
    /// nodes the moment the drain began a 425-block reorg after a partition heal,
    /// and the watchdog exited them mid-reorg. The drain's apply loops have no
    /// await between blocks, so a long drain holds its runtime worker for the
    /// whole run (at ~1.2 s per block, minutes), and a task waiting on that
    /// worker (tokio's LIFO slot is not stolen) does not run. The drain must give
    /// the runtime a turn after every block it applies.
    #[tokio::test(flavor = "current_thread")]
    async fn the_forward_drain_yields_between_blocks() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let c = chain(6);
        for b in &c {
            persist(&storage, b);
        }
        let (applied, polled) = polls_of_another_task_during(app.drive_drain()).await;
        assert_eq!(applied, 6, "fixture: the drain applies the whole chain");
        assert!(
            polled >= 5,
            "another task ran {polled} time(s) while the drain applied 6 blocks: the drain \
             holds the runtime for its whole run"
        );
    }

    /// RED (RC-1c), the reorg half: re-applying the winning branch also yields
    /// after every block.
    #[tokio::test(flavor = "current_thread")]
    async fn a_reorg_yields_between_reapplied_blocks() {
        let (exec, storage, _dir) = fresh();
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let (_a1, _a2, _b2, b3) = setup_fork(&app, &storage).await; // tip = a2 @ 2
        app.fork_choice = Some(fork_choice_returning(b3.header.block_hash));
        let (_, polled) = polls_of_another_task_during(app.drive_drain()).await;
        assert_eq!(
            app.applied_tip().await.hash,
            b3.header.block_hash,
            "fixture: the drain reorgs to the heavier branch"
        );
        assert!(
            polled >= 2,
            "another task ran {polled} time(s) while the reorg re-applied 2 blocks"
        );
    }

    /// Re-delivering a block whose whole chain is already persisted drains it in a
    /// single call (all intermediates present) — the "top arrives last" case.
    #[tokio::test]
    async fn drains_full_chain_when_top_arrives_with_all_intermediates_present() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let c = chain(3);
        for b in &c {
            persist(&storage, b);
        }
        // Deliver only the tip; the drain walks genesis→b1→b2→b3 in one shot.
        assert!(matches!(
            app.apply_received(&c[2]).await,
            ApplyOutcome::Applied { .. }
        ));
        assert_eq!(app.applied_tip().await.height, 3);
    }

    /// Cumulative reward-only state roots for heights 1..=n (mirrors `chain`).
    pub(crate) fn roots(n: u64) -> Vec<Hash> {
        chain(n).iter().map(|b| b.state_root).collect()
    }

    /// Apply the A-branch [a1, a2] so the applied tip is a2 @ height 2, then
    /// persist a competing B-branch [b2, b3] that forks at a1. Returns everything
    /// the reorg tests need. b2/b3 are persisted but NOT applied (a fork above a1).
    pub(crate) async fn setup_fork(
        app: &CanonicalApplicator,
        storage: &StorageManager,
    ) -> (Block, Block, Block, Block) {
        let r = roots(3);
        let a1 = mk_block(1, Hash::default(), r[0]);
        let a2 = mk_block(2, a1.header.block_hash, r[1]);
        let b2 = mk_block_b(2, a1.header.block_hash, r[1]); // same state as a2, different hash
        let b3 = mk_block_b(3, b2.header.block_hash, r[2]);

        // Apply the A branch in order (b2 not yet persisted, so no fork blocks it).
        persist(storage, &a1);
        assert!(matches!(
            app.apply_received(&a1).await,
            ApplyOutcome::Applied { .. }
        ));
        persist(storage, &a2);
        assert!(matches!(
            app.apply_received(&a2).await,
            ApplyOutcome::Applied { .. }
        ));
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: a2.header.block_hash,
                height: 2
            }
        );

        // Now the heavier B branch arrives (persisted, but forks above the tip).
        persist(storage, &b2);
        persist(storage, &b3);
        (a1, a2, b2, b3)
    }

    #[tokio::test]
    async fn reorg_reverts_to_fork_point_and_reapplies_winning_branch() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let (a1, _a2, b2, b3) = setup_fork(&app, &storage).await;
        let (v, t) = reward_for(&b3);

        let lock = app.advance_lock();
        let mut state = lock.lock().await;
        match app.reorg_to(&mut state, b3.header.block_hash).await {
            ReorgOutcome::Reorged {
                new_tip,
                height,
                reverted,
                applied,
            } => {
                assert_eq!(new_tip, b3.header.block_hash);
                assert_eq!(height, 3);
                assert_eq!(reverted, 1, "a2 rolled off");
                assert_eq!(applied, 2, "b2 + b3 applied");
            }
            other => panic!("expected Reorged, got {other:?}"),
        }

        // Tip is on the B branch; state = 3 blocks of reward; fork point retained.
        assert_eq!(
            state.tip,
            AppliedTip {
                hash: b3.header.block_hash,
                height: 3
            }
        );
        assert_eq!(
            state.snapshots.get(&2).map(|(h, _)| *h),
            Some(b2.header.block_hash),
            "height-2 snapshot now belongs to the B branch"
        );
        assert_eq!(
            state.snapshots.get(&1).map(|(h, _)| *h),
            Some(a1.header.block_hash),
            "fork point retained"
        );
        drop(state);
        // r1007 S3-3b: block 1 accepts no rewarded block (its parent is the zero hash), so CB earns R(h) from block 2 on.
        assert_eq!(exec.get_balance(&Address(CB)), v * U256::from(2u64));
        assert_eq!(
            exec.get_balance(&Address(TREASURY_ADDR)),
            t * U256::from(3u64)
        );
        assert_eq!(
            storage.blocks.get_applied_tip().expect("tip"),
            Some((b3.header.block_hash, 3))
        );
    }

    /// `citrate_executedHead` (citrate-api) reads the tip this applicator
    /// persists: it follows apply and reorg, matches the block eth_getLogs'
    /// resolver ends at, and stays below the stored-header height while a
    /// persisted fork sits above the tip.
    #[tokio::test]
    async fn executed_head_rpc_follows_apply_and_reorg() {
        use citrate_api::canonical_logs::{executed_head, executed_head_json, ExecutedChainIndex};
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec, storage.clone());
        let hex_of = |h: &Hash| format!("0x{}", hex::encode(h.as_bytes()));

        let (_a1, a2, _b2, b3) = setup_fork(&app, &storage).await;
        let a2h = a2.header.block_hash;
        assert_eq!(executed_head(&storage), Ok((a2h, 2)));
        assert_eq!(
            executed_head_json(&storage).expect("head"),
            serde_json::json!({"number": "0x2", "hash": hex_of(&a2h)})
        );
        assert_eq!(
            storage.blocks.get_latest_height().expect("latest"),
            3,
            "b3 is stored above the applied tip (eth_blockNumber reports 3)"
        );
        // This fixture stores no genesis block (a1's parent is the zero hash),
        // so the executed chain is resolved from height 1.
        let idx = ExecutedChainIndex::new();
        assert_eq!(
            idx.executed_hashes(&storage, 1, u64::MAX)
                .expect("executed")
                .last(),
            Some(&(2, a2h))
        );

        let lock = app.advance_lock();
        let mut state = lock.lock().await;
        assert!(matches!(
            app.reorg_to(&mut state, b3.header.block_hash).await,
            ReorgOutcome::Reorged { .. }
        ));
        drop(state);
        let b3h = b3.header.block_hash;
        assert_eq!(executed_head(&storage), Ok((b3h, 3)));
        assert_eq!(
            executed_head_json(&storage).expect("head"),
            serde_json::json!({"number": "0x3", "hash": hex_of(&b3h)})
        );
        assert_eq!(
            idx.executed_hashes(&storage, 1, u64::MAX)
                .expect("executed")
                .last(),
            Some(&(3, b3h))
        );
    }

    #[tokio::test]
    async fn reorg_aborts_on_bad_block_and_restores_pre_reorg_state() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let (_a1, a2, b2, _b3) = setup_fork(&app, &storage).await;
        let (v, t) = reward_for(&a2);

        // A B-branch tip claiming a bogus state root (b2 is valid; b3_bad is not).
        let b3_bad = mk_block_b(3, b2.header.block_hash, Hash::new([0xFF; 32]));
        persist(&storage, &b3_bad);

        let lock = app.advance_lock();
        let mut state = lock.lock().await;
        match app.reorg_to(&mut state, b3_bad.header.block_hash).await {
            ReorgOutcome::Rejected(_) => {}
            other => panic!("expected Rejected, got {other:?}"),
        }

        // I3: pre-reorg state + tip fully restored (still a2 @ 2, 2 blocks reward).
        assert_eq!(
            state.tip,
            AppliedTip {
                hash: a2.header.block_hash,
                height: 2
            }
        );
        assert_eq!(
            state.snapshots.get(&2).map(|(h, _)| *h),
            Some(a2.header.block_hash),
            "height-2 snapshot still the A branch"
        );
        drop(state);
        // r1007 S3-3b: block 1 accepts no rewarded block (its parent is the zero hash), so CB earns R(h) from block 2 on.
        assert_eq!(exec.get_balance(&Address(CB)), v);
        assert_eq!(
            exec.get_balance(&Address(TREASURY_ADDR)),
            t * U256::from(2u64)
        );
        assert_eq!(
            storage.blocks.get_applied_tip().expect("tip"),
            Some((a2.header.block_hash, 2)),
            "persisted pointer never moved"
        );
    }

    #[tokio::test]
    async fn reorg_refused_below_finalized_floor() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let (_a1, a2, _b2, b3) = setup_fork(&app, &storage).await;

        // Finalize height 2: the fork point (a1 @ 1) is now below finality.
        app.finalized_height_handle().store(2, Ordering::SeqCst);

        let lock = app.advance_lock();
        let mut state = lock.lock().await;
        match app.reorg_to(&mut state, b3.header.block_hash).await {
            ReorgOutcome::Rejected(why) => assert!(why.contains("finalized"), "got: {why}"),
            other => panic!("expected Rejected (finality), got {other:?}"),
        }
        // I4: applied tip unchanged (never reverted past finality).
        assert_eq!(
            state.tip,
            AppliedTip {
                hash: a2.header.block_hash,
                height: 2
            }
        );
    }

    #[tokio::test]
    async fn reorg_to_current_tip_is_noop() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let (_a1, a2, _b2, _b3) = setup_fork(&app, &storage).await;
        let lock = app.advance_lock();
        let mut state = lock.lock().await;
        assert!(matches!(
            app.reorg_to(&mut state, a2.header.block_hash).await,
            ReorgOutcome::NoChange
        ));
    }

    /// SRP-S3c regression: `reorg_to` an ANCESTOR of the current tip (an already-applied
    /// earlier block) is a BACKWARDS reorg — it must be declined (NoChange) and MUST NOT
    /// revert committed state. Without the guard, `select_tip` transiently returning an
    /// applied ancestor after a miner restart made `reorg_to` `state_restore` the executor
    /// back to that block, freezing the producer's sealed state root and wedging the fleet.
    #[tokio::test]
    async fn reorg_to_applied_ancestor_is_declined_and_state_preserved() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        // tip advances to a2 (height 2); a1 (height 1) is an already-applied ancestor.
        let (a1, a2, _b2, _b3) = setup_fork(&app, &storage).await;
        let (v, t) = reward_for(&a2);

        // Balances + tip reflect TWO applied blocks before the (backwards) reorg attempt.
        let bal_cb_before = exec.get_balance(&Address(CB));
        let bal_tr_before = exec.get_balance(&Address(TREASURY_ADDR));
        assert_eq!(
            // r1007 S3-3b: a1 accepts nothing rewarded, a2 accepts a1.
            bal_cb_before,
            v,
            "two blocks: one validator reward"
        );
        assert_eq!(
            bal_tr_before,
            t * U256::from(2u64),
            "two blocks of treasury reward"
        );

        let lock = app.advance_lock();
        let mut state = lock.lock().await;
        // Reorg to a1 — an ancestor of the current tip a2. Must be declined.
        assert!(
            matches!(
                app.reorg_to(&mut state, a1.header.block_hash).await,
                ReorgOutcome::NoChange
            ),
            "reorg to an applied ancestor must be a NoChange (never a backwards revert)"
        );
        // Tip and committed state are UNCHANGED — no state_restore to a1 happened.
        assert_eq!(
            state.tip,
            AppliedTip {
                hash: a2.header.block_hash,
                height: 2
            }
        );
        drop(state);
        assert_eq!(
            exec.get_balance(&Address(CB)),
            bal_cb_before,
            "state must NOT revert to a1"
        );
        assert_eq!(
            exec.get_balance(&Address(TREASURY_ADDR)),
            bal_tr_before,
            "state must NOT revert to a1"
        );
    }

    /// A fork-choice hook that always returns a fixed tip (a stand-in for
    /// GhostDAG's `select_tip` so the trigger path is testable in isolation).
    fn fork_choice_returning(hash: Hash) -> ForkChoice {
        Arc::new(move || Box::pin(async move { Some(hash) }))
    }

    /// Fork-choice weights (blue scores) for the named blocks; any other block
    /// falls back to its stored header's score.
    fn weights(of: &[(Hash, u64)]) -> ForkWeight {
        let map: std::collections::HashMap<Hash, u64> = of.iter().copied().collect();
        Arc::new(move |h| {
            let w = map.get(&h).copied();
            Box::pin(async move { w })
        })
    }

    /// STEP 3 UNBLOCK: prove the fork-above-tip wedge (a drain stalled at a fork
    /// with ≥2 selected-parent children) is drained by the step-4 fork-choice
    /// trigger inside `apply_received` — the resolution step 3 deferred.
    #[tokio::test]
    async fn fork_choice_reorg_drains_fork_above_tip_wedge() {
        let (exec, storage, _dir) = fresh();
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let r = roots(3);
        let a1 = mk_block(1, Hash::default(), r[0]);
        let a2 = mk_block(2, a1.header.block_hash, r[1]);
        let b2 = mk_block_b(2, a1.header.block_hash, r[1]);
        let b3 = mk_block_b(3, b2.header.block_hash, r[2]);

        // Apply only a1; the tip is a1 @ 1.
        persist(&storage, &a1);
        assert!(matches!(
            app.apply_received(&a1).await,
            ApplyOutcome::Applied { .. }
        ));

        // Both branches now present → the drain stalls at a1's fork (2 children).
        persist(&storage, &a2);
        persist(&storage, &b2);
        persist(&storage, &b3);

        // Without fork choice, the wedge is real: a2 can't be drained, tip stuck.
        assert!(matches!(
            app.apply_received(&a2).await,
            ApplyOutcome::Deferred
        ));
        assert_eq!(app.applied_tip().await.height, 1, "wedged at the fork");

        // Attach fork choice selecting the heavier B tip; the trigger now reverts
        // the (no-op) fork point and re-applies the winning branch to b3.
        app.fork_choice = Some(fork_choice_returning(b3.header.block_hash));
        assert!(matches!(
            app.apply_received(&b3).await,
            ApplyOutcome::Applied { .. }
        ));
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: b3.header.block_hash,
                height: 3
            },
            "fork choice drained the wedge onto the winning branch"
        );
    }

    /// The fork-choice trigger also performs a true branch switch: applied tip on
    /// the A branch, fork choice selects the heavier B branch → reorg.
    #[tokio::test]
    async fn fork_choice_trigger_switches_to_heavier_branch() {
        let (exec, storage, _dir) = fresh();
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let (_a1, _a2, _b2, b3) = setup_fork(&app, &storage).await; // tip = a2 @ 2
        app.fork_choice = Some(fork_choice_returning(b3.header.block_hash));

        // Any received block re-drives fork choice; deliver b3.
        app.apply_received(&b3).await;
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: b3.header.block_hash,
                height: 3
            }
        );
    }

    /// F3: an equal-height competing sibling must still consult fork choice
    /// (pre-fix `height <= tip.height` short-circuited to AlreadyApplied and
    /// never reorged to a heavier equal-height branch).
    #[tokio::test]
    async fn equal_height_sibling_triggers_fork_choice_reorg() {
        let (exec, storage, _dir) = fresh();
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let (_a1, _a2, b2, b3) = setup_fork(&app, &storage).await; // tip = a2 @ 2
                                                                   // b2 is an equal-height (2) sibling of the applied tip a2.
        app.fork_choice = Some(fork_choice_returning(b3.header.block_hash));
        // Delivering the equal-height sibling must NOT be dismissed as
        // AlreadyApplied — it drives fork choice, which reorgs to the heavier B.
        assert!(!matches!(
            app.apply_received(&b2).await,
            ApplyOutcome::AlreadyApplied
        ));
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: b3.header.block_hash,
                height: 3
            },
            "equal-height sibling drove the reorg to the heavier branch"
        );
    }

    /// Captured tracing output for one test (thread-local subscriber).
    #[derive(Clone, Default)]
    struct ReorgLogBuf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for ReorgLogBuf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log buffer").extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ReorgLogBuf {
        type Writer = ReorgLogBuf;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// REORG-LOG-066: through the real `reorg_to`, a depth-1 same-height swap
    /// (a2 -> b2) logs its REORG line at DEBUG, and swapping back to the tip it
    /// left (b2 -> a2) logs WARN as a return. Trading places again (a2 -> b2)
    /// is a second return at that height and drops back to DEBUG. Every reorg
    /// still commits exactly as before (reverted 1, applied 1, tip and durable
    /// tip follow).
    #[tokio::test]
    async fn reorg_line_level_follows_the_swap_shape() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let (_a1, a2, b2, _b3) = setup_fork(&app, &storage).await; // tip = a2 @ 2
        let logs = ReorgLogBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let lock = app.advance_lock();
        let mut state = lock.lock().await;
        for (target, what) in [
            (b2.header.block_hash, "a2 -> b2"),
            (a2.header.block_hash, "b2 -> a2"),
            (b2.header.block_hash, "a2 -> b2 again"),
        ] {
            match app.reorg_to(&mut state, target).await {
                ReorgOutcome::Reorged {
                    new_tip,
                    height,
                    reverted,
                    applied,
                } => {
                    assert_eq!(
                        (new_tip, height, reverted, applied),
                        (target, 2, 1, 1),
                        "{what}"
                    );
                }
                other => panic!("{what}: expected Reorged, got {other:?}"),
            }
            assert_eq!(
                state.tip,
                AppliedTip {
                    hash: target,
                    height: 2
                },
                "{what}"
            );
        }
        drop(state);
        assert_eq!(
            storage.blocks.get_applied_tip().expect("tip"),
            Some((b2.header.block_hash, 2))
        );

        let text = String::from_utf8_lossy(&logs.0.lock().expect("log buffer")).into_owned();
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("execute-on-receive: REORG"))
            .collect();
        assert_eq!(lines.len(), 3, "one REORG line per swap:\n{text}");
        let swap = lines.first().expect("swap line");
        let back = lines.get(1).expect("return line");
        assert!(
            swap.contains("DEBUG"),
            "depth-1 same-height swap is DEBUG: {swap}"
        );
        assert!(
            back.contains("WARN") && back.contains("returned to a tip this node left earlier"),
            "a return to a left tip is WARN: {back}"
        );
        let again = lines.get(2).expect("second return line");
        assert!(
            again.contains("DEBUG"),
            "a second return at the same height is DEBUG: {again}"
        );
    }

    // ---------------------------------------------------------------------
    // DEEP-SYNC WEDGE (handoffs/NODE_SYNC_INVESTIGATION) — phase-0 repro.
    //
    // Symptom: a follower cold-syncing the deep chain freezes its APPLIED tip
    // at a node-specific height (9275 / 10139 / 10974 / 14468 observed) while
    // its STORED height keeps climbing, and re-imports the same ~32-block
    // range every 2s forever.
    //
    // Every fork test above drives fork choice through `fork_choice_returning`
    // — a hardcoded stub that always names the right winner. Production wires
    // the REAL `GhostDag::select_tip`, whose answer is only as good as the
    // in-memory DAG store behind it. These two tests use the real GhostDAG and
    // pin the mechanism the stub hides.
    // ---------------------------------------------------------------------

    /// Like [`mk_block_vrf`] but with an explicit blue score (and the canonical
    /// derived work), so the block passes `validate_block_consistency`'s
    /// score/work band — which the DAG-admission path enforces and the
    /// applicator-only tests above never exercise.
    fn mk_block_scored(
        height: u64,
        parent: Hash,
        state_root: Hash,
        blue_score: u64,
        vrf: [u8; 32],
    ) -> Block {
        let b = BlockBuilder::new()
            .version(2)
            .height(height)
            .parent(parent)
            .coinbase(CB)
            // r1007 G9: one slot per height (a timestamp shared with the parent is invalid).
            .timestamp(1000 + height)
            .vrf_reveal(VrfProof {
                proof: vec![],
                output: Hash::new(vrf),
            })
            .transactions(vec![])
            .state_root(state_root)
            .blue_score(blue_score)
            .blue_work(citrate_consensus::types::blue_work_for_score(blue_score))
            .build_unhashed();
        finish_fixture(b)
    }

    /// A block that reached the CHAIN store without a matching
    /// `DagStore::store_block` is invisible to `validate_block_consistency`, so
    /// EVERY descendant is rejected `MissingParent` — permanently.
    ///
    /// The hole is unrepairable because both admission paths in `main.rs` skip
    /// a block that is already in the chain store *without consulting the DAG
    /// store*: the sync fixpoint `continue`s (`main.rs:2253`) and gossip gates
    /// on `if !have` (`main.rs:2114`). Re-delivery therefore never reaches
    /// `store_block`, and no reconciliation path exists anywhere in the tree.
    #[tokio::test]
    async fn dag_hole_makes_every_descendant_permanently_inadmissible() {
        use citrate_consensus::dag_store::DagStore;
        use citrate_consensus::ghostdag::GhostDagError;
        use citrate_consensus::types::GhostDagParams;

        let (_exec, storage, _dir) = fresh();
        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = GhostDag::new(GhostDagParams::default(), dag.clone());

        let r = roots(3);
        // SECREM-A001 RC-8: the chain root is the real height-0 genesis
        // (`is_configured_genesis()` holds); descendants carry real parents.
        let g = mk_block(0, Hash::default(), r[0]);
        let b2 = mk_block_scored(1, g.header.block_hash, r[1], 1, VRF_OUT);
        let b3 = mk_block_scored(2, b2.header.block_hash, r[2], 2, VRF_OUT);

        // Healthy state: the root is in BOTH stores.
        dag.store_block(g.clone()).await.expect("root into DAG");
        ghostdag.add_block(&g).await.expect("root admitted");
        persist(&storage, &g);

        // THE HOLE: b2 reaches the chain store but never the DAG store. This is
        // the state `producer.rs` can leave behind — it writes the chain store
        // at :1038 (`put_block`) and the DAG store only at :1118
        // (`store_block`), with several `?`-propagating fallible steps between
        // them, so any error in that window persists the block and returns.
        persist(&storage, &b2);
        assert!(
            storage
                .blocks
                .has_block(&b2.header.block_hash)
                .expect("chain has_block"),
            "b2 is in the chain store"
        );
        assert!(
            !dag.has_block(&b2.header.block_hash).await,
            "b2 is absent from the DAG store — the hole"
        );

        // Consequence 1: the child is inadmissible, naming b2 as the missing
        // parent — the exact error the live wedge defers on.
        match ghostdag.validate_block_consistency(&b3).await {
            Err(GhostDagError::MissingParent(h)) => {
                assert_eq!(h, b2.header.block_hash, "missing parent is the hole");
            }
            other => panic!("expected MissingParent(b2), got {other:?}"),
        }

        // Consequence 2: re-delivering b2 cannot repair it. Both admission
        // paths evaluate exactly this predicate and skip on true, so
        // `store_block` is never reached no matter how many times b2 arrives.
        assert!(
            storage
                .blocks
                .has_block(&b2.header.block_hash)
                .expect("chain has_block"),
            "the chain-store guard is TRUE, so re-delivery is skipped forever"
        );

        // Consequence 3: the hole IS repairable — the missing step is precisely
        // the one the guard skips. Performing it admits the child immediately.
        dag.store_block(b2.clone()).await.expect("repair: into DAG");
        ghostdag.add_block(&b2).await.expect("repair: admit");
        ghostdag
            .validate_block_consistency(&b3)
            .await
            .expect("child is admissible once the hole is filled");
    }

    /// Applied tip FROZEN while the stored height climbs — the live symptom,
    /// reproduced deterministically with the real GhostDAG as fork choice.
    ///
    /// Two siblings above the applied tip make `next_persisted_extension`
    /// return `Err(())`, so `drain_forward` breaks and defers to fork choice.
    /// But if those siblings are chain-present / DAG-absent, `select_tip` only
    /// ever sees the current tip, returns it, and `drive_drain` is a no-op —
    /// so the tip never advances again, on any tick, forever.
    #[tokio::test]
    async fn fork_above_tip_wedges_forever_when_siblings_are_absent_from_the_dag() {
        use citrate_consensus::dag_store::DagStore;
        use citrate_consensus::types::GhostDagParams;

        let (exec, storage, _dir) = fresh();
        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
        let genesis = mk_block(0, Hash::default(), exec.calculate_state_root());
        seed_genesis(&storage, &dag, &ghostdag, &genesis).await;
        let app =
            CanonicalApplicator::new(exec, storage.clone()).with_fork_choice(ghostdag.clone());

        let r = roots(2);
        // Two competing children of the real genesis at height 1: same
        // (reward-only) state
        // root, different VRF → different hashes. Exactly the sibling pair a
        // follower downloads when a serve response carries an anchor-height
        // group, or when two producers published at the same height.
        let a2 = mk_block_scored(1, genesis.header.block_hash, r[0], 1, VRF_OUT);
        let b2 = mk_block_scored(1, genesis.header.block_hash, r[0], 1, [0x5B; 32]);
        assert_ne!(a2.header.block_hash, b2.header.block_hash);

        // Genesis is already the applied tip, as it is after production
        // startup. The applicator must receive only post-genesis blocks.
        assert_eq!(app.applied_tip().await.height, 0);

        // Both siblings reach the CHAIN store; neither reaches the DAG store.
        persist(&storage, &a2);
        persist(&storage, &b2);
        assert_eq!(
            storage.blocks.get_latest_height().expect("latest"),
            1,
            "stored height climbed"
        );

        // The drain hits the fork and breaks; fork choice can only see a1, so
        // it names the current tip and the reorg is a no-op. Ticking the timer
        // repeatedly — which is all the live node does — never heals it.
        for tick in 0..5 {
            assert_eq!(
                app.drive_drain().await,
                0,
                "tick {tick}: nothing drains across the fork"
            );
            assert_eq!(
                app.applied_tip().await.height,
                0,
                "tick {tick}: APPLIED TIP FROZEN while the stored height is 2"
            );
        }
        assert_eq!(
            ghostdag.select_tip().await.expect("select_tip"),
            genesis.header.block_hash,
            "fork choice cannot see either sibling, so it re-names the frozen tip"
        );

        // Contrast — the same fork resolves the instant the DAG can see the
        // siblings. Nothing else about the scenario changes, which localizes
        // the wedge to the missing DAG admission, not to the fork itself.
        for sib in [&a2, &b2] {
            dag.store_block(sib.clone())
                .await
                .expect("sibling into DAG");
            ghostdag.add_block(sib).await.expect("sibling admitted");
        }
        app.drive_drain().await;
        let tip = app.applied_tip().await;
        assert_eq!(tip.height, 1, "fork choice drained the wedge");
        assert!(
            tip.hash == a2.header.block_hash || tip.hash == b2.header.block_hash,
            "tip settled on one of the two siblings"
        );
    }

    /// CONTROL for the two tests above: a DAG hole ALONE does not freeze the
    /// applied tip. `drain_forward` walks the CHAIN store's parent→children
    /// index, which knows nothing about the DAG store — so a single
    /// chain-present / DAG-absent child still applies normally.
    ///
    /// This is what separates the two failure modes: the DAG hole makes
    /// *descendants inadmissible* (they never get stored, so the stored height
    /// would stall too), whereas the live symptom is a frozen applied tip with
    /// a CLIMBING stored height. Only the fork-plus-hole combination produces
    /// that, so a fix that merely re-admits DAG holes would not clear the
    /// wedge on its own.
    #[tokio::test]
    async fn single_dag_hole_alone_does_not_freeze_the_applied_tip() {
        use citrate_consensus::dag_store::DagStore;
        use citrate_consensus::types::GhostDagParams;

        let (exec, storage, _dir) = fresh();
        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
        let genesis = mk_block(0, Hash::default(), exec.calculate_state_root());
        seed_genesis(&storage, &dag, &ghostdag, &genesis).await;
        let app =
            CanonicalApplicator::new(exec, storage.clone()).with_fork_choice(ghostdag.clone());

        let r = roots(2);
        let a2 = mk_block_scored(1, genesis.header.block_hash, r[0], 1, VRF_OUT);

        // ONE child, chain-present but DAG-absent — the same hole as above.
        persist(&storage, &a2);
        assert!(!dag.has_block(&a2.header.block_hash).await);

        assert_eq!(app.drive_drain().await, 1, "the lone child still drains");
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: a2.header.block_hash,
                height: 1
            },
            "a DAG hole by itself does NOT freeze the applied tip"
        );
    }

    /// SAME-HEIGHT-SIBLING WEDGE + RECOVERY (2026-08-06; chain 40204 halted at
    /// 90,998 then 91,109). A node RESTARTED onto the LOSING sibling can never
    /// converge on its own: `new` seeds the reorg ring with ONLY the tip snapshot,
    /// so `reorg_to(winner)` walks the winning branch to the fork point (the tip's
    /// PARENT) and finds no snapshot to revert to — rejected on every `drive_drain`
    /// tick. `recover_to_head` rebuilds deterministically from the node's own stored
    /// blocks (reset to genesis, re-apply the canonical chain forward, repopulating
    /// the ring) and lands on the fork-choice winner.
    /// Two equal-score siblings at height 1 off genesis; the node applied the
    /// one with the LARGER hash (the tie-break loser) and restarted (ring =
    /// tip only). Returns (genesis state, genesis, winner, loser, app) with
    /// fork choice naming the winner. Headers claim score 1 (`mk_block_scored`),
    /// the relation score GhostDAG recomputes is 2 (genesis 1 + 1).
    async fn restarted_on_tie_loser(
        exec: &Arc<Executor>,
        storage: &Arc<StorageManager>,
    ) -> (StateSnapshot, Block, Block, Block) {
        let genesis_state = exec.state_snapshot();
        let genesis = mk_block(0, Hash::default(), exec.calculate_state_root());
        persist(storage, &genesis);
        let r = roots(1);
        let s_a = mk_block_scored(1, genesis.header.block_hash, r[0], 1, VRF_OUT);
        let s_b = mk_block_scored(1, genesis.header.block_hash, r[0], 1, [0x5B; 32]);
        let (winner, loser) = if citrate_consensus::types::ForkChoiceKey::of_header(&s_a.header)
            > citrate_consensus::types::ForkChoiceKey::of_header(&s_b.header)
        {
            // r1007 G8: the winner is the larger ForkChoiceKey (was: the smaller hash).
            (s_a, s_b)
        } else {
            (s_b, s_a)
        };
        let app1 = CanonicalApplicator::new(exec.clone(), storage.clone());
        persist(storage, &loser);
        assert!(matches!(
            app1.apply_received(&loser).await,
            ApplyOutcome::Applied { .. }
        ));
        persist(storage, &winner);
        (genesis_state, genesis, winner, loser)
    }

    /// DGX P1 at 14afe643: fork choice scores the rival (relation score 2) but
    /// not the applied tip, whose stored header claims 1. Comparing the
    /// rival's relation score with the tip's header score let an
    /// equal-weight sibling pass "strictly heavier". An applied tip fork
    /// choice cannot score must refuse.
    #[tokio::test]
    async fn automatic_rebuild_refuses_when_the_tip_is_unscored() {
        let (exec, storage, _dir) = fresh();
        let (gs, genesis, winner, loser) = restarted_on_tie_loser(&exec, &storage).await;
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        app.fork_choice = Some(fork_choice_returning(winner.header.block_hash));
        app.fork_weight = Some(weights(&[(winner.header.block_hash, 2)]));
        let rebuilt = app
            .recover_automatic(gs, genesis.header.block_hash, winner.header.block_hash)
            .await
            .expect("recovery");
        assert!(
            !rebuilt,
            "rebuilt against an applied tip fork choice did not score"
        );
        assert_eq!(app.applied_tip().await.hash, loser.header.block_hash);
    }

    /// The mirror: the applied tip is scored, the rival is not. Refused.
    #[tokio::test]
    async fn automatic_rebuild_refuses_when_the_rival_is_unscored() {
        let (exec, storage, _dir) = fresh();
        let (gs, genesis, winner, loser) = restarted_on_tie_loser(&exec, &storage).await;
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        app.fork_choice = Some(fork_choice_returning(winner.header.block_hash));
        app.fork_weight = Some(weights(&[(loser.header.block_hash, 1)]));
        let rebuilt = app
            .recover_automatic(gs, genesis.header.block_hash, winner.header.block_hash)
            .await
            .expect("recovery");
        assert!(!rebuilt, "rebuilt toward a head fork choice did not score");
        assert_eq!(app.applied_tip().await.hash, loser.header.block_hash);
    }

    /// Like with like, on real GhostDAG: the rival is registered (relation
    /// score 2), the applied tip is in the DAG store but not in `relations`
    /// (a restart registers tips only). The tip must be scored the way fork
    /// choice scores the rival (recomputed: 2), so the equal-weight rival is
    /// refused.
    #[tokio::test]
    async fn automatic_rebuild_scores_an_unregistered_tip_like_fork_choice() {
        use citrate_consensus::dag_store::DagStore;
        use citrate_consensus::types::GhostDagParams;
        let (exec, storage, _dir) = fresh();
        let (gs, genesis, winner, loser) = restarted_on_tie_loser(&exec, &storage).await;
        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
        dag.store_block(genesis.clone()).await.expect("genesis");
        ghostdag.add_block(&genesis).await.expect("genesis");
        dag.store_block(loser.clone())
            .await
            .expect("loser into DAG");
        dag.store_block(winner.clone())
            .await
            .expect("winner into DAG");
        ghostdag
            .add_block(&winner)
            .await
            .expect("winner registered");
        assert_eq!(
            ghostdag.select_tip().await.expect("tip"),
            winner.header.block_hash
        );
        assert!(ghostdag
            .get_blue_score(&loser.header.block_hash)
            .await
            .is_err());
        let app = CanonicalApplicator::new(exec.clone(), storage.clone())
            .with_fork_choice(ghostdag.clone());
        let rebuilt = app
            .recover_automatic(gs, genesis.header.block_hash, winner.header.block_hash)
            .await
            .expect("recovery");
        assert!(!rebuilt, "an equal-weight rival was rebuilt onto");
        assert_eq!(app.applied_tip().await.hash, loser.header.block_hash);
    }

    /// RC-10 (devnet fin-r2-k0-1 p1, 2026-11-10; also gf2's R3 roll and an O3 run): the startup
    /// recovery loop (main.rs, `recover_automatic`) polls fork choice's head. GhostDAG admits a
    /// block, so fork choice can select it, before its header reaches the block store; in that
    /// window the head's own header is not stored. `rebuild_target` then reads the head itself as a
    /// missing ancestor and the node logs `canonical recovery: NOT rebuilding from genesis toward
    /// <head> ... the head's ancestry is missing block <head>`, which g4-counters counts, although
    /// nothing is missing: the head arrives a moment later and descends from the applied tip (p1
    /// was 39 headers behind). A head that is not stored yet is "not known yet", never a refusal:
    /// no refusal is recorded or logged, the attempt returns Ok(false) and the loop polls again.
    #[tokio::test]
    async fn startup_recovery_does_not_refuse_a_head_whose_header_is_not_stored_yet() {
        use citrate_consensus::dag_store::DagStore;
        use citrate_consensus::types::GhostDagParams;
        let (exec, storage, _dir) = fresh();
        let (gs, genesis, _winner, loser) = restarted_on_tie_loser(&exec, &storage).await;
        // Fork choice (GhostDAG) holds genesis, the applied tip and the head; the block store
        // holds the head's ancestry but not the head itself (admitted to the DAG a moment
        // before it is persisted).
        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
        let r = roots(2);
        let head = mk_block_scored(2, loser.header.block_hash, r[1], 2, VRF_OUT);
        for b in [&genesis, &loser, &head] {
            dag.store_block(b.clone()).await.expect("into the DAG");
            ghostdag.add_block(b).await.expect("registered");
        }
        assert_eq!(
            ghostdag.select_tip().await.expect("tip"),
            head.header.block_hash,
            "fixture: fork choice's head"
        );
        assert!(
            storage
                .blocks
                .get_header(&head.header.block_hash)
                .expect("read")
                .is_none(),
            "fixture: the head is not stored"
        );
        let app = CanonicalApplicator::new(exec.clone(), storage.clone())
            .with_fork_choice(ghostdag.clone());
        let rebuilt = app
            .recover_automatic(gs, genesis.header.block_hash, head.header.block_hash)
            .await
            .expect("recovery");
        assert!(!rebuilt, "rebuilt toward a head that is not stored");
        assert_eq!(
            app.applied_tip().await.hash,
            loser.header.block_hash,
            "the applied tip moved"
        );
        assert_eq!(
            *app.refused_rebuild_head.lock(),
            None,
            "a head whose header is not stored yet was logged as a refused rebuild (NOT rebuilding)"
        );
    }

    /// RC-10 (3): the head is stored but an ancestor deeper in is not. That is a
    /// genuinely missing ancestor, and the rebuild is still refused (and the
    /// refusal recorded), as before the RC-10 fix.
    #[tokio::test]
    async fn startup_recovery_still_refuses_a_head_whose_deeper_ancestor_is_missing() {
        let (exec, storage, _dir) = fresh();
        let (gs, genesis, _winner, loser) = restarted_on_tie_loser(&exec, &storage).await;
        let r = roots(2);
        // A branch off genesis: x1 is never stored, x2 (the head) is.
        let x1 = mk_block_scored(1, genesis.header.block_hash, r[0], 1, [0x6C; 32]);
        let x2 = mk_block_scored(2, x1.header.block_hash, r[1], 2, [0x6D; 32]);
        persist(&storage, &x2);
        assert!(
            storage
                .blocks
                .get_header(&x1.header.block_hash)
                .expect("read")
                .is_none(),
            "fixture: the head's parent is not stored"
        );
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        app.fork_choice = Some(fork_choice_returning(x2.header.block_hash));
        app.fork_weight = Some(weights(&[
            (x2.header.block_hash, 2),
            (loser.header.block_hash, 1),
        ]));
        let rebuilt = app
            .recover_automatic(gs, genesis.header.block_hash, x2.header.block_hash)
            .await
            .expect("recovery");
        assert!(!rebuilt, "rebuilt over a missing ancestor");
        assert_eq!(app.applied_tip().await.hash, loser.header.block_hash);
        assert_eq!(
            *app.refused_rebuild_head.lock(),
            Some(x2.header.block_hash),
            "a missing ancestor below the head is still a recorded refusal"
        );
        assert!(matches!(
            app.rebuild_target(
                &*app.lock.lock().await,
                x2.header.block_hash,
                genesis.header.block_hash
            )
            .await,
            Err(RebuildRefusal::MissingAncestor { missing }) if missing == x1.header.block_hash
        ));
    }

    /// rvHH: a restarted tie-loser whose applied tip is STORED in the DAG but
    /// not registered in GhostDAG `relations` (a restart registers tips only)
    /// refuses the rebuild at equal weight, and rebuilds once the winner gains
    /// a child. Pins "rejoins one block later" on real GhostDAG scoring: with
    /// registered-only scoring the tip is unscored and the second step would
    /// refuse as well (the node would never rejoin).
    #[tokio::test]
    async fn unregistered_tie_loser_refuses_then_rejoins_one_block_later() {
        use citrate_consensus::dag_store::DagStore;
        use citrate_consensus::types::GhostDagParams;
        let (exec, storage, _dir) = fresh();
        let (gs, genesis, winner, loser) = restarted_on_tie_loser(&exec, &storage).await;
        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
        dag.store_block(genesis.clone()).await.expect("genesis");
        ghostdag.add_block(&genesis).await.expect("genesis");
        dag.store_block(loser.clone()).await.expect("loser stored");
        dag.store_block(winner.clone())
            .await
            .expect("winner stored");
        ghostdag
            .add_block(&winner)
            .await
            .expect("winner registered");
        assert!(
            ghostdag
                .get_blue_score(&loser.header.block_hash)
                .await
                .is_err(),
            "fixture: the applied tip is stored but not registered"
        );
        let app = CanonicalApplicator::new(exec.clone(), storage.clone())
            .with_fork_choice(ghostdag.clone());
        let loser_tip = AppliedTip {
            hash: loser.header.block_hash,
            height: 1,
        };

        // Equal weight: refused.
        let rebuilt = app
            .recover_automatic(
                gs.clone(),
                genesis.header.block_hash,
                winner.header.block_hash,
            )
            .await
            .expect("recovery");
        assert!(!rebuilt, "rebuilt toward an equal-weight sibling");
        assert_eq!(app.applied_tip().await, loser_tip);

        // The winner gains a child: strictly heavier, rebuilt onto.
        let r = roots(2);
        let child = mk_block_scored(2, winner.header.block_hash, r[1], 2, VRF_OUT);
        dag.store_block(child.clone()).await.expect("child stored");
        ghostdag.add_block(&child).await.expect("child registered");
        persist(&storage, &child);
        let head = ghostdag.select_tip().await.expect("tip");
        assert_eq!(head, child.header.block_hash);
        let rebuilt = app
            .recover_automatic(gs, genesis.header.block_hash, head)
            .await
            .expect("recovery");
        assert!(rebuilt, "the strictly heavier branch was not rebuilt onto");
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: child.header.block_hash,
                height: 2
            }
        );
        assert!(
            ghostdag
                .get_blue_score(&loser.header.block_hash)
                .await
                .is_err(),
            "the loser was scored without being registered"
        );
    }

    /// The 2026-08-06 shape through the node's OWN triggers (start-up recovery
    /// and the drain fallback, `recover_automatic`): restarted on the losing
    /// one of two equal-score siblings, the node does not rebuild from genesis
    /// toward the tie-break winner (equal weight). It converges once the
    /// winner's branch is strictly heavier.
    #[tokio::test]
    async fn automatic_recovery_waits_for_a_strictly_heavier_winner() {
        use citrate_consensus::dag_store::DagStore;
        use citrate_consensus::types::GhostDagParams;

        let (exec, storage, _dir) = fresh();
        let genesis_state = exec.state_snapshot();
        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
        let genesis = mk_block(0, Hash::default(), exec.calculate_state_root());
        seed_genesis(&storage, &dag, &ghostdag, &genesis).await;

        let r = roots(2);
        let s_a = mk_block_scored(1, genesis.header.block_hash, r[0], 1, VRF_OUT);
        let s_b = mk_block_scored(1, genesis.header.block_hash, r[0], 1, [0x5B; 32]);
        let (winner, loser) = if citrate_consensus::types::ForkChoiceKey::of_header(&s_a.header)
            > citrate_consensus::types::ForkChoiceKey::of_header(&s_b.header)
        {
            // r1007 G8: the winner is the larger ForkChoiceKey (was: the smaller hash).
            (s_a, s_b)
        } else {
            (s_b, s_a)
        };
        {
            let app1 = CanonicalApplicator::new(exec.clone(), storage.clone());
            persist(&storage, &loser);
            assert!(matches!(
                app1.apply_received(&loser).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        for blk in [&winner, &loser] {
            dag.store_block(blk.clone()).await.expect("into DAG");
            ghostdag.add_block(blk).await.expect("admit");
        }
        persist(&storage, &winner);
        let app2 = CanonicalApplicator::new(exec.clone(), storage.clone())
            .with_fork_choice(ghostdag.clone());
        let loser_tip = AppliedTip {
            hash: loser.header.block_hash,
            height: 1,
        };

        // Equal weight: refused, the applied tip is kept.
        let rebuilt = app2
            .recover_automatic(
                genesis_state.clone(),
                genesis.header.block_hash,
                winner.header.block_hash,
            )
            .await
            .expect("recovery");
        assert!(!rebuilt, "an equal-weight tie-break winner never rebuilds");
        assert_eq!(app2.applied_tip().await, loser_tip);

        // The winner's branch grows: strictly heavier, so the rebuild runs.
        let child = mk_block_scored(2, winner.header.block_hash, r[1], 2, VRF_OUT);
        dag.store_block(child.clone()).await.expect("into DAG");
        ghostdag.add_block(&child).await.expect("admit");
        persist(&storage, &child);
        let head = ghostdag.select_tip().await.expect("select_tip");
        assert_eq!(head, child.header.block_hash);
        let rebuilt = app2
            .recover_automatic(genesis_state, genesis.header.block_hash, head)
            .await
            .expect("recovery");
        assert!(rebuilt, "a strictly heavier winner is rebuilt onto");
        assert_eq!(
            app2.applied_tip().await,
            AppliedTip {
                hash: child.header.block_hash,
                height: 2
            }
        );
    }

    #[tokio::test]
    async fn recover_to_head_converges_a_restarted_node_off_the_losing_sibling() {
        use citrate_consensus::dag_store::DagStore;
        use citrate_consensus::types::GhostDagParams;

        let (exec, storage, _dir) = fresh();
        // Genesis world state (empty) — what the executor is reset to before replay.
        let genesis_state = exec.state_snapshot();

        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
        let genesis = mk_block(0, Hash::default(), exec.calculate_state_root());
        seed_genesis(&storage, &dag, &ghostdag, &genesis).await;

        let r = roots(2);
        let a1 = genesis.clone();
        // Two equal-score siblings at height 2 (reward-only state root, distinct VRF
        // → distinct hash). GhostDag::select_tip breaks the tie by the larger ForkChoiceKey (r1007 G8).
        let s_a = mk_block_scored(1, a1.header.block_hash, r[0], 1, VRF_OUT);
        let s_b = mk_block_scored(1, a1.header.block_hash, r[0], 1, [0x5B; 32]);
        assert_ne!(s_a.header.block_hash, s_b.header.block_hash);
        let (winner, loser) = if citrate_consensus::types::ForkChoiceKey::of_header(&s_a.header)
            > citrate_consensus::types::ForkChoiceKey::of_header(&s_b.header)
        {
            // r1007 G8: the winner is the larger ForkChoiceKey (was: the smaller hash).
            (s_a, s_b)
        } else {
            (s_b, s_a)
        };

        // Apply the LOSER — WITHOUT fork choice, so no reorg fires and the node's
        // persisted tip lands on the losing sibling (the stranded state a producer
        // reaches when it seals/applies its own losing sibling).
        {
            let app1 = CanonicalApplicator::new(exec.clone(), storage.clone());
            persist(&storage, &loser);
            assert!(matches!(
                app1.apply_received(&loser).await,
                ApplyOutcome::Applied { .. }
            ));
            assert_eq!(
                app1.applied_tip().await,
                AppliedTip {
                    hash: loser.header.block_hash,
                    height: 1
                }
            );
        }

        // Now expose BOTH siblings to the DAG/fork-choice and persist the winner to
        // the chain store, so `select_tip` names the winner and recovery can re-apply
        // it. (Done AFTER app1 so its tip stayed on the loser.)
        for blk in [&winner, &loser] {
            dag.store_block(blk.clone()).await.expect("into DAG");
            ghostdag.add_block(blk).await.expect("admit");
        }
        persist(&storage, &winner);
        assert_eq!(
            ghostdag.select_tip().await.expect("select_tip"),
            winner.header.block_hash,
            "fork choice picks the larger-key sibling (r1007 G8)"
        );

        // SIMULATE RESTART: a fresh applicator seeds the ring from the persisted tip
        // (the loser) with ONLY that snapshot — exactly the post-restart state.
        let app2 = CanonicalApplicator::new(exec.clone(), storage.clone())
            .with_fork_choice(ghostdag.clone());
        assert_eq!(
            app2.applied_tip().await,
            AppliedTip {
                hash: loser.header.block_hash,
                height: 1
            }
        );

        // BUG REPRODUCED: the periodic drain cannot converge — the reorg to the
        // winner is rejected because the fork-point snapshot is absent from the
        // freshly-seeded ring. Ticking (all the live node does) never heals it.
        for _ in 0..5 {
            app2.drive_drain().await;
        }
        assert_eq!(
            app2.applied_tip().await,
            AppliedTip {
                hash: loser.header.block_hash,
                height: 1
            },
            "restarted node is WEDGED on the losing sibling (drain can't reorg)"
        );

        // RECOVERY: rebuild from genesis via the stored blocks → converge to winner.
        let recovered = app2
            .recover_to_head(genesis_state, genesis.header.block_hash)
            .await
            .expect("recovery");
        assert!(recovered, "recovery reached the fork-choice head");
        assert_eq!(
            app2.applied_tip().await,
            AppliedTip {
                hash: winner.header.block_hash,
                height: 1
            },
            "recovered node converged onto the canonical (larger-key) winner"
        );
        // It is now a normal, canonical tip: a further drain is a stable no-op.
        app2.drive_drain().await;
        assert_eq!(
            app2.applied_tip().await,
            AppliedTip {
                hash: winner.header.block_hash,
                height: 1
            }
        );
    }

    /// CHAIN-B-A002: the mirror of `reorg_refused_below_finalized_floor`, on the
    /// spine-rebuild path. `recover_to_head` reset world state to genesis and replayed to the
    /// fork-choice head with NO finality reference, so a deep reorg — the very thing the I4
    /// guard exists to stop — bypassed the floor entirely. Here the node has FINALIZED its
    /// applied tip (the losing sibling at height 2); fork-choice then names a DIFFERENT
    /// sibling at height 2 that does not descend from the finalized block. The rebuild must
    /// be REFUSED (it would abandon finalized history), leaving the applied tip untouched.
    #[tokio::test]
    async fn recover_to_head_refused_below_finalized_floor() {
        use citrate_consensus::dag_store::DagStore;
        use citrate_consensus::types::GhostDagParams;
        use std::sync::atomic::Ordering;

        let (exec, storage, _dir) = fresh();
        let genesis_state = exec.state_snapshot();

        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));

        // SECREM-A001 RC-8: root the chain at the real height-0 configured genesis
        // so descendants pass genesis-identity admission (a height-1 block off
        // Hash::default() is refused as InvalidParents under the genesis binding).
        let genesis = mk_block(0, Hash::default(), exec.calculate_state_root());
        seed_genesis(&storage, &dag, &ghostdag, &genesis).await;

        let r = roots(2);
        // SECREM-A001 RC-8: blue_score == height off the real height-0 genesis
        // (h1 scores 1, the h2 siblings score 2 and tie on hash).
        let a1 = mk_block_scored(1, genesis.header.block_hash, r[0], 1, VRF_OUT);
        let s_a = mk_block_scored(2, a1.header.block_hash, r[1], 2, VRF_OUT);
        let s_b = mk_block_scored(2, a1.header.block_hash, r[1], 2, [0x5B; 32]);
        let (winner, loser) = if citrate_consensus::types::ForkChoiceKey::of_header(&s_a.header)
            > citrate_consensus::types::ForkChoiceKey::of_header(&s_b.header)
        {
            // r1007 G8: the winner is the larger ForkChoiceKey (was: the smaller hash).
            (s_a, s_b)
        } else {
            (s_b, s_a)
        };

        // Strand the node on the losing sibling (as in the converge test).
        {
            let app1 = CanonicalApplicator::new(exec.clone(), storage.clone());
            persist(&storage, &a1);
            assert!(matches!(
                app1.apply_received(&a1).await,
                ApplyOutcome::Applied { .. }
            ));
            persist(&storage, &loser);
            assert!(matches!(
                app1.apply_received(&loser).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        for blk in [&a1, &winner, &loser] {
            dag.store_block(blk.clone()).await.expect("into DAG");
            ghostdag.add_block(blk).await.expect("admit");
        }
        persist(&storage, &winner);

        let app2 = CanonicalApplicator::new(exec.clone(), storage.clone())
            .with_fork_choice(ghostdag.clone());
        assert_eq!(
            app2.applied_tip().await,
            AppliedTip {
                hash: loser.header.block_hash,
                height: 2
            }
        );

        // FINALIZE the applied tip's height. The finalized block at height 2 is the LOSER;
        // the fork-choice head (winner) does NOT descend from it.
        app2.finalized_height_handle().store(2, Ordering::SeqCst);

        let recovered = app2
            .recover_to_head(genesis_state, Hash::default())
            .await
            .expect("recovery call returns");
        assert!(
            !recovered,
            "spine rebuild below the finalized floor must be REFUSED"
        );
        assert_eq!(
            app2.applied_tip().await,
            AppliedTip {
                hash: loser.header.block_hash,
                height: 2
            },
            "applied tip must be untouched after a refused finality-violating rebuild"
        );
    }

    /// REPRO of the ACTUAL 2026-08-09 halt (chain 40204 @ 178,341 — a same-height
    /// sibling fork, depth 2, NO restart). rpc-1 applied a losing sibling as its
    /// live tip while its ring was fully intact (it applied every ancestor), the
    /// clone's sibling won fork-choice, yet the runtime drain never converged for
    /// ~11.7h. This isolates WHY: same applicator instance (ring intact, no restart
    /// re-seed), REAL GhostDAG fork choice, and we observe `reorg_to`'s outcome
    /// directly. If this converges, the intact-ring path is fine and the production
    /// cause lies elsewhere; if it wedges, the decline reason is right here.
    #[tokio::test]
    async fn intact_ring_same_height_sibling_reorg_converges_no_restart() {
        use citrate_consensus::dag_store::DagStore;
        use citrate_consensus::types::GhostDagParams;

        let (exec, storage, _dir) = fresh();
        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
        let genesis = mk_block(0, Hash::default(), exec.calculate_state_root());
        seed_genesis(&storage, &dag, &ghostdag, &genesis).await;

        let r = roots(2);
        let a1 = genesis.clone();
        let s_a = mk_block_scored(1, a1.header.block_hash, r[0], 1, VRF_OUT);
        let s_b = mk_block_scored(1, a1.header.block_hash, r[0], 1, [0x5B; 32]);
        let (winner, loser) = if citrate_consensus::types::ForkChoiceKey::of_header(&s_a.header)
            > citrate_consensus::types::ForkChoiceKey::of_header(&s_b.header)
        {
            // r1007 G8: the winner is the larger ForkChoiceKey (was: the smaller hash).
            (s_a, s_b)
        } else {
            (s_b, s_a)
        };

        // SAME instance throughout (no restart). Apply the LOSER with fork choice
        // NOT yet attached, so the ring retains the real genesis fork point and the
        // losing child — the intact live ring a continuously-running node holds.
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        persist(&storage, &loser);
        assert!(matches!(
            app.apply_received(&loser).await,
            ApplyOutcome::Applied { .. }
        ));
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: loser.header.block_hash,
                height: 1
            }
        );

        // Expose both siblings to the DAG + persist the winner, then attach the REAL
        // fork choice — exactly the live state at the wedge (ring intact).
        for blk in [&winner, &loser] {
            dag.store_block(blk.clone()).await.expect("into DAG");
            ghostdag.add_block(blk).await.expect("admit");
        }
        persist(&storage, &winner);
        assert_eq!(
            ghostdag.select_tip().await.expect("select_tip"),
            winner.header.block_hash,
            "fork choice picks the winner"
        );
        app.fork_choice = Some({
            let g = ghostdag.clone();
            Arc::new(move || {
                let g = g.clone();
                Box::pin(async move { g.select_tip().await.ok() })
            })
        });

        // OBSERVE the reorg outcome directly (the reason the live INFO logs hid).
        {
            let lock = app.advance_lock();
            let mut state = lock.lock().await;
            let outcome = app.reorg_to(&mut state, winner.header.block_hash).await;
            println!("REPRO reorg_to outcome: {outcome:?}");
            assert!(
                matches!(outcome, ReorgOutcome::Reorged { .. }),
                "intact-ring depth-1 sibling reorg should converge, got: {outcome:?}"
            );
        }
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: winner.header.block_hash,
                height: 1
            },
            "converged onto the winning sibling with the ring intact"
        );
    }

    /// RUNTIME REORG — PART 1 (2026-08-09; chain 40204 halted at 178,853). A
    /// producer's applied tip sat on a same-height LOSING sibling while the winning
    /// branch extended far above the SHALLOW (1-deep) fork point. The old `reorg_to`
    /// bounded the walk by the WINNING-BRANCH LENGTH against `MAX_REORG_DEPTH`, so it
    /// rejected a 1-deep reorg ("no common applied ancestor within 100 blocks") and
    /// the producer skipped every round for ~11.7h. The fix bounds only the REVERT
    /// distance: a shallow fork point beneath a long winning branch MUST reorg.
    #[tokio::test]
    async fn reorg_reapplies_a_long_winning_branch_over_a_shallow_fork_point() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());

        // Winning branch far longer than the snapshot ring, forking at genesis.
        const N: u64 = SNAPSHOT_RING_DEPTH + 30; // 130 > 100
        let r = roots(N);

        // Applied tip: a single losing sibling a1 @ 1 (forks at genesis, like the
        // node's own losing block).
        let a1 = mk_block(1, Hash::default(), r[0]);
        persist(&storage, &a1);
        assert!(matches!(
            app.apply_received(&a1).await,
            ApplyOutcome::Applied { .. }
        ));
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: a1.header.block_hash,
                height: 1
            }
        );

        // Winning B-branch b1..bN (reward-only → same cumulative roots as the A
        // chain), forking at genesis. Persist all; do NOT apply (the drain would
        // stall at the fork above the tip).
        let mut parent = Hash::default();
        let mut b_tip = Hash::default();
        for h in 1..=N {
            let blk = mk_block_b(h, parent, r[(h - 1) as usize]);
            parent = blk.header.block_hash;
            persist(&storage, &blk);
            b_tip = blk.header.block_hash;
        }

        let lock = app.advance_lock();
        let mut state = lock.lock().await;
        match app.reorg_to(&mut state, b_tip).await {
            ReorgOutcome::Reorged {
                new_tip,
                height,
                reverted,
                applied,
            } => {
                assert_eq!(new_tip, b_tip);
                assert_eq!(height, N);
                assert_eq!(reverted, 1, "only the losing sibling rolled off");
                assert_eq!(
                    applied, N,
                    "the whole winning branch re-applied, though it far exceeds MAX_REORG_DEPTH"
                );
            }
            other => panic!("expected Reorged over a shallow fork point, got {other:?}"),
        }
        assert_eq!(
            state.tip,
            AppliedTip {
                hash: b_tip,
                height: N
            }
        );
    }

    /// RUNTIME REORG — the PART 1/PART 2 boundary. A fork point genuinely DEEPER
    /// than the retained ring (the node applied >MAX_REORG_DEPTH blocks on a losing
    /// branch) is reported `BeyondReorgWindow` — NOT `Rejected`, NOT `Reorged` — so
    /// the runtime driver routes it to the from-genesis spine rebuild. World state is
    /// left byte-identical (nothing was reverted).
    #[tokio::test]
    async fn reorg_signals_beyond_window_for_a_fork_deeper_than_the_ring() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());

        // Losing branch deeper than the ring. This executor has no state store,
        // so there are no undo records below the ring (S3-4).
        const DEPTH: u64 = SNAPSHOT_RING_DEPTH + 5;
        let r = roots(DEPTH + 1);

        // Apply a losing A-branch DEPTH blocks deep (fork point = genesis, now far
        // below the retained window).
        let mut parent = Hash::default();
        let mut a_tip = Hash::default();
        for h in 1..=DEPTH {
            let blk = mk_block(h, parent, r[(h - 1) as usize]);
            parent = blk.header.block_hash;
            persist(&storage, &blk);
            assert!(matches!(
                app.apply_received(&blk).await,
                ApplyOutcome::Applied { .. }
            ));
            a_tip = blk.header.block_hash;
        }
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: a_tip,
                height: DEPTH
            }
        );

        // Winning B-branch forks at genesis and is one longer.
        let mut parent = Hash::default();
        let mut b_tip = Hash::default();
        for h in 1..=(DEPTH + 1) {
            let blk = mk_block_b(h, parent, r[(h - 1) as usize]);
            parent = blk.header.block_hash;
            persist(&storage, &blk);
            b_tip = blk.header.block_hash;
        }

        let lock = app.advance_lock();
        let mut state = lock.lock().await;
        match app.reorg_to(&mut state, b_tip).await {
            ReorgOutcome::BeyondReorgWindow {
                new_tip,
                stopped_at,
            } => {
                assert_eq!(new_tip, b_tip);
                assert!(
                    stopped_at <= state.tip.height.saturating_sub(SNAPSHOT_RING_DEPTH),
                    "stopped at/below the retained floor (stopped_at={stopped_at})"
                );
            }
            other => panic!("expected BeyondReorgWindow, got {other:?}"),
        }
        // I3: applied tip untouched by the declined in-memory reorg.
        assert_eq!(
            state.tip,
            AppliedTip {
                hash: a_tip,
                height: DEPTH
            }
        );
    }

    /// RUNTIME REORG — PART 2 (the 2026-08-09 gap: `recover_to_head` fired ONLY at
    /// startup, so a LIVE node needing to reorg across a fork deeper than the ring
    /// wedged until a manual restart). With genesis wired via `set_genesis`,
    /// `drive_drain` ALONE self-heals a deep fork by rebuilding from genesis along
    /// the fork-choice head's canonical spine — no restart.
    #[tokio::test]
    async fn drive_drain_self_heals_a_deep_fork_via_the_runtime_spine_rebuild() {
        let (exec, storage, _dir) = fresh();
        let genesis_state = exec.state_snapshot(); // empty genesis world state

        const DEPTH: u64 = SNAPSHOT_RING_DEPTH + 5; // store-less: no undo records
        let r = roots(DEPTH + 1);

        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());

        // Apply a LOSING branch DEPTH deep (fork point = genesis, below the ring).
        let mut parent = Hash::default();
        let mut loser_tip = Hash::default();
        for h in 1..=DEPTH {
            let blk = mk_block(h, parent, r[(h - 1) as usize]);
            parent = blk.header.block_hash;
            persist(&storage, &blk);
            assert!(matches!(
                app.apply_received(&blk).await,
                ApplyOutcome::Applied { .. }
            ));
            loser_tip = blk.header.block_hash;
        }
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: loser_tip,
                height: DEPTH
            }
        );

        // Persist a heavier WINNING branch (one longer), forking at genesis.
        let mut parent = Hash::default();
        let mut winner_tip = Hash::default();
        for h in 1..=(DEPTH + 1) {
            let blk = mk_block_b(h, parent, r[(h - 1) as usize]);
            parent = blk.header.block_hash;
            persist(&storage, &blk);
            winner_tip = blk.header.block_hash;
        }

        // Fork choice names the winner (strictly heavier). WITHOUT genesis wired,
        // the drain cannot heal a fork below the ring — it stays wedged
        // (BeyondReorgWindow, no rebuild).
        app.fork_choice = Some(fork_choice_returning(winner_tip));
        app.fork_weight = Some(weights(&[(winner_tip, DEPTH + 1), (loser_tip, DEPTH)]));
        app.drive_drain().await;
        assert_eq!(
            app.applied_tip().await.hash,
            loser_tip,
            "deep fork cannot reorg in-memory and is wedged until the runtime rebuild is wired"
        );

        // Wire genesis → the next drain tick rebuilds from genesis along the winner's
        // spine and converges, with no restart.
        app.set_genesis(genesis_state, Hash::default());
        app.drive_drain().await;
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: winner_tip,
                height: DEPTH + 1
            },
            "runtime spine rebuild converged onto the winning branch"
        );

        // Now a normal canonical tip: a further drain is a stable no-op.
        app.drive_drain().await;
        assert_eq!(app.applied_tip().await.hash, winner_tip);
    }

    /// BUG 2 (chain 40204, 2026-08-11 miner wedge): the runtime deep-fork self-heal
    /// must converge even when the canonical (fork-choice) head is at a LOWER height
    /// than a LONGER losing branch. GhostDAG `select_tip` ranks by blue_score, not
    /// height, so the winner is routinely shorter; and `get_latest_height` is a
    /// monotonic max over ALL branches, pinned high by the miner's own losing branch.
    /// The OLD hydration guard `head_height < latest_stored` was therefore permanently
    /// true here and deferred `recover_to_head` FOREVER — the miner wedged. With the
    /// guard replaced by an explicit "DAG hydration complete" signal (here: none wired
    /// == hydrated), the rebuild fires and converges onto the shorter winner.
    #[tokio::test]
    async fn drive_drain_self_heals_when_the_winning_head_is_lower_than_the_losing_top() {
        let (exec, storage, _dir) = fresh();
        let genesis_state = exec.state_snapshot();

        // LOSING branch is LONGER than the ring — its top pins get_latest_height.
        // 105, store-less (no undo records below the ring).
        const LOSER_DEPTH: u64 = SNAPSHOT_RING_DEPTH + 5;
        // WINNING (fork-choice) branch is SHORTER — heavier by blue score in reality,
        // but at a LOWER height. Forks at genesis, below the retained ring.
        const WINNER_DEPTH: u64 = 50;
        let r = roots(LOSER_DEPTH + 1);

        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());

        // Apply the LOSING branch LOSER_DEPTH deep — applied tip climbs to 105.
        let mut parent = Hash::default();
        let mut loser_tip = Hash::default();
        for h in 1..=LOSER_DEPTH {
            let blk = mk_block(h, parent, r[(h - 1) as usize]);
            parent = blk.header.block_hash;
            loser_tip = parent;
            persist(&storage, &blk);
            assert!(matches!(
                app.apply_received(&blk).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        assert_eq!(app.applied_tip().await.height, LOSER_DEPTH);
        assert_eq!(
            storage.blocks.get_latest_height().unwrap_or(0),
            LOSER_DEPTH,
            "the longer losing branch pins latest-stored above the winner's height"
        );

        // Persist a SHORTER winning branch, forking at genesis (not applied).
        let mut parent = Hash::default();
        let mut winner_tip = Hash::default();
        for h in 1..=WINNER_DEPTH {
            let blk = mk_block_b(h, parent, r[(h - 1) as usize]);
            parent = blk.header.block_hash;
            persist(&storage, &blk);
            winner_tip = blk.header.block_hash;
        }

        // Genesis wired + fork choice names the LOWER-height winner. Under the old
        // `head_height (50) < latest_stored (105)` guard this deferred forever; with
        // the hydration signal (none wired == hydrated) the rebuild converges.
        app.set_genesis(genesis_state, Hash::default());
        app.fork_choice = Some(fork_choice_returning(winner_tip));
        app.fork_weight = Some(weights(&[
            (winner_tip, 2 * LOSER_DEPTH),
            (loser_tip, LOSER_DEPTH),
        ]));
        app.drive_drain().await;
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: winner_tip,
                height: WINNER_DEPTH
            },
            "BUG 2: runtime rebuild must converge onto the shorter canonical winner, \
             not defer forever because its height is below the losing branch's top"
        );

        // Stable: a further drain is a no-op on the now-canonical tip.
        app.drive_drain().await;
        assert_eq!(app.applied_tip().await.hash, winner_tip);
    }

    /// BUG 2 guard — the hydration signal itself: while the "DAG hydration complete"
    /// flag is FALSE, the runtime rebuild must DEFER (never regress the applied state
    /// toward a partially-loaded tip); once the flag flips true it converges. This
    /// pins that the flag — not block height — gates the rebuild.
    #[tokio::test]
    async fn runtime_rebuild_defers_until_the_hydration_signal_is_set() {
        use std::sync::atomic::AtomicBool;
        let (exec, storage, _dir) = fresh();
        let genesis_state = exec.state_snapshot();

        const DEPTH: u64 = SNAPSHOT_RING_DEPTH + 5; // store-less: no undo records
        let r = roots(DEPTH + 1);
        let hydrated = Arc::new(AtomicBool::new(false));
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone())
            .with_hydration_signal(hydrated.clone());

        let mut parent = Hash::default();
        let mut loser_tip = Hash::default();
        for h in 1..=DEPTH {
            let blk = mk_block(h, parent, r[(h - 1) as usize]);
            parent = blk.header.block_hash;
            persist(&storage, &blk);
            assert!(matches!(
                app.apply_received(&blk).await,
                ApplyOutcome::Applied { .. }
            ));
            loser_tip = blk.header.block_hash;
        }
        let mut parent = Hash::default();
        let mut winner_tip = Hash::default();
        for h in 1..=(DEPTH + 1) {
            let blk = mk_block_b(h, parent, r[(h - 1) as usize]);
            parent = blk.header.block_hash;
            persist(&storage, &blk);
            winner_tip = blk.header.block_hash;
        }
        app.set_genesis(genesis_state, Hash::default());
        app.fork_choice = Some(fork_choice_returning(winner_tip));
        app.fork_weight = Some(weights(&[(winner_tip, DEPTH + 1), (loser_tip, DEPTH)]));

        // Hydration NOT complete → the rebuild defers; applied tip stays put (no
        // regression toward a possibly-partial view).
        app.drive_drain().await;
        assert_eq!(
            app.applied_tip().await.hash,
            loser_tip,
            "while hydration is incomplete the runtime rebuild must defer"
        );

        // Signal hydration complete → the next tick converges.
        hydrated.store(true, Ordering::SeqCst);
        app.drive_drain().await;
        assert_eq!(
            app.applied_tip().await.hash,
            winner_tip,
            "once hydration completes the rebuild converges onto the canonical head"
        );
    }

    /// F1: a block the drain applied but the same call's fork-choice reorg then
    /// reverted must NOT be reported Applied (pre-fix used the stale pre-reorg
    /// `out.applied`).
    #[tokio::test]
    async fn drain_applied_then_reorged_away_is_not_reported_applied() {
        let (exec, storage, _dir) = fresh();
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let r = roots(3);
        let a1 = mk_block(1, Hash::default(), r[0]);
        let a2 = mk_block(2, a1.header.block_hash, r[1]);
        let b2 = mk_block_b(2, a1.header.block_hash, r[1]);
        let b3 = mk_block_b(3, b2.header.block_hash, r[2]);

        persist(&storage, &a1);
        app.apply_received(&a1).await; // tip = a1
        for b in [&a2, &b2, &b3] {
            persist(&storage, b);
        }
        // Fork choice prefers the heavier B branch.
        app.fork_choice = Some(fork_choice_returning(b3.header.block_hash));

        // Receiving a2 drains a1→a2, then fork choice reorgs it away to b3.
        // a2 is therefore NOT on the final applied chain → not Applied.
        let outcome = app.apply_received(&a2).await;
        assert!(
            !matches!(outcome, ApplyOutcome::Applied { .. }),
            "a2 was reverted by the reorg; must not report Applied (got {outcome:?})"
        );
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: b3.header.block_hash,
                height: 3
            }
        );
    }

    /// STEP 5: the driver re-syncs the validator registry ONLY at snapshot
    /// boundaries S(E) = E·1000 − 200 (800, 1800, …) — the generalization that
    /// makes a receiving/reorging node load epoch membership, not just producers.
    #[tokio::test]
    async fn registry_sync_fires_only_at_snapshot_boundaries() {
        use std::sync::atomic::AtomicUsize;
        let (exec, storage, _dir) = fresh();
        #[allow(clippy::type_complexity)]
        let hits: Arc<std::sync::Mutex<Vec<(u64, Option<u64>)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let hits2 = hits.clone();
        let calls2 = calls.clone();
        let mut app = CanonicalApplicator::new(exec, storage);
        app.registry_sync = Some(Arc::new(move |h, ts| {
            hits2.lock().expect("lock").push((h, ts));
            calls2.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(3usize) })
        }));

        // Non-boundary heights: no sync.
        for h in [1u64, 500, 799, 801, 1000] {
            app.maybe_sync_registry(h, Some(h)).await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0, "no sync off a boundary");

        // Boundaries S(1)=800, S(2)=1800: sync fires, with the timestamp of the applied
        // snapshot block (TOK1B clock-epoch label, chain#548 option B).
        app.maybe_sync_registry(800, Some(1_796_083_999)).await;
        app.maybe_sync_registry(1800, Some(1_796_087_600)).await;
        assert_eq!(
            *hits.lock().expect("lock"),
            vec![(800, Some(1_796_083_999)), (1800, Some(1_796_087_600))]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    const CAROL: [u8; 20] = [0xCC; 20];
    const DAVE: [u8; 20] = [0xDD; 20];

    /// A store-backed executor sharing `storage`'s durable state store, so
    /// `apply_block` actually persists and a "restart" (a fresh executor over the
    /// same store, cold cache) reads the durable truth.
    fn store_backed(storage: &Arc<StorageManager>) -> Arc<Executor> {
        Arc::new(Executor::with_storage(
            Arc::new(StateDB::new()),
            Some(storage.state.clone()),
        ))
    }

    /// BUG 1 (chain 40204, 2026-08-11 G9 rolling restart): a restarted FOLLOWER
    /// whose applied tip is BEHIND blocks already stored on disk must drain forward
    /// to head on its own. Reproduces the restart directly: apply a linear chain to
    /// tip 3 (store-backed executor + persisted applied-tip pointer), persist the
    /// next 3 linear blocks WITHOUT applying (stored-ahead, child index populated),
    /// then construct a FRESH applicator + fresh store-backed executor over the SAME
    /// storage — exactly the post-restart state: applied tip re-seeded from the
    /// persisted pointer (3), executor state rehydrated via read-through, blocks
    /// 4..6 stored ahead. `drive_drain` MUST walk the applied tip to 6.
    #[tokio::test]
    async fn restarted_follower_drains_stored_ahead_blocks_to_head() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let exec = store_backed(&storage);
        exec.persist_state_changes().await.expect("persist genesis");
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());

        // Linear reward-only chain of 6; apply the first 3 (applied tip + pointer).
        let c = chain(6);
        for b in &c[..3] {
            persist(&storage, b);
            assert!(matches!(
                app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        assert_eq!(app.applied_tip().await.height, 3);

        // Persist 4,5,6 AHEAD — stored (with child index) but NOT applied.
        for b in &c[3..] {
            persist(&storage, b);
        }
        assert_eq!(app.applied_tip().await.height, 3, "applied tip still 3");
        assert_eq!(
            storage.blocks.get_latest_height().unwrap_or(0),
            6,
            "stored height is 6 (blocks ahead)"
        );

        // ── SIMULATE RESTART ── fresh applicator + fresh store-backed executor over
        // the SAME storage: applied tip re-seeds from the persisted pointer (3),
        // executor state resolves through the durable store.
        drop(app);
        let exec2 = store_backed(&storage);
        let app2 = CanonicalApplicator::new(exec2.clone(), storage.clone());
        assert_eq!(
            app2.applied_tip().await.height,
            3,
            "restart seeds the applied tip from the persisted pointer"
        );

        // The periodic drain MUST catch the applied tip up through the stored blocks.
        app2.drive_drain().await;
        assert_eq!(
            app2.applied_tip().await.height,
            6,
            "BUG 1: restarted follower failed to drain stored-ahead blocks to head"
        );
    }

    /// HIGH-2: after a reorg, the DURABLE store must match the new branch — proven
    /// by reading a fresh (cold-cache) executor over the same store. Includes an
    /// account CREATED on the abandoned branch, which must be deleted from the store.
    #[tokio::test]
    async fn reorg_reconciles_durable_store_and_survives_restart() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");
        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());

        // Shared block a1 (ALICE→DAVE), then A branch a2 (ALICE→BOB).
        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        let a1 = produce(
            &pa,
            Hash::default(),
            1,
            VRF_OUT,
            vec![transfer(ALICE, DAVE, 1_000, 0)],
        )
        .await;
        let a2 = produce(
            &pa,
            a1.header.block_hash,
            2,
            VRF_OUT,
            vec![transfer(ALICE, BOB, 1_000, 1)],
        )
        .await;
        // r1007 S3-3b: a block's txs run when its chain child accepts it, so
        // a3 (empty) executes a2's transfer to BOB.
        let a3 = produce(&pa, a2.header.block_hash, 3, VRF_OUT, vec![]).await;
        persist(&storage, &a1);
        app.apply_received(&a1).await;
        persist(&storage, &a2);
        app.apply_received(&a2).await;
        persist(&storage, &a3);
        app.apply_received(&a3).await;
        assert_eq!(
            follower.get_balance(&Address(BOB)),
            U256::from(1_000u64),
            "A branch funded BOB"
        );

        // Heavier B branch off a1: b2, b3 (ALICE→CAROL). BOB is never touched on B.
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        let _b1 = produce(
            &pb,
            Hash::default(),
            1,
            VRF_OUT,
            vec![transfer(ALICE, DAVE, 1_000, 0)],
        )
        .await;
        let vrf_b = [0x5B; 32];
        let b2 = produce(
            &pb,
            a1.header.block_hash,
            2,
            vrf_b,
            vec![transfer(ALICE, CAROL, 1_000, 1)],
        )
        .await;
        let b3 = produce(
            &pb,
            b2.header.block_hash,
            3,
            vrf_b,
            vec![transfer(ALICE, CAROL, 1_000, 2)],
        )
        .await;
        // b4 (empty) accepts b3, so both CAROL transfers have executed.
        let b4 = produce(&pb, b3.header.block_hash, 4, vrf_b, vec![]).await;
        persist(&storage, &b2);
        persist(&storage, &b3);
        persist(&storage, &b4);

        app.fork_choice = Some(fork_choice_returning(b4.header.block_hash));
        app.apply_received(&b4).await;
        assert_eq!(app.applied_tip().await.height, 4, "reorged to B");

        // Simulated restart: a brand-new executor over the SAME store, cold cache.
        let restarted = store_backed(&storage);
        assert_eq!(
            restarted.get_balance(&Address(CAROL)),
            U256::from(2_000u64),
            "B branch CAROL persisted"
        );
        assert_eq!(
            restarted.get_balance(&Address(DAVE)),
            U256::from(1_000u64),
            "shared DAVE persisted"
        );
        assert_eq!(
            restarted.get_balance(&Address(BOB)),
            U256::zero(),
            "BOB (created on the abandoned A branch) must be deleted from the store"
        );
        assert_eq!(
            restarted.get_balance(&Address(ALICE)),
            follower.get_balance(&Address(ALICE)),
            "ALICE durable balance matches in-memory after reorg"
        );
        // Reward accounts (credited via set_balance, which defers under apply):
        // the store must reflect the B branch's rewards, not A's.
        assert_eq!(
            restarted.get_balance(&Address(CB)),
            follower.get_balance(&Address(CB)),
            "coinbase reward durable balance matches in-memory after reorg"
        );
        assert_eq!(
            restarted.get_balance(&Address(TREASURY_ADDR)),
            follower.get_balance(&Address(TREASURY_ADDR)),
            "treasury reward durable balance matches after reorg"
        );
    }

    /// Two branches off a shared a1 on a store-backed follower that has applied
    /// the A branch (a2 ALICE→BOB, a3 accepts it: ALICE nonce 2, BOB created and
    /// persisted on A). B (b2, b3 ALICE→CAROL, b4 accepts b3) is heavier and never
    /// touches BOB. Returns the follower's applicator (A applied, fork choice on
    /// b4), the follower, its storage, and b4.
    async fn readthrough_reorg_fixture() -> (
        tempfile::TempDir,
        CanonicalApplicator,
        Arc<Executor>,
        Arc<StorageManager>,
        Block,
    ) {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");
        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());

        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        let a1 = produce(
            &pa,
            Hash::default(),
            1,
            VRF_OUT,
            vec![transfer(ALICE, DAVE, 1_000, 0)],
        )
        .await;
        let a2 = produce(
            &pa,
            a1.header.block_hash,
            2,
            VRF_OUT,
            vec![transfer(ALICE, BOB, 1_000, 1)],
        )
        .await;
        let a3 = produce(&pa, a2.header.block_hash, 3, VRF_OUT, vec![]).await;
        for b in [&a1, &a2, &a3] {
            persist(&storage, b);
            app.apply_received(b).await;
        }
        assert_eq!(app.applied_tip().await.height, 3, "A applied");
        assert_eq!(
            follower.get_nonce(&Address(ALICE)),
            2,
            "A ran ALICE's two txs"
        );

        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        let _b1 = produce(
            &pb,
            Hash::default(),
            1,
            VRF_OUT,
            vec![transfer(ALICE, DAVE, 1_000, 0)],
        )
        .await;
        let vrf_b = [0x5B; 32];
        let b2 = produce(
            &pb,
            a1.header.block_hash,
            2,
            vrf_b,
            vec![transfer(ALICE, CAROL, 1_000, 1)],
        )
        .await;
        let b3 = produce(
            &pb,
            b2.header.block_hash,
            3,
            vrf_b,
            vec![transfer(ALICE, CAROL, 1_000, 2)],
        )
        .await;
        let b4 = produce(&pb, b3.header.block_hash, 4, vrf_b, vec![]).await;
        for b in [&b2, &b3, &b4] {
            persist(&storage, b);
        }
        app.fork_choice = Some(fork_choice_returning(b4.header.block_hash));
        (dir, app, follower, storage, b4)
    }

    /// The reorg landed on B and left nothing of A in memory or in the store.
    async fn assert_on_b(
        app: &CanonicalApplicator,
        follower: &Executor,
        storage: &Arc<StorageManager>,
        what: &str,
    ) {
        assert_eq!(app.applied_tip().await.height, 4, "{what}: reorged to B");
        assert_eq!(
            follower.get_nonce(&Address(ALICE)),
            3,
            "{what}: ALICE's B nonce"
        );
        assert_eq!(
            follower.get_balance(&Address(CAROL)),
            U256::from(2_000u64),
            "{what}: CAROL funded on B"
        );
        assert!(
            !follower.state_db().accounts.exists(&Address(BOB)),
            "{what}: BOB (A only) is not in the working set"
        );
        let restarted = store_backed(storage);
        assert_eq!(
            restarted.get_balance(&Address(BOB)),
            U256::zero(),
            "{what}: BOB (A only) is not in the store"
        );
        assert_eq!(
            restarted.get_nonce(&Address(ALICE)),
            3,
            "{what}: ALICE's durable nonce is B's"
        );
    }

    /// gc2 tx-load split (2026-11-11): an external read (mempool admission, RPC)
    /// landing between the reorg's snapshot restore and its store revert must
    /// not pull the abandoned branch's account into the working set. Before the
    /// fix, `get_balance` loaded BOB from the store (still on A) into memory as
    /// clean state; the store revert then kept it, B's reapply folded it into
    /// the state root, the reorg aborted and the node stayed on A.
    #[tokio::test]
    async fn an_external_read_inside_the_reorg_window_changes_nothing() {
        let (_dir, app, follower, storage, b4) = readthrough_reorg_fixture().await;
        let reader = follower.clone();
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let log = seen.clone();
        let _hook = test_reorg_window::set(move |at| {
            if at == ReorgWindow::AfterRestore {
                // The ingress reads a node makes for an incoming tx and a
                // balance query, inline at the window (no thread, no timing).
                let bal = reader.get_balance(&Address(BOB));
                let nonce = reader.get_nonce(&Address(ALICE));
                let code = reader.get_code_hash(&Address(BOB));
                log.lock().push((bal, nonce, code));
            }
        });
        app.apply_received(&b4).await;
        assert_eq!(
            seen.lock().len(),
            1,
            "the reorg passed through its window once"
        );
        assert_on_b(&app, &follower, &storage, "read inside the window").await;
    }

    /// The same reorg with a reader thread hammering the ingress reads, released
    /// by a barrier at the start of the transition, 1,000 times. Every reorg
    /// lands on B with nothing of A left, and every (ALICE nonce, BOB balance)
    /// pair the reader saw belongs to one branch: while the transition is held
    /// a reader waits, so it never sees memory at the fork point beside the
    /// abandoned store's BOB.
    #[tokio::test]
    async fn concurrent_ingress_reads_during_a_reorg_never_change_its_outcome() {
        for round in 0..1_000u32 {
            let (_dir, app, follower, storage, b4) = readthrough_reorg_fixture().await;
            let gate = Arc::new(std::sync::Barrier::new(2));
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let reader = {
                let (exec, gate, stop) = (follower.clone(), gate.clone(), stop.clone());
                std::thread::spawn(move || {
                    gate.wait();
                    let mut pairs: Vec<(u64, U256)> = Vec::new();
                    loop {
                        let nonce = exec.get_nonce(&Address(ALICE));
                        let bob = exec.get_balance(&Address(BOB));
                        let _ = exec.get_code_hash(&Address(CAROL));
                        let _ = exec.get_canonical_account(&Address(DAVE));
                        pairs.push((nonce, bob));
                        if stop.load(std::sync::atomic::Ordering::SeqCst) {
                            return pairs;
                        }
                    }
                })
            };
            let release = gate.clone();
            let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mark = fired.clone();
            let _hook = test_reorg_window::set(move |at| {
                if at == ReorgWindow::BeforeRestore {
                    mark.store(true, std::sync::atomic::Ordering::SeqCst);
                    release.wait();
                }
            });
            app.apply_received(&b4).await;
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if !fired.load(std::sync::atomic::Ordering::SeqCst) {
                // Never reached the window: release the reader so the failure
                // below is reported instead of a hang.
                gate.wait();
            }
            let pairs = reader.join().expect("reader");
            assert!(!pairs.is_empty(), "round {round}: the reader ran");
            // Each read pair belongs to one branch: A's tip (ALICE nonce 2, BOB
            // 1,000), or the fork point and B's reapply (nonce 0..=3, no BOB).
            // The nonce is read first, so a pair that straddles the switch is
            // (2, 0), which is still one-branch. A fork-point nonce beside A's
            // BOB is memory at the fork point with the store on A: a mix.
            let a_bob = U256::from(1_000u64);
            for (nonce, bob) in &pairs {
                assert!(
                    (*bob == a_bob && *nonce == 2) || (bob.is_zero() && *nonce <= 3),
                    "round {round}: read (ALICE nonce {nonce}, BOB {bob}) mixes branches"
                );
            }
            assert_on_b(&app, &follower, &storage, &format!("round {round}")).await;
        }
    }

    /// The devnet's exact path: a sender X that is not in the fork-point working
    /// set, is funded on both branches, and sends on both. A read of X inside
    /// the reorg window must not pin A's X (nonce 1) in memory: B's own X→CAROL
    /// (nonce 0) must execute on the reapply and the commitments reproduce.
    /// Before the fix the read pinned A's X, B's tx was skipped on its nonce,
    /// the accepted root did not reproduce, and the node stayed on A.
    #[tokio::test]
    async fn a_sender_read_inside_the_reorg_window_does_not_skip_its_txs() {
        const X: [u8; 20] = [0x58; 20];
        const X_FUND: u128 = FUND / 10;
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");
        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());

        // A: a1 (shared), a2 funds X, a3 X→BOB, a4 accepts a3.
        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        let a1 = produce(
            &pa,
            Hash::default(),
            1,
            VRF_OUT,
            vec![transfer(ALICE, DAVE, 1_000, 0)],
        )
        .await;
        let a2 = produce(
            &pa,
            a1.header.block_hash,
            2,
            VRF_OUT,
            vec![transfer(ALICE, X, X_FUND, 1)],
        )
        .await;
        let a3 = produce(
            &pa,
            a2.header.block_hash,
            3,
            VRF_OUT,
            vec![transfer(X, BOB, 1_000, 0)],
        )
        .await;
        let a4 = produce(&pa, a3.header.block_hash, 4, VRF_OUT, vec![]).await;
        for b in [&a1, &a2, &a3, &a4] {
            persist(&storage, b);
            app.apply_received(b).await;
        }
        assert_eq!(app.applied_tip().await.height, 4, "A applied");
        assert_eq!(follower.get_nonce(&Address(X)), 1, "X sent once on A");

        // B off a1: b2 funds X, b3 X→CAROL (X's nonce 0 on B), b4 accepts b3.
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        let _b1 = produce(
            &pb,
            Hash::default(),
            1,
            VRF_OUT,
            vec![transfer(ALICE, DAVE, 1_000, 0)],
        )
        .await;
        let vrf_b = [0x5B; 32];
        let b2 = produce(
            &pb,
            a1.header.block_hash,
            2,
            vrf_b,
            vec![transfer(ALICE, X, X_FUND, 1)],
        )
        .await;
        let b3 = produce(
            &pb,
            b2.header.block_hash,
            3,
            vrf_b,
            vec![transfer(X, CAROL, 1_000, 0)],
        )
        .await;
        let b4 = produce(&pb, b3.header.block_hash, 4, vrf_b, vec![]).await;
        let b5 = produce(&pb, b4.header.block_hash, 5, vrf_b, vec![]).await;
        assert_eq!(pb.get_nonce(&Address(X)), 1, "B ran X's own tx");
        for b in [&b2, &b3, &b4, &b5] {
            persist(&storage, b);
        }
        app.fork_choice = Some(fork_choice_returning(b5.header.block_hash));

        let reader = follower.clone();
        let _hook = test_reorg_window::set(move |at| {
            if at == ReorgWindow::AfterRestore {
                // Mempool admission of X's next tx: its nonce and balance.
                let _ = reader.get_nonce(&Address(X));
                let _ = reader.get_balance(&Address(X));
            }
        });
        app.apply_received(&b5).await;

        assert_eq!(app.applied_tip().await.height, 5, "reorged to B");
        assert_eq!(follower.get_nonce(&Address(X)), 1, "B's X→CAROL ran");
        assert_eq!(
            follower.get_balance(&Address(CAROL)),
            U256::from(1_000u64),
            "CAROL got B's transfer"
        );
        assert!(
            !follower.state_db().accounts.exists(&Address(BOB)),
            "BOB (A only) is not in the working set"
        );
        let restarted = store_backed(&storage);
        assert_eq!(restarted.get_nonce(&Address(X)), 1, "durable X is B's");
        assert_eq!(
            restarted.get_balance(&Address(CAROL)),
            U256::from(1_000u64),
            "durable CAROL is B's"
        );
    }

    /// Two fixture blocks at the same height on the same parent with different
    /// own transactions are two blocks: two hashes, and the shared registry
    /// keeps each body under its own hash. (They used to share one hash, and a
    /// test running alongside could overwrite the other's body.)
    #[test]
    fn fixture_blocks_with_different_bodies_have_different_hashes() {
        let parent = Hash::new([0x77; 32]);
        let to_bob = mk_block_txs(
            2,
            parent,
            Hash::default(),
            VRF_OUT,
            vec![transfer(ALICE, BOB, 1_000, 1)],
        );
        let to_carol = mk_block_txs(
            2,
            parent,
            Hash::default(),
            VRF_OUT,
            vec![transfer(ALICE, CAROL, 1_000, 1)],
        );
        assert_ne!(
            to_bob.header.block_hash, to_carol.header.block_hash,
            "different bodies, different blocks"
        );
        let reg = sealed_registry().lock();
        for (block, to) in [(&to_bob, BOB), (&to_carol, CAROL)] {
            let kept = reg
                .get(&block.header.block_hash)
                .expect("registered under its own hash");
            assert_eq!(kept.transactions.len(), 1);
            assert_eq!(
                kept.transactions.first().and_then(|t| t.to),
                Some(embedded(to)),
                "its own body"
            );
        }
    }

    /// The external reads never change the working set: not its accounts, not
    /// its dirty set, not the state root (the fold covers every RESIDENT
    /// account, so a read that made an account resident could move it).
    #[tokio::test]
    async fn external_reads_leave_the_working_set_unchanged() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let writer = store_backed(&storage);
        writer.set_balance(&Address(BOB), U256::from(7u64));
        writer.set_nonce(&Address(BOB), 5);
        writer.persist_state_changes().await.expect("persist");
        let exec = store_backed(&storage);
        exec.set_balance(&Address(ALICE), U256::from(FUND));
        let before_accounts = exec.state_db().accounts.all_accounts().len();
        let before_root = exec.get_state_root().expect("root");
        assert!(
            !exec.state_db().accounts.exists(&Address(BOB)),
            "BOB only in the store"
        );
        assert_eq!(
            exec.get_balance(&Address(BOB)),
            U256::from(7u64),
            "read through"
        );
        assert_eq!(exec.get_nonce(&Address(BOB)), 5, "read through");
        let _ = exec.get_code_hash(&Address(BOB));
        let _ = exec.get_canonical_account(&Address(BOB));
        assert!(
            !exec.state_db().accounts.exists(&Address(BOB)),
            "a read never makes an account resident"
        );
        assert_eq!(
            exec.state_db().accounts.all_accounts().len(),
            before_accounts
        );
        assert_eq!(exec.get_state_root().expect("root"), before_root);
    }

    /// HIGH-2 (abort path): a reorg that aborts on a bad block must leave the
    /// durable store on the OLD branch — proven across a restart.
    #[tokio::test]
    async fn aborted_reorg_leaves_durable_store_on_old_branch() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");
        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());

        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        let a1 = produce(
            &pa,
            Hash::default(),
            1,
            VRF_OUT,
            vec![transfer(ALICE, BOB, 1_000, 0)],
        )
        .await;
        let a2 = produce(
            &pa,
            a1.header.block_hash,
            2,
            VRF_OUT,
            vec![transfer(ALICE, BOB, 1_000, 1)],
        )
        .await;
        // r1007 S3-3b: a3 (empty) accepts a2, executing its transfer.
        let a3 = produce(&pa, a2.header.block_hash, 3, VRF_OUT, vec![]).await;
        persist(&storage, &a1);
        app.apply_received(&a1).await;
        persist(&storage, &a2);
        app.apply_received(&a2).await;
        persist(&storage, &a3);
        app.apply_received(&a3).await; // store has A: BOB = 2000

        // A B branch whose valid b2 is followed by a bad-root b3.
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        let _b1 = produce(
            &pb,
            Hash::default(),
            1,
            VRF_OUT,
            vec![transfer(ALICE, BOB, 1_000, 0)],
        )
        .await;
        let vrf_b = [0x5B; 32];
        let b2 = produce(
            &pb,
            a1.header.block_hash,
            2,
            vrf_b,
            vec![transfer(ALICE, CAROL, 1_000, 1)],
        )
        .await;
        let b3 = produce(
            &pb,
            b2.header.block_hash,
            3,
            vrf_b,
            vec![transfer(ALICE, CAROL, 1_000, 2)],
        )
        .await;
        // The heavier B tip claims a bogus root.
        let b4_bad = mk_block_txs(
            4,
            b3.header.block_hash,
            Hash::new([0xFF; 32]),
            vrf_b,
            vec![],
        );
        persist(&storage, &b2);
        persist(&storage, &b3);
        persist(&storage, &b4_bad);

        app.fork_choice = Some(fork_choice_returning(b4_bad.header.block_hash));
        app.apply_received(&b4_bad).await; // reorg reapplies b2, b3 in-memory, b4_bad fails → abort

        // Applied tip stayed on A; the durable store was never written during reapply.
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: a3.header.block_hash,
                height: 3
            }
        );
        let restarted = store_backed(&storage);
        assert_eq!(
            restarted.get_balance(&Address(BOB)),
            U256::from(2_000u64),
            "store still on A branch"
        );
        assert_eq!(
            restarted.get_balance(&Address(CAROL)),
            U256::zero(),
            "aborted B branch never persisted"
        );
        // Reward accounts must not carry the aborted B reapply's credits (set_balance
        // deferred under apply → nothing persisted during the aborted reapply).
        assert_eq!(
            restarted.get_balance(&Address(CB)),
            follower.get_balance(&Address(CB)),
            "coinbase reward store matches A branch after abort"
        );
    }

    /// Review finding E (backward-compat side): a DIRECT `set_code` (genesis
    /// init, RPC — no apply in progress, so `defer_persist` is off) still
    /// persists account + code eagerly, exactly as before. The deferral only
    /// engages inside `apply_block`.
    #[tokio::test]
    async fn direct_set_code_persists_eagerly() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let exec = store_backed(&storage);
        let addr = Address([0xCD; 20]);
        let code = vec![0x60u8, 0x2a, 0x60, 0x00, 0x52];

        exec.set_code(&addr, code.clone());
        let code_hash = exec.get_code_hash(&addr);
        // Eagerly durable (no persist_state_changes call needed).
        assert!(
            storage.state.get_account(&addr).expect("get").is_some(),
            "account persisted eagerly"
        );
        assert_eq!(
            storage.state.get_code(&code_hash).expect("get"),
            Some(code),
            "code persisted eagerly"
        );
    }

    /// With no registry-sync attached the hook is inert (steps 2–4 unaffected).
    #[tokio::test]
    async fn registry_sync_absent_is_noop() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec, storage);
        app.maybe_sync_registry(800, Some(1)).await; // must not panic / do anything
    }

    // ========================================================================
    // STEP 6 — two-node divergence harness.
    //
    // A "producer" executor builds a chain exactly as node/src/producer.rs does
    // (set block context → execute txs → credit the deterministic basic reward →
    // state_root → seal a v2 header). A "follower" — a CanonicalApplicator over an
    // INDEPENDENT executor + store — applies each block via apply_received. The
    // harness asserts the follower reproduces the producer's state_root at EVERY
    // height (invariant I2), rejects a corrupted block (I3), and CONVERGES to the
    // producer after a reorg. Uses real value-transfer transactions (not just
    // rewards) so the full execute→verify pipeline is exercised across nodes.
    // ========================================================================

    const ALICE: [u8; 20] = [0xAA; 20];
    const BOB: [u8; 20] = [0xBB; 20];
    const FUND: u128 = 1_000_000_000_000_000_000; // 1e18 wei

    /// Address → PublicKey embedding that `Address::from_public_key` round-trips
    /// back to the same address (the EVM-address shape the node uses for tx.from).
    fn embedded(addr: [u8; 20]) -> PublicKey {
        let mut b = [0u8; 32];
        b[..20].copy_from_slice(&addr);
        PublicKey::new(b)
    }

    /// A value-transfer transaction from `from` to `to` (executor trusts tx.from).
    fn transfer(from: [u8; 20], to: [u8; 20], value: u128, nonce: u64) -> Transaction {
        Transaction {
            nonce,
            from: embedded(from),
            to: Some(embedded(to)),
            value,
            gas_limit: 21_000,
            gas_price: 1_000_000_000,
            signature: Signature::new([1; 64]),
            chain_id: Some(40204),
            ..Default::default()
        }
    }

    /// Build a v2 block carrying `txs` (state_root supplied by the producer).
    fn mk_block_txs(
        height: u64,
        parent: Hash,
        state_root: Hash,
        vrf: [u8; 32],
        txs: Vec<Transaction>,
    ) -> Block {
        let b = BlockBuilder::new()
            .version(2)
            .height(height)
            .parent(parent)
            .coinbase(CB)
            .timestamp(1000)
            .vrf_reveal(VrfProof {
                proof: vec![],
                output: Hash::new(vrf),
            })
            .transactions(txs)
            .state_root(state_root)
            .build_unhashed();
        finish_fixture(b)
    }

    /// Produce a block on `exec` the way node/src/producer.rs does (r1007
    /// S3-3b): it carries `txs` and commits the execution of its accepted
    /// mergeset (its parent's txs and the emission) on `exec`'s post(SP).
    /// Advances `exec` to the post-block state.
    async fn produce(
        exec: &Executor,
        parent: Hash,
        height: u64,
        vrf: [u8; 32],
        txs: Vec<Transaction>,
    ) -> Block {
        seal_mergeset(
            exec,
            mk_block_txs(height, parent, Hash::default(), vrf, txs),
        )
        .await
    }

    /// A funded producer executor + a funded follower (applicator over an
    /// independent exec/store). Both start from the identical genesis state.
    fn two_nodes() -> (
        Arc<Executor>,
        CanonicalApplicator,
        Arc<Executor>,
        Arc<StorageManager>,
        tempfile::TempDir,
    ) {
        let producer = Arc::new(Executor::new(Arc::new(StateDB::new())));
        producer.set_balance(&Address(ALICE), U256::from(FUND));

        let (follower, storage, dir) = fresh();
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        // Construct the applicator AFTER funding so its genesis base snapshot
        // reflects the shared funded state.
        let app = CanonicalApplicator::new(follower.clone(), storage.clone());
        (producer, app, follower, storage, dir)
    }

    /// A transaction that carries the inference operation's selector but
    /// reverts (no such model).
    fn reverting_inference(from: [u8; 20], nonce: u64) -> Transaction {
        let mut data = vec![0x02, 0x00, 0x00, 0x00];
        data.extend_from_slice(&[0x5A; 32]);
        Transaction {
            nonce,
            from: embedded(from),
            to: Some(embedded(BOB)),
            value: 0,
            gas_limit: 100_000,
            gas_price: 1_000_000_000,
            data,
            signature: Signature::new([1; 64]),
            chain_id: Some(40204),
            ..Default::default()
        }
    }

    /// Produce on `exec` with the reward rule selected for `activation`, the
    /// way the producer does (execute → reward from the executed receipts →
    /// settle → root).
    async fn produce_gated(
        exec: &Executor,
        height: u64,
        txs: Vec<Transaction>,
        activation: Option<u64>,
    ) -> (Block, citrate_economics::BlockReward) {
        exec.set_block_context(BlockContext {
            coinbase: CB,
            prevrandao: VRF_OUT,
            block_hashes: std::collections::HashMap::new(),
            gas_limit: None,
        });
        let provisional = mk_block_txs(
            height,
            Hash::default(),
            Hash::default(),
            VRF_OUT,
            txs.clone(),
        );
        let mut receipts = Vec::new();
        for tx in &txs {
            receipts.push(
                exec.execute_transaction(&provisional, tx)
                    .await
                    .expect("producer tx must execute"),
            );
        }
        let calc = RewardCalculator::new(canonical_reward_config());
        let reward = canonical_block_reward_at(&calc, &provisional, &receipts, activation)
            .expect("canonical reward");
        for (addr, amt) in [
            (Address(CB), reward.validator_reward),
            (Address(TREASURY_ADDR), reward.treasury_reward),
        ] {
            let bal = exec.get_balance(&addr);
            exec.set_balance(&addr, bal + amt);
        }
        let root = exec.calculate_state_root();
        (
            mk_block_txs(height, Hash::default(), root, VRF_OUT, txs),
            reward,
        )
    }

    /// Receiver-side application with the reward rule selected for `activation`.
    async fn receive_gated(
        exec: &Executor,
        block: &Block,
        activation: Option<u64>,
    ) -> Result<Hash, ExecutionError> {
        let calc = RewardCalculator::new(canonical_reward_config());
        let reward = |b: &Block, r: &[citrate_execution::types::TransactionReceipt]| {
            let rw = canonical_block_reward_at(&calc, b, r, activation)
                .map_err(|e| ExecutionError::RewardSettlement(e.to_string()))?;
            Ok(vec![
                (Address(b.header.coinbase), rw.validator_reward),
                (Address(TREASURY_ADDR), rw.treasury_reward),
            ])
        };
        exec.apply_block(block, block.header.coinbase, &reward)
            .await
    }

    fn funded_exec() -> Executor {
        let e = Executor::new(Arc::new(StateDB::new()));
        e.set_balance(&Address(ALICE), U256::from(FUND));
        e
    }

    /// At/after the supply hardening height, reverted calls carrying the
    /// inference selector mint no bonus; producer and receiver agree on the
    /// root. Below it, the legacy mint is reproduced exactly.
    #[tokio::test]
    async fn reward_gate_reverted_selector_calls_mint_nothing_after_activation() {
        let txs: Vec<_> = (0..5).map(|n| reverting_inference(ALICE, n)).collect();
        let base = U256::from(10u64) * U256::from(10u64).pow(U256::from(18u64));

        // Active.
        let producer = funded_exec();
        let (block, reward) = produce_gated(&producer, 7, txs.clone(), Some(1)).await;
        assert_eq!(reward.total_reward, base, "no bonus for reverted calls");
        let receiver = funded_exec();
        let got = receive_gated(&receiver, &block, Some(1))
            .await
            .expect("receiver reproduces the gated root");
        assert_eq!(got, block.state_root);
        // A receiver on the legacy rule rejects the gated block (different mint).
        let legacy_receiver = funded_exec();
        assert!(matches!(
            receive_gated(&legacy_receiver, &block, None).await,
            Err(ExecutionError::StateRootMismatch { .. })
        ));

        // Below the height (and unset): the legacy mint, byte-identical replay.
        for activation in [None, Some(8)] {
            let producer = funded_exec();
            let (block, reward) = produce_gated(&producer, 7, txs.clone(), activation).await;
            let centi = U256::from(10u64).pow(U256::from(16u64));
            assert_eq!(reward.total_reward, base + centi * U256::from(5u8));
            let receiver = funded_exec();
            assert_eq!(
                receive_gated(&receiver, &block, activation)
                    .await
                    .expect("replays"),
                block.state_root
            );
        }
    }

    /// A reward function that errors rejects the block and leaves world state
    /// untouched (fail closed).
    #[tokio::test]
    async fn reward_fn_error_rejects_block_and_reverts_state() {
        let producer = funded_exec();
        let (block, _) =
            produce_gated(&producer, 7, vec![reverting_inference(ALICE, 0)], Some(1)).await;
        let receiver = funded_exec();
        let before = receiver.calculate_state_root();
        let failing = |_: &Block, _: &[citrate_execution::types::TransactionReceipt]| {
            Err(ExecutionError::RewardSettlement("uncomputable".into()))
        };
        assert!(matches!(
            receiver
                .apply_block(&block, block.header.coinbase, &failing)
                .await,
            Err(ExecutionError::RewardSettlement(_))
        ));
        assert_eq!(receiver.calculate_state_root(), before, "state reverted");
        assert_eq!(receiver.get_balance(&Address(ALICE)), U256::from(FUND));
    }

    #[tokio::test]
    async fn two_node_state_root_parity_with_transactions() {
        let (producer, app, follower, storage, _dir) = two_nodes();

        let mut parent = Hash::default();
        for h in 1..=3u64 {
            // Producer builds block h with a transfer alice → bob.
            let tx = transfer(ALICE, BOB, 1_000, h - 1);
            let block = produce(&producer, parent, h, VRF_OUT, vec![tx]).await;
            let producer_root = block.state_root;

            // Follower ingests it exactly as the receive path does.
            persist(&storage, &block);
            assert!(
                matches!(
                    app.apply_received(&block).await,
                    ApplyOutcome::Applied { .. }
                ),
                "follower must apply block {h}"
            );

            // I2: the follower reproduced the producer's state root at this height.
            assert_eq!(
                follower.calculate_state_root(),
                producer_root,
                "state root parity at height {h}"
            );
            parent = block.header.block_hash;
        }

        // Balances agree across the two independent executors.
        assert_eq!(
            producer.get_balance(&Address(BOB)),
            follower.get_balance(&Address(BOB))
        );
        // r1007 S3-3b: block h executes block h-1's transfer; block 3's is
        // included, not yet executed.
        assert_eq!(follower.get_balance(&Address(BOB)), U256::from(2_000u64));
        assert_eq!(app.applied_tip().await.height, 3);
    }

    #[tokio::test]
    async fn follower_rejects_corrupted_state_root() {
        let (producer, mut app, follower, storage, _dir) = two_nodes();

        // The genuine block, and a malicious variant flipping the committed root.
        // (Distinct VRF so it is a genuine sibling, not the same block hash.)
        let good = produce(
            &producer,
            Hash::default(),
            1,
            VRF_OUT,
            vec![transfer(ALICE, BOB, 1_000, 0)],
        )
        .await;
        let corrupt = mk_block_txs(
            1,
            Hash::default(),
            Hash::new([0xFF; 32]),
            [0x5B; 32],
            vec![transfer(ALICE, BOB, 1_000, 0)],
        );
        let root_before = follower.calculate_state_root();

        // The corrupt block is admitted + persisted (structure/sig pass), then
        // execute-on-receive verifies its state root and REJECTS it.
        persist(&storage, &corrupt);
        assert!(matches!(
            app.apply_received(&corrupt).await,
            ApplyOutcome::Rejected(_)
        ));

        // I3: rejected block leaves the follower byte-identical + tip unmoved.
        assert_eq!(follower.calculate_state_root(), root_before);
        assert_eq!(app.applied_tip().await.height, 0);
        assert_eq!(follower.get_balance(&Address(BOB)), U256::zero());

        // Fork choice routes around the rejected block to the valid sibling
        // (which forks at genesis): the follower reorgs onto it and converges.
        persist(&storage, &good);
        app.fork_choice = Some(fork_choice_returning(good.header.block_hash));
        assert!(matches!(
            app.apply_received(&good).await,
            ApplyOutcome::Applied { .. }
        ));
        assert_eq!(follower.calculate_state_root(), good.state_root);
        // r1007 S3-3b: good's transfer runs when its child accepts it.
        assert_eq!(follower.get_balance(&Address(BOB)), U256::zero());
        let child = produce(&producer, good.header.block_hash, 2, VRF_OUT, vec![]).await;
        persist(&storage, &child);
        assert!(matches!(
            app.apply_received(&child).await,
            ApplyOutcome::Applied { .. }
        ));
        assert_eq!(follower.get_balance(&Address(BOB)), U256::from(1_000u64));
    }

    #[tokio::test]
    async fn two_nodes_converge_after_reorg() {
        let (producer, mut app, follower, storage, _dir) = two_nodes();

        // Shared block a1 (both nodes apply it).
        let a1 = produce(
            &producer,
            Hash::default(),
            1,
            VRF_OUT,
            vec![transfer(ALICE, BOB, 1_000, 0)],
        )
        .await;
        persist(&storage, &a1);
        app.apply_received(&a1).await;

        // A branch continues on the producer's a1 state: a2.
        let a2 = produce(
            &producer,
            a1.header.block_hash,
            2,
            VRF_OUT,
            vec![transfer(ALICE, BOB, 1_000, 1)],
        )
        .await;
        persist(&storage, &a2);
        app.apply_received(&a2).await;
        assert_eq!(
            follower.calculate_state_root(),
            a2.state_root,
            "follower on the A branch"
        );

        // Now a heavier B branch appears, forking at a1. Rebuild the producer's
        // state to a1 (fresh exec) and produce b2, b3 with a DISTINCT vrf.
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        let b1 = produce(
            &pb,
            Hash::default(),
            1,
            VRF_OUT,
            vec![transfer(ALICE, BOB, 1_000, 0)],
        )
        .await;
        assert_eq!(
            b1.header.block_hash, a1.header.block_hash,
            "b1 == a1 (shared)"
        );
        let vrf_b = [0x5B; 32];
        let b2 = produce(
            &pb,
            a1.header.block_hash,
            2,
            vrf_b,
            vec![transfer(ALICE, BOB, 2_000, 1)],
        )
        .await;
        let b3 = produce(
            &pb,
            b2.header.block_hash,
            3,
            vrf_b,
            vec![transfer(ALICE, BOB, 2_000, 2)],
        )
        .await;
        persist(&storage, &b2);
        persist(&storage, &b3);

        // Follower's fork choice now selects the B tip → it reorgs and converges.
        app.fork_choice = Some(fork_choice_returning(b3.header.block_hash));
        app.apply_received(&b3).await;

        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: b3.header.block_hash,
                height: 3
            }
        );
        // I2 after reorg: follower state == producer's B-branch state at the tip.
        assert_eq!(
            follower.calculate_state_root(),
            b3.state_root,
            "converged to B branch"
        );
        assert_eq!(
            follower.get_balance(&Address(BOB)),
            pb.get_balance(&Address(BOB))
        );
    }

    // ========================================================================
    // VALIDATOR-S1 §R' — CROSS-BOUNDARY CROSS-POLICY REORG (test (b)).
    //
    // Store-backed. The follower applies branch A across the snapshot boundary
    // S(1)=800 under reward policy_A (share 2500 bps), then reorgs to a heavier
    // branch B whose post-boundary blocks were produced under policy_B (5000 bps).
    // The in-loop policy re-sync (fix #2) must re-materialize the reward policy at
    // S(1) DURING the reorg reapply so branches 801'/802' settle with policy_B and
    // reproduce B's roots; without it the stale policy_A would mis-settle and the
    // reorg would be REJECTED (root mismatch) — so this test fails if fix #2 regresses.
    // Cross-policy is scripted by a state-marker hook (CAROL is a B-only recipient).
    // ========================================================================
    const PROPOSER: [u8; 32] = [0x5A; 32];
    const REG: [u8; 20] = [0x99; 20];

    fn rprime_policy(bps: u64) -> citrate_execution::block_rewards::EpochRewardPolicy {
        let mut staker_of = std::collections::HashMap::new();
        staker_of.insert(PROPOSER, CB); // coinbase == registered staker (§R' 3c)
        citrate_execution::block_rewards::EpochRewardPolicy {
            epoch: 1,
            snapshot_height: 800,
            activation_height: 800,
            registry: REG,
            reward_minter: citrate_execution::block_rewards::REWARD_MINTER_ADDRESS,
            priority_fee_share_bps: bps,
            block_subsidy: U256::zero(),
            staker_of,
        }
    }

    /// A type-2 (EIP-1559) priority transfer: over_base=900, tip cap=250 → tip 250.
    fn prio_tx(from: [u8; 20], to: [u8; 20], nonce: u64, seed: u8) -> Transaction {
        let base = citrate_execution::block_rewards::CANONICAL_BASE_FEE_PER_GAS;
        let mut hb = [0u8; 32];
        hb[0] = seed;
        let mut tx = Transaction {
            hash: Hash::new(hb),
            nonce,
            from: embedded(from),
            to: Some(embedded(to)),
            value: 500,
            gas_limit: 100_000,
            gas_price: base + 900,
            signature: Signature::new([1; 64]),
            chain_id: Some(40204),
            eth_tx_type: 2,
            max_fee_per_gas: Some(base + 900),
            max_priority_fee_per_gas: Some(250),
            ..Default::default()
        };
        tx.determine_type();
        tx
    }

    /// Seal a v2 §R' block committing proposer + coinbase + canonical base fee.
    fn seal_rprime(
        height: u64,
        parent: Hash,
        root: Hash,
        vrf: [u8; 32],
        txs: Vec<Transaction>,
    ) -> Block {
        let b = BlockBuilder::new()
            .version(2)
            .height(height)
            .parent(parent)
            .coinbase(CB)
            .proposer(PublicKey::new(PROPOSER))
            // r1007 G9: one slot per height (a timestamp shared with the parent is invalid).
            .timestamp(1000 + height)
            .base_fee_per_gas(citrate_execution::block_rewards::CANONICAL_BASE_FEE_PER_GAS)
            .vrf_reveal(VrfProof {
                proof: vec![],
                output: Hash::new(vrf),
            })
            .transactions(txs)
            .state_root(root)
            .build_unhashed();
        finish_fixture(b)
    }

    /// Produce a §R' block as the producer seals it (r1007 S3-3b): its accepted
    /// mergeset executed and settled (basic + §R') on `exec`'s current policy.
    async fn produce_rprime(
        exec: &Executor,
        parent: Hash,
        height: u64,
        vrf: [u8; 32],
        txs: Vec<Transaction>,
    ) -> Block {
        seal_mergeset(exec, seal_rprime(height, parent, Hash::default(), vrf, txs)).await
    }

    /// A cross-policy hook: reads a state MARKER (CAROL, a B-only recipient) to
    /// decide the epoch — 5000 bps once branch B's boundary block has credited
    /// CAROL, else 2500. Simulates the registry-contract state differing per branch.
    fn cross_policy_hook(exec: Arc<Executor>) -> impl Fn() {
        move || {
            let bps = if on_branch_b(&exec) { 5000 } else { 2500 };
            *exec.reward_policy_handle().write() = Some(rprime_policy(bps));
        }
    }

    /// The simulated per-branch registry state the cross-policy hooks read:
    /// CAROL (a B-only recipient) has been paid, or the block the executor
    /// last executed is a B block (B blocks carry the VRF output 0x5B..).
    /// r1007 S3-3b: the boundary block's own transfer to CAROL now runs one
    /// block later, so at the boundary only B's block context tells the
    /// branches apart (both boundary blocks accept the same shared s799).
    fn on_branch_b(exec: &Executor) -> bool {
        exec.get_balance(&Address(CAROL)) > U256::zero()
            || exec.get_block_context().prevrandao == [0x5B; 32]
    }

    /// SRP-S4 — reorg registry-storage purity GUARD (result: PASSES; REFUTES a hypothesis).
    ///
    /// Built to confirm the hypothesis that block-5,406 was the fork/reorg reapply
    /// failing to reconstruct the `ValidatorRegistry`'s REVM-written creditReward STORAGE
    /// (the existing cross-policy reorg tests use a CODELESS registry and never exercise
    /// it). Here REG has code that accumulates each vested `msg.value` into slot 0
    /// (`SSTORE(0, SLOAD(0)+CALLVALUE)`), so every §R' `creditReward` writes registry
    /// storage. Branch A vests once (REG.slot0 = vestA); heavier branch B vests twice
    /// (2·vestA) then an empty tip (the 5,406 analog); reorg A→B; a COLD fold of the
    /// durable store (what a from-genesis cold-sync does) must reproduce B's tip root.
    ///
    /// RESULT (main, 2026-07-23): **PASSES** — the reorg reconciles registry STORAGE
    /// correctly (in-memory AND durable store both show branch B's slot; cold_root ==
    /// b3.root). This REFUTES the registry-storage-non-reconciliation hypothesis: a
    /// simple fork/reorg is pure. Kept as a regression guard. The real 5,406 divergence
    /// is a subtler fork case (deeper/nested reorg, restart-in-reorg, or produce-after-
    /// competitor) — still open (planset WP-1.2).
    #[tokio::test]
    async fn srp_s4_reorg_reconciles_registry_storage_not_just_balance() {
        // REG runtime: slot0 += CALLVALUE on every (payable) call — a minimal stand-in
        // for creditReward's bonded-stake/vestedRewards SSTOREs.
        //   CALLVALUE PUSH1 0 SLOAD ADD PUSH1 0 SSTORE STOP
        let reg_code = vec![0x34, 0x60, 0x00, 0x54, 0x01, 0x60, 0x00, 0x55, 0x00];

        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower.set_code(&Address(REG), reg_code.clone());
        follower.set_validator_activation_height(800);
        *follower.reward_policy_handle().write() = Some(rprime_policy(5000));
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");

        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());
        // Fixed policy through the reapply (no cross-policy flip — isolate REG storage).
        let f = follower.clone();
        app.registry_policy_resync = Some(Arc::new(move |_h| {
            *f.reward_policy_handle().write() = Some(rprime_policy(5000));
            Box::pin(async { Ok(()) })
        }));

        // Shared a1 (empty), branch A a2 (one priority tx → one §R' vest → REG.slot0 = vestA).
        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        pa.set_code(&Address(REG), reg_code.clone());
        pa.set_validator_activation_height(800);
        *pa.reward_policy_handle().write() = Some(rprime_policy(5000));
        let a1 = produce_rprime(&pa, Hash::default(), 799, VRF_OUT, vec![]).await;
        let a2 = produce_rprime(
            &pa,
            a1.header.block_hash,
            800,
            VRF_OUT,
            vec![prio_tx(ALICE, CAROL, 0, 0xA0)],
        )
        .await;
        persist(&storage, &a1);
        app.apply_received(&a1).await;
        persist(&storage, &a2);
        app.apply_received(&a2).await;

        // Heavier branch B off a1: b2 (TWO priority txs → vestB = 2·vestA), then an empty
        // b3 (the 5,406 analog — no vest, root just re-folds REG's storage).
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        pb.set_code(&Address(REG), reg_code.clone());
        pb.set_validator_activation_height(800);
        *pb.reward_policy_handle().write() = Some(rprime_policy(5000));
        let _b1 = produce_rprime(&pb, Hash::default(), 799, VRF_OUT, vec![]).await;
        let vrf_b = [0x5B; 32];
        let b2 = produce_rprime(
            &pb,
            a1.header.block_hash,
            800,
            vrf_b,
            vec![
                prio_tx(ALICE, CAROL, 0, 0xB0),
                prio_tx(ALICE, DAVE, 1, 0xB1),
            ],
        )
        .await;
        let b3 = produce_rprime(&pb, b2.header.block_hash, 801, vrf_b, vec![]).await;
        persist(&storage, &b2);
        persist(&storage, &b3);

        app.fork_choice = Some(fork_choice_returning(b3.header.block_hash));
        app.apply_received(&b3).await;
        assert_eq!(app.applied_tip().await.height, 801, "reorged to branch B");
        assert_eq!(
            follower.calculate_state_root(),
            b3.state_root,
            "in-memory follower converged to branch B's tip root after the reorg"
        );

        // THE ORACLE: a from-genesis cold-sync folds the DURABLE STORE. Hydrate a cold
        // StateDB from the store exactly as node boot / state-digest does, then fold.
        let cold = StateDB::new();
        for (addr, acct) in storage.state.get_all_accounts().expect("get_all_accounts") {
            cold.accounts.load_account(addr, acct);
        }
        for ((addr, key), val) in storage.state.get_all_storage().expect("get_all_storage") {
            cold.set_storage(addr, key.as_bytes().to_vec(), val.as_bytes().to_vec());
        }
        let cold_root = cold.calculate_state_root();

        // Sanity: the vest actually fired and the branches differ (else the guard is vacuous).
        let k0 = vec![0u8; 32];
        assert!(
            pb.get_balance(&Address(REG)) > pa.get_balance(&Address(REG)),
            "branch B vested more than A"
        );
        assert_ne!(
            pa.state_db().get_storage(&Address(REG), &k0),
            pb.state_db().get_storage(&Address(REG), &k0),
            "precondition: branches A and B wrote DIFFERENT registry storage via creditReward"
        );

        // RESULT (main, 2026-07-23): PASSES. The reorg reconciles the registry's
        // creditReward STORAGE (not just its balance): both the in-memory follower and a
        // cold fold of the durable store show branch B's slot value, and cold_root ==
        // b3.state_root. This REFUTES the hypothesis that block-5,406 was registry-storage
        // non-reconciliation. Retained as a regression GUARD for reorg registry-storage
        // purity. The real 5,406 divergence is a subtler fork/reorg case (this simple
        // A→B reorg is pure) — still open (planset WP-1.2).
        assert_eq!(
            cold_root, b3.state_root,
            "reorg registry-storage purity guard: a cold fold of the reorged store must \
             reproduce branch B's committed tip root (registry creditReward storage reconciled)"
        );
    }

    /// SRP-S4 WP-1.2′ variant #1 — PRODUCE-AFTER-COMPETITOR.
    ///
    /// The live 5,406 producer committed a root a clean forward execution can't reproduce.
    /// The one path the receive-reorg guard above does NOT cover: a node that RECEIVES a
    /// competing branch, reorgs to it, THEN *produces* the next canonical block from its
    /// post-reorg in-memory state. If that in-memory state diverges from a clean forward
    /// execution (even though its committed root matched), the produced block seals an
    /// impure root — exactly the 5,406 signature. Here the produced block VESTS (a §R'
    /// creditReward on top of the reorged registry storage), and we compare the
    /// reorg-then-produce root to a clean forward producer's root for the same block.
    #[tokio::test]
    async fn srp_s4_produce_after_competitor_reorg_is_pure() {
        let reg_code = vec![0x34, 0x60, 0x00, 0x54, 0x01, 0x60, 0x00, 0x55, 0x00];
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower.set_code(&Address(REG), reg_code.clone());
        follower.set_validator_activation_height(800);
        *follower.reward_policy_handle().write() = Some(rprime_policy(5000));
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");
        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());
        let f = follower.clone();
        app.registry_policy_resync = Some(Arc::new(move |_h| {
            *f.reward_policy_handle().write() = Some(rprime_policy(5000));
            Box::pin(async { Ok(()) })
        }));

        // Branch A (applied): a799 + a800 (one vest).
        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        pa.set_code(&Address(REG), reg_code.clone());
        pa.set_validator_activation_height(800);
        *pa.reward_policy_handle().write() = Some(rprime_policy(5000));
        let a799 = produce_rprime(&pa, Hash::default(), 799, VRF_OUT, vec![]).await;
        let a800 = produce_rprime(
            &pa,
            a799.header.block_hash,
            800,
            VRF_OUT,
            vec![prio_tx(ALICE, CAROL, 0, 0xA0)],
        )
        .await;
        persist(&storage, &a799);
        app.apply_received(&a799).await;
        persist(&storage, &a800);
        app.apply_received(&a800).await;

        // Heavier branch B: b800 (two vests) + b801 (empty). Clean producer pb builds it.
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        pb.set_code(&Address(REG), reg_code.clone());
        pb.set_validator_activation_height(800);
        *pb.reward_policy_handle().write() = Some(rprime_policy(5000));
        let _b1 = produce_rprime(&pb, Hash::default(), 799, VRF_OUT, vec![]).await;
        let vrf_b = [0x5B; 32];
        let b800 = produce_rprime(
            &pb,
            a799.header.block_hash,
            800,
            vrf_b,
            vec![
                prio_tx(ALICE, CAROL, 0, 0xB0),
                prio_tx(ALICE, DAVE, 1, 0xB1),
            ],
        )
        .await;
        let b801 = produce_rprime(&pb, b800.header.block_hash, 801, vrf_b, vec![]).await;
        persist(&storage, &b800);
        persist(&storage, &b801);

        // Reorg the follower A → B.
        app.fork_choice = Some(fork_choice_returning(b801.header.block_hash));
        app.apply_received(&b801).await;
        assert_eq!(app.applied_tip().await.height, 801, "reorged to B");

        // PRODUCE-AFTER-REORG: the follower seals b802 (a VESTING block) from its post-reorg
        // in-memory state. ALICE nonce is 2 after B's two txs.
        let vest_tx = prio_tx(ALICE, CAROL, 2, 0xC0);
        let b802_reorg = produce_rprime(
            &follower,
            b801.header.block_hash,
            802,
            vrf_b,
            vec![vest_tx.clone()],
        )
        .await;

        // Clean forward producer pb seals the SAME b802 from clean state.
        let b802_clean =
            produce_rprime(&pb, b801.header.block_hash, 802, vrf_b, vec![vest_tx]).await;

        assert_eq!(
            b802_reorg.state_root, b802_clean.state_root,
            "SRP-S4 PRODUCE-AFTER-COMPETITOR: a block PRODUCED from post-reorg state sealed a \
             root that a clean forward execution does not reproduce — the reorged in-memory \
             state diverged from committed state despite a matching tip root. This is the \
             block-5,406 signature (produce-after-reorg impurity)."
        );
    }

    /// SRP-S4 ROOT CAUSE (RED) — the RPC `simulate_transaction` path races the block
    /// producer's state-root fold on the SHARED `state_db`.
    ///
    /// `Executor::simulate_transaction` (executor.rs:1808) takes ONLY `exec_lock`, then
    /// `snapshot()` → `set_balance(from, u128::MAX)` → execute → `restore()` on the
    /// shared committed state. Its own comment says these overrides "must not be
    /// observable to concurrent workers." But the producer's `settle_block_rewards` +
    /// `calculate_state_root` (producer.rs) take ONLY `advance_lock` — a DISJOINT lock —
    /// and `Executor::calculate_state_root` takes no lock at all. So an `eth_call` /
    /// `eth_estimateGas` landing during a block build DOES let the producer's fold
    /// observe the simulation's transient `u128::MAX` sender balance and seal it into the
    /// committed root — a root no cold-sync re-executing the block can reproduce. Empty
    /// blocks are maximally exposed (the build holds no `exec_lock` section at all), the
    /// reward math stays pure, and the wedge height is set by WHEN an RPC call coincides
    /// with production — exactly the block-5,406 non-injective wedge, and why every
    /// SERIAL reproduction (and every prior SRP fix) missed it.
    ///
    /// This test hammers `simulate_transaction` concurrently while the producer folds the
    /// root, and asserts the fold NEVER observes a value other than the honest committed
    /// root. RED on `main` (the fold sees the phantom); GREEN once simulation runs on an
    /// ISOLATED state that never touches the shared consensus `state_db`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn srp_s4_rpc_simulate_races_producer_state_root_fold() {
        let exec = Arc::new(Executor::new(Arc::new(StateDB::new())));
        exec.set_balance(&Address(CB), U256::from(1_000_000u64));
        exec.set_balance(&Address([0x11u8; 20]), U256::from(500u64));
        let honest = exec.calculate_state_root();

        // A block + a tx that an RPC eth_call / eth_estimateGas would simulate. The
        // simulate path overrides the SENDER's balance to u128::MAX on the shared state.
        let block = seal_rprime(1, Hash::default(), Hash::default(), VRF_OUT, vec![]);
        let sim_tx = prio_tx([0x77u8; 20], CAROL, 0, 0xEE);

        // RPC hammer: many concurrent eth_call-equivalent simulations.
        let e2 = exec.clone();
        let blk = block.clone();
        let stx = sim_tx.clone();
        let hammer = tokio::spawn(async move {
            for _ in 0..8000 {
                let _ = e2.simulate_transaction(&blk, &stx).await;
            }
        });

        // Producer's fold: the committed state is FIXED, so every fold MUST equal `honest`.
        let mut torn: Option<Hash> = None;
        for _ in 0..8000 {
            let r = exec.calculate_state_root();
            if r != honest {
                torn = Some(r);
                break;
            }
            tokio::task::yield_now().await;
        }
        let _ = hammer.await;

        assert!(
            torn.is_none(),
            "SRP-S4 ROOT CAUSE: the producer's state-root fold observed a TORN root {torn:?} != \
             the honest committed root {honest} while a concurrent RPC simulate_transaction ran. \
             simulate takes exec_lock (executor.rs:1808); the producer's fold takes only \
             advance_lock — DISJOINT — so simulate's transient u128::MAX sender balance is folded \
             into the committed root, which no cold-sync reproduces. This is the block-5,406 \
             non-injective wedge; height is set by WHEN an eth_call coincides with production."
        );
    }

    /// Store-backed follower seeded at height 798, then advanced through a SHARED
    /// applied block s799 (height 799) + a losing branch A (empty blocks 800, 801).
    /// The fork point is s799 — an APPLIED block whose ring snapshot captures the
    /// basic-reward accounts (coinbase, treasury) — so the reorg reapply reads their
    /// correct fork values from memory (no stale store read-through). Branch A carries
    /// NO priority fees, so the durable store holds NO §R' (registry) state before the
    /// winning branch B vests — B reapply reads registry = 0 cleanly. Returns the wired
    /// applicator, follower, storage, and the s799 fork hash.
    async fn setup_cross_policy() -> (
        CanonicalApplicator,
        Arc<Executor>,
        Arc<StorageManager>,
        Hash,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");
        let a798 = seal_rprime(798, Hash::default(), Hash::default(), VRF_OUT, vec![]);
        persist(&storage, &a798);
        storage
            .blocks
            .put_applied_tip(&a798.header.block_hash, 798)
            .expect("seed tip");
        follower.set_validator_activation_height(800);
        *follower.reward_policy_handle().write() = Some(rprime_policy(2500)); // epoch E-1

        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());
        let h_full = cross_policy_hook(follower.clone());
        app.registry_sync = Some(Arc::new(move |_h, _ts| {
            h_full();
            Box::pin(async { Ok(1usize) })
        }));
        let h_pol = cross_policy_hook(follower.clone());
        app.registry_policy_resync = Some(Arc::new(move |_h| {
            h_pol();
            Box::pin(async { Ok(()) })
        }));

        // Shared block s799 + losing branch A (empty → basic rewards only, no §R' vest).
        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        pa.set_validator_activation_height(800);
        *pa.reward_policy_handle().write() = Some(rprime_policy(2500));
        let s799 = produce_rprime(&pa, a798.header.block_hash, 799, VRF_OUT, vec![]).await;
        let a800 = produce_rprime(&pa, s799.header.block_hash, 800, VRF_OUT, vec![]).await;
        let a801 = produce_rprime(&pa, a800.header.block_hash, 801, VRF_OUT, vec![]).await;

        persist(&storage, &s799);
        assert!(
            matches!(
                app.apply_received(&s799).await,
                ApplyOutcome::Applied { .. }
            ),
            "s799"
        );
        persist(&storage, &a800);
        assert!(
            matches!(
                app.apply_received(&a800).await,
                ApplyOutcome::Applied { .. }
            ),
            "a800"
        );
        persist(&storage, &a801);
        assert!(
            matches!(
                app.apply_received(&a801).await,
                ApplyOutcome::Applied { .. }
            ),
            "a801"
        );
        assert_eq!(
            follower.calculate_state_root(),
            a801.state_root,
            "follower on branch A"
        );
        assert_eq!(
            follower.get_balance(&Address(REG)),
            U256::zero(),
            "branch A vested no §R' share"
        );
        (app, follower, storage, s799.header.block_hash, dir)
    }

    /// Produce branch B off `s799`: b800 (policy 2500, crosses S(1)), then b801/b802
    /// under policy 5000 — each a priority-fee transfer ALICE → CAROL (the B marker).
    async fn produce_branch_b(s799: Hash) -> (Block, Block, Block) {
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        pb.set_validator_activation_height(800);
        *pb.reward_policy_handle().write() = Some(rprime_policy(2500));
        // Replay the shared s799 so pb's state matches the fork point.
        let _s = replay_sealed(&pb, s799).await;
        let vrf_b = [0x5B; 32];
        let b800 =
            produce_rprime(&pb, s799, 800, vrf_b, vec![prio_tx(ALICE, CAROL, 0, 0xB0)]).await;
        *pb.reward_policy_handle().write() = Some(rprime_policy(5000)); // epoch-E governs post-boundary
        let b801 = produce_rprime(
            &pb,
            b800.header.block_hash,
            801,
            vrf_b,
            vec![prio_tx(ALICE, CAROL, 1, 0xB1)],
        )
        .await;
        let b802 = produce_rprime(
            &pb,
            b801.header.block_hash,
            802,
            vrf_b,
            vec![prio_tx(ALICE, CAROL, 2, 0xB2)],
        )
        .await;
        (b800, b801, b802)
    }

    #[tokio::test]
    async fn reorg_across_snapshot_reproduces_cross_policy_branch() {
        let (mut app, follower, storage, s799, _dir) = setup_cross_policy().await;
        let (b800, b801, b802) = produce_branch_b(s799).await;

        persist(&storage, &b800);
        persist(&storage, &b801);
        persist(&storage, &b802);
        app.fork_choice = Some(fork_choice_returning(b802.header.block_hash));
        let outcome = app.apply_received(&b802).await;
        assert!(
            matches!(outcome, ApplyOutcome::Applied { .. }),
            "b802 outcome: {outcome:?}"
        );

        // Converged to B: only possible if the in-loop policy re-sync flipped 2500→5000
        // at S(1) so 801'/802' settled with policy_B and reproduced B's roots.
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: b802.header.block_hash,
                height: 802
            }
        );
        assert_eq!(
            follower.calculate_state_root(),
            b802.state_root,
            "converged to cross-policy branch B"
        );
        // The final policy cell is epoch-E (5000) — the post-reorg deferred full sync.
        assert_eq!(
            follower
                .reward_policy_handle()
                .read()
                .as_ref()
                .map(|p| p.priority_fee_share_bps),
            Some(5000)
        );

        // Cold-cache (restart) read: the durable store reflects the B branch's §R'
        // vesting — the registry balance (and the B-only CAROL recipient) match the
        // in-memory follower. (vestedRewards/emittedInEpoch is the ValidatorRegistry
        // contract's own storage, forge-tested; the registry here is codeless so its
        // BALANCE is the on-chain vesting proxy at this layer.)
        let restarted = store_backed(&storage);
        assert!(
            follower.get_balance(&Address(REG)) > U256::zero(),
            "branch B vested a positive §R' share"
        );
        assert_eq!(
            restarted.get_balance(&Address(REG)),
            follower.get_balance(&Address(REG)),
            "durable registry (vested-share) balance matches after cross-policy reorg"
        );
        assert_eq!(
            restarted.get_balance(&Address(CAROL)),
            follower.get_balance(&Address(CAROL)),
            "durable B-branch recipient balance matches"
        );
    }

    #[tokio::test]
    async fn aborted_cross_policy_reorg_restores_reward_policy() {
        let (mut app, follower, storage, s799, _dir) = setup_cross_policy().await;
        let policy_before = follower
            .reward_policy_handle()
            .read()
            .as_ref()
            .map(|p| p.priority_fee_share_bps);
        assert_eq!(policy_before, Some(2500));

        // Branch B: valid b800 (crosses S(1) → in-loop resync flips to 5000), then a
        // BAD b801 (bogus root) that aborts the reorg AFTER the policy was mutated.
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        pb.set_validator_activation_height(800);
        *pb.reward_policy_handle().write() = Some(rprime_policy(2500));
        let _s = replay_sealed(&pb, s799).await;
        let vrf_b = [0x5B; 32];
        let b800 =
            produce_rprime(&pb, s799, 800, vrf_b, vec![prio_tx(ALICE, CAROL, 0, 0xB0)]).await;
        let b801_bad = seal_rprime(
            801,
            b800.header.block_hash,
            Hash::new([0xFF; 32]),
            vrf_b,
            vec![prio_tx(ALICE, CAROL, 1, 0xB1)],
        );
        persist(&storage, &b800);
        persist(&storage, &b801_bad);

        let a_tip = app.applied_tip().await;
        app.fork_choice = Some(fork_choice_returning(b801_bad.header.block_hash));
        app.apply_received(&b801_bad).await; // reorg reapplies b800 (→5000), b801_bad fails → abort

        // Applied tip stayed on A, AND the §R' policy cell was RESTORED to 2500 — the
        // aborted reorg left the shared policy byte-identical (fix #2 capture/restore).
        assert_eq!(
            app.applied_tip().await,
            a_tip,
            "aborted reorg left the applied tip on branch A"
        );
        assert_eq!(
            follower
                .reward_policy_handle()
                .read()
                .as_ref()
                .map(|p| p.priority_fee_share_bps),
            Some(2500),
            "aborted reorg must restore the pre-reorg reward policy (not leave it at 5000)"
        );
    }

    /// BUG 3 (chain 40204 cold-sync wedge at 2000, 2026-08-11): a reorg whose reapply
    /// window crosses the ACTIVATION height but NO snapshot boundary S(E) must still
    /// reproduce the branch's claimed roots. The forward path keeps the governing
    /// epoch policy resident continuously from the last S(E); the reorg reapply only
    /// re-materialized it when the window CROSSED an S(E). With EPOCH=1000, LAG=200 the
    /// boundaries are S(1)=800, S(2)=1800, and the validator activation height (here
    /// 810; on 40204 it is 2000) sits BETWEEN them. Fork at 805 (> S(1)); the reapply
    /// window 806..812 crosses activation 810 with no boundary, so the in-loop resync
    /// (`snapshot_epoch_at`) never fires. The victim's resident policy is WRONG (models
    /// a restart/cold-sync node whose epoch-1 policy was never materialized). The fix
    /// seeds the governing epoch policy (`greatest_snapshot_at(805) = S(1)=800`) BEFORE
    /// the reapply, so the §R'-active blocks settle against the epoch-correct policy and
    /// reproduce B's roots. Without the fix the reorg aborts at b810 (StateRootMismatch)
    /// and every assertion below FAILS — the literal 2000 wedge from the incident logs.
    #[tokio::test]
    async fn reorg_across_activation_between_boundaries_reproduces_root() {
        const ACT: u64 = 810; // strictly inside (S(1)=800, S(2)=1800), a NON-boundary
        fn policy(bps: u64) -> citrate_execution::block_rewards::EpochRewardPolicy {
            let mut staker_of = std::collections::HashMap::new();
            staker_of.insert(PROPOSER, CB);
            citrate_execution::block_rewards::EpochRewardPolicy {
                epoch: 1,
                snapshot_height: 800,
                activation_height: ACT,
                registry: REG,
                reward_minter: citrate_execution::block_rewards::REWARD_MINTER_ADDRESS,
                priority_fee_share_bps: bps,
                block_subsidy: U256::zero(),
                staker_of,
            }
        }
        // Sanity: the window forks above S(1) and contains no snapshot boundary, so
        // only the fork-point seed (greatest_snapshot_at) can re-establish the policy.
        assert_eq!(crate::registry_sync::greatest_snapshot_at(805), Some(800));
        for h in 806..=812 {
            assert!(crate::registry_sync::snapshot_epoch_at(h).is_none());
        }

        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower.set_validator_activation_height(ACT);
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");

        // Seed the applied tip at the shared fork point s805 (above S(1)). The victim's
        // resident policy is the WRONG epoch (5000 bps) — a node whose epoch-1 policy
        // was never materialized (executor.rs's documented cold-sync fault).
        let a804 = seal_rprime(804, Hash::default(), Hash::default(), VRF_OUT, vec![]);
        persist(&storage, &a804);
        // Shared prefix s805 produced under the CORRECT epoch-1 policy (2500).
        let pchain = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pchain.set_balance(&Address(ALICE), U256::from(FUND));
        pchain.set_validator_activation_height(ACT);
        *pchain.reward_policy_handle().write() = Some(policy(2500));
        let s805 = produce_rprime(&pchain, a804.header.block_hash, 805, VRF_OUT, vec![]).await;
        // Apply the shared prefix on the victim so its state == s805 (still pre-activation,
        // so §R' has not vested yet and the wrong-vs-right policy has not mattered).
        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());
        // Hooks materialize the CORRECT epoch-1 policy (2500) when called.
        let e_full = follower.clone();
        app.registry_sync = Some(Arc::new(move |_h, _ts| {
            *e_full.reward_policy_handle().write() = Some(policy(2500));
            Box::pin(async { Ok(1usize) })
        }));
        let e_pol = follower.clone();
        app.registry_policy_resync = Some(Arc::new(move |_h| {
            *e_pol.reward_policy_handle().write() = Some(policy(2500));
            Box::pin(async { Ok(()) })
        }));
        storage
            .blocks
            .put_applied_tip(&a804.header.block_hash, 804)
            .expect("seed tip");
        *follower.reward_policy_handle().write() = Some(policy(2500));
        persist(&storage, &s805);
        assert!(matches!(
            app.apply_received(&s805).await,
            ApplyOutcome::Applied { .. }
        ));

        // Now corrupt the resident policy to the WRONG epoch (5000) — the cold-sync
        // node's unmaterialized/stale cell at reorg time.
        *follower.reward_policy_handle().write() = Some(policy(5000));

        // Branch B off s805: b806..b812, with §R'-vesting priority-fee transfers at the
        // activation heights (810/811/812) so the roots are policy-sensitive. Produced
        // under the CORRECT epoch-1 policy (2500) on a clean mirror at s805's state.
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        pb.set_validator_activation_height(ACT);
        *pb.reward_policy_handle().write() = Some(policy(2500));
        let _s = produce_rprime(&pb, a804.header.block_hash, 805, VRF_OUT, vec![]).await;
        let vrf_b = [0x5B; 32];
        let mut parent = s805.header.block_hash;
        let mut bt: Vec<Block> = Vec::new();
        for h in 806..=812u64 {
            let txs = if h >= ACT {
                vec![prio_tx(ALICE, CAROL, h - ACT, 0xB0 + (h - ACT) as u8)]
            } else {
                vec![]
            };
            let blk = produce_rprime(&pb, parent, h, vrf_b, txs).await;
            parent = blk.header.block_hash;
            bt.push(blk);
        }
        let b812 = bt.last().expect("b812").clone();
        for b in &bt {
            persist(&storage, b);
        }

        // Drive the reorg across activation 810 (fork 805, window 806..812, no S(E)).
        app.fork_choice = Some(fork_choice_returning(b812.header.block_hash));
        let outcome = app.apply_received(&b812).await;

        assert!(
            matches!(outcome, ApplyOutcome::Applied { .. }),
            "reorg across activation must apply b812, got {outcome:?}"
        );
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: b812.header.block_hash,
                height: 812
            },
            "victim must reorg to the B tip"
        );
        assert_eq!(
            follower.calculate_state_root(),
            b812.state_root,
            "reapplied head must reproduce the claimed activation-branch root"
        );
    }

    /// FOLLOW-UP HARDENING (PR #168 review, finding 2): a reorg-level test that the pre-seed
    /// reads the durable SEED hook (`registry_policy_seed`), not the recompute hook, when BOTH
    /// are wired — the production wiring `with_registry_sync` installs. Same window as the
    /// activation test (fork 805, reapply 806..812, crossing activation 810 but NO S(E)
    /// boundary, so the in-loop resync never fires). The seed hook yields the CORRECT epoch-1
    /// policy (2500 bps); the resync hook yields a WRONG one (9999 bps). The reorg reproduces
    /// B's roots ONLY if the pre-seed used the seed hook; had it used resync (the pre-#168
    /// behavior) the §R'-active blocks would settle against 9999 bps and it would abort at b810.
    #[tokio::test]
    async fn reorg_pre_seed_prefers_seed_hook_over_resync() {
        const ACT: u64 = 810;
        fn policy(bps: u64) -> citrate_execution::block_rewards::EpochRewardPolicy {
            let mut staker_of = std::collections::HashMap::new();
            staker_of.insert(PROPOSER, CB);
            citrate_execution::block_rewards::EpochRewardPolicy {
                epoch: 1,
                snapshot_height: 800,
                activation_height: ACT,
                registry: REG,
                reward_minter: citrate_execution::block_rewards::REWARD_MINTER_ADDRESS,
                priority_fee_share_bps: bps,
                block_subsidy: U256::zero(),
                staker_of,
            }
        }

        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower.set_validator_activation_height(ACT);
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");

        let a804 = seal_rprime(804, Hash::default(), Hash::default(), VRF_OUT, vec![]);
        persist(&storage, &a804);
        let pchain = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pchain.set_balance(&Address(ALICE), U256::from(FUND));
        pchain.set_validator_activation_height(ACT);
        *pchain.reward_policy_handle().write() = Some(policy(2500));
        let s805 = produce_rprime(&pchain, a804.header.block_hash, 805, VRF_OUT, vec![]).await;

        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());
        let e_full = follower.clone();
        app.registry_sync = Some(Arc::new(move |_h, _ts| {
            *e_full.reward_policy_handle().write() = Some(policy(2500));
            Box::pin(async { Ok(1usize) })
        }));
        // SEED hook -> CORRECT (2500); RESYNC hook -> WRONG (9999). If the pre-seed reads
        // resync, the reapplied §R' roots break and the reorg aborts.
        let e_seed = follower.clone();
        app.registry_policy_seed = Some(Arc::new(move |_h| {
            *e_seed.reward_policy_handle().write() = Some(policy(2500));
            Box::pin(async { Ok(()) })
        }));
        let e_wrong = follower.clone();
        app.registry_policy_resync = Some(Arc::new(move |_h| {
            *e_wrong.reward_policy_handle().write() = Some(policy(9999));
            Box::pin(async { Ok(()) })
        }));

        storage
            .blocks
            .put_applied_tip(&a804.header.block_hash, 804)
            .expect("seed tip");
        *follower.reward_policy_handle().write() = Some(policy(2500));
        persist(&storage, &s805);
        assert!(matches!(
            app.apply_received(&s805).await,
            ApplyOutcome::Applied { .. }
        ));

        // Corrupt the resident policy to WRONG — the pre-seed must restore the correct one.
        *follower.reward_policy_handle().write() = Some(policy(9999));

        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        pb.set_validator_activation_height(ACT);
        *pb.reward_policy_handle().write() = Some(policy(2500));
        let _s = produce_rprime(&pb, a804.header.block_hash, 805, VRF_OUT, vec![]).await;
        let vrf_b = [0x5C; 32];
        let mut parent = s805.header.block_hash;
        let mut bt: Vec<Block> = Vec::new();
        for h in 806..=812u64 {
            let txs = if h >= ACT {
                vec![prio_tx(ALICE, CAROL, h - ACT, 0xC0 + (h - ACT) as u8)]
            } else {
                vec![]
            };
            let blk = produce_rprime(&pb, parent, h, vrf_b, txs).await;
            parent = blk.header.block_hash;
            bt.push(blk);
        }
        let b812 = bt.last().expect("b812").clone();
        for b in &bt {
            persist(&storage, b);
        }

        app.fork_choice = Some(fork_choice_returning(b812.header.block_hash));
        let outcome = app.apply_received(&b812).await;
        assert!(
            matches!(outcome, ApplyOutcome::Applied { .. }),
            "pre-seed must use the SEED hook (2500), not resync (9999); got {outcome:?}"
        );
        assert_eq!(
            follower.calculate_state_root(),
            b812.state_root,
            "reproduced B's root => the pre-seed read the correct policy via the seed hook"
        );
    }

    // ========================================================================
    // REORG-STORE-FIX acceptance — the reorg durable-store read-through fork.
    //
    // These are the residual repro tests from `build/campaign-lifecycle-fuzz`,
    // brought in and FLIPPED from their CONFIRMED-BUG assertions to the correct,
    // peer-consistent expectation: the heavier winning branch is now ACCEPTED and
    // the victim CONVERGES (identical tip + root + registry balance) with the golden
    // node. Root cause + fix: see `reorg_to` REORG-STORE-FIX comment (revert the
    // durable store to the fork point before reapply, so read-throughs during reapply
    // resolve against fork-point state, not the losing branch the store still held).
    // ========================================================================

    /// Fork point s799 on a store-backed follower (registry untouched at 0). Returns
    /// (app, follower, storage, s799_hash, dir). Constant-2500 §R' policy hooks.
    async fn seed_s799() -> (
        CanonicalApplicator,
        Arc<Executor>,
        Arc<StorageManager>,
        Hash,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");
        let a798 = seal_rprime(798, Hash::default(), Hash::default(), VRF_OUT, vec![]);
        persist(&storage, &a798);
        storage
            .blocks
            .put_applied_tip(&a798.header.block_hash, 798)
            .expect("seed tip");
        follower.set_validator_activation_height(800);
        *follower.reward_policy_handle().write() = Some(rprime_policy(2500));

        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());
        // Constant-2500 hooks (isolate the registry read-through from any policy flip).
        let f1 = follower.clone();
        app.registry_sync = Some(Arc::new(move |_h, _ts| {
            *f1.reward_policy_handle().write() = Some(rprime_policy(2500));
            Box::pin(async { Ok(1usize) })
        }));
        let f2 = follower.clone();
        app.registry_policy_resync = Some(Arc::new(move |_h| {
            *f2.reward_policy_handle().write() = Some(rprime_policy(2500));
            Box::pin(async { Ok(()) })
        }));

        // Produce + apply the shared s799 (empty).
        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        pa.set_validator_activation_height(800);
        *pa.reward_policy_handle().write() = Some(rprime_policy(2500));
        let s799 = produce_rprime(&pa, a798.header.block_hash, 799, VRF_OUT, vec![]).await;
        persist(&storage, &s799);
        assert!(
            matches!(
                app.apply_received(&s799).await,
                ApplyOutcome::Applied { .. }
            ),
            "s799"
        );
        assert_eq!(
            follower.get_balance(&Address(REG)),
            U256::zero(),
            "registry untouched at fork point"
        );
        (app, follower, storage, s799.header.block_hash, dir)
    }

    /// Branch A off s799: two VESTING blocks (prio ALICE→BOB) at 800, 801. Fresh
    /// memory-only producer → honest fork-point-relative roots. Returns (a800, a801).
    async fn produce_branch_a(s799: Hash) -> (Block, Block) {
        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        pa.set_validator_activation_height(800);
        *pa.reward_policy_handle().write() = Some(rprime_policy(2500));
        let _s = replay_sealed(&pa, s799).await;
        let a800 =
            produce_rprime(&pa, s799, 800, VRF_OUT, vec![prio_tx(ALICE, BOB, 0, 0xA0)]).await;
        let a801 = produce_rprime(
            &pa,
            a800.header.block_hash,
            801,
            VRF_OUT,
            vec![prio_tx(ALICE, BOB, 1, 0xA1)],
        )
        .await;
        (a800, a801)
    }

    /// Branch B off s799: three VESTING blocks (prio ALICE→CAROL) at 800/801/802,
    /// distinct VRF so they fork from branch A. Fresh memory-only producer → honest
    /// fork-point-relative roots (registry starts at 0 for B).
    async fn produce_branch_b_vesting(s799: Hash) -> (Block, Block, Block) {
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        pb.set_validator_activation_height(800);
        *pb.reward_policy_handle().write() = Some(rprime_policy(2500));
        let _s = replay_sealed(&pb, s799).await;
        let vrf_b = [0x5B; 32];
        let b800 =
            produce_rprime(&pb, s799, 800, vrf_b, vec![prio_tx(ALICE, CAROL, 0, 0xB0)]).await;
        let b801 = produce_rprime(
            &pb,
            b800.header.block_hash,
            801,
            vrf_b,
            vec![prio_tx(ALICE, CAROL, 1, 0xB1)],
        )
        .await;
        let b802 = produce_rprime(
            &pb,
            b801.header.block_hash,
            802,
            vrf_b,
            vec![prio_tx(ALICE, CAROL, 2, 0xB2)],
        )
        .await;
        (b800, b801, b802)
    }

    /// ⭐ THE FLAGGED RESIDUAL — now REMEDIATED. A store-backed victim that briefly
    /// followed + PERSISTED a losing §R'-vesting branch A must, on reorg, CONVERGE to
    /// the heavier winning branch B (identical tip + root + registry balance) with a
    /// golden node that only ever followed B. Pre-fix, the reorg reapply read the
    /// registry THROUGH to the durable store (still holding branch A's vest) and
    /// settled the winning block against stale state → root mismatch → abort → fork.
    #[tokio::test]
    async fn residual3_stale_registry_read_through_forks_reorg_now_converges() {
        // --- GOLDEN: only ever follows branch B. ---
        let (golden_app, golden, gstore, s799_g, _gdir) = seed_s799().await;
        let s799_ref = s799_g;
        let (b800, b801, b802) = produce_branch_b_vesting(s799_ref).await;
        persist(&gstore, &b800);
        assert!(
            matches!(
                golden_app.apply_received(&b800).await,
                ApplyOutcome::Applied { .. }
            ),
            "golden b800"
        );
        persist(&gstore, &b801);
        assert!(
            matches!(
                golden_app.apply_received(&b801).await,
                ApplyOutcome::Applied { .. }
            ),
            "golden b801"
        );
        persist(&gstore, &b802);
        assert!(
            matches!(
                golden_app.apply_received(&b802).await,
                ApplyOutcome::Applied { .. }
            ),
            "golden b802"
        );
        let golden_tip = golden_app.applied_tip().await;
        let golden_root = golden.calculate_state_root();
        let golden_reg = golden.get_balance(&Address(REG));
        assert_eq!(golden_tip.height, 802, "golden converged to branch B tip");
        assert!(
            golden_reg > U256::zero(),
            "golden vested a positive §R' share on branch B"
        );

        // --- VICTIM: follows+persists branch A (which VESTS), then reorgs to B. ---
        let (mut victim_app, victim, vstore, s799_v, _vdir) = seed_s799().await;
        assert_eq!(
            s799_v, s799_ref,
            "both nodes share the deterministic fork point"
        );
        let (a800, a801) = produce_branch_a(s799_ref).await;
        persist(&vstore, &a800);
        assert!(
            matches!(
                victim_app.apply_received(&a800).await,
                ApplyOutcome::Applied { .. }
            ),
            "victim a800"
        );
        persist(&vstore, &a801);
        assert!(
            matches!(
                victim_app.apply_received(&a801).await,
                ApplyOutcome::Applied { .. }
            ),
            "victim a801"
        );
        let stale_reg = victim.get_balance(&Address(REG));
        assert!(
            stale_reg > U256::zero(),
            "branch A vested a NONZERO registry balance (now persisted)"
        );

        // Deliver the heavier branch B; fork choice selects b802.
        for b in [&b800, &b801, &b802] {
            persist(&vstore, b);
        }
        victim_app.fork_choice = Some(fork_choice_returning(b802.header.block_hash));
        let outcome = victim_app.apply_received(&b802).await;

        // ---- PEER-CONSISTENT assertions (the winning branch is ACCEPTED) ----
        assert!(
            matches!(outcome, ApplyOutcome::Applied { .. }),
            "victim ACCEPTS the valid winning branch (reorg no longer aborts on a stale-registry read); got {outcome:?}"
        );
        assert_eq!(
            victim_app.applied_tip().await,
            golden_tip,
            "victim tip converges to the golden winning-branch tip"
        );
        assert_eq!(
            victim.calculate_state_root(),
            golden_root,
            "victim state root converges to the golden node's"
        );
        assert_eq!(
            victim.get_balance(&Address(REG)),
            golden_reg,
            "victim registry reflects branch B's vest (fork-point 0 + B share), NOT branch A's stale persisted vest"
        );
        assert_ne!(
            victim.get_balance(&Address(REG)),
            stale_reg,
            "registry is no longer frozen at branch-A's stale value"
        );

        // Cold restart reads the winning branch from the durable store (invariant I3).
        let restarted = store_backed(&vstore);
        assert_eq!(
            restarted.get_balance(&Address(REG)),
            golden_reg,
            "durable store holds branch B's registry vest after reorg"
        );
    }

    /// ROOT-CAUSE ISOLATION control (unchanged expectation): a MEMORY-ONLY victim has
    /// no durable store to read through, so it ALWAYS converged — and still must. This
    /// pins that the fix did not regress the memory-only path.
    #[tokio::test]
    async fn residual3_memory_only_node_converges_no_store_read_through() {
        let follower = Arc::new(Executor::new(Arc::new(StateDB::new())));
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower.set_validator_activation_height(800);
        *follower.reward_policy_handle().write() = Some(rprime_policy(2500));
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let a798 = seal_rprime(798, Hash::default(), Hash::default(), VRF_OUT, vec![]);
        persist(&storage, &a798);
        storage
            .blocks
            .put_applied_tip(&a798.header.block_hash, 798)
            .expect("seed tip");
        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());
        let f1 = follower.clone();
        app.registry_sync = Some(Arc::new(move |_h, _ts| {
            *f1.reward_policy_handle().write() = Some(rprime_policy(2500));
            Box::pin(async { Ok(1usize) })
        }));
        let f2 = follower.clone();
        app.registry_policy_resync = Some(Arc::new(move |_h| {
            *f2.reward_policy_handle().write() = Some(rprime_policy(2500));
            Box::pin(async { Ok(()) })
        }));

        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        pa.set_validator_activation_height(800);
        *pa.reward_policy_handle().write() = Some(rprime_policy(2500));
        let s799 = produce_rprime(&pa, a798.header.block_hash, 799, VRF_OUT, vec![]).await;
        persist(&storage, &s799);
        assert!(matches!(
            app.apply_received(&s799).await,
            ApplyOutcome::Applied { .. }
        ));
        let s799 = s799.header.block_hash;

        let (a800, a801) = produce_branch_a(s799).await;
        persist(&storage, &a800);
        assert!(matches!(
            app.apply_received(&a800).await,
            ApplyOutcome::Applied { .. }
        ));
        persist(&storage, &a801);
        assert!(matches!(
            app.apply_received(&a801).await,
            ApplyOutcome::Applied { .. }
        ));

        let (b800, b801, b802) = produce_branch_b_vesting(s799).await;
        for b in [&b800, &b801, &b802] {
            persist(&storage, b);
        }
        app.fork_choice = Some(fork_choice_returning(b802.header.block_hash));
        let outcome = app.apply_received(&b802).await;
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: b802.header.block_hash,
                height: 802
            },
            "memory-only victim CONVERGES to branch B — outcome {outcome:?}"
        );
        assert_eq!(
            follower.calculate_state_root(),
            b802.state_root,
            "memory-only victim reproduces branch B's winning root"
        );
    }

    /// RESIDUAL breadth — now REMEDIATED: the SAME stale-registry fork occurred on a
    /// reorg crossing NO S(E) boundary (constant policy, one epoch window), proving the
    /// divergence was the generic durable-store read-through, not a §R' boundary
    /// artifact. Post-fix the victim CONVERGES to the winning branch across no boundary.
    #[tokio::test]
    async fn residual3_same_epoch_no_boundary_reorg_now_converges() {
        async fn seed_809() -> (
            CanonicalApplicator,
            Arc<Executor>,
            Arc<StorageManager>,
            Hash,
            tempfile::TempDir,
        ) {
            let dir = tempfile::tempdir().expect("dir");
            let storage = Arc::new(
                StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"),
            );
            let follower = store_backed(&storage);
            follower.set_balance(&Address(ALICE), U256::from(FUND));
            follower
                .persist_state_changes()
                .await
                .expect("persist genesis");
            let a808 = seal_rprime(808, Hash::default(), Hash::default(), VRF_OUT, vec![]);
            persist(&storage, &a808);
            storage
                .blocks
                .put_applied_tip(&a808.header.block_hash, 808)
                .expect("seed tip");
            follower.set_validator_activation_height(800);
            *follower.reward_policy_handle().write() = Some(rprime_policy(2500));
            let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());
            let f1 = follower.clone();
            app.registry_sync = Some(Arc::new(move |_h, _ts| {
                *f1.reward_policy_handle().write() = Some(rprime_policy(2500));
                Box::pin(async { Ok(1usize) })
            }));
            let f2 = follower.clone();
            app.registry_policy_resync = Some(Arc::new(move |_h| {
                *f2.reward_policy_handle().write() = Some(rprime_policy(2500));
                Box::pin(async { Ok(()) })
            }));
            let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
            pa.set_balance(&Address(ALICE), U256::from(FUND));
            pa.set_validator_activation_height(800);
            *pa.reward_policy_handle().write() = Some(rprime_policy(2500));
            let s809 = produce_rprime(&pa, a808.header.block_hash, 809, VRF_OUT, vec![]).await;
            persist(&storage, &s809);
            assert!(matches!(
                app.apply_received(&s809).await,
                ApplyOutcome::Applied { .. }
            ));
            assert!(
                crate::registry_sync::snapshot_epoch_at(810).is_none(),
                "810 is NOT a boundary"
            );
            (app, follower, storage, s809.header.block_hash, dir)
        }

        // GOLDEN: only follows branch B (four vesting blocks 810..813).
        let (golden_app, golden, gstore, s809, _gd) = seed_809().await;
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        pb.set_validator_activation_height(800);
        *pb.reward_policy_handle().write() = Some(rprime_policy(2500));
        let _s = replay_sealed(&pb, s809).await;
        let vrf_b = [0x5B; 32];
        let mut parent = s809;
        let mut b_blocks = Vec::new();
        for i in 0..4u64 {
            let blk = produce_rprime(
                &pb,
                parent,
                810 + i,
                vrf_b,
                vec![prio_tx(ALICE, CAROL, i, 0xB0 + i as u8)],
            )
            .await;
            parent = blk.header.block_hash;
            b_blocks.push(blk);
        }
        for b in &b_blocks {
            persist(&gstore, b);
            assert!(matches!(
                golden_app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        let golden_tip = golden_app.applied_tip().await;
        let golden_root = golden.calculate_state_root();
        let golden_reg = golden.get_balance(&Address(REG));
        assert_eq!(golden_tip.height, 813, "golden converged to branch B");

        // VICTIM: follows+persists losing branch A (vests at 810/811), then reorg to B.
        let (mut victim_app, victim, vstore, s809v, _vd) = seed_809().await;
        assert_eq!(s809v, s809);
        let pa2 = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa2.set_balance(&Address(ALICE), U256::from(FUND));
        pa2.set_validator_activation_height(800);
        *pa2.reward_policy_handle().write() = Some(rprime_policy(2500));
        let _s2 = replay_sealed(&pa2, s809).await;
        let a810 =
            produce_rprime(&pa2, s809, 810, VRF_OUT, vec![prio_tx(ALICE, BOB, 0, 0xA0)]).await;
        let a811 = produce_rprime(
            &pa2,
            a810.header.block_hash,
            811,
            VRF_OUT,
            vec![prio_tx(ALICE, BOB, 1, 0xA1)],
        )
        .await;
        persist(&vstore, &a810);
        assert!(matches!(
            victim_app.apply_received(&a810).await,
            ApplyOutcome::Applied { .. }
        ));
        persist(&vstore, &a811);
        assert!(matches!(
            victim_app.apply_received(&a811).await,
            ApplyOutcome::Applied { .. }
        ));
        assert!(
            victim.get_balance(&Address(REG)) > U256::zero(),
            "losing branch persisted a §R' vest"
        );
        for b in &b_blocks {
            persist(&vstore, b);
        }
        let tip_b = b_blocks.last().expect("nonempty");
        victim_app.fork_choice = Some(fork_choice_returning(tip_b.header.block_hash));
        let outcome = victim_app.apply_received(tip_b).await;

        // PEER-CONSISTENT: the victim converges even with NO boundary crossed.
        assert!(
            matches!(outcome, ApplyOutcome::Applied { .. }),
            "no-boundary victim ACCEPTS the valid winning branch: {outcome:?}"
        );
        assert_eq!(
            victim_app.applied_tip().await,
            golden_tip,
            "no-boundary victim tip converges to golden"
        );
        assert_eq!(
            victim.calculate_state_root(),
            golden_root,
            "no-boundary victim root converges to golden"
        );
        assert_eq!(
            victim.get_balance(&Address(REG)),
            golden_reg,
            "no-boundary victim registry converges to golden"
        );
    }

    /// A reward-only v2 block with an explicit coinbase (the account the basic
    /// block reward credits). Reward-only, so `vrf` only distinguishes hashes.
    fn mk_block_cb(
        height: u64,
        parent: Hash,
        state_root: Hash,
        vrf: [u8; 32],
        coinbase: [u8; 20],
    ) -> Block {
        let b = BlockBuilder::new()
            .version(2)
            .height(height)
            .parent(parent)
            .coinbase(coinbase)
            // r1007 G9: one slot per height (a timestamp shared with the parent is invalid).
            .timestamp(1000 + height)
            .vrf_reveal(VrfProof {
                proof: vec![],
                output: Hash::new(vrf),
            })
            .transactions(vec![])
            .state_root(state_root)
            .build_unhashed();
        finish_fixture(b)
    }

    /// Produce a reward-only block with coinbase `coinbase`, advancing `exec`
    /// to the post-block state (r1007 S3-3b: the emission of its height goes
    /// to its accepted selected parent's coinbase).
    async fn produce_cb(
        exec: &Executor,
        parent: Hash,
        height: u64,
        vrf: [u8; 32],
        coinbase: [u8; 20],
    ) -> Block {
        seal_mergeset(
            exec,
            mk_block_cb(height, parent, Hash::default(), vrf, coinbase),
        )
        .await
    }

    /// GENERIC (NON-§R') variant — proves the fix is NOT registry-specific. A plain
    /// reward-settlement reorg with NO §R', NO epoch boundary, NO reward policy: both
    /// branches are produced by a NEW validator whose coinbase `CBN` the fork point
    /// never credited. The basic block reward credits `CBN` via `Executor::get_balance`
    /// — the SAME durable-store read-through primitive. The LOSING branch persists a
    /// `CBN` balance the WINNING branch also credits; the fork point never touched
    /// `CBN`. Pre-fix, reapplying the winning branch read `CBN` THROUGH to the store
    /// (still the losing branch's vest) and settled `stale + reward` instead of
    /// `0 + reward` → root mismatch → abort → the victim rejected a valid heavier
    /// branch (a fork). Post-fix the victim CONVERGES.
    ///
    /// (Native EOA value transfers read the recipient via `state_db.accounts` — memory
    /// only, no store read-through — so they do NOT trip this bug; the read-through
    /// vectors are `Executor::get_balance/get_nonce/get_code_hash` and the REVM adapter,
    /// exercised here by the reward-credit path.)
    #[tokio::test]
    async fn normal_reward_reorg_new_validator_coinbase_no_longer_forks() {
        const CBN: [u8; 20] = [0x44; 20]; // a new validator's coinbase, unseen at the fork point
        let vrf_b = [0x5B; 32];

        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());

        // Shared a1 (coinbase CB): the fork point at height 1 — credits CB + TREASURY,
        // NEVER CBN. Losing branch A off a1 is a2 (coinbase CBN) → persists a CBN vest.
        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        let a1 = produce_cb(&pa, Hash::default(), 1, VRF_OUT, CB).await;
        let a2 = produce_cb(&pa, a1.header.block_hash, 2, VRF_OUT, CBN).await;
        persist(&storage, &a1);
        assert!(
            matches!(app.apply_received(&a1).await, ApplyOutcome::Applied { .. }),
            "a1"
        );
        persist(&storage, &a2);
        assert!(
            matches!(app.apply_received(&a2).await, ApplyOutcome::Applied { .. }),
            "a2"
        );
        // r1007 S3-3b: a block's coinbase is paid by the block that accepts
        // it, so a3 (coinbase CB) pays a2's CBN.
        let a3 = produce_cb(&pa, a2.header.block_hash, 3, VRF_OUT, CB).await;
        persist(&storage, &a3);
        assert!(
            matches!(app.apply_received(&a3).await, ApplyOutcome::Applied { .. }),
            "a3"
        );
        let stale_cbn = follower.get_balance(&Address(CBN));
        assert!(
            stale_cbn > U256::zero(),
            "branch A persisted a NONZERO CBN reward"
        );

        // GOLDEN (only branch B): b2, b3 (coinbase CBN) fork at a1. CBN starts at the
        // fork-point value 0 → golden CBN = reward(h2) + reward(h3).
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        let _b1 = produce_cb(&pb, Hash::default(), 1, VRF_OUT, CB).await; // identical to a1
        let b2 = produce_cb(&pb, a1.header.block_hash, 2, vrf_b, CBN).await;
        let b3 = produce_cb(&pb, b2.header.block_hash, 3, vrf_b, CBN).await;
        let b4 = produce_cb(&pb, b3.header.block_hash, 4, vrf_b, CB).await;
        // Independent golden node to pin the honest convergence target.
        let gdir = tempfile::tempdir().expect("gdir");
        let gstorage =
            Arc::new(StorageManager::new(gdir.path(), PruningConfig::default()).expect("gstorage"));
        let golden = store_backed(&gstorage);
        let gapp = CanonicalApplicator::new(golden.clone(), gstorage.clone());
        // Persist-just-before-deliver so the golden node applies a1→b2→b3 as a clean
        // linear extension (no premature cascade from pre-persisted descendants).
        persist(&gstorage, &a1);
        assert!(
            matches!(gapp.apply_received(&a1).await, ApplyOutcome::Applied { .. }),
            "golden a1"
        );
        persist(&gstorage, &b2);
        assert!(
            matches!(gapp.apply_received(&b2).await, ApplyOutcome::Applied { .. }),
            "golden b2"
        );
        persist(&gstorage, &b3);
        assert!(
            matches!(gapp.apply_received(&b3).await, ApplyOutcome::Applied { .. }),
            "golden b3"
        );
        persist(&gstorage, &b4);
        assert!(
            matches!(gapp.apply_received(&b4).await, ApplyOutcome::Applied { .. }),
            "golden b4"
        );
        let golden_cbn = golden.get_balance(&Address(CBN));
        let golden_root = golden.calculate_state_root();
        assert!(
            golden_cbn > U256::zero() && golden_cbn != stale_cbn,
            "golden CBN differs from branch A's stale vest"
        );

        // Victim reorgs A → B.
        persist(&storage, &b2);
        persist(&storage, &b3);
        persist(&storage, &b4);
        app.fork_choice = Some(fork_choice_returning(b4.header.block_hash));
        let outcome = app.apply_received(&b4).await;

        assert!(
            matches!(outcome, ApplyOutcome::Applied { .. }),
            "victim ACCEPTS the valid heavier winning branch (no stale-coinbase read-through abort); got {outcome:?}"
        );
        assert_eq!(
            app.applied_tip().await,
            AppliedTip {
                hash: b4.header.block_hash,
                height: 4
            },
            "reorged to B tip"
        );
        assert_eq!(
            follower.calculate_state_root(),
            golden_root,
            "victim root converges to golden"
        );
        assert_eq!(
            follower.get_balance(&Address(CBN)),
            golden_cbn,
            "CBN = 0 (fork point) + reward(h2) + reward(h3) on branch B, NOT the stale A vest + rewards"
        );
        assert_ne!(
            follower.get_balance(&Address(CBN)),
            stale_cbn,
            "CBN is no longer frozen at branch-A's stale value"
        );

        // Cold restart proves the durable store holds branch B (I3).
        let restarted = store_backed(&storage);
        assert_eq!(
            restarted.get_balance(&Address(CBN)),
            golden_cbn,
            "durable store CBN == branch B after reorg"
        );
    }

    // ========================================================================
    // INDEPENDENT ADVERSARIAL RE-FUZZ of the REORG-STORE-FIX (build/campaign-
    // lifecycle-refuzz). This harness is written to BREAK the fix, not to trust
    // its own tests: it randomizes fork depth / vest amounts / branch shapes over
    // many seeds and asserts the store-backed victim CONVERGES with an independent
    // golden node (byte-identical root + balances), that aborts leave the durable
    // store byte-identical (read COLD), and it CONSTRUCTS + CHARACTERIZES the
    // author-flagged residual (cold pre-existing account in the reorg base).
    //
    // Deterministic PRNG (splitmix64) so any failure repro is a fixed seed.
    // ========================================================================

    fn splitmix64_rf(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// The FULL durable account set, sorted — a true byte-identity fingerprint of
    /// the persisted store (independent of any in-memory executor cache).
    fn dump_store(
        storage: &StorageManager,
    ) -> Vec<(Address, citrate_execution::types::AccountState)> {
        let mut v = storage.state.get_all_accounts().expect("get_all_accounts");
        v.sort_by_key(|a| a.0 .0);
        v
    }

    /// A linear §R'-vesting branch of `n` blocks off `fork` (heights 800..800+n-1),
    /// `per_block` priority transfers ALICE→`to` each. Fresh memory-only producer
    /// advanced through the empty fork point (799) → honest fork-point-relative
    /// roots. Constant 2500 bps (0-boundary). `seed_base` disambiguates tx hashes.
    async fn produce_vesting_branch(
        fork: Hash,
        n: u64,
        per_block: u64,
        to: [u8; 20],
        vrf: [u8; 32],
        seed_base: u8,
    ) -> Vec<Block> {
        let p = Arc::new(Executor::new(Arc::new(StateDB::new())));
        p.set_balance(&Address(ALICE), U256::from(FUND));
        p.set_validator_activation_height(800);
        *p.reward_policy_handle().write() = Some(rprime_policy(2500));
        let _s = replay_sealed(&p, fork).await;
        let mut parent = fork;
        let mut nonce = 0u64;
        let mut sctr = seed_base;
        let mut out = Vec::new();
        for i in 0..n {
            let h = 800 + i;
            let mut txs = Vec::new();
            for _ in 0..per_block {
                txs.push(prio_tx(ALICE, to, nonce, sctr));
                nonce += 1;
                sctr = sctr.wrapping_add(1);
            }
            let blk = produce_rprime(&p, parent, h, vrf, txs).await;
            parent = blk.header.block_hash;
            out.push(blk);
        }
        out
    }

    /// One randomized §R'-vesting reorg: a store-backed VICTIM follows + persists a
    /// losing branch A (`da` vesting blocks, `pa` vests each), then reorgs to a
    /// winning branch B (`db` vesting blocks, `pb` vests each). It must converge —
    /// identical tip + root + registry balance, in memory AND durably — with a
    /// GOLDEN node that only ever followed B. This is the fix's core claim under
    /// randomized fork depth and vest amounts (RESIDUAL CLOSED AT SCALE).
    async fn run_vesting_convergence(da: u64, db: u64, pa: u64, pb: u64) {
        // GOLDEN: only ever follows branch B.
        let (golden_app, golden, gstore, s799_g, _gd) = seed_s799().await;
        let branch_b = produce_vesting_branch(s799_g, db, pb, CAROL, [0x5B; 32], 0xB0).await;
        for b in &branch_b {
            persist(&gstore, b);
        }
        let tip_b = branch_b.last().expect("branch B nonempty");
        assert!(
            matches!(
                golden_app.apply_received(tip_b).await,
                ApplyOutcome::Applied { .. }
            ),
            "da={da} db={db} pa={pa} pb={pb}: golden failed to drain branch B"
        );
        let golden_tip = golden_app.applied_tip().await;
        let golden_root = golden.calculate_state_root();
        let golden_reg = golden.get_balance(&Address(REG));

        // VICTIM: follow + persist losing branch A, then reorg to B.
        let (mut victim_app, victim, vstore, s799_v, _vd) = seed_s799().await;
        assert_eq!(s799_v, s799_g, "deterministic fork point across nodes");
        let branch_a = produce_vesting_branch(s799_v, da, pa, BOB, VRF_OUT, 0xA0).await;
        for a in &branch_a {
            persist(&vstore, a);
            assert!(
                matches!(
                    victim_app.apply_received(a).await,
                    ApplyOutcome::Applied { .. }
                ),
                "da={da} db={db}: victim failed to follow losing branch A"
            );
        }
        for b in &branch_b {
            persist(&vstore, b);
        }
        victim_app.fork_choice = Some(fork_choice_returning(tip_b.header.block_hash));
        let outcome = victim_app.apply_received(tip_b).await;

        assert!(
            matches!(outcome, ApplyOutcome::Applied { .. }),
            "da={da} db={db} pa={pa} pb={pb}: winning branch not accepted: {outcome:?}"
        );
        assert_eq!(
            victim_app.applied_tip().await,
            golden_tip,
            "da={da} db={db} pa={pa} pb={pb}: victim tip diverged from golden"
        );
        assert_eq!(
            victim.calculate_state_root(),
            golden_root,
            "da={da} db={db} pa={pa} pb={pb}: victim root diverged from golden"
        );
        assert_eq!(
            victim.get_balance(&Address(REG)),
            golden_reg,
            "da={da} db={db} pa={pa} pb={pb}: victim registry diverged from golden"
        );
        // Durable parity across a cold restart (I3).
        let restarted = store_backed(&vstore);
        assert_eq!(
            restarted.get_balance(&Address(REG)),
            golden_reg,
            "da={da} db={db} pa={pa} pb={pb}: durable registry != golden after reorg"
        );
    }

    /// TRACK 1 — RESIDUAL CLOSED AT SCALE (§R' vesting). Randomize fork depth and
    /// vest amounts over many seeds; the victim must converge with the golden node
    /// every time. Includes explicit near-`SNAPSHOT_RING_DEPTH` fork depths.
    #[tokio::test]
    async fn refuzz_vesting_reorg_converges_at_scale() {
        let mut seed = 0xCAFE_F00D_1234_5678u64;
        let mut cases = 0u32;
        for _ in 0..40 {
            let da = 1 + splitmix64_rf(&mut seed) % 5; // losing depth 1..=5
            let db = 1 + splitmix64_rf(&mut seed) % 5; // winning depth 1..=5 (indep.)
            let pa = 1 + splitmix64_rf(&mut seed) % 3; // vests/block losing 1..=3
            let pb = 1 + splitmix64_rf(&mut seed) % 3; // vests/block winning 1..=3
            run_vesting_convergence(da, db, pa, pb).await;
            cases += 1;
        }
        assert_eq!(cases, 40);
        // Explicit deep fork depths near the snapshot ring (100; must still converge).
        for &(da, db) in &[(1u64, 20u64), (3, 50), (2, 90), (1, 99)] {
            run_vesting_convergence(da, db, 1, 1).await;
        }
    }

    /// One randomized NORMAL-TX (non-§R') reorg: both branches are produced by a
    /// NEW validator whose coinbase `CBN` the fork point never credited, exercising
    /// the SAME `Executor::get_balance` durable read-through via the basic reward
    /// path — no registry, no policy. Losing `da` blocks, winning `db` blocks; the
    /// victim must converge with a golden node that only followed B.
    async fn run_normal_convergence(da: u64, db: u64) {
        const CBN: [u8; 20] = [0x44; 20];
        let vrf_b = [0x5B; 32];

        // Producers. a1 (coinbase CB) is the shared fork point; branches credit CBN.
        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        let a1 = produce_cb(&pa, Hash::default(), 1, VRF_OUT, CB).await;
        let mut branch_a = Vec::new();
        let mut parent = a1.header.block_hash;
        for i in 0..da {
            let blk = produce_cb(&pa, parent, 2 + i, VRF_OUT, CBN).await;
            parent = blk.header.block_hash;
            branch_a.push(blk);
        }
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        let _b1 = produce_cb(&pb, Hash::default(), 1, VRF_OUT, CB).await; // identical to a1
        let mut branch_b = Vec::new();
        let mut parent = a1.header.block_hash;
        for i in 0..db {
            let blk = produce_cb(&pb, parent, 2 + i, vrf_b, CBN).await;
            parent = blk.header.block_hash;
            branch_b.push(blk);
        }
        let tip_b = branch_b.last().expect("branch B nonempty");

        // GOLDEN: only ever follows branch B.
        let gdir = tempfile::tempdir().expect("gdir");
        let gstorage =
            Arc::new(StorageManager::new(gdir.path(), PruningConfig::default()).expect("gstorage"));
        let golden = store_backed(&gstorage);
        let gapp = CanonicalApplicator::new(golden.clone(), gstorage.clone());
        persist(&gstorage, &a1);
        assert!(
            matches!(gapp.apply_received(&a1).await, ApplyOutcome::Applied { .. }),
            "golden a1"
        );
        for b in &branch_b {
            persist(&gstorage, b);
        }
        assert!(
            matches!(
                gapp.apply_received(tip_b).await,
                ApplyOutcome::Applied { .. }
            ),
            "da={da} db={db}: golden failed to drain branch B"
        );
        let golden_tip = gapp.applied_tip().await;
        let golden_root = golden.calculate_state_root();
        let golden_cbn = golden.get_balance(&Address(CBN));

        // VICTIM: follow + persist losing branch A, then reorg to B.
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let victim = store_backed(&storage);
        let mut app = CanonicalApplicator::new(victim.clone(), storage.clone());
        persist(&storage, &a1);
        assert!(
            matches!(app.apply_received(&a1).await, ApplyOutcome::Applied { .. }),
            "victim a1"
        );
        for a in &branch_a {
            persist(&storage, a);
            assert!(
                matches!(app.apply_received(a).await, ApplyOutcome::Applied { .. }),
                "da={da} db={db}: victim failed to follow losing branch A"
            );
        }
        for b in &branch_b {
            persist(&storage, b);
        }
        app.fork_choice = Some(fork_choice_returning(tip_b.header.block_hash));
        let outcome = app.apply_received(tip_b).await;

        assert!(
            matches!(outcome, ApplyOutcome::Applied { .. }),
            "da={da} db={db}: winning branch not accepted: {outcome:?}"
        );
        assert_eq!(
            app.applied_tip().await,
            golden_tip,
            "da={da} db={db}: victim tip != golden"
        );
        assert_eq!(
            victim.calculate_state_root(),
            golden_root,
            "da={da} db={db}: victim root != golden"
        );
        assert_eq!(
            victim.get_balance(&Address(CBN)),
            golden_cbn,
            "da={da} db={db}: victim CBN != golden"
        );
        let restarted = store_backed(&storage);
        assert_eq!(
            restarted.get_balance(&Address(CBN)),
            golden_cbn,
            "da={da} db={db}: durable CBN != golden"
        );
    }

    /// TRACK 1 — RESIDUAL CLOSED AT SCALE (NORMAL-TX variant). The losing branch
    /// mutates a plain coinbase account the fork point never touched; the winning
    /// branch reads it. Randomized depths over many seeds → converge.
    #[tokio::test]
    async fn refuzz_normal_coinbase_reorg_converges_at_scale() {
        let mut seed = 0x0BAD_C0DE_D00D_FEEDu64;
        let mut cases = 0u32;
        for _ in 0..30 {
            let da = 1 + splitmix64_rf(&mut seed) % 4; // 1..=4
            let db = 1 + splitmix64_rf(&mut seed) % 4; // 1..=4
            run_normal_convergence(da, db).await;
            cases += 1;
        }
        assert_eq!(cases, 30);
        for &(da, db) in &[(1u64, 30u64), (4, 60), (2, 95)] {
            run_normal_convergence(da, db).await;
        }
    }

    // ------------------------------------------------------------------------
    // TRACK 2 — NO NEW REGRESSION. The original cross-boundary cross-policy
    // convergence + abort-restore matrix (perturbation #2/#4), ported verbatim
    // from build/campaign-lifecycle-fuzz. The store-revert must not have broken
    // the previously-passing (empty-losing-branch) cases.
    // ------------------------------------------------------------------------

    fn cross_policy_hook_p(exec: Arc<Executor>, pre: u64, post: u64) -> impl Fn() {
        move || {
            let bps = if on_branch_b(&exec) { post } else { pre };
            *exec.reward_policy_handle().write() = Some(rprime_policy(bps));
        }
    }

    async fn setup_cross_policy_p(
        pre: u64,
        post: u64,
    ) -> (
        CanonicalApplicator,
        Arc<Executor>,
        Arc<StorageManager>,
        Hash,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");
        let a798 = seal_rprime(798, Hash::default(), Hash::default(), VRF_OUT, vec![]);
        persist(&storage, &a798);
        storage
            .blocks
            .put_applied_tip(&a798.header.block_hash, 798)
            .expect("seed tip");
        follower.set_validator_activation_height(800);
        *follower.reward_policy_handle().write() = Some(rprime_policy(pre));

        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());
        let h_full = cross_policy_hook_p(follower.clone(), pre, post);
        app.registry_sync = Some(Arc::new(move |_h, _ts| {
            h_full();
            Box::pin(async { Ok(1usize) })
        }));
        let h_pol = cross_policy_hook_p(follower.clone(), pre, post);
        app.registry_policy_resync = Some(Arc::new(move |_h| {
            h_pol();
            Box::pin(async { Ok(()) })
        }));

        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        pa.set_validator_activation_height(800);
        *pa.reward_policy_handle().write() = Some(rprime_policy(pre));
        let s799 = produce_rprime(&pa, a798.header.block_hash, 799, VRF_OUT, vec![]).await;
        let a800 = produce_rprime(&pa, s799.header.block_hash, 800, VRF_OUT, vec![]).await;
        let a801 = produce_rprime(&pa, a800.header.block_hash, 801, VRF_OUT, vec![]).await;
        persist(&storage, &s799);
        assert!(
            matches!(
                app.apply_received(&s799).await,
                ApplyOutcome::Applied { .. }
            ),
            "s799"
        );
        persist(&storage, &a800);
        assert!(
            matches!(
                app.apply_received(&a800).await,
                ApplyOutcome::Applied { .. }
            ),
            "a800"
        );
        persist(&storage, &a801);
        assert!(
            matches!(
                app.apply_received(&a801).await,
                ApplyOutcome::Applied { .. }
            ),
            "a801"
        );
        assert_eq!(
            follower.get_balance(&Address(REG)),
            U256::zero(),
            "branch A vested nothing"
        );
        (app, follower, storage, s799.header.block_hash, dir)
    }

    async fn produce_branch_b_p(s799: Hash, pre: u64, post: u64, depth: u64) -> Vec<Block> {
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        pb.set_validator_activation_height(800);
        *pb.reward_policy_handle().write() = Some(rprime_policy(pre));
        let _s = replay_sealed(&pb, s799).await;
        let vrf_b = [0x5B; 32];
        let mut out = Vec::new();
        let b800 =
            produce_rprime(&pb, s799, 800, vrf_b, vec![prio_tx(ALICE, CAROL, 0, 0xB0)]).await;
        let mut parent = b800.header.block_hash;
        out.push(b800);
        *pb.reward_policy_handle().write() = Some(rprime_policy(post));
        for i in 0..depth {
            let h = 801 + i;
            let nonce = 1 + i;
            let blk = produce_rprime(
                &pb,
                parent,
                h,
                vrf_b,
                vec![prio_tx(ALICE, CAROL, nonce, 0xB1 + i as u8)],
            )
            .await;
            parent = blk.header.block_hash;
            out.push(blk);
        }
        out
    }

    #[tokio::test]
    async fn refuzz_cross_policy_reorg_converges_over_boundary() {
        let bps_choices = [0u64, 2500, 5000, 10000];
        let mut seed = 0xABCD_1234u64;
        let mut cases = 0u32;
        for _ in 0..24 {
            let pre = bps_choices[(splitmix64_rf(&mut seed) % 4) as usize];
            let post = bps_choices[(splitmix64_rf(&mut seed) % 4) as usize];
            let depth = 1 + splitmix64_rf(&mut seed) % 3;

            let (mut app, follower, storage, s799, _dir) = setup_cross_policy_p(pre, post).await;
            let branch_b = produce_branch_b_p(s799, pre, post, depth).await;
            for b in &branch_b {
                persist(&storage, b);
            }
            let tip_b = branch_b.last().expect("branch B nonempty");
            app.fork_choice = Some(fork_choice_returning(tip_b.header.block_hash));
            let outcome = app.apply_received(tip_b).await;
            assert!(
                matches!(outcome, ApplyOutcome::Applied { .. }),
                "pre={pre} post={post} depth={depth}: winning branch not accepted: {outcome:?}"
            );
            assert_eq!(
                app.applied_tip().await.hash,
                tip_b.header.block_hash,
                "pre={pre} post={post} depth={depth}: did not converge to branch B tip"
            );
            assert_eq!(
                follower.calculate_state_root(),
                tip_b.state_root,
                "pre={pre} post={post} depth={depth}: state root != winning branch"
            );
            assert_eq!(
                follower
                    .reward_policy_handle()
                    .read()
                    .as_ref()
                    .map(|p| p.priority_fee_share_bps),
                Some(post),
                "pre={pre} post={post} depth={depth}: final policy != post-boundary bps"
            );
            let restarted = store_backed(&storage);
            assert_eq!(
                restarted.get_balance(&Address(REG)),
                follower.get_balance(&Address(REG)),
                "pre={pre} post={post} depth={depth}: durable registry vest != in-memory"
            );
            cases += 1;
        }
        assert_eq!(cases, 24);
    }

    #[tokio::test]
    async fn refuzz_cross_policy_reorg_abort_restores_policy_and_tip() {
        let bps_choices = [0u64, 2500, 5000, 10000];
        let mut seed = 0x5150_9977u64;
        for _ in 0..18 {
            let pre = bps_choices[(splitmix64_rf(&mut seed) % 4) as usize];
            let post = bps_choices[(splitmix64_rf(&mut seed) % 4) as usize];
            let depth = 1 + splitmix64_rf(&mut seed) % 3;

            let (mut app, follower, storage, s799, _dir) = setup_cross_policy_p(pre, post).await;
            let a_tip = app.applied_tip().await;
            let pre_root = follower.calculate_state_root();
            let pre_dump = dump_store(&storage);
            let pre_policy = follower
                .reward_policy_handle()
                .read()
                .as_ref()
                .map(|p| p.priority_fee_share_bps);
            assert_eq!(
                pre_policy,
                Some(pre),
                "sanity: pre-reorg policy is the pre bps"
            );

            let mut branch_b = produce_branch_b_p(s799, pre, post, depth).await;
            let last = branch_b.last().expect("nonempty");
            let bad_height = last.header.height + 1;
            let bad = seal_rprime(
                bad_height,
                last.header.block_hash,
                Hash::new([0xFF; 32]),
                [0x5B; 32],
                vec![prio_tx(ALICE, CAROL, 1 + depth, 0xEE)],
            );
            for b in &branch_b {
                persist(&storage, b);
            }
            persist(&storage, &bad);
            branch_b.push(bad.clone());

            app.fork_choice = Some(fork_choice_returning(bad.header.block_hash));
            app.apply_received(&bad).await;

            assert_eq!(
                app.applied_tip().await,
                a_tip,
                "pre={pre} post={post} depth={depth}: aborted reorg moved the applied tip"
            );
            assert_eq!(
                follower.calculate_state_root(),
                pre_root,
                "pre={pre} post={post} depth={depth}: aborted reorg left world state mutated"
            );
            assert_eq!(
                follower
                    .reward_policy_handle()
                    .read()
                    .as_ref()
                    .map(|p| p.priority_fee_share_bps),
                Some(pre),
                "pre={pre} post={post} depth={depth}: aborted reorg did not restore reward policy"
            );
            // I2: the durable store, read COLD, is byte-identical to before the attempt.
            assert_eq!(
                dump_store(&storage),
                pre_dump,
                "pre={pre} post={post} depth={depth}: aborted reorg left the durable store mutated"
            );
        }
    }

    // ------------------------------------------------------------------------
    // TRACK 3 — ABORT BYTE-IDENTITY (I2), FUZZED, on a NON-EMPTY (vesting) losing
    // branch so the store actually holds §R' registry state to (mis)restore. Every
    // aborted reorg must leave the durable store — read COLD via get_all_accounts —
    // byte-identical to `pre_state`, and the applied tip + ring unmoved.
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn refuzz_abort_byte_identity_cold_store_vesting() {
        let mut seed = 0x7777_1111_2222_3333u64;
        for _ in 0..20 {
            // r1007 S3-3b: a block's fees vest when its chain child accepts it,
            // so the losing branch needs two blocks before anything has vested.
            let da = 2 + splitmix64_rf(&mut seed) % 3; // losing vesting depth
            let pre_depth = 1 + splitmix64_rf(&mut seed) % 3; // valid B prefix before the bad block

            // Victim follows + persists a VESTING losing branch A (nonzero REG in store).
            let (mut app, follower, storage, s799, _dir) = seed_s799().await;
            let branch_a = produce_vesting_branch(s799, da, 2, BOB, VRF_OUT, 0xA0).await;
            for a in &branch_a {
                persist(&storage, a);
                assert!(
                    matches!(app.apply_received(a).await, ApplyOutcome::Applied { .. }),
                    "victim A"
                );
            }
            assert!(
                follower.get_balance(&Address(REG)) > U256::zero(),
                "losing branch vested REG"
            );

            let a_tip = app.applied_tip().await;
            let ring_len_before = app.advance_lock().lock().await.snapshots.len();
            let pre_dump = dump_store(&storage);

            // Valid B prefix that vests, then a BAD-root block → the reorg reapplies
            // the prefix in-memory, then ABORTS on the bad block.
            let mut branch_b =
                produce_vesting_branch(s799, pre_depth, 2, CAROL, [0x5B; 32], 0xB0).await;
            let last = branch_b.last().expect("nonempty");
            let bad = seal_rprime(
                last.header.height + 1,
                last.header.block_hash,
                Hash::new([0xFF; 32]),
                [0x5B; 32],
                vec![prio_tx(ALICE, CAROL, 100, 0xEE)],
            );
            for b in &branch_b {
                persist(&storage, b);
            }
            persist(&storage, &bad);
            branch_b.push(bad.clone());

            app.fork_choice = Some(fork_choice_returning(bad.header.block_hash));
            let outcome = app.apply_received(&bad).await;

            assert!(
                matches!(outcome, ApplyOutcome::Deferred | ApplyOutcome::Rejected(_)),
                "da={da} pre_depth={pre_depth}: aborted reorg unexpectedly {outcome:?}"
            );
            assert_eq!(
                app.applied_tip().await,
                a_tip,
                "da={da} pre_depth={pre_depth}: tip moved on abort"
            );
            assert_eq!(
                app.advance_lock().lock().await.snapshots.len(),
                ring_len_before,
                "da={da} pre_depth={pre_depth}: ring size changed on abort"
            );
            // I2: COLD durable store byte-identical to before the attempt.
            assert_eq!(
                dump_store(&storage),
                pre_dump,
                "da={da} pre_depth={pre_depth}: aborted reorg left the durable store mutated"
            );
        }
    }

    // ------------------------------------------------------------------------
    // TRACK 4 — ⭐ THE FLAGGED RESIDUAL: post-restart COLD-mutated pre-existing
    // account (the reorg base snapshot lacks a pre-existing account the losing
    // branch mutated). Two proofs: (4a) the store-revert MECHANIC in isolation
    // (delete→0 then byte-restore), and (4b) the FULL reorg with a deliberately
    // cold/incomplete base snapshot injected into the ring — asserting the reorg
    // is FAIL-SAFE (aborts, store byte-restored, wrong state never adopted).
    // ------------------------------------------------------------------------

    /// 4a — MECHANIC PROOF. `reconcile_store_from(pre_state)` after a revert to a
    /// base that LACKS a pre-existing nonzero account DELETES that account from the
    /// store (→0) — so a reapply read-through returns 0, not its fork-point value.
    /// On abort, `reconcile_store_from(base)` PUTS it back → the store is restored
    /// byte-identically. Fund/state never corrupts; the account merely can't be
    /// read correctly until warmed. Driven at the executor level, no applicator.
    #[tokio::test]
    async fn flagged_residual_store_revert_deletes_then_restores_preexisting_account() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let exec = store_backed(&storage);

        // Pre-existing nonzero account DAVE=V, fully persisted (the fork-point truth).
        let v = U256::from(7_000_000u64);
        exec.set_balance(&Address(DAVE), v);
        exec.persist_state_changes().await.expect("persist DAVE");
        // `pre_state` = the losing branch's persisted world (here just DAVE=V).
        let pre_snapshot = exec.state_snapshot();
        let pre_dump = dump_store(&storage);
        assert_eq!(pre_dump.len(), 1, "only DAVE persisted");

        // BASE (the reorg fork point) captured while DAVE is NON-resident: a cold
        // executor over the same store that never loaded DAVE. This is the exact
        // author-flagged condition — a base snapshot missing a pre-existing account.
        let cold = store_backed(&storage);
        let base_snapshot = cold.state_snapshot();
        assert!(
            base_snapshot.account_entries().is_empty(),
            "base snapshot is cold (no DAVE)"
        );

        // Reorg step 1: revert in-memory to the cold base, then reconcile the store
        // to the fork point relative to `pre_state`. DAVE is in `pre_state` but not
        // in current (cold) memory → the store-revert DELETES it.
        exec.state_restore(base_snapshot.clone());
        exec.reconcile_store_from(&pre_snapshot, None)
            .expect("store-revert to fork point");
        let cold_read = store_backed(&storage);
        assert_eq!(
            cold_read.get_balance(&Address(DAVE)),
            U256::zero(),
            "store-revert DELETED the cold pre-existing account (a reapply now reads 0)"
        );

        // Reorg step 2 (abort arm): reconcile the store back to `pre_state` from the
        // cold base. Memory is restored to pre_state; DAVE is put back.
        exec.state_restore(pre_snapshot.clone());
        exec.reconcile_store_from(&base_snapshot, None)
            .expect("store restore to pre_state");
        assert_eq!(
            dump_store(&storage),
            pre_dump,
            "abort restored the durable store byte-identically to pre_state (no fund loss)"
        );
    }

    /// 4b — FAIL-SAFE PROOF via the full applicator. A store-backed victim applies
    /// a1 (fork) + a losing branch (coinbase CBN), then the reorg base snapshot at
    /// the fork height is REPLACED with a cold/incomplete one (modelling the flagged
    /// residual: base missing accounts the winning branch reads). Delivering the
    /// heavier winning branch must ABORT: the winning blocks settle against the
    /// (deleted → 0) read-through, mismatch the honest roots, and the reorg declines
    /// — leaving the applied tip on the losing branch and the durable store
    /// byte-identical. The wrong state is NEVER adopted (abort-only, fail-safe).
    #[tokio::test]
    async fn flagged_residual_cold_base_snapshot_reorg_is_fail_safe() {
        const CBN: [u8; 20] = [0x44; 20];
        let vrf_b = [0x5B; 32];

        // Producers: a1 (coinbase CB) is the fork point; branches credit CBN.
        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        let a1 = produce_cb(&pa, Hash::default(), 1, VRF_OUT, CB).await;
        let a2 = produce_cb(&pa, a1.header.block_hash, 2, VRF_OUT, CBN).await;
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        let _b1 = produce_cb(&pb, Hash::default(), 1, VRF_OUT, CB).await;
        let b2 = produce_cb(&pb, a1.header.block_hash, 2, vrf_b, CBN).await;
        let b3 = produce_cb(&pb, b2.header.block_hash, 3, vrf_b, CBN).await;

        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let victim = store_backed(&storage);
        let mut app = CanonicalApplicator::new(victim.clone(), storage.clone());
        persist(&storage, &a1);
        assert!(
            matches!(app.apply_received(&a1).await, ApplyOutcome::Applied { .. }),
            "a1"
        );
        persist(&storage, &a2);
        assert!(
            matches!(app.apply_received(&a2).await, ApplyOutcome::Applied { .. }),
            "a2"
        );

        let a_tip = app.applied_tip().await;
        assert_eq!(a_tip.height, 2, "victim on losing branch A");
        let pre_dump = dump_store(&storage);

        // Inject the flagged condition: replace the fork-point (a1, height 1) ring
        // snapshot with a COLD/incomplete one that lacks the accounts the winning
        // branch will read. A production node CANNOT reach this state (boot eagerly
        // loads every persisted account via get_all_accounts, so every ring snapshot
        // is complete) — we force it to exercise the fail-safe path directly.
        let cold = Executor::new(Arc::new(StateDB::new()));
        {
            let lock = app.advance_lock();
            let mut st = lock.lock().await;
            st.snapshots
                .insert(1, (a1.header.block_hash, cold.state_snapshot()));
        }

        // Deliver the heavier winning branch B.
        persist(&storage, &b2);
        persist(&storage, &b3);
        app.fork_choice = Some(fork_choice_returning(b3.header.block_hash));
        let outcome = app.apply_received(&b3).await;

        // FAIL-SAFE: the reorg ABORTS (never adopts the wrong state).
        assert!(
            matches!(outcome, ApplyOutcome::Deferred | ApplyOutcome::Rejected(_)),
            "cold-base reorg must NOT be accepted; got {outcome:?}"
        );
        assert_eq!(
            app.applied_tip().await,
            a_tip,
            "wrong state NOT adopted — tip stays on branch A"
        );
        assert_ne!(
            app.applied_tip().await.hash,
            b3.header.block_hash,
            "winning tip was NOT adopted"
        );
        // The durable store, read COLD, is byte-identical to before the attempt.
        assert_eq!(
            dump_store(&storage),
            pre_dump,
            "aborted cold-base reorg left the durable store byte-identical"
        );
    }

    // ========================================================================
    // VALIDATOR-S1 §R' — MULTI-NODE INTEGRATION FLEET HARNESS.
    //
    // The tests above isolate the driver / a single follower. This section wires
    // an N-node FLEET (each an INDEPENDENT store-backed executor + selector +
    // applicator + registry hook) and drives them through the FULL §R' lifecycle:
    // production past the activation height, ≥2 real snapshot boundaries S(E) =
    // E·1000 − 200, priority-fee vesting to the registry, a validator-set change
    // across an epoch, and — the crux the reviewers flagged — a MID-EPOCH single-
    // node restart and a FLEET-WIDE restart that both `hydrate_on_boot` and
    // re-converge with no permanent partition. Everything is deterministic
    // (fixed VRF beacons, fixed epoch→policy schedule, fixed tx seeds); no
    // wall-clock or RNG is read, so runs are byte-reproducible.
    //
    // Modeling note (consistent with the cross-policy tests above): the
    // ValidatorRegistry is codeless, so its BALANCE is the on-chain vested-share
    // proxy, and the epoch policy/active-set is materialized by a deterministic
    // schedule hook that mirrors `RegistrySync::sync_for_snapshot` EXACTLY — it
    // writes the same shared policy cell, persists the same durable snapshot blob
    // (real `encode_reward_snapshot` codec), and syncs the same `VrfProposerSelector`.
    // The restart tests then drive the REAL `RegistrySync::hydrate_on_boot`
    // durable-reload path over that persisted blob, so the lifecycle fix is proven
    // with production code, not a stub.
    // ========================================================================

    use crate::registry_sync::{encode_reward_snapshot, RegistrySync};
    use citrate_consensus::vrf::VrfProposerSelector;

    const PROPOSER_B: [u8; 32] = [0x6B; 32]; // a validator that JOINS at an epoch boundary
    const STAKER_B: [u8; 20] = [0x6B; 20]; // its registered staker (== coinbase for its blocks)
    const MIN_STAKE: u128 = 32_000;
    const EFF_STAKE: u128 = 40_000;
    const ACT: u64 = 1000; // VALIDATOR-S1 activation height (task scenario 1)

    /// The deterministic epoch reward policy + active set materialized at snapshot
    /// boundary height `h`. `set_change_epoch = Some(E)` models validator B joining
    /// the active set at S(E) (and every later epoch). Pure function of `h` + config,
    /// so every node in the fleet — and the producer — derive the byte-identical
    /// policy for the same boundary.
    fn boundary_policy(
        h: u64,
        set_change_epoch: Option<u64>,
    ) -> (
        citrate_execution::block_rewards::EpochRewardPolicy,
        Vec<([u8; 32], u128)>,
    ) {
        let epoch = crate::registry_sync::snapshot_epoch_at(h).expect("boundary height");
        let with_b = set_change_epoch.is_some_and(|ce| epoch >= ce);
        let mut staker_of = std::collections::HashMap::new();
        staker_of.insert(PROPOSER, CB);
        let mut entries = vec![(PROPOSER, EFF_STAKE)];
        if with_b {
            staker_of.insert(PROPOSER_B, STAKER_B);
            entries.push((PROPOSER_B, EFF_STAKE));
        }
        let policy = citrate_execution::block_rewards::EpochRewardPolicy {
            epoch,
            snapshot_height: h,
            activation_height: ACT,
            registry: REG,
            reward_minter: citrate_execution::block_rewards::REWARD_MINTER_ADDRESS,
            priority_fee_share_bps: 2500,
            block_subsidy: U256::zero(),
            staker_of,
        };
        (policy, entries)
    }

    /// A §R' block committing an arbitrary proposer + coinbase (generalizes
    /// `seal_rprime`, which fixes them to PROPOSER/CB), so the fleet can exercise a
    /// validator-set change where a new proposer's blocks settle to a new staker.
    fn seal_fleet(
        height: u64,
        parent: Hash,
        root: Hash,
        vrf: [u8; 32],
        proposer: [u8; 32],
        coinbase: [u8; 20],
        txs: Vec<Transaction>,
    ) -> Block {
        let b = BlockBuilder::new()
            .version(2)
            .height(height)
            .parent(parent)
            .coinbase(coinbase)
            .proposer(PublicKey::new(proposer))
            // r1007 G9: one slot per height (a timestamp shared with the parent is invalid).
            .timestamp(1000 + height)
            .base_fee_per_gas(citrate_execution::block_rewards::CANONICAL_BASE_FEE_PER_GAS)
            .vrf_reveal(VrfProof {
                proof: vec![],
                output: Hash::new(vrf),
            })
            .transactions(txs)
            .state_root(root)
            .build_unhashed();
        finish_fixture(b)
    }

    /// Produce a §R' block on `exec` as the producer seals it (r1007 S3-3b),
    /// with an explicit proposer + coinbase. Advances `exec` to the post-block
    /// state.
    #[allow(clippy::too_many_arguments)]
    async fn produce_fleet(
        exec: &Executor,
        parent: Hash,
        height: u64,
        vrf: [u8; 32],
        proposer: [u8; 32],
        coinbase: [u8; 20],
        txs: Vec<Transaction>,
    ) -> Block {
        seal_mergeset(
            exec,
            seal_fleet(
                height,
                parent,
                Hash::default(),
                vrf,
                proposer,
                coinbase,
                txs,
            ),
        )
        .await
    }

    /// After the producer seals block `h`, mirror the follower's post-apply registry
    /// re-sync: at a snapshot boundary S(E), install the epoch-E policy cell. Same
    /// order as the receive path (`apply_block` settles with the OLD cell, THEN the
    /// boundary sync updates it) — so producer and followers stay policy-symmetric.
    fn producer_boundary_sync(exec: &Executor, h: u64, set_change_epoch: Option<u64>) {
        if crate::registry_sync::snapshot_epoch_at(h).is_some() {
            let (policy, _entries) = boundary_policy(h, set_change_epoch);
            *exec.reward_policy_handle().write() = Some(policy);
        }
    }

    /// One fleet node: an independent store-backed executor, its proposer selector,
    /// the applicator, and its durable store. The registry hooks are wired to the
    /// deterministic schedule (see `wire_fleet_hooks`).
    struct FleetNode {
        exec: Arc<Executor>,
        storage: Arc<StorageManager>,
        app: CanonicalApplicator,
        selector: Arc<VrfProposerSelector>,
        _dir: tempfile::TempDir,
    }

    /// A node after `restart_node`: the rehydrated executor + selector + applicator,
    /// plus the shared store and the tempdir guard kept alive for the test's life.
    type RestartedNode = (
        Arc<Executor>,
        Arc<VrfProposerSelector>,
        CanonicalApplicator,
        Arc<StorageManager>,
        tempfile::TempDir,
    );

    /// Wire a node's §R' registry hooks to the deterministic epoch schedule,
    /// mirroring `RegistrySync::with_registry_sync` wiring: the full sync (used on
    /// the forward/received path) writes the policy cell, persists the durable
    /// snapshot blob, and syncs the selector; the policy-only resync (used INSIDE
    /// the reorg reapply loop) writes ONLY the policy cell — exactly as the real
    /// `sync_for_snapshot` / `resync_policy_only` split does.
    fn wire_fleet_hooks(
        app: &mut CanonicalApplicator,
        exec: &Arc<Executor>,
        selector: &Arc<VrfProposerSelector>,
        storage: &Arc<StorageManager>,
        set_change_epoch: Option<u64>,
    ) {
        let e_full = exec.clone();
        let s_full = selector.clone();
        let st_full = storage.clone();
        app.registry_sync = Some(Arc::new(move |h, _ts| {
            let (policy, entries) = boundary_policy(h, set_change_epoch);
            *e_full.reward_policy_handle().write() = Some(policy.clone());
            if let Err(err) = st_full
                .blocks
                .put_reward_snapshot(&encode_reward_snapshot(&policy, &entries, MIN_STAKE))
            {
                warn!("fleet test: durable reward-snapshot persist failed at {h}: {err}");
            }
            let n = entries.len();
            let mapped: Vec<(PublicKey, u128)> = entries
                .into_iter()
                .map(|(pk, stake)| (PublicKey::new(pk), stake))
                .collect();
            let sel = s_full.clone();
            Box::pin(async move {
                sel.sync_active_set(mapped, MIN_STAKE).await;
                Ok(n)
            })
        }));
        let e_pol = exec.clone();
        app.registry_policy_resync = Some(Arc::new(move |h| {
            let (policy, _entries) = boundary_policy(h, set_change_epoch);
            *e_pol.reward_policy_handle().write() = Some(policy);
            Box::pin(async { Ok(()) })
        }));
    }

    /// A funded, activation-configured fleet node with its registry hooks wired.
    ///
    /// World state is in-memory (the reboot tests reconstruct it via a captured
    /// `state_snapshot`, so the durable STATE store is not the mechanism under
    /// test); the node keeps a real `StorageManager` for the block/DAG index, the
    /// applied-tip pointer, and — critically — the durable reward-snapshot blob the
    /// registry hook persists and `hydrate_on_boot` reloads.
    async fn fleet_node(set_change_epoch: Option<u64>) -> FleetNode {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let exec = Arc::new(Executor::new(Arc::new(StateDB::new())));
        exec.set_balance(&Address(ALICE), U256::from(FUND));
        exec.set_validator_activation_height(ACT);
        let selector = Arc::new(VrfProposerSelector::production());
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        wire_fleet_hooks(&mut app, &exec, &selector, &storage, set_change_epoch);
        FleetNode {
            exec,
            storage,
            app,
            selector,
            _dir: dir,
        }
    }

    /// A funded in-memory producer executor (never restarts) with activation set.
    fn fleet_producer() -> Arc<Executor> {
        let p = Arc::new(Executor::new(Arc::new(StateDB::new())));
        p.set_balance(&Address(ALICE), U256::from(FUND));
        p.set_validator_activation_height(ACT);
        p
    }

    // ------------------------------------------------------------------------
    // SCENARIO 1 — fleet state-root parity across ≥2 snapshot boundaries with
    // priority-fee vesting. 3 nodes, one producer; run past activation (1000) and
    // across S(1)=800 and S(2)=1800. Assert every node reproduces the producer's
    // state root at EVERY height, and the registry (vested share) balance is
    // identical fleet-wide and matches the producer.
    // ------------------------------------------------------------------------
    #[tokio::test]
    async fn fleet_parity_across_two_snapshot_boundaries() {
        let sce = None;
        let producer = fleet_producer();
        let mut nodes = [
            fleet_node(sce).await,
            fleet_node(sce).await,
            fleet_node(sce).await,
        ];
        // Priority-fee blocks straddle activation and both boundaries (all >= ACT so
        // they actually vest): epoch-1 (1001, 1500) and epoch-2 (1801, 1805).
        let prio: [(u64, u8); 4] = [(1001, 0xA0), (1500, 0xA1), (1801, 0xA2), (1805, 0xA3)];
        let top = 1810u64;
        let mut parent = Hash::default();
        let mut nonce = 0u64;

        for h in 1..=top {
            let txs = match prio.iter().find(|(ph, _)| *ph == h) {
                Some((_, seed)) => {
                    let t = vec![prio_tx(ALICE, BOB, nonce, *seed)];
                    nonce += 1;
                    t
                }
                None => vec![],
            };
            let block = produce_fleet(&producer, parent, h, VRF_OUT, PROPOSER, CB, txs).await;
            producer_boundary_sync(&producer, h, sce);

            // `Applied` IS the per-height state-root parity assertion: the driver
            // recomputes the world-state root inside `apply_block` and returns
            // `Rejected` on any mismatch with the producer's committed `state_root`,
            // so an `Applied` on every node at height `h` proves all nodes hold the
            // producer's identical root at `h`. Belt-and-suspenders explicit root
            // equality is checked at the key heights (boundaries, activation,
            // priority-fee blocks, tip) to keep the cheaper invariant visible.
            let key_height =
                matches!(h, 800 | 1000 | 1800) || h == top || prio.iter().any(|(ph, _)| *ph == h);
            for (i, node) in nodes.iter_mut().enumerate() {
                persist(&node.storage, &block);
                let outcome = node.app.apply_received(&block).await;
                assert!(
                    matches!(outcome, ApplyOutcome::Applied { .. }),
                    "node {i} must apply block {h} (state-root parity): {outcome:?}"
                );
                if key_height {
                    assert_eq!(
                        node.exec.calculate_state_root(),
                        block.state_root,
                        "explicit state-root parity: node {i} at height {h}"
                    );
                }
            }
            parent = block.header.block_hash;
        }

        let reg0 = nodes[0].exec.get_balance(&Address(REG));
        assert!(
            reg0 > U256::zero(),
            "priority fees must have vested to the registry"
        );
        let prod_reg = producer.get_balance(&Address(REG));
        for (i, node) in nodes.iter().enumerate() {
            assert_eq!(
                node.app.applied_tip().await.height,
                top,
                "node {i} tip height"
            );
            assert_eq!(
                node.exec.get_balance(&Address(REG)),
                reg0,
                "fleet-wide registry (vested-share) parity: node {i}"
            );
            assert_eq!(
                node.exec.get_balance(&Address(REG)),
                prod_reg,
                "node {i} registry matches producer"
            );
        }
    }

    // ------------------------------------------------------------------------
    // SCENARIO 2 — validator-set change across an epoch. Validator B joins the
    // active set at S(2)=1800. Assert (a) every node reproduces every root (no
    // fork), (b) all nodes admit/reject B IDENTICALLY across the boundary, and
    // (c) a B-proposed priority block post-boundary settles §R' to B's staker on
    // every node (its acceptance == identical staker resolution fleet-wide).
    // ------------------------------------------------------------------------
    #[tokio::test]
    async fn fleet_validator_set_change_across_epoch() {
        let sce = Some(2u64); // B joins at S(2)=1800
        let producer = fleet_producer();
        let mut nodes = [fleet_node(sce).await, fleet_node(sce).await];
        let top = 1810u64;
        let mut parent = Hash::default();
        let mut nonce = 0u64;
        let mut checked_pre = false;
        let mut checked_post = false;

        for h in 1..=top {
            // Post-boundary B-proposed priority block (settles to STAKER_B); one
            // epoch-1 priority block for baseline vesting.
            let (proposer, coinbase, txs) = if h == 1805 {
                let t = vec![prio_tx(ALICE, BOB, nonce, 0xB5)];
                nonce += 1;
                (PROPOSER_B, STAKER_B, t)
            } else if h == 1001 {
                let t = vec![prio_tx(ALICE, BOB, nonce, 0xA1)];
                nonce += 1;
                (PROPOSER, CB, t)
            } else {
                (PROPOSER, CB, vec![])
            };
            let block = produce_fleet(&producer, parent, h, VRF_OUT, proposer, coinbase, txs).await;
            producer_boundary_sync(&producer, h, sce);

            // `Applied` per node == per-height root parity (see scenario 1). Explicit
            // root equality is spot-checked at boundaries / activation / the set-change
            // and B-proposed blocks / the tip.
            let key_height = matches!(h, 800 | 1000 | 1001 | 1800 | 1805) || h == top;
            for (i, node) in nodes.iter_mut().enumerate() {
                persist(&node.storage, &block);
                let outcome = node.app.apply_received(&block).await;
                assert!(
                    matches!(outcome, ApplyOutcome::Applied { .. }),
                    "node {i} must apply block {h} (state-root parity): {outcome:?}"
                );
                if key_height {
                    assert_eq!(
                        node.exec.calculate_state_root(),
                        block.state_root,
                        "explicit state-root parity: node {i} at height {h}"
                    );
                }
            }

            // Pre-boundary (epoch-1 loaded at S(1)=800): B is NOT yet a validator on
            // any node — identical rejection verdict.
            if h == 1000 && !checked_pre {
                for (i, node) in nodes.iter().enumerate() {
                    let v = node
                        .selector
                        .is_eligible_proposer(&PublicKey::new(PROPOSER_B), &Hash::default(), h)
                        .await;
                    assert!(
                        matches!(v, Err(_) | Ok(false)),
                        "node {i}: B must be rejected pre-S(2) (got {v:?})"
                    );
                }
                checked_pre = true;
            }
            // Post-boundary (epoch-2 loaded at S(2)=1800): B admitted on every node,
            // identical verdict + identical set size.
            if h == 1801 && !checked_post {
                for (i, node) in nodes.iter().enumerate() {
                    let v = node
                        .selector
                        .is_eligible_proposer(&PublicKey::new(PROPOSER_B), &Hash::default(), h)
                        .await
                        .expect("post-S(2) admission verdict");
                    assert!(v, "node {i}: B must be admitted post-S(2)");
                    assert_eq!(
                        node.selector.active_validator_count().await,
                        2,
                        "node {i}: active set grew to {{A, B}} at S(2)"
                    );
                }
                checked_post = true;
            }
            parent = block.header.block_hash;
        }
        assert!(
            checked_pre && checked_post,
            "admission verdicts were exercised"
        );

        // The B-proposed block 1805 credited its basic reward to STAKER_B, and §R'
        // resolved to B's staker — identically on every node (identical roots above
        // already imply this; assert the beneficiary balance to make it explicit).
        let stb0 = nodes[0].exec.get_balance(&Address(STAKER_B));
        assert!(stb0 > U256::zero(), "B's staker was credited for B's block");
        let reg0 = nodes[0].exec.get_balance(&Address(REG));
        for (i, node) in nodes.iter().enumerate() {
            assert_eq!(
                node.exec.get_balance(&Address(STAKER_B)),
                stb0,
                "node {i} staker-B parity"
            );
            assert_eq!(
                node.exec.get_balance(&Address(REG)),
                reg0,
                "node {i} registry parity"
            );
        }
    }

    /// Restart a downed node: rebuild a FRESH executor over the SAME durable store,
    /// a FRESH EMPTY selector, and a FRESH (empty) §R' reward-policy cell — then run
    /// the REAL `RegistrySync::hydrate_on_boot` and rebuild the applicator with hooks
    /// rewired. Returns the restarted executor + selector + applicator (sharing
    /// `storage`).
    ///
    /// Scope separation (deliberate): world state is reconstructed from the captured
    /// `down_state` snapshot — standing in for the node's normal world-state boot
    /// hydration (main.rs loads every persisted account into the trie), a mechanism
    /// ORTHOGONAL to VALIDATOR-S1. The §R' lifecycle state under test — the reward-
    /// policy cell and the proposer selector — is genuinely DROPPED (the fresh
    /// executor's policy is `None`, the fresh selector is empty) and must be restored
    /// solely by `hydrate_on_boot`. That is exactly the reviewer bug: pre-fix a
    /// mid-epoch restart left policy `None` (→ HARD-REJECT at ≥ activation) and the
    /// selector empty (→ admission brick).
    async fn restart_node(
        storage: &Arc<StorageManager>,
        set_change_epoch: Option<u64>,
        pre_down_root: Hash,
        down_state: StateSnapshot,
    ) -> (Arc<Executor>, Arc<VrfProposerSelector>, CanonicalApplicator) {
        let r_exec = Arc::new(Executor::new(Arc::new(StateDB::new())));
        r_exec.set_validator_activation_height(ACT);
        // World-state boot hydration (orthogonal to §R'): reconstruct the trie.
        r_exec.state_restore(down_state);
        let r_sel = Arc::new(VrfProposerSelector::production());

        // The exact reviewer bug pre-fix: a fresh boot has NO policy cell and an
        // EMPTY selector, so a ≥ activation block HARD-REJECTs and admission bricks.
        assert!(
            r_exec.reward_policy_handle().read().is_none(),
            "restarted node starts with no reward policy (would HARD-REJECT ≥ activation)"
        );
        assert!(
            r_sel
                .is_eligible_proposer(&PublicKey::new(PROPOSER), &Hash::default(), ACT)
                .await
                .is_err(),
            "restarted selector starts empty (admission would brick)"
        );

        let applied_height = storage
            .blocks
            .get_applied_tip()
            .expect("read applied tip")
            .expect("applied tip present")
            .1;
        let rs = RegistrySync::new(r_exec.clone(), r_sel.clone(), REG, ACT, storage.clone());
        let desc = rs
            .hydrate_on_boot(applied_height)
            .await
            .expect("hydrate_on_boot");
        assert!(
            desc.contains("durable"),
            "durable snapshot reload path used: {desc}"
        );

        // Policy + selector are now repopulated, and world state matches pre-down.
        assert!(
            r_exec.reward_policy_handle().read().is_some(),
            "hydrate_on_boot restored the §R' reward policy"
        );
        assert_eq!(
            r_exec.calculate_state_root(),
            pre_down_root,
            "rehydrated node holds the pre-restart world-state root"
        );

        let mut rapp = CanonicalApplicator::new(r_exec.clone(), storage.clone());
        wire_fleet_hooks(&mut rapp, &r_exec, &r_sel, storage, set_change_epoch);
        (r_exec, r_sel, rapp)
    }

    // ------------------------------------------------------------------------
    // SCENARIO 3 — MID-EPOCH single-node restart (the exact reviewer bug). One node
    // stays up while another goes down mid-epoch (after activation, past S(1)),
    // loses its in-memory policy + selector, restarts via `hydrate_on_boot`, is fed
    // the blocks it missed, and must re-derive IDENTICAL roots + admission verdicts
    // as the node that stayed up — proving no permanent partition at the
    // integration level, not just the unit level.
    // ------------------------------------------------------------------------
    #[tokio::test]
    async fn mid_epoch_restart_rejoins_and_reproduces_roots() {
        let sce = None;
        let producer = fleet_producer();
        let mut stay = fleet_node(sce).await;
        let mut down = fleet_node(sce).await;
        let down_at = 1050u64; // mid epoch-1 window (800,1800), past activation 1000
        let mut parent = Hash::default();
        let mut nonce = 0u64;

        for h in 1..=down_at {
            let txs = if h == 1001 {
                let t = vec![prio_tx(ALICE, BOB, nonce, 0xA1)];
                nonce += 1;
                t
            } else {
                vec![]
            };
            let block = produce_fleet(&producer, parent, h, VRF_OUT, PROPOSER, CB, txs).await;
            producer_boundary_sync(&producer, h, sce);
            for node in [&mut stay, &mut down] {
                persist(&node.storage, &block);
                assert!(
                    matches!(
                        node.app.apply_received(&block).await,
                        ApplyOutcome::Applied { .. }
                    ),
                    "pre-down apply at {h}"
                );
            }
            parent = block.header.block_hash;
        }

        let pre_down_root = down.exec.calculate_state_root();
        assert_eq!(
            pre_down_root,
            stay.exec.calculate_state_root(),
            "fleet aligned before down"
        );
        let stay_verdict = stay
            .selector
            .is_eligible_proposer(&PublicKey::new(PROPOSER), &Hash::default(), down_at)
            .await
            .expect("stayer admission verdict");

        // NODE GOES DOWN: capture the world state (stands in for boot state-load),
        // then drop the executor/selector/applicator so ALL in-memory §R' lifecycle
        // state (policy cell + selector) is lost. Keep the durable store + tempdir.
        let FleetNode {
            exec,
            storage,
            _dir,
            ..
        } = down;
        let down_state = exec.state_snapshot();
        drop(exec);
        let (r_exec, r_sel, rapp) = restart_node(&storage, sce, pre_down_root, down_state).await;

        // Admission verdict matches the node that stayed up.
        let r_verdict = r_sel
            .is_eligible_proposer(&PublicKey::new(PROPOSER), &Hash::default(), down_at)
            .await
            .expect("restarted admission verdict");
        assert_eq!(
            r_verdict, stay_verdict,
            "admission verdict matches the stayer after restart"
        );

        // Feed the restarted node the blocks it missed (still epoch-1); assert it
        // reproduces the stayer's root at every one — no divergence, no wedge.
        for h in (down_at + 1)..=(down_at + 40) {
            let txs = if h == 1080 {
                let t = vec![prio_tx(ALICE, BOB, nonce, 0xA2)];
                nonce += 1;
                t
            } else {
                vec![]
            };
            let block = produce_fleet(&producer, parent, h, VRF_OUT, PROPOSER, CB, txs).await;
            producer_boundary_sync(&producer, h, sce);

            persist(&stay.storage, &block);
            assert!(matches!(
                stay.app.apply_received(&block).await,
                ApplyOutcome::Applied { .. }
            ));

            persist(&storage, &block);
            let outcome = rapp.apply_received(&block).await;
            assert!(
                matches!(outcome, ApplyOutcome::Applied { .. }),
                "restarted node applies missed block {h}: {outcome:?}"
            );
            assert_eq!(
                r_exec.calculate_state_root(),
                block.state_root,
                "restarted node reproduces producer root at {h}"
            );
            assert_eq!(
                r_exec.calculate_state_root(),
                stay.exec.calculate_state_root(),
                "restarted node == stayer at {h}"
            );
            parent = block.header.block_hash;
        }

        assert_eq!(
            r_exec.get_balance(&Address(REG)),
            stay.exec.get_balance(&Address(REG)),
            "registry (vested-share) converged fleet-wide after restart"
        );
        assert_eq!(
            rapp.applied_tip().await.height,
            down_at + 40,
            "restarted node caught up"
        );
        drop(_dir);
    }

    // ------------------------------------------------------------------------
    // SCENARIO 4 — FLEET-WIDE restart (the reroll / upgrade case). ALL nodes go
    // down mid-epoch after activation, ALL `hydrate_on_boot`, ALL resume; the chain
    // does not halt and every node re-converges on identical roots.
    // ------------------------------------------------------------------------
    #[tokio::test]
    async fn fleet_wide_restart_resumes_without_halt() {
        let sce = None;
        let producer = fleet_producer();
        let n0 = fleet_node(sce).await;
        let n1 = fleet_node(sce).await;
        let down_at = 1100u64;
        let mut parent = Hash::default();
        let mut nonce = 0u64;

        // Two nodes, kept in owned Vecs so we can consume them at the restart point.
        let mut nodes = vec![n0, n1];
        for h in 1..=down_at {
            let txs = if h == 1001 {
                let t = vec![prio_tx(ALICE, BOB, nonce, 0xA1)];
                nonce += 1;
                t
            } else {
                vec![]
            };
            let block = produce_fleet(&producer, parent, h, VRF_OUT, PROPOSER, CB, txs).await;
            producer_boundary_sync(&producer, h, sce);
            for node in nodes.iter_mut() {
                persist(&node.storage, &block);
                assert!(
                    matches!(
                        node.app.apply_received(&block).await,
                        ApplyOutcome::Applied { .. }
                    ),
                    "pre-restart apply at {h}"
                );
            }
            parent = block.header.block_hash;
        }

        let pre_root = nodes[0].exec.calculate_state_root();
        for node in &nodes {
            assert_eq!(
                node.exec.calculate_state_root(),
                pre_root,
                "fleet aligned pre-restart"
            );
        }

        // ENTIRE FLEET RESTARTS: drop every in-memory executor/selector/applicator,
        // rebuild each from its cold store via `hydrate_on_boot`.
        let mut restarted: Vec<RestartedNode> = Vec::new();
        for node in nodes {
            let FleetNode {
                exec,
                storage,
                _dir,
                ..
            } = node;
            let down_state = exec.state_snapshot();
            drop(exec);
            let (r_exec, r_sel, rapp) = restart_node(&storage, sce, pre_root, down_state).await;
            restarted.push((r_exec, r_sel, rapp, storage, _dir));
        }

        // The fleet resumes: produce past the restart point and drive every node.
        for h in (down_at + 1)..=(down_at + 30) {
            let txs = if h == 1120 {
                let t = vec![prio_tx(ALICE, BOB, nonce, 0xA3)];
                nonce += 1;
                t
            } else {
                vec![]
            };
            let block = produce_fleet(&producer, parent, h, VRF_OUT, PROPOSER, CB, txs).await;
            producer_boundary_sync(&producer, h, sce);
            for (i, (r_exec, _sel, rapp, storage, _d)) in restarted.iter_mut().enumerate() {
                persist(storage, &block);
                let outcome = rapp.apply_received(&block).await;
                assert!(
                    matches!(outcome, ApplyOutcome::Applied { .. }),
                    "restarted node {i} resumes at {h}: {outcome:?}"
                );
                assert_eq!(
                    r_exec.calculate_state_root(),
                    block.state_root,
                    "restarted node {i} reproduces root at {h}"
                );
            }
            parent = block.header.block_hash;
        }

        // No halt, no fork: every restarted node holds the identical tip root +
        // registry balance.
        let root0 = restarted[0].0.calculate_state_root();
        let reg0 = restarted[0].0.get_balance(&Address(REG));
        for (i, (r_exec, _sel, _rapp, _st, _d)) in restarted.iter().enumerate() {
            assert_eq!(
                r_exec.calculate_state_root(),
                root0,
                "fleet converged after full restart: node {i}"
            );
            assert_eq!(
                r_exec.get_balance(&Address(REG)),
                reg0,
                "registry parity after full restart: node {i}"
            );
        }
    }

    // ------------------------------------------------------------------------
    // SCENARIO 5 — cross-boundary, cross-POLICY network reorg at the FLEET level. A
    // heavier branch B (whose post-S(1) blocks were produced under a DIFFERENT
    // reward policy: 5000 bps vs branch A's 2500) replaces the current tip on
    // multiple nodes at once. Every node must reorg across S(1)=800 — with the §R'
    // in-loop policy re-sync re-materializing the epoch policy DURING the reapply —
    // and converge to byte-identical roots + registry balances. Built on the proven
    // single-node cross-policy helpers (`setup_cross_policy` / `produce_branch_b`),
    // run across two independent nodes.
    // ------------------------------------------------------------------------
    #[tokio::test]
    async fn fleet_cross_boundary_reorg_converges() {
        let (mut app0, f0, s0, s799_0, _d0) = setup_cross_policy().await;
        let (mut app1, f1, s1, s799_1, _d1) = setup_cross_policy().await;
        assert_eq!(
            s799_0, s799_1,
            "deterministic fork point identical across nodes"
        );

        let (b800, b801, b802) = produce_branch_b(s799_0).await;

        for (app, storage) in [(&mut app0, &s0), (&mut app1, &s1)] {
            persist(storage, &b800);
            persist(storage, &b801);
            persist(storage, &b802);
            app.fork_choice = Some(fork_choice_returning(b802.header.block_hash));
            let outcome = app.apply_received(&b802).await;
            assert!(
                matches!(outcome, ApplyOutcome::Applied { .. }),
                "fleet reorg apply: {outcome:?}"
            );
        }

        let want_tip = AppliedTip {
            hash: b802.header.block_hash,
            height: 802,
        };
        assert_eq!(app0.applied_tip().await, want_tip, "node 0 reorged to B");
        assert_eq!(app1.applied_tip().await, want_tip, "node 1 reorged to B");
        assert_eq!(
            f0.calculate_state_root(),
            b802.state_root,
            "node 0 converged to B"
        );
        assert_eq!(
            f1.calculate_state_root(),
            b802.state_root,
            "node 1 converged to B"
        );
        assert_eq!(
            f0.calculate_state_root(),
            f1.calculate_state_root(),
            "fleet converged to identical root after cross-policy reorg"
        );
        assert!(
            f0.get_balance(&Address(REG)) > U256::zero(),
            "branch B vested a §R' share"
        );
        assert_eq!(
            f0.get_balance(&Address(REG)),
            f1.get_balance(&Address(REG)),
            "fleet-wide registry (vested-share) parity after cross-policy reorg"
        );
    }

    // =====================================================================
    // INDEPENDENT VERIFIER (2026-09-28, MAC Lane D): citrate-chain PR #251
    // crash-consistency. Local-only harness, appended at the end of the first
    // `mod tests` in node/src/canonical_apply.rs.
    //
    // Crash model: a CHILD process (this test binary re-invoked) runs a real
    // scenario over a RocksDB dir: genesis persist, apply a1, a2 (linear path),
    // then a fork-choice reorg to the heavier B branch (b2, b3). Its executor
    // writes through `V251AbortStore`, which calls `std::process::abort()`
    // (no destructors, no flush: equivalent to kill -9 at that instant) right
    // BEFORE its k-th write call. The parent then reopens the directory,
    // hydrates state exactly as `start_node` does (all accounts + storage from
    // the store) and checks the boot invariant SRP-S3 enforces:
    //   hydrated_root == state_root(block at the durable applied tip)
    // (or == the genesis root when no tip is persisted yet). A torn commit
    // fails this and would halt the node at boot / fork it.
    // A second test SIGKILLs the child at random wall-clock instants.
    // =====================================================================

    use citrate_execution::executor::{
        StateStorageChange as V251Change, StateStoreTrait as V251Trait,
    };
    use citrate_execution::types::AccountState as V251Acct;

    const V251_DIR: &str = "V251_CHILD_DIR";
    const V251_ABORT_AT: &str = "V251_ABORT_AT";
    const V251_LOOP: &str = "V251_LOOP";
    /// Random-SIGKILL soak knobs: the number of rounds (default 40) and the
    /// xorshift seed (default 0x2510_2510_2510_2510). Each round logs its seed.
    const V251_ROUNDS: &str = "V251_ROUNDS";
    const V251_SEED: &str = "V251_SEED";

    /// Delegating store that aborts the process before its k-th write.
    struct V251AbortStore {
        inner: Arc<citrate_storage::state::StateStore>,
        writes: AtomicU64,
        abort_at: u64,
        /// C1-R failure injection: while set, `put_receipt_index` returns a
        /// storage error without writing (a transient disk / I/O failure).
        fail_receipt_index: AtomicBool,
        /// Failure injection: `write_reorg_batch_sync` call number N (1-based,
        /// counted in `reorg_batches`) returns a storage error without writing.
        /// 0 = never.
        fail_reorg_batch_at: AtomicU64,
        reorg_batches: AtomicU64,
    }

    /// Env: abort the process right AFTER write `k` commits (`V251_ABORT_AFTER=k`),
    /// for the batch writes: a kill between a commit and whatever the caller
    /// does next.
    const V251_ABORT_AFTER: &str = "V251_ABORT_AFTER";

    impl V251AbortStore {
        fn w(&self, what: &str) -> u64 {
            let n = self.writes.fetch_add(1, Ordering::SeqCst) + 1;
            if std::env::var("V251_TRACE").is_ok() {
                eprintln!("V251 write#{n} {what}");
            }
            if n == self.abort_at {
                eprintln!("V251 ABORT before write#{n} {what}");
                std::process::abort();
            }
            n
        }

        /// After write `n` committed: abort if it is the `V251_ABORT_AFTER` one.
        fn after(&self, n: u64, what: &str, result: anyhow::Result<()>) -> anyhow::Result<()> {
            let at = std::env::var(V251_ABORT_AFTER)
                .ok()
                .and_then(|v| v.parse::<u64>().ok());
            if result.is_ok() && at == Some(n) {
                eprintln!("V251 ABORT after write#{n} {what}");
                std::process::abort();
            }
            result
        }
    }

    impl V251Trait for V251AbortStore {
        fn put_account(&self, a: &Address, s: &V251Acct) -> anyhow::Result<()> {
            self.w("put_account");
            V251Trait::put_account(&*self.inner, a, s)
        }
        fn get_account(&self, a: &Address) -> anyhow::Result<Option<V251Acct>> {
            V251Trait::get_account(&*self.inner, a)
        }
        fn put_code(&self, h: &Hash, c: &[u8]) -> anyhow::Result<()> {
            self.w("put_code");
            V251Trait::put_code(&*self.inner, h, c)
        }
        fn get_code(&self, h: &Hash) -> anyhow::Result<Option<Vec<u8>>> {
            V251Trait::get_code(&*self.inner, h)
        }
        fn put_storage(&self, a: &Address, k: &[u8], v: &[u8]) -> anyhow::Result<()> {
            self.w("put_storage");
            V251Trait::put_storage(&*self.inner, a, k, v)
        }
        fn get_storage(&self, a: &Address, k: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
            V251Trait::get_storage(&*self.inner, a, k)
        }
        fn delete_storage(&self, a: &Address, k: &[u8]) -> anyhow::Result<()> {
            self.w("delete_storage");
            V251Trait::delete_storage(&*self.inner, a, k)
        }
        fn delete_account(&self, a: &Address) -> anyhow::Result<()> {
            self.w("delete_account");
            V251Trait::delete_account(&*self.inner, a)
        }
        fn write_state_batch_sync(
            &self,
            a: &[(Address, V251Acct)],
            s: &[V251Change],
        ) -> anyhow::Result<()> {
            self.w("write_state_batch_sync");
            V251Trait::write_state_batch_sync(&*self.inner, a, s)
        }
        fn write_state_batch_with_applied_tip(
            &self,
            a: &[(Address, V251Acct)],
            s: &[V251Change],
            t: Option<(Hash, u64)>,
            i: &citrate_execution::executor::ReceiptIndexBatch,
            m: Option<&citrate_execution::executor::ModelJobUndo>,
        ) -> anyhow::Result<()> {
            let n = self.w("write_state_batch_with_applied_tip");
            let r = V251Trait::write_state_batch_with_applied_tip(&*self.inner, a, s, t, i, m);
            self.after(n, "write_state_batch_with_applied_tip", r)
        }
        // V251_REORG_OVERRIDE_BEGIN
        fn write_reorg_batch_sync(
            &self,
            a: &[(Address, V251Acct)],
            s: &[V251Change],
            d: &[Address],
            c: &[(Hash, Vec<u8>)],
            t: Option<(Hash, u64)>,
            i: &citrate_execution::executor::ReceiptIndexBatch,
            u: &[citrate_execution::executor::BlockUndo],
        ) -> anyhow::Result<()> {
            let k = self.w("write_reorg_batch_sync");
            let n = self.reorg_batches.fetch_add(1, Ordering::SeqCst) + 1;
            if n == self.fail_reorg_batch_at.load(Ordering::SeqCst) {
                anyhow::bail!("injected storage failure (write_reorg_batch_sync #{n})");
            }
            let r = V251Trait::write_reorg_batch_sync(&*self.inner, a, s, d, c, t, i, u);
            self.after(k, "write_reorg_batch_sync", r)
        }
        // V251_REORG_OVERRIDE_END
        fn put_applied_tip_meta(&self, h: &Hash, n: u64) -> anyhow::Result<()> {
            self.w("put_applied_tip_meta");
            V251Trait::put_applied_tip_meta(&*self.inner, h, n)
        }
        fn put_receipt_index(
            &self,
            i: &citrate_execution::executor::ReceiptIndexBatch,
        ) -> anyhow::Result<()> {
            self.w("put_receipt_index");
            if self.fail_receipt_index.load(Ordering::SeqCst) {
                anyhow::bail!("injected storage failure (put_receipt_index)");
            }
            V251Trait::put_receipt_index(&*self.inner, i)
        }
        fn put_account_version(&self, a: &Address, v: u64) -> anyhow::Result<()> {
            self.w("put_account_version");
            V251Trait::put_account_version(&*self.inner, a, v)
        }
        fn put_account_versions(&self, e: &[(Address, u64)]) -> anyhow::Result<()> {
            self.w("put_account_versions");
            V251Trait::put_account_versions(&*self.inner, e)
        }
        fn get_all_account_versions(&self) -> anyhow::Result<Vec<(Address, u64)>> {
            V251Trait::get_all_account_versions(&*self.inner)
        }
        fn put_global_version(&self, v: u64) -> anyhow::Result<()> {
            self.w("put_global_version");
            V251Trait::put_global_version(&*self.inner, v)
        }
        fn get_global_version(&self) -> anyhow::Result<Option<u64>> {
            V251Trait::get_global_version(&*self.inner)
        }
    }

    fn v251_genesis_root() -> Hash {
        let e = Executor::new(Arc::new(StateDB::new()));
        e.set_balance(&Address(ALICE), U256::from(FUND));
        e.calculate_state_root()
    }

    /// A scenario transfer at the sender's CURRENT account nonce in the producing
    /// executor (read from its state, not hard-coded), so each block's txs carry the
    /// exact sequence the producer will accept: 0, 1 on branch A; 0, 1, 2 on branch B.
    ///
    /// C1-R: each transfer also gets a distinct hash (from, to, nonce), so the
    /// receipt index (keyed by tx hash) can be checked at every crash point.
    /// A transfer for the block built on `parent` by `exec`. r1007 S3-3b:
    /// `exec` holds post(parent), which does not include `parent`'s own txs
    /// (its child executes them), so `from`'s next nonce also counts those.
    fn v251_transfer(
        exec: &Executor,
        parent: Hash,
        from: [u8; 20],
        to: [u8; 20],
        value: u128,
    ) -> Transaction {
        let pending = sealed_registry()
            .lock()
            .get(&parent)
            .map(|b| {
                b.transactions
                    .iter()
                    .filter(|t| t.from == embedded(from))
                    .count() as u64
            })
            .unwrap_or(0);
        let nonce = exec.get_nonce(&Address(from)) + pending;
        c1r_hashed(transfer(from, to, value, nonce), from, to, nonce)
    }

    /// C1-R: stamp a deterministic, distinct hash on a test transaction.
    fn c1r_hashed(mut tx: Transaction, from: [u8; 20], to: [u8; 20], nonce: u64) -> Transaction {
        let mut h = [0u8; 32];
        h[0] = from[0];
        h[1] = to[0];
        h[2..10].copy_from_slice(&nonce.to_be_bytes());
        h[31] = 0xC1;
        tx.hash = Hash::new(h);
        tx
    }

    /// C1-R receipt-index invariant over a store: every transaction of every
    /// block on the applied chain (walked down from `tip`) has a receipt naming
    /// that block and height plus its `t‖block‖tx` marker, and no block of
    /// `all` that is OFF the applied chain has a marker or a receipt naming it.
    /// Returns `Err(detail)` on the first violation.
    ///
    /// `rebuild_prefix`: blocks a from-genesis rebuild (`recover_to_head`) is
    /// re-executing because they are on BOTH the old applied chain and the target
    /// spine. While the durable tip is below them mid-rebuild they keep their
    /// (identical, about-to-be-rewritten) receipts — only the losing segment's
    /// receipts are removed. They must still name their own block, AND the rebuild
    /// marker must be durable, so a restart that converges elsewhere removes them.
    fn c1r_receipts_consistent_with(
        storage: &StorageManager,
        tip: Option<Hash>,
        all: &[&Block],
        rebuild_prefix: &[Hash],
    ) -> Result<(), String> {
        // r1007 S3-3b: a chain block's receipts are those of the txs it
        // EXECUTED, its accepted mergeset; in these linear scenarios that is
        // its selected parent's own list (nothing for a parent at the zero
        // hash). The tip's own txs are included, not executed.
        let executed_by = |b: &Block| -> Vec<Transaction> {
            all.iter()
                .find(|p| p.header.block_hash == b.selected_parent())
                .map(|p| p.transactions.clone())
                .unwrap_or_default()
        };
        let mut applied: Vec<Hash> = Vec::new();
        let mut cursor = tip;
        while let Some(h) = cursor {
            match all.iter().find(|b| b.header.block_hash == h) {
                Some(b) => {
                    applied.push(h);
                    cursor = Some(b.selected_parent());
                }
                None => cursor = None,
            }
        }
        for b in all {
            let h = b.header.block_hash;
            let markers = storage
                .transactions
                .get_block_transactions(&h)
                .map_err(|e| e.to_string())?;
            let executed = executed_by(b);
            if applied.contains(&h) {
                for tx in &executed {
                    let r = storage
                        .transactions
                        .get_receipt(&tx.hash)
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| {
                            format!(
                                "GAP: no receipt for tx {} executed by applied {}",
                                tx.hash, h
                            )
                        })?;
                    if r.block_hash != h || r.block_number != b.header.height {
                        return Err(format!(
                            "receipt for {} names {}@{} not applied {}@{}",
                            tx.hash, r.block_hash, r.block_number, h, b.header.height
                        ));
                    }
                    if !markers.contains(&tx.hash) {
                        return Err(format!("GAP: no block marker for tx {} in {}", tx.hash, h));
                    }
                }
            } else if rebuild_prefix.contains(&h) {
                let marked = storage
                    .transactions
                    .get_receipt_reconcile_marker()
                    .map_err(|e| e.to_string())?
                    .is_some();
                if !markers.is_empty() && !marked {
                    return Err(format!(
                        "STALE: prefix block {} above the tip keeps markers with no rebuild marker",
                        h
                    ));
                }
                for tx in &executed {
                    if let Ok(Some(r)) = storage.transactions.get_receipt(&tx.hash) {
                        if r.block_hash != h {
                            return Err(format!(
                                "prefix receipt for {} names {}",
                                tx.hash, r.block_hash
                            ));
                        }
                        if !marked {
                            return Err(format!(
                                "STALE: prefix receipt for {} above the tip with no rebuild marker",
                                tx.hash
                            ));
                        }
                    }
                }
            } else {
                if !markers.is_empty() {
                    return Err(format!(
                        "STALE: unexecuted block {} keeps {} marker(s)",
                        h,
                        markers.len()
                    ));
                }
                for tx in executed.iter().chain(b.transactions.iter()) {
                    if let Ok(Some(r)) = storage.transactions.get_receipt(&tx.hash) {
                        if r.block_hash == h {
                            return Err(format!(
                                "STALE: receipt for {} names unexecuted {}",
                                tx.hash, h
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn c1r_receipts_consistent(
        storage: &StorageManager,
        tip: Option<Hash>,
        all: &[&Block],
    ) -> Result<(), String> {
        c1r_receipts_consistent_with(storage, tip, all, &[])
    }

    /// C1-R: after a crash, a restarted node must be able to finish converging and
    /// end with a complete receipt index (no permanent gap). Reopens `dir`, seeds the
    /// genesis tip if the crash preceded the first block, then drains / rebuilds to
    /// `head` (fork choice on restart). `blocks` are every block of the scenario,
    /// re-delivered as peers would; the check covers all of them, so a receipt kept
    /// for a block that is NOT on `head`'s chain fails it.
    async fn c1r_resume_and_check(
        dir: &std::path::Path,
        blocks: &[&Block],
        head: &Block,
    ) -> Result<(), String> {
        let storage = Arc::new(StorageManager::new(dir, PruningConfig::default()).expect("reopen"));
        let n_accounts = storage
            .state
            .get_all_accounts()
            .map(|v| v.len())
            .unwrap_or(0);
        if n_accounts == 0 {
            return Ok(()); // crashed before genesis was persisted: a fresh start
        }
        if storage.blocks.get_applied_tip().ok().flatten().is_none() {
            // Genesis state is durable but no block applied yet: production writes
            // the genesis tip at startup; mirror that.
            storage
                .blocks
                .put_applied_tip(&Hash::default(), 0)
                .map_err(|e| e.to_string())?;
        }
        // Hydrate exactly as `start_node` does (bulk reload of the durable state).
        let sdb = StateDB::new();
        for (addr, acct) in storage
            .state
            .get_all_accounts()
            .map_err(|e| e.to_string())?
        {
            sdb.accounts.load_account(addr, acct);
        }
        for ((addr, key), val) in storage.state.get_all_storage().map_err(|e| e.to_string())? {
            sdb.set_storage(addr, key.as_bytes().to_vec(), val.as_bytes().to_vec());
        }
        let exec = Arc::new(Executor::with_storage(
            Arc::new(sdb),
            Some(storage.state.clone()),
        ));
        // The crash may have preceded receipt of later blocks; a restarted node
        // gets them again from peers (sync / gossip). `put_block` is idempotent.
        for b in blocks {
            persist(&storage, b);
        }
        let mut app = CanonicalApplicator::new(exec, storage.clone());
        app.fork_choice = Some(fork_choice_returning(head.header.block_hash));
        let g = Executor::new(Arc::new(StateDB::new()));
        g.set_balance(&Address(ALICE), U256::from(FUND));
        app.set_genesis(g.state_snapshot(), Hash::default());
        app.drive_drain().await;
        if app.applied_tip().await.hash != head.header.block_hash {
            // A restart on the losing sibling: the startup recovery path.
            app.recover_to_head(g.state_snapshot(), Hash::default())
                .await
                .map_err(|e| e.to_string())?;
        }
        let tip = app.applied_tip().await;
        if tip.hash != head.header.block_hash {
            return Err(format!(
                "resume did not reach {} (tip @ {})",
                head.header.block_hash, tip.height
            ));
        }
        if storage
            .transactions
            .get_receipt_reconcile_marker()
            .map_err(|e| e.to_string())?
            .is_some()
        {
            return Err("rebuild marker still set after convergence".to_string());
        }
        c1r_receipts_consistent(&storage, Some(tip.hash), blocks)
    }

    /// C1-R: a third branch C (c1 ← c2) forking off GENESIS, below the rebuild's
    /// shared prefix a1. Fork choice moving to it after a crash abandons a1 too.
    /// Transaction hashes are distinct from every A/B transaction.
    async fn c1r_fork_c() -> (Block, Block) {
        let pc = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pc.set_balance(&Address(ALICE), U256::from(FUND));
        let vrf_c = [0x7C; 32];
        let c1 = produce(
            &pc,
            Hash::default(),
            1,
            vrf_c,
            vec![v251_transfer(&pc, Hash::default(), ALICE, CAROL, 1_000)],
        )
        .await;
        let c2 = produce(
            &pc,
            c1.header.block_hash,
            2,
            vrf_c,
            vec![v251_transfer(&pc, c1.header.block_hash, ALICE, DAVE, 1_000)],
        )
        .await;
        (c1, c2)
    }

    /// The deterministic blocks of the scenario (independent in-memory producers).
    ///
    /// r1007 S3-3b: a block's txs are executed (and its receipts indexed) by
    /// the chain block that accepts it, so the shared prefix is two blocks:
    /// a0 (h1, ALICE→DAVE) and a1 (h2, ALICE→BOB), and a1 accepts a0, so the
    /// shared prefix holds a receipt (a0's tx, under a1). Branch A: a2 (h3,
    /// ALICE→BOB) accepts a1. Branch B (heavier): b2 (h3, ALICE→CAROL) accepts
    /// a1, b3 (h4, ALICE→CAROL) accepts b2. Returns (a0, a1, a2, b2, b3).
    async fn v251_blocks() -> (Block, Block, Block, Block, Block) {
        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        let a0 = produce(
            &pa,
            Hash::default(),
            1,
            VRF_OUT,
            vec![v251_transfer(&pa, Hash::default(), ALICE, DAVE, 1_000)],
        )
        .await;
        let a1 = produce(
            &pa,
            a0.header.block_hash,
            2,
            VRF_OUT,
            vec![v251_transfer(&pa, a0.header.block_hash, ALICE, BOB, 1_000)],
        )
        .await;
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        let _ = replay_sealed(&pb, a0.header.block_hash).await;
        let _ = replay_sealed(&pb, a1.header.block_hash).await;
        let a2 = produce(
            &pa,
            a1.header.block_hash,
            3,
            VRF_OUT,
            vec![v251_transfer(&pa, a1.header.block_hash, ALICE, BOB, 1_000)],
        )
        .await;
        let vrf_b = [0x5B; 32];
        let b2 = produce(
            &pb,
            a1.header.block_hash,
            3,
            vrf_b,
            vec![v251_transfer(
                &pb,
                a1.header.block_hash,
                ALICE,
                CAROL,
                1_000,
            )],
        )
        .await;
        let b3 = produce(
            &pb,
            b2.header.block_hash,
            4,
            vrf_b,
            vec![v251_transfer(
                &pb,
                b2.header.block_hash,
                ALICE,
                CAROL,
                1_000,
            )],
        )
        .await;
        (a0, a1, a2, b2, b3)
    }

    /// CHILD body: the scenario, with every executor write going through the
    /// abort store. Prints the total write count when it completes.
    async fn v251_child_scenario(dir: &std::path::Path, abort_at: u64) {
        let storage =
            Arc::new(StorageManager::new(dir, PruningConfig::default()).expect("storage"));
        let store = Arc::new(V251AbortStore {
            inner: storage.state.clone(),
            writes: AtomicU64::new(0),
            abort_at,
            fail_receipt_index: AtomicBool::new(false),
            fail_reorg_batch_at: AtomicU64::new(0),
            reorg_batches: AtomicU64::new(0),
        });
        let exec = Arc::new(Executor::with_storage(
            Arc::new(StateDB::new()),
            Some(store.clone()),
        ));
        exec.set_balance(&Address(ALICE), U256::from(FUND));
        exec.persist_state_changes().await.expect("persist genesis");
        let (a0, a1, a2, b2, b3) = v251_blocks().await;
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        persist(&storage, &a0);
        app.apply_received(&a0).await;
        persist(&storage, &a1);
        app.apply_received(&a1).await;
        persist(&storage, &a2);
        app.apply_received(&a2).await;
        persist(&storage, &b2);
        persist(&storage, &b3);
        if std::env::var("V251_SCENARIO").as_deref() == Ok("recover") {
            // Restart-style deep recovery: a fresh applicator (ring = tip only)
            // cannot reorg; recover_to_head rebuilds from genesis to b3.
            drop(app);
            let mut app2 = CanonicalApplicator::new(exec.clone(), storage.clone());
            app2.fork_choice = Some(fork_choice_returning(b3.header.block_hash));
            let g = Executor::new(Arc::new(StateDB::new()));
            g.set_balance(&Address(ALICE), U256::from(FUND));
            let ok = app2
                .recover_to_head(g.state_snapshot(), Hash::default())
                .await
                .expect("recover_to_head");
            assert!(ok, "child: recovery reached b3");
            assert_eq!(app2.applied_tip().await.height, 4, "child: recovered to B");
        } else {
            app.fork_choice = Some(fork_choice_returning(b3.header.block_hash));
            app.apply_received(&b3).await;
            assert_eq!(app.applied_tip().await.height, 4, "child: reorged to B");
        }
        println!("V251_TOTAL_WRITES={}", store.writes.load(Ordering::SeqCst));
    }

    /// Reopen `dir` like `start_node` and check the boot invariant.
    /// Returns (tip height or None, invariant holds, detail).
    #[allow(clippy::too_many_arguments)]
    fn v251_check(
        dir: &std::path::Path,
        a0: &Block,
        a1: &Block,
        a2: &Block,
        b2: &Block,
        b3: &Block,
        prefix: &[Hash],
    ) -> (Option<u64>, bool, String) {
        let storage = StorageManager::new(dir, PruningConfig::default()).expect("reopen");
        let sdb = StateDB::new();
        for (addr, acct) in storage.state.get_all_accounts().expect("accounts") {
            sdb.accounts.load_account(addr, acct);
        }
        for ((addr, key), val) in storage.state.get_all_storage().expect("storage") {
            sdb.set_storage(addr, key.as_bytes().to_vec(), val.as_bytes().to_vec());
        }
        let n_accounts = storage
            .state
            .get_all_accounts()
            .map(|v| v.len())
            .unwrap_or(0);
        let root = sdb.calculate_state_root();
        let tip = storage.blocks.get_applied_tip().ok().flatten();
        if tip.is_none() && n_accounts == 0 {
            return (
                None,
                true,
                "pre-genesis (nothing persisted yet)".to_string(),
            );
        }
        let expected = match tip {
            None => v251_genesis_root(),
            // Height 0 = genesis (the scenario's genesis hash is Hash::default();
            // in production it is block 0, whose state_root is the genesis root).
            Some((_, 0)) => v251_genesis_root(),
            Some((h, _)) => {
                let named = [a0, a1, a2, b2, b3]
                    .iter()
                    .find(|b| b.header.block_hash == h)
                    .map(|b| b.state_root);
                named.unwrap_or_else(|| {
                    storage
                        .blocks
                        .get_block(&h)
                        .ok()
                        .flatten()
                        .map(|b| b.state_root)
                        .unwrap_or_default()
                })
            }
        };
        let label = |h: &Hash| {
            [("a0", a0), ("a1", a1), ("a2", a2), ("b2", b2), ("b3", b3)]
                .iter()
                .find(|(_, b)| b.header.block_hash == *h)
                .map(|(n, _)| n.to_string())
                .unwrap_or_else(|| format!("{h}"))
        };
        let which_root = [
            ("genesis", v251_genesis_root()),
            ("a0", a0.state_root),
            ("a1", a1.state_root),
            ("a2", a2.state_root),
            ("b2", b2.state_root),
            ("b3", b3.state_root),
        ]
        .iter()
        .find(|(_, r)| *r == root)
        .map(|(n, _)| n.to_string())
        .unwrap_or_else(|| "UNKNOWN".to_string());
        // C1-R: the receipt index must describe exactly the durable applied chain.
        let receipts =
            c1r_receipts_consistent_with(&storage, tip.map(|t| t.0), &[a0, a1, a2, b2, b3], prefix);
        let detail = format!(
            "tip={} durable_state_is={} ok={} receipts={}",
            tip.map(|(h, n)| format!("{}@{n}", label(&h)))
                .unwrap_or_else(|| "none".into()),
            which_root,
            root == expected,
            match &receipts {
                Ok(()) => "consistent".to_string(),
                Err(e) => e.clone(),
            }
        );
        (
            tip.map(|t| t.1),
            root == expected && receipts.is_ok(),
            detail,
        )
    }

    fn v251_spawn(test: &str, envs: &[(&str, String)]) -> std::process::Child {
        let exe = std::env::current_exe().expect("exe");
        let mut cmd = std::process::Command::new(exe);
        cmd.args([test, "--exact", "--nocapture", "--test-threads=1"]);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        cmd.spawn().expect("spawn child")
    }

    /// The random-SIGKILL child's end of a run: clear the `current` marker
    /// FIRST, then remove the run's store. A kill during the removal then
    /// leaves no marker naming a half-deleted store (chain CI run 42906538713
    /// panicked reopening one: `expect("reopen")`). The write truncates, so a
    /// kill inside it leaves an empty marker, which also names no run.
    fn v251_retire_run(dir: &std::path::Path, sub: &std::path::Path) {
        std::fs::write(dir.join("current"), b"").expect("clear current");
        std::fs::remove_dir_all(sub).ok();
    }

    /// The store the parent inspects after a SIGKILL: the run the marker
    /// names, if it has a RocksDB `CURRENT` file. `None` before the first run
    /// and while a finished run is being removed.
    fn v251_run_to_inspect(dir: &std::path::Path) -> Option<std::path::PathBuf> {
        let current = std::fs::read_to_string(dir.join("current")).unwrap_or_default();
        let run = std::path::PathBuf::from(current);
        (!run.as_os_str().is_empty() && run.join("CURRENT").exists()).then_some(run)
    }

    /// A finished run whose removal is interrupted is never inspected: the
    /// marker is cleared before the store is touched. Models the kill that
    /// left a half-deleted store (MANIFEST gone, CURRENT still there).
    #[tokio::test]
    async fn verify251_a_run_being_removed_is_never_inspected() {
        let dir = tempfile::tempdir().expect("dir");
        let sub = dir.path().join("run0");
        std::fs::create_dir_all(&sub).expect("subdir");
        std::fs::write(dir.path().join("current"), sub.to_string_lossy().as_bytes())
            .expect("current");
        v251_child_scenario(&sub, u64::MAX).await;
        assert_eq!(v251_run_to_inspect(dir.path()), Some(sub.clone()));
        // The first step of `v251_retire_run`, then a kill part-way through the
        // removal: the store loses its MANIFEST but keeps CURRENT.
        std::fs::write(dir.path().join("current"), b"").expect("clear current");
        for entry in std::fs::read_dir(&sub).expect("read_dir") {
            let path = entry.expect("entry").path();
            if path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("MANIFEST"))
            {
                std::fs::remove_file(&path).expect("remove manifest");
            }
        }
        assert!(sub.join("CURRENT").exists(), "fixture: CURRENT remains");
        assert_eq!(v251_run_to_inspect(dir.path()), None);
        // The full retire leaves nothing to inspect either.
        v251_retire_run(dir.path(), &sub);
        assert!(!sub.exists());
        assert_eq!(v251_run_to_inspect(dir.path()), None);
    }

    /// Child entry point (a no-op unless V251_CHILD_DIR is set).
    #[tokio::test]
    async fn verify251_child() {
        let Ok(dir) = std::env::var(V251_DIR) else {
            return;
        };
        let dir = std::path::PathBuf::from(dir);
        if std::env::var(V251_LOOP).is_ok() {
            // Random-SIGKILL mode: run the scenario repeatedly on fresh subdirs.
            for i in 0.. {
                let sub = dir.join(format!("run{i}"));
                std::fs::create_dir_all(&sub).expect("subdir");
                std::fs::write(dir.join("current"), sub.to_string_lossy().as_bytes())
                    .expect("current");
                v251_child_scenario(&sub, u64::MAX).await;
                v251_retire_run(&dir, &sub);
            }
        }
        let abort_at: u64 = std::env::var(V251_ABORT_AT)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(u64::MAX);
        v251_child_scenario(&dir, abort_at).await;
    }

    /// Deterministic crash at EVERY write boundary of the scenario.
    #[tokio::test]
    async fn verify251_abort_at_every_write_keeps_state_and_tip_consistent() {
        v251_abort_sweep("reorg").await;
    }

    #[tokio::test]
    async fn verify251_abort_at_every_write_recover_to_head() {
        v251_abort_sweep("recover").await;
    }

    async fn v251_abort_sweep(scenario: &str) {
        if std::env::var(V251_DIR).is_ok() {
            return;
        }
        let test = "canonical_apply::tests::verify251_child";
        let (a0, a1, a2, b2, b3) = v251_blocks().await;
        let (c1, c2) = c1r_fork_c().await;
        // C1-R: in the `recover` scenario a0, a1 are the rebuild's common prefix (see
        // `c1r_receipts_consistent_with`); the `reorg` scenario allows nothing ahead.
        let prefix: Vec<Hash> = if scenario == "recover" {
            vec![a0.header.block_hash, a1.header.block_hash]
        } else {
            Vec::new()
        };
        // Dry run: count writes.
        let dry = tempfile::tempdir().expect("dir");
        let out = v251_spawn(
            test,
            &[
                (V251_DIR, dry.path().to_string_lossy().into()),
                ("V251_SCENARIO", scenario.to_string()),
            ],
        )
        .wait_with_output()
        .expect("dry");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let total: u64 = stdout
            .lines()
            .find_map(|l| {
                l.split("V251_TOTAL_WRITES=")
                    .nth(1)
                    .map(|v| v.trim().parse().unwrap())
            })
            .unwrap_or_else(|| {
                panic!(
                    "dry run failed: {stdout}\n{}",
                    String::from_utf8_lossy(&out.stderr)
                )
            });
        let (_, ok, d) = v251_check(dry.path(), &a0, &a1, &a2, &b2, &b3, &prefix);
        println!("V251 [{scenario}] dry run: total_writes={total} final: {d}");
        assert!(ok);
        let mut torn = Vec::new();
        for k in 1..=total {
            let dir = tempfile::tempdir().expect("dir");
            let out = v251_spawn(
                test,
                &[
                    (V251_DIR, dir.path().to_string_lossy().into()),
                    (V251_ABORT_AT, k.to_string()),
                    ("V251_SCENARIO", scenario.to_string()),
                ],
            )
            .wait_with_output()
            .expect("child");
            let err = String::from_utf8_lossy(&out.stderr);
            let what = err
                .lines()
                .find(|l| l.contains("V251 ABORT"))
                .unwrap_or("?")
                .to_string();
            let (_, ok, d) = v251_check(dir.path(), &a0, &a1, &a2, &b2, &b3, &prefix);
            println!("V251 [{scenario}] abort k={k:>2} [{what}] -> {d}");
            if !ok {
                torn.push(format!("k={k} {what} {d}"));
            }
            // C1-R: the restarted node converges with no receipt gap — toward the
            // same head, and (on a copy of the crashed store) toward branch C,
            // which forks below the rebuild's shared prefix.
            let other = tempfile::tempdir().expect("dir");
            c1r_copy_dir(dir.path(), other.path());
            if let Err(e) = c1r_resume_and_check(dir.path(), &[&a0, &a1, &a2, &b2, &b3], &b3).await
            {
                torn.push(format!("k={k} {what} resume: {e}"));
            }
            if let Err(e) =
                c1r_resume_and_check(other.path(), &[&a0, &a1, &a2, &b2, &b3, &c1, &c2], &c2).await
            {
                torn.push(format!("k={k} {what} resume toward C: {e}"));
            }
        }
        assert!(
            torn.is_empty(),
            "TORN durable state/tip after crash: {torn:#?}"
        );
    }

    /// C1-R (Codex re-check on #336): a from-genesis rebuild A→B keeps the shared
    /// prefix a1's receipts while the durable tip sits at genesis. Crash right
    /// after that reset batch, then restart with fork choice on branch C (forks
    /// below a1): a1's receipt and block marker must be gone once C is applied.
    /// Before the rebuild marker, nothing ever revisited a1 and its receipt stayed
    /// (`eth_getTransactionReceipt` reported an abandoned transaction as mined).
    #[tokio::test]
    async fn c1r_crash_after_rebuild_reset_then_fork_choice_below_prefix() {
        if std::env::var(V251_DIR).is_ok() {
            return;
        }
        let (a0, a1, a2, b2, b3) = v251_blocks().await;
        let (c1, c2) = c1r_fork_c().await;
        let dir = tempfile::tempdir().expect("dir");
        c1r_crash_after_rebuild_reset(dir.path(), &a0, &a1, &a2);
        c1r_resume_and_check(dir.path(), &[&a0, &a1, &a2, &b2, &b3, &c1, &c2], &c2)
            .await
            .expect("restart converging on C leaves no receipt of the abandoned prefix");
        let storage = StorageManager::new(dir.path(), PruningConfig::default()).expect("reopen");
        assert!(
            storage
                .transactions
                .get_receipt(&a0.transactions[0].hash)
                .expect("read")
                .is_none(),
            "a0 is not accepted on C: its receipt (under a1) is gone"
        );
        assert!(storage
            .transactions
            .get_block_transactions(&a1.header.block_hash)
            .expect("read")
            .is_empty());
    }

    /// C1-R: run the `recover` scenario in a child and crash it right after the
    /// rebuild's reset batch (before the first replayed block), leaving the durable
    /// tip at genesis, a1's receipt above it and the rebuild marker at a2. Asserts
    /// that precondition.
    fn c1r_crash_after_rebuild_reset(dir: &std::path::Path, a0: &Block, a1: &Block, a2: &Block) {
        let test = "canonical_apply::tests::verify251_child";
        // Find the rebuild's reset batch: the first reorg batch of the `recover`
        // scenario (the linear a1/a2 applies use the applied-tip batch).
        let dry = tempfile::tempdir().expect("dir");
        let out = v251_spawn(
            test,
            &[
                (V251_DIR, dry.path().to_string_lossy().into()),
                ("V251_SCENARIO", "recover".to_string()),
                ("V251_TRACE", "1".to_string()),
            ],
        )
        .wait_with_output()
        .expect("dry");
        let trace = String::from_utf8_lossy(&out.stderr);
        let reset_at: u64 = trace
            .lines()
            .find(|l| l.contains("write_reorg_batch_sync"))
            .and_then(|l| l.split("write#").nth(1))
            .and_then(|r| r.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("no reset batch in trace:\n{trace}"));
        // Crash before the write that follows the reset (the first replay block).
        let out = v251_spawn(
            test,
            &[
                (V251_DIR, dir.to_string_lossy().into()),
                ("V251_SCENARIO", "recover".to_string()),
                (V251_ABORT_AT, (reset_at + 1).to_string()),
            ],
        )
        .wait_with_output()
        .expect("child");
        assert!(!out.status.success(), "child must have crashed");
        // Precondition: the crash left exactly the state Codex described.
        let storage = StorageManager::new(dir, PruningConfig::default()).expect("reopen");
        let tip = storage.blocks.get_applied_tip().expect("tip");
        assert_eq!(tip.map(|t| t.1), Some(0), "durable tip reset to genesis");
        // r1007 S3-3b: a1 accepts a0, so a0's tx's receipt is indexed under a1.
        let r = storage
            .transactions
            .get_receipt(&a0.transactions[0].hash)
            .expect("read");
        assert_eq!(
            r.map(|r| r.block_hash),
            Some(a1.header.block_hash),
            "shared prefix a1 keeps its receipt above the durable tip"
        );
        assert_eq!(
            storage
                .transactions
                .get_receipt_reconcile_marker()
                .expect("read"),
            Some((a2.header.block_hash, 3)),
            "the reset batch recorded the old applied tip"
        );
    }

    /// C1-R: the interrupted-rebuild cleanup hits a STORAGE FAILURE. The marker
    /// must survive it, and the next rebuild (toward branch C, which forks below
    /// the old prefix a1) must not record its own marker over it: before this, the
    /// cleanup logged the error and the rebuild went on, replacing the marker with
    /// its own lower `pre_tip`, so a1's receipt was out of the cleanup's reach and
    /// `eth_getTransactionReceipt` reported the abandoned transaction as mined for
    /// good. Once the store recovers, the retried cleanup removes it and the
    /// rebuild converges on C with a consistent receipt index.
    #[tokio::test]
    async fn c1r_failed_cleanup_keeps_marker_and_blocks_rebuild_until_it_succeeds() {
        if std::env::var(V251_DIR).is_ok() {
            return;
        }
        let (a0, a1, a2, b2, b3) = v251_blocks().await;
        let (c1, c2) = c1r_fork_c().await;
        let dir = tempfile::tempdir().expect("dir");
        c1r_crash_after_rebuild_reset(dir.path(), &a0, &a1, &a2);

        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("reopen"));
        let sdb = StateDB::new();
        for (addr, acct) in storage.state.get_all_accounts().expect("accounts") {
            sdb.accounts.load_account(addr, acct);
        }
        for ((addr, key), val) in storage.state.get_all_storage().expect("storage") {
            sdb.set_storage(addr, key.as_bytes().to_vec(), val.as_bytes().to_vec());
        }
        let store = Arc::new(V251AbortStore {
            inner: storage.state.clone(),
            writes: AtomicU64::new(0),
            abort_at: u64::MAX,
            fail_receipt_index: AtomicBool::new(true),
            fail_reorg_batch_at: AtomicU64::new(0),
            reorg_batches: AtomicU64::new(0),
        });
        let exec = Arc::new(Executor::with_storage(Arc::new(sdb), Some(store.clone())));
        let all = [&a0, &a1, &a2, &b2, &b3, &c1, &c2];
        for b in all {
            persist(&storage, b);
        }
        let marker =
            |s: &StorageManager| s.transactions.get_receipt_reconcile_marker().expect("read");
        let a1_receipt = |s: &StorageManager| {
            s.transactions
                .get_receipt(&a0.transactions[0].hash)
                .expect("read")
                .map(|r| r.block_hash)
        };

        // Startup cleanup fails: the marker and a1's receipt are untouched.
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        assert_eq!(
            marker(&storage),
            Some((a2.header.block_hash, 3)),
            "startup failure keeps the marker"
        );
        assert_eq!(a1_receipt(&storage), Some(a1.header.block_hash));

        // A rebuild toward C while the store still fails: refused, nothing changed.
        app.fork_choice = Some(fork_choice_returning(c2.header.block_hash));
        let g = Executor::new(Arc::new(StateDB::new()));
        g.set_balance(&Address(ALICE), U256::from(FUND));
        app.set_genesis(g.state_snapshot(), Hash::default());
        let res = app
            .recover_to_head(g.state_snapshot(), Hash::default())
            .await;
        assert!(
            res.is_err(),
            "the rebuild must abort when the cleanup cannot commit: {res:?}"
        );
        assert_eq!(
            marker(&storage),
            Some((a2.header.block_hash, 3)),
            "the original marker is not replaced by the rebuild's own"
        );
        assert_eq!(app.applied_tip().await.height, 0, "applied tip unchanged");
        assert_eq!(a1_receipt(&storage), Some(a1.header.block_hash));

        // The store recovers: the retried cleanup and the rebuild both complete.
        store.fail_receipt_index.store(false, Ordering::SeqCst);
        let ok = app
            .recover_to_head(g.state_snapshot(), Hash::default())
            .await
            .expect("rebuild after the store recovers");
        assert!(ok, "rebuild converged");
        let tip = app.applied_tip().await;
        assert_eq!(tip.hash, c2.header.block_hash, "converged on C");
        assert_eq!(
            marker(&storage),
            None,
            "marker cleared once the cleanup is durable"
        );
        assert_eq!(
            a1_receipt(&storage),
            None,
            "a1 is not executed on C: its receipt is gone"
        );
        c1r_receipts_consistent(&storage, Some(tip.hash), &all).expect("receipt index matches C");
    }

    /// Copy a (closed) RocksDB directory, so one crashed store can be resumed
    /// along two different fork choices.
    fn c1r_copy_dir(from: &std::path::Path, to: &std::path::Path) {
        for entry in std::fs::read_dir(from).expect("read_dir") {
            let entry = entry.expect("entry");
            let dst = to.join(entry.file_name());
            if entry.file_type().expect("type").is_dir() {
                std::fs::create_dir_all(&dst).expect("mkdir");
                c1r_copy_dir(&entry.path(), &dst);
            } else {
                std::fs::copy(entry.path(), &dst).expect("copy");
            }
        }
    }

    /// Random wall-clock SIGKILL of a child looping the scenario.
    #[tokio::test]
    async fn verify251_random_sigkill_keeps_state_and_tip_consistent() {
        if std::env::var(V251_DIR).is_ok() {
            return;
        }
        let test = "canonical_apply::tests::verify251_child";
        let (a0, a1, a2, b2, b3) = v251_blocks().await;
        let mut seed: u64 = std::env::var(V251_SEED)
            .ok()
            .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0x2510_2510_2510_2510);
        let mut torn = Vec::new();
        let rounds: u64 = std::env::var(V251_ROUNDS)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(40);
        for r in 0..rounds {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            println!("V251 sigkill r={r} seed=0x{seed:016x}");
            let dir = tempfile::tempdir().expect("dir");
            let mut child = v251_spawn(
                test,
                &[
                    (V251_DIR, dir.path().to_string_lossy().into()),
                    (V251_LOOP, "1".into()),
                ],
            );
            let wait_ms = 300 + seed % 1500;
            std::thread::sleep(std::time::Duration::from_millis(wait_ms));
            child.kill().expect("SIGKILL");
            let _ = child.wait();
            let Some(current) = v251_run_to_inspect(dir.path()) else {
                println!("V251 sigkill r={r}: no run in progress (not started, or being removed)");
                continue;
            };
            let (_, ok, d) = v251_check(&current, &a0, &a1, &a2, &b2, &b3, &[]);
            println!("V251 sigkill r={r} after {wait_ms} ms -> {d}");
            if !ok {
                torn.push(format!("r={r} {d}"));
            }
        }
        assert!(torn.is_empty(), "TORN after SIGKILL: {torn:#?}");
    }

    // =====================================================================
    // F3 (2026-09-28): a panic mid-rebuild must clear `rebuild_in_progress`.
    // Before the RAII guard, `maybe_runtime_rebuild` cleared the flag with a
    // plain store AFTER the await, so a panic (or cancellation) inside
    // `recover_to_head` left it stuck true and wedged the #126-gated producer
    // until a node restart. The guard's `Drop` runs during unwind, so the flag
    // is cleared even on panic.
    // =====================================================================
    #[test]
    fn f3_rebuild_in_progress_guard_clears_flag_on_panic() {
        let flag = Arc::new(AtomicBool::new(false));
        // Enter a rebuild (as `maybe_runtime_rebuild` does with swap(true)).
        assert!(!flag.swap(true, Ordering::SeqCst));
        let f = flag.clone();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = RebuildInProgressGuard { flag: f };
            panic!("simulated panic mid-rebuild");
        }));
        assert!(r.is_err(), "the panic must propagate");
        assert!(
            !flag.load(Ordering::SeqCst),
            "F3: rebuild_in_progress must be cleared after a panic mid-rebuild"
        );
    }

    #[test]
    fn f3_rebuild_in_progress_guard_clears_flag_on_normal_return() {
        let flag = Arc::new(AtomicBool::new(false));
        assert!(!flag.swap(true, Ordering::SeqCst));
        {
            let _guard = RebuildInProgressGuard { flag: flag.clone() };
            assert!(flag.load(Ordering::SeqCst), "flag held during the rebuild");
        }
        assert!(!flag.load(Ordering::SeqCst), "flag cleared on normal drop");
    }

    // =====================================================================
    // C1-R (betanet): a node that APPLIES a block it did not produce must store
    // that block's receipts (same store + format as the producer), atomically
    // with the apply, and a reorg must move them to the winning branch.
    // =====================================================================

    const C1R_TOPIC: [u8; 32] = [0xC1; 32];

    /// A deploy whose init code emits `LOG1(C1R_TOPIC)` over empty data and
    /// deploys empty runtime code: `PUSH32 topic; PUSH1 0; PUSH1 0; LOG1; STOP`.
    fn c1r_log_deploy(from: [u8; 20], nonce: u64) -> Transaction {
        let mut code = vec![0x7f];
        code.extend_from_slice(&C1R_TOPIC);
        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xa1, 0x00]);
        let tx = Transaction {
            nonce,
            from: embedded(from),
            to: None,
            value: 0,
            gas_limit: 200_000,
            gas_price: 1_000_000_000,
            data: code,
            signature: Signature::new([1; 64]),
            chain_id: Some(40204),
            ..Default::default()
        };
        c1r_hashed(tx, from, [0xDE; 20], nonce)
    }

    fn c1r_rpc(storage: Arc<StorageManager>, exec: Arc<Executor>) -> jsonrpc_core::IoHandler {
        std::env::set_var("CITRATE_ALLOW_ANONYMOUS_RATE_LIMIT", "1");
        let mut io = jsonrpc_core::IoHandler::new();
        citrate_api::eth_rpc::register_eth_methods_with_finality(
            &mut io,
            storage,
            Arc::new(citrate_sequencer::mempool::Mempool::new(
                citrate_sequencer::mempool::MempoolConfig::default(),
            )),
            exec,
            40204,
            Arc::new(citrate_api::FilterRegistry::new()),
            None,
            Arc::new(AtomicU64::new(0)),
        );
        io
    }

    /// One JSON-RPC call, off the async runtime (the handlers `block_on`).
    async fn c1r_call(
        io: &Arc<jsonrpc_core::IoHandler>,
        method: &str,
        params: serde_json::Value,
    ) -> serde_json::Value {
        let io = io.clone();
        let req =
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
        let resp = tokio::task::spawn_blocking(move || io.handle_request_sync(&req))
            .await
            .expect("rpc task")
            .expect("rpc response");
        serde_json::from_str(&resp).expect("rpc json")
    }

    fn c1r_hex(h: &Hash) -> String {
        format!("0x{}", hex::encode(h.as_bytes()))
    }

    /// C1-R: a FOLLOWER (store-backed, produces nothing) that applies a peer's
    /// block serves `eth_getTransactionReceipt` and `eth_getLogs` for it from the
    /// real RPC handlers. Before the block is applied, the receipt is null (the
    /// block bytes alone carry no receipts) — the gap followers had for every
    /// block they did not produce.
    #[tokio::test]
    async fn c1r_follower_serves_receipt_and_logs_for_applied_peer_block() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");
        let app = CanonicalApplicator::new(follower.clone(), storage.clone());

        // The peer (an independent producer) builds block 1: a transfer and a
        // deploy that emits one log.
        let peer = Arc::new(Executor::new(Arc::new(StateDB::new())));
        peer.set_balance(&Address(ALICE), U256::from(FUND));
        let xfer = c1r_hashed(transfer(ALICE, BOB, 1_000, 0), ALICE, BOB, 0);
        let deploy = c1r_log_deploy(ALICE, 1);
        let block = produce(
            &peer,
            Hash::default(),
            1,
            VRF_OUT,
            vec![xfer.clone(), deploy.clone()],
        )
        .await;
        // r1007 S3-3b: `block` carries the txs; its child accepts and executes
        // them, and the receipts and logs are indexed under the child.
        let child = produce(&peer, block.header.block_hash, 2, VRF_OUT, vec![]).await;
        let bh = child.header.block_hash;

        let io = Arc::new(c1r_rpc(storage.clone(), follower.clone()));
        persist(&storage, &block);
        let before = c1r_call(
            &io,
            "eth_getTransactionReceipt",
            serde_json::json!([c1r_hex(&deploy.hash)]),
        )
        .await;
        assert!(
            before["result"].is_null(),
            "not yet applied: no receipt ({before})"
        );

        assert!(matches!(
            app.apply_received(&block).await,
            ApplyOutcome::Applied { height: 1, .. }
        ));
        let still = c1r_call(
            &io,
            "eth_getTransactionReceipt",
            serde_json::json!([c1r_hex(&deploy.hash)]),
        )
        .await;
        assert!(
            still["result"].is_null(),
            "included, not executed: no receipt ({still})"
        );
        persist(&storage, &child);
        assert!(matches!(
            app.apply_received(&child).await,
            ApplyOutcome::Applied { height: 2, .. }
        ));

        // Same store + format as the producer: CF_RECEIPTS by tx hash, block marker.
        for tx in [&xfer, &deploy] {
            let r = storage
                .transactions
                .get_receipt(&tx.hash)
                .expect("read receipt")
                .expect("follower stored the receipt");
            assert_eq!(r.block_hash, bh);
            assert_eq!(r.block_number, 2);
            assert!(r.status, "tx {} succeeded", tx.hash);
            assert!(storage
                .transactions
                .get_transaction(&tx.hash)
                .expect("read tx")
                .is_some());
        }
        let mut marked = storage
            .transactions
            .get_block_transactions(&bh)
            .expect("markers");
        marked.sort();
        let mut want = vec![xfer.hash, deploy.hash];
        want.sort();
        assert_eq!(marked, want);

        let rcpt = c1r_call(
            &io,
            "eth_getTransactionReceipt",
            serde_json::json!([c1r_hex(&deploy.hash)]),
        )
        .await;
        let rcpt = &rcpt["result"];
        assert_eq!(rcpt["blockHash"], c1r_hex(&bh), "{rcpt}");
        assert_eq!(rcpt["blockNumber"], "0x2");
        assert_eq!(
            rcpt["includingBlockHash"],
            c1r_hex(&block.header.block_hash)
        );
        assert_eq!(rcpt["status"], "0x1");
        assert_eq!(
            rcpt["logs"][0]["topics"][0],
            c1r_hex(&Hash::new(C1R_TOPIC)),
            "{rcpt}"
        );

        let logs = c1r_call(
            &io,
            "eth_getLogs",
            serde_json::json!([{"fromBlock": "0x1", "toBlock": "0x2"}]),
        )
        .await;
        let logs = logs["result"].as_array().cloned().unwrap_or_default();
        assert_eq!(logs.len(), 1, "one log, in the accepting block 2: {logs:?}");
        assert_eq!(logs[0]["blockHash"], c1r_hex(&bh));
        assert_eq!(logs[0]["transactionHash"], c1r_hex(&deploy.hash));
        assert_eq!(logs[0]["topics"][0], c1r_hex(&Hash::new(C1R_TOPIC)));
    }

    /// C1-R: receipts are not consensus data — storing them must not move the
    /// state root. The follower's applied root equals the peer's sealed root and
    /// equals the root of an executor that applied the same block without a
    /// receipt-indexing store.
    #[tokio::test]
    async fn c1r_receipt_index_does_not_change_state_root() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let indexed = store_backed(&storage);
        indexed.set_balance(&Address(ALICE), U256::from(FUND));
        indexed
            .persist_state_changes()
            .await
            .expect("persist genesis");
        let plain = Arc::new(Executor::new(Arc::new(StateDB::new())));
        plain.set_balance(&Address(ALICE), U256::from(FUND));

        let peer = Arc::new(Executor::new(Arc::new(StateDB::new())));
        peer.set_balance(&Address(ALICE), U256::from(FUND));
        let block = produce(
            &peer,
            Hash::default(),
            1,
            VRF_OUT,
            vec![
                c1r_hashed(transfer(ALICE, BOB, 7, 0), ALICE, BOB, 0),
                c1r_log_deploy(ALICE, 1),
            ],
        )
        .await;
        // r1007 S3-3b: `child` accepts `block` and executes its txs.
        let child = produce(&peer, block.header.block_hash, 2, VRF_OUT, vec![]).await;
        let calc = RewardCalculator::new(canonical_reward_config());
        let emission =
            |h: u64, t: &[Transaction], r: &[citrate_execution::types::TransactionReceipt]| {
                canonical_emission(&calc, h, t, r)
            };
        let members = [citrate_execution::acceptance::AcceptedBlock {
            block: &block,
            color: citrate_consensus::acceptance::InclusionColor::SelectedParent,
        }];
        for (exec, what) in [(&indexed, "indexed"), (&plain, "plain")] {
            let (r1, _) = exec
                .apply_accepting_block(&block, &[], &emission, Default::default(), true, true)
                .await
                .unwrap_or_else(|e| panic!("{what} apply of block: {e}"));
            assert_eq!(r1, block.state_root, "{what}");
            let (r2, _) = exec
                .apply_accepting_block(
                    &child,
                    &members,
                    &emission,
                    [(block.header.height, *block.header.block_hash.as_bytes())]
                        .into_iter()
                        .collect(),
                    true,
                    true,
                )
                .await
                .unwrap_or_else(|e| panic!("{what} apply of child: {e}"));
            assert_eq!(r2, child.state_root, "{what}");
        }
        assert_eq!(indexed.calculate_state_root(), plain.calculate_state_root());
        assert!(storage
            .transactions
            .get_receipt(&block.transactions[0].hash)
            .expect("read")
            .is_some());
    }

    /// C1-R: a reorg REPLACES receipts. A tx included on both branches ends with
    /// the winning block's receipt; the abandoned block keeps no marker and no
    /// receipt names it. A reorg that ABORTS (bad block on the winning branch)
    /// leaves the original branch's receipts exactly in place.
    #[tokio::test]
    async fn c1r_reorg_replaces_receipts_and_abort_restores_them() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");
        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());

        let shared = c1r_hashed(transfer(ALICE, DAVE, 1_000, 0), ALICE, DAVE, 0);
        let both = c1r_hashed(transfer(ALICE, BOB, 1_000, 1), ALICE, BOB, 1);
        let only_b = c1r_hashed(transfer(ALICE, CAROL, 1_000, 2), ALICE, CAROL, 2);

        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        let a1 = produce(&pa, Hash::default(), 1, VRF_OUT, vec![shared.clone()]).await;
        let a2 = produce(&pa, a1.header.block_hash, 2, VRF_OUT, vec![both.clone()]).await;
        // r1007 S3-3b: a block's txs are executed (and indexed) by its chain
        // child, so each branch ends with an empty block that accepts the last
        // tx-carrying one.
        let a3 = produce(&pa, a2.header.block_hash, 3, VRF_OUT, vec![]).await;

        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        let _b1 = produce(&pb, Hash::default(), 1, VRF_OUT, vec![shared.clone()]).await;
        let vrf_b = [0x5B; 32];
        let b2 = produce(&pb, a1.header.block_hash, 2, vrf_b, vec![both.clone()]).await;
        let b3 = produce(&pb, b2.header.block_hash, 3, vrf_b, vec![only_b.clone()]).await;
        let b4 = produce(&pb, b3.header.block_hash, 4, vrf_b, vec![]).await;
        let b4_bad = mk_block_txs(
            4,
            b3.header.block_hash,
            Hash::new([0xEE; 32]),
            [0x5C; 32],
            vec![],
        );

        for b in [&a1, &a2, &a3] {
            persist(&storage, b);
            assert!(matches!(
                app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        let all = [&a1, &a2, &a3, &b2, &b3, &b4, &b4_bad];
        c1r_receipts_consistent(&storage, Some(a3.header.block_hash), &all).expect("A applied");

        // Aborted reorg: b2, b3 reapply in memory, b4_bad fails its root check.
        persist(&storage, &b2);
        persist(&storage, &b3);
        persist(&storage, &b4_bad);
        app.fork_choice = Some(fork_choice_returning(b4_bad.header.block_hash));
        app.apply_received(&b4_bad).await;
        assert_eq!(
            app.applied_tip().await.hash,
            a3.header.block_hash,
            "abort keeps A"
        );
        c1r_receipts_consistent(&storage, Some(a3.header.block_hash), &all)
            .expect("abort restored A's receipts");
        assert_eq!(
            storage
                .transactions
                .get_receipt(&both.hash)
                .expect("read")
                .map(|r| r.block_hash),
            Some(a3.header.block_hash)
        );

        // Successful reorg to the heavier B branch.
        persist(&storage, &b4);
        app.fork_choice = Some(fork_choice_returning(b4.header.block_hash));
        app.apply_received(&b4).await;
        assert_eq!(
            app.applied_tip().await.hash,
            b4.header.block_hash,
            "reorged to B"
        );
        c1r_receipts_consistent(&storage, Some(b4.header.block_hash), &all)
            .expect("receipts follow the executed chain");
        let r = storage
            .transactions
            .get_receipt(&both.hash)
            .expect("read")
            .expect("tx on both branches keeps a receipt");
        assert_eq!((r.block_hash, r.block_number), (b3.header.block_hash, 3));
        for gone in [&a2, &a3] {
            assert!(storage
                .transactions
                .get_block_transactions(&gone.header.block_hash)
                .expect("markers")
                .is_empty());
        }
        assert_eq!(
            storage
                .transactions
                .get_receipt(&only_b.hash)
                .expect("read")
                .map(|r| r.block_hash),
            Some(b4.header.block_hash)
        );
        // The shared tx was executed by a2 on A; on B it is executed by b2.
        assert_eq!(
            storage
                .transactions
                .get_receipt(&shared.hash)
                .expect("read")
                .map(|r| r.block_hash),
            Some(b2.header.block_hash),
            "the shared tx's receipt moved to the winning branch's accepting block"
        );
    }

    /// C1-R: the from-genesis spine rebuild (startup / deep-fork recovery) also
    /// leaves the receipt index describing exactly the rebuilt chain.
    #[tokio::test]
    async fn c1r_recover_to_head_moves_receipts_to_the_spine() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let exec = store_backed(&storage);
        exec.set_balance(&Address(ALICE), U256::from(FUND));
        exec.persist_state_changes().await.expect("persist genesis");
        let (a0, a1, a2, b2, b3) = v251_blocks().await;
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        for b in [&a0, &a1, &a2] {
            persist(&storage, b);
            assert!(matches!(
                app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        persist(&storage, &b2);
        persist(&storage, &b3);
        drop(app);
        // Restart on the losing sibling: a fresh ring cannot reorg; recover.
        let mut app2 = CanonicalApplicator::new(exec.clone(), storage.clone());
        app2.fork_choice = Some(fork_choice_returning(b3.header.block_hash));
        let g = Executor::new(Arc::new(StateDB::new()));
        g.set_balance(&Address(ALICE), U256::from(FUND));
        assert!(app2
            .recover_to_head(g.state_snapshot(), Hash::default())
            .await
            .expect("recover"));
        assert_eq!(app2.applied_tip().await.hash, b3.header.block_hash);
        c1r_receipts_consistent(
            &storage,
            Some(b3.header.block_hash),
            &[&a0, &a1, &a2, &b2, &b3],
        )
        .expect("receipts follow the rebuilt spine");
    }

    // ---------------------------------------------------------------------
    // C1-R: the receipt index is RPC data, not consensus data. A stored receipt
    // that does not decode (a damaged value, or one written by a binary with a
    // different receipt layout) must never stop the node from following fork
    // choice: the reorg / rebuild proceeds, and the unreadable receipt goes with
    // the block it was indexed under.
    // ---------------------------------------------------------------------

    /// Replace the stored receipt of `tx` with its own encoding minus the last
    /// byte, so it no longer decodes. Asserts that it no longer does.
    fn c1r_corrupt_receipt(storage: &StorageManager, tx: &Hash) {
        use citrate_storage::db::column_families::CF_RECEIPTS;
        let mut bytes = storage
            .db
            .get_cf(CF_RECEIPTS, tx.as_bytes())
            .expect("read")
            .expect("a stored receipt to corrupt");
        bytes.pop();
        storage
            .db
            .put_cf(CF_RECEIPTS, tx.as_bytes(), &bytes)
            .expect("write");
        assert!(
            storage.transactions.get_receipt(tx).is_err(),
            "precondition: the receipt of {tx} no longer decodes"
        );
    }

    /// The follower scenario. r1007 S3-3b: a block's receipts are those of
    /// the txs its accepted mergeset carries (here its parent's), so each branch
    /// ends with an empty block that accepts the last tx-carrying one.
    /// A = a1 ← a2 ← a3: a2 carries `both` (also on B) and `only_a`, and a3
    /// accepts a2 (holds their receipts). B = a1 ← b2 ← b3 ← b4 (heavier): b2
    /// carries `both`, b3 `only_b`; b3 holds `both`'s receipt, b4 `only_b`'s.
    /// a1 (the fork point) is empty, so the losing segment's receipts are
    /// exactly a3's two. Returns [a1, a2, a3, b2, b3, b4] and the txs.
    async fn c1r_corrupt_scenario() -> ([Block; 6], Transaction, Transaction) {
        let both = c1r_hashed(transfer(ALICE, BOB, 1_000, 0), ALICE, BOB, 0);
        let only_a = c1r_hashed(transfer(ALICE, CAROL, 2_000, 1), ALICE, CAROL, 1);
        let only_b = c1r_hashed(transfer(ALICE, DAVE, 3_000, 1), ALICE, DAVE, 1);
        let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pa.set_balance(&Address(ALICE), U256::from(FUND));
        let a1 = produce(&pa, Hash::default(), 1, VRF_OUT, vec![]).await;
        let a2 = produce(
            &pa,
            a1.header.block_hash,
            2,
            VRF_OUT,
            vec![both.clone(), only_a.clone()],
        )
        .await;
        let a3 = produce(&pa, a2.header.block_hash, 3, VRF_OUT, vec![]).await;
        let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
        pb.set_balance(&Address(ALICE), U256::from(FUND));
        let _ = replay_sealed(&pb, a1.header.block_hash).await;
        let vrf_b = [0x5B; 32];
        let b2 = produce(&pb, a1.header.block_hash, 2, vrf_b, vec![both.clone()]).await;
        let b3 = produce(&pb, b2.header.block_hash, 3, vrf_b, vec![only_b]).await;
        let b4 = produce(&pb, b3.header.block_hash, 4, vrf_b, vec![]).await;
        ([a1, a2, a3, b2, b3, b4], both, only_a)
    }

    /// The corrupt receipts are gone and the index matches the B chain.
    fn c1r_assert_corrupt_receipts_replaced(
        storage: &StorageManager,
        blocks: &[&Block],
        a3: &Block,
        b3: &Block,
        b4: &Block,
        both: &Transaction,
        only_a: &Transaction,
    ) {
        let r = storage
            .transactions
            .get_receipt(&both.hash)
            .expect("the receipt of the tx on both branches decodes again")
            .expect("and is stored");
        assert_eq!((r.block_hash, r.block_number), (b3.header.block_hash, 3));
        assert!(
            storage
                .transactions
                .get_receipt(&only_a.hash)
                .expect("no undecodable receipt is left")
                .is_none(),
            "the corrupt receipt of the abandoned-only tx is removed"
        );
        assert!(storage
            .transactions
            .get_block_transactions(&a3.header.block_hash)
            .expect("markers")
            .is_empty());
        c1r_receipts_consistent(storage, Some(b4.header.block_hash), blocks)
            .expect("receipts follow the executed chain");
    }

    /// `reorg_to`: an undecodable stored receipt in the abandoned block does not
    /// decline the reorg. Negative control: the same scenario without the
    /// corruption reorgs too (`c1r_reorg_replaces_receipts_and_abort_restores_them`).
    #[tokio::test]
    async fn c1r_undecodable_receipt_does_not_block_reorg() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");
        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());
        let ([a1, a2, a3, b2, b3, b4], both, only_a) = c1r_corrupt_scenario().await;
        for b in [&a1, &a2, &a3] {
            persist(&storage, b);
            assert!(matches!(
                app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        c1r_corrupt_receipt(&storage, &both.hash);
        c1r_corrupt_receipt(&storage, &only_a.hash);
        persist(&storage, &b2);
        persist(&storage, &b3);
        persist(&storage, &b4);
        app.fork_choice = Some(fork_choice_returning(b4.header.block_hash));
        app.apply_received(&b4).await;
        assert_eq!(
            app.applied_tip().await.hash,
            b4.header.block_hash,
            "the node follows the heavier branch"
        );
        assert_eq!(
            storage.blocks.get_applied_tip().expect("tip"),
            Some((b4.header.block_hash, 4)),
            "the durable tip follows it too"
        );
        c1r_assert_corrupt_receipts_replaced(
            &storage,
            &[&a1, &a2, &a3, &b2, &b3, &b4],
            &a3,
            &b3,
            &b4,
            &both,
            &only_a,
        );
    }

    /// An aborted reorg with an undecodable receipt in the abandoned block: the
    /// node stays on A, nothing it could read is lost, and the abort does not
    /// fail on the receipt it could not read.
    #[tokio::test]
    async fn c1r_undecodable_receipt_aborted_reorg_keeps_the_tip() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let follower = store_backed(&storage);
        follower.set_balance(&Address(ALICE), U256::from(FUND));
        follower
            .persist_state_changes()
            .await
            .expect("persist genesis");
        let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());
        let ([a1, a2, a3, b2, b3, _b4], both, only_a) = c1r_corrupt_scenario().await;
        let b4_bad = mk_block_txs(
            4,
            b3.header.block_hash,
            Hash::new([0xEE; 32]),
            [0x5C; 32],
            vec![],
        );
        for b in [&a1, &a2, &a3] {
            persist(&storage, b);
            assert!(matches!(
                app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        c1r_corrupt_receipt(&storage, &only_a.hash);
        persist(&storage, &b2);
        persist(&storage, &b3);
        persist(&storage, &b4_bad);
        app.fork_choice = Some(fork_choice_returning(b4_bad.header.block_hash));
        app.apply_received(&b4_bad).await;
        assert_eq!(app.applied_tip().await.hash, a3.header.block_hash);
        assert_eq!(
            storage.blocks.get_applied_tip().expect("tip"),
            Some((a3.header.block_hash, 3))
        );
        assert_eq!(
            storage
                .transactions
                .get_receipt(&both.hash)
                .expect("read")
                .map(|r| r.block_hash),
            Some(a3.header.block_hash),
            "the readable receipt of the abandoned block is restored"
        );
        let markers = storage
            .transactions
            .get_block_transactions(&a3.header.block_hash)
            .expect("markers");
        assert!(markers.contains(&both.hash), "its marker is restored");
    }

    /// `recover_to_head`: the same corruption must not abort the from-genesis
    /// rebuild onto the heavier branch.
    #[tokio::test]
    async fn c1r_undecodable_receipt_does_not_block_rebuild() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let exec = store_backed(&storage);
        exec.set_balance(&Address(ALICE), U256::from(FUND));
        exec.persist_state_changes().await.expect("persist genesis");
        let ([a1, a2, a3, b2, b3, b4], both, only_a) = c1r_corrupt_scenario().await;
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        for b in [&a1, &a2, &a3] {
            persist(&storage, b);
            assert!(matches!(
                app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        persist(&storage, &b2);
        persist(&storage, &b3);
        persist(&storage, &b4);
        drop(app);
        c1r_corrupt_receipt(&storage, &both.hash);
        c1r_corrupt_receipt(&storage, &only_a.hash);
        let mut app2 = CanonicalApplicator::new(exec.clone(), storage.clone());
        app2.fork_choice = Some(fork_choice_returning(b4.header.block_hash));
        let g = Executor::new(Arc::new(StateDB::new()));
        g.set_balance(&Address(ALICE), U256::from(FUND));
        let res = app2
            .recover_to_head(g.state_snapshot(), Hash::default())
            .await;
        assert!(
            matches!(res, Ok(true)),
            "the rebuild converges on the heavier branch: {res:?}"
        );
        assert_eq!(app2.applied_tip().await.hash, b4.header.block_hash);
        assert!(storage
            .transactions
            .get_receipt_reconcile_marker()
            .expect("marker")
            .is_none());
        c1r_assert_corrupt_receipts_replaced(
            &storage,
            &[&a1, &a2, &a3, &b2, &b3, &b4],
            &a3,
            &b3,
            &b4,
            &both,
            &only_a,
        );
    }

    /// Resets this thread's receipt chunk override when a test ends.
    struct ChunkGuard;
    impl ChunkGuard {
        fn set(n: usize) -> Self {
            super::test_receipt_chunk::set(Some(n));
            ChunkGuard
        }
    }
    impl Drop for ChunkGuard {
        fn drop(&mut self) {
            super::test_receipt_chunk::set(None);
        }
    }

    /// A follower on A (a1 ← a2, a2 with two txs) whose executor writes through
    /// a `V251AbortStore`, with B (b2 ← b3) stored. Returns the abort store too.
    async fn c1r_chunk_follower(
        dir: &std::path::Path,
    ) -> (
        Arc<StorageManager>,
        Arc<V251AbortStore>,
        Arc<Executor>,
        [Block; 6],
        Transaction,
        Transaction,
    ) {
        let storage =
            Arc::new(StorageManager::new(dir, PruningConfig::default()).expect("storage"));
        let store = Arc::new(V251AbortStore {
            inner: storage.state.clone(),
            writes: AtomicU64::new(0),
            abort_at: u64::MAX,
            fail_receipt_index: AtomicBool::new(false),
            fail_reorg_batch_at: AtomicU64::new(0),
            reorg_batches: AtomicU64::new(0),
        });
        let exec = Arc::new(Executor::with_storage(
            Arc::new(StateDB::new()),
            Some(store.clone()),
        ));
        exec.set_balance(&Address(ALICE), U256::from(FUND));
        exec.persist_state_changes().await.expect("persist genesis");
        let ([a1, a2, a3, b2, b3, b4], both, only_a) = c1r_corrupt_scenario().await;
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        for b in [&a1, &a2, &a3] {
            persist(&storage, b);
            assert!(matches!(
                app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        persist(&storage, &b2);
        persist(&storage, &b3);
        persist(&storage, &b4);
        (storage, store, exec, [a1, a2, a3, b2, b3, b4], both, only_a)
    }

    fn c1r_genesis() -> StateSnapshot {
        let g = Executor::new(Arc::new(StateDB::new()));
        g.set_balance(&Address(ALICE), U256::from(FUND));
        g.state_snapshot()
    }

    /// The spine rebuild with the losing segment's removals split over several
    /// batches (chunk size 1: one in the reset batch, one after it), one of
    /// them on an undecodable receipt: it converges and the index matches B.
    #[tokio::test]
    async fn c1r_rebuild_chunked_removals_converge() {
        if std::env::var(V251_DIR).is_ok() {
            return;
        }
        let _chunk = ChunkGuard::set(1);
        let dir = tempfile::tempdir().expect("dir");
        let (storage, _store, exec, [a1, a2, a3, b2, b3, b4], both, only_a) =
            c1r_chunk_follower(dir.path()).await;
        c1r_corrupt_receipt(&storage, &only_a.hash);
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        app.fork_choice = Some(fork_choice_returning(b4.header.block_hash));
        let res = app.recover_to_head(c1r_genesis(), Hash::default()).await;
        assert!(matches!(res, Ok(true)), "{res:?}");
        assert_eq!(app.applied_tip().await.hash, b4.header.block_hash);
        c1r_assert_corrupt_receipts_replaced(
            &storage,
            &[&a1, &a2, &a3, &b2, &b3, &b4],
            &a3,
            &b3,
            &b4,
            &both,
            &only_a,
        );
    }

    /// A removal chunk written after the reset batch fails: the rebuild rolls
    /// back to a2 with memory, store, receipts, marker and tip as before, and
    /// a retry once the store recovers converges.
    #[tokio::test]
    async fn c1r_rebuild_failed_removal_chunk_rolls_back() {
        if std::env::var(V251_DIR).is_ok() {
            return;
        }
        let _chunk = ChunkGuard::set(1);
        let dir = tempfile::tempdir().expect("dir");
        let (storage, store, exec, [a1, a2, a3, b2, b3, b4], _both, _only_a) =
            c1r_chunk_follower(dir.path()).await;
        let all = [&a1, &a2, &a3, &b2, &b3, &b4];
        let before = c1r_durable_view(&storage, &all);
        let root_before = exec.calculate_state_root();
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        app.fork_choice = Some(fork_choice_returning(b4.header.block_hash));
        store.fail_receipt_index.store(true, Ordering::SeqCst);
        let res = app.recover_to_head(c1r_genesis(), Hash::default()).await;
        assert!(res.is_err(), "a failed removal write aborts: {res:?}");
        assert_eq!(app.applied_tip().await.hash, a3.header.block_hash, "tip");
        assert_eq!(exec.calculate_state_root(), root_before, "memory");
        assert_eq!(c1r_durable_view(&storage, &all), before, "durable state");

        store.fail_receipt_index.store(false, Ordering::SeqCst);
        let res = app.recover_to_head(c1r_genesis(), Hash::default()).await;
        assert!(matches!(res, Ok(true)), "{res:?}");
        c1r_receipts_consistent(&storage, Some(b4.header.block_hash), &all)
            .expect("receipts follow B");
    }

    /// The node stops between the reset batch and the removal chunk after it
    /// (emulated: the chunk write fails and so does the rollback). The losing
    /// segment keeps a receipt above the durable tip, but the reset batch's
    /// marker covers it: the next start removes it, and the rebuild converges.
    #[tokio::test]
    async fn c1r_stop_after_reset_before_removal_chunk_is_cleaned_on_restart() {
        if std::env::var(V251_DIR).is_ok() {
            return;
        }
        let _chunk = ChunkGuard::set(1);
        let dir = tempfile::tempdir().expect("dir");
        let (storage, store, exec, [a1, a2, a3, b2, b3, b4], both, only_a) =
            c1r_chunk_follower(dir.path()).await;
        let all = [&a1, &a2, &a3, &b2, &b3, &b4];
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        app.fork_choice = Some(fork_choice_returning(b4.header.block_hash));
        store.fail_receipt_index.store(true, Ordering::SeqCst);
        // Reorg batch +1 is the reset; +2 is the rollback, which fails too.
        store.fail_reorg_batch_at.store(
            store.reorg_batches.load(Ordering::SeqCst) + 2,
            Ordering::SeqCst,
        );
        let res = app.recover_to_head(c1r_genesis(), Hash::default()).await;
        assert!(res.is_err(), "{res:?}");
        drop(app);
        // The emulated stop: tip at genesis, the marker names a3, and one of
        // a3's two receipts is still stored.
        assert_eq!(
            storage.blocks.get_applied_tip().expect("tip").map(|t| t.1),
            Some(0)
        );
        assert_eq!(
            storage
                .transactions
                .get_receipt_reconcile_marker()
                .expect("marker"),
            Some((a3.header.block_hash, 3))
        );
        let left = [&both, &only_a]
            .iter()
            .filter(|t| {
                storage
                    .transactions
                    .get_receipt(&t.hash)
                    .expect("read")
                    .map(|r| r.block_hash)
                    == Some(a3.header.block_hash)
            })
            .count();
        assert_eq!(left, 1, "precondition: one removal was still pending");

        // Restart: a fresh executor over the durable store.
        let sdb = StateDB::new();
        for (addr, acct) in storage.state.get_all_accounts().expect("accounts") {
            sdb.accounts.load_account(addr, acct);
        }
        for ((addr, key), val) in storage.state.get_all_storage().expect("storage") {
            sdb.set_storage(addr, key.as_bytes().to_vec(), val.as_bytes().to_vec());
        }
        let exec2 = Arc::new(Executor::with_storage(
            Arc::new(sdb),
            Some(storage.state.clone()),
        ));
        let mut app2 = CanonicalApplicator::new(exec2.clone(), storage.clone());
        assert!(
            storage
                .transactions
                .get_block_transactions(&a3.header.block_hash)
                .expect("markers")
                .is_empty(),
            "the start-up cleanup removed the pending entry"
        );
        for t in [&both, &only_a] {
            assert_ne!(
                storage
                    .transactions
                    .get_receipt(&t.hash)
                    .expect("read")
                    .map(|r| r.block_hash),
                Some(a3.header.block_hash)
            );
        }
        app2.fork_choice = Some(fork_choice_returning(b4.header.block_hash));
        app2.set_genesis(c1r_genesis(), Hash::default());
        let res = app2.recover_to_head(c1r_genesis(), Hash::default()).await;
        assert!(matches!(res, Ok(true)), "{res:?}");
        c1r_receipts_consistent(&storage, Some(b4.header.block_hash), &all)
            .expect("receipts follow B");
    }

    /// The interrupted-rebuild cleanup and the purge-fallback scan
    /// (`receipt_index_above`) never include the durable tip's own block: its
    /// receipts are on the applied chain. Pins the `>` boundary; also covers a
    /// block above the tip and an index entry whose block is not stored.
    #[tokio::test]
    async fn c1r_receipt_index_above_keeps_the_durable_tips_receipts() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let exec = store_backed(&storage);
        exec.set_balance(&Address(ALICE), U256::from(FUND));
        exec.persist_state_changes().await.expect("persist genesis");
        let (a0, a1, a2, _, _) = v251_blocks().await;
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        for b in [&a0, &a1, &a2] {
            persist(&storage, b);
            assert!(matches!(
                app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        let ghost_block = Hash::new([0xAB; 32]);
        let ghost_tx = Hash::new([0xAC; 32]);
        let mut ghost = storage
            .transactions
            .get_receipt(&a0.transactions[0].hash)
            .expect("read")
            .expect("a1's receipt (of a0's tx)");
        ghost.tx_hash = ghost_tx;
        ghost.block_hash = ghost_block;
        storage
            .transactions
            .put_receipts(&[(ghost_tx, ghost)])
            .expect("ghost entry");
        // r1007 S3-3b: a1 indexes the receipts of a0's txs, a2 those of a1's.
        let a1_entries: Vec<(Hash, Hash)> = a0
            .transactions
            .iter()
            .map(|t| (a1.header.block_hash, t.hash))
            .collect();
        let a2_entries: Vec<(Hash, Hash)> = a1
            .transactions
            .iter()
            .map(|t| (a2.header.block_hash, t.hash))
            .collect();
        let sorted = |mut v: Vec<(Hash, Hash)>| {
            v.sort();
            v
        };

        // Durable tip a1 @ 2: a1 stays; a2 (above) and the unstored block go.
        let got = CanonicalApplicator::receipt_index_above(&storage, 2).expect("scan");
        let mut want = a2_entries.clone();
        want.push((ghost_block, ghost_tx));
        assert_eq!(sorted(got.clone()), sorted(want));
        for e in &a1_entries {
            assert!(!got.contains(e), "the durable tip's own receipt is kept");
        }
        // Durable tip a2 @ 3: only the unstored block goes.
        let got = CanonicalApplicator::receipt_index_above(&storage, 3).expect("scan");
        assert_eq!(got, vec![(ghost_block, ghost_tx)]);
        // Negative control: below a1 (tip a0 @ 1) both blocks are above the tip.
        let got = CanonicalApplicator::receipt_index_above(&storage, 1).expect("scan");
        let mut want = a1_entries;
        want.extend(a2_entries);
        want.push((ghost_block, ghost_tx));
        assert_eq!(sorted(got), sorted(want));
    }

    // ---------------------------------------------------------------------
    // C1-R read-fault injection: every storage read on the reorg, rebuild and
    // receipt-index paths fails in turn. A failing read must abort the operation
    // with memory, store, receipts, rebuild marker, tip and ring unchanged; it is
    // never read as "absent".
    // ---------------------------------------------------------------------

    use super::read_faults::{self, Fault, Site};

    fn fault(site: Site, key: Option<Hash>, skip: u32) -> Fault {
        Fault { site, key, skip }
    }

    /// Clears the thread's fault table when a test ends (also on panic).
    struct FaultGuard;
    impl Drop for FaultGuard {
        fn drop(&mut self) {
            read_faults::clear();
        }
    }

    /// Everything durable the receipt index, the reorg and the rebuild touch:
    /// applied tip, rebuild marker, accounts, storage slots, and for every block
    /// in `blocks` its `t‖block‖tx` markers and the receipt stored for each tx.
    fn c1r_durable_view(storage: &StorageManager, blocks: &[&Block]) -> String {
        let mut out = format!(
            "tip={:?} marker={:?}\n",
            storage.blocks.get_applied_tip().expect("tip"),
            storage
                .transactions
                .get_receipt_reconcile_marker()
                .expect("marker")
        );
        let mut accounts = storage.state.get_all_accounts().expect("accounts");
        accounts.sort_by_key(|(a, _)| a.0);
        out.push_str(&format!("accounts={accounts:?}\n"));
        let mut slots = storage.state.get_all_storage().expect("storage");
        slots.sort_by_key(|((a, k), _)| (a.0, k.clone()));
        out.push_str(&format!("storage={slots:?}\n"));
        for b in blocks {
            let mut markers = storage
                .transactions
                .get_block_transactions(&b.header.block_hash)
                .expect("markers");
            markers.sort_by_key(|h| *h.as_bytes());
            out.push_str(&format!(
                "block {} markers={markers:?}\n",
                b.header.block_hash
            ));
            for tx in &b.transactions {
                let r = storage.transactions.get_receipt(&tx.hash).expect("receipt");
                out.push_str(&format!("  tx {} receipt={r:?}\n", tx.hash));
            }
        }
        out
    }

    /// Reorg: a read error at each site (the new tip's lookup, the branch walk,
    /// the abandoned blocks and the abandoned receipts) declines the reorg before
    /// anything moves. Before this, an abandoned-receipt read error dropped that
    /// receipt from the abort's restore set, and a block read error ended the
    /// abandoned walk early. With the faults cleared, the same reorg succeeds.
    #[tokio::test]
    async fn c1r_reorg_read_faults_change_nothing() {
        let _g = FaultGuard;
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let exec = store_backed(&storage);
        exec.set_balance(&Address(ALICE), U256::from(FUND));
        exec.persist_state_changes().await.expect("persist genesis");
        let (a0, a1, a2, b2, b3) = v251_blocks().await;
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        for b in [&a0, &a1, &a2] {
            persist(&storage, b);
            assert!(matches!(
                app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        persist(&storage, &b2);
        persist(&storage, &b3);
        let all = [&a0, &a1, &a2, &b2, &b3];
        let before = c1r_durable_view(&storage, &all);
        let root_before = exec.calculate_state_root();
        let ring_before: Vec<(u64, Hash)> = app
            .lock
            .lock()
            .await
            .snapshots
            .iter()
            .map(|(h, (hh, _))| (*h, *hh))
            .collect();
        // r1007 S3-3b: the receipt indexed under the abandoned a2 is a1's tx's.
        let a2_tx = a1.transactions[0].hash;

        let cases = [
            (
                "new-tip lookup",
                fault(Site::Block, Some(b3.header.block_hash), 0),
            ),
            (
                "branch walk",
                fault(Site::Block, Some(b3.header.block_hash), 1),
            ),
            (
                "branch walk (fork point)",
                fault(Site::Block, Some(a1.header.block_hash), 0),
            ),
            (
                "abandoned block",
                fault(Site::Block, Some(a2.header.block_hash), 0),
            ),
            (
                "abandoned walk base",
                fault(Site::Block, Some(a1.header.block_hash), 1),
            ),
            ("abandoned receipt", fault(Site::Receipt, Some(a2_tx), 0)),
        ];
        for (what, f) in cases {
            read_faults::set(vec![f]);
            let outcome = {
                let mut st = app.lock.lock().await;
                app.reorg_to(&mut st, b3.header.block_hash).await
            };
            assert!(read_faults::hits() > 0, "{what}: the fault was not reached");
            read_faults::clear();
            assert!(
                matches!(outcome, ReorgOutcome::Rejected(_)),
                "{what}: a read error must decline the reorg, got {outcome:?}"
            );
            assert_eq!(
                app.applied_tip().await.hash,
                a2.header.block_hash,
                "{what}: tip"
            );
            assert_eq!(exec.calculate_state_root(), root_before, "{what}: memory");
            let ring: Vec<(u64, Hash)> = app
                .lock
                .lock()
                .await
                .snapshots
                .iter()
                .map(|(h, (hh, _))| (*h, *hh))
                .collect();
            assert_eq!(ring, ring_before, "{what}: ring");
            assert_eq!(
                c1r_durable_view(&storage, &all),
                before,
                "{what}: durable state"
            );
        }

        // No fault: the same reorg goes through and the index follows B.
        let outcome = {
            let mut st = app.lock.lock().await;
            app.reorg_to(&mut st, b3.header.block_hash).await
        };
        assert!(
            matches!(outcome, ReorgOutcome::Reorged { .. }),
            "{outcome:?}"
        );
        c1r_receipts_consistent(&storage, Some(b3.header.block_hash), &all)
            .expect("receipts follow B");
    }

    /// The setup of the rebuild fault tests: A (a1 ← a2) applied, B (b2 ← b3)
    /// stored, and a restarted applicator whose fork choice names b3.
    async fn c1r_rebuild_setup(
        dir: &std::path::Path,
    ) -> (
        Arc<StorageManager>,
        Arc<Executor>,
        CanonicalApplicator,
        [Block; 5],
        StateSnapshot,
    ) {
        let storage =
            Arc::new(StorageManager::new(dir, PruningConfig::default()).expect("storage"));
        let exec = store_backed(&storage);
        exec.set_balance(&Address(ALICE), U256::from(FUND));
        exec.persist_state_changes().await.expect("persist genesis");
        let (a0, a1, a2, b2, b3) = v251_blocks().await;
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        for b in [&a0, &a1, &a2] {
            persist(&storage, b);
            assert!(matches!(
                app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        persist(&storage, &b2);
        persist(&storage, &b3);
        drop(app);
        let mut app2 = CanonicalApplicator::new(exec.clone(), storage.clone());
        app2.fork_choice = Some(fork_choice_returning(b3.header.block_hash));
        let g = Executor::new(Arc::new(StateDB::new()));
        g.set_balance(&Address(ALICE), U256::from(FUND));
        (
            storage,
            exec,
            app2,
            [a0, a1, a2, b2, b3],
            g.state_snapshot(),
        )
    }

    /// Rebuild: a read error in the preparation (marker, genesis block, spine,
    /// abandoned blocks and receipts, the rollback removals) aborts with `Err`
    /// before anything changes. A read error during the replay or the final head
    /// check rolls back, and the rollback restores the receipt index exactly:
    /// it was prepared in full beforehand and reads nothing itself.
    #[tokio::test]
    async fn c1r_rebuild_read_faults_change_nothing() {
        let _g = FaultGuard;
        let dir = tempfile::tempdir().expect("dir");
        let (storage, exec, app, [a0, a1, a2, b2, b3], genesis) =
            c1r_rebuild_setup(dir.path()).await;
        let all = [&a0, &a1, &a2, &b2, &b3];
        let before = c1r_durable_view(&storage, &all);
        let root_before = exec.calculate_state_root();
        let tip_before = app.applied_tip().await;
        let ring_len_before = app.lock.lock().await.snapshots.len();
        let b3h = b3.header.block_hash;

        // (what, fault, aborts with Err before any change)
        let cases = [
            ("rebuild marker", fault(Site::Marker, None, 0), true),
            (
                "genesis block",
                fault(Site::Block, Some(Hash::default()), 0),
                true,
            ),
            (
                "spine walk",
                fault(Site::Block, Some(b2.header.block_hash), 0),
                true,
            ),
            (
                "spine walk end",
                fault(Site::Block, Some(Hash::default()), 1),
                true,
            ),
            (
                "abandoned block",
                fault(Site::Block, Some(a2.header.block_hash), 0),
                true,
            ),
            (
                "abandoned receipt",
                // r1007 S3-3b: the receipt indexed under a2 is a1's tx's.
                fault(Site::Receipt, Some(a1.transactions[0].hash), 0),
                true,
            ),
            ("rollback removals", fault(Site::Block, Some(b3h), 1), true),
            ("replay", fault(Site::Block, Some(b3h), 2), false),
            ("head-root check", fault(Site::Block, Some(b3h), 3), false),
        ];
        for (what, f, early) in cases {
            read_faults::set(vec![f]);
            let res = app.recover_to_head(genesis.clone(), Hash::default()).await;
            assert!(read_faults::hits() > 0, "{what}: the fault was not reached");
            read_faults::clear();
            if early {
                assert!(res.is_err(), "{what}: must abort with Err, got {res:?}");
            } else {
                assert!(
                    matches!(res, Ok(false)),
                    "{what}: must roll back (Ok(false)), got {res:?}"
                );
            }
            assert_eq!(app.applied_tip().await, tip_before, "{what}: tip");
            assert_eq!(exec.calculate_state_root(), root_before, "{what}: memory");
            assert_eq!(
                app.lock.lock().await.snapshots.len(),
                ring_len_before,
                "{what}: ring"
            );
            assert_eq!(
                c1r_durable_view(&storage, &all),
                before,
                "{what}: durable state"
            );
        }

        assert!(app
            .recover_to_head(genesis.clone(), Hash::default())
            .await
            .expect("recover"));
        assert_eq!(app.applied_tip().await.hash, b3h);
        c1r_receipts_consistent(&storage, Some(b3h), &all).expect("receipts follow B");
    }

    /// Interrupted-rebuild cleanup: a read error on the marker, the durable tip or
    /// an old-chain block keeps the marker and every receipt, at startup and
    /// before a rebuild (which then refuses to run). Once reads succeed, the
    /// cleanup completes and the marker is cleared.
    #[tokio::test]
    async fn c1r_interrupted_cleanup_read_faults_keep_the_marker() {
        if std::env::var(V251_DIR).is_ok() {
            return;
        }
        let _g = FaultGuard;
        let (a0, a1, a2, b2, b3) = v251_blocks().await;
        let dir = tempfile::tempdir().expect("dir");
        c1r_crash_after_rebuild_reset(dir.path(), &a0, &a1, &a2);
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("reopen"));
        for b in [&a0, &a1, &a2, &b2, &b3] {
            persist(&storage, b);
        }
        let exec = store_backed(&storage);
        let all = [&a0, &a1, &a2, &b2, &b3];
        let before = c1r_durable_view(&storage, &all);
        let g = Executor::new(Arc::new(StateDB::new()));
        g.set_balance(&Address(ALICE), U256::from(FUND));

        let cases = [
            ("marker", fault(Site::Marker, None, 0)),
            ("durable tip", fault(Site::AppliedTip, None, 0)),
            (
                "old-chain block",
                fault(Site::Block, Some(a2.header.block_hash), 0),
            ),
        ];
        for (what, f) in cases {
            read_faults::set(vec![f]);
            let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
            assert!(
                read_faults::hits() > 0,
                "{what}: startup did not reach the fault"
            );
            assert_eq!(
                c1r_durable_view(&storage, &all),
                before,
                "{what}: startup cleanup must change nothing"
            );
            app.fork_choice = Some(fork_choice_returning(b3.header.block_hash));
            let res = app
                .recover_to_head(g.state_snapshot(), Hash::default())
                .await;
            read_faults::clear();
            assert!(res.is_err(), "{what}: the rebuild must refuse: {res:?}");
            assert_eq!(
                c1r_durable_view(&storage, &all),
                before,
                "{what}: a refused rebuild must change nothing"
            );
        }

        let _app = CanonicalApplicator::new(exec.clone(), storage.clone());
        assert_eq!(
            storage
                .transactions
                .get_receipt_reconcile_marker()
                .expect("read"),
            None,
            "marker cleared once the cleanup reads succeed"
        );
        // r1007 S3-3b: a2 indexed a1's tx, a1 indexed a0's; both blocks are
        // above the durable tip (genesis), so both receipts are gone.
        for (tx, what) in [(&a1.transactions[0], "a2"), (&a0.transactions[0], "a1")] {
            assert_eq!(
                storage
                    .transactions
                    .get_receipt(&tx.hash)
                    .expect("read")
                    .map(|r| r.block_hash),
                None,
                "{what} is above the durable tip: its receipt is gone"
            );
        }
    }

    /// Reorg: the winning branch's store commit (one atomic batch) fails. The
    /// store, receipts and tip are still at the fork point; the reorg must abort
    /// and put everything back to pre_tip, not adopt the winning branch in memory
    /// over a store that never received it (before: it logged and committed the
    /// new tip in memory anyway).
    #[tokio::test]
    async fn c1r_reorg_winning_commit_failure_aborts_and_restores() {
        if std::env::var(V251_DIR).is_ok() {
            return;
        }
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let store = Arc::new(V251AbortStore {
            inner: storage.state.clone(),
            writes: AtomicU64::new(0),
            abort_at: u64::MAX,
            fail_receipt_index: AtomicBool::new(false),
            fail_reorg_batch_at: AtomicU64::new(0),
            reorg_batches: AtomicU64::new(0),
        });
        let exec = Arc::new(Executor::with_storage(
            Arc::new(StateDB::new()),
            Some(store.clone()),
        ));
        exec.set_balance(&Address(ALICE), U256::from(FUND));
        exec.persist_state_changes().await.expect("persist genesis");
        let (a0, a1, a2, b2, b3) = v251_blocks().await;
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        for b in [&a0, &a1, &a2] {
            persist(&storage, b);
            assert!(matches!(
                app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        persist(&storage, &b2);
        persist(&storage, &b3);
        let all = [&a0, &a1, &a2, &b2, &b3];
        let before = c1r_durable_view(&storage, &all);
        let root_before = exec.calculate_state_root();

        // Reorg batch 1 reverts to the fork point; batch 2 commits the winner.
        store.fail_reorg_batch_at.store(
            store.reorg_batches.load(Ordering::SeqCst) + 2,
            Ordering::SeqCst,
        );
        let outcome = {
            let mut st = app.lock.lock().await;
            app.reorg_to(&mut st, b3.header.block_hash).await
        };
        assert!(
            matches!(outcome, ReorgOutcome::Rejected(_)),
            "a failed winning commit must abort the reorg: {outcome:?}"
        );
        assert_eq!(app.applied_tip().await.hash, a2.header.block_hash, "tip");
        assert_eq!(exec.calculate_state_root(), root_before, "memory");
        assert_eq!(c1r_durable_view(&storage, &all), before, "durable state");

        store.fail_reorg_batch_at.store(0, Ordering::SeqCst);
        let outcome = {
            let mut st = app.lock.lock().await;
            app.reorg_to(&mut st, b3.header.block_hash).await
        };
        assert!(
            matches!(outcome, ReorgOutcome::Reorged { .. }),
            "{outcome:?}"
        );
        c1r_receipts_consistent(&storage, Some(b3.header.block_hash), &all)
            .expect("receipts follow B");
    }

    // ---------------------------------------------------------------------
    // C1-R: the receipt index after the start-up hardening purge. The purge
    // removes the invalid blocks (and their receipts) but leaves the applied-tip
    // pointer on a removed block, so the old applied chain can no longer be
    // walked from its tip. The blocks below the removed ones keep their
    // receipts; once the node moves to another chain, those receipts must go.
    // ---------------------------------------------------------------------

    /// A follower that applied a0 ← a1 ← a2, then restarted on a release whose
    /// block rules start at height 3 (the purge removes a2), with a0, a1 still
    /// stored (a1 holding the receipt of a0's tx).
    async fn c1r_purged_follower(
        dir: &std::path::Path,
    ) -> (Arc<StorageManager>, Arc<Executor>, Block, Block, Block) {
        let storage =
            Arc::new(StorageManager::new(dir, PruningConfig::default()).expect("storage"));
        let exec = store_backed(&storage);
        exec.set_balance(&Address(ALICE), U256::from(FUND));
        exec.persist_state_changes().await.expect("persist genesis");
        let (a0, a1, a2, _, _) = v251_blocks().await;
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        for b in [&a0, &a1, &a2] {
            persist(&storage, b);
            assert!(matches!(
                app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }
        drop(app);
        c1r_startup_purge(&storage, &a0, &a1, &a2);
        (storage, exec, a0, a1, a2)
    }

    /// The real start-up purge with the rules active from height 3: a2 (and
    /// anything above it) goes, a1 stays with its receipt (a0's tx), and the applied-tip
    /// pointer stays on a2. Asserts that precondition.
    fn c1r_startup_purge(storage: &StorageManager, a0: &Block, a1: &Block, a2: &Block) {
        let report = crate::hardening_rejoin::purge_invalid_post_activation(
            storage,
            citrate_consensus::hardening::PbaHardening::at(3),
            40204,
        )
        .expect("purge");
        assert!(report.purged.contains(&a2.header.block_hash), "a2 removed");
        assert!(!report.purged.contains(&a1.header.block_hash), "a1 kept");
        assert!(storage
            .blocks
            .get_block(&a2.header.block_hash)
            .expect("read")
            .is_none());
        assert_eq!(
            storage
                .transactions
                .get_receipt(&a0.transactions[0].hash)
                .expect("read")
                .map(|r| r.block_hash),
            Some(a1.header.block_hash),
            "a1 keeps its receipt through the purge"
        );
    }

    /// After the purge, the start-up rebuild moves the node to branch C, which
    /// forks off genesis and so excludes a1. a1's transaction is not on the
    /// applied chain any more: `eth_getTransactionReceipt` must return null, and
    /// a1 keeps no block marker. The walk down the old applied chain starts at
    /// the removed a2 and cannot reach a1, so the rebuild has to find it another
    /// way.
    #[tokio::test]
    async fn c1r_rebuild_after_startup_purge_leaves_no_receipt_off_the_spine() {
        let dir = tempfile::tempdir().expect("dir");
        let (storage, exec, a0, a1, a2) = c1r_purged_follower(dir.path()).await;
        let (c1, c2) = c1r_fork_c().await;
        // Sync fetches the canonical chain from upgraded peers.
        persist(&storage, &c1);
        persist(&storage, &c2);
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        assert_eq!(app.applied_tip().await.hash, a2.header.block_hash);
        app.fork_choice = Some(fork_choice_returning(c2.header.block_hash));
        let g = Executor::new(Arc::new(StateDB::new()));
        g.set_balance(&Address(ALICE), U256::from(FUND));
        assert!(app
            .recover_to_head(g.state_snapshot(), Hash::default())
            .await
            .expect("recover"));
        assert_eq!(app.applied_tip().await.hash, c2.header.block_hash);

        let io = Arc::new(c1r_rpc(storage.clone(), exec.clone()));
        let r = c1r_call(
            &io,
            "eth_getTransactionReceipt",
            serde_json::json!([c1r_hex(&a0.transactions[0].hash)]),
        )
        .await;
        assert!(
            r["result"].is_null(),
            "a0/a1 are not on the applied chain: the receipt a1 indexed must be null, got {r}"
        );
        let r = c1r_call(
            &io,
            "eth_getTransactionReceipt",
            serde_json::json!([c1r_hex(&c1.transactions[0].hash)]),
        )
        .await;
        assert_eq!(
            r["result"]["blockHash"],
            serde_json::json!(c1r_hex(&c2.header.block_hash)),
            "c1's receipt is served, under its accepting block c2: {r}"
        );
        c1r_receipts_consistent(
            &storage,
            Some(c2.header.block_hash),
            &[&a0, &a1, &a2, &c1, &c2],
        )
        .expect("receipts follow C");
        assert_eq!(
            storage
                .transactions
                .get_receipt_reconcile_marker()
                .expect("read"),
            None,
            "no rebuild marker after convergence"
        );
    }

    /// The same rebuild, but it cannot converge (c1 was never fetched, so the
    /// replay stops short of c2). The rollback must leave the receipt index
    /// exactly as it was: the node is back on its old state, so a1's receipt
    /// is restored together with it.
    #[tokio::test]
    async fn c1r_failed_rebuild_after_startup_purge_restores_receipts() {
        let dir = tempfile::tempdir().expect("dir");
        let (storage, exec, a0, a1, a2) = c1r_purged_follower(dir.path()).await;
        let (c1, c2) = c1r_fork_c().await;
        persist(&storage, &c2);
        let all = [&a0, &a1, &a2, &c1, &c2];
        let before = c1r_durable_view(&storage, &all);
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let root_before = exec.calculate_state_root();
        app.fork_choice = Some(fork_choice_returning(c2.header.block_hash));
        let g = Executor::new(Arc::new(StateDB::new()));
        g.set_balance(&Address(ALICE), U256::from(FUND));
        let res = app
            .recover_to_head(g.state_snapshot(), Hash::default())
            .await;
        assert!(matches!(res, Ok(false)), "must roll back, got {res:?}");
        assert_eq!(app.applied_tip().await.hash, a2.header.block_hash, "tip");
        assert_eq!(exec.calculate_state_root(), root_before, "memory");
        assert_eq!(c1r_durable_view(&storage, &all), before, "durable state");

        // c1 arrives; the retried rebuild converges and cleans up.
        persist(&storage, &c1);
        assert!(app
            .recover_to_head(g.state_snapshot(), Hash::default())
            .await
            .expect("recover"));
        c1r_receipts_consistent(&storage, Some(c2.header.block_hash), &all)
            .expect("receipts follow C");
    }

    /// A rebuild A → B is interrupted right after its reset batch (durable tip
    /// at genesis, a1 kept as shared prefix, rebuild marker on a2). The node
    /// restarts on a release whose rules start at height 2: the purge removes
    /// a2, b2 and b3, so the marker names a removed block. Fork choice then
    /// picks C. The start-up cleanup can no longer walk down from the marker,
    /// and must still remove a1's receipt instead of clearing the marker.
    #[tokio::test]
    async fn c1r_interrupted_rebuild_then_startup_purge_removes_the_prefix_receipt() {
        if std::env::var(V251_DIR).is_ok() {
            return;
        }
        let (a0, a1, a2, b2, b3) = v251_blocks().await;
        let (c1, c2) = c1r_fork_c().await;
        let dir = tempfile::tempdir().expect("dir");
        c1r_crash_after_rebuild_reset(dir.path(), &a0, &a1, &a2);
        {
            let storage =
                StorageManager::new(dir.path(), PruningConfig::default()).expect("reopen");
            c1r_startup_purge(&storage, &a0, &a1, &a2);
            for b in [&b2, &b3] {
                assert!(storage
                    .blocks
                    .get_block(&b.header.block_hash)
                    .expect("read")
                    .is_none());
            }
        }
        c1r_resume_and_check(dir.path(), &[&a0, &a1, &c1, &c2], &c2)
            .await
            .expect("restart converging on C leaves no receipt of a1");
        let storage = StorageManager::new(dir.path(), PruningConfig::default()).expect("reopen");
        assert!(
            storage
                .transactions
                .get_receipt(&a0.transactions[0].hash)
                .expect("read")
                .is_none(),
            "a0 is not accepted on C: the receipt a1 indexed is gone"
        );
        assert!(storage
            .transactions
            .get_block_transactions(&a1.header.block_hash)
            .expect("read")
            .is_empty());
    }

    /// The index scan the purge cases fall back on is read like every other
    /// rebuild input: a failed scan, or a failed receipt read during it, aborts
    /// the rebuild before anything changes, and a failed scan in the start-up
    /// cleanup keeps the marker. Once reads succeed, both complete.
    #[tokio::test]
    async fn c1r_receipt_index_scan_read_faults_change_nothing() {
        if std::env::var(V251_DIR).is_ok() {
            return;
        }
        let _g = FaultGuard;
        // Rebuild after the purge.
        let dir = tempfile::tempdir().expect("dir");
        let (storage, exec, a0, a1, a2) = c1r_purged_follower(dir.path()).await;
        let (c1, c2) = c1r_fork_c().await;
        persist(&storage, &c1);
        persist(&storage, &c2);
        let all = [&a0, &a1, &a2, &c1, &c2];
        let before = c1r_durable_view(&storage, &all);
        let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
        app.fork_choice = Some(fork_choice_returning(c2.header.block_hash));
        let root_before = exec.calculate_state_root();
        let g = Executor::new(Arc::new(StateDB::new()));
        g.set_balance(&Address(ALICE), U256::from(FUND));
        for (what, f) in [
            ("index scan", fault(Site::ReceiptIndex, None, 0)),
            (
                "scanned receipt",
                fault(Site::Receipt, Some(a0.transactions[0].hash), 0),
            ),
        ] {
            read_faults::set(vec![f]);
            let res = app
                .recover_to_head(g.state_snapshot(), Hash::default())
                .await;
            assert!(read_faults::hits() > 0, "{what}: the fault was not reached");
            read_faults::clear();
            assert!(res.is_err(), "{what}: must abort with Err, got {res:?}");
            assert_eq!(
                app.applied_tip().await.hash,
                a2.header.block_hash,
                "{what}: tip"
            );
            assert_eq!(exec.calculate_state_root(), root_before, "{what}: memory");
            assert_eq!(c1r_durable_view(&storage, &all), before, "{what}: durable");
        }
        assert!(app
            .recover_to_head(g.state_snapshot(), Hash::default())
            .await
            .expect("recover"));
        c1r_receipts_consistent(&storage, Some(c2.header.block_hash), &all)
            .expect("receipts follow C");

        // Start-up cleanup after an interrupted rebuild and a purge.
        let (a0, a1, a2, b2, b3) = v251_blocks().await;
        let dir = tempfile::tempdir().expect("dir");
        c1r_crash_after_rebuild_reset(dir.path(), &a0, &a1, &a2);
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("reopen"));
        c1r_startup_purge(&storage, &a0, &a1, &a2);
        let exec = store_backed(&storage);
        let all = [&a0, &a1, &a2, &b2, &b3];
        let before = c1r_durable_view(&storage, &all);
        read_faults::set(vec![fault(Site::ReceiptIndex, None, 0)]);
        drop(CanonicalApplicator::new(exec.clone(), storage.clone()));
        assert!(
            read_faults::hits() > 0,
            "cleanup scan: the fault was not reached"
        );
        read_faults::clear();
        assert_eq!(
            c1r_durable_view(&storage, &all),
            before,
            "cleanup scan: durable"
        );
        assert_eq!(
            storage
                .transactions
                .get_receipt_reconcile_marker()
                .expect("read"),
            Some((a2.header.block_hash, 3)),
            "the marker survives a failed scan"
        );
        drop(CanonicalApplicator::new(exec.clone(), storage.clone()));
        assert_eq!(
            storage
                .transactions
                .get_receipt_reconcile_marker()
                .expect("read"),
            None
        );
        assert!(storage
            .transactions
            .get_receipt(&a0.transactions[0].hash)
            .expect("read")
            .is_none());
    }

    /// Stage 1c §4.5: the floor is raised only for the certified hash that IS
    /// this node's block at that height, only when raising is asked for, and
    /// never lowered.
    #[tokio::test]
    async fn certified_floor_raises_only_on_hash_match() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let (a1, a2, b2, _b3) = setup_fork(&app, &storage).await; // tip a2 @ 2
        let floor = app.finalized_height_handle();

        // Wrong hash at height 2 (the competing sibling): mismatch, no raise.
        assert_eq!(
            app.verify_certified_floor(2, b2.header.block_hash, true)
                .await,
            FloorCheck::Mismatch {
                canonical: Some(a2.header.block_hash)
            }
        );
        assert_eq!(floor.load(Ordering::SeqCst), 0, "mismatch never raises");

        // Right hash, observe-only: match, no raise.
        assert_eq!(
            app.verify_certified_floor(2, a2.header.block_hash, false)
                .await,
            FloorCheck::Match
        );
        assert_eq!(floor.load(Ordering::SeqCst), 0, "observe-only never raises");

        // Right hash, enforce: raised.
        assert_eq!(
            app.verify_certified_floor(2, a2.header.block_hash, true)
                .await,
            FloorCheck::Match
        );
        assert_eq!(floor.load(Ordering::SeqCst), 2);

        // A lower certified height matches but never lowers the floor.
        assert_eq!(
            app.verify_certified_floor(1, a1.header.block_hash, true)
                .await,
            FloorCheck::Match
        );
        assert_eq!(floor.load(Ordering::SeqCst), 2, "monotonic");

        // Above the applied tip: not yet applied, nothing concluded.
        assert_eq!(
            app.verify_certified_floor(3, Hash::new([7; 32]), true)
                .await,
            FloorCheck::NotYetApplied { applied_height: 2 }
        );
        assert_eq!(floor.load(Ordering::SeqCst), 2);
    }

    /// Stage 1c: a chain that steps over the certified height does not contain
    /// the certified block — a mismatch, never a match and never a raise.
    #[tokio::test]
    async fn certified_floor_on_a_skipped_height_is_a_mismatch() {
        let (exec, storage, _dir) = fresh();
        let r = roots(3);
        let b1 = mk_block(1, Hash::default(), r[0]);
        // Selected parent jumps from height 3 straight to height 1.
        let b3 = mk_block(3, b1.header.block_hash, r[2]);
        persist(&storage, &b1);
        persist(&storage, &b3);
        storage
            .blocks
            .put_applied_tip(&b3.header.block_hash, 3)
            .expect("applied tip");
        let app = CanonicalApplicator::new(exec, storage.clone());
        assert_eq!(app.applied_tip().await.height, 3);
        assert_eq!(
            app.verify_certified_floor(2, Hash::new([2; 32]), true)
                .await,
            FloorCheck::Mismatch { canonical: None }
        );
        assert_eq!(app.finalized_height_handle().load(Ordering::SeqCst), 0);
        assert_eq!(
            app.verify_certified_floor(1, b1.header.block_hash, true)
                .await,
            FloorCheck::Match
        );
        assert_eq!(app.finalized_height_handle().load(Ordering::SeqCst), 1);
    }

    /// Stage 1c: a header missing from the applied chain makes the check
    /// unverifiable — nothing is concluded and nothing is raised.
    #[tokio::test]
    async fn certified_floor_with_missing_header_is_unverifiable() {
        let (exec, storage, _dir) = fresh();
        let r = roots(3);
        let b1 = mk_block(1, Hash::default(), r[0]);
        let b2 = mk_block(2, b1.header.block_hash, r[1]);
        let b3 = mk_block(3, b2.header.block_hash, r[2]);
        persist(&storage, &b1);
        persist(&storage, &b3); // b2 never stored
        storage
            .blocks
            .put_applied_tip(&b3.header.block_hash, 3)
            .expect("applied tip");
        let app = CanonicalApplicator::new(exec, storage.clone());
        assert!(matches!(
            app.verify_certified_floor(1, b1.header.block_hash, true)
                .await,
            FloorCheck::Unverifiable(_)
        ));
        assert_eq!(app.finalized_height_handle().load(Ordering::SeqCst), 0);
    }

    /// Stage 1c end-to-end through the applicator: once a VERIFIED certificate
    /// raised the floor, a reorg whose fork point is below it is `Rejected` and
    /// the applied tip keeps the finalized block.
    #[tokio::test]
    async fn reorg_below_a_certified_floor_is_rejected() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec.clone(), storage.clone());
        let (_a1, a2, _b2, b3) = setup_fork(&app, &storage).await;
        assert_eq!(
            app.verify_certified_floor(2, a2.header.block_hash, true)
                .await,
            FloorCheck::Match
        );
        let lock = app.advance_lock();
        let mut state = lock.lock().await;
        match app.reorg_to(&mut state, b3.header.block_hash).await {
            ReorgOutcome::Rejected(why) => assert!(why.contains("finalized"), "got: {why}"),
            other => panic!("expected Rejected (finality), got {other:?}"),
        }
        assert_eq!(state.tip.hash, a2.header.block_hash);
    }

    /// S2: a registered certificate whose block is canonical raises the floor
    /// at the next reorg decision (under the advance lock), before the reorg is
    /// judged; one whose block is not canonical changes nothing until it is.
    #[tokio::test]
    async fn registered_certificate_raises_the_floor_once_canonical() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec, storage.clone());
        let (_a1, a2, b2, b3) = setup_fork(&app, &storage).await; // tip a2
        let floor = app.finalized_height_handle();

        // b2 is certified but this node is on a2: no effect, the reorg onto
        // the certified branch proceeds (fork point a1 @ 1 >= floor 0).
        app.register_certified(2, b2.header.block_hash);
        {
            let lock = app.advance_lock();
            let mut state = lock.lock().await;
            assert_eq!(app.effective_floor(&state, true), 0);
            match app.reorg_to(&mut state, b3.header.block_hash).await {
                ReorgOutcome::Reorged { .. } => {}
                other => panic!("expected Reorged onto b3, got {other:?}"),
            }
        }
        assert_eq!(
            floor.load(Ordering::SeqCst),
            0,
            "not raised by the reorg onto it"
        );
        assert_eq!(app.certified_pending(), vec![(2, b2.header.block_hash)]);

        // b2 is now canonical: a reorg back to a2 (fork point 1) is refused,
        // and the floor is raised to 2 by that decision.
        {
            let lock = app.advance_lock();
            let mut state = lock.lock().await;
            match app.reorg_to(&mut state, a2.header.block_hash).await {
                ReorgOutcome::Rejected(why) => {
                    assert!(why.contains("below finalized height 2"), "{why}")
                }
                other => panic!("expected Rejected, got {other:?}"),
            }
        }
        assert_eq!(floor.load(Ordering::SeqCst), 2);
        assert!(app.certified_pending().is_empty(), "settled");
        assert_eq!(app.applied_tip().await.hash, b3.header.block_hash);

        // At or below the floor: ignored.
        app.register_certified(2, a2.header.block_hash);
        assert!(app.certified_pending().is_empty());
    }

    /// The registered set has no count bound: nothing above the floor is
    /// dropped (two certificates at one height are both kept), and only the
    /// floor reaching a height settles the entries at or below it.
    #[tokio::test]
    async fn registered_certificates_are_kept_until_the_floor_covers_them() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec, storage);
        let n: u64 = 1_000;
        for h in 1..=n {
            app.register_certified(h, Hash::new([1; 32]));
        }
        app.register_certified(7, Hash::new([2; 32]));
        let held = app.certified_pending();
        assert_eq!(held.len(), usize::try_from(n + 1).expect("fits"));
        assert_eq!(held.first(), Some(&(1, Hash::new([1; 32]))));
        assert!(held.contains(&(7, Hash::new([2; 32]))));
        assert_eq!(held.last(), Some(&(n, Hash::new([1; 32]))));
        app.finalized_height_handle().store(500, Ordering::SeqCst);
        app.settle_certified(500);
        let held = app.certified_pending();
        assert_eq!(held.len(), 500);
        assert_eq!(held.first().map(|(h, _)| *h), Some(501));
        app.register_certified(500, Hash::new([3; 32]));
        assert_eq!(app.certified_pending().len(), 500, "at the floor: ignored");
    }

    /// One descending walk answers many heights (strictly descending, else
    /// `Err`), and `settle_registered_floor` raises the floor to the highest
    /// registered certificate on the applied chain at any depth.
    #[tokio::test]
    async fn applied_walk_and_settle_registered_floor() {
        let (exec, storage, _dir) = fresh();
        let app = CanonicalApplicator::new(exec, storage.clone());
        let (a1, a2, b2, _b3) = setup_fork(&app, &storage).await; // tip a2
        let tip = app.applied_tip().await;
        let mut w = app.walk_applied(tip);
        assert_eq!(w.hash_at(3), Ok(None), "above the tip");
        assert_eq!(w.hash_at(2), Ok(Some(a2.header.block_hash)));
        assert_eq!(w.hash_at(1), Ok(Some(a1.header.block_hash)));
        assert!(w.hash_at(1).is_err(), "must strictly descend");

        app.register_certified(2, b2.header.block_hash); // not canonical here
        app.register_certified(1, a1.header.block_hash); // canonical
        assert_eq!(app.settle_registered_floor().await, 1);
        assert_eq!(app.finalized_height(), 1);
        assert_eq!(app.certified_pending(), vec![(2, b2.header.block_hash)]);
    }

    // ───────────── replay parity with the supply-hardening height unset ─────────────
    //
    // A scripted multi-block range that touches every rule the supply-hardening
    // height gates: transfers, reverted calls carrying the inference operation's
    // selector, successful and reverted contract creations, a PayPerUse model
    // with successful and failing paid inference (owner, treasury and provider
    // fees), governance-precompile queue / execute / rejected writes, and
    // artifact-precompile model registration (including a duplicate).
    //
    // Each block is produced the way the producer does and applied by a
    // follower through the real receive path (`apply_received`). With the
    // height unset (the 40204 release default) every per-block state root,
    // reward and witness digest below must equal the values recorded on the
    // code before the activation height existed: blocks below activation
    // replay byte-identically.

    const RP_PROVIDER: [u8; 20] = [0x9E; 20];
    const RP_MODEL: [u8; 32] = [0x77; 32];
    const RP_ART_MODEL: [u8; 32] = [0x4D; 32];
    const RP_PKEY: [u8; 32] = [0xC1; 32];
    const RP_FEE: u64 = 1_000_000_000_000; // 1e12 wei per paid call
    const RP_PROVIDER_FEE: u64 = 1_000_000_000; // 1e9 wei per served call

    /// Serves a call when the input starts with 1, fails otherwise (after the
    /// executor has already handled the model-access fee).
    struct RpInference;

    #[async_trait::async_trait]
    impl citrate_execution::InferenceService for RpInference {
        async fn run_inference(
            &self,
            _model_id: citrate_execution::types::ModelId,
            input: Vec<u8>,
            _max_gas: u64,
        ) -> Result<(Vec<u8>, u64, Address, U256, Option<Vec<u8>>), ExecutionError> {
            if input.first() == Some(&1) {
                Ok((
                    vec![0xAA],
                    0,
                    Address(RP_PROVIDER),
                    U256::from(RP_PROVIDER_FEE),
                    None,
                ))
            } else {
                Err(ExecutionError::InvalidInput)
            }
        }
    }

    fn rp_selector(sig: &[u8]) -> [u8; 4] {
        use sha3::{Digest, Keccak256};
        let d = Keccak256::digest(sig);
        [d[0], d[1], d[2], d[3]]
    }

    fn rp_word(v: u64) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&v.to_be_bytes());
        w
    }

    fn rp_precompile(last: u8) -> [u8; 20] {
        let mut a = [0u8; 20];
        a[18] = 0x10;
        a[19] = last;
        a
    }

    fn rp_tx(
        from: [u8; 20],
        to: Option<[u8; 20]>,
        value: u128,
        data: Vec<u8>,
        nonce: u64,
        gas_limit: u64,
    ) -> Transaction {
        let mut seed = [0u8; 32];
        seed[..20].copy_from_slice(&from);
        seed[24..].copy_from_slice(&nonce.to_be_bytes());
        Transaction {
            hash: Hash::new(seed),
            nonce,
            from: embedded(from),
            to: to.map(embedded),
            value,
            gas_limit,
            gas_price: 1_000_000_000,
            data,
            signature: Signature::new([1; 64]),
            chain_id: Some(40204),
            ..Default::default()
        }
    }

    fn rp_register_pay_per_use(from: [u8; 20], nonce: u64) -> Transaction {
        let meta = serde_json::to_vec(&serde_json::json!({
            "name": "Replay Model",
            "version": "1.0.0",
            "description": "replay parity",
            "framework": "onnx",
            "input_shape": [1, 4],
            "output_shape": [1],
            "size_bytes": 1024
        }))
        .expect("metadata serializes");
        let mut data = vec![0x01, 0x00, 0x00, 0x00];
        data.extend_from_slice(&RP_MODEL);
        data.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        data.extend_from_slice(&meta);
        data.push(3); // AccessPolicy::PayPerUse
        data.extend_from_slice(&rp_word(RP_FEE));
        rp_tx(from, Some(rp_precompile(0x00)), 0, data, nonce, 400_000)
    }

    fn rp_infer(from: [u8; 20], model: [u8; 32], first_input: u8, nonce: u64) -> Transaction {
        let mut data = vec![0x02, 0x00, 0x00, 0x00];
        data.extend_from_slice(&model);
        data.extend_from_slice(&[first_input, 2, 3, 4]);
        rp_tx(from, Some(rp_precompile(0x00)), 0, data, nonce, 400_000)
    }

    fn rp_gov_queue(from: [u8; 20], value: &[u8], nonce: u64) -> Transaction {
        let mut d = rp_selector(b"queueSetParam(bytes32,bytes,uint64)").to_vec();
        d.extend_from_slice(&RP_PKEY);
        d.extend_from_slice(&rp_word(96));
        d.extend_from_slice(&rp_word(0));
        d.extend_from_slice(&rp_word(value.len() as u64));
        d.extend_from_slice(value);
        rp_tx(from, Some(rp_precompile(0x03)), 0, d, nonce, 400_000)
    }

    fn rp_gov_execute(from: [u8; 20], nonce: u64) -> Transaction {
        let mut d = rp_selector(b"executeSetParam(bytes32)").to_vec();
        d.extend_from_slice(&RP_PKEY);
        rp_tx(from, Some(rp_precompile(0x03)), 0, d, nonce, 400_000)
    }

    fn rp_art_register(from: [u8; 20], nonce: u64) -> Transaction {
        let cid = b"bafy-replay-cid";
        let mut d = rp_selector(b"registerModel(bytes32,string)").to_vec();
        d.extend_from_slice(&RP_ART_MODEL);
        d.extend_from_slice(&rp_word(64));
        d.extend_from_slice(&rp_word(cid.len() as u64));
        d.extend_from_slice(cid);
        rp_tx(from, Some(rp_precompile(0x02)), 0, d, nonce, 400_000)
    }

    /// The scripted range: (height, transactions).
    fn rp_range() -> Vec<(u64, Vec<Transaction>)> {
        let a = |n| n; // ALICE nonces
        vec![
            (
                1,
                vec![
                    transfer(ALICE, BOB, 300_000_000_000_000_000, a(0)),
                    rp_register_pay_per_use(ALICE, a(1)),
                    rp_infer(ALICE, [0x5A; 32], 1, a(2)),
                ],
            ),
            (
                2,
                vec![
                    rp_infer(BOB, RP_MODEL, 1, 0),
                    rp_infer(BOB, RP_MODEL, 0, 1),
                    rp_infer(BOB, RP_MODEL, 1, 2),
                ],
            ),
            (
                3,
                vec![
                    rp_tx(ALICE, None, 0, vec![0x00], a(3), 200_000),
                    rp_tx(
                        ALICE,
                        None,
                        0,
                        vec![0x60, 0x00, 0x60, 0x00, 0xfd],
                        a(4),
                        200_000,
                    ),
                    rp_infer(ALICE, [0x5A; 32], 1, a(5)),
                    rp_infer(ALICE, [0x5B; 32], 1, a(6)),
                    rp_infer(ALICE, [0x5C; 32], 1, a(7)),
                ],
            ),
            (
                4,
                vec![
                    rp_gov_queue(ALICE, b"v1", a(8)),
                    rp_gov_queue(BOB, b"v2", 3),
                    rp_art_register(ALICE, a(9)),
                ],
            ),
            (
                5,
                vec![
                    rp_gov_execute(ALICE, a(10)),
                    rp_gov_execute(ALICE, a(11)),
                    rp_art_register(ALICE, a(12)),
                ],
            ),
            (6, vec![]),
            (
                7,
                vec![
                    rp_infer(BOB, RP_MODEL, 1, 4),
                    transfer(BOB, ALICE, 1_000, 5),
                ],
            ),
            // r1007 S3-3b: block 8 accepts block 7, so its txs execute too.
            (8, vec![]),
        ]
    }

    /// One block's observable result: root, reward credits, receipts, and the
    /// precompile storage and model registry entries the range writes (the
    /// precompile addresses hold no account, so the root alone does not fold
    /// them).
    fn rp_witness(
        exec: &Executor,
        root: Hash,
        reward: (U256, U256),
        receipts: &[citrate_execution::types::TransactionReceipt],
    ) -> String {
        use sha3::{Digest, Keccak256};
        let mut h = Keccak256::new();
        h.update(root.as_bytes());
        for v in [reward.0, reward.1] {
            let mut b = [0u8; 32];
            v.to_big_endian(&mut b);
            h.update(b);
        }
        for r in receipts {
            h.update([r.status as u8]);
            h.update(r.gas_used.to_be_bytes());
            h.update((r.output.len() as u64).to_be_bytes());
            h.update(&r.output);
        }
        for who in [ALICE, BOB, CB, TREASURY_ADDR, RP_PROVIDER] {
            let mut b = [0u8; 32];
            exec.get_balance(&Address(who)).to_big_endian(&mut b);
            h.update(b);
        }
        let gov = Address(rp_precompile(0x03));
        let art = Address(rp_precompile(0x02));
        let mut keyed = |addr: &Address, prefix: &[u8], suffix: &[u8]| {
            let mut k = prefix.to_vec();
            k.extend_from_slice(suffix);
            match exec.state_db().get_storage(addr, &k) {
                Some(v) => {
                    h.update([1]);
                    h.update((v.len() as u64).to_be_bytes());
                    h.update(&v);
                }
                None => h.update([0]),
            }
        };
        keyed(&gov, b"ADMIN", b"");
        keyed(&gov, b"PENDING:", &RP_PKEY);
        keyed(&gov, b"PARAM:", &RP_PKEY);
        keyed(&art, b"MODEL_CID:", &RP_ART_MODEL);
        keyed(&art, b"MODEL_ARTS:", &RP_ART_MODEL);
        for m in [RP_MODEL, RP_ART_MODEL] {
            let id = citrate_execution::types::ModelId(Hash::new(m));
            match exec.state_db().get_model(&id) {
                Some(s) => {
                    h.update([1]);
                    h.update(serde_json::to_vec(&s).expect("model serializes"));
                }
                None => h.update([0]),
            }
        }
        hex::encode(h.finalize())
    }

    fn rp_node() -> Arc<Executor> {
        let state = Arc::new(StateDB::new());
        state.set_storage(
            Address(rp_precompile(0x03)),
            b"ADMIN".to_vec(),
            ALICE.to_vec(),
        );
        let exec = Arc::new(Executor::new(state).with_inference_service(Arc::new(RpInference)));
        exec.set_balance(&Address(ALICE), U256::from(FUND));
        exec
    }

    /// Per height: (state root, witness digest), recorded on the code before
    /// the supply-hardening height existed (citrate-chain 253d3287).
    // r1007 S3-3b: re-recorded under mergeset acceptance (each block commits
    // its accepted mergeset; block 8 accepts block 7). Execution semantics
    // changed at the r1007 genesis, so the r1006 vectors no longer apply.
    const RP_RECORDED: &[(&str, &str)] = &[
        (
            "792df0182ad8f223798c88c7b8a1196b8666becc42e368d0c2b98d49c96d5921",
            "546da4f7fe4fd7693bfc6ac0209442b0446d4e44e90d66e785a44d4c4d28467f",
        ),
        (
            "b5dba512cc38009db82cfab0ac0b4ba8d2b8d264d10cad2135cc528711d59063",
            "8644cbcda07e7a148c6b13644aa8c51bf19fc908279f0010b7e72aa9a1a7c9bd",
        ),
        (
            "64894c7978b09a6b801e540ca611527f7b0241e520210aa63532bbf6ec70b565",
            "6ff3059b01be0c02ec3e2f9965ccb94ec08db6b3bd8eb3cfb37894be55640da5",
        ),
        (
            "8ad94e027e9523201d89f5f7fa00125dd581cd8467df55ee1723a774a633ef35",
            "4f819ef0ce0b817df9b4344a0053ca29fcada0dd4aeea59d0e233df3c6ad1d10",
        ),
        (
            "c5eb3e881a1d5fd976fc32090ea969a5e77908987463b5a4e7dbb1048b6d3c88",
            "d7f5eb7110d971e9604016f0443b6be83159daa64a34b32cf37c09680a61f85d",
        ),
        (
            "20e3fedd70df3914afb7a110d5e89e4545f1ecb3ddf2871964d371f1ac1fc999",
            "29fd1d0aaccef8f5da3036185f8ea9d0d7e8bb96c915ef377c725f643d1fd347",
        ),
        (
            "d0b997086f2ed2f2549bc022cda41b1898ff517b2c473d9752091cf35e0de63c",
            "a2b1a0cf0fc33ad607961536813b86e4c755fbf02624fcb0a06b15a46a4bb0a3",
        ),
        (
            "532b1bac6db6a2ef12521cb06f4f4d14d2e90b78fc38238beba1fa75b01bb43b",
            "7be019a2cf47ff7966462486325fae1844beea78aaa1ac01afc5073b119b2d43",
        ),
    ];

    #[tokio::test]
    async fn unset_supply_hardening_height_replays_the_legacy_range_byte_identically() {
        // The 40204 release default: a release network with no height scheduled.
        let r1005 = citrate_consensus::hardening::RELEASE_GENESIS[0].1;
        assert_eq!(
            citrate_execution::supply_hardening::pin_for_genesis(40204, Some(&r1005)),
            Some(None)
        );
        let (height, _) =
            citrate_execution::supply_hardening::init_for_genesis(40204, Some(&r1005), None)
                .expect("40204 resolves with no override");
        assert_eq!(height, None, "40204 ships with the height unset");
        let producer = rp_node();
        let follower = rp_node();
        let dir = tempfile::tempdir().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let app = CanonicalApplicator::new(follower.clone(), storage.clone());
        let calc = RewardCalculator::new(canonical_reward_config());

        let mut parent = Hash::default();
        let mut got: Vec<(String, String)> = Vec::new();
        for (height, txs) in rp_range() {
            // r1007 S3-3b: the block commits its accepted mergeset (its
            // parent's txs); the witness covers what it executed.
            let (block, accepted) = seal_mergeset_with(
                &producer,
                mk_block_txs(height, parent, Hash::default(), VRF_OUT, txs),
            )
            .await;
            let root = block.state_root;
            let receipts = accepted.receipts.clone();
            let em = canonical_emission(&calc, height, &accepted.executed, &receipts)
                .expect("canonical emission");
            let reward = citrate_economics::BlockReward {
                validator_reward: em.validator,
                treasury_reward: em.treasury_amount,
                total_reward: em.validator + em.treasury_amount,
            };

            persist(&storage, &block);
            assert!(
                matches!(
                    app.apply_received(&block).await,
                    ApplyOutcome::Applied { .. }
                ),
                "the follower must apply block {height}"
            );
            assert_eq!(
                follower.calculate_state_root(),
                root,
                "root parity at {height}"
            );

            let witness = rp_witness(
                &producer,
                root,
                (reward.validator_reward, reward.treasury_reward),
                &receipts,
            );
            assert_eq!(
                witness,
                rp_witness(
                    &follower,
                    root,
                    (reward.validator_reward, reward.treasury_reward),
                    &receipts
                ),
                "producer and follower witness parity at {height}"
            );
            eprintln!(
                "RP_RECORDED ({:?}, {:?}),",
                hex::encode(root.as_bytes()),
                witness
            );
            got.push((hex::encode(root.as_bytes()), witness));
            parent = block.header.block_hash;
        }

        // The range must reach every gated site, or the recorded values prove
        // nothing about them.
        assert!(follower
            .state_db()
            .get_model(&citrate_execution::types::ModelId(Hash::new(RP_MODEL)))
            .is_some());
        assert!(follower.get_balance(&Address(RP_PROVIDER)) > U256::zero());

        let recorded: Vec<(String, String)> = RP_RECORDED
            .iter()
            .map(|(r, w)| (r.to_string(), w.to_string()))
            .collect();
        assert_eq!(
            got, recorded,
            "with the height unset, the range must replay to the recorded roots"
        );
    }

    /// chain#421: by-number lookups name the block this applicator executed at
    /// each height, through apply, catch-up drain, reorg and restart — never a
    /// sibling stored after it.
    mod by_number {
        use super::*;

        fn canonical(storage: &StorageManager, h: u64) -> Option<Hash> {
            storage
                .blocks
                .get_canonical_block_by_height(h)
                .expect("by-number read")
        }

        /// Two producers race at height 2; the losing producer's blocks reach
        /// this node after its own are applied, then fork choice reorgs onto
        /// them, then a third sibling arrives late.
        #[tokio::test]
        async fn two_producer_race_names_the_applied_block_through_reorg() {
            let (exec, storage, _dir) = fresh();
            let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
            let (a1, a2, b2, b3) = setup_fork(&app, &storage).await; // tip a2; b2, b3 stored after
            assert_eq!(canonical(&storage, 1), Some(a1.header.block_hash));
            assert_eq!(
                canonical(&storage, 2),
                Some(a2.header.block_hash),
                "the applied a2, not the later-stored b2"
            );

            app.fork_choice = Some(fork_choice_returning(b3.header.block_hash));
            app.apply_received(&b2).await;
            assert_eq!(app.applied_tip().await.hash, b3.header.block_hash);
            assert_eq!(canonical(&storage, 2), Some(b2.header.block_hash));
            assert_eq!(canonical(&storage, 3), Some(b3.header.block_hash));

            let c2 = mk_block_vrf(2, a1.header.block_hash, b2.state_root, [0x5C; 32]);
            persist(&storage, &c2);
            assert_eq!(
                canonical(&storage, 2),
                Some(b2.header.block_hash),
                "a sibling stored after the reorg does not take the height"
            );
        }

        /// A follower catching up: every block of the range is stored first,
        /// with a losing sibling stored after the winner at every height, and
        /// one delivery drains the whole range.
        #[tokio::test]
        async fn follower_catch_up_drain_names_the_applied_chain_at_every_height() {
            let (exec, storage, _dir) = fresh();
            let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
            let c = chain(40);
            for (i, b) in c.iter().enumerate() {
                persist(&storage, b);
                let parent = if i == 0 {
                    Hash::default()
                } else {
                    c[i - 1].header.block_hash
                };
                persist(&storage, &mk_block_b(b.header.height, parent, b.state_root));
            }
            // Every height has two children of the tip; fork choice names the chain.
            app.fork_choice = Some(fork_choice_returning(c[39].header.block_hash));
            app.apply_received(&c[39]).await;
            assert_eq!(
                app.applied_tip().await,
                AppliedTip {
                    hash: c[39].header.block_hash,
                    height: 40
                }
            );
            let wrong: Vec<u64> = (1..=40u64)
                .filter(|h| canonical(&storage, *h) != Some(c[*h as usize - 1].header.block_hash))
                .collect();
            assert!(wrong.is_empty(), "heights naming a sibling: {wrong:?}");
        }

        /// Store-backed (the production commit path: the tip and the index are
        /// written in the state batch), across a reorg and a restart.
        #[tokio::test]
        async fn store_backed_reorg_then_restart_keeps_the_applied_chain() {
            let dir = tempfile::tempdir().expect("dir");
            let storage = Arc::new(
                StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"),
            );
            let follower = store_backed(&storage);
            follower.set_balance(&Address(ALICE), U256::from(FUND));
            follower.persist_state_changes().await.expect("genesis");
            let mut app = CanonicalApplicator::new(follower.clone(), storage.clone());

            let pa = Arc::new(Executor::new(Arc::new(StateDB::new())));
            pa.set_balance(&Address(ALICE), U256::from(FUND));
            let a1 = produce(
                &pa,
                Hash::default(),
                1,
                VRF_OUT,
                vec![transfer(ALICE, DAVE, 1_000, 0)],
            )
            .await;
            let a2 = produce(
                &pa,
                a1.header.block_hash,
                2,
                VRF_OUT,
                vec![transfer(ALICE, BOB, 1_000, 1)],
            )
            .await;
            let pb = Arc::new(Executor::new(Arc::new(StateDB::new())));
            pb.set_balance(&Address(ALICE), U256::from(FUND));
            let _ = produce(
                &pb,
                Hash::default(),
                1,
                VRF_OUT,
                vec![transfer(ALICE, DAVE, 1_000, 0)],
            )
            .await;
            let b2 = produce(
                &pb,
                a1.header.block_hash,
                2,
                [0x5B; 32],
                vec![transfer(ALICE, CAROL, 1_000, 1)],
            )
            .await;
            let b3 = produce(
                &pb,
                b2.header.block_hash,
                3,
                [0x5B; 32],
                vec![transfer(ALICE, CAROL, 1_000, 2)],
            )
            .await;

            // The winner b2 is stored BEFORE the loser a2; a2 is applied first.
            persist(&storage, &a1);
            app.apply_received(&a1).await;
            persist(&storage, &b2);
            persist(&storage, &a2);
            app.fork_choice = Some(fork_choice_returning(a2.header.block_hash));
            app.apply_received(&a2).await;
            assert_eq!(app.applied_tip().await.hash, a2.header.block_hash);
            assert_eq!(canonical(&storage, 2), Some(a2.header.block_hash));

            persist(&storage, &b3);
            app.fork_choice = Some(fork_choice_returning(b3.header.block_hash));
            app.apply_received(&b3).await;
            assert_eq!(app.applied_tip().await.height, 3, "reorged to B");
            assert_eq!(
                canonical(&storage, 2),
                Some(b2.header.block_hash),
                "the reorg rewrote height 2 (the stored index still names a2)"
            );
            assert_eq!(canonical(&storage, 3), Some(b3.header.block_hash));

            drop(app);
            drop(follower);
            let storage = Arc::into_inner(storage).expect("sole owner");
            drop(storage);
            let reopened =
                StorageManager::new(dir.path(), PruningConfig::default()).expect("reopen");
            assert_eq!(
                reopened.blocks.get_applied_tip().expect("tip"),
                Some((b3.header.block_hash, 3))
            );
            assert_eq!(canonical(&reopened, 1), Some(a1.header.block_hash));
            assert_eq!(canonical(&reopened, 2), Some(b2.header.block_hash));
            assert_eq!(canonical(&reopened, 3), Some(b3.header.block_hash));
        }
    }

    // =====================================================================
    // Restart-safe reorg window. A restarted node must switch branches by a
    // bounded reorg (fork point at most MAX_REORG_DEPTH below its tip), from
    // the undo records persisted with every applied block, and not by the
    // from-genesis rebuild that a pruned node refuses.
    // =====================================================================
    mod restart_safe_reorg {
        use super::*;

        /// The genesis state of these scenarios: ALICE funded.
        fn rsr_genesis() -> StateSnapshot {
            let e = Executor::new(Arc::new(StateDB::new()));
            e.set_balance(&Address(ALICE), U256::from(FUND));
            e.state_snapshot()
        }

        /// A branch of `n` blocks from `start` (the state after `parent` at
        /// `first - 1`): one ALICE→`to` transfer per block, sealed like the
        /// producer. Returns the blocks and the state after each one.
        async fn rsr_extend(
            start: StateSnapshot,
            parent: Hash,
            first: u64,
            n: u64,
            vrf: [u8; 32],
            to: [u8; 20],
        ) -> (Vec<Block>, Vec<StateSnapshot>) {
            rsr_extend_registering(start, parent, first, n, vrf, to, None).await
        }

        /// A model-registration transaction (public model `model`) from ALICE.
        fn rsr_register(model: [u8; 32], nonce: u64) -> Transaction {
            let meta = serde_json::to_vec(&serde_json::json!({
                "name": "window model",
                "version": "1.0.0",
                "description": "registered inside the reorg window",
                "framework": "onnx",
                "input_shape": [1, 4],
                "output_shape": [1],
                "size_bytes": 1024
            }))
            .expect("metadata");
            let mut data = vec![0x01, 0x00, 0x00, 0x00];
            data.extend_from_slice(&model);
            data.extend_from_slice(&(meta.len() as u32).to_be_bytes());
            data.extend_from_slice(&meta);
            data.push(0); // AccessPolicy::Public
            let tx = Transaction {
                nonce,
                from: embedded(ALICE),
                to: Some(embedded(BOB)),
                value: 0,
                gas_limit: 400_000,
                gas_price: 1_000_000_000,
                data,
                signature: Signature::new([1; 64]),
                chain_id: Some(40204),
                ..Default::default()
            };
            c1r_hashed(tx, ALICE, [model[0]; 20], nonce)
        }

        /// A model-update transaction (new metadata for `model`) from ALICE.
        fn rsr_update(model: [u8; 32], nonce: u64) -> Transaction {
            let meta = serde_json::to_vec(&serde_json::json!({
                "name": "window model",
                "version": "2.0.0",
                "description": "updated inside the reorg window",
                "framework": "onnx",
                "input_shape": [1, 4],
                "output_shape": [1],
                "size_bytes": 2048
            }))
            .expect("metadata");
            let mut data = vec![0x03, 0x00, 0x00, 0x00];
            data.extend_from_slice(&model);
            data.extend_from_slice(&(meta.len() as u32).to_be_bytes());
            data.extend_from_slice(&meta);
            let tx = Transaction {
                nonce,
                from: embedded(ALICE),
                to: Some(embedded(BOB)),
                value: 0,
                gas_limit: 400_000,
                gas_price: 1_000_000_000,
                data,
                signature: Signature::new([1; 64]),
                chain_id: Some(40204),
                ..Default::default()
            };
            c1r_hashed(tx, ALICE, [0xD0; 20], nonce)
        }

        /// [`rsr_extend`], with a model registered at `model_at`'s height.
        async fn rsr_extend_registering(
            start: StateSnapshot,
            parent: Hash,
            first: u64,
            n: u64,
            vrf: [u8; 32],
            to: [u8; 20],
            model_at: Option<(u64, [u8; 32])>,
        ) -> (Vec<Block>, Vec<StateSnapshot>) {
            let register = |h: u64, nonce: u64| {
                model_at
                    .filter(|(at, _)| *at == h)
                    .map(|(_, model)| rsr_register(model, nonce))
            };
            rsr_extend_with(start, parent, first, n, vrf, to, &register).await
        }

        /// [`rsr_extend`], plus `extra(height, nonce)`'s transaction (if any)
        /// after each block's transfer.
        async fn rsr_extend_with(
            start: StateSnapshot,
            parent: Hash,
            first: u64,
            n: u64,
            vrf: [u8; 32],
            to: [u8; 20],
            extra: &(dyn Fn(u64, u64) -> Option<Transaction> + Sync),
        ) -> (Vec<Block>, Vec<StateSnapshot>) {
            let exec = Executor::new(Arc::new(StateDB::new()));
            exec.state_restore(start);
            let mut blocks = Vec::new();
            let mut snaps = Vec::new();
            let mut parent = parent;
            for h in first..first + n {
                let mut txs = vec![v251_transfer(&exec, parent, ALICE, to, 1_000)];
                // The nonce after the transfer.
                let next = txs[0].nonce + 1;
                if let Some(tx) = extra(h, next) {
                    txs.push(tx);
                }
                let b = produce(&exec, parent, h, vrf, txs).await;
                parent = b.header.block_hash;
                blocks.push(b);
                snaps.push(exec.state_snapshot());
            }
            (blocks, snaps)
        }

        /// The main chain `1..=n` from genesis (ALICE→BOB).
        async fn rsr_main(n: u64) -> (Vec<Block>, Vec<StateSnapshot>) {
            rsr_extend(rsr_genesis(), Hash::default(), 1, n, VRF_OUT, BOB).await
        }

        /// A branch forking from `main` after height `fork` (ALICE→`to`).
        async fn rsr_fork(
            main: &[Block],
            snaps: &[StateSnapshot],
            fork: u64,
            n: u64,
            vrf: [u8; 32],
            to: [u8; 20],
        ) -> Vec<Block> {
            let i = usize::try_from(fork - 1).expect("index");
            rsr_extend(
                snaps[i].clone(),
                main[i].header.block_hash,
                fork + 1,
                n,
                vrf,
                to,
            )
            .await
            .0
        }

        /// A store-backed node with the genesis state persisted.
        async fn rsr_node() -> (Arc<StorageManager>, tempfile::TempDir) {
            let dir = tempfile::tempdir().expect("dir");
            let storage = Arc::new(
                StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"),
            );
            let exec = store_backed(&storage);
            exec.state_restore(rsr_genesis());
            exec.set_balance(&Address(ALICE), U256::from(FUND));
            exec.persist_state_changes().await.expect("persist genesis");
            (storage, dir)
        }

        /// Apply `blocks` in order on a running node over `storage`.
        async fn rsr_apply(storage: &Arc<StorageManager>, exec: &Arc<Executor>, blocks: &[Block]) {
            let app = CanonicalApplicator::new(exec.clone(), storage.clone());
            for b in blocks {
                persist(storage, b);
                assert!(
                    matches!(app.apply_received(b).await, ApplyOutcome::Applied { .. }),
                    "fixture: block {} applies",
                    b.header.height
                );
            }
        }

        /// The executor a restarted node runs: hydrated from the durable store
        /// the way `start_node` does (every account and storage record, the
        /// root height of the applied tip, dirty sets cleared).
        pub(crate) fn rsr_hydrated(storage: &Arc<StorageManager>) -> Arc<Executor> {
            let exec = store_backed(storage);
            let sdb = exec.state_db();
            for (addr, acct) in storage.state.get_all_accounts().expect("accounts") {
                sdb.accounts.load_account(addr, acct);
            }
            let tip_height = storage
                .blocks
                .get_applied_tip()
                .expect("tip")
                .map(|t| t.1)
                .unwrap_or(0);
            let records = storage.state.get_all_storage().expect("storage");
            let records = if citrate_execution::storage_root_hardening::active_at(
                citrate_execution::storage_root_hardening::storage_root_hardening_height(),
                tip_height.saturating_add(1),
            ) {
                records
            } else {
                citrate_storage::state::legacy_hydration_view(records)
            };
            for ((addr, key), val) in records {
                sdb.set_storage(addr, key.into_vec(), val.into_vec());
            }
            let _ = sdb.take_dirty_storage();
            sdb.set_root_height(tip_height);
            let _ = sdb.calculate_state_root();
            sdb.accounts.clear_dirty();
            exec
        }

        /// The lowest durable applied height seen while it runs (a from-genesis
        /// rebuild resets the durable tip to genesis inside one drain).
        struct LowestTip {
            stop: Arc<AtomicBool>,
            lowest: Arc<AtomicU64>,
            handle: Option<std::thread::JoinHandle<()>>,
        }

        impl LowestTip {
            fn start(storage: Arc<StorageManager>) -> Self {
                let stop = Arc::new(AtomicBool::new(false));
                let lowest = Arc::new(AtomicU64::new(u64::MAX));
                let (s, l) = (stop.clone(), lowest.clone());
                let handle = std::thread::spawn(move || {
                    while !s.load(Ordering::SeqCst) {
                        if let Ok(Some((_, h))) = storage.blocks.get_applied_tip() {
                            l.fetch_min(h, Ordering::SeqCst);
                        }
                    }
                });
                Self {
                    stop,
                    lowest,
                    handle: Some(handle),
                }
            }

            fn finish(mut self) -> u64 {
                self.stop.store(true, Ordering::SeqCst);
                if let Some(h) = self.handle.take() {
                    h.join().expect("watch thread");
                }
                self.lowest.load(Ordering::SeqCst)
            }
        }

        /// The root a node reaches by applying `blocks` from genesis with no
        /// restart and no reorg, read back from its durable store.
        async fn rsr_fresh_root(blocks: &[Block]) -> Hash {
            let (storage, _dir) = rsr_node().await;
            let exec = rsr_hydrated(&storage);
            rsr_apply(&storage, &exec, blocks).await;
            let restarted = rsr_hydrated(&storage);
            let root = restarted.calculate_state_root();
            assert_eq!(
                root,
                exec.calculate_state_root(),
                "fixture: fresh node durable"
            );
            root
        }

        /// Heights of the reorg ring a node holds right now.
        async fn ring_heights(app: &CanonicalApplicator) -> Vec<u64> {
            app.lock.lock().await.snapshots.keys().copied().collect()
        }

        /// A restarted node: 150 blocks applied, then stopped. A heavier branch
        /// forking 40 below its tip arrives. The node switches by a bounded
        /// reorg: the durable tip never goes below the fork point (no rebuild
        /// from genesis), and the state equals a fresh node's on the winner.
        #[tokio::test]
        async fn restarted_node_reorgs_40_below_its_tip_without_a_rebuild() {
            let (main, snaps) = rsr_main(150).await;
            let fork = 110u64;
            let side = rsr_fork(&main, &snaps, fork, 45, [0x5B; 32], CAROL).await;
            let head = side.last().expect("side").clone();

            let (storage, _dir) = rsr_node().await;
            let exec = rsr_hydrated(&storage);
            rsr_apply(&storage, &exec, &main).await;
            drop(exec);

            // Restart.
            let exec = rsr_hydrated(&storage);
            let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
            assert_eq!(app.applied_tip().await.height, 150, "fixture: restart tip");
            app.set_genesis(rsr_genesis(), Hash::default());
            app.fork_choice = Some(fork_choice_returning(head.header.block_hash));
            let tip = main.last().expect("main").header.block_hash;
            app.fork_weight = Some(weights(&[(head.header.block_hash, 1_000), (tip, 150)]));
            for b in &side {
                persist(&storage, b);
            }
            let watch = LowestTip::start(storage.clone());
            app.drive_drain().await;
            let lowest = watch.finish();

            assert_eq!(
                app.applied_tip().await,
                AppliedTip {
                    hash: head.header.block_hash,
                    height: head.header.height
                },
                "the restarted node switches to the heavier branch"
            );
            assert!(
                lowest >= fork,
                "the switch went below the fork point {fork} (lowest durable tip {lowest}): \
                 a rebuild from genesis, not a bounded reorg"
            );
            let winner: Vec<Block> = main[..fork as usize]
                .iter()
                .chain(side.iter())
                .cloned()
                .collect();
            let fresh = rsr_fresh_root(&winner).await;
            assert_eq!(exec.calculate_state_root(), head.state_root);
            assert_eq!(exec.calculate_state_root(), fresh, "memory == a fresh node");
            assert_eq!(
                rsr_hydrated(&storage).calculate_state_root(),
                fresh,
                "durable state == a fresh node"
            );
        }

        /// A fork more than MAX_REORG_DEPTH below the restart tip is still beyond
        /// the window: `reorg_to` reports it as before and changes nothing.
        #[tokio::test]
        async fn restarted_node_still_refuses_a_fork_deeper_than_the_window() {
            let top = MAX_REORG_DEPTH + 50;
            let (main, snaps) = rsr_main(top).await;
            let fork = top - MAX_REORG_DEPTH - 5;
            let side = rsr_fork(&main, &snaps, fork, MAX_REORG_DEPTH + 20, [0x5B; 32], CAROL).await;
            drop(snaps);
            let head = side.last().expect("side").clone();
            let (storage, _dir) = rsr_node().await;
            let exec = rsr_hydrated(&storage);
            rsr_apply(&storage, &exec, &main).await;
            drop(exec);

            let exec = rsr_hydrated(&storage);
            let app = CanonicalApplicator::new(exec.clone(), storage.clone());
            for b in &side {
                persist(&storage, b);
            }
            let before = exec.calculate_state_root();
            let out = {
                let mut state = app.lock.lock().await;
                app.reorg_to(&mut state, head.header.block_hash).await
            };
            assert!(
                matches!(out, ReorgOutcome::BeyondReorgWindow { stopped_at, .. } if stopped_at <= top - MAX_REORG_DEPTH),
                "a fork {} below the tip is beyond the window: {out:?}",
                top - fork
            );
            assert_eq!(app.applied_tip().await.height, top);
            assert_eq!(exec.calculate_state_root(), before, "state untouched");
            assert_eq!(
                storage.blocks.get_applied_tip().expect("tip").map(|t| t.1),
                Some(top)
            );
        }

        /// S3-4 (ADR-2026-11-03 CV-7a, spec 06 §4.2, root cause H6): the
        /// undo window equals the DAG prune retention. A running node forked
        /// `retention - 1` blocks below its tip (far below the in-memory
        /// snapshot ring) switches to the heavier branch in place, from the
        /// undo records on disk: the durable tip never goes below the fork
        /// point (no rebuild from genesis, which a pruned node refuses), and
        /// memory and the durable store end on the winner's state root.
        #[tokio::test]
        async fn reorg_at_retention_minus_one_succeeds() {
            let retain = crate::dag_prune::DEFAULT_RETAIN_BLOCKS;
            let tip_height = retain + 50;
            let depth = retain - 1;
            let fork = tip_height - depth;
            let (main, snaps) = rsr_main(tip_height).await;
            let side = rsr_fork(&main, &snaps, fork, depth + 1, [0x5B; 32], CAROL).await;
            drop(snaps);
            let head = side.last().expect("side").clone();

            let (storage, _dir) = rsr_node().await;
            let exec = rsr_hydrated(&storage);
            let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
            for b in &main {
                persist(&storage, b);
                assert!(
                    matches!(app.apply_received(b).await, ApplyOutcome::Applied { .. }),
                    "fixture: block {} applies",
                    b.header.height
                );
            }
            assert_eq!(app.applied_tip().await.height, tip_height, "fixture: tip");
            for b in &side {
                persist(&storage, b);
            }
            app.fork_choice = Some(fork_choice_returning(head.header.block_hash));
            let watch = LowestTip::start(storage.clone());
            app.drive_drain().await;
            let lowest = watch.finish();

            assert_eq!(
                app.applied_tip().await,
                AppliedTip {
                    hash: head.header.block_hash,
                    height: head.header.height
                },
                "a fork {depth} below the tip (retention {retain} minus one) is switched in place"
            );
            assert!(
                lowest >= fork,
                "the switch went below the fork point {fork} (lowest durable tip {lowest})"
            );
            assert_eq!(exec.calculate_state_root(), head.state_root, "memory");
            assert_eq!(
                rsr_hydrated(&storage).calculate_state_root(),
                head.state_root,
                "durable state"
            );
            let ring = ring_heights(&app).await;
            assert!(
                ring.len() as u64 <= SNAPSHOT_RING_DEPTH + 1,
                "the deep reorg left {} full snapshots in memory",
                ring.len()
            );
            assert_eq!(ring.last().copied(), Some(head.header.height));
            assert_eq!(
                storage.state.reorg_undo_heights().expect("heights").len() as u64,
                MAX_REORG_DEPTH,
                "the new branch's undo records cover the whole window"
            );
        }

        /// S3-3c (spec 06 §8.3, I6): a node that switched a fork deeper than
        /// the snapshot ring from its undo records, then restarted and kept
        /// applying, is recorded from its data dir (read-only, while open)
        /// and replayed by the independent mergeset reference
        /// (`tools/mergeset-ref` via `replay_mergeset`): every applied block's
        /// commitments and accepted list match. A recording with one tx of
        /// the winning branch changed is reported at the block that accepts
        /// it (r1007 S3-3b; before mergeset execution it was that block).
        #[tokio::test]
        async fn a_deep_reorg_replays_with_zero_divergence() {
            use citrate_replay_ref::{record_data_dir, ReplayConfig};
            let tip_height = 400u64;
            let fork = tip_height - 300;
            let (main, snaps) = rsr_main(tip_height).await;
            let side = rsr_fork(&main, &snaps, fork, 320, [0x5B; 32], CAROL).await;
            let head = side.last().expect("side").clone();
            let (storage, dir) = rsr_node().await;
            let exec = rsr_hydrated(&storage);
            let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
            for b in &main {
                persist(&storage, b);
                app.apply_received(b).await;
            }
            for b in &side {
                persist(&storage, b);
            }
            app.fork_choice = Some(fork_choice_returning(head.header.block_hash));
            app.drive_drain().await;
            assert_eq!(
                app.applied_tip().await.hash,
                head.header.block_hash,
                "fixture: the 300-deep switch"
            );
            drop(app);
            // Restart, then keep applying on the winner.
            let exec = rsr_hydrated(&storage);
            let app = CanonicalApplicator::new(exec.clone(), storage.clone());
            let more = rsr_extend(
                exec.state_snapshot(),
                head.header.block_hash,
                head.header.height + 1,
                5,
                [0x5B; 32],
                CAROL,
            )
            .await
            .0;
            for b in &more {
                persist(&storage, b);
                assert!(matches!(
                    app.apply_received(b).await,
                    ApplyOutcome::Applied { .. }
                ));
            }
            let mut cfg = ReplayConfig::from_process(exec.chain_id());
            let mut fund = [0u8; 32];
            U256::from(FUND).to_big_endian(&mut fund);
            cfg.genesis_alloc = vec![(ALICE, fund)];
            let rec = record_data_dir(dir.path(), cfg).expect("record the live data dir");
            let top = head.header.height + 5;
            assert_eq!(rec.applied_tip.1, top);
            assert_eq!(rec.chain.len() as u64, top + 1, "genesis sentinel..=tip");
            // r1007 S3-3b: the independent mergeset reference.
            let report = citrate_replay_ref::replay_mergeset(&rec).expect("replay");
            assert_eq!(report.divergence, None, "{report:?}");
            assert_eq!(report.matched, top);
            assert!(
                report.lists_compared >= top - fork,
                "every block of the winning branch has its accepted list: {report:?}"
            );
            // A changed tx in block k is executed (and caught) at k + 1, the
            // block that accepts it.
            let k = fork + 150;
            let mut bad = rec.clone();
            bad.chain_block_mut(k).expect("block k").transactions[0].value += 1;
            let report = citrate_replay_ref::replay_mergeset(&bad).expect("replay");
            assert_eq!(
                report.divergence.as_ref().map(|d| d.height),
                Some(k + 1),
                "{report:?}"
            );
        }

        /// S3-4 open question from the recovery lane: the memory of an
        /// in-memory reorg ring as deep as the undo window. Each ring entry is
        /// a full `StateSnapshot`, which copies every resident account (storage
        /// tries are shared copy-on-write), so the cost is the account map
        /// times the depth. Measured on a 1,000-account state; prints
        /// `S3-4 ring memory` (run with `--nocapture`). At 10,000 heights it
        /// is over a gigabyte per thousand resident accounts, so the ring stays
        /// at `SNAPSHOT_RING_DEPTH` and the window below it is read from the
        /// undo records on disk (`revert_from_undo`).
        #[test]
        fn reorg_ring_memory_at_the_undo_window() {
            let exec = Executor::new(Arc::new(StateDB::new()));
            const ACCOUNTS: u32 = 1_000;
            for i in 0..ACCOUNTS {
                let mut a = [0xA5u8; 20];
                a[16..].copy_from_slice(&i.to_be_bytes());
                exec.set_balance(&Address(a), U256::from(1_000u64 + u64::from(i)));
            }
            let snap = exec.state_snapshot();
            let n = snap.account_entries().len();
            assert_eq!(n, ACCOUNTS as usize, "fixture: resident accounts");
            let per_account =
                std::mem::size_of::<(Address, citrate_execution::types::AccountState)>();
            let per_snapshot = std::mem::size_of_val(snap.account_entries());
            let ring_at_window = per_snapshot as u64 * MAX_REORG_DEPTH;
            let ring_now = per_snapshot as u64 * SNAPSHOT_RING_DEPTH;
            println!(
                "S3-4 ring memory: {per_account} bytes per resident account, {per_snapshot} \
                 bytes per snapshot of {n} accounts; ring of {SNAPSHOT_RING_DEPTH} = {:.1} MiB, \
                 ring of {MAX_REORG_DEPTH} = {:.2} GiB (per 1,000 resident accounts)",
                ring_now as f64 / (1024.0 * 1024.0),
                ring_at_window as f64 / (1024.0 * 1024.0 * 1024.0)
            );
            assert!(per_account >= 100, "account entry: {per_account} bytes");
            assert!(
                ring_at_window >= 1_000_000_000,
                "a window-deep ring is {ring_at_window} bytes per 1,000 accounts"
            );
            assert!(
                ring_now * 50 <= ring_at_window,
                "the in-memory ring is not bounded well below the window"
            );
        }

        /// The store keeps undo records for exactly the last MAX_REORG_DEPTH
        /// applied heights (all of them while the chain is shorter than the
        /// window), through linear growth and through a reorg.
        #[tokio::test]
        async fn undo_records_cover_exactly_the_last_window() {
            let (main, snaps) = rsr_main(150).await;
            let (storage, _dir) = rsr_node().await;
            let exec = rsr_hydrated(&storage);
            let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
            for b in &main {
                persist(&storage, b);
                app.apply_received(b).await;
            }
            assert_eq!(
                storage.state.reorg_undo_heights().expect("heights"),
                ((150u64.saturating_sub(MAX_REORG_DEPTH) + 1)..=150).collect::<Vec<u64>>(),
                "linear: the last {MAX_REORG_DEPTH} heights"
            );
            // A reorg 30 below the tip onto a longer branch (to 160).
            let side = rsr_fork(&main, &snaps, 120, 40, [0x5B; 32], CAROL).await;
            let head = side.last().expect("side").clone();
            for b in &side {
                persist(&storage, b);
            }
            app.fork_choice = Some(fork_choice_returning(head.header.block_hash));
            app.drive_drain().await;
            assert_eq!(app.applied_tip().await.height, 160, "fixture: reorged");
            assert_eq!(
                storage.state.reorg_undo_heights().expect("heights"),
                ((160u64.saturating_sub(MAX_REORG_DEPTH) + 1)..=160).collect::<Vec<u64>>(),
                "after a reorg: the last {MAX_REORG_DEPTH} heights of the new chain"
            );
            for h in 121..=160u64 {
                let rec = storage
                    .state
                    .get_reorg_undo(h)
                    .expect("read")
                    .expect("record");
                assert_eq!(
                    rec.hash,
                    side[usize::try_from(h - 121).expect("i")].header.block_hash,
                    "the record at {h} names the new chain's block"
                );
            }
            let sizes: Vec<usize> = (61..=160u64)
                .map(|h| {
                    let rec = storage.state.get_reorg_undo(h).expect("read").expect("rec");
                    bincode::serialize(&rec).expect("encode").len()
                })
                .collect();
            println!(
                "RSR undo bytes per one-transfer block: min {} max {} total window {}",
                sizes.iter().min().expect("sizes"),
                sizes.iter().max().expect("sizes"),
                sizes.iter().sum::<usize>()
            );
        }

        /// A restart seeds the reorg ring with every verified height of the
        /// window, each snapshot reproducing its block's state root.
        #[tokio::test]
        async fn restart_seeds_the_full_window_from_the_undo_records() {
            let (main, _) = rsr_main(130).await;
            let (storage, _dir) = rsr_node().await;
            let exec = rsr_hydrated(&storage);
            rsr_apply(&storage, &exec, &main).await;
            drop(exec);
            let exec = rsr_hydrated(&storage);
            let app = CanonicalApplicator::new(exec, storage.clone());
            assert_eq!(
                ring_heights(&app).await,
                (130 - SNAPSHOT_RING_DEPTH..=130).collect::<Vec<u64>>(),
                "the restart rebuilds the whole snapshot ring (deeper heights stay on disk)"
            );
            let state = app.lock.lock().await;
            for (h, (hash, snap)) in &state.snapshots {
                let b = &main[usize::try_from(h - 1).expect("i")];
                assert_eq!(*hash, b.header.block_hash, "ring block at {h}");
                let scratch = StateDB::new();
                scratch.restore(snap.clone());
                assert_eq!(
                    scratch.calculate_state_root(),
                    b.state_root,
                    "ring root at {h}"
                );
            }
        }

        /// The model ids a node holds, sorted.
        fn model_ids(exec: &Executor) -> Vec<Hash> {
            let mut ids: Vec<Hash> = exec
                .state_db()
                .all_models()
                .into_iter()
                .map(|(id, _)| id.0)
                .collect();
            ids.sort();
            ids
        }

        /// Models live in memory, outside the state root. A model registered
        /// on the abandoned branch inside the window must be gone after a
        /// restarted node's reorg, and one registered on the winning branch
        /// present: the same models as a node that never stopped.
        #[tokio::test]
        async fn models_across_a_restart_reorg_match_a_node_that_never_stopped() {
            let (m_lost, m_won) = ([0x4D; 32], [0x4E; 32]);
            let (main, snaps) = rsr_extend_registering(
                rsr_genesis(),
                Hash::default(),
                1,
                130,
                VRF_OUT,
                BOB,
                Some((120, m_lost)),
            )
            .await;
            let fork = 110u64;
            let i = usize::try_from(fork - 1).expect("i");
            let (side, _) = rsr_extend_registering(
                snaps[i].clone(),
                main[i].header.block_hash,
                fork + 1,
                30,
                [0x5B; 32],
                CAROL,
                Some((125, m_won)),
            )
            .await;
            let head = side.last().expect("side").clone();

            // A node that never stopped.
            let (s1, _d1) = rsr_node().await;
            let live = rsr_hydrated(&s1);
            let mut app1 = CanonicalApplicator::new(live.clone(), s1.clone());
            for b in &main {
                persist(&s1, b);
                app1.apply_received(b).await;
            }
            assert_eq!(
                model_ids(&live),
                vec![Hash::new(m_lost)],
                "fixture: registered"
            );
            for b in &side {
                persist(&s1, b);
            }
            app1.fork_choice = Some(fork_choice_returning(head.header.block_hash));
            app1.drive_drain().await;
            assert_eq!(app1.applied_tip().await.hash, head.header.block_hash);

            // A node that stopped at 130 and restarted from its own state.
            let (s2, _d2) = rsr_node().await;
            let before = rsr_hydrated(&s2);
            rsr_apply(&s2, &before, &main).await;
            let restarted = store_backed(&s2);
            restarted.state_restore(before.state_snapshot());
            drop(before);
            let mut app2 = CanonicalApplicator::new(restarted.clone(), s2.clone());
            for b in &side {
                persist(&s2, b);
            }
            app2.fork_choice = Some(fork_choice_returning(head.header.block_hash));
            let watch = LowestTip::start(s2.clone());
            app2.drive_drain().await;
            let lowest = watch.finish();
            assert_eq!(app2.applied_tip().await.hash, head.header.block_hash);
            assert!(
                lowest >= fork,
                "bounded reorg (lowest durable tip {lowest})"
            );
            assert_eq!(
                model_ids(&restarted),
                model_ids(&live),
                "the restarted node's models match the node that never stopped"
            );
            assert_eq!(model_ids(&restarted), vec![Hash::new(m_won)]);
            assert_eq!(restarted.calculate_state_root(), head.state_root);
        }

        /// A node with 30 blocks applied and stopped: its store and the blocks.
        async fn rsr_stopped_at_30() -> (Arc<StorageManager>, tempfile::TempDir, Vec<Block>) {
            let (main, _) = rsr_main(30).await;
            let (storage, dir) = rsr_node().await;
            let exec = rsr_hydrated(&storage);
            rsr_apply(&storage, &exec, &main).await;
            (storage, dir, main)
        }

        /// Replace the kept undo record at its height with `record`, through the
        /// store's own reorg commit (tip unchanged).
        fn rsr_put_record(
            storage: &StorageManager,
            tip: &Block,
            record: citrate_execution::executor::BlockUndo,
        ) {
            use citrate_execution::executor::StateStoreTrait;
            storage
                .state
                .write_reorg_batch_sync(
                    &[],
                    &[],
                    &[],
                    &[],
                    Some((tip.header.block_hash, tip.header.height)),
                    &ReceiptIndexBatch::default(),
                    &[record],
                )
                .expect("put record");
        }

        /// The ring a node restarted on `storage` rebuilds.
        async fn rsr_restart_ring(storage: &Arc<StorageManager>) -> Vec<u64> {
            ring_heights(&CanonicalApplicator::new(
                rsr_hydrated(storage),
                storage.clone(),
            ))
            .await
        }

        /// Fail-safe seeding: a record without model/job pre-images (an older
        /// binary's, a corrupt one) is never used. At the tip, the restart keeps
        /// the tip alone; mid-window, the window ends at that height. Never
        /// treated as "no model changed".
        #[tokio::test]
        async fn a_record_without_model_job_pre_images_ends_the_restored_window() {
            let (storage, _dir, main) = rsr_stopped_at_30().await;
            let tip = main.last().expect("tip").clone();
            assert_eq!(
                rsr_restart_ring(&storage).await,
                (1..=30).collect::<Vec<u64>>(),
                "fixture: the whole chain"
            );
            for (h, want) in [(30u64, vec![30u64]), (20, (20..=30).collect())] {
                let original = storage.state.get_reorg_undo(h).expect("read").expect("rec");
                assert!(original.models_jobs.is_some(), "fixture: complete record");
                let mut stripped = original.clone();
                stripped.models_jobs = None;
                rsr_put_record(&storage, &tip, stripped);
                assert_eq!(
                    rsr_restart_ring(&storage).await,
                    want,
                    "a record at {h} without model/job pre-images ends the window there"
                );
                rsr_put_record(&storage, &tip, original);
                assert_eq!(
                    rsr_restart_ring(&storage).await,
                    (1..=30).collect::<Vec<u64>>()
                );
            }
        }

        /// Fail-safe seeding: a record whose pre-images were tampered with, or
        /// that names another block, ends the window at its height: the rebuilt
        /// root (or the block check) rejects it. Each case keeps every other
        /// field right, so each check is the only one that can catch it.
        #[tokio::test]
        async fn a_tampered_or_misnamed_record_ends_the_restored_window() {
            let (storage, _dir, main) = rsr_stopped_at_30().await;
            let tip = main.last().expect("tip").clone();
            let h = 20u64;
            let original = storage.state.get_reorg_undo(h).expect("read").expect("rec");
            let mut tampered = original.clone();
            let Some((_, Some(acct))) = tampered.accounts.iter_mut().find(|(_, s)| s.is_some())
            else {
                panic!("fixture: an account pre-image");
            };
            acct.balance = acct.balance.saturating_add(U256::from(1u64));
            let mut misnamed = original.clone();
            misnamed.hash = Hash::new([0xEE; 32]);
            let mut wrong_parent = original.clone();
            wrong_parent.parent = Some((Hash::new([0xEF; 32]), h - 1));
            for (what, record) in [
                ("a tampered account pre-image", tampered),
                ("a record naming another block", misnamed),
                ("a record naming another parent", wrong_parent),
            ] {
                rsr_put_record(&storage, &tip, record);
                assert_eq!(
                    rsr_restart_ring(&storage).await,
                    (h..=30).collect::<Vec<u64>>(),
                    "{what} at {h} ends the window there"
                );
                rsr_put_record(&storage, &tip, original.clone());
            }
            assert_eq!(
                rsr_restart_ring(&storage).await,
                (1..=30).collect::<Vec<u64>>()
            );
        }

        /// Fail-safe seeding: a record that names no parent is not used either
        /// (the walk only reverts to the block a record says it reverts to).
        #[tokio::test]
        async fn a_record_naming_no_parent_ends_the_restored_window() {
            let (storage, _dir, main) = rsr_stopped_at_30().await;
            let tip = main.last().expect("tip").clone();
            let h = 20u64;
            let original = storage.state.get_reorg_undo(h).expect("read").expect("rec");
            assert!(original.parent.is_some(), "fixture: a parent is recorded");
            let mut no_parent = original.clone();
            no_parent.parent = None;
            rsr_put_record(&storage, &tip, no_parent);
            assert_eq!(
                rsr_restart_ring(&storage).await,
                (h..=30).collect::<Vec<u64>>(),
                "a record at {h} naming no parent ends the window there"
            );
        }

        /// A model registered BEFORE the window (height 10, tip 130) and updated
        /// inside it (120), across a real restart (state hydrated from the store)
        /// and a reorg forking at 125 onto a branch that leaves it alone: the
        /// restarted node must hold the same model as a node that never stopped.
        ///
        /// It cannot today. Models and training jobs live in memory only: they
        /// are not persisted to the flat store and not loaded at start-up, so a
        /// restarted node holds none at its tip, and the window rebuilt from the
        /// undo records only knows the pre-images of what changed inside it. See
        /// `restore_reorg_window` (the limit), tracked as its own item.
        #[tokio::test]
        #[ignore = "tracked: startup model/job load"]
        async fn pre_window_model_updated_in_the_window_survives_a_restart_reorg() {
            let model = [0x4F; 32];
            let ops = |h: u64, nonce: u64| match h {
                10 => Some(rsr_register(model, nonce)),
                120 => Some(rsr_update(model, nonce)),
                _ => None,
            };
            let (main, snaps) =
                rsr_extend_with(rsr_genesis(), Hash::default(), 1, 130, VRF_OUT, BOB, &ops).await;
            let fork = 125u64;
            let side = rsr_fork(&main, &snaps, fork, 10, [0x5B; 32], CAROL).await;
            let head = side.last().expect("side").clone();
            let version = |exec: &Executor| {
                exec.state_db()
                    .get_model(&citrate_execution::types::ModelId(Hash::new(model)))
                    .map(|m| m.version)
            };

            // A node that never stopped.
            let (s1, _d1) = rsr_node().await;
            let live = rsr_hydrated(&s1);
            let mut app1 = CanonicalApplicator::new(live.clone(), s1.clone());
            for b in &main {
                persist(&s1, b);
                app1.apply_received(b).await;
            }
            assert_eq!(version(&live), Some(2), "fixture: registered, then updated");
            for b in &side {
                persist(&s1, b);
            }
            app1.fork_choice = Some(fork_choice_returning(head.header.block_hash));
            app1.drive_drain().await;
            assert_eq!(app1.applied_tip().await.hash, head.header.block_hash);

            // A node that stopped at 130 and restarted from its durable store.
            let (s2, _d2) = rsr_node().await;
            let before = rsr_hydrated(&s2);
            rsr_apply(&s2, &before, &main).await;
            drop(before);
            let restarted = rsr_hydrated(&s2);
            let mut app2 = CanonicalApplicator::new(restarted.clone(), s2.clone());
            for b in &side {
                persist(&s2, b);
            }
            app2.fork_choice = Some(fork_choice_returning(head.header.block_hash));
            app2.drive_drain().await;
            assert_eq!(app2.applied_tip().await.hash, head.header.block_hash);
            assert_eq!(restarted.calculate_state_root(), head.state_root);
            assert_eq!(
                version(&restarted),
                version(&live),
                "the restarted node's model matches the node that never stopped"
            );
        }

        /// Rebuilding the window at start-up stops at its time budget: a shorter
        /// window (here the tip alone), never a wrong one.
        #[tokio::test]
        async fn window_restore_stops_at_its_time_budget() {
            let (main, _) = rsr_main(30).await;
            let (storage, _dir) = rsr_node().await;
            let exec = rsr_hydrated(&storage);
            rsr_apply(&storage, &exec, &main).await;
            drop(exec);
            crate::canonical_apply::test_restore_budget::set(Some(std::time::Duration::ZERO));
            let app = CanonicalApplicator::new(rsr_hydrated(&storage), storage.clone());
            crate::canonical_apply::test_restore_budget::set(None);
            assert_eq!(ring_heights(&app).await, vec![30]);
            let app = CanonicalApplicator::new(rsr_hydrated(&storage), storage.clone());
            assert_eq!(
                ring_heights(&app).await,
                (0..=30).filter(|h| *h >= 1).collect::<Vec<u64>>(),
                "with the budget, the whole chain (genesis has no stored block)"
            );
        }

        /// The outcome of [`rsr_rejected_reorg`].
        struct RejectedReorg {
            healed: bool,
            tip: AppliedTip,
            lowest: u64,
            head: Block,
            fork: u64,
            root: Hash,
            durable_root: Hash,
            _dir: tempfile::TempDir,
        }

        /// A node at tip 30 (optionally with its DAG store pruned below
        /// `prune_at`) meets a strictly heavier branch forking at 25, inside its
        /// ring. `recover_automatic` runs while the in-place reorg's winning
        /// commit fails once, so `reorg_to` is rejected (not for finality), or,
        /// with `finalized` above the fork point, for finality.
        async fn rsr_rejected_reorg(
            prune_at: Option<u64>,
            finalized: Option<u64>,
        ) -> RejectedReorg {
            use citrate_consensus::dag_store::DagStore;
            let (main, snaps) = rsr_main(30).await;
            let fork = 25u64;
            let side = rsr_fork(&main, &snaps, fork, 10, [0x5B; 32], CAROL).await;
            let head = side.last().expect("side").clone();

            let dir = tempfile::tempdir().expect("dir");
            let storage = Arc::new(
                StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"),
            );
            let store = Arc::new(V251AbortStore {
                inner: storage.state.clone(),
                writes: AtomicU64::new(0),
                abort_at: u64::MAX,
                fail_receipt_index: AtomicBool::new(false),
                fail_reorg_batch_at: AtomicU64::new(0),
                reorg_batches: AtomicU64::new(0),
            });
            let exec = Arc::new(Executor::with_storage(
                Arc::new(StateDB::new()),
                Some(store.clone()),
            ));
            exec.state_restore(rsr_genesis());
            exec.set_balance(&Address(ALICE), U256::from(FUND));
            exec.persist_state_changes().await.expect("persist genesis");
            let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
            if let Some(at) = prune_at {
                let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
                let point = &main[usize::try_from(at - 1).expect("i")];
                dag.store_block(point.clone()).await.expect("into DAG");
                dag.update_pruning_point(point.header.block_hash)
                    .await
                    .expect("pruning point");
                app = app.with_dag_prune_floor(dag);
            }
            for b in &main {
                persist(&storage, b);
                assert!(matches!(
                    app.apply_received(b).await,
                    ApplyOutcome::Applied { .. }
                ));
            }
            for b in &side {
                persist(&storage, b);
            }
            let tip = main.last().expect("main").header.block_hash;
            app.fork_choice = Some(fork_choice_returning(head.header.block_hash));
            app.fork_weight = Some(weights(&[(head.header.block_hash, 1_000), (tip, 30)]));
            assert!(
                app.lock.lock().await.snapshots.contains_key(&fork),
                "fixture: the fork point is inside the ring"
            );
            // Reorg batch 1 reverts to the fork point; batch 2 (the winner's
            // commit) fails once, so the in-place reorg is rejected.
            store.fail_reorg_batch_at.store(
                store.reorg_batches.load(Ordering::SeqCst) + 2,
                Ordering::SeqCst,
            );
            if let Some(f) = finalized {
                app.finalized_height_handle().store(f, Ordering::SeqCst);
            }
            let watch = LowestTip::start(storage.clone());
            let healed = app
                .recover_automatic(rsr_genesis(), Hash::default(), head.header.block_hash)
                .await
                .expect("recovery");
            let lowest = watch.finish();
            assert!(
                finalized.is_some() || store.reorg_batches.load(Ordering::SeqCst) >= 2,
                "fixture: the in-place reorg was attempted"
            );
            RejectedReorg {
                healed,
                tip: app.applied_tip().await,
                lowest,
                head,
                fork,
                root: exec.calculate_state_root(),
                durable_root: rsr_hydrated(&storage).calculate_state_root(),
                _dir: dir,
            }
        }

        /// An UNPRUNED node whose in-place reorg toward a strictly heavier head is
        /// rejected for a reason other than finality (here the winning branch's
        /// store commit fails once) falls back to the from-genesis rebuild and
        /// converges, as it did before the window was rebuilt from undo records.
        /// A rejection must never leave it on its tip for good.
        #[tokio::test]
        async fn unpruned_node_heals_by_rebuild_when_the_in_place_reorg_is_rejected() {
            if std::env::var(RSR_DIR).is_ok() || std::env::var(V251_DIR).is_ok() {
                return;
            }
            let r = rsr_rejected_reorg(None, None).await;
            assert!(
                r.healed,
                "an unpruned node falls back to the rebuild when the in-place reorg is rejected"
            );
            assert_eq!(
                r.tip,
                AppliedTip {
                    hash: r.head.header.block_hash,
                    height: r.head.header.height
                }
            );
            assert_eq!(r.root, r.head.state_root);
            assert_eq!(
                r.durable_root, r.head.state_root,
                "durable state on the heavier branch"
            );
        }

        /// The same rejection on a PRUNED node does not fall back: no rebuild
        /// from genesis (the durable tip never goes below the fork point), and
        /// the node keeps its tip and state.
        #[tokio::test]
        async fn pruned_node_never_rebuilds_after_a_rejected_in_place_reorg() {
            if std::env::var(RSR_DIR).is_ok() || std::env::var(V251_DIR).is_ok() {
                return;
            }
            let r = rsr_rejected_reorg(Some(10), None).await;
            assert!(!r.healed, "a pruned node never rebuilds from genesis");
            assert_eq!(r.tip.height, 30, "the applied tip is kept");
            assert!(
                r.lowest >= r.fork,
                "no rewind below the fork point (lowest durable tip {})",
                r.lowest
            );
            assert_eq!(r.root, r.durable_root, "memory == store");
        }

        /// An unpruned node whose in-place reorg is rejected because the fork
        /// point is below the finalized floor does not fall back to the
        /// rebuild either: it keeps its tip.
        #[tokio::test]
        async fn a_reorg_rejected_for_finality_never_falls_back_to_the_rebuild() {
            if std::env::var(RSR_DIR).is_ok() || std::env::var(V251_DIR).is_ok() {
                return;
            }
            let r = rsr_rejected_reorg(None, Some(27)).await;
            assert!(!r.healed, "no rebuild across the finalized floor");
            assert_eq!(r.tip.height, 30, "the applied tip is kept");
            assert!(
                r.lowest >= r.fork,
                "no rewind below the fork point (lowest durable tip {})",
                r.lowest
            );
            assert_eq!(r.root, r.durable_root, "memory == store");
        }

        // -- crash consistency --------------------------------------------

        const RSR_DIR: &str = "RSR_CHILD_DIR";
        const RSR_ABORT_AT: &str = "RSR_ABORT_AT";
        const RSR_MAIN: u64 = 12;
        const RSR_FORK: u64 = 8;
        const RSR_SIDE: u64 = 6;

        async fn rsr_crash_blocks() -> (Vec<Block>, Vec<Block>, Vec<Block>) {
            let (main, snaps) = rsr_main(RSR_MAIN).await;
            let side = rsr_fork(&main, &snaps, RSR_FORK, RSR_SIDE, [0x5B; 32], CAROL).await;
            // A third branch, forking low in the window, for the post-crash reorg.
            let third = rsr_fork(&main, &snaps, 5, 16, [0x6C; 32], DAVE).await;
            (main, side, third)
        }

        /// CHILD body: genesis, 12 linear blocks, then a reorg 4 below the tip
        /// onto a heavier branch; every state write goes through the abort
        /// store (kill -9 before its k-th write).
        #[tokio::test]
        async fn rsr_crash_child() {
            let Ok(dir) = std::env::var(RSR_DIR) else {
                return;
            };
            let abort_at: u64 = std::env::var(RSR_ABORT_AT)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(u64::MAX);
            let storage = Arc::new(
                StorageManager::new(std::path::Path::new(&dir), PruningConfig::default())
                    .expect("storage"),
            );
            let store = Arc::new(V251AbortStore {
                inner: storage.state.clone(),
                writes: AtomicU64::new(0),
                abort_at,
                fail_receipt_index: AtomicBool::new(false),
                fail_reorg_batch_at: AtomicU64::new(0),
                reorg_batches: AtomicU64::new(0),
            });
            let exec = Arc::new(Executor::with_storage(
                Arc::new(StateDB::new()),
                Some(store.clone()),
            ));
            exec.set_balance(&Address(ALICE), U256::from(FUND));
            exec.persist_state_changes().await.expect("persist genesis");
            let (main, side, _) = rsr_crash_blocks().await;
            let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
            for b in &main {
                persist(&storage, b);
                app.apply_received(b).await;
            }
            for b in &side {
                persist(&storage, b);
            }
            let head = side.last().expect("side");
            app.fork_choice = Some(fork_choice_returning(head.header.block_hash));
            app.drive_drain().await;
            assert_eq!(app.applied_tip().await.hash, head.header.block_hash);
            println!("RSR_TOTAL_WRITES={}", store.writes.load(Ordering::SeqCst));
        }

        /// Reopen a crashed store like `start_node` and check: the hydrated state
        /// reproduces the durable tip's root; the restart seeds a ring with every
        /// height of the durable chain (the window survives the crash); every
        /// seeded snapshot reproduces its block's root; and the node then
        /// switches to a heavier branch forking at height 5 by a bounded reorg.
        async fn rsr_check_crashed(
            dir: &std::path::Path,
            main: &[Block],
            side: &[Block],
            third: &[Block],
        ) -> Result<String, String> {
            let storage =
                Arc::new(StorageManager::new(dir, PruningConfig::default()).expect("reopen"));
            let Some((tip_hash, tip_height)) = storage.blocks.get_applied_tip().expect("tip")
            else {
                return Ok("no block applied yet".into());
            };
            let all: Vec<&Block> = main.iter().chain(side).chain(third).collect();
            let tip_block = all
                .iter()
                .find(|b| b.header.block_hash == tip_hash)
                .ok_or("tip names an unknown block")?;
            let exec = rsr_hydrated(&storage);
            if exec.calculate_state_root() != tip_block.state_root {
                return Err(format!("torn: hydrated root != tip {tip_height} root"));
            }
            let mut app = CanonicalApplicator::new(exec.clone(), storage.clone());
            let ring = ring_heights(&app).await;
            if ring != (1..=tip_height).collect::<Vec<u64>>() {
                return Err(format!("window lost: ring {ring:?} at tip {tip_height}"));
            }
            {
                let state = app.lock.lock().await;
                for (h, (hash, snap)) in &state.snapshots {
                    let b = all
                        .iter()
                        .find(|b| b.header.block_hash == *hash)
                        .ok_or(format!("ring {h} names an unknown block"))?;
                    let scratch = StateDB::new();
                    scratch.restore(snap.clone());
                    if scratch.calculate_state_root() != b.state_root {
                        return Err(format!("ring snapshot at {h} has a wrong root"));
                    }
                }
            }
            // A restarted node hears every block again from its peers.
            for b in all.iter() {
                persist(&storage, b);
            }
            let head = third.last().expect("third");
            app.fork_choice = Some(fork_choice_returning(head.header.block_hash));
            let watch = LowestTip::start(storage.clone());
            app.drive_drain().await;
            let lowest = watch.finish();
            if app.applied_tip().await.hash != head.header.block_hash {
                return Err(format!(
                    "did not reorg to the third branch (tip {tip_height})"
                ));
            }
            if lowest < tip_height.min(5) {
                return Err(format!("went below the fork point: lowest {lowest}"));
            }
            if rsr_hydrated(&storage).calculate_state_root() != head.state_root {
                return Err("durable state after the reorg has a wrong root".into());
            }
            Ok(format!("tip {tip_height}, ring 1..={tip_height}"))
        }

        /// Tripwire: every path that moves the durable tip with new state keeps
        /// the undo records with it. If one stops, a restart loses the window
        /// and falls back to the replay from genesis a pruned node refuses.
        #[test]
        fn undo_records_stay_wired() {
            let apply = include_str!("canonical_apply.rs");
            let store = include_str!("../../core/storage/src/state/state_store.rs");
            let body = |src: &'static str, start: &str| -> &'static str {
                let at = src.find(start).expect("function");
                let tail = src.get(at..).expect("tail");
                let end = [
                    "\n    fn ",
                    "\n    pub ",
                    "\n    async fn ",
                    "\n    pub(crate) ",
                ]
                .iter()
                .filter_map(|p| tail.get(1..).and_then(|t| t.find(p)))
                .min()
                .unwrap_or(tail.len());
                tail.get(..end).expect("body")
            };
            let reorg = body(apply, "pub async fn reorg_to(");
            assert_eq!(
                reorg.matches("reconcile_store_from_with_undo(").count(),
                1,
                "reorg_to commits the winning branch with its undo records"
            );
            // S3-4: each reapplied block's record is computed from its parent's
            // state as the reapply goes (no full branch of snapshots is held),
            // and a fork point below the ring is rebuilt from the records.
            assert!(
                reorg.contains("snap.pre_images_since(&prev.2)")
                    && reorg.contains("undo.push(")
                    && reorg.contains("&undo,"),
                "reorg_to commits one undo record per reapplied block"
            );
            assert!(
                reorg.contains("revert_from_undo("),
                "reorg_to rebuilds a fork point below the ring from the undo records"
            );
            assert!(
                body(apply, "pub fn new(executor: Arc<Executor>").contains("restore_reorg_window(")
            );
            let linear = body(store, "fn write_state_batch_with_applied_tip(");
            assert!(
                linear.contains("self.stage_block_undo(")
                    && linear.contains("models_jobs,")
                    && linear.contains("stage_applied_tip_locked("),
                "a linear tip commit stages its whole undo record (model/job pre-images \
                 included) under the index lock"
            );
            // The whole record commits in the block's batch: nothing completes it
            // after the commit (a crash in between would lose the window).
            let exec = include_str!("../../core/execution/src/executor.rs");
            let inner = body(exec, "async fn apply_block_inner(");
            assert!(
                inner.contains(".persist_state_changes_with_undo(")
                    && inner.contains("model_job_pre_images(&snapshot"),
                "block import commits the block's model/job pre-images in its batch"
            );
            let producer = include_str!("producer.rs");
            let produce = body(producer, "async fn produce_block(&self)");
            assert!(
                produce.contains("round_state.model_job_undo()")
                    && produce.contains(".persist_state_changes_with_undo("),
                "the producer commits the block's model/job pre-images in its batch"
            );
            for (name, src) in [("canonical_apply.rs", apply), ("state_store.rs", store)] {
                let completion = ["complete_", "reorg_undo("].concat();
                assert!(
                    !src.contains(&completion),
                    "{name}: an undo record must not be completed after its commit"
                );
            }
            assert!(body(store, "fn write_reorg_batch_sync(").contains("self.stage_branch_undo("));
            assert_eq!(
                store.matches("self.stage_applied_tip(").count()
                    + store.matches("self.stage_applied_tip_locked(").count(),
                4,
                "a new tip-moving write path in StateStore must keep the undo records too"
            );
        }

        /// kill -9 before every state write of 12 blocks plus a reorg: the
        /// restarted node always keeps the whole window, never a wrong
        /// snapshot, and reorgs from it.
        #[tokio::test]
        async fn crash_at_every_write_keeps_the_reorg_window() {
            if std::env::var(RSR_DIR).is_ok() {
                return;
            }
            let test = "canonical_apply::tests::restart_safe_reorg::rsr_crash_child";
            let (main, side, third) = rsr_crash_blocks().await;
            let dry = tempfile::tempdir().expect("dir");
            let out = v251_spawn(test, &[(RSR_DIR, dry.path().to_string_lossy().into())])
                .wait_with_output()
                .expect("dry");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let total: u64 = stdout
                .lines()
                .find_map(|l| {
                    l.split("RSR_TOTAL_WRITES=")
                        .nth(1)
                        .and_then(|v| v.trim().parse().ok())
                })
                .unwrap_or_else(|| {
                    panic!(
                        "dry run failed: {stdout}\n{}",
                        String::from_utf8_lossy(&out.stderr)
                    )
                });
            let mut bad = Vec::new();
            match rsr_check_crashed(dry.path(), &main, &side, &third).await {
                Ok(d) => println!("RSR dry run: {total} writes; {d}"),
                Err(e) => bad.push(format!("dry: {e}")),
            }
            for k in 1..=total {
                let dir = tempfile::tempdir().expect("dir");
                let out = v251_spawn(
                    test,
                    &[
                        (RSR_DIR, dir.path().to_string_lossy().into()),
                        (RSR_ABORT_AT, k.to_string()),
                    ],
                )
                .wait_with_output()
                .expect("child");
                let err = String::from_utf8_lossy(&out.stderr);
                let what = err
                    .lines()
                    .find(|l| l.contains("V251 ABORT"))
                    .unwrap_or("?")
                    .to_string();
                match rsr_check_crashed(dir.path(), &main, &side, &third).await {
                    Ok(d) => println!("RSR abort k={k} [{what}] -> {d}"),
                    Err(e) => bad.push(format!("k={k} [{what}] {e}")),
                }
            }
            assert!(
                bad.is_empty(),
                "crash points that lose or corrupt the window: {bad:#?}"
            );
        }

        /// kill -9 right AFTER every state commit (the fsync'd linear batch or
        /// a reorg batch) and before anything the caller writes next: the
        /// restarted node still keeps the whole window. A block's undo record is
        /// complete when its batch commits; nothing written after the commit is
        /// needed to revert it.
        #[tokio::test]
        async fn crash_right_after_every_commit_keeps_the_reorg_window() {
            if std::env::var(RSR_DIR).is_ok() {
                return;
            }
            let test = "canonical_apply::tests::restart_safe_reorg::rsr_crash_child";
            let (main, side, third) = rsr_crash_blocks().await;
            let dry = tempfile::tempdir().expect("dir");
            let out = v251_spawn(
                test,
                &[
                    (RSR_DIR, dry.path().to_string_lossy().into()),
                    ("V251_TRACE", "1".into()),
                ],
            )
            .wait_with_output()
            .expect("dry");
            let stderr = String::from_utf8_lossy(&out.stderr);
            let commits: Vec<(u64, String)> = stderr
                .lines()
                .filter_map(|l| {
                    let rest = l.strip_prefix("V251 write#")?;
                    let (n, what) = rest.split_once(' ')?;
                    let what = what.trim();
                    (what == "write_state_batch_with_applied_tip"
                        || what == "write_reorg_batch_sync")
                        .then(|| Some((n.parse().ok()?, what.to_string())))
                        .flatten()
                })
                .collect();
            assert!(
                commits
                    .iter()
                    .filter(|(_, w)| w == "write_state_batch_with_applied_tip")
                    .count()
                    >= usize::try_from(RSR_MAIN).expect("n"),
                "fixture: every linear block commits through the store: {commits:?}\n{stderr}"
            );
            let mut bad = Vec::new();
            for (k, what) in &commits {
                let dir = tempfile::tempdir().expect("dir");
                let out = v251_spawn(
                    test,
                    &[
                        (RSR_DIR, dir.path().to_string_lossy().into()),
                        (V251_ABORT_AFTER, k.to_string()),
                    ],
                )
                .wait_with_output()
                .expect("child");
                let err = String::from_utf8_lossy(&out.stderr);
                if !err.contains("V251 ABORT after") {
                    bad.push(format!("k={k} [{what}]: the child did not abort"));
                    continue;
                }
                match rsr_check_crashed(dir.path(), &main, &side, &third).await {
                    Ok(d) => println!("RSR abort after k={k} [{what}] -> {d}"),
                    Err(e) => bad.push(format!("after k={k} [{what}] {e}")),
                }
            }
            assert!(
                bad.is_empty(),
                "crash points right after a commit that lose or corrupt the window: {bad:#?}"
            );
        }
    }
}
