// citrate/node/src/admission.rs
//
// SYNC-S1 / D2 — the single, idempotent, crash-safe block admission path.
//
// Planset: citrate-federation/.agentile/planset/
//          2026-07-24-sync-s1-crash-atomic-admission-and-blueset-memory.md
//
// WHY THIS MODULE EXISTS
//
// A block becoming part of this node is not one write, it is several:
//
//   1. DagStore::store_block   — durable (RocksDB cf::DAG_*) + in-memory DAG
//   2. GhostDag::add_block     — in-memory relations + tips (fork choice)
//   3. BlockStore::put_block   — durable chain store (block bytes, height
//                                index, parent->children index)
//   4. CanonicalApplicator     — execute + state-root-verify + advance tip
//
// Before this module those steps were open-coded in two places (the sync
// `NetworkMessage::Blocks` handler and the gossip `NewBlock` handler) as a
// nested match ladder, each step gated on the previous one's success. Three
// separate consequences, all observed in production:
//
//   * A crash between (1) and (3) left the block in the DAG store and absent
//     from the chain store, permanently. `citrate-boot-3` was OOM-killed at
//     exactly that point on 2026-07-24 (height 10944) and never recovered.
//     Re-delivery could not repair it: `store_block` then returns
//     `BlockExists`, which the handler discarded as a no-op (`=> {}`), so
//     `put_block` was never reached. The applied tip froze at 10943 while the
//     stored height climbed to 10974 — a 31-block range re-imported every 2s
//     forever, because `drain_forward` walks the CHAIN store's children index
//     and cannot cross a chain-store hole.
//   * The mirror hole: both handlers skipped a block already in the chain
//     store WITHOUT consulting the DAG store, so a crash in the opposite
//     order was equally permanent.
//   * PIL-42 was a third instance of the same class: genesis was written to
//     the chain store (`genesis.rs:165`) and never the DAG store, orphaning
//     block 1.
//
// THE INVARIANT THIS MODULE ENFORCES
//
//   A block is either fully admitted (present in BOTH stores) or the node
//   will drive it there on the next delivery or the next restart.
//
// Which decomposes into three rules, each of which the pre-D2 code broke:
//
//   R1 — NEVER gate on one store alone. Presence is computed independently
//        for each store and each missing half is completed on its own.
//   R2 — `BlockExists` means CONTINUE, never STOP. It reports that step (1)
//        already happened, which is precisely when steps (2)-(3) still need
//        to run.
//   R3 — a persistence Result is NEVER discarded. (`main.rs:2156` used
//        `let _ = ...put_block(&block);`, so a transient write failure
//        produced the same permanent hole with no crash and no log line.)
//
// CRASH SAFETY WITHOUT ATOMICITY
//
// The DAG store and the chain store are backed by the SAME `Arc<RocksDB>`
// (`main.rs`: `RocksDbKvStore::new(storage.db.clone())`), so admission COULD
// be collapsed into one `WriteBatch`. That is the stronger guarantee and is
// tracked as planset D2.2. It is deliberately not done here: idempotence (R1
// -R3) plus the startup reconciler already reduces a partial admission from
// PERMANENT to TRANSIENT, which is the property that was missing, and it does
// so without a cross-crate refactor of the write path on a T1 consensus
// surface. With D2.2 a partial admission becomes impossible; with D2.3 alone
// it becomes self-healing. Self-healing first, impossible second.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use citrate_consensus::dag_store::{DagStore, DagStoreError};
use citrate_consensus::ghostdag::{GhostDag, GhostDagError};
use citrate_consensus::types::{Block, Hash};
use citrate_storage::StorageManager;
use tracing::{debug, info, warn};

use crate::canonical_apply::CanonicalApplicator;

/// PBA-R2: verify a block's body against its header under the hardened
/// validity rules. A no-op below the activation height (legacy validity is
/// never re-judged). Every path that stores a block calls this first.
pub(crate) fn verify_block_body(
    hardening: citrate_consensus::hardening::PbaHardening,
    block: &Block,
) -> Result<(), String> {
    let height = block.header.height;
    // TOK1B bootstrap-only EOA rule: a block carrying a transaction the rule
    // refuses is invalid (never stored, never skipped at execution). Runs
    // before, and independent of, the PBA activation gate, so a node's PBA
    // configuration cannot change which TOK1B blocks it accepts.
    eoa_rule_body(block, citrate_consensus::tok1b_eoa::process_policy())?;
    if !hardening.active_at(height) {
        return Ok(());
    }
    if !block.verify_hash_for(hardening) {
        return Err(format!("body: block hash mismatch @ {height}"));
    }
    // PBA-L1b-002: the root must commit to the transactions' full contents.
    let expected =
        citrate_consensus::tx_auth::tx_root_for_height(hardening, height, &block.transactions);
    if block.tx_root != expected {
        return Err(format!(
            "body: tx_root {} does not commit to the block's transactions (expected {}) \
             — rewritten body (PBA-L1b-002)",
            block.tx_root, expected
        ));
    }
    // PBA-L1b-001: every transaction authenticated from its contents (never
    // the wire `ecdsa_verified` flag) and carrying its canonical id, so a
    // forged-sender body is never stored. (Chain-id binding is enforced by
    // the executor on apply, which knows the chain id.) Native signatures must
    // use the chain-bound (v2) digest here.
    for (i, tx) in block.transactions.iter().enumerate() {
        if let Err(e) = citrate_consensus::tx_auth::authenticate_for_block(tx) {
            return Err(format!("body: tx #{i} ({}): {e} (PBA-L1b-001)", tx.hash));
        }
    }
    // r1007 S3-3b (spec 06 §3.4 class A, §3.6): the stateless list rules. The
    // block's own list is executed later, by its accepting block, where a
    // stateful failure is a skip; these make a block invalid outright.
    citrate_consensus::acceptance::class_a_violation(
        &block.transactions,
        block.header.base_fee_per_gas,
        height,
    )
    .map_err(|e| format!("body: {e} (class A)"))?;
    // B21: on a TOK1B genesis the whole block fits one block message, so a block valid
    // here always propagates (`citrate_consensus::tx_size::MAX_BLOCK_WIRE_BYTES`).
    citrate_consensus::acceptance::block_wire_violation(block)
        .map_err(|e| format!("body: {e} (block size)"))?;
    Ok(())
}

/// The rules of [`verify_block_body`] that one transaction fails on its own:
/// the TOK1B EOA rule, PBA-L1b-001 authentication, and the class-A list rules
/// over a list holding only this transaction. A transaction this refuses makes
/// every block that carries it invalid, wherever it sits in the list. The
/// producer uses it to name the transaction behind a pre-seal rejection, so it
/// must apply the same rules, at the same height, as `verify_block_body`.
pub(crate) fn tx_body_violation(
    hardening: citrate_consensus::hardening::PbaHardening,
    height: u64,
    base_fee: u64,
    tx: &citrate_consensus::types::Transaction,
) -> Result<(), String> {
    if height > 0 {
        citrate_consensus::tok1b_eoa::check(tx, citrate_consensus::tok1b_eoa::process_policy())
            .map_err(|e| format!("tx {}: TOK1B bootstrap-only EOA rule: {e}", tx.hash))?;
    }
    if !hardening.active_at(height) {
        return Ok(());
    }
    citrate_consensus::tx_auth::authenticate_for_block(tx)
        .map_err(|e| format!("tx {}: {e} (PBA-L1b-001)", tx.hash))?;
    citrate_consensus::acceptance::class_a_violation(std::slice::from_ref(tx), base_fee, height)
        .map_err(|e| format!("{e} (class A)"))?;
    Ok(())
}

/// The TOK1B bootstrap-only EOA rule over a block body (`tok1b_eoa::check` for
/// every transaction). Genesis (height 0) is built locally and carries none.
pub(crate) fn eoa_rule_body(
    block: &Block,
    policy: citrate_consensus::tok1b_eoa::EoaPolicy,
) -> Result<(), String> {
    if block.header.height == 0 {
        return Ok(());
    }
    for (i, tx) in block.transactions.iter().enumerate() {
        citrate_consensus::tok1b_eoa::check(tx, policy).map_err(|e| {
            format!(
                "body: tx #{i} ({}): TOK1B bootstrap-only EOA rule: {e}",
                tx.hash
            )
        })?;
    }
    Ok(())
}

/// The sidecar rule for a received block (see `admit`). `Ok(None)` = store it
/// as received; `Ok(Some(b))` = store `b`, the block with its uncommitted
/// sidecar fields reset.
pub(crate) fn sidecar_ingest(
    hardening: citrate_consensus::hardening::PbaHardening,
    block: &Block,
) -> Result<Option<Block>, String> {
    let height = block.header.height;
    if height == 0 {
        return Ok(None);
    }
    if !block.verify_hash_for(hardening) {
        return Err(format!("block hash does not recompute @ {height}"));
    }
    if hardening.active_at(height) || citrate_consensus::block_sidecars::is_canonical_empty(block) {
        return Ok(None);
    }
    let mut b = block.clone();
    citrate_consensus::block_sidecars::strip(&mut b);
    Ok(Some(b))
}

/// D4a (fed#305): a per-window budget for a log line that can repeat in a
/// storm. The first `per_window` events in each window are logged; the rest
/// are counted, and the count is reported once with the first event of the
/// next window. Lock-free and approximate under contention (a racing event
/// may land in either window), which is fine for a log budget.
///
/// Why it exists: on 2026-10-04/05 `REPAIRING partial admission` was logged
/// once per block, ~20k lines/min on rpc-1 and boot-3, which tripped
/// journald's rate limiter and suppressed the very lines needed to read the
/// incident.
pub(crate) struct LogBudget {
    per_window: u64,
    window_secs: u64,
    epoch: Instant,
    window: AtomicU64,
    used: AtomicU64,
    suppressed: AtomicU64,
}

/// What [`LogBudget::check_at`] tells the caller to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LogDecision {
    /// Log this event.
    pub emit: bool,
    /// Events suppressed in the window that just ended (0 = none, or the
    /// window has not rolled). Report it before this event's own line.
    pub suppressed_in_previous_window: u64,
}

impl LogBudget {
    pub(crate) fn new(per_window: u64, window_secs: u64) -> Self {
        Self {
            per_window,
            window_secs: window_secs.max(1),
            epoch: Instant::now(),
            window: AtomicU64::new(0),
            used: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
        }
    }

    /// Account one event at the current time.
    pub(crate) fn check(&self) -> LogDecision {
        self.check_at(self.epoch.elapsed().as_secs())
    }

    /// Account one event at `now_secs` (seconds since this budget was made).
    pub(crate) fn check_at(&self, now_secs: u64) -> LogDecision {
        let w = now_secs.checked_div(self.window_secs).unwrap_or(0);
        let cur = self.window.load(Ordering::Relaxed);
        let mut suppressed_in_previous_window = 0;
        if w != cur
            && self
                .window
                .compare_exchange(cur, w, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.used.store(0, Ordering::Relaxed);
            suppressed_in_previous_window = self.suppressed.swap(0, Ordering::Relaxed);
        }
        let n = self.used.fetch_add(1, Ordering::Relaxed);
        let emit = n < self.per_window;
        if !emit {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
        }
        LogDecision {
            emit,
            suppressed_in_previous_window,
        }
    }
}

/// Logged `REPAIRING` lines per window before the rest are only counted.
const REPAIR_LOG_PER_WINDOW: u64 = 20;
/// Pruned re-deliveries are expected traffic: one line per window is enough.
const PRUNED_LOG_PER_WINDOW: u64 = 1;
const LOG_WINDOW_SECS: u64 = 60;

/// What [`BlockAdmission::admit_to_fixpoint`] did with a batch.
#[derive(Debug, Default)]
pub struct FixpointOutcome {
    /// Blocks admitted for the first time.
    pub newly_admitted: usize,
    /// The highest newly admitted block, `(hash, height)`.
    pub highest_admitted: Option<(Hash, u64)>,
    /// Blocks still waiting for a parent.
    pub deferred: Vec<Block>,
    /// For each block of `deferred`: its height and the parent admission found
    /// missing, recorded by the pass itself, so callers walk the orphan chain
    /// without reading storage again.
    pub waiting_on: HashMap<Hash, (u64, Hash)>,
}

/// Result of an admission attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmitOutcome {
    /// The block is now fully admitted. `completed_partial` is true when this
    /// call REPAIRED a pre-existing partial admission rather than admitting a
    /// block for the first time — i.e. the crash-recovery path fired. Surfaced
    /// so the caller can log/meter it: in a healthy node it is always false.
    Admitted { completed_partial: bool },
    /// Already present in both stores; nothing to do. (Applying it, if it is
    /// stored-but-unapplied, is the periodic drain's job.)
    AlreadyAdmitted,
    /// A parent is not admitted yet, so consistency cannot be established.
    /// The caller buffers the block and retries on a later batch. Carries the
    /// missing parent hash for diagnosis — the pre-D2 code discarded it, which
    /// is why the live wedge could not be read off the logs.
    Deferred { missing_parent: Hash },
    /// The block is inconsistent with this node's view and was not written.
    Rejected(String),
}

/// What a reconcile pass repaired.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Heights whose block was in the DAG store but missing from the chain
    /// store — the `citrate-boot-3` wedge — and has now been written.
    pub chain_writes_completed: Vec<u64>,
    /// Blocks present in the chain store but missing from the DAG store,
    /// now admitted to the DAG.
    pub dag_writes_completed: Vec<u64>,
    /// Heights still unresolvable after the pass (block in neither store —
    /// an ordinary sync gap, not a partial admission).
    pub gaps: Vec<u64>,
}

impl ReconcileReport {
    pub fn repaired_anything(&self) -> bool {
        !self.chain_writes_completed.is_empty() || !self.dag_writes_completed.is_empty()
    }
}

/// The single path by which a block enters this node.
///
/// Every ingest source — sync (`NetworkMessage::Blocks`), gossip
/// (`NetworkMessage::NewBlock`), and the startup reconciler — routes through
/// [`BlockAdmission::admit`]. Nothing else may call `DagStore::store_block` or
/// `BlockStore::put_block`; a Semgrep tripwire enforces that (planset §3.3),
/// mirroring how Rule 3 keeps signing inside the `SignatureCeremony`.
pub struct BlockAdmission {
    storage: Arc<StorageManager>,
    dag_store: Arc<DagStore>,
    ghostdag: Arc<GhostDag>,
    /// Execute-on-receive driver. `None` under v1 headers (pre-reroll), where
    /// received blocks are stored but never executed.
    applicator: Option<Arc<CanonicalApplicator>>,
    /// D4a: budget for the `REPAIRING partial admission` warning.
    repair_log: LogBudget,
    /// D4a: budget for the "re-delivered block below the pruning point" line.
    pruned_log: LogBudget,
    /// Blocks withdrawn by an operator rollback (`citrate rollback`, see
    /// `rollback.rs`), plus every block seen built on one. Refused before any
    /// other check, so a peer still holding the removed branch cannot bring it
    /// back. Loaded from the database at start; the descendants are kept in
    /// memory only (they can never be admitted, as their parent never is).
    withdrawn: std::sync::RwLock<HashSet<Hash>>,
    /// The release's canonical checkpoints for this node's genesis
    /// (`citrate_consensus::hardening::CANONICAL_CHECKPOINTS`), as
    /// `(height, hash)`. Resolved once the genesis block is stored; a block at
    /// a listed height with another hash is refused like a withdrawn one.
    checkpoints: std::sync::OnceLock<Vec<(u64, Hash)>>,
}

/// Cap on withdrawn hashes held in memory; descendants past it are refused as
/// missing-parent blocks instead (their parent is never admitted either).
const MAX_WITHDRAWN: usize = 1_000_000;

impl BlockAdmission {
    pub fn new(
        storage: Arc<StorageManager>,
        dag_store: Arc<DagStore>,
        ghostdag: Arc<GhostDag>,
        applicator: Option<Arc<CanonicalApplicator>>,
    ) -> Self {
        let withdrawn = std::sync::RwLock::new(crate::rollback::load_withdrawn(&storage));
        Self {
            storage,
            dag_store,
            ghostdag,
            applicator,
            repair_log: LogBudget::new(REPAIR_LOG_PER_WINDOW, LOG_WINDOW_SECS),
            pruned_log: LogBudget::new(PRUNED_LOG_PER_WINDOW, LOG_WINDOW_SECS),
            withdrawn,
            checkpoints: std::sync::OnceLock::new(),
        }
        .log_withdrawn()
    }

    /// Use `list` as the canonical checkpoints instead of the release table
    /// (tests; the release table is keyed by the real network genesis).
    #[cfg(test)]
    pub(crate) fn with_checkpoints(self, list: Vec<(u64, Hash)>) -> Self {
        let cell = std::sync::OnceLock::new();
        let _ = cell.set(list);
        Self {
            checkpoints: cell,
            ..self
        }
    }

    /// The canonical checkpoints for this node's genesis, once its genesis
    /// block is stored (`None` before that, so a fresh node resolves them as
    /// soon as genesis is seeded).
    pub(crate) fn checkpoints(&self) -> Option<&[(u64, Hash)]> {
        if let Some(c) = self.checkpoints.get() {
            return Some(c.as_slice());
        }
        let genesis = self.storage.blocks.get_block_by_height(0).ok().flatten()?;
        let list = citrate_consensus::hardening::canonical_checkpoints(genesis.as_bytes())
            .into_iter()
            .map(|(h, b)| (h, Hash::new(b)))
            .collect();
        Some(self.checkpoints.get_or_init(|| list).as_slice())
    }

    /// Why `block` is refused by a canonical checkpoint, if it is: it sits at a
    /// checkpoint height with another hash.
    ///
    /// The refused hash is deliberately NOT remembered: this check runs before
    /// any signature or VRF verification, so remembering it would let anyone
    /// grow the refused set with headers that cost nothing to make. A block
    /// built on a refused one is never admitted anyway: its parent is never
    /// stored, so it is deferred as missing a parent and never applied.
    fn checkpoint_reason(&self, block: &Block) -> Option<String> {
        let height = block.header.height;
        let hash = block.header.block_hash;
        let want = self
            .checkpoints()?
            .iter()
            .find(|(h, _)| *h == height)
            .map(|(_, w)| *w)?;
        if want == hash {
            return None;
        }
        Some(format!(
            "block {hash} @ {height} is not this network's canonical block at that height ({want})"
        ))
    }

    /// Stored blocks that contradict a canonical checkpoint, as
    /// `(height, stored, canonical)`. Non-empty means this database followed a
    /// branch the network does not continue (for 40204, the branch withdrawn
    /// by the 2026-10-15 rollback); the node stays on it until the chain data
    /// is moved aside and resynced.
    pub fn stored_checkpoint_conflicts(&self) -> Vec<(u64, Hash, Hash)> {
        let Some(cps) = self.checkpoints() else {
            return Vec::new();
        };
        cps.iter()
            .filter_map(|(h, want)| {
                let stored = self.storage.blocks.get_block_by_height(*h).ok().flatten()?;
                (stored != *want).then_some((*h, stored, *want))
            })
            .collect()
    }

    fn log_withdrawn(self) -> Self {
        let n = self.withdrawn.read().map(|w| w.len()).unwrap_or(0);
        if n > 0 {
            info!("admission: refusing {n} block(s) withdrawn by an operator rollback, and their descendants");
        }
        self
    }

    /// Why `block` is refused as withdrawn, if it is: it was withdrawn by an
    /// operator rollback, or a parent was. A block built on a withdrawn one is
    /// remembered too, so the whole removed branch is refused.
    fn withdrawn_reason(&self, block: &Block) -> Option<String> {
        let hash = block.header.block_hash;
        let parents = block.parents();
        {
            let set = self.withdrawn.read().unwrap_or_else(|e| e.into_inner());
            if set.is_empty() {
                return None;
            }
            if set.contains(&hash) {
                return Some(format!(
                    "block {hash} was withdrawn by an operator rollback"
                ));
            }
            if !parents.iter().any(|p| set.contains(p)) {
                return None;
            }
        }
        let mut set = self.withdrawn.write().unwrap_or_else(|e| e.into_inner());
        if set.len() < MAX_WITHDRAWN {
            set.insert(hash);
        }
        Some(format!(
            "block {hash} @ {} is built on a block withdrawn by an operator rollback",
            block.header.height
        ))
    }

    /// D4a: the height below which DAG pruning has deliberately dropped
    /// blocks from the DAG store (see [`crate::dag_prune::pruned_below`]). 0
    /// when pruning has never run, which keeps the pre-D4a behaviour (repair)
    /// as the fallback.
    async fn dag_pruned_below(&self) -> u64 {
        crate::dag_prune::pruned_below(&self.dag_store).await
    }

    /// Whether `hash` is present in BOTH stores.
    ///
    /// The gossip handler uses this to suppress relay/validation work for a
    /// block it already holds. It replaces a bare chain-store `has_block`,
    /// which is what let a half-admitted block masquerade as complete (R1).
    /// A partially-admitted block reports `false` here, so gossip hands it to
    /// [`Self::admit`] and the missing half gets written.
    pub async fn is_fully_admitted(&self, hash: &Hash) -> bool {
        self.storage.blocks.has_block(hash).unwrap_or(false) && self.dag_store.has_block(hash).await
    }

    /// Admit `block`, completing whichever steps are outstanding.
    ///
    /// Idempotent: calling this repeatedly on the same block drives it to
    /// fully-admitted and then reports [`AdmitOutcome::AlreadyAdmitted`],
    /// regardless of which subset of the underlying writes had already landed
    /// when a previous attempt was interrupted.
    pub async fn admit(&self, block: &Block) -> AdmitOutcome {
        let hash = block.header.block_hash;

        // Operator rollback: a withdrawn branch never re-enters, from any peer.
        if let Some(why) = self.withdrawn_reason(block) {
            debug!("admission: {why}");
            return AdmitOutcome::Rejected(why);
        }
        // Canonical checkpoint: the release names the only block at this
        // height, on every node (see `hardening::CANONICAL_CHECKPOINTS`).
        if let Some(why) = self.checkpoint_reason(block) {
            debug!("admission: {why}");
            return AdmitOutcome::Rejected(why);
        }

        // R1: presence in each store is established INDEPENDENTLY. A single
        // `has_block` on either store is exactly the bug this module exists
        // to remove, so the two reads are never collapsed into one check.
        let in_chain = match self.storage.blocks.has_block(&hash) {
            Ok(v) => v,
            Err(e) => {
                // A failed existence read must not be silently coerced to
                // `false` — that would re-run the writes on a healthy block.
                return AdmitOutcome::Rejected(format!("chain-store has_block failed: {e}"));
            }
        };
        let in_dag = self.dag_store.has_block(&hash).await;

        if in_chain && in_dag {
            return AdmitOutcome::AlreadyAdmitted;
        }

        // D4a (fed#305): chain store yes, DAG store no, and below the DAG
        // pruning point. That is not a half-written admission, it is DAG
        // pruning doing its job: `DagStore::prune` drops old blocks from the
        // DAG store (fork-choice working state) and leaves the chain store
        // (the archive) alone. The block is already fully part of this node,
        // so there is nothing to write and nothing to apply.
        //
        // Before this, a peer re-delivering old blocks made each one look
        // like a crash artefact: it was re-inserted into the DAG (re-growing
        // exactly what pruning bounds), logged as `REPAIRING` (~20k lines/min
        // on 2026-10-04/05, all `chain_store=true, dag_store=false`), and
        // reported `Admitted`, which the sync handler counts as progress.
        //
        // Node-local only: no consensus rule reads this path. The block's
        // validity was settled when it was first admitted, and anything below
        // the pruning point is far outside the reorg window (`dag_prune`
        // keeps >= 10x `MAX_REORG_DEPTH`).
        if in_chain && !in_dag {
            let pruned_below = self.dag_pruned_below().await;
            if block.header.height < pruned_below {
                let d = self.pruned_log.check();
                if d.suppressed_in_previous_window > 0 {
                    info!(
                        "admission: ignored {} more re-delivered block(s) below the DAG pruning \
                         point in the previous {}s",
                        d.suppressed_in_previous_window, LOG_WINDOW_SECS
                    );
                }
                if d.emit {
                    info!(
                        "admission: ignoring re-delivered block {} @ {} — below the DAG pruning \
                         point (height {}) and already in the chain store; not a partial \
                         admission (repeats are counted, not logged)",
                        hash, block.header.height, pruned_below
                    );
                }
                return AdmitOutcome::AlreadyAdmitted;
            }
        }

        // A partial admission is a crash artefact, not a normal event. Say so
        // loudly and name which half is missing — this is the log line whose
        // absence made the live wedge unreadable for several sessions. The
        // line is budgeted (D4a) so a storm cannot swamp journald.
        let completed_partial = in_chain != in_dag;
        if completed_partial {
            let d = self.repair_log.check();
            if d.suppressed_in_previous_window > 0 {
                warn!(
                    "admission: {} more partial admission(s) were repaired in the previous {}s \
                     (lines suppressed)",
                    d.suppressed_in_previous_window, LOG_WINDOW_SECS
                );
            }
            if d.emit {
                warn!(
                    "admission: REPAIRING partial admission of {} @ {} (chain_store={}, \
                     dag_store={}) — a previous attempt was interrupted between the two writes",
                    hash, block.header.height, in_chain, in_dag
                );
            }
        }

        // The consistency gate runs before ANY write, on every path. Sync is
        // an equally untrusted ingest as gossip (SECREM-01 CONS-1/2/3).
        if let Err(e) = self.ghostdag.validate_block_consistency(block).await {
            return match e {
                GhostDagError::MissingParent(missing_parent) => {
                    AdmitOutcome::Deferred { missing_parent }
                }
                other => AdmitOutcome::Rejected(format!("consistency: {other}")),
            };
        }

        // PBA-R2 body gate, before ANY write. From the activation height a
        // block's body must verify against its header here, on every ingest
        // path, so a relayed block with a rewritten body is never persisted
        // under the honest hash (PBA-L1b-002: that persisted copy used to wedge
        // the follower, because the honest copy was then `AlreadyAdmitted`).
        if let Err(why) = verify_block_body(self.ghostdag.pba_hardening(), block) {
            return AdmitOutcome::Rejected(why);
        }

        // Sidecar fields (`block_sidecars`), at every height. The stored copy
        // must be the one the hash commits to: a block whose hash does not
        // recompute is never written, and below the activation height, where
        // the hash does not cover the sidecars, they are reset before storage
        // so every copy of a block is stored identically.
        // Genesis (height 0) is built locally and never re-judged.
        let stripped;
        let block: &Block = match sidecar_ingest(self.ghostdag.pba_hardening(), block) {
            Ok(None) => block,
            Ok(Some(b)) => {
                stripped = b;
                &stripped
            }
            Err(why) => return AdmitOutcome::Rejected(why),
        };

        // ---- DAG side ----
        if !in_dag {
            match self.dag_store.store_block(block.clone()).await {
                Ok(()) => {}
                // R2: BlockExists is not a failure and not a stop. It means
                // step 1 is already done, which is exactly the state a crash
                // between the writes leaves behind. Fall through.
                Err(DagStoreError::BlockExists(_)) => {
                    debug!("admission: {} already in DAG store, continuing", hash);
                }
                Err(e) => return AdmitOutcome::Rejected(format!("dag store_block: {e}")),
            }

            if let Err(e) = self.ghostdag.add_block(block).await {
                // Deliberate divergence from the pre-D2 handlers, which nested
                // `put_block` inside `add_block`'s Ok arm and therefore turned
                // any add_block error into a permanent chain-store hole.
                //
                // `add_block` re-runs the consistency gate we just passed, so
                // a failure here is an internal blue-set error, not a verdict
                // on the block. `relations` feeds fork choice only; leaving
                // the two STORES divergent is strictly worse than leaving
                // `relations` incomplete, and the next delivery retries it.
                warn!(
                    "admission: ghostdag.add_block({}) failed after the consistency gate \
                     passed: {} — continuing to the chain write to keep the stores \
                     consistent; fork choice will re-register on a later delivery",
                    hash, e
                );
            }
        }

        // ---- chain side ----
        if !in_chain {
            // R3: never `let _ =`. A discarded error here is indistinguishable
            // from a crash and produces the identical permanent hole.
            if let Err(e) = self.storage.blocks.put_block(block) {
                return AdmitOutcome::Rejected(format!("chain put_block: {e}"));
            }
        }

        // ---- execute-on-receive: handed to the drain task ----
        // Admission never executes. It runs on the P2P message loop, and
        // execution there (once per admitted block, once per block of a
        // 32-block `Blocks` answer, each waiting for the state-advance lock the
        // producer and the drain hold while they execute) held that loop for
        // the whole apply: at ~1.2 s per block a handler outlived the 60 s
        // stall watchdog, NewBlock was shed and the node killed itself (r1007
        // devnet, cand-236247b6, 2026-11-08). The drain task applies the
        // stored block, and a repaired partial admission's suffix, in one pass
        // toward fork choice's head (`CanonicalApplicator::drive_drain`).
        if let Some(app) = &self.applicator {
            app.request_drain();
        }

        AdmitOutcome::Admitted { completed_partial }
    }

    /// Admit a batch of synced blocks to a fixpoint: a block deferred only
    /// because its parent is later in the same batch is retried once the parent
    /// is in, until a pass admits nothing. `on_admitted` runs for each newly
    /// admitted block with its `completed_partial` flag.
    ///
    /// This is the `Blocks` handler's loop, shared with the sync tests so they
    /// exercise the code the node runs. Blocks still deferred at the end are
    /// returned for the caller's bounded orphan buffer.
    pub async fn admit_to_fixpoint(
        &self,
        mut pending: Vec<Block>,
        mut on_admitted: impl FnMut(&Block, bool),
    ) -> FixpointOutcome {
        let mut out = FixpointOutcome::default();
        loop {
            let mut progressed = false;
            let mut deferred: Vec<Block> = Vec::new();
            // The last pass's record is the one that describes `out.deferred`.
            out.waiting_on.clear();
            for block in std::mem::take(&mut pending) {
                match self.admit(&block).await {
                    AdmitOutcome::Admitted { completed_partial } => {
                        progressed = true;
                        // #153: only this arm is NEW. `AlreadyAdmitted` is a
                        // block we already had, which is exactly what a peer at
                        // our own height serves back forever.
                        out.newly_admitted = out.newly_admitted.saturating_add(1);
                        let h = block.header.height;
                        if out.highest_admitted.is_none_or(|(_, best)| h > best) {
                            out.highest_admitted = Some((block.header.block_hash, h));
                        }
                        on_admitted(&block, completed_partial);
                    }
                    // Fully present already: no progress, not an orphan.
                    AdmitOutcome::AlreadyAdmitted => {}
                    // Parent not admitted yet: DEFER, never drop.
                    AdmitOutcome::Deferred { missing_parent } => {
                        out.waiting_on.insert(
                            block.header.block_hash,
                            (block.header.height, missing_parent),
                        );
                        debug!(
                            "Deferred synced block {} @ {}: missing parent {}",
                            hex::encode(&block.header.block_hash.as_bytes()[..8]),
                            block.header.height,
                            hex::encode(&missing_parent.as_bytes()[..8])
                        );
                        deferred.push(block);
                    }
                    AdmitOutcome::Rejected(why) => {
                        warn!(
                            "Rejected inconsistent synced block {} @ {}: {}",
                            hex::encode(&block.header.block_hash.as_bytes()[..8]),
                            block.header.height,
                            why
                        );
                    }
                }
            }
            pending = deferred;
            if !progressed {
                break;
            }
        }
        out.deferred = pending;
        out
    }

    /// PIL-42: make genesis the DAG's height-0 root if it is only in the chain
    /// store.
    ///
    /// `genesis.rs` writes genesis to the chain store directly, before any
    /// handler exists, and originally never wrote it to the DAG store — so on a
    /// fresh chain the producer sealed block 1 against a zero selected-parent
    /// and orphaned genesis, which halted testnet-beta at height 231788. That
    /// was the FIRST instance of the chain/DAG divergence class this module
    /// exists to eliminate; it lives here now so all four instances (PIL-42,
    /// PIL-13's sibling, the boot-3 wedge, and its mirror) are handled by one
    /// piece of code with one set of rules.
    ///
    /// Idempotent: a no-op once the DAG has any tip. Genesis sits at height 0,
    /// i.e. below every possible applied tip, so [`Self::reconcile`]'s bounded
    /// range cannot reach it — it needs its own call.
    pub async fn seed_genesis(&self) {
        if !self.dag_store.get_tips().await.is_empty() {
            return;
        }
        let genesis = match self.storage.blocks.get_block_by_height(0) {
            Ok(Some(hash)) => match self.storage.blocks.get_block(&hash) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    warn!("seed_genesis: genesis hash indexed but block missing; DAG not seeded");
                    return;
                }
                Err(e) => {
                    warn!("seed_genesis: failed to read the genesis block: {e}");
                    return;
                }
            },
            // Pre-genesis boot — nothing to seed yet.
            Ok(None) => return,
            Err(e) => {
                warn!("seed_genesis: failed to query the genesis height: {e}");
                return;
            }
        };
        match self.dag_store.store_block(genesis).await {
            Ok(()) => info!(
                "seed_genesis: seeded genesis as the DAG height-0 root (block 1 will link to it)"
            ),
            // R2: already present is success, not a reason to stop.
            Err(DagStoreError::BlockExists(_)) => {
                debug!("seed_genesis: genesis already in the DAG store")
            }
            Err(e) => warn!("seed_genesis: failed to seed genesis into the DAG store: {e}"),
        }
    }

    /// Repair partial admissions already on disk, then let the caller drain.
    ///
    /// D2.3 makes a partial admission self-healing *for blocks that are
    /// re-delivered*. This closes the remaining case: a node that already
    /// holds a hole from a pre-D2 binary (every node in the current fleet),
    /// where nothing guarantees the missing block is offered again.
    ///
    /// Scope is `(applied_tip, latest_height]` — the only range where a hole
    /// can block progress. A hole strictly below the applied tip cannot stall
    /// the drain (that block was already executed), so a full-history scan
    /// would cost O(chain) at every boot to fix nothing.
    pub async fn reconcile(&self) -> ReconcileReport {
        let mut report = ReconcileReport::default();

        let applied_height = self
            .storage
            .blocks
            .get_applied_tip()
            .ok()
            .flatten()
            .map(|(_, h)| h)
            .unwrap_or(0);
        let latest = self.storage.blocks.get_latest_height().unwrap_or(0);
        if latest <= applied_height {
            return report;
        }

        for height in applied_height.saturating_add(1)..=latest {
            let in_chain = self
                .storage
                .blocks
                .get_block_by_height(height)
                .ok()
                .flatten()
                .is_some();
            if in_chain {
                continue;
            }

            // Chain store has no block at this height. If the DAG store does,
            // this is a crash-interrupted admission — finish the chain write.
            let candidates = self.dag_store.get_blocks_at_height(height).await;
            match candidates.len() {
                0 => report.gaps.push(height),
                _ => {
                    // With >1 the height is contested; admit them all and let
                    // fork choice pick. Each is individually consistent or it
                    // would not be in the DAG store.
                    let mut wrote = false;
                    for block in candidates {
                        match self.storage.blocks.put_block(&block) {
                            Ok(()) => {
                                info!(
                                    "reconcile: completed the interrupted chain write for {} @ {}",
                                    block.header.block_hash, height
                                );
                                wrote = true;
                            }
                            Err(e) => warn!(
                                "reconcile: failed to complete chain write for {} @ {}: {}",
                                block.header.block_hash, height, e
                            ),
                        }
                    }
                    if wrote {
                        report.chain_writes_completed.push(height);
                    } else {
                        report.gaps.push(height);
                    }
                }
            }
        }

        // Mirror direction: present in the chain store, absent from the DAG.
        // Left inadmissible, every descendant fails the consistency gate.
        for height in applied_height.saturating_add(1)..=latest {
            let Some(hash) = self
                .storage
                .blocks
                .get_block_by_height(height)
                .ok()
                .flatten()
            else {
                continue;
            };
            if self.dag_store.has_block(&hash).await {
                continue;
            }
            let Some(block) = self.storage.blocks.get_block(&hash).ok().flatten() else {
                continue;
            };
            match self.dag_store.store_block(block.clone()).await {
                Ok(()) | Err(DagStoreError::BlockExists(_)) => {
                    if let Err(e) = self.ghostdag.add_block(&block).await {
                        debug!("reconcile: add_block({hash}) @ {height}: {e}");
                    }
                    info!("reconcile: admitted chain-only block {hash} @ {height} into the DAG");
                    report.dag_writes_completed.push(height);
                }
                Err(e) => warn!("reconcile: could not admit {hash} @ {height} into the DAG: {e}"),
            }
        }

        if report.repaired_anything() {
            warn!(
                "reconcile: repaired {} interrupted chain write(s) and {} missing DAG \
                 admission(s) above applied height {} (latest {}) — this node was \
                 previously wedged; the periodic drain will now advance",
                report.chain_writes_completed.len(),
                report.dag_writes_completed.len(),
                applied_height,
                latest
            );
        } else {
            debug!(
                "reconcile: no partial admissions above applied height {} (latest {})",
                applied_height, latest
            );
        }
        report
    }
}

/// CHAIN-B-A005: hard cap on the count of buffered orphan (deferred) blocks.
pub const MAX_ORPHAN_BLOCKS: usize = 20_000;

/// CHAIN-B-A005: hard cap on the SERIALIZED bytes of the orphan buffer. The
/// pre-fix code bounded only by count (20_000 × up to ~1 MiB ≈ 20 GB of heap).
pub const MAX_ORPHAN_BYTES: usize = 64 * 1024 * 1024; // 64 MiB

/// CHAIN-B-A005: de-duplicate and bound the orphan (deferred-block) buffer.
///
/// Pre-fix the buffer was de-duplicated with `sort_by_key(height)` +
/// `dedup_by_key(hash)`, which only collapses *adjacent* equal hashes — an
/// attacker defeats it by interleaving two copies of a block around a sibling
/// at the same height, so both survive. And it was bounded only by COUNT, so
/// 20_000 near-1-MiB blocks could retain ~20 GB.
///
/// This helper de-duplicates by a `HashSet<Hash>` (interleaving-proof) and
/// bounds by BOTH count and serialized bytes, keeping the lowest-height blocks
/// first (those are the ones whose parents are most likely to arrive next and
/// unblock them).
pub fn bound_orphan_buffer(blocks: Vec<Block>) -> Vec<Block> {
    let mut seen: HashSet<Hash> = HashSet::with_capacity(blocks.len());
    let mut deduped: Vec<Block> = Vec::with_capacity(blocks.len());
    for b in blocks {
        if seen.insert(b.header.block_hash) {
            deduped.push(b);
        }
    }

    // Lowest-height first.
    deduped.sort_by_key(|b| b.header.height);

    let mut total_bytes: usize = 0;
    let mut out: Vec<Block> = Vec::with_capacity(deduped.len().min(MAX_ORPHAN_BLOCKS));
    for b in deduped {
        if out.len() >= MAX_ORPHAN_BLOCKS {
            break;
        }
        let sz = bincode::serialized_size(&b).unwrap_or(u64::MAX) as usize;
        if total_bytes.saturating_add(sz) > MAX_ORPHAN_BYTES {
            break;
        }
        total_bytes = total_bytes.saturating_add(sz);
        out.push(b);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use citrate_consensus::types::{BlockBuilder, GhostDagParams, VrfProof};
    use citrate_storage::pruning::PruningConfig;

    const CB: [u8; 20] = [0x33; 20];

    /// A v2 block with an explicit blue score (and the canonical derived work),
    /// so it satisfies `validate_block_consistency`'s score/work band.
    /// TOK1B bootstrap-only EOA rule at block-body admission: a block that
    /// carries a refused transaction is invalid (not skipped later), whatever
    /// the PBA activation; every other genesis is unchanged.
    #[test]
    fn tok1b_eoa_rule_refuses_the_block_body() {
        use citrate_consensus::tok1b_eoa::{EoaPolicy, SystemTable};
        use citrate_consensus::types::{PublicKey, Transaction};
        let factory = [0xfa; 20];
        let on = EoaPolicy::Tok1b(Some(SystemTable {
            pq_account_factory: factory,
            entry_point: [0xe4; 20],
        }));
        let tx_to = |addr: [u8; 20], value: u128| {
            let mut k = [0u8; 32];
            k[..20].copy_from_slice(&addr);
            Transaction {
                to: Some(PublicKey::new(k)),
                value,
                ..Default::default()
            }
        };
        let mut block = mk(5, Hash::default(), 5, [5; 32]);
        block.transactions = vec![tx_to(factory, 0)];
        assert_eq!(eoa_rule_body(&block, on), Ok(()));
        block.transactions.push(tx_to([0x22; 20], 0));
        let err = eoa_rule_body(&block, on).expect_err("a disallowed target refuses the block");
        assert!(
            err.contains("tx #1") && err.contains("bootstrap-only EOA"),
            "{err}"
        );
        assert_eq!(eoa_rule_body(&block, EoaPolicy::Off), Ok(()));
        block.transactions = vec![tx_to(factory, 3)];
        assert!(
            eoa_rule_body(&block, on).is_err(),
            "value refuses the block"
        );
        assert!(
            eoa_rule_body(&block, EoaPolicy::Tok1b(None)).is_err(),
            "no system table: no transaction"
        );
        // Genesis carries no transactions from the network and is exempt.
        let mut genesis = mk(0, Hash::default(), 0, [0; 32]);
        genesis.transactions = vec![tx_to([0x22; 20], 9)];
        assert_eq!(eoa_rule_body(&genesis, on), Ok(()));
    }

    /// TOK1B E-4/E-5 at block-body admission: a block carrying a paying EOA
    /// transaction, or a direct factory call above nonce 0, is invalid.
    #[test]
    fn tok1b_eoa_fee_and_first_factory_call_refuse_the_block_body() {
        use citrate_consensus::tok1b_eoa::{EoaPolicy, SystemTable};
        use citrate_consensus::types::{PublicKey, Transaction};
        let factory = [0xfa; 20];
        let entry = [0xe4; 20];
        let on = EoaPolicy::Tok1b(Some(SystemTable {
            pq_account_factory: factory,
            entry_point: entry,
        }));
        let tx_to = |addr: [u8; 20], nonce: u64, price: u64| {
            let mut k = [0u8; 32];
            k[..20].copy_from_slice(&addr);
            Transaction {
                to: Some(PublicKey::new(k)),
                nonce,
                gas_price: price,
                ..Default::default()
            }
        };
        let mut block = mk(5, Hash::default(), 5, [5; 32]);
        block.transactions = vec![tx_to(factory, 0, 0), tx_to(entry, 9, 0)];
        assert_eq!(eoa_rule_body(&block, on), Ok(()));
        block.transactions = vec![tx_to(entry, 9, 1)];
        let err = eoa_rule_body(&block, on).expect_err("a paying EOA tx refuses the block");
        assert!(err.contains("fee"), "{err}");
        block.transactions = vec![tx_to(factory, 1, 0)];
        let err = eoa_rule_body(&block, on).expect_err("a late factory call refuses the block");
        assert!(err.contains("first transaction"), "{err}");
        assert_eq!(eoa_rule_body(&block, EoaPolicy::Off), Ok(()));
    }

    fn mk(height: u64, parent: Hash, blue_score: u64, vrf: [u8; 32]) -> Block {
        let mut b = BlockBuilder::new()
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
            .state_root(Hash::default())
            .blue_score(blue_score)
            .blue_work(citrate_consensus::types::blue_work_for_score(blue_score))
            .build_unhashed();
        // r1007 G10: a proposer of its own (from its content), so honest siblings
        // in one slot are not equivocation.
        b.header.proposer_pubkey =
            citrate_consensus::types::PublicKey::new(*b.compute_hash().as_bytes());
        b.header.block_hash = b.compute_hash();
        b
    }

    /// Admission with no applicator (v1 / storage-only), which is all these
    /// tests need — the applier is exercised in `canonical_apply`.
    fn harness() -> (
        BlockAdmission,
        Arc<StorageManager>,
        Arc<DagStore>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
        let adm = BlockAdmission::new(storage.clone(), dag.clone(), ghostdag, None);
        (adm, storage, dag, dir)
    }

    /// Root of the test chain: the height-0 genesis (parentless, no merge
    /// parents), so `is_configured_genesis()` holds and it is admitted. (SECREM-A001
    /// RC-8: was height 1 — a shape-only pseudo-genesis — before genesis became an
    /// identity bound to height 0.)
    fn root() -> Block {
        mk(0, Hash::default(), 0, [0x5A; 32])
    }

    fn fully_admitted(storage: &StorageManager, dag_has: bool, b: &Block) -> bool {
        storage.blocks.has_block(&b.header.block_hash).unwrap() && dag_has
    }

    /// Admission with the node's applicator wired (execute-on-receive).
    fn harness_with_applicator() -> (
        BlockAdmission,
        Arc<CanonicalApplicator>,
        Arc<StorageManager>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
        let exec = Arc::new(citrate_execution::Executor::new(Arc::new(
            citrate_execution::StateDB::new(),
        )));
        let app = Arc::new(
            CanonicalApplicator::new(exec, storage.clone()).with_fork_choice(ghostdag.clone()),
        );
        let adm = BlockAdmission::new(storage.clone(), dag, ghostdag, Some(app.clone()));
        (adm, app, storage, dir)
    }

    /// RED (r1007 devnet, cand-236247b6 K1/R3/P1/P2, 2026-11-08): block
    /// execution ran inside admission, i.e. on the single P2P message loop,
    /// once per admitted block (and once per block of a 32-block `Blocks`
    /// answer), waiting for the state-advance lock the producer and the
    /// periodic drain hold while THEY execute. At an apply cost of ~1.2 s per
    /// block one handler ran past the 60 s stall watchdog: NewBlock was shed
    /// (`inbound queue full`, 18-183 per run) and the node killed itself
    /// (`STALLED`, up to 25 per run), then could not reseal or catch up.
    ///
    /// Admission stores; it must never wait for, or do, execution. The drain
    /// task applies (it is woken, so nothing waits for its 1 s tick).
    #[tokio::test]
    async fn admit_never_waits_for_the_state_advance_lock() {
        let (adm, app, storage, _d) = harness_with_applicator();
        let g = root();
        adm.admit(&g).await;
        let b1 = mk(1, g.header.block_hash, 1, [0x61; 32]);

        // The producer (or the drain) is executing a block: it holds the lock.
        let lock = app.advance_lock();
        let held = lock.lock().await;
        let out = tokio::time::timeout(std::time::Duration::from_secs(2), adm.admit(&b1)).await;
        assert_eq!(
            out.expect(
                "admission waited on the state-advance lock: execution runs on the P2P \
                 message loop, so one slow apply stalls every inbound message"
            ),
            AdmitOutcome::Admitted {
                completed_partial: false
            }
        );
        assert!(
            storage.blocks.has_block(&b1.header.block_hash).unwrap(),
            "the block is stored for the drain to apply"
        );
        tokio::time::timeout(
            std::time::Duration::from_millis(200),
            app.drain_wake().notified(),
        )
        .await
        .expect("admission wakes the drain task, which applies the block");
        drop(held);
    }

    #[tokio::test]
    async fn admits_a_fresh_block_into_both_stores() {
        let (adm, storage, dag, _d) = harness();
        let g = root();
        assert_eq!(
            adm.admit(&g).await,
            AdmitOutcome::Admitted {
                completed_partial: false
            }
        );
        assert!(fully_admitted(
            &storage,
            dag.has_block(&g.header.block_hash).await,
            &g
        ));
        // Idempotent: a second delivery is a no-op, not a second write.
        assert_eq!(adm.admit(&g).await, AdmitOutcome::AlreadyAdmitted);
    }

    /// THE LIVE WEDGE (planset §1.2/§1.3, quadrant Q3). `citrate-boot-3` was
    /// OOM-killed between the DAG write and the chain write at height 10944.
    ///
    /// Pre-D2 this was permanent: re-delivery hit `store_block` ->
    /// `Err(BlockExists)` -> `=> {}`, so `put_block` never ran. Admission must
    /// instead recognise the partial state and complete the chain write.
    #[tokio::test]
    async fn admit_completes_a_chain_write_interrupted_after_the_dag_write() {
        let (adm, storage, dag, _d) = harness();
        let g = root();
        adm.admit(&g).await;
        let b2 = mk(1, g.header.block_hash, 1, [0x5A; 32]);

        // Manufacture the exact post-crash state: DAG write committed, process
        // killed before the chain write.
        dag.store_block(b2.clone()).await.expect("dag write");
        assert!(dag.has_block(&b2.header.block_hash).await);
        assert!(
            !storage.blocks.has_block(&b2.header.block_hash).unwrap(),
            "chain store must have the hole"
        );

        // The trap that made this permanent: the DAG write is not retryable.
        assert!(
            matches!(
                dag.store_block(b2.clone()).await,
                Err(DagStoreError::BlockExists(_))
            ),
            "re-storing reports BlockExists — treating that as a no-op strands the chain write"
        );

        // Admission repairs it and says so.
        assert_eq!(
            adm.admit(&b2).await,
            AdmitOutcome::Admitted {
                completed_partial: true
            }
        );
        assert!(storage.blocks.has_block(&b2.header.block_hash).unwrap());

        // And the repair is what unblocks the drain: `drain_forward` walks the
        // CHAIN store's parent->children index, so the link must now exist.
        assert!(
            storage
                .blocks
                .get_children(&g.header.block_hash)
                .unwrap()
                .contains(&b2.header.block_hash),
            "the chain-store child link is what lets the applied tip advance"
        );
    }

    /// Mirror direction (quadrant Q1): the chain write landed and the process
    /// died before the DAG write. Equally permanent pre-D2, because both
    /// handlers skipped on a chain-store hit without consulting the DAG.
    #[tokio::test]
    async fn admit_completes_a_dag_write_interrupted_after_the_chain_write() {
        let (adm, storage, dag, _d) = harness();
        let g = root();
        adm.admit(&g).await;
        let b2 = mk(1, g.header.block_hash, 1, [0x5A; 32]);

        storage.blocks.put_block(&b2).expect("chain write");
        assert!(!dag.has_block(&b2.header.block_hash).await);

        assert_eq!(
            adm.admit(&b2).await,
            AdmitOutcome::Admitted {
                completed_partial: true
            }
        );
        assert!(dag.has_block(&b2.header.block_hash).await);

        // Which is what makes descendants admissible again.
        let b3 = mk(2, b2.header.block_hash, 2, [0x5A; 32]);
        assert_eq!(
            adm.admit(&b3).await,
            AdmitOutcome::Admitted {
                completed_partial: false
            }
        );
    }

    /// Admit a linear chain root..=top and return it (index = height).
    async fn linear_chain(adm: &BlockAdmission, top: u64) -> Vec<Block> {
        let mut chain = vec![root()];
        adm.admit(&chain[0]).await;
        for h in 1..=top {
            let b = mk(h, chain[(h - 1) as usize].header.block_hash, h, [0x5A; 32]);
            assert_eq!(
                adm.admit(&b).await,
                AdmitOutcome::Admitted {
                    completed_partial: false
                }
            );
            chain.push(b);
        }
        chain
    }

    /// D4a (fed#305): a block DAG pruning dropped is still in the chain
    /// store. Re-delivering it is not a partial admission: it must not be
    /// re-inserted into the DAG store, and must not report `Admitted` (the
    /// sync handler counts that as progress).
    #[tokio::test]
    async fn redelivered_block_below_the_pruning_point_is_not_repaired() {
        let (adm, storage, dag, _d) = harness();
        let chain = linear_chain(&adm, 5).await;

        dag.update_pruning_point(chain[3].header.block_hash)
            .await
            .expect("pruning point");
        assert!(dag.prune().await.expect("prune") > 0);
        let old = &chain[1];
        assert!(
            !dag.has_block(&old.header.block_hash).await,
            "pruned from the DAG"
        );
        assert!(
            storage.blocks.has_block(&old.header.block_hash).unwrap(),
            "kept in the archive"
        );
        assert_eq!(adm.dag_pruned_below().await, 3);

        for _ in 0..3 {
            assert_eq!(adm.admit(old).await, AdmitOutcome::AlreadyAdmitted);
        }
        assert!(
            !dag.has_block(&old.header.block_hash).await,
            "re-delivery must not re-grow the pruned DAG"
        );
        // The pruning point itself is retained, so it is simply fully admitted.
        assert_eq!(adm.admit(&chain[3]).await, AdmitOutcome::AlreadyAdmitted);
    }

    /// D4a: with pruning active, a genuine half-written admission ABOVE the
    /// pruning point is still repaired, exactly as before.
    #[tokio::test]
    async fn partial_admission_above_the_pruning_point_is_still_repaired() {
        let (adm, storage, dag, _d) = harness();
        let chain = linear_chain(&adm, 5).await;
        dag.update_pruning_point(chain[3].header.block_hash)
            .await
            .expect("pruning point");
        dag.prune().await.expect("prune");

        // Chain write landed, process died before the DAG write.
        let b6 = mk(6, chain[5].header.block_hash, 6, [0x5A; 32]);
        storage.blocks.put_block(&b6).expect("chain write");
        assert_eq!(
            adm.admit(&b6).await,
            AdmitOutcome::Admitted {
                completed_partial: true
            }
        );
        assert!(dag.has_block(&b6.header.block_hash).await);
    }

    /// D4a: without any pruning the old repair path is unchanged (pruning
    /// point unset => floor 0).
    #[tokio::test]
    async fn no_pruning_point_means_no_pruned_floor() {
        let (adm, _storage, _dag, _d) = harness();
        linear_chain(&adm, 2).await;
        assert_eq!(adm.dag_pruned_below().await, 0);
    }

    /// D4a: the log budget emits the first N per window, counts the rest,
    /// and reports the count once when the next window starts.
    #[test]
    fn log_budget_aggregates_a_storm() {
        let b = LogBudget::new(3, 60);
        let mut emitted = 0;
        for _ in 0..20_000 {
            let d = b.check_at(10);
            assert_eq!(d.suppressed_in_previous_window, 0);
            if d.emit {
                emitted += 1;
            }
        }
        assert_eq!(emitted, 3, "only the budget is logged inside one window");

        let d = b.check_at(61);
        assert!(d.emit, "a new window starts a new budget");
        assert_eq!(d.suppressed_in_previous_window, 19_997);

        // Reported once, not again.
        let d = b.check_at(62);
        assert_eq!(d.suppressed_in_previous_window, 0);

        // A quiet window reports nothing.
        let d = b.check_at(600);
        assert!(d.emit);
        assert_eq!(d.suppressed_in_previous_window, 0);
    }

    #[test]
    fn log_budget_zero_window_is_clamped() {
        let b = LogBudget::new(1, 0);
        assert!(b.check_at(5).emit);
        assert!(!b.check_at(5).emit);
        assert_eq!(b.check_at(6).suppressed_in_previous_window, 1);
    }

    /// MUTATION / FAULT-POINT ENUMERATION (planset §3.2). The live bug is
    /// "crash at step k of admission", so every step boundary is enumerated —
    /// not sampled — and each must converge to fully-admitted.
    #[tokio::test]
    async fn every_admission_crash_point_converges() {
        #[derive(Debug, Clone, Copy)]
        enum FaultPoint {
            BeforeAnyWrite,
            AfterDagWrite,
            AfterChainWrite,
            AfterBothWrites,
        }

        for fp in [
            FaultPoint::BeforeAnyWrite,
            FaultPoint::AfterDagWrite,
            FaultPoint::AfterChainWrite,
            FaultPoint::AfterBothWrites,
        ] {
            let (adm, storage, dag, _d) = harness();
            let g = root();
            adm.admit(&g).await;
            let b2 = mk(1, g.header.block_hash, 1, [0x5A; 32]);
            let h = b2.header.block_hash;

            // Replay the writes that had landed before the kill.
            match fp {
                FaultPoint::BeforeAnyWrite => {}
                FaultPoint::AfterDagWrite => {
                    dag.store_block(b2.clone()).await.expect("dag");
                }
                FaultPoint::AfterChainWrite => {
                    storage.blocks.put_block(&b2).expect("chain");
                }
                FaultPoint::AfterBothWrites => {
                    dag.store_block(b2.clone()).await.expect("dag");
                    storage.blocks.put_block(&b2).expect("chain");
                }
            }

            // One delivery after restart must converge from ANY fault point.
            let out = adm.admit(&b2).await;
            assert!(
                matches!(
                    out,
                    AdmitOutcome::Admitted { .. } | AdmitOutcome::AlreadyAdmitted
                ),
                "fault point {fp:?}: unexpected {out:?}"
            );
            assert!(
                storage.blocks.has_block(&h).unwrap() && dag.has_block(&h).await,
                "fault point {fp:?}: did not converge to fully admitted"
            );
            // Convergence must also be stable, not oscillating.
            assert_eq!(
                adm.admit(&b2).await,
                AdmitOutcome::AlreadyAdmitted,
                "fault point {fp:?}: not stable on re-delivery"
            );
            // And the child link must be intact exactly once, so the drain
            // sees a unique linear extension.
            let children = storage.blocks.get_children(&g.header.block_hash).unwrap();
            assert_eq!(
                children.iter().filter(|c| **c == h).count(),
                1,
                "fault point {fp:?}: duplicate child link"
            );
        }
    }

    #[tokio::test]
    async fn defers_and_names_the_missing_parent() {
        let (adm, storage, dag, _d) = harness();
        let g = root();
        // b3's parent b2 is never admitted.
        let b2 = mk(1, g.header.block_hash, 1, [0x5A; 32]);
        let b3 = mk(2, b2.header.block_hash, 2, [0x5A; 32]);
        adm.admit(&g).await;

        assert_eq!(
            adm.admit(&b3).await,
            AdmitOutcome::Deferred {
                missing_parent: b2.header.block_hash
            },
            "the missing parent must be NAMED — the pre-D2 handler discarded it"
        );
        // Nothing was written on the deferred path.
        assert!(!storage.blocks.has_block(&b3.header.block_hash).unwrap());
        assert!(!dag.has_block(&b3.header.block_hash).await);
    }

    /// The startup reconciler (D2.4): a node carrying a pre-D2 hole has no
    /// guarantee the missing block is ever offered again, so boot must repair
    /// it. This models `citrate-boot-3` exactly: applied tip at the block
    /// below the hole, chain store missing one height, DAG store holding it,
    /// and higher blocks stored above the hole.
    #[tokio::test]
    async fn reconcile_repairs_the_boot3_hole_and_reports_it() {
        let (adm, storage, dag, _d) = harness();
        let g = root();
        adm.admit(&g).await;

        let b2 = mk(1, g.header.block_hash, 1, [0x5A; 32]);
        let b3 = mk(2, b2.header.block_hash, 2, [0x5A; 32]);

        // The hole: b2 in the DAG only (the interrupted admission).
        dag.store_block(b2.clone()).await.expect("dag");
        // b3 admitted normally, so it sits ABOVE the hole (stored height
        // climbs past a frozen applied tip — the live signature).
        adm.admit(&b3).await;
        storage
            .blocks
            .put_applied_tip(&g.header.block_hash, 0)
            .expect("applied tip");

        assert!(!storage.blocks.has_block(&b2.header.block_hash).unwrap());

        let report = adm.reconcile().await;
        assert!(report.repaired_anything());
        assert_eq!(
            report.chain_writes_completed,
            vec![1],
            "height 1 was the hole"
        );
        assert!(storage.blocks.has_block(&b2.header.block_hash).unwrap());
        // The chain is now contiguous, so a drain can cross the old hole.
        assert!(storage
            .blocks
            .get_children(&g.header.block_hash)
            .unwrap()
            .contains(&b2.header.block_hash));
        assert!(storage
            .blocks
            .get_children(&b2.header.block_hash)
            .unwrap()
            .contains(&b3.header.block_hash));
    }

    #[tokio::test]
    async fn reconcile_is_a_noop_on_a_healthy_node() {
        let (adm, storage, _dag, _d) = harness();
        let g = root();
        adm.admit(&g).await;
        let b2 = mk(1, g.header.block_hash, 1, [0x5A; 32]);
        adm.admit(&b2).await;
        storage
            .blocks
            .put_applied_tip(&b2.header.block_hash, 1)
            .expect("applied tip");

        let report = adm.reconcile().await;
        assert!(!report.repaired_anything());
        assert!(report.gaps.is_empty());
    }

    /// A chain-only block above the applied tip makes every descendant
    /// inadmissible; reconcile must admit it into the DAG (mirror direction).
    #[tokio::test]
    async fn reconcile_admits_chain_only_blocks_into_the_dag() {
        let (adm, storage, dag, _d) = harness();
        let g = root();
        adm.admit(&g).await;
        let b2 = mk(1, g.header.block_hash, 1, [0x5A; 32]);

        storage.blocks.put_block(&b2).expect("chain only");
        storage
            .blocks
            .put_applied_tip(&g.header.block_hash, 0)
            .expect("applied tip");
        assert!(!dag.has_block(&b2.header.block_hash).await);

        let report = adm.reconcile().await;
        assert_eq!(report.dag_writes_completed, vec![1]);
        assert!(dag.has_block(&b2.header.block_hash).await);
    }

    /// CHAIN-B-A005 tripwire: the orphan buffer must de-duplicate by HASH even
    /// when duplicate copies are interleaved around a same-height sibling. The
    /// pre-fix `sort_by_key(height) + dedup_by_key(hash)` only collapses
    /// *adjacent* equal hashes, so two copies of a block separated by a sibling
    /// at the same height both survived — an attacker defeats the dedup by
    /// interleaving. RED with the adjacency dedup; GREEN with the HashSet dedup.
    #[test]
    fn orphan_buffer_dedups_by_hash_despite_interleaving() {
        let a = mk(5, Hash::new([1; 32]), 5, [0xA1; 32]);
        let b = mk(5, Hash::new([2; 32]), 5, [0xB2; 32]); // same height, different hash
        assert_ne!(a.header.block_hash, b.header.block_hash);

        // Interleave: A, B, A  — all height 5. A height sort leaves them in
        // stable order [A, B, A], so adjacency dedup keeps both A's.
        let input = vec![a.clone(), b.clone(), a.clone()];
        let out = bound_orphan_buffer(input);

        assert_eq!(out.len(), 2, "interleaved duplicate must be collapsed");
        let mut hashes: Vec<_> = out.iter().map(|x| x.header.block_hash).collect();
        hashes.sort();
        let mut want = vec![a.header.block_hash, b.header.block_hash];
        want.sort();
        assert_eq!(hashes, want);
    }

    /// CHAIN-B-A005 tripwire: the orphan buffer is bounded by COUNT (and by
    /// bytes — asserted via the count cap being ≤ MAX_ORPHAN_BLOCKS). Pre-fix
    /// only a by-count truncate existed and the byte size was unbounded.
    #[test]
    fn orphan_buffer_is_count_bounded() {
        // A handful over the cap; lowest-height-first retention.
        let over = 8usize;
        let mut input = Vec::with_capacity(MAX_ORPHAN_BLOCKS + over);
        for i in 0..(MAX_ORPHAN_BLOCKS + over) as u64 {
            let mut vrf = [0u8; 32];
            vrf[..8].copy_from_slice(&i.to_le_bytes());
            // distinct parent per block → distinct hash
            let mut parent = [0u8; 32];
            parent[..8].copy_from_slice(&i.to_le_bytes());
            input.push(mk(i + 1, Hash::new(parent), i, vrf));
        }
        let out = bound_orphan_buffer(input);
        assert!(
            out.len() <= MAX_ORPHAN_BLOCKS,
            "orphan buffer must be count-bounded; got {}",
            out.len()
        );
        // Serialized footprint must be within the byte cap.
        let bytes: usize = out
            .iter()
            .map(|b| bincode::serialized_size(b).unwrap_or(u64::MAX) as usize)
            .sum();
        assert!(
            bytes <= MAX_ORPHAN_BYTES,
            "orphan buffer must be byte-bounded; got {} bytes",
            bytes
        );
    }

    /// The orphan buffer's BYTE cap binds on its own: blocks near the 1 MiB
    /// frame limit reach `MAX_ORPHAN_BYTES` long before `MAX_ORPHAN_BLOCKS`.
    /// (The count test above uses tiny blocks, so it never reaches the byte
    /// cap.) The lowest heights are the ones kept.
    #[test]
    fn orphan_buffer_byte_cap_binds_before_the_count_cap() {
        let padded = |i: u64| {
            let mut parent = [0u8; 32];
            parent[..8].copy_from_slice(&i.to_le_bytes());
            let mut b = mk(i + 1, Hash::new(parent), i, [0x5C; 32]);
            b.transactions.push(citrate_consensus::types::Transaction {
                data: vec![0u8; 1 << 20],
                ..Default::default()
            });
            b
        };
        let n: u64 = (MAX_ORPHAN_BYTES >> 20) as u64 + 16;
        // Highest heights first, so a plain truncation would keep the wrong end.
        let input: Vec<Block> = (0..n).rev().map(padded).collect();
        let out = bound_orphan_buffer(input);

        let bytes: usize = out
            .iter()
            .map(|b| bincode::serialized_size(b).unwrap_or(u64::MAX) as usize)
            .sum();
        assert!(
            bytes <= MAX_ORPHAN_BYTES,
            "orphan buffer must stay within {MAX_ORPHAN_BYTES} bytes, holds {bytes}"
        );
        assert!(
            (out.len() as u64) < n,
            "the byte cap must drop some of {n} ~1 MiB blocks, kept {}",
            out.len()
        );
        assert!(!out.is_empty());
        let heights: Vec<u64> = out.iter().map(|b| b.header.height).collect();
        let want: Vec<u64> = (1..=out.len() as u64).collect();
        assert_eq!(heights, want, "the lowest heights are retained");
    }

    /// A linear chain of `n` blocks above `root`, each sealed with `seed` so two
    /// chains from the same root differ from their first block on.
    fn chain_from(root: &Block, n: u64, seed: u8) -> Vec<Block> {
        let mut out: Vec<Block> = Vec::new();
        let mut parent = root.header.block_hash;
        for h in 1..=n {
            let b = mk(h, parent, h, [seed.wrapping_add(h as u8); 32]);
            parent = b.header.block_hash;
            out.push(b);
        }
        out
    }

    fn rejected(o: &AdmitOutcome) -> bool {
        matches!(o, AdmitOutcome::Rejected(_))
    }

    /// Stored and applied (newly or already): anything else (refused or
    /// deferred) keeps the block out of the node.
    fn admitted(o: &AdmitOutcome) -> bool {
        !matches!(o, AdmitOutcome::Rejected(_) | AdmitOutcome::Deferred { .. })
    }

    #[tokio::test]
    async fn a_block_at_a_checkpoint_height_with_another_hash_is_refused_with_its_descendants() {
        let (adm, storage, _dag, _d) = harness();
        let g = root();
        let canonical = chain_from(&g, 4, 0x10);
        let other = {
            // Shares blocks 1..=2, forks at 3.
            let mut v = canonical[..2].to_vec();
            let mut parent = canonical[1].header.block_hash;
            for h in 3..=4 {
                let b = mk(h, parent, h, [0xE0u8.wrapping_add(h as u8); 32]);
                parent = b.header.block_hash;
                v.push(b);
            }
            v
        };
        let adm = adm.with_checkpoints(vec![(3, canonical[2].header.block_hash)]);
        assert!(!rejected(&adm.admit(&g).await));
        for b in &canonical[..2] {
            assert!(!rejected(&adm.admit(b).await));
        }
        // A peer serves the other branch first.
        assert!(
            rejected(&adm.admit(&other[2]).await),
            "not the canonical block at 3"
        );
        assert!(
            !admitted(&adm.admit(&other[3]).await),
            "built on the refused block"
        );
        for b in &other[2..] {
            assert!(!storage.blocks.has_block(&b.header.block_hash).unwrap());
        }
        // The canonical branch is admitted.
        for b in &canonical[2..] {
            assert!(
                !rejected(&adm.admit(b).await),
                "canonical block {}",
                b.header.height
            );
            assert!(storage.blocks.has_block(&b.header.block_hash).unwrap());
        }
    }

    #[tokio::test]
    async fn a_merge_block_with_a_refused_parent_is_refused() {
        let (adm, storage, _dag, _d) = harness();
        let g = root();
        let canonical = chain_from(&g, 3, 0x10);
        let sibling = mk(3, canonical[1].header.block_hash, 3, [0xEE; 32]);
        let adm = adm.with_checkpoints(vec![(3, canonical[2].header.block_hash)]);
        assert!(!rejected(&adm.admit(&g).await));
        for b in &canonical {
            assert!(!rejected(&adm.admit(b).await));
        }
        assert!(rejected(&adm.admit(&sibling).await));
        let mut merge = BlockBuilder::new()
            .version(2)
            .height(4)
            .parent(canonical[2].header.block_hash)
            .merge_parents(vec![sibling.header.block_hash])
            .coinbase(CB)
            // r1007 G9: one slot per height (a timestamp shared with the parent is invalid).
            .timestamp(1000 + 4)
            .vrf_reveal(VrfProof {
                proof: vec![],
                output: Hash::new([0x44; 32]),
            })
            .transactions(vec![])
            .state_root(Hash::default())
            .blue_score(5)
            .blue_work(citrate_consensus::types::blue_work_for_score(5))
            .build_unhashed();
        // r1007 G10: a proposer of its own (from its content), so honest siblings
        // in one slot are not equivocation.
        merge.header.proposer_pubkey =
            citrate_consensus::types::PublicKey::new(*merge.compute_hash().as_bytes());
        merge.header.block_hash = merge.compute_hash();
        assert!(
            !admitted(&adm.admit(&merge).await),
            "names the refused block as a parent"
        );
        assert!(!storage.blocks.has_block(&merge.header.block_hash).unwrap());
    }

    #[tokio::test]
    async fn refused_checkpoint_headers_are_not_remembered() {
        let (adm, _storage, _dag, _d) = harness();
        let g = root();
        let canonical = chain_from(&g, 3, 0x10);
        let adm = adm.with_checkpoints(vec![(3, canonical[2].header.block_hash)]);
        assert!(!rejected(&adm.admit(&g).await));
        for b in &canonical[..2] {
            assert!(!rejected(&adm.admit(b).await));
        }
        // Many unsigned headers at the checkpoint height, each with another hash.
        for i in 0..64u8 {
            let junk = mk(
                3,
                canonical[1].header.block_hash,
                3,
                [0xA0u8.wrapping_add(i); 32],
            );
            assert!(rejected(&adm.admit(&junk).await));
        }
        let n = adm.withdrawn.read().map(|w| w.len()).unwrap_or(usize::MAX);
        assert_eq!(
            n, 0,
            "refused checkpoint headers must not grow the refused set"
        );
        // The canonical block is still admitted.
        assert!(!rejected(&adm.admit(&canonical[2]).await));
    }

    #[tokio::test]
    async fn checkpoints_follow_the_stored_genesis() {
        // The test genesis is not a release genesis, so nothing is pinned and a
        // block at 365,785 is judged by the ordinary rules only.
        let (adm, _storage, _dag, _d) = harness();
        assert!(!rejected(&adm.admit(&root()).await));
        assert_eq!(adm.checkpoints().map(|c| c.len()), Some(0));
    }

    #[tokio::test]
    async fn a_stored_block_that_contradicts_a_checkpoint_is_reported() {
        let (adm, _storage, _dag, _d) = harness();
        let g = root();
        let canonical = chain_from(&g, 3, 0x10);
        assert!(!rejected(&adm.admit(&g).await));
        for b in &canonical {
            assert!(!rejected(&adm.admit(b).await));
        }
        let want = Hash::new([0xAB; 32]);
        let adm = adm.with_checkpoints(vec![(2, canonical[1].header.block_hash), (3, want)]);
        assert_eq!(
            adm.stored_checkpoint_conflicts(),
            vec![(3, canonical[2].header.block_hash, want)]
        );
    }
}

/// PBA-L1b-002 / PBA-L1b-001 at the node's single admission entry point.
///
/// The audit's node PoC (`pba_l1b_002_node_wedge_test.rs`) showed the wedge:
/// a relayed block with a rewritten body was PERSISTED under the honest hash,
/// failed on state root, and the honest copy was then short-circuited as
/// `AlreadyAdmitted`. After activation admission verifies the body (hash,
/// content-bound tx_root, every tx's signature + canonical id) BEFORE any
/// write, so a bad body is never stored and the honest copy is admitted.
#[cfg(test)]
mod pba_r2_admission {
    use super::*;
    use citrate_consensus::crypto;
    use citrate_consensus::hardening::PbaHardening;
    use citrate_consensus::tx_auth::{native_tx_id, tx_root_for_height};
    use citrate_consensus::types::{
        BlockBuilder, GhostDagParams, PublicKey, Transaction, VrfProof,
    };
    use citrate_storage::pruning::PruningConfig;

    fn harness(
        hardening: PbaHardening,
    ) -> (BlockAdmission, Arc<StorageManager>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = Arc::new(
            GhostDag::new(GhostDagParams::default(), dag.clone()).with_pba_hardening(hardening),
        );
        (
            BlockAdmission::new(storage.clone(), dag, ghostdag, None),
            storage,
            dir,
        )
    }

    fn signed_native(seed: u8, nonce: u64, value: u128) -> Transaction {
        let sk = crypto::Ed25519SigningKey::from_bytes(&[seed; 32]);
        let mut tx = Transaction {
            nonce,
            to: Some(PublicKey::new([0xB0; 32])),
            value,
            gas_limit: 21_000,
            gas_price: 1_000_000_000,
            chain_id: Some(40204),
            ..Default::default()
        };
        crypto::sign_transaction_v2(&mut tx, &sk).unwrap();
        tx.hash = native_tx_id(&tx);
        tx
    }

    fn block(hardening: PbaHardening, height: u64, parent: Hash, txs: Vec<Transaction>) -> Block {
        let mut b = BlockBuilder::new()
            .version(2)
            .height(height)
            .parent(parent)
            .coinbase([0x33; 20])
            // r1007 G9: one slot per height (a timestamp shared with the parent is invalid).
            .timestamp(1000 + height)
            .vrf_reveal(VrfProof {
                proof: vec![],
                output: Hash::new([0x5A; 32]),
            })
            .transactions(txs)
            .state_root(Hash::default())
            .blue_score(height)
            .blue_work(citrate_consensus::types::blue_work_for_score(height))
            .build_unhashed();
        b.tx_root = tx_root_for_height(hardening, height, &b.transactions);
        // r1007 G10: a proposer of its own (from its content), so honest siblings
        // in one slot are not equivocation.
        b.header.proposer_pubkey =
            citrate_consensus::types::PublicKey::new(*b.compute_hash().as_bytes());
        b.header.block_hash = b.compute_hash();
        b
    }

    #[tokio::test]
    async fn pba_l1b_002_rewritten_body_never_stored_honest_copy_admitted() {
        let pba = PbaHardening::at(0);
        let (adm, storage, _d) = harness(pba);
        let g = block(pba, 0, Hash::default(), vec![]);
        assert!(matches!(adm.admit(&g).await, AdmitOutcome::Admitted { .. }));

        let honest = block(
            pba,
            1,
            g.header.block_hash,
            vec![signed_native(1, 0, 1_000)],
        );
        let mut forged = honest.clone();
        forged.transactions[0].value = 2_000; // body rewritten, tx.hash untouched
        assert_eq!(forged.header.block_hash, honest.header.block_hash);

        let r = adm.admit(&forged).await;
        assert!(
            matches!(r, AdmitOutcome::Rejected(_)),
            "PBA-L1b-002: a rewritten body must be rejected, got {r:?}"
        );
        assert!(
            !storage.blocks.has_block(&honest.header.block_hash).unwrap(),
            "PBA-L1b-002: nothing may be persisted under the honest hash"
        );
        assert!(
            matches!(adm.admit(&honest).await, AdmitOutcome::Admitted { .. }),
            "the honest copy is admitted after the tampered one was seen"
        );
        let stored = storage
            .blocks
            .get_block(&honest.header.block_hash)
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.transactions[0].value, 1_000,
            "the honest body is what is stored"
        );
    }

    /// PBA-L1b-001: a forged-sender tx (EVM-shaped victim, no signature, the
    /// wire `ecdsa_verified` flag set) makes the block inadmissible — it is
    /// never stored.
    #[tokio::test]
    async fn pba_l1b_001_forged_sender_block_never_stored() {
        let pba = PbaHardening::at(0);
        let (adm, storage, _d) = harness(pba);
        let g = block(pba, 0, Hash::default(), vec![]);
        adm.admit(&g).await;
        let mut victim = [0u8; 32];
        victim[..20].copy_from_slice(&[0xAA; 20]);
        let forged = Transaction {
            hash: Hash::new([0x42; 32]),
            from: PublicKey::new(victim),
            to: Some(PublicKey::new([0xBB; 32])),
            value: 1_000,
            gas_limit: 21_000,
            gas_price: 1_000_000_000,
            chain_id: Some(40204),
            ecdsa_verified: true,
            ..Default::default()
        };
        let b = block(pba, 1, g.header.block_hash, vec![forged]);
        let r = adm.admit(&b).await;
        assert!(
            matches!(r, AdmitOutcome::Rejected(ref why) if why.contains("PBA-L1b-001")),
            "{r:?}"
        );
        assert!(!storage.blocks.has_block(&b.header.block_hash).unwrap());
    }

    /// `tx_body_violation` names exactly the transaction that makes a body
    /// invalid on its own, under the rules and height `verify_block_body` uses,
    /// and refuses nothing a clean block carries.
    #[test]
    fn tx_body_violation_names_the_transaction_behind_a_body_rejection() {
        let pba = PbaHardening::at(0);
        let g = block(pba, 0, Hash::default(), vec![]);
        // Fresh random keys: the rule under test does not depend on them.
        let signed = |gas_limit: u64| {
            let sk = crypto::generate_keypair();
            let mut tx = Transaction {
                nonce: 0,
                to: Some(PublicKey::new([0xB0; 32])),
                value: 1,
                gas_limit,
                gas_price: 1_000_000_000,
                chain_id: Some(40204),
                ..Default::default()
            };
            crypto::sign_transaction_v2(&mut tx, &sk).unwrap();
            tx.hash = native_tx_id(&tx);
            tx
        };
        let clean = signed(21_000);
        let oversized = signed(citrate_consensus::acceptance::INCLUDE_GAS_LIMIT + 1);

        let ok = block(pba, 1, g.header.block_hash, vec![clean.clone()]);
        assert!(verify_block_body(pba, &ok).is_ok());
        let bad = block(
            pba,
            1,
            g.header.block_hash,
            vec![clean.clone(), oversized.clone()],
        );
        assert!(verify_block_body(pba, &bad).is_err());

        let base_fee = bad.header.base_fee_per_gas;
        assert!(tx_body_violation(pba, 1, base_fee, &clean).is_ok());
        let why = tx_body_violation(pba, 1, base_fee, &oversized).expect_err("named");
        assert!(why.contains("class A"), "{why}");

        let mut forged = clean.clone();
        forged.value = 2_000; // contents no longer match the signed id
        let why = tx_body_violation(pba, 1, base_fee, &forged).expect_err("named");
        assert!(why.contains("PBA-L1b-001"), "{why}");

        // Below the activation height the PBA rules do not apply.
        assert!(tx_body_violation(PbaHardening::at(5), 1, base_fee, &oversized).is_ok());
    }

    /// Tripwire: the body gate runs before either store is written.
    #[test]
    fn pba_r2_tripwire_body_gate_precedes_every_write() {
        let src = include_str!("admission.rs");
        let admit = src
            .find("pub async fn admit(&self, block: &Block)")
            .expect("admit");
        let body = &src[admit..];
        let gate = body
            .find("verify_block_body(self.ghostdag.pba_hardening(), block)")
            .expect("PBA-R2: admit must run verify_block_body");
        assert!(gate < body.find("self.dag_store.store_block(").expect("dag write"));
        assert!(
            gate < body
                .find("self.storage.blocks.put_block(")
                .expect("chain write")
        );
    }

    #[tokio::test]
    async fn pba_l1b_002_before_activation_admission_is_unchanged() {
        let pba = PbaHardening::off();
        let (adm, _storage, _d) = harness(pba);
        let g = block(pba, 0, Hash::default(), vec![]);
        adm.admit(&g).await;
        let honest = block(
            pba,
            1,
            g.header.block_hash,
            vec![signed_native(1, 0, 1_000)],
        );
        let mut forged = honest.clone();
        forged.transactions[0].value = 2_000;
        // Legacy validity (documented residual until activation).
        assert!(matches!(
            adm.admit(&forged).await,
            AdmitOutcome::Admitted { .. }
        ));
    }
}

/// Native signature digest and block sidecar fields at the activation height.
#[cfg(test)]
mod fold_activation {
    use super::*;
    use citrate_consensus::crypto;
    use citrate_consensus::hardening::PbaHardening;
    use citrate_consensus::native_sig::{sign_native, NativeSigVersion};
    use citrate_consensus::tx_auth::{native_tx_id, tx_root_for_height};
    use citrate_consensus::types::{
        BlockBuilder, EmbeddedModel, GhostDagParams, ModelId, ModelMetadata, ModelType, PublicKey,
        RequiredModel, Transaction, VrfProof,
    };
    use citrate_storage::pruning::PruningConfig;

    const H: u64 = 2;

    fn harness(
        hardening: PbaHardening,
    ) -> (BlockAdmission, Arc<StorageManager>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let ghostdag = Arc::new(
            GhostDag::new(GhostDagParams::default(), dag.clone()).with_pba_hardening(hardening),
        );
        (
            BlockAdmission::new(storage.clone(), dag, ghostdag, None),
            storage,
            dir,
        )
    }

    /// A native tx signed with `version` for `signed_chain`, then labelled
    /// `label_chain`.
    fn native_tx(
        seed: u8,
        nonce: u64,
        version: NativeSigVersion,
        signed_chain: u64,
        label_chain: u64,
    ) -> Transaction {
        let sk = crypto::Ed25519SigningKey::from_bytes(&[seed; 32]);
        let mut tx = Transaction {
            nonce,
            to: Some(PublicKey::new([0xB0; 32])),
            value: 1_000,
            gas_limit: 21_000,
            gas_price: 1_000_000_000,
            chain_id: Some(signed_chain),
            ..Default::default()
        };
        sign_native(&mut tx, &sk, version).unwrap();
        tx.chain_id = Some(label_chain);
        tx.hash = native_tx_id(&tx);
        tx
    }

    fn block(pba: PbaHardening, height: u64, parent: Hash, txs: Vec<Transaction>) -> Block {
        let mut b = BlockBuilder::new()
            .version(2)
            .height(height)
            .parent(parent)
            .coinbase([0x33; 20])
            .timestamp(1000 + height)
            .vrf_reveal(VrfProof {
                proof: vec![],
                output: Hash::new([0x5A; 32]),
            })
            .transactions(txs)
            .state_root(Hash::default())
            .blue_score(height)
            .blue_work(citrate_consensus::types::blue_work_for_score(height))
            .build_unhashed();
        b.tx_root = tx_root_for_height(pba, height, &b.transactions);
        b.header.block_hash = b.compute_hash_for(pba);
        b
    }

    /// Chain of empty blocks 0..=to under `pba`, all admitted. Returns the tip.
    async fn chain_to(adm: &BlockAdmission, pba: PbaHardening, to: u64) -> Block {
        let mut prev = block(pba, 0, Hash::default(), vec![]);
        assert!(matches!(
            adm.admit(&prev).await,
            AdmitOutcome::Admitted { .. }
        ));
        for h in 1..=to {
            let b = block(pba, h, prev.header.block_hash, vec![]);
            let r = adm.admit(&b).await;
            assert!(
                matches!(r, AdmitOutcome::Admitted { .. }),
                "height {h}: {r:?}"
            );
            prev = b;
        }
        prev
    }

    fn fill_body_fields(b: &mut Block) {
        b.learning_embedding = Some(vec![1.0f32; 100_000]);
        b.learning_confidence = Some(vec![0.5f32; 64]);
        b.ghostdag_params.k = 99;
        b.gradient_commitment = Some([7; 32]);
        b.learning_root = Hash::new([9; 32]);
        b.embedded_models = vec![EmbeddedModel {
            model_id: ModelId("m".into()),
            model_type: ModelType::TinyLLM,
            weights_sha256: Hash::new([1; 32]),
            metadata: ModelMetadata {
                name: "m".into(),
                version: "1".into(),
                context_length: 1,
                // `Some`: the chain store's bincode round-trip needs both
                // `skip_serializing_if` fields present.
                embedding_dim: Some(8),
                license: "x".into(),
                framework: Some("f".into()),
            },
        }];
        b.required_pins = vec![RequiredModel {
            model_id: ModelId("m".into()),
            ipfs_cid: "bafy".into(),
            sha256_hash: Hash::new([2; 32]),
            size_bytes: 1,
            must_pin: true,
            slash_penalty: 1,
            grace_period_hours: 1,
        }];
    }

    fn assert_no_sidecars(b: &Block) {
        assert!(
            citrate_consensus::block_sidecars::is_canonical_empty(b),
            "stored copy carries sidecars"
        );
    }

    // ---- native signature digest -----------------------------------------

    /// A V1 native tx signed for another chain and labelled with this one is
    /// admitted below H (legacy validity is never re-judged) and rejected at
    /// and above H.
    #[tokio::test]
    async fn native_tx_signed_for_another_chain_accepted_below_h_rejected_from_h() {
        let pba = PbaHardening::at(H);
        let (adm, storage, _d) = harness(pba);
        let tip = chain_to(&adm, pba, H - 2).await;

        let below = block(
            pba,
            H - 1,
            tip.header.block_hash,
            vec![native_tx(1, 0, NativeSigVersion::V1, 1337, 40204)],
        );
        let r = adm.admit(&below).await;
        assert!(matches!(r, AdmitOutcome::Admitted { .. }), "below H: {r:?}");

        let at = block(
            pba,
            H,
            below.header.block_hash,
            vec![native_tx(1, 1, NativeSigVersion::V1, 1337, 40204)],
        );
        let r = adm.admit(&at).await;
        assert!(
            matches!(r, AdmitOutcome::Rejected(ref why) if why.contains("legacy digest")),
            "at H: {r:?}"
        );
        assert!(!storage.blocks.has_block(&at.header.block_hash).unwrap());

        // Also a V1 tx that was genuinely signed for this chain.
        let at_own = block(
            pba,
            H,
            below.header.block_hash,
            vec![native_tx(2, 0, NativeSigVersion::V1, 40204, 40204)],
        );
        assert!(matches!(
            adm.admit(&at_own).await,
            AdmitOutcome::Rejected(_)
        ));
    }

    /// V2 native txs are admitted at and above H, and V2 is also valid below.
    #[tokio::test]
    async fn v2_native_tx_accepted_at_and_above_h() {
        let pba = PbaHardening::at(H);
        let (adm, _s, _d) = harness(pba);
        let tip = chain_to(&adm, pba, H - 2).await;
        let below = block(
            pba,
            H - 1,
            tip.header.block_hash,
            vec![native_tx(3, 0, NativeSigVersion::V2, 40204, 40204)],
        );
        assert!(matches!(
            adm.admit(&below).await,
            AdmitOutcome::Admitted { .. }
        ));
        let at = block(
            pba,
            H,
            below.header.block_hash,
            vec![native_tx(3, 1, NativeSigVersion::V2, 40204, 40204)],
        );
        let r = adm.admit(&at).await;
        assert!(matches!(r, AdmitOutcome::Admitted { .. }), "{r:?}");
        let above = block(
            pba,
            H + 1,
            at.header.block_hash,
            vec![native_tx(3, 2, NativeSigVersion::V2, 40204, 40204)],
        );
        assert!(matches!(
            adm.admit(&above).await,
            AdmitOutcome::Admitted { .. }
        ));
    }

    /// A V2 tx carries its chain in the signature: changing its label breaks the
    /// signature, and one left on its own chain id is refused by the chain
    /// binding.
    #[test]
    fn v2_with_another_chain_id_rejected() {
        use citrate_consensus::tx_auth::{verify_for_block, TxAuthError};
        let other_label = native_tx(4, 0, NativeSigVersion::V2, 1337, 40204);
        assert_eq!(
            verify_for_block(&other_label, 40204),
            Err(TxAuthError::BadSignature)
        );
        let other_chain = native_tx(4, 0, NativeSigVersion::V2, 1337, 1337);
        assert!(matches!(
            verify_for_block(&other_chain, 40204),
            Err(TxAuthError::WrongChainId {
                expected: 40204,
                got: Some(1337)
            })
        ));
        let ok = native_tx(4, 0, NativeSigVersion::V2, 40204, 40204);
        assert_eq!(verify_for_block(&ok, 40204), Ok(ok.hash));
        let v1 = native_tx(4, 0, NativeSigVersion::V1, 40204, 40204);
        assert_eq!(
            verify_for_block(&v1, 40204),
            Err(TxAuthError::LegacyNativeSignature)
        );
    }

    // ---- block sidecars ----------------------------------------------------

    /// At and above H the hash commits to the sidecars: a filled copy is
    /// rejected (never stored) and the honest copy is admitted afterwards.
    #[tokio::test]
    async fn copy_with_other_body_fields_rejected_from_h_honest_admitted_after() {
        for pba in [
            PbaHardening::at(0),
            PbaHardening::at(1),
            PbaHardening::at(H),
        ] {
            let (adm, storage, _d) = harness(pba);
            let tip = chain_to(&adm, pba, H - 1).await;
            let honest = block(pba, H, tip.header.block_hash, vec![]);
            let mut filled = honest.clone();
            fill_body_fields(&mut filled);
            assert_eq!(filled.header.block_hash, honest.header.block_hash);
            let r = adm.admit(&filled).await;
            assert!(matches!(r, AdmitOutcome::Rejected(_)), "{pba:?}: {r:?}");
            assert!(!storage.blocks.has_block(&honest.header.block_hash).unwrap());
            let r = adm.admit(&honest).await;
            assert!(matches!(r, AdmitOutcome::Admitted { .. }), "{pba:?}: {r:?}");
            let stored = storage
                .blocks
                .get_block(&honest.header.block_hash)
                .unwrap()
                .unwrap();
            assert_no_sidecars(&stored);
        }
    }

    /// Each sidecar field on its own changes the hash at H.
    #[test]
    fn every_sidecar_field_is_committed_from_h() {
        let pba = PbaHardening::at(H);
        let honest = block(pba, H, Hash::new([1; 32]), vec![]);
        type Mutation = fn(&mut Block);
        let muts: [(&str, Mutation); 8] = [
            ("learning_embedding", |b| {
                b.learning_embedding = Some(vec![])
            }),
            ("learning_confidence", |b| {
                b.learning_confidence = Some(vec![0.0])
            }),
            ("ghostdag_params", |b| b.ghostdag_params.finality_depth += 1),
            ("embedded_models", |b| {
                let mut p = b.clone();
                fill_body_fields(&mut p);
                b.embedded_models = p.embedded_models;
            }),
            ("required_pins", |b| {
                let mut p = b.clone();
                fill_body_fields(&mut p);
                b.required_pins = p.required_pins;
            }),
            ("gradient_commitment", |b| {
                b.gradient_commitment = Some([0; 32])
            }),
            ("learning_root", |b| b.learning_root = Hash::new([3; 32])),
            ("ghostdag_params.k", |b| b.ghostdag_params.k = 0),
        ];
        for (name, m) in muts {
            let mut b = honest.clone();
            m(&mut b);
            assert!(!b.verify_hash_for(pba), "{name} must be committed at H");
            // Below H: the legacy hash ignores it.
            let below = PbaHardening::at(H + 1);
            let mut lb = block(below, H, Hash::new([1; 32]), vec![]);
            m(&mut lb);
            assert!(
                lb.verify_hash_for(below),
                "{name} must not change the legacy hash"
            );
        }
    }

    /// Below H (or with no activation), the filled copy keeps the honest hash
    /// but is stored stripped, so the honest content is what the node holds.
    #[tokio::test]
    async fn copy_with_body_fields_below_h_is_stored_reset() {
        for pba in [PbaHardening::off(), PbaHardening::at(H + 1)] {
            let (adm, storage, _d) = harness(pba);
            let tip = chain_to(&adm, pba, H - 1).await;
            let honest = block(pba, H, tip.header.block_hash, vec![]);
            let mut filled = honest.clone();
            fill_body_fields(&mut filled);
            assert!(
                filled.verify_hash_for(pba),
                "legacy hash does not cover sidecars"
            );
            let r = adm.admit(&filled).await;
            assert!(matches!(r, AdmitOutcome::Admitted { .. }), "{pba:?}: {r:?}");
            let stored = storage
                .blocks
                .get_block(&honest.header.block_hash)
                .unwrap()
                .unwrap();
            assert_no_sidecars(&stored);
            assert_eq!(adm.admit(&honest).await, AdmitOutcome::AlreadyAdmitted);
        }
    }

    /// A block whose hash does not recompute is never stored, below H too.
    #[tokio::test]
    async fn hash_mismatch_never_stored_at_any_height() {
        for pba in [
            PbaHardening::off(),
            PbaHardening::at(H + 1),
            PbaHardening::at(0),
        ] {
            let (adm, storage, _d) = harness(pba);
            let tip = chain_to(&adm, pba, H - 1).await;
            let mut b = block(pba, H, tip.header.block_hash, vec![]);
            b.state_root = Hash::new([0xEE; 32]);
            let r = adm.admit(&b).await;
            assert!(matches!(r, AdmitOutcome::Rejected(_)), "{pba:?}: {r:?}");
            assert!(!storage.blocks.has_block(&b.header.block_hash).unwrap());
        }
    }

    /// Parity below H: the hash of every block is the legacy one, with or
    /// without sidecars. At and above H an honest block (canonical-empty
    /// sidecars) also keeps its legacy hash.
    #[test]
    fn hash_parity_below_h_and_for_honest_blocks() {
        let mut b = block(PbaHardening::off(), H, Hash::new([4; 32]), vec![]);
        let legacy = b.compute_hash_for(PbaHardening::off());
        assert_eq!(b.compute_hash_for(PbaHardening::at(H + 1)), legacy);
        assert_eq!(
            b.compute_hash_for(PbaHardening::at(H)),
            legacy,
            "honest block at H"
        );
        fill_body_fields(&mut b);
        let legacy_filled = b.compute_hash_for(PbaHardening::off());
        assert_eq!(legacy_filled, legacy, "legacy hash ignores sidecars");
        assert_eq!(b.compute_hash_for(PbaHardening::at(H + 1)), legacy);
        assert_ne!(b.compute_hash_for(PbaHardening::at(H)), legacy);
        // Genesis is never re-judged.
        let mut g = block(PbaHardening::off(), 0, Hash::default(), vec![]);
        fill_body_fields(&mut g);
        assert_eq!(
            g.compute_hash_for(PbaHardening::at(0)),
            g.compute_hash_for(PbaHardening::off())
        );
    }

    /// Genesis carries its model sidecars and is admitted and stored as is.
    #[tokio::test]
    async fn genesis_sidecars_never_stripped() {
        let pba = PbaHardening::off();
        let (adm, storage, _d) = harness(pba);
        let mut g = block(pba, 0, Hash::default(), vec![]);
        fill_body_fields(&mut g);
        g.header.block_hash = g.compute_hash_for(pba);
        assert!(matches!(adm.admit(&g).await, AdmitOutcome::Admitted { .. }));
        let stored = storage
            .blocks
            .get_block(&g.header.block_hash)
            .unwrap()
            .unwrap();
        assert_eq!(stored.required_pins.len(), 1);
        assert_eq!(stored.embedded_models.len(), 1);
    }

    // ---- rejoin ------------------------------------------------------------

    /// A node that upgrades late holds post-H blocks it admitted under the old
    /// rules. The start-up rejoin check re-runs `verify_block_body` on every
    /// stored block at or above H (and `verify_for_block` per tx); both new
    /// rules must make such blocks fail it, so they are purged and resynced.
    #[tokio::test]
    async fn late_upgrade_stored_post_h_blocks_fail_the_body_rules() {
        let old = PbaHardening::off();
        let (adm, storage, _d) = harness(old);
        let tip = chain_to(&adm, old, H - 1).await;
        // (a) A V1 native tx at H, admitted by the old release.
        let mut v1_block = block(
            old,
            H,
            tip.header.block_hash,
            vec![native_tx(5, 0, NativeSigVersion::V1, 40204, 40204)],
        );
        // An old-release producer's tx_root at H is the legacy one; model the
        // block as the new rules see it with a v2 root so only the signature
        // rule decides.
        let new = PbaHardening::at(H);
        v1_block.tx_root = tx_root_for_height(new, H, &v1_block.transactions);
        v1_block.header.block_hash = v1_block.compute_hash_for(new);
        let r = verify_block_body(new, &v1_block);
        assert!(
            matches!(r, Err(ref why) if why.contains("legacy digest")),
            "{r:?}"
        );
        assert!(
            citrate_consensus::tx_auth::verify_for_block(&v1_block.transactions[0], 40204).is_err()
        );

        // (b) An old-release checkpoint block at H carrying a learning root,
        // hashed without it.
        let mut cp = block(old, H, tip.header.block_hash, vec![]);
        cp.learning_root = Hash::new([0xC0; 32]);
        cp.tx_root = tx_root_for_height(new, H, &cp.transactions);
        cp.header.block_hash = cp.compute_hash_for(old);
        assert!(matches!(
            adm.admit(&cp).await,
            AdmitOutcome::Admitted { .. }
        ));
        let r = verify_block_body(new, &cp);
        assert!(
            matches!(r, Err(ref why) if why.contains("hash mismatch")),
            "{r:?}"
        );
        // The same block from an upgraded producer is valid.
        let mut good = cp.clone();
        good.header.block_hash = good.compute_hash_for(new);
        assert!(verify_block_body(new, &good).is_ok());
        drop(storage);
    }

    /// Tripwire: the sidecar rule runs before either store is written.
    #[test]
    fn tripwire_sidecar_rule_precedes_every_write() {
        let src = include_str!("admission.rs");
        let admit = src
            .find("pub async fn admit(&self, block: &Block)")
            .expect("admit");
        let body = &src[admit..];
        let gate = body
            .find("sidecar_ingest(self.ghostdag.pba_hardening(), block)")
            .expect("admit must run sidecar_ingest");
        assert!(gate < body.find("self.dag_store.store_block(").expect("dag write"));
        assert!(
            gate < body
                .find("self.storage.blocks.put_block(")
                .expect("chain write")
        );
    }

    fn model(id: &str, dim: Option<u32>, framework: Option<&str>) -> EmbeddedModel {
        EmbeddedModel {
            model_id: ModelId(id.into()),
            model_type: ModelType::TinyLLM,
            weights_sha256: Hash::new([1; 32]),
            metadata: ModelMetadata {
                name: "n".into(),
                version: "1".into(),
                context_length: 8,
                embedding_dim: dim,
                license: "l".into(),
                framework: framework.map(Into::into),
            },
        }
    }

    /// An honest block at H with non-empty sidecars (a checkpoint
    /// `learning_root`, models, an embedding) is admitted and stored as is;
    /// every changed copy under the same hash is refused first.
    #[tokio::test]
    async fn honest_nonempty_sidecars_at_h_every_changed_copy_refused() {
        let pba = PbaHardening::at(H);
        let (adm, storage, _d) = harness(pba);
        let tip = chain_to(&adm, pba, H - 1).await;
        let mut honest = block(pba, H, tip.header.block_hash, vec![]);
        honest.learning_root = Hash::new([0xC0; 32]);
        honest.embedded_models = vec![
            model("a", Some(4), Some("f")),
            model("b", Some(4), Some("f")),
        ];
        honest.learning_embedding = Some(vec![0.25, 0.5]);
        honest.header.block_hash = honest.compute_hash_for(pba);
        assert_ne!(
            honest.header.block_hash,
            honest.compute_hash_for(PbaHardening::off())
        );

        type M = fn(&mut Block);
        let changes: &[(&str, M)] = &[
            ("strip all", |b| citrate_consensus::block_sidecars::strip(b)),
            ("reorder models", |b| b.embedded_models.reverse()),
            ("drop a model", |b| {
                b.embedded_models.pop();
            }),
            ("learning_root", |b| b.learning_root = Hash::default()),
            ("embedding value", |b| {
                b.learning_embedding = Some(vec![0.25, 0.75])
            }),
            ("embedding none", |b| b.learning_embedding = None),
            ("nested license", |b| {
                b.embedded_models[1].metadata.license = "m".into()
            }),
            ("nested dim", |b| {
                b.embedded_models[0].metadata.embedding_dim = Some(5)
            }),
            ("add pin", |b| {
                b.required_pins = vec![RequiredModel {
                    model_id: ModelId("p".into()),
                    ipfs_cid: "c".into(),
                    sha256_hash: Hash::new([2; 32]),
                    size_bytes: 1,
                    must_pin: true,
                    slash_penalty: 1,
                    grace_period_hours: 1,
                }]
            }),
            ("ghostdag k", |b| b.ghostdag_params.k = 17),
            ("gradient", |b| b.gradient_commitment = Some([1; 32])),
            ("confidence", |b| b.learning_confidence = Some(vec![1.0])),
        ];
        for (name, t) in changes {
            let mut x = honest.clone();
            t(&mut x);
            let r = adm.admit(&x).await;
            assert!(matches!(r, AdmitOutcome::Rejected(_)), "{name}: {r:?}");
            assert!(
                !storage.blocks.has_block(&honest.header.block_hash).unwrap(),
                "{name} stored"
            );
        }
        let r = adm.admit(&honest).await;
        assert!(matches!(r, AdmitOutcome::Admitted { .. }), "{r:?}");
        let stored = storage
            .blocks
            .get_block(&honest.header.block_hash)
            .unwrap()
            .unwrap();
        assert_eq!(stored.embedded_models.len(), 2);
        assert_eq!(stored.learning_root, Hash::new([0xC0; 32]));
        assert_eq!(
            bincode::serialize(&stored).unwrap(),
            bincode::serialize(&honest).unwrap()
        );
    }

    /// Model metadata with the optional fields unset survives the store's
    /// bincode round trip (post-H blocks keep their sidecars).
    #[tokio::test]
    async fn post_h_model_metadata_without_optional_fields_round_trips() {
        let pba = PbaHardening::at(H);
        let (adm, storage, _d) = harness(pba);
        let tip = chain_to(&adm, pba, H - 1).await;
        let mut b = block(pba, H, tip.header.block_hash, vec![]);
        b.embedded_models = vec![model("a", None, None), model("b", Some(4), None)];
        b.header.block_hash = b.compute_hash_for(pba);
        assert!(matches!(adm.admit(&b).await, AdmitOutcome::Admitted { .. }));
        let stored = storage
            .blocks
            .get_block(&b.header.block_hash)
            .expect("decodes")
            .expect("stored");
        assert_eq!(stored.embedded_models[0].metadata.embedding_dim, None);
        assert_eq!(stored.embedded_models[1].metadata.framework, None);
        assert!(stored.verify_hash_for(pba));
    }
}
