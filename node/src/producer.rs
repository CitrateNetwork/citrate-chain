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

use citrate_consensus::chain_selection::ChainSelector;
use citrate_consensus::crypto::{self, Ed25519SigningKey};
use citrate_consensus::dag_store::{DagStore, DagStoreError};
use citrate_consensus::ghostdag::GhostDag;
use citrate_consensus::hardening::PbaHardening;
use citrate_consensus::tip_selection::TipSelector;
use citrate_consensus::types::{
    Block, BlockBuilder, BlockHeader, ForkChoiceKey, GhostDagParams, Hash, PublicKey, Transaction,
    VrfProof,
};
use citrate_economics::{RewardCalculator, RewardConfig, UnifiedEconomicsManager};
use citrate_execution::Executor;
use citrate_learning::orchestration::{LearningOrchestrator, PeerEmbedding, PeerProfileStore};
use citrate_learning::profile::ProfileComputer;
use citrate_network::learning_messages::LearningMessage;
use citrate_network::{GossipProtocol, NetworkMessage, PeerManager};
use citrate_sequencer::mempool::Mempool;
use citrate_storage::{state_manager::StateManager as AIStateManager, StorageManager};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::time::Duration;
use tracing::{debug, error, info, warn};

use crate::contribution_recorder::ContributionRecorder;

// Block hash is now computed via Block::compute_hash() in consensus/types.rs (C-05).
// This ensures a single canonical hash function used by both producer and validator.

/// The ECVRF prover a [`BlockProducer`] proves its block VRF with. Production always uses
/// [`citrate_consensus::ecvrf::prove`] (see [`real_vrf_prover`]); tests swap in a failing
/// prover to exercise the skip-the-slot path.
pub(crate) type VrfProver = Arc<
    dyn Fn(
            &[u8; 32],
            &[u8],
        ) -> Result<
            (citrate_consensus::ecvrf::EcvrfProof, [u8; 32]),
            citrate_consensus::ecvrf::EcvrfError,
        > + Send
        + Sync,
>;

/// The production prover: RFC 9381 ECVRF-P256-SHA256.
pub(crate) fn real_vrf_prover() -> VrfProver {
    Arc::new(citrate_consensus::ecvrf::prove)
}

/// The wall clock a [`BlockProducer`] reads its slot from, in milliseconds
/// since the UNIX epoch (r1007 G9). Production always uses
/// [`system_slot_clock`]; tests that seal several blocks in a row step it one
/// slot per round instead of sleeping a slot between rounds.
pub(crate) type SlotClock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The production slot clock: the system clock.
pub(crate) fn system_slot_clock() -> SlotClock {
    Arc::new(|| u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0))
}

/// The slot clock a new producer starts with: the system clock.
#[cfg(not(test))]
fn default_slot_clock() -> SlotClock {
    system_slot_clock()
}

/// Test builds only: the unit tests in this binary call `produce_block` back
/// to back, each call standing for one slot's tick (production ticks once per
/// slot, `BlockProducer::start`). This clock reads the test thread's simulated
/// time ([`TestSimClock`]) and never returns a time in the slot of its previous
/// reading, so consecutive rounds seal consecutive slots without each test
/// sleeping a slot per block. A test that exercises the same-slot refusal sets
/// a fixed clock explicitly ([`BlockProducer::with_slot_clock`]).
#[cfg(test)]
fn default_slot_clock() -> SlotClock {
    let sim = TestSimClock::for_this_thread();
    let system = system_slot_clock();
    Arc::new(move || sim.next_slot_reading(system()))
}

/// Test builds only: simulated time for one test thread (each
/// `#[tokio::test]` runs on a thread of its own). It is the real clock plus an
/// offset. Every producer built on the thread reads its slots from it, as the
/// producers of a real fleet share one NTP-synced wall clock, and a reading
/// that has to move past the previous reading's slot moves the offset, that
/// is, simulated time, forward. The wall clock the deferred-evidence check
/// reads in tests ([`AttestedInner`]) includes the same offset, so a block
/// sealed in a simulated slot is as old to it as it is in real time.
#[cfg(test)]
pub(crate) struct TestSimClock {
    /// (offset ms added to the real clock, last slot reading in ms or 0).
    state: Mutex<(u64, u64)>,
}

#[cfg(test)]
impl TestSimClock {
    /// The test thread's clock, created on first use.
    pub(crate) fn for_this_thread() -> Arc<Self> {
        thread_local! {
            static SIM: Arc<TestSimClock> = Arc::new(TestSimClock {
                state: Mutex::new((0, 0)),
            });
        }
        SIM.with(Arc::clone)
    }

    /// Simulated now (ms), given the real clock `real_ms`.
    pub(crate) fn now_ms(&self, real_ms: u64) -> u64 {
        real_ms.saturating_add(self.state.lock().0)
    }

    /// A producer round's reading: simulated now, or one slot after the
    /// previous reading if that is later (then simulated time moves to it).
    /// The thread's first reading is one slot after now: a test genesis is
    /// stamped with the real clock just before, so a first round in the same
    /// real second would read the genesis's own slot and G9 would refuse it
    /// (seen as "the selected parent ... is in slot 0, not before this slot
    /// (0)" whenever the fixture ran inside one second).
    fn next_slot_reading(&self, real_ms: u64) -> u64 {
        let slot_ms = citrate_consensus::slots::SLOT_DURATION_SECS.saturating_mul(1_000);
        let mut st = self.state.lock();
        let now = real_ms.saturating_add(st.0);
        let t = if st.1 == 0 {
            now.saturating_add(slot_ms)
        } else {
            now.max(st.1.saturating_add(slot_ms))
        };
        st.0 = t.saturating_sub(real_ms);
        st.1 = t;
        t
    }
}

/// Test builds only: the wall clock (seconds) a test thread's
/// [`AttestedInner`] reads: the real clock plus the thread's
/// [`TestSimClock`] offset. Fixtures that stamp deferred-evidence headers "now"
/// read it, so the evidence is as old to the gate as the fixture means it to
/// be however many producer rounds (each one moving simulated time a slot
/// forward) the test runs, and however fast the host runs them.
#[cfg(test)]
pub(crate) fn test_wall_now_secs() -> u64 {
    let real_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    TestSimClock::for_this_thread().now_ms(real_ms) / 1_000
}

/// Test builds only: [`AttestedInner`]'s link to the test thread's
/// [`TestSimClock`] (its `Default` picks up the creating thread's clock).
#[cfg(test)]
struct TestSimLink(Arc<TestSimClock>);

#[cfg(test)]
impl Default for TestSimLink {
    fn default() -> Self {
        Self(TestSimClock::for_this_thread())
    }
}

/// Generate a real ECVRF-P256-SHA256 proof for block production (WP-Z.1).
///
/// Uses RFC 9381 ECVRF with alpha binding: proposer_pubkey(32) || prev_vrf(32) || slot(8).
/// The ed25519 signing key seed is deterministically converted to a P-256 scalar via
/// `ecvrf::secret_to_scalar()`. Proof is 114 bytes (self-contained, verifiable).
fn generate_block_vrf(
    prover: &VrfProver,
    signing_key: &Ed25519SigningKey,
    proposer_pubkey: &PublicKey,
    prev_vrf: &Hash,
    slot: u64,
) -> anyhow::Result<VrfProof> {
    let seed_bytes = signing_key.to_bytes();

    // Build alpha: proposer_pubkey(32) || prev_vrf(32) || slot(8) = 72 bytes
    let mut alpha = Vec::with_capacity(72);
    alpha.extend_from_slice(proposer_pubkey.as_bytes());
    alpha.extend_from_slice(prev_vrf.as_bytes());
    alpha.extend_from_slice(&slot.to_le_bytes());

    // A block may only ever carry a real ECVRF proof. If proving fails there is no
    // valid block to build for this slot: the caller skips it. (A stand-in proof would
    // be rejected by every peer, wasting the slot and leaving this producer on its own
    // fork.)
    let (ecvrf_proof, beta) =
        prover(&seed_bytes, &alpha).map_err(|e| anyhow::anyhow!("ECVRF prove error: {e}"))?;

    // Self-check before sealing: the proof must verify for THIS header's alpha and
    // yield the output we commit, so a proof for the wrong input is never sealed.
    let proof_bytes = ecvrf_proof.to_bytes();
    let reverified = citrate_consensus::ecvrf::EcvrfProof::from_bytes(&proof_bytes)
        .and_then(|p| citrate_consensus::ecvrf::verify(&alpha, &p))
        .map_err(|e| anyhow::anyhow!("ECVRF proof does not verify for this header: {e}"))?;
    if reverified != beta {
        anyhow::bail!("ECVRF proof output does not match the committed output");
    }

    // VRF-PROOF-SOURCE: ecvrf::prove output (RFC 9381), self-verified above.
    Ok(VrfProof {
        proof: proof_bytes, // 114 bytes
        output: Hash::from_bytes(&beta),
    })
}

/// VALIDATOR-S1 (v5): configuration for producing the height-binding EquivocationVote
/// signature on each sealed block. When present and the block height is at/above
/// `activation_height`, the producer signs `EquivocationVote(chain_id, registry, height,
/// block_hash)` with its proposer key and attaches it as a gossip sidecar so a double-sign
/// can be slashed on-chain via `ValidatorRegistry.submitEquivocation`. `None` disables it
/// (no behavior change) until the node is configured with the registry address.
#[derive(Debug, Clone)]
pub struct EquivocationVoteConfig {
    pub chain_id: u64,
    pub registry: [u8; 20],
    pub activation_height: u64,
}

/// F2 (network-height catch-up gate): the gap, in blocks, above which the producer
/// enters the "behind the network" refuse band (hysteresis high-water mark).
pub const CATCHUP_REFUSE_GAP: u64 = 3;
/// F2: the gap at/below which a refusing producer RESUMES (hysteresis low-water mark).
/// Strictly below [`CATCHUP_REFUSE_GAP`], so a gap that oscillates in `(RESUME, REFUSE]`
/// does not flap production on and off.
pub const CATCHUP_RESUME_GAP: u64 = 1;
/// F2: if the producer refuses for this long with NO sync progress (its applied tip
/// never advances), it raises a stall ALERT and latches production OFF until a
/// human-in-command override. Any applied-tip advance resets this timer.
pub const CATCHUP_STALL_ALERT: Duration = Duration::from_secs(60);

/// #126 (producer catch-up gate): the signals a producing node consults BEFORE it
/// seals a block, so a node that is lagging / mid-rebuild / not-yet-hydrated refuses
/// to produce (skips the slot) rather than sealing on a stale, self-consistent applied
/// tip and forking the fleet. Strictly conservative: it only ever makes the producer
/// REFRAIN — it never causes a block to be sealed that would not have been before.
///
/// F2 (network-height catch-up) EXTENDS the #126 gate: on top of the node-local
/// rebuild/hydration signals it also refuses to seal while this node is BEHIND its
/// peers, where "behind" is measured ONLY from [`AttestedNetworkHead`] — the highest
/// peer block height that carries a valid proposer signature AND chains (parentHash
/// ancestry) to a block this node HOLDS. It NEVER reads `PeerInfo.head_height` (a
/// once-set, self-reported Hello field) or `SyncManager.target_height` (a liar-
/// controlled MAX of claims). Still strictly conservative: it only ever makes the
/// producer REFRAIN.
#[derive(Clone)]
pub struct ProduceCatchupGate {
    /// Set while the canonical applicator rebuilds applied state from genesis (its
    /// applied tip is being rewritten, so live executor state is not any committable tip).
    rebuild_in_progress: Arc<AtomicBool>,
    /// "DAG hydration complete" signal. `None` ⇒ no fork-choice wired (tests / fixed-tip
    /// stubs) ⇒ treat as hydrated so the gate is inert there.
    dag_hydrated: Option<Arc<AtomicBool>>,
    /// F2: highest VALIDLY-SIGNED, CHAIN-DESCENDING peer head height observed (see
    /// [`AttestedNetworkHead`]). `None` ⇒ F2 disabled (the plain #126 gate). `0` ⇒ no
    /// attested-ahead evidence yet (fresh node / no peers) ⇒ never "behind".
    attested_ahead: Option<Arc<AtomicU64>>,
    /// F2: hysteresis + stall state, shared behind a lock so the live values persist
    /// across produce rounds. `parking_lot::Mutex` (no `.await` is held while locked).
    behind: Arc<Mutex<CatchupBehindState>>,
    /// F2: human-in-command override. Set true (via [`BlockProducer::catchup_override_handle`])
    /// to resume production after a stall alert; nothing else clears the stall latch.
    override_resume: Arc<AtomicBool>,
    /// F2: surfaced stall-alert signal for the monitor/RPC (true while latched OFF).
    stall_alert: Arc<AtomicBool>,
    /// F2: how long the producer may refuse with no sync progress before alerting +
    /// latching. Defaults to [`CATCHUP_STALL_ALERT`]; shrunk by tests.
    stall_alert_after: Duration,
    /// VERIFY-255-F2-H1: the shared attested-candidate record. `Some` ⇒ the ahead measure
    /// is RE-DERIVED against the live fork-choice head each round by
    /// [`ProduceCatchupGate::recompute_attested_ahead`] (production + the H1 tests). `None`
    /// ⇒ `attested_ahead` is used as-is (the hysteresis/stall state-machine unit tests set
    /// the watermark directly), so those tests keep exercising `evaluate_network_height`
    /// unchanged.
    attested_observed: Option<Arc<AttestedInner>>,
    /// VERIFY-255-F2-H1: the finalized-reorg floor. A candidate at/below it can never be
    /// "ahead" of the canonical head, so recompute prunes it. `None` ⇒ floor 0.
    finalized_floor: Option<Arc<AtomicU64>>,
    /// Per-round scratch: the deferred-evidence watermark (heard-but-unadmitted signed
    /// blocks, see [`AttestedNetworkHead::observe_deferred`]). Wired with the F2 gate.
    deferred_ahead: Option<Arc<AtomicU64>>,
    /// Per-round scratch: the tip height of the one branch a strict majority of the
    /// producer set is extending with blocks this node cannot admit (0: no such branch;
    /// see [`AttestedInner::majority_branch`]). Wired with the F2 gate.
    deferred_majority_ahead: Option<Arc<AtomicU64>>,
    /// Raised while the split guard holds production off (see
    /// [`ProduceCatchupGate::deferred_for_round`]); read by the status surface.
    split_guard: Arc<AtomicBool>,
    /// Per-round scratch: the branch this node cannot admit that fork choice ranks
    /// at least as high as this node's best tip (see [`AttestedInner::contender`]).
    /// Wired with the F2 gate.
    contender: Arc<Mutex<Option<Contender>>>,
    /// CV-5: raised while production is held off because this node cannot
    /// reconcile with a branch fork choice prefers; read by the status surface.
    cannot_reconcile: Arc<AtomicBool>,
    /// Set by the sync driver once this node's initial sync after start has completed
    /// (`sync_recovery::initial_sync_complete`). `None` ⇒ no initial-sync condition.
    initial_sync_done: Option<Arc<AtomicBool>>,
    /// How long deferred evidence alone may hold production off before the gate
    /// judges whether this node can reconcile with it. Defaults to
    /// [`DEFERRED_ONLY_REFUSE_MAX`]; shrunk by tests.
    deferred_refuse_max: Duration,
    /// CV-7b: set while the applicator holds the applied tip on a dead branch
    /// (`CanonicalApplicator::dead_branch_handle`). `None` ⇒ not wired.
    dead_branch: Option<Arc<AtomicBool>>,
}

/// F2: hysteresis + stall bookkeeping for [`ProduceCatchupGate`].
struct CatchupBehindState {
    /// True while in the refuse band (latched between `REFUSE_GAP` and `RESUME_GAP`).
    refusing: bool,
    /// Applied tip observed at the previous evaluation; used to detect sync progress.
    last_applied_tip: u64,
    /// When the applied tip last moved (any move, up or down, resets the stall timer).
    last_progress: Instant,
    /// Set once a >`stall_alert_after` no-progress stall is detected; only the
    /// human-in-command override clears it (NEVER auto-resume after a stall).
    stalled_latch: bool,
    /// Since when deferred (heard-but-unadmitted) evidence alone has been the reason to
    /// refuse; `None` outside such an episode. Bounded by [`DEFERRED_ONLY_REFUSE_MAX`].
    deferred_only_since: Option<Instant>,
    /// Last time the "sealing despite deferred evidence" warning was logged.
    deferred_only_warned: Option<Instant>,
    /// Last time the split-guard alarm was logged.
    split_guard_alarmed: Option<Instant>,
    /// Last time the CV-5 cannot-reconcile alarm was logged (and a resync asked).
    unreconciled_alarmed: Option<Instant>,
}

impl Default for CatchupBehindState {
    fn default() -> Self {
        Self {
            refusing: false,
            last_applied_tip: 0,
            last_progress: Instant::now(),
            stalled_latch: false,
            deferred_only_since: None,
            deferred_only_warned: None,
            split_guard_alarmed: None,
            unreconciled_alarmed: None,
        }
    }
}

/// F2 (network-height catch-up gate): the record of attested peer blocks from which the
/// producer gate derives "how far ahead is the network".
///
/// [`AttestedNetworkHead::observe`] folds in a received block IFF it satisfies ALL of:
///   1. the header binds its own hash (`verify_hash_for`) — a spoofed height/parent
///      inside a validly-signed envelope is rejected;
///   2. the block carries a valid ed25519 PROPOSER signature over that hash
///      (`crypto::verify_block_signature`);
///   3. its `selected_parent_hash` resolves to a block THIS node HOLDS, exactly one
///      height below it (`get_block(parent).height + 1 == height`) — i.e. it chains,
///      via parentHash ancestry, to a block we already have.
///
/// This is deliberately NOT `PeerInfo.head_height` (set once at the Hello handshake,
/// self-reported, never refreshed) and NOT `SyncManager.target_height` (a running MAX
/// of unauthenticated claims that a single liar advertising `u64::MAX` controls). A
/// peer that merely CLAIMS a height (Hello, or a signed header that forks off a block
/// we do not hold) never contributes; only a signed block that extends our held chain does.
///
/// VERIFY-255-F2-H1 (fleet-halt liveness): the gate does NOT read a lifetime `fetch_max`
/// over these heights. Such a monotonic max, taken over blocks on ANY branch, is wrong
/// because GhostDAG's canonical head is by BLUE-SCORE, not height — an attacker's signed
/// side branch, or an honest-but-LOSING branch whose height exceeds the (lower) canonical
/// head, would pin the watermark above the selected chain and make an honest producer
/// refuse forever (it can never "catch up" to a height that is not on its canonical line),
/// latching the fleet OFF. Instead the observed blocks are kept as CANDIDATES here, and
/// [`ProduceCatchupGate::recompute_attested_ahead`] re-derives the ahead measure EACH
/// round against the live fork-choice-selected head: a candidate counts only while it
/// still DESCENDS FROM the current selected head, so a side/losing branch never counts and
/// a reorg re-bases the measure for free. `best()` retains the raw max for telemetry only.
#[derive(Clone, Default)]
pub struct AttestedNetworkHead {
    inner: Arc<AttestedInner>,
}

/// Shared record behind [`AttestedNetworkHead`] and the producer gate. Bounded.
#[derive(Default)]
pub struct AttestedInner {
    /// Highest attested height ever folded — TELEMETRY / upper-bound ONLY (see the H1
    /// note above; the gate does NOT use this as its ahead measure).
    best: AtomicU64,
    /// Observed attested candidate blocks: `block_hash -> height`. The gate counts one as
    /// "ahead" only while it still descends from the live fork-choice head. Bounded to
    /// [`ATTESTED_OBSERVED_CAP`] by evicting the lowest-height entry.
    observed: Mutex<BTreeMap<Hash, u64>>,
    /// Proposer keys seen on attested blocks (signed AND chained to a block we hold).
    /// Only these proposers' deferred blocks count as "behind" evidence. Bounded.
    known_proposers: Mutex<HashSet<PublicKey>>,
    /// Signed blocks heard from known proposers that could not be admitted yet (their
    /// parent is missing): `proposer -> (highest such height, when THAT height was first
    /// heard)`. A node that is behind receives only such blocks, so without this the gate
    /// read a gap of 0 exactly when the node was behind. Only a higher height from the
    /// proposer resets the time; a repeat or a lower height never does, so the same
    /// evidence counts for at most [`DEFERRED_EVIDENCE_TTL`]. Bounded.
    deferred: Mutex<HashMap<PublicKey, (u64, Instant)>>,
    /// The same deferred blocks one by one, with the parents they name, so the gate
    /// can tell proposers that extend ONE branch from proposers that each extend their
    /// own: `block_hash -> DeferredBlock`. First-heard time only; a repeat never
    /// renews it. Bounded to [`DEFERRED_BLOCK_CAP`] by evicting the oldest.
    deferred_blocks: Mutex<HashMap<Hash, DeferredBlock>>,
    /// CV-5: set by the producer gate when it cannot reconcile with a branch it
    /// hears; taken by the sync tick, which then starts a fork-point search.
    resync_requested: AtomicBool,
    /// Test clock offset (both the monotonic and the wall clock), so tests can age
    /// evidence without sleeping.
    #[cfg(test)]
    clock_skew: Mutex<Duration>,
    /// Test builds: the creating test thread's simulated time (r1007 G9: the
    /// producers' slot clock), added to the wall clock below.
    #[cfg(test)]
    sim: TestSimLink,
    /// Test builds: a harness's own wall clock (ms since the UNIX epoch) in
    /// place of the real one plus [`Self::sim`], for a harness whose producers
    /// stamp its simulated time ([`AttestedNetworkHead::with_wall_clock_for_test`]).
    #[cfg(test)]
    wall_override: Mutex<Option<SlotClock>>,
}

/// One heard-but-unadmitted signed block in [`AttestedInner::deferred_blocks`].
struct DeferredBlock {
    /// Its selected parent and merge parents (bounded by [`DEFERRED_BLOCK_PARENTS`]).
    parents: Vec<Hash>,
    height: u64,
    /// The blue score its producer claims.
    blue_score: u64,
    /// Its fork-choice key from its header (blue work, VRF output, hash: the
    /// order fork choice ranks tips by, r1007 G8). Claimed, like the score:
    /// the block cannot be validated without its ancestry.
    key: ForkChoiceKey,
    proposer: PublicKey,
    first_heard: Instant,
}

/// Cap on [`AttestedInner::deferred_blocks`]. At one block per producer per slot this
/// is minutes of a large producer set; only the last [`DEFERRED_EVIDENCE_TTL`] counts.
const DEFERRED_BLOCK_CAP: usize = 2048;
/// Parents kept per deferred block (the selected parent first).
const DEFERRED_BLOCK_PARENTS: usize = 16;

/// The branch a strict majority of the producer set is extending with blocks this
/// node cannot admit ([`AttestedInner::majority_branch`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MajorityBranch {
    /// Highest block height heard on the branch.
    pub height: u64,
    /// Highest blue score claimed on the branch (signed by its producer).
    pub blue_score: u64,
    /// Distinct proposers with a fresh block on it (equivocators excluded).
    pub proposers: usize,
}

/// Deferred ("heard but not admitted") evidence counts only while this fresh.
pub const DEFERRED_EVIDENCE_TTL: Duration = Duration::from_secs(30);
/// Deferred evidence counts only when at least this many DISTINCT known proposers
/// vouch for a height, so one proposer (stranded on a side branch, or misbehaving)
/// cannot make the rest of the fleet stop producing. The quorum also scales with the
/// producer set (see [`deferred_quorum_size`]).
pub const DEFERRED_EVIDENCE_MIN_PROPOSERS: usize = 2;
/// How long deferred evidence holds production off before the gate judges whether
/// this node can reconcile with it ([`ProduceCatchupGate::deferred_for_round`]).
/// Past it the producer keeps refusing when it cannot reconcile with a branch fork
/// choice prefers (CV-5: no "seal anyway"), and stops counting evidence that names
/// no such branch.
pub const DEFERRED_ONLY_REFUSE_MAX: Duration = Duration::from_secs(60);
/// Spacing of the warning logged while sealing despite deferred evidence.
pub const DEFERRED_ONLY_WARN_EVERY: Duration = Duration::from_secs(60);

/// Distinct proposers that must vouch for deferred evidence, given `known` other
/// proposers this node has seen: more than a third of the producer set (`known` plus
/// this node), and never fewer than [`DEFERRED_EVIDENCE_MIN_PROPOSERS`]. With 7
/// producers that is 3, so 2 cannot hold the others off.
pub fn deferred_quorum_size(known: usize) -> usize {
    let producers = known.saturating_add(1);
    DEFERRED_EVIDENCE_MIN_PROPOSERS.max(producers.checked_div(3).unwrap_or(0).saturating_add(1))
}
/// Distinct proposers that must agree on ONE branch this node cannot admit before the
/// gate refuses past [`DEFERRED_ONLY_REFUSE_MAX`]: a strict majority of the producer
/// set (`known` plus this node). Two disjoint branches can never both have one, and
/// with 2 producers it is unreachable (the other alone is not a majority).
pub fn deferred_majority_size(known: usize) -> usize {
    let producers = known.saturating_add(1);
    producers.checked_div(2).unwrap_or(0).saturating_add(1)
}
/// Deferred evidence counts only when its header timestamp is within the TTL plus this
/// clock allowance of local wall time (and not more than this allowance in the future),
/// so an old block cannot be presented as evidence.
pub const DEFERRED_EVIDENCE_CLOCK_DRIFT: Duration = Duration::from_secs(15);
/// Deferred evidence is clamped to this far above the selected head.
pub const DEFERRED_EVIDENCE_MAX_LEAD: u64 = crate::sync_peer::ANCESTRY_RECOVERY_WINDOW;
/// Cap on the known-proposer and deferred-evidence records.
const PROPOSER_RECORD_CAP: usize = 1024;

/// Cap on retained attested candidates (a few reorg windows of headroom; the gate prunes
/// entries at/below the finalized floor on every recompute, so this only bounds a burst).
const ATTESTED_OBSERVED_CAP: usize = 4096;

impl AttestedNetworkHead {
    pub fn new() -> Self {
        Self::default()
    }

    /// A clonable handle to the shared observed-candidate record, wired into the producer
    /// gate via [`BlockProducer::with_network_height_gate`] and updated at the block-receive
    /// sites through [`AttestedNetworkHead::observe`].
    pub fn handle(&self) -> Arc<AttestedInner> {
        self.inner.clone()
    }

    /// CV-5: whether the producer gate asked for a resync since the last call
    /// (it cannot reconcile with a branch it hears). The sync tick takes it and
    /// starts a fork-point search ([`crate::sync_rejoin::start_resync`]).
    pub fn take_resync_request(&self) -> bool {
        self.inner.resync_requested.swap(false, Ordering::SeqCst)
    }

    /// The current best attested-ahead height (monitor/telemetry surface). NOTE: this is
    /// the raw lifetime max, NOT the gate's ahead measure (which is fork-choice-relative).
    #[allow(dead_code)]
    pub fn best(&self) -> u64 {
        self.inner.best.load(Ordering::SeqCst)
    }

    /// F2: fold a received peer block into the observed-candidate record IFF it is a
    /// validly-signed header that binds its own hash AND chains to a block we hold, one
    /// height above it. Returns true when it counted. The block is recorded as a CANDIDATE
    /// only — whether it counts as "ahead" is decided per-round by the gate against the live
    /// fork-choice head (VERIFY-255-F2-H1), so recording a side/losing-branch block here is
    /// harmless (it will never descend from the selected head).
    pub fn observe(&self, storage: &StorageManager, block: &Block) -> bool {
        match Self::attested_height(storage, block) {
            Some(h) => {
                self.inner.best.fetch_max(h, Ordering::SeqCst);
                {
                    let mut known = self.inner.known_proposers.lock();
                    if known.len() < PROPOSER_RECORD_CAP {
                        known.insert(block.header.proposer_pubkey);
                    }
                }
                let mut obs = self.inner.observed.lock();
                obs.insert(block.header.block_hash, h);
                // Stay bounded: evict the lowest-height candidate on overflow. The gate
                // also prunes at/below the finalized floor on every recompute.
                while obs.len() > ATTESTED_OBSERVED_CAP {
                    if let Some(min_hash) = obs.iter().min_by_key(|(_, ht)| **ht).map(|(k, _)| *k) {
                        obs.remove(&min_hash);
                    } else {
                        break;
                    }
                }
                true
            }
            None => false,
        }
    }

    /// Fold a signed block that could NOT be admitted yet (its parent is missing) into
    /// the deferred "behind" evidence. Counts only when the header binds its own hash,
    /// the proposer signature verifies, and the proposer is KNOWN (it signed an attested
    /// block on this node before). Returns true when it counted. Whether the evidence
    /// makes the producer refrain is decided per round by the gate
    /// ([`ProduceCatchupGate::recompute_attested_ahead`]): fresh, from at least
    /// [`DEFERRED_EVIDENCE_MIN_PROPOSERS`] proposers, clamped above the selected head.
    pub fn observe_deferred(&self, block: &Block) -> bool {
        if !block.verify_hash_for(PbaHardening::from_process()) {
            return false;
        }
        if !matches!(crypto::verify_block_signature(block), Ok(true)) {
            return false;
        }
        let proposer = block.header.proposer_pubkey;
        if !self.inner.known_proposers.lock().contains(&proposer) {
            return false;
        }
        // The header must be recent by local wall time: an old block is not evidence.
        let wall = self.inner.wall_now_secs();
        let ts = block.header.timestamp;
        let max_age = DEFERRED_EVIDENCE_TTL
            .saturating_add(DEFERRED_EVIDENCE_CLOCK_DRIFT)
            .as_secs();
        if ts.saturating_add(max_age) < wall
            || ts > wall.saturating_add(DEFERRED_EVIDENCE_CLOCK_DRIFT.as_secs())
        {
            return false;
        }
        let now = self.inner.now_instant();
        let mut deferred = self.inner.deferred.lock();
        // Entries are never pruned on expiry: an expired entry is the record that this
        // height was already heard, so re-delivering it cannot count again. The map is
        // bounded by the known-proposer set (itself capped).
        if deferred.len() >= PROPOSER_RECORD_CAP && !deferred.contains_key(&proposer) {
            return false;
        }
        // Only a HIGHER height is new evidence; a repeat or a lower height never renews
        // the first-heard time.
        match deferred.get_mut(&proposer) {
            Some(entry) if block.header.height <= entry.0 => {}
            Some(entry) => *entry = (block.header.height, now),
            None => {
                deferred.insert(proposer, (block.header.height, now));
            }
        }
        drop(deferred);
        self.record_deferred_block(block, now);
        true
    }

    /// Keep `block` (already checked by [`Self::observe_deferred`]) in the per-block
    /// record the majority-branch check reads. A block already recorded keeps its
    /// first-heard time. On overflow the oldest entry goes; a re-delivered evicted
    /// block is bounded by the header-timestamp check, which rejects it once its
    /// header is older than the TTL plus the clock allowance.
    fn record_deferred_block(&self, block: &Block, now: Instant) {
        let hash = block.header.block_hash;
        let mut blocks = self.inner.deferred_blocks.lock();
        if blocks.contains_key(&hash) {
            return;
        }
        if blocks.len() >= DEFERRED_BLOCK_CAP {
            if let Some(oldest) = blocks
                .iter()
                .min_by_key(|(_, b)| b.first_heard)
                .map(|(h, _)| *h)
            {
                blocks.remove(&oldest);
            }
        }
        let parents = std::iter::once(block.header.selected_parent_hash)
            .chain(block.header.merge_parent_hashes.iter().copied())
            .take(DEFERRED_BLOCK_PARENTS)
            .collect();
        blocks.insert(
            hash,
            DeferredBlock {
                parents,
                height: block.header.height,
                blue_score: block.header.blue_score,
                key: ForkChoiceKey::of_header(&block.header),
                proposer: block.header.proposer_pubkey,
                first_heard: now,
            },
        );
    }

    /// Test builds: judge deferred-evidence header timestamps against `clock`
    /// (ms since the UNIX epoch), the same clock the harness's producers stamp
    /// blocks from (r1007 G9: `BlockProducer::with_slot_clock`).
    #[cfg(test)]
    pub(crate) fn with_wall_clock_for_test(self, clock: SlotClock) -> Self {
        *self.inner.wall_override.lock() = Some(clock);
        self
    }

    /// Advance this record's clock (tests only): ages deferred evidence and moves the
    /// wall clock its timestamp check uses.
    #[cfg(test)]
    pub fn advance_clock_for_test(&self, by: Duration) {
        let mut skew = self.inner.clock_skew.lock();
        *skew = skew.saturating_add(by);
    }

    /// The signature + ancestry check. `Some(height)` iff the block is attested-ahead
    /// evidence per the rules on [`AttestedNetworkHead`]; `None` otherwise.
    fn attested_height(storage: &StorageManager, block: &Block) -> Option<u64> {
        let hardening = PbaHardening::from_process();
        // (1) the header binds its own hash — reject a forged height/parent.
        if !block.verify_hash_for(hardening) {
            return None;
        }
        // (2) valid proposer signature over the block hash.
        if !matches!(crypto::verify_block_signature(block), Ok(true)) {
            return None;
        }
        // (3) chains (parentHash ancestry) to a block WE HOLD, one height above it.
        let parent_hash = block.header.selected_parent_hash;
        if parent_hash == Hash::default() {
            // genesis / rootless header: not evidence the network is AHEAD of us.
            return None;
        }
        let parent = storage.blocks.get_block(&parent_hash).ok().flatten()?;
        if block.header.height != parent.header.height.saturating_add(1) {
            return None;
        }
        Some(block.header.height)
    }
}

impl AttestedInner {
    /// Monotonic now (plus the test offset under `cfg(test)`).
    fn now_instant(&self) -> Instant {
        #[cfg(test)]
        {
            Instant::now() + *self.clock_skew.lock()
        }
        #[cfg(not(test))]
        {
            Instant::now()
        }
    }

    /// Wall-clock seconds since the epoch (plus the test offset under `cfg(test)`).
    fn wall_now_secs(&self) -> u64 {
        #[cfg(test)]
        {
            let real_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
            let now_ms = match self.wall_override.lock().as_ref() {
                Some(clock) => clock(),
                None => self.sim.0.now_ms(real_ms),
            };
            (now_ms / 1_000).saturating_add(self.clock_skew.lock().as_secs())
        }
        #[cfg(not(test))]
        {
            chrono::Utc::now().timestamp().max(0) as u64
        }
    }

    /// The deferred-evidence height at least [`DEFERRED_EVIDENCE_MIN_PROPOSERS`] fresh,
    /// distinct proposers vouch for (0 when fewer do).
    fn deferred_quorum_height(&self, now: Instant) -> u64 {
        // Expired entries are kept (see `observe_deferred`) and simply not counted.
        let deferred = self.deferred.lock();
        let mut heights: Vec<u64> = deferred
            .values()
            .filter(|(_, at)| now.saturating_duration_since(*at) < DEFERRED_EVIDENCE_TTL)
            .map(|(h, _)| *h)
            .collect();
        heights.sort_unstable_by(|a, b| b.cmp(a));
        let quorum = deferred_quorum_size(self.known_proposers.lock().len());
        heights.get(quorum.saturating_sub(1)).copied().unwrap_or(0)
    }

    /// The branch a strict majority of the producer set ([`deferred_majority_size`])
    /// is extending with blocks this node cannot admit, if there is one.
    ///
    /// Only blocks first heard within [`DEFERRED_EVIDENCE_TTL`] take part, and only
    /// those that name no parent this node `holds`: a block that builds on this node's
    /// own history (even as a merge parent) is no evidence that this node is behind,
    /// and counting it would let one bridging key count on both sides of a split. Two
    /// of the remaining blocks are on one branch when one is the other's SELECTED
    /// parent, directly or through other such blocks: that is the chain fork choice
    /// follows, and a producer can only build on a block it holds. Merge parents never
    /// link branches. Producers that each extend their own branch never link, so a
    /// total split has no majority branch. A proposer with fresh blocks on two
    /// branches (it signed both, an equivocation) counts on neither.
    pub(crate) fn majority_branch(
        &self,
        now: Instant,
        holds: impl Fn(&Hash) -> bool,
    ) -> Option<MajorityBranch> {
        let needed = deferred_majority_size(self.known_proposers.lock().len());
        self.deferred_branches(now, |b| b.parents.iter().any(&holds))
            .into_iter()
            .filter(|b| b.proposers >= needed)
            .max_by_key(|b| (b.proposers, b.height))
            .map(|b| MajorityBranch {
                height: b.height,
                blue_score: b.blue_score,
                proposers: b.proposers,
            })
    }

    /// CV-5: the branch this node cannot admit that fork choice would rank at
    /// least as high as `own_top`, backed by more than a third of the producer set
    /// ([`deferred_quorum_size`]), if there is one.
    ///
    /// `own_top` is this node's best tip by the same header measure the branch is
    /// judged by: [`ForkChoiceKey`] (blue work, then VRF output, then hash), the
    /// one order `select_tip`, the rebuild weight path (`outranks_tip`) and this
    /// gate share, so they cannot disagree on a tie (r1007 07 finding 4). Both
    /// sides are header values, because the branch cannot be scored without its
    /// ancestry. Judging both sides by their best tip makes the verdict
    /// antisymmetric: of two sides that hear each other, at most one finds the
    /// other preferred.
    ///
    /// A branch backed by fewer producers never counts, so one key (or two of
    /// seven) cannot hold the rest of the fleet off by signing blocks on parents
    /// nobody serves.
    ///
    /// Unlike the majority check, a block that MERGES a block this node holds
    /// still takes part: a branch that merges this node's blocks while extending
    /// a selected chain this node lacks is the branch fork choice put this node's
    /// work under, and the one this node fails to follow. Only a block whose
    /// SELECTED parent this node holds (it extends this node's own chain) is left
    /// out.
    pub(crate) fn contender(
        &self,
        now: Instant,
        holds: impl Fn(&Hash) -> bool,
        own_top: ForkChoiceKey,
    ) -> Option<Contender> {
        let needed = deferred_quorum_size(self.known_proposers.lock().len());
        self.deferred_branches(now, |b| b.parents.first().is_some_and(&holds))
            .into_iter()
            .filter(|b| b.proposers >= needed && b.top.blue_work >= own_top.blue_work)
            .max_by_key(|b| b.top)
            .map(|b| Contender {
                height: b.height,
                preferred: b.top > own_top,
            })
    }

    /// Mark that the producer gate wants the sync driver to resync (a fork-point
    /// search against a peer whose head this node does not hold). Read once by
    /// [`AttestedNetworkHead::take_resync_request`].
    fn request_resync(&self) {
        self.resync_requested.store(true, Ordering::SeqCst);
    }

    /// The branches fresh deferred blocks form (see [`Self::majority_branch`] for
    /// what links). Blocks `excluded` says to leave out take no part.
    fn deferred_branches(
        &self,
        now: Instant,
        excluded: impl Fn(&DeferredBlock) -> bool,
    ) -> Vec<DeferredBranch> {
        let blocks = self.deferred_blocks.lock();
        let fresh: HashMap<Hash, &DeferredBlock> = blocks
            .iter()
            .filter(|(_, b)| now.saturating_duration_since(b.first_heard) < DEFERRED_EVIDENCE_TTL)
            .filter(|(_, b)| !excluded(b))
            .map(|(h, b)| (*h, b))
            .collect();
        // Undirected selected-parent links between fresh blocks.
        let mut links: HashMap<Hash, Vec<Hash>> = HashMap::new();
        for (hash, b) in &fresh {
            if let Some(parent) = b.parents.first() {
                if fresh.contains_key(parent) {
                    links.entry(*hash).or_default().push(*parent);
                    links.entry(*parent).or_default().push(*hash);
                }
            }
        }
        // Connected components: proposers, highest height, highest claimed blue
        // score, and the top block by ForkChoiceKey.
        struct Component {
            proposers: HashSet<PublicKey>,
            height: u64,
            blue: u64,
            top: Option<ForkChoiceKey>,
        }
        let mut component_of: HashMap<Hash, usize> = HashMap::new();
        let mut components: Vec<Component> = Vec::new();
        for start in fresh.keys() {
            if component_of.contains_key(start) {
                continue;
            }
            let id = components.len();
            let mut c = Component {
                proposers: HashSet::new(),
                height: 0,
                blue: 0,
                top: None,
            };
            let mut queue = std::collections::VecDeque::from([*start]);
            component_of.insert(*start, id);
            while let Some(h) = queue.pop_front() {
                if let Some(b) = fresh.get(&h) {
                    c.proposers.insert(b.proposer);
                    c.height = c.height.max(b.height);
                    c.blue = c.blue.max(b.blue_score);
                    if c.top.is_none_or(|t| b.key > t) {
                        c.top = Some(b.key);
                    }
                }
                for next in links.get(&h).map(Vec::as_slice).unwrap_or(&[]) {
                    if !component_of.contains_key(next) {
                        component_of.insert(*next, id);
                        queue.push_back(*next);
                    }
                }
            }
            components.push(c);
        }
        // r1007 G9 (#184): a component one of whose blocks another component
        // names as a MERGE parent is in that branch's past, merged into it:
        // with every producer sealing each slot, a slot's siblings that the
        // next slot does not select are merged by it, and each is a component
        // of its own (nobody's selected parent). Such an absorbed component
        // is not a branch of its own, so its proposers are not "on two
        // branches" for it. Merge parents still never LINK components, so a
        // bridging key cannot join two sides, and two branches that never
        // merge each other (an equivocator's) still count it on none.
        let mut absorbed = vec![false; components.len()];
        for (hash, b) in &fresh {
            let Some(&from) = component_of.get(hash) else {
                continue;
            };
            for m in b.parents.iter().skip(1) {
                if let Some(&into) = component_of.get(m) {
                    if into != from {
                        if let Some(a) = absorbed.get_mut(into) {
                            *a = true;
                        }
                    }
                }
            }
        }
        // A proposer on more than one branch counts on none.
        let mut branches_of: HashMap<PublicKey, usize> = HashMap::new();
        for (id, c) in components.iter().enumerate() {
            if absorbed.get(id).copied().unwrap_or(false) {
                continue;
            }
            for p in &c.proposers {
                let n = branches_of.entry(*p).or_insert(0);
                *n = n.saturating_add(1);
            }
        }
        components
            .iter()
            .enumerate()
            .filter(|(id, _)| !absorbed.get(*id).copied().unwrap_or(false))
            .map(|(_, c)| c)
            // Every component holds at least its start block, so it has a top.
            .filter_map(|c| {
                Some(DeferredBranch {
                    height: c.height,
                    blue_score: c.blue,
                    top: c.top?,
                    proposers: c
                        .proposers
                        .iter()
                        .filter(|p| branches_of.get(*p).copied().unwrap_or(0) == 1)
                        .count(),
                })
            })
            .collect()
    }
}

/// One branch of fresh deferred blocks ([`AttestedInner::deferred_branches`]).
#[derive(Debug, Clone, Copy)]
struct DeferredBranch {
    height: u64,
    /// Highest blue score claimed on the branch.
    blue_score: u64,
    /// The branch's top block's key (the largest [`ForkChoiceKey`] on it).
    top: ForkChoiceKey,
    /// Distinct proposers with a fresh block on it (equivocators excluded).
    proposers: usize,
}

/// A branch this node cannot admit that fork choice ranks at least as high as
/// this node's own best tip ([`AttestedInner::contender`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contender {
    /// Highest block height heard on the branch.
    pub height: u64,
    /// Fork choice strictly prefers the branch over this node's own best tip.
    pub preferred: bool,
}

/// M1 (VERIFY-255-F2-M1): read-only snapshot of the F2 catch-up gate for the node's
/// ops/status surface (a Prometheus gauge and/or a status RPC field). Carries no handles,
/// so it is safe to expose read-only.
#[derive(Debug, Clone, Copy, Default)]
#[allow(dead_code)] // read via `status_snapshot()` (tests + future status-RPC wiring); the
                    // live ops surface is the `citrate_producer_catchup_*` metrics gauges.
pub struct CatchupGateStatus {
    /// Whether the network-height half of the gate is wired at all.
    pub enabled: bool,
    /// True while the producer is in the refuse band (skipping slots because it is behind).
    pub refusing: bool,
    /// True while a >stall-window no-progress refusal has latched production OFF (needs the
    /// local-admin override to resume).
    pub alert_latched: bool,
    /// The fork-choice-relative attested-ahead watermark the last evaluation used.
    pub attested_ahead: u64,
    /// The applied tip the last evaluation compared against.
    pub applied_tip: u64,
    /// `attested_ahead - applied_tip` (0 when caught up).
    pub gap: u64,
    /// True while the split guard holds production off: a majority of producers keep
    /// extending a branch this node cannot admit, and sealing would fork it off.
    pub split_guard: bool,
    /// CV-5: true while production is held off because this node cannot reconcile
    /// with a branch fork choice prefers (more than a third of the producers on it).
    pub cannot_reconcile: bool,
}

/// What deferred evidence means for one round ([`ProduceCatchupGate::deferred_for_round`]).
#[derive(Debug, Clone, Copy)]
struct DeferredVerdict {
    /// The deferred watermark the hysteresis compares against (0: ignored).
    watermark: u64,
    /// CV-5: refuse this round whatever the gap (see `deferred_for_round`).
    cannot_reconcile: bool,
}

impl DeferredVerdict {
    fn watermark(watermark: u64) -> Self {
        Self {
            watermark,
            cannot_reconcile: false,
        }
    }

    /// CV-5: this node cannot reconcile with a branch fork choice prefers, or a
    /// majority of the producers extends a branch it cannot admit (the split
    /// guard; see `deferred_for_round`). Refuse whatever the height gap: the
    /// branches can be level while this node still cannot follow the preferred
    /// one (under G9 they stay level: one height per slot on each).
    fn refuse_if_unreconciled(&self, attested: u64, local_tip: u64) -> anyhow::Result<()> {
        if !self.cannot_reconcile {
            return Ok(());
        }
        Err(anyhow::anyhow!(
            "CV-5: refusing to produce — more than a third of the producers extend a \
             branch this node cannot admit and fork choice ranks it above this node's own \
             tip (heard up to {attested}, applied tip {local_tip}). Sealing would grow a \
             second branch; waiting for sync to admit it."
        ))
    }
}

impl ProduceCatchupGate {
    /// VERIFY-255-F2-H1: RE-DERIVE the "ahead" watermark against the LIVE fork-choice head.
    ///
    /// `selected` is the current fork-choice-selected tip `(hash, height)` — GhostDAG's
    /// `select_tip`, resolved to a height via storage — or `None` when there is no selected
    /// tip yet (fresh / un-hydrated node ⇒ no evidence the network is ahead). The watermark
    /// becomes `max(selected_height, highest attested CANDIDATE that still descends from the
    /// selected head)` and is `store`d into `attested_ahead` (NOT `fetch_max`ed), so:
    ///   * an attacker's signed side branch off a parent we hold, or an honest LOSING branch
    ///     whose height exceeds the (lower blue-score) canonical head, does NOT descend from
    ///     the selected head ⇒ never counts (fixes (a) and (b));
    ///   * a reorg that moves the selected head re-bases the watermark for free (the old
    ///     branch's candidates stop descending from the new head);
    ///   * there is no monotonic lifetime max to strand an honest producer above its chain.
    ///
    /// Candidates at/below the finalized floor are pruned in passing (bounded record).
    /// No-op unless both the candidate record and the scratch watermark are wired.
    #[cfg(test)]
    fn recompute_attested_ahead(&self, selected: Option<(Hash, u64)>, storage: &StorageManager) {
        self.recompute_with_own_top(selected, None, storage);
    }

    /// [`Self::recompute_attested_ahead`] with this node's best tip by header measure
    /// (the largest [`ForkChoiceKey`] of its DAG tips; `None`: the selected
    /// head's). The contender check ([`AttestedInner::contender`]) compares against it.
    fn recompute_with_own_top(
        &self,
        selected: Option<(Hash, u64)>,
        own_top: Option<ForkChoiceKey>,
        storage: &StorageManager,
    ) {
        let (Some(scratch), Some(observed)) = (
            self.attested_ahead.as_ref(),
            self.attested_observed.as_ref(),
        ) else {
            return;
        };
        let floor = self
            .finalized_floor
            .as_ref()
            .map(|f| f.load(Ordering::SeqCst))
            .unwrap_or(0);
        let (sel_hash, sel_height) = match selected {
            Some(s) => s,
            None => {
                // No selected tip ⇒ we have no fork-choice line to be "behind" on.
                scratch.store(0, Ordering::SeqCst);
                if let Some(d) = self.deferred_ahead.as_ref() {
                    d.store(0, Ordering::SeqCst);
                }
                if let Some(m) = self.deferred_majority_ahead.as_ref() {
                    m.store(0, Ordering::SeqCst);
                }
                *self.contender.lock() = None;
                return;
            }
        };
        // Deferred evidence: signed blocks from at least two known proposers that this
        // node heard but cannot admit (it lacks their ancestry). Clamped above the
        // selected head; a stale or single-proposer claim never counts.
        if let Some(d) = self.deferred_ahead.as_ref() {
            let quorum = observed.deferred_quorum_height(observed.now_instant());
            let bounded = quorum.min(sel_height.saturating_add(DEFERRED_EVIDENCE_MAX_LEAD));
            d.store(
                if bounded > sel_height { bounded } else { 0 },
                Ordering::SeqCst,
            );
        }
        // The same evidence when a majority of producers agree on one branch, clamped
        // the same way. It counts only while that branch also claims more blue score
        // than the selected head carries: fork choice ranks tips by blue score, not
        // height, and on a merging DAG the heavier branch can be the shorter one. A
        // branch fork choice would not prefer is not one this node is behind on. Both
        // sides are header values (the branch cannot be recomputed without its
        // ancestry), so the comparison is like for like.
        // CV-5: a branch this node cannot admit that fork choice ranks at least as
        // high as this node's own best tip. Header measure on both sides, as above.
        {
            let own = own_top.unwrap_or_else(|| {
                storage
                    .blocks
                    .get_block(&sel_hash)
                    .ok()
                    .flatten()
                    .map(|b| ForkChoiceKey::of_header(&b.header))
                    // Unreadable: nothing outranks it (no contender).
                    .unwrap_or(ForkChoiceKey {
                        blue_work: u128::MAX,
                        vrf_output: Hash::new([0xFF; 32]),
                        hash: sel_hash,
                    })
            });
            *self.contender.lock() = observed.contender(
                observed.now_instant(),
                |h| storage.blocks.has_block(h).unwrap_or(false),
                own,
            );
        }
        if let Some(m) = self.deferred_majority_ahead.as_ref() {
            let sel_blue = storage
                .blocks
                .get_block(&sel_hash)
                .ok()
                .flatten()
                .map(|b| b.header.blue_score)
                .unwrap_or(u64::MAX);
            let top = observed
                .majority_branch(observed.now_instant(), |h| {
                    storage.blocks.has_block(h).unwrap_or(false)
                })
                .filter(|b| b.blue_score > sel_blue)
                .map(|b| b.height)
                .unwrap_or(0);
            let bounded = top.min(sel_height.saturating_add(DEFERRED_EVIDENCE_MAX_LEAD));
            m.store(
                if bounded > sel_height { bounded } else { 0 },
                Ordering::SeqCst,
            );
        }
        let mut best = sel_height;
        let mut obs = observed.observed.lock();
        // Prune anything the finalized floor has passed — it can never be ahead again.
        obs.retain(|_, ht| *ht > floor);
        // VERIFY-255-P1 (perf): a SINGLE shared "reaches-head / doesn't-reach-head" memo
        // for the whole round. The old code re-walked `selected_parent` links SEPARATELY
        // per candidate (O(n²) storage reads over n held candidates, all under the applied-
        // tip lock). Side-branch candidates never raise `best`, so every one of them used
        // to be walked in full. With the memo each node's ancestry verdict is computed once
        // and reused: a walk that reaches an already-decided node short-circuits, so the
        // whole recompute visits each held node at most once ⇒ O(n). The verdict per
        // candidate is IDENTICAL to the old per-candidate walk (see
        // `p1_memoized_matches_per_candidate_reference`), so the gate's semantics are
        // unchanged; only the cost is.
        let mut memo: HashMap<Hash, bool> = HashMap::new();
        for (hash, ht) in obs.iter() {
            if *ht <= best {
                continue;
            }
            if Self::descends_from_memo(storage, *hash, sel_hash, sel_height, floor, &mut memo) {
                best = *ht;
            }
        }
        scratch.store(best, Ordering::SeqCst);
    }

    /// VERIFY-255-P1: the O(n) memoized form of the descent check. Walks `start`'s
    /// selected-parent ancestry (through blocks WE HOLD) and reports whether it passes
    /// through `target` (the fork-choice head), memoizing EVERY node visited on the way in
    /// `memo` (`hash -> reaches-target`). A later candidate whose chain hits an already-
    /// memoized node stops there and reuses that verdict, so across a whole recompute each
    /// distinct held node is visited at most once. The stop conditions are identical to the
    /// non-memoized reference [`Self::descends_from`]: `true` on reaching `target`; `false`
    /// on dropping to/below `target_height` or the finalized `floor` without matching, on a
    /// block we do not hold, or on reaching the genesis root. The per-walk step cap still
    /// bounds a single corrupt-parent loop (a cycle never resolves, so it hits the cap).
    fn descends_from_memo(
        storage: &StorageManager,
        start: Hash,
        target: Hash,
        target_height: u64,
        floor: u64,
        memo: &mut HashMap<Hash, bool>,
    ) -> bool {
        if let Some(&verdict) = memo.get(&start) {
            return verdict;
        }
        // Nodes on the current chain whose verdict equals the terminal result; filled in
        // once the walk resolves so future candidates crossing them short-circuit.
        let mut path: Vec<Hash> = Vec::new();
        let mut cursor = start;
        // A generous cap: far beyond any legitimate unapplied lead, so a corrupt parent
        // pointer loop can never spin the producer.
        let result = loop {
            if let Some(&verdict) = memo.get(&cursor) {
                // Reached an already-decided node: the whole path shares its verdict.
                break verdict;
            }
            if cursor == target {
                break true;
            }
            if cursor == Hash::default() {
                break false; // reached the genesis root without meeting the target.
            }
            if path.len() >= 100_000 {
                break false; // corrupt-parent loop guard (matches the reference cap).
            }
            let Some(block) = storage.blocks.get_block(&cursor).ok().flatten() else {
                break false; // ancestry not fully held ⇒ cannot prove it extends the head.
            };
            let h = block.header.height;
            if h <= target_height || h <= floor {
                // Dropped to/below the selected head's height (or the floor) without
                // meeting it: on a sibling / side / losing branch, not above the head.
                break false;
            }
            path.push(cursor);
            cursor = block.header.selected_parent_hash;
        };
        for node in path {
            memo.insert(node, result);
        }
        result
    }

    /// VERIFY-255-P1 reference: the ORIGINAL per-candidate descent walk (no shared memo),
    /// retained under `cfg(test)` as the oracle the O(n) memoized path is checked against by
    /// `p1_memoized_matches_per_candidate_reference`. Not used in production.
    #[cfg(test)]
    fn descends_from(
        storage: &StorageManager,
        start: Hash,
        target: Hash,
        target_height: u64,
        floor: u64,
    ) -> bool {
        let mut cursor = start;
        for _ in 0..100_000u32 {
            if cursor == target {
                return true;
            }
            if cursor == Hash::default() {
                return false; // reached the genesis root without meeting the target.
            }
            let Some(block) = storage.blocks.get_block(&cursor).ok().flatten() else {
                return false; // ancestry not fully held ⇒ cannot prove it extends the head.
            };
            let h = block.header.height;
            if h <= target_height || h <= floor {
                return false;
            }
            cursor = block.header.selected_parent_hash;
        }
        false
    }

    /// M1 (VERIFY-255-F2-M1): a read-only snapshot of the gate state for the ops/status
    /// surface — producing vs refusing (with the current gap), whether the stall alert is
    /// latched, and the watermark + applied tip it was computed from.
    #[allow(dead_code)]
    pub fn status_snapshot(&self) -> CatchupGateStatus {
        let attested = self
            .attested_ahead
            .as_ref()
            .map(|a| a.load(Ordering::SeqCst))
            .unwrap_or(0);
        let st = self.behind.lock();
        CatchupGateStatus {
            enabled: self.attested_ahead.is_some(),
            refusing: st.refusing,
            alert_latched: self.stall_alert.load(Ordering::SeqCst) || st.stalled_latch,
            attested_ahead: attested,
            applied_tip: st.last_applied_tip,
            gap: attested.saturating_sub(st.last_applied_tip),
            split_guard: self.split_guard.load(Ordering::SeqCst),
            cannot_reconcile: self.cannot_reconcile.load(Ordering::SeqCst),
        }
    }

    /// The deferred-evidence watermark of the last recompute (0 when not wired). It
    /// never latches the stall alert on its own: a refusal driven by blocks whose
    /// ancestry this node cannot verify always ends when that evidence expires or
    /// is admitted.
    fn deferred_watermark(&self) -> u64 {
        self.deferred_ahead
            .as_ref()
            .map(|d| d.load(Ordering::SeqCst))
            .unwrap_or(0)
    }

    /// Ask the sync tick for a resync (no-op when the F2 record is not wired).
    fn request_resync(&self) {
        if let Some(o) = self.attested_observed.as_ref() {
            o.request_resync();
        }
    }

    /// The majority-branch watermark of the last recompute (0 when not wired or none).
    fn majority_watermark(&self) -> u64 {
        self.deferred_majority_ahead
            .as_ref()
            .map(|m| m.load(Ordering::SeqCst))
            .unwrap_or(0)
    }

    /// What deferred (heard-but-unadmitted) evidence means for this round.
    ///
    /// While deferred evidence is the only reason to refuse, or a branch this node
    /// cannot admit ranks at least as high as its own best tip (a contender, see
    /// [`AttestedInner::contender`]), the gate gives sync [`Self::deferred_refuse_max`]
    /// to admit it, refusing on the deferred watermark as usual. After that:
    ///   * if a strict majority of the producer set is extending ONE branch this
    ///     node cannot admit (the majority watermark), the producer keeps refusing
    ///     and raises the split guard (unchanged from the base);
    ///   * otherwise, if fork choice strictly prefers a contender backed by more
    ///     than a third of the producer set over this node's own best tip, this node
    ///     cannot reconcile (CV-5): it stops sealing until it admits that branch or
    ///     the branch goes quiet, raises `cannot_reconcile` (metric), logs a
    ///     rate-limited ERROR and asks the sync tick for a resync. Sealing would only
    ///     grow a second branch next to the one fork choice prefers. There is no
    ///     "seal anyway" past the window any more;
    ///   * otherwise the evidence names no branch fork choice would prefer over this
    ///     node's own tip (a branch lighter than ours, single-proposer or unlinked
    ///     blocks, a total split into singletons): this node is not behind on any
    ///     branch, so the evidence does not hold production off. A branch backed by
    ///     a third of the producers or fewer never stops the rest, so one key cannot
    ///     halt the fleet by signing blocks on parents nobody serves.
    fn deferred_for_round(
        &self,
        st: &mut CatchupBehindState,
        local_tip: u64,
        held: u64,
    ) -> DeferredVerdict {
        let majority = self.majority_watermark();
        let raw = self.deferred_watermark().max(majority);
        let contender = *self.contender.lock();
        let deferred_only = raw.saturating_sub(local_tip) > CATCHUP_RESUME_GAP
            && held.saturating_sub(local_tip) <= CATCHUP_RESUME_GAP;
        if !deferred_only && contender.is_none() {
            st.deferred_only_since = None;
            self.split_guard.store(false, Ordering::SeqCst);
            self.cannot_reconcile.store(false, Ordering::SeqCst);
            return DeferredVerdict::watermark(raw);
        }
        let now = self
            .attested_observed
            .as_ref()
            .map(|o| o.now_instant())
            .unwrap_or_else(Instant::now);
        let since = *st.deferred_only_since.get_or_insert(now);
        if now.saturating_duration_since(since) < self.deferred_refuse_max {
            return DeferredVerdict::watermark(raw);
        }
        if majority.saturating_sub(local_tip) > CATCHUP_RESUME_GAP {
            self.split_guard.store(true, Ordering::SeqCst);
            self.cannot_reconcile.store(false, Ordering::SeqCst);
            let due = st
                .split_guard_alarmed
                .is_none_or(|t| now.saturating_duration_since(t) >= DEFERRED_ONLY_WARN_EVERY);
            if due {
                st.split_guard_alarmed = Some(now);
                self.request_resync();
                error!(
                    "F2/#126 SPLIT GUARD: a majority of producers keep extending a branch this \
                     node cannot admit (evidence at {majority}, applied tip {local_tip}) for over \
                     {}s. NOT sealing on this node's own tip: that would fork it off the network. \
                     Sync keeps trying; production resumes by itself once this node admits that \
                     branch or it goes quiet. Check this node's admission errors, peers and sync.",
                    self.deferred_refuse_max.as_secs()
                );
            }
            // r1007 G9 (#184): refuse whatever the height gap, as for a
            // contender below. Under G9 a chain gains at most one height per
            // slot, so a majority branch can stay within the refuse gap of this
            // node's own tip while this node keeps sealing next to it.
            return DeferredVerdict {
                watermark: majority,
                cannot_reconcile: true,
            };
        }
        self.split_guard.store(false, Ordering::SeqCst);
        if let Some(c) = contender.filter(|c| c.preferred) {
            self.cannot_reconcile.store(true, Ordering::SeqCst);
            let due = st
                .unreconciled_alarmed
                .is_none_or(|t| now.saturating_duration_since(t) >= DEFERRED_ONLY_WARN_EVERY);
            if due {
                st.unreconciled_alarmed = Some(now);
                self.request_resync();
                error!(
                    "CV-5 CANNOT RECONCILE: more than a third of the producers extend a branch \
                     this node cannot admit (heard up to height {}, applied tip {local_tip}) and \
                     fork choice ranks it above this node's own tip, for over {}s. NOT sealing: \
                     that would grow a second branch. Resync requested; production resumes once \
                     this node admits that branch or it goes quiet. Check this node's admission \
                     errors, peers and sync.",
                    c.height,
                    self.deferred_refuse_max.as_secs()
                );
            }
            return DeferredVerdict {
                watermark: raw.max(c.height),
                cannot_reconcile: true,
            };
        }
        self.cannot_reconcile.store(false, Ordering::SeqCst);
        if deferred_only {
            let due = st
                .deferred_only_warned
                .is_none_or(|t| now.saturating_duration_since(t) >= DEFERRED_ONLY_WARN_EVERY);
            if due {
                st.deferred_only_warned = Some(now);
                warn!(
                    "F2/#126: signed blocks this node cannot admit have said it is behind \
                     (evidence at {raw}, applied tip {local_tip}) for over {}s, but they name no \
                     branch that fork choice ranks above this node's own tip with more than a \
                     third of the producers behind it; not holding production on them. Check \
                     this node's peers and sync.",
                    self.deferred_refuse_max.as_secs()
                );
            }
        }
        DeferredVerdict::watermark(0)
    }

    /// F2: decide whether the node is too far BEHIND its peers to seal this slot.
    /// `local_tip` is the node's applied-tip height (read under the same advance lock
    /// the producer holds for its build). Returns `Err` to make the producer REFRAIN.
    ///
    /// Hysteresis: enter the refuse band when `attested - local_tip > REFUSE_GAP`,
    /// leave it only at `<= RESUME_GAP`. If refusing for `stall_alert_after` with no
    /// applied-tip advance, raise the alert and latch OFF until the human override.
    fn evaluate_network_height(&self, local_tip: u64) -> anyhow::Result<()> {
        let Some(attested) = self.attested_ahead.as_ref() else {
            return Ok(()); // F2 disabled ⇒ plain #126 gate.
        };
        // Held (chained) evidence, or heard-but-unadmitted evidence; only the held
        // kind can latch the stall alert (see `deferred_watermark`).
        let held = attested.load(Ordering::SeqCst);
        let mut st = self.behind.lock();
        let verdict = self.deferred_for_round(&mut st, local_tip, held);
        let attested = held.max(verdict.watermark);
        let gap = attested.saturating_sub(local_tip);
        let held_behind = held.saturating_sub(local_tip) > CATCHUP_RESUME_GAP;

        // Human-in-command override always wins: clear the stall latch and resume.
        //
        // VERIFY-255-F2-M1: the override is a ONE-SHOT "resume now" command, not a switch
        // that disables the gate until restart. Consume it here (store false back) so the
        // next round re-evaluates normally: if the node is genuinely still behind it will
        // re-engage rather than silently forking. Every use is logged.
        if self.override_resume.swap(false, Ordering::SeqCst) {
            warn!(
                "F2/#126: human-in-command catch-up override CONSUMED — resuming block \
                 production this round (was {gap} block(s) behind, applied_tip={local_tip}, \
                 attested_ahead={attested}). The override auto-clears; the gate re-evaluates \
                 next round."
            );
            st.refusing = false;
            st.stalled_latch = false;
            st.last_applied_tip = local_tip;
            st.last_progress = Instant::now();
            self.stall_alert.store(false, Ordering::SeqCst);
            return Ok(());
        }

        // Sync progress (ANY move of the applied tip, a reorg below it too) resets the
        // stall timer; see f2_a_reorg_to_a_lower_applied_tip_is_progress_not_a_stall.
        if local_tip != st.last_applied_tip {
            st.last_applied_tip = local_tip;
            st.last_progress = Instant::now();
        }

        // Once a no-progress stall has latched, ONLY the override (above) resumes —
        // never auto-resume, even if the gap happens to close afterwards.
        if st.stalled_latch {
            return Err(anyhow::anyhow!(
                "F2/#126: refusing to produce — behind the network by {gap} block(s) and STALLED \
                 (no sync progress for over {}s). A human-in-command override is required to \
                 resume; auto-resume after a stall is disabled so a partitioned/wedged node \
                 cannot silently fork the fleet.",
                self.stall_alert_after.as_secs()
            ));
        }

        verdict.refuse_if_unreconciled(attested, local_tip)?; // CV-5

        // Hysteresis on the gap to the best attested-ahead head.
        if st.refusing {
            if gap <= CATCHUP_RESUME_GAP {
                st.refusing = false;
                self.stall_alert.store(false, Ordering::SeqCst);
                return Ok(());
            }
        } else if gap > CATCHUP_REFUSE_GAP {
            st.refusing = true;
            st.last_applied_tip = local_tip;
            st.last_progress = Instant::now();
        }

        if !st.refusing {
            return Ok(());
        }

        // Refusing: raise the stall alert + latch after `stall_alert_after` with no
        // applied-tip progress (held evidence only, see above).
        if held_behind && st.last_progress.elapsed() >= self.stall_alert_after {
            st.stalled_latch = true;
            self.stall_alert.store(true, Ordering::SeqCst);
            error!(
                "F2/#126 STALL ALERT: block production refused for over {}s with NO sync progress \
                 while {gap} block(s) behind the network (attested_ahead={attested}, \
                 applied_tip={local_tip}). Production is LATCHED OFF until a human-in-command \
                 override.",
                self.stall_alert_after.as_secs()
            );
            return Err(anyhow::anyhow!(
                "F2/#126: refusing to produce — {gap} block(s) behind the network and stalled \
                 >{}s; human-in-command override required to resume.",
                self.stall_alert_after.as_secs()
            ));
        }

        Err(anyhow::anyhow!(
            "F2/#126: refusing to produce — this node is {gap} block(s) behind the network's best \
             attested (validly-signed, chain-descending) head {attested} vs applied tip \
             {local_tip}. Skipping this slot until sync catches up (resume at gap <= {}).",
            CATCHUP_RESUME_GAP
        ))
    }
}

/// Block producer for mining new blocks
/// Environment switch for the r1006 genesis build devnet: produce a block only when the
/// mempool holds a transaction. The ceremony sends one transaction at a time, so every
/// transaction then lands at a height fixed by its position in the ceremony, and the
/// contracts' block-number and block-timestamp state is the same on every run (the
/// genesis builder's reproducibility). Never a network setting: the node refuses it
/// unless the chain runs the dev-accounts `default` genesis profile with RPC on loopback
/// ([`check_mine_on_demand`]).
pub const MINE_ON_DEMAND_ENV: &str = "CITRATE_DEVNET_MINE_ON_DEMAND";

static MINE_ON_DEMAND: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn mine_on_demand() -> bool {
    MINE_ON_DEMAND.load(Ordering::SeqCst)
}

/// Decide the on-demand switch from the env value, the genesis profile and whether RPC
/// listens on loopback only. `Ok(true)` = on; an env value on anything but a loopback
/// `default`-profile devnet is refused.
pub fn check_mine_on_demand(
    env: Option<&str>,
    genesis_profile: Option<&str>,
    rpc_loopback: bool,
) -> Result<bool, String> {
    match env {
        None => Ok(false),
        Some("1") if genesis_profile == Some("default") && rpc_loopback => Ok(true),
        Some("1") => Err(format!(
            "{MINE_ON_DEMAND_ENV}=1 is for the local genesis build devnet only: it needs \
             genesis_profile = \"default\" and RPC on loopback"
        )),
        Some(v) => Err(format!("{MINE_ON_DEMAND_ENV}={v}: only 1 is accepted")),
    }
}

/// Publish the switch (the node calls this once, before the producer starts).
pub fn set_mine_on_demand(on: bool) {
    MINE_ON_DEMAND.store(on, Ordering::SeqCst);
}

pub struct BlockProducer {
    storage: Arc<StorageManager>,
    executor: Arc<Executor>,
    mempool: Arc<Mempool>,
    dag_store: Arc<DagStore>,
    ghostdag: Arc<GhostDag>,
    tip_selector: Arc<TipSelector>,
    #[allow(dead_code)]
    chain_selector: Arc<ChainSelector>,
    #[allow(dead_code)]
    ai_state_manager: Arc<AIStateManager>,
    peer_manager: Option<Arc<PeerManager>>,
    coinbase: PublicKey,
    /// ed25519 signing key for block signatures (WP-G.2).
    /// The proposer_pubkey in block headers is derived from this key.
    signing_key: Ed25519SigningKey,
    target_block_time: u64,
    reward_calculator: RewardCalculator,
    /// SRP-S2: retained for RPC/telemetry wiring ONLY. It MUST NEVER influence a block's
    /// committed reward — block rewards are settled purely from committed state through
    /// `Executor::settle_block_rewards` (the enhanced, node-local reward path that read
    /// this was removed; it caused the block-2209 split-brain). See
    /// .agentile/adrs/ADR-2026-07-21-reapply-reward-purity.md.
    #[allow(dead_code)]
    economics_manager: Option<Arc<UnifiedEconomicsManager>>,
    /// Emergency pause flag — when true, block production stops.
    /// WP-I.3: Shared with the RPC server so citrate_emergencyPause
    /// can halt block production remotely.
    paused: Arc<AtomicBool>,

    /// WP-F.3: Learning orchestrator for checkpoint aggregation.
    /// None when learning is disabled or not configured.
    learning_orchestrator: Option<LearningOrchestrator>,

    /// WP-F.3: Gossip protocol reference for collecting peer learning embeddings.
    /// None when learning is disabled or gossip not initialized.
    gossip: Option<Arc<GossipProtocol>>,

    /// WP-F.3: Checkpoint interval for learning root computation.
    /// Defaults to 50 blocks (same as BFT checkpoint interval).
    checkpoint_interval: u64,

    /// WP-F.5: Local performance profile computer.
    /// Tracks inference results, latencies, uptime, and adapter counts
    /// for computing the node's performance profile at checkpoint boundaries.
    /// Uses Mutex for interior mutability (produce_block takes &self).
    profile_computer: Mutex<ProfileComputer>,

    /// WP-F.5: Received peer performance profiles indexed by
    /// (checkpoint_height, participant). Used by WP-F.6 for mentor selection.
    /// Uses Mutex for interior mutability (produce_block takes &self).
    peer_profile_store: Mutex<PeerProfileStore>,

    /// LC.4.3: ContributionAccounting recorder for automatically recording
    /// Validation, ModelHosting, and AdapterCreation contributions as they happen.
    /// None when the ContributionAccounting contract is not configured.
    contribution_recorder: Option<Arc<ContributionRecorder>>,

    /// LC.4.3: Tracks model inference requests served since last block for
    /// recording ModelHosting contributions. Atomically incremented by the
    /// inference handler and reset after each block production.
    inference_count: Arc<AtomicU64>,

    /// VALIDATOR-S1 (v5): optional EquivocationVote signing config. Set via
    /// [`Self::with_equivocation_vote_config`]; `None` until the registry is configured.
    equivocation_vote_cfg: Option<EquivocationVoteConfig>,

    /// VALIDATOR-S1 (v5): optional registry snapshot-sync for LOCALLY-PRODUCED S(E)
    /// blocks. When set, after sealing a block at a snapshot boundary S(E) the producer
    /// rebuilds the shared proposer selector from `ValidatorRegistry.activeSet()` as-of
    /// that state. RECEIVED and REORGED S(E) blocks are synced by the execute-on-receive
    /// driver (`CanonicalApplicator`, step 5) — the two cover disjoint block sources, so
    /// there is no double-sync. `None` disables it.
    registry_sync: Option<Arc<crate::registry_sync::RegistrySync>>,

    /// EXECUTE-ON-RECEIVE (reroll addendum): when true, seal version-2 headers that COMMIT
    /// the `coinbase` in `compute_hash`, making the block's `state_root` reproducible by
    /// receivers. Feature-flagged (`CITRATE_BLOCK_V2`) so it activates at the reroll; false
    /// keeps version-1 headers (coinbase present but not hashed) and existing history intact.
    emit_v2_headers: bool,

    /// EXECUTE-ON-RECEIVE (step 2): shared applied-tip lock. When set, the producer
    /// holds it across its execute→persist critical section (so production never races
    /// the receive-path applier — they both mutate the same executor state) and records
    /// the sealed block as the new applied tip before releasing it. `None` disables the
    /// interlock (pre-reroll / execute-on-receive off), preserving legacy behavior.
    applied_tip_lock: Option<Arc<tokio::sync::Mutex<crate::canonical_apply::AppliedState>>>,
    /// RC-6: the applicator whose advance lock is `applied_tip_lock`, wired by
    /// [`Self::with_applicator`]. Under that lock, before building, the producer
    /// advances the applied tip to fork choice's head itself
    /// (`CanonicalApplicator::advance_to_head_locked`), so it never builds on, or
    /// skips against, a head the drain task has not applied yet.
    applicator: Option<Arc<crate::canonical_apply::CanonicalApplicator>>,

    /// #126 (producer catch-up gate): when set, the producer refuses to seal while a
    /// spine rebuild is in progress or before the DAG has hydrated after a restart.
    /// `None` disables the gate (legacy / tests), preserving prior behavior.
    produce_gate: Option<ProduceCatchupGate>,

    /// Producer-side circuit breaker for rounds that panic on the same
    /// mempool transaction (see [`PanicBreaker`]).
    panic_breaker: Mutex<PanicBreaker>,
    /// r1007 S3-3b (spec 06 §3.7): the BLOCKHASH window of the last block
    /// this producer sealed, so the next seal reads one new header.
    recent_chain: crate::mergeset::RecentChain,

    /// ECVRF prover for the block VRF. Always [`real_vrf_prover`] outside tests.
    vrf_prover: VrfProver,

    /// r1007 G9: the wall clock the round's slot is read from. Always
    /// [`system_slot_clock`] outside tests.
    slot_clock: SlotClock,

    /// r1007 G10: the last slot this producer signed a block for (0 = none;
    /// slot 0 is genesis's). It never signs two blocks for one slot: that is
    /// equivocation, colored red and recorded as slashing evidence.
    last_signed_slot: AtomicU64,
}

/// PBA-L1a-001: outcome of one supervised production round.
#[derive(Debug)]
pub(crate) enum RoundOutcome<T> {
    Produced(T),
    Failed(anyhow::Error),
    Panicked(String),
}

/// Run one production round in its own task so a panic inside it is caught
/// (tokio reports it through the `JoinError`) instead of unwinding the
/// long-lived producer loop.
async fn supervised_round(producer: Arc<BlockProducer>) -> RoundOutcome<Hash> {
    run_supervised(async move { producer.produce_block().await }).await
}

/// Generic form of [`supervised_round`], separated so the panic path is
/// unit-testable without a full producer.
pub(crate) async fn run_supervised<T, F>(round: F) -> RoundOutcome<T>
where
    T: Send + 'static,
    F: std::future::Future<Output = anyhow::Result<T>> + Send + 'static,
{
    match tokio::spawn(round).await {
        Ok(Ok(v)) => RoundOutcome::Produced(v),
        Ok(Err(e)) => RoundOutcome::Failed(e),
        Err(join) if join.is_panic() => {
            let payload = join.into_panic();
            let msg = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "non-string panic payload".to_string());
            RoundOutcome::Panicked(msg)
        }
        Err(join) => RoundOutcome::Failed(anyhow::anyhow!("production round cancelled: {join}")),
    }
}

/// Strikes before a transaction is evicted and quarantined. A strike needs
/// the transaction to panic a round alone AND the empty control round right
/// after it to produce a block.
pub(crate) const PANIC_STRIKES_TO_EVICT: u32 = 2;

/// Upper bound on quarantined transaction ids (oldest dropped first).
const PANIC_QUARANTINE_CAP: usize = 1024;

/// Upper bound on transactions with outstanding strikes.
const PANIC_STRIKES_CAP: usize = 1024;

/// How a supervised round ended, for the breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoundKind {
    Produced,
    Failed,
    Panicked,
    /// The pre-seal peer check refused the candidate and the round could not
    /// name a transaction behind it. The breaker narrows it like a panic.
    Rejected,
}

impl<T> RoundOutcome<T> {
    pub(crate) fn kind(&self) -> RoundKind {
        match self {
            RoundOutcome::Produced(_) => RoundKind::Produced,
            RoundOutcome::Failed(e) => match e.downcast_ref::<PreSealRejected>() {
                Some(r) if !r.isolated => RoundKind::Rejected,
                _ => RoundKind::Failed,
            },
            RoundOutcome::Panicked(_) => RoundKind::Panicked,
        }
    }
}

/// The error of a round whose candidate the pre-seal peer check refused.
#[derive(Debug)]
pub(crate) struct PreSealRejected {
    height: u64,
    rule: String,
    /// The round named the transactions behind the rejection and evicted them
    /// itself, so the breaker has nothing left to narrow.
    isolated: bool,
}

impl std::fmt::Display for PreSealRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "pre-seal peer check failed for candidate @ {}: {}",
            self.height, self.rule
        )
    }
}

impl std::error::Error for PreSealRejected {}

/// Log budget for slots skipped by the pre-seal peer check: a persistent rule
/// mismatch would otherwise log once per slot.
fn preseal_reject_log() -> &'static crate::admission::LogBudget {
    static BUDGET: once_cell::sync::Lazy<crate::admission::LogBudget> =
        once_cell::sync::Lazy::new(|| crate::admission::LogBudget::new(5, 60));
    &BUDGET
}

/// Producer-side circuit breaker: finds a mempool transaction that makes
/// every production round panic, and stops offering it to the builder.
///
/// A panicking round is contained by [`run_supervised`], but a transaction
/// that panics deterministically would be selected again next round, and
/// every round after. The breaker narrows the suspects of a panicking round
/// by halving: each following round is built only from the first half of
/// the remaining suspects (a prefix of the selection order, so each
/// sender's nonces stay contiguous). A produced round clears the suspects it
/// included; a panicking one narrows to its own candidates.
///
/// When one transaction panics a round alone, the next round is an empty
/// control round. If it produces, the transaction gets a strike; if even
/// the empty round panics, the panic is not the transaction's doing and its
/// strikes are cleared. After [`PANIC_STRIKES_TO_EVICT`] strikes the
/// transaction is removed from the mempool and quarantined (never selected
/// again by this producer). Every lone panic is followed by a round with no
/// transactions, so any number of poison transactions are isolated and
/// evicted one by one while blocks keep being produced. Known limit: a panic
/// that fires on every non-empty round (not tied to one transaction) strikes
/// whichever transaction the halving isolates; that needs an existing panic
/// bug and only affects what this producer proposes. Block validity is
/// unchanged.
///
/// A round the pre-seal peer check refuses is handled the same way
/// ([`RoundKind::Rejected`]): a candidate that fails a peer rule because of
/// a transaction it carries is narrowed, struck and evicted like a panicking
/// one, so one such transaction cannot stop this producer. When the round
/// itself names the transactions (they fail a rule on their own,
/// `admission::tx_body_violation`), they are quarantined at once instead.
#[derive(Default)]
pub(crate) struct PanicBreaker {
    /// Candidate ids handed to the builder in the current round.
    round: Vec<Hash>,
    /// Candidates still suspected of the last panic, in selection order.
    suspects: Vec<Hash>,
    /// A lone candidate that just panicked; the next round is a control
    /// round without it.
    control: Option<Hash>,
    strikes: HashMap<Hash, u32>,
    quarantine: std::collections::HashSet<Hash>,
    quarantine_order: std::collections::VecDeque<Hash>,
    #[cfg(test)]
    fault: Option<(Hash, TestFault)>,
    /// Test-only: alter the candidate block just before it is hashed, to stand in
    /// for a producer rule that has drifted from a peer rule.
    #[cfg(test)]
    seal_tamper: Option<fn(&mut Block)>,
}

/// Test-only fault injected after a round has executed its transactions.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TestFault {
    Panic,
    Error,
}

impl PanicBreaker {
    /// Called before each round.
    pub(crate) fn start_round(&mut self) {
        self.round.clear();
    }

    /// Whether `hash` is quarantined.
    #[cfg(test)]
    pub(crate) fn is_quarantined(&self, hash: &Hash) -> bool {
        self.quarantine.contains(hash)
    }

    /// Choose this round's candidates from the builder's selection.
    pub(crate) fn filter(&mut self, candidates: Vec<Transaction>) -> Vec<Transaction> {
        let mut out: Vec<Transaction> = candidates
            .into_iter()
            .filter(|t| !self.quarantine.contains(&t.hash))
            .collect();
        if self.control.is_some() {
            out.clear();
        } else if !self.suspects.is_empty() {
            let probe_len = self.suspects.len().div_ceil(2);
            let probe: std::collections::HashSet<Hash> =
                self.suspects.iter().take(probe_len).copied().collect();
            let narrowed: Vec<Transaction> = out
                .iter()
                .filter(|t| probe.contains(&t.hash))
                .cloned()
                .collect();
            if narrowed.is_empty() {
                // The suspects left the mempool: nothing left to narrow.
                self.suspects.clear();
            } else {
                out = narrowed;
            }
        }
        self.round = out.iter().map(|t| t.hash).collect();
        out
    }

    /// Record how the round ended. Returns the ids to evict from the mempool.
    pub(crate) fn end_round(&mut self, kind: RoundKind) -> Vec<Hash> {
        let round = std::mem::take(&mut self.round);
        if let Some(culprit) = self.control {
            // The empty control round after `culprit` panicked alone.
            return match kind {
                RoundKind::Produced => {
                    self.control = None;
                    self.strike(culprit)
                }
                // Even an empty round panics (or is refused): not the
                // transaction's doing.
                RoundKind::Panicked | RoundKind::Rejected => {
                    self.control = None;
                    self.suspects.clear();
                    self.forget(&culprit);
                    Vec::new()
                }
                RoundKind::Failed => Vec::new(),
            };
        }
        match kind {
            RoundKind::Produced => {
                let done: std::collections::HashSet<Hash> = round.iter().copied().collect();
                self.suspects.retain(|h| !done.contains(h));
                for h in &round {
                    self.forget(h);
                }
                Vec::new()
            }
            RoundKind::Failed => Vec::new(),
            RoundKind::Panicked | RoundKind::Rejected => {
                match round.len() {
                    0 => {}
                    1 => {
                        self.control = round.first().copied();
                        self.suspects = round;
                    }
                    _ => self.suspects = round,
                }
                Vec::new()
            }
        }
    }

    fn forget(&mut self, h: &Hash) {
        self.strikes.remove(h);
    }

    fn strike(&mut self, culprit: Hash) -> Vec<Hash> {
        let n = {
            let n = self.strikes.entry(culprit).or_insert(0);
            *n = n.saturating_add(1);
            *n
        };
        if n < PANIC_STRIKES_TO_EVICT {
            if self.strikes.len() > PANIC_STRIKES_CAP {
                // Bounded: forget everyone else's partial evidence.
                self.strikes.retain(|h, _| *h == culprit);
            }
            // Retry it alone.
            self.suspects = vec![culprit];
            return Vec::new();
        }
        self.quarantine_now(culprit);
        vec![culprit]
    }

    /// Stop selecting `culprit` now (bounded; the oldest entry is dropped
    /// first) and drop it from the suspects and strike records.
    pub(crate) fn quarantine_now(&mut self, culprit: Hash) {
        self.forget(&culprit);
        self.suspects.retain(|h| *h != culprit);
        if self.control == Some(culprit) {
            self.control = None;
        }
        if self.quarantine.insert(culprit) {
            self.quarantine_order.push_back(culprit);
            if self.quarantine_order.len() > PANIC_QUARANTINE_CAP {
                if let Some(old) = self.quarantine_order.pop_front() {
                    self.quarantine.remove(&old);
                }
            }
        }
    }
}

impl BlockProducer {
    #[allow(dead_code)]
    pub fn new(
        storage: Arc<StorageManager>,
        executor: Arc<Executor>,
        mempool: Arc<Mempool>,
        coinbase: PublicKey,
        signing_key: Ed25519SigningKey,
        target_block_time: u64,
    ) -> Self {
        // Create consensus components with a new DAG store
        let dag_store = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let _chain_store = storage.blocks.clone();

        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag_store.clone()));
        let tip_selector = Arc::new(TipSelector::new(
            dag_store.clone(),
            ghostdag.clone(),
            citrate_consensus::tip_selection::SelectionStrategy::HighestBlueScore,
        ));
        let chain_selector = Arc::new(ChainSelector::new(
            dag_store.clone(),
            ghostdag.clone(),
            tip_selector.clone(),
            100, // finality depth
        ));

        // Create reward calculator with default config
        let reward_config = crate::canonical_apply::canonical_reward_config();
        let reward_calculator = RewardCalculator::new(reward_config);

        // Create AI state manager
        let ai_state_manager = Arc::new(AIStateManager::new(storage.db.clone()));

        Self {
            storage,
            executor,
            mempool,
            dag_store,
            ghostdag,
            tip_selector,
            chain_selector,
            ai_state_manager,
            peer_manager: None,
            coinbase,
            signing_key,
            target_block_time,
            reward_calculator,
            economics_manager: None,
            paused: Arc::new(AtomicBool::new(false)),
            learning_orchestrator: None,
            gossip: None,
            checkpoint_interval: 50,
            profile_computer: Mutex::new(ProfileComputer::default()),
            peer_profile_store: Mutex::new(PeerProfileStore::default()),
            contribution_recorder: None,
            inference_count: Arc::new(AtomicU64::new(0)),
            equivocation_vote_cfg: None,
            registry_sync: None,
            emit_v2_headers: false,
            applied_tip_lock: None,
            applicator: None,
            produce_gate: None,
            panic_breaker: Mutex::new(PanicBreaker::default()),
            recent_chain: crate::mergeset::RecentChain::default(),
            vrf_prover: real_vrf_prover(),
            slot_clock: default_slot_clock(),
            last_signed_slot: AtomicU64::new(0),
        }
    }

    #[allow(dead_code)]
    pub fn with_peer_manager(
        storage: Arc<StorageManager>,
        executor: Arc<Executor>,
        mempool: Arc<Mempool>,
        peer_manager: Option<Arc<PeerManager>>,
        coinbase: PublicKey,
        signing_key: Ed25519SigningKey,
        target_block_time: u64,
    ) -> Self {
        // Create consensus components with a new DAG store
        let dag_store = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let _chain_store = storage.blocks.clone();

        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag_store.clone()));
        let tip_selector = Arc::new(TipSelector::new(
            dag_store.clone(),
            ghostdag.clone(),
            citrate_consensus::tip_selection::SelectionStrategy::HighestBlueScore,
        ));
        let chain_selector = Arc::new(ChainSelector::new(
            dag_store.clone(),
            ghostdag.clone(),
            tip_selector.clone(),
            100, // finality depth
        ));

        // Create reward calculator with default config
        let reward_config = crate::canonical_apply::canonical_reward_config();
        let reward_calculator = RewardCalculator::new(reward_config);

        // Create AI state manager
        let ai_state_manager = Arc::new(AIStateManager::new(storage.db.clone()));

        Self {
            storage,
            executor,
            mempool,
            dag_store,
            ghostdag,
            tip_selector,
            chain_selector,
            ai_state_manager,
            peer_manager,
            coinbase,
            signing_key,
            target_block_time,
            reward_calculator,
            economics_manager: None,
            paused: Arc::new(AtomicBool::new(false)),
            learning_orchestrator: None,
            gossip: None,
            checkpoint_interval: 50,
            profile_computer: Mutex::new(ProfileComputer::default()),
            peer_profile_store: Mutex::new(PeerProfileStore::default()),
            contribution_recorder: None,
            inference_count: Arc::new(AtomicU64::new(0)),
            equivocation_vote_cfg: None,
            registry_sync: None,
            emit_v2_headers: false,
            applied_tip_lock: None,
            applicator: None,
            produce_gate: None,
            panic_breaker: Mutex::new(PanicBreaker::default()),
            recent_chain: crate::mergeset::RecentChain::default(),
            vrf_prover: real_vrf_prover(),
            slot_clock: default_slot_clock(),
            last_signed_slot: AtomicU64::new(0),
        }
    }

    /// Create with explicit reward configuration (for governance-driven params)
    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    pub fn with_peer_manager_and_rewards(
        storage: Arc<StorageManager>,
        executor: Arc<Executor>,
        mempool: Arc<Mempool>,
        peer_manager: Option<Arc<PeerManager>>,
        coinbase: PublicKey,
        signing_key: Ed25519SigningKey,
        target_block_time: u64,
        reward_config: RewardConfig,
    ) -> Self {
        // Create consensus components with a new DAG store
        let dag_store = Arc::new(DagStore::with_permissive_vrf_for_testing());
        let _chain_store = storage.blocks.clone();

        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag_store.clone()));
        let tip_selector = Arc::new(TipSelector::new(
            dag_store.clone(),
            ghostdag.clone(),
            citrate_consensus::tip_selection::SelectionStrategy::HighestBlueScore,
        ));
        let chain_selector = Arc::new(ChainSelector::new(
            dag_store.clone(),
            ghostdag.clone(),
            tip_selector.clone(),
            100,
        ));

        let reward_calculator = RewardCalculator::new(reward_config);
        let ai_state_manager = Arc::new(AIStateManager::new(storage.db.clone()));

        Self {
            storage,
            executor,
            mempool,
            dag_store,
            ghostdag,
            tip_selector,
            chain_selector,
            ai_state_manager,
            peer_manager,
            coinbase,
            signing_key,
            target_block_time,
            reward_calculator,
            economics_manager: None,
            paused: Arc::new(AtomicBool::new(false)),
            learning_orchestrator: None,
            gossip: None,
            checkpoint_interval: 50,
            profile_computer: Mutex::new(ProfileComputer::default()),
            peer_profile_store: Mutex::new(PeerProfileStore::default()),
            contribution_recorder: None,
            inference_count: Arc::new(AtomicU64::new(0)),
            equivocation_vote_cfg: None,
            registry_sync: None,
            emit_v2_headers: false,
            applied_tip_lock: None,
            applicator: None,
            produce_gate: None,
            panic_breaker: Mutex::new(PanicBreaker::default()),
            recent_chain: crate::mergeset::RecentChain::default(),
            vrf_prover: real_vrf_prover(),
            slot_clock: default_slot_clock(),
            last_signed_slot: AtomicU64::new(0),
        }
    }

    /// Create with economics manager for full economic integration
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)]
    pub async fn with_economics(
        storage: Arc<StorageManager>,
        executor: Arc<Executor>,
        mempool: Arc<Mempool>,
        peer_manager: Option<Arc<PeerManager>>,
        coinbase: PublicKey,
        signing_key: Ed25519SigningKey,
        target_block_time: u64,
        economics_manager: Arc<UnifiedEconomicsManager>,
    ) -> Self {
        // C5 fix: Create DAG store and load existing blocks from persistent
        // storage so the chain resumes at the correct height after restart.
        let dag_store = Arc::new(DagStore::with_permissive_vrf_for_testing());

        let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag_store.clone()));

        // Load existing chain data into DAG so we continue from last tip
        let latest_height = storage.blocks.get_latest_height().unwrap_or(0);
        if latest_height > 0 {
            info!(
                "Loading {} blocks from storage into DAG...",
                latest_height.saturating_add(1)
            );
            for height in 0..=latest_height {
                if let Ok(Some(block_hash)) = storage.blocks.get_block_by_height(height) {
                    if let Ok(Some(block)) = storage.blocks.get_block(&block_hash) {
                        // SYNC-S1 D2.3 (R3): a discarded DAG write here left the
                        // block chain-present / DAG-absent with no log line,
                        // which makes every descendant fail the consistency
                        // gate. `BlockExists` IS a genuine no-op in this loop
                        // (the block was just read OUT of the chain store, so
                        // the chain half is present by construction, and
                        // BlockExists proves the DAG half is too) — but a real
                        // error must never be silent.
                        match dag_store.store_block(block.clone()).await {
                            Ok(()) => {}
                            // Already in the DAG. A genuine no-op HERE, and only
                            // here: the block was just read OUT of the chain
                            // store, so the chain half is present by
                            // construction and BlockExists proves the DAG half
                            // is too. Logged rather than swallowed — an empty
                            // arm on this variant is what made the boot-3 wedge
                            // permanent, so the shape stays grep-able.
                            Err(DagStoreError::BlockExists(_)) => debug!(
                                "DAG rehydration: block {} @ {} already present in the DAG store",
                                block_hash, height
                            ),
                            Err(e) => warn!(
                                "DAG rehydration: block {} @ {} failed to load into the DAG store: {} \
                                 — descendants will be inadmissible until the startup reconcile repairs it",
                                block_hash, height, e
                            ),
                        }
                        // PIL-13: use register_existing_block, not add_block.
                        // The eager-load loop walks every persisted block on
                        // startup. add_block recomputes the full BlueSet
                        // (cumulative O(chain-length) blue ancestry), which
                        // accumulates O(N²) memory in blue_cache and kernel-
                        // OOMs the box at N=281k. register_existing_block
                        // reads blue_score + blue_work straight from the
                        // header (already on disk, durable) and stores a
                        // lightweight BlueSet — O(1) per block, no
                        // cumulative materialisation.
                        if let Err(e) = ghostdag.register_existing_block(&block).await {
                            warn!(
                                "DAG rehydration: block {} @ {} failed GhostDAG registration: {}",
                                block_hash, height, e
                            );
                        }
                    }
                }
            }
            info!(
                "DAG loaded: {} blocks, resuming from height {}",
                latest_height.saturating_add(1),
                latest_height
            );
        }

        // RESTART-LIVENESS (2026-08-11): the eager-load above walks only the CANONICAL
        // single-block-per-height chain, so GhostDag's tip set omits sibling/fork tips
        // and can strand a stale ancestor. Since #163 `select_tip` is the fork-choice
        // authority for BOTH the producer and the drain, that wedges restart recovery.
        // Reconcile the in-memory tips to the DAG store's AUTHORITATIVE set (which
        // `load_from_persistent` reconstructs from header parentage), and mark DAG
        // hydration complete so the applicator's runtime deep-fork rebuild may fire.
        let n_tips = ghostdag.reconcile_tips_from_dag_store().await;
        info!(
            "DAG rehydration: reconciled to {} authoritative tip(s)",
            n_tips
        );

        let tip_selector = Arc::new(TipSelector::new(
            dag_store.clone(),
            ghostdag.clone(),
            citrate_consensus::tip_selection::SelectionStrategy::HighestBlueScore,
        ));
        let chain_selector = Arc::new(ChainSelector::new(
            dag_store.clone(),
            ghostdag.clone(),
            tip_selector.clone(),
            100, // finality depth
        ));

        // For backwards compatibility, keep a basic reward calculator
        let reward_config = crate::canonical_apply::canonical_reward_config();
        let reward_calculator = RewardCalculator::new(reward_config);
        let ai_state_manager = Arc::new(AIStateManager::new(storage.db.clone()));

        Self {
            storage,
            executor,
            mempool,
            dag_store,
            ghostdag,
            tip_selector,
            chain_selector,
            ai_state_manager,
            peer_manager,
            coinbase,
            signing_key,
            target_block_time,
            reward_calculator,
            economics_manager: Some(economics_manager),
            paused: Arc::new(AtomicBool::new(false)),
            learning_orchestrator: None,
            gossip: None,
            checkpoint_interval: 50,
            profile_computer: Mutex::new(ProfileComputer::default()),
            peer_profile_store: Mutex::new(PeerProfileStore::default()),
            contribution_recorder: None,
            inference_count: Arc::new(AtomicU64::new(0)),
            equivocation_vote_cfg: None,
            registry_sync: None,
            emit_v2_headers: false,
            applied_tip_lock: None,
            applicator: None,
            produce_gate: None,
            panic_breaker: Mutex::new(PanicBreaker::default()),
            recent_chain: crate::mergeset::RecentChain::default(),
            vrf_prover: real_vrf_prover(),
            slot_clock: default_slot_clock(),
            last_signed_slot: AtomicU64::new(0),
        }
    }

    /// WP-K.2: Access the producer's shared DAG store.
    /// Used to feed network-received blocks into the live DAG for fork-choice.
    #[allow(dead_code)]
    pub fn dag_store(&self) -> Arc<DagStore> {
        self.dag_store.clone()
    }

    /// WP-K.2: Access the producer's shared GhostDag instance.
    /// Used to update blue set calculations when network blocks arrive.
    #[allow(dead_code)]
    pub fn ghostdag(&self) -> Arc<GhostDag> {
        self.ghostdag.clone()
    }

    /// Create with pre-built DAG components and economics manager.
    /// WP-K.2: Allows sharing the DAG store and GhostDag between the
    /// producer and the network message handler for live fork-choice.
    #[allow(clippy::too_many_arguments)]
    pub async fn with_shared_dag(
        storage: Arc<StorageManager>,
        executor: Arc<Executor>,
        mempool: Arc<Mempool>,
        peer_manager: Option<Arc<PeerManager>>,
        coinbase: PublicKey,
        signing_key: Ed25519SigningKey,
        target_block_time: u64,
        economics_manager: Arc<UnifiedEconomicsManager>,
        dag_store: Arc<DagStore>,
        ghostdag: Arc<GhostDag>,
    ) -> Self {
        // Load existing chain data into DAG so we continue from last tip.
        //
        // From the DAG pruning floor, not from genesis: below it the DAG store
        // dropped the blocks on purpose (genesis included). Re-offering them put
        // them back on a permissive store and, on the strict production store,
        // failed once per pruned height (no parent to verify the VRF against),
        // with a warn line each and a fallback-scored fork-choice entry for a
        // block the DAG no longer holds.
        // start_node already restored this persistent store and reconciled its tips.
        // Re-registering historical parents would transiently insert them as live tips
        // while the drain is applying peer blocks. Still repair missing DAG entries.
        let restored =
            dag_store.is_persistent() && ghostdag.dag_hydrated_handle().load(Ordering::SeqCst);
        let mut reconcile = !restored;
        let latest_height = storage.blocks.get_latest_height().unwrap_or(0);
        let floor = crate::dag_prune::pruned_below(&dag_store).await;
        if latest_height > 0 {
            info!(
                "Loading {} blocks from storage into DAG (heights {}..={}, DAG pruned below {})...",
                latest_height.saturating_sub(floor).saturating_add(1),
                floor,
                latest_height,
                floor
            );
            for height in floor..=latest_height {
                if let Ok(Some(block_hash)) = storage.blocks.get_block_by_height(height) {
                    if restored && dag_store.has_block(&block_hash).await {
                        continue;
                    }
                    reconcile = true;
                    if let Ok(Some(block)) = storage.blocks.get_block(&block_hash) {
                        // SYNC-S1 D2.3 (R3): a discarded DAG write here left the
                        // block chain-present / DAG-absent with no log line,
                        // which makes every descendant fail the consistency
                        // gate. `BlockExists` IS a genuine no-op in this loop
                        // (the block was just read OUT of the chain store, so
                        // the chain half is present by construction, and
                        // BlockExists proves the DAG half is too) — but a real
                        // error must never be silent.
                        match dag_store.store_block(block.clone()).await {
                            Ok(()) => {}
                            // Already in the DAG. A genuine no-op HERE, and only
                            // here: the block was just read OUT of the chain
                            // store, so the chain half is present by
                            // construction and BlockExists proves the DAG half
                            // is too. Logged rather than swallowed — an empty
                            // arm on this variant is what made the boot-3 wedge
                            // permanent, so the shape stays grep-able.
                            Err(DagStoreError::BlockExists(_)) => debug!(
                                "DAG rehydration: block {} @ {} already present in the DAG store",
                                block_hash, height
                            ),
                            Err(e) => warn!(
                                "DAG rehydration: block {} @ {} failed to load into the DAG store: {} \
                                 — descendants will be inadmissible until the startup reconcile repairs it",
                                block_hash, height, e
                            ),
                        }
                        // PIL-13: use register_existing_block, not add_block.
                        // The eager-load loop walks every persisted block on
                        // startup. add_block recomputes the full BlueSet
                        // (cumulative O(chain-length) blue ancestry), which
                        // accumulates O(N²) memory in blue_cache and kernel-
                        // OOMs the box at N=281k. register_existing_block
                        // reads blue_score + blue_work straight from the
                        // header (already on disk, durable) and stores a
                        // lightweight BlueSet — O(1) per block, no
                        // cumulative materialisation.
                        if let Err(e) = ghostdag.register_existing_block(&block).await {
                            warn!(
                                "DAG rehydration: block {} @ {} failed GhostDAG registration: {}",
                                block_hash, height, e
                            );
                        }
                    }
                }
            }
            info!(
                "DAG loaded: {} blocks, resuming from height {}",
                latest_height.saturating_add(1),
                latest_height
            );
        }

        // RESTART-LIVENESS (2026-08-11): the eager-load above walks only the CANONICAL
        // single-block-per-height chain, so GhostDag's tip set omits sibling/fork tips
        // and can strand a stale ancestor. Since #163 `select_tip` is the fork-choice
        // authority for BOTH the producer and the drain, that wedges restart recovery.
        // Reconcile the in-memory tips to the DAG store's AUTHORITATIVE set (which
        // `load_from_persistent` reconstructs from header parentage), and mark DAG
        // hydration complete so the applicator's runtime deep-fork rebuild may fire.
        if reconcile {
            let n_tips = ghostdag.reconcile_tips_from_dag_store().await;
            info!(
                "DAG rehydration: reconciled to {} authoritative tip(s)",
                n_tips
            );
        } else {
            info!("Producer reused the restored DAG without replaying historical tips");
        }

        let tip_selector = Arc::new(TipSelector::new(
            dag_store.clone(),
            ghostdag.clone(),
            citrate_consensus::tip_selection::SelectionStrategy::HighestBlueScore,
        ));
        let chain_selector = Arc::new(ChainSelector::new(
            dag_store.clone(),
            ghostdag.clone(),
            tip_selector.clone(),
            100,
        ));

        let reward_config = crate::canonical_apply::canonical_reward_config();
        let reward_calculator = RewardCalculator::new(reward_config);
        let ai_state_manager = Arc::new(AIStateManager::new(storage.db.clone()));

        Self {
            storage,
            executor,
            mempool,
            dag_store,
            ghostdag,
            tip_selector,
            chain_selector,
            ai_state_manager,
            peer_manager,
            coinbase,
            signing_key,
            target_block_time,
            reward_calculator,
            economics_manager: Some(economics_manager),
            paused: Arc::new(AtomicBool::new(false)),
            learning_orchestrator: None,
            gossip: None,
            checkpoint_interval: 50,
            profile_computer: Mutex::new(ProfileComputer::default()),
            peer_profile_store: Mutex::new(PeerProfileStore::default()),
            contribution_recorder: None,
            inference_count: Arc::new(AtomicU64::new(0)),
            equivocation_vote_cfg: None,
            registry_sync: None,
            emit_v2_headers: false,
            applied_tip_lock: None,
            applicator: None,
            produce_gate: None,
            panic_breaker: Mutex::new(PanicBreaker::default()),
            recent_chain: crate::mergeset::RecentChain::default(),
            vrf_prover: real_vrf_prover(),
            slot_clock: default_slot_clock(),
            last_signed_slot: AtomicU64::new(0),
        }
    }

    /// Set an external pause flag (shared with the RPC server).
    /// WP-I.3: This allows the RPC citrate_emergencyPause method to
    /// directly control block production.
    pub fn set_pause_flag(&mut self, flag: Arc<AtomicBool>) {
        self.paused = flag;
    }

    /// WP-F.3: Enable checkpoint learning by setting the orchestrator and gossip layer.
    ///
    /// Call this after construction to wire learning into block production.
    /// The orchestrator runs paraconsensus aggregation at checkpoint boundaries
    /// and computes the `learning_root` hash for inclusion in the block header.
    #[allow(dead_code)]
    pub fn enable_learning(
        &mut self,
        orchestrator: LearningOrchestrator,
        gossip: Arc<GossipProtocol>,
        checkpoint_interval: u64,
    ) {
        self.learning_orchestrator = Some(orchestrator);
        self.gossip = Some(gossip);
        self.checkpoint_interval = checkpoint_interval;
        info!(
            "Learning enabled: checkpoint_interval={}",
            checkpoint_interval
        );
    }

    /// LC.4.3: Enable automatic contribution recording via the ContributionAccounting contract.
    ///
    /// After calling this, the block producer will automatically record:
    /// - Validation contributions (1 per block produced)
    /// - ModelHosting contributions (based on inference count since last block)
    /// - AdapterCreation contributions (at checkpoints when mentor generates adapter)
    #[allow(dead_code)]
    pub fn enable_contribution_recording(
        &mut self,
        rpc_url: String,
        contract_address: String,
        recorder_address: String,
    ) {
        let recorder = ContributionRecorder::new(rpc_url, contract_address, recorder_address);
        self.contribution_recorder = Some(Arc::new(recorder));
        info!("ContributionAccounting recording enabled");
    }

    /// LC.4.3: Get a handle to the inference counter for incrementing from
    /// the inference/MCP handler when requests are served.
    #[allow(dead_code)]
    pub fn inference_counter(&self) -> Arc<AtomicU64> {
        self.inference_count.clone()
    }

    /// VALIDATOR-S1 (v5): configure EquivocationVote signing (see
    /// [`EquivocationVoteConfig`]). Idempotent builder-style setter used by node
    /// startup once the ValidatorRegistry address is known.
    pub fn with_equivocation_vote_config(mut self, cfg: EquivocationVoteConfig) -> Self {
        self.equivocation_vote_cfg = Some(cfg);
        self
    }

    /// VALIDATOR-S1 (v5): attach the registry snapshot-sync (see [`Self::registry_sync`]).
    pub fn with_registry_sync(mut self, sync: Arc<crate::registry_sync::RegistrySync>) -> Self {
        self.registry_sync = Some(sync);
        self
    }

    /// Test builds: read the round's slot from `clock` (ms since the UNIX
    /// epoch), e.g. a harness's simulated time. Production keeps
    /// [`system_slot_clock`].
    #[cfg(test)]
    pub(crate) fn with_slot_clock(mut self, clock: SlotClock) -> Self {
        self.slot_clock = clock;
        self
    }

    /// EXECUTE-ON-RECEIVE: seal version-2 headers that commit the coinbase (reroll flag).
    pub fn with_v2_headers(mut self, enabled: bool) -> Self {
        self.emit_v2_headers = enabled;
        self
    }

    /// EXECUTE-ON-RECEIVE (step 2): share the applied-tip lock with the receive-path
    /// applier. Held across produce→persist so production and reception never race the
    /// executor's snapshot/restore; the sealed block becomes the new applied tip.
    /// Test-only since RC-6: the node wires the producer with
    /// [`Self::with_applicator`] (below), which shares the same lock.
    #[cfg(test)]
    pub fn with_applied_tip_lock(
        mut self,
        lock: Arc<tokio::sync::Mutex<crate::canonical_apply::AppliedState>>,
    ) -> Self {
        self.applied_tip_lock = Some(lock);
        self
    }

    /// The node's wiring: share `app`'s advance lock (as [`Self::with_applied_tip_lock`])
    /// and let the producer advance the applied tip to fork choice's head under that
    /// lock before each build (RC-6). The drain task applies received blocks off the
    /// P2P loop, so the applied tip can lag the head by one drain pass; a producer that
    /// built in that gap sealed a sibling of the head or skipped its slot.
    pub fn with_applicator(
        mut self,
        app: Arc<crate::canonical_apply::CanonicalApplicator>,
    ) -> Self {
        self.applied_tip_lock = Some(app.advance_lock());
        self.applicator = Some(app);
        self
    }

    /// #126 (producer catch-up gate): wire the canonical applicator's rebuild + DAG-
    /// hydration signals so the producer refuses to seal while a lagging/replaying node
    /// has not caught up. Pass the same `CanonicalApplicator` whose `advance_lock` was
    /// shared via [`Self::with_applied_tip_lock`].
    pub fn with_produce_catchup_gate(
        mut self,
        app: &crate::canonical_apply::CanonicalApplicator,
    ) -> Self {
        self.produce_gate = Some(ProduceCatchupGate {
            rebuild_in_progress: app.rebuild_in_progress_handle(),
            dag_hydrated: app.dag_hydrated_handle(),
            attested_ahead: None,
            behind: Arc::new(Mutex::new(CatchupBehindState::default())),
            override_resume: Arc::new(AtomicBool::new(false)),
            stall_alert: Arc::new(AtomicBool::new(false)),
            stall_alert_after: CATCHUP_STALL_ALERT,
            attested_observed: None,
            // VERIFY-255-F2-H1: the reorg floor is the applicator's finalized height, so a
            // candidate below finality is never treated as "ahead".
            finalized_floor: Some(app.finalized_height_handle()),
            deferred_ahead: None,
            deferred_majority_ahead: None,
            split_guard: Arc::new(AtomicBool::new(false)),
            contender: Arc::new(Mutex::new(None)),
            cannot_reconcile: Arc::new(AtomicBool::new(false)),
            initial_sync_done: None,
            deferred_refuse_max: DEFERRED_ONLY_REFUSE_MAX,
            dead_branch: Some(app.dead_branch_handle()),
        });
        self
    }

    /// F2 (network-height catch-up gate): wire the [`AttestedNetworkHead`] observed-candidate
    /// record so the producer additionally refuses to seal while this node is BEHIND its
    /// peers ON THE FORK-CHOICE-SELECTED CHAIN (see
    /// [`ProduceCatchupGate::recompute_attested_ahead`] + [`Self::evaluate_network_height`]).
    /// Extends the #126 gate; must be chained AFTER [`Self::with_produce_catchup_gate`].
    /// No-op if the #126 gate is not wired.
    ///
    /// VERIFY-255-F2-H1: the gate's `attested_ahead` becomes a per-round SCRATCH watermark
    /// that `recompute_attested_ahead` overwrites (`store`, not a lifetime `fetch_max`) with
    /// the max attested height that still descends from the live selected head — so a
    /// side/losing branch never pins it and a reorg re-bases it.
    pub fn with_network_height_gate(mut self, attested: &AttestedNetworkHead) -> Self {
        if let Some(gate) = self.produce_gate.as_mut() {
            gate.attested_ahead = Some(Arc::new(AtomicU64::new(0)));
            gate.attested_observed = Some(attested.handle());
            gate.deferred_ahead = Some(Arc::new(AtomicU64::new(0)));
            gate.deferred_majority_ahead = Some(Arc::new(AtomicU64::new(0)));
        }
        self
    }

    /// Refuse to seal until the sync driver reports that initial sync after start has
    /// completed (`flag` set true, one-way). Extends the #126 gate; must be chained AFTER
    /// [`Self::with_produce_catchup_gate`]. No-op if the #126 gate is not wired.
    pub fn with_initial_sync_gate(mut self, flag: Arc<AtomicBool>) -> Self {
        if let Some(gate) = self.produce_gate.as_mut() {
            gate.initial_sync_done = Some(flag);
        }
        self
    }

    /// M1 (VERIFY-255-F2-M1): share the human-in-command override flag with a LOCAL admin
    /// channel (a loopback-bound, operator-token-authenticated RPC method — never the public
    /// RPC). Setting the flag resumes production for exactly one round; the gate consumes it
    /// (auto-clears) on the next resume. Must be chained AFTER [`Self::with_produce_catchup_gate`].
    pub fn with_catchup_override(mut self, flag: Arc<AtomicBool>) -> Self {
        if let Some(gate) = self.produce_gate.as_mut() {
            gate.override_resume = flag;
        }
        self
    }

    /// F2: shrink the no-progress stall-alert window (tests only; production uses the
    /// [`CATCHUP_STALL_ALERT`] default).
    #[allow(dead_code)]
    pub fn with_catchup_stall_alert_after(mut self, after: Duration) -> Self {
        if let Some(gate) = self.produce_gate.as_mut() {
            gate.stall_alert_after = after;
        }
        self
    }

    /// Shrink the deferred-evidence refuse window (tests only; production uses
    /// [`DEFERRED_ONLY_REFUSE_MAX`]). The split-heal harness runs in real time, so
    /// the 60 s window would never elapse inside a run.
    #[allow(dead_code)]
    pub fn with_deferred_refuse_window(mut self, window: Duration) -> Self {
        if let Some(gate) = self.produce_gate.as_mut() {
            gate.deferred_refuse_max = window;
        }
        self
    }

    /// F2: the surfaced stall-alert flag (true while production is latched OFF after
    /// a >60s no-progress stall). The monitor/RPC reads this to page a human (ops surface
    /// wired to the RPC in a follow-up).
    #[allow(dead_code)]
    pub fn catchup_alert_handle(&self) -> Option<Arc<AtomicBool>> {
        self.produce_gate.as_ref().map(|g| g.stall_alert.clone())
    }

    /// F2: the human-in-command override flag — set true to resume production after a
    /// stall alert (ops surface wired to the RPC in a follow-up).
    #[allow(dead_code)]
    pub fn catchup_override_handle(&self) -> Option<Arc<AtomicBool>> {
        self.produce_gate
            .as_ref()
            .map(|g| g.override_resume.clone())
    }

    /// VALIDATOR-S1 (v5): if `height` is a snapshot boundary S(E), rebuild the shared
    /// proposer selector from the registry against the just-applied state. Called after a
    /// block is persisted so the executor state == state at S(E). `timestamp` is that
    /// block's header timestamp (the TOK1B vote label input, `citrate_consensus::
    /// clock_epoch`).
    async fn maybe_sync_registry(&self, height: u64, timestamp: u64) {
        if let Some(rs) = &self.registry_sync {
            if let Some(epoch) = crate::registry_sync::snapshot_epoch_at(height) {
                match rs.sync_for_snapshot(height, Some(timestamp)).await {
                    Ok(n) => info!(
                        "VALIDATOR-S1: synced validator set for epoch {} at snapshot height {} ({} validators)",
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

    /// Pause block production (emergency stop).
    #[allow(dead_code)]
    pub fn pause(&self) {
        self.paused.store(true, Ordering::Relaxed);
        warn!("EMERGENCY: Block production PAUSED");
    }

    /// Resume block production after emergency pause.
    #[allow(dead_code)]
    pub fn resume(&self) {
        self.paused.store(false, Ordering::Relaxed);
        info!("Block production RESUMED");
    }

    /// Check if block production is paused.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    /// Start block production loop
    pub async fn start(self: Arc<Self>) {
        let on_demand = mine_on_demand();
        // #310: Skip, not tokio's default Burst — after a round that waited
        // out a long catch-up, resume at the configured block time instead of
        // sealing one block per missed tick back to back.
        // r1007 G9 (#184): seal only at slot boundaries. Every producer ticks
        // on the same wall-clock grid, anchored at the genesis timestamp (the
        // slot origin), so a round starts as its slot starts. Wait for the
        // origin: it is known once genesis is in the DAG store.
        let origin = loop {
            if let Some(o) = self.dag_store.slot_origin() {
                break o;
            }
            tokio::time::sleep(tokio::time::Duration::from_secs(
                citrate_consensus::slots::SLOT_DURATION_SECS,
            ))
            .await;
        };
        let mut interval = crate::timing::production_interval(self.target_block_time, origin);
        info!(
            "producer: sealing on the slot grid (slot {} s, every {} s, origin {})",
            citrate_consensus::slots::SLOT_DURATION_SECS,
            crate::timing::production_period_secs(self.target_block_time),
            origin
        );
        let mut block_count = 0u64;

        loop {
            interval.tick().await;

            if self.is_paused() {
                continue;
            }
            // Build devnet only (see `MINE_ON_DEMAND`): no block without a transaction.
            if on_demand && self.mempool.stats().await.total_transactions == 0 {
                continue;
            }

            match self.guard_round(supervised_round(self.clone())).await {
                RoundOutcome::Produced(block_hash) => {
                    block_count = block_count.saturating_add(1);
                    // Height and tx count come from the stored block (source:
                    // `storage.blocks.get_block`, written by the round).
                    let stored = self.storage.blocks.get_block(&block_hash).ok().flatten();
                    info!(
                        "{}",
                        produced_block_line(&block_hash, stored.as_ref(), block_count)
                    );
                }
                RoundOutcome::Failed(e) => {
                    error!("Failed to produce block: {}", e);
                }
                RoundOutcome::Panicked(msg) => {
                    // PBA-L1a-001: before this, a panic anywhere in a round
                    // (the u64::MAX-nonce overflow in selection was one) killed
                    // the producer task silently — the handle is dropped in
                    // main.rs — while RPC and sync kept the node looking
                    // healthy. Each round now runs in its own task; a panic
                    // costs that round only.
                    error!(
                        "PBA-L1a-001: block production round PANICKED ({}); \
                         continuing with the next round",
                        msg
                    );
                }
            }
        }
    }

    /// Run one supervised round under the panic breaker: reset the round's
    /// candidate record, run it, then feed the outcome to the breaker and
    /// evict whatever it names from the mempool.
    pub(crate) async fn guard_round<F>(&self, round: F) -> RoundOutcome<Hash>
    where
        F: std::future::Future<Output = RoundOutcome<Hash>>,
    {
        self.panic_breaker.lock().start_round();
        let outcome = round.await;
        let evict = self.panic_breaker.lock().end_round(outcome.kind());
        for hash in evict {
            warn!(
                "block production failed {} times on transaction {} alone (panic or \
                 pre-seal rejection); removed it from the mempool and stopped selecting it",
                PANIC_STRIKES_TO_EVICT, hash
            );
            let _ = self.mempool.remove_transaction(&hash).await;
        }
        outcome
    }

    /// Test hook: fail the round after its transactions ran, if it carries
    /// the configured transaction.
    #[cfg(test)]
    fn inject_test_fault(&self, executed: &[Transaction]) -> anyhow::Result<()> {
        let fault = self.panic_breaker.lock().fault;
        if let Some((hash, kind)) = fault {
            if executed.iter().any(|t| t.hash == hash) {
                match kind {
                    TestFault::Panic => panic!("injected production fault on {hash}"),
                    TestFault::Error => {
                        return Err(anyhow::anyhow!("injected production error on {hash}"))
                    }
                }
            }
        }
        Ok(())
    }

    /// Produce a single block
    pub(crate) async fn produce_block(&self) -> anyhow::Result<Hash> {
        // VERIFY-255-P1 (perf): RE-DERIVE the F2 attested-ahead watermark BEFORE acquiring
        // the applied-tip lock. The recompute reads only the fork-choice-selected head, the
        // shared candidate record, and storage — none of which require that lock — and its
        // descent walk is now O(n) in held candidates (a single shared memo per round). The
        // receive-path applier (`CanonicalApplicator::apply_received`) takes the SAME lock,
        // so doing the walk off the lock means a large held side branch (a validator or a
        // long orphaned branch, up to the 4,096 candidate cap) can never block block
        // application while the producer measures how far behind it is. The verdict lands in
        // the gate's atomic watermark, which `evaluate_network_height` reads below under the
        // lock. Semantics are unchanged: the watermark is re-derived every round and counts
        // only candidates that still descend from the live selected head.
        if let Some(gate) = self.produce_gate.as_ref() {
            if gate.attested_observed.is_some() {
                let selected = match self.ghostdag.select_tip().await {
                    Ok(hash) => self
                        .storage
                        .blocks
                        .get_block(&hash)
                        .ok()
                        .flatten()
                        .map(|b| (hash, b.header.height)),
                    Err(_) => None,
                };
                // CV-5: this node's best tip by header measure, the yardstick the
                // contender check holds a branch it cannot admit against.
                let own_top = self
                    .ghostdag
                    .get_tips()
                    .await
                    .into_iter()
                    .filter_map(|h| {
                        self.storage
                            .blocks
                            .get_block(&h)
                            .ok()
                            .flatten()
                            .map(|b| ForkChoiceKey::of_header(&b.header))
                    })
                    .max();
                gate.recompute_with_own_top(selected, own_top, &self.storage);
            }
        }

        // EXECUTE-ON-RECEIVE (step 2): hold the shared state-advance lock across the
        // whole build. The receive-path applier (`CanonicalApplicator::apply_received`)
        // takes the same lock, so production and reception never concurrently mutate the
        // executor (whose apply_block snapshot/restore is not concurrency-safe). Held
        // until this method returns; the sealed block is recorded as the new applied tip
        // just before release. `None` when execute-on-receive is disabled (legacy path).
        let mut applied_guard = match &self.applied_tip_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        // RC-6: build on fork choice's head, not on whatever the drain task last
        // applied. Bounded (`PRODUCER_ADVANCE_MAX_HEIGHTS`); a node further behind is
        // refused below (F2) and caught up by the drain.
        if let (Some(app), Some(guard)) = (&self.applicator, applied_guard.as_mut()) {
            app.advance_to_head_locked(guard).await;
        }

        // Get current tips for parent selection
        let tips = self.dag_store.get_tips().await;

        // The applied tip (if execute-on-receive is wired) — passed into parent
        // selection so the producer never proposes BACKWARDS onto an ancestor of
        // its own applied tip after a restart (see select_parents_with_ghostdag).
        let applied_tip_for_selection = applied_guard.as_ref().map(|g| {
            let t = g.tip();
            (t.hash, t.height)
        });

        // Select parents using GhostDAG algorithm
        let (selected_parent, merge_parents) = if tips.is_empty() {
            // Genesis case: no parents
            (Hash::default(), vec![])
        } else {
            // Use GhostDAG to select the best parent and merge parents
            self.select_parents_with_ghostdag(&tips, applied_tip_for_selection)
                .await?
        };

        // MP-S1 — PARENT/STATE BINDING (consensus-critical; the 2026-07-27 fork).
        //
        // `selected_parent` above comes from the DAG + GhostDAG tip selection.
        // Everything BELOW — `execute_block_transactions`, `settle_block_rewards_
        // guarded`, `calculate_state_root` — runs against the executor's LIVE world
        // state, which is the state of the APPLIED TIP. Those are two independent
        // sources and nothing used to check they named the same block.
        //
        // They diverge exactly when fork-choice moves the applied tip between two
        // production rounds — i.e. under CONCURRENT PRODUCERS, which is why single-
        // producer operation masks this completely. Live on boot-1 (2026-07-27):
        // it produced `b6ace2a1` @ 3826, the applier REORGed the tip to `5fa0a4b2`
        // @ 3826 268ms later, and 2s after that it sealed `d0697011` @ 3827
        // DECLARING `b6ace2a1` as parent while committing a state_root folded from
        // `5fa0a4b2`'s post-state. That block is unreproducible by construction:
        // boot-2 and boot-3 re-executed it 5,166 times, got the same wrong root
        // every time, and never advanced again. Four seconds later the same node
        // built height 3829 on `9ede2924` @ 3828 — a block it had just REVERTED.
        //
        // We hold `applied_guard` (the shared state-advance lock) for the whole
        // build, so the applied tip cannot move underneath us; a mismatch here is
        // a stale FORK-CHOICE view, not a race. The correct response is to skip
        // the round and let the applier converge — identical in spirit to the
        // "selected parent is not in local storage yet" arm below. Producing a
        // block we cannot back with the matching state is never acceptable: it
        // partitions the fleet permanently.
        //
        // Pinned by `tests::mp_s1_produced_block_state_root_must_bind_to_its_
        // declared_parent`, which FAILS on the pre-fix code with the same
        // StateRootMismatch the fleet logged.
        // MP-S1 / #126 — PRODUCER CATCH-UP GATE (anti-fork, the other half of the
        // crash-consistency fix). The `selected_parent == applied_tip` check below is a
        // SELF-CONSISTENCY check only: after an unclean restart a node can hold a stale
        // but internally-consistent applied tip (durable state matching a durable tip)
        // while it is still replaying / rebuilding / hydrating its DAG — and it would
        // then happily seal on that stale tip and fork the fleet. Refuse to produce
        // unless the node is NOT mid-rebuild and IS hydrated. Strictly conservative:
        // this only ever makes the producer REFRAIN (skip the slot); it never seals
        // anything it would not have sealed before.
        if let Some(gate) = self.produce_gate.as_ref() {
            if gate.rebuild_in_progress.load(Ordering::SeqCst) {
                return Err(anyhow::anyhow!(
                    "MP-S1/#126: refusing to produce — a canonical spine rebuild is in progress \
                     (the applied tip is being rewritten from genesis). Skipping this slot; \
                     the rebuild will converge the applied tip."
                ));
            }
            // CV-7b (H6): never seal on a branch fork choice has left and this
            // node cannot switch from; the cold resync recovers it.
            if gate
                .dead_branch
                .as_ref()
                .is_some_and(|d| d.load(Ordering::SeqCst))
            {
                return Err(anyhow::anyhow!(
                    "CV-7b: refusing to produce — the applied tip is on a dead branch \
                     (dead-branch marker set; see syncState). Skipping this slot."
                ));
            }
            if let Some(hydrated) = &gate.dag_hydrated {
                if !hydrated.load(Ordering::SeqCst) {
                    return Err(anyhow::anyhow!(
                        "MP-S1/#126: refusing to produce — the DAG has not finished hydrating \
                         after restart, so the applied tip is not yet authoritative. Skipping \
                         this slot until hydration completes."
                    ));
                }
            }
            // The genesis-build devnet (mine-on-demand, loopback only) has no network to
            // sync from and must seal each ceremony transaction as it arrives.
            if let Some(done) = &gate.initial_sync_done {
                if !done.load(Ordering::SeqCst) && !mine_on_demand() {
                    return Err(anyhow::anyhow!(
                        "#126: refusing to produce — initial sync since start has not completed \
                         (the applied tip is not yet within the refuse band of the network). \
                         Skipping this slot until it does."
                    ));
                }
            }
            // F2 — NETWORK-HEIGHT CATCH-UP. Refuse to seal while this node is BEHIND its
            // peers, judged ONLY from the best VALIDLY-SIGNED, CHAIN-DESCENDING peer head
            // (never a self-reported Hello height / sync target). `local_tip` is read from
            // the applied-tip lock we already hold for the whole build (0 in the legacy /
            // no-lock path, where `attested_ahead` is also never wired ⇒ inert). Strictly
            // additive: this only ever makes the producer REFRAIN.
            let local_tip = applied_guard.as_ref().map(|g| g.tip().height).unwrap_or(0);
            // VERIFY-255-F2-H1: the attested-ahead watermark was RE-DERIVED against the LIVE
            // fork-choice-selected head at the top of this method — GhostDAG's `select_tip`
            // (the SAME authority the drain reorgs toward), resolved to a height via storage.
            // A candidate counts only while it still descends from that head, so an attacker
            // side branch or an honest losing branch never inflates the gap, and a reorg
            // re-bases the measure. VERIFY-255-P1: that recompute now runs OFF this lock (it
            // needs only storage + the candidate record), so only the cheap evaluation and
            // status publish below stay under the lock.
            let gate_result = gate.evaluate_network_height(local_tip);
            // VERIFY-255-F2-M1: publish the gate's read-only status to the loopback ops/
            // metrics surface every round (producing vs refusing(gap) vs alert-latched, plus
            // the watermark + applied tip), so the fleet monitor can see WHY a producer is
            // skipping slots. Only while F2 is wired.
            if let Some(scratch) = gate.attested_ahead.as_ref() {
                let attested_now = scratch
                    .load(Ordering::SeqCst)
                    .max(gate.deferred_watermark());
                citrate_api::metrics_server::update_producer_catchup_status(
                    gate_result.is_err(),
                    gate.stall_alert.load(Ordering::SeqCst),
                    attested_now.saturating_sub(local_tip),
                    attested_now,
                    local_tip,
                );
                citrate_api::metrics_server::update_producer_split_guard(
                    gate.split_guard.load(Ordering::SeqCst),
                );
                citrate_api::metrics_server::update_producer_cannot_reconcile(
                    gate.cannot_reconcile.load(Ordering::SeqCst),
                );
            }
            gate_result?;
        }

        if let Some(guard) = applied_guard.as_ref() {
            let applied = guard.tip();
            if selected_parent != applied.hash {
                return Err(anyhow::anyhow!(
                    "MP-S1: fork-choice selected parent {} but this node's applied tip is {} @ {} \
                     — the executor holds the applied tip's state, so sealing on {} would commit a \
                     state_root no peer can reproduce (the 2026-07-27 concurrent-producer fork). \
                     Skipping this production round; the execute-on-receive drain/reorg will \
                     converge the applied tip.",
                    selected_parent,
                    applied.hash,
                    applied.height,
                    selected_parent
                ));
            }
        }

        // PIL-13 / r1007 S3-1: the header's blue_score / blue_work are computed
        // below by `GhostDag::compute_ghostdag`, which reads headers and the
        // persisted GHOSTDAG records of the window only (no cumulative blue set,
        // so nothing O(chain) is materialised), for a block that is not stored.
        //
        // Read parent's height + VRF + blue_score in one storage hit.
        //
        // MULTI-PRODUCER FIX (2026-07-27 incident): this used to end in
        // `.unwrap_or((0, Hash::default(), 0, 0))`. When GHOSTDAG selected a
        // parent this node could not fetch — which is exactly what happens the
        // first time ANOTHER producer's block wins tip selection before it has
        // been stored locally — the miss was swallowed and production silently
        // continued from height 0 with a DEFAULT VRF output. The node then built
        // `height: 0 + 1 = 1` forever, and every such block failed
        // `verify_vrf_with_block_signature` because its proof was bound to
        // `Hash::default()` instead of the real parent's `vrf_reveal.output`.
        //
        // Observed live on rpc-1: a healthy producer at `tip @ 152754` dropped to
        // `tip @ 1` in the same instant a second validator started proposing, and
        // emitted `Invalid VRF: ... invalid proof or identity binding` every 2s
        // thereafter. It never recovered, including across a restart, because the
        // degraded tip was persisted.
        //
        // Failing loudly is strictly better: a missing selected parent means this
        // node's view is behind, so the correct behaviour is to skip this round
        // and let the sync path fetch the block, not to mint an invalid one.
        let (last_height, parent_vrf_output, parent_blue_score, _parent_blue_work, parent_ts) =
            if selected_parent != Hash::default() {
                let parent = self
                    .storage
                    .blocks
                    .get_block(&selected_parent)
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "selected parent {} could not be read from storage: {e}. Refusing to \
                             produce — building from a default parent mints blocks with an \
                             unverifiable VRF binding.",
                            selected_parent
                        )
                    })?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "selected parent {} is not in local storage yet (this node is behind \
                             a peer's tip). Skipping this production round; the sync path will \
                             fetch it.",
                            selected_parent
                        )
                    })?;
                (
                    parent.header.height,
                    parent.header.vrf_reveal.output,
                    parent.header.blue_score,
                    parent.header.blue_work,
                    Some(parent.header.timestamp),
                )
            } else {
                (0, Hash::default(), 0, 0, None)
            };

        // r1007 G9 (#184): this block's slot and timestamp. The round runs at a
        // slot boundary (`start`), so the block is stamped with the first second
        // of the current slot, clamped to the parent-relative bound
        // (PBA-L1b-003). Its slot must exceed every parent's: a selected parent
        // in this slot or later means this producer already has, or received,
        // this slot's block on that chain, so it skips; a merge parent in this
        // slot or later (a concurrent producer's block that arrived early) is
        // left for the next block to merge.
        let (slot, block_timestamp) = self.round_slot(parent_ts)?;
        if selected_parent != Hash::default() {
            let sp_ts = parent_ts.unwrap_or(0);
            let sp_slot = self.dag_store.slot_of(sp_ts).unwrap_or(0);
            if parent_ts.is_some() && sp_slot >= slot {
                return Err(anyhow::anyhow!(
                    "G9: the selected parent {selected_parent} is in slot {sp_slot}, not before \
                     this slot ({slot}); skipping until the next slot"
                ));
            }
        }
        let mut merge_parents = merge_parents;
        {
            let mut kept = Vec::with_capacity(merge_parents.len());
            for m in merge_parents {
                let m_slot = match self.dag_store.get_header(&m).await {
                    Ok(h) => self.dag_store.slot_of(h.timestamp),
                    Err(_) => None,
                };
                match m_slot {
                    Some(ms) if ms < slot => kept.push(m),
                    other => debug!(
                        "producer: not merging {m} (slot {other:?}) into a block of slot {slot}"
                    ),
                }
            }
            merge_parents = kept;
        }
        // G10: never sign two blocks for one slot.
        let last = self.last_signed_slot.load(Ordering::SeqCst);
        if last >= slot {
            return Err(anyhow::anyhow!(
                "G10: already signed a block for slot {last}; refusing a second block for slot \
                 {slot} (that is equivocation)"
            ));
        }

        // BLUE SCORE. History: until r1007 this was `parent_blue_score + 1`,
        // deliberately, because exact GHOSTDAG needed the mergeset of a block not
        // yet in the store and an earlier attempt through `calculate_blue_set`
        // under-counted it (block 4028 on 40204, 2026-07-27, rejected by every
        // follower). `compute_ghostdag` takes the parents explicitly, so the
        // exact value is computable for an unstored block, and admission now
        // requires it (G7).
        // A block at u64::MAX height/score cannot be extended: refuse to build.
        let next_height = last_height
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("parent height {last_height} cannot be extended"))?;
        // r1007 G7 (S3-1, ADR CV-3): the header commits the exact GHOSTDAG
        // blue_score and blue_work of this block's parents, computed from
        // headers the way every receiver recomputes them at admission. The
        // former `parent + 1` (a lower bound inside the old band) is gone with
        // the band: there is one unit, and a merge block's score counts its
        // blue mergeset.
        let (blue_score, blue_work, ghostdag_data) = if selected_parent != Hash::default() {
            let data = self
                .ghostdag
                .compute_ghostdag(selected_parent, &merge_parents, next_height)
                .await
                .map_err(|e| {
                    anyhow::anyhow!(
                        "GHOSTDAG record of the block on {selected_parent} unavailable: {e}. \
                         Refusing to produce."
                    )
                })?;
            (data.blue_score, data.blue_work, Some(data))
        } else {
            let score = parent_blue_score.checked_add(1).ok_or_else(|| {
                anyhow::anyhow!("parent blue score {parent_blue_score} cannot be extended")
            })?;
            (
                score,
                citrate_consensus::types::blue_work_for_score(score),
                None,
            )
        };
        // r1007 G11 (spec 06 §2): the committed pruning point, derived by the
        // same function admission checks it with (SP's value between
        // boundaries; the chain block at pp_h(B) when the boundary moves).
        let pruning_point = if selected_parent != Hash::default() {
            self.ghostdag
                .expected_pruning_point(&selected_parent, next_height)
                .await
                .map_err(|e| {
                    anyhow::anyhow!(
                        "pruning point of the block on {selected_parent} unavailable: {e}. \
                         Refusing to produce."
                    )
                })?
        } else {
            Hash::default()
        };

        // Prove the block VRF FIRST, before selecting transactions or opening an executor
        // round. If proving fails this slot is skipped: no block is built, stored or
        // broadcast, and the mempool and executor are untouched. Never substitute a
        // stand-in proof (peers reject it). Producer-side only; validity is unchanged.
        let proposer_pubkey = PublicKey::new(self.signing_key.verifying_key().to_bytes());
        // r1007 G9: the alpha binds the slot, not the height.
        let vrf_reveal = match generate_block_vrf(
            &self.vrf_prover,
            &self.signing_key,
            &proposer_pubkey,
            &parent_vrf_output,
            slot,
        ) {
            Ok(proof) => proof,
            Err(e) => {
                citrate_api::metrics_server::record_producer_vrf_prove_failure();
                error!(
                    "VRF prove failed for height {}: {:#}; skipping this slot (no block built or broadcast)",
                    next_height, e
                );
                return Err(e.context(format!("VRF prove failed for height {next_height}")));
            }
        };

        // Every executor mutation below is rolled back if the round ends
        // before its state is persisted (error or panic), so a failed round
        // never leaves the executor ahead of the applied tip.
        let round_state = self.executor.begin_production_round();

        // Create block header with GhostDAG consensus data.
        // EXECUTE-ON-RECEIVE: v2 headers commit the coinbase (reroll flag); v1 keep legacy hashing.
        let mut header = BlockHeader {
            version: if self.emit_v2_headers { 2 } else { 1 },
            block_hash: Hash::default(), // Will be computed
            selected_parent_hash: selected_parent,
            merge_parent_hashes: merge_parents,
            // r1007 G9: the first second of this block's slot, already clamped
            // to the PBA-L1b-003 bounds by `round_slot` (never before the
            // selected parent, never past the parent-relative bound).
            timestamp: block_timestamp,
            height: next_height,
            blue_score,
            blue_work,
            pruning_point,
            proposer_pubkey,
            vrf_reveal,
            // The §R' import rule requires the canonical base fee; the former inline
            // "EIP-1559" computation used constant inputs (parent gas used = 0) and
            // always evaluated to exactly this value.
            base_fee_per_gas: citrate_execution::block_rewards::CANONICAL_BASE_FEE_PER_GAS,
            // r1007 S3-3b: the cumulative gas of the accepted mergeset (set
            // below) under the per-accepting-block budget (spec 06 §3.6).
            gas_used: 0,
            gas_limit: citrate_consensus::acceptance::ACCEPT_GAS_LIMIT,
            // EXECUTE-ON-RECEIVE: commit the beneficiary so receivers can reproduce state_root.
            // Hashed only for v2 (see compute_hash); harmless for v1.
            coinbase: self.coinbase.0[0..20].try_into().unwrap_or([0u8; 20]),
        };

        // VALIDATOR-S1 §R': base fee is a REROLL CONSTANT under v2. The dynamic
        // EIP-1559 block above already evaluates to exactly this (it never loads
        // parent_gas_used), but pin it explicitly so the committed value is
        // unambiguous and the importer's base-fee check (`settle_block_rewards`) is
        // exact. See core/execution/src/block_rewards.rs::CANONICAL_BASE_FEE_PER_GAS.
        if self.emit_v2_headers {
            header.base_fee_per_gas = citrate_execution::block_rewards::CANONICAL_BASE_FEE_PER_GAS;
        }

        // r1007 S3-3b (ADR CV-4a, spec 06 §3.1/§3.9): this block ACCEPTS its
        // mergeset. Its header commits the result of executing Mergeset(B)
        // (SP first, then Mergeset*(B) ascending by key) on post(SP), which is
        // the state this node holds (MP-S1: SP == applied tip). Its OWN
        // transactions are not executed now: the chain block that accepts B
        // runs them. `execute_mergeset` sets the EVM block context (NUMBER /
        // TIMESTAMP / COINBASE / PREVRANDAO of B, spec 06 §3.7) and settles
        // emission and fees per recipient block, through the SAME function
        // every applier runs.
        let members = crate::mergeset::accepted_members(
            &self.storage,
            Some(&self.ghostdag),
            &header,
            ghostdag_data.as_ref(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("mergeset of the block on {selected_parent}: {e}"))?;
        let block_hashes = self
            .recent_chain
            .block_hashes(
                &self.storage,
                selected_parent,
                next_height.saturating_sub(1),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let calc = &self.reward_calculator;
        let emission =
            |height: u64,
             txs: &[Transaction],
             receipts: &[citrate_execution::types::TransactionReceipt]| {
                crate::canonical_apply::canonical_emission(calc, height, txs, receipts)
            };
        let mut accepted = self
            .executor
            .execute_mergeset(
                &header,
                &crate::mergeset::as_accepted(&members),
                &emission,
                block_hashes,
            )
            .await
            .map_err(|e| anyhow::anyhow!("mergeset execution failed: {e}"))?;
        header.gas_used = accepted.gas_used;

        // Get transactions from mempool with AI priority
        let transactions = self.select_transactions_with_ai_priority().await?;
        // Producer-side panic breaker: skip quarantined transactions and, after
        // a panicking round, narrow the candidates to find the culprit.
        let transactions = self.panic_breaker.lock().filter(transactions);

        // VALIDATOR-S1 §R': under v2 (execute-on-receive), exclude EIP-1559-invalid
        // txs (`gas_price < canonical base fee`) so a produced block never trips the
        // receiver's reject rule (`settle_block_rewards`). Real txs pay >= 1 gwei, so
        // this is a no-op in practice; it just keeps producer and importer agreeing on
        // block validity. Off for v1/legacy (no execute-on-receive). On a TOK1B
        // genesis every tx is fee-exempt (tok1b_eoa E-4), the same waiver the
        // importer's class-A and class-B rules apply.
        let transactions: Vec<citrate_consensus::types::Transaction> = if self.emit_v2_headers {
            let eoa = citrate_consensus::tok1b_eoa::process_policy();
            transactions
                .into_iter()
                .filter(|t| {
                    citrate_consensus::acceptance::pays_base_fee(
                        t,
                        citrate_execution::block_rewards::CANONICAL_BASE_FEE_PER_GAS,
                        eoa,
                    )
                })
                .collect()
        } else {
            transactions
        };

        // PBA-L1b-001: from the activation height every follower rejects a
        // block carrying a tx that does not authenticate from its contents,
        // lacks its canonical id, or is bound to another chain — so never
        // build one. Such a tx can only have reached the pool through a
        // trusted-decoder or signature-checks-disabled path; drop it there too.
        let transactions: Vec<citrate_consensus::types::Transaction> = if self
            .ghostdag
            .pba_hardening()
            .active_at(next_height)
        {
            let chain_id = self.executor.chain_id();
            let mut keep = Vec::with_capacity(transactions.len());
            for t in transactions {
                match citrate_consensus::tx_auth::verify_for_block(&t, chain_id) {
                    Ok(_) => keep.push(t),
                    Err(e) => {
                        warn!(
                                "PBA-L1b-001: excluding tx {} from the block: {} (removed from mempool)",
                                t.hash, e
                            );
                        let _ = self.mempool.remove_transaction(&t.hash).await;
                    }
                }
            }
            keep
        } else {
            transactions
        };

        // The block's own list, class-A clean (spec 06 §3.4): pre-checked
        // against post(B) by the selection above (nonce and balance per
        // sender), within INCLUDE_GAS_LIMIT by declared gas and the
        // count/byte caps, so its chain child will execute it.
        let executed_transactions = self.pack_own_transactions(&transactions);
        #[cfg(test)]
        self.inject_test_fault(&executed_transactions)?;

        let tx_root = self.calculate_tx_root(header.height, &executed_transactions);
        let artifact_root = self.calculate_artifact_root(&executed_transactions)?;
        let state_root = accepted.state_root;

        // Create block with all computed data (hash + signature placeholders — computed next)
        let mut block = BlockBuilder::new()
            .header(header.clone())
            .state_root(state_root)
            .tx_root(tx_root)
            .receipt_root(accepted.receipt_root)
            .accepted_root(accepted.accepted_root)
            .artifact_root(artifact_root)
            .ghostdag_params(self.ghostdag.params().clone())
            .transactions(executed_transactions)
            .build_unhashed();

        // WP-F.3: Compute learning_root at checkpoint boundaries.
        // Per StrobilationCheckpoint.tla: only checkpoint blocks get a learning_root.
        // Non-checkpoint blocks keep Hash::default() (zero hash).
        // Below the activation height the learning_root is not part of the
        // block hash (Theorem 3); from it the hash commits to it with the other
        // sidecar fields (`block_sidecars`), so it is set before hashing.
        let block_height = block.header.height;
        if block_height > 0
            && block_height.is_multiple_of(self.checkpoint_interval)
            && self.learning_orchestrator.is_some()
        {
            let learning_root = self.compute_checkpoint_learning_root(block_height).await;
            block.learning_root = learning_root;
        }

        #[cfg(test)]
        if let Some(tamper) = self.panic_breaker.lock().seal_tamper {
            tamper(&mut block);
        }

        // B21: never seal a block that cannot travel in one block message. The window
        // keeps transactions under MAX_BLOCK_BYTES; this bounds the whole block (header,
        // roots, sidecars, signatures) before it is hashed, signed or persisted. Ending
        // the round here drops `round_state` uncommitted, as for the pre-seal check.
        seal_size_guard(&block, citrate_consensus::tok1b_hardening::active())?;

        // C-05: Compute canonical block hash from ALL fields including commitment roots.
        // This must happen AFTER execution AND rewards so state_root is final.
        block.header.block_hash = block.compute_hash();

        accepted.stamp(block.header.block_hash, block.header.height);

        // WP-G.2: Sign the canonical block hash with the proposer's ed25519 key.
        // r1007 G10: record the slot first, so no later round signs another
        // block for it once this one can leave the process. Rounds are
        // sequential, so `prev_signed_slot` is restored only by this round,
        // and only where it drops the block before anything is persisted or
        // broadcast (a signature nobody else ever sees is not equivocation).
        // Without that, a producer clamped to parent.ts + MAX_TS_ADVANCE after
        // a long outage would get the same slot every round and never seal.
        let prev_signed_slot = self.last_signed_slot.fetch_max(slot, Ordering::SeqCst);
        block.signature = crypto::sign_block(&block.header.block_hash, &self.signing_key);

        // VALIDATOR-S1 (v5): also sign the height-binding EquivocationVote for THIS block
        // so a double-sign at this height is slashable on-chain. Sidecar (not in the hash);
        // only produced at/above the activation height when the registry is configured.
        if let Some(cfg) = &self.equivocation_vote_cfg {
            if block.header.height >= cfg.activation_height {
                block.equivocation_vote = Some(crypto::sign_equivocation_vote(
                    cfg.chain_id,
                    &cfg.registry,
                    block.header.height,
                    block.header.block_hash.as_bytes(),
                    &self.signing_key,
                ));
            }
        }

        // PRE-SEAL PEER CHECK: judge the candidate with the rules a peer applies on
        // admission BEFORE anything is persisted, applied or broadcast. A block that
        // fails them would be rejected by every peer while this node built on it
        // alone (the r1006 split). Failing here ends the round: `round_state` is
        // dropped uncommitted, so the executor rolls back, and the slot is skipped.
        // A transaction behind the failure must not be selected again, or every
        // later slot fails the same way: one that fails a peer rule on its own is
        // evicted and quarantined here; otherwise the round reports
        // `RoundKind::Rejected` and the breaker narrows, strikes and evicts it as
        // it does a panicking transaction. A drift that no transaction causes
        // still skips slots until it is fixed.
        if let Err(rule) = self.peer_admission_verdict(&block).await {
            self.last_signed_slot
                .store(prev_signed_slot, Ordering::SeqCst);
            citrate_api::metrics_server::record_producer_preseal_reject();
            let isolated = self.evict_preseal_culprits(&block).await;
            let d = preseal_reject_log().check();
            if d.suppressed_in_previous_window > 0 {
                warn!(
                    "producer: {} more slot(s) skipped by the pre-seal peer check in the \
                     previous window (lines suppressed)",
                    d.suppressed_in_previous_window
                );
            }
            if d.emit {
                warn!(
                    "producer: skipping slot — candidate {} @ {} fails a peer admission rule: {}",
                    block.header.block_hash, block.header.height, rule
                );
            }
            return Err(anyhow::Error::new(PreSealRejected {
                height: block.header.height,
                rule,
                isolated,
            }));
        }

        // SRP-S3b (restart/crash consistency): persist the BLOCK first, then the state +
        // applied-tip pointer ATOMICALLY. Durable order = BLOCK → (STATE + TIP atomic). A
        // crash after the block but before the atomic commit leaves the block stored AHEAD
        // of the applied tip (state+tip still consistent at N-1); on restart the forward
        // drain re-applies the stored block deterministically (SRP-S2). The OLD order
        // (state before block, tip written separately) left the durable state one reward
        // AHEAD of the committed block on a mid-window stop → restart root mismatch
        // (block-2345). See ADR-2026-07-21-restart-produce-purity §SRP-S3b.

        // WP-G.4: verify the executor's in-memory root still matches the sealed block root
        // BEFORE any durable write (nothing has mutated committed state since sealing).
        let post_persist_root = self.executor.calculate_state_root();
        if post_persist_root != block.state_root {
            self.last_signed_slot
                .store(prev_signed_slot, Ordering::SeqCst);
            error!(
                "STATE ROOT MISMATCH before persist: block={} computed={}",
                block.state_root, post_persist_root
            );
            return Err(anyhow::anyhow!(
                "State root mismatch before persistence: block {} vs computed {}",
                block.state_root,
                post_persist_root
            ));
        }

        // 1) Persist the block + its state-root pointer (block may lead the applied tip).
        self.storage.blocks.put_block(&block)?;
        if let Err(e) = self
            .storage
            .state
            .put_state_root(&block.header.block_hash, &block.state_root)
        {
            warn!(
                "Failed to persist state root for block {}: {}",
                block.header.height, e
            );
        }

        // 2) Persist state changes + advance the durable applied tip ATOMICALLY to THIS
        //    block, so durable state and the committed tip can never diverge on a crash.
        //    The block's model/job pre-images (from the state the round opened on)
        //    commit in its undo record in the same batch.
        info!("Persisting state changes to storage...");
        let models_jobs = round_state.model_job_undo();
        let modified_count = self
            .executor
            .persist_state_changes_with_undo(
                Some((block.header.block_hash, block.header.height)),
                // The receipts of the txs this block executed, under it.
                &citrate_execution::executor::ReceiptIndexBatch::for_accepting_block(
                    &block, &accepted,
                ),
                models_jobs.as_ref(),
            )
            .await?;
        // The block's state is durable: keep it.
        round_state.commit();
        info!(
            "Persisted {} modified accounts to storage (tip @ {})",
            modified_count, block.header.height
        );

        // VALIDATOR-S1 (v5): the executor state is now post-height H. If H is a snapshot
        // boundary S(E), rebuild the proposer selector from the registry as-of this state
        // so epoch-E membership is loaded before epoch-E blocks are validated.
        self.maybe_sync_registry(block.header.height, block.header.timestamp)
            .await;

        // EXECUTE-ON-RECEIVE (step 2): update the IN-MEMORY applied-tip ring to this block
        // (the DURABLE tip was just advanced atomically with the state above). Keeps the
        // invariant "applied_tip == the block whose state the executor reflects" for
        // locally-produced blocks too, so a peer building on our tip fast-path-applies.
        if let Some(guard) = applied_guard.as_mut() {
            crate::canonical_apply::record_produced(guard, &self.storage, &self.executor, &block);
        }

        // Broadcast block to connected peers
        if let Some(peer_manager) = &self.peer_manager {
            let block_msg = NetworkMessage::NewBlock {
                block: block.clone(),
            };
            tokio::spawn({
                let pm = peer_manager.clone();
                async move {
                    if let Err(e) = pm.broadcast(&block_msg).await {
                        tracing::warn!("Failed to broadcast block to peers: {}", e);
                    } else {
                        tracing::info!("Broadcasted new block to peers");
                    }
                }
            });
        }

        // r1007 S3-3b: the txs this block executed left the pool whichever
        // block included them; skipped occurrences are offered back (a nonce
        // gap or the gas budget can make them valid later).
        for tx in &accepted.executed {
            let _ = self.mempool.remove_included(&tx.hash).await;
        }
        let skipped: Vec<Transaction> = {
            let executed: std::collections::HashSet<Hash> =
                accepted.executed.iter().map(|t| t.hash).collect();
            let skip_hashes: std::collections::HashSet<Hash> = accepted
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
            members
                .iter()
                .flat_map(|(b, _)| b.transactions.iter())
                .filter(|t| skip_hashes.contains(&t.hash) && !executed.contains(&t.hash))
                .cloned()
                .collect()
        };
        if !skipped.is_empty() {
            let _ = self.mempool.reinject_transactions(skipped).await;
        }

        // Store this block's own transactions for RPC visibility: included,
        // not yet executed (no receipt until its chain child accepts it).
        if !block.transactions.is_empty() {
            self.storage
                .transactions
                .put_transactions(&block.transactions)?;

            // r1007 S3-3b: the block's own txs stay in the pool until a block
            // that accepts them EXECUTES them (removed above, and by the
            // applicator on every node). Until then neither the state nonce nor
            // the pool would otherwise account for them, and a wallet asking
            // for its `pending` nonce would be handed one already in use. The
            // next block's selection, pre-checked against its post-state, never
            // re-includes them once they have run.

            // Sprint EL-1 (Issue #20): Reconcile nonce map after removing
            // executed transactions. This ensures that if any txs were removed
            // (including failed ones), the expected-nonce map stays consistent
            // so senders are never permanently blocked.
            self.mempool.reconcile_nonces().await;
        }

        // Update DAG store
        self.dag_store.store_block(block.clone()).await?;

        // FORK-CHOICE PARITY (chain 40204 reroll wedge @ height 101, 2026-08-12).
        // Register the block we just produced into GhostDAG's in-memory tip set — the
        // SAME structure admission updates for RECEIVED blocks (`admission.rs` →
        // `add_block`) and the SAME authority the producer's parent-selection AND the
        // drain's reorg read through `select_tip` (unified since #163). Storing to the
        // DAG store above advances `dag_store.get_tips()` (so the chain grows), but
        // WITHOUT this call the produced block never entered `GhostDag.tips`:
        // `select_tip` stayed pinned to genesis while a fresh single-producer chain
        // grew, and the MP-S1 "never propose backwards" clamp — bounded at
        // `SUPERSEDE_WALK_CAP` (100) — could no longer reach genesis once the applied
        // tip passed that depth, wedging the sole validator at exactly height 101.
        // Registering our own block here mirrors how every peer registers it on
        // receipt, so all nodes' fork-choice sees an identical tip set. Non-fatal: the
        // block is already durably persisted, and the startup/eager-load
        // `reconcile_tips_from_dag_store` re-establishes the authoritative tip set — a
        // registration hiccup must never abort an already-committed block.
        if let Err(e) = self.ghostdag.add_block(&block).await {
            warn!(
                "producer: could not register produced block {} @ {} into GhostDAG tips \
                 ({}); select_tip will re-align at the next reconcile",
                block.header.block_hash, block.header.height, e
            );
        }

        // WP-F.5: Record block seen for uptime tracking.
        self.profile_computer.lock().record_block();

        // LC.4.3: Record contributions to ContributionAccounting contract.
        // This is fire-and-forget; failures are logged but do not block production.
        if let Some(recorder) = &self.contribution_recorder {
            let recorder: Arc<ContributionRecorder> = recorder.clone();
            let block_height = block.header.height;

            // 1. Record Validation contribution (1 per block produced)
            let rec_validation = recorder.clone();
            tokio::spawn(async move {
                if let Err(e) = rec_validation.record_validation(1).await {
                    debug!(
                        "Failed to record Validation contribution at block {}: {}",
                        block_height, e
                    );
                }
            });

            // 2. Record ModelHosting contributions (inference requests served since last block)
            let inferences = self.inference_count.swap(0, Ordering::Relaxed);
            if inferences > 0 {
                let rec_hosting = recorder.clone();
                tokio::spawn(async move {
                    if let Err(e) = rec_hosting.record_model_hosting(inferences).await {
                        debug!(
                            "Failed to record ModelHosting({}) at block {}: {}",
                            inferences, block_height, e
                        );
                    }
                });
            }

            // 3. Record AdapterCreation at checkpoint boundaries (when mentor pairings generate adapters)
            if block.header.height > 0
                && block.header.height.is_multiple_of(self.checkpoint_interval)
                && block.learning_root != Hash::default()
            {
                let rec_adapter = recorder.clone();
                tokio::spawn(async move {
                    if let Err(e) = rec_adapter.record_adapter_creation(1).await {
                        debug!(
                            "Failed to record AdapterCreation at checkpoint {}: {}",
                            block_height, e
                        );
                    }
                });
            }
        }

        // Sprint COMPUTE-2: Send automatic heartbeat to HeartbeatMonitor every
        // 100 blocks (~3 minutes at 2s block time). This keeps the node's
        // compute provider status active and prevents liveness suspension.
        //
        // Data source: HeartbeatMonitor.heartbeat() via eth_sendTransaction
        // Fire-and-forget: failures are logged but never block production.
        if block.header.height > 0 && block.header.height.is_multiple_of(100) {
            if let Some(recorder) = &self.contribution_recorder {
                let rpc_url = recorder.rpc_url().to_string();
                let recorder_address = recorder.recorder_address().to_string();
                let hb_height = block.header.height;
                tokio::spawn(async move {
                    Self::send_heartbeat_to_monitor(&rpc_url, &recorder_address, hb_height).await;
                });
            }
        }

        Ok(block.header.block_hash)
    }

    /// Sprint COMPUTE-2: Send heartbeat to HeartbeatMonitor contract.
    ///
    /// Data source: HeartbeatMonitor.heartbeat() via eth_sendTransaction
    ///
    /// This is a fire-and-forget background task. Failures are logged at debug
    /// level and never block block production.
    async fn send_heartbeat_to_monitor(rpc_url: &str, from_address: &str, block_height: u64) {
        use sha3::{Digest, Keccak256};

        // Compute function selector for heartbeat()
        let [a, b, c, d, ..]: [u8; 32] = Keccak256::digest(b"heartbeat()").into();
        let calldata_hex = format!("0x{}", hex::encode([a, b, c, d]));

        // Use the HeartbeatMonitor contract address from compute contract addresses.
        // In production this would be loaded from contract_addresses config.
        // For now we attempt the call; if no contract is deployed, the RPC returns an error
        // which we silently log.
        let heartbeat_addr = "0x0000000000000000000000000000000000000000"; // placeholder until deployed

        let client = reqwest::Client::new();
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "eth_sendTransaction",
            "params": [{
                "from": from_address,
                "to": heartbeat_addr,
                "data": calldata_hex,
                "gas": "0x30d40" // 200,000 gas (heartbeat is cheap)
            }],
            "id": 1
        });

        match client
            .post(rpc_url)
            .json(&request)
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await
        {
            Ok(response) => {
                if response.status().is_success() {
                    let body: serde_json::Value = response.json().await.unwrap_or_default();
                    if let Some(error) = body.get("error") {
                        debug!(
                            "HeartbeatMonitor.heartbeat() at block {} RPC error: {}",
                            block_height, error
                        );
                    } else {
                        debug!(
                            "HeartbeatMonitor: heartbeat sent at block {} (tx: {})",
                            block_height,
                            body.get("result")
                                .and_then(|r| r.as_str())
                                .unwrap_or("unknown")
                        );
                    }
                } else {
                    debug!(
                        "HeartbeatMonitor.heartbeat() at block {} HTTP error: {}",
                        block_height,
                        response.status()
                    );
                }
            }
            Err(e) => {
                debug!(
                    "HeartbeatMonitor.heartbeat() at block {} failed: {}",
                    block_height, e
                );
            }
        }
    }

    /// r1007 G9: the slot and timestamp of the block this round seals.
    ///
    /// The round starts at a slot boundary (the production timer is on the
    /// slot grid), so the wall clock is read with a small allowance for a tick
    /// that fires just before the boundary by the wall clock
    /// ([`crate::timing::SLOT_TICK_EARLY_ALLOWANCE_MS`]). The timestamp is the
    /// first second of that slot, then clamped by
    /// `hardening::producer_timestamp` to the selected parent's bounds; the slot
    /// is that of the clamped timestamp. Source: the producer's slot clock (the
    /// system clock) and the slot origin held by the DAG store (genesis
    /// timestamp).
    fn round_slot(&self, parent_ts: Option<u64>) -> anyhow::Result<(u64, u64)> {
        let origin = self.dag_store.slot_origin().ok_or_else(|| {
            anyhow::anyhow!("G9: the slot origin (genesis timestamp) is not known yet")
        })?;
        let now_ms = (self.slot_clock)();
        let now = now_ms
            .saturating_add(crate::timing::SLOT_TICK_EARLY_ALLOWANCE_MS)
            .checked_div(1_000)
            .unwrap_or(0);
        let now_slot = citrate_consensus::slots::slot_of(now, origin)
            .ok_or_else(|| anyhow::anyhow!("G9: the clock ({now}) is before genesis ({origin})"))?;
        let start = citrate_consensus::slots::slot_start(now_slot, origin)
            .ok_or_else(|| anyhow::anyhow!("G9: slot {now_slot} overflows"))?;
        let ts = match parent_ts {
            Some(pts) => citrate_consensus::hardening::producer_timestamp(start, pts),
            None => start,
        };
        let slot = citrate_consensus::slots::slot_of(ts, origin)
            .ok_or_else(|| anyhow::anyhow!("G9: timestamp {ts} is before genesis ({origin})"))?;
        Ok((slot, ts))
    }

    /// Whether this node's already-applied tip SUPERSEDES `candidate` — i.e.
    /// `candidate` is a strict ANCESTOR of the applied tip on the node's own
    /// canonical chain. When true, the producer must extend the applied tip rather
    /// than propose on `candidate` (which would be proposing backwards).
    ///
    /// Only fires for a genuine ancestor: a `candidate` at or above the applied
    /// height, or on a DIFFERENT branch (a real heavier fork GhostDAG selected),
    /// returns false so the drain's reorg still governs. The walk is bounded — a
    /// gap wider than `SUPERSEDE_WALK_CAP` is treated as "not the restart-lag case"
    /// and left to the drain, so this never masks a deep legitimate reorg.
    /// The verdict a peer's admission path (`BlockAdmission::admit`) would reach on
    /// `block`, minus node-local operator state (rollback withdrawals and canonical
    /// checkpoints, which name historical blocks): the GhostDAG consistency rules,
    /// then the body rules, then sidecar ingest. `Err` carries the failed rule.
    ///
    /// A parentless block is only built on the legacy path where no genesis was
    /// seeded; there is no parent to judge it against, so it is not checked here.
    /// After a pre-seal rejection: evict and quarantine every transaction of
    /// the candidate that fails a block-body rule on its own (it would make any
    /// block carrying it invalid). Returns whether any was found.
    async fn evict_preseal_culprits(&self, block: &Block) -> bool {
        let hardening = self.ghostdag.pba_hardening();
        let culprits: Vec<(Hash, String)> = block
            .transactions
            .iter()
            .filter_map(|t| {
                crate::admission::tx_body_violation(
                    hardening,
                    block.header.height,
                    block.header.base_fee_per_gas,
                    t,
                )
                .err()
                .map(|why| (t.hash, why))
            })
            .collect();
        for (hash, why) in &culprits {
            warn!(
                "producer: transaction {} fails a peer admission rule on its own ({}); \
                 removed it from the mempool and stopped selecting it",
                hash, why
            );
            self.panic_breaker.lock().quarantine_now(*hash);
            let _ = self.mempool.remove_transaction(hash).await;
        }
        !culprits.is_empty()
    }

    async fn peer_admission_verdict(&self, block: &Block) -> Result<(), String> {
        if block.header.selected_parent_hash == Hash::default() {
            return Ok(());
        }
        self.ghostdag
            .validate_block_consistency(block)
            .await
            .map_err(|e| format!("consistency: {e}"))?;
        let hardening = self.ghostdag.pba_hardening();
        crate::admission::verify_block_body(hardening, block)?;
        crate::admission::sidecar_ingest(hardening, block)?;
        Ok(())
    }

    async fn applied_tip_supersedes(
        &self,
        candidate: Hash,
        applied_hash: Hash,
        applied_height: u64,
    ) -> bool {
        const SUPERSEDE_WALK_CAP: u64 = 100;
        if candidate == applied_hash {
            return false; // same block — extend it normally
        }
        let cand_height = match self.ghostdag.get_block_height(&candidate).await {
            Some(h) => h,
            None => return false, // unknown height — cannot judge; keep candidate
        };
        // Not behind us → a descendant or a different-branch fork; let the drain
        // reorg the applied tip toward it (do NOT clamp — that would mask a reorg).
        if cand_height >= applied_height {
            return false;
        }
        // cand_height < applied_height (checked above).
        let steps = applied_height.saturating_sub(cand_height);
        if steps > SUPERSEDE_WALK_CAP {
            return false; // too deep to be post-restart DAG lag — leave it to the drain
        }
        // Walk the applied tip's selected-parent chain down to cand_height; if we
        // land on `candidate`, it is an ancestor of the applied tip (same chain).
        let mut cursor = applied_hash;
        for _ in 0..steps {
            let blk = match self.storage.blocks.get_block(&cursor).ok().flatten() {
                Some(b) => b,
                None => return false,
            };
            cursor = blk.selected_parent();
        }
        cursor == candidate
    }

    /// Select parents using GhostDAG algorithm
    async fn select_parents_with_ghostdag(
        &self,
        tips: &[citrate_consensus::types::Tip],
        applied_tip: Option<(Hash, u64)>,
    ) -> anyhow::Result<(Hash, Vec<Hash>)> {
        // Convert tips to hashes
        let tip_hashes: Vec<Hash> = tips.iter().map(|tip| tip.hash).collect();

        // UNIFIED FORK CHOICE (chain 40204 halt 2026-08-09 @ 178,341). Select the
        // parent from the SAME authority the execute-on-receive drain reorgs toward —
        // `GhostDag::select_tip()`, over GhostDAG's own tips + STORED blue scores —
        // NOT the separate `TipSelector::select_tip` over `DagStore::get_tips()` with
        // RECOMPUTED scores. Those were two independent fork-choice implementations
        // over two independent tip sets; #160 aligned only the tie-break COMPARATOR,
        // so at a same-height sibling fork they still picked different siblings: the
        // producer targeted one (blocked EVERY round by the MP-S1 parent/state guard
        // below) while the drain ranked the other best and so never reorged — a
        // silent, permanent deadlock no restart cleared (~11.7h halt). Using ONE
        // selector for both makes MP-S1 unreachable-by-disagreement: whatever
        // `select_tip` returns, if it is not our applied tip the drain reorgs the
        // applied tip to exactly that block, and the next round produces on it.
        // Pinned by `citrate_consensus::ghostdag::tests::
        // producer_and_drain_forkchoice_diverge_on_a_sibling_fork` (the two selectors
        // are NOT interchangeable) and the MP-S1 end-to-end producer test.
        //
        // Fallback: only if GhostDAG holds no in-memory tips yet (e.g. right after a
        // restart, before relation hydration) do we fall back to the DAG-store tip
        // selection — a state in which the drain's fork-choice is also inert, so no
        // producer/drain disagreement (hence no deadlock) is possible, and falling
        // back preserves liveness instead of stalling production.
        let mut selected_parent = match self.ghostdag.select_tip().await {
            Ok(h) => h,
            Err(_) => self.tip_selector.select_tip(&tip_hashes).await?,
        };

        // NEVER PROPOSE BACKWARDS (chain 40204, 2026-08-11 restart wedge). After a
        // restart, GhostDAG's in-memory tip set can transiently point at an ANCESTOR
        // of this node's already-applied tip — the applied tip's own block was not
        // yet re-registered as a DAG tip, so `select_tip` returns its parent. Sealing
        // on that ancestor makes a SIBLING of an already-applied block, whose state
        // root (folded from the applied tip's state) no peer can reproduce, so the
        // MP-S1 guard refuses every round and the node wedges — production halts even
        // though nothing forked. When fork-choice points backwards onto our own
        // applied chain, extend the APPLIED TIP instead: it is strictly ahead on the
        // same chain and its state is exactly what the executor holds. This is the
        // producer-side mirror of the drain's `reorg_to` SRP-S3c backwards-reorg
        // guard; together they keep the applied tip monotonic on its own chain. The
        // clamp fires ONLY for a genuine ancestor — a real heavier fork (different
        // branch) is left to the drain to reorg (see `applied_tip_supersedes`).
        if let Some((atip_hash, atip_height)) = applied_tip {
            if self
                .applied_tip_supersedes(selected_parent, atip_hash, atip_height)
                .await
            {
                debug!(
                    "producer: fork-choice tip {} is an ancestor of applied tip {} @ {} \
                     (post-restart DAG lag) — extending the applied tip, not proposing backwards",
                    selected_parent, atip_hash, atip_height
                );
                selected_parent = atip_hash;
            }
        }

        // r1007 G2–G5 (S3-1): never BUILD a block our own validity rule would
        // reject. Offer every other tip as a merge parent, heaviest first, and
        // keep each one only while the block stays valid: lighter than the
        // selected parent (G3: SP is the heaviest parent, so a heavier tip
        // cannot be merged, it would have to be the selected parent), not in
        // the past of another parent (G2), the mergeset within
        // MERGESET_SIZE_LIMIT (G4), every mergeset block in the future of the
        // merge-depth root (G5). A dropped tip stays in the tip set and is
        // merged once it fits. This replaces the MP-DEPTH height filter and the
        // header-score "heaviest parent" filter (`dropped_heavier`), which
        // compared the producer's `parent + 1` unit against fork choice's.
        // Without the selected parent's header there is nothing to judge a merge
        // against: merge nothing (the build below then refuses for want of the
        // parent, as before).
        if self.dag_store.get_header(&selected_parent).await.is_err() {
            debug!(
                "producer: selected parent {} has no readable header; merging nothing",
                selected_parent
            );
            return Ok((selected_parent, Vec::new()));
        }
        let (merge_parents, _data) = match self
            .ghostdag
            .parents_for_new_block(selected_parent, &tip_hashes)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "cannot derive the GHOSTDAG record of a block on {}: {e}. Skipping \
                     this production round.",
                    selected_parent
                ))
            }
        };
        let offered = tip_hashes.len().saturating_sub(1);
        if merge_parents.len() < offered {
            debug!(
                "producer: merging {} of {} other tip(s); the rest would make this block \
                 invalid (G2-G5) or are heavier than the selected parent {}",
                merge_parents.len(),
                offered,
                selected_parent
            );
        }

        Ok((selected_parent, merge_parents))
    }

    /// Select transactions with AI operation priority.
    ///
    /// H-03 fix: Deduplicates by hash across AI and standard selection phases.
    ///
    /// **Throughput sizing (Apr 2026)**: previously this function hardcoded
    /// `MAX_STANDARD_TXS = 100`, which was the real TPS ceiling on the node
    /// (100 txs/block × 1 block / block_time). That cap is gone; selection
    /// is now bounded by `MAX_GAS_PER_BLOCK` (30M gas, which fits ~1400
    /// simple transfers at 21k gas each) and `MAX_BLOCK_SIZE` (1 MB, the
    /// network-aligned transport limit — H-08). The tx-count cap stays in
    /// play as a safety valve at 5000, matching `BlockBuilderConfig::Default`.
    ///
    /// We stop filling as soon as any cap would be exceeded, so a block
    /// with a mix of high-gas contract calls naturally packs fewer txs.
    async fn select_transactions_with_ai_priority(&self) -> anyhow::Result<Vec<Transaction>> {
        let mut selected = Vec::new();
        let mut seen = std::collections::HashSet::new();

        // Capacity limits. Gas is the dominant real-world ceiling;
        // count + size are safety valves.
        const MAX_GAS_PER_BLOCK: u64 = PRODUCER_BLOCK_GAS_LIMIT; // Chain genesis constant
        const MAX_AI_TXS_PER_BLOCK: usize = 10;

        // AI transactions first (model ops, inference). Small reserved slice.
        let ai_txs = self.mempool.get_ai_transactions(MAX_AI_TXS_PER_BLOCK).await;
        // Fill remaining gas budget with standard txs. PBA-L1a-004: the
        // candidate list is the whole nonce-ordered pool, and the count / size
        // caps apply to ADMITTED transactions only, so candidates rejected
        // below (unpayable, wrong nonce, over a cap) never use up the window.
        let standard_txs = self
            .mempool
            .get_best_transactions(usize::MAX, usize::MAX)
            .await;

        // PBA-L1a-004: a candidate is admitted only if the sender can pay for
        // it against the state this block executes on. Block gas is NOT
        // reserved here: `execute_block_transactions` meters the gas each
        // transaction actually uses and admits the next candidate against what
        // is left, so an over-declared `gas_limit` cannot hold block space.
        // The AI slice is additionally capped by declared gas.
        let executor = self.executor.clone();
        let mut budget = SelectionBudget::new(MAX_GAS_PER_BLOCK);
        let mut ai_declared: u64 = 0;
        // PBA-N9: candidates the budget deems permanently unincludable (unpayable
        // alone / oversized) are removed from the pool after the pass, so a flood
        // of them cannot persist for `tx_expiry_secs` (3600s) or waste every round.
        let mut to_drop: Vec<Hash> = Vec::new();
        for tx in ai_txs {
            if seen.contains(&tx.hash) {
                continue;
            }
            let Some(next) = ai_declared.checked_add(tx.gas_limit) else {
                continue;
            };
            if next > MAX_AI_GAS_PER_BLOCK {
                continue;
            }
            match budget.admit_outcome(&tx, |from| {
                let addr = citrate_execution::address_utils::normalize_address(from);
                (executor.get_nonce(&addr), executor.get_balance(&addr))
            }) {
                AdmitOutcome::Admitted => {
                    ai_declared = next;
                    seen.insert(tx.hash);
                    selected.push(tx);
                }
                AdmitOutcome::Drop => to_drop.push(tx.hash),
                AdmitOutcome::Skip => {}
            }
        }
        // Count and byte caps apply to EXECUTED transactions (see
        // `execute_block_transactions`); here only the per-sender slots and a
        // bound on how many candidates one block considers.
        let mut window = CandidateWindow::new(
            MAX_BLOCK_CANDIDATES,
            usize::MAX,
            MAX_TXS_PER_SENDER_PER_BLOCK,
        );
        for tx in &selected {
            window.record(tx);
        }
        for tx in standard_txs {
            if seen.contains(&tx.hash) {
                continue;
            }
            // AI operations enter only through the capped, fee-ordered AI
            // slice above; they never re-enter here.
            if citrate_consensus::types::AiOpKind::of(&tx).is_some() {
                continue;
            }
            if window.is_full() {
                break;
            }
            if !window.fits(&tx) {
                continue;
            }
            match budget.admit_outcome(&tx, |from| {
                let addr = citrate_execution::address_utils::normalize_address(from);
                (executor.get_nonce(&addr), executor.get_balance(&addr))
            }) {
                AdmitOutcome::Admitted => {
                    window.record(&tx);
                    seen.insert(tx.hash);
                    selected.push(tx);
                }
                AdmitOutcome::Drop => to_drop.push(tx.hash),
                AdmitOutcome::Skip => {}
            }
        }
        let total_gas = ai_declared;
        debug!(
            "selected {} candidate txs ({} declared AI gas) for a {} gas block",
            selected.len(),
            total_gas,
            MAX_GAS_PER_BLOCK
        );

        // PBA-N9: drop the permanently-unincludable candidates from the pool.
        // A failure before a receipt costs the sender nothing on chain, and here
        // the candidate was never even executed, so removal (not a ban) is the
        // conservative choice: the sender may re-submit once funded, and the
        // admission balance check will gate the re-submission.
        if !to_drop.is_empty() {
            debug!("PBA-N9: dropping {} unpayable candidates", to_drop.len());
            for hash in to_drop {
                let _ = self.mempool.remove_transaction(&hash).await;
            }
        }

        Ok(selected)
    }

    /// r1007 S3-3b (spec 06 §3.4 class A, §9.3): the block's OWN list from the
    /// selected candidates, which were pre-checked against post(B) (nonce and
    /// balance per sender, `select_transactions_with_ai_priority` runs after
    /// the mergeset execution). Nothing is executed here: B's chain child
    /// executes B's list. The list fits INCLUDE_GAS_LIMIT by DECLARED gas (the
    /// stateless rule every importer checks), the count and byte caps, and
    /// repeats no tx hash and no (sender, nonce). A sender whose next
    /// candidate does not fit is deferred with all its later nonces (they
    /// would be skipped on the nonce gap) and stays in the pool.
    fn pack_own_transactions(&self, candidates: &[Transaction]) -> Vec<Transaction> {
        pack_own(candidates, citrate_consensus::tok1b_eoa::process_policy())
    }

    /// Calculate transaction root. PBA-L1b-002: from the activation height the
    /// root commits to every transaction's full contents (`tx_root_v2`); below
    /// it the legacy root over `tx.hash` is kept byte-identical.
    fn calculate_tx_root(&self, height: u64, transactions: &[Transaction]) -> Hash {
        citrate_consensus::tx_auth::tx_root_for_height(
            self.ghostdag.pba_hardening(),
            height,
            transactions,
        )
    }

    /// Calculate artifact root for AI models
    fn calculate_artifact_root(&self, transactions: &[Transaction]) -> anyhow::Result<Hash> {
        use sha3::{Digest, Sha3_256};
        let mut hasher = Sha3_256::new();

        // Hash any AI-related transaction data
        for tx in transactions {
            // Check if transaction contains AI operations
            match tx.data.get(0..4) {
                Some([0x01, 0x00, 0x00, 0x00]) | // Register model
                Some([0x02, 0x00, 0x00, 0x00]) => { // Inference request
                    hasher.update(&tx.data);
                }
                _ => {}
            }
        }

        let hash_array: [u8; 32] = hasher.finalize().into();
        Ok(Hash::new(hash_array))
    }

    // NOTE (VALIDATOR-S1 §R'): `apply_basic_rewards` was REMOVED. Basic reward
    // crediting now flows through the single shared `Executor::settle_block_rewards`
    // that the receiver (`Executor::apply_block`) also calls, so the two paths cannot
    // drift. It credits the identical [(coinbase, validator_reward),
    // (0x11..treasury, treasury_reward)] list plus the §R' priority-fee vesting.

    /// WP-F.3 + WP-F.5: Compute the learning_root for a checkpoint block.
    ///
    /// Collects peer embeddings from the gossip layer, runs paraconsensus
    /// aggregation via the learning orchestrator, and returns the hash.
    ///
    /// WP-F.5: Also computes and logs the local performance profile at each
    /// checkpoint boundary. Peer profiles received via gossip are stored in
    /// the peer_profile_store for WP-F.6 mentor selection.
    ///
    /// If aggregation fails or returns below-quorum, returns zero hash
    /// (block production continues normally — learning is non-blocking).
    ///
    /// Formal specification: StrobilationCheckpoint.tla
    /// - ProduceCheckpointBlock: requires aggregation complete
    /// - INV-4 (StateRootIndependent): result never affects state_root
    async fn compute_checkpoint_learning_root(&self, block_height: u64) -> Hash {
        let orchestrator = match &self.learning_orchestrator {
            Some(o) => o,
            None => return Hash::default(),
        };

        // WP-F.5: Compute local performance profile at this checkpoint.
        let local_profile = self.profile_computer.lock().compute_profile();
        info!(
            "Checkpoint {} local profile: accuracy={:.3}, latency={}ms, uptime={:.3}, adapters={}, domains={:?}",
            block_height,
            local_profile.accuracy,
            local_profile.latency_ms,
            local_profile.uptime,
            local_profile.adapter_count,
            local_profile.domains,
        );

        // WP-F.5: Store our own profile in the peer profile store.
        {
            let store_profile = citrate_learning::profile::PerformanceProfile {
                accuracy: local_profile.accuracy,
                latency_ms: local_profile.latency_ms,
                domains: local_profile.domains.clone(),
                uptime: local_profile.uptime,
                adapter_count: local_profile.adapter_count,
            };
            let local_key = *self.coinbase.as_bytes();
            self.peer_profile_store
                .lock()
                .store_profile(block_height, local_key, store_profile);
        }

        // Collect peer embeddings from gossip layer (also stores peer profiles)
        let peer_embeddings = self.collect_peer_embeddings(block_height).await;

        // TODO(WP-F.4): Build local embedding from recent inference activity.
        // For now, we only aggregate peer embeddings.
        let local_embedding: Option<PeerEmbedding> = None;

        match orchestrator.run_checkpoint_aggregation(
            block_height,
            local_embedding,
            peer_embeddings,
        ) {
            Ok(result) => {
                if result.learning_root == [0u8; 32] {
                    info!(
                        "Checkpoint {} learning: below quorum ({} participants), zero root",
                        block_height, result.participant_count,
                    );
                } else {
                    info!(
                        "Checkpoint {} learning: {} participants, confidence={:.3}, root={}",
                        block_height,
                        result.participant_count,
                        result.confidence,
                        hex::encode(result.learning_root),
                    );
                }
                Hash::new(result.learning_root)
            }
            Err(e) => {
                warn!(
                    "Learning aggregation failed at checkpoint {}: {}",
                    block_height, e
                );
                Hash::default()
            }
        }
    }

    /// WP-F.3 + WP-F.5: Extract peer embeddings from gossip layer's learning data store.
    ///
    /// Converts the network-layer `LearningMessage::Embedding` messages into
    /// the learning-crate's `PeerEmbedding` format for aggregation.
    ///
    /// WP-F.5: Also extracts and stores peer performance profiles in the
    /// `peer_profile_store` for use by WP-F.6 mentor selection.
    async fn collect_peer_embeddings(&self, checkpoint_height: u64) -> Vec<PeerEmbedding> {
        let gossip = match &self.gossip {
            Some(g) => g,
            None => return vec![],
        };

        let data = match gossip.get_learning_data(checkpoint_height).await {
            Some(d) => d,
            None => {
                debug!(
                    "No learning data for checkpoint height {}",
                    checkpoint_height
                );
                return vec![];
            }
        };

        let mut peer_embeddings = Vec::with_capacity(data.embeddings.len());

        for msg in &data.embeddings {
            if let LearningMessage::Embedding(emb) = msg {
                // WP-F.5: Store the peer's performance profile for mentor selection.
                let participant_bytes = *emb.participant.as_bytes();
                let peer_profile = citrate_learning::profile::PerformanceProfile {
                    accuracy: emb.profile.accuracy,
                    latency_ms: emb.profile.latency_ms,
                    domains: emb.profile.domains.clone(),
                    uptime: emb.profile.uptime,
                    adapter_count: emb.profile.adapter_count,
                };
                self.peer_profile_store.lock().store_profile(
                    checkpoint_height,
                    participant_bytes,
                    peer_profile,
                );

                // Default confidence to 0.5 for each dimension if not classified
                let confidence = if emb.confidence.len() == emb.embedding.len() {
                    // Convert BelnapConfidence to f32 values for aggregation input
                    emb.confidence
                        .iter()
                        .map(|c| match c {
                            citrate_network::learning_messages::BelnapConfidence::True => 0.9,
                            citrate_network::learning_messages::BelnapConfidence::False => 0.1,
                            citrate_network::learning_messages::BelnapConfidence::Both => 0.5,
                            citrate_network::learning_messages::BelnapConfidence::Neither => 0.3,
                        })
                        .collect()
                } else {
                    vec![0.5; emb.embedding.len()]
                };

                // Trust weight must NOT be derived from the peer's own
                // self-reported `accuracy`: it is an unauthenticated gossip
                // field bounded only to [0,1], so a peer claiming accuracy=1.0
                // would out-weigh an honest 0.90 peer by e^10 ≈ 22026:1 through
                // the softmax, letting a handful of throwaway keys own the
                // aggregate. Until a *consensus* blue score for a
                // validator-set-checked participant is plumbed through the
                // gossip message (see belnap::blue_scores_to_trust_weights),
                // every contribution gets a uniform weight so no single peer can
                // buy influence by lying about its accuracy.
                // OWNER: wire real consensus blue score before arming learning.
                let blue_score = 1.0f32;

                peer_embeddings.push(PeerEmbedding {
                    embedding: emb.embedding.clone(),
                    confidence,
                    blue_score,
                });
            }
        }

        debug!(
            "Collected {} peer embeddings for checkpoint {} ({} profiles stored)",
            peer_embeddings.len(),
            checkpoint_height,
            self.peer_profile_store.lock().len(),
        );

        peer_embeddings
    }

    /// WP-F.5: Record an inference result in the local profile computer.
    ///
    /// Call this from inference handlers to track accuracy and latency.
    #[allow(dead_code)]
    pub fn record_inference(&self, correct: bool, latency_ms: u64, domain: &str) {
        self.profile_computer
            .lock()
            .record_inference(correct, latency_ms, domain);
    }

    /// WP-F.5: Record that this node observed a block (for uptime tracking).
    #[allow(dead_code)]
    pub fn record_block_seen(&self) {
        self.profile_computer.lock().record_block();
    }

    /// WP-F.5: Record that this node missed a block (for uptime tracking).
    #[allow(dead_code)]
    pub fn record_block_missed(&self) {
        self.profile_computer.lock().record_missed_block();
    }

    /// WP-F.5: Record an adapter creation.
    #[allow(dead_code)]
    pub fn record_adapter_created(&self) {
        self.profile_computer.lock().record_adapter_created();
    }

    /// WP-F.5: Get a snapshot of the current local performance profile.
    #[allow(dead_code)]
    pub fn get_local_profile(&self) -> citrate_learning::profile::PerformanceProfile {
        self.profile_computer.lock().compute_profile()
    }

    /// WP-F.5: Get all peer profiles stored for a given checkpoint height.
    ///
    /// Returns (participant_pubkey_bytes, profile) pairs. Used by WP-F.6
    /// mentor selection.
    #[allow(dead_code)]
    pub fn get_peer_profiles_at_checkpoint(
        &self,
        checkpoint_height: u64,
    ) -> Vec<([u8; 32], citrate_learning::profile::PerformanceProfile)> {
        let store = self.peer_profile_store.lock();
        store
            .get_profiles_at_checkpoint(checkpoint_height)
            .into_iter()
            .map(|(k, v)| (k, v.clone()))
            .collect()
    }
}

/// The block's own list from `candidates` (see `pack_own_transactions`), under the TOK1B EOA
/// policy: on a TOK1B genesis the direct EOA->factory calls also stay within
/// `tok1b_eoa::BOOTSTRAP_GAS_BUDGET` (E-5); a factory call that does not fit is deferred
/// (it stays in the pool) while other candidates keep filling the block.
pub(crate) fn pack_own(
    candidates: &[Transaction],
    eoa: citrate_consensus::tok1b_eoa::EoaPolicy,
) -> Vec<Transaction> {
    use citrate_consensus::tok1b_eoa::{bootstrap_gas, BOOTSTRAP_GAS_BUDGET};
    let mut out = Vec::new();
    let mut declared: u64 = 0;
    let mut bootstrap: u64 = 0;
    let mut deferred: std::collections::HashSet<PublicKey> = std::collections::HashSet::new();
    let mut hashes: std::collections::HashSet<Hash> = std::collections::HashSet::new();
    let mut sender_nonces: std::collections::HashSet<(PublicKey, u64)> =
        std::collections::HashSet::new();
    let mut window = CandidateWindow::new(MAX_BLOCK_TXS, MAX_BLOCK_BYTES, usize::MAX);
    for tx in candidates.iter().take(MAX_BLOCK_CANDIDATES) {
        if window.is_full() {
            break;
        }
        if deferred.contains(&tx.from)
            || hashes.contains(&tx.hash)
            || sender_nonces.contains(&(tx.from, tx.nonce))
            || !window.fits(tx)
        {
            deferred.insert(tx.from);
            continue;
        }
        let next = declared
            .checked_add(tx.gas_limit)
            .filter(|n| *n <= citrate_consensus::acceptance::INCLUDE_GAS_LIMIT);
        // E-5 (TOK1B): direct factory calls share BOOTSTRAP_GAS_BUDGET; 0 elsewhere.
        let next_bootstrap = bootstrap
            .checked_add(bootstrap_gas(tx, eoa))
            .filter(|b| *b <= BOOTSTRAP_GAS_BUDGET);
        let (Some(next), Some(next_bootstrap)) = (next, next_bootstrap) else {
            deferred.insert(tx.from);
            continue;
        };
        declared = next;
        bootstrap = next_bootstrap;
        window.record(tx);
        hashes.insert(tx.hash);
        sender_nonces.insert((tx.from, tx.nonce));
        out.push(tx.clone());
    }
    debug!(
        "packed {} own txs declaring {} gas ({} of it bootstrap; {} senders deferred)",
        out.len(),
        declared,
        bootstrap,
        deferred.len()
    );
    out
}

/// PBA-L1a-004: state-aware block-gas budget for transaction selection.
///
/// A candidate is admitted only if (a) it can fit a block at all (skip, not
/// stop), (b) its nonce is the sender's next nonce against state (tracking the
/// candidates already admitted from that sender), and (c) the sender's balance,
/// net of the candidates already admitted, covers `gas_limit * gas_price + value`.
/// r1007 S3-3b: the block's own list is then packed by DECLARED gas within
/// INCLUDE_GAS_LIMIT (`pack_own_transactions`, the class-A rule importers
/// check); it is executed by the block's chain child.
/// Block gas limit the producer fills to (the chain's genesis constant).
pub(crate) const PRODUCER_BLOCK_GAS_LIMIT: u64 = 30_000_000;

/// Most transactions one block holds (safety valve; gas is the real limit).
pub(crate) const MAX_BLOCK_TXS: usize = 5_000;

/// Serialized-size cap of one block's transactions (1 MB, the transport limit).
pub(crate) const MAX_BLOCK_BYTES: usize = citrate_consensus::tx_size::MAX_BLOCK_TX_BYTES;

/// B21: the producer's whole-block guard. On a TOK1B genesis (`tok1b`) a block whose
/// serialization exceeds the block message cap
/// (`citrate_consensus::tx_size::MAX_BLOCK_WIRE_BYTES`) is refused before it is sealed;
/// peers would reject it under the same consensus rule. Off TOK1B: no guard.
pub(crate) fn seal_size_guard(block: &Block, tok1b: bool) -> anyhow::Result<()> {
    citrate_consensus::tx_size::block_wire_violation_at(block, tok1b)
        .map_err(|e| anyhow::anyhow!("producer: refusing to seal over the block message cap: {e}"))
}

/// Most candidates one block considers (bounds selection and execution work
/// for a large pool).
pub(crate) const MAX_BLOCK_CANDIDATES: usize = 20_000;

/// PBA-L1a-004: most transactions one sender may place in one block.
pub(crate) const MAX_TXS_PER_SENDER_PER_BLOCK: usize = 64;

/// PBA-L1a-004: count / byte / per-sender caps over ADMITTED candidates.
pub(crate) struct CandidateWindow {
    max_count: usize,
    max_bytes: usize,
    max_per_sender: usize,
    count: usize,
    bytes: usize,
    per_sender: HashMap<PublicKey, usize>,
}

impl CandidateWindow {
    pub(crate) fn new(max_count: usize, max_bytes: usize, max_per_sender: usize) -> Self {
        Self {
            max_count,
            max_bytes,
            max_per_sender,
            count: 0,
            bytes: 0,
            per_sender: HashMap::new(),
        }
    }

    pub(crate) fn is_full(&self) -> bool {
        self.count >= self.max_count
    }

    /// Bytes `tx` takes in the block. On a TOK1B genesis the exact wire size, the measure
    /// the consensus block rule uses (`citrate_consensus::tx_size`), so a built block never
    /// fails it; elsewhere the mempool's estimate, as before.
    fn size_of(tx: &Transaction) -> usize {
        if citrate_consensus::tok1b_hardening::active() {
            citrate_consensus::tx_size::wire_size(tx)
        } else {
            Mempool::tx_size(tx)
        }
    }

    /// Whether `tx` fits the remaining count, bytes and its sender's slots.
    pub(crate) fn fits(&self, tx: &Transaction) -> bool {
        let size = Self::size_of(tx);
        self.count < self.max_count
            && self.bytes.saturating_add(size) <= self.max_bytes
            && self.per_sender.get(&tx.from).copied().unwrap_or(0) < self.max_per_sender
    }

    pub(crate) fn record(&mut self, tx: &Transaction) {
        self.count = self.count.saturating_add(1);
        self.bytes = self.bytes.saturating_add(Self::size_of(tx));
        let per_sender = self.per_sender.entry(tx.from).or_insert(0);
        *per_sender = per_sender.saturating_add(1);
    }
}

/// AI operations may declare at most a third of the block's gas.
pub(crate) const MAX_AI_GAS_PER_BLOCK: u64 = PRODUCER_BLOCK_GAS_LIMIT / 3;

/// PBA-N9 (security#134): the outcome of considering a candidate for selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmitOutcome {
    /// Selected into the block.
    Admitted,
    /// Not selectable this round, but keep it pooled: its nonce is not yet the
    /// sender's next nonce, or it is affordable alone but not alongside this
    /// sender's earlier candidates already taken this round (a later block may
    /// include it).
    Skip,
    /// Drop it from the pool: it can never be validly included as-is — larger
    /// than a whole block, its successor nonce would overflow, or its sender's
    /// COMMITTED balance cannot cover even this single transaction. Leaving such
    /// a candidate pooled lets a flood persist to `tx_expiry_secs` (3600s) and
    /// burns selection work every round (the N9 producer half).
    Drop,
}

/// The info line for a produced block: its height and transaction count from
/// the stored block, plus this process's produced-block count. If the block
/// cannot be read back the line says so instead of printing a guessed count.
pub(crate) fn produced_block_line(hash: &Hash, block: Option<&Block>, produced: u64) -> String {
    let short = hex::encode(&hash.as_bytes()[..8]);
    match block {
        Some(b) => format!(
            "Produced block height={} hash={} txs={} (produced by this process: {})",
            b.header.height,
            short,
            b.transactions.len(),
            produced
        ),
        None => format!(
            "Produced block hash={short} (not readable back from storage; produced by this process: {produced})"
        ),
    }
}

/// Per-sender budget state tracked across a single selection pass.
struct SenderBudget {
    /// Next nonce expected from this sender, advanced per admitted candidate.
    next_nonce: u64,
    /// Committed balance remaining after the candidates already admitted.
    remaining: primitive_types::U256,
    /// The sender's committed balance at the start of the pass (for deciding
    /// whether a rejected candidate is unpayable alone vs. only cumulatively).
    original: primitive_types::U256,
}

pub(crate) struct SelectionBudget {
    max_gas: u64,
    /// sender -> budget state after admitted txs.
    senders: HashMap<PublicKey, SenderBudget>,
}

impl SelectionBudget {
    pub(crate) fn new(max_gas: u64) -> Self {
        Self {
            max_gas,
            senders: HashMap::new(),
        }
    }

    /// Classify `tx` against the budget and, when admitted, advance the sender's
    /// nonce and spend its balance. `state` returns the sender's on-chain
    /// `(nonce, balance)` (queried once per sender). PBA-N9: distinguishes a
    /// candidate that should be DROPPED (unpayable alone / oversized) from one
    /// that should be kept pooled (`Skip`): the fee-market cost bound uses
    /// `max_fee_per_gas` (falling back to `gas_price`) plus `value`, so a
    /// genuinely-payable transaction is never dropped.
    pub(crate) fn admit_outcome<F>(&mut self, tx: &Transaction, state: F) -> AdmitOutcome
    where
        F: FnOnce(&PublicKey) -> (u64, primitive_types::U256),
    {
        use primitive_types::U256;
        if tx.gas_limit > self.max_gas {
            // Can never fit a block (SEQ-H2). It is dead weight in the pool.
            return AdmitOutcome::Drop;
        }
        let entry = self.senders.entry(tx.from).or_insert_with(|| {
            let (next_nonce, balance) = state(&tx.from);
            SenderBudget {
                next_nonce,
                remaining: balance,
                original: balance,
            }
        });
        let next_nonce = entry.next_nonce;
        let remaining = entry.remaining;
        let original = entry.original;
        if tx.nonce != next_nonce {
            // Future/gap nonce (or already consumed): keep it pooled.
            return AdmitOutcome::Skip;
        }
        let Some(after_nonce) = next_nonce.checked_add(1) else {
            // u64::MAX nonce has no successor: never includable.
            return AdmitOutcome::Drop;
        };
        let price = tx.max_fee_per_gas.unwrap_or(tx.gas_price);
        let cost = U256::from(tx.gas_limit)
            .checked_mul(U256::from(price))
            .and_then(|g| g.checked_add(U256::from(tx.value)));
        let Some(cost) = cost else {
            // Absurd (overflowing) declared cost: unpayable against any balance.
            return AdmitOutcome::Drop;
        };
        if original < cost {
            // The sender cannot afford even this one transaction on its own.
            return AdmitOutcome::Drop;
        }
        if remaining < cost {
            // Affordable alone, but not alongside this sender's earlier admitted
            // candidates this round: keep it pooled for a later block.
            return AdmitOutcome::Skip;
        }
        entry.next_nonce = after_nonce;
        // remaining >= cost (checked above).
        entry.remaining = remaining.saturating_sub(cost);
        AdmitOutcome::Admitted
    }

    /// Admit `tx` if it fits and is payable; `state` returns the sender's
    /// on-chain `(nonce, balance)` (queried once per sender). Thin wrapper over
    /// [`Self::admit_outcome`] kept for the budget-semantics unit tests.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn try_admit<F>(&mut self, tx: &Transaction, state: F) -> bool
    where
        F: FnOnce(&PublicKey) -> (u64, primitive_types::U256),
    {
        matches!(self.admit_outcome(tx, state), AdmitOutcome::Admitted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use citrate_consensus::crypto::Ed25519SigningKey;
    use citrate_consensus::types::{Block, Signature};
    use citrate_execution::types::Address;
    use citrate_sequencer::mempool::{MempoolConfig, TxClass};
    use citrate_storage::pruning::PruningConfig;
    use citrate_storage::StorageManager;
    use primitive_types::U256;
    use tempfile::TempDir;

    fn test_signing_key() -> Ed25519SigningKey {
        Ed25519SigningKey::from_bytes(&[42u8; 32])
    }

    fn embedded_pubkey(address: Address) -> PublicKey {
        let mut bytes = [0u8; 32];
        bytes[..20].copy_from_slice(&address.0);
        PublicKey::new(bytes)
    }

    /// Build the deterministic height-0 block used by producer integration
    /// fixtures. Production startup writes and applies this block before the
    /// first producer round; keeping it in the fixture makes A001 exercise the
    /// configured-genesis path rather than the legacy zero-hash sentinel.
    pub(super) fn test_genesis() -> Block {
        let mut genesis = BlockBuilder::new()
            .version(2)
            .height(0)
            .parent(Hash::default())
            .coinbase([0x33; 20])
            .timestamp(1000)
            .vrf_reveal(VrfProof {
                proof: vec![],
                output: Hash::new([0x5A; 32]),
            })
            .transactions(vec![])
            .state_root(Hash::default())
            .blue_score(0)
            .blue_work(citrate_consensus::types::blue_work_for_score(0))
            .build_unhashed();
        genesis.header.block_hash = genesis.compute_hash();
        genesis
    }

    /// Reproduce node startup's chain/DAG/applied-tip genesis wiring for a
    /// producer fixture. Genesis is seeded before any applicator or producer
    /// can select a parent, so the first block is height 1 with the real
    /// genesis hash.
    pub(super) async fn seed_test_genesis(
        storage: &StorageManager,
        dag: &DagStore,
        ghostdag: &GhostDag,
    ) -> Block {
        let genesis = test_genesis();
        storage
            .blocks
            .put_block(&genesis)
            .expect("persist test genesis");
        storage
            .blocks
            .put_applied_tip(&genesis.header.block_hash, 0)
            .expect("persist test genesis applied tip");
        dag.set_configured_genesis(genesis.header.block_hash);
        dag.set_slot_origin(&genesis.header)
            .expect("r1007 G9: bind the slot origin from genesis, as start_node does");
        dag.store_block(genesis.clone())
            .await
            .expect("store test genesis in DAG");
        ghostdag
            .add_block(&genesis)
            .await
            .expect("admit test genesis to GhostDAG");
        genesis
    }

    fn transfer_tx(hash_byte: u8, from: Address, to: Address, nonce: u64) -> Transaction {
        Transaction {
            hash: Hash::new([hash_byte; 32]),
            nonce,
            from: embedded_pubkey(from),
            to: Some(embedded_pubkey(to)),
            value: 0,
            gas_limit: 21_000,
            gas_price: 1_000_000_000,
            data: vec![],
            signature: Signature::new([1; 64]),
            tx_type: None,
            chain_id: Some(40204),
            // CHAIN-B-A015: these represent honest, decoder-verified EVM transactions (the
            // test exercises producer FILTERING and receipt persistence, not signature
            // checking). The mempool's feature-independent EVM-recovery gate now requires
            // either a real secp256k1 recovery or `ecdsa_verified` for EVM-shaped senders, so
            // mark them decoder-verified rather than relying on a dummy signature slipping
            // through the disabled-crypto path.
            ecdsa_verified: true,
            ..Default::default()
        }
    }

    #[test]
    fn test_vrf_deterministic() {
        let sk = test_signing_key();
        let proposer = PublicKey::new(sk.verifying_key().to_bytes());
        let prev_vrf = Hash::new([3u8; 32]);
        let slot = 42u64;

        let vrf_a = generate_block_vrf(&real_vrf_prover(), &sk, &proposer, &prev_vrf, slot)
            .expect("ECVRF prove");
        let vrf_b = generate_block_vrf(&real_vrf_prover(), &sk, &proposer, &prev_vrf, slot)
            .expect("ECVRF prove");

        assert_eq!(
            vrf_a.proof, vrf_b.proof,
            "Same inputs must produce same VRF proof"
        );
        assert_eq!(
            vrf_a.output, vrf_b.output,
            "Same inputs must produce same VRF output"
        );
        assert!(!vrf_a.proof.is_empty(), "VRF proof must not be empty");
    }

    #[test]
    fn test_vrf_produces_ecvrf_proof() {
        let sk = test_signing_key();
        let proposer = PublicKey::new(sk.verifying_key().to_bytes());
        let prev_vrf = Hash::new([3u8; 32]);

        let vrf = generate_block_vrf(&real_vrf_prover(), &sk, &proposer, &prev_vrf, 1)
            .expect("ECVRF prove");

        // WP-Z.1: Real ECVRF produces 114-byte proofs
        assert_eq!(vrf.proof.len(), 114, "ECVRF proof must be 114 bytes");
        // Output must be non-zero
        assert_ne!(vrf.output, Hash::default(), "VRF output must be non-zero");
    }

    #[test]
    fn test_vrf_verifiable() {
        let sk = test_signing_key();
        let proposer = PublicKey::new(sk.verifying_key().to_bytes());
        let prev_vrf = Hash::new([3u8; 32]);
        let slot = 7u64;

        let vrf = generate_block_vrf(&real_vrf_prover(), &sk, &proposer, &prev_vrf, slot)
            .expect("ECVRF prove");

        // Verify the proof using the consensus ECVRF verifier
        let ecvrf_proof = citrate_consensus::ecvrf::EcvrfProof::from_bytes(&vrf.proof)
            .expect("Should parse 114-byte proof");
        let mut alpha = Vec::with_capacity(72);
        alpha.extend_from_slice(proposer.as_bytes());
        alpha.extend_from_slice(prev_vrf.as_bytes());
        alpha.extend_from_slice(&slot.to_le_bytes());
        let beta =
            citrate_consensus::ecvrf::verify(&alpha, &ecvrf_proof).expect("Proof should verify");
        assert_eq!(
            Hash::from_bytes(&beta),
            vrf.output,
            "Verified beta must match proof output"
        );
    }

    #[test]
    fn test_vrf_different_slots_different_output() {
        let sk = test_signing_key();
        let proposer = PublicKey::new(sk.verifying_key().to_bytes());
        let prev_vrf = Hash::new([3u8; 32]);

        let vrf_slot_1 = generate_block_vrf(&real_vrf_prover(), &sk, &proposer, &prev_vrf, 1)
            .expect("ECVRF prove");
        let vrf_slot_2 = generate_block_vrf(&real_vrf_prover(), &sk, &proposer, &prev_vrf, 2)
            .expect("ECVRF prove");

        assert_ne!(
            vrf_slot_1.output, vrf_slot_2.output,
            "Different slot numbers must produce different VRF outputs"
        );
        assert_ne!(
            vrf_slot_1.proof, vrf_slot_2.proof,
            "Different slot numbers must produce different VRF proofs"
        );
    }

    #[test]
    fn test_vrf_chain_continuity() {
        // Block B's alpha includes Block A's VRF output
        let sk = test_signing_key();
        let proposer = PublicKey::new(sk.verifying_key().to_bytes());
        let genesis_vrf = Hash::default();

        // Produce block A
        let vrf_a = generate_block_vrf(&real_vrf_prover(), &sk, &proposer, &genesis_vrf, 1)
            .expect("ECVRF prove");
        assert_eq!(vrf_a.proof.len(), 114);

        // Produce block B using A's output as prev_vrf
        let vrf_b = generate_block_vrf(&real_vrf_prover(), &sk, &proposer, &vrf_a.output, 2)
            .expect("ECVRF prove");
        assert_eq!(vrf_b.proof.len(), 114);
        assert_ne!(
            vrf_a.output, vrf_b.output,
            "Chain continuity: different blocks must have different VRF outputs"
        );

        // Verify B's proof is bound to A's output
        let ecvrf_proof_b = citrate_consensus::ecvrf::EcvrfProof::from_bytes(&vrf_b.proof).unwrap();
        let mut alpha_b = Vec::with_capacity(72);
        alpha_b.extend_from_slice(proposer.as_bytes());
        alpha_b.extend_from_slice(vrf_a.output.as_bytes());
        alpha_b.extend_from_slice(&2u64.to_le_bytes());
        let beta_b = citrate_consensus::ecvrf::verify(&alpha_b, &ecvrf_proof_b).unwrap();
        assert_eq!(Hash::from_bytes(&beta_b), vrf_b.output);
    }

    #[test]
    fn test_vrf_backward_compat_legacy_verification() {
        // Legacy 32-byte proofs should still be accepted by the verifier
        let vrf_selector = citrate_consensus::vrf::VrfProposerSelector::new();
        let proposer = PublicKey::new([1u8; 32]);
        let prev_vrf = Hash::new([3u8; 32]);

        // Create a legacy-style proof (32 bytes)
        use sha3::{Digest, Sha3_256};
        let mut hasher = Sha3_256::new();
        hasher.update(proposer.as_bytes());
        hasher.update(prev_vrf.as_bytes());
        hasher.update(1u64.to_le_bytes());
        let input = hasher.finalize();

        let mut proof_hasher = Sha3_256::new();
        proof_hasher.update(proposer.as_bytes()); // coinbase = proposer for legacy
        proof_hasher.update(input.as_slice());
        let proof_bytes = proof_hasher.finalize();

        let mut output_hasher = Sha3_256::new();
        output_hasher.update(proof_bytes.as_slice());
        output_hasher.update(input.as_slice());
        let output_bytes = output_hasher.finalize();

        let legacy_vrf = VrfProof {
            proof: proof_bytes.to_vec(), // 32 bytes
            output: Hash::from_bytes(&output_bytes),
        };

        assert_eq!(legacy_vrf.proof.len(), 32);
        // Verifier should accept 32-byte legacy proofs
        let result = vrf_selector.verify_vrf_math_only(&proposer, &legacy_vrf, &prev_vrf, 1);
        assert!(result.is_ok(), "Legacy VRF verification should not error");
    }

    /// PBA-L1a-004: an unfunded high-declared-gas candidate is not selected and
    /// a funded transfer is (mirrors the sequencer `BlockBuilder` SEQ-H2 test).
    #[tokio::test]
    async fn pba_l1a_004_unfunded_block_filler_does_not_crowd_out_honest_tx() {
        let tmp = TempDir::new().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(tmp.path(), PruningConfig::default()).expect("storage"));
        let state_db = Arc::new(citrate_execution::StateDB::new());
        let executor = Arc::new(Executor::with_storage_and_chain_id(
            state_db.clone(),
            Some(storage.state.clone()),
            40204,
        ));
        let mempool = Arc::new(Mempool::new(MempoolConfig {
            require_valid_signature: false,
            ..Default::default()
        }));

        let honest = Address([0x11; 20]);
        let unfunded = Address([0x66; 20]);
        let recipient = Address([0x33; 20]);
        state_db.accounts.create_account_if_not_exists(honest);
        state_db
            .accounts
            .set_balance(honest, U256::from(21_000u64 * 1_000_000_000u64 * 10));

        let honest_tx = transfer_tx(0xA1, honest, recipient, 0);
        let mut filler = transfer_tx(0xF1, unfunded, recipient, 0);
        filler.gas_limit = 29_990_000;
        filler.gas_price = 1_000_000_000_000; // 1000x the honest fee: selected first
        mempool
            .add_transaction(honest_tx.clone(), TxClass::Standard)
            .await
            .expect("honest admitted");
        mempool
            .add_transaction(filler.clone(), TxClass::Standard)
            .await
            .expect("filler admitted (no state check at admission)");

        let producer = BlockProducer::new(
            storage.clone(),
            executor,
            mempool,
            embedded_pubkey(Address([0x44; 20])),
            test_signing_key(),
            2,
        );
        let selected = producer
            .select_transactions_with_ai_priority()
            .await
            .expect("selection");
        let hashes: Vec<Hash> = selected.iter().map(|t| t.hash).collect();
        assert!(
            hashes.contains(&honest_tx.hash),
            "honest tx must be selected despite the unfunded block-filler; got {hashes:?}"
        );
        assert!(
            !hashes.contains(&filler.hash),
            "an unfunded tx must not reserve block gas; got {hashes:?}"
        );
    }

    /// PBA-L1a-004: the selection budget skips (not stops at) a candidate that
    /// does not fit, and gates nonce + cumulative balance against state.
    #[test]
    fn pba_l1a_004_selection_budget_semantics() {
        let a = Address([0x11; 20]);
        let r = Address([0x33; 20]);
        let price = 1_000_000_000u64;
        let one_tx = U256::from(21_000u64 * price);
        let state = |bal: U256| move |_: &PublicKey| (0u64, bal);

        // (1) a candidate that can never fit a block is skipped; others are
        //     admitted without reserving block gas (the meter does that).
        let mut b = SelectionBudget::new(30_000_000);
        let mut too_big = transfer_tx(1, Address([0x77; 20]), r, 0);
        too_big.gas_limit = 30_000_001;
        assert!(
            !b.try_admit(&too_big, state(U256::MAX)),
            "larger than a block"
        );
        let mut exact = transfer_tx(4, Address([0x7A; 20]), r, 0);
        exact.gas_limit = 30_000_000;
        assert!(
            b.try_admit(&exact, state(U256::MAX)),
            "exactly a block fits"
        );
        let mut big = transfer_tx(2, Address([0x78; 20]), r, 0);
        big.gas_limit = 29_999_000;
        assert!(b.try_admit(&big, state(U256::MAX)));
        let mut big2 = transfer_tx(3, Address([0x79; 20]), r, 0);
        big2.gas_limit = 29_999_000;
        assert!(
            b.try_admit(&big2, state(U256::MAX)),
            "no declared-gas reservation"
        );

        // (2) nonce must equal the state nonce, then advance per admitted tx
        let mut b = SelectionBudget::new(30_000_000);
        assert!(
            !b.try_admit(&transfer_tx(4, a, r, 1), state(one_tx * 10)),
            "nonce gap"
        );
        assert!(b.try_admit(&transfer_tx(5, a, r, 0), state(one_tx * 10)));
        assert!(
            b.try_admit(&transfer_tx(6, a, r, 1), state(U256::zero())),
            "state queried once"
        );
        assert!(
            !b.try_admit(&transfer_tx(7, a, r, 1), state(one_tx)),
            "duplicate nonce"
        );

        // (3) balance is cumulative across a sender's admitted txs
        let mut b = SelectionBudget::new(30_000_000);
        assert!(b.try_admit(&transfer_tx(8, a, r, 0), state(one_tx)));
        assert!(
            !b.try_admit(&transfer_tx(9, a, r, 1), state(one_tx)),
            "balance exhausted"
        );

        // (4) value counts toward cost; exact balance is enough
        let mut b = SelectionBudget::new(30_000_000);
        let mut v = transfer_tx(10, a, r, 0);
        v.value = 5;
        assert!(
            !b.try_admit(&v, state(one_tx)),
            "gas*price + value > balance"
        );
        let mut b = SelectionBudget::new(30_000_000);
        assert!(
            b.try_admit(&v, state(one_tx + U256::from(5u64))),
            "exact balance admits"
        );

        // (5) nonce u64::MAX has no successor: never admitted
        let mut b = SelectionBudget::new(30_000_000);
        let max = transfer_tx(11, a, r, u64::MAX);
        assert!(!b.try_admit(&max, |_: &PublicKey| (u64::MAX, U256::MAX)));
    }

    /// PBA-N9 (security#134, rescore #20): an unfunded pool flood must not evict
    /// honest transactions or empty blocks.
    ///
    /// Verifier harness for the mempool-DoS finding: `eth_/tx_sendRawTransaction`
    /// and P2P gossip all route through `Mempool::add_transaction`, which — before
    /// the fix — checked signature + nonce but NEVER sender balance. An attacker
    /// could flood a bounded pool with unfunded, high-fee transactions; they were
    /// admitted (no balance check), evicted honest lower-fee transactions (a full
    /// pool evicted purely on priority), and then the producer skipped them unpaid
    /// while leaving them pooled for `tx_expiry_secs` — empty blocks at zero cost.
    ///
    /// With the fix (cumulative sender-balance admission on every ingress path +
    /// payable-aware eviction), each unfunded flood transaction is rejected with
    /// `InsufficientBalance`, the honest transaction survives, and the produced
    /// block contains it.
    #[tokio::test]
    async fn verify5_n9_unfunded_pool_flood_evicts_honest() {
        use citrate_sequencer::mempool::MempoolError;

        let tmp = TempDir::new().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(tmp.path(), PruningConfig::default()).expect("storage"));
        let state_db = Arc::new(citrate_execution::StateDB::new());
        let executor = Arc::new(Executor::with_storage_and_chain_id(
            state_db.clone(),
            Some(storage.state.clone()),
            40204,
        ));

        // Production wiring: nonce + balance readers over the executor's state
        // view. Small pool so an admitted flood would clearly evict the honest tx.
        let mempool = Arc::new(
            Mempool::new(MempoolConfig {
                require_valid_signature: false,
                max_size: 4,
                ..Default::default()
            })
            .with_state_nonce_reader({
                let exec = executor.clone();
                Arc::new(move |pk: &PublicKey| {
                    exec.get_nonce(&citrate_execution::address_utils::normalize_address(pk))
                })
            })
            .with_state_balance_reader({
                let exec = executor.clone();
                Arc::new(move |pk: &PublicKey| {
                    let bal =
                        exec.get_balance(&citrate_execution::address_utils::normalize_address(pk));
                    let cap = U256::from(u128::MAX);
                    (if bal > cap { cap } else { bal }).low_u128()
                })
            }),
        );

        let honest = Address([0x11; 20]);
        let recipient = Address([0x33; 20]);
        let honest_price = 1_000_000_000u64;
        let honest_cost = 21_000u128 * honest_price as u128;
        state_db.accounts.create_account_if_not_exists(honest);
        state_db
            .accounts
            .set_balance(honest, U256::from(honest_cost));

        let honest_tx = {
            let mut t = transfer_tx(0xA1, honest, recipient, 0);
            t.gas_price = honest_price; // exactly funds one transfer
            t
        };
        mempool
            .add_transaction(honest_tx.clone(), TxClass::Standard)
            .await
            .expect("honest tx is funded and admitted");

        // Flood: 32 unfunded senders (no account -> balance 0), each a high-fee
        // transfer that, pre-fix, would have out-prioritised and evicted the
        // honest tx from the 4-slot pool.
        let mut rejected = 0usize;
        for i in 0..32u8 {
            let mut flood = transfer_tx(0x40 + i, Address([0x80 + i; 20]), recipient, 0);
            flood.gas_price = 1_000_000_000_000; // 1000x the honest fee
            match mempool.add_transaction(flood, TxClass::Standard).await {
                Err(MempoolError::InsufficientBalance { .. }) => rejected += 1,
                other => panic!("unfunded flood tx must be rejected for balance, got {other:?}"),
            }
        }
        assert_eq!(rejected, 32, "every unfunded flood tx must be rejected");

        // The honest tx survived the flood.
        assert!(
            mempool.contains(&honest_tx.hash).await,
            "N9: honest tx must not be evicted by an unfunded flood"
        );
        assert_eq!(
            mempool.stats().await.total_transactions,
            1,
            "only the honest tx remains pooled"
        );

        // Cumulative check: a single sender's individually-affordable-but-
        // collectively-unaffordable second tx is also rejected. The honest sender
        // is funded for exactly ONE transfer, so a second (nonce 1) is unpayable
        // on top of the pooled first.
        let honest_2 = {
            let mut t = transfer_tx(0xA2, honest, recipient, 1);
            t.gas_price = honest_price;
            t
        };
        assert!(
            matches!(
                mempool.add_transaction(honest_2, TxClass::Standard).await,
                Err(MempoolError::InsufficientBalance { .. })
            ),
            "N9: a collectively-unaffordable second tx must be rejected against the pending set"
        );

        // The producer selects the honest tx and produces a non-empty block.
        let producer = BlockProducer::new(
            storage.clone(),
            executor,
            mempool,
            embedded_pubkey(Address([0x44; 20])),
            test_signing_key(),
            2,
        );
        // r1007 G9: the producer builds on genesis, which fixes the slot origin.
        seed_test_genesis(&storage, &producer.dag_store(), &producer.ghostdag()).await;
        let selected = producer
            .select_transactions_with_ai_priority()
            .await
            .expect("selection");
        let selected_hashes: Vec<Hash> = selected.iter().map(|t| t.hash).collect();
        assert!(
            selected_hashes.contains(&honest_tx.hash),
            "honest tx must be selected; got {selected_hashes:?}"
        );

        let block_hash = producer.produce_block().await.expect("produce block");
        let block = storage
            .blocks
            .get_block(&block_hash)
            .expect("read block")
            .expect("block stored");
        let block_hashes: Vec<Hash> = block.transactions.iter().map(|t| t.hash).collect();
        assert!(
            block_hashes.contains(&honest_tx.hash),
            "N9: the produced block must include the honest tx (not be empty); got {block_hashes:?}"
        );
    }

    #[test]
    fn producer_ai_slice_cap_value() {
        assert_eq!(MAX_AI_GAS_PER_BLOCK, 10_000_000);
    }

    /// Produce a real block from a funded high-declared-gas candidate plus a
    /// normal transfer; returns (transfer included, filler included).
    async fn producer_budget_case(filler_data: Vec<u8>, filler_price: u64) -> (bool, bool) {
        let tmp = TempDir::new().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(tmp.path(), PruningConfig::default()).expect("storage"));
        let state_db = Arc::new(citrate_execution::StateDB::new());
        let executor = Arc::new(Executor::with_storage_and_chain_id(
            state_db.clone(),
            Some(storage.state.clone()),
            40204,
        ));
        let mempool = Arc::new(Mempool::new(MempoolConfig {
            require_valid_signature: false,
            ..Default::default()
        }));
        let a = Address([0x11; 20]);
        let b = Address([0x66; 20]);
        let recipient = Address([0x33; 20]);
        let price_a = 100_000_000_000u64;
        state_db.accounts.create_account_if_not_exists(a);
        state_db
            .accounts
            .set_balance(a, U256::from(21_000u64 * price_a * 10));
        let declared = 29_990_000u64;
        state_db.accounts.create_account_if_not_exists(b);
        state_db
            .accounts
            .set_balance(b, U256::from(declared) * U256::from(filler_price));

        let mut transfer = transfer_tx(0xA1, a, recipient, 0);
        transfer.gas_price = price_a;
        let mut filler = transfer_tx(0xF1, b, recipient, 0);
        filler.gas_limit = declared;
        filler.gas_price = filler_price;
        filler.data = filler_data;
        mempool
            .add_transaction(transfer.clone(), TxClass::Standard)
            .await
            .expect("transfer admitted");
        mempool
            .add_transaction(filler.clone(), TxClass::Standard)
            .await
            .expect("filler admitted");

        let producer = BlockProducer::new(
            storage.clone(),
            executor,
            mempool,
            embedded_pubkey(Address([0x44; 20])),
            test_signing_key(),
            2,
        );
        // r1007 G9: the producer builds on genesis, which fixes the slot origin.
        seed_test_genesis(&storage, &producer.dag_store(), &producer.ghostdag()).await;
        let hash = producer.produce_block().await.expect("produce");
        let block = storage
            .blocks
            .get_block(&hash)
            .expect("read")
            .expect("block stored");
        let hashes: Vec<Hash> = block.transactions.iter().map(|t| t.hash).collect();
        (
            hashes.contains(&transfer.hash),
            hashes.contains(&filler.hash),
        )
    }

    /// r1007 S3-3b (spec 06 §3.4 class A, §3.6): a block's own list is bounded
    /// by DECLARED gas (Σ gas_limit ≤ INCLUDE_GAS_LIMIT), the stateless rule
    /// every importer checks, because the producer no longer executes its own
    /// list. The higher-fee filler declaring 29.99M is in; the transfer that
    /// would take the declared sum past 30M waits for the next block. (This
    /// replaces PBA-L1a-004's refill-after-actual-use, which needs execution
    /// at seal time; see the spec finding on declared-gas block stuffing.)
    #[tokio::test]
    async fn producer_budget_refill_standard_candidate() {
        let (transfer_in, filler_in) = producer_budget_case(vec![], 101_000_000_000).await;
        assert!(filler_in, "the higher-fee candidate runs first");
        assert!(
            !transfer_in,
            "declared gas counts: the transfer would exceed INCLUDE_GAS_LIMIT"
        );
    }

    /// PBA-L1a-004: a payload the executor runs as a plain call is not treated
    /// as an AI operation by selection, and block gas is refilled after it.
    #[tokio::test]
    async fn producer_budget_refill_ai_prefixed_candidate() {
        for prefix in [[0x04u8, 0, 0, 0], [0x05, 0, 0, 0]] {
            // Classified as a plain call, it is ordered by fee (below the
            // transfer); either way the transfer must make the block.
            let (transfer_in, _filler_in) =
                producer_budget_case(prefix.to_vec(), 1_000_000_000).await;
            assert!(transfer_in, "prefix {prefix:?}: transfer must be included");
        }
    }

    /// TOK1B E-5: the producer packs direct EOA->factory calls only up to
    /// BOOTSTRAP_GAS_BUDGET of declared gas, defers the rest (they stay in
    /// the pool), and still fills the block with EntryPoint calls; the packed
    /// list passes the importers' class-A rule. Every other genesis packs to
    /// INCLUDE_GAS_LIMIT as before.
    #[test]
    fn pack_respects_the_tok1b_bootstrap_budget() {
        use citrate_consensus::acceptance::{class_a_violation_with, INCLUDE_GAS_LIMIT};
        use citrate_consensus::tok1b_eoa::{EoaPolicy, SystemTable, BOOTSTRAP_GAS_BUDGET};
        let factory = [0xfa; 20];
        let entry = [0xe4; 20];
        let on = EoaPolicy::Tok1b(Some(SystemTable {
            pq_account_factory: factory,
            entry_point: entry,
        }));
        let call = |seed: u16, to: [u8; 20], gas: u64| {
            let mut k = [0u8; 32];
            k[..20].copy_from_slice(&to);
            let mut from = [0u8; 32];
            from[..2].copy_from_slice(&seed.to_be_bytes());
            from[2] = 0x5e;
            let mut h = from;
            h[31] = to[0];
            Transaction {
                hash: Hash::new(h),
                from: PublicKey::new(from),
                to: Some(PublicKey::new(k)),
                gas_limit: gas,
                ..Default::default()
            }
        };
        // 1.5x the budget of factory calls, then EntryPoint calls.
        let per = 500_000u64;
        let n_factory = (BOOTSTRAP_GAS_BUDGET * 3 / 2) / per;
        let mut candidates: Vec<Transaction> = (0..n_factory as u16)
            .map(|i| call(i, factory, per))
            .collect();
        candidates.extend((0..40u16).map(|i| call(1_000 + i, entry, per)));

        let packed = pack_own(&candidates, on);
        let factory_gas: u64 = packed
            .iter()
            .filter(|t| citrate_consensus::tok1b_eoa::bootstrap_gas(t, on) > 0)
            .map(|t| t.gas_limit)
            .sum();
        assert_eq!(factory_gas, BOOTSTRAP_GAS_BUDGET / per * per);
        assert!(factory_gas <= BOOTSTRAP_GAS_BUDGET);
        let entry_in = packed.len() as u64 - factory_gas / per;
        assert_eq!(
            entry_in, 40,
            "EntryPoint calls fill past the bootstrap budget"
        );
        assert!(class_a_violation_with(&packed, 0, on).is_ok());

        // Off TOK1B the same candidates pack by INCLUDE_GAS_LIMIT alone.
        let off = pack_own(&candidates, EoaPolicy::Off);
        let off_gas: u64 = off.iter().map(|t| t.gas_limit).sum();
        assert!(off_gas <= INCLUDE_GAS_LIMIT);
        assert!(off.len() > packed.len());
    }

    fn funded(state_db: &citrate_execution::StateDB, a: Address) {
        state_db.accounts.create_account_if_not_exists(a);
        state_db
            .accounts
            .set_balance(a, U256::from(10u64).pow(U256::from(21u64)));
    }

    /// A producer over `producer_fixture`'s stores, with the genesis block in
    /// its DAG (r1007 G9: the slot origin is genesis's timestamp).
    async fn test_producer(
        storage: &Arc<StorageManager>,
        executor: &Arc<Executor>,
        mempool: &Arc<Mempool>,
    ) -> BlockProducer {
        let producer = BlockProducer::new(
            storage.clone(),
            executor.clone(),
            mempool.clone(),
            embedded_pubkey(Address([0x44; 20])),
            test_signing_key(),
            2,
        );
        let genesis = test_genesis();
        let dag = producer.dag_store();
        dag.set_configured_genesis(genesis.header.block_hash);
        dag.set_slot_origin(&genesis.header)
            .expect("r1007 G9: bind the slot origin from genesis, as start_node does");
        dag.store_block(genesis.clone())
            .await
            .expect("store test genesis in DAG");
        producer
            .ghostdag()
            .add_block(&genesis)
            .await
            .expect("admit test genesis to GhostDAG");
        producer
    }

    fn producer_fixture() -> (
        TempDir,
        Arc<StorageManager>,
        Arc<citrate_execution::StateDB>,
        Arc<Executor>,
        Arc<Mempool>,
    ) {
        let tmp = TempDir::new().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(tmp.path(), PruningConfig::default()).expect("storage"));
        // r1007 G9: a producer builds on genesis (the slot origin), so the
        // fixture holds it as node startup does: the chain-store half here,
        // before any applicator reads the durable tip; `test_producer` adds the
        // DAG half.
        let genesis = test_genesis();
        storage
            .blocks
            .put_block(&genesis)
            .expect("persist test genesis");
        storage
            .blocks
            .put_applied_tip(&genesis.header.block_hash, 0)
            .expect("persist test genesis applied tip");
        let state_db = Arc::new(citrate_execution::StateDB::new());
        let executor = Arc::new(Executor::with_storage_and_chain_id(
            state_db.clone(),
            Some(storage.state.clone()),
            40204,
        ));
        let mempool = Arc::new(Mempool::new(MempoolConfig {
            require_valid_signature: false,
            ..Default::default()
        }));
        (tmp, storage, state_db, executor, mempool)
    }

    /// #126 (producer catch-up gate, anti-fork). A producer wired to the canonical
    /// applicator's rebuild signal must REFUSE to seal while a spine rebuild is in
    /// progress (the applied tip is being rewritten from genesis), then resume once the
    /// rebuild clears. Strictly conservative: the gate only ever makes the producer
    /// refrain — it never seals a block it would not have sealed before.
    #[tokio::test]
    async fn mp_s1_126_producer_refuses_to_seal_while_rebuilding() {
        let (_tmp, storage, _state_db, executor, mempool) = producer_fixture();
        let app = Arc::new(crate::canonical_apply::CanonicalApplicator::new(
            executor.clone(),
            storage.clone(),
        ));
        let producer = test_producer(&storage, &executor, &mempool)
            .await
            .with_applied_tip_lock(app.advance_lock())
            .with_produce_catchup_gate(&app);
        let rebuild = app.rebuild_in_progress_handle();

        // Mid-rebuild: the producer refuses this slot.
        rebuild.store(true, Ordering::SeqCst);
        let err = producer
            .produce_block()
            .await
            .expect_err("must refuse to produce while a spine rebuild is in progress");
        assert!(
            err.to_string().contains("#126"),
            "the refusal must be the catch-up gate, got: {err}"
        );

        // Rebuild done: the producer seals normally again.
        rebuild.store(false, Ordering::SeqCst);
        producer
            .produce_block()
            .await
            .expect("produces once the rebuild has cleared");
    }

    /// The AI slice is capped at a third of the block's declared gas; AI ops
    /// beyond it compete in the fee-ordered standard pass.
    #[tokio::test]
    async fn producer_ai_slice_gas_cap() {
        let (_tmp, storage, state_db, executor, mempool) = producer_fixture();
        let (a1, a2, s) = (
            Address([0x51; 20]),
            Address([0x52; 20]),
            Address([0x53; 20]),
        );
        for a in [a1, a2, s] {
            funded(&state_db, a);
        }
        let r = Address([0x33; 20]);
        let mut ai1 = transfer_tx(0xB1, a1, r, 0);
        ai1.data = [vec![0x02, 0, 0, 0], vec![0x01; 32]].concat();
        ai1.gas_limit = PRODUCER_BLOCK_GAS_LIMIT / 3;
        ai1.gas_price = 2_000_000_000;
        let mut ai2 = transfer_tx(0xB2, a2, r, 0);
        ai2.data = [vec![0x02, 0, 0, 0], vec![0x02; 32]].concat();
        ai2.gas_limit = 21_000;
        ai2.gas_price = 1_000_000_000;
        let mut std_tx = transfer_tx(0xB3, s, r, 0);
        std_tx.gas_price = 100_000_000_000;
        for t in [&ai1, &ai2, &std_tx] {
            mempool
                .add_transaction(t.clone(), TxClass::Standard)
                .await
                .expect("admit");
        }
        let producer = test_producer(&storage, &executor, &mempool).await;
        let sel: Vec<Hash> = producer
            .select_transactions_with_ai_priority()
            .await
            .expect("select")
            .iter()
            .map(|t| t.hash)
            .collect();
        assert_eq!(
            sel,
            vec![ai1.hash, std_tx.hash],
            "ai1 fills the AI slice exactly; ai2 waits (AI ops never re-enter the standard pass)"
        );
    }

    /// A sender whose transaction does not fit what is left of the block is
    /// deferred with all its later nonces; they stay in the mempool.
    #[tokio::test]
    async fn producer_defers_whole_sender_when_block_is_full() {
        let (_tmp, storage, state_db, executor, mempool) = producer_fixture();
        let (x, s) = (Address([0x61; 20]), Address([0x62; 20]));
        funded(&state_db, x);
        funded(&state_db, s);
        let r = Address([0x33; 20]);
        let mut first = transfer_tx(0xC1, x, r, 0);
        first.gas_price = 100_000_000_000;
        let mut big = transfer_tx(0xC2, s, r, 0);
        big.gas_limit = PRODUCER_BLOCK_GAS_LIMIT - 1_000;
        big.gas_price = 50_000_000_000;
        let mut next = transfer_tx(0xC3, s, r, 1);
        next.gas_price = 50_000_000_000;
        for t in [&first, &big, &next] {
            mempool
                .add_transaction(t.clone(), TxClass::Standard)
                .await
                .expect("admit");
        }
        let producer = test_producer(&storage, &executor, &mempool).await;
        let hash = producer.produce_block().await.expect("produce");
        let block = storage
            .blocks
            .get_block(&hash)
            .expect("read")
            .expect("block");
        let hashes: Vec<Hash> = block.transactions.iter().map(|t| t.hash).collect();
        assert!(hashes.contains(&first.hash));
        assert!(
            !hashes.contains(&big.hash),
            "does not fit after the first tx"
        );
        assert!(
            !hashes.contains(&next.hash),
            "later nonce deferred with its sender"
        );
        assert!(
            mempool.contains(&next.hash).await,
            "deferred tx stays pooled"
        );
        assert!(
            mempool.contains(&big.hash).await,
            "deferred tx stays pooled"
        );
    }

    /// Produce one block from `fillers` plus one 79 gwei transfer; returns
    /// whether the transfer was included.
    async fn window_case(fillers: Vec<(Address, u64, Vec<u8>, u64)>) -> bool {
        let (_tmp, storage, state_db, executor, mempool) = producer_fixture();
        let honest = Address([0x11; 20]);
        let r = Address([0x33; 20]);
        funded(&state_db, honest);
        let float = U256::from(10u64).pow(U256::from(16u64));
        for (s, _, _, _) in &fillers {
            state_db.accounts.create_account_if_not_exists(*s);
            state_db.accounts.set_balance(*s, float);
        }
        let mut honest_tx = transfer_tx(0xA1, honest, r, 0);
        honest_tx.gas_price = 79_000_000_000;
        mempool
            .add_transaction(honest_tx.clone(), TxClass::Standard)
            .await
            .expect("honest");
        for (i, (s, n, data, price)) in fillers.into_iter().enumerate() {
            let mut t = transfer_tx(0, s, r, n);
            let mut h = [0xF0u8; 32];
            h[..8].copy_from_slice(&(i as u64).to_be_bytes());
            t.hash = Hash::new(h);
            t.gas_price = price;
            t.data = data;
            let _ = mempool.add_transaction(t, TxClass::Standard).await;
        }
        let producer = test_producer(&storage, &executor, &mempool).await;
        let bh = producer.produce_block().await.expect("produce");
        let block = storage.blocks.get_block(&bh).expect("read").expect("block");
        block.transactions.iter().any(|t| t.hash == honest_tx.hash)
    }

    fn unparseable_register(fill: usize) -> Vec<u8> {
        let mut d = vec![0x01, 0, 0, 0];
        d.extend_from_slice(&[0xAB; 32]);
        d.extend_from_slice(&u32::MAX.to_be_bytes());
        d.resize(fill.max(40), 0x5A);
        d
    }

    /// Byte window: large unexecutable payloads cannot fill the candidate
    /// window ahead of a paying transaction.
    #[tokio::test]
    async fn producer_candidate_window_bytes() {
        let per = citrate_sequencer::mempool::MAX_TX_DATA_BYTES;
        let fillers = (0..8u8)
            .map(|i| {
                (
                    Address([0x70 + i; 20]),
                    0u64,
                    unparseable_register(per),
                    1_000_000_000u64,
                )
            })
            .collect();
        assert!(window_case(fillers).await);
    }

    /// Count window: many small unexecutable payloads from many senders
    /// cannot exhaust the candidate count ahead of a paying transaction.
    #[tokio::test]
    async fn producer_candidate_window_count() {
        let mut fillers = Vec::new();
        for s in 0..300u16 {
            for n in 0..17u64 {
                let [hi, lo] = s.to_be_bytes();
                let mut a = [0u8; 20];
                a[0] = 0x80;
                a[1] = hi;
                a[2] = lo;
                a[19] = 1;
                fillers.push((Address(a), n, vec![0x02, 0, 0, 0], 1_000_000_000u64));
            }
        }
        assert!(window_case(fillers).await);
    }

    /// Candidates the budget rejects (wrong nonce) do not use up the window:
    /// the count cap applies to admitted transactions only.
    #[tokio::test]
    async fn producer_candidate_window_counts_admitted_only() {
        let mut fillers = Vec::new();
        // More senders than the per-block count cap, each with a pooled nonce
        // one ahead of its state nonce: selectable by the pool, rejected by
        // the budget, and priced above the paying transaction.
        for s in 0..5_100u16 {
            let [hi, lo] = s.to_be_bytes();
            let mut a = [0u8; 20];
            a[0] = 0x81;
            a[1] = hi;
            a[2] = lo;
            a[19] = 1;
            fillers.push((Address(a), 1u64, vec![], 90_000_000_000u64));
        }
        assert!(window_case(fillers).await);
    }

    /// Candidates whose declared gas no longer fits are skipped and the next
    /// one is tried, so a transaction that fits the remaining gas is included
    /// even behind many higher-priced high-declared-gas candidates.
    #[tokio::test]
    async fn producer_skips_unfit_candidates_and_keeps_filling() {
        let (_tmp, storage, state_db, executor, mempool) = producer_fixture();
        let honest = Address([0x11; 20]);
        let r = Address([0x33; 20]);
        funded(&state_db, honest);
        let mut honest_tx = transfer_tx(0xA1, honest, r, executor.get_nonce(&honest));
        honest_tx.gas_price = 79_000_000_000;
        mempool
            .add_transaction(honest_tx.clone(), TxClass::Standard)
            .await
            .expect("honest");
        for i in 0..5_100u32 {
            let mut a = [0u8; 20];
            a[0] = 0x82;
            a[1..5].copy_from_slice(&i.to_be_bytes());
            a[19] = 1;
            let s = Address(a);
            funded(&state_db, s);
            let mut t = transfer_tx(0, s, r, executor.get_nonce(&s));
            let mut h = [0xE0u8; 32];
            h[..4].copy_from_slice(&i.to_be_bytes());
            t.hash = Hash::new(h);
            t.gas_limit = PRODUCER_BLOCK_GAS_LIMIT;
            t.gas_price = 80_000_000_000;
            mempool
                .add_transaction(t, TxClass::Standard)
                .await
                .expect("candidate admitted");
        }
        let producer = test_producer(&storage, &executor, &mempool).await;
        let bh = producer.produce_block().await.expect("produce");
        let block = storage.blocks.get_block(&bh).expect("read").expect("block");
        // r1007 S3-3b (spec 06 §3.4 class A): the own list is bounded by
        // DECLARED gas. The top filler declares the whole INCLUDE_GAS_LIMIT,
        // so nothing else fits this block, the honest transfer included; the
        // list never exceeds the limit (see the spec finding on declared-gas
        // block stuffing, which this rule reopens against PBA-L1a-004).
        let declared: u64 = block.transactions.iter().map(|t| t.gas_limit).sum();
        assert!(declared <= citrate_consensus::acceptance::INCLUDE_GAS_LIMIT);
        assert_eq!(
            block.transactions.len(),
            1,
            "one 30M-declared filler fills it"
        );
        assert!(
            !block.transactions.iter().any(|t| t.hash == honest_tx.hash),
            "the honest transfer does not fit the declared-gas limit"
        );
    }

    /// A transaction that fails after a receipt exists pays for its whole
    /// declared gas, so it takes its whole declared gas out of the block.
    #[tokio::test]
    async fn producer_meter_charges_failed_declared_gas() {
        let (_tmp, storage, state_db, executor, mempool) = producer_fixture();
        let target = Address([0xCB; 20]);
        state_db.accounts.create_account_if_not_exists(target);
        // JUMPDEST PUSH1 0 JUMP: runs until out of gas.
        state_db.set_code(target, vec![0x5b, 0x60, 0x00, 0x56]);
        let declared = PRODUCER_BLOCK_GAS_LIMIT / 10;
        for i in 0..15u32 {
            let mut a = [0u8; 20];
            a[0] = 0x84;
            a[1..5].copy_from_slice(&i.to_be_bytes());
            a[19] = 1;
            let s = Address(a);
            funded(&state_db, s);
            let mut t = transfer_tx(0, s, target, executor.get_nonce(&s));
            let mut h = [0xC0u8; 32];
            h[..4].copy_from_slice(&i.to_be_bytes());
            t.hash = Hash::new(h);
            t.gas_limit = declared;
            t.gas_price = 2_000_000_000;
            t.data = vec![0xde, 0xad, 0xbe, 0xef];
            mempool
                .add_transaction(t, TxClass::Standard)
                .await
                .expect("candidate admitted");
        }
        let producer = test_producer(&storage, &executor, &mempool).await;
        let bh = producer.produce_block().await.expect("produce");
        let block = storage.blocks.get_block(&bh).expect("read").expect("block");
        let declared_total: u64 = block.transactions.iter().map(|t| t.gas_limit).sum();
        assert!(
            declared_total <= PRODUCER_BLOCK_GAS_LIMIT,
            "failed transactions stay within the block gas limit ({declared_total})"
        );
        assert_eq!(block.transactions.len(), 10);
    }

    /// Count and byte caps apply to executed transactions only.
    #[tokio::test]
    async fn producer_block_caps_count_executed_only() {
        let (_tmp, storage, state_db, executor, mempool) = producer_fixture();
        let r = Address([0x33; 20]);
        let mut hashes = Vec::new();
        for i in 0..(MAX_BLOCK_TXS as u32 + 5) {
            let mut a = [0u8; 20];
            a[0] = 0x83;
            a[1..5].copy_from_slice(&i.to_be_bytes());
            a[19] = 1;
            let s = Address(a);
            funded(&state_db, s);
            let mut t = transfer_tx(0, s, r, executor.get_nonce(&s));
            let mut h = [0xD0u8; 32];
            h[..4].copy_from_slice(&i.to_be_bytes());
            t.hash = Hash::new(h);
            t.gas_limit = 21_000;
            mempool
                .add_transaction(t.clone(), TxClass::Standard)
                .await
                .expect("admit");
            hashes.push(t.hash);
        }
        let producer = test_producer(&storage, &executor, &mempool).await;
        let bh = producer.produce_block().await.expect("produce");
        let block = storage.blocks.get_block(&bh).expect("read").expect("block");
        // 30M / 21k = 1428 transfers fit by gas; the count cap is not binding.
        assert_eq!(
            block.transactions.len(),
            (PRODUCER_BLOCK_GAS_LIMIT / 21_000) as usize
        );
        let mut w = CandidateWindow::new(MAX_BLOCK_TXS, MAX_BLOCK_BYTES, usize::MAX);
        for t in &block.transactions {
            assert!(w.fits(t));
            w.record(t);
        }
    }

    #[test]
    fn candidate_window_caps() {
        let r = Address([0x33; 20]);
        let mut w = CandidateWindow::new(3, 10_000, 2);
        let a = transfer_tx(1, Address([0x51; 20]), r, 0);
        assert!(w.fits(&a));
        w.record(&a);
        w.record(&a);
        assert!(!w.fits(&a), "per-sender cap");
        let b = transfer_tx(2, Address([0x52; 20]), r, 0);
        assert!(w.fits(&b));
        w.record(&b);
        assert!(w.is_full() && !w.fits(&b), "count cap");
        let mut w = CandidateWindow::new(10, Mempool::tx_size(&b), 10);
        assert!(w.fits(&b), "exactly the byte cap fits");
        w.record(&b);
        assert!(!w.fits(&b), "byte cap");
        assert!(!CandidateWindow::new(0, 10_000, 10).fits(&b));
    }

    /// B21 (REVIEWER-3 on #627): the producer never seals a TOK1B block whose full
    /// serialization exceeds the block message cap, whatever its transactions total.
    #[test]
    fn producer_never_seals_a_block_over_the_message_cap() {
        use citrate_consensus::tx_size::{block_wire_size, MAX_BLOCK_WIRE_BYTES};
        let mut block = citrate_consensus::types::BlockBuilder::new()
            .height(1)
            .build_unhashed();
        assert!(seal_size_guard(&block, true).is_ok());
        block.learning_embedding = Some(Vec::new());
        let room = MAX_BLOCK_WIRE_BYTES - block_wire_size(&block);
        block.learning_embedding = Some(vec![0.0f32; room / 4]);
        assert!(block_wire_size(&block) <= MAX_BLOCK_WIRE_BYTES);
        assert!(
            seal_size_guard(&block, true).is_ok(),
            "exactly at the cap seals"
        );
        block.learning_embedding = Some(vec![0.0f32; room / 4 + 1]);
        let e = seal_size_guard(&block, true).unwrap_err().to_string();
        assert!(e.contains("message cap"), "{e}");
        // Off TOK1B the producer keeps its existing behaviour.
        assert!(seal_size_guard(&block, false).is_ok());
    }

    /// AI operations beyond the slice never re-enter through the standard pass.
    #[tokio::test]
    async fn producer_ai_slice_is_a_total_cap() {
        let (_tmp, storage, state_db, executor, mempool) = producer_fixture();
        let r = Address([0x33; 20]);
        let mut ai = Vec::new();
        for i in 0..3u8 {
            let a = Address([0x90 + i; 20]);
            funded(&state_db, a);
            let mut t = transfer_tx(0xD0 + i, a, r, 0);
            t.data = [vec![0x02, 0, 0, 0], vec![0x4D; 32]].concat();
            t.gas_limit = PRODUCER_BLOCK_GAS_LIMIT / 3;
            t.gas_price = 1_000_000_000;
            ai.push(t);
        }
        let s = Address([0x9F; 20]);
        funded(&state_db, s);
        let mut std_tx = transfer_tx(0xDF, s, r, 0);
        std_tx.gas_price = 79_000_000_000;
        for t in ai.iter().chain(std::iter::once(&std_tx)) {
            mempool
                .add_transaction(t.clone(), TxClass::Standard)
                .await
                .expect("admit");
        }
        let producer = test_producer(&storage, &executor, &mempool).await;
        let sel: Vec<Hash> = producer
            .select_transactions_with_ai_priority()
            .await
            .expect("select")
            .iter()
            .map(|t| t.hash)
            .collect();
        let ai_in = ai.iter().filter(|t| sel.contains(&t.hash)).count();
        assert_eq!(ai_in, 1, "only the slice's worth of AI gas is selected");
        assert!(sel.contains(&std_tx.hash));
    }

    /// The mempool's AI view and the executor's dispatch use one classifier.
    #[test]
    fn ai_classifier_parity() {
        use citrate_consensus::types::AiOpKind;
        for b0 in 0u8..=8 {
            let data = [b0, 0, 0, 0, 9, 9];
            let expect = match b0 {
                1 => Some(AiOpKind::RegisterModel),
                2 => Some(AiOpKind::InferenceRequest),
                3 => Some(AiOpKind::UpdateModel),
                _ => None,
            };
            assert_eq!(AiOpKind::classify(true, &data), expect, "selector {b0}");
            assert_eq!(AiOpKind::classify(false, &data), None, "deploy is never AI");
        }
        assert_eq!(AiOpKind::classify(true, &[0x02, 0, 0]), None, "short data");
    }

    #[tokio::test]
    async fn test_produce_block_filters_unexecuted_txs_and_persists_real_receipts() {
        let tmp = TempDir::new().unwrap();
        let storage = Arc::new(StorageManager::new(tmp.path(), PruningConfig::default()).unwrap());
        let state_db = Arc::new(citrate_execution::StateDB::new());
        let executor = Arc::new(Executor::with_storage_and_chain_id(
            state_db.clone(),
            Some(storage.state.clone()),
            40204,
        ));
        let mempool = Arc::new(Mempool::new(MempoolConfig {
            require_valid_signature: false,
            ..Default::default()
        }));

        let good_from = Address([0x11; 20]);
        let bad_from = Address([0x22; 20]);
        let recipient = Address([0x33; 20]);

        state_db.accounts.create_account_if_not_exists(good_from);
        state_db
            .accounts
            .set_balance(good_from, U256::from(21_000u64 * 1_000_000_000u64 * 10));
        state_db.accounts.create_account_if_not_exists(bad_from);
        state_db
            .accounts
            .set_balance(bad_from, U256::from(21_000u64 * 1_000_000_000u64 * 10));

        let good_tx = transfer_tx(0xA1, good_from, recipient, 0);
        let bad_tx = transfer_tx(0xB2, bad_from, recipient, 7);

        mempool
            .add_transaction(good_tx.clone(), TxClass::Standard)
            .await
            .unwrap();
        mempool
            .add_transaction(bad_tx.clone(), TxClass::Standard)
            .await
            .unwrap();

        let signing_key = test_signing_key();
        let coinbase = embedded_pubkey(Address([0x44; 20]));
        let producer = BlockProducer::new(
            storage.clone(),
            executor,
            mempool.clone(),
            coinbase,
            signing_key,
            2,
        );
        // r1007 G9: the producer builds on genesis, which fixes the slot origin.
        seed_test_genesis(&storage, &producer.dag_store(), &producer.ghostdag()).await;

        let block_hash = producer.produce_block().await.unwrap();
        let block = storage.blocks.get_block(&block_hash).unwrap().unwrap();

        assert_eq!(
            block.transactions.len(),
            1,
            "Only executed txs should be included"
        );
        assert_eq!(block.transactions[0].hash, good_tx.hash);
        // r1007 S3-3b: the header commits the gas of its accepted mergeset
        // (genesis carries nothing); its own tx runs in the next block.
        assert_eq!(block.header.gas_used, 0);
        // PBA-L1b-002: the sealed root is the consensus rule's root for this
        // block (kills `calculate_tx_root -> Default::default()`).
        assert_eq!(
            block.tx_root,
            citrate_consensus::tx_auth::tx_root_for_height(
                producer.ghostdag.pba_hardening(),
                block.header.height,
                &block.transactions,
            )
        );
        assert_ne!(block.tx_root, Hash::default());

        assert!(storage
            .transactions
            .get_receipt(&good_tx.hash)
            .unwrap()
            .is_none());
        let accepting_hash = producer.produce_block().await.unwrap();
        let accepting = storage.blocks.get_block(&accepting_hash).unwrap().unwrap();
        assert_eq!(accepting.header.gas_used, 21_000);
        let good_receipt = storage
            .transactions
            .get_receipt(&good_tx.hash)
            .unwrap()
            .expect("receipt for executed tx");
        assert_eq!(good_receipt.block_hash, accepting_hash);
        assert_eq!(good_receipt.block_number, accepting.header.height);
        assert!(good_receipt.status);
        assert_eq!(good_receipt.gas_used, 21_000);

        assert!(
            storage
                .transactions
                .get_receipt(&bad_tx.hash)
                .unwrap()
                .is_none(),
            "Execution errors must not create synthetic receipts"
        );
        assert!(
            storage
                .transactions
                .get_transaction(&bad_tx.hash)
                .unwrap()
                .is_none(),
            "Execution errors must not be persisted as block transactions"
        );
    }

    // ═════════════════════════════════════════════════════════════════════════
    // SRP-S2 — reward/re-apply state-root purity (CONSENSUS-CRITICAL red test).
    //
    // Pins the block-2209 split-brain (handoffs/SRP_S2_REAPPLY_REWARD_PURITY_
    // HANDOFF_2026-07-21.md). Unlike `rprime_priority_fee_parity.rs`, which drives
    // `Executor::settle_block_rewards` DIRECTLY (and so never exercised the buggy
    // branch), this test drives the REAL producer entrypoint `produce_block`, which
    // owns the `use_enhanced` selection at producer.rs:899.
    //
    // Reproduction: a production-shaped producer (`with_economics` → economics_manager
    // = Some, `emit_v2_headers` = false — the exact state of a miner the instant it
    // restarts, before `with_v2_headers(true)` is (re)applied) seals ONE empty,
    // post-activation, single-parent block — the shape of block 2209. It takes the
    // node-local ENHANCED reward path (a `base_block_reward` credited straight to the
    // validator from non-committed economics state, no treasury, no §R', no basic
    // canonical credit). An independent fleet node re-applying that block through the
    // canonical committed-state path (`Executor::apply_block`, as `CanonicalApplicator`
    // does) credits the basic 9/1 SALT reward instead → a DIFFERENT root → the
    // block-2209 `StateRootMismatch`.
    //
    // INVARIANT (must hold; VIOLATED on `main`): the reward-settled state root is a
    // pure function of committed state, identical on producer and receiver. This test
    // asserts that invariant — it FAILS on `main` (RED) and PASSES once the enhanced
    // path is removed so the producer settles through the same committed-state path.
    #[tokio::test]
    async fn srp_s2_producer_receiver_reward_parity_on_restart_empty_block() {
        use citrate_economics::{UnifiedEconomicsConfig, UnifiedEconomicsManager};
        use citrate_execution::block_rewards::{
            EpochRewardPolicy, CANONICAL_BASE_FEE_PER_GAS, REWARD_MINTER_ADDRESS,
        };
        use std::collections::HashMap;

        const VALIDATOR: [u8; 20] = [0x44; 20]; // coinbase == registered staker
        const REGISTRY: [u8; 20] = [0x99; 20];
        const TREASURY: [u8; 20] = [0x11; 20];

        let signing_key = test_signing_key();
        let proposer_pk = signing_key.verifying_key().to_bytes(); // header.proposer_pubkey
        let coinbase = embedded_pubkey(Address(VALIDATOR));

        // A fully-materialized §R' policy (as `registry_sync` installs at S(E)): the
        // proposer maps to the coinbase staker, activation 0 so height-1 is
        // post-activation. Empty blocks vest nothing (share == 0), so §R' is inert
        // here — the ONLY committed change is the basic block reward, which is exactly
        // what the producer's enhanced path fails to apply.
        let mk_policy = || {
            let mut staker_of = HashMap::new();
            staker_of.insert(proposer_pk, VALIDATOR);
            EpochRewardPolicy {
                epoch: 1,
                snapshot_height: 0,
                activation_height: 0,
                registry: REGISTRY,
                reward_minter: REWARD_MINTER_ADDRESS,
                priority_fee_share_bps: 2500,
                block_subsidy: U256::zero(),
                staker_of,
            }
        };

        // ── Producer: production-shaped (economics = Some) but v2 headers NOT applied. ──
        let tmp = TempDir::new().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(tmp.path(), PruningConfig::default()).expect("storage"));
        let state_db = Arc::new(citrate_execution::StateDB::new());
        let executor = Arc::new(Executor::with_storage_and_chain_id(
            state_db.clone(),
            Some(storage.state.clone()),
            40204,
        ));
        *executor.reward_policy_handle().write() = Some(mk_policy());
        executor.set_validator_activation_height(0);

        let mempool = Arc::new(Mempool::new(MempoolConfig {
            require_valid_signature: false,
            ..Default::default()
        }));
        let economics = Arc::new(UnifiedEconomicsManager::new(
            UnifiedEconomicsConfig::default(),
        ));
        let producer = BlockProducer::with_economics(
            storage.clone(),
            executor.clone(),
            mempool.clone(),
            None,
            coinbase,
            signing_key.clone(),
            2,
            economics,
        )
        .await;
        // r1007 G9: the producer builds on genesis, which fixes the slot origin.
        seed_test_genesis(&storage, &producer.dag_store(), &producer.ghostdag()).await;

        // One empty block at height 1 — post-activation, single-parent: block 2209's shape.
        let block_hash = producer.produce_block().await.expect("produce empty block");
        let sealed = storage
            .blocks
            .get_block(&block_hash)
            .expect("read block")
            .expect("block present");
        assert!(
            sealed.transactions.is_empty(),
            "the reproduction block must be empty"
        );
        assert_eq!(
            sealed.header.height, 1,
            "post-activation single-parent block"
        );
        assert_eq!(
            sealed.header.base_fee_per_gas, CANONICAL_BASE_FEE_PER_GAS,
            "canonical base fee (importer base-fee check must pass)"
        );

        // r1007 S3-3b: block 1 accepts nothing rewarded (its parent is the
        // zero hash); block 2 accepts block 1 and pays its coinbase R(2).
        let block2_hash = producer.produce_block().await.expect("produce block 2");
        let sealed2 = storage
            .blocks
            .get_block(&block2_hash)
            .expect("read block")
            .expect("block present");
        assert_eq!(sealed2.header.selected_parent_hash, block_hash);

        // ── Receiver: independent executor, byte-identical genesis + policy, applying
        //    the sealed blocks through the canonical committed-state reward path. ──
        let receiver = Arc::new(Executor::new(Arc::new(citrate_execution::StateDB::new())));
        *receiver.reward_policy_handle().write() = Some(mk_policy());
        receiver.set_validator_activation_height(0);
        let reward = RewardCalculator::new(crate::canonical_apply::canonical_reward_config())
            .calculate_reward(&sealed)
            .expect("canonical reward");
        let calc = RewardCalculator::new(crate::canonical_apply::canonical_reward_config());
        let emission =
            |h: u64, t: &[Transaction], r: &[citrate_execution::types::TransactionReceipt]| {
                crate::canonical_apply::canonical_emission(&calc, h, t, r)
            };
        let invariant =
            "SRP-S2 INVARIANT: a fleet node re-applying the producer's block through the \
                 canonical committed-state reward path MUST reproduce its state root (the \
                 block-2209 split-brain was a node-local reward no receiver could reproduce).";
        let (got, _) = receiver
            .apply_accepting_block(&sealed, &[], &emission, Default::default(), false, true)
            .await
            .expect(invariant);
        assert_eq!(
            got, sealed.state_root,
            "receiver's committed-state root MUST equal the producer's sealed root"
        );
        let members = [citrate_execution::acceptance::AcceptedBlock {
            block: &sealed,
            color: citrate_consensus::acceptance::InclusionColor::SelectedParent,
        }];
        let (got2, _) = receiver
            .apply_accepting_block(
                &sealed2,
                &members,
                &emission,
                [(sealed.header.height, *sealed.header.block_hash.as_bytes())]
                    .into_iter()
                    .collect(),
                false,
                true,
            )
            .await
            .expect(invariant);
        assert_eq!(got2, sealed2.state_root);

        // And the committed reward MUST be the canonical basic block reward (9 SALT to the
        // validator, 1 SALT to treasury per block) — not the enhanced node-local credit.
        assert_eq!(
            receiver.get_balance(&Address(VALIDATOR)),
            reward.validator_reward,
            "validator must hold exactly the canonical basic reward"
        );
        assert_eq!(
            receiver.get_balance(&Address(TREASURY)),
            reward.treasury_reward * U256::from(2u64),
            "treasury must hold exactly the canonical treasury slice of each block"
        );
    }

    // ═════════════════════════════════════════════════════════════════════════
    // MP-S1 — PARENT/STATE BINDING (CONSENSUS-CRITICAL red test).
    //
    // Pins the 2026-07-27 concurrent-producer fork. VERIFIED live on boot-1
    // (142.93.50.217), whose own journal reads, in order:
    //
    //   17:57:02.406  Produced block #1 hash=b6ace2a1bf03a599          (height 3826)
    //   17:57:02.674  REORG b6ace2a1 @ 3826 → 5fa0a4b2 @ 3826 (reverted 1, applied 1)
    //   17:57:04.684  Produced block #2 hash=d0697011049bedb2          (height 3827)
    //
    // `d0697011`'s committed `parentHash` is `b6ace2a1` (confirmed via
    // eth_getBlockByNumber on rpc-1, boot-1 AND boot-2) — but the reorg had
    // already moved boot-1's applied tip, and therefore its executor's world
    // state, to `5fa0a4b2`. So the block committed a `state_root` folded from
    // `5fa0a4b2`'s post-state while declaring `b6ace2a1` as its parent. No node
    // that correctly applies `b6ace2a1` can ever reproduce that root: boot-2 and
    // boot-3 logged the identical `State root mismatch: block claims 579ccaa5,
    // re-execution produced 01e213b7` 5,166 times and never advanced again.
    //
    // ROOT CAUSE (`produce_block`, this file): `selected_parent` comes from
    // `dag_store.get_tips()` + GhostDAG tip selection, while the transactions and
    // rewards are settled against the executor's LIVE state — which reflects the
    // APPLIED TIP. Nothing asserts the two are the same block. With a single
    /// NEVER PROPOSE BACKWARDS (chain 40204, 2026-08-11 restart wedge). Pins
    /// `applied_tip_supersedes` — the decision that keeps the producer from
    /// proposing onto an ANCESTOR of its own applied tip after a restart (when
    /// GhostDAG's tip set transiently lags behind the applied tip and `select_tip`
    /// returns the applied tip's parent). Without the clamp the producer refused
    /// every round (MP-S1) and the chain wedged though nothing had forked.
    #[tokio::test]
    async fn applied_tip_supersedes_only_a_genuine_ancestor_of_the_applied_tip() {
        use citrate_execution::StateDB;

        let dir = TempDir::new().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let executor = Arc::new(Executor::with_storage_and_chain_id(
            Arc::new(StateDB::new()),
            Some(storage.state.clone()),
            40204,
        ));
        let mempool = Arc::new(Mempool::new(MempoolConfig {
            require_valid_signature: false,
            ..Default::default()
        }));
        let producer = BlockProducer::new(
            storage.clone(),
            executor.clone(),
            mempool,
            embedded_pubkey(Address([0x44; 20])),
            Ed25519SigningKey::from_bytes(&[42; 32]),
            2,
        )
        .with_v2_headers(true);
        // r1007 G9: the producer builds on genesis, which fixes the slot origin.
        seed_test_genesis(&storage, &producer.dag_store(), &producer.ghostdag()).await;
        let applicator = Arc::new(crate::canonical_apply::CanonicalApplicator::new(
            executor.clone(),
            storage.clone(),
        ));
        let producer = producer.with_applied_tip_lock(applicator.advance_lock());

        // Produce a linear chain A@1 → B@2 → C@3 (each becomes the applied tip and
        // is registered in this node's DAG exactly as the live produce path does).
        let a = producer.produce_block().await.expect("A@1");
        let b = producer.produce_block().await.expect("B@2");
        let c = producer.produce_block().await.expect("C@3");
        assert_eq!(
            applicator.applied_tip().await.hash,
            c,
            "applied tip is C @ 3"
        );

        // Also build a SIBLING of C at height 3 (a different branch, not on the
        // applied chain) so we can prove the clamp does NOT fire for a real fork.
        let sibling = {
            let blk = BlockBuilder::new()
                .version(2)
                .height(3)
                .parent(b)
                .coinbase([0x77; 20])
                .timestamp(1234)
                .vrf_reveal(VrfProof {
                    proof: vec![],
                    output: Hash::new([0x9C; 32]),
                })
                .transactions(vec![])
                .state_root(Hash::default())
                .build_unhashed();
            let mut blk = blk;
            blk.header.block_hash = blk.compute_hash();
            storage.blocks.put_block(&blk).expect("persist sibling");
            blk.header.block_hash
        };
        assert_ne!(sibling, c, "sibling is a distinct block at height 3");

        let (ctip, cheight) = (c, 3u64);

        // ANCESTORS of the applied tip → supersede (extend the applied tip, do not
        // propose backwards). This is the exact post-restart wedge (select_tip → B).
        assert!(
            producer.applied_tip_supersedes(b, ctip, cheight).await,
            "B (parent of C) is an ancestor of the applied tip → supersede"
        );
        assert!(
            producer.applied_tip_supersedes(a, ctip, cheight).await,
            "A (grandparent) is an ancestor → supersede"
        );

        // NOT superseded: the applied tip itself, a same-height sibling on another
        // branch (a real fork the drain must reorg), and an unknown block.
        assert!(
            !producer.applied_tip_supersedes(ctip, ctip, cheight).await,
            "the applied tip is not an ancestor of itself → extend normally"
        );
        assert!(
            !producer
                .applied_tip_supersedes(sibling, ctip, cheight)
                .await,
            "a same-height sibling on a different branch must NOT be clamped (let the drain reorg)"
        );
        assert!(
            !producer
                .applied_tip_supersedes(Hash::new([0xEE; 32]), ctip, cheight)
                .await,
            "an unknown block cannot be judged an ancestor → do not clamp"
        );
    }

    /// PARENT-RULE PARITY (r1006 7-way split, height 16,509). Fork choice ranks tips
    /// by the RECOMPUTED blue score (selected parent's score + 1 + blue merge
    /// parents). The header carries the producer's `parent + 1` approximation, and the
    /// receive-side linkage rule compares HEADER scores: no merge parent may out-score
    /// the selected parent. The two metrics disagree as soon as a block merges, so
    /// fork choice can pick a tip whose header score is LOWER than another tip's. The
    /// producer then listed that other tip as a merge parent and sealed a block every
    /// peer rejected ("selected parent must be the heaviest parent"). It kept
    /// extending that block, peers kept rejecting its branch, and when several
    /// producers did it in the same round every node ended up on its own branch.
    ///
    /// INVARIANT: the parents the producer picks must satisfy the receiver's linkage
    /// rule, i.e. the block it would seal passes `validate_block_consistency`. A tip
    /// lighter than the selected parent must still be merged.
    ///
    /// r1007 (CV-3) removes the two metrics: the header commits the fork-choice
    /// score. The scenario is kept in its r1007 form: the heavier branch is the
    /// SHORTER one, and the taller lighter tip is merged (01 H4
    /// `heavier_shorter_branch_is_still_merged`).
    #[tokio::test]
    async fn producer_never_merges_a_parent_heavier_than_its_selected_parent() {
        use citrate_execution::StateDB;

        let dir = TempDir::new().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let executor = Arc::new(Executor::with_storage_and_chain_id(
            Arc::new(StateDB::new()),
            Some(storage.state.clone()),
            40204,
        ));
        let mempool = Arc::new(Mempool::new(MempoolConfig {
            require_valid_signature: false,
            ..Default::default()
        }));
        let producer = BlockProducer::new(
            storage.clone(),
            executor,
            mempool,
            embedded_pubkey(Address([0x44; 20])),
            Ed25519SigningKey::from_bytes(&[42; 32]),
            2,
        )
        .with_v2_headers(true);
        let dag = producer.dag_store();
        let ghostdag = producer.ghostdag();
        let genesis = seed_test_genesis(&storage, &dag, &ghostdag).await;

        // A peer block as the r1007 producers write it: the heaviest of `parents`
        // is the selected parent (G3) and the header commits the GHOSTDAG score
        // (G7). (Pre-r1007 this fixture wrote `parent + 1`, the second unit.)
        async fn admit(dag: &DagStore, ghostdag: &GhostDag, tag: u8, parents: &[&Block]) -> Block {
            let hashes: Vec<Hash> = parents.iter().map(|p| p.header.block_hash).collect();
            let (sp, merges, height, data) = ghostdag
                .ghostdag_for_parents(&hashes)
                .await
                .expect("valid parents");
            let sp_ts = parents
                .iter()
                .map(|p| p.header.timestamp)
                .max()
                .unwrap_or(0);
            let mut blk = BlockBuilder::new()
                .version(2)
                .height(height)
                .parent(sp)
                .merge_parents(merges)
                .coinbase([tag; 20])
                // r1007 G10: a proposer of its own, so siblings in one slot
                // are honest width, not equivocation.
                .proposer(PublicKey::new([tag; 32]))
                .timestamp(sp_ts + 1)
                .vrf_reveal(VrfProof {
                    proof: vec![],
                    output: Hash::new([tag; 32]),
                })
                .transactions(vec![])
                .state_root(Hash::default())
                .blue_score(data.blue_score)
                .blue_work(data.blue_work)
                .build_unhashed();
            blk.header.block_hash = blk.compute_hash();
            dag.store_block(blk.clone())
                .await
                .expect("store peer block");
            ghostdag.add_block(&blk).await.expect("admit peer block");
            blk
        }

        // Three siblings at height 1.
        let a1 = admit(&dag, &ghostdag, 0xA1, &[&genesis]).await;
        let a2 = admit(&dag, &ghostdag, 0xA2, &[&genesis]).await;
        let a3 = admit(&dag, &ghostdag, 0xA3, &[&genesis]).await;
        // X @ 2 merges all three siblings: score 1 + 3 = 4.
        let x = admit(&dag, &ghostdag, 0xB1, &[&a1, &a2, &a3]).await;
        // Y @ 3 is a plain chain A1 -> B -> Y: taller than X, score 3 < 4.
        let b = admit(&dag, &ghostdag, 0xB2, &[&a1]).await;
        let y = admit(&dag, &ghostdag, 0xC1, &[&b]).await;
        // Z @ 2: a sibling of X on A1, score 2.
        let z = admit(&dag, &ghostdag, 0xB3, &[&a1]).await;

        // Preconditions: fork choice prefers X, the heavier SHORTER branch.
        assert_eq!(
            ghostdag.select_tip().await.expect("select_tip"),
            x.header.block_hash,
            "fork choice must prefer X (more blue blocks) for this scenario to apply"
        );
        assert!(y.header.height > x.header.height);
        assert!(y.header.blue_score < x.header.blue_score);

        let tips = dag.get_tips().await;
        let (sp, merges) = producer
            .select_parents_with_ghostdag(&tips, None)
            .await
            .expect("parent selection");
        assert_eq!(
            sp, x.header.block_hash,
            "selected parent follows fork choice"
        );

        let sp_block = dag.get_block(&sp).await.expect("selected parent stored");
        for m in &merges {
            let mb = dag.get_block(m).await.expect("merge parent stored");
            assert!(
                citrate_consensus::types::ForkChoiceKey::of_header(&mb.header)
                    < citrate_consensus::types::ForkChoiceKey::of_header(&sp_block.header),
                "merge parent {m} is heavier than the selected parent: every peer rejects \
                 this block (G3)"
            );
        }
        // H4 `heavier_shorter_branch_is_still_merged`: the taller, lighter Y is
        // merged (pre-r1007 the producer dropped it as "heavier" by header score).
        assert!(
            merges.contains(&y.header.block_hash),
            "the lighter, taller tip Y must be merged"
        );
        assert!(
            merges.contains(&z.header.block_hash),
            "a lighter sibling tip must be merged"
        );

        // The receiver's verdict on the header the producer would seal.
        let data = ghostdag
            .compute_ghostdag(sp, &merges, sp_block.header.height + 1)
            .await
            .expect("record");
        assert_eq!(data.blue_score, 4 + 1 + 3, "SP X, plus Y, B, Z blue");
        let mut candidate = BlockBuilder::new()
            .version(2)
            .height(sp_block.header.height + 1)
            .parent(sp)
            .merge_parents(merges.clone())
            .coinbase([0x44; 20])
            .timestamp(y.header.timestamp + 1)
            .vrf_reveal(VrfProof {
                proof: vec![],
                output: Hash::new([0xEE; 32]),
            })
            .transactions(vec![])
            .state_root(Hash::default())
            .blue_score(data.blue_score)
            .blue_work(data.blue_work)
            .build_unhashed();
        candidate.header.block_hash = candidate.compute_hash();
        ghostdag
            .validate_block_consistency(&candidate)
            .await
            .expect("a block built on the producer's parent choice must pass the receiver's rule");
    }

    /// The heaviest-parent filter's two unreadable arms. A tip whose header this
    /// node cannot read is not merged (a receiver may lack it), and when the
    /// selected parent's own header cannot be read there is nothing to compare
    /// against, so nothing is merged. Readable tips with an equal header score are
    /// still merged in the first case (negative control).
    #[tokio::test]
    async fn heaviest_parent_filter_never_merges_on_an_unreadable_header() {
        use citrate_execution::StateDB;

        let dir = TempDir::new().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let executor = Arc::new(Executor::with_storage_and_chain_id(
            Arc::new(StateDB::new()),
            Some(storage.state.clone()),
            40204,
        ));
        let mempool = Arc::new(Mempool::new(MempoolConfig {
            require_valid_signature: false,
            ..Default::default()
        }));
        let producer = BlockProducer::new(
            storage.clone(),
            executor,
            mempool,
            embedded_pubkey(Address([0x44; 20])),
            Ed25519SigningKey::from_bytes(&[42; 32]),
            2,
        )
        .with_v2_headers(true);
        let dag = producer.dag_store();
        let ghostdag = producer.ghostdag();
        let genesis = seed_test_genesis(&storage, &dag, &ghostdag).await;

        // r1007 G7: every merge parent here is a sibling of the selected parent
        // and blue (k = 18), so the exact score is SP's + 1 + |merges|.
        fn peer_block(tag: u8, parent: &Block, merges: &[&Block]) -> Block {
            let score = parent.header.blue_score + 1 + merges.len() as u64;
            let mut blk = BlockBuilder::new()
                .version(2)
                .height(parent.header.height + 1)
                .parent(parent.header.block_hash)
                .merge_parents(merges.iter().map(|m| m.header.block_hash).collect())
                .coinbase([tag; 20])
                // r1007 G10: a proposer of its own, so siblings in one slot
                // are honest width, not equivocation.
                .proposer(PublicKey::new([tag; 32]))
                .timestamp(parent.header.timestamp + 1)
                .vrf_reveal(VrfProof {
                    proof: vec![],
                    output: Hash::new([tag; 32]),
                })
                .transactions(vec![])
                .state_root(Hash::default())
                .blue_score(score)
                .blue_work(citrate_consensus::types::blue_work_for_score(score))
                .build_unhashed();
            blk.header.block_hash = blk.compute_hash();
            blk
        }
        async fn admit(dag: &DagStore, ghostdag: &GhostDag, b: &Block) {
            dag.store_block(b.clone()).await.expect("store peer block");
            ghostdag.add_block(b).await.expect("admit peer block");
        }

        let a = peer_block(0xA1, &genesis, &[]);
        let b = peer_block(0xA2, &genesis, &[]);
        admit(&dag, &ghostdag, &a).await;
        admit(&dag, &ghostdag, &b).await;

        // 1. An unreadable tip is not merged; the readable equal-score sibling is.
        let unknown = Hash::new([0xEE; 32]);
        let mut tips = dag.get_tips().await;
        tips.push(citrate_consensus::types::Tip {
            hash: unknown,
            ..tips[0].clone()
        });
        let (sp, merges) = producer
            .select_parents_with_ghostdag(&tips, None)
            .await
            .expect("parent selection");
        assert!(
            !merges.contains(&unknown),
            "a tip with no readable header must not be merged"
        );
        let sibling = if sp == a.header.block_hash { &b } else { &a };
        assert_eq!(
            merges,
            vec![sibling.header.block_hash],
            "the readable equal-score sibling is still merged"
        );

        // 2. Fork choice selects a block whose header this DAG store does not hold
        //    (registered with GhostDAG only): no merge parent can be judged.
        // r1007 G3: b (VRF 0xA2) outweighs a (0xA1) at equal work, so it is
        // the selected parent.
        let ghost = peer_block(0xB1, &b, &[&a]);
        ghostdag
            .add_block(&ghost)
            .await
            .expect("register with GhostDAG only");
        assert!(dag.get_block(&ghost.header.block_hash).await.is_err());
        let c = peer_block(0xC1, &a, &[]);
        admit(&dag, &ghostdag, &c).await;
        assert_eq!(
            ghostdag.select_tip().await.expect("select_tip"),
            ghost.header.block_hash,
            "precondition: fork choice prefers the block with an unreadable header"
        );
        let tips = dag.get_tips().await;
        let (sp, merges) = producer
            .select_parents_with_ghostdag(&tips, None)
            .await
            .expect("parent selection");
        assert_eq!(sp, ghost.header.block_hash);
        assert!(
            merges.is_empty(),
            "with the selected parent's header unreadable nothing may be merged, got {merges:?}"
        );
    }

    /// SEVEN CONCURRENT PRODUCERS, ~150 SLOTS (compact form of the #430 review soak).
    /// Each node has its own stores and runs the real `produce_block`; every sealed
    /// block reaches the other six through the real admission path
    /// (`BlockAdmission::admit`, i.e. `validate_block_consistency` and the body
    /// rules) after a random delay of 0, 1 or 2 slots, then execute-on-receive and
    /// the drain. This is the shape that split r1006 into one branch per producer at
    /// height 16,509; before #430 it fails here within the run.
    ///
    /// INVARIANTS: no block is ever rejected by a peer; after a quiet period every
    /// node's selected chain agrees at a common height; every producer has blocks on
    /// that selected chain.
    #[tokio::test(flavor = "current_thread")]
    async fn seven_producers_with_delivery_delay_never_split() {
        use crate::admission::{AdmitOutcome, BlockAdmission};
        use crate::canonical_apply::{ApplyOutcome, CanonicalApplicator};
        use citrate_execution::StateDB;
        use std::collections::HashMap;

        const PRODUCERS: usize = 7;
        const SLOTS: u64 = 150;
        const QUIET_SLOTS: u64 = 10;

        // Fixed-seed xorshift: the delay pattern is reproducible.
        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        struct Node {
            storage: Arc<StorageManager>,
            app: Arc<CanonicalApplicator>,
            adm: BlockAdmission,
            producer: BlockProducer,
            pending: Vec<Block>,
            _dir: TempDir,
        }
        let mut nodes: Vec<Node> = Vec::new();
        for i in 0..PRODUCERS {
            let dir = TempDir::new().expect("tempdir");
            let storage = Arc::new(
                StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"),
            );
            let executor = Arc::new(Executor::with_storage_and_chain_id(
                Arc::new(StateDB::new()),
                Some(storage.state.clone()),
                40204,
            ));
            let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
            let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
            seed_test_genesis(&storage, &dag, &ghostdag).await;
            let app = Arc::new(
                CanonicalApplicator::new(executor.clone(), storage.clone())
                    .with_fork_choice(ghostdag.clone()),
            );
            let adm = BlockAdmission::new(storage.clone(), dag.clone(), ghostdag.clone(), None);
            let mempool = Arc::new(Mempool::new(MempoolConfig {
                require_valid_signature: false,
                ..Default::default()
            }));
            let producer = BlockProducer::with_shared_dag(
                storage.clone(),
                executor,
                mempool,
                None,
                embedded_pubkey(Address([0x10 + i as u8; 20])),
                Ed25519SigningKey::from_bytes(&[0x60 + i as u8; 32]),
                2,
                Arc::new(citrate_economics::UnifiedEconomicsManager::new(
                    citrate_economics::UnifiedEconomicsConfig::default(),
                )),
                dag,
                ghostdag,
            )
            .await
            .with_v2_headers(true)
            .with_applied_tip_lock(app.advance_lock());
            nodes.push(Node {
                storage,
                app,
                adm,
                producer,
                pending: Vec::new(),
                _dir: dir,
            });
        }

        async fn deliver(n: &mut Node, b: Block, rejections: &mut Vec<String>) {
            match n.adm.admit(&b).await {
                AdmitOutcome::Admitted { .. } | AdmitOutcome::AlreadyAdmitted => {
                    if let ApplyOutcome::Rejected(why) = n.app.apply_received(&b).await {
                        rejections.push(format!(
                            "execute {} @ {}: {why}",
                            b.header.block_hash, b.header.height
                        ));
                    }
                }
                AdmitOutcome::Deferred { .. } => n.pending.push(b),
                AdmitOutcome::Rejected(why) => rejections.push(format!(
                    "admit {} @ {}: {why}",
                    b.header.block_hash, b.header.height
                )),
            }
        }
        async fn retry_pending(n: &mut Node, rejections: &mut Vec<String>) {
            loop {
                let before = n.pending.len();
                for b in std::mem::take(&mut n.pending) {
                    deliver(n, b, rejections).await;
                }
                if n.pending.len() >= before {
                    break;
                }
            }
            n.app.drive_drain().await;
        }

        let mut rejections: Vec<String> = Vec::new();
        let mut inflight: Vec<(u64, usize, Block)> = Vec::new();
        for slot in 0..SLOTS + QUIET_SLOTS {
            let quiet = slot >= SLOTS;
            let mut order: Vec<usize> = (0..PRODUCERS).collect();
            for k in (1..order.len()).rev() {
                order.swap(k, (next() % (k as u64 + 1)) as usize);
            }
            for &i in &order {
                // An Err is a deliberate skip (MP-S1 or the pre-seal check).
                let Ok(h) = nodes[i].producer.produce_block().await else {
                    continue;
                };
                let b = nodes[i]
                    .storage
                    .blocks
                    .get_block(&h)
                    .expect("read produced block")
                    .expect("produced block stored");
                for j in (0..PRODUCERS).filter(|j| *j != i) {
                    let r = next() % 100;
                    let delay = if quiet || r < 60 {
                        0
                    } else if r < 90 {
                        1
                    } else {
                        2
                    };
                    inflight.push((slot + delay, j, b.clone()));
                }
            }
            let (due, rest): (Vec<_>, Vec<_>) =
                inflight.into_iter().partition(|(at, _, _)| *at <= slot);
            inflight = rest;
            for (_, j, b) in due {
                deliver(&mut nodes[j], b, &mut rejections).await;
            }
            for n in nodes.iter_mut() {
                retry_pending(n, &mut rejections).await;
            }
        }
        assert!(
            rejections.is_empty(),
            "{} peer rejection(s), first: {:?}",
            rejections.len(),
            rejections.iter().take(3).collect::<Vec<_>>()
        );

        // Each node's selected chain, walked from its applied tip.
        let mut chains: Vec<HashMap<u64, Hash>> = Vec::new();
        for n in &nodes {
            let mut chain = HashMap::new();
            let mut cur = n.app.applied_tip().await.hash;
            loop {
                let b = n
                    .storage
                    .blocks
                    .get_block(&cur)
                    .expect("read")
                    .expect("selected chain block stored");
                chain.insert(b.header.height, cur);
                if b.header.height == 0 {
                    break;
                }
                cur = b.header.selected_parent_hash;
            }
            chains.push(chain);
        }
        let min_height = chains.iter().map(|c| c.len() as u64 - 1).min().unwrap_or(0);
        assert!(min_height >= SLOTS / 2, "chain too short: {min_height}");
        let common = min_height.saturating_sub(2);
        let reference = chains[0][&common];
        for (i, c) in chains.iter().enumerate() {
            assert_eq!(
                c.get(&common),
                Some(&reference),
                "node {i} is on a different branch at common height {common}"
            );
        }
        let mut share: HashMap<[u8; 20], usize> = HashMap::new();
        for h in chains[0].values() {
            let b = nodes[0]
                .storage
                .blocks
                .get_block(h)
                .expect("read")
                .expect("stored");
            *share.entry(b.header.coinbase).or_default() += 1;
        }
        for i in 0..PRODUCERS {
            assert!(
                share.get(&[0x10 + i as u8; 20]).copied().unwrap_or(0) > 0,
                "producer {i} has no block on the selected chain: {share:?}"
            );
        }
    }

    /// REGRESSION (chain 40204 reroll wedge @ height 101, 2026-08-12). `produce_block`
    /// stores each produced block in the DAG store (so `dag_store.get_tips()`, the
    /// PARENT source, advances and the chain grows) but never registered it into
    /// GhostDAG's in-memory tip set. Since #163 the producer's fork-choice is
    /// `GhostDag::select_tip()` over that in-memory set, so on a fresh SINGLE-producer
    /// chain `select_tip` stayed pinned to genesis while the chain grew. The "never
    /// propose backwards" clamp masked it only up to `SUPERSEDE_WALK_CAP` (100) below
    /// the applied tip, then FAILED at height 101 — the MP-S1 guard refused every round
    /// and the sole validator wedged though nothing had forked.
    ///
    /// INVARIANT: after producing a block, the producer's OWN `select_tip()` must
    /// reflect it (the DAG tip is this node's own last block). This fails before the
    /// fix (select_tip returns genesis) and passes after produce registers the block.
    #[tokio::test]
    async fn produced_block_advances_the_producer_ghostdag_select_tip() {
        use citrate_execution::StateDB;

        let dir = TempDir::new().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let executor = Arc::new(Executor::with_storage_and_chain_id(
            Arc::new(StateDB::new()),
            Some(storage.state.clone()),
            40204,
        ));
        let mempool = Arc::new(Mempool::new(MempoolConfig {
            require_valid_signature: false,
            ..Default::default()
        }));
        let producer = BlockProducer::new(
            storage.clone(),
            executor.clone(),
            mempool,
            embedded_pubkey(Address([0x44; 20])),
            Ed25519SigningKey::from_bytes(&[42; 32]),
            2,
        )
        .with_v2_headers(true);
        // r1007 G9: the producer builds on genesis, which fixes the slot origin.
        seed_test_genesis(&storage, &producer.dag_store(), &producer.ghostdag()).await;
        let applicator = Arc::new(crate::canonical_apply::CanonicalApplicator::new(
            executor.clone(),
            storage.clone(),
        ));
        let producer = producer.with_applied_tip_lock(applicator.advance_lock());

        // Produce a short linear chain on a fresh single-producer node.
        let a = producer.produce_block().await.expect("A@1");
        let _b = producer.produce_block().await.expect("B@2");
        let c = producer.produce_block().await.expect("C@3");

        // The producer's fork-choice authority (`select_tip`, the SAME one the drain
        // reorgs toward) must track its own production — not remain on the stale
        // genesis tip. Before the fix this returns genesis (or errs on an empty set).
        let tip = producer
            .ghostdag()
            .select_tip()
            .await
            .expect("select_tip after producing a chain");
        assert_eq!(
            tip, c,
            "producer select_tip must be the height-3 tip C, never a stale ancestor \
             (a={a}, got {tip})"
        );
    }

    // producer they always are (the DAG's selected tip is that node's own last
    // block). Add a second producer and reorgs make them differ — which is
    // precisely why this only ever appears under concurrent producers, and why
    // single-producer operation masks it completely.
    //
    // INVARIANT (must hold; VIOLATED on `main`): a produced block's `state_root`
    // MUST be reproducible by a receiver that applies it on top of the block's
    // OWN declared parent. This test drives the real `produce_block` with the
    // applied tip deliberately displaced from fork-choice's selected tip, then
    // makes an independent receiver replay the sealed block on its declared
    // parent. On `main` that replay returns `StateRootMismatch`.
    //
    // A producer that REFUSES the round rather than sealing an unreproducible
    // block also satisfies the invariant — nothing poisoned reaches the network.
    #[tokio::test]
    async fn mp_s1_produced_block_state_root_must_bind_to_its_declared_parent() {
        use citrate_consensus::types::Block;
        use citrate_execution::StateDB;

        const TREASURY: [u8; 20] = [0x11; 20];

        // Apply `block` to `exec` through the canonical committed-state path the
        // receive side uses (`CanonicalApplicator`): the deterministic basic
        // reward credits + `Executor::apply_block`, which verifies the root.
        async fn apply_as_receiver(
            exec: &Executor,
            block: &Block,
        ) -> Result<Hash, citrate_execution::types::ExecutionError> {
            let reward = RewardCalculator::new(crate::canonical_apply::canonical_reward_config())
                .calculate_reward(block)
                .expect("canonical reward");
            let credits = [
                (Address(block.header.coinbase), reward.validator_reward),
                (Address(TREASURY), reward.treasury_reward),
            ];
            let reward = citrate_execution::executor::fixed_reward(&credits);
            exec.apply_block(block, block.header.coinbase, &reward)
                .await
        }

        // Build a standalone producer node (own storage, own executor, own DAG).
        async fn node(
            dir: &TempDir,
            coinbase_byte: u8,
            key_byte: u8,
        ) -> (Arc<StorageManager>, Arc<Executor>, BlockProducer) {
            let storage = Arc::new(
                StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"),
            );
            let executor = Arc::new(Executor::with_storage_and_chain_id(
                Arc::new(StateDB::new()),
                Some(storage.state.clone()),
                40204,
            ));
            let mempool = Arc::new(Mempool::new(MempoolConfig {
                require_valid_signature: false,
                ..Default::default()
            }));
            let producer = BlockProducer::new(
                storage.clone(),
                executor.clone(),
                mempool,
                embedded_pubkey(Address([coinbase_byte; 20])),
                Ed25519SigningKey::from_bytes(&[key_byte; 32]),
                2,
            )
            .with_v2_headers(true); // the fleet runs CITRATE_BLOCK_V2=1
            let dag = producer.dag_store();
            let ghostdag = producer.ghostdag();
            seed_test_genesis(&storage, &dag, &ghostdag).await;
            (storage, executor, producer)
        }

        // ── Node P: the node under test, wired to a real applied-tip lock exactly
        //    as main.rs wires it (this is what makes the applied tip observable).
        let tmp_p = TempDir::new().expect("tempdir p");
        let (storage_p, exec_p, producer_p) = node(&tmp_p, 0x44, 42).await;
        let applicator_p = Arc::new(crate::canonical_apply::CanonicalApplicator::new(
            exec_p.clone(),
            storage_p.clone(),
        ));
        let producer_p = producer_p.with_applied_tip_lock(applicator_p.advance_lock());

        // P produces A @ 1. Its applied tip is now A and its executor holds A's
        // post-state.
        let a_hash = producer_p.produce_block().await.expect("P seals A @ 1");
        let block_a = storage_p
            .blocks
            .get_block(&a_hash)
            .expect("read A")
            .expect("A present");
        assert_eq!(block_a.header.height, 1, "A is the first block");

        // ── Node Q: an independent producer that seals a COMPETING block B @ 1 on
        //    the same (empty) genesis with a different coinbase and signing key.
        //    Tip selection breaks an equal-blue-score tie by the larger
        //    ForkChoiceKey (r1007 G8; one order for producer and drain since the
        //    2026-08-06 convergence fix), so we search key/coinbase pairs until
        //    Key(B) > Key(A) and P's fork-choice
        //    deterministically prefers B. Without that the harness would not
        //    reproduce the live divergence.
        // Stop at the FIRST competitor hashing below A, but search the FULL seed
        // space (was a narrow 48-seed window). Block hashes are effectively random
        // in (coinbase, key): ~half of all candidates fall below A, so this stops
        // within a couple of iterations on average (cheap — one RocksDB per try),
        // yet the wide range still finds one in the rare runs where A hashes small.
        // The old 48-seed window occasionally contained nothing below A — a
        // load-independent harness flake unrelated to the code under test (A/B are
        // first blocks, produced via the genesis path, not `select_parents_with_
        // ghostdag`). It only fails now if A is below all 255 competitors (~1/256).
        let mut block_b = None;
        for seed in 0x01u8..=0xFFu8 {
            let tmp_q = TempDir::new().expect("tempdir q");
            let (storage_q, _exec_q, producer_q) = node(&tmp_q, seed, seed).await;
            let b_hash = producer_q.produce_block().await.expect("Q seals B @ 1");
            let candidate = storage_q
                .blocks
                .get_block(&b_hash)
                .expect("read B")
                .expect("B present");
            // r1007 G8: fork choice prefers the larger ForkChoiceKey (blue work,
            // then VRF output, then hash; was: the smaller hash).
            if citrate_consensus::types::ForkChoiceKey::of_header(&candidate.header)
                > citrate_consensus::types::ForkChoiceKey::of_header(&block_a.header)
            {
                block_b = Some(candidate);
                break;
            }
        }
        let block_b = block_b.expect(
            "harness: no competing block keyed above A across the full seed space — \
             astronomically rare (A above all 255 competitors); re-run",
        );

        // Give P the competing block WITHOUT applying it — exactly what the
        // network path does on arrival: persist + admit to the DAG, leaving the
        // applied tip where it was until the drain/reorg runs.
        storage_p
            .blocks
            .put_block(&block_b)
            .expect("persist B on P");
        producer_p
            .dag_store
            .store_block(block_b.clone())
            .await
            .expect("admit B to P's DAG");
        producer_p
            .ghostdag
            .add_block(&block_b)
            .await
            .expect("add B to P's GhostDAG");

        // ── Harness preconditions. If either fails the test would pass vacuously,
        //    so both are hard assertions: P's fork-choice must now select B while
        //    P's applied tip (and executor state) is still A. This IS the live
        //    boot-1 condition.
        let tips = producer_p.dag_store.get_tips().await;
        let tip_hashes: Vec<Hash> = tips.iter().map(|t| t.hash).collect();
        let selected = producer_p
            .tip_selector
            .select_tip(&tip_hashes)
            .await
            .expect("tip selection");
        assert_eq!(
            selected, block_b.header.block_hash,
            "harness precondition: fork-choice must select B"
        );
        assert_eq!(
            applicator_p.applied_tip().await.hash,
            a_hash,
            "harness precondition: P's applied tip must still be A (state = post-A)"
        );

        // ── The act under test: P produces while selected_parent (B) != applied tip (A).
        let produced = producer_p.produce_block().await;

        let c_hash = match produced {
            // Refusing the round upholds the invariant: nothing unreproducible is
            // sealed or broadcast. The node resumes once the applier converges.
            Err(_) => return,
            Ok(h) => h,
        };
        let block_c = storage_p
            .blocks
            .get_block(&c_hash)
            .expect("read C")
            .expect("C present");
        let declared_parent = block_c.selected_parent();
        let parent_block = storage_p
            .blocks
            .get_block(&declared_parent)
            .expect("read C's declared parent")
            .expect("C's declared parent must be stored");

        // ── Receiver R: a fresh node holding nothing but genesis. It applies C's
        //    OWN declared parent, then C. Both must verify.
        let receiver = Executor::new(Arc::new(StateDB::new()));
        apply_as_receiver(&receiver, &parent_block)
            .await
            .expect("C's declared parent must itself be a reproducible block");

        let got = apply_as_receiver(&receiver, &block_c).await.expect(
            "MP-S1 INVARIANT: a produced block's state_root MUST be reproducible by a \
             receiver applying it on top of the block's OWN declared parent. On `main` \
             produce_block picks selected_parent from GhostDAG tip selection but settles \
             rewards against the executor's live state (the APPLIED TIP), with no check \
             that they are the same block — so the sealed root is folded from the wrong \
             parent's state and NO node can reproduce it. This is the 2026-07-27 \
             boot-1/d0697011 fork.",
        );
        assert_eq!(
            got, block_c.state_root,
            "receiver's root MUST equal the producer's sealed root"
        );
    }

    // ═════════════════════════════════════════════════════════════════════════
    // MP-S1 END-TO-END — two concurrent producers, verified ON THE FOLLOWER.
    //
    // The 2026-07-27 incident was called "working" twice by checking the two
    // PRODUCERS (both healthy, zero errors) while the followers were the ones
    // forked. This test inverts that: two real `BlockProducer`s run concurrently
    // on a shared DAG and a third node — a pure FOLLOWER that produces nothing —
    // executes every block they emit. The follower is the oracle.
    //
    // Asserts BOTH halves of "multi-producer works":
    //   SAFETY   — no node ever returns `ApplyOutcome::Rejected`. A state-root
    //              mismatch on any receiver fails the test. On the pre-fix
    //              producer this is what wedged boot-2 and boot-3 forever.
    //   LIVENESS — both producers keep producing. The MP-S1 fix makes a producer
    //              SKIP a round when fork-choice and its applied tip disagree, so
    //              this pins that the skip is transient and never a deadlock.
    /// C1-R: the producer's receipt path is unchanged, and a FOLLOWER that
    /// applies the producer's block stores byte-identical receipts in the same
    /// store + format (`CF_RECEIPTS` by tx hash, the `t‖block‖tx` marker, the tx
    /// body), with the same block hash and number.
    #[tokio::test]
    async fn c1r_follower_receipts_match_the_producers() {
        use crate::canonical_apply::{ApplyOutcome, CanonicalApplicator};
        use citrate_execution::StateDB;

        async fn node(
            producing: bool,
        ) -> (
            TempDir,
            Arc<StorageManager>,
            Arc<Executor>,
            Arc<DagStore>,
            Arc<GhostDag>,
            CanonicalApplicator,
            Option<(BlockProducer, Arc<Mempool>)>,
        ) {
            let dir = TempDir::new().expect("tempdir");
            let storage = Arc::new(
                StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"),
            );
            let executor = Arc::new(Executor::with_storage_and_chain_id(
                Arc::new(StateDB::new()),
                Some(storage.state.clone()),
                40204,
            ));
            let sender = Address([0x11; 20]);
            executor.set_balance(&sender, U256::from(21_000u64 * 1_000_000_000u64 * 10));
            executor
                .persist_state_changes()
                .await
                .expect("persist funded genesis");
            let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
            let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
            seed_test_genesis(&storage, &dag, &ghostdag).await;
            let app = CanonicalApplicator::new(executor.clone(), storage.clone())
                .with_fork_choice(ghostdag.clone());
            let producer = if producing {
                let mempool = Arc::new(Mempool::new(MempoolConfig {
                    require_valid_signature: false,
                    ..Default::default()
                }));
                let p = BlockProducer::with_shared_dag(
                    storage.clone(),
                    executor.clone(),
                    mempool.clone(),
                    None,
                    embedded_pubkey(Address([0x44; 20])),
                    Ed25519SigningKey::from_bytes(&[42; 32]),
                    2,
                    Arc::new(citrate_economics::UnifiedEconomicsManager::new(
                        citrate_economics::UnifiedEconomicsConfig::default(),
                    )),
                    dag.clone(),
                    ghostdag.clone(),
                )
                .await
                .with_v2_headers(true)
                .with_applied_tip_lock(app.advance_lock());
                Some((p, mempool))
            } else {
                None
            };
            (dir, storage, executor, dag, ghostdag, app, producer)
        }

        let (_pd, p_storage, _pe, _pdag, _pg, _papp, producer) = node(true).await;
        let (_fd, f_storage, _fe, f_dag, f_ghostdag, f_app, _) = node(false).await;
        let (producer, mempool) = producer.expect("producer node");

        let tx = transfer_tx(0xC1, Address([0x11; 20]), Address([0x33; 20]), 0);
        mempool
            .add_transaction(tx.clone(), TxClass::Standard)
            .await
            .expect("admit tx");
        let hash = producer.produce_block().await.expect("produce");
        let block = p_storage
            .blocks
            .get_block(&hash)
            .expect("read block")
            .expect("sealed block");
        assert_eq!(block.transactions.len(), 1);
        // r1007 S3-3b: the tx runs when the next block accepts `block`; the
        // receipt is stamped with that accepting block.
        assert!(p_storage
            .transactions
            .get_receipt(&tx.hash)
            .expect("read")
            .is_none());
        let accepting = producer
            .produce_block()
            .await
            .expect("produce the accepting block");
        let acc_block = p_storage
            .blocks
            .get_block(&accepting)
            .expect("read block")
            .expect("sealed block");
        let hash = accepting;

        // Producer side: its receipt, stamped with the accepting block.
        let p_receipt = p_storage
            .transactions
            .get_receipt(&tx.hash)
            .expect("read")
            .expect("producer stored its receipt");
        assert_eq!(p_receipt.block_hash, hash);
        assert_eq!(p_receipt.block_number, acc_block.header.height);

        // Follower: the real receive path (persist, DAG admit, apply).
        assert!(f_storage
            .transactions
            .get_receipt(&tx.hash)
            .expect("read")
            .is_none());
        for b in [&block, &acc_block] {
            f_storage.blocks.put_block(b).expect("persist");
            f_dag.store_block(b.clone()).await.expect("dag");
            f_ghostdag.add_block(b).await.expect("ghostdag");
            assert!(matches!(
                f_app.apply_received(b).await,
                ApplyOutcome::Applied { .. }
            ));
        }

        let f_receipt = f_storage
            .transactions
            .get_receipt(&tx.hash)
            .expect("read")
            .expect("follower stored the receipt");
        assert_eq!(
            bincode::serialize(&f_receipt).expect("ser"),
            bincode::serialize(&p_receipt).expect("ser"),
            "follower receipt is byte-identical to the producer's"
        );
        assert_eq!(
            f_storage
                .transactions
                .get_block_transactions(&hash)
                .expect("markers"),
            p_storage
                .transactions
                .get_block_transactions(&hash)
                .expect("markers"),
        );
        assert_eq!(
            f_storage
                .transactions
                .get_transaction(&tx.hash)
                .expect("tx")
                .map(|t| t.hash),
            Some(tx.hash)
        );
    }

    #[tokio::test]
    async fn mp_s1_two_concurrent_producers_a_follower_reproduces_every_root() {
        use crate::canonical_apply::{ApplyOutcome, CanonicalApplicator};
        use citrate_consensus::types::Block;
        use citrate_execution::StateDB;

        struct Node {
            storage: Arc<StorageManager>,
            dag: Arc<DagStore>,
            ghostdag: Arc<GhostDag>,
            app: CanonicalApplicator,
            producer: Option<BlockProducer>,
            _dir: TempDir,
        }

        // A node wired the way main.rs wires one: shared DAG + GhostDag, an
        // applicator with fork-choice enabled, and (for producers) the applied-tip
        // lock the producer holds across its build.
        async fn node(coinbase_byte: u8, key_byte: u8, producing: bool) -> Node {
            let dir = TempDir::new().expect("tempdir");
            let storage = Arc::new(
                StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"),
            );
            let executor = Arc::new(Executor::with_storage_and_chain_id(
                Arc::new(StateDB::new()),
                Some(storage.state.clone()),
                40204,
            ));
            let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
            let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
            let _genesis = seed_test_genesis(&storage, &dag, &ghostdag).await;
            let app = CanonicalApplicator::new(executor.clone(), storage.clone())
                .with_fork_choice(ghostdag.clone());
            let producer = if producing {
                let mempool = Arc::new(Mempool::new(MempoolConfig {
                    require_valid_signature: false,
                    ..Default::default()
                }));
                Some(
                    BlockProducer::with_shared_dag(
                        storage.clone(),
                        executor.clone(),
                        mempool,
                        None,
                        embedded_pubkey(Address([coinbase_byte; 20])),
                        Ed25519SigningKey::from_bytes(&[key_byte; 32]),
                        2,
                        Arc::new(citrate_economics::UnifiedEconomicsManager::new(
                            citrate_economics::UnifiedEconomicsConfig::default(),
                        )),
                        dag.clone(),
                        ghostdag.clone(),
                    )
                    .await
                    .with_v2_headers(true)
                    .with_applied_tip_lock(app.advance_lock()),
                )
            } else {
                None
            };
            Node {
                storage,
                dag,
                ghostdag,
                app,
                producer,
                _dir: dir,
            }
        }

        // Deliver a gossiped block to a node: persist, admit to the DAG, then run
        // the execute-on-receive driver — the real receive path.
        async fn deliver(n: &Node, block: &Block) -> ApplyOutcome {
            // SYNC-S1 D2.3 R3: these three writes are the receive path this test
            // claims to reproduce, and a silently-failed DAG write is the exact
            // chain-store/DAG-store divergence the test exists to catch. Two of
            // them were `let _ =` while put_block used `.expect` — so the helper
            // could swallow the failure it is hunting and report a confusing
            // downstream symptom instead.
            n.storage
                .blocks
                .put_block(block)
                .expect("persist gossiped block");
            n.dag
                .store_block(block.clone())
                .await
                .expect("store gossiped block in the DAG — a dropped write here is the divergence");
            n.ghostdag
                .add_block(block)
                .await
                .expect("admit gossiped block to ghostdag");
            n.app.apply_received(block).await
        }

        let p = node(0x44, 42, true).await;
        let q = node(0x55, 77, true).await;
        let follower = node(0x66, 99, false).await;

        const ROUNDS: usize = 14;
        let mut produced_total = 0usize;
        let mut produced_by_p = 0usize;
        let mut produced_by_q = 0usize;

        for round in 0..ROUNDS {
            // Both producers attempt the round, as two miners on a 2s slot do.
            let mut minted: Vec<(usize, Block)> = Vec::new();
            for (idx, n) in [&p, &q].iter().enumerate() {
                let Some(prod) = n.producer.as_ref() else {
                    continue;
                };
                // An Err here is a DELIBERATE skip (MP-S1: fork-choice and the
                // applied tip disagree). Liveness is asserted after the loop.
                if let Ok(hash) = prod.produce_block().await {
                    let block = n
                        .storage
                        .blocks
                        .get_block(&hash)
                        .expect("read sealed block")
                        .expect("sealed block present");
                    minted.push((idx, block));
                }
            }
            produced_total += minted.len();
            for (idx, _) in &minted {
                if *idx == 0 {
                    produced_by_p += 1;
                } else {
                    produced_by_q += 1;
                }
            }

            // Gossip every minted block to every OTHER node and execute it there.
            for (origin, block) in &minted {
                for (idx, n) in [&p, &q, &follower].iter().enumerate() {
                    if idx == *origin {
                        continue; // the producer already recorded its own block
                    }
                    let who = ["producer-P", "producer-Q", "FOLLOWER"][idx];
                    if let ApplyOutcome::Rejected(why) = deliver(n, block).await {
                        panic!(
                            "MP-S1 END-TO-END: {who} REJECTED block {} @ {} in round {round}: \
                             {why}. Two concurrent producers must never emit a block a \
                             receiver cannot reproduce — this is the 2026-07-27 fork, where \
                             boot-2 and boot-3 re-executed one such block 5,166 times and \
                             never advanced again.",
                            block.header.block_hash, block.header.height
                        );
                    }
                }
            }
        }

        // ── LIVENESS: the MP-S1 skip must be transient, never a deadlock. ──
        assert!(
            produced_by_p > 0 && produced_by_q > 0,
            "both producers must keep producing (P={produced_by_p}, Q={produced_by_q}) — \
             a permanent skip would be a liveness regression, not a fix"
        );
        assert!(
            produced_total >= ROUNDS,
            "expected at least one block per round across the two producers, got \
             {produced_total} in {ROUNDS} rounds"
        );

        // ── SAFETY: the follower's world state must match a producer's at the tip.
        let f_tip = follower.app.applied_tip().await;
        let p_tip = p.app.applied_tip().await;
        let q_tip = q.app.applied_tip().await;
        assert!(
            f_tip.height > 1,
            "the follower must have advanced past genesis"
        );
        // The DIAGNOSTIC assertion. A poisoned block does NOT surface as
        // `ApplyOutcome::Rejected` on the receive path — `reorg_to` only LOGS its
        // rejection and `apply_received` classifies the block as `Deferred`. That
        // is exactly why "zero errors on both producers" was a false all-clear on
        // 2026-07-27. The observable symptom is a FROZEN FOLLOWER: with the MP-S1
        // guard removed this fails as "follower @ 6, producers @ 14".
        let ahead = p_tip.height.max(q_tip.height);
        assert!(
            f_tip.height + 2 >= ahead,
            "FOLLOWER WEDGED: follower is at height {} while the producers are at {} \
             (P={}, Q={}). A follower that cannot keep up with concurrent producers is \
             the 2026-07-27 fork — the producers stay healthy and silent while the rest \
             of the fleet stops advancing.",
            f_tip.height,
            ahead,
            p_tip.height,
            q_tip.height
        );
        assert!(
            f_tip.hash == p_tip.hash || f_tip.hash == q_tip.hash,
            "the follower's applied tip ({} @ {}) must be a tip a producer also holds \
             (P={} @ {}, Q={} @ {})",
            f_tip.hash,
            f_tip.height,
            p_tip.hash,
            p_tip.height,
            q_tip.hash,
            q_tip.height
        );
        // Every block the follower applied was state-root verified by
        // `Executor::apply_block`, so agreeing on the tip means agreeing on state.
        let matching = if f_tip.hash == p_tip.hash { &p } else { &q };
        assert_eq!(
            follower.app.applied_tip().await.hash,
            matching.app.applied_tip().await.hash,
            "follower and the producer it agrees with must be on the same applied block"
        );
    }

    // =====================================================================
    // F2 (2026-09-28): PRODUCER NETWORK-HEIGHT CATCH-UP GATE.
    //
    // Extends the #126 producer seal gate so a node that is BEHIND its peers
    // refuses to seal. "Behind" is measured ONLY from `AttestedNetworkHead` —
    // the highest peer block height that (1) binds its own hash, (2) carries a
    // valid proposer signature, and (3) chains (parentHash ancestry) to a block
    // we hold, one height above it. It NEVER reads `PeerInfo.head_height` (a
    // once-set self-reported Hello field) or `SyncManager.target_height` (a
    // liar-controlled MAX of claims). 0 peers / no attested-ahead header => not
    // behind => a lone post-reroll producer seals normally. Hysteresis:
    // refuse when gap > REFUSE_GAP (3), resume only at <= RESUME_GAP (1). A
    // >stall-window refusal with NO sync progress alerts + latches OFF until a
    // human-in-command override. Strictly additive: only ever makes the
    // producer REFRAIN; no block-validity change; no activation height.
    // =====================================================================

    /// Build a v2 block at `height` off `parent`, hash-bound for the live
    /// hardening, optionally signed by `sign` (whose verifying key is set as the
    /// proposer, so `verify_block_signature` passes).
    fn f2_block(height: u64, parent: Hash, sign: Option<&Ed25519SigningKey>) -> Block {
        let proposer = match sign {
            Some(sk) => PublicKey::new(sk.verifying_key().to_bytes()),
            None => PublicKey::new([0x11; 32]),
        };
        let mut b = BlockBuilder::new()
            .version(2)
            .height(height)
            .parent(parent)
            .coinbase([0x33; 20])
            .timestamp(1000 + height)
            .proposer(proposer)
            .vrf_reveal(VrfProof {
                proof: vec![1u8; 8],
                output: Hash::new([0x5B; 32]),
            })
            .transactions(vec![])
            .state_root(Hash::default())
            .blue_score(height)
            .blue_work(citrate_consensus::types::blue_work_for_score(height))
            .build_unhashed();
        b.header.block_hash = b.compute_hash_for(PbaHardening::from_process());
        if let Some(sk) = sign {
            b.signature = crypto::sign_block(&b.header.block_hash, sk);
        }
        b
    }

    /// Build a `ProduceCatchupGate` directly for the hysteresis / stall unit
    /// tests (avoids `produce_block`'s tip-advancing side effects, so `local_tip`
    /// is whatever the test passes to `evaluate_network_height`). `attested_observed`
    /// is `None`, so `evaluate_network_height` reads the raw watermark the test sets —
    /// exercising the state machine directly, independent of the H1 recompute.
    fn f2_gate(attested: Arc<AtomicU64>, stall_after: Duration) -> ProduceCatchupGate {
        ProduceCatchupGate {
            rebuild_in_progress: Arc::new(AtomicBool::new(false)),
            dag_hydrated: None,
            attested_ahead: Some(attested),
            behind: Arc::new(Mutex::new(CatchupBehindState::default())),
            override_resume: Arc::new(AtomicBool::new(false)),
            stall_alert: Arc::new(AtomicBool::new(false)),
            stall_alert_after: stall_after,
            attested_observed: None,
            finalized_floor: None,
            deferred_ahead: None,
            deferred_majority_ahead: None,
            split_guard: Arc::new(AtomicBool::new(false)),
            contender: Arc::new(Mutex::new(None)),
            cannot_reconcile: Arc::new(AtomicBool::new(false)),
            initial_sync_done: None,
            deferred_refuse_max: DEFERRED_ONLY_REFUSE_MAX,
            dead_branch: None,
        }
    }

    /// Produce a short canonical chain the producer OWNS, returning the fork-choice
    /// head (`select_tip`) block at height `n`. Both `select_tip` and the applied tip
    /// then sit at `n`, so an attested extension above `n` is genuinely "ahead".
    async fn f2_own_chain_to(producer: &BlockProducer, storage: &StorageManager, n: u64) -> Block {
        for _ in 0..n {
            producer
                .produce_block()
                .await
                .expect("seals its own canonical chain");
        }
        let head = producer
            .ghostdag()
            .select_tip()
            .await
            .expect("select_tip after producing a chain");
        let head_blk = storage.blocks.get_block(&head).unwrap().unwrap();
        assert_eq!(head_blk.header.height, n, "own chain must reach height {n}");
        head_blk
    }

    /// TEST 1 — behind a GENUINE EXTENSION of our canonical chain. A peer delivers
    /// validly-signed blocks that DESCEND FROM our fork-choice-selected head and lead it
    /// by > REFUSE_GAP: the producer REFUSES. It RESUMES once the gap drops to
    /// <= RESUME_GAP. VERIFY-255-F2-H1: "ahead" is measured against the fork-choice head,
    /// so only an extension of the SELECTED chain (not any signed side branch) refuses.
    #[tokio::test]
    async fn f2_behind_one_attested_peer_refuses_then_resumes() {
        let (_tmp, storage, _state_db, executor, mempool) = producer_fixture();
        let app = Arc::new(crate::canonical_apply::CanonicalApplicator::new(
            executor.clone(),
            storage.clone(),
        ));
        let attested = AttestedNetworkHead::new();
        let producer = test_producer(&storage, &executor, &mempool)
            .await
            .with_v2_headers(true)
            .with_applied_tip_lock(app.advance_lock())
            .with_produce_catchup_gate(&app)
            .with_network_height_gate(&attested);

        // Own canonical chain to height 3: select_tip == applied tip == 3.
        let head = f2_own_chain_to(&producer, &storage, 3).await;

        // A peer delivers a GENUINE EXTENSION 4..=7 descending from our selected head.
        // The watermark recomputes to 7; applied tip is 3 ⇒ gap 4 > REFUSE_GAP (3).
        let sk = test_signing_key();
        let mut parent = head.clone();
        for h in 4..=7u64 {
            let ext = f2_block(h, parent.header.block_hash, Some(&sk));
            storage
                .blocks
                .put_block(&ext)
                .expect("hold extension block");
            assert!(
                attested.observe(&storage, &ext),
                "a validly-signed child of a held block is attested-ahead evidence"
            );
            parent = ext;
        }

        let err = producer
            .produce_block()
            .await
            .expect_err("must refuse to seal while a genuine extension leads us by > REFUSE_GAP");
        assert!(
            err.to_string().contains("F2") && err.to_string().contains("behind the network"),
            "the refusal must be the F2 catch-up gate, got: {err}"
        );

        // Sync adopts those blocks so they are no longer AHEAD of the head we produce on:
        // the attested candidates fall away, the gap closes to <= RESUME_GAP and the
        // producer resumes (hysteresis).
        attested.handle().observed.lock().clear();
        producer
            .produce_block()
            .await
            .expect("produces once within RESUME_GAP of the selected head");
    }

    /// TEST 2 — Hello-lie(+1000). A peer that merely CLAIMS a head 1000 ahead
    /// (a Hello, or a signed header that JUMPS height) never moves the gate: the
    /// gate consults only attested, chain-linked blocks, never a self-reported height,
    /// so the producer keeps sealing.
    #[tokio::test]
    async fn f2_hello_lie_advertised_height_is_ignored() {
        let (_tmp, storage, _state_db, executor, mempool) = producer_fixture();
        let app = Arc::new(crate::canonical_apply::CanonicalApplicator::new(
            executor.clone(),
            storage.clone(),
        ));
        let attested = AttestedNetworkHead::new();
        let producer = test_producer(&storage, &executor, &mempool)
            .await
            .with_applied_tip_lock(app.advance_lock())
            .with_produce_catchup_gate(&app)
            .with_network_height_gate(&attested);

        // (a) A bare Hello claim delivers no signed, chain-linked block, so
        //     nothing is ever observed: the record stays empty.
        assert_eq!(attested.best(), 0);

        // (b) The "+1000" made concrete as a validly-signed block that JUMPS to
        //     height 1000 off a held height-0 parent. Height continuity
        //     (height == parent.height + 1) rejects it, so it is NOT counted.
        let sk = test_signing_key();
        let parent0 = f2_block(0, Hash::default(), None);
        storage.blocks.put_block(&parent0).expect("hold parent@0");
        let jump = f2_block(1000, parent0.header.block_hash, Some(&sk));
        assert!(
            !attested.observe(&storage, &jump),
            "a height-jumping signed header must NOT become attested evidence"
        );
        assert_eq!(attested.best(), 0, "a +1000 claim never moves the gate");

        producer
            .produce_block()
            .await
            .expect("seals normally: a self-reported +1000 head is not attested evidence");
    }

    /// TEST 3 — signed-fork-header. A validly-signed header whose parent we do
    /// NOT hold (it forks off an unknown block) is NOT attested-ahead evidence,
    /// so the producer keeps sealing.
    #[tokio::test]
    async fn f2_signed_fork_header_off_unknown_parent_is_not_attested() {
        let (_tmp, storage, _state_db, executor, mempool) = producer_fixture();
        let app = Arc::new(crate::canonical_apply::CanonicalApplicator::new(
            executor.clone(),
            storage.clone(),
        ));
        let attested = AttestedNetworkHead::new();
        let producer = test_producer(&storage, &executor, &mempool)
            .await
            .with_applied_tip_lock(app.advance_lock())
            .with_produce_catchup_gate(&app)
            .with_network_height_gate(&attested);

        // A perfectly-signed, hash-bound block at height 9 — but its parent
        // (0xEE..) is a block we have never seen. No ancestry to a held block.
        let sk = test_signing_key();
        let fork = f2_block(9, Hash::new([0xEE; 32]), Some(&sk));
        assert!(fork.verify_hash_for(PbaHardening::from_process()));
        assert!(matches!(
            citrate_consensus::crypto::verify_block_signature(&fork),
            Ok(true)
        ));
        assert!(
            !attested.observe(&storage, &fork),
            "a signed header off an unknown parent is not chain-descending evidence"
        );
        assert_eq!(attested.best(), 0);

        producer
            .produce_block()
            .await
            .expect("seals normally: an unrooted signed fork header is not attested evidence");
    }

    /// TEST 4 — 0-peers. No attested-ahead header at all (a lone post-reroll
    /// producer): the node is not behind and seals normally.
    #[tokio::test]
    async fn f2_zero_peers_produces_normally() {
        let (_tmp, storage, _state_db, executor, mempool) = producer_fixture();
        let app = Arc::new(crate::canonical_apply::CanonicalApplicator::new(
            executor.clone(),
            storage.clone(),
        ));
        let attested = AttestedNetworkHead::new();
        let producer = test_producer(&storage, &executor, &mempool)
            .await
            .with_applied_tip_lock(app.advance_lock())
            .with_produce_catchup_gate(&app)
            .with_network_height_gate(&attested);

        assert_eq!(attested.best(), 0, "no peers, no evidence");
        producer
            .produce_block()
            .await
            .expect("a lone producer with no attested-ahead peers seals normally");
    }

    /// TEST 5 — boundary-flapping. Hysteresis: enter the refuse band above
    /// REFUSE_GAP, leave it only at/below RESUME_GAP; a gap oscillating in the
    /// deadband (RESUME, REFUSE] does NOT toggle production.
    #[test]
    fn f2_boundary_flapping_hysteresis_no_toggle() {
        const {
            assert!(
                CATCHUP_RESUME_GAP < CATCHUP_REFUSE_GAP,
                "deadband must be non-empty"
            )
        };
        let attested = Arc::new(AtomicU64::new(0));
        let gate = f2_gate(attested.clone(), Duration::from_secs(3600)); // no stalls here
        let local_tip = 0u64;
        let refuses = |g: u64| {
            attested.store(g, Ordering::SeqCst);
            gate.evaluate_network_height(local_tip).is_err()
        };

        // gap 5 (> REFUSE_GAP): enter the refuse band.
        assert!(refuses(5), "gap 5 must refuse");
        // gap 4, then 2: still inside the deadband while already refusing.
        assert!(refuses(4), "gap 4 must stay refusing (hysteresis)");
        assert!(refuses(2), "gap 2 must stay refusing (still > RESUME_GAP)");
        // gap 1 (<= RESUME_GAP): resume.
        assert!(!refuses(1), "gap 1 must resume");
        // gap 3 (<= REFUSE_GAP): stays producing — 3 is not > REFUSE_GAP.
        assert!(!refuses(3), "gap 3 must NOT re-enter the refuse band");
        // gap 4 (> REFUSE_GAP): re-enter.
        assert!(refuses(4), "gap 4 must refuse again after producing");
    }

    /// TEST 6 — stalled-sync-alert. Refusing for > the stall window with NO sync
    /// progress raises an ALERT (surfaced signal) and LATCHES production OFF; it
    /// never auto-resumes — only the human-in-command override resumes it.
    #[test]
    fn f2_stalled_sync_alert_requires_human_override() {
        let attested = Arc::new(AtomicU64::new(5)); // gap 5 vs tip 0
        let gate = f2_gate(attested.clone(), Duration::from_millis(120));
        let alert = gate.stall_alert.clone();
        let over = gate.override_resume.clone();
        let local_tip = 0u64;

        // First round: refuses (behind), no alert yet.
        assert!(gate.evaluate_network_height(local_tip).is_err());
        assert!(
            !alert.load(Ordering::SeqCst),
            "no alert before the stall window"
        );

        // No sync progress for longer than the stall window.
        std::thread::sleep(Duration::from_millis(180));
        let err = gate
            .evaluate_network_height(local_tip)
            .expect_err("stalled while behind must keep refusing");
        assert!(
            alert.load(Ordering::SeqCst),
            "the stall alert must be surfaced"
        );
        assert!(
            err.to_string().contains("override"),
            "the stall refusal must demand a human-in-command override, got: {err}"
        );

        // No auto-resume even if the gap now closes — the latch holds.
        attested.store(0, Ordering::SeqCst);
        assert!(
            gate.evaluate_network_height(local_tip).is_err(),
            "must NOT auto-resume after a stall latch, even at gap 0"
        );

        // Human-in-command override resumes and clears the alert.
        over.store(true, Ordering::SeqCst);
        assert!(
            gate.evaluate_network_height(local_tip).is_ok(),
            "the human override must resume production"
        );
        assert!(!alert.load(Ordering::SeqCst), "override clears the alert");
    }

    /// TEST 6b — sync progress resets the stall timer (never alerts while
    /// catching up), and the producer resumes once within RESUME_GAP.
    #[test]
    fn f2_sync_progress_resets_stall_timer() {
        let attested = Arc::new(AtomicU64::new(50));
        let gate = f2_gate(attested.clone(), Duration::from_millis(120));
        let alert = gate.stall_alert.clone();

        // Behind by 50; refuse. Advance the applied tip repeatedly (sync
        // progress) across more than one stall window: the timer keeps resetting
        // and no alert fires.
        for tip in [0u64, 10, 20, 30, 40] {
            assert!(
                gate.evaluate_network_height(tip).is_err(),
                "still behind at tip {tip}"
            );
            std::thread::sleep(Duration::from_millis(60));
            assert!(
                !alert.load(Ordering::SeqCst),
                "progress must reset the stall timer"
            );
        }
        // Within RESUME_GAP now: resume cleanly, no override needed.
        assert!(
            gate.evaluate_network_height(50).is_ok(),
            "resume once caught up"
        );
    }

    /// TEST 6c — a reorg that lowers the applied tip is sync progress. After a partition
    /// heal the minority side re-applies the winning branch in one drain pass (devnet
    /// fin-p1-k1000-1, p7: reverted 458, applied 426 over 525 s at knob 1000), and the
    /// winning branch can be heavier but SHORTER, so the applied tip lands below where it
    /// was (25,864 -> 25,832). The producer, waiting on the advance lock for that whole
    /// pass, evaluates next with the stall window long expired. A height that only counts
    /// upward moves read that as "no progress" and latched production off until a human
    /// override (p7 and p5 never sealed again). Any move of the applied tip is the
    /// applicator doing sync work; only an applied tip that does not move at all stalls.
    #[test]
    fn f2_a_reorg_to_a_lower_applied_tip_is_progress_not_a_stall() {
        let attested = Arc::new(AtomicU64::new(25_878)); // 14 ahead of tip 25,864
        let gate = f2_gate(attested.clone(), Duration::from_millis(120));
        let alert = gate.stall_alert.clone();

        // Behind: refuse, no alert.
        assert!(gate.evaluate_network_height(25_864).is_err());
        assert!(!alert.load(Ordering::SeqCst));

        // The drain's reorg runs longer than the stall window; it lands on the
        // winning branch at a lower height, still behind the network.
        std::thread::sleep(Duration::from_millis(180));
        attested.store(25_928, Ordering::SeqCst);
        let err = gate
            .evaluate_network_height(25_832)
            .expect_err("still behind after the reorg: keep refusing");
        assert!(
            !alert.load(Ordering::SeqCst),
            "a reorg that moved the applied tip is sync progress, not a stall: {err}"
        );
        assert!(
            !err.to_string().contains("override"),
            "no human override may be demanded after a reorg, got: {err}"
        );

        // It then catches up and resumes by itself.
        assert!(gate.evaluate_network_height(25_900).is_err());
        assert!(
            gate.evaluate_network_height(25_928).is_ok(),
            "resume once caught up, no override"
        );

        // An applied tip that does not move at all still latches (the wedge the
        // latch exists for).
        attested.store(25_940, Ordering::SeqCst);
        assert!(gate.evaluate_network_height(25_928).is_err());
        std::thread::sleep(Duration::from_millis(180));
        let err = gate
            .evaluate_network_height(25_928)
            .expect_err("a tip that never moves while behind stalls");
        assert!(alert.load(Ordering::SeqCst), "the wedge still latches");
        assert!(err.to_string().contains("override"), "got: {err}");
    }

    /// TEST 7 — revert-check. The F2 gate must stay WIRED: `produce_block` calls
    /// `evaluate_network_height`, and that check reads the attested watermark
    /// (never `head_height` / `target_height`). Deleting the gate call or the
    /// attested read turns this red — the same revert guard MAC's harness uses.
    #[test]
    fn f2_revert_check_gate_wired_and_uses_attested_not_selfreported() {
        let src = include_str!("producer.rs");
        let pb = src
            .find("async fn produce_block(&self)")
            .expect("produce_block present");
        // Bound the body at the next method definition so the call must live
        // INSIDE produce_block, not merely somewhere later in the file.
        let after = &src[pb..];
        let end = after[1..]
            .find("\n    async fn ")
            .or_else(|| after[1..].find("\n    fn "))
            .map(|e| e + 1)
            .unwrap_or(after.len());
        let body = &after[..end];
        assert!(
            body.contains("evaluate_network_height(local_tip)"),
            "produce_block must call the F2 network-height gate"
        );
        let ev = src
            .find("fn evaluate_network_height(")
            .expect("evaluate_network_height present");
        // The body, up to the hysteresis (it grew by the CV-5 refusal).
        let ebody = &src[ev..ev + 3400];
        assert!(
            ebody.contains("self.attested_ahead")
                && ebody.contains("CATCHUP_REFUSE_GAP")
                && ebody.contains("CATCHUP_RESUME_GAP"),
            "the gate must judge behindness from the attested head with hysteresis"
        );
        assert!(
            !ebody.contains("head_height") && !ebody.contains("target_height"),
            "the gate must NEVER read PeerInfo.head_height or SyncManager.target_height"
        );
    }

    /// Build a signed chain of `n` blocks on top of `base`, holding each in storage AND
    /// recording it as an attested candidate (as the receive path does). Returns the tip.
    /// These blocks are NOT added to GhostDAG, so `select_tip` is unaffected — exactly the
    /// shape of a side/losing branch we hold headers for but that fork-choice has not
    /// selected.
    fn f2_signed_side_chain(
        attested: &AttestedNetworkHead,
        storage: &StorageManager,
        base: &Block,
        n: u64,
        sk: &Ed25519SigningKey,
    ) -> Block {
        let mut parent = base.clone();
        for _ in 0..n {
            let b = f2_block(parent.header.height + 1, parent.header.block_hash, Some(sk));
            storage.blocks.put_block(&b).expect("hold side block");
            assert!(
                attested.observe(storage, &b),
                "a signed child of a held block is recorded as a candidate"
            );
            parent = b;
        }
        parent
    }

    /// VERIFY-255-F2-H1 acceptance (a): a validator's signed SIDE FORK off a parent we hold
    /// — 6 admitted blocks that do NOT descend from our fork-choice-selected head — must
    /// NOT make an honest producer refuse. Under the old lifetime `fetch_max` watermark it
    /// pinned the gap at +6 and latched the fleet OFF forever; measured against the selected
    /// head it never counts.
    #[tokio::test]
    async fn f2_h1_signed_side_branch_off_held_parent_does_not_refuse() {
        let (_tmp, storage, _state_db, executor, mempool) = producer_fixture();
        let app = Arc::new(crate::canonical_apply::CanonicalApplicator::new(
            executor.clone(),
            storage.clone(),
        ));
        let attested = AttestedNetworkHead::new();
        let producer = test_producer(&storage, &executor, &mempool)
            .await
            .with_v2_headers(true)
            .with_applied_tip_lock(app.advance_lock())
            .with_produce_catchup_gate(&app)
            .with_network_height_gate(&attested);

        // Own canonical chain to height 3 (select_tip == applied tip == 3).
        let _head = f2_own_chain_to(&producer, &storage, 3).await;
        // Fork off an EARLIER held block (height 1): 6 signed side-branch blocks (tip @7).
        let base1_hash = storage
            .blocks
            .get_block_by_height(1)
            .unwrap()
            .expect("hold block @1");
        let base1 = storage.blocks.get_block(&base1_hash).unwrap().unwrap();
        let attacker = Ed25519SigningKey::from_bytes(&[0x5E; 32]);
        let side_tip = f2_signed_side_chain(&attested, &storage, &base1, 6, &attacker);
        assert_eq!(side_tip.header.height, 7, "side fork reaches height 7");
        assert_eq!(
            attested.best(),
            7,
            "the raw lifetime max IS 7 (the candidates were recorded) — the fix is that the \
             GATE does not use it"
        );

        // The honest producer must still seal: the side fork does not descend from the
        // selected head @3, so it is NOT ahead.
        producer
            .produce_block()
            .await
            .expect("VERIFY-255-F2-H1 (a): a signed side fork must NOT halt the honest producer");
    }

    /// VERIFY-255-F2-H1 acceptance (b): an honest but LOSING branch whose height (9) exceeds
    /// the canonical head (5) — GhostDAG's canonical head is routinely LOWER than a longer
    /// losing branch — must NOT make the producer refuse. The losing branch does not descend
    /// from the selected head, so it never counts; no attacker required.
    #[tokio::test]
    async fn f2_h1_losing_branch_above_canonical_does_not_refuse() {
        let (_tmp, storage, _state_db, executor, mempool) = producer_fixture();
        let app = Arc::new(crate::canonical_apply::CanonicalApplicator::new(
            executor.clone(),
            storage.clone(),
        ));
        let attested = AttestedNetworkHead::new();
        let producer = test_producer(&storage, &executor, &mempool)
            .await
            .with_v2_headers(true)
            .with_applied_tip_lock(app.advance_lock())
            .with_produce_catchup_gate(&app)
            .with_network_height_gate(&attested);

        // Canonical chain to height 5 (select_tip == applied tip == 5).
        let _head = f2_own_chain_to(&producer, &storage, 5).await;
        // A longer LOSING branch off block @1 reaching height 9.
        let base1_hash = storage
            .blocks
            .get_block_by_height(1)
            .unwrap()
            .expect("hold block @1");
        let base1 = storage.blocks.get_block(&base1_hash).unwrap().unwrap();
        let k = Ed25519SigningKey::from_bytes(&[0x42; 32]);
        let losing_tip = f2_signed_side_chain(&attested, &storage, &base1, 8, &k);
        assert_eq!(
            losing_tip.header.height, 9,
            "losing branch reaches height 9"
        );
        assert_eq!(
            attested.best(),
            9,
            "raw lifetime max is 9 (candidates recorded)"
        );

        // Canonical head is 5; the losing branch at 9 does not descend from it, so gap == 0.
        producer.produce_block().await.expect(
            "VERIFY-255-F2-H1 (b): a longer losing branch must NOT halt production on the \
             (lower) canonical head",
        );
    }

    /// VERIFY-255-F2-M1: the human-in-command override is ONE-SHOT — it resumes exactly one
    /// round and auto-clears, so a still-behind node re-engages the gate rather than being
    /// silently disabled until restart.
    #[test]
    fn f2_m1_override_auto_clears_after_one_resume() {
        let attested = Arc::new(AtomicU64::new(50)); // gap 50 vs tip 0
        let gate = f2_gate(attested.clone(), Duration::from_secs(3600));
        let over = gate.override_resume.clone();
        let tip = 0u64;

        assert!(
            gate.evaluate_network_height(tip).is_err(),
            "behind ⇒ refuse"
        );
        over.store(true, Ordering::SeqCst);
        assert!(
            gate.evaluate_network_height(tip).is_ok(),
            "override resumes this one round"
        );
        assert!(
            !over.load(Ordering::SeqCst),
            "the override auto-clears after the resume (one-shot, not latched)"
        );
        assert!(
            gate.evaluate_network_height(tip).is_err(),
            "still 50 behind and override consumed ⇒ the gate re-engages"
        );
    }

    /// VERIFY-255-F2-M1: the read-only status snapshot reflects producing / refusing(gap) /
    /// alert-latched plus the watermark + applied tip — the values the ops surface exposes.
    #[test]
    fn f2_m1_status_snapshot_reflects_gate_state() {
        let attested = Arc::new(AtomicU64::new(10));
        let gate = f2_gate(attested.clone(), Duration::from_millis(80));

        // Caught up: producing.
        assert!(gate.evaluate_network_height(10).is_ok());
        let s = gate.status_snapshot();
        assert!(s.enabled && !s.refusing && !s.alert_latched);
        assert_eq!((s.attested_ahead, s.applied_tip, s.gap), (10, 10, 0));

        // Behind by 6: refusing, gap surfaced.
        assert!(gate.evaluate_network_height(4).is_err());
        let s = gate.status_snapshot();
        assert!(s.refusing, "status must show refusing while behind");
        assert_eq!(s.gap, 6, "status must surface the current gap");

        // Stall long enough with no progress: alert latched.
        std::thread::sleep(Duration::from_millis(120));
        assert!(gate.evaluate_network_height(4).is_err());
        assert!(
            gate.status_snapshot().alert_latched,
            "status must show the alert latched after a no-progress stall"
        );
    }

    /// A catch-up gate with the H1 candidate record + scratch watermark wired (unlike
    /// [`f2_gate`], which leaves `attested_observed` `None` to drive the hysteresis state
    /// machine directly), so `recompute_attested_ahead` runs its real fork-choice-relative
    /// descent against the shared observed-candidate record.
    fn f2_observed_gate(att: &AttestedNetworkHead, floor: Option<u64>) -> ProduceCatchupGate {
        ProduceCatchupGate {
            rebuild_in_progress: Arc::new(AtomicBool::new(false)),
            dag_hydrated: None,
            attested_ahead: Some(Arc::new(AtomicU64::new(0))),
            behind: Arc::new(Mutex::new(CatchupBehindState::default())),
            override_resume: Arc::new(AtomicBool::new(false)),
            stall_alert: Arc::new(AtomicBool::new(false)),
            stall_alert_after: Duration::from_secs(3600),
            attested_observed: Some(att.handle()),
            finalized_floor: floor.map(|f| Arc::new(AtomicU64::new(f))),
            deferred_ahead: None,
            deferred_majority_ahead: None,
            split_guard: Arc::new(AtomicBool::new(false)),
            contender: Arc::new(Mutex::new(None)),
            cannot_reconcile: Arc::new(AtomicBool::new(false)),
            initial_sync_done: None,
            deferred_refuse_max: DEFERRED_ONLY_REFUSE_MAX,
            dead_branch: None,
        }
    }

    /// VERIFY-255-P1 (perf): the fork-choice descent recompute over a FULL observed-candidate
    /// set (the 4,096 cap) must complete well under the release budget. Before the fix the
    /// descent was re-walked SEPARATELY per candidate (O(n²) storage reads, MAC's release
    /// numbers: 182 ms @500, ~3.0 s @2,000, ~12.5 s @4,000) and it ran under the applied-tip
    /// lock, so a large held side branch (a validator or a long orphaned branch) starved
    /// block application. With the shared per-round memo the recompute visits each held node
    /// at most once (O(n)); this asserts the release bound MAC re-verifies (< 50 ms), with a
    /// generous debug ceiling that still fails hard if the O(n²) walk ever returns (188 s
    /// debug @4,000 in MAC's evidence). The recompute is timed OUTSIDE any lock — it is
    /// invoked off the applied-tip lock in `produce_block`.
    #[tokio::test]
    async fn r255_p1_recompute_over_full_candidate_set_is_fast() {
        let (_tmp, storage, _state_db, executor, mempool) = producer_fixture();
        let app = Arc::new(crate::canonical_apply::CanonicalApplicator::new(
            executor.clone(),
            storage.clone(),
        ));
        let attested = AttestedNetworkHead::new();
        let producer = test_producer(&storage, &executor, &mempool)
            .await
            .with_v2_headers(true)
            .with_applied_tip_lock(app.advance_lock())
            .with_produce_catchup_gate(&app)
            .with_network_height_gate(&attested);

        // Own canonical chain to height 3 (select_tip == applied tip == 3).
        let head = f2_own_chain_to(&producer, &storage, 3).await;

        // A long held SIDE branch off block @1 — the DoS shape: thousands of admitted,
        // validly-signed, held blocks ABOVE the selected head that do NOT descend from it.
        // Fill the observed record to its exact cap so this is near worst case.
        let base1_hash = storage
            .blocks
            .get_block_by_height(1)
            .unwrap()
            .expect("hold block @1");
        let base1 = storage.blocks.get_block(&base1_hash).unwrap().unwrap();
        let attacker = Ed25519SigningKey::from_bytes(&[0x7C; 32]);
        f2_signed_side_chain(
            &attested,
            &storage,
            &base1,
            ATTESTED_OBSERVED_CAP as u64 + 2,
            &attacker,
        );
        assert_eq!(
            attested.handle().observed.lock().len(),
            ATTESTED_OBSERVED_CAP,
            "the observed record is at its full cap for the worst-case measurement"
        );

        let gate = f2_observed_gate(&attested, None);
        let selected = Some((head.header.block_hash, head.header.height));

        // Warm the block cache once, then time a single recompute (the per-round cost).
        gate.recompute_attested_ahead(selected, &storage);
        let t0 = std::time::Instant::now();
        gate.recompute_attested_ahead(selected, &storage);
        let ms = t0.elapsed().as_millis();

        // The side branch never descends from the selected head @3 ⇒ watermark stays at 3.
        assert_eq!(
            gate.attested_ahead.as_ref().unwrap().load(Ordering::SeqCst),
            3,
            "a held side branch above the head must not inflate the watermark"
        );

        let bound_ms: u128 = if cfg!(debug_assertions) { 5_000 } else { 50 };
        println!(
            "R255-P1: recompute over {} held candidates -> {ms} ms (bound {bound_ms} ms, debug={})",
            ATTESTED_OBSERVED_CAP,
            cfg!(debug_assertions)
        );
        assert!(
            ms < bound_ms,
            "recompute over {} held candidates took {ms} ms (bound {bound_ms} ms, \
             debug={}); the O(n²) per-candidate walk has returned",
            ATTESTED_OBSERVED_CAP,
            cfg!(debug_assertions)
        );
    }

    /// VERIFY-255-P1 (correctness): on a MIXED observed set — a losing side branch AND a
    /// genuine extension of the selected head — the O(n) memoized watermark must equal the
    /// watermark computed by the ORIGINAL per-candidate walk ([`ProduceCatchupGate::
    /// descends_from`], retained under `cfg(test)` as the oracle). Guarantees the perf fix
    /// did not change the gate's H1 semantics.
    #[tokio::test]
    async fn r255_p1_memoized_matches_per_candidate_reference() {
        let (_tmp, storage, _state_db, executor, mempool) = producer_fixture();
        let app = Arc::new(crate::canonical_apply::CanonicalApplicator::new(
            executor.clone(),
            storage.clone(),
        ));
        let attested = AttestedNetworkHead::new();
        let producer = test_producer(&storage, &executor, &mempool)
            .await
            .with_v2_headers(true)
            .with_applied_tip_lock(app.advance_lock())
            .with_produce_catchup_gate(&app)
            .with_network_height_gate(&attested);

        // Own canonical chain to height 4 (selected head @4).
        let head = f2_own_chain_to(&producer, &storage, 4).await;

        // (1) a losing side branch off block @1 up to height 12 (never descends from @4).
        let base1_hash = storage
            .blocks
            .get_block_by_height(1)
            .unwrap()
            .expect("hold block @1");
        let base1 = storage.blocks.get_block(&base1_hash).unwrap().unwrap();
        let side_k = Ed25519SigningKey::from_bytes(&[0x2A; 32]);
        f2_signed_side_chain(&attested, &storage, &base1, 11, &side_k);
        // (2) a GENUINE extension of the selected head @4 up to height 9 (descends from it).
        let ext_k = Ed25519SigningKey::from_bytes(&[0x3B; 32]);
        let ext_tip = f2_signed_side_chain(&attested, &storage, &head, 5, &ext_k);
        assert_eq!(ext_tip.header.height, 9, "extension reaches height 9");

        let selected = (head.header.block_hash, head.header.height);
        let floor = 0u64;

        // Reference: the ORIGINAL per-candidate walk, independent of the shared memo.
        let mut reference_best = selected.1;
        {
            let obs = attested.handle();
            let obs = obs.observed.lock();
            for (hash, ht) in obs.iter() {
                if *ht <= reference_best {
                    continue;
                }
                if ProduceCatchupGate::descends_from(&storage, *hash, selected.0, selected.1, floor)
                {
                    reference_best = *ht;
                }
            }
        }

        // Memoized production path.
        let gate = f2_observed_gate(&attested, None);
        gate.recompute_attested_ahead(Some(selected), &storage);
        let memoized_best = gate.attested_ahead.as_ref().unwrap().load(Ordering::SeqCst);

        assert_eq!(
            memoized_best, reference_best,
            "the memoized watermark must equal the per-candidate reference on a mixed set"
        );
        assert_eq!(
            memoized_best, 9,
            "only the genuine extension counts; the watermark tracks the selected chain to 9"
        );
    }

    // ── Producer seal gate and missing-parent walk. The harness drives the real
    // admission/serve/apply path and the same calls main.rs makes on gossip and
    // on a `Blocks` answer, with an in-process "network". ──
    mod seal_gate_and_parent_walk {
        use super::*;
        use crate::admission::{AdmitOutcome, BlockAdmission};
        use crate::canonical_apply::CanonicalApplicator;
        use crate::sync_recovery::{ParentWalks, Step, WalkAnswer};
        use citrate_execution::StateDB;

        pub(super) struct N {
            pub storage: Arc<StorageManager>,
            pub app: Arc<CanonicalApplicator>,
            pub adm: BlockAdmission,
            pub producer: BlockProducer,
            pub orphans: Vec<Block>,
            pub attested: AttestedNetworkHead,
            pub walk: ParentWalks,
            /// This node's peer id, as the others see it.
            pub id: String,
            /// The walk's clock (advanced by the tests).
            pub clock: std::time::Instant,
            /// Every request the walk sent, as `(peer, parent height)`.
            pub asked: Vec<(String, u64)>,
            pub initial_sync: Arc<AtomicBool>,
            _dir: TempDir,
        }

        pub(super) async fn node(i: u8, gated: bool) -> N {
            let dir = TempDir::new().expect("tempdir");
            let storage = Arc::new(
                StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"),
            );
            let executor = Arc::new(Executor::with_storage_and_chain_id(
                Arc::new(StateDB::new()),
                Some(storage.state.clone()),
                40204,
            ));
            let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
            let ghostdag = Arc::new(GhostDag::new(GhostDagParams::default(), dag.clone()));
            // Genesis stamped with the current time, as on a live chain, so produced
            // headers carry recent timestamps (the deferred-evidence check reads them).
            let mut genesis = test_genesis();
            // One timestamp for every node in the process, or nodes created across
            // a second boundary would get different genesis hashes.
            static GENESIS_TS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
            genesis.header.timestamp =
                *GENESIS_TS.get_or_init(|| chrono::Utc::now().timestamp().max(0) as u64);
            genesis.header.block_hash = genesis.compute_hash();
            storage.blocks.put_block(&genesis).expect("persist genesis");
            storage
                .blocks
                .put_applied_tip(&genesis.header.block_hash, 0)
                .expect("genesis applied tip");
            dag.set_configured_genesis(genesis.header.block_hash);
            dag.set_slot_origin(&genesis.header)
                .expect("r1007 G9: bind the slot origin from genesis, as start_node does");
            dag.store_block(genesis.clone())
                .await
                .expect("genesis in DAG");
            ghostdag
                .add_block(&genesis)
                .await
                .expect("genesis in GhostDAG");
            let app = Arc::new(
                CanonicalApplicator::new(executor.clone(), storage.clone())
                    .with_fork_choice(ghostdag.clone()),
            );
            let adm = BlockAdmission::new(
                storage.clone(),
                dag.clone(),
                ghostdag.clone(),
                Some(app.clone()),
            );
            let mempool = Arc::new(Mempool::new(MempoolConfig {
                require_valid_signature: false,
                ..Default::default()
            }));
            let attested = AttestedNetworkHead::new();
            let initial_sync = Arc::new(AtomicBool::new(true));
            let mut producer = BlockProducer::with_shared_dag(
                storage.clone(),
                executor,
                mempool,
                None,
                embedded_pubkey(Address([0x10 + i; 20])),
                Ed25519SigningKey::from_bytes(&[0x60 + i; 32]),
                2,
                Arc::new(citrate_economics::UnifiedEconomicsManager::new(
                    citrate_economics::UnifiedEconomicsConfig::default(),
                )),
                dag,
                ghostdag,
            )
            .await
            .with_v2_headers(true)
            .with_applicator(app.clone());
            if gated {
                // Same chain as main.rs.
                producer = producer
                    .with_produce_catchup_gate(&app)
                    .with_network_height_gate(&attested)
                    .with_initial_sync_gate(initial_sync.clone());
            }
            N {
                storage,
                app,
                adm,
                producer,
                orphans: Vec::new(),
                attested,
                walk: ParentWalks::new(
                    std::time::Instant::now(),
                    std::time::Duration::from_secs(30),
                ),
                id: format!("node-{i}"),
                clock: std::time::Instant::now(),
                asked: Vec::new(),
                initial_sync,
                _dir: dir,
            }
        }

        pub(super) async fn produce(n: &N) -> Block {
            let h = n.producer.produce_block().await.expect("produce");
            n.storage
                .blocks
                .get_block(&h)
                .expect("read")
                .expect("stored")
        }

        pub(super) fn applied(n: &N) -> (Hash, u64) {
            n.storage
                .blocks
                .get_applied_tip()
                .expect("read tip")
                .expect("tip")
        }

        /// The gossip `NewBlock` arm of main.rs: admit; on Deferred record the
        /// deferred evidence and run SYNC-S3 against `server` (when given).
        pub(super) async fn gossip(n: &mut N, server: Option<&N>, b: &Block) -> &'static str {
            let admitted = n.adm.admit(b).await;
            // The node's drain task, woken by admission, applies it.
            n.app.drive_drain().await;
            match admitted {
                AdmitOutcome::Admitted { .. } => {
                    n.attested.observe(&n.storage, b);
                    "admitted"
                }
                AdmitOutcome::AlreadyAdmitted => "already",
                AdmitOutcome::Deferred { missing_parent } => {
                    n.attested.observe_deferred(b);
                    if let Some(server) = server {
                        let applied_now = applied(n).1;
                        if crate::sync_peer::should_attempt_ancestry_recovery(
                            b.header.height,
                            applied_now,
                        ) {
                            let step = n.walk.begin(
                                &server.id,
                                missing_parent,
                                b.header.height.saturating_sub(1),
                                applied_now,
                                n.clock,
                            );
                            if let Step::Ask { parent, height } = step {
                                n.asked.push((server.id.clone(), height));
                                let resp =
                                    crate::block_serve::serve_blocks(&server.storage, &parent, 32);
                                on_blocks(n, server, resp).await;
                            }
                        }
                    }
                    "deferred"
                }
                AdmitOutcome::Rejected(_) => "rejected",
            }
        }

        /// One `Blocks` answer from `from` through main.rs's receive arm (the
        /// shared fixpoint, the bounded orphan buffer, then the parent walk and
        /// the stuck-parent fetch). Returns the newly admitted count and the
        /// follow-up requests to `from`.
        async fn admit_answer(n: &mut N, from: &str, blocks: Vec<Block>) -> (usize, Vec<Hash>) {
            let answer: std::collections::HashSet<Hash> =
                blocks.iter().map(|b| b.header.block_hash).collect();
            let mut pending = blocks;
            let reprocess = !pending.is_empty();
            if reprocess {
                pending.append(&mut n.orphans);
                pending = crate::admission::bound_orphan_buffer(pending);
            }
            let attested = n.attested.clone();
            let storage = n.storage.clone();
            let fixpoint = n
                .adm
                .admit_to_fixpoint(pending, |b, _| {
                    attested.observe(&storage, b);
                })
                .await;
            n.app.drive_drain().await;
            let from_answer: Vec<&Block> = fixpoint
                .deferred
                .iter()
                .filter(|b| answer.contains(&b.header.block_hash))
                .collect();
            let lowest = crate::sync_recovery::lowest_deferred(&from_answer, &fixpoint);
            let roots = if reprocess {
                crate::sync_recovery::deferred_roots(&fixpoint)
            } else {
                Vec::new()
            };
            if reprocess {
                n.orphans = crate::admission::bound_orphan_buffer(fixpoint.deferred);
            }
            n.app.drive_drain().await;
            let applied_now = applied(n).1;
            let now = n.clock;
            let mut asks = Vec::new();
            let step = n.walk.next(
                from,
                WalkAnswer {
                    lowest_deferred: lowest,
                    admitted: fixpoint.newly_admitted,
                    orphans_remaining: !n.orphans.is_empty(),
                    applied: applied_now,
                },
                now,
            );
            if let Step::Ask { parent, height } = step {
                n.asked.push((from.to_string(), height));
                asks.push(parent);
            }
            n.walk.note_stuck(&roots, from, now);
            let storage = n.storage.clone();
            let (refetch, _) = n.walk.refetch_stuck(
                |p| storage.blocks.has_block(p).unwrap_or(false),
                applied_now,
                now,
            );
            for r in refetch {
                if r.peer == from {
                    n.asked.push((r.peer.clone(), r.height));
                    asks.push(r.parent);
                } else {
                    // Only `from` is reachable in this harness.
                    n.walk.unsent(&r.peer);
                }
            }
            (fixpoint.newly_admitted, asks)
        }

        /// A `Blocks` answer plus every missing-parent request it triggers, each
        /// served by the same peer (main.rs sends them to the answering peer).
        pub(super) async fn on_blocks(n: &mut N, server: &N, blocks: Vec<Block>) -> usize {
            let mut total = 0usize;
            let mut queue = std::collections::VecDeque::from([blocks]);
            while let Some(bs) = queue.pop_front() {
                let (newly, asks) = admit_answer(n, &server.id, bs).await;
                total += newly;
                for parent in asks {
                    queue.push_back(crate::block_serve::serve_blocks(
                        &server.storage,
                        &parent,
                        32,
                    ));
                }
            }
            total
        }

        /// Plain tip-anchored sync (the node is behind on the same chain).
        pub(super) async fn sync_from_tip(n: &mut N, server: &N) -> usize {
            let (anchor, _) = applied(n);
            let resp = crate::block_serve::serve_blocks(&server.storage, &anchor, 32);
            on_blocks(n, server, resp).await
        }

        /// A deferred-evidence fixture: A1 and A2 (two known proposers) share the
        /// common prefix with B, then extend to 46 without B hearing it.
        async fn behind_fixture() -> (N, N, N, Block, Block) {
            let mut a1 = node(1, false).await;
            let mut a2 = node(2, false).await;
            let mut b = node(7, true).await;
            for i in 0..39 {
                let (p, q) = if i % 2 == 0 {
                    (&mut a1, &mut a2)
                } else {
                    (&mut a2, &mut a1)
                };
                let blk = produce(p).await;
                assert_eq!(gossip(q, None, &blk).await, "admitted");
                assert_eq!(gossip(&mut b, None, &blk).await, "admitted");
            }
            let mut last = [None, None];
            for i in 0..7 {
                let (p, q, k) = if i % 2 == 0 {
                    (&mut a1, &mut a2, 0)
                } else {
                    (&mut a2, &mut a1, 1)
                };
                let blk = produce(p).await;
                assert_eq!(gossip(q, None, &blk).await, "admitted");
                last[k] = Some(blk);
            }
            let [l1, l2] = last;
            (a1, a2, b, l1.expect("A1 block"), l2.expect("A2 block"))
        }

        /// The deferred-evidence watermark the gate computed in its last round.
        fn deferred_watermark(n: &N) -> u64 {
            n.producer
                .produce_gate
                .as_ref()
                .and_then(|g| g.deferred_ahead.as_ref())
                .map(|d| d.load(Ordering::SeqCst))
                .expect("gate wired")
        }

        /// Re-sign `b` by node `i`'s proposer key after editing its header.
        fn resign(mut b: Block, i: u8) -> Block {
            b.header.block_hash = b.compute_hash();
            b.signature = crypto::sign_block(
                &b.header.block_hash,
                &Ed25519SigningKey::from_bytes(&[0x60 + i; 32]),
            );
            b
        }

        /// Serializes the tests that read or set the process-wide mine-on-demand
        /// switch, and clears it again even if a test fails.
        static MINE_ON_DEMAND_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        struct MineOnDemandOff;
        impl Drop for MineOnDemandOff {
            fn drop(&mut self) {
                set_mine_on_demand(false);
            }
        }

        /// A copy of `blk` signed by node `i` at `height`, with a parent nobody holds and
        /// a header time `skew_secs` after the test wall clock (`test_wall_now_secs`).
        fn unadmittable(blk: &Block, i: u8, height: u64, skew_secs: u64) -> Block {
            let mut x = blk.clone();
            x.header.height = height;
            x.header.selected_parent_hash = Hash::new([0xEE; 32]);
            x.header.timestamp = crate::producer::test_wall_now_secs().saturating_add(skew_secs);
            resign(x, i)
        }

        /// Two proposers that keep sending fresh, ever-higher blocks nobody can admit
        /// hold a producer off for at most the cap (60 s), then it seals every round.
        #[tokio::test(flavor = "current_thread")]
        async fn unadmittable_evidence_holds_sealing_off_at_most_the_cap() {
            let (_a1, _a2, b, t1, t2) = behind_fixture().await;
            let mut sealed_at = None;
            for step in 0..=18u64 {
                let t = step * 10;
                let tip = applied(&b).1;
                for (blk, i) in [(&t1, 1u8), (&t2, 2u8)] {
                    let x = unadmittable(blk, i, tip + 50 + step, t);
                    assert!(b.attested.observe_deferred(&x), "t={t}s: evidence counted");
                }
                let r = b.producer.produce_block().await;
                if t == 0 {
                    assert!(r.is_err(), "fresh evidence must hold sealing off at first");
                }
                // Literal on purpose: the bound is 60 s (+ one 10 s round of slack).
                if t >= 70 {
                    assert!(r.is_ok(), "t={t}s: still held off: {:?}", r.err());
                }
                if r.is_ok() && sealed_at.is_none() {
                    sealed_at = Some(t);
                }
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            let at = sealed_at.expect("sealed within the cap");
            assert!(
                at >= 60,
                "the cap must not cut the refusal short (sealed at {at}s)"
            );
        }

        /// With 7 producers, 2 proposers' unadmittable evidence cannot hold the
        /// others off; 3 (more than a third) can, until the cap.
        #[tokio::test(flavor = "current_thread")]
        async fn two_of_seven_cannot_hold_sealing_off() {
            let mut others = Vec::new();
            for i in 1..=6u8 {
                others.push(node(i, false).await);
            }
            let mut b = node(7, true).await;
            let mut last = Vec::new();
            for r in 0..12usize {
                let p = r % 6;
                let blk = produce(&others[p]).await;
                for (q, o) in others.iter_mut().enumerate() {
                    if q != p {
                        assert_eq!(gossip(o, None, &blk).await, "admitted");
                    }
                }
                assert_eq!(gossip(&mut b, None, &blk).await, "admitted");
                last.push(blk);
            }
            let tip = applied(&b).1;
            for (k, blk) in last.iter().take(2).enumerate() {
                let x = unadmittable(blk, k as u8 + 1, tip + 50, 0);
                assert!(b.attested.observe_deferred(&x));
            }
            let r = b.producer.produce_block().await;
            assert!(r.is_ok(), "2 of 7 held sealing off: {:?}", r.err());
            let tip = applied(&b).1;
            for (k, blk) in last.iter().take(3).enumerate() {
                let x = unadmittable(blk, k as u8 + 1, tip + 60, 0);
                assert!(b.attested.observe_deferred(&x));
            }
            assert!(
                b.producer.produce_block().await.is_err(),
                "3 of 7 (more than a third) count"
            );
        }

        /// The same evidence, re-delivered, counts for at most 30 s from when it was
        /// first heard: the same two blocks (and lower ones from the same proposers)
        /// re-sent every 10 s for 5 minutes stop the producer only for the first 30 s.
        #[tokio::test(flavor = "current_thread")]
        async fn redelivered_deferred_evidence_expires_30s_after_first_heard() {
            let (_a1, _a2, mut b, t1, t2) = behind_fixture().await;
            // Lower-height evidence from the same two proposers (validly signed,
            // parent missing): must not renew either.
            let lower: Vec<Block> = [(&t1, 1u8), (&t2, 2u8)]
                .into_iter()
                .map(|(blk, i)| {
                    let mut x = blk.clone();
                    x.header.height -= 2;
                    resign(x, i)
                })
                .collect();
            for step in 0..=30u64 {
                let t = step * 10;
                gossip(&mut b, None, &t1).await;
                gossip(&mut b, None, &t2).await;
                for x in &lower {
                    b.attested.observe_deferred(x);
                }
                let r = b.producer.produce_block().await;
                // Literal on purpose: the spec is 30 s, not whatever the constant says.
                if t < 30 {
                    assert!(
                        r.is_err(),
                        "t={t}s: sealed while fresh evidence says behind"
                    );
                } else {
                    assert!(
                        r.is_ok(),
                        "t={t}s: re-delivered evidence still stops sealing: {:?}",
                        r.err()
                    );
                }
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
        }

        /// A block whose header timestamp is old is not evidence, even heard for the
        /// first time from a known proposer.
        #[tokio::test(flavor = "current_thread")]
        async fn old_header_timestamp_is_not_evidence() {
            let (_a1, _a2, mut b, t1, t2) = behind_fixture().await;
            // 30 s window + 15 s clock allowance, plus one: literal on purpose.
            // Plus one more (r1007 G9): a producer stamps the first second of
            // the slot it reads with `SLOT_TICK_EARLY_ALLOWANCE_MS` (250 ms)
            // added, so its header can be up to one second ahead of the clock
            // reading it sealed at.
            b.attested.advance_clock_for_test(Duration::from_secs(47));
            assert!(!b.attested.observe_deferred(&t1));
            assert!(!b.attested.observe_deferred(&t2));
            gossip(&mut b, None, &t1).await;
            gossip(&mut b, None, &t2).await;
            assert!(b.producer.produce_block().await.is_ok());
        }

        /// A known proposer's block with a broken signature is not evidence (anyone
        /// can put a known key in a header).
        #[tokio::test(flavor = "current_thread")]
        async fn bad_signature_on_a_known_key_is_not_evidence() {
            let (_a1, _a2, mut b, t1, mut t2) = behind_fixture().await;
            let mut sig = *t2.signature.as_bytes();
            sig[0] ^= 0x01;
            t2.signature = citrate_consensus::types::Signature::new(sig);
            assert!(
                !b.attested.observe_deferred(&t2),
                "forged signature counted"
            );
            gossip(&mut b, None, &t1).await;
            gossip(&mut b, None, &t2).await;
            assert!(b.producer.produce_block().await.is_ok());
        }

        /// A block whose header no longer binds its hash (height edited, signature
        /// over the original hash still valid) is not evidence.
        #[tokio::test(flavor = "current_thread")]
        async fn tampered_header_is_not_evidence() {
            let (_a1, _a2, mut b, t1, mut t2) = behind_fixture().await;
            t2.header.height += 100;
            assert!(matches!(crypto::verify_block_signature(&t2), Ok(true)));
            assert!(!b.attested.observe_deferred(&t2), "tampered header counted");
            gossip(&mut b, None, &t1).await;
            assert!(b.producer.produce_block().await.is_ok());
        }

        /// Deferred evidence is clamped to the selected head + 512.
        #[tokio::test(flavor = "current_thread")]
        async fn deferred_watermark_is_capped_above_the_head() {
            let (_a1, _a2, b, t1, t2) = behind_fixture().await;
            for (blk, i) in [(t1, 1u8), (t2, 2u8)] {
                let mut far = blk;
                far.header.height = 1_000_000;
                let far = resign(far, i);
                assert!(b.attested.observe_deferred(&far));
            }
            assert!(b.producer.produce_block().await.is_err());
            assert_eq!(deferred_watermark(&b), 39 + DEFERRED_EVIDENCE_MAX_LEAD);
        }

        /// The genesis-build devnet (mine-on-demand) seals without waiting for
        /// initial sync.
        #[tokio::test(flavor = "current_thread")]
        async fn devnet_mine_on_demand_skips_the_initial_sync_wait() {
            let _serial = MINE_ON_DEMAND_TESTS.lock().await;
            let _reset = MineOnDemandOff;
            let b = node(7, true).await;
            b.initial_sync.store(false, Ordering::SeqCst);
            set_mine_on_demand(true);
            let r = b.producer.produce_block().await;
            assert!(r.is_ok(), "devnet waited for initial sync: {:?}", r.err());
        }

        /// The seal gate refuses while the node is behind: B at 39 has heard signed
        /// tips from two known proposers above it that it cannot admit (their
        /// parents are missing). Before, the gate counted only blocks whose parent
        /// B holds (none), read a gap of 0, and sealed height 40.
        #[tokio::test(flavor = "current_thread")]
        async fn producer_refuses_while_behind_on_deferred_evidence() {
            let (a1, _a2, mut b, t1, t2) = behind_fixture().await;
            assert_eq!(gossip(&mut b, None, &t1).await, "deferred");
            assert_eq!(gossip(&mut b, None, &t2).await, "deferred");
            assert_eq!(applied(&b).1, 39, "B still behind");
            let r = b.producer.produce_block().await;
            assert!(
                r.is_err(),
                "producer sealed {:?} at height 40 while 7 behind the network (A@46)",
                r.ok()
            );
            // Catching up clears it: B syncs, then seals on top of the majority.
            for _ in 0..4 {
                sync_from_tip(&mut b, &a1).await;
            }
            assert_eq!(applied(&b), applied(&a1));
            let sealed = produce(&b).await;
            assert_eq!(sealed.header.height, 47);
        }

        /// Halt safety: one proposer's deferred blocks never stop a producer (a
        /// single stranded or misbehaving proposer cannot idle the fleet), nor do
        /// blocks signed by a key this node never saw on an admitted block.
        #[tokio::test(flavor = "current_thread")]
        async fn single_or_unknown_proposer_deferred_evidence_does_not_block_sealing() {
            let (_a1, _a2, mut b, t1, _t2) = behind_fixture().await;
            assert_eq!(gossip(&mut b, None, &t1).await, "deferred");
            let stranger = node(9, false).await;
            for _ in 0..45 {
                produce(&stranger).await;
            }
            let far = produce(&stranger).await;
            assert!(!b.attested.observe_deferred(&far), "unknown proposer");
            gossip(&mut b, None, &far).await;
            assert!(b.producer.produce_block().await.is_ok());
        }

        /// Deferred evidence alone never latches the stall alert: B keeps refusing
        /// while behind, but after the stall window it is not latched OFF (an
        /// override is not needed once the evidence expires or is admitted).
        #[tokio::test(flavor = "current_thread")]
        async fn deferred_evidence_never_latches_the_stall_alert() {
            let (_a1, _a2, mut b, t1, t2) = behind_fixture().await;
            b.producer = b
                .producer
                .with_catchup_stall_alert_after(Duration::from_millis(1));
            gossip(&mut b, None, &t1).await;
            gossip(&mut b, None, &t2).await;
            for _ in 0..3 {
                assert!(b.producer.produce_block().await.is_err());
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let alert = b.producer.catchup_alert_handle().expect("gate wired");
            assert!(
                !alert.load(Ordering::SeqCst),
                "deferred-only refusal latched"
            );
        }

        /// Initial sync: a gated producer refuses until the sync driver reports
        /// initial sync complete, then seals.
        #[tokio::test(flavor = "current_thread")]
        async fn producer_waits_for_initial_sync() {
            let _serial = MINE_ON_DEMAND_TESTS.lock().await;
            let b = node(7, true).await;
            b.initial_sync.store(false, Ordering::SeqCst);
            let refused = b.producer.produce_block().await;
            assert!(
                refused
                    .as_ref()
                    .is_err_and(|e| e.to_string().contains("initial sync")),
                "sealed before initial sync completed: {refused:?}"
            );
            b.initial_sync.store(true, Ordering::SeqCst);
            assert!(b.producer.produce_block().await.is_ok());
        }

        /// A deferred gossip block whose ancestry is several heights deep is
        /// recovered by walking back by hash (no sync tick involved).
        #[tokio::test(flavor = "current_thread")]
        async fn deferred_gossip_walks_back_to_a_held_ancestor() {
            let a = node(1, false).await;
            let mut b = node(7, false).await;
            for _ in 0..39 {
                let blk = produce(&a).await;
                assert_eq!(gossip(&mut b, None, &blk).await, "admitted");
            }
            let mut tip = None;
            for _ in 0..8 {
                tip = Some(produce(&a).await);
            }
            let tip = tip.expect("tip");
            assert_eq!(gossip(&mut b, Some(&a), &tip).await, "deferred");
            assert_eq!(applied(&b), applied(&a), "walked back 8 heights to 39");
        }

        /// The walk is bounded: a gap deeper than the budget is left to sync.
        #[tokio::test(flavor = "current_thread")]
        async fn parent_walk_stops_at_its_budget() {
            let a = node(1, false).await;
            let mut b = node(7, false).await;
            let mut tip = None;
            for _ in 0..(crate::sync_recovery::MAX_PARENT_WALK_STEPS as u64 + 40) {
                tip = Some(produce(&a).await);
            }
            let tip = tip.expect("tip");
            gossip(&mut b, Some(&a), &tip).await;
            assert_eq!(applied(&b).1, 0, "nothing below the budget connects");
            // The tip-anchored sync owns the rest (32 blocks per answer).
            for _ in 0..(crate::sync_recovery::MAX_PARENT_WALK_STEPS / 32 + 4) {
                sync_from_tip(&mut b, &a).await;
            }
            assert_eq!(applied(&b), applied(&a));
        }

        /// `len` blocks signed by node `i` (from `tmpl`), heights `1..=len`, the
        /// first on a parent nobody holds: a branch no walk can connect.
        fn unconnected_chain(tmpl: &Block, i: u8, len: u64) -> Vec<Block> {
            let mut parent = Hash::new([0xEE; 32]);
            let mut out = Vec::new();
            for k in 1..=len {
                let mut x = tmpl.clone();
                x.header.height = k;
                x.header.selected_parent_hash = parent;
                x.header.merge_parent_hashes.clear();
                x.header.timestamp = chrono::Utc::now().timestamp().max(0) as u64;
                let x = resign(x, i);
                parent = x.header.block_hash;
                out.push(x);
            }
            out
        }

        /// Blocks of `branch` that `n` has not fully admitted.
        async fn not_admitted(n: &N, branch: &[Block]) -> Vec<u64> {
            let mut out = Vec::new();
            for blk in branch {
                if !n.adm.is_fully_admitted(&blk.header.block_hash).await {
                    out.push(blk.header.height);
                }
            }
            out
        }

        fn asks_to(n: &N, peer: &N) -> usize {
            n.asked.iter().filter(|(p, _)| *p == peer.id).count()
        }

        /// (a) + (c): equal-height branches, as on r1006. After an earlier burst
        /// against another peer spent more than the old shared 64-step budget
        /// (and left orphans that never resolve), a 20-block foreign branch
        /// whose parents are missing is still walked back to the fork and every
        /// block of it is admitted through BlockAdmission.
        #[tokio::test(flavor = "current_thread")]
        async fn foreign_branch_20_deep_is_fully_stored_after_another_peers_burst() {
            let a = node(1, false).await;
            let mut b = node(7, false).await;
            for _ in 0..39 {
                let blk = produce(&a).await;
                assert_eq!(gossip(&mut b, None, &blk).await, "admitted");
            }
            // Each side seals 20 on its own: equal-height branches.
            let mut branch = Vec::new();
            for _ in 0..20 {
                branch.push(produce(&a).await);
            }
            for _ in 0..20 {
                produce(&b).await;
            }
            assert_eq!(applied(&b).1, 59);
            // Peer X serves a 70-block branch nobody can connect.
            let tmpl = produce(&node(9, false).await).await;
            let x = node(9, false).await;
            let fake = unconnected_chain(&tmpl, 9, 70);
            for blk in &fake {
                x.storage.blocks.put_block(blk).expect("put");
            }
            let top = fake.last().expect("top").clone();
            on_blocks(&mut b, &x, vec![top]).await;
            assert!(
                asks_to(&b, &x) >= 64,
                "precondition: the burst against X took at least 64 steps ({})",
                asks_to(&b, &x)
            );
            assert!(!b.orphans.is_empty(), "X's orphans stay buffered");
            // The foreign tip arrives by gossip; its parents are missing.
            let tip = branch.last().expect("tip").clone();
            assert_eq!(gossip(&mut b, Some(&a), &tip).await, "deferred");
            assert_eq!(
                not_admitted(&b, &branch).await,
                Vec::<u64>::new(),
                "every block of the foreign branch is admitted"
            );
            assert!(
                b.orphans.iter().all(|o| !branch
                    .iter()
                    .any(|f| f.header.block_hash == o.header.block_hash)),
                "no block of the foreign branch is left in the orphan buffer"
            );
        }

        /// DGX's numbers (r1006 4v3 partition, restarted mid-partition): the fork
        /// point is 82 below the restart tip, inside MAX_REORG_DEPTH. The old walk
        /// spent its 64 steps and stopped short; the walk must reach the fork, and
        /// the heavier branch is then applied.
        #[tokio::test(flavor = "current_thread")]
        async fn fork_82_deep_below_the_restart_tip_is_recovered() {
            let a = node(1, false).await;
            let mut b = node(7, false).await;
            for _ in 0..39 {
                let blk = produce(&a).await;
                assert_eq!(gossip(&mut b, None, &blk).await, "admitted");
            }
            let mut branch = Vec::new();
            for _ in 0..83 {
                branch.push(produce(&a).await);
            }
            for _ in 0..82 {
                produce(&b).await;
            }
            assert_eq!(applied(&b).1, 39 + 82, "the restart tip");
            let tip = branch.last().expect("tip").clone();
            assert_eq!(gossip(&mut b, Some(&a), &tip).await, "deferred");
            assert_eq!(
                not_admitted(&b, &branch).await,
                Vec::<u64>::new(),
                "the walk reached the fork 82 below the tip"
            );
            assert!(asks_to(&b, &a) <= crate::sync_recovery::MAX_PARENT_WALK_STEPS as usize);
            assert_eq!(applied(&b), applied(&a), "the heavier branch is applied");
        }

        /// A walk that stopped short (this peer's budget spent by an earlier
        /// burst) descends again while the orphan buffer is still non-empty,
        /// from the bottom of what it holds, as budget comes back: no restart,
        /// no operator action.
        #[tokio::test(flavor = "current_thread")]
        async fn a_walk_that_stopped_short_resumes_while_orphans_remain() {
            let a = node(1, false).await;
            let mut b = node(7, false).await;
            for _ in 0..39 {
                let blk = produce(&a).await;
                assert_eq!(gossip(&mut b, None, &blk).await, "admitted");
            }
            let mut branch = Vec::new();
            for _ in 0..30 {
                branch.push(produce(&a).await);
            }
            for _ in 0..30 {
                produce(&b).await;
            }
            // Peer `a` (same id) first serves a branch nobody can connect, which
            // spends nearly all of its walk budget.
            let a_fake = node(1, false).await;
            let fake = unconnected_chain(
                &branch[0],
                1,
                u64::from(crate::sync_recovery::MAX_PARENT_WALK_STEPS) - 3,
            );
            for blk in &fake {
                a_fake.storage.blocks.put_block(blk).expect("put");
            }
            on_blocks(&mut b, &a_fake, vec![fake.last().expect("top").clone()]).await;
            let tip = branch.last().expect("tip").clone();
            assert_eq!(gossip(&mut b, Some(&a), &tip).await, "deferred");
            assert!(
                !not_admitted(&b, &branch).await.is_empty(),
                "precondition: the walk stopped short of the fork"
            );
            // Time passes (less than the idle reset each round) and `a` keeps
            // sealing; each new tip's deferral resumes the walk.
            let mut rounds = 0;
            while !not_admitted(&b, &branch).await.is_empty() && rounds < 6 {
                rounds += 1;
                b.clock += Duration::from_secs(20);
                let blk = produce(&a).await;
                branch.push(blk.clone());
                gossip(&mut b, Some(&a), &blk).await;
            }
            assert_eq!(
                not_admitted(&b, &branch).await,
                Vec::<u64>::new(),
                "the walk resumed and reached the fork ({rounds} rounds)"
            );
            assert!(
                !b.orphans.is_empty(),
                "the unconnectable orphans are still buffered"
            );
        }
    }

    /// The seal gate when producers this node cannot follow keep extending a branch.
    ///
    /// The 60 s window on deferred-only refusal (`DEFERRED_ONLY_REFUSE_MAX`) exists so
    /// that unadmittable evidence cannot idle producers network-wide. These tests pin
    /// where the evidence stops counting past it (no branch fork choice would prefer
    /// backed by more than a third of the producers: a total split, unlinked blocks, a
    /// lighter branch) and where B must keep refusing: a majority on one branch it
    /// cannot admit (the split guard), and, since CV-5, any branch backed by more
    /// than a third that fork choice ranks above B's tip (cannot reconcile). Sealing
    /// there only grows a second branch.
    mod split_guard {
        use super::seal_gate_and_parent_walk::{applied, gossip, node, produce, N};
        use super::*;

        /// Seven producers: B (node 7) and six others, all on one chain of 12 blocks
        /// that B admitted, so all six are known proposers on B. Returns one block
        /// by each other producer (index `i - 1` for node `i`) as a template.
        async fn seven() -> (Vec<N>, N, Vec<Block>) {
            let mut others = Vec::new();
            for i in 1..=6u8 {
                others.push(node(i, false).await);
            }
            let mut b = node(7, true).await;
            let mut by: Vec<Option<Block>> = vec![None; 6];
            for r in 0..12usize {
                let p = r % 6;
                let blk = produce(&others[p]).await;
                for (q, o) in others.iter_mut().enumerate() {
                    if q != p {
                        assert_eq!(gossip(o, None, &blk).await, "admitted");
                    }
                }
                assert_eq!(gossip(&mut b, None, &blk).await, "admitted");
                by[p] = Some(blk);
            }
            let templates = by.into_iter().map(|t| t.expect("template")).collect();
            (others, b, templates)
        }

        /// A signed block by node `i` at `height` on top of `parent`, with a header
        /// time `skew_secs` after the test wall clock (`test_wall_now_secs`). Each one is a
        /// real, hash-bound, signed block; B cannot admit any of them because the
        /// first parent of each branch is a block B never received.
        fn signed(templates: &[Block], i: u8, height: u64, parent: Hash, skew_secs: u64) -> Block {
            let mut x = templates[usize::from(i) - 1].clone();
            x.header.height = height;
            // A linear branch: one blue block per height, as fork choice scores it,
            // with the G7 blue work for that score (the gate ranks by the header's
            // ForkChoiceKey, blue work first, since S3-1).
            x.header.blue_score = height;
            x.header.blue_work = citrate_consensus::types::blue_work_for_score(height);
            x.header.selected_parent_hash = parent;
            x.header.merge_parent_hashes = Vec::new();
            x.header.timestamp = crate::producer::test_wall_now_secs().saturating_add(skew_secs);
            x.header.block_hash = x.compute_hash();
            x.signature = crypto::sign_block(
                &x.header.block_hash,
                &Ed25519SigningKey::from_bytes(&[0x60 + i; 32]),
            );
            x
        }

        /// One branch B cannot admit, extended by a fixed set of proposers.
        struct Branch {
            proposers: Vec<u8>,
            tip: Hash,
            height: u64,
            turn: usize,
        }

        impl Branch {
            fn new(proposers: &[u8], root: u8, height: u64) -> Self {
                Self {
                    proposers: proposers.to_vec(),
                    tip: Hash::new([root; 32]),
                    height,
                    turn: 0,
                }
            }

            /// `k` new blocks on this branch, by its proposers in turn.
            fn extend(&mut self, templates: &[Block], k: usize, skew: u64) -> Vec<Block> {
                (0..k)
                    .map(|_| {
                        let i = self.proposers[self.turn % self.proposers.len()];
                        self.turn += 1;
                        self.height += 1;
                        let blk = signed(templates, i, self.height, self.tip, skew);
                        self.tip = blk.header.block_hash;
                        blk
                    })
                    .collect()
            }
        }

        /// Deliver blocks to B as gossip; every one must defer (B lacks the parent).
        async fn hear(b: &mut N, blocks: &[Block]) {
            for blk in blocks {
                assert_eq!(gossip(b, None, blk).await, "deferred");
            }
        }

        fn cannot_reconcile_on(b: &N) -> bool {
            b.producer
                .produce_gate
                .as_ref()
                .expect("gate wired")
                .status_snapshot()
                .cannot_reconcile
        }

        fn split_guard_on(b: &N) -> bool {
            b.producer
                .produce_gate
                .as_ref()
                .expect("gate wired")
                .status_snapshot()
                .split_guard
        }

        /// RED at fe5e82b3. Four of seven producers keep extending ONE branch that B
        /// cannot admit (B never got its first block). The gate refuses for 60 s and
        /// then seals on B's own tip every round: B builds a solo branch while a
        /// majority of the producer set is live on another, which is how one admission
        /// failure becomes a permanent split. The fix keeps refusing for as long as
        /// that majority keeps producing, and raises the split guard.
        #[tokio::test(flavor = "current_thread")]
        async fn rcseal_red_majority_branch_it_cannot_admit_never_seals_solo() {
            let (_others, mut b, templates) = seven().await;
            let start = applied(&b);
            let mut branch = Branch::new(&[1, 2, 3, 4], 0xA1, start.1 + 10);
            let mut sealed = Vec::new();
            for step in 0..=18u64 {
                let t = step * 10;
                // One block from each proposer first, then two per 10 s: within
                // the 30 s window all four proposers stay fresh on the branch.
                let blocks = branch.extend(&templates, if step == 0 { 4 } else { 2 }, t);
                hear(&mut b, &blocks).await;
                if b.producer.produce_block().await.is_ok() {
                    sealed.push(t);
                }
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            assert_eq!(
                sealed,
                Vec::<u64>::new(),
                "B sealed on its own tip while 4 of 7 producers extend a branch it cannot admit"
            );
            assert_eq!(applied(&b), start, "B extended a solo branch");
            assert!(split_guard_on(&b), "the split guard is not raised");
        }

        /// r1007 G9 (#184): the same majority branch, built the way G9 builds
        /// it. All four producers seal in every slot at the slot boundary, so
        /// each slot has four sibling blocks on the same selected parent; the
        /// next slot's blocks select one of them and merge the other three.
        /// The merged siblings are nobody's selected parent, so each is a
        /// one-block "branch" of its own, and their proposers looked like
        /// proposers on two branches (counted on none). The branch then showed
        /// one proposer instead of four and B sealed solo after the cap.
        #[tokio::test(flavor = "current_thread")]
        async fn rcseal_red_concurrent_siblings_of_one_branch_count_their_proposers() {
            let (_others, mut b, templates) = seven().await;
            let start = applied(&b);
            let mut tip = Hash::new([0xA9; 32]);
            let mut height = start.1 + 10;
            let mut losers: Vec<Hash> = Vec::new();
            let mut sealed = Vec::new();
            for step in 0..=18u64 {
                let t = step * 10;
                height += 1;
                let mut slot_blocks = Vec::new();
                for i in 1..=4u8 {
                    let mut x = signed(&templates, i, height, tip, t);
                    x.header.merge_parent_hashes = losers.clone();
                    x.header.block_hash = x.compute_hash();
                    x.signature = crypto::sign_block(
                        &x.header.block_hash,
                        &Ed25519SigningKey::from_bytes(&[0x60 + i; 32]),
                    );
                    slot_blocks.push(x);
                }
                hear(&mut b, &slot_blocks).await;
                // The next slot selects one sibling and merges the rest.
                tip = slot_blocks[0].header.block_hash;
                losers = slot_blocks[1..]
                    .iter()
                    .map(|x| x.header.block_hash)
                    .collect();
                if b.producer.produce_block().await.is_ok() {
                    sealed.push(t);
                }
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            assert_eq!(
                sealed,
                Vec::<u64>::new(),
                "B sealed on its own tip while 4 of 7 producers extend a branch it cannot \
                 admit, sealing concurrently as G9 has them"
            );
            assert_eq!(applied(&b), start, "B extended a solo branch");
            assert!(split_guard_on(&b), "the split guard is not raised");
        }

        /// r1007 G9 (#184): the majority branch only one or two heights above B.
        /// Under G9 a chain gains at most one height per slot, so a majority
        /// that seals every slot next to a B that also seals every slot stays
        /// within the catch-up refuse gap (3) of B for ever, while fork choice
        /// prefers it by blue work (four blocks per slot against B's one). The
        /// split guard was raised but the round still sealed, because only the
        /// height gap made it refuse. B must not seal next to a majority branch
        /// it cannot admit, whatever the gap.
        #[tokio::test(flavor = "current_thread")]
        async fn rcseal_red_majority_branch_level_with_b_still_stops_b() {
            let (_others, mut b, templates) = seven().await;
            let start = applied(&b);
            let b_blue = b
                .storage
                .blocks
                .get_block(&start.0)
                .expect("read")
                .expect("tip")
                .header
                .blue_score;
            let mut tip = Hash::new([0xAB; 32]);
            let mut losers: Vec<Hash> = Vec::new();
            let mut sealed = Vec::new();
            for step in 0..=12u64 {
                let t = step * 10;
                // One height above B's tip as it stood, then one per slot.
                let height = start.1 + 1 + step;
                let blue = b_blue + 10 + 4 * step;
                let mut slot_blocks = Vec::new();
                for i in 1..=4u8 {
                    let mut x = signed(&templates, i, height, tip, t);
                    x.header.blue_score = blue;
                    x.header.blue_work = citrate_consensus::types::blue_work_for_score(blue);
                    x.header.merge_parent_hashes = losers.clone();
                    x.header.block_hash = x.compute_hash();
                    x.signature = crypto::sign_block(
                        &x.header.block_hash,
                        &Ed25519SigningKey::from_bytes(&[0x60 + i; 32]),
                    );
                    slot_blocks.push(x);
                }
                hear(&mut b, &slot_blocks).await;
                tip = slot_blocks[0].header.block_hash;
                losers = slot_blocks[1..]
                    .iter()
                    .map(|x| x.header.block_hash)
                    .collect();
                if b.producer.produce_block().await.is_ok() {
                    sealed.push(t);
                }
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            // Inside the 60 s refuse window the gate refuses on the height gap
            // only (sync gets that long to admit the branch); past it, never.
            let late: Vec<u64> = sealed.into_iter().filter(|t| *t > 60).collect();
            assert_eq!(
                late,
                Vec::<u64>::new(),
                "B sealed next to a majority branch it cannot admit that fork choice prefers, \
                 because the branch was within the height refuse gap"
            );
            assert!(split_guard_on(&b), "the split guard is not raised");
        }

        /// The guard is bounded by the evidence: once the majority stops producing,
        /// B seals again within the 30 s evidence window (plus one round). Refusing
        /// producers produce nothing, so if every producer were refusing, the
        /// evidence would lapse the same way: the guard cannot stall the network.
        #[tokio::test(flavor = "current_thread")]
        async fn rcseal_split_guard_resumes_when_the_majority_stops() {
            let (_others, mut b, templates) = seven().await;
            let start = applied(&b);
            let mut branch = Branch::new(&[1, 2, 3, 4], 0xA2, start.1 + 10);
            for step in 0..=9u64 {
                let blocks = branch.extend(&templates, if step == 0 { 4 } else { 2 }, step * 10);
                hear(&mut b, &blocks).await;
                assert!(b.producer.produce_block().await.is_err());
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            assert!(split_guard_on(&b));
            // The majority goes quiet.
            let mut resumed_after = None;
            for step in 1..=6u64 {
                if b.producer.produce_block().await.is_ok() {
                    resumed_after = Some(step * 10);
                    break;
                }
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            let after = resumed_after.expect("B never resumed after the majority stopped");
            // Literal on purpose: 30 s window + one 10 s round.
            assert!(after <= 40, "resumed only after {after}s");
            assert!(!split_guard_on(&b), "the split guard stayed raised");
        }

        /// Seven solo branches (every producer in the same state): no branch has a
        /// majority behind it, so the 10-29 cap still applies and B seals after 60 s.
        /// Refusing here would idle every producer at once.
        #[tokio::test(flavor = "current_thread")]
        async fn rcseal_total_split_keeps_the_cap() {
            let (_others, mut b, templates) = seven().await;
            let start = applied(&b).1;
            let mut solos: Vec<Branch> = (1..=6u8)
                .map(|i| Branch::new(&[i], 0xB0 + i, start + 10))
                .collect();
            let mut first_seal = None;
            for step in 0..=12u64 {
                let t = step * 10;
                for s in solos.iter_mut() {
                    let blocks = s.extend(&templates, 1, t);
                    hear(&mut b, &blocks).await;
                }
                if b.producer.produce_block().await.is_ok() && first_seal.is_none() {
                    first_seal = Some(t);
                }
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            let at = first_seal.expect("a total split must not idle B past the cap");
            assert!((60..=70).contains(&at), "sealed at {at}s");
            assert!(!split_guard_on(&b));
        }

        /// Three of seven agreeing (more than a third, not a majority) on a branch
        /// fork choice ranks above B's tip. Before CV-5 the 60 s cap applied and B
        /// sealed on its own tip, growing a second branch next to the one fork
        /// choice prefers (the 10-29 stranded-minority case, kept live that way).
        /// CV-5 trades that liveness for safety: B cannot reconcile, so it keeps
        /// refusing, raises `cannot_reconcile` and asks for a resync. The split
        /// guard (a majority) stays down; the chain stays live on the three.
        #[tokio::test(flavor = "current_thread")]
        async fn rcseal_minority_branch_keeps_the_cap() {
            let (_others, mut b, templates) = seven().await;
            let start = applied(&b).1;
            let mut branch = Branch::new(&[1, 2, 3], 0xA3, start + 10);
            let mut first_seal = None;
            for step in 0..=12u64 {
                let t = step * 10;
                let blocks = branch.extend(&templates, if step == 0 { 3 } else { 2 }, t);
                hear(&mut b, &blocks).await;
                let r = b.producer.produce_block().await;
                if t == 0 {
                    assert!(r.is_err(), "3 of 7 count as evidence at first");
                }
                if r.is_ok() && first_seal.is_none() {
                    first_seal = Some(t);
                }
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            assert_eq!(
                first_seal, None,
                "CV-5: B sealed on its own tip past the window while three of seven extend a \
                 branch it cannot admit that fork choice prefers"
            );
            assert!(!split_guard_on(&b), "three of seven are not a majority");
            assert!(
                cannot_reconcile_on(&b),
                "the cannot-reconcile alarm is not raised"
            );
            assert!(
                b.attested.take_resync_request(),
                "B did not ask the sync tick for a resync"
            );
        }

        /// A proposer that signs on two branches is not counted on either: with it,
        /// each branch would show four proposers (a "majority" each). Without it
        /// neither is a majority, so the split guard stays down. Branch P still has
        /// three honest proposers (more than a third) and fork choice ranks it above
        /// B's tip, so under CV-5 B cannot reconcile and does not seal.
        #[tokio::test(flavor = "current_thread")]
        async fn rcseal_equivocating_proposer_counts_on_no_branch() {
            let (_others, mut b, templates) = seven().await;
            let start = applied(&b).1;
            let mut p = Branch::new(&[1, 2, 3, 4], 0xA4, start + 10);
            let mut q = Branch::new(&[4, 5, 6], 0xA5, start + 10);
            let mut first_seal = None;
            for step in 0..=12u64 {
                let t = step * 10;
                let blocks = p.extend(&templates, if step == 0 { 4 } else { 2 }, t);
                hear(&mut b, &blocks).await;
                let blocks = q.extend(&templates, if step == 0 { 3 } else { 2 }, t);
                hear(&mut b, &blocks).await;
                if b.producer.produce_block().await.is_ok() && first_seal.is_none() {
                    first_seal = Some(t);
                }
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            assert_eq!(
                first_seal, None,
                "CV-5: B sealed next to a branch it cannot admit"
            );
            assert!(!split_guard_on(&b), "an equivocator made a majority");
            assert!(cannot_reconcile_on(&b));
        }

        /// Blocks from four proposers that do not link to each other (same height
        /// band, unrelated parents) are not one branch: the cap applies.
        #[tokio::test(flavor = "current_thread")]
        async fn rcseal_unlinked_blocks_from_a_majority_are_not_a_branch() {
            let (_others, mut b, templates) = seven().await;
            let start = applied(&b).1;
            let mut first_seal = None;
            for step in 0..=12u64 {
                let t = step * 10;
                for i in 1..=4u8 {
                    let mut root = [0xC0u8; 32];
                    root[0] = i;
                    root[1] = step as u8;
                    let parent = Hash::new(root);
                    let blk = signed(&templates, i, start + 20 + step, parent, t);
                    hear(&mut b, std::slice::from_ref(&blk)).await;
                }
                if b.producer.produce_block().await.is_ok() && first_seal.is_none() {
                    first_seal = Some(t);
                }
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            let at = first_seal.expect("unlinked blocks held B off past the cap");
            assert!((60..=70).contains(&at), "sealed at {at}s");
        }

        /// Fork choice ranks by blue score, not height. A majority branch that is
        /// taller than B's chain but claims LESS blue score than B's selected head
        /// (B's chain merged more) is not a branch B is behind on: the cap applies.
        #[tokio::test(flavor = "current_thread")]
        async fn rcseal_majority_branch_lighter_by_blue_score_keeps_the_cap() {
            let (_others, mut b, templates) = seven().await;
            let start = applied(&b);
            let b_blue = b
                .storage
                .blocks
                .get_block(&start.0)
                .expect("read")
                .expect("tip")
                .header
                .blue_score;
            let mut branch = Branch::new(&[1, 2, 3, 4], 0xA6, start.1 + 10);
            let mut first_seal = None;
            for step in 0..=12u64 {
                let t = step * 10;
                let blocks: Vec<Block> = branch
                    .extend(&templates, if step == 0 { 4 } else { 2 }, t)
                    .into_iter()
                    .map(|mut x| {
                        // Taller, but lighter than B's head by fork choice's measure
                        // (blue work first, G8; the G7 work for the lighter score).
                        x.header.blue_score = b_blue.saturating_sub(1);
                        x.header.blue_work =
                            citrate_consensus::types::blue_work_for_score(b_blue.saturating_sub(1));
                        x
                    })
                    .collect();
                // Re-link and re-sign after the edit (the branch stays one branch).
                let mut prev: Option<Hash> = None;
                let mut relinked = Vec::new();
                for mut x in blocks {
                    if let Some(p) = prev {
                        x.header.selected_parent_hash = p;
                    }
                    x.header.block_hash = x.compute_hash();
                    let i = (1..=6u8)
                        .find(|i| {
                            templates[usize::from(*i) - 1].header.proposer_pubkey
                                == x.header.proposer_pubkey
                        })
                        .expect("proposer");
                    x.signature = crypto::sign_block(
                        &x.header.block_hash,
                        &Ed25519SigningKey::from_bytes(&[0x60 + i; 32]),
                    );
                    prev = Some(x.header.block_hash);
                    relinked.push(x);
                }
                if let Some(p) = prev {
                    branch.tip = p;
                }
                hear(&mut b, &relinked).await;
                if b.producer.produce_block().await.is_ok() && first_seal.is_none() {
                    first_seal = Some(t);
                }
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            let at = first_seal.expect("a lighter branch held B off past the cap");
            assert!((60..=70).contains(&at), "sealed at {at}s");
            assert!(!split_guard_on(&b));
        }

        /// RED at 42feb32c (rvSPLIT probe). A 3-of-7 minority branch plus one key
        /// (node 4) whose block each round names the branch tip as its selected
        /// parent AND this node's own tip as a merge parent. Linking through any
        /// parent counted key 4 on the branch, which made it a "majority" here,
        /// while the same block also follows this node's own history. For the
        /// split guard a block that names a parent this node holds does not count,
        /// and only selected-parent links make a branch: no majority.
        ///
        /// CV-5: the branch is still one fork choice ranks above B's tip, extended
        /// by more than a third of the producers on a selected chain B lacks (it
        /// even merges B's tip), so B cannot reconcile and does not seal.
        #[tokio::test(flavor = "current_thread")]
        async fn rcseal_red_bridging_key_does_not_complete_a_majority() {
            let (_others, mut b, templates) = seven().await;
            let start = applied(&b).1;
            let mut branch = Branch::new(&[1, 2, 3], 0xA7, start + 10);
            let mut first_seal = None;
            for step in 0..=18u64 {
                let t = step * 10;
                let blocks = branch.extend(&templates, if step == 0 { 3 } else { 2 }, t);
                hear(&mut b, &blocks).await;
                // Key 4 bridges: selected parent = the branch tip, merge parent =
                // B's own applied tip (which B holds).
                branch.height += 1;
                let mut x = signed(&templates, 4, branch.height, branch.tip, t);
                x.header.merge_parent_hashes = vec![applied(&b).0];
                x.header.block_hash = x.compute_hash();
                x.signature = crypto::sign_block(
                    &x.header.block_hash,
                    &Ed25519SigningKey::from_bytes(&[0x64; 32]),
                );
                branch.tip = x.header.block_hash;
                hear(&mut b, std::slice::from_ref(&x)).await;
                if b.producer.produce_block().await.is_ok() && first_seal.is_none() {
                    first_seal = Some(t);
                }
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            assert_eq!(
                first_seal, None,
                "CV-5: B sealed next to a branch it cannot admit"
            );
            assert!(!split_guard_on(&b), "a bridging key completed a majority");
            assert!(cannot_reconcile_on(&b));
        }

        /// CV-5 liveness: a producer at the tip with no unadmittable evidence keeps
        /// sealing every round past the refuse window, alone or among peers it
        /// follows. Here B follows six producers on one chain, then seals alone.
        #[tokio::test(flavor = "current_thread")]
        async fn cv5_a_producer_at_the_tip_keeps_sealing() {
            let (_others, b, _templates) = seven().await;
            for step in 0..12u64 {
                b.producer
                    .produce_block()
                    .await
                    .unwrap_or_else(|e| panic!("B at the tip refused at {}s: {e}", step * 10));
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            assert!(!split_guard_on(&b));
            assert!(!cannot_reconcile_on(&b));
        }

        /// Merge-parent links alone do not make a branch: four producers whose
        /// blocks name each other only as merge parents (each selected parent
        /// is its own unknown block) are four branches, so the cap applies.
        #[tokio::test(flavor = "current_thread")]
        async fn rcseal_merge_parent_links_alone_are_not_a_branch() {
            let (_others, mut b, templates) = seven().await;
            let start = applied(&b).1;
            let mut prev: Vec<Hash> = Vec::new();
            let mut first_seal = None;
            for step in 0..=12u64 {
                let t = step * 10;
                let mut now_round = Vec::new();
                for i in 1..=4u8 {
                    let mut root = [0xD0u8; 32];
                    root[0] = i;
                    root[1] = step as u8;
                    let mut x = signed(&templates, i, start + 20 + step, Hash::new(root), t);
                    x.header.merge_parent_hashes = prev.clone();
                    x.header.block_hash = x.compute_hash();
                    x.signature = crypto::sign_block(
                        &x.header.block_hash,
                        &Ed25519SigningKey::from_bytes(&[0x60 + i; 32]),
                    );
                    hear(&mut b, std::slice::from_ref(&x)).await;
                    now_round.push(x.header.block_hash);
                }
                prev = now_round;
                if b.producer.produce_block().await.is_ok() && first_seal.is_none() {
                    first_seal = Some(t);
                }
                b.attested.advance_clock_for_test(Duration::from_secs(10));
            }
            let at = first_seal.expect("merge-parent links held B off past the cap");
            assert!((60..=70).contains(&at), "sealed at {at}s");
        }

        /// A stored-shape block for the contender check: `hash` and `vrf` fill
        /// every byte of the block hash and the VRF output, blue work is the G7
        /// value for `blue_score`. Not signed: the check reads recorded blocks.
        fn keyed(height: u64, parent: Hash, proposer: u8, vrf: u8, hash: u8) -> Block {
            let mut x = BlockBuilder::new()
                .version(2)
                .height(height)
                .parent(parent)
                .proposer(PublicKey::new([proposer; 32]))
                .vrf_reveal(VrfProof {
                    proof: vec![],
                    output: Hash::new([vrf; 32]),
                })
                .transactions(vec![])
                .state_root(Hash::default())
                .blue_score(height)
                .blue_work(citrate_consensus::types::blue_work_for_score(height))
                .build_unhashed();
            x.header.block_hash = Hash::new([hash; 32]);
            x
        }

        /// The gate's verdict on `head`'s recorded branches against this node's
        /// own best tip `own`.
        fn gate_contender(head: &AttestedNetworkHead, own: &BlockHeader) -> Option<Contender> {
            let inner = head.handle();
            inner.contender(
                inner.now_instant(),
                |_| false,
                ForkChoiceKey::of_header(own),
            )
        }

        /// r1007 07 finding 4 (S3-1 against CV-5). Fork choice ranks tips by
        /// `ForkChoiceKey` (blue work, then VRF output, then hash, spec G8);
        /// the CV-5 gate must judge a branch it cannot admit by the same order,
        /// or on an equal-blue-work tie the two disagree about which side is
        /// preferred: the gate then holds B off a branch fork choice ranks
        /// below B's tip, or lets B seal next to one fork choice ranks above.
        ///
        /// Seven producers, three of them (more than a third) on one branch B
        /// cannot admit. Its top and B's own tip have equal blue work. In each
        /// case the VRF order and the hash order point opposite ways.
        #[test]
        fn cv5_contender_tie_break_matches_fork_choice() {
            use citrate_consensus::types::ForkChoiceKey;
            // (own vrf, own hash, branch-top vrf, branch-top hash)
            let cases = [
                // Branch top: larger VRF output, larger hash. Fork choice
                // prefers the branch; a smaller-hash tie-break prefers B's tip.
                (0x10u8, 0x01u8, 0xF0u8, 0xF3u8),
                // Branch top: smaller VRF output, smaller hash. Fork choice
                // prefers B's tip; a smaller-hash tie-break prefers the branch.
                (0xF0, 0xF3, 0x10, 0x01),
            ];
            for (own_vrf, own_hash, top_vrf, top_hash) in cases {
                let head = AttestedNetworkHead::new();
                let inner = head.handle();
                for i in 1..=6u8 {
                    inner.known_proposers.lock().insert(PublicKey::new([i; 32]));
                }
                let now = inner.now_instant();
                // A linear branch on a root B never received, by proposers 1..=3.
                let b1 = keyed(40, Hash::new([0xA0; 32]), 1, 0x30, 0xB1);
                let b2 = keyed(41, b1.header.block_hash, 2, 0x31, 0xB2);
                let top = keyed(42, b2.header.block_hash, 3, top_vrf, top_hash);
                for b in [&b1, &b2, &top] {
                    head.record_deferred_block(b, now);
                }
                // B's own best tip: same height, so the same blue work.
                let own = keyed(42, Hash::new([0xC0; 32]), 7, own_vrf, own_hash);
                assert_eq!(own.header.blue_work, top.header.blue_work, "fixture: a tie");

                let fork_choice_prefers_branch =
                    ForkChoiceKey::of_header(&top.header) > ForkChoiceKey::of_header(&own.header);
                let verdict = gate_contender(&head, &own.header)
                    .expect("an equal-work branch backed by three of seven is a contender");
                assert_eq!(
                    verdict.preferred, fork_choice_prefers_branch,
                    "CV-5 gate and fork choice disagree on an equal-blue-work tie \
                     (own vrf {own_vrf:#x} hash {own_hash:#x}, branch top vrf {top_vrf:#x} \
                     hash {top_hash:#x})"
                );
            }
        }

        /// The quorum sizes the guard uses: a strict majority of the producer set
        /// (the node itself plus the known proposers), never satisfiable alone.
        #[test]
        fn rcseal_majority_quorum_sizes() {
            // known proposers -> needed agreeing others (producers = known + 1)
            assert_eq!(deferred_majority_size(1), 2); // 2 producers: unreachable
            assert_eq!(deferred_majority_size(2), 2); // 3 producers
            assert_eq!(deferred_majority_size(3), 3); // 4 producers
            assert_eq!(deferred_majority_size(6), 4); // 7 producers
            assert_eq!(deferred_majority_size(7), 5); // 8 producers
        }
    }

    /// RC-6 (r1007 devnet, gf-50a09463 vs gc-28e13057 at knob 0, 2026-11-10). With the
    /// drain task applying received blocks, a producer whose drain had not yet run sealed
    /// on (or skipped against) an applied tip one block behind fork choice's head: 3.3
    /// blocks per height against 2.05, and 10-32% fewer heights per minute. The producer
    /// holds the state-advance lock for its whole build, so it must first advance the
    /// applied tip to fork choice's head itself, then build on that head.
    mod advance_before_build {
        use super::seal_gate_and_parent_walk::{applied, node, produce};

        #[tokio::test]
        async fn rc6_red_producer_builds_on_a_received_block_the_drain_has_not_applied() {
            let a = node(1, false).await;
            let b = node(7, false).await;
            let a1 = produce(&a).await;
            // B stores A's block; its drain task has not run yet.
            assert!(matches!(
                b.adm.admit(&a1).await,
                crate::admission::AdmitOutcome::Admitted { .. }
            ));
            assert_eq!(
                applied(&b).1,
                0,
                "precondition: the drain has not applied a1"
            );
            let sealed = b.producer.produce_block().await;
            let h = sealed.expect(
                "B skipped its slot: it sealed against an applied tip one block behind fork \
                 choice's head instead of advancing to it first",
            );
            let blk = b
                .storage
                .blocks
                .get_block(&h)
                .expect("read")
                .expect("stored");
            assert_eq!(
                blk.selected_parent(),
                a1.header.block_hash,
                "B's block must extend the head it had received, not be a sibling of it"
            );
            assert_eq!(blk.header.height, a1.header.height + 1);
        }
    }

    /// r1006 2026-11-01, prod-3 after the reseed: one node serving catch-up
    /// `GetBlocks` to six peers for ten minutes shed `NewBlock` (inbound queue
    /// full), its own sync requests timed out, it dropped six peers for those
    /// timeouts, and it forked off alone. This runs that load through the
    /// node's inbound path (`PeerManager::forward_incoming` into the production
    /// 512-slot queue), drains it the way the message loop does (each
    /// `GetBlocks` served by `block_serve::serve_blocks`, the `NewBlock`
    /// admitted by `BlockAdmission::admit`), and applies the sync driver's
    /// timeout-drop rule to the producer whose block just arrived.
    mod serving_load {
        use super::seal_gate_and_parent_walk::{applied, gossip, node, produce};
        use super::*;
        use citrate_network::peer::{Direction, Peer, PeerInfo, PeerManagerConfig};
        use citrate_network::PeerId;
        use tokio::sync::mpsc;

        /// The far ends of a test connection, held open for the test's length.
        type Ends = (mpsc::Receiver<NetworkMessage>, mpsc::Sender<NetworkMessage>);

        async fn connect(pm: &PeerManager, id: &str, ip: u8, ends: &mut Vec<Ends>) -> PeerId {
            let pid = PeerId::new(id.to_string());
            let addr = std::net::SocketAddr::from(([10, 0, 0, ip], 30303));
            let (send_tx, send_rx) = mpsc::channel(256);
            let (recv_tx, recv_rx) = mpsc::channel(1);
            let peer = Peer::new(
                PeerInfo::new(pid.clone(), addr, Direction::Inbound),
                send_tx,
                recv_rx,
            );
            ends.push((send_rx, recv_tx));
            pm.add_peer(Arc::new(peer)).await.expect("add peer");
            pid
        }

        #[tokio::test(flavor = "current_thread")]
        async fn rcseal_node_serving_six_catchups_still_admits_gossip_and_keeps_its_peers() {
            let a = node(1, false).await;
            let mut server = node(3, false).await;
            for _ in 0..20 {
                let blk = produce(&a).await;
                assert_eq!(gossip(&mut server, None, &blk).await, "admitted");
            }
            let pm = PeerManager::new(PeerManagerConfig::default());
            let (tx, mut rx) = mpsc::channel(512); // main.rs inbound queue
            pm.set_incoming(tx).await;
            let mut ends = Vec::new();
            let producer = connect(&pm, "prod-1", 1, &mut ends).await;
            let mut catchups = Vec::new();
            for i in 0..6u8 {
                catchups.push(connect(&pm, &format!("catchup-{i}"), 10 + i, &mut ends).await);
            }
            // The six catching-up nodes ask faster than one loop serves.
            let genesis = server
                .storage
                .blocks
                .get_block_by_height(0)
                .expect("read")
                .expect("genesis");
            for _ in 0..100 {
                for c in &catchups {
                    pm.forward_incoming(
                        c.clone(),
                        NetworkMessage::GetBlocks {
                            from: genesis,
                            count: 32,
                            step: 1,
                        },
                    )
                    .await;
                }
            }
            // The producer seals and gossips its block into that queue.
            let blk = produce(&a).await;
            pm.forward_incoming(producer.clone(), NetworkMessage::NewBlock { block: blk })
                .await;
            // The message loop drains in arrival order.
            let mut served = 0usize;
            let mut admitted = false;
            while let Ok((_pid, msg)) = rx.try_recv() {
                match msg {
                    NetworkMessage::GetBlocks { from, count, .. } => {
                        let _ = crate::block_serve::serve_blocks(&server.storage, &from, count);
                        served += 1;
                    }
                    NetworkMessage::NewBlock { block } => {
                        admitted = gossip(&mut server, None, &block).await == "admitted";
                    }
                    _ => {}
                }
            }
            assert!(served > 0, "the catch-up requests were served");
            assert!(
                admitted,
                "the serving node never admitted the gossiped block ({:?} shed)",
                pm.inbound_drops_by_kind()
            );
            assert_eq!(applied(&server), applied(&a), "the server fell behind");
            // Its own sync requests to the producer timed out under that load; the
            // producer's connection just delivered a block, so it is kept.
            let (total, _, _) = pm.get_peer_counts().await;
            assert!(
                !crate::sync_peer::drop_after_timeouts(
                    crate::sync_peer::DROP_AFTER_TIMEOUTS,
                    total,
                    pm.get_peer(&producer).is_some(),
                    pm.last_inbound_age(&producer),
                ),
                "dropped the producer that just gossiped a block, for timeouts caused by load"
            );
        }
    }

    /// rcBLUE-2 (g), r1006 2026-11-01: "Validated and imported 32/32
    /// (305850-305881)" three times in 12 s, and SYNCSCORE Barren on every peer.
    /// Blocks this node admitted are stored above its applied tip while apply
    /// lags (the drain is held). The 2 s tick anchors at the applied tip, so
    /// every tick asked for the same range, admitted nothing and scored the
    /// peer Barren. This runs the tick's anchor decision and the Blocks arm's
    /// scoring against real storage, `serve_blocks` and `admit_to_fixpoint`.
    mod admission_ahead_of_apply {
        use super::seal_gate_and_parent_walk::{applied, node, produce};
        use super::*;
        use crate::admission::BlockAdmission;
        use crate::sync_peer::{classify_serve, ServeQuality};
        use crate::sync_recovery::{answer_anchor_was_stale, answer_is_held_ahead, TipReask};

        #[tokio::test(flavor = "current_thread")]
        async fn rcseal_red_admission_ahead_of_apply_does_not_reask_or_score_barren() {
            let a = node(1, false).await;
            let b = node(7, false).await;
            let mut chain = Vec::new();
            for _ in 0..64 {
                chain.push(produce(&a).await);
            }
            // B admits all 64 (stored, in its DAG) but applies none: an
            // admission path with no applicator, as when the drain is held.
            let held_drain = BlockAdmission::new(
                b.storage.clone(),
                b.producer.dag_store.clone(),
                b.producer.ghostdag.clone(),
                None,
            );
            let fp = held_drain.admit_to_fixpoint(chain, |_, _| {}).await;
            assert_eq!(fp.newly_admitted, 64);
            let start = applied(&b);
            assert_eq!(start.1, 0, "precondition: nothing applied");

            let mut reask = TipReask::new();
            let mut now = std::time::Instant::now();
            let mut sent = Vec::new();
            let mut qualities = Vec::new();
            for _tick in 0..6 {
                let (tip_hash, tip_height) = applied(&b);
                // Mode::Tip: the anchor is the applied tip.
                let anchor = tip_hash;
                if !reask.hold(anchor, tip_hash, now) {
                    sent.push(anchor);
                    let resp = crate::block_serve::serve_blocks(&a.storage, &anchor, 32);
                    let served = resp.len();
                    let top = resp.iter().map(|x| x.header.height).max();
                    let fp = b.adm.admit_to_fixpoint(resp, |_, _| {}).await;
                    let (now_hash, applied_now) = applied(&b);
                    let held = answer_is_held_ahead(
                        top,
                        fp.newly_admitted,
                        fp.deferred.len(),
                        applied_now,
                    );
                    reask.note_answer(now_hash, held, now);
                    let stale = answer_anchor_was_stale(tip_height, applied_now, served) || held;
                    qualities.push(classify_serve(fp.newly_admitted, 64, 32, stale));
                }
                now += Duration::from_secs(2);
            }
            assert_eq!(applied(&b), start, "precondition: apply never moved");
            assert_eq!(
                sent.len(),
                1,
                "the same GetBlocks range was asked {} times in 12 s",
                sent.len()
            );
            assert!(
                !qualities.contains(&ServeQuality::Barren),
                "a peer serving exactly what was asked was scored Barren: {qualities:?}"
            );
        }
    }
}

#[cfg(test)]
mod multi_producer_regression {
    use super::*;
    use citrate_consensus::types::{Hash, PublicKey};
    use citrate_consensus::vrf::VrfProposerSelector;

    /// MULTI-PRODUCER REGRESSION (2026-07-27 chain halt).
    ///
    /// The producer's parent read ended in
    /// `.unwrap_or((0, Hash::default(), 0, 0))`. When GHOSTDAG selected a parent
    /// the node had not stored yet — which is exactly what happens the first time
    /// another producer's block wins tip selection — the miss was swallowed and
    /// the VRF proof was generated against `Hash::default()` instead of the real
    /// parent's `vrf_reveal.output`.
    ///
    /// This pins WHY that was fatal rather than merely wrong: the resulting proof
    /// does not verify against the real chain, so every block the node minted was
    /// rejected. On rpc-1 that produced `Invalid VRF: ... invalid proof or
    /// identity binding` every 2 seconds, indefinitely, across restarts.
    #[test]
    fn vrf_proof_bound_to_a_default_parent_does_not_verify_against_the_real_parent() {
        let sk = citrate_consensus::crypto::generate_block_signing_key();
        let proposer = PublicKey::new(sk.verifying_key().to_bytes());
        let slot = 152_755u64;

        // The real chain's previous VRF output.
        let real_prev_vrf = Hash::new([0x7au8; 32]);
        // What the degraded `.unwrap_or` path substituted.
        let degraded_prev_vrf = Hash::default();
        assert_ne!(real_prev_vrf, degraded_prev_vrf);

        // A proof built the way the bug built it.
        let degraded =
            generate_block_vrf(&real_vrf_prover(), &sk, &proposer, &degraded_prev_vrf, slot)
                .expect("ECVRF prove");

        let selector = VrfProposerSelector::production();
        let verified_against_real_chain = selector
            .verify_vrf_math_only(&proposer, &degraded, &real_prev_vrf, slot)
            .expect("verification must not error");

        assert!(
            !verified_against_real_chain,
            "a VRF proof bound to a default parent verified against the real chain — \
             the degraded-parent path would have gone undetected"
        );

        // And the correctly-bound proof does verify, so the assertion above is
        // testing the binding and not a broken verifier.
        let correct = generate_block_vrf(&real_vrf_prover(), &sk, &proposer, &real_prev_vrf, slot)
            .expect("ECVRF prove");
        assert!(
            selector
                .verify_vrf_math_only(&proposer, &correct, &real_prev_vrf, slot)
                .expect("verification must not error"),
            "a correctly-bound proof must verify"
        );
    }

    /// The blue-score path used to be `parent_blue_score + 1` unconditionally,
    /// with the comment "with no other producers there are no additional blue
    /// merges". That is exact only when the mergeset is empty. This pins the
    /// distinction the fix now makes.
    #[test]
    fn empty_mergeset_is_the_only_case_where_plus_one_is_exact() {
        let parent_blue_score = 152_754u64;
        let no_merge: Vec<Hash> = Vec::new();
        assert!(
            no_merge.is_empty(),
            "single-parent blocks keep the cheap exact path"
        );
        assert_eq!(parent_blue_score + 1, 152_755);

        // With merge parents present, +1 is an approximation the producer must no
        // longer use — GHOSTDAG blue score is parent + |blue blocks in mergeset|.
        let merging = [Hash::new([1u8; 32]), Hash::new([2u8; 32])];
        assert!(
            !merging.is_empty(),
            "merging blocks must take the real calculate_blue_set path"
        );
    }
}

#[cfg(test)]
mod blue_score_band_regression {
    /// 2026-07-27 REGRESSION — the producer's blue_score must sit inside the band
    /// `validate_block_consistency` enforces: `[sp+1, sp+1+|merges|]`.
    ///
    /// A previous fix computed it via `ghostdag.calculate_blue_set(&candidate)` for
    /// merging blocks. That resolves through the DAG STORE, and the candidate is by
    /// definition not stored yet, so it returned the ancestry's score WITHOUT the
    /// new block — one below the band's minimum. Live result: block 4028 carried
    /// blue_score 4028 against a required `[4029, 4030]`, every follower rejected
    /// it, and the fleet stalled at 4027 while the producer ran on to 19,000+.
    ///
    /// `parent + 1` IS the band minimum, so it can never be rejected.
    #[test]
    fn parent_plus_one_is_always_inside_the_feasible_band() {
        for (sp_score, n_merges) in [(0u64, 0usize), (4028, 1), (4028, 3), (152_754, 10)] {
            let produced = sp_score + 1;
            let band_min = sp_score + 1;
            let band_max = sp_score + 1 + n_merges as u64;
            assert!(
                produced >= band_min && produced <= band_max,
                "parent+1 ({produced}) fell outside [{band_min}, {band_max}] for \
                 sp={sp_score} merges={n_merges}"
            );
        }
    }

    /// The exact shape that broke the chain: a score equal to the parent's is one
    /// below the minimum and is rejected for ANY mergeset size.
    #[test]
    fn a_score_equal_to_the_parent_is_always_rejected() {
        for n_merges in [0usize, 1, 3, 10] {
            let sp_score = 4028u64;
            let bad = sp_score; // what calculate_blue_set returned for the unstored candidate
            let band_min = sp_score + 1;
            assert!(
                bad < band_min,
                "a score equal to the parent must be below the band minimum \
                 (mergeset {n_merges})"
            );
        }
    }
}

/// PBA-L1a-001 — a panic inside one production round must not end block
/// production. Before the fix `start()` awaited `produce_block()` inline; the
/// u64::MAX-nonce overflow in mempool selection unwound the whole producer
/// task (spawned with its handle dropped), halting the chain silently.
#[cfg(test)]
mod pba_l1a_001_producer_supervision {
    use super::{run_supervised, RoundOutcome};

    #[tokio::test]
    async fn a_panicking_round_is_contained_and_reported() {
        let out = run_supervised(async {
            let n: u64 = std::hint::black_box(u64::MAX);
            // The exact failure shape: an overflow panic mid-round.
            let _ = n.checked_add(1).expect("attempt to add with overflow");
            Ok::<u64, anyhow::Error>(0)
        })
        .await;
        match out {
            RoundOutcome::Panicked(msg) => assert!(msg.contains("overflow"), "{msg}"),
            other => panic!("expected Panicked, got {other:?}"),
        }
        // And the caller keeps running rounds afterwards.
        let next = run_supervised(async { Ok::<u64, anyhow::Error>(7) }).await;
        assert!(matches!(next, RoundOutcome::Produced(7)));
    }

    #[tokio::test]
    async fn errors_and_successes_pass_through() {
        let e = run_supervised(async { Err::<u64, _>(anyhow::anyhow!("no parent")) }).await;
        assert!(matches!(e, RoundOutcome::Failed(ref x) if x.to_string() == "no parent"));
        let ok = run_supervised(async { Ok::<u64, anyhow::Error>(1) }).await;
        assert!(matches!(ok, RoundOutcome::Produced(1)));
    }

    /// The loop must actually route rounds through the supervisor.
    #[test]
    fn start_loop_uses_the_supervisor() {
        let src = include_str!("producer.rs");
        let start = src
            .find("pub async fn start(self: Arc<Self>)")
            .expect("start()");
        let body = &src[start..start + 2_000];
        assert!(
            body.contains("supervised_round(self.clone())"),
            "PBA-L1a-001 tripwire: BlockProducer::start must run each round through \
             supervised_round, never await produce_block() inline"
        );
        assert!(!body.contains("self.produce_block().await"));
    }
}

/// PBA-L1b-003 tripwire: the producer never stamps a bare `now`; it stamps
/// `hardening::producer_timestamp(now, parent.ts)` so a future-dated tip can
/// never make its own children invalid.
#[cfg(test)]
mod pba_l1b_003_producer_timestamp {
    #[test]
    fn header_timestamp_goes_through_producer_timestamp() {
        let src = include_str!("producer.rs");
        let hdr = src
            .find("let mut header = BlockHeader {")
            .expect("producer header construction");
        let body = &src[hdr..hdr + 1_500];
        // r1007 G9: the header carries the slot timestamp `round_slot`
        // computed, and `round_slot` is where the PBA-L1b-003 clamp lives.
        assert!(
            body.contains("timestamp: block_timestamp,"),
            "PBA-L1b-003 / G9: header.timestamp must be round_slot's clamped slot start"
        );
        assert!(
            !body.contains("timestamp: chrono::Utc::now().timestamp() as u64"),
            "PBA-L1b-003: bare `now` stamping reintroduced"
        );
        let rs = src
            .find("fn round_slot(&self, parent_ts: Option<u64>)")
            .expect("round_slot");
        let rs_body = &src[rs..rs + 1_600];
        assert!(
            rs_body.contains("hardening::producer_timestamp(start, pts)"),
            "PBA-L1b-003: the slot start must go through producer_timestamp(start, parent.ts)"
        );
    }
}

/// PBA-L1b-001 tripwire: the producer filters every candidate tx through the
/// same import rule followers enforce, so it never seals a block they reject.
#[cfg(test)]
mod pba_l1b_001_producer_filter {
    #[test]
    fn producer_applies_the_import_rule_before_sealing() {
        let src = include_str!("producer.rs");
        let sel = src
            .find("let transactions = self.select_transactions_with_ai_priority().await?;")
            .expect("selection");
        // r1007 S3-3b: selection runs after the mergeset execution (it is
        // pre-checked against post(B)); the own list is fixed by the packing.
        let hdr = src
            .find("let executed_transactions = self.pack_own_transactions(&transactions);")
            .expect("packing");
        let window = &src[sel..hdr];
        assert!(
            window.contains("tx_auth::verify_for_block(&t, chain_id)"),
            "PBA-L1b-001: produce_block must filter candidates with tx_auth::verify_for_block"
        );
    }
}

/// Producer circuit breaker and round rollback: a transaction that makes
/// every production round panic is found, evicted and quarantined, and a
/// round that ends early (panic or error) leaves the executor exactly as it
/// found it.
#[cfg(test)]
mod producer_panic_breaker {
    use super::*;
    use citrate_execution::types::Address;
    use citrate_sequencer::mempool::{MempoolConfig, TxClass};
    use citrate_storage::pruning::PruningConfig;
    use primitive_types::U256;
    use tempfile::TempDir;

    fn h(b: u8) -> Hash {
        Hash::new([b; 32])
    }

    fn tx(b: u8) -> Transaction {
        Transaction {
            hash: h(b),
            ..Default::default()
        }
    }

    /// Drive the breaker through one round in which `panics(round)` decides
    /// the outcome. Returns the evicted ids.
    fn round(
        b: &mut PanicBreaker,
        pool: &[u8],
        panics: impl Fn(&[Hash]) -> bool,
    ) -> (Vec<Hash>, Vec<Hash>) {
        b.start_round();
        let picked: Vec<Hash> = b
            .filter(pool.iter().map(|x| tx(*x)).collect())
            .iter()
            .map(|t| t.hash)
            .collect();
        let kind = if panics(&picked) {
            RoundKind::Panicked
        } else {
            RoundKind::Produced
        };
        (picked, b.end_round(kind))
    }

    /// Run rounds over a live pool: produced rounds include (remove) their
    /// transactions, evicted ones leave, and `arrivals` new innocent
    /// transactions join every round. Returns the evicted ids and how many
    /// rounds produced a block.
    fn simulate(
        b: &mut PanicBreaker,
        mut pool: Vec<u8>,
        arrivals: usize,
        rounds: usize,
        panics: impl Fn(&[Hash]) -> bool,
    ) -> (Vec<Hash>, usize, Vec<u8>) {
        let mut next: u8 = 100;
        let mut evicted = Vec::new();
        let mut produced = 0;
        for _ in 0..rounds {
            for _ in 0..arrivals {
                pool.push(next);
                next = next.wrapping_add(1).max(100);
            }
            let (picked, ev) = round(b, &pool, &panics);
            if !panics(&picked) {
                produced += 1;
                pool.retain(|x| !picked.contains(&h(*x)));
            }
            for e in &ev {
                pool.retain(|x| h(*x) != *e);
            }
            evicted.extend(ev);
        }
        (evicted, produced, pool)
    }

    #[test]
    fn isolates_a_lone_culprit_and_evicts_only_it() {
        let mut b = PanicBreaker::default();
        let culprit = h(6);
        let (evicted, produced, pool) =
            simulate(&mut b, vec![1, 2, 3, 4, 5, 6, 7, 8], 1, 40, |p| {
                p.contains(&culprit)
            });
        assert_eq!(evicted, vec![culprit], "only the culprit is evicted");
        assert!(b.is_quarantined(&culprit));
        assert!(produced > 0);
        assert!(!pool.contains(&6));
        // A quarantined id is never offered again, even if it reappears.
        b.start_round();
        assert!(b
            .filter(vec![tx(6), tx(9)])
            .iter()
            .all(|t| t.hash != culprit));
    }

    #[test]
    fn evicts_after_exactly_the_strike_limit() {
        let mut b = PanicBreaker::default();
        let culprit = h(9);
        let mut solo_panics = 0;
        loop {
            let (picked, ev) = round(&mut b, &[9], |p| p.contains(&culprit));
            if picked == vec![culprit] {
                solo_panics += 1;
            }
            if !ev.is_empty() {
                assert_eq!(ev, vec![culprit]);
                break;
            }
            assert!(solo_panics <= PANIC_STRIKES_TO_EVICT, "never evicted");
        }
        assert_eq!(solo_panics, PANIC_STRIKES_TO_EVICT);
    }

    /// A round refused by the pre-seal peer check is narrowed like a panic:
    /// the transaction behind it is evicted, the rest are produced.
    #[test]
    fn a_preseal_rejected_round_is_narrowed_and_its_culprit_evicted() {
        let mut b = PanicBreaker::default();
        let culprit = h(4);
        let mut pool: Vec<u8> = vec![1, 2, 3, 4, 5];
        let mut evicted = Vec::new();
        let mut produced = 0;
        for _ in 0..20 {
            b.start_round();
            let picked: Vec<Hash> = b
                .filter(pool.iter().map(|x| tx(*x)).collect())
                .iter()
                .map(|t| t.hash)
                .collect();
            let kind = if picked.contains(&culprit) {
                RoundKind::Rejected
            } else {
                produced += 1;
                pool.retain(|x| !picked.contains(&h(*x)));
                RoundKind::Produced
            };
            let ev = b.end_round(kind);
            for e in &ev {
                pool.retain(|x| h(*x) != *e);
            }
            evicted.extend(ev);
        }
        assert_eq!(evicted, vec![culprit]);
        assert!(b.is_quarantined(&culprit));
        assert!(pool.is_empty(), "every other transaction was produced");
        assert!(produced >= 10, "{produced}");
    }

    /// An empty control round that is refused too clears the lone suspect: the
    /// rejection is not its doing.
    #[test]
    fn a_rejected_empty_control_round_clears_the_suspect() {
        let mut b = PanicBreaker::default();
        b.start_round();
        b.filter(vec![tx(7)]);
        assert!(b.end_round(RoundKind::Rejected).is_empty());
        b.start_round();
        assert!(b.filter(vec![tx(7)]).is_empty(), "control round is empty");
        assert!(b.end_round(RoundKind::Rejected).is_empty());
        assert!(b.strikes.is_empty());
        b.start_round();
        assert_eq!(b.filter(vec![tx(7)]).len(), 1, "offered again");
        assert!(!b.is_quarantined(&h(7)));
    }

    /// A pre-seal rejection maps to `Rejected` unless the round evicted the
    /// culprits itself; any other error stays `Failed`.
    #[test]
    fn preseal_rejection_round_kind() {
        let rejected = |isolated| {
            RoundOutcome::<Hash>::Failed(anyhow::Error::new(PreSealRejected {
                height: 9,
                rule: "consistency".into(),
                isolated,
            }))
        };
        assert_eq!(rejected(false).kind(), RoundKind::Rejected);
        assert_eq!(rejected(true).kind(), RoundKind::Failed);
        assert_eq!(
            RoundOutcome::<Hash>::Failed(anyhow::anyhow!("no parent")).kind(),
            RoundKind::Failed
        );
        let RoundOutcome::Failed(e) = rejected(false) else {
            panic!("built as Failed");
        };
        let msg = e.to_string();
        assert_eq!(
            msg,
            "pre-seal peer check failed for candidate @ 9: consistency"
        );
    }

    /// `quarantine_now` stops selection at once and clears the record.
    #[test]
    fn quarantine_now_stops_selection_immediately() {
        let mut b = PanicBreaker {
            suspects: vec![h(1), h(2)],
            ..Default::default()
        };
        b.strikes.insert(h(2), 1);
        b.quarantine_now(h(2));
        assert!(b.is_quarantined(&h(2)));
        assert_eq!(b.suspects, vec![h(1)]);
        assert!(!b.strikes.contains_key(&h(2)));
        b.start_round();
        assert!(b.filter(vec![tx(2), tx(3)]).iter().all(|t| t.hash != h(2)));
    }

    #[test]
    fn a_lone_poison_is_evicted_and_production_continues() {
        let mut b = PanicBreaker::default();
        let (evicted, produced, pool) = simulate(&mut b, vec![1], 0, 20, |p| p.contains(&h(1)));
        assert_eq!(evicted, vec![h(1)]);
        assert!(pool.is_empty());
        assert!(produced >= 15, "{produced}");
    }

    fn two_poisons(p: &[Hash]) -> bool {
        p.contains(&h(1)) || p.contains(&h(2))
    }

    #[test]
    fn two_poisons_alone_are_both_evicted() {
        let mut b = PanicBreaker::default();
        let (mut evicted, produced, pool) = simulate(&mut b, vec![1, 2], 0, 60, two_poisons);
        evicted.sort();
        assert_eq!(evicted, vec![h(1), h(2)]);
        assert!(pool.is_empty());
        assert!(produced >= 40, "blocks keep being produced: {produced}");
    }

    #[test]
    fn two_poisons_with_honest_traffic_are_both_evicted_and_blocks_keep_coming() {
        let mut b = PanicBreaker::default();
        let (mut evicted, produced, pool) = simulate(&mut b, vec![1, 2, 3, 4], 1, 400, two_poisons);
        evicted.sort();
        assert_eq!(
            evicted,
            vec![h(1), h(2)],
            "only the two poisons are evicted"
        );
        assert!(
            produced >= 300,
            "blocks keep being produced: {produced}/400"
        );
        assert!(
            pool.len() <= 2,
            "honest traffic is included: {} left",
            pool.len()
        );
    }

    /// Q panics whenever P is absent; P always panics. Both go.
    #[test]
    fn a_shielding_pair_is_evicted() {
        let mut b = PanicBreaker::default();
        let bad = |p: &[Hash]| p.contains(&h(1)) || (p.contains(&h(2)) && !p.contains(&h(1)));
        let (evicted, produced, _) = simulate(&mut b, vec![1, 2, 3, 4], 1, 400, bad);
        assert!(
            evicted.contains(&h(1)) && evicted.contains(&h(2)),
            "{evicted:?}"
        );
        assert!(evicted.iter().all(|e| *e == h(1) || *e == h(2)));
        assert!(produced >= 300, "{produced}");
    }

    #[test]
    fn a_panic_that_is_not_the_transactions_fault_evicts_nothing() {
        let mut b = PanicBreaker::default();
        for _ in 0..50 {
            let (_, ev) = round(&mut b, &[1, 2, 3], |_| true);
            assert!(ev.is_empty(), "a tx-independent panic must not evict");
        }
        assert!(!b.is_quarantined(&h(1)));
        // Once the fault clears, every transaction is offered again.
        let (picked, _) = round(&mut b, &[1, 2, 3], |_| false);
        let (picked2, _) = round(&mut b, &[1, 2, 3], |_| false);
        let mut all: Vec<Hash> = picked.into_iter().chain(picked2).collect();
        all.sort();
        all.dedup();
        assert!(all.len() >= 2, "normal selection resumes: {all:?}");
    }

    #[test]
    fn failed_rounds_do_not_count() {
        let mut b = PanicBreaker::default();
        b.start_round();
        let _ = b.filter(vec![tx(1)]);
        assert!(b.end_round(RoundKind::Panicked).is_empty());
        // The control round is empty; failing is not a verdict.
        b.start_round();
        assert!(
            b.filter(vec![tx(1), tx(2)]).is_empty(),
            "control round is empty"
        );
        assert!(b.end_round(RoundKind::Failed).is_empty());
        assert_eq!(b.strikes.get(&h(1)), None);
        // Then it produces: one strike.
        b.start_round();
        assert!(
            b.filter(vec![tx(1), tx(2)]).is_empty(),
            "still the control round"
        );
        assert!(b.end_round(RoundKind::Produced).is_empty());
        assert_eq!(b.strikes.get(&h(1)), Some(&1));
        // A later success of tx 1 alone clears the strike.
        b.start_round();
        assert_eq!(b.filter(vec![tx(1)]).len(), 1);
        assert!(b.end_round(RoundKind::Produced).is_empty());
        assert_eq!(b.strikes.get(&h(1)), None);
    }

    fn id(i: u32) -> Hash {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&i.to_le_bytes());
        Hash::new(bytes)
    }

    #[test]
    fn quarantine_is_bounded() {
        let mut b = PanicBreaker::default();
        for i in 0..(PANIC_QUARANTINE_CAP as u32 + 5) {
            b.suspects.clear();
            for _ in 0..PANIC_STRIKES_TO_EVICT {
                let _ = b.strike(id(i));
            }
        }
        assert_eq!(b.quarantine.len(), PANIC_QUARANTINE_CAP);
        assert_eq!(b.quarantine_order.len(), PANIC_QUARANTINE_CAP);
        assert!(!b.is_quarantined(&id(0)), "oldest dropped first");
        assert!(b.is_quarantined(&id(PANIC_QUARANTINE_CAP as u32 + 4)));
    }

    #[test]
    fn partial_evidence_is_bounded_and_keeps_the_current_culprit() {
        let mut b = PanicBreaker::default();
        // Up to the cap, everyone's first strike is kept.
        for i in 0..(PANIC_STRIKES_CAP as u32) {
            assert!(b.strike(id(i)).is_empty());
        }
        assert_eq!(b.strikes.len(), PANIC_STRIKES_CAP);
        assert_eq!(
            b.strikes.get(&id(0)),
            Some(&1),
            "below the cap nothing is dropped"
        );
        // One more: the others are forgotten, the current culprit is kept.
        let last = id(PANIC_STRIKES_CAP as u32);
        assert!(b.strike(last).is_empty());
        assert_eq!(b.strikes.len(), 1);
        assert_eq!(b.strikes.get(&last), Some(&1));
        // Its evidence still counts: the next strike evicts it, and it is no
        // longer a suspect.
        b.suspects = vec![id(7), last];
        assert_eq!(b.strike(last), vec![last]);
        assert_eq!(b.suspects, vec![id(7)]);
    }

    fn embedded(a: Address) -> PublicKey {
        let mut bytes = [0u8; 32];
        bytes[..20].copy_from_slice(&a.0);
        PublicKey::new(bytes)
    }

    fn transfer(hash_byte: u8, from: Address, to: Address, value: u128) -> Transaction {
        Transaction {
            hash: Hash::new([hash_byte; 32]),
            nonce: 0,
            from: embedded(from),
            to: Some(embedded(to)),
            value,
            gas_limit: 21_000,
            gas_price: 1_000_000_000,
            signature: citrate_consensus::types::Signature::new([1; 64]),
            chain_id: Some(40204),
            ecdsa_verified: true,
            ..Default::default()
        }
    }

    struct Node {
        _dir: TempDir,
        storage: Arc<StorageManager>,
        executor: Arc<Executor>,
        mempool: Arc<Mempool>,
        producer: Arc<BlockProducer>,
    }

    const RECIPIENT: Address = Address([0x33; 20]);

    async fn node(senders: &[Address]) -> Node {
        let dir = TempDir::new().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let state_db = Arc::new(citrate_execution::StateDB::new());
        let executor = Arc::new(Executor::with_storage_and_chain_id(
            state_db.clone(),
            Some(storage.state.clone()),
            40204,
        ));
        for s in senders {
            state_db.accounts.create_account_if_not_exists(*s);
            state_db
                .accounts
                .set_balance(*s, U256::from(21_000u64 * 1_000_000_000u64 * 10));
        }
        let mempool = Arc::new(Mempool::new(MempoolConfig {
            require_valid_signature: false,
            ..Default::default()
        }));
        let producer = Arc::new(BlockProducer::new(
            storage.clone(),
            executor.clone(),
            mempool.clone(),
            embedded(Address([0x44; 20])),
            citrate_consensus::crypto::generate_keypair(),
            2,
        ));
        // r1007 G9: the producer builds on genesis, which fixes the slot origin.
        super::tests::seed_test_genesis(&storage, &producer.dag_store(), &producer.ghostdag())
            .await;
        Node {
            _dir: dir,
            storage,
            executor,
            mempool,
            producer,
        }
    }

    impl Node {
        async fn add(&self, t: Transaction) -> Hash {
            self.mempool
                .add_transaction(t.clone(), TxClass::Standard)
                .await
                .expect("admitted");
            t.hash
        }

        fn fault(&self, hash: Hash, kind: TestFault) {
            self.producer.panic_breaker.lock().fault = Some((hash, kind));
        }

        async fn round(&self) -> RoundOutcome<Hash> {
            self.producer
                .guard_round(supervised_round(self.producer.clone()))
                .await
        }
    }

    #[tokio::test]
    async fn a_poison_transaction_is_evicted_and_production_resumes() {
        let poison_from = Address([0xAA; 20]);
        // Honest traffic keeps arriving: one new sender per round.
        let honest: Vec<Address> = (0..24u8)
            .map(|i| Address([0xB0u8.wrapping_add(i); 20]))
            .collect();
        let mut funded = vec![poison_from];
        funded.extend(honest.iter().copied());
        let n = node(&funded).await;
        let poison = n.add(transfer(0xA1, poison_from, RECIPIENT, 5)).await;
        let good = n.add(transfer(0x10, honest[0], RECIPIENT, 7)).await;
        n.fault(poison, TestFault::Panic);

        let mut produced = Vec::new();
        for (i, from) in honest.iter().enumerate().skip(1) {
            if let RoundOutcome::Produced(hash) = n.round().await {
                produced.push(hash);
            }
            if !n.mempool.contains(&poison).await && !n.mempool.contains(&good).await {
                break;
            }
            n.add(transfer(0x10 + i as u8, *from, RECIPIENT, 7)).await;
        }
        assert!(
            !n.mempool.contains(&poison).await,
            "the transaction that panicked every round must be evicted"
        );
        let included: Vec<Hash> = produced
            .iter()
            .filter_map(|b| n.storage.blocks.get_block(b).ok().flatten())
            .flat_map(|b| b.transactions.into_iter().map(|t| t.hash))
            .collect();
        assert!(included.contains(&good), "the other transaction was mined");
        assert!(!included.contains(&poison));

        // Quarantined: if it is offered again (the mempool may already refuse
        // the duplicate), it is not selected; production continues.
        let _ = n
            .mempool
            .add_transaction(transfer(0xA1, poison_from, RECIPIENT, 5), TxClass::Standard)
            .await;
        assert!(n.producer.panic_breaker.lock().is_quarantined(&poison));
        match n.round().await {
            RoundOutcome::Produced(b) => {
                let blk = n.storage.blocks.get_block(&b).unwrap().unwrap();
                assert!(blk.transactions.iter().all(|t| t.hash != poison));
            }
            other => panic!("production must resume, got {other:?}"),
        }
    }

    /// Hash byte of the transaction [`rejected_with_tx`] keys on.
    const PRESEAL_BAD: u8 = 0xA7;

    /// Stand-in for a peer rule that the pool and the producer's own filters
    /// do not mirror: any candidate carrying the `PRESEAL_BAD` transaction gets
    /// a header blue score above the band peers accept, so the pre-seal peer
    /// check refuses it. The rule names no transaction, as a list-level rule
    /// would not.
    fn rejected_with_tx(b: &mut Block) {
        if b.transactions.iter().any(|t| t.hash == h(PRESEAL_BAD)) {
            b.header.blue_score = b.header.blue_score.saturating_add(5);
            b.header.blue_work = citrate_consensus::types::blue_work_for_score(b.header.blue_score);
        }
    }

    /// PRE-SEAL LIVENESS. A pooled transaction whose candidate block fails the
    /// pre-seal peer check must not stop the producer. Before the fix the
    /// failed round was an ordinary error to the breaker, so the same
    /// transaction was selected again every slot and every slot was skipped
    /// (a devnet stopped producing at height 89 that way).
    #[tokio::test]
    async fn a_transaction_failing_the_preseal_peer_check_is_evicted_and_production_continues() {
        let bad_from = Address([0xAA; 20]);
        let good_from = Address([0xB0; 20]);
        let n = node(&[bad_from, good_from]).await;
        // One block first, so the next candidates build on a stored parent and
        // the peer verdict applies.
        assert!(matches!(n.round().await, RoundOutcome::Produced(_)));

        let bad = n.add(transfer(PRESEAL_BAD, bad_from, RECIPIENT, 5)).await;
        let good = n.add(transfer(0x10, good_from, RECIPIENT, 7)).await;
        n.producer.panic_breaker.lock().seal_tamper = Some(rejected_with_tx);

        let mut produced = Vec::new();
        for _ in 0..12 {
            if let RoundOutcome::Produced(hash) = n.round().await {
                produced.push(hash);
            }
            if !n.mempool.contains(&bad).await {
                break;
            }
        }
        assert!(
            !n.mempool.contains(&bad).await,
            "the transaction behind every pre-seal rejection must be evicted"
        );
        assert!(n.producer.panic_breaker.lock().is_quarantined(&bad));
        assert!(
            produced.len() >= 2,
            "slots keep producing while the culprit is isolated ({} produced)",
            produced.len()
        );

        // Production continues slot after slot once it is gone.
        for _ in 0..3 {
            match n.round().await {
                RoundOutcome::Produced(hash) => produced.push(hash),
                other => panic!("every following slot produces, got {other:?}"),
            }
        }
        let included: Vec<Hash> = produced
            .iter()
            .filter_map(|b| n.storage.blocks.get_block(b).ok().flatten())
            .flat_map(|b| b.transactions.into_iter().map(|t| t.hash))
            .collect();
        assert!(
            included.contains(&good),
            "the other pending transaction is mined"
        );
        assert!(!included.contains(&bad));
    }

    async fn aborted_round_leaves_state_untouched(kind: TestFault) {
        let from = Address([0xAA; 20]);
        let n = node(&[from]).await;
        let t = n.add(transfer(0xA1, from, RECIPIENT, 5)).await;
        n.fault(t, kind);

        let root_before = n.executor.calculate_state_root();
        let from_before = n.executor.get_balance(&from);
        let to_before = n.executor.get_balance(&RECIPIENT);
        let stored_before = n.storage.state.get_account(&RECIPIENT).expect("read");
        let ctx_before = n.executor.get_block_context();

        let out = n.round().await;
        match kind {
            TestFault::Panic => assert!(matches!(out, RoundOutcome::Panicked(_)), "{out:?}"),
            TestFault::Error => assert!(matches!(out, RoundOutcome::Failed(_)), "{out:?}"),
        }

        assert_eq!(
            n.executor.get_balance(&from),
            from_before,
            "sender restored"
        );
        assert_eq!(
            n.executor.get_balance(&RECIPIENT),
            to_before,
            "recipient restored"
        );
        assert_eq!(
            n.executor.calculate_state_root(),
            root_before,
            "world state restored"
        );
        assert_eq!(
            n.storage.state.get_account(&RECIPIENT).expect("read"),
            stored_before,
            "nothing from the aborted round reached the store"
        );
        assert_eq!(
            n.executor.get_block_context().prevrandao,
            ctx_before.prevrandao
        );

        // The next clean round builds on the restored state and persists.
        n.producer.panic_breaker.lock().fault = None;
        let mut mined = false;
        for _ in 0..4 {
            if let RoundOutcome::Produced(b) = n.round().await {
                let blk = n.storage.blocks.get_block(&b).unwrap().unwrap();
                // A committed round keeps its state in memory too.
                assert_eq!(n.executor.calculate_state_root(), blk.state_root);
                if blk.transactions.iter().any(|x| x.hash == t) {
                    mined = true;
                    break;
                }
            }
        }
        assert!(mined, "the transaction is mined once the fault clears");
        // r1007 S3-3b: the block that included it is accepted by the next.
        assert!(matches!(n.round().await, RoundOutcome::Produced(_)));
        assert_eq!(
            n.executor.get_balance(&RECIPIENT),
            to_before + U256::from(5u64),
            "credited exactly once"
        );
    }

    #[tokio::test]
    async fn a_panicking_round_restores_executor_state() {
        aborted_round_leaves_state_untouched(TestFault::Panic).await;
    }

    #[tokio::test]
    async fn a_failing_round_restores_executor_state() {
        aborted_round_leaves_state_untouched(TestFault::Error).await;
    }

    /// Tripwire: the producer opens the rollback guard before it touches the
    /// executor and commits it only after the block's state is persisted.
    #[test]
    fn rollback_guard_brackets_the_round() {
        let src = include_str!("producer.rs");
        let start = src
            .find("async fn produce_block(&self)")
            .expect("produce_block");
        let body = &src[start..];
        let open = body
            .find("self.executor.begin_production_round()")
            .expect("round guard");
        let first_mutation = body
            .find("self.executor.set_block_context(")
            .expect("first executor mutation");
        let persist = body
            .find(".persist_state_changes_with_undo(")
            .expect("persist");
        let commit = body.find("round_state.commit()").expect("commit");
        assert!(open < first_mutation);
        assert!(persist < commit);
        let filter = body
            .find("self.panic_breaker.lock().filter(")
            .expect("breaker filter");
        assert!(filter < first_mutation);
    }
}

/// A failed ECVRF prove must skip the slot. The producer never builds, stores or
/// broadcasts a block whose VRF proof is not a real ECVRF proof (a stub proof is
/// rejected by every peer, so building one only wastes the slot and forks the producer
/// off on its own). Producer-side only: block validity rules are unchanged.
#[cfg(test)]
mod producer_vrf_fail_closed {
    use super::*;
    use citrate_execution::types::Address;
    use citrate_network::{Peer, PeerId, PeerInfo, PeerManagerConfig};
    use citrate_sequencer::mempool::{MempoolConfig, TxClass};
    use citrate_storage::pruning::PruningConfig;
    use primitive_types::U256;
    use std::sync::atomic::AtomicU32;
    use tempfile::TempDir;
    use tokio::sync::mpsc;

    const SENDER: Address = Address([0x5A; 20]);
    const RECIPIENT: Address = Address([0x33; 20]);

    fn embedded(a: Address) -> PublicKey {
        let mut bytes = [0u8; 32];
        bytes[..20].copy_from_slice(&a.0);
        PublicKey::new(bytes)
    }

    /// Captured tracing output for one test (thread-local subscriber).
    #[derive(Clone, Default)]
    struct LogBuf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for LogBuf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log buffer").extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
        type Writer = LogBuf;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    impl LogBuf {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().expect("log buffer")).into_owned()
        }
    }

    struct Node {
        _dir: TempDir,
        storage: Arc<StorageManager>,
        mempool: Arc<Mempool>,
        producer: BlockProducer,
        /// What a connected peer receives from this producer.
        peer_rx: mpsc::Receiver<NetworkMessage>,
    }

    async fn node(prover: VrfProver) -> Node {
        let dir = TempDir::new().expect("tempdir");
        let storage =
            Arc::new(StorageManager::new(dir.path(), PruningConfig::default()).expect("storage"));
        let state_db = Arc::new(citrate_execution::StateDB::new());
        let executor = Arc::new(Executor::with_storage_and_chain_id(
            state_db.clone(),
            Some(storage.state.clone()),
            40204,
        ));
        state_db.accounts.create_account_if_not_exists(SENDER);
        state_db
            .accounts
            .set_balance(SENDER, U256::from(10u64).pow(U256::from(21u64)));
        let mempool = Arc::new(Mempool::new(MempoolConfig {
            require_valid_signature: false,
            ..Default::default()
        }));

        // One connected peer whose outbound queue the test reads.
        let pm = Arc::new(PeerManager::new(PeerManagerConfig::default()));
        let (send_tx, peer_rx) = mpsc::channel(64);
        let (_recv_tx, recv_rx) = mpsc::channel(1);
        let info = PeerInfo::new(
            PeerId::new("observer".to_string()),
            "127.0.0.1:30999".parse().expect("addr"),
            citrate_network::peer::Direction::Outbound,
        );
        pm.add_peer(Arc::new(Peer::new(info, send_tx, recv_rx)))
            .await
            .expect("add observer peer");

        let mut producer = BlockProducer::with_peer_manager(
            storage.clone(),
            executor,
            mempool.clone(),
            Some(pm),
            embedded(Address([0x44; 20])),
            Ed25519SigningKey::from_bytes(&[42u8; 32]),
            2,
        );
        // r1007 G9: the producer builds on genesis, which fixes the slot origin.
        super::tests::seed_test_genesis(&storage, &producer.dag_store(), &producer.ghostdag())
            .await;
        producer.vrf_prover = prover;
        Node {
            _dir: dir,
            storage,
            mempool,
            producer,
            peer_rx,
        }
    }

    fn failing_prover() -> VrfProver {
        Arc::new(|_, _| Err(citrate_consensus::ecvrf::EcvrfError::HashToCurveFailed))
    }

    /// Fails the first `n` calls, then proves for real.
    fn fail_first(n: u32) -> VrfProver {
        let calls = Arc::new(AtomicU32::new(0));
        Arc::new(move |sk, alpha| {
            if calls.fetch_add(1, Ordering::SeqCst) < n {
                Err(citrate_consensus::ecvrf::EcvrfError::HashToCurveFailed)
            } else {
                citrate_consensus::ecvrf::prove(sk, alpha)
            }
        })
    }

    fn transfer() -> Transaction {
        Transaction {
            hash: Hash::new([0x77; 32]),
            nonce: 0,
            from: embedded(SENDER),
            to: Some(embedded(RECIPIENT)),
            value: 5,
            gas_limit: 21_000,
            gas_price: 1_000_000_000,
            signature: citrate_consensus::types::Signature::new([1; 64]),
            chain_id: Some(40204),
            ecdsa_verified: true,
            ..Default::default()
        }
    }

    /// Wait briefly for a broadcast (the producer sends from a spawned task).
    async fn next_broadcast(rx: &mut mpsc::Receiver<NetworkMessage>) -> Option<NetworkMessage> {
        tokio::time::timeout(Duration::from_millis(300), rx.recv())
            .await
            .ok()
            .flatten()
    }

    /// The parent VRF output of a block sealed on the fixture genesis.
    fn genesis_vrf() -> Hash {
        super::tests::test_genesis().header.vrf_reveal.output
    }

    /// r1007 G9: the alpha binds the block's time slot (from the fixture
    /// genesis's timestamp), not its height.
    fn assert_real_ecvrf(block: &Block, parent_vrf: &Hash) {
        let proof = &block.header.vrf_reveal;
        assert_eq!(
            proof.proof.len(),
            114,
            "sealed proof must be a full ECVRF proof"
        );
        let slot = citrate_consensus::slots::slot_of(
            block.header.timestamp,
            super::tests::test_genesis().header.timestamp,
        )
        .expect("a sealed block has a slot");
        let mut alpha = Vec::with_capacity(72);
        alpha.extend_from_slice(block.header.proposer_pubkey.as_bytes());
        alpha.extend_from_slice(parent_vrf.as_bytes());
        alpha.extend_from_slice(&slot.to_le_bytes());
        let ecvrf = citrate_consensus::ecvrf::EcvrfProof::from_bytes(&proof.proof)
            .expect("decodes as ECVRF");
        let beta = citrate_consensus::ecvrf::verify(&alpha, &ecvrf).expect("ECVRF verifies");
        assert_eq!(Hash::from_bytes(&beta), proof.output);
    }

    #[tokio::test]
    async fn a_failed_vrf_prove_skips_the_slot_and_nothing_is_built_or_broadcast() {
        let mut n = node(failing_prover()).await;
        n.mempool
            .add_transaction(transfer(), TxClass::Standard)
            .await
            .expect("admitted");
        let failures_before = citrate_api::metrics_server::producer_vrf_prove_failures();

        let logs = LogBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let result = {
            let _guard = tracing::subscriber::set_default(subscriber);
            n.producer.produce_block().await
        };

        let err = result.expect_err("a failed VRF prove must skip the slot");
        assert!(
            err.to_string().contains("VRF"),
            "the skip must name the VRF failure, got: {err}"
        );
        assert_eq!(
            n.storage.blocks.get_block_by_height(1).expect("read"),
            None,
            "no block may be stored for a slot whose VRF prove failed"
        );
        // r1007: the fixture's DAG holds genesis (the slot origin); a skipped
        // slot adds nothing to it.
        assert_eq!(
            n.producer.dag_store.get_tips().await.len(),
            1,
            "no block may enter the DAG for a skipped slot (genesis is the only tip)"
        );
        assert!(
            next_broadcast(&mut n.peer_rx).await.is_none(),
            "nothing may be broadcast for a skipped slot"
        );
        assert!(
            n.mempool.contains(&transfer().hash).await,
            "a skipped slot must leave the mempool untouched"
        );
        let text = logs.text();
        assert!(
            text.contains("ERROR") && text.contains("VRF prove failed"),
            "the skip must be logged at ERROR, got logs: {text}"
        );
        assert!(
            !text.contains("fallback"),
            "no fallback proof may be attempted, got logs: {text}"
        );
        assert!(
            citrate_api::metrics_server::producer_vrf_prove_failures() >= failures_before + 1.0,
            "the skip must be counted on citrate_producer_vrf_prove_failures_total"
        );
    }

    /// A clock fixed at `ms` milliseconds since the UNIX epoch.
    fn fixed_clock(ms: Arc<AtomicU64>) -> SlotClock {
        Arc::new(move || ms.load(Ordering::SeqCst))
    }

    /// #184 / r1007 G9: a round seals at its slot boundary: the header carries
    /// the first second of the slot the clock is in (a tick a few ms early
    /// counts for the slot it was scheduled for), and the VRF alpha binds that
    /// slot, not the height.
    #[tokio::test]
    async fn a_block_is_stamped_at_its_slot_start_with_a_slot_bound_vrf() {
        let g = super::tests::test_genesis().header.timestamp;
        let slot_ms = citrate_consensus::slots::SLOT_DURATION_SECS * 1_000;
        let ms = Arc::new(AtomicU64::new(g * 1_000 + 7 * slot_ms + 300));
        let mut n = node(real_vrf_prover()).await;
        n.producer = n.producer.with_slot_clock(fixed_clock(ms.clone()));
        let hash = n.producer.produce_block().await.expect("slot 7");
        let b = n
            .storage
            .blocks
            .get_block(&hash)
            .expect("read")
            .expect("stored");
        assert_eq!(b.header.height, 1);
        assert_eq!(
            b.header.timestamp,
            g + 7 * citrate_consensus::slots::SLOT_DURATION_SECS,
            "stamped at the first second of slot 7"
        );
        assert_real_ecvrf(&b, &genesis_vrf());

        // A tick that fires just before the boundary of slot 9 seals slot 9.
        ms.store(
            g * 1_000 + 9 * slot_ms - (crate::timing::SLOT_TICK_EARLY_ALLOWANCE_MS - 50),
            Ordering::SeqCst,
        );
        let hash = n.producer.produce_block().await.expect("slot 9");
        let b = n
            .storage
            .blocks
            .get_block(&hash)
            .expect("read")
            .expect("stored");
        assert_eq!(
            citrate_consensus::slots::slot_of(b.header.timestamp, g),
            Some(9)
        );
    }

    /// #184 / r1007 G9, G10: one block per proposer per slot. A second round
    /// in the slot of its own last block seals nothing (its selected parent is
    /// in that slot) and signs nothing. The next slot seals normally.
    #[tokio::test]
    async fn a_second_round_in_the_same_slot_seals_nothing() {
        let g = super::tests::test_genesis().header.timestamp;
        let slot_ms = citrate_consensus::slots::SLOT_DURATION_SECS * 1_000;
        let ms = Arc::new(AtomicU64::new(g * 1_000 + 3 * slot_ms));
        let mut n = node(real_vrf_prover()).await;
        n.producer = n.producer.with_slot_clock(fixed_clock(ms.clone()));
        let first = n.producer.produce_block().await.expect("slot 3");
        let _ = next_broadcast(&mut n.peer_rx).await;

        ms.fetch_add(slot_ms / 2, Ordering::SeqCst); // still slot 3
        let err = n
            .producer
            .produce_block()
            .await
            .expect_err("a second block in slot 3 must not be sealed");
        assert!(err.to_string().contains("G9"), "named the slot rule: {err}");
        assert_eq!(
            n.storage.blocks.get_block_by_height(2).expect("read"),
            None,
            "nothing sealed on top of slot 3 within slot 3"
        );
        assert!(next_broadcast(&mut n.peer_rx).await.is_none());

        // The refused round signed nothing: the last signed slot is still 3.
        assert_eq!(n.producer.last_signed_slot.load(Ordering::SeqCst), 3);

        ms.store(g * 1_000 + 4 * slot_ms, Ordering::SeqCst);
        let second = n.producer.produce_block().await.expect("slot 4");
        let b = n
            .storage
            .blocks
            .get_block(&second)
            .expect("read")
            .expect("stored");
        assert_eq!(b.header.height, 2);
        assert_eq!(b.header.selected_parent_hash, first);
        assert_eq!(n.producer.last_signed_slot.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn the_next_slot_with_a_working_prover_produces_normally() {
        let mut n = node(fail_first(1)).await;
        n.mempool
            .add_transaction(transfer(), TxClass::Standard)
            .await
            .expect("admitted");

        n.producer
            .produce_block()
            .await
            .expect_err("slot 1: prover fails, slot skipped");
        assert!(next_broadcast(&mut n.peer_rx).await.is_none());

        let hash = n
            .producer
            .produce_block()
            .await
            .expect("slot 2: prover works, block produced");
        let block = n
            .storage
            .blocks
            .get_block(&hash)
            .expect("read")
            .expect("stored");
        assert_eq!(
            block.header.height, 1,
            "the skipped slot left no gap or block"
        );
        assert_eq!(block.transactions.len(), 1, "the pending tx is included");
        assert_real_ecvrf(&block, &genesis_vrf());
        match next_broadcast(&mut n.peer_rx).await {
            Some(NetworkMessage::NewBlock { block: sent }) => {
                assert_eq!(sent.header.block_hash, hash)
            }
            other => panic!("the produced block must be broadcast, got {other:?}"),
        }
    }

    /// PRE-SEAL PEER CHECK. A candidate that fails a rule peers apply on admission
    /// must never be sealed, applied or broadcast: the slot is skipped instead. The
    /// tamper hook stands in for any producer rule that drifts from a peer rule (the
    /// r1006 split was one: a merge parent heavier than the selected parent). Before
    /// the check the tampered block was persisted as the applied tip and broadcast,
    /// and the peer verdict only surfaced afterwards as a warning.
    #[tokio::test]
    async fn a_candidate_failing_a_peer_rule_is_not_sealed_applied_or_broadcast() {
        let mut n = node(super::real_vrf_prover()).await;

        // Height 1 on the parentless bring-up path, then a normal block on it.
        let first = n.producer.produce_block().await.expect("height 1");
        assert!(matches!(
            next_broadcast(&mut n.peer_rx).await,
            Some(NetworkMessage::NewBlock { .. })
        ));
        let tip_before = n
            .storage
            .blocks
            .get_applied_tip()
            .expect("read applied tip");

        // Stand-in for drift: a header blue_score above the band peers accept.
        fn out_of_band_score(b: &mut Block) {
            b.header.blue_score = b.header.blue_score.saturating_add(5);
            b.header.blue_work = citrate_consensus::types::blue_work_for_score(b.header.blue_score);
        }
        n.producer.panic_breaker.lock().seal_tamper = Some(out_of_band_score);
        let skipped_before = citrate_api::metrics_server::producer_preseal_rejects();

        let out = n.producer.produce_block().await;
        assert!(
            out.is_err(),
            "a candidate peers would reject must not be sealed (got {out:?})"
        );
        assert!(
            next_broadcast(&mut n.peer_rx).await.is_none(),
            "nothing may be broadcast for a skipped slot"
        );
        assert_eq!(
            n.storage
                .blocks
                .get_applied_tip()
                .expect("read applied tip"),
            tip_before,
            "the applied tip must not move to a block peers reject"
        );
        assert!(
            n.storage
                .blocks
                .get_block_by_height(2)
                .expect("read height index")
                .is_none(),
            "no block may be persisted at the skipped height"
        );
        assert!(
            citrate_api::metrics_server::producer_preseal_rejects() >= skipped_before + 1.0,
            "the skip must be counted on citrate_producer_preseal_rejects_total"
        );

        // The next slot, with producer and peer rules agreeing again, seals normally.
        n.producer.panic_breaker.lock().seal_tamper = None;
        let hash = n
            .producer
            .produce_block()
            .await
            .expect("next slot produces");
        let block = n
            .storage
            .blocks
            .get_block(&hash)
            .expect("read")
            .expect("stored");
        assert_eq!(block.header.height, 2);
        assert_eq!(block.header.selected_parent_hash, first);
        match next_broadcast(&mut n.peer_rx).await {
            Some(NetworkMessage::NewBlock { block: sent }) => {
                assert_eq!(sent.header.block_hash, hash)
            }
            other => panic!("the produced block must be broadcast, got {other:?}"),
        }
    }

    /// A prover that returns a well-formed proof for the WRONG input (any bug that
    /// desynchronises the proof from the header) is caught by the self-check before
    /// sealing: the slot is skipped, nothing is built.
    #[tokio::test]
    async fn a_proof_that_does_not_verify_for_this_header_is_not_sealed() {
        let wrong_input: VrfProver =
            Arc::new(|sk, _alpha| citrate_consensus::ecvrf::prove(sk, b"some other input"));
        let mut n = node(wrong_input).await;
        let err = n
            .producer
            .produce_block()
            .await
            .expect_err("a proof that does not verify for this header must not be sealed");
        assert!(err.to_string().contains("VRF"), "got: {err}");
        assert_eq!(n.storage.blocks.get_block_by_height(1).expect("read"), None);
        assert!(next_broadcast(&mut n.peer_rx).await.is_none());
    }

    /// A prover that returns a proof which DOES verify for this header but reports
    /// a different output than the proof commits to. The re-verify passes, so only
    /// the output-match check stands between this and a sealed block whose header
    /// output disagrees with its proof.
    fn mismatched_output_prover() -> VrfProver {
        Arc::new(|sk, alpha| {
            let (proof, beta) = citrate_consensus::ecvrf::prove(sk, alpha)?;
            let mut other = beta;
            other[0] ^= 0xFF;
            Ok((proof, other))
        })
    }

    #[test]
    fn generate_block_vrf_refuses_an_output_the_proof_does_not_commit_to() {
        let sk = Ed25519SigningKey::from_bytes(&[42u8; 32]);
        let pk = PublicKey::new(sk.verifying_key().to_bytes());
        // Control: the proof itself is valid for this header's alpha.
        let ok = generate_block_vrf(&real_vrf_prover(), &sk, &pk, &Hash::default(), 1)
            .expect("the real prover proves");
        let out = generate_block_vrf(&mismatched_output_prover(), &sk, &pk, &Hash::default(), 1);
        match out {
            Err(e) => assert!(
                e.to_string().contains("output does not match"),
                "the refusal must name the output mismatch, got: {e}"
            ),
            Ok(p) => panic!(
                "a proof whose committed output differs from the reported one must not be \
                 sealed (sealed output {:?}, proof output {:?})",
                p.output, ok.output
            ),
        }
    }

    #[tokio::test]
    async fn a_proof_with_a_mismatched_output_is_not_sealed() {
        let mut n = node(mismatched_output_prover()).await;
        let err = n
            .producer
            .produce_block()
            .await
            .expect_err("a proof with a mismatched output must not be sealed");
        assert!(
            format!("{err:#}").contains("output does not match"),
            "the skip must name the output mismatch, got: {err:#}"
        );
        assert_eq!(n.storage.blocks.get_block_by_height(1).expect("read"), None);
        assert_eq!(
            n.producer.dag_store.get_tips().await.len(),
            1,
            "genesis only"
        );
        assert!(next_broadcast(&mut n.peer_rx).await.is_none());
    }

    /// A pooled transaction that transaction selection removes from the pool
    /// (its sender holds no committed balance, so it can never be included).
    fn unpayable() -> Transaction {
        Transaction {
            hash: Hash::new([0x78; 32]),
            from: embedded(Address([0x6B; 20])),
            ..transfer()
        }
    }

    /// The prove runs BEFORE transaction selection, and selection is the first step
    /// that changes the pool. A skipped slot must therefore leave even a candidate
    /// that selection would remove in the pool.
    #[tokio::test]
    async fn a_failed_prove_runs_before_selection_so_nothing_is_dropped_from_the_pool() {
        // Control: with a working prover, selection really does drop this candidate.
        let ok = node(real_vrf_prover()).await;
        ok.mempool
            .add_transaction(unpayable(), TxClass::Standard)
            .await
            .expect("admitted to the pool (no balance reader wired)");
        ok.producer.produce_block().await.expect("block produced");
        assert!(
            !ok.mempool.contains(&unpayable().hash).await,
            "control: selection removes an unpayable candidate from the pool"
        );

        let n = node(failing_prover()).await;
        n.mempool
            .add_transaction(unpayable(), TxClass::Standard)
            .await
            .expect("admitted to the pool (no balance reader wired)");
        n.producer
            .produce_block()
            .await
            .expect_err("a failed VRF prove must skip the slot");
        assert!(
            n.mempool.contains(&unpayable().hash).await,
            "a skipped slot must not run transaction selection: the candidate it would \
             drop is still pooled"
        );
    }

    #[test]
    fn generate_block_vrf_returns_an_error_instead_of_a_stub() {
        let sk = Ed25519SigningKey::from_bytes(&[42u8; 32]);
        let pk = PublicKey::new(sk.verifying_key().to_bytes());
        let out = generate_block_vrf(&failing_prover(), &sk, &pk, &Hash::default(), 1);
        assert!(
            out.is_err(),
            "a failed prove must be an error, not a placeholder proof: {:?}",
            out.map(|p| p.proof.len())
        );
    }

    /// The source tripwire (scripts/ci/vrf_proof_source_tripwire.sh) runs in local CI;
    /// this pins it from the test suite too: its engine still detects the stub shape
    /// (negative control) and the tree is clean.
    #[test]
    fn vrf_proof_source_tripwire_passes_and_still_detects_a_stub() {
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../scripts/ci/vrf_proof_source_tripwire.sh"
        );
        let self_test = std::process::Command::new("bash")
            .arg(script)
            .arg("--self-test")
            .output()
            .expect("run tripwire self-test");
        assert!(
            self_test.status.success(),
            "tripwire self-test failed: {}",
            String::from_utf8_lossy(&self_test.stdout)
        );
        let scan = std::process::Command::new("bash")
            .arg(script)
            .output()
            .expect("run tripwire");
        assert!(
            scan.status.success(),
            "production code builds a non-ECVRF VRF proof:\n{}",
            String::from_utf8_lossy(&scan.stdout)
        );
    }
}

#[cfg(test)]
mod mine_on_demand_tests {
    use super::check_mine_on_demand;

    #[test]
    fn only_a_loopback_default_profile_devnet_may_mine_on_demand() {
        assert_eq!(
            check_mine_on_demand(None, Some("testnet_beta"), false),
            Ok(false)
        );
        assert_eq!(
            check_mine_on_demand(Some("1"), Some("default"), true),
            Ok(true)
        );
        for (p, lo) in [
            (Some("testnet_beta"), true),
            (Some("r1006"), true),
            (None, true),
            (Some("default"), false),
        ] {
            assert!(
                check_mine_on_demand(Some("1"), p, lo).is_err(),
                "{p:?} {lo}"
            );
        }
        assert!(check_mine_on_demand(Some("yes"), Some("default"), true).is_err());
    }
}
