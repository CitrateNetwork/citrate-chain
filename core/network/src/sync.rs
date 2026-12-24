// citrate/core/network/src/sync.rs

// Synchronization manager for block and header downloads
use crate::{
    peer::{Peer, PeerId},
    sync_pipeline::{BlockPipeline, PipelineConfig, PipelinePeer, PipelineRequest},
    NetworkError, NetworkMessage,
};
use citrate_consensus::crypto;
use citrate_consensus::types::{Block, BlockHeader, Hash};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

/// CHAIN-B-A004: hard byte budget for the retained header-download buffer.
/// `downloaded_headers` is fed by every inbound `Headers` message; without a
/// bound one peer could drive the node to OOM. 64 MiB is far above any honest
/// in-flight header window (`header_batch_size * max_concurrent_downloads`
/// headers) yet a firm ceiling on attacker-controlled growth.
pub(crate) const MAX_DOWNLOADED_HEADERS_BYTES: usize = 64 * 1024 * 1024;

/// Estimated retained heap for one downloaded header. The fixed-size scalar
/// fields plus the pubkey/VRF material floor at a few hundred bytes; the only
/// caller-inflatable component is `merge_parent_hashes` (32 B each). Used only
/// to bound `downloaded_headers`, so a conservative lower-bound estimate is
/// what keeps the true memory footprint under `MAX_DOWNLOADED_HEADERS_BYTES`.
pub(crate) fn estimated_header_bytes(h: &BlockHeader) -> usize {
    // Measured ~485 B/header retained (CHAIN-B-A004 PoC); use 384 B fixed floor
    // plus the merge-parent vector so a fat header counts for more, not less.
    h.merge_parent_hashes
        .len()
        .saturating_mul(std::mem::size_of::<Hash>())
        .saturating_add(384)
}

/// Synchronization state
#[derive(Debug, Clone, PartialEq)]
pub enum SyncState {
    /// Not syncing
    Idle,

    /// Downloading headers
    DownloadingHeaders {
        from: Hash,
        target_height: u64,
        progress: f32,
    },

    /// Downloading blocks
    DownloadingBlocks {
        from_height: u64,
        to_height: u64,
        progress: f32,
    },

    /// Verifying downloaded data
    Verifying {
        blocks_verified: u64,
        total_blocks: u64,
    },

    /// Synchronized with network
    Synced,
}

/// Block download request
#[derive(Debug)]
#[allow(dead_code)]
struct BlockRequest {
    hash: Hash,
    peer_id: PeerId,
    requested_at: Instant,
    retries: u32,
}

/// Synchronization manager
pub struct SyncManager {
    config: SyncConfig,
    state: Arc<RwLock<SyncState>>,

    // Current sync progress
    current_height: Arc<RwLock<u64>>,
    target_height: Arc<RwLock<u64>>,

    // Download queue
    header_queue: Arc<RwLock<VecDeque<Hash>>>,
    block_queue: Arc<RwLock<VecDeque<Hash>>>,

    // Pending requests
    pending_headers: Arc<RwLock<HashMap<Hash, BlockRequest>>>,
    pending_blocks: Arc<RwLock<HashMap<Hash, BlockRequest>>>,

    // Downloaded but not yet processed
    downloaded_headers: Arc<RwLock<Vec<BlockHeader>>>,
    downloaded_blocks: Arc<RwLock<Vec<Block>>>,
    last_header_hash: Arc<RwLock<Option<Hash>>>,
    last_requested_header: Arc<RwLock<Option<Hash>>>,

    /// This node's OWN applied chain height, when wired via
    /// [`SyncManager::with_local_height`].
    ///
    /// Without it the manager can only see the height of the last block it was
    /// HANDED, which is not evidence that the node holds that block's ancestry.
    /// See [`SyncManager::sync_is_complete`].
    local_height: Option<Arc<AtomicU64>>,

    /// Height of the anchor carried by the most recent `GetBlocks` we sent.
    ///
    /// #156: needed to tell "the peer had nothing for us" (its fault, Barren)
    /// from "our applied tip passed the anchor before the answer came back"
    /// (our fault, Redundant). Those are identical in response content and
    /// opposite in what they should do to the peer's standing — see
    /// `sync_peer::classify_serve`.
    last_block_anchor_height: Arc<AtomicU64>,

    /// PBA-R2 block-validity hardening: selects the `tx_root` rule by height
    /// (PBA-L1b-002). Captured from the process-wide activation at
    /// construction; see `citrate_consensus::hardening`.
    pba_hardening: citrate_consensus::hardening::PbaHardening,

    /// Milliseconds added to the monotonic clock this manager stamps and ages
    /// requests with. `None` in a node; a simulation that runs many seconds of
    /// sync in a few milliseconds advances it (see [`Self::with_clock_offset`]).
    clock_offset_ms: Option<Arc<AtomicU64>>,

    /// A fully simulated clock (`origin + ms`), for a network simulation that
    /// also models link latency (see [`Self::with_virtual_clock`]). Takes
    /// precedence over `clock_offset_ms`.
    virtual_clock: Option<(Instant, Arc<AtomicU64>)>,

    /// #477: the pipelined downloader. Every `GetBlocks` / `GetHeaders` this
    /// manager sends is recorded in it (answers are attributed by order), and
    /// every answer passes through it. Leaf lock: never held across an await,
    /// and no other lock is taken while it is held.
    pipeline: parking_lot::Mutex<BlockPipeline>,

    /// The peers and the fork-point verdict of the last sync tick, so an
    /// answer can issue the next window without waiting for the next tick.
    pipeline_peers: parking_lot::Mutex<(Vec<PipelinePeerHandle>, bool)>,
}

/// A connected peer as the pipeline sees it, and the handle to send to it.
pub type PipelinePeerHandle = (PipelinePeer, Arc<Peer>);

/// What a `Blocks` message turned out to be (#477).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlocksReceipt {
    /// It answered a pipeline window: its blocks went through the pipeline's
    /// reorder buffer, and only what is contiguous above the applied tip is in
    /// [`SyncManager::drain_validated_blocks`].
    pub pipelined: bool,
    /// Blocks of the message the pipeline had not seen (pipelined only).
    pub new_blocks: usize,
    /// Blocks in the message as received.
    pub received: usize,
}

/// What one pipeline round did.
#[derive(Debug, Default)]
pub struct PipelineDrive {
    /// Requests put on the wire.
    pub sent: usize,
    /// Peers whose oldest request went unanswered for their adaptive timeout:
    /// the caller charges them as it does a sync timeout.
    pub timed_out: Vec<PeerId>,
}

#[derive(Debug, Clone)]
pub struct SyncConfig {
    /// Maximum concurrent block downloads
    pub max_concurrent_downloads: usize,

    /// Block request timeout
    pub request_timeout: Duration,

    /// Maximum retries for a block
    pub max_retries: u32,

    /// Batch size for header downloads
    pub header_batch_size: u32,

    /// Batch size for block downloads  
    pub block_batch_size: u32,

    /// Sync interval
    pub sync_interval: Duration,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            max_concurrent_downloads: 16,
            request_timeout: Duration::from_secs(30),
            max_retries: 3,
            // Small batches so a sync RESPONSE stays close to gossip frame size.
            // Cross-region (nyc1↔fra1) the large 128-block / 2000-header responses
            // were lost on the wire (rpc-1 served in 4ms but the follower never
            // received them and timed out), while single-block gossip frames
            // delivered fine. Keeping responses tiny lets a lagging node catch a
            // gap over the same path that already carries gossip. Concurrency
            // (16 in-flight) preserves throughput despite the small per-batch size.
            header_batch_size: 64,
            // Blocks per GetBlocks request. Kept modest: large responses over a
            // cross-region link break the connection (observed: a batch of 128 to
            // a producer over the WAN → "Broken pipe", zero blocks synced). 32 is
            // a safe step up from the old 8 for throughput without over-large
            // responses; deep catch-up throughput comes from the resilient
            // multi-peer + correct-target driver, not from oversized batches.
            block_batch_size: 32,
            sync_interval: Duration::from_secs(1),
        }
    }
}

impl SyncManager {
    pub fn new(config: SyncConfig) -> Self {
        Self {
            config,
            state: Arc::new(RwLock::new(SyncState::Idle)),
            current_height: Arc::new(RwLock::new(0)),
            target_height: Arc::new(RwLock::new(0)),
            header_queue: Arc::new(RwLock::new(VecDeque::new())),
            block_queue: Arc::new(RwLock::new(VecDeque::new())),
            pending_headers: Arc::new(RwLock::new(HashMap::new())),
            pending_blocks: Arc::new(RwLock::new(HashMap::new())),
            last_block_anchor_height: Arc::new(AtomicU64::new(0)),
            downloaded_headers: Arc::new(RwLock::new(Vec::new())),
            downloaded_blocks: Arc::new(RwLock::new(Vec::new())),
            last_header_hash: Arc::new(RwLock::new(None)),
            last_requested_header: Arc::new(RwLock::new(None)),
            local_height: None,
            pba_hardening: citrate_consensus::hardening::PbaHardening::from_process(),
            clock_offset_ms: None,
            virtual_clock: None,
            pipeline: parking_lot::Mutex::new(BlockPipeline::new(
                PipelineConfig::default(),
                Instant::now(),
            )),
            pipeline_peers: parking_lot::Mutex::new((Vec::new(), true)),
        }
    }

    /// Replace the pipeline's tunables (tests and simulations).
    pub fn with_pipeline_config(self, config: PipelineConfig) -> Self {
        let now = self.now();
        *self.pipeline.lock() = BlockPipeline::new(config, now);
        self
    }

    /// Run on a fully simulated clock: `origin + ms` milliseconds. For a
    /// network simulation that models link latency and bandwidth, where the
    /// real time a test takes is not the time the simulated node sees.
    pub fn with_virtual_clock(mut self, origin: Instant, ms: Arc<AtomicU64>) -> Self {
        self.virtual_clock = Some((origin, ms));
        let now = self.now();
        let config = self.pipeline.lock().config().clone();
        *self.pipeline.lock() = BlockPipeline::new(config, now);
        self
    }

    /// Age requests on the monotonic clock plus `offset` milliseconds, so a
    /// simulated network's request timeouts follow its own time.
    pub fn with_clock_offset(mut self, offset: Arc<AtomicU64>) -> Self {
        self.clock_offset_ms = Some(offset);
        self
    }

    fn now(&self) -> Instant {
        if let Some((origin, ms)) = &self.virtual_clock {
            let at = Duration::from_millis(ms.load(Ordering::Relaxed));
            return origin.checked_add(at).unwrap_or(*origin);
        }
        let offset = self
            .clock_offset_ms
            .as_ref()
            .map(|o| o.load(Ordering::Relaxed))
            .unwrap_or(0);
        let now = Instant::now();
        now.checked_add(Duration::from_millis(offset))
            .unwrap_or(now)
    }

    /// The PBA-R2 hardening activation this instance enforces.
    pub fn pba_hardening(&self) -> citrate_consensus::hardening::PbaHardening {
        self.pba_hardening
    }

    /// Override the PBA-R2 hardening activation (tests / isolated devnets).
    pub fn with_pba_hardening(
        mut self,
        hardening: citrate_consensus::hardening::PbaHardening,
    ) -> Self {
        self.pba_hardening = hardening;
        self
    }

    /// Wire this node's own applied-chain height so sync completion is judged
    /// against what the node actually HOLDS, not what it was last handed.
    pub fn with_local_height(mut self, handle: Arc<AtomicU64>) -> Self {
        self.local_height = Some(handle);
        self
    }

    /// This node's applied height, when the handle is wired.
    fn applied_height(&self) -> Option<u64> {
        self.local_height
            .as_ref()
            .map(|h| h.load(Ordering::Relaxed))
    }

    /// Is the node genuinely synced to `target`?
    ///
    /// **Wedge #85.** The height of the last block RECEIVED is not evidence of
    /// having synced to it. A node sitting at applied height 54,600 receives the
    /// live tip at 56,128 by gossip; pre-fix this set `current_height = 56_128`
    /// and, since `56_128 >= target`, declared "Synchronization complete" — so
    /// the node stopped requesting the 54,601..56,127 backlog it was missing.
    /// Those tip blocks were then dropped by admission (their parents were
    /// absent) and never persisted, so `drive_drain` had nothing to walk either.
    /// The node reported itself synced, served "Sending 0 blocks" to peers, and
    /// its applied tip never moved again.
    ///
    /// Completion is therefore judged against the node's OWN applied height when
    /// that is known. Falls back to the old behaviour when unwired, so a
    /// `SyncManager` without the handle is unchanged.
    pub(crate) fn sync_is_complete(local: Option<u64>, last_seen: u64, target: u64) -> bool {
        match local {
            Some(applied) => applied >= target,
            None => last_seen >= target,
        }
    }

    /// Get current sync state
    pub async fn get_state(&self) -> SyncState {
        self.state.read().await.clone()
    }

    /// Check if synced
    pub async fn is_synced(&self) -> bool {
        matches!(*self.state.read().await, SyncState::Synced)
    }

    /// Start synchronization
    pub async fn start_sync(&self, peer_height: u64, peer_hash: Hash) -> Result<(), NetworkError> {
        let current = *self.current_height.read().await;

        // Raise the target to the HIGHEST head any peer has advertised — never
        // lower it. Each connected peer's Hello/HelloAck drives one start_sync
        // with THAT peer's advertised applied tip. A peer wedged (or genuinely
        // lagging) at a low applied tip advertises a low head; if we let its
        // Hello overwrite `target_height`, the target collapses from the real
        // producer head (~73k) to that low value, `handle_blocks` then sees
        // `last_height >= target` and declares "Synchronization complete" at the
        // low height, and the drain stops — the fresh-node wedge-at-7 bug
        // (handoffs/NODE_FRESH_SYNC_WEDGE_2026-07-19.md). On a peer-to-peer
        // fleet this is self-reinforcing: nodes wedged at N advertise N to each
        // other and cap each other's targets. Taking the max keeps the target at
        // the best-known head so the drain continues to the real tip, and lets a
        // wedged node recover the moment any peer advertises a higher head.
        let target = (*self.target_height.read().await).max(peer_height);

        if target <= current {
            *self.state.write().await = SyncState::Synced;
            return Ok(());
        }

        *self.target_height.write().await = target;

        // Start with header download
        *self.state.write().await = SyncState::DownloadingHeaders {
            from: peer_hash,
            target_height: target,
            progress: 0.0,
        };

        info!("Starting sync from height {} to {}", current, target);

        // Queue initial header requests
        self.queue_header_downloads(peer_hash, target.saturating_sub(current))
            .await;

        Ok(())
    }

    /// Raise the sync target to at least `height` (never lowers it), WITHOUT the
    /// side effects of `start_sync`.
    ///
    /// The 2s driver loop calls this every tick from the best peer's advertised
    /// head. `start_sync` cannot be used there: it resets the state to
    /// `DownloadingHeaders` and re-queues header downloads on every call, so
    /// driving it each tick leaves the node perpetually "starting" and it never
    /// settles into block download (observed: 0 blocks imported while `start_sync`
    /// fired 60+ times). The 2s loop already issues `request_headers` /
    /// `request_blocks` anchored on the applied tip, so all this needs to do is
    /// keep `target_height` at the real head — otherwise `handle_blocks` sees
    /// `last_height >= target` (target 0) and declares "Synchronization complete"
    /// after every batch, wedging a fresh node a few blocks in.
    pub async fn set_target(&self, height: u64) {
        let mut t = self.target_height.write().await;
        if height > *t {
            *t = height;
        }
    }

    /// Queue header downloads
    async fn queue_header_downloads(&self, from: Hash, count: u64) {
        let mut queue = self.header_queue.write().await;

        // Add to queue in batches
        let batches = count.div_ceil(self.config.header_batch_size as u64);

        for _ in 0..batches.min(10) {
            queue.push_back(from);
        }
    }

    /// Process header download request. `from_height` is the height of `from`
    /// (the pipeline attributes the answer by it).
    pub async fn request_headers(
        &self,
        peer: &Peer,
        from: Hash,
        from_height: u64,
    ) -> Result<(), NetworkError> {
        let peer_id = peer.info.read().await.id.clone();

        // Check if already pending
        if self.pending_headers.read().await.contains_key(&from) {
            return Ok(());
        }

        // Respect concurrency: don't exceed max pending
        if self.pending_headers.read().await.len() >= self.config.max_concurrent_downloads {
            return Ok(());
        }

        // Send request
        peer.send(NetworkMessage::GetHeaders {
            from,
            count: self.config.header_batch_size,
        })
        .await?;

        // Track request
        let now = self.now();
        self.pipeline
            .lock()
            .note_headers_request(&peer_id, from, from_height, now);
        self.pending_headers.write().await.insert(
            from,
            BlockRequest {
                hash: from,
                peer_id,
                requested_at: now,
                retries: 0,
            },
        );

        // Update last requested header
        *self.last_requested_header.write().await = Some(from);

        Ok(())
    }

    /// Height of the anchor on the most recent `GetBlocks` we sent (#156).
    pub fn last_block_anchor_height(&self) -> u64 {
        self.last_block_anchor_height.load(Ordering::Relaxed)
    }

    /// Process block download request.
    ///
    /// `from_height` is the height of `from`, recorded so a response can be
    /// judged against the anchor that produced it (#156).
    ///
    /// `Ok(true)` when a `GetBlocks` was sent; `Ok(false)` when it was not
    /// because a request for `from` is already pending or the in-flight cap is
    /// reached. Callers that track "what did I ask, and whom" must act only on
    /// `Ok(true)`.
    pub async fn request_blocks(
        &self,
        peer: &Peer,
        from: Hash,
        from_height: u64,
    ) -> Result<bool, NetworkError> {
        self.send_block_request(peer, from, from_height, true).await
    }

    async fn send_block_request(
        &self,
        peer: &Peer,
        from: Hash,
        from_height: u64,
        driver: bool,
    ) -> Result<bool, NetworkError> {
        let peer_id = peer.info.read().await.id.clone();

        // Check if already pending
        if self.pending_blocks.read().await.contains_key(&from) {
            return Ok(false);
        }

        if self.pending_blocks.read().await.len() >= self.config.max_concurrent_downloads {
            return Ok(false);
        }

        // Send request
        peer.send(NetworkMessage::GetBlocks {
            from,
            count: self.config.block_batch_size,
            step: 1,
        })
        .await?;

        // Track request. The pipeline keeps every request to this peer in
        // order, its own and these, to tell whose answer a message is.
        let now = self.now();
        self.pipeline
            .lock()
            .note_other_blocks_request(&peer_id, from_height, now);
        self.pending_blocks.write().await.insert(
            from,
            BlockRequest {
                hash: from,
                peer_id,
                requested_at: now,
                retries: 0,
            },
        );
        if driver {
            self.last_block_anchor_height
                .store(from_height, Ordering::Relaxed);
        }

        Ok(true)
    }

    /// How long a sent request stays pending before [`Self::check_timeouts`]
    /// retires it.
    pub fn request_timeout(&self) -> Duration {
        self.config.request_timeout
    }

    /// A `GetBlocks` sent for missing-parent recovery, not by the sync driver:
    /// pending and de-duplicated like any request, but it leaves
    /// [`Self::last_block_anchor_height`] (the driver's own anchor, which its
    /// stale-answer check and serve scoring read) alone.
    pub async fn request_blocks_for_recovery(
        &self,
        peer: &Peer,
        from: Hash,
        from_height: u64,
    ) -> Result<bool, NetworkError> {
        self.send_block_request(peer, from, from_height, false)
            .await
    }

    /// Handle received headers
    ///
    /// WP-H.4: Headers are validated for height monotonicity before storage.
    pub async fn handle_headers(
        &self,
        from_peer: &PeerId,
        headers: Vec<BlockHeader>,
    ) -> Result<(), NetworkError> {
        // A response from a sync peer answers OUR in-flight header request to
        // THAT peer, REGARDLESS of its contents. Retire the responding peer's
        // pending header requests up front — this covers (a) an EMPTY "you're
        // already at my tip" batch, previously early-returned *before*
        // retirement, and (b) a batch whose first header's selected-parent does
        // not exactly equal the requested `from` (a multi-producer GhostDAG
        // sibling, since both the anchor and the server resolve `from` through
        // the last-writer-wins height index). Either case used to leave a
        // phantom `pending_headers` entry that `check_timeouts` then flagged as
        // a FALSE timeout, dropping the responding peer — the mechanism that
        // isolated a bootnode from its only block source and split-brained the
        // fleet. Any still-needed request is re-issued on the next 2s sync tick.
        //
        // CHAIN-B-A008: retirement is now keyed by the RESPONDING PEER. The
        // pre-fix code did a wholesale `clear()` that retired requests
        // outstanding against EVERY peer, so one attacker emitting empty
        // `Headers` frames retired honest peers' requests too and `check_timeouts`
        // could never observe a real timeout — disabling the entire sync-peer
        // penalty/eviction escalation. A response from peer X now only clears X's
        // entries (`BlockRequest.peer_id` is set from the same `peer.info.id` the
        // rx loop uses as `pid`), leaving other peers' requests to time out
        // normally.
        self.pending_headers
            .write()
            .await
            .retain(|_, req| req.peer_id != *from_peer);
        // #477: the pipeline reads each peer's header chain from its answers.
        // A batch that is not strictly ascending is no chain at all: it still
        // answers the request (empty).
        {
            let ascending = headers.windows(2).all(|w| match w {
                [a, b] => b.height > a.height,
                _ => true,
            });
            let chain: Vec<(u64, Hash)> = if ascending {
                headers.iter().map(|h| (h.height, h.block_hash)).collect()
            } else {
                Vec::new()
            };
            let now = self.now();
            self.pipeline.lock().on_headers(from_peer, &chain, now);
        }
        if headers.is_empty() {
            return Ok(());
        }

        // Validate header height monotonicity
        for window in headers.windows(2) {
            let [prev, next] = window else { continue };
            if next.height <= prev.height {
                warn!(
                    "SYNC_REJECT: non-monotonic header heights ({} -> {})",
                    prev.height, next.height
                );
                return Err(NetworkError::ProtocolError(
                    "non-monotonic header heights in sync response".into(),
                ));
            }
        }

        let count = headers.len();
        // Safety: non-empty guaranteed by early return above
        let (first, last) = match (headers.first(), headers.last()) {
            (Some(f), Some(l)) => (f, l),
            _ => return Ok(()),
        };
        let first_height = first.height;
        let last_height = last.height;
        let first_hash = first.block_hash;
        let last_hash = last.block_hash;
        // (Pending retirement already done unconditionally at the top of this
        // function — see the comment there.)

        // Store validated headers, bounded by BYTES.
        // CHAIN-B-A004: `downloaded_headers` was previously an unbounded `Vec`
        // that every inbound `Headers` message extended and nothing ever
        // drained — a single peer could drive the node to OOM at ~200 MB/s by
        // streaming solicited-looking header batches. Cap the retained heap by
        // an estimated byte budget and drop the OLDEST headers first (FIFO):
        // the un-consumed tail is always re-derivable from a fresh request.
        //
        // r1007 (2026-11-14): while block download is driven from the applied
        // tip, the 2 s tick re-requests the same window, and nothing drains this
        // buffer until a batch reaches the target. A node stuck at 1552 held the
        // same 64 headers thousands of times and evicted on every batch. Keep
        // each (hash, height) once, and nothing the node has already applied.
        {
            let mut dl = self.downloaded_headers.write().await;
            let applied = self.applied_height();
            if let Some(a) = applied {
                dl.retain(|h| h.height > a);
            }
            let mut held: HashSet<(Hash, u64)> =
                dl.iter().map(|h| (h.block_hash, h.height)).collect();
            dl.extend(headers.into_iter().filter(|h| {
                applied.is_none_or(|a| h.height > a) && held.insert((h.block_hash, h.height))
            }));
            let mut total: usize = dl.iter().map(estimated_header_bytes).sum();
            if total > MAX_DOWNLOADED_HEADERS_BYTES {
                let mut drop_count = 0usize;
                for h in dl.iter() {
                    if total <= MAX_DOWNLOADED_HEADERS_BYTES {
                        break;
                    }
                    total = total.saturating_sub(estimated_header_bytes(h));
                    drop_count = drop_count.saturating_add(1);
                }
                if drop_count > 0 {
                    warn!(
                        "SYNC_CAP: downloaded_headers over {} bytes, evicting {} oldest headers",
                        MAX_DOWNLOADED_HEADERS_BYTES, drop_count
                    );
                    dl.drain(0..drop_count);
                }
            }
        }

        // Update progress
        let current = *self.current_height.read().await;
        let target = *self.target_height.read().await;
        // Guard against u64 underflow: a peer on a shorter/sibling branch can
        // answer with `target`/`last_height` at or below `current` (e.g. during
        // a fork or reorg). With release `overflow-checks = true` a bare
        // subtraction panics the sync worker thread (previously observed here as
        // "attempt to subtract with overflow"). Saturate, and guard the
        // denominator so an at-tip peer reports 100% rather than dividing by 0.
        let span = target.saturating_sub(current);
        let done = last_height.saturating_sub(current);
        let progress = if span == 0 {
            100.0
        } else {
            (done as f32 / span as f32) * 100.0
        };

        *self.state.write().await = SyncState::DownloadingHeaders {
            from: first_hash,
            target_height: target,
            progress,
        };

        info!(
            "Downloaded {} headers (height {}-{}), progress: {:.1}%",
            count, first_height, last_height, progress
        );

        // Update last header hash
        *self.last_header_hash.write().await = Some(last_hash);

        // Transition to block download if headers complete
        if last_height >= target {
            self.start_block_download().await?;
        }

        Ok(())
    }

    /// Handle received blocks with full validation before import.
    ///
    /// WP-H.4: The old implementation stored blocks in memory without any
    /// validation and marked Synced based on height alone. An attacker could
    /// feed garbage blocks to a syncing node, making it believe it was synced
    /// while holding no valid chain data. Now each block is validated:
    ///
    /// 1. Hash integrity (covers header + commitment roots)
    /// 2. Signature verification (proposer key bound to block hash)
    /// 3. tx_root consistency (recomputed from transactions)
    ///
    /// Only validated blocks are stored and count toward progress.
    ///
    /// #477: validated blocks then pass through the pipeline. An answer to a
    /// pipeline window is held there until the windows below it arrive; what
    /// [`Self::drain_validated_blocks`] then returns is contiguous above the
    /// applied tip, in height order. Any other message's validated blocks are
    /// returned unchanged.
    pub async fn handle_blocks(
        &self,
        from_peer: &PeerId,
        blocks: Vec<Block>,
    ) -> Result<BlocksReceipt, NetworkError> {
        // Retire the RESPONDING peer's pending block requests up front — a
        // response answers our in-flight request to that peer regardless of
        // contents (empty batch, or a batch whose first block's selected-parent
        // differs from the requested `from` on a multi-producer DAG). See the
        // matching note in `handle_headers`; leaving a phantom pending entry is
        // what false-timed-out the sole block source and isolated the node.
        //
        // CHAIN-B-A008: keyed by peer (was a wholesale `clear()`), so one peer's
        // (or an attacker's) response can no longer retire another peer's
        // outstanding request and neuter `check_timeouts`.
        self.pending_blocks
            .write()
            .await
            .retain(|_, req| req.peer_id != *from_peer);
        let raw = match (blocks.first(), blocks.last()) {
            (Some(f), Some(l)) => Some((
                (f.header.height, f.header.block_hash),
                (l.header.height, l.header.block_hash),
            )),
            _ => None,
        };
        let received = blocks.len();
        if blocks.is_empty() {
            let now = self.now();
            let outcome = self
                .pipeline
                .lock()
                .on_blocks(from_peer, None, Vec::new(), now);
            return Ok(BlocksReceipt {
                pipelined: outcome.is_pipeline(),
                new_blocks: 0,
                received,
            });
        }

        let total = blocks.len();
        // Safety: non-empty guaranteed by early return above
        let first_height = match blocks.first() {
            Some(b) => b.header.height,
            None => return Ok(BlocksReceipt::default()),
        };
        // (Pending retirement already done unconditionally at the top of this
        // function — see the comment there.)
        let mut validated = Vec::with_capacity(total);
        let mut rejected = 0usize;

        // The wall clock, plus a simulation's clock offset (none in a node), so
        // a simulated network that stamps blocks with its own time judges them
        // against that time (r1007 G9: the drift is 15 s, not 900 s).
        let offset_secs = self
            .clock_offset_ms
            .as_ref()
            .map(|o| o.load(Ordering::Relaxed) / 1_000)
            .unwrap_or(0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_add(offset_secs);
        for block in blocks {
            // 0. PBA-L1b-003: the same wall-clock future bound gossip applies.
            // This path (which also receives unsolicited `Blocks`) skipped it,
            // so a u64::MAX-timestamp block entered via sync. Local policy,
            // not a validity rule: a block rejected now is accepted once its
            // time arrives.
            if !citrate_consensus::hardening::within_future_drift(block.header.timestamp, now) {
                warn!(
                    "SYNC_REJECT: block height={} timestamp {} is beyond now+{}s",
                    block.header.height,
                    block.header.timestamp,
                    citrate_consensus::hardening::MAX_FUTURE_BLOCK_DRIFT_SECS
                );
                rejected = rejected.saturating_add(1);
                continue;
            }

            // 1. Verify canonical hash integrity
            if !block.verify_hash_for(self.pba_hardening) {
                warn!(
                    "SYNC_REJECT: block height={} hash mismatch (tampered commitment roots)",
                    block.header.height
                );
                rejected = rejected.saturating_add(1);
                continue;
            }

            // 2. Verify block signature
            match crypto::verify_block_signature(&block) {
                Ok(true) => {}
                Ok(false) => {
                    warn!(
                        "SYNC_REJECT: block height={} invalid signature",
                        block.header.height
                    );
                    rejected = rejected.saturating_add(1);
                    continue;
                }
                Err(e) => {
                    warn!(
                        "SYNC_REJECT: block height={} signature error: {}",
                        block.header.height, e
                    );
                    rejected = rejected.saturating_add(1);
                    continue;
                }
            }

            // 3. Verify tx_root consistency. PBA-L1b-002: from the activation
            // height the root commits to every tx's full contents; below it
            // the legacy root (over the wire `tx.hash`) is kept byte-identical.
            let computed_tx_root = citrate_consensus::tx_auth::tx_root_for_height(
                self.pba_hardening,
                block.header.height,
                &block.transactions,
            );
            if block.tx_root != computed_tx_root {
                warn!(
                    "SYNC_REJECT: block height={} tx_root mismatch",
                    block.header.height
                );
                rejected = rejected.saturating_add(1);
                continue;
            }

            validated.push(block);
        }

        if rejected > 0 {
            warn!("Sync validation: {}/{} blocks rejected", rejected, total);
        }

        let accepted = validated.len();
        let now = self.now();
        let outcome = self
            .pipeline
            .lock()
            .on_blocks(from_peer, raw, validated, now);
        let receipt = BlocksReceipt {
            pipelined: outcome.is_pipeline(),
            new_blocks: outcome.new_blocks,
            received,
        };
        let validated = outcome.release;

        if validated.is_empty() {
            return Ok(receipt);
        }

        let last_height = match validated.iter().map(|b| b.header.height).max() {
            Some(h) => h,
            None => return Ok(receipt),
        };

        // Store only validated blocks
        self.downloaded_blocks.write().await.extend(validated);

        // Update progress.
        //
        // #146 — EVERY term here saturates, and the reason is not cosmetic. This
        // is a percentage for a log line, and an unguarded `last_height - current`
        // PANICKED the tokio task that owns the node's entire inbound message
        // loop (release builds set `overflow-checks = true`). That task is the one
        // serving GetBlocks/GetHeaders, admitting synced blocks, and driving the
        // applied tip, so one underflow here silently and permanently stopped the
        // node from processing any network message at all — while the process
        // stayed up, kept its peers, kept answering eth_syncing with a correct
        // "36k behind", and burned 0% CPU. No crash record, no restart loop:
        // exactly the "genuinely idle" cold-sync stall reported from the fleet.
        // A restart bought one more batch, until the next underflow.
        //
        // `current` is our APPLIED height (set below, and by #135), while
        // `last_height` is only the height of the last block a peer HANDED us, so
        // `last_height < current` is ordinary traffic, not an anomaly: a response
        // to a stale anchor, a sibling group on a shorter branch, or simply
        // `drive_drain` walking the applied tip past the batch in flight. The
        // identical guard already exists in `handle_headers` (added when this
        // very panic was seen there); it was never mirrored here.
        let current = *self.current_height.read().await;
        let target = *self.target_height.read().await;
        let span = target.saturating_sub(current);
        let done = last_height.saturating_sub(current);
        let progress = if span == 0 {
            100.0
        } else {
            (done as f32 / span as f32) * 100.0
        };

        *self.state.write().await = SyncState::DownloadingBlocks {
            from_height: current,
            to_height: target,
            progress,
        };

        // Advance progress against the node's OWN applied height when known —
        // `last_height` is only the height of the last block handed to us, and
        // recording it here is what let a node with a gap believe it was caught
        // up (wedge #85, see `sync_is_complete`).
        *self.current_height.write().await = self.applied_height().unwrap_or(last_height);

        info!(
            "Validated and imported {}/{} blocks (height {}-{}), progress: {:.1}%",
            accepted, total, first_height, last_height, progress
        );

        // Check if sync complete — against our OWN chain, not the last block seen.
        if Self::sync_is_complete(self.applied_height(), last_height, target) {
            *self.state.write().await = SyncState::Synced;
            info!(
                "Synchronization complete at height {}",
                self.applied_height().unwrap_or(last_height)
            );
        }

        Ok(receipt)
    }

    /// #477: one pipeline round from the sync tick. `applied` is the node's
    /// applied tip; `peers` every connected peer with the head it advertises
    /// and whether it may be asked at all; `following_tip` is false while a
    /// fork-point search runs (the pipeline then plans nothing). The peers
    /// are kept for [`Self::pipeline_on_answer`].
    pub async fn pipeline_tick(
        &self,
        applied: (Hash, u64),
        peers: Vec<PipelinePeerHandle>,
        following_tip: bool,
    ) -> PipelineDrive {
        *self.pipeline_peers.lock() = (peers, following_tip);
        self.pipeline_drive(applied).await
    }

    /// #477: issue on answer. Called after a `Blocks` or `Headers` message is
    /// handled, so the next window goes out without waiting for the tick.
    pub async fn pipeline_on_answer(&self, applied: (Hash, u64)) -> PipelineDrive {
        self.pipeline_drive(applied).await
    }

    async fn pipeline_drive(&self, applied: (Hash, u64)) -> PipelineDrive {
        let target = *self.target_height.read().await;
        let (peers, following_tip) = {
            let guard = self.pipeline_peers.lock();
            (guard.0.clone(), guard.1)
        };
        let views: Vec<PipelinePeer> = peers.iter().map(|(v, _)| v.clone()).collect();
        let now = self.now();
        let (requests, polled) = {
            let mut pl = self.pipeline.lock();
            pl.set_target(target);
            pl.observe_applied(applied, now);
            let polled = pl.poll(now);
            let requests = pl.plan(now, &views, following_tip);
            (requests, polled)
        };
        if !polled.flushed.is_empty() {
            warn!(
                "SYNCPIPE stall: applied tip held at {} with {} blocks waiting; handing them to \
                 admission and re-planning from the tip",
                applied.1,
                polled.flushed.len()
            );
            self.downloaded_blocks.write().await.extend(polled.flushed);
        }
        let mut out = PipelineDrive {
            sent: 0,
            timed_out: polled.timed_out,
        };
        for request in requests {
            let Some(peer) = peers
                .iter()
                .find(|(v, _)| v.id == *request.peer())
                .map(|(_, p)| p.clone())
            else {
                let now = self.now();
                self.pipeline.lock().send_failed(request.peer(), now);
                continue;
            };
            let message = match &request {
                PipelineRequest::Blocks { anchor, count, .. } => NetworkMessage::GetBlocks {
                    from: *anchor,
                    count: *count,
                    step: 1,
                },
                PipelineRequest::Headers { from, count, .. } => NetworkMessage::GetHeaders {
                    from: *from,
                    count: *count,
                },
            };
            if peer.send(message).await.is_ok() {
                out.sent = out.sent.saturating_add(1);
            } else {
                let now = self.now();
                self.pipeline.lock().send_failed(request.peer(), now);
                if !out.timed_out.contains(request.peer()) {
                    out.timed_out.push(request.peer().clone());
                }
            }
        }
        out
    }

    /// Whether the pipeline is doing the downloading this round (the legacy
    /// tick request stands down while it is).
    pub fn pipeline_active(&self) -> bool {
        self.pipeline.lock().active()
    }

    /// The pipeline's counters (logs, tests).
    pub fn pipeline_stats(&self) -> crate::sync_pipeline::PipelineStats {
        self.pipeline.lock().stats()
    }

    /// Per-peer figures (logs, status).
    pub fn pipeline_peer_figures(&self) -> Vec<crate::sync_pipeline::PeerFigures> {
        let now = self.now();
        self.pipeline.lock().peer_figures(now)
    }

    /// Start block download phase
    // LOCK ORDERING: acquires current_height, target_height, state sequentially (dropped between),
    // then holds downloaded_headers (read) + block_queue (write) simultaneously — Level 2.
    // Safe: no reverse ordering (block_queue -> downloaded_headers) exists anywhere.
    async fn start_block_download(&self) -> Result<(), NetworkError> {
        let current = *self.current_height.read().await;
        let target = *self.target_height.read().await;

        *self.state.write().await = SyncState::DownloadingBlocks {
            from_height: current,
            to_height: target,
            progress: 0.0,
        };

        info!(
            "Starting block download from height {} to {}",
            current, target
        );

        // Queue block downloads based on headers
        let mut headers = self.downloaded_headers.write().await;
        let mut block_queue = self.block_queue.write().await;

        // Queue blocks from downloaded headers
        for header in headers.iter().take(self.config.max_concurrent_downloads) {
            block_queue.push_back(header.block_hash);
        }

        debug!("Queued {} blocks for download", block_queue.len());

        // CHAIN-B-A004: drain the header buffer once consumed so it cannot
        // accumulate across sync ticks. Any header still needed is re-requested
        // from the node's current tip on the next tick.
        headers.clear();

        Ok(())
    }

    /// Check for timed out requests
    pub async fn check_timeouts(&self) -> Vec<(Hash, PeerId)> {
        let mut timed_out: Vec<(Hash, PeerId)> = Vec::new();
        let now = self.now();

        // Check header requests
        {
            let mut to_remove: Vec<Hash> = Vec::new();
            let pending = self.pending_headers.read().await;
            for (hash, request) in pending.iter() {
                if now.duration_since(request.requested_at) > self.config.request_timeout {
                    timed_out.push((*hash, request.peer_id.clone()));
                    to_remove.push(*hash);
                }
            }
            drop(pending);
            if !to_remove.is_empty() {
                let mut pending = self.pending_headers.write().await;
                for h in to_remove {
                    pending.remove(&h);
                }
            }
        }

        // Check block requests
        {
            let mut to_remove: Vec<Hash> = Vec::new();
            let pending = self.pending_blocks.read().await;
            for (hash, request) in pending.iter() {
                if now.duration_since(request.requested_at) > self.config.request_timeout {
                    timed_out.push((*hash, request.peer_id.clone()));
                    to_remove.push(*hash);
                }
            }
            drop(pending);
            if !to_remove.is_empty() {
                let mut pending = self.pending_blocks.write().await;
                for h in to_remove {
                    pending.remove(&h);
                }
            }
        }

        if !timed_out.is_empty() {
            warn!("Sync requests timed out: {} items", timed_out.len());
        }

        timed_out
    }

    /// Get sync progress
    pub async fn get_progress(&self) -> (u64, u64, f32) {
        let current = *self.current_height.read().await;
        let target = *self.target_height.read().await;

        let progress = if target > current {
            ((current as f32 / target as f32) * 100.0).min(100.0)
        } else {
            100.0
        };

        (current, target, progress)
    }

    /// Last received header hash (if any)
    pub async fn last_received_header(&self) -> Option<Hash> {
        *self.last_header_hash.read().await
    }

    /// Last requested header hash (if any)
    pub async fn last_requested_header(&self) -> Option<Hash> {
        *self.last_requested_header.read().await
    }

    /// Current pending counts (headers, blocks)
    pub async fn pending_counts(&self) -> (usize, usize) {
        (
            self.pending_headers.read().await.len(),
            self.pending_blocks.read().await.len(),
        )
    }

    /// Drain all validated blocks that have been downloaded and verified.
    ///
    /// WP-H.5: The sync manager validates blocks on receipt (WP-H.4) but
    /// stores them in memory. The node must periodically drain these and
    /// persist them to the chain store / DAG. This method returns all
    /// validated blocks and clears the internal buffer.
    pub async fn drain_validated_blocks(&self) -> Vec<Block> {
        let mut blocks = self.downloaded_blocks.write().await;
        std::mem::take(&mut *blocks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_peer(id: &str) -> (Peer, tokio::sync::mpsc::Receiver<NetworkMessage>) {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let (_in_tx, in_rx) = tokio::sync::mpsc::channel(1);
        let info = crate::peer::PeerInfo::new(
            PeerId::new(id.to_string()),
            "127.0.0.1:1".parse().expect("addr"),
            crate::peer::Direction::Outbound,
        );
        (Peer::new(info, tx, in_rx), rx)
    }

    /// `request_blocks` says whether it actually sent: a second request for a
    /// pending anchor, or one past the in-flight cap, is not sent and reports
    /// `Ok(false)`, so the caller does not record it as asked.
    #[tokio::test]
    async fn request_blocks_reports_whether_it_sent() {
        let sync = SyncManager::new(SyncConfig {
            max_concurrent_downloads: 2,
            ..SyncConfig::default()
        });
        let (a, mut a_rx) = test_peer("peer-a");
        let (b, mut b_rx) = test_peer("peer-b");
        let h = |n: u8| Hash::new([n; 32]);
        assert!(sync.request_blocks(&a, h(1), 1).await.expect("send"));
        assert!(matches!(
            a_rx.try_recv(),
            Ok(NetworkMessage::GetBlocks { .. })
        ));
        // Same anchor, other peer: suppressed, nothing on the wire.
        assert!(!sync.request_blocks(&b, h(1), 1).await.expect("send"));
        assert!(b_rx.try_recv().is_err());
        assert!(sync.request_blocks(&b, h(2), 2).await.expect("send"));
        assert!(b_rx.try_recv().is_ok());
        // In-flight cap (2) reached.
        assert!(!sync.request_blocks(&a, h(3), 3).await.expect("send"));
        assert!(a_rx.try_recv().is_err());
        assert_eq!(
            sync.last_block_anchor_height(),
            2,
            "a suppressed request records nothing"
        );
    }

    #[tokio::test]
    async fn test_sync_state_transitions() {
        let sync = SyncManager::new(SyncConfig::default());

        // Initially idle
        assert_eq!(sync.get_state().await, SyncState::Idle);

        // Start sync
        sync.start_sync(100, Hash::default()).await.unwrap();

        // Should be downloading headers
        match sync.get_state().await {
            SyncState::DownloadingHeaders { target_height, .. } => {
                assert_eq!(target_height, 100);
            }
            _ => panic!("Expected DownloadingHeaders state"),
        }
    }

    /// Wedge regression: a later `start_sync` from a peer advertising a LOWER
    /// head must NOT lower the sync target below a higher peer's head. Pre-fix,
    /// `start_sync` overwrote `target_height` with the last caller's height, so a
    /// boot wedged at applied-tip 7 collapsed the target from the producer's ~73k
    /// to 7 and the drain declared "complete" at 7
    /// (handoffs/NODE_FRESH_SYNC_WEDGE_2026-07-19.md).
    #[tokio::test]
    async fn start_sync_target_only_rises_never_lowers() {
        let sync = SyncManager::new(SyncConfig::default());

        // Producer peer advertises the real head.
        sync.start_sync(73_400, Hash::new([1u8; 32])).await.unwrap();
        assert_eq!(*sync.target_height.read().await, 73_400);

        // A boot wedged at applied-tip 7 advertises 7 — must NOT lower the target.
        sync.start_sync(7, Hash::new([2u8; 32])).await.unwrap();
        assert_eq!(
            *sync.target_height.read().await,
            73_400,
            "a low-advertising peer must not lower the sync target"
        );
        // And we must still be draining (not prematurely Synced).
        assert!(
            !sync.is_synced().await,
            "must keep draining toward the real head"
        );

        // A peer advertising an even higher head DOES raise it.
        sync.start_sync(80_000, Hash::new([3u8; 32])).await.unwrap();
        assert_eq!(*sync.target_height.read().await, 80_000);
    }

    #[tokio::test]
    async fn test_sync_progress() {
        let sync = SyncManager::new(SyncConfig::default());

        *sync.current_height.write().await = 50;
        *sync.target_height.write().await = 100;

        let (current, target, progress) = sync.get_progress().await;

        assert_eq!(current, 50);
        assert_eq!(target, 100);
        assert_eq!(progress, 50.0);
    }

    /// Liveness regression: a completed headers response must RETIRE its
    /// pending request, keyed by the served batch's selected-parent (== the
    /// `from` anchor). Pre-fix the entry was never removed, so `check_timeouts`
    /// later flagged the responding peer as dead — the chain of events that let
    /// a bootnode permanently ban its only block source and split-brain the
    /// fleet. The anchor must be GONE from `pending_headers` after handling.
    #[tokio::test]
    async fn handle_headers_retires_pending_request() {
        use crate::PeerId;
        use citrate_consensus::types::{BlockBuilder, PublicKey};

        let sync = SyncManager::new(SyncConfig::default());
        *sync.current_height.write().await = 0;
        *sync.target_height.write().await = 100;

        // The request we sent: GetHeaders { from: anchor }.
        let anchor = Hash::new([9u8; 32]);
        sync.pending_headers.write().await.insert(
            anchor,
            BlockRequest {
                hash: anchor,
                peer_id: PeerId("peer-a".to_string()),
                requested_at: Instant::now(),
                retries: 0,
            },
        );
        assert!(sync.pending_headers.read().await.contains_key(&anchor));

        // The peer answers: the first served header's selected-parent IS the
        // anchor (server resolves `from` to anchor.height+1).
        let served = BlockBuilder::new()
            .parent(anchor)
            .height(5)
            .proposer(PublicKey::new([1; 32]))
            .build_unhashed();
        sync.handle_headers(&PeerId("peer-a".to_string()), vec![served.header])
            .await
            .expect("handle_headers");

        assert!(
            !sync.pending_headers.read().await.contains_key(&anchor),
            "pending headers request must be retired once answered"
        );
    }

    /// Same liveness guarantee for blocks. The pending entry is retired the
    /// moment the peer responds — before per-block validation — so even a batch
    /// that fails validation can never falsely time the peer out.
    #[tokio::test]
    async fn handle_blocks_retires_pending_request() {
        use crate::PeerId;
        use citrate_consensus::types::{BlockBuilder, PublicKey};

        let sync = SyncManager::new(SyncConfig::default());
        *sync.current_height.write().await = 0;
        *sync.target_height.write().await = 100;

        let anchor = Hash::new([4u8; 32]);
        sync.pending_blocks.write().await.insert(
            anchor,
            BlockRequest {
                hash: anchor,
                peer_id: PeerId("peer-b".to_string()),
                requested_at: Instant::now(),
                retries: 0,
            },
        );
        assert!(sync.pending_blocks.read().await.contains_key(&anchor));

        // Unsigned block — fails validation, but the request is still retired.
        let served = BlockBuilder::new()
            .parent(anchor)
            .height(1)
            .proposer(PublicKey::new([1; 32]))
            .build_unhashed();
        let _ = sync
            .handle_blocks(&PeerId("peer-b".to_string()), vec![served])
            .await;

        assert!(
            !sync.pending_blocks.read().await.contains_key(&anchor),
            "pending blocks request must be retired once the peer responds"
        );
    }

    /// Build a block that survives every check in `handle_blocks` — canonical
    /// hash, real ed25519 signature over that hash, and a tx_root consistent
    /// with an empty transaction list. A block that fails validation is dropped
    /// before the progress arithmetic, so the underflow tests below cannot use
    /// the unsigned builders the retirement tests use.
    fn signed_block_at(height: u64) -> Block {
        use citrate_consensus::types::{BlockBuilder, PublicKey};
        let key = crypto::generate_keypair();
        let pubkey = PublicKey::new(key.verifying_key().to_bytes());
        let mut block = BlockBuilder::new()
            .parent(Hash::new([7u8; 32]))
            .height(height)
            .proposer(pubkey)
            .build_unhashed();
        // tx_root over zero transactions, matching handle_blocks' recomputation.
        block.tx_root = citrate_consensus::tx_auth::tx_root_legacy(&[]);
        block.header.block_hash = block.compute_hash();
        block.signature = crypto::sign_block(&block.header.block_hash, &key);
        block
    }

    /// A signed block at `height` on `parent`.
    fn signed_block_on(height: u64, parent: Hash) -> Block {
        use citrate_consensus::types::{BlockBuilder, PublicKey};
        let key = crypto::generate_keypair();
        let pubkey = PublicKey::new(key.verifying_key().to_bytes());
        let mut block = BlockBuilder::new()
            .parent(parent)
            .height(height)
            .proposer(pubkey)
            .build_unhashed();
        block.tx_root = citrate_consensus::tx_auth::tx_root_legacy(&[]);
        block.header.block_hash = block.compute_hash();
        block.signature = crypto::sign_block(&block.header.block_hash, &key);
        block
    }

    fn sent(rx: &mut tokio::sync::mpsc::Receiver<NetworkMessage>) -> Vec<NetworkMessage> {
        let mut out = Vec::new();
        while let Ok(m) = rx.try_recv() {
            out.push(m);
        }
        out
    }

    /// #477, through the manager the node runs: the first round asks headers
    /// and the window above the applied tip; the headers' answer opens more
    /// windows at once (issue on answer), each anchored one height below
    /// itself on the peer's own header; an answer to a higher window is held,
    /// a window the server skipped is asked again, and once it arrives
    /// everything goes to admission in height order.
    #[tokio::test]
    async fn pipeline_rounds_hold_out_of_order_answers_and_re_ask_a_shed_window() {
        use crate::sync_pipeline::PipelinePeer;
        let applied = Arc::new(AtomicU64::new(0));
        let sync = SyncManager::new(SyncConfig::default()).with_local_height(applied.clone());
        sync.set_target(2_000).await;
        let (peer, mut rx) = test_peer("a");
        let peer = Arc::new(peer);
        let pid = PeerId::new("a".to_string());
        let view = PipelinePeer {
            id: pid.clone(),
            head_height: 2_000,
            admissible: true,
        };
        let genesis = Hash::new([1; 32]);
        let mut chain: Vec<Block> = Vec::new();
        let mut parent = genesis;
        for h in 1..=300 {
            let b = signed_block_on(h, parent);
            parent = b.header.block_hash;
            chain.push(b);
        }

        let round = sync
            .pipeline_tick((genesis, 0), vec![(view, peer.clone())], true)
            .await;
        assert_eq!(round.sent, 2);
        assert!(sync.pipeline_active());
        let first = sent(&mut rx);
        assert!(matches!(first[0], NetworkMessage::GetHeaders { from, .. } if from == genesis));
        assert!(matches!(
            first[1],
            NetworkMessage::GetBlocks { from, count: 512, step: 1 } if from == genesis
        ));

        sync.handle_headers(&pid, chain.iter().map(|b| b.header.clone()).collect())
            .await
            .expect("headers");
        let round = sync.pipeline_on_answer((genesis, 0)).await;
        // Three windows (the per-peer cap of 4, with the first one still
        // outstanding) and the next headers: 300 headers are short of the
        // lookahead.
        assert_eq!(round.sent, 4, "windows up to the per-peer cap, at once");
        let anchors: Vec<Hash> = sent(&mut rx)
            .into_iter()
            .filter_map(|m| match m {
                NetworkMessage::GetBlocks { from, .. } => Some(from),
                _ => None,
            })
            .collect();
        let at = |h: usize| chain[h - 1].header.block_hash;
        assert_eq!(anchors, vec![at(64), at(128), at(192)]);

        // The answer to the window anchored at 64 comes first: held.
        let receipt = sync
            .handle_blocks(&pid, chain[63..128].to_vec())
            .await
            .expect("blocks");
        assert!(receipt.pipelined);
        // Heights 64..=128: its anchor group (64) is new here too.
        assert_eq!(receipt.new_blocks, 65);
        assert!(sync.drain_validated_blocks().await.is_empty(), "held");
        // The first window's request was skipped by the server: asked again.
        let _ = sync.pipeline_on_answer((genesis, 0)).await;
        assert!(sent(&mut rx)
            .iter()
            .any(|m| matches!(m, NetworkMessage::GetBlocks { from, .. } if *from == genesis)));
        let receipt = sync
            .handle_blocks(&pid, chain[0..64].to_vec())
            .await
            .expect("blocks");
        assert!(receipt.pipelined);
        let released: Vec<u64> = sync
            .drain_validated_blocks()
            .await
            .iter()
            .map(|b| b.header.height)
            .collect();
        assert_eq!(released, (1..=128).collect::<Vec<u64>>());
        assert_eq!(sync.pipeline_stats().overlapping_requests, 0);
    }

    /// #477: a peer that is not admissible (the eligibility hook) is never
    /// asked, and the pipeline stays out while a fork-point search runs.
    #[tokio::test]
    async fn pipeline_asks_no_inadmissible_peer_and_nothing_off_the_tip() {
        use crate::sync_pipeline::PipelinePeer;
        let sync =
            SyncManager::new(SyncConfig::default()).with_local_height(Arc::new(AtomicU64::new(0)));
        sync.set_target(2_000).await;
        let (peer, mut rx) = test_peer("a");
        let peer = Arc::new(peer);
        let view = PipelinePeer {
            id: PeerId::new("a".to_string()),
            head_height: 2_000,
            admissible: false,
        };
        let genesis = Hash::new([1; 32]);
        let round = sync
            .pipeline_tick((genesis, 0), vec![(view.clone(), peer.clone())], true)
            .await;
        assert_eq!(round.sent, 0);
        let ok = PipelinePeer {
            admissible: true,
            ..view
        };
        let round = sync
            .pipeline_tick((genesis, 0), vec![(ok, peer.clone())], false)
            .await;
        assert_eq!(round.sent, 0);
        assert!(!sync.pipeline_active());
        assert!(sent(&mut rx).is_empty());
    }

    /// RED TEST — #146. The live cold-sync stall reproduced on this box: a
    /// follower at applied height 8,137 with the network tip at ~128,000
    /// received a batch of blocks BELOW its applied tip, and
    ///
    ///     ((last_height - current) as f32 / ...)
    ///
    /// underflowed. Release profile sets `overflow-checks = true`, so it did not
    /// wrap — it PANICKED, on the tokio task that owns the node's whole inbound
    /// message loop. From that instant the node processed no network message
    /// ever again: it stopped serving GetBlocks/GetHeaders, stopped admitting
    /// synced blocks, and its applied tip froze — while the process stayed up
    /// with its peers connected, 0% CPU, and a correct `eth_syncing` (the 2s
    /// tick task lives in a different spawn, and kept issuing requests nobody
    /// was left to answer).
    ///
    /// `last_height < current` is ORDINARY traffic, not corruption: a response
    /// to an anchor we have since walked past, a sibling group on a shorter
    /// branch, or `drive_drain` advancing the applied tip while the batch was in
    /// flight. Any of them was fatal.
    #[tokio::test]
    async fn a_batch_below_our_applied_height_must_not_panic_the_message_loop() {
        let sync = SyncManager::new(SyncConfig::default())
            .with_local_height(Arc::new(AtomicU64::new(8_137)));
        *sync.current_height.write().await = 8_137;
        sync.set_target(128_000).await;

        // The peer answers with a range entirely BELOW our applied tip.
        let batch = vec![signed_block_at(8_000), signed_block_at(8_001)];
        sync.handle_blocks(&crate::PeerId("p".into()), batch)
            .await
            .expect("a behind-us batch is normal traffic, not an error");

        // And the node is still usable afterwards: not wedged into Synced, and
        // still able to take the next batch.
        let ahead = vec![signed_block_at(8_200)];
        sync.handle_blocks(&crate::PeerId("p".into()), ahead)
            .await
            .expect("the manager keeps working after a behind-us batch");
    }

    /// The denominator half of the same guard: a peer at (or below) our own
    /// height makes `target == current`, which must report 100% rather than
    /// divide by zero. Pinned separately so a future edit cannot restore the
    /// numerator guard while dropping this one.
    #[tokio::test]
    async fn a_batch_at_our_target_reports_complete_without_dividing_by_zero() {
        let sync = SyncManager::new(SyncConfig::default())
            .with_local_height(Arc::new(AtomicU64::new(500)));
        *sync.current_height.write().await = 500;
        sync.set_target(500).await;

        sync.handle_blocks(&crate::PeerId("p".into()), vec![signed_block_at(500)])
            .await
            .expect("an at-tip batch is handled");
        assert!(
            sync.is_synced().await,
            "applied == target is genuinely synced"
        );
    }

    /// P1 regression: an EMPTY batch ("you are already at my tip") MUST still
    /// retire the pending request. Pre-fix the `is_empty()` early-return skipped
    /// retirement, so the entry lingered until `check_timeouts` FALSELY flagged
    /// the responding peer — a core driver of the sync-stall / peer-isolation
    /// storm (the node kept requesting from a peer that had nothing new, timed
    /// it out, and dropped its only block source).
    #[tokio::test]
    async fn empty_response_retires_pending() {
        use crate::PeerId;
        let sync = SyncManager::new(SyncConfig::default());
        let ha = Hash::new([7u8; 32]);
        let ba = Hash::new([8u8; 32]);
        sync.pending_headers.write().await.insert(
            ha,
            BlockRequest {
                hash: ha,
                peer_id: PeerId("p".into()),
                requested_at: Instant::now(),
                retries: 0,
            },
        );
        sync.pending_blocks.write().await.insert(
            ba,
            BlockRequest {
                hash: ba,
                peer_id: PeerId("p".into()),
                requested_at: Instant::now(),
                retries: 0,
            },
        );
        sync.handle_headers(&PeerId("p".into()), vec![])
            .await
            .expect("handle empty headers");
        let _ = sync.handle_blocks(&PeerId("p".into()), vec![]).await;
        assert!(
            sync.pending_headers.read().await.is_empty(),
            "an empty header response must retire the pending request"
        );
        assert!(
            sync.pending_blocks.read().await.is_empty(),
            "an empty block response must retire the pending request"
        );
    }

    /// P1 regression: a batch whose first block's selected-parent does NOT equal
    /// the requested anchor (a multi-producer DAG sibling served via the
    /// height index) MUST still retire the pending request. The pre-fix keyed
    /// remove (`remove(first.selected_parent_hash)`) missed, so the entry
    /// lingered forever and false-timed-out the peer.
    #[tokio::test]
    async fn mismatched_first_block_retires_pending() {
        use crate::PeerId;
        use citrate_consensus::types::{BlockBuilder, PublicKey};
        let sync = SyncManager::new(SyncConfig::default());
        *sync.current_height.write().await = 0;
        *sync.target_height.write().await = 100;
        let anchor = Hash::new([3u8; 32]);
        sync.pending_blocks.write().await.insert(
            anchor,
            BlockRequest {
                hash: anchor,
                peer_id: PeerId("p".into()),
                requested_at: Instant::now(),
                retries: 0,
            },
        );
        // First served block's parent is a DIFFERENT hash than the requested
        // anchor — i.e. the height-index successor is a non-selected sibling.
        let served = BlockBuilder::new()
            .parent(Hash::new([99u8; 32]))
            .height(1)
            .proposer(PublicKey::new([1; 32]))
            .build_unhashed();
        let _ = sync.handle_blocks(&PeerId("p".into()), vec![served]).await;
        assert!(
            sync.pending_blocks.read().await.is_empty(),
            "a sibling-first-block response must still retire the pending request"
        );
    }

    /// CHAIN-B-A008 REGRESSION. A response from one peer must retire only THAT
    /// peer's pending requests, never another peer's. The pre-fix code did a
    /// wholesale `pending_*.clear()` on every inbound `Headers`/`Blocks`, so an
    /// attacker emitting empty responses retired honest peers' outstanding
    /// requests and `check_timeouts` could never observe a real timeout —
    /// disabling the whole sync-peer penalty/eviction escalation.
    #[tokio::test]
    async fn response_from_one_peer_does_not_retire_another_peers_request() {
        use crate::PeerId;

        let sync = SyncManager::new(SyncConfig::default());

        // Peer A and peer B each have one outstanding block request.
        let anchor_a = Hash::new([0xAA; 32]);
        let anchor_b = Hash::new([0xBB; 32]);
        sync.pending_blocks.write().await.insert(
            anchor_a,
            BlockRequest {
                hash: anchor_a,
                peer_id: PeerId("peer-a".into()),
                requested_at: Instant::now(),
                retries: 0,
            },
        );
        sync.pending_blocks.write().await.insert(
            anchor_b,
            BlockRequest {
                hash: anchor_b,
                peer_id: PeerId("peer-b".into()),
                requested_at: Instant::now(),
                retries: 0,
            },
        );

        // Peer B answers with an empty batch. This must retire only B's entry.
        let _ = sync.handle_blocks(&PeerId("peer-b".into()), vec![]).await;

        let pending = sync.pending_blocks.read().await;
        assert!(
            pending.contains_key(&anchor_a),
            "peer A's request MUST survive a response from peer B (pre-fix bug)"
        );
        assert!(
            !pending.contains_key(&anchor_b),
            "peer B's own request is retired by its response"
        );
    }

    /// REGRESSION — wedge #85, observed on chain 40204 on 2026-07-29.
    ///
    /// Three bootnodes sat at applied height 54,600 while the producer ran on to
    /// 56,128. They received the LIVE TIP by gossip, logged "Validated and
    /// imported 2/2 blocks (height 56127-56128) / Synchronization complete at
    /// height 56128", and stopped asking for the 54,601..56,127 they were
    /// missing. Verified on the live node: `eth_getBlockByNumber(0xdb40)`
    /// returned null — the very block they had just called imported was not in
    /// their chain store — while head stayed at 0xd548 (54,600), and they served
    /// "Sending 0 blocks" to their own peers.
    ///
    /// The height of the last block HANDED to us is not evidence of holding its
    /// ancestry. Completion must be judged against our own applied chain.
    #[test]
    fn sync_is_not_complete_while_our_own_chain_lags_the_target() {
        // Applied 54,600; a live tip block at 56,128 arrives; target 56,128.
        assert!(
            !SyncManager::sync_is_complete(Some(54_600), 56_128, 56_128),
            "a node holding only up to 54,600 must NOT call itself synced just \
             because it was handed the tip block at 56,128 — that is wedge #85"
        );
    }

    #[test]
    fn sync_is_complete_once_our_own_chain_reaches_the_target() {
        assert!(SyncManager::sync_is_complete(Some(56_128), 56_128, 56_128));
        assert!(SyncManager::sync_is_complete(Some(56_200), 56_128, 56_128));
    }

    #[test]
    fn sync_falls_back_to_last_seen_when_local_height_is_unwired() {
        // Back-compat: a SyncManager with no handle behaves exactly as before.
        assert!(SyncManager::sync_is_complete(None, 56_128, 56_128));
        assert!(!SyncManager::sync_is_complete(None, 54_600, 56_128));
    }

    #[tokio::test]
    async fn with_local_height_is_read_live_from_the_handle() {
        let handle = Arc::new(AtomicU64::new(54_600));
        let sync = SyncManager::new(SyncConfig::default()).with_local_height(handle.clone());
        assert_eq!(sync.applied_height(), Some(54_600));

        // The node applies forward; sync must observe it without rewiring.
        handle.store(56_128, Ordering::Relaxed);
        assert_eq!(sync.applied_height(), Some(56_128));
    }

    /// CHAIN-B-A004 tripwire: an unbounded flood of `Headers` messages must not
    /// grow `downloaded_headers` past the byte budget. Pre-fix `handle_headers`
    /// did a bare `.extend(headers)` and nothing ever drained the vector, so a
    /// single peer could OOM the node (~200 MB/s at the rate limit). RED before
    /// the cap (the retained heap would be ~150 MB here); GREEN after. We assert
    /// the bound rather than exercising a true OOM, which would be unsafe.
    #[tokio::test]
    async fn downloaded_headers_stay_within_byte_cap_under_flood() {
        use citrate_consensus::types::{BlockBuilder, PublicKey};

        let sync = SyncManager::new(SyncConfig::default());
        let template = BlockBuilder::new()
            .parent(Hash::new([7u8; 32]))
            .height(1)
            .proposer(PublicKey::new([1; 32]))
            .build_unhashed()
            .header;

        // 400 batches x 1024 headers ≈ 409k headers. Uncapped that retains
        // ~150 MB (> the 64 MiB cap), so this flood is a genuine RED case.
        let per_batch: u64 = 1024;
        for batch in 0..400u64 {
            let mut headers = Vec::with_capacity(per_batch as usize);
            for i in 0..per_batch {
                let mut h = template.clone();
                h.height = batch * per_batch + i + 1; // strictly monotonic in-batch
                headers.push(h);
            }
            sync.handle_headers(&crate::PeerId("p".into()), headers)
                .await
                .expect("handle_headers should accept a monotonic batch");
        }

        let dl = sync.downloaded_headers.read().await;
        let bytes: usize = dl.iter().map(estimated_header_bytes).sum();
        assert!(
            bytes <= MAX_DOWNLOADED_HEADERS_BYTES,
            "downloaded_headers must stay within the {}-byte cap; got {} bytes across {} headers",
            MAX_DOWNLOADED_HEADERS_BYTES,
            bytes,
            dl.len()
        );
    }

    /// r1007 (2026-11-14): a node stuck at applied height 1552 re-downloaded
    /// the SAME 64 headers (1553-1616) on every 2 s tick — 2,540 times in five
    /// hours. `downloaded_headers` is only drained when a batch reaches the
    /// target, so it filled to the 64 MiB cap with duplicates and then logged
    /// "SYNC_CAP: ... evicting 64 oldest headers" on every batch. RED on main:
    /// the buffer holds every repeat. GREEN: a repeated batch is held once.
    #[tokio::test]
    async fn a_repeated_header_batch_is_held_once() {
        use citrate_consensus::types::{BlockBuilder, PublicKey};

        let applied = Arc::new(AtomicU64::new(1_552));
        let sync = SyncManager::new(SyncConfig::default()).with_local_height(applied.clone());
        sync.set_target(96_291).await;
        let template = BlockBuilder::new()
            .parent(Hash::new([7u8; 32]))
            .proposer(PublicKey::new([1; 32]))
            .build_unhashed()
            .header;
        let batch = |from: u64| -> Vec<BlockHeader> {
            (from..from + 64)
                .map(|height| {
                    let mut h = template.clone();
                    h.height = height;
                    let mut bytes = [9u8; 32];
                    bytes[..8].copy_from_slice(&height.to_be_bytes());
                    h.block_hash = Hash::new(bytes);
                    h
                })
                .collect()
        };

        for _ in 0..3_000 {
            sync.handle_headers(&crate::PeerId("p".into()), batch(1_553))
                .await
                .expect("monotonic batch");
        }
        assert_eq!(
            sync.downloaded_headers.read().await.len(),
            64,
            "3,000 copies of the same 64 headers must be held once"
        );

        // Once the node applies past part of the window, those headers are no
        // longer needed: they are dropped, and the next batch only adds new ones.
        applied.store(1_600, Ordering::Relaxed);
        sync.handle_headers(&crate::PeerId("p".into()), batch(1_601))
            .await
            .expect("monotonic batch");
        let dl = sync.downloaded_headers.read().await;
        assert!(
            dl.iter().all(|h| h.height > 1_600),
            "headers at or below the applied height are dropped"
        );
        assert_eq!(dl.len(), 64, "heights 1601..=1664, each once");
    }

    fn flood_headers(batch: u64, per_batch: u64) -> Vec<BlockHeader> {
        use citrate_consensus::types::{BlockBuilder, PublicKey};
        let template = BlockBuilder::new()
            .parent(Hash::new([7u8; 32]))
            .height(1)
            .proposer(PublicKey::new([1; 32]))
            .build_unhashed()
            .header;
        (0..per_batch)
            .map(|i| {
                let mut h = template.clone();
                h.height = batch * per_batch + i + 1;
                h
            })
            .collect()
    }

    /// The header byte cap must hold on its own. With the sync target below
    /// the incoming heights, every batch reaches the target and the buffer is
    /// drained, so the flood test above stays green without the cap. Here the
    /// target is far ahead, nothing is drained, and only the cap bounds the
    /// buffer.
    #[tokio::test]
    async fn header_byte_cap_holds_while_the_target_is_ahead() {
        let sync = SyncManager::new(SyncConfig::default());
        sync.set_target(u64::MAX).await;
        // 200 x 1024 headers at >= 384 B each is ~79 MB, above the 64 MiB cap.
        let per_batch: u64 = 1024;
        for batch in 0..200u64 {
            sync.handle_headers(&crate::PeerId("p".into()), flood_headers(batch, per_batch))
                .await
                .expect("monotonic batch accepted");
        }
        let dl = sync.downloaded_headers.read().await;
        let bytes: usize = dl.iter().map(estimated_header_bytes).sum();
        assert!(
            !dl.is_empty(),
            "with the target ahead the headers are retained, not drained"
        );
        assert!(
            bytes <= MAX_DOWNLOADED_HEADERS_BYTES,
            "downloaded_headers must stay within the {}-byte cap without a drain; got {} bytes",
            MAX_DOWNLOADED_HEADERS_BYTES,
            bytes
        );
        // The oldest headers are the ones evicted; the newest batch is kept.
        assert_eq!(dl.last().map(|h| h.height), Some(200 * per_batch));
    }

    /// Reaching the sync target hands the headers to block download and
    /// empties the buffer, so it cannot accumulate across sync ticks.
    #[tokio::test]
    async fn header_buffer_is_drained_once_the_target_is_reached() {
        let sync = SyncManager::new(SyncConfig::default());
        sync.set_target(2048).await;
        let peer = crate::PeerId("p".into());

        sync.handle_headers(&peer, flood_headers(0, 1024))
            .await
            .expect("batch 1");
        assert_eq!(
            sync.downloaded_headers.read().await.len(),
            1024,
            "below the target the headers are retained"
        );

        sync.handle_headers(&peer, flood_headers(1, 1024))
            .await
            .expect("batch 2");
        assert!(
            sync.downloaded_headers.read().await.is_empty(),
            "once the target is reached the consumed headers must be drained"
        );
        assert!(
            matches!(sync.get_state().await, SyncState::DownloadingBlocks { .. }),
            "reaching the target starts block download"
        );
    }
}
