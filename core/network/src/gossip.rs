// citrate/core/network/src/gossip.rs

// Gossip protocol implementation
use crate::{
    learning_messages::LearningMessage,
    peer::{Peer, PeerId, PeerManager},
    NetworkError, NetworkMessage,
};
use citrate_consensus::types::{Block, Hash, PublicKey, Transaction};
use dashmap::DashMap;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// Peer scoring penalties / rewards applied during gossip validation.
// When a peer's cumulative score drops below score_threshold (-100 default),
// the peer is banned and disconnected.
// ---------------------------------------------------------------------------

/// Peer sent a block that failed validation (e.g. bad header, oversized).
const SCORE_INVALID_BLOCK: i32 = -25;

/// Peer sent a transaction that failed validation.
const SCORE_INVALID_TX: i32 = -10;

/// Peer relayed a valid new block (small reward to offset incidental penalties).
const SCORE_VALID_BLOCK: i32 = 1;

/// Peer relayed a valid new transaction.
const SCORE_VALID_TX: i32 = 1;

/// Peer sent excessive duplicate messages (spamming).
#[allow(dead_code)]
const SCORE_EXCESSIVE_DUPLICATES: i32 = -5;

/// Peer sent an invalid learning message (bad embedding, self-mentoring, etc.).
const SCORE_INVALID_LEARNING: i32 = -10;

/// Peer relayed a valid learning message.
const SCORE_VALID_LEARNING: i32 = 1;

#[derive(Debug, Clone)]
pub struct GossipConfig {
    /// Maximum items in seen cache
    pub max_seen_cache: usize,

    /// Seen cache TTL
    pub seen_cache_ttl: Duration,

    /// Gossip fanout (number of peers to propagate to)
    pub fanout: usize,

    /// Maximum message size
    pub max_message_size: usize,

    /// Validation timeout
    pub validation_timeout: Duration,

    /// FWA-C2-01: chain id bound into learning-gossip signature
    /// verification (cross-chain replay defense). Citrate mainnet = 40204.
    pub chain_id: u64,

    /// SECREM-A001: this chain's canonical genesis hash (from the node's
    /// `HandshakeParams.genesis_hash`). Bound into the block-admission
    /// genesis IDENTITY check so a block merely SHAPED like genesis
    /// (parentless, arbitrary height, empty VRF / zero proposer / zero
    /// signature) cannot bypass validation. `None` (the Default) accepts
    /// only the height-0 parentless shape; production sets it at startup.
    pub genesis_hash: Option<Hash>,
}

impl Default for GossipConfig {
    fn default() -> Self {
        Self {
            max_seen_cache: 10000,
            seen_cache_ttl: Duration::from_secs(600),
            fanout: 8,
            max_message_size: 1024 * 1024, // 1MB
            validation_timeout: Duration::from_millis(100),
            chain_id: 40204,
            genesis_hash: None,
        }
    }
}

/// What [`GossipProtocol::handle_new_block`] did with a block that is not
/// invalid. Only [`BlockGossip::Relayed`] and [`BlockGossip::AlreadyRelayed`]
/// may go on to admission: a held block
/// is handed back by [`GossipProtocol::take_due_held_blocks`] once its slot
/// arrives, and goes through `handle_new_block` again then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockGossip {
    /// Valid now: relayed to peers; admit it.
    Relayed,
    /// Already validated and relayed earlier (a duplicate); admission is
    /// idempotent, so it may be admitted as before.
    AlreadyRelayed,
    /// Valid but early (r1007 G9 ingress, spec "hold, rather than reject"):
    /// its timestamp is past the 15 s drift and within
    /// [`citrate_consensus::slots::HELD_FUTURE_HORIZON_SECS`]. Held, not
    /// relayed, not admitted, and the sender is not penalized.
    Held,
    /// Valid but early, and the hold is full for this sender or in total.
    /// Dropped without a penalty; sync fetches it once it is due.
    HoldFull,
}

/// At most this many early blocks are held at once (r1007 G9 ingress).
pub const MAX_HELD_BLOCKS: usize = 64;

/// At most this many held blocks per sending peer, so one peer (or one key
/// signing junk for future slots) cannot take the whole hold.
pub const MAX_HELD_BLOCKS_PER_PEER: usize = 8;

/// At most this many serialized bytes held in total.
pub const MAX_HELD_BYTES: usize = 16 * 1024 * 1024;

/// One early block in the hold.
#[derive(Debug, Clone)]
struct HeldBlock {
    from: PeerId,
    block: Block,
    size: usize,
}

/// Result of the gossip checks on one block.
enum BlockCheck {
    Valid,
    /// Valid except that it is early, within the hold horizon; `size` is its
    /// serialized length.
    Early {
        size: usize,
    },
    Invalid,
}

/// Seen item tracking
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct SeenItem {
    hash: Hash,
    first_seen: Instant,
    propagated: bool,
}

/// Deduplication key for learning embeddings: (checkpoint_height, participant).
///
/// Each participant is allowed at most one embedding per checkpoint height.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LearningDedup {
    pub checkpoint_height: u64,
    pub participant: PublicKey,
}

/// Per-checkpoint collection of learning messages awaiting aggregation.
#[derive(Debug, Default)]
pub struct CheckpointLearningData {
    pub embeddings: Vec<LearningMessage>,
    pub adapters: Vec<LearningMessage>,
}

/// Gossip protocol implementation
pub struct GossipProtocol {
    config: GossipConfig,
    peer_manager: Arc<PeerManager>,

    // Seen caches for deduplication
    seen_blocks: Arc<DashMap<Hash, SeenItem>>,
    seen_transactions: Arc<DashMap<Hash, SeenItem>>,

    // Learning dedup: (checkpoint_height, participant) → first_seen
    seen_learning: Arc<DashMap<LearningDedup, Instant>>,

    // Per-checkpoint learning data store for aggregation
    learning_data: Arc<RwLock<HashMap<u64, CheckpointLearningData>>>,

    // Statistics
    stats: Arc<RwLock<GossipStats>>,

    /// PBA-R2 block-validity hardening: selects the `tx_root` rule by height
    /// (PBA-L1b-002). See `citrate_consensus::hardening`.
    pba_hardening: citrate_consensus::hardening::PbaHardening,

    /// r1007 G9 ingress: early but otherwise valid blocks, by hash, until
    /// their slot is inside the drift. Bounded by [`MAX_HELD_BLOCKS`],
    /// [`MAX_HELD_BLOCKS_PER_PEER`] and [`MAX_HELD_BYTES`].
    held: parking_lot::Mutex<BTreeMap<Hash, HeldBlock>>,

    /// Milliseconds added to the wall clock the time checks read. `None` in a
    /// node; a simulation or test that runs on its own time sets it
    /// ([`Self::with_clock_offset`], as `SyncManager::with_clock_offset`).
    clock_offset_ms: Option<Arc<AtomicU64>>,
}

#[derive(Debug, Default)]
struct GossipStats {
    blocks_received: u64,
    blocks_propagated: u64,
    transactions_received: u64,
    transactions_propagated: u64,
    duplicates_filtered: u64,
    learning_received: u64,
    learning_propagated: u64,
    learning_duplicates_filtered: u64,
}

impl GossipProtocol {
    pub fn new(config: GossipConfig, peer_manager: Arc<PeerManager>) -> Self {
        Self {
            config,
            peer_manager,
            seen_blocks: Arc::new(DashMap::new()),
            seen_transactions: Arc::new(DashMap::new()),
            seen_learning: Arc::new(DashMap::new()),
            learning_data: Arc::new(RwLock::new(HashMap::new())),
            stats: Arc::new(RwLock::new(GossipStats::default())),
            pba_hardening: citrate_consensus::hardening::PbaHardening::from_process(),
            held: parking_lot::Mutex::new(BTreeMap::new()),
            clock_offset_ms: None,
        }
    }

    /// Judge block timestamps against the wall clock plus `offset`
    /// milliseconds, so a simulated network's time checks follow its own time.
    pub fn with_clock_offset(mut self, offset: Arc<AtomicU64>) -> Self {
        self.clock_offset_ms = Some(offset);
        self
    }

    /// The wall clock (seconds since the UNIX epoch) the time checks read.
    fn now_secs(&self) -> u64 {
        let offset_secs = self
            .clock_offset_ms
            .as_ref()
            .map(|o| o.load(Ordering::Relaxed) / 1_000)
            .unwrap_or(0);
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_add(offset_secs)
    }

    /// How many early blocks are held now.
    pub fn held_block_count(&self) -> usize {
        self.held.lock().len()
    }

    /// Remove and return the held blocks whose timestamp is now inside the
    /// drift, each with the peer it came from, oldest timestamp first. The
    /// caller feeds each one back through [`Self::handle_new_block`] (in a
    /// node: the inbound message queue, as a `NewBlock` from that peer), where
    /// it is validated again and, now timely, relayed and admitted.
    pub fn take_due_held_blocks(&self) -> Vec<(PeerId, Block)> {
        let now = self.now_secs();
        let mut held = self.held.lock();
        let due: Vec<Hash> = held
            .iter()
            .filter(|(_, h)| {
                citrate_consensus::hardening::within_future_drift(h.block.header.timestamp, now)
            })
            .map(|(hash, _)| *hash)
            .collect();
        let mut out: Vec<(PeerId, Block)> = due
            .iter()
            .filter_map(|hash| held.remove(hash))
            .map(|h| (h.from, h.block))
            .collect();
        drop(held);
        out.sort_by_key(|(_, b)| (b.header.timestamp, b.header.block_hash));
        out
    }

    /// Put an early block in the hold, within its bounds. A block already
    /// held stays held once, under the peer that sent it first.
    pub fn hold_early_block(&self, from: &PeerId, block: Block, size: usize) -> BlockGossip {
        let hash = block.header.block_hash;
        let mut held = self.held.lock();
        if held.contains_key(&hash) {
            return BlockGossip::Held;
        }
        let from_peer = held.values().filter(|h| &h.from == from).count();
        let bytes: usize = held.values().map(|h| h.size).fold(0, usize::saturating_add);
        if held.len() >= MAX_HELD_BLOCKS
            || from_peer >= MAX_HELD_BLOCKS_PER_PEER
            || bytes.saturating_add(size) > MAX_HELD_BYTES
        {
            return BlockGossip::HoldFull;
        }
        held.insert(
            hash,
            HeldBlock {
                from: from.clone(),
                block,
                size,
            },
        );
        BlockGossip::Held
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

    /// Handle new block announcement
    ///
    /// Only `Ok(BlockGossip::Relayed | BlockGossip::AlreadyRelayed)` may be
    /// admitted. An
    /// early but otherwise valid block (r1007 G9 ingress) is held without a
    /// penalty and returned by [`Self::take_due_held_blocks`] once due.
    pub async fn handle_new_block(
        &self,
        block: Block,
        from_peer: &PeerId,
    ) -> Result<BlockGossip, NetworkError> {
        let hash = block.hash();

        // Check if already seen
        if let Some(seen) = self.seen_blocks.get(&hash) {
            if seen.propagated {
                {
                    let mut stats = self.stats.write().await;
                    stats.duplicates_filtered = stats.duplicates_filtered.saturating_add(1);
                }
                return Ok(BlockGossip::AlreadyRelayed);
            }
        }

        // Mark as seen
        self.seen_blocks.insert(
            hash,
            SeenItem {
                hash,
                first_seen: Instant::now(),
                propagated: false,
            },
        );

        {
            let mut stats = self.stats.write().await;
            stats.blocks_received = stats.blocks_received.saturating_add(1);
        }

        // Validate block (full integrity checks — WP-G.3)
        match self.validate_block(&block).await {
            BlockCheck::Valid => {}
            BlockCheck::Early { size } => {
                // r1007 G9 ingress: early is not invalid. No penalty, no
                // relay; the seen entry stays unpropagated so the release
                // (or a re-send) is validated again.
                let out = self.hold_early_block(from_peer, block, size);
                debug!(
                    "[TIMESTAMP_EARLY] block={} from={} -> {:?} (held {})",
                    hash,
                    from_peer,
                    out,
                    self.held_block_count()
                );
                return Ok(out);
            }
            BlockCheck::Invalid => {
                warn!("Block validation failed from {}: {}", from_peer, hash);
                // Penalize peer for sending invalid block
                self.peer_manager
                    .update_peer_score(from_peer, SCORE_INVALID_BLOCK)
                    .await;
                return Err(NetworkError::InvalidMessage(format!(
                    "Block {} failed validation",
                    hash
                )));
            }
        }

        // Reward peer for valid block relay
        self.peer_manager
            .update_peer_score(from_peer, SCORE_VALID_BLOCK)
            .await;

        // Propagate to other peers
        self.propagate_block(block.clone(), from_peer).await?;

        Ok(BlockGossip::Relayed)
    }

    /// Handle new transaction announcement
    pub async fn handle_new_transaction(
        &self,
        tx: Transaction,
        from_peer: &PeerId,
    ) -> Result<(), NetworkError> {
        // PBA-L1a-006 / NET-H3: authenticate from contents and key everything
        // (dedup, seen-cache, relay) on the canonical id, never the claimed
        // `tx.hash`. An unauthenticated or forged tx is neither cached as
        // "seen" (so it cannot shadow the genuine one) nor relayed.
        let tx = match self.authenticate_transaction(tx, from_peer).await {
            Ok(tx) => tx,
            Err(e) => return Err(e),
        };
        let hash = tx.hash;

        // Check if already seen
        if let Some(seen) = self.seen_transactions.get(&hash) {
            if seen.propagated {
                {
                    let mut stats = self.stats.write().await;
                    stats.duplicates_filtered = stats.duplicates_filtered.saturating_add(1);
                }
                return Ok(());
            }
        }

        // Mark as seen
        self.seen_transactions.insert(
            hash,
            SeenItem {
                hash,
                first_seen: Instant::now(),
                propagated: false,
            },
        );

        {
            let mut stats = self.stats.write().await;
            stats.transactions_received = stats.transactions_received.saturating_add(1);
        }

        // Validate transaction (basic checks)
        if !self.validate_transaction(&tx).await {
            warn!("Invalid transaction received from {}: {}", from_peer, hash);
            // Penalize peer for sending invalid transaction
            self.peer_manager
                .update_peer_score(from_peer, SCORE_INVALID_TX)
                .await;
            return Err(NetworkError::InvalidMessage(
                "Invalid transaction".to_string(),
            ));
        }

        // Reward peer for valid transaction relay
        self.peer_manager
            .update_peer_score(from_peer, SCORE_VALID_TX)
            .await;

        // Propagate to other peers
        self.propagate_transaction(tx.clone(), from_peer).await?;

        Ok(())
    }

    /// PBA-L1b-007: the pre-filter for transactions that arrive OUTSIDE the
    /// gossip arm (the `Transactions` response message, which this node never
    /// requests, so every batch is unsolicited): the same basic validity checks
    /// and content authentication as `handle_new_transaction`, without relay.
    pub async fn prevalidate_transaction(
        &self,
        tx: Transaction,
        from_peer: &PeerId,
    ) -> Result<Transaction, NetworkError> {
        if !self.validate_transaction(&tx).await {
            self.peer_manager
                .update_peer_score(from_peer, SCORE_INVALID_TX)
                .await;
            return Err(NetworkError::InvalidMessage(
                "Invalid transaction".to_string(),
            ));
        }
        self.authenticate_transaction(tx, from_peer).await
    }

    /// PBA-L1a-006 / PBA-L1b-007: authenticate a peer-supplied transaction
    /// from its contents (`tx_auth::authenticate`: ed25519, or secp256k1
    /// recovery over the rebuilt legacy/2930/1559 payload) and return it with
    /// its canonical id. Penalizes the peer on failure. Used by the gossip
    /// arm and by the node's `Transactions` response arm.
    pub async fn authenticate_transaction(
        &self,
        mut tx: Transaction,
        from_peer: &PeerId,
    ) -> Result<Transaction, NetworkError> {
        match citrate_consensus::tx_auth::authenticate(&tx) {
            Ok(id) => {
                tx.hash = id;
                Ok(tx)
            }
            Err(e) => {
                self.peer_manager
                    .update_peer_score(from_peer, SCORE_INVALID_TX)
                    .await;
                Err(NetworkError::InvalidMessage(format!(
                    "unauthenticated transaction: {e}"
                )))
            }
        }
    }

    /// Propagate block to peers
    async fn propagate_block(
        &self,
        block: Block,
        exclude_peer: &PeerId,
    ) -> Result<(), NetworkError> {
        let block_hash = block.hash();

        // CHAIN-B-A014: mark the block seen-and-handled BEFORE the empty-peer
        // early return. The `propagated` flag is `handle_new_block`'s only
        // duplicate suppressor; when a node has no other peers (e.g. a single
        // attacker peer), the old code returned here before setting it, so the
        // guard never fired and the attacker could replay one block indefinitely
        // — each replay paying a full `bincode::serialize` + ed25519 verify and
        // earning `SCORE_VALID_BLOCK`. Handling is complete once validation has
        // passed; whether we had peers to relay to is irrelevant to dedup.
        if let Some(mut seen) = self.seen_blocks.get_mut(&block_hash) {
            seen.propagated = true;
        }

        let peers = self.select_gossip_peers(exclude_peer).await;

        if peers.is_empty() {
            return Ok(());
        }

        let message = NetworkMessage::NewBlock { block };

        for peer in peers {
            if let Err(e) = peer.send(message.clone()).await {
                debug!("Failed to propagate block to peer: {}", e);
            }
        }

        {
            let mut stats = self.stats.write().await;
            stats.blocks_propagated = stats.blocks_propagated.saturating_add(1);
        }

        Ok(())
    }

    /// Propagate transaction to peers
    async fn propagate_transaction(
        &self,
        tx: Transaction,
        exclude_peer: &PeerId,
    ) -> Result<(), NetworkError> {
        let tx_hash = tx.hash;

        // CHAIN-B-A014: mark seen-and-handled BEFORE the empty-peer early return
        // (same replay-farming gap as `propagate_block`).
        if let Some(mut seen) = self.seen_transactions.get_mut(&tx_hash) {
            seen.propagated = true;
        }

        let peers = self.select_gossip_peers(exclude_peer).await;

        if peers.is_empty() {
            return Ok(());
        }

        let message = NetworkMessage::NewTransaction { transaction: tx };

        for peer in peers {
            if let Err(e) = peer.send(message.clone()).await {
                debug!("Failed to propagate transaction to peer: {}", e);
            }
        }

        {
            let mut stats = self.stats.write().await;
            stats.transactions_propagated = stats.transactions_propagated.saturating_add(1);
        }

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Learning gossip (WP-F.2)
    // -----------------------------------------------------------------------

    /// Handle an incoming learning gossip message.
    ///
    /// Deduplication: at most one embedding per (checkpoint_height, participant).
    /// Rate-limiting is enforced by the dedup key — a second embedding from the
    /// same participant at the same checkpoint is silently dropped.
    pub async fn handle_learning_message(
        &self,
        msg: LearningMessage,
        from_peer: &PeerId,
    ) -> Result<(), NetworkError> {
        // 1. Structural validation
        if let Err(e) = msg.validate() {
            warn!("[INVALID_LEARNING] from={} error={}", from_peer.0, e);
            self.peer_manager
                .update_peer_score(from_peer, SCORE_INVALID_LEARNING)
                .await;
            return Err(NetworkError::InvalidMessage(e));
        }

        // 1b. FWA-C2-01: cryptographic signature verification BEFORE any
        // dedup/store/propagate. Without this a peer could broadcast an
        // embedding/adapter carrying ANY victim validator's PublicKey in
        // `participant`/`mentor` with a junk signature; the node would
        // store it under the victim's identity, re-gossip it, AND — because
        // dedup keys on the attacker-chosen participant — censor the
        // victim's genuine entry at that height. Fail closed + penalize.
        if let Err(e) = msg.verify_signature(self.config.chain_id) {
            warn!("[INVALID_LEARNING_SIG] from={} error={}", from_peer.0, e);
            self.peer_manager
                .update_peer_score(from_peer, SCORE_INVALID_LEARNING)
                .await;
            return Err(NetworkError::InvalidMessage(e));
        }

        // 2. Build dedup key
        let dedup_key = match &msg {
            LearningMessage::Embedding(emb) => LearningDedup {
                checkpoint_height: emb.checkpoint_height,
                participant: emb.participant,
            },
            LearningMessage::Adapter(offer) => LearningDedup {
                checkpoint_height: offer.checkpoint_height,
                participant: offer.mentor,
            },
        };

        // 3. Check dedup cache
        if self.seen_learning.contains_key(&dedup_key) {
            {
                let mut stats = self.stats.write().await;
                stats.learning_duplicates_filtered =
                    stats.learning_duplicates_filtered.saturating_add(1);
            }
            return Ok(());
        }

        // 4. Mark as seen
        self.seen_learning.insert(dedup_key, Instant::now());
        {
            let mut stats = self.stats.write().await;
            stats.learning_received = stats.learning_received.saturating_add(1);
        }

        info!(
            "[LEARNING] checkpoint={} type={} from={}",
            msg.checkpoint_height(),
            match &msg {
                LearningMessage::Embedding(_) => "embedding",
                LearningMessage::Adapter(_) => "adapter",
            },
            from_peer.0,
        );

        // 5. Store in per-checkpoint collection
        {
            let mut data = self.learning_data.write().await;
            let entry = data.entry(msg.checkpoint_height()).or_default();
            match &msg {
                LearningMessage::Embedding(_) => entry.embeddings.push(msg.clone()),
                LearningMessage::Adapter(_) => entry.adapters.push(msg.clone()),
            }
        }

        // 6. Reward peer
        self.peer_manager
            .update_peer_score(from_peer, SCORE_VALID_LEARNING)
            .await;

        // 7. Propagate to other peers
        self.propagate_learning(msg, from_peer).await?;

        Ok(())
    }

    /// Propagate a learning message to gossip peers.
    async fn propagate_learning(
        &self,
        msg: LearningMessage,
        exclude_peer: &PeerId,
    ) -> Result<(), NetworkError> {
        let peers = self.select_gossip_peers(exclude_peer).await;

        if peers.is_empty() {
            return Ok(());
        }

        let network_msg = NetworkMessage::LearningGossip { message: msg };

        for peer in peers {
            if let Err(e) = peer.send(network_msg.clone()).await {
                debug!("Failed to propagate learning message to peer: {}", e);
            }
        }

        {
            let mut stats = self.stats.write().await;
            stats.learning_propagated = stats.learning_propagated.saturating_add(1);
        }

        Ok(())
    }

    /// Retrieve the collected learning data for a given checkpoint height.
    ///
    /// Returns `None` if no data has been collected for that checkpoint.
    pub async fn get_learning_data(
        &self,
        checkpoint_height: u64,
    ) -> Option<CheckpointLearningData> {
        let data = self.learning_data.read().await;
        data.get(&checkpoint_height)
            .map(|d| CheckpointLearningData {
                embeddings: d.embeddings.clone(),
                adapters: d.adapters.clone(),
            })
    }

    /// Remove learning data for checkpoints at or below `finalized_height`.
    ///
    /// Call this when a checkpoint is finalized and the learning data has been
    /// aggregated and committed.
    pub async fn prune_learning_data(&self, finalized_height: u64) {
        let mut data = self.learning_data.write().await;
        data.retain(|&h, _| h > finalized_height);

        // Also prune the dedup cache for old checkpoints
        self.seen_learning
            .retain(|key, _| key.checkpoint_height > finalized_height);
    }

    /// Select peers for gossip propagation
    async fn select_gossip_peers(&self, exclude: &PeerId) -> Vec<Arc<Peer>> {
        let all_peers = self.peer_manager.get_all_peers();

        let mut eligible: Vec<Arc<Peer>> = Vec::new();

        for peer in all_peers {
            let info = peer.info.read().await;
            if info.id != *exclude && info.state == crate::peer::PeerState::Connected {
                eligible.push(peer.clone());
            }
        }

        // Randomly select up to fanout peers
        use rand::seq::SliceRandom;
        let mut rng = rand::thread_rng();
        eligible.shuffle(&mut rng);
        eligible.truncate(self.config.fanout);

        eligible
    }

    /// Validate block with full integrity checks (WP-G.3).
    ///
    /// Checks performed (in order):
    /// 1. BLOCK_OVERSIZED — serialized size exceeds transport limit
    /// 2. INVALID_HEIGHT — height=0 on non-genesis
    /// 3. TIMESTAMP_FUTURE — timestamp > now + HELD_FUTURE_HORIZON_SECS is
    ///    invalid; past MAX_FUTURE_BLOCK_DRIFT_SECS (15 s) but within it, the
    ///    block is early (r1007 G9 ingress: held, not rejected)
    /// 4. ZERO_BLUE_SCORE — non-genesis with blue_score=0
    /// 5. MISSING_VRF — non-genesis without VRF proof
    /// 6. MISSING_PARENT — non-genesis with zero selected_parent_hash
    /// 7. HASH_MISMATCH — recomputed hash differs from advertised (C-05)
    /// 8. TX_ROOT_MISMATCH — recomputed tx_root differs from header
    /// 9. INVALID_SIGNATURE — ed25519 signature verification failed (WP-G.2)
    async fn validate_block(&self, block: &Block) -> BlockCheck {
        // SECREM-A001: genesis is an IDENTITY, not a shape. Compute it once
        // and use it for every exemption below, so a block shaped like
        // genesis at an arbitrary height cannot skip the parent / VRF /
        // proposer / signature checks.
        let is_genesis = block.is_configured_genesis(self.config.genesis_hash);
        // 1. BLOCK_OVERSIZED
        // RM-B1 / WP-B1.5 (audit M-06): on serialize failure reject
        // outright — a block that doesn't serialize cannot be sized,
        // and silently treating it as zero-size let oversized blocks
        // pass validation under the pre-fix `unwrap_or_default` path.
        let size = match bincode::serialize(block) {
            Ok(bytes) => bytes.len(),
            Err(e) => {
                warn!(
                    "[BLOCK_SERIALIZE_FAIL] block={} err={} — rejecting",
                    block.header.block_hash, e
                );
                return BlockCheck::Invalid;
            }
        };
        if size > self.config.max_message_size {
            warn!(
                "[BLOCK_OVERSIZED] block={} size={}",
                block.header.block_hash, size
            );
            return BlockCheck::Invalid;
        }

        // 2. INVALID_HEIGHT
        if block.header.height == 0 && !is_genesis {
            warn!("[INVALID_HEIGHT] block={}", block.header.block_hash);
            return BlockCheck::Invalid;
        }

        // 3. TIMESTAMP_FUTURE
        let now = self.now_secs();
        // Shared with the sync ingress (PBA-L1b-003); saturating. r1007 G9:
        // past the 15 s drift but within the hold horizon the block is early,
        // not invalid; it is held if every other check passes (below).
        let early = !citrate_consensus::hardening::within_future_drift(block.header.timestamp, now);
        if early
            && block.header.timestamp
                > now.saturating_add(citrate_consensus::slots::HELD_FUTURE_HORIZON_SECS)
        {
            warn!(
                "[TIMESTAMP_FUTURE] block={} ts={} now={}",
                block.header.block_hash, block.header.timestamp, now
            );
            return BlockCheck::Invalid;
        }

        // 4. ZERO_BLUE_SCORE
        if block.header.blue_score == 0 && !is_genesis {
            warn!("[ZERO_BLUE_SCORE] block={}", block.header.block_hash);
            return BlockCheck::Invalid;
        }

        // 5. MISSING_VRF
        if !is_genesis && block.header.vrf_reveal.proof.is_empty() {
            warn!("[MISSING_VRF] block={}", block.header.block_hash);
            return BlockCheck::Invalid;
        }

        // 5a. INVALID_PROPOSER_PUBKEY — RM-B1 / WP-B3.1 (audit C-02):
        // reject blocks whose `proposer_pubkey` is neither an
        // embedded-EVM form nor a valid ed25519 curve point. Prevents
        // attribution-spoofing attacks where an attacker submits
        // a "natural-looking" 32-byte byte string that bypasses the
        // dual-format check while remaining off-curve. (Genesis is
        // exempt — its proposer field carries the network identity.)
        if !is_genesis && !block.header.proposer_pubkey.is_admissible() {
            warn!(
                "[INVALID_PROPOSER_PUBKEY] block={} pubkey={}",
                block.header.block_hash,
                hex::encode(block.header.proposer_pubkey.as_bytes())
            );
            return BlockCheck::Invalid;
        }

        // 6. MISSING_PARENT — non-genesis must reference a selected parent
        if !is_genesis && block.header.selected_parent_hash == Hash::default() {
            warn!("[MISSING_PARENT] block={}", block.header.block_hash);
            return BlockCheck::Invalid;
        }

        // 7. HASH_MISMATCH — recompute canonical hash from all fields (C-05)
        if !block.verify_hash_for(self.pba_hardening) {
            warn!(
                "[HASH_MISMATCH] block={} computed={}",
                block.header.block_hash,
                block.compute_hash_for(self.pba_hardening)
            );
            return BlockCheck::Invalid;
        }

        // 8. TX_ROOT_MISMATCH — verify tx_root matches transactions in block
        // PBA-L1b-002: content-bound root from the activation height.
        {
            let computed_tx_root = citrate_consensus::tx_auth::tx_root_for_height(
                self.pba_hardening,
                block.header.height,
                &block.transactions,
            );
            if block.tx_root != computed_tx_root {
                warn!(
                    "[TX_ROOT_MISMATCH] block={} expected={} computed={}",
                    block.header.block_hash, block.tx_root, computed_tx_root
                );
                return BlockCheck::Invalid;
            }
        }

        // 9. INVALID_SIGNATURE — verify ed25519 block signature (skip genesis)
        if !is_genesis {
            match citrate_consensus::crypto::verify_block_signature(block) {
                Ok(true) => { /* valid */ }
                Ok(false) => {
                    warn!(
                        "[INVALID_SIGNATURE] block={} proposer={}",
                        block.header.block_hash,
                        hex::encode(block.header.proposer_pubkey.as_bytes())
                    );
                    return BlockCheck::Invalid;
                }
                Err(e) => {
                    warn!(
                        "[INVALID_SIGNATURE] block={} error={}",
                        block.header.block_hash, e
                    );
                    return BlockCheck::Invalid;
                }
            }
        }

        if early {
            BlockCheck::Early { size }
        } else {
            BlockCheck::Valid
        }
    }

    /// Validate transaction (basic checks)
    async fn validate_transaction(&self, tx: &Transaction) -> bool {
        basic_transaction_valid(
            tx,
            self.config.max_message_size,
            citrate_consensus::tok1b_eoa::process_policy(),
        )
    }

    /// Clean up old seen items
    pub async fn cleanup_seen_cache(&self) {
        let now = Instant::now();
        let ttl = self.config.seen_cache_ttl;

        // Clean blocks
        self.seen_blocks
            .retain(|_, item| now.duration_since(item.first_seen) < ttl);

        // Clean transactions
        self.seen_transactions
            .retain(|_, item| now.duration_since(item.first_seen) < ttl);

        // Clean learning dedup entries
        self.seen_learning
            .retain(|_, first_seen| now.duration_since(*first_seen) < ttl);

        // Enforce max size
        if self.seen_blocks.len() > self.config.max_seen_cache {
            // Remove oldest entries
            let mut items: Vec<_> = self
                .seen_blocks
                .iter()
                .map(|e| (*e.key(), e.value().first_seen))
                .collect();

            items.sort_by_key(|&(_, time)| time);

            let to_remove = items.len().saturating_sub(self.config.max_seen_cache);
            for (hash, _) in items.into_iter().take(to_remove) {
                self.seen_blocks.remove(&hash);
            }
        }

        if self.seen_transactions.len() > self.config.max_seen_cache {
            let mut items: Vec<_> = self
                .seen_transactions
                .iter()
                .map(|e| (*e.key(), e.value().first_seen))
                .collect();

            items.sort_by_key(|&(_, time)| time);

            let to_remove = items.len().saturating_sub(self.config.max_seen_cache);
            for (hash, _) in items.into_iter().take(to_remove) {
                self.seen_transactions.remove(&hash);
            }
        }

        // SECREM-01 NET-3: seen_learning previously had TTL-only
        // cleanup. An attacker flooding unique (checkpoint_height,
        // participant) pairs faster than the TTL expires them could
        // still grow the map without bound between cleanups, so
        // enforce the same hard max-size eviction (oldest first) as
        // the block/tx caches.
        if self.seen_learning.len() > self.config.max_seen_cache {
            let mut items: Vec<_> = self
                .seen_learning
                .iter()
                .map(|e| (*e.key(), *e.value()))
                .collect();

            items.sort_by_key(|&(_, time)| time);

            let to_remove = items.len().saturating_sub(self.config.max_seen_cache);
            for (key, _) in items.into_iter().take(to_remove) {
                self.seen_learning.remove(&key);
            }
        }
    }

    /// Get gossip statistics.
    ///
    /// Returns `(blocks_received, blocks_propagated, txs_received,
    /// txs_propagated, duplicates_filtered, learning_received,
    /// learning_propagated, learning_duplicates_filtered)`.
    pub async fn get_stats(&self) -> (u64, u64, u64, u64, u64, u64, u64, u64) {
        let stats = self.stats.read().await;
        (
            stats.blocks_received,
            stats.blocks_propagated,
            stats.transactions_received,
            stats.transactions_propagated,
            stats.duplicates_filtered,
            stats.learning_received,
            stats.learning_propagated,
            stats.learning_duplicates_filtered,
        )
    }
}

/// Gossip pre-filter for a peer-relayed transaction (the mempool re-checks everything).
///
/// On a TOK1B genesis (`tok1b_eoa` E-4) every EOA transaction pays no fee, so the gas-price
/// floor below would drop the whole TOK1B transaction class at the first relay hop, and a
/// zero-fee transaction (an ERC-4337 bundle) could only be mined when submitted straight to
/// a producer. There the floor is replaced by the same E-4 rule the mempool and consensus
/// apply ([`citrate_consensus::tok1b_eoa::check`]: zero fee, EntryPoint or factory target,
/// no value), so only transactions a producer would admit are relayed. Every other genesis
/// keeps the 1 gwei floor.
fn basic_transaction_valid(
    tx: &Transaction,
    max_message_size: usize,
    policy: citrate_consensus::tok1b_eoa::EoaPolicy,
) -> bool {
    // Check transaction size.
    // RM-B1 / WP-B1.5 (audit M-06): on serialize failure reject
    // outright — see `validate_block` for rationale.
    let size = match bincode::serialize(tx) {
        Ok(bytes) => bytes.len(),
        Err(_) => return false,
    };
    if size > max_message_size {
        return false;
    }

    if tx.gas_limit == 0 {
        return false;
    }

    if citrate_consensus::tok1b_eoa::fee_exempt(policy) {
        // TOK1B E-4: zero fee, allowed target, no value (the mempool's own rule).
        if citrate_consensus::tok1b_eoa::check(tx, policy).is_err() {
            return false;
        }
    } else {
        // Check gas price meets minimum
        const MIN_GAS_PRICE: u64 = 1_000_000_000; // 1 Gwei
        if tx.gas_price < MIN_GAS_PRICE {
            return false;
        }
    }

    // Check gas limit is reasonable
    const MAX_GAS_LIMIT: u64 = 30_000_000;
    if tx.gas_limit > MAX_GAS_LIMIT {
        return false;
    }

    // Validate value doesn't overflow
    if tx.value > u128::MAX / 2 {
        return false;
    }

    // Check data size
    // B21: per-transaction cap shared with the mempool and consensus.
    if tx.data.len() > citrate_consensus::tx_size::data_cap(tx) {
        return false;
    }

    // Signature must be present (64 bytes for Ed25519)
    // Note: Actual signature verification would be done by the mempool

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::PeerManagerConfig;

    mod tok1b_fee_exempt_relay {
        //! Gossip pre-filter vs TOK1B E-4: a zero-fee bundle to the EntryPoint is relayed on a
        //! TOK1B genesis (it was dropped at the first hop by the 1 gwei floor, so a bundler
        //! behind a non-producing RPC node never landed a bundle); anything the E-4 rule
        //! refuses is still dropped; other genesis keep the floor.
        use super::super::basic_transaction_valid;
        use citrate_consensus::tok1b_eoa::{EoaPolicy, SystemTable};
        use citrate_consensus::types::{Hash, PublicKey, Signature, Transaction};

        const FACTORY: [u8; 20] = [0xfa; 20];
        const ENTRY: [u8; 20] = [0xe4; 20];
        const TOK1B: EoaPolicy = EoaPolicy::Tok1b(Some(SystemTable {
            pq_account_factory: FACTORY,
            entry_point: ENTRY,
        }));
        const MAX: usize = 4 * 1024 * 1024;

        fn key_of(addr: [u8; 20]) -> PublicKey {
            let mut k = [0u8; 32];
            k[..20].copy_from_slice(&addr);
            PublicKey::new(k)
        }

        fn bundle(fee: u64) -> Transaction {
            Transaction {
                hash: Hash::default(),
                nonce: 0,
                from: key_of([0x11; 20]),
                to: Some(key_of(ENTRY)),
                value: 0,
                gas_limit: 1_500_000,
                gas_price: fee,
                data: vec![0x76, 0x5e, 0x82, 0x7f],
                signature: Signature::default(),
                tx_type: None,
                eth_tx_type: 2,
                max_fee_per_gas: Some(fee),
                max_priority_fee_per_gas: Some(0),
                access_list: None,
                chain_id: Some(40204),
                ecdsa_verified: false,
            }
        }

        #[test]
        fn zero_fee_bundle_to_the_entry_point_is_relayed_on_tok1b() {
            assert!(basic_transaction_valid(&bundle(0), MAX, TOK1B));
        }

        #[test]
        fn zero_fee_first_factory_call_is_relayed_on_tok1b() {
            let mut tx = bundle(0);
            tx.to = Some(key_of(FACTORY));
            assert!(basic_transaction_valid(&tx, MAX, TOK1B));
        }

        #[test]
        fn a_fee_paying_tx_is_dropped_on_tok1b() {
            // E-4 admits only zero-fee transactions; a producer would refuse it.
            assert!(!basic_transaction_valid(&bundle(1_000_000_000), MAX, TOK1B));
            let mut tip = bundle(0);
            tip.max_priority_fee_per_gas = Some(1);
            assert!(!basic_transaction_valid(&tip, MAX, TOK1B));
        }

        #[test]
        fn zero_fee_tx_outside_the_system_table_is_dropped_on_tok1b() {
            let mut other = bundle(0);
            other.to = Some(key_of([0x22; 20]));
            assert!(!basic_transaction_valid(&other, MAX, TOK1B));
            let mut create = bundle(0);
            create.to = None;
            assert!(!basic_transaction_valid(&create, MAX, TOK1B));
            let mut value = bundle(0);
            value.value = 1;
            assert!(!basic_transaction_valid(&value, MAX, TOK1B));
        }

        #[test]
        fn tok1b_without_a_system_table_relays_nothing() {
            assert!(!basic_transaction_valid(
                &bundle(0),
                MAX,
                EoaPolicy::Tok1b(None)
            ));
        }

        #[test]
        fn zero_gas_limit_and_oversize_are_dropped_on_tok1b() {
            let mut tx = bundle(0);
            tx.gas_limit = 0;
            assert!(!basic_transaction_valid(&tx, MAX, TOK1B));
            let mut big = bundle(0);
            big.gas_limit = 30_000_001;
            assert!(!basic_transaction_valid(&big, MAX, TOK1B));
            assert!(!basic_transaction_valid(&bundle(0), 8, TOK1B));
        }

        #[test]
        fn other_genesis_keep_the_one_gwei_floor() {
            assert!(!basic_transaction_valid(&bundle(0), MAX, EoaPolicy::Off));
            assert!(!basic_transaction_valid(
                &bundle(999_999_999),
                MAX,
                EoaPolicy::Off
            ));
            assert!(basic_transaction_valid(
                &bundle(1_000_000_000),
                MAX,
                EoaPolicy::Off
            ));
            // Off: no target rule at this layer (the mempool decides).
            let mut other = bundle(1_000_000_000);
            other.to = Some(key_of([0x22; 20]));
            assert!(basic_transaction_valid(&other, MAX, EoaPolicy::Off));
        }
    }

    #[tokio::test]
    async fn test_seen_cache() {
        let peer_manager = Arc::new(PeerManager::new(PeerManagerConfig::default()));
        let gossip = GossipProtocol::new(GossipConfig::default(), peer_manager);

        // Use a simple hash for testing
        let hash = Hash::new([1; 32]);

        // First time seeing block
        assert!(gossip.seen_blocks.get(&hash).is_none());

        // Mark as seen
        gossip.seen_blocks.insert(
            hash,
            SeenItem {
                hash,
                first_seen: Instant::now(),
                propagated: false,
            },
        );

        // Should now be in cache
        assert!(gossip.seen_blocks.get(&hash).is_some());
    }

    #[tokio::test]
    async fn test_cache_cleanup() {
        let config = GossipConfig {
            max_seen_cache: 3,
            ..Default::default()
        };

        let peer_manager = Arc::new(PeerManager::new(PeerManagerConfig::default()));
        let gossip = GossipProtocol::new(config, peer_manager);

        // Add more items than max
        for i in 0..5 {
            let hash = Hash::new([i; 32]);
            gossip.seen_blocks.insert(
                hash,
                SeenItem {
                    hash,
                    first_seen: Instant::now() - Duration::from_secs(i as u64),
                    propagated: false,
                },
            );
        }

        gossip.cleanup_seen_cache().await;

        // Should only keep max_seen_cache items
        assert!(gossip.seen_blocks.len() <= 3);
    }

    /// SECREM-01 NET-3: seen_learning must be hard-capped at
    /// max_seen_cache (oldest evicted first), not just TTL-pruned —
    /// an attacker can mint unique (height, participant) pairs
    /// faster than the TTL expires them.
    #[tokio::test]
    async fn test_seen_learning_max_size_eviction() {
        let config = GossipConfig {
            max_seen_cache: 3,
            // Long TTL so only the max-size path can evict
            seen_cache_ttl: Duration::from_secs(3600),
            ..Default::default()
        };

        let peer_manager = Arc::new(PeerManager::new(PeerManagerConfig::default()));
        let gossip = GossipProtocol::new(config, peer_manager);

        // Add more entries than max; entry i is i seconds old, so
        // higher i = older = evicted first.
        for i in 0..6u8 {
            let key = LearningDedup {
                checkpoint_height: i as u64,
                participant: PublicKey::new([i; 32]),
            };
            gossip
                .seen_learning
                .insert(key, Instant::now() - Duration::from_secs(i as u64));
        }

        gossip.cleanup_seen_cache().await;

        assert!(
            gossip.seen_learning.len() <= 3,
            "seen_learning must be capped at max_seen_cache, got {}",
            gossip.seen_learning.len()
        );
        // Newest entries (smallest age) survive
        for i in 0..3u8 {
            let key = LearningDedup {
                checkpoint_height: i as u64,
                participant: PublicKey::new([i; 32]),
            };
            assert!(
                gossip.seen_learning.contains_key(&key),
                "newest learning entry {} must survive eviction",
                i
            );
        }
    }
}
