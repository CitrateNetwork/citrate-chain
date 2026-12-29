// citrate/core/network/src/transport.rs
//
// TCP transport with optional Noise_XX encryption for peer-to-peer communication.
// When a NoiseKeypair is provided, all connections perform a Noise handshake first,
// then run the application Hello/HelloAck over the encrypted channel.

use crate::fragment::{self, Reassembler, ReassemblyBudget};
// Inbound handshakes in flight are bounded globally, per address and per
// IPv4 /24 / IPv6 /48; a slot is held only for the handshake.
use crate::handshake_slots::{HandshakeSlot, HandshakeSlots};
use crate::noise::{self, HandshakeMode, NoiseKeypair, NoiseSession};
use crate::peer::{Direction, Peer, PeerId, PeerInfo, PeerManager};
use crate::protocol::{NetworkMessage, ProtocolVersion};
use crate::NetworkError;
use bincode;
use bytes::BytesMut;
use citrate_consensus::types::Hash;
use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tracing::{debug, info, warn};

/// NET-M7: sliding window for the per-IP inbound accept rate limit.
const INBOUND_ACCEPT_WINDOW: Duration = Duration::from_secs(10);
/// NET-M7: max inbound TCP accepts (each forcing a Noise handshake) permitted
/// from a single source IP within `INBOUND_ACCEPT_WINDOW`. Honest peers dial
/// once and stay connected, so this is generous headroom for reconnect churn.
const MAX_INBOUND_ACCEPTS_PER_IP: u32 = 10;
/// NET-M7: hard cap on the number of distinct source IPs tracked by the accept
/// limiter, so the limiter's own map cannot be turned into a memory-growth
/// vector by spoofed/rotating source addresses. When exceeded, the whole window
/// is reset (fail-open on the accounting, never fail-open on capacity — PT-11
/// still gates at `max_peers`).
const MAX_ACCEPT_RL_ENTRIES: usize = 16_384;

/// NET-M7: returns `true` if an inbound connection from `ip` may proceed to the
/// Noise handshake, `false` if it has exceeded the per-IP accept rate in the
/// current window. Prunes expired windows opportunistically.
fn inbound_accept_permitted(rl: &Mutex<HashMap<IpAddr, (Instant, u32)>>, ip: IpAddr) -> bool {
    let now = Instant::now();
    let mut map = match rl.lock() {
        Ok(m) => m,
        // A poisoned lock must not wedge the listener — fail open on accounting;
        // PT-11 capacity gating still applies downstream.
        Err(poisoned) => poisoned.into_inner(),
    };

    // Opportunistic prune of expired windows on every call keeps the map small
    // under honest churn.
    map.retain(|_, (start, _)| now.duration_since(*start) < INBOUND_ACCEPT_WINDOW);

    // If the map is still oversized (a spoofed-source flood), reset it rather
    // than let it grow unbounded.
    if map.len() > MAX_ACCEPT_RL_ENTRIES {
        map.clear();
    }

    match map.get_mut(&ip) {
        Some((start, count)) => {
            if now.duration_since(*start) >= INBOUND_ACCEPT_WINDOW {
                *start = now;
                *count = 1;
                true
            } else if *count < MAX_INBOUND_ACCEPTS_PER_IP {
                *count = count.saturating_add(1);
                true
            } else {
                false
            }
        }
        None => {
            map.insert(ip, (now, 1));
            true
        }
    }
}

/// Longest a connection may spend in the pre-registration stage: the Noise
/// handshake plus the Hello/HelloAck exchange, from the moment the
/// per-connection task starts until the peer is registered. One deadline covers
/// the whole stage, inbound and outbound, so a peer that stops part-way (sends
/// nothing, stops after Noise message 1, or never sends its Hello) is dropped
/// and its task, socket and buffers are released. Node-local: no wire change.
pub const PRE_REGISTRATION_TIMEOUT: Duration = Duration::from_secs(10);

/// Parameters sent during handshake.
#[derive(Debug, Clone)]
pub struct HandshakeParams {
    pub network_id: u32,
    pub genesis_hash: Hash,
    /// LIVE head (height, hash), shared with the node and read FRESH at every
    /// handshake. Previously this was a static (height, hash) snapshot captured
    /// at transport construction — i.e. genesis (height 0) for a node that boots
    /// fresh. A producer therefore advertised head 0 forever, so no follower's
    /// Hello/HelloAck sync-trigger ever fired and no one ever synced. The node
    /// updates this via `HandshakeParams::head` as its applied tip advances.
    pub head: Arc<tokio::sync::RwLock<(u64, Hash)>>,
}

impl HandshakeParams {
    /// Read the current advertised head (height, hash).
    pub async fn current_head(&self) -> (u64, Hash) {
        *self.head.read().await
    }
}

/// TCP-based transport with optional Noise encryption and length-delimited frames.
pub struct NetworkTransport {
    peer_manager: Arc<PeerManager>,
    local_id: PeerId,
    params: HandshakeParams,
    noise_keypair: Option<Arc<NoiseKeypair>>,
    /// Which Noise handshake every connection runs: hybrid (X-Wing psk3) on a
    /// TOK1B genesis, classical elsewhere. Fixed at construction from the
    /// genesis; there is no setter in a node build.
    handshake_mode: HandshakeMode,
    /// Allowed peer Noise public keys (hex-encoded).
    /// When non-empty, only peers whose Noise public key hex is in this set can connect.
    /// When empty, all peers are allowed (open mode).
    allowed_peers: Arc<HashSet<String>>,
    /// Bytes reserved by partial fragmented messages, shared by every connection
    /// (protocol 1.4; `fragment::ReassemblyBudget`).
    reassembly: Arc<ReassemblyBudget>,
}

const MAX_FRAME_LEN: usize = 1024 * 1024; // 1MB

/// Longest a writer task may spend pushing ONE frame to a peer (#149).
///
/// There is no natural bound otherwise: when a peer stops reading, its TCP
/// receive window closes and `sink.send` parks with no error and no timeout —
/// indefinitely, because a peer that is merely wedged (not dead) never sends a
/// RST. A parked writer stops draining its peer's send queue, and a full send
/// queue is what deadlocked every node on chain 40204 (see `Peer::send`).
///
/// 30s is deliberately generous relative to the 2s sync tick and the 60 KiB
/// serve budget: any peer that is alive at all clears a frame in far less, so
/// hitting this is evidence the peer is gone rather than slow. It matches
/// `SyncConfig::request_timeout`, so a write that times out and a sync request
/// that times out describe the same dead peer instead of disagreeing.
const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Longest a Noise handshake (either direction) may take before the connection
/// is dropped. An honest handshake is three small messages; without a bound a
/// peer that stops after message 1 held its task and buffers indefinitely.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Can `msg` (serialized to `len` bytes) go out as one Noise message?
///
/// r1007 cold-sync wedge (2026-11-14): Noise refuses a plaintext over
/// [`noise::MAX_NOISE_PLAINTEXT_LEN`] with `Error::Input`, before it touches
/// the session nonce. The writers used to treat that like a dead socket and
/// `break`, which dropped the peer and every message queued behind the
/// oversized one: boot1/2/3 tore down a syncing node's connection every ~30 s
/// answering its height-1553 `GetBlocks`. The session is still good, so the
/// writer now drops only the message that cannot be sent, says so, and keeps
/// going. Other encrypt errors (nonce exhausted, no key) still close.
fn fits_one_noise_message(msg: &NetworkMessage, len: usize, addr: SocketAddr) -> bool {
    if len <= noise::MAX_NOISE_PLAINTEXT_LEN {
        return true;
    }
    warn!(
        "dropping a {} message to {}: {} bytes is over the {}-byte Noise message cap \
         (connection kept; the sender must split it)",
        msg.kind(),
        addr,
        len,
        noise::MAX_NOISE_PLAINTEXT_LEN
    );
    false
}

/// The wire payloads for one serialized message to one peer (protocol 1.4).
///
/// Unencrypted: the serialization as is (the 1 MiB frame codec bounds it). Encrypted: one
/// Noise ciphertext when it fits one Noise message; otherwise, when the peer reassembles
/// fragments (`fragments`), one ciphertext per [`NetworkMessage::Fragment`] (each fits one
/// Noise message, `crate::fragment`); otherwise nothing (dropped and logged, as before
/// 1.4). `Err` only when encryption itself fails (the caller closes the connection).
fn wire_payloads(
    msg: &NetworkMessage,
    ser: Vec<u8>,
    noise: Option<&NoiseSession>,
    fragments: bool,
    seq: &mut u32,
    addr: SocketAddr,
) -> Result<Vec<Vec<u8>>, NetworkError> {
    let Some(ns) = noise else {
        return Ok(vec![ser]);
    };
    if ser.len() <= noise::MAX_NOISE_PLAINTEXT_LEN {
        return Ok(vec![ns.encrypt(&ser)?]);
    }
    if !fragments {
        fits_one_noise_message(msg, ser.len(), addr);
        return Ok(Vec::new());
    }
    let pieces = match fragment::split(&ser, *seq) {
        Ok(p) => p,
        Err(e) => {
            warn!(
                "dropping a {} message to {}: {} ({} bytes)",
                msg.kind(),
                addr,
                e,
                ser.len()
            );
            return Ok(Vec::new());
        }
    };
    *seq = seq.wrapping_add(1);
    let mut out = Vec::with_capacity(pieces.len());
    for piece in &pieces {
        let pser = bincode::serialize(piece)
            .map_err(|e| NetworkError::ProtocolError(format!("fragment encode: {e}")))?;
        out.push(ns.encrypt(&pser)?);
    }
    Ok(out)
}

/// Peer-score penalty for reassembly abuse: a partial message left to stall past
/// `fragment::REASSEMBLY_TIMEOUT`, or a peer over its reassembly memory budget. The same
/// weight as an invalid block (`gossip::SCORE_INVALID_BLOCK`); the connection is also
/// dropped, as for every fragment error.
const SCORE_REASSEMBLY_ABUSE: i32 = -25;

/// Why an inbound plaintext was refused. The connection is dropped either way;
/// `penalise` also charges [`SCORE_REASSEMBLY_ABUSE`] to the peer.
#[derive(Debug)]
struct InboundError {
    reason: String,
    penalise: bool,
}

impl std::fmt::Display for InboundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl From<String> for InboundError {
    fn from(reason: String) -> Self {
        Self {
            reason,
            penalise: false,
        }
    }
}

impl From<fragment::FragmentError> for InboundError {
    fn from(e: fragment::FragmentError) -> Self {
        Self {
            penalise: e.penalised(),
            reason: e.to_string(),
        }
    }
}

/// One decrypted inbound plaintext, received at `now`, to the message it completes, if
/// any (protocol 1.4).
///
/// A [`NetworkMessage::Fragment`] goes to the connection's reassembler: `Ok(None)` while
/// the message is incomplete, the decoded message when it completes. Any other message
/// while a fragmented one is incomplete, a malformed fragment sequence, a fragment past
/// the partial's deadline, a peer over its reassembly budget, or a reassembled message
/// that is itself a fragment is `Err` (the caller drops the connection, as for any decode
/// failure, and penalises the peer when the error says so).
fn inbound_message(
    reasm: &mut Reassembler,
    plaintext: &[u8],
    now: Instant,
) -> Result<Option<NetworkMessage>, InboundError> {
    match NetworkMessage::decode_inbound(plaintext).map_err(|e| e.to_string())? {
        NetworkMessage::Fragment {
            seq,
            index,
            count,
            total_len,
            data,
        } => match reasm.push(seq, index, count, total_len, data, now)? {
            None => Ok(None),
            Some(buf) => match NetworkMessage::decode_inbound(&buf).map_err(|e| e.to_string())? {
                NetworkMessage::Fragment { .. } => {
                    Err("a reassembled message is itself a fragment"
                        .to_string()
                        .into())
                }
                m => Ok(Some(m)),
            },
        },
        _ if reasm.in_progress() => Err(fragment::FragmentError::Interleaved.into()),
        m => Ok(Some(m)),
    }
}

/// Resolves at `deadline` (a partial message's expiry); never when there is none. The
/// reader selects on it with the socket, so a peer that stops sending mid-message is
/// dropped even if it never sends another frame.
async fn reassembly_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await,
        None => std::future::pending::<()>().await,
    }
}

/// Writes `payloads` (one message's frames) in order. `false`: the connection is gone.
///
/// #149 — link 1 of the fleet deadlock. A bare `sink.send(..).await` parks FOREVER when
/// the peer stops reading: the TCP window closes, no RST is ever sent, and there is no
/// timeout. rpc-1 sat at Send-Q 535,288 bytes to boot1 in exactly this state. A parked
/// writer stops draining this peer's send queue, which is what lets the queue fill and the
/// whole node wedge (see `Peer::send`). Bound it: a peer that cannot absorb one frame in
/// WRITE_TIMEOUT is gone, and dropping the connection releases the socket instead of
/// holding a queue nobody drains.
async fn send_payloads<S>(sink: &mut S, payloads: Vec<Vec<u8>>, addr: SocketAddr) -> bool
where
    S: futures::Sink<bytes::Bytes> + Unpin,
    S::Error: std::fmt::Display,
{
    for payload in payloads {
        match tokio::time::timeout(WRITE_TIMEOUT, sink.send(bytes::Bytes::from(payload))).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                warn!("send to {} failed: {}", addr, e);
                return false;
            }
            Err(_) => {
                warn!(
                    "send to {} timed out after {:?} — peer is not reading; closing",
                    addr, WRITE_TIMEOUT
                );
                return false;
            }
        }
    }
    true
}

impl NetworkTransport {
    pub fn new(peer_manager: Arc<PeerManager>, local_id: PeerId, params: HandshakeParams) -> Self {
        let handshake_mode =
            HandshakeMode::for_genesis(params.network_id, params.genesis_hash.as_bytes());
        if handshake_mode.is_hybrid() {
            info!(
                "P2P handshake: hybrid Noise_XXpsk3 + X-Wing (ML-KEM-768) required for every peer"
            );
        }
        Self {
            peer_manager,
            local_id,
            params,
            handshake_mode,
            noise_keypair: None,
            allowed_peers: Arc::new(HashSet::new()),
            reassembly: ReassemblyBudget::new(),
        }
    }

    /// Set the peer whitelist. Only peers whose Noise public key hex is in this set
    /// will be allowed to connect. Empty set means open mode.
    pub fn with_allowed_peers(mut self, peers: Vec<String>) -> Self {
        if !peers.is_empty() {
            info!("P2P peer whitelist enabled: {} allowed keys", peers.len());
        }
        self.allowed_peers = Arc::new(peers.into_iter().collect());
        self
    }

    /// Enable Noise_XX encrypted transport.
    pub fn with_noise(mut self, keypair: NoiseKeypair) -> Self {
        info!(
            "Noise encryption enabled (pubkey={}...)",
            short_hex(&keypair.public_key_hex())
        );
        self.noise_keypair = Some(Arc::new(keypair));
        self
    }

    /// The handshake this transport runs.
    pub fn handshake_mode(&self) -> &HandshakeMode {
        &self.handshake_mode
    }

    /// Test-only: run a given handshake mode regardless of the process flag.
    #[cfg(test)]
    pub(crate) fn with_handshake_mode(mut self, mode: HandshakeMode) -> Self {
        self.handshake_mode = mode;
        self
    }

    /// Start an async TCP listener and accept inbound peers
    pub async fn start_listener(&self, addr: SocketAddr) -> Result<(), NetworkError> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| NetworkError::TransportError(format!("bind {}: {}", addr, e)))?;
        info!("P2P listener on {}", addr);

        let pm = self.peer_manager.clone();
        let local_id = self.local_id.clone();
        let params = self.params.clone();
        let noise_kp = self.noise_keypair.clone();
        let mode = self.handshake_mode.clone();
        let allowed = self.allowed_peers.clone();
        let reassembly = self.reassembly.clone();
        refuse_plaintext_when_hybrid(&mode, noise_kp.is_some())?;
        let handshake_slots = HandshakeSlots::default();

        // CHAIN-B-A007 / NET-M7: per-IP inbound accept rate limiter. The PT-11
        // at-capacity check below stops a flood only once the peer table is
        // FULL; before that, every inbound TCP connect runs a full (CPU-heavy)
        // Noise_XX X25519 handshake before any identity/whitelist check, so a
        // single host can churn connect/handshake/drop to burn pre-auth CPU and
        // monopolize inbound slots. Bound the rate at which any one IP can force
        // a handshake. Honest peers reconnect rarely, so this is inert on honest
        // traffic. The map is pruned opportunistically so it cannot itself grow
        // without bound.
        let accept_rl: Arc<Mutex<HashMap<IpAddr, (Instant, u32)>>> =
            Arc::new(Mutex::new(HashMap::new()));

        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, remote)) => {
                        // NET-M7: per-IP accept rate limit (pre-Noise).
                        if !inbound_accept_permitted(&accept_rl, remote.ip()) {
                            debug!(
                                "Rejecting inbound from {} — per-IP accept rate exceeded",
                                remote
                            );
                            drop(stream);
                            continue;
                        }

                        // PT-11: Reject inbound connections before Noise handshake
                        // when at capacity, preventing CPU-expensive handshake flooding
                        let (total, _inbound, _outbound) = pm.get_peer_counts().await;
                        if total >= pm.max_peers() {
                            debug!(
                                "Rejecting inbound from {} — at capacity ({}/{})",
                                remote,
                                total,
                                pm.max_peers()
                            );
                            drop(stream);
                            continue;
                        }

                        let pm = pm.clone();
                        let local_id = local_id.clone();
                        let params = params.clone();
                        // In-flight handshake limits: global, per address, per prefix.
                        let handshake_slot = match handshake_slots.try_acquire(remote.ip()) {
                            Ok(slot) => slot,
                            Err(limit) => {
                                debug!(
                                    "Rejecting inbound from {} — handshake slots exhausted ({:?} limit)",
                                    remote, limit
                                );
                                drop(stream);
                                continue;
                            }
                        };

                        let noise_kp = noise_kp.clone();
                        let mode = mode.clone();
                        let allowed = allowed.clone();
                        let reassembly = reassembly.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_inbound(
                                stream,
                                remote,
                                pm,
                                local_id,
                                params,
                                noise_kp,
                                mode,
                                handshake_slot,
                                allowed,
                                reassembly,
                            )
                            .await
                            {
                                warn!("inbound error from {}: {}", remote, e);
                            }
                        });
                    }
                    Err(e) => {
                        warn!("listener accept error: {}", e);
                    }
                }
            }
        });

        Ok(())
    }

    /// Dial an outbound peer
    pub async fn connect_to(&self, addr: SocketAddr) -> Result<(), NetworkError> {
        self.connect_to_inner(addr, None).await
    }

    /// Dial an outbound peer and verify its Noise identity matches `expected_id`.
    ///
    /// WP-H.2: Bootnode trust root enforcement. When a bootnode declares its
    /// Noise public key (e.g. `noise_<hex>@ip:port`), we verify the remote's
    /// Noise static key produces the expected PeerId. This prevents DNS/IP
    /// hijack attacks from impersonating trusted bootnodes.
    pub async fn connect_to_trusted(
        &self,
        addr: SocketAddr,
        expected_id: PeerId,
    ) -> Result<(), NetworkError> {
        self.connect_to_inner(addr, Some(expected_id)).await
    }

    async fn connect_to_inner(
        &self,
        addr: SocketAddr,
        expected_id: Option<PeerId>,
    ) -> Result<(), NetworkError> {
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| NetworkError::TransportError(format!("connect {}: {}", addr, e)))?;
        let pm = self.peer_manager.clone();
        let local_id = self.local_id.clone();
        let params = self.params.clone();
        let noise_kp = self.noise_keypair.clone();
        let mode = self.handshake_mode.clone();
        let allowed = self.allowed_peers.clone();
        let reassembly = self.reassembly.clone();
        refuse_plaintext_when_hybrid(&mode, noise_kp.is_some())?;
        tokio::spawn(async move {
            if let Err(e) = handle_outbound(
                stream,
                addr,
                pm,
                local_id,
                params,
                noise_kp,
                mode,
                expected_id,
                allowed,
                reassembly,
            )
            .await
            {
                warn!("outbound error to {}: {}", addr, e);
            }
        });
        Ok(())
    }
}

/// Run a Noise handshake with [`HANDSHAKE_TIMEOUT`].
async fn bounded_handshake(
    hs: impl std::future::Future<Output = Result<NoiseSession, NetworkError>>,
) -> Result<NoiseSession, NetworkError> {
    bounded_handshake_within(HANDSHAKE_TIMEOUT, hs).await
}

async fn bounded_handshake_within(
    limit: Duration,
    hs: impl std::future::Future<Output = Result<NoiseSession, NetworkError>>,
) -> Result<NoiseSession, NetworkError> {
    tokio::time::timeout(limit, hs)
        .await
        .map_err(|_| NetworkError::TransportError("noise handshake timed out".into()))?
}

/// A TOK1B (hybrid) transport never runs without Noise: there is no
/// plaintext peer path on that network.
fn refuse_plaintext_when_hybrid(mode: &HandshakeMode, has_noise: bool) -> Result<(), NetworkError> {
    if mode.is_hybrid() && !has_noise {
        return Err(NetworkError::ProtocolError(
            "this network requires the hybrid post-quantum Noise transport; \
             a transport without a Noise keypair is refused"
                .into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Inbound connection handler
// ---------------------------------------------------------------------------

type FramedTcp = Framed<TcpStream, LengthDelimitedCodec>;

/// A connection that finished the pre-registration stage, ready to register.
struct InboundStaged {
    sink: SplitSink<FramedTcp, bytes::Bytes>,
    stream_rx: SplitStream<FramedTcp>,
    noise_session: Option<Arc<noise::NoiseSession>>,
    remote_id: PeerId,
    remote_head_height: u64,
    remote_head_hash: Hash,
    version: ProtocolVersion,
}

/// The error for a connection that ran out of `PRE_REGISTRATION_TIMEOUT`.
fn pre_registration_timed_out(direction: &str, addr: SocketAddr) -> NetworkError {
    debug!(
        "{} {}: pre-registration stage exceeded {:?}; dropping",
        direction, addr, PRE_REGISTRATION_TIMEOUT
    );
    NetworkError::TransportError(format!(
        "{} pre-registration exceeded {:?}",
        direction, PRE_REGISTRATION_TIMEOUT
    ))
}

#[allow(clippy::too_many_arguments)]
async fn handle_inbound(
    stream: TcpStream,
    addr: SocketAddr,
    peer_manager: Arc<PeerManager>,
    local_id: PeerId,
    params: HandshakeParams,
    noise_keypair: Option<Arc<NoiseKeypair>>,
    mode: HandshakeMode,
    handshake_slot: HandshakeSlot,
    allowed_peers: Arc<HashSet<String>>,
    reassembly: Arc<ReassemblyBudget>,
) -> Result<(), NetworkError> {
    // TOK1B: no plaintext path (a hybrid node refuses to run without Noise).
    refuse_plaintext_when_hybrid(&mode, noise_keypair.is_some())?;
    // Hardening: the Noise handshake, the Hello read and the HelloAck write all
    // run under one deadline. A peer that stops anywhere in this stage is
    // dropped when it expires, which releases this task and its socket.
    let InboundStaged {
        mut sink,
        mut stream_rx,
        noise_session,
        remote_id,
        remote_head_height,
        remote_head_hash,
        version,
    } = tokio::time::timeout(
        PRE_REGISTRATION_TIMEOUT,
        inbound_pre_registration(
            stream,
            addr,
            &local_id,
            &params,
            noise_keypair,
            &mode,
            handshake_slot,
            &allowed_peers,
        ),
    )
    .await
    .map_err(|_| pre_registration_timed_out("inbound", addr))??;

    // Create peer channels
    let (to_wire_tx, mut to_wire_rx) = mpsc::channel::<NetworkMessage>(256);
    let (_from_wire_tx, from_wire_rx) = mpsc::channel::<NetworkMessage>(256);

    let mut info = PeerInfo::new(remote_id.clone(), addr, Direction::Inbound);
    info.state = super::peer::PeerState::Connected;
    info.head_height = remote_head_height;
    info.reported_head_height = remote_head_height;
    info.reported_at = Instant::now();
    info.head_hash =
        normalize_genesis_head(remote_head_height, remote_head_hash, params.genesis_hash);
    // Gates V2 native transaction relay to this peer (`Peer::send`).
    info.version = Some(version);
    let peer = Arc::new(Peer::new(info, to_wire_tx.clone(), from_wire_rx));
    peer_manager.add_peer(peer.clone()).await?;

    let encrypted = noise_session.is_some();
    info!(
        "Inbound peer connected: {} from {} (encrypted={})",
        remote_id, addr, encrypted
    );

    // Writer: forward messages from send queue to wire.
    //
    // CONNECTION DEDUP: this task owns `sink`, one half of the socket. It must
    // stop when the peer manager supersedes or drops this connection, or the
    // socket stays ESTABLISHED with nothing routing to it — the orphan leak that
    // left boot1 with 25 live connections and its block responses queued onto a
    // half-open one. Returning from here drops `sink`.
    let noise_w = noise_session.clone();
    let (shutdown_w, closed_w) = peer.shutdown_handles();
    // #152: the writer must be able to EVICT, not just stop. See the cleanup at
    // the end of this task for why a writer that exits quietly is a corpse.
    let pm_w = peer_manager.clone();
    let peer_w = peer.clone();
    let id_w = remote_id.clone();
    tokio::spawn(async move {
        let mut frag_seq: u32 = 0;
        loop {
            // Latched flag first: `notify_waiters` only wakes tasks already
            // parked, so a close that fires while we are mid-iteration would be
            // missed by the select alone.
            if closed_w.load(Ordering::SeqCst) {
                break;
            }
            let msg = tokio::select! {
                biased;
                _ = shutdown_w.notified() => break,
                m = to_wire_rx.recv() => m,
            };
            let Some(msg) = msg else { break };
            let ser = match bincode::serialize(&msg) {
                Ok(ser) => ser,
                Err(e) => {
                    warn!("encode failed: {}", e);
                    break;
                }
            };
            // Protocol 1.4: an encrypted message over one Noise message is split for a
            // peer that reassembles (`wire_payloads`), dropped for one that does not.
            let fragments = noise_w.is_some()
                && ser.len() > noise::MAX_NOISE_PLAINTEXT_LEN
                && peer_w.speaks_fragments().await;
            let payloads = match wire_payloads(
                &msg,
                ser,
                noise_w.as_deref(),
                fragments,
                &mut frag_seq,
                addr,
            ) {
                Ok(p) => p,
                Err(e) => {
                    warn!("encrypt failed: {}", e);
                    break;
                }
            };
            if !send_payloads(&mut sink, payloads, addr).await {
                break;
            }
        }
        // #152 — A WRITER THAT EXITS QUIETLY LEAVES A CORPSE.
        //
        // This task owns the receiving half of the peer's send queue, so when it
        // returns, that channel is CLOSED and no message can ever be sent to this
        // peer again. Until now it just returned: the `Peer` stayed registered in
        // the manager with `closed == false` and its last advertised head intact.
        //
        // Sync selection picks on advertised head, so the dead peer kept winning.
        // Every send failed; a failed send records no pending request, so it never
        // timed out; and the penalty box (#136) is driven entirely by timeouts, so
        // it never de-preferred or dropped it. The node retried a corpse forever
        // (`ph=0 pb=0 req_headers=false req_blocks=false` every 2s, four peers
        // "connected", correct target, zero timeouts — chain 40204, #151).
        //
        // The READER already did this correctly at all four of its exits; the
        // comment at its EOF path even records the same bug being fixed there
        // ("Was: break WITHOUT remove_peer — the peer stayed registered"). It was
        // never mirrored here, which is why the failure was intermittent: whichever
        // side noticed the dead connection FIRST decided the outcome. Reader first
        // → evicted and re-dialed. Writer first → corpse.
        //
        // `close()` before eviction so the reader stops too, and
        // `remove_peer_if_current` so a reconnection that already replaced this
        // entry is not torn down by its predecessor's cleanup.
        peer_w.close();
        pm_w.remove_peer_if_current(&id_w, &peer_w).await;
    });

    // Reader loop with rate limiting. Owns the other socket half, so it honours
    // the same close signal as the writer — otherwise the read side keeps the
    // connection alive even after the writer has gone.
    let noise_r = noise_session;
    let mut reasm = Reassembler::new(reassembly, addr.ip());
    let (shutdown_r, closed_r) = peer.shutdown_handles();
    let mut msg_count = 0u32;
    let mut frag_frames = 0u32;
    let mut window_start = std::time::Instant::now();
    const MAX_MSGS_PER_SEC: u32 = 200;
    loop {
        if closed_r.load(Ordering::SeqCst) {
            break;
        }
        let frame = tokio::select! {
            biased;
            _ = shutdown_r.notified() => break,
            // Protocol 1.4: a partial message that stalls is dropped with its reservation.
            _ = reassembly_deadline(reasm.deadline()) => {
                if let Err(e) = reasm.expire(Instant::now()) {
                    warn!("{} from {} — closing", e, addr);
                    peer_manager
                        .update_peer_score(&remote_id, SCORE_REASSEMBLY_ABUSE)
                        .await;
                    peer_manager.remove_peer_if_current(&remote_id, &peer).await;
                    break;
                }
                continue;
            }
            f = stream_rx.next() => match f {
                Some(f) => f,
                None => break,
            },
        };
        if window_start.elapsed() > std::time::Duration::from_secs(1) {
            window_start = std::time::Instant::now();
            msg_count = 0;
            frag_frames = 0;
        }
        match frame {
            Ok(bytes) => {
                let plaintext = if let Some(ref ns) = noise_r {
                    match ns.decrypt(&bytes) {
                        Ok(pt) => pt,
                        Err(e) => {
                            warn!("decrypt failed from {}: {}", addr, e);
                            peer_manager.remove_peer_if_current(&remote_id, &peer).await;
                            break;
                        }
                    }
                } else {
                    bytes.to_vec()
                };
                // Rate limit (protocol 1.4): a fragment frame counts against its own budget, a
                // whole message against MAX_MSGS_PER_SEC, so one fragmented message is one message.
                let over = if fragment::is_fragment_frame(&plaintext) {
                    frag_frames = frag_frames.saturating_add(1);
                    frag_frames > fragment::MAX_FRAGMENT_FRAMES_PER_SEC
                } else {
                    msg_count = msg_count.saturating_add(1);
                    msg_count > MAX_MSGS_PER_SEC
                };
                if over {
                    warn!("rate limit exceeded from {} — closing", addr);
                    peer_manager.remove_peer_if_current(&remote_id, &peer).await;
                    break;
                }
                // SECURITY (C-01 network variant): decode_inbound strips any
                // peer-asserted `ecdsa_verified` flag at the deserialization
                // boundary, so a gossiped tx can never claim a verification
                // this node did not perform.
                match inbound_message(&mut reasm, &plaintext, Instant::now()) {
                    Ok(Some(msg)) => {
                        peer_manager.forward_incoming(remote_id.clone(), msg).await;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        // Was: break WITHOUT remove_peer — the peer stayed registered
                        // and counted after a decode failure, leaking an inbound slot
                        // (every other exit from this loop de-registers). De-register.
                        warn!("decode failed from {}: {}", addr, e);
                        if e.penalise {
                            peer_manager
                                .update_peer_score(&remote_id, SCORE_REASSEMBLY_ABUSE)
                                .await;
                        }
                        peer_manager.remove_peer_if_current(&remote_id, &peer).await;
                        break;
                    }
                }
            }
            Err(e) => {
                debug!("peer {} closed: {}", remote_id, e);
                peer_manager.remove_peer_if_current(&remote_id, &peer).await;
                break;
            }
        }
    }
    Ok(())
}

/// Inbound pre-registration stage: Noise (if enabled), whitelist, Hello read
/// and checks, HelloAck write. Always run under `PRE_REGISTRATION_TIMEOUT`.
#[allow(clippy::too_many_arguments)]
async fn inbound_pre_registration(
    mut stream: TcpStream,
    addr: SocketAddr,
    local_id: &PeerId,
    params: &HandshakeParams,
    noise_keypair: Option<Arc<NoiseKeypair>>,
    mode: &HandshakeMode,
    handshake_slot: HandshakeSlot,
    allowed_peers: &HashSet<String>,
) -> Result<InboundStaged, NetworkError> {
    // Noise handshake (if enabled; always, and hybrid, on a TOK1B genesis), bounded in time;
    // the in-flight slot is released as soon as it ends.
    let noise_session = if let Some(ref kp) = noise_keypair {
        Some(bounded_handshake(noise::handshake_responder_with(&mut stream, kp, mode)).await?)
    } else {
        None
    };
    drop(handshake_slot);

    // Sprint 03: Peer whitelist check — reject non-whitelisted peers after Noise handshake.
    if !allowed_peers.is_empty() {
        if let Some(ref ns) = noise_session {
            let remote_hex = hex::encode(ns.remote_public_key());
            if !allowed_peers.contains(&remote_hex) {
                warn!(
                    "PEER_WHITELIST_REJECTED inbound from {} (noise_key={}...)",
                    addr,
                    remote_hex.get(..16).unwrap_or(&remote_hex)
                );
                return Err(NetworkError::ProtocolError(
                    "peer not in allowed_peers whitelist".into(),
                ));
            }
            debug!(
                "Peer whitelist check passed for {}",
                remote_hex.get(..16).unwrap_or(&remote_hex)
            );
        } else {
            warn!(
                "Peer whitelist configured but Noise is disabled — rejecting {}",
                addr
            );
            return Err(NetworkError::ProtocolError(
                "peer whitelist requires Noise encryption".into(),
            ));
        }
    }

    let noise_session = noise_session.map(Arc::new);

    let codec = LengthDelimitedCodec::builder()
        .max_frame_length(MAX_FRAME_LEN)
        .new_codec();
    let framed = Framed::new(stream, codec);
    let (mut sink, mut stream_rx) = framed.split();

    // Expect Hello from remote (decrypt if noise enabled)
    let hello_bytes = match stream_rx.next().await {
        Some(Ok(bytes)) => {
            if let Some(ref ns) = noise_session {
                BytesMut::from(ns.decrypt(&bytes)?.as_slice())
            } else {
                bytes
            }
        }
        Some(Err(e)) => return Err(NetworkError::TransportError(format!("read: {}", e))),
        None => return Err(NetworkError::TransportError("eof".into())),
    };

    let hello = NetworkMessage::decode_inbound(&hello_bytes)
        .map_err(|e| NetworkError::ProtocolError(format!("decode: {}", e)))?;

    let (remote_id, remote_head_height, remote_head_hash, version) = match hello {
        NetworkMessage::Hello {
            version,
            network_id,
            genesis_hash,
            head_height,
            head_hash,
            peer_id,
        } => {
            if !version.is_compatible(&ProtocolVersion::CURRENT) {
                return Err(NetworkError::ProtocolError("incompatible version".into()));
            }
            if network_id != params.network_id || genesis_hash != params.genesis_hash {
                return Err(NetworkError::ProtocolError("network mismatch".into()));
            }
            // WP-H.1: Verify claimed peer_id matches Noise static key identity.
            // Without this check, an attacker can claim any peer_id in their Hello
            // message while the Noise handshake proves a completely different key.
            let verified_id = if let Some(ref ns) = noise_session {
                let expected = ns.expected_remote_peer_id();
                let claimed = PeerId::new(peer_id);
                if claimed != expected {
                    warn!(
                        "IDENTITY_MISMATCH from {}: claimed={}, noise_key={}",
                        addr, claimed, expected
                    );
                    return Err(NetworkError::ProtocolError(
                        "peer_id does not match Noise static key".into(),
                    ));
                }
                expected
            } else {
                PeerId::new(peer_id)
            };
            (verified_id, head_height, head_hash, version)
        }
        _ => return Err(NetworkError::ProtocolError("expected Hello".into())),
    };

    // Send HelloAck (encrypt if noise enabled) — advertise our LIVE head.
    let (adv_height, adv_hash) = params.current_head().await;
    let ack = NetworkMessage::HelloAck {
        version: ProtocolVersion::CURRENT,
        head_height: adv_height,
        head_hash: adv_hash,
        peer_id: local_id.0.clone(),
    };
    let ser = bincode::serialize(&ack)
        .map_err(|e| NetworkError::ProtocolError(format!("encode: {}", e)))?;
    let payload = if let Some(ref ns) = noise_session {
        ns.encrypt(&ser)?
    } else {
        ser
    };
    sink.send(bytes::Bytes::from(payload))
        .await
        .map_err(|e| NetworkError::TransportError(format!("write: {}", e)))?;

    Ok(InboundStaged {
        sink,
        stream_rx,
        noise_session,
        remote_id,
        remote_head_height,
        remote_head_hash,
        version,
    })
}

// ---------------------------------------------------------------------------
// Outbound connection handler
// ---------------------------------------------------------------------------

/// A dialled connection that finished Noise and read the peer's reply to our
/// Hello, ready for the HelloAck checks and registration.
struct OutboundStaged {
    sink: SplitSink<FramedTcp, bytes::Bytes>,
    stream_rx: SplitStream<FramedTcp>,
    noise_session: Option<Arc<noise::NoiseSession>>,
    ack: NetworkMessage,
}

/// Outbound pre-registration stage: Noise (if enabled), whitelist and trust
/// root checks, Hello write, reply read. Always run under
/// `PRE_REGISTRATION_TIMEOUT`.
#[allow(clippy::too_many_arguments)]
async fn outbound_pre_registration(
    mut stream: TcpStream,
    addr: SocketAddr,
    local_id: &PeerId,
    params: &HandshakeParams,
    noise_keypair: Option<Arc<NoiseKeypair>>,
    mode: HandshakeMode,
    expected_id: Option<PeerId>,
    allowed_peers: &HashSet<String>,
) -> Result<OutboundStaged, NetworkError> {
    // Noise handshake (if enabled; always, and hybrid, on a TOK1B genesis)
    refuse_plaintext_when_hybrid(&mode, noise_keypair.is_some())?;
    let noise_session = if let Some(ref kp) = noise_keypair {
        Some(bounded_handshake(noise::handshake_initiator_with(&mut stream, kp, &mode)).await?)
    } else {
        None
    };

    // Sprint 03: Peer whitelist check for outbound connections too.
    if !allowed_peers.is_empty() {
        if let Some(ref ns) = noise_session {
            let remote_hex = hex::encode(ns.remote_public_key());
            if !allowed_peers.contains(&remote_hex) {
                warn!(
                    "PEER_WHITELIST_REJECTED outbound to {} (noise_key={}...)",
                    addr,
                    remote_hex.get(..16).unwrap_or(&remote_hex)
                );
                return Err(NetworkError::ProtocolError(
                    "peer not in allowed_peers whitelist".into(),
                ));
            }
        }
    }

    let noise_session = noise_session.map(Arc::new);

    // WP-H.2: Bootnode trust root enforcement.
    // If an expected_id was provided (e.g. from `noise_<hex>@ip:port` bootnode config),
    // verify the remote Noise static key produces that PeerId. This catches DNS/IP
    // hijack attacks where an attacker redirects traffic to their own Noise key.
    if let Some(ref expected) = expected_id {
        if let Some(ref ns) = noise_session {
            let actual = ns.expected_remote_peer_id();
            if &actual != expected {
                warn!(
                    "BOOTNODE_TRUST_VIOLATION at {}: expected={}, actual={}",
                    addr, expected, actual
                );
                return Err(NetworkError::ProtocolError(
                    "bootnode Noise key does not match expected trust root".into(),
                ));
            }
            info!("Bootnode trust root verified for {}", addr);
        } else {
            warn!(
                "Bootnode trust root configured for {} but Noise is disabled — cannot verify",
                addr
            );
        }
    }

    let codec = LengthDelimitedCodec::builder()
        .max_frame_length(MAX_FRAME_LEN)
        .new_codec();
    let framed = Framed::new(stream, codec);
    let (mut sink, mut stream_rx) = framed.split();

    // Send Hello (encrypt if noise enabled) — advertise our LIVE head.
    let (adv_height, adv_hash) = params.current_head().await;
    let hello = NetworkMessage::Hello {
        version: ProtocolVersion::CURRENT,
        network_id: params.network_id,
        genesis_hash: params.genesis_hash,
        head_height: adv_height,
        head_hash: adv_hash,
        peer_id: local_id.0.clone(),
    };
    let ser = bincode::serialize(&hello)
        .map_err(|e| NetworkError::ProtocolError(format!("encode: {}", e)))?;
    let payload = if let Some(ref ns) = noise_session {
        ns.encrypt(&ser)?
    } else {
        ser
    };
    sink.send(bytes::Bytes::from(payload))
        .await
        .map_err(|e| NetworkError::TransportError(format!("write: {}", e)))?;

    // Expect HelloAck (decrypt if noise enabled)
    let ack_bytes = match stream_rx.next().await {
        Some(Ok(bytes)) => {
            if let Some(ref ns) = noise_session {
                BytesMut::from(ns.decrypt(&bytes)?.as_slice())
            } else {
                bytes
            }
        }
        Some(Err(e)) => return Err(NetworkError::TransportError(format!("read: {}", e))),
        None => return Err(NetworkError::TransportError("eof".into())),
    };

    let ack = NetworkMessage::decode_inbound(&ack_bytes)
        .map_err(|e| NetworkError::ProtocolError(format!("decode: {}", e)))?;

    Ok(OutboundStaged {
        sink,
        stream_rx,
        noise_session,
        ack,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_outbound(
    stream: TcpStream,
    addr: SocketAddr,
    peer_manager: Arc<PeerManager>,
    local_id: PeerId,
    params: HandshakeParams,
    noise_keypair: Option<Arc<NoiseKeypair>>,
    mode: HandshakeMode,
    expected_id: Option<PeerId>,
    allowed_peers: Arc<HashSet<String>>,
    reassembly: Arc<ReassemblyBudget>,
) -> Result<(), NetworkError> {
    // Hardening: the Noise handshake, our Hello and the HelloAck read run
    // under the same deadline as inbound, so a dialled peer that stops
    // part-way cannot hold this task and its socket.
    let OutboundStaged {
        mut sink,
        mut stream_rx,
        noise_session,
        ack,
    } = tokio::time::timeout(
        PRE_REGISTRATION_TIMEOUT,
        outbound_pre_registration(
            stream,
            addr,
            &local_id,
            &params,
            noise_keypair,
            mode,
            expected_id,
            &allowed_peers,
        ),
    )
    .await
    .map_err(|_| pre_registration_timed_out("outbound", addr))??;

    if let NetworkMessage::HelloAck {
        version,
        peer_id,
        head_height,
        head_hash,
    } = ack
    {
        if !version.is_compatible(&ProtocolVersion::CURRENT) {
            return Err(NetworkError::ProtocolError("incompatible ack".into()));
        }
        // WP-H.1: Verify claimed peer_id matches Noise static key identity.
        // Without this check, a MITM could impersonate a bootnode by claiming
        // its peer_id in the HelloAck while holding a different Noise key.
        let remote_id = if let Some(ref ns) = noise_session {
            let expected = ns.expected_remote_peer_id();
            if !peer_id.is_empty() {
                let claimed = PeerId::new(peer_id);
                if claimed != expected {
                    warn!(
                        "IDENTITY_MISMATCH from {}: claimed={}, noise_key={}",
                        addr, claimed, expected
                    );
                    return Err(NetworkError::ProtocolError(
                        "peer_id does not match Noise static key".into(),
                    ));
                }
            }
            expected
        } else if peer_id.is_empty() {
            PeerId::new(format!("tcp_{}", addr))
        } else {
            PeerId::new(peer_id)
        };
        // Create peer channels
        let (to_wire_tx, mut to_wire_rx) = mpsc::channel::<NetworkMessage>(256);
        let (_from_wire_tx, from_wire_rx) = mpsc::channel::<NetworkMessage>(256);
        let mut info = PeerInfo::new(remote_id.clone(), addr, Direction::Outbound);
        info.state = super::peer::PeerState::Connected;
        info.head_height = head_height;
        info.reported_head_height = head_height;
        info.reported_at = Instant::now();
        info.head_hash = normalize_genesis_head(head_height, head_hash, params.genesis_hash);
        // Gates V2 native transaction relay to this peer (`Peer::send`).
        info.version = Some(version);
        let peer = Arc::new(Peer::new(info, to_wire_tx.clone(), from_wire_rx));
        peer_manager.add_peer(peer.clone()).await?;

        let encrypted = noise_session.is_some();
        info!(
            "Outbound peer connected: {} at {} (encrypted={})",
            remote_id, addr, encrypted
        );

        // Writer task — see the inbound writer for why this honours `close()`,
        // and for why it must EVICT on exit (#152) rather than return quietly.
        let noise_w = noise_session.clone();
        let (shutdown_w, closed_w) = peer.shutdown_handles();
        let pm_w = peer_manager.clone();
        let peer_w = peer.clone();
        let id_w = remote_id.clone();
        tokio::spawn(async move {
            let mut frag_seq: u32 = 0;
            loop {
                if closed_w.load(Ordering::SeqCst) {
                    break;
                }
                let msg = tokio::select! {
                    biased;
                    _ = shutdown_w.notified() => break,
                    m = to_wire_rx.recv() => m,
                };
                let Some(msg) = msg else { break };
                let ser = match bincode::serialize(&msg) {
                    Ok(ser) => ser,
                    Err(e) => {
                        warn!("encode failed: {}", e);
                        break;
                    }
                };
                // Protocol 1.4: an encrypted message over one Noise message is split for a
                // peer that reassembles (`wire_payloads`), dropped for one that does not.
                let fragments = noise_w.is_some()
                    && ser.len() > noise::MAX_NOISE_PLAINTEXT_LEN
                    && peer_w.speaks_fragments().await;
                let payloads = match wire_payloads(
                    &msg,
                    ser,
                    noise_w.as_deref(),
                    fragments,
                    &mut frag_seq,
                    addr,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        warn!("encrypt failed: {}", e);
                        break;
                    }
                };
                if !send_payloads(&mut sink, payloads, addr).await {
                    break;
                }
            }
            // #152 — same eviction contract as the inbound writer; see the note
            // there. A writer that returns without evicting leaves a registered
            // peer whose send channel is closed, which the sync driver then
            // selects forever on its stale advertised head.
            peer_w.close();
            pm_w.remove_peer_if_current(&id_w, &peer_w).await;
        });

        // Reader loop with rate limiting — same close contract as inbound.
        let noise_r = noise_session;
        let mut reasm = Reassembler::new(reassembly, addr.ip());
        let (shutdown_r, closed_r) = peer.shutdown_handles();
        let mut msg_count = 0u32;
        let mut frag_frames = 0u32;
        let mut window_start = std::time::Instant::now();
        const MAX_MSGS_PER_SEC: u32 = 200;
        loop {
            if closed_r.load(Ordering::SeqCst) {
                break;
            }
            let frame = tokio::select! {
                biased;
                _ = shutdown_r.notified() => break,
                // Protocol 1.4: a partial message that stalls is dropped with its reservation.
                _ = reassembly_deadline(reasm.deadline()) => {
                    if let Err(e) = reasm.expire(Instant::now()) {
                        warn!("{} from {} — closing", e, addr);
                        peer_manager
                            .update_peer_score(&remote_id, SCORE_REASSEMBLY_ABUSE)
                            .await;
                        peer_manager.remove_peer_if_current(&remote_id, &peer).await;
                        break;
                    }
                    continue;
                }
                f = stream_rx.next() => match f {
                    Some(f) => f,
                    None => break,
                },
            };
            if window_start.elapsed() > std::time::Duration::from_secs(1) {
                window_start = std::time::Instant::now();
                msg_count = 0;
                frag_frames = 0;
            }
            match frame {
                Ok(bytes) => {
                    let plaintext = if let Some(ref ns) = noise_r {
                        match ns.decrypt(&bytes) {
                            Ok(pt) => pt,
                            Err(e) => {
                                warn!("decrypt failed from {}: {}", addr, e);
                                peer_manager.remove_peer_if_current(&remote_id, &peer).await;
                                break;
                            }
                        }
                    } else {
                        bytes.to_vec()
                    };
                    // Rate limit (protocol 1.4): a fragment frame counts against its own budget, a
                    // whole message against MAX_MSGS_PER_SEC, so one fragmented message is one message.
                    let over = if fragment::is_fragment_frame(&plaintext) {
                        frag_frames = frag_frames.saturating_add(1);
                        frag_frames > fragment::MAX_FRAGMENT_FRAMES_PER_SEC
                    } else {
                        msg_count = msg_count.saturating_add(1);
                        msg_count > MAX_MSGS_PER_SEC
                    };
                    if over {
                        warn!("rate limit exceeded from {} — closing", addr);
                        peer_manager.remove_peer_if_current(&remote_id, &peer).await;
                        break;
                    }
                    // SECURITY (C-01 network variant): sanitize at decode.
                    match inbound_message(&mut reasm, &plaintext, Instant::now()) {
                        Ok(Some(msg)) => {
                            peer_manager.forward_incoming(remote_id.clone(), msg).await;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            // de-register on decode failure (was a bare break →
                            // leaked an outbound slot; see the inbound path).
                            warn!("decode failed from {}: {}", addr, e);
                            if e.penalise {
                                peer_manager
                                    .update_peer_score(&remote_id, SCORE_REASSEMBLY_ABUSE)
                                    .await;
                            }
                            peer_manager.remove_peer_if_current(&remote_id, &peer).await;
                            break;
                        }
                    }
                }
                Err(e) => {
                    debug!("peer {} closed: {}", remote_id, e);
                    peer_manager.remove_peer_if_current(&remote_id, &peer).await;
                    break;
                }
            }
        }
        Ok(())
    } else {
        Err(NetworkError::ProtocolError("expected HelloAck".into()))
    }
}

// helper functions removed in favor of split-based loops

/// Issue #659: after Hello/HelloAck have verified that a peer is on the same
/// `genesis_hash`, a peer at height 0 that advertises `Hash::default()` is at
/// that verified genesis. Normalize its `head_hash` to `genesis_hash` so
/// `peer_head_heard` recognizes it at a fresh multi-producer genesis.
fn normalize_genesis_head(height: u64, head_hash: Hash, genesis_hash: Hash) -> Hash {
    if height == 0 && head_hash == Hash::default() {
        genesis_hash
    } else {
        head_hash
    }
}

/// First 16 hex chars of a key, for logs.
fn short_hex(hex: &str) -> String {
    hex.get(..16).unwrap_or(hex).to_string()
}

#[cfg(test)]
mod fragment_wire_tests {
    //! Protocol 1.4 fragmentation through real Noise sessions (in-memory handshake).
    use super::*;
    use citrate_consensus::types::Hash;

    async fn sessions() -> (NoiseSession, NoiseSession) {
        let server_kp = NoiseKeypair::generate().expect("keygen");
        let client_kp = NoiseKeypair::generate().expect("keygen");
        let (mut c, mut s) = tokio::io::duplex(1 << 16);
        let (client, server) = tokio::join!(
            noise::handshake_initiator(&mut c, &client_kp),
            noise::handshake_responder(&mut s, &server_kp)
        );
        (client.expect("initiator"), server.expect("responder"))
    }

    fn addr() -> SocketAddr {
        "127.0.0.1:9".parse().expect("addr")
    }

    fn big(hashes: usize) -> NetworkMessage {
        NetworkMessage::GetTransactions {
            hashes: (0..hashes)
                .map(|i| Hash::new([(i % 251) as u8; 32]))
                .collect(),
        }
    }

    /// Sends `msg` from `tx` and feeds every frame to a fresh reassembler on `rx`.
    fn transfer(
        tx: &NoiseSession,
        rx: &NoiseSession,
        msg: &NetworkMessage,
        fragments: bool,
    ) -> (usize, Vec<NetworkMessage>) {
        let ser = bincode::serialize(msg).expect("ser");
        let mut seq = 0;
        let frames = wire_payloads(msg, ser, Some(tx), fragments, &mut seq, addr()).expect("wire");
        let mut reasm = Reassembler::new(ReassemblyBudget::new(), addr().ip());
        let mut out = vec![];
        for f in &frames {
            assert!(f.len() <= 65_535, "every frame is one Noise message");
            let pt = rx.decrypt(f).expect("decrypt");
            if let Some(m) = inbound_message(&mut reasm, &pt, Instant::now()).expect("inbound") {
                out.push(m);
            }
        }
        assert!(!reasm.in_progress());
        (frames.len(), out)
    }

    #[tokio::test]
    async fn small_message_is_one_frame() {
        let (a, b) = sessions().await;
        let m = big(10);
        let (n, out) = transfer(&a, &b, &m, true);
        assert_eq!(n, 1);
        assert_eq!(
            bincode::serialize(&out[0]).unwrap(),
            bincode::serialize(&m).unwrap()
        );
    }

    #[tokio::test]
    async fn oversize_message_is_fragmented_and_reassembled() {
        let (a, b) = sessions().await;
        for hashes in [2_200usize, 18_000, 32_000] {
            let m = big(hashes);
            let (n, out) = transfer(&a, &b, &m, true);
            assert!(n >= 2, "{hashes} hashes: {n} frames");
            assert_eq!(out.len(), 1);
            assert_eq!(
                bincode::serialize(&out[0]).unwrap(),
                bincode::serialize(&m).unwrap(),
                "{hashes} hashes"
            );
        }
    }

    #[tokio::test]
    async fn oversize_message_to_a_pre_1_4_peer_is_dropped() {
        let (a, b) = sessions().await;
        let (n, out) = transfer(&a, &b, &big(2_200), false);
        assert_eq!((n, out.len()), (0, 0));
    }

    #[tokio::test]
    async fn message_over_the_reassembly_cap_is_dropped() {
        let (a, b) = sessions().await;
        // 33,000 hashes serialize to ~1.06 MB, over the 1 MiB cap.
        let (n, out) = transfer(&a, &b, &big(33_000), true);
        assert_eq!((n, out.len()), (0, 0));
    }

    #[tokio::test]
    async fn a_message_between_fragments_is_a_protocol_error() {
        let (a, b) = sessions().await;
        let m = big(4_000);
        let ser = bincode::serialize(&m).unwrap();
        let mut seq = 0;
        let frames = wire_payloads(&m, ser, Some(&a), true, &mut seq, addr()).unwrap();
        let small = wire_payloads(
            &big(1),
            bincode::serialize(&big(1)).unwrap(),
            Some(&a),
            true,
            &mut seq,
            addr(),
        )
        .unwrap();
        // Noise nonces are sequential: decrypt in send order, then feed out of order.
        let pts: Vec<Vec<u8>> = frames.iter().map(|f| b.decrypt(f).unwrap()).collect();
        let small_pt = b.decrypt(&small[0]).unwrap();
        let mut reasm = Reassembler::new(ReassemblyBudget::new(), addr().ip());
        let now = Instant::now();
        assert!(inbound_message(&mut reasm, &pts[0], now).unwrap().is_none());
        let e = inbound_message(&mut reasm, &small_pt, now).unwrap_err();
        assert!(!e.penalise, "a framing error drops without a score penalty");
    }

    #[test]
    fn a_reassembled_fragment_is_refused() {
        // A Fragment whose payload is itself a serialized Fragment.
        let inner = NetworkMessage::Fragment {
            seq: 1,
            index: 0,
            count: 2,
            total_len: 70_000,
            data: vec![7u8; 69_000],
        };
        let ser = bincode::serialize(&inner).unwrap();
        let outer = fragment::split(&ser, 2).unwrap();
        let mut reasm = Reassembler::new(ReassemblyBudget::new(), addr().ip());
        let mut last = Ok(None);
        for f in &outer {
            last = inbound_message(&mut reasm, &bincode::serialize(f).unwrap(), Instant::now());
            if last.is_err() {
                break;
            }
        }
        assert!(last.is_err(), "nested fragment accepted");
    }

    /// Hardening (REVIEWER-3 on #625): a peer over its reassembly budget and a fragment
    /// past the partial's deadline are refused with a score penalty.
    #[tokio::test]
    async fn budget_and_deadline_violations_are_penalised() {
        let (a, b) = sessions().await;
        let m = big(4_000);
        let ser = bincode::serialize(&m).unwrap();
        let mut seq = 0;
        let frames = wire_payloads(&m, ser.clone(), Some(&a), true, &mut seq, addr()).unwrap();
        let pts: Vec<Vec<u8>> = frames.iter().map(|f| b.decrypt(f).unwrap()).collect();
        // Deadline: fragment 1 arrives after the timeout.
        let t0 = Instant::now();
        let mut reasm = Reassembler::new(ReassemblyBudget::new(), addr().ip());
        assert!(inbound_message(&mut reasm, &pts[0], t0).unwrap().is_none());
        let e =
            inbound_message(&mut reasm, &pts[1], t0 + fragment::REASSEMBLY_TIMEOUT).unwrap_err();
        assert!(e.penalise, "{e}");
        // Budget: a peer whose per-address budget cannot hold the message.
        let tight = ReassemblyBudget::with_caps(ser.len() - 1, usize::MAX);
        let mut reasm = Reassembler::new(tight.clone(), addr().ip());
        let e = inbound_message(&mut reasm, &pts[0], t0).unwrap_err();
        assert!(e.penalise, "{e}");
        assert_eq!(tight.reserved(), 0);
    }

    #[tokio::test]
    async fn the_reader_timer_follows_the_partial_deadline() {
        // A deadline already passed fires at once; no partial never fires.
        tokio::time::timeout(
            Duration::from_secs(5),
            reassembly_deadline(Some(Instant::now())),
        )
        .await
        .expect("an expired deadline fires");
        assert!(
            tokio::time::timeout(Duration::from_millis(20), reassembly_deadline(None))
                .await
                .is_err()
        );
    }
}

#[cfg(test)]
mod tests {
    //! TOK1B transport rule: every connection runs the hybrid handshake, a
    //! classical-only peer is refused in both directions, and there is no
    //! plaintext path.
    use super::*;
    use crate::peer::PeerManagerConfig;
    use citrate_consensus::types::Hash;
    use std::time::Duration;

    const NET: u32 = 40204;
    const GENESIS: [u8; 32] = [0x42; 32];

    struct Node {
        pm: Arc<PeerManager>,
        transport: NetworkTransport,
        id: PeerId,
        _incoming: tokio::sync::mpsc::Receiver<(PeerId, crate::NetworkMessage)>,
    }

    async fn node(mode: HandshakeMode, genesis: [u8; 32], noise: bool) -> Node {
        let keypair = NoiseKeypair::generate().expect("noise keypair");
        let id = keypair.derive_peer_id();
        let pm = Arc::new(PeerManager::new(PeerManagerConfig::default()));
        let (tx, incoming) = tokio::sync::mpsc::channel(1024);
        pm.set_incoming(tx).await;
        let params = HandshakeParams {
            network_id: NET,
            genesis_hash: Hash::new(genesis),
            head: Arc::new(tokio::sync::RwLock::new((0, Hash::new(genesis)))),
        };
        let mut transport =
            NetworkTransport::new(pm.clone(), id.clone(), params).with_handshake_mode(mode);
        if noise {
            transport = transport.with_noise(keypair);
        }
        Node {
            pm,
            transport,
            id,
            _incoming: incoming,
        }
    }

    fn free_local_addr() -> SocketAddr {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("local addr")
    }

    /// Dial `b` -> `a` and report whether both registered each other within `wait`.
    async fn connects(a: &Node, b: &Node, wait: Duration) -> bool {
        let addr = free_local_addr();
        a.transport.start_listener(addr).await.expect("listen");
        b.transport.connect_to(addr).await.expect("dial");
        let deadline = tokio::time::Instant::now() + wait;
        while tokio::time::Instant::now() < deadline {
            if a.pm.get_peer(&b.id).is_some() && b.pm.get_peer(&a.id).is_some() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn the_default_process_runs_the_classical_handshake() {
        // No TOK1B genesis is published in this test process.
        let n = node(HandshakeMode::Classical, GENESIS, true).await;
        let params = n.transport.params.clone();
        let fresh = NetworkTransport::new(n.pm.clone(), n.id.clone(), params);
        assert_eq!(fresh.handshake_mode(), &HandshakeMode::Classical);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_hybrid_nodes_connect() {
        let h = HandshakeMode::hybrid(NET, &GENESIS);
        let a = node(h.clone(), GENESIS, true).await;
        let b = node(h, GENESIS, true).await;
        assert!(connects(&a, &b, Duration::from_secs(10)).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hybrid_listener_refuses_a_classical_dialer() {
        let a = node(HandshakeMode::hybrid(NET, &GENESIS), GENESIS, true).await;
        let b = node(HandshakeMode::Classical, GENESIS, true).await;
        assert!(!connects(&a, &b, Duration::from_secs(2)).await);
        assert!(a.pm.get_peer(&b.id).is_none() && b.pm.get_peer(&a.id).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hybrid_dialer_refuses_a_classical_listener() {
        let a = node(HandshakeMode::Classical, GENESIS, true).await;
        let b = node(HandshakeMode::hybrid(NET, &GENESIS), GENESIS, true).await;
        assert!(!connects(&a, &b, Duration::from_secs(2)).await);
        assert!(a.pm.get_peer(&b.id).is_none() && b.pm.get_peer(&a.id).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hybrid_nodes_on_different_geneses_do_not_connect() {
        let a = node(HandshakeMode::hybrid(NET, &GENESIS), GENESIS, true).await;
        let other = [0x43; 32];
        let b = node(HandshakeMode::hybrid(NET, &other), other, true).await;
        assert!(!connects(&a, &b, Duration::from_secs(2)).await);
    }

    /// A peer that opens a connection and never finishes the handshake is
    /// dropped when the bound expires instead of holding its task forever.
    #[tokio::test]
    async fn a_stalled_handshake_times_out() {
        let kp = NoiseKeypair::generate().expect("keygen");
        let (_silent_peer, mut ours) = tokio::io::duplex(1 << 16);
        let mode = HandshakeMode::hybrid(NET, &GENESIS);
        let started = std::time::Instant::now();
        let err = bounded_handshake_within(
            Duration::from_millis(100),
            noise::handshake_responder_with(&mut ours, &kp, &mode),
        )
        .await
        .err()
        .expect("a silent peer must not complete");
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(HANDSHAKE_TIMEOUT, Duration::from_secs(10));
        assert_eq!(crate::handshake_slots::MAX_INFLIGHT, 64);
    }

    #[tokio::test]
    async fn a_hybrid_transport_has_no_plaintext_path() {
        let n = node(HandshakeMode::hybrid(NET, &GENESIS), GENESIS, false).await;
        let addr = free_local_addr();
        let err = n
            .transport
            .start_listener(addr)
            .await
            .expect_err("listener without Noise must be refused");
        assert!(err.to_string().contains("hybrid post-quantum Noise"));
        // A listener that exists (classical, no Noise) is not dialled in plaintext either.
        let plain = node(HandshakeMode::Classical, GENESIS, false).await;
        plain
            .transport
            .start_listener(addr)
            .await
            .expect("plain listener");
        let err = n
            .transport
            .connect_to(addr)
            .await
            .expect_err("dial without Noise must be refused");
        assert!(err.to_string().contains("hybrid post-quantum Noise"));
        assert!(refuse_plaintext_when_hybrid(&HandshakeMode::Classical, false).is_ok());
        assert!(refuse_plaintext_when_hybrid(&HandshakeMode::hybrid(NET, &GENESIS), true).is_ok());
    }
}
