// citrate/core/network/tests/prereg_deadline.rs
//
// Hardening: bound the P2P pre-registration stage.
//
// Between TCP accept (or dial) and peer registration, a connection runs the
// Noise handshake and the Hello/HelloAck exchange. A connection that stops
// part-way through that stage must not hold a task, a socket and buffers
// forever: one deadline, `transport::PRE_REGISTRATION_TIMEOUT`, covers the
// whole stage on both directions, after which the node drops the connection.
//
// Each test plays a peer that stops at a different point and checks that the
// node closes the socket at the deadline (not before it, not long after it)
// and never registers the peer. The node closing the socket is the proof that
// the per-connection task, which owns the socket, has returned.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use citrate_consensus::types::Hash;
use citrate_network::noise;
use citrate_network::transport::{HandshakeParams, PRE_REGISTRATION_TIMEOUT};
use citrate_network::{NetworkTransport, NoiseKeypair, PeerManager, PeerManagerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Slack for scheduling on a loaded CI host.
const SLACK: Duration = Duration::from_secs(5);

/// The Noise pattern the transport speaks (see `noise.rs`).
const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";

fn params() -> HandshakeParams {
    HandshakeParams {
        network_id: 40204,
        genesis_hash: Hash::new([0x42; 32]),
        head: Arc::new(tokio::sync::RwLock::new((0, Hash::new([0x42; 32])))),
    }
}

fn free_local_addr() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("local addr")
}

/// A Noise-enabled node listening on a fresh local port.
async fn listening_node() -> (Arc<PeerManager>, SocketAddr) {
    let keypair = NoiseKeypair::generate().expect("noise keypair");
    let id = keypair.derive_peer_id();
    let pm = Arc::new(PeerManager::new(PeerManagerConfig::default()));
    let transport = NetworkTransport::new(pm.clone(), id, params()).with_noise(keypair);
    let addr = free_local_addr();
    transport.start_listener(addr).await.expect("listen");
    (pm, addr)
}

/// Read until the other side closes the connection (EOF or reset), up to
/// `PRE_REGISTRATION_TIMEOUT + SLACK`. Returns `true` if it closed in time.
async fn wait_for_close<S: AsyncReadExt + Unpin>(stream: &mut S) -> bool {
    let mut buf = [0u8; 4096];
    let waited = tokio::time::timeout(PRE_REGISTRATION_TIMEOUT + SLACK, async {
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => continue,
            }
        }
    })
    .await;
    waited.is_ok()
}

fn assert_closed_at_deadline(closed: bool, started: Instant, what: &str) {
    let elapsed = started.elapsed();
    assert!(
        closed,
        "{what}: the node still held the connection {:?} after it opened (deadline {:?})",
        elapsed, PRE_REGISTRATION_TIMEOUT
    );
    assert!(
        elapsed + Duration::from_millis(500) >= PRE_REGISTRATION_TIMEOUT,
        "{what}: closed after {:?}, before the {:?} deadline",
        elapsed,
        PRE_REGISTRATION_TIMEOUT
    );
}

async fn assert_not_registered(pm: &PeerManager, what: &str) {
    let (total, inbound, outbound) = pm.get_peer_counts().await;
    assert_eq!(
        (total, inbound, outbound),
        (0, 0, 0),
        "{what}: a peer that never finished the handshake was registered"
    );
}

#[test]
fn the_deadline_is_ten_seconds() {
    assert_eq!(PRE_REGISTRATION_TIMEOUT, Duration::from_secs(10));
}

/// A peer that connects and sends nothing at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_inbound_peer_is_dropped_at_the_deadline() {
    let (pm, addr) = listening_node().await;
    let started = Instant::now();
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let closed = wait_for_close(&mut stream).await;
    assert_closed_at_deadline(closed, started, "silent peer");
    assert_not_registered(&pm, "silent peer").await;
}

/// A peer that sends a valid Noise message 1 and then stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inbound_peer_that_stops_after_noise_message_1_is_dropped_at_the_deadline() {
    let (pm, addr) = listening_node().await;
    let started = Instant::now();
    let mut stream = TcpStream::connect(addr).await.expect("connect");

    let mut hs = snow::Builder::new(NOISE_PATTERN.parse().expect("pattern"))
        .local_private_key(&[7u8; 32])
        .build_initiator()
        .expect("initiator");
    let mut msg1 = vec![0u8; 1024];
    let len = hs.write_message(&[], &mut msg1).expect("msg1");
    stream
        .write_all(&(len as u32).to_be_bytes())
        .await
        .expect("write len");
    stream
        .write_all(msg1.get(..len).expect("msg1 bytes"))
        .await
        .expect("write msg1");

    // The node answers with message 2, so it really is mid-handshake.
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.expect("msg2 len");
    let mut msg2 = vec![0u8; u32::from_be_bytes(len_buf) as usize];
    stream.read_exact(&mut msg2).await.expect("msg2");

    let closed = wait_for_close(&mut stream).await;
    assert_closed_at_deadline(closed, started, "peer stopped after message 1");
    assert_not_registered(&pm, "peer stopped after message 1").await;
}

/// The handshake mode the node under test runs (its genesis decides: classical for this
/// test genesis, hybrid on a TOK1B one), so the stalled peer speaks the same protocol.
fn node_mode() -> noise::HandshakeMode {
    let p = params();
    noise::HandshakeMode::for_genesis(p.network_id, p.genesis_hash.as_bytes())
}

/// A peer that completes the Noise handshake and never sends its Hello.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inbound_peer_that_never_sends_hello_is_dropped_at_the_deadline() {
    let (pm, addr) = listening_node().await;
    let started = Instant::now();
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let kp = NoiseKeypair::generate().expect("keypair");
    let _session = noise::handshake_initiator_with(&mut stream, &kp, &node_mode())
        .await
        .expect("noise handshake");

    let closed = wait_for_close(&mut stream).await;
    assert_closed_at_deadline(closed, started, "peer without Hello");
    assert_not_registered(&pm, "peer without Hello").await;
}

/// We dial a peer that completes Noise, takes our Hello and never answers
/// with a HelloAck: our outbound task must give up at the deadline too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_outbound_peer_that_never_sends_hello_ack_is_dropped_at_the_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let keypair = NoiseKeypair::generate().expect("noise keypair");
    let id = keypair.derive_peer_id();
    let pm = Arc::new(PeerManager::new(PeerManagerConfig::default()));
    let transport = NetworkTransport::new(pm.clone(), id, params()).with_noise(keypair);

    let started = Instant::now();
    transport.connect_to(addr).await.expect("dial");
    let (mut stream, _) = listener.accept().await.expect("accept");
    let kp = NoiseKeypair::generate().expect("keypair");
    let _session = noise::handshake_responder_with(&mut stream, &kp, &node_mode())
        .await
        .expect("noise handshake");

    // Our Hello arrives; the stalled peer reads it and never acks.
    let closed = wait_for_close(&mut stream).await;
    assert_closed_at_deadline(closed, started, "peer without HelloAck");
    assert_not_registered(&pm, "peer without HelloAck").await;
}
