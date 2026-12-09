// citrate/core/network/tests/noise_oversize_message.rs
//
// r1007 cold-sync wedge at height 1552 (2026-11-14): one message over the
// Noise per-message cap took down the whole connection.
//
// Noise encrypts each transport message with one `write_message`, which
// refuses a plaintext over 65,535 - 16 bytes. The writer task used to treat
// that refusal like a dead socket and `break`, so the peer was dropped, the
// requester saw `Broken pipe` on its next write, and every message queued
// behind the oversized one was lost with it. Live, boot1/2/3 logged
// "encrypt failed: noise encrypt: input error" + "Removed peer" for the Mac's
// node every ~30 s for over 24 h.
//
// An oversized message can never be sent as one Noise message, so it is
// dropped; the connection and the messages after it must survive.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use citrate_consensus::types::Hash;
use citrate_network::transport::HandshakeParams;
use citrate_network::PeerManagerConfig;
use citrate_network::{NetworkMessage, NetworkTransport, NoiseKeypair, PeerId, PeerManager};
use tokio::sync::mpsc;

struct Node {
    pm: Arc<PeerManager>,
    transport: NetworkTransport,
    id: PeerId,
    incoming: mpsc::Receiver<(PeerId, NetworkMessage)>,
}

async fn node() -> Node {
    let keypair = NoiseKeypair::generate().expect("noise keypair");
    let id = keypair.derive_peer_id();
    let pm = Arc::new(PeerManager::new(PeerManagerConfig::default()));
    let (tx, incoming) = mpsc::channel(1024);
    pm.set_incoming(tx).await;
    let params = HandshakeParams {
        network_id: 40204,
        genesis_hash: Hash::new([0x42; 32]),
        head: Arc::new(tokio::sync::RwLock::new((0, Hash::new([0x42; 32])))),
    };
    let transport = NetworkTransport::new(pm.clone(), id.clone(), params).with_noise(keypair);
    Node {
        pm,
        transport,
        id,
        incoming,
    }
}

fn free_local_addr() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("local addr")
}

/// Both ends registered each other (the handshake finished on both sides).
async fn connect(a: &Node, b: &Node) {
    let addr = free_local_addr();
    a.transport.start_listener(addr).await.expect("listen");
    b.transport.connect_to(addr).await.expect("dial");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while a.pm.get_peer(&b.id).is_none() || b.pm.get_peer(&a.id).is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "Noise handshake did not complete"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Protocol 1.4: a message over one Noise message is fragmented and reassembled,
/// in order, and the connection carries on (r1007 1552 wedge: before 1.4 it was dropped;
/// before that fix it tore the connection down).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_message_is_fragmented_and_arrives_in_order() {
    let a = node().await;
    let mut b = node().await;
    connect(&a, &b).await;

    // ~70 KB (the height-1553 shape) and ~576 KB (a STARK membership mint's size class),
    // both under the 1 MiB reassembly cap.
    let sizes = [2_200usize, 18_000];
    let to_b = a.pm.get_peer(&b.id).expect("b connected to a");
    for n in sizes {
        let m = NetworkMessage::GetTransactions {
            hashes: vec![Hash::new([9; 32]); n],
        };
        assert!(bincode::serialized_size(&m).expect("size") > 65_535 - 16);
        to_b.send(m).await.expect("queue oversized");
    }
    to_b.send(NetworkMessage::GetTransactions {
        hashes: vec![Hash::new([1; 32])],
    })
    .await
    .expect("queue marker");

    let got = tokio::time::timeout(Duration::from_secs(20), async {
        let mut lens = vec![];
        while let Some((from, msg)) = b.incoming.recv().await {
            assert_eq!(from, a.id);
            if let NetworkMessage::GetTransactions { hashes } = msg {
                lens.push(hashes.len());
                if lens.len() == 3 {
                    return lens;
                }
            }
        }
        lens
    })
    .await
    .expect("the fragmented messages did not all arrive");
    assert_eq!(
        got,
        vec![2_200, 18_000, 1],
        "both oversized messages, then the marker, in order"
    );
    assert!(a.pm.get_peer(&b.id).is_some(), "connection kept");
}

/// Over the 1 MiB reassembly cap a message is still dropped, and the connection survives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_over_the_reassembly_cap_is_dropped_and_the_connection_survives() {
    let a = node().await;
    let mut b = node().await;
    connect(&a, &b).await;
    let too_big = NetworkMessage::GetTransactions {
        hashes: vec![Hash::new([9; 32]); 33_000],
    };
    assert!(bincode::serialized_size(&too_big).expect("size") > 1024 * 1024);
    let to_b = a.pm.get_peer(&b.id).expect("b connected to a");
    to_b.send(too_big).await.expect("queue oversized");
    to_b.send(NetworkMessage::GetTransactions {
        hashes: vec![Hash::new([1; 32])],
    })
    .await
    .expect("queue marker");
    let got = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some((_, msg)) = b.incoming.recv().await {
            if let NetworkMessage::GetTransactions { hashes } = msg {
                return Some(hashes);
            }
        }
        None
    })
    .await
    .expect("the marker never arrived")
    .expect("incoming open");
    assert_eq!(got, vec![Hash::new([1; 32])]);
    assert!(a.pm.get_peer(&b.id).is_some());
}
