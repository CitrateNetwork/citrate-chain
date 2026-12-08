// citrate/core/network/src/noise.rs
//
// Noise handshakes for authenticated peer transport.
//
// Classical (every genesis except TOK1B): Noise_XX_25519_ChaChaPoly_SHA256.
// After the 3-message handshake, all subsequent traffic is encrypted with
// ChaCha20-Poly1305 using session keys derived from X25519 ECDH.
//
// Hybrid (a TOK1B genesis, `citrate_consensus::tok1b_hardening::active()`):
// Noise_XXpsk3_25519_ChaChaPoly_SHA256 whose pre-shared key is an X-Wing
// (ML-KEM-768 + X25519, citrate-pqc `kem`) shared secret established inside
// the handshake itself:
//
//   prologue  "citrate-p2p-hybrid/v1" || network id (u32 LE) || genesis hash
//   -> e                 payload "CPQ1" || initiator's ephemeral X-Wing key (1216 B)
//                        (in a psk pattern `e` is mixed into the key, so this
//                        payload carries an AEAD tag; its key is derived from
//                        public values only, so the payload is public)
//   <- e, ee, s, es      payload X-Wing ciphertext to that key (1120 B, encrypted)
//      both sides: psk = X-Wing shared secret
//   -> s, se, psk        payload empty
//
// The transport keys come out of a chaining key that absorbed every X25519 DH
// output AND the X-Wing secret, so a recorded session stays confidential while
// either ML-KEM-768 or X25519 holds. The X-Wing key pair is fresh per
// connection (forward secret). A classical-only peer cannot complete the hybrid
// handshake in either direction, and there is no switch that turns it off on a
// TOK1B genesis.

use crate::NetworkError;
use citrate_pqc::kem;
use parking_lot::Mutex;
use snow::{Builder, HandshakeState, TransportState};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::debug;
use zeroize::Zeroizing;

const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
/// The hybrid pattern: XX with the pre-shared key mixed in at the end of message 3.
const HYBRID_NOISE_PATTERN: &str = "Noise_XXpsk3_25519_ChaChaPoly_SHA256";
/// Where the X-Wing secret goes in the hybrid pattern (the `psk3` modifier).
const HYBRID_PSK_LOCATION: usize = 3;
/// Domain tag at the start of the hybrid prologue.
pub const HYBRID_PROLOGUE_TAG: &[u8] = b"citrate-p2p-hybrid/v1";
/// Length of the hybrid prologue: tag || network id (u32) || genesis hash.
const HYBRID_PROLOGUE_LEN: usize = HYBRID_PROLOGUE_TAG.len() + 4 + 32;
/// Tag at the start of the hybrid message-1 payload.
pub const HYBRID_M1_TAG: &[u8; 4] = b"CPQ1";
/// Exact length of the hybrid message-1 payload: tag || X-Wing public key.
pub const HYBRID_M1_PAYLOAD_LEN: usize = HYBRID_M1_TAG.len() + kem::PUBLIC_KEY_LEN;
/// Exact length of the hybrid message-2 payload: the X-Wing ciphertext.
pub const HYBRID_M2_PAYLOAD_LEN: usize = kem::CIPHERTEXT_LEN;

/// Which handshake a transport runs. Chosen once per transport from the
/// genesis ([`HandshakeMode::for_genesis`]); a node never picks it by flag.
#[derive(Clone, PartialEq, Eq)]
pub enum HandshakeMode {
    /// `Noise_XX_25519_ChaChaPoly_SHA256` (every genesis except TOK1B).
    Classical,
    /// `Noise_XXpsk3_25519_ChaChaPoly_SHA256` with an X-Wing PSK, bound to the
    /// network by its prologue (TOK1B). Built only by [`HandshakeMode::hybrid`].
    Hybrid(HybridPrologue),
}

/// The hybrid prologue: `"citrate-p2p-hybrid/v1" || network id (u32 LE) ||
/// genesis hash`. Private, so a hybrid mode always binds a network.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridPrologue(Vec<u8>);

impl HybridPrologue {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for HandshakeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Classical => f.write_str("Classical"),
            Self::Hybrid(_) => f.write_str("Hybrid(X-Wing psk3)"),
        }
    }
}

impl HandshakeMode {
    /// The hybrid mode for the network `(network_id, genesis_hash)`.
    pub fn hybrid(network_id: u32, genesis_hash: &[u8; 32]) -> Self {
        let mut prologue = Vec::with_capacity(HYBRID_PROLOGUE_LEN);
        prologue.extend_from_slice(HYBRID_PROLOGUE_TAG);
        prologue.extend_from_slice(&network_id.to_le_bytes());
        prologue.extend_from_slice(genesis_hash);
        Self::Hybrid(HybridPrologue(prologue))
    }

    /// The mode the genesis requires: hybrid on a TOK1B genesis, classical
    /// everywhere else. Hybrid when EITHER the process flag
    /// (`tok1b_hardening::active()`, published at start-up before the
    /// transport is built) OR the compiled table says this (network, genesis)
    /// is TOK1B, so a disagreement can only make the transport stricter.
    pub fn for_genesis(network_id: u32, genesis_hash: &[u8; 32]) -> Self {
        let tok1b = citrate_consensus::tok1b_hardening::active()
            || citrate_consensus::tok1b_hardening::is_tok1b_genesis(
                u64::from(network_id),
                Some(genesis_hash),
            );
        Self::select(tok1b, network_id, genesis_hash)
    }

    /// [`Self::for_genesis`] with the TOK1B flag given by the caller.
    pub fn select(tok1b: bool, network_id: u32, genesis_hash: &[u8; 32]) -> Self {
        if tok1b {
            Self::hybrid(network_id, genesis_hash)
        } else {
            Self::Classical
        }
    }

    pub fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid(_))
    }
}
const MAX_NOISE_MSG_LEN: usize = 65535;
/// ChaCha20-Poly1305 authentication tag Noise appends to every message.
const NOISE_TAG_LEN: usize = 16;
/// Largest plaintext one Noise transport message can carry (65,519 bytes).
///
/// Every transport message is encrypted with a single `write_message`, which
/// refuses anything larger. A sender must keep each serialized message within
/// this, or split its payload across several messages (`block_serve`'s
/// reply chunking does the latter for `Blocks`).
pub const MAX_NOISE_PLAINTEXT_LEN: usize = MAX_NOISE_MSG_LEN - NOISE_TAG_LEN;

/// Static keypair for Noise protocol identity.
///
/// CRY-M1: the static `private` key is held in `Zeroizing` so its bytes are
/// wiped when the keypair is dropped, and `Clone` is intentionally NOT derived
/// so the long-lived secret cannot be silently copied. The transport shares a
/// single instance via `Arc<NoiseKeypair>`. There is no `Debug` derive, so the
/// key can never be formatted into a log line.
pub struct NoiseKeypair {
    private: Zeroizing<Vec<u8>>,
    pub public: Vec<u8>,
}

impl NoiseKeypair {
    /// Generate a new random X25519 keypair.
    pub fn generate() -> Result<Self, NetworkError> {
        let pattern = NOISE_PATTERN
            .parse()
            .map_err(|e| NetworkError::TransportError(format!("noise pattern: {e}")))?;
        let kp = Builder::new(pattern)
            .generate_keypair()
            .map_err(|e| NetworkError::TransportError(format!("noise keypair generation: {e}")))?;
        Ok(Self {
            private: Zeroizing::new(kp.private.clone()),
            public: kp.public.clone(),
        })
    }

    /// Hex-encoded public key (for logging / peer ID derivation).
    pub fn public_key_hex(&self) -> String {
        hex::encode(&self.public)
    }

    /// Derive a canonical PeerId from this keypair's public key.
    ///
    /// WP-H.1: The PeerId is cryptographically bound to the Noise static key.
    /// Format: `noise_{hex(public_key)}` — deterministic and verifiable.
    pub fn derive_peer_id(&self) -> crate::peer::PeerId {
        crate::peer::PeerId::new(format!("noise_{}", self.public_key_hex()))
    }

    /// Serialize keypair to bytes (private || public, 64 bytes total).
    /// Used to persist Noise identity across node restarts.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&self.private);
        out.extend_from_slice(&self.public);
        out
    }

    /// Deserialize keypair from bytes (private || public, 64 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, crate::NetworkError> {
        let invalid = || {
            crate::NetworkError::TransportError(format!(
                "invalid noise key length: expected 64, got {}",
                bytes.len()
            ))
        };
        let key: &[u8; 64] = bytes.try_into().map_err(|_| invalid())?;
        let (private, public) = key.split_at(32);
        Ok(Self {
            private: Zeroizing::new(private.to_vec()),
            public: public.to_vec(),
        })
    }
}

/// Encrypted session established after the Noise handshake.
///
/// Both `encrypt` and `decrypt` are safe to call from different tokio tasks —
/// the internal `Mutex` serializes access. Since encrypt/decrypt are fast
/// (~microseconds), contention is negligible.
pub struct NoiseSession {
    transport: Arc<Mutex<TransportState>>,
    remote_static: Vec<u8>,
    /// The final Noise handshake hash `h` (channel binding for signatures that
    /// must be tied to this session).
    handshake_hash: Vec<u8>,
    /// Whether the session keys absorbed the X-Wing secret.
    hybrid: bool,
}

impl NoiseSession {
    /// Encrypt plaintext into ciphertext (16-byte AEAD tag appended).
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, NetworkError> {
        let mut buf = vec![0u8; plaintext.len().saturating_add(64)];
        let mut ts = self.transport.lock();
        let len = ts
            .write_message(plaintext, &mut buf)
            .map_err(|e| NetworkError::TransportError(format!("noise encrypt: {}", e)))?;
        buf.truncate(len);
        Ok(buf)
    }

    /// Decrypt ciphertext into plaintext.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, NetworkError> {
        let mut buf = vec![0u8; ciphertext.len()];
        let mut ts = self.transport.lock();
        let len = ts
            .read_message(ciphertext, &mut buf)
            .map_err(|e| NetworkError::TransportError(format!("noise decrypt: {}", e)))?;
        buf.truncate(len);
        Ok(buf)
    }

    /// Remote peer's static X25519 public key.
    pub fn remote_public_key(&self) -> &[u8] {
        &self.remote_static
    }

    /// The Noise handshake hash of this session (32 bytes, SHA-256). Both
    /// ends hold the same value; it commits to the whole transcript, the
    /// prologue and, in hybrid mode, the X-Wing key and ciphertext.
    pub fn handshake_hash(&self) -> &[u8] {
        &self.handshake_hash
    }

    /// Whether this session ran the hybrid (X-Wing psk3) handshake.
    pub fn is_hybrid(&self) -> bool {
        self.hybrid
    }

    /// Derive the expected PeerId from the remote peer's Noise static key.
    ///
    /// WP-H.1: Used after Noise handshake to verify the claimed peer_id in
    /// Hello/HelloAck messages. If the claimed id doesn't match, the peer is
    /// impersonating another identity and the connection must be rejected.
    pub fn expected_remote_peer_id(&self) -> crate::peer::PeerId {
        crate::peer::PeerId::new(format!("noise_{}", hex::encode(&self.remote_static)))
    }
}

/// Perform the classical Noise_XX handshake as **initiator** (outbound connection).
/// Test-only: transports call [`handshake_initiator_with`] with their mode, so
/// nothing outside this crate can pick the classical handshake by name.
///
/// Message flow:
///   → e          (initiator sends ephemeral key)
///   ← e, ee, s, es  (responder replies with ephemeral + static)
///   → s, se      (initiator reveals static key)
#[cfg(test)]
pub(crate) async fn handshake_initiator<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    keypair: &NoiseKeypair,
) -> Result<NoiseSession, NetworkError> {
    handshake_initiator_with(stream, keypair, &HandshakeMode::Classical).await
}

/// Perform the classical Noise_XX handshake as **responder** (inbound connection).
/// Test-only, as [`handshake_initiator`].
#[cfg(test)]
pub(crate) async fn handshake_responder<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    keypair: &NoiseKeypair,
) -> Result<NoiseSession, NetworkError> {
    handshake_responder_with(stream, keypair, &HandshakeMode::Classical).await
}

fn transport_err(what: &str, e: impl std::fmt::Display) -> NetworkError {
    NetworkError::TransportError(format!("{what}: {e}"))
}

fn build_handshake(
    keypair: &NoiseKeypair,
    mode: &HandshakeMode,
    initiator: bool,
) -> Result<HandshakeState, NetworkError> {
    let (pattern, prologue): (&str, &[u8]) = match mode {
        HandshakeMode::Classical => (NOISE_PATTERN, &[]),
        HandshakeMode::Hybrid(prologue) => (HYBRID_NOISE_PATTERN, prologue.as_bytes()),
    };
    let builder = Builder::new(
        pattern
            .parse()
            .map_err(|e| transport_err("noise pattern", e))?,
    )
    .local_private_key(&keypair.private);
    // An empty prologue is the classical handshake exactly as before.
    let builder = if prologue.is_empty() {
        builder
    } else {
        builder.prologue(prologue)
    };
    if initiator {
        builder.build_initiator()
    } else {
        builder.build_responder()
    }
    .map_err(|e| transport_err("noise init", e))
}

fn into_session(hs: HandshakeState, hybrid: bool) -> Result<NoiseSession, NetworkError> {
    let remote_static = hs
        .get_remote_static()
        .ok_or_else(|| NetworkError::TransportError("no remote static key".into()))?
        .to_vec();
    let handshake_hash = hs.get_handshake_hash().to_vec();
    let transport = hs
        .into_transport_mode()
        .map_err(|e| transport_err("noise transport", e))?;
    Ok(NoiseSession {
        transport: Arc::new(Mutex::new(transport)),
        remote_static,
        handshake_hash,
        hybrid,
    })
}

/// Parse the hybrid message-1 payload: exactly `"CPQ1" || X-Wing public key`.
/// Anything else (a classical initiator sends no payload) is refused.
pub fn parse_hybrid_m1_payload(payload: &[u8]) -> Result<kem::HybridPublicKey, NetworkError> {
    if payload.len() != HYBRID_M1_PAYLOAD_LEN {
        return Err(NetworkError::ProtocolError(format!(
            "hybrid handshake required: message 1 carries {} payload bytes, expected {} \
             (classical-only peers are refused on this network)",
            payload.len(),
            HYBRID_M1_PAYLOAD_LEN
        )));
    }
    let (tag, key) = payload.split_at(HYBRID_M1_TAG.len());
    if tag != HYBRID_M1_TAG {
        return Err(NetworkError::ProtocolError(
            "hybrid handshake required: message 1 tag is not CPQ1".into(),
        ));
    }
    kem::HybridPublicKey::from_bytes(key).map_err(|e| transport_err("hybrid message 1 key", e))
}

/// Parse the hybrid message-2 payload: exactly one X-Wing ciphertext.
pub fn parse_hybrid_m2_payload(payload: &[u8]) -> Result<kem::KemCiphertext, NetworkError> {
    if payload.len() != HYBRID_M2_PAYLOAD_LEN {
        return Err(NetworkError::ProtocolError(format!(
            "hybrid handshake: message 2 carries {} payload bytes, expected {}",
            payload.len(),
            HYBRID_M2_PAYLOAD_LEN
        )));
    }
    kem::KemCiphertext::from_bytes(payload).map_err(|e| transport_err("hybrid message 2", e))
}

/// Perform the Noise handshake selected by `mode` as **initiator**.
pub async fn handshake_initiator_with<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    keypair: &NoiseKeypair,
    mode: &HandshakeMode,
) -> Result<NoiseSession, NetworkError> {
    let hybrid = mode.is_hybrid();
    let mut hs = build_handshake(keypair, mode, true)?;
    let mut buf = Zeroizing::new(vec![0u8; MAX_NOISE_MSG_LEN]);

    // Hybrid: a fresh X-Wing key pair for this connection only. The secret key
    // is ZeroizeOnDrop and is dropped when this function returns.
    let kem_pair = if hybrid {
        Some(
            kem::try_generate(&mut rand::rngs::OsRng)
                .map_err(|e| transport_err("hybrid kem keygen", e))?,
        )
    } else {
        None
    };
    let m1_payload = match &kem_pair {
        Some((_, pk)) => {
            let mut p = Vec::with_capacity(HYBRID_M1_PAYLOAD_LEN);
            p.extend_from_slice(HYBRID_M1_TAG);
            p.extend_from_slice(pk.as_bytes());
            p
        }
        None => Vec::new(),
    };

    // → e  (hybrid: payload "CPQ1" || X-Wing public key)
    let len = hs
        .write_message(&m1_payload, &mut buf)
        .map_err(|e| transport_err("noise msg1", e))?;
    send_frame(stream, buf.get(..len).unwrap_or_default()).await?;

    // ← e, ee, s, es  (hybrid: payload X-Wing ciphertext)
    let msg2 = recv_frame(stream).await?;
    let n = hs
        .read_message(&msg2, &mut buf)
        .map_err(|e| transport_err("noise msg2", e))?;
    let m2_payload = buf.get(..n).unwrap_or_default();
    // Classical: unchanged (the message-2 payload is ignored, as before).
    // Hybrid: the X-Wing secret key is consumed here and wiped (ZeroizeOnDrop)
    // at the end of this block, before message 3 is sent.
    if let Some((sk, _pk)) = kem_pair {
        let ct = parse_hybrid_m2_payload(m2_payload)?;
        let ss = kem::decapsulate(&sk, &ct).map_err(|e| transport_err("hybrid kem", e))?;
        hs.set_psk(HYBRID_PSK_LOCATION, ss.as_bytes())
            .map_err(|e| transport_err("hybrid psk", e))?;
    }

    // → s, se (, psk)
    let len = hs
        .write_message(&[], &mut buf)
        .map_err(|e| transport_err("noise msg3", e))?;
    send_frame(stream, buf.get(..len).unwrap_or_default()).await?;

    let session = into_session(hs, hybrid)?;
    debug!(
        "Noise initiator handshake complete (mode={:?}, remote={})",
        mode,
        hex::encode(
            session
                .remote_static
                .get(..8)
                .unwrap_or(&session.remote_static)
        )
    );
    Ok(session)
}

/// Longest a responder waits for Noise message 1 (one small frame an honest
/// initiator sends immediately after connecting). Shorter than the whole
/// handshake deadline, so a connection that never starts is dropped early.
pub const MESSAGE_1_TIMEOUT: Duration = Duration::from_secs(3);

/// Perform the Noise handshake selected by `mode` as **responder**, waiting at
/// most [`MESSAGE_1_TIMEOUT`] for message 1.
pub async fn handshake_responder_with<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    keypair: &NoiseKeypair,
    mode: &HandshakeMode,
) -> Result<NoiseSession, NetworkError> {
    handshake_responder_staged(stream, keypair, mode, MESSAGE_1_TIMEOUT, || {}).await
}

/// [`handshake_responder_with`] with an explicit message-1 deadline and a hook
/// that runs once a well-formed message 1 has been read (the transport uses it
/// to mark its handshake slot as no longer evictable).
pub(crate) async fn handshake_responder_staged<S, F>(
    stream: &mut S,
    keypair: &NoiseKeypair,
    mode: &HandshakeMode,
    message_1_timeout: Duration,
    on_message_1: F,
) -> Result<NoiseSession, NetworkError>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
    F: FnOnce(),
{
    let hybrid = mode.is_hybrid();
    let mut hs = build_handshake(keypair, mode, false)?;
    let mut buf = Zeroizing::new(vec![0u8; MAX_NOISE_MSG_LEN]);

    // ← e  (hybrid: payload "CPQ1" || X-Wing public key, required)
    let msg1 = tokio::time::timeout(message_1_timeout, recv_frame(stream))
        .await
        .map_err(|_| {
            NetworkError::TransportError(format!(
                "noise msg1 not received within {:?}",
                message_1_timeout
            ))
        })??;
    let n = hs
        .read_message(&msg1, &mut buf)
        .map_err(|e| transport_err("noise msg1", e))?;
    on_message_1();
    let m1_payload = buf.get(..n).unwrap_or_default();
    let m2_payload = if hybrid {
        let pk = parse_hybrid_m1_payload(m1_payload)?;
        let (ct, ss) = kem::encapsulate(&pk, &mut rand::rngs::OsRng)
            .map_err(|e| transport_err("hybrid kem", e))?;
        hs.set_psk(HYBRID_PSK_LOCATION, ss.as_bytes())
            .map_err(|e| transport_err("hybrid psk", e))?;
        ct.as_bytes().to_vec()
    } else {
        // Classical: unchanged (the message-1 payload is ignored, as before).
        Vec::new()
    };

    // → e, ee, s, es  (hybrid: payload X-Wing ciphertext)
    let len = hs
        .write_message(&m2_payload, &mut buf)
        .map_err(|e| transport_err("noise msg2", e))?;
    send_frame(stream, buf.get(..len).unwrap_or_default()).await?;

    // ← s, se (, psk)
    let msg3 = recv_frame(stream).await?;
    let n = hs
        .read_message(&msg3, &mut buf)
        .map_err(|e| transport_err("noise msg3", e))?;
    if hybrid && n != 0 {
        return Err(NetworkError::ProtocolError(
            "hybrid handshake: unexpected message 3 payload".into(),
        ));
    }

    let session = into_session(hs, hybrid)?;
    debug!(
        "Noise responder handshake complete (mode={:?}, remote={})",
        mode,
        hex::encode(
            session
                .remote_static
                .get(..8)
                .unwrap_or(&session.remote_static)
        )
    );
    Ok(session)
}

// ---------------------------------------------------------------------------
// Simple 4-byte length-prefixed framing for the 3 handshake messages.
// After handshake, the regular LengthDelimitedCodec takes over.
// ---------------------------------------------------------------------------

async fn send_frame<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    data: &[u8],
) -> Result<(), NetworkError> {
    let len = (data.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .await
        .map_err(|e| NetworkError::TransportError(format!("noise frame write len: {}", e)))?;
    stream
        .write_all(data)
        .await
        .map_err(|e| NetworkError::TransportError(format!("noise frame write data: {}", e)))?;
    stream
        .flush()
        .await
        .map_err(|e| NetworkError::TransportError(format!("noise flush: {}", e)))?;
    Ok(())
}

async fn recv_frame<R: AsyncReadExt + Unpin>(stream: &mut R) -> Result<Vec<u8>, NetworkError> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| NetworkError::TransportError(format!("noise frame read len: {}", e)))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_NOISE_MSG_LEN {
        return Err(NetworkError::TransportError(format!(
            "noise frame too large: {} > {}",
            len, MAX_NOISE_MSG_LEN
        )));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| NetworkError::TransportError(format!("noise frame read data: {}", e)))?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keypair_generation() {
        let kp = NoiseKeypair::generate().expect("keygen");
        assert_eq!(kp.private.len(), 32);
        assert_eq!(kp.public.len(), 32);
        assert_ne!(kp.private.as_slice(), kp.public.as_slice());
    }

    #[test]
    fn test_different_keypairs() {
        let kp1 = NoiseKeypair::generate().expect("keygen");
        let kp2 = NoiseKeypair::generate().expect("keygen");
        assert_ne!(kp1.public, kp2.public);
    }

    #[test]
    fn test_keypair_persistence_roundtrip() {
        let kp = NoiseKeypair::generate().expect("keygen");
        let bytes = kp.to_bytes();
        assert_eq!(bytes.len(), 64);
        let restored = NoiseKeypair::from_bytes(&bytes).expect("roundtrip from_bytes");
        assert_eq!(kp.private.as_slice(), restored.private.as_slice());
        assert_eq!(kp.public, restored.public);
        assert_eq!(kp.derive_peer_id(), restored.derive_peer_id());
    }

    /// CRY-M1 tripwire: the Noise static private key must be held in
    /// `Zeroizing` so it is wiped on drop. The type annotation below only
    /// compiles while `private` is `Zeroizing<Vec<u8>>` — reverting it to a
    /// plain `Vec<u8>` breaks the build.
    #[test]
    fn test_cry_m1_private_key_is_zeroizing() {
        let kp = NoiseKeypair::generate().expect("keygen");
        let _assert_type: &zeroize::Zeroizing<Vec<u8>> = &kp.private;
        assert_eq!(
            kp.private.len(),
            32,
            "X25519 static private key is 32 bytes"
        );
    }

    #[test]
    fn test_keypair_from_bytes_invalid_length() {
        let result = NoiseKeypair::from_bytes(&[0u8; 32]);
        assert!(result.is_err());
    }

    // Noise protocol tests use tokio::io::duplex() for in-memory transport.
    // This avoids loopback TCP socket permission issues in sandboxed CI
    // while still proving full handshake + encrypt/decrypt correctness.

    /// Helper: perform a full Noise_XX handshake over an in-memory duplex channel.
    async fn duplex_handshake() -> (NoiseSession, NoiseSession, NoiseKeypair, NoiseKeypair) {
        let server_kp = NoiseKeypair::generate().expect("keygen");
        let client_kp = NoiseKeypair::generate().expect("keygen");

        let (mut client_stream, mut server_stream) = tokio::io::duplex(8192);

        // NoiseKeypair is intentionally not Clone (CRY-M1); reconstruct an
        // independent copy for the spawned responder task via its byte form.
        let server_kp_clone = NoiseKeypair::from_bytes(&server_kp.to_bytes())
            .expect("roundtrip server keypair bytes");
        let server = tokio::spawn(async move {
            handshake_responder(&mut server_stream, &server_kp_clone)
                .await
                .expect("responder handshake")
        });

        let client_session = handshake_initiator(&mut client_stream, &client_kp)
            .await
            .expect("initiator handshake");
        let server_session = server.await.expect("server task");

        (client_session, server_session, client_kp, server_kp)
    }

    #[tokio::test]
    async fn test_noise_handshake() {
        let (client_session, server_session, client_kp, server_kp) = duplex_handshake().await;

        // Verify remote keys match
        assert_eq!(client_session.remote_public_key(), &server_kp.public);
        assert_eq!(server_session.remote_public_key(), &client_kp.public);
    }

    #[tokio::test]
    async fn test_noise_encrypt_decrypt() {
        let (client_session, server_session, _client_kp, _server_kp) = duplex_handshake().await;

        // Client encrypts, server decrypts
        let plaintext = b"hello from client";
        let ciphertext = client_session.encrypt(plaintext).expect("encrypt");
        assert_ne!(&ciphertext, plaintext);
        let decrypted = server_session.decrypt(&ciphertext).expect("decrypt");
        assert_eq!(&decrypted, plaintext);

        // Server encrypts, client decrypts
        let plaintext2 = b"hello from server";
        let ciphertext2 = server_session.encrypt(plaintext2).expect("encrypt2");
        let decrypted2 = client_session.decrypt(&ciphertext2).expect("decrypt2");
        assert_eq!(&decrypted2, plaintext2);
    }

    #[tokio::test]
    async fn test_noise_tampered_message_rejected() {
        let (client_session, server_session, _client_kp, _server_kp) = duplex_handshake().await;

        // Encrypt then tamper with ciphertext
        let ciphertext = client_session.encrypt(b"genuine message").expect("encrypt");
        let mut tampered = ciphertext.clone();
        if let Some(byte) = tampered.last_mut() {
            *byte ^= 0xff;
        }
        assert!(server_session.decrypt(&tampered).is_err());
    }

    // -----------------------------------------------------------------------
    // Hybrid (TOK1B) handshake: Noise_XXpsk3 with an X-Wing PSK.
    // -----------------------------------------------------------------------

    const NET: u32 = 40204;
    const GENESIS: [u8; 32] = [0x42; 32];

    fn copy_kp(kp: &NoiseKeypair) -> NoiseKeypair {
        NoiseKeypair::from_bytes(&kp.to_bytes()).expect("roundtrip keypair bytes")
    }

    type HsResult = Result<NoiseSession, NetworkError>;

    /// Run initiator (`mode_i`) against responder (`mode_r`) over a duplex pair.
    async fn run_modes(mode_i: HandshakeMode, mode_r: HandshakeMode) -> (HsResult, HsResult) {
        let ikp = NoiseKeypair::generate().expect("keygen");
        let rkp = NoiseKeypair::generate().expect("keygen");
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let r = handshake_responder_with(&mut b, &rkp, &mode_r).await;
            drop(b);
            r
        });
        let client = handshake_initiator_with(&mut a, &ikp, &mode_i).await;
        drop(a);
        let server = server.await.expect("server task");
        (client, server)
    }

    #[test]
    fn mode_select_is_hybrid_only_on_tok1b() {
        assert_eq!(
            HandshakeMode::select(false, NET, &GENESIS),
            HandshakeMode::Classical
        );
        let HandshakeMode::Hybrid(prologue) = HandshakeMode::select(true, NET, &GENESIS) else {
            panic!("TOK1B must select the hybrid handshake");
        };
        let prologue = prologue.as_bytes().to_vec();
        let mut expected = HYBRID_PROLOGUE_TAG.to_vec();
        expected.extend_from_slice(&NET.to_le_bytes());
        expected.extend_from_slice(&GENESIS);
        assert_eq!(prologue, expected);
        // The process default (no TOK1B genesis published) is classical.
        assert!(!citrate_consensus::tok1b_hardening::active());
        assert_eq!(
            HandshakeMode::for_genesis(NET, &GENESIS),
            HandshakeMode::Classical
        );
    }

    #[tokio::test]
    async fn hybrid_handshake_completes_and_both_ends_agree() {
        let m = HandshakeMode::hybrid(NET, &GENESIS);
        let (c, s) = run_modes(m.clone(), m).await;
        let c = c.expect("hybrid initiator");
        let s = s.expect("hybrid responder");
        assert!(c.is_hybrid() && s.is_hybrid());
        assert_eq!(c.handshake_hash(), s.handshake_hash());
        assert_eq!(c.handshake_hash().len(), 32);
        let ct = c.encrypt(b"pq hello").expect("encrypt");
        assert_eq!(s.decrypt(&ct).expect("decrypt"), b"pq hello");
        let ct = s.encrypt(b"pq reply").expect("encrypt");
        assert_eq!(c.decrypt(&ct).expect("decrypt"), b"pq reply");
    }

    #[tokio::test]
    async fn classical_handshake_still_completes_and_is_not_hybrid() {
        let (c, s) = run_modes(HandshakeMode::Classical, HandshakeMode::Classical).await;
        let (c, s) = (c.expect("initiator"), s.expect("responder"));
        assert!(!c.is_hybrid() && !s.is_hybrid());
        assert_eq!(c.handshake_hash(), s.handshake_hash());
    }

    #[tokio::test]
    async fn hybrid_responder_refuses_a_classical_initiator() {
        let (c, s) = run_modes(
            HandshakeMode::Classical,
            HandshakeMode::hybrid(NET, &GENESIS),
        )
        .await;
        // A classical message 1 has no AEAD tag where the psk pattern expects
        // one (or, with a payload, no CPQ1 key): refused before any reply.
        assert!(s.is_err(), "hybrid responder must refuse a classical peer");
        assert!(c.is_err(), "the classical initiator must not get a session");
    }

    #[tokio::test]
    async fn hybrid_initiator_refuses_a_classical_responder() {
        let (c, s) = run_modes(
            HandshakeMode::hybrid(NET, &GENESIS),
            HandshakeMode::Classical,
        )
        .await;
        assert!(
            c.is_err(),
            "hybrid initiator must not accept a classical responder"
        );
        assert!(s.is_err(), "the classical responder must not get a session");
    }

    #[tokio::test]
    async fn hybrid_peers_on_another_genesis_or_network_cannot_connect() {
        let (c, s) = run_modes(
            HandshakeMode::hybrid(NET, &GENESIS),
            HandshakeMode::hybrid(NET, &[0x43; 32]),
        )
        .await;
        assert!(c.is_err() && s.is_err(), "prologue binds the genesis");
        let (c, s) = run_modes(
            HandshakeMode::hybrid(NET, &GENESIS),
            HandshakeMode::hybrid(NET + 1, &GENESIS),
        )
        .await;
        assert!(c.is_err() && s.is_err(), "prologue binds the network id");
    }

    /// The X-Wing secret is load-bearing: a responder that runs the hybrid
    /// pattern correctly but mixes a different PSK cannot read message 3,
    /// so no session exists whose keys skip the post-quantum secret.
    #[tokio::test]
    async fn transport_keys_absorb_the_kem_secret() {
        let mode = HandshakeMode::hybrid(NET, &GENESIS);
        let ikp = NoiseKeypair::generate().expect("keygen");
        let rkp = NoiseKeypair::generate().expect("keygen");
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        let mode_r = mode.clone();
        let server = tokio::spawn(async move {
            let mut hs = build_handshake(&rkp, &mode_r, false).expect("build");
            let mut buf = vec![0u8; MAX_NOISE_MSG_LEN];
            let m1 = recv_frame(&mut b).await.expect("m1");
            let n = hs.read_message(&m1, &mut buf).expect("read m1");
            let pk = parse_hybrid_m1_payload(buf.get(..n).expect("m1 payload")).expect("pk");
            let (ct, _honest_ss) =
                kem::encapsulate(&pk, &mut rand::rngs::OsRng).expect("encapsulate");
            // Wrong PSK: everything else about the transcript is honest.
            hs.set_psk(HYBRID_PSK_LOCATION, &[0u8; 32]).expect("psk");
            let len = hs.write_message(ct.as_bytes(), &mut buf).expect("m2");
            send_frame(&mut b, buf.get(..len).expect("m2 bytes"))
                .await
                .expect("send m2");
            let m3 = recv_frame(&mut b).await.expect("m3");
            hs.read_message(&m3, &mut buf).is_ok()
        });
        let client = handshake_initiator_with(&mut a, &ikp, &mode).await;
        assert!(client.is_ok(), "initiator finishes message 3 on its side");
        assert!(
            !server.await.expect("server task"),
            "message 3 must not decrypt under a PSK other than the X-Wing secret"
        );
    }

    /// Relay the three handshake frames between the two ends, letting
    /// `tamper(index, frame)` change any of them; returns the frame lengths.
    async fn run_relayed(tamper: fn(usize, &mut Vec<u8>)) -> (HsResult, HsResult, Vec<usize>) {
        let mode = HandshakeMode::hybrid(NET, &GENESIS);
        let ikp = NoiseKeypair::generate().expect("keygen");
        let rkp = NoiseKeypair::generate().expect("keygen");
        let (mut ia, mut ib) = tokio::io::duplex(1 << 16);
        let (mut ra, mut rb) = tokio::io::duplex(1 << 16);
        let mode_r = mode.clone();
        let server = tokio::spawn(async move {
            let r = handshake_responder_with(&mut rb, &rkp, &mode_r).await;
            drop(rb);
            r
        });
        let relay = tokio::spawn(async move {
            let mut lens = Vec::new();
            for i in 0..3usize {
                let (from, to) = if i == 1 {
                    (&mut ra, &mut ib)
                } else {
                    (&mut ib, &mut ra)
                };
                let Ok(mut f) = recv_frame(from).await else {
                    break;
                };
                lens.push(f.len());
                tamper(i, &mut f);
                if send_frame(to, &f).await.is_err() {
                    break;
                }
            }
            lens
        });
        let client = handshake_initiator_with(&mut ia, &copy_kp(&ikp), &mode).await;
        drop(ia);
        let server = server.await.expect("server task");
        let lens = relay.await.expect("relay task");
        (client, server, lens)
    }

    #[tokio::test]
    async fn hybrid_message_sizes_are_as_specified() {
        let (c, s, lens) = run_relayed(|_, _| {}).await;
        assert!(c.is_ok() && s.is_ok());
        // m1 = e (32) + ("CPQ1" + X-Wing pk) + tag (16, psk mode keys on e);
        // m2 = e (32) + s (32 + 16) + ct + tag (16); m3 = s (32 + 16) + tag (16).
        assert_eq!(
            lens,
            vec![
                32 + HYBRID_M1_PAYLOAD_LEN + 16,
                32 + 48 + HYBRID_M2_PAYLOAD_LEN + 16,
                64
            ]
        );
        assert_eq!(lens, vec![1268, 1216, 64]);
    }

    #[tokio::test]
    async fn tampering_with_any_hybrid_handshake_message_fails() {
        // m1 X25519 part of the X-Wing key (still a valid key; changes h and ss).
        let cases: [fn(usize, &mut Vec<u8>); 5] = [
            |i, f| {
                if i == 0 {
                    if let Some(b) = f.last_mut() {
                        *b ^= 1;
                    }
                }
            },
            // m1 tag
            |i, f| {
                if i == 0 {
                    if let Some(b) = f.get_mut(32) {
                        *b ^= 1;
                    }
                }
            },
            // m1 ML-KEM part (fails the FIPS 203 key check or changes h)
            |i, f| {
                if i == 0 {
                    if let Some(b) = f.get_mut(40) {
                        *b ^= 0x80;
                    }
                }
            },
            // m2 encrypted ciphertext
            |i, f| {
                if i == 1 {
                    if let Some(b) = f.get_mut(200) {
                        *b ^= 1;
                    }
                }
            },
            // m3
            |i, f| {
                if i == 2 {
                    if let Some(b) = f.first_mut() {
                        *b ^= 1;
                    }
                }
            },
        ];
        for (k, tamper) in cases.into_iter().enumerate() {
            let (c, s, _) = run_relayed(tamper).await;
            assert!(
                !(c.is_ok() && s.is_ok()),
                "tamper case {k}: both ends reported a session"
            );
            assert!(s.is_err(), "tamper case {k}: responder accepted");
        }
    }

    #[test]
    fn hybrid_payload_parsers_refuse_malformed_input() {
        let (_sk, pk) = kem::try_generate(&mut rand::rngs::OsRng).expect("kem keygen");
        let mut good = HYBRID_M1_TAG.to_vec();
        good.extend_from_slice(pk.as_bytes());
        assert!(parse_hybrid_m1_payload(&good).is_ok());
        assert!(
            parse_hybrid_m1_payload(&[]).is_err(),
            "classical (empty) payload"
        );
        assert!(parse_hybrid_m1_payload(good.get(..good.len() - 1).expect("short")).is_err());
        let mut long = good.clone();
        long.push(0);
        assert!(parse_hybrid_m1_payload(&long).is_err());
        let mut bad_tag = good.clone();
        if let Some(b) = bad_tag.first_mut() {
            *b = b'X';
        }
        assert!(parse_hybrid_m1_payload(&bad_tag).is_err());
        // An ML-KEM key whose coefficients are not reduced mod q fails the
        // FIPS 203 7.2 check.
        let mut unreduced = HYBRID_M1_TAG.to_vec();
        unreduced.extend_from_slice(&[0xff; kem::PUBLIC_KEY_LEN]);
        assert!(parse_hybrid_m1_payload(&unreduced).is_err());

        assert!(parse_hybrid_m2_payload(&[0u8; HYBRID_M2_PAYLOAD_LEN]).is_ok());
        assert!(parse_hybrid_m2_payload(&[]).is_err());
        assert!(parse_hybrid_m2_payload(&[0u8; HYBRID_M2_PAYLOAD_LEN - 1]).is_err());
        assert!(parse_hybrid_m2_payload(&[0u8; HYBRID_M2_PAYLOAD_LEN + 1]).is_err());
    }

    /// Hardening: a peer that connects and never sends message 1 is dropped
    /// at MESSAGE_1_TIMEOUT, well before the whole-handshake deadline.
    #[tokio::test(start_paused = true)]
    async fn a_responder_gives_up_on_a_peer_that_never_sends_message_1() {
        const { assert!(MESSAGE_1_TIMEOUT.as_secs() >= 2 && MESSAGE_1_TIMEOUT.as_secs() <= 3) };
        let (_silent, mut ours) = tokio::io::duplex(MAX_NOISE_MSG_LEN);
        let kp = NoiseKeypair::generate().expect("keypair");
        let hooked = std::sync::atomic::AtomicBool::new(false);
        let start = tokio::time::Instant::now();
        // The outer bound turns "never gives up" into a clean failure.
        let r = tokio::time::timeout(
            MESSAGE_1_TIMEOUT + Duration::from_secs(5),
            handshake_responder_staged(
                &mut ours,
                &kp,
                &HandshakeMode::Classical,
                MESSAGE_1_TIMEOUT,
                || hooked.store(true, std::sync::atomic::Ordering::SeqCst),
            ),
        )
        .await
        .expect("the responder must give up on a silent peer by itself");
        let waited = start.elapsed();
        assert!(r.is_err(), "a silent peer must not complete");
        assert!(
            waited >= MESSAGE_1_TIMEOUT && waited < MESSAGE_1_TIMEOUT + Duration::from_secs(1),
            "dropped after {waited:?}, expected {MESSAGE_1_TIMEOUT:?}"
        );
        assert!(!hooked.load(std::sync::atomic::Ordering::SeqCst));

        // The default responder applies the same deadline.
        let (_silent, mut ours) = tokio::io::duplex(MAX_NOISE_MSG_LEN);
        let start = tokio::time::Instant::now();
        let r = tokio::time::timeout(
            MESSAGE_1_TIMEOUT + Duration::from_secs(5),
            handshake_responder_with(&mut ours, &kp, &HandshakeMode::Classical),
        )
        .await
        .expect("the default responder gives up by itself");
        assert!(r.is_err());
        assert!(start.elapsed() < MESSAGE_1_TIMEOUT + Duration::from_secs(1));
    }

    /// The message-1 hook runs once a well-formed message 1 is read, and a
    /// peer that sent message 1 is not cut off by the message-1 deadline.
    #[tokio::test]
    async fn the_message_1_hook_runs_and_an_honest_handshake_completes() {
        let (mut a, mut b) = tokio::io::duplex(MAX_NOISE_MSG_LEN);
        let ikp = NoiseKeypair::generate().expect("keypair");
        let rkp = NoiseKeypair::generate().expect("keypair");
        let hooked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let h = hooked.clone();
        let responder = tokio::spawn(async move {
            handshake_responder_staged(
                &mut b,
                &rkp,
                &HandshakeMode::Classical,
                MESSAGE_1_TIMEOUT,
                move || h.store(true, std::sync::atomic::Ordering::SeqCst),
            )
            .await
        });
        let init = handshake_initiator(&mut a, &ikp).await;
        assert!(init.is_ok());
        assert!(responder.await.expect("join").is_ok());
        assert!(hooked.load(std::sync::atomic::Ordering::SeqCst));
    }
}
