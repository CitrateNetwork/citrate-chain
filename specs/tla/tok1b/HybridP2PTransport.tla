------------------------------ MODULE HybridP2PTransport ------------------------------
EXTENDS Naturals, FiniteSets, TLC

\* TOK1B P2P transport rule (owner decision round 3 (2), 2026-12-08): every
\* peer connection on a TOK1B genesis runs the hybrid handshake
\* Noise_XXpsk3_25519_ChaChaPoly_SHA256 with an X-Wing (ML-KEM-768 + X25519)
\* PSK; classical-only and plaintext peers are refused in both directions.
\*
\* Source (citrate-chain core/network):
\*   noise.rs     HandshakeMode::for_genesis / select     -> LocalMode
\*                parse_hybrid_m1_payload, prologue + pattern name mismatch
\*                                                        -> RefuseClassical
\*                set_psk(3, X-Wing secret)               -> MixPsk
\*   transport.rs refuse_plaintext_when_hybrid            -> RefusePlaintext
\*
\* The adversary records every session (harvest now, decrypt later) and may
\* break X25519 (XBroken) or ML-KEM-768 (KemBroken), never both in one run of
\* the design cfgs. A session's traffic keys are exposed when the adversary
\* can derive every secret that went into them.

CONSTANTS
    HybridPeers,      \* remote peers that run the hybrid handshake
    ClassicalPeers,   \* remote peers that run only Noise_XX (no KEM)
    PlaintextPeers,   \* remote peers without Noise
    Tok1b,            \* the node runs a TOK1B genesis
    XBroken,          \* adversary can solve X25519 (CRQC, or a classical break)
    KemBroken,        \* adversary can break ML-KEM-768
    \* Implementation switches; TRUE is the design, FALSE a seeded mutation.
    RefuseClassical,
    RefusePlaintext,
    MixPsk

Peers == HybridPeers \cup ClassicalPeers \cup PlaintextPeers
ASSUME HybridPeers \cap ClassicalPeers = {} /\ HybridPeers \cap PlaintextPeers = {}
       /\ ClassicalPeers \cap PlaintextPeers = {}
ASSUME \A b \in {Tok1b, XBroken, KemBroken, RefuseClassical, RefusePlaintext, MixPsk} :
       b \in BOOLEAN

Modes == {"hybrid", "classical", "plaintext"}
LocalMode == IF Tok1b THEN "hybrid" ELSE "classical"
PeerMode(p) == IF p \in HybridPeers THEN "hybrid"
               ELSE IF p \in ClassicalPeers THEN "classical" ELSE "plaintext"

VARIABLES
    sessions,   \* set of [peer, mode, kem] established sessions
    recorded    \* sessions the adversary recorded (all of them)

vars == <<sessions, recorded>>

Session(p, m, k) == [peer |-> p, mode |-> m, kem |-> k]

TypeOK ==
    /\ sessions \subseteq [peer : Peers, mode : Modes, kem : BOOLEAN]
    /\ recorded \subseteq [peer : Peers, mode : Modes, kem : BOOLEAN]
    /\ sessions \subseteq recorded

Init == sessions = {} /\ recorded = {}

\* The outcome of one connection attempt (either direction: both ends run the
\* same refusal rules, see the transport tests).
Outcome(p) ==
    LET pm == PeerMode(p) IN
    IF LocalMode = "hybrid" THEN
        CASE pm = "hybrid"    -> {Session(p, "hybrid", MixPsk)}
          [] pm = "classical" -> IF RefuseClassical THEN {} ELSE {Session(p, "classical", FALSE)}
          [] pm = "plaintext" -> IF RefusePlaintext THEN {} ELSE {Session(p, "plaintext", FALSE)}
    ELSE
        \* Any other genesis: unchanged classical behaviour; a hybrid peer's
        \* pattern does not match, so no session.
        CASE pm = "classical" -> {Session(p, "classical", FALSE)}
          [] pm = "plaintext" -> {Session(p, "plaintext", FALSE)}
          [] pm = "hybrid"    -> {}

Connect(p) ==
    /\ \A s \in sessions : s.peer # p
    /\ sessions' = sessions \cup Outcome(p)
    /\ recorded' = recorded \cup Outcome(p)

Disconnect(s) ==
    /\ s \in sessions
    /\ sessions' = sessions \ {s}
    /\ UNCHANGED recorded

Next == (\E p \in Peers : Connect(p)) \/ (\E s \in sessions : Disconnect(s))

Spec == Init /\ [][Next]_vars

\* A recorded session is readable when every key input is known to the adversary:
\* plaintext always; X25519-only keys when X25519 is broken; hybrid keys only
\* when BOTH X25519 and ML-KEM are broken.
Exposed(s) ==
    \/ s.mode = "plaintext"
    \/ (XBroken /\ ~s.kem)
    \/ (XBroken /\ KemBroken)

\* ---- Safety (TOK1B) ----

OnlyHybridSessions == Tok1b => \A s \in sessions : s.mode = "hybrid" /\ s.kem

NoPlaintextSession == Tok1b => \A s \in sessions : s.mode # "plaintext"

\* Harvest-now-decrypt-later: with only one of the two halves broken, no
\* recorded TOK1B session is readable.
RecordedStaysConfidential ==
    (Tok1b /\ ~(XBroken /\ KemBroken)) => \A s \in recorded : ~Exposed(s)

\* ---- Reachability probes (each must be violated by the design run) ----
NeverConnected == sessions = {}

=============================================================================
