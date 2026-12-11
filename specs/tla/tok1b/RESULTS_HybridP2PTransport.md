---
created: 2026-12-08
branch: feat/tok1b-hybrid-p2p-handshake
author: Larry Klosowski
status: draft
---
# HybridP2PTransport TLC results (TOK1B hybrid P2P handshake)

TLC 1.7.1 (tla2tools.jar sha256 d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5, the pin in scripts/ci/tla_finality.sh), OpenJDK 21.0.13.1, build host 2 (fresh folder), 2026-12-08, `-deadlock -workers 1` for every config, so each state count reproduces.
Module sha256 6e37cda41647173146395590a73f7701387aa7803c30d39a093dd65b1b9da38c.

The module models the transport rule of the TOK1B genesis: every peer connection runs `Noise_XXpsk3_25519_ChaChaPoly_SHA256` with an X-Wing (ML-KEM-768 + X25519) pre-shared key established inside the handshake, classical-only peers are refused in both directions, and a TOK1B transport has no plaintext path. The adversary records every session and may break X25519 (`XBroken`) or ML-KEM-768 (`KemBroken`). Code mapping: `HandshakeMode::for_genesis` / `select` (LocalMode), `parse_hybrid_m1_payload` plus the pattern-name and prologue mismatch (RefuseClassical), `set_psk(3, X-Wing secret)` (MixPsk), `refuse_plaintext_when_hybrid` (RefusePlaintext), all in core/network/src/noise.rs and transport.rs.

Not modelled: the Noise and X-Wing cryptography itself (each half is an assumption flag), peer authentication (non-validator peers carry no authority; validator channel binding is PR-S4), and the Hello exchange (specs/tla/network/P2PPeerHandshake.tla).

## Red first

The first run of the design cfg reported `TypeOK` violated (5 distinct states): the type invariant required `recorded \subseteq sessions`, but a recorded session outlives its disconnect. The invariant now types `recorded` over all session records and requires `sessions \subseteq recorded`; no action changed.

## Green

| Config | EXPECT | Result | Distinct states | Counterexample |
|---|---|---|---|---|
| HybridP2PTransport.cfg | pass | no error | 9 | |
| _kembroken.cfg | pass | no error | 9 | |
| _classical.negative | violated OnlyHybridSessions | as expected | 4 | the hybrid responder accepts a message 1 without the X-Wing key; a classical-only peer connects |
| _plaintext.negative | violated NoPlaintextSession | as expected | 4 | a TOK1B transport without a Noise keypair runs in plaintext |
| _nopsk.negative | violated RecordedStaysConfidential | as expected | 2 | the X-Wing secret is never mixed into the keys; a recorded session falls to an X25519 break |
| _connected_probe.negative | violated NeverConnected | as expected | 2 | the design run establishes sessions |
