---
created: 2026-11-30
branch: fix/tok1b-sec225-1-vrf-binding
author: Larry Klosowski
status: active
---
# TOK1B block VRF: suite and key binding

Applies only on a TOK1B genesis (`core/consensus/src/tok1b_hardening.rs`). Every other
genesis keeps its existing block VRF rule.

## Suite

ECVRF-P256-SHA256-TAI, RFC 9381 §5.5 (suite_string 0x01), validate_key = TRUE.

- Why P-256 and TAI: the registry already binds a P-256 VRF key per tokenId
  (ValidatorRegistryV2 `vrfX`, `vrfY`, proof of possession checked on chain), and the node
  already carries a P-256 implementation (`p256` 0.13). No new dependency.
- Proof: pi = Gamma (33) || c (16) || s (32), 81 bytes. No key inside the proof.
- Output: beta = SHA-256(0x01 || 0x03 || Gamma || 0x00), 32 bytes.
- Conformance: RFC 9381 Appendix B.1 Examples 10, 11, 12 (H, k, U, V, pi, beta) in
  `core/consensus/src/ecvrf.rs` tests.
- Key generation is outside RFC 9381. The node's VRF secret scalar x is derived from its
  32-byte seed (`secret_to_scalar`), and its public key `derive_public_key(seed)` is the
  key it binds in the registry. From x on, everything is RFC 9381 (SK = x).

## Admission

alpha = proposer ed25519 key (32) || previous VRF output (32) || slot (8, little endian).
A block is valid only if its 81-byte proof verifies under the VRF key bound to its
proposer (`VrfProposerSelector::bound_vrf_key`, from the snapshot governing the height,
fed by registry_sync from `keySetOf(tokenId)`) and its committed output equals beta. No
bound key: invalid. The block signature uses the strict ed25519 rule
(`crypto::verify_ed25519_strict`). TLA+: `specs/tla/tok1b/BlockVrfBinding.tla`.
