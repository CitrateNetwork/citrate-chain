# Fuzz

Fuzz testing targets using cargo-fuzz (libfuzzer). Covers critical parsing and deserialization surfaces across the Citrate codebase.

## Contents

- `fuzz_targets/fuzz_tx_decoder.rs` -- Transaction decoder (RLP, bincode, EIP-1559)
- `fuzz_targets/fuzz_rlp_decoder.rs` -- Raw RLP decoding
- `fuzz_targets/fuzz_json_rpc.rs` -- JSON-RPC request parsing
- `fuzz_targets/fuzz_rpc_hex.rs` -- Hex parameter parsing
- `fuzz_targets/fuzz_block_deser.rs` -- Block deserialization
- `fuzz_targets/fuzz_mempool_admission.rs` -- Mempool admission logic
- `fuzz_targets/fuzz_mempool_logic.rs` -- Mempool add/get/remove sequences (capacity, per-sender cap, duplicate rejection)
- `fuzz_targets/fuzz_gossip_validation.rs` -- Gossip block admission (`GossipProtocol::handle_new_block`) against a reference rule, both directions
- `fuzz_targets/fuzz_vrf_proof.rs` -- VRF proof verification
- `fuzz_targets/fuzz_config_toml.rs` -- TOML config parsing
- `fuzz_targets/fuzz_precompile_inputs.rs` -- Precompile input handling
- `fuzz_targets/fuzz_mldsa65_verify.rs` -- 0x0123 ML-DSA-65 verify: no panic, exact 0/1 word and gas, determinism, and no mutation of a valid (pk, sig, ctx, msg) input is ever accepted
- `fuzz_targets/fuzz_stark_verify.rs` -- 0x0131 STARK verify: no panic, exact 0/1 word and gas, determinism, and no mutation of a valid (AIR id, public values, proof) input is ever accepted
- `fuzz_targets/fuzz_stark_decode.rs` -- 0x0131 decode layer only (fast): canonical statement limbs, proof decode never panics, canonical re-encoding round-trips, and a decode refusal is a predicate refusal
- `fuzz_targets/fuzz_bridge_attestation.rs` -- Bridge attestation parsing
- `fuzz_targets/fuzz_checkpoint_vote.rs` -- Checkpoint vote handling
- `fuzz_targets/fuzz_checkpoint_inbound.rs` -- Stateful finality gadget inbound path: forged, replayed, mis-bound and early votes; checks rejection, single relay, quorum before finalization and certificate validity (TOK1B C2-6)
- `fuzz_targets/fuzz_ecvrf_soundness.rs` -- ECVRF-P256 canonical round trip, completeness, uniqueness and one-bit-mutation soundness (TOK1B C2-6)
- `fuzz_targets/fuzz_network_message.rs` -- P2P network message parsing
- `fuzz_targets/fuzz_state_key.rs` -- State key construction

## Seed corpus

`corpus/<target>/` holds committed seeds (cargo-fuzz reads that directory by default). The
`fuzz_checkpoint_inbound` seeds encode a quorum finalization, early votes replayed on proposal,
a conflicting sibling proposal, and forged or outsider votes; regenerate them with
`python3 fuzz/corpus/gen_seeds.py`.

## Build / Usage

```bash
cargo install cargo-fuzz
cargo fuzz list                         # List all targets
cargo fuzz run fuzz_tx_decoder          # Run a specific target
cargo fuzz run fuzz_json_rpc -- -max_total_time=300  # Run for 5 minutes
```

cargo-fuzz needs a nightly toolchain. On nightly, curve25519-dalek 4.1.3 compiles its AVX-512
IFMA backend (RUSTSEC-2026-0620), so force the serial backend for every fuzz run, as
`fuzz.yml` does:

```bash
export RUSTFLAGS='--cfg curve25519_dalek_backend="serial"'
```

CI: `scripts/ci/check_fuzz_targets.sh` (rust-ci.yml `fuzz-targets-compile`, and
`scripts/ci/local-ci.sh`) fails a PR if any target is unregistered, missing from
the `fuzz.yml` matrix, or does not compile with `--locked`.
