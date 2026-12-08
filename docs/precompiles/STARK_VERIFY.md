---
created: 2026-12-07
branch: feat/b21-stark-verify-0131
author: Larry Klosowski
updated: 2026-12-08
status: draft (B21 item 3; activation with the TOK1B genesis)
---

# 0x0131 STARK_VERIFY

Hash-based STARK verification in the node. Verifies a proof for one of a closed set of
AIRs against public values, with every soundness-relevant choice fixed in the node.

| | |
|---|---|
| Address | `0x0000000000000000000000000000000000000131` (verification page 0x0130-0x013F) |
| Activation | TOK1B genesis only, from block 0 (`tok1b_hardening::active()`, the same gate as 0x0123). Elsewhere: an empty account before `pba_hardening_height`, a reserved always-failing address after it. |
| Proof system | Plonky3 uni-stark (vendored, `third_party/plonky3` @ 0d803737 plus reviewed patches 0001/0002: independent FRI batching coefficients), KoalaBear base field, KoalaBear^8 challenges, hiding FRI (zero knowledge), Keccak-f[1600] Merkle commitments with 384-bit digests, SHA3-384 Fiat-Shamir. No elliptic curve or pairing. |
| Parameter set | `PARAMS_B_PROVEN` (`KB8-K384-SHA3_384-R8-Q140-QP20-BP10-A2-IB`): rate 1/8, 140 queries, arity 2, 20-bit query PoW, 10-bit batch PoW. Grinding not counted: 192 bits classical and 101.3 bits quantum (proven, Johnson regime, conservative quantum accounting). Per-term numbers and the derivation: [STARK_SOUNDNESS.md](STARK_SOUNDNESS.md). |
| Source | `core/execution/src/precompiles/stark_verify.rs`, `crates/citrate-stark` |

## Input

```
air_id (u32, big-endian) || public values || proof
```

| air_id | AIR | Public values | Proof |
|---|---|---|---|
| 2 | `AIR_MEMBERSHIP_V2` (trace height 512; Poseidon2-24 sponge, 12-limb digests) | 43 big-endian u32 limbs, each < p = 2^31 - 2^24 + 1: root (12), nullifier (12), scope (11), message (8) | postcard encoding of `citrate_stark::params::Proof`, at most 1 MiB, no trailing bytes |

Any other `air_id` is unknown. Id 1 (`AIR_MEMBERSHIP_V1`, 8-limb digests) was retired before genesis and is never registered; it returns the false word like any unknown id. The domain tag absorbed first into the transcript is
`CITRATE/0x0131/<air_id>/<AIR name>/<parameter set name>/H<height>`, so a proof for one
AIR or parameter set does not verify under another.

## Output

A 32-byte word: `0x…01` if the proof verifies, `0x…00` otherwise. Every malformed or
mismatched input (unknown id, short input, input over the cap, non-canonical limb,
undecodable proof, trailing bytes, wrong trace height, rejected proof, verifier panic)
returns the false word with the call succeeding, as ECRECOVER, 0x0120 and 0x0123 do.
Only insufficient gas fails the frame.

## Gas

`350,000 + 1 * len(input)`, charged on the input length before any parsing. A typical
AIR_MEMBERSHIP_V2 input (about 618 KB) costs about 968,000 gas in the precompile, plus
calldata (about 9.9 M gas at 16 gas/byte, which dominates; the transaction size rule for
these calls is B21 item 4).

Calibration (`cargo test --release -p citrate-execution --test stark_verify_0131_tok1b
-- --ignored --nocapture`):

| Host | 0x0131 verify (median, 568 KB input) | ECRECOVER (median) | Rate (3,000 gas / ECRECOVER) | 0x0131 at that rate | Scheduled | Margin |
|---|---|---|---|---|---|---|
| citrate-core-linux-build (8 vCPU), 2026-12-08, AIR_MEMBERSHIP_V2 + batching patch, host under load | 53.6 ms (618,503 B input) | 491.2 µs | 6.1 gas/µs | about 327,000 | 968,503 | 3.0x |
| citrate-core-linux-build (8 vCPU), 2026-12-07, AIR_MEMBERSHIP_V1 | 25.2 ms | 283.5 µs | 10.6 gas/µs | about 266,000 | 918,384 | 3.4x |
| citrate-core-linux-build-2 (16 vCPU Xeon 8280), STARK spike, V1 | 16.7 to 18 ms | 202 µs | 14.9 gas/µs | about 260,000 | about 918,000 | 3.5x |

About 35% of verification time is rebuilding the symbolic AIR per call; caching it is a
later optimisation and would only widen the margin.

## Consumers

`CitrateMembershipVerifierV2` (TOK1B block 0, B21 item 5 / ADR G2) and the in-app prover
in Citrate Core (`member::precompile_input` builds this exact layout).
