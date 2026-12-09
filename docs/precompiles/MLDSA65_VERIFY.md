---
title: "0x0123 MLDSA65_VERIFY: ML-DSA-65 (FIPS 204) signature verification"
created: 2026-12-07
branch: feat/pq-mldsa65-precompile
author: Larry Klosowski
status: PROPOSED (class C; live only on the TOK1B genesis once its genesis entry is listed)
chain: 40204 (TOK1B genesis)
---

# 0x0123 MLDSA65_VERIFY

A post-quantum signature check for contract code: smart accounts that require an
ML-DSA-65 signature, guardian recovery with ML-DSA-65 guardians, and the validator
ML-DSA-65 proof of possession. The shape follows EIP-8051 (an ML-DSA verify
precompile) where practical; the byte layout below is Citrate's.

## Activation

Bridged into REVM only on a TOK1B genesis (`citrate_consensus::tok1b_hardening`),
from block 0, on the call and create paths alike (`register_citrate_precompiles`).
On every other genesis (r1005-r1007, devnets) nothing changes: 0x0123 is an empty
account before `pba_hardening_height` and a reserved, always-failing address after it.
There is no height, env or config switch.

## Interface

| | |
|---|---|
| Input | `pk (1952) \|\| sig (3309) \|\| ctx_len (1) \|\| ctx (ctx_len, <= 255) \|\| msg (<= 8192)` |
| Output | 32-byte word: `0x..01` valid, `0x..00` otherwise |
| Algorithm | ML-DSA.Verify (FIPS 204 Algorithm 3): pure ML-DSA-65, external interface, context string, no pre-hash |
| Gas | `14000 + 12 * ceil(len(input) / 32)` |
| Errors | only out of gas (the frame fails) |

Every malformed input (short input, a context length that runs past the end, a
message over 8192 bytes, a key or signature that does not decode) returns the false
word and charges the same gas formula. The precompile never panics.

A typical account check (32-byte digest, 28-byte context) is 5,322 bytes of input:
16,004 gas.

## Implementation and evidence

- Backend: `libcrux-ml-dsa =0.0.12`, portable only (`mldsa65` feature, no SIMD).
  Same exact pin as citrate-pqc; past every libcrux-ml-dsa RustSec advisory
  (RUSTSEC-2026-0076, -0077, -0125, -0126).
- Vectors: NIST ACVP sigVer ML-DSA-65 external/pure (15 cases, 3 valid) and
  Wycheproof `mldsa_65_verify_test` (79 valid, 131 invalid), the same files and counts
  as citrate-pqc (`core/execution/tests/mldsa65_vectors.rs`).
- REVM path: `core/execution/tests/mldsa65_activation_tok1b.rs` (live from block 0,
  exact gas, short gas fails closed, false word for a bad signature, constructor path).
- Fuzz: `fuzz/fuzz_targets/fuzz_mldsa65_verify.rs` (no panic, exact word and gas,
  determinism, no accepted mutation of a valid input).
- Gas calibration: `core/execution/benches/mldsa65_bench.rs`; numbers below.

## Gas calibration

Measured on `citrate-core-linux-build-2` (16 vCPU), release profile, criterion
medians. The schedule is safe when 0x0123 costs no more ns per gas than ECRECOVER.

| Case | Input bytes | Gas | Median time | ns per gas |
|---|---|---|---|---|
| ECRECOVER reference (this node's implementation) | 128 | 3,000 | 231.7 us | 77.2 |
| 0x0123, 32-byte digest, 28-byte context | 5,322 | 16,004 | 84.8 us | 5.3 |
| 0x0123, 8,192-byte message | 13,482 | 19,064 | 119.0 us | 6.2 |
| 0x0123, malformed (64 bytes) | 64 | 14,024 | 0.05 us | 0.003 |

0x0123 costs far less time per gas than this node's ECRECOVER. Against a fast
secp256k1 recovery (about 50 us for 3,000 gas, 16.7 ns per gas, the figure an
optimized client reaches) it is still about 3x cheaper per gas, so the 14,000 base
leaves margin for slower validator hardware. EIP-8051's suggested ~4,500 gas would be
about 19 ns per gas here, i.e. underpriced relative to ECRECOVER; we do not adopt it.

## Context and message boundary

FIPS 204 signs `M' = 0 || len(ctx) || ctx || M`, and the one-byte `len(ctx)` is part of
what is signed, so two different valid (ctx, msg) pairs (context at most 255 bytes) can never
produce the same `M'`: the context length pins the boundary. Callers still use fixed context
strings for domain separation (the PQ account uses `citrate-pq-account/v1/{userop,1271,recovery}`).
Wycheproof includes a case signed with a 256-byte context, which FIPS 204 forbids; the one-byte
length field cannot express it, so the vector harness counts that case as rejected.
[Corrected 2026-12-08 (REVIEWER-3): an earlier version of this section claimed pairs could collide.]
