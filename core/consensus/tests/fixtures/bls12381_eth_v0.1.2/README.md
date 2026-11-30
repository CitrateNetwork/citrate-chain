---
created: 2026-11-30
branch: feat/tok1b-c2-3-bls-aggregation
author: Larry Klosowski
status: active (test fixtures)
---
# BLS12-381 test vectors (Ethereum consensus, v0.1.2)

Copied unmodified from https://github.com/ethereum/bls12-381-tests release v0.1.2,
`bls_tests_json.tar.gz` (sha256 `0dc1dfabfa7b3e0f8e8029f9cb2bb8733597526fa085b18f160d2c4eb0b448bc`),
license CC0-1.0. Only the `sign`, `verify`, `fast_aggregate_verify`, `aggregate`,
`deserialization_G1` and `deserialization_G2` directories are kept. The suite is
`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`, min-pk, the same as `core/consensus/src/bls.rs`.
Used by `bls::tests::eth_vectors` (TOK1B C2-3).
