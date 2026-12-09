---
created: 2026-12-08
branch: feat/tok1b-consensus-mldsa-signer
author: Larry Klosowski
status: active
---

# ML-DSA-65 signing vectors for the consensus signer (pq_consensus)

| File | Source | Commit | SHA-256 |
|---|---|---|---|
| mldsa_65_sign_seed_test.json | C2SP/wycheproof testvectors_v1/mldsa_65_sign_seed_test.json | c0cfeee0654850a5f407628a00381e6e685227cd | e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0 |

Byte-identical copy, not edited. Used by core/consensus/src/pq_consensus.rs (unit test
wycheproof_sign_seed_vectors): key generation from the 32-byte seed must give the listed
public key, every external-interface case (not flagged Internal) must sign to the listed
signature with the listed rnd (zero when absent), a context over 255 bytes must be refused,
and a seed of the wrong length must be refused. The verify-side vectors (ACVP sigVer and
Wycheproof mldsa_65_verify_test.json) live with the 0x0123 precompile, which uses the same
libcrux-ml-dsa =0.0.12 verifier.
