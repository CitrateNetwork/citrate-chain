---
created: 2026-12-07
branch: feat/pq-mldsa65-precompile
author: Larry Klosowski
status: active
---

# ML-DSA-65 known-answer vectors for the 0x0123 precompile

Copied verbatim from citrate-pqc `a4cb712bd19d0ba700531dda9c7933b539dbee68`
(`vectors/`), where the upstream provenance and subset command are recorded
(`vectors/SOURCES.md`). The chain and citrate-pqc run the same files and assert
the same counts, so the precompile and the wallet/release stack accept exactly
the same signatures.

| File | Upstream | Upstream commit | SHA-256 of this file |
|---|---|---|---|
| `sigVer-ML-DSA-65.json` | NIST ACVP-Server `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json`, ML-DSA-65 external/pure groups | `975de31eb83d87039ec88934fdc47d8c312b892d` | `83b021e7f127236d6eacfd7e77f004d713366954cd10a67caf160c68f7a0c1b5` |
| `mldsa_65_verify_test.json` | C2SP Wycheproof `testvectors_v1/mldsa_65_verify_test.json` (verbatim) | `65ca494727a52944c204441c860b039e6786b99b` | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` |
