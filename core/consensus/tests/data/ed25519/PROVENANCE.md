---
created: 2026-11-30
branch: fix/tok1b-sec225-2-strict-ed25519
author: Larry Klosowski
status: active
---
# Vendored ed25519 test vectors

Test data only, read by `core/consensus/tests/tok1b_strict_ed25519.rs` and the 0x0120
precompile tests. Not compiled into any binary. Files are byte-identical to the source.

| File | Source | Commit | sha256 | License |
|---|---|---|---|---|
| `wycheproof_ed25519_test.json` | github.com/C2SP/wycheproof `testvectors_v1/ed25519_test.json` | c0cfeee0654850a5f407628a00381e6e685227cd | ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3 | Apache-2.0 |
| `speccheck_cases.json` | github.com/novifinancial/ed25519-speccheck `cases.json` | 65519336fda78a3d016e947df6d82848aca0c9da | 08e47a36d9aead288664930505584f353fff113ab854f2800db1e4f5b3540450 | Apache-2.0 |

Wycheproof v1: 210 vectors (117 valid, 64 invalid, 29 acceptable: 21 mixed-order and
8 small-order public keys). speccheck: the 12 edge cases from "Taming the many EdDSAs"
(Chalkias, Garillot, Nikolaenko, 2020).

To re-check: download the file at the commit above and compare the sha256.
