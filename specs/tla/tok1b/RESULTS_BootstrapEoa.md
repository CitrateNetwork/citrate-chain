---
created: 2026-12-08
branch: feat/tok1b-bootstrap-eoa-rule
author: Larry Klosowski
status: draft
---
# BootstrapEoa TLC results (TOK1B bootstrap-only EOA rule, E-1 and E-3)

TLC 1.7.1 (tla2tools.jar sha256 d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5, the pin in scripts/ci/tla_finality.sh), OpenJDK 21.0.13.1, build host 2 (fresh folder), 2026-12-08, `-deadlock -workers 1` for every config.
Module sha256 a96f39c269a5d5d764ecc5114976477a83c06571af1e6e90b64df618d4e63f82.

Modelled: client submission to an honest pool (`Admit`), honest production from the pool (`Produce`) and a Byzantine producer's block reaching an honest importer (`ByzantineBlock`); the rule `Allowed(t)` of core/consensus/src/tok1b_eoa.rs `check`. Targets {factory, EntryPoint, other} plus contract creation; values {0, 1}. Not modelled: E-4 to E-7 (later changes), signatures, nonces, fees.

| Config | EXPECT | Result | Distinct states | Counterexample |
|---|---|---|---|---|
| BootstrapEoa.cfg | pass | no error | 16 | |
| _import.negative | violated EoaTxOnlyBootstraps | as expected | 4 | import skips the rule; a Byzantine block carries a disallowed transaction |
| _admit.negative | violated PoolMatchesImport | as expected | 4 | the pool skips the rule and holds a transaction every importer refuses |
| _included_probe.negative | violated NeverIncluded | as expected | 3 | the design run includes bootstrap transactions |
