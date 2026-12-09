---
created: 2026-12-08
branch: feat/tok1b-no-salt-at-codeless
author: Larry Klosowski
status: draft
---
# NoSaltAtCodeless TLC results (TOK1B E-6)

TLC 1.7.1 (tla2tools.jar sha256 d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5, the pin in scripts/ci/tla_finality.sh), OpenJDK 21.0.13.1, build host 1 (fresh folder), 2026-12-08, `-deadlock -workers 1` for every config.
Module sha256 ce0dbac5effd77e87db7cc084e1afdc6ab31c73c634e622c3ee72da1a2a1659d.

Modelled: a block-0 state where every holder has code (E-7); any transfer between any two addresses (a CALL with value, a SELFDESTRUCT beneficiary, an EntryPoint payout, an empty-code CREATE all reduce to "value reaches b"), kept by the executor only if `b` may hold SALT; block rewards to any coinbase, credited only if the coinbase may hold SALT, else burned. Addresses {pq (code), eoa (no code), burn (exempt)}, supply 2, two rewards. Not modelled: gas (zero on TOK1B), revert bookkeeping (the nonce), REVM internals.

| Config | EXPECT | Result | Distinct states | Counterexample |
|---|---|---|---|---|
| NoSaltAtCodeless.cfg | pass | no error | 31 | |
| _nocheck.negative | violated NoSaltAtCodelessNonExempt | as expected | 5 | without the check a reward lands at the codeless eoa |
| _moves_probe.negative | violated NoTransfer | as expected | 6 | the design run moves SALT (a burn to the exempt address) |
