---
created: 2026-11-30
branch: feat/tok1b-e1-1-emission-clock
author: Larry Klosowski
status: draft
---
# EmissionClock TLC results (TOK1B ECON-S1 E1-1)

TLC 1.7.1 (tla2tools.jar sha256 d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5, the pin in scripts/ci/tla_finality.sh), Java 21, 4 workers, build host 2, 2026-11-30.
Module sha256 0c20cf098a9959b61acf0cd56e9f8c837f30209ebf056f2c9ac244e9ddb308f4; EconConstants.tla is the generated file of chain#509. The TLC runs used toml sha256 959284f94035869fc796e1840ec9985c99332f4867049959f8af7d1ae6936cf4 (#509 @604ad9dd). The #509 head merged here (toml sha256 7ac823434f0ebd1552f0e7b2b7659de43c41291fb203b04bf3001837d26233c5, the `source sha256` header of its generated EconConstants.tla) changes no value of EconConstants, only comments, so the results stand.

| Config | EXPECT | Result | Distinct states |
|---|---|---|---|
| EmissionClock.cfg | pass | no error | 768,972 |
| EmissionClock_exhaust.cfg | pass | no error | 768,972 |
| EmissionClock_early.negative.cfg | violated NoBaseBeforeT0 | violated NoBaseBeforeT0 | 25 |
| EmissionClock_rawts.negative.cfg | violated PaidMatchesOwed | violated PaidMatchesOwed | 25 |
| EmissionClock_mint.negative.cfg | violated PoolConservation | violated PoolConservation | 500 |
| EmissionClock_exhaust_probe.negative.cfg | violated PoolNeverEmpty | violated PoolNeverEmpty | 345,869 |
| EmissionClock_halving_probe.negative.cfg | violated NeverPastFirstHalving | violated NeverPastFirstHalving | 366,026 |

The two probes show the passing configurations reach an exhausted pool and a clock past the first halving after T0, so the invariants are checked in those states.

Invariant to test map (core/economics/tests/tok1b_emission_clock.rs):

| TLA+ | Invariant | Rust test |
|---|---|---|
| NoBaseBeforeT0, _early negative | INV-E2 | no_halving_emission_before_t0 |
| PaidMatchesOwed, _rawts negative | INV-E1, INV-E3, INV-E7 | per_block_payments_telescope_to_the_schedule, the_clock_is_a_monotone_median |
| PoolConservation, _mint negative | INV-S1 (pool), INV-S3 | per_block_payments_telescope_to_the_schedule (pool + paid = initial) |
| BetaBounded | INV-E7 | beta_release_is_flat_and_bounded |
| NoOverdraw, _exhaust | INV-E4 (safety) | emission_stops_exactly_at_pool_exhaustion |

The top-up negative (Emission_topup.negative.cfg, INV-E5) maps to the E1-3 red test, not to this module: E1-1 has no top-up.
