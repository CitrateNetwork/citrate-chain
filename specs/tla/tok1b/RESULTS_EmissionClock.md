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

## 2026-12-01 verification after the main merge

The model and all seven configuration files are unchanged from the prior run. The current main-generated `EconConstants.tla` has SHA-256 `a1e11884538127c1c7f4c2c823bf7ae6fa17bcc2f3893dabac08869c7d265462`; its changed definitions are outside the names referenced by this model. The module SHA-256 remains `0c20cf098a9959b61acf0cd56e9f8c837f30209ebf056f2c9ac244e9ddb308f4`.

On build host 2, against source commit `04d6f4f530f4a3c8c1a6f4d957f483710710f324`, Java 21.0.13.1+2 ran TLC 1.7.1 with the pinned jar SHA-256 `d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5`, two workers, a 2 GiB heap and a 900-second per-config timeout. Each passing run completed without error. Each negative run exited 12 with the named invariant violation. Distinct-state counts for negative witnesses can vary with exploration order.

| Config | Expected result | Observed result | Distinct states at stop |
|---|---|---|---:|
| `EmissionClock.cfg` | pass | pass | 768,972 |
| `EmissionClock_exhaust.cfg` | pass | pass | 768,972 |
| `EmissionClock_early.negative.cfg` | `NoBaseBeforeT0` violated | as expected | 18 |
| `EmissionClock_rawts.negative.cfg` | `PaidMatchesOwed` violated | as expected | 16 |
| `EmissionClock_mint.negative.cfg` | `PoolConservation` violated | as expected | 602 |
| `EmissionClock_exhaust_probe.negative.cfg` | `PoolNeverEmpty` violated | as expected | 314,647 |
| `EmissionClock_halving_probe.negative.cfg` | `NeverPastFirstHalving` violated | as expected | 419,094 |

A first attempt on build host 1 exited 127 because Java was unavailable there; it supplied no model evidence. Host 2 results above are the verification record. Hosted CI and independent review remain separate gates.

## E1-1 part 2 and E1-2: the wired step (chain#576)

The executor wiring (`core/execution/src/executor/mergeset.rs` `settle_tok1b`) changes the modelled step, so the module was extended and every configuration re-run. A block now releases the schedule delta, pays only the consensus share (INV-E6), keeps the participation share in the pool as a separate reserve (owner 2026-11-30 05:20Z, Q16), and keeps every consensus share it could not pay (a refusing contract) in the pool as a separate forfeited total. The release is limited by the pool minus both totals. The recipient of each block is nondeterministic over `Kinds` (an account without code, a contract that accepts through its code, a contract that refuses). New invariants: `ReleaseSplit`, `ConsensusOnly`, `NoStrandedPayout`, `ReserveIsParticipation`, `ForfeitIsConsensusOnly` (with the history variable `consReleased`); `PoolConservation` is now `pool + paidOut = InitialPool`, and `PaidMatchesOwed` is unchanged (it now reads "released", which is what the pool-minus-reserves limit keeps equal to the schedule).

TLC 1.7.1 (tla2tools.jar sha256 d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5), Java 21, 4 workers, build host 2, 2026-11-30. Module sha256 ea60d8f9a767443fd734779392bc98658f3840d1083f6b64069f8fc7f03f197c; EconConstants.tla sha256 a1e11884538127c1c7f4c2c823bf7ae6fa17bcc2f3893dabac08869c7d265462 (the generated file of the stack). Runs with `-deadlock` (no deadlock check; `Produce` is always enabled).

| Config | Kinds | EXPECT | Result | Distinct states |
|---|---|---|---|---|
| EmissionClock.cfg | eoa | pass | no error | 2,843,919 |
| EmissionClock_payout.cfg (MaxTime 12) | all three | pass | no error | 797,307 |
| EmissionClock_exhaust.cfg (small pool) | eoa | pass | no error | 2,843,307 |
| EmissionClock_exhaust_refuse.cfg (small pool) | code_refuses | pass | no error | 2,843,307 |
| EmissionClock_strand.negative.cfg | all three | violated NoStrandedPayout | violated NoStrandedPayout | 35 |
| EmissionClock_participation.negative.cfg | all three | violated ConsensusOnly | violated ConsensusOnly | 25 |
| EmissionClock_mixed.negative.cfg (MaxTime 12) | all three | violated ReserveIsParticipation | violated ReserveIsParticipation | 34 |
| EmissionClock_recycle.negative.cfg (small pool) | eoa | violated PaidMatchesOwed | violated PaidMatchesOwed | 646,859 |
| EmissionClock_mint.negative.cfg | all three | violated PoolConservation | violated PoolConservation | 25 |
| EmissionClock_early.negative.cfg | all three | violated NoBaseBeforeT0 | violated NoBaseBeforeT0 | 26 |
| EmissionClock_rawts.negative.cfg | all three | violated PaidMatchesOwed | violated PaidMatchesOwed | 47 |
| EmissionClock_exhaust_probe.negative.cfg | eoa | violated PoolNeverEmpty | violated PoolNeverEmpty | 645,470 |
| EmissionClock_halving_probe.negative.cfg | eoa | violated NeverPastFirstHalving | violated NeverPastFirstHalving | 815,924 |

A run of the small-pool exhaustion with both kinds mixed block by block was stopped at depth 28 with no violation after 9,860,447 distinct states (the state space grows with every kind sequence); the two single-kind exhaustion runs above and EmissionClock_payout.cfg (every kind on every block, MaxTime 12) replace it.

Spec negatives to tests (core/economics/tests/tok1b_emission_wiring.rs, the real executor settlement with the real rule):

| Negative | Invariant | Test |
|---|---|---|
| strand (balance write to a code account) | NoStrandedPayout | a_reward_to_a_code_account_runs_its_code_and_is_not_stranded, a_code_account_that_refuses_leaves_the_reward_in_the_pool |
| participation (the 40% paid) | ConsensusOnly | the_participation_share_stays_in_the_pool |
| mixed (one total for reserve and forfeits) | ReserveIsParticipation | the_participation_share_stays_in_the_pool (forfeited stays 0 for a paid account), a_code_account_that_refuses_leaves_the_reward_in_the_pool (forfeited is consensus only) |
| recycle (limit by the whole pool) | PaidMatchesOwed | at_exhaustion_the_retained_share_is_never_released_again, a_deposit_into_the_pool_never_raises_the_release_past_the_allocation |
| mint | PoolConservation | emission_is_debited_from_the_pool_and_never_minted |

Mutation runs of the Rust settlement at chain#576 77470ea7 (host 2): paying a code account by a balance write fails exactly the two payout tests; dropping the supply-cap check and limiting the release by the whole pool fails exactly the cap and exhaustion tests; adding forfeits to the participation reserve fails the refusing-contract test.

## Owner R6.9 in the wired step (chain#576, lead decision 2026-12-09)

On the TOK1B genesis an account without code may not hold SALT, so `settle_tok1b` never pays one: its consensus share is never debited and stays in the pool as FORFEITED (the same accounting as a refusing contract). The model follows: the `eoa` kind now pays nothing; the history variable `codelessPaid` and the invariant `NoCodelessPayout == codelessPaid = 0` are new, and the mutation `pay_codeless` (the rule before R6.9: a balance write to a codeless account) is checked by the new negative `EmissionClock_codeless.negative.cfg`. The single-kind configs that exercised paid recipients with `{"eoa"}` now use `{"code_accepts"}`; every passing and negative config also checks `NoCodelessPayout`.

TLC 1.7.1 (tla2tools.jar sha256 d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5), Temurin Java 21.0.13.1+2, 8 workers, `-deadlock`, build host 2 (fresh folder, deleted), 2026-12-09. Module sha256 f2cf10510d8594044817b1b401f31ff0a030208cc35fb4c48f88a4ae3afbd4b1; EconConstants.tla sha256 b423462e62549213a825aed14ec52bbaeaca24fd9f718549b247e6acf10b52a4 (main's generated file).

| Config | Kinds | EXPECT | Result | Distinct states |
|---|---|---|---|---|
| EmissionClock.cfg | code_accepts | pass | no error | 2,843,919 |
| EmissionClock_payout.cfg (MaxTime 12) | all three | pass | no error | 797,307 |
| EmissionClock_exhaust.cfg (small pool) | code_accepts | pass | no error | 2,843,307 |
| EmissionClock_exhaust_refuse.cfg (small pool) | code_refuses | pass | no error | 2,843,307 |
| EmissionClock_codeless.negative.cfg (new) | all three | violated NoCodelessPayout | violated NoCodelessPayout | 49 |
| EmissionClock_strand.negative.cfg | all three | violated NoStrandedPayout | violated NoStrandedPayout | 71 |
| EmissionClock_participation.negative.cfg | all three | violated ConsensusOnly | violated ConsensusOnly | 49 |
| EmissionClock_mixed.negative.cfg | all three | violated ReserveIsParticipation | violated ReserveIsParticipation | 47 |
| EmissionClock_recycle.negative.cfg (small pool) | code_accepts | violated PaidMatchesOwed | violated PaidMatchesOwed | 614,843 |
| EmissionClock_mint.negative.cfg | all three | violated PoolConservation | violated PoolConservation | 71 |
| EmissionClock_early.negative.cfg | all three | violated NoBaseBeforeT0 | violated NoBaseBeforeT0 | 48 |
| EmissionClock_rawts.negative.cfg | all three | violated PaidMatchesOwed | violated PaidMatchesOwed | 99 |
| EmissionClock_exhaust_probe.negative.cfg | code_accepts | violated PoolNeverEmpty | violated PoolNeverEmpty | 618,609 |
| EmissionClock_halving_probe.negative.cfg | code_accepts | violated NeverPastFirstHalving | violated NeverPastFirstHalving | 1,026,974 |

Negative to test: `pay_codeless` / NoCodelessPayout -> `a_codeless_coinbase_keeps_its_share_in_the_pool` (tok1b_supply_cap.rs), `a_codeless_coinbase_is_never_paid_and_the_pool_keeps_the_share` (tok1b_emission_wiring.rs), and the per-block property invariant in both `supply_stays_exactly_the_cap_*` proptests.

## INV-E9 per-identity beta cap (owner round 8, spec review D1): not modelled here

`settle_tok1b` now caps each payee's cumulative beta at BETA_PER_IDENTITY_CAP_BPS of the beta pool (0.5% of BetaPerMonth x BetaDurationMaxMonths). This module does not model it, for two reasons:
- its recipients are kinds, not identities;
- in its unit (SupplyUnitSalt = 100,000 SALT) the cap, 30,000 SALT, is 0.3 of a unit and floors to 0. EconConstants.tla exports BetaPerIdentityCapBps, but no model consumes it yet.

The cap is covered by these Rust tests in `core/economics/tests/tok1b_supply_cap.rs`:
- `no_identity_receives_more_than_its_beta_cap`;
- `the_cap_counts_beta_only_and_base_emission_after_t0_is_still_paid`;
- the per-block cap invariant in both property tests.

None of the model's invariants change. A capped excess is forfeited exactly like a refused share, so it falls under ForfeitIsConsensusOnly and PoolConservation, which the existing configs already cover. Modelling identities would need a separate small-unit model that counts in basis points of the beta pool.
