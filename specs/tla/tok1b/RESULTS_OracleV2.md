---
created: 2026-11-30
branch: tok1b/e2-6-oracle-v2-tla
author: Larry Klosowski
status: draft
---
# OracleV2 TLC results (TOK1B ECON-S2 E2-6)

TLC 1.7.1 (tla2tools.jar sha256 d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5, the pin in scripts/ci/tla_finality.sh), Java 21.0.13.1, build host 1, 2026-11-30, `-deadlock` (as in scripts/ci/tla_tok1b.sh of chain#518).
Module sha256 c12ba485e557af3dee6abe62e68e3e0c8eb9ae2d797fb50a80ed75f526bbb2bb. The module needs no generated constants: every oracle bound is [open] in salt-economics.toml (ADR-2026-11-30-oracle-v2 in citrate-federation), so the cfgs use small-model values (StaleSecs 2, MaxReportLagSecs 1, MaxMoveBps 1000, MinIntervalSecs 1, MinReporters 3, BlockSecs {1, 2}, NominalBlockSecs 1, MaxTime 8, Prices {90, 100, 110, 150}).

## Red first

The first commit (ede7ec4c, module sha256 5227c956cea54a5da37c997d815749c007d80a563de9a0cdf58398d0150f0a5d, MaxTime 6) kept the live v1 ComputePricingOracle behaviour as the design (one shared update clock, public views without a freshness check, no venue count). OracleV2.cfg (EXPECT pass) then reported `EnoughVenues` violated in 3 states (an update from 2 venues), and with that invariant removed, `NoStaleRead` violated in 4 states (two blocks to t = 3, then an unchecked view served a price observed at t = 0 against a 2 s bound). The second commit adds the v2 guards, keeps each v1 behaviour as a named Mutation, and replaces the previous-price and previous-post variables with two ghost booleans recorded at each update (moveOk, spacedOk) so the model fits a CI run; the invariants say the same thing.

## Green

| Config | EXPECT | Result | Distinct states | Counterexample |
|---|---|---|---|---|
| OracleV2.cfg | pass | no error | 23,295 | |
| OracleV2_staleview.negative.cfg | violated NoStaleRead | violated NoStaleRead | 76 | blocks to t = 3; the public quote view serves both feeds observed at t = 0 |
| OracleV2_sharedclock.negative.cfg | violated NoStaleRead | violated NoStaleRead | 242 | blocks to t = 3; a compute update refreshes the shared clock; a SALT-only consumer is served a SALT price of age 3 |
| OracleV2_blocks.negative.cfg | violated NoStaleRead | violated NoStaleRead | 84 | two 2 s blocks pass the 2-block bound (nominal 1 s) while the price is 3 s old |
| OracleV2_posttime.negative.cfg | violated NoStaleRead | violated NoStaleRead | 249 | an update posted at t = 1 carries an observation from t = 0; age counted from the post lets a read at t = 3 through |
| OracleV2_jump.negative.cfg | violated PriceMoveBounded | violated PriceMoveBounded | 19 | 100 to 150 (5,000 bps) in one update against a 1,000 bps bound |
| OracleV2_cooldown.negative.cfg | violated UpdatesSpaced | violated UpdatesSpaced | 32 | a second post of the SALT feed at the timestamp of the one before it |
| OracleV2_thin.negative.cfg | violated EnoughVenues | violated EnoughVenues | 5 | an update from 2 venues against a minimum of 3 |
| OracleV2_stale_probe.negative.cfg | violated NeverStale | violated NeverStale | 5 | the design run reaches stale feeds |
| OracleV2_move_probe.negative.cfg | violated NeverMoved | violated NeverMoved | 7 | the design run reaches moved prices |

The two probes show the passing configuration reaches stale feeds and moved prices, so `NoStaleRead` and `PriceMoveBounded` are checked in those states. Init models the state just after the first committee update (a price observed at t = 0); the ADR's genesis state has no price, which every consumer treats as stale.

## Invariant to code map (E2-4, red first, not written yet)

| TLA+ | Invariant | E2-4 test (to write) |
|---|---|---|
| NoStaleRead, _staleview | INV-O2, INV-E8 | every price view of OracleV2 reverts with OracleStale when the feed is older than the bound; one test per consumer in the ADR register |
| NoStaleRead, _sharedclock | INV-O2 | updating the compute feed leaves a stale SALT feed stale |
| NoStaleRead, _blocks | INV-O2 | staleness follows block.timestamp: long blocks make a feed stale in fewer blocks |
| NoStaleRead, _posttime | INV-O2 | an update carrying an old observation is stale from the observation time; an observation older than the report lag is refused |
| PriceMoveBounded, _jump | INV-O3 | an update beyond the move bound reverts and leaves the price unchanged |
| UpdatesSpaced, _cooldown | INV-O3 | a second update of one feed inside the minimum interval reverts |
| EnoughVenues, _thin | INV-O1 | an update reporting fewer than oracle.min_venues venues reverts |
