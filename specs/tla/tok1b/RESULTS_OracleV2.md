---
created: 2026-11-30
branch: tok1b/e2-6-oracle-v2-tla
author: Larry Klosowski
status: draft
---
# OracleV2 TLC results (TOK1B ECON-S2 E2-6)

TLC 1.7.1 (tla2tools.jar sha256 d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5, the pin in scripts/ci/tla_finality.sh), Java 21.0.13.1, build host 1, 2026-11-30, `-deadlock` (as in scripts/ci/tla_tok1b.sh of chain#518). The design cfg ran with `-workers 2`; every negative ran with `-workers 1`, so its state count reproduces.
Module sha256 4a7a9d2bbda1344ee1b594d7880ec6362ae165f78a8b86bc6c71c37c3e130cca (with every decided value, including the 09:59Z report lag). The module models the oracle v2 ADR (citrate-federation#745 `.agentile/adrs/ADR-2026-11-30-oracle-v2.md`) and needs no generated constants.

Values (decided; salt-economics.toml `[oracle]`, chain#577): staleness 900 s and a 500 bps per-update move bound (owner 2026-11-30 06:45Z); 5 committee seats, quorum max(ceil(5 x 6,700 / 10,000), 3) = 4 of 5, minimum 3 venues and a 60 s minimum update interval (LEAD DECISION (OWNER-DELEGATED) Q24, codex/LOG.md 07:39Z). Time is in model units of 450 s, so `StaleSecs = 2` is exactly 900 s; the 60 s interval is below one unit, so the cfgs use `MinIntervalSecs = 1` unit (450 s), a stricter spacing than the decided value (two rounds of one feed are never in the same block either way). The 1,800 s quote window is not a model parameter (a round's median is an input). The report lag is 300 s (LEAD DECISION (OWNER-DELEGATED), codex/LOG.md 09:59Z), below one unit, so the design cfg uses 0 units (a round's observation is at its posting time: stricter than 300 s); the post-time and max-observed negatives use 1 unit (450 s, still below 900 s) so their seeded bugs have an observation spread. Venue dispersion (500 bps) and the seat term (one Julian year) are not modelled: the dispersion check is an off-chain committee duty and seat expiry is a governance action. Medians {100, 120}: 120 is a 20% move, four 5% steps. `CONSTRAINT RoundBound` limits a run to 4 committee rounds; `MaxTime` 6 units.

Modelled (ADR sections): three feeds, each with its own observation time (`salt_quote`, `salt_90d`, `compute`; section 1); the five-consumer register, with the top-up on `salt_90d` (section 8); a round's median, venue count, submissions against the quorum and the oldest observation time of its quorum (sections 3 and 4); bounded steps toward the observed median and the catch-up state (section 6); staleness in seconds from the stored observation (section 5); the emergency pause; and genesis with no price (every feed starts observed 3 units before t = 0, so it is stale). The quorum constraints (quorum > 5,000 bps; minimum count >= 2 and a strict majority; at least 3 seats) and report lag < staleness are ASSUMEs. Not modelled: the venue dispersion check (an off-chain committee duty), the seat-per-SBT check, and the median's even-count rule (the median is an input). The model's first round steps from a placeholder price; the contract's first round stores the median directly.

## Red first

The first commit (ede7ec4c, module sha256 5227c956cea54a5da37c997d815749c007d80a563de9a0cdf58398d0150f0a5d) kept the live v1 ComputePricingOracle behaviour as the design: one shared update clock, public views without a freshness check, no venue count. Its OracleV2.cfg (EXPECT pass) reported `EnoughVenues` violated in 3 states and, with that invariant removed, `NoStaleRead` violated in 4 states. The later commits add the v2 guards and keep each v1 behaviour as a named Mutation.

## Green

| Config | EXPECT | Result | Distinct states | Counterexample |
|---|---|---|---|---|
| OracleV2.cfg | pass | no error | 150,188 | |
| _staleview.negative | violated NoStaleRead | as expected | 11 | the public quote view is served at genesis (no price) |
| _sharedclock.negative | violated NoStaleRead | as expected | 39 | an update of the quote window refreshes the shared clock; the top-up is served the 90-day window, still at its genesis age |
| _blocks.negative | violated NoStaleRead | as expected | 11 | long blocks pass a block-counted bound while the feed is older than 900 s |
| _posttime.negative | violated NoStaleRead | as expected | 672 | a round posted later than its observation; age counted from the post lets a stale read through |
| _maxobs.negative | violated NoStaleRead | as expected | 1,593 | a round takes its quorum's newest observation time, so the oldest data behind the median is served past 900 s |
| _thin.negative | violated EnoughVenues | as expected | 5 | a round from 2 venues |
| _jump.negative | violated PriceMoveBounded | as expected | 8 | 100 to 120 (2,000 bps) in one round |
| _cooldown.negative | violated UpdatesSpaced | as expected | 35 | two rounds of one feed at one timestamp |
| _catchup.negative | violated ServedAtMarket | as expected | 52 | a 105 step toward an observed 120 is served |
| _quorum.negative | violated QuorumMet | as expected | 5 | a round finalises with 3 of 5 submissions (quorum 4) |
| _pause.negative | violated NoReadWhilePaused | as expected | 139 | a read is served while paused |
| _served_probe.negative | violated NeverServed | as expected | 164 | the design run serves reads |
| _stale_probe.negative | violated NeverStaleAfterUpdate | as expected | 157 | an updated feed goes stale again |
| _move_probe.negative | violated NeverMoved | as expected | 8 | the design run moves prices |
| _catchup_probe.negative | violated NeverCatchingUp | as expected | 8 | the design run enters catch-up |
| _pause_probe.negative | violated NeverPaused | as expected | 4 | the design run pauses |

The probes show the passing configuration reaches served reads, stale-after-update feeds, moved prices, catch-up and a pause, so the invariants are checked in those states.

## Invariant to code map (E2-4, red first, not written yet)

| TLA+ | Invariant | E2-4 test (to write) |
|---|---|---|
| NoStaleRead, _staleview | INV-O2, INV-E8 | every price view reverts with OracleStale when its feed is older than 900 s, and at genesis; one test per consumer in the ADR register |
| NoStaleRead, _sharedclock | INV-O2 | updating one feed or window leaves a stale other one stale (quote vs 90-day, SALT vs compute) |
| NoStaleRead, _blocks | INV-O2 | staleness follows block.timestamp: long blocks make a feed stale in fewer blocks |
| NoStaleRead, _posttime, _maxobs | INV-O2 | age counts from the round's observedAt, the minimum over its quorum; an observation older than the report lag is refused |
| EnoughVenues, _thin | INV-O1 | a round reporting fewer than oracle.min_venues venues reverts |
| PriceMoveBounded, _jump | INV-O3 | a round moves the stored price by at most 500 bps |
| UpdatesSpaced, _cooldown | INV-O3 | a second round of one feed inside the minimum interval reverts |
| ServedAtMarket, _catchup | INV-O1 | while the stored price differs from the observed median every view reverts with OracleCatchingUp |
| QuorumMet, MajorityFinalised, _quorum | INV-O1 | a round with fewer submissions than max(ceil(seats x quorum_bps), min_quorum_count) does not finalise |
| NoReadWhilePaused, _pause | INV-P5 | a paused oracle reverts every price view |
