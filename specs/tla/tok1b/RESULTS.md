---
created: 2026-11-30
branch: feat/tok1b-t1-econ-specs
author: Larry Klosowski
status: draft (TOK1B SPEC-S1; gate G2 g2-modules evidence for these five modules)
---

# TOK1B economics and governance specs: TLC results

Run: `scripts/ci/tla_tok1b.sh` on build host 1 (citrate-core-linux-build), 2026-11-30, TLC 1.7.1
(tla2tools.jar sha256 d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5),
JDK 21.0.13, 3 workers. Rerun after review TOK-REV-2 (exact tally, behavioural cap, age at snapshot, GM by action, money and governance negatives): 34 configs, every one met its EXPECT. Constants: `generated/EconConstants.tla` from
`economics/salt-economics.toml` (model unit 100,000 SALT). Every cfg met its `\* EXPECT:` line.

| Module | Config | Expect | Result | Distinct states |
|---|---|---|---|---|
| SaltSupply (T1-1) | SaltSupply.cfg | pass | pass | 85,929 |
| | SaltSupply_mint.negative.cfg | violated Conservation | caught | |
| | SaltSupply_cliff.negative.cfg | violated VestingWithinSchedule | caught | |
| Emission (T1-2) | Emission.cfg | pass | pass | 2,910 |
| | Emission_exhaust.cfg (liveness, small pool) | pass | pass | 111 |
| | Emission_early.negative.cfg (halving clock before T0) | violated NoEmissionBeforeT0 | caught | |
| | Emission_topup.negative.cfg (top-up above base) | violated TopupCapped | caught | |
| | Emission_stale.negative.cfg | violated NoTopupWhenStale | caught | |
| | Emission_betacap.negative.cfg | violated BetaPerIdentityCapped | caught | |
| | Emission_split.negative.cfg (both shares floored; pool of 233 units) | violated SplitExact | caught | |
| GrantPool (T1-3) | GrantPool.cfg | pass | pass | 2,002 |
| | GrantPool_exit.negative.cfg (granted stake to the wallet) | violated GrantedNeverCirculates | caught | |
| | GrantPool_slash.negative.cfg (slash pays out) | violated GrantedNeverCirculates | caught | |
| | GrantPool_regrant.negative.cfg | violated NoRegrantAfterSlash | caught | |
| | GrantPool_topup.negative.cfg | violated TopupWithinCap | caught | |
| | GrantPool_conservation.negative.cfg (exit drops the grant) | violated Conservation | caught | |
| FeeRouter (T1-4) | FeeRouter.cfg | pass | pass | 11,558 |
| | FeeRouter_split.negative.cfg (split leaks a grain) | violated FeeSplitExact | caught | |
| | FeeRouter_basefee.negative.cfg | violated BaseFeeDestroyed | caught | |
| | FeeRouter_stale.negative.cfg | violated NoStaleQuote | caught | |
| | FeeRouter_move.negative.cfg | violated PriceMoveBounded | caught | |
| | FeeRouter_principal.negative.cfg | violated PrincipalKept | caught | |
| SbtGovernance (T1-5) | SbtGovernance.cfg (generated floor 5) | pass | pass | 148,835 |
| | SbtGovernance_capbind.cfg (ModelFloor 1: the cap binds) | pass | pass | 137,514 |
| | SbtGovernance_balance.negative.cfg (vote adds a SALT balance) | violated TallyExact | caught | |
| | SbtGovernance_cycle.negative.cfg (no one-hop check) | violated DelegationAcyclic | caught | |
| | SbtGovernance_cap.negative.cfg (Delegate ignores the cap) | violated DelegationCapped | caught | |
| | SbtGovernance_age.negative.cfg (token under 30 days at the snapshot votes) | violated OnlyAgedVote | caught | |
| | SbtGovernance_bounds.negative.cfg | violated ParamWithinBounds | caught | |
| | SbtGovernance_timelock.negative.cfg | violated ChangeAfterTimelock | caught | |
| | SbtGovernance_step.negative.cfg | violated ChangeOneStep | caught | |
| | SbtGovernance_sunset.negative.cfg (powers after GM + 12 months; GM recorded by an action up to a backstop) | violated EmergencySunset | caught | |
| | SbtGovernance_reach.cfg (probe: a delegation is reachable below 1,000 SBTs with the floor) | violated NoDelegationEver | reached | |
| | SbtGovernance_nofloor_reach.cfg (probe: without the floor none is reachable) | pass | pass | 1,736 |

## Coverage and limits

- Invariants modelled: INV-S1, S2, S3, V1 (SaltSupply); E1..E9 (Emission); G1..G5 (GrantPool);
  F1, F3, F5, O1, O2, O3 (FeeRouter); V2, V3, V4 (with the cap floor), P1..P5 and the
  governance half of F2 (SbtGovernance). The design cfg keeps the generated floor (5), which
  cannot bind with 3 sampled SBTs; SbtGovernance_capbind.cfg substitutes a floor of 1 so the
  cap binds, and the no_cap negative fails there.
- Not yet modelled (TOK-GOV code #514/#516): the fallback when a delegate is no longer live at
  the snapshot, and a live count that changes over time. Follow-up.
- Not modelled here: INV-T2 (a property of the treasury contract and its deploy, ECON-S2) and
  INV-F4 (buy-and-burn delay and band; bounds are `[open]`). INV-L1 is ledger accounting only.
- Small-model values stand in for constants the sources do not fix yet (`[open]` in
  salt-economics.toml): governance timelock and step, oracle staleness and per-update bound, the
  per-node grant size. Bounded models (step or year bounds) check every behaviour up to the bound.
- The Emission spec recomputes the halving rule from FirstEpochEmission and FloorPerYear and
  checks it against the generated EmissionSchedule table, so table and rule cannot drift together.
