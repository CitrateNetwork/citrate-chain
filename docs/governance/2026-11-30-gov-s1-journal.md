---
created: 2026-11-30
branch: tok1b/g1-1-sbt-governor
author: Larry Klosowski
status: active
---
# GOV-S1 journal (TOK1B), 2026-11-30

## G1-1 SbtGovernor

- Order followed: TLA+ T1-5 `SbtGovernance` (TOK-ECON, TLC pass with four negatives caught) was
  read before any code; BDD 04 F5 scenarios became forge tests; the G1-4 semgrep tripwire
  (chain#512) existed before the governor and the governor was checked against it (0 findings).
- Snapshot semantics. The spec snapshots every token's weight when a proposal opens. A contract
  cannot write a weight per token at open, so each delegation edge is kept in an append-only
  history with open and close times, and the voter names its delegators. A delegator counts only
  if the edge open at the snapshot points at the voter: a revocation after the snapshot changes
  nothing for that proposal, and a delegation made after it does not count.
- Review (TOK-REV-1) caught a divergence: the first version checked liveness now, while T1-5
  counts the snapshot set and the electorate was the snapshot live count. Two PoCs showed a
  reinstated token voting past the electorate and a quarantined delegate stranding its
  delegators. Now a token counts only if live at the snapshot and still live, through
  `ISbtElectorate.liveAt` / `liveCountAt`, and snapshot delegators vote directly when their
  delegate is no longer live. T1-5 needs the same two rules (asked of TOK-ECON).
- One hop is structural: a delegating token cannot receive and a receiving token cannot delegate,
  which is the spec's `HopOk`. With that rule no cycle can exist, so no cycle search is needed.
- Values the sources leave open (timelock, voting period, execution window, quorum) are
  constructor arguments that refuse zero. Nothing in the contract picks a number for them.
- Red evidence came from mutants, not just a missing file: removing the snapshot checks failed 3
  tests; adding the caller's native balance to the weight failed the two F5 balance tests.

## Learnings

- Under `via_ir`, two `vm.warp(block.timestamp + n)` calls in one test can both read the first
  timestamp, so the second warp does not advance the clock. One test failed for that reason
  alone. Tests here read the cheatcode clock (`vm.getBlockTimestamp()`) instead.
- Slither on the Mac compiles through crytic-compile, which runs `forge build` locally. The swarm
  rule keeps forge on the build hosts; run slither on a host, or force the solc framework.
