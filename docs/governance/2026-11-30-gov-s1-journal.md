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

## G1-5 delegation limits and sealed ballots

- The 0.1% cap read literally gave no delegation below 1,000 live tokens. Flagged to the owner,
  who decided (2026-11-30, paper G.7 in citrate-compliance#13): cap = max(5, floor(0.1% x live
  tokens)), the floor a named constant in salt-economics.toml.
- A lapsed delegation stops counting at its expiry time with no transaction; the target's
  delegator count is corrected by a permissionless `prune` or on the delegator's next
  delegation. The stale count only ever over-states, so it can block a delegation but never let
  one past the cap.
- Four mutants (no cap, no expiry, no age, open ballots on sealed classes) each fail a test.
- `vm.prank` is consumed by the first external call, including one inside an argument
  expression (`commitVote(id, k, gov.ballotHash(...))`); compute the argument first.

## G1-2 bounded parameters

- A parameter write must come from a sealed ballot, but the governor can execute any call. The
  governor now exposes `isExecuting(class)` during execution and `GovernedParameters.set` checks
  it, so a General proposal (open ballot) cannot reach a parameter. Same pattern fits the
  attestor registry (Attestor class).
- Only the marketplace fee bound is fixed by the sources (start 10%, max 15%); the contract
  enforces those two values from SaltEconomics and takes every other bound and step from the
  genesis builder.

## G1-3 emergency roles and their sunset

- The emergency multisig got the narrowest power that matches "roll back a parameter within
  its bounds": restore the value before the last governed change. It cannot pick a value.
- "Pause" stayed out: no source says what is paused or for how long, and an unbounded pause is
  a standing veto. Owner question in the ADR.
- A first version of the "just before expiry" test failed because the queued proposal had
  already passed its 7-day execution window a year later; the guardian can only cancel what is
  still Queued. The test now queues just before the expiry.
