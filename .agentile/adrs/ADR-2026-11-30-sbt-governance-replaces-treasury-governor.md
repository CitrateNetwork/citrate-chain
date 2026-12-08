---
created: 2026-11-30T02:50:00Z
branch: tok1b/g1-3-emergency-sunset
author: Larry Klosowski
status: proposed
---

# ADR-2026-11-30: SBT governance replaces TreasuryGovernor at the TOK1B genesis

## Status

Proposed (TOK1B GOV-S1 G1-3). Contracts and tests only; the genesis wiring is GEN-S1 N1-1 and
N1-3 and is merged by the owner.

## Context

The white paper (v0.4, G.7) says governance is exercised by verified members, one live
membership token one vote, and that SALT holdings and stake carry no votes (INV-V2, INV-F2).
`contracts/src/TreasuryGovernor.sol` weighs votes by escrowed native SALT (`lockVotes`), and the
existing deploy path deploys it (`contracts/script/DeployAll.s.sol`, the CREATE2 `TreasuryGovernor`
entry). (Correction 2026-12-07: an earlier draft said the 0.6.0 governance spec
`contracts/script/lib/V060GovernanceSpec.sol` places it in block 0; on main that library covers
ProviderRegistry and GuardianCancellerV2, not TreasuryGovernor.) The TOK1B block-0 set is built by
the genesis builder (GEN-S1); which contracts it deploys, with roles, addresses and bytecode
proof, is an owner freeze decision. The paper also limits the transitional privileged roles: an emergency multisig (3 of 5)
that may pause or roll back a parameter within its bounds, and a guardian (2 of 3) that may only
cancel a queued governance action, both expiring 12 months after mainnet (INV-P5).

## Decision

1. The TOK1B genesis deploys `SbtGovernor`, `GovernedParameters`, `PrivilegedSunset` and
   `EmergencyPause` (`contracts/src/governance/`) and does not deploy `TreasuryGovernor`.
   Treasury SALT sits in the timelocked treasury contract of ECON-S2 E2-5 (crosswalk X9). Lead
   ruling 2026-11-30: the treasury spends ONLY when the governance timelock (SbtGovernor's
   queue, timelock and execute) executes a passed SbtGovernor proposal, and only within an
   enabled spending category; categories are set by such proposals; the guardian can cancel a
   queued spend proposal until the sunset. Neither SbtGovernor outside an executed proposal nor
   any EOA can spend.
2. Guardian: `SbtGovernor.cancel(id)` only, only on a Queued proposal, only while
   `PrivilegedSunset.privilegedActive()`.
3. Emergency multisig: `GovernedParameters.rollback(id)`, which restores the value before the
   last governed change (always within bounds), and `EmergencyPause.pause(target, d)`, both only
   while `privilegedActive()`. Pause (owner 2026-11-30 05:20Z, 06:45Z): only contracts named at
   genesis, at most 72 hours (259,200 s), expires on its own, and a contract once paused cannot be
   paused again by the multisig until a passed governance proposal calls `rearm`. The multisig
   cannot set a new parameter value, cannot touch the immutable constants and cannot act on the
   governor.
4. Expiry: `PrivilegedSunset.recordMainnet()` is called once by the activator, which is the
   SbtGovernor, so GM is recorded by a passed, timelocked governance proposal (owner 2026-11-30
   05:20Z), and no later than the immutable backstop `latestGm`: genesis-builder input
   2027-12-31T23:59:59Z (owner 05:20Z), refused at construction if not in the future or more than
   5 years ahead.
   Both roles end at min(GM, latestGm) + 12 months
   (`SaltEconomics.GOVERNANCE_PRIVILEGED_EXPIRY_MONTHS_AFTER_GM`) whatever the activator does or
   fails to do, and nothing can move that time. There is one sunset: GovernedParameters reads it
   from the governor. The guardian and the emergency multisig are never the activator, never each
   other, never zero or the CREATE2 factory (InitialAdmin.check, PBA-L2-002).
5. The G1-4 tripwire's single exclusion (`src/TreasuryGovernor.sol`) is deleted in the same PR
   that removes TreasuryGovernor from the TOK1B genesis spec. Until then the file stays for the
   r1007 tooling that still builds it.

## Owner decisions (2026-11-30 05:20Z, 06:45Z)

- Pause scope, duration and renewal: as in decision 3.
- Backstop 2027-12-31T23:59:59Z and GM by timelocked proposal: as in decision 4.
- Governance values (constructor inputs until the generated constants land): voting 7 days,
  reveal 2 days, timelock 14 days (1,209,600 s), execution window 14 days, quorum 2,000 bps of
  the snapshot electorate with a simple majority for every class; marketplace fee bounds
  [0, 1,500] bps, step 100.
- The TLA+ model (SPEC-S1 T1-5) still owes a RecordGM action at any time up to the backstop,
  with INV-P5 holding (TOK-ECON).

## Consequences

- 0.6.0 lanes must not build new consumers of TreasuryGovernor for the new genesis.
- The genesis PR must swap the governance entries in the 0.6.0 spec; that PR carries TLA
  evidence (GenesisCheck) and is merged by the owner.
