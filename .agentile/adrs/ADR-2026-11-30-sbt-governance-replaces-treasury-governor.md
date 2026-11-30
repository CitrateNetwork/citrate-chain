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
0.6.0 governance spec (`contracts/script/lib/V060GovernanceSpec.sol`, chain#461) places it in
block 0. The paper also limits the transitional privileged roles: an emergency multisig (3 of 5)
that may pause or roll back a parameter within its bounds, and a guardian (2 of 3) that may only
cancel a queued governance action, both expiring 12 months after mainnet (INV-P5).

## Decision

1. The TOK1B genesis deploys `SbtGovernor`, `GovernedParameters` and `PrivilegedSunset`
   (`contracts/src/governance/`) and does not deploy `TreasuryGovernor`. Treasury SALT sits in the
   timelocked treasury contract of ECON-S2 E2-5 (crosswalk X9), whose spending authority is the
   SbtGovernor.
2. Guardian: `SbtGovernor.cancel(id)` only, only on a Queued proposal, only while
   `PrivilegedSunset.privilegedActive()`.
3. Emergency multisig: `GovernedParameters.rollback(id)` only, which restores the value before the
   last governed change (always within bounds), only while `privilegedActive()`. It cannot set a
   new value, cannot touch the immutable constants and cannot act on the governor.
4. Expiry: `PrivilegedSunset.recordMainnet()` is called once by the activator the genesis builder
   names, at mainnet (GM), and no later than the immutable backstop `latestGm` set at genesis.
   Both roles end at min(GM, latestGm) + 12 months
   (`SaltEconomics.GOVERNANCE_PRIVILEGED_EXPIRY_MONTHS_AFTER_GM`) whatever the activator does or
   fails to do, and nothing can move that time. There is one sunset: GovernedParameters reads it
   from the governor. The guardian and the emergency multisig are never the activator, never each
   other, never zero or the CREATE2 factory (InitialAdmin.check, PBA-L2-002).
5. The G1-4 tripwire's single exclusion (`src/TreasuryGovernor.sol`) is deleted in the same PR
   that removes TreasuryGovernor from the TOK1B genesis spec. Until then the file stays for the
   r1007 tooling that still builds it.

## Open (owner)

- Pause: the paper lets the multisig pause, but no source says what is paused or for how long.
  An unbounded pause would be a standing veto. Not implemented until the owner decides.
- The backstop value `latestGm` (latest mainnet date). It is a constructor argument today; the
  owner may want it in salt-economics.toml. The TLA+ model (SPEC-S1 T1-5) should gain an action
  that records GM at any time up to the backstop, with INV-P5 still holding (TOK-ECON).
- The activator: who records GM (the owner's activation key, or a General proposal of the
  governor itself).

## Consequences

- 0.6.0 lanes must not build new consumers of TreasuryGovernor for the new genesis.
- The genesis PR must swap the governance entries in the 0.6.0 spec; that PR carries TLA
  evidence (GenesisCheck) and is merged by the owner.
