---
created: 2026-11-30
branch: tok1b/i3-8-reproof
author: Larry Klosowski
status: proposed
planset: tok1b-mainnet
work-package: TOK1B-I3-8
invariants: INV-W1, INV-I5, INV-I7
---

# I3-8: non-revocation re-proof every 30 days, weight 0 on lapse, quarantine (contract side)

## Design

`contracts/src/identity/zk/NonRevocationReproof.sol` is an abstract contract that MemberSBT v2
(I3-3, TOK-ID2) inherits. Per token it keeps the mint nullifier, the attestor, `asOf` (the time
membership was last proven, as returned by `CitrateMembershipVerifier.verify`) and a re-proof
nonce. MemberSBT v2 calls `_bindAttestation` at mint and implements `_isTokenLive`.

| Call / view | Meaning | Consumer |
|---|---|---|
| `reprove(tokenId, proof)` | Permissionless. Pinned to the BOUND attestor; same nullifier as the mint (same holder secret), message bound to (contract, chain, tokenId, nonce); never moves `asOf` backwards | member app (I3-4), node relay (I3-9) |
| `migrateAttestor(tokenId, newAttestor, proof)` | Moves the token to another attestor that holds the same commitment; refused unless `asOf` is strictly after the bound attestor's latest revocation (re-prove with the bound attestor first) | member app |
| `attestedUntil(tokenId)` | `asOf + d` (d = salt-economics `[identity] revocation_time_limit_days`, 30 days, constructor input) | registry v2 (X7), app scheduling |
| `attestationStatus(tokenId)` | None / Active / Quarantined | cards (X5), registry v2 |
| `isAttested(tokenId)` | INV-W1: the only state in which registry v2 may give weight | registry v2 (C1-1) |
| `isPayoutEligible(tokenId)`, `requirePayoutEligible(tokenId)` | attested AND `asOf` strictly after the attestor's latest revocation (INV-I5) | FeeRouter, NodeGrantPool, beta release |

Quarantine is derived, not stored: a lapsed token is Quarantined (weight 0, no fees, grants or
beta releases) until a re-proof lands. Nothing is paid or weighted by this contract.

## Several attestors (review of chain#529, P1)

The nullifier is Poseidon(scope, secret) with one chain-wide scope, so it does not depend on the
attestor. If `reprove` took any attestor, a member revoked by its bound attestor could re-prove
against another attestor that still holds the same commitment and never revokes it, and regain
weight and payouts. So re-proofs are pinned to the bound attestor, and moving is the separate
`migrateAttestor`, which requires the latest attestation to postdate the bound attestor's latest
revocation. A member revoked by its bound attestor has every later attestation from it dated at
or before the revocation, so it can never move. Residual, stated plainly: a member may move to
another attestor BEFORE the first one revokes it; that is the same choice a member has at mint,
so every attestor holding a commitment must screen and revoke on its own (X-2 re-screening). If
an attestor is removed by governance and then keeps revoking, its members who did not migrate
before can no longer migrate; members of an attestor being removed should migrate first.

## Why revocation reaches weight within d (INV-I7)

A root that still holds a revoked commitment was replaced no later than the revocation (the
attestor posts the zero-leaf root at revocation time). The verifier dates any proof against a
replaced root at its replacement time, so the attestation is dated <= the revocation and lapses
by revocation + d. Payouts stop at once: the revocation moves `lastRevocationAt` and a payout
needs an attestation dated strictly after it.

## TLA+ (specs/tla/tok1b/NonRevocation.tla)

TLC 1.7.1 (jar sha256 `d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5`),
2 tokens, 2 attestors holding the same credentials, 3 roots each, 5 time units, D = 3, G = 2,
host 1:

| Config | Expect | Result | States |
|---|---|---|---|
| NonRevocation.cfg | pass | pass | 1,609,076 |
| NonRevocation_nograce.cfg | pass | pass | 1,638,304 |
| NonRevocation_switch.negative.cfg (re-proof not pinned to the bound attestor; review P1) | violated INV_I7 | violated INV_I7 | 5,883 |
| NonRevocation_migrate.negative.cfg (migration without the revocation check) | violated INV_I7 | violated INV_I7 | 5,527 |
| NonRevocation_datenow.negative.cfg (proof dated at now) | violated INV_I7 | violated INV_I7 | 6,024 |
| NonRevocation_payout.negative.cfg (payout on asOf == lastRevocationAt) | violated INV_I5_Payout | violated INV_I5_Payout | 51 |
| NonRevocation_zeroleaf.negative.cfg (attestor keeps the revoked leaf) | violated INV_I7 | violated INV_I7 | 5,839 |

Finding: the grace window on replaced roots is NOT needed for INV-I7 (the `nograce` config
passes); dating at replacement is the safety mechanism. Grace only bounds proof freshness. The
`zeroleaf` negative is the requirement on AttestorRegistry (I2-2): a revocation must post a root
without the revoked leaf.

## Re-proof load (for I3-9 node duty sizing, review P3)

Weight: one re-proof per member per d (30 days). Payouts: after each revocation by an attestor,
every one of its members needs one fresh re-proof before its next payout claim (H.4); so the
payout-driven rate is at most one re-proof per member per (revocation, claim) pair, about
240,000 gas of verification each.

## Tests

`contracts/test/identity/zk/NonRevocationReproof.t.sol`, 19 tests on real proofs (fixtures
`ReproofFixtures.sol`, generated by `fixtures/gen-reproof-fixtures.mjs`), including the reviewer's PoC
(`test_poc_revokedMemberCannotSwitchAttestor`) and migration while unrevoked, after another
member's revocation (re-prove first) and to the same attestor. Mutants killed: strict payout
comparison, stale-proof check, nullifier check, lapse boundary, nonce increment, migration
revocation check (6 of 6).
