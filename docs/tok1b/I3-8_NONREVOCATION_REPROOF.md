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
| `reprove(tokenId, attestor, proof)` | Permissionless. Same nullifier as the mint (same holder secret), message bound to (contract, chain, tokenId, nonce); never moves `asOf` backwards | member app (I3-4), node relay (I3-9) |
| `attestedUntil(tokenId)` | `asOf + d` (d = salt-economics `[identity] revocation_time_limit_days`, 30 days, constructor input) | registry v2 (X7), app scheduling |
| `attestationStatus(tokenId)` | None / Active / Quarantined | cards (X5), registry v2 |
| `isAttested(tokenId)` | INV-W1: the only state in which registry v2 may give weight | registry v2 (C1-1) |
| `isPayoutEligible(tokenId)`, `requirePayoutEligible(tokenId)` | attested AND `asOf` strictly after the attestor's latest revocation (INV-I5) | FeeRouter, NodeGrantPool, beta release |

Quarantine is derived, not stored: a lapsed token is Quarantined (weight 0, no fees, grants or
beta releases) until a re-proof lands. Nothing is paid or weighted by this contract.

## Why revocation reaches weight within d (INV-I7)

A root that still holds a revoked commitment was replaced no later than the revocation (the
attestor posts the zero-leaf root at revocation time). The verifier dates any proof against a
replaced root at its replacement time, so the attestation is dated <= the revocation and lapses
by revocation + d. Payouts stop at once: the revocation moves `lastRevocationAt` and a payout
needs an attestation dated strictly after it.

## TLA+ (specs/tla/tok1b/NonRevocation.tla)

TLC 1.7.1 (jar sha256 `d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5`),
2 tokens, 4 roots, 6 time units, D = 3, G = 2, host 1:

| Config | Expect | Result | States |
|---|---|---|---|
| NonRevocation.cfg | pass | pass | 29,148 |
| NonRevocation_nograce.cfg | pass | pass | 29,148 |
| NonRevocation_datenow.negative.cfg (proof dated at now) | violated INV_I7 | violated INV_I7 | 822 |
| NonRevocation_payout.negative.cfg (payout on asOf == lastRevocationAt) | violated INV_I5_Payout | violated INV_I5_Payout | 84 |
| NonRevocation_zeroleaf.negative.cfg (attestor keeps the revoked leaf) | violated INV_I7 | violated INV_I7 | 649 |

Finding: the grace window on replaced roots is NOT needed for INV-I7 (the `nograce` config
passes); dating at replacement is the safety mechanism. Grace only bounds proof freshness. The
`zeroleaf` negative is the requirement on AttestorRegistry (I2-2): a revocation must post a root
without the revoked leaf.

## Tests

`contracts/test/identity/zk/NonRevocationReproof.t.sol`, 15 tests on real proofs (fixtures
`ReproofFixtures.sol`, same generator, `reproof` mode). Mutants killed: strict payout comparison,
stale-proof check, nullifier check, lapse boundary, nonce increment (5 of 5).
