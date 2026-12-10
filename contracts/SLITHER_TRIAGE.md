---
created: 2026-05-18T17:30:00Z
branch: main
author: PSL-11 triage pass
status: active
purpose: Catalogue of the 11 HIGH-severity Slither findings on the citrate-chain Solidity contracts as of 2026-05-18, with first-pass triage and disposition recommendations. NOT an audit report — this is the work product an internal author hands to an external audit firm. Findings must be confirmed and either fixed or explicitly accepted (with rationale) before the citrate-chain Tier 1 audit signs off.
---

# Slither High-Severity Findings — Triage

**Run**: `slither . --solc-remaps @openzeppelin/=lib/openzeppelin-contracts/`
**Solc**: 0.8.26
**Contracts analyzed**: 132
**Total findings**: 661 (438 Informational, 126 Low, 50 Medium, 36 Optimization, 11 **High**)

This document covers only the **11 High** findings. Medium / Low / Informational findings are tracked separately under PSL-11-followup tasks and don't block the Tier-1 audit gate.

## Disposition codes

- 🔴 **FIX-REQUIRED** — real defect, must fix before audit sign-off
- 🟡 **REVIEW-WITH-AUDITOR** — likely false-positive or design-accepted, but Tier-1 auditor must confirm
- 🟢 **FALSE-POSITIVE** — Slither's heuristic doesn't apply here, with rationale

## Findings

### 1. `arbitrary-send-eth` — ComputeMarketplace._distributeJobPayment

- **File**: `src/ComputeMarketplace.sol#1124-1154`
- **Risk**: contract sends ETH to a user-controlled address (`burner`) via low-level `.call{value:}`.
- **Disposition**: 🔴 **FIX-REQUIRED** unless `burner` is validated/whitelisted upstream.
- **Action**: read `_distributeJobPayment` and confirm whether `burner` is one of the bid winners (acceptable) or a free-form `address` argument (not acceptable). If the former, add a comment + a Slither suppression marker (`// slither-disable-next-line arbitrary-send-eth`) with rationale. If the latter, validate the address against an allow-list of registered job participants before calling.

### 2. `weak-prng` — ComputePool.coordinatorFor

- **File**: `src/ComputePool.sol#594-629`, specifically line 614: `target = seed % totalGpus`
- **Risk**: validator-influencable selection of coordinator. If miners can influence `seed`, they can self-select.
- **Disposition**: 🟡 **REVIEW-WITH-AUDITOR**.
- **Action**: Confirm where `seed` originates. If derived from `block.hash`, `block.timestamp`, or any single-validator-controllable source, replace with commit-reveal OR a VRF (e.g., the chain's own ECVRF-P256-SHA256 proposer-election machinery exposed via a precompile). If `seed` is already a commit-reveal or VRF output, document the source and add Slither suppression with rationale.

### 3. `encode-packed-collision` — ComputeVerifier._callZKVerifyPrecompile

- **File**: `src/ComputeVerifier.sol#561-579`
- **Code**: `input = abi.encodePacked(uint256(proof.length), proof, …)`
- **Risk**: when `abi.encodePacked` is called with multiple dynamic-length arguments, two different inputs can produce the same packed bytes (hash collision). If the resulting hash is used as a commitment or signature pre-image, an attacker can forge.
- **Disposition**: 🔴 **FIX-REQUIRED**.
- **Action**: Replace `abi.encodePacked` with `abi.encode` (which always prepends each dynamic argument with its length, eliminating ambiguity). If the precompile expects a specific packed layout (likely, since this is a precompile call, not a hashable commitment), confirm the layout is unambiguous by construction and add a comment + Slither suppression. Likely safe-as-written; needs eyes-on-code.

### 4. `incorrect-exp` — OpenZeppelin Math.mulDiv

- **File**: `lib/openzeppelin-contracts/contracts/utils/math/Math.sol#144-223`
- **Code**: `inverse = (3 * denominator) ^ 2;`
- **Disposition**: 🟢 **FALSE-POSITIVE**.
- **Action**: This is in upstream OpenZeppelin and is a deliberate XOR in their Newton's method for modular inverse — NOT exponentiation. The mulDiv implementation is a well-reviewed reference. No action; this finding is a Slither heuristic limitation.

### 5. `reentrancy-eth` — DisputeResolution.timeoutDispute

- **File**: `src/DisputeResolution.sol#264-279`
- **Risk**: `_payWinner(disputeId)` makes an external `.call{value:}` and state changes happen after.
- **Disposition**: 🔴 **FIX-REQUIRED** unless the function has a `nonReentrant` guard.
- **Action**: Verify whether the function has OpenZeppelin's `nonReentrant` modifier. If yes, document + suppress. If no, either add the modifier OR refactor to CEI pattern (state changes BEFORE external call).

### 6. `reentrancy-eth` — ComputePoolTraining.finalizeTrainingJob

- **File**: `src/ComputePoolTraining.sol#455-513`
- **Risk**: `worker.call{value: amount}()` then state changes.
- **Disposition**: 🔴 **FIX-REQUIRED**. Same pattern as #5.
- **Action**: same as #5 — verify `nonReentrant` or refactor.

### 7. `reentrancy-eth` — DisputeResolution.resolve

- **File**: `src/DisputeResolution.sol#245-260`
- **Disposition**: 🔴 **FIX-REQUIRED**. Same family as #5/#6.

### 8. `reentrancy-eth` — ComputePoolPipeline.terminateJob

- **File**: `src/ComputePoolPipeline.sol#327-347`
- **Code**: `(ok,) = owner.call{value: uint256(stake) + uint256(earned)}()`
- **Disposition**: 🔴 **FIX-REQUIRED**. Same family.

### 9. `reentrancy-eth` — ComputePoolTraining.abortRecruiting

- **File**: `src/ComputePoolTraining.sol#659-694`
- **Disposition**: 🔴 **FIX-REQUIRED**. Same family.

### 10. `reentrancy-eth` — AIInferenceRouterPortable.fulfillInference

- **File**: `src/edu/ai-gateway/AIInferenceRouterPortable.sol#108-135`
- **Code**: `(sent,) = signer.call{value: req.max…}()`
- **Disposition**: 🔴 **FIX-REQUIRED**. Same family.

### 11. `uninitialized-state` — ComputeMarketplace.jobBids

- **File**: `src/ComputeMarketplace.sol#168`
- **Risk**: state variable `jobBids` is declared but never initialized; used in `bidOnJob` and other functions.
- **Disposition**: 🟢 **FALSE-POSITIVE** (likely).
- **Action**: In Solidity, mappings default to zero values at declaration time and are populated via direct assignment (`jobBids[id] = ...`). Slither flags the explicit non-initialization, but for mappings this is the standard pattern. Verify `jobBids` is a `mapping`. If yes: false positive, add suppression. If it's a struct or array, then a real initializer is needed.

## Action items

| # | Action | Owner | Effort |
|---|---|---|---|
| 1 | Read `_distributeJobPayment` and validate `burner` source | Solidity engineer | 30 min |
| 2 | Determine `seed` source in `coordinatorFor` | Solidity engineer + chain-consensus owner | 1 h |
| 3 | Audit `encode-packed` use in `_callZKVerifyPrecompile`, switch to `encode` if hashable | Solidity engineer | 30 min |
| 5–10 | Confirm `nonReentrant` modifier on each function; add if missing OR refactor to CEI | Solidity engineer | 2–3 h |
| 11 | Verify `jobBids` is a mapping | Solidity engineer | 5 min |

Total estimated effort to resolve the 11 highs: **~6–8 hours of focused Solidity work** + ~2 hours of test coverage.

## Why this lives here

The actual fixes are out-of-scope for the post-split punch-list (PSL-11). They require Solidity domain expertise, careful test coverage (each fix needs its own forge test), and explicit auditor sign-off. This document does the **triage**: it tells the auditor where to look and what to expect.

When this work begins:
1. Fork a `psl-11-slither-fixes` branch.
2. Walk down the table above, resolving findings one at a time with a commit per finding.
3. Update this file as each finding is resolved (status: 🔴 → ✅ with commit SHA + reasoning).
4. When all 11 are closed, remove `continue-on-error: true` from `.github/workflows/solidity-ci.yml`'s `slither` job.
5. Re-run Slither in CI and verify it exits 0 (no remaining High findings).

## Medium findings (50) — followup

The 50 Medium findings are NOT enumerated here. They're a separate Sprint-1.5 punch list. Most are likely informational on inspection (e.g., `divide-before-multiply` is often algorithm-intentional, `unused-return` is often safe-by-design). Same triage pattern: catalogue + disposition + suppress-or-fix.

## TOK1B I3-1 / I3-8: vendored Semaphore verifier and the membership modules (2026-11-30)

**Run**: slither 0.11.3, `slither . --foundry-compile-all --filter-paths "lib/|test/" --exclude-informational --exclude-optimization`, on an isolated Foundry project holding only `src/identity/zk/**` (chain#525 + chain#529) with this repo's `[profile.default]` compiler settings (solc 0.8.36, via-IR, optimizer 200, cancun). Host 1. Result: 3 High, 0 Medium, 2 Low. No other snarkjs-generated verifier exists in this repo, so all five are new.

### T1-T3. `incorrect-return` (High, 3) in `SemaphoreVerifier.verifyProof` (vendored, byte-identical to semaphore-protocol v4.14.5)

- **File**: `src/identity/zk/vendor/semaphore-4.14.5/base/SemaphoreVerifier.sol#37-187` (Yul helpers `checkField` #47-52, `g1_mulAccC` #55-84, `checkPairing` #86-164).
- **What Slither sees**: Yul helper functions that end the whole call with `return(0, 0x20)` instead of returning to the caller.
- **Disposition**: 🟡 **REVIEW-WITH-AUDITOR** (believed false positive). This is the snarkjs Groth16 template's reject path: each helper writes 0 to memory word 0 and halts with `return(0, 0x20)`, which is a well-formed ABI-encoded `false` for `verifyProof(...) returns (bool)`. A non-canonical public input (`checkField`) or a failed ecMul/ecAdd/ecPairing precompile call therefore makes the external call return `false`, which `CitrateMembershipVerifier.verify` turns into `InvalidProof`. Evidence: `test_nonCanonicalNullifierFails` (checkField path), `test_zeroAndInfinityPointsFail` and `testFuzz_mutatedPointFails` (precompile/pairing path) all observe `false`. No inline suppression: the file must stay byte-identical to upstream (`SHA256SUMS`). The circuit and verifier audit item in AUD-S2 (see docs/tok1b/I3-1_MEMBERSHIP_CIRCUIT.md section 2) covers it.

### T4-T5. `timestamp` (Low, 2)

- `CitrateMembershipVerifier.verify` (`block.timestamp - supersededAt >= rootGrace`) and `NonRevocationReproof.attestationStatus` (`block.timestamp < attestedUntil`): 🟢 **FALSE-POSITIVE / design**. The mechanism is time-based by specification (grace window of 1 hour, d = 30 days); producer timestamp skew of seconds is negligible at those scales. Modelled in `specs/tla/tok1b/NonRevocation.tla`.

## TOK1B identity contracts (MemberSBT v2, chain#530): Medium triage (TOK-A2C A2-3, 2026-11-30)

TOK1B class-C bar: no new High or Medium. TOK-A2C's Slither 0.11.3 run (solc 0.8.36) at ab822637 reported four new Medium results in `src/identity/MemberSBTv2.sol`.

| Id | Detector | Location | Disposition | Rationale |
|---|---|---|---|---|
| TOK1B-I3-3-EQ | incorrect-equality | `_record` (assert on push results) | FIXED | The assert was removed. |
| TOK1B-I3-3-UR | unused-return (x5) | `_record` (2), `_onAttested` (1), `_enterLive` and `_leaveLive` (`_liveByAttestorHistory`, 1 each): `Checkpoints.Trace208.push` | FALSE-POSITIVE (accepted) | `push` returns (previous value, new value). The new value is the argument just written and the previous one is not needed; OZ Votes ignores them the same way. The write happens whatever the return value. |
| TOK1B-I3-3-NRR-EQ | incorrect-equality | `NonRevocationReproof.attestationStatus` (`_attestations[tokenId].identity == bytes32(0)`) | FALSE-POSITIVE (accepted; REVIEWER-GEN2 review 6271999522 on chain#648) | The equality is the unset sentinel of a stored attestation (no identity recorded means status None), not a balance or a time an attacker can steer to an exact value; the time test in the same function is a strict `<` against `attestedUntil`. Baselined by chain#648. |
| TOK1B-I3-3-RE | reentrancy-no-eth | `mint` (state written after `registry.consumeMint`) | FIXED | `registry.consumeMint` is now the last statement (checks, effects, interactions). `verify` is a view (staticcall). The callees are immutable: the verifier and the registry. |

TOK-ID2 base-vs-head re-run (lead SLITHER EVIDENCE rule): Slither 0.11.3, solc 0.8.36, host 2 venv, closure of the changed contracts, base #521 @05a23904 vs head #530 @4e1a25a6. New High: 2 `incorrect-return` in the vendored `SemaphoreVerifier` (covered by T1-T3 above). New Medium: only `unused-return` on `Checkpoints.push` (TOK1B-I3-3-UR). No other new High or Medium.

## TOK1B ECON-S2 E2-1/E2-2/E2-3/E2-5: grant pool, fee router, staking, treasury (2026-11-30)

**Run**: slither 0.11.3, `slither . --exclude-informational --exclude-optimization`, on an isolated Foundry project holding only `src/econ/**` and the four `src/lib` files they import, with this repo's `[profile.default]` compiler settings (solc 0.8.36, via-IR, optimizer 200, cancun). Build host 2. (`slither .` on the whole repo stops with an SSA AssertionError elsewhere.) Result: 0 High, 3 Medium, Low `timestamp` only. The four `unused-return` Mediums the internal audit saw (`InitialAdmin.check`) are fixed by assigning the result; three `incorrect-equality` Mediums on zero checks were rewritten as `> 0`.

### E1-E3. `divide-before-multiply` (Medium, 3) in `StakingTiers.notifyReward` and `StakingTiers._update`

- **What Slither sees**: `rateScaled = total / rewardPeriodSeconds` then `rateScaled * rewardPeriodSeconds`; `inc = streamed / totalWeight` then `inc * totalWeight`.
- **Disposition**: 🟢 **FALSE-POSITIVE / design**. Each multiply recomputes what the floored division actually distributes, so the remainder (`total - rateScaled * period`, `streamed - inc * totalWeight`) is carried into the next stream instead of being lost or overpaid. Evidence: `testFuzz_neverPaysMoreThanReceived` and `testFuzz_principalNeverReduced` (5,000 runs) and the solvency asserts in `test/econ/StakingTiers.t.sol`.

### Low `timestamp`

- NodeGrantPool (evidence window, unbonding), Treasury (delay, yearly caps), StakingTiers (locks, streaming): 🟢 **design**. The locks are timestamp-only by owner decision (2026-11-30 06:45Z; BlockDAG heights are not a clock); producer skew of seconds is negligible against windows of a day or more.

## CI gate (2026-11-30, TOK1B-SLB)

Steps 4 and 5 above referred to the dispatch-only `slither` job in solidity-ci.yml, which is retired. Slither now runs in `.github/workflows/slither-baseline.yml` on every PR that touches contracts (Slither 0.11.6, crytic-compile 0.4.2, the same `slither . --solc-remaps @openzeppelin/=lib/openzeppelin-contracts/` invocation). It fails only on a High/Medium finding that is not in `security/slither-baseline.json` (the High/Medium set of main, generated by `scripts/ci/slither_baseline.py write`).

- Resolving a finding above removes its baseline entry; removals need no note.
- Adding a baseline entry needs a reviewer note in the PR body under `## Slither baseline additions` that links the reviewer's comment, and it lands in a baseline-only PR: never together with a contracts/src, contracts/lib, remappings, foundry.toml or .gitmodules change.
- Entries outside `lib/` (21 High, 104 Medium at generation) are accepted ONLY as pre-existing findings of main, pending the internal audit (AUD-S2); each High is triaged in the A1-4 remediation register (chain#522) before the TOK1B genesis freeze.
- Entries for vendored code under `lib/` carry the file's sha256 and match only byte-identical audited code (owner rule 2026-11-30); the internal audit re-checks each.

## TOK1B ECON-S2 E2-1/E2-2/E2-3/E2-5: grant pool, fee router, staking, treasury (2026-11-30)

**Run**: slither 0.11.3, `slither . --exclude-informational --exclude-optimization`, on an isolated Foundry project holding only `src/econ/**` and the four `src/lib` files they import, with this repo's `[profile.default]` compiler settings (solc 0.8.36, via-IR, optimizer 200, cancun). Build host 2. (`slither .` on the whole repo stops with an SSA AssertionError elsewhere.) Result: 0 High, 3 Medium, Low `timestamp` only. The four `unused-return` Mediums the internal audit saw (`InitialAdmin.check`) are fixed by assigning the result; three `incorrect-equality` Mediums on zero checks were rewritten as `> 0`.

### E1-E3. `divide-before-multiply` (Medium, 3) in `StakingTiers.notifyReward` and `StakingTiers._update`

- **What Slither sees**: `rateScaled = total / rewardPeriodSeconds` then `rateScaled * rewardPeriodSeconds`; `inc = streamed / totalWeight` then `inc * totalWeight`.
- **Disposition**: 🟢 **FALSE-POSITIVE / design**. Each multiply recomputes what the floored division actually distributes, so the remainder (`total - rateScaled * period`, `streamed - inc * totalWeight`) is carried into the next stream instead of being lost or overpaid. Evidence: `testFuzz_neverPaysMoreThanReceived` and `testFuzz_principalNeverReduced` (5,000 runs) and the solvency asserts in `test/econ/StakingTiers.t.sol`.

### Low `timestamp`

- NodeGrantPool (evidence window, unbonding), Treasury (delay, yearly caps), StakingTiers (locks, streaming): 🟢 **design**. The locks are timestamp-only by owner decision (2026-11-30 06:45Z; BlockDAG heights are not a clock); producer skew of seconds is negligible against windows of a day or more.
## TOK1B identity contracts (AttestorRegistry, chain#521): Medium triage (2026-11-30)
TOK-ID2 base-vs-head run (lead SLITHER EVIDENCE rule): Slither 0.11.3, solc 0.8.36, host 2 venv, base origin/main vs the #521 head, closure of the changed contracts.
| Id | Detector | Location | Disposition | Rationale |
|---|---|---|---|---|
| TOK1B-I2-2-UR | unused-return (x2) | `_addAttestor` and `setGovCapBps`: `_govCapHistory[attestor].push` (OZ `Checkpoints.Trace208.push`) | FALSE-POSITIVE (accepted) | `push` returns (previous value, new value). The new value is the cap just written and the previous one is not needed; the write happens whatever the return value. OZ Votes ignores them the same way. |
