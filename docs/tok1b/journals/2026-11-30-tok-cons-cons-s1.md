---
created: 2026-11-30T05:00:00Z
branch: feat/tok1b-c1-3-key-binding
author: Larry Klosowski
status: active (TOK1B CONS-S1 session journal, C1-1..C1-3)
---

# CONS-S1 session journal: weight per token, and where weight may not go

## What was built
- C1-1 (chain#524): WeightMath, the integer steps of IdentityWeight.tla in Q16.16, and
  ValidatorRegistryV2: institutions under an opaque beneficial-owner id, one staff binding per
  token, nodes keyed by a per-node key, paged snapshots and a reference `computeWeights`.
- C1-2 (chain#534): the Rust port in core/economics, proven byte-identical by one digest that
  Solidity, Rust and a Python reference all reach over 2,048 seeded cases, plus a trace walk of
  the TLA+ actions that checks every invariant after each step.
- C1-3 chain half (this PR): one live key set per token on one own node; every key binds once.

## What I got wrong, and what caught it
The first X7 post said a staff token's consensus weight is its individual weight plus a share of
its owner's institution weight. It read as a neat way to give institution weight a key without a
new key type. TOK-REV-1's PoC showed one person reaching 4 on one key, against planset 02 s3.2,
BDD F3 and INV-W5. The spec never attributes `OwnerWeight` to a token, and the code should not
have either. The fix was small (stop adding); the lesson is about interfaces: posting X7 before
coding was right, but I should have checked each sentence of it against the spec's variables, not
only against the formulas. An aggregation the spec does not name is a design decision, and it goes
to the lead as a question rather than into the interface as a fact.

## Smaller lessons
- A spec comment is not a spec: "fleet(N) > N for 101..199" was off by ten; a test that pins the
  exact set (88 counts, 101..189 except 180) caught it the first time it ran.
- Three implementations agreeing on one digest is cheap and strong evidence for "byte-identical";
  it needs no fixture files and no build-setting change.
- forge under via-IR caches `block.timestamp` across `vm.warp` in the test contract; read time
  with `vm.getBlockTimestamp()`.

## Open
- Who casts institution weight (C1-3 decision with the TOK1B lead).
- n_inst counting shells (TOK-REV-2 / reviewer-H P2): spec question.
- The fleet formula above N for 101..189 and the cap base W_ind: owner rulings on chain#513.
- registry_sync wiring into the node (one-hour epoch, weighted selector) and the Rule 6 benchmark
  belong with the node PR that changes behaviour.
