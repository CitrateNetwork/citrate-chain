---
created: 2026-11-30
branch: feat/v60-l8-sec601c-fl-replay-v2
author: Larry Klosowski
status: active (amends FL_ROUND_V1; lead decision 2026-11-30, owner-delegated, SEC6-01)
---

# Federated LoRA round, v2: per-member update clipping

FL_ROUND_V2 is [FL_ROUND_V1](FL_ROUND_V1.md) with one change to the round config: a per-member
L2 clip bound. Everything else (the tree, the `0x0110` input and output, the record, the
challenge window, settlement) is unchanged. Source: the SEC-6 privacy review of the FL data path
(SEC6-01, private citrate-security record), decided by the lead on 2026-11-30: 0.6.0 ships
update clipping now; differential-privacy noise and secure aggregation are later work.

## 1. The config

`RoundConfig` gains `clip_l2` (u64, positive): the largest L2 norm a participant's delta may
have on the Q16 grid, after the `2^value_scale_log2` scaling, in the same units as the delta's
values. The hash moves to the `/2` domain and appends the bound:

```
config_hash = keccak("citrate-fl-round-config/2" ‖ u64 chain_id ‖ ledger ‖ cluster_id
  ‖ base_model_sha256 ‖ start_adapter_sha256 ‖ u16 min_participants ‖ u32 chunk_dim
  ‖ u8 value_scale_log2 ‖ i64 threshold_pos ‖ i64 threshold_neg ‖ u8 confidence ‖ u8 weight
  ‖ u64 max_values ‖ u32 roster_len ‖ roster ‖ u64 clip_l2)
```

`round_id` is unchanged. A config without `clip_l2` is v1. The worker and the coordinator
(citrate-compute-pool) refuse a v1 config: no v1 round ran, and the network rerolls with 0.6.0,
so the TOK1B chain only ever sees v2 rounds. The replay still verifies a v1 bundle (the devnet
fixture) byte-identically, for history.

## 2. Clipping

The norm check is exact integer arithmetic: a delta `v` is inside the bound when
`Σ v_i² ≤ clip_l2²` (u128, saturating). A device clips before it commits to its delta root:
when `v` is outside the bound, every value becomes `v_i · clip_l2 / ⌈‖v‖⌉`, truncated toward
zero (`⌈‖v‖⌉` is the integer square root of `Σ v_i²`, rounded up), which keeps the direction and
lands at or below the bound. The coordinator excludes, at collection, any delta outside the bound
("the delta is above the round's clip bound"), so it never reaches the precompile. The replay
reports such a participant as a mismatch.

## 3. Where the aggregate is computed

Unchanged from v1 section 5, with one rule added: the coordinator's `--rpc` is its OWN Citrate
node on loopback, and it checks that the node is on the round's chain and has the round's ledger
before sending any row. Members' rows are never sent to an operator-named or third-party RPC. A
challenge runs the same `0x0110` precompile, so the result replays byte-identically.

## 4. Choosing the bound

The bound is a round parameter in the operator's round file, recorded with the round's other
approved values (citrate-compute-pool `deploy/coordinator/PUBLIC_ROUND_1_DRAFT.md`). It should
sit above an honest member's typical update norm for that round's data and rank, so clipping
only bites on an outlier, and below the norm at which one member could steer the federated mean
on its own.
