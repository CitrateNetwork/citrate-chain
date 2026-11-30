---
created: 2026-11-30
branch: feat/tok1b-c2-3-bls-aggregation
author: Larry Klosowski
status: draft (design + plan; the aggregation primitives are in core/consensus/src/bls.rs)
---
# TOK1B C2-3: committee-level BLS aggregation tree at 51,000 signers (design note and plan)

Owner 2026-11-30 06:45Z (Q6 = a): 12 s checkpoint steps, private VRF self-selection, committee
size 51,000 (expected weight units), quorum 0.673 n, ALL validators vote while the validator set
is smaller than the committee, and a committee-level aggregation tree is required. This note
sizes the problem with the costs measured for `bls.rs` and proposes the tree. Figures marked
MEASURED come from `bls::tests::q6_cost` on build host 2 (one thread, release, host load
10-30), with blst built `portable` (X11, LQ 06:19Z); portable and non-portable builds measured
within noise of each other (single verify 1.02 vs 1.04 ms; certificate at 10,000: 8.0 vs 7.4 ms),
consistent with blst's run-time ADX dispatch. Everything else is an estimate from those figures.

## 1. Measured primitives (blst 0.3.16, min-pk, IETF PoP ciphersuite)

| Operation | Cost | Source |
|---|---|---|
| Verify one vote signature | 1.04 ms | MEASURED |
| Decompress + subgroup-check one signature (aggregation input) | about 87 us | MEASURED (0.87 s for 10,000) |
| Aggregate public keys | about 0.52 us per key (5.2 ms for 10,000; 7.7 ms for 15,000) | MEASURED |
| Verify one aggregate (key aggregation + 2 pairings) | 6.2 ms at 10,000; 8.9 ms at 15,000 | MEASURED |
| Extrapolated aggregate verify at 51,000 | about 27 ms key aggregation + about 1 ms pairings = about 28 ms | estimate (linear in keys) |

## 2. Why the flat design does not fit 12 s

| At n = 51,000 per step | Value |
|---|---|
| Votes received if every vote is gossiped (about 110 B each: index, 96 B signature, header) | 5.6 MB per step, 470 KB/s; with gossip duplication of about 4x, about 1.9 MB/s (15 Mbit/s) per node |
| CPU to verify every vote individually | 51,000 x 1.04 ms = 53 s per 12 s step: 4.4 cores busy all the time |

Both exceed what a home node can give. Batch verification of individual votes does not remove the
per-vote decompression and subgroup check (about 4.4 s per step on one core). So votes must be
aggregated close to where they are produced and most nodes must only see aggregates.

## 3. Proposed tree: two levels, groups drawn from the VRF

- Groups: G = 226 groups (about sqrt(51,000)), about 226 expected signers each. A member's group is
  `H(beacon_s || tokenId) mod G`, so every node computes it and it cannot be chosen.
- Aggregators: in each group, members whose selection VRF output also falls below an aggregator
  threshold (expected k = 4 per group) act as aggregators for that step. Several aggregators per
  group give redundancy; any one honest aggregator is enough.
- Level 1: each committee member sends its signed vote (over the canonical v2 vote message) to its
  group's gossip topic. Aggregators collect, aggregate optimistically (aggregate everything, verify
  once, bisect only on failure) and publish a partial: 96 B signature + 29 B group bitfield +
  header, about 140 B.
- Level 2: every node subscribes to the global partials topic, keeps the best (heaviest valid)
  partial per group, merges them into one aggregate and checks it once. The certificate is the
  96 B aggregate plus the bitfield over the full committee order, verified by
  `bls::verify_certificate` against the weighted committee and compared with the 0.673 n quorum.

| Cost per step at 51,000 (estimates) | Member | Aggregator | Every node |
|---|---|---|---|
| Inbound bandwidth | its group topic: about 25 KB (226 x 110 B), about 2 KB/s | same | partials: 226 groups x 4 x 140 B = 127 KB, about 11 KB/s (about 42 KB/s with 4x gossip duplication) |
| CPU | sign 1 vote | 226 x 87 us = 20 ms parse + about 2.5 ms one aggregate verify | merge + about 28 ms final verify; on a failed merge, about 226 x 1.2 ms = 0.27 s to verify partials one by one |
| Share of the 12 s budget | negligible | under 0.2% | under 0.3% (2.5% on the bisect path) |

Compared with flat gossip this is about 45x less inbound traffic and about 1,900x less CPU for a
non-aggregator node.

## 4. Certificate size and chain growth

The certificate is 96 B + 6,375 B (51,000-bit bitfield) = about 6.5 KB per checkpoint. At one
checkpoint every 12 s that is about 47 MB per day if every certificate is kept. Options for the
owner: keep every certificate (simplest; full audit trail), or keep only the latest certificate
per epoch on chain and older ones in archive nodes. The bitfield does not compress much when about
two thirds of the bits are set.

## 5. Sharp edges

- Rogue keys: only `PopVerifiedKey` reaches aggregation (INV-C4); a group bitfield never names a
  key that has not passed its proof of possession.
- PoP reuse across tokens (review of #549, P2; depends on #548): a proof of possession proves
  possession of a key, not that the key belongs to the token that binds it. If the registry stores
  the (key, PoP) pair unbound, another token can copy a victim's pair. INV-C4 is closed only together
  with the registry_sync rule: the FIRST binding of a BLS key wins (bound-ever map, INV-C5), and a
  binding is valid only if the BLS key also signs the BindKeys digest (tokenId, nodeId, chain id,
  registry, nonce). C2-3 node wiring waits for that rule in #548.
- Quorum reference: `verify_certificate` takes the quorum from `committee_quorum`, 0.673 of the
  EXPECTED committee weight (51,000), or of the eligible weight in the full-set regime, never 2/3 of
  the realized committee (review of #549, P1).
- Bad partials: an aggregator can publish a partial that does not verify. It costs the merge a
  bisect; peers that send failing partials are scored down. Publishing a wrong aggregate is not
  equivocation and is not slashable; only conflicting votes are (C2-4).
- Withholding: a faulty aggregator can drop votes. Members send to all aggregators of their group
  and k is chosen so that the chance of a group with no honest aggregator stays below the yearly
  failure target (to be confirmed by the C3-2 simulation).
- Double counting: the merged bitfield must be the union of disjoint group bitfields; a signer
  appearing in two partials is rejected (one group per member by construction).
- Full-set regime: while the validator set is smaller than the committee every validator votes; the
  same tree applies with the full set split into the G groups (fewer per group).
- PQ: classical by D-6 (crosswalk X15).

## 6. Plan

| Step | Work | Proof |
|---|---|---|
| T-1 | TLA+: extend CommitteeFinality (T2-4) with group assignment, partial aggregates and the merge; negatives: a signer counted twice, a partial from a non-member, a merge that accepts a failing partial | TLC, pinned jar, negatives violated |
| T-2 | `bls.rs`: optimistic aggregate-then-bisect verifier and the group bitfield merge (disjointness checked) | unit tests + fuzz target (C2-6 pattern) |
| T-3 | Node: group and aggregator assignment from the beacon (needs C2-2 sortition), gossip topics per group, partial publication, merge, certificate into the checkpoint record | multi-node in-process test like `checkpoint_finality_multinode.rs` |
| T-4 | C3-2: simulated 51,000 signers with realistic weight skew: bandwidth, latency to quorum, probability that a group has no honest aggregator | RESULTS.md |
| T-5 | Rule 6 benchmark on the devnet (scripts/bench/rule6_devnet_bench.sh) before and after T-3 | benchmarks/ record |
