---
created: 2026-12-07
branch: design/tok1b-c2-2-clock-epoch-votes
author: Larry Klosowski
status: OPTION B for the owner's choice on chain#548 (pending). Design and scope only; no code changes in this branch yet
---

# TOK1B checkpoint votes that sign a clock-time epoch (option B for chain#548)

## The problem

ValidatorRegistryV2 (chain#548) ages equivocation evidence from the vote's `epoch` field. It reads
that field as `floor(unix time / COMMITTEE_EPOCH_SECONDS)` (3,600 s), per the 2026-11-30 lead
decision, which the owner confirmed. The node on main signs something else:

- `core/consensus/src/checkpoint.rs:136-150`: `VoteBinding.epoch` is the committee's snapshot
  height S(E) (`VrfProposerSelector::governing_snapshot`).
- `checkpoint_gadget.rs::committee_input` / `committee_for` return `(S(E), set)`. `S(E)` seeds the
  committee (`committee_epoch_seed(genesis, epoch)`) and becomes `Committee.epoch`.
- `checkpoint.rs:613` accepts a vote only if `binding.epoch == committee.epoch`. `binding_for` is
  called with `committee.epoch` (`:1321`, `:1448`).

With the node as it is, `(S(E)+1) * 3600 + 14 d` falls in 1970. Every real piece of evidence is
therefore `EvidenceTooOld`, and slashing never fires.

## Option B: the node signs a clock-time epoch (TOK1B profile only)

The committee SET stays keyed by snapshot height. Only the epoch LABEL changes, both the one
bound into votes and the one that seeds the committee draw:

1. **Record the snapshot block's timestamp.** When `registry_sync` installs the set for S(E)
   (`node/src/registry_sync.rs:296, :486`, right after applying block S(E)), it also passes the
   timestamp of block S(E) on the selected chain. `EpochSet` gains `snapshot_ts: u64`. The
   durable per-epoch store gains the same field: a schema bump, with a refusal of old rows on
   a TOK1B genesis, which has no old rows.
2. **Label the epoch.** On a TOK1B genesis (`tok1b_hardening::active()`),
   `committee_input(height)` returns `(floor(snapshot_ts / 3600), set)`. The snapshot is unique
   and deep on the selected chain, so every honest node derives the same label. The timestamp of
   the certified block is not used: sibling blocks at one height carry different timestamps, and
   would reopen the S1 split that the epoch seed closed. Off TOK1B, behaviour is unchanged
   (`S(E)`), so r1005-r1007 replay bit-identically.
3. **Uniqueness of the seed.** Two snapshots in the same clock hour would share a label and a
   seed. Snapshot spacing on TOK1B must therefore be at least 3,600 s of slots. This becomes a
   startup assertion on the TOK1B profile, from the generated epoch length against
   `SLOT_DURATION_SECS` and the snapshot schedule.
4. **Every consumer of `Committee.epoch`:** vote verification (`:613`), certificates and the
   finality floor (`finality_floor.rs`, `finality_sync.rs`), dead-branch evidence
   (`dead_branch.rs`), `committee_beyond_held_epochs`, and `consensus_manifest.rs`. The label
   flows through them unchanged in type (u64). The tests that pin `epoch == S(E)` get TOK1B
   twins that pin `epoch == floor(ts(S(E)) / 3600)`.
5. **Contract side.** chain#548's `_requireFresh` already assumes a clock epoch. One NatSpec
   change: the label is the hour of the governing snapshot, which is at most one snapshot
   period before the vote. The evidence window can therefore close up to one snapshot period
   (>= 1 h) early. That is acceptable against a 14-day window. No code change in #548.

## Scope estimate

| Area | Files | Lines (est.) | Risk |
|---|---|---|---|
| `EpochSet.snapshot_ts`, `record_snapshot` / `sync_active_set_at` signatures | core/consensus/src/vrf.rs | 40 | low |
| TOK1B epoch label in `committee_input` + startup assertion | checkpoint_gadget.rs, tok1b_hardening.rs | 60 | **high (consensus)** |
| registry_sync passes S(E)'s timestamp; durable store schema | node/src/registry_sync.rs, storage | 80 | medium |
| boot path seeding older epochs with their timestamps | node/src/persistent_dag.rs, finality_sync.rs | 40 | medium |
| tests: TOK1B label, sibling blocks same committee, schema refusal, r1007 unchanged | consensus + node tests | 250 | n/a |
| FINGERPRINT re-declare (source; `params` if the assertion's constants are listed) | consensus/FINGERPRINT.toml | small | n/a |
| TLA+: CommitteeFinality epoch label (chain#515 T2-4) + negative | specs/tla/tok1b | 60 | medium |

In total about 300 lines of code and 250 of tests over 8-10 files: Class C consensus, needing a
TLC run and a two-node agreement test. Agent time is about 1-1.5 days including review, plus
the C2-2 sortition sequencing (this does not build weighted sortition, only the label).

## Option A for comparison (contract-only)

The registry ages evidence by vote height against `block.number`, with a window of
`COMMITTEE_EVIDENCE_WINDOW_SECONDS / SLOT_SECONDS` blocks. That needs a generated `slot_seconds`
key (mirror of `SLOT_DURATION_SECS`, owner decision O2) and the premise that the checkpoint vote
height equals the EVM `block.number` on TOK1B. It is about 60 lines of Solidity, 120 of tests and
a codegen key. It is Class C (block-0 contract + codegen), with no node change. Draft branch:
`feat/tok1b-c1-3-evidence-age-height` (lane CHAIN-GENESIS worker).

## Recommendation

Option A for the 0.6.0 beta genesis, because it has no consensus-path change during the freeze.
Option B (or the full C2-2 sortition) for mainnet.
