---
created: 2026-12-07
branch: feat/tok1b-c2-2-clock-epoch
author: Larry Klosowski
status: implemented and unit-tested (this PR); not deployed; class C, needs independent review at head
---

# TOK1B checkpoint votes sign a clock-time epoch (chain#548 option B)

Owner decision 2026-12-07 (round 2): equivocation evidence in ValidatorRegistryV2 (chain#548)
ages by CLOCK TIME. This is option B of chain#612, implemented. Option A (chain#613, evidence aged
by block height in the contract) stays a draft fallback.

## The problem it closes

`ValidatorRegistryV2._requireFresh` (chain#548) reads a vote's `epoch` field as the unix hour,
`floor(t / COMMITTEE_EPOCH_SECONDS)`, and accepts evidence until
`(epoch + 1) * 3600 + COMMITTEE_EVIDENCE_WINDOW_SECONDS` (later of that and `genesisHashSetAt`).
The node on main signed the committee snapshot height S(E) there
(`core/consensus/src/checkpoint.rs` `VoteBinding.epoch`, `checkpoint_gadget.rs::committee_input`).
Read as an hour, S(E) lands in 1970, so every real equivocation would be refused as too old
(REVIEWER-2's precondition on #548).

## The rule

On a TOK1B genesis (`tok1b_hardening::active()`), a checkpoint vote's `epoch` is

    floor(T / 3600)

where `T` is the header timestamp of the block whose validator snapshot governs the vote's height:

- block S(E), when a registry snapshot governs the height (the block after which `registry_sync`
  installed that set);
- the genesis block (the slot origin), when the genesis validator set governs it.

Off TOK1B (r1005, r1006, r1007, devnets) the field stays S(E) (0 for the genesis set). The vote
message layout (173 bytes, `epoch` u64 LE at offset 61) does not change.

Code: `core/consensus/src/clock_epoch.rs` (rule, bounds), `checkpoint_gadget.rs::committee_input`
(label), `vrf.rs` (`EpochSet.snapshot_ts`), `node/src/registry_sync.rs` (records `T`, durable
trailer, boot rehydration, invariants), `node/src/canonical_apply.rs` and `producer.rs` (pass the
applied block's timestamp).

## Requirements and how each is met

| Requirement | How | Evidence |
|---|---|---|
| Consensus-enforced time, never a local clock | `T` is a header field; the label path reads no clock | `independent_nodes_derive_identical_labels_at_every_height`; TLA+ `Agreement` (the `_local` negative shows a clock-based label splits nodes) |
| Every node computes the same epoch for the same vote | one label per height (all candidate blocks at the voted height share the governing snapshot); nodes that applied the same block S(E) get the same `T` | `independent_nodes_agree_on_the_clock_label_and_finalize` (four independent node stacks, one certificate), `sibling_blocks_share_one_label`. TLA+ `Agreement` covers one chain (no competing S(E) blocks); see "Siblings at S(E)" below |
| Producer clock manipulation bounded | G9 slots: `T >= parents + 1 s`; the parent-relative bound (`hardening::MAX_BLOCK_TIMESTAMP_ADVANCE_SECS`): `T <= selected parent + 3,600 s`; ingress drift: `T <= honest clock + 15 s`. A lone producer of S(E) moves the label at most to an hour in `[hour(parent + 1), hour(now + 15 s)]`; the window is stretched at most by drift + one hour | `a_producer_moves_the_label_only_inside_the_validated_timestamp_range`; TLA+ `LabelNotFuture` (the `_drift` negative) |
| Evidence window vs bonding/unbonding | evidence for a weighted vote expires by `T_exit + 1 h + 14 d`; self-stake unlocks at `T_exit + 21 d`. The model needs `U >= W + EPOCH`; the code requires it strictly (`U > W + EPOCH`): node compile-time assertion on the generated constants, and ValidatorRegistryV2 `seal()` refuses a pool that breaks it (`PoolTimingUnsafe`). The label length is pinned to `COMMITTEE_EPOCH_SECONDS` | `registry_sync::clock_epoch_invariants`, `clock_epoch_matches_the_economics_and_unbonding_outlasts_evidence`; TLA+ `NoEscape` (the `_unbond` negative at U = W + H - 1) |
| Red tests first | commit 517b1582 does not compile (8 errors, missing APIs) | PR body |

## Siblings at S(E)

Nodes agree on the label exactly when they agree on block S(E), the same condition under
which they agree on the committee's validator set (both come from the block after which
`registry_sync` installed the set). While two sibling blocks at height S(E) compete, nodes on
different siblings may derive different labels, and if the siblings' timestamps fall in
different hours the labels differ even though r1007 would have bound the same S(E). Such votes
are refused by the other side (binding mismatch): finality waits until the fork at S(E)
resolves (S(E) is buried at least `vote_depth` below every checkpoint it governs). It costs
liveness, never safety: no node counts a vote with a label it did not derive.

## Deviations from the chain#612 design, and why

1. **The label is not the committee seed.** #612 proposed seeding the committee draw with the
   label and asserting at least one hour between snapshots. Here the draw stays seeded by the
   snapshot height (`committee_epoch_seed(genesis, S(E))`), exactly as on r1007, and the label
   is only bound into votes. Two snapshots in one hour share a label but never a committee, so
   no spacing assertion is needed and committee selection is untouched (test:
   `tok1b_label_changes_the_epoch_field_only_never_the_committee`).
2. **No durable schema bump.** The timestamp of S(E) rides as an optional 9-byte trailer after
   the reward snapshot's validator array. The v2 layout is unchanged before it, so an older
   binary still rehydrates from a timed blob, and an untimed blob decodes with no time. A
   trailer this binary does not understand is ignored with a warning; T is then taken from the
   stored header of the canonical block at S(E), else the set stays untimed (no label, no vote).
   T is never guessed.
3. **Fail closed instead of stand-ins on TOK1B.** A node that does not know `T` (an untimed set,
   an unknown slot origin, or a snapshot it has not applied) derives no committee: it neither
   signs nor stands in a committee for dead-branch evidence (`committee_beyond_held_epochs`).

## Residual risks

- **Window measured from the snapshot, not the vote.** Evidence stays accepted for at least
  `14 d - (T_vote - T)` after a vote, where `T_vote - T` is the chain time inside one snapshot
  period (1,000 heights; about an hour at the observed empty-slot rate). Only a chain that spends
  close to 14 days of chain time inside one snapshot period (a near-halt) shortens it materially.
  TLA+ `WindowFromSnapshot` and the snapshot-spacing assumption.
- **Colluding producers can hold the chain clock behind real time.** The contract measures the
  window on the same chain clock (`block.timestamp`), so the window in chain time is unaffected;
  in real time it stretches.
- **Snapshot source (C2-2).** The unbonding invariant assumes a snapshot taken after a token's
  exit finalizes gives it no weight. TOK1B's snapshot read of ValidatorRegistryV2 (C2-2) must keep
  that; it is not built yet.
- **Late genesis-hash recovery (#548).** Bounded by the genesis gate below (closed in the
  VR2 change stacked on #548).
- **Grant return.** NodeGrantPool returns the granted stake to the pool at `T_exit + 14 d`, which
  can precede the latest evidence expiry by up to one hour. A slash after that still burns the
  self-stake, suspends the token and bars the identity; the grant had already gone where a slash
  sends it (the pool).
- **Header fallback after a reorg across S(E).** The boot fallback takes T from the header of
  the canonical block at S(E). If the durable set came from a sibling that lost a reorg the
  node has not re-synced, T can come from the other sibling (the live re-sync at a crossed S(E)
  rewrites both). The effect is the "Siblings at S(E)" one: refused votes, no safety impact.
  A later hardening can store the S(E) block hash in the trailer and compare it.
- **TOK1B table empty.** `TOK1B_HARDENED_GENESES` is empty until GEN-S1 adds the TOK1B genesis,
  so the rule is dormant on every chain this build runs today.

## Rule for external certificate verifiers (light clients, bridges, explorers)

A TOK1B certificate's `epoch` is NOT self-authenticating: the signatures prove that the
committee signed that number, not that the number is the right label. A verifier outside the
node (a light client, a bridge contract, an explorer, an audit tool) MUST recompute the label
itself before trusting a certificate or a piece of equivocation evidence:

1. find the snapshot that governs the certified height (`S(E)`, the greatest snapshot height
   below it on the published schedule; the genesis block when none governs);
2. read that block's header timestamp `T` from a header chain it has verified;
3. require `epoch == floor(T / 3600)` (and, off TOK1B, `epoch == S(E)`).

It must also derive the committee itself from the snapshot set, as
`verify_certificate_against` does inside the node; a certificate's own committee list is never
trusted. A verifier that skips step 3 can be shown a certificate with a forged label; on chain,
ValidatorRegistryV2 would then misjudge the evidence window (a label far in the future keeps
evidence alive longer; one in the past makes it look stale).

## Genesis gate (ValidatorRegistryV2, lead decision 2026-12-08)

`_requireFresh` starts the evidence window no earlier than `genesisHashSetAt`, so a late
genesis-hash record (the governance recovery) keeps early equivocations slashable. The registry
bounds what that can cost an exiting validator instead of disabling it:

- `finalizeExit` refuses while the genesis hash is unset (no evidence can land then, and
  NodeGrantPool.release is the only path to a self-stake unlock);
- it refuses while `now + unbondingSeconds < genesisHashSetAt + W + EPOCH`, so self-stake unlocks
  no earlier than `max(T_exit + U, genesisHashSetAt + W + EPOCH)`;
- recording the genesis hash in blocks 1..256 (while `blockhash(0)` is readable) is a launch
  requirement; the recovery path exists for a missed record only.

TLA+: `ClockEpochEvidence.tla` models the record time (`GenesisRecordLate`) and the gate
(`GenesisGate`); `_nogate.negative.cfg` shows the escape without it.

## Review record

- REVIEWER-3 APPROVE of chain#626 @fee73669 (class C), with the non-blocking notes this
  follow-up closes (trailer forward compatibility, header fallback, external verifier rule).
- Trail of Bits skills, 2026-12-08, over #626, this follow-up, the ValidatorRegistryV2 genesis
  gate (stacked on #548) and the TOK1B genesis-hash system call:
  `differential-review` (all four), `sharp-edges` (#626, gate, system call; light on this one),
  `spec-to-code-compliance` (#626, this one, gate). Findings fixed: seal-time pool timing check
  (`PoolTimingUnsafe`); recorder table covers every TOK1B genesis; no call to a codeless
  recorder; refused call changes no state (test); `with_clock_epoch` marked test-only; doc
  claims narrowed (siblings at S(E), `>` vs `>=`, trailer wording). Recorded as residual:
  header fallback after a reorg across S(E); a missed genesis record waits for governance
  (mitigated by the automatic record in blocks 1..256 and a launch check).

## Formal model

`specs/tla/tok1b/ClockEpochEvidence.tla`, results in `RESULTS_ClockEpochEvidence.md`.
