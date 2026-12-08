---
created: 2026-12-07
branch: feat/tok1b-c2-2-clock-epoch
author: Larry Klosowski
status: draft (class C evidence; independent re-run by the reviewer pending)
---
# ClockEpochEvidence TLC results (TOK1B clock-time vote epochs, chain#548 option B)

TLC 1.7.1 (tla2tools.jar sha256 d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5, the pin in
scripts/ci/tla_finality.sh), OpenJDK 21.0.13.1 (Temurin, in the run folder), 2 workers, 2 GiB heap, `-deadlock`
(the model's real-time bound ends every behaviour), build host 2, fresh folder `/root/swarm/clock-epoch`,
2026-12-07 (re-run after a comment-only edit). Distinct-state counts of the negative witnesses vary with exploration order. Module sha256 4f872bda2c94a8f07e6885bf89a33cefe47b755ab6873d199de70f582c25e753.

Model constants (passing configuration): H 2 (epoch), W 3 (evidence window), U 5 (= W + H, unbonding),
D 1 (ingress drift), MaxAdv 2, snapshot gap 2, real time 10..24, two nodes.

| Config | EXPECT | Result | Distinct states |
|---|---|---|---:|
| ClockEpochEvidence.cfg | pass | no error (exit 0) | 483,682 |
| ClockEpochEvidence_unbond.negative.cfg | violated NoEscape | violated NoEscape (exit 12) | 3,484 |
| ClockEpochEvidence_height.negative.cfg | violated FreshAtSigning | violated FreshAtSigning (exit 12) | 5 |
| ClockEpochEvidence_local.negative.cfg | violated Agreement | violated Agreement (exit 12) | 39 |
| ClockEpochEvidence_drift.negative.cfg | violated LabelNotFuture | violated LabelNotFuture (exit 12) | 107 |
| ClockEpochEvidence_probe_slash.negative.cfg | violated ProbeNeverSlashed | as expected (exit 12) | 26 |
| ClockEpochEvidence_probe_withdraw.negative.cfg | violated ProbeNeverWithdrawAfterEquiv | as expected (exit 12) | 10,125 |

The two probes show the passing configuration reaches a slashed equivocation and an exited equivocator that
withdraws (after its evidence expired), so NoEscape is checked in such states.

`_unbond` counterexample (U = W + H - 1 = 4): the genesis set governs from block 0 stamped 10 (label 5, evidence
accepted until (5 + 1) x 2 + 3 = 15); the token equivocates at chain time 10, finalizes its exit at 11, a later
snapshot at 13 drops its weight, and it withdraws at 15 = 11 + 4, while the evidence is still accepted.

Invariant to code map:

| TLA+ | Meaning | Code / test |
|---|---|---|
| Agreement, `_local` negative | every node derives the same label for one vote | `clock_epoch::vote_epoch_label` (header time only); `independent_nodes_derive_identical_labels_at_every_height`, `independent_nodes_agree_on_the_clock_label_and_finalize` |
| FreshAtSigning, `_height` negative | evidence is accepted when the vote is signed | the label is an hour, not S(E) (REVIEWER-2 precondition on #548); `tok1b_label_changes_the_epoch_field_only_never_the_committee` |
| WindowFromSnapshot | accepted for more than W after the snapshot block | `clock_epoch::evidence_accepted_until`; `label_is_the_unix_hour_of_the_governing_block` |
| LabelNotFuture, `_drift` negative | a producer cannot push the label past real time + drift | G9 ingress drift; `a_producer_moves_the_label_only_inside_the_validated_timestamp_range` |
| NoEscape, `_unbond` negative | self-stake is never released while evidence is accepted (U >= W + H) | `registry_sync::clock_epoch_invariants` (compile-time, strict: U > W + H); `clock_epoch_matches_the_economics_and_unbonding_outlasts_evidence` |
| NoWeightAfterWithdraw | a withdrawn token carries no weight (snapshot gap < U) | assumption on the C2-2 snapshot source (doc: docs/consensus/TOK1B_CLOCK_EPOCH_VOTES.md) |

## 2026-12-08: genesis-hash clamp and gate (lead decision 2026-12-08, REVIEWER-3 on #626/#548)

The model gains `setAt` (genesisHashSetAt, 0 = unset), `RecordGenesis` (the record or the governance
recovery, at any time: a late record is modelled), the `_requireFresh` clamp `Expiry(label) = max((label + 1) x H,
setAt) + W`, evidence only once the hash is set, and the VR2 gate (`GenesisGate`): `finalizeExit` only while the
hash is set and `t + U >= setAt + W + H`. A withdrawal while the hash is unset counts as an escape when the token
equivocated (evidence can still land after a later record).

Build host 2, fresh folder, TLC 1.7.1 (jar sha256 d532ba31...2da5), OpenJDK 21.0.13.1, 2 workers, 2 GiB heap,
`-deadlock`. Module sha256 d2f45cb49cd0aaf1e5d1d8dbf6bd004092c78e3b0555ab74eb0317539e710265.

| Config | EXPECT | Result | Distinct states |
|---|---|---|---:|
| ClockEpochEvidence.cfg | pass | no error (exit 0) | 2,168,719 |
| ClockEpochEvidence_nogate.negative.cfg | violated NoEscape | as expected (exit 12) | 19,397 |
| ClockEpochEvidence_unbond.negative.cfg | violated NoEscape | as expected (exit 12) | 41,247 |
| ClockEpochEvidence_height.negative.cfg | violated FreshAtSigning | as expected (exit 12) | 5 |
| ClockEpochEvidence_local.negative.cfg | violated Agreement | as expected (exit 12) | 28 |
| ClockEpochEvidence_drift.negative.cfg | violated LabelNotFuture | as expected (exit 12) | 96 |
| ClockEpochEvidence_probe_slash.negative.cfg | violated ProbeNeverSlashed | as expected (exit 12) | 102 |
| ClockEpochEvidence_probe_withdraw.negative.cfg | violated ProbeNeverWithdrawAfterEquiv | as expected (exit 12) | 39,153 |

`_nogate` maps to the VR2 tests `test_genesisGate_noExitFinalizesWhileTheGenesisHashIsUnset` and
`test_genesisGate_unlockNotBeforeTheEvidenceClockOfTheRecord` (the change stacked on #548).
The table above supersedes the earlier one for the current module.
