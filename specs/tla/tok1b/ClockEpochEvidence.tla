------------------------- MODULE ClockEpochEvidence -------------------------
(***************************************************************************)
(* TOK1B clock-time vote epochs (chain#548 option B, design chain#612;     *)
(* owner decision 2026-12-07 round 2: evidence ages by CLOCK TIME).        *)
(*                                                                         *)
(* A checkpoint vote binds an epoch LABEL. ValidatorRegistryV2             *)
(* _requireFresh accepts equivocation evidence while                       *)
(*     block.timestamp <= (label + 1) * H + W                              *)
(* (H = COMMITTEE_EPOCH_SECONDS, W = COMMITTEE_EVIDENCE_WINDOW_SECONDS).   *)
(* NodeGrantPool releases a token's self-stake U after the block that     *)
(* finalizes its exit (unbondAt = T_exit + U).                             *)
(*                                                                         *)
(* The node (core/consensus/src/clock_epoch.rs) labels a vote with         *)
(*     floor(T_snap / H),                                                  *)
(* T_snap = the header timestamp of the snapshot block whose set governs   *)
(* the vote's height. Timestamps are consensus-constrained: a block is     *)
(* stamped strictly after its parent (G9 slots), at most MaxAdv after it   *)
(* (parent-relative bound), and an honest node admits it once at most D *)
(* past its own clock (G9 ingress drift). One chain, abstract time units.  *)
(*                                                                         *)
(* LabelMode (mutation switch for the negative configs):                   *)
(*   "snapshot"  the design: hour of the governing snapshot block          *)
(*   "height"    the r1007 encoding: the snapshot HEIGHT (what the node on *)
(*               main signs; REVIEWER-2's precondition on #548)            *)
(*   "local"     each node's own clock hour at signing (not consensus)     *)
(* DriftCheck FALSE: a producer may stamp past the honest nodes' clocks.   *)
(* GenesisGate (VR2 finalizeExit, lead decision 2026-12-08): no exit while *)
(*   the genesis hash is unset, and none while now + U < setAt + W + H.    *)
(*   The hash may be recorded at any time (a late governance recovery);    *)
(*   _requireFresh starts the window no earlier than the record (setAt).   *)
(*   FALSE: the _nogate negative.                                          *)
(*                                                                         *)
(* Assumptions:                                                            *)
(*  - (C2-2 snapshot source) a snapshot taken after the block that         *)
(*    finalizes a token's exit gives it no weight;                         *)
(*  - (snapshot spacing) the chain time between two snapshot blocks is at  *)
(*    most MaxSnapGap (on TOK1B: 1,000 heights, ~1 h at the observed       *)
(*    empty-slot rate; the model needs MaxSnapGap < W and < U). A chain    *)
(*    that spends more than W of chain time inside one snapshot period     *)
(*    (a near-halt) could sign votes whose evidence is already stale: the  *)
(*    window from a vote is W - (voteTs - snapTs), see WindowFromSnapshot. *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    Nodes,       \* honest nodes that derive the label of a vote independently
    H,           \* clock-epoch length (COMMITTEE_EPOCH_SECONDS)
    W,           \* evidence window (COMMITTEE_EVIDENCE_WINDOW_SECONDS)
    U,           \* self-stake unbonding delay (NodeGrantPool unbondingSeconds)
    D,           \* max future drift at ingress (MAX_FUTURE_SLOT_DRIFT_SECS)
    MaxAdv,      \* max timestamp advance over the parent (MAX_BLOCK_TIMESTAMP_ADVANCE_SECS)
    GenesisTs,   \* genesis block timestamp
    MaxT,        \* bound on real time (model size)
    MaxSnapGap,  \* max chain time between two snapshot blocks
    Skew,        \* [Nodes -> Nat]: local clock offset (used only by "local")
    LabelMode, DriftCheck, GenesisGate

ASSUME H > 0 /\ W > 0 /\ MaxAdv >= 1 /\ LabelMode \in {"snapshot", "height", "local"}

\* Model value for Skew (cfg files cannot hold functions).
SkewSome == [n \in Nodes |-> IF n = CHOOSE m \in Nodes : TRUE THEN 0 ELSE 1]
SkewNone == [n \in Nodes |-> 0]

Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b

VARIABLES
    now,         \* real time
    tipTs,       \* timestamp of the chain tip (chain time)
    height,      \* chain height (tracked only for "height")
    snapTs,      \* timestamp of the governing snapshot block
    snapH,       \* its height
    weighted,    \* the faulty token carries weight in the governing snapshot
    exited, exitTs,
    equiv,       \* the faulty token signed two votes at one height
    labelBy,     \* [Nodes -> Nat]: the label each node derives for that vote
    voteTs,      \* chain time of the voted block
    signNow,     \* real time at signing
    signSnapTs,  \* the governing snapshot's timestamp at signing
    withdrawn, slashed,
    escaped,     \* ghost: self-stake withdrawn while the evidence was still accepted
    setAt        \* genesisHashSetAt (0 = the genesis hash is unset)

vars == <<now, tipTs, height, snapTs, snapH, weighted, exited, exitTs, equiv, labelBy,
          voteTs, signNow, signSnapTs, withdrawn, slashed, escaped, setAt>>

\* ValidatorRegistryV2._requireFresh: the window starts at the later of the end of the
\* label's epoch and the genesis-hash record.
Expiry(label) == Max((label + 1) * H, setAt) + W
Accepted(label, t) == t <= Expiry(label)

Label(n) ==
    CASE LabelMode = "snapshot" -> snapTs \div H
      [] LabelMode = "height"   -> snapH
      [] LabelMode = "local"    -> (now + Skew[n]) \div H

\* The label in the signed message (every node signs what it derives; the vote's
\* signer is an arbitrary node, so any node's label may reach the contract).
SignedLabel == labelBy[CHOOSE n \in Nodes : TRUE]

Init ==
    /\ now = GenesisTs /\ tipTs = GenesisTs /\ height = 0
    /\ snapTs = GenesisTs /\ snapH = 0          \* the genesis set governs first
    /\ weighted = TRUE /\ exited = FALSE /\ exitTs = 0
    /\ equiv = FALSE /\ labelBy = [n \in Nodes |-> 0]
    /\ voteTs = 0 /\ signNow = 0 /\ signSnapTs = 0
    /\ withdrawn = FALSE /\ slashed = FALSE /\ escaped = FALSE
    /\ setAt = 0

Tick ==
    /\ now < MaxT
    /\ now' = now + 1
    /\ UNCHANGED <<tipTs, height, snapTs, snapH, weighted, exited, exitTs, equiv, labelBy,
                   voteTs, signNow, signSnapTs, withdrawn, slashed, escaped, setAt>>

\* Admissible timestamps of the next block.
NextTs == (tipTs + 1)..(IF DriftCheck THEN Min(tipTs + MaxAdv, now + D) ELSE tipTs + MaxAdv)
\* A non-snapshot block stays within the snapshot spacing.
InGap(t) == t <= snapTs + MaxSnapGap
NextHeight == IF LabelMode = "height" THEN height + 1 ELSE height

Block(t) ==
    /\ t \in NextTs /\ InGap(t)
    /\ tipTs' = t /\ height' = NextHeight
    /\ UNCHANGED <<now, snapTs, snapH, weighted, exited, exitTs, equiv, labelBy, voteTs,
                   signNow, signSnapTs, withdrawn, slashed, escaped, setAt>>

\* A snapshot block S(E): its set governs the heights after it. After the exit is
\* finalized the token has no weight in it.
Snapshot(t) ==
    /\ t \in NextTs
    /\ tipTs' = t /\ height' = NextHeight
    /\ snapTs' = t /\ snapH' = NextHeight
    /\ weighted' = ~exited
    /\ UNCHANGED <<now, exited, exitTs, equiv, labelBy, voteTs, signNow, signSnapTs,
                   withdrawn, slashed, escaped, setAt>>

\* The faulty token signs two blocks at the tip height while it carries weight.
Equivocate ==
    /\ weighted /\ ~equiv /\ ~slashed
    /\ equiv' = TRUE
    /\ labelBy' = [n \in Nodes |-> Label(n)]
    /\ voteTs' = tipTs /\ signNow' = now /\ signSnapTs' = snapTs
    /\ UNCHANGED <<now, tipTs, height, snapTs, snapH, weighted, exited, exitTs, withdrawn,
                   slashed, escaped, setAt>>

\* finalizeExit in a new block stamped t.
FinalizeExit(t) ==
    /\ ~exited /\ ~slashed
    /\ t \in NextTs /\ InGap(t)
    /\ GenesisGate => (setAt # 0 /\ t + U >= setAt + W + H)
    /\ tipTs' = t /\ height' = NextHeight
    /\ exited' = TRUE /\ exitTs' = t
    /\ UNCHANGED <<now, snapTs, snapH, weighted, equiv, labelBy, voteTs, signNow, signSnapTs,
                   withdrawn, slashed, escaped, setAt>>

\* recordGenesisHash (or the governance recovery) in a new block stamped t.
RecordGenesis(t) ==
    /\ setAt = 0
    /\ t \in NextTs /\ InGap(t)
    /\ tipTs' = t /\ height' = NextHeight
    /\ setAt' = t
    /\ UNCHANGED <<now, snapTs, snapH, weighted, exited, exitTs, equiv, labelBy, voteTs,
                   signNow, signSnapTs, withdrawn, slashed, escaped>>

\* withdrawSelfStake, executed at the tip's chain time. While the hash is unset, evidence
\* can still land after a later record, so a withdrawal then is an escape too.
Withdraw ==
    /\ exited /\ ~withdrawn /\ ~slashed
    /\ tipTs >= exitTs + U
    /\ withdrawn' = TRUE
    /\ escaped' = (equiv /\ (setAt = 0 \/ Accepted(SignedLabel, tipTs)))
    /\ UNCHANGED <<now, tipTs, height, snapTs, snapH, weighted, exited, exitTs, equiv, labelBy,
                   voteTs, signNow, signSnapTs, slashed, setAt>>

\* submitEquivocation, executed at the tip's chain time.
Submit ==
    /\ equiv /\ ~slashed /\ ~withdrawn /\ setAt # 0
    /\ Accepted(SignedLabel, tipTs)
    /\ slashed' = TRUE
    /\ UNCHANGED <<now, tipTs, height, snapTs, snapH, weighted, exited, exitTs, equiv, labelBy,
                   voteTs, signNow, signSnapTs, withdrawn, escaped, setAt>>

Next ==
    \/ Tick \/ Equivocate \/ Withdraw \/ Submit
    \/ \E t \in NextTs : Block(t) \/ Snapshot(t) \/ FinalizeExit(t) \/ RecordGenesis(t)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Invariants *)

\* Determinism: every honest node derives the same label for the same vote.
Agreement == equiv => \A n, m \in Nodes : labelBy[n] = labelBy[m]

\* The label is usable: evidence is accepted at the moment the vote is signed.
FreshAtSigning == equiv => Accepted(SignedLabel, voteTs)

\* Freshness bound: evidence stays accepted for more than W after the governing
\* snapshot block (so at least W - (voteTs - signSnapTs) after the vote).
WindowFromSnapshot == equiv => Expiry(SignedLabel) > signSnapTs + W

\* Producer bound: a label never starts beyond the signer's real time + drift.
LabelNotFuture == equiv => SignedLabel * H <= signNow + D

\* Unbonding vs evidence: self-stake is never released while evidence against an
\* equivocation is still accepted (needs U >= W + H).
NoEscape == ~escaped

\* A withdrawn token no longer carries weight (needs MaxSnapGap < U).
NoWeightAfterWithdraw == withdrawn => ~weighted

\* Non-vacuity probes (expected violated): an equivocation is slashed; an exited
\* equivocator withdraws once its evidence has expired.
ProbeNeverSlashed == ~slashed
ProbeNeverWithdrawAfterEquiv == ~(equiv /\ withdrawn)

=============================================================================
