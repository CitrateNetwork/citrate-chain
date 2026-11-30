--------------------------- MODULE GovRemediation ---------------------------
(***************************************************************************)
(* TOK1B GOV-S1 internal-audit remediation and the block-0 ceremony, as     *)
(* built in citrate-chain#519 (bind/seal) and #567 (A2C-05, A2C-16).        *)
(* Companion to SbtGovernance.tla (T1-5, #518), which models the main       *)
(* tally, delegation and timelock; this module checks the three pieces      *)
(* that one does not:                                                       *)
(*                                                                          *)
(*  1. INV-I8 (A2C-05). On an Attestor-class proposal the tokens one mint    *)
(*     attestor backed add weight only while that attestor's counted votes  *)
(*     stay below min(SbtCap[a], floor(CapBps * E / 10000)); a token past    *)
(*     the cap is counted (it cannot vote again) with weight 0. Votes from  *)
(*     delegators count against their OWN attestor.                         *)
(*  2. Multi-level rollback (A2C-16). Governed Set moves a parameter by at   *)
(*     most Step inside [Lo, Hi] and pushes the old value; the emergency     *)
(*     Rollback pops one entry. The value is always in bounds, every move    *)
(*     is at most one step, and the value is always the genesis value or    *)
(*     one governance set.                                                  *)
(*  3. Ceremony bind and seal (block-0 deploy method). bindGovernor once by *)
(*     the deployer, then seal; GM is recorded only after seal, and the      *)
(*     transitional roles are active only after seal.                       *)
(*                                                                          *)
(* Scope: delegation is any set D of delegators with no delegateAt history *)
(* and no INV-V4 cap; SbtGovernance.tla covers delegation. SbtCap is the   *)
(* SBT's counted share AT THE SNAPSHOT (countedForAttestorVoteAt); capNow  *)
(* is its current value, which Sync lowers during the vote (permissionless *)
(* syncAttestation of lapsed tokens, TOK-REV-9 on #567 and #571).          *)
(*                                                                          *)
(* Mutation selects a seeded bug for the *.negative.cfg files.              *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Tokens,      \* token ids
    Attestors,   \* mint attestors
    AttestorOf,  \* [Tokens -> Attestors]
    SbtCap,      \* [Attestors -> Nat]: MemberSBTv2.countedForAttestorVote
    CapBps,      \* 3300
    Lo, Hi, Step, Genesis,
    LatestGm,    \* PrivilegedSunset.latestGm (backstop), model time units
    Term,        \* 12 months, model time units
    MaxT,        \* model clock bound
    MaxSteps,
    Mutation     \* "none" | "no_cap" | "voter_attestor" | "live_cap" | "no_sbt_cap" | "rollback_oldest"
                 \* | "rollback_any" | "gm_before_seal" | "gm_after_backstop" | "rollback_after_sunset"

ASSUME AttestorOf \in [Tokens -> Attestors]
ASSUME Lo <= Genesis /\ Genesis <= Hi /\ Step >= 1

E == Cardinality(Tokens)
Min(a, b) == IF a < b THEN a ELSE b
Share == (CapBps * E) \div 10000
\* INV-I8 as the owner states it, fixed at the snapshot.
CapAtSnapshot(a) == Min(SbtCap[a], Share)

VARIABLES
    counted,     \* tokens counted on the Attestor-class proposal
    used,        \* [Attestors -> Nat]: weighted tokens per attestor (attestorCounted)
    tally,       \* total weight added
    w,           \* [Tokens -> 0..1]: weight each counted token added
    capNow,      \* [Attestors -> Nat]: the SBT's CURRENT counted share (moved by Sync)
    value, hist, governed, lastMove,
    bound, sealed, gm,
    now, gmAt, rbAt,   \* clock, GM time, time of the last rollback (MaxT + 1 = none)
    steps

vars == <<counted, used, tally, w, capNow, value, hist, governed, lastMove, bound, sealed, gm, now, gmAt, rbAt, steps>>

Init ==
    /\ counted = {}
    /\ used = [a \in Attestors |-> 0]
    /\ tally = 0
    /\ w = [t \in Tokens |-> 0]
    /\ capNow = SbtCap
    /\ value = Genesis
    /\ hist = <<>>
    /\ governed = {Genesis}
    /\ lastMove = 0
    /\ bound = FALSE
    /\ sealed = FALSE
    /\ gm = FALSE
    /\ now = 0
    /\ gmAt = 0
    /\ rbAt = MaxT + 1
    /\ steps = 0

\* PrivilegedSunset.expiresAt: GM + Term, or LatestGm + Term while GM is unrecorded.
Expiry == (IF gm THEN gmAt ELSE LatestGm) + Term
\* privilegedActive: only once sealed, only before the expiry.
RolesActive == sealed /\ (now < Expiry \/ Mutation = "rollback_after_sunset")

Abs(x, y) == IF x >= y THEN x - y ELSE y - x

\* ---------------------------------------------------------------- INV-I8
\* A voter casts and names delegators; each counted token adds _weightOf.
\* The cap the governor applies: the snapshot one (#567 @32e1e513), or a seeded bug.
CapUsed(a) ==
    CASE Mutation = "live_cap" -> Min(capNow[a], Share)
      [] Mutation = "no_sbt_cap" -> Share
      [] OTHER -> CapAtSnapshot(a)

WeightOf(t, u) == IF u[AttestorOf[t]] < CapUsed(AttestorOf[t]) \/ Mutation = "no_cap" THEN 1 ELSE 0

\* Count a set S (voter plus delegators) one token at a time, as the contract loops.
RECURSIVE CountAll(_, _, _, _)
CountAll(S, u, wt, n) ==
    IF S = {} THEN <<u, wt, n>>
    ELSE LET t == CHOOSE x \in S : TRUE
             a == AttestorOf[t]
             k == WeightOf(t, u)
         IN CountAll(S \ {t}, [u EXCEPT ![a] = @ + k], [wt EXCEPT ![t] = k], n + k)

\* Seeded bug: the delegators are charged to the VOTER's attestor (or not charged at all).
CastWrong(v, D) ==
    LET a == AttestorOf[v]
        k == IF used[a] < CapUsed(a) THEN 1 ELSE 0
    IN /\ used' = [used EXCEPT ![a] = @ + k]
       /\ w' = [t \in Tokens |-> IF t = v THEN k ELSE IF t \in D THEN 1 ELSE w[t]]
       /\ tally' = tally + k + Cardinality(D)

Cast(v, D) ==
    /\ v \notin counted
    /\ D \cap (counted \cup {v}) = {}
    /\ counted' = counted \cup {v} \cup D
    /\ IF Mutation = "voter_attestor"
          THEN CastWrong(v, D)
          ELSE LET r == CountAll({v} \cup D, used, w, 0)
               IN /\ used' = r[1]
                  /\ w' = r[2]
                  /\ tally' = tally + r[3]
    /\ UNCHANGED <<capNow, value, hist, governed, lastMove, bound, sealed, gm, now, gmAt, rbAt>>

\* ---------------------------------------------------------------- A2C-16
Set(to) ==
    /\ to \in Lo..Hi
    /\ to # value
    /\ Abs(to, value) <= Step
    /\ value' = to
    /\ hist' = Append(hist, value)
    /\ governed' = governed \cup {to}
    /\ lastMove' = Abs(to, value)
    /\ UNCHANGED <<counted, used, tally, w, capNow, bound, sealed, gm, now, gmAt, rbAt>>

Rollback ==
    /\ RolesActive                    \* privilegedActive: sealed and before the sunset
    /\ Len(hist) > 0
    /\ \/ /\ Mutation \notin {"rollback_oldest", "rollback_any"}
          /\ value' = hist[Len(hist)]
          /\ hist' = SubSeq(hist, 1, Len(hist) - 1)
       \/ /\ Mutation = "rollback_oldest"
          /\ value' = hist[1]
          /\ hist' = SubSeq(hist, 1, Len(hist) - 1)
       \/ /\ Mutation = "rollback_any"
          /\ \E x \in Lo..Hi : Abs(x, value) <= Step /\ value' = x
          /\ hist' = SubSeq(hist, 1, Len(hist) - 1)
    /\ lastMove' = Abs(value', value)
    /\ rbAt' = now
    /\ UNCHANGED <<counted, used, tally, w, capNow, governed, bound, sealed, gm, now, gmAt>>

\* ---------------------------------------------------------------- ceremony
Bind ==
    /\ ~bound /\ ~sealed
    /\ bound' = TRUE
    /\ UNCHANGED <<counted, used, tally, w, capNow, value, hist, governed, lastMove, sealed, gm, now, gmAt, rbAt>>

Seal ==
    /\ bound /\ ~sealed
    /\ sealed' = TRUE
    /\ UNCHANGED <<counted, used, tally, w, capNow, value, hist, governed, lastMove, bound, gm, now, gmAt, rbAt>>

RecordGM ==
    /\ ~gm
    /\ bound
    /\ sealed \/ Mutation = "gm_before_seal"
    /\ now <= LatestGm \/ Mutation = "gm_after_backstop"
    /\ gm' = TRUE
    /\ gmAt' = now
    /\ UNCHANGED <<counted, used, tally, w, capNow, value, hist, governed, lastMove, bound, sealed, now, rbAt>>

\* Anyone syncs a lapsed token of attestor a out of the live count during the vote.
Sync(a) ==
    /\ capNow[a] > 0
    /\ capNow' = [capNow EXCEPT ![a] = @ - 1]
    /\ UNCHANGED <<counted, used, tally, w, value, hist, governed, lastMove, bound, sealed, gm, now, gmAt, rbAt>>

Tick ==
    /\ now < MaxT
    /\ now' = now + 1
    /\ UNCHANGED <<counted, used, tally, w, capNow, value, hist, governed, lastMove, bound, sealed, gm, gmAt, rbAt>>

Next ==
    /\ steps < MaxSteps
    /\ steps' = steps + 1
    /\ \/ \E v \in Tokens, D \in SUBSET Tokens : v \notin D /\ Cast(v, D)
       \/ \E to \in Lo..Hi : Set(to)
       \/ Rollback
       \/ Bind
       \/ Seal
       \/ RecordGM
       \/ Tick
       \/ \E a \in Attestors : Sync(a)

Spec == Init /\ [][Next]_vars

StepBound == steps <= MaxSteps

\* Model values for the cfgs: attestor A minted tokens 1..4, B minted 5..6; the SBT's own
\* counted share at the snapshot is 1 for A (equal to the share cap) and 0 for B (strictly below).
AttOfMC == [t \in Tokens |-> IF t <= 4 THEN "A" ELSE "B"]
SbtCapMC == [a \in Attestors |-> IF a = "A" THEN 1 ELSE 0]

\* ---------------------------------------------------------------- invariants
TypeOK ==
    /\ counted \subseteq Tokens
    /\ used \in [Attestors -> Nat]
    /\ w \in [Tokens -> {0, 1}]
    /\ \A t \in Tokens \ counted : w[t] = 0
    /\ value \in Lo..Hi
    /\ bound \in BOOLEAN /\ sealed \in BOOLEAN /\ gm \in BOOLEAN

Weighted(a) == {t \in counted : AttestorOf[t] = a /\ w[t] = 1}

\* INV-I8: the tokens one attestor minted add at most its cap of weight, delegators included.
AttestorCap ==
    \A a \in Attestors : Cardinality(Weighted(a)) <= CapAtSnapshot(a)

\* No under-count either: an attestor's weighted tokens are exactly min(its counted tokens, its
\* snapshot cap), whatever happens to its live count during the vote.
NoUndercount ==
    \A a \in Attestors :
        Cardinality(Weighted(a)) = Min(Cardinality({t \in counted : AttestorOf[t] = a}), CapAtSnapshot(a))

\* The contract's per-attestor counter (attestorCounted) is exactly that weight.
CounterMatchesWeight ==
    \A a \in Attestors : used[a] = Cardinality(Weighted(a))

\* INV-V2 on this proposal: each counted token adds 0 or 1, the tally is their sum, never above E.
TallyIsWeightSum ==
    /\ tally = Cardinality({t \in counted : w[t] = 1})
    /\ tally <= E

ParamWithinBounds == value \in Lo..Hi
EveryMoveOneStep == lastMove <= Step
RollbackRestoresGoverned == value \in governed
GmOnlyAfterSeal == gm => sealed
SealOnlyAfterBind == sealed => bound
\* INV-P5 with the backstop: the roles end by LatestGm + Term whatever happens, and no emergency
\* rollback happens at or after the end.
ExpiryBounded == Expiry <= LatestGm + Term
RollbackBeforeSunset == rbAt <= MaxT => rbAt < Expiry
=============================================================================
