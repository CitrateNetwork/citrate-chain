-------------------------- MODULE CommitteeFinality --------------------------
(***************************************************************************)
(* TOK1B SPEC-S2 T2-4. Identity-weighted committee finality (CONS-S2 C2-2,  *)
(* C2-3, C2-4; key binding CONS-S1 C1-3). Source: white paper v0.4 Part H.3 *)
(* and Internal annex 1; planset 02_ARCHITECTURE section 3.2, 03_TLA_SPECS  *)
(* (INV-C1..C6), 04_FEATURES_BDD F3. Base: specs/tla/consensus/            *)
(* CheckpointFinalitySafety.tla; its _committees config (committees per    *)
(* candidate block) is the finding this module closes. Context:            *)
(* docs/tok1b/T2-1_AUDIT_CONTEXT.md sections 5 and 7.                      *)
(*                                                                         *)
(* Each checkpoint step has ONE committee, fixed when the step begins, for  *)
(* every candidate block. While the eligible validator set is smaller than  *)
(* the committee size C (51,000 in the protocol) all validators vote; from  *)
(* C on, members self-select by private VRF from the beacon with expected   *)
(* size C (owner 2026-11-30 06:45Z, Q6 = (a)). The quorum is 0.673 of the  *)
(* expected committee weight (QuorumBps = 6730, rounded up). The VRF draw is *)
(* abstracted as any committee that satisfies assumption A-2; the sampling  *)
(* probability is the separate analytic result (gate g4-sampling). A        *)
(* checkpoint finalizes with more than two thirds of the committee's        *)
(* EXPECTED weight (H.3): ExpectedW under self-selection, the eligible      *)
(* weight in the full-set regime. Honest members vote once per step, so two *)
(* conflicting quorums need realized + faulty weight >= 2 x quorum; A-2 is  *)
(* stated as exactly that bound,                                            *)
(*     SumW(S) + SumW(S \cap Faulty) < 2 x Quorum,                          *)
(* which in the full-set regime is "faulty < 1/3". The tail that g4-sampling *)
(* (salt_1b committee_safety) must bound is this joint event (an oversized   *)
(* committee or a faulty share), not the faulty share alone.               *)
(* Owner 2026-11-30 05:20Z: Q14 fixes this bound as the committee rule     *)
(* (INV_C2_CommitteeBound); Q6 fixes the checkpoint step at StepSeconds =   *)
(* 12 (12 s finality; MissLimit = 24 steps is then about 5 minutes). The    *)
(* step length changes the per-year sampling tail, not this module's safety *)
(* argument. ExpectedW is the committee size in weight units and stays a    *)
(* named constant until the sim confirms it (about 10,000 to 11,000).       *)
(* Honest members keep a durable signed-vote record (one vote per step).   *)
(* Faulty members vote freely. A faulty member that registered an           *)
(* aggregation key without a proof of possession (a rogue key) can forge    *)
(* an aggregate that appears to contain other members' votes.              *)
(* A member that misses MissLimit consecutive steps (24 in the protocol)    *)
(* leaves the eligible set until it votes again (INV-C6).                  *)
(*                                                                         *)
(* Fairness (for INV_C3): evidence submission is weakly fair; anyone may   *)
(* submit, so an equivocation is eventually slashed.                       *)
(*                                                                         *)
(* Seats (lead decision from the C3-2 simulation, 2026-11-30): sortition   *)
(* is per weight-unit SEAT. A selected member wins between 1 and its weight *)
(* in seats, and its vote counts the seats it won, not its whole weight     *)
(* (SeatCount = TRUE). In the full-set regime every member holds all its    *)
(* seats. A-2 and the Q14 bound are on seats; SeatCount = FALSE counts the  *)
(* full weight of every selected member (mutation).                         *)
(*                                                                         *)
(* Weight holders (TOK-CONS #548, owner 2026-11-30 07:05Z): a Member is one *)
(* weight holder, either a token (individual weight, at most 2) or an      *)
(* owner group (its institution weight), each with ONE key set (KeyOf). A  *)
(* key casts the weight of exactly one holder (keyHolderOf): the registry  *)
(* refuses a key already bound to another holder (KeyHolderCheck), and the *)
(* full-set count, the quorum and the Q14 bound count each holder once     *)
(* with its own weight. A signature counts for every holder its key backs, *)
(* so a shared key would be counted twice; INV_C5_KeyOnce rules that out.   *)
(*                                                                         *)
(* Not covered here (honest bounds): conflicts across steps on different    *)
(* forks (candidates carry no ancestry; cross-step safety is S1 of          *)
(* consensus/CheckpointFinalitySafety.tla, which this module refines per    *)
(* step); VRF grinding by a member with several keys (INV_C5 only checks     *)
(* the binding rule); recovery of finality after members go offline (INV-C6 *)
(* is checked as the eligibility rule, not as a liveness property); a key   *)
(* bound to two tokens (keys are per member by construction).              *)
(*                                                                         *)
(* Modes (mutation switches for the negative configs):                     *)
(*   PerCandidate  FALSE: one committee per step (design); TRUE: each       *)
(*                 candidate block draws its own (the r1007 _committees model) *)
(*   FullSetRule   TRUE: all eligible validators vote while fewer than C     *)
(*                 (design); FALSE: a sampled committee even then          *)
(*   AssumeA2      TRUE: every committee meets A-2                          *)
(*   A2Form        "joint": A-2 as above (design); "share": only the faulty *)
(*                 share < 1/3 of realized weight, which does not give      *)
(*                 safety under an expected-weight quorum (oversized committee) *)
(*   PoPCheck      TRUE: aggregation keys need a proof of possession        *)
(*   KeyBindCheck  TRUE: one VRF key per token                              *)
(*   LivenessRule  TRUE: MissLimit missed steps leave the eligible set      *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Members,        \* membership tokens with weight (from IdentityWeight)
    Faulty,         \* faulty tokens (subset of Members)
    Weight,         \* [Members -> Nat \ {0}], capped weight
    Hashes,         \* candidate checkpoint blocks per step (siblings)
    NSteps,         \* number of checkpoint steps modelled
    CommitteeSize,  \* C: below this many eligible validators all vote (protocol 51,000)
    QuorumBps,      \* quorum share of expected committee weight in bps (protocol 6730)
    MinCommittee,   \* smallest committee that may finalize
    MissLimit,      \* consecutive missed steps before leaving the eligible set (24)
    MaxVrfKeys,
    KeyOf,          \* [Members -> key]: the holder's consensus key set (keyHolderOf inverse)
    KeyHolderCheck, \* TRUE: a key backs at most one holder (registry refuses a second binding)
    SeatCount,      \* TRUE: votes count seats won (design); FALSE: full member weight
    ExpectedW,      \* expected committee weight under self-selection (C weight units)
    StepSeconds,    \* checkpoint step length in seconds (owner Q6: 12); not used by the logic
    PerCandidate, FullSetRule, AssumeA2, A2Form, PoPCheck, KeyBindCheck, LivenessRule

UnitWeight == [m \in Members |-> 1]
\* Weights 1, 2 and 3 for the seat configs (Members are strings there).
SeatWeight == [m \in Members |-> CASE m = "m2" -> 2 [] m = "m3" -> 3 [] m = "f1" -> 3 [] OTHER -> 1]
\* One honest owner group holding institution weight 3; tokens weigh 1.
GroupWeight == [m \in Members |-> IF m = CHOOSE h \in Members \ Faulty : TRUE THEN 3 ELSE 1]
\* Key maps: one key per holder, or the faulty holders (a token and its owner group)
\* sharing one key (mutation).
DistinctKeys == [m \in Members |-> m]
SharedFaultyKey == [m \in Members |-> IF m \in Faulty THEN "kf" ELSE m]
KeyFree(m) == KeyHolderCheck => \A x \in Members \ {m} : KeyOf[x] # KeyOf[m]
\* Mixed weights 1 and 2 (INV-W2 range): the faulty members and one honest weigh 2.
MixedWeight == [m \in Members |-> IF m \in Faulty \/ m = CHOOSE h \in Members \ Faulty : TRUE THEN 2 ELSE 1]

ASSUME StepSeconds = 12

Steps == 1..NSteps
Honest == Members \ Faulty

RECURSIVE SumW(_)
SumW(S) == IF S = {} THEN 0 ELSE LET x == CHOOSE y \in S : TRUE IN Weight[x] + SumW(S \ {x})

\* Seat weight of X under seat assignment g.
RECURSIVE SeatW(_, _)
SeatW(g, X) == IF X = {} THEN 0 ELSE LET x == CHOOSE y \in X : TRUE IN g[x] + SeatW(g, X \ {x})
MaxWeight == CHOOSE w \in {Weight[m] : m \in Members} : \A m \in Members : Weight[m] <= w

\* More than two thirds of a weight w.
\* QuorumBps of a weight w, rounded up (owner 06:45Z: quorum 0.673 n).
QuorumOf(w) == (QuorumBps * w + 9999) \div 10000

VARIABLES
    cur,        \* current checkpoint step (0 before the first)
    comm,       \* [Steps \X Hashes -> SUBSET Members]: committee counting for (step, block)
    votes,      \* SUBSET (Members \X Steps \X Hashes): votes sent (or forged into aggregates)
    fin,        \* [Steps -> SUBSET Hashes]: finalized blocks per step
    blsKey,     \* [Members -> {"none", "pop", "rogue"}]
    vrfKeys,    \* [Members -> 0..MaxVrfKeys]
    missed,     \* [Members -> 0..MissLimit]: consecutive missed steps
    slashed,    \* [Members -> BOOLEAN]
    seats,      \* [Steps -> [Members -> Nat]]: seats each member won at the step
    selOK,      \* ghost: every committee met the full-set rule when drawn
    quor        \* [Steps -> Nat]: the step's quorum, fixed when the step begins

vars == <<cur, comm, votes, fin, blsKey, vrfKeys, missed, slashed, seats, selOK, quor>>

TypeOK ==
    /\ cur \in 0..NSteps
    /\ comm \in [Steps \X Hashes -> SUBSET Members]
    /\ votes \subseteq Members \X Steps \X Hashes
    /\ fin \in [Steps -> SUBSET Hashes]
    /\ blsKey \in [Members -> {"none", "pop", "rogue"}]
    /\ vrfKeys \in [Members -> 0..MaxVrfKeys]
    /\ missed \in [Members -> 0..MissLimit]
    /\ slashed \in [Members -> BOOLEAN]
    /\ seats \in [Steps -> [Members -> 0..MaxWeight]]
    /\ selOK \in BOOLEAN
    /\ quor \in [Steps -> Nat]

Eligible ==
    {m \in Members : /\ ~slashed[m] /\ blsKey[m] # "none" /\ vrfKeys[m] >= 1 /\ KeyFree(m)
                     /\ (LivenessRule => missed[m] < MissLimit)}

\* Weight a set X of step-s committee members counts for: seats won (design) or the
\* members' full weight (SeatCount = FALSE).
Counted(s, X) == IF SeatCount THEN SeatW(seats[s], X) ELSE SumW(X)

VotedAt(m, s) == \E h \in Hashes : <<m, s, h>> \in votes
Equivocated(m) == \E s \in Steps, h1, h2 \in Hashes : h1 # h2 /\ <<m, s, h1>> \in votes /\ <<m, s, h2>> \in votes

Init ==
    /\ cur = 0
    /\ comm = [x \in Steps \X Hashes |-> {}]
    /\ votes = {}
    /\ fin = [s \in Steps |-> {}]
    /\ blsKey = [m \in Members |-> IF m \in Honest THEN "pop" ELSE "none"]
    /\ vrfKeys = [m \in Members |-> 1]
    /\ missed = [m \in Members |-> 0]
    /\ slashed = [m \in Members |-> FALSE]
    /\ seats = [s \in Steps |-> [m \in Members |-> 0]]
    /\ selOK = TRUE
    /\ quor = [s \in Steps |-> 0]

\* Aggregation key registration (BLS12-381); a rogue key is possible only without PoP.
RegisterBls(m, kind) ==
    /\ blsKey[m] = "none"
    /\ kind \in {"pop"} \cup (IF ~PoPCheck /\ m \in Faulty THEN {"rogue"} ELSE {})
    /\ blsKey' = [blsKey EXCEPT ![m] = kind]
    /\ UNCHANGED <<cur, comm, votes, fin, vrfKeys, missed, slashed, seats, selOK, quor>>

\* A token binds a further VRF key (grinding surface, CRY-M2) only without the check.
AddVrfKey(m) ==
    /\ ~KeyBindCheck
    /\ vrfKeys[m] < MaxVrfKeys
    /\ vrfKeys' = [vrfKeys EXCEPT ![m] = @ + 1]
    /\ UNCHANGED <<cur, comm, votes, fin, blsKey, missed, slashed, seats, selOK, quor>>

\* Step s begins: the previous committee's non-voters miss a step, voters reset;
\* then the committee for s is drawn from the eligible set.
BeginStep ==
    /\ cur < NSteps
    /\ LET s == cur + 1
           prev == IF cur = 0 THEN {} ELSE UNION {comm[<<cur, h>>] : h \in Hashes}
           missed1 == [m \in Members |->
                         IF cur = 0 \/ m \notin prev THEN missed[m]
                         ELSE IF VotedAt(m, cur) THEN 0
                         ELSE IF missed[m] < MissLimit THEN missed[m] + 1 ELSE MissLimit]
           el1 == {m \in Members : /\ ~slashed[m] /\ blsKey[m] # "none" /\ vrfKeys[m] >= 1 /\ KeyFree(m)
                                   /\ (LivenessRule => missed1[m] < MissLimit)}
           full == Cardinality(el1) < CommitteeSize
           \* Quorum on expected weight: the eligible weight in the full-set regime.
           q == IF full THEN QuorumOf(SumW(el1)) ELSE QuorumOf(ExpectedW)
           \* Seat assignments: 1..Weight[m] seats for a selected member, 0 otherwise;
           \* all seats in the full-set regime (the whole set votes with full weight).
           Seats(S) == {g \in [Members -> 0..MaxWeight] :
                          \A m \in Members : IF m \in S
                                              THEN IF full THEN g[m] = Weight[m] ELSE 1 <= g[m] /\ g[m] <= Weight[m]
                                              ELSE g[m] = 0}
           Draw(S, g) == /\ S \subseteq el1
                         /\ Cardinality(S) >= MinCommittee
                         /\ AssumeA2 => IF A2Form = "joint"
                                       THEN SeatW(g, S) + SeatW(g, S \cap Faulty) < 2 * q
                                       ELSE 3 * SeatW(g, S \cap Faulty) < SeatW(g, S)
                         /\ (FullSetRule /\ full) => S = el1
       IN /\ missed' = missed1
          /\ cur' = s
          /\ quor' = [quor EXCEPT ![s] = q]
          /\ IF PerCandidate
               THEN \E f \in [Hashes -> SUBSET el1] :
                      \* per-candidate mutation (unit weights): every member holds its seats
                      /\ \A h \in Hashes : Draw(f[h], [m \in Members |-> IF m \in f[h] THEN Weight[m] ELSE 0])
                      /\ comm' = [x \in Steps \X Hashes |-> IF x[1] = s THEN f[x[2]] ELSE comm[x]]
                      /\ seats' = [seats EXCEPT ![s] = [m \in Members |-> Weight[m]]]
                      /\ selOK' = (selOK /\ \A h \in Hashes : (full => f[h] = el1))
               ELSE \E S \in SUBSET el1 : \E g \in Seats(S) :
                      /\ Draw(S, g)
                      /\ comm' = [x \in Steps \X Hashes |-> IF x[1] = s THEN S ELSE comm[x]]
                      /\ seats' = [seats EXCEPT ![s] = g]
                      /\ selOK' = (selOK /\ (full => S = el1))
    /\ UNCHANGED <<votes, fin, blsKey, vrfKeys, slashed>>

\* A committee member votes for a candidate of the current step. Honest members
\* sign at most one block per step (durable signed-vote record).
Vote(m, h) ==
    /\ cur >= 1
    /\ m \in comm[<<cur, h>>]
    /\ m \in Honest => ~VotedAt(m, cur)
    \* The signature counts for every committee holder backed by the same key.
    /\ votes' = votes \cup {<<x, cur, h>> : x \in {y \in comm[<<cur, h>>] : KeyOf[y] = KeyOf[m]}}
    /\ UNCHANGED <<cur, comm, fin, blsKey, vrfKeys, missed, slashed, seats, selOK, quor>>

\* A faulty member with a rogue aggregation key forges an aggregate for h that
\* verifies as if every committee member had signed it.
ForgeAggregate(f, h) ==
    /\ cur >= 1 /\ f \in Faulty /\ blsKey[f] = "rogue"
    /\ f \in comm[<<cur, h>>]
    /\ votes' = votes \cup {<<m, cur, h>> : m \in comm[<<cur, h>>]}
    /\ UNCHANGED <<cur, comm, fin, blsKey, vrfKeys, missed, slashed, seats, selOK, quor>>

\* A node finalizes h at the current step on a weight quorum of its committee.
Finalize(h) ==
    /\ cur >= 1
    /\ LET S == comm[<<cur, h>>]
       IN /\ Counted(cur, {m \in S : <<m, cur, h>> \in votes}) >= quor[cur]
    /\ fin' = [fin EXCEPT ![cur] = @ \cup {h}]
    /\ UNCHANGED <<cur, comm, votes, blsKey, vrfKeys, missed, slashed, seats, selOK, quor>>

\* Anyone submits two conflicting signatures of m at one step: slash (100%).
SubmitEvidence(m) ==
    /\ Equivocated(m) /\ ~slashed[m]
    /\ slashed' = [slashed EXCEPT ![m] = TRUE]
    /\ UNCHANGED <<cur, comm, votes, fin, blsKey, vrfKeys, missed, seats, selOK, quor>>

\* An inactive member votes again (a liveness vote) and rejoins the eligible set.
Rejoin(m) ==
    /\ missed[m] = MissLimit /\ ~slashed[m]
    /\ missed' = [missed EXCEPT ![m] = 0]
    /\ UNCHANGED <<cur, comm, votes, fin, blsKey, vrfKeys, slashed, seats, selOK, quor>>

Next ==
    \/ BeginStep
    \/ \E m \in Members, h \in Hashes : Vote(m, h)
    \/ \E f \in Faulty, h \in Hashes : ForgeAggregate(f, h)
    \/ \E h \in Hashes : Finalize(h)
    \/ \E m \in Members : SubmitEvidence(m) \/ Rejoin(m) \/ AddVrfKey(m)
    \/ \E m \in Members, k \in {"pop", "rogue"} : RegisterBls(m, k)

Spec == Init /\ [][Next]_vars
LiveSpec == Spec /\ \A m \in Members : WF_vars(SubmitEvidence(m))

-----------------------------------------------------------------------------
(* Invariants, named after the white paper tags *)

\* INV-C1: one committee per checkpoint step for every candidate, drawn from the
\* eligible set.
INV_C1 ==
    /\ \A s \in Steps, h1, h2 \in Hashes : comm[<<s, h1>>] = comm[<<s, h2>>]
    /\ selOK

\* INV-C1 full-set switch (owner 2026-11-30 06:45Z): while fewer than C validators
\* are eligible, every step's committee is the whole eligible set.
INV_C1_FullSet == selOK

\* INV-C2 hypothesis (owner Q14, 2026-11-30 05:20Z): every step's committee has
\* realized + faulty weight below twice the step's quorum (expected-weight quorum).
INV_C2_CommitteeBound ==
    \A s \in 1..cur, h \in Hashes :
        Counted(s, comm[<<s, h>>]) + Counted(s, comm[<<s, h>>] \cap Faulty) < 2 * quor[s]

\* INV-C2: no two conflicting checkpoints finalize at one step.
INV_C2 == \A s \in Steps : Cardinality(fin[s]) <= 1

\* INV-C3: any equivocation leads to slashing (liveness, under LiveSpec).
INV_C3 == \A m \in Members : Equivocated(m) ~> slashed[m]

\* INV-C4: every eligible member's aggregation key came with a proof of possession.
INV_C4 == \A m \in Eligible : blsKey[m] = "pop"

\* INV-C5: each token has exactly one bound VRF key.
INV_C5 == \A m \in Members : vrfKeys[m] = 1

\* INV-C5 (keyHolderOf, #548): no key backs two eligible weight holders, so no key's
\* weight is counted twice in a committee, the full-set count or the Q14 bound.
INV_C5_KeyOnce == \A m1, m2 \in Eligible : m1 # m2 => KeyOf[m1] # KeyOf[m2]

\* INV-C6: a member that missed MissLimit consecutive steps is not eligible.
INV_C6 == \A m \in Members : missed[m] >= MissLimit => m \notin Eligible

=============================================================================
