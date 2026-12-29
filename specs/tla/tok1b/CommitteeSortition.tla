-------------------------- MODULE CommitteeSortition --------------------------
(***************************************************************************)
(* TOK1B CONS-S2 C2-1 / C2-2: weighted private VRF self-selection of the   *)
(* checkpoint committee. Refines CommitteeFinality's BeginStep draw (T2-4,  *)
(* citrate-chain#515), which abstracts the committee as "any set meeting    *)
(* the bound", into the mechanism the node runs.                            *)
(*                                                                         *)
(* Owner 2026-11-30 06:45Z (Q6 = a): 12 s steps (StepSeconds), private VRF  *)
(* self-selection, expected committee size committee.committee_size =       *)
(* 51,000 weight units (salt-economics.toml), quorum 0.673 n, and ALL       *)
(* validators vote while the validator set's weight is below the committee  *)
(* size. Owner 2026-11-30 05:20Z Q14: the safety bound is realized + faulty *)
(* committee weight < 2 x quorum.                                           *)
(*                                                                         *)
(* Mechanism. Each eligible token m holds one VRF key (INV-C5), bound and   *)
(* frozen before the step's beacon is known. For step s with beacon b, m is *)
(* selected iff Vrf(key, b) / R < CommitteeSize x w(m) / W (W = eligible    *)
(* weight), i.e. with probability proportional to its capped weight; any    *)
(* node checks the selection from the published VRF proof (INV-C1). While   *)
(* W < CommitteeSize the committee is the whole eligible set. The quorum is *)
(* fixed when the step begins from the EXPECTED weight (CommitteeSize, or W *)
(* in the full-set regime), never from the realized committee: finalization *)
(* needs signed x QuorumDen > Ref x QuorumNum (strict, as salt-economics    *)
(* states for quorum_num / quorum_den).                                     *)
(*                                                                         *)
(* Vrf is a fixed table (a deterministic stand-in for the random oracle on  *)
(* the small model). The beacon is chosen by the environment, i.e. the      *)
(* worst case over beacons, so nothing here assumes the beacon is fair;     *)
(* what the spec does need is that keys cannot change after the beacon.     *)
(*                                                                         *)
(* Seats (lead decision, owner-delegated, 2026-11-30, from TOK-CONS3's    *)
(* C3-2 simulation, citrate-simulation#9): the committee is CommitteeSize   *)
(* WEIGHT-UNIT seats. Each of m's w(m) weight units is drawn on its own     *)
(* with probability CommitteeSize / W (VRF over key, beacon and unit index), *)
(* m wins Seats(m) seats, and its vote counts Seats(m), never w(m). Counting *)
(* a selected member's full weight (the earlier member-weighted rule) gives  *)
(* realized weight about 1.151 C and fails Q14 at 30% faulty in the sim;    *)
(* TLC cannot see that probability, but it does see the counting rule:      *)
(* INV_SeatCounting fails under SeatCount = FALSE with non-unit weights     *)
(* (_memberweight.negative).                                                *)
(*                                                                         *)
(* Modes (mutation switches for the negative configs):                     *)
(*   SeatCount    TRUE: votes count seats won (design); FALSE: a member     *)
(*                selected with probability C x w / W counts its full w     *)
(*   KeyFreeze    TRUE: selection uses the key frozen at the step's start;  *)
(*                FALSE: a member may rotate its VRF key after seeing the  *)
(*                beacon and vote with whichever key selects it (grinding)  *)
(*   FullSetRule  TRUE: all validators vote while W < CommitteeSize         *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    Members, Faulty, Weight,
    Keys,           \* VRF key ids a member may bind (one at a time)
    Beacons,        \* possible beacon values per step
    R,              \* VRF output range 0..R-1
    Hashes, NSteps,
    CommitteeSize,  \* salt-economics committee.committee_size (protocol: 51,000)
    QuorumNum, QuorumDen, \* quorum fraction (protocol: 673 / 1000, owner 06:45Z)
    StepSeconds,    \* 12 (owner Q6); not used by the logic
    KeyFreeze, FullSetRule, SeatCount

ASSUME StepSeconds = 12
ASSUME QuorumNum < QuorumDen

UnitWeight == [m \in Members |-> 1]
\* Non-unit weights (1 and 2, the INV-W2 range): the faulty members and one honest weigh 2.
MixedWeight == [m \in Members |-> IF m \in Faulty \/ m = CHOOSE h \in Members \ Faulty : TRUE THEN 2 ELSE 1]
Steps == 1..NSteps
Honest == Members \ Faulty

RECURSIVE SumW(_)
SumW(S) == IF S = {} THEN 0 ELSE LET x == CHOOSE y \in S : TRUE IN Weight[x] + SumW(S \ {x})

W == SumW(Members)

FullSet == FullSetRule /\ W < CommitteeSize

\* Deterministic stand-in for the VRF output of key k on beacon b.
Vrf(k, b, u) == (k * 5 + b * 3 + u * 7 + 1) % R

\* Weight-unit seats: unit u of m is drawn iff Vrf(k, b, u) / R < CommitteeSize / W.
DrawnUnits(m, k, b) ==
    IF FullSet THEN 1..Weight[m] ELSE {u \in 1..Weight[m] : Vrf(k, b, u) * W < CommitteeSize * R}
\* The member-weighted rule (negative only): one draw with probability C x w / W.
MemberDrawn(m, k, b) == FullSet \/ Vrf(k, b, 0) * W < CommitteeSize * Weight[m] * R

\* What m's vote counts at a step with key k and beacon b.
Counted(m, k, b) ==
    IF SeatCount THEN Cardinality(DrawnUnits(m, k, b))
    ELSE IF MemberDrawn(m, k, b) THEN Weight[m] ELSE 0

Selects(m, k, b) == Counted(m, k, b) > 0

\* The weight the quorum is measured against: expected committee weight, or W in the full set.
Ref == IF FullSet THEN W ELSE CommitteeSize
HasQuorum(w) == w * QuorumDen > Ref * QuorumNum
\* Least weight that meets the quorum.
QuorumW == (Ref * QuorumNum) \div QuorumDen + 1

VARIABLES
    cur,      \* current step
    key,      \* [Members -> Keys]: current VRF key
    beacon,   \* [Steps -> Beacons \cup {-1}]
    comm,     \* [Steps -> SUBSET Members]: committee from the keys frozen at the step's start
    seats,    \* [Steps -> [Members -> Nat]]: what each member's vote counts at the step
    keyAt,    \* [Steps -> [Members -> Keys]]: the keys in force when the step's beacon was revealed
    votes,    \* SUBSET (Members \X Steps \X Hashes)
    fin       \* [Steps -> SUBSET Hashes]

vars == <<cur, key, beacon, comm, seats, keyAt, votes, fin>>

TypeOK ==
    /\ cur \in 0..NSteps
    /\ key \in [Members -> Keys]
    /\ beacon \in [Steps -> Beacons \cup {-1}]
    /\ comm \in [Steps -> SUBSET Members]
    /\ seats \in [Steps -> [Members -> Nat]]
    /\ keyAt \in [Steps -> [Members -> Keys]]
    /\ votes \subseteq Members \X Steps \X Hashes
    /\ fin \in [Steps -> SUBSET Hashes]

\* Seats counted for a set of members at step s.
RECURSIVE SumSeatsR(_, _)
SumSeatsR(S, s) == IF S = {} THEN 0 ELSE LET x == CHOOSE y \in S : TRUE IN seats[s][x] + SumSeatsR(S \ {x}, s)
SumSeats(S, s) == SumSeatsR(S, s)

Init ==
    /\ cur = 0
    /\ key \in [Members -> Keys]
    /\ beacon = [s \in Steps |-> -1]
    /\ comm = [s \in Steps |-> {}]
    /\ seats = [s \in Steps |-> [m \in Members |-> 0]]
    /\ keyAt = [s \in Steps |-> key]
    /\ votes = {}
    /\ fin = [s \in Steps |-> {}]

\* The beacon is revealed; the committee follows from the keys bound at that moment.
BeginStep ==
    /\ cur < NSteps
    /\ \E b \in Beacons :
         /\ beacon' = [beacon EXCEPT ![cur + 1] = b]
         /\ comm' = [comm EXCEPT ![cur + 1] = {m \in Members : Selects(m, key[m], b)}]
         /\ seats' = [seats EXCEPT ![cur + 1] = [m \in Members |-> Counted(m, key[m], b)]]
    /\ keyAt' = [keyAt EXCEPT ![cur + 1] = key]
    /\ cur' = cur + 1
    /\ UNCHANGED <<key, votes, fin>>

\* A faulty member rotates its VRF key (honest members keep theirs).
RotateKey(m, k) ==
    /\ m \in Faulty /\ k # key[m]
    /\ key' = [key EXCEPT ![m] = k]
    /\ UNCHANGED <<cur, beacon, comm, seats, keyAt, votes, fin>>

\* Who may vote at the current step: with KeyFreeze, the committee fixed at the
\* step's start; without it, whoever the CURRENT key selects.
MayVote(m) ==
    IF KeyFreeze THEN m \in comm[cur] ELSE Selects(m, key[m], beacon[cur])

Vote(m, h) ==
    /\ cur >= 1 /\ MayVote(m)
    /\ m \in Honest => ~(\E h2 \in Hashes : <<m, cur, h2>> \in votes)
    /\ votes' = votes \cup {<<m, cur, h>>}
    /\ UNCHANGED <<cur, key, beacon, comm, seats, keyAt, fin>>

Finalize(h) ==
    /\ cur >= 1
    /\ HasQuorum(SumSeats({m \in Members : <<m, cur, h>> \in votes}, cur))
    /\ fin' = [fin EXCEPT ![cur] = @ \cup {h}]
    /\ UNCHANGED <<cur, key, beacon, comm, seats, keyAt, votes>>

Next ==
    \/ BeginStep
    \/ \E m \in Members, k \in Keys : RotateKey(m, k)
    \/ \E m \in Members, h \in Hashes : Vote(m, h)
    \/ \E h \in Hashes : Finalize(h)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Invariants *)

\* INV-C1 (verifiable self-selection): every vote cast at step s is by a member the
\* frozen-key VRF selected for s, so any node can check it from the proof.
INV_C1_Verifiable == \A v \in votes : v[1] \in comm[v[2]]

\* Full-set rule (owner 06:45Z): while W < CommitteeSize every validator is on the committee.
INV_FullSet == \A s \in 1..cur : (W < CommitteeSize) => comm[s] = Members

\* Full-set liveness: while W < CommitteeSize the whole set can reach the quorum. Without
\* the rule the quorum stays at 0.673 x CommitteeSize, which a small set can never sign.
INV_FullSetLive == (W < CommitteeSize) => QuorumW <= W

\* The quorum is strictly more than two thirds of the reference weight.
INV_QuorumAboveTwoThirds == 3 * QuorumW > 2 * Ref

\* Q14 bound for step s: realized + faulty committee weight < 2 x quorum.
Bound(s) == SumSeats(comm[s], s) + SumSeats(comm[s] \cap Faulty, s) < 2 * QuorumW

\* INV-C2 under the Q14 bound: no two conflicting checkpoints finalize at one step.
INV_C2_UnderBound == \A s \in 1..cur : Bound(s) => Cardinality(fin[s]) <= 1

\* Seat counting (lead decision from sim#9): a vote counts exactly the weight units its
\* signer's frozen key drew at the step, never the signer's whole weight.
INV_SeatCounting == \A s \in 1..cur, m \in Members :
    seats[s][m] = Cardinality(DrawnUnits(m, keyAt[s][m], beacon[s]))

\* Without the Q14 bound (used only by the _bound negative, which expects a violation).
INV_C2_Unconditional == \A s \in Steps : Cardinality(fin[s]) <= 1

=============================================================================
