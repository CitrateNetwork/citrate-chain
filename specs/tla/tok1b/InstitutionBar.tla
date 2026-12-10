---------------------------- MODULE InstitutionBar ----------------------------
(***************************************************************************)
(* TOK1B CONS-S1 C1-3: the equivocation bar on an institution owner group *)
(* (ValidatorRegistryV2.institutionSlashed). Overall lead's decision      *)
(* (owner-delegated), 2026-11-30: an equivocating institution key bars    *)
(* its owner group from binding a new key set; the bar is lifted ONLY by  *)
(* a passed governance proposal of class Parameter or Attestor (sealed    *)
(* ballot), after the 14-day timelock, with at least the 20% quorum,      *)
(* naming the group and citing the evidence record that barred it. It is  *)
(* never lifted automatically or by time, and lifting never restores      *)
(* slashed stake or the old keys.                                         *)
(*                                                                         *)
(* Mutation switches for the negative configs:                            *)
(*   AutoLiftAfter  0 = off (design); k > 0 lets time alone lift the bar   *)
(*                  k steps after it was set (_autolift.negative.cfg)      *)
(*   LiftClasses    the proposal classes the registry accepts; adding     *)
(*                  "General" is the _general.negative.cfg mutation        *)
(*   CheckEvidence  TRUE = a lift must cite the barring evidence (design)  *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Groups, Evidence, Classes, LiftClasses, Timelock, QuorumBps, MaxTime,
          AutoLiftAfter, CheckEvidence

ASSUME LiftClasses \subseteq Classes
ASSUME Timelock \in Nat /\ QuorumBps \in 0..10000 /\ MaxTime \in Nat /\ AutoLiftAfter \in Nat

NoEvidence == "none"
NoLift == [how |-> "none", cls |-> "none", cited |-> "none", barredWith |-> "none", delay |-> 0, quorum |-> 0]
Designed == {"Parameter", "Attestor"}

VARIABLES now, barred, barEv, barAt, keysLive, keysBurned, stakeBurned, lastLift

vars == <<now, barred, barEv, barAt, keysLive, keysBurned, stakeBurned, lastLift>>

\* The last lift of each group ("none" before any); one record per group keeps the state finite
\* and small while every lift is still checked when it happens.
Lift == [how : {"none", "governance", "time"}, cls : Classes \cup {"none"},
         cited : Evidence \cup {NoEvidence}, barredWith : Evidence \cup {NoEvidence},
         delay : 0..MaxTime, quorum : 0..10000]

TypeOK ==
    /\ now \in 0..MaxTime
    /\ barred \in [Groups -> BOOLEAN]
    /\ barEv \in [Groups -> Evidence \cup {NoEvidence}]
    /\ barAt \in [Groups -> 0..MaxTime]
    /\ keysLive \in [Groups -> BOOLEAN]
    /\ keysBurned \in [Groups -> SUBSET Evidence]
    /\ stakeBurned \in [Groups -> BOOLEAN]
    /\ lastLift \in [Groups -> Lift]

Init ==
    /\ now = 0
    /\ barred = [g \in Groups |-> FALSE]
    /\ barEv = [g \in Groups |-> NoEvidence]
    /\ barAt = [g \in Groups |-> 0]
    /\ keysLive = [g \in Groups |-> TRUE]
    /\ keysBurned = [g \in Groups |-> {}]
    /\ stakeBurned = [g \in Groups |-> FALSE]
    /\ lastLift = [g \in Groups |-> NoLift]

\* Accepted equivocation evidence e against group g's key set (submitEquivocation).
Slash(g, e) ==
    /\ ~barred[g]
    /\ keysLive[g]
    /\ barred' = [barred EXCEPT ![g] = TRUE]
    /\ barEv' = [barEv EXCEPT ![g] = e]
    /\ barAt' = [barAt EXCEPT ![g] = now]
    /\ keysLive' = [keysLive EXCEPT ![g] = FALSE]
    /\ keysBurned' = [keysBurned EXCEPT ![g] = @ \cup {e}]
    /\ stakeBurned' = [stakeBurned EXCEPT ![g] = TRUE]
    /\ UNCHANGED <<now, lastLift>>

\* The group binds a new key set (refused while barred).
Rebind(g) ==
    /\ ~barred[g]
    /\ ~keysLive[g]
    /\ keysLive' = [keysLive EXCEPT ![g] = TRUE]
    /\ UNCHANGED <<now, barred, barEv, barAt, keysBurned, stakeBurned, lastLift>>

\* liftInstitutionBar by the governor executing a passed proposal of class c, passed at
\* time p (so the timelock delay is now - p), with quorum q, citing evidence e.
GovLift(g, c, e, p, q) ==
    /\ barred[g]
    /\ c \in LiftClasses
    /\ p <= now /\ now - p >= Timelock
    /\ q >= QuorumBps
    /\ CheckEvidence => e = barEv[g]
    /\ barred' = [barred EXCEPT ![g] = FALSE]
    /\ lastLift' = [lastLift EXCEPT ![g] = [how |-> "governance", cls |-> c, cited |-> e,
                             barredWith |-> barEv[g], delay |-> now - p, quorum |-> q]]
    /\ barEv' = [barEv EXCEPT ![g] = NoEvidence]
    /\ UNCHANGED <<now, barAt, keysLive, keysBurned, stakeBurned>>

\* Mutation only: time alone lifts the bar.
TimeLift(g) ==
    /\ AutoLiftAfter > 0
    /\ barred[g]
    /\ now - barAt[g] >= AutoLiftAfter
    /\ barred' = [barred EXCEPT ![g] = FALSE]
    /\ lastLift' = [lastLift EXCEPT ![g] = [how |-> "time", cls |-> "none", cited |-> NoEvidence,
                             barredWith |-> barEv[g], delay |-> 0, quorum |-> 0]]
    /\ barEv' = [barEv EXCEPT ![g] = NoEvidence]
    /\ UNCHANGED <<now, barAt, keysLive, keysBurned, stakeBurned>>

Tick == now < MaxTime /\ now' = now + 1 /\ UNCHANGED <<barred, barEv, barAt, keysLive, keysBurned, stakeBurned, lastLift>>

Next ==
    \/ \E g \in Groups, e \in Evidence : Slash(g, e)
    \/ \E g \in Groups : Rebind(g)
    \/ \E g \in Groups, c \in Classes, e \in Evidence, p \in 0..MaxTime, q \in {QuorumBps - 1, QuorumBps} :
           GovLift(g, c, e, p, q)
    \/ \E g \in Groups : TimeLift(g)
    \/ Tick

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Every lift is a governance lift of a designed class, after the timelock, with quorum,
\* citing the evidence that barred the group.
INV_BarLiftOnlyByGovernance ==
    \A g \in Groups : LET l == lastLift[g] IN l.how # "none" =>
        /\ l.how = "governance"
        /\ l.cls \in Designed
        /\ l.delay >= Timelock
        /\ l.quorum >= QuorumBps
        /\ l.cited = l.barredWith

\* A barred group never holds a live key set.
INV_BarredHasNoKeys == \A g \in Groups : barred[g] => ~keysLive[g]

\* Lifting restores nothing: burned stake stays burned, burned keys stay burned.
INV_NothingRestored == \A g \in Groups : (keysBurned[g] # {}) => stakeBurned[g]
=============================================================================
