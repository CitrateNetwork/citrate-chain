------------------------- MODULE EquivocationSlashing -------------------------
(***************************************************************************)
(* TOK1B CONS-S2 C2-4. The equivocation evidence transaction and slashing. *)
(* Refines the abstract SubmitEvidence action of CommitteeFinality (T2-4,  *)
(* citrate-chain#515) down to the accounting the contract must do.        *)
(* Source: white paper v0.4 G.3 and H (INV-C3, INV-G2, INV-G3, INV-G5);   *)
(* planset 04_FEATURES_BDD F3 "Equivocation is slashed automatically";     *)
(* v1 precedent: contracts/src/ValidatorRegistry.sol submitEquivocation   *)
(* (UNBOND_PERIOD + EVIDENCE_WINDOW exit lock, reporter bounty).           *)
(*                                                                         *)
(* A token signs at most one block per step if honest; a faulty token may  *)
(* sign several. Anyone may submit two signatures of one token as         *)
(* evidence. A valid piece of evidence slashes the token's self-stake      *)
(* (100%, part of it optionally to the reporter), returns its granted      *)
(* stake to the node grant pool, suspends the token from validation and    *)
(* bans the identity from new grants. A token may ask to exit. It keeps    *)
(* signing until its last committee ends (ExitLag steps after the request: *)
(* the end of the last epoch whose snapshot contains it, checkpoint.rs      *)
(* epoch snapshots), so the unbonding clock starts there, at exitEff, and  *)
(* the stake is released UnbondDelay steps later (TOK-REV-7 P1 on #547).    *)
(*                                                                         *)
(* Assumption (timely evidence, synchrony): an equivocation at step s is   *)
(* submitted no later than step s + EvidenceWindow; BeginStep cannot pass  *)
(* that point while it is unsubmitted. Fairness (for INV_C3): submission   *)
(* is weakly fair; anyone may submit.                                      *)
(*                                                                         *)
(* Modes (mutation switches for the negative configs):                     *)
(*   SigCheck       TRUE: both signatures must exist (were really signed)  *)
(*   SameStepCheck  TRUE: both signatures name the same step               *)
(*   GrantToPool    TRUE: slashed granted stake returns to the pool        *)
(*   RegrantCheck   TRUE: a slashed identity can never get a new grant     *)
(*   UnbondFromRequest FALSE: the clock starts at exitEff (design); TRUE:  *)
(*                 at the exit request, while the token still signs        *)
(* UnbondDelay > EvidenceWindow is the design rule; the _unbond negative   *)
(* sets them equal.                                                        *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Members,        \* membership tokens (each with one bound validator key, INV-C5)
    Faulty,         \* faulty tokens (subset of Members)
    Hashes,         \* candidate blocks per step
    NSteps,
    SelfStake,      \* [Members -> Nat]: self-stake at genesis of the model
    GrantAmt,       \* granted stake per grant (NodeGrantPool)
    PoolInit,       \* grant pool balance after the initial grants
    BountyPct,      \* reporter share of slashed SELF-stake, percent (0 = none)
    EvidenceWindow, \* steps within which evidence must land
    UnbondDelay,    \* steps between exitEff and the stake release
    ExitLag,        \* steps a token keeps signing after its exit request (last committee)
    SigCheck, SameStepCheck, GrantToPool, RegrantCheck, UnbondFromRequest

Steps == 1..NSteps
Honest == Members \ Faulty

\* Model value for SelfStake (cfg files cannot hold functions): 2 units each.
SelfTwo == [m \in Members |-> 2]

RECURSIVE SumF(_, _)
SumF(f, S) == IF S = {} THEN 0 ELSE LET x == CHOOSE y \in S : TRUE IN f[x] + SumF(f, S \ {x})

Total == SumF(SelfStake, Members) + Cardinality(Members) * GrantAmt + PoolInit

VARIABLES
    cur,          \* current step (0 before the first)
    signed,       \* SUBSET (Members \X Steps \X Hashes): signatures in existence
    status,       \* [Members -> {"active", "exiting", "exited", "slashed"}]
    exitEff,      \* [Members -> Nat]: exit request step + ExitLag (end of its last committee)
    self,         \* [Members -> Nat]: slashable self-stake
    granted,      \* [Members -> Nat]: granted stake held for the token
    pool,         \* node grant pool balance
    burned,       \* slashed self-stake destroyed
    bounty,       \* slashed self-stake paid to reporters
    withdrawn,    \* [Members -> Nat]: self-stake released to the operator
    banned,       \* [Members -> BOOLEAN]: identity barred from new grants
    grantPaidOut, \* ghost: granted stake that went anywhere but the pool
    escaped       \* ghost: [Members -> Nat], self-stake withdrawn AFTER the token equivocated

vars == <<cur, signed, status, exitEff, self, granted, pool, burned, bounty,
          withdrawn, banned, grantPaidOut, escaped>>

EquivAt(m, s) == \E h1, h2 \in Hashes : h1 # h2 /\ <<m, s, h1>> \in signed /\ <<m, s, h2>> \in signed
Equivocated(m) == \E s \in Steps : EquivAt(m, s)

TypeOK ==
    /\ cur \in 0..NSteps
    /\ signed \subseteq Members \X Steps \X Hashes
    /\ status \in [Members -> {"active", "exiting", "exited", "slashed"}]
    /\ exitEff \in [Members -> 0..(NSteps + ExitLag)]
    /\ self \in [Members -> Nat] /\ granted \in [Members -> Nat]
    /\ withdrawn \in [Members -> Nat] /\ banned \in [Members -> BOOLEAN]
    /\ pool \in Nat /\ burned \in Nat /\ bounty \in Nat /\ grantPaidOut \in Nat
    /\ escaped \in [Members -> Nat]

Init ==
    /\ cur = 0
    /\ signed = {}
    /\ status = [m \in Members |-> "active"]
    /\ exitEff = [m \in Members |-> 0]
    /\ self = SelfStake
    /\ granted = [m \in Members |-> GrantAmt]
    /\ pool = PoolInit
    /\ burned = 0 /\ bounty = 0 /\ grantPaidOut = 0
    /\ withdrawn = [m \in Members |-> 0]
    /\ banned = [m \in Members |-> FALSE]
    /\ escaped = [m \in Members |-> 0]

\* Timely evidence: no step begins past the window of an unsubmitted equivocation.
BeginStep ==
    /\ cur < NSteps
    /\ \A m \in Members, s \in Steps :
          (EquivAt(m, s) /\ status[m] # "slashed") => cur + 1 <= s + EvidenceWindow
    /\ cur' = cur + 1
    /\ UNCHANGED <<signed, status, exitEff, self, granted, pool, burned, bounty,
                   withdrawn, banned, grantPaidOut, escaped>>

\* Only an active token signs; an honest one signs at most one block per step.
Sign(m, h) ==
    /\ cur >= 1
    /\ status[m] = "active" \/ (status[m] = "exiting" /\ cur <= exitEff[m])
    /\ m \in Honest => ~(\E h2 \in Hashes : <<m, cur, h2>> \in signed)
    /\ signed' = signed \cup {<<m, cur, h>>}
    /\ UNCHANGED <<cur, status, exitEff, self, granted, pool, burned, bounty,
                   withdrawn, banned, grantPaidOut, escaped>>

RequestExit(m) ==
    /\ status[m] = "active"
    /\ status' = [status EXCEPT ![m] = "exiting"]
    /\ exitEff' = [exitEff EXCEPT ![m] = cur + ExitLag]
    /\ UNCHANGED <<cur, signed, self, granted, pool, burned, bounty, withdrawn,
                   banned, grantPaidOut, escaped>>

\* Release after the unbond delay: self-stake to the operator, grant to the pool (INV-G2).
Withdraw(m) ==
    /\ status[m] = "exiting"
    /\ cur >= (IF UnbondFromRequest THEN exitEff[m] - ExitLag ELSE exitEff[m]) + UnbondDelay
    /\ withdrawn' = [withdrawn EXCEPT ![m] = @ + self[m]]
    /\ pool' = pool + granted[m]
    /\ self' = [self EXCEPT ![m] = 0]
    /\ granted' = [granted EXCEPT ![m] = 0]
    /\ status' = [status EXCEPT ![m] = "exited"]
    /\ escaped' = [escaped EXCEPT ![m] = @ + (IF Equivocated(m) THEN self[m] ELSE 0)]
    /\ UNCHANGED <<cur, signed, exitEff, burned, bounty, banned, grantPaidOut>>

\* The evidence transaction: two signatures (m, s1, h1), (m, s2, h2) of token m.
Valid(m, s1, h1, s2, h2) ==
    /\ h1 # h2
    /\ SameStepCheck => s1 = s2
    /\ SigCheck => (<<m, s1, h1>> \in signed /\ <<m, s2, h2>> \in signed)
    /\ cur <= s1 + EvidenceWindow
    /\ status[m] # "slashed"

SubmitEvidence(m, s1, h1, s2, h2) ==
    /\ cur >= 1
    /\ Valid(m, s1, h1, s2, h2)
    /\ LET b == (self[m] * BountyPct) \div 100
           g == granted[m]
       IN /\ bounty' = bounty + b + (IF GrantToPool THEN 0 ELSE g)
          /\ burned' = burned + self[m] - b
          /\ pool' = IF GrantToPool THEN pool + g ELSE pool
          /\ grantPaidOut' = IF GrantToPool THEN grantPaidOut ELSE grantPaidOut + g
    /\ self' = [self EXCEPT ![m] = 0]
    /\ granted' = [granted EXCEPT ![m] = 0]
    /\ status' = [status EXCEPT ![m] = "slashed"]
    /\ banned' = [banned EXCEPT ![m] = TRUE]
    /\ UNCHANGED <<cur, signed, exitEff, withdrawn, escaped>>

\* A new grant to a token that left (or, without the check, one that was slashed).
Regrant(m) ==
    /\ status[m] \in {"exited", "slashed"} /\ pool >= GrantAmt /\ GrantAmt > 0
    /\ RegrantCheck => ~banned[m]
    /\ granted' = [granted EXCEPT ![m] = @ + GrantAmt]
    /\ pool' = pool - GrantAmt
    /\ status' = [status EXCEPT ![m] = "active"]
    /\ UNCHANGED <<cur, signed, exitEff, self, burned, bounty, withdrawn, banned, grantPaidOut, escaped>>

Next ==
    \/ BeginStep
    \/ \E m \in Members, h \in Hashes : Sign(m, h)
    \/ \E m \in Members : RequestExit(m) \/ Withdraw(m) \/ Regrant(m)
    \/ \E m \in Members, s1, s2 \in Steps, h1, h2 \in Hashes : SubmitEvidence(m, s1, h1, s2, h2)

Spec == Init /\ [][Next]_vars
LiveSpec == Spec /\ \A m \in Members :
    WF_vars(\E s1, s2 \in Steps, h1, h2 \in Hashes : SubmitEvidence(m, s1, h1, s2, h2))

-----------------------------------------------------------------------------
(* Invariants *)

\* Every grain is in exactly one place (INV-S3 restricted to this module).
Conservation ==
    SumF(self, Members) + SumF(granted, Members) + SumF(withdrawn, Members)
        + pool + burned + bounty = Total

\* Evidence is sound: a token that follows the one-vote-per-step rule is never slashed.
HonestNeverSlashed == \A m \in Honest : status[m] # "slashed"

\* INV-G3: slashed granted stake returns to the pool, never paid out; a reporter
\* bounty, if any, comes from self-stake only.
INV_G3 == grantPaidOut = 0

\* INV-G5 + suspension: a slashed identity holds no stake, gets no new grant and
\* never validates again.
INV_G5 == \A m \in Members : banned[m] => (status[m] = "slashed" /\ granted[m] = 0 /\ self[m] = 0)

\* No escape: self-stake is never withdrawn after its token equivocated (needs
\* UnbondDelay > EvidenceWindow). A stake withdrawn on an honest exit before a
\* later re-grant and equivocation is not an escape (first TLC run's trace).
NoEscape == \A m \in Members : escaped[m] = 0

\* INV-C3: any equivocation leads to slashing (liveness, under LiveSpec).
INV_C3 == \A m \in Members : Equivocated(m) ~> (status[m] = "slashed")

=============================================================================
