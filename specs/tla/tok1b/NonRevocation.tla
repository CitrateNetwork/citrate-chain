---------------------------- MODULE NonRevocation ----------------------------
(***************************************************************************)
(* TOK1B ID-S3 I3-8: non-revocation re-proof, lapse and payout quarantine. *)
(* Refines the payout and revocation half of AttestorRegistry (T2-3) for   *)
(* the Semaphore-unchanged design (I3-1): revocation replaces the          *)
(* attestor's root with one where the leaf is zero; a replaced root stays  *)
(* acceptable for G time units and dates an attestation at its replacement *)
(* time; weight lasts D after the attestation date; payouts need an        *)
(* attestation dated strictly after the latest revocation.                 *)
(* Code: contracts/src/identity/zk/CitrateMembershipVerifier.sol (asOf,    *)
(* rootGrace) and NonRevocationReproof.sol (attestedUntil, isAttested,     *)
(* isPayoutEligible, StaleReproof). The ZK proof is the predicate          *)
(* "t \in roots[i].members"; circuit soundness is the audit's job.         *)
(* Flags turn single code checks off for the negative configs. Finding:   *)
(* GraceCheck is NOT needed for INV_I7 (dating at replacement is); TLC     *)
(* passes with it off. It bounds proof freshness only.                     *)
(***************************************************************************)
EXTENDS Integers

CONSTANTS Tokens, D, G, MaxTime, MaxRoots,
          GraceCheck,    \* verifier: replaced root only inside the grace window
          DateAtNow,     \* BUG flag: date a replaced-root proof at now, not at replacement
          StrictPayout,  \* payout needs asOf > lastRevocationAt (not >=)
          NoRegress,     \* reprove never moves asOf backwards
          ZeroLeaf       \* attestor: revocation posts a root WITHOUT the revoked leaf

Cur == -1          \* supAt of the current root
NotRevoked == -1

VARIABLES now, roots, nroots, asOf, revokedAt, lastRev, paidRevoked
vars == <<now, roots, nroots, asOf, revokedAt, lastRev, paidRevoked>>

TypeOK ==
    /\ now \in 0..MaxTime
    /\ nroots \in 1..MaxRoots
    /\ asOf \in [Tokens -> 0..MaxTime]
    /\ revokedAt \in [Tokens -> {NotRevoked} \cup 0..MaxTime]
    /\ lastRev \in {NotRevoked} \cup 0..MaxTime
    /\ paidRevoked \in BOOLEAN

Init ==
    /\ now = 0
    /\ nroots = 1
    /\ roots = [i \in 1..MaxRoots |->
                  IF i = 1 THEN [members |-> Tokens, supAt |-> Cur]
                           ELSE [members |-> {}, supAt |-> Cur]]
    /\ asOf = [t \in Tokens |-> 0]          \* every token minted at time 0
    /\ revokedAt = [t \in Tokens |-> NotRevoked]
    /\ lastRev = NotRevoked
    /\ paidRevoked = FALSE

Revoked(t) == revokedAt[t] # NotRevoked
Attested(t) == now < asOf[t] + D             \* isAttested: weight > 0
Current == roots[nroots]

\* The attestor posts a new root; the current one is replaced at `now`.
NewRoot(m) ==
    /\ nroots < MaxRoots
    /\ roots' = [roots EXCEPT ![nroots].supAt = now,
                              ![nroots + 1] = [members |-> m, supAt |-> Cur]]
    /\ nroots' = nroots + 1

Revoke(t) ==
    /\ ~Revoked(t)
    /\ NewRoot(IF ZeroLeaf THEN Current.members \ {t} ELSE Current.members)
    /\ revokedAt' = [revokedAt EXCEPT ![t] = now]
    /\ lastRev' = now
    /\ UNCHANGED <<now, asOf, paidRevoked>>

Commit ==                                   \* an add batch: same live members
    /\ NewRoot(Current.members)
    /\ UNCHANGED <<now, asOf, revokedAt, lastRev, paidRevoked>>

Acceptable(i) == roots[i].supAt = Cur \/ ~GraceCheck \/ now - roots[i].supAt < G
DatedAt(i) == IF roots[i].supAt = Cur \/ DateAtNow THEN now ELSE roots[i].supAt

Reprove(t, i) ==
    /\ i \in 1..nroots
    /\ t \in roots[i].members               \* the membership proof
    /\ Acceptable(i)
    /\ NoRegress => DatedAt(i) >= asOf[t]
    /\ asOf' = [asOf EXCEPT ![t] = DatedAt(i)]
    /\ UNCHANGED <<now, roots, nroots, revokedAt, lastRev, paidRevoked>>

PayoutOK(t) ==
    /\ Attested(t)
    /\ IF StrictPayout THEN asOf[t] > lastRev ELSE asOf[t] >= lastRev

Payout(t) ==
    /\ PayoutOK(t)
    /\ paidRevoked' = (paidRevoked \/ Revoked(t))
    /\ UNCHANGED <<now, roots, nroots, asOf, revokedAt, lastRev>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<roots, nroots, asOf, revokedAt, lastRev, paidRevoked>>

Next ==
    \/ Tick
    \/ Commit
    \/ \E t \in Tokens : Revoke(t) \/ Payout(t) \/ \E i \in 1..MaxRoots : Reprove(t, i)

Spec == Init /\ [][Next]_vars

\* INV-I7 / INV-W1: a revocation reaches weight within D.
INV_I7 == \A t \in Tokens : (Revoked(t) /\ now >= revokedAt[t] + D) => ~Attested(t)
\* INV-I5 (payout half): no fee, grant or beta payout to a revoked credential.
INV_I5_Payout == ~paidRevoked
\* An attestation is never dated after the time it was made.
INV_AsOfPast == \A t \in Tokens : asOf[t] <= now
=============================================================================
