---------------------------- MODULE NonRevocation ----------------------------
(***************************************************************************)
(* TOK1B ID-S3 I3-8: non-revocation re-proof, lapse, payout quarantine and *)
(* attestor migration. Refines the payout and revocation half of           *)
(* AttestorRegistry (T2-3) for the Semaphore-unchanged design (I3-1):      *)
(* revocation replaces the attestor's root with one where the leaf is      *)
(* zero; a replaced root stays acceptable for G time units and dates an    *)
(* attestation at its replacement time; weight lasts D after the           *)
(* attestation date; payouts need an attestation dated strictly after the  *)
(* bound attestor's latest revocation. Each token is bound to one          *)
(* attestor; re-proofs are pinned to it; migration needs the latest        *)
(* attestation to postdate the bound attestor's latest revocation.         *)
(* Several attestors may hold the same credential (same secret, same       *)
(* nullifier), which is what makes the binding matter (review of #529).    *)
(* Code: CitrateMembershipVerifier.sol (asOf, rootGrace) and               *)
(* NonRevocationReproof.sol (reprove, migrateAttestor, isAttested,         *)
(* isPayoutEligible). The ZK proof is the predicate "t \in members".       *)
(* Flags turn single code checks off for the negative configs. Finding:   *)
(* GraceCheck is NOT needed for INV_I7 (dating at replacement is); TLC     *)
(* passes with it off. It bounds proof freshness only.                     *)
(***************************************************************************)
EXTENDS Integers

CONSTANTS Tokens, Attestors, D, G, MaxTime, MaxRoots,
          GraceCheck,    \* verifier: replaced root only inside the grace window
          DateAtNow,     \* BUG flag: date a replaced-root proof at now, not at replacement
          StrictPayout,  \* payout needs asOf > lastRevocationAt (not >=)
          NoRegress,     \* re-proof never moves asOf backwards
          ZeroLeaf,      \* attestor: revocation posts a root WITHOUT the revoked leaf
          PinReprove,    \* re-proof only against the bound attestor
          MigrateCheck   \* migration only if asOf > lastRev(bound attestor)

Cur == -1
None == -1

VARIABLES now, roots, nroots, bound, asOf, revokedAt, lastRev, revokedWhileBound, paidRevoked
vars == <<now, roots, nroots, bound, asOf, revokedAt, lastRev, revokedWhileBound, paidRevoked>>

TypeOK ==
    /\ now \in 0..MaxTime
    /\ nroots \in [Attestors -> 1..MaxRoots]
    /\ bound \in [Tokens -> Attestors]
    /\ asOf \in [Tokens -> 0..MaxTime]
    /\ revokedAt \in [Tokens -> [Attestors -> {None} \cup 0..MaxTime]]
    /\ lastRev \in [Attestors -> {None} \cup 0..MaxTime]
    /\ revokedWhileBound \in [Tokens -> {None} \cup 0..MaxTime]
    /\ paidRevoked \in BOOLEAN

A1 == CHOOSE a \in Attestors : TRUE

Init ==
    /\ now = 0
    /\ nroots = [a \in Attestors |-> 1]
    \* every attestor holds every credential at first (worst case for escapes)
    /\ roots = [a \in Attestors |-> [i \in 1..MaxRoots |->
                  IF i = 1 THEN [members |-> Tokens, supAt |-> Cur]
                           ELSE [members |-> {}, supAt |-> Cur]]]
    /\ bound = [t \in Tokens |-> A1]           \* minted with A1 at time 0
    /\ asOf = [t \in Tokens |-> 0]
    /\ revokedAt = [t \in Tokens |-> [a \in Attestors |-> None]]
    /\ lastRev = [a \in Attestors |-> None]
    /\ revokedWhileBound = [t \in Tokens |-> None]
    /\ paidRevoked = FALSE

\* ghost: the first revocation of t by the attestor t was bound to at that moment
RevokedWhileBound(t) == revokedWhileBound[t] # None
Attested(t) == now < asOf[t] + D
Current(a) == roots[a][nroots[a]]

NewRoot(a, m) ==
    /\ nroots[a] < MaxRoots
    /\ roots' = [roots EXCEPT ![a][nroots[a]].supAt = now,
                              ![a][nroots[a] + 1] = [members |-> m, supAt |-> Cur]]
    /\ nroots' = [nroots EXCEPT ![a] = nroots[a] + 1]

Revoke(a, t) ==
    /\ revokedAt[t][a] = None
    /\ t \in Current(a).members
    /\ NewRoot(a, IF ZeroLeaf THEN Current(a).members \ {t} ELSE Current(a).members)
    /\ revokedAt' = [revokedAt EXCEPT ![t][a] = now]
    /\ lastRev' = [lastRev EXCEPT ![a] = now]
    /\ revokedWhileBound' = IF bound[t] = a /\ revokedWhileBound[t] = None
                              THEN [revokedWhileBound EXCEPT ![t] = now] ELSE revokedWhileBound
    /\ UNCHANGED <<now, bound, asOf, paidRevoked>>

Commit(a) ==
    /\ NewRoot(a, Current(a).members)
    /\ UNCHANGED <<now, bound, asOf, revokedAt, lastRev, revokedWhileBound, paidRevoked>>

Acceptable(a, i) == roots[a][i].supAt = Cur \/ ~GraceCheck \/ now - roots[a][i].supAt < G
DatedAt(a, i) == IF roots[a][i].supAt = Cur \/ DateAtNow THEN now ELSE roots[a][i].supAt

Prove(t, a, i) ==
    /\ i \in 1..nroots[a]
    /\ t \in roots[a][i].members
    /\ Acceptable(a, i)
    /\ NoRegress => DatedAt(a, i) >= asOf[t]

\* reprove: pinned to the bound attestor (unless the PinReprove check is off)
Reprove(t, a, i) ==
    /\ PinReprove => a = bound[t]
    /\ Prove(t, a, i)
    /\ asOf' = [asOf EXCEPT ![t] = DatedAt(a, i)]
    /\ bound' = [bound EXCEPT ![t] = a]
    /\ UNCHANGED <<now, roots, nroots, revokedAt, lastRev, revokedWhileBound, paidRevoked>>

Migrate(t, a, i) ==
    /\ a # bound[t]
    /\ MigrateCheck => asOf[t] > lastRev[bound[t]]
    /\ Prove(t, a, i)
    /\ asOf' = [asOf EXCEPT ![t] = DatedAt(a, i)]
    /\ bound' = [bound EXCEPT ![t] = a]
    /\ UNCHANGED <<now, roots, nroots, revokedAt, lastRev, revokedWhileBound, paidRevoked>>

PayoutOK(t) ==
    /\ Attested(t)
    /\ IF StrictPayout THEN asOf[t] > lastRev[bound[t]] ELSE asOf[t] >= lastRev[bound[t]]

Payout(t) ==
    /\ PayoutOK(t)
    /\ paidRevoked' = (paidRevoked \/ RevokedWhileBound(t))
    /\ UNCHANGED <<now, roots, nroots, bound, asOf, revokedAt, lastRev, revokedWhileBound>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<roots, nroots, bound, asOf, revokedAt, lastRev, revokedWhileBound, paidRevoked>>

Next ==
    \/ Tick
    \/ \E a \in Attestors : Commit(a)
    \/ \E t \in Tokens : Payout(t)
    \/ \E t \in Tokens, a \in Attestors :
          \/ Revoke(a, t)
          \/ \E i \in 1..MaxRoots : Reprove(t, a, i) \/ Migrate(t, a, i)

Spec == Init /\ [][Next]_vars

\* INV-I7 / INV-W1: a revocation by the attestor the token was bound to at that moment reaches
\* weight within D, whatever attestor the token is bound to afterwards.
INV_I7 == \A t \in Tokens : (RevokedWhileBound(t) /\ now >= revokedWhileBound[t] + D) => ~Attested(t)
\* INV-I5 (payout half): no fee, grant or beta payout to such a token.
INV_I5_Payout == ~paidRevoked
INV_AsOfPast == \A t \in Tokens : asOf[t] <= now
=============================================================================
