-------------------------- MODULE AttestorRegistry --------------------------
(***************************************************************************)
(* TOK1B SPEC-S2 T2-3. Attestor registry and MemberSBT v2 mint (ID-S2 I2-2, *)
(* ID-S3 I3-3). Source: white paper v0.4 Part H.4 and Internal annex 1;    *)
(* planset 02_ARCHITECTURE section 2.2, 03_TLA_SPECS (INV-I1..I6; see below), *)
(* 04_FEATURES_BDD F2. Context: docs/tok1b/T2-1_AUDIT_CONTEXT.md.           *)
(*                                                                         *)
(* An attestor, active and scoped by governance, commits a hiding           *)
(* commitment C = H(secret, attrs, attestor, expiry) to the commitment      *)
(* tree. A holder mints a membership token by a zero-knowledge proof that   *)
(* some C is in the tree and not in the revocation tree, revealing only the *)
(* nullifier N = H(secret, "citrate-sbt"). Credentials of one person share *)
(* the holder secret (a renewal or second document proves continuity of    *)
(* the secret, 02 section 2.2), so they share N and mint at most one token. *)
(*                                                                         *)
(* Abstractions: the proof is the predicate "C committed and not revoked";  *)
(* its soundness is the circuit audit's job (03 Modules). The ghost tokCred *)
(* records which credential a token came from; the chain never stores it.   *)
(* On-chain storage is tracked by the kinds of value written (onchain).    *)
(* Mint caps count per attestor per epoch. Payouts require a fresh          *)
(* non-revocation proof at claim time (H.4).                                *)
(*                                                                         *)
(* Not covered by this module or its small model (honest bounds):          *)
(*   INV-I7 (revocation reaches weight within d): IdentityWeight carries it. *)
(*   INV-I8 is checked here on an abstract attestor-governance tally (the   *)
(*     Tally action); the full vote is SbtGovernance (T1-5). GovCapBps is a *)
(*     constant: the value is OPEN in salt-economics.toml (proposed 3,300   *)
(*     bps), so the configs use the proposal, not a settled design value.   *)
(*   The quarantine half of INV-I5; a renewal presented from a different    *)
(*   wallet (CredHolder ties the wallet to the person by construction);     *)
(*   re-mint after revocation or recovery (I1-1 ADR); the 128-bit hiding    *)
(*   randomness of INV-I1 (abstracted as kinds of stored value).            *)
(*   Bounds: 2 attestors, 4 credentials (3 persons), 2 epochs.              *)
(*                                                                         *)
(* Modes (mutation switches for the negative configs):                     *)
(*   NullifierCheck  TRUE: a used nullifier refuses the mint (design)       *)
(*   ScopeCheck      TRUE: commits only by an active attestor in its scope  *)
(*   CapCheck        TRUE: the per-attestor per-epoch mint cap is enforced  *)
(*   GovCapCheck     TRUE: the tally counts each attestor's tokens at most   *)
(*                   to GovCapBps of the live electorate                    *)
(*   StoreAttrHash   FALSE: the mint stores no identifier-derived value;    *)
(*                   TRUE models CitrateMemberSBT v1, which stores subHash  *)
(*   PayoutCheck     TRUE: payout re-checks the current revocation root     *)
(*   Soulbound       TRUE: transfers are refused                            *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Attestors,      \* attestor identities
    Scopes,         \* e.g. {"kyc", "kyb", "device"}
    AttScope,       \* [Attestors -> SUBSET Scopes], set by governance
    Creds,          \* credentials an attestor may issue
    CredScope,      \* [Creds -> Scopes]
    CredSecret,     \* [Creds -> secret]; equal secrets = one person's renewals
    CredHolder,     \* [Creds -> holder wallet]
    Holders,        \* wallets
    None,
    MintCap,        \* mints per attestor per epoch
    MaxEpoch,
    GovCapBps,      \* attestor share cap for attestor-governance votes, bps (OPEN; proposed 3300)
    NullifierCheck, ScopeCheck, CapCheck, GovCapCheck, StoreAttrHash, PayoutCheck, Soulbound

\* Configs: c1 and c2 are two credentials of one person (same secret, a renewal),
\* c3 an institution's (kyb), c4 a second person's (kyc, so the KYC attestor's cap
\* can bind). Credentials of one person share the holder secret and the wallet.
RenewalPair == [c \in Creds |-> CASE c = "c3" -> "s2" [] c = "c4" -> "s3" [] OTHER -> "s1"]
RenewalHolders == [c \in Creds |-> CASE c = "c3" -> "h2" [] c = "c4" -> "h3" [] OTHER -> "h1"]
KycKyb == [c \in Creds |-> IF c = "c3" THEN "kyb" ELSE "kyc"]
OneScopeEach == [a \in Attestors |-> IF a = "a1" THEN {"kyc"} ELSE {"kyb"}]

Secrets == {CredSecret[c] : c \in Creds}
\* The nullifier is a function of the secret alone (H(secret, "citrate-sbt")).
Nul(c) == CredSecret[c]

AllowedKinds == {"commitment", "root", "nullifier", "token", "revocation"}

VARIABLES
    now,
    active,         \* SUBSET Attestors: currently governed-in attestors
    commitBy,       \* [Creds -> Attestors \cup {None}]: commitment tree, by attestor
    revoked,        \* SUBSET Creds: revocation tree
    used,           \* SUBSET Secrets: used nullifiers (by their secret)
    tokCred,        \* [Creds -> BOOLEAN]: ghost, a token was minted from this credential
    owner,          \* [Creds -> Holders \cup {None}]: wallet holding that token
    mints,          \* [Attestors -> Nat]: mints this epoch attributed to the attestor
    onchain,        \* SUBSET kinds of value ever written to chain state
    badCommit,      \* ghost: a commit out of scope or by an inactive attestor
    paidRevoked,    \* ghost: a payout went to a token whose credential is revoked
    tally,          \* [Attestors -> Nat]: tokens counted per attestor in the last tally
    tallyLive       \* live electorate size at the last tally

vars == <<now, active, commitBy, revoked, used, tokCred, owner, mints, onchain, badCommit, paidRevoked, tally, tallyLive>>

TypeOK ==
    /\ now \in 0..MaxEpoch
    /\ active \subseteq Attestors
    /\ commitBy \in [Creds -> Attestors \cup {None}]
    /\ revoked \subseteq Creds
    /\ used \subseteq Secrets
    /\ tokCred \in [Creds -> BOOLEAN]
    /\ owner \in [Creds -> Holders \cup {None}]
    /\ mints \in [Attestors -> 0..MintCap + Cardinality(Creds)]
    /\ onchain \subseteq AllowedKinds \cup {"attr_hash"}
    /\ badCommit \in BOOLEAN /\ paidRevoked \in BOOLEAN
    /\ tally \in [Attestors -> 0..Cardinality(Creds)] /\ tallyLive \in 0..Cardinality(Creds)

Min2(x, y) == IF x <= y THEN x ELSE y
Committed(c) == commitBy[c] # None
Live(c) == tokCred[c] /\ c \notin revoked

Init ==
    /\ now = 0
    /\ active = Attestors
    /\ commitBy = [c \in Creds |-> None]
    /\ revoked = {}
    /\ used = {}
    /\ tokCred = [c \in Creds |-> FALSE]
    /\ owner = [c \in Creds |-> None]
    /\ mints = [a \in Attestors |-> 0]
    /\ onchain = {}
    /\ badCommit = FALSE
    /\ paidRevoked = FALSE
    /\ tally = [a \in Attestors |-> 0]
    /\ tallyLive = 0

\* Attestor a commits credential c (after its own dedup, assumption A-1).
Commit(a, c) ==
    /\ ~Committed(c)
    /\ ScopeCheck => (a \in active /\ CredScope[c] \in AttScope[a])
    /\ commitBy' = [commitBy EXCEPT ![c] = a]
    /\ onchain' = onchain \cup {"commitment", "root"}
    /\ badCommit' = (badCommit \/ a \notin active \/ CredScope[c] \notin AttScope[a])
    /\ UNCHANGED <<now, active, revoked, used, tokCred, owner, mints, paidRevoked, tally, tallyLive>>

\* Only the committing attestor revokes its credential (also after its removal:
\* revoking never admits anyone).
Revoke(a, c) ==
    /\ Committed(c) /\ commitBy[c] = a /\ c \notin revoked
    /\ revoked' = revoked \cup {c}
    /\ onchain' = onchain \cup {"revocation", "root"}
    /\ UNCHANGED <<now, active, commitBy, used, tokCred, owner, mints, badCommit, paidRevoked, tally, tallyLive>>

\* Permissionless mint by proof: c in the tree, not revoked, fresh nullifier, under cap.
Mint(c) ==
    /\ Committed(c) /\ c \notin revoked /\ ~tokCred[c]
    /\ NullifierCheck => Nul(c) \notin used
    /\ CapCheck => mints[commitBy[c]] < MintCap
    /\ used' = used \cup {Nul(c)}
    /\ tokCred' = [tokCred EXCEPT ![c] = TRUE]
    /\ owner' = [owner EXCEPT ![c] = CredHolder[c]]
    /\ mints' = [mints EXCEPT ![commitBy[c]] = @ + 1]
    /\ onchain' = onchain \cup {"nullifier", "token"} \cup (IF StoreAttrHash THEN {"attr_hash"} ELSE {})
    /\ UNCHANGED <<now, active, commitBy, revoked, badCommit, paidRevoked, tally, tallyLive>>

\* Governance removes or re-adds an attestor (SbtGovernor).
RemoveAttestor(a) ==
    /\ a \in active
    /\ active' = active \ {a}
    /\ UNCHANGED <<now, commitBy, revoked, used, tokCred, owner, mints, onchain, badCommit, paidRevoked, tally, tallyLive>>

AddAttestor(a) ==
    /\ a \notin active
    /\ active' = active \cup {a}
    /\ UNCHANGED <<now, commitBy, revoked, used, tokCred, owner, mints, onchain, badCommit, paidRevoked, tally, tallyLive>>

\* Fee, grant or beta payout to a token: needs a fresh non-revocation proof.
Payout(c) ==
    /\ tokCred[c]
    /\ PayoutCheck => c \notin revoked
    /\ paidRevoked' = (paidRevoked \/ c \in revoked)
    /\ UNCHANGED <<now, active, commitBy, revoked, used, tokCred, owner, mints, onchain, badCommit, tally, tallyLive>>

Transfer(c, h) ==
    /\ ~Soulbound
    /\ tokCred[c] /\ h # owner[c]
    /\ owner' = [owner EXCEPT ![c] = h]
    /\ UNCHANGED <<now, active, commitBy, revoked, used, tokCred, mints, onchain, badCommit, paidRevoked, tally, tallyLive>>

LiveTokens == {c \in Creds : Live(c)}
MintedBy(a) == {c \in LiveTokens : commitBy[c] = a}
ShareCap(n) == (GovCapBps * n) \div 10000

\* Attestor-governance tally: each attestor's minted live tokens count, at most to
\* its share cap when GovCapCheck holds.
Tally ==
    LET n == Cardinality(LiveTokens)
    IN /\ tally' = [a \in Attestors |->
                       IF GovCapCheck THEN Min2(Cardinality(MintedBy(a)), ShareCap(n))
                       ELSE Cardinality(MintedBy(a))]
       /\ tallyLive' = n
       /\ UNCHANGED <<now, active, commitBy, revoked, used, tokCred, owner, mints, onchain, badCommit, paidRevoked>>

Tick ==
    /\ now < MaxEpoch
    /\ now' = now + 1
    /\ mints' = [a \in Attestors |-> 0]
    /\ UNCHANGED <<active, commitBy, revoked, used, tokCred, owner, onchain, badCommit, paidRevoked, tally, tallyLive>>

Next ==
    \/ \E a \in Attestors, c \in Creds : Commit(a, c)
    \/ \E a \in Attestors, c \in Creds : Revoke(a, c)
    \/ \E c \in Creds : Mint(c) \/ Payout(c)
    \/ \E a \in Attestors : RemoveAttestor(a) \/ AddAttestor(a)
    \/ \E c \in Creds, h \in Holders : Transfer(c, h)
    \/ Tally
    \/ Tick

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Invariants, named after the white paper tags *)

\* INV-I1: chain state holds only commitments, roots, nullifiers, tokens (and the
\* revocation tree); never attributes, documents, biometrics or hashes of them.
INV_I1 == onchain \subseteq AllowedKinds

\* INV-I2: at most one live token per nullifier.
INV_I2 == \A c1, c2 \in Creds : (c1 # c2 /\ tokCred[c1] /\ tokCred[c2]) => Nul(c1) # Nul(c2)

\* INV-I3: every token's nullifier is recorded as used, and stays used.
INV_I3 == \A c \in Creds : tokCred[c] => Nul(c) \in used
INV_I3_Monotone == [][used \subseteq used']_vars

\* INV-I4: attestations only within the attestor's governed scope, and only while active.
INV_I4 == ~badCommit /\ \A c \in Creds : Committed(c) => CredScope[c] \in AttScope[commitBy[c]]

\* INV-I5: mints per attestor per epoch within the cap; no payout to a revoked credential.
INV_I5_MintCap == \A a \in Attestors : mints[a] <= MintCap
INV_I5_Payout == ~paidRevoked
INV_I5 == INV_I5_MintCap /\ INV_I5_Payout

\* INV-I8: in every attestor-governance tally, no attestor counts for more than its
\* share cap of the live electorate.
INV_I8 == \A a \in Attestors : tally[a] * 10000 <= GovCapBps * tallyLive

\* INV-I6: the membership token never changes wallet.
INV_I6 == \A c \in Creds : tokCred[c] => owner[c] = CredHolder[c]

=============================================================================
