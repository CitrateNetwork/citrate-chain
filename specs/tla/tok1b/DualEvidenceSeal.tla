--------------------------- MODULE DualEvidenceSeal ---------------------------
(***************************************************************************)
(* TOK1B B22 PR-V on ValidatorRegistryV2 (chain#548): post-quantum key     *)
(* sets, dual-signature equivocation evidence, the ceremony seal and the   *)
(* genesis gate.                                                            *)
(*                                                                          *)
(* Owner round 3 (R3-2, R3-4), ADR_CONSENSUS_PQ 4.2/4.5:                    *)
(*   - every validator key set carries an ML-DSA-65 key with a proof of    *)
(*     possession, bound in the same call as the classical keys;           *)
(*   - equivocation evidence needs BOTH the Ed25519 and the ML-DSA-65      *)
(*     signature on each of the two votes, so an adversary that breaks    *)
(*     ONE scheme (either; constant Broken) cannot frame an honest         *)
(*     validator;                                                           *)
(*   - the registry is sealed in the ceremony and the deployer is powerless *)
(*     afterwards; recordGenesisHash refuses while unsealed (NotSealed      *)
(*     first), so the block-0 state never carries a ceremony devnet's hash; *)
(*   - no exit unlocks stake while the genesis hash is unset (no evidence   *)
(*     can land then).                                                       *)
(* The clock-time evidence window is ClockEpochEvidence.tla (chain#626);    *)
(* this module does not model time.                                         *)
(*                                                                          *)
(* Mutation switches (each negative cfg flips one and names the invariant  *)
(* it breaks):                                                               *)
(*   CheckPq          evidence checks the ML-DSA signatures (design TRUE)   *)
(*   CheckEd          evidence checks the Ed25519 signatures (design TRUE)  *)
(*   PqAtBind         a key set binds only with an ML-DSA key + PoP (TRUE)  *)
(*   SealLocks        the seal ends every deployer bind (TRUE)              *)
(*   SealFirst        recordGenesisHash refuses while unsealed (TRUE)       *)
(*   GenesisGate      no unlock while the genesis hash is unset (TRUE)      *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Validators, Honest, Blocks, Broken, CheckPq, CheckEd, PqAtBind, SealLocks, SealFirst,
          GenesisGate

ASSUME Honest \subseteq Validators
ASSUME Broken \in {"ed", "pq"}
ASSUME Cardinality(Blocks) >= 2

Votes == Blocks \* one height: a vote names a block
NoHash == "none"
Schemes == {"ed", "pq"}

VARIABLES
    sealed,        \* VR2.isSealed
    postSealBinds, \* binds the deployer performed after the seal
    genesisHash,   \* NoHash, "live" (blockhash(0) on the live chain) or "devnet"
    hasKeys,       \* [Validators -> BOOLEAN]: a live key set
    hasPq,         \* [Validators -> BOOLEAN]: that key set carries an ML-DSA key
    sigs,          \* SUBSET (Validators \X Schemes \X Votes): signatures that exist
    slashed,       \* [Validators -> BOOLEAN]
    unlocked,      \* [Validators -> BOOLEAN]: exit finalized, stake on its way out
    unlockedEarly, \* [Validators -> BOOLEAN]: unlocked while the genesis hash was unset
    voted          \* [Validators -> SUBSET Votes]: blocks the validator itself signed

vars == <<sealed, postSealBinds, genesisHash, hasKeys, hasPq, sigs, slashed, unlocked, unlockedEarly, voted>>

TypeOK ==
    /\ sealed \in BOOLEAN
    /\ postSealBinds \in 0..1
    /\ genesisHash \in {NoHash, "live", "devnet"}
    /\ hasKeys \in [Validators -> BOOLEAN]
    /\ hasPq \in [Validators -> BOOLEAN]
    /\ sigs \subseteq (Validators \X Schemes \X Votes)
    /\ slashed \in [Validators -> BOOLEAN]
    /\ unlocked \in [Validators -> BOOLEAN]
    /\ unlockedEarly \in [Validators -> BOOLEAN]
    /\ voted \in [Validators -> SUBSET Votes]

Init ==
    /\ sealed = FALSE
    /\ postSealBinds = 0
    /\ genesisHash = NoHash
    /\ hasKeys = [v \in Validators |-> FALSE]
    /\ hasPq = [v \in Validators |-> FALSE]
    /\ sigs = {}
    /\ slashed = [v \in Validators |-> FALSE]
    /\ unlocked = [v \in Validators |-> FALSE]
    /\ unlockedEarly = [v \in Validators |-> FALSE]
    /\ voted = [v \in Validators |-> {}]

\* ── ceremony ──
\* The deployer binds the registry's peers (only before the seal unless SealLocks is off).
DeployerBind ==
    /\ sealed => ~SealLocks
    /\ postSealBinds' = IF sealed THEN 1 ELSE postSealBinds
    /\ UNCHANGED <<sealed, genesisHash, hasKeys, hasPq, sigs, slashed, unlocked, unlockedEarly, voted>>

Seal ==
    /\ ~sealed
    /\ sealed' = TRUE
    /\ UNCHANGED <<postSealBinds, genesisHash, hasKeys, hasPq, sigs, slashed, unlocked, unlockedEarly, voted>>

\* recordGenesisHash: on the ceremony devnet (unsealed) the hash would be the devnet's.
RecordGenesisHash ==
    /\ genesisHash = NoHash
    /\ SealFirst => sealed
    /\ genesisHash' = IF sealed THEN "live" ELSE "devnet"
    /\ UNCHANGED <<sealed, postSealBinds, hasKeys, hasPq, sigs, slashed, unlocked, unlockedEarly, voted>>

\* ── validators ──
\* bindKeys: Ed25519 + VRF + (design) ML-DSA key with PoP over one digest, in one call.
BindKeys(v, withPq) ==
    /\ sealed
    /\ ~hasKeys[v] /\ ~slashed[v] /\ ~unlocked[v]
    /\ PqAtBind => withPq
    /\ hasKeys' = [hasKeys EXCEPT ![v] = TRUE]
    /\ hasPq' = [hasPq EXCEPT ![v] = withPq]
    /\ UNCHANGED <<sealed, postSealBinds, genesisHash, sigs, slashed, unlocked, unlockedEarly, voted>>

\* A validator signs a vote with each key it holds. An honest validator signs one block only.
SignVote(v, b) ==
    /\ hasKeys[v]
    /\ v \in Honest => voted[v] \subseteq {b}
    /\ sigs' = sigs \cup {<<v, "ed", b>>} \cup (IF hasPq[v] THEN {<<v, "pq", b>>} ELSE {})
    /\ voted' = [voted EXCEPT ![v] = @ \cup {b}]
    /\ UNCHANGED <<sealed, postSealBinds, genesisHash, hasKeys, hasPq, slashed, unlocked, unlockedEarly>>

\* The adversary forges any signature of the ONE scheme it broke, for anyone, on anything.
Forge(v, b) ==
    /\ sigs' = sigs \cup {<<v, Broken, b>>}
    /\ UNCHANGED <<sealed, postSealBinds, genesisHash, hasKeys, hasPq, slashed, unlocked, unlockedEarly, voted>>

Valid(v, s, b) == <<v, s, b>> \in sigs

\* submitEquivocation(v, a, b): two votes for different blocks, each with the checked signatures.
SubmitEvidence(v, a, b) ==
    /\ a # b
    /\ genesisHash # NoHash
    /\ hasKeys[v] \/ unlocked[v] \* keys stay attributed after rotation / exit
    /\ ~slashed[v]
    /\ CheckEd => (Valid(v, "ed", a) /\ Valid(v, "ed", b))
    /\ CheckPq => (Valid(v, "pq", a) /\ Valid(v, "pq", b))
    /\ slashed' = [slashed EXCEPT ![v] = TRUE]
    /\ hasKeys' = [hasKeys EXCEPT ![v] = FALSE]
    /\ UNCHANGED <<sealed, postSealBinds, genesisHash, hasPq, sigs, unlocked, unlockedEarly, voted>>

\* finalizeExit: the genesis gate refuses while the hash is unset.
FinalizeExit(v) ==
    /\ sealed /\ hasKeys[v] /\ ~unlocked[v] /\ ~slashed[v]
    /\ GenesisGate => genesisHash # NoHash
    /\ unlocked' = [unlocked EXCEPT ![v] = TRUE]
    /\ unlockedEarly' = [unlockedEarly EXCEPT ![v] = (genesisHash = NoHash)]
    /\ hasKeys' = [hasKeys EXCEPT ![v] = FALSE]
    /\ UNCHANGED <<sealed, postSealBinds, genesisHash, hasPq, sigs, slashed, voted>>

Next ==
    \/ DeployerBind
    \/ Seal
    \/ RecordGenesisHash
    \/ \E v \in Validators, p \in BOOLEAN : BindKeys(v, p)
    \/ \E v \in Validators, b \in Votes : SignVote(v, b)
    \/ \E v \in Validators, b \in Votes : Forge(v, b)
    \/ \E v \in Validators, a, b \in Votes : SubmitEvidence(v, a, b)
    \/ \E v \in Validators : FinalizeExit(v)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* An honest validator is never slashed, whichever ONE scheme the adversary broke.
INV_HonestNeverSlashed == \A v \in Honest : ~slashed[v]

\* Every key set that can sign carries an ML-DSA key (no classical-only validator).
INV_EveryKeySetHasPq == \A v \in Validators : hasKeys[v] => hasPq[v]

\* The deployer is powerless after the seal.
INV_DeployerPowerlessAfterSeal == postSealBinds = 0

\* The block-0 state never carries a ceremony devnet's genesis hash.
INV_GenesisHashNotFromCeremony == genesisHash # "devnet"

\* No stake unlocks while no evidence could land.
INV_NoUnlockBeforeGenesisHash == \A v \in Validators : ~unlockedEarly[v]
=============================================================================
