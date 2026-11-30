--------------------------- MODULE BlockVrfBinding ---------------------------
(* TOK1B consensus hardening: the block VRF is checked against the VRF key    *)
(* bound to the proposer's tokenId in ValidatorRegistryV2 (INV-C5), never a   *)
(* key carried in the block.                                                  *)
(*                                                                            *)
(* Why it matters. The block VRF output is read by consensus: fork choice     *)
(* orders blocks by (blue_work, vrf_output, hash), so the output breaks ties *)
(* between equally heavy blocks. A VRF output is unpredictable and unique    *)
(* only for a FIXED key. If admission accepted any key whose proof checks,   *)
(* a proposer could try fresh keys until one gives an output that wins the   *)
(* tie-break (grinding).                                                     *)
(*                                                                            *)
(* Model. Vrf is a fixed table (a deterministic stand-in for the random      *)
(* oracle: what matters is that each (key, alpha) has ONE output). Honest    *)
(* proposers prove with their bound key; faulty ones may prove with any key. *)
(* BindKey = TRUE is the TOK1B admission rule (core/consensus/src/vrf.rs     *)
(* verify_tok1b_vrf: verify_rfc9381 under bound_vrf_key(proposer)). FALSE is *)
(* a rule that takes the key from the block.                                 *)
(*                                                                            *)
(* Invariants (all hold with BindKey = TRUE; the negative cfg sets FALSE):   *)
(*   INV_VrfUnique     every admitted output is Vrf(Bound(p), alpha)         *)
(*   INV_NoGrind       one admissible output per (proposer, alpha)           *)
(*   INV_HonestAdmitted an honest proposer's block is always admitted        *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Proposers,  \* proposer ids (naturals); Bound(p) = p is the registry binding
    Faulty,     \* subset of Proposers that may prove with any key
    Keys,       \* VRF key ids a proposer can hold (naturals, includes the bound ones)
    Alphas,     \* VRF inputs (proposer || previous output || slot), abstracted
    R,          \* VRF output range 0..R-1
    BindKey     \* TRUE: TOK1B admission (bound key only)

ASSUME Faulty \subseteq Proposers /\ Proposers \subseteq Keys /\ R > 1

\* The registry binding (one VRF key per proposer, distinct across proposers).
Bound(p) == p

\* Deterministic stand-in for the VRF output of key k on alpha a.
Vrf(k, a) == (k * 5 + a * 3 + 1) % R

Block(p, k, a) == [p |-> p, k |-> k, a |-> a, out |-> Vrf(k, a)]

\* Admission: the VRF math always checks under b.k (the prover holds it); what
\* differs is which key the verifier uses.
Admit(b) == IF BindKey THEN b.k = Bound(b.p) ELSE TRUE

VARIABLES proposed, admitted
vars == <<proposed, admitted>>

TypeOK ==
    /\ proposed \subseteq {Block(p, k, a) : p \in Proposers, k \in Keys, a \in Alphas}
    /\ admitted \subseteq proposed

Init == proposed = {} /\ admitted = {}

Propose(p, k, a) ==
    /\ p \notin Faulty => k = Bound(p)
    /\ LET b == Block(p, k, a) IN
        /\ b \notin proposed
        /\ proposed' = proposed \cup {b}
        /\ admitted' = IF Admit(b) THEN admitted \cup {b} ELSE admitted

Next == \E p \in Proposers, k \in Keys, a \in Alphas : Propose(p, k, a)

Spec == Init /\ [][Next]_vars

INV_VrfUnique == \A b \in admitted : b.out = Vrf(Bound(b.p), b.a)

INV_NoGrind ==
    \A p \in Proposers, a \in Alphas :
        Cardinality({b.out : b \in {x \in admitted : x.p = p /\ x.a = a}}) <= 1

INV_HonestAdmitted == \A b \in proposed : b.p \notin Faulty => b \in admitted
=============================================================================
