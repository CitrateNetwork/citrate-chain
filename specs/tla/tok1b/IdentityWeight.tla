--------------------------- MODULE IdentityWeight ---------------------------
(***************************************************************************)
(* TOK1B SPEC-S2 T2-2. Identity-weighted consensus weight (ValidatorRegistry *)
(* v2, CONS-S1 C1-1). Source: white paper v0.4 Part H.3 and Internal annex 1; *)
(* planset 02_ARCHITECTURE section 3.2, 03_TLA_SPECS (INV-W1..W5, INV-F2,     *)
(* INV-I7), 04_FEATURES_BDD F3. Context: docs/tok1b/T2-1_AUDIT_CONTEXT.md.   *)
(*                                                                         *)
(* Weight belongs to a membership token K (one verified person), never to a *)
(* node. An individual's weight is                                         *)
(*     w(K) = attest(K) x f(selfStake(K)),  f = clamp(sqrt(s / SMin), 1, 2) *)
(* in fixed point with Q units per weight unit, however many nodes K runs. *)
(* Institutions draw from a separate pool. Weight is aggregated per        *)
(* beneficial owner O (owner ruling on red-team P1-4, 2026-11-30): with N   *)
(* live nodes on the hardware of all of O's registrations and S distinct   *)
(* eligible staff operators across them,                                   *)
(*     raw(O) = min(fleet(N), StaffMul x S) x Q,   StaffMul = 2,            *)
(*     fleet(N) = min(N, FleetFull + FleetMul x isqrt(N - FleetFull)) for N > FleetFull, else N *)
(*     (owner 2026-11-30 05:20Z, Q12)                                      *)
(* and a token is bound as staff operator to at most one institution (the  *)
(* registry refuses a second binding, INV-W6). raw(O) is capped per owner   *)
(* and as a pool, with no redistribution of clamped weight. n_inst counts   *)
(* institutions with at least one LIVE node (owner 2026-11-30 05:20Z, Q13), *)
(* so registered shells with no node do not lower the cap.                 *)
(*                                                                         *)
(* Cap base (owner 2026-11-30 05:20Z, Q11: caps on individual weight only): *)
(* the paper caps an                                                        *)
(* owner at cap(n_inst) x W_total and the pool at PoolBps of W_total, where *)
(* W_total itself contains institution weight. To stay non-circular and    *)
(* integer-exact in node and contract, this module evaluates both caps on  *)
(* the individual total W_ind:                                             *)
(*     ownerCap = CapBps(n_inst) x W_ind / 10000                           *)
(*     poolCap  = W_ind x PoolBps / (10000 - PoolBps)                      *)
(* which implies the paper's bounds (owner <= cap x W_total because        *)
(* W_ind <= W_total; pool / W_total <= PoolBps / 10000). When the capped   *)
(* owner sum exceeds poolCap every owner is scaled by poolCap / sum (floor), *)
(* so no owner gains weight another lost.                                  *)
(*                                                                         *)
(* Assumptions: A-1 (one person per token: Persons are tokens of distinct  *)
(* people), A-3 (employer hardware is declared: hw[n]). The non-revocation *)
(* proof is abstracted as an event Prove(K) allowed only while K is not    *)
(* revoked; its age must stay within D epochs.                             *)
(*                                                                         *)
(* Fixed point: Q is a constant. The protocol value is 2^16 (Q16.16); TLC  *)
(* integers are 32-bit, so the small models use a smaller Q and the Q16.16 *)
(* instance is covered by the Rust and Solidity property tests of C1-1.    *)
(*                                                                         *)
(* Modes (mutation switches for the negative configs):                     *)
(*   AggregateBy = "owner"  the design: caps per beneficial owner          *)
(*               = "registration"  caps per institution registration, so   *)
(*                 one owner splitting its fleet across registrations      *)
(*                 escapes the owner cap (05 T2-2 negative)                *)
(*   StaffBound  = "owner"  the design: the staff bound and fleet on the    *)
(*                 owner's aggregate                                       *)
(*               = "registration"  per registration, summed (pre-P1-4)     *)
(*   StaffUnique = TRUE     the design: a second staff binding is refused   *)
(*                                                                         *)
(* Honest bounds of the small models: Q = 4 (Q16.16 rounding is the C1-1    *)
(* property test's job); FleetFull = FleetMul = 1 instead of 100 and 10    *)
(* (the protocol constants are checked by the ASSUMEs and the fleet         *)
(* config); 3 or 4 nodes; Stakes explore the two clamps of f and, in        *)
(* IdentityWeight_loose.cfg, one interior point; D and MaxEpoch abstract    *)
(* d = 30 days; INV-I7 is checked as a safety bound, without fairness.     *)
(*   WeightPer   = "token"  the design: one weight per token               *)
(*               = "node"   weight per node, so running more nodes raises  *)
(*                 a person's weight (the pre-TOK1B registry's per-key rule) *)
(***************************************************************************)
EXTENDS Naturals, Integers, FiniteSets, TLC

CONSTANTS
    Persons,      \* membership tokens of natural persons
    Insts,        \* institution registrations (KYB)
    Nodes,        \* node identities
    Self,         \* hw marker: a node on its operator's own hardware
    None,         \* no operator
    BenOwner,     \* [Insts -> owner]: beneficial owner of each registration
    Q,            \* fixed-point units per weight unit (protocol: 65536)
    SMin,         \* granted stake (weight 1)
    Stakes,       \* finite set of self-stake values to explore
    HolderStakes, \* finite set of holder-tier stake values (must not matter)
    FleetFull,    \* nodes counted fully (protocol: 100)
    FleetMul,     \* sqrt multiplier beyond FleetFull (protocol: 10)
    CapT1, CapT2, \* institution-count thresholds (protocol: 200, 1000)
    CapHi, CapMid, CapLo, \* owner cap in bps below CapT1, CapT2, above (100, 50, 25)
    PoolBps,      \* institution pool share of total weight in bps (2500)
    D,            \* revocation time limit / proof freshness in epochs
    MaxEpoch,     \* bound on time for model checking
    StaffMul,     \* staff multiplier (protocol: 2)
    AggregateBy,  \* "owner" | "registration"
    StaffBound,   \* "owner" | "registration"
    StaffUnique,  \* BOOLEAN
    WeightPer,    \* "token" | "node"
    FleetCapped   \* TRUE: fleet(N) <= N by min (Q12, design); FALSE: the uncapped formula

\* Beneficial-owner maps for the configs: every registration under one owner (the
\* fleet-split attack surface) or one owner per registration.
SameOwner == [i \in Insts |-> "owner1"]
DistinctOwners == [i \in Insts |-> i]

ASSUME Q \in Nat \ {0} /\ SMin \in Nat \ {0} /\ D \in Nat /\ MaxEpoch \in Nat
ASSUME PoolBps \in 1..9999
ASSUME FleetCapped \in BOOLEAN
ASSUME AggregateBy \in {"owner", "registration"} /\ WeightPer \in {"token", "node"}
ASSUME StaffBound \in {"owner", "registration"} /\ StaffUnique \in BOOLEAN /\ StaffMul \in Nat \ {0}

-----------------------------------------------------------------------------
(* Integer arithmetic shared with the code (C1-1 implements the same steps) *)

Min(a, b) == IF a <= b THEN a ELSE b
Max(a, b) == IF a >= b THEN a ELSE b

RECURSIVE ISqrtBS(_, _, _)
ISqrtBS(n, lo, hi) ==
    IF lo >= hi THEN lo
    ELSE LET mid == (lo + hi + 1) \div 2
         IN IF mid * mid <= n THEN ISqrtBS(n, mid, hi) ELSE ISqrtBS(n, lo, mid - 1)

\* floor(sqrt(n)) for 0 <= n < 2^31
ISqrt(n) == ISqrtBS(n, 0, Min(n, 46340))

\* f in fixed point: clamp(isqrt(s x Q^2 / SMin), Q, 2Q); stake above 4 x SMin
\* is clamped first so the radicand stays bounded.
StakeFactor(s) ==
    LET sc == Min(s, 4 * SMin)
    IN Max(Q, Min(2 * Q, ISqrt((sc * Q * Q) \div SMin)))

\* Uncapped planset formula (exceeds N for full < N < full + mul^2 ... e.g. fleet(101) = 110).
FleetRawOf(n, full, mul) == IF n <= full THEN n ELSE full + mul * ISqrt(n - full)
\* Owner ruling Q12 (2026-11-30 05:20Z): fleet(N) = min(N, 100 + 10 x isqrt(N - 100)).
FleetOf(n, full, mul) == Min(n, FleetRawOf(n, full, mul))
Fleet(n) == IF FleetCapped THEN FleetOf(n, FleetFull, FleetMul) ELSE FleetRawOf(n, FleetFull, FleetMul)

CapBps(nInst) == IF nInst < CapT1 THEN CapHi ELSE IF nInst < CapT2 THEN CapMid ELSE CapLo

RECURSIVE SumF(_, _)
SumF(f, S) == IF S = {} THEN 0 ELSE LET x == CHOOSE y \in S : TRUE IN f[x] + SumF(f, S \ {x})

\* Paper's formula on the paper's constants (BDD F3: 10,000 nodes -> 1,090); the
\* fleet weight never decreases as nodes are added.
ASSUME FleetOf(10000, 100, 10) = 1090
ASSUME \A n \in 0..300 : FleetOf(n, 100, 10) <= FleetOf(n + 1, 100, 10)
ASSUME \A n \in 0..30 : Fleet(n) <= Fleet(n + 1)

\* INV-W3 fleet bound (owner 2026-11-30 05:20Z, Q12): a fleet never counts more
\* nodes than it has (H.3: first FleetFull fully, further at a square-root rate).
FleetCheckMax == 300
INV_W3_FleetNeverExceedsNodes == \A n \in 0..FleetCheckMax : Fleet(n) <= n

-----------------------------------------------------------------------------
VARIABLES
    now,          \* current epoch
    op,           \* [Nodes -> Persons \cup {None}]: the node's operator
    hw,           \* [Nodes -> Insts \cup {Self}]: whose hardware the node runs on
    selfStake,    \* [Persons -> Stakes]
    holderStake,  \* [Persons -> HolderStakes]
    proofAt,      \* [Persons -> -1..MaxEpoch]: epoch of the last non-revocation proof
    revokedAt,    \* [Persons -> -1..MaxEpoch]: epoch of revocation, -1 if live
    staffSet      \* [Persons -> SUBSET Insts]: institutions the token is bound to as staff

vars == <<now, op, hw, selfStake, holderStake, proofAt, revokedAt, staffSet>>

Epochs == -1..MaxEpoch

TypeOK ==
    /\ now \in 0..MaxEpoch
    /\ op \in [Nodes -> Persons \cup {None}]
    /\ hw \in [Nodes -> Insts \cup {Self}]
    /\ selfStake \in [Persons -> Stakes]
    /\ holderStake \in [Persons -> HolderStakes]
    /\ proofAt \in [Persons -> Epochs]
    /\ revokedAt \in [Persons -> Epochs]
    /\ staffSet \in [Persons -> SUBSET Insts]

-----------------------------------------------------------------------------
(* Derived quantities *)

Live(n) == op[n] # None

\* A token's attestation is current: a proof within D epochs, made while not revoked.
Attested(k) ==
    /\ proofAt[k] >= 0
    /\ now - proofAt[k] <= D
    /\ (revokedAt[k] = -1 \/ proofAt[k] < revokedAt[k])

OwnNodes(k) == {n \in Nodes : op[n] = k /\ hw[n] = Self}

\* The specified individual weight (design).
SpecInd(k) == IF Attested(k) /\ OwnNodes(k) # {} THEN StakeFactor(selfStake[k]) ELSE 0

\* The implemented individual weight (mode switch WeightPer).
ImplInd(k) ==
    IF WeightPer = "token" THEN SpecInd(k)
    ELSE IF Attested(k) THEN StakeFactor(selfStake[k]) * Cardinality(OwnNodes(k)) ELSE 0

WInd == SumF([k \in Persons |-> ImplInd(k)], Persons)

InstNodes(i) == {n \in Nodes : Live(n) /\ hw[n] = i}
Staff(i) == {k \in Persons : Attested(k) /\ i \in staffSet[k]}
\* Per-registration raw weight (pre-P1-4 rule, kept for the mutation).
Raw(i) == Min(Fleet(Cardinality(InstNodes(i))), StaffMul * Cardinality(Staff(i))) * Q

ActiveInsts == {i \in Insts : InstNodes(i) # {}}
Owners == {BenOwner[i] : i \in Insts}
OwnerInsts(o) == {i \in Insts : BenOwner[i] = o}
OwnerNodes(o) == UNION {InstNodes(i) : i \in OwnerInsts(o)}
OwnerStaff(o) == UNION {Staff(i) : i \in OwnerInsts(o)}
\* The specified raw weight of a beneficial owner (design, after P1-4).
OwnerRawSpec(o) == Min(Fleet(Cardinality(OwnerNodes(o))), StaffMul * Cardinality(OwnerStaff(o))) * Q
\* The implemented raw weight of an owner (mode switches AggregateBy, StaffBound).
OwnerRaw(o) ==
    IF AggregateBy = "owner" /\ StaffBound = "owner" THEN OwnerRawSpec(o)
    ELSE SumF([i \in Insts |-> Raw(i)], OwnerInsts(o))

OwnerCap == (CapBps(Cardinality(ActiveInsts)) * WInd) \div 10000
PoolCap == (WInd * PoolBps) \div (10000 - PoolBps)

\* Capping unit: a beneficial owner (design) or a single registration (mutation).
Units == IF AggregateBy = "owner" THEN Owners ELSE Insts
UnitRaw(u) == IF AggregateBy = "owner" THEN OwnerRaw(u) ELSE Raw(u)
Capped(u) == Min(UnitRaw(u), OwnerCap)
CappedSum == SumF([u \in Units |-> Capped(u)], Units)
UnitWeight(u) == IF CappedSum <= PoolCap THEN Capped(u) ELSE (Capped(u) * PoolCap) \div CappedSum

\* Weight attributed to a beneficial owner (whatever the capping unit was).
OwnerWeight(o) ==
    IF AggregateBy = "owner" THEN UnitWeight(o)
    ELSE SumF([i \in Insts |-> UnitWeight(i)], OwnerInsts(o))

WInst == SumF([o \in Owners |-> OwnerWeight(o)], Owners)
WTotal == WInd + WInst

-----------------------------------------------------------------------------
(* Actions *)

Init ==
    /\ now = 0
    /\ op = [n \in Nodes |-> None]
    /\ hw = [n \in Nodes |-> Self]
    /\ selfStake \in [Persons -> Stakes]
    /\ holderStake \in [Persons -> HolderStakes]
    /\ proofAt = [k \in Persons |-> -1]
    /\ revokedAt = [k \in Persons |-> -1]
    /\ staffSet = [k \in Persons |-> {}]

\* A verified person enrols a node, on own or employer hardware (declared, A-3).
AddNode(n, k, h) ==
    /\ op[n] = None
    /\ op' = [op EXCEPT ![n] = k]
    /\ hw' = [hw EXCEPT ![n] = h]
    /\ UNCHANGED <<now, selfStake, holderStake, proofAt, revokedAt, staffSet>>

RemoveNode(n) ==
    /\ op[n] # None
    /\ op' = [op EXCEPT ![n] = None]
    /\ hw' = [hw EXCEPT ![n] = Self]
    /\ UNCHANGED <<now, selfStake, holderStake, proofAt, revokedAt, staffSet>>

SetSelfStake(k, s) ==
    /\ selfStake' = [selfStake EXCEPT ![k] = s]
    /\ UNCHANGED <<now, op, hw, holderStake, proofAt, revokedAt, staffSet>>

SetHolderStake(k, s) ==
    /\ holderStake' = [holderStake EXCEPT ![k] = s]
    /\ UNCHANGED <<now, op, hw, selfStake, proofAt, revokedAt, staffSet>>

\* Non-revocation proof against the current roots: impossible once revoked.
Prove(k) ==
    /\ revokedAt[k] = -1
    /\ proofAt' = [proofAt EXCEPT ![k] = now]
    /\ UNCHANGED <<now, op, hw, selfStake, holderStake, revokedAt, staffSet>>

\* The attestor revokes the credential (sanctions designation, proven fraud).
Revoke(k) ==
    /\ revokedAt[k] = -1
    /\ revokedAt' = [revokedAt EXCEPT ![k] = now]
    /\ UNCHANGED <<now, op, hw, selfStake, holderStake, proofAt, staffSet>>

\* The registry binds token k as a staff operator of institution i; with
\* StaffUnique it refuses a second binding (INV-W6).
BindStaff(k, i) ==
    /\ i \notin staffSet[k]
    /\ StaffUnique => staffSet[k] = {}
    /\ staffSet' = [staffSet EXCEPT ![k] = @ \cup {i}]
    /\ UNCHANGED <<now, op, hw, selfStake, holderStake, proofAt, revokedAt>>

UnbindStaff(k, i) ==
    /\ i \in staffSet[k]
    /\ staffSet' = [staffSet EXCEPT ![k] = @ \ {i}]
    /\ UNCHANGED <<now, op, hw, selfStake, holderStake, proofAt, revokedAt>>

Tick ==
    /\ now < MaxEpoch
    /\ now' = now + 1
    /\ UNCHANGED <<op, hw, selfStake, holderStake, proofAt, revokedAt, staffSet>>

Next ==
    \/ \E n \in Nodes, k \in Persons, h \in Insts \cup {Self} : AddNode(n, k, h)
    \/ \E n \in Nodes : RemoveNode(n)
    \/ \E k \in Persons, s \in Stakes : SetSelfStake(k, s)
    \/ \E k \in Persons, s \in HolderStakes : SetHolderStake(k, s)
    \/ \E k \in Persons : Prove(k)
    \/ \E k \in Persons : Revoke(k)
    \/ \E k \in Persons, i \in Insts : BindStaff(k, i) \/ UnbindStaff(k, i)
    \/ Tick

Spec == Init /\ [][Next]_vars

\* Nodes are interchangeable. Registrations are interchangeable only while every
\* one has the same beneficial owner (SameOwner): configs with DistinctOwners use
\* SymmNodes, or TLC would under-explore.
Symm == Permutations(Nodes) \cup Permutations(Insts)
SymmNodes == Permutations(Nodes)

-----------------------------------------------------------------------------
(* Invariants, named after the white paper tags *)

\* INV-W1: weight only with a non-revocation proof no older than D, made unrevoked.
INV_W1 ==
    \A k \in Persons : ImplInd(k) > 0 =>
        /\ proofAt[k] >= 0 /\ now - proofAt[k] <= D
        /\ (revokedAt[k] = -1 \/ proofAt[k] < revokedAt[k])

\* INV-W2: an eligible token weighs between 1 and 2, however many nodes it runs.
INV_W2 ==
    \A k \in Persons :
        /\ ImplInd(k) = 0 \/ (Q <= ImplInd(k) /\ ImplInd(k) <= 2 * Q)
        /\ (Attested(k) /\ OwnNodes(k) # {}) => ImplInd(k) >= Q

\* INV-W3: W_owner(O) = min(fleet(N_O), 2 x S_O, cap(n_inst) x W_total), with N_O
\* and S_O over all of O's registrations: the credited weight never exceeds the
\* aggregate formula, and equals it (capped) whenever the pool cap does not bind.
INV_W3_Bound == \A o \in Owners : OwnerWeight(o) <= OwnerRawSpec(o)
INV_W3_Exact ==
    \A o \in Owners : CappedSum <= PoolCap => OwnerWeight(o) = Min(OwnerRawSpec(o), OwnerCap)
INV_W3 == INV_W3_Bound /\ INV_W3_Exact

\* INV-W4: each beneficial owner <= cap(n_inst) x W_total; pool <= PoolBps of W_total;
\* no owner is ever credited more than its own raw weight (no redistribution).
INV_W4 ==
    /\ \A o \in Owners : OwnerWeight(o) * 10000 <= CapBps(Cardinality(ActiveInsts)) * WTotal
    /\ WInst * 10000 <= PoolBps * WTotal
    /\ \A o \in Owners : OwnerWeight(o) <= OwnerRaw(o)

\* INV-W5: a natural person's individual weight is at most 2; nodes on employer
\* hardware add nothing to it (they count to the employer's capped fleet).
INV_W5 == \A k \in Persons : ImplInd(k) <= 2 * Q

\* INV-W6: each token is bound as staff operator to at most one institution.
INV_W6 == \A k \in Persons : Cardinality(staffSet[k]) <= 1

\* INV-F2: holder-tier stake gives no weight; self-stake acts only through f.
INV_F2 ==
    \A k \in Persons : ImplInd(k) = IF Attested(k) /\ OwnNodes(k) # {}
                                    THEN StakeFactor(selfStake[k]) ELSE 0

\* INV-I7: a revocation reaches weight within D epochs.
INV_I7 == \A k \in Persons : (revokedAt[k] # -1 /\ now > revokedAt[k] + D) => ImplInd(k) = 0

=============================================================================
