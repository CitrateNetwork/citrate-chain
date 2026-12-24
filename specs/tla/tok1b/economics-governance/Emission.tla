---- MODULE Emission ----
\* created: 2026-11-30 | branch: feat/tok1b-t1-econ-specs | author: Larry Klosowski | status: draft
\* TOK1B SPEC-S1 T1-2. Time-based emission from the genesis emission pool: a flat beta release
\* off the halving clock, then from mainnet T0 a base schedule that halves every halving period
\* until the floor, continues at the floor until the pool is exhausted, plus a security top-up
\* capped at the base and computed only from a fresh oracle reading of >= 3 venues; each
\* period's emission splits 60/40 between consensus duties and node participation.
\* Invariants (planset 03): INV-E1..INV-E9.
\* Units: model units of SupplyUnitSalt SALT (EconConstants, generated); mainnet periods are one
\* year, beta periods one month. The expected base is recomputed here from FirstEpochEmission
\* and FloorPerYear, independently of the generated EmissionSchedule table, so the table and the
\* rule cannot drift together. InitialPool is the pool at the start (the real cfg substitutes
\* Alloc_EMISSION_POOL; the exhaustion cfg a small pool so exhaustion is reachable).
\* Fairness for INV-E4 liveness: weak fairness on BetaMonth, Activate and YearEnd; checked by the _exhaust cfg.
\* Mutation selects a seeded bug for the negative configs; "none" is the design.
EXTENDS Naturals, Sequences, EconConstants

CONSTANTS InitialPool, Identities, ClaimSet, MaxYears, Mutation
ASSUME Mutation \in {"none", "early_clock", "topup_above_base", "topup_stale", "beta_no_cap", "split_floor"}

VARIABLES phase, betaMonths, betaOut, claims, year, pool, cumBase, cumTopup,
          lastBase, lastTopup, lastPay, lastCons, lastPart, lastFresh, lastVenues, preT0Halving
vars == <<phase, betaMonths, betaOut, claims, year, pool, cumBase, cumTopup,
          lastBase, lastTopup, lastPay, lastCons, lastPart, lastFresh, lastVenues, preT0Halving>>

YearsPerEpoch == HalvingPeriodMonths \div 12
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b
RECURSIVE Pow2(_)
Pow2(k) == IF k = 0 THEN 1 ELSE 2 * Pow2(k - 1)

\* INV-E1/E3 from first principles: epoch k releases max(First / 2^k, floor x epoch length).
ExpectedEpoch(k) == Max(FirstEpochEmission \div Pow2(k), FloorPerYear * YearsPerEpoch)
ExpectedBase(y) == ExpectedEpoch(y \div YearsPerEpoch) \div YearsPerEpoch
\* What the executor uses: the generated table, then the floor.
TableBase(y) == LET k == y \div YearsPerEpoch IN
    (IF k < Len(EmissionSchedule) THEN EmissionSchedule[k + 1] ELSE FloorPerYear * YearsPerEpoch)
        \div YearsPerEpoch

BetaPoolBps == 10000            \* beta claims are counted in basis points of the beta pool

Init ==
    /\ phase = "beta"
    /\ betaMonths = 0
    /\ betaOut = 0
    /\ claims = [i \in Identities |-> 0]
    /\ year = 0
    /\ pool = InitialPool
    /\ cumBase = 0 /\ cumTopup = 0
    /\ lastBase = 0 /\ lastTopup = 0 /\ lastPay = 0 /\ lastCons = 0 /\ lastPart = 0
    /\ lastFresh = TRUE /\ lastVenues = TopupMinVenues
    /\ preT0Halving = 0

\* INV-E7: flat monthly beta release from the pool; the halving clock does not move.
BetaMonth ==
    /\ phase = "beta" /\ betaMonths < BetaDurationMaxMonths
    /\ LET r == Min(BetaPerMonth, pool) IN
         /\ pool' = pool - r
         /\ betaOut' = betaOut + r
    /\ betaMonths' = betaMonths + 1
    /\ UNCHANGED <<phase, claims, year, cumBase, cumTopup, lastBase, lastTopup, lastPay,
                   lastCons, lastPart, lastFresh, lastVenues, preT0Halving>>

\* INV-E9: an identity's beta claims stay within its cap (bps of the beta pool).
Claim(i, a) ==
    /\ phase = "beta"
    /\ claims[i] + a <= (IF Mutation = "beta_no_cap" THEN BetaPoolBps ELSE BetaPerIdentityCapBps)
    /\ claims' = [claims EXCEPT ![i] = @ + a]
    /\ UNCHANGED <<phase, betaMonths, betaOut, year, pool, cumBase, cumTopup, lastBase, lastTopup,
                   lastPay, lastCons, lastPart, lastFresh, lastVenues, preT0Halving>>

\* Seeded bug only: the halving clock runs from the start of the beta.
EarlyHalvingYear ==
    /\ Mutation = "early_clock" /\ phase = "beta"
    /\ LET r == Min(TableBase(0), pool) IN
         /\ pool' = pool - r
         /\ preT0Halving' = preT0Halving + r
    /\ UNCHANGED <<phase, betaMonths, betaOut, claims, year, cumBase, cumTopup, lastBase,
                   lastTopup, lastPay, lastCons, lastPart, lastFresh, lastVenues>>

\* Mainnet activation at admission (GM); T0 = now; year counts from here (INV-E2).
Activate ==
    /\ phase = "beta" /\ betaMonths >= BetaDurationMinMonths
    /\ phase' = "mainnet"
    /\ UNCHANGED <<betaMonths, betaOut, claims, year, pool, cumBase, cumTopup, lastBase,
                   lastTopup, lastPay, lastCons, lastPart, lastFresh, lastVenues, preT0Halving>>

TopupOk(fresh, venues) == Mutation = "topup_stale" \/ (fresh /\ venues >= TopupMinVenues)
TopupChoices(base) == {0, base} \cup (IF Mutation = "topup_above_base" THEN {base + 1} ELSE {})

\* One mainnet year: base from the schedule, limited by the pool; optional top-up (the oracle
\* reading is nondeterministic: fresh or stale, 2 or 3 venues); the 60/40 split, remainder to
\* participation so the parts sum exactly.
YearEnd ==
    /\ phase = "mainnet" /\ year < MaxYears /\ pool > 0
    /\ \E fresh \in BOOLEAN, venues \in {TopupMinVenues - 1, TopupMinVenues} :
       \E t \in TopupChoices(TableBase(year)) :
         LET base == Min(TableBase(year), pool)
             top == IF TopupOk(fresh, venues) THEN Min(t, pool - base) ELSE 0
             pay == base + top
             cons == (pay * ConsensusShareBps) \div 10000
         IN /\ pool' = pool - pay
            /\ cumBase' = cumBase + base
            /\ cumTopup' = cumTopup + top
            /\ lastBase' = base /\ lastTopup' = top /\ lastPay' = pay
            /\ lastCons' = cons
            /\ lastPart' = IF Mutation = "split_floor" THEN (pay * ParticipationShareBps) \div 10000 ELSE pay - cons
            /\ lastFresh' = fresh /\ lastVenues' = venues
    /\ year' = year + 1
    /\ UNCHANGED <<phase, betaMonths, betaOut, claims, preT0Halving>>

Next ==
    \/ BetaMonth \/ EarlyHalvingYear \/ Activate \/ YearEnd
    \/ \E i \in Identities, a \in ClaimSet : Claim(i, a)

Spec == Init /\ [][Next]_vars /\ WF_vars(BetaMonth) /\ WF_vars(Activate) /\ WF_vars(YearEnd)

TypeOK == pool \in Nat /\ cumBase \in Nat /\ cumTopup \in Nat

\* INV-E4 (safety half) / INV-S1 for the pool: emission only moves grains out of the pool.
PoolConservation == pool + betaOut + cumBase + cumTopup + preT0Halving = InitialPool

\* INV-E1: each mainnet year's base is the halving rule's value (or what the pool has left).
BaseFollowsHalving == (phase = "mainnet" /\ year > 0) =>
    lastBase = Min(ExpectedBase(year - 1), lastBase + pool + lastTopup)
\* INV-E2: no halving-schedule emission before T0.
NoEmissionBeforeT0 == preT0Halving = 0 /\ (phase = "beta" => cumBase = 0)
\* INV-E3: the base never falls below the floor while the pool can pay it.
BaseAtLeastFloor == (phase = "mainnet" /\ year > 0 /\ pool > 0) => lastBase >= FloorPerYear
\* INV-E5: top-up <= base for the period.
TopupCapped == lastTopup * 10000 <= lastBase * TopupMaxBpsOfBase
\* INV-E6: the shares sum to the period's emission.
SplitExact == lastCons + lastPart = lastPay
\* INV-E7: beta releases are flat per month, from the pool.
BetaFlat == phase = "beta" => betaOut = Min(BetaPerMonth * betaMonths, InitialPool)
\* INV-E8: a top-up only from a fresh reading of >= TopupMinVenues venues.
NoTopupWhenStale == lastTopup > 0 => (lastFresh /\ lastVenues >= TopupMinVenues)
\* INV-E9: per-identity beta cap.
BetaPerIdentityCapped == \A i \in Identities : claims[i] <= BetaPerIdentityCapBps

\* INV-E4 (liveness half): emission stops exactly at exhaustion; checked with a small pool.
EventuallyExhausted == <>(pool = 0)

====
