---- MODULE EmissionClock ----
\* created: 2026-11-30 | branch: feat/tok1b-e1-1-emission-clock | author: Larry Klosowski | status: draft
\* TOK1B ECON-S1 E1-1. The executor's ONE time-based emission path, per block, as a
\* refinement of the period-level Emission module (SPEC-S1 T1-2, chain#518).
\*
\* Each accepting block carries a producer timestamp. The emission clock is the median of the
\* last Window timestamps, never moved backwards (clock' = max(clock, median)). A block pays
\* Owed(clock') - Owed(clock), where Owed(c) is the cumulative schedule at clock c:
\*   * beta: a flat BetaPerMonth from the beta start (time 0) until T0, at most
\*     BetaDurationMaxMonths (INV-E7), off the halving clock;
\*   * base: from T0 only (INV-E2), epoch k pays EmissionSchedule[k] (then the floor epoch)
\*     spread evenly over the halving period (INV-E1, INV-E3).
\* The payment is DEBITED from the emission pool, never minted (INV-S1 for the pool), and is
\* limited by what the pool holds, so emission stops exactly at exhaustion (INV-E4, safety half).
\* Because the clock is monotone, per-block payments telescope: the sum paid equals the
\* schedule at the current clock, limited by the pool (PaidMatchesOwed). That is the property
\* the Rust rule (core/economics/src/tok1b_emission.rs) is tested against.
\*
\* Units: months and model units of SupplyUnitSalt SALT (EconConstants, generated from
\* economics/salt-economics.toml). T0 is chosen by Activate (mainnet activation at admission).
\* Mutation selects a seeded bug for the negative configs; "none" is the design:
\*   early_clock   : the base schedule counts from the beta start, not T0   -> NoBaseBeforeT0
\*   raw_timestamp : the clock follows the raw producer timestamp (may go back) -> PaidMatchesOwed
\*   mint          : a payment is credited without debiting the pool          -> PoolConservation
EXTENDS Naturals, Sequences, FiniteSets, EconConstants

CONSTANTS InitialPool, Window, MaxTime, Drift, Mutation
ASSUME Mutation \in {"none", "early_clock", "raw_timestamp", "mint"}
ASSUME Window \in Nat /\ Window % 2 = 1

\* mainnet: whether T0 has been set; t0: its value (meaningful only when mainnet).
VARIABLES now, stamps, clock, mainnet, t0, pool, paidBeta, paidBase
vars == <<now, stamps, clock, mainnet, t0, pool, paidBeta, paidBase>>

Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b
Sub0(a, b) == IF a > b THEN a - b ELSE 0

P == HalvingPeriodMonths
FloorEpoch == FloorPerYear * (P \div 12)
EpochAmt(k) == IF k < Len(EmissionSchedule) THEN EmissionSchedule[k + 1] ELSE FloorEpoch
RECURSIVE SumEpochs(_)
SumEpochs(k) == IF k = 0 THEN 0 ELSE SumEpochs(k - 1) + EpochAmt(k - 1)
\* Cumulative base d months after T0: whole epochs, then the current epoch pro rata (floored).
BaseCum(d) == LET k == d \div P IN SumEpochs(k) + (EpochAmt(k) * (d % P)) \div P
BetaCum(d) == BetaPerMonth * Min(d, BetaDurationMaxMonths)

\* Schedule owed at clock c for activation t.
BaseStart(t) == IF Mutation = "early_clock" THEN 0 ELSE t
BetaOwed(c, m, t) == BetaCum(IF m THEN Min(c, t) ELSE c)
BaseOwed(c, m, t) == IF ~m
                    THEN (IF Mutation = "early_clock" THEN BaseCum(c) ELSE 0)
                    ELSE BaseCum(Sub0(c, BaseStart(t)))

\* Median of an odd-length sequence of naturals.
Median(s) == CHOOSE m \in {s[i] : i \in 1..Len(s)} :
    /\ Cardinality({i \in 1..Len(s) : s[i] < m}) <= Len(s) \div 2
    /\ Cardinality({i \in 1..Len(s) : s[i] > m}) <= Len(s) \div 2

Init ==
    /\ now = 0
    /\ stamps = [i \in 1..Window |-> 0]
    /\ clock = 0
    /\ mainnet = FALSE /\ t0 = 0
    /\ pool = InitialPool
    /\ paidBeta = 0 /\ paidBase = 0

\* Real time advances.
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<stamps, clock, mainnet, t0, pool, paidBeta, paidBase>>

\* A block with producer timestamp ts within Drift of real time; pays the schedule delta.
Produce(ts) ==
    LET s2 == [i \in 1..Window |-> IF i < Window THEN stamps[i + 1] ELSE ts]
        c2 == IF Mutation = "raw_timestamp" THEN ts ELSE Max(clock, Median(s2))
        db == Sub0(BetaOwed(c2, mainnet, t0), BetaOwed(clock, mainnet, t0))
        dB == Sub0(BaseOwed(c2, mainnet, t0), BaseOwed(clock, mainnet, t0))
        pb == Min(db, pool)
        pB == Min(dB, pool - pb)
    IN /\ stamps' = s2
       /\ clock' = c2
       /\ paidBeta' = paidBeta + pb
       /\ paidBase' = paidBase + pB
       /\ pool' = IF Mutation = "mint" THEN pool - pb ELSE pool - pb - pB
       /\ UNCHANGED <<now, mainnet, t0>>

\* Mainnet activation at admission: T0 is the emission clock at that moment (INV-E2).
Activate ==
    /\ ~mainnet /\ clock >= BetaDurationMinMonths
    /\ mainnet' = TRUE /\ t0' = clock
    /\ UNCHANGED <<now, stamps, clock, pool, paidBeta, paidBase>>

Next ==
    \/ Tick
    \/ Activate
    \/ \E ts \in Sub0(now, Drift)..(now + Drift) : Produce(ts)

Spec == Init /\ [][Next]_vars

TypeOK == pool \in Nat /\ paidBeta \in Nat /\ paidBase \in Nat /\ clock \in Nat

\* INV-S1 (pool part) / INV-S3: every grain paid left the pool; none was created.
PoolConservation == pool + paidBeta + paidBase = InitialPool
\* INV-E1, INV-E3, INV-E7 refinement: what was paid is exactly the schedule at the clock,
\* limited by the pool (so per-block payments neither double-pay nor skip time).
PaidMatchesOwed == paidBeta + paidBase = Min(BetaOwed(clock, mainnet, t0) + BaseOwed(clock, mainnet, t0), InitialPool)
\* INV-E2: no halving-schedule emission before T0.
NoBaseBeforeT0 == ~mainnet => paidBase = 0
\* INV-E7: the beta release never exceeds the flat release over the maximum beta duration.
BetaBounded == paidBeta <= BetaPerMonth * BetaDurationMaxMonths
\* INV-E4 (safety half): nothing is paid beyond the pool.
NoOverdraw == paidBeta + paidBase <= InitialPool

\* Reachability probes (each has a cfg that must report it violated, so the passing runs above
\* are known to cover an exhausted pool and a clock past the first halving after T0).
PoolNeverEmpty == pool > 0
NeverPastFirstHalving == ~(mainnet /\ clock >= t0 + P)

====
