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
\*
\* E1-1 part 2 / E1-2 (the executor wiring, core/execution/src/executor/mergeset.rs
\* settle_tok1b): the released amount is split (INV-E6); only the consensus share leaves the
\* pool, the participation share is RESERVED in it (owner 2026-11-30 05:20Z, Q16). The
\* recipient of a block is an account without code ("eoa"), a contract that accepts the
\* value through its own code ("code_accepts"), or one that refuses it ("code_refuses"): an
\* account with code is paid by an EVM call, so its accounting records every grain it gets;
\* an account without code may not hold SALT on the TOK1B genesis (owner R6.9), so it is
\* never paid. A refused or codeless consensus share stays in the pool as FORFEITED, a total
\* kept apart from the participation reserve. The release is limited by the pool minus both totals, so neither
\* is released twice. (The executor also limits the release by the allocation minus
\* everything released, which only binds after a value is sent into the pool; this model
\* has no such inflow, so that bound never binds here.) Mutations:
\*   balance_write     : a code account is credited by a balance write (its code never
\*                       runs; a refusing contract is credited anyway)  -> NoStrandedPayout
\*   pay_participation : the participation share is paid out too      -> ConsensusOnly
\*   reserve_recycled  : the release is limited by the whole pool balance, so the reserve
\*                       is released again at the tail (TOK-REV-7 on chain#537):
\*                       more than the pool is released          -> PaidMatchesOwed
\*   mixed_reserve     : a refused consensus share is added to the participation reserve
\*                       (one total for both; TOK-REV-9 on chain#576) -> ReserveIsParticipation
\*   pay_codeless      : an account without code is paid by a balance write (the rule before
\*                       owner R6.9)                                 -> NoCodelessPayout
EXTENDS Naturals, Sequences, FiniteSets, EconConstants

CONSTANTS InitialPool, Window, MaxTime, Drift, Mutation, Kinds
ASSUME Kinds \subseteq {"eoa", "code_accepts", "code_refuses"} /\ Kinds # {}
ASSUME Mutation \in {"none", "early_clock", "raw_timestamp", "mint", "balance_write",
                     "pay_participation", "reserve_recycled", "mixed_reserve",
                     "pay_codeless"}
ASSUME Window \in Nat /\ Window % 2 = 1

\* mainnet: whether T0 has been set; t0: its value (meaningful only when mainnet).
\* paidBeta/paidBase: RELEASED by the schedule; paidOut: left the pool to recipients;
\* reserved: the participation share, kept in the pool; forfeited: consensus shares not paid,
\* kept in the pool; credited: what recipients' own accounting recorded (an account without
\* code records its balance; a contract records what its code saw); consReleased: a history
\* variable, the consensus shares released so far; codelessPaid: what accounts without code
\* received (owner R6.9: always 0).
VARIABLES now, stamps, clock, mainnet, t0, pool, paidBeta, paidBase, paidOut, reserved,
          forfeited, credited, consReleased, codelessPaid
vars == <<now, stamps, clock, mainnet, t0, pool, paidBeta, paidBase, paidOut, reserved,
          forfeited, credited, consReleased, codelessPaid>>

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
    /\ paidOut = 0 /\ reserved = 0 /\ forfeited = 0 /\ credited = 0 /\ consReleased = 0
    /\ codelessPaid = 0

\* Real time advances.
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<stamps, clock, mainnet, t0, pool, paidBeta, paidBase, paidOut, reserved,
                   forfeited, credited, consReleased, codelessPaid>>

\* A block with producer timestamp ts within Drift of real time, whose recipient is of kind k;
\* releases the schedule delta and pays its consensus share.
Produce(ts, k) ==
    LET s2 == [i \in 1..Window |-> IF i < Window THEN stamps[i + 1] ELSE ts]
        c2 == IF Mutation = "raw_timestamp" THEN ts ELSE Max(clock, Median(s2))
        db == Sub0(BetaOwed(c2, mainnet, t0), BetaOwed(clock, mainnet, t0))
        dB == Sub0(BaseOwed(c2, mainnet, t0), BaseOwed(clock, mainnet, t0))
        avail == IF Mutation = "reserve_recycled" THEN pool ELSE pool - reserved - forfeited
        pb == Min(db, avail)
        pB == Min(dB, avail - pb)
        rel == pb + pB
        cons == IF Mutation = "pay_participation" THEN rel
                ELSE (rel * ConsensusShareBps) \div 10000
        \* What leaves the pool, and what the recipient's own accounting records.
        out == IF k = "code_refuses" /\ Mutation # "balance_write" THEN 0
               ELSE IF k = "eoa" /\ Mutation # "pay_codeless" THEN 0
               ELSE cons
        rec == IF k # "eoa" /\ Mutation = "balance_write" THEN 0 ELSE out
    IN /\ stamps' = s2
       /\ clock' = c2
       /\ paidBeta' = paidBeta + pb
       /\ paidBase' = paidBase + pB
       /\ pool' = IF Mutation = "mint" THEN pool ELSE pool - out
       /\ paidOut' = paidOut + out
       /\ reserved' = IF Mutation = "mixed_reserve" THEN reserved + (rel - out)
                      ELSE reserved + (rel - cons)
       /\ forfeited' = IF Mutation = "mixed_reserve" THEN forfeited ELSE forfeited + (cons - out)
       /\ consReleased' = consReleased + cons
       /\ credited' = credited + rec
       /\ codelessPaid' = codelessPaid + (IF k = "eoa" THEN out ELSE 0)
       /\ UNCHANGED <<now, mainnet, t0>>

\* Mainnet activation at admission: T0 is the emission clock at that moment (INV-E2).
Activate ==
    /\ ~mainnet /\ clock >= BetaDurationMinMonths
    /\ mainnet' = TRUE /\ t0' = clock
    /\ UNCHANGED <<now, stamps, clock, pool, paidBeta, paidBase, paidOut, reserved, forfeited,
                   credited, consReleased, codelessPaid>>

Next ==
    \/ Tick
    \/ Activate
    \/ \E ts \in Sub0(now, Drift)..(now + Drift), k \in Kinds : Produce(ts, k)

Spec == Init /\ [][Next]_vars

TypeOK == /\ pool \in Nat /\ paidBeta \in Nat /\ paidBase \in Nat /\ clock \in Nat
          /\ paidOut \in Nat /\ reserved \in Nat /\ forfeited \in Nat /\ credited \in Nat
          /\ consReleased \in Nat /\ codelessPaid \in Nat

\* INV-S1 (pool part) / INV-S3: every grain paid out left the pool; none was created.
PoolConservation == pool + paidOut = InitialPool
\* Every released grain is paid out, reserved or forfeited.
ReleaseSplit == paidBeta + paidBase = paidOut + reserved + forfeited
\* INV-E6 with owner Q16: only the consensus share is ever paid out or forfeited.
ConsensusOnly == (paidOut + forfeited) * 10000 <= (paidBeta + paidBase) * ConsensusShareBps
\* The reserve is exactly the participation share released; the forfeited total holds only
\* consensus shares (the two are kept apart, so the reserve can later follow its own rule).
ReserveIsParticipation == reserved + consReleased = paidBeta + paidBase
ForfeitIsConsensusOnly == paidOut + forfeited = consReleased
\* Payout rule: every grain that left the pool is recorded by its recipient's own accounting
\* (no reward stranded in a contract that cannot account for it).
NoStrandedPayout == credited = paidOut
\* Owner R6.9: an account without code is never paid; the pool keeps its share.
NoCodelessPayout == codelessPaid = 0
\* INV-E1, INV-E3, INV-E7 refinement: what was paid is exactly the schedule at the clock,
\* limited by the pool (so per-block payments neither double-pay nor skip time).
PaidMatchesOwed == paidBeta + paidBase = Min(BetaOwed(clock, mainnet, t0) + BaseOwed(clock, mainnet, t0), InitialPool)
\* INV-E2: no halving-schedule emission before T0.
NoBaseBeforeT0 == ~mainnet => paidBase = 0
\* INV-E7: the beta release never exceeds the flat release over the maximum beta duration.
BetaBounded == paidBeta <= BetaPerMonth * BetaDurationMaxMonths
\* INV-E4 (safety half): nothing is paid beyond the pool.
NoOverdraw == paidBeta + paidBase <= InitialPool /\ paidOut <= InitialPool

\* Reachability probes (each has a cfg that must report it violated, so the passing runs above
\* are known to cover an exhausted pool and a clock past the first halving after T0).
\* (Released to exhaustion: the pool minus the reserve and the forfeited total is empty.)
PoolNeverEmpty == pool - reserved - forfeited > 0
NeverPastFirstHalving == ~(mainnet /\ clock >= t0 + P)

====
