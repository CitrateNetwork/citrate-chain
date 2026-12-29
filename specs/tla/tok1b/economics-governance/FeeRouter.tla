---- MODULE FeeRouter ----
\* created: 2026-11-30 | branch: feat/tok1b-t1-econ-specs | author: Larry Klosowski | status: draft
\* TOK1B SPEC-S1 T1-4. Marketplace fee split, base-fee burn, oracle-priced quotes and staking
\* principal. The fee is 10% of a job's value, split 50% buy-and-burn, 25% stakers, 25%
\* treasury, with the treasury share taken as the remainder so no grain is lost to rounding.
\* Invariants (planset 03): INV-F1, INV-F3, INV-F5, INV-O1, INV-O2, INV-O3.
\* INV-F4 (buy-and-burn delay and price band) waits for its bounds ([open] in
\* salt-economics.toml) and the ECON-S2 pool design. StaleBound and MaxMoveBps are small-model
\* values for the [open] oracle staleness and per-update move bound. Amounts are integer grains
\* of a job's value (JobValues); prices are integer quote units.
\* Mutation selects a seeded bug for the negative configs; "none" is the design.
EXTENDS Integers, EconConstants

CONSTANTS JobValues, Prices, StaleBound, MaxMoveBps, Stakes, MaxSteps, Mutation
ASSUME Mutation \in {"none", "floor_each", "base_to_producer", "quote_stale",
                     "unbounded_move", "exit_penalty"}

VARIABLES last, baseSeen, baseBurned, producer, price, age, lastVenues, lastMove, quoted,
          principal, returned, steps
vars == <<last, baseSeen, baseBurned, producer, price, age, lastVenues, lastMove, quoted,
          principal, returned, steps>>

Abs(x) == IF x < 0 THEN -x ELSE x

Split(v) ==
    LET fee == (v * MarketplaceFeeBps) \div 10000
        burn == (fee * BurnShareBps) \div 10000
        st == (fee * StakersShareBps) \div 10000
        tr == IF Mutation = "floor_each" THEN (fee * TreasuryShareBps) \div 10000
              ELSE fee - burn - st
    IN [v |-> v, fee |-> fee, burn |-> burn, stakers |-> st, treasury |-> tr, provider |-> v - fee]

Init ==
    /\ last = Split(0)
    /\ baseSeen = 0 /\ baseBurned = 0 /\ producer = 0
    /\ price \in Prices /\ age = 0 /\ lastVenues = OracleMinVenues /\ lastMove = 0
    /\ quoted = FALSE
    /\ principal = 0 /\ returned = 0
    /\ steps = 0

Step == steps' = steps + 1

Job(v) ==
    /\ last' = Split(v)
    /\ Step
    /\ UNCHANGED <<baseSeen, baseBurned, producer, price, age, lastVenues, lastMove, quoted,
                   principal, returned>>

\* INV-F3: the base fee is destroyed; any priority fee goes to the producer.
Tx(base, tip) ==
    /\ baseSeen' = baseSeen + base
    /\ IF Mutation = "base_to_producer"
         THEN baseBurned' = baseBurned /\ producer' = producer + base + tip
         ELSE baseBurned' = baseBurned + base /\ producer' = producer + tip
    /\ Step
    /\ UNCHANGED <<last, price, age, lastVenues, lastMove, quoted, principal, returned>>

\* INV-O1, INV-O3: an update needs >= OracleMinVenues venues and moves at most MaxMoveBps.
PriceUpdate(p, venues) ==
    /\ venues >= OracleMinVenues
    /\ (Abs(p - price) * 10000 <= price * MaxMoveBps \/ Mutation = "unbounded_move")
    /\ lastMove' = (Abs(p - price) * 10000) \div price
    /\ price' = p /\ age' = 0 /\ lastVenues' = venues
    /\ Step
    /\ UNCHANGED <<last, baseSeen, baseBurned, producer, quoted, principal, returned>>

Age ==
    /\ age' = age + 1
    /\ quoted' = FALSE
    /\ Step
    /\ UNCHANGED <<last, baseSeen, baseBurned, producer, price, lastVenues, lastMove, principal,
                   returned>>

\* INV-O2: a quote from a stale price is refused.
Quote ==
    /\ (age <= StaleBound \/ Mutation = "quote_stale")
    /\ quoted' = TRUE
    /\ Step
    /\ UNCHANGED <<last, baseSeen, baseBurned, producer, price, age, lastVenues, lastMove,
                   principal, returned>>

\* INV-F5: staking for the fee share; principal is never reduced on exit.
Stake(a) ==
    /\ principal = 0
    /\ principal' = a /\ returned' = 0
    /\ Step
    /\ UNCHANGED <<last, baseSeen, baseBurned, producer, price, age, lastVenues, lastMove, quoted>>

Unstake ==
    /\ principal > 0
    /\ returned' = IF Mutation = "exit_penalty" THEN principal - 1 ELSE principal
    /\ principal' = 0
    /\ Step
    /\ UNCHANGED <<last, baseSeen, baseBurned, producer, price, age, lastVenues, lastMove, quoted>>

Next ==
    \/ \E v \in JobValues : Job(v)
    \/ \E b \in {0, 7}, t \in {0, 1} : Tx(b, t)
    \/ \E p \in Prices, n \in {OracleMinVenues - 1, OracleMinVenues} : PriceUpdate(p, n)
    \/ Age \/ Quote \/ Unstake
    \/ \E a \in Stakes : Stake(a)

Spec == Init /\ [][Next]_vars

StepBound == steps <= MaxSteps

\* INV-F1: burn + stakers + treasury = fee, and fee + provider = job value, exactly.
FeeSplitExact == last.burn + last.stakers + last.treasury = last.fee /\ last.fee + last.provider = last.v
\* INV-F3.
BaseFeeDestroyed == baseBurned = baseSeen
\* INV-O1.
PriceFromEnoughVenues == lastVenues >= OracleMinVenues
\* INV-O2.
NoStaleQuote == quoted => age <= StaleBound
\* INV-O3.
PriceMoveBounded == lastMove <= MaxMoveBps
\* INV-F5.
PrincipalKept == (principal = 0 /\ returned > 0) => returned \in Stakes

====
