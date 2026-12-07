---- MODULE OracleV2 ----
\* created: 2026-11-30 | branch: tok1b/e2-6-oracle-v2-tla | author: Larry Klosowski | status: draft
\* TOK1B ECON-S2 E2-6 (oracle v2 ADR, citrate-federation#745,
\* .agentile/adrs/ADR-2026-11-30-oracle-v2.md). The oracle side of INV-O1, INV-O2, INV-O3 and
\* INV-E8; FeeRouter.tla (SPEC-S1 T1-4) models one consumer of one feed, this module models the
\* feeds and EVERY consumer of the ADR's register.
\*
\* Feeds (ADR section 1): "salt_quote" (SALT_USD quote window), "salt_90d" (SALT_USD 90-day
\* window, read by the top-up) and "compute" (COMPUTE_USD). Each has its own observation time.
\* A committee round for one feed carries the observed median m of its quorum (at least Quorum of
\* CommitteeSize members, a strict majority; section 4), the oldest and newest observation times
\* among the quorum's submissions (the round takes the OLDEST, section 4), and the number of
\* venues behind it. The stored price steps toward m by at most MaxMoveBps (section 6); while it
\* differs from m the feed is catching up and is not fresh. Time is the block timestamp in
\* seconds; a block advances it by any of BlockSecs. A consumer is served only if every feed it
\* reads is fresh, at market and the oracle is not paused; otherwise the call reverts (fails
\* closed). For the top-up (E1-3) "reverting" means computing no top-up.
\* Genesis (section 5): no price. Modelled as every feed observed StaleSecs + 1 before time 0,
\* so it is stale until its first round. (The model's first round steps from InitPrice; the
\* contract's first round stores the observed median directly.)
\*
\* Mutation selects a seeded bug for the negative configs; "none" is the v2 design. The first
\* five are behaviours of the live v1 ComputePricingOracle (chain main 410f3a7c):
\*   stale_view     : one consumer view is served without a freshness check
\*                    (v1 saltPerPflopHour, computeToSalt, estimateJobCost)       -> NoStaleRead
\*   shared_clock   : freshness of every feed is judged by the last update of ANY feed
\*                    (v1 isPriceStale uses one lastUpdateBlock for both tracks)  -> NoStaleRead
\*   blocks         : freshness is counted in blocks at a nominal block time
\*                    (v1 MAX_STALENESS = 7200 blocks at an assumed 12 s)         -> NoStaleRead
\*   post_time      : freshness counts from the posting time, not the observation time
\*                    (v1 stores only lastUpdateBlock)                            -> NoStaleRead
\*   thin           : an update from fewer than MinReporters venues is applied
\*                    (v1 has no venue count)                                     -> EnoughVenues
\*   unbounded_move : the stored price jumps to the observed median              -> PriceMoveBounded
\*   no_cooldown    : updates of one feed are not spaced by MinIntervalSecs, so bounded
\*                    moves compound within one block (C037(a) class)           -> UpdatesSpaced
\*   serve_catchup  : a catch-up step (stored price # observed median) is served -> ServedAtMarket
\*   no_quorum      : a round finalises with one submission fewer than Quorum    -> QuorumMet
\*   max_observed   : a round takes the NEWEST observation time of its quorum     -> NoStaleRead
\*   ignore_pause   : consumers are served while the oracle is paused            -> NoReadWhilePaused
EXTENDS Integers, FiniteSets

CONSTANTS
    InitPrice,        \* placeholder price before the first round (fixed-point integer, model units)
    Prices,           \* medians a round may observe
    StaleSecs,        \* oracle.staleness_seconds = 900 (owner 2026-11-30 06:45Z)
    MaxReportLagSecs, \* oracle.max_report_lag_seconds = 300 (lead decision 09:59Z; < StaleSecs)
    MaxMoveBps,       \* oracle.max_move_bps_per_update = 500 (owner 06:45Z)
    MinIntervalSecs,  \* oracle.min_update_interval_seconds = 60 (lead decision Q24, 07:39Z)
    MinReporters,     \* oracle.min_venues (3 in salt-economics.toml)
    CommitteeSize,    \* oracle.committee_min_members = 5 seats (Q24; >= 3)
    QuorumBps,        \* oracle.committee_quorum_bps = 6700 (Q24; > 5000: a strict majority)
    MinQuorumCount,   \* oracle.committee_min_quorum_count = 3 (Q24; >= 2, a strict majority of CommitteeSize)
    BlockSecs,        \* possible block intervals in seconds
    NominalBlockSecs, \* the block time a block-counted bound assumes ("blocks" mutation)
    MaxTime,          \* model bound on the clock
    MaxRounds,        \* model bound on committee rounds (all feeds together; CONSTRAINT RoundBound)
    Mutation

ASSUME Mutation \in {"none", "stale_view", "shared_clock", "blocks", "post_time", "thin",
                     "unbounded_move", "no_cooldown", "serve_catchup", "no_quorum",
                     "max_observed", "ignore_pause"}
ASSUME InitPrice \in Prices /\ \A p \in Prices : p > 0
\* ADR section 5: the report lag is strictly below the staleness bound.
ASSUME MaxReportLagSecs < StaleSecs /\ NominalBlockSecs > 0 /\ MinReporters > 0
ASSUME MinIntervalSecs > 0
\* ADR section 4 constraints on the committee keys (enforced by the toml generator too).
ASSUME CommitteeSize >= 3 /\ QuorumBps > 5000 /\ QuorumBps <= 10000
ASSUME MinQuorumCount >= 2 /\ MinQuorumCount * 2 > CommitteeSize /\ MinQuorumCount <= CommitteeSize

\* Fewest submissions that finalise a round: the larger of the fraction and the absolute count.
QuorumByBps == (CommitteeSize * QuorumBps + 9999) \div 10000
Quorum == IF QuorumByBps > MinQuorumCount THEN QuorumByBps ELSE MinQuorumCount

\* The consumer register (ADR section 8); every one must fail closed.
Feeds == {"salt_quote", "salt_90d", "compute"}
Consumers == {"topup", "fee_router", "clearing", "credits", "quote_view"}
Uses(c) ==
    CASE c = "topup"      -> {"salt_90d"}               \* C1, C11: E1-3 security top-up (INV-E8)
      [] c = "fee_router" -> {"salt_quote"}             \* C2: E2-2 buy-and-burn band (INV-F4)
      [] c = "clearing"   -> {"salt_quote", "compute"}  \* C3, C10: clearing conversion, coop ramp
      [] c = "credits"    -> {"compute"}                \* C4, C5: credit purchase and price view
      [] c = "quote_view" -> {"salt_quote", "compute"}  \* C6-C9: public views, off-chain quotes
\* The consumer that "stale_view" leaves unchecked.
UncheckedView == "quote_view"

VARIABLES
    now,          \* block timestamp (seconds)
    height,       \* block number (kept at 0 unless Mutation = "blocks")
    price,        \* [Feeds -> Nat]: the stored price consumers read
    observed,     \* [Feeds -> Prices]: the observed median of the last round
    obsAt,        \* [Feeds -> Int]: observation time the contract stores for the current price
    trueObs,      \* [Feeds -> Int]: oldest observation behind the current price (= obsAt unless "max_observed")
    postAt,       \* [Feeds -> Int]: block timestamp of the last update
    postHeight,   \* [Feeds -> Nat]: block number of the last update ("blocks" only, else 0)
    venues,       \* [Feeds -> Nat]: venue count behind the current price
    submitters,   \* [Feeds -> Nat]: submissions behind the last finalised round
    moveOk,       \* [Feeds -> BOOLEAN]: ghost, the last update moved within MaxMoveBps
    spacedOk,     \* [Feeds -> BOOLEAN]: ghost, the last update came >= MinIntervalSecs after the one before
    lastAnyPost,  \* block timestamp of the last update of any feed ("shared_clock" only)
    paused,       \* the emergency multisig has paused the oracle
    servedOff,    \* ghost: the last served read used a feed whose stored price # observed median
    servedPaused, \* ghost: the last served read happened while paused
    rounds,       \* committee rounds finalised so far (model bound only)
    servedAge     \* true age of the oldest feed behind the last served read, capped at StaleSecs + 1

vars == <<now, height, price, observed, obsAt, trueObs, postAt, postHeight, venues, submitters,
          moveOk, spacedOk, lastAnyPost, paused, servedOff, servedPaused, rounds, servedAge>>

Abs(x) == IF x < 0 THEN -x ELSE x
Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
StaleBlocks == StaleSecs \div NominalBlockSecs
GenesisObs == -(StaleSecs + 1)

\* True age of a feed: seconds since the oldest observation its price reflects.
Age(f) == now - trueObs[f]

\* Freshness as a consumer judges it. The design judges each feed by its own stored observation.
Fresh(f) ==
    CASE Mutation = "shared_clock" -> now - lastAnyPost <= StaleSecs
      [] Mutation = "blocks"       -> height - postHeight[f] <= StaleBlocks
      [] Mutation = "post_time"    -> now - postAt[f] <= StaleSecs
      [] OTHER                     -> now - obsAt[f] <= StaleSecs

\* At market: the stored price equals the observed median (not mid catch-up).
AtMarket(f) == price[f] = observed[f] \/ Mutation = "serve_catchup"
Live == ~paused \/ Mutation = "ignore_pause"
Checked(c) == ~(Mutation = "stale_view" /\ c = UncheckedView)

Init ==
    /\ now = 0 /\ height = 0
    /\ price = [f \in Feeds |-> InitPrice]
    /\ observed = [f \in Feeds |-> InitPrice]
    /\ obsAt = [f \in Feeds |-> GenesisObs]
    /\ trueObs = [f \in Feeds |-> GenesisObs]
    /\ postAt = [f \in Feeds |-> GenesisObs]
    /\ postHeight = [f \in Feeds |-> 0]
    /\ venues = [f \in Feeds |-> MinReporters]
    /\ submitters = [f \in Feeds |-> Quorum]
    /\ moveOk = [f \in Feeds |-> TRUE]
    /\ spacedOk = [f \in Feeds |-> TRUE]
    /\ lastAnyPost = GenesisObs
    /\ paused = FALSE
    /\ servedOff = FALSE /\ servedPaused = FALSE
    /\ rounds = 0
    /\ servedAge = 0

\* A block: the timestamp advances by dt seconds.
Block(dt) ==
    /\ now + dt <= MaxTime
    /\ now' = now + dt
    /\ height' = IF Mutation = "blocks" THEN height + 1 ELSE 0
    /\ UNCHANGED <<price, observed, obsAt, trueObs, postAt, postHeight, venues, submitters,
                   moveOk, spacedOk, lastAnyPost, paused, servedOff, servedPaused, rounds, servedAge>>

\* The emergency multisig pauses or unpauses (INV-P5: pause only; it never posts a price).
Pause(b) ==
    /\ paused # b /\ paused' = b
    /\ UNCHANGED <<now, height, price, observed, obsAt, trueObs, postAt, postHeight, venues,
                   submitters, moveOk, spacedOk, lastAnyPost, servedOff, servedPaused, rounds, servedAge>>

\* A committee round for feed f: observed median m from s submissions whose observation times
\* span [lo, hi], from k venues (INV-O1, INV-O3). The stored price steps toward m by at most
\* MaxMoveBps. A round that fails a guard is refused: no state changes.
MoveWithin(old, p) == Abs(p - old) * 10000 <= old * MaxMoveBps
StepToward(old, m) ==
    IF MoveWithin(old, m) THEN m
    ELSE IF m > old THEN old + (old * MaxMoveBps) \div 10000
    ELSE old - (old * MaxMoveBps) \div 10000
Update(f, m, lo, hi, k, s) ==
    LET p == IF Mutation = "unbounded_move" THEN m ELSE StepToward(price[f], m)
        o == IF Mutation = "max_observed" THEN hi ELSE lo
    IN /\ lo <= hi
       /\ o >= obsAt[f]                                \* never an older reading
       /\ o >= now - MaxReportLagSecs /\ hi <= now      \* no stale or future observation
       /\ (k >= MinReporters \/ Mutation = "thin")
       /\ (s >= Quorum \/ Mutation = "no_quorum")
       /\ (now - postAt[f] >= MinIntervalSecs \/ Mutation = "no_cooldown")
       /\ moveOk' = [moveOk EXCEPT ![f] = MoveWithin(price[f], p)]
       /\ spacedOk' = [spacedOk EXCEPT ![f] = (now - postAt[f] >= MinIntervalSecs)]
       /\ price' = [price EXCEPT ![f] = p]
       /\ observed' = [observed EXCEPT ![f] = m]
       /\ obsAt' = [obsAt EXCEPT ![f] = o]
       /\ trueObs' = [trueObs EXCEPT ![f] = lo]
       /\ postAt' = [postAt EXCEPT ![f] = now]
       /\ postHeight' = [postHeight EXCEPT ![f] = height]
       /\ venues' = [venues EXCEPT ![f] = k]
       /\ submitters' = [submitters EXCEPT ![f] = s]
       /\ lastAnyPost' = IF Mutation = "shared_clock" THEN now ELSE GenesisObs
       /\ rounds' = rounds + 1
       /\ UNCHANGED <<now, height, paused, servedOff, servedPaused, servedAge>>

\* Consumer c reads its feeds. Served only if the oracle is live and every feed it reads is fresh
\* and at market (INV-O1, INV-O2, INV-E8); otherwise the action is disabled: the call reverts and
\* no state changes.
Read(c) ==
    /\ (Live /\ \A f \in Uses(c) : Fresh(f) /\ AtMarket(f)) \/ ~Checked(c)
    /\ servedOff' = \E f \in Uses(c) : price[f] # observed[f]
    /\ servedPaused' = paused
    /\ servedAge' = LET ages == {Min(Age(f), StaleSecs + 1) : f \in Uses(c)}
                    IN CHOOSE a \in ages : \A b \in ages : a >= b
    /\ UNCHANGED <<now, height, price, observed, obsAt, trueObs, postAt, postHeight, venues,
                   submitters, moveOk, spacedOk, lastAnyPost, paused, rounds>>

\* Observation spans [lo, hi] a round may carry: lo = hi except under "max_observed", which needs
\* a spread to show the difference (keeps the design state space small).
Window == Max(0, now - MaxReportLagSecs)..now
Spans == IF Mutation = "max_observed"
         THEN {sp \in Window \X Window : sp[1] <= sp[2]}
         ELSE {<<o, o>> : o \in Window}

Next ==
    \/ \E dt \in BlockSecs : Block(dt)
    \/ \E b \in BOOLEAN : Pause(b)
    \/ \E f \in Feeds, m \in Prices, sp \in Spans,
          k \in {MinReporters - 1, MinReporters}, s \in {Quorum - 1, Quorum} :
          Update(f, m, sp[1], sp[2], k, s)
    \/ \E c \in Consumers : Read(c)

Spec == Init /\ [][Next]_vars

RoundBound == rounds <= MaxRounds

TypeOK ==
    /\ now \in 0..MaxTime /\ height \in Nat
    /\ price \in [Feeds -> Nat] /\ observed \in [Feeds -> Prices]
    /\ venues \in [Feeds -> Nat] /\ servedAge \in 0..(StaleSecs + 1)

\* INV-O2 / INV-E8: no consumer is ever served a price older than the staleness bound, measured
\* in seconds from the oldest observation it reflects.
NoStaleRead == servedAge <= StaleSecs
\* INV-O3: every update in force moved its feed by at most MaxMoveBps of the replaced price.
PriceMoveBounded == \A f \in Feeds : moveOk[f]
\* INV-O3 (rate): updates of one feed are at least MinIntervalSecs apart, so bounded moves
\* cannot compound within one block.
UpdatesSpaced == \A f \in Feeds : spacedOk[f]
\* INV-O1: every price in force comes from at least MinReporters independent venues.
EnoughVenues == \A f \in Feeds : venues[f] >= MinReporters
\* INV-O1: a served price is the observed market median, never a catch-up step.
ServedAtMarket == ~servedOff
\* INV-O1 (committee): every finalised round met the quorum (fraction and absolute count) ...
QuorumMet == \A f \in Feeds : submitters[f] >= Quorum
\* ... and so had a strict majority of the committee behind it.
MajorityFinalised == \A f \in Feeds : submitters[f] * 2 > CommitteeSize
\* INV-P5 / ADR section 4: a paused oracle is stale to every consumer.
NoReadWhilePaused == ~servedPaused

\* Reachability probes (each has a cfg that must report it violated, so the passing run is
\* known to reach fresh reads, moved prices, catch-up states and a pause).
NeverServed == servedAge = 0
NeverStaleAfterUpdate == \A f \in Feeds : obsAt[f] >= 0 => now - obsAt[f] <= StaleSecs
NeverMoved == \A f \in Feeds : price[f] = InitPrice
NeverCatchingUp == \A f \in Feeds : price[f] = observed[f]
NeverPaused == ~paused

====
