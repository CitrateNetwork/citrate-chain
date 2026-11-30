---- MODULE OracleV2 ----
\* created: 2026-11-30 | branch: tok1b/e2-6-oracle-v2-tla | author: Larry Klosowski | status: draft
\* TOK1B ECON-S2 E2-6 (oracle v2 ADR, citrate-federation .agentile/adrs/ADR-2026-11-30-oracle-v2.md).
\* The oracle side of INV-O1, INV-O2, INV-O3 and INV-E8; FeeRouter.tla (SPEC-S1 T1-4) models one
\* consumer of one feed, this module models the feeds and EVERY consumer.
\*
\* Two feeds: "salt" (SALT/USD TWAP over >= MinReporters independent venues) and "compute" (the
\* compute price index, USD per PFLOP-hour). The committee posts an update: the median of its
\* quorum, the TWAP window's end time `o` (the observation time) and the number of venues behind it.
\* Time is the block timestamp in seconds; a block advances it by any of BlockSecs.
\* A consumer reads a set of feeds (Uses) and is served only if EVERY feed it reads is fresh,
\* judged in seconds from the observation time; otherwise it reverts (fails closed). The top-up
\* (E1-3) "reverting" means computing no top-up.
\*
\* Mutation selects a seeded bug for the negative configs; "none" is the v2 design. Each bug
\* except "unbounded_move" is a behaviour of the live v1 ComputePricingOracle (chain main 410f3a7c):
\*   stale_view     : one consumer view is served without a freshness check
\*                    (v1 saltPerPflopHour, computeToSalt, estimateJobCost)      -> NoStaleRead
\*   shared_clock   : freshness of every feed is judged by the LAST update of ANY feed
\*                    (v1 isPriceStale uses one lastUpdateBlock for both tracks) -> NoStaleRead
\*   blocks         : freshness is counted in blocks at a nominal block time
\*                    (v1 MAX_STALENESS = 7200 blocks at an assumed 12 s)        -> NoStaleRead
\*   post_time      : freshness counts from the posting time, not the observation time
\*                    (v1 stores only lastUpdateBlock)                           -> NoStaleRead
\*   unbounded_move : an update is applied without the per-update move bound    -> PriceMoveBounded
\*   no_cooldown    : updates of one feed are not spaced by MinIntervalSecs, so bounded
\*                    moves compound within one block (C037(a) class)          -> UpdatesSpaced
\*   thin           : an update from fewer than MinReporters venues is applied
\*                    (v1 has no venue count)                                    -> EnoughVenues
EXTENDS Integers, FiniteSets

CONSTANTS
    InitPrice,        \* price of every feed at genesis (fixed-point integer, model units)
    Prices,           \* prices the committee may post
    StaleSecs,        \* [open] oracle_staleness_seconds (small-model value)
    MaxReportLagSecs, \* [open] oracle_max_report_lag_seconds: oldest observation an update may carry
    MaxMoveBps,       \* [open] oracle_max_move_bps_per_update (small-model value)
    MinIntervalSecs,  \* [open] oracle_min_update_interval_seconds (small-model value)
    MinReporters,     \* oracle.min_venues (3 in salt-economics.toml; small-model value here)
    BlockSecs,        \* possible block intervals in seconds
    NominalBlockSecs, \* the block time a block-counted bound assumes ("blocks" mutation)
    MaxTime,          \* model bound on the clock
    Mutation

ASSUME Mutation \in {"none", "stale_view", "shared_clock", "blocks", "post_time",
                     "unbounded_move", "no_cooldown", "thin"}
ASSUME InitPrice \in Prices /\ \A p \in Prices : p > 0
ASSUME MaxReportLagSecs <= StaleSecs /\ NominalBlockSecs > 0 /\ MinReporters > 0

\* The consumer register (ADR section "Consumers"); every one must fail closed.
Feeds == {"salt", "compute"}
Consumers == {"topup", "fee_router", "clearing", "credits", "quote_view"}
Uses(c) ==
    CASE c = "topup"      -> {"salt"}             \* E1-3 security top-up (90-day TWAP, INV-E8)
      [] c = "fee_router" -> {"salt"}             \* E2-2 buy-and-burn band (INV-F4)
      [] c = "clearing"   -> {"salt", "compute"}  \* marketplace clearing price / credits path
      [] c = "credits"    -> {"compute"}          \* BulkComputeGateway credit purchase
      [] c = "quote_view" -> {"salt", "compute"}  \* every public price view and off-chain quote
\* The consumer that "stale_view" leaves unchecked.
UncheckedView == "quote_view"

VARIABLES
    now,        \* block timestamp (seconds)
    height,     \* block number
    price,      \* [Feeds -> Prices]
    prevPrice,  \* [Feeds -> Prices]: the price the last update replaced
    obsAt,      \* [Feeds -> Int]: observation time (TWAP window end) of the current price
    postAt,     \* [Feeds -> Int]: block timestamp of the last update
    prevPostAt, \* [Feeds -> Int]: block timestamp of the update before it
    postHeight, \* [Feeds -> Nat]: block number of the last update
    venues,     \* [Feeds -> Nat]: venue count behind the current price
    lastAnyPost, \* block timestamp of the last update of any feed (v1 shared lastUpdateBlock)
    servedAge   \* true age in seconds of the oldest feed behind the last served read (0: none)

vars == <<now, height, price, prevPrice, obsAt, postAt, prevPostAt, postHeight, venues,
          lastAnyPost, servedAge>>

Abs(x) == IF x < 0 THEN -x ELSE x
Max(a, b) == IF a > b THEN a ELSE b
StaleBlocks == StaleSecs \div NominalBlockSecs

\* True age of a feed: seconds since the observation its price reflects.
Age(f) == now - obsAt[f]

\* Freshness as a consumer judges it. The design judges each feed by its own observation time.
Fresh(f) ==
    CASE Mutation = "shared_clock" -> now - lastAnyPost <= StaleSecs
      [] Mutation = "blocks"       -> height - postHeight[f] <= StaleBlocks
      [] Mutation = "post_time"    -> now - postAt[f] <= StaleSecs
      [] OTHER                     -> now - lastAnyPost <= StaleSecs  \* RED: v1 semantics

Checked(c) == c # UncheckedView  \* RED: v1 public views do not check staleness

Init ==
    /\ now = 0 /\ height = 0
    /\ price = [f \in Feeds |-> InitPrice]
    /\ prevPrice = [f \in Feeds |-> InitPrice]
    /\ obsAt = [f \in Feeds |-> 0]
    /\ postAt = [f \in Feeds |-> 0]
    /\ prevPostAt = [f \in Feeds |-> -MinIntervalSecs]
    /\ postHeight = [f \in Feeds |-> 0]
    /\ venues = [f \in Feeds |-> MinReporters]
    /\ lastAnyPost = 0
    /\ servedAge = 0

\* A block: the timestamp advances by dt seconds.
Block(dt) ==
    /\ now + dt <= MaxTime
    /\ now' = now + dt /\ height' = height + 1
    /\ UNCHANGED <<price, prevPrice, obsAt, postAt, prevPostAt, postHeight, venues,
                   lastAnyPost, servedAge>>

\* The committee posts feed f at price p, observed at o, from k venues (INV-O1, INV-O3).
MoveOk(old, p) == Abs(p - old) * 10000 <= old * MaxMoveBps
Update(f, p, o, k) ==
    /\ o >= obsAt[f]                                  \* never an older reading
    /\ o >= now - MaxReportLagSecs /\ o <= now        \* no stale or future observation
    \* RED: v1 has no venue count
    /\ (MoveOk(price[f], p) \/ Mutation = "unbounded_move")
    /\ (now - postAt[f] >= MinIntervalSecs \/ Mutation = "no_cooldown")
    /\ prevPrice' = [prevPrice EXCEPT ![f] = price[f]]
    /\ price' = [price EXCEPT ![f] = p]
    /\ obsAt' = [obsAt EXCEPT ![f] = o]
    /\ prevPostAt' = [prevPostAt EXCEPT ![f] = postAt[f]]
    /\ postAt' = [postAt EXCEPT ![f] = now]
    /\ postHeight' = [postHeight EXCEPT ![f] = height]
    /\ venues' = [venues EXCEPT ![f] = k]
    /\ lastAnyPost' = now
    /\ UNCHANGED <<now, height, servedAge>>

\* Consumer c reads its feeds. Served only if every feed it reads is fresh (INV-O2, INV-E8);
\* otherwise the action is disabled: the call reverts and no state changes.
Read(c) ==
    /\ \A f \in Uses(c) : Fresh(f) \/ ~Checked(c)
    /\ servedAge' = LET ages == {Age(f) : f \in Uses(c)}
                    IN CHOOSE a \in ages : \A b \in ages : a >= b
    /\ UNCHANGED <<now, height, price, prevPrice, obsAt, postAt, prevPostAt, postHeight,
                   venues, lastAnyPost>>

Next ==
    \/ \E dt \in BlockSecs : Block(dt)
    \/ \E f \in Feeds, p \in Prices, o \in Max(0, now - MaxReportLagSecs)..now,
          k \in {MinReporters - 1, MinReporters} : Update(f, p, o, k)
    \/ \E c \in Consumers : Read(c)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ now \in 0..MaxTime /\ height \in Nat
    /\ price \in [Feeds -> Prices] /\ prevPrice \in [Feeds -> Prices]
    /\ venues \in [Feeds -> Nat] /\ servedAge \in Nat

\* INV-O2 / INV-E8: no consumer is ever served a price older than the staleness bound, measured
\* in seconds from the observation it reflects.
NoStaleRead == servedAge <= StaleSecs
\* INV-O3: each update moves its feed by at most MaxMoveBps of the replaced price.
PriceMoveBounded == \A f \in Feeds : MoveOk(prevPrice[f], price[f])
\* INV-O3 (rate): updates of one feed are at least MinIntervalSecs apart, so bounded moves
\* cannot compound within one block.
UpdatesSpaced == \A f \in Feeds : postAt[f] - prevPostAt[f] >= MinIntervalSecs
\* INV-O1: every price in force comes from at least MinReporters independent venues.
EnoughVenues == \A f \in Feeds : venues[f] >= MinReporters

\* Reachability probes (each has a cfg that must report it violated, so the passing run is
\* known to reach stale feeds and moved prices).
NeverStale == \A f \in Feeds : Age(f) <= StaleSecs
NeverMoved == \A f \in Feeds : price[f] = InitPrice

====
