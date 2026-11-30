---- MODULE SbtGovernance ----
\* created: 2026-11-30 | branch: feat/tok1b-t1-econ-specs | author: Larry Klosowski | status: draft
\* TOK1B SPEC-S1 T1-5. One live membership SBT, one vote; delegation by token id (one hop,
\* revocable, acyclic, snapshot at proposal open, capped, expiring); bounded, timelocked,
\* step-limited parameter changes; immutable constants; sunset of the emergency roles.
\* Invariants (planset 03): INV-V2, INV-V3, INV-V4, INV-P1, INV-P2, INV-P3, INV-P4, INV-P5,
\* INV-F2 (governance half: SALT balance and stake never weigh a vote).
\* Constants from salt-economics.toml come through EconConstants (generated). The model's SBT
\* set is a sample of an electorate of LiveScale live tokens. Delegation cap (INV-V4, owner
\* 2026-11-30, paper G.7): max(DelegationCapFloor, DelegationCapBps x LiveScale / 10,000), so a
\* network below 1,000 live SBTs can still delegate. Time unit: one day; a month
\* is 30 days in this model. Values the sources do not fix yet (timelock, per-change step,
\* quorum) are small-model CONSTANTS, marked [open] in salt-economics.toml.
\* Mutation selects a seeded bug for the negative configs; "none" is the design.
EXTENDS Naturals, FiniteSets, EconConstants

CONSTANTS SBT, InitialSBT, Proposals, LiveScale, MaxSalt, TickSet, ParamMin, ParamStep, Timelock,
          MaxSteps, Mutation

None == "none"
ASSUME InitialSBT \subseteq SBT
ASSUME Mutation \in {"none", "balance_weighted", "no_hop_check", "no_bounds", "no_sunset", "no_floor"}

VARIABLES live, mintedAt, salt, delegate, delegAt, opened, snap, voted, tally,
          param, queued, lastChange, supplyParam, emergencyLate, now, steps

vars == <<live, mintedAt, salt, delegate, delegAt, opened, snap, voted, tally,
          param, queued, lastChange, supplyParam, emergencyLate, now, steps>>

Month == 30
Max(a, b) == IF a > b THEN a ELSE b
ShareCap == (DelegationCapBps * LiveScale) \div 10000
\* The rule (INV-V4) and what Delegate enforces; the seeded bug drops the floor.
DelegCap == Max(DelegationCapFloor, ShareCap)
EnforcedCap == IF Mutation = "no_floor" THEN ShareCap ELSE DelegCap
SunsetAt == PrivilegedExpiryMonths * Month         \* GM at day 0
ParamMax == MarketplaceFeeMaxBps
ProposedValues == {ParamMin, MarketplaceFeeBps, MarketplaceFeeBps + ParamStep, ParamMax, 3000}

ActiveDeleg(j) == delegate[j] /= None /\ now - delegAt[j] < DelegationExpiryMonths * Month
Incoming(k) == {j \in live : ActiveDeleg(j) /\ delegate[j] = k}
Aged(k) == k \in live /\ now - mintedAt[k] >= VoterMinSbtAgeDays

\* Voting weight at snapshot time. The design counts the token and its active delegators,
\* never a SALT balance.
Weight(k) ==
    IF ~Aged(k) THEN 0
    ELSE IF Mutation = "balance_weighted" THEN salt[k]
    ELSE IF ~ActiveDeleg(k) THEN 1 + Cardinality(Incoming(k)) ELSE 0

Init ==
    /\ live = InitialSBT
    /\ mintedAt = [k \in SBT |-> 0]
    /\ salt = [k \in SBT |-> 0]
    /\ delegate = [k \in SBT |-> None]
    /\ delegAt = [k \in SBT |-> 0]
    /\ opened = [p \in Proposals |-> FALSE]
    /\ snap = [p \in Proposals |-> [k \in SBT |-> 0]]
    /\ voted = [p \in Proposals |-> {}]
    /\ tally = [p \in Proposals |-> 0]
    /\ param = MarketplaceFeeBps
    /\ queued = {}
    /\ lastChange = {}
    /\ supplyParam = MaxSupply
    /\ emergencyLate = FALSE
    /\ now = VoterMinSbtAgeDays    \* tokens in InitialSBT were minted at day 0 and are aged
    /\ steps = 0

Step == steps' = steps + 1

Mint(k) ==
    /\ k \notin live
    /\ live' = live \cup {k}
    /\ mintedAt' = [mintedAt EXCEPT ![k] = now]
    /\ Step
    /\ UNCHANGED <<salt, delegate, delegAt, opened, snap, voted, tally, param, queued,
                   lastChange, supplyParam, emergencyLate, now>>

\* SALT moves freely; it must never change a vote (INV-V2, INV-F2).
SetBalance(k, b) ==
    /\ k \in live
    /\ salt' = [salt EXCEPT ![k] = b]
    /\ Step
    /\ UNCHANGED <<live, mintedAt, delegate, delegAt, opened, snap, voted, tally, param,
                   queued, lastChange, supplyParam, emergencyLate, now>>

HopOk(k, j) ==
    IF Mutation = "no_hop_check" THEN TRUE
    ELSE ~ActiveDeleg(j) /\ Incoming(k) = {}

Delegate(k, j) ==
    /\ k \in live /\ j \in live /\ k /= j
    /\ ~ActiveDeleg(k)
    /\ HopOk(k, j)
    /\ Cardinality(Incoming(j)) < EnforcedCap
    /\ delegate' = [delegate EXCEPT ![k] = j]
    /\ delegAt' = [delegAt EXCEPT ![k] = now]
    /\ Step
    /\ UNCHANGED <<live, mintedAt, salt, opened, snap, voted, tally, param, queued,
                   lastChange, supplyParam, emergencyLate, now>>

Revoke(k) ==
    /\ delegate[k] /= None
    /\ delegate' = [delegate EXCEPT ![k] = None]
    /\ Step
    /\ UNCHANGED <<live, mintedAt, salt, delegAt, opened, snap, voted, tally, param, queued,
                   lastChange, supplyParam, emergencyLate, now>>

Open(p) ==
    /\ ~opened[p]
    /\ opened' = [opened EXCEPT ![p] = TRUE]
    /\ snap' = [snap EXCEPT ![p] = [k \in SBT |-> Weight(k)]]
    /\ Step
    /\ UNCHANGED <<live, mintedAt, salt, delegate, delegAt, voted, tally, param, queued,
                   lastChange, supplyParam, emergencyLate, now>>

Vote(p, k) ==
    /\ opened[p] /\ k \notin voted[p] /\ snap[p][k] > 0
    /\ voted' = [voted EXCEPT ![p] = @ \cup {k}]
    /\ tally' = [tally EXCEPT ![p] = @ + snap[p][k]]
    /\ Step
    /\ UNCHANGED <<live, mintedAt, salt, delegate, delegAt, opened, snap, param, queued,
                   lastChange, supplyParam, emergencyLate, now>>

StepOk(v) == v - param <= ParamStep /\ param - v <= ParamStep
InBounds(v) == StepOk(v) /\ (Mutation = "no_bounds" \/ (v >= ParamMin /\ v <= ParamMax))

\* A passed proposal (model quorum: more than half of the model's live tokens) queues a change.
Queue(p, v) ==
    /\ opened[p] /\ queued = {} /\ v /= param
    /\ 2 * tally[p] > Cardinality(live)
    /\ InBounds(v)
    /\ queued' = {[val |-> v, at |-> now]}
    /\ Step
    /\ UNCHANGED <<live, mintedAt, salt, delegate, delegAt, opened, snap, voted, tally, param,
                   lastChange, supplyParam, emergencyLate, now>>

Execute == \E q \in queued :
    /\ now >= q.at + Timelock
    /\ InBounds(q.val)
    /\ param' = q.val
    /\ lastChange' = {[from |-> param, to |-> q.val, queuedAt |-> q.at, at |-> now]}
    /\ queued' = {}
    /\ Step
    /\ UNCHANGED <<live, mintedAt, salt, delegate, delegAt, opened, snap, voted, tally,
                   supplyParam, emergencyLate, now>>

\* Guardian (2 of 3): may only cancel a queued action, and only before the sunset.
GuardianCancel ==
    /\ queued /= {}
    /\ now < SunsetAt \/ Mutation = "no_sunset"
    /\ queued' = {}
    /\ emergencyLate' = (now >= SunsetAt)
    /\ Step
    /\ UNCHANGED <<live, mintedAt, salt, delegate, delegAt, opened, snap, voted, tally, param,
                   lastChange, supplyParam, now>>

\* Emergency multisig (3 of 5): may roll a parameter back within its bounds, before the sunset.
EmergencyRollback(v) ==
    /\ now < SunsetAt \/ Mutation = "no_sunset"
    /\ v >= ParamMin /\ v <= ParamMax
    /\ param' = v
    /\ emergencyLate' = (now >= SunsetAt)
    /\ Step
    /\ UNCHANGED <<live, mintedAt, salt, delegate, delegAt, opened, snap, voted, tally, queued,
                   lastChange, supplyParam, now>>

Tick(d) ==
    /\ now' = now + d
    /\ Step
    /\ UNCHANGED <<live, mintedAt, salt, delegate, delegAt, opened, snap, voted, tally, param,
                   queued, lastChange, supplyParam, emergencyLate>>

Next ==
    \/ \E k \in SBT : Mint(k) \/ Revoke(k)
    \/ \E k \in SBT, b \in 0..MaxSalt : SetBalance(k, b)
    \/ \E k, j \in SBT : Delegate(k, j)
    \/ \E p \in Proposals : Open(p)
    \/ \E p \in Proposals, k \in SBT : Vote(p, k)
    \/ \E p \in Proposals, v \in ProposedValues : Queue(p, v)
    \/ Execute
    \/ GuardianCancel
    \/ \E v \in ProposedValues : EmergencyRollback(v)
    \/ \E d \in TickSet : Tick(d)

Spec == Init /\ [][Next]_vars

StepBound == steps <= MaxSteps

TypeOK ==
    /\ live \subseteq SBT
    /\ \A k \in SBT : delegate[k] \in SBT \cup {None}
    /\ param \in Nat

\* INV-V2: votes per proposal <= number of live SBTs; each token votes once.
VotesAtMostLiveSbts == \A p \in Proposals : tally[p] <= Cardinality(SBT)

\* INV-V3: one outgoing edge per token (by type), no self edge, no edge onto a delegating token.
DelegationAcyclic ==
    \A k \in SBT : ActiveDeleg(k) => (delegate[k] /= k /\ ~ActiveDeleg(delegate[k]))

\* INV-V4: delegations received <= DelegCap; only aged tokens carry weight.
DelegationCapped == \A k \in SBT : Cardinality(Incoming(k)) <= DelegCap
\* INV-V4 cap rule: the enforced cap is max(floor, share), never the share alone.
CapRule == EnforcedCap = DelegCap
\* Reachability probe (not a safety property): violated means some delegation is reachable.
\* With the floor, a small network can delegate; without it, below 1,000 SBTs it cannot.
NoDelegationEver == \A k \in SBT : ~ActiveDeleg(k)
OnlyAgedVote == \A p \in Proposals : \A k \in voted[p] : now - mintedAt[k] >= VoterMinSbtAgeDays

\* INV-P1..P3.
ParamWithinBounds == param >= ParamMin /\ param <= ParamMax
ChangeAfterTimelock == \A c \in lastChange : c.at >= c.queuedAt + Timelock
ChangeOneStep == \A c \in lastChange :
    c.to - c.from <= ParamStep /\ c.from - c.to <= ParamStep

\* INV-P4: no action changes the maximum supply (nor the halving period or the allocation,
\* which, like supplyParam, are not state any action may write).
SupplyImmutable == supplyParam = MaxSupply

\* INV-P5: no emergency power is exercised at or after GM + 12 months.
EmergencySunset == ~emergencyLate

====
