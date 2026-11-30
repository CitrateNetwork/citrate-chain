---- MODULE SbtGovernance ----
\* created: 2026-11-30 | branch: feat/tok1b-t1-econ-specs | author: Larry Klosowski | status: draft
\* TOK1B SPEC-S1 T1-5. One live membership SBT, one vote; delegation by token id (one hop,
\* revocable, acyclic, snapshot at proposal open, capped, expiring); bounded, timelocked,
\* step-limited parameter changes; immutable constants; sunset of the emergency roles.
\* Invariants (planset 03): INV-V2, INV-V3, INV-V4, INV-P1, INV-P2, INV-P3, INV-P4, INV-P5,
\* INV-F2 (governance half: SALT balance and stake never weigh a vote).
\* Constants from salt-economics.toml come through EconConstants (generated). The model's SBT
\* set is a sample of the electorate; `ext` more live tokens sit outside the sample and that
\* number changes over time (ExtChange), so the live count LiveCount = ext + |live| moves.
\* Delegation cap (INV-V4, owner 2026-11-30, paper G.7): max(floor, DelegationCapBps x live
\* count / 10,000), the floor being DelegationCapFloor (5); ModelFloor > 0 substitutes a smaller
\* floor so that the cap binds in a 3-token model (ModelFloor = 0 keeps the generated value). The
\* cap binds twice, as in SbtGovernor (chain#514/#516): at Delegate against the live count then,
\* and per proposal against the electorate at its snapshot (the count can fall in between).
\* Tokens can be suspended (quarantine, revocation) and reinstated, and a token's non-revocation
\* proof lapses RevocationTimeLimitDays (d) after it was made: a lapsed token is not live, leaves
\* the electorate and the live count, and does not vote until it re-proves (owner 2026-11-30
\* 05:20Z; MemberSBT v2 attestedUntil = proof time + d). Liveness and age are judged
\* at the snapshot, and a counted token must still be live when its vote is cast. A token that
\* was delegating at the snapshot votes itself only when its delegate is no longer live.
\* GM (mainnet activation) is recorded once by an action, at any time up to the fixed backstop
\* GmBackstop; the emergency roles end at min(GM, GmBackstop) + PrivilegedExpiryMonths (INV-P5),
\* as PrivilegedSunset.expiresAt (chain#519). Time unit: one day; a month is 30 days.
\* Values the sources do not fix yet (timelock, per-change step, quorum, GM backstop) are
\* small-model CONSTANTS, marked [open] in salt-economics.toml.
\* Mutation selects a seeded bug for the negative configs; "none" is the design.
EXTENDS Naturals, FiniteSets, EconConstants

CONSTANTS SBT, InitialSBT, Proposals, ExtInit, ExtLive, ModelFloor, MaxSalt, TickSet, ParamMin,
          ParamStep, Timelock, GmBackstop, MaxSteps, Mutation

None == "none"
ASSUME InitialSBT \subseteq SBT
ASSUME ExtInit \in ExtLive
ASSUME Mutation \in {"none", "balance_weighted", "no_hop_check", "no_bounds", "no_sunset",
                     "no_floor", "no_cap", "no_age", "no_timelock", "no_step",
                     "no_proposal_cap", "no_snapshot_live", "no_still_live", "fallback_any",
                     "fallback_recount", "no_backstop", "gm_after_backstop", "no_lapse",
                     "snap_no_lapse", "count_no_lapse"}

VARIABLES minted, live, ext, mintedAt, provedAt, salt, delegate, delegAt, opened, liveAtOpen,
          liveAtOpenD, agedAtOpen, elecAtOpen, elecAtOpenD, snapDeleg, counted, carried, tally, param, queued, lastChange, supplyParam,
          gmAt, emergencyLate, capBreach, badDirect, staleCount, fellBack, now, steps

vars == <<minted, live, ext, mintedAt, provedAt, salt, delegate, delegAt, opened, liveAtOpen,
          liveAtOpenD, agedAtOpen, elecAtOpen, elecAtOpenD, snapDeleg, counted, carried, tally, param, queued, lastChange, supplyParam,
          gmAt, emergencyLate, capBreach, badDirect, staleCount, fellBack, now, steps>>

Month == 30
Term == PrivilegedExpiryMonths * Month
Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
Floor == IF ModelFloor = 0 THEN DelegationCapFloor ELSE ModelFloor
\* `live` is the status (not quarantined, not revoked). Live also needs a proof younger than d.
\* LiveI is what the implementation checks (the seeded no_lapse bug ignores the proof age);
\* LiveD is the design rule and decides the history flags whatever the mutation.
Fresh(k) == now < provedAt[k] + RevocationTimeLimitDays
LiveD(k) == k \in live /\ Fresh(k)
LiveI(k) == k \in live /\ (Fresh(k) \/ Mutation = "no_lapse")
LiveSet == {k \in SBT : LiveI(k)}
LiveSetD == {k \in SBT : LiveD(k)}
\* The implementation's snapshot set and live count; two seeded bugs keep a lapsed token in
\* them (status only). The design versions decide the invariants (TOK-REV-7 on #518): a lapse
\* is time-based, so a stored counter that does not drop is exactly what they must catch.
SnapSet == IF Mutation = "snap_no_lapse" THEN live ELSE LiveSet
LiveCount == IF Mutation = "count_no_lapse" THEN ext + Cardinality(live)
             ELSE ext + Cardinality(LiveSet)
LiveCountD == ext + Cardinality(LiveSetD)
ShareCap(n) == (DelegationCapBps * n) \div 10000
\* The rule (INV-V4) and what the code enforces; one seeded bug drops the floor.
CapFor(n) == Max(Floor, ShareCap(n))
EnforcedCapFor(n) == IF Mutation = "no_floor" THEN ShareCap(n) ELSE CapFor(n)
ParamMax == MarketplaceFeeMaxBps
ProposedValues == {ParamMin, MarketplaceFeeBps, MarketplaceFeeBps + ParamStep, ParamMax, 3000}

ActiveDeleg(j) == delegate[j] /= None /\ now - delegAt[j] < DelegationExpiryMonths * Month
\* Active delegations into k, live or not: SbtGovernor.delegatorCount does not drop when a
\* delegator is suspended, so the one-hop and cap checks see suspended delegators too.
Incoming(k) == {j \in SBT : ActiveDeleg(j) /\ delegate[j] = k}
\* Age is a property of the mint time only (SbtGovernor: mintedAt + 30 days <= snapshot).
Aged(k) == k \in minted /\ now - mintedAt[k] >= VoterMinSbtAgeDays

\* Emergency roles. The design end is min(GM, GmBackstop) + Term (PrivilegedSunset.expiresAt;
\* RecordGM cannot run after the backstop, so GM <= GmBackstop). SunsetAt is that rule and
\* decides emergencyLate whatever the mutation; RolesLive is what the actions check.
GmOrBackstop == IF gmAt = {} THEN GmBackstop ELSE CHOOSE g \in gmAt : TRUE
SunsetAt == Min(GmOrBackstop, GmBackstop) + Term
RolesLive ==
    IF Mutation = "no_backstop" THEN gmAt = {} \/ now < GmOrBackstop + Term
    ELSE now < GmOrBackstop + Term

Init ==
    /\ minted = InitialSBT
    /\ live = InitialSBT
    /\ ext = ExtInit
    /\ mintedAt = [k \in SBT |-> 0]
    /\ provedAt = [k \in SBT |-> VoterMinSbtAgeDays]   \* every token proved at Init
    /\ salt = [k \in SBT |-> 0]
    /\ delegate = [k \in SBT |-> None]
    /\ delegAt = [k \in SBT |-> 0]
    /\ opened = [p \in Proposals |-> FALSE]
    /\ liveAtOpen = [p \in Proposals |-> {}]
    /\ liveAtOpenD = [p \in Proposals |-> {}]
    /\ agedAtOpen = [p \in Proposals |-> {}]
    /\ elecAtOpen = [p \in Proposals |-> 0]
    /\ elecAtOpenD = [p \in Proposals |-> 0]
    /\ snapDeleg = [p \in Proposals |-> [k \in SBT |-> None]]
    /\ counted = [p \in Proposals |-> {}]
    /\ carried = [p \in Proposals |-> [k \in SBT |-> 0]]
    /\ tally = [p \in Proposals |-> 0]
    /\ param = MarketplaceFeeBps
    /\ queued = {}
    /\ lastChange = {}
    /\ supplyParam = MaxSupply
    /\ gmAt = {}
    /\ emergencyLate = FALSE
    /\ capBreach = FALSE
    /\ badDirect = FALSE
    /\ staleCount = FALSE
    /\ fellBack = FALSE
    /\ now = VoterMinSbtAgeDays    \* tokens in InitialSBT were minted at day 0 and are aged
    /\ steps = 0

Step == steps' = steps + 1

\* Unchanged by every action that touches neither proposals nor governance state.
PropVars == <<opened, liveAtOpen, liveAtOpenD, agedAtOpen, elecAtOpen, elecAtOpenD, snapDeleg, counted, carried, tally,
              badDirect, staleCount, fellBack>>
GovVars == <<param, queued, lastChange, supplyParam, gmAt, emergencyLate>>

Mint(k) ==
    /\ k \notin minted
    /\ minted' = minted \cup {k}
    /\ live' = live \cup {k}
    /\ mintedAt' = [mintedAt EXCEPT ![k] = now]
    /\ provedAt' = [provedAt EXCEPT ![k] = now]
    /\ Step
    /\ UNCHANGED <<ext, salt, delegate, delegAt, capBreach, now>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED GovVars

\* Quarantine or revocation: the token stops being live (its delegation edges stay recorded).
Suspend(k) ==
    /\ k \in live
    /\ live' = live \ {k}
    /\ Step
    /\ UNCHANGED <<minted, ext, mintedAt, provedAt, salt, delegate, delegAt, capBreach, now>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED GovVars

\* A quarantine is lifted: the same token is live again, with its original mint time.
Reinstate(k) ==
    /\ k \in minted \ live
    /\ live' = live \cup {k}
    /\ Step
    /\ UNCHANGED <<minted, ext, mintedAt, provedAt, salt, delegate, delegAt, capBreach, now>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED GovVars

\* A fresh non-revocation proof: the token is live again if its status allows (re-proof).
Reprove(k) ==
    /\ k \in live /\ provedAt[k] /= now
    /\ provedAt' = [provedAt EXCEPT ![k] = now]
    /\ Step
    /\ UNCHANGED <<minted, live, ext, mintedAt, salt, delegate, delegAt, capBreach, now>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED GovVars

\* The live tokens outside the sample change (mints, revocations elsewhere).
ExtChange(n) ==
    /\ n /= ext
    /\ ext' = n
    /\ Step
    /\ UNCHANGED <<minted, live, mintedAt, provedAt, salt, delegate, delegAt, capBreach, now>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED GovVars

\* SALT moves freely; it must never change a vote (INV-V2, INV-F2).
SetBalance(k, b) ==
    /\ k \in live
    /\ salt' = [salt EXCEPT ![k] = b]
    /\ Step
    /\ UNCHANGED <<minted, live, ext, mintedAt, provedAt, delegate, delegAt, capBreach, now>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED GovVars

HopOk(k, j) ==
    IF Mutation = "no_hop_check" THEN TRUE
    ELSE ~ActiveDeleg(j) /\ Incoming(k) = {}

\* INV-V4 at delegation time: the cap at the live count now. capBreach records a delegation
\* that exceeded the design cap when it was made (the seeded no_cap bug skips the check).
Delegate(k, j) ==
    /\ LiveI(k) /\ LiveI(j) /\ k /= j
    /\ ~ActiveDeleg(k)
    /\ HopOk(k, j)
    /\ (Mutation = "no_cap" \/ Cardinality(Incoming(j)) < EnforcedCapFor(LiveCount))
    /\ delegate' = [delegate EXCEPT ![k] = j]
    /\ delegAt' = [delegAt EXCEPT ![k] = now]
    /\ capBreach' = (capBreach \/ Cardinality(Incoming(j)) >= CapFor(LiveCountD))
    /\ Step
    /\ UNCHANGED <<minted, live, ext, mintedAt, provedAt, salt, now>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED GovVars

Revoke(k) ==
    /\ delegate[k] /= None
    /\ delegate' = [delegate EXCEPT ![k] = None]
    /\ Step
    /\ UNCHANGED <<minted, live, ext, mintedAt, provedAt, salt, delegAt, capBreach, now>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED GovVars

\* Snapshot at open: who is live, who is aged, the electorate (the whole live count) and every
\* token's active delegation edge.
Open(p) ==
    /\ ~opened[p]
    /\ opened' = [opened EXCEPT ![p] = TRUE]
    /\ liveAtOpen' = [liveAtOpen EXCEPT ![p] = SnapSet]
    /\ liveAtOpenD' = [liveAtOpenD EXCEPT ![p] = LiveSetD]
    /\ agedAtOpen' = [agedAtOpen EXCEPT ![p] = {k \in SBT : Aged(k)}]
    /\ elecAtOpen' = [elecAtOpen EXCEPT ![p] = LiveCount]
    /\ elecAtOpenD' = [elecAtOpenD EXCEPT ![p] = LiveCountD]
    /\ snapDeleg' = [snapDeleg EXCEPT ![p] =
                        [k \in SBT |-> IF ActiveDeleg(k) THEN delegate[k] ELSE None]]
    /\ Step
    /\ UNCHANGED <<minted, live, ext, mintedAt, provedAt, salt, delegate, delegAt, counted, carried,
                   tally, badDirect, staleCount, fellBack, capBreach, now>>
    /\ UNCHANGED GovVars

\* SbtGovernor._requireEligible: live at the snapshot, still live now, aged at the snapshot.
Eligible(p, k) ==
    /\ (k \in liveAtOpen[p] \/ Mutation = "no_snapshot_live")
    /\ (LiveI(k) \/ Mutation = "no_still_live")
    /\ (k \in agedAtOpen[p] \/ Mutation = "no_age")

\* k may cast its own vote: it was not delegating at the snapshot, or its delegate is no longer
\* live (the fallback). The seeded fallback_any bug lets it vote over a live delegate.
MayVoteItself(p, k) ==
    \/ snapDeleg[p][k] = None
    \/ ~LiveI(snapDeleg[p][k])
    \/ Mutation = "fallback_any"
IsFallback(p, k) == snapDeleg[p][k] /= None

\* The weight a vote adds: 1 for the voter plus the snapshot delegators it carries, each token
\* counted once per proposal. The seeded bug adds a SALT balance instead.
VoteWeight(p, k, D) == IF Mutation = "balance_weighted" THEN salt[k] ELSE 1 + Cardinality(D)
\* The fallback_recount bug lets a fallback voter vote although its delegate already counted it.
NotYetCounted(p, k) ==
    k \notin counted[p] \/ (Mutation = "fallback_recount" /\ IsFallback(p, k))

Vote(p, k, D) ==
    /\ opened[p] /\ NotYetCounted(p, k)
    /\ Eligible(p, k)
    /\ MayVoteItself(p, k)
    /\ k \notin D
    /\ \A d \in D : snapDeleg[p][d] = k /\ d \notin counted[p] /\ Eligible(p, d)
    /\ (Mutation = "no_proposal_cap" \/ Cardinality(D) <= CapFor(elecAtOpen[p]))
    /\ counted' = [counted EXCEPT ![p] = @ \cup {k} \cup D]
    /\ carried' = [carried EXCEPT ![p][k] = @ + Cardinality(D)]
    /\ tally' = [tally EXCEPT ![p] = @ + VoteWeight(p, k, D)]
    /\ badDirect' = (badDirect \/ (snapDeleg[p][k] /= None /\ LiveD(snapDeleg[p][k])))
    /\ staleCount' = (staleCount \/ \E t \in D \cup {k} : ~LiveD(t))
    /\ fellBack' = (fellBack \/ IsFallback(p, k))
    /\ Step
    /\ UNCHANGED <<minted, live, ext, mintedAt, provedAt, salt, delegate, delegAt, opened, liveAtOpen,
                   liveAtOpenD, agedAtOpen, elecAtOpen, elecAtOpenD, snapDeleg, capBreach, now>>
    /\ UNCHANGED GovVars

StepOk(v) == Mutation = "no_step" \/ (v - param <= ParamStep /\ param - v <= ParamStep)
InBounds(v) == StepOk(v) /\ (Mutation = "no_bounds" \/ (v >= ParamMin /\ v <= ParamMax))

\* A passed proposal (model quorum: more than half of the sample live at the snapshot) queues
\* a change.
Queue(p, v) ==
    /\ opened[p] /\ queued = {} /\ v /= param
    /\ 2 * tally[p] > Cardinality(liveAtOpen[p])
    /\ InBounds(v)
    /\ queued' = {[val |-> v, at |-> now]}
    /\ Step
    /\ UNCHANGED <<minted, live, ext, mintedAt, provedAt, salt, delegate, delegAt, capBreach, now>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED <<param, lastChange, supplyParam, gmAt, emergencyLate>>

Execute == \E q \in queued :
    /\ (Mutation = "no_timelock" \/ now >= q.at + Timelock)
    /\ InBounds(q.val)
    /\ param' = q.val
    /\ lastChange' = {[from |-> param, to |-> q.val, queuedAt |-> q.at, at |-> now]}
    /\ queued' = {}
    /\ Step
    /\ UNCHANGED <<minted, live, ext, mintedAt, provedAt, salt, delegate, delegAt, capBreach, now>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED <<supplyParam, gmAt, emergencyLate>>

\* GM (admission, mainnet activation) is recorded once, by an activator, up to the backstop.
RecordGM ==
    /\ gmAt = {}
    /\ (now <= GmBackstop \/ Mutation = "gm_after_backstop")
    /\ gmAt' = {now}
    /\ Step
    /\ UNCHANGED <<minted, live, ext, mintedAt, provedAt, salt, delegate, delegAt, capBreach, now>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED <<param, queued, lastChange, supplyParam, emergencyLate>>

\* Guardian (2 of 3): may only cancel a queued action, and only while the roles are live.
GuardianCancel ==
    /\ queued /= {}
    /\ (RolesLive \/ Mutation = "no_sunset")
    /\ queued' = {}
    /\ emergencyLate' = (emergencyLate \/ now >= SunsetAt)
    /\ Step
    /\ UNCHANGED <<minted, live, ext, mintedAt, provedAt, salt, delegate, delegAt, capBreach, now>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED <<param, lastChange, supplyParam, gmAt>>

\* Emergency multisig (3 of 5): may roll a parameter back within its bounds, while live.
EmergencyRollback(v) ==
    /\ (RolesLive \/ Mutation = "no_sunset")
    /\ v >= ParamMin /\ v <= ParamMax
    /\ param' = v
    /\ emergencyLate' = (emergencyLate \/ now >= SunsetAt)
    /\ Step
    /\ UNCHANGED <<minted, live, ext, mintedAt, provedAt, salt, delegate, delegAt, capBreach, now>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED <<queued, lastChange, supplyParam, gmAt>>

Tick(d) ==
    /\ now' = now + d
    /\ Step
    /\ UNCHANGED <<minted, live, ext, mintedAt, provedAt, salt, delegate, delegAt, capBreach>>
    /\ UNCHANGED PropVars
    /\ UNCHANGED GovVars

Next ==
    \/ \E k \in SBT : Mint(k) \/ Suspend(k) \/ Reinstate(k) \/ Reprove(k) \/ Revoke(k)
    \/ \E n \in ExtLive : ExtChange(n)
    \/ \E k \in SBT, b \in 0..MaxSalt : SetBalance(k, b)
    \/ \E k, j \in SBT : Delegate(k, j)
    \/ \E p \in Proposals : Open(p)
    \/ \E p \in Proposals, k \in SBT, D \in SUBSET SBT : Vote(p, k, D)
    \/ \E p \in Proposals, v \in ProposedValues : Queue(p, v)
    \/ Execute
    \/ RecordGM
    \/ GuardianCancel
    \/ \E v \in ProposedValues : EmergencyRollback(v)
    \/ \E d \in TickSet : Tick(d)

Spec == Init /\ [][Next]_vars

StepBound == steps <= MaxSteps

TypeOK ==
    /\ live \subseteq minted /\ minted \subseteq SBT
    /\ \A k \in SBT : delegate[k] \in SBT \cup {None}
    /\ param \in Nat

\* INV-V2, exact: a proposal's tally is the number of distinct tokens its votes counted (each
\* voter plus the snapshot delegators it carried, each token once). Any weighting other than
\* one per token, or a token counted twice, breaks it, whatever the balances.
TallyExact == \A p \in Proposals : tally[p] = Cardinality(counted[p])
\* INV-V2: votes on a proposal never exceed the tokens live at its snapshot (the electorate),
\* judged by the design rule (status and a proof younger than d).
TallyAtMostElectorate == \A p \in Proposals : tally[p] <= Cardinality(liveAtOpenD[p])
\* Liveness is judged at the snapshot: every counted token was live then (design rule) ...
CountedLiveAtSnapshot == \A p \in Proposals : counted[p] \subseteq liveAtOpenD[p]
\* ... and was still live (status and a proof younger than d) when its vote was cast: a lapsed
\* or quarantined token's vote never counts until it re-proves.
CountedLiveAtVote == ~staleCount

\* INV-V3: one outgoing edge per token (by type), no self edge, no edge onto a delegating token.
DelegationAcyclic ==
    \A k \in SBT : ActiveDeleg(k) => (delegate[k] /= k /\ ~ActiveDeleg(delegate[k]))

\* INV-V4: no delegation was accepted above max(floor, 0.1% of the live count at that time) ...
DelegationCapped == ~capBreach
\* ... and no voter carries more delegators than the cap at its proposal's electorate, even
\* when the live count fell after the delegations were made.
ProposalCapped == \A p \in Proposals, k \in SBT : carried[p][k] <= CapFor(elecAtOpenD[p])
\* INV-V4: every counted token was at least VoterMinSbtAgeDays old at the snapshot.
OnlyAgedVote == \A p \in Proposals : counted[p] \subseteq agedAtOpen[p]
\* A token delegating at the snapshot votes itself only once its delegate is no longer live.
FallbackOnlyWhenDelegateGone == ~badDirect
\* Reachability probes (not safety properties): violated means the behaviour is reachable.
\* With the floor, a small network can delegate; without it, below 1,000 SBTs it cannot.
NoDelegationEver == \A k \in SBT : ~ActiveDeleg(k)
\* A snapshot delegator whose delegate is no longer live can still vote.
NoFallbackVote == ~fellBack

\* INV-P1..P3.
ParamWithinBounds == param >= ParamMin /\ param <= ParamMax
ChangeAfterTimelock == \A c \in lastChange : c.at >= c.queuedAt + Timelock
ChangeOneStep == \A c \in lastChange :
    c.to - c.from <= ParamStep /\ c.from - c.to <= ParamStep

\* INV-P4: no action changes the maximum supply (nor the halving period or the allocation,
\* which, like supplyParam, are not state any action may write).
SupplyImmutable == supplyParam = MaxSupply

\* INV-P5: no emergency power is exercised at or after min(GM, GmBackstop) + 12 months.
EmergencySunset == ~emergencyLate

====
