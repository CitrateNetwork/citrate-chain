---- MODULE GrantPool ----
\* created: 2026-11-30 | branch: feat/tok1b-t1-econ-specs | author: Larry Klosowski | status: draft
\* TOK1B SPEC-S1 T1-3. The node grant pool: a verified member's node receives a grant bonded
\* to its SBT, outside circulating supply and never transferable; the grant returns to the pool
\* on exit; slashing burns self-stake first and returns the granted stake to the pool, never to
\* anyone's wallet; a slashed identity is never granted again; treasury replenishment of the
\* pool is capped per year.
\* Invariants (planset 03): INV-G1, INV-G2, INV-G3, INV-G4, INV-G5.
\* Amounts are model units of SupplyUnitSalt SALT (EconConstants, generated). GrantSize is the
\* per-node grant in model units (grant_pool_grant_salt is [open]; here a small-model constant).
\* Exit and slashing follow NodeGrantPool (chain#528 @4fed3f76): an exit returns the grant to the
\* pool at once and starts unbonding; the self-stake stays slashable until UnbondDays later, when
\* the owner may withdraw it; evidence of an offence is accepted for EvidenceDays after it, while
\* the bond is active, unbonding or exited; a token is granted again only once it has exited
\* (unbonding over); a slash marks the IDENTITY (IdentityOf), so no token of that identity is
\* granted again (INV-G5). UnbondDays and EvidenceDays stand in for the [open] keys
\* grant_pool_unbonding_seconds and committee_evidence_window_seconds; the design needs
\* UnbondDays > EvidenceDays (the _unbond negative shows why). Time: `now` in days for bonds,
\* `year` for the replenishment cap.
\* Mutation selects a seeded bug for the negative configs; "none" is the design.
EXTENDS Naturals, FiniteSets, EconConstants

CONSTANTS Members, SameIdentity, GrantSize, SelfStakeSet, TopupSet, TreasuryStart, MaxYears,
          UnbondDays, EvidenceDays, TickSet, MaxSteps, Mutation
ASSUME Mutation \in {"none", "exit_to_wallet", "slash_pays_out", "regrant", "topup_uncapped",
                     "exit_burns", "slash_active_only", "regrant_unbonding", "per_token_mark"}

None == 1000000   \* no offence recorded (a day number no model reaches)

VARIABLES pool, granted, selfStake, status, unbondAt, offendedAt, slashedTokens, slashedIds,
          wallet, burned, treasury, yearTopups, year, now, escaped, earlyRegrant,
          grantedSlashedId, steps
vars == <<pool, granted, selfStake, status, unbondAt, offendedAt, slashedTokens, slashedIds,
          wallet, burned, treasury, yearTopups, year, now, escaped, earlyRegrant,
          grantedSlashedId, steps>>

\* Two token ids of one identity model a re-mint after the first token was revoked.
IdentityOf(m) == IF SameIdentity THEN "id" ELSE m

RECURSIVE SumOver(_, _)
SumOver(f, S) == IF S = {} THEN 0 ELSE LET x == CHOOSE y \in S : TRUE IN f[x] + SumOver(f, S \ {x})

WalletStart == 10
Total == pool + SumOver(granted, Members) + SumOver(selfStake, Members) + SumOver(wallet, Members)
         + burned + treasury
StartTotal == Alloc_NODE_GRANT_POOL + Cardinality(Members) * WalletStart + TreasuryStart

InWindow(m) == offendedAt[m] /= None /\ now <= offendedAt[m] + EvidenceDays

Init ==
    /\ pool = Alloc_NODE_GRANT_POOL
    /\ granted = [m \in Members |-> 0]
    /\ selfStake = [m \in Members |-> 0]
    /\ status = [m \in Members |-> "none"]       \* none | active | unbonding | exited | suspended
    /\ unbondAt = [m \in Members |-> 0]
    /\ offendedAt = [m \in Members |-> None]
    /\ slashedTokens = {}
    /\ slashedIds = {}
    /\ wallet = [m \in Members |-> WalletStart]  \* circulating SALT the member holds
    /\ burned = 0
    /\ treasury = TreasuryStart
    /\ yearTopups = 0
    /\ year = 0
    /\ now = 0
    /\ escaped = FALSE
    /\ earlyRegrant = FALSE
    /\ grantedSlashedId = FALSE
    /\ steps = 0

Step == steps' = steps + 1

\* The INV-G5 mark Grant checks: per identity in the design; the seeded per_token_mark bug checks
\* the token id only, and the regrant bug checks nothing.
Marked(m) ==
    CASE Mutation = "regrant" -> FALSE
      [] Mutation = "per_token_mark" -> m \in slashedTokens
      [] OTHER -> IdentityOf(m) \in slashedIds

Grant(m) ==
    /\ (status[m] \in {"none", "exited"} \/ (Mutation = "regrant_unbonding" /\ status[m] = "unbonding"))
    /\ status[m] /= "active"
    /\ ~Marked(m)
    /\ pool >= GrantSize
    /\ pool' = pool - GrantSize
    /\ granted' = [granted EXCEPT ![m] = GrantSize]
    /\ status' = [status EXCEPT ![m] = "active"]
    /\ offendedAt' = [offendedAt EXCEPT ![m] = None]
    /\ earlyRegrant' = (earlyRegrant \/ now < unbondAt[m])
    /\ grantedSlashedId' = (grantedSlashedId \/ IdentityOf(m) \in slashedIds)
    /\ Step
    /\ UNCHANGED <<selfStake, unbondAt, slashedTokens, slashedIds, wallet, burned, treasury,
                   yearTopups, year, now, escaped>>

AddSelfStake(m, a) ==
    /\ status[m] = "active" /\ wallet[m] >= a
    /\ wallet' = [wallet EXCEPT ![m] = @ - a]
    /\ selfStake' = [selfStake EXCEPT ![m] = @ + a]
    /\ Step
    /\ UNCHANGED <<pool, granted, status, unbondAt, offendedAt, slashedTokens, slashedIds, burned,
                   treasury, yearTopups, year, now, escaped, earlyRegrant, grantedSlashedId>>

\* A slashable offence (equivocation) by an active node; its evidence may arrive later.
Offend(m) ==
    /\ status[m] = "active" /\ offendedAt[m] = None
    /\ offendedAt' = [offendedAt EXCEPT ![m] = now]
    /\ Step
    /\ UNCHANGED <<pool, granted, selfStake, status, unbondAt, slashedTokens, slashedIds, wallet,
                   burned, treasury, yearTopups, year, now, escaped, earlyRegrant, grantedSlashedId>>

\* Exit: granted stake returns to the pool at once (INV-G2); self-stake unbonds and stays slashable.
\* The seeded bugs send the grant to the wallet, or drop it.
Exit(m) ==
    /\ status[m] = "active"
    /\ IF Mutation = "exit_to_wallet"
         THEN /\ wallet' = [wallet EXCEPT ![m] = @ + granted[m]]
              /\ pool' = pool
         ELSE /\ wallet' = wallet
              /\ pool' = IF Mutation = "exit_burns" THEN pool ELSE pool + granted[m]
    /\ granted' = [granted EXCEPT ![m] = 0]
    /\ status' = [status EXCEPT ![m] = "unbonding"]
    /\ unbondAt' = [unbondAt EXCEPT ![m] = now + UnbondDays]
    /\ Step
    /\ UNCHANGED <<selfStake, offendedAt, slashedTokens, slashedIds, burned, treasury, yearTopups,
                   year, now, escaped, earlyRegrant, grantedSlashedId>>

\* After the unbonding time the owner takes back exactly the self-stake. `escaped` records a
\* withdrawal while evidence of the token's offence could still have been submitted.
Withdraw(m) ==
    /\ status[m] = "unbonding" /\ now >= unbondAt[m]
    /\ wallet' = [wallet EXCEPT ![m] = @ + selfStake[m]]
    /\ selfStake' = [selfStake EXCEPT ![m] = 0]
    /\ status' = [status EXCEPT ![m] = "exited"]
    /\ escaped' = (escaped \/ InWindow(m))
    /\ Step
    /\ UNCHANGED <<pool, granted, unbondAt, offendedAt, slashedTokens, slashedIds, burned,
                   treasury, yearTopups, year, now, earlyRegrant, grantedSlashedId>>

\* Slash on evidence within the window, while active, unbonding or exited (late evidence).
\* Self-stake is burned first; granted stake returns to the pool (INV-G3); the token is suspended
\* and its identity marked (INV-G5). The seeded slash_active_only bug refuses late evidence.
SlashableStatus(m) ==
    IF Mutation = "slash_active_only" THEN status[m] = "active"
    ELSE status[m] \in {"active", "unbonding", "exited"}

Slash(m) ==
    /\ InWindow(m) /\ SlashableStatus(m)
    /\ burned' = burned + selfStake[m]
    /\ IF Mutation = "slash_pays_out"
         THEN /\ wallet' = [wallet EXCEPT ![m] = @ + granted[m]]
              /\ pool' = pool
         ELSE /\ wallet' = wallet
              /\ pool' = pool + granted[m]
    /\ granted' = [granted EXCEPT ![m] = 0]
    /\ selfStake' = [selfStake EXCEPT ![m] = 0]
    /\ status' = [status EXCEPT ![m] = "suspended"]
    /\ unbondAt' = [unbondAt EXCEPT ![m] = 0]
    /\ slashedTokens' = slashedTokens \cup {m}
    /\ slashedIds' = slashedIds \cup {IdentityOf(m)}
    /\ Step
    /\ UNCHANGED <<offendedAt, treasury, yearTopups, year, now, escaped, earlyRegrant,
                   grantedSlashedId>>

\* Treasury replenishment through the timelock, capped per year (INV-G4).
Topup(a) ==
    /\ treasury >= a
    /\ (yearTopups + a <= GrantTopupCapPerYear \/ Mutation = "topup_uncapped")
    /\ treasury' = treasury - a
    /\ pool' = pool + a
    /\ yearTopups' = yearTopups + a
    /\ Step
    /\ UNCHANGED <<granted, selfStake, status, unbondAt, offendedAt, slashedTokens, slashedIds,
                   wallet, burned, year, now, escaped, earlyRegrant, grantedSlashedId>>

NewYear ==
    /\ year < MaxYears
    /\ year' = year + 1 /\ yearTopups' = 0
    /\ Step
    /\ UNCHANGED <<pool, granted, selfStake, status, unbondAt, offendedAt, slashedTokens,
                   slashedIds, wallet, burned, treasury, now, escaped, earlyRegrant,
                   grantedSlashedId>>

Tick(d) ==
    /\ now' = now + d
    /\ Step
    /\ UNCHANGED <<pool, granted, selfStake, status, unbondAt, offendedAt, slashedTokens,
                   slashedIds, wallet, burned, treasury, yearTopups, year, escaped, earlyRegrant,
                   grantedSlashedId>>

Next ==
    \/ \E m \in Members : Grant(m) \/ Offend(m) \/ Exit(m) \/ Withdraw(m) \/ Slash(m)
    \/ \E m \in Members, a \in SelfStakeSet : AddSelfStake(m, a)
    \/ \E a \in TopupSet : Topup(a)
    \/ NewYear
    \/ \E d \in TickSet : Tick(d)

Spec == Init /\ [][Next]_vars

StepBound == steps <= MaxSteps

TypeOK == pool \in Nat /\ burned \in Nat /\ \A m \in Members : granted[m] \in Nat

\* Conservation of the modelled holders (no grain created or lost).
Conservation == Total = StartTotal

\* INV-G1 / INV-G2 / INV-G3: granted stake never reaches a wallet. Every grain a member's wallet
\* holds came from its start balance or its own self-stake, so wallets plus self-stake plus what
\* was burned never exceed what members started with.
GrantedNeverCirculates ==
    SumOver(wallet, Members) + SumOver(selfStake, Members) + burned <= Cardinality(Members) * WalletStart
\* Granted stake sits only with active nodes.
GrantedOnlyWhileActive == \A m \in Members : granted[m] > 0 => status[m] = "active"

\* INV-G4: replenishment per year <= 1% of supply.
TopupWithinCap == yearTopups <= GrantTopupCapPerYear

\* INV-G5: no grant is ever made to a token of an identity that was slashed.
NoRegrantAfterSlash == ~grantedSlashedId

\* INV-G3 with late evidence: while evidence of an offence is admissible and the token is not
\* yet suspended, the slash can be applied, whatever the bond status (active, unbonding, exited).
LateEvidenceSlashable == \A m \in Members :
    (InWindow(m) /\ status[m] \in {"active", "unbonding", "exited"}) => ENABLED Slash(m)
\* No self-stake leaves while evidence of its token's offence is still admissible (needs
\* UnbondDays > EvidenceDays).
NoWithdrawInsideWindow == ~escaped
\* A token is granted again only after its unbonding time has passed.
NoRegrantBeforeUnbond == ~earlyRegrant

====
