---- MODULE GrantPool ----
\* created: 2026-11-30 | branch: feat/tok1b-t1-econ-specs | author: Larry Klosowski | status: draft
\* TOK1B SPEC-S1 T1-3. The node grant pool: a verified member's node receives a grant bonded
\* to its SBT, outside circulating supply and never transferable; the grant returns to the pool
\* on exit; slashing burns self-stake first and returns the granted stake to the pool, never to
\* anyone's wallet; a slashed identity is never granted again; treasury replenishment of the
\* pool is capped per year.
\* Invariants (planset 03): INV-G1, INV-G2, INV-G3, INV-G4, INV-G5.
\* Amounts are model units of SupplyUnitSalt SALT (EconConstants, generated). GrantSize is the
\* per-node grant in model units (its SALT value follows the node cost index, R4, and is set in
\* ECON-S2; here a small-model constant). Time is in years.
\* Mutation selects a seeded bug for the negative configs; "none" is the design.
EXTENDS Naturals, FiniteSets, EconConstants

CONSTANTS Members, GrantSize, SelfStakeSet, TopupSet, TreasuryStart, MaxYears, MaxSteps, Mutation
ASSUME Mutation \in {"none", "exit_to_wallet", "slash_pays_out", "regrant", "topup_uncapped", "exit_burns"}

VARIABLES pool, granted, selfStake, status, everSlashed, wallet, burned, treasury,
          yearTopups, year, steps
vars == <<pool, granted, selfStake, status, everSlashed, wallet, burned, treasury,
          yearTopups, year, steps>>

RECURSIVE SumOver(_, _)
SumOver(f, S) == IF S = {} THEN 0 ELSE LET x == CHOOSE y \in S : TRUE IN f[x] + SumOver(f, S \ {x})

WalletStart == 10
Total == pool + SumOver(granted, Members) + SumOver(selfStake, Members) + SumOver(wallet, Members)
         + burned + treasury
StartTotal == Alloc_NODE_GRANT_POOL + Cardinality(Members) * WalletStart + TreasuryStart

Init ==
    /\ pool = Alloc_NODE_GRANT_POOL
    /\ granted = [m \in Members |-> 0]
    /\ selfStake = [m \in Members |-> 0]
    /\ status = [m \in Members |-> "none"]       \* none | active | exited | suspended
    /\ everSlashed = {}
    /\ wallet = [m \in Members |-> WalletStart]  \* circulating SALT the member holds
    /\ burned = 0
    /\ treasury = TreasuryStart
    /\ yearTopups = 0
    /\ year = 0
    /\ steps = 0

Step == steps' = steps + 1

Grant(m) ==
    /\ status[m] /= "active"
    /\ (m \notin everSlashed \/ Mutation = "regrant")
    /\ pool >= GrantSize
    /\ pool' = pool - GrantSize
    /\ granted' = [granted EXCEPT ![m] = GrantSize]
    /\ status' = [status EXCEPT ![m] = "active"]
    /\ Step
    /\ UNCHANGED <<selfStake, everSlashed, wallet, burned, treasury, yearTopups, year>>

AddSelfStake(m, a) ==
    /\ status[m] = "active" /\ wallet[m] >= a
    /\ wallet' = [wallet EXCEPT ![m] = @ - a]
    /\ selfStake' = [selfStake EXCEPT ![m] = @ + a]
    /\ Step
    /\ UNCHANGED <<pool, granted, status, everSlashed, burned, treasury, yearTopups, year>>

\* Exit: self-stake returns to the member, granted stake to the pool (INV-G2).
Exit(m) ==
    /\ status[m] = "active"
    /\ IF Mutation = "exit_to_wallet"
         THEN /\ wallet' = [wallet EXCEPT ![m] = @ + selfStake[m] + granted[m]]
              /\ pool' = pool
         ELSE /\ wallet' = [wallet EXCEPT ![m] = @ + selfStake[m]]
              /\ pool' = IF Mutation = "exit_burns" THEN pool ELSE pool + granted[m]
    /\ granted' = [granted EXCEPT ![m] = 0]
    /\ selfStake' = [selfStake EXCEPT ![m] = 0]
    /\ status' = [status EXCEPT ![m] = "exited"]
    /\ Step
    /\ UNCHANGED <<everSlashed, burned, treasury, yearTopups, year>>

\* Slash: self-stake is burned first; granted stake returns to the pool (INV-G3); the SBT is
\* suspended from validation and the identity is marked (INV-G5).
Slash(m) ==
    /\ status[m] = "active"
    /\ burned' = burned + selfStake[m]
    /\ IF Mutation = "slash_pays_out"
         THEN /\ wallet' = [wallet EXCEPT ![m] = @ + granted[m]]
              /\ pool' = pool
         ELSE /\ wallet' = wallet
              /\ pool' = pool + granted[m]
    /\ granted' = [granted EXCEPT ![m] = 0]
    /\ selfStake' = [selfStake EXCEPT ![m] = 0]
    /\ status' = [status EXCEPT ![m] = "suspended"]
    /\ everSlashed' = everSlashed \cup {m}
    /\ Step
    /\ UNCHANGED <<treasury, yearTopups, year>>

\* Treasury replenishment through the timelock, capped per year (INV-G4).
Topup(a) ==
    /\ treasury >= a
    /\ (yearTopups + a <= GrantTopupCapPerYear \/ Mutation = "topup_uncapped")
    /\ treasury' = treasury - a
    /\ pool' = pool + a
    /\ yearTopups' = yearTopups + a
    /\ Step
    /\ UNCHANGED <<granted, selfStake, status, everSlashed, wallet, burned, year>>

NewYear ==
    /\ year < MaxYears
    /\ year' = year + 1 /\ yearTopups' = 0
    /\ Step
    /\ UNCHANGED <<pool, granted, selfStake, status, everSlashed, wallet, burned, treasury>>

Next ==
    \/ \E m \in Members : Grant(m) \/ Exit(m) \/ Slash(m)
    \/ \E m \in Members, a \in SelfStakeSet : AddSelfStake(m, a)
    \/ \E a \in TopupSet : Topup(a)
    \/ NewYear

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

\* INV-G5: a slashed identity never holds a new grant.
NoRegrantAfterSlash == \A m \in everSlashed : granted[m] = 0

====
