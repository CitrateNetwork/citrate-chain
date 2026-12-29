---- MODULE SaltSupply ----
\* created: 2026-11-30 | branch: feat/tok1b-t1-econ-specs | author: Larry Klosowski | status: draft
\* TOK1B SPEC-S1 T1-1. Pure supply accounting over the genesis buckets: every grain sits in
\* exactly one holder, nothing is minted after genesis, team tokens follow their vesting
\* schedule, and treasury SALT moves only through the timelocked treasury contract.
\* Invariants (planset 03): INV-S1, INV-S2, INV-S3, INV-V1. INV-T2 (no EOA holds treasury SALT)
\* is a property of the treasury contract and its deploy, tested in ECON-S2; here the treasury
\* is one holder whose outflows go to circulation or back to the grant pool.
\* Amounts are model units of SupplyUnitSalt SALT (EconConstants, generated from
\* economics/salt-economics.toml); time is in months. Moves use the amounts in Amounts and the
\* month jumps in TickSet; StepBound keeps the model finite.
\* Mutation selects a seeded bug for the negative configs; "none" is the design.
EXTENDS Naturals, FiniteSets, EconConstants

CONSTANTS Amounts, TickSet, MaxSteps, Mutation
ASSUME Mutation \in {"none", "mint", "no_cliff"}

\* Holders: the seven genesis buckets plus where SALT goes after it leaves one.
Holders == {"EMISSION_POOL", "NODE_GRANT_POOL", "TEAM_VESTING", "TREASURY",
            "RESERVE_A", "RESERVE_B", "RESERVE_C",
            "circulating", "granted", "burned"}
Released == {"RESERVE_A", "RESERVE_B", "RESERVE_C"}

VARIABLES bal, teamReleased, month, steps
vars == <<bal, teamReleased, month, steps>>

RECURSIVE SumSet(_, _)
SumSet(f, S) == IF S = {} THEN 0
                ELSE LET x == CHOOSE y \in S : TRUE IN f[x] + SumSet(f, S \ {x})
Total == SumSet(bal, Holders)

\* INV-V1 schedule: nothing before the cliff, then linear over the vesting period.
Linear(m) == (Alloc_TEAM_VESTING * (IF m < TeamVestMonths THEN m ELSE TeamVestMonths)) \div TeamVestMonths
Vested(m) == IF m < TeamCliffMonths THEN 0 ELSE Linear(m)
\* What the release path enforces; the seeded bug forgets the cliff.
ReleaseLimit(m) == IF Mutation = "no_cliff" THEN Linear(m) ELSE Vested(m)

Init ==
    /\ bal = [h \in Holders |-> IF h \in {"circulating", "granted", "burned"} THEN 0 ELSE AllocOf(h)]
    /\ teamReleased = 0
    /\ month = 0
    /\ steps = 0

Move(from, to, a) ==
    /\ bal[from] >= a
    /\ bal' = [bal EXCEPT ![from] = @ - a, ![to] = @ + a]

Step == steps' = steps + 1

\* Beta releases and emission move grains from the pool; they never create them (INV-S1).
Emit(a) == /\ Move("EMISSION_POOL", "circulating", a) /\ Step
           /\ UNCHANGED <<teamReleased, month>>
Grant(a) == /\ Move("NODE_GRANT_POOL", "granted", a) /\ Step
            /\ UNCHANGED <<teamReleased, month>>
ReturnGrant(a) == /\ Move("granted", "NODE_GRANT_POOL", a) /\ Step
                  /\ UNCHANGED <<teamReleased, month>>
Burn(a) == /\ Move("circulating", "burned", a) /\ Step
           /\ UNCHANGED <<teamReleased, month>>
ReleaseReserve(b, a) == /\ Move(b, "circulating", a) /\ Step
                        /\ UNCHANGED <<teamReleased, month>>
ReturnToReserve(b, a) == /\ Move("circulating", b, a) /\ Step
                         /\ UNCHANGED <<teamReleased, month>>

VestTeam(a) ==
    /\ teamReleased + a <= ReleaseLimit(month)
    /\ Move("TEAM_VESTING", "circulating", a)
    /\ teamReleased' = teamReleased + a
    /\ Step
    /\ UNCHANGED <<month>>

\* Treasury spending and grant-pool replenishment (through the timelocked contract).
TreasurySpend(a, to) ==
    /\ Move("TREASURY", to, a)
    /\ Step
    /\ UNCHANGED <<teamReleased, month>>

\* Seeded bug only: issuance that creates grains instead of moving them.
MintCirculating(a) ==
    /\ Mutation = "mint"
    /\ bal' = [bal EXCEPT !["circulating"] = @ + a]
    /\ Step
    /\ UNCHANGED <<teamReleased, month>>

Tick(d) == /\ month' = month + d /\ Step
           /\ UNCHANGED <<bal, teamReleased>>

Next ==
    \E a \in Amounts :
        \/ Emit(a) \/ Grant(a) \/ ReturnGrant(a) \/ Burn(a) \/ VestTeam(a) \/ MintCirculating(a)
        \/ \E b \in Released : ReleaseReserve(b, a) \/ ReturnToReserve(b, a)
        \/ \E to \in {"circulating", "NODE_GRANT_POOL"} : TreasurySpend(a, to)
    \/ \E d \in TickSet : Tick(d)

Spec == Init /\ [][Next]_vars

StepBound == steps <= MaxSteps

TypeOK == \A h \in Holders : bal[h] \in Nat

\* INV-S2: the genesis buckets sum to the maximum supply (checked on the generated values).
GenesisSumsToMaxSupply == SumSet([b \in Holders |-> IF b \in {"circulating", "granted", "burned"}
                                                    THEN 0 ELSE AllocOf(b)], Holders) = MaxSupply

\* INV-S1 / INV-S3: circulating + locked + pools + burned = MAX_SUPPLY in every state; every
\* grain is in exactly one holder (bal is a function, so a grain cannot be in two).
Conservation == Total = MaxSupply

\* INV-V1: released team tokens never exceed the schedule.
VestingWithinSchedule == teamReleased <= Vested(month) /\ teamReleased + bal["TEAM_VESTING"] = Alloc_TEAM_VESTING

====
