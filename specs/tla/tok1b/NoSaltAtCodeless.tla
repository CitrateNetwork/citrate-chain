---------------------------- MODULE NoSaltAtCodeless ----------------------------
EXTENDS Naturals, FiniteSets, TLC

\* TOK1B E-6 (owner decision round 3 (1), ADR_CONSENSUS_PQ 5.2): no state transition leaves
\* a positive SALT balance at an address without code, outside a closed exempt list.
\*
\* Source (citrate-chain):
\*   core/consensus/src/tok1b_eoa.rs      exempt_holder, holder_rule_active
\*   core/execution/src/executor.rs       execute_transaction (tok1b_codeless_gain -> revert),
\*                                        settle_block_rewards (codeless recipient burns)
\*   core/execution/src/executor/mergeset.rs  emission share to a codeless coinbase burns
\*
\* Adversary: any transaction moving value from a holder to any address (a CALL with value,
\* a SELFDESTRUCT beneficiary, an EntryPoint beneficiary payout, an empty-code CREATE), and
\* any block reward to any coinbase.

CONSTANTS
    Addrs,          \* addresses
    Coded,          \* addresses holding code (PQ accounts, contracts)
    Exempt,         \* the closed exempt list (burn address, precompiles)
    Supply,         \* total SALT
    Checks          \* design TRUE; FALSE = mutation (executor keeps every transaction)

ASSUME Coded \subseteq Addrs /\ Exempt \subseteq Addrs /\ Coded \cap Exempt = {}

MayHold(a) == a \in Coded \/ a \in Exempt

VARIABLES bal, minted

vars == <<bal, minted>>

\* Block 0 (E-7): every allocation is in an account with code.
Init == /\ bal \in [Addrs -> 0..Supply]
        /\ \A a \in Addrs : bal[a] > 0 => a \in Coded
        /\ minted = 0

\* A transaction moves v from a to b; the executor keeps it only if b may hold SALT.
Transfer(a, b, v) ==
    /\ a # b /\ v > 0 /\ bal[a] >= v
    /\ (Checks => MayHold(b))
    /\ bal' = [bal EXCEPT ![a] = @ - v, ![b] = @ + v]
    /\ UNCHANGED minted

\* A block reward to coinbase c: credited only if c may hold SALT, else it burns.
Reward(c) ==
    /\ minted < 2
    /\ bal' = IF (Checks => MayHold(c)) THEN [bal EXCEPT ![c] = @ + 1] ELSE bal
    /\ minted' = minted + 1

Next == \/ \E a, b \in Addrs, v \in 1..Supply : Transfer(a, b, v)
        \/ \E c \in Addrs : Reward(c)

Spec == Init /\ [][Next]_vars

TypeOK == bal \in [Addrs -> Nat] /\ minted \in 0..2

NoSaltAtCodelessNonExempt == \A a \in Addrs : bal[a] > 0 => MayHold(a)

\* Probe: value does move in the design run.
NoTransfer == \A a \in Addrs : bal[a] = 0 \/ a \in Coded

=============================================================================
