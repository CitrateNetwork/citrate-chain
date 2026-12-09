------------------------------ MODULE BootstrapEoa ------------------------------
EXTENDS Naturals, FiniteSets, TLC

\* TOK1B bootstrap-only EOA rule, admission + import half (owner decision round 3 (1)).
\* Every transaction sender is an EOA; on a TOK1B genesis a transaction is valid only
\* when it calls the PQ account factory or the EntryPoint (E-1) with no value (E-3),
\* pays no fee (E-4), and calls the factory directly only at nonce 0 (E-5). The E-5
\* per-block gas budget is a list property, covered by the proptests in tok1b_eoa.rs
\* (budget_matches_the_u128_oracle) and the class-A / packing tests.
\*
\* Source (citrate-chain):
\*   core/consensus/src/tok1b_eoa.rs  check(tx, policy)              -> Allowed(t)
\*   core/sequencer/src/mempool.rs    validate_transaction           -> Admit (AdmitChecks)
\*   core/consensus/src/tx_auth.rs    verify_for_block(_with)        -> Import (ImportChecks)
\*   node producer                    selects from the pool          -> Produce
\*
\* Adversaries: a client submitting any transaction to an honest pool, and a Byzantine
\* producer that puts any transaction into a block and gossips it to honest importers.

CONSTANTS
    Targets,        \* call targets, including the two allowed contracts
    Factory, EntryPoint,
    Values,         \* transaction values (0 and some positive amount)
    Fees,           \* fee field values (0 and some positive amount)
    Nonces,         \* sender nonces (0 and some later nonce)
    Tok1b,
    AdmitChecks,    \* design TRUE; FALSE = mutation (pool skips the rule)
    ImportChecks,   \* design TRUE; FALSE = mutation (import skips the rule)
    FeeNonceChecks  \* design TRUE; FALSE = mutation (check() omits E-4 and E-5)

ASSUME {Factory, EntryPoint} \subseteq Targets
ASSUME 0 \in Values /\ 0 \in Fees /\ 0 \in Nonces

None == "create"   \* a contract creation has no target
Txs == [to : Targets \cup {None}, value : Values, fee : Fees, nonce : Nonces]

\* The specification (owner rule + lead decision O-E1).
Rule(t) == ~Tok1b \/ ( /\ t.to \in {Factory, EntryPoint}
                       /\ t.value = 0
                       /\ t.fee = 0
                       /\ (t.to = Factory => t.nonce = 0) )

\* What tok1b_eoa::check implements (mutable for the negative config).
Allowed(t) == ~Tok1b \/ ( /\ t.to \in {Factory, EntryPoint}
                          /\ t.value = 0
                          /\ (FeeNonceChecks => (t.fee = 0 /\ (t.to = Factory => t.nonce = 0))) )

VARIABLES pool, chain   \* honest pool contents; transactions in honestly imported blocks

vars == <<pool, chain>>

Init == pool = {} /\ chain = {}

\* A client submits t to an honest node.
Admit(t) ==
    /\ (AdmitChecks => Allowed(t))
    /\ pool' = pool \cup {t}
    /\ UNCHANGED chain

\* An honest producer includes a pooled transaction; honest importers check it.
Produce(t) ==
    /\ t \in pool
    /\ (ImportChecks => Allowed(t))
    /\ chain' = chain \cup {t}
    /\ UNCHANGED pool

\* A Byzantine producer gossips a block with any transaction; an honest importer
\* accepts the block only if every transaction passes the import rule.
ByzantineBlock(t) ==
    /\ (ImportChecks => Allowed(t))
    /\ chain' = chain \cup {t}
    /\ UNCHANGED pool

Next == \E t \in Txs : Admit(t) \/ Produce(t) \/ ByzantineBlock(t)

Spec == Init /\ [][Next]_vars

TypeOK == pool \subseteq Txs /\ chain \subseteq Txs

\* E-1, E-3, E-4 and E-5 (per tx) hold for every transaction on an honest node's chain.
EoaTxOnlyBootstraps == \A t \in chain : Rule(t)

\* The pool never holds a transaction the import rule would refuse (the producer's
\* selection cannot be wasted on, or tempted by, an invalid transaction).
PoolMatchesImport == \A t \in pool : Rule(t)

\* Probe: the design run does put bootstrap transactions on chain.
NeverIncluded == chain = {}

=============================================================================
