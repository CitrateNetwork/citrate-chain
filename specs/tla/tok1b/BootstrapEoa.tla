------------------------------ MODULE BootstrapEoa ------------------------------
EXTENDS Naturals, FiniteSets, TLC

\* TOK1B bootstrap-only EOA rule, admission + import half (owner decision round 3 (1)).
\* Every transaction sender is an EOA; on a TOK1B genesis a transaction is valid only
\* when it calls the PQ account factory or the EntryPoint (E-1) with no value (E-3).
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
    Tok1b,
    AdmitChecks,    \* design TRUE; FALSE = mutation (pool skips the rule)
    ImportChecks    \* design TRUE; FALSE = mutation (import skips the rule)

ASSUME {Factory, EntryPoint} \subseteq Targets
ASSUME 0 \in Values

None == "create"   \* a contract creation has no target
Txs == [to : Targets \cup {None}, value : Values]

Allowed(t) == ~Tok1b \/ (t.to \in {Factory, EntryPoint} /\ t.value = 0)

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

\* E-1 and E-3 hold for every transaction on an honest node's chain.
EoaTxOnlyBootstraps == \A t \in chain : Allowed(t)

\* The pool never holds a transaction the import rule would refuse (the producer's
\* selection cannot be wasted on, or tempted by, an invalid transaction).
PoolMatchesImport == \A t \in pool : Allowed(t)

\* Probe: the design run does put bootstrap transactions on chain.
NeverIncluded == chain = {}

=============================================================================
