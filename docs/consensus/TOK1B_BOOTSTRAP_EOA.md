---
created: 2026-12-08
branch: feat/tok1b-bootstrap-eoa-rule
author: Larry Klosowski
status: draft
---
# TOK1B bootstrap-only EOA rule

On a TOK1B genesis value lives only in post-quantum smart accounts (`PQAccount`, deployed by
`PQAccountFactory`). An externally owned account (EOA), whose key is secp256k1 or Ed25519,
exists only to bootstrap such an account or to submit ERC-4337 bundles. This document is the
specification the code and the TLA+ model follow.

## Scope

Applies only when `citrate_consensus::tok1b_hardening::active()` (a genesis listed in
`TOK1B_HARDENED_GENESES`), from block 0. No env or config switch. Every other genesis
(r1005-r1007, devnets) is unchanged.

Every transaction is signed by a key, so every transaction sender is an EOA. The chain accepts
transaction types 0, 1 and 2 and native Ed25519 transactions; none of them can give an EOA code.

## Rules

| Id | Rule | Where | State |
|---|---|---|---|
| E-1 | The transaction calls (never creates) the genesis `PQAccountFactory` or the `EntryPoint`, at their 20-byte EVM addresses, and is not a native AI operation (the executor dispatches those on the calldata prefix whatever the target; an inference request pays its fee from the sender). | mempool admission + block admission + block import | this change |
| E-3 | `value == 0`. | mempool admission + block admission + block import | this change |
| E-4 | No fee is paid from the EOA; gas is paid through the paymaster. | fee rules | follows (design decision pending) |
| E-5 | A per-block budget for fee-exempt gas; a direct factory call only as the EOA's first transaction. | block validity | follows |
| E-6 | No transaction leaves a positive SALT balance at an address without code, outside a closed system list (burn address, precompiles, the reward minter). | executor | follows |
| E-7 | No genesis allocation to an address without code. | genesis check | genesis builder |

System calls the executor makes itself (reward vesting, snapshot reads) are not transactions
and are outside E-1 to E-5.

## System table

The factory and EntryPoint addresses come from `tok1b_eoa::TOK1B_SYSTEM_TABLES`, keyed by
(chain id, block-0 hash) like `TOK1B_HARDENED_GENESES`. The genesis builder adds both rows in
one change. The node publishes the table at start-up (`tok1b_eoa::init_for_genesis`) before the
mempool and the executor are built. A TOK1B genesis without a system table admits no
transaction (fail closed).

## One predicate, three places

`tok1b_eoa::check(tx, policy)` is pure. The mempool runs it at admission
(`Mempool::validate_transaction`); the node's block-body admission (`admission::verify_block_body`,
before and independent of the PBA activation gate) refuses a block that carries a refused
transaction, so such a block is never stored and never executed (not skipped); and
`tx_auth::verify_for_block`, which the executor, the mergeset path and the producer call, applies
it again. A producer therefore cannot select a transaction that import refuses, and a node's PBA
configuration cannot change which TOK1B blocks it accepts.

Native AI operations (model register, inference, update) must come from a PQ account on a TOK1B
genesis; whether the executor dispatches them from a contract call is an open item for the AI
lanes.

## Model

`specs/tla/tok1b/BootstrapEoa.tla`: invariants `EoaTxOnlyBootstraps` (every transaction on an
honest chain satisfies E-1 and E-3, including blocks from a Byzantine producer) and
`PoolMatchesImport`; negative configs remove the import check and the admission check, and each
yields a counterexample. Results in `specs/tla/tok1b/RESULTS_BootstrapEoa.md`.
