---
created: 2026-12-08
branch: feat/tok1b-no-salt-at-codeless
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
| E-1 | The transaction calls (never creates) the genesis `PQAccountFactory` or the `EntryPoint`, at their 20-byte EVM addresses, and is not a native AI operation (the executor dispatches those on the calldata prefix whatever the target; an inference request pays its fee from the sender). | mempool admission + block admission + block import | #632 |
| E-3 | `value == 0`. | mempool admission + block admission + block import | #632 |
| E-4 | No fee is paid from the EOA: `gas_price == 0` and `max_fee_per_gas`, `max_priority_fee_per_gas` zero or absent. The class is fee-exempt: the base-fee rule (class A, the class-B precheck, the producer's sub-base-fee filter) and the mempool's `min_gas_price` are waived, and a zero-fee transaction counts zero in the priority pool. Gas still counts against the block gas limits. A bundler is repaid through the EntryPoint to its beneficiary (which must hold code, E-6). | `check` (all three places) + `acceptance::pays_base_fee` | this change |
| E-5 | A direct call to the factory only as the sender's first transaction (`nonce == 0`), and the direct factory calls of one block declare at most `BOOTSTRAP_GAS_BUDGET` = `INCLUDE_GAS_LIMIT / 4` gas. The budget covers direct factory calls ONLY: every EntryPoint call (each bundler `handleOps`) is also from an EOA, so a budget over all EOA gas would cap every block (lead correction 2026-12-08). | nonce: `check`; budget: class A (`bootstrap_budget`) + producer packing (`pack_own`) | this change |
| E-6 | No transaction leaves a higher SALT balance at an address without code (after the transaction), outside the closed list `tok1b_eoa::exempt_holder` (the zero address and the precompile range 0x01..=0x01FF). Such a transaction reverts like any failure (writes discarded, nonce advances, no fee). The coinbase must hold code to earn: a reward (basic credit or mergeset emission share) to a coinbase without code is not credited and burns. | executor (`execute_transaction`, settlement) | this change |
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

## Fee-exempt class (E-4) and bootstrap budget (E-5)

Every TOK1B transaction is from an EOA, and an EOA holds no SALT, so no transaction pays a fee
at the outer level; the outer gas of a bundled UserOp is paid by the account or paymaster inside
the EntryPoint, to the bundler's code-bearing beneficiary. The executor charges
`gas_limit * gas_price` up front and REVM runs with `block.basefee = 0`, so a zero price costs
nothing and changes no balance. The header's base fee stays the reroll constant (it is still
committed and checked); only the per-transaction comparison against it is waived, by the single
predicate `acceptance::pays_base_fee(tx, base_fee, policy)` that class A, the executor's
class-B precheck and the producer's filter share, so producer and importer agree.

The budget is checked by DECLARED gas (`gas_limit`), like `INCLUDE_GAS_LIMIT`, so it is a
stateless list rule: a block over it is invalid at admission and at apply (class A), and the
producer's packing defers factory calls that do not fit (they stay in the pool) while EntryPoint
calls keep filling the block.

Keys that are past nonce 0 (note for wallets and operators). A direct factory call is accepted
only as the sender's first transaction on this chain. A key whose nonce here is above 0 cannot
call the factory directly. That includes any bundler key, any key that already submitted a
transaction on TOK1B, and a legacy r1007 key whose history were carried into block 0. Such a
key creates its PQ account through the EntryPoint instead: a UserOperation whose `initCode`
calls the factory, with gas sponsored by a paymaster (an EOA holds no SALT). Note that the TOK1B
genesis carries no r1007 user accounts or nonces (owner policy), so a legacy r1007 key starts at
nonce 0 on TOK1B and may bootstrap directly once; after any transaction it must use the
EntryPoint path.

Residual (recorded for the lead): free outer gas means an EOA can submit EntryPoint calls that
revert at no cost to itself. Bounds today: one fee-free transaction per (sender, nonce), the
per-sender and pool caps, and `INCLUDE_GAS_LIMIT`. The ADR's admission-time simulation and
per-peer rate limit for the fee-exempt class (ADR section 5.3) are not in this change.

## No SALT at codeless addresses (E-6)

The executor checks every successful transaction before its writes are kept: for each account
whose pending balance is above its resident (pre-transaction) balance, the account must hold
code after the transaction (the code the transaction wrote, else the resident code) or be an
exempt holder. Otherwise the transaction reverts with `Tok1bCodelessHolder`. This covers
CALL with value, SELFDESTRUCT beneficiaries, EntryPoint `beneficiary` payouts and
withdrawals, and a contract creation whose init code returns empty code. System credits are
not transactions: the basic block reward and the mergeset emission share to a coinbase without
code are not credited (they burn), so a validator's coinbase must be a PQ account to earn.

Why a burn and not an invalid block: a block's coinbase is judged against the state its
accepting block executes on, and a member of another producer's mergeset would otherwise make
that producer's block invalid. Burning keeps validity local to the block's own proposer.

Model: `specs/tla/tok1b/NoSaltAtCodeless.tla` (invariant `NoSaltAtCodelessNonExempt`; the
negative config removes the executor check).

## Model

`specs/tla/tok1b/BootstrapEoa.tla`: invariants `EoaTxOnlyBootstraps` (every transaction on an
honest chain satisfies E-1, E-3, E-4 and the E-5 nonce rule, including blocks from a Byzantine
producer) and `PoolMatchesImport`; negative configs remove the import check, the admission
check, and the fee/nonce part of the check, and each yields a counterexample. The E-5 budget is
a list property, covered by proptests in `tok1b_eoa.rs` and the class-A and packing tests. Results in `specs/tla/tok1b/RESULTS_BootstrapEoa.md`.
