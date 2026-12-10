//! TOK1B bootstrap-only EOA rule (owner decision round 3 (1), 2026-12-08).
//!
//! Every transaction is signed by a key, so every transaction sender is an externally owned
//! account: a contract never originates a transaction, and the chain accepts no EIP-7702
//! transaction type. On a TOK1B genesis (`tok1b_hardening::active()`, from block 0, no env or
//! config override) an EOA only bootstraps a post-quantum account, so a transaction is valid
//! only when:
//!
//! * **E-1** it CALLS (never creates) the genesis `PQAccountFactory` or the ERC-4337
//!   `EntryPoint`, at their 20-byte EVM addresses, and is not a native AI operation (the
//!   executor dispatches those on the calldata prefix whatever the target, and an inference
//!   request pays its fee from the sender); and
//! * **E-3** it carries no value (`value == 0`): an EOA never sends SALT;
//! * **E-4** it pays no fee (`gas_price == 0`, and `max_fee_per_gas` and
//!   `max_priority_fee_per_gas` are zero or absent): an EOA holds no SALT to pay with. The
//!   class is fee-exempt: class A ([`crate::acceptance::class_a_violation`]), the executor's
//!   class-B precheck and the priority pool waive the base fee, and the mempool waives
//!   `min_gas_price`. The gas still counts against the block's gas limits; a bundler is paid
//!   back through the EntryPoint to its beneficiary, which must hold code; and
//! * **E-5** a direct call to the factory is the sender's first transaction (`nonce == 0`; an
//!   EOA bootstraps one account directly, later accounts go through EntryPoint `initCode`),
//!   and the direct factory calls of one block declare at most [`BOOTSTRAP_GAS_BUDGET`] gas
//!   ([`bootstrap_budget`], checked with class A and honoured by the producer's packing). The
//!   budget covers direct factory calls only: every EntryPoint call (each bundler `handleOps`)
//!   is also from an EOA, so a budget over all EOA gas would cap every block.
//!
//! The same predicate runs at mempool admission, in the node's block-body admission (a block
//! carrying a refused transaction is invalid, whatever the PBA activation) and in
//! `tx_auth::verify_for_block`, so a producer cannot include what the mempool refuses.
//!
//! **E-6** is an execution rule: a transaction that leaves a higher SALT balance at an address
//! without code (after the transaction), other than an [`exempt_holder`], reverts; and a reward
//! to a coinbase without code is not credited (it burns), so the coinbase must hold code
//! (a PQ account) to earn. The executor applies it ([`holder_rule_active`]); design note
//! ADR_CONSENSUS_PQ section 5.
//!
//! The factory and EntryPoint addresses come from [`TOK1B_SYSTEM_TABLES`], keyed by
//! (chain id, block-0 hash) like `tok1b_hardening::TOK1B_HARDENED_GENESES`; the genesis builder
//! (GEN-S1) adds both entries together. A TOK1B genesis without a system table admits no
//! transaction at all (fail closed). Every other genesis is unchanged.

use crate::types::Transaction;
use std::sync::RwLock;
use thiserror::Error;

/// The block-0 contracts a TOK1B EOA may call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemTable {
    /// `PQAccountFactory` (CREATE2 clone factory for post-quantum accounts).
    pub pq_account_factory: [u8; 20],
    /// The ERC-4337 v0.7 `EntryPoint`.
    pub entry_point: [u8; 20],
}

/// System tables of the TOK1B geneses, as (chain id, block-0 hash, table): the network cut's
/// row ([`crate::tok1b_cut`]), with its `TOK1B_HARDENED_GENESES` row.
pub const TOK1B_SYSTEM_TABLES: &[(u64, [u8; 32], SystemTable)] = &[(
    crate::tok1b_cut::CHAIN_ID,
    crate::tok1b_cut::GENESIS,
    SystemTable {
        pq_account_factory: crate::tok1b_cut::PQ_ACCOUNT_FACTORY,
        entry_point: crate::tok1b_cut::ENTRY_POINT,
    },
)];

/// E-5: the most gas the direct EOA->factory calls of one block may declare, a quarter of the
/// block's own list budget (`INCLUDE_GAS_LIMIT`; lead decision O-E1/O-E3, 2026-12-08).
pub const BOOTSTRAP_GAS_BUDGET: u64 = crate::acceptance::INCLUDE_GAS_LIMIT / 4;

/// Why a transaction breaks the bootstrap-only EOA rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EoaRuleError {
    #[error("TOK1B genesis without a system table: no transaction is admitted")]
    NoSystemTable,
    #[error("an EOA may not create a contract on this network")]
    ContractCreation,
    #[error("an EOA may only call the PQ account factory or the EntryPoint")]
    TargetNotAllowed,
    #[error("an EOA may not send value on this network")]
    ValueTransfer,
    #[error("an EOA may not run a native AI operation on this network (use a PQ account)")]
    NativeAiOp,
    #[error("an EOA pays no fee on this network: gas price, max fee and priority fee must be 0")]
    FeeNotZero,
    #[error(
        "a direct call to the PQ account factory must be the sender's first transaction (nonce 0)"
    )]
    FactoryCallNotFirst,
    #[error("the block's direct PQ account factory calls exceed the bootstrap gas budget")]
    BootstrapBudgetExceeded,
}

/// What the rule needs to know about the running genesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EoaPolicy {
    /// Not a TOK1B genesis: the rule does not apply.
    Off,
    /// A TOK1B genesis, with its system table if it has one.
    Tok1b(Option<SystemTable>),
}

/// The system table for `(chain_id, genesis)` in `tables`.
pub fn table_in(
    tables: &[(u64, [u8; 32], SystemTable)],
    chain_id: u64,
    genesis: Option<&[u8; 32]>,
) -> Option<SystemTable> {
    let g = genesis?;
    tables
        .iter()
        .find(|(c, h, _)| *c == chain_id && h == g)
        .map(|(_, _, t)| *t)
}

/// The system table for `(chain_id, genesis)`: the compiled row in `tables`, else the
/// rehearsal TOK1B genesis `rehearsal`'s factory and EntryPoint (N1-4) when it is that genesis.
pub fn table_with(
    tables: &[(u64, [u8; 32], SystemTable)],
    rehearsal: Option<&crate::tok1b_hardening::RehearsalGenesis>,
    chain_id: u64,
    genesis: Option<&[u8; 32]>,
) -> Option<SystemTable> {
    table_in(tables, chain_id, genesis).or_else(|| {
        crate::tok1b_hardening::rehearsal_in(rehearsal, chain_id, genesis).map(|r| SystemTable {
            pq_account_factory: r.pq_account_factory,
            entry_point: r.entry_point,
        })
    })
}

static PROCESS_TABLE: RwLock<Option<SystemTable>> = RwLock::new(None);

/// Resolve the compiled table for this genesis and publish it process-wide (start-up, next to
/// `tok1b_hardening::init_for_genesis`). Returns the published table.
pub fn init_for_genesis(chain_id: u64, genesis: Option<&[u8; 32]>) -> Option<SystemTable> {
    let t = table_with(
        TOK1B_SYSTEM_TABLES,
        crate::tok1b_hardening::registered_rehearsal().as_ref(),
        chain_id,
        genesis,
    );
    let mut slot = PROCESS_TABLE.write().unwrap_or_else(|e| e.into_inner());
    *slot = t;
    t
}

/// The process-wide policy: [`EoaPolicy::Off`] unless the TOK1B hardening is active.
pub fn process_policy() -> EoaPolicy {
    if !crate::tok1b_hardening::active() {
        return EoaPolicy::Off;
    }
    let t = *PROCESS_TABLE.read().unwrap_or_else(|e| e.into_inner());
    EoaPolicy::Tok1b(t)
}

/// The 20-byte EVM address embedded in a 32-byte key (first 20 bytes, last 12 zero), if any.
fn evm_address(key: &[u8; 32]) -> Option<[u8; 20]> {
    let (addr, pad) = key.split_first_chunk::<20>()?;
    if pad.iter().any(|&b| b != 0) {
        return None;
    }
    Some(*addr)
}

/// The rule for one transaction under `policy`. Pure: the same verdict at admission and import.
pub fn check(tx: &Transaction, policy: EoaPolicy) -> Result<(), EoaRuleError> {
    let EoaPolicy::Tok1b(table) = policy else {
        return Ok(());
    };
    let table = table.ok_or(EoaRuleError::NoSystemTable)?;
    let to = tx.to.as_ref().ok_or(EoaRuleError::ContractCreation)?;
    let target = evm_address(to.as_bytes()).ok_or(EoaRuleError::TargetNotAllowed)?;
    if target != table.pq_account_factory && target != table.entry_point {
        return Err(EoaRuleError::TargetNotAllowed);
    }
    if tx.value != 0 {
        return Err(EoaRuleError::ValueTransfer);
    }
    if crate::types::AiOpKind::of(tx).is_some() {
        return Err(EoaRuleError::NativeAiOp);
    }
    if !pays_no_fee(tx) {
        return Err(EoaRuleError::FeeNotZero);
    }
    if target == table.pq_account_factory && tx.nonce != 0 {
        return Err(EoaRuleError::FactoryCallNotFirst);
    }
    Ok(())
}

/// E-4: every fee field is zero (an absent EIP-1559 field counts as zero).
fn pays_no_fee(tx: &Transaction) -> bool {
    tx.gas_price == 0
        && tx.max_fee_per_gas.unwrap_or(0) == 0
        && tx.max_priority_fee_per_gas.unwrap_or(0) == 0
}

/// E-6: whether the no-SALT-at-codeless-addresses rule applies. True exactly on a TOK1B
/// genesis.
pub fn holder_rule_active(policy: EoaPolicy) -> bool {
    matches!(policy, EoaPolicy::Tok1b(_))
}

/// E-6: the closed list of codeless addresses that may gain SALT: the zero address (burn) and
/// the precompile range 0x01..=0x01FF (a value transfer to a precompile is a burn, as on
/// Ethereum). Nothing else; the reward minter is a system caller, never a holder.
pub fn exempt_holder(addr: &[u8; 20]) -> bool {
    let (high, low) = addr.split_last_chunk::<2>().unwrap_or((&[], &[0xff, 0xff]));
    high.iter().all(|&b| b == 0) && u16::from_be_bytes(*low) <= 0x01FF
}

/// E-4: whether the base-fee rules (class A, the class-B precheck, the priority pool,
/// `min_gas_price`) are waived. True exactly on a TOK1B genesis, where [`check`] admits only
/// zero-fee transactions.
pub fn fee_exempt(policy: EoaPolicy) -> bool {
    matches!(policy, EoaPolicy::Tok1b(_))
}

/// E-5: the gas `tx` counts against [`BOOTSTRAP_GAS_BUDGET`]: its declared `gas_limit` when it
/// directly calls the factory on a TOK1B genesis, else 0.
pub fn bootstrap_gas(tx: &Transaction, policy: EoaPolicy) -> u64 {
    let EoaPolicy::Tok1b(Some(table)) = policy else {
        return 0;
    };
    let direct = tx
        .to
        .as_ref()
        .and_then(|to| evm_address(to.as_bytes()))
        .is_some_and(|a| a == table.pq_account_factory);
    if direct {
        tx.gas_limit
    } else {
        0
    }
}

/// E-5: the block rule over a transaction list: the direct factory calls declare at most
/// [`BOOTSTRAP_GAS_BUDGET`] gas in total (an overflowing sum is refused).
pub fn bootstrap_budget(txs: &[Transaction], policy: EoaPolicy) -> Result<(), EoaRuleError> {
    let mut used: u64 = 0;
    for tx in txs {
        used = used
            .checked_add(bootstrap_gas(tx, policy))
            .filter(|u| *u <= BOOTSTRAP_GAS_BUDGET)
            .ok_or(EoaRuleError::BootstrapBudgetExceeded)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Hash, PublicKey, Signature};

    const FACTORY: [u8; 20] = [0xfa; 20];
    const ENTRY: [u8; 20] = [0xe4; 20];
    const TABLE: SystemTable = SystemTable {
        pq_account_factory: FACTORY,
        entry_point: ENTRY,
    };
    const ON: EoaPolicy = EoaPolicy::Tok1b(Some(TABLE));

    fn key_of(addr: [u8; 20]) -> PublicKey {
        let mut k = [0u8; 32];
        k[..20].copy_from_slice(&addr);
        PublicKey::new(k)
    }

    fn tx(to: Option<PublicKey>, value: u128) -> Transaction {
        Transaction {
            hash: Hash::default(),
            nonce: 0,
            from: key_of([0x11; 20]),
            to,
            value,
            gas_limit: 300_000,
            gas_price: 0,
            data: vec![0xde, 0xad, 0xbe, 0xef],
            signature: Signature::default(),
            tx_type: None,
            eth_tx_type: 2,
            max_fee_per_gas: Some(0),
            max_priority_fee_per_gas: Some(0),
            access_list: None,
            chain_id: Some(40204),
            ecdsa_verified: false,
        }
    }

    #[test]
    fn calls_to_the_factory_or_entry_point_without_value_pass() {
        assert_eq!(check(&tx(Some(key_of(FACTORY)), 0), ON), Ok(()));
        assert_eq!(check(&tx(Some(key_of(ENTRY)), 0), ON), Ok(()));
    }

    #[test]
    fn any_other_target_is_refused() {
        assert_eq!(
            check(&tx(Some(key_of([0x22; 20])), 0), ON),
            Err(EoaRuleError::TargetNotAllowed)
        );
        // A native (non-EVM-shaped) recipient key is never the factory or the EntryPoint.
        let mut native = [0x33u8; 32];
        native[..20].copy_from_slice(&FACTORY);
        assert_eq!(
            check(&tx(Some(PublicKey::new(native)), 0), ON),
            Err(EoaRuleError::TargetNotAllowed)
        );
    }

    #[test]
    fn contract_creation_is_refused() {
        assert_eq!(check(&tx(None, 0), ON), Err(EoaRuleError::ContractCreation));
    }

    #[test]
    fn value_is_refused_even_to_an_allowed_target() {
        assert_eq!(
            check(&tx(Some(key_of(FACTORY)), 1), ON),
            Err(EoaRuleError::ValueTransfer)
        );
        assert_eq!(
            check(&tx(Some(key_of(ENTRY)), u128::MAX), ON),
            Err(EoaRuleError::ValueTransfer)
        );
    }

    /// The executor dispatches native AI operations on the calldata prefix,
    /// whatever the target, and an inference request pays its model fee from
    /// the sender: refused even on an allowed target with no value.
    #[test]
    fn native_ai_operations_are_refused_on_an_allowed_target() {
        for prefix in [[0x01u8, 0, 0, 0], [0x02, 0, 0, 0], [0x03, 0, 0, 0]] {
            let mut t = tx(Some(key_of(FACTORY)), 0);
            t.data = prefix.to_vec();
            t.data.extend_from_slice(&[0xaa; 32]);
            assert_eq!(check(&t, ON), Err(EoaRuleError::NativeAiOp), "{prefix:?}");
            t.to = Some(key_of(ENTRY));
            assert_eq!(check(&t, ON), Err(EoaRuleError::NativeAiOp), "{prefix:?}");
            assert_eq!(check(&t, EoaPolicy::Off), Ok(()));
        }
    }

    /// Every TOK1B genesis carries a system table, and every table names two
    /// distinct non-zero addresses (a zero key maps to a different address in
    /// the executor). Vacuous until GEN-S1 adds the rows; binding from then on.
    #[test]
    fn every_tok1b_genesis_has_a_well_formed_system_table() {
        for (chain_id, genesis) in crate::tok1b_hardening::TOK1B_HARDENED_GENESES {
            assert!(
                table_in(TOK1B_SYSTEM_TABLES, *chain_id, Some(genesis)).is_some(),
                "TOK1B genesis 0x{} has no system table",
                hex::encode(genesis)
            );
        }
        for (_, _, t) in TOK1B_SYSTEM_TABLES {
            assert_ne!(t.pq_account_factory, [0u8; 20]);
            assert_ne!(t.entry_point, [0u8; 20]);
            assert_ne!(t.pq_account_factory, t.entry_point);
        }
    }

    #[test]
    fn a_tok1b_genesis_without_a_table_admits_nothing() {
        let policy = EoaPolicy::Tok1b(None);
        assert_eq!(
            check(&tx(Some(key_of(FACTORY)), 0), policy),
            Err(EoaRuleError::NoSystemTable)
        );
    }

    #[test]
    fn every_other_genesis_is_unchanged() {
        assert_eq!(check(&tx(None, 5), EoaPolicy::Off), Ok(()));
        assert_eq!(
            check(&tx(Some(key_of([0x22; 20])), 7), EoaPolicy::Off),
            Ok(())
        );
        // The default process (no TOK1B genesis published) has the rule off.
        assert!(!crate::tok1b_hardening::active());
        assert_eq!(process_policy(), EoaPolicy::Off);
    }

    #[test]
    fn tables_match_on_chain_id_and_genesis_only() {
        let tables = [(40204u64, [7u8; 32], TABLE)];
        assert_eq!(table_in(&tables, 40204, Some(&[7u8; 32])), Some(TABLE));
        assert_eq!(table_in(&tables, 40205, Some(&[7u8; 32])), None);
        assert_eq!(table_in(&tables, 40204, Some(&[8u8; 32])), None);
        assert_eq!(table_in(&tables, 40204, None), None);
        // No release genesis carries a system table except the network cut's TOK1B genesis.
        for (chain_id, genesis) in crate::hardening::RELEASE_GENESIS {
            let want = (*genesis == crate::tok1b_cut::GENESIS).then_some(SystemTable {
                pq_account_factory: crate::tok1b_cut::PQ_ACCOUNT_FACTORY,
                entry_point: crate::tok1b_cut::ENTRY_POINT,
            });
            assert_eq!(
                table_in(TOK1B_SYSTEM_TABLES, *chain_id, Some(genesis)),
                want
            );
        }
    }

    /// N1-4 (GENESIS-NODE): a registered rehearsal TOK1B genesis carries its own system table
    /// (the block-0 PQAccountFactory and EntryPoint from the builder's tables), for its own
    /// (chain id, hash) only; a compiled row always wins.
    #[test]
    fn a_rehearsal_genesis_publishes_its_own_system_table() {
        let r = crate::tok1b_hardening::RehearsalGenesis {
            chain_id: 40204,
            genesis_hash: [0x5a; 32],
            genesis_hash_recorder: [0x42; 20],
            pq_account_factory: [0x43; 20],
            entry_point: [0x44; 20],
            membership_mint: [0x45; 20],
        };
        let want = SystemTable {
            pq_account_factory: [0x43; 20],
            entry_point: [0x44; 20],
        };
        assert_eq!(
            table_with(&[], Some(&r), 40204, Some(&[0x5a; 32])),
            Some(want)
        );
        assert_eq!(table_with(&[], Some(&r), 40204, Some(&[0x5b; 32])), None);
        assert_eq!(table_with(&[], Some(&r), 1337, Some(&[0x5a; 32])), None);
        assert_eq!(table_with(&[], None, 40204, Some(&[0x5a; 32])), None);
        let compiled = SystemTable {
            pq_account_factory: [0x01; 20],
            entry_point: [0x02; 20],
        };
        assert_eq!(
            table_with(
                &[(40204, [0x5a; 32], compiled)],
                Some(&r),
                40204,
                Some(&[0x5a; 32])
            ),
            Some(compiled)
        );
    }

    // ── E-4 (no fee from the EOA) and E-5 (factory call first, block budget) ──

    #[test]
    fn e4_any_non_zero_fee_field_is_refused() {
        for target in [FACTORY, ENTRY] {
            let mut t = tx(Some(key_of(target)), 0);
            t.gas_price = 1;
            assert_eq!(check(&t, ON), Err(EoaRuleError::FeeNotZero));
            let mut t = tx(Some(key_of(target)), 0);
            t.max_fee_per_gas = Some(1);
            assert_eq!(check(&t, ON), Err(EoaRuleError::FeeNotZero));
            let mut t = tx(Some(key_of(target)), 0);
            t.max_priority_fee_per_gas = Some(1);
            assert_eq!(check(&t, ON), Err(EoaRuleError::FeeNotZero));
            // A legacy transaction has no EIP-1559 fields: zero price is enough.
            let mut t = tx(Some(key_of(target)), 0);
            t.eth_tx_type = 0;
            t.max_fee_per_gas = None;
            t.max_priority_fee_per_gas = None;
            assert_eq!(check(&t, ON), Ok(()));
        }
        // Every other genesis: fees are not this rule's business.
        let mut t = tx(Some(key_of([0x22; 20])), 0);
        t.gas_price = 7;
        assert_eq!(check(&t, EoaPolicy::Off), Ok(()));
    }

    #[test]
    fn e5_a_direct_factory_call_must_be_the_senders_first_transaction() {
        let mut t = tx(Some(key_of(FACTORY)), 0);
        t.nonce = 1;
        assert_eq!(check(&t, ON), Err(EoaRuleError::FactoryCallNotFirst));
        t.nonce = u64::MAX;
        assert_eq!(check(&t, ON), Err(EoaRuleError::FactoryCallNotFirst));
        // EntryPoint calls (bundlers) are not limited to the first nonce.
        let mut e = tx(Some(key_of(ENTRY)), 0);
        e.nonce = 41;
        assert_eq!(check(&e, ON), Ok(()));
        assert_eq!(check(&t, EoaPolicy::Off), Ok(()));
    }

    #[test]
    fn fee_exemption_is_exactly_the_tok1b_policy() {
        assert!(fee_exempt(ON));
        assert!(fee_exempt(EoaPolicy::Tok1b(None)));
        assert!(!fee_exempt(EoaPolicy::Off));
    }

    #[test]
    fn e5_budget_counts_direct_factory_calls_only() {
        assert_eq!(
            BOOTSTRAP_GAS_BUDGET,
            crate::acceptance::INCLUDE_GAS_LIMIT / 4
        );
        let mut f = tx(Some(key_of(FACTORY)), 0);
        f.gas_limit = BOOTSTRAP_GAS_BUDGET;
        let mut e = tx(Some(key_of(ENTRY)), 0);
        e.gas_limit = crate::acceptance::INCLUDE_GAS_LIMIT - BOOTSTRAP_GAS_BUDGET;
        assert_eq!(bootstrap_gas(&f, ON), BOOTSTRAP_GAS_BUDGET);
        assert_eq!(bootstrap_gas(&e, ON), 0);
        assert_eq!(bootstrap_gas(&f, EoaPolicy::Off), 0);
        // Exactly the budget passes, however much EntryPoint gas rides along.
        assert_eq!(bootstrap_budget(&[f.clone(), e.clone()], ON), Ok(()));
        // One more gas of factory calls is refused.
        let mut f2 = tx(Some(key_of(FACTORY)), 0);
        f2.from = key_of([0x12; 20]);
        f2.gas_limit = 1;
        assert_eq!(
            bootstrap_budget(&[f.clone(), e, f2.clone()], ON),
            Err(EoaRuleError::BootstrapBudgetExceeded)
        );
        assert_eq!(bootstrap_budget(&[f, f2], EoaPolicy::Off), Ok(()));
        // Overflowing sums are refused, never wrapped.
        let mut huge = tx(Some(key_of(FACTORY)), 0);
        huge.gas_limit = u64::MAX;
        assert_eq!(
            bootstrap_budget(&[huge.clone(), huge], ON),
            Err(EoaRuleError::BootstrapBudgetExceeded)
        );
    }

    // ── E-6 (no SALT at codeless addresses) ──

    #[test]
    fn e6_exempt_holders_are_exactly_the_burn_address_and_the_precompile_range() {
        let at = |hi: u8, lo: u8| {
            let mut a = [0u8; 20];
            a[18] = hi;
            a[19] = lo;
            a
        };
        assert!(exempt_holder(&[0u8; 20]), "zero address (burn)");
        assert!(exempt_holder(&at(0, 0x01)), "ecrecover");
        assert!(exempt_holder(&at(0x01, 0x23)), "0x0123 ML-DSA-65");
        assert!(
            exempt_holder(&at(0x01, 0xff)),
            "top of the precompile range"
        );
        assert!(!exempt_holder(&at(0x02, 0x00)), "just above the range");
        let mut high = at(0, 0x01);
        high[0] = 1;
        assert!(
            !exempt_holder(&high),
            "a non-zero high byte is an ordinary address"
        );
        assert!(!exempt_holder(&[0x11; 20]));
        assert!(!exempt_holder(&FACTORY));
        // The reward minter is a system caller, never a holder.
        let mut minter = [0u8; 20];
        minter[16..].copy_from_slice(b"PRIP");
        assert!(!exempt_holder(&minter));
    }

    #[test]
    fn e6_the_holder_rule_is_exactly_the_tok1b_policy() {
        assert!(holder_rule_active(ON));
        assert!(holder_rule_active(EoaPolicy::Tok1b(None)));
        assert!(!holder_rule_active(EoaPolicy::Off));
    }

    mod props {
        use super::*;
        use proptest::prelude::*;

        fn any_tx() -> impl Strategy<Value = Transaction> {
            (
                prop_oneof![
                    Just(Some(FACTORY)),
                    Just(Some(ENTRY)),
                    Just(Some([0x22u8; 20])),
                    Just(None)
                ],
                prop_oneof![Just(0u128), 1u128..=u128::MAX],
                prop_oneof![Just(0u64), any::<u64>()],
                prop_oneof![Just(0u64), any::<u64>()],
                prop_oneof![Just(None), Just(Some(0u64)), any::<u64>().prop_map(Some)],
                prop_oneof![Just(None), Just(Some(0u64)), any::<u64>().prop_map(Some)],
                0u64..=crate::acceptance::INCLUDE_GAS_LIMIT,
            )
                .prop_map(|(to, value, nonce, price, max_fee, tip, gas)| {
                    let mut t = tx(to.map(key_of), value);
                    t.nonce = nonce;
                    t.gas_price = price;
                    t.max_fee_per_gas = max_fee;
                    t.max_priority_fee_per_gas = tip;
                    t.gas_limit = gas;
                    t
                })
        }

        proptest! {
            /// Whatever passes the rule on TOK1B pays nothing, sends nothing,
            /// calls only the two system contracts, and calls the factory only
            /// at nonce 0.
            #[test]
            fn accepted_transactions_satisfy_every_rule(t in any_tx()) {
                if check(&t, ON).is_ok() {
                    prop_assert_eq!(t.gas_price, 0);
                    prop_assert_eq!(t.max_fee_per_gas.unwrap_or(0), 0);
                    prop_assert_eq!(t.max_priority_fee_per_gas.unwrap_or(0), 0);
                    prop_assert_eq!(t.value, 0);
                    let to = t.to.map(|k| evm_address(k.as_bytes()));
                    prop_assert!(to == Some(Some(FACTORY)) || to == Some(Some(ENTRY)));
                    if to == Some(Some(FACTORY)) {
                        prop_assert_eq!(t.nonce, 0);
                    }
                }
                prop_assert_eq!(check(&t, EoaPolicy::Off), Ok(()));
            }

            /// The budget verdict is exactly "sum of direct factory gas within
            /// BOOTSTRAP_GAS_BUDGET" (u128 arithmetic as the oracle).
            #[test]
            fn budget_matches_the_u128_oracle(txs in proptest::collection::vec(any_tx(), 0..12)) {
                let sum: u128 = txs
                    .iter()
                    .filter(|t| t.to.map(|k| evm_address(k.as_bytes())) == Some(Some(FACTORY)))
                    .map(|t| u128::from(t.gas_limit))
                    .sum();
                let ok = sum <= u128::from(BOOTSTRAP_GAS_BUDGET);
                prop_assert_eq!(bootstrap_budget(&txs, ON).is_ok(), ok);
                prop_assert_eq!(bootstrap_budget(&txs, EoaPolicy::Off), Ok(()));
            }
        }
    }
}
