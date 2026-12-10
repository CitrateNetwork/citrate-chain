//! RPC-AA: geth-compatible state overrides for read-only RPC simulations
//! (`eth_call` and `eth_estimateGas`, third parameter).
//!
//! A stock ERC-4337 v0.7 bundler simulates every UserOperation as an
//! `eth_call` to the EntryPoint with the `EntryPointSimulations` code put in
//! its place by a state override. Before this module the node ignored the
//! parameter, so no UserOperation could be estimated or validated.
//!
//! Scope and safety:
//! - Overrides apply only to the throwaway copy that
//!   [`crate::executor::Executor::simulate_rpc_call`] builds
//!   ([`crate::state::StateDB::simulation_clone`]). Override code lives in that
//!   copy's private code map; storage and accounts are private to the copy; the
//!   store under the copy is wrapped by [`SimulationStore`], which discards
//!   every write. Nothing reaches the node's state, its store or a block.
//! - Block execution never reads this module.
//! - [`StateOverrides::validate`] bounds the work one request may ask for
//!   ([`MAX_OVERRIDE_ACCOUNTS`], [`MAX_OVERRIDE_SLOTS`],
//!   [`MAX_OVERRIDE_CODE_BYTES`], [`MAX_OVERRIDE_TOTAL_CODE_BYTES`]).
//!
//! Semantics follow geth (`internal/ethapi/override`): per account `balance`,
//! `nonce`, `code`, and either `state` (the account's whole storage is
//! replaced: every slot not listed reads zero) or `stateDiff` (only the listed
//! slots change); giving both is an error.

use crate::executor::StateStoreTrait;
use crate::types::{AccountState, Address};
use citrate_consensus::types::Hash;
use primitive_types::U256;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

/// The most accounts one request may override. A v0.7 bundler overrides one
/// (the EntryPoint) or two; geth has no limit, but every override copies an
/// account into the simulation, so the RPC bounds it.
pub const MAX_OVERRIDE_ACCOUNTS: usize = 64;

/// The most storage slots one request may set, over all accounts (`state` and
/// `stateDiff` together).
pub const MAX_OVERRIDE_SLOTS: usize = 4096;

/// The largest code one account override may install: four times the EIP-170
/// deployed-code limit, so simulation-only contracts larger than a deployable
/// one (the bundler's `EntryPointSimulations` is one such kind) still fit.
pub const MAX_OVERRIDE_CODE_BYTES: usize = 4 * 24_576;

/// The most code bytes one request may install, over all accounts.
pub const MAX_OVERRIDE_TOTAL_CODE_BYTES: usize = 512 * 1024;

/// How an override changes an account's storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageOverride {
    /// geth `state`: the account's storage becomes exactly these slots; every
    /// other slot reads zero.
    Replace(BTreeMap<[u8; 32], [u8; 32]>),
    /// geth `stateDiff`: these slots are set, every other slot is unchanged.
    Diff(BTreeMap<[u8; 32], [u8; 32]>),
}

impl StorageOverride {
    fn slots(&self) -> &BTreeMap<[u8; 32], [u8; 32]> {
        match self {
            StorageOverride::Replace(s) | StorageOverride::Diff(s) => s,
        }
    }
}

/// One account's override. `None` fields leave the account's value unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountOverride {
    pub balance: Option<U256>,
    pub nonce: Option<u64>,
    pub code: Option<Vec<u8>>,
    pub storage: Option<StorageOverride>,
}

/// The overrides of one request, by the 20 address bytes (ordered, so
/// applying them is deterministic).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateOverrides {
    pub accounts: BTreeMap<[u8; 20], AccountOverride>,
}

/// Why a request's overrides were refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverrideError {
    TooManyAccounts(usize),
    TooManySlots(usize),
    CodeTooLarge { address: Address, len: usize },
    TotalCodeTooLarge(usize),
}

impl std::fmt::Display for OverrideError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OverrideError::TooManyAccounts(n) => write!(
                f,
                "state override names {n} accounts; at most {MAX_OVERRIDE_ACCOUNTS} are allowed"
            ),
            OverrideError::TooManySlots(n) => write!(
                f,
                "state override sets {n} storage slots; at most {MAX_OVERRIDE_SLOTS} are allowed"
            ),
            OverrideError::CodeTooLarge { address, len } => write!(
                f,
                "state override code for 0x{} is {len} bytes; at most {MAX_OVERRIDE_CODE_BYTES} are allowed",
                hex::encode(address.0)
            ),
            OverrideError::TotalCodeTooLarge(n) => write!(
                f,
                "state override code totals {n} bytes; at most {MAX_OVERRIDE_TOTAL_CODE_BYTES} are allowed"
            ),
        }
    }
}

impl std::error::Error for OverrideError {}

impl StateOverrides {
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }

    /// Refuse a request that exceeds the bounds (see the module doc).
    pub fn validate(&self) -> Result<(), OverrideError> {
        if self.accounts.len() > MAX_OVERRIDE_ACCOUNTS {
            return Err(OverrideError::TooManyAccounts(self.accounts.len()));
        }
        let mut slots: usize = 0;
        let mut code: usize = 0;
        for (address, o) in &self.accounts {
            if let Some(s) = &o.storage {
                slots = slots.saturating_add(s.slots().len());
            }
            if let Some(c) = &o.code {
                if c.len() > MAX_OVERRIDE_CODE_BYTES {
                    return Err(OverrideError::CodeTooLarge {
                        address: Address(*address),
                        len: c.len(),
                    });
                }
                code = code.saturating_add(c.len());
            }
        }
        if slots > MAX_OVERRIDE_SLOTS {
            return Err(OverrideError::TooManySlots(slots));
        }
        if code > MAX_OVERRIDE_TOTAL_CODE_BYTES {
            return Err(OverrideError::TotalCodeTooLarge(code));
        }
        Ok(())
    }

    /// Whether `address`'s balance is overridden (the simulation then keeps
    /// the caller's balance for the sender instead of funding it).
    pub fn overrides_balance(&self, address: &Address) -> bool {
        self.accounts
            .get(&address.0)
            .is_some_and(|o| o.balance.is_some())
    }

    /// The addresses whose whole storage is replaced (`state`).
    pub fn replaced_storage(&self) -> HashSet<Address> {
        self.accounts
            .iter()
            .filter(|(_, o)| matches!(o.storage, Some(StorageOverride::Replace(_))))
            .map(|(a, _)| Address(*a))
            .collect()
    }
}

/// The store under a simulation copy: reads go to the node's store, except
/// the slots of an account whose storage a `state` override replaced (those
/// read as absent, i.e. zero); every write is discarded.
pub struct SimulationStore {
    inner: Option<Arc<dyn StateStoreTrait>>,
    replaced: HashSet<Address>,
}

impl SimulationStore {
    pub fn new(inner: Option<Arc<dyn StateStoreTrait>>, replaced: HashSet<Address>) -> Self {
        Self { inner, replaced }
    }
}

impl StateStoreTrait for SimulationStore {
    fn put_account(&self, _address: &Address, _account: &AccountState) -> anyhow::Result<()> {
        Ok(())
    }
    fn get_account(&self, address: &Address) -> anyhow::Result<Option<AccountState>> {
        match &self.inner {
            Some(s) => s.get_account(address),
            None => Ok(None),
        }
    }
    fn put_code(&self, _code_hash: &Hash, _code: &[u8]) -> anyhow::Result<()> {
        Ok(())
    }
    fn get_code(&self, code_hash: &Hash) -> anyhow::Result<Option<Vec<u8>>> {
        match &self.inner {
            Some(s) => s.get_code(code_hash),
            None => Ok(None),
        }
    }
    fn put_storage(&self, _address: &Address, _key: &[u8], _value: &[u8]) -> anyhow::Result<()> {
        Ok(())
    }
    fn get_storage(&self, address: &Address, key: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
        if self.replaced.contains(address) {
            return Ok(None);
        }
        match &self.inner {
            Some(s) => s.get_storage(address, key),
            None => Ok(None),
        }
    }
    fn delete_storage(&self, _address: &Address, _key: &[u8]) -> anyhow::Result<()> {
        Ok(())
    }
    fn delete_account(&self, _address: &Address) -> anyhow::Result<()> {
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    fn write_reorg_batch_sync(
        &self,
        _accounts: &[(Address, AccountState)],
        _storage: &[crate::executor::StateStorageChange],
        _account_dels: &[Address],
        _code: &[(Hash, Vec<u8>)],
        _applied_tip: Option<(Hash, u64)>,
        _index: &crate::executor::ReceiptIndexBatch,
        _undo: &[crate::executor::BlockUndo],
    ) -> anyhow::Result<()> {
        Ok(())
    }
    fn get_trie_node(&self, hash: &[u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
        match &self.inner {
            Some(s) => s.get_trie_node(hash),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(b: u8) -> Address {
        Address([b; 20])
    }

    #[test]
    fn bounds_are_enforced() {
        let mut o = StateOverrides::default();
        for i in 0..=MAX_OVERRIDE_ACCOUNTS {
            let mut a = [0u8; 20];
            a[0] = (i % 256) as u8;
            a[1] = (i / 256) as u8;
            o.accounts.insert(a, AccountOverride::default());
        }
        assert_eq!(
            o.validate(),
            Err(OverrideError::TooManyAccounts(MAX_OVERRIDE_ACCOUNTS + 1))
        );

        let mut o = StateOverrides::default();
        o.accounts.insert(
            [1u8; 20],
            AccountOverride {
                code: Some(vec![0u8; MAX_OVERRIDE_CODE_BYTES + 1]),
                ..Default::default()
            },
        );
        assert!(matches!(
            o.validate(),
            Err(OverrideError::CodeTooLarge { .. })
        ));

        let mut o = StateOverrides::default();
        for i in 0..6u8 {
            o.accounts.insert(
                [i; 20],
                AccountOverride {
                    code: Some(vec![0u8; MAX_OVERRIDE_CODE_BYTES]),
                    ..Default::default()
                },
            );
        }
        assert!(matches!(
            o.validate(),
            Err(OverrideError::TotalCodeTooLarge(_))
        ));

        let mut slots = BTreeMap::new();
        for i in 0..=MAX_OVERRIDE_SLOTS {
            let mut k = [0u8; 32];
            k[30] = (i / 256) as u8;
            k[31] = (i % 256) as u8;
            slots.insert(k, [1u8; 32]);
        }
        let mut o = StateOverrides::default();
        o.accounts.insert(
            [2u8; 20],
            AccountOverride {
                storage: Some(StorageOverride::Diff(slots)),
                ..Default::default()
            },
        );
        assert_eq!(
            o.validate(),
            Err(OverrideError::TooManySlots(MAX_OVERRIDE_SLOTS + 1))
        );
    }

    #[test]
    fn simulation_store_hides_replaced_storage_and_discards_writes() {
        let store = SimulationStore::new(None, [addr(7)].into_iter().collect());
        assert!(store.put_storage(&addr(7), &[0u8; 32], &[1u8; 32]).is_ok());
        assert_eq!(store.get_storage(&addr(7), &[0u8; 32]).ok().flatten(), None);
        assert_eq!(store.get_account(&addr(7)).ok().flatten(), None);
    }
}
