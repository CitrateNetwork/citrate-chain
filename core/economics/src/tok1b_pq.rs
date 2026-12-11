//! TOK1B GenesisCheck PQ-HOLDERS and the per-genesis tables (B22; owner policy addendum
//! 2026-12-08T00:43:58Z, owner round 3 item 3, owner D1, lead decisions 2026-12-08T14:12:13Z).
//!
//! PQ-HOLDERS: every account that holds SALT in the TOK1B block 0 is a post-quantum smart
//! account, except the keyless emission system account ([`crate::tok1b::EMISSION_POOL_ADDRESS`],
//! no code, no key, debited only by the node's emission rule) and the allow-listed protocol
//! contracts that hold their own buckets ([`crate::tok1b_block0::PROTOCOL_HOLDERS`], owner
//! decision 2026-12-08T15:30Z). For each such PQAccount the builder requires, failing closed:
//!
//! * the allocation's `pq_accounts` section commits the account's config and CREATE2 user salt,
//!   under the label of the bucket it holds;
//! * the block-0 book names `PQAccount` (the implementation) and `PQAccountFactory`, and their
//!   runtime code is the pinned code ([`PQ_ACCOUNT_IMPLEMENTATION_RUNTIME`],
//!   [`PQ_ACCOUNT_FACTORY_RUNTIME`]): the pinned length, keccak256 over that length, and only
//!   zero bytes after it (a chain that pads code appends zeros);
//! * wallet-core's `check_genesis_holder` holds: the holder is exactly the factory's CREATE2
//!   address for its committed config and salt, the config has the genesis shape (HYBRID, 3-of-5
//!   signers, or 1-of-1 for `role:InitialAttestor` alone; 3 hybrid guardians with threshold
//!   >= 2, 14-day timelock), and the first
//!   [`CLONE_RUNTIME_LEN`] bytes of its code are the ERC-1167 clone of the pinned implementation;
//! * the account's storage is exactly what `PQAccount.initialize` writes for that config
//!   ([`expected_storage`]): nothing else, so an allocation file cannot carry an account whose
//!   stored signers differ from the committed ones.
//!
//! Tables: [`genesis_tables`] derives, from the checked allocation and the block-0 hash, every
//! per-genesis row the node needs for this genesis (TOK1B hardening, the genesis-hash recorder,
//! the membership mint tx-size exemption, the bootstrap-EOA system table), and
//! [`check_compiled_tables`] refuses a node build whose compiled tables disagree with them.
// PANIC-S1: genesis path (T1), same rules as genesis.rs.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::string_slice
    )
)]

use crate::genesis::{GenesisAccount, GenesisError};
use citrate_wallet_core::pq_account::{
    check_genesis_holder_for_label, clone_runtime_code, expected_genesis_storage, AccountConfig,
    GenesisHolder, Mode,
};

fn wallet_expected_storage(cfg: &AccountConfig) -> BTreeMap<[u8; 32], [u8; 32]> {
    expected_genesis_storage(cfg).into_iter().collect()
}
use primitive_types::U256;
use serde::Deserialize;
use sha3::{Digest, Keccak256};
use std::collections::{BTreeMap, HashSet};

/// Book name of the `PQAccount` implementation every holder clone delegates to.
pub const BOOK_IMPLEMENTATION: &str = "PQAccount";
/// Book name of the `PQAccountFactory` (CREATE2 deployer of every holder).
pub const BOOK_FACTORY: &str = "PQAccountFactory";
/// Book name of the ERC-4337 v0.7 EntryPoint (the bootstrap-EOA rule's second target).
pub const BOOK_ENTRY_POINT: &str = "EntryPoint";
/// Book name of ValidatorRegistryV2 (records the genesis hash in blocks 1..=256).
pub const BOOK_VALIDATOR_REGISTRY: &str = "ValidatorRegistryV2";
/// Book name of the membership mint contract (the 1 MiB tx-size exemption, SD-3).
pub const BOOK_MEMBERSHIP_MINT: &str = "MemberSBTv2";

/// `_initialized` of `PQAccount` (Config V2 layout): slot 5, byte 13.
pub const IMPLEMENTATION_INITIALIZED_SLOT: u64 = 5;
pub const IMPLEMENTATION_INITIALIZED_BYTE: usize = 13;

/// Length of the Solady ERC-1167 clone runtime the factory deploys at every account.
pub const CLONE_RUNTIME_LEN: usize = 44;

/// A pinned runtime: `len` bytes whose keccak256 is `keccak`, followed only by zero bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodePin {
    pub len: usize,
    pub keccak: [u8; 32],
}

/// The pins PQ-HOLDERS checks against. [`PINS`] is the compiled set; tests may pass another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqPins {
    pub implementation: CodePin,
    pub factory: CodePin,
}

/// `PQAccount` runtime code as deployed in the TOK1B block 0 (immutable `entryPoint` = the
/// v0.7 EntryPoint), from the ceremony compile (`DeployTok1bGenesis`, foundry.toml default
/// profile). Recorded by the GENESIS-BUILDER dry run; `tests/fixtures/tok1b/pq_account_runtime.hex`
/// is the same bytes and the unit tests hash it.
pub const PQ_ACCOUNT_IMPLEMENTATION_RUNTIME: CodePin =
    crate::tok1b_cut::PQ_ACCOUNT_IMPLEMENTATION_RUNTIME;

/// `PQAccountFactory` runtime code as deployed in the TOK1B block 0 (immutable
/// `implementation` = the block-0 `PQAccount`). Same provenance as the implementation pin.
pub const PQ_ACCOUNT_FACTORY_RUNTIME: CodePin = crate::tok1b_cut::PQ_ACCOUNT_FACTORY_RUNTIME;

/// The compiled pins.
pub const PINS: PqPins = PqPins {
    implementation: PQ_ACCOUNT_IMPLEMENTATION_RUNTIME,
    factory: PQ_ACCOUNT_FACTORY_RUNTIME,
};

/// One `pq_accounts` entry of the allocation: the committed config and the CREATE2 user salt.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BookPqAccount {
    /// The bucket the account holds (a neutral bucket identifier).
    pub label: String,
    pub user_salt: String,
    pub config: BookConfig,
}

/// `PQAccount.Config` V2 as the allocation writes it (hex strings, lowercase, 0x-prefixed;
/// chain#618 @9cbfd79e, wallet-core #620 @fef04165): a hybrid pair per signer
/// (`signer_cosigners[i]` is signer i's own secp256k1 address, lead decision 2026-12-08T14:12Z)
/// and per guardian (owner D1).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BookConfig {
    pub signers: Vec<String>,
    pub signer_cosigners: Vec<String>,
    pub threshold: u8,
    /// `"hybrid"` or `"pq_only"`.
    pub mode: String,
    pub guardians: Vec<String>,
    pub guardian_cosigners: Vec<String>,
    pub guardian_threshold: u8,
    pub recovery_delay: u32,
}

fn invalid(msg: impl Into<String>) -> GenesisError {
    GenesisError::Invalid(format!("tok1b PQ-HOLDERS: {}", msg.into()))
}

fn hex_fixed<const N: usize>(s: &str, what: &str) -> Result<[u8; N], GenesisError> {
    let h = s
        .strip_prefix("0x")
        .ok_or_else(|| invalid(format!("{what}: no 0x prefix")))?;
    if h.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(invalid(format!("{what}: not lowercase")));
    }
    let b = hex::decode(h).map_err(|e| invalid(format!("{what}: {e}")))?;
    <[u8; N]>::try_from(b.as_slice()).map_err(|_| invalid(format!("{what}: not {N} bytes")))
}

impl BookConfig {
    /// The wallet-core config, exactly as written (no sorting: the contract stores the lists
    /// in the order given and refuses unsorted ones, so the book must already be canonical).
    pub fn to_account_config(&self) -> Result<AccountConfig, GenesisError> {
        let mode = match self.mode.as_str() {
            "hybrid" => Mode::Hybrid,
            "pq_only" => Mode::PqOnly,
            m => {
                return Err(invalid(format!(
                    "config mode {m:?} is neither hybrid nor pq_only"
                )))
            }
        };
        let words = |v: &[String], what: &str| -> Result<Vec<[u8; 32]>, GenesisError> {
            v.iter().map(|s| hex_fixed::<32>(s, what)).collect()
        };
        let addrs = |v: &[String], what: &str| -> Result<Vec<[u8; 20]>, GenesisError> {
            v.iter().map(|s| hex_fixed::<20>(s, what)).collect()
        };
        Ok(AccountConfig {
            signers: words(&self.signers, "signer key hash")?,
            signer_cosigners: addrs(&self.signer_cosigners, "signer co-signer")?,
            threshold: self.threshold,
            mode,
            guardians: words(&self.guardians, "guardian key hash")?,
            guardian_cosigners: addrs(&self.guardian_cosigners, "guardian co-signer")?,
            guardian_threshold: self.guardian_threshold,
            recovery_delay: self.recovery_delay,
        })
    }
}

fn keccak(b: &[u8]) -> [u8; 32] {
    Keccak256::digest(b).into()
}

/// The first `pin.len` bytes of `code` when they hash to `pin.keccak` and every later byte is
/// zero (the chain may store code padded with zeros); otherwise a refusal naming `what`.
pub fn pinned_prefix<'a>(
    code: &'a [u8],
    pin: &CodePin,
    what: &str,
) -> Result<&'a [u8], GenesisError> {
    let (head, tail) = code.split_at_checked(pin.len).ok_or_else(|| {
        invalid(format!(
            "{what}: code shorter than the pinned {} bytes",
            pin.len
        ))
    })?;
    if tail.iter().any(|b| *b != 0) {
        return Err(invalid(format!(
            "{what}: code longer than the pinned {} bytes (non-zero bytes after it)",
            pin.len
        )));
    }
    if keccak(head) != pin.keccak {
        return Err(invalid(format!(
            "{what}: runtime code does not match the pin"
        )));
    }
    Ok(head)
}

fn be(u: U256) -> [u8; 32] {
    let mut b = [0u8; 32];
    u.to_big_endian(&mut b);
    b
}

fn slot(n: u64) -> [u8; 32] {
    be(U256::from(n))
}

/// keccak256(slot) + i, the storage slot of element `i` of a dynamic array at `slot`.
fn array_slot(base: &[u8; 32], i: usize) -> Result<[u8; 32], GenesisError> {
    let start = U256::from_big_endian(&keccak(base));
    let at = start
        .checked_add(U256::from(i))
        .ok_or_else(|| invalid("array slot overflow"))?;
    Ok(be(at))
}

fn put(out: &mut BTreeMap<[u8; 32], [u8; 32]>, k: [u8; 32], v: [u8; 32]) {
    if v != [0u8; 32] {
        out.insert(k, v);
    }
}

fn address_word(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    for (d, s) in w.iter_mut().skip(12).zip(a.iter()) {
        *d = *s;
    }
    w
}

/// The non-zero storage words `PQAccount.initialize(cfg)` leaves in a fresh clone (Config V2
/// storage layout of chain#618 @9cbfd79e, `forge inspect PQAccount storageLayout`, recorded
/// in [`PQ_ACCOUNT_STORAGE_LAYOUT`]):
///
/// | slot | contents |
/// |---|---|
/// | 0 | `_signers` length; elements at keccak256(0) + i |
/// | 1 | `threshold` (byte 0), `mode` (byte 1) |
/// | 2 | `_signerCosigners` length; elements at keccak256(2) + i |
/// | 3 | `_guardians` length; elements at keccak256(3) + i |
/// | 4 | `_guardianCosigners` length; elements at keccak256(4) + i |
/// | 5 | `guardianThreshold` (byte 0), `recoveryDelay` (bytes 1..5), `configNonce` (bytes 5..13) = 1, `_initialized` (byte 13) = 1 |
/// | 6, 7 | `pendingRecoveryHash`, `recoveryExecuteAfter`: zero |
///
/// Byte n is counted from the low-order end of the word, as Solidity packs.
pub fn expected_storage(cfg: &AccountConfig) -> Result<BTreeMap<[u8; 32], [u8; 32]>, GenesisError> {
    let mut out = BTreeMap::new();
    let lists: [(u64, Vec<[u8; 32]>); 4] = [
        (0, cfg.signers.clone()),
        (2, cfg.signer_cosigners.iter().map(address_word).collect()),
        (3, cfg.guardians.clone()),
        (4, cfg.guardian_cosigners.iter().map(address_word).collect()),
    ];
    for (base, items) in &lists {
        let b = slot(*base);
        put(
            &mut out,
            b,
            slot(u64::try_from(items.len()).map_err(|_| invalid("list length"))?),
        );
        for (i, item) in items.iter().enumerate() {
            put(&mut out, array_slot(&b, i)?, *item);
        }
    }
    // Slot 1: threshold (byte 0) | mode (byte 1).
    let mut w1 = [0u8; 32];
    w1[31] = cfg.threshold;
    w1[30] = cfg.mode as u8;
    put(&mut out, slot(1), w1);
    // Slot 5: guardianThreshold (byte 0) | recoveryDelay (bytes 1..5) | configNonce = 1
    // (bytes 5..13) | _initialized = true (byte 13); byte n is word index 31 - n.
    let mut w5 = [0u8; 32];
    w5[31] = cfg.guardian_threshold;
    w5[27..31].copy_from_slice(&cfg.recovery_delay.to_be_bytes());
    w5[19..27].copy_from_slice(&1u64.to_be_bytes());
    w5[18] = 1;
    put(&mut out, slot(5), w5);
    Ok(out)
}

/// `forge inspect PQAccount storageLayout` at chain#618 @9cbfd79e and again @235bcd71 (forge 1.9.0, solc 0.8.36),
/// as (label, slot, byte offset): the positions [`expected_storage`] writes. A layout change
/// in #618 must change this table and the function together (the dry run re-reads it).
pub const PQ_ACCOUNT_STORAGE_LAYOUT: [(&str, u64, usize); 12] = [
    ("_signers", 0, 0),
    ("threshold", 1, 0),
    ("mode", 1, 1),
    ("_signerCosigners", 2, 0),
    ("_guardians", 3, 0),
    ("_guardianCosigners", 4, 0),
    ("guardianThreshold", 5, 0),
    ("recoveryDelay", 5, 1),
    ("configNonce", 5, 5),
    ("_initialized", 5, 13),
    ("pendingRecoveryHash", 6, 0),
    ("recoveryExecuteAfter", 7, 0),
];

/// The block-0 accounts the PQ-HOLDERS check reads, by address.
fn code_of<'a>(accounts: &'a [GenesisAccount], at: &[u8; 20]) -> Option<&'a GenesisAccount> {
    accounts.iter().find(|a| &a.address.0 == at)
}

/// GenesisCheck PQ-HOLDERS over the parsed allocation (see the module docs). `holders` maps
/// each PQAccount-held bucket holder to its bucket; `exempt` lists the funded addresses that
/// are not PQAccounts and are checked elsewhere: the keyless emission account and the
/// allow-listed protocol contracts ([`crate::tok1b_block0::PROTOCOL_HOLDERS`], owner decision
/// 2026-12-08T15:30Z).
pub fn check_pq_holders(
    book: &BTreeMap<String, String>,
    pq_accounts: &BTreeMap<String, BookPqAccount>,
    holders: &BTreeMap<[u8; 20], String>,
    accounts: &[GenesisAccount],
    exempt: &[[u8; 20]],
    beneficiary_labels: &[&str],
    pins: &PqPins,
) -> Result<(), GenesisError> {
    let named = |name: &str| -> Result<[u8; 20], GenesisError> {
        let a = book
            .get(name)
            .ok_or_else(|| invalid(format!("the block-0 book has no {name}")))?;
        hex_fixed::<20>(a, name)
    };
    let implementation = named(BOOK_IMPLEMENTATION)?;
    let factory = named(BOOK_FACTORY)?;
    let impl_code = code_of(accounts, &implementation)
        .and_then(|a| a.code.as_deref())
        .ok_or_else(|| invalid("the PQAccount implementation has no code"))?;
    let impl_code = pinned_prefix(impl_code, &pins.implementation, BOOK_IMPLEMENTATION)?;
    // The implementation is locked: its constructor sets `_initialized` (slot 5, byte 13), so
    // nobody can initialize the implementation itself. An implementation written into block 0
    // as state rather than deployed by the ceremony would lack it (PQ-ACCOUNTS sharp-edges,
    // 2026-12-08T17:23Z). Its storage is exactly that word.
    let impl_storage = code_of(accounts, &implementation)
        .map(|a| a.storage.as_slice())
        .unwrap_or(&[]);
    let mut locked = [0u8; 32];
    locked[31 - IMPLEMENTATION_INITIALIZED_BYTE] = 1;
    if impl_storage != [(slot(IMPLEMENTATION_INITIALIZED_SLOT), locked)] {
        return Err(invalid(
            "the PQAccount implementation is not locked in block 0 (storage must be exactly \
             _initialized = true at slot 5 byte 13)",
        ));
    }
    let factory_code = code_of(accounts, &factory)
        .and_then(|a| a.code.as_deref())
        .ok_or_else(|| invalid("the PQAccountFactory has no code"))?;
    pinned_prefix(factory_code, &pins.factory, BOOK_FACTORY)?;

    // wallet-core owns the holder rules (chain#620 @f7906c89): CREATE2 address, genesis shape
    // incl. distinct co-signers (rules 16/17), the 44-byte clone with only zero bytes after it,
    // and storage == expected_genesis_storage(config) exactly.
    let check_holder = |acct: &GenesisAccount, entry: &BookPqAccount| -> Result<(), GenesisError> {
        let hex_at = format!("0x{}", hex::encode(acct.address.0));
        let config = entry.config.to_account_config()?;
        let user_salt = hex_fixed::<32>(&entry.user_salt, "user salt")?;
        let holder = GenesisHolder {
            address: acct.address.0,
            code: acct.code.as_deref().unwrap_or(&[]),
            storage: &acct.storage,
            config: &config,
            user_salt,
        };
        // The shape depends on the label: role:InitialAttestor alone is 1-of-1 (lead decision
        // 2026-12-09, soak); every other holder is 3-of-5.
        check_genesis_holder_for_label(
            &factory,
            &implementation,
            impl_code,
            &pins.implementation.keccak,
            &holder,
            &entry.label,
        )
        .map_err(|e| invalid(format!("{hex_at} ({}): {e}", entry.label)))?;
        // Defense in depth: the builder's own layout table agrees with wallet-core's writer.
        if expected_storage(&config)? != wallet_expected_storage(&config) {
            return Err(invalid(
                "the PQAccount storage layout drifted from wallet-core",
            ));
        }
        Ok(())
    };

    // Every funded account other than the emission account is a committed holder.
    let mut seen: HashSet<[u8; 20]> = HashSet::new();
    for acct in accounts.iter().filter(|a| !a.balance.is_zero()) {
        let at = acct.address.0;
        if exempt.contains(&at) {
            continue;
        }
        let hex_at = format!("0x{}", hex::encode(at));
        let entry = pq_accounts.get(&hex_at).ok_or_else(|| {
            invalid(format!(
                "{hex_at} holds SALT but is not a committed PQAccount (every genesis allocation \
                 sits in a hybrid PQAccount from the factory)"
            ))
        })?;
        let bucket = holders
            .get(&at)
            .ok_or_else(|| invalid(format!("{hex_at} holds SALT but holds no bucket")))?;
        if &entry.label != bucket {
            return Err(invalid(format!(
                "{hex_at}: committed for {:?} but holds bucket {bucket}",
                entry.label
            )));
        }
        check_holder(acct, entry)?;
        seen.insert(at);
    }
    // Every other committed account is a protocol contract's beneficiary or a privileged role
    // (a block-0 PQAccount that holds no SALT: the TEAM_VESTING wallet's beneficiary, the
    // guardian, emergency, orchestrator and initial attestor), checked by the same holder rules;
    // no other unfunded or stray entry.
    for (a, e) in pq_accounts {
        let at = hex_fixed::<20>(a, "pq_accounts address")?;
        if seen.contains(&at) {
            continue;
        }
        if !beneficiary_labels.contains(&e.label.as_str()) {
            return Err(invalid(format!(
                "pq_accounts {a} ({}) holds no SALT in block 0",
                e.label
            )));
        }
        let acct = code_of(accounts, &at)
            .ok_or_else(|| invalid(format!("{a} ({}): not in the alloc", e.label)))?;
        if !acct.balance.is_zero() {
            return Err(invalid(format!(
                "{a} ({}): a beneficiary holds SALT",
                e.label
            )));
        }
        if !seen.insert(at) {
            return Err(invalid(format!("{a}: committed twice")));
        }
        check_holder(acct, e)?;
    }
    if beneficiary_labels
        .iter()
        .any(|l| pq_accounts.values().filter(|e| e.label == *l).count() != 1)
    {
        return Err(invalid(
            "every protocol beneficiary and role label must be committed exactly once",
        ));
    }
    // The clone check above already fixes the code; make sure the expected clone is the one
    // wallet-core derives (a drift between the two would refuse every holder).
    if clone_runtime_code(&implementation).len() != CLONE_RUNTIME_LEN {
        return Err(invalid("wallet-core clone runtime length drifted"));
    }
    Ok(())
}

/// ValidatorRegistryV2 storage positions the block-0 check reads (chain#629 @6f877348,
/// `forge inspect ValidatorRegistryV2 storageLayout`; REGISTRY-V2 keeps a layout tripwire on
/// them): `isSealed` (slot 3, byte offset 20), `genesisHash` (slot 11), `genesisHashSetAt`
/// (slot 12).
pub const VR2_SEALED_SLOT: u64 = 3;
pub const VR2_SEALED_OFFSET: usize = 20;
pub const VR2_GENESIS_HASH_SLOT: u64 = 11;
pub const VR2_GENESIS_HASH_SET_AT_SLOT: u64 = 12;

/// GenesisCheck (REVIEWER-4, 2026-12-08): ValidatorRegistryV2 is in block 0, SEALED, and has
/// no genesis hash yet. `recordGenesisHash` refuses before the seal, so an unsealed registry
/// would never record the hash in blocks 1..=256 (chain#630) and every exit would wait for
/// governance recovery (chain#629); a hash already written in block 0 cannot be block 0's own.
pub fn check_registry_sealed(
    book: &BTreeMap<String, String>,
    accounts: &[GenesisAccount],
) -> Result<(), GenesisError> {
    let at = hex_fixed::<20>(
        book.get(BOOK_VALIDATOR_REGISTRY)
            .ok_or_else(|| invalid("the block-0 book has no ValidatorRegistryV2"))?,
        BOOK_VALIDATOR_REGISTRY,
    )?;
    let acct = code_of(accounts, &at)
        .filter(|a| a.code.as_ref().is_some_and(|c| !c.is_empty()))
        .ok_or_else(|| invalid("ValidatorRegistryV2 has no code in block 0"))?;
    let word = |n: u64| {
        let k = slot(n);
        acct.storage
            .iter()
            .find(|(s, _)| *s == k)
            .map(|(_, v)| *v)
            .unwrap_or([0u8; 32])
    };
    let sealed = word(VR2_SEALED_SLOT)
        .get(31usize.saturating_sub(VR2_SEALED_OFFSET))
        .copied();
    if sealed != Some(1) {
        return Err(invalid(
            "ValidatorRegistryV2 is not sealed in block 0 (recordGenesisHash would revert \
             NotSealed in blocks 1..=256)",
        ));
    }
    if word(VR2_GENESIS_HASH_SLOT) != [0u8; 32] || word(VR2_GENESIS_HASH_SET_AT_SLOT) != [0u8; 32] {
        return Err(invalid(
            "ValidatorRegistryV2 already holds a genesis hash in block 0",
        ));
    }
    Ok(())
}

/// Every per-genesis row the node needs for one TOK1B block 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tok1bGenesisTables {
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    /// `TOK1B_GENESIS_HASH_RECORDERS` row: ValidatorRegistryV2's block-0 address.
    pub genesis_hash_recorder: [u8; 20],
    /// `TOK1B_MEMBERSHIP_MINT`: the membership mint contract (1 MiB tx-size exemption).
    pub membership_mint: [u8; 20],
    /// Bootstrap-EOA system table: the PQAccountFactory and the EntryPoint.
    pub factory: [u8; 20],
    pub entry_point: [u8; 20],
    /// Codeless addresses allowed to hold SALT: the keyless emission account only.
    pub exempt_holders: Vec<[u8; 20]>,
    /// The producer coinbase PQAccounts by producer index (owner round 7 item 8a).
    pub producer_coinbases: Vec<[u8; 20]>,
}

/// The tables for the block 0 described by `book` (the checked allocation's `contracts` map),
/// with block-0 hash `genesis_hash`.
pub fn genesis_tables(
    chain_id: u64,
    genesis_hash: [u8; 32],
    book: &BTreeMap<String, String>,
    emission_account: [u8; 20],
) -> Result<Tok1bGenesisTables, GenesisError> {
    let named = |name: &str| -> Result<[u8; 20], GenesisError> {
        hex_fixed::<20>(
            book.get(name)
                .ok_or_else(|| invalid(format!("the block-0 book has no {name}")))?,
            name,
        )
    };
    Ok(Tok1bGenesisTables {
        chain_id,
        genesis_hash,
        genesis_hash_recorder: named(BOOK_VALIDATOR_REGISTRY)?,
        membership_mint: named(BOOK_MEMBERSHIP_MINT)?,
        factory: named(BOOK_FACTORY)?,
        entry_point: named(BOOK_ENTRY_POINT)?,
        exempt_holders: vec![emission_account],
        producer_coinbases: Vec::new(),
    })
}

impl Tok1bGenesisTables {
    /// The `tok1b-genesis-tables/1` record (JSON): the exact rows the genesis cut pastes into
    /// the compiled tables, and what [`check_compiled_tables`] compares against.
    pub fn to_json(&self) -> serde_json::Value {
        let h = |b: &[u8]| format!("0x{}", hex::encode(b));
        serde_json::json!({
            "format": "tok1b-genesis-tables/1",
            "chain_id": self.chain_id,
            "genesis_hash": h(&self.genesis_hash),
            "TOK1B_HARDENED_GENESES": [[self.chain_id, h(&self.genesis_hash)]],
            "TOK1B_GENESIS_HASH_RECORDERS": [[self.chain_id, h(&self.genesis_hash), h(&self.genesis_hash_recorder)]],
            "TOK1B_MEMBERSHIP_MINT": h(&self.membership_mint),
            "TOK1B_ENTRY_POINT": h(&self.entry_point),
            // D1: the TOK1B_EMISSION_PROFILES row's book-derived fields (the cut adds the clock
            // window, beta start and T0 from the emission config).
            "TOK1B_EMISSION_PROFILE_D1": {
                "validator_registry_v2": h(&self.genesis_hash_recorder),
                "emission_pool_holder": self.exempt_holders.first().map(|a| h(a)),
            },
            "PRODUCER_COINBASES": self
                .producer_coinbases
                .iter()
                .enumerate()
                .map(|(i, a)| serde_json::json!([i, h(a)]))
                .collect::<Vec<_>>(),
            "TOK1B_SYSTEM_TABLES": [{
                "chain_id": self.chain_id,
                "genesis_hash": h(&self.genesis_hash),
                "factory": h(&self.factory),
                "entry_point": h(&self.entry_point),
                "exempt_holders": self.exempt_holders.iter().map(|a| h(a)).collect::<Vec<_>>(),
            }],
        })
    }
}

/// The compiled per-genesis tables of a node build, as the caller reads them from the crates
/// that own them (citrate-consensus `tok1b_hardening`, `tx_size`, `tok1b_eoa`).
/// One bootstrap-EOA system-table row: (chain id, genesis hash, factory, entry point, exempt
/// holders).
pub type SystemRow<'a> = (u64, [u8; 32], [u8; 20], [u8; 20], &'a [[u8; 20]]);

pub struct CompiledTables<'a> {
    pub hardened: &'a [(u64, [u8; 32])],
    pub recorders: &'a [(u64, [u8; 32], [u8; 20])],
    pub membership_mint: Option<[u8; 20]>,
    /// (chain id, genesis hash, factory, entry point, exempt holders).
    pub system: &'a [SystemRow<'a>],
    /// chain#627 `tx_size::TOK1B_ENTRY_POINT`: the EntryPoint whose wrapped mints get the large
    /// tx-size cap (REVIEWER-C2 item 1).
    pub entry_point: Option<[u8; 20]>,
    /// chain#650 `tok1b_profile::TOK1B_EMISSION_PROFILES`: the emission profile rows, which carry
    /// the D1 payee policy's ValidatorRegistryV2 (owner decision 2026-12-10).
    pub emission_profiles: &'a [(
        u64,
        [u8; 32],
        citrate_consensus::tok1b_profile::Tok1bEmissionProfile,
    )],
}

/// Refuse a node build whose compiled tables do not carry exactly `t`'s rows for its genesis:
/// the hardening row, one recorder row naming ValidatorRegistryV2, the membership mint, and one
/// system-table row with the factory, the EntryPoint and the exempt list. A table with a row
/// for this genesis that disagrees is refused as well as a missing row.
pub fn check_compiled_tables(
    t: &Tok1bGenesisTables,
    c: &CompiledTables<'_>,
) -> Result<(), GenesisError> {
    let this = |chain: u64, hash: &[u8; 32]| chain == t.chain_id && hash == &t.genesis_hash;
    let bad = |what: &str| {
        Err(GenesisError::Invalid(format!(
            "tok1b genesis tables: {what} (genesis 0x{})",
            hex::encode(t.genesis_hash)
        )))
    };
    if c.hardened.iter().filter(|(ch, h)| this(*ch, h)).count() != 1 {
        return bad("TOK1B_HARDENED_GENESES must list this genesis exactly once");
    }
    let rec: Vec<_> = c
        .recorders
        .iter()
        .filter(|(ch, h, _)| this(*ch, h))
        .collect();
    if rec.len() != 1 || rec.first().map(|r| r.2) != Some(t.genesis_hash_recorder) {
        return bad("TOK1B_GENESIS_HASH_RECORDERS must name ValidatorRegistryV2 once");
    }
    if c.membership_mint != Some(t.membership_mint) {
        return bad("TOK1B_MEMBERSHIP_MINT must be the block-0 MemberSBTv2");
    }
    let sys: Vec<_> = c.system.iter().filter(|r| this(r.0, &r.1)).collect();
    match sys.as_slice() {
        [(_, _, f, e, x)] if *f == t.factory && *e == t.entry_point && *x == t.exempt_holders.as_slice() => {}
        _ => return bad("the bootstrap-EOA system table must carry the factory, EntryPoint and exempt list once"),
    }
    // chain#627: a wrapped mint gets the large tx-size cap only through the book's EntryPoint.
    if c.entry_point != Some(t.entry_point) {
        return bad("TOK1B_ENTRY_POINT must be the block-0 EntryPoint");
    }
    // D1 (owner 2026-12-10): the emission profile row turns on the operator-owner payee policy;
    // it must name the book's ValidatorRegistryV2 and the book's (only exempt) emission account.
    let [emission_account] = t.exempt_holders.as_slice() else {
        return bad("the exempt list must be exactly the emission account");
    };
    match citrate_consensus::tok1b_profile::check_emission_profile_rows(
        c.emission_profiles,
        t.chain_id,
        &t.genesis_hash,
        t.genesis_hash_recorder,
        *emission_account,
    ) {
        Ok(_) => Ok(()),
        Err(e) => bad(&format!("TOK1B_EMISSION_PROFILES (D1 reward policy): {e}")),
    }
}
