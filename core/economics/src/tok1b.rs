//! The TOK1B genesis profile (GEN-S1 N1-1): block 0 from ceremony state, checked
//! against `economics/salt-economics.toml`.
//!
//! Like r1006 ("genesis from ceremony state"), the contract ceremony (the chain#461/#463
//! builder, genesis_ceremony.sh) runs on a private devnet and its post-ceremony state is
//! dumped into an allocation file (`tok1b-genesis-alloc/1`). That file also names, by
//! neutral bucket identifier, the block-0 contract holding each genesis bucket (its
//! CREATE2 address from the ceremony book). [`config_from_alloc`] turns it into a
//! [`GenesisConfig`] and refuses any allocation that is not the TOK1B distribution
//! exactly (white paper v0.4 G.2; GenesisCheck.tla INV_S1, INV_S2, INV_T2):
//!
//! * every bucket of [`crate::generated::ALLOCATION`] except the emission pool has a
//!   holder, each holder is a distinct account with code (a contract, never a key), and it
//!   holds exactly its bucket's grains;
//! * no other account holds any SALT;
//! * the emission pool is protocol-held: the fixed system account
//!   [`EMISSION_POOL_ADDRESS`] (no code, no key, not chosen by the alloc) holds exactly its
//!   grains, and the node's emission debits it, never mints (TOK-EMIT E1, X4). Nothing is
//!   left to mint (`mining_pool_max` is zero), so block 0 holds exactly
//!   `MAX_SUPPLY_GRAINS`;
//! * the chain id is the generated `GENESIS_CHAIN_ID`;
//! * every account with code is a bucket holder, an entry of the allocation's `contracts`
//!   book whose name is on the block-0 keep list ([`KEEP_LIST`], lead decision 2026-11-30
//!   08:04Z), or the Arachnid factory with its pinned runtime. Anything else is refused,
//!   including the EIP-2935/4788/7002/7251 system contracts an anvil (Prague) dump carries:
//!   the Citrate EVM runs `SpecId::CANCUN` (citrate-execution revm_adapter) and no node code
//!   calls them, so they would be dead code in block 0 (TOK-CEREMONY dry run F1).
//!
//! STATE-ROOT RULE (decided by evidence, TOK-GEN-C 2026-11-30): the TOK1B block 0 is rooted
//! under the standard MPT state root (CV-14, `citrate_execution::mpt_state_root`) from height
//! 0, block 0 included, as r1007's. The node picks the root rule for every block after 0 from
//! the genesis-keyed activation table (`citrate_consensus::hardening::GENESIS_ACTIVATIONS`);
//! a new 40204 genesis runs every rule from 0 (R1007_ACTIVATIONS precedent), so the TOK1B
//! row N1-4 adds carries `mpt_state_root: Some(0)`, and block 0 must be built under the same
//! rule or the first block after it changes the root of an unchanged state. The shared
//! genesis function refuses a TOK1B config unless the MPT rule is published from 0
//! ([`is_tok1b_config`]), and `tests::state_root_rule_child` shows the root of block 0 is the
//! root the node recomputes for an empty block 1 under that rule, and is NOT under a
//! legacy block 0.
//!
//! The file is produced by the ceremony on the rehearsal devnet (N1-6) and at the ceremony
//! genesis (N2-1); until one exists the node compiles no `tok1b` profile.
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

use crate::generated::{ALLOCATION, GENESIS_CHAIN_ID, MAX_SUPPLY_GRAINS};
use crate::genesis::{GenesisAccount, GenesisConfig, GenesisError};
use citrate_execution::types::Address;
use primitive_types::U256;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};

/// The `[chain] genesis_profile` name of the TOK1B genesis.
pub const PROFILE: &str = "tok1b";

/// The allocation format [`config_from_alloc`] reads.
pub const ALLOC_FORMAT: &str = "tok1b-genesis-alloc/1";

/// The bucket the protocol holds: the node's emission schedule releases it.
pub const EMISSION_BUCKET: &str = "EMISSION_POOL";

/// The protocol account holding the emission pool at block 0:
/// `0x000000000000000000000000000000C17A7EE001` ("citrate emission"), same layout as the
/// genesis-note addresses. It has no code and no key; the emission rule debits it.
pub const EMISSION_POOL_ADDRESS: Address = Address([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xC1, 0x7A, 0x7E, 0xE0, 0x01,
]);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllocFile {
    format: String,
    profile: String,
    /// `rehearsal` (N1-6) or `final` (the ceremony genesis, N2-1).
    inputs_status: String,
    /// Neutral bucket identifier -> the block-0 contract holding it (every bucket except
    /// the emission pool, whose holder is [`EMISSION_POOL_ADDRESS`]).
    buckets: BTreeMap<String, String>,
    /// The block-0 book (X22 names): keep-list name -> address. Every code account that is
    /// not a bucket holder or the Arachnid factory must be here.
    #[serde(default)]
    contracts: BTreeMap<String, String>,
    accounts: Vec<AllocAccount>,
}

/// The block-0 keep list (LEAD DECISION 2026-11-30 08:04Z, crosswalk X22): the TOK1B set,
/// the V060GenesisSpec set, ModelRegistry and InferenceRouter. The same list as
/// contracts/script/lib/Tok1bBlock0Book.sol (chain#566), whose GenesisCheck also asserts the
/// exact equality; this builder refuses anything outside it.
pub const KEEP_LIST: [&str; 26] = [
    "AttestorRegistry",
    "CitrateMembershipVerifier",
    "ValidatorRegistryV2",
    "MemberSBTv2",
    "PrivilegedSunset",
    "SbtGovernor",
    "Treasury",
    "Burner",
    "NodeGrantPool",
    "StakingTiers",
    "GovernedParameters",
    "FeeRouter",
    "EmergencyPause",
    "SemaphoreVerifier",
    "WorkMarket",
    "FLRoundVerifier",
    "TaskVerifier",
    "DatasetRegistry",
    "ProviderRegistry",
    "GuardianCancellerV2",
    "GuardianRecoveryModuleV2",
    "UsageReceipts",
    "OrgBudgets",
    "WorkAttestations",
    "ModelRegistry",
    "InferenceRouter",
];

/// True for a TOK1B genesis config: it carries the protocol-held emission account.
pub fn is_tok1b_config(cfg: &GenesisConfig) -> bool {
    cfg.accounts
        .iter()
        .any(|a| a.address == EMISSION_POOL_ADDRESS)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllocAccount {
    address: String,
    balance: String,
    nonce: u64,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    storage: BTreeMap<String, String>,
}

fn invalid(msg: impl Into<String>) -> GenesisError {
    GenesisError::Invalid(format!("tok1b alloc: {}", msg.into()))
}

fn hex_bytes(s: &str, what: &str) -> Result<Vec<u8>, GenesisError> {
    let h = s
        .strip_prefix("0x")
        .ok_or_else(|| invalid(format!("{what}: no 0x prefix")))?;
    if h.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(invalid(format!("{what}: not lowercase")));
    }
    hex::decode(h).map_err(|e| invalid(format!("{what}: {e}")))
}

fn word(s: &str, what: &str) -> Result<[u8; 32], GenesisError> {
    let b = hex_bytes(s, what)?;
    <[u8; 32]>::try_from(b.as_slice()).map_err(|_| invalid(format!("{what}: not 32 bytes")))
}

fn address(s: &str) -> Result<Address, GenesisError> {
    let b = hex_bytes(s, "address")?;
    <[u8; 20]>::try_from(b.as_slice())
        .map(Address)
        .map_err(|_| invalid(format!("address {s}: not 20 bytes")))
}

fn quantity(s: &str) -> Result<U256, GenesisError> {
    let h = s
        .strip_prefix("0x")
        .ok_or_else(|| invalid(format!("balance {s}: no 0x prefix")))?;
    U256::from_str_radix(h, 16).map_err(|e| invalid(format!("balance {s}: {e}")))
}

/// The grains of bucket `id` in the generated allocation.
pub fn bucket_grains(id: &str) -> Option<u128> {
    ALLOCATION
        .iter()
        .find(|(b, _, _)| *b == id)
        .map(|(_, _, grains)| *grains)
}

/// The TOK1B genesis configuration from the ceremony allocation `alloc_json`
/// (`tok1b-genesis-alloc/1`). Fails closed on anything that is not the generated
/// distribution exactly (see the module docs).
pub fn config_from_alloc(alloc_json: &str) -> Result<GenesisConfig, GenesisError> {
    let f: AllocFile =
        serde_json::from_str(alloc_json).map_err(|e| invalid(format!("parse: {e}")))?;
    if f.format != ALLOC_FORMAT || f.profile != PROFILE {
        return Err(invalid(format!("not a {ALLOC_FORMAT} file for {PROFILE}")));
    }
    if f.inputs_status != "rehearsal" && f.inputs_status != "final" {
        return Err(invalid(format!(
            "inputs_status {:?} is neither rehearsal nor final",
            f.inputs_status
        )));
    }

    let mut accounts = Vec::with_capacity(f.accounts.len());
    let mut prev: Option<[u8; 20]> = None;
    for a in &f.accounts {
        let addr = address(&a.address)?;
        if prev.is_some_and(|p| p >= addr.0) {
            return Err(invalid(format!(
                "{}: accounts not strictly sorted",
                a.address
            )));
        }
        prev = Some(addr.0);
        let code = match &a.code {
            Some(c) => Some(hex_bytes(c, "code")?),
            None => None,
        };
        let mut storage = Vec::with_capacity(a.storage.len());
        for (k, v) in &a.storage {
            let v = word(v, "storage value")?;
            if v == [0u8; 32] {
                return Err(invalid(format!("{}: a zero storage value", a.address)));
            }
            storage.push((word(k, "storage slot")?, v));
        }
        accounts.push(GenesisAccount {
            address: addr,
            balance: quantity(&a.balance)?,
            nonce: a.nonce,
            code,
            storage,
        });
    }

    // Bucket holders: exactly the generated buckets other than the emission pool.
    let mut holders: HashMap<Address, &str> = HashMap::new();
    for (id, _, _) in ALLOCATION.iter().filter(|(b, _, _)| *b != EMISSION_BUCKET) {
        let a = f
            .buckets
            .get(*id)
            .ok_or_else(|| invalid(format!("bucket {id} has no holder")))?;
        let h = address(a)?;
        if h == EMISSION_POOL_ADDRESS {
            return Err(invalid(format!(
                "bucket {id}: holder is the emission account"
            )));
        }
        if holders.insert(h, id).is_some() {
            return Err(invalid(format!(
                "bucket {id}: holder {a} holds another bucket"
            )));
        }
    }
    let known: HashSet<&str> = ALLOCATION.iter().map(|(b, _, _)| *b).collect();
    if let Some(extra) = f
        .buckets
        .keys()
        .find(|k| !known.contains(k.as_str()) || k.as_str() == EMISSION_BUCKET)
    {
        return Err(invalid(format!(
            "bucket {extra} is not an account-held TOK1B bucket"
        )));
    }

    let holder_set: HashSet<Address> = holders.keys().copied().collect();

    let emission =
        U256::from(bucket_grains(EMISSION_BUCKET).ok_or_else(|| invalid("no emission bucket"))?);
    let mut held = U256::zero();
    let mut emission_seen = false;
    for acct in &accounts {
        if acct.address == EMISSION_POOL_ADDRESS {
            if acct.balance != emission
                || acct.code.is_some()
                || !acct.storage.is_empty()
                || acct.nonce != 0
            {
                return Err(invalid(format!(
                    "bucket {EMISSION_BUCKET}: the protocol account must hold exactly \
                     {emission} grains with no code, storage or nonce"
                )));
            }
            emission_seen = true;
            held = held
                .checked_add(emission)
                .ok_or(GenesisError::ExceedsSupply)?;
            continue;
        }
        match holders.remove(&acct.address) {
            Some(id) => {
                let want = bucket_grains(id).ok_or_else(|| invalid(format!("bucket {id}")))?;
                if acct.balance != U256::from(want) {
                    return Err(invalid(format!(
                        "bucket {id}: holder balance {} is not {want} grains",
                        acct.balance
                    )));
                }
                if acct.code.as_ref().is_none_or(|c| c.is_empty()) {
                    return Err(invalid(format!(
                        "bucket {id}: holder has no code (a bucket is never held by a key)"
                    )));
                }
                held = held
                    .checked_add(acct.balance)
                    .ok_or(GenesisError::ExceedsSupply)?;
            }
            None if !acct.balance.is_zero() => {
                return Err(invalid(format!(
                    "0x{}: holds SALT outside the genesis buckets",
                    hex::encode(acct.address.0)
                )));
            }
            None => {}
        }
    }
    if let Some(id) = holders.values().next() {
        return Err(invalid(format!("bucket {id}: holder is not in the alloc")));
    }
    if !emission_seen {
        return Err(invalid(format!(
            "bucket {EMISSION_BUCKET}: the protocol account is not in the alloc"
        )));
    }
    check_code_accounts(&f, &accounts, &holder_set)?;
    if held != U256::from(MAX_SUPPLY_GRAINS) {
        return Err(invalid(
            "the buckets do not sum to MAX_SUPPLY_GRAINS (INV-S2)",
        ));
    }
    let treasury = address(
        f.buckets
            .get("TREASURY")
            .ok_or_else(|| invalid("bucket TREASURY has no holder"))?,
    )?;
    let chain_id = u64::try_from(GENESIS_CHAIN_ID).map_err(|_| invalid("chain id"))?;
    let cfg = GenesisConfig {
        chain_id,
        accounts,
        treasury_address: treasury,
        team_allocations: HashMap::new(),
        ecosystem_fund: treasury,
        mining_pool_max: U256::zero(),
    };
    cfg.validate()?;
    Ok(cfg)
}

/// Every account with code is a bucket holder, a `contracts` book entry on [`KEEP_LIST`], or
/// the Arachnid factory with its pinned runtime; every book entry is a distinct account with
/// code in the alloc.
fn check_code_accounts(
    f: &AllocFile,
    accounts: &[GenesisAccount],
    holders: &HashSet<Address>,
) -> Result<(), GenesisError> {
    use crate::genesis::{
        ARACHNID_DETERMINISTIC_DEPLOYER_ADDRESS as ARACHNID,
        ARACHNID_DETERMINISTIC_DEPLOYER_BYTECODE as ARACHNID_CODE,
    };
    let mut book: HashMap<Address, &str> = HashMap::new();
    for (name, a) in &f.contracts {
        if !KEEP_LIST.contains(&name.as_str()) {
            return Err(invalid(format!(
                "contract {name} is not on the block-0 keep list"
            )));
        }
        let at = address(a)?;
        if at.0 == [0u8; 20] {
            return Err(invalid(format!("contract {name}: the zero address")));
        }
        if at == ARACHNID || at == EMISSION_POOL_ADDRESS {
            return Err(invalid(format!("contract {name}: a reserved address")));
        }
        if book.insert(at, name.as_str()).is_some() {
            return Err(invalid(format!("contract {name}: address used twice")));
        }
        let has_code = accounts
            .iter()
            .any(|x| x.address == at && x.code.as_ref().is_some_and(|c| !c.is_empty()));
        if !has_code {
            return Err(invalid(format!("contract {name}: no code at {a}")));
        }
    }
    for acct in accounts {
        let Some(code) = acct.code.as_ref().filter(|c| !c.is_empty()) else {
            continue;
        };
        if acct.address == ARACHNID {
            if code.as_slice() != ARACHNID_CODE {
                return Err(invalid(
                    "the Arachnid factory's code is not the pinned runtime",
                ));
            }
            continue;
        }
        if !holders.contains(&acct.address) && !book.contains_key(&acct.address) {
            return Err(invalid(format!(
                "0x{}: code that is neither a bucket holder, a keep-list book entry nor the \
                 Arachnid factory (no system predeploys in the TOK1B block 0)",
                hex::encode(acct.address.0)
            )));
        }
    }
    Ok(())
}

/// Which genesis the builder makes: the rehearsal (N1-6, devnet soak) or the ceremony
/// genesis (N2-1). The allocation's `inputs_status` must match: `rehearsal` or `final`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildMode {
    Rehearsal,
    Ceremony,
}

/// The TOK1B genesis builder (GEN-S1 N1-1 + N1-3 part 1): [`config_from_alloc`], the
/// allocation's status checked against `mode`, and the cross-genesis nonce floor (N1-7,
/// X10) applied: every code-less account of every earlier 40204 genesis in `prior` (nonce 0
/// and pooled senders included) is raised to its prior next nonce plus the generated margin
/// ([`crate::nonce_floor`]). It takes the checked ceremony inputs
/// ([`crate::tok1b_inputs::CeremonyInputs`]), so it cannot run without them. Fails closed:
/// a status that does not match the mode, no prior snapshot, a snapshot the library
/// refuses, the emission account or a block-0 contract among the floored addresses, or any
/// floored account still below its floor. A floored address with no block-0 account gets a
/// zero-balance one, so the supply and the bucket balances are unchanged (INV-S1, INV-S2).
pub fn build_genesis(
    alloc_json: &str,
    prior: &[crate::nonce_floor::PriorChainSnapshot],
    _inputs: &crate::tok1b_inputs::CeremonyInputs,
    mode: BuildMode,
    c2_7_result: Option<&str>,
    transfers_result: Option<&str>,
) -> Result<GenesisConfig, GenesisError> {
    use crate::nonce_floor as nf;
    let status = serde_json::from_str::<serde_json::Value>(alloc_json)
        .ok()
        .and_then(|v| {
            v.get("inputs_status")
                .and_then(|s| s.as_str())
                .map(str::to_string)
        });
    let want = match mode {
        BuildMode::Rehearsal => "rehearsal",
        BuildMode::Ceremony => "final",
    };
    if status.as_deref() != Some(want) {
        return Err(invalid(format!(
            "a {mode:?} genesis needs inputs_status {want:?}, the allocation has {status:?}"
        )));
    }
    let mut cfg = config_from_alloc(alloc_json)?;
    check_zk_verifier_gate(&cfg, c2_7_result)?;
    check_code_account_transfer_gate(&cfg, transfers_result)?;
    check_no_legacy_membership_stake(&cfg, prior)?;
    let floor_err = |e: nf::NonceFloorError| invalid(format!("nonce floor (N1-7): {e}"));
    let chain = nf::floored_chain_id().map_err(floor_err)?;
    let margin = nf::default_margin().map_err(floor_err)?;
    let floors = nf::compute_nonce_floors(chain, prior, margin).map_err(floor_err)?;
    if floors.contains_key(&EMISSION_POOL_ADDRESS.0) {
        return Err(invalid(format!(
            "bucket {EMISSION_BUCKET}: the protocol account signed on an earlier genesis; it \
             must have no key and nonce 0"
        )));
    }
    nf::apply_nonce_floors(&mut cfg, chain, &floors).map_err(floor_err)?;
    if let Some(v) = nf::check_nonce_floors(&cfg, &floors).first() {
        return Err(invalid(format!(
            "0x{}: nonce {:?} is below its floor {} after the floor was applied",
            hex::encode(v.address),
            v.got,
            v.floor
        )));
    }
    cfg.accounts.sort_by_key(|a| a.address.0);
    cfg.validate()?;
    // No value enters through the prior-state inputs: block 0 still holds exactly the cap.
    let held = cfg
        .total_preallocation()
        .ok_or(GenesisError::ExceedsSupply)?;
    if held != U256::from(MAX_SUPPLY_GRAINS) || !cfg.mining_pool_max.is_zero() {
        return Err(invalid(
            "block 0 does not hold exactly MAX_SUPPLY_GRAINS (INV-S2)",
        ));
    }
    Ok(cfg)
}

/// The prior (r1007) address book, the record of the earlier genesis's contracts.
const R1007_BOOK_JSON: &str = include_str!("../../../contracts/addresses/r1007/40204.json");

/// The legacy membership stake contracts of the r1007 book. The TOK1B block 0 carries
/// nothing of them over: no code, storage or balance at their addresses, and no position or
/// grant moved anywhere (the node grant path is NodeGrantPool only).
pub const LEGACY_MEMBERSHIP_STAKE_CONTRACTS: [&str; 3] = [
    "MemberBond",
    "MembershipStakeVault",
    "MembershipStakeVaultImpl",
];

/// The addresses of [`LEGACY_MEMBERSHIP_STAKE_CONTRACTS`] in the r1007 book (`contracts`).
/// Fails closed when the book does not name one of them.
pub fn legacy_membership_stake_addresses() -> Result<Vec<[u8; 20]>, GenesisError> {
    let book: serde_json::Value =
        serde_json::from_str(R1007_BOOK_JSON).map_err(|e| invalid(format!("r1007 book: {e}")))?;
    LEGACY_MEMBERSHIP_STAKE_CONTRACTS
        .iter()
        .map(|name| {
            let a = book
                .get("contracts")
                .and_then(|c| c.get(*name))
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid(format!("r1007 book: no contracts.{name}")))?;
            Ok(address(a)?.0)
        })
        .collect()
}

/// `snapshot` without the legacy membership stake contracts, for the ceremony's input
/// preparation: the builder refuses a prior snapshot that still lists them.
pub fn exclude_legacy_membership_stake(
    snapshot: &mut crate::nonce_floor::PriorChainSnapshot,
) -> Result<(), GenesisError> {
    let legacy = legacy_membership_stake_addresses()?;
    snapshot
        .accounts
        .retain(|a| address(&a.address).map_or(true, |addr| !legacy.contains(&addr.0)));
    Ok(())
}

/// Nothing of the legacy membership stake contracts reaches block 0: their r1007 addresses
/// hold no code, balance or storage in the alloc, and no prior snapshot lists them (so no
/// floor creates or touches an account there).
fn check_no_legacy_membership_stake(
    cfg: &GenesisConfig,
    prior: &[crate::nonce_floor::PriorChainSnapshot],
) -> Result<(), GenesisError> {
    let legacy = legacy_membership_stake_addresses()?;
    for a in &cfg.accounts {
        if legacy.contains(&a.address.0)
            && (a.code.is_some() || !a.balance.is_zero() || !a.storage.is_empty())
        {
            return Err(invalid(format!(
                "0x{}: a legacy membership stake contract is not carried over (no code, \
                 balance or storage at its address)",
                hex::encode(a.address.0)
            )));
        }
    }
    for s in prior {
        for a in &s.accounts {
            if address(&a.address).is_ok_and(|addr| legacy.contains(&addr.0)) {
                return Err(invalid(format!(
                    "prior snapshot {}: lists the legacy membership stake contract {}; \
                     exclude it (exclude_legacy_membership_stake)",
                    s.genesis, a.address
                )));
            }
        }
    }
    Ok(())
}

/// [`build_genesis`] with the ceremony inputs read from the process environment (the
/// ceremony host). Refuses before anything else when an input is missing.
pub fn build_genesis_from_env(
    alloc_json: &str,
    prior: &[crate::nonce_floor::PriorChainSnapshot],
    mode: BuildMode,
    c2_7_result: Option<&str>,
    transfers_result: Option<&str>,
) -> Result<GenesisConfig, GenesisError> {
    let inputs = crate::tok1b_inputs::CeremonyInputs::read(&|k| std::env::var(k).ok())?;
    build_genesis(
        alloc_json,
        prior,
        &inputs,
        mode,
        c2_7_result,
        transfers_result,
    )
}

/// keccak256 of the vendored SemaphoreVerifier's runtime code, compiled with the deploy
/// profile (`[profile.default]`, chain#525 Class C table; no constructor args, no
/// immutables, so it is also its on-chain codehash).
pub const SEMAPHORE_VERIFIER_RUNTIME_KECCAK: [u8; 32] = [
    0xe3, 0xc8, 0x12, 0x55, 0xc5, 0x93, 0xb2, 0x59, 0xb7, 0x98, 0xbd, 0x62, 0x18, 0x69, 0x60, 0x17,
    0x17, 0x37, 0xf2, 0x60, 0x5b, 0x3e, 0xf2, 0xb6, 0x91, 0x18, 0x70, 0xbc, 0x39, 0x10, 0xd9, 0x08,
];

/// The C2-7 result file (REVM BN254 precompiles vs arkworks differential, TOK-BN254
/// chain#558), at the citrate-chain root: `key=value` lines, `#` comments.
pub const C2_7_RESULT_PATH: &str = "consensus/bn254-differential.result";

/// Whether `text` is a green C2-7 result: `schema=1`, `result=PASS`, `disagreements=0` and
/// `spec_violations=0` (TOK-BN254's guard rule, LOG 07:14Z). Freshness (sources_sha256,
/// fuzz_iterations) is checked by C2-7's own `result_file_is_current` test in CI.
pub fn c2_7_is_green(text: &str) -> bool {
    let mut kv = std::collections::BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line.split_once('=') {
            Some((k, v)) => {
                if kv.insert(k.trim(), v.trim()).is_some() {
                    return false; // a repeated key is not a well-formed result
                }
            }
            None => return false,
        }
    }
    kv.get("schema") == Some(&"1")
        && kv.get("result") == Some(&"PASS")
        && kv.get("disagreements") == Some(&"0")
        && kv.get("spec_violations") == Some(&"0")
}

/// The code-account value-transfer suite's result file (TOK-EXEC,
/// core/execution/tests/tok1b_code_account_transfers.rs), at the citrate-chain root:
/// `key=value` lines, `#` comments, the same convention as [`C2_7_RESULT_PATH`].
pub const CODE_ACCOUNT_TRANSFERS_RESULT_PATH: &str =
    "consensus/tok1b-code-account-transfers.result";

/// Whether `text` is a PASS of the code-account value-transfer suite: `schema=1`,
/// `result=PASS`, `failures=0`. Freshness (the suite's sources at the build commit) is the
/// suite's own CI check, as for C2-7.
pub fn code_account_transfers_pass(text: &str) -> bool {
    let Some(kv) = key_values(text) else {
        return false;
    };
    kv.get("schema") == Some(&"1")
        && kv.get("result") == Some(&"PASS")
        && kv.get("failures") == Some(&"0")
}

/// `key=value` lines (`#` comments, blank lines skipped); `None` on a malformed line or a
/// repeated key.
fn key_values(text: &str) -> Option<std::collections::BTreeMap<&str, &str>> {
    let mut kv = std::collections::BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=')?;
        if kv.insert(k.trim(), v.trim()).is_some() {
            return None;
        }
    }
    Some(kv)
}

/// Builder gate (TOK1B lead, 2026-11-30, same pattern as C2-7): a block 0 in which any code
/// account holds SALT (the bucket holders: Treasury, NodeGrantPool and the others; any
/// contract funded at genesis) is refused unless `transfers_result` (the contents of
/// [`CODE_ACCOUNT_TRANSFERS_RESULT_PATH`]) is a PASS for the current sources.
fn check_code_account_transfer_gate(
    cfg: &GenesisConfig,
    transfers_result: Option<&str>,
) -> Result<(), GenesisError> {
    let funded_code = cfg
        .accounts
        .iter()
        .any(|a| a.code.as_ref().is_some_and(|c| !c.is_empty()) && !a.balance.is_zero());
    if !funded_code || transfers_result.is_some_and(code_account_transfers_pass) {
        return Ok(());
    }
    Err(invalid(format!(
        "block 0 funds a contract, but no PASS of the code-account value-transfer suite \
         ({CODE_ACCOUNT_TRANSFERS_RESULT_PATH}: schema=1, result=PASS, failures=0) was given"
    )))
}

/// Crosswalk merge order (TOK1B lead, 2026-11-30): the ZK verifiers join block 0 only after
/// C2-7 (the REVM BN254 precompile vs arkworks differential test) is green. A block 0 that
/// holds the SemaphoreVerifier (its runtime keccak) or any contract embedding a
/// SemaphoreVerifier address (CitrateMembershipVerifier keeps it as an immutable) is refused
/// unless `c2_7_result` (the contents of [`C2_7_RESULT_PATH`]) is green ([`c2_7_is_green`]).
fn check_zk_verifier_gate(
    cfg: &GenesisConfig,
    c2_7_result: Option<&str>,
) -> Result<(), GenesisError> {
    zk_verifier_gate(cfg, c2_7_result, &SEMAPHORE_VERIFIER_RUNTIME_KECCAK)
}

/// [`check_zk_verifier_gate`] for the verifier runtime keccak `verifier_runtime_keccak`.
fn zk_verifier_gate(
    cfg: &GenesisConfig,
    c2_7_result: Option<&str>,
    verifier_runtime_keccak: &[u8; 32],
) -> Result<(), GenesisError> {
    use sha3::{Digest, Keccak256};
    let verifiers: Vec<[u8; 20]> = cfg
        .accounts
        .iter()
        .filter(|a| {
            a.code.as_ref().is_some_and(|c| {
                let h: [u8; 32] = Keccak256::digest(c).into();
                // The recorded hash, or (fail closed on a recompile, TOK-REV-9 P2) any code
                // that STATICCALLs the BN254 precompiles.
                h == *verifier_runtime_keccak || calls_bn254_precompile(c)
            })
        })
        .map(|a| a.address.0)
        .collect();
    let dependants = cfg.accounts.iter().any(|a| {
        a.code.as_ref().is_some_and(|c| {
            verifiers
                .iter()
                .any(|v| !c.is_empty() && c.windows(20).any(|w| w == v.as_slice()))
        })
    });
    if verifiers.is_empty() && !dependants {
        return Ok(());
    }
    let green = c2_7_result.is_some_and(c2_7_is_green);
    if green {
        Ok(())
    } else {
        Err(invalid(format!(
            "block 0 holds the ZK membership verifier, but no green C2-7 result \
             ({C2_7_RESULT_PATH}: result=PASS, 0 disagreements, 0 spec violations) given: the verifiers join block 0 only \
             after the REVM BN254 differential test"
        )))
    }
}

/// Whether `code` pushes a BN254 precompile address (0x06 add, 0x07 mul, 0x08 pairing) as a
/// one-byte immediate and executes STATICCALL within the next 16 opcodes: the shape of
/// `staticcall(gas(), 0x08, ...)` under the legacy and via-IR pipelines. Coarse on purpose:
/// a false positive only means the builder asks for the C2-7 result.
pub fn calls_bn254_precompile(code: &[u8]) -> bool {
    const STATICCALL: u8 = 0xfa;
    const PUSH1: u8 = 0x60;
    const PUSH32: u8 = 0x7f;
    // Opcodes in order, each with its one-byte immediate when it is PUSH1.
    let mut ops: Vec<(u8, Option<u8>)> = Vec::new();
    let mut rest = code;
    while let Some((&op, tail)) = rest.split_first() {
        if (PUSH1..=PUSH32).contains(&op) {
            let n = usize::from(op.saturating_sub(PUSH1)).saturating_add(1);
            let imm = if n == 1 { tail.first().copied() } else { None };
            ops.push((op, imm));
            rest = tail.get(n..).unwrap_or(&[]);
        } else {
            ops.push((op, None));
            rest = tail;
        }
    }
    ops.iter().enumerate().any(|(k, (op, imm))| {
        *op == PUSH1
            && matches!(imm, Some(0x06..=0x08))
            && ops
                .iter()
                .skip(k.saturating_add(1))
                .take(16)
                .any(|(o, _)| *o == STATICCALL)
    })
}

/// Whether `cfg` is the generated TOK1B distribution in shape: nothing left to mint, the
/// accounts hold exactly MAX_SUPPLY_GRAINS, and exactly one emission account holds exactly
/// its bucket with no code, storage or nonce. [`config_from_alloc`] enforces this and more;
/// the shared genesis function uses this check to refuse any other block 0 on the TOK1B
/// chain id.
pub fn is_generated_distribution(cfg: &GenesisConfig) -> bool {
    let Some(emission) = bucket_grains(EMISSION_BUCKET) else {
        return false;
    };
    let mut pools = cfg
        .accounts
        .iter()
        .filter(|a| a.address == EMISSION_POOL_ADDRESS);
    let pool_ok = matches!(
        (pools.next(), pools.next()),
        (Some(a), None) if a.balance == U256::from(emission)
            && a.code.is_none()
            && a.storage.is_empty()
            && a.nonce == 0
    );
    pool_ok
        && cfg.mining_pool_max.is_zero()
        && cfg.total_preallocation() == Some(U256::from(MAX_SUPPLY_GRAINS))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PASS of the code-account value-transfer suite (test value; the real file is TOK-EXEC's).
    const TRANSFERS_PASS: &str = "schema=1\ncases=12\nfailures=0\nresult=PASS\n";
    use serde_json::{json, Value};

    /// A well-formed allocation: one contract per account-held bucket at 0x..b0+i, the
    /// Arachnid factory (code, no SALT) and one zero-balance key.
    fn fixture() -> Value {
        let mut buckets = serde_json::Map::new();
        let mut accounts = Vec::new();
        let held = ALLOCATION.iter().filter(|(b, _, _)| *b != EMISSION_BUCKET);
        for (i, (id, _, grains)) in (0u8..).zip(held) {
            let a = format!("0x{}{:02x}", "00".repeat(19), 0xb0 + i);
            buckets.insert((*id).to_string(), json!(a));
            accounts.push(json!({"address": a, "balance": format!("0x{grains:x}"),
                "nonce": 1, "code": "0x6080"}));
        }
        let e = bucket_grains(EMISSION_BUCKET).expect("emission");
        accounts.push(
            json!({"address": "0x000000000000000000000000000000c17a7ee001",
            "balance": format!("0x{e:x}"), "nonce": 0}),
        );
        accounts.push(
            json!({"address": "0x4e59b44847b379578588920ca78fbf26c0b4956c",
            "balance": "0x0", "nonce": 1,
            "code": format!("0x{}", hex::encode(crate::genesis::ARACHNID_DETERMINISTIC_DEPLOYER_BYTECODE))}),
        );
        accounts.push(json!({"address": format!("0x{}", "aa".repeat(20)),
            "balance": "0x0", "nonce": 0}));
        json!({"format": ALLOC_FORMAT, "profile": PROFILE, "inputs_status": "rehearsal",
            "buckets": buckets, "accounts": accounts})
    }

    fn build(v: &Value) -> Result<GenesisConfig, GenesisError> {
        config_from_alloc(&v.to_string())
    }

    fn err(v: &Value) -> String {
        build(v).expect_err("refused").to_string()
    }

    #[test]
    fn the_generated_distribution_builds_and_sums_to_the_cap() {
        let cfg = build(&fixture()).expect("tok1b builds");
        assert_eq!(cfg.chain_id, 40_204);
        let total = cfg.total_preallocation().expect("sum") + cfg.mining_pool_max;
        assert_eq!(total, U256::from(MAX_SUPPLY_GRAINS));
        assert!(cfg.mining_pool_max.is_zero(), "nothing is left to mint");
        let pool = cfg
            .accounts
            .iter()
            .find(|a| a.address == EMISSION_POOL_ADDRESS)
            .expect("the emission account");
        assert_eq!(
            pool.balance,
            U256::from(bucket_grains(EMISSION_BUCKET).expect("emission"))
        );
        assert_eq!(
            U256::from(crate::TOTAL_SUPPLY) * crate::wei_per_salt(),
            total
        );
    }

    /// WP-P4-3 property on the TOK1B profile: block 0 seeds exactly the declared
    /// balances, so each bucket holder starts with its generated grains.
    #[test]
    fn block0_seeds_exactly_the_bucket_balances() {
        // Seeding needs the MPT rule from 0 (process-wide): checked in state_root_rule_child.
        block_0_is_rooted_under_the_rule_the_node_runs_after_it();
    }

    #[test]
    fn a_bucket_one_grain_short_is_refused() {
        let mut v = fixture();
        let g = bucket_grains("TREASURY").expect("treasury") - 1;
        v["accounts"][2]["balance"] = json!(format!("0x{g:x}"));
        assert!(err(&v).contains("bucket TREASURY"), "{}", err(&v));
    }

    #[test]
    fn salt_outside_the_buckets_is_refused() {
        let mut v = fixture();
        v["accounts"][8]["balance"] = json!("0x1");
        assert!(
            err(&v).contains("outside the genesis buckets"),
            "{}",
            err(&v)
        );
    }

    #[test]
    fn the_emission_account_is_fixed_and_exact() {
        let mut v = fixture();
        v["accounts"][6]["balance"] = json!("0x0");
        assert!(
            err(&v).contains("protocol account must hold exactly"),
            "{}",
            err(&v)
        );

        let mut v = fixture();
        v["accounts"][6]["code"] = json!("0x00");
        assert!(err(&v).contains("protocol account must hold exactly"));

        let mut v = fixture();
        v["accounts"].as_array_mut().expect("accounts").remove(6);
        assert!(err(&v).contains("protocol account is not in the alloc"));

        let mut v = fixture();
        v["buckets"]["RESERVE_A"] = json!("0x000000000000000000000000000000c17a7ee001");
        assert!(err(&v).contains("holder is the emission account"));
    }

    #[test]
    fn a_bucket_held_by_a_key_is_refused() {
        let mut v = fixture();
        v["accounts"][0]
            .as_object_mut()
            .expect("account")
            .remove("code");
        assert!(err(&v).contains("never held by a key"), "{}", err(&v));
    }

    #[test]
    fn a_missing_or_shared_or_unknown_holder_is_refused() {
        let mut v = fixture();
        v["buckets"]
            .as_object_mut()
            .expect("buckets")
            .remove("RESERVE_C");
        assert!(err(&v).contains("RESERVE_C has no holder"));

        let mut v = fixture();
        v["buckets"]["RESERVE_C"] = v["buckets"]["RESERVE_B"].clone();
        assert!(err(&v).contains("holds another bucket"));

        let mut v = fixture();
        v["buckets"]["EMISSION_POOL"] = json!(format!("0x{}", "ee".repeat(20)));
        assert!(err(&v).contains("not an account-held TOK1B bucket"));

        let mut v = fixture();
        v["buckets"]["TEAM_VESTING"] = json!(format!("0x{}", "dd".repeat(20)));
        v["accounts"][1]["balance"] = json!("0x0");
        assert!(err(&v).contains("not in the alloc"));
    }

    #[test]
    fn the_format_profile_status_and_order_are_checked() {
        let mut v = fixture();
        v["profile"] = json!("r1007");
        assert!(err(&v).contains("not a tok1b-genesis-alloc/1 file"));

        let mut v = fixture();
        v["inputs_status"] = json!("placeholder");
        assert!(err(&v).contains("neither rehearsal nor final"));

        let mut v = fixture();
        v["accounts"].as_array_mut().expect("accounts").swap(0, 1);
        assert!(err(&v).contains("not strictly sorted"));
    }

    #[test]
    fn the_1t_era_profiles_are_refused_under_the_tok1b_cap() {
        for (name, _) in crate::genesis::RETIRED_PROFILES {
            assert!(
                crate::genesis::retired_profile(name).is_some(),
                "{name} must be refused"
            );
        }
        assert!(crate::genesis::retired_profile(PROFILE).is_none());
        assert!(matches!(
            GenesisConfig::r1007(),
            Err(GenesisError::Retired(_))
        ));
        assert!(matches!(
            GenesisConfig::r1006(),
            Err(GenesisError::Retired(_))
        ));
        assert!(matches!(
            GenesisConfig::testnet_beta().validate(),
            Err(GenesisError::ExceedsSupply)
        ));
    }

    // GEN-S1 N1-3 part 1: the builder with its ceremony inputs and the N1-7 nonce floor.

    fn inputs() -> crate::tok1b_inputs::CeremonyInputs {
        let m = crate::tok1b_inputs::tests::sentinel_inputs();
        crate::tok1b_inputs::CeremonyInputs::read(&|k| m.get(k).cloned()).expect("inputs")
    }

    fn prior(accounts: Vec<(String, u64, bool)>) -> crate::nonce_floor::PriorChainSnapshot {
        crate::nonce_floor::PriorChainSnapshot {
            schema: crate::nonce_floor::SNAPSHOT_SCHEMA.to_string(),
            chain_id: 40_204,
            genesis: format!("0x{}", "cf".repeat(32)),
            head_height: 1_000,
            head_hash: format!("0x{}", "ab".repeat(32)),
            accounts: {
                let mut a = accounts;
                a.sort();
                a
            }
            .into_iter()
            .map(
                |(address, nonce, has_code)| crate::nonce_floor::PriorAccount {
                    address,
                    nonce,
                    has_code,
                },
            )
            .collect(),
        }
    }

    fn nonce_of(cfg: &GenesisConfig, a: [u8; 20]) -> Option<u64> {
        cfg.accounts
            .iter()
            .find(|x| x.address.0 == a)
            .map(|x| x.nonce)
    }

    #[test]
    fn the_builder_floors_every_earlier_signer_and_keeps_the_supply() {
        let key = format!("0x{}", "aa".repeat(20)); // in the alloc at nonce 0
        let fresh = format!("0x{}", "5a".repeat(20)); // not in the alloc
        let never = format!("0x{}", "6b".repeat(20)); // nonce 0 on the earlier chain
        let p = prior(vec![
            (key, 7, false),
            (fresh, 41, false),
            (never, 0, false),
            (format!("0x{}", "c0".repeat(20)), 9, true),
        ]);
        let cfg = build_genesis(
            &fixture().to_string(),
            &[p],
            &inputs(),
            BuildMode::Rehearsal,
            None,
            Some(TRANSFERS_PASS),
        )
        .expect("builds");
        let margin = crate::nonce_floor::default_margin().expect("margin");
        assert_eq!(nonce_of(&cfg, [0xaa; 20]), Some(7 + margin));
        assert_eq!(nonce_of(&cfg, [0x5a; 20]), Some(41 + margin));
        assert_eq!(
            nonce_of(&cfg, [0x6b; 20]),
            Some(margin),
            "nonce 0 is floored too"
        );
        assert_eq!(
            nonce_of(&cfg, [0xc0; 20]),
            None,
            "a prior contract is not floored"
        );
        let total = cfg.total_preallocation().expect("sum");
        assert_eq!(total, U256::from(MAX_SUPPLY_GRAINS), "INV-S1/S2 unchanged");
        assert!(cfg
            .accounts
            .windows(2)
            .all(|w| w[0].address.0 < w[1].address.0));
        assert_eq!(nonce_of(&cfg, EMISSION_POOL_ADDRESS.0), Some(0));
    }

    #[test]
    fn the_builder_refuses_without_an_earlier_genesis_snapshot() {
        let e = build_genesis(
            &fixture().to_string(),
            &[],
            &inputs(),
            BuildMode::Rehearsal,
            None,
            Some(TRANSFERS_PASS),
        )
        .expect_err("no snapshot")
        .to_string();
        assert!(e.contains("nonce floor"), "{e}");
    }

    #[test]
    fn the_builder_refuses_a_floor_on_the_emission_account_or_a_bucket_contract() {
        let pool = format!("0x{}", hex::encode(EMISSION_POOL_ADDRESS.0));
        let e = build_genesis(
            &fixture().to_string(),
            &[prior(vec![(pool, 0, false)])],
            &inputs(),
            BuildMode::Rehearsal,
            None,
            Some(TRANSFERS_PASS),
        )
        .expect_err("emission account floored")
        .to_string();
        assert!(e.contains(EMISSION_BUCKET), "{e}");
        let holder = format!("0x{}{:02x}", "00".repeat(19), 0xb0);
        let e = build_genesis(
            &fixture().to_string(),
            &[prior(vec![(holder, 3, false)])],
            &inputs(),
            BuildMode::Rehearsal,
            None,
            Some(TRANSFERS_PASS),
        )
        .expect_err("a block-0 contract floored")
        .to_string();
        assert!(e.contains("nonce floor"), "{e}");
    }

    #[test]
    fn the_ceremony_build_needs_final_inputs_and_the_rehearsal_build_rehearsal_ones() {
        let p = prior(vec![(format!("0x{}", "5a".repeat(20)), 1, false)]);
        let e = build_genesis(
            &fixture().to_string(),
            std::slice::from_ref(&p),
            &inputs(),
            BuildMode::Ceremony,
            None,
            Some(TRANSFERS_PASS),
        )
        .expect_err("rehearsal inputs at the ceremony")
        .to_string();
        assert!(e.contains("final"), "{e}");
        let mut f = fixture();
        f["inputs_status"] = json!("final");
        build_genesis(
            &f.to_string(),
            std::slice::from_ref(&p),
            &inputs(),
            BuildMode::Ceremony,
            None,
            Some(TRANSFERS_PASS),
        )
        .expect("final inputs build the ceremony genesis");
        assert!(build_genesis(
            &f.to_string(),
            &[p],
            &inputs(),
            BuildMode::Rehearsal,
            None,
            Some(TRANSFERS_PASS)
        )
        .is_err());
    }

    #[test]
    fn the_builder_from_env_refuses_when_a_ceremony_input_is_missing() {
        // The test process never sets the ceremony inputs (the tripwire in tok1b_inputs
        // keeps their values out of the repository).
        for i in crate::tok1b_inputs::REQUIRED {
            assert!(
                std::env::var(i.env).is_err(),
                "{} is set in the test env",
                i.env
            );
        }
        let p = prior(vec![(format!("0x{}", "5a".repeat(20)), 1, false)]);
        let e = build_genesis_from_env(
            &fixture().to_string(),
            &[p],
            BuildMode::Rehearsal,
            None,
            Some(TRANSFERS_PASS),
        )
        .expect_err("no ceremony inputs")
        .to_string();
        assert!(e.contains("REQUIRED CEREMONY INPUT"), "{e}");
    }

    /// A stand-in verifier runtime (its keccak replaces the recorded SemaphoreVerifier hash
    /// in these tests only; the real runtime is chain#525's vendored contract).
    const VERIFIER_CODE: [u8; 4] = [0x60, 0x80, 0x60, 0x40];
    const VERIFIER_AT: [u8; 20] = [0x5e; 20];

    fn with_verifier(dependant: bool) -> (GenesisConfig, [u8; 32]) {
        use sha3::{Digest, Keccak256};
        let mut cfg = build(&fixture()).expect("tok1b builds");
        cfg.accounts.push(GenesisAccount {
            address: Address(VERIFIER_AT),
            balance: U256::zero(),
            nonce: 1,
            code: Some(VERIFIER_CODE.to_vec()),
            storage: vec![],
        });
        if dependant {
            let mut code = vec![0x73];
            code.extend_from_slice(&VERIFIER_AT);
            cfg.accounts.push(GenesisAccount {
                address: Address([0x5f; 20]),
                balance: U256::zero(),
                nonce: 1,
                code: Some(code),
                storage: vec![],
            });
        }
        (cfg, Keccak256::digest(VERIFIER_CODE).into())
    }

    #[test]
    fn the_zk_verifiers_join_block_0_only_after_a_green_c2_7_result() {
        let pass =
            "# C2-7\nschema=1\ncompared=511\ndisagreements=0\nspec_violations=0\nresult=PASS\n";
        let fail = "schema=1\ndisagreements=0\nspec_violations=0\nresult=FAIL\n".to_string();
        let other = "schema=2\ndisagreements=0\nspec_violations=0\nresult=PASS\n".to_string();
        let disagree = "schema=1\ndisagreements=1\nspec_violations=0\nresult=PASS\n";
        let twice = "schema=1\ndisagreements=0\nspec_violations=0\nresult=FAIL\nresult=PASS\n";
        assert!(c2_7_is_green(pass));
        for bad in [
            fail.as_str(),
            other.as_str(),
            disagree,
            twice,
            "result=PASS",
            "garbage",
        ] {
            assert!(!c2_7_is_green(bad), "{bad:?}");
        }
        for dependant in [false, true] {
            let (cfg, h) = with_verifier(dependant);
            for r in [
                None,
                Some(fail.as_str()),
                Some(other.as_str()),
                Some("not json"),
            ] {
                let e = zk_verifier_gate(&cfg, r, &h)
                    .expect_err("gated")
                    .to_string();
                assert!(e.contains("C2-7"), "{e}");
            }
            zk_verifier_gate(&cfg, Some(pass), &h).expect("a green C2-7 result admits it");
        }
        // TOK-REV-9 P2: a verifier recompiled under another profile (another hash) that calls
        // the pairing precompile is still gated, and so is its dependant.
        let (mut cfg, _) = with_verifier(true);
        for a in cfg
            .accounts
            .iter_mut()
            .filter(|a| a.address.0 == VERIFIER_AT)
        {
            a.code = Some(vec![0x60, 0x00, 0x60, 0x08, 0x5a, 0xfa, 0x00]); // PUSH1 0, PUSH1 8, GAS, STATICCALL
        }
        let e = zk_verifier_gate(&cfg, None, &[0u8; 32])
            .expect_err("a recompiled verifier is gated")
            .to_string();
        assert!(e.contains("C2-7"), "{e}");
        assert!(calls_bn254_precompile(&[0x60, 0x06, 0x80, 0x5a, 0xfa]));
        assert!(
            !calls_bn254_precompile(&[0x60, 0x09, 0x5a, 0xfa]),
            "another precompile"
        );
        assert!(
            !calls_bn254_precompile(&[0x61, 0x08, 0x00, 0x5a, 0xfa]),
            "0x08 as push data of PUSH2"
        );
        assert!(
            !calls_bn254_precompile(&[0x60, 0x08, 0x5a, 0xf1]),
            "CALL, not STATICCALL"
        );
        // No verifier in block 0: no result needed (the real hash on the plain fixture).
        let plain = build(&fixture()).expect("tok1b builds");
        check_zk_verifier_gate(&plain, None).expect("no verifier, no gate");
    }

    // Legacy membership stake contracts are not carried over (red first, then green).

    fn legacy() -> Vec<[u8; 20]> {
        legacy_membership_stake_addresses().expect("the r1007 book names them")
    }

    #[test]
    fn the_legacy_membership_stake_addresses_come_from_the_r1007_book() {
        let l = legacy();
        assert_eq!(l.len(), LEGACY_MEMBERSHIP_STAKE_CONTRACTS.len());
        assert!(l.iter().all(|a| *a != [0u8; 20]));
        let mut d = l.clone();
        d.sort();
        d.dedup();
        assert_eq!(d.len(), l.len(), "distinct");
    }

    #[test]
    fn an_alloc_carrying_a_legacy_membership_stake_contract_is_refused() {
        let p = prior(vec![(format!("0x{}", "5a".repeat(20)), 1, false)]);
        for addr in legacy() {
            let at = format!("0x{}", hex::encode(addr));
            for extra in [
                json!({"address": at, "balance": "0x0", "nonce": 1, "code": "0x6080"}),
                json!({"address": at, "balance": "0x0", "nonce": 0,
                       "storage": {format!("0x{}", "00".repeat(32)): format!("0x{}01", "00".repeat(31))}}),
                json!({"address": at, "balance": "0x1", "nonce": 0}),
            ] {
                let mut f = fixture();
                let accts = f["accounts"].as_array_mut().expect("accounts");
                accts.push(extra);
                accts.sort_by_key(|a| a["address"].as_str().unwrap_or_default().to_string());
                assert!(
                    build_genesis(
                        &f.to_string(),
                        std::slice::from_ref(&p),
                        &inputs(),
                        BuildMode::Rehearsal,
                        None,
                        Some(TRANSFERS_PASS)
                    )
                    .is_err(),
                    "{at} carried over"
                );
            }
        }
    }

    #[test]
    fn a_prior_snapshot_listing_a_legacy_membership_stake_contract_is_refused() {
        for addr in legacy() {
            let at = format!("0x{}", hex::encode(addr));
            for has_code in [true, false] {
                let mut p = prior(vec![
                    (at.clone(), 3, has_code),
                    (format!("0x{}", "5a".repeat(20)), 1, false),
                ]);
                let e = build_genesis(
                    &fixture().to_string(),
                    std::slice::from_ref(&p),
                    &inputs(),
                    BuildMode::Rehearsal,
                    None,
                    Some(TRANSFERS_PASS),
                )
                .expect_err("listed")
                .to_string();
                assert!(e.contains("legacy membership stake"), "{e}");
                exclude_legacy_membership_stake(&mut p).expect("exclude");
                let cfg = build_genesis(
                    &fixture().to_string(),
                    &[p],
                    &inputs(),
                    BuildMode::Rehearsal,
                    None,
                    Some(TRANSFERS_PASS),
                )
                .expect("builds once excluded");
                assert!(cfg.accounts.iter().all(|a| a.address.0 != addr));
                let total = cfg.total_preallocation().expect("sum");
                assert_eq!(total, U256::from(MAX_SUPPLY_GRAINS), "exactly 1e27 grains");
            }
        }
    }

    /// The code-account value-transfer gate (TOK1B lead): every TOK1B block 0 funds its bucket
    /// holders, so it is refused without a PASS; a FAIL, another schema, failures, a repeated
    /// key or a malformed file are refused too.
    #[test]
    fn a_funded_contract_needs_a_pass_of_the_code_account_transfer_suite() {
        let p = prior(vec![(format!("0x{}", "5a".repeat(20)), 1, false)]);
        for bad in [
            None,
            Some("schema=1\nfailures=0\nresult=FAIL\n"),
            Some("schema=2\nfailures=0\nresult=PASS\n"),
            Some("schema=1\nfailures=3\nresult=PASS\n"),
            Some("schema=1\nfailures=0\nresult=FAIL\nresult=PASS\n"),
            Some("PASS"),
        ] {
            let e = build_genesis(
                &fixture().to_string(),
                std::slice::from_ref(&p),
                &inputs(),
                BuildMode::Rehearsal,
                None,
                bad,
            )
            .expect_err("gated")
            .to_string();
            assert!(e.contains("code-account value-transfer"), "{bad:?}: {e}");
        }
        assert!(code_account_transfers_pass(TRANSFERS_PASS));
        build_genesis(
            &fixture().to_string(),
            &[p],
            &inputs(),
            BuildMode::Rehearsal,
            None,
            Some(TRANSFERS_PASS),
        )
        .expect("a PASS admits the funded bucket holders");
        // A config with no funded contract needs no result.
        let mut cfg = build(&fixture()).expect("tok1b builds");
        for a in cfg.accounts.iter_mut().filter(|a| a.code.is_some()) {
            a.balance = U256::zero();
        }
        check_code_account_transfer_gate(&cfg, None).expect("nothing funded, nothing gated");
    }

    // ── code accounts: keep list, bucket holders, the Arachnid factory (TOK-CEREMONY F1) ──

    fn with_account(mut v: Value, acct: Value) -> Value {
        let accts = v["accounts"].as_array_mut().expect("accounts");
        accts.push(acct);
        accts.sort_by(|a, b| {
            a["address"]
                .as_str()
                .unwrap_or_default()
                .cmp(b["address"].as_str().unwrap_or_default())
        });
        v
    }

    const BOOK_AT: &str = "0x00000000000000000000000000000000000000c0";

    #[test]
    fn a_prague_system_predeploy_is_refused() {
        // EIP-2935 history storage, as an anvil (foundry 1.9.0, Prague) dump carries it.
        let v = with_account(
            fixture(),
            json!({"address": "0x0000f90827f1c53a10cb7a02335b175320002935",
                "balance": "0x0", "nonce": 1, "code": "0x3373fffffffffffffffffffffffffffffffffffffffe14"}),
        );
        assert!(
            err(&v).contains("no system predeploys"),
            "a system predeploy must be refused: {}",
            err(&v)
        );
    }

    #[test]
    fn a_keep_list_book_entry_builds() {
        let mut v = with_account(
            fixture(),
            json!({"address": BOOK_AT, "balance": "0x0", "nonce": 1, "code": "0x6080"}),
        );
        v["contracts"] = json!({"SbtGovernor": BOOK_AT});
        build(&v).expect("a keep-list contract builds");
    }

    #[test]
    fn an_unbooked_contract_is_refused() {
        let v = with_account(
            fixture(),
            json!({"address": BOOK_AT, "balance": "0x0", "nonce": 1, "code": "0x6080"}),
        );
        assert!(err(&v).contains("neither a bucket holder"), "{}", err(&v));
    }

    #[test]
    fn a_book_entry_off_the_keep_list_is_refused() {
        let mut v = with_account(
            fixture(),
            json!({"address": BOOK_AT, "balance": "0x0", "nonce": 1, "code": "0x6080"}),
        );
        v["contracts"] = json!({"TreasuryGovernor": BOOK_AT});
        assert!(
            err(&v).contains("not on the block-0 keep list"),
            "{}",
            err(&v)
        );
        v["contracts"] = json!({"MembershipStakeVault": BOOK_AT});
        assert!(
            err(&v).contains("not on the block-0 keep list"),
            "{}",
            err(&v)
        );
    }

    #[test]
    fn a_book_entry_without_code_or_at_zero_is_refused() {
        let mut v = fixture();
        v["contracts"] = json!({"SbtGovernor": BOOK_AT});
        assert!(err(&v).contains("no code"), "{}", err(&v));
        v["contracts"] = json!({"SbtGovernor": format!("0x{}", "00".repeat(20))});
        assert!(err(&v).contains("the zero address"), "{}", err(&v));
    }

    #[test]
    fn the_arachnid_factory_must_carry_its_pinned_runtime() {
        let mut v = fixture();
        for a in v["accounts"].as_array_mut().expect("accounts") {
            if a["address"] == "0x4e59b44847b379578588920ca78fbf26c0b4956c" {
                a["code"] = json!("0x7fff");
            }
        }
        assert!(err(&v).contains("pinned runtime"), "{}", err(&v));
    }

    #[test]
    fn the_keep_list_is_the_lead_decision() {
        assert_eq!(KEEP_LIST.len(), 26);
        let unique: HashSet<&str> = KEEP_LIST.iter().copied().collect();
        assert_eq!(unique.len(), 26, "no name twice");
        for out in [
            "TreasuryGovernor",
            "LoRAFactory",
            "IPFSIncentives",
            "ComputeMarketplace",
            "ComputePool",
            "ComputeVerifier",
            "ModelMarketplace",
            "NematocystSlashing",
            "X402Paywall",
            "BulkComputeGateway",
            "CitrateMemberSBT",
            "MemberBond",
            "MembershipStakeVault",
            "MembershipStakeVaultImpl",
            "ValidatorRegistry",
        ] {
            assert!(!KEEP_LIST.contains(&out), "{out} is not a block-0 contract");
        }
    }

    // ── STATE-ROOT RULE (process-wide activation: runs in a child of this test binary) ──

    const ROOT_CHILD_ENV: &str = "CITRATE_ECON_TOK1B_ROOT_CHILD";

    #[test]
    fn block_0_is_rooted_under_the_rule_the_node_runs_after_it() {
        let exe = std::env::current_exe().expect("test binary");
        let out = std::process::Command::new(exe)
            .args([
                "tok1b::tests::state_root_rule_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ROOT_CHILD_ENV, "1")
            .env_remove(citrate_execution::mpt_state_root::MPT_STATE_ROOT_ENV)
            .output()
            .expect("spawn child");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "the TOK1B state-root rule check failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn state_root_rule_child() {
        use citrate_execution::executor::Executor;
        use citrate_execution::mpt_state_root::set_mpt_state_root_height;
        use citrate_execution::state::state_db::StateDB;
        use std::sync::Arc;
        if std::env::var(ROOT_CHILD_ENV).is_err() {
            return;
        }
        let cfg = build(&fixture()).expect("tok1b builds");
        assert!(is_tok1b_config(&cfg));
        let seed = |h: Option<u64>| {
            set_mpt_state_root_height(h);
            let ex = Arc::new(Executor::with_chain_id(
                Arc::new(StateDB::new()),
                cfg.chain_id,
            ));
            crate::genesis::initialize_shared_genesis_state(&ex, &cfg).map(|r| (ex, r))
        };
        // Refused under any schedule but MPT from 0 (legacy, or MPT only from block 1).
        for h in [None, Some(1)] {
            let e = seed(h).err().expect("refused").to_string();
            assert!(e.contains("MPT state root rule from block 0"), "{h:?}: {e}");
        }
        // Under the node's rule for this genesis (MPT from 0), the empty block 1 the node
        // computes next keeps block 0's root: one rule for block 0 and every block after it.
        let (ex, r0) = seed(Some(0)).expect("builds under MPT from 0");
        let mut seen = U256::zero();
        for a in &cfg.accounts {
            assert_eq!(
                ex.get_balance(&a.address),
                a.balance,
                "block 0 seeds the bucket balances"
            );
            seen += a.balance;
        }
        assert_eq!(seen + cfg.mining_pool_max, U256::from(MAX_SUPPLY_GRAINS));
        ex.state_db().set_root_height(1);
        let r1 = *ex.state_db().get_root_hash().expect("root").as_bytes();
        assert_eq!(
            r0, r1,
            "block 1 over an unchanged state must keep block 0's root"
        );
        set_mpt_state_root_height(None);
    }
}
