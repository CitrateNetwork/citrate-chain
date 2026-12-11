//! The TOK1B genesis profile (GEN-S1 N1-1): block 0 from ceremony state, checked
//! against `economics/salt-economics.toml`.
//!
//! Like r1006 ("genesis from ceremony state"), the contract ceremony (the chain#461/#463
//! builder, genesis_ceremony.sh) runs on a private devnet and its post-ceremony state is
//! dumped into an allocation file (`tok1b-genesis-alloc/4`). That file also names, by
//! neutral bucket identifier, the block-0 contract holding each genesis bucket (its
//! CREATE2 address from the ceremony book). [`config_from_alloc`] turns it into a
//! [`GenesisConfig`] and refuses any allocation that is not the TOK1B distribution
//! exactly (white paper v0.4 G.2; GenesisCheck.tla INV_S1, INV_S2, INV_T2):
//!
//! * every bucket of [`crate::generated::ALLOCATION`] except the emission pool has a
//!   distinct holder that holds exactly its bucket's grains, and is one of two kinds (owner
//!   decision 2026-12-08T15:30Z: every protocol- and company-owned account and contract is
//!   predetermined and live in block 0): the protocol contract the allow-list names for that
//!   bucket ([`crate::tok1b_block0::PROTOCOL_HOLDERS`]: the `Treasury` and the
//!   `NodeGrantPool` hold their own buckets), or a hybrid post-quantum smart account (a
//!   `PQAccount` clone the block-0 `PQAccountFactory` places at its CREATE2 address, never a
//!   key; GenesisCheck PQ-HOLDERS, [`crate::tok1b_pq`]) for every company bucket;
//! * no other account holds any SALT, and a codeless account other than the emission account
//!   carries no storage;
//! * every block-0 book contract runs reviewed code (a compiled code pin,
//!   [`crate::tok1b_block0`]), and the builder refuses unless the ceremony book's GenesisCheck
//!   passed over these exact allocation bytes (configs, bindings, seals, immutables);
//! * the emission pool is protocol-held: the fixed system account
//!   [`EMISSION_POOL_ADDRESS`] (no code, no key, not chosen by the alloc) holds exactly its
//!   grains, and the node's emission debits it, never mints (TOK-EMIT E1, X4). Nothing is
//!   left to mint (`mining_pool_max` is zero), so block 0 holds exactly
//!   `MAX_SUPPLY_GRAINS`;
//! * the chain id is the generated `GENESIS_CHAIN_ID`;
//! * no block-0 code calls the BN254 precompiles 0x06-0x08 or is the Semaphore Groth16
//!   verifier (B21, ADR G1: pairing-curve proofs carry no soundness in block 0; no override);
//! * every account with code is a bucket holder, an entry of the allocation's `contracts`
//!   book whose name is on the block-0 keep list ([`KEEP_LIST`], lead decision 2026-11-30
//!   08:04Z, B21 G1/G2 and B22 amendments), or the Arachnid factory with its pinned runtime. Anything else is refused,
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
/// Version 2 (B22): adds the `pq_accounts` section PQ-HOLDERS reads. Version 3 (owner round 6
/// item 5): adds the `team_vesting` section (the TEAM_VESTING wallet's beneficiary and start).
/// Version 4 (REVIEWER-H 84ead25b): adds the `immutables` section (the book value of every
/// masked immutable) and the `validators` section (each block-0 key set with its ML-DSA-65
/// proof of possession). Earlier versions are refused.
pub const ALLOC_FORMAT: &str = "tok1b-genesis-alloc/4";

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
    /// The block-0 contract set the ceremony committed to: `soak` or `final` ([`KeepProfile`];
    /// lead decision 2026-12-09T09:18Z item 1). Required and never inferred.
    #[serde(default)]
    keep_profile: Option<String>,
    /// Neutral bucket identifier -> the block-0 contract holding it (every bucket except
    /// the emission pool, whose holder is [`EMISSION_POOL_ADDRESS`]).
    buckets: BTreeMap<String, String>,
    /// The block-0 book (X22 names): keep-list name -> address. Every code account that is
    /// not a bucket holder or the Arachnid factory must be here.
    #[serde(default)]
    contracts: BTreeMap<String, String>,
    /// Holder address -> its committed `PQAccount` config and CREATE2 user salt (B22
    /// PQ-HOLDERS). Every funded address except the emission account and the allow-listed
    /// protocol contracts must be here.
    pq_accounts: BTreeMap<String, crate::tok1b_pq::BookPqAccount>,
    /// The TEAM_VESTING wallet's book entry (beneficiary, start).
    team_vesting: crate::tok1b_block0::BookTeamVesting,
    /// Book name -> immutable name -> the ceremony book's value for that masked word.
    #[serde(default)]
    immutables: crate::tok1b_block0::BookImmutables,
    /// The block-0 validator key sets with their ML-DSA-65 PoPs (empty when the registry
    /// holds no key set at block 0).
    #[serde(default)]
    validators: Vec<crate::tok1b_validators::BookValidator>,
    /// Grains of TREASURY deposited in the EntryPoint for the booked Paymaster (owner round 7
    /// item 8b; a ceremony input, decimal). Required exactly when a Paymaster is booked.
    #[serde(default)]
    paymaster_deposit: Option<String>,
    /// Block 0's timestamp (unix seconds): the node stamps block 0 with it (GENESIS-NODE T-1).
    genesis_timestamp: u64,
    /// The planned go time (unix seconds): block 0 is never later, or producers would wait.
    go_time: u64,
    accounts: Vec<AllocAccount>,
}

/// The block-0 keep list (LEAD DECISION 2026-11-30 08:04Z, crosswalk X22): the TOK1B set,
/// the V060GenesisSpec set, ModelRegistry and InferenceRouter, amended for B21/B22
/// (2026-12-08): the Semaphore `SemaphoreVerifier` and `CitrateMembershipVerifier` are out
/// (ADR G1, owner-approved), `CitrateMembershipVerifierV2` (STARK, precompile 0x0131) is in
/// (G2), and so are the `PQAccount` implementation, the `PQAccountFactory` and the ERC-4337
/// v0.7 `EntryPoint` (owner policy addendum: every allocation in a hybrid PQAccount; round 3
/// item 1: the factory and the EntryPoint are the only targets of a bootstrap EOA). The same
/// list as contracts/script/lib/Tok1bBlock0Book.sol (chain#566), whose GenesisCheck also
/// asserts the exact equality; this builder refuses anything outside it. `SenderCreator` is the
/// EntryPoint v0.7 constructor's child, booked explicitly at CREATE(EntryPoint, 1) with a pinned
/// runtime (lead decision D, 2026-12-08); there is no generic child-contract rule.
pub const KEEP_LIST: [&str; 36] = [
    "AttestorRegistry",
    "CitrateMembershipVerifierV2",
    "ValidatorRegistryV2",
    "MemberSBTv2",
    "PrivilegedSunset",
    "SbtGovernor",
    "Treasury",
    "Burner",
    "NodeGrantPool",
    "TeamVesting",
    "StakingTiers",
    "GovernedParameters",
    "FeeRouter",
    "EmergencyPause",
    "PQAccount",
    "PQAccountFactory",
    "EntryPoint",
    "SenderCreator",
    "Paymaster",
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
    // Owner round 8 (2026-12-09T16:55:19Z): the soak is the full system. The six V060
    // contracts' block-0 dependencies (lead decisions 2026-12-09): the OZ TimelockController
    // their governance routes through (proposer/executor = SbtGovernor, canceller =
    // GuardianCancellerV2, no admin), the FederatedRoundLedger (CUTOVER G-7; FLRoundVerifier),
    // GuardianRecoveryModule v1 (GuardianRecoveryModuleV2), OrganizationSBT (OrgBudgets) and
    // AgentSBT (WorkAttestations).
    "GovernanceTimelock",
    "FederatedRoundLedger",
    "GuardianRecoveryModule",
    "OrganizationSBT",
    "AgentSBT",
];

/// Contracts on [`KEEP_LIST`] left out of the SOAK block 0. Empty since owner round 8
/// (2026-12-09T16:55:19Z: the soak is the full system), which superseded the 09:18Z exclusion
/// of six V060 contracts. The profile switch stays explicit; today soak == final.
pub const SOAK_EXCLUDED: [&str; 0] = [];

/// Which block-0 contract set the ceremony book commits to: its `keep_profile`, `soak` or
/// `final`, written explicitly by the ceremony and never inferred from what is booked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepProfile {
    /// The soak genesis: [`KEEP_LIST`] without [`SOAK_EXCLUDED`] (all 36 since owner round 8).
    Soak,
    /// The final genesis: the whole [`KEEP_LIST`] (36 names).
    Final,
}

impl KeepProfile {
    /// The book's `keep_profile`: exactly `soak` or `final`; absent or anything else refused.
    fn from_book(v: Option<&str>) -> Result<Self, GenesisError> {
        match v {
            Some("soak") => Ok(KeepProfile::Soak),
            Some("final") => Ok(KeepProfile::Final),
            other => Err(invalid(format!(
                "keep_profile {other:?}: the ceremony book must say \"soak\" or \"final\" \
                 (never inferred from what is booked)"
            ))),
        }
    }

    /// The book names this profile allows, in [`KEEP_LIST`] order.
    pub fn keep_list(self) -> Vec<&'static str> {
        KEEP_LIST
            .iter()
            .copied()
            .filter(|n| self == KeepProfile::Final || !SOAK_EXCLUDED.contains(n))
            .collect()
    }
}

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
/// (`tok1b-genesis-alloc/4`). Fails closed on anything that is not the generated
/// distribution exactly (see the module docs).
pub fn config_from_alloc(alloc_json: &str) -> Result<GenesisConfig, GenesisError> {
    config_from_alloc_pinned(alloc_json, &crate::tok1b_block0::BLOCK0_PINS)
}

/// [`config_from_alloc`] against the block-0 code pins `pins` (the compiled
/// [`crate::tok1b_block0::BLOCK0_PINS`] outside unit tests).
fn config_from_alloc_pinned(
    alloc_json: &str,
    pins: &crate::tok1b_block0::Block0Pins<'_>,
) -> Result<GenesisConfig, GenesisError> {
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
    let keep = KeepProfile::from_book(f.keep_profile.as_deref())?;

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

    // Bucket holders: exactly the generated buckets other than the emission pool. A bucket on
    // the protocol allow-list is held by the book's contract of that name (owner decision
    // 2026-12-08T15:30Z); every other bucket by a PQAccount (checked below).
    let mut holders: HashMap<Address, &str> = HashMap::new();
    let mut protocol_held: Vec<[u8; 20]> = Vec::new();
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
        if let Some(p) = crate::tok1b_block0::protocol_holder_of(id) {
            let booked = f
                .contracts
                .get(p.book_name)
                .map(|b| address(b))
                .transpose()?;
            if booked != Some(h) {
                return Err(invalid(format!(
                    "bucket {id}: must be held by the block-0 {} contract (protocol allow-list)",
                    p.book_name
                )));
            }
            protocol_held.push(h.0);
        } else if f
            .contracts
            .values()
            .any(|b| address(b).is_ok_and(|x| x == h))
        {
            return Err(invalid(format!(
                "bucket {id}: a protocol contract that is not on the allow-list for it holds it \
                 (company buckets sit in hybrid PQAccounts)"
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

    // Committed PQAccounts that hold no SALT: a protocol contract's beneficiary (code accounts
    // allowed in block 0, checked by PQ-HOLDERS).
    let beneficiary_labels: Vec<&str> =
        std::iter::once(crate::tok1b_block0::TEAM_VESTING_BENEFICIARY_LABEL)
            .chain(crate::tok1b_block0::ROLE_LABELS.iter().copied())
            .chain(crate::tok1b_block0::PRODUCER_LABELS.iter().copied())
            .collect();
    let mut holder_set: HashSet<Address> = holders.keys().copied().collect();
    for (a, e) in &f.pq_accounts {
        if beneficiary_labels.contains(&e.label.as_str()) {
            holder_set.insert(address(a)?);
        }
    }

    // Owner round 7 item 8b: the paymaster's genesis deposit is carved from TREASURY into the
    // EntryPoint, bound three ways: the book's D == the EntryPoint's balance == its recorded
    // deposits[paymaster].deposit, and Treasury holds TREASURY - D.
    let pm_entry = match (
        f.contracts.get(crate::tok1b_block0::BOOK_PAYMASTER),
        f.paymaster_deposit.as_deref(),
    ) {
        (None, None) => None,
        (Some(pm), Some(d)) => {
            let pm = address(pm)?;
            let ep = f
                .contracts
                .get(crate::tok1b_pq::BOOK_ENTRY_POINT)
                .map(|a| address(a))
                .transpose()?
                .ok_or_else(|| invalid("a Paymaster is booked without an EntryPoint"))?;
            let d = U256::from_dec_str(d).map_err(|_| invalid("paymaster deposit: not decimal"))?;
            if d.is_zero() {
                return Err(invalid(
                    "paymaster deposit: zero (the block-0 paymaster is funded)",
                ));
            }
            if d > U256::from(crate::tok1b_block0::PAYMASTER_DEPOSIT_MAX_GRAINS) {
                return Err(invalid(
                    "paymaster deposit: above the cap PAYMASTER_DEPOSIT_MAX_GRAINS (1,000,000 SALT)",
                ));
            }
            let ep_acct = accounts
                .iter()
                .find(|a| a.address == ep)
                .ok_or_else(|| invalid("the EntryPoint is not in the alloc"))?;
            let slot = crate::tok1b_block0::entry_point_deposit_slot(&pm.0);
            let recorded = ep_acct
                .storage
                .iter()
                .find(|(k, _)| *k == slot)
                .map(|(_, v)| U256::from_big_endian(v))
                .unwrap_or_default();
            if ep_acct.balance != d || recorded != d {
                return Err(invalid(
                    "paymaster deposit: the book, the EntryPoint balance and deposits[paymaster] \
                     must all equal D",
                ));
            }
            Some((ep, d))
        }
        _ => {
            return Err(invalid(
                "paymaster deposit: given exactly when a Paymaster is booked",
            ))
        }
    };

    let emission =
        U256::from(bucket_grains(EMISSION_BUCKET).ok_or_else(|| invalid("no emission bucket"))?);
    let mut held = U256::zero();
    let mut held_by: BTreeMap<[u8; 20], String> = BTreeMap::new();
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
                let mut want =
                    U256::from(bucket_grains(id).ok_or_else(|| invalid(format!("bucket {id}")))?);
                if id == "TREASURY" {
                    if let Some((_, d)) = pm_entry {
                        want = want.checked_sub(d).ok_or_else(|| {
                            invalid("paymaster deposit: larger than the TREASURY bucket")
                        })?;
                    }
                }
                if acct.balance != want {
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
                if !protocol_held.contains(&acct.address.0) {
                    held_by.insert(acct.address.0, (*id).to_string());
                }
                held = held
                    .checked_add(acct.balance)
                    .ok_or(GenesisError::ExceedsSupply)?;
            }
            None if pm_entry.is_some_and(|(ep, d)| ep == acct.address && acct.balance == d) => {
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
    check_code_accounts(&f, keep, &accounts, &holder_set)?;
    crate::tok1b_block0::check_codeless_storage(&accounts, &EMISSION_POOL_ADDRESS.0)?;
    let immutables = crate::tok1b_block0::check_book_code(
        &f.contracts,
        &accounts,
        pins.contracts,
        &[
            crate::tok1b_pq::BOOK_IMPLEMENTATION,
            crate::tok1b_pq::BOOK_FACTORY,
        ],
    )?;
    let pq_label_address = |l: &str| -> Result<[u8; 20], GenesisError> {
        let mut hits = f.pq_accounts.iter().filter(|(_, e)| e.label == l);
        match (hits.next(), hits.next()) {
            (Some((a, _)), None) => Ok(address(a)?.0),
            _ => Err(invalid(format!(
                "immutables: pq_account {l:?} is not exactly one committed PQAccount"
            ))),
        }
    };
    let chain_id = u64::try_from(GENESIS_CHAIN_ID).map_err(|_| invalid("chain id"))?;
    crate::tok1b_block0::check_book_immutables(
        &f.contracts,
        &f.immutables,
        &immutables,
        &pq_label_address,
        &accounts,
        chain_id,
    )?;
    // GENESIS-NODE T-1: block 0's time is the book's, at or before go time, and never before a
    // block-0 contract's own ceremony deploy time (a `deployedAt` immutable).
    if f.genesis_timestamp == 0 {
        return Err(invalid("genesis_timestamp is zero"));
    }
    if f.genesis_timestamp > f.go_time {
        return Err(invalid(format!(
            "genesis_timestamp {} is after go time {} (producers would wait for block 0's time)",
            f.genesis_timestamp, f.go_time
        )));
    }
    for (c, vals) in &immutables {
        if let Some(w) = vals.get("deployedAt") {
            let t = U256::from_big_endian(w);
            if t > U256::from(f.genesis_timestamp) {
                return Err(invalid(format!(
                    "{c}: deployedAt {t} is after genesis_timestamp {} (block 0 cannot predate \
                     its own ceremony)",
                    f.genesis_timestamp
                )));
            }
        }
    }
    let label_of = |a: &[u8; 20]| {
        f.pq_accounts
            .get(&format!("0x{}", hex::encode(a)))
            .map(|e| e.label.clone())
    };
    crate::tok1b_block0::check_team_vesting(
        &f.contracts,
        &f.team_vesting,
        &immutables,
        &accounts,
        &label_of,
    )?;
    let mut exempt = protocol_held;
    exempt.push(EMISSION_POOL_ADDRESS.0);
    if let Some((ep, _)) = pm_entry {
        // Funded only with the verified paymaster deposit (checked above).
        exempt.push(ep.0);
    }
    crate::tok1b_pq::check_pq_holders(
        &f.contracts,
        &f.pq_accounts,
        &held_by,
        &accounts,
        &exempt,
        &beneficiary_labels,
        &pins.pq,
    )?;
    crate::tok1b_pq::check_registry_sealed(&f.contracts, &accounts)?;
    let registry = f
        .contracts
        .get(crate::tok1b_pq::BOOK_VALIDATOR_REGISTRY)
        .map(|a| address(a))
        .transpose()?
        .ok_or_else(|| invalid("the block-0 book has no ValidatorRegistryV2"))?;
    crate::tok1b_validators::check_validators(&f.validators, &registry.0, chain_id, &accounts)?;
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

/// Every account with code is a bucket holder, a `contracts` book entry on the profile's keep
/// list ([`KeepProfile::keep_list`]), or the Arachnid factory with its pinned runtime; every
/// book entry is a distinct account with code in the alloc. A soak book naming one of
/// [`SOAK_EXCLUDED`] is refused, so the six have no code in a soak block 0.
fn check_code_accounts(
    f: &AllocFile,
    keep: KeepProfile,
    accounts: &[GenesisAccount],
    holders: &HashSet<Address>,
) -> Result<(), GenesisError> {
    use crate::genesis::{
        ARACHNID_DETERMINISTIC_DEPLOYER_ADDRESS as ARACHNID,
        ARACHNID_DETERMINISTIC_DEPLOYER_BYTECODE as ARACHNID_CODE,
    };
    let mut book: HashMap<Address, &str> = HashMap::new();
    let allowed = keep.keep_list();
    for (name, a) in &f.contracts {
        if keep == KeepProfile::Soak && SOAK_EXCLUDED.contains(&name.as_str()) {
            return Err(invalid(format!(
                "contract {name} is excluded from the soak block 0 (no ceremony phase; lead \
                 decision 2026-12-09T09:18Z)"
            )));
        }
        if !allowed.contains(&name.as_str()) {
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
    if let Some(sc) = f.contracts.get(crate::tok1b_block0::BOOK_SENDER_CREATOR) {
        let ep = f
            .contracts
            .get(crate::tok1b_pq::BOOK_ENTRY_POINT)
            .map(|a| address(a))
            .transpose()?
            .ok_or_else(|| invalid("SenderCreator is booked without an EntryPoint"))?;
        if address(sc)?.0 != crate::tok1b_block0::create_address(&ep.0, 1) {
            return Err(invalid(
                "SenderCreator: not the EntryPoint's first CREATE child (CREATE(EntryPoint, 1))",
            ));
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
            crate::tok1b_block0::check_arachnid_storage(std::slice::from_ref(acct), &ARACHNID.0)?;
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

/// A ceremony genesis carries the whole block-0 set of its profile: its book (`contracts`)
/// names exactly [`KeepProfile::keep_list`] (36 for both since owner round 8), no more and no
/// fewer (REVIEWER-H 84ead25b; lead 2026-12-09T09:18Z; a rehearsal may book a subset).
fn check_book_is_keep_list(alloc_json: &str) -> Result<(), GenesisError> {
    let v: serde_json::Value =
        serde_json::from_str(alloc_json).map_err(|e| invalid(format!("parse: {e}")))?;
    let keep = KeepProfile::from_book(v.get("keep_profile").and_then(|p| p.as_str()))?;
    let want = keep.keep_list();
    let booked: HashSet<&str> = v
        .get("contracts")
        .and_then(|c| c.as_object())
        .map(|m| m.keys().map(String::as_str).collect())
        .unwrap_or_default();
    if let Some(missing) = want.iter().find(|n| !booked.contains(**n)) {
        return Err(invalid(format!(
            "a ceremony genesis books the whole {keep:?} keep list: {missing} is missing"
        )));
    }
    if booked.len() != want.len() {
        return Err(invalid("a ceremony genesis books exactly the keep list"));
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
    inputs: &crate::tok1b_inputs::CeremonyInputs,
    mode: BuildMode,
    transfers_result: Option<&str>,
    genesis_check_result: Option<&str>,
) -> Result<GenesisConfig, GenesisError> {
    build_genesis_pinned(
        alloc_json,
        prior,
        inputs,
        mode,
        transfers_result,
        genesis_check_result,
        &crate::tok1b_block0::BLOCK0_PINS,
    )
}

/// [`build_genesis`] against the block-0 code pins `pins`.
fn build_genesis_pinned(
    alloc_json: &str,
    prior: &[crate::nonce_floor::PriorChainSnapshot],
    inputs: &crate::tok1b_inputs::CeremonyInputs,
    mode: BuildMode,
    transfers_result: Option<&str>,
    genesis_check_result: Option<&str>,
    pins: &crate::tok1b_block0::Block0Pins<'_>,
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
    let mut cfg = config_from_alloc_pinned(alloc_json, pins)?;
    if mode == BuildMode::Ceremony {
        check_book_is_keep_list(alloc_json)?;
    }
    {
        let book: BTreeMap<String, String> = serde_json::from_str::<serde_json::Value>(alloc_json)
            .ok()
            .and_then(|v| v.get("contracts").cloned())
            .and_then(|c| serde_json::from_value(c).ok())
            .unwrap_or_default();
        crate::tok1b_block0::check_floor_bounds(
            &book,
            &cfg.accounts,
            inputs.topup_trigger_floor_bounds(),
        )?;
    }
    crate::tok1b_block0::check_genesis_check_result(
        alloc_json,
        genesis_check_result,
        &crate::tok1b_block0::alloc_state_root(&cfg.accounts),
    )?;
    check_no_bn254_verifier(&cfg)?;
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
    transfers_result: Option<&str>,
    genesis_check_result: Option<&str>,
) -> Result<GenesisConfig, GenesisError> {
    let inputs = crate::tok1b_inputs::CeremonyInputs::read(&|k| std::env::var(k).ok())?;
    build_genesis(
        alloc_json,
        prior,
        &inputs,
        mode,
        transfers_result,
        genesis_check_result,
    )
}

/// The code-account value-transfer suite's PASS, the input the compiled genesis gives the
/// builder's transfer gate: the network cut's byte-for-byte copy of
/// `consensus/tok1b-code-account-transfers.result` in the crate's assets (the consensus source
/// set; `network_cut.py check` and CI refuse a copy that differs from the committed result).
pub const CODE_ACCOUNT_TRANSFERS_RESULT: &str =
    include_str!("../assets/tok1b/code-account-transfers.result");

/// The ceremony inputs the network cut's allocation was built with, read back from its block 0:
/// the top-up trigger floor bounds are public GovernedParameters state once the ceremony is
/// over ([`crate::tok1b_block0::floor_bounds_in_block0`]), and the backstop is the owner's
/// fixed value. Refuses an allocation whose book holds no readable bounds.
pub fn compiled_ceremony_inputs(
    alloc_json: &str,
) -> Result<crate::tok1b_inputs::CeremonyInputs, GenesisError> {
    use crate::tok1b_inputs as ti;
    let cfg = config_from_alloc(alloc_json)?;
    let book: BTreeMap<String, String> = serde_json::from_str::<serde_json::Value>(alloc_json)
        .ok()
        .and_then(|v| v.get("contracts").cloned())
        .and_then(|c| serde_json::from_value(c).ok())
        .unwrap_or_default();
    let (low, high) = crate::tok1b_block0::floor_bounds_in_block0(&book, &cfg.accounts)
        .ok_or_else(|| invalid("the compiled allocation holds no top-up trigger floor bounds"))?;
    let backstop = ti::OWNER_MAINNET_BACKSTOP_TIMESTAMP.to_string();
    let (low, high) = (low.to_string(), high.to_string());
    ti::CeremonyInputs::read(&|k| {
        if k == ti::EMISSION_TOPUP_TRIGGER_FLOOR_MIN.env {
            Some(low.clone())
        } else if k == ti::EMISSION_TOPUP_TRIGGER_FLOOR_MAX.env {
            Some(high.clone())
        } else if k == ti::GENESIS_MAINNET_BACKSTOP_TIMESTAMP.env {
            Some(backstop.clone())
        } else {
            None
        }
    })
}

/// The network cut's TOK1B genesis configuration: the embedded block-0 inputs
/// ([`crate::tok1b_cut`]: the allocation, its GenesisCheck PASS and every earlier-genesis
/// nonce-floor snapshot) through the ONE builder in Ceremony mode, with the code-account
/// transfers PASS and the ceremony inputs read back from block 0 ([`compiled_ceremony_inputs`]).
/// The node pins the block-0 hash it seeds from this against
/// `citrate_consensus::tok1b_cut::GENESIS` and refuses a mismatch.
pub fn compiled_genesis_config() -> Result<GenesisConfig, GenesisError> {
    let alloc = crate::tok1b_cut::ALLOC_JSON;
    let prior = crate::tok1b_cut::PRIOR_SNAPSHOTS
        .iter()
        .map(|s| {
            serde_json::from_str::<crate::nonce_floor::PriorChainSnapshot>(s)
                .map_err(|e| invalid(format!("compiled prior snapshot: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let inputs = compiled_ceremony_inputs(alloc)?;
    build_genesis(
        alloc,
        &prior,
        &inputs,
        BuildMode::Ceremony,
        Some(CODE_ACCOUNT_TRANSFERS_RESULT),
        Some(crate::tok1b_cut::GENESIS_CHECK_RESULT),
    )
}

/// Block 0's timestamp from the allocation's book (`genesis_timestamp`), for the node path
/// (GENESIS-NODE T-1). The allocation is checked in full first.
pub fn genesis_timestamp(alloc_json: &str) -> Result<u64, GenesisError> {
    genesis_timestamp_pinned(alloc_json, &crate::tok1b_block0::BLOCK0_PINS)
}

fn genesis_timestamp_pinned(
    alloc_json: &str,
    pins: &crate::tok1b_block0::Block0Pins<'_>,
) -> Result<u64, GenesisError> {
    config_from_alloc_pinned(alloc_json, pins)?;
    let f: AllocFile =
        serde_json::from_str(alloc_json).map_err(|e| invalid(format!("parse: {e}")))?;
    Ok(f.genesis_timestamp)
}

/// The per-genesis tables (B21/B22 genesis cut, lead decision 2026-12-08T14:12:13Z) for the
/// block 0 that `alloc_json` describes, whose block-0 hash is `genesis_hash` (the N1-4 hash
/// command's output). The allocation is checked in full first (PQ-HOLDERS included).
pub fn genesis_tables(
    alloc_json: &str,
    genesis_hash: [u8; 32],
) -> Result<crate::tok1b_pq::Tok1bGenesisTables, GenesisError> {
    genesis_tables_pinned(alloc_json, genesis_hash, &crate::tok1b_block0::BLOCK0_PINS)
}

fn genesis_tables_pinned(
    alloc_json: &str,
    genesis_hash: [u8; 32],
    pins: &crate::tok1b_block0::Block0Pins<'_>,
) -> Result<crate::tok1b_pq::Tok1bGenesisTables, GenesisError> {
    let cfg = config_from_alloc_pinned(alloc_json, pins)?;
    let f: AllocFile =
        serde_json::from_str(alloc_json).map_err(|e| invalid(format!("parse: {e}")))?;
    let mut coinbases = Vec::with_capacity(crate::tok1b_block0::PRODUCER_LABELS.len());
    for label in crate::tok1b_block0::PRODUCER_LABELS {
        let at = f
            .pq_accounts
            .iter()
            .find(|(_, e)| e.label == label)
            .map(|(a, _)| address(a))
            .transpose()?
            .ok_or_else(|| invalid(format!("no {label} coinbase PQAccount")))?;
        coinbases.push(at.0);
    }
    let mut t = crate::tok1b_pq::genesis_tables(
        cfg.chain_id,
        genesis_hash,
        &f.contracts,
        EMISSION_POOL_ADDRESS.0,
    )?;
    t.producer_coinbases = coinbases;
    Ok(t)
}

/// keccak256 of the vendored SemaphoreVerifier's runtime code, compiled with the deploy
/// profile (`[profile.default]`, chain#525 Class C table; no constructor args, no
/// immutables, so it is also its on-chain codehash).
pub const SEMAPHORE_VERIFIER_RUNTIME_KECCAK: [u8; 32] = [
    0xe3, 0xc8, 0x12, 0x55, 0xc5, 0x93, 0xb2, 0x59, 0xb7, 0x98, 0xbd, 0x62, 0x18, 0x69, 0x60, 0x17,
    0x17, 0x37, 0xf2, 0x60, 0x5b, 0x3e, 0xf2, 0xb6, 0x91, 0x18, 0x70, 0xbc, 0x39, 0x10, 0xd9, 0x08,
];

/// The code-account value-transfer suite's result file (TOK-EXEC,
/// core/execution/tests/tok1b_code_account_transfers.rs), at the citrate-chain root:
/// `key=value` lines, `#` comments (the C2-7 result convention).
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

/// B21 / ADR G1 (owner-approved 2026-12-07, lead decision 2026-12-08): no pairing-curve proof
/// carries soundness in the TOK1B block 0, and there is no override (the C2-7 PASS that used
/// to admit the Semaphore verifier is gone; C2-7 still tests EVM equivalence of 0x06-0x08).
/// Refused: any code whose keccak is the vendored SemaphoreVerifier's, any code that
/// STATICCALLs a BN254 precompile ([`calls_bn254_precompile`]), and any code that embeds the
/// address of such a contract (the Semaphore `CitrateMembershipVerifier` keeps its verifier as
/// an immutable).
fn check_no_bn254_verifier(cfg: &GenesisConfig) -> Result<(), GenesisError> {
    bn254_verifier_gate(cfg, &SEMAPHORE_VERIFIER_RUNTIME_KECCAK)
}

/// [`check_no_bn254_verifier`] for the verifier runtime keccak `verifier_runtime_keccak`.
fn bn254_verifier_gate(
    cfg: &GenesisConfig,
    verifier_runtime_keccak: &[u8; 32],
) -> Result<(), GenesisError> {
    use sha3::{Digest, Keccak256};
    let verifiers: Vec<[u8; 20]> = cfg
        .accounts
        .iter()
        .filter(|a| {
            a.code.as_ref().is_some_and(|c| {
                let h: [u8; 32] = Keccak256::digest(c).into();
                h == *verifier_runtime_keccak || calls_bn254_precompile(c)
            })
        })
        .map(|a| a.address.0)
        .collect();
    if let Some(v) = verifiers.first() {
        return Err(invalid(format!(
            "0x{}: block-0 code that is a BN254 (pairing) verifier or calls 0x06-0x08; B21: \
             no pairing-curve proof in block 0 (membership is the STARK verifier on 0x0131)",
            hex::encode(v)
        )));
    }
    if let Some(d) = cfg.accounts.iter().find(|a| {
        a.code.as_ref().is_some_and(|c| {
            verifiers
                .iter()
                .any(|v| !c.is_empty() && c.windows(20).any(|w| w == v.as_slice()))
        })
    }) {
        return Err(invalid(format!(
            "0x{}: block-0 code that embeds a BN254 verifier address (B21)",
            hex::encode(d.address.0)
        )));
    }
    Ok(())
}

/// Whether `code` pushes a BN254 precompile address (0x06 add, 0x07 mul, 0x08 pairing) as a
/// one-byte immediate and executes STATICCALL within the next 16 opcodes: the shape of
/// `staticcall(gas(), 0x08, ...)` under the legacy and via-IR pipelines. Coarse on purpose
/// (fails closed): a false positive refuses the book and shows up in the dry run.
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

    use crate::tok1b_block0::{alloc_sha256, Block0Pins, ContractPin, ImmutableRef};
    use crate::tok1b_pq::{expected_storage, CodePin, PqPins};
    use citrate_wallet_core::pq_account::{
        clone_runtime_code, predict_account_address, AccountConfig, Mode,
    };

    /// Test stand-ins for the block-0 PQAccount implementation and factory runtimes (the
    /// unit tests pin these bytes; the compiled pins are checked against the dry-run runtime
    /// in `the_compiled_pins_are_the_dry_run_runtimes`).
    const IMPL_AT: [u8; 20] = {
        let mut a = [0u8; 20];
        a[19] = 0xc1;
        a
    };
    const FACTORY_AT: [u8; 20] = {
        let mut a = [0u8; 20];
        a[19] = 0xc2;
        a
    };
    const ENTRY_POINT_AT: &str = "0x00000000000000000000000000000000000000c3";
    const VR2_AT: &str = "0x00000000000000000000000000000000000000d1";
    /// isSealed = true at slot 3, byte offset 20 (governor address in the low 20 bytes left 0).
    const VR2_SEALED_WORD: &str =
        "0x0000000000000000000000010000000000000000000000000000000000000000";

    /// PQAccount implementation storage: `_initialized` = true (slot 5, byte 13 = word index 18).
    const IMPL_LOCKED_WORD: &str =
        "0x0000000000000000000000000000000000000100000000000000000000000000";

    fn vr2_slot(n: u8) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[31] = n;
        w
    }
    const IMPL_CODE: &[u8] = b"\x60\x80\x60\x40\x52 PQAccount implementation stand-in";
    const FACTORY_CODE: &[u8] = b"\x60\x80\x60\x40\x52 PQAccountFactory stand-in";
    /// Block-0 protocol contracts holding their own buckets (owner decision 2026-12-08T15:30Z).
    const TREASURY_AT: &str = "0x00000000000000000000000000000000000000e1";
    const NODE_GRANT_POOL_AT: &str = "0x00000000000000000000000000000000000000e2";
    /// Protocol-contract stand-in runtime: PUSH32 <immutable word, an address in its low 20
    /// bytes> at bytes 3..35 (the compiler's immutable slot), the rest fixed. The pin masks it.
    fn protocol_code(tag: u8, immutable: [u8; 20]) -> Vec<u8> {
        let mut c = vec![0x60, 0x80, 0x7f];
        c.extend_from_slice(&[0u8; 12]);
        c.extend_from_slice(&immutable);
        c.extend_from_slice(&[0x50, tag, 0x00]);
        c
    }
    const PROTOCOL_IMMUTABLES: &[ImmutableRef<'static>] = &[ImmutableRef {
        name: "governance",
        offset: 3,
    }];
    /// The TEAM_VESTING wallet: the real `Tok1bTeamVesting` runtime (solc 0.8.36 via-IR, foundry
    /// default profile, compiled on build host 2 at this PR; immutables zeroed as the compiler
    /// emits them) and its `immutableReferences` (AST ids 53418 `_start`, 53420 `_duration`,
    /// 53707 `_cliff`, each a PUSH32 immediate).
    const TEAM_VESTING_RUNTIME_HEX: &str =
        include_str!("../tests/fixtures/tok1b/tok1b_team_vesting_runtime.hex");
    const TEAM_VESTING_REFS: &[ImmutableRef<'static>] = &[
        ImmutableRef {
            name: "_start",
            offset: 389,
        },
        ImmutableRef {
            name: "_cliff",
            offset: 1123,
        },
        ImmutableRef {
            name: "_duration",
            offset: 1190,
        },
        ImmutableRef {
            name: "_duration",
            offset: 1606,
        },
        ImmutableRef {
            name: "_start",
            offset: 1648,
        },
        ImmutableRef {
            name: "_cliff",
            offset: 1696,
        },
        ImmutableRef {
            name: "_start",
            offset: 1894,
        },
        ImmutableRef {
            name: "_duration",
            offset: 1996,
        },
    ];
    const TEAM_VESTING_AT: &str = "0x00000000000000000000000000000000000000e3";
    const VEST_START: u64 = 1_800_000_000;
    /// The block-0 timestamp of the fixtures (before the vesting start, which stays inside
    /// Tok1bTeamVesting): GENESIS-NODE T-1.
    const GENESIS_TS: u64 = 1_797_000_000;

    fn team_vesting_runtime_template() -> Vec<u8> {
        hex::decode(TEAM_VESTING_RUNTIME_HEX.trim()).expect("fixture hex")
    }

    fn word_u128(v: u128) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[16..].copy_from_slice(&v.to_be_bytes());
        w
    }

    /// The deployed TEAM_VESTING runtime for `start`, `duration`, `cliff` (absolute) words.
    fn team_vesting_code(start: u128, duration: u128, cliff_at: u128) -> Vec<u8> {
        let mut c = team_vesting_runtime_template();
        for r in TEAM_VESTING_REFS {
            let v = match r.name {
                "_start" => start,
                "_duration" => duration,
                _ => cliff_at,
            };
            c[r.offset..r.offset + 32].copy_from_slice(&word_u128(v));
        }
        c
    }

    fn vest_seconds() -> u128 {
        crate::generated::TEAM_VESTING_VEST_MONTHS * crate::generated::UNITS_SECONDS_PER_MONTH
    }

    fn cliff_seconds() -> u128 {
        crate::generated::TEAM_VESTING_CLIFF_MONTHS * crate::generated::UNITS_SECONDS_PER_MONTH
    }

    fn good_team_vesting_code() -> Vec<u8> {
        let s = u128::from(VEST_START);
        team_vesting_code(s, vest_seconds(), s + cliff_seconds())
    }
    const STAND_IN_CODE: &[u8] = &[0x60, 0x80];

    fn kk(b: &[u8]) -> [u8; 32] {
        use sha3::{Digest, Keccak256};
        Keccak256::digest(b).into()
    }

    fn pq_pins() -> PqPins {
        PqPins {
            implementation: CodePin {
                len: IMPL_CODE.len(),
                keccak: kk(IMPL_CODE),
            },
            factory: CodePin {
                len: FACTORY_CODE.len(),
                keccak: kk(FACTORY_CODE),
            },
        }
    }

    /// The test pins: the PQAccount pair, the two protocol holders (immutable masked) and the
    /// 0x6080 stand-in for every other keep-list name.
    fn contract_pins() -> Vec<ContractPin<'static>> {
        let protocol = |name: &'static str, tag: u8| ContractPin {
            name,
            len: protocol_code(tag, [0; 20]).len(),
            masked_keccak: kk(&protocol_code(tag, [0; 20])),
            immutables: PROTOCOL_IMMUTABLES,
        };
        let tv = team_vesting_runtime_template();
        let mut v = vec![
            protocol("Treasury", 0xe1),
            protocol("NodeGrantPool", 0xe2),
            ContractPin {
                name: "TeamVesting",
                len: tv.len(),
                masked_keccak: kk(&tv),
                immutables: TEAM_VESTING_REFS,
            },
        ];
        for name in KEEP_LIST {
            if ![
                "Treasury",
                "NodeGrantPool",
                "TeamVesting",
                "PQAccount",
                "PQAccountFactory",
            ]
            .contains(&name)
            {
                v.push(ContractPin {
                    name,
                    len: STAND_IN_CODE.len(),
                    masked_keccak: kk(STAND_IN_CODE),
                    immutables: &[],
                });
            }
        }
        v
    }

    fn pins() -> Block0Pins<'static> {
        Block0Pins {
            pq: pq_pins(),
            contracts: Box::leak(contract_pins().into_boxed_slice()),
        }
    }

    /// A GenesisCheck PASS for exactly `alloc_json` (the ceremony book's check, run over the
    /// allocation; test value).
    fn genesis_check_pass(alloc_json: &str) -> String {
        format!(
            "schema=1\nalloc_sha256={}\nbook_sha256={}\nscript_commit={}\nstate_root=0x{}\nchecks=53\nfailures=0\nresult=PASS\n",
            alloc_sha256(alloc_json),
            crate::tok1b_block0::book_sha256(alloc_json).expect("book"),
            SCRIPT_COMMIT,
            hex::encode(
                raw_state_root(alloc_json)
            )
        )
    }

    /// The block-0 state root of the allocation's raw `accounts` list (no validation: what a
    /// devnet loaded from the file reports, whatever the builder later decides about it).
    fn raw_state_root(alloc_json: &str) -> [u8; 32] {
        let v: Value = serde_json::from_str(alloc_json).expect("json");
        let hx = |s: &str| hex::decode(s.trim_start_matches("0x")).expect("hex");
        let w32 = |s: &str| <[u8; 32]>::try_from(hx(s).as_slice()).expect("word");
        let accounts: Vec<crate::genesis::GenesisAccount> = v["accounts"]
            .as_array()
            .expect("accounts")
            .iter()
            .map(|a| crate::genesis::GenesisAccount {
                address: Address(
                    <[u8; 20]>::try_from(hx(a["address"].as_str().expect("a")).as_slice())
                        .expect("20"),
                ),
                balance: U256::from_str_radix(
                    a["balance"].as_str().expect("b").trim_start_matches("0x"),
                    16,
                )
                .expect("bal"),
                nonce: a["nonce"].as_u64().unwrap_or(0),
                code: a["code"].as_str().map(hx),
                storage: a["storage"]
                    .as_object()
                    .map(|m| {
                        m.iter()
                            .map(|(k, x)| (w32(k), w32(x.as_str().expect("v"))))
                            .collect()
                    })
                    .unwrap_or_default(),
            })
            .collect();
        crate::tok1b_block0::alloc_state_root(&accounts)
    }

    /// A GenesisCheck script commit (test value).
    const SCRIPT_COMMIT: &str = "84ead25b6853e77a367de810eb76c4060d68fc05";

    /// The book binding of the stand-in protocol immutable `governance` = `[tag; 20]`.
    fn governance_binding(tag: u8) -> Value {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(&[tag; 20]);
        json!({"governance": {"word": h(&w)}})
    }

    /// [`fixture`] as a ceremony allocation: `final` inputs and the whole keep list booked
    /// (every name not in the fixture gets the 0x6080 stand-in at its own address).
    fn final_fixture() -> Value {
        let mut v = fixture();
        v["inputs_status"] = json!("final");
        for (i, name) in (0u8..).zip(KEEP_LIST) {
            if v["contracts"].get(name).is_some() {
                continue;
            }
            let at = if name == "SenderCreator" {
                h(&crate::tok1b_block0::create_address(
                    &addr20(ENTRY_POINT_AT),
                    1,
                ))
            } else {
                format!("0xf0{}{i:02x}", "00".repeat(18))
            };
            v["contracts"][name] = json!(at.clone());
            let mut acct = json!({"address": at, "balance": "0x0", "nonce": 1, "code": "0x6080"});
            if name == "GovernedParameters" {
                acct["storage"] = floor_storage(sentinel(), sentinel());
            }
            v["accounts"].as_array_mut().expect("accounts").push(acct);
        }
        sort_accounts(&mut v);
        let pm = v["contracts"]["Paymaster"]
            .as_str()
            .expect("pm")
            .to_string();
        fund_paymaster(&mut v, &pm, 10u128.pow(24));
        v
    }

    fn h(b: &[u8]) -> String {
        format!("0x{}", hex::encode(b))
    }

    /// The genesis-shape config of bucket `label` (owner round 3 + D1, lead 14:12Z): HYBRID,
    /// 3-of-5 signers each a hybrid pair, 3 hybrid guardians 2-of-3, 14-day recovery
    /// timelock. Test keys only.
    fn holder_config(label: &str, i: u8) -> AccountConfig {
        let key = |kind: &str, j: u8| kk(format!("{label}/{kind}/{j}").as_bytes());
        AccountConfig {
            signers: (0..5).map(|j| key("signer", j)).collect(),
            signer_cosigners: (0..5)
                .map(|j| [0x11u8.wrapping_add(i * 5 + j); 20])
                .collect(),
            threshold: 3,
            mode: Mode::Hybrid,
            guardians: (0..3).map(|j| key("guardian", j)).collect(),
            guardian_threshold: 2,
            recovery_delay: 14 * 86_400,
            guardian_cosigners: (0..3)
                .map(|j| [0x81u8.wrapping_add(i * 3 + j); 20])
                .collect(),
        }
        .normalized()
    }

    /// `holder_config` cut to ONE hybrid signer pair, threshold 1 (guardians unchanged).
    fn one_signer_config(label: &str, i: u8) -> AccountConfig {
        let c = holder_config(label, i);
        AccountConfig {
            signers: vec![c.signers[0]],
            signer_cosigners: vec![c.signer_cosigners[0]],
            threshold: 1,
            ..c
        }
        .normalized()
    }

    /// The soak config of a role or producer label (lead decision 2026-12-09, citrate-pqc#30):
    /// `role:InitialAttestor` has one hybrid signer pair; every other label is 3-of-5.
    fn role_config(label: &str, i: u8) -> AccountConfig {
        if [
            "role:InitialAttestor",
            "role:FLCoordinator",
            "role:FLCommitter",
        ]
        .contains(&label)
        {
            one_signer_config(label, i)
        } else {
            holder_config(label, i)
        }
    }

    fn book_config(c: &AccountConfig) -> Value {
        json!({
            "signers": c.signers.iter().map(|x| h(x)).collect::<Vec<_>>(),
            "signer_cosigners": c.signer_cosigners.iter().map(|x| h(x)).collect::<Vec<_>>(),
            "threshold": c.threshold,
            "mode": if c.mode == Mode::Hybrid { "hybrid" } else { "pq_only" },
            "guardians": c.guardians.iter().map(|x| h(x)).collect::<Vec<_>>(),
            "guardian_threshold": c.guardian_threshold,
            "recovery_delay": c.recovery_delay,
            "guardian_cosigners": c.guardian_cosigners.iter().map(|x| h(x)).collect::<Vec<_>>(),
        })
    }

    fn storage_json(c: &AccountConfig) -> Value {
        let m: serde_json::Map<String, Value> = expected_storage(c)
            .expect("storage")
            .into_iter()
            .map(|(k, v)| (h(&k), json!(h(&v))))
            .collect();
        Value::Object(m)
    }

    /// The address and committed entry of the holder of bucket `label` for `cfg`.
    fn holder(label: &str, cfg: &AccountConfig) -> ([u8; 20], Value) {
        let salt = kk(label.as_bytes());
        let at = predict_account_address(&FACTORY_AT, &IMPL_AT, cfg, &salt);
        (
            at,
            json!({"label": label, "user_salt": h(&salt), "config": book_config(cfg)}),
        )
    }

    fn sort_accounts(v: &mut Value) {
        v["accounts"]
            .as_array_mut()
            .expect("accounts")
            .sort_by(|a, b| {
                a["address"]
                    .as_str()
                    .unwrap_or_default()
                    .cmp(b["address"].as_str().unwrap_or_default())
            });
    }

    /// A well-formed allocation: the Treasury and NodeGrantPool contracts holding their buckets
    /// (protocol allow-list), one hybrid PQAccount clone per other account-held bucket at its
    /// factory CREATE2 address, the implementation, factory and EntryPoint (code, no SALT), the
    /// Arachnid factory (code, no SALT) and one zero-balance key.
    fn fixture() -> Value {
        let mut buckets = serde_json::Map::new();
        let mut pq = serde_json::Map::new();
        let mut accounts = Vec::new();
        // TEAM_VESTING: the vesting wallet holds the bucket; its beneficiary is a committed
        // hybrid PQAccount that holds no SALT.
        let bcfg = holder_config("TEAM_VESTING_BENEFICIARY", 40);
        let (ben, bentry) = holder(crate::tok1b_block0::TEAM_VESTING_BENEFICIARY_LABEL, &bcfg);
        pq.insert(h(&ben), bentry);
        accounts.push(json!({"address": h(&ben), "balance": "0x0", "nonce": 1,
            "code": h(&clone_runtime_code(&IMPL_AT)), "storage": storage_json(&bcfg)}));
        // Lead decision D6: every privileged role is a committed, unfunded hybrid PQAccount.
        for (k, label) in (20u8..).zip(
            crate::tok1b_block0::ROLE_LABELS
                .iter()
                .chain(crate::tok1b_block0::PRODUCER_LABELS.iter())
                .copied(),
        ) {
            let rcfg = role_config(label, k);
            let (at, entry) = holder(label, &rcfg);
            pq.insert(h(&at), entry);
            accounts.push(json!({"address": h(&at), "balance": "0x0", "nonce": 1,
                "code": h(&clone_runtime_code(&IMPL_AT)), "storage": storage_json(&rcfg)}));
        }
        let tvg = bucket_grains("TEAM_VESTING").expect("bucket");
        buckets.insert("TEAM_VESTING".to_string(), json!(TEAM_VESTING_AT));
        let mut owner = [0u8; 32];
        owner[12..].copy_from_slice(&ben);
        accounts.push(
            json!({"address": TEAM_VESTING_AT, "balance": format!("0x{tvg:x}"),
            "nonce": 1, "code": h(&good_team_vesting_code()),
            "storage": {h(&[0u8; 32]): h(&owner)}}),
        );
        for (id, at, tag) in [
            ("TREASURY", TREASURY_AT, 0xe1u8),
            ("NODE_GRANT_POOL", NODE_GRANT_POOL_AT, 0xe2),
        ] {
            let grains = bucket_grains(id).expect("bucket");
            buckets.insert(id.to_string(), json!(at));
            accounts.push(
                json!({"address": at, "balance": format!("0x{grains:x}"), "nonce": 1,
                "code": h(&protocol_code(tag, [tag; 20])),
                "storage": {h(&vr2_slot(0)): h(&[tag; 32])}}),
            );
        }
        let held = ALLOCATION.iter().filter(|(b, _, _)| {
            *b != EMISSION_BUCKET && crate::tok1b_block0::protocol_holder_of(b).is_none()
        });
        for (i, (id, _, grains)) in (0u8..).zip(held) {
            let cfg = holder_config(id, i);
            let (at, entry) = holder(id, &cfg);
            buckets.insert((*id).to_string(), json!(h(&at)));
            pq.insert(h(&at), entry);
            accounts.push(
                json!({"address": h(&at), "balance": format!("0x{grains:x}"),
                "nonce": 1, "code": h(&clone_runtime_code(&IMPL_AT)),
                "storage": storage_json(&cfg)}),
            );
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
        accounts.push(
            json!({"address": h(&IMPL_AT), "balance": "0x0", "nonce": 1, "code": h(IMPL_CODE),
                "storage": {h(&vr2_slot(5)): IMPL_LOCKED_WORD}}),
        );
        accounts.push(json!({"address": h(&FACTORY_AT), "balance": "0x0", "nonce": 1, "code": h(FACTORY_CODE)}));
        accounts.push(
            json!({"address": ENTRY_POINT_AT, "balance": "0x0", "nonce": 1, "code": "0x6080"}),
        );
        accounts.push(
            json!({"address": VR2_AT, "balance": "0x0", "nonce": 1, "code": "0x6080",
            "storage": {h(&vr2_slot(3)): VR2_SEALED_WORD}}),
        );
        accounts.push(json!({"address": format!("0x{}", "aa".repeat(20)),
            "balance": "0x0", "nonce": 0}));
        let mut v = json!({"format": ALLOC_FORMAT, "profile": PROFILE, "inputs_status": "rehearsal",
            "keep_profile": "final",
            "buckets": buckets,
            "contracts": {"PQAccount": h(&IMPL_AT), "PQAccountFactory": h(&FACTORY_AT),
                "EntryPoint": ENTRY_POINT_AT, "ValidatorRegistryV2": VR2_AT,
                "Treasury": TREASURY_AT, "NodeGrantPool": NODE_GRANT_POOL_AT,
                "TeamVesting": TEAM_VESTING_AT},
            "team_vesting": {"beneficiary": h(&ben), "start": VEST_START},
            "genesis_timestamp": GENESIS_TS, "go_time": GENESIS_TS + 3600,
            "immutables": {"Treasury": governance_binding(0xe1),
                "NodeGrantPool": governance_binding(0xe2)},
            "pq_accounts": pq, "accounts": accounts});
        sort_accounts(&mut v);
        v
    }

    /// The GovernedParameters storage the ceremony writes for the top-up trigger floor with the
    /// test sentinel bounds (lead decision D7): value = min, bounds [min, max], maxStep =
    /// max(1, max - min), exists.
    fn floor_storage(min: u128, max: u128) -> Value {
        use crate::tok1b_block0::{floor_param_base, GOVERNED_PARAMS_FLOOR_ID};
        let base = floor_param_base(&GOVERNED_PARAMS_FLOOR_ID);
        let word = |x: u128| {
            let mut w = [0u8; 32];
            w[16..].copy_from_slice(&x.to_be_bytes());
            h(&w)
        };
        let slot = |k: u64| {
            let mut s = [0u8; 32];
            (primitive_types::U256::from_big_endian(&base) + primitive_types::U256::from(k))
                .to_big_endian(&mut s);
            h(&s)
        };
        let mut m = serde_json::Map::new();
        m.insert(slot(0), json!(word(min)));
        m.insert(slot(1), json!(word(min)));
        m.insert(slot(2), json!(word(max)));
        m.insert(slot(3), json!(word(std::cmp::max(1, max - min))));
        m.insert(slot(4), json!(word(1)));
        Value::Object(m)
    }

    fn sentinel() -> u128 {
        crate::tok1b_inputs::tests::SENTINEL_FLOOR
            .parse()
            .expect("sentinel")
    }

    /// The fixture account at `address` (hex).
    fn acct_mut<'a>(v: &'a mut Value, address: &str) -> &'a mut Value {
        v["accounts"]
            .as_array_mut()
            .expect("accounts")
            .iter_mut()
            .find(|a| a["address"] == address)
            .expect("account in the fixture")
    }

    /// The holder address of bucket `id` in `v`.
    fn holder_of(v: &Value, id: &str) -> String {
        v["buckets"][id].as_str().expect("holder").to_string()
    }

    fn build(v: &Value) -> Result<GenesisConfig, GenesisError> {
        config_from_alloc_pinned(&v.to_string(), &pins())
    }

    fn build_genesis(
        alloc_json: &str,
        prior: &[crate::nonce_floor::PriorChainSnapshot],
        inputs: &crate::tok1b_inputs::CeremonyInputs,
        mode: BuildMode,
        transfers_result: Option<&str>,
    ) -> Result<GenesisConfig, GenesisError> {
        let pass = genesis_check_pass(alloc_json);
        build_genesis_pinned(
            alloc_json,
            prior,
            inputs,
            mode,
            transfers_result,
            Some(&pass),
            &pins(),
        )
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
        let at = holder_of(&v, "TREASURY");
        acct_mut(&mut v, &at)["balance"] = json!(format!("0x{g:x}"));
        assert!(err(&v).contains("bucket TREASURY"), "{}", err(&v));
    }

    #[test]
    fn salt_outside_the_buckets_is_refused() {
        let mut v = fixture();
        acct_mut(&mut v, &format!("0x{}", "aa".repeat(20)))["balance"] = json!("0x1");
        assert!(
            err(&v).contains("outside the genesis buckets"),
            "{}",
            err(&v)
        );
    }

    #[test]
    fn the_emission_account_is_fixed_and_exact() {
        const POOL: &str = "0x000000000000000000000000000000c17a7ee001";
        let mut v = fixture();
        acct_mut(&mut v, POOL)["balance"] = json!("0x0");
        assert!(
            err(&v).contains("protocol account must hold exactly"),
            "{}",
            err(&v)
        );

        let mut v = fixture();
        acct_mut(&mut v, POOL)["code"] = json!("0x00");
        assert!(err(&v).contains("protocol account must hold exactly"));

        let mut v = fixture();
        v["accounts"]
            .as_array_mut()
            .expect("accounts")
            .retain(|a| a["address"] != POOL);
        assert!(err(&v).contains("protocol account is not in the alloc"));

        let mut v = fixture();
        v["buckets"]["RESERVE_A"] = json!("0x000000000000000000000000000000c17a7ee001");
        assert!(err(&v).contains("holder is the emission account"));
    }

    #[test]
    fn a_bucket_held_by_a_key_is_refused() {
        let mut v = fixture();
        let at = holder_of(&v, "NODE_GRANT_POOL");
        acct_mut(&mut v, &at)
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
        let old = holder_of(&v, "RESERVE_A");
        v["buckets"]["RESERVE_A"] = json!(format!("0x{}", "dd".repeat(20)));
        acct_mut(&mut v, &old)["balance"] = json!("0x0");
        assert!(err(&v).contains("not in the alloc"));
    }

    #[test]
    fn the_format_profile_status_and_order_are_checked() {
        let mut v = fixture();
        v["profile"] = json!("r1007");
        assert!(err(&v).contains("not a tok1b-genesis-alloc/4 file"));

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
            Some(TRANSFERS_PASS),
        )
        .expect_err("emission account floored")
        .to_string();
        assert!(e.contains(EMISSION_BUCKET), "{e}");
        let holder = holder_of(&fixture(), "NODE_GRANT_POOL");
        let e = build_genesis(
            &fixture().to_string(),
            &[prior(vec![(holder, 3, false)])],
            &inputs(),
            BuildMode::Rehearsal,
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
            Some(TRANSFERS_PASS),
        )
        .expect_err("rehearsal inputs at the ceremony")
        .to_string();
        assert!(e.contains("final"), "{e}");
        let f = final_fixture();
        build_genesis(
            &f.to_string(),
            std::slice::from_ref(&p),
            &inputs(),
            BuildMode::Ceremony,
            Some(TRANSFERS_PASS),
        )
        .expect("final inputs build the ceremony genesis");
        assert!(build_genesis(
            &f.to_string(),
            &[p],
            &inputs(),
            BuildMode::Rehearsal,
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
        let alloc = fixture().to_string();
        let e = build_genesis_from_env(
            &alloc,
            &[p],
            BuildMode::Rehearsal,
            Some(TRANSFERS_PASS),
            Some(&genesis_check_pass(&alloc)),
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
        (cfg, kk(&VERIFIER_CODE))
    }

    /// B21 / ADR G1: a BN254 verifier never enters block 0, whatever result file exists (the
    /// C2-7 override is gone), and neither does a contract that embeds one.
    #[test]
    fn no_bn254_verifier_enters_block_0_and_there_is_no_override() {
        for dependant in [false, true] {
            let (cfg, h) = with_verifier(dependant);
            let e = bn254_verifier_gate(&cfg, &h)
                .expect_err("refused")
                .to_string();
            assert!(e.contains("B21"), "{e}");
        }
        // Only the dependant, once the verifier itself is gone: still refused.
        let (mut cfg, h) = with_verifier(true);
        cfg.accounts.retain(|a| a.address.0 != VERIFIER_AT);
        bn254_verifier_gate(&cfg, &h).expect("no verifier left, the address is plain data");
        // A verifier recompiled under another profile (another hash) that calls the pairing
        // precompile is refused, and so is its dependant.
        let (mut cfg, _) = with_verifier(true);
        for a in cfg
            .accounts
            .iter_mut()
            .filter(|a| a.address.0 == VERIFIER_AT)
        {
            a.code = Some(vec![0x60, 0x00, 0x60, 0x08, 0x5a, 0xfa, 0x00]); // PUSH1 0, PUSH1 8, GAS, STATICCALL
        }
        let e = bn254_verifier_gate(&cfg, &[0u8; 32])
            .expect_err("a recompiled verifier is refused")
            .to_string();
        assert!(e.contains("0x06-0x08"), "{e}");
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
        assert!(
            !calls_bn254_precompile(&[0x61, 0x01, 0x31, 0x5a, 0xfa]),
            "0x0131 (STARK verify) is a PUSH2"
        );
        // The recorded Semaphore runtime hash is refused by the compiled gate itself.
        let mut cfg = build(&fixture()).expect("tok1b builds");
        check_no_bn254_verifier(&cfg).expect("the plain fixture has no verifier");
        cfg.accounts.push(GenesisAccount {
            address: Address(VERIFIER_AT),
            balance: U256::zero(),
            nonce: 1,
            code: Some(VERIFIER_CODE.to_vec()),
            storage: vec![],
        });
        bn254_verifier_gate(&cfg, &SEMAPHORE_VERIFIER_RUNTIME_KECCAK)
            .expect("an unrelated runtime is not the Semaphore verifier");
        // And the builder runs the gate: a book carrying a pairing caller is refused end to end,
        // even when its code is pinned (a code pin never admits a pairing verifier).
        let p = prior(vec![(format!("0x{}", "5a".repeat(20)), 1, false)]);
        const PAIRING_CALLER: &[u8] = &[0x60, 0x00, 0x60, 0x08, 0x60, 0x00, 0x5a, 0x5a, 0xfa, 0x00];
        let mut v = with_account(
            fixture(),
            json!({"address": BOOK_AT, "balance": "0x0", "nonce": 1,
                   "code": format!("0x{}", hex::encode(PAIRING_CALLER))}),
        );
        v["contracts"]["SbtGovernor"] = json!(BOOK_AT);
        let mut cp = contract_pins();
        for pin in cp.iter_mut().filter(|x| x.name == "SbtGovernor") {
            pin.len = PAIRING_CALLER.len();
            pin.masked_keccak = kk(PAIRING_CALLER);
        }
        let alloc = v.to_string();
        let e = build_genesis_pinned(
            &alloc,
            &[p],
            &inputs(),
            BuildMode::Rehearsal,
            Some(TRANSFERS_PASS),
            Some(&genesis_check_pass(&alloc)),
            &Block0Pins {
                pq: pq_pins(),
                contracts: &cp,
            },
        )
        .expect_err("refused")
        .to_string();
        assert!(e.contains("B21"), "{e}");
    }

    // ── B22 GenesisCheck PQ-HOLDERS (owner addendum 2026-12-08, round 3 item 3, D1) ──

    fn refused(v: &Value, want: &str) {
        let e = err(v);
        assert!(e.contains(want), "expected {want:?}, got: {e}");
    }

    /// Replace bucket `id`'s holder by the factory account for `cfg` (consistent address,
    /// code, storage and book entry), so a test isolates the config SHAPE rule.
    fn rehome(v: &mut Value, id: &str, cfg: &AccountConfig) {
        let old = holder_of(v, id);
        let (at, entry) = holder(id, cfg);
        let pq = v["pq_accounts"].as_object_mut().expect("pq");
        pq.remove(&old);
        pq.insert(h(&at), entry);
        v["buckets"][id] = json!(h(&at));
        let a = acct_mut(v, &old);
        a["address"] = json!(h(&at));
        a["storage"] = storage_json(cfg);
        sort_accounts(v);
    }

    /// Replace the holder committed under `label` (a role, producer or beneficiary) by the
    /// factory account for `cfg`: consistent address, code, storage and book entry.
    fn relabel(v: &mut Value, label: &str, cfg: &AccountConfig) {
        let old = v["pq_accounts"]
            .as_object()
            .expect("pq")
            .iter()
            .find(|(_, e)| e["label"] == json!(label))
            .map(|(a, _)| a.clone())
            .expect("label");
        let (at, entry) = holder(label, cfg);
        let pq = v["pq_accounts"].as_object_mut().expect("pq");
        pq.remove(&old);
        pq.insert(h(&at), entry);
        if v["team_vesting"]["beneficiary"] == json!(old) {
            v["team_vesting"]["beneficiary"] = json!(h(&at));
        }
        let a = acct_mut(v, &old);
        a["address"] = json!(h(&at));
        a["storage"] = storage_json(cfg);
        sort_accounts(v);
    }

    /// Lead decision 2026-12-09 (soak, citrate-pqc#30): `role:InitialAttestor` is exactly one
    /// hybrid signer pair (threshold 1), guardians 2-of-3 hybrid, 14 days; no other holder may
    /// have fewer than 3-of-5.
    #[test]
    fn only_the_initial_attestor_may_be_one_of_one() {
        build(&fixture()).expect("the soak attestor and the two FL roles, 1-of-1");
        // Each single-signer role at 3-of-5 is refused: its shape is exact (the attestor, and
        // CUTOVER G-16 / pqc#31: role:FLCoordinator, role:FLCommitter).
        for (i, label) in (23u8..).zip([
            "role:InitialAttestor",
            "role:FLCoordinator",
            "role:FLCommitter",
        ]) {
            let mut v = fixture();
            relabel(&mut v, label, &holder_config(label, i));
            refused(&v, "1 hybrid signer");
        }
        // Any other label at 1-of-1 is refused.
        for (i, label) in (1u8..).zip([
            "role:Guardian",
            "role:Emergency",
            "role:Orchestrator",
            "role:PaymasterOwner",
            "producer:3",
            "producer:6",
        ]) {
            let mut v = fixture();
            relabel(&mut v, label, &one_signer_config(label, i));
            refused(&v, "3-of-5");
        }
        let mut v = fixture();
        rehome(&mut v, "RESERVE_A", &one_signer_config("RESERVE_A", 9));
        refused(&v, "3-of-5");
    }

    #[test]
    fn every_company_bucket_holder_is_a_factory_clone_with_the_committed_config() {
        let v = fixture();
        let cfg = build(&v).expect("builds");
        for (id, _, _) in ALLOCATION.iter().filter(|(b, _, _)| {
            *b != EMISSION_BUCKET && crate::tok1b_block0::protocol_holder_of(b).is_none()
        }) {
            let at = holder_of(&v, id);
            let a = cfg
                .accounts
                .iter()
                .find(|a| h(&a.address.0) == at)
                .expect("holder");
            assert_eq!(
                a.code.as_deref(),
                Some(clone_runtime_code(&IMPL_AT).as_slice())
            );
            assert_eq!(v["pq_accounts"][&at]["label"], json!(id));
        }
    }

    #[test]
    fn a_holder_off_its_create2_address_is_refused() {
        // The committed config moves (one signer replaced) but the account stays: the
        // address is no longer the factory's for that config.
        let mut v = fixture();
        let at = holder_of(&v, "RESERVE_A");
        let mut c = holder_config("RESERVE_A", 2);
        c.signers[0] = kk(b"another signer");
        let c = c.normalized();
        v["pq_accounts"][&at]["config"] = book_config(&c);
        refused(&v, "is not the factory address");
        // Another salt for the same config: also another address.
        let mut v = fixture();
        let at = holder_of(&v, "RESERVE_A");
        v["pq_accounts"][&at]["user_salt"] = json!(h(&kk(b"other salt")));
        refused(&v, "is not the factory address");
    }

    #[test]
    fn a_holder_config_off_the_genesis_shape_is_refused() {
        type Bend = fn(&mut AccountConfig);
        let bends: [(&str, Bend); 11] = [
            ("mode must be HYBRID", |c| {
                c.mode = Mode::PqOnly;
                c.signer_cosigners.clear();
            }),
            ("3-of-5", |c| c.threshold = 2),
            ("3-of-5", |c| {
                c.signers.pop();
                c.signer_cosigners.pop();
            }),
            // Config V2: one guardian is never enough (owner round 5), refused by validate.
            ("invalid PQ account config (14)", |c| {
                c.guardian_threshold = 1
            }),
            ("3 hybrid guardians", |c| {
                c.guardians.pop();
                c.guardian_cosigners.pop();
            }),
            ("14 days", |c| c.recovery_delay = 15 * 86_400),
            ("invalid PQ account config (9)", |c| {
                c.recovery_delay = 13 * 86_400
            }),
            // A hybrid pair per signer: no missing, zero or shared co-signer.
            ("invalid PQ account config (4)", |c| {
                c.signer_cosigners.pop();
            }),
            ("invalid PQ account config (15)", |c| {
                let first = c.signer_cosigners[0];
                c.signer_cosigners[1] = first;
            }),
            // REVIEWER-H (b724b676) item 3, #620 rules 16/17: two guardians sharing one classical
            // co-signer, and a classical key that is both a signer's and a guardian's.
            ("invalid PQ account config (16)", |c| {
                let first = c.guardian_cosigners[0];
                c.guardian_cosigners[2] = first;
            }),
            ("invalid PQ account config (17)", |c| {
                let s0 = c.signer_cosigners[0];
                c.guardian_cosigners[1] = s0;
            }),
        ];
        for (want, bend) in bends {
            let mut v = fixture();
            let mut c = holder_config("RESERVE_A", 3);
            bend(&mut c);
            rehome(&mut v, "RESERVE_A", &c);
            refused(&v, want);
        }
    }

    #[test]
    fn a_holder_whose_stored_config_differs_is_refused() {
        // One stored signer replaced: the address and book still match the committed config.
        let mut v = fixture();
        let at = holder_of(&v, "RESERVE_B");
        let st = acct_mut(&mut v, &at)["storage"]
            .as_object_mut()
            .expect("storage");
        let k = st
            .iter()
            .find(|(_, val)| {
                val.as_str()
                    .is_some_and(|x| x.len() == 66 && !x.starts_with("0x0000"))
            })
            .map(|(k, _)| k.clone())
            .expect("a signer word");
        st.insert(k, json!(h(&kk(b"attacker key"))));
        refused(&v, "is not the committed config");
        // One extra word.
        let mut v = fixture();
        let at = holder_of(&v, "RESERVE_B");
        acct_mut(&mut v, &at)["storage"][h(&[0x77; 32])] = json!(h(&[1u8; 32]));
        refused(&v, "is not the committed config");
        // A pending recovery at genesis (slot 6, Config V2 layout).
        let mut v = fixture();
        let at = holder_of(&v, "RESERVE_B");
        let mut six = [0u8; 32];
        six[31] = 6;
        acct_mut(&mut v, &at)["storage"][h(&six)] = json!(h(&[9u8; 32]));
        refused(&v, "is not the committed config");
    }

    #[test]
    fn a_holder_that_is_not_the_clone_is_refused() {
        let mut v = fixture();
        let at = holder_of(&v, "RESERVE_C");
        acct_mut(&mut v, &at)["code"] = json!(h(IMPL_CODE));
        refused(&v, "is not the PQAccount clone");
        // The clone of another implementation.
        let mut v = fixture();
        let at = holder_of(&v, "RESERVE_C");
        acct_mut(&mut v, &at)["code"] = json!(h(&clone_runtime_code(&[0xee; 20])));
        refused(&v, "is not the PQAccount clone");
        // Zero padding after the 44 clone bytes is accepted (a chain that pads code); any other
        // trailing byte is not.
        let mut v = fixture();
        let at = holder_of(&v, "RESERVE_C");
        let mut padded = clone_runtime_code(&IMPL_AT);
        padded.extend_from_slice(&[0u8; 33]);
        acct_mut(&mut v, &at)["code"] = json!(h(&padded));
        build(&v).expect("zero padding after the clone is the same code");
        *padded.last_mut().expect("byte") = 1;
        acct_mut(&mut v, &at)["code"] = json!(h(&padded));
        refused(&v, "is not the PQAccount clone");
    }

    #[test]
    fn the_implementation_must_be_locked_in_block_0() {
        // PQ-ACCOUNTS sharp-edges (17:23Z): the implementation's constructor locks it.
        let mut v = fixture();
        acct_mut(&mut v, &h(&IMPL_AT))
            .as_object_mut()
            .expect("acct")
            .remove("storage");
        refused(&v, "implementation is not locked");
        let mut v = fixture();
        acct_mut(&mut v, &h(&IMPL_AT))["storage"][h(&vr2_slot(0))] = json!(h(&[1u8; 32]));
        refused(&v, "implementation is not locked");
        let mut v = fixture();
        acct_mut(&mut v, &h(&IMPL_AT))["storage"] = json!({h(&vr2_slot(5)):
            "0x0000000000000000000000000000000000000000000000000000000000000001"});
        refused(&v, "implementation is not locked");
    }

    #[test]
    fn an_uncommitted_pq_account_clone_is_refused() {
        // A clone of the implementation that no pq_accounts entry commits (PQ-ACCOUNTS
        // sharp-edges): an unlisted code account.
        let v = with_account(
            fixture(),
            json!({"address": format!("0x{}", "c7".repeat(20)), "balance": "0x0", "nonce": 1,
                   "code": h(&clone_runtime_code(&IMPL_AT))}),
        );
        refused(&v, "neither a bucket holder");
    }

    #[test]
    fn the_implementation_and_factory_must_be_the_pinned_runtimes() {
        let mut v = fixture();
        acct_mut(&mut v, &h(&IMPL_AT))["code"] = json!("0x6080");
        refused(&v, "PQAccount: code shorter than the pinned");
        let mut v = fixture();
        let mut other = IMPL_CODE.to_vec();
        other[0] ^= 1;
        acct_mut(&mut v, &h(&IMPL_AT))["code"] = json!(h(&other));
        refused(&v, "PQAccount: runtime code does not match the pin");
        let mut v = fixture();
        let mut padded = IMPL_CODE.to_vec();
        padded.extend_from_slice(&[0u8; 33]);
        acct_mut(&mut v, &h(&IMPL_AT))["code"] = json!(h(&padded));
        build(&v).expect("zero padding after the pinned implementation is accepted");
        padded.push(7);
        acct_mut(&mut v, &h(&IMPL_AT))["code"] = json!(h(&padded));
        refused(&v, "non-zero bytes after it");
        let mut v = fixture();
        acct_mut(&mut v, &h(&FACTORY_AT))["code"] = json!(h(IMPL_CODE));
        refused(&v, "PQAccountFactory");
        let mut v = fixture();
        v["contracts"]
            .as_object_mut()
            .expect("book")
            .remove("PQAccountFactory");
        // The factory's code is now unbooked: refused by the keep-list check first.
        refused(&v, "neither a bucket holder");
    }

    #[test]
    fn every_funded_address_is_committed_and_every_commitment_funded() {
        // A holder with no pq_accounts entry.
        let mut v = fixture();
        let at = holder_of(&v, "RESERVE_B");
        v["pq_accounts"].as_object_mut().expect("pq").remove(&at);
        refused(&v, "is not a committed PQAccount");
        // A committed account that holds nothing.
        let mut v = fixture();
        let c = holder_config("SPARE", 9);
        let (spare, entry) = holder("SPARE", &c);
        v["pq_accounts"][h(&spare)] = entry;
        refused(&v, "holds no SALT in block 0");
        // A label that is not the bucket held.
        let mut v = fixture();
        let at = holder_of(&v, "RESERVE_B");
        v["pq_accounts"][&at]["label"] = json!("RESERVE_A");
        refused(&v, "committed for");
        // The pq_accounts section is required (format 2).
        let mut v = fixture();
        v.as_object_mut().expect("alloc").remove("pq_accounts");
        refused(&v, "parse");
        // A version-1 allocation (bucket holders as plain contracts) is refused.
        let mut v = fixture();
        v["format"] = json!("tok1b-genesis-alloc/1");
        refused(&v, "not a tok1b-genesis-alloc/4 file");
        v["format"] = json!("tok1b-genesis-alloc/3");
        refused(&v, "not a tok1b-genesis-alloc/4 file");
        // Upper-case hex in a committed key hash is refused (one canonical spelling).
        let mut v = fixture();
        let at = holder_of(&v, "RESERVE_B");
        let s0 = v["pq_accounts"][&at]["config"]["signers"][0]
            .as_str()
            .expect("hex")
            .to_uppercase()
            .replacen("0X", "0x", 1);
        v["pq_accounts"][&at]["config"]["signers"][0] = json!(s0);
        refused(&v, "not lowercase");
    }

    #[test]
    fn the_expected_storage_is_the_packed_layout() {
        // Config V2 layout (chain#618 @9cbfd79e): slot 0 signers, 1 threshold|mode,
        // 2 signerCosigners, 3 guardians, 4 guardianCosigners, 5 gThreshold|delay|nonce|init.
        let c = holder_config("RESERVE_A", 2);
        let st = expected_storage(&c).expect("storage");
        let word = |n: u8| {
            let mut w = [0u8; 32];
            w[31] = n;
            w
        };
        assert_eq!(st.get(&word(0)), Some(&word(5)), "5 signers");
        assert_eq!(st.get(&word(2)), Some(&word(5)), "5 signer co-signers");
        assert_eq!(st.get(&word(3)), Some(&word(3)), "3 guardians");
        assert_eq!(st.get(&word(4)), Some(&word(3)), "3 guardian co-signers");
        let w1 = st.get(&word(1)).expect("slot 1");
        assert_eq!(w1[31], 3, "threshold");
        assert_eq!(w1[30], 1, "HYBRID");
        assert!(
            w1[..30].iter().all(|b| *b == 0),
            "no co-signer in slot 1 (V2)"
        );
        let w5 = st.get(&word(5)).expect("slot 5");
        assert_eq!(w5[31], 2, "guardian threshold");
        assert_eq!(
            &w5[27..31],
            &(14u32 * 86_400).to_be_bytes(),
            "recovery delay"
        );
        assert_eq!(&w5[19..27], &1u64.to_be_bytes(), "config nonce 1");
        assert_eq!(w5[18], 1, "initialized");
        assert_eq!(
            st.len(),
            6 + 5 + 5 + 3 + 3,
            "slots 0-5 and the list elements, no other word"
        );
        // Signer i sits at keccak256(slot 0) + i, its own co-signer at keccak256(slot 2) + i,
        // in committed (sorted) order: the pairs stay paired.
        let at = |slot: u8, i: usize| {
            let mut k = [0u8; 32];
            (U256::from_big_endian(&kk(&word(slot))) + U256::from(i)).to_big_endian(&mut k);
            k
        };
        for (i, (s, co)) in c.signers.iter().zip(&c.signer_cosigners).enumerate() {
            assert_eq!(st.get(&at(0, i)), Some(s));
            let mut w = [0u8; 32];
            w[12..].copy_from_slice(co);
            assert_eq!(st.get(&at(2, i)), Some(&w));
        }
        // The layout table and the writer agree on every slot they share.
        use crate::tok1b_pq::PQ_ACCOUNT_STORAGE_LAYOUT as L;
        let slot_of = |label: &str| L.iter().find(|r| r.0 == label).map(|r| r.1);
        assert_eq!(slot_of("_signers"), Some(0));
        assert_eq!(slot_of("_signerCosigners"), Some(2));
        assert_eq!(slot_of("_guardians"), Some(3));
        assert_eq!(slot_of("_guardianCosigners"), Some(4));
        assert_eq!(slot_of("_initialized"), Some(5));
        assert_eq!(slot_of("pendingRecoveryHash"), Some(6));
    }

    /// REVIEWER-4 (2026-12-08): the registry is in block 0, sealed, with no genesis hash.
    #[test]
    fn the_validator_registry_is_sealed_in_block_0_with_no_genesis_hash() {
        build(&fixture()).expect("sealed registry builds");
        let mut v = fixture();
        acct_mut(&mut v, VR2_AT)["storage"] = json!({});
        refused(&v, "is not sealed");
        // The governor address next to the flag does not stand in for it.
        let mut v = fixture();
        acct_mut(&mut v, VR2_AT)["storage"] = json!({h(&vr2_slot(3)):
            "0x0000000000000000000000000000000000000000000000000000000000000001"});
        refused(&v, "is not sealed");
        for s in [11u8, 12] {
            let mut v = fixture();
            acct_mut(&mut v, VR2_AT)["storage"][h(&vr2_slot(s))] = json!(h(&[0xab; 32]));
            refused(&v, "already holds a genesis hash");
        }
        let mut v = fixture();
        v["contracts"]
            .as_object_mut()
            .expect("book")
            .remove("ValidatorRegistryV2");
        refused(&v, "neither a bucket holder");
        let mut v = fixture();
        acct_mut(&mut v, VR2_AT)
            .as_object_mut()
            .expect("acct")
            .remove("code");
        refused(&v, "no code");
    }

    // ── Owner decision 2026-12-08T15:30Z: protocol contracts hold their funds in block 0,
    //    and every block-0 state write is validated against the ceremony book ──

    #[test]
    fn the_treasury_and_node_grant_pool_contracts_hold_their_buckets_in_block_0() {
        let v = fixture();
        let cfg = build(&v).expect("builds");
        for (id, at) in [
            ("TREASURY", TREASURY_AT),
            ("NODE_GRANT_POOL", NODE_GRANT_POOL_AT),
        ] {
            let a = cfg
                .accounts
                .iter()
                .find(|a| h(&a.address.0) == at)
                .expect("protocol holder");
            assert_eq!(
                a.balance,
                U256::from(bucket_grains(id).expect("bucket")),
                "{id}"
            );
            assert!(
                a.code.as_ref().is_some_and(|c| !c.is_empty()),
                "{id} has code"
            );
            assert!(
                v["pq_accounts"].get(at).is_none(),
                "{id} is not a PQAccount"
            );
        }
        // The other account-held buckets are PQAccounts.
        for id in ["RESERVE_A", "RESERVE_B", "RESERVE_C"] {
            assert_eq!(v["pq_accounts"][&holder_of(&v, id)]["label"], json!(id));
        }
        // The allow-list is the owner's (15:30Z + round 6 item 5): three contracts, each on the
        // keep list, each holding an account-held bucket of the generated allocation.
        let list = crate::tok1b_block0::PROTOCOL_HOLDERS;
        assert_eq!(
            list.map(|p| (p.book_name, p.bucket)),
            [
                ("Treasury", "TREASURY"),
                ("NodeGrantPool", "NODE_GRANT_POOL"),
                ("TeamVesting", "TEAM_VESTING")
            ]
        );
        for p in list {
            assert!(KEEP_LIST.contains(&p.book_name));
            assert!(bucket_grains(p.bucket).is_some() && p.bucket != EMISSION_BUCKET);
        }
    }

    #[test]
    fn a_protocol_bucket_held_by_anything_but_its_contract_is_refused() {
        // Another contract named as the Treasury bucket's holder.
        let mut v = fixture();
        v["buckets"]["TREASURY"] = json!(NODE_GRANT_POOL_AT);
        refused(&v, "must be held by the block-0 Treasury contract");
        // A PQAccount holding the Treasury bucket.
        let mut v = fixture();
        v["buckets"]["TREASURY"] = json!(holder_of(&v, "RESERVE_A"));
        refused(&v, "must be held by the block-0 Treasury contract");
        // No NodeGrantPool in the book.
        let mut v = fixture();
        v["contracts"]
            .as_object_mut()
            .expect("book")
            .remove("NodeGrantPool");
        refused(&v, "must be held by the block-0 NodeGrantPool contract");
    }

    #[test]
    fn a_company_bucket_held_by_a_protocol_contract_is_refused() {
        // Only the allow-listed contract of a bucket may hold it; the company buckets sit in
        // hybrid PQAccounts.
        for at in [ENTRY_POINT_AT, VR2_AT, TREASURY_AT] {
            let mut v = fixture();
            v["buckets"]["RESERVE_A"] = json!(at);
            refused(&v, "not on the allow-list for it");
        }
    }

    #[test]
    fn a_funded_address_outside_the_three_classes_is_refused() {
        // A book contract that is not on the allow-list holds SALT.
        let mut v = fixture();
        acct_mut(&mut v, ENTRY_POINT_AT)["balance"] = json!("0x1");
        refused(&v, "outside the genesis buckets");
        // An allow-listed contract with one grain more than its bucket.
        let mut v = fixture();
        let g = bucket_grains("NODE_GRANT_POOL").expect("ngp") + 1;
        acct_mut(&mut v, NODE_GRANT_POOL_AT)["balance"] = json!(format!("0x{g:x}"));
        refused(&v, "bucket NODE_GRANT_POOL: holder balance");
    }

    #[test]
    fn every_book_contract_runs_its_pinned_code() {
        // A byte outside the immutable slot changed: refused.
        let mut v = fixture();
        let mut c = protocol_code(0xe1, [0xe1; 20]);
        c[36] ^= 1; // the byte after POP, outside the immutable word
        acct_mut(&mut v, TREASURY_AT)["code"] = json!(h(&c));
        refused(
            &v,
            "Treasury: runtime code does not match the reviewed compile",
        );
        // The immutable slot is a ceremony binding, not part of the pin: another value is
        // refused unless the book binds it (REVIEWER-H 84ead25b), and then it builds.
        let mut v = fixture();
        acct_mut(&mut v, TREASURY_AT)["code"] = json!(h(&protocol_code(0xe1, [0x42; 20])));
        refused(
            &v,
            "Treasury: immutable governance is not the ceremony book's value",
        );
        v["immutables"]["Treasury"] = governance_binding(0x42);
        build(&v).expect("a masked immutable equal to its book binding");
        // Zero padding after the pinned length builds; another byte does not.
        let mut v = fixture();
        let mut c = protocol_code(0xe2, [0xe2; 20]);
        c.extend_from_slice(&[0u8; 9]);
        acct_mut(&mut v, NODE_GRANT_POOL_AT)["code"] = json!(h(&c));
        build(&v).expect("zero padding");
        c.push(1);
        acct_mut(&mut v, NODE_GRANT_POOL_AT)["code"] = json!(h(&c));
        refused(&v, "NodeGrantPool: code longer than the pinned");
        // A non-funded book contract is pinned too.
        let mut v = fixture();
        acct_mut(&mut v, VR2_AT)["code"] = json!("0x6081");
        refused(&v, "ValidatorRegistryV2: runtime code does not match");
        // A book contract with no pin is refused.
        let mut few = contract_pins();
        few.retain(|p| p.name != "EntryPoint");
        let p = Block0Pins {
            pq: pq_pins(),
            contracts: &few,
        };
        let e = config_from_alloc_pinned(&fixture().to_string(), &p)
            .expect_err("no pin")
            .to_string();
        assert!(e.contains("EntryPoint: no compiled code pin"), "{e}");
        // A name pinned twice is refused.
        let mut twice = contract_pins();
        twice.push(twice[0]);
        let p = Block0Pins {
            pq: pq_pins(),
            contracts: &twice,
        };
        let e = config_from_alloc_pinned(&fixture().to_string(), &p)
            .expect_err("twice")
            .to_string();
        assert!(e.contains("pinned twice"), "{e}");
        // The compiled pins (empty until the dry run records them) refuse the allocation.
        assert!(config_from_alloc(&fixture().to_string()).is_err());
    }

    #[test]
    fn a_pin_with_malformed_immutable_ranges_is_refused() {
        use crate::tok1b_block0::check_contract_pin;
        let code = protocol_code(0xe1, [7; 20]);
        let pin = |imm: &'static [ImmutableRef<'static>]| ContractPin {
            name: "Treasury",
            len: code.len(),
            masked_keccak: kk(&protocol_code(0xe1, [0; 20])),
            immutables: imm,
        };
        let vals = check_contract_pin(&code, &pin(PROTOCOL_IMMUTABLES)).expect("well formed");
        let mut want = [0u8; 32];
        want[12..].copy_from_slice(&[7; 20]);
        assert_eq!(
            vals.get("governance"),
            Some(&want),
            "the immutable word is returned"
        );
        for (bad, want) in [
            // Not the PUSH32 immediate: one byte early, one late, on an opcode, beyond the code.
            (
                &[ImmutableRef {
                    name: "x",
                    offset: 2,
                }][..],
                "is not a PUSH32 immediate",
            ),
            (
                &[ImmutableRef {
                    name: "x",
                    offset: 4,
                }][..],
                "is not a PUSH32 immediate",
            ),
            (
                &[ImmutableRef {
                    name: "x",
                    offset: 0,
                }][..],
                "is not a PUSH32 immediate",
            ),
            (
                &[ImmutableRef {
                    name: "x",
                    offset: usize::MAX,
                }][..],
                "is not a PUSH32 immediate",
            ),
            // The same reference twice, or out of order.
            (
                &[
                    ImmutableRef {
                        name: "x",
                        offset: 3,
                    },
                    ImmutableRef {
                        name: "x",
                        offset: 3,
                    },
                ][..],
                "not strictly increasing",
            ),
        ] {
            let e = check_contract_pin(&code, &pin(bad))
                .expect_err(want)
                .to_string();
            assert!(e.contains(want), "{want}: {e}");
        }
        let empty = ContractPin {
            name: "Treasury",
            len: 0,
            masked_keccak: [0; 32],
            immutables: &[],
        };
        let e = check_contract_pin(&code, &empty)
            .expect_err("empty")
            .to_string();
        assert!(e.contains("the code pin is empty"), "{e}");
    }

    #[test]
    fn the_compiled_block0_pins_are_empty_or_cover_every_book_name() {
        let pins = crate::tok1b_block0::BLOCK0_CONTRACT_PINS;
        for p in pins {
            assert!(
                KEEP_LIST.contains(&p.name),
                "{} is on the keep list",
                p.name
            );
            assert!(p.len > 0);
        }
        if !pins.is_empty() {
            for name in KEEP_LIST
                .iter()
                .filter(|n| !["PQAccount", "PQAccountFactory"].contains(n))
            {
                assert_eq!(
                    pins.iter().filter(|p| p.name == *name).count(),
                    1,
                    "{name} pinned once"
                );
            }
        }
    }

    #[test]
    fn a_codeless_account_with_storage_is_refused() {
        let mut v = fixture();
        acct_mut(&mut v, &format!("0x{}", "aa".repeat(20)))["storage"] =
            json!({h(&vr2_slot(1)): h(&[1u8; 32])});
        refused(&v, "a codeless account with storage");
    }

    #[test]
    fn the_genesis_check_result_binds_the_exact_allocation() {
        let alloc = fixture().to_string();
        let p = prior(vec![(format!("0x{}", "5a".repeat(20)), 1, false)]);
        let run = |gc: Option<&str>, mode: BuildMode, a: &str| {
            build_genesis_pinned(
                a,
                std::slice::from_ref(&p),
                &inputs(),
                mode,
                Some(TRANSFERS_PASS),
                gc,
                &pins(),
            )
        };
        let pass = genesis_check_pass(&alloc);
        run(Some(&pass), BuildMode::Rehearsal, &alloc).expect("a PASS for this allocation builds");
        let e = run(None, BuildMode::Rehearsal, &alloc)
            .expect_err("none")
            .to_string();
        assert!(e.contains("no GenesisCheck result"), "{e}");
        // A PASS for another allocation (one byte of whitespace differs).
        let other = genesis_check_pass(&format!("{alloc} "));
        let e = run(Some(&other), BuildMode::Rehearsal, &alloc)
            .expect_err("other alloc")
            .to_string();
        assert!(e.contains("for another allocation"), "{e}");
        for (bad, want) in [
            (pass.replace("failures=0", "failures=1"), "not a PASS"),
            (pass.replace("checks=53", "checks=0"), "not a PASS"),
            (pass.replace("result=PASS", "result=FAIL"), "not a PASS"),
            (pass.replace("schema=1", "schema=2"), "not schema 1"),
            (format!("{pass}result=PASS\n"), "a repeated key"),
            (format!("{pass}garbage\n"), "a malformed line"),
        ] {
            let e = run(Some(&bad), BuildMode::Rehearsal, &alloc)
                .expect_err(want)
                .to_string();
            assert!(e.contains(want), "{want}: {e}");
        }
        // The ceremony build has the same gate.
        let fin = final_fixture().to_string();
        let e = run(None, BuildMode::Ceremony, &fin)
            .expect_err("none")
            .to_string();
        assert!(e.contains("no GenesisCheck result"), "{e}");
        run(Some(&genesis_check_pass(&fin)), BuildMode::Ceremony, &fin).expect("ceremony PASS");
    }

    // ── REVIEWER-H (b724b676) item 1: a masked word is a PUSH32 immediate, bounded ──

    fn vesting_pin(
        refs: &'static [ImmutableRef<'static>],
        masked: [u8; 32],
    ) -> ContractPin<'static> {
        ContractPin {
            name: "TeamVesting",
            len: team_vesting_runtime_template().len(),
            masked_keccak: masked,
            immutables: refs,
        }
    }

    #[test]
    fn a_real_solc_runtime_with_its_immutable_references_is_accepted() {
        use crate::tok1b_block0::check_contract_pin;
        let tv = team_vesting_runtime_template();
        let vals = check_contract_pin(
            &good_team_vesting_code(),
            &vesting_pin(TEAM_VESTING_REFS, kk(&tv)),
        )
        .expect("the compiled runtime with its immutableReferences");
        let s = u128::from(VEST_START);
        assert_eq!(vals.get("_start"), Some(&word_u128(s)));
        assert_eq!(vals.get("_duration"), Some(&word_u128(vest_seconds())));
        assert_eq!(vals.get("_cliff"), Some(&word_u128(s + cliff_seconds())));
        assert_eq!(vals.len(), 3);
        // Two uses of one immutable must carry the same word.
        let mut c = good_team_vesting_code();
        c[1606 + 31] ^= 1;
        let e = check_contract_pin(&c, &vesting_pin(TEAM_VESTING_REFS, kk(&tv)))
            .expect_err("two values")
            .to_string();
        assert!(
            e.contains("immutable _duration has two different values"),
            "{e}"
        );
        // A changed opcode outside the immutables is refused.
        let mut c = good_team_vesting_code();
        c[10] ^= 1;
        let e = check_contract_pin(&c, &vesting_pin(TEAM_VESTING_REFS, kk(&tv)))
            .expect_err("code changed")
            .to_string();
        assert!(e.contains("does not match the reviewed compile"), "{e}");
    }

    #[test]
    fn an_every_word_pin_is_refused() {
        use crate::tok1b_block0::{check_contract_pin, MAX_IMMUTABLE_REFS};
        // The attack: a pin masking every word hashes to all zeros, so ANY code of the pinned
        // length would pass. Both the PUSH32 rule and the bound refuse it.
        let tv = team_vesting_runtime_template();
        let n = tv.len() / 32;
        let refs: &'static [ImmutableRef<'static>] = Box::leak(
            (0..n)
                .map(|i| ImmutableRef {
                    name: "w",
                    offset: i * 32,
                })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        let mut zeroed = tv.clone();
        zeroed[..n * 32].fill(0);
        let any_code: Vec<u8> = (0..tv.len()).map(|i| (i * 7) as u8).collect();
        let e = check_contract_pin(&any_code, &vesting_pin(refs, kk(&zeroed)))
            .expect_err("every word")
            .to_string();
        // Over the bound the count refuses it; within it (the real runtime has at most
        // MAX_IMMUTABLE_REFS words since the bound was raised to 64), the PUSH32 rule does.
        let want = if n > MAX_IMMUTABLE_REFS {
            format!("more than {MAX_IMMUTABLE_REFS}")
        } else {
            "is not a PUSH32 immediate".to_string()
        };
        assert!(e.contains(&want), "{e}");
        // Within the bound, the first word is not a PUSH32 immediate.
        let first: &'static [ImmutableRef<'static>] = Box::leak(
            refs[..n.min(MAX_IMMUTABLE_REFS)]
                .to_vec()
                .into_boxed_slice(),
        );
        let e = check_contract_pin(&tv, &vesting_pin(first, kk(&tv)))
            .expect_err("every word within the bound")
            .to_string();
        assert!(e.contains("is not a PUSH32 immediate"), "{e}");
        // One reference more than the bound, all of them real PUSH32 immediates of a synthetic
        // runtime: still refused.
        let mut many = Vec::new();
        for _ in 0..=MAX_IMMUTABLE_REFS {
            many.push(0x7f);
            many.extend_from_slice(&[0u8; 32]);
            many.push(0x50);
        }
        let refs: &'static [ImmutableRef<'static>] = Box::leak(
            (0..=MAX_IMMUTABLE_REFS)
                .map(|i| ImmutableRef {
                    name: "w",
                    offset: 1 + i * 34,
                })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        let pin = ContractPin {
            name: "TeamVesting",
            len: many.len(),
            masked_keccak: kk(&many),
            immutables: refs,
        };
        let e = check_contract_pin(&many, &pin)
            .expect_err("too many")
            .to_string();
        assert!(
            e.contains(&format!("more than {MAX_IMMUTABLE_REFS}")),
            "{e}"
        );
    }

    /// The 2026-12-09 soak dry run: MemberSBTv2 with the AttestorRegistry fallback compiles to
    /// 33 immutable references (8 names), one over the old bound of 32. The bound is 64: still at
    /// most 2 KiB of a runtime unhashed, and every reference is a verified PUSH32 immediate.
    #[test]
    fn the_immutable_reference_bound_fits_the_block0_set() {
        use crate::tok1b_block0::{check_contract_pin, MAX_IMMUTABLE_REFS};
        assert_eq!(MAX_IMMUTABLE_REFS, 64);
        let n = 33usize;
        let mut code = Vec::new();
        for _ in 0..n {
            code.push(0x7f);
            code.extend_from_slice(&[0u8; 32]);
            code.push(0x50);
        }
        let refs: &'static [ImmutableRef<'static>] = Box::leak(
            (0..n)
                .map(|i| ImmutableRef {
                    name: "w",
                    offset: 1 + i * 34,
                })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        let pin = ContractPin {
            name: "MemberSBTv2",
            len: code.len(),
            masked_keccak: kk(&code),
            immutables: refs,
        };
        check_contract_pin(&code, &pin).expect("33 verified references fit");
    }

    #[test]
    fn a_mis_recorded_pin_cannot_hide_code() {
        use crate::tok1b_block0::check_contract_pin;
        // A pin whose reference lands on opcodes (here bytes 100..132 of the real runtime): an
        // attacker rewrites those 32 code bytes and records the masked hash of the rewrite.
        let tv = team_vesting_runtime_template();
        let mut evil = good_team_vesting_code();
        evil[100..132].copy_from_slice(&[0xff; 32]); // SELFDESTRUCT x32
        let mut refs = TEAM_VESTING_REFS.to_vec();
        refs.insert(
            0,
            ImmutableRef {
                name: "hidden",
                offset: 100,
            },
        );
        let refs: &'static [ImmutableRef<'static>] = Box::leak(refs.into_boxed_slice());
        let mut zeroed = tv.clone();
        zeroed[100..132].fill(0);
        let e = check_contract_pin(&evil, &vesting_pin(refs, kk(&zeroed)))
            .expect_err("hidden code")
            .to_string();
        assert!(
            e.contains("immutable hidden at 100 is not a PUSH32 immediate"),
            "{e}"
        );
        // A PUSH32 inside another PUSH's data is not an instruction: refused.
        let code = [0x61, 0x7f, 0x00, 0x50];
        let pin = ContractPin {
            name: "x",
            len: 4,
            masked_keccak: kk(&code),
            immutables: &[ImmutableRef {
                name: "x",
                offset: 2,
            }],
        };
        assert!(check_contract_pin(&code, &pin).is_err());
        // A PUSH32 that feeds a JUMP/JUMPI: masking it would choose a jump target.
        for j in [0x56u8, 0x57] {
            let mut code = vec![0x7f];
            code.extend_from_slice(&[0u8; 32]);
            code.push(j);
            let pin = ContractPin {
                name: "x",
                len: code.len(),
                masked_keccak: kk(&code),
                immutables: &[ImmutableRef {
                    name: "x",
                    offset: 1,
                }],
            };
            let e = check_contract_pin(&code, &pin)
                .expect_err("jump")
                .to_string();
            assert!(e.contains("feeds a jump"), "{e}");
        }
    }

    // ── owner round 6 item 5: TEAM_VESTING held by the on-chain vesting wallet ──

    #[test]
    fn the_team_vesting_wallet_holds_its_bucket_with_the_book_schedule() {
        let v = fixture();
        let cfg = build(&v).expect("builds");
        let a = cfg
            .accounts
            .iter()
            .find(|a| h(&a.address.0) == TEAM_VESTING_AT)
            .expect("the vesting wallet");
        assert_eq!(
            a.balance,
            U256::from(bucket_grains("TEAM_VESTING").expect("bucket"))
        );
        assert!(
            v["pq_accounts"].get(TEAM_VESTING_AT).is_none(),
            "not a PQAccount"
        );
        let ben = v["team_vesting"]["beneficiary"]
            .as_str()
            .expect("beneficiary");
        assert_eq!(
            v["pq_accounts"][ben]["label"],
            json!(crate::tok1b_block0::TEAM_VESTING_BENEFICIARY_LABEL)
        );
        let b = cfg
            .accounts
            .iter()
            .find(|a| h(&a.address.0) == ben)
            .expect("beneficiary");
        assert!(
            b.balance.is_zero(),
            "the beneficiary holds nothing in block 0"
        );
    }

    #[test]
    fn the_team_vesting_schedule_must_be_the_book_and_generated_one() {
        let s = u128::from(VEST_START);
        let one_month = crate::generated::UNITS_SECONDS_PER_MONTH;
        for (code, want) in [
            (
                team_vesting_code(s + 1, vest_seconds(), s + 1 + cliff_seconds()),
                "immutable _start",
            ),
            (
                team_vesting_code(s, vest_seconds() - one_month, s + cliff_seconds()),
                "immutable _duration",
            ),
            (team_vesting_code(s, vest_seconds(), s), "immutable _cliff"),
            (
                team_vesting_code(s, vest_seconds(), s + cliff_seconds() - one_month),
                "immutable _cliff",
            ),
        ] {
            let mut v = fixture();
            acct_mut(&mut v, TEAM_VESTING_AT)["code"] = json!(h(&code));
            refused(&v, want);
        }
        // The book's start moves, the code does not.
        let mut v = fixture();
        v["team_vesting"]["start"] = json!(VEST_START + 1);
        refused(&v, "immutable _start");
        let mut v = fixture();
        v["team_vesting"]["start"] = json!(0);
        refused(&v, "team_vesting.start is zero");
        let mut v = fixture();
        v.as_object_mut().expect("alloc").remove("team_vesting");
        refused(&v, "parse");
    }

    #[test]
    fn the_team_vesting_beneficiary_must_be_the_committed_pq_account() {
        // The stored owner is another address.
        let mut v = fixture();
        let mut other = [0u8; 32];
        other[12..].copy_from_slice(&[0x99; 20]);
        acct_mut(&mut v, TEAM_VESTING_AT)["storage"] = json!({h(&[0u8; 32]): h(&other)});
        refused(&v, "storage is not exactly _owner");
        // An extra storage word (e.g. something already released).
        let mut v = fixture();
        acct_mut(&mut v, TEAM_VESTING_AT)["storage"][h(&vr2_slot(1))] = json!(h(&[1u8; 32]));
        refused(&v, "storage is not exactly _owner");
        // The book names a company PQAccount (not the beneficiary entry) as beneficiary.
        let mut v = fixture();
        let r = holder_of(&v, "RESERVE_A");
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(
            &<[u8; 20]>::try_from(hex::decode(&r[2..]).expect("hex").as_slice()).expect("20"),
        );
        v["team_vesting"]["beneficiary"] = json!(r);
        acct_mut(&mut v, TEAM_VESTING_AT)["storage"] = json!({h(&[0u8; 32]): h(&w)});
        refused(
            &v,
            "not the committed PQAccount labelled beneficiary:TeamVesting",
        );
        // The beneficiary entry is missing: its clone is then an unbooked code account.
        let mut v = fixture();
        let ben = v["team_vesting"]["beneficiary"]
            .as_str()
            .expect("b")
            .to_string();
        v["pq_accounts"].as_object_mut().expect("pq").remove(&ben);
        refused(&v, "neither a bucket holder");
        // A beneficiary entry that breaks the holder rules (a shared guardian co-signer).
        let mut v = fixture();
        let ben = v["team_vesting"]["beneficiary"]
            .as_str()
            .expect("b")
            .to_string();
        let g0 = v["pq_accounts"][&ben]["config"]["guardian_cosigners"][0].clone();
        v["pq_accounts"][&ben]["config"]["guardian_cosigners"][1] = g0;
        assert!(
            build(&v).is_err(),
            "a beneficiary is held to the genesis holder rules"
        );
        // The beneficiary holds SALT.
        let mut v = fixture();
        let ben = v["team_vesting"]["beneficiary"]
            .as_str()
            .expect("b")
            .to_string();
        acct_mut(&mut v, &ben)["balance"] = json!("0x1");
        refused(&v, "outside the genesis buckets");
        // The TEAM_VESTING bucket held by a PQAccount instead of the wallet.
        let mut v = fixture();
        v["buckets"]["TEAM_VESTING"] = json!(holder_of(&v, "RESERVE_C"));
        refused(&v, "must be held by the block-0 TeamVesting contract");
        // A second beneficiary-labelled entry.
        let mut v = fixture();
        let c = holder_config("SPARE", 9);
        let (spare, entry) = holder(crate::tok1b_block0::TEAM_VESTING_BENEFICIARY_LABEL, &c);
        v["pq_accounts"][h(&spare)] = entry;
        assert!(build(&v).is_err(), "one beneficiary entry only");
    }

    // ── per-genesis tables (genesis cut checklist, lead 2026-12-08T14:12:13Z) ──

    const DRY_HASH: [u8; 32] = [0xd7; 32];
    const SBT_AT: &str = "0x00000000000000000000000000000000000000d2";

    fn with_registry_and_sbt() -> Value {
        let mut v = with_account(
            fixture(),
            json!({"address": SBT_AT, "balance": "0x0", "nonce": 1, "code": "0x6080"}),
        );
        v["contracts"]["MemberSBTv2"] = json!(SBT_AT);
        v
    }

    fn a20(s: &str) -> [u8; 20] {
        <[u8; 20]>::try_from(hex::decode(&s[2..]).expect("hex").as_slice()).expect("20")
    }

    #[test]
    fn the_genesis_tables_come_from_the_checked_book() {
        let v = with_registry_and_sbt();
        let t = genesis_tables_pinned(&v.to_string(), DRY_HASH, &pins()).expect("tables");
        assert_eq!(t.chain_id, 40_204);
        assert_eq!(t.genesis_hash_recorder, a20(VR2_AT));
        assert_eq!(t.membership_mint, a20(SBT_AT));
        assert_eq!(t.factory, FACTORY_AT);
        assert_eq!(t.entry_point, a20(ENTRY_POINT_AT));
        assert_eq!(t.exempt_holders, vec![EMISSION_POOL_ADDRESS.0]);
        let j = t.to_json();
        assert_eq!(j["format"], "tok1b-genesis-tables/1");
        assert_eq!(j["TOK1B_GENESIS_HASH_RECORDERS"][0][2], VR2_AT);
        // A book without MemberSBTv2 has no membership mint: refused.
        let e = genesis_tables_pinned(&fixture().to_string(), DRY_HASH, &pins())
            .expect_err("no SBT")
            .to_string();
        assert!(e.contains("MemberSBTv2"), "{e}");
        // The allocation is checked first.
        let mut bad = with_registry_and_sbt();
        let at = holder_of(&bad, "RESERVE_A");
        bad["pq_accounts"].as_object_mut().expect("pq").remove(&at);
        assert!(genesis_tables_pinned(&bad.to_string(), DRY_HASH, &pins()).is_err());
    }

    #[test]
    fn the_compiled_tables_must_carry_exactly_this_genesis() {
        use crate::tok1b_pq::{check_compiled_tables, CompiledTables};
        let v = with_registry_and_sbt();
        let t = genesis_tables_pinned(&v.to_string(), DRY_HASH, &pins()).expect("tables");
        let ex = [EMISSION_POOL_ADDRESS.0];
        let hardened = [(40_204u64, DRY_HASH)];
        let rec = [(40_204u64, DRY_HASH, a20(VR2_AT))];
        let sys = [(
            40_204u64,
            DRY_HASH,
            FACTORY_AT,
            a20(ENTRY_POINT_AT),
            &ex[..],
        )];
        let prof = [(40_204u64, DRY_HASH, profile_row(a20(VR2_AT)))];
        let good = CompiledTables {
            hardened: &hardened,
            recorders: &rec,
            membership_mint: Some(a20(SBT_AT)),
            system: &sys,
            entry_point: Some(a20(ENTRY_POINT_AT)),
            emission_profiles: &prof,
        };
        check_compiled_tables(&t, &good).expect("consistent tables");
        // Today's node build carries no TOK1B row: refused (the cut adds every row together).
        let none = CompiledTables {
            hardened: citrate_consensus::tok1b_hardening::TOK1B_HARDENED_GENESES,
            recorders: &[],
            membership_mint: None,
            system: &[],
            entry_point: None,
            emission_profiles: &[],
        };
        assert!(check_compiled_tables(&t, &none).is_err());
        // D1 (owner 2026-12-10): the emission profile row must name the book's
        // ValidatorRegistryV2 (the operator-owner payee policy) and the book's emission account.
        let other_vr2 = [(40_204u64, DRY_HASH, profile_row([0x6B; 20]))];
        let mut other_pool_row = profile_row(a20(VR2_AT));
        other_pool_row.emission_pool_holder = [0x6C; 20];
        let other_pool = [(40_204u64, DRY_HASH, other_pool_row)];
        let wrong_rec = [(40_204u64, DRY_HASH, a20(SBT_AT))];
        let twice = [(40_204u64, DRY_HASH), (40_204u64, DRY_HASH)];
        let other_ex = [[0x01; 20]];
        let wrong_sys = [(
            40_204u64,
            DRY_HASH,
            FACTORY_AT,
            a20(ENTRY_POINT_AT),
            &other_ex[..],
        )];
        for (what, c) in [
            (
                "hardened twice",
                CompiledTables {
                    hardened: &twice,
                    ..good_tables(&hardened, &rec, &sys, SBT_AT, &prof)
                },
            ),
            (
                "recorder is not VR2",
                CompiledTables {
                    recorders: &wrong_rec,
                    ..good_tables(&hardened, &rec, &sys, SBT_AT, &prof)
                },
            ),
            (
                "mint is not the SBT",
                CompiledTables {
                    membership_mint: Some(a20(VR2_AT)),
                    ..good_tables(&hardened, &rec, &sys, SBT_AT, &prof)
                },
            ),
            (
                "exempt list differs",
                CompiledTables {
                    system: &wrong_sys,
                    ..good_tables(&hardened, &rec, &sys, SBT_AT, &prof)
                },
            ),
            (
                "no system row",
                CompiledTables {
                    system: &[],
                    ..good_tables(&hardened, &rec, &sys, SBT_AT, &prof)
                },
            ),
            (
                "no EntryPoint row",
                CompiledTables {
                    entry_point: None,
                    ..good_tables(&hardened, &rec, &sys, SBT_AT, &prof)
                },
            ),
            (
                "EntryPoint is not the book's",
                CompiledTables {
                    entry_point: Some(a20(SBT_AT)),
                    ..good_tables(&hardened, &rec, &sys, SBT_AT, &prof)
                },
            ),
            (
                "no emission profile row (D1 policy off)",
                CompiledTables {
                    emission_profiles: &[],
                    ..good_tables(&hardened, &rec, &sys, SBT_AT, &prof)
                },
            ),
            (
                "emission profile names another ValidatorRegistryV2",
                CompiledTables {
                    emission_profiles: &other_vr2,
                    ..good_tables(&hardened, &rec, &sys, SBT_AT, &prof)
                },
            ),
            (
                "emission profile names another emission account",
                CompiledTables {
                    emission_profiles: &other_pool,
                    ..good_tables(&hardened, &rec, &sys, SBT_AT, &prof)
                },
            ),
        ] {
            assert!(check_compiled_tables(&t, &c).is_err(), "{what}");
        }
    }

    use crate::tok1b_pq::SystemRow as SysRow;

    fn good_tables<'a>(
        hardened: &'a [(u64, [u8; 32])],
        rec: &'a [(u64, [u8; 32], [u8; 20])],
        sys: &'a [SysRow<'a>],
        mint: &str,
        prof: &'a [(
            u64,
            [u8; 32],
            citrate_consensus::tok1b_profile::Tok1bEmissionProfile,
        )],
    ) -> crate::tok1b_pq::CompiledTables<'a> {
        crate::tok1b_pq::CompiledTables {
            hardened,
            recorders: rec,
            membership_mint: Some(a20(mint)),
            system: sys,
            entry_point: Some(a20(ENTRY_POINT_AT)),
            emission_profiles: prof,
        }
    }

    /// A valid emission profile row for the dry-run genesis naming `vr2`.
    fn profile_row(vr2: [u8; 20]) -> citrate_consensus::tok1b_profile::Tok1bEmissionProfile {
        citrate_consensus::tok1b_profile::Tok1bEmissionProfile {
            emission_pool_holder: EMISSION_POOL_ADDRESS.0,
            beta_start_secs: 1_900_000_000,
            mainnet_t0_secs: None,
            clock_window: 11,
            validator_registry_v2: vr2,
        }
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
        v["contracts"]["SbtGovernor"] = json!(BOOK_AT);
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
        v["contracts"]["TreasuryGovernor"] = json!(BOOK_AT);
        assert!(
            err(&v).contains("not on the block-0 keep list"),
            "{}",
            err(&v)
        );
        v["contracts"]
            .as_object_mut()
            .expect("book")
            .remove("TreasuryGovernor");
        v["contracts"]["MembershipStakeVault"] = json!(BOOK_AT);
        assert!(
            err(&v).contains("not on the block-0 keep list"),
            "{}",
            err(&v)
        );
    }

    #[test]
    fn a_book_entry_without_code_or_at_zero_is_refused() {
        let mut v = fixture();
        v["contracts"]["SbtGovernor"] = json!(BOOK_AT);
        assert!(err(&v).contains("no code"), "{}", err(&v));
        v["contracts"]["SbtGovernor"] = json!(format!("0x{}", "00".repeat(20)));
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

    // ── REVIEWER-H (84ead25b) follow-ups: book-bound immutables, PASS provenance, ceremony
    //    keep list, Arachnid storage, Rust re-verification of every validator PoP ──

    #[test]
    fn every_masked_immutable_is_bound_by_the_book() {
        // Missing binding.
        let mut v = fixture();
        v["immutables"]
            .as_object_mut()
            .expect("imm")
            .remove("Treasury");
        refused(
            &v,
            "Treasury: immutable governance is not bound by the ceremony book",
        );
        // A name the pin does not have.
        let mut v = fixture();
        v["immutables"]["Treasury"]["owner"] = json!("chain_id");
        refused(&v, "immutables: Treasury has no immutable owner in its pin");
        // A contract with no checked pin (the PQAccount pair is pinned exactly) or not booked.
        for c in ["PQAccount", "Nope"] {
            let mut v = fixture();
            v["immutables"][c] = json!({});
            refused(&v, "is not a pinned block-0 book contract");
        }
        // TeamVesting is bound to its schedule, never listed.
        let mut v = fixture();
        v["immutables"]["TeamVesting"] = json!({});
        refused(&v, "TeamVesting's words are bound to the book schedule");
        // A word that differs from its binding.
        let mut v = fixture();
        v["immutables"]["NodeGrantPool"] = governance_binding(0x43);
        refused(
            &v,
            "NodeGrantPool: immutable governance is not the ceremony book's value",
        );
        // A malformed raw word.
        let mut v = fixture();
        v["immutables"]["Treasury"]["governance"] = json!({"word": "0x1234"});
        refused(&v, "word is not 32 bytes of hex");
    }

    #[test]
    fn an_address_immutable_names_what_it_points_at() {
        let vr2 = addr20(VR2_AT);
        // Bound to a book contract by name: builds.
        let mut v = fixture();
        acct_mut(&mut v, TREASURY_AT)["code"] = json!(h(&protocol_code(0xe1, vr2)));
        v["immutables"]["Treasury"] = json!({"governance": {"book": "ValidatorRegistryV2"}});
        build(&v).expect("book-bound address immutable");
        // The same address as a raw word is refused (it must be named).
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(&vr2);
        v["immutables"]["Treasury"] = json!({"governance": {"word": h(&w)}});
        refused(&v, "a raw value equal to a block-0 code account's address");
        // A book name that is not booked.
        v["immutables"]["Treasury"] = json!({"governance": {"book": "Nope"}});
        refused(&v, "Treasury.governance: no book contract Nope");
        // Bound to the wrong book contract.
        v["immutables"]["Treasury"] = json!({"governance": {"book": "EntryPoint"}});
        refused(
            &v,
            "Treasury: immutable governance is not the ceremony book's value",
        );
        // A committed PQAccount by label.
        let ben = addr20(v["team_vesting"]["beneficiary"].as_str().expect("ben"));
        let mut v = fixture();
        acct_mut(&mut v, TREASURY_AT)["code"] = json!(h(&protocol_code(0xe1, ben)));
        v["immutables"]["Treasury"] = json!({"governance":
            {"pq_account": crate::tok1b_block0::TEAM_VESTING_BENEFICIARY_LABEL}});
        build(&v).expect("pq_account-bound address immutable");
        v["immutables"]["Treasury"] = json!({"governance": {"pq_account": "no such label"}});
        refused(&v, "is not exactly one committed PQAccount");
    }

    #[test]
    fn a_number_immutable_is_the_chain_id_or_a_decimal() {
        let chain = u64::try_from(GENESIS_CHAIN_ID).expect("chain");
        let mut imm = [0u8; 20];
        imm[12..].copy_from_slice(&chain.to_be_bytes());
        let mut v = fixture();
        acct_mut(&mut v, TREASURY_AT)["code"] = json!(h(&protocol_code(0xe1, imm)));
        v["immutables"]["Treasury"] = json!({"governance": "chain_id"});
        build(&v).expect("chain_id binding");
        v["immutables"]["Treasury"] = json!({"governance": {"uint": chain.to_string()}});
        build(&v).expect("uint binding");
        v["immutables"]["Treasury"] = json!({"governance": {"uint": (chain + 1).to_string()}});
        refused(
            &v,
            "Treasury: immutable governance is not the ceremony book's value",
        );
        v["immutables"]["Treasury"] = json!({"governance": {"uint": "0x10"}});
        refused(&v, "is not decimal");
    }

    fn addr20(s: &str) -> [u8; 20] {
        let b = hex::decode(s.trim_start_matches("0x")).expect("hex");
        <[u8; 20]>::try_from(b.as_slice()).expect("20 bytes")
    }

    #[test]
    fn the_book_hash_is_canonical_and_excludes_the_state_dump() {
        use crate::tok1b_block0::book_sha256;
        // Cross-language vector: Python json.dumps(sort_keys=True, separators=(",", ":"),
        // ensure_ascii=False) of the allocation minus `accounts`, sha256.
        let a = r#"{"profile":"tok1b","format":"tok1b-genesis-alloc/4","contracts":{"Treasury":"0x00000000000000000000000000000000000000e1","EntryPoint":"0x00000000000000000000000000000000000000c3"},"team_vesting":{"start":1800000000,"beneficiary":"0x01"},"accounts":[{"address":"0x01"}],"validators":[]}"#;
        assert_eq!(
            book_sha256(a).expect("hash"),
            "6cb7c0e4b6e14a79f92537578e2c72c50e42dd7d171f1b5bb79b4298b647aa57"
        );
        // The state dump does not move it; a book section does.
        let v = fixture();
        let base = book_sha256(&v.to_string()).expect("hash");
        let mut w = v.clone();
        w["accounts"].as_array_mut().expect("a").pop();
        assert_eq!(book_sha256(&w.to_string()).expect("hash"), base);
        let mut w = v;
        w["team_vesting"]["start"] = json!(VEST_START + 1);
        assert_ne!(book_sha256(&w.to_string()).expect("hash"), base);
    }

    #[test]
    fn the_genesis_check_result_names_its_book_and_script_commit() {
        let alloc = fixture().to_string();
        let p = prior(vec![(format!("0x{}", "5a".repeat(20)), 1, false)]);
        let run = |gc: &str| {
            build_genesis_pinned(
                &alloc,
                std::slice::from_ref(&p),
                &inputs(),
                BuildMode::Rehearsal,
                Some(TRANSFERS_PASS),
                Some(gc),
                &pins(),
            )
        };
        let pass = genesis_check_pass(&alloc);
        run(&pass).expect("PASS with provenance");
        let book = crate::tok1b_block0::book_sha256(&alloc).expect("book");
        let mut other_book = fixture();
        other_book["team_vesting"]["start"] = json!(VEST_START + 1);
        let other = crate::tok1b_block0::book_sha256(&other_book.to_string()).expect("b");
        for (bad, want) in [
            (
                pass.replace(&format!("book_sha256={book}\n"), ""),
                "another ceremony book",
            ),
            (pass.replace(&book, &other), "another ceremony book"),
            (
                pass.replace(&format!("script_commit={SCRIPT_COMMIT}\n"), ""),
                "script commit",
            ),
            (
                pass.replace(SCRIPT_COMMIT, &SCRIPT_COMMIT[..39]),
                "script commit",
            ),
            (
                pass.replace(SCRIPT_COMMIT, &"0".repeat(40)),
                "script commit",
            ),
            (
                pass.replace(SCRIPT_COMMIT, &SCRIPT_COMMIT.to_uppercase()),
                "script commit",
            ),
        ] {
            let e = run(&bad).expect_err(want).to_string();
            assert!(e.contains(want), "{want}: {e}");
        }
    }

    /// REVIEWER-X (#566 @4b848dd4): the PASS names the block-0 state root of the devnet it
    /// checked, and the builder refuses unless that is the root of the allocation it builds.
    #[test]
    fn the_genesis_check_result_binds_the_checked_state_root() {
        let alloc = fixture().to_string();
        let p = prior(vec![(format!("0x{}", "5a".repeat(20)), 1, false)]);
        let run = |gc: &str| {
            build_genesis_pinned(
                &alloc,
                std::slice::from_ref(&p),
                &inputs(),
                BuildMode::Rehearsal,
                Some(TRANSFERS_PASS),
                Some(gc),
                &pins(),
            )
        };
        let pass = genesis_check_pass(&alloc);
        run(&pass).expect("the PASS names this allocation's root");
        let line = pass
            .lines()
            .find(|l| l.starts_with("state_root="))
            .expect("root line");
        for (bad, want) in [
            (
                pass.replace(&format!("{line}\n"), ""),
                "does not name the block-0 state root",
            ),
            (
                pass.replace(line, &format!("state_root=0x{}", "ab".repeat(32))),
                "another state",
            ),
            (
                pass.replace(line, "state_root=0x1234"),
                "does not name the block-0 state root",
            ),
        ] {
            let e = run(&bad).expect_err(want).to_string();
            assert!(e.contains(want), "{want}: {e}");
        }
    }

    /// The allocation's state root is the Ethereum/Citrate MPT account trie (mpt_state rules):
    /// empty accounts absent, storage zero values absent, code hash KECCAK_EMPTY when codeless.
    #[test]
    fn the_alloc_state_root_follows_the_mpt_rules() {
        use crate::genesis::GenesisAccount;
        use crate::tok1b_block0::alloc_state_root;
        use citrate_execution::state::mpt::{EMPTY_ROOT, KECCAK_EMPTY};
        assert_eq!(alloc_state_root(&[]), EMPTY_ROOT);
        let a =
            |b: u8, bal: u64, nonce: u64, code: Option<Vec<u8>>, st: Vec<([u8; 32], [u8; 32])>| {
                GenesisAccount {
                    address: Address([b; 20]),
                    balance: U256::from(bal),
                    nonce,
                    code,
                    storage: st,
                }
            };
        // An empty account never moves the root.
        assert_eq!(alloc_state_root(&[a(1, 0, 0, None, vec![])]), EMPTY_ROOT);
        let one = alloc_state_root(&[a(2, 5, 1, None, vec![])]);
        assert_ne!(one, EMPTY_ROOT);
        assert_eq!(
            alloc_state_root(&[a(1, 0, 0, None, vec![]), a(2, 5, 1, None, vec![])]),
            one
        );
        // Code with the empty keccak is the same as no code.
        assert_eq!(alloc_state_root(&[a(2, 5, 1, Some(vec![]), vec![])]), one);
        // Storage and code move it.
        assert_ne!(
            alloc_state_root(&[a(2, 5, 1, Some(vec![0x60]), vec![])]),
            one
        );
        assert_ne!(
            alloc_state_root(&[a(2, 5, 1, None, vec![([1; 32], [2; 32])])]),
            one
        );
        // Cross-check against the chain's own leaf encoding (mpt_state::encode_account) and
        // trie builder: the same root the node commits under the MPT rule.
        use citrate_execution::state::{mpt, mpt_state};
        let code = vec![0x60u8, 0x80];
        let st = vec![([1u8; 32], [2u8; 32]), ([3u8; 32], [0u8; 32])];
        let mine = alloc_state_root(&[a(7, 9, 3, Some(code.clone()), st.clone())]);
        let storage_root = mpt::root_from_sorted(
            st.iter()
                .filter_map(|(k, v)| {
                    mpt_state::encode_storage_value(v)
                        .map(|e| (mpt_state::storage_trie_key(k).to_vec(), e))
                })
                .collect(),
        );
        let acct = citrate_execution::types::AccountState {
            nonce: 3,
            balance: U256::from(9u64),
            code_hash: citrate_consensus::types::Hash::new(mpt::keccak(&code)),
            ..Default::default()
        };
        let leaf = mpt_state::encode_account(&acct, &storage_root).expect("non-empty");
        let want =
            mpt::root_from_sorted(vec![(mpt_state::account_trie_key(&[7; 20]).to_vec(), leaf)]);
        assert_eq!(mine, want);
        assert_ne!(KECCAK_EMPTY, [0u8; 32]);
    }

    #[test]
    fn a_ceremony_genesis_books_exactly_the_keep_list() {
        let p = prior(vec![(format!("0x{}", "5a".repeat(20)), 1, false)]);
        let run = |v: &Value, mode: BuildMode| {
            build_genesis(
                &v.to_string(),
                std::slice::from_ref(&p),
                &inputs(),
                mode,
                Some(TRANSFERS_PASS),
            )
        };
        run(&final_fixture(), BuildMode::Ceremony).expect("the whole keep list");
        // A ceremony book short of one keep-list name (its account removed too).
        let mut v = final_fixture();
        let at = v["contracts"]["WorkMarket"]
            .as_str()
            .expect("wm")
            .to_string();
        v["contracts"]
            .as_object_mut()
            .expect("c")
            .remove("WorkMarket");
        v["accounts"]
            .as_array_mut()
            .expect("a")
            .retain(|a| a["address"] != at.as_str());
        let e = run(&v, BuildMode::Ceremony).expect_err("short").to_string();
        assert!(e.contains("WorkMarket is missing"), "{e}");
        // A rehearsal may book a subset.
        let mut r = fixture();
        r["inputs_status"] = json!("rehearsal");
        run(&r, BuildMode::Rehearsal).expect("rehearsal subset");
    }

    /// [`final_fixture`] as the SOAK cut: owner round 8 (2026-12-09T16:55:19Z) puts every
    /// keep-list contract in the soak block 0, so it is the final book under `keep_profile: soak`.
    fn soak_final_fixture() -> Value {
        let mut v = final_fixture();
        v["keep_profile"] = json!("soak");
        v
    }

    /// The block-0 contracts the six V060 contracts need (owner round 8 item 2, CUTOVER G-7).
    const ROUND8_DEPENDENCIES: [&str; 5] = [
        "GovernanceTimelock",
        "FederatedRoundLedger",
        "GuardianRecoveryModule",
        "OrganizationSBT",
        "AgentSBT",
    ];
    const V060_SIX: [&str; 6] = [
        "FLRoundVerifier",
        "WorkMarket",
        "WorkAttestations",
        "GuardianRecoveryModuleV2",
        "OrgBudgets",
        "GuardianCancellerV2",
    ];

    /// Owner round 8 item 2 (supersedes the 09:18Z exclusion): the soak block 0 is the full
    /// list; the profile switch stays explicit, and soak == final.
    #[test]
    fn the_soak_keep_list_is_the_full_list() {
        assert!(
            SOAK_EXCLUDED.is_empty(),
            "nothing is excluded from the soak"
        );
        for name in V060_SIX.iter().chain(ROUND8_DEPENDENCIES.iter()) {
            assert!(KEEP_LIST.contains(name), "{name} is in block 0");
        }
        assert_eq!(KeepProfile::Soak.keep_list(), KEEP_LIST.to_vec());
        assert_eq!(KeepProfile::Final.keep_list(), KEEP_LIST.to_vec());
    }

    #[test]
    fn the_keep_profile_is_explicit_never_inferred() {
        let mut v = fixture();
        v.as_object_mut().expect("o").remove("keep_profile");
        refused(&v, "keep_profile");
        for bad in ["", "both", "SOAK", "rehearsal"] {
            let mut v = fixture();
            v["keep_profile"] = json!(bad);
            refused(&v, "keep_profile");
        }
        // The rehearsal subset passes under either profile.
        let mut v = fixture();
        v["keep_profile"] = json!("soak");
        config_from_alloc_pinned(&v.to_string(), &pins()).expect("soak subset");
    }

    #[test]
    fn a_soak_ceremony_books_every_keep_list_contract() {
        let p = prior(vec![(format!("0x{}", "5a".repeat(20)), 1, false)]);
        let run = |v: &Value| {
            build_genesis(
                &v.to_string(),
                std::slice::from_ref(&p),
                &inputs(),
                BuildMode::Ceremony,
                Some(TRANSFERS_PASS),
            )
        };
        run(&soak_final_fixture()).expect("the full list under soak, Ceremony mode");
        // A soak book short of any one of the six or of their dependencies is refused.
        for name in V060_SIX.iter().chain(ROUND8_DEPENDENCIES.iter()) {
            let mut v = soak_final_fixture();
            let at = v["contracts"][name].as_str().expect("booked").to_string();
            v["contracts"].as_object_mut().expect("c").remove(*name);
            v["accounts"]
                .as_array_mut()
                .expect("a")
                .retain(|a| a["address"] != at.as_str());
            let e = run(&v).expect_err("short").to_string();
            assert!(e.contains(&format!("{name} is missing")), "{e}");
        }
    }

    #[test]
    fn the_arachnid_factory_carries_no_storage() {
        let mut v = fixture();
        acct_mut(&mut v, "0x4e59b44847b379578588920ca78fbf26c0b4956c")["storage"] =
            json!({h(&vr2_slot(0)): h(&[1u8; 32])});
        refused(&v, "the Arachnid factory carries storage");
    }

    // ── validators: the ML-DSA-65 PoP re-verified in Rust (test keys only) ──

    fn map_slot(key: &[u8; 32], slot: u64) -> [u8; 32] {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(key);
        b[56..].copy_from_slice(&slot.to_be_bytes());
        kk(&b)
    }

    fn slot_add(base: &[u8; 32], i: u64) -> [u8; 32] {
        let mut w = [0u8; 32];
        (primitive_types::U256::from_big_endian(base) + primitive_types::U256::from(i))
            .to_big_endian(&mut w);
        w
    }

    struct TestValidator {
        entry: Value,
        storage: Vec<([u8; 32], [u8; 32])>,
    }

    /// A validator key set from test seed `seed`: its book entry (PoP signed over the bind
    /// digest at `chain`/`registry`/`nonce` with `ctx`) and the registry storage bindKeys
    /// writes for it.
    fn test_validator(
        seed: u8,
        institution: bool,
        chain: u64,
        registry: [u8; 20],
        bind_count: u64,
        ctx: &[u8],
    ) -> TestValidator {
        use libcrux_ml_dsa::ml_dsa_65::{generate_key_pair, sign};
        let kp = generate_key_pair([seed; 32]);
        let pk: [u8; 1952] = *kp.verification_key.as_ref();
        let holder = kk(&[b'h', seed]);
        let node_id = kk(&[b'n', seed]);
        let ed_key = kk(&[b'e', seed]);
        let (vx, vy) = (kk(&[b'x', seed]), kk(&[b'y', seed]));
        let d = crate::tok1b_validators::bind_digest(
            institution,
            chain,
            &registry,
            &holder,
            &node_id,
            &ed_key,
            &vx,
            &vy,
            &pk,
            bind_count,
        );
        let pop = sign(&kp.signing_key, &d, ctx, [seed ^ 0x5a; 32]).expect("sign");
        let mut storage = Vec::new();
        let p = map_slot(&ed_key, crate::tok1b_validators::VR2_MLDSA_PK_SLOT);
        let mut marker = [0u8; 32];
        marker[24..].copy_from_slice(&3905u64.to_be_bytes());
        storage.push((p, marker));
        let data = kk(&p);
        for (j, c) in (0u64..).zip(pk.chunks(32)) {
            let w: [u8; 32] = c.try_into().expect("32");
            if w != [0u8; 32] {
                storage.push((slot_add(&data, j), w));
            }
        }
        if !institution {
            let base = map_slot(&holder, crate::tok1b_validators::VR2_KEYS_SLOT);
            let mut flags = [0u8; 32];
            flags[23] = 1; // live
            flags[31] = seed; // bindSeq
            let mut ks = vec![node_id, ed_key, vx, vy, flags, kk(&pk)];
            for (k, w) in ks.drain(..).enumerate() {
                storage.push((slot_add(&base, k as u64), w));
            }
        }
        TestValidator {
            entry: json!({"kind": if institution {"institution"} else {"token"},
                "holder": h(&holder), "node_id": h(&node_id), "ed_key": h(&ed_key),
                "vrf_x": h(&vx), "vrf_y": h(&vy), "mldsa_pk": h(&pk),
                "mldsa_pop": h(pop.as_ref())}),
            storage,
        }
    }

    fn chain() -> u64 {
        u64::try_from(GENESIS_CHAIN_ID).expect("chain")
    }

    const POP_CTX: &[u8] = b"citrate-validator-pq-pop/v1";

    /// `v` with validators `vs` in the book and their storage in the registry.
    fn with_validators(mut v: Value, vs: &[&TestValidator]) -> Value {
        let mut book = Vec::new();
        for t in vs {
            book.push(t.entry.clone());
            for (k, w) in &t.storage {
                acct_mut(&mut v, VR2_AT)["storage"][h(k)] = json!(h(w));
            }
        }
        v["validators"] = json!(book);
        v
    }

    #[test]
    fn every_book_validator_pop_is_reverified_in_rust() {
        let vr2 = addr20(VR2_AT);
        let a = test_validator(1, false, chain(), vr2, 0, POP_CTX);
        let b = test_validator(2, true, chain(), vr2, 0, POP_CTX);
        build(&with_validators(fixture(), &[&a, &b])).expect("token + institution key sets");
        // A PoP over another chain, registry or nonce, or under another context, is refused.
        for t in [
            test_validator(3, false, chain() + 1, vr2, 0, POP_CTX),
            test_validator(3, false, chain(), [0xd2; 20], 0, POP_CTX),
            test_validator(3, false, chain(), vr2, 1, POP_CTX),
            test_validator(3, false, chain(), vr2, 0, b"citrate-consensus/v1/vote"),
            test_validator(3, true, chain(), [0xd2; 20], 0, POP_CTX),
        ] {
            refused(
                &with_validators(fixture(), &[&t]),
                "proof of possession does not verify",
            );
        }
        // A PoP of another key (the book swaps PoPs between two validators).
        let c = test_validator(4, false, chain(), vr2, 0, POP_CTX);
        let mut v = with_validators(fixture(), &[&a, &c]);
        let pa = v["validators"][0]["mldsa_pop"].clone();
        v["validators"][0]["mldsa_pop"] = v["validators"][1]["mldsa_pop"].clone();
        v["validators"][1]["mldsa_pop"] = pa;
        refused(&v, "proof of possession does not verify");
        // Wrong lengths.
        let mut v = with_validators(fixture(), &[&a]);
        v["validators"][0]["mldsa_pk"] = json!("0x00");
        refused(&v, "mldsa_pk: not 1952 bytes");
        // Listed twice.
        refused(&with_validators(fixture(), &[&a, &a]), "listed twice");
    }

    #[test]
    fn the_registry_holds_exactly_the_book_validators_keys() {
        let vr2 = addr20(VR2_AT);
        let a = test_validator(1, false, chain(), vr2, 0, POP_CTX);
        // The book lists it but the registry does not hold the key.
        let mut v = fixture();
        v["validators"] = json!([a.entry.clone()]);
        refused(&v, "does not hold its ML-DSA key");
        // One key word differs.
        let mut v = with_validators(fixture(), &[&a]);
        let (k, w) = a.storage[1];
        let mut w2 = w;
        w2[0] ^= 1;
        acct_mut(&mut v, VR2_AT)["storage"][h(&k)] = json!(h(&w2));
        refused(&v, "the registry's ML-DSA key differs from the book's");
        // The token key set differs (mldsaPkHash, then live).
        for idx in [5u64, 4] {
            let mut v = with_validators(fixture(), &[&a]);
            let holder = hex::decode(
                a.entry["holder"]
                    .as_str()
                    .expect("h")
                    .trim_start_matches("0x"),
            )
            .expect("hex");
            let base = map_slot(
                &holder.try_into().expect("32"),
                crate::tok1b_validators::VR2_KEYS_SLOT,
            );
            acct_mut(&mut v, VR2_AT)["storage"][h(&slot_add(&base, idx))] = json!(h(&[7u8; 32]));
            refused(&v, "key set for the token differs from the book");
        }
        // The registry holds a key the book does not list.
        let b = test_validator(2, false, chain(), vr2, 0, POP_CTX);
        let mut v = with_validators(fixture(), &[&a, &b]);
        v["validators"].as_array_mut().expect("v").pop();
        refused(&v, "holds an ML-DSA key the book does not list");
        assert_eq!(crate::tok1b_validators::PK_LENGTH_MARKER, 2 * 1952 + 1);
    }

    // ── lead decision D (2026-12-08): EntryPoint v0.7's SenderCreator, and no other child ──

    fn with_code_at(mut v: Value, at: &str) -> Value {
        v["accounts"]
            .as_array_mut()
            .expect("accounts")
            .push(json!({"address": at, "balance": "0x0", "nonce": 1, "code": "0x6080"}));
        sort_accounts(&mut v);
        v
    }

    #[test]
    fn the_sender_creator_is_booked_at_the_entry_points_first_create_address() {
        let ep = addr20(ENTRY_POINT_AT);
        let sc = h(&crate::tok1b_block0::create_address(&ep, 1));
        // keccak256(rlp([sender, nonce]))[12..]: the EVM CREATE rule (vectors below).
        let mut v = with_code_at(fixture(), &sc);
        v["contracts"]["SenderCreator"] = json!(sc);
        build(&v).expect("SenderCreator at CREATE(EntryPoint, 1), pinned");
        // Booked anywhere else: refused.
        let other = h(&crate::tok1b_block0::create_address(&ep, 2));
        let mut v = with_code_at(fixture(), &other);
        v["contracts"]["SenderCreator"] = json!(other);
        refused(&v, "SenderCreator: not the EntryPoint's first CREATE child");
        // Booked without an EntryPoint: refused.
        let mut v = with_code_at(fixture(), &sc);
        v["contracts"]["SenderCreator"] = json!(sc);
        v["contracts"]
            .as_object_mut()
            .expect("c")
            .remove("EntryPoint");
        acct_mut(&mut v, ENTRY_POINT_AT)["code"] = json!(null);
        assert!(err(&v).contains("SenderCreator"), "{}", err(&v));
        // Its runtime is pinned like every book contract.
        let mut v = with_code_at(fixture(), &sc);
        v["contracts"]["SenderCreator"] = json!(sc);
        acct_mut(&mut v, &sc)["code"] = json!("0x6081");
        refused(&v, "SenderCreator: runtime code does not match");
    }

    #[test]
    fn create_address_matches_known_vectors() {
        use crate::tok1b_block0::create_address;
        // The classic CREATE vectors (sender 0x6ac7ea33..., nonces 0 and 1) and the canonical
        // ERC-4337 v0.7 deployment: EntryPoint 0x0000000071727De22E5E9d8BAf0edAc6f37da032
        // created its SenderCreator at nonce 1.
        let s = addr20("0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0");
        assert_eq!(
            h(&create_address(&s, 0)),
            "0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d"
        );
        assert_eq!(
            h(&create_address(&s, 1)),
            "0x343c43a37d37dff08ae8c4a11544c718abb4fcf8"
        );
        let ep = addr20("0x0000000071727de22e5e9d8baf0edac6f37da032");
        assert_eq!(
            h(&create_address(&ep, 1)),
            "0xefc2c1444ebcc4db75e7613d20c6a62ff67a167c"
        ); // Nonces at and above 0x80 are RLP strings, not single bytes (differential review: the
           // earlier encoding aliased them). Vectors: `cast compute-address --nonce n`.
        for (n, want) in [
            (127u64, "0x06d9a77f5e4b311bae8d559db9cdb4df94104aa0"),
            (128, "0x08e190dcb7b73f5fcdabb43e102215c83659a76d"),
            (255, "0x3ef7c1a519e4b4431e317d7839340e3139b03c65"),
            (256, "0x3837c1ae70354f670550c746580199ac6a73cb0a"),
            (65_535, "0x65260eecff4edebabe134f76f1f39a91defde56c"),
            (16_777_216, "0x2f7e0b32826965de88a6febf0f35f55fdc22b262"),
        ] {
            assert_eq!(h(&create_address(&s, n)), want, "nonce {n}");
        }
    }

    #[test]
    fn any_other_unbooked_child_is_still_refused() {
        let ep = addr20(ENTRY_POINT_AT);
        // The EntryPoint's second CREATE child, the factory's, a protocol contract's: never
        // admitted by a generic child rule.
        for (parent, n) in [
            (ep, 2u64),
            (ep, 1),
            (FACTORY_AT, 1),
            (addr20(TREASURY_AT), 1),
        ] {
            let at = h(&crate::tok1b_block0::create_address(&parent, n));
            refused(
                &with_code_at(fixture(), &at),
                "code that is neither a bucket holder, a keep-list book entry nor the Arachnid factory",
            );
        }
    }

    // ── lead decision D6: every privileged role is a factory hybrid PQAccount in block 0 ──

    fn role_at(v: &Value, label: &str) -> String {
        v["pq_accounts"]
            .as_object()
            .expect("pq")
            .iter()
            .find(|(_, e)| e["label"] == label)
            .map(|(a, _)| a.clone())
            .expect("role committed")
    }

    #[test]
    fn every_role_is_a_committed_unfunded_pq_account() {
        assert_eq!(
            crate::tok1b_block0::ROLE_LABELS.to_vec(),
            vec![
                "role:Guardian",
                "role:Emergency",
                "role:Orchestrator",
                "role:InitialAttestor",
                "role:PaymasterOwner",
                "role:FLCoordinator",
                "role:FLCommitter"
            ]
        );
        build(&fixture()).expect("four role PQAccounts, unfunded, validated");
        for label in crate::tok1b_block0::ROLE_LABELS {
            // Missing.
            let mut v = fixture();
            let at = role_at(&v, label);
            v["pq_accounts"].as_object_mut().expect("pq").remove(&at);
            assert!(
                err(&v).contains("committed exactly once")
                    || err(&v).contains("neither a bucket holder"),
                "{label}: {}",
                err(&v)
            );
            // Funded (a role never holds SALT; the supply stays the cap).
            let mut v = fixture();
            let at = role_at(&v, label);
            acct_mut(&mut v, &at)["balance"] = json!("0x1");
            let t = holder_of(&v, "TREASURY");
            let tb = U256::from_str_radix(
                acct_mut(&mut v, &t)["balance"]
                    .as_str()
                    .expect("b")
                    .trim_start_matches("0x"),
                16,
            )
            .expect("u");
            acct_mut(&mut v, &t)["balance"] = json!(format!("0x{:x}", tb - U256::one()));
            assert!(
                err(&v).contains("holds SALT") || err(&v).contains("is not"),
                "{label}: {}",
                err(&v)
            );
            // Stored config off the committed one.
            let mut v = fixture();
            let at = role_at(&v, label);
            let st = acct_mut(&mut v, &at)["storage"]
                .as_object_mut()
                .expect("st");
            let k = st.keys().next().expect("slot").clone();
            st.insert(k, json!(h(&[0x77u8; 32])));
            assert!(
                build(&v).is_err(),
                "{label}: a role whose stored config differs is refused"
            );
            // Two co-signers the same (rules 15/17: distinct co-signers; the one-signer attestor
            // reuses a guardian's).
            let mut v = fixture();
            let at = role_at(&v, label);
            let cs = v["pq_accounts"][&at]["config"]["signer_cosigners"].clone();
            let gs = v["pq_accounts"][&at]["config"]["guardian_cosigners"].clone();
            let dup = if cs.as_array().map_or(0, Vec::len) > 1 {
                (1, cs[0].clone())
            } else {
                (0, gs[0].clone())
            };
            v["pq_accounts"][&at]["config"]["signer_cosigners"][dup.0] = dup.1;
            assert!(build(&v).is_err(), "{label}: duplicate co-signers refused");
        }
    }

    // ── lead decision D7: the top-up floor bounds are block-0 config, checked by the builder ──

    #[test]
    fn the_topup_floor_bounds_are_written_into_governed_parameters() {
        use crate::tok1b_block0::GOVERNED_PARAMS_FLOOR_ID;
        assert_eq!(
            GOVERNED_PARAMS_FLOOR_ID,
            kk(b"emission.topup_trigger_floor")
        );
        let p = prior(vec![(format!("0x{}", "5a".repeat(20)), 1, false)]);
        let run = |v: &Value| {
            build_genesis(
                &v.to_string(),
                std::slice::from_ref(&p),
                &inputs(),
                BuildMode::Ceremony,
                Some(TRANSFERS_PASS),
            )
        };
        run(&final_fixture()).expect("the entered bounds are in block 0");
        let gp = |v: &Value| {
            v["contracts"]["GovernedParameters"]
                .as_str()
                .expect("gp")
                .to_string()
        };
        // Not written at all, or written with other bounds: refused (the inputs are the owner's).
        for (st, why) in [
            (json!({}), "absent"),
            (floor_storage(sentinel() - 1, sentinel()), "min"),
            (floor_storage(sentinel(), sentinel() + 1), "max"),
        ] {
            let mut v = final_fixture();
            let at = gp(&v);
            acct_mut(&mut v, &at)["storage"] = st;
            let e = run(&v).expect_err(why).to_string();
            assert!(e.contains("top-up trigger floor"), "{why}: {e}");
        }
        // A rehearsal book without GovernedParameters has nothing to check.
        build_genesis(
            &fixture().to_string(),
            &[p],
            &inputs(),
            BuildMode::Rehearsal,
            Some(TRANSFERS_PASS),
        )
        .expect("rehearsal subset");
    }

    // ── owner round 7 item 8a: one factory PQAccount coinbase per producer ──

    #[test]
    fn every_producer_has_a_committed_unfunded_coinbase_pq_account() {
        let labels = crate::tok1b_block0::PRODUCER_LABELS;
        assert_eq!(labels.len(), 7);
        for (i, l) in labels.iter().enumerate() {
            assert_eq!(
                *l,
                format!("producer:{i}"),
                "the label carries the producer index"
            );
        }
        let v = with_registry_and_sbt();
        build(&v).expect("seven producer coinbases");
        // The tables name them by producer index, for the node's coinbase config.
        let t = genesis_tables_pinned(&v.to_string(), [7u8; 32], &pins()).expect("tables");
        assert_eq!(t.producer_coinbases.len(), 7);
        for (i, a) in t.producer_coinbases.iter().enumerate() {
            assert_eq!(h(a), role_at(&v, &format!("producer:{i}")), "producer {i}");
        }
        assert_eq!(t.to_json()["PRODUCER_COINBASES"][3][0], 3);
        // Missing one, funding one: refused like every role.
        let mut v = fixture();
        let at = role_at(&v, "producer:6");
        v["pq_accounts"].as_object_mut().expect("pq").remove(&at);
        assert!(build(&v).is_err(), "a missing producer coinbase is refused");
        let mut v = fixture();
        let at = role_at(&v, "producer:0");
        acct_mut(&mut v, &at)["balance"] = json!("0x1");
        let t = holder_of(&v, "TREASURY");
        let tb = U256::from_str_radix(
            acct_mut(&mut v, &t)["balance"]
                .as_str()
                .expect("b")
                .trim_start_matches("0x"),
            16,
        )
        .expect("u");
        acct_mut(&mut v, &t)["balance"] = json!(format!("0x{:x}", tb - U256::one()));
        assert!(build(&v).is_err(), "a funded producer coinbase is refused");
    }

    // ── owner round 7 item 8b: the paymaster's genesis deposit is carved from TREASURY ──

    const PAYMASTER_AT: &str = "0x00000000000000000000000000000000000000d7";

    /// The fixture with the paymaster booked and `d` grains of TREASURY deposited for it in the
    /// EntryPoint (EntryPoint balance d, deposits[paymaster].deposit = d, Treasury = bucket - d).
    fn with_paymaster(d: u128) -> Value {
        let mut v = with_account(
            fixture(),
            json!({"address": PAYMASTER_AT, "balance": "0x0", "nonce": 1, "code": "0x6080"}),
        );
        v["contracts"]["Paymaster"] = json!(PAYMASTER_AT);
        fund_paymaster(&mut v, PAYMASTER_AT, d);
        v
    }

    /// Deposit `d` grains of TREASURY for the paymaster at `pm` in the fixture's EntryPoint.
    fn fund_paymaster(v: &mut Value, pm: &str, d: u128) {
        v["paymaster_deposit"] = json!(d.to_string());
        let mut key = [0u8; 64];
        key[12..32].copy_from_slice(&addr20(pm));
        let slot = kk(&key); // StakeManager.deposits (slot 0)[paymaster].deposit
        let mut w = [0u8; 32];
        w[16..].copy_from_slice(&d.to_be_bytes());
        acct_mut(v, ENTRY_POINT_AT)["balance"] = json!(format!("0x{d:x}"));
        acct_mut(v, ENTRY_POINT_AT)["storage"] = if d == 0 {
            json!({})
        } else {
            json!({h(&slot): h(&w)})
        };
        let t = holder_of(v, "TREASURY");
        let tb = bucket_grains("TREASURY").expect("bucket");
        acct_mut(v, &t)["balance"] = json!(format!("0x{:x}", tb - d));
    }

    #[test]
    fn the_paymaster_deposit_is_carved_from_treasury_and_bound_three_ways() {
        let d = 1_000_000u128 * 10u128.pow(18);
        build(&with_paymaster(d))
            .expect("Treasury - D, EntryPoint D, deposits[paymaster] = D, book D");
        // The book's D differs.
        let mut v = with_paymaster(d);
        v["paymaster_deposit"] = json!((d + 1).to_string());
        assert!(err(&v).contains("paymaster deposit"), "{}", err(&v));
        // The EntryPoint's recorded deposit differs from its balance.
        let mut v = with_paymaster(d);
        acct_mut(&mut v, ENTRY_POINT_AT)["storage"] = json!({});
        assert!(err(&v).contains("paymaster deposit"), "{}", err(&v));
        // Treasury not reduced: the supply is over the cap.
        let mut v = with_paymaster(d);
        let t = holder_of(&v, "TREASURY");
        acct_mut(&mut v, &t)["balance"] =
            json!(format!("0x{:x}", bucket_grains("TREASURY").expect("b")));
        assert!(build(&v).is_err(), "the deposit comes out of TREASURY");
        // A funded EntryPoint without a booked paymaster is SALT outside the buckets.
        let mut v = with_paymaster(d);
        v["contracts"]
            .as_object_mut()
            .expect("c")
            .remove("Paymaster");
        v.as_object_mut().expect("o").remove("paymaster_deposit");
        assert!(build(&v).is_err());
        // Zero deposit: refused (a paymaster in block 0 is funded).
        assert!(err(&with_paymaster(0)).contains("paymaster deposit"));
        // REVIEWER-GEN: a fixed cap, the same in the builder and GenesisCheck.
        let cap = crate::tok1b_block0::PAYMASTER_DEPOSIT_MAX_GRAINS;
        assert_eq!(cap, 1_000_000u128 * 10u128.pow(18), "0.1% of the supply");
        build(&with_paymaster(cap)).expect("at the cap");
        assert!(
            err(&with_paymaster(cap + 1)).contains("above the cap"),
            "{}",
            err(&with_paymaster(cap + 1))
        );
    }

    // ── GENESIS-NODE T-1 (lead 2026-12-09): block 0's timestamp comes from the book ──

    #[test]
    fn the_genesis_timestamp_is_the_books_and_not_after_go_time() {
        let v = fixture();
        build(&v).expect("genesis_timestamp <= go_time");
        assert_eq!(
            genesis_timestamp_pinned(&v.to_string(), &pins()).expect("ts"),
            GENESIS_TS
        );
        // Later than go time: producers would wait for it.
        let mut w = fixture();
        w["genesis_timestamp"] = json!(GENESIS_TS + 3601);
        assert!(err(&w).contains("go time"), "{}", err(&w));
        // Zero or missing: refused.
        let mut w = fixture();
        w["genesis_timestamp"] = json!(0);
        assert!(err(&w).contains("genesis_timestamp"), "{}", err(&w));
        let mut w = fixture();
        w.as_object_mut().expect("o").remove("genesis_timestamp");
        assert!(build(&w).is_err());
        // Never before a contract's ceremony deploy time (a deployedAt immutable).
        let mut w = fixture();
        let mut imm = [0u8; 20];
        imm[12..].copy_from_slice(&(GENESIS_TS + 1).to_be_bytes());
        acct_mut(&mut w, TREASURY_AT)["code"] = json!(h(&protocol_code(0xe1, imm)));
        w["immutables"]["Treasury"] = json!({"governance": {"uint": (GENESIS_TS + 1).to_string()}});
        // The stand-in names its immutable `governance`; rename the pin's name to deployedAt.
        let mut cp = contract_pins();
        for pin in cp.iter_mut().filter(|x| x.name == "Treasury") {
            pin.immutables = &[ImmutableRef {
                name: "deployedAt",
                offset: 3,
            }];
        }
        w["immutables"]["Treasury"] = json!({"deployedAt": {"uint": (GENESIS_TS + 1).to_string()}});
        let e = config_from_alloc_pinned(
            &w.to_string(),
            &Block0Pins {
                pq: pq_pins(),
                contracts: &cp,
            },
        )
        .expect_err("deployed after genesis")
        .to_string();
        assert!(e.contains("deployedAt"), "{e}");
    }

    #[test]
    fn the_keep_list_is_the_lead_decision() {
        assert_eq!(KEEP_LIST.len(), 36);
        let unique: HashSet<&str> = KEEP_LIST.iter().copied().collect();
        assert_eq!(unique.len(), 36, "no name twice");
        // Owner round 8 item 2 / item 4 (CUTOVER G-7): the six V060 contracts' block-0
        // dependencies are kept too.
        for inn in ROUND8_DEPENDENCIES {
            assert!(KEEP_LIST.contains(&inn), "{inn} is a block-0 contract");
        }
        // Owner round 7 item 8b: the verifying paymaster is a block-0 contract.
        assert!(KEEP_LIST.contains(&"Paymaster"));
        // Lead decision D (2026-12-08): EntryPoint v0.7's SenderCreator child is an explicit entry.
        assert!(KEEP_LIST.contains(&"SenderCreator"));
        // Owner round 6 item 5: the TEAM_VESTING wallet is a block-0 contract.
        assert!(KEEP_LIST.contains(&"TeamVesting"));
        // B21 G1/G2 and B22: the STARK verifier and the PQ account set are in, Semaphore is out.
        for inn in [
            "CitrateMembershipVerifierV2",
            "PQAccount",
            "PQAccountFactory",
            "EntryPoint",
        ] {
            assert!(KEEP_LIST.contains(&inn), "{inn} is a block-0 contract");
        }
        for out in [
            "SemaphoreVerifier",
            "CitrateMembershipVerifier",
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
