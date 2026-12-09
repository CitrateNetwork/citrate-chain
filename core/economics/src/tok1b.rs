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
//! * the chain id is the generated `GENESIS_CHAIN_ID`.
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
    accounts: Vec<AllocAccount>,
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
            "balance": "0x0", "nonce": 1, "code": "0x7fff"}),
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
        use citrate_execution::executor::Executor;
        use citrate_execution::state::state_db::StateDB;
        use std::sync::Arc;
        let cfg = build(&fixture()).expect("tok1b builds");
        let ex = Arc::new(Executor::with_chain_id(
            Arc::new(StateDB::new()),
            cfg.chain_id,
        ));
        crate::genesis::initialize_shared_genesis_state(&ex, &cfg).expect("block 0 state");
        let mut seen = U256::zero();
        for a in &cfg.accounts {
            assert_eq!(ex.get_balance(&a.address), a.balance);
            seen += a.balance;
        }
        assert_eq!(seen + cfg.mining_pool_max, U256::from(MAX_SUPPLY_GRAINS));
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
}
