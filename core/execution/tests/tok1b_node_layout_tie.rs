//! REVIEWER-C2 (chain#650, 2026-12-10): the D1 payee resolver reads ValidatorRegistryV2 and
//! MemberSBTv2 storage through hard-coded slots (`tok1b_settlement::v2_layout`). Two forge
//! tests read each contract through the same numbers and compare with the contracts' own views
//! on the compiled layout:
//!   contracts/test/consensus/ValidatorRegistryV2NodeLayout.t.sol
//!   contracts/test/identity/MemberSBTv2NodeLayout.t.sol
//! This test ties the Rust constants to those forge constants, so a layout change either fails
//! the forge test (constants stale against the contract) or this one (Rust and forge differ):
//! it can never silently break the resolver.

use citrate_execution::tok1b_settlement::v2_layout as l;
use std::collections::BTreeMap;

fn forge_constants(rel: &str) -> BTreeMap<String, u64> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (the forge layout test must exist)", path.display()));
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("uint256 internal constant ") else {
            continue;
        };
        let Some((name, value)) = rest.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_end_matches(';').trim();
        if let Ok(v) = value.parse::<u64>() {
            out.insert(name.trim().to_string(), v);
        }
    }
    out
}

fn want(c: &BTreeMap<String, u64>, name: &str, rust: u64) {
    assert_eq!(
        c.get(name).copied(),
        Some(rust),
        "forge constant {name} must equal tok1b_settlement::v2_layout"
    );
}

#[test]
fn validator_registry_v2_slots_equal_the_forge_layout_test() {
    let c = forge_constants("contracts/test/consensus/ValidatorRegistryV2NodeLayout.t.sol");
    want(&c, "SBT_SLOT", l::SBT_SLOT);
    want(&c, "SEALED_SLOT", l::SEALED_SLOT);
    want(&c, "SEALED_OFFSET", l::SEALED_OFFSET as u64);
    want(&c, "KEYS_SLOT", l::KEYS_SLOT);
    want(&c, "KEY_HOLDER_SLOT", l::KEY_HOLDER_SLOT);
    want(&c, "KEYSET_ED_KEY_WORD", l::KEYSET_ED_KEY_WORD);
    want(&c, "KEYSET_LIVE_WORD", l::KEYSET_LIVE_WORD);
    want(&c, "KEYSET_LIVE_OFFSET", l::KEYSET_LIVE_OFFSET as u64);
    want(&c, "HOLDER_KIND_WORD", l::HOLDER_KIND_WORD);
    want(&c, "HOLDER_TOKEN_WORD", l::HOLDER_TOKEN_WORD);
}

#[test]
fn member_sbt_v2_slots_equal_the_forge_layout_test() {
    let c = forge_constants("contracts/test/identity/MemberSBTv2NodeLayout.t.sol");
    want(&c, "SBT_OWNERS_SLOT", l::SBT_OWNERS_SLOT);
    want(&c, "SBT_STATUS_SLOT", l::SBT_STATUS_SLOT);
    want(&c, "SBT_STATUS_ACTIVE", u64::from(l::SBT_STATUS_ACTIVE));
    want(&c, "SBT_UNTIL_SLOT", l::SBT_UNTIL_SLOT);
    want(
        &c,
        "CHECKPOINT_VALUE_OFFSET",
        l::CHECKPOINT_VALUE_OFFSET as u64,
    );
}
