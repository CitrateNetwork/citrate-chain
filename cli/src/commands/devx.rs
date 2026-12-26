//! DevX developer commands (DEVX-S3): the federation contract table and embedded
//! Citrate Keyring address prediction, at parity with the JS/Python SDKs and the
//! on-chain factory.
//!
//! Address prediction mirrors Solady `LibClone::predictDeterministicAddressERC1967`,
//! the exact scheme `CitrateWalletFactory.predictAddress` uses on-chain and the
//! `citrate-wallet-aa` crate replicates. The parity test pins an on-chain vector of
//! the retired r1007 network. The live book (kind tok1b) lists no keyring factory, so
//! `predict-address` names the missing contract unless `--factory` and
//! `--implementation` are passed.
//!
//! Addresses come from the vendored federation contract artifact (single source of
//! truth), synced from `citrate-federation/contract/federation-contract.json`.

use anyhow::{anyhow, Context, Result};
use serde_json::Value;
use sha3::{Digest, Keccak256};

use clap::Subcommand;

const CONTRACT_JSON: &str = include_str!("../../federation-contract.json");

// Solady minimal ERC-1967 clone initcode segments (implementation embedded at bytes 9..29).
const INIT_PREFIX: [u8; 9] = [0x60, 0x3d, 0x3d, 0x81, 0x60, 0x22, 0x3d, 0x39, 0x73];
const INIT_SEP: [u8; 2] = [0x60, 0x09];
const INIT_BODY: [u8; 32] = [
    0x51, 0x55, 0xf3, 0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x36, 0x3d, 0x7f, 0x36, 0x08, 0x94, 0xa1,
    0x3b, 0xa1, 0xa3, 0x21, 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9, 0x8d, 0xca, 0x3e, 0x20, 0x76,
];
const INIT_TAIL: [u8; 32] = [
    0xcc, 0x37, 0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38, 0x2b, 0xbc, 0x54, 0x5a, 0xf4, 0x3d,
    0x60, 0x00, 0x80, 0x3e, 0x60, 0x38, 0x57, 0x3d, 0x60, 0x00, 0xfd, 0x5b, 0x3d, 0x60, 0x00, 0xf3,
];

#[derive(Subcommand)]
pub enum DevxCommands {
    /// Print the vendored federation contract as JSON.
    Contract {
        /// "all" prints the full artifact. "aa" includes the account stack and membership.
        #[arg(long, default_value = "all", value_parser = [
            "all", "chain", "aa", "contracts", "precompiles", "provenance",
            "identity", "gateway", "entitlements",
        ])]
        section: String,
    },
    /// Legacy Kernel address prediction only. This cannot derive a TOK1B PQAccount.
    PredictAddress {
        /// 0x-prefixed 32-byte userId.
        #[arg(long)]
        user_id: Option<String>,
        /// OIDC subject UUID: keccak256(lowercase) becomes the userId.
        #[arg(long)]
        uuid: Option<String>,
        /// Keyring factory address. Required on a network whose book does not list
        /// CitrateWalletFactory.
        #[arg(long)]
        factory: Option<String>,
        /// Keyring implementation address. Required on a network whose book does not
        /// list CitrateWallet.
        #[arg(long)]
        implementation: Option<String>,
    },
}

fn keccak(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

pub(super) fn contract() -> Result<Value> {
    serde_json::from_str(CONTRACT_JSON).context("parsing vendored federation-contract.json")
}

fn contract_section(section: &str) -> Result<Value> {
    let c = contract()?;
    let field = |name: &str| {
        c.get(name)
            .with_context(|| format!("missing federation contract section '{name}'"))
    };
    match section {
        "all" => Ok(c),
        "aa" => Ok(serde_json::json!({
            "aaStack": field("aaStack")?,
            "membership": field("membership")?,
        })),
        name => Ok(field(name)?.clone()),
    }
}

/// The genesis hash the vendored federation contract was written for
/// (`chain.genesisHash`), if it names one.
pub fn vendored_genesis_hash() -> Option<String> {
    contract()
        .ok()?
        .get("chain")?
        .get("genesisHash")?
        .as_str()
        .map(str::to_string)
}

fn parse_addr20(v: &Value) -> Result<[u8; 20]> {
    let s = v
        .as_str()
        .ok_or_else(|| anyhow!("expected an address string"))?;
    let bytes = hex::decode(s.strip_prefix("0x").unwrap_or(s)).context("address hex")?;
    if bytes.len() != 20 {
        return Err(anyhow!("address must be 20 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// One embedded-keyring contract: the caller's address when given, else the vendored
/// book's `aaStack` entry. A name the book does not list is an error that names it; it
/// is never replaced by an address of another network or by a placeholder.
fn keyring_contract(c: &Value, name: &str, flag: &str, given: Option<&str>) -> Result<[u8; 20]> {
    if let Some(addr) = given {
        return parse_addr20(&Value::from(addr)).with_context(|| format!("--{flag}"));
    }
    match c.get("aaStack").and_then(|aa| aa.get(name)) {
        Some(v) if v.is_string() => parse_addr20(v).with_context(|| format!("aaStack.{name}")),
        _ => {
            let kind = c
                .get("chain")
                .and_then(|ch| ch.get("bookKind"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            Err(anyhow!(
                "{name} is not on this network (the vendored address book, kind {kind}, does \
                 not list it). Pass --{flag} to predict for a network that has it."
            ))
        }
    }
}

/// `keccak256(0xff || factory || keccak256(userId) || keccak256(initCode))[12..32]`.
fn predict_address(factory: [u8; 20], implementation: [u8; 20], user_id: &[u8; 32]) -> [u8; 20] {
    let mut init = Vec::with_capacity(95);
    init.extend_from_slice(&INIT_PREFIX);
    init.extend_from_slice(&implementation);
    init.extend_from_slice(&INIT_SEP);
    init.extend_from_slice(&INIT_BODY);
    init.extend_from_slice(&INIT_TAIL);
    let init_hash = keccak(&init);
    let salt = keccak(user_id);

    let mut buf = Vec::with_capacity(85);
    buf.push(0xff);
    buf.extend_from_slice(&factory);
    buf.extend_from_slice(&salt);
    buf.extend_from_slice(&init_hash);
    let hash = keccak(&buf);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    addr
}

/// EIP-55 checksummed hex for a 20-byte address.
fn to_checksum(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    let hash = keccak(lower.as_bytes());
    let mut out = String::from("0x");
    for (i, ch) in lower.chars().enumerate() {
        if ch.is_ascii_digit() {
            out.push(ch);
        } else {
            let byte = hash.get(i / 2).copied().unwrap_or(0);
            let nibble = (byte >> (if i % 2 == 0 { 4 } else { 0 })) & 0xf;
            out.push(if nibble >= 8 {
                ch.to_ascii_uppercase()
            } else {
                ch
            });
        }
    }
    out
}

fn resolve_user_id(user_id: Option<String>, uuid: Option<String>) -> Result<[u8; 32]> {
    if let Some(u) = uuid {
        Ok(keccak(u.to_lowercase().as_bytes()))
    } else if let Some(uid) = user_id {
        let bytes = hex::decode(uid.strip_prefix("0x").unwrap_or(&uid)).context("userId hex")?;
        if bytes.len() != 32 {
            return Err(anyhow!("userId must be 32 bytes, got {}", bytes.len()));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    } else {
        Err(anyhow!("provide --user-id or --uuid"))
    }
}

pub fn execute(cmd: DevxCommands) -> Result<()> {
    match cmd {
        DevxCommands::Contract { section } => {
            let out = contract_section(&section)?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        DevxCommands::PredictAddress {
            user_id,
            uuid,
            factory,
            implementation,
        } => {
            let uid = resolve_user_id(user_id, uuid)?;
            let c = contract()?;
            let factory =
                keyring_contract(&c, "CitrateWalletFactory", "factory", factory.as_deref())?;
            let implementation = keyring_contract(
                &c,
                "CitrateWallet",
                "implementation",
                implementation.as_deref(),
            )?;
            let addr = predict_address(factory, implementation, &uid);
            let out = serde_json::json!({
                "userId": format!("0x{}", hex::encode(uid)),
                "address": to_checksum(&addr),
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_section(args: &[&str]) -> Result<String, clap::Error> {
        let matches = DevxCommands::augment_subcommands(clap::Command::new("devx"))
            .try_get_matches_from(["devx", "contract"].into_iter().chain(args.iter().copied()))?;
        let cmd = matches.subcommand_matches("contract").expect("contract");
        Ok(cmd.get_one::<String>("section").expect("section").clone())
    }

    #[test]
    fn contract_prints_complete_artifact_by_default_and_for_all() {
        let c = contract().expect("artifact");
        for args in [&[][..], &["--section", "all"][..]] {
            let section = parse_section(args).expect("valid arguments");
            assert_eq!(contract_section(&section).expect("all"), c);
        }
    }

    #[test]
    fn contract_prints_only_requested_section() {
        let c = contract().expect("artifact");
        for name in [
            "contracts",
            "precompiles",
            "provenance",
            "chain",
            "identity",
            "gateway",
            "entitlements",
        ] {
            let section = parse_section(&["--section", name]).expect("valid section");
            assert_eq!(contract_section(&section).expect("section"), c[name]);
        }
        let aa = parse_section(&["--section", "aa"]).expect("aa");
        assert_eq!(
            contract_section(&aa).expect("account stack"),
            serde_json::json!({ "aaStack": c["aaStack"], "membership": c["membership"] })
        );
    }

    #[test]
    fn contract_rejects_unknown_section() {
        let err = parse_section(&["--section", "typo"]).expect_err("unknown section");
        assert_eq!(err.exit_code(), 2);
        assert!(err.to_string().contains("typo"));
    }

    /// The embedded keyring contracts of the retired r1007 network (genesis 0xcf686345…).
    /// The live book does not list them, so the vector below passes them explicitly.
    const RETIRED_R1007_WALLET_FACTORY: &str = "0x6ee3b59099c9c812cdf1c9e7e6ff166b2558434c";
    const RETIRED_R1007_WALLET_IMPLEMENTATION: &str = "0x2d742b98d867fc7363f530dd6d756622e4eb768d";

    #[test]
    fn predicts_the_onchain_vector() {
        // CitrateWalletFactory.predictAddress(0x4242…) = 0xEFf9CC17… on the retired r1007
        // network (verified 2026-11-12 with `cast call predictAddress(0x42…42)` against
        // that factory). The citrate-sdk-js prediction test asserts the same value, so
        // this is Rust↔JS↔on-chain parity for the clone-address scheme. The addresses are
        // passed explicitly: the vendored book is the live network's and has no keyring
        // factory.
        let factory = parse_addr20(&Value::from(RETIRED_R1007_WALLET_FACTORY)).expect("factory");
        let implementation =
            parse_addr20(&Value::from(RETIRED_R1007_WALLET_IMPLEMENTATION)).expect("impl");
        let uid = [0x42u8; 32];
        let addr = predict_address(factory, implementation, &uid);
        assert_eq!(
            to_checksum(&addr),
            "0xEFf9CC174Cdcbe60FF9D8D2b469Fb94008C8336D"
        );
    }

    #[test]
    fn the_vendored_contract_is_the_live_network_book() {
        let c = contract().expect("artifact parses");
        assert_eq!(c["schemaVersion"], 2, "schema 2 is the tok1b artifact");
        assert_eq!(c["chain"]["chainId"], 40204);
        assert_eq!(c["chain"]["bookKind"], "tok1b");
        assert_eq!(
            vendored_genesis_hash().as_deref(),
            Some("0xe369690404ecbcaeeeca7e9706ee0398e25c8d35e49c9752ff3fa94fdcdff82e")
        );
        // No address of the retired network is carried forward.
        let text = CONTRACT_JSON.to_lowercase();
        assert!(!text.contains(&RETIRED_R1007_WALLET_FACTORY.to_lowercase()));
        assert!(!text.contains(&RETIRED_R1007_WALLET_IMPLEMENTATION.to_lowercase()));
    }

    #[test]
    fn predict_address_names_a_contract_the_book_does_not_list() {
        let c = contract().expect("artifact parses");
        let err = keyring_contract(&c, "CitrateWalletFactory", "factory", None)
            .expect_err("the live book has no keyring factory");
        let msg = err.to_string();
        assert!(
            msg.contains("CitrateWalletFactory is not on this network"),
            "{msg}"
        );
        assert!(msg.contains("--factory"), "{msg}");
        let err = keyring_contract(&c, "CitrateWallet", "implementation", None)
            .expect_err("the live book has no keyring implementation");
        assert!(err
            .to_string()
            .contains("CitrateWallet is not on this network"));
    }

    #[test]
    fn predict_address_takes_the_callers_contracts() {
        let c = contract().expect("artifact parses");
        let factory = keyring_contract(
            &c,
            "CitrateWalletFactory",
            "factory",
            Some(RETIRED_R1007_WALLET_FACTORY),
        )
        .expect("factory");
        let implementation = keyring_contract(
            &c,
            "CitrateWallet",
            "implementation",
            Some(RETIRED_R1007_WALLET_IMPLEMENTATION),
        )
        .expect("impl");
        assert_eq!(
            to_checksum(&predict_address(factory, implementation, &[0x42u8; 32])),
            "0xEFf9CC174Cdcbe60FF9D8D2b469Fb94008C8336D"
        );
        assert!(keyring_contract(&c, "CitrateWallet", "implementation", Some("0x12")).is_err());
    }

    #[test]
    fn a_book_that_lists_the_contracts_is_read() {
        let c = serde_json::json!({ "aaStack": {
            "CitrateWalletFactory": RETIRED_R1007_WALLET_FACTORY,
            "CitrateWallet": RETIRED_R1007_WALLET_IMPLEMENTATION,
        }});
        assert!(keyring_contract(&c, "CitrateWalletFactory", "factory", None).is_ok());
        assert!(keyring_contract(&c, "CitrateWallet", "implementation", None).is_ok());
    }

    #[test]
    fn uuid_derivation_is_lowercase_keccak() {
        let a = resolve_user_id(None, Some("DEADBEEF-0000-4000-8000-000000000000".into()))
            .expect("upper");
        let b = resolve_user_id(None, Some("deadbeef-0000-4000-8000-000000000000".into()))
            .expect("lower");
        assert_eq!(a, b);
    }

    #[test]
    fn rejects_missing_user_id() {
        assert!(resolve_user_id(None, None).is_err());
    }
}
