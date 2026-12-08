//! TOK1B GenesisCheck over every block-0 state write (owner decision 2026-12-08T15:30Z).
//!
//! Every protocol- and company-owned account and contract is predetermined and live in block 0,
//! its setup transactions run in the block-0 ceremony, and the result is validated before a
//! genesis is built. The company and protocol control accounts are hybrid PQAccounts
//! ([`crate::tok1b_pq`]); the protocol contracts hold their funds and state directly. This
//! module carries the three checks that rule adds to [`crate::tok1b::config_from_alloc`] and
//! [`crate::tok1b::build_genesis`]:
//!
//! * **Funded-address classes.** A funded address is exactly one of: a factory-CREATE2
//!   PQAccount (PQ-HOLDERS), an allow-listed protocol contract holding exactly its own bucket
//!   ([`PROTOCOL_HOLDERS`]: the `Treasury` holds `TREASURY`, the `NodeGrantPool` holds
//!   `NODE_GRANT_POOL`), or the keyless emission account. Anything else is refused. A codeless
//!   account other than the emission account carries no storage.
//! * **Code pins.** Every block-0 book contract other than the PQAccount pair (pinned by
//!   [`crate::tok1b_pq::PINS`]) runs reviewed code: its runtime matches a compiled
//!   [`ContractPin`] (length, and keccak256 with the compiler's immutable slots zeroed, so the
//!   pin is the compiled source and the immutables are ceremony bindings the GenesisCheck run
//!   validates). A contract with no pin is refused, so until the dry run records the pins
//!   from the ceremony compile ([`BLOCK0_CONTRACT_PINS`] is empty) no real allocation builds.
//! * **The GenesisCheck result gate.** The ceremony book's GenesisCheck (configs, bindings,
//!   seals, immutables: chain#566 `Tok1bGenesisCheck`, the CEREMONY_CHECKLIST step-19 views)
//!   runs against a node or devnet loaded FROM the allocation file itself, not from the
//!   ceremony devnet, and writes [`GENESIS_CHECK_RESULT_PATH`]. The builder refuses unless that
//!   result is a PASS for the exact allocation bytes it is given (`alloc_sha256`), so an edit
//!   to the allocation after the check cannot reach block 0.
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
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;
use std::collections::BTreeMap;

fn invalid(msg: impl Into<String>) -> GenesisError {
    GenesisError::Invalid(format!("tok1b block 0: {}", msg.into()))
}

/// A protocol contract allowed to hold SALT in block 0: the book name of the contract and the
/// bucket it holds (exactly that bucket's grains, nothing else).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolHolder {
    pub book_name: &'static str,
    pub bucket: &'static str,
}

/// The allow-list of funded protocol contracts (owner decision 2026-12-08T15:30Z: Treasury,
/// NodeGrantPool and every protocol contract hold their funds directly at genesis). Every
/// other bucket except the emission pool is held by a hybrid PQAccount. Each entry is
/// mandatory: the bucket's holder must be the book's contract of that name.
pub const PROTOCOL_HOLDERS: [ProtocolHolder; 2] = [
    ProtocolHolder {
        book_name: "Treasury",
        bucket: "TREASURY",
    },
    ProtocolHolder {
        book_name: "NodeGrantPool",
        bucket: "NODE_GRANT_POOL",
    },
];

/// The protocol holder of bucket `id`, if a protocol contract holds it.
pub fn protocol_holder_of(id: &str) -> Option<&'static ProtocolHolder> {
    PROTOCOL_HOLDERS.iter().find(|p| p.bucket == id)
}

/// A compiled pin of one block-0 contract's runtime code: `len` bytes (any later byte zero; a
/// chain may pad code), whose keccak256 with every `immutables` range `(offset, length)`
/// zeroed is `masked_keccak`. The ranges come from the compiler output
/// (`deployedBytecode.immutableReferences`): sorted, disjoint, inside `len`, and each exactly
/// one 32-byte word (solc writes every immutable as a full word), so a mis-recorded pin cannot
/// mask arbitrary code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractPin<'a> {
    pub name: &'a str,
    pub len: usize,
    pub masked_keccak: [u8; 32],
    pub immutables: &'a [(usize, usize)],
}

/// The compiled pins of every block-0 book contract except `PQAccount` and `PQAccountFactory`
/// ([`crate::tok1b_pq::PINS`]). Recorded by the GENESIS-BUILDER dry run from the ceremony
/// compile (`DeployTok1bGenesis`, foundry.toml default profile) and landed by a reviewed PR;
/// empty until then, so every book contract is refused (fail closed).
pub const BLOCK0_CONTRACT_PINS: &[ContractPin<'static>] = &[];

/// The length of one immutable reference in solc runtime code.
pub const IMMUTABLE_WORD: usize = 32;

/// `code`'s first `pin.len` bytes with the pin's immutable ranges zeroed, when the rest of
/// `code` is zero and the masked bytes hash to the pin; otherwise a refusal.
pub fn check_contract_pin(code: &[u8], pin: &ContractPin<'_>) -> Result<(), GenesisError> {
    let name = pin.name;
    if pin.len == 0 {
        return Err(invalid(format!("{name}: the code pin is empty")));
    }
    let (head, tail) = code.split_at_checked(pin.len).ok_or_else(|| {
        invalid(format!(
            "{name}: code shorter than the pinned {} bytes",
            pin.len
        ))
    })?;
    if tail.iter().any(|b| *b != 0) {
        return Err(invalid(format!(
            "{name}: code longer than the pinned {} bytes (non-zero bytes after it)",
            pin.len
        )));
    }
    let mut masked = head.to_vec();
    let mut end = 0usize;
    for (off, n) in pin.immutables {
        let stop = off
            .checked_add(*n)
            .filter(|s| *off >= end && *n == IMMUTABLE_WORD && *s <= pin.len)
            .ok_or_else(|| invalid(format!("{name}: the pin's immutable ranges are malformed")))?;
        if let Some(r) = masked.get_mut(*off..stop) {
            r.fill(0);
        }
        end = stop;
    }
    let got: [u8; 32] = Keccak256::digest(&masked).into();
    if got != pin.masked_keccak {
        return Err(invalid(format!(
            "{name}: runtime code does not match the reviewed compile (code pin)"
        )));
    }
    Ok(())
}

/// Every `book` entry except `skip` (the PQAccount pair, pinned separately) has code matching
/// its pin in `pins`; a book name with no pin, or a pin listed twice, is refused.
pub fn check_book_code(
    book: &BTreeMap<String, String>,
    accounts: &[GenesisAccount],
    pins: &[ContractPin<'_>],
    skip: &[&str],
) -> Result<(), GenesisError> {
    for (i, p) in pins.iter().enumerate() {
        if pins
            .iter()
            .skip(i.saturating_add(1))
            .any(|q| q.name == p.name)
        {
            return Err(invalid(format!("{}: pinned twice", p.name)));
        }
    }
    for (name, at) in book {
        if skip.contains(&name.as_str()) {
            continue;
        }
        let pin = pins.iter().find(|p| p.name == name).ok_or_else(|| {
            invalid(format!(
                "{name}: no compiled code pin (BLOCK0_CONTRACT_PINS is set by the dry run from \
                 the reviewed ceremony compile)"
            ))
        })?;
        let want = at
            .strip_prefix("0x")
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| <[u8; 20]>::try_from(b.as_slice()).ok())
            .ok_or_else(|| invalid(format!("{name}: book address {at} is not 20 bytes")))?;
        let code = accounts
            .iter()
            .find(|a| a.address.0 == want)
            .and_then(|a| a.code.as_deref())
            .ok_or_else(|| invalid(format!("{name}: no code at {at}")))?;
        check_contract_pin(code, pin)?;
    }
    Ok(())
}

/// The GenesisCheck result file at the citrate-chain root (written by the ceremony book's
/// GenesisCheck run over a node or devnet loaded from the allocation): `key=value` lines, `#`
/// comments, as the C2-7 and code-account-transfer results.
pub const GENESIS_CHECK_RESULT_PATH: &str = "ops/tok1b-genesischeck.result";

/// The sha256 of the allocation bytes, lowercase hex: what a GenesisCheck result binds to.
pub fn alloc_sha256(alloc_json: &str) -> String {
    hex::encode(Sha256::digest(alloc_json.as_bytes()))
}

/// Refuse unless `result` is a GenesisCheck PASS for exactly `alloc_json`: `schema=1`,
/// `alloc_sha256=` the allocation's sha256, `checks=` a positive count, `failures=0`,
/// `result=PASS`, and no key repeated.
pub fn check_genesis_check_result(
    alloc_json: &str,
    result: Option<&str>,
) -> Result<(), GenesisError> {
    let text = result.ok_or_else(|| {
        invalid(format!(
            "no GenesisCheck result ({GENESIS_CHECK_RESULT_PATH}) was given: every block-0 \
             state write is validated against the ceremony book before a genesis is built"
        ))
    })?;
    let mut kv: BTreeMap<&str, &str> = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| invalid("GenesisCheck result: a malformed line"))?;
        if kv.insert(k.trim(), v.trim()).is_some() {
            return Err(invalid("GenesisCheck result: a repeated key"));
        }
    }
    let want = alloc_sha256(alloc_json);
    if kv.get("schema") != Some(&"1") {
        return Err(invalid("GenesisCheck result: not schema 1"));
    }
    if kv.get("alloc_sha256") != Some(&want.as_str()) {
        return Err(invalid(format!(
            "GenesisCheck result is for another allocation (alloc_sha256 {:?}, this \
             allocation is {want})",
            kv.get("alloc_sha256")
        )));
    }
    let checks = kv
        .get("checks")
        .and_then(|c| c.parse::<u64>().ok())
        .unwrap_or(0);
    if checks == 0 || kv.get("failures") != Some(&"0") || kv.get("result") != Some(&"PASS") {
        return Err(invalid(
            "GenesisCheck result is not a PASS (checks > 0, failures=0, result=PASS)",
        ));
    }
    Ok(())
}

/// A codeless account other than `exempt` carries no storage (a key or a floored prior signer
/// holds nothing in block 0 but its nonce).
pub fn check_codeless_storage(
    accounts: &[GenesisAccount],
    exempt: &[u8; 20],
) -> Result<(), GenesisError> {
    if let Some(a) = accounts.iter().find(|a| {
        &a.address.0 != exempt
            && a.code.as_ref().is_none_or(|c| c.is_empty())
            && !a.storage.is_empty()
    }) {
        return Err(invalid(format!(
            "0x{}: a codeless account with storage",
            hex::encode(a.address.0)
        )));
    }
    Ok(())
}

/// Every code pin the TOK1B builder checks: the PQAccount pair and the other book contracts.
#[derive(Debug, Clone, Copy)]
pub struct Block0Pins<'a> {
    pub pq: crate::tok1b_pq::PqPins,
    pub contracts: &'a [ContractPin<'a>],
}

/// The compiled pins.
pub const BLOCK0_PINS: Block0Pins<'static> = Block0Pins {
    pq: crate::tok1b_pq::PINS,
    contracts: BLOCK0_CONTRACT_PINS,
};
