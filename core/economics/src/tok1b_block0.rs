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
//!   `NODE_GRANT_POOL`, the `TeamVesting` wallet holds `TEAM_VESTING`), or the keyless emission
//!   account. Anything else is refused. A codeless account other than the emission account
//!   carries no storage.
//! * **The TEAM_VESTING wallet** (owner round 6 item 5): `Tok1bTeamVesting` (the reviewed OZ
//!   `VestingWalletCliff` with the generated 48-month vest and 12-month cliff fixed in code and a
//!   locked beneficiary). [`check_team_vesting`] validates its block-0 state against the book:
//!   the `_start`, `_duration` and `_cliff` immutables, the stored beneficiary (and nothing else
//!   in storage), and that the beneficiary is a committed hybrid PQAccount.
//! * **Code pins.** Every block-0 book contract other than the PQAccount pair (pinned by
//!   [`crate::tok1b_pq::PINS`]) runs reviewed code: its runtime matches a compiled
//!   [`ContractPin`] (length, and keccak256 with the compiler's immutable words zeroed, so the
//!   pin is the compiled source and the immutables are ceremony bindings). A masked word must be
//!   the exact 32-byte immediate of a PUSH32 found by walking the opcodes from byte 0, never
//!   followed by a JUMP/JUMPI, and a pin names at most [`MAX_IMMUTABLE_REFS`] of them, so a
//!   mis-recorded pin cannot hide opcodes. A contract with no pin is refused, so until the dry run records the pins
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

/// Book name of the TEAM_VESTING wallet (`Tok1bTeamVesting`).
pub const BOOK_TEAM_VESTING: &str = "TeamVesting";

/// The allow-list of funded protocol contracts (owner decision 2026-12-08T15:30Z: Treasury,
/// NodeGrantPool and every protocol contract hold their funds directly at genesis; owner round
/// 6 item 5, 16:31Z: TEAM_VESTING is held by an on-chain vesting contract). Every other bucket
/// except the emission pool is held by a hybrid PQAccount. Each entry is mandatory: the
/// bucket's holder must be the book's contract of that name.
pub const PROTOCOL_HOLDERS: [ProtocolHolder; 3] = [
    ProtocolHolder {
        book_name: "Treasury",
        bucket: "TREASURY",
    },
    ProtocolHolder {
        book_name: "NodeGrantPool",
        bucket: "NODE_GRANT_POOL",
    },
    ProtocolHolder {
        book_name: BOOK_TEAM_VESTING,
        bucket: "TEAM_VESTING",
    },
];

/// The protocol holder of bucket `id`, if a protocol contract holds it.
pub fn protocol_holder_of(id: &str) -> Option<&'static ProtocolHolder> {
    PROTOCOL_HOLDERS.iter().find(|p| p.bucket == id)
}

/// One immutable reference in a pinned runtime: the 32-byte word at `offset` (the compiler's
/// `deployedBytecode.immutableReferences` start), named after the Solidity variable. An
/// immutable used several times has one reference per use, all with the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImmutableRef<'a> {
    pub name: &'a str,
    pub offset: usize,
}

/// A compiled pin of one block-0 contract's runtime code: `len` bytes (any later byte zero; a
/// chain may pad code), whose keccak256 with every immutable word zeroed is `masked_keccak`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractPin<'a> {
    pub name: &'a str,
    pub len: usize,
    pub masked_keccak: [u8; 32],
    pub immutables: &'a [ImmutableRef<'a>],
}

/// The compiled pins of every block-0 book contract except `PQAccount` and `PQAccountFactory`
/// ([`crate::tok1b_pq::PINS`]). Recorded by the GENESIS-BUILDER dry run from the ceremony
/// compile (`DeployTok1bGenesis`, foundry.toml default profile); the network cut writes them
/// ([`crate::tok1b_cut::BLOCK0_CONTRACT_PINS`], scripts/genesis/tok1b/network_cut.py).
pub const BLOCK0_CONTRACT_PINS: &[ContractPin<'static>] = crate::tok1b_cut::BLOCK0_CONTRACT_PINS;

/// The length of one immutable reference in solc runtime code (a PUSH32 immediate).
pub const IMMUTABLE_WORD: usize = 32;
/// At most this many immutable references per pin (solc emits one per use). Bounds how much of
/// a runtime a pin can leave unhashed: 64 x 32 B = 2 KiB, every one a verified PUSH32 immediate
/// that feeds no jump. Raised from 32 after the 2026-12-09 soak dry run: MemberSBTv2 with the
/// AttestorRegistry fallback has 33 (the largest of the block-0 set; SbtGovernor 24).
pub const MAX_IMMUTABLE_REFS: usize = 64;

const PUSH1: u8 = 0x60;
const PUSH32: u8 = 0x7f;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;

/// The offsets of every PUSH32 immediate in `code`, walking instructions from byte 0 (a PUSHn
/// skips its n immediate bytes), each with the opcode that follows the immediate.
fn push32_immediates(code: &[u8]) -> BTreeMap<usize, Option<u8>> {
    let mut out = BTreeMap::new();
    let mut i = 0usize;
    while let Some(&op) = code.get(i) {
        let n = if (PUSH1..=PUSH32).contains(&op) {
            usize::from(op.saturating_sub(PUSH1)).saturating_add(1)
        } else {
            0
        };
        let imm = i.saturating_add(1);
        let next = imm.saturating_add(n);
        if op == PUSH32 && next <= code.len() {
            out.insert(imm, code.get(next).copied());
        }
        i = next;
    }
    out
}

/// The address a CREATE from `deployer` at account nonce `count` yields:
/// `keccak256(rlp([deployer, nonce]))[12..]`, with the nonce as an RLP integer (0 is the empty
/// string, 1..=0x7f a single byte, larger values a length-prefixed big-endian string).
/// (`count` is the EVM account nonce, a transaction counter, not a cryptographic nonce.)
pub fn create_address(deployer: &[u8; 20], count: u64) -> [u8; 20] {
    let be = count.to_be_bytes();
    let trimmed: Vec<u8> = be.iter().copied().skip_while(|b| *b == 0).collect();
    let mut nonce_rlp = Vec::with_capacity(9);
    match trimmed.as_slice() {
        [] => nonce_rlp.push(0x80),
        [b] if *b < 0x80 => nonce_rlp.push(*b),
        t => {
            // At most 8 bytes, so 0x80 + len never overflows a byte.
            nonce_rlp.push(0x80u8.saturating_add(u8::try_from(t.len()).unwrap_or(8)));
            nonce_rlp.extend_from_slice(t);
        }
    }
    // payload = 0x94 ++ 20 address bytes ++ nonce: at most 30 bytes, a short list.
    let payload_len = 21usize.saturating_add(nonce_rlp.len());
    let mut rlp = Vec::with_capacity(payload_len.saturating_add(1));
    rlp.push(0xc0u8.saturating_add(u8::try_from(payload_len).unwrap_or(0)));
    rlp.push(0x94);
    rlp.extend_from_slice(deployer);
    rlp.extend_from_slice(&nonce_rlp);
    let h: [u8; 32] = Keccak256::digest(&rlp).into();
    let mut out = [0u8; 20];
    for (d, s) in out.iter_mut().zip(h.iter().skip(12)) {
        *d = *s;
    }
    out
}

/// Book name of EntryPoint v0.7's `SenderCreator`, the one child contract in block 0 (lead
/// decision D, 2026-12-08): the EntryPoint's constructor creates it at CREATE(EntryPoint, 1).
pub const BOOK_SENDER_CREATOR: &str = "SenderCreator";

/// The immutable values of a pinned contract, by name.
pub type ImmutableValues = BTreeMap<String, [u8; 32]>;

/// Checks `code` against `pin` and returns its immutable words by name. Refused: an empty pin,
/// code shorter than the pin or with a non-zero byte after it, more than
/// [`MAX_IMMUTABLE_REFS`] references, references not strictly increasing, a reference that is
/// not the exact immediate of a PUSH32 at an instruction boundary (walking from byte 0) or whose
/// PUSH32 is followed by JUMP/JUMPI, two uses of one immutable with different words, and a
/// masked keccak that is not the pin's.
pub fn check_contract_pin(
    code: &[u8],
    pin: &ContractPin<'_>,
) -> Result<ImmutableValues, GenesisError> {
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
    if pin.immutables.len() > MAX_IMMUTABLE_REFS {
        return Err(invalid(format!(
            "{name}: the pin names more than {MAX_IMMUTABLE_REFS} immutable references"
        )));
    }
    let pushes = push32_immediates(head);
    let mut masked = head.to_vec();
    let mut values = ImmutableValues::new();
    let mut prev: Option<usize> = None;
    for r in pin.immutables {
        if prev.is_some_and(|p| r.offset <= p) {
            return Err(invalid(format!(
                "{name}: the pin's immutable references are not strictly increasing"
            )));
        }
        prev = Some(r.offset);
        match pushes.get(&r.offset) {
            Some(Some(JUMP | JUMPI)) => {
                return Err(invalid(format!(
                    "{name}: immutable {} at {} feeds a jump",
                    r.name, r.offset
                )))
            }
            Some(_) => {}
            None => {
                return Err(invalid(format!(
                    "{name}: immutable {} at {} is not a PUSH32 immediate (a mis-recorded pin \
                     would hide code)",
                    r.name, r.offset
                )))
            }
        }
        let end = r.offset.saturating_add(IMMUTABLE_WORD);
        let word: [u8; 32] = head
            .get(r.offset..end)
            .and_then(|w| <[u8; 32]>::try_from(w).ok())
            .ok_or_else(|| invalid(format!("{name}: immutable {} out of range", r.name)))?;
        if values
            .insert(r.name.to_string(), word)
            .is_some_and(|w| w != word)
        {
            return Err(invalid(format!(
                "{name}: immutable {} has two different values",
                r.name
            )));
        }
        if let Some(m) = masked.get_mut(r.offset..end) {
            m.fill(0);
        }
    }
    let got: [u8; 32] = Keccak256::digest(&masked).into();
    if got != pin.masked_keccak {
        return Err(invalid(format!(
            "{name}: runtime code does not match the reviewed compile (code pin)"
        )));
    }
    Ok(values)
}

/// Every `book` entry except `skip` (the PQAccount pair, pinned separately) has code matching
/// its pin in `pins`; a book name with no pin, or a pin listed twice, is refused. Returns each
/// contract's immutable values by book name.
pub fn check_book_code(
    book: &BTreeMap<String, String>,
    accounts: &[GenesisAccount],
    pins: &[ContractPin<'_>],
    skip: &[&str],
) -> Result<BTreeMap<String, ImmutableValues>, GenesisError> {
    for (i, p) in pins.iter().enumerate() {
        if pins
            .iter()
            .skip(i.saturating_add(1))
            .any(|q| q.name == p.name)
        {
            return Err(invalid(format!("{}: pinned twice", p.name)));
        }
    }
    let mut out = BTreeMap::new();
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
        let want = addr20(at)
            .ok_or_else(|| invalid(format!("{name}: book address {at} is not 20 bytes")))?;
        let code = accounts
            .iter()
            .find(|a| a.address.0 == want)
            .and_then(|a| a.code.as_deref())
            .ok_or_else(|| invalid(format!("{name}: no code at {at}")))?;
        out.insert(name.clone(), check_contract_pin(code, pin)?);
    }
    Ok(out)
}

fn addr20(s: &str) -> Option<[u8; 20]> {
    s.strip_prefix("0x")
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| <[u8; 20]>::try_from(b.as_slice()).ok())
}

/// The ceremony book's TEAM_VESTING entry (allocation section `team_vesting`): the wallet's
/// beneficiary (a committed hybrid PQAccount) and its vesting start (unix seconds).
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BookTeamVesting {
    pub beneficiary: String,
    pub start: u64,
}

/// The `pq_accounts` label of the TEAM_VESTING wallet's beneficiary (committed, holds no SALT).
pub const TEAM_VESTING_BENEFICIARY_LABEL: &str = "beneficiary:TeamVesting";

/// The `pq_accounts` labels of the privileged roles (lead decision D6, 2026-12-09: every
/// protocol and company control account is a hybrid PQAccount live in block 0). Each is
/// committed exactly once, holds no SALT, and passes every PQ-HOLDERS rule (factory CREATE2
/// address, pinned clone, stored config == committed config, distinct co-signers). The book's
/// `immutables` bind the role words to them by label (`pq_account`), and GenesisCheck asserts
/// each role binding in the contracts' state.
/// The `pq_accounts` labels of the seven producer coinbases (owner round 7 item 8a): one factory
/// hybrid PQAccount per producer, the label carrying the producer index. Unfunded and validated
/// like the roles; the tables name them by index for the node's coinbase configuration.
pub const PRODUCER_LABELS: [&str; 7] = [
    "producer:0",
    "producer:1",
    "producer:2",
    "producer:3",
    "producer:4",
    "producer:5",
    "producer:6",
];

pub const ROLE_LABELS: [&str; 7] = [
    "role:Guardian",
    "role:Emergency",
    "role:Orchestrator",
    "role:InitialAttestor",
    "role:PaymasterOwner",
    // CUTOVER G-16 (lead 2026-12-09, citrate-pqc#31): the FL coordinator service's two hot,
    // limited-authority keys, 1-of-1 like the attestor (wallet-core GENESIS_SINGLE_SIGNER_LABELS).
    "role:FLCoordinator",
    "role:FLCommitter",
];

/// The most TREASURY may put in the paymaster's genesis deposit (REVIEWER-GEN, 2026-12-09: an
/// explicit, bounded ceremony-book input): 1,000,000 SALT, 0.1% of the supply. The same cap is
/// `Tok1bCeremony.PAYMASTER_DEPOSIT_MAX` and a GenesisCheck item.
pub const PAYMASTER_DEPOSIT_MAX_GRAINS: u128 = 1_000_000_000_000_000_000_000_000;

/// Book name of the verifying paymaster (owner round 7 item 8b).
pub const BOOK_PAYMASTER: &str = "Paymaster";

/// The EntryPoint's recorded deposit for `paymaster`: `StakeManager.deposits` is storage slot 0
/// (EntryPoint v0.7: StakeManager, NonceManager, ReentrancyGuard in that order), and
/// `DepositInfo.deposit` is the first word of the entry.
pub fn entry_point_deposit_slot(paymaster: &[u8; 20]) -> [u8; 32] {
    let mut b = [0u8; 64];
    for (d, s) in b.iter_mut().skip(12).zip(paymaster.iter()) {
        *d = *s;
    }
    Keccak256::digest(b).into()
}

/// Immutable names of `Tok1bTeamVesting` (OZ `VestingWallet._start`, `._duration`,
/// `VestingWalletCliff._cliff`; the dry run names the references from the compile).
pub const TEAM_VESTING_IMMUTABLES: [&str; 3] = ["_start", "_duration", "_cliff"];

fn u64_word(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    for (d, s) in w.iter_mut().skip(16).zip(v.to_be_bytes()) {
        *d = s;
    }
    w
}

/// GenesisCheck for the TEAM_VESTING wallet (owner round 6 item 5) over the checked
/// allocation: its immutables are `_start` = the book start, `_duration` = the generated vest
/// months in seconds, `_cliff` = start + the generated cliff months in seconds; its storage is
/// exactly `_owner` (slot 0) = the book beneficiary; the beneficiary is the committed
/// PQAccount labelled [`TEAM_VESTING_BENEFICIARY_LABEL`] (its holder rules are checked by
/// PQ-HOLDERS).
pub fn check_team_vesting(
    book: &BTreeMap<String, String>,
    tv: &BookTeamVesting,
    immutables: &BTreeMap<String, ImmutableValues>,
    accounts: &[GenesisAccount],
    beneficiary_label_of: &dyn Fn(&[u8; 20]) -> Option<String>,
) -> Result<(), GenesisError> {
    use crate::generated::{
        TEAM_VESTING_CLIFF_MONTHS, TEAM_VESTING_VEST_MONTHS, UNITS_SECONDS_PER_MONTH,
    };
    let at = book
        .get(BOOK_TEAM_VESTING)
        .and_then(|a| addr20(a))
        .ok_or_else(|| invalid("the block-0 book has no TeamVesting"))?;
    let ben = addr20(&tv.beneficiary)
        .ok_or_else(|| invalid("team_vesting.beneficiary is not a 20-byte address"))?;
    if tv.start == 0 {
        return Err(invalid("team_vesting.start is zero"));
    }
    let vest = TEAM_VESTING_VEST_MONTHS
        .checked_mul(UNITS_SECONDS_PER_MONTH)
        .ok_or_else(|| invalid("vest seconds overflow"))?;
    let cliff = TEAM_VESTING_CLIFF_MONTHS
        .checked_mul(UNITS_SECONDS_PER_MONTH)
        .and_then(|c| c.checked_add(u128::from(tv.start)))
        .ok_or_else(|| invalid("cliff overflow"))?;
    let imm = immutables
        .get(BOOK_TEAM_VESTING)
        .ok_or_else(|| invalid("TeamVesting has no checked immutables"))?;
    for (n, want) in [
        ("_start", u128::from(tv.start)),
        ("_duration", vest),
        ("_cliff", cliff),
    ] {
        if imm.get(n) != Some(&u64_word(want)) {
            return Err(invalid(format!(
                "TeamVesting: immutable {n} is not the book's schedule (start, generated vest and \
                 cliff)"
            )));
        }
    }
    let acct = accounts
        .iter()
        .find(|a| a.address.0 == at)
        .ok_or_else(|| invalid("TeamVesting is not in the alloc"))?;
    let mut owner = [0u8; 32];
    for (d, s) in owner.iter_mut().skip(12).zip(ben) {
        *d = s;
    }
    if acct.storage.as_slice() != [([0u8; 32], owner)] {
        return Err(invalid(
            "TeamVesting: storage is not exactly _owner (slot 0) = the book beneficiary",
        ));
    }
    if beneficiary_label_of(&ben).as_deref() != Some(TEAM_VESTING_BENEFICIARY_LABEL) {
        return Err(invalid(format!(
            "TeamVesting: the beneficiary is not the committed PQAccount labelled \
             {TEAM_VESTING_BENEFICIARY_LABEL}"
        )));
    }
    Ok(())
}

/// The ceremony book's value for one immutable word of a pinned block-0 contract (allocation
/// section `immutables`: book name -> immutable name -> binding). Address bindings name what
/// they point at, so a raw word cannot smuggle in a block-0 contract's address.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImmutableBinding {
    /// The address of the book contract of this name.
    Book(String),
    /// The address of the committed PQAccount (`pq_accounts`) with this label (exactly one).
    PqAccount(String),
    /// The genesis chain id.
    ChainId,
    /// An unsigned integer, decimal.
    Uint(String),
    /// A raw 32-byte word (0x-prefixed hex). Never the address of a block-0 code account: name
    /// that with `book` or `pq_account`.
    Word(String),
}

/// The `immutables` section of the allocation.
pub type BookImmutables = BTreeMap<String, BTreeMap<String, ImmutableBinding>>;

fn address_word(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    for (d, s) in w.iter_mut().skip(12).zip(a) {
        *d = *s;
    }
    w
}

/// What the book binds every masked immutable to (REVIEWER-H, 84ead25b: every masked word is a
/// ceremony binding, so every one is checked against the book, not only the vesting wallet's).
/// For each pinned book contract (`immutables`, from [`check_book_code`]) except the
/// TEAM_VESTING wallet (bound to the schedule by [`check_team_vesting`], so it carries no book
/// binding), the book names exactly the pin's immutables and each word equals its binding.
/// Refused: a missing or extra binding, a binding for a contract with no checked pin, a word
/// that differs, a `book` name or `pq_account` label that resolves to nothing (or, for a label,
/// to more than one account), a bad `uint`/`word`, and a raw `word`/`uint` equal to the address
/// of a code account in the allocation.
pub fn check_book_immutables(
    book: &BTreeMap<String, String>,
    bindings: &BookImmutables,
    immutables: &BTreeMap<String, ImmutableValues>,
    pq_label_address: &dyn Fn(&str) -> Result<[u8; 20], GenesisError>,
    accounts: &[GenesisAccount],
    chain_id: u64,
) -> Result<(), GenesisError> {
    if let Some(c) = bindings
        .keys()
        .find(|c| !immutables.contains_key(c.as_str()))
    {
        return Err(invalid(format!(
            "immutables: {c} is not a pinned block-0 book contract"
        )));
    }
    if bindings.contains_key(BOOK_TEAM_VESTING) {
        return Err(invalid(
            "immutables: TeamVesting's words are bound to the book schedule (team_vesting), not \
             listed",
        ));
    }
    let code_word = |w: &[u8; 32]| {
        accounts.iter().any(|a| {
            a.code.as_ref().is_some_and(|c| !c.is_empty()) && address_word(&a.address.0) == *w
        })
    };
    for (contract, values) in immutables {
        if contract == BOOK_TEAM_VESTING {
            continue;
        }
        let empty = BTreeMap::new();
        let want = bindings.get(contract).unwrap_or(&empty);
        if let Some(n) = want.keys().find(|n| !values.contains_key(n.as_str())) {
            return Err(invalid(format!(
                "immutables: {contract} has no immutable {n} in its pin"
            )));
        }
        for (name, got) in values {
            let b = want.get(name).ok_or_else(|| {
                invalid(format!(
                    "{contract}: immutable {name} is not bound by the ceremony book"
                ))
            })?;
            let w = match b {
                ImmutableBinding::Book(n) => {
                    address_word(&book.get(n).and_then(|a| addr20(a)).ok_or_else(|| {
                        invalid(format!("{contract}.{name}: no book contract {n}"))
                    })?)
                }
                ImmutableBinding::PqAccount(l) => address_word(&pq_label_address(l)?),
                ImmutableBinding::ChainId => u64_word(u128::from(chain_id)),
                ImmutableBinding::Uint(s) => {
                    let mut w = [0u8; 32];
                    primitive_types::U256::from_dec_str(s)
                        .map_err(|_| {
                            invalid(format!("{contract}.{name}: uint {s:?} is not decimal"))
                        })?
                        .to_big_endian(&mut w);
                    w
                }
                ImmutableBinding::Word(s) => s
                    .strip_prefix("0x")
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
                    .ok_or_else(|| {
                        invalid(format!("{contract}.{name}: word is not 32 bytes of hex"))
                    })?,
            };
            let raw = matches!(b, ImmutableBinding::Uint(_) | ImmutableBinding::Word(_));
            if raw && code_word(&w) {
                return Err(invalid(format!(
                    "{contract}.{name}: a raw value equal to a block-0 code account's address \
                     (bind it with book or pq_account)"
                )));
            }
            if *got != w {
                return Err(invalid(format!(
                    "{contract}: immutable {name} is not the ceremony book's value"
                )));
            }
        }
    }
    Ok(())
}

/// The Arachnid deterministic-deployment factory carries no storage in block 0 (it has none
/// by construction; any word there is an unreviewed state write). REVIEWER-H, 84ead25b.
pub fn check_arachnid_storage(
    accounts: &[GenesisAccount],
    arachnid: &[u8; 20],
) -> Result<(), GenesisError> {
    if accounts
        .iter()
        .any(|a| &a.address.0 == arachnid && !a.storage.is_empty())
    {
        return Err(invalid("the Arachnid factory carries storage"));
    }
    Ok(())
}

/// Book name of the bounded governed-parameter store.
pub const BOOK_GOVERNED_PARAMETERS: &str = "GovernedParameters";

/// `keccak256("emission.topup_trigger_floor")`: the GovernedParameters id of the E4 security
/// floor that triggers the top-up (salt-economics.toml `[open.key.emission_topup_trigger_floor_*]`,
/// INV-E5/E8/P1). Its bounds are the owner's ceremony inputs (lead decision D7, 2026-12-09).
pub const GOVERNED_PARAMS_FLOOR_ID: [u8; 32] = [
    0x95, 0xaf, 0x3b, 0x93, 0x98, 0x12, 0x0d, 0xf6, 0x72, 0x3b, 0xbd, 0xe5, 0x05, 0xd2, 0xdd, 0xa9,
    0x8c, 0x2e, 0x30, 0x5e, 0xaf, 0x24, 0x04, 0x8a, 0x15, 0x2c, 0xf2, 0x4c, 0x87, 0xfc, 0x03, 0x54,
];

/// `GovernedParameters._params` (mapping(bytes32 => Param)) is storage slot 0: the contract's
/// other fields are immutables (chain#566 keeps a vm.load tripwire on it). A `Param` is value
/// +0, min +1, max +2, maxStep +3, exists +4 (bool), history +5.
pub const GOVERNED_PARAMS_SLOT: u64 = 0;

/// The storage slot of `_params[id]`'s first word.
pub fn floor_param_base(id: &[u8; 32]) -> [u8; 32] {
    let mut b = [0u8; 64];
    for (d, s) in b.iter_mut().zip(id.iter()) {
        *d = *s;
    }
    if let Some(last) = b.get_mut(63) {
        *last = u8::try_from(GOVERNED_PARAMS_SLOT).unwrap_or(0);
    }
    Keccak256::digest(b).into()
}

/// The top-up trigger floor's bounds are in block 0 exactly as the owner entered them (lead
/// decision D7): the booked GovernedParameters holds `_params[GOVERNED_PARAMS_FLOOR_ID]` with
/// value = min, min, max, maxStep = max(1, max - min) and exists = true. A book without
/// GovernedParameters (a rehearsal subset) has nothing to check; a ceremony book always has it
/// (KEEP_LIST equality).
pub fn check_floor_bounds(
    book: &BTreeMap<String, String>,
    accounts: &[GenesisAccount],
    bounds: (u128, u128),
) -> Result<(), GenesisError> {
    let Some(at) = book.get(BOOK_GOVERNED_PARAMETERS).and_then(|a| addr20(a)) else {
        return Ok(());
    };
    let storage: BTreeMap<[u8; 32], [u8; 32]> = accounts
        .iter()
        .find(|a| a.address.0 == at)
        .map(|a| a.storage.iter().copied().collect())
        .unwrap_or_default();
    let (min, max) = bounds;
    let step = std::cmp::max(1, max.saturating_sub(min));
    let base = primitive_types::U256::from_big_endian(&floor_param_base(&GOVERNED_PARAMS_FLOOR_ID));
    for (k, want) in [(0u64, min), (1, min), (2, max), (3, step), (4, 1)] {
        let mut slot = [0u8; 32];
        base.overflowing_add(primitive_types::U256::from(k))
            .0
            .to_big_endian(&mut slot);
        if storage.get(&slot).copied().unwrap_or([0u8; 32]) != u64_word(want) {
            return Err(invalid(
                "GovernedParameters: the top-up trigger floor is not the entered ceremony bounds \
                 (value = min, [min, max], maxStep = max(1, max - min))",
            ));
        }
    }
    Ok(())
}

/// The top-up trigger floor bounds a block 0 holds: `(min, max)` from the booked
/// GovernedParameters' `_params[GOVERNED_PARAMS_FLOOR_ID]` (the words [`check_floor_bounds`]
/// compares). `None` when the book has no GovernedParameters or a word is not a u128. Only the
/// compiled network-cut genesis reads them back (`tok1b::compiled_genesis_config`): after the
/// ceremony they are public block-0 state.
pub fn floor_bounds_in_block0(
    book: &BTreeMap<String, String>,
    accounts: &[GenesisAccount],
) -> Option<(u128, u128)> {
    let at = book.get(BOOK_GOVERNED_PARAMETERS).and_then(|a| addr20(a))?;
    let account = accounts.iter().find(|a| a.address.0 == at)?;
    let base = primitive_types::U256::from_big_endian(&floor_param_base(&GOVERNED_PARAMS_FLOOR_ID));
    let word = |k: u64| -> Option<u128> {
        let mut slot = [0u8; 32];
        base.overflowing_add(primitive_types::U256::from(k))
            .0
            .to_big_endian(&mut slot);
        let w = account
            .storage
            .iter()
            .find(|(s, _)| *s == slot)
            .map(|(_, v)| *v)?;
        let (high, low) = w.split_at(16);
        if high.iter().any(|b| *b != 0) {
            return None;
        }
        <[u8; 16]>::try_from(low).ok().map(u128::from_be_bytes)
    };
    Some((word(1)?, word(2)?))
}

/// The GenesisCheck result file at the citrate-chain root (written by the ceremony book's
/// GenesisCheck run over a node or devnet loaded from the allocation): `key=value` lines, `#`
/// comments, as the C2-7 and code-account-transfer results.
pub const GENESIS_CHECK_RESULT_PATH: &str = "ops/tok1b-genesischeck.result";

/// The sha256 of the allocation bytes, lowercase hex: what a GenesisCheck result binds to.
pub fn alloc_sha256(alloc_json: &str) -> String {
    hex::encode(Sha256::digest(alloc_json.as_bytes()))
}

/// The canonical JSON of `v`: object keys sorted by code point, no whitespace, strings escaped
/// as serde_json escapes them (Python: `json.dumps(v, sort_keys=True, separators=(",", ":"),
/// ensure_ascii=False)`). Independent of serde_json's map ordering feature.
fn canonical_json(v: &serde_json::Value, out: &mut String) {
    use serde_json::Value;
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                if let Some(x) = m.get(k) {
                    canonical_json(x, out);
                }
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_json(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// The sha256 (lowercase hex) of the ceremony book inside `alloc_json`: every top-level section
/// except the `accounts` state dump (format, profile, inputs status, buckets, contracts,
/// immutables, PQ accounts, TEAM_VESTING, validators), serialized as canonical JSON. This is
/// the hash the ceremony record and the GenesisCheck result carry (REVIEWER-H, 84ead25b).
pub fn book_sha256(alloc_json: &str) -> Result<String, GenesisError> {
    let mut v: serde_json::Value =
        serde_json::from_str(alloc_json).map_err(|e| invalid(format!("book: parse: {e}")))?;
    let obj = v
        .as_object_mut()
        .ok_or_else(|| invalid("book: the allocation is not a JSON object"))?;
    obj.remove("accounts");
    let mut s = String::new();
    canonical_json(&v, &mut s);
    Ok(hex::encode(Sha256::digest(s.as_bytes())))
}

/// The block-0 state root of `accounts` under the MPT state-root rule
/// (`citrate_execution::state::mpt_state`): the secure account trie of RLP[nonce, balance,
/// storage_root, code_hash], empty accounts absent, zero storage values absent, KECCAK_EMPTY for
/// no code. A genesis carries no model permissions, so this is exactly Ethereum's state root for
/// the same accounts: the root a devnet (anvil) loaded from the allocation reports for block 0.
pub fn alloc_state_root(accounts: &[GenesisAccount]) -> [u8; 32] {
    use citrate_execution::state::{mpt, mpt_state};
    let mut leaves = Vec::with_capacity(accounts.len());
    for a in accounts {
        let storage_root = mpt::root_from_sorted(
            a.storage
                .iter()
                .filter_map(|(k, v)| {
                    mpt_state::encode_storage_value(v)
                        .map(|e| (mpt_state::storage_trie_key(k).to_vec(), e))
                })
                .collect(),
        );
        let code = a.code.as_deref().unwrap_or(&[]);
        let code_hash = if code.is_empty() {
            mpt::KECCAK_EMPTY
        } else {
            mpt::keccak(code)
        };
        let empty = a.nonce == 0
            && a.balance.is_zero()
            && code_hash == mpt::KECCAK_EMPTY
            && storage_root == mpt::EMPTY_ROOT;
        if empty {
            continue;
        }
        let mut payload = Vec::with_capacity(80);
        mpt::rlp_append_bytes(&mut payload, mpt::trim_be(&a.nonce.to_be_bytes()));
        let mut balance = [0u8; 32];
        a.balance.to_big_endian(&mut balance);
        mpt::rlp_append_bytes(&mut payload, mpt::trim_be(&balance));
        mpt::rlp_append_bytes(&mut payload, &storage_root);
        mpt::rlp_append_bytes(&mut payload, &code_hash);
        leaves.push((
            mpt_state::account_trie_key(&a.address.0).to_vec(),
            mpt::rlp_list(&payload),
        ));
    }
    mpt::root_from_sorted(leaves)
}

/// Refuse unless `result` is a GenesisCheck PASS for exactly `alloc_json`: `schema=1`,
/// `alloc_sha256=` the allocation's sha256, `book_sha256=` its ceremony book's
/// [`book_sha256`], `script_commit=` the 40-hex citrate-chain commit of the GenesisCheck script
/// that ran (provenance, REVIEWER-H 84ead25b), `state_root=` the block-0 state root of the
/// devnet it checked, equal to `state_root` (the allocation's own, [`alloc_state_root`];
/// REVIEWER-X on #566), `checks=` a positive count, `failures=0`, `result=PASS`, and no key
/// repeated.
pub fn check_genesis_check_result(
    alloc_json: &str,
    result: Option<&str>,
    state_root: &[u8; 32],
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
    let book = book_sha256(alloc_json)?;
    if kv.get("book_sha256") != Some(&book.as_str()) {
        return Err(invalid(format!(
            "GenesisCheck result is for another ceremony book (book_sha256 {:?}, this book is \
             {book})",
            kv.get("book_sha256")
        )));
    }
    let commit_ok = kv.get("script_commit").is_some_and(|c| {
        c.len() == 40
            && c.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && c.bytes().any(|b| b != b'0')
    });
    if !commit_ok {
        return Err(invalid(
            "GenesisCheck result does not name the script commit it ran (script_commit = 40 \
             lowercase hex, not zero)",
        ));
    }
    let named = kv
        .get("state_root")
        .and_then(|r| r.strip_prefix("0x"))
        .filter(|h| {
            h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .and_then(|h| hex::decode(h).ok());
    match named {
        None => {
            return Err(invalid(
                "GenesisCheck result does not name the block-0 state root it checked \
                 (state_root = 0x + 64 lowercase hex)",
            ))
        }
        Some(r) if r.as_slice() != state_root.as_slice() => {
            return Err(invalid(format!(
                "GenesisCheck result checked another state (state_root {:?}; this allocation's \
                 block-0 state root is 0x{})",
                kv.get("state_root"),
                hex::encode(state_root)
            )))
        }
        Some(_) => {}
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
