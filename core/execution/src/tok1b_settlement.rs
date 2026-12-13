// citrate/core/execution/src/tok1b_settlement.rs
//
// TOK1B ECON-S1 E1-1 part 2 and E1-2: the TOK1B emission settlement of an accepting block.
//
// WHAT IT REPLACES (TOK1B genesis only)
//   The legacy settlement (`executor/mergeset.rs`, `settle_accepting_block`) CREDITS the
//   per-height emission to each blue recipient's coinbase and to the `0x11..11` treasury
//   placeholder (a mint), and, with the VALIDATOR-S1 policy, vests a flat `block_subsidy`
//   through `creditReward` (another mint). On a genesis with a TOK1B emission profile
//   (`citrate_consensus::tok1b_profile`) the node installs a [`Tok1bEmissionRule`] here
//   and settlement takes the TOK1B branch instead:
//
//   * the block's emission is the ONE time-based rule (`citrate_economics::tok1b_emission`,
//     specs/tla/tok1b/EmissionClock.tla), released from the EMISSION_POOL holder;
//   * only the consensus share (INV-E6) leaves the pool; the participation share stays in
//     it (owner 2026-11-30 05:20Z, Q16), recorded as the participation reserve, so its
//     release can follow its own rule once its duties exist;
//   * nothing is minted: every grain a recipient receives is debited from the pool holder
//     in the same settlement (INV-S1), there is no treasury skim and no `block_subsidy`;
//   * PAYOUT RULE: a reward is paid ONLY to an account with code, through an EVM call from
//     the pool holder (value, empty calldata), so the contract's own `receive()` /
//     `fallback()` accounting runs. An account without code may not hold SALT on the TOK1B
//     genesis (owner R6.9): its share is never debited and stays in the pool. The same holds
//     if the call reverts, or the recipient is a reserved precompile address or the pool
//     holder itself; the share is recorded as forfeited, apart from the participation
//     reserve. A reward is never stranded in a contract that cannot account for it, and
//     never written to a codeless balance;
//   * PAYEE (D1, owner decision 2026-12-10): a proposer's share is paid only to the owner of
//     the operator token its validator key is bound to in the block-0 ValidatorRegistryV2
//     (keyHolderOf -> live keySetOf -> MemberSBTv2.ownerOf), read at the parent state of the
//     accepting block ([`resolve_operator_owner`]), and only when the block's coinbase names
//     that owner. No entry, an institution key, a key set not live or holding another key, no
//     owner, an unsealed registry: not paid, the share stays in the pool (forfeited). The
//     registry comes from the emission profile, so the policy is always on with the rule;
//   * INV-E9 (owner round 8): the beta part of each paid share (pro rata to the block's beta
//     in its release) counts toward the payee's per-identity cap, BETA_PER_IDENTITY_CAP_BPS
//     of the beta pool; the cumulative beta per payee is kept in the pool holder under
//     [`beta_received_key`]. What is above the cap is not paid and stays in the pool
//     (forfeited, never redistributed). Base emission after T0 is not capped;
//   * E1-2 runtime supply check: the settlement keeps a tracked upper bound of total supply
//     (it starts at the supply cap, block 0 being at the cap) and REJECTS the block if that
//     bound would exceed the cap, or if the pool debit differs from what recipients
//     received. The release is limited so cumulative pool outflow never exceeds the
//     EMISSION_POOL allocation (a value sent into the pool cannot raise it); a settlement
//     that would exceed it anyway is rejected.
//
// No rule installed (every genesis without a TOK1B emission profile, including r1005, r1006
// and r1007): the legacy settlement runs unchanged.
//
// STATE (storage of the pool holder, a codeless protocol account; under the state root)
//   slot 0  emission clock (seconds)
//   slot 1  participation reserve (Q16: the participation share, released and kept)
//   slot 5  forfeited total (consensus shares not paid: ineligible, refused, reserved)
//   slot 2  paid-out total (left the pool to recipients)
//   slot 3  tracked supply upper bound (grains)
//   slot 4  ring head (index of the oldest timestamp)
//   slot 16 + i  ring entry i, i < window: the last `window` accepting-block timestamps
// Slot keys are 32-byte big-endian slot numbers; values are 32-byte big-endian integers.
// Before the first TOK1B settlement the slots are empty: the clock and every ring entry
// start at the beta start (EmissionClock.tla `Init`), the tracked supply at the cap.
//
// Data source of the rule: the node's compiled TOK1B emission profile, resolved once at
// start-up against the loaded genesis and published with [`set_tok1b_emission_rule`].

use std::sync::Arc;

use crate::types::Address;
use parking_lot::RwLock;

/// What one block's emission releases from the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tok1bRelease {
    /// The emission clock after this block (never below the previous clock).
    pub new_clock: u64,
    /// Released by the schedule this block (Owed(new) - Owed(prev), limited by the pool).
    pub released: u128,
    /// The consensus share of `released` (INV-E6), the only part paid out; the rest is
    /// retained in the pool.
    pub consensus: u128,
    /// The part of `released` that is the beta release (INV-E7); the rest is the base
    /// schedule. Never above `released`. The per-identity beta cap (INV-E9) counts it.
    pub beta: u128,
}

/// The TOK1B emission rule as the executor sees it. Implemented by
/// `citrate_economics::tok1b_emission::Tok1bRule` (this crate stays free of economics).
pub trait Tok1bEmissionRule: Send + Sync + std::fmt::Debug {
    /// The EMISSION_POOL holder: debited, never minted.
    fn pool_holder(&self) -> Address;
    /// The beta start (block-0 timestamp): the initial clock and ring entries.
    fn beta_start(&self) -> u64;
    /// The clock median window (odd, >= 1).
    fn window(&self) -> usize;
    /// Total supply cap in grains (E1-2).
    fn supply_cap(&self) -> u128;
    /// The EMISSION_POOL allocation in grains: cumulative outflow never exceeds it.
    fn pool_allocation(&self) -> u128;
    /// INV-E9: the most beta (grains) one identity may receive in total,
    /// BETA_PER_IDENTITY_CAP_BPS of the beta pool.
    fn beta_identity_cap(&self) -> u128;
    /// The block-0 ValidatorRegistryV2 (owner decision 2026-12-10, D1): the payee of a
    /// proposer's share, and the identity its beta cap counts, is the owner of the operator
    /// token its validator key is bound to there ([`resolve_operator_owner`]).
    fn validator_registry(&self) -> Address;
    /// One block's release: the clock moves from `prev_clock` over the `window` timestamps
    /// (oldest first, this block's last), limited by `pool_available` (the pool balance
    /// minus the participation reserve and the forfeited total, at most what is left of the
    /// allocation after everything released so far).
    /// `consensus <= released <= pool_available` must hold.
    fn step(
        &self,
        prev_clock: u64,
        window: &[u64],
        pool_available: u128,
    ) -> Result<Tok1bRelease, String>;
}

static RULE: RwLock<Option<Arc<dyn Tok1bEmissionRule>>> = parking_lot::const_rwlock(None);

/// Publish the TOK1B emission rule for this process (node start-up, before any execution
/// component runs; tests). `None` = the legacy settlement.
pub fn set_tok1b_emission_rule(rule: Option<Arc<dyn Tok1bEmissionRule>>) {
    *RULE.write() = rule;
}

/// The published TOK1B emission rule, if any.
pub fn tok1b_emission_rule() -> Option<Arc<dyn Tok1bEmissionRule>> {
    RULE.read().clone()
}

/// Storage slot numbers of the emission state on the pool holder.
pub mod slot {
    pub const CLOCK: u64 = 0;
    pub const PARTICIPATION_RESERVED: u64 = 1;
    pub const PAID_OUT: u64 = 2;
    pub const TRACKED_SUPPLY: u64 = 3;
    pub const RING_HEAD: u64 = 4;
    pub const FORFEITED: u64 = 5;
    pub const RING_BASE: u64 = 16;
}

/// The 32-byte key of slot `n`.
pub fn slot_key(n: u64) -> Vec<u8> {
    let mut k = vec![0u8; 32];
    if let Some(tail) = k.get_mut(24..32) {
        tail.copy_from_slice(&n.to_be_bytes());
    }
    k
}

/// The storage key, in the pool holder, of the cumulative beta paid to identity `a` (INV-E9;
/// owner round 8). The identity is the payee: the owner of the proposer's ValidatorRegistryV2
/// operator token (owner decision 2026-12-10, [`resolve_operator_owner`]), which the
/// settlement pays only when the block's coinbase names that same account. keccak256 of a
/// domain tag and the address, so it never meets the small numbered slots above.
pub fn beta_received_key(a: &Address) -> Vec<u8> {
    use sha3::{Digest, Keccak256};
    let mut h = Keccak256::new();
    h.update(b"citrate/tok1b/emission/beta-received/v1");
    h.update(a.0);
    h.finalize().to_vec()
}

/// Encode a value as a 32-byte big-endian word.
pub fn word(v: u128) -> Vec<u8> {
    let mut w = vec![0u8; 32];
    if let Some(tail) = w.get_mut(16..32) {
        tail.copy_from_slice(&v.to_be_bytes());
    }
    w
}

/// Decode a 32-byte big-endian word; `None` if it does not fit u128 or is malformed.
pub fn unword(b: &[u8]) -> Option<u128> {
    if b.len() != 32 {
        return None;
    }
    let (hi, lo) = b.split_at(16);
    if hi.iter().any(|x| *x != 0) {
        return None;
    }
    let mut a = [0u8; 16];
    a.copy_from_slice(lo);
    Some(u128::from_be_bytes(a))
}

/// Where a recipient's share goes under the payout rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayoutRoute {
    /// Code: an EVM call from the pool holder, so the contract accounts for the value.
    EvmCall,
    /// Never paid; forfeited (stays in the pool): a reserved precompile address (the low
    /// 2^16 range), the pool holder itself, or an account without code (owner R6.9: an
    /// address that may not hold SALT on the TOK1B genesis).
    Retain,
}

/// Whether `a` is in the reserved low range (first 18 bytes zero): Ethereum precompiles
/// 0x01.. and the Citrate precompiles 0x1000..
pub fn is_reserved_address(a: &Address) -> bool {
    a.0.iter().take(18).all(|b| *b == 0)
}

// ─────────────────────────────────────────────────────────────────────────────
// D1 payee (owner decision 2026-12-10): proposer key -> ValidatorRegistryV2 operator owner.
// ─────────────────────────────────────────────────────────────────────────────

/// The ValidatorRegistryV2 (chain#548) and MemberSBTv2 (chain#566, OpenZeppelin 5.x ERC721)
/// storage the payee resolver reads, from `forge inspect ... storageLayout` at those heads.
/// A layout change in either contract must change these; the forge test
/// `contracts/test/consensus/ValidatorRegistryV2NodeLayout.t.sol` reads the registry through
/// these numbers and compares the result with its views.
pub mod v2_layout {
    /// `IMemberSBTv2 sbt` (slot 0, the low 20 bytes).
    pub const SBT_SLOT: u64 = 0;
    /// `governor` (bytes 0..20) packed with `bool isSealed` at byte offset 20.
    pub const SEALED_SLOT: u64 = 3;
    /// Byte offset of `isSealed` in [`SEALED_SLOT`], counted from the low-order end.
    pub const SEALED_OFFSET: usize = 20;
    /// `mapping(uint256 tokenId => KeySet) _keys`.
    pub const KEYS_SLOT: u64 = 13;
    /// `mapping(bytes32 edKey => KeyHolder) _keyHolder`.
    pub const KEY_HOLDER_SLOT: u64 = 18;
    /// KeySet word 1: `bytes32 edKey`.
    pub const KEYSET_ED_KEY_WORD: u64 = 1;
    /// KeySet word 4: `uint64 bindSeq` (offset 0) packed with `bool live` (offset 8).
    pub const KEYSET_LIVE_WORD: u64 = 4;
    /// Byte offset of `live` in [`KEYSET_LIVE_WORD`], counted from the low-order end.
    pub const KEYSET_LIVE_OFFSET: usize = 8;
    /// KeyHolder word 0: `uint8 kind` (offset 0).
    pub const HOLDER_KIND_WORD: u64 = 0;
    /// KeyHolder word 1: `uint256 tokenId`.
    pub const HOLDER_TOKEN_WORD: u64 = 1;
    /// `KEY_TOKEN`: the key casts a token's individual weight (the operator path).
    pub const KEY_TOKEN: u8 = 1;
    /// MemberSBTv2 (ERC721 5.x) `mapping(uint256 tokenId => address) _owners`.
    pub const SBT_OWNERS_SLOT: u64 = 2;
    /// MemberSBTv2 `mapping(uint256 tokenId => uint8) _status`.
    pub const SBT_STATUS_SLOT: u64 = 9;
    /// MemberSBTv2 `STATUS_ACTIVE`.
    pub const SBT_STATUS_ACTIVE: u8 = 1;
    /// MemberSBTv2 `mapping(uint256 tokenId => Checkpoints.Trace208) _untilHistory`: every
    /// attestation pushes `attestedUntil` (`_onAttested`), so the latest checkpoint's value is
    /// `attestedUntil(tokenId)`. A Trace208 is one dynamic array of Checkpoint208
    /// `{uint48 _key (offset 0); uint208 _value (offset 6)}`, one word each.
    pub const SBT_UNTIL_SLOT: u64 = 17;
    /// Byte offset of `_value` in a Checkpoint208 word.
    pub const CHECKPOINT_VALUE_OFFSET: usize = 6;

    /// The 32-byte big-endian word of `n`.
    pub fn slot_word(n: u64) -> [u8; 32] {
        let mut w = [0u8; 32];
        if let Some(tail) = w.get_mut(24..32) {
            tail.copy_from_slice(&n.to_be_bytes());
        }
        w
    }

    /// Solidity mapping slot: keccak256(key . slot).
    pub fn mapping_slot(key: &[u8; 32], slot: u64) -> [u8; 32] {
        use sha3::{Digest, Keccak256};
        let mut h = Keccak256::new();
        h.update(key);
        h.update(slot_word(slot));
        h.finalize().into()
    }

    /// `base + n` as 256-bit big-endian (the n-th word of a struct at `base`), wrapping like
    /// the EVM.
    pub fn word_at(base: &[u8; 32], n: u64) -> [u8; 32] {
        let sum = primitive_types::U256::from_big_endian(base)
            .overflowing_add(n.into())
            .0;
        let mut out = [0u8; 32];
        sum.to_big_endian(&mut out);
        out
    }

    /// The byte at low-order `offset` of a big-endian word (a packed `uint8` / `bool`).
    pub fn packed_byte(w: &[u8; 32], offset: usize) -> u8 {
        31usize
            .checked_sub(offset)
            .and_then(|i| w.get(i))
            .copied()
            .unwrap_or(0)
    }

    /// The `_keyHolder[edKey]` struct base.
    pub fn key_holder_base(ed_key: &[u8; 32]) -> [u8; 32] {
        mapping_slot(ed_key, KEY_HOLDER_SLOT)
    }

    /// The `_keys[tokenId]` struct base.
    pub fn key_set_base(token_id: &[u8; 32]) -> [u8; 32] {
        mapping_slot(token_id, KEYS_SLOT)
    }

    /// The MemberSBTv2 `_owners[tokenId]` slot.
    pub fn sbt_owner_slot(token_id: &[u8; 32]) -> [u8; 32] {
        mapping_slot(token_id, SBT_OWNERS_SLOT)
    }

    /// The MemberSBTv2 `_status[tokenId]` slot.
    pub fn sbt_status_slot(token_id: &[u8; 32]) -> [u8; 32] {
        mapping_slot(token_id, SBT_STATUS_SLOT)
    }

    /// The MemberSBTv2 `_untilHistory[tokenId]` slot (its checkpoint array's length).
    pub fn sbt_until_slot(token_id: &[u8; 32]) -> [u8; 32] {
        mapping_slot(token_id, SBT_UNTIL_SLOT)
    }

    /// Element `i` (one word each) of the dynamic storage array whose length is at `base`:
    /// keccak256(base) + i.
    pub fn array_elem(base: &[u8; 32], i: u64) -> [u8; 32] {
        use sha3::{Digest, Keccak256};
        let start: [u8; 32] = Keccak256::digest(base).into();
        word_at(&start, i)
    }
}

/// Why a proposer has no payee (D1, owner decision 2026-12-10). Every case is decided from
/// block state alone, so every node decides it alike; the share is not paid and stays in the
/// pool (forfeited), as for a codeless coinbase (R6.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PayeeRefusal {
    /// The registry is not sealed (its MemberSBTv2 is not final).
    RegistryNotSealed,
    /// The registry names no MemberSBTv2.
    NoMemberSbt,
    /// The key is not a token (operator) key: unknown, or an institution group's key.
    NotOperatorKey,
    /// The token's key set is not live, or its live key set is another key (rotated out).
    KeyNotLive,
    /// The operator token has no owner.
    NoOwner,
    /// The operator token is not live (MemberSBTv2 isLive): not Active (none, suspended or
    /// lapsed), or its attestation has expired at the paying block's time, or none exists.
    TokenNotLive,
    /// The owner had no code at the parent state (it may not hold SALT, R6.9).
    OwnerWithoutCode,
    /// A storage word read is not a 32-byte word, or an address word has high bytes set.
    MalformedWord,
}

impl std::fmt::Display for PayeeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::RegistryNotSealed => "the ValidatorRegistryV2 is not sealed",
            Self::NoMemberSbt => "the ValidatorRegistryV2 names no MemberSBTv2",
            Self::NotOperatorKey => "the proposer key is not bound to an operator token",
            Self::KeyNotLive => "the operator token's live key set is not this key",
            Self::NoOwner => "the operator token has no owner",
            Self::TokenNotLive => "the operator token is not live (MemberSBTv2 isLive)",
            Self::OwnerWithoutCode => "the operator owner had no code at the parent state",
            Self::MalformedWord => "a registry or SBT storage word is malformed",
        };
        f.write_str(s)
    }
}

/// The address in the low 20 bytes of `w`, or `MalformedWord` if any high byte is set.
fn address_word(w: &[u8; 32]) -> Result<Address, PayeeRefusal> {
    let (hi, lo) = w.split_at(12);
    if hi.iter().any(|b| *b != 0) {
        return Err(PayeeRefusal::MalformedWord);
    }
    let mut a = [0u8; 20];
    a.copy_from_slice(lo);
    Ok(Address(a))
}

/// D1 (owner decision 2026-12-10): the payee of proposer key `ed_key`, and the identity its
/// beta cap counts, is `MemberSBTv2.ownerOf(tokenId)` where `tokenId` is the operator token
/// the key is bound to in `registry` (ValidatorRegistryV2):
/// `keyHolderOf(edKey)` is `KEY_TOKEN`, `keySetOf(tokenId)` is live with this `edKey`, and the
/// registry is sealed with its `sbt` set, and the token is live at `now` (MemberSBTv2
/// `isLive`: `_status` Active and `now < attestedUntil`, the latest `_untilHistory` checkpoint;
/// `now` is the paying accepting block's timestamp). Anything else is a [`PayeeRefusal`].
/// Whether the owner has code is the caller's check (also at the parent state).
///
/// `read(account, slot)` returns the stored 32-byte word (all zero when never written), or
/// `Ok(None)` for a stored value that is not a word; its `Err` is a node-local read fault and
/// is passed through (never turned into a refusal another node would not make). The caller
/// reads at the parent state of the accepting block, before any of its transactions run.
pub fn resolve_operator_owner<E>(
    registry: &Address,
    ed_key: &[u8; 32],
    now: u64,
    mut read: impl FnMut(&Address, &[u8; 32]) -> Result<Option<[u8; 32]>, E>,
) -> Result<Result<Address, PayeeRefusal>, E> {
    use v2_layout as l;
    macro_rules! word {
        ($acct:expr, $slot:expr) => {
            match read($acct, &$slot)? {
                Some(w) => w,
                None => return Ok(Err(PayeeRefusal::MalformedWord)),
            }
        };
    }
    let sealed = word!(registry, l::slot_word(l::SEALED_SLOT));
    if l::packed_byte(&sealed, l::SEALED_OFFSET) != 1 {
        return Ok(Err(PayeeRefusal::RegistryNotSealed));
    }
    let sbt = match address_word(&word!(registry, l::slot_word(l::SBT_SLOT))) {
        Ok(a) if a.0 != [0u8; 20] => a,
        Ok(_) => return Ok(Err(PayeeRefusal::NoMemberSbt)),
        Err(e) => return Ok(Err(e)),
    };
    let holder = l::key_holder_base(ed_key);
    let kind = word!(registry, l::word_at(&holder, l::HOLDER_KIND_WORD));
    if l::packed_byte(&kind, 0) != l::KEY_TOKEN {
        return Ok(Err(PayeeRefusal::NotOperatorKey));
    }
    let token_id = word!(registry, l::word_at(&holder, l::HOLDER_TOKEN_WORD));
    let keys = l::key_set_base(&token_id);
    let live = word!(registry, l::word_at(&keys, l::KEYSET_LIVE_WORD));
    let bound = word!(registry, l::word_at(&keys, l::KEYSET_ED_KEY_WORD));
    if l::packed_byte(&live, l::KEYSET_LIVE_OFFSET) != 1 || bound != *ed_key {
        return Ok(Err(PayeeRefusal::KeyNotLive));
    }
    let owner = match address_word(&word!(&sbt, l::sbt_owner_slot(&token_id))) {
        Ok(a) if a.0 != [0u8; 20] => a,
        Ok(_) => return Ok(Err(PayeeRefusal::NoOwner)),
        Err(e) => return Ok(Err(e)),
    };
    // isLive(tokenId) at `now`.
    let status = word!(&sbt, l::sbt_status_slot(&token_id));
    if l::packed_byte(&status, 0) != l::SBT_STATUS_ACTIVE {
        return Ok(Err(PayeeRefusal::TokenNotLive));
    }
    let until_base = l::sbt_until_slot(&token_id);
    let len = primitive_types::U256::from_big_endian(&word!(&sbt, until_base));
    if len.is_zero() || len > primitive_types::U256::from(u64::MAX) {
        return Ok(Err(PayeeRefusal::TokenNotLive));
    }
    let last = len.low_u64().saturating_sub(1);
    let cp = word!(&sbt, l::array_elem(&until_base, last));
    // `_value` is the uint208 above the 6-byte key: the top 26 bytes of the word.
    let until = primitive_types::U256::from_big_endian(cp.get(..26).unwrap_or_default());
    if primitive_types::U256::from(now) >= until {
        return Ok(Err(PayeeRefusal::TokenNotLive));
    }
    Ok(Ok(owner))
}
