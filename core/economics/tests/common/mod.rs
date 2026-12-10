// citrate/core/economics/tests/common/mod.rs
//
// Test fixture shared by the TOK1B settlement tests: block-0 state of a ValidatorRegistryV2
// and its MemberSBTv2, written straight into storage at the slots the node's payee resolver
// reads (`citrate_execution::tok1b_settlement::v2_layout`, from `forge inspect` at chain#548 /
// #566; the forge test ValidatorRegistryV2NodeLayout.t.sol ties them to the contract). It
// models what the genesis builder writes for a producer: its validator key bound to its
// operator token (KEY_TOKEN), a live key set holding that key, and the token's owner.
#![allow(dead_code)]

use citrate_execution::tok1b_settlement::v2_layout as l;
use citrate_execution::types::Address;
use citrate_execution::Executor;

/// The ValidatorRegistryV2 the test profiles name.
pub const V2: [u8; 20] = [0x5A; 20];
/// Its MemberSBTv2.
pub const SBT: [u8; 20] = [0x5B; 20];

fn put(e: &Executor, acct: [u8; 20], slot: [u8; 32], word: [u8; 32]) {
    e.state_db()
        .set_storage(Address(acct), slot.to_vec(), word.to_vec());
}

fn u64_word(v: u64) -> [u8; 32] {
    l::slot_word(v)
}

fn address_word(a: [u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&a);
    w
}

/// The registry is sealed (`isSealed` = true, `governor` left zero) and names [`SBT`].
pub fn seal(e: &Executor) {
    let mut sealed = [0u8; 32];
    sealed[31 - l::SEALED_OFFSET] = 1;
    put(e, V2, l::slot_word(l::SEALED_SLOT), sealed);
    put(e, V2, l::slot_word(l::SBT_SLOT), address_word(SBT));
}

/// Undo [`seal`]'s `isSealed` (the SBT stays named).
pub fn unseal(e: &Executor) {
    put(e, V2, l::slot_word(l::SEALED_SLOT), [0u8; 32]);
}

/// Bind validator key `ed_key` as the live key set of operator token `token`, owned by
/// `owner` (bindKeys + the SBT mint, as block 0 holds them).
pub fn bind_operator(e: &Executor, ed_key: [u8; 32], token: u64, owner: [u8; 20]) {
    let t = u64_word(token);
    let holder = l::key_holder_base(&ed_key);
    put(
        e,
        V2,
        l::word_at(&holder, l::HOLDER_KIND_WORD),
        u64_word(u64::from(l::KEY_TOKEN)),
    );
    put(e, V2, l::word_at(&holder, l::HOLDER_TOKEN_WORD), t);
    let keys = l::key_set_base(&t);
    put(e, V2, l::word_at(&keys, l::KEYSET_ED_KEY_WORD), ed_key);
    let mut live = [0u8; 32];
    live[31 - l::KEYSET_LIVE_OFFSET] = 1;
    live[31] = 7; // bindSeq, packed below `live`
    put(e, V2, l::word_at(&keys, l::KEYSET_LIVE_WORD), live);
    put(e, SBT, l::sbt_owner_slot(&t), address_word(owner));
    set_status(e, token, l::SBT_STATUS_ACTIVE);
    set_attested_until(e, token, u64::MAX >> 16);
}

/// MemberSBTv2 `_status[token]` (1 Active, 2 Suspended, 3 Lapsed, 0 None).
pub fn set_status(e: &Executor, token: u64, status: u8) {
    put(
        e,
        SBT,
        l::sbt_status_slot(&u64_word(token)),
        u64_word(u64::from(status)),
    );
}

/// MemberSBTv2 `_untilHistory[token]`: one checkpoint (key 0) whose value is `until`, i.e.
/// `attestedUntil(token) == until`.
pub fn set_attested_until(e: &Executor, token: u64, until: u64) {
    let base = l::sbt_until_slot(&u64_word(token));
    put(e, SBT, base, u64_word(1));
    let mut cp = [0u8; 32];
    // Checkpoint208 { uint48 _key (offset 0) = 0, uint208 _value (offset 6) = until }.
    cp[18..26].copy_from_slice(&until.to_be_bytes());
    put(e, SBT, l::array_elem(&base, 0), cp);
}

/// `ed_key` bound as an institution group's key (KEY_INSTITUTION): no operator token.
pub fn bind_institution_key(e: &Executor, ed_key: [u8; 32]) {
    let holder = l::key_holder_base(&ed_key);
    put(e, V2, l::word_at(&holder, l::HOLDER_KIND_WORD), u64_word(2));
}

/// unbindKeys(token): the key set is no longer live (bindSeq kept).
pub fn unbind(e: &Executor, token: u64) {
    let keys = l::key_set_base(&u64_word(token));
    let mut w = [0u8; 32];
    w[31] = 7;
    put(e, V2, l::word_at(&keys, l::KEYSET_LIVE_WORD), w);
}

/// A rotation: token's live key set now holds `new_key` (the old key keeps its KeyHolder).
pub fn rotate(e: &Executor, token: u64, new_key: [u8; 32]) {
    let keys = l::key_set_base(&u64_word(token));
    put(e, V2, l::word_at(&keys, l::KEYSET_ED_KEY_WORD), new_key);
}

/// Clear the SBT owner of `token` (a token never minted).
pub fn clear_owner(e: &Executor, token: u64) {
    put(e, SBT, l::sbt_owner_slot(&u64_word(token)), [0u8; 32]);
}
