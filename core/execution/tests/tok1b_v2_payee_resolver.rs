// citrate/core/execution/tests/tok1b_v2_payee_resolver.rs
//
// D1 payee (owner decision 2026-12-10): `tok1b_settlement::resolve_operator_owner`, the pure
// proposer-key -> ValidatorRegistryV2 operator -> MemberSBTv2 owner resolution the TOK1B
// settlement runs at the parent state. Storage is a map here; every refusal case and the read
// fault pass-through are covered, and the slot arithmetic is pinned to `cast index` goldens.

use std::collections::HashMap;

use citrate_execution::tok1b_settlement::{resolve_operator_owner, v2_layout as l, PayeeRefusal};
use citrate_execution::types::Address;

const V2: Address = Address([0x5A; 20]);
const SBT: Address = Address([0x5B; 20]);
const KEY: [u8; 32] = [0x50; 32];
const TOKEN: u64 = 42;
const OWNER: Address = Address([0xAC; 20]);
/// The paying block's timestamp; the token is attested until `UNTIL`.
const NOW: u64 = 1_900_000_000;
const UNTIL: u64 = NOW + 1;

fn until_word(until: u64) -> [u8; 32] {
    // Checkpoint208 { uint48 _key (offset 0), uint208 _value (offset 6) }.
    let mut w = [0u8; 32];
    w[18..26].copy_from_slice(&until.to_be_bytes());
    w[31] = 0x07; // a key below the value
    w
}

type Store = HashMap<(Address, [u8; 32]), Vec<u8>>;
/// One way to break `bound()`.
type Mutation = Box<dyn Fn(&mut Store)>;

fn put(s: &mut Store, a: Address, slot: [u8; 32], w: [u8; 32]) {
    s.insert((a, slot), w.to_vec());
}

fn addr_word(a: Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&a.0);
    w
}

/// A sealed registry naming SBT, KEY bound live to TOKEN, TOKEN owned by OWNER.
fn bound() -> Store {
    let mut s = Store::new();
    let mut sealed = [0u8; 32];
    sealed[31 - l::SEALED_OFFSET] = 1;
    sealed[31] = 0x99; // governor's low byte shares the word
    put(&mut s, V2, l::slot_word(l::SEALED_SLOT), sealed);
    put(&mut s, V2, l::slot_word(l::SBT_SLOT), addr_word(SBT));
    let t = l::slot_word(TOKEN);
    let h = l::key_holder_base(&KEY);
    put(
        &mut s,
        V2,
        l::word_at(&h, l::HOLDER_KIND_WORD),
        l::slot_word(1),
    );
    put(&mut s, V2, l::word_at(&h, l::HOLDER_TOKEN_WORD), t);
    let k = l::key_set_base(&t);
    put(&mut s, V2, l::word_at(&k, l::KEYSET_ED_KEY_WORD), KEY);
    let mut live = [0u8; 32];
    live[31 - l::KEYSET_LIVE_OFFSET] = 1;
    live[31] = 3; // bindSeq
    put(&mut s, V2, l::word_at(&k, l::KEYSET_LIVE_WORD), live);
    put(&mut s, SBT, l::sbt_owner_slot(&t), addr_word(OWNER));
    put(&mut s, SBT, l::sbt_status_slot(&t), l::slot_word(1));
    let until = l::sbt_until_slot(&t);
    put(&mut s, SBT, until, l::slot_word(2));
    put(&mut s, SBT, l::array_elem(&until, 0), until_word(1)); // superseded
    put(&mut s, SBT, l::array_elem(&until, 1), until_word(UNTIL)); // latest
    s
}

fn resolve(s: &Store) -> Result<Address, PayeeRefusal> {
    resolve_at(s, NOW)
}

fn resolve_at(s: &Store, now: u64) -> Result<Address, PayeeRefusal> {
    resolve_operator_owner(&V2, &KEY, now, |a, k| -> Result<Option<[u8; 32]>, ()> {
        match s.get(&(*a, *k)) {
            None => Ok(Some([0u8; 32])),
            Some(v) if v.len() == 32 => {
                let mut w = [0u8; 32];
                w.copy_from_slice(v);
                Ok(Some(w))
            }
            Some(_) => Ok(None),
        }
    })
    .expect("no read fault")
}

#[test]
fn slot_arithmetic_matches_cast_index() {
    let hex32 = |s: &str| -> [u8; 32] {
        let v = hex::decode(s).expect("hex");
        let mut w = [0u8; 32];
        w.copy_from_slice(&v);
        w
    };
    // cast index bytes32 0x50..50 18
    assert_eq!(
        l::key_holder_base(&KEY),
        hex32("b2de73d9815fe20a9039492602d768b7bf9d3588f98c03941d9057ec18f8ff49")
    );
    // cast index uint256 42 13
    assert_eq!(
        l::key_set_base(&l::slot_word(42)),
        hex32("e507abdd9f918da3cb66dcd78a764d90f4fa5ae10debe885ddffc4f6256ef192")
    );
    // cast index uint256 42 2
    assert_eq!(
        l::sbt_owner_slot(&l::slot_word(42)),
        hex32("2a41d6eb867ddcfeac667c3fe429f7b1dc4c811189b3ece5135425064920a1b7")
    );
    // cast index uint256 42 9 / 17 (MemberSBTv2 _status, _untilHistory).
    assert_eq!(l::SBT_STATUS_SLOT, 9);
    assert_eq!(l::SBT_UNTIL_SLOT, 17);
    assert_eq!(
        l::array_elem(&[0u8; 32], 0),
        hex32("290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563"),
        "keccak256(0): dynamic array data start"
    );
    // forge inspect at chain#548 / #566.
    assert_eq!(
        (
            l::SBT_SLOT,
            l::SEALED_SLOT,
            l::SEALED_OFFSET,
            l::KEYS_SLOT,
            l::KEY_HOLDER_SLOT
        ),
        (0, 3, 20, 13, 18)
    );
    assert_eq!(
        (
            l::KEYSET_ED_KEY_WORD,
            l::KEYSET_LIVE_WORD,
            l::KEYSET_LIVE_OFFSET,
            l::SBT_OWNERS_SLOT
        ),
        (1, 4, 8, 2)
    );
    let mut top = [0xFFu8; 32];
    assert_eq!(l::word_at(&top, 1), [0u8; 32], "EVM wrapping add");
    top[31] = 0xFE;
    assert_eq!(l::word_at(&top, 1), [0xFF; 32]);
}

#[test]
fn a_bound_live_operator_key_resolves_to_the_token_owner() {
    assert_eq!(resolve(&bound()), Ok(OWNER));
}

#[test]
fn every_missing_link_is_a_refusal() {
    let t = l::slot_word(TOKEN);
    let h = l::key_holder_base(&KEY);
    let k = l::key_set_base(&t);
    let cases: Vec<(&str, Mutation, PayeeRefusal)> = vec![
        (
            "unsealed",
            Box::new(|s| put(s, V2, l::slot_word(l::SEALED_SLOT), [0u8; 32])),
            PayeeRefusal::RegistryNotSealed,
        ),
        (
            "sealed byte not exactly 1",
            Box::new(|s| {
                let mut w = [0u8; 32];
                w[31 - l::SEALED_OFFSET] = 2;
                put(s, V2, l::slot_word(l::SEALED_SLOT), w)
            }),
            PayeeRefusal::RegistryNotSealed,
        ),
        (
            "no sbt",
            Box::new(|s| put(s, V2, l::slot_word(l::SBT_SLOT), [0u8; 32])),
            PayeeRefusal::NoMemberSbt,
        ),
        (
            "unknown key",
            Box::new(move |s| put(s, V2, l::word_at(&h, l::HOLDER_KIND_WORD), [0u8; 32])),
            PayeeRefusal::NotOperatorKey,
        ),
        (
            "institution key",
            Box::new(move |s| put(s, V2, l::word_at(&h, l::HOLDER_KIND_WORD), l::slot_word(2))),
            PayeeRefusal::NotOperatorKey,
        ),
        (
            "key set not live",
            Box::new(move |s| put(s, V2, l::word_at(&k, l::KEYSET_LIVE_WORD), l::slot_word(3))),
            PayeeRefusal::KeyNotLive,
        ),
        (
            "rotated key",
            Box::new(move |s| put(s, V2, l::word_at(&k, l::KEYSET_ED_KEY_WORD), [0x51; 32])),
            PayeeRefusal::KeyNotLive,
        ),
        (
            "no owner",
            Box::new(move |s| put(s, SBT, l::sbt_owner_slot(&t), [0u8; 32])),
            PayeeRefusal::NoOwner,
        ),
        (
            "owner word with high bytes",
            Box::new(move |s| {
                let mut w = addr_word(OWNER);
                w[0] = 1;
                put(s, SBT, l::sbt_owner_slot(&t), w)
            }),
            PayeeRefusal::MalformedWord,
        ),
        (
            "stored value not a word",
            Box::new(move |s| {
                s.insert((V2, l::word_at(&h, l::HOLDER_TOKEN_WORD)), vec![0u8; 33]);
            }),
            PayeeRefusal::MalformedWord,
        ),
    ];
    let tl = t;
    let live_cases: Vec<(&str, Mutation, PayeeRefusal)> = vec![
        (
            "status none",
            Box::new(move |s| put(s, SBT, l::sbt_status_slot(&tl), [0u8; 32])),
            PayeeRefusal::TokenNotLive,
        ),
        (
            "suspended",
            Box::new(move |s| put(s, SBT, l::sbt_status_slot(&tl), l::slot_word(2))),
            PayeeRefusal::TokenNotLive,
        ),
        (
            "lapsed",
            Box::new(move |s| put(s, SBT, l::sbt_status_slot(&tl), l::slot_word(3))),
            PayeeRefusal::TokenNotLive,
        ),
        (
            "no attestation checkpoint",
            Box::new(move |s| put(s, SBT, l::sbt_until_slot(&tl), [0u8; 32])),
            PayeeRefusal::TokenNotLive,
        ),
        (
            "attestation expired (until == now)",
            Box::new(move |s| {
                let u = l::sbt_until_slot(&tl);
                put(s, SBT, l::array_elem(&u, 1), until_word(NOW))
            }),
            PayeeRefusal::TokenNotLive,
        ),
        (
            "only the latest checkpoint counts",
            Box::new(move |s| {
                let u = l::sbt_until_slot(&tl);
                put(s, SBT, l::array_elem(&u, 0), until_word(u64::MAX >> 16));
                put(s, SBT, l::array_elem(&u, 1), until_word(NOW - 1))
            }),
            PayeeRefusal::TokenNotLive,
        ),
    ];
    for (name, mutate, want) in cases.into_iter().chain(live_cases) {
        let mut s = bound();
        mutate(&mut s);
        assert_eq!(resolve(&s), Err(want), "{name}");
    }
}

#[test]
fn a_read_fault_is_passed_through_never_a_refusal() {
    let r = resolve_operator_owner(&V2, &KEY, NOW, |_, _| -> Result<Option<[u8; 32]>, &str> {
        Err("store down")
    });
    assert_eq!(r, Err("store down"));
}

#[test]
fn liveness_is_judged_at_the_paying_blocks_time() {
    let s = bound();
    assert_eq!(
        resolve_at(&s, UNTIL - 1),
        Ok(OWNER),
        "attested: now < attestedUntil"
    );
    assert_eq!(resolve_at(&s, UNTIL), Err(PayeeRefusal::TokenNotLive));
}
