//! TOK1B GenesisCheck for the block-0 validator key sets (REGISTRY-V2 ToB finding F-1,
//! REVIEWER-H 84ead25b): the builder re-verifies every validator's ML-DSA-65 proof of
//! possession from the ceremony book, in Rust, with the same predicate as the 0x0123
//! precompile.
//!
//! On the ceremony devnet, `ValidatorRegistryV2.bindKeys` / `bindInstitutionKeys` checks the
//! PoP on chain and then keeps only the key (the PoP itself is not stored). So the allocation
//! alone cannot show that a key in block 0 was ever proven. The ceremony book therefore carries
//! each validator's key set and PoP (allocation section `validators`), and the builder:
//!
//! * recomputes the one bind digest D the registry signs (chain#548 @19d14c71, no BLS:
//!   `keccak256(abi.encode(TYPEHASH, chainId, registry, tokenId | ownerGroup, nodeId, edKey,
//!   keccak256(abi.encode(vrfX, vrfY)), keccak256(mldsaPk), nonce = 0))`) at the genesis chain id
//!   and the book's ValidatorRegistryV2 address;
//! * verifies the PoP as pure ML-DSA-65 over the 32-byte D with context
//!   [`PQ_POP_CONTEXT`] through `citrate_execution::precompiles::mldsa65::verify` (the 0x0123
//!   predicate, libcrux-ml-dsa =0.0.12);
//! * checks the registry's block-0 storage holds exactly that key: `_mldsaPkOf[edKey]` (slot
//!   [`VR2_MLDSA_PK_SLOT`], Solidity long `bytes`), and for a token key set `_keys[tokenId]`
//!   (slot [`VR2_KEYS_SLOT`]: nodeId, edKey, vrfX, vrfY, live, mldsaPkHash);
//! * refuses any ML-DSA key in the registry's storage that the book does not list (every
//!   long-bytes length marker of a 1952-byte key must sit at a book validator's slot).
//!
//! The Ed25519 and P-256 halves of the PoP stay with the Solidity GenesisCheck
//! (`Vr2GenesisCheck`, chain#548), which also checks the bind nonce and the key-holder map.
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
use citrate_execution::precompiles::mldsa65::{self, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use primitive_types::U256;
use serde::Deserialize;
use sha3::{Digest as _, Keccak256};
use std::collections::{BTreeMap, HashSet};

fn invalid(msg: impl Into<String>) -> GenesisError {
    GenesisError::Invalid(format!("tok1b validators: {}", msg.into()))
}

fn keccak(b: &[u8]) -> [u8; 32] {
    Keccak256::digest(b).into()
}

/// `ValidatorRegistryV2.BIND_KEYS_TYPEHASH` preimage (chain#548 @19d14c71).
pub const BIND_KEYS_TYPE: &str = "BindKeys(uint256 chainId,address registry,uint256 tokenId,bytes32 nodeId,bytes32 edKey,bytes32 vrfKeyHash,bytes32 mldsaPkHash,uint256 nonce)";
/// `ValidatorRegistryV2.BIND_INSTITUTION_KEYS_TYPEHASH` preimage (chain#548 @19d14c71).
pub const BIND_INSTITUTION_KEYS_TYPE: &str = "BindInstitutionKeys(uint256 chainId,address registry,bytes32 ownerGroup,bytes32 nodeId,bytes32 edKey,bytes32 vrfKeyHash,bytes32 mldsaPkHash,uint256 nonce)";
/// `ValidatorRegistryV2.PQ_POP_CONTEXT`: the FIPS 204 context of the PoP.
pub const PQ_POP_CONTEXT: &[u8] = b"citrate-validator-pq-pop/v1";
/// `mapping(uint256 => KeySet) _keys` (REGISTRY-V2 layout tripwire, LOG 2026-12-08T18:45Z).
pub const VR2_KEYS_SLOT: u64 = 13;
/// `mapping(bytes32 edKey => bytes) _mldsaPkOf` (REGISTRY-V2 layout tripwire).
pub const VR2_MLDSA_PK_SLOT: u64 = 37;
/// Solidity long-`bytes` length word of a 1952-byte key: `2 * 1952 + 1`.
pub const PK_LENGTH_MARKER: u64 = 3905;
/// Byte index (big-endian word) of `KeySet.live` (slot +4, byte offset 8 after `bindSeq`).
const KEYSET_LIVE_BYTE: usize = 23;

/// One block-0 validator key set as the ceremony book records it (allocation section
/// `validators`; 0x-prefixed lowercase hex).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BookValidator {
    /// `"token"` (bindKeys, `holder` = tokenId as a 32-byte word) or `"institution"`
    /// (bindInstitutionKeys, `holder` = ownerGroup).
    pub kind: String,
    pub holder: String,
    pub node_id: String,
    pub ed_key: String,
    pub vrf_x: String,
    pub vrf_y: String,
    /// The full 1952-byte ML-DSA-65 public key.
    pub mldsa_pk: String,
    /// The 3309-byte ML-DSA-65 PoP over the bind digest.
    pub mldsa_pop: String,
}

fn hex_n<const N: usize>(s: &str, what: &str) -> Result<[u8; N], GenesisError> {
    s.strip_prefix("0x")
        .filter(|h| h.bytes().all(|b| !b.is_ascii_uppercase()))
        .and_then(|h| hex::decode(h).ok())
        .and_then(|v| <[u8; N]>::try_from(v.as_slice()).ok())
        .ok_or_else(|| invalid(format!("{what}: not {N} bytes of lowercase 0x hex")))
}

fn word(n: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    for (d, s) in w.iter_mut().skip(24).zip(n.to_be_bytes()) {
        *d = s;
    }
    w
}

fn add(base: &[u8; 32], i: u64) -> Result<[u8; 32], GenesisError> {
    let s = U256::from_big_endian(base)
        .checked_add(U256::from(i))
        .ok_or_else(|| invalid("storage slot overflow"))?;
    let mut w = [0u8; 32];
    s.to_big_endian(&mut w);
    Ok(w)
}

/// `keccak256(abi.encode(key, slot))`: the base slot of `mapping[key]` at `slot`.
fn map_slot(key: &[u8; 32], slot: u64) -> [u8; 32] {
    let mut b = [0u8; 64];
    for (d, s) in b.iter_mut().zip(key.iter().chain(word(slot).iter())) {
        *d = *s;
    }
    keccak(&b)
}

/// The one bind digest D the registry has the Ed25519, P-256 and ML-DSA-65 keys sign.
/// `bind_count` is the registry's per-token bindNonce counter (0 for a block-0 key set).
#[allow(clippy::too_many_arguments)]
pub fn bind_digest(
    institution: bool,
    chain_id: u64,
    registry: &[u8; 20],
    holder: &[u8; 32],
    node_id: &[u8; 32],
    ed_key: &[u8; 32],
    vrf_x: &[u8; 32],
    vrf_y: &[u8; 32],
    mldsa_pk: &[u8],
    bind_count: u64,
) -> [u8; 32] {
    let ty = if institution {
        BIND_INSTITUTION_KEYS_TYPE
    } else {
        BIND_KEYS_TYPE
    };
    let mut vrf = Vec::with_capacity(64);
    vrf.extend_from_slice(vrf_x);
    vrf.extend_from_slice(vrf_y);
    let mut reg = [0u8; 32];
    for (d, s) in reg.iter_mut().skip(12).zip(registry) {
        *d = *s;
    }
    let mut enc = Vec::with_capacity(9 * 32);
    for w in [
        keccak(ty.as_bytes()),
        word(chain_id),
        reg,
        *holder,
        *node_id,
        *ed_key,
        keccak(&vrf),
        keccak(mldsa_pk),
        word(bind_count),
    ] {
        enc.extend_from_slice(&w);
    }
    keccak(&enc)
}

/// Re-verify every book validator's ML-DSA-65 PoP and its block-0 storage in the registry at
/// `registry` (see the module doc). Bind nonces are 0: each key set is the holder's first
/// binding in the ceremony.
pub fn check_validators(
    validators: &[BookValidator],
    registry: &[u8; 20],
    chain_id: u64,
    accounts: &[GenesisAccount],
) -> Result<(), GenesisError> {
    let storage: BTreeMap<[u8; 32], [u8; 32]> = accounts
        .iter()
        .find(|a| &a.address.0 == registry)
        .map(|a| a.storage.iter().copied().collect())
        .unwrap_or_default();
    let at = |k: &[u8; 32]| storage.get(k).copied().unwrap_or([0u8; 32]);
    let mut eds: HashSet<[u8; 32]> = HashSet::new();
    let mut pks: HashSet<[u8; 32]> = HashSet::new();
    let mut holders: HashSet<(bool, [u8; 32])> = HashSet::new();
    let mut pk_slots: HashSet<[u8; 32]> = HashSet::new();
    for (i, v) in validators.iter().enumerate() {
        let what = |f: &str| format!("validator {i} {f}");
        let institution = match v.kind.as_str() {
            "token" => false,
            "institution" => true,
            k => return Err(invalid(format!("validator {i}: kind {k:?}"))),
        };
        let holder = hex_n::<32>(&v.holder, &what("holder"))?;
        let node_id = hex_n::<32>(&v.node_id, &what("node_id"))?;
        let ed_key = hex_n::<32>(&v.ed_key, &what("ed_key"))?;
        let vrf_x = hex_n::<32>(&v.vrf_x, &what("vrf_x"))?;
        let vrf_y = hex_n::<32>(&v.vrf_y, &what("vrf_y"))?;
        let pk = hex_n::<PUBLIC_KEY_LEN>(&v.mldsa_pk, &what("mldsa_pk"))?;
        let pop = hex_n::<SIGNATURE_LEN>(&v.mldsa_pop, &what("mldsa_pop"))?;
        let pk_hash = keccak(&pk);
        if !eds.insert(ed_key) || !pks.insert(pk_hash) || !holders.insert((institution, holder)) {
            return Err(invalid(format!(
                "validator {i}: a key or holder listed twice (every key binds once, ever)"
            )));
        }
        let d = bind_digest(
            institution,
            chain_id,
            registry,
            &holder,
            &node_id,
            &ed_key,
            &vrf_x,
            &vrf_y,
            &pk,
            0,
        );
        let input = mldsa65::encode_input(&pk, &pop, PQ_POP_CONTEXT, &d)
            .ok_or_else(|| invalid(format!("validator {i}: PoP input")))?;
        if !mldsa65::verify(&input) {
            return Err(invalid(format!(
                "validator {i}: the ML-DSA-65 proof of possession does not verify over the bind \
                 digest (chain {chain_id}, registry 0x{}, nonce 0)",
                hex::encode(registry)
            )));
        }
        // _mldsaPkOf[edKey]: length marker at p, the key's 61 words from keccak(p).
        let p = map_slot(&ed_key, VR2_MLDSA_PK_SLOT);
        if at(&p) != word(PK_LENGTH_MARKER) {
            return Err(invalid(format!(
                "validator {i}: the registry does not hold its ML-DSA key (mldsaPubKeyOf)"
            )));
        }
        pk_slots.insert(p);
        let data = keccak(&p);
        for (j, chunk) in (0u64..).zip(pk.chunks(32)) {
            let mut w = [0u8; 32];
            for (d, s) in w.iter_mut().zip(chunk) {
                *d = *s;
            }
            if at(&add(&data, j)?) != w {
                return Err(invalid(format!(
                    "validator {i}: the registry's ML-DSA key differs from the book's"
                )));
            }
        }
        if !institution {
            let base = map_slot(&holder, VR2_KEYS_SLOT);
            let field = |k: u64| add(&base, k).map(|s| at(&s));
            let flags = field(4)?;
            let fields_ok = field(0)? == node_id
                && field(1)? == ed_key
                && field(2)? == vrf_x
                && field(3)? == vrf_y
                && field(5)? == pk_hash
                && flags.get(KEYSET_LIVE_BYTE) == Some(&1);
            if !fields_ok {
                return Err(invalid(format!(
                    "validator {i}: the registry's key set for the token differs from the book \
                     (nodeId, edKey, vrf, live, mldsaPkHash)"
                )));
            }
        }
    }
    if let Some((k, _)) = storage
        .iter()
        .find(|(k, v)| **v == word(PK_LENGTH_MARKER) && !pk_slots.contains(*k))
    {
        return Err(invalid(format!(
            "the registry holds an ML-DSA key the book does not list (slot 0x{})",
            hex::encode(k)
        )));
    }
    Ok(())
}
