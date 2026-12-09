//! `citrate validator pq-keygen` (K2, owner round 3 item 4; PR-S1).
//!
//! Each validator generates its own ML-DSA-65 consensus key ON its host and submits the
//! public key with a proof of possession before the genesis cut. This command creates the
//! key once at `<data_dir>/proposer.mldsa.key` (the 32-byte FIPS 204 KeyGen seed, mode
//! 0600, the same handling as `proposer.key`), or loads it, and prints ONLY public values:
//! the 1952-byte public key, its keccak hash, and the ML-DSA-65 proof of possession over
//! ValidatorRegistryV2's bind digest D (`bindKeysDigest` / `bindInstitutionKeysDigest`,
//! context `citrate-validator-pq-pop/v1`). D names this host's Ed25519 proposer key and its
//! P-256 VRF key (both derived from `proposer.key`), so the PoP binds the whole key set. No
//! BLS key exists on TOK1B (owner round 6 item 7).
//!
//! The Ed25519 and P-256 signatures over the same D, which `bindKeys` also checks, are not
//! made here.

use citrate_consensus::pq_consensus::{
    bind_institution_keys_digest, bind_keys_digest, mldsa_pk_hash, verify_bind_pop, vrf_key_hash,
    vrf_xy_from_sec1, ConsensusPqKey,
};
use serde_json::{json, Value};
use std::path::Path;
use zeroize::Zeroizing;

pub const SCHEMA: &str = "citrate-validator-pq-key/1";
/// The key file name inside the data dir.
pub const KEY_FILE: &str = "proposer.mldsa.key";

/// Whose key set the bind digest names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holder {
    /// A membership token (`bindKeys`): the uint256 token id as a big-endian word.
    Token([u8; 32]),
    /// An institution (`bindInstitutionKeys`): its owner group.
    Institution([u8; 32]),
}

/// The registry call the proof of possession is for.
#[derive(Debug, Clone)]
pub struct BindTarget {
    pub chain_id: u64,
    pub registry: [u8; 20],
    pub holder: Holder,
    pub node_id: [u8; 32],
    pub nonce: u64,
}

fn unhex(raw: &str, what: &str) -> anyhow::Result<Vec<u8>> {
    hex::decode(raw.trim().trim_start_matches("0x"))
        .map_err(|e| anyhow::anyhow!("{what} {raw}: {e}"))
}

/// A 20-byte address.
pub fn parse_address(raw: &str, what: &str) -> anyhow::Result<[u8; 20]> {
    <[u8; 20]>::try_from(unhex(raw, what)?.as_slice())
        .map_err(|_| anyhow::anyhow!("{what} {raw}: not 20 bytes"))
}

/// A 32-byte word given as 0x-hex.
pub fn parse_word(raw: &str, what: &str) -> anyhow::Result<[u8; 32]> {
    <[u8; 32]>::try_from(unhex(raw, what)?.as_slice())
        .map_err(|_| anyhow::anyhow!("{what} {raw}: not 32 bytes"))
}

/// A uint256 token id: decimal (up to u128) or 0x-hex (up to 32 bytes), as a big-endian word.
pub fn parse_token_id(raw: &str) -> anyhow::Result<[u8; 32]> {
    let raw = raw.trim();
    let mut w = [0u8; 32];
    if raw.starts_with("0x") || raw.starts_with("0X") {
        let b = unhex(raw, "token id")?;
        let start = 32usize
            .checked_sub(b.len())
            .ok_or_else(|| anyhow::anyhow!("token id {raw}: more than 32 bytes"))?;
        w.get_mut(start..)
            .ok_or_else(|| anyhow::anyhow!("token id {raw}: more than 32 bytes"))?
            .copy_from_slice(&b);
    } else {
        let v: u128 = raw
            .parse()
            .map_err(|e| anyhow::anyhow!("token id {raw}: {e}"))?;
        w[16..].copy_from_slice(&v.to_be_bytes());
    }
    Ok(w)
}

/// Load `<data_dir>/proposer.mldsa.key`, or create it (0600, never overwriting) when `mint`.
/// Refuses a file that is not exactly a 32-byte seed. Returns the key and whether it was
/// created now.
pub fn load_or_generate(path: &Path, mint: bool) -> anyhow::Result<(ConsensusPqKey, bool)> {
    if path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)
                .map_err(|e| anyhow::anyhow!("stat {path:?}: {e}"))?
                .permissions()
                .mode()
                & 0o777;
            if mode & 0o077 != 0 {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| anyhow::anyhow!("chmod 0600 {path:?}: {e}"))?;
            }
        }
        let bytes =
            Zeroizing::new(std::fs::read(path).map_err(|e| anyhow::anyhow!("read {path:?}: {e}"))?);
        let key = ConsensusPqKey::from_seed_bytes(&bytes)
            .map_err(|e| anyhow::anyhow!("{path:?}: {e}"))?;
        return Ok((key, false));
    }
    if !mint {
        anyhow::bail!("no ML-DSA-65 consensus key at {path:?} (pass --mint to create it)");
    }
    let key = ConsensusPqKey::generate().map_err(|e| anyhow::anyhow!("{e}"))?;
    write_secret_0600(path, key.seed_for_key_file())?;
    Ok((key, true))
}

fn write_secret_0600(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| anyhow::anyhow!("create {path:?}: {e}"))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| anyhow::anyhow!("write {path:?}: {e}"))
}

/// The public output for `key`: the bind digest D over this host's Ed25519 proposer key and
/// P-256 VRF key (both from `proposer_seed`) and the ML-DSA-65 key, and the PoP over D. The
/// PoP is verified before it is returned.
pub fn output(
    key: &ConsensusPqKey,
    proposer_seed: &Zeroizing<[u8; 32]>,
    target: &BindTarget,
    minted: bool,
) -> anyhow::Result<Value> {
    let ed_key = citrate_consensus::crypto::block_signing_key_from_seed(proposer_seed)
        .verifying_key()
        .to_bytes();
    let vrf = citrate_consensus::ecvrf::derive_public_key(proposer_seed);
    let (vrf_x, vrf_y) =
        vrf_xy_from_sec1(&vrf).ok_or_else(|| anyhow::anyhow!("VRF key is not a P-256 point"))?;
    let vh = vrf_key_hash(&vrf_x, &vrf_y);
    let pk = key.public_key();
    let pk_hash = mldsa_pk_hash(pk);
    let (digest, holder) = match &target.holder {
        Holder::Token(id) => (
            bind_keys_digest(
                target.chain_id,
                &target.registry,
                id,
                &target.node_id,
                &ed_key,
                &vh,
                &pk_hash,
                target.nonce,
            ),
            json!({ "token_id": format!("0x{}", hex::encode(id)) }),
        ),
        Holder::Institution(g) => (
            bind_institution_keys_digest(
                target.chain_id,
                &target.registry,
                g,
                &target.node_id,
                &ed_key,
                &vh,
                &pk_hash,
                target.nonce,
            ),
            json!({ "owner_group": format!("0x{}", hex::encode(g)) }),
        ),
    };
    let pop = key
        .sign_bind_pop(&digest)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if !verify_bind_pop(pk, &digest, &pop) {
        anyhow::bail!("the proof of possession does not verify; refusing to print it");
    }
    let h = |b: &[u8]| format!("0x{}", hex::encode(b));
    Ok(json!({
        "schema": SCHEMA,
        "chain_id": target.chain_id,
        "registry": h(&target.registry),
        "holder": holder,
        "node_id": h(&target.node_id),
        "ed_key": h(&ed_key),
        "vrf_x": h(&vrf_x),
        "vrf_y": h(&vrf_y),
        "vrf_key_hash": h(&vh),
        "mldsa_pk": h(pk),
        "mldsa_pk_hash": h(&pk_hash),
        "nonce": target.nonce,
        "bind_digest": h(&digest),
        "pop_context": "citrate-validator-pq-pop/v1",
        "mldsa_pop": h(&pop),
        "minted": minted,
    }))
}

/// The command: load `proposer.key` (never minted here), load or mint the ML-DSA key, and
/// return the public output.
pub fn run(data_dir: &Path, target: &BindTarget, mint: bool) -> anyhow::Result<Value> {
    let proposer = crate::registration_proof::load_proposer_key(&data_dir.join("proposer.key"))?;
    let seed = Zeroizing::new(proposer.to_bytes());
    let (key, minted) = load_or_generate(&data_dir.join(KEY_FILE), mint)?;
    output(&key, &seed, target, minted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use citrate_consensus::pq_consensus::MLDSA65_SIGNATURE_LEN;

    fn target() -> BindTarget {
        BindTarget {
            chain_id: 40204,
            registry: [0x11; 20],
            holder: Holder::Token(parse_token_id("7").expect("id")),
            node_id: [0x22; 32],
            // Any bind nonce: drawn at run time (no fixed nonce value).
            nonce: u64::from(rand::random::<u32>()),
        }
    }

    fn word(v: &Value, k: &str) -> Vec<u8> {
        hex::decode(&v[k].as_str().expect(k)[2..]).expect("hex")
    }

    #[test]
    fn mints_once_0600_reloads_the_same_key_and_prints_no_secret() {
        let d = tempfile::tempdir().expect("dir");
        std::fs::write(d.path().join("proposer.key"), [9u8; 32]).expect("proposer");
        assert!(
            run(d.path(), &target(), false).is_err(),
            "no key and no --mint: refused, nothing created"
        );
        assert!(!d.path().join(KEY_FILE).exists());
        let first = run(d.path(), &target(), true).expect("mint");
        assert_eq!(first["minted"], true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(d.path().join(KEY_FILE))
                .expect("stat")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let again = run(d.path(), &target(), true).expect("load");
        assert_eq!(again["minted"], false, "never overwritten");
        assert_eq!(first["mldsa_pk"], again["mldsa_pk"]);
        let seed = std::fs::read(d.path().join(KEY_FILE)).expect("seed");
        let text = first.to_string();
        assert!(
            !text.contains(&hex::encode(&seed)),
            "the ML-DSA seed never appears"
        );
        assert!(
            !text.contains(&hex::encode([9u8; 32])),
            "the proposer seed never appears"
        );
    }

    #[test]
    fn the_pop_verifies_over_the_registry_digest_of_this_hosts_keys() {
        let d = tempfile::tempdir().expect("dir");
        std::fs::write(d.path().join("proposer.key"), [9u8; 32]).expect("proposer");
        let t = target();
        let out = run(d.path(), &t, true).expect("mint");
        let ed = citrate_consensus::crypto::block_signing_key_from_seed(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(word(&out, "ed_key"), ed.to_vec());
        // The VRF coordinates are the proposer seed's P-256 key (compressed form's x).
        let vrf = citrate_consensus::ecvrf::derive_public_key(&[9u8; 32]);
        assert_eq!(word(&out, "vrf_x"), vrf[1..33].to_vec());
        let pk: [u8; 1952] = word(&out, "mldsa_pk").try_into().expect("1952");
        let pop: [u8; MLDSA65_SIGNATURE_LEN] = word(&out, "mldsa_pop").try_into().expect("3309");
        let x: [u8; 32] = word(&out, "vrf_x").try_into().expect("x");
        let y: [u8; 32] = word(&out, "vrf_y").try_into().expect("y");
        let digest = bind_keys_digest(
            40204,
            &[0x11; 20],
            &parse_token_id("7").expect("id"),
            &[0x22; 32],
            &ed,
            &vrf_key_hash(&x, &y),
            &mldsa_pk_hash(&pk),
            t.nonce,
        );
        assert_eq!(word(&out, "bind_digest"), digest.to_vec());
        assert!(verify_bind_pop(&pk, &digest, &pop));
        // Another chain, registry, node or nonce: not this proof.
        let other = bind_keys_digest(
            40204,
            &[0x11; 20],
            &parse_token_id("7").expect("id"),
            &[0x22; 32],
            &ed,
            &vrf_key_hash(&x, &y),
            &mldsa_pk_hash(&pk),
            t.nonce.wrapping_add(1),
        );
        assert!(!verify_bind_pop(&pk, &other, &pop));
        // The institution twin signs a different digest.
        let mut inst = t.clone();
        inst.holder = Holder::Institution([0x77; 32]);
        let out_i = run(d.path(), &inst, false).expect("load");
        assert_ne!(out_i["bind_digest"], out["bind_digest"]);
    }

    #[test]
    fn a_malformed_key_file_or_missing_proposer_key_is_refused() {
        let d = tempfile::tempdir().expect("dir");
        assert!(run(d.path(), &target(), true).is_err(), "no proposer.key");
        assert!(!d.path().join(KEY_FILE).exists(), "nothing minted");
        std::fs::write(d.path().join("proposer.key"), [9u8; 32]).expect("proposer");
        std::fs::write(d.path().join(KEY_FILE), [1u8; 31]).expect("short");
        assert!(
            run(d.path(), &target(), true).is_err(),
            "31-byte seed refused"
        );
        assert_eq!(
            std::fs::read(d.path().join(KEY_FILE)).expect("kept").len(),
            31
        );
    }

    #[test]
    fn token_ids_parse_decimal_and_hex() {
        let mut seven = [0u8; 32];
        seven[31] = 7;
        assert_eq!(parse_token_id("7").expect("dec"), seven);
        assert_eq!(parse_token_id("0x07").expect("hex"), seven);
        assert!(parse_token_id(&format!("0x{}", "ff".repeat(33))).is_err());
        assert!(parse_token_id("-1").is_err());
    }
}
