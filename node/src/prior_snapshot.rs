// B-3 (go-day runbook, CHAIN-CUT): `citrate genesis prior-snapshot`.
//
// The nonce-floor snapshot (`tok1b-nonce-floor-snapshot/1`, core/economics nonce_floor.rs,
// N1-7) of an EARLIER 40204 genesis, read from a STOPPED node's data directory. This is the
// PRIOR file the TOK1B builder takes (`citrate genesis hash --prior`, gf.sh `PRIOR=`,
// tok1b_dryrun.rs). It is the state-dump -> `nonce_floor::from_state_dump` ->
// `with_pending_senders` path of CEREMONY_CHECKLIST step 12 / REHEARSAL_RUNBOOK R2.1 in one
// command, so nobody hand-assembles the file on go day.
//
// Read-only: the database is opened with RocksDB's read-only open (no lock taken; no data
// file created or written; RocksDB rotates only its own info log, LOG). Run it on a COPY of a
// stopped node's data dir all the same (go-day runbook B4). An encrypted data dir is read with the node's storage key
// (CITRATE_STORAGE_KEY_FILE / CITRATE_STORAGE_KEY, exactly as the node reads them).
//
// What it writes, deterministically (sorted by address, canonical pretty JSON, a trailing
// newline), and refuses to overwrite:
// - chain_id: the floored chain (salt-economics.toml `[genesis] chain_id`, 40204);
// - genesis: the data dir's block 0, which must equal `--expect-genesis`;
// - head_height / head_hash: the applied tip, the head whose state the store holds (a data
//   dir that never executed past block 0 has head = block 0);
// - accounts: every account in the state store (nonce 0 included) with whether it holds
//   contract code, plus the senders of the D3b mempool dump(s) at their PENDING next nonce;
//   the r1007 legacy membership stake contracts are left out
//   (`tok1b::exclude_legacy_membership_stake`; the builder refuses a snapshot listing them).
// The result is checked with `nonce_floor::compute_nonce_floors` (the builder's own check)
// before it is written.

// PANIC-S1 G2: production code in this crate may not panic (tests excepted).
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

use anyhow::{anyhow, bail, Context, Result};
use citrate_economics::nonce_floor::{self, PriorAccount, PriorChainSnapshot};
use citrate_storage::chain::BlockStore;
use citrate_storage::crypto::at_rest::EncryptionAtRestConfig;
use citrate_storage::db::RocksDB;
use citrate_storage::state::StateStore;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

/// What [`take`] read, plus the rendered file and its sha256.
#[derive(Debug, Clone)]
// The command writes `json` and prints its summary from the written file (`summary_of_file`), so
// the counts here are read by the tests only.
#[cfg_attr(not(test), allow(dead_code))]
pub struct SnapshotReport {
    pub snapshot: PriorChainSnapshot,
    /// The file bytes (canonical pretty JSON + `\n`).
    pub json: String,
    /// sha256 of `json`, lowercase hex.
    pub sha256: String,
    /// Code-less accounts in the file (each gets a floor).
    pub codeless: usize,
    /// Accounts with contract code in the file (never floored).
    pub contracts: usize,
    /// Distinct senders in the mempool dump(s).
    pub pending_senders: usize,
    /// Legacy membership stake contracts left out.
    pub legacy_excluded: usize,
}

/// `0x` + 64 hex (either case) to 32 bytes.
pub fn parse_hash(value: &str) -> Result<[u8; 32]> {
    let digits = value
        .strip_prefix("0x")
        .ok_or_else(|| anyhow!("{value:?}: expected 0x + 64 hex"))?;
    let bytes = hex::decode(digits).map_err(|e| anyhow!("{value:?}: {e}"))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| anyhow!("{value:?}: expected 32 bytes"))
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// Open `data_dir` read-only (encrypted at rest when `encryption` is given) and take the
/// snapshot. `pending_docs` are the D3b mempool dump files' contents.
pub fn take(
    data_dir: &Path,
    encryption: Option<&EncryptionAtRestConfig>,
    expect_genesis: &[u8; 32],
    pending_docs: &[String],
) -> Result<SnapshotReport> {
    let db = RocksDB::open_read_only_with(data_dir, encryption)
        .with_context(|| format!("open {} read-only", data_dir.display()))?;
    take_from_db(Arc::new(db), expect_genesis, pending_docs)
}

/// [`take`] on an open chain database.
pub fn take_from_db(
    db: Arc<RocksDB>,
    expect_genesis: &[u8; 32],
    pending_docs: &[String],
) -> Result<SnapshotReport> {
    let blocks = BlockStore::new(db.clone());
    let state = StateStore::new(db);

    let genesis = blocks
        .get_block_by_height(0)?
        .ok_or_else(|| anyhow!("the data dir has no block 0: not a node data dir"))?;
    if genesis.as_bytes() != expect_genesis {
        bail!(
            "the data dir's block 0 is {}, not the expected genesis {}: wrong data dir",
            hex0x(genesis.as_bytes()),
            hex0x(expect_genesis)
        );
    }

    let (head_hash, head_height) = match blocks.get_applied_tip()? {
        Some((hash, height)) => {
            let header = blocks
                .get_header(&hash)?
                .ok_or_else(|| anyhow!("the applied tip {hash} has no stored header"))?;
            if header.height != height {
                bail!(
                    "the applied tip {hash} records height {height}, its header says {}",
                    header.height
                );
            }
            (hash, height)
        }
        // A data dir that never executed past block 0: its state is block 0's.
        None if blocks.get_latest_height()? == 0 => (genesis, 0),
        None => bail!(
            "the data dir holds blocks above 0 but no applied tip, so its state is not tied \
             to a head; take the snapshot from a node that executed its chain"
        ),
    };

    // The state-dump shape `nonce_floor::from_state_dump` reads (address order, code only
    // where the account has code), so the has-code rule stays the one in nonce_floor.
    let mut by_addr: BTreeMap<[u8; 20], Value> = BTreeMap::new();
    for (address, account) in state.get_all_accounts()? {
        let mut o = serde_json::Map::new();
        o.insert("address".into(), json!(hex0x(&address.0)));
        o.insert("nonce".into(), json!(account.nonce));
        if let Some(code) = state.get_code(&account.code_hash)? {
            if !code.is_empty() {
                o.insert("code".into(), json!(hex0x(&code)));
            }
        }
        if by_addr.insert(address.0, Value::Object(o)).is_some() {
            bail!("address {} is stored twice", hex0x(&address.0));
        }
    }
    let dump = json!({
        "format": "citrate-state-dump-v1",
        "accounts": by_addr.into_values().collect::<Vec<_>>(),
    });
    let chain_id = nonce_floor::floored_chain_id()?;
    let snapshot = nonce_floor::from_state_dump(
        &dump.to_string(),
        chain_id,
        &hex0x(genesis.as_bytes()),
        head_height,
        &hex0x(head_hash.as_bytes()),
    )?;

    let pending = pending_senders(pending_docs)?;
    let pending_senders = pending.len();
    let mut snapshot = nonce_floor::with_pending_senders(snapshot, pending)?;

    let before = snapshot.accounts.len();
    citrate_economics::tok1b::exclude_legacy_membership_stake(&mut snapshot)
        .map_err(|e| anyhow!("{e}"))?;
    let legacy_excluded = before.saturating_sub(snapshot.accounts.len());

    // The builder's own acceptance check on the file it will read.
    nonce_floor::compute_nonce_floors(
        chain_id,
        std::slice::from_ref(&snapshot),
        nonce_floor::default_margin()?,
    )?;

    let json = render(&snapshot)?;
    let sha256 = hex::encode(Sha256::digest(json.as_bytes()));
    let contracts = snapshot.accounts.iter().filter(|a| a.has_code).count();
    let codeless = snapshot.accounts.len().saturating_sub(contracts);
    Ok(SnapshotReport {
        snapshot,
        json,
        sha256,
        codeless,
        contracts,
        pending_senders,
        legacy_excluded,
    })
}

/// The file bytes: canonical pretty JSON (the field order of [`PriorChainSnapshot`]) and a
/// trailing newline. Equal snapshots render to equal bytes.
pub fn render(snapshot: &PriorChainSnapshot) -> Result<String> {
    let mut s = serde_json::to_string_pretty(snapshot)?;
    s.push('\n');
    Ok(s)
}

/// One page of `citrate_getMempoolSnapshot` (operator RPC; camelCase), as saved at D3b.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MempoolPage {
    pending: Vec<MempoolTx>,
    total_transactions: usize,
}

#[derive(Deserialize)]
struct MempoolTx {
    hash: String,
    nonce: u64,
    from: String,
}

/// The senders of the D3b mempool dump(s), each at its PENDING next nonce (one above its
/// highest pooled nonce). Each document is one `citrate_getMempoolSnapshot` result (a page
/// object, or the JSON-RPC envelope with it under `result`) or a JSON array of them (every
/// page of one dump). The pages of a dump must cover the whole pool: every page reports the
/// same `totalTransactions`, and the distinct transaction hashes across the pages number
/// exactly that many; anything else is refused (a partial dump would leave a pooled sender
/// unfloored).
pub fn pending_senders(docs: &[String]) -> Result<Vec<PriorAccount>> {
    let mut next: BTreeMap<[u8; 20], u64> = BTreeMap::new();
    for (i, doc) in docs.iter().enumerate() {
        let v: Value =
            serde_json::from_str(doc).with_context(|| format!("mempool dump {i}: not JSON"))?;
        let pages: Vec<Value> = match v {
            Value::Array(items) => items,
            other => vec![other],
        };
        let mut total: Option<usize> = None;
        let mut hashes: BTreeSet<String> = BTreeSet::new();
        for page in pages {
            let page = match page {
                Value::Object(mut m) if m.contains_key("result") => {
                    m.remove("result").unwrap_or(Value::Null)
                }
                other => other,
            };
            let page: MempoolPage = serde_json::from_value(page).with_context(|| {
                format!("mempool dump {i}: not a citrate_getMempoolSnapshot result")
            })?;
            match total {
                Some(t) if t != page.total_transactions => bail!(
                    "mempool dump {i}: pages report {t} and {} transactions: not one dump",
                    page.total_transactions
                ),
                _ => total = Some(page.total_transactions),
            }
            for tx in page.pending {
                let hash = tx.hash.to_ascii_lowercase();
                let addr = parse_address(&tx.from)
                    .with_context(|| format!("mempool dump {i}: transaction {hash}"))?;
                let pending_next = tx.nonce.checked_add(1).ok_or_else(|| {
                    anyhow!("mempool dump {i}: transaction {hash}: nonce overflows")
                })?;
                let e = next.entry(addr).or_insert(0);
                *e = (*e).max(pending_next);
                hashes.insert(hash);
            }
        }
        let total = total.unwrap_or(0);
        if hashes.len() != total {
            bail!(
                "mempool dump {i}: {} distinct transactions across its pages, but the pool held \
                 {total}: page the whole pool (offset/limit) before the halt",
                hashes.len()
            );
        }
    }
    Ok(next
        .into_iter()
        .map(|(a, nonce)| PriorAccount {
            address: hex0x(&a),
            nonce,
            has_code: false,
        })
        .collect())
}

fn parse_address(value: &str) -> Result<[u8; 20]> {
    let digits = value
        .strip_prefix("0x")
        .ok_or_else(|| anyhow!("sender {value:?}: expected 0x + 40 hex"))?;
    let bytes = hex::decode(digits).map_err(|e| anyhow!("sender {value:?}: {e}"))?;
    <[u8; 20]>::try_from(bytes.as_slice())
        .map_err(|_| anyhow!("sender {value:?}: expected 20 bytes"))
}

/// The `KEY=value` lines the command prints (stdout), for the LOG and the go-day check, made
/// from the WRITTEN FILE's bytes only (`file` = what `out` holds) plus the number of pooled
/// senders read from the mempool dumps: hashes and counts, and nothing that came from the data
/// directory through the storage key reaches stdout. Refuses bytes that are not a snapshot.
pub fn summary_of_file(file: &str, out: &Path, pending_senders: usize) -> Result<String> {
    let s: PriorChainSnapshot =
        serde_json::from_str(file).with_context(|| format!("{}: not a snapshot", out.display()))?;
    let contracts = s.accounts.iter().filter(|a| a.has_code).count();
    Ok(format!(
        "PRIOR_SNAPSHOT_SHA256={}\nPRIOR_SNAPSHOT_FILE={}\nSCHEMA={}\nCHAIN_ID={}\nGENESIS={}\n\
         HEAD_HEIGHT={}\nHEAD_HASH={}\nACCOUNTS={}\nCODELESS={}\nCONTRACTS={}\n\
         PENDING_SENDERS={}\n",
        hex::encode(Sha256::digest(file.as_bytes())),
        out.display(),
        s.schema,
        s.chain_id,
        s.genesis,
        s.head_height,
        s.head_hash,
        s.accounts.len(),
        s.accounts.len().saturating_sub(contracts),
        contracts,
        pending_senders,
    ))
}

/// Write `json` to `out`, refusing an existing file (a snapshot is evidence; never replaced).
pub fn write_new(out: &Path, json: &str) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)
        .with_context(|| format!("{}: refusing to overwrite or create", out.display()))?;
    f.write_all(json.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use citrate_consensus::types::{BlockBuilder, Hash, PublicKey};
    use citrate_execution::types::{AccountState, Address};
    use citrate_storage::pruning::PruningConfig;
    use citrate_storage::StorageManager;
    use primitive_types::U256;
    use tempfile::TempDir;

    fn block_hash(height: u64) -> Hash {
        let mut bytes = [0x5au8; 32];
        bytes[..8].copy_from_slice(&height.to_be_bytes());
        Hash::new(bytes)
    }

    /// An account that has sent `tx_count` transactions (its account sequence number, not a
    /// cryptographic nonce).
    fn put_account(st: &StorageManager, addr: u8, tx_count: u64, code: Option<&[u8]>) {
        let mut acct = AccountState {
            nonce: tx_count,
            balance: U256::from(1u64),
            ..AccountState::default()
        };
        if let Some(code) = code {
            let h = Hash::new([addr; 32]);
            st.state.put_code(&h, code).expect("code");
            acct.code_hash = h;
        }
        st.state
            .put_account(&Address([addr; 20]), &acct)
            .expect("account");
    }

    /// A synthetic stopped data dir: blocks 0..=`tip`, the applied tip at `tip`, and
    /// accounts 0x11 (EOA, nonce 7), 0x22 (contract), 0x33 (EOA, nonce 0), 0x44 (a 7702
    /// delegation, still signs, nonce 3).
    fn synthetic(tip: u64, applied: bool) -> (TempDir, [u8; 32]) {
        let dir = TempDir::new().expect("tempdir");
        let st = StorageManager::new(dir.path(), PruningConfig::default()).expect("storage");
        let mut parent = Hash::default();
        for h in 0..=tip {
            let b = BlockBuilder::new()
                .hash(block_hash(h))
                .parent(parent)
                .height(h)
                .timestamp(1_000_000 + h)
                .blue_score(h * 10)
                .blue_work(h as u128 * 100)
                .proposer(PublicKey::new([1; 32]))
                .build_unhashed();
            parent = b.hash();
            st.blocks.put_block(&b).expect("put_block");
        }
        if applied {
            let tip_hash = st
                .blocks
                .get_block_by_height(tip)
                .expect("read")
                .expect("tip");
            st.blocks.put_applied_tip(&tip_hash, tip).expect("tip");
        }
        put_account(&st, 0x11, 7, None);
        put_account(&st, 0x22, 1, Some(&[0x60, 0x80, 0x60, 0x40]));
        put_account(&st, 0x33, 0, None);
        let mut delegation = vec![0xef, 0x01, 0x00];
        delegation.extend_from_slice(&[0x99; 20]);
        put_account(&st, 0x44, 3, Some(&delegation));
        let genesis = *st
            .blocks
            .get_block_by_height(0)
            .expect("read")
            .expect("g")
            .as_bytes();
        st.flush().expect("flush");
        drop(st);
        (dir, genesis)
    }

    fn addr(b: u8) -> String {
        hex0x(&[b; 20])
    }

    #[test]
    fn a_stopped_data_dir_gives_the_prior_file_the_builder_reads() {
        let (dir, genesis) = synthetic(5, true);
        let r = take(dir.path(), None, &genesis, &[]).expect("snapshot");
        let s = &r.snapshot;
        assert_eq!(s.schema, nonce_floor::SNAPSHOT_SCHEMA);
        assert_eq!(s.chain_id, 40204);
        assert_eq!(s.genesis, hex0x(&genesis));
        assert_eq!(s.head_height, 5);
        let tip = {
            let st = StorageManager::new(dir.path(), PruningConfig::default()).expect("st");
            st.blocks.get_block_by_height(5).expect("r").expect("tip")
        };
        assert_eq!(s.head_hash, hex0x(tip.as_bytes()));
        let got: Vec<(String, u64, bool)> = s
            .accounts
            .iter()
            .map(|a| (a.address.clone(), a.nonce, a.has_code))
            .collect();
        assert_eq!(
            got,
            vec![
                (addr(0x11), 7, false),
                (addr(0x22), 1, true),
                (addr(0x33), 0, false),
                (addr(0x44), 3, false),
            ],
            "every account, nonce 0 included, address order; a 7702 delegation still signs"
        );
        assert_eq!((r.codeless, r.contracts), (3, 1));
        // The file parses back to the same snapshot (what tok1b_dryrun.rs / the node read).
        let back: PriorChainSnapshot = serde_json::from_str(&r.json).expect("parses");
        assert_eq!(&back, s);
        assert!(r.json.ends_with("}\n"));
        assert_eq!(r.sha256, hex::encode(Sha256::digest(r.json.as_bytes())));
        // The builder's floors: nonce + 1,000 for code-less accounts, none for the contract.
        let floors =
            nonce_floor::compute_nonce_floors(40204, std::slice::from_ref(&back), 1000).expect("f");
        assert_eq!(floors.get(&[0x11; 20]), Some(&1007));
        assert_eq!(floors.get(&[0x33; 20]), Some(&1000));
        assert_eq!(floors.get(&[0x22; 20]), None);
    }

    #[test]
    fn the_snapshot_is_deterministic_and_leaves_the_data_dir_unchanged() {
        let (dir, genesis) = synthetic(3, true);
        let listing = |p: &Path| {
            let mut v: Vec<(String, u64)> = std::fs::read_dir(p)
                .expect("ls")
                .map(|e| e.expect("e"))
                // RocksDB's info log (LOG, LOG.old.*) is rotated by any open, read-only
                // included; every data file (SST, WAL, MANIFEST, CURRENT, OPTIONS) is compared.
                .filter(|e| !e.file_name().to_string_lossy().starts_with("LOG"))
                .map(|e| {
                    (
                        e.file_name().to_string_lossy().into_owned(),
                        e.metadata().expect("m").len(),
                    )
                })
                .collect();
            v.sort();
            v
        };
        let before = listing(dir.path());
        let a = take(dir.path(), None, &genesis, &[]).expect("a");
        let b = take(dir.path(), None, &genesis, &[]).expect("b");
        assert_eq!(a.json, b.json);
        assert_eq!(a.sha256, b.sha256);
        assert_eq!(
            before,
            listing(dir.path()),
            "read-only: no data file written"
        );
    }

    #[test]
    fn a_wrong_genesis_is_refused() {
        let (dir, _) = synthetic(2, true);
        let e = take(dir.path(), None, &[0xcf; 32], &[]).expect_err("refused");
        assert!(e.to_string().contains("wrong data dir"), "{e}");
    }

    #[test]
    fn a_data_dir_with_blocks_but_no_applied_tip_is_refused() {
        let (dir, genesis) = synthetic(4, false);
        let e = take(dir.path(), None, &genesis, &[]).expect_err("refused");
        assert!(e.to_string().contains("no applied tip"), "{e}");
    }

    #[test]
    fn a_block_0_only_data_dir_has_head_block_0() {
        let (dir, genesis) = synthetic(0, false);
        let r = take(dir.path(), None, &genesis, &[]).expect("snapshot");
        assert_eq!(r.snapshot.head_height, 0);
        assert_eq!(r.snapshot.head_hash, hex0x(&genesis));
    }

    #[test]
    fn an_empty_directory_is_refused() {
        let dir = TempDir::new().expect("tempdir");
        assert!(take(dir.path(), None, &[1; 32], &[]).is_err());
    }

    fn page(total: usize, txs: &[(&str, u64, u8)]) -> String {
        let pending: Vec<Value> = txs
            .iter()
            .map(|(h, n, from)| json!({"hash": h, "nonce": n, "from": addr(*from), "to": null}))
            .collect();
        json!({"pending": pending, "returned": txs.len(), "totalTransactions": total,
               "totalBytes": 0, "offset": 0, "limit": 100, "truncated": false})
        .to_string()
    }

    #[test]
    fn pooled_senders_join_at_their_pending_next_nonce() {
        let (dir, genesis) = synthetic(3, true);
        // 0x11 pooled nonces 7 and 9 (state 7): next 10. 0x55 not in state: next 1.
        let p1 = json!([
            serde_json::from_str::<Value>(&page(3, &[("0xaa", 7, 0x11), ("0xbb", 9, 0x11)]))
                .expect("p"),
            {"jsonrpc": "2.0", "id": 1,
             "result": serde_json::from_str::<Value>(&page(3, &[("0xcc", 0, 0x55)])).expect("p")}
        ])
        .to_string();
        let r = take(dir.path(), None, &genesis, &[p1]).expect("snapshot");
        assert_eq!(r.pending_senders, 2);
        let n = |b: u8| {
            r.snapshot
                .accounts
                .iter()
                .find(|a| a.address == addr(b))
                .map(|a| a.nonce)
        };
        assert_eq!(n(0x11), Some(10));
        assert_eq!(n(0x55), Some(1));
        assert_eq!(n(0x33), Some(0));
    }

    #[test]
    fn a_partial_mempool_dump_is_refused() {
        let (dir, genesis) = synthetic(1, true);
        let e = take(dir.path(), None, &genesis, &[page(5, &[("0xaa", 1, 0x11)])])
            .expect_err("refused");
        assert!(e.to_string().contains("page the whole pool"), "{e}");
        let mixed = json!([
            serde_json::from_str::<Value>(&page(1, &[("0xaa", 1, 0x11)])).expect("p"),
            serde_json::from_str::<Value>(&page(2, &[("0xbb", 1, 0x33)])).expect("p"),
        ])
        .to_string();
        assert!(take(dir.path(), None, &genesis, &[mixed]).is_err());
    }

    #[test]
    fn a_pooled_sender_that_is_a_contract_is_refused() {
        let (dir, genesis) = synthetic(1, true);
        let e = take(dir.path(), None, &genesis, &[page(1, &[("0xaa", 1, 0x22)])])
            .expect_err("refused");
        assert!(e.to_string().contains("contract"), "{e}");
    }

    #[test]
    fn the_r1007_legacy_membership_stake_contracts_are_left_out() {
        let dir = TempDir::new().expect("tempdir");
        let legacy = citrate_economics::tok1b::legacy_membership_stake_addresses().expect("book");
        let genesis = {
            let st = StorageManager::new(dir.path(), PruningConfig::default()).expect("st");
            let b = BlockBuilder::new()
                .hash(block_hash(0))
                .parent(Hash::default())
                .height(0)
                .timestamp(1)
                .proposer(PublicKey::new([1; 32]))
                .build_unhashed();
            st.blocks.put_block(&b).expect("b");
            for (i, a) in legacy.iter().enumerate() {
                let h = Hash::new([0x70 + i as u8; 32]);
                st.state.put_code(&h, &[0x60, 0x01]).expect("code");
                let acct = AccountState {
                    nonce: 1,
                    code_hash: h,
                    ..AccountState::default()
                };
                st.state.put_account(&Address(*a), &acct).expect("a");
            }
            put_account(&st, 0x11, 2, None);
            let g = *st
                .blocks
                .get_block_by_height(0)
                .expect("r")
                .expect("g")
                .as_bytes();
            st.flush().expect("flush");
            g
        };
        let r = take(dir.path(), None, &genesis, &[]).expect("snapshot");
        assert_eq!(r.legacy_excluded, 3);
        assert_eq!(r.snapshot.accounts.len(), 1);
        assert_eq!(r.snapshot.accounts[0].address, addr(0x11));
    }

    #[test]
    fn the_file_is_never_overwritten() {
        let dir = TempDir::new().expect("tempdir");
        let out = dir.path().join("prior.json");
        write_new(&out, "{}\n").expect("first");
        assert!(write_new(&out, "{}\n").is_err());
        assert_eq!(std::fs::read_to_string(&out).expect("read"), "{}\n");
    }

    #[test]
    fn the_summary_is_made_from_the_written_file_and_names_its_sha256_and_counts() {
        let (dir, genesis) = synthetic(2, true);
        let r = take(dir.path(), None, &genesis, &[]).expect("snapshot");
        let out = dir.path().join("prior-r1007.json");
        write_new(&out, &r.json).expect("write");
        let written = std::fs::read_to_string(&out).expect("read back");
        let lines = summary_of_file(&written, &out, 0).expect("summary");
        assert!(lines.starts_with(&format!("PRIOR_SNAPSHOT_SHA256={}\n", r.sha256)));
        assert!(lines.contains("ACCOUNTS=4\nCODELESS=3\nCONTRACTS=1\n"));
        assert!(lines.contains("HEAD_HEIGHT=2\n"));
        assert!(lines.ends_with("PENDING_SENDERS=0\n"));
        assert!(summary_of_file("{}", &out, 0).is_err());
    }

    #[test]
    fn hashes_parse_in_either_case_and_bad_ones_are_refused() {
        let lower = format!("0x{}", "ab".repeat(32));
        assert_eq!(parse_hash(&lower).expect("ok"), [0xab; 32]);
        assert_eq!(
            parse_hash(&lower.to_uppercase().replace("0X", "0x")).expect("ok"),
            [0xab; 32]
        );
        assert!(parse_hash("ab").is_err());
        assert!(parse_hash("0x1234").is_err());
    }
}
