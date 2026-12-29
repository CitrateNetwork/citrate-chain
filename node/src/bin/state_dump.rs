// state-dump: read a STOPPED node's data dir and print every account (balance, nonce,
// code, storage) as canonical JSON. Read-only. Used by the r1006 genesis builder
// (scripts/genesis/r1006/) to turn a ceremony devnet's post-ceremony state into a
// genesis allocation.
//
// Usage: state-dump <data-dir>
//
// Output (stdout), sorted by address, storage sorted by slot, every hex string
// lowercase and 0x-prefixed, zero-valued slots left out:
//   {"format":"citrate-state-dump-v1","stateRoot":"0x..","accounts":[
//     {"address":"0x..","balance":"0x..","nonce":N,"code":"0x..","storage":{"0x<slot>":"0x<value>"}}]}
// `code` is absent for an account without code. `stateRoot` is the root recomputed
// from the reloaded state, exactly as node boot reloads it (see state-digest).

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

use citrate_execution::StateDB;
use citrate_storage::pruning::PruningConfig;
use citrate_storage::StorageManager;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn main() -> anyhow::Result<()> {
    let dir = std::env::args()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: state-dump <data-dir>"))?;
    refuse_if_cold_resync_pending(std::path::Path::new(&dir))?;
    let storage = StorageManager::new(&dir, PruningConfig::default())?;
    let state_db = StateDB::new();

    let accts = storage.state.get_all_accounts()?;
    let mut by_addr: BTreeMap<[u8; 20], Map<String, Value>> = BTreeMap::new();
    for (address, account) in &accts {
        state_db.accounts.load_account(*address, account.clone());
        let mut o = Map::new();
        o.insert("address".into(), json!(hex0x(&address.0)));
        o.insert("balance".into(), json!(format!("0x{:x}", account.balance)));
        o.insert("nonce".into(), json!(account.nonce));
        if let Some(code) = storage.state.get_code(&account.code_hash)? {
            if !code.is_empty() {
                o.insert("code".into(), json!(hex0x(&code)));
            }
        }
        o.insert("storage".into(), Value::Object(Map::new()));
        by_addr.insert(address.0, o);
    }

    // Keys and values are byte strings (32 bytes for an EVM slot); they are dumped as
    // they are stored, and emit_alloc.py refuses anything it cannot place in a genesis.
    let mut slots: BTreeMap<[u8; 20], BTreeMap<Vec<u8>, Vec<u8>>> = BTreeMap::new();
    for ((address, key), value) in storage.state.get_all_storage()? {
        state_db.set_storage(address, key.0.clone(), value.0.clone());
        if value.0.iter().all(|b| *b == 0) {
            continue;
        }
        slots.entry(address.0).or_default().insert(key.0, value.0);
    }
    let _ = state_db.take_dirty_storage();
    for (addr, s) in slots {
        let o = by_addr.entry(addr).or_insert_with(|| {
            let mut o = Map::new();
            o.insert("address".into(), json!(hex0x(&addr)));
            o.insert("balance".into(), json!("0x0"));
            o.insert("nonce".into(), json!(0));
            o
        });
        let m: Map<String, Value> = s.iter().map(|(k, v)| (hex0x(k), json!(hex0x(v)))).collect();
        o.insert("storage".into(), Value::Object(m));
    }

    let root = state_db.calculate_state_root();
    let out = json!({
        "format": "citrate-state-dump-v1",
        "stateRoot": hex0x(root.as_bytes()),
        "accounts": by_addr.into_values().map(Value::Object).collect::<Vec<_>>(),
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

/// Refuse to open a data dir while a cold resync request or journal is present
/// (issue #491): RocksDB creates a missing DB on open, which could collide with
/// the aside copy on the next node boot.
fn refuse_if_cold_resync_pending(data_dir: &std::path::Path) -> anyhow::Result<()> {
    for marker in ["cold-resync.journal.json", "cold-resync.request.json"] {
        if data_dir.join(marker).exists() {
            anyhow::bail!(
                "refusing to run `state-dump` on {}: cold resync file ({marker}) is present; \
                 restart the node first so it can finish the cold resync",
                data_dir.display()
            );
        }
    }
    Ok(())
}
