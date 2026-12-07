// B20: memory bound for fork choice's in-memory maps
// under pruning.
//
// `DagStore::prune` dropped old blocks from the store, but `GhostDag` kept a
// `relations` entry, a fork-choice key and a GHOSTDAG record for every block the
// process had ever admitted, and the store kept a children entry per block. On
// r1007's block rate (~300k blocks a day) that was ~250 MiB of producer RSS a
// day, plus a table doubling every time the block count crossed a power of two.
//
// The bound: after a pruning pass (store prune, then `GhostDag::forget_below`
// at the same floor), the heap held for the DAG does not grow with the number
// of blocks processed. Measured with a counting global allocator, so it asserts
// bytes retained per block, not an internal counter. The KV backend is
// file-backed so its bytes are on disk, not on the counted heap. This file
// holds exactly ONE #[test] so no concurrent test pollutes the count.

use citrate_consensus::dag_store::{KvOp, KvStore};
use citrate_consensus::types::{
    blue_work_for_score, Block, BlockBuilder, GhostDagParams, Hash, PublicKey,
};
use citrate_consensus::{DagStore, GhostDag};
use std::alloc::{GlobalAlloc, Layout, System};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

struct Counting;
static LIVE: AtomicI64 = AtomicI64::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size() as i64, Ordering::Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as i64, Ordering::Relaxed);
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        LIVE.fetch_add(n as i64 - l.size() as i64, Ordering::Relaxed);
        System.realloc(p, l, n)
    }
}

#[global_allocator]
static A: Counting = Counting;

fn live() -> i64 {
    LIVE.load(Ordering::Relaxed)
}

/// File-backed KV: one file per (cf, key) under a private temp dir.
struct FileKv {
    root: PathBuf,
}

impl FileKv {
    fn path(&self, cf: &str, key: &[u8]) -> PathBuf {
        self.root.join(cf).join(hex::encode(key))
    }
}

impl KvStore for FileKv {
    fn kv_get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        match std::fs::read(self.path(cf, key)) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
    fn kv_put(&self, cf: &str, key: &[u8], value: &[u8]) -> Result<(), String> {
        let p = self.path(cf, key);
        std::fs::create_dir_all(p.parent().ok_or("no parent")?).map_err(|e| e.to_string())?;
        std::fs::write(p, value).map_err(|e| e.to_string())
    }
    fn kv_delete(&self, cf: &str, key: &[u8]) -> Result<(), String> {
        match std::fs::remove_file(self.path(cf, key)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
    fn kv_exists(&self, cf: &str, key: &[u8]) -> Result<bool, String> {
        Ok(self.path(cf, key).exists())
    }
    fn kv_iter_cf(&self, cf: &str) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
        let dir = self.root.join(cf);
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e.to_string()),
        };
        for ent in rd {
            let ent = ent.map_err(|e| e.to_string())?;
            let name = ent.file_name().to_string_lossy().to_string();
            let key = hex::decode(&name).map_err(|e| e.to_string())?;
            out.push((key, std::fs::read(ent.path()).map_err(|e| e.to_string())?));
        }
        Ok(out)
    }
    fn kv_write_batch(&self, ops: &[KvOp]) -> Result<(), String> {
        for op in ops {
            match op {
                KvOp::Put { cf, key, value } => self.kv_put(cf, key, value)?,
                KvOp::Delete { cf, key } => self.kv_delete(cf, key)?,
            }
        }
        Ok(())
    }
}

/// A linear-chain block at `height` (height == blue score, one slot per
/// height, its own proposer), as the consensus unit fixtures build them.
fn block(height: u64, parent: Hash) -> Block {
    let mut hb = [0u8; 32];
    hb[..8].copy_from_slice(&height.to_be_bytes());
    hb[31] = 0xB2;
    let b = BlockBuilder::new()
        .hash(Hash::new(hb))
        .height(height)
        .blue_score(height)
        .blue_work(blue_work_for_score(height))
        .timestamp(height * citrate_consensus::slots::SLOT_DURATION_SECS)
        .proposer(PublicKey::new(hb));
    if height == 0 {
        b.build_unhashed()
    } else {
        b.parent(parent).build_unhashed()
    }
}

fn private_dir() -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "citrate-fork-choice-bound-{}-{}",
        std::process::id(),
        nanos
    ))
}

fn remove_exact(dir: &Path) {
    // Only ever the exact directory this test created.
    if dir
        .file_name()
        .map(|n| {
            n.to_string_lossy()
                .starts_with("citrate-fork-choice-bound-")
        })
        .unwrap_or(false)
    {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn pruned_fork_choice_does_not_grow_with_blocks_processed() {
    let dir = private_dir();
    std::fs::create_dir_all(&dir).expect("temp dir");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rt.block_on(async {
            let kv = Arc::new(FileKv { root: dir.clone() });
            let store = Arc::new(DagStore::persistent_with_strict_vrf(kv, false).expect("store"));
            let gd = GhostDag::new(GhostDagParams::default(), store.clone());

            const RETAIN: u64 = 400;
            const PASS_EVERY: u64 = 100;
            const WARMUP: u64 = 4_000;
            const MEASURED: u64 = 6_000;
            // Stay below PRUNING_DEPTH + CHECKPOINT_INTERVAL (10,050): above it
            // admission checks the header's G11 pruning point, which these
            // hand-sealed fixtures leave zero.
            const _: () = assert!(WARMUP + MEASURED < 10_050);
            // Preallocated so the fixture's own list never grows inside the window.
            let mut hashes = Vec::with_capacity((WARMUP + MEASURED + 1) as usize);
            let mut parent = Hash::default();
            let mut base = 0i64;
            for h in 0..=(WARMUP + MEASURED) {
                let b = block(h, parent);
                parent = b.hash();
                hashes.push(parent);
                store.store_block(b.clone()).await.expect("store");
                gd.add_block(&b)
                    .await
                    .unwrap_or_else(|e| panic!("admit {h}: {e:?}"));
                if h > RETAIN && h % PASS_EVERY == 0 {
                    // The node's pass: move the pruning point, prune the
                    // store, then trim fork choice to the same floor.
                    let floor = h - RETAIN;
                    store
                        .update_pruning_point(hashes[floor as usize])
                        .await
                        .expect("pruning point");
                    store.prune().await.expect("prune");
                    gd.forget_below(floor).await;
                    if h == WARMUP {
                        base = live();
                    }
                }
            }
            let grown = live() - base;
            let per_block = grown / MEASURED as i64;
            eprintln!(
                "heap grew {grown} B over {MEASURED} pruned blocks = {per_block} B/block \
                 (fork choice holds {} blocks, store {})",
                gd.relation_count().await,
                store.get_stats().await.total_blocks
            );
            assert_eq!(
                gd.relation_count().await as u64,
                RETAIN + 1,
                "fork choice holds exactly the retained window"
            );
            // Before the fix every block stayed (relations, fork-choice key,
            // GHOSTDAG record, children entry): ~1.7 KB per block here, ~10 MB
            // over this window. Bounded, the window may see at most a one-off
            // doubling of a table (deleted entries leave tombstones, and the
            // first rehash after them can double a small table once, ~0.9 MB
            // here); after that the heap is flat. The budget is a fixed number
            // of bytes, independent of how many blocks are processed.
            const BUDGET: i64 = 2 * 1024 * 1024;
            assert!(
                grown < BUDGET,
                "fork-choice memory grew {grown} B ({per_block} B per pruned block) \
                 over {MEASURED} blocks, budget {BUDGET} B (B20)"
            );
        })
    }));
    remove_exact(&dir);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
