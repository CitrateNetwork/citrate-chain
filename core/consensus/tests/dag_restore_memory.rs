//! Reopen two histories with identical headers and different body sizes.
//! Only the constructor is measured. The sorted backend and runtime predate
//! the sample and stay alive through it. Counts are requested Rust heap bytes,
//! excluding allocator overhead, RocksDB, the OS page cache and process RSS.
//! Keep this integration binary to one test so no other test allocates in it.

use citrate_consensus::dag_store::{cf, KvStore};
use citrate_consensus::types::{Block, BlockBuilder, Hash, Transaction};
use citrate_consensus::DagStore;
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn add_bytes(n: usize) {
    let current = LIVE.fetch_add(n, Relaxed) + n;
    PEAK.fetch_max(current, Relaxed);
}

// SAFETY: forward the original pointers and layouts unchanged to System.
// Accounting uses only atomics, never allocates and ignores failed requests.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            add_bytes(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(p, layout) };
    }

    unsafe fn realloc(&self, p: *mut u8, layout: Layout, n: usize) -> *mut u8 {
        let next = unsafe { System.realloc(p, layout, n) };
        if !next.is_null() {
            if n > layout.size() {
                add_bytes(n - layout.size());
            } else {
                LIVE.fetch_sub(layout.size() - n, Relaxed);
            }
        }
        next
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

type Column = BTreeMap<Vec<u8>, Vec<u8>>;

#[derive(Default)]
struct Backend {
    columns: Mutex<BTreeMap<String, Column>>,
    collecting_scans: AtomicUsize,
}

impl KvStore for Backend {
    fn kv_get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let columns = self.columns.lock().expect("read");
        Ok(columns.get(cf).and_then(|c| c.get(key)).cloned())
    }

    fn kv_put(&self, cf: &str, key: &[u8], value: &[u8]) -> Result<(), String> {
        let mut columns = self.columns.lock().expect("write");
        columns
            .entry(cf.to_owned())
            .or_default()
            .insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    fn kv_delete(&self, cf: &str, key: &[u8]) -> Result<(), String> {
        if let Some(column) = self.columns.lock().expect("delete").get_mut(cf) {
            column.remove(key);
        }
        Ok(())
    }

    fn kv_exists(&self, cf: &str, key: &[u8]) -> Result<bool, String> {
        Ok(self.kv_get(cf, key)?.is_some())
    }

    fn kv_iter_cf(&self, cf: &str) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
        self.collecting_scans.fetch_add(1, Relaxed);
        let columns = self.columns.lock().expect("collect");
        Ok(columns
            .get(cf)
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    // BEGIN STREAMING API
    fn kv_visit_cf(
        &self,
        cf: &str,
        visit: &mut citrate_consensus::dag_store::KvVisitor<'_>,
    ) -> Result<(), String> {
        let columns = self.columns.lock().expect("visit");
        if let Some(column) = columns.get(cf) {
            for (key, value) in column {
                visit(key, value)?;
            }
        }
        Ok(())
    }
    // END STREAMING API
}

const REQUIRE_STREAMING: bool = true;
const BLOCKS: usize = 5_120;
const PAYLOAD: usize = 4_096;

fn hash(height: usize) -> Hash {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&(height as u64).to_be_bytes());
    bytes[31] = 1;
    Hash::new(bytes)
}

fn block(height: usize, payload: usize) -> Block {
    let parent = height.checked_sub(1).map(hash).unwrap_or_default();
    BlockBuilder::new()
        .hash(hash(height))
        .parent(parent)
        .height(height as u64)
        .timestamp(1_000_000 + height as u64)
        .transactions(vec![Transaction {
            nonce: height as u64,
            data: vec![(height % 251) as u8; payload],
            ..Default::default()
        }])
        .build_unhashed()
}

struct Sample {
    peak: usize,
    retained: usize,
}

async fn reopen(payload: usize) -> Sample {
    let kv = Arc::new(Backend::default());
    // Use the real admission writes to prepare all indexes, with no counted
    // backend clones until the measured constructor requests a collecting scan.
    {
        let writer = DagStore::persistent_with_strict_vrf(kv.clone(), false)
            .expect("writer")
            .with_resident_body_cap(0);
        for height in 0..BLOCKS {
            writer
                .store_block(block(height, payload))
                .await
                .expect("store");
        }
        writer.finalize_block(&hash(1)).await.expect("finalize");
        writer
            .update_pruning_point(hash(1))
            .await
            .expect("pruning point");
    }
    let raw: usize = kv.columns.lock().expect("history")[cf::DAG_BLOCKS]
        .values()
        .map(Vec::len)
        .sum();
    kv.collecting_scans.store(0, Relaxed);
    let base = LIVE.load(Relaxed);
    PEAK.store(base, Relaxed);
    let dag = DagStore::persistent(kv.clone()).expect("restore");
    let retained = LIVE.load(Relaxed) - base;
    let peak = PEAK.load(Relaxed) - base;
    let collected = kv.collecting_scans.load(Relaxed);
    eprintln!(
        "dag_restore blocks={BLOCKS} tx_data_bytes={payload} serialized_blocks_bytes={raw} \
         collecting_scans={collected} peak_bytes={peak} retained_bytes={retained} \
         peak_per_block={} retained_per_block={}",
        peak / BLOCKS,
        retained / BLOCKS
    );
    assert_eq!(collected == 0, REQUIRE_STREAMING);
    assert!(peak >= retained && retained > 0);
    assert_eq!(dag.resident_body_count(), 0);
    let stats = dag.get_stats().await;
    assert_eq!(stats.total_blocks, BLOCKS);
    assert_eq!(stats.max_height, (BLOCKS - 1) as u64);
    assert_eq!(stats.finalized_blocks, 1);
    assert!(dag.is_finalized(&hash(1)).await);
    assert_eq!(dag.get_pruning_point().await, hash(1));
    let tips = dag.get_tips().await;
    assert_eq!(tips.len(), 1);
    assert_eq!(tips[0].hash, hash(BLOCKS - 1));
    for h in 0..BLOCKS {
        let children = dag.get_children(&hash(h)).await;
        if h + 1 == BLOCKS {
            assert!(children.is_empty());
        } else {
            assert_eq!(children, [hash(h + 1)]);
        }
    }
    for h in [0, 1, BLOCKS / 2, BLOCKS - 1] {
        let got = dag.get_block(&hash(h)).await.expect("reload full body");
        assert_eq!(
            bincode::serialize(&got).expect("reloaded"),
            bincode::serialize(&block(h, payload)).expect("original")
        );
    }
    Sample { peak, retained }
}

#[test]
fn dag_restore_heap_does_not_scale_with_body_bytes() {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(async {
            let thin = reopen(0).await;
            let heavy = reopen(PAYLOAD).await;
            // Allow slack for runtime bookkeeping. The heavy fixture adds 20 MiB
            // to the block column. A single extra body should fit comfortably here.
            let slack = 256 * BLOCKS;
            assert!(heavy.retained.abs_diff(thin.retained) < slack);
            if REQUIRE_STREAMING {
                assert!(heavy.peak.abs_diff(thin.peak) < slack);
            } else {
                assert!(heavy.peak >= thin.peak + PAYLOAD * BLOCKS - slack);
            }
        });
}
