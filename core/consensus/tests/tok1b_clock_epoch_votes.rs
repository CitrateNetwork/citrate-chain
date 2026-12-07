//! TOK1B clock-time vote epochs (chain#548 option B, design chain#612; owner decision
//! 2026-12-07 round 2). On a TOK1B genesis a checkpoint vote binds
//! `floor(T / 3600)`, T = the header timestamp of the block whose snapshot governs the
//! vote's height, which is the unix hour ValidatorRegistryV2 `_requireFresh` expects.
//!
//! Every expectation is written from that rule, not read back from the implementation:
//! labels are computed here from the timestamps the test chose. The two-node tests run two
//! complete finality stacks (own DAG store, checkpoint manager, durable KV, epoch selector,
//! gadget) in one process; votes travel between them only as `CheckpointVote` values.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use citrate_consensus::checkpoint::{
    canonical_vote_message, committee_epoch_seed, CheckpointConfig, CheckpointError,
    CheckpointManager, CheckpointVote, CommitteeSelector,
};
use citrate_consensus::checkpoint_gadget::{
    FinalityGadget, InboundOutcome, SkipReason, GENESIS_COMMITTEE_EPOCH,
};
use citrate_consensus::clock_epoch::{
    evidence_accepted_until, vote_epoch_label, VOTE_EPOCH_SECONDS,
};
use citrate_consensus::crypto::Ed25519SigningKey;
use citrate_consensus::dag_store::{DagStore, KvStore};
use citrate_consensus::hardening::MAX_BLOCK_TIMESTAMP_ADVANCE_SECS;
use citrate_consensus::slots::{MAX_FUTURE_SLOT_DRIFT_SECS, SLOT_DURATION_SECS};
use citrate_consensus::types::{BlockBuilder, Hash, PublicKey};
use citrate_consensus::vrf::VrfProposerSelector;

const CHAIN: u64 = 40204;
/// 14 days, the generated COMMITTEE_EVIDENCE_WINDOW_SECONDS (written out: the spec value).
const EVIDENCE_WINDOW_SECONDS: u64 = 1_209_600;
/// A TOK1B-like genesis timestamp (2026-12-01T00:00:00Z) and the snapshot block S(1)'s
/// timestamp, 59 min 59 s into an hour so a one-second error would change the label.
const GENESIS_TS: u64 = 1_796_083_200;
const SNAPSHOT_TS: u64 = GENESIS_TS + 7 * 3_600 + 3_599;

type KvKey = (String, Vec<u8>);

#[derive(Default)]
struct MemKv {
    inner: Mutex<HashMap<KvKey, Vec<u8>>>,
}

impl KvStore for MemKv {
    fn kv_get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let m = self.inner.lock().map_err(|e| e.to_string())?;
        Ok(m.get(&(cf.to_string(), key.to_vec())).cloned())
    }
    fn kv_put(&self, cf: &str, key: &[u8], value: &[u8]) -> Result<(), String> {
        let mut m = self.inner.lock().map_err(|e| e.to_string())?;
        m.insert((cf.to_string(), key.to_vec()), value.to_vec());
        Ok(())
    }
    fn kv_delete(&self, cf: &str, key: &[u8]) -> Result<(), String> {
        let mut m = self.inner.lock().map_err(|e| e.to_string())?;
        m.remove(&(cf.to_string(), key.to_vec()));
        Ok(())
    }
    fn kv_exists(&self, cf: &str, key: &[u8]) -> Result<bool, String> {
        Ok(self.kv_get(cf, key)?.is_some())
    }
    fn kv_iter_cf(&self, cf: &str) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
        let m = self.inner.lock().map_err(|e| e.to_string())?;
        Ok(m.iter()
            .filter(|((c, _), _)| c == cf)
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect())
    }
}

fn key(id: u8) -> Ed25519SigningKey {
    let mut seed = [0u8; 32];
    seed[0] = id;
    seed[31] = 0xCE;
    Ed25519SigningKey::from_bytes(&seed)
}

fn pk(k: &Ed25519SigningKey) -> PublicKey {
    PublicKey::new(k.verifying_key().to_bytes())
}

fn hash_at(height: u64) -> Hash {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&height.to_le_bytes());
    b[31] = 0xC1;
    Hash::new(b)
}

/// The sibling of the block at `height` on the fork branch.
fn fork_hash_at(height: u64) -> Hash {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&height.to_le_bytes());
    b[31] = 0xF0;
    Hash::new(b)
}

fn config() -> CheckpointConfig {
    CheckpointConfig {
        interval: 2,
        committee_size: 100,
        quorum_threshold: 67,
        chain_id: CHAIN,
        genesis_hash: Hash::new([0x7B; 32]),
        vote_depth: 3,
    }
}

/// Block `h`'s timestamp on the main branch: one block per slot from genesis.
fn ts_at(h: u64) -> u64 {
    GENESIS_TS + h * SLOT_DURATION_SECS
}

/// Linear chain 0..len (genesis stamped GENESIS_TS, the slot origin bound), plus, from
/// `fork_from` on, a sibling branch whose blocks are stamped one hour later.
async fn dag(len: u64, fork_from: Option<u64>) -> Arc<DagStore> {
    let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
    let mut parent = Hash::default();
    for h in 0..len {
        let b = BlockBuilder::new()
            .hash(hash_at(h))
            .height(h)
            .parent(parent)
            .timestamp(ts_at(h))
            .build_unhashed();
        if h == 0 {
            dag.set_slot_origin(&b.header).expect("bind slot origin");
        }
        parent = b.hash();
        dag.store_block(b).await.expect("store block");
    }
    if let Some(f) = fork_from {
        let mut parent = hash_at(f.saturating_sub(1));
        for h in f..len {
            let b = BlockBuilder::new()
                .hash(fork_hash_at(h))
                .height(h)
                .parent(parent)
                .timestamp(ts_at(h) + 3_600)
                .build_unhashed();
            parent = b.hash();
            dag.store_block(b).await.expect("store fork block");
        }
    }
    dag
}

fn validator_set(keys: &[Ed25519SigningKey]) -> Vec<(PublicKey, u128)> {
    keys.iter().map(|k| (pk(k), 32_000u128)).collect()
}

/// Schedule EPOCH 1000 / LAG 999: S(1) = 1 governs heights 2..=1000, S(2) = 1001 governs
/// 1002..=2000. `snapshot_ts` = Some: the TOK1B path that records block S(1)'s timestamp.
async fn selector(set: &[(PublicKey, u128)], snapshot_ts: Option<u64>) -> Arc<VrfProposerSelector> {
    let sel = VrfProposerSelector::new().with_snapshot_schedule(1000, 999);
    match snapshot_ts {
        Some(ts) => sel.sync_active_set_at_time(1, ts, set.to_vec(), 1).await,
        None => sel.sync_active_set_at(1, set.to_vec(), 1).await,
    }
    Arc::new(sel)
}

struct Node {
    gadget: FinalityGadget,
    key: Ed25519SigningKey,
}

async fn node(
    k: Ed25519SigningKey,
    set: &[(PublicKey, u128)],
    snapshot_ts: Option<u64>,
    clock_epoch: bool,
    fork_from: Option<u64>,
) -> Node {
    let kv: Arc<dyn KvStore> = Arc::new(MemKv::default());
    let mgr = Arc::new(CheckpointManager::with_persistence(
        config(),
        dag(64, fork_from).await,
        kv,
    ));
    Node {
        gadget: FinalityGadget::with_switch(mgr, Some(selector(set, snapshot_ts).await), true)
            .with_clock_epoch(clock_epoch),
        key: k,
    }
}

async fn bury(
    nodes: &[Node],
    idx: usize,
    height: u64,
    queue: &mut VecDeque<(usize, CheckpointVote)>,
) {
    let n = nodes.get(idx).expect("node");
    let out = n
        .gadget
        .on_buried_checkpoint(height, hash_at(height), Some(&n.key))
        .await;
    assert!(out.signed_own_vote, "node {idx} signs at {height}: {out:?}");
    for v in out.outbound {
        queue.push_back((idx, v));
    }
}

async fn gossip(
    nodes: &[Node],
    queue: &mut VecDeque<(usize, CheckpointVote)>,
) -> Vec<InboundOutcome> {
    let mut outcomes = Vec::new();
    while let Some((from, vote)) = queue.pop_front() {
        for (i, n) in nodes.iter().enumerate() {
            if i == from {
                continue;
            }
            let o = n.gadget.on_inbound_vote(vote.clone()).await;
            if let Some(r) = o.relay() {
                queue.push_back((i, r.clone()));
            }
            outcomes.push(o);
        }
        assert!(outcomes.len() < 10_000, "gossip terminates");
    }
    outcomes
}

/// The label rule itself, at the edges of an hour.
#[test]
fn label_is_the_unix_hour_of_the_governing_block() {
    assert_eq!(VOTE_EPOCH_SECONDS, 3_600);
    assert_eq!(vote_epoch_label(0), 0);
    assert_eq!(vote_epoch_label(3_599), 0);
    assert_eq!(vote_epoch_label(3_600), 1);
    assert_eq!(vote_epoch_label(SNAPSHOT_TS), (GENESIS_TS / 3_600) + 7);
    assert_eq!(vote_epoch_label(SNAPSHOT_TS + 1), (GENESIS_TS / 3_600) + 8);
    // The contract's acceptance bound for that label: the end of its hour + 14 days.
    assert_eq!(
        evidence_accepted_until(vote_epoch_label(SNAPSHOT_TS), EVIDENCE_WINDOW_SECONDS),
        SNAPSHOT_TS + 1 + EVIDENCE_WINDOW_SECONDS
    );
}

/// Producer bound: S(E)'s proposer chooses T within G9 (strictly after its parents),
/// PBA-L1b-003 (at most one hour past its selected parent) and the ingress drift (at
/// most 15 s past an honest receiver's clock). Over every admissible T the label stays
/// within [hour(parent + 1), hour(now + 15)], so evidence acceptance can be stretched by
/// at most the drift and the rest of that hour beyond the real time of production.
#[test]
fn a_producer_moves_the_label_only_inside_the_validated_timestamp_range() {
    let parent_ts = GENESIS_TS + 10 * 3_600 + 1_800;
    for now in [
        parent_ts + 1,
        parent_ts + 900,
        parent_ts + 3_599,
        parent_ts + 7_200,
    ] {
        let lo = parent_ts + SLOT_DURATION_SECS;
        let hi =
            (parent_ts + MAX_BLOCK_TIMESTAMP_ADVANCE_SECS).min(now + MAX_FUTURE_SLOT_DRIFT_SECS);
        assert!(lo <= hi, "some timestamp is always admissible");
        for t in [lo, (lo + hi) / 2, hi] {
            let l = vote_epoch_label(t);
            assert!(
                l >= vote_epoch_label(parent_ts + 1),
                "no backdating below the parents"
            );
            assert!(
                l <= vote_epoch_label(now + MAX_FUTURE_SLOT_DRIFT_SECS),
                "no label beyond the drift"
            );
            assert!(
                evidence_accepted_until(l, EVIDENCE_WINDOW_SECONDS)
                    <= now
                        + MAX_FUTURE_SLOT_DRIFT_SECS
                        + VOTE_EPOCH_SECONDS
                        + EVIDENCE_WINDOW_SECONDS,
                "the window is stretched by at most drift + one epoch"
            );
        }
    }
}

/// TOK1B: the committee's epoch (bound into every vote) is the hour of block S(E);
/// the committee itself (members, stakes, order) is exactly the r1007 one, drawn with the
/// snapshot-height seed. Off TOK1B the epoch stays S(E).
#[tokio::test]
async fn tok1b_label_changes_the_epoch_field_only_never_the_committee() {
    let keys: Vec<Ed25519SigningKey> = (0..12).map(key).collect();
    let set = validator_set(&keys);
    let mut cfg = config();
    cfg.committee_size = 5;
    let sel = selector(&set, Some(SNAPSHOT_TS)).await;
    let mk = |clock: bool| {
        let sel = sel.clone();
        let cfg = cfg.clone();
        async move {
            FinalityGadget::with_switch(
                Arc::new(CheckpointManager::new(cfg, dag(16, None).await)),
                Some(sel),
                true,
            )
            .with_clock_epoch(clock)
        }
    };
    let tok1b = mk(true).await;
    let r1007 = mk(false).await;
    assert!(tok1b.clock_epoch());
    assert!(!r1007.clock_epoch());
    for h in [2u64, 10, 12, 1000] {
        let a = tok1b.committee_for(h).await.expect("tok1b committee");
        let b = r1007.committee_for(h).await.expect("r1007 committee");
        assert_eq!(
            a.epoch,
            vote_epoch_label(SNAPSHOT_TS),
            "height {h}: the snapshot's hour"
        );
        assert_eq!(b.epoch, 1, "height {h}: r1007 keeps S(E)");
        assert_eq!(a.members, b.members, "height {h}: same draw");
        let mut sorted = set.clone();
        sorted.sort_by(|x, y| x.0.as_bytes().cmp(y.0.as_bytes()));
        assert_eq!(
            a.members,
            CommitteeSelector::select_weighted(
                &sorted,
                h,
                &committee_epoch_seed(&cfg.genesis_hash, 1),
                5
            ),
            "height {h}: seeded by the snapshot height, not the label"
        );
    }
}

/// The headline: independent nodes derive the identical clock label for the same vote,
/// accept each other's votes and finalize the same certificate, whose binding and signed
/// bytes carry the hour of block S(1). The vote message's epoch field (offset 61, 8 bytes
/// LE) is what ValidatorRegistryV2 parses. Four nodes, the smallest committee that may
/// finalize (MIN_FINALITY_COMMITTEE); every pair of them is a two-node agreement check.
#[tokio::test]
async fn independent_nodes_agree_on_the_clock_label_and_finalize() {
    let keys: Vec<Ed25519SigningKey> = (0..4).map(key).collect();
    let set = validator_set(&keys);
    let mut nodes = Vec::new();
    for k in keys {
        nodes.push(node(k, &set, Some(SNAPSHOT_TS), true, None).await);
    }
    let want = vote_epoch_label(SNAPSHOT_TS);
    for h in [10u64, 20] {
        let mut queue = VecDeque::new();
        for i in 0..nodes.len() {
            bury(&nodes, i, h, &mut queue).await;
        }
        for (_, v) in queue.iter() {
            assert_eq!(v.binding.epoch, want);
            let msg =
                canonical_vote_message(CHAIN, &config().genesis_hash, h, &v.block_hash, &v.binding);
            assert_eq!(
                msg.get(61..69),
                Some(&want.to_le_bytes()[..]),
                "epoch field bytes"
            );
        }
        let outcomes = gossip(&nodes, &mut queue).await;
        // Relays echo votes back (duplicates) and late copies reach finalized nodes
        // (already exists); no vote is refused for its binding or signature.
        assert!(
            outcomes.iter().all(|o| !matches!(
                o,
                InboundOutcome::Rejected(
                    CheckpointError::InvalidSignature(_) | CheckpointError::NotInCommittee(_)
                )
            )),
            "no vote refused for its binding: {outcomes:?}"
        );
        assert!(
            outcomes
                .iter()
                .any(|o| matches!(o, InboundOutcome::Finalized { .. })),
            "a peer vote finalized the checkpoint"
        );
        let mut certs = Vec::new();
        for (i, n) in nodes.iter().enumerate() {
            assert_eq!(
                n.gadget.manager().latest_finalized_height().await,
                h,
                "node {i}"
            );
            let cp = n
                .gadget
                .manager()
                .get_checkpoint(h)
                .await
                .expect("certificate");
            assert_eq!(cp.binding.epoch, want, "node {i}");
            assert!(cp.votes.len() >= 3, "node {i}: a stake quorum of the 4");
            cp.verify_certificate(CHAIN, &config().genesis_hash)
                .expect("certificate verifies");
            certs.push((cp.block_hash, cp.binding));
        }
        assert!(
            certs.windows(2).all(|w| w.first() == w.get(1)),
            "one certificate"
        );
    }
}

/// Determinism across epochs: two separately built nodes that applied the same snapshot
/// blocks derive the same label at every checkpoint height, across a snapshot boundary
/// and across a clock-hour boundary between snapshots, and the label is always the hour
/// of the snapshot that governs the height.
#[tokio::test]
async fn independent_nodes_derive_identical_labels_at_every_height() {
    let keys: Vec<Ed25519SigningKey> = (0..4).map(key).collect();
    let set = validator_set(&keys);
    // S(1) = 1 at SNAPSHOT_TS; S(2) = 1001 at SNAPSHOT_TS + 1 (the next hour).
    let s2_ts = SNAPSHOT_TS + 1;
    let build = || async {
        let sel = VrfProposerSelector::new().with_snapshot_schedule(1000, 999);
        sel.sync_active_set_at_time(1, SNAPSHOT_TS, set.clone(), 1)
            .await;
        sel.sync_active_set_at_time(1001, s2_ts, set.clone(), 1)
            .await;
        FinalityGadget::with_switch(
            Arc::new(CheckpointManager::new(config(), dag(16, None).await)),
            Some(Arc::new(sel)),
            true,
        )
        .with_clock_epoch(true)
    };
    let a = build().await;
    let b = build().await;
    for h in (2u64..=2000).step_by(2) {
        let ca = a.committee_for(h).await.expect("a");
        let cb = b.committee_for(h).await.expect("b");
        assert_eq!(ca, cb, "height {h}");
        let governing_ts = if h <= 1000 { SNAPSHOT_TS } else { s2_ts };
        assert_eq!(ca.epoch, vote_epoch_label(governing_ts), "height {h}");
    }
    assert_ne!(vote_epoch_label(SNAPSHOT_TS), vote_epoch_label(s2_ts));
}

/// Sibling blocks at one height (one branch stamped an hour later) share the governing
/// snapshot, hence one committee and one label: the certified block's own timestamp is
/// never an input.
#[tokio::test]
async fn sibling_blocks_share_one_label() {
    let keys: Vec<Ed25519SigningKey> = (0..4).map(key).collect();
    let set = validator_set(&keys);
    let n = node(key(0), &set, Some(SNAPSHOT_TS), true, Some(8)).await;
    let mgr = n.gadget.manager();
    let c = n.gadget.committee_for(10).await.expect("committee");
    let main = mgr
        .binding_for(&hash_at(10), c.epoch)
        .await
        .expect("main binding");
    let side = mgr
        .binding_for(&fork_hash_at(10), c.epoch)
        .await
        .expect("fork binding");
    assert_eq!(main.epoch, vote_epoch_label(SNAPSHOT_TS));
    assert_eq!(main.epoch, side.epoch);
}

/// Fail closed: a node that recorded a different time for S(1) (another block at that
/// height, in another hour) derives another label, so it refuses the vote (its message
/// differs) instead of counting it; and a TOK1B node with no recorded time derives no
/// committee at all and signs nothing.
#[tokio::test]
async fn a_different_or_missing_snapshot_time_fails_closed() {
    let keys: Vec<Ed25519SigningKey> = (0..2).map(key).collect();
    let set = validator_set(&keys);
    let nodes = vec![
        node(key(0), &set, Some(SNAPSHOT_TS), true, None).await,
        node(key(1), &set, Some(SNAPSHOT_TS + 1), true, None).await,
    ];
    let h = 10u64;
    let mut queue = VecDeque::new();
    bury(&nodes, 0, h, &mut queue).await;
    bury(&nodes, 1, h, &mut queue).await;
    let outcomes = gossip(&nodes, &mut queue).await;
    assert!(
        outcomes.iter().all(|o| matches!(
            o,
            InboundOutcome::Rejected(CheckpointError::InvalidSignature(_))
        )),
        "each refuses the other's label as a binding mismatch: {outcomes:?}"
    );
    assert_eq!(outcomes.len(), 2, "both votes were delivered");
    for n in &nodes {
        assert_eq!(n.gadget.manager().latest_finalized_height().await, 0);
    }

    let blind = node(key(0), &set, None, true, None).await;
    assert_eq!(blind.gadget.committee_for(h).await, None);
    let out = blind
        .gadget
        .on_buried_checkpoint(h, hash_at(h), Some(&blind.key))
        .await;
    assert!(!out.signed_own_vote);
    assert_eq!(out.skipped, Some(SkipReason::NoCommittee));
    // The same untimed history still serves r1007 (label = S(E)).
    let r1007 = node(key(0), &set, None, false, None).await;
    assert_eq!(
        r1007.gadget.committee_for(h).await.map(|c| c.epoch),
        Some(1)
    );
}

/// The genesis validator set governs heights at or below S(1): on TOK1B its label is the
/// hour of the genesis block (the slot origin); without a known slot origin there is no
/// label and no committee. Off TOK1B it stays GENESIS_COMMITTEE_EPOCH.
#[tokio::test]
async fn genesis_committee_label_is_the_genesis_hour() {
    let keys: Vec<Ed25519SigningKey> = (0..4).map(key).collect();
    let set = validator_set(&keys);
    let mk = |clock: bool, origin: bool| {
        let set = set.clone();
        async move {
            let d = if origin {
                dag(8, None).await
            } else {
                Arc::new(DagStore::with_permissive_vrf_for_testing())
            };
            FinalityGadget::with_switch(Arc::new(CheckpointManager::new(config(), d)), None, true)
                .with_genesis_committee(set)
                .with_clock_epoch(clock)
        }
    };
    let c = mk(true, true)
        .await
        .committee_for(4)
        .await
        .expect("genesis committee");
    assert_eq!(c.epoch, vote_epoch_label(GENESIS_TS));
    assert_eq!(c.len(), 4);
    assert_eq!(mk(true, false).await.committee_for(4).await, None);
    assert_eq!(
        mk(false, true)
            .await
            .committee_for(4)
            .await
            .map(|c| c.epoch),
        Some(GENESIS_COMMITTEE_EPOCH)
    );
}

/// Dead-branch stand-in (a node behind the governing epoch): on TOK1B the hour of a
/// snapshot this node has not applied is unknown, so nothing is stood in for it.
#[tokio::test]
async fn no_stand_in_committee_for_an_unheld_epoch_on_tok1b() {
    let keys: Vec<Ed25519SigningKey> = (0..4).map(key).collect();
    let set = validator_set(&keys);
    let n = node(key(0), &set, Some(SNAPSHOT_TS), true, None).await;
    // Height 1010 is governed by S(2) = 1001, which this node does not hold.
    assert_eq!(n.gadget.committee_for(1010).await, None);
    assert_eq!(n.gadget.committee_beyond_held_epochs(1010).await, None);
    let r1007 = node(key(0), &set, Some(SNAPSHOT_TS), false, None).await;
    assert_eq!(
        r1007
            .gadget
            .committee_beyond_held_epochs(1010)
            .await
            .map(|c| c.epoch),
        Some(1001)
    );
}
