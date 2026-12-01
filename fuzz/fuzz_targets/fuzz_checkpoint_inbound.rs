#![no_main]
//! TOK1B C2-6: stateful fuzz of the checkpoint finality inbound path.
//!
//! `fuzz_checkpoint_vote` only decodes a `CheckpointVote`. This target drives
//! the real gadget (`FinalityGadget::on_inbound_vote`, `on_buried_checkpoint`,
//! `observe_tip`) with a fuzz-chosen sequence of votes from a 4-member genesis
//! committee and 2 outsiders: well-formed votes, votes for a sibling block,
//! corrupted signatures, votes signed for another chain or genesis, a wrong
//! epoch or state root, a voter field that is not the signer, far-future and
//! non-boundary heights, and verbatim replays. A fresh gadget is built for
//! every input, so runs are deterministic.
//!
//! Invariants checked after every step (TOK1B 03_TLA_SPECS INV-C2, C4 at the
//! node boundary; spec `CommitteeFinality`):
//!   1. no panic;
//!   2. a vote whose signature does not verify for this chain and genesis,
//!      whose signer is outside the validator set, or whose height is not a
//!      checkpoint boundary, is always `Rejected`;
//!   3. a vote with a valid signature but a binding that differs from the
//!      proposed checkpoint (epoch, state root) is never accepted or relayed;
//!   4. every relayed or broadcast vote verifies, is from a set member, and
//!      carries the binding of the block it names; at most one per voter and
//!      height;
//!   5. a finalization happens only for the hash this node proposed at that
//!      height, only after at least a quorum (3 of 4) of distinct members
//!      produced a valid vote for it, and the stored certificate verifies;
//!   6. the latest finalized height never decreases, and the early-vote
//!      buffers stay within their caps.
//!
//! Input: a sequence of 3-byte ops (at most 64).
//!   b0 & 3 == 0: bury (b0 bit2: sign with member 0; bit3: sibling hash), height b1
//!   b0 & 3 == 1: observe_tip(height b1)
//!   otherwise:   inbound vote, signer b1 & 7 (6, 7 = replay an earlier vote),
//!                height (b1 >> 3) & 7, flags b2 (see `F_*`)
use citrate_consensus::checkpoint::{
    sign_checkpoint_vote, verify_vote_signature, CheckpointConfig, CheckpointManager,
    CheckpointVote, VoteBinding,
};
use citrate_consensus::checkpoint_gadget::{
    FinalityGadget, InboundOutcome, MAX_EARLY_VOTES_TOTAL, MAX_UNKNOWN_EARLY_VOTES,
    MAX_UNVERIFIED_EARLY_VOTES,
};
use citrate_consensus::crypto::Ed25519SigningKey;
use citrate_consensus::dag_store::{DagStore, KvStore};
use citrate_consensus::types::{BlockBuilder, Hash, PublicKey};
use libfuzzer_sys::fuzz_target;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

const CHAIN: u64 = 40204;
const MEMBERS: usize = 4;
const QUORUM_MEMBERS: usize = 3;
const DAG_LEN: u64 = 12;
const HEIGHTS: [u64; 8] = [2, 4, 6, 8, 10, 3, 400, u64::MAX];
const CHECKPOINTS: [u64; 5] = [2, 4, 6, 8, 10];

const F_SIBLING: u8 = 1 << 0;
const F_CORRUPT_SIG: u8 = 1 << 1;
const F_WRONG_EPOCH: u8 = 1 << 2;
const F_WRONG_CHAIN: u8 = 1 << 3;
const F_WRONG_GENESIS: u8 = 1 << 4;
const F_WRONG_STATE: u8 = 1 << 5;
const F_VOTER_SWAP: u8 = 1 << 6;

type KvKey = (String, Vec<u8>);

#[derive(Default)]
struct MemKv(Mutex<HashMap<KvKey, Vec<u8>>>);

impl KvStore for MemKv {
    fn kv_get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let m = self.0.lock().map_err(|e| e.to_string())?;
        Ok(m.get(&(cf.to_string(), key.to_vec())).cloned())
    }
    fn kv_put(&self, cf: &str, key: &[u8], value: &[u8]) -> Result<(), String> {
        let mut m = self.0.lock().map_err(|e| e.to_string())?;
        m.insert((cf.to_string(), key.to_vec()), value.to_vec());
        Ok(())
    }
    fn kv_delete(&self, cf: &str, key: &[u8]) -> Result<(), String> {
        let mut m = self.0.lock().map_err(|e| e.to_string())?;
        m.remove(&(cf.to_string(), key.to_vec()));
        Ok(())
    }
    fn kv_exists(&self, cf: &str, key: &[u8]) -> Result<bool, String> {
        let m = self.0.lock().map_err(|e| e.to_string())?;
        Ok(m.contains_key(&(cf.to_string(), key.to_vec())))
    }
    fn kv_iter_cf(&self, cf: &str) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
        let m = self.0.lock().map_err(|e| e.to_string())?;
        Ok(m.iter()
            .filter(|((c, _), _)| c == cf)
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect())
    }
}

fn key(id: u8) -> Ed25519SigningKey {
    let mut seed = [0u8; 32];
    seed[0] = id;
    seed[31] = 0xC2;
    Ed25519SigningKey::from_bytes(&seed)
}

fn pk(k: &Ed25519SigningKey) -> PublicKey {
    PublicKey::new(k.verifying_key().to_bytes())
}

fn block_hash(height: u64, sibling: bool) -> Hash {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&height.to_le_bytes());
    b[31] = if sibling { 0xBB } else { 0xAA };
    Hash::new(b)
}

struct Fixture {
    rt: tokio::runtime::Runtime,
    keys: Vec<Ed25519SigningKey>,
    /// Binding the gadget derives for each (height, hash): captured once from a
    /// template gadget's own vote, never re-implemented here.
    bindings: HashMap<(u64, Hash), VoteBinding>,
}

async fn gadget(keys: &[Ed25519SigningKey]) -> FinalityGadget {
    let dag = Arc::new(DagStore::with_permissive_vrf_for_testing());
    let mut parent = Hash::default();
    for h in 0..DAG_LEN {
        let b = BlockBuilder::new().hash(block_hash(h, false)).height(h).parent(parent).build_unhashed();
        parent = b.hash();
        if h > 0 && h % 2 == 0 {
            let s = BlockBuilder::new()
                .hash(block_hash(h, true))
                .height(h)
                .parent(block_hash(h - 1, false))
                .build_unhashed();
            dag.store_block(s).await.unwrap_or_else(|e| panic!("store sibling: {e}"));
        }
        dag.store_block(b).await.unwrap_or_else(|e| panic!("store block: {e}"));
    }
    let config = CheckpointConfig {
        interval: 2,
        committee_size: 100,
        quorum_threshold: 67,
        chain_id: CHAIN,
        genesis_hash: Hash::default(),
        vote_depth: 3,
    };
    let kv: Arc<dyn KvStore> = Arc::new(MemKv::default());
    let mgr = Arc::new(CheckpointManager::with_persistence(config, dag, kv));
    let set = keys.iter().take(MEMBERS).map(|k| (pk(k), 32_000u128)).collect();
    FinalityGadget::with_switch(mgr, None, true).with_genesis_committee(set)
}

fn fixture() -> &'static Fixture {
    static FX: OnceLock<Fixture> = OnceLock::new();
    FX.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("runtime: {e}"));
        let keys: Vec<Ed25519SigningKey> = (0..6u8).map(key).collect();
        let mut bindings = HashMap::new();
        for sibling in [false, true] {
            let g = rt.block_on(gadget(&keys));
            for h in CHECKPOINTS {
                let hash = block_hash(h, sibling);
                let out = rt.block_on(g.on_buried_checkpoint(h, hash, keys.first()));
                let own = out.outbound.first().unwrap_or_else(|| panic!("template vote at {h}"));
                bindings.insert((h, hash), own.binding);
            }
        }
        Fixture { rt, keys, bindings }
    })
}

#[derive(Default)]
struct Model {
    proposed: BTreeMap<u64, Hash>,
    valid_voters: HashMap<(u64, Hash), HashSet<PublicKey>>,
    relayed: HashSet<(u64, PublicKey)>,
    finalized: BTreeMap<u64, Hash>,
    last_finalized_height: u64,
    /// Every generated vote with its classification (must_reject, bad_binding).
    sent: Vec<(CheckpointVote, bool, bool)>,
}

fn check_relay(fx: &Fixture, m: &mut Model, v: &CheckpointVote) {
    assert!(verify_vote_signature(v, CHAIN, &Hash::default()).is_ok(), "relayed vote must verify");
    assert!(fx.keys.iter().take(MEMBERS).any(|k| pk(k) == v.voter), "relayed vote from outsider");
    let want = fx.bindings.get(&(v.height, v.block_hash));
    assert_eq!(want, Some(&v.binding), "relayed vote binding differs from its block");
    assert!(m.relayed.insert((v.height, v.voter)), "voter relayed twice at one height");
}

async fn check_finalized(fx: &Fixture, g: &FinalityGadget, m: &mut Model, h: u64) {
    let cp = g.manager().get_checkpoint(h).await.unwrap_or_else(|| panic!("finalized {h} missing"));
    let proposed = m.proposed.get(&h).copied().unwrap_or_else(|| panic!("finalized {h} never proposed"));
    assert_eq!(cp.block_hash, proposed, "finalized a hash this node did not propose");
    let voters = m.valid_voters.get(&(h, proposed)).map_or(0, HashSet::len);
    assert!(voters >= QUORUM_MEMBERS, "finalized {h} with {voters} valid voters");
    assert!(cp.verify_certificate(CHAIN, &Hash::default()).is_ok(), "certificate must verify");
    let members: Vec<PublicKey> = fx.keys.iter().take(MEMBERS).map(pk).collect();
    assert!(cp.committee.iter().all(|c| members.contains(c)), "committee outside the set");
    if let Some(prev) = m.finalized.insert(h, cp.block_hash) {
        assert_eq!(prev, cp.block_hash, "two hashes finalized at one height");
    }
}

fn make_vote(fx: &Fixture, signer: usize, height: u64, flags: u8) -> (CheckpointVote, bool, bool) {
    let sibling = flags & F_SIBLING != 0;
    let hash = block_hash(height, sibling);
    let mut binding = fx.bindings.get(&(height, hash)).copied().unwrap_or(VoteBinding {
        epoch: 0,
        state_root: Hash::default(),
        accepted_root: Hash::default(),
    });
    if flags & F_WRONG_EPOCH != 0 {
        binding.epoch = binding.epoch.wrapping_add(1);
    }
    if flags & F_WRONG_STATE != 0 {
        let mut s = *binding.state_root.as_bytes();
        s[0] ^= 0x01;
        binding.state_root = Hash::new(s);
    }
    let chain = if flags & F_WRONG_CHAIN != 0 { CHAIN + 1 } else { CHAIN };
    let genesis = if flags & F_WRONG_GENESIS != 0 { Hash::new([0x01; 32]) } else { Hash::default() };
    let k = fx.keys.get(signer).unwrap_or_else(|| panic!("signer {signer}"));
    let mut vote = sign_checkpoint_vote(chain, &genesis, height, hash, &binding, k);
    if flags & F_CORRUPT_SIG != 0 {
        let mut s = *vote.signature.as_bytes();
        s[(height as usize) % 64] ^= 0x80;
        vote.signature = citrate_consensus::types::Signature::new(s);
    }
    if flags & F_VOTER_SWAP != 0 {
        let other = fx.keys.get((signer + 1) % fx.keys.len()).unwrap_or_else(|| panic!("swap"));
        vote.voter = pk(other);
    }
    let bad_sig = flags & (F_CORRUPT_SIG | F_WRONG_CHAIN | F_WRONG_GENESIS | F_VOTER_SWAP) != 0;
    // A boundary height with no block yet (400) is a legitimate early vote: it
    // may be buffered within the horizon, so only non-boundary heights must fail.
    let must_reject = bad_sig || signer >= MEMBERS || height % 2 != 0;
    let bad_binding = flags & (F_WRONG_EPOCH | F_WRONG_STATE) != 0;
    (vote, must_reject, bad_binding)
}

async fn run(fx: &Fixture, data: &[u8]) {
    let g = gadget(&fx.keys).await;
    let member0 = fx.keys.first().map(pk).unwrap_or_else(|| panic!("member 0"));
    let mut m = Model::default();
    for op in data.chunks_exact(3).take(64) {
        let (b0, b1, b2) = (op[0], op[1], op[2]);
        match b0 & 3 {
            0 => {
                let h = *HEIGHTS.get(usize::from(b1 & 7)).unwrap_or(&2);
                let hash = block_hash(h, b0 & 8 != 0);
                let signer = if b0 & 4 != 0 { fx.keys.first() } else { None };
                let out = g.on_buried_checkpoint(h, hash, signer).await;
                if out.proposed {
                    if let Some(prev) = m.proposed.insert(h, hash) {
                        assert_eq!(prev, hash, "a second hash was proposed at one height");
                    }
                }
                for v in &out.outbound {
                    check_relay(fx, &mut m, v);
                    if v.voter == member0 {
                        m.valid_voters.entry((v.height, v.block_hash)).or_default().insert(member0);
                    }
                }
                if out.finalized {
                    check_finalized(fx, &g, &mut m, h).await;
                }
            }
            1 => g.observe_tip(u64::from(b1)).await,
            _ => {
                let signer = usize::from(b1 & 7);
                let (vote, must_reject, bad_binding) = if signer >= 6 {
                    match m.sent.get(usize::from(b2) % m.sent.len().max(1)) {
                        Some(entry) => entry.clone(),
                        None => continue,
                    }
                } else {
                    let h = *HEIGHTS.get(usize::from((b1 >> 3) & 7)).unwrap_or(&2);
                    let (v, rej, bb) = make_vote(fx, signer, h, b2);
                    if !rej && !bb {
                        m.valid_voters.entry((v.height, v.block_hash)).or_default().insert(v.voter);
                    }
                    m.sent.push((v.clone(), rej, bb));
                    (v, rej, bb)
                };
                let outcome = g.on_inbound_vote(vote.clone()).await;
                if must_reject {
                    assert!(matches!(outcome, InboundOutcome::Rejected(_)), "must reject: {outcome:?}");
                }
                if bad_binding {
                    assert!(
                        matches!(outcome, InboundOutcome::Rejected(_) | InboundOutcome::Buffered),
                        "wrong binding accepted: {outcome:?}"
                    );
                }
                if let Some(r) = outcome.relay() {
                    check_relay(fx, &mut m, r);
                }
                if let InboundOutcome::Finalized { height, .. } = outcome {
                    check_finalized(fx, &g, &mut m, height).await;
                }
            }
        }
        let lf = g.manager().latest_finalized_height().await;
        assert!(lf >= m.last_finalized_height, "finalized height went backwards");
        m.last_finalized_height = lf;
        assert!(g.early_vote_count().await <= MAX_EARLY_VOTES_TOTAL);
        assert!(g.unverified_early_vote_count().await <= MAX_UNVERIFIED_EARLY_VOTES);
        assert!(g.unknown_early_vote_count().await <= MAX_UNKNOWN_EARLY_VOTES);
    }
    for h in CHECKPOINTS {
        if g.manager().is_finalized(h).await {
            check_finalized(fx, &g, &mut m, h).await;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let fx = fixture();
    fx.rt.block_on(run(fx, data));
});
