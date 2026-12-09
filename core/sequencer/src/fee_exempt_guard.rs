//! TOK1B fee-exempt spam guard (owner decision round 6 item 8; ADR_CONSENSUS_PQ section 5.3).
//!
//! On a TOK1B genesis every transaction is zero-fee (`tok1b_eoa` E-4), so a transaction that
//! reverts costs its sender nothing and a fresh EOA costs nothing to make. Admission of this
//! class therefore needs two guards the fee market used to provide:
//!
//! * **Simulation.** The mempool runs the outer call against the latest state through a
//!   [`FeeExemptSimulator`] (the node wires the executor's isolated `simulate_transaction`)
//!   and drops a call that would revert. Without a simulator the pool admits no zero-fee
//!   transaction (fail closed).
//! * **Rate limits with backoff** ([`FeeExemptGuard`]). Token buckets per ingress source (a
//!   P2P peer id, or an RPC client address), per address range (IPv4 /24, IPv6 /48: peer ids
//!   and RPC addresses inside one range share it, since ids are free) and per sender. A
//!   submission whose client cannot be identified is refused (fail closed). A
//!   simulated revert backs off both the source and the sender exponentially, from
//!   `backoff_base` up to `backoff_max`; strikes decay after `4 x backoff_max` of quiet. A
//!   source refusal spends no sender token. A revert strikes only an RPC client or a sender
//!   whose reverts in the current `revert_window` reach `revert_min_samples` and exceed
//!   `revert_ratio_permille` of its submissions, so a bundler that loses an occasional race
//!   (state moved after it simulated) is not muted; a relaying P2P peer is never backed off
//!   (it did not author the call, and another node's later state can make an honest relay
//!   revert here), only rate- and range-limited. Both tables are bounded (`max_entries`): idle
//!   entries go first, then the least recently seen, so a flood of fresh senders or peers
//!   cannot grow memory, and an evicted entry only comes back as a fresh (full) bucket.
//! * **Simulation cap.** At most `max_concurrent_simulations` run at once (the mempool holds a
//!   permit for the whole simulation); a submission past the cap is refused, because a time
//!   bound cannot interrupt an EVM call that is already running.
//!
//! Policy only: none of this is a block-validity rule, so it changes no consensus outcome.

use citrate_consensus::types::{PublicKey, Transaction};
use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Where a transaction entered this node.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TxSource {
    /// The node itself (re-admission after a purge); bounded per sender only.
    Local,
    /// A P2P peer: its id and its connection address (`None` if it is no longer known).
    Peer { id: String, ip: Option<IpAddr> },
    /// A JSON-RPC client: its address (`None` when it cannot be identified).
    Rpc(Option<IpAddr>),
}

impl TxSource {
    /// The source bucket key and the client address; `Ok(None)` for `Local`.
    fn key(&self) -> Result<Option<(String, IpAddr)>, GuardRefusal> {
        match self {
            TxSource::Local => Ok(None),
            TxSource::Peer { id, ip: Some(ip) } => Ok(Some((format!("peer:{id}"), *ip))),
            TxSource::Rpc(Some(ip)) => Ok(Some((format!("rpc:{}", canonical(*ip)), *ip))),
            TxSource::Peer { ip: None, .. } | TxSource::Rpc(None) => {
                Err(GuardRefusal::UnknownClient)
            }
        }
    }
}

/// An IPv4-mapped IPv6 address as IPv4; any other address unchanged.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// The range an address belongs to: its IPv4 /24 or its IPv6 /48.
fn range_of(ip: IpAddr) -> String {
    match canonical(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("v4:{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let [a, b, c, ..] = v6.segments();
            format!("v6:{a:x}:{b:x}:{c:x}::/48")
        }
    }
}

/// What the simulator says about the outer call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimVerdict {
    /// The call would succeed against the latest state.
    Succeeds,
    /// The call would revert or fail (the reason, for the log and the error).
    Reverts(String),
}

/// Runs a transaction's outer call against the latest state without committing anything.
pub type FeeExemptSimulator =
    Arc<dyn Fn(Transaction) -> Pin<Box<dyn Future<Output = SimVerdict> + Send>> + Send + Sync>;

/// The production [`FeeExemptSimulator`], shared by the node and the RPC binary (node-app) so
/// both pools judge the zero-fee class the same way: `executor`'s isolated
/// `simulate_transaction` (no shared state touched) at height `latest_height() + 1` and the
/// wall-clock time, bounded by `timeout` (a timeout counts as a revert; the mempool's
/// simulation cap bounds how many run at once).
pub fn executor_simulator(
    executor: Arc<citrate_execution::Executor>,
    latest_height: Arc<dyn Fn() -> u64 + Send + Sync>,
    timeout: Duration,
) -> FeeExemptSimulator {
    Arc::new(move |tx: Transaction| {
        let executor = executor.clone();
        let height = latest_height().saturating_add(1);
        Box::pin(async move {
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let blk = citrate_consensus::types::BlockBuilder::new()
                .height(height)
                .timestamp(timestamp)
                .build_unhashed();
            match tokio::time::timeout(timeout, executor.simulate_transaction(&blk, &tx)).await {
                Ok(Ok(r)) if r.status => SimVerdict::Succeeds,
                Ok(Ok(r)) => {
                    SimVerdict::Reverts(r.revert_reason.unwrap_or_else(|| "reverted".into()))
                }
                Ok(Err(e)) => SimVerdict::Reverts(e.to_string()),
                Err(_) => SimVerdict::Reverts("simulation timed out".into()),
            }
        })
    })
}

/// Rates and bounds of the guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardConfig {
    /// Zero-fee transactions one source may submit at once.
    pub source_burst: u32,
    /// One more source token per this interval.
    pub source_refill: Duration,
    /// Zero-fee transactions one sender may submit at once.
    pub sender_burst: u32,
    /// One more sender token per this interval.
    pub sender_refill: Duration,
    /// Backoff after the first simulated revert; doubles per strike.
    pub backoff_base: Duration,
    /// Longest backoff.
    pub backoff_max: Duration,
    /// Most entries per table (sources, ranges, senders).
    pub max_entries: usize,
    /// Zero-fee transactions one address range (IPv4 /24, IPv6 /48) may submit at once.
    pub range_burst: u32,
    /// One more range token per this interval.
    pub range_refill: Duration,
    /// Most simulations running at once across the node (enforced by the mempool).
    pub max_concurrent_simulations: usize,
    /// The window over which an RPC client's or a sender's submissions and reverts are counted.
    pub revert_window: Duration,
    /// Reverts in the window before a strike is possible.
    pub revert_min_samples: u32,
    /// A strike needs reverts above this share (per mille) of the window's submissions.
    pub revert_ratio_permille: u32,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            source_burst: 64,
            source_refill: Duration::from_millis(50),
            sender_burst: 4,
            sender_refill: Duration::from_secs(10),
            backoff_base: Duration::from_secs(2),
            backoff_max: Duration::from_secs(900),
            max_entries: 16_384,
            range_burst: 256,
            range_refill: Duration::from_millis(12),
            max_concurrent_simulations: 8,
            revert_window: Duration::from_secs(60),
            revert_min_samples: 4,
            revert_ratio_permille: 500,
        }
    }
}

/// Why the guard refused a submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GuardRefusal {
    #[error("zero-fee rate limit for this peer")]
    SourceRate,
    #[error("zero-fee rate limit for this sender")]
    SenderRate,
    #[error("this peer is backing off after a reverting zero-fee transaction")]
    SourceBackoff,
    #[error("this sender is backing off after a reverting zero-fee transaction")]
    SenderBackoff,
    #[error("zero-fee rate limit for this address range")]
    RangeRate,
    #[error("the submitting client cannot be identified")]
    UnknownClient,
    #[error("too many zero-fee simulations are running; retry later")]
    SimulationsBusy,
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: u32,
    refilled_at: Instant,
    strikes: u32,
    last_strike: Option<Instant>,
    cooldown_until: Option<Instant>,
    last_seen: Instant,
    window_start: Instant,
    attempts: u32,
    reverts: u32,
}

impl Bucket {
    fn new(burst: u32, now: Instant) -> Self {
        Self {
            tokens: burst,
            refilled_at: now,
            strikes: 0,
            last_strike: None,
            cooldown_until: None,
            last_seen: now,
            window_start: now,
            attempts: 0,
            reverts: 0,
        }
    }

    fn roll_window(&mut self, window: Duration, now: Instant) {
        if now.saturating_duration_since(self.window_start) >= window {
            self.window_start = now;
            self.attempts = 0;
            self.reverts = 0;
        }
    }

    /// One admitted submission in the current window.
    fn note_attempt(&mut self, window: Duration, now: Instant) {
        self.roll_window(window, now);
        self.attempts = self.attempts.saturating_add(1);
    }

    /// One simulated revert; true when the window's reverts now warrant a strike (at least
    /// `min` of them, and more than `ratio_permille` of the window's submissions).
    fn note_revert(
        &mut self,
        window: Duration,
        min: u32,
        ratio_permille: u32,
        now: Instant,
    ) -> bool {
        self.roll_window(window, now);
        self.reverts = self.reverts.saturating_add(1);
        self.attempts = self.attempts.max(self.reverts);
        let lhs = u64::from(self.reverts).saturating_mul(1000);
        let rhs = u64::from(self.attempts).saturating_mul(u64::from(ratio_permille));
        self.reverts >= min && lhs > rhs
    }

    fn refill(&mut self, burst: u32, interval: Duration, now: Instant) {
        let step = interval.as_nanos().max(1);
        let elapsed = now.saturating_duration_since(self.refilled_at).as_nanos();
        let n = elapsed.checked_div(step).unwrap_or(0);
        if n == 0 {
            return;
        }
        let add = u32::try_from(n).unwrap_or(u32::MAX);
        self.tokens = self.tokens.saturating_add(add).min(burst);
        self.refilled_at = if self.tokens >= burst {
            now
        } else {
            // Keep the fraction: advance by exactly n intervals.
            u32::try_from(n)
                .ok()
                .and_then(|k| interval.checked_mul(k))
                .and_then(|d| self.refilled_at.checked_add(d))
                .unwrap_or(now)
        };
    }

    fn decay(&mut self, backoff_max: Duration, now: Instant) {
        let quiet = backoff_max.saturating_mul(4);
        if self
            .last_strike
            .is_some_and(|t| now.saturating_duration_since(t) >= quiet)
        {
            self.strikes = 0;
            self.last_strike = None;
        }
    }

    fn cooling(&self, now: Instant) -> bool {
        self.cooldown_until.is_some_and(|u| now < u)
    }

    fn idle(&self, burst: u32, now: Instant) -> bool {
        self.tokens >= burst && self.strikes == 0 && self.reverts == 0 && !self.cooling(now)
    }

    fn strike(&mut self, base: Duration, max: Duration, now: Instant) {
        self.strikes = self.strikes.saturating_add(1).min(32);
        self.last_strike = Some(now);
        // `strikes` is capped at 32, so the doubling exponent is at most 31 and a plain
        // shift of a u32 cannot overflow (`strike_backoff_exponent_stays_below_32`).
        let shift = self.strikes.saturating_sub(1).min(31);
        debug_assert!(shift < u32::BITS, "backoff exponent {shift} out of range");
        let backoff = base.checked_mul(1u32 << shift).unwrap_or(max).min(max);
        self.cooldown_until = now.checked_add(backoff);
        self.last_seen = now;
    }
}

#[derive(Debug)]
struct Table<K> {
    burst: u32,
    refill: Duration,
    max: usize,
    map: HashMap<K, Bucket>,
}

impl<K: Eq + Hash + Clone> Table<K> {
    fn new(burst: u32, refill: Duration, max: usize) -> Self {
        Self {
            burst,
            refill,
            max: max.max(1),
            map: HashMap::new(),
        }
    }

    /// The bucket for `k`, refilled to `now`, making room (idle entries first, then the least
    /// recently seen) when the table is full.
    fn get(&mut self, k: &K, backoff_max: Duration, now: Instant) -> &mut Bucket {
        if !self.map.contains_key(k) && self.map.len() >= self.max {
            let (burst, refill) = (self.burst, self.refill);
            self.map.retain(|_, b| {
                b.refill(burst, refill, now);
                b.decay(backoff_max, now);
                !b.idle(burst, now)
            });
            if self.map.len() >= self.max {
                if let Some(oldest) = self
                    .map
                    .iter()
                    .min_by_key(|(_, b)| b.last_seen)
                    .map(|(key, _)| key.clone())
                {
                    self.map.remove(&oldest);
                }
            }
        }
        let (burst, refill) = (self.burst, self.refill);
        let b = self
            .map
            .entry(k.clone())
            .or_insert_with(|| Bucket::new(burst, now));
        b.refill(burst, refill, now);
        b.decay(backoff_max, now);
        b
    }
}

#[derive(Debug)]
struct Inner {
    cfg: GuardConfig,
    sources: Table<String>,
    ranges: Table<String>,
    senders: Table<PublicKey>,
}

/// Per-source and per-sender token buckets with revert backoff for the zero-fee class.
#[derive(Debug)]
pub struct FeeExemptGuard {
    inner: Mutex<Inner>,
}

impl FeeExemptGuard {
    pub fn new(cfg: GuardConfig) -> Self {
        let inner = Inner {
            sources: Table::new(cfg.source_burst, cfg.source_refill, cfg.max_entries),
            ranges: Table::new(cfg.range_burst, cfg.range_refill, cfg.max_entries),
            senders: Table::new(cfg.sender_burst, cfg.sender_refill, cfg.max_entries),
            cfg,
        };
        Self {
            inner: Mutex::new(inner),
        }
    }

    /// Admit one zero-fee submission from `source` by `sender` at `now`, spending one token of
    /// each, or refuse it without spending either.
    pub fn admit(
        &self,
        source: &TxSource,
        sender: &PublicKey,
        now: Instant,
    ) -> Result<(), GuardRefusal> {
        let client = source.key()?;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (max, window) = (g.cfg.backoff_max, g.cfg.revert_window);
        let range = client.as_ref().map(|(_, ip)| range_of(*ip));
        if let Some((key, _)) = &client {
            let b = g.sources.get(key, max, now);
            b.last_seen = now;
            if b.cooling(now) {
                return Err(GuardRefusal::SourceBackoff);
            }
            if b.tokens == 0 {
                return Err(GuardRefusal::SourceRate);
            }
        }
        if let Some(r) = &range {
            let b = g.ranges.get(r, max, now);
            b.last_seen = now;
            if b.tokens == 0 {
                return Err(GuardRefusal::RangeRate);
            }
        }
        let s = g.senders.get(sender, max, now);
        s.last_seen = now;
        if s.cooling(now) {
            return Err(GuardRefusal::SenderBackoff);
        }
        if s.tokens == 0 {
            return Err(GuardRefusal::SenderRate);
        }
        s.tokens = s.tokens.saturating_sub(1);
        s.note_attempt(window, now);
        if let Some(r) = &range {
            let b = g.ranges.get(r, max, now);
            b.tokens = b.tokens.saturating_sub(1);
        }
        if let Some((key, _)) = &client {
            let b = g.sources.get(key, max, now);
            b.tokens = b.tokens.saturating_sub(1);
            b.note_attempt(window, now);
        }
        Ok(())
    }

    /// A submission from `source` by `sender` simulated as a revert. The sender, and an RPC
    /// source, back off once their reverts in the window pass the ratio (one lost race does
    /// not mute a bundler). A P2P peer only relayed the call, and it may have passed
    /// simulation on the peer's state, so a peer is never backed off for it (it stays rate-
    /// and range-limited). The range is only rate-limited, so one client cannot get its
    /// neighbours backed off.
    pub fn record_revert(&self, source: &TxSource, sender: &PublicKey, now: Instant) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (base, max) = (g.cfg.backoff_base, g.cfg.backoff_max);
        let (window, min, ratio) = (
            g.cfg.revert_window,
            g.cfg.revert_min_samples,
            g.cfg.revert_ratio_permille,
        );
        if let (TxSource::Rpc(_), Ok(Some((key, _)))) = (source, source.key()) {
            let b = g.sources.get(&key, max, now);
            if b.note_revert(window, min, ratio, now) {
                b.strike(base, max, now);
            }
        }
        let s = g.senders.get(sender, max, now);
        if s.note_revert(window, min, ratio, now) {
            s.strike(base, max, now);
        }
    }

    /// (sources, senders) currently tracked.
    pub fn entries(&self) -> (usize, usize) {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (g.sources.map.len(), g.senders.map.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// The production simulator (the node and the RPC binary node-app both wire it): a call
    /// the EVM reverts is `Reverts`, a call that returns is `Succeeds`, and the run leaves the
    /// shared state untouched (the sender's balance and nonce overrides stay on the isolated
    /// copy).
    #[tokio::test]
    async fn executor_simulator_reports_revert_and_success_without_touching_state() {
        use citrate_consensus::types::{Hash, Signature};
        use citrate_execution::address_utils::normalize_address;
        use citrate_execution::{Executor, StateDB};
        let key = |b: u8| {
            let mut k = [0u8; 32];
            k[..20].copy_from_slice(&[b; 20]);
            PublicKey::new(k)
        };
        let executor = Arc::new(Executor::new(Arc::new(StateDB::new())));
        // PUSH1 0 PUSH1 0 REVERT
        executor.state_db().set_code(
            normalize_address(&key(0xc1)),
            vec![0x60, 0x00, 0x60, 0x00, 0xfd],
        );
        // STOP
        executor
            .state_db()
            .set_code(normalize_address(&key(0xc2)), vec![0x00]);
        let sim = executor_simulator(executor.clone(), Arc::new(|| 7), Duration::from_secs(2));
        let call = |to: u8| Transaction {
            hash: Hash::new([to; 32]),
            // The simulation sets the sender's nonce to the tx's: any nonce, drawn at run time.
            nonce: u64::from(rand::random::<u16>()),
            from: key(0xa1),
            to: Some(key(to)),
            value: 0,
            gas_limit: 100_000,
            gas_price: 0,
            data: vec![0xde, 0xad, 0xbe, 0xef],
            signature: Signature::new([1; 64]),
            chain_id: Some(40204),
            ..Default::default()
        };
        assert!(
            matches!(sim(call(0xc1)).await, SimVerdict::Reverts(_)),
            "a reverting outer call is dropped"
        );
        assert_eq!(sim(call(0xc2)).await, SimVerdict::Succeeds);
        let sender = normalize_address(&key(0xa1));
        assert!(executor.state_db().accounts.get_balance(&sender).is_zero());
        assert_eq!(executor.state_db().accounts.get_nonce(&sender), 0);
    }

    fn cfg() -> GuardConfig {
        GuardConfig {
            source_burst: 8,
            source_refill: Duration::from_millis(250),
            sender_burst: 2,
            sender_refill: Duration::from_secs(10),
            backoff_base: Duration::from_secs(2),
            backoff_max: Duration::from_secs(60),
            max_entries: 64,
            range_burst: 16,
            range_refill: Duration::from_millis(100),
            max_concurrent_simulations: 4,
            revert_window: Duration::from_secs(60),
            revert_min_samples: 4,
            revert_ratio_permille: 500,
        }
    }

    fn rpc(ip: &str) -> TxSource {
        TxSource::Rpc(Some(ip.parse().expect("ip")))
    }

    /// REVIEWER-W2 (#636 @07074cb8): a tx that passed simulation at the relaying node can
    /// revert here because state moved (two bundlers racing one UserOp nonce, or an attacker
    /// timing it). The relaying PEER is never backed off for that: its next honest tx is
    /// admitted, and it stays rate- and range-limited.
    #[test]
    fn a_relaying_peer_is_never_backed_off_for_reverts() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        for i in 0..6u32 {
            let t = t0 + Duration::from_millis(u64::from(i) * 300);
            assert_eq!(g.admit(&peer("relay"), &sender(100 + i), t), Ok(()));
            g.record_revert(&peer("relay"), &sender(100 + i), t);
        }
        let t = t0 + Duration::from_secs(2);
        assert_eq!(
            g.admit(&peer("relay"), &sender(200), t),
            Ok(()),
            "the relay's next honest tx is admitted"
        );
        // Still rate-limited: the burst is spent, then refused, never backed off.
        let mut refused = None;
        for i in 0..32u32 {
            if let Err(e) = g.admit(&peer("relay"), &sender(300 + i), t) {
                refused = Some(e);
                break;
            }
        }
        assert_eq!(refused, Some(GuardRefusal::SourceRate));
    }

    /// A bundler (one RPC client, one EOA) that loses an occasional race is not muted: its
    /// reverts stay under the ratio, so neither its address nor its sender backs off.
    #[test]
    fn a_bundler_with_occasional_race_reverts_is_not_muted() {
        let mut c = cfg();
        c.sender_burst = 64;
        c.sender_refill = Duration::from_millis(250);
        let g = FeeExemptGuard::new(c);
        let t0 = Instant::now();
        let bundler = rpc("203.0.113.7");
        let eoa = sender(42);
        for i in 0..40u32 {
            let t = t0 + Duration::from_millis(u64::from(i) * 300);
            assert_eq!(g.admit(&bundler, &eoa, t), Ok(()), "submission {i}");
            if i % 4 == 3 {
                // One lost race in four.
                g.record_revert(&bundler, &eoa, t);
            }
        }
    }

    /// An RPC client or sender whose submissions mostly revert is backed off.
    #[test]
    fn an_rpc_client_whose_calls_mostly_revert_backs_off() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        let bad = rpc("198.51.100.9");
        for i in 0..4u32 {
            let t = t0 + Duration::from_millis(u64::from(i) * 300);
            assert_eq!(g.admit(&bad, &sender(500 + i), t), Ok(()));
            g.record_revert(&bad, &sender(500 + i), t);
        }
        assert_eq!(
            g.admit(&bad, &sender(600), t0 + Duration::from_millis(1_300)),
            Err(GuardRefusal::SourceBackoff)
        );
    }

    fn sender(i: u32) -> PublicKey {
        let mut k = [0u8; 32];
        k[..4].copy_from_slice(&i.to_be_bytes());
        k[4] = 0x5e;
        PublicKey::new(k)
    }

    /// A P2P peer with its own address: each name gets its own /24.
    fn peer(name: &str) -> TxSource {
        let h = name
            .bytes()
            .fold(7u32, |a, b| a.wrapping_mul(31).wrapping_add(u32::from(b)));
        let [a, b, c, _] = h.to_be_bytes();
        TxSource::Peer {
            id: name.to_string(),
            ip: Some(std::net::IpAddr::from([10 ^ (a & 0x3f), b, c, 1])),
        }
    }

    fn peer_at(name: &str, ip: &str) -> TxSource {
        TxSource::Peer {
            id: name.to_string(),
            ip: Some(ip.parse().expect("ip")),
        }
    }

    // ── REVIEWER-H on #636: unknown clients, IP ranges ──

    #[test]
    fn an_unidentified_client_is_refused() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        assert_eq!(
            g.admit(&TxSource::Rpc(None), &sender(1), t0),
            Err(GuardRefusal::UnknownClient)
        );
        let p = TxSource::Peer {
            id: "x".into(),
            ip: None,
        };
        assert_eq!(
            g.admit(&p, &sender(2), t0),
            Err(GuardRefusal::UnknownClient)
        );
    }

    #[test]
    fn rpc_clients_are_rate_limited_per_address() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        let a = TxSource::Rpc(Some("198.51.100.7".parse().expect("ip")));
        for i in 0..8 {
            assert_eq!(g.admit(&a, &sender(i), t0), Ok(()), "{i}");
        }
        assert_eq!(g.admit(&a, &sender(99), t0), Err(GuardRefusal::SourceRate));
        let b = TxSource::Rpc(Some("203.0.113.9".parse().expect("ip")));
        assert_eq!(g.admit(&b, &sender(100), t0), Ok(()));
    }

    #[test]
    fn free_peer_ids_in_one_ipv4_24_share_the_range_budget() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        // prefix_burst = 16: 16 fresh peer ids in 192.0.2.0/24 get in ...
        for i in 0..16u32 {
            let src = peer_at(&format!("sybil{i}"), &format!("192.0.2.{}", i + 1));
            assert_eq!(g.admit(&src, &sender(i), t0), Ok(()), "{i}");
        }
        // ... the 17th, under yet another id and address in the range, does not.
        assert_eq!(
            g.admit(&peer_at("sybil99", "192.0.2.200"), &sender(500), t0),
            Err(GuardRefusal::RangeRate)
        );
        // Another /24 is unaffected.
        assert_eq!(
            g.admit(&peer_at("other", "192.0.3.1"), &sender(501), t0),
            Ok(())
        );
        // An IPv4-mapped IPv6 address is the IPv4 address (same /24).
        assert_eq!(
            g.admit(&peer_at("mapped", "::ffff:192.0.2.77"), &sender(502), t0),
            Err(GuardRefusal::RangeRate)
        );
    }

    #[test]
    fn free_peer_ids_in_one_ipv6_48_share_the_range_budget() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        for i in 0..16u32 {
            let src = peer_at(&format!("v6-{i}"), &format!("2001:db8:1:{i:x}::1"));
            assert_eq!(g.admit(&src, &sender(i), t0), Ok(()), "{i}");
        }
        assert_eq!(
            g.admit(&peer_at("v6-x", "2001:db8:1:ffff::9"), &sender(600), t0),
            Err(GuardRefusal::RangeRate)
        );
        assert_eq!(
            g.admit(&peer_at("v6-y", "2001:db8:2::1"), &sender(601), t0),
            Ok(())
        );
    }

    #[test]
    fn per_sender_burst_then_refill() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        let s = sender(1);
        assert_eq!(g.admit(&TxSource::Local, &s, t0), Ok(()));
        assert_eq!(g.admit(&TxSource::Local, &s, t0), Ok(()));
        assert_eq!(
            g.admit(&TxSource::Local, &s, t0),
            Err(GuardRefusal::SenderRate)
        );
        assert_eq!(
            g.admit(&TxSource::Local, &s, t0 + Duration::from_secs(9)),
            Err(GuardRefusal::SenderRate)
        );
        assert_eq!(
            g.admit(&TxSource::Local, &s, t0 + Duration::from_secs(10)),
            Ok(())
        );
    }

    #[test]
    fn per_peer_burst_across_senders_and_other_peers_unaffected() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        for i in 0..8 {
            assert_eq!(g.admit(&peer("spam"), &sender(i), t0), Ok(()), "{i}");
        }
        assert_eq!(
            g.admit(&peer("spam"), &sender(100), t0),
            Err(GuardRefusal::SourceRate)
        );
        // Another peer has its own bucket.
        assert_eq!(g.admit(&peer("honest"), &sender(200), t0), Ok(()));
        // The spam peer refills at its rate (one per 250 ms).
        assert_eq!(
            g.admit(&peer("spam"), &sender(101), t0 + Duration::from_millis(250)),
            Ok(())
        );
    }

    #[test]
    fn a_source_refusal_does_not_spend_the_senders_token() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        for i in 0..8 {
            g.admit(&peer("p"), &sender(i), t0).expect("burst");
        }
        let s = sender(500);
        assert_eq!(g.admit(&peer("p"), &s, t0), Err(GuardRefusal::SourceRate));
        // Both of s's tokens are still there for another path.
        assert_eq!(g.admit(&TxSource::Local, &s, t0), Ok(()));
        assert_eq!(g.admit(&TxSource::Local, &s, t0), Ok(()));
    }

    #[test]
    fn repeated_reverts_back_off_rpc_client_and_sender_exponentially_up_to_the_cap() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        let src = rpc("192.0.2.1");
        let s = sender(7);
        // Under the minimum sample count: no backoff yet.
        for _ in 0..3 {
            g.record_revert(&src, &s, t0);
        }
        assert_eq!(g.admit(&src, &sender(8), t0), Ok(()));
        // The fourth revert (4 of 4): 2 s backoff for both the client and the sender.
        g.record_revert(&src, &s, t0);
        assert_eq!(
            g.admit(&src, &sender(8), t0 + Duration::from_secs(1)),
            Err(GuardRefusal::SourceBackoff)
        );
        assert_eq!(
            g.admit(&rpc("192.0.2.2"), &s, t0 + Duration::from_secs(1)),
            Err(GuardRefusal::SenderBackoff)
        );
        let t1 = t0 + Duration::from_secs(2);
        assert_eq!(g.admit(&src, &sender(9), t1), Ok(()));
        // Second strike: 4 s.
        g.record_revert(&src, &sender(9), t1);
        assert_eq!(
            g.admit(&src, &sender(10), t1 + Duration::from_secs(3)),
            Err(GuardRefusal::SourceBackoff)
        );
        assert_eq!(
            g.admit(&src, &sender(10), t1 + Duration::from_secs(4)),
            Ok(())
        );
        // Many strikes saturate at backoff_max.
        let other = rpc("192.0.2.3");
        let mut t = t1 + Duration::from_secs(4);
        for _ in 0..40 {
            g.record_revert(&other, &sender(10), t);
            t += Duration::from_millis(1);
        }
        assert_eq!(
            g.admit(&other, &sender(11), t + Duration::from_secs(59)),
            Err(GuardRefusal::SourceBackoff)
        );
        assert_eq!(
            g.admit(&other, &sender(11), t + Duration::from_secs(61)),
            Ok(())
        );
    }

    /// The doubling exponent stays below 32 however many strikes pile up (the plain shift
    /// in `strike` relies on it), and the backoff never exceeds `backoff_max`.
    #[test]
    fn strike_backoff_exponent_stays_below_32() {
        let now = Instant::now();
        let (base, max) = (Duration::from_secs(2), Duration::from_secs(900));
        let mut b = Bucket::new(1, now);
        for i in 1..=200u32 {
            b.strike(base, max, now);
            assert!(b.strikes <= 32, "strikes {}", b.strikes);
            assert!(b.strikes.saturating_sub(1) < u32::BITS);
            let until = b.cooldown_until.expect("cooldown set");
            let backoff = until.saturating_duration_since(now);
            assert!(backoff <= max, "strike {i}: {backoff:?}");
            if i == 1 {
                assert_eq!(backoff, base);
            }
            if i >= 10 {
                assert_eq!(backoff, max, "strike {i} saturates");
            }
        }
    }

    #[test]
    fn strikes_decay_after_a_quiet_period() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        let src = rpc("192.0.2.4");
        for i in 0..6 {
            g.record_revert(&src, &sender(i), t0);
        }
        // Quiet for 4 x backoff_max: the window and the strikes are reset, so the next
        // strike is a first strike again (2 s, not 16 s).
        let later = t0 + Duration::from_secs(240);
        assert_eq!(g.admit(&src, &sender(50), later), Ok(()));
        for i in 0..4 {
            g.record_revert(&src, &sender(51 + i), later);
        }
        assert_eq!(
            g.admit(&src, &sender(60), later + Duration::from_secs(1)),
            Err(GuardRefusal::SourceBackoff)
        );
        assert_eq!(
            g.admit(&src, &sender(60), later + Duration::from_secs(2)),
            Ok(())
        );
    }

    #[test]
    fn the_tables_stay_bounded_under_fresh_sender_floods() {
        let g = FeeExemptGuard::new(cfg());
        let t0 = Instant::now();
        for i in 0..10_000u32 {
            let t = t0 + Duration::from_millis(u64::from(i));
            let _ = g.admit(&peer(&format!("p{}", i % 97)), &sender(i), t);
            if i % 3 == 0 {
                g.record_revert(&peer(&format!("p{}", i % 89)), &sender(i), t);
            }
        }
        let (sources, senders) = g.entries();
        assert!(sources <= 64, "{sources}");
        assert!(senders <= 64, "{senders}");
    }

    mod props {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            /// Simulation check (owner R6.8): honest bootstrap traffic gets in
            /// under spam. An honest peer submits fresh senders at most at its
            /// own rate; any number of spam peers flood with fresh and repeated
            /// senders and trigger reverts at arbitrary times. Every honest
            /// submission is admitted, and no spam peer gets more than its
            /// burst plus its refill over the run.
            #[test]
            fn honest_bootstrap_traffic_gets_in_under_spam(
                ticks in 1usize..120,
                spam in proptest::collection::vec((0u8..6, 0u32..40, any::<bool>(), any::<bool>()), 0..2_000),
            ) {
                let c = cfg();
                let g = FeeExemptGuard::new(c.clone());
                let t0 = Instant::now();
                let mut spam_iter = spam.iter().cycle();
                let mut admitted_per_spammer = [0u32; 6];
                let per_tick = spam.len() / ticks.max(1) + 1;
                for tick in 0..ticks {
                    let now = t0 + c.source_refill * u32::try_from(tick).expect("ticks");
                    for _ in 0..per_tick {
                        let Some(&(p, s, reuse, revert)) = spam_iter.next() else { break };
                        let src = peer(&format!("spam{p}"));
                        let snd = if reuse { sender(1_000_000 + s) } else {
                            sender(2_000_000 + u32::try_from(tick).expect("t") * 64 + s)
                        };
                        if g.admit(&src, &snd, now).is_ok() {
                            admitted_per_spammer[usize::from(p)] += 1;
                            if revert {
                                g.record_revert(&src, &snd, now);
                            }
                        }
                    }
                    // The honest peer: one fresh sender per refill interval.
                    let honest = sender(3_000_000 + u32::try_from(tick).expect("t"));
                    prop_assert_eq!(g.admit(&peer("honest"), &honest, now), Ok(()), "tick {}", tick);
                }
                let cap = c.source_burst + u32::try_from(ticks).expect("t");
                for (p, n) in admitted_per_spammer.iter().enumerate() {
                    prop_assert!(*n <= cap, "spam peer {} got {} > {}", p, n, cap);
                }
            }
        }
    }
}
