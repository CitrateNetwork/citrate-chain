// citrate/core/network/src/handshake_slots.rs
//
// Bounded, fair admission of inbound Noise handshakes.
//
// An inbound handshake costs the responder CPU (X25519, and on a TOK1B genesis
// an X-Wing encapsulation) and holds a task and buffers until it completes or
// times out (`transport::HANDSHAKE_TIMEOUT`). A slot is held only for that
// handshake. Four limits apply at once:
//
//   * global: at most `MAX_INFLIGHT` handshakes in flight;
//   * per address: at most `MAX_PER_IP` from one IP address;
//   * per prefix: at most `MAX_PER_PREFIX` from one IPv4 /24 or IPv6 /48;
//   * per aggregate: at most `MAX_PER_AGGREGATE` from one IPv4 /16 or IPv6 /32.
//
// Fairness: one aggregate holds at most MAX_PER_AGGREGATE of the MAX_INFLIGHT
// slots, so filling the global cap takes addresses in at least
// MAX_INFLIGHT / MAX_PER_AGGREGATE distinct aggregates (and twice as many
// /24 or /48 prefixes).
//
// Eviction: a slot whose peer has not yet sent Noise message 1 costs the
// attacker one idle TCP connect. When the global cap is full, a newcomer that
// passes its own per-address, per-prefix and per-aggregate limits evicts the
// OLDEST slot still waiting for message 1 instead of being refused. The
// evicted handshake is told through `HandshakeSlot::evicted` and drops its
// connection. A slot whose peer has sent message 1 (`message_1_received`) is
// never evicted; it is bounded by the handshake deadline instead.
//
// Slots are released by `Drop` (or at eviction), exactly once, so an error, a
// timeout or a panic path cannot leak one.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

/// Handshakes in flight at once, across all source addresses.
pub const MAX_INFLIGHT: usize = 64;
/// Handshakes in flight from one IP address.
pub const MAX_PER_IP: usize = 4;
/// Handshakes in flight from one IPv4 /24 or IPv6 /48.
pub const MAX_PER_PREFIX: usize = 8;
/// Handshakes in flight from one IPv4 /16 or IPv6 /32.
pub const MAX_PER_AGGREGATE: usize = 16;

/// The aggregation prefix of an address: IPv4 /24, IPv6 /48. An IPv4-mapped
/// IPv6 address is treated as the IPv4 address it carries.
fn prefix_of(ip: IpAddr) -> IpAddr {
    match canonical(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, 0))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let (a, b, c) = (
                s.first().copied().unwrap_or(0),
                s.get(1).copied().unwrap_or(0),
                s.get(2).copied().unwrap_or(0),
            );
            IpAddr::V6(std::net::Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 0))
        }
    }
}

/// The wider aggregate of an address: IPv4 /16, IPv6 /32.
fn aggregate_of(ip: IpAddr) -> IpAddr {
    match canonical(ip) {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            IpAddr::V4(std::net::Ipv4Addr::new(a, b, 0, 0))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let (a, b) = (
                s.first().copied().unwrap_or(0),
                s.get(1).copied().unwrap_or(0),
            );
            IpAddr::V6(std::net::Ipv6Addr::new(a, b, 0, 0, 0, 0, 0, 0))
        }
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// One held slot, as the limiter sees it.
struct Entry {
    ip: IpAddr,
    prefix: IpAddr,
    aggregate: IpAddr,
    /// Woken (with a stored permit) when this slot is evicted.
    evict: Arc<Notify>,
}

#[derive(Default)]
struct Counts {
    per_ip: HashMap<IpAddr, usize>,
    per_prefix: HashMap<IpAddr, usize>,
    per_aggregate: HashMap<IpAddr, usize>,
    /// Every held slot, by id. Ids grow, so the smallest is the oldest.
    held: HashMap<u64, Entry>,
    /// Held slots whose peer has not yet sent message 1, oldest first.
    awaiting_message_1: BTreeMap<u64, ()>,
    next_id: u64,
}

fn inc(map: &mut HashMap<IpAddr, usize>, key: IpAddr) {
    let n = map.entry(key).or_insert(0);
    *n = n.saturating_add(1);
}

fn dec(map: &mut HashMap<IpAddr, usize>, key: &IpAddr) {
    if let Some(n) = map.get_mut(key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(key);
        }
    }
}

impl Counts {
    fn total(&self) -> usize {
        self.held.len()
    }

    /// Remove slot `id` and its counts. Returns the entry if it was held
    /// (so a second release of the same slot is a no-op).
    fn release(&mut self, id: u64) -> Option<Entry> {
        let entry = self.held.remove(&id)?;
        self.awaiting_message_1.remove(&id);
        dec(&mut self.per_ip, &entry.ip);
        dec(&mut self.per_prefix, &entry.prefix);
        dec(&mut self.per_aggregate, &entry.aggregate);
        Some(entry)
    }
}

/// Why a handshake was not admitted (for the log line).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotRefusal {
    Global,
    PerIp,
    PerPrefix,
    PerAggregate,
}

/// The shared limiter. Cheap to clone (an `Arc`).
#[derive(Clone)]
pub struct HandshakeSlots {
    inner: Arc<Mutex<Counts>>,
    max_total: usize,
    max_ip: usize,
    max_prefix: usize,
    max_aggregate: usize,
}

impl Default for HandshakeSlots {
    fn default() -> Self {
        Self::with_limits(MAX_INFLIGHT, MAX_PER_IP, MAX_PER_PREFIX)
    }
}

impl HandshakeSlots {
    /// Custom limits. The per-aggregate cap is `MAX_PER_AGGREGATE`, raised to
    /// `max_prefix` if that is larger, so it never undercuts the prefix cap.
    /// A zero limit refuses every handshake (fails closed).
    pub fn with_limits(max_total: usize, max_ip: usize, max_prefix: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Counts::default())),
            max_total,
            max_ip,
            max_prefix,
            max_aggregate: MAX_PER_AGGREGATE.max(max_prefix),
        }
    }

    /// Take a slot for a handshake from `ip`, or say which limit refused it.
    ///
    /// The newcomer's own per-address, per-prefix and per-aggregate limits
    /// are checked first, so a source that is already at its share can never
    /// evict anyone. Only then, if the global cap is full, the oldest slot
    /// still waiting for message 1 is evicted to make room; if every held
    /// slot is past message 1, the newcomer is refused.
    pub fn try_acquire(&self, ip: IpAddr) -> Result<HandshakeSlot, SlotRefusal> {
        let ip = canonical(ip);
        let prefix = prefix_of(ip);
        let aggregate = aggregate_of(ip);
        let mut c = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if c.per_ip.get(&ip).copied().unwrap_or(0) >= self.max_ip {
            return Err(SlotRefusal::PerIp);
        }
        if c.per_prefix.get(&prefix).copied().unwrap_or(0) >= self.max_prefix {
            return Err(SlotRefusal::PerPrefix);
        }
        if c.per_aggregate.get(&aggregate).copied().unwrap_or(0) >= self.max_aggregate {
            return Err(SlotRefusal::PerAggregate);
        }
        if c.total() >= self.max_total {
            let oldest = c.awaiting_message_1.keys().next().copied();
            let Some(victim) = oldest else {
                return Err(SlotRefusal::Global);
            };
            if let Some(entry) = c.release(victim) {
                entry.evict.notify_one();
            }
        }
        let id = c.next_id;
        c.next_id = c.next_id.wrapping_add(1);
        inc(&mut c.per_ip, ip);
        inc(&mut c.per_prefix, prefix);
        inc(&mut c.per_aggregate, aggregate);
        let evict = Arc::new(Notify::new());
        c.held.insert(
            id,
            Entry {
                ip,
                prefix,
                aggregate,
                evict: evict.clone(),
            },
        );
        c.awaiting_message_1.insert(id, ());
        Ok(HandshakeSlot {
            inner: self.inner.clone(),
            id,
            evict,
        })
    }

    /// Handshakes in flight now.
    pub fn in_flight(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).total()
    }
}

/// One in-flight handshake; released when dropped (or when evicted).
pub struct HandshakeSlot {
    inner: Arc<Mutex<Counts>>,
    id: u64,
    evict: Arc<Notify>,
}

impl HandshakeSlot {
    /// The peer has sent Noise message 1: from now on this slot is never
    /// evicted (the handshake deadline bounds it instead).
    pub fn message_1_received(&self) {
        let mut c = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        c.awaiting_message_1.remove(&self.id);
    }

    /// Resolves once this slot has been evicted to admit a newer handshake.
    /// Never resolves otherwise. The holder MUST race its handshake against
    /// this (`tokio::select!`) and drop the connection when it fires: an
    /// evicted slot no longer counts toward any limit.
    pub async fn evicted(&self) {
        self.evict.notified().await;
    }

    /// Was this slot evicted? (Its counts are already released.)
    pub fn is_evicted(&self) -> bool {
        let c = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        !c.held.contains_key(&self.id)
    }
}

impl Drop for HandshakeSlot {
    fn drop(&mut self) {
        let mut c = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // A no-op if the slot was evicted (already released).
        let _ = c.release(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn the_limits_nest_and_a_full_cap_needs_four_aggregates() {
        const { assert!(MAX_PER_IP <= MAX_PER_PREFIX) };
        const { assert!(MAX_PER_PREFIX <= MAX_PER_AGGREGATE) };
        const { assert!(MAX_INFLIGHT / MAX_PER_AGGREGATE >= 4) };
    }

    #[test]
    fn one_address_is_bounded() {
        let s = HandshakeSlots::default();
        let held: Vec<_> = (0..MAX_PER_IP)
            .map(|_| s.try_acquire(v4(10, 0, 0, 1)).expect("slot"))
            .collect();
        assert_eq!(
            s.try_acquire(v4(10, 0, 0, 1)).err(),
            Some(SlotRefusal::PerIp)
        );
        drop(held);
        assert_eq!(s.in_flight(), 0);
        assert!(s.try_acquire(v4(10, 0, 0, 1)).is_ok());
    }

    #[test]
    fn one_ipv4_slash24_is_bounded() {
        let s = HandshakeSlots::default();
        let mut held = Vec::new();
        for host in 1..=u8::try_from(MAX_PER_PREFIX).expect("fits") {
            held.push(s.try_acquire(v4(10, 0, 0, host)).expect("slot"));
        }
        assert_eq!(
            s.try_acquire(v4(10, 0, 0, 200)).err(),
            Some(SlotRefusal::PerPrefix)
        );
        // Another /24 is unaffected.
        assert!(s.try_acquire(v4(10, 0, 1, 1)).is_ok());
    }

    #[test]
    fn one_ipv6_slash48_is_bounded_and_mapped_v4_counts_as_v4() {
        let s = HandshakeSlots::default();
        let mut held = Vec::new();
        for i in 0..u16::try_from(MAX_PER_PREFIX).expect("fits") {
            let ip: IpAddr = format!("2001:db8:1:{i}::1").parse().expect("v6");
            held.push(s.try_acquire(ip).expect("slot"));
        }
        let same48: IpAddr = "2001:db8:1:ffff::9".parse().expect("v6");
        assert_eq!(s.try_acquire(same48).err(), Some(SlotRefusal::PerPrefix));
        let other48: IpAddr = "2001:db8:2::1".parse().expect("v6");
        assert!(s.try_acquire(other48).is_ok());

        let s = HandshakeSlots::default();
        let _a = s.try_acquire(v4(192, 0, 2, 7)).expect("slot");
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().expect("mapped");
        for _ in 1..MAX_PER_IP {
            s.try_acquire(mapped).map(std::mem::forget).expect("slot");
        }
        assert_eq!(s.try_acquire(mapped).err(), Some(SlotRefusal::PerIp));
    }

    /// Fill the global cap from `MAX_INFLIGHT / MAX_PER_IP` addresses, each in
    /// its own /16, and mark every slot past message 1 if `past_message_1`.
    fn fill(s: &HandshakeSlots, past_message_1: bool) -> Vec<HandshakeSlot> {
        let mut held = Vec::new();
        'outer: for a in 1u8..=255 {
            for host in 1..=u8::try_from(MAX_PER_IP).expect("fits") {
                if held.len() == MAX_INFLIGHT {
                    break 'outer;
                }
                let slot = s.try_acquire(v4(a, 0, 0, host)).expect("slot");
                if past_message_1 {
                    slot.message_1_received();
                }
                held.push(slot);
            }
        }
        assert_eq!(s.in_flight(), MAX_INFLIGHT);
        held
    }

    #[test]
    fn the_global_cap_holds_once_every_slot_is_past_message_1() {
        let s = HandshakeSlots::default();
        let _held = fill(&s, true);
        assert_eq!(
            s.try_acquire(v4(203, 0, 113, 1)).err(),
            Some(SlotRefusal::Global)
        );
        assert_eq!(s.in_flight(), MAX_INFLIGHT);
    }

    /// Fairness: a flood from one /24 (any number of its addresses) and one
    /// /48 cannot take the slots an honest peer elsewhere needs.
    #[test]
    fn a_flooding_prefix_cannot_starve_other_peers() {
        let s = HandshakeSlots::default();
        let mut taken = Vec::new();
        for host in 1..=255u8 {
            if let Ok(slot) = s.try_acquire(v4(198, 51, 100, host)) {
                taken.push(slot);
            }
            for i in 0..4u16 {
                let ip: IpAddr = format!("2001:db8:66:{host}:{i}::1").parse().expect("v6");
                if let Ok(slot) = s.try_acquire(ip) {
                    taken.push(slot);
                }
            }
        }
        assert_eq!(taken.len(), 2 * MAX_PER_PREFIX);
        assert!(
            s.try_acquire(v4(203, 0, 113, 5)).is_ok(),
            "honest peer admitted"
        );
        // Enough room remains for many distinct honest prefixes.
        const { assert!(MAX_INFLIGHT / MAX_PER_PREFIX >= 8) };
    }

    /// Eight /24s inside ONE /16 (or eight /48s inside one /32) used to fill
    /// all 64 slots; the per-aggregate cap stops them at MAX_PER_AGGREGATE.
    #[test]
    fn prefixes_inside_one_aggregate_cannot_fill_the_global_cap() {
        let s = HandshakeSlots::default();
        let mut taken = Vec::new();
        let mut refused_by_aggregate = 0usize;
        for c in 0..=255u8 {
            for host in 1..=u8::try_from(MAX_PER_PREFIX).expect("fits") {
                match s.try_acquire(v4(198, 51, c, host)) {
                    Ok(slot) => {
                        slot.message_1_received();
                        taken.push(slot);
                    }
                    Err(SlotRefusal::PerAggregate) => refused_by_aggregate += 1,
                    Err(other) => panic!("unexpected refusal {other:?}"),
                }
            }
            for i in 0..u16::from(c % 16) {
                let ip: IpAddr = format!("2001:db8:{c}:{i}::1").parse().expect("v6");
                if let Ok(slot) = s.try_acquire(ip) {
                    slot.message_1_received();
                    taken.push(slot);
                }
            }
        }
        assert!(refused_by_aggregate > 0);
        let v4_held = taken.len();
        assert!(
            v4_held <= MAX_PER_AGGREGATE * 2,
            "one /16 and one /32 hold at most 2 * MAX_PER_AGGREGATE, held {v4_held}"
        );
        assert!(
            s.try_acquire(v4(203, 0, 113, 5)).is_ok(),
            "an honest peer elsewhere still gets a slot"
        );
    }

    /// At the global cap, a newcomer evicts the OLDEST slot still waiting for
    /// message 1, which is told through `evicted()`.
    #[tokio::test]
    async fn at_the_cap_the_oldest_slot_awaiting_message_1_is_evicted() {
        let s = HandshakeSlots::default();
        let mut held = fill(&s, false);
        // The oldest slot has sent message 1, so the second-oldest is the victim.
        held.first().expect("held").message_1_received();

        let newcomer = s
            .try_acquire(v4(203, 0, 113, 1))
            .expect("admitted by eviction");
        assert_eq!(s.in_flight(), MAX_INFLIGHT, "the cap still holds");

        let victim = held.get(1).expect("victim");
        assert!(victim.is_evicted());
        tokio::time::timeout(std::time::Duration::from_secs(1), victim.evicted())
            .await
            .expect("the evicted slot is told");
        assert!(!held.first().expect("oldest").is_evicted());
        assert!(!newcomer.is_evicted());

        // Dropping the evicted slot does not release a second time.
        let victim = held.remove(1);
        drop(victim);
        assert_eq!(s.in_flight(), MAX_INFLIGHT);
        drop(held);
        assert_eq!(s.in_flight(), 1);
        drop(newcomer);
        assert_eq!(s.in_flight(), 0);
    }

    /// A source already at its own share never evicts anyone: fill the cap
    /// with 4 aggregates x 2 /24s x 8 hosts (each /24 and each /16 full).
    #[test]
    fn a_source_at_its_share_cannot_evict() {
        let s = HandshakeSlots::default();
        let mut held = Vec::new();
        for a in 1u8..=4 {
            for c in 0u8..2 {
                for host in 1..=u8::try_from(MAX_PER_PREFIX).expect("fits") {
                    held.push(s.try_acquire(v4(a, 0, c, host)).expect("slot"));
                }
            }
        }
        assert_eq!(s.in_flight(), MAX_INFLIGHT);
        assert_eq!(
            s.try_acquire(v4(1, 0, 0, 200)).err(),
            Some(SlotRefusal::PerPrefix)
        );
        assert_eq!(
            s.try_acquire(v4(1, 0, 9, 1)).err(),
            Some(SlotRefusal::PerAggregate)
        );
        assert!(held.iter().all(|slot| !slot.is_evicted()));
        assert_eq!(s.in_flight(), MAX_INFLIGHT);
    }

    #[test]
    fn a_slot_is_released_on_every_path() {
        let s = HandshakeSlots::default();
        {
            let _slot = s.try_acquire(v4(10, 9, 9, 9)).expect("slot");
            assert_eq!(s.in_flight(), 1);
        }
        assert_eq!(s.in_flight(), 0);
        let s2 = s.clone();
        let r = std::panic::catch_unwind(move || {
            let _slot = s2.try_acquire(v4(10, 9, 9, 9)).expect("slot");
            panic!("handshake task panicked");
        });
        assert!(r.is_err());
        assert_eq!(s.in_flight(), 0);
    }
}
