// citrate/node/src/reorg_swap_log.rs
//
// REORG-LOG-066: log level and metrics for applied-tip swaps. Observability
// only. Nothing here feeds back into fork choice, apply, reorg or the
// mempool: `CanonicalApplicator::reorg_to` calls `ReorgSwapObserver::observe`
// AFTER the reorg has committed, and uses the result only to pick a log level
// and bump counters.
//
// Why: with 7 producers sealing every 1 s slot and fork choice tie-breaking on
// (blue_work, vrf_output, hash), a node often applies the first sibling to
// arrive and then switches to the winning sibling at the same height. That
// depth-1, same-height swap is expected (REORG-DIAG-065: ~1.4 per second,
// 99% of all reorg lines) and was logged at INFO, burying the reorgs that do
// matter. Levels now:
//
// - DEBUG: depth 1, same height (reverted 1, applied 1).
// - INFO:  depth 2, or a swap that changes the tip height; also a pure forward
//          step through `reorg_to` (reverted 0), which was INFO before.
// - WARN:  depth >= 3, or the FIRST return at a height to a tip this node left
//          earlier there (a flip-back), detected with a bounded per-height
//          history. Later returns at that height (two siblings trading places)
//          are logged at the level their shape gives (DEBUG for depth 1, same
//          height) and still counted, so a flip-flop cannot bring the noise
//          back at WARN.

// PANIC-S1 G2: runs on the apply path (T1); panic-free outside tests.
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

use std::collections::BTreeMap;

use citrate_consensus::types::Hash;

/// Heights of left-tip history kept. A flip-back happens within a few slots
/// of the swap it undoes, so 64 heights (about a minute at 1 s slots) is
/// ample; older heights are evicted lowest first.
pub(crate) const LEFT_TIP_HEIGHTS: usize = 64;

/// Left tips remembered per height. 7 producers seal each slot, so at most 7
/// siblings compete at a height; 8 leaves room. Past this the oldest entry at
/// that height is dropped.
pub(crate) const LEFT_TIPS_PER_HEIGHT: usize = 8;

/// The log level a swap is reported at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SwapLevel {
    Debug,
    Info,
    Warn,
}

/// Depth bucket for the swap counter (`reverted` blocks).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DepthBucket {
    One,
    Two,
    ThreePlus,
}

impl DepthBucket {
    /// `None` for a pure forward step (nothing reverted): not a swap.
    pub(crate) fn of(reverted: u64) -> Option<Self> {
        match reverted {
            0 => None,
            1 => Some(Self::One),
            2 => Some(Self::Two),
            _ => Some(Self::ThreePlus),
        }
    }

    /// The metric label value.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::One => "1",
            Self::Two => "2",
            Self::ThreePlus => "3+",
        }
    }
}

/// What one applied-tip change looked like, for logging and metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SwapReport {
    pub level: SwapLevel,
    /// `None` for a pure forward step.
    pub depth: Option<DepthBucket>,
    /// The new tip is at a different height from the old tip (and something
    /// was reverted).
    pub cross_height: bool,
    /// The new tip is a block this node left earlier at the same height.
    /// Counted every time.
    pub returned: bool,
    /// This is the first return at this height, the only one logged at WARN
    /// for being a return.
    pub first_return: bool,
}

/// The level for a tip change: `reverted` blocks rolled back, old and new tip
/// heights, and whether the new tip is a return to a block left earlier.
pub(crate) fn classify(
    reverted: u64,
    old_height: u64,
    new_height: u64,
    returned: bool,
) -> SwapLevel {
    if reverted == 0 {
        // A forward step through `reorg_to`: not a swap; INFO as before.
        return SwapLevel::Info;
    }
    if returned || reverted >= 3 {
        return SwapLevel::Warn;
    }
    if reverted == 1 && old_height == new_height {
        return SwapLevel::Debug;
    }
    SwapLevel::Info
}

/// The level for the periodic drain's follow-up line, which sees only the
/// `reverted` / `applied` counts. The selected chain has one block per height,
/// so `reverted == applied` means the tip height did not change. Only the
/// depth-1 same-height swap drops to DEBUG; everything else stays INFO (the
/// `reorg_to` line already carries the WARN for deep swaps and returns).
pub(crate) fn drain_line_level(reverted: u64, applied: u64) -> SwapLevel {
    if reverted == 1 && applied == 1 {
        SwapLevel::Debug
    } else {
        SwapLevel::Info
    }
}

/// Bounded memory of tips this node switched away from, keyed by height, to
/// spot a return to one of them. At most `LEFT_TIP_HEIGHTS` heights x
/// `LEFT_TIPS_PER_HEIGHT` hashes (64 x 8 x 32 bytes, about 16 KiB).
#[derive(Debug, Default)]
pub(crate) struct ReorgSwapObserver {
    left: BTreeMap<u64, LeftAt>,
}

/// Tips left at one height, and whether a return there was already WARNed.
#[derive(Debug, Default)]
struct LeftAt {
    hashes: Vec<Hash>,
    return_warned: bool,
}

impl ReorgSwapObserver {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Record one committed tip change from `old` to `new` that reverted
    /// `reverted` blocks, and report how to log and count it.
    pub(crate) fn observe(
        &mut self,
        old: (Hash, u64),
        new: (Hash, u64),
        reverted: u64,
    ) -> SwapReport {
        let (old_hash, old_height) = old;
        let (new_hash, new_height) = new;
        let depth = DepthBucket::of(reverted);
        let returned = depth.is_some()
            && self
                .left
                .get(&new_height)
                .is_some_and(|at| at.hashes.contains(&new_hash));
        let first_return = returned
            && self
                .left
                .get_mut(&new_height)
                .is_some_and(|at| !std::mem::replace(&mut at.return_warned, true));
        if depth.is_some() {
            self.remember_left(old_hash, old_height);
        }
        SwapReport {
            level: classify(reverted, old_height, new_height, first_return),
            depth,
            cross_height: depth.is_some() && old_height != new_height,
            returned,
            first_return,
        }
    }

    fn remember_left(&mut self, hash: Hash, height: u64) {
        let hashes = &mut self.left.entry(height).or_default().hashes;
        if !hashes.contains(&hash) {
            if hashes.len() >= LEFT_TIPS_PER_HEIGHT {
                hashes.remove(0);
            }
            hashes.push(hash);
        }
        while self.left.len() > LEFT_TIP_HEIGHTS {
            self.left.pop_first();
        }
    }

    #[cfg(test)]
    fn heights(&self) -> Vec<u64> {
        self.left.keys().copied().collect()
    }

    #[cfg(test)]
    fn left_at(&self, height: u64) -> Vec<Hash> {
        self.left
            .get(&height)
            .map(|at| at.hashes.clone())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> Hash {
        Hash::new([n; 32])
    }

    #[test]
    fn depth_one_same_height_swap_is_debug() {
        assert_eq!(classify(1, 100, 100, false), SwapLevel::Debug);
        let mut o = ReorgSwapObserver::new();
        let r = o.observe((h(1), 100), (h(2), 100), 1);
        assert_eq!(
            r,
            SwapReport {
                level: SwapLevel::Debug,
                depth: Some(DepthBucket::One),
                cross_height: false,
                returned: false,
                first_return: false,
            }
        );
    }

    #[test]
    fn depth_two_and_cross_height_swaps_are_info() {
        assert_eq!(classify(2, 100, 100, false), SwapLevel::Info);
        // depth 1 that lands one height higher (reverted 1, applied 2).
        assert_eq!(classify(1, 100, 101, false), SwapLevel::Info);
        let mut o = ReorgSwapObserver::new();
        let r = o.observe((h(1), 100), (h(2), 101), 1);
        assert_eq!(r.level, SwapLevel::Info);
        assert!(r.cross_height);
        assert_eq!(r.depth, Some(DepthBucket::One));
        let r = o.observe((h(3), 200), (h(4), 200), 2);
        assert_eq!(r.level, SwapLevel::Info);
        assert!(!r.cross_height);
        assert_eq!(r.depth, Some(DepthBucket::Two));
    }

    #[test]
    fn forward_step_is_info_and_not_a_swap() {
        assert_eq!(classify(0, 100, 105, false), SwapLevel::Info);
        let mut o = ReorgSwapObserver::new();
        let r = o.observe((h(1), 100), (h(2), 105), 0);
        assert_eq!(r.level, SwapLevel::Info);
        assert_eq!(r.depth, None);
        assert!(!r.cross_height, "a forward step is not a cross-height swap");
        assert!(o.heights().is_empty(), "nothing was left behind");
    }

    #[test]
    fn depth_three_or_more_is_warn() {
        assert_eq!(classify(3, 100, 100, false), SwapLevel::Warn);
        assert_eq!(classify(50, 100, 90, false), SwapLevel::Warn);
        let mut o = ReorgSwapObserver::new();
        let r = o.observe((h(1), 100), (h(2), 100), 3);
        assert_eq!(r.level, SwapLevel::Warn);
        assert_eq!(r.depth, Some(DepthBucket::ThreePlus));
        assert_eq!(DepthBucket::of(7).map(DepthBucket::label), Some("3+"));
    }

    #[test]
    fn return_to_a_left_tip_is_warn_even_at_depth_one() {
        assert_eq!(classify(1, 100, 100, true), SwapLevel::Warn);
        let mut o = ReorgSwapObserver::new();
        let first = o.observe((h(1), 100), (h(2), 100), 1);
        assert_eq!(first.level, SwapLevel::Debug);
        assert!(!first.returned);
        // A -> B -> A at height 100: the second swap is a flip-back.
        let back = o.observe((h(2), 100), (h(1), 100), 1);
        assert!(back.returned);
        assert!(back.first_return);
        assert_eq!(back.level, SwapLevel::Warn);
        // A third sibling C is not a return.
        let c = o.observe((h(1), 100), (h(3), 100), 1);
        assert!(!c.returned);
        assert_eq!(c.level, SwapLevel::Debug);
        // The same hash at a different height is not a return.
        let mut o = ReorgSwapObserver::new();
        o.observe((h(1), 100), (h(2), 100), 1);
        assert!(!o.observe((h(2), 101), (h(1), 101), 1).returned);
    }

    #[test]
    fn only_the_first_return_at_a_height_is_warn() {
        let mut o = ReorgSwapObserver::new();
        // A -> B (debug), B -> A (first return: WARN).
        assert_eq!(
            o.observe((h(1), 100), (h(2), 100), 1).level,
            SwapLevel::Debug
        );
        let first = o.observe((h(2), 100), (h(1), 100), 1);
        assert_eq!(first.level, SwapLevel::Warn);
        assert!(first.returned && first.first_return);
        // A and B keep trading places at 100: every later return is DEBUG
        // but still reported as a return (so it is counted).
        for (from, to) in [(1, 2), (2, 1), (1, 2), (2, 1)] {
            let r = o.observe((h(from), 100), (h(to), 100), 1);
            assert!(r.returned, "{from} -> {to} is a return");
            assert!(!r.first_return, "{from} -> {to} is not the first return");
            assert_eq!(r.level, SwapLevel::Debug, "{from} -> {to}");
        }
        // A later deep return at the same height is still WARN for its depth.
        let deep = o.observe((h(1), 100), (h(2), 100), 3);
        assert!(deep.returned && !deep.first_return);
        assert_eq!(deep.level, SwapLevel::Warn);
        // A first return at another height is WARN again.
        o.observe((h(5), 101), (h(6), 101), 1);
        let other = o.observe((h(6), 101), (h(5), 101), 1);
        assert!(other.first_return);
        assert_eq!(other.level, SwapLevel::Warn);
    }

    #[test]
    fn history_is_bounded_by_height_and_per_height() {
        let mut o = ReorgSwapObserver::new();
        let extra = 10u64;
        let total = u64::try_from(LEFT_TIP_HEIGHTS).expect("fits") + extra;
        for height in 0..total {
            o.observe((h(1), height), (h(2), height), 1);
        }
        let heights = o.heights();
        assert_eq!(heights.len(), LEFT_TIP_HEIGHTS);
        assert_eq!(heights.first().copied(), Some(extra), "lowest evicted");
        assert_eq!(heights.last().copied(), Some(total - 1));
        // An evicted height no longer reports a return.
        assert!(!o.observe((h(2), 0), (h(1), 0), 1).returned);

        // Per height: only the newest LEFT_TIPS_PER_HEIGHT left tips are kept.
        let mut o = ReorgSwapObserver::new();
        let n = u8::try_from(LEFT_TIPS_PER_HEIGHT).expect("fits") + 3;
        for i in 0..n {
            o.observe((h(i), 500), (h(200), 500), 1);
        }
        let kept = o.left_at(500);
        assert_eq!(kept.len(), LEFT_TIPS_PER_HEIGHT);
        assert!(!kept.contains(&h(0)), "oldest left tip dropped");
        assert!(kept.contains(&h(n - 1)), "newest left tip kept");
        // Leaving the same tip twice does not duplicate it.
        let mut o = ReorgSwapObserver::new();
        o.observe((h(1), 7), (h(2), 7), 1);
        o.observe((h(1), 7), (h(3), 7), 1);
        assert_eq!(o.left_at(7), vec![h(1)]);
    }

    #[test]
    fn drain_line_drops_only_the_depth_one_same_height_swap() {
        assert_eq!(drain_line_level(1, 1), SwapLevel::Debug);
        assert_eq!(drain_line_level(1, 2), SwapLevel::Info);
        assert_eq!(drain_line_level(2, 2), SwapLevel::Info);
        assert_eq!(drain_line_level(0, 3), SwapLevel::Info);
        assert_eq!(drain_line_level(5, 5), SwapLevel::Info);
    }
}
