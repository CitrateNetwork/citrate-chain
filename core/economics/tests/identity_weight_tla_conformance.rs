//! TOK1B CONS-S1 C1-2: trace conformance of the identity-weight computation with
//! `specs/tla/tok1b/IdentityWeight.tla` (chain#513, owner P1-4 ruling).
//!
//! Seeded random walks drive a shadow of the TLA+ state through the spec's actions
//! (`AddNode`, `RemoveNode`, `SetSelfStake`, `Prove`, `Revoke`, `Tick`). After every step
//! the shadow is turned into the inputs `registry_sync` reads from ValidatorRegistryV2
//! (`individualWeight`, `ownerRaw`, `isCountedStaff`, `nActiveInstitutions`, with the
//! contract's semantics: `isLive` is false from the revocation on, `attestedUntil` is the
//! proof epoch plus D), the real `compute_consensus_weights` runs, and the spec's invariants
//! are checked on its output: INV_W1, INV_W2, INV_W3, INV_W4, INV_W5, INV_W5_StaffOnce, INV_I7.
//! Two mutation runs mirror the spec's negative configs and must find a counterexample:
//! `IdentityWeight_staffonce.negative.cfg` (no one-staff-binding guard) and
//! `IdentityWeight_staff.negative.cfg` (staff bound and fleet per registration, summed).

// The spec indexes persons, registrations and owners by number across several arrays at
// once; index loops keep the shadow a literal transcription of the TLA+ quantifiers.
#![allow(clippy::needless_range_loop)]

use citrate_economics::identity_weight::{
    cap_bps, compute_consensus_weights, owner_raw_q, stake_factor_q, OwnerInput, TokenInput, Q,
};

// Small model, as in IdentityWeight.cfg: 4 persons, 3 registrations with registrations 0
// and 1 under one beneficial owner (the fleet-split surface), 9 nodes, D = 2 epochs.
const PERSONS: usize = 4;
const INSTS: usize = 3;
const BEN_OWNER: [usize; INSTS] = [0, 0, 1];
const OWNERS: usize = 2;
const NODES: usize = 9;
const D: i64 = 2;
const S_MIN: u128 = 1_000;
const STAKES: [u128; 5] = [0, 1_000, 2_000, 4_000, 100_000];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hw {
    Own,
    Inst(usize),
}

#[derive(Clone)]
struct Spec {
    now: i64,
    op: [Option<usize>; NODES],
    hw: [Hw; NODES],
    self_stake: [u128; PERSONS],
    proof_at: [i64; PERSONS],
    revoked_at: [i64; PERSONS],
}

#[derive(Clone, Copy)]
struct Mode {
    staff_unique: bool,
    aggregate_per_owner: bool,
}

const DESIGN: Mode = Mode {
    staff_unique: true,
    aggregate_per_owner: true,
};

struct Rng(u64);

impl Rng {
    // splitmix64
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

impl Spec {
    fn init(rng: &mut Rng) -> Self {
        let mut self_stake = [0; PERSONS];
        for s in self_stake.iter_mut() {
            *s = STAKES[rng.below(STAKES.len())];
        }
        Spec {
            now: 0,
            op: [None; NODES],
            hw: [Hw::Own; NODES],
            self_stake,
            proof_at: [-1; PERSONS],
            revoked_at: [-1; PERSONS],
        }
    }

    /// One enabled action of the spec's Next, chosen at random. Disabled choices are stutters.
    fn step(&mut self, rng: &mut Rng, mode: Mode) {
        match rng.below(6) {
            0 => {
                // AddNode(n, k, h), with the StaffUnique guard of the design.
                let (n, k) = (rng.below(NODES), rng.below(PERSONS));
                let h = match rng.below(INSTS + 1) {
                    0 => Hw::Own,
                    i => Hw::Inst(i - 1),
                };
                if self.op[n].is_some() {
                    return;
                }
                if let (true, Hw::Inst(i)) = (mode.staff_unique, h) {
                    let elsewhere = (0..NODES).any(|m| {
                        self.op[m] == Some(k) && matches!(self.hw[m], Hw::Inst(j) if j != i)
                    });
                    if elsewhere {
                        return;
                    }
                }
                self.op[n] = Some(k);
                self.hw[n] = h;
            }
            1 => {
                let n = rng.below(NODES);
                self.op[n] = None;
                self.hw[n] = Hw::Own;
            }
            2 => {
                let k = rng.below(PERSONS);
                self.self_stake[k] = STAKES[rng.below(STAKES.len())];
            }
            3 => {
                let k = rng.below(PERSONS);
                if self.revoked_at[k] == -1 {
                    self.proof_at[k] = self.now;
                }
            }
            4 => {
                let k = rng.below(PERSONS);
                if self.revoked_at[k] == -1 {
                    self.revoked_at[k] = self.now;
                }
            }
            _ => self.now += 1,
        }
    }

    /// Contract semantics: isLive(k) && attestedUntil(k) >= now, attestedUntil = proof + D.
    fn attested(&self, k: usize) -> bool {
        self.revoked_at[k] == -1 && self.proof_at[k] >= 0 && self.now <= self.proof_at[k] + D
    }

    fn own_nodes(&self, k: usize) -> usize {
        (0..NODES).filter(|&n| self.op[n] == Some(k) && self.hw[n] == Hw::Own).count()
    }

    fn inst_nodes(&self, i: usize) -> usize {
        (0..NODES).filter(|&n| self.op[n].is_some() && self.hw[n] == Hw::Inst(i)).count()
    }

    /// Distinct counted staff of registration i (spec Staff(i)).
    fn staff_of(&self, i: usize) -> Vec<usize> {
        (0..PERSONS)
            .filter(|&k| {
                self.attested(k) && (0..NODES).any(|n| self.op[n] == Some(k) && self.hw[n] == Hw::Inst(i))
            })
            .collect()
    }

    fn individual(&self, k: usize) -> u128 {
        if self.own_nodes(k) > 0 && self.attested(k) {
            stake_factor_q(self.self_stake[k], S_MIN).expect("in domain")
        } else {
            0
        }
    }

    /// OwnerRawSpec(o): fleet and staff bound on the owner's aggregate.
    fn owner_raw_spec(&self, o: usize) -> u128 {
        let insts: Vec<usize> = (0..INSTS).filter(|&i| BEN_OWNER[i] == o).collect();
        let n: usize = insts.iter().map(|&i| self.inst_nodes(i)).sum();
        let mut staff: Vec<usize> = insts.iter().flat_map(|&i| self.staff_of(i)).collect();
        staff.sort_unstable();
        staff.dedup();
        owner_raw_q(n as u128, staff.len() as u128).expect("in domain")
    }

    /// The registry inputs registry_sync would read, under the given aggregation mode.
    fn registry_inputs(&self, mode: Mode) -> (Vec<TokenInput>, Vec<OwnerInput>, u128) {
        let owners: Vec<OwnerInput> = (0..OWNERS)
            .map(|o| {
                let insts: Vec<usize> = (0..INSTS).filter(|&i| BEN_OWNER[i] == o).collect();
                let mut staff: Vec<usize> = insts.iter().flat_map(|&i| self.staff_of(i)).collect();
                staff.sort_unstable();
                staff.dedup();
                let raw_q = if mode.aggregate_per_owner {
                    self.owner_raw_spec(o)
                } else {
                    insts
                        .iter()
                        .map(|&i| {
                            owner_raw_q(self.inst_nodes(i) as u128, self.staff_of(i).len() as u128)
                                .expect("in domain")
                        })
                        .sum()
                };
                OwnerInput {
                    raw_q,
                    staff: staff.len() as u128,
                }
            })
            .collect();
        let tokens: Vec<TokenInput> = (0..PERSONS)
            .map(|k| TokenInput {
                token_id: k as u128 + 1,
                individual_q: self.individual(k),
                counted_staff_of: (0..INSTS)
                    .find(|&i| self.staff_of(i).contains(&k))
                    .map(|i| BEN_OWNER[i]),
            })
            .collect();
        let n_active = (0..INSTS).filter(|&i| self.inst_nodes(i) > 0).count() as u128;
        (tokens, owners, n_active)
    }

    /// Every invariant of IdentityWeight.tla on the real computation. Err names the first
    /// violated invariant.
    fn check(&self, mode: Mode) -> Result<(), &'static str> {
        let (tokens, owners, n_active) = self.registry_inputs(mode);
        let w = compute_consensus_weights(&tokens, &owners, n_active).expect("in domain");
        let total = w.w_ind_q + w.w_inst_q;
        for k in 0..PERSONS {
            let ind = tokens[k].individual_q;
            let fresh = self.proof_at[k] >= 0
                && self.now - self.proof_at[k] <= D
                && (self.revoked_at[k] == -1 || self.proof_at[k] < self.revoked_at[k]);
            if ind > 0 && !fresh {
                return Err("INV_W1");
            }
            if !(ind == 0 || (Q..=2 * Q).contains(&ind)) {
                return Err("INV_W2");
            }
            if self.attested(k) && self.own_nodes(k) > 0 && ind < Q {
                return Err("INV_W2");
            }
            if ind > 2 * Q || w.token_q[k] > ind + 2 * Q {
                return Err("INV_W5");
            }
            let insts = (0..INSTS).filter(|&i| self.staff_of(i).contains(&k)).count();
            if insts > 1 {
                return Err("INV_W5_StaffOnce");
            }
            if self.revoked_at[k] != -1 && self.now > self.revoked_at[k] + D && ind != 0 {
                return Err("INV_I7");
            }
        }
        for o in 0..OWNERS {
            if owners[o].raw_q != self.owner_raw_spec(o) {
                return Err("INV_W3");
            }
            if w.owner_q[o] > owners[o].raw_q || w.owner_q[o] * 10_000 > cap_bps(n_active) * total {
                return Err("INV_W4");
            }
        }
        if w.w_inst_q * 10_000 > 2_500 * total {
            return Err("INV_W4");
        }
        Ok(())
    }
}

/// Run `walks` seeded walks of `depth` steps; return the first violation, if any.
fn explore(mode: Mode, walks: u64, depth: usize) -> Option<(u64, usize, &'static str)> {
    for seed in 0..walks {
        let mut rng = Rng(seed);
        let mut s = Spec::init(&mut rng);
        for step in 0..depth {
            s.step(&mut rng, mode);
            if let Err(inv) = s.check(mode) {
                return Some((seed, step, inv));
            }
        }
    }
    None
}

#[test]
fn design_satisfies_every_identity_weight_invariant() {
    assert_eq!(explore(DESIGN, 2_000, 80), None, "IdentityWeight.cfg: pass");
}

#[test]
fn negative_staffonce_no_guard_is_caught() {
    let mode = Mode {
        staff_unique: false,
        ..DESIGN
    };
    let found = explore(mode, 2_000, 80).expect("IdentityWeight_staffonce.negative.cfg: a counterexample exists");
    assert_eq!(found.2, "INV_W5_StaffOnce");
}

#[test]
fn negative_per_registration_staff_bound_is_caught() {
    let mode = Mode {
        aggregate_per_owner: false,
        ..DESIGN
    };
    let found = explore(mode, 2_000, 80).expect("IdentityWeight_staff.negative.cfg: a counterexample exists");
    assert_eq!(found.2, "INV_W3");
}
