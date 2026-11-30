// citrate/core/economics/src/identity_weight.rs
//
// TOK1B CONS-S1 C1-2: identity-weighted consensus weight, the Rust port of
// contracts/src/consensus/WeightMath.sol (C1-1) for node registry_sync.
//
// Every function is one operator of specs/tla/tok1b/IdentityWeight.tla (chain#513 with
// the owner's P1-4 ruling), in the same integer steps and order as the Solidity library,
// so contract and node derive byte-identical weights (gate g4-registry). Proof of that:
// the test `conformance_digest` folds the outputs of a keccak-seeded case set exactly as
// contracts/test/consensus/WeightMath.t.sol test_conformanceDigest does, and both pin
// the same digest (a Python reference produced it first). Constants come only from
// `crate::generated` (economics/salt-economics.toml).
//
// Domain: u128. Every protocol input fits: stake <= MAX_SUPPLY = 1e27 grains, and the
// largest intermediate, min(stake, 4 x s_min) x Q^2 <= 4e27 x 2^32 < 2^128. Out-of-domain
// input is an error, never a wrapped value (PANIC-S1: no panics, no silent overflow).

use crate::generated as g;

/// Q16.16: Q is weight 1.
pub const Q: u128 = 1 << g::WEIGHT_FLEET_Q_FRAC_BITS;
const BPS: u128 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeightError {
    /// s_min must be positive (WeightMath.ZeroMinStake).
    ZeroMinStake,
    /// An intermediate left the u128 domain.
    Overflow,
    /// A token names an owner index outside the owner list.
    BadOwnerIndex,
}

fn mul(a: u128, b: u128) -> Result<u128, WeightError> {
    a.checked_mul(b).ok_or(WeightError::Overflow)
}

fn add(a: u128, b: u128) -> Result<u128, WeightError> {
    a.checked_add(b).ok_or(WeightError::Overflow)
}

/// floor(sqrt(n)).
pub fn isqrt(n: u128) -> u128 {
    n.isqrt()
}

/// f(stake) = clamp(isqrt(min(stake, 4 x s_min) x Q^2 / s_min), Q, 2Q) (spec StakeFactor).
pub fn stake_factor_q(stake: u128, s_min: u128) -> Result<u128, WeightError> {
    if s_min == 0 {
        return Err(WeightError::ZeroMinStake);
    }
    let cap_stake = mul(g::WEIGHT_STAKE_FACTOR_MAX_AT_MULTIPLE, s_min)?;
    let sc = stake.min(cap_stake);
    let radicand = mul(mul(sc, Q)?, Q)?
        .checked_div(s_min)
        .ok_or(WeightError::ZeroMinStake)?;
    let r = isqrt(radicand);
    let lo = mul(g::WEIGHT_STAKE_FACTOR_MIN, Q)?;
    let hi = mul(g::WEIGHT_STAKE_FACTOR_MAX, Q)?;
    Ok(r.clamp(lo, hi))
}

/// fleet(N) = N for N <= 100, else 100 + 10 x isqrt(N - 100) (spec Fleet).
pub fn fleet(n: u128) -> Result<u128, WeightError> {
    let full = g::WEIGHT_FLEET_FULL_COUNT_NODES;
    match n.checked_sub(full) {
        Some(extra) if extra > 0 => add(full, mul(g::WEIGHT_FLEET_SQRT_COEFFICIENT, isqrt(extra))?),
        _ => Ok(n),
    }
}

/// min(fleet(N_O), 2 x S_O) x Q on the beneficial owner's aggregate (spec OwnerRawSpec).
pub fn owner_raw_q(nodes: u128, staff: u128) -> Result<u128, WeightError> {
    let f = fleet(nodes)?;
    let s = mul(g::WEIGHT_FLEET_STAFF_MULTIPLIER, staff)?;
    mul(f.min(s), Q)
}

/// Owner cap in bps by the number of active institutions (generated INSTITUTION_CAPS).
pub fn cap_bps(n_active_institutions: u128) -> u128 {
    g::INSTITUTION_CAPS
        .iter()
        .rev()
        .find(|(min_inst, _)| n_active_institutions >= *min_inst)
        .map_or(0, |(_, bps)| *bps)
}

/// cap(n) x W_ind / 10000 (spec OwnerCap).
pub fn owner_cap_q(w_ind_q: u128, n_active: u128) -> Result<u128, WeightError> {
    mul(cap_bps(n_active), w_ind_q)?
        .checked_div(BPS)
        .ok_or(WeightError::Overflow)
}

/// W_ind x 2500 / 7500 (spec PoolCap).
pub fn pool_cap_q(w_ind_q: u128) -> Result<u128, WeightError> {
    let p = g::WEIGHT_INSTITUTION_POOL_CAP_BPS;
    let den = BPS.checked_sub(p).ok_or(WeightError::Overflow)?;
    mul(w_ind_q, p)?
        .checked_div(den)
        .ok_or(WeightError::Overflow)
}

/// Clamp every owner to the owner cap, then floor-scale by poolCap / sum when the sum exceeds
/// the pool cap; clamped weight is never redistributed (spec UnitWeight; WeightMath.capAndScale).
pub fn cap_and_scale(w_ind_q: u128, n_active: u128, raw_q: &[u128]) -> Result<Vec<u128>, WeightError> {
    let cap = owner_cap_q(w_ind_q, n_active)?;
    let pool = pool_cap_q(w_ind_q)?;
    let clamped: Vec<u128> = raw_q.iter().map(|r| (*r).min(cap)).collect();
    let sum = clamped.iter().try_fold(0u128, |acc, c| add(acc, *c))?;
    if sum <= pool {
        return Ok(clamped);
    }
    // sum > pool >= 0, so sum > 0.
    clamped
        .iter()
        .map(|c| mul(*c, pool)?.checked_div(sum).ok_or(WeightError::Overflow))
        .collect()
}

/// An owner's weight spread evenly over its counted staff keys (floor; WeightMath.staffShareQ).
pub fn staff_share_q(owner_weight_q: u128, staff_count: u128) -> u128 {
    owner_weight_q.checked_div(staff_count).unwrap_or(0)
}

/// One token as registry_sync reads it from ValidatorRegistryV2.tokenSnapshot plus
/// isCountedStaff / staffOf (data source: the registry contract at the snapshot block).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenInput {
    pub token_id: u128,
    /// individualWeight(tokenId), Q16.16.
    pub individual_q: u128,
    /// Index into the owner list when the token is counted staff of that owner's institution.
    pub counted_staff_of: Option<usize>,
}

/// One beneficial owner as read from ValidatorRegistryV2.ownerSnapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerInput {
    /// ownerRaw(owner) = min(fleet(N_O), 2 x S_O) x Q.
    pub raw_q: u128,
    /// S_O, counted staff.
    pub staff: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusWeights {
    /// Per token, same order as the input: individual weight + staff share.
    pub token_q: Vec<u128>,
    /// Per owner, same order as the input: capped and scaled institution weight.
    pub owner_q: Vec<u128>,
    pub w_ind_q: u128,
    pub w_inst_q: u128,
}

/// The reference aggregation of ValidatorRegistryV2.computeWeights, step for step.
pub fn compute_consensus_weights(
    tokens: &[TokenInput],
    owners: &[OwnerInput],
    n_active_institutions: u128,
) -> Result<ConsensusWeights, WeightError> {
    let w_ind_q = tokens.iter().try_fold(0u128, |acc, t| add(acc, t.individual_q))?;
    let raw: Vec<u128> = owners.iter().map(|o| o.raw_q).collect();
    let owner_q = cap_and_scale(w_ind_q, n_active_institutions, &raw)?;
    let w_inst_q = owner_q.iter().try_fold(0u128, |acc, w| add(acc, *w))?;
    let token_q = tokens
        .iter()
        .map(|t| match t.counted_staff_of {
            None => Ok(t.individual_q),
            Some(j) => {
                let w = owner_q.get(j).ok_or(WeightError::BadOwnerIndex)?;
                let s = owners.get(j).ok_or(WeightError::BadOwnerIndex)?.staff;
                add(t.individual_q, staff_share_q(*w, s))
            }
        })
        .collect::<Result<Vec<u128>, WeightError>>()?;
    Ok(ConsensusWeights {
        token_q,
        owner_q,
        w_ind_q,
        w_inst_q,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest, Keccak256};

    fn word(v: u128) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[16..].copy_from_slice(&v.to_be_bytes());
        w
    }

    fn keccak_words(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let mut h = Keccak256::new();
        h.update(a);
        h.update(b);
        h.finalize().into()
    }

    /// keccak256(abi.encode(acc, v)).
    fn fold(acc: &[u8; 32], v: u128) -> [u8; 32] {
        keccak_words(acc, &word(v))
    }

    /// The two halves of a 256-bit word: (high 128 bits, low 128 bits).
    fn halves(r: &[u8; 32]) -> (u128, u128) {
        let mut hi = [0u8; 16];
        let mut lo = [0u8; 16];
        hi.copy_from_slice(&r[..16]);
        lo.copy_from_slice(&r[16..]);
        (u128::from_be_bytes(hi), u128::from_be_bytes(lo))
    }

    /// Cross-language conformance digest; see contracts/test/consensus/WeightMath.t.sol
    /// test_conformanceDigest for the case definitions this mirrors step for step.
    fn conformance_digest() -> Result<[u8; 32], WeightError> {
        let mut acc = [0u8; 32];
        let seed = |tag: u128, i: u128| keccak_words(&word(tag), &word(i));
        for i in 0..512u128 {
            let (hi, lo) = halves(&seed(1, i));
            let s_min = add(hi % 1_000_000_000_000_000_000_000_000, 1)?;
            let stake = lo % add(mul(5, s_min)?, 1)?;
            acc = fold(&acc, stake_factor_q(stake, s_min)?);
        }
        for i in 0..512u128 {
            let (hi, lo) = halves(&seed(2, i));
            let n = lo % 1_000_000;
            acc = fold(&acc, fleet(n)?);
            acc = fold(&acc, owner_raw_q(n, hi % 5_000)?);
        }
        for i in 0..512u128 {
            let (_, lo) = halves(&seed(4, i));
            acc = fold(&acc, isqrt(lo));
        }
        for i in 0..64u128 {
            let r = seed(3, i);
            let (hi, lo) = halves(&r);
            let k = add(lo % 16, 1)?;
            let mut raw = Vec::new();
            for j in 0..k {
                let (hj, lj) = halves(&keccak_words(&r, &word(j)));
                raw.push(owner_raw_q(lj % 20_000, hj % 700)?);
            }
            let w_ind = hi % mul(2_000_000, Q)?;
            let n_active = add((lo >> 64) % 1_500, 1)?;
            for w in cap_and_scale(w_ind, n_active, &raw)? {
                acc = fold(&acc, w);
            }
        }
        Ok(acc)
    }


    const S_MIN: u128 = 10_000 * 1_000_000_000_000_000_000;

    /// The digest pinned in WeightMath.t.sol CONFORMANCE_DIGEST.
    const CONFORMANCE_DIGEST: &str = "63098a40e4724b65e1913d5baa625a380f7f3b098894d9ed02cb2b1e482abdea";

    fn hex(b: &[u8; 32]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn digest_matches_solidity_and_python() {
        let d = conformance_digest().expect("every case is in the u128 domain");
        assert_eq!(hex(&d), CONFORMANCE_DIGEST, "Rust port = WeightMath.sol = Python reference");
    }

    #[test]
    fn golden_vectors_match_weightmath_t_sol() {
        assert_eq!(Q, 65_536);
        assert_eq!(stake_factor_q(S_MIN, S_MIN), Ok(Q));
        assert_eq!(stake_factor_q(4 * S_MIN, S_MIN), Ok(2 * Q));
        assert_eq!(stake_factor_q(100 * S_MIN, S_MIN), Ok(2 * Q));
        assert_eq!(stake_factor_q(0, S_MIN), Ok(Q));
        assert_eq!(stake_factor_q(2 * S_MIN, S_MIN), Ok(92_681));
        assert_eq!(stake_factor_q(3 * S_MIN, S_MIN), Ok(113_511));
        assert_eq!(stake_factor_q(S_MIN * 3 / 2, S_MIN), Ok(80_264));
        assert_eq!(fleet(10_000), Ok(1_090));
        assert_eq!(fleet(101), Ok(110));
        assert_eq!(fleet(1_000_100), Ok(10_100));
        assert_eq!(owner_raw_q(10_000, 600), Ok(71_434_240));
        assert_eq!(owner_raw_q(500, 1), Ok(2 * Q));
        assert_eq!(owner_cap_q(10_000 * Q, 3), Ok(6_553_600));
        assert_eq!(pool_cap_q(300 * Q), Ok(6_553_600));
        assert_eq!((cap_bps(199), cap_bps(200), cap_bps(1_000)), (100, 50, 25));
        assert_eq!(staff_share_q(5 * Q, 0), 0);
    }

    #[test]
    fn zero_min_stake_is_an_error() {
        assert_eq!(stake_factor_q(1, 0), Err(WeightError::ZeroMinStake));
    }

    #[test]
    fn protocol_domain_does_not_overflow() {
        let max_supply: u128 = 1_000_000_000 * 1_000_000_000_000_000_000;
        assert_eq!(stake_factor_q(max_supply, max_supply), Ok(Q));
        assert_eq!(stake_factor_q(max_supply, 1), Ok(2 * Q));
    }

    #[test]
    fn pool_cap_scales_without_redistribution() {
        let w = cap_and_scale(300 * Q, 150, &vec![2 * Q; 150]).expect("in domain");
        assert!(w.iter().all(|x| *x == (2 * Q * 100 * Q) / (300 * Q)));
        let w = cap_and_scale(10_000 * Q, 3, &[1_090 * Q, 40 * Q, 2 * Q]).expect("in domain");
        assert_eq!(w, vec![100 * Q, 40 * Q, 2 * Q]);
    }

    proptest::proptest! {
        // INV-W2 / INV-F2: f in [1, 2], monotone in stake.
        #[test]
        fn stake_factor_bounded(stake in 0u128..=1_000_000_000_000_000_000_000_000_000, s_min in 1u128..=1_000_000_000_000_000_000_000_000_000) {
            let f = stake_factor_q(stake, s_min).expect("in domain");
            proptest::prop_assert!((Q..=2 * Q).contains(&f));
            proptest::prop_assert!(f <= stake_factor_q(stake + 1, s_min).expect("in domain"));
        }

        // INV-W4 on W_total = W_ind + W_inst.
        #[test]
        fn caps_hold(w_ind in 0u128..2_000_000 * Q, n_active in 1u128..1_500, owners in proptest::collection::vec((0u128..20_000, 0u128..700), 1..32)) {
            let raw: Vec<u128> = owners.iter().map(|(n, s)| owner_raw_q(*n, *s).expect("in domain")).collect();
            let w = cap_and_scale(w_ind, n_active, &raw).expect("in domain");
            let w_inst: u128 = w.iter().sum();
            let total = w_ind + w_inst;
            for (wi, ri) in w.iter().zip(&raw) {
                proptest::prop_assert!(wi <= ri);
                proptest::prop_assert!(wi * 10_000 <= cap_bps(n_active) * total);
            }
            proptest::prop_assert!(w_inst * 10_000 <= g::WEIGHT_INSTITUTION_POOL_CAP_BPS * total);
        }
    }
}
