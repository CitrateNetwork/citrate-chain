// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {SaltEconomics as E} from "../lib/SaltEconomics.sol";

/// @title WeightMath: identity-weighted consensus weight, integer steps (TOK1B CONS-S1 C1-1)
/// @notice The pure arithmetic of ValidatorRegistryV2. Every function is the Solidity form of
///         one operator in specs/tla/tok1b/IdentityWeight.tla (chain#513, owner P1-4 ruling):
///           stakeFactorQ  = StakeFactor   (INV-W2, INV-F2)
///           fleet         = Fleet         (INV-W3)
///           ownerRawQ     = OwnerRawSpec  (INV-W3, on the beneficial owner's aggregate)
///           ownerCapQ     = OwnerCap      (INV-W4)
///           poolCapQ      = PoolCap       (INV-W4)
///           capAndScale   = UnitWeight    (INV-W4, no redistribution)
///         Constants come only from SaltEconomics (generated from economics/salt-economics.toml).
///         Weights are Q16.16: Q = 2^16 is weight 1.
/// @dev Node registry_sync (C1-2) ports these steps to Rust and must reproduce the golden
///      vectors in test/consensus/WeightMath.t.sol bit for bit, so keep every step a plain
///      integer operation with floor division, in this order. Owner rulings 2026-11-30 05:20Z:
///      both caps apply to individual weight W_ind; fleet(N) <= N; n_inst counts institutions
///      with at least one live node.
library WeightMath {
    /// @notice The grant size s_min must be positive: it is the divisor of the stake factor.
    error ZeroMinStake();

    uint256 internal constant Q = 1 << E.WEIGHT_FLEET_Q_FRAC_BITS;
    uint256 internal constant BPS = 10_000;

    /// @notice floor(sqrt(n)) for every uint256 (Babylonian iteration from n, which only
    ///         decreases, so it never overflows).
    function isqrt(uint256 n) internal pure returns (uint256 x) {
        if (n == 0) return 0;
        x = n;
        uint256 y = (x >> 1) + (x & 1); // ceil(x / 2) without the x + 1 overflow
        while (y < x) {
            x = y;
            y = (x + n / x) >> 1;
        }
    }

    /// @notice f(stake) = clamp(sqrt(stake / s_min), 1, 2) in Q16.16. Stake above
    ///         WEIGHT_STAKE_FACTOR_MAX_AT_MULTIPLE x s_min is clamped first, so the radicand
    ///         stays bounded (IdentityWeight.tla StakeFactor).
    function stakeFactorQ(uint256 stake, uint256 sMin) internal pure returns (uint256) {
        if (sMin == 0) revert ZeroMinStake();
        uint256 capStake = E.WEIGHT_STAKE_FACTOR_MAX_AT_MULTIPLE * sMin;
        uint256 sc = stake < capStake ? stake : capStake;
        uint256 r = isqrt((sc * Q * Q) / sMin);
        uint256 lo = E.WEIGHT_STAKE_FACTOR_MIN * Q;
        uint256 hi = E.WEIGHT_STAKE_FACTOR_MAX * Q;
        if (r < lo) return lo;
        if (r > hi) return hi;
        return r;
    }

    /// @notice fleet(N) = min(N, 100 + 10 x isqrt(N - 100)) for N > 100, else N (whole nodes;
    ///         owner ruling 2026-11-30 05:20Z: a fleet never counts more than its nodes).
    function fleet(uint256 n) internal pure returns (uint256) {
        uint256 full = E.WEIGHT_FLEET_FULL_COUNT_NODES;
        if (n <= full) return n;
        uint256 f = full + E.WEIGHT_FLEET_SQRT_COEFFICIENT * isqrt(n - full);
        return f < n ? f : n;
    }

    /// @notice A beneficial owner's raw institution weight, min(fleet(N_O), 2 x S_O) x Q, where
    ///         N_O counts live nodes on the hardware of every institution the owner holds and
    ///         S_O the distinct attested staff operators across them. The caller aggregates;
    ///         passing one registration's counts is the pre-P1-4 rule the spec refuses.
    function ownerRawQ(uint256 nodes, uint256 staff) internal pure returns (uint256) {
        uint256 f = fleet(nodes);
        uint256 s = E.WEIGHT_FLEET_STAFF_MULTIPLIER * staff;
        return (f < s ? f : s) * Q;
    }

    /// @notice Owner cap in bps, by the number of institutions with at least one live node.
    function capBps(uint256 nActiveInstitutions) internal pure returns (uint256) {
        return E.institutionCapBps(nActiveInstitutions);
    }

    /// @notice ownerCap = cap(n) x W_ind / 10000 (floor).
    function ownerCapQ(uint256 wIndQ, uint256 nActiveInstitutions) internal pure returns (uint256) {
        return (capBps(nActiveInstitutions) * wIndQ) / BPS;
    }

    /// @notice poolCap = W_ind x 2500 / 7500 (floor), so the pool is at most 25% of W_total.
    function poolCapQ(uint256 wIndQ) internal pure returns (uint256) {
        uint256 p = E.WEIGHT_INSTITUTION_POOL_CAP_BPS;
        return (wIndQ * p) / (BPS - p);
    }

    /// @notice Final institution weight per beneficial owner: clamp each owner's raw weight
    ///         to the owner cap; if the clamped sum exceeds the pool cap, scale every owner by
    ///         poolCap / sum (floor). Clamped weight is never handed to another owner.
    /// @param wIndQ   total individual weight W_ind
    /// @param nActive institutions with at least one live node
    /// @param rawQ    ownerRawQ of every beneficial owner, in any fixed order
    /// @return w      weight of each owner, same order as rawQ
    function capAndScale(uint256 wIndQ, uint256 nActive, uint256[] memory rawQ)
        internal
        pure
        returns (uint256[] memory w)
    {
        uint256 cap = ownerCapQ(wIndQ, nActive);
        uint256 pool = poolCapQ(wIndQ);
        uint256 len = rawQ.length;
        w = new uint256[](len);
        uint256 sum = 0;
        for (uint256 i; i < len; ++i) {
            uint256 c = rawQ[i] < cap ? rawQ[i] : cap;
            w[i] = c;
            sum += c;
        }
        if (sum > pool) {
            for (uint256 i; i < len; ++i) {
                w[i] = (w[i] * pool) / sum;
            }
        }
    }

    /// @notice An owner's institution weight spread evenly over its attested staff keys
    ///         (floor; the remainder is dropped, never redistributed). Each share is at most
    ///         2 x Q because ownerRawQ <= 2 x S_O x Q.
    function staffShareQ(uint256 ownerWeightQ, uint256 staffCount) internal pure returns (uint256) {
        if (staffCount == 0) return 0;
        return ownerWeightQ / staffCount;
    }
}
