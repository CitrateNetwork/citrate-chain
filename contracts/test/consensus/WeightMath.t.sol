// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {WeightMath as M} from "../../src/consensus/WeightMath.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";

/// @dev External wrapper so a revert inside the library is observable with vm.expectRevert.
contract WeightMathHarness {
    function stakeFactorQ(uint256 stake, uint256 sMin) external pure returns (uint256) {
        return M.stakeFactorQ(stake, sMin);
    }
}

/// @title WeightMathTest: the integer steps of IdentityWeight.tla, at the protocol Q16.16
/// @notice TOK1B CONS-S1 C1-1 part 1. Spec: specs/tla/tok1b/IdentityWeight.tla (chain#513,
///         P1-4 ruling): StakeFactor, Fleet, OwnerRawSpec, OwnerCap, PoolCap, UnitWeight.
///         TLC checks them at a small Q; this suite checks the same steps at Q = 2^16 with
///         the constants generated from economics/salt-economics.toml. BDD 04 F3. The golden
///         values in test_goldenVectors are the cross-language pin for node registry_sync
///         (C1-2): the Rust port must reproduce every one of them.
contract WeightMathTest is Test {
    uint256 internal constant Q = 65_536;
    uint256 internal constant S_MIN = 10_000 ether; // any positive grant size; f depends on stake / s_min only

    WeightMathHarness internal h;

    function setUp() public {
        h = new WeightMathHarness();
    }

    // ---- constants come from the generated library, not from this file ----

    function test_fixedPointIsQ16_16() public pure {
        assertEq(M.Q, Q, "Q16.16");
        assertEq(M.Q, 1 << E.WEIGHT_FLEET_Q_FRAC_BITS, "Q from salt-economics.toml");
    }

    // ---- F3 "Node weight from identity and stake" (INV-W1, INV-W2) ----

    function test_F3_stakeSMinGivesWeightOne() public pure {
        assertEq(M.stakeFactorQ(S_MIN, S_MIN), Q, "s_min -> 1");
    }

    function test_F3_stakeFourSMinGivesWeightTwo() public pure {
        assertEq(M.stakeFactorQ(4 * S_MIN, S_MIN), 2 * Q, "4 x s_min -> 2");
    }

    function test_F3_stakeHundredSMinStaysAtTwo() public pure {
        assertEq(M.stakeFactorQ(100 * S_MIN, S_MIN), 2 * Q, "100 x s_min -> still 2");
    }

    function test_stakeBelowSMinClampsToOne() public pure {
        assertEq(M.stakeFactorQ(0, S_MIN), Q, "f >= 1");
        assertEq(M.stakeFactorQ(S_MIN - 1, S_MIN), Q, "f >= 1 just below s_min");
    }

    function test_zeroSMinReverts() public {
        vm.expectRevert(M.ZeroMinStake.selector);
        h.stakeFactorQ(1, 0);
    }

    // INV-W2 / INV-W5 / INV-F2: f is in [1, 2] for every stake, monotone in stake.
    function testFuzz_stakeFactorBounded(uint256 stake, uint256 sMin) public pure {
        sMin = bound(sMin, 1, E.MAX_SUPPLY_GRAINS);
        stake = bound(stake, 0, E.MAX_SUPPLY_GRAINS);
        uint256 f = M.stakeFactorQ(stake, sMin);
        assertGe(f, E.WEIGHT_STAKE_FACTOR_MIN * Q, "f >= 1");
        assertLe(f, E.WEIGHT_STAKE_FACTOR_MAX * Q, "f <= 2");
        if (stake < E.MAX_SUPPLY_GRAINS) {
            assertLe(f, M.stakeFactorQ(stake + 1, sMin), "monotone in stake");
        }
    }

    // ---- integer square root ----

    function testFuzz_isqrtIsFloor(uint256 n) public pure {
        n = bound(n, 0, type(uint128).max);
        uint256 r = M.isqrt(n);
        assertLe(r * r, n, "r^2 <= n");
        assertGt((r + 1) * (r + 1), n, "(r+1)^2 > n");
    }

    function test_isqrtEdges() public pure {
        assertEq(M.isqrt(0), 0);
        assertEq(M.isqrt(1), 1);
        assertEq(M.isqrt(2), 1);
        assertEq(M.isqrt(3), 1);
        assertEq(M.isqrt(4), 2);
        assertEq(M.isqrt(type(uint256).max), type(uint128).max, "no overflow at the top");
    }

    // ---- F3 "Fleet weight is concave and capped" (INV-W3, INV-W4) ----

    function test_paperFleetConstant() public pure {
        // IdentityWeight.tla ASSUME FleetOf(10000, 100, 10) = 1090.
        assertEq(M.fleet(10_000), 1_090, "fleet(10,000) = 100 + 10 x isqrt(9,900)");
        assertEq(M.fleet(100), 100, "first 100 count fully");
        assertEq(M.fleet(0), 0);
    }

    function testFuzz_fleetMonotone(uint256 n) public pure {
        n = bound(n, 0, 10_000_000);
        assertLe(M.fleet(n), M.fleet(n + 1), "fleet never decreases as nodes are added");
    }

    /// OPEN FINDING (chain#513, IdentityWeight_fleet.negative.cfg): the formula as specified
    /// exceeds N for 88 values, 101 <= N <= 189 except N = 180 (fleet(101) = 110, the largest
    /// excess). Pinned here so a formula change is a deliberate edit of this test, the TLA spec
    /// and salt-economics.toml together.
    function test_openFinding_fleetExceedsNodesBelow190() public pure {
        assertEq(M.fleet(101), 110, "fleet(101) = 110 > 101 (open, owner ruling pending)");
        assertEq(M.fleet(189), 190, "fleet(189) = 190 > 189, the last excess");
        assertEq(M.fleet(180), 180, "fleet(180) = 180");
        uint256 exceeding;
        for (uint256 n; n <= 2_000; ++n) {
            if (M.fleet(n) > n) {
                ++exceeding;
                assertTrue(n >= 101 && n <= 189, "excess only inside 101..189");
            }
        }
        assertEq(exceeding, 88, "88 node counts exceed N");
    }

    function test_F3_largeFleetScenario() public pure {
        // X runs 10,000 verified nodes with 600 verified staff operators: min(1,090, 1,200).
        assertEq(M.ownerRawQ(10_000, 600), 1_090 * Q, "fleet bound binds");
        // 150 institutions -> 1% cap. With individual weight large enough, X keeps 1,090.
        uint256 wInd = 1_000_000 * Q;
        uint256[] memory raw = new uint256[](1);
        raw[0] = M.ownerRawQ(10_000, 600);
        uint256[] memory w = M.capAndScale(wInd, 150, raw);
        assertEq(w[0], 1_090 * Q, "under the 1% cap and the pool cap");
        _assertCaps(wInd, 150, raw, w);
    }

    // ---- F3 "A one-person company gets no more than its staff bound" (INV-W3, INV-W5) ----

    function test_F3_onePersonCompany() public pure {
        assertEq(M.ownerRawQ(500, 1), 2 * Q, "500 nodes, sole staff -> 2 x 1");
    }

    // ---- F3 "Splitting a fleet across companies adds no weight" (INV-W3, INV-W6) ----
    // TRIPWIRE: the staff bound is on the owner's aggregate. Summing per registration
    // (the pre-P1-4 rule, IdentityWeight_staff.negative.cfg) would credit 2 + 2.

    function test_F3_splitFleetAddsNoWeight() public pure {
        uint256 aggregate = M.ownerRawQ(500 + 500, 1);
        uint256 perRegistration = M.ownerRawQ(500, 1) + M.ownerRawQ(500, 1);
        assertEq(aggregate, 2 * Q, "owner aggregate: 2 x 1");
        assertGt(perRegistration, aggregate, "per-registration summing is the attack the aggregate closes");
    }

    function test_ownerWithoutStaffOrNodesIsZero() public pure {
        assertEq(M.ownerRawQ(1_000, 0), 0, "no staff, no weight");
        assertEq(M.ownerRawQ(0, 5), 0, "no nodes, no weight");
    }

    // ---- caps (INV-W4): per owner, pool, no redistribution ----

    function test_capTableFromEconomics() public pure {
        assertEq(M.capBps(0), 100);
        assertEq(M.capBps(199), 100);
        assertEq(M.capBps(200), 50);
        assertEq(M.capBps(999), 50);
        assertEq(M.capBps(1_000), 25);
    }

    function test_ownerCapClampsWithoutRedistribution() public pure {
        // W_ind = 10,000 Q, 3 institutions -> 1% cap = 100 Q per owner.
        uint256 wInd = 10_000 * Q;
        uint256[] memory raw = new uint256[](3);
        raw[0] = 1_090 * Q; // clamped to 100 Q
        raw[1] = 40 * Q;
        raw[2] = 2 * Q;
        uint256[] memory w = M.capAndScale(wInd, 3, raw);
        assertEq(w[0], 100 * Q, "clamped to the owner cap");
        assertEq(w[1], 40 * Q, "unchanged: the clamped weight is not handed to others");
        assertEq(w[2], 2 * Q, "unchanged");
        _assertCaps(wInd, 3, raw, w);
    }

    function test_poolCapScalesEveryOwnerDown() public pure {
        // W_ind = 300 Q -> pool cap = 300 x 2500 / 7500 = 100 Q; owner cap 1% = 3 Q.
        uint256 wInd = 300 * Q;
        uint256 n = 150;
        uint256[] memory raw = new uint256[](n);
        for (uint256 i; i < n; ++i) raw[i] = 2 * Q;
        uint256[] memory w = M.capAndScale(wInd, n, raw);
        // capped sum = 300 Q > 100 Q, so each owner gets floor(2Q x 100Q / 300Q).
        for (uint256 i; i < n; ++i) assertEq(w[i], (2 * Q * 100 * Q) / (300 * Q), "floor-scaled");
        _assertCaps(wInd, n, raw, w);
    }

    function testFuzz_capsHold(uint256 wIndUnits, uint256 nActive, uint256 seed) public pure {
        wIndUnits = bound(wIndUnits, 0, 2_000_000);
        nActive = bound(nActive, 1, 64);
        uint256 wInd = wIndUnits * Q + (seed % Q);
        uint256[] memory raw = new uint256[](nActive);
        for (uint256 i; i < nActive; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            raw[i] = M.ownerRawQ(r % 20_000, (r >> 64) % 700);
        }
        uint256[] memory w = M.capAndScale(wInd, nActive, raw);
        _assertCaps(wInd, nActive, raw, w);
    }

    /// INV_W4 of IdentityWeight.tla, on W_total = W_ind + W_inst.
    function _assertCaps(uint256 wInd, uint256 nActive, uint256[] memory raw, uint256[] memory w) internal pure {
        assertEq(w.length, raw.length, "one weight per owner");
        uint256 wInst;
        for (uint256 i; i < w.length; ++i) wInst += w[i];
        uint256 wTotal = wInd + wInst;
        for (uint256 i; i < w.length; ++i) {
            assertLe(w[i], raw[i], "never more than its own raw weight");
            assertLe(w[i] * 10_000, M.capBps(nActive) * wTotal, "owner <= cap x W_total");
        }
        assertLe(wInst * 10_000, E.WEIGHT_INSTITUTION_POOL_CAP_BPS * wTotal, "pool <= 25% of W_total");
    }

    // ---- staff share: institution weight spread over the owner's staff keys ----

    function test_staffShare() public pure {
        assertEq(M.staffShareQ(1_090 * Q, 600), (1_090 * Q) / 600, "floor share");
        assertEq(M.staffShareQ(5 * Q, 0), 0, "no staff, no share");
        assertLe(M.staffShareQ(M.ownerRawQ(10_000, 600), 600), 2 * Q, "per staff key <= 2");
    }

    // ---- golden vectors for the Rust port (C1-2) ----

    function test_goldenVectors() public pure {
        assertEq(M.stakeFactorQ(2 * S_MIN, S_MIN), 92_681, "sqrt(2) in Q16.16, floor");
        assertEq(M.stakeFactorQ(3 * S_MIN, S_MIN), 113_511, "sqrt(3) in Q16.16, floor");
        assertEq(M.stakeFactorQ((S_MIN * 3) / 2, S_MIN), 80_264, "sqrt(1.5) in Q16.16, floor");
        assertEq(M.fleet(101), 110);
        assertEq(M.fleet(1_000_100), 100 + 10 * 1_000);
        assertEq(M.ownerRawQ(10_000, 600), 71_434_240);
        assertEq(M.ownerCapQ(10_000 * Q, 3), 6_553_600);
        assertEq(M.poolCapQ(300 * Q), 6_553_600);
    }
    // ---- cross-language conformance digest (C1-2, gate g4-registry) ----
    // Solidity, the Rust port (core/consensus identity_weight) and a Python reference each
    // run the same keccak-seeded cases and fold every output into one digest. Equal pinned
    // digests mean the three agree on all 512 + 1,024 + 512 + 64-owner cases bit for bit.
    // Domain: every input fits in 128 bits, as every protocol value does (stake <= 1e27).

    bytes32 internal constant CONFORMANCE_DIGEST = 0x63098a40e4724b65e1913d5baa625a380f7f3b098894d9ed02cb2b1e482abdea;

    function _fold(uint256 acc, uint256 v) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(acc, v)));
    }

    function test_conformanceDigest() public pure {
        uint256 lo128 = type(uint128).max;
        uint256 acc;
        for (uint256 i; i < 512; ++i) {
            uint256 r = uint256(keccak256(abi.encode(uint256(1), i)));
            uint256 sMin = (r >> 128) % 1e24 + 1;
            uint256 stake = (r & lo128) % (5 * sMin + 1);
            acc = _fold(acc, M.stakeFactorQ(stake, sMin));
        }
        for (uint256 i; i < 512; ++i) {
            uint256 r = uint256(keccak256(abi.encode(uint256(2), i)));
            uint256 n = (r & lo128) % 1_000_000;
            acc = _fold(acc, M.fleet(n));
            acc = _fold(acc, M.ownerRawQ(n, (r >> 128) % 5_000));
        }
        for (uint256 i; i < 512; ++i) {
            uint256 r = uint256(keccak256(abi.encode(uint256(4), i)));
            acc = _fold(acc, M.isqrt(r & lo128));
        }
        for (uint256 i; i < 64; ++i) {
            uint256 r = uint256(keccak256(abi.encode(uint256(3), i)));
            uint256 lo = r & lo128;
            uint256 k = lo % 16 + 1;
            uint256[] memory raw = new uint256[](k);
            for (uint256 j; j < k; ++j) {
                uint256 rj = uint256(keccak256(abi.encode(r, j)));
                raw[j] = M.ownerRawQ((rj & lo128) % 20_000, (rj >> 128) % 700);
            }
            uint256[] memory w = M.capAndScale((r >> 128) % (2_000_000 * Q), (lo >> 64) % 1_500 + 1, raw);
            for (uint256 j; j < k; ++j) acc = _fold(acc, w[j]);
        }
        assertEq(bytes32(acc), CONFORMANCE_DIGEST, "Solidity = Python reference = Rust port");
    }
}
