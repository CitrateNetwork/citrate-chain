// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {StakingTiers} from "../../src/econ/StakingTiers.sol";

/// @dev Test fixture: a staker that re-enters on payment.
contract ReenteringStaker {
    StakingTiers internal s;
    uint256 internal id;

    constructor(StakingTiers s_) {
        s = s_;
    }

    function open() external payable {
        id = s.stake{value: msg.value}(0);
    }

    function exit() external {
        s.unstake(id);
    }

    receive() external payable {
        s.claim(id);
    }
}

/// @title StakingTiersTest: TOK1B ECON-S2 E2-3 (INV-F5, INV-F2; paper G.4)
contract StakingTiersTest is Test {
    // Stream length for the tests; a constructor input until the owner fixes
    // staking.reward_period_seconds.
    uint256 internal constant PERIOD = 7 days;
    // Streaming floors the rate and the 1e18 accumulator; the undistributed remainder is
    // carried, never lost or overpaid. Tolerance: 1e-12 of the amount.
    uint256 internal constant REL = 1e6;
    StakingTiers internal s;
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal router = makeAddr("router");
    uint256 internal unit;

    function setUp() public {
        s = new StakingTiers(PERIOD);
        // Amounts as fractions of the generated supply (SALT SUPPLY SCALE).
        unit = E.MAX_SUPPLY_GRAINS / 1_000_000;
        vm.deal(alice, 1000 * unit);
        vm.deal(bob, 1000 * unit);
        vm.deal(router, 1000 * unit);
    }

    /// A fee share arrives and streams out in full.
    function _notify(uint256 v) internal {
        vm.prank(router);
        s.notifyReward{value: v}();
        vm.warp(block.timestamp + PERIOD);
    }

    function test_constructorRefusesZeroPeriod() public {
        vm.expectRevert(StakingTiers.ZeroAmount.selector);
        new StakingTiers(0);
    }

    /// A2C-10: stake and unstake wrapped around one settlement captures (almost) nothing;
    /// the long-standing staker gets the share as it streams.
    function test_flashStakeAroundSettlementCapturesNothing() public {
        vm.prank(alice);
        uint256 a = s.stake{value: unit}(0);
        vm.warp(block.timestamp + 30 days);
        vm.deal(bob, 1_000_000 * unit);
        vm.prank(bob);
        uint256 b = s.stake{value: 1_000_000 * unit}(0);
        vm.prank(router);
        s.notifyReward{value: 100 * unit}();
        uint256 before = bob.balance;
        vm.prank(bob);
        s.unstake(b);
        assertEq(bob.balance - before, 1_000_000 * unit, "principal only, no share");
        vm.warp(block.timestamp + PERIOD);
        assertApproxEqRel(s.pending(a), 100 * unit, REL, "the standing staker gets the share");
    }

    function test_shareStreamsOverThePeriod() public {
        vm.prank(alice);
        uint256 a = s.stake{value: unit}(0);
        vm.prank(router);
        s.notifyReward{value: 70 * unit}();
        vm.warp(block.timestamp + PERIOD / 2);
        assertApproxEqRel(s.pending(a), 35 * unit, REL);
        vm.warp(block.timestamp + PERIOD);
        assertApproxEqRel(s.pending(a), 70 * unit, REL, "nothing beyond the stream");
    }

    function test_tiersFollowThePaper() public view {
        assertEq(E.STAKING_TIER_COUNT, 4);
        uint256[4] memory months = [uint256(0), 3, 6, 12];
        uint256[4] memory mult = [uint256(10_000), 11_000, 12_500, 15_000];
        for (uint256 i; i < 4; ++i) {
            (uint256 m, uint256 b) = E.stakingTier(i);
            assertEq(m, months[i]);
            assertEq(b, mult[i]);
        }
    }

    function test_stakeRefusesBadTierAndZero() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(StakingTiers.BadTier.selector, uint256(4)));
        s.stake{value: 1}(4);
        vm.prank(alice);
        vm.expectRevert(StakingTiers.ZeroAmount.selector);
        s.stake{value: 0}(0);
    }

    function test_lockedTierWaitsByTimestamp() public {
        vm.prank(alice);
        uint256 id = s.stake{value: unit}(3);
        (,, uint64 unlockAt,,) = s.positionOf(id);
        assertEq(unlockAt, uint64(block.timestamp + 12 * E.UNITS_SECONDS_PER_MONTH));
        vm.roll(block.number + 50_000_000);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(StakingTiers.StillLocked.selector, unlockAt));
        s.unstake(id);
        vm.warp(unlockAt);
        vm.prank(alice);
        s.unstake(id);
        assertEq(alice.balance, 1000 * unit);
    }

    function test_flexibleExitsAnyTime() public {
        vm.prank(alice);
        uint256 id = s.stake{value: unit}(0);
        vm.prank(alice);
        s.unstake(id);
        assertEq(alice.balance, 1000 * unit);
    }

    function test_onlyOwnerClaimsOrExits() public {
        vm.prank(alice);
        uint256 id = s.stake{value: unit}(0);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(StakingTiers.Unauthorized.selector, bob));
        s.unstake(id);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(StakingTiers.Unauthorized.selector, bob));
        s.claim(id);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(StakingTiers.NoPosition.selector, uint256(9)));
        s.unstake(9);
    }

    // INV-F5: multipliers fixed by tier; the 12-month tier earns 1.5x the flexible tier.
    function test_feeShareFollowsTierMultiplier() public {
        vm.prank(alice);
        uint256 a = s.stake{value: unit}(0);
        vm.prank(bob);
        uint256 b = s.stake{value: unit}(3);
        _notify(25 * unit);
        assertApproxEqRel(s.pending(a), 10 * unit, REL, "1.0 / 2.5 of the share");
        assertApproxEqRel(s.pending(b), 15 * unit, REL, "1.5 / 2.5 of the share");
    }

    function test_shareBeforeAnyStakeIsCarried() public {
        _notify(7 * unit);
        vm.prank(alice);
        uint256 a = s.stake{value: unit}(0);
        assertApproxEqRel(s.carry(), 7 * unit, REL, "streamed while nobody staked: carried");
        _notify(3 * unit);
        assertApproxEqRel(s.pending(a), 10 * unit, REL);
        assertLe(s.carry(), unit / 1e12);
    }

    function test_laterStakerDoesNotTakeEarlierShare() public {
        vm.prank(alice);
        uint256 a = s.stake{value: unit}(0);
        _notify(4 * unit);
        vm.prank(bob);
        uint256 b = s.stake{value: unit}(0);
        assertEq(s.pending(b), 0);
        assertApproxEqRel(s.pending(a), 4 * unit, REL);
    }

    function test_claimThenUnstakePaysPrincipalExactly() public {
        vm.prank(alice);
        uint256 a = s.stake{value: 2 * unit}(2);
        _notify(2 * unit);
        vm.prank(alice);
        s.claim(a);
        assertApproxEqRel(alice.balance, 998 * unit + 2 * unit, REL);
        assertEq(s.pending(a), 0);
        vm.warp(block.timestamp + 6 * E.UNITS_SECONDS_PER_MONTH);
        vm.prank(alice);
        s.unstake(a);
        assertApproxEqRel(alice.balance, 1002 * unit, REL, "principal back in full, share paid once");
        assertLe(address(s).balance, unit / 1e12, "only rounding dust stays");
        assertEq(s.totalPrincipal(), 0);
    }

    function testFuzz_principalNeverReduced(uint256 amt, uint8 tier, uint256 reward) public {
        amt = bound(amt, 1, 1000 * unit);
        tier = uint8(bound(tier, 0, 3));
        reward = bound(reward, 0, 1000 * unit);
        vm.prank(alice);
        uint256 a = s.stake{value: amt}(tier);
        vm.prank(bob);
        s.stake{value: unit}(0);
        if (reward > 0) _notify(reward);
        uint256 owed = s.pending(a);
        vm.warp(block.timestamp + 12 * E.UNITS_SECONDS_PER_MONTH);
        uint256 before = alice.balance;
        vm.prank(alice);
        s.unstake(a);
        assertEq(alice.balance - before, amt + owed, "principal + share, nothing withheld");
        assertGe(address(s).balance, s.totalPrincipal() + s.carry(), "solvent");
    }

    function testFuzz_neverPaysMoreThanReceived(uint256 r1, uint256 r2, uint256 a1, uint256 a2) public {
        a1 = bound(a1, 1, 1000 * unit);
        a2 = bound(a2, 1, 1000 * unit);
        r1 = bound(r1, 1, 1000 * unit);
        r2 = bound(r2, 1, 1000 * unit);
        vm.deal(router, r1 + r2);
        vm.prank(alice);
        uint256 x = s.stake{value: a1}(1);
        _notify(r1);
        vm.prank(bob);
        uint256 y = s.stake{value: a2}(3);
        _notify(r2);
        assertLe(s.pending(x) + s.pending(y) + s.carry(), r1 + r2, "no grain created");
        assertGe(address(s).balance, s.totalPrincipal() + s.pending(x) + s.pending(y) + s.carry());
    }

    /// Owner 2026-11-30 06:45Z (Q22 (a)): any holder may stake and claim; no membership gate.
    function test_anyHolderStakesAndClaimsWithoutMembership() public {
        address holder = address(uint160(uint256(keccak256("plain holder, no SBT"))));
        vm.deal(holder, unit);
        vm.prank(holder);
        uint256 id = s.stake{value: unit}(0);
        _notify(unit);
        vm.prank(holder);
        s.claim(id);
        vm.prank(holder);
        s.unstake(id);
        assertApproxEqRel(holder.balance, 2 * unit, REL, "principal and the whole share, no membership asked");
    }

    /// Loyalty is 1.0x (owner 06:45Z): weight is principal x the tier multiplier only, however
    /// long a position has been held.
    function test_noLoyaltyMultiplier() public {
        vm.prank(alice);
        uint256 a = s.stake{value: unit}(0);
        vm.warp(block.timestamp + 5 * 12 * E.UNITS_SECONDS_PER_MONTH);
        vm.prank(bob);
        uint256 b = s.stake{value: unit}(0);
        (,,,, uint256 wa) = s.positionOf(a);
        (,,,, uint256 wb) = s.positionOf(b);
        assertEq(wa, wb);
        _notify(2 * unit);
        assertEq(s.pending(a), s.pending(b));
    }

    function test_paymentNotReentrant() public {
        ReenteringStaker evil = new ReenteringStaker(s);
        evil.open{value: unit}();
        _notify(unit);
        vm.expectRevert(StakingTiers.PaymentFailed.selector);
        evil.exit();
    }

    function test_plainTransferReverts() public {
        vm.prank(alice);
        (bool ok,) = address(s).call{value: 1}("");
        assertFalse(ok);
    }

    // SALT SUPPLY SCALE: shares are proportional, so a 1/1000 scale divides each by 1,000.
    function test_shareScalesWithSupply() public {
        StakingTiers small = new StakingTiers(PERIOD);
        vm.deal(alice, 1001 * unit);
        vm.prank(alice);
        uint256 a = s.stake{value: 1000 * unit}(3);
        vm.prank(alice);
        uint256 b = small.stake{value: unit}(3);
        vm.prank(router);
        s.notifyReward{value: 400 * unit}();
        vm.prank(router);
        small.notifyReward{value: 400 * unit / 1000}();
        vm.warp(block.timestamp + PERIOD);
        assertApproxEqRel(small.pending(b) * 1000, s.pending(a), REL);
        assertGt(small.pending(b), 0);
    }
}
