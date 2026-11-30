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
    StakingTiers internal s;
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal router = makeAddr("router");
    uint256 internal unit;

    function setUp() public {
        s = new StakingTiers();
        // Amounts as fractions of the generated supply (SALT SUPPLY SCALE).
        unit = E.MAX_SUPPLY_GRAINS / 1_000_000;
        vm.deal(alice, 1000 * unit);
        vm.deal(bob, 1000 * unit);
        vm.deal(router, 1000 * unit);
    }

    function _notify(uint256 v) internal {
        vm.prank(router);
        s.notifyReward{value: v}();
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
        assertEq(s.pending(a), 10 * unit, "1.0 / 2.5 of the share");
        assertEq(s.pending(b), 15 * unit, "1.5 / 2.5 of the share");
    }

    function test_shareBeforeAnyStakeIsCarried() public {
        _notify(7 * unit);
        assertEq(s.carry(), 7 * unit);
        vm.prank(alice);
        uint256 a = s.stake{value: unit}(0);
        _notify(3 * unit);
        assertEq(s.pending(a), 10 * unit);
        assertEq(s.carry(), 0);
    }

    function test_laterStakerDoesNotTakeEarlierShare() public {
        vm.prank(alice);
        uint256 a = s.stake{value: unit}(0);
        _notify(4 * unit);
        vm.prank(bob);
        uint256 b = s.stake{value: unit}(0);
        assertEq(s.pending(b), 0);
        assertEq(s.pending(a), 4 * unit);
    }

    function test_claimThenUnstakePaysPrincipalExactly() public {
        vm.prank(alice);
        uint256 a = s.stake{value: 2 * unit}(2);
        _notify(2 * unit);
        vm.prank(alice);
        s.claim(a);
        assertEq(alice.balance, 998 * unit + 2 * unit);
        assertEq(s.pending(a), 0);
        vm.warp(block.timestamp + 6 * E.UNITS_SECONDS_PER_MONTH);
        vm.prank(alice);
        s.unstake(a);
        assertEq(alice.balance, 1002 * unit, "principal back in full, share paid once");
        assertEq(address(s).balance, 0);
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
        StakingTiers small = new StakingTiers();
        vm.deal(alice, 1001 * unit);
        vm.prank(alice);
        uint256 a = s.stake{value: 1000 * unit}(3);
        vm.prank(alice);
        uint256 b = small.stake{value: unit}(3);
        _notify(400 * unit);
        vm.prank(router);
        small.notifyReward{value: 400 * unit / 1000}();
        assertEq(small.pending(b) * 1000, s.pending(a));
        assertGt(small.pending(b), 0);
    }
}
