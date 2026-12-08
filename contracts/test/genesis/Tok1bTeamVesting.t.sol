// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {Tok1bTeamVesting} from "../../src/genesis/Tok1bTeamVesting.sol";
import {TeamVestingWallet} from "../../src/genesis/TeamVestingWallet.sol";
import {InitialAdmin} from "../../src/lib/InitialAdmin.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";

/// A contract beneficiary standing in for the hybrid PQAccount: it accepts native SALT.
contract Beneficiary {
    receive() external payable {}
}

/// A beneficiary that refuses native SALT (release must then revert, never lose funds).
contract RefusingBeneficiary {
    receive() external payable {
        revert("no");
    }
}

/// @title Tok1bTeamVesting.t: the TEAM_VESTING block-0 holder (owner round 6 item 5)
contract Tok1bTeamVestingTest is Test {
    uint64 constant START = 1_800_000_000;
    uint256 constant BUCKET = E.ALLOCATION_TEAM_VESTING_GRAINS;

    Beneficiary ben;
    Tok1bTeamVesting w;

    function setUp() public {
        ben = new Beneficiary();
        w = new Tok1bTeamVesting(address(ben), START);
        vm.deal(address(w), BUCKET);
    }

    // ── schedule fixed in code ──────────────────────────────────────

    function test_schedule_is_the_generated_48_month_vest_with_a_12_month_cliff() public view {
        assertEq(uint256(w.VEST_SECONDS()), E.TEAM_VESTING_VEST_MONTHS * E.UNITS_SECONDS_PER_MONTH);
        assertEq(uint256(w.CLIFF_SECONDS()), E.TEAM_VESTING_CLIFF_MONTHS * E.UNITS_SECONDS_PER_MONTH);
        assertEq(E.TEAM_VESTING_VEST_MONTHS, 48);
        assertEq(E.TEAM_VESTING_CLIFF_MONTHS, 12);
        assertEq(w.start(), START);
        assertEq(w.duration(), w.VEST_SECONDS());
        assertEq(w.cliff(), START + w.CLIFF_SECONDS());
        assertEq(w.end(), START + w.VEST_SECONDS());
        assertEq(w.owner(), address(ben));
    }

    // ── beneficiary ─────────────────────────────────────────────────

    function test_a_codeless_beneficiary_is_refused() public {
        vm.expectRevert(Tok1bTeamVesting.BeneficiaryNotAContract.selector);
        new Tok1bTeamVesting(makeAddr("eoa"), START);
    }

    function test_the_zero_address_and_the_create2_factory_are_refused() public {
        vm.expectRevert(InitialAdmin.InitialAdmin_Zero.selector);
        new Tok1bTeamVesting(address(0), START);
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new Tok1bTeamVesting(InitialAdmin.CREATE2_FACTORY, START);
    }

    function test_the_beneficiary_can_never_move_or_be_renounced() public {
        vm.startPrank(address(ben));
        vm.expectRevert(Tok1bTeamVesting.BeneficiaryLocked.selector);
        w.transferOwnership(makeAddr("other"));
        vm.expectRevert(Tok1bTeamVesting.BeneficiaryLocked.selector);
        w.renounceOwnership();
        vm.stopPrank();
        vm.expectRevert(Tok1bTeamVesting.BeneficiaryLocked.selector);
        w.transferOwnership(address(this));
        assertEq(w.owner(), address(ben));
    }

    // ── release ─────────────────────────────────────────────────────

    function test_nothing_releases_before_the_cliff() public {
        vm.warp(w.cliff() - 1);
        assertEq(w.releasable(), 0);
        w.release();
        assertEq(address(ben).balance, 0);
        assertEq(address(w).balance, BUCKET);
    }

    function test_at_the_cliff_a_quarter_vests_then_linear_to_the_end() public {
        vm.warp(w.cliff());
        uint256 atCliff = w.releasable();
        assertEq(atCliff, BUCKET * w.CLIFF_SECONDS() / w.VEST_SECONDS());
        assertEq(atCliff, BUCKET / 4);
        vm.warp(w.end());
        assertEq(w.releasable(), BUCKET);
        w.release();
        assertEq(address(ben).balance, BUCKET);
        assertEq(address(w).balance, 0);
        vm.warp(w.end() + 365 days);
        assertEq(w.releasable(), 0);
    }

    function test_release_is_permissionless_and_pays_only_the_beneficiary() public {
        vm.warp(w.end());
        vm.prank(makeAddr("anyone"));
        w.release();
        assertEq(address(ben).balance, BUCKET);
        assertEq(makeAddr("anyone").balance, 0);
    }

    function test_a_beneficiary_that_refuses_salt_keeps_the_funds_in_the_wallet() public {
        RefusingBeneficiary r = new RefusingBeneficiary();
        Tok1bTeamVesting x = new Tok1bTeamVesting(address(r), START);
        vm.deal(address(x), BUCKET);
        vm.warp(x.end());
        vm.expectRevert();
        x.release();
        assertEq(address(x).balance, BUCKET);
        assertEq(x.released(), 0);
    }

    // ── fuzz ────────────────────────────────────────────────────────

    function testFuzz_vested_amount_is_monotone_capped_and_zero_before_the_cliff(uint64 t1, uint64 t2) public view {
        t1 = uint64(bound(t1, START - 365 days, START + 2 * uint256(w.VEST_SECONDS())));
        t2 = uint64(bound(t2, t1, START + 2 * uint256(w.VEST_SECONDS())));
        uint256 a = w.vestedAmount(t1);
        uint256 b = w.vestedAmount(t2);
        assertLe(a, b, "monotone");
        assertLe(b, BUCKET, "capped by the bucket");
        if (t1 < w.cliff()) assertEq(a, 0, "nothing before the cliff");
        if (t2 >= w.end()) assertEq(b, BUCKET, "everything at the end");
    }

    function testFuzz_releases_in_any_order_sum_to_the_vested_amount(uint64[4] memory ts) public {
        uint256 t = START;
        for (uint256 i = 0; i < ts.length; i++) {
            t = bound(uint256(ts[i]), t, START + uint256(w.VEST_SECONDS()) + 30 days);
            vm.warp(t);
            w.release();
            assertEq(address(ben).balance + address(w).balance, BUCKET, "conserved");
            assertEq(address(ben).balance, w.released());
            assertEq(w.released(), w.vestedAmount(uint64(t)));
        }
    }

    function testFuzz_any_start_gives_the_fixed_schedule(uint64 start) public {
        start = uint64(bound(start, 1, type(uint64).max - w.VEST_SECONDS()));
        Tok1bTeamVesting x = new Tok1bTeamVesting(address(ben), start);
        assertEq(x.duration(), w.VEST_SECONDS());
        assertEq(x.cliff(), uint256(start) + w.CLIFF_SECONDS());
    }
}

/// Invariant actors: time moves forward, anyone releases, anyone tries to move the beneficiary or
/// to send more SALT in.
contract VestingHandler is Test {
    Tok1bTeamVesting public immutable w;
    address public immutable ben;
    uint256 public donated;

    constructor(Tok1bTeamVesting w_, address ben_) {
        w = w_;
        ben = ben_;
    }

    function warp(uint32 dt) external {
        vm.warp(block.timestamp + bound(dt, 0, 120 days));
    }

    function release(address caller) external {
        vm.prank(caller);
        w.release();
    }

    function tryTakeover(address caller, address to) external {
        vm.prank(caller);
        try w.transferOwnership(to) {} catch {}
        vm.prank(caller);
        try w.renounceOwnership() {} catch {}
    }

    function donate(uint96 amount) external {
        uint256 a = bound(amount, 0, 1e24);
        vm.deal(address(this), a);
        (bool ok,) = address(w).call{value: a}("");
        if (ok) donated += a;
    }
}

contract Tok1bTeamVestingInvariantTest is StdInvariant, Test {
    uint64 constant START = 1_800_000_000;
    uint256 constant BUCKET = E.ALLOCATION_TEAM_VESTING_GRAINS;
    Tok1bTeamVesting w;
    Beneficiary ben;
    VestingHandler h;

    function setUp() public {
        vm.warp(START - 30 days);
        ben = new Beneficiary();
        w = new Tok1bTeamVesting(address(ben), START);
        vm.deal(address(w), BUCKET);
        h = new VestingHandler(w, address(ben));
        targetContract(address(h));
    }

    function invariant_beneficiary_never_changes() public view {
        assertEq(w.owner(), address(ben));
    }

    function invariant_salt_is_conserved_and_paid_only_to_the_beneficiary() public view {
        assertEq(address(w).balance + address(ben).balance, BUCKET + h.donated());
        assertEq(address(ben).balance, w.released());
    }

    function invariant_nothing_is_released_before_the_cliff() public view {
        if (block.timestamp < w.cliff()) assertEq(w.released(), 0);
    }

    function invariant_released_never_exceeds_vested() public view {
        assertLe(w.released(), w.vestedAmount(uint64(block.timestamp)));
    }
}
