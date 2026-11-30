// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {Burner} from "../../src/lib/Burner.sol";
import {Treasury, IPrivilegedSunset} from "../../src/econ/Treasury.sol";
import {InitialAdmin} from "../../src/lib/InitialAdmin.sol";
import {IPausable} from "../../src/governance/IPausable.sol";
import {PauseCheck} from "../helpers/PauseSwitch.sol";
import {NodeGrantPool, IGrantEligibility} from "../../src/econ/NodeGrantPool.sol";

contract AllEligible is IGrantEligibility {
    function isEligible(uint256) external pure returns (bool) {
        return true;
    }

    function identityOf(uint256 tokenId) external pure returns (bytes32) {
        return keccak256(abi.encode(tokenId));
    }
}

/// @dev Test fixture: the G1-3 PrivilegedSunset switch.
contract SunsetFixture is IPrivilegedSunset {
    bool public privilegedActive = true;

    function end() external {
        privilegedActive = false;
    }
}

/// @dev Test fixture: a recipient that tries to execute again when paid.
contract ReenteringRecipient {
    Treasury internal t;
    uint256 internal id;

    function arm(Treasury t_, uint256 id_) external {
        t = t_;
        id = id_;
    }

    receive() external payable {
        t.execute(id);
    }
}

/// @title TreasuryTest: TOK1B ECON-S2 E2-5 (INV-T1 accounting and caps, INV-T2, INV-P5 guardian)
/// @notice White paper v0.4 G.5, G.7. The controller is the governance timelock (A2C-04);
///         categories are ids that governance registers with a yearly cap; the contract names
///         no purpose.
contract TreasuryTest is PauseCheck {
    bytes32 internal constant CAT_A = keccak256("category-a");
    bytes32 internal constant CAT_POOL = keccak256("category-grant-pool");
    // Owner 2026-11-30 06:45Z: the treasury timelock is the governance timelock, 1,209,600 s
    // (14 d). Constructor input until the generated constants carry governance.timelock_seconds.
    uint64 internal constant DELAY = uint64(E.UNITS_SECONDS_PER_DAY * 14);
    // Caps are fractions of the generated bucket (SALT SUPPLY SCALE), test values only.
    uint256 internal constant CAP_A = E.ALLOCATION_TREASURY_GRAINS / 100;

    address internal governance = makeAddr("governor-timelock");
    address internal guardian = makeAddr("guardian");
    address internal payee = makeAddr("payee");
    address internal stranger = makeAddr("stranger");
    address internal ceremony = makeAddr("ceremonyDeployer");
    SunsetFixture internal sunset;
    Treasury internal t;

    function setUp() public {
        sunset = new SunsetFixture();
        t = new Treasury(governance, governance, guardian, sunset, DELAY, ceremony);
        _deployPauseSwitch();
        vm.prank(ceremony);
        t.bindPause(IPausable(address(pauseSwitch)));
        vm.prank(ceremony);
        t.seal();
        // Block 0 funds the treasury with the TREASURY bucket (GEN-S1 N1-3 wires this).
        vm.deal(address(t), E.ALLOCATION_TREASURY_GRAINS);
        vm.prank(governance);
        t.setCategory(CAT_A, address(0), bytes4(0), CAP_A, true);
    }

    function _propose(bytes32 cat, address to, uint256 amount) internal returns (uint256 id) {
        vm.prank(governance);
        id = t.propose(cat, to, amount);
    }

    // ---------------------------------------------------------------- construction, intake

    function test_constructorRefusesZero() public {
        vm.expectRevert(Treasury.ZeroAddress.selector);
        new Treasury(address(0), address(0), guardian, sunset, DELAY, ceremony);
        vm.expectRevert(Treasury.ZeroAddress.selector);
        new Treasury(governance, governance, address(0), sunset, DELAY, ceremony);
        vm.expectRevert(Treasury.ZeroAddress.selector);
        new Treasury(governance, governance, guardian, IPrivilegedSunset(address(0)), DELAY, ceremony);
        vm.expectRevert(Treasury.ZeroDelay.selector);
        new Treasury(governance, governance, guardian, sunset, 0, ceremony);
    }

    /// A2C-04: the controller must be the governance timelock itself.
    function test_controllerMustBeTheGovernanceTimelock() public {
        vm.expectRevert(abi.encodeWithSelector(Treasury.ControllerNotTimelock.selector, stranger, governance));
        new Treasury(governance, stranger, guardian, sunset, DELAY, ceremony);
        assertEq(t.controller(), t.governance());
    }

    /// PBA-L2-002: no role may be the CREATE2 factory.
    function test_constructorRefusesFactory() public {
        address f = InitialAdmin.CREATE2_FACTORY;
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new Treasury(f, f, guardian, sunset, DELAY, ceremony);
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new Treasury(governance, governance, f, sunset, DELAY, ceremony);
    }

    // ---------------------------------------------------------------- ceremony bind/seal + pause

    function test_nothingWorksBeforeSealExceptDeposits() public {
        Treasury u = new Treasury(governance, governance, guardian, sunset, DELAY, ceremony);
        vm.prank(governance);
        vm.expectRevert(Treasury.NotSealed.selector);
        u.setCategory(CAT_A, address(0), bytes4(0), CAP_A, true);
        vm.prank(governance);
        vm.expectRevert(Treasury.NotSealed.selector);
        u.propose(CAT_A, payee, 1);
        vm.expectRevert(Treasury.NotSealed.selector);
        u.execute(1);
        vm.prank(governance);
        vm.expectRevert(Treasury.NotSealed.selector);
        u.cancel(1);
        vm.deal(stranger, 1);
        vm.prank(stranger);
        u.deposit{value: 1}();
        assertEq(address(u).balance, 1);
    }

    function test_bindAndSealOnlyCeremonyOnce() public {
        Treasury u = new Treasury(governance, governance, guardian, sunset, DELAY, ceremony);
        IPausable sw = IPausable(address(pauseSwitch));
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Treasury.NotCeremonyDeployer.selector, stranger));
        u.bindPause(sw);
        vm.prank(ceremony);
        vm.expectRevert(Treasury.BindMissing.selector);
        u.seal();
        vm.prank(ceremony);
        u.bindPause(sw);
        vm.prank(ceremony);
        vm.expectRevert(Treasury.AlreadyBound.selector);
        u.bindPause(sw);
        vm.prank(ceremony);
        u.seal();
        vm.prank(ceremony);
        vm.expectRevert(Treasury.Sealed.selector);
        u.seal();
        vm.expectRevert(abi.encodeWithSelector(Treasury.RoleOverlap.selector, governance));
        new Treasury(governance, governance, guardian, sunset, DELAY, governance);
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new Treasury(governance, governance, guardian, sunset, DELAY, InitialAdmin.CREATE2_FACTORY);
    }

    /// execute is the named pause function; queueing and cancelling are not paused.
    function test_executeHonoursThePause() public {
        uint256 id = _propose(CAT_A, payee, 1);
        vm.warp(block.timestamp + DELAY);
        assertPauseBlocks(address(t), stranger, abi.encodeCall(Treasury.execute, (id)));
        pauseSwitch.set(address(t), true);
        uint256 id2 = _propose(CAT_A, payee, 1);
        vm.prank(governance);
        t.cancel(id2);
        pauseSwitch.set(address(t), false);
        t.execute(id);
        assertEq(payee.balance, 1);
    }

    function test_ownerTimelockIsFourteenDays() public view {
        assertEq(t.delay(), 1_209_600);
    }

    function test_acceptsDepositsFromAnyone() public {
        vm.deal(stranger, 10);
        vm.prank(stranger);
        t.deposit{value: 4}();
        vm.prank(stranger);
        (bool ok,) = address(t).call{value: 6}("");
        assertTrue(ok);
        assertEq(address(t).balance, E.ALLOCATION_TREASURY_GRAINS + 10);
    }

    // ---------------------------------------------------------------- categories (governance)

    function test_onlyGovernanceSetsCategories() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Treasury.Unauthorized.selector, stranger));
        t.setCategory(CAT_A, address(0), bytes4(0), CAP_A, false);
        vm.prank(governance);
        vm.expectRevert(Treasury.ZeroCategory.selector);
        t.setCategory(bytes32(0), address(0), bytes4(0), CAP_A, true);
        vm.prank(governance);
        vm.expectRevert(Treasury.SelectorNeedsTarget.selector);
        t.setCategory(CAT_POOL, address(0), NodeGrantPool.topUp.selector, CAP_A, true);
        vm.prank(governance);
        vm.expectRevert(Treasury.ZeroCap.selector);
        t.setCategory(CAT_POOL, address(0), bytes4(0), 0, true);
    }

    function test_proposeOnlyTheTimelock() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Treasury.Unauthorized.selector, stranger));
        t.propose(CAT_A, payee, 1);
        vm.prank(guardian);
        vm.expectRevert(abi.encodeWithSelector(Treasury.Unauthorized.selector, guardian));
        t.propose(CAT_A, payee, 1);
        vm.prank(governance);
        vm.expectRevert(abi.encodeWithSelector(Treasury.CategoryDisabled.selector, CAT_POOL));
        t.propose(CAT_POOL, payee, 1);
        vm.prank(governance);
        vm.expectRevert(Treasury.ZeroAmount.selector);
        t.propose(CAT_A, payee, 0);
        vm.prank(governance);
        vm.expectRevert(Treasury.ZeroAddress.selector);
        t.propose(CAT_A, address(0), 1);
    }

    // ---------------------------------------------------------------- the delay (INV-T2)

    function test_spendWaitsOutTheDelayThenAnyoneExecutes() public {
        uint256 amount = CAP_A / 2;
        uint256 id = _propose(CAT_A, payee, amount);
        (bytes32 cat, address to, uint256 amt, uint64 eta, Treasury.State st) = t.spendOf(id);
        assertEq(cat, CAT_A);
        assertEq(to, payee);
        assertEq(amt, amount);
        assertEq(eta, uint64(block.timestamp) + DELAY);
        assertEq(uint8(st), uint8(Treasury.State.Queued));
        vm.warp(eta - 1);
        vm.expectRevert(abi.encodeWithSelector(Treasury.TooEarly.selector, eta));
        t.execute(id);
        vm.warp(eta);
        vm.prank(stranger);
        t.execute(id);
        assertEq(payee.balance, amount);
        assertEq(t.spentIn(CAT_A), amount, "outflow accounted by category (INV-T1)");
        vm.expectRevert(abi.encodeWithSelector(Treasury.BadState.selector, id, Treasury.State.Executed));
        t.execute(id);
    }

    function test_executeRefusesWhenShort() public {
        vm.prank(governance);
        t.setCategory(CAT_POOL, address(0), bytes4(0), E.MAX_SUPPLY_GRAINS, true);
        uint256 id = _propose(CAT_POOL, payee, E.ALLOCATION_TREASURY_GRAINS + 1);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(
            abi.encodeWithSelector(
                Treasury.Insufficient.selector, E.ALLOCATION_TREASURY_GRAINS, E.ALLOCATION_TREASURY_GRAINS + 1
            )
        );
        t.execute(id);
    }

    // ---------------------------------------------------------------- per-category caps (A2C-04)

    function test_categoryCapPerYear() public {
        uint256 a = _propose(CAT_A, payee, CAP_A);
        uint256 b = _propose(CAT_A, payee, 1);
        vm.warp(block.timestamp + DELAY);
        t.execute(a);
        vm.expectRevert(
            abi.encodeWithSelector(Treasury.CategoryCapExceeded.selector, CAT_A, uint256(0), CAP_A, uint256(1), CAP_A)
        );
        t.execute(b);
        vm.warp(block.timestamp + E.UNITS_SECONDS_PER_YEAR);
        t.execute(b);
        assertEq(t.spentInYear(CAT_A, 1), 1);
        assertEq(t.spentIn(CAT_A), CAP_A + 1);
    }

    // ---------------------------------------------------------------- cancel (INV-P5 guardian)

    function test_cancelByGovernanceOrGuardianUntilSunset() public {
        uint256 a = _propose(CAT_A, payee, 1);
        uint256 b = _propose(CAT_A, payee, 1);
        uint256 c = _propose(CAT_A, payee, 1);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Treasury.Unauthorized.selector, stranger));
        t.cancel(a);
        vm.prank(guardian);
        t.cancel(a);
        vm.prank(governance);
        t.cancel(b);
        sunset.end();
        vm.prank(guardian);
        vm.expectRevert(abi.encodeWithSelector(Treasury.Unauthorized.selector, guardian));
        t.cancel(c);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(abi.encodeWithSelector(Treasury.BadState.selector, a, Treasury.State.Cancelled));
        t.execute(a);
        t.execute(c);
        assertEq(payee.balance, 1);
    }

    // ---------------------------------------------------------------- generations (A2C-20)

    function test_disableThenReenableDoesNotReviveQueuedSpends() public {
        uint256 id = _propose(CAT_A, payee, 1);
        vm.prank(governance);
        t.setCategory(CAT_A, address(0), bytes4(0), CAP_A, false);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(abi.encodeWithSelector(Treasury.CategoryDisabled.selector, CAT_A));
        t.execute(id);
        vm.prank(governance);
        t.setCategory(CAT_A, address(0), bytes4(0), CAP_A, true);
        vm.expectRevert(abi.encodeWithSelector(Treasury.StaleCategory.selector, CAT_A, uint32(1), uint32(3)));
        t.execute(id);
        assertEq(payee.balance, 0);
    }

    function test_retargetingACategoryCannotRedirectAQueuedSpend() public {
        vm.prank(governance);
        t.setCategory(CAT_POOL, payee, bytes4(0), CAP_A, true);
        uint256 id = _propose(CAT_POOL, address(0), 5);
        vm.prank(governance);
        t.setCategory(CAT_POOL, stranger, bytes4(0), CAP_A, true);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(abi.encodeWithSelector(Treasury.StaleCategory.selector, CAT_POOL, uint32(1), uint32(2)));
        t.execute(id);
        assertEq(stranger.balance, 0);
        assertEq(payee.balance, 0);
    }

    function test_fixedTargetIgnoresTo() public {
        vm.prank(governance);
        t.setCategory(CAT_POOL, payee, bytes4(0), CAP_A, true);
        uint256 id = _propose(CAT_POOL, stranger, 5);
        (, address to,,,) = t.spendOf(id);
        assertEq(to, payee);
    }

    function test_executeNotReentrant() public {
        ReenteringRecipient r = new ReenteringRecipient();
        uint256 id = _propose(CAT_A, address(r), 1);
        r.arm(t, id);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(Treasury.PaymentFailed.selector);
        t.execute(id);
    }

    // ---------------------------------------------------------------- grant pool replenishment (INV-G4)

    function test_grantPoolTopUpThroughTheTimelockIsCapped() public {
        NodeGrantPool pool = new NodeGrantPool(
            governance,
            makeAddr("orchestrator"),
            makeAddr("registry"),
            address(t),
            new AllEligible(),
            new Burner(),
            E.ALLOCATION_NODE_GRANT_POOL_GRAINS / 30_000,
            uint64(E.UNITS_SECONDS_PER_DAY),
            uint64(E.UNITS_SECONDS_PER_DAY / 2),
            ceremony
        );
        vm.prank(ceremony);
        pool.bindPause(IPausable(address(pauseSwitch)));
        vm.prank(ceremony);
        pool.seal();
        uint256 cap = pool.topUpCapPerYear();
        vm.prank(governance);
        t.setCategory(CAT_POOL, address(pool), NodeGrantPool.topUp.selector, 2 * cap, true);
        uint256 ok = _propose(CAT_POOL, address(0), cap);
        uint256 over = _propose(CAT_POOL, address(0), 1);
        vm.warp(block.timestamp + DELAY);
        t.execute(ok);
        assertEq(pool.available(), cap);
        assertEq(t.spentIn(CAT_POOL), cap);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.TopUpCapExceeded.selector, uint256(0), cap, uint256(1)));
        t.execute(over);
    }
}
