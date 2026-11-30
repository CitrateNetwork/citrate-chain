// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {Burner} from "../../src/lib/Burner.sol";
import {Treasury} from "../../src/econ/Treasury.sol";
import {InitialAdmin} from "../../src/lib/InitialAdmin.sol";
import {NodeGrantPool, IGrantEligibility} from "../../src/econ/NodeGrantPool.sol";

contract AllEligible is IGrantEligibility {
    function isEligible(uint256) external pure returns (bool) {
        return true;
    }

    function identityOf(uint256 tokenId) external pure returns (bytes32) {
        return keccak256(abi.encode(tokenId));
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

/// @title TreasuryTest: TOK1B ECON-S2 E2-5 (INV-T1 accounting, INV-T2)
/// @notice White paper v0.4 G.5, G.7 (treasury controller through a timelocked contract,
///         spending under the treasury policy). Mechanism only: categories are ids that
///         governance registers; the contract names no purpose.
contract TreasuryTest is Test {
    bytes32 internal constant CAT_A = keccak256("category-a");
    bytes32 internal constant CAT_POOL = keccak256("category-grant-pool");
    uint64 internal constant DELAY = uint64(E.UNITS_SECONDS_PER_DAY * 7);

    address internal governance = makeAddr("governance");
    address internal controller = makeAddr("controller");
    address internal payee = makeAddr("payee");
    address internal stranger = makeAddr("stranger");
    Treasury internal t;

    function setUp() public {
        t = new Treasury(governance, controller, DELAY);
        // Block 0 funds the treasury with the TREASURY bucket (GEN-S1 N1-3 wires this).
        vm.deal(address(t), E.ALLOCATION_TREASURY_GRAINS);
        vm.prank(governance);
        t.setCategory(CAT_A, address(0), bytes4(0), true);
    }

    function _propose(bytes32 cat, address to, uint256 amount) internal returns (uint256 id) {
        vm.prank(controller);
        id = t.propose(cat, to, amount);
    }

    // ---------------------------------------------------------------- construction, intake

    function test_constructorRefusesZero() public {
        vm.expectRevert(Treasury.ZeroAddress.selector);
        new Treasury(address(0), controller, DELAY);
        vm.expectRevert(Treasury.ZeroAddress.selector);
        new Treasury(governance, address(0), DELAY);
        vm.expectRevert(Treasury.ZeroDelay.selector);
        new Treasury(governance, controller, 0);
    }

    /// PBA-L2-002: neither role may be the CREATE2 factory.
    function test_constructorRefusesFactory() public {
        address f = InitialAdmin.CREATE2_FACTORY;
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new Treasury(f, controller, DELAY);
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new Treasury(governance, f, DELAY);
        vm.prank(governance);
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        t.setController(f);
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

    function test_onlyGovernanceSetsCategoriesAndController() public {
        vm.prank(controller);
        vm.expectRevert(abi.encodeWithSelector(Treasury.Unauthorized.selector, controller));
        t.setCategory(CAT_A, address(0), bytes4(0), false);
        vm.prank(controller);
        vm.expectRevert(abi.encodeWithSelector(Treasury.Unauthorized.selector, controller));
        t.setController(stranger);
        vm.prank(governance);
        vm.expectRevert(Treasury.ZeroAddress.selector);
        t.setController(address(0));
        vm.prank(governance);
        vm.expectRevert(Treasury.ZeroCategory.selector);
        t.setCategory(bytes32(0), address(0), bytes4(0), true);
        vm.prank(governance);
        vm.expectRevert(Treasury.SelectorNeedsTarget.selector);
        t.setCategory(CAT_POOL, address(0), NodeGrantPool.topUp.selector, true);
    }

    function test_proposeNeedsEnabledCategory() public {
        vm.prank(controller);
        vm.expectRevert(abi.encodeWithSelector(Treasury.CategoryDisabled.selector, CAT_POOL));
        t.propose(CAT_POOL, payee, 1);
    }

    function test_proposeOnlyController() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Treasury.Unauthorized.selector, stranger));
        t.propose(CAT_A, payee, 1);
        vm.prank(controller);
        vm.expectRevert(Treasury.ZeroAmount.selector);
        t.propose(CAT_A, payee, 0);
        vm.prank(controller);
        vm.expectRevert(Treasury.ZeroAddress.selector);
        t.propose(CAT_A, address(0), 1);
    }

    // ---------------------------------------------------------------- the timelock (INV-T2)

    function test_spendWaitsOutTheTimelock() public {
        uint256 amount = E.ALLOCATION_TREASURY_GRAINS / 1000;
        uint256 id = _propose(CAT_A, payee, amount);
        (bytes32 cat, address to, uint256 amt, uint64 eta, Treasury.State st) = t.spendOf(id);
        assertEq(cat, CAT_A);
        assertEq(to, payee);
        assertEq(amt, amount);
        assertEq(eta, uint64(block.timestamp) + DELAY);
        assertEq(uint8(st), uint8(Treasury.State.Queued));

        vm.warp(eta - 1);
        vm.prank(controller);
        vm.expectRevert(abi.encodeWithSelector(Treasury.TooEarly.selector, eta));
        t.execute(id);

        vm.warp(eta);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Treasury.Unauthorized.selector, stranger));
        t.execute(id);
        vm.prank(controller);
        t.execute(id);
        assertEq(payee.balance, amount);
        assertEq(t.spentIn(CAT_A), amount, "outflow accounted by category (INV-T1)");
        vm.prank(controller);
        vm.expectRevert(abi.encodeWithSelector(Treasury.BadState.selector, id, Treasury.State.Executed));
        t.execute(id);
    }

    function test_executeRefusesWhenShort() public {
        uint256 id = _propose(CAT_A, payee, E.ALLOCATION_TREASURY_GRAINS + 1);
        vm.warp(block.timestamp + DELAY);
        vm.prank(controller);
        vm.expectRevert(
            abi.encodeWithSelector(Treasury.Insufficient.selector, E.ALLOCATION_TREASURY_GRAINS, E.ALLOCATION_TREASURY_GRAINS + 1)
        );
        t.execute(id);
    }

    function test_cancelByControllerOrGovernanceOnly() public {
        uint256 a = _propose(CAT_A, payee, 1);
        uint256 b = _propose(CAT_A, payee, 1);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Treasury.Unauthorized.selector, stranger));
        t.cancel(a);
        vm.prank(controller);
        t.cancel(a);
        vm.prank(governance);
        t.cancel(b);
        vm.warp(block.timestamp + DELAY);
        vm.prank(controller);
        vm.expectRevert(abi.encodeWithSelector(Treasury.BadState.selector, a, Treasury.State.Cancelled));
        t.execute(a);
        vm.prank(governance);
        vm.expectRevert(abi.encodeWithSelector(Treasury.BadState.selector, b, Treasury.State.Cancelled));
        t.cancel(b);
    }

    function test_disablingACategoryStopsQueuedSpends() public {
        uint256 id = _propose(CAT_A, payee, 1);
        vm.prank(governance);
        t.setCategory(CAT_A, address(0), bytes4(0), false);
        vm.warp(block.timestamp + DELAY);
        vm.prank(controller);
        vm.expectRevert(abi.encodeWithSelector(Treasury.CategoryDisabled.selector, CAT_A));
        t.execute(id);
    }

    function test_retargetingACategoryCannotRedirectAQueuedSpend() public {
        vm.prank(governance);
        t.setCategory(CAT_POOL, payee, bytes4(0), true);
        uint256 id = _propose(CAT_POOL, address(0), 5);
        vm.prank(governance);
        t.setCategory(CAT_POOL, stranger, bytes4(0), true);
        vm.warp(block.timestamp + DELAY);
        vm.prank(controller);
        t.execute(id);
        assertEq(payee.balance, 5, "paid to the target fixed at proposal");
        assertEq(stranger.balance, 0);
    }

    function test_fixedTargetIgnoresTo() public {
        vm.prank(governance);
        t.setCategory(CAT_POOL, payee, bytes4(0), true);
        uint256 id = _propose(CAT_POOL, stranger, 5);
        (, address to,,,) = t.spendOf(id);
        assertEq(to, payee);
    }

    function test_executeNotReentrant() public {
        ReenteringRecipient r = new ReenteringRecipient();
        uint256 id = _propose(CAT_A, address(r), 1);
        r.arm(t, id);
        vm.warp(block.timestamp + DELAY);
        vm.prank(governance);
        t.setController(address(r));
        vm.prank(address(r));
        vm.expectRevert(Treasury.PaymentFailed.selector);
        t.execute(id);
    }

    function test_governanceRotatesController() public {
        vm.prank(governance);
        t.setController(stranger);
        vm.prank(controller);
        vm.expectRevert(abi.encodeWithSelector(Treasury.Unauthorized.selector, controller));
        t.propose(CAT_A, payee, 1);
        vm.prank(stranger);
        t.propose(CAT_A, payee, 1);
    }

    // ---------------------------------------------------------------- grant pool replenishment (INV-G4)

    function test_grantPoolTopUpThroughTheTimelockIsCapped() public {
        NodeGrantPool pool = new NodeGrantPool(
            governance,
            controller,
            makeAddr("registry"),
            address(t),
            new AllEligible(),
            new Burner(),
            E.ALLOCATION_NODE_GRANT_POOL_GRAINS / 30_000,
            uint64(E.UNITS_SECONDS_PER_DAY)
        );
        vm.prank(governance);
        t.setCategory(CAT_POOL, address(pool), NodeGrantPool.topUp.selector, true);
        uint256 cap = pool.topUpCapPerYear();

        uint256 ok = _propose(CAT_POOL, address(0), cap);
        uint256 over = _propose(CAT_POOL, address(0), 1);
        vm.warp(block.timestamp + DELAY);
        vm.prank(controller);
        t.execute(ok);
        assertEq(pool.available(), cap);
        assertEq(t.spentIn(CAT_POOL), cap);
        vm.prank(controller);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.TopUpCapExceeded.selector, uint256(0), cap, uint256(1)));
        t.execute(over);
    }
}
