// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {Burner} from "../../src/lib/Burner.sol";
import {NodeGrantPool, IGrantEligibility} from "../../src/econ/NodeGrantPool.sol";
import {InitialAdmin} from "../../src/lib/InitialAdmin.sol";
import {IPausable} from "../../src/governance/IPausable.sol";
import {PauseCheck} from "../helpers/PauseSwitch.sol";

/// @dev Test fixture: the X5 SBT v2 status the pool asks before a grant.
contract EligibilityFixture is IGrantEligibility {
    mapping(uint256 => bool) public live;
    mapping(uint256 => bytes32) internal _identity;

    function set(uint256 tokenId, bool ok) external {
        live[tokenId] = ok;
    }

    /// A token re-issued to the same person carries the same identity key.
    function setIdentity(uint256 tokenId, bytes32 id) external {
        _identity[tokenId] = id;
    }

    function isEligible(uint256 tokenId) external view returns (bool) {
        return live[tokenId];
    }

    function identityOf(uint256 tokenId) external view returns (bytes32) {
        bytes32 id = _identity[tokenId];
        return id == bytes32(0) ? keccak256(abi.encode("identity", tokenId)) : id;
    }
}

/// @dev Test fixture: a bond owner that tries to re-enter on payment.
contract ReenteringOwner {
    NodeGrantPool internal pool;
    uint256 internal tokenId;

    function arm(NodeGrantPool p, uint256 id) external payable {
        pool = p;
        tokenId = id;
    }

    function stake() external payable {
        pool.addSelfStake{value: msg.value}(tokenId);
    }

    function withdraw() external {
        pool.withdrawSelfStake(tokenId);
    }

    receive() external payable {
        pool.withdrawSelfStake(tokenId);
    }
}

abstract contract PoolFixture is PauseCheck {
    // Owner 2026-11-30 06:45Z: grant 200 SALT, self-stake unbonding 1,814,400 s (21 d),
    // evidence window 1,209,600 s (14 d). Constructor inputs until TOK-ECON-B's values PR puts
    // them in the generated SaltEconomics constants; then these read the generated names.
    uint256 internal constant GRANT = 200 * E.GRAINS_PER_SALT;
    uint256 internal constant NODES_PER_POOL = E.ALLOCATION_NODE_GRANT_POOL_GRAINS / GRANT;
    uint64 internal constant UNBONDING = uint64(E.UNITS_SECONDS_PER_DAY * 21);
    uint64 internal constant EVIDENCE = uint64(E.UNITS_SECONDS_PER_DAY * 14);

    address internal governance = makeAddr("governance");
    address internal orchestrator = makeAddr("orchestrator");
    address internal registry = makeAddr("registry");
    address internal treasury = makeAddr("treasury");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal ceremony = makeAddr("ceremonyDeployer");

    EligibilityFixture internal elig;
    Burner internal burner;
    NodeGrantPool internal pool;

    function _deploy() internal {
        elig = new EligibilityFixture();
        burner = new Burner();
        pool = new NodeGrantPool(governance, orchestrator, registry, treasury, elig, burner, GRANT, UNBONDING, EVIDENCE, ceremony);
        _seal(pool);
        // Block 0 funds the pool with the NODE_GRANT_POOL bucket (GEN-S1 N1-3 wires this).
        vm.deal(address(pool), E.ALLOCATION_NODE_GRANT_POOL_GRAINS);
        elig.set(1, true);
        elig.set(2, true);
        vm.deal(alice, 100 * GRANT);
        vm.deal(bob, 100 * GRANT);
        vm.deal(treasury, E.ALLOCATION_TREASURY_GRAINS);
    }

    /// Ceremony: bind the pause (test switch in place of EmergencyPause) and seal.
    function _seal(NodeGrantPool p) internal {
        if (address(pauseSwitch) == address(0)) _deployPauseSwitch();
        vm.prank(ceremony);
        p.bindPause(IPausable(address(pauseSwitch)));
        vm.prank(ceremony);
        p.seal();
    }

    function _grant(uint256 id, address owner_) internal {
        vm.prank(orchestrator);
        pool.grant(id, owner_);
    }
}

/// @title NodeGrantPoolTest: TOK1B ECON-S2 E2-1, BDD 04 F4, TLA+ GrantPool (T1-3)
/// @notice INV-G1 granted stake never circulates; INV-G2 it returns on exit; INV-G3 slashing
///         burns self-stake first and returns the grant to the pool; INV-G4 treasury top-ups
///         <= 1% of supply per year; INV-G5 no new grant after a slash. Timestamp-only lock.
contract NodeGrantPoolTest is PoolFixture {
    function setUp() public {
        _deploy();
    }

    // ---------------------------------------------------------------- construction

    function test_constructorRefusesZeroInputs() public {
        vm.expectRevert(NodeGrantPool.ZeroAddress.selector);
        new NodeGrantPool(address(0), orchestrator, registry, treasury, elig, burner, GRANT, UNBONDING, EVIDENCE, ceremony);
        vm.expectRevert(NodeGrantPool.ZeroAddress.selector);
        new NodeGrantPool(governance, orchestrator, registry, treasury, IGrantEligibility(address(0)), burner, GRANT, UNBONDING, EVIDENCE, ceremony);
        vm.expectRevert(NodeGrantPool.ZeroAmount.selector);
        new NodeGrantPool(governance, orchestrator, registry, treasury, elig, burner, 0, UNBONDING, EVIDENCE, ceremony);
        vm.expectRevert(NodeGrantPool.ZeroAmount.selector);
        new NodeGrantPool(governance, orchestrator, registry, treasury, elig, burner, GRANT, 0, EVIDENCE, ceremony);
        vm.expectRevert(NodeGrantPool.ZeroAmount.selector);
        new NodeGrantPool(governance, orchestrator, registry, treasury, elig, burner, GRANT, UNBONDING, 0, ceremony);
        vm.expectRevert(NodeGrantPool.GrantAboveBucket.selector);
        new NodeGrantPool(
            governance, orchestrator, registry, treasury, elig, burner, E.ALLOCATION_NODE_GRANT_POOL_GRAINS + 1, UNBONDING, EVIDENCE, ceremony);
    }

    /// TLA+ EquivocationSlashing `_unbond`: unbonding EQUAL to the evidence window lets an
    /// equivocator withdraw before the evidence lands, so the constructor refuses it.
    function test_unbondingEqualToEvidenceWindowRefused() public {
        vm.expectRevert(
            abi.encodeWithSelector(NodeGrantPool.UnbondingNotAboveEvidenceWindow.selector, EVIDENCE, EVIDENCE)
        );
        new NodeGrantPool(governance, orchestrator, registry, treasury, elig, burner, GRANT, EVIDENCE, EVIDENCE, ceremony);
    }

    function test_unbondingBelowEvidenceWindowRefused() public {
        vm.expectRevert(
            abi.encodeWithSelector(NodeGrantPool.UnbondingNotAboveEvidenceWindow.selector, EVIDENCE - 1, EVIDENCE)
        );
        new NodeGrantPool(governance, orchestrator, registry, treasury, elig, burner, GRANT, EVIDENCE - 1, EVIDENCE, ceremony);
    }

    function test_unbondingOneSecondAboveEvidenceWindowAccepted() public {
        NodeGrantPool p =
            new NodeGrantPool(governance, orchestrator, registry, treasury, elig, burner, GRANT, EVIDENCE + 1, EVIDENCE, ceremony);
        assertEq(p.unbondingSeconds(), EVIDENCE + 1);
        assertEq(p.evidenceWindowSeconds(), EVIDENCE);
    }

    // ---------------------------------------------------------------- ceremony bind/seal + pause

    function test_nothingWorksBeforeSeal() public {
        NodeGrantPool p =
            new NodeGrantPool(governance, orchestrator, registry, treasury, elig, burner, GRANT, UNBONDING, EVIDENCE, ceremony);
        vm.deal(address(p), 10 * GRANT);
        vm.prank(orchestrator);
        vm.expectRevert(NodeGrantPool.NotSealed.selector);
        p.grant(1, alice);
        vm.prank(registry);
        vm.expectRevert(NodeGrantPool.NotSealed.selector);
        p.release(1);
        vm.prank(registry);
        vm.expectRevert(NodeGrantPool.NotSealed.selector);
        p.slash(1, bytes32(0));
        vm.prank(treasury);
        vm.expectRevert(NodeGrantPool.NotSealed.selector);
        p.topUp{value: 1}();
        vm.prank(governance);
        vm.expectRevert(NodeGrantPool.NotSealed.selector);
        p.setOrchestrator(bob);
    }

    function test_bindAndSealOnlyCeremonyOnceAndInOrder() public {
        NodeGrantPool p =
            new NodeGrantPool(governance, orchestrator, registry, treasury, elig, burner, GRANT, UNBONDING, EVIDENCE, ceremony);
        IPausable sw = IPausable(address(pauseSwitch));
        vm.prank(stranger_());
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.NotCeremonyDeployer.selector, stranger_()));
        p.bindPause(sw);
        vm.prank(ceremony);
        vm.expectRevert(NodeGrantPool.BindMissing.selector);
        p.seal();
        vm.prank(ceremony);
        p.bindPause(sw);
        vm.prank(ceremony);
        vm.expectRevert(NodeGrantPool.AlreadyBound.selector);
        p.bindPause(sw);
        vm.prank(stranger_());
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.NotCeremonyDeployer.selector, stranger_()));
        p.seal();
        vm.prank(ceremony);
        p.seal();
        assertTrue(p.isSealed());
        vm.prank(ceremony);
        vm.expectRevert(NodeGrantPool.Sealed.selector);
        p.seal();
        vm.prank(ceremony);
        vm.expectRevert(NodeGrantPool.Sealed.selector);
        p.bindPause(sw);
    }

    function test_ceremonyDeployerCannotHoldARole() public {
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.RoleOverlap.selector, governance));
        new NodeGrantPool(governance, orchestrator, registry, treasury, elig, burner, GRANT, UNBONDING, EVIDENCE, governance);
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new NodeGrantPool(
            governance, orchestrator, registry, treasury, elig, burner, GRANT, UNBONDING, EVIDENCE, InitialAdmin.CREATE2_FACTORY
        );
    }

    /// #566 flagged it: grant (the named function) honours EmergencyPause for this contract.
    function test_grantHonoursThePause() public {
        assertPauseBlocks(address(pool), orchestrator, abi.encodeCall(NodeGrantPool.grant, (1, alice)));
        _grant(1, alice); // unpaused: works
        assertEq(pool.totalGranted(), GRANT);
    }

    /// The pause never holds members' stake or blocks slashing.
    function test_pauseDoesNotBlockExitSlashOrWithdraw() public {
        _grant(1, alice);
        vm.prank(alice);
        pool.addSelfStake{value: GRANT}(1);
        pauseSwitch.set(address(pool), true);
        vm.prank(registry);
        pool.release(1);
        vm.warp(block.timestamp + UNBONDING);
        vm.prank(alice);
        pool.withdrawSelfStake(1);
        _grant(2, bob_unpaused());
    }

    function stranger_() internal pure returns (address) {
        return address(0x5757);
    }

    /// @dev Unpause, grant 2, so the test above ends with a working pool.
    function bob_unpaused() internal returns (address) {
        pauseSwitch.set(address(pool), false);
        return bob;
    }

    /// PBA-L2-002: block 0 deploys through the CREATE2 factory; no role may be the factory.
    function test_constructorRefusesFactoryForEveryRole() public {
        address f = InitialAdmin.CREATE2_FACTORY;
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new NodeGrantPool(f, orchestrator, registry, treasury, elig, burner, GRANT, UNBONDING, EVIDENCE, ceremony);
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new NodeGrantPool(governance, f, registry, treasury, elig, burner, GRANT, UNBONDING, EVIDENCE, ceremony);
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new NodeGrantPool(governance, orchestrator, f, treasury, elig, burner, GRANT, UNBONDING, EVIDENCE, ceremony);
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        new NodeGrantPool(governance, orchestrator, registry, f, elig, burner, GRANT, UNBONDING, EVIDENCE, ceremony);
        vm.prank(governance);
        vm.expectRevert(InitialAdmin.InitialAdmin_Create2Factory.selector);
        pool.setOrchestrator(f);
    }

    function test_poolStartsWithTheBucket() public view {
        assertEq(pool.available(), E.ALLOCATION_NODE_GRANT_POOL_GRAINS, "whole bucket available");
        assertEq(pool.totalGranted(), 0);
    }

    function test_plainTransferReverts() public {
        vm.prank(alice);
        (bool ok,) = address(pool).call{value: 1}("");
        assertFalse(ok, "no plain receive");
    }

    // ---------------------------------------------------------------- F4 grant (INV-G1)

    function test_grantBondsStakeWithoutPayingAnyone() public {
        uint256 balBefore = address(pool).balance;
        uint256 aliceBefore = alice.balance;
        _grant(1, alice);
        (NodeGrantPool.Status s, address owner_, uint256 granted, uint256 self_, uint64 unbondAt) = pool.bondOf(1);
        assertEq(uint8(s), uint8(NodeGrantPool.Status.Active));
        assertEq(owner_, alice);
        assertEq(granted, GRANT);
        assertEq(self_, 0);
        assertEq(unbondAt, 0);
        assertEq(address(pool).balance, balBefore, "granted SALT stays in the pool contract");
        assertEq(alice.balance, aliceBefore, "nothing reaches the member");
        assertEq(pool.available(), E.ALLOCATION_NODE_GRANT_POOL_GRAINS - GRANT);
        assertEq(pool.totalGranted(), GRANT);
    }

    function test_grantOnlyOrchestrator() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.Unauthorized.selector, alice));
        pool.grant(1, alice);
    }

    function test_grantNeedsEligibleToken() public {
        vm.prank(orchestrator);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.NotEligible.selector, uint256(3)));
        pool.grant(3, alice);
    }

    function test_grantRefusesZeroOwner() public {
        vm.prank(orchestrator);
        vm.expectRevert(NodeGrantPool.ZeroAddress.selector);
        pool.grant(1, address(0));
    }

    function test_noSecondGrantWhileActive() public {
        _grant(1, alice);
        vm.prank(orchestrator);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.BadStatus.selector, uint256(1), NodeGrantPool.Status.Active));
        pool.grant(1, alice);
    }

    function test_grantRefusedWhenPoolShort() public {
        NodeGrantPool small = new NodeGrantPool(governance, orchestrator, registry, treasury, elig, burner, GRANT, UNBONDING, EVIDENCE, ceremony);
        _seal(small);
        vm.deal(address(small), GRANT - 1);
        vm.prank(orchestrator);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.PoolShort.selector, GRANT - 1, GRANT));
        small.grant(1, alice);
    }

    function test_governanceRotatesOrchestrator() public {
        address next = makeAddr("next");
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.Unauthorized.selector, alice));
        pool.setOrchestrator(next);
        vm.prank(governance);
        pool.setOrchestrator(next);
        vm.prank(orchestrator);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.Unauthorized.selector, orchestrator));
        pool.grant(1, alice);
        vm.prank(next);
        pool.grant(1, alice);
    }

    // ---------------------------------------------------------------- F4 exit (INV-G2)

    function test_releaseReturnsGrantToPoolNotWallet() public {
        _grant(1, alice);
        uint256 aliceBefore = alice.balance;
        vm.prank(registry);
        pool.release(1);
        (NodeGrantPool.Status s,, uint256 granted,,) = pool.bondOf(1);
        assertEq(uint8(s), uint8(NodeGrantPool.Status.Unbonding), "every exit unbonds");
        assertEq(granted, GRANT, "grant held, slashable, through the evidence window");
        (uint64 ret,) = pool.exitTimes(1);
        assertEq(ret, uint64(block.timestamp) + EVIDENCE);
        vm.warp(ret - 1);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.StillLocked.selector, ret));
        pool.returnGrant(1);
        vm.warp(ret);
        vm.prank(bob); // permissionless
        pool.returnGrant(1);
        (s,, granted,,) = pool.bondOf(1);
        assertEq(uint8(s), uint8(NodeGrantPool.Status.Exited));
        assertEq(granted, 0);
        assertEq(pool.available(), E.ALLOCATION_NODE_GRANT_POOL_GRAINS, "grant back in the pool");
        assertEq(alice.balance, aliceBefore, "grant never reaches the member");
    }

    /// Owner 06:45Z: the granted stake is soulbound to the node and never withdrawable.
    function test_grantNeverWithdrawable() public {
        _grant(1, alice);
        vm.prank(registry);
        pool.release(1);
        vm.warp(block.timestamp + UNBONDING + 1);
        vm.prank(alice);
        vm.expectRevert(NodeGrantPool.ZeroAmount.selector);
        pool.withdrawSelfStake(1);
        uint256 aliceBefore = alice.balance;
        pool.returnGrant(1);
        assertEq(alice.balance, aliceBefore);
        assertEq(pool.available(), E.ALLOCATION_NODE_GRANT_POOL_GRAINS);
    }

    /// Owner 06:45Z: evidence that lands inside the window still slashes the exiting bond.
    function test_grantSlashableThroughEvidenceWindow() public {
        _grant(1, alice);
        vm.prank(alice);
        pool.addSelfStake{value: GRANT}(1);
        vm.prank(registry);
        pool.release(1);
        vm.warp(block.timestamp + EVIDENCE - 1);
        vm.prank(registry);
        pool.slash(1, keccak256("in window"));
        assertEq(address(burner).balance, GRANT, "self-stake burned");
        assertEq(pool.available(), E.ALLOCATION_NODE_GRANT_POOL_GRAINS, "grant to the pool");
        assertEq(pool.totalGranted(), 0);
    }

    /// A2C-03: the ValidatorRegistryV2 IValidatorStake views.
    function test_registryStakeViews() public {
        assertEq(pool.minStake(), GRANT);
        assertEq(pool.stakeOf(1), 0, "no bond, no stake");
        _grant(1, alice);
        assertEq(pool.stakeOf(1), GRANT, "granted stake = s_min, weight 1");
        vm.prank(alice);
        pool.addSelfStake{value: 3 * GRANT}(1);
        assertEq(pool.stakeOf(1), 4 * GRANT);
        vm.prank(registry);
        pool.release(1);
        assertEq(pool.stakeOf(1), 0, "an exiting bond carries no weight");
    }

    /// The owner's values: 200 SALT grant, 21 d self-stake unbonding > 14 d evidence window.
    function test_ownerValues() public view {
        assertEq(pool.bondRequirement(), 200 * E.GRAINS_PER_SALT);
        assertEq(pool.unbondingSeconds(), 1_814_400);
        assertEq(pool.evidenceWindowSeconds(), 1_209_600);
        assertGt(pool.unbondingSeconds(), pool.evidenceWindowSeconds());
    }

    function test_releaseOnlyRegistry() public {
        _grant(1, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.Unauthorized.selector, alice));
        pool.release(1);
    }

    function test_regrantAfterCleanExit() public {
        _grant(1, alice);
        vm.prank(registry);
        pool.release(1);
        // Not before the unbonding window: late evidence must still find the bond.
        vm.prank(orchestrator);
        vm.expectRevert(
            abi.encodeWithSelector(NodeGrantPool.BadStatus.selector, uint256(1), NodeGrantPool.Status.Unbonding)
        );
        pool.grant(1, alice);
        vm.warp(block.timestamp + UNBONDING);
        _grant(1, alice);
        (NodeGrantPool.Status s,,,,) = pool.bondOf(1);
        assertEq(uint8(s), uint8(NodeGrantPool.Status.Active));
    }

    // ---------------------------------------------------------------- self-stake and the timestamp lock

    function test_selfStakeOnlyBondOwnerWhileActive() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.BadStatus.selector, uint256(1), NodeGrantPool.Status.None));
        pool.addSelfStake{value: GRANT}(1);
        _grant(1, alice);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.Unauthorized.selector, bob));
        pool.addSelfStake{value: GRANT}(1);
        vm.prank(alice);
        vm.expectRevert(NodeGrantPool.ZeroAmount.selector);
        pool.addSelfStake{value: 0}(1);
        vm.prank(alice);
        pool.addSelfStake{value: 3 * GRANT}(1);
        (,,, uint256 self_,) = pool.bondOf(1);
        assertEq(self_, 3 * GRANT);
        assertEq(pool.available(), E.ALLOCATION_NODE_GRANT_POOL_GRAINS - GRANT, "self-stake is not pool money");
    }

    function test_selfStakeUnbondsByTimestampOnly() public {
        _grant(1, alice);
        vm.prank(alice);
        pool.addSelfStake{value: 2 * GRANT}(1);
        uint256 aliceAfterStake = alice.balance;
        vm.prank(registry);
        pool.release(1);
        (NodeGrantPool.Status s,,,, uint64 unbondAt) = pool.bondOf(1);
        assertEq(uint8(s), uint8(NodeGrantPool.Status.Unbonding));
        assertEq(unbondAt, uint64(block.timestamp) + UNBONDING);

        // Blocks alone never open the lock: only the timestamp does.
        vm.roll(block.number + 10_000_000);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.StillLocked.selector, unbondAt));
        pool.withdrawSelfStake(1);

        vm.warp(unbondAt - 1);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.StillLocked.selector, unbondAt));
        pool.withdrawSelfStake(1);

        vm.warp(unbondAt);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.Unauthorized.selector, bob));
        pool.withdrawSelfStake(1);
        vm.prank(alice);
        pool.withdrawSelfStake(1);
        assertEq(alice.balance, aliceAfterStake + 2 * GRANT, "exactly the self-stake comes back");
        uint256 self_;
        (s,,, self_,) = pool.bondOf(1);
        assertEq(uint8(s), uint8(NodeGrantPool.Status.Exited));
        assertEq(self_, 0);
        assertEq(pool.available(), E.ALLOCATION_NODE_GRANT_POOL_GRAINS, "pool whole again");
    }

    function test_noRegrantWhileUnbonding() public {
        _grant(1, alice);
        vm.prank(alice);
        pool.addSelfStake{value: GRANT}(1);
        vm.prank(registry);
        pool.release(1);
        vm.prank(orchestrator);
        vm.expectRevert(
            abi.encodeWithSelector(NodeGrantPool.BadStatus.selector, uint256(1), NodeGrantPool.Status.Unbonding)
        );
        pool.grant(1, alice);
    }

    function test_withdrawIsNotReentrant() public {
        ReenteringOwner evil = new ReenteringOwner();
        evil.arm(pool, 2);
        _grant(2, address(evil));
        vm.deal(address(this), GRANT);
        evil.stake{value: GRANT}();
        vm.prank(registry);
        pool.release(2);
        vm.warp(block.timestamp + UNBONDING);
        vm.expectRevert(NodeGrantPool.PaymentFailed.selector);
        evil.withdraw();
    }

    // ---------------------------------------------------------------- slashing (INV-G3, INV-G5)

    function test_slashBurnsSelfStakeAndReturnsGrant() public {
        _grant(1, alice);
        vm.prank(alice);
        pool.addSelfStake{value: 2 * GRANT}(1);
        uint256 aliceBefore = alice.balance;
        vm.prank(registry);
        pool.slash(1, keccak256("equivocation"));
        (NodeGrantPool.Status s,, uint256 granted, uint256 self_,) = pool.bondOf(1);
        assertEq(uint8(s), uint8(NodeGrantPool.Status.Suspended));
        assertEq(granted, 0);
        assertEq(self_, 0);
        assertEq(address(burner).balance, 2 * GRANT, "self-stake burned");
        assertEq(pool.available(), E.ALLOCATION_NODE_GRANT_POOL_GRAINS, "grant back in the pool, not paid out");
        assertEq(alice.balance, aliceBefore, "nothing to the member");
        assertTrue(pool.slashed(1));
    }

    function test_slashDuringUnbondingStillBurns() public {
        _grant(1, alice);
        vm.prank(alice);
        pool.addSelfStake{value: GRANT}(1);
        vm.prank(registry);
        pool.release(1);
        vm.prank(registry);
        pool.slash(1, keccak256("late evidence"));
        assertEq(address(burner).balance, GRANT);
        vm.warp(block.timestamp + UNBONDING);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(NodeGrantPool.BadStatus.selector, uint256(1), NodeGrantPool.Status.Suspended)
        );
        pool.withdrawSelfStake(1);
    }

    /// Review TOK-REV-5 finding 1: evidence after a grant-only exit still blocks a re-grant.
    function test_lateEvidenceAfterGrantOnlyExit() public {
        _grant(1, alice);
        vm.prank(registry);
        pool.release(1);
        vm.warp(block.timestamp + UNBONDING + 1);
        vm.prank(registry);
        pool.slash(1, keccak256("late"));
        (NodeGrantPool.Status s,,,,) = pool.bondOf(1);
        assertEq(uint8(s), uint8(NodeGrantPool.Status.Suspended));
        assertEq(address(burner).balance, 0, "nothing to burn");
        assertEq(pool.available(), E.ALLOCATION_NODE_GRANT_POOL_GRAINS);
        vm.prank(orchestrator);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.SlashedIdentity.selector, uint256(1)));
        pool.grant(1, alice);
    }

    function test_lateEvidenceAfterWithdraw() public {
        _grant(1, alice);
        vm.prank(alice);
        pool.addSelfStake{value: GRANT}(1);
        vm.prank(registry);
        pool.release(1);
        vm.warp(block.timestamp + UNBONDING);
        vm.prank(alice);
        pool.withdrawSelfStake(1);
        vm.prank(registry);
        pool.slash(1, keccak256("late"));
        assertTrue(pool.slashed(1));
        vm.prank(orchestrator);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.SlashedIdentity.selector, uint256(1)));
        pool.grant(1, alice);
    }

    /// Review finding 3: INV-G5 is per identity. A token re-issued to a slashed person (same
    /// identity key) is refused, and so is a token with no identity key.
    function test_reissuedTokenOfSlashedIdentityRefused() public {
        bytes32 person = keccak256("person-x");
        elig.setIdentity(1, person);
        _grant(1, alice);
        vm.prank(registry);
        pool.slash(1, bytes32("eq"));
        assertTrue(pool.slashedIdentity(person));
        assertEq(pool.identityOfBond(1), person);
        elig.set(5, true);
        elig.setIdentity(5, person);
        vm.prank(orchestrator);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.SlashedIdentity.selector, uint256(5)));
        pool.grant(5, alice);
        // A different person is unaffected.
        elig.set(6, true);
        _grant(6, bob);
    }

    function test_slashOnlyRegistryAndOnlyBonded() public {
        vm.prank(registry);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.BadStatus.selector, uint256(1), NodeGrantPool.Status.None));
        pool.slash(1, bytes32(0));
        _grant(1, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.Unauthorized.selector, alice));
        pool.slash(1, bytes32(0));
    }

    function test_slashedIdentityNeverRegranted() public {
        _grant(1, alice);
        vm.prank(registry);
        pool.slash(1, bytes32(0));
        vm.prank(orchestrator);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.SlashedIdentity.selector, uint256(1)));
        pool.grant(1, alice);
    }

    // ---------------------------------------------------------------- top-up cap (INV-G4)

    function test_topUpCapIsOnePercentOfSupplyPerYear() public view {
        assertEq(pool.topUpCapPerYear(), E.MAX_SUPPLY_GRAINS * E.GRANT_POOL_TREASURY_TOPUP_CAP_BPS_PER_YEAR / 10_000);
    }

    function test_topUpOnlyTreasuryAndCapped() public {
        uint256 cap = pool.topUpCapPerYear();
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.Unauthorized.selector, alice));
        pool.topUp{value: 1}();

        vm.prank(treasury);
        pool.topUp{value: cap - 1}();
        vm.prank(treasury);
        pool.topUp{value: 1}();
        assertEq(pool.toppedUpIn(0), cap);
        vm.prank(treasury);
        vm.expectRevert(abi.encodeWithSelector(NodeGrantPool.TopUpCapExceeded.selector, uint256(0), cap, uint256(1)));
        pool.topUp{value: 1}();

        // The next year (Julian years from deployment, SaltEconomics) opens a fresh cap.
        vm.warp(block.timestamp + E.UNITS_SECONDS_PER_YEAR);
        vm.prank(treasury);
        pool.topUp{value: cap}();
        assertEq(pool.toppedUpIn(1), cap);
        assertEq(pool.available(), E.ALLOCATION_NODE_GRANT_POOL_GRAINS + 2 * cap);
    }

    function test_topUpZeroReverts() public {
        vm.prank(treasury);
        vm.expectRevert(NodeGrantPool.ZeroAmount.selector);
        pool.topUp{value: 0}();
    }

    // ---------------------------------------------------------------- SALT SUPPLY SCALE

    /// @notice The only SALT amount the pool derives is the top-up cap, a fraction of supply:
    ///         dividing the supply by 1,000 divides the cap by exactly 1,000, with no rounding
    ///         to zero at the smallest live scale.
    function test_topUpCapScalesWithSupply() public view {
        uint256 s = E.MAX_SUPPLY_GRAINS;
        assertEq(pool.topUpCapFor(s / 1000) * 1000, pool.topUpCapFor(s), "1/1000 scale is exact");
        assertEq(pool.topUpCapFor(s * 1000), pool.topUpCapFor(s) * 1000, "1T testnet scale is exact");
        assertGt(pool.topUpCapFor(s / 1000), 0, "no rounding to zero");
    }

    /// @notice X8: the views core reads (grant_status.rs) equal the generated constants.
    function test_viewsEqualGeneratedConstants() public view {
        assertEq(pool.grantPoolAllocation(), E.ALLOCATION_NODE_GRANT_POOL_GRAINS);
        assertEq(pool.grantPoolAllocation(), E.MAX_SUPPLY_GRAINS * E.ALLOCATION_NODE_GRANT_POOL_BPS / 10_000);
        assertEq(pool.bondRequirement(), GRANT);
        assertEq(pool.remainingGrantBudget(), E.ALLOCATION_NODE_GRANT_POOL_GRAINS);
        assertEq(pool.grantsRemaining(), NODES_PER_POOL);
    }

    function test_viewsTrackGrants() public {
        _grant(1, alice);
        assertEq(pool.remainingGrantBudget(), E.ALLOCATION_NODE_GRANT_POOL_GRAINS - GRANT);
        assertEq(pool.grantsRemaining(), NODES_PER_POOL - 1);
    }

    /// @notice SALT SUPPLY SCALE: a pool at 1/1000 of the scale (bucket and grant both divided)
    ///         reports every amount divided by exactly 1,000, none rounded to zero, and the same
    ///         number of grants.
    function test_viewsAtOneThousandthScale() public {
        uint256 bucket = E.ALLOCATION_NODE_GRANT_POOL_GRAINS / 1000;
        NodeGrantPool small =
            new NodeGrantPool(governance, orchestrator, registry, treasury, elig, burner, GRANT / 1000, UNBONDING, EVIDENCE, ceremony);
        _seal(small);
        vm.deal(address(small), bucket);
        assertEq(bucket * 1000, E.ALLOCATION_NODE_GRANT_POOL_GRAINS, "bucket divides exactly");
        assertEq(small.bondRequirement() * 1000, pool.bondRequirement(), "bond divides exactly");
        assertEq(small.remainingGrantBudget() * 1000, pool.remainingGrantBudget());
        assertEq(small.grantsRemaining(), pool.grantsRemaining(), "same grant count");
        assertGt(small.bondRequirement(), 0, "smallest live amount not zero");
        assertGt(small.topUpCapFor(E.MAX_SUPPLY_GRAINS / 1000), 0);
        vm.prank(orchestrator);
        small.grant(1, alice);
        (,, uint256 granted,,) = small.bondOf(1);
        assertEq(granted * 1000, GRANT);
    }
}

/// @dev Handler for the invariant suite: random walks of the GrantPool actions.
contract GrantPoolHandler is Test {
    NodeGrantPool internal pool;
    address internal orchestrator;
    address internal registry;
    address internal treasury;
    uint256 internal immutable grant;
    address[3] internal owners;

    uint256 public selfDeposited;
    uint256 public paidToOwners;
    uint256 public toppedUp;

    constructor(NodeGrantPool p, address o, address r, address t, uint256 g) {
        pool = p;
        orchestrator = o;
        registry = r;
        treasury = t;
        grant = g;
        for (uint256 i; i < 3; ++i) {
            owners[i] = address(uint160(0xA11CE + i));
            vm.deal(owners[i], 1000 * g);
        }
    }

    function _id(uint256 seed) internal pure returns (uint256) {
        return 1 + (seed % 3);
    }

    function doGrant(uint256 seed) external {
        uint256 id = _id(seed);
        (NodeGrantPool.Status s,,,,) = pool.bondOf(id);
        (,,, uint256 self_,) = pool.bondOf(id);
        (uint64 ret,) = pool.exitTimes(id);
        bool exitDone = s == NodeGrantPool.Status.Unbonding && self_ == 0 && block.timestamp >= ret;
        if ((s != NodeGrantPool.Status.None && s != NodeGrantPool.Status.Exited && !exitDone) || pool.slashed(id)) {
            return;
        }
        if (pool.available() < grant) return;
        vm.prank(orchestrator);
        pool.grant(id, owners[id - 1]);
    }

    function doSelfStake(uint256 seed, uint256 amt) external {
        uint256 id = _id(seed);
        (NodeGrantPool.Status s,,,,) = pool.bondOf(id);
        if (s != NodeGrantPool.Status.Active) return;
        amt = bound(amt, 1, 3 * grant);
        address o = owners[id - 1];
        if (o.balance < amt) return;
        vm.prank(o);
        pool.addSelfStake{value: amt}(id);
        selfDeposited += amt;
    }

    function doRelease(uint256 seed) external {
        uint256 id = _id(seed);
        (NodeGrantPool.Status s,,,,) = pool.bondOf(id);
        if (s != NodeGrantPool.Status.Active) return;
        vm.prank(registry);
        pool.release(id);
    }

    function doSlash(uint256 seed) external {
        uint256 id = _id(seed);
        (NodeGrantPool.Status s,,,,) = pool.bondOf(id);
        if (s == NodeGrantPool.Status.None || s == NodeGrantPool.Status.Suspended) return;
        vm.prank(registry);
        pool.slash(id, bytes32(seed));
    }

    function doWithdraw(uint256 seed) external {
        uint256 id = _id(seed);
        (NodeGrantPool.Status s,,, uint256 self_, uint64 unbondAt) = pool.bondOf(id);
        if (s != NodeGrantPool.Status.Unbonding || self_ == 0) return;
        if (block.timestamp < unbondAt) vm.warp(unbondAt);
        address o = owners[id - 1];
        uint256 before = o.balance;
        vm.prank(o);
        pool.withdrawSelfStake(id);
        paidToOwners += o.balance - before;
        require(o.balance - before == self_, "withdraw pays exactly the self-stake");
    }

    function doReturnGrant(uint256 seed) external {
        uint256 id = _id(seed);
        (NodeGrantPool.Status s,, uint256 granted,,) = pool.bondOf(id);
        if (s != NodeGrantPool.Status.Unbonding || granted == 0) return;
        (uint64 ret,) = pool.exitTimes(id);
        if (block.timestamp < ret) vm.warp(ret);
        pool.returnGrant(id);
    }

    function doTopUp(uint256 amt) external {
        uint256 year = pool.currentYear();
        uint256 room = pool.topUpCapPerYear() - pool.toppedUpIn(year);
        if (room == 0) return;
        amt = bound(amt, 1, room);
        vm.deal(treasury, amt);
        vm.prank(treasury);
        pool.topUp{value: amt}();
        toppedUp += amt;
    }

    function doWarp(uint256 secs) external {
        vm.warp(block.timestamp + bound(secs, 1, 400 days));
    }

    function ownerAt(uint256 i) external view returns (address) {
        return owners[i];
    }
}

/// @title NodeGrantPoolInvariants: the TLA+ GrantPool invariants on the real contract
contract NodeGrantPoolInvariants is StdInvariant, PoolFixture {
    GrantPoolHandler internal h;

    function setUp() public {
        _deploy();
        elig.set(3, true);
        h = new GrantPoolHandler(pool, orchestrator, registry, treasury, GRANT);
        targetContract(address(h));
    }

    /// Conservation: every grain the contract holds is pool, granted or self-stake.
    function invariant_conservation() public view {
        assertEq(address(pool).balance, pool.available() + pool.totalGranted() + pool.totalSelfStake());
        assertEq(
            address(pool).balance + address(burner).balance + h.paidToOwners(),
            E.ALLOCATION_NODE_GRANT_POOL_GRAINS + h.toppedUp() + h.selfDeposited(),
            "no grain created or lost"
        );
    }

    /// INV-G1/G3: owners never receive more than their own self-stake.
    function invariant_grantedNeverCirculates() public view {
        assertLe(h.paidToOwners() + address(burner).balance, h.selfDeposited());
    }

    /// Granted stake sits only with active bonds; INV-G5 slashed identities hold no grant.
    function invariant_grantedOnlyWhileActive() public view {
        uint256 sum;
        for (uint256 id = 1; id <= 3; ++id) {
            (NodeGrantPool.Status s,, uint256 granted,,) = pool.bondOf(id);
            if (granted > 0) {
                assertTrue(
                    s == NodeGrantPool.Status.Active || s == NodeGrantPool.Status.Unbonding,
                    "granted only while bonded or in the evidence window"
                );
            }
            if (pool.slashed(id)) assertEq(granted, 0);
            sum += granted;
        }
        assertEq(sum, pool.totalGranted());
    }

    /// INV-G4.
    function invariant_topUpWithinCap() public view {
        assertLe(pool.toppedUpIn(pool.currentYear()), pool.topUpCapPerYear());
    }
}
