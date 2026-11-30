// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import "forge-std/Test.sol";

import {GrantedStakeHandler} from "./GrantedStakeProperties.sol";
import {NodeGrantPool, IGrantEligibility} from "../../../src/econ/NodeGrantPool.sol";
import {Burner} from "../../../src/lib/Burner.sol";
import {SaltEconomics as E} from "../../../src/lib/SaltEconomics.sol";

/// TOK1B A1-3 on the real NodeGrantPool (E2-1): the INV-G1..G5 suite of GrantedStakeHandler,
/// wired through the posted X8 interface. The handler is governance, orchestrator, registry
/// and treasury. The genesis balance is the NODE_GRANT_POOL bucket.

/// Test fixture: every token id is eligible (the SBT v2 status check is X5's job).
contract AllEligible is IGrantEligibility {
    function isEligible(uint256) external pure returns (bool) {
        return true;
    }
}

contract NodeGrantPoolHandler is GrantedStakeHandler {
    uint256 public constant GENESIS = E.ALLOCATION_NODE_GRANT_POOL_GRAINS;
    uint256 public constant GRANT = GENESIS / 1_000;
    NodeGrantPool public immutable target;

    constructor() {
        target = new NodeGrantPool(
            address(this), address(this), address(this), address(this), new AllEligible(), new Burner(), GRANT, 7 days
        );
        vm.deal(address(target), GENESIS);
        funded = GENESIS;
    }

    function supply() public pure override returns (uint256) {
        return E.MAX_SUPPLY_GRAINS;
    }

    function custody() public view override returns (address) {
        return address(target);
    }

    function pool() public view override returns (uint256) {
        return target.available();
    }

    function granted(uint256 id) public view override returns (uint256 g) {
        (,, g,,) = target.bondOf(id);
    }

    function selfStake(uint256 id) public view override returns (uint256 s) {
        (,,, s,) = target.bondOf(id);
    }

    function _year() internal view override returns (uint256) {
        return target.currentYear();
    }

    function _call(address as_, uint256 value, bytes memory data) internal returns (bool ok) {
        if (as_ != address(this)) vm.prank(as_);
        (ok,) = address(target).call{value: value}(data);
    }

    function _grant(uint256 id) internal override returns (bool) {
        return _call(address(this), 0, abi.encodeCall(NodeGrantPool.grant, (id, actors[id])));
    }

    function _bondSelf(uint256 id, uint256 amount) internal override returns (bool) {
        return _call(actors[id], amount, abi.encodeCall(NodeGrantPool.addSelfStake, (id)));
    }

    function _exit(uint256 id) internal override returns (bool) {
        return _call(address(this), 0, abi.encodeCall(NodeGrantPool.release, (id)));
    }

    function _withdrawSelf(uint256 id) internal override returns (bool) {
        return _call(actors[id], 0, abi.encodeCall(NodeGrantPool.withdrawSelfStake, (id)));
    }

    /// slash takes the whole bond.
    function _slash(uint256 id, uint256) internal override returns (bool ok, uint256 taken) {
        taken = selfStake(id) + granted(id);
        ok = _call(address(this), 0, abi.encodeCall(NodeGrantPool.slash, (id, bytes32("evidence"))));
    }

    function _topUp(uint256 amount) internal override returns (bool) {
        return _call(address(this), amount, abi.encodeCall(NodeGrantPool.topUp, ()));
    }

    function _attack(address caller, uint256 id, uint8 which) internal override returns (bool) {
        uint8 w = which % 5;
        if (w == 0) return _call(caller, 0, abi.encodeCall(NodeGrantPool.grant, (id, caller)));
        if (w == 1) return _call(caller, 0, abi.encodeCall(NodeGrantPool.slash, (id, bytes32(0))));
        if (w == 2) return _call(caller, 0, abi.encodeCall(NodeGrantPool.release, (id)));
        if (w == 3) return _call(caller, 0, abi.encodeCall(NodeGrantPool.setOrchestrator, (caller)));
        if (caller == actors[id]) return false; // the owner's own withdraw is not an attack
        return _call(caller, 0, abi.encodeCall(NodeGrantPool.withdrawSelfStake, (id)));
    }
}

contract NodeGrantPoolInvariant is Test {
    NodeGrantPoolHandler internal h;

    function setUp() public {
        h = new NodeGrantPoolHandler();
        bytes4[] memory sels = new bytes4[](8);
        sels[0] = GrantedStakeHandler.grant.selector;
        sels[1] = GrantedStakeHandler.bondSelf.selector;
        sels[2] = GrantedStakeHandler.exit.selector;
        sels[3] = GrantedStakeHandler.slash.selector;
        sels[4] = GrantedStakeHandler.topUp.selector;
        sels[5] = GrantedStakeHandler.attack.selector;
        sels[6] = GrantedStakeHandler.warp.selector;
        sels[7] = GrantedStakeHandler.withdrawSelf.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sels}));
        targetContract(address(h));
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 64
    function invariant_nodeGrantPoolProperties() public view {
        assertTrue(h.checkGrantedPrincipalConserved(), "INV-G1/G2/G3: granted principal left the pool system");
        assertTrue(h.checkCustodyHoldsPoolAndGrants(), "INV-G1: custody short of pool + grants");
        assertTrue(h.checkNoGrantReachesAWallet(), "INV-G1: granted SALT reached a wallet");
        assertTrue(h.checkExitReturnsGrantToPool(), "INV-G2: exit left granted stake");
        assertTrue(h.checkSlashOrder(), "INV-G3: slash did not take self-stake first");
        assertTrue(h.checkTopUpCap(), "INV-G4: top-up above 1% of supply in a year");
        assertTrue(h.checkNoGrantAfterSlash(), "INV-G5: slashed identity got a new grant");
        assertTrue(h.checkAttackerNeverSucceeds(), "INV-G1: unauthorised value path succeeded");
    }

    /// A scripted lifecycle: grant, self-stake, exit, unbond, withdraw, re-grant, slash, top-up.
    function test_lifecycleKeepsEveryProperty() public {
        h.grant(0);
        h.bondSelf(0, 10 ether);
        h.exit(0);
        h.withdrawSelf(0); // still locked: refused
        h.warp(8 days);
        h.withdrawSelf(0);
        h.grant(0);
        h.grant(1);
        h.bondSelf(1, 5 ether);
        h.slash(1, 1);
        h.grant(1); // slashed: refused
        h.topUp(1 ether);
        for (uint8 w = 0; w < 5; w++) h.attack(0, w);
        assertEq(h.selfStake(0), 0);
        assertEq(h.granted(1), 0);
        assertTrue(h.checkGrantedPrincipalConserved());
        assertTrue(h.checkNoGrantReachesAWallet());
        assertTrue(h.checkSlashOrder());
        assertTrue(h.checkNoGrantAfterSlash());
        assertTrue(h.checkAttackerNeverSucceeds());
        assertTrue(h.checkTopUpCap());
    }
}
