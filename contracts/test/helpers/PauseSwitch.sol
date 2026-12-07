// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {IPausable} from "../../src/governance/IPausable.sol";

/// @title PauseSwitch: test-only IPausable with a per-target switch
/// @notice TOK1B A2C-08 test helper (interface in codex/LOG.md 2026-11-30T08:08Z). Unit tests of
///         a named block-0 contract construct it with this switch in place of the EmergencyPause
///         address; the real EmergencyPause (#519) answers the same isPaused(target) call, and
///         the block-0 integration test (N1-3 part 2) wires the real one.
contract PauseSwitch is IPausable {
    mapping(address => bool) public paused;

    function set(address target, bool on) external {
        paused[target] = on;
    }

    function isPaused(address target) external view returns (bool) {
        return paused[target];
    }
}

/// @title PauseCheck: one assertion per named function
/// @notice `assertPauseBlocks(target, caller, data)` proves that `target` reads the pause for
///         ITSELF: with `target` paused the call reverts with exactly ContractPaused(target), and
///         with only a different address paused it does not revert with ContractPaused. Each
///         consumer test also runs the same call unpaused and checks its effect.
abstract contract PauseCheck is Test {
    PauseSwitch internal pauseSwitch;

    function _deployPauseSwitch() internal returns (IPausable) {
        pauseSwitch = new PauseSwitch();
        return IPausable(address(pauseSwitch));
    }

    /// @return blocked true iff the paused call reverted with ContractPaused(target) and the call
    ///         with another address paused did not revert with ContractPaused.
    function pauseBlocks(address target, address caller, bytes memory data) internal returns (bool blocked) {
        uint256 snap = vm.snapshotState();
        pauseSwitch.set(target, true);
        vm.prank(caller);
        (bool ok, bytes memory ret) = target.call(data);
        bool revertedPaused = !ok && keccak256(ret) == keccak256(abi.encodeWithSelector(IPausable.ContractPaused.selector, target));
        vm.revertToState(snap);

        snap = vm.snapshotState();
        pauseSwitch.set(address(uint160(target) ^ 1), true);
        vm.prank(caller);
        (ok, ret) = target.call(data);
        bool otherBlocked = !ok && ret.length >= 4 && bytes4(ret) == IPausable.ContractPaused.selector;
        vm.revertToState(snap);
        return revertedPaused && !otherBlocked;
    }

    function assertPauseBlocks(address target, address caller, bytes memory data) internal {
        assertTrue(pauseBlocks(target, caller, data), "named function must revert ContractPaused(target) while target is paused");
    }
}
