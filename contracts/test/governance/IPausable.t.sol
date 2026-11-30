// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {IPausable} from "../../src/governance/IPausable.sol";
import {PauseCheck} from "../helpers/PauseSwitch.sol";

/// A named contract wired per the BIND/SEAL interface: bindPause once by the ceremony deployer,
/// seal() requires it, the named function works only once sealed and starts with the one line.
contract WiredConsumer {
    address public immutable ceremonyDeployer;
    IPausable public pause;
    bool public isSealed;
    uint256 public hits;

    error ZeroPause();
    error NotCeremonyDeployer();
    error AlreadyBound();
    error Sealed();
    error NotSealed();
    error BindMissing();

    constructor(address deployer) {
        ceremonyDeployer = deployer;
    }

    function bindPause(IPausable pause_) external {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer();
        if (isSealed) revert Sealed();
        if (address(pause) != address(0)) revert AlreadyBound();
        if (address(pause_) == address(0)) revert ZeroPause();
        pause = pause_;
    }

    function seal() external {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer();
        if (isSealed) revert Sealed();
        if (address(pause) == address(0)) revert BindMissing();
        isSealed = true;
    }

    function act() external {
        if (!isSealed) revert NotSealed();
        if (pause.isPaused(address(this))) revert IPausable.ContractPaused(address(this));
        ++hits;
    }
}

/// Forgot the check.
contract UnwiredConsumer {
    uint256 public hits;

    function act() external {
        ++hits;
    }
}

/// Checks the pause of the wrong address (e.g. the caller), so pausing it does nothing.
contract WrongTargetConsumer {
    IPausable public immutable pause;

    constructor(IPausable pause_) {
        pause = pause_;
    }

    function act() external view {
        if (pause.isPaused(msg.sender)) revert IPausable.ContractPaused(msg.sender);
    }
}

/// Reverts on any pause, not only its own (a global switch is not the named-contract pause).
contract AnyPauseConsumer {
    IPausable public immutable pause;
    address public immutable other;

    constructor(IPausable pause_, address other_) {
        pause = pause_;
        other = other_;
    }

    function act() external view {
        if (pause.isPaused(address(this)) || pause.isPaused(address(uint160(address(this)) ^ 1))) {
            revert IPausable.ContractPaused(address(this));
        }
    }
}

contract IPausableTest is PauseCheck {
    IPausable internal p;
    address internal user = address(0xBEEF);

    function setUp() public {
        p = _deployPauseSwitch();
    }

    function _wired() internal returns (WiredConsumer c) {
        c = new WiredConsumer(address(this));
        c.bindPause(p);
        c.seal();
    }

    function test_wired_consumer_is_blocked_only_by_its_own_pause() public {
        WiredConsumer c = _wired();
        assertPauseBlocks(address(c), user, abi.encodeCall(WiredConsumer.act, ()));
        vm.prank(user);
        c.act();
        assertEq(c.hits(), 1, "unpaused call runs");
    }

    function test_pause_switch_reports_per_target() public {
        WiredConsumer c = _wired();
        pauseSwitch.set(address(c), true);
        assertTrue(p.isPaused(address(c)));
        assertFalse(p.isPaused(user));
        vm.expectRevert(abi.encodeWithSelector(IPausable.ContractPaused.selector, address(c)));
        c.act();
    }

    function test_zero_pause_refused() public {
        WiredConsumer c = new WiredConsumer(address(this));
        vm.expectRevert(WiredConsumer.ZeroPause.selector);
        c.bindPause(IPausable(address(0)));
    }

    /// The bind is one-shot, ceremony-only, required by seal, and the named function is closed
    /// until sealed.
    function test_bind_pause_ceremony_rules() public {
        WiredConsumer c = new WiredConsumer(address(this));
        vm.expectRevert(WiredConsumer.NotSealed.selector);
        c.act();
        vm.expectRevert(WiredConsumer.BindMissing.selector);
        c.seal();
        vm.prank(user);
        vm.expectRevert(WiredConsumer.NotCeremonyDeployer.selector);
        c.bindPause(p);
        c.bindPause(p);
        vm.expectRevert(WiredConsumer.AlreadyBound.selector);
        c.bindPause(p);
        c.seal();
        vm.expectRevert(WiredConsumer.Sealed.selector);
        c.bindPause(p);
    }

    function test_helper_catches_a_missing_check() public {
        UnwiredConsumer c = new UnwiredConsumer();
        assertFalse(pauseBlocks(address(c), user, abi.encodeCall(UnwiredConsumer.act, ())));
    }

    function test_helper_catches_a_check_on_the_wrong_address() public {
        WrongTargetConsumer c = new WrongTargetConsumer(p);
        assertFalse(pauseBlocks(address(c), user, abi.encodeCall(WrongTargetConsumer.act, ())));
    }

    function test_helper_catches_a_check_on_any_address() public {
        AnyPauseConsumer c = new AnyPauseConsumer(p, user);
        assertFalse(pauseBlocks(address(c), user, abi.encodeCall(AnyPauseConsumer.act, ())));
    }

    function test_helper_leaves_no_state_behind() public {
        WiredConsumer c = _wired();
        assertPauseBlocks(address(c), user, abi.encodeCall(WiredConsumer.act, ()));
        assertFalse(p.isPaused(address(c)));
        assertFalse(p.isPaused(address(uint160(address(c)) ^ 1)));
    }
}
