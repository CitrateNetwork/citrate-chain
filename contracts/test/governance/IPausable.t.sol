// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {IPausable} from "../../src/governance/IPausable.sol";
import {PauseCheck} from "../helpers/PauseSwitch.sol";

/// A named contract wired as codex/LOG.md 08:08Z asks: constructor arg, one-line check.
contract WiredConsumer {
    IPausable public immutable pause;
    uint256 public hits;

    error ZeroPause();

    constructor(IPausable pause_) {
        if (address(pause_) == address(0)) revert ZeroPause();
        pause = pause_;
    }

    function act() external {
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

    function test_wired_consumer_is_blocked_only_by_its_own_pause() public {
        WiredConsumer c = new WiredConsumer(p);
        assertPauseBlocks(address(c), user, abi.encodeCall(WiredConsumer.act, ()));
        vm.prank(user);
        c.act();
        assertEq(c.hits(), 1, "unpaused call runs");
    }

    function test_pause_switch_reports_per_target() public {
        WiredConsumer c = new WiredConsumer(p);
        pauseSwitch.set(address(c), true);
        assertTrue(p.isPaused(address(c)));
        assertFalse(p.isPaused(user));
        vm.expectRevert(abi.encodeWithSelector(IPausable.ContractPaused.selector, address(c)));
        c.act();
    }

    function test_zero_pause_refused() public {
        vm.expectRevert(WiredConsumer.ZeroPause.selector);
        new WiredConsumer(IPausable(address(0)));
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
        WiredConsumer c = new WiredConsumer(p);
        assertPauseBlocks(address(c), user, abi.encodeCall(WiredConsumer.act, ()));
        assertFalse(p.isPaused(address(c)));
        assertFalse(p.isPaused(address(uint160(address(c)) ^ 1)));
    }
}
