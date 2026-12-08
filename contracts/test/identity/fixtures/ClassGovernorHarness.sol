// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

/// @notice TEST FIXTURE ONLY (never deployed; lives under test/). Stands in for SbtGovernor's
///         execution surface: `exec(class, target, data)` runs a call while `isExecuting(class)`
///         is true, exactly the window in which SbtGovernor.execute runs a passed proposal of that
///         class (chain#514: isExecuting(ProposalClass)). Reverts bubble up unchanged.
contract ClassGovernorHarness {
    uint8 internal constant NONE = type(uint8).max;
    uint8 internal _executing = NONE;

    function isExecuting(uint8 class_) external view returns (bool) {
        return _executing == class_;
    }

    function exec(uint8 class_, address target, bytes calldata data) external returns (bytes memory ret) {
        _executing = class_;
        bool ok;
        (ok, ret) = target.call(data);
        _executing = NONE;
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}

/// @notice TEST FIXTURE ONLY: the PrivilegedSunset surface the registry reads (chain#519).
contract SunsetHarness {
    bool public privilegedActive = true;

    function end() external {
        privilegedActive = false;
    }
}
