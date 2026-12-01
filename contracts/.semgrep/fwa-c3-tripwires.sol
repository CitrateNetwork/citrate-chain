// SPDX-License-Identifier: MIT
// Fixture for fwa-c3-tripwires.yml (`semgrep --test`): each rule must fire on its seeded bad
// case and stay quiet on the compliant one, so a rule that silently matches nothing is caught.
pragma solidity 0.8.36;

contract RawRecover {
    function bad(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        // ruleid: fwa-c3-05-raw-ecrecover-no-low-s-guard
        return ecrecover(h, v, r, s);
    }
}

contract Forwarder {
    function badForward(address target, bytes calldata data) external {
        // ruleid: fwa-c3-03-forwarder-call-without-2771-sender
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function goodForward(address target, bytes calldata data) external {
        // ok: fwa-c3-03-forwarder-call-without-2771-sender
        (bool ok, ) = target.call(abi.encodePacked(data, msg.sender));
        require(ok);
    }

    function goodForwardValue(address target, bytes calldata data) external payable {
        // ok: fwa-c3-03-forwarder-call-without-2771-sender
        (bool ok, ) = target.call{value: msg.value}(abi.encodePacked(data, msg.sender));
        require(ok);
    }
}
