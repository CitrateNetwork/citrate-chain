// expect: low-level
// A delegatecall into a helper.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    address helper;

    function castVote(address voter) external returns (uint256) {
        (, bytes memory r) = helper.delegatecall(abi.encodeWithSignature("w(address)", voter));
        return abi.decode(r, (uint256));
    }
}
