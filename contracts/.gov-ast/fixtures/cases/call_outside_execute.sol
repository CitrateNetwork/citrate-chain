// expect: low-level
// A low-level call in vote-weight code (only execute may make the proposal call).
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    address token;

    function castVote(address voter) external returns (uint256) {
        (, bytes memory r) = token.call(abi.encodeWithSignature("balanceOf(address)", voter));
        return abi.decode(r, (uint256));
    }
}
