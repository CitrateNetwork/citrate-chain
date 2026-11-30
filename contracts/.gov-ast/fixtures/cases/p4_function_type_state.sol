// expect: fn-pointer
// TOK-REV-7 P4: an external function-type variable set at deploy (token, balanceOf selector); no handle, no interface, no import, no low-level call.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    function (address) external view returns (uint256) internal weightOf;

    constructor(function (address) external view returns (uint256) w) {
        weightOf = w;
    }

    function castVote(address voter) external view returns (uint256) {
        return weightOf(voter);
    }
}
