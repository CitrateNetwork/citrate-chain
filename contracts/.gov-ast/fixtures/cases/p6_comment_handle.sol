// expect: vote-call
// TOK-REV-7 P6: a comment between the handle type and its name.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract IOracle {
    function liveCount(address) external view returns (uint256) {}
}

contract G {
    IOracle /* handle */ internal electorate;

    function castVote(address voter) external view returns (uint256) {
        return electorate.liveCount(voter);
    }
}
