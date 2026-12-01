// expect: vote-call
// TOK-REV-7 P1: two declarations on one line, a shadow contract type behind the allowlisted handle name.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract IOracle {
    function liveCount(address) external view returns (uint256) {}
}

contract G {
    uint256 public x; IOracle internal electorate;

    function castVote(address voter) external view returns (uint256) {
        return electorate.liveCount(voter);
    }
}
