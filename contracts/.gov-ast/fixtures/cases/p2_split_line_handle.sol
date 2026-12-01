// expect: vote-call
// TOK-REV-7 P2: type and name of the handle on separate lines.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract IOracle {
    function liveCount(address) external view returns (uint256) {}
}

contract G {
    IOracle internal
        electorate;

    function castVote(address voter) external view returns (uint256) {
        return electorate.liveCount(voter);
    }
}
