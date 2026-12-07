// expect: vote-call
// TOK-REV-2 H.sol: a local interface with the allowlisted method names behind same-named handles.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
interface IOracle {
    function liveCount(address) external view returns (uint256);
    function activator(address) external view returns (uint256);
}

contract G {
    IOracle electorate;
    IOracle s;

    function castVote(address voter) external view returns (uint256) {
        return electorate.liveCount(voter) + s.activator(voter);
    }
}
