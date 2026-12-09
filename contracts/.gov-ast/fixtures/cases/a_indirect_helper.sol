// expect: vote-call
// TOK-REV-2 (a): castVote reads weight through a helper contract.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
interface IWeight {
    function weightOf(address) external view returns (uint256);
}

contract G {
    address w;

    function castVote(address voter) external view returns (uint256) {
        return IWeight(w).weightOf(voter);
    }
}
