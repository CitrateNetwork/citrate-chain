// expect: vote-call
// TOK-REV-2 (h): an allowlisted method name on an arbitrary target type.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
interface IOracle {
    function liveCountAt(address) external view returns (uint256);
}

contract G {
    address o;

    function castVote(address voter) external view returns (uint256) {
        return IOracle(o).liveCountAt(voter);
    }
}
