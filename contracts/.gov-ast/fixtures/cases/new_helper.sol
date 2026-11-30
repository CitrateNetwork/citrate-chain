// expect: create
// A helper contract created at run time (unscanned code).
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract Helper {
    function w(address) external pure returns (uint256) {
        return 1;
    }
}

contract G {
    function castVote(address voter) external returns (uint256) {
        return new Helper().w(voter);
    }
}
