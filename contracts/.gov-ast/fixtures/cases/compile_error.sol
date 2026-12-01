// expect: compile
// Code solc cannot compile fails closed.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    function castVote() external view returns (uint256) {
        return undefinedThing;
    }
}
