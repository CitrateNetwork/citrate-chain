// expect: electorate-handle
// A mutable handle repointed from storage, with no typed parameter or conversion.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    ISbtElectorate internal electorate;
    mapping(uint256 => ISbtElectorate) internal alt;

    function repoint(uint256 k) external {
        electorate = alt[k];
    }

    function castVote() external view returns (uint256) {
        return electorate.liveCount();
    }
}
