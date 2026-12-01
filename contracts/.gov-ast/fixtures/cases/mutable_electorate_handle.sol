// expect: electorate-handle
// A mutable electorate handle that a setter can repoint.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    ISbtElectorate internal electorate;

    function setElectorate(ISbtElectorate e) external {
        electorate = e;
    }

    function castVote() external view returns (uint256) {
        return electorate.liveCount();
    }
}
