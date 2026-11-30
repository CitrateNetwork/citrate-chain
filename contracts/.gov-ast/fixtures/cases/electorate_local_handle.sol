// expect: electorate-handle
// A local ISbtElectorate copied from another state variable.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    ISbtElectorate internal immutable electorate;
    address internal other;

    constructor(ISbtElectorate e) {
        electorate = e;
    }

    function castVote() external view returns (uint256) {
        ISbtElectorate x = electorate;
        return x.liveCount();
    }
}
