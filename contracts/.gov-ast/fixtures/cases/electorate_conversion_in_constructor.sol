// expect: electorate-handle
// The handle is built from a raw address in the constructor (only a typed constructor argument is accepted).
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    ISbtElectorate internal immutable electorate;

    constructor(address a) {
        electorate = ISbtElectorate(a);
    }

    function castVote() external view returns (uint256) {
        return electorate.liveCount();
    }
}
