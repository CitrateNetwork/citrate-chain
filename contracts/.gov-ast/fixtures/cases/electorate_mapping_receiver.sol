// expect: electorate-handle
// The receiver is a mapping entry, not the pinned handle.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    ISbtElectorate internal immutable electorate;
    mapping(uint256 => ISbtElectorate) internal alt;

    constructor(ISbtElectorate e) {
        electorate = e;
    }

    function castVote(uint256 k) external view returns (uint256) {
        return alt[k].liveCount() + electorate.liveCount();
    }
}
