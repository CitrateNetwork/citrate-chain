// expect: electorate-handle
// An internal function returning an ISbtElectorate chosen at run time.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    ISbtElectorate internal immutable electorate;
    mapping(uint256 => ISbtElectorate) internal alt;

    constructor(ISbtElectorate e) {
        electorate = e;
    }

    function _pick(uint256 k) internal view returns (ISbtElectorate) {
        return alt[k];
    }

    function castVote(uint256 k) external view returns (uint256) {
        return _pick(k).liveCount();
    }
}
