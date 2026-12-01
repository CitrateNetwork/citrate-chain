// expect: fn-pointer
// An internal function-type variable chosen at run time.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    function (address) internal view returns (uint256) internal pick;

    function _one(address) internal pure returns (uint256) {
        return 1;
    }

    constructor() {
        pick = _one;
    }

    function castVote(address voter) external view returns (uint256) {
        return pick(voter);
    }
}
