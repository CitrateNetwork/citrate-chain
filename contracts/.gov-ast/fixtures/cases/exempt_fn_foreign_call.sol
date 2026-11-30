// expect: gov-call
// The constructor (exempt from vote-call) still may not call outside the governance types.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
interface IERC20 {
    function totalSupply() external view returns (uint256);
}

contract G {
    uint256 internal q;

    constructor(IERC20 t) {
        q = t.totalSupply();
    }

    function castVote() external view returns (uint256) {
        return q;
    }
}
