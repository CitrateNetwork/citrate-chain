// expect: vote-call
// TOK-REV-7 3: a library type with the electorate's method names, backed by balanceOf.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
interface IERC20 {
    function balanceOf(address) external view returns (uint256);
}

library ElectorateLib {
    function liveCount(IERC20 t, address v) external view returns (uint256) {
        return t.balanceOf(v);
    }
}

contract G {
    IERC20 internal t;

    function castVote(address voter) external view returns (uint256) {
        return ElectorateLib.liveCount(t, voter);
    }
}
