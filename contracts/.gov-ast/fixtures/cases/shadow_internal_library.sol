// expect: vote-call
// An internal library (inlined) whose body reads balanceOf: the call is followed into the library.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
interface IERC20 {
    function balanceOf(address) external view returns (uint256);
}

library W {
    function weigh(IERC20 t, address v) internal view returns (uint256) {
        return t.balanceOf(v);
    }
}

contract G {
    using W for IERC20;
    IERC20 internal t;

    function castVote(address voter) external view returns (uint256) {
        return t.weigh(voter);
    }
}
