// expect: fn-pointer
// A function-type struct member.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    struct S {
        function (address) external view returns (uint256) f;
    }

    S internal s;

    function castVote(address voter) external view returns (uint256) {
        return s.f(voter);
    }
}
