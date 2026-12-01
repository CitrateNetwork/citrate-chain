// expect: vote-call
// No vote-like name anywhere: every governor function is vote-weight code.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
interface IERC20 {
    function balanceOf(address) external view returns (uint256);
}

contract G {
    IERC20 t;
    mapping(uint256 => uint256) yes;

    function support(uint256 id) external {
        yes[id] += t.balanceOf(msg.sender);
    }
}
