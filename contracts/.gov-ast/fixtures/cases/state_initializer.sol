// expect: vote-call
// A state-variable initializer that calls a foreign contract.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
interface IERC20 {
    function totalSupply() external view returns (uint256);
}

contract G {
    uint256 internal q = IERC20(address(0x1234)).totalSupply();

    function castVote() external view returns (uint256) {
        return q;
    }
}
