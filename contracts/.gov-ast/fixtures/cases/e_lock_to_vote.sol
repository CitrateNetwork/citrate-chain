// expect: vote-call
// TOK-REV-2 (e): lock-to-vote through an ERC-20 transferFrom into storage the vote reads.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
interface IERC20 {
    function transferFrom(address, address, uint256) external returns (bool);
}

contract G {
    IERC20 token;
    mapping(address => uint256) locked;

    function lock(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        locked[msg.sender] += amount;
    }

    function castVote(address voter) external view returns (uint256) {
        return locked[voter];
    }
}
