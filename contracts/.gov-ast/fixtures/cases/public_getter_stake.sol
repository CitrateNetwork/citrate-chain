// expect: vote-call
// A public getter of a staking contract (no function declared, only a public mapping).
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract Stake {
    mapping(address => uint256) public stakes;
}

contract G {
    Stake s;

    function castVote(address voter) external view returns (uint256) {
        return s.stakes(voter);
    }
}
