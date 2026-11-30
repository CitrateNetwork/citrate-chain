// expect: balance-read
// Native lock-to-vote via msg.value.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    mapping(address => uint256) locked;

    function lockVotes() external payable {
        locked[msg.sender] += msg.value;
    }
}
