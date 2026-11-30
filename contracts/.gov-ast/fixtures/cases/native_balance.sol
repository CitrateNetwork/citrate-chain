// expect: balance-read
// A native SALT balance as weight.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    function castVote(address voter) external view returns (uint256) {
        return voter.balance;
    }
}
