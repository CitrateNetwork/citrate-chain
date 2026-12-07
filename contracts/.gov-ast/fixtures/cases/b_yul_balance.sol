// expect: low-level
// TOK-REV-2 (b): Yul balance read.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    function castVote(address voter) external view returns (uint256 x) {
        assembly {
            x := balance(voter)
        }
    }
}
