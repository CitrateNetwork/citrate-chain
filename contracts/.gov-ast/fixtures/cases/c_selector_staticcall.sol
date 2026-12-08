// expect: low-level
// TOK-REV-2 (c): balanceOf by raw selector staticcall.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    address token;

    function castVote(address voter) external view returns (uint256) {
        (, bytes memory r) = token.staticcall(abi.encodeWithSelector(0x70a08231, voter));
        return abi.decode(r, (uint256));
    }
}
