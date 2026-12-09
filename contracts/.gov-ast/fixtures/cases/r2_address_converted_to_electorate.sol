// expect: electorate-handle
// Claude R2 (a): any address converted to the canonical interface (a stake ledger answering mintedAt).
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    address stakeLedger;

    function castVote(address voter) external view returns (uint256) {
        return ISbtElectorate(stakeLedger).mintedAt(uint256(uint160(voter)));
    }
}
