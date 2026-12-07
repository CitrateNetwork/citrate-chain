// expect: electorate-handle
// Claude R2 (b): the electorate handle is a caller-chosen parameter.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    function castVote(ISbtElectorate e, uint64 key) external view returns (uint256) {
        return e.liveCountAt(key);
    }
}
