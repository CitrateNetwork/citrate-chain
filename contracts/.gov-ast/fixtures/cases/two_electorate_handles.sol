// expect: electorate-handle
// A second immutable ISbtElectorate (one pinned by GenesisCheck, one a stake ledger).
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    ISbtElectorate internal immutable electorate;
    ISbtElectorate internal immutable shadow;

    constructor(ISbtElectorate e, ISbtElectorate s) {
        electorate = e;
        shadow = s;
    }

    function castVote() external view returns (uint256) {
        return electorate.liveCount() + shadow.liveCount();
    }
}
