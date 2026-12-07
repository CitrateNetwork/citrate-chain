// expect: vote-call
// A same-named ISbtElectorate declared outside src/governance (balanceOf on it): only the canonical file counts.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "../lib/Shadow.sol";

contract G {
    ISbtElectorate internal electorate;

    function castVote(address voter) external view returns (uint256) {
        return electorate.balanceOf(voter);
    }
}
// file: src/lib/Shadow.sol
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

interface ISbtElectorate {
    function balanceOf(address) external view returns (uint256);
}
