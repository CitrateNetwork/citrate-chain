// expect: electorate-abi
// The canonical ISbtElectorate grows a balanceOf.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
contract G {
    ISbtElectorate internal electorate;

    function castVote(uint256 id) external view returns (bool) {
        return electorate.isLive(id);
    }
}
// file: src/governance/ISbtElectorate.sol
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

interface ISbtElectorate {
    function isLive(uint256 tokenId) external view returns (bool);
    function balanceOf(address holder) external view returns (uint256);
}
