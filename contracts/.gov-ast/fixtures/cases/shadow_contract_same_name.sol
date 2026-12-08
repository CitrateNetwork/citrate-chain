// expect: vote-call
// TOK-REV-7 3: a contract named ISbtElectorate declared outside the canonical file, with a balanceOf-backed liveCount.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
// file: src/governance/Shadow.sol
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
}

contract ISbtElectorate {
    IERC20 internal t;

    function liveCount() external view returns (uint256) {
        return t.balanceOf(msg.sender);
    }
}
// file: src/governance/Case.sol
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./Shadow.sol";

contract G {
    ISbtElectorate internal electorate;

    function castVote() external view returns (uint256) {
        return electorate.liveCount();
    }
}
