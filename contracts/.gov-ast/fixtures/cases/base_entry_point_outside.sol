// expect: vote-call
// An inherited base outside src/governance adds an external entry point the governor never calls itself.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
import {SupportBase} from "../lib/SupportBase.sol";

contract G is SupportBase {
    ISbtElectorate internal electorate;

    function castVote(uint256 id, uint256 tokenId) external {
        if (electorate.isLive(tokenId)) yes[id] += 1;
    }
}
// file: src/lib/SupportBase.sol
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
}

abstract contract SupportBase {
    IERC20 internal token;
    mapping(uint256 => uint256) internal yes;

    function support(uint256 id) external {
        yes[id] += token.balanceOf(msg.sender);
    }
}
