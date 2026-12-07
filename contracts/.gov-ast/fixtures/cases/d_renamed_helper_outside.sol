// expect: vote-call
// TOK-REV-2 (d) and (f): a renamed free function in src/lib reads balanceOf; castVote calls it.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
import {weigh} from "../lib/W.sol";

contract G {
    address token;

    function castVote(address voter) external view returns (uint256) {
        return weigh(token, voter);
    }
}
// file: src/lib/W.sol
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
}

function weigh(address token, address voter) view returns (uint256) {
    return IERC20(token).balanceOf(voter);
}
