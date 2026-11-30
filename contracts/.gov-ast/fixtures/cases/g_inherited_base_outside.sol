// expect: vote-call
// TOK-REV-2 (g): an inherited base outside src/governance supplies the weight.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
import {WeightBase} from "../lib/WeightBase.sol";

contract G is WeightBase {
    function castVote(address voter) external view returns (uint256) {
        return _weight(voter);
    }
}
// file: src/lib/WeightBase.sol
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
}

abstract contract WeightBase {
    IERC20 internal token;

    function _weight(address v) internal view returns (uint256) {
        return token.balanceOf(v);
    }
}
