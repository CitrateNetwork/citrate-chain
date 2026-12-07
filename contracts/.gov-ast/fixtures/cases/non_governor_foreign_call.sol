// expect: gov-call
// A non-governor governance contract (GovernedParameters name) calling a foreign type.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
interface IERC20 {
    function totalSupply() external view returns (uint256);
}

contract GovernedParameters {
    IERC20 internal t;

    function quorumHint() external view returns (uint256) {
        return t.totalSupply();
    }
}
