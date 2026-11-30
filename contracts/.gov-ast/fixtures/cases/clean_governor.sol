// expect: clean
// A minimal one-SBT-one-vote governor: electorate reads, internal helpers, a using-for library, a base under src/governance, the proposal call in execute.
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ISbtElectorate} from "./ISbtElectorate.sol";
library Count {
    function inc(uint256 x) internal pure returns (uint256) {
        return x + 1;
    }
}

abstract contract Votes {
    ISbtElectorate internal immutable electorate;
    mapping(uint256 => uint256) internal tally;

    constructor(ISbtElectorate e) {
        electorate = e;
    }

    modifier holder(uint256 tokenId) {
        require(electorate.ownerOf(tokenId) == msg.sender, "holder");
        _;
    }
}

contract CleanGovernor is Votes {
    using Count for uint256;

    struct P {
        address target;
        uint256 value;
        bytes data;
    }

    mapping(uint256 => P) internal ps;
    event Voted(uint256 id, uint256 tokenId);

    constructor(ISbtElectorate e) Votes(e) {}

    function castVote(uint256 id, uint256 tokenId) external holder(tokenId) {
        require(electorate.isLive(tokenId) && electorate.liveAt(tokenId, 1), "live");
        require(uint256(electorate.mintedAt(tokenId)) + 30 days <= block.timestamp, "age");
        tally[id] = _weight(tally[id]);
        emit Voted(id, tokenId);
    }

    function quorum() external view returns (uint256) {
        return electorate.liveCountAt(uint64(block.timestamp) - 1) * 2000 / 10_000 + electorate.liveCount() * 0;
    }

    function _weight(uint256 t) internal pure returns (uint256) {
        return t.inc();
    }

    function execute(uint256 id) external {
        P storage p = ps[id];
        (bool ok,) = p.target.call{value: p.value}(p.data);
        require(ok, "call");
        bytes memory b = abi.encode(keccak256(p.data));
        b = bytes.concat(b, new bytes(1));
    }
}
