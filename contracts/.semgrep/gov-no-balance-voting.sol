// Semgrep rule fixture for gov-no-balance-voting.yml (TOK1B G1-4).
// Run: semgrep --metrics=off --test --config .semgrep/gov-no-balance-voting.yml .semgrep/gov-no-balance-voting.sol
pragma solidity ^0.8.26;

// ruleid: gov-dir-no-token-vote-import
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
// ruleid: gov-dir-no-token-vote-import
import {IVotes} from "@openzeppelin/contracts/governance/utils/IVotes.sol";
// ruleid: gov-dir-no-token-vote-import
import {SaltSupply} from "../src/lib/SaltSupply.sol";
// ok: gov-dir-no-token-vote-import
import {ISbtElectorate} from "../src/governance/ISbtElectorate.sol";

contract BalanceWeightedGovernor {
    IERC20 token;
    IVotes votes;

    function castVote(uint256 id, address voter) external view returns (uint256 w) {
        // ruleid: gov-dir-no-balance-or-stake-read, gov-vote-fn-no-balance-or-stake
        w = token.balanceOf(voter);
        // ruleid: gov-dir-no-balance-or-stake-read, gov-vote-fn-no-balance-or-stake
        w += voter.balance;
        // ruleid: gov-dir-no-balance-or-stake-read, gov-vote-fn-no-balance-or-stake
        w += votes.getPastVotes(voter, id);
        // ruleid: gov-dir-no-balance-or-stake-read, gov-vote-fn-no-balance-or-stake
        w += votes.getVotes(voter);
    }

    function _tally(address registry, address voter) internal view returns (uint256) {
        // ruleid: gov-dir-no-balance-or-stake-read, gov-vote-fn-no-balance-or-stake
        return IStake(registry).stakeOf(voter);
    }

    function quorumOf() external view returns (uint256) {
        // ruleid: gov-dir-no-balance-or-stake-read
        return token.totalSupply();
    }

    mapping(address => uint256) locked;

    function lockVotes() external payable {
        // ruleid: gov-dir-no-balance-or-stake-read, gov-vote-fn-no-balance-or-stake
        locked[msg.sender] += msg.value;
    }

    function treasuryHeld() external view returns (uint256) {
        // ruleid: gov-dir-no-balance-or-stake-read
        return address(this).balance;
    }
}

interface IStake {
    function stakeOf(address) external view returns (uint256);
}

contract SbtWeighted {
    ISbtElectorate sbt;
    mapping(uint256 => uint256) delegatorCount;

    function castVote(uint256 id, uint256 tokenId) external view returns (uint256 w) {
        // ok: gov-dir-no-balance-or-stake-read
        require(sbt.isLive(tokenId) && sbt.mintedAt(tokenId) + 30 days <= id, "age");
        // ok: gov-vote-fn-no-balance-or-stake
        w = 1 + delegatorCount[tokenId];
    }

    function electorate() external view returns (uint256) {
        // ok: gov-vote-fn-no-balance-or-stake
        return sbt.liveCount();
    }
}
