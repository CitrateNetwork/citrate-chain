// Semgrep rule fixture for gov-no-balance-voting.yml (TOK1B G1-4).
// Run: semgrep --metrics=off --test --config .semgrep/gov-no-balance-voting.yml .semgrep/gov-no-balance-voting.sol
pragma solidity ^0.8.26;

// ruleid: gov-dir-no-token-vote-import, gov-dir-closed-imports
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
// ruleid: gov-dir-no-token-vote-import, gov-dir-closed-imports
import {IVotes} from "@openzeppelin/contracts/governance/utils/IVotes.sol";
// ruleid: gov-dir-no-token-vote-import, gov-dir-closed-imports
import {SaltSupply} from "../src/lib/SaltSupply.sol";
// ok: gov-dir-no-token-vote-import, gov-dir-closed-imports
import {ISbtElectorate} from "./ISbtElectorate.sol";
// ok: gov-dir-closed-imports
import {SaltEconomics as E} from "../lib/SaltEconomics.sol";
// Review probe (f): a free function from outside src/governance/.
// ruleid: gov-dir-closed-imports
import {weightOf} from "../lib/W.sol";

contract BalanceWeightedGovernor {
    IERC20 token;
    IVotes votes;

    function castVote(uint256 id, address voter) external view returns (uint256 w) {
        // ruleid: gov-dir-call-allowlist, gov-dir-no-balance-or-stake-read, gov-vote-fn-no-balance-or-stake
        w = token.balanceOf(voter);
        // ruleid: gov-dir-no-balance-or-stake-read, gov-vote-fn-no-balance-or-stake
        w += voter.balance;
        // ruleid: gov-dir-call-allowlist, gov-dir-no-balance-or-stake-read, gov-vote-fn-no-balance-or-stake
        w += votes.getPastVotes(voter, id);
        // ruleid: gov-dir-call-allowlist, gov-dir-no-balance-or-stake-read, gov-vote-fn-no-balance-or-stake
        w += votes.getVotes(voter);
    }

    function _tally(address registry, address voter) internal view returns (uint256) {
        // ruleid: gov-dir-call-allowlist, gov-dir-no-balance-or-stake-read, gov-vote-fn-no-balance-or-stake
        return IStake(registry).stakeOf(voter);
    }

    function quorumOf() external view returns (uint256) {
        // ruleid: gov-dir-call-allowlist, gov-dir-no-balance-or-stake-read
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

// Review probes (TOK-REV-2 on #512), each refused by the allowlist rules.
// ruleid: gov-dir-no-foreign-interface
interface IWeight {
    function weightOf(address) external view returns (uint256);
}

contract Dodges {
    IWeight helper;
    IERC20 token;
    mapping(address => uint256) locked;

    function cast(address voter) external view returns (uint256 w) {
        // ruleid: gov-dir-call-allowlist
        w = helper.weightOf(voter);
        // ruleid: gov-dir-no-low-level
        assembly { w := balance(voter) }
        // ruleid: gov-dir-no-low-level, gov-dir-call-allowlist
        (bool ok, bytes memory r) = address(token).staticcall(abi.encodeWithSelector(0x70a08231, voter));
        ok;
        r;
    }

    function lock(uint256 amount) external {
        // ruleid: gov-dir-call-allowlist
        token.transferFrom(msg.sender, address(this), amount);
        locked[msg.sender] += amount;
    }

    function notExecute(address t) external {
        // ruleid: gov-dir-no-low-level
        (bool ok,) = t.call("");
        ok;
    }

    function execute(address t) external {
        // ok: gov-dir-no-low-level
        (bool ok,) = t.call("");
        ok;
    }
}

// Review probe (g): an inherited base outside the scanned set.
// ruleid: gov-dir-no-inheritance
contract G is WeightBase {
}

// Review probe (h): an allowlisted method name on an arbitrary target.
// ruleid: gov-dir-no-foreign-interface
interface IOracle {
    function liveCountAt(address) external view returns (uint256);
}

contract H {
    function tallyOf(address o, address voter) external view returns (uint256) {
        // ruleid: gov-dir-call-allowlist
        return IOracle(o).liveCountAt(voter);
    }

    function chained(address o) external view returns (bool) {
        // ruleid: gov-dir-call-allowlist
        return IOracle(o).sunset().privilegedActive();
    }

    function pushy(address o) external {
        // ruleid: gov-dir-call-allowlist
        IOracle(o).push(1);
    }
}

// ruleid: gov-dir-no-foreign-interface
interface IStake {
    function stakeOf(address) external view returns (uint256);
}

contract SbtWeighted {
    ISbtElectorate electorate;
    mapping(uint256 => uint256) delegatorCount;

    function castVote(uint256 id, uint256 tokenId) external view returns (uint256 w) {
        // ok: gov-dir-no-balance-or-stake-read, gov-dir-call-allowlist
        require(electorate.isLive(tokenId) && electorate.mintedAt(tokenId) + 30 days <= id, "age");
        // ok: gov-vote-fn-no-balance-or-stake
        w = 1 + delegatorCount[tokenId];
    }

    function electorateSize() external view returns (uint256) {
        // ok: gov-vote-fn-no-balance-or-stake, gov-dir-call-allowlist
        return electorate.liveCount();
    }
}

// Review probe (re-check 2): a shadow interface behind allowlisted handle names.
// ruleid: gov-dir-no-foreign-interface
interface IShadow {
    function liveCount(address) external view returns (uint256);
    function activator(address) external view returns (uint256);
}

// ruleid: gov-dir-known-interface-home
interface ISbtElectorate {
    function isLive(uint256) external view returns (bool);
}

contract ShadowHandles {
    // ruleid: gov-dir-handle-types
    IShadow electorate;
    // ruleid: gov-dir-handle-types
    IShadow s;
    // ok: gov-dir-handle-types
    PrivilegedSunset public immutable sunset;

    // ruleid: gov-dir-handle-types
    function tally(IShadow governor, address voter) external view returns (uint256) {
        return electorate.liveCount(voter) + s.activator(voter) + governor.liveCount(voter);
    }
}
