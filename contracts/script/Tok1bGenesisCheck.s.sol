// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import "forge-std/Script.sol";
import "./ScriptEnv.sol";
import {Tok1bCeremony} from "./lib/Tok1bCeremony.sol";
import {Tok1bGenesisCheck} from "./lib/Tok1bGenesisCheck.sol";
import {DeployTok1bGenesis} from "./DeployTok1bGenesis.s.sol";
import {Tok1bBlock0Book} from "./lib/Tok1bBlock0Book.sol";

/// @title Tok1bGenesisCheckScript: GenesisCheck over a node started FROM the allocation
/// @notice Read-only (never broadcast): `forge script script/Tok1bGenesisCheck.s.sol
///         --fork-url <node rpc>` against a Citrate node (or devnet) whose block 0 IS the
///         allocation under test, never the ceremony devnet itself. Writes the raw counts to
///         TOK1B_GENESISCHECK_OUT as JSON {checks, failures, failed};
///         scripts/genesis/tok1b_genesischeck_result.py turns that into the PASS file the builder
///         requires, binding the allocation and book hashes and this script's commit.
///
///         Inputs (env): TOK1B_BOOK (the phase book DeployTok1bGenesis wrote), TOK1B_HOLDERS_OUT
///         (label -> holder address, written by the same run), TOK1B_HOLDERS_JSON (the committed
///         K3 configs, public halves), TOK1B_ALLOC (the allocation: its funded and code accounts),
///         CEREMONY_DEPLOYER_ADDRESS, TOK1B_TEAM_VESTING_START,
///         GENESIS_MAINNET_BACKSTOP_TIMESTAMP, TOK1B_GENESISCHECK_OUT, TOK1B_MEMBERSHIP_MODE,
///         TOK1B_ROOT_GRACE_SECONDS, TOK1B_PAYMASTER_GENESIS_DEPOSIT, TOK1B_GENESIS_TIMESTAMP,
///         TOK1B_GO_TIME, TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MIN / _MAX, WORKMARKET_DEFAULT_COORDINATOR_BOND,
///         WORKMARKET_MIN_COORDINATOR_BOND, WORKMARKET_MIN_JOIN_BOND, TOK1B_PAYMASTER_SPONSOR_PK_HASH,
///         TOK1B_PAYMASTER_MAX_COST_PER_OP (all required).
contract Tok1bGenesisCheckScript is ScriptEnv {
    function _book(string memory book, string memory name) internal pure returns (address) {
        return vm.parseJsonAddress(book, string.concat(".contracts.", name));
    }

    /// Every ceremony address the check reads, from the book (holders excluded: they come from
    /// TOK1B_HOLDERS_OUT in `input`).
    function runFrom(string memory book) public pure returns (Tok1bCeremony.Run memory r) {
        r.attestors = _book(book, "AttestorRegistry");
        r.membershipVerifier = _book(book, "CitrateMembershipVerifierV2");
        r.validatorRegistry = _book(book, "ValidatorRegistryV2");
        r.memberSbt = _book(book, "MemberSBTv2");
        r.sunset = _book(book, "PrivilegedSunset");
        r.governor = _book(book, "SbtGovernor");
        r.treasury = _book(book, "Treasury");
        r.burner = _book(book, "Burner");
        r.grantPool = _book(book, "NodeGrantPool");
        r.stakingTiers = _book(book, "StakingTiers");
        r.parameters = _book(book, "GovernedParameters");
        r.feeRouter = _book(book, "FeeRouter");
        r.emergencyPause = _book(book, "EmergencyPause");
        r.entryPoint = _book(book, "EntryPoint");
        r.pqImplementation = _book(book, "PQAccount");
        r.pqFactory = _book(book, "PQAccountFactory");
        r.teamVesting = _book(book, "TeamVesting");
        r.paymaster = _book(book, "Paymaster");
        r.taskVerifier = _book(book, "TaskVerifier");
        r.usageReceipts = _book(book, "UsageReceipts");
        r.datasetRegistry = _book(book, "DatasetRegistry");
        r.providerRegistry = _book(book, "ProviderRegistry");
        r.modelRegistry = _book(book, "ModelRegistry");
        r.inferenceRouter = _book(book, "InferenceRouter");
        // Owner round 8: the six V060 contracts and their block-0 dependencies.
        r.governanceTimelock = _book(book, "GovernanceTimelock");
        r.guardianCancellerV2 = _book(book, "GuardianCancellerV2");
        r.federatedRoundLedger = _book(book, "FederatedRoundLedger");
        r.flRoundVerifier = _book(book, "FLRoundVerifier");
        r.workMarket = _book(book, "WorkMarket");
        r.guardianRecoveryV1 = _book(book, "GuardianRecoveryModule");
        r.guardianRecoveryV2 = _book(book, "GuardianRecoveryModuleV2");
        r.organizationSbt = _book(book, "OrganizationSBT");
        r.agentSbt = _book(book, "AgentSBT");
        r.orgBudgets = _book(book, "OrgBudgets");
        r.workAttestations = _book(book, "WorkAttestations");
        require(
            _book(book, "SenderCreator") == Tok1bCeremony.senderCreatorOf(r.entryPoint),
            "book: SenderCreator is not CREATE(EntryPoint, 1)"
        );
    }

    function input() public returns (Tok1bGenesisCheck.Input memory i) {
        string memory book = vm.readFile(vm.envString("TOK1B_BOOK"));
        string memory holdersOut = vm.readFile(vm.envString("TOK1B_HOLDERS_OUT"));
        i.holders = new DeployTok1bGenesis().holdersFrom(vm.readFile(vm.envString("TOK1B_HOLDERS_JSON")));
        Tok1bCeremony.Run memory r = runFrom(book);
        r.holders = new address[](i.holders.length);
        for (uint256 k; k < i.holders.length; ++k) {
            r.holders[k] = vm.parseJsonAddress(holdersOut, string.concat('.["', i.holders[k].label, '"]'));
        }
        i.run = r;
        i.ceremonyDeployer = deployerAddress(); // ScriptEnv: CEREMONY_DEPLOYER_ADDRESS / DEPLOYER_ADDRESS
        i.teamVestingStart = uint64(vm.envUint("TOK1B_TEAM_VESTING_START"));
        i.latestGm = uint64(vm.envUint("GENESIS_MAINNET_BACKSTOP_TIMESTAMP"));
        i.checkBalances = true;
        i.membershipMode = uint8(vm.envUint("TOK1B_MEMBERSHIP_MODE"));
        i.paymasterDeposit = vm.envUint("TOK1B_PAYMASTER_GENESIS_DEPOSIT");
        i.genesisTimestamp = uint64(vm.envUint("TOK1B_GENESIS_TIMESTAMP"));
        i.goTime = uint64(vm.envUint("TOK1B_GO_TIME"));
        i.rootGrace = uint64(vm.envUint("TOK1B_ROOT_GRACE_SECONDS"));
        i.bookInputs = Tok1bGenesisCheck.BookInputs({
            wmDefaultCoordinatorBond: vm.envUint("WORKMARKET_DEFAULT_COORDINATOR_BOND"),
            wmMinCoordinatorBond: vm.envUint("WORKMARKET_MIN_COORDINATOR_BOND"),
            wmMinJoinBond: vm.envUint("WORKMARKET_MIN_JOIN_BOND"),
            paymasterSponsorPkHash: vm.envBytes32("TOK1B_PAYMASTER_SPONSOR_PK_HASH"),
            paymasterMaxCostPerOp: vm.envUint("TOK1B_PAYMASTER_MAX_COST_PER_OP")
        });
        i.floorMin = vm.envUint("TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MIN");
        i.floorMax = vm.envUint("TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MAX");
        string memory alloc = vm.readFile(vm.envString("TOK1B_ALLOC"));
        i.funded = fundedFrom(alloc);
        i.codeAccounts = codeAccountsFrom(alloc);
        (i.keepProfile, i.bookNames, i.bookAddrs) = keepFrom(book);
    }

    /// Every account of the allocation file with a non-zero balance.
    /// Every allocation account with non-empty code.
    function codeAccountsFrom(string memory alloc) public view returns (address[] memory out) {
        uint256 n;
        while (vm.keyExistsJson(alloc, string.concat(".accounts[", vm.toString(n), "]"))) ++n;
        address[] memory tmp = new address[](n);
        uint256 m;
        for (uint256 k; k < n; ++k) {
            string memory key = string.concat(".accounts[", vm.toString(k), "]");
            if (
                vm.keyExistsJson(alloc, string.concat(key, ".code"))
                    && vm.parseJsonBytes(alloc, string.concat(key, ".code")).length != 0
            ) {
                tmp[m++] = vm.parseJsonAddress(alloc, string.concat(key, ".address"));
            }
        }
        out = new address[](m);
        for (uint256 k; k < m; ++k) {
            out[k] = tmp[k];
        }
    }

    /// The book's keep profile (genesis.keepProfile, required) and every `contracts` entry.
    function keepFrom(string memory book)
        public
        pure
        returns (uint8 profile, string[] memory names, address[] memory addrs)
    {
        profile = Tok1bBlock0Book.profileOf(vm.parseJsonString(book, ".genesis.keepProfile"));
        names = vm.parseJsonKeys(book, ".contracts");
        addrs = new address[](names.length);
        for (uint256 k; k < names.length; ++k) {
            addrs[k] = _book(book, names[k]);
        }
    }

    function fundedFrom(string memory alloc) public view returns (address[] memory out) {
        uint256 n;
        while (vm.keyExistsJson(alloc, string.concat(".accounts[", vm.toString(n), "]"))) ++n;
        address[] memory tmp = new address[](n);
        uint256 m;
        for (uint256 k; k < n; ++k) {
            string memory key = string.concat(".accounts[", vm.toString(k), "]");
            if (vm.parseJsonUint(alloc, string.concat(key, ".balance")) != 0) {
                tmp[m++] = vm.parseJsonAddress(alloc, string.concat(key, ".address"));
            }
        }
        out = new address[](m);
        for (uint256 k; k < m; ++k) {
            out[k] = tmp[k];
        }
    }

    function run() external {
        Tok1bGenesisCheck c = new Tok1bGenesisCheck(); // simulation only; never broadcast
        Tok1bGenesisCheck.Result memory r = c.run(input());
        string memory json = string.concat(
            '{"checks":', vm.toString(r.checks), ',"failures":', vm.toString(r.failures), ',"failed":"', r.failed, '"}'
        );
        vm.writeFile(vm.envString("TOK1B_GENESISCHECK_OUT"), json);
        console.log(json);
    }
}
