// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import "forge-std/Script.sol";
import "./lib/GenesisBook.sol";
import {Tok1bCeremony} from "./lib/Tok1bCeremony.sol";
import {AttestorRegistry} from "../src/identity/AttestorRegistry.sol";
import {SaltEconomics as E} from "../src/lib/SaltEconomics.sol";

/// @title DeployTok1bGenesis: the TOK1B phase of the block-0 ceremony (GEN-S1 N1-3)
/// @notice Runs `Tok1bCeremony.run` on the ceremony devnet, broadcasting as the ceremony
///         deployer, and writes the phase book to `TOK1B_BOOK_OUT` (under ./genesis). Every
///         value is a ceremony input read from the environment or a generated constant; there
///         is no default for any of them, and a missing one stops the script before anything is
///         deployed. Never run on a release chain; the owner runs it in the ceremony (fed#754
///         step 18).
///
///         Inputs (env): DEPLOYER_ADDRESS, TOK1B_GUARDIAN, TOK1B_EMERGENCY, TOK1B_ORCHESTRATOR,
///         GENESIS_MAINNET_BACKSTOP_TIMESTAMP (must be 1830297599, owner 05:20Z),
///         TOK1B_SEMAPHORE_VERIFIER (deployed and hash-checked by the verifier step, only with
///         C2-7 green), TOK1B_INITIAL_ATTESTOR, TOK1B_GRANT_GRAINS, TOK1B_BOOK_OUT; the governance
///         timings and bounds below until TOK-ECON-B's values land in salt-economics.toml.
contract DeployTok1bGenesis is GenesisBook {
    uint64 internal constant OWNER_BACKSTOP = 1_830_297_599; // 2027-12-31T23:59:59Z

    string internal constant BACKSTOP_REQUIRED =
        "REQUIRED INPUT: GENESIS_MAINNET_BACKSTOP_TIMESTAMP must be 1830297599 (2027-12-31T23:59:59Z, owner 2026-11-30 05:20Z)";

    function params() public view returns (Tok1bCeremony.Params memory p) {
        p.ceremonyDeployer = vm.envAddress("DEPLOYER_ADDRESS");
        p.guardian = vm.envAddress("TOK1B_GUARDIAN");
        p.emergency = vm.envAddress("TOK1B_EMERGENCY");
        p.orchestrator = vm.envAddress("TOK1B_ORCHESTRATOR");
        p.latestGm = uint64(vm.envUint("GENESIS_MAINNET_BACKSTOP_TIMESTAMP"));
        require(p.latestGm == OWNER_BACKSTOP, BACKSTOP_REQUIRED);
        p.mintEpochSeconds = uint32(vm.envUint("TOK1B_ATTESTOR_MINT_EPOCH_SECONDS")); // owner 06:45Z: 3600
        p.maxMintCap = uint32(vm.envUint("TOK1B_ATTESTOR_MAX_MINT_CAP")); // owner 06:45Z: <= 500
        p.maxGovCapBps = uint16(vm.envUint("TOK1B_ATTESTOR_MAX_GOV_CAP_BPS")); // owner 06:45Z: <= 3300
        p.initialAttestors = new AttestorRegistry.InitialAttestor[](1);
        p.initialAttestors[0] = AttestorRegistry.InitialAttestor(
            vm.envAddress("TOK1B_INITIAL_ATTESTOR"),
            1,
            uint32(vm.envUint("TOK1B_INITIAL_ATTESTOR_CAP")),
            uint16(vm.envUint("TOK1B_INITIAL_ATTESTOR_GOV_CAP_BPS"))
        );
        p.semaphoreVerifier = vm.envAddress("TOK1B_SEMAPHORE_VERIFIER");
        p.rootGrace = uint64(vm.envUint("TOK1B_ROOT_GRACE_SECONDS"));
        p.revocationLimit = uint64(E.IDENTITY_REVOCATION_TIME_LIMIT_DAYS * E.UNITS_SECONDS_PER_DAY);
        p.votingPeriod = uint64(vm.envUint("TOK1B_VOTING_PERIOD_SECONDS"));
        p.revealPeriod = uint64(vm.envUint("TOK1B_REVEAL_PERIOD_SECONDS"));
        p.timelockDelay = uint64(vm.envUint("TOK1B_TIMELOCK_DELAY_SECONDS"));
        p.executionWindow = uint64(vm.envUint("TOK1B_EXECUTION_WINDOW_SECONDS"));
        p.quorumBps = uint16(vm.envUint("TOK1B_QUORUM_BPS"));
        p.treasuryDelay = uint64(vm.envUint("TOK1B_TREASURY_DELAY_SECONDS")); // owner: 14 d
        p.grantGrains = vm.envUint("TOK1B_GRANT_GRAINS");
        p.unbondingSeconds = uint64(vm.envUint("TOK1B_UNBONDING_SECONDS"));
        p.evidenceWindowSeconds = uint64(vm.envUint("TOK1B_EVIDENCE_WINDOW_SECONDS"));
    }

    function run() external {
        Tok1bCeremony.Params memory p = params();
        require(block.chainid != 40204 || vm.envOr("TOK1B_CEREMONY_DEVNET", false), "not on a release chain");
        _startBroadcastAsDeployer(p.ceremonyDeployer);
        Tok1bCeremony.Run memory r = Tok1bCeremony.run(p);
        vm.stopBroadcast();
        require(bytes(r.failure).length == 0, string.concat("TOK1B ceremony stopped: ", r.failure));
        _writeBook("TOK1B_BOOK_OUT", bookJson(p.ceremonyDeployer, r));
    }

    /// The phase book: every deployed contract by name; an absent one is refused, never written
    /// as the zero address (X22).
    function bookJson(address deployer, Tok1bCeremony.Run memory r) public view returns (string memory) {
        string[10] memory n = Tok1bCeremony.names();
        address[10] memory a = Tok1bCeremony.addresses(r);
        string[] memory names = new string[](10);
        address[] memory addrs = new address[](10);
        for (uint256 i; i < 10; ++i) {
            require(a[i] != address(0) && a[i].code.length != 0, string.concat("book: ", n[i], " is absent"));
            names[i] = n[i];
            addrs[i] = a[i];
        }
        return _bookJson(
            deployer, names, addrs, string.concat('"saltVersion":"', Tok1bCeremony.SALT_VERSION, '","sealed":true')
        );
    }
}
