// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import "forge-std/Script.sol";
import "./ScriptEnv.sol";
import "./lib/GenesisBook.sol";
import "./lib/GenesisProfile.sol";
import {Tok1bCeremony} from "./lib/Tok1bCeremony.sol";
import {Tok1bBlock0Book} from "./lib/Tok1bBlock0Book.sol";
import {AttestorRegistry} from "../src/identity/AttestorRegistry.sol";
import {PQAccount} from "../src/aa/pq/PQAccount.sol";

/// @title DeployTok1bGenesis: the TOK1B phase of the block-0 ceremony (GEN-S1 N1-3)
/// @notice Runs `Tok1bCeremony.run` on the ceremony devnet, broadcasting as the ceremony
///         deployer, returns the deployer's unused gas money to the gas funder, and writes the
///         phase book to `TOK1B_BOOK_OUT` (under ./genesis) in core's 40204.canonical.json shape
///         (X22). Every owner-fixed value is a generated SaltEconomics constant read by the
///         library; the inputs below are ceremony inputs with no default, and a missing one
///         stops the script before anything is deployed. Never run on a release chain; the owner
///         runs it in the ceremony (fed#754 step 18).
///
///         Inputs (env): DEPLOYER_ADDRESS, TOK1B_GAS_FUNDER, GENESIS_MAINNET_BACKSTOP_TIMESTAMP (must be 1830297599, lead
///         decision 2026-11-30: 2027-12-31T23:59:59Z), TOK1B_INITIAL_ATTESTOR_CAP, TOK1B_INITIAL_ATTESTOR_GOV_CAP_BPS,
///         TOK1B_ROOT_GRACE_SECONDS, TOK1B_STAKING_REWARD_PERIOD_SECONDS, TOK1B_BOOK_OUT,
///         TOK1B_TEAM_VESTING_START, TOK1B_HOLDERS_JSON (the K3 holder configs, public keys
///         only: {"holders":[{"label","userSalt","signers","signerCosigners","threshold","mode"
///         (0 PQ_ONLY, 1 HYBRID),"guardians","guardianCosigners","guardianThreshold",
///         "recoveryDelay"}]}; it must commit role:Guardian, role:Emergency, role:Orchestrator,
///         role:InitialAttestor and beneficiary:TeamVesting, D6), TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MIN
///         and _MAX (D7), WORKMARKET_DEFAULT_COORDINATOR_BOND / _MIN_COORDINATOR_BOND / _MIN_JOIN_BOND
///         (owner round 8), TOK1B_KEEP_PROFILE ("soak" or "final", recorded in the book as
///         genesis.keepProfile; lead decision 2026-12-09T09:18Z item 1). Writes
///         TOK1B_HOLDERS_OUT: label -> holder address.
contract DeployTok1bGenesis is ScriptEnv, GenesisBook, GenesisProfile {
    uint64 internal constant OWNER_BACKSTOP = 1_830_297_599; // 2027-12-31T23:59:59Z
    uint64 internal constant MIN_ROOT_GRACE = 900; // lead 2026-12-09

    string internal constant BACKSTOP_REQUIRED =
        "REQUIRED INPUT: GENESIS_MAINNET_BACKSTOP_TIMESTAMP must be 1830297599 (2027-12-31T23:59:59Z, lead decision 2026-11-30)";

    function params() public view returns (Tok1bCeremony.Params memory p) {
        p.ceremonyDeployer = deployerAddress(); // ScriptEnv: CEREMONY_DEPLOYER_ADDRESS / DEPLOYER_ADDRESS
        p.gasFunder = vm.envAddress("TOK1B_GAS_FUNDER");
        require(p.gasFunder != address(0) && p.gasFunder != p.ceremonyDeployer, "TOK1B_GAS_FUNDER: a separate account");
        p.latestGm = uint64(vm.envUint("GENESIS_MAINNET_BACKSTOP_TIMESTAMP"));
        require(p.latestGm == OWNER_BACKSTOP, BACKSTOP_REQUIRED);
        uint256 cap = vm.envUint("TOK1B_INITIAL_ATTESTOR_CAP");
        uint256 govCap = vm.envUint("TOK1B_INITIAL_ATTESTOR_GOV_CAP_BPS");
        require(cap <= Tok1bCeremony.maxMintCap(), "TOK1B_INITIAL_ATTESTOR_CAP above attestor_mint_cap_per_epoch");
        require(govCap <= Tok1bCeremony.maxGovCapBps(), "TOK1B_INITIAL_ATTESTOR_GOV_CAP_BPS above attestor_governance_share_cap_bps");
        p.initialAttestors = new AttestorRegistry.InitialAttestor[](1);
        // The attestor itself is the role:InitialAttestor PQAccount, set by the ceremony (D6).
        p.initialAttestors[0] = AttestorRegistry.InitialAttestor(address(0), 1, uint32(cap), uint16(govCap));
        p.rootGrace = uint64(vm.envUint("TOK1B_ROOT_GRACE_SECONDS"));
        // Lead 2026-12-09: the soak book sets 3600; never under 900 s, never over the verifier's
        // MAX_ROOT_GRACE (1 day).
        require(
            p.rootGrace >= MIN_ROOT_GRACE && p.rootGrace <= 1 days,
            "TOK1B_ROOT_GRACE_SECONDS: at least 900 s and at most 86400 s (lead 2026-12-09)"
        );
        p.stakingRewardPeriodSeconds = vm.envUint("TOK1B_STAKING_REWARD_PERIOD_SECONDS");
        p.teamVestingStart = uint64(vm.envUint("TOK1B_TEAM_VESTING_START"));
        // D7: the owner's floor bounds (never in a repo file; the builder reads the same env).
        // Owner round 7 item 5: STARK (1) or ATTESTOR (2, the fallback), decided at the freeze.
        p.membershipMode = uint8(vm.envUint("TOK1B_MEMBERSHIP_MODE"));
        require(p.membershipMode == 1 || p.membershipMode == 2, "TOK1B_MEMBERSHIP_MODE: 1 (STARK) or 2 (ATTESTOR fallback)");
        // Owner round 7 item 8b: the verifying paymaster (sponsor key hash, per-op cap, D).
        p.paymasterSponsorPkHash = vm.envBytes32("TOK1B_PAYMASTER_SPONSOR_PK_HASH");
        p.paymasterMaxCostPerOp = vm.envUint("TOK1B_PAYMASTER_MAX_COST_PER_OP");
        p.paymasterDeposit = vm.envUint("TOK1B_PAYMASTER_GENESIS_DEPOSIT");
        p.floorMin = vm.envUint("TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MIN");
        p.floorMax = vm.envUint("TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MAX");
        require(p.floorMin != 0 && p.floorMin <= p.floorMax, "TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MIN/MAX: 0 < min <= max");
        // Owner round 8: WorkMarket's genesis bonds (rehearsal values 1,000 / 100 / 10 SALT).
        p.workMarketDefaultCoordinatorBond = _u128("WORKMARKET_DEFAULT_COORDINATOR_BOND");
        p.workMarketMinCoordinatorBond = _u128("WORKMARKET_MIN_COORDINATOR_BOND");
        p.workMarketMinJoinBond = _u128("WORKMARKET_MIN_JOIN_BOND");
        p.holders = holdersFrom(vm.readFile(vm.envString("TOK1B_HOLDERS_JSON")));
    }

    /// A uint128 input, refused (never truncated) above type(uint128).max (REVIEWER-GEN2).
    function _u128(string memory name) internal view returns (uint128) {
        uint256 v = vm.envUint(name);
        require(v <= type(uint128).max, string.concat(name, ": above uint128"));
        return uint128(v);
    }

    /// TOK1B_KEEP_PROFILE: "soak" or "final", no default (lead decision 2026-12-09T09:18Z item 1).
    /// Refused before anything is deployed when this ceremony has no phase for a name on the
    /// profile's keep list (since owner round 8 every name of both profiles has a phase).
    function keepProfile() public view returns (uint8 profile) {
        profile = Tok1bBlock0Book.profileOf(vm.envString("TOK1B_KEEP_PROFILE"));
        string[] memory want = Tok1bBlock0Book.keepList(profile);
        string[19] memory n = Tok1bCeremony.names();
        string[] memory vn = Tok1bCeremony.v060Names();
        for (uint256 i; i < want.length; ++i) {
            bool has;
            bytes32 h = keccak256(bytes(want[i]));
            for (uint256 j; j < n.length && !has; ++j) {
                has = keccak256(bytes(n[j])) == h;
            }
            for (uint256 j; j < vn.length && !has; ++j) {
                has = keccak256(bytes(vn[j])) == h;
            }
            require(
                has,
                string.concat(
                    "TOK1B_KEEP_PROFILE=",
                    Tok1bBlock0Book.profileName(profile),
                    ": no ceremony phase for ",
                    want[i],
                    " (lead 2026-12-09T09:18Z)"
                )
            );
        }
    }

    /// The committed holder configs from the K3 roster file (public halves only).
    function holdersFrom(string memory json) public view returns (Tok1bCeremony.Holder[] memory h) {
        // Foundry JSONPath has neither `.length` nor multi-value wildcards: probe the indices.
        uint256 n;
        while (vm.keyExistsJson(json, string.concat(".holders[", vm.toString(n), "]"))) ++n;
        require(n > 0, "TOK1B_HOLDERS_JSON: no holders");
        h = new Tok1bCeremony.Holder[](n);
        for (uint256 i; i < n; ++i) {
            string memory k = string.concat(".holders[", vm.toString(i), "]");
            h[i].label = vm.parseJsonString(json, string.concat(k, ".label"));
            h[i].userSalt = vm.parseJsonBytes32(json, string.concat(k, ".userSalt"));
            PQAccount.Config memory c;
            c.signers = vm.parseJsonBytes32Array(json, string.concat(k, ".signers"));
            c.signerCosigners = vm.parseJsonAddressArray(json, string.concat(k, ".signerCosigners"));
            c.threshold = uint8(vm.parseJsonUint(json, string.concat(k, ".threshold")));
            c.mode = PQAccount.Mode(vm.parseJsonUint(json, string.concat(k, ".mode")));
            c.guardians = vm.parseJsonBytes32Array(json, string.concat(k, ".guardians"));
            c.guardianCosigners = vm.parseJsonAddressArray(json, string.concat(k, ".guardianCosigners"));
            c.guardianThreshold = uint8(vm.parseJsonUint(json, string.concat(k, ".guardianThreshold")));
            c.recoveryDelay = uint32(vm.parseJsonUint(json, string.concat(k, ".recoveryDelay")));
            h[i].config = c;
        }
    }

    function run() external {
        Tok1bCeremony.Params memory p = params();
        uint8 profile = keepProfile();
        // The chain id the NODE reports (GenesisProfile), never forge's simulated id alone: on
        // the 40204 profile only the ceremony devnet may run this (never a release chain).
        ChainProfile memory cp = _resolveChainProfile(false);
        require(!cp.genesis || vm.envOr("TOK1B_CEREMONY_DEVNET", false), "not on a release chain");
        _startBroadcastAsDeployer(p.ceremonyDeployer);
        Tok1bCeremony.Run memory r = Tok1bCeremony.run(p);
        if (bytes(r.failure).length == 0) Tok1bCeremony.relinquish(p);
        vm.stopBroadcast();
        require(bytes(r.failure).length == 0, string.concat("TOK1B ceremony stopped: ", r.failure));
        require(p.ceremonyDeployer.balance == 0, "the ceremony deployer still holds SALT (run the devnet at gas price 0)");
        _writeBook("TOK1B_BOOK_OUT", bookJson(p.ceremonyDeployer, r, profile));
        _writeBook("TOK1B_HOLDERS_OUT", holdersJson(p, r));
    }

    /// The TOK1B phase book: every phase contract present (a missing one is refused: the
    /// ceremony did not complete), and the book equal to `profile`'s keep list exactly.
    function bookJson(address deployer, Tok1bCeremony.Run memory r, uint8 profile) public view returns (string memory) {
        uint256 k = Tok1bCeremony.PHASE_COUNT;
        uint256 v = Tok1bCeremony.V060_PHASE_COUNT;
        string[19] memory n = Tok1bCeremony.names();
        address[19] memory a = Tok1bCeremony.addresses(r);
        string[] memory vn = Tok1bCeremony.v060Names();
        address[] memory va = Tok1bCeremony.v060Addresses(r);
        string[] memory names = new string[](k + v);
        address[] memory addrs = new address[](k + v);
        for (uint256 i; i < k + v; ++i) {
            (string memory nm, address ad) = i < k ? (n[i], a[i]) : (vn[i - k], va[i - k]);
            require(ad != address(0) && ad.code.length != 0, string.concat("book: ", nm, " is absent"));
            (names[i], addrs[i]) = (nm, ad);
        }
        string memory e = Tok1bBlock0Book.checkCodeSet(names, addrs, profile);
        require(bytes(e).length == 0, string.concat("book: ", e));
        return canonicalBookJson(deployer, names, addrs, profile);
    }

    /// label -> factory-created holder address (the alloc step's pq_accounts and buckets).
    function holdersJson(Tok1bCeremony.Params memory p, Tok1bCeremony.Run memory r)
        public
        view
        returns (string memory json)
    {
        json = "{";
        for (uint256 i; i < p.holders.length; ++i) {
            require(r.holders[i].code.length != 0, string.concat("holders: ", p.holders[i].label, " is absent"));
            json = string.concat(json, i == 0 ? "" : ",", '"', p.holders[i].label, '":"', vm.toString(r.holders[i]), '"');
        }
        json = string.concat(json, "}");
    }

    /// X22: a book in the shape of citrate-core src-tauri/addresses/40204.canonical.json
    /// (chainId, chainName, deployer, regenerator, comment, contracts, genesis). Only the
    /// contracts passed are written: an absent contract is ABSENT, never a zero address. Every
    /// entry must be on `profile`'s keep list (a soak book never names one of the six excluded
    /// V060 contracts), non-zero and have code. `genesis.keepProfile` records the profile. genesisHash is absent
    /// until N1-4 computes it.
    function canonicalBookJson(address deployer, string[] memory names, address[] memory addrs, uint8 profile)
        public
        view
        returns (string memory json)
    {
        require(names.length == addrs.length, "book: names/addresses length mismatch");
        require(deployer != address(0), "book: zero deployer");
        string memory body = "";
        for (uint256 i; i < names.length; ++i) {
            string memory e = Tok1bBlock0Book.checkEntry(names[i], addrs[i], profile);
            require(bytes(e).length == 0, string.concat("book: ", e));
            for (uint256 j; j < i; ++j) {
                require(keccak256(bytes(names[i])) != keccak256(bytes(names[j])), string.concat("book: listed twice: ", names[i]));
            }
            body = string.concat(body, i == 0 ? "" : ",", '"', names[i], '":"', vm.toString(addrs[i]), '"');
        }
        json = string.concat(
            '{"chainId":',
            vm.toString(block.chainid),
            ',"chainName":"Citrate Network","deployer":"',
            vm.toString(deployer),
            '","regenerator":"contracts/script/DeployTok1bGenesis.s.sol","comment":"TOK1B block-0 book (X22 shape). Absent contracts are absent, never a zero address.","contracts":{',
            body,
            '},"genesis":{"ArachnidDeterministicDeployer":"',
            vm.toString(Tok1bBlock0Book.ARACHNID),
            '","keepProfile":"',
            Tok1bBlock0Book.profileName(profile),
            '"}}'
        );
    }
}
