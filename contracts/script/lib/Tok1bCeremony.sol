// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AttestorRegistry} from "../../src/identity/AttestorRegistry.sol";
import {MemberSBTv2} from "../../src/identity/MemberSBTv2.sol";
import {CitrateMembershipVerifierV2} from "../../src/identity/zk/CitrateMembershipVerifierV2.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {PQAccount} from "../../src/aa/pq/PQAccount.sol";
import {PQAccountFactory} from "../../src/aa/pq/PQAccountFactory.sol";
import {Tok1bTeamVesting} from "../../src/genesis/Tok1bTeamVesting.sol";
import {Tok1bVerifyingPaymaster} from "../../src/aa/pq/Tok1bVerifyingPaymaster.sol";
import {V060GenesisSpec} from "./V060GenesisSpec.sol";
import {V060GovernanceSpec} from "./V060GovernanceSpec.sol";
import {ModelRegistry} from "../../src/ModelRegistry.sol";
import {InferenceRouter} from "../../src/InferenceRouter.sol";
import {ValidatorRegistryV2} from "../../src/consensus/ValidatorRegistryV2.sol";
import {NodeGrantPool} from "../../src/econ/NodeGrantPool.sol";
import {Treasury} from "../../src/econ/Treasury.sol";
import {FeeRouter} from "../../src/econ/FeeRouter.sol";
import {StakingTiers} from "../../src/econ/StakingTiers.sol";
import {SbtGovernor} from "../../src/governance/SbtGovernor.sol";
import {GovernedParameters} from "../../src/governance/GovernedParameters.sol";
import {PrivilegedSunset} from "../../src/governance/PrivilegedSunset.sol";
import {EmergencyPause} from "../../src/governance/EmergencyPause.sol";
import {Burner} from "../../src/lib/Burner.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";
import {FederatedRoundLedger} from "../../src/FederatedRoundLedger.sol";
import {WorkMarket} from "../../src/work/WorkMarket.sol";
import {GuardianRecoveryModule} from "../../src/aa/recovery/GuardianRecoveryModule.sol";
import {OrganizationSBT} from "../../src/cit_agent/OrganizationSBT.sol";
import {AgentSBT} from "../../src/cit_agent/AgentSBT.sol";
import {OrgBudgets, IOrganizationSBT} from "../../src/amc/OrgBudgets.sol";
import {WorkAttestations, IAgentSBT} from "../../src/amc/WorkAttestations.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";

/// @title Tok1bCeremony: the TOK1B block-0 deployment, the ONE reference path (GEN-S1 N1-3)
/// @notice Lead decision BLOCK-0 DEPLOY METHOD (2026-11-30): every block-0 contract deploys by
///         CREATE2 through the Arachnid factory (0x4e59…956C) with its REAL init code, salt
///         keccak256("citrate.v2." ++ name). No constructor takes a contract deployed after it;
///         every cyclic link is set by a one-shot `bind*` callable only by the immutable
///         `ceremonyDeployer`, then `seal()` removes the deployer's power for good. Nothing is
///         gated on the block number: the ceremony runs on a devnet whose state is dumped into
///         block 0.
///
///         Shapes: the canonical "TOK1B BIND/SEAL INTERFACE" (codex LOG.md 08:41Z) with its
///         AMENDMENT 1 (09:00Z): EmergencyPause needs a SEALED sunset and its named targets at
///         construction, so every named pause target (AttestorRegistry, Treasury, NodeGrantPool,
///         FeeRouter; IPausable, chain#564) takes the pause by a one-shot `bindPause(address)`,
///         and its `seal()` requires it. Treasury, NodeGrantPool and FeeRouter take
///         `ceremonyDeployer` as their LAST constructor argument (TOK-ECON2 #528/#542/#543).
///
///         Values: every owner-fixed value comes from the generated SaltEconomics constants
///         (salt-economics.toml, owner 2026-11-30 06:45Z, chain#550); `Params` holds only the
///         ceremony inputs (accounts, the backstop, the initial attestors, values the owner has
///         not fixed). There is no separate treasury delay key: the Treasury's controller is the
///         governor and its delay is governance.timelock_seconds (lead decision 2026-11-30
///         07:39Z; chain#565).
///
///         Binds and seals go through low-level calls, so this compiles against the PR heads
///         before the authors land the interface: a missing piece is reported by name in
///         `Run.failure` (the integration test fails with it), never skipped. The address book
///         is computed from the init codes, never predicted from nonces.
///
///         The deployer must be the account that calls the factory and every bind/seal (the
///         ceremony script's broadcaster; the integration test pranks it). It ends holding no
///         SALT: `relinquish` returns whatever is left of its gas money to `gasFunder` (a devnet
///         account outside the block-0 alloc), and GenesisCheck asserts a zero balance.
library Tok1bCeremony {
    address internal constant ARACHNID = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    string internal constant SALT_VERSION = "citrate.v2.";
    uint256 internal constant TRANSFER_GAS = 21_000;

    /// Ceremony inputs (never an owner-fixed value: those are read from SaltEconomics below).
    struct Params {
        address ceremonyDeployer;
        address guardian;
        address emergency;
        address orchestrator;
        address gasFunder; // where the deployer's unused gas money goes back (devnet only)
        uint64 latestGm; // G1-3 backstop, 1830297599 = 2027-12-31T23:59:59Z (owner 05:20Z)
        AttestorRegistry.InitialAttestor[] initialAttestors;
        uint64 rootGrace; // not owner-fixed yet: ceremony input
        uint256 stakingRewardPeriodSeconds; // staking.reward_period_seconds: asked of the owner
        /// The company PQAccounts the factory creates in the ceremony (owner policy: every genesis
        /// allocation in a hybrid PQAccount): RESERVE_A/B/C and the TeamVesting beneficiary, with
        /// their committed K3 configs (public keys only) and CREATE2 user salts.
        Holder[] holders;
        /// Vesting start of the TEAM_VESTING wallet (unix seconds; ceremony input).
        uint64 teamVestingStart;
        /// The owner's top-up trigger floor bounds (ceremony inputs, never in a repo file): written
        /// into GovernedParameters as `emission.topup_trigger_floor` (lead decision D7).
        uint256 floorMin;
        uint256 floorMax;
        /// MemberSBTv2.MODE_STARK (1) or MODE_ATTESTOR (2, the AttestorRegistry fallback; owner
        /// round 7 item 5): which membership path this genesis is cut with.
        uint8 membershipMode;
        /// The verifying paymaster (owner round 7 item 8b): the sponsor's ML-DSA key hash, the
        /// per-op cost cap, and D, the grains of TREASURY deposited for it in the EntryPoint.
        bytes32 paymasterSponsorPkHash;
        uint256 paymasterMaxCostPerOp;
        uint256 paymasterDeposit;
        /// WorkMarket's genesis bonds (owner rehearsal values 1,000 / 100 / 10 SALT; ceremony
        /// inputs WORKMARKET_DEFAULT_COORDINATOR_BOND / _MIN_COORDINATOR_BOND / _MIN_JOIN_BOND).
        uint128 workMarketDefaultCoordinatorBond;
        uint128 workMarketMinCoordinatorBond;
        uint128 workMarketMinJoinBond;
    }

    /// One factory-created holder: its neutral label (a bucket id, or
    /// TEAM_VESTING_BENEFICIARY_LABEL), its committed config and its CREATE2 user salt.
    struct Holder {
        string label;
        bytes32 userSalt;
        PQAccount.Config config;
    }

    /// The pq_accounts label of the TeamVesting beneficiary (core tok1b_block0).
    string internal constant TEAM_VESTING_BENEFICIARY_LABEL = "beneficiary:TeamVesting";
    /// The privileged roles, each a committed hybrid PQAccount created by the factory in this
    /// ceremony (lead decision D6; core tok1b_block0::ROLE_LABELS). `guardian`, `emergency`,
    /// `orchestrator` and the first initial attestor are set from them, never from a plain address.
    string internal constant ROLE_GUARDIAN = "role:Guardian";
    string internal constant ROLE_EMERGENCY = "role:Emergency";
    string internal constant ROLE_ORCHESTRATOR = "role:Orchestrator";
    string internal constant ROLE_INITIAL_ATTESTOR = "role:InitialAttestor";
    string internal constant ROLE_PAYMASTER_OWNER = "role:PaymasterOwner";
    /// CUTOVER G-16 (citrate-pqc#31): the FL coordinator service's hot keys, 1-of-1 hybrid
    /// PQAccounts, unfunded, no admin role anywhere (they commit rounds and post payouts).
    string internal constant ROLE_FL_COORDINATOR = "role:FLCoordinator";
    string internal constant ROLE_FL_COMMITTER = "role:FLCommitter";
    /// The seven producer coinbases (owner round 7 item 8a): "producer:0" .. "producer:6".
    uint256 internal constant PRODUCERS = 7;
    /// The most TREASURY may put in the paymaster's genesis deposit (REVIEWER-GEN: a fixed cap,
    /// = core tok1b_block0::PAYMASTER_DEPOSIT_MAX_GRAINS): 1,000,000 SALT, 0.1% of the supply.
    uint256 internal constant PAYMASTER_DEPOSIT_MAX = 1_000_000 * 1e18;
    /// keccak256("emission.topup_trigger_floor"): the GovernedParameters id of the E4 floor.
    bytes32 internal constant TOPUP_TRIGGER_FLOOR = keccak256("emission.topup_trigger_floor");

    struct Run {
        address sunset;
        address attestors;
        address membershipVerifier;
        address validatorRegistry;
        address memberSbt;
        address governor;
        address treasury;
        address burner;
        address grantPool;
        address stakingTiers;
        address parameters;
        address feeRouter;
        address emergencyPause;
        address entryPoint;
        address pqImplementation;
        address pqFactory;
        address teamVesting;
        address[] holders; // same order as Params.holders
        // The V060 phase (lead decision D5): the keep-list contracts that take no classical owner.
        address taskVerifier;
        address usageReceipts;
        address datasetRegistry;
        address providerRegistry;
        address modelRegistry;
        address inferenceRouter;
        // Owner round 8 (the soak is the full system) + lead decisions 2026-12-09: the six V060
        // contracts and their block-0 dependencies.
        address governanceTimelock;
        address guardianCancellerV2;
        address federatedRoundLedger;
        address flRoundVerifier;
        address workMarket;
        address guardianRecoveryV1;
        address guardianRecoveryV2;
        address organizationSbt;
        address agentSbt;
        address orgBudgets;
        address workAttestations;
        address paymaster;
        string failure; // empty when every step succeeded
    }

    // ── owner-fixed values (generated constants only) ──────────────────────────────────

    function mintEpochSeconds() internal pure returns (uint64) {
        return uint64(E.ATTESTOR_MINT_EPOCH_SECONDS);
    }

    function maxMintCap() internal pure returns (uint32) {
        return uint32(E.ATTESTOR_MINT_CAP_PER_EPOCH);
    }

    function maxGovCapBps() internal pure returns (uint16) {
        return uint16(E.ATTESTOR_GOVERNANCE_SHARE_CAP_BPS);
    }

    function revocationLimit() internal pure returns (uint64) {
        return uint64(E.IDENTITY_REVOCATION_TIME_LIMIT_DAYS * E.UNITS_SECONDS_PER_DAY);
    }

    function grantGrains() internal pure returns (uint256) {
        return E.GRANT_POOL_GRANT_SALT * E.GRAINS_PER_SALT;
    }

    // ── CREATE2 ─────────────────────────────────────────────────────────────────────────

    function salt(string memory name) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(SALT_VERSION, name));
    }

    function addressOf(string memory name, bytes memory initCode) internal pure returns (address) {
        return address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), ARACHNID, salt(name), keccak256(initCode)))))
        );
    }

    /// CREATE2 through the Arachnid factory; address(0) when the init code reverts.
    function create2(string memory name, bytes memory initCode) internal returns (address a) {
        (bool ok, bytes memory ret) = ARACHNID.call(abi.encodePacked(salt(name), initCode));
        if (!ok || ret.length != 20) return address(0);
        a = address(bytes20(ret));
        if (a != addressOf(name, initCode) || a.code.length == 0) return address(0);
    }

    // ── the target init codes (posted interface) ──────────────────────────────────────

    function sunsetInit(Params memory p) internal pure returns (bytes memory) {
        return abi.encodePacked(type(PrivilegedSunset).creationCode, abi.encode(p.ceremonyDeployer, p.latestGm));
    }

    function attestorsInit(Params memory p) internal pure returns (bytes memory) {
        return abi.encodePacked(
            type(AttestorRegistry).creationCode,
            abi.encode(
                p.ceremonyDeployer,
                AttestorRegistry.Bounds({
                    guardian: p.guardian,
                    mintEpochSeconds: mintEpochSeconds(),
                    maxMintCap: maxMintCap(),
                    maxGovCapBps: maxGovCapBps()
                }),
                p.initialAttestors
            )
        );
    }

    /// CitrateMembershipVerifierV2(rootSource = AttestorRegistry, rootGrace): 0x0131 STARK, no BN254.
    function verifierInit(Params memory p, address attestors_) internal pure returns (bytes memory) {
        return abi.encodePacked(type(CitrateMembershipVerifierV2).creationCode, abi.encode(attestors_, p.rootGrace));
    }

    function entryPointInit() internal pure returns (bytes memory) {
        return type(EntryPoint).creationCode;
    }

    /// PQAccount(entryPoint): the implementation every holder clone delegates to; its constructor
    /// locks it (_initialized), which the builder checks in block 0.
    function pqImplementationInit(address entryPoint_) internal pure returns (bytes memory) {
        return abi.encodePacked(type(PQAccount).creationCode, abi.encode(entryPoint_));
    }

    function pqFactoryInit(address implementation_) internal pure returns (bytes memory) {
        return abi.encodePacked(type(PQAccountFactory).creationCode, abi.encode(implementation_));
    }

    /// Tok1bTeamVesting(beneficiary = the committed PQAccount, start): 48-month vest and 12-month
    /// cliff fixed in code (owner round 6 item 5).
    function teamVestingInit(Params memory p, address beneficiary_) internal pure returns (bytes memory) {
        return abi.encodePacked(type(Tok1bTeamVesting).creationCode, abi.encode(beneficiary_, p.teamVestingStart));
    }

    /// EntryPoint v0.7's SenderCreator: its constructor's only CREATE, at nonce 1 (lead decision
    /// D: an explicit keep-list entry; the builder pins its runtime and this address).
    function senderCreatorOf(address entryPoint_) internal pure returns (address) {
        if (entryPoint_ == address(0)) return address(0);
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xd6), bytes1(0x94), entryPoint_, bytes1(0x01))))));
    }

    /// Index of the TeamVesting beneficiary in `holders` (exactly one), else >= holders.length.
    function beneficiaryIndex(Holder[] memory holders) internal pure returns (uint256 at) {
        return labelIndex(holders, TEAM_VESTING_BENEFICIARY_LABEL);
    }

    /// Index of the one holder labelled `label`, else >= holders.length (absent or listed twice).
    function labelIndex(Holder[] memory holders, string memory label) internal pure returns (uint256 at) {
        at = type(uint256).max;
        for (uint256 i; i < holders.length; ++i) {
            if (keccak256(bytes(holders[i].label)) == keccak256(bytes(label))) {
                if (at != type(uint256).max) return type(uint256).max - 1; // listed twice
                at = i;
            }
        }
    }

    function registryInit(Params memory p, address attestors_) internal pure returns (bytes memory) {
        return abi.encodePacked(type(ValidatorRegistryV2).creationCode, abi.encode(p.ceremonyDeployer, attestors_));
    }

    function sbtInit(Params memory p, address attestors_, address verifier_, address registryV2_)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(
            type(MemberSBTv2).creationCode,
            abi.encode(attestors_, verifier_, p.ceremonyDeployer, revocationLimit(), registryV2_, p.membershipMode)
        );
    }

    function governorInit(Params memory p, address sbt_, address sunset_) internal pure returns (bytes memory) {
        return abi.encodePacked(
            type(SbtGovernor).creationCode,
            abi.encode(
                sbt_,
                uint64(E.GOVERNANCE_VOTING_PERIOD_SECONDS),
                uint64(E.GOVERNANCE_REVEAL_PERIOD_SECONDS),
                uint64(E.GOVERNANCE_TIMELOCK_SECONDS),
                uint64(E.GOVERNANCE_EXECUTION_WINDOW_SECONDS),
                uint16(E.GOVERNANCE_QUORUM_BPS),
                p.guardian,
                sunset_
            )
        );
    }

    /// Treasury(governance, controller, guardian, sunset, delay, ceremonyDeployer): controller
    /// == governance == the governor; the delay is governance.timelock_seconds (no separate
    /// treasury key, lead decision 07:39Z, chain#565); bindPause + seal (amendment 1).
    function treasuryInit(Params memory p, address governor_, address sunset_) internal pure returns (bytes memory) {
        return abi.encodePacked(
            type(Treasury).creationCode,
            abi.encode(
                governor_, governor_, p.guardian, sunset_, uint64(E.GOVERNANCE_TIMELOCK_SECONDS), p.ceremonyDeployer
            )
        );
    }

    /// NodeGrantPool(governance, orchestrator, registry, treasury, eligibility, burner,
    /// grantGrains, unbondingSeconds, evidenceWindowSeconds, ceremonyDeployer); bindPause + seal.
    function grantPoolInit(
        Params memory p,
        address governor_,
        address registry_,
        address treasury_,
        address sbt_,
        address burner_
    ) internal pure returns (bytes memory) {
        return abi.encodePacked(
            type(NodeGrantPool).creationCode,
            abi.encode(
                governor_,
                p.orchestrator,
                registry_,
                treasury_,
                sbt_,
                burner_,
                grantGrains(),
                uint64(E.GRANT_POOL_UNBONDING_SECONDS),
                uint64(E.COMMITTEE_EVIDENCE_WINDOW_SECONDS),
                p.ceremonyDeployer
            )
        );
    }

    function stakingInit(Params memory p) internal pure returns (bytes memory) {
        return abi.encodePacked(type(StakingTiers).creationCode, abi.encode(p.stakingRewardPeriodSeconds));
    }

    /// GovernedParameters(governor, [marketplace fee], emergency): the fee bounds are the
    /// generated constants (owner 06:45Z: start 1,000, range [0, 1,500], step 100).
    function parametersInit(Params memory p, address governor_) internal pure returns (bytes memory) {
        GovernedParameters.Init[] memory init = new GovernedParameters.Init[](2);
        // D7: the owner's floor bounds; value starts at the minimum, one step may span the range.
        init[1] = GovernedParameters.Init({
            id: TOPUP_TRIGGER_FLOOR,
            value: p.floorMin,
            min: p.floorMin,
            max: p.floorMax,
            maxStep: p.floorMax > p.floorMin ? p.floorMax - p.floorMin : 1
        });
        init[0] = GovernedParameters.Init({
            id: keccak256("fees.marketplace_fee_bps"),
            value: E.FEES_MARKETPLACE_FEE_BPS,
            min: E.FEES_MARKETPLACE_FEE_MIN_BPS,
            max: E.FEES_MARKETPLACE_FEE_MAX_BPS,
            maxStep: E.FEES_MARKETPLACE_FEE_STEP_BPS
        });
        return abi.encodePacked(type(GovernedParameters).creationCode, abi.encode(governor_, init, p.emergency));
    }

    /// FeeRouter(burner, stakers, treasury, params, ceremonyDeployer); bindPause + seal.
    function feeRouterInit(Params memory p, address burner_, address staking_, address treasury_, address params_)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(
            type(FeeRouter).creationCode, abi.encode(burner_, staking_, treasury_, params_, p.ceremonyDeployer)
        );
    }

    function pauseInit(Params memory p, address sunset_, address[] memory targets) internal pure returns (bytes memory) {
        return abi.encodePacked(type(EmergencyPause).creationCode, abi.encode(p.emergency, sunset_, p.guardian, targets));
    }

    /// The named pause targets (IPausable, chain#564): Treasury.execute, FeeRouter.withdraw,
    /// NodeGrantPool.grant, AttestorRegistry.commit.
    function pauseTargets(Run memory r) internal pure returns (address[] memory named) {
        named = new address[](4);
        (named[0], named[1], named[2], named[3]) = (r.treasury, r.feeRouter, r.grantPool, r.attestors);
    }

    // ── the run ─────────────────────────────────────────────────────────────────────────

    function _deploy(Run memory r, string memory name, bytes memory init, string memory gap)
        private
        returns (address a)
    {
        if (bytes(r.failure).length != 0) return address(0);
        a = create2(name, init);
        if (a == address(0)) r.failure = string.concat("deploy ", name, ": ", gap);
    }

    function _bind(Run memory r, address target, bytes memory data, string memory gap) private {
        if (bytes(r.failure).length != 0) return;
        (bool ok,) = target.call(data);
        if (!ok) r.failure = gap;
    }

    function _bindPauseAndSeal(Run memory r, address target, string memory who) private {
        _bind(
            r,
            target,
            abi.encodeWithSignature("bindPause(address)", r.emergencyPause),
            string.concat(who, ".bindPause(EmergencyPause) (amendment 1)")
        );
        _bind(r, target, abi.encodeWithSignature("seal()"), string.concat(who, ".seal() (amendment 1)"));
    }

    /// Deploy, bind, seal (canonical TOK1B BIND/SEAL INTERFACE + amendment 1, codex LOG). Stops
    /// at the first failing step and names it in `failure`.
    function run(Params memory p) internal returns (Run memory r) {
        // The PQ account layer first: every role is a factory PQAccount before any contract that
        // names it is built (D6).
        _deployAccounts(p, r);
        _assignRoles(p, r);
        r.attestors = _deploy(
            r,
            "Genesis.AttestorRegistry",
            attestorsInit(p),
            "AttestorRegistry(ceremonyDeployer, Bounds, initial) (TOK-ID2 #521)"
        );
        r.membershipVerifier = _deploy(
            r,
            "Genesis.CitrateMembershipVerifierV2",
            verifierInit(p, r.attestors),
            "CitrateMembershipVerifierV2(attestors, rootGrace) (B21 G2, 0x0131)"
        );
        r.validatorRegistry = _deploy(
            r,
            "Genesis.ValidatorRegistryV2",
            registryInit(p, r.attestors),
            "ValidatorRegistryV2(ceremonyDeployer, attestors) (TOK-CONS #524/#548)"
        );
        r.memberSbt = _deploy(
            r,
            "Genesis.MemberSBTv2",
            sbtInit(p, r.attestors, r.membershipVerifier, r.validatorRegistry),
            "MemberSBTv2(registry, verifier, ceremonyDeployer, revocationLimit, slasher = VR2) (TOK-ID2 #530)"
        );
        r.sunset = _deploy(
            r, "Genesis.PrivilegedSunset", sunsetInit(p), "PrivilegedSunset(ceremonyDeployer, latestGm) (TOK-GOV-B #519)"
        );
        r.governor = _deploy(
            r,
            "Genesis.SbtGovernor",
            governorInit(p, r.memberSbt, r.sunset),
            "SbtGovernor(electorate = MemberSBTv2, generated periods, sunset) (TOK-GOV-B #514/#519/#567)"
        );
        r.treasury = _deploy(
            r,
            "Genesis.Treasury",
            treasuryInit(p, r.governor, r.sunset),
            "Treasury(governor, governor, guardian, sunset, governance timelock, ceremonyDeployer) (TOK-ECON2 #543, amendment 1)"
        );
        r.burner = _deploy(r, "Genesis.Burner", type(Burner).creationCode, "Burner");
        r.grantPool = _deploy(
            r,
            "Genesis.NodeGrantPool",
            grantPoolInit(p, r.governor, r.validatorRegistry, r.treasury, r.memberSbt, r.burner),
            "NodeGrantPool(governor, orchestrator, VR2, treasury, SBT, burner, generated grant/unbonding/evidence, ceremonyDeployer) (TOK-ECON2 #528, amendment 1)"
        );
        r.stakingTiers =
            _deploy(r, "Genesis.StakingTiers", stakingInit(p), "StakingTiers(rewardPeriodSeconds) (TOK-ECON2 #544)");

        // The sunset first: GovernedParameters and EmergencyPause need it sealed.
        _bind(r, r.sunset, abi.encodeWithSignature("bindGovernor(address)", r.governor), "PrivilegedSunset.bindGovernor(governor) (TOK-GOV-B #519)");
        _bind(r, r.sunset, abi.encodeWithSignature("seal()"), "PrivilegedSunset.seal() (TOK-GOV-B #519)");

        r.parameters = _deploy(
            r,
            "Genesis.GovernedParameters",
            parametersInit(p, r.governor),
            "GovernedParameters(governor, [marketplace fee from SaltEconomics], emergency) on the sealed sunset (TOK-GOV-B #517)"
        );
        r.feeRouter = _deploy(
            r,
            "Genesis.FeeRouter",
            feeRouterInit(p, r.burner, r.stakingTiers, r.treasury, r.parameters),
            "FeeRouter(burner, stakers, treasury, params, ceremonyDeployer) (TOK-ECON2 #542, amendment 1)"
        );
        if (bytes(r.failure).length == 0) {
            r.emergencyPause = _deploy(
                r,
                "Genesis.EmergencyPause",
                pauseInit(p, r.sunset, pauseTargets(r)),
                "EmergencyPause(emergency, sealed sunset, guardian, named targets) (TOK-GOV-B #519)"
            );
        }

        _bind(r, r.attestors, abi.encodeWithSignature("bindGovernor(address)", r.governor), "AttestorRegistry.bindGovernor(governor) (TOK-ID2 #521)");
        _bind(r, r.attestors, abi.encodeWithSignature("bindSunset(address)", r.sunset), "AttestorRegistry.bindSunset(sunset) (TOK-ID2 #521)");
        _bind(r, r.attestors, abi.encodeWithSignature("bindMinter(address)", r.memberSbt), "AttestorRegistry.bindMinter(memberSbt) (TOK-ID2 #521)");
        _bindPauseAndSeal(r, r.attestors, "AttestorRegistry (TOK-ID2 #521)");
        _bind(r, r.memberSbt, abi.encodeWithSignature("bindGovernor(address)", r.governor), "MemberSBTv2.bindGovernor(governor) (TOK-ID2 #530)");
        _bind(r, r.memberSbt, abi.encodeWithSignature("seal()"), "MemberSBTv2.seal() (TOK-ID2 #530)");
        _bind(r, r.validatorRegistry, abi.encodeWithSignature("bindMemberSbt(address)", r.memberSbt), "ValidatorRegistryV2.bindMemberSbt(memberSbt), no block-number gate (TOK-CONS #524/#548)");
        _bind(r, r.validatorRegistry, abi.encodeWithSignature("bindGrantPool(address)", r.grantPool), "ValidatorRegistryV2.bindGrantPool(grantPool) (TOK-CONS #524/#548)");
        _bind(r, r.validatorRegistry, abi.encodeWithSignature("bindGovernor(address)", r.governor), "ValidatorRegistryV2.bindGovernor(governor) (TOK-CONS #548)");
        _bind(r, r.validatorRegistry, abi.encodeWithSignature("seal()"), "ValidatorRegistryV2.seal() (TOK-CONS #524/#548)");
        _bindPauseAndSeal(r, r.treasury, "Treasury (TOK-ECON2 #543)");
        _bindPauseAndSeal(r, r.grantPool, "NodeGrantPool (TOK-ECON2 #528)");
        _bindPauseAndSeal(r, r.feeRouter, "FeeRouter (TOK-ECON2 #542)");
        _deployTeamVesting(p, r);
        _deployV060(p, r);
        _deployPaymaster(p, r);
    }

    /// The V060 keep-list contracts in the TOK1B book (lead decision D5, owner round 8): governance
    /// is the SbtGovernor (members' governor with its own timelock) or, for the round-8 contracts,
    /// the GovernanceTimelock it proposes to; the guardian seat is the role:Guardian PQAccount; no
    /// plain address owns anything.
    function _deployV060(Params memory p, Run memory r) private {
        r.taskVerifier = _deploy(r, V060GenesisSpec.TASK_VERIFIER, V060GenesisSpec.taskVerifierInit(), "TaskVerifier(72 h)");
        r.usageReceipts =
            _deploy(r, V060GenesisSpec.USAGE_RECEIPTS, V060GenesisSpec.usageReceiptsInit(), "UsageReceipts(90 d)");
        r.datasetRegistry = _deploy(
            r,
            V060GenesisSpec.DATASET_REGISTRY,
            V060GenesisSpec.datasetRegistryInit(r.governor),
            "DatasetRegistry(governance = SbtGovernor)"
        );
        r.providerRegistry = _deploy(
            r,
            V060GovernanceSpec.PROVIDER_REGISTRY,
            V060GovernanceSpec.providerRegistryInit(r.governor, p.guardian),
            "ProviderRegistry(SbtGovernor, role:Guardian, veto window)"
        );
        r.modelRegistry = _deploy(
            r,
            "Genesis.ModelRegistry",
            abi.encodePacked(type(ModelRegistry).creationCode, abi.encode(r.governor)),
            "ModelRegistry(admin = SbtGovernor)"
        );
        r.inferenceRouter = _deploy(
            r,
            "Genesis.InferenceRouter",
            abi.encodePacked(type(InferenceRouter).creationCode, abi.encode(r.modelRegistry, r.governor)),
            "InferenceRouter(ModelRegistry, admin = SbtGovernor)"
        );
        _deployRound8(p, r);
    }

    /// Owner round 8 item 2 + lead decisions 2026-12-09 (option b): an OZ TimelockController
    /// (proposer = executor = SbtGovernor, canceller = GuardianCancellerV2 only, no admin once the
    /// deployer renounces, delay = the governance timelock); WorkMarket, OrgBudgets and the
    /// OrganizationSBT/AgentSBT owners route through it; FederatedRoundLedger (CUTOVER G-7, no
    /// owner) and FLRoundVerifier; GuardianRecoveryModule v1 for V2. The double delay (SbtGovernor
    /// then the TimelockController) is accepted for the soak and open for the final.
    function _deployRound8(Params memory p, Run memory r) private {
        if (bytes(r.failure).length != 0) return;
        address[] memory gov = new address[](1);
        gov[0] = r.governor;
        r.governanceTimelock = _deploy(
            r,
            "Genesis.GovernanceTimelock",
            abi.encodePacked(
                type(TimelockController).creationCode,
                abi.encode(E.GOVERNANCE_TIMELOCK_SECONDS, gov, gov, p.ceremonyDeployer)
            ),
            "TimelockController(governance delay, proposer = executor = SbtGovernor)"
        );
        r.guardianCancellerV2 = _deploy(
            r,
            V060GovernanceSpec.GUARDIAN_CANCELLER_V2,
            V060GovernanceSpec.guardianCancellerV2Init(r.governanceTimelock, p.guardian, r.providerRegistry),
            "GuardianCancellerV2(GovernanceTimelock, role:Guardian, ProviderRegistry)"
        );
        if (bytes(r.failure).length != 0) return;
        TimelockController tl = TimelockController(payable(r.governanceTimelock));
        _bind(r, r.governanceTimelock, abi.encodeCall(tl.grantRole, (tl.CANCELLER_ROLE(), r.guardianCancellerV2)), "GovernanceTimelock.grantRole(CANCELLER, GuardianCancellerV2)");
        _bind(r, r.governanceTimelock, abi.encodeCall(tl.revokeRole, (tl.CANCELLER_ROLE(), r.governor)), "GovernanceTimelock.revokeRole(CANCELLER, SbtGovernor)");
        _bind(r, r.governanceTimelock, abi.encodeCall(tl.renounceRole, (tl.DEFAULT_ADMIN_ROLE(), p.ceremonyDeployer)), "GovernanceTimelock.renounceRole(DEFAULT_ADMIN, deployer)");
        r.federatedRoundLedger = _deploy(
            r, "Genesis.FederatedRoundLedger", type(FederatedRoundLedger).creationCode, "FederatedRoundLedger (CUTOVER G-7)"
        );
        r.flRoundVerifier = _deploy(
            r,
            V060GenesisSpec.FL_ROUND_VERIFIER,
            V060GenesisSpec.flRoundVerifierInit(r.federatedRoundLedger),
            "FLRoundVerifier(FederatedRoundLedger)"
        );
        r.workMarket = _deploy(
            r,
            V060GenesisSpec.WORK_MARKET,
            abi.encodePacked(
                type(WorkMarket).creationCode,
                abi.encode(
                    r.governanceTimelock,
                    p.guardian,
                    r.treasury, // slashSink = the Treasury
                    p.workMarketDefaultCoordinatorBond,
                    p.workMarketMinCoordinatorBond,
                    p.workMarketMinJoinBond,
                    V060GenesisSpec.initialVerifiers(r.flRoundVerifier, r.taskVerifier)
                )
            ),
            "WorkMarket(GovernanceTimelock, role:Guardian, Treasury, bonds, [FLRoundVerifier, TaskVerifier])"
        );
        r.guardianRecoveryV1 = _deploy(
            r, "Genesis.GuardianRecoveryModule", type(GuardianRecoveryModule).creationCode, "GuardianRecoveryModule (v1)"
        );
        r.guardianRecoveryV2 = _deploy(
            r,
            V060GenesisSpec.GUARDIAN_RECOVERY_V2,
            V060GenesisSpec.guardianRecoveryV2Init(r.guardianRecoveryV1),
            "GuardianRecoveryModuleV2(v1)"
        );
        r.organizationSbt = _deploy(
            r,
            "Genesis.OrganizationSBT",
            abi.encodePacked(type(OrganizationSBT).creationCode, abi.encode(r.governanceTimelock)),
            "OrganizationSBT(owner = GovernanceTimelock)"
        );
        r.agentSbt = _deploy(
            r,
            "Genesis.AgentSBT",
            abi.encodePacked(
                type(AgentSBT).creationCode,
                abi.encode(r.governanceTimelock, OrganizationSBT(r.organizationSbt), IERC721(r.memberSbt))
            ),
            "AgentSBT(owner = GovernanceTimelock, OrganizationSBT, MemberSBTv2)"
        );
        r.orgBudgets = _deploy(
            r,
            V060GenesisSpec.ORG_BUDGETS,
            V060GenesisSpec.orgBudgetsInit(r.governanceTimelock, r.organizationSbt),
            "OrgBudgets(GovernanceTimelock, OrganizationSBT)"
        );
        r.workAttestations = _deploy(
            r, V060GenesisSpec.WORK_ATTESTATIONS, V060GenesisSpec.workAttestationsInit(r.agentSbt), "WorkAttestations(AgentSBT)"
        );
    }

    uint256 internal constant V060_PHASE_COUNT = 17;

    function v060Names() internal pure returns (string[] memory n) {
        n = new string[](V060_PHASE_COUNT);
        (n[0], n[1], n[2], n[3], n[4], n[5]) =
            ("TaskVerifier", "UsageReceipts", "DatasetRegistry", "ProviderRegistry", "ModelRegistry", "InferenceRouter");
        (n[6], n[7], n[8], n[9], n[10], n[11]) = (
            "GovernanceTimelock",
            "GuardianCancellerV2",
            "FederatedRoundLedger",
            "FLRoundVerifier",
            "WorkMarket",
            "GuardianRecoveryModule"
        );
        (n[12], n[13], n[14], n[15], n[16]) =
            ("GuardianRecoveryModuleV2", "OrganizationSBT", "AgentSBT", "OrgBudgets", "WorkAttestations");
    }

    function v060Addresses(Run memory r) internal pure returns (address[] memory a) {
        a = new address[](V060_PHASE_COUNT);
        (a[0], a[1], a[2], a[3], a[4], a[5]) =
            (r.taskVerifier, r.usageReceipts, r.datasetRegistry, r.providerRegistry, r.modelRegistry, r.inferenceRouter);
        (a[6], a[7], a[8], a[9], a[10], a[11]) = (
            r.governanceTimelock,
            r.guardianCancellerV2,
            r.federatedRoundLedger,
            r.flRoundVerifier,
            r.workMarket,
            r.guardianRecoveryV1
        );
        (a[12], a[13], a[14], a[15], a[16]) =
            (r.guardianRecoveryV2, r.organizationSbt, r.agentSbt, r.orgBudgets, r.workAttestations);
    }

    /// The verifying paymaster owned by role:PaymasterOwner, with D of the deployer's ceremony
    /// funds deposited for it in the EntryPoint (the allocation books D against TREASURY).
    function _deployPaymaster(Params memory p, Run memory r) private {
        if (bytes(r.failure).length != 0) return;
        uint256 o = labelIndex(p.holders, ROLE_PAYMASTER_OWNER);
        if (o >= p.holders.length) {
            r.failure = "holders: exactly one role:PaymasterOwner PQAccount (owner round 7 item 8b)";
            return;
        }
        r.paymaster = _deploy(
            r,
            "Genesis.Paymaster",
            abi.encodePacked(
                type(Tok1bVerifyingPaymaster).creationCode,
                abi.encode(r.entryPoint, r.holders[o], r.governor, p.paymasterSponsorPkHash, p.paymasterMaxCostPerOp)
            ),
            "Tok1bVerifyingPaymaster(EntryPoint, role:PaymasterOwner, SbtGovernor, sponsor key, cap)"
        );
        if (r.paymaster == address(0)) return;
        if (p.paymasterDeposit == 0 || p.paymasterDeposit > PAYMASTER_DEPOSIT_MAX) {
            r.failure = "paymaster: the genesis deposit must be in (0, PAYMASTER_DEPOSIT_MAX]";
            return;
        }
        (bool ok,) = r.entryPoint.call{value: p.paymasterDeposit}(
            abi.encodeWithSignature("depositTo(address)", r.paymaster)
        );
        if (!ok) r.failure = "EntryPoint.depositTo(paymaster) (the deployer holds D for it on the ceremony devnet)";
    }

    /// guardian, emergency, orchestrator and the first initial attestor = the role PQAccounts.
    function _assignRoles(Params memory p, Run memory r) private pure {
        if (bytes(r.failure).length != 0) return;
        string[4] memory roles = [ROLE_GUARDIAN, ROLE_EMERGENCY, ROLE_ORCHESTRATOR, ROLE_INITIAL_ATTESTOR];
        address[4] memory at;
        for (uint256 k; k < 4; ++k) {
            uint256 i = labelIndex(p.holders, roles[k]);
            if (i >= p.holders.length) {
                r.failure = string.concat("holders: exactly one ", roles[k], " PQAccount (lead decision D6)");
                return;
            }
            at[k] = r.holders[i];
        }
        if (p.initialAttestors.length == 0) {
            r.failure = "initial attestors: none";
            return;
        }
        string[2] memory fl = [ROLE_FL_COORDINATOR, ROLE_FL_COMMITTER];
        for (uint256 k; k < 2; ++k) {
            if (labelIndex(p.holders, fl[k]) >= p.holders.length) {
                r.failure = string.concat("holders: exactly one ", fl[k], " PQAccount (CUTOVER G-16)");
                return;
            }
        }
        (p.guardian, p.emergency, p.orchestrator) = (at[0], at[1], at[2]);
        p.initialAttestors[0].attestor = at[3];
    }

    /// The PQ account layer (B22): the EntryPoint, the locked PQAccount implementation, the
    /// factory, then every committed holder created THROUGH the factory (never written as state),
    /// then the TEAM_VESTING wallet naming the beneficiary holder. Holder funding is the
    /// allocation step (block-0 balances), validated by the builder and GenesisCheck.
    function _deployAccounts(Params memory p, Run memory r) private {
        r.entryPoint = _deploy(r, "Genesis.EntryPoint", entryPointInit(), "EntryPoint v0.7 (account-abstraction)");
        r.pqImplementation = _deploy(
            r, "Genesis.PQAccount", pqImplementationInit(r.entryPoint), "PQAccount(entryPoint) (chain#618)"
        );
        r.pqFactory = _deploy(
            r, "Genesis.PQAccountFactory", pqFactoryInit(r.pqImplementation), "PQAccountFactory(implementation) (chain#618)"
        );
        r.holders = new address[](p.holders.length);
        for (uint256 i; i < p.holders.length; ++i) {
            if (bytes(r.failure).length != 0) return;
            (bool ok, bytes memory ret) =
                r.pqFactory.call(abi.encodeCall(PQAccountFactory.createAccount, (p.holders[i].config, p.holders[i].userSalt)));
            address want = ok ? PQAccountFactory(r.pqFactory).getAddress(p.holders[i].config, p.holders[i].userSalt) : address(0);
            if (!ok || ret.length != 32 || abi.decode(ret, (address)) != want || want.code.length == 0) {
                r.failure = string.concat("PQAccountFactory.createAccount(", p.holders[i].label, ") (chain#618)");
                return;
            }
            r.holders[i] = want;
        }
    }

    /// The TEAM_VESTING wallet naming the committed beneficiary PQAccount.
    function _deployTeamVesting(Params memory p, Run memory r) private {
        if (bytes(r.failure).length != 0) return;
        uint256 b = beneficiaryIndex(p.holders);
        if (b >= p.holders.length) {
            if (bytes(r.failure).length == 0) {
                r.failure = "holders: exactly one beneficiary:TeamVesting PQAccount (owner round 6 item 5)";
            }
            return;
        }
        r.teamVesting = _deploy(
            r,
            "Genesis.TeamVesting",
            teamVestingInit(p, r.holders[b]),
            "Tok1bTeamVesting(beneficiary PQAccount, start) (owner round 6 item 5)"
        );
    }

    /// The last ceremony step: the deployer sends whatever is left of its gas money back to
    /// `gasFunder`, so it ends at exactly 0 (the builder refuses SALT outside the buckets, and
    /// GenesisCheck asserts the deployer holds none). The transfer's own gas is kept back at the
    /// current gas price (zero on a zero-fee ceremony devnet).
    function relinquish(Params memory p) internal {
        uint256 bal = p.ceremonyDeployer.balance;
        uint256 cost = TRANSFER_GAS * tx.gasprice;
        if (bal <= cost) return;
        (bool ok,) = payable(p.gasFunder).call{value: bal - cost}("");
        require(ok, "relinquish: the gas funder refused the return");
    }

    uint256 internal constant PHASE_COUNT = 19;

    /// The TOK1B phase's block-0 contracts, by book name (= Tok1bBlock0Book.tok1b()).
    function names() internal pure returns (string[PHASE_COUNT] memory n) {
        n = [
            "AttestorRegistry",
            "CitrateMembershipVerifierV2",
            "ValidatorRegistryV2",
            "MemberSBTv2",
            "PrivilegedSunset",
            "SbtGovernor",
            "Treasury",
            "Burner",
            "NodeGrantPool",
            "StakingTiers",
            "GovernedParameters",
            "FeeRouter",
            "EmergencyPause",
            "EntryPoint",
            "SenderCreator",
            "Paymaster",
            "PQAccount",
            "PQAccountFactory",
            "TeamVesting"
        ];
    }

    function addresses(Run memory r) internal pure returns (address[PHASE_COUNT] memory a) {
        a = [
            r.attestors,
            r.membershipVerifier,
            r.validatorRegistry,
            r.memberSbt,
            r.sunset,
            r.governor,
            r.treasury,
            r.burner,
            r.grantPool,
            r.stakingTiers,
            r.parameters,
            r.feeRouter,
            r.emergencyPause,
            r.entryPoint,
            senderCreatorOf(r.entryPoint),
            r.paymaster,
            r.pqImplementation,
            r.pqFactory,
            r.teamVesting
        ];
    }
}
