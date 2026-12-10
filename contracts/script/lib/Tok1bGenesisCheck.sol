// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Tok1bCeremony} from "./Tok1bCeremony.sol";
import {Tok1bBlock0Book} from "./Tok1bBlock0Book.sol";
import {AttestorRegistry} from "../../src/identity/AttestorRegistry.sol";
import {MemberSBTv2} from "../../src/identity/MemberSBTv2.sol";
import {CitrateMembershipVerifierV2} from "../../src/identity/zk/CitrateMembershipVerifierV2.sol";
import {ValidatorRegistryV2} from "../../src/consensus/ValidatorRegistryV2.sol";
import {Vr2GenesisCheck} from "../../src/consensus/Vr2GenesisCheck.sol";
import {NodeGrantPool} from "../../src/econ/NodeGrantPool.sol";
import {Treasury} from "../../src/econ/Treasury.sol";
import {FeeRouter} from "../../src/econ/FeeRouter.sol";
import {SbtGovernor} from "../../src/governance/SbtGovernor.sol";
import {PrivilegedSunset} from "../../src/governance/PrivilegedSunset.sol";
import {EmergencyPause} from "../../src/governance/EmergencyPause.sol";
import {PQAccount} from "../../src/aa/pq/PQAccount.sol";
import {PQAccountFactory} from "../../src/aa/pq/PQAccountFactory.sol";
import {Tok1bTeamVesting} from "../../src/genesis/Tok1bTeamVesting.sol";
import {Tok1bVerifyingPaymaster} from "../../src/aa/pq/Tok1bVerifyingPaymaster.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {GovernedParameters} from "../../src/governance/GovernedParameters.sol";
import {TaskVerifier} from "../../src/work/TaskVerifier.sol";
import {UsageReceipts} from "../../src/amc/UsageReceipts.sol";
import {DatasetRegistry} from "../../src/data/DatasetRegistry.sol";
import {ProviderRegistry} from "../../src/amc/ProviderRegistry.sol";
import {ModelRegistry} from "../../src/ModelRegistry.sol";
import {InferenceRouter} from "../../src/InferenceRouter.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";
import {GuardianCancellerV2} from "../../src/genesis/GuardianCancellerV2.sol";
import {WorkMarket} from "../../src/work/WorkMarket.sol";
import {FLRoundVerifier} from "../../src/work/FLRoundVerifier.sol";
import {GuardianRecoveryModuleV2} from "../../src/aa/recovery/GuardianRecoveryModuleV2.sol";
import {OrganizationSBT} from "../../src/cit_agent/OrganizationSBT.sol";
import {AgentSBT} from "../../src/cit_agent/AgentSBT.sol";
import {OrgBudgets} from "../../src/amc/OrgBudgets.sol";
import {WorkAttestations} from "../../src/amc/WorkAttestations.sol";

/// @title Tok1bGenesisCheck: the ceremony book's GenesisCheck over a block-0 state (GEN-S1 N1-3)
/// @notice Read-only. Runs every block-0 assertion the ceremony book makes against the state it
///         is called on: a node (or devnet) started FROM the allocation, through
///         `script/Tok1bGenesisCheck.s.sol --fork-url`, which feeds
///         `scripts/genesis/tok1b_genesischeck_result.py` (the PASS file the builder requires:
///         chain#561 `ops/tok1b-genesischeck.result`); and the in-memory ceremony in
///         `Tok1bBlock0Integration.t.sol` (test_09e), so the script and the test run ONE check.
///         Counts every assertion; never stops at the first failure, and names each failing one.
///
///         Covers: the book (every phase contract present with code); REGISTRY-V2's
///         Vr2GenesisCheck.assertBlock0 (VR2 SEALED, no genesis hash, every binding); the seals of
///         every contract with binds; the pairings and the generated values; REVIEWER-2's three
///         (Treasury delay == governance timelock, the Treasury is a named pause target,
///         genesisHash() == 0); the STARK membership verifier; the PQ account layer (EntryPoint,
///         locked implementation, factory, every committed holder at its CREATE2 address with
///         exactly its committed config); the TEAM_VESTING wallet (committed beneficiary,
///         code-fixed schedule); every block-0 balance == its bucket (protocol contracts and
///         PQAccounts); the ceremony deployer holds nothing; the book equals its keep profile's
///         list, and in a soak block 0 the six V060 contracts without a ceremony phase are
///         absent (not booked, no code outside the book and the committed PQAccounts).
contract Tok1bGenesisCheck {
    /// Book inputs the ceremony writes into block-0 STORAGE (REVIEWER-GEN2 F1): WorkMarket's
    /// bonds and the paymaster's sponsor key hash and per-op cap.
    struct BookInputs {
        uint256 wmDefaultCoordinatorBond;
        uint256 wmMinCoordinatorBond;
        uint256 wmMinJoinBond;
        bytes32 paymasterSponsorPkHash;
        uint256 paymasterMaxCostPerOp;
    }

    /// The ceremony book's view of one block 0.
    struct Input {
        Tok1bCeremony.Run run; // book addresses (holders: same order as `holders`)
        Tok1bCeremony.Holder[] holders; // committed configs and salts (public halves)
        address ceremonyDeployer;
        uint64 teamVestingStart;
        uint64 latestGm;
        bool checkBalances; // false only for the in-memory ceremony before the allocation step
        /// Every funded block-0 address (the allocation's non-zero balances). With checkBalances,
        /// each must be a book PQAccount holder, an allow-listed protocol contract or the
        /// emission account, and together they must hold the whole supply (none left out).
        address[] funded;
        /// The owner's top-up trigger floor bounds (D7; ceremony inputs).
        uint256 floorMin;
        uint256 floorMax;
        /// The membership path this genesis was cut with (1 STARK, 2 ATTESTOR fallback).
        uint8 membershipMode;
        /// D: the paymaster's genesis deposit (grains of TREASURY in the EntryPoint).
        uint256 paymasterDeposit;
        /// The book's block-0 timestamp and the planned go time (GENESIS-NODE T-1).
        uint64 genesisTimestamp;
        uint64 goTime;
        /// The book's TOK1B_ROOT_GRACE_SECONDS (lead 2026-12-09: 3600 in the soak, >= 900).
        uint64 rootGrace;
        /// The book's WorkMarket bonds (WORKMARKET_DEFAULT_COORDINATOR_BOND / _MIN_COORDINATOR_BOND /
        /// _MIN_JOIN_BOND) and the paymaster's sponsor key hash and per-op cap
        /// (TOK1B_PAYMASTER_SPONSOR_PK_HASH / _MAX_COST_PER_OP): block-0 storage written from them.
        BookInputs bookInputs;
        /// The book's keep profile (Tok1bBlock0Book.PROFILE_SOAK / PROFILE_FINAL; lead decision
        /// 2026-12-09T09:18Z item 1), its names and addresses (every `contracts` entry).
        uint8 keepProfile;
        string[] bookNames;
        address[] bookAddrs;
        /// Every account with code in the allocation (read with checkBalances).
        address[] codeAccounts;
    }

    struct Result {
        uint256 checks;
        uint256 failures;
        string failed; // "; "-joined tags of every failing check
    }

    address public constant EMISSION_POOL = 0x000000000000000000000000000000c17a7eE001;

    function _c(Result memory r, bool ok, string memory tag) private pure {
        ++r.checks;
        if (!ok) {
            ++r.failures;
            r.failed = bytes(r.failed).length == 0 ? tag : string.concat(r.failed, "; ", tag);
        }
    }

    /// External so `run` can catch its revert (Vr2GenesisCheck reverts naming the check).
    function vr2Block0(ValidatorRegistryV2 vr, Vr2GenesisCheck.Book memory b) external view {
        Vr2GenesisCheck.assertBlock0(vr, b);
    }

    /// External so `run` can see the implementation refuse initialize (it is locked).
    function probeInitialize(address impl, PQAccount.Config memory c) external returns (bool initialized) {
        (initialized,) = impl.call(abi.encodeCall(PQAccount.initialize, (c)));
        // A success here would be a broken genesis; never leave the probe's write in place.
        if (initialized) revert("implementation is not locked");
    }

    function _has(address a) private view returns (bool) {
        return a != address(0) && a.code.length != 0;
    }

    function run(Input memory i) external returns (Result memory r) {
        Tok1bCeremony.Run memory b = i.run;
        string[19] memory n = Tok1bCeremony.names();
        address[19] memory a = Tok1bCeremony.addresses(b);
        for (uint256 k; k < n.length; ++k) {
            _c(r, _has(a[k]), string.concat("book.", n[k]));
        }
        string[] memory vn = Tok1bCeremony.v060Names();
        address[] memory va = Tok1bCeremony.v060Addresses(b);
        for (uint256 k; k < vn.length; ++k) {
            _c(r, _has(va[k]), string.concat("book.", vn[k]));
        }
        if (r.failures != 0) return r; // nothing below can be read without the book

        ValidatorRegistryV2 vr = ValidatorRegistryV2(b.validatorRegistry);
        try this.vr2Block0(
            vr,
            Vr2GenesisCheck.Book({
                registry: b.validatorRegistry,
                sbt: b.memberSbt,
                grantPool: b.grantPool,
                governor: b.governor,
                attestors: b.attestors,
                ceremonyDeployer: i.ceremonyDeployer
            })
        ) {
            _c(r, true, "vr2.assertBlock0");
        } catch {
            _c(r, false, "vr2.assertBlock0");
        }
        _c(r, vr.isSealed(), "vr2.sealed");
        _c(r, vr.genesisHash() == bytes32(0), "vr2.genesisHash==0");

        address[7] memory sealedOnes =
            [b.sunset, b.attestors, b.memberSbt, b.validatorRegistry, b.treasury, b.grantPool, b.feeRouter];
        for (uint256 k; k < sealedOnes.length; ++k) {
            (bool ok, bytes memory s) = sealedOnes[k].staticcall(abi.encodeWithSignature("isSealed()"));
            _c(r, ok && s.length == 32 && abi.decode(s, (bool)), "sealed");
        }

        MemberSBTv2 sbt = MemberSBTv2(b.memberSbt);
        Treasury t = Treasury(payable(b.treasury));
        EmergencyPause pz = EmergencyPause(b.emergencyPause);
        _c(r, sbt.slasher() == b.validatorRegistry, "sbt.slasher==vr2");
        _c(r, sbt.governance() == b.governor, "sbt.governance==governor");
        _c(r, NodeGrantPool(payable(b.grantPool)).registry() == b.validatorRegistry, "pool.registry==vr2");
        _c(r, AttestorRegistry(b.attestors).minterOf(1) == b.memberSbt, "attestors.minter==sbt");
        _c(r, t.controller() == b.governor && t.governance() == b.governor, "treasury.governor");
        // REVIEWER-2 (2026-12-07): the three additions.
        _c(r, uint256(t.delay()) == E.GOVERNANCE_TIMELOCK_SECONDS, "treasury.delay==timelock");
        _c(r, pz.named(b.treasury), "pause.names(treasury)");
        _c(r, vr.genesisHash() == bytes32(0), "reviewer2.genesisHash==0");
        address[] memory named = Tok1bCeremony.pauseTargets(b);
        for (uint256 k; k < named.length; ++k) {
            _c(r, pz.named(named[k]), "pause.named");
        }
        _c(r, pz.governor() == b.governor, "pause.governor");
        PrivilegedSunset sun = PrivilegedSunset(b.sunset);
        _c(r, sun.latestGm() == i.latestGm && sun.activator() == b.governor, "sunset");
        SbtGovernor g = SbtGovernor(payable(b.governor));
        _c(r, address(g.electorate()) == b.memberSbt, "governor.electorate==sbt");
        _c(r, uint256(g.votingPeriod()) == E.GOVERNANCE_VOTING_PERIOD_SECONDS, "governor.votingPeriod");
        _c(r, uint256(g.quorumBps()) == E.GOVERNANCE_QUORUM_BPS, "governor.quorum");
        FeeRouter fr = FeeRouter(payable(b.feeRouter));
        _c(r, address(fr.treasury()) == b.treasury && address(fr.burner()) == b.burner, "feeRouter.pairs");
        _c(r, fr.feeParamId() == keccak256("fees.marketplace_fee_bps"), "feeRouter.feeParamId");

        // Membership: the STARK verifier (0x0131), no BN254.
        CitrateMembershipVerifierV2 ver = CitrateMembershipVerifierV2(b.membershipVerifier);
        _c(r, address(sbt.membershipVerifier()) == b.membershipVerifier, "sbt.verifier==V2");
        _c(r, i.membershipMode != 0 && sbt.membershipMode() == i.membershipMode, "sbt.membershipMode");
        _c(r, address(ver.rootSource()) == b.attestors, "V2.rootSource==attestors");
        _c(r, ver.rootGrace() == i.rootGrace && i.rootGrace >= 900, "V2.rootGrace==book");
        _c(r, ver.STARK_VERIFY() == address(0x0131), "V2.0x0131");
        // The two immutables block0_immutables.json takes as observed are pinned here.
        _c(r, ver.sbtScope() == uint256(keccak256(abi.encode("citrate-sbt/v1", block.chainid))), "V2.sbtScope");

        // The PQ account layer.
        PQAccount impl = PQAccount(payable(b.pqImplementation));
        PQAccountFactory f = PQAccountFactory(b.pqFactory);
        _c(r, impl.entryPoint() == b.entryPoint, "impl.entryPoint");
        _c(r, address(f.implementation()) == b.pqImplementation, "factory.implementation");
        if (i.holders.length != 0) {
            try this.probeInitialize(b.pqImplementation, i.holders[0].config) returns (bool init) {
                _c(r, !init, "impl.locked");
            } catch {
                _c(r, false, "impl.locked");
            }
        }
        _c(r, b.holders.length == i.holders.length, "holders.count");
        uint256 ben = Tok1bCeremony.beneficiaryIndex(i.holders);
        _c(r, ben < i.holders.length, "holders.beneficiary");
        for (uint256 k; k < i.holders.length && k < b.holders.length; ++k) {
            address h = b.holders[k];
            string memory tag = string.concat("holder.", i.holders[k].label);
            _c(r, h == f.getAddress(i.holders[k].config, i.holders[k].userSalt) && h.code.length != 0, tag);
            _c(
                r,
                h.code.length != 0 && PQAccount(payable(h)).currentConfigHash() == impl.configHash(i.holders[k].config),
                string.concat(tag, ".config")
            );
            _c(r, _genesisShape(i.holders[k].label, i.holders[k].config), string.concat(tag, ".shape"));
            if (i.checkBalances) {
                (bool known, uint256 want) = _bucketOf(i.holders[k].label);
                _c(r, known ? h.balance == want : h.balance == 0, string.concat(tag, ".balance"));
            }
        }
        if (ben < b.holders.length) {
            Tok1bTeamVesting tv = Tok1bTeamVesting(payable(b.teamVesting));
            _c(r, tv.owner() == b.holders[ben], "teamVesting.beneficiary");
            _c(r, tv.start() == i.teamVestingStart, "teamVesting.start");
            _c(r, tv.duration() == tv.VEST_SECONDS(), "teamVesting.duration");
            _c(r, tv.cliff() == uint256(i.teamVestingStart) + tv.CLIFF_SECONDS(), "teamVesting.cliff");
        }

        // Every block-0 balance the book commits to (owner 15:30Z: protocol contracts hold
        // their buckets directly; company buckets sit in PQAccounts, checked above).
        if (i.checkBalances) {
            _c(r, b.treasury.balance + i.paymasterDeposit == E.ALLOCATION_TREASURY_GRAINS, "balance.Treasury");
            _c(r, b.entryPoint.balance == i.paymasterDeposit, "balance.EntryPoint==paymasterDeposit");
            _c(r, b.grantPool.balance == E.ALLOCATION_NODE_GRANT_POOL_GRAINS, "balance.NodeGrantPool");
            _c(r, b.teamVesting.balance == E.ALLOCATION_TEAM_VESTING_GRAINS, "balance.TeamVesting");
            _c(r, EMISSION_POOL.balance == E.ALLOCATION_EMISSION_POOL_GRAINS, "balance.EMISSION_POOL");
        }
        _roles(r, i);
        _attestor(r, i, impl);
        _producersAndPaymaster(r, i);
        _genesisTime(r, i);
        _exclusive(r, i);
        _keep(r, i);
        _floor(r, i);
        _v060(r, i);
        _round8(r, i);
        if (i.checkBalances) _holderPolicy(r, i, f);
        _c(r, i.ceremonyDeployer.balance == 0, "deployer.balance==0");
    }

    /// D6: every privileged role is its committed PQAccount (the holder checks above cover its
    /// address, code and config), bound where each contract reads it.
    function _roles(Result memory r, Input memory i) private view {
        Tok1bCeremony.Run memory b = i.run;
        address[4] memory role;
        string[4] memory labels = [
            Tok1bCeremony.ROLE_GUARDIAN,
            Tok1bCeremony.ROLE_EMERGENCY,
            Tok1bCeremony.ROLE_ORCHESTRATOR,
            Tok1bCeremony.ROLE_INITIAL_ATTESTOR
        ];
        for (uint256 k; k < 4; ++k) {
            uint256 at = Tok1bCeremony.labelIndex(i.holders, labels[k]);
            bool ok = at < i.holders.length && at < b.holders.length;
            _c(r, ok, string.concat("role.committed ", labels[k]));
            if (ok) role[k] = b.holders[at];
        }
        address g = role[0];
        _c(r, g != address(0) && Treasury(payable(b.treasury)).guardian() == g, "role.guardian.treasury");
        _c(r, g != address(0) && SbtGovernor(payable(b.governor)).guardian() == g, "role.guardian.governor");
        _c(r, g != address(0) && AttestorRegistry(b.attestors).guardian() == g, "role.guardian.attestors");
        address e = role[1];
        _c(r, e != address(0) && EmergencyPause(b.emergencyPause).emergency() == e, "role.emergency.pause");
        _c(r, e != address(0) && GovernedParameters(b.parameters).emergency() == e, "role.emergency.parameters");
        _c(r, role[2] != address(0) && NodeGrantPool(payable(b.grantPool)).orchestrator() == role[2], "role.orchestrator.pool");
        _c(r, role[3] != address(0) && AttestorRegistry(b.attestors).hasScope(role[3], 1), "role.initialAttestor.scope");
    }

    /// D5: the V060 phase is governed by the SbtGovernor, its guardian seat is role:Guardian, and
    /// the ceremony deployer holds no role in it.
    function _v060(Result memory r, Input memory i) private view {
        Tok1bCeremony.Run memory b = i.run;
        address g = b.governor;
        address guard = i.run.holders.length > 0 ? _roleAt(i, Tok1bCeremony.ROLE_GUARDIAN) : address(0);
        _c(r, TaskVerifier(b.taskVerifier).reviewWindow() == 72 hours, "v060.taskVerifier.window");
        _c(r, UsageReceipts(b.usageReceipts).maxBackfillDays() == 90, "v060.usageReceipts.backfill");
        _c(r, DatasetRegistry(b.datasetRegistry).governance() == g, "v060.datasetRegistry.governance");
        ProviderRegistry pr = ProviderRegistry(b.providerRegistry);
        _c(r, pr.governance() == g && guard != address(0) && pr.guardian() == guard, "v060.providerRegistry.roles");
        _c(r, pr.vetoWindow() == 24 hours, "v060.providerRegistry.vetoWindow");
        ModelRegistry mr = ModelRegistry(b.modelRegistry);
        InferenceRouter ir = InferenceRouter(b.inferenceRouter);
        bytes32 admin = 0x00;
        _c(r, mr.hasRole(admin, g) && mr.hasRole(mr.OPERATOR_ROLE(), g), "v060.modelRegistry.admin");
        _c(r, ir.hasRole(admin, g) && ir.hasRole(ir.OPERATOR_ROLE(), g), "v060.inferenceRouter.admin");
        _c(r, address(ir.modelRegistry()) == b.modelRegistry, "v060.inferenceRouter.registry");
        _c(
            r,
            !mr.hasRole(admin, i.ceremonyDeployer) && !ir.hasRole(admin, i.ceremonyDeployer)
                && pr.governance() != i.ceremonyDeployer,
            "v060.deployer.powerless"
        );
    }

    /// Owner round 8 + lead decisions 2026-12-09 (option b): the GovernanceTimelock (proposer =
    /// executor = SbtGovernor, canceller = GuardianCancellerV2 alone, no admin but itself, delay =
    /// the governance timelock), the canceller's bindings, FederatedRoundLedger/FLRoundVerifier,
    /// WorkMarket (governance = the timelock, guardian = role:Guardian, slashSink = Treasury,
    /// verifiers [FLRoundVerifier, TaskVerifier], bonds), GuardianRecoveryModule v1/v2, and the
    /// OrganizationSBT/AgentSBT/OrgBudgets/WorkAttestations owners and links. Role membership is
    /// counted over every known actor (as `_exclusive`), so no other holder is missed among them.
    function _round8(Result memory r, Input memory i) private view {
        Tok1bCeremony.Run memory b = i.run;
        TimelockController tl = TimelockController(payable(b.governanceTimelock));
        address guard = _roleAt(i, Tok1bCeremony.ROLE_GUARDIAN);
        _c(r, address(tl).code.length != 0 && tl.getMinDelay() == E.GOVERNANCE_TIMELOCK_SECONDS, "round8.timelock.delay");
        address[] memory actors = _actors(i);
        uint256[4] memory n;
        for (uint256 k; k < actors.length; ++k) {
            address x = actors[k];
            if (tl.hasRole(tl.PROPOSER_ROLE(), x)) ++n[0];
            if (tl.hasRole(tl.EXECUTOR_ROLE(), x)) ++n[1];
            if (tl.hasRole(tl.CANCELLER_ROLE(), x)) ++n[2];
            if (tl.hasRole(tl.DEFAULT_ADMIN_ROLE(), x)) ++n[3];
        }
        _c(r, n[0] == 1 && tl.hasRole(tl.PROPOSER_ROLE(), b.governor), "round8.timelock.proposer==governor");
        _c(r, n[1] == 1 && tl.hasRole(tl.EXECUTOR_ROLE(), b.governor), "round8.timelock.executor==governor");
        _c(r, n[2] == 1 && tl.hasRole(tl.CANCELLER_ROLE(), b.guardianCancellerV2), "round8.timelock.canceller==GuardianCancellerV2");
        _c(
            r,
            n[3] == 1 && tl.hasRole(tl.DEFAULT_ADMIN_ROLE(), address(tl)) && !tl.hasRole(tl.DEFAULT_ADMIN_ROLE(), i.ceremonyDeployer),
            "round8.timelock.noAdmin"
        );
        GuardianCancellerV2 gc = GuardianCancellerV2(b.guardianCancellerV2);
        _c(
            r,
            gc.governanceTimelock() == address(tl) && guard != address(0) && gc.guardian() == guard
                && gc.providerRegistry() == b.providerRegistry,
            "round8.canceller.bindings"
        );
        _c(r, address(FLRoundVerifier(b.flRoundVerifier).frl()) == b.federatedRoundLedger
            && b.federatedRoundLedger.code.length != 0, "round8.flRoundVerifier.frl");
        WorkMarket wm = WorkMarket(payable(b.workMarket));
        _c(r, wm.governance() == address(tl) && wm.guardian() == guard && wm.slashSink() == b.treasury, "round8.workMarket.roles");
        _c(r, wm.verifierAllowed(b.flRoundVerifier) && wm.verifierAllowed(b.taskVerifier), "round8.workMarket.verifiers");
        _c(r, wm.minCoordinatorBond() != 0 && wm.minJoinBond() != 0 && wm.defaultCoordinatorBond() >= wm.minCoordinatorBond(), "round8.workMarket.bonds");
        BookInputs memory bi = i.bookInputs;
        _c(r, wm.defaultCoordinatorBond() == bi.wmDefaultCoordinatorBond, "round8.workMarket.defaultCoordinatorBond==book");
        _c(r, wm.minCoordinatorBond() == bi.wmMinCoordinatorBond, "round8.workMarket.minCoordinatorBond==book");
        _c(r, wm.minJoinBond() == bi.wmMinJoinBond, "round8.workMarket.minJoinBond==book");
        _c(r, b.guardianRecoveryV1.code.length != 0
            && address(GuardianRecoveryModuleV2(b.guardianRecoveryV2).v1()) == b.guardianRecoveryV1, "round8.guardianRecoveryV2.v1");
        AgentSBT ag = AgentSBT(b.agentSbt);
        _c(r, OrganizationSBT(b.organizationSbt).owner() == address(tl), "round8.organizationSbt.owner==timelock");
        _c(r, ag.owner() == address(tl) && address(ag.orgContract()) == b.organizationSbt
            && address(ag.memberSbt()) == b.memberSbt, "round8.agentSbt.bindings");
        OrgBudgets ob = OrgBudgets(b.orgBudgets);
        _c(r, ob.governance() == address(tl) && address(ob.orgs()) == b.organizationSbt, "round8.orgBudgets.bindings");
        _c(r, address(WorkAttestations(b.workAttestations).agents()) == b.agentSbt, "round8.workAttestations.agents");
    }

    /// Every known block-0 actor: each committed holder, each book contract, the ceremony
    /// deployer, the Arachnid factory and the PQAccountFactory.
    function _actors(Input memory i) private pure returns (address[] memory actors) {
        Tok1bCeremony.Run memory b = i.run;
        address[19] memory a = Tok1bCeremony.addresses(b);
        address[] memory va = Tok1bCeremony.v060Addresses(b);
        actors = new address[](b.holders.length + 19 + va.length + 3);
        uint256 k;
        for (uint256 j; j < b.holders.length; ++j) actors[k++] = b.holders[j];
        for (uint256 j; j < 19; ++j) actors[k++] = a[j];
        for (uint256 j; j < va.length; ++j) actors[k++] = va[j];
        actors[k++] = i.ceremonyDeployer;
        actors[k++] = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
        actors[k++] = b.pqFactory;
    }

    /// The genesis-holder shape (owner round 3 + D1): HYBRID, a hybrid pair per signer, 3 hybrid
    /// guardians with threshold >= 2, a 14-day recovery delay, and 3-of-5 signers, except the
    /// one label `role:InitialAttestor`, which is exactly 1 signer, threshold 1 (lead decision
    /// 2026-12-09, soak; citrate-pqc#30; = wallet-core validate_genesis_holder_for).
    function _genesisShape(string memory label, PQAccount.Config memory c) private pure returns (bool) {
        bytes32 h = keccak256(bytes(label));
        // role:InitialAttestor and the FL roles (CUTOVER G-16, citrate-pqc#31) are 1-of-1.
        bool one = h == keccak256(bytes(Tok1bCeremony.ROLE_INITIAL_ATTESTOR))
            || h == keccak256(bytes(Tok1bCeremony.ROLE_FL_COORDINATOR)) || h == keccak256(bytes(Tok1bCeremony.ROLE_FL_COMMITTER));
        (uint256 n, uint8 t) = one ? (uint256(1), uint8(1)) : (uint256(5), uint8(3));
        return c.mode == PQAccount.Mode.HYBRID && c.signers.length == n && c.signerCosigners.length == n
            && c.threshold == t && c.guardians.length == 3 && c.guardianCosigners.length == 3 && c.guardianThreshold >= 2
            && c.recoveryDelay == 14 days;
    }

    /// The soak attestor (lead decision 2026-12-09): role:InitialAttestor's account is exactly 1
    /// hybrid signer (threshold 1) with 2-of-3 hybrid guardians and a 14-day delay, stored on
    /// chain as committed; it is the AttestorRegistry's active KYC-individual attestor; it holds
    /// no SALT.
    function _attestor(Result memory r, Input memory i, PQAccount impl) private view {
        uint256 at = Tok1bCeremony.labelIndex(i.holders, Tok1bCeremony.ROLE_INITIAL_ATTESTOR);
        bool known = at < i.holders.length && at < i.run.holders.length;
        address a = known ? i.run.holders[at] : address(0);
        PQAccount.Config memory c;
        if (known) c = i.holders[at].config;
        _c(
            r,
            known && a.code.length != 0 && c.signers.length == 1 && c.threshold == 1
                && _genesisShape(Tok1bCeremony.ROLE_INITIAL_ATTESTOR, c)
                && PQAccount(payable(a)).currentConfigHash() == impl.configHash(c),
            "attestor.config (1 hybrid signer, 2-of-3 hybrid guardians, 14 days)"
        );
        AttestorRegistry ar = AttestorRegistry(i.run.attestors);
        _c(r, a != address(0) && ar.isActive(a) && ar.hasScope(a, 1), "attestor.registered");
        _c(r, a != address(0) && a.balance == 0, "attestor.noSalt");
    }

    function _roleAt(Input memory i, string memory label) private pure returns (address) {
        uint256 at = Tok1bCeremony.labelIndex(i.holders, label);
        return at < i.holders.length && at < i.run.holders.length ? i.run.holders[at] : address(0);
    }

    /// Owner round 7 item 8: the seven producer coinbases are committed PQAccounts (their holder
    /// checks run above), and the paymaster is owned by role:PaymasterOwner, bound to the book's
    /// EntryPoint, and holds exactly D there.
    function _producersAndPaymaster(Result memory r, Input memory i) private view {
        for (uint256 k; k < Tok1bCeremony.PRODUCERS; ++k) {
            address c = _roleAt(i, string.concat("producer:", Strings.toString(k)));
            _c(r, c != address(0) && c.code.length != 0, string.concat("producer.coinbase ", Strings.toString(k)));
        }
        Tok1bVerifyingPaymaster pm = Tok1bVerifyingPaymaster(i.run.paymaster);
        address owner_ = _roleAt(i, Tok1bCeremony.ROLE_PAYMASTER_OWNER);
        _c(r, owner_ != address(0) && pm.owner() == owner_, "paymaster.owner");
        _c(r, address(pm.entryPoint()) == i.run.entryPoint, "paymaster.entryPoint");
        _c(r, pm.governance() == i.run.governor, "paymaster.governance==governor (value out under the timelock)");
        _c(r, i.paymasterDeposit <= Tok1bCeremony.PAYMASTER_DEPOSIT_MAX, "paymaster.deposit<=cap");
        _c(
            r,
            i.paymasterDeposit != 0 && EntryPoint(payable(i.run.entryPoint)).balanceOf(address(pm)) == i.paymasterDeposit,
            "paymaster.deposit"
        );
        _c(r, !pm.paused() && pm.sponsorPkHash() != bytes32(0) && pm.maxCostPerOp() != 0, "paymaster.config");
        _c(r, pm.sponsorPkHash() == i.bookInputs.paymasterSponsorPkHash, "paymaster.sponsorPkHash==book");
        _c(r, pm.maxCostPerOp() == i.bookInputs.paymasterMaxCostPerOp, "paymaster.maxCostPerOp==book");
    }

    /// REVIEWER-GEN: every power has exactly its intended holder among every known actor of block
    /// 0 (each committed PQAccount, each book contract, the ceremony deployer, the factories).
    /// AccessControl roles are not enumerable on chain, so exclusivity is proven against that
    /// actor set here and against unknown accounts by replaying the ceremony on a second host and
    /// comparing the allocation hash and state root (CEREMONY_CHECKLIST step 22c).
    function _exclusive(Result memory r, Input memory i) private view {
        Tok1bCeremony.Run memory b = i.run;
        address[19] memory a = Tok1bCeremony.addresses(b);
        address[] memory va = Tok1bCeremony.v060Addresses(b);
        address[] memory actors = new address[](b.holders.length + 19 + va.length + 3);
        uint256 k;
        for (uint256 j; j < b.holders.length; ++j) actors[k++] = b.holders[j];
        for (uint256 j; j < 19; ++j) actors[k++] = a[j];
        for (uint256 j; j < va.length; ++j) actors[k++] = va[j];
        actors[k++] = i.ceremonyDeployer;
        actors[k++] = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
        actors[k++] = b.pqFactory;
        ModelRegistry mr = ModelRegistry(b.modelRegistry);
        InferenceRouter ir = InferenceRouter(b.inferenceRouter);
        AttestorRegistry ar = AttestorRegistry(b.attestors);
        uint256[5] memory count;
        address attestor = _roleAt(i, Tok1bCeremony.ROLE_INITIAL_ATTESTOR);
        for (uint256 j; j < actors.length; ++j) {
            address x = actors[j];
            if (mr.hasRole(0x00, x)) ++count[0];
            if (mr.hasRole(mr.OPERATOR_ROLE(), x)) ++count[1];
            if (ir.hasRole(0x00, x)) ++count[2];
            if (ir.hasRole(ir.OPERATOR_ROLE(), x)) ++count[3];
            if (ar.isActive(x)) ++count[4];
        }
        _c(r, count[0] == 1 && mr.hasRole(0x00, b.governor), "exclusive.modelRegistry.admin");
        _c(r, count[1] == 1 && mr.hasRole(mr.OPERATOR_ROLE(), b.governor), "exclusive.modelRegistry.operator");
        _c(r, count[2] == 1 && ir.hasRole(0x00, b.governor), "exclusive.inferenceRouter.admin");
        _c(r, count[3] == 1 && ir.hasRole(ir.OPERATOR_ROLE(), b.governor), "exclusive.inferenceRouter.operator");
        _c(r, count[4] == 1 && attestor != address(0) && ar.isActive(attestor), "exclusive.attestors (only role:InitialAttestor)");
        _c(r, MemberSBTv2(b.memberSbt).totalMinted() == 0, "exclusive.sbt.noTokens");
        _c(r, ValidatorRegistryV2(b.validatorRegistry).tokenCount() == 0, "exclusive.vr2.noValidatorTokens");
    }

    /// The book names exactly its profile's keep list (lead decision 2026-12-09T09:18Z item 1).
    /// Since owner round 8 the soak profile equals the final (36 names) and
    /// Tok1bBlock0Book.soakExcluded() is empty, so the ABSENT loop below checks nothing today; it
    /// stays so that a non-empty exclusion list is enforced (not booked, and no code anywhere in
    /// block 0) without a GenesisCheck change.
    function _keep(Result memory r, Input memory i) private view {
        uint8 p = i.keepProfile;
        bool known = p == Tok1bBlock0Book.PROFILE_SOAK || p == Tok1bBlock0Book.PROFILE_FINAL;
        _c(r, known, "keep.profile");
        _c(
            r,
            known && bytes(Tok1bBlock0Book.checkCodeSet(i.bookNames, i.bookAddrs, p)).length == 0,
            "keep.book==profile list"
        );
        string[] memory six = Tok1bBlock0Book.soakExcluded();
        for (uint256 k; k < six.length; ++k) {
            bool booked;
            for (uint256 j; j < i.bookNames.length && !booked; ++j) {
                booked = keccak256(bytes(i.bookNames[j])) == keccak256(bytes(six[k]));
            }
            _c(r, p != Tok1bBlock0Book.PROFILE_SOAK || !booked, string.concat("keep.soak.absent ", six[k]));
        }
        bool inSet = i.codeAccounts.length != 0;
        for (uint256 k; inSet && k < i.codeAccounts.length; ++k) {
            address a = i.codeAccounts[k];
            bool ok = a == Tok1bBlock0Book.ARACHNID;
            for (uint256 j; !ok && j < i.bookAddrs.length; ++j) {
                ok = i.bookAddrs[j] == a;
            }
            for (uint256 j; !ok && j < i.run.holders.length; ++j) {
                ok = i.run.holders[j] == a;
            }
            inSet = ok;
        }
        _c(r, inSet, "keep.codeAccounts (book, committed PQAccounts, Arachnid only)");
    }

    /// GENESIS-NODE T-1: block 0's time is at or before go time and never before a block-0
    /// contract's ceremony deploy time; on the devnet started from the allocation, block 0
    /// carries it.
    function _genesisTime(Result memory r, Input memory i) private view {
        uint64 t = i.genesisTimestamp;
        _c(r, t != 0 && t <= i.goTime, "genesis.timestamp<=goTime");
        _c(
            r,
            Treasury(payable(i.run.treasury)).deployedAt() <= t
                && NodeGrantPool(payable(i.run.grantPool)).deployedAt() <= t,
            "genesis.timestamp>=deployedAt"
        );
        if (block.number == 0) _c(r, block.timestamp == t, "genesis.block0.timestamp");
    }

    /// D7: the owner's floor bounds are the block-0 GovernedParameters entry.
    function _floor(Result memory r, Input memory i) private view {
        GovernedParameters gp = GovernedParameters(i.run.parameters);
        (uint256 mn, uint256 mx, uint256 step) = gp.bounds(Tok1bCeremony.TOPUP_TRIGGER_FLOOR);
        uint256 wantStep = i.floorMax > i.floorMin ? i.floorMax - i.floorMin : 1;
        _c(
            r,
            i.floorMin != 0 && mn == i.floorMin && mx == i.floorMax && step == wantStep
                && gp.value(Tok1bCeremony.TOPUP_TRIGGER_FLOOR) == i.floorMin,
            "floor.bounds"
        );
    }

    /// The holder-account policy (owner 2026-12-08 15:30Z + addendum item 2; REVIEWER-X on
    /// #566): a funded address is exactly one of: a factory PQAccount the book commits (CREATE2
    /// address from the block-0 factory, with code), an allow-listed protocol contract
    /// (Treasury, NodeGrantPool, TeamVesting), or the keyless emission account. The listed
    /// balances sum to the supply cap, so no funded address escapes the list.
    function _holderPolicy(Result memory r, Input memory i, PQAccountFactory f) private view {
        Tok1bCeremony.Run memory b = i.run;
        uint256 sum;
        for (uint256 k; k < i.funded.length; ++k) {
            address a = i.funded[k];
            bool dup;
            for (uint256 j; j < k; ++j) {
                if (i.funded[j] == a) dup = true;
            }
            sum += a.balance;
            bool ok = !dup && a.balance != 0
                && (a == b.treasury || a == b.grantPool || a == b.teamVesting || a == EMISSION_POOL
                    || (a == b.entryPoint && a.balance == i.paymasterDeposit));
            for (uint256 h; !ok && !dup && h < i.holders.length && h < b.holders.length; ++h) {
                ok = a == b.holders[h] && a.balance != 0 && a.code.length != 0
                    && a == f.getAddress(i.holders[h].config, i.holders[h].userSalt);
            }
            _c(r, ok, string.concat("funded.policy ", Strings.toHexString(a)));
        }
        _c(r, sum == E.MAX_SUPPLY_GRAINS, "funded.sum==cap");
    }

    function _bucketOf(string memory label) private pure returns (bool, uint256) {
        bytes32 h = keccak256(bytes(label));
        if (h == keccak256("RESERVE_A")) return (true, E.ALLOCATION_RESERVE_A_GRAINS);
        if (h == keccak256("RESERVE_B")) return (true, E.ALLOCATION_RESERVE_B_GRAINS);
        if (h == keccak256("RESERVE_C")) return (true, E.ALLOCATION_RESERVE_C_GRAINS);
        return (false, 0);
    }
}
