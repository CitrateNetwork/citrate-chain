// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {AttestorRegistry} from "../../src/identity/AttestorRegistry.sol";
import {MemberSBTv2} from "../../src/identity/MemberSBTv2.sol";
import {CitrateMembershipVerifierV2} from "../../src/identity/zk/CitrateMembershipVerifierV2.sol";
import {PQAccount} from "../../src/aa/pq/PQAccount.sol";
import {PQAccountFactory} from "../../src/aa/pq/PQAccountFactory.sol";
import {Tok1bTeamVesting} from "../../src/genesis/Tok1bTeamVesting.sol";
import {Vr2GenesisCheck} from "../../src/consensus/Vr2GenesisCheck.sol";
import {Tok1bGenesisCheck} from "../../script/lib/Tok1bGenesisCheck.sol";
import {Tok1bVerifyingPaymaster} from "../../src/aa/pq/Tok1bVerifyingPaymaster.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {ProviderRegistry} from "../../src/amc/ProviderRegistry.sol";
import {DatasetRegistry} from "../../src/data/DatasetRegistry.sol";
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
import {TestStarkProver as P} from "../identity/zk/fixtures/StarkMembershipOracle.sol";
import {Tok1bCeremony} from "../../script/lib/Tok1bCeremony.sol";
import {Tok1bBlock0Book} from "../../script/lib/Tok1bBlock0Book.sol";
import {V060GenesisSpec} from "../../script/lib/V060GenesisSpec.sol";
import {V060GovernanceSpec} from "../../script/lib/V060GovernanceSpec.sol";
import {DeployTok1bGenesis} from "../../script/DeployTok1bGenesis.s.sol";
import {Tok1bGenesisCheckScript} from "../../script/Tok1bGenesisCheck.s.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";
import {WorkMarket} from "../../src/work/WorkMarket.sol";
import {FLRoundVerifier} from "../../src/work/FLRoundVerifier.sol";
import {GuardianRecoveryModuleV2} from "../../src/aa/recovery/GuardianRecoveryModuleV2.sol";
import {OrgBudgets} from "../../src/amc/OrgBudgets.sol";
import {WorkAttestations} from "../../src/amc/WorkAttestations.sol";
import {OrganizationSBT} from "../../src/cit_agent/OrganizationSBT.sol";
import {AgentSBT} from "../../src/cit_agent/AgentSBT.sol";
import {GuardianCancellerV2} from "../../src/genesis/GuardianCancellerV2.sol";

/// @title TOK1B block-0 INTEGRATION test (GEN-S1 N1-3 part 2; internal audit A2C-03, P1)
/// @notice The block-0 contracts were each tested against stand-ins of the others. This test
///         runs the ONE reference ceremony (script/lib/Tok1bCeremony.sol): every TOK1B block-0
///         contract deployed by CREATE2 through the Arachnid factory with its real init code,
///         the cyclic links set by one-shot binds from the ceremony deployer, the named pause
///         targets bound to EmergencyPause, then sealed (lead decision BLOCK-0 DEPLOY METHOD;
///         BIND/SEAL INTERFACE amendment 1). No address is predicted from a nonce. Owner-fixed
///         values come from the generated SaltEconomics constants, never from this file. It then
///         runs the member and node lifecycle through the real contracts: mint, bond, key bind,
///         vote, exit (release at exitEffective), equivocation (slash + suspend), a treasury
///         spend through the governor, and a pause of a named contract; the GenesisCheck
///         assertions (every pair bound, every contract sealed, the pause bound on every named
///         target, the deployer holds no role and no SALT, treasury controller == the governor,
///         the 2027-12-31T23:59:59Z backstop); the X22 book; and the block-0 keep list.
///
///         A failing step names its gap ("GAP <owner> ...") so each author sees exactly what is
///         missing. The ceremony stops at its first failing step and every lifecycle test then
///         fails with that step; `test_00b_eachContractExposesTheBindSealInterface` checks each
///         contract's interface on its own, so every author's gap is visible at once. Functions
///         not on the PR heads yet are reached by low-level calls, so this file compiles today
///         and goes green as the fixes land.
///
///         Test-only parts: a binding oracle at 0x0131 (StarkMembershipOracle: a proof is valid
///         only for the exact public limbs the REAL CitrateMembershipVerifierV2 submits), and
///         mocks of the 0x0120 ed25519 and 0x0123 ML-DSA-65 precompiles and the P-256 verifier
///         (the Citrate EVM has them; Foundry's EVM does not). The dry run on a Citrate node
///         devnet runs the real precompiles.
contract Tok1bBlock0IntegrationTest is Test {
    // ── ceremony INPUTS for the harness. Owner-fixed values (governance periods and quorum,
    //    attestor bounds, grant size, unbonding, evidence window, revocation limit, the fee
    //    bounds) are NOT here: the ceremony library reads the generated SaltEconomics constants.
    uint64 internal constant T0 = 1_800_000_000; // 2027-01-15
    /// G1-3 latest-mainnet backstop: 2027-12-31T23:59:59Z (lead decision 2026-11-30).
    uint64 internal constant BACKSTOP = 1_830_297_599;
    uint64 internal constant GRACE = 1 hours; // root grace: ceremony input
    uint256 internal constant REWARD_PERIOD = 7 days; // staking.reward_period_seconds: asked of the owner
    /// What a priced ceremony devnet gives the deployer for gas; the ceremony hands it back.
    uint256 internal constant GAS_BUDGET = 3 ether;
    uint256 internal constant ROOT = 99;
    address internal constant P256_VERIFIER = 0xc2b78104907F722DABAc4C69f826a522B2754De4;
    bytes32 internal constant ARACHNID_CODEHASH = keccak256(
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
    );
    address internal constant ED25519 = address(0x0120);
    address internal constant MLDSA65 = address(0x0123);
    uint64 internal constant VEST_START = T0;
    /// A TEST SENTINEL for the owner's floor bounds (never a real value; the real ones are ceremony
    /// inputs that no repo file carries).
    uint256 internal constant FLOOR_SENTINEL = 424242;
    /// D: the paymaster's genesis deposit in this harness (the real D is a ceremony input).
    uint256 internal constant PM_DEPOSIT = 1 ether;
    /// EIP-2935 history-storage predeploy (an anvil Prague dump carries it; TOK-CEREMONY F1).
    address internal constant EIP2935 = 0x0000F90827F1C53a10cb7A02335B175320002935;

    address internal guardian = address(0x6A7D);
    address internal emergency = address(0xE3E3);
    address internal orchestrator = address(0x0C);
    address internal kycA = address(0xA1);
    address internal kycB = address(0xB1);
    address internal kycC = address(0xC1);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    address internal carol = address(0xCA201);
    address internal gasFunder = address(0x6A5F);

    PrivilegedSunset internal sunset;
    AttestorRegistry internal attestors;
    CitrateMembershipVerifierV2 internal ver;
    ValidatorRegistryV2 internal vr;
    MemberSBTv2 internal sbt;
    Burner internal burner;
    NodeGrantPool internal pool;
    SbtGovernor internal gov;
    Treasury internal treasury;
    EmergencyPause internal pauser;
    StakingTiers internal staking;
    GovernedParameters internal parameters;
    FeeRouter internal router;

    uint256 internal tA;
    uint256 internal tB;
    uint256 internal tC;
    uint256 internal reproofs;

    address internal deployer = address(0xCE2E);
    uint256 internal preCeremony;
    Tok1bCeremony.Run internal run;

    // ───────────────────────────── the ceremony (CREATE2) ─────────────────────────────

    function _params() internal view returns (Tok1bCeremony.Params memory p) {
        p.ceremonyDeployer = deployer;
        p.guardian = guardian;
        p.emergency = emergency;
        p.orchestrator = orchestrator;
        p.gasFunder = gasFunder;
        p.latestGm = BACKSTOP;
        p.initialAttestors = new AttestorRegistry.InitialAttestor[](3);
        p.initialAttestors[0] = AttestorRegistry.InitialAttestor(kycA, 1, 100, 3300);
        p.initialAttestors[1] = AttestorRegistry.InitialAttestor(kycB, 1, 100, 3300);
        p.initialAttestors[2] = AttestorRegistry.InitialAttestor(kycC, 1, 100, 3300);
        p.rootGrace = GRACE;
        p.stakingRewardPeriodSeconds = REWARD_PERIOD;
        p.teamVestingStart = VEST_START;
        string[18] memory labels = [
            "RESERVE_A",
            "RESERVE_B",
            "RESERVE_C",
            "beneficiary:TeamVesting",
            "role:Guardian",
            "role:Emergency",
            "role:Orchestrator",
            "role:InitialAttestor",
            "role:PaymasterOwner",
            "role:FLCoordinator",
            "role:FLCommitter",
            "producer:0",
            "producer:1",
            "producer:2",
            "producer:3",
            "producer:4",
            "producer:5",
            "producer:6"
        ];
        p.holders = new Tok1bCeremony.Holder[](18);
        p.paymasterSponsorPkHash = keccak256("test sponsor key");
        p.paymasterMaxCostPerOp = 1 ether;
        p.paymasterDeposit = PM_DEPOSIT;
        p.floorMin = FLOOR_SENTINEL;
        p.membershipMode = 1;
        p.floorMax = FLOOR_SENTINEL * 2;
        (p.workMarketDefaultCoordinatorBond, p.workMarketMinCoordinatorBond, p.workMarketMinJoinBond) =
            (1_000 ether, 100 ether, 10 ether);
        for (uint256 i; i < 18; ++i) {
            p.holders[i] = Tok1bCeremony.Holder(labels[i], keccak256(bytes(labels[i])), _holderConfig(labels[i]));
        }
    }

    /// The genesis-holder shape (owner round 3 + D1, lead 14:12Z): HYBRID 3-of-5, a hybrid pair
    /// per signer, 3 hybrid guardians 2-of-3, 14-day recovery delay; role:InitialAttestor alone
    /// has ONE hybrid signer pair, threshold 1 (lead 2026-12-09, soak; citrate-pqc#30). Test key
    /// hashes only.
    function _holderConfig(string memory label) internal pure returns (PQAccount.Config memory c) {
        c = _fiveConfig(label);
        bytes32 h = keccak256(bytes(label));
        // role:InitialAttestor and the FL roles (CUTOVER G-16, citrate-pqc#31) are 1-of-1.
        if (h == keccak256("role:InitialAttestor") || h == keccak256("role:FLCoordinator") || h == keccak256("role:FLCommitter")) {
            c = _oneSigner(c);
        }
    }

    /// `c` cut to its first hybrid signer pair, threshold 1 (guardians unchanged).
    function _oneSigner(PQAccount.Config memory c) internal pure returns (PQAccount.Config memory o) {
        (bytes32 s0, address c0) = (c.signers[0], c.signerCosigners[0]);
        o = c; // same memory struct: read the first pair before replacing the arrays
        o.signers = new bytes32[](1);
        o.signerCosigners = new address[](1);
        (o.signers[0], o.signerCosigners[0]) = (s0, c0);
        o.threshold = 1;
    }

    function _fiveConfig(string memory label) internal pure returns (PQAccount.Config memory c) {
        c.signers = _sorted(label, "signer", 5);
        c.guardians = _sorted(label, "guardian", 3);
        c.signerCosigners = new address[](5);
        c.guardianCosigners = new address[](3);
        for (uint256 i; i < 5; ++i) {
            c.signerCosigners[i] = address(uint160(uint256(keccak256(abi.encode(label, "cosigner", i)))));
        }
        for (uint256 i; i < 3; ++i) {
            c.guardianCosigners[i] = address(uint160(uint256(keccak256(abi.encode(label, "gcosigner", i)))));
        }
        c.threshold = 3;
        c.mode = PQAccount.Mode.HYBRID;
        c.guardianThreshold = 2;
        c.recoveryDelay = 14 days;
    }

    function _sorted(string memory label, string memory kind, uint256 n) internal pure returns (bytes32[] memory a) {
        a = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            a[i] = keccak256(abi.encode(label, kind, i));
        }
        for (uint256 i = 1; i < n; ++i) {
            for (uint256 j = i; j > 0 && a[j - 1] > a[j]; --j) {
                (a[j - 1], a[j]) = (a[j], a[j - 1]);
            }
        }
    }

    function setUp() public {
        vm.warp(T0);
        vm.roll(12); // the ceremony devnet has mined blocks before the dump (never block 0)
        vm.mockCall(ED25519, bytes(""), abi.encode(uint256(1)));
        vm.mockCall(P256_VERIFIER, bytes(""), abi.encode(uint256(1)));
        vm.mockCall(MLDSA65, bytes(""), abi.encode(uint256(1)));
        vm.etch(P.STARK, P.oracleCode());
        assertEq(keccak256(Tok1bCeremony.ARACHNID.code), ARACHNID_CODEHASH, "the Arachnid factory runtime");
        // The deployer starts with gas money, as on a priced ceremony devnet; the ceremony must
        // hand back every grain, so "the deployer holds no SALT" is a real check.
        vm.deal(deployer, GAS_BUDGET + PM_DEPOSIT);
        Tok1bCeremony.Params memory p = _params();
        preCeremony = vm.snapshotState();
        vm.startPrank(deployer, deployer);
        run = Tok1bCeremony.run(p);
        if (bytes(run.failure).length == 0) Tok1bCeremony.relinquish(p);
        vm.stopPrank();
        if (bytes(run.failure).length != 0) return;
        // D6: the roles are the factory PQAccounts the ceremony created.
        (guardian, emergency, orchestrator, kycA) = (run.holders[4], run.holders[5], run.holders[6], run.holders[7]);
        sunset = PrivilegedSunset(run.sunset);
        attestors = AttestorRegistry(run.attestors);
        ver = CitrateMembershipVerifierV2(run.membershipVerifier);
        vr = ValidatorRegistryV2(run.validatorRegistry);
        sbt = MemberSBTv2(run.memberSbt);
        gov = SbtGovernor(run.governor);
        treasury = Treasury(payable(run.treasury));
        burner = Burner(payable(run.burner));
        pool = NodeGrantPool(payable(run.grantPool));
        pauser = EmergencyPause(run.emergencyPause);
        staking = StakingTiers(payable(run.stakingTiers));
        parameters = GovernedParameters(run.parameters);
        router = FeeRouter(payable(run.feeRouter));
        // The buckets the lifecycle touches hold their grains in block 0 (INV-T2).
        vm.deal(address(pool), E.ALLOCATION_NODE_GRANT_POOL_GRAINS);
        vm.deal(address(treasury), E.ALLOCATION_TREASURY_GRAINS);
        _commit(kycA, 7, ROOT);
    }

    /// Every lifecycle step needs the ceremony: fail with its first gap until it completes.
    function _ready() internal returns (bool) {
        if (bytes(run.failure).length != 0) {
            fail(string.concat("GAP (ceremony) ", run.failure));
            return false;
        }
        return true;
    }

    // ───────────────────────────── helpers ─────────────────────────────

    /// A required step: fails the test with the named gap and the revert data.
    function _step(address t, bytes memory d, string memory gap) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = t.call(d);
        if (!ok) {
            emit log_named_bytes("revert data", ret);
            fail(string.concat("GAP ", gap));
        }
    }

    function _addrView(address t, string memory sig) internal view returns (bool ok, address v) {
        bytes memory ret;
        (ok, ret) = t.staticcall(abi.encodeWithSignature(sig));
        if (ok && ret.length == 32) v = abi.decode(ret, (address));
        else ok = false;
    }

    /// The 48-byte digest standing for test label `x` (a root, commitment or nullifier).
    function _d(uint256 x) internal pure returns (bytes memory) {
        return P.digest(string(abi.encodePacked("label-", x)));
    }

    function _commit(address att, uint256 c, uint256 root) internal {
        bytes[] memory a = new bytes[](1);
        a[0] = _d(c);
        vm.prank(att);
        attestors.commit(1, a, _d(root));
    }

    function _mint(address to, uint256 nullifier) internal returns (uint256) {
        return _mintBy(kycA, ROOT, to, nullifier);
    }

    function _mintBy(address att, uint256 root, address to, uint256 nullifier) internal returns (uint256) {
        return sbt.mint(to, P.prove(ver, _d(root), _d(nullifier), ver.mintMessage(address(sbt), to)), att);
    }

    function _members() internal {
        tA = _mint(alice, 4242);
        tB = _mint(bob, 5151);
        tC = _mint(carol, 6161);
    }

    /// Ages the three members past the governor's voter age (generated: 30 d) while keeping
    /// them live: the attestation window d is also 30 d (generated), so each member re-proves
    /// against a fresh root of its attestor before it may vote (as a real member must).
    function _ageMembers() internal {
        vm.warp(block.timestamp + gov.MIN_SBT_AGE() / 2);
        _refreshMembers();
        vm.warp(block.timestamp + gov.MIN_SBT_AGE() / 2 + 1);
        assertTrue(sbt.isLive(tA) && sbt.isLive(tB) && sbt.isLive(tC), "re-proved members stay live past the voter age");
    }

    /// The attestor commits a fresh root; each member re-proves against it.
    function _refreshMembers() internal {
        uint256 root = ROOT + 1 + reproofs;
        _commit(kycA, 8 + reproofs, root);
        vm.warp(block.timestamp + GRACE + 1);
        _reprove(tA, 4242, root);
        _reprove(tB, 5151, root);
        _reprove(tC, 6161, root);
        ++reproofs;
    }

    function _reprove(uint256 id, uint256 nullifier, uint256 root) internal {
        sbt.reprove(id, P.prove(ver, _d(root), _d(nullifier), ver.reproofMessage(address(sbt), id, reproofs)));
    }

    function _bond(uint256 id, address holder) internal {
        vm.prank(orchestrator);
        pool.grant(id, holder);
    }

    function _node(uint256 id, address holder, bytes32 nodeKey) internal returns (bytes32 nodeId) {
        vm.prank(holder);
        nodeId = vr.registerNode(nodeKey, new bytes(64), id, bytes32(0), 0);
    }

    function _vrf(uint256 x) internal pure returns (uint256[4] memory v) {
        v = [x, x + 1, uint256(7), uint256(9)];
    }

    /// A 1952-byte ML-DSA-65 public key stand-in, unique per seed (0x0123 is mocked here; the
    /// builder re-verifies real PoPs and the dry run uses real keys).
    function _mldsaPk(bytes32 seed) internal pure returns (bytes memory k) {
        k = new bytes(1952);
        for (uint256 i; i < 61; ++i) {
            bytes32 w = keccak256(abi.encode(seed, i));
            assembly {
                mstore(add(add(k, 32), mul(i, 32)), w)
            }
        }
    }

    function _bindKeys(uint256 id, address holder, bytes32 nodeId, bytes32 edKey) internal {
        vm.prank(holder);
        vr.bindKeys(id, nodeId, edKey, new bytes(64), _vrf(uint256(edKey) >> 8), _mldsaPk(edKey), new bytes(3309));
    }

    /// A General proposal by `tA`, voted FOR by the three members, queued and executed after
    /// the governor's own (generated) voting period and timelock.
    function _pass(address target, bytes memory data) internal returns (bytes memory) {
        vm.prank(alice);
        uint256 id = gov.propose(tA, 0, target, 0, data);
        uint256[] memory none = new uint256[](0);
        vm.prank(alice);
        gov.castVote(id, tA, 1, none);
        vm.prank(bob);
        gov.castVote(id, tB, 1, none);
        vm.prank(carol);
        gov.castVote(id, tC, 1, none);
        vm.warp(block.timestamp + gov.votingPeriod() + 1);
        gov.queue(id);
        _refreshMembers(); // voting + timelock is 21 d of the 30 d window: members re-prove meanwhile
        vm.warp(block.timestamp + gov.timelockDelay() + 1);
        return gov.execute(id);
    }

    function _le64(uint64 x) internal pure returns (bytes memory out) {
        out = new bytes(8);
        for (uint256 i = 0; i < 8; ++i) {
            out[i] = bytes1(uint8(x >> (8 * i)));
        }
    }

    function _vote(bytes32 genesis, uint64 height, bytes32 blockHash) internal view returns (bytes memory) {
        return abi.encodePacked(
            "CITRATE-CHECKPOINT-V2",
            _le64(uint64(block.chainid)),
            genesis,
            _le64(uint64(block.timestamp / E.COMMITTEE_EPOCH_SECONDS)), // the current committee epoch (fresh evidence)
            _le64(height),
            blockHash,
            bytes32(uint256(5)),
            bytes32(0)
        );
    }

    function _status(uint256 id) internal view returns (NodeGrantPool.Status s) {
        (s,,,,) = pool.bondOf(id);
    }

    // ───────────────────────────── 00: the ceremony ─────────────────────────────

    /// The whole ceremony completes: deploy (CREATE2, real init codes), bind, seal.
    function test_00_ceremonyCompletes() public {
        if (!_ready()) return;
        address[19] memory a = Tok1bCeremony.addresses(run);
        for (uint256 i; i < a.length; ++i) {
            assertTrue(a[i] != address(0) && a[i].code.length != 0, Tok1bCeremony.names()[i]);
        }
    }

    /// Each contract's bind/seal interface on its own (the posted interface + amendment 1), so
    /// every author's gap shows even while an earlier ceremony step still fails.
    function test_00b_eachContractExposesTheBindSealInterface() public {
        Tok1bCeremony.Params memory p = _params();
        // A stand-in peer with code (calls to it succeed) answering the fee-id read FeeRouter makes.
        address peer = address(0x9EE9);
        vm.etch(peer, hex"00");
        vm.mockCall(peer, abi.encodeWithSignature("MARKETPLACE_FEE_BPS()"), abi.encode(keccak256("fees.marketplace_fee_bps")));
        vm.mockCall(peer, abi.encodeWithSignature("value(bytes32)"), abi.encode(E.FEES_MARKETPLACE_FEE_BPS));
        string memory gaps;
        gaps = _shape(gaps, "Genesis.PrivilegedSunset#t", Tok1bCeremony.sunsetInit(p), "bindGovernor(address)", "TOK-GOV-B #519 PrivilegedSunset");
        bytes memory ar = Tok1bCeremony.attestorsInit(p);
        gaps = _shape(gaps, "Genesis.AttestorRegistry#t", ar, "bindGovernor(address)", "TOK-ID2 #521 AttestorRegistry");
        gaps = _shape(gaps, "Genesis.AttestorRegistry#t2", ar, "bindSunset(address)", "TOK-ID2 #521 AttestorRegistry");
        gaps = _shape(gaps, "Genesis.AttestorRegistry#t3", ar, "bindMinter(address)", "TOK-ID2 #521 AttestorRegistry");
        gaps = _shape(gaps, "Genesis.AttestorRegistry#t4", ar, "bindPause(address)", "TOK-ID2 #521 AttestorRegistry (amendment 1)");
        gaps = _shape(gaps, "Genesis.ValidatorRegistryV2#t", Tok1bCeremony.registryInit(p, peer), "bindMemberSbt(address)", "TOK-CONS #524/#548 ValidatorRegistryV2");
        gaps = _shape(gaps, "Genesis.ValidatorRegistryV2#t2", Tok1bCeremony.registryInit(p, peer), "bindGrantPool(address)", "TOK-CONS #524/#548 ValidatorRegistryV2");
        gaps = _shape(gaps, "Genesis.Treasury#t", Tok1bCeremony.treasuryInit(p, peer, peer), "bindPause(address)", "TOK-ECON2 #543 Treasury (amendment 1: ceremonyDeployer last)");
        gaps = _shape(gaps, "Genesis.NodeGrantPool#t", Tok1bCeremony.grantPoolInit(p, address(0x9EEA), address(0x9EEB), address(0x9EEC), peer, peer), "bindPause(address)", "TOK-ECON2 #528 NodeGrantPool (amendment 1: ceremonyDeployer last)");
        gaps = _shape(gaps, "Genesis.FeeRouter#t", Tok1bCeremony.feeRouterInit(p, peer, peer, peer, peer), "bindPause(address)", "TOK-ECON2 #542 FeeRouter (amendment 1: ceremonyDeployer last)");
        // MemberSBTv2's constructor reads verifier.rootSource(): give it a real registry + verifier.
        address arShape = Tok1bCeremony.create2("Genesis.AttestorRegistry#v", ar);
        address verShape = arShape == address(0)
            ? address(0)
            : Tok1bCeremony.create2("Genesis.CitrateMembershipVerifier#v", Tok1bCeremony.verifierInit(p, arShape));
        if (verShape == address(0)) {
            gaps = string.concat(gaps, " | TOK-ID2 #521: no AttestorRegistry/verifier for the MemberSBTv2 shape check");
        } else {
            gaps = _shape(gaps, "Genesis.MemberSBTv2#t", Tok1bCeremony.sbtInit(p, arShape, verShape, peer), "bindGovernor(address)", "TOK-ID2 #530 MemberSBTv2");
        }
        if (bytes(gaps).length != 0) fail(string.concat("GAP", gaps));
    }

    /// Deploys `init` by CREATE2 and checks: it deploys, `ceremonyDeployer()` is the deployer,
    /// a stranger's `bind` and `seal()` revert with an error (not a missing function), and an
    /// `isSealed()` view exists.
    function _shape(string memory gaps, string memory name, bytes memory init, string memory bindSig, string memory who)
        internal
        returns (string memory)
    {
        address a = Tok1bCeremony.create2(name, init);
        if (a == address(0)) return string.concat(gaps, " | ", who, ": constructor is not the posted shape");
        (bool okD, address d) = _addrView(a, "ceremonyDeployer()");
        if (!okD || d != deployer) return string.concat(gaps, " | ", who, ": no ceremonyDeployer() == the deployer");
        vm.prank(address(0xBAD));
        (bool okB, bytes memory rb) = a.call(abi.encodeWithSignature(bindSig, address(0x9EE9)));
        if (okB || rb.length < 4) gaps = string.concat(gaps, " | ", who, ": no ", bindSig, " (or callable by anyone)");
        vm.prank(address(0xBAD));
        (bool okS, bytes memory rs) = a.call(abi.encodeWithSignature("seal()"));
        if (okS || rs.length < 4) gaps = string.concat(gaps, " | ", who, ": no seal() (or callable by anyone)");
        (bool okSealed,) = a.staticcall(abi.encodeWithSignature("isSealed()"));
        if (!okSealed) gaps = string.concat(gaps, " | ", who, ": no isSealed() view");
        return gaps;
    }

    // ───────────────────────────── 01..08: the lifecycle ─────────────────────────────

    function test_01_memberMint() public {
        if (!_ready()) return;
        _members();
        assertTrue(sbt.isLive(tA) && sbt.isLive(tB) && sbt.isLive(tC), "three live members");
        assertEq(sbt.ownerOf(tA), alice);
        assertTrue(sbt.isEligible(tA), "a fresh member is grant-eligible");
    }

    function test_02_nodeBondGivesWeight() public {
        if (!_ready()) return;
        _members();
        _bond(tA, alice);
        assertEq(uint8(_status(tA)), uint8(NodeGrantPool.Status.Active));
        _node(tA, alice, keccak256("node-A"));
        assertGt(
            vr.individualWeight(tA),
            0,
            "GAP TOK-CONS/TOK-ECON2 (#524/#528): a bonded, attested member with a live node has no weight (VR2 must read NodeGrantPool stakeOf/minStake or bondOf/bondRequirement)"
        );
        assertEq(vr.individualWeight(tB), 0, "no bond, no node, no weight");
    }

    function test_03_keyBind() public {
        if (!_ready()) return;
        _members();
        _bond(tA, alice);
        bytes32 nodeId = _node(tA, alice, keccak256("node-A"));
        _bindKeys(tA, alice, nodeId, keccak256("ed-A"));
        assertTrue(vr.keySetOf(tA).live, "the key set is live");
        ValidatorRegistryV2.KeyHolder memory k = vr.keyHolderOf(keccak256("ed-A"));
        assertEq(k.tokenId, tA, "the ed25519 key resolves to its token (the evidence path reads this)");
    }

    function test_04_vote() public {
        if (!_ready()) return;
        _members();
        _ageMembers();
        _pass(address(treasury), abi.encodeCall(Treasury.setCategory, (bytes32("grants"), address(0), bytes4(0), 100 ether, true)));
        assertEq(uint8(gov.state(0)), uint8(SbtGovernor.ProposalState.Executed), "one live SBT, one vote: passed and executed");
        (,, bool enabled,,) = treasury.categories(bytes32("grants"));
        assertTrue(enabled, "the governor's call reached the treasury");
    }

    function test_05_exitReleasesAtExitEffective() public {
        if (!_ready()) return;
        _members();
        _bond(tA, alice);
        _node(tA, alice, keccak256("node-A"));
        // #548/#629: no unlock while the genesis hash is unset; it is recorded in blocks 1..256.
        vm.setBlockhash(0, keccak256("block-0"));
        vm.roll(1);
        vr.recordGenesisHash();
        vm.prank(alice);
        (bool ok,) = _step(address(vr), abi.encodeWithSignature("requestExit(uint256)", tA), "TOK-CONS (#524/#548): VR2.requestExit(tokenId) is missing (amendment 8 (2))");
        if (!ok) return;
        assertEq(uint8(_status(tA)), uint8(NodeGrantPool.Status.Active), "the token keeps its bond until exitEffective");
        (bool okAt, bytes memory at) = address(vr).staticcall(abi.encodeWithSignature("exitEffectiveAt(uint256)", tA));
        uint256 when = okAt && at.length == 32 ? abi.decode(at, (uint256)) : block.timestamp + 30 days;
        // ...and no unlock before max(T_exit + U, setAt + W + EPOCH) (the evidence clock).
        uint256 clock = uint256(vr.genesisHashSetAt()) + E.COMMITTEE_EVIDENCE_WINDOW_SECONDS + E.COMMITTEE_EPOCH_SECONDS;
        uint256 u = pool.unbondingSeconds();
        if (when + u < clock) when = clock - u;
        vm.warp(when);
        (ok,) = _step(address(vr), abi.encodeWithSignature("finalizeExit(uint256)", tA), "TOK-CONS (#524/#548): VR2.finalizeExit(tokenId) is missing or does not call NodeGrantPool.release (amendment 8 (2))");
        if (!ok) return;
        assertEq(
            uint8(_status(tA)),
            uint8(NodeGrantPool.Status.Unbonding),
            "GAP TOK-CONS (#524/#548): finalizeExit did not release the bond (NodeGrantPool.release is only callable by VR2)"
        );
    }

    function test_06_equivocationSlashesAndSuspends() public {
        if (!_ready()) return;
        _members();
        _bond(tA, alice);
        bytes32 nodeId = _node(tA, alice, keccak256("node-A"));
        bytes32 edKey = keccak256("ed-A");
        _bindKeys(tA, alice, nodeId, edKey);
        bytes32 genesis = keccak256("block-0");
        vm.setBlockhash(0, genesis);
        vm.roll(1);
        (bool ok,) = _step(address(vr), abi.encodeWithSignature("recordGenesisHash()"), "TOK-CONS (#524/#548): VR2.recordGenesisHash() is missing (amendment 8 (4))");
        if (!ok) return;
        bytes memory a = _vote(genesis, 100, bytes32(uint256(0xa1)));
        bytes memory b = _vote(genesis, 100, bytes32(uint256(0xb2)));
        bytes memory sa = new bytes(64);
        bytes memory sb = new bytes(64);
        sa[0] = 0x01;
        sb[0] = 0x02;
        (ok,) = _step(
            address(vr),
            abi.encodeWithSignature(
                "submitEquivocation(bytes32,bytes,bytes,bytes,bytes,bytes,bytes)", edKey, a, sa, new bytes(3309), b, sb, new bytes(3309)
            ),
            "TOK-CONS (#548): VR2.submitEquivocation(edKey, voteA, sigA, pqSigA, voteB, sigB, pqSigB) (dual Ed25519 + ML-DSA evidence)"
        );
        if (!ok) return;
        assertEq(
            uint8(_status(tA)),
            uint8(NodeGrantPool.Status.Suspended),
            "GAP TOK-CONS/TOK-ECON2 (#524/#528): equivocation did not slash the bond (NodeGrantPool.slash is only callable by VR2)"
        );
        assertFalse(sbt.isLive(tA), "GAP TOK-CONS/TOK-ID2 (#524/#530): equivocation did not suspend the SBT (MemberSBTv2.suspend by the slasher, VR2)");
    }

    /// A spend passes the governor and then waits the treasury delay, which is the generated
    /// governance timelock (no separate treasury key: lead decision 07:39Z, chain#565).
    function test_07_treasurySpendThroughTheGovernor() public {
        if (!_ready()) return;
        _members();
        _ageMembers();
        assertEq(uint256(gov.timelockDelay()), E.GOVERNANCE_TIMELOCK_SECONDS, "the governor's timelock is the generated 14 d");
        address payee = address(0xFEE);
        _pass(address(treasury), abi.encodeCall(Treasury.setCategory, (bytes32("grants"), address(0), bytes4(0), 100 ether, true)));
        bytes memory ret = _pass(address(treasury), abi.encodeCall(Treasury.propose, (bytes32("grants"), payee, 10 ether)));
        uint256 spendId = abi.decode(ret, (uint256));
        assertEq(uint256(treasury.delay()), E.GOVERNANCE_TIMELOCK_SECONDS, "the treasury delay is governance.timelock_seconds");
        vm.expectRevert();
        treasury.execute(spendId); // not before the delay
        vm.warp(block.timestamp + treasury.delay() + 1);
        treasury.execute(spendId);
        assertEq(payee.balance, 10 ether, "the spend reached the payee only through the governor");
        vm.prank(guardian);
        vm.expectRevert();
        treasury.propose(bytes32("grants"), payee, 1 ether); // nobody but the governor proposes
    }

    function test_08_pauseHoldsANamedContract() public {
        if (!_ready()) return;
        _members();
        vm.prank(emergency);
        pauser.pause(address(pool), 72 hours);
        assertTrue(pauser.isPaused(address(pool)));
        vm.prank(orchestrator);
        (bool granted,) = address(pool).call(abi.encodeCall(NodeGrantPool.grant, (tA, alice)));
        assertFalse(
            granted,
            "GAP TOK-ECON2 (#528, A2C-08): NodeGrantPool ignores the bound EmergencyPause (a paused named contract still grants)"
        );
        vm.warp(block.timestamp + 72 hours + 1);
        assertFalse(pauser.isPaused(address(pool)), "the pause expires on its own (owner Q9)");
    }

    // ───────────────────────────── 12: INV-I8 attestor cap (#567 on the real SBT) ─────────────

    /// An Attestor-class proposal where one attestor (kycA) minted 4 of 10 live tokens (40%,
    /// above the 33% cap): its counted weight is capped at the snapshot at
    /// floor(3,300 bps x 10) = 3, through the REAL MemberSBTv2.countedForAttestorVoteAt and
    /// AttestorRegistry.govCapBpsAt (TOK-GOV-B #567, TOK-ID2 #521/#530).
    function test_12_attestorClassVoteCapsAnOverShareAttestor() public {
        if (!_ready()) return;
        address[3] memory att = [kycA, kycB, kycC];
        uint256[3] memory n = [uint256(4), 3, 3];
        _commit(kycB, 17, ROOT + 100);
        _commit(kycC, 27, ROOT + 200);
        uint256[] memory ids = new uint256[](10);
        address[] memory holders = new address[](10);
        address[] memory atts = new address[](10);
        uint256[] memory nulls = new uint256[](10);
        uint256 k;
        for (uint256 a; a < 3; ++a) {
            for (uint256 i; i < n[a]; ++i) {
                holders[k] = address(uint160(0x7000 + k));
                atts[k] = att[a];
                nulls[k] = 9000 + k;
                ids[k] = _mintBy(att[a], ROOT + 100 * a, holders[k], nulls[k]);
                ++k;
            }
        }
        assertEq(sbt.liveCount(), 10, "ten live members");
        // Age past the voter age, each member re-proving against a fresh root of its attestor.
        vm.warp(block.timestamp + gov.MIN_SBT_AGE() / 2);
        for (uint256 a; a < 3; ++a) {
            _commit(att[a], 50 + a, ROOT + 1000 + a);
        }
        vm.warp(block.timestamp + GRACE + 1);
        for (uint256 i; i < 10; ++i) {
            uint256 aIdx = atts[i] == kycA ? 0 : atts[i] == kycB ? 1 : 2;
            uint256 root = ROOT + 1000 + aIdx;
            sbt.reprove(ids[i], P.prove(ver, _d(root), _d(nulls[i]), ver.reproofMessage(address(sbt), ids[i], 0)));
        }
        vm.warp(block.timestamp + gov.MIN_SBT_AGE() / 2 + 1);
        assertEq(sbt.liveByAttestor(kycA), 4, "kycA minted 4 of the 10 live tokens (40%)");
        assertEq(
            sbt.countedForAttestorVoteAt(kycA, uint64(block.timestamp - 1)),
            3,
            "the SBT caps kycA's counted tokens at 33% of 10"
        );
        vm.prank(holders[0]);
        uint256 id = gov.propose(ids[0], uint8(SbtGovernor.ProposalClass.Attestor), address(attestors), 0, "");
        for (uint256 i; i < 10; ++i) {
            bytes32 salt = bytes32(i + 1);
            vm.prank(holders[i]);
            gov.commitVote(id, ids[i], keccak256(abi.encode(block.chainid, address(gov), id, ids[i], uint8(1), salt)));
        }
        vm.warp(block.timestamp + gov.votingPeriod() + 1);
        uint256[] memory none = new uint256[](0);
        for (uint256 i; i < 10; ++i) {
            vm.prank(holders[i]);
            gov.revealVote(id, ids[i], 1, bytes32(i + 1), none);
        }
        (uint256 forVotes,,) = gov.tally(id);
        assertEq(gov.attestorCounted(id, kycA), 3, "kycA's fourth ballot carries no weight (INV-I8)");
        assertEq(gov.attestorCounted(id, kycB), 3);
        assertEq(gov.attestorCounted(id, kycC), 3);
        assertEq(forVotes, 9, "10 ballots, 9 counted: kycA capped at the snapshot");
    }

    // ───────────────────────────── 09: GenesisCheck assertions ─────────────────────────────

    /// The deployer is powerless: no SALT and no role in any block-0 contract. "" when it holds.
    function _deployerCheck() internal view returns (string memory) {
        if (deployer.balance != 0) return "the ceremony deployer holds SALT";
        if (treasury.governance() == deployer || treasury.guardian() == deployer) return "deployer: a treasury role";
        if (sunset.activator() == deployer) return "deployer: the GM activator";
        if (pool.governance() == deployer || pool.orchestrator() == deployer) return "deployer: a grant-pool role";
        if (gov.guardian() == deployer) return "deployer: the governor's guardian";
        if (pauser.emergency() == deployer || pauser.governor() == deployer) return "deployer: a pause role";
        if (address(parameters.governor()) == deployer || parameters.emergency() == deployer) return "deployer: a parameter role";
        return "";
    }

    /// The block-0 assertions the GenesisCheck real-value module (N1-4) and the book test make.
    function test_09_genesisCheckAssertions() public {
        if (!_ready()) return;
        (bool okS, address s) = _addrView(address(vr), "sbt()");
        assertTrue(okS && s == address(sbt), "VR2.sbt() == MemberSBTv2");
        (bool okF, address fr) = _addrView(address(vr), "freshness()");
        assertTrue(okF && fr == address(sbt), "VR2.freshness() == MemberSBTv2 (attestedUntil lives on it)");
        assertEq(sbt.slasher(), address(vr), "MemberSBTv2.slasher() == VR2");
        assertEq(pool.registry(), address(vr), "NodeGrantPool.registry() == VR2");
        (bool okG, address gp) = _addrView(address(vr), "grantPool()");
        assertTrue(okG && gp == address(pool), "VR2's grant pool == NodeGrantPool");
        (bool okGo, address vg) = _addrView(address(vr), "governor()");
        assertTrue(okGo && vg == address(gov), "VR2's governor == SbtGovernor");
        assertEq(vr.genesisHash(), bytes32(0), "the genesis hash is never set in the ceremony (recorded after block 0)");
        address[7] memory sealedOnes =
            [address(sunset), address(attestors), address(sbt), address(vr), address(treasury), address(pool), address(router)];
        for (uint256 i; i < sealedOnes.length; ++i) {
            (bool okSl, bytes memory sl) = sealedOnes[i].staticcall(abi.encodeWithSignature("isSealed()"));
            assertTrue(okSl && sl.length == 32 && abi.decode(sl, (bool)), "every block-0 contract with binds is sealed");
        }
        vm.prank(deployer);
        (bool rebound,) = address(vr).call(abi.encodeWithSignature("bindMemberSbt(address)", address(0xBEEF)));
        assertFalse(rebound, "after seal the deployer cannot bind");
        // Amendment 1: every named pause target reads the one EmergencyPause.
        address[] memory named = Tok1bCeremony.pauseTargets(run);
        for (uint256 i; i < named.length; ++i) {
            assertTrue(pauser.named(named[i]), "EmergencyPause names the target");
            (bool okP, address pz) = _addrView(named[i], "pause()");
            assertTrue(okP && pz == address(pauser), "the named contract's pause() == EmergencyPause");
            vm.prank(deployer);
            (bool rebind,) = named[i].call(abi.encodeWithSignature("bindPause(address)", address(0xBEEF)));
            assertFalse(rebind, "after seal the deployer cannot re-bind the pause");
        }
        // The ceremony deployer holds no role and no SALT; its gas money went back to the funder.
        assertEq(_deployerCheck(), "", "the ceremony deployer is powerless");
        assertEq(gasFunder.balance, GAS_BUDGET, "the deployer's gas money went back to the funder");
        (bool okGv, address sbtGov) = _addrView(address(sbt), "governance()");
        assertTrue(okGv && sbtGov == address(gov), "MemberSBTv2 governance == the governor");
        (bool okAg, address arGov) = _addrView(address(attestors), "governor()");
        assertTrue(okAg && arGov == address(gov), "AttestorRegistry governor == the governor");
        (bool okAs, address arSun) = _addrView(address(attestors), "sunset()");
        assertTrue(okAs && arSun == address(sunset), "AttestorRegistry sunset == PrivilegedSunset");
        (bool okMi, bytes memory mi) = address(attestors).staticcall(abi.encodeWithSignature("minterOf(uint8)", uint8(1)));
        assertTrue(okMi && mi.length == 32 && abi.decode(mi, (address)) == address(sbt), "the KYC minter == MemberSBTv2");
        assertEq(treasury.controller(), address(gov), "Treasury.controller() == the governor (its timelock)");
        // REVIEWER-2 (2026-12-07) GenesisCheck additions: the Treasury's delay IS the governance
        // timelock (lead decision 07:39Z), the Treasury is a named pause target, and no genesis
        // hash is written in the ceremony.
        assertEq(uint256(treasury.delay()), E.GOVERNANCE_TIMELOCK_SECONDS, "Treasury delay == governance timelock");
        assertTrue(pauser.named(address(treasury)), "EmergencyPause names the Treasury");
        assertEq(vr.genesisHash(), bytes32(0), "genesisHash() == 0 in the block-0 state");
        assertEq(treasury.governance(), address(gov), "Treasury.governance() == the governor");
        assertEq(sunset.latestGm(), BACKSTOP, "the latest-mainnet backstop is 2027-12-31T23:59:59Z");
        assertEq(sunset.activator(), address(gov), "mainnet is recorded by a governance proposal");
        assertEq(address(gov.electorate()), address(sbt), "the electorate is MemberSBTv2");
        assertEq(pauser.governor(), address(gov), "only the governor re-arms a pause");
        // Owner-fixed values reached the contracts from the generated constants.
        assertEq(uint256(gov.votingPeriod()), E.GOVERNANCE_VOTING_PERIOD_SECONDS, "voting period");
        assertEq(uint256(gov.revealPeriod()), E.GOVERNANCE_REVEAL_PERIOD_SECONDS, "reveal period");
        assertEq(uint256(gov.executionWindow()), E.GOVERNANCE_EXECUTION_WINDOW_SECONDS, "execution window");
        assertEq(uint256(gov.quorumBps()), E.GOVERNANCE_QUORUM_BPS, "quorum");
        // The fee path.
        assertEq(address(router.burner()), address(burner), "FeeRouter burns through the Burner");
        assertEq(address(router.stakers()), address(staking), "FeeRouter pays StakingTiers");
        assertEq(address(router.treasury()), address(treasury), "FeeRouter pays the Treasury");
        assertEq(address(router.params()), address(parameters), "FeeRouter reads GovernedParameters");
        assertEq(address(parameters.governor()), address(gov), "GovernedParameters answers to the governor");
        assertEq(parameters.value(parameters.MARKETPLACE_FEE_BPS()), E.FEES_MARKETPLACE_FEE_BPS, "the generated fee");
    }

    /// The "no SALT" check bites: a deployer left with one grain fails it.
    /// Foundry's mocks of 0x0120/0x0123 leave code at those addresses; block 0 must have none
    /// there (Vr2GenesisCheck F-1: the node's precompiles, never a contract). The GenesisCheck
    /// tests read state only, so they drop the mocks first.
    function _clearPrecompileMocks() internal {
        vm.clearMockedCalls();
        vm.etch(ED25519, "");
        vm.etch(MLDSA65, "");
    }

    /// GenesisCheck, B21/B22 layer (2026-12-08): the registry is SEALED in block 0 with no
    /// genesis hash (REGISTRY-V2's Vr2GenesisCheck over the book), membership runs on the STARK
    /// verifier, every company holder is a factory PQAccount with exactly its committed config,
    /// the implementation is locked, and the TEAM_VESTING wallet names the committed beneficiary
    /// with the code-fixed 48-month vest and 12-month cliff.
    function test_09d_genesisCheckSealedRegistryAndPqLayer() public {
        if (!_ready()) return;
        _clearPrecompileMocks();
        Vr2GenesisCheck.assertBlock0(
            vr,
            Vr2GenesisCheck.Book({
                registry: address(vr),
                sbt: address(sbt),
                grantPool: address(pool),
                governor: address(gov),
                attestors: address(attestors),
                ceremonyDeployer: deployer
            })
        );
        assertTrue(vr.isSealed(), "ValidatorRegistryV2 is sealed in block 0");
        // Membership: the STARK verifier (0x0131), reading the AttestorRegistry; no BN254.
        assertEq(address(sbt.membershipVerifier()), run.membershipVerifier, "MemberSBTv2 verifier == V2");
        assertEq(address(ver.rootSource()), address(attestors), "V2 reads the AttestorRegistry");
        assertEq(ver.STARK_VERIFY(), address(0x0131), "V2 verifies through 0x0131");
        assertEq(ver.sbtScope(), uint256(keccak256(abi.encode("citrate-sbt/v1", block.chainid))), "per-chain scope");
        assertEq(MemberSBTv2.mint.selector, bytes4(0x0c8e0e23), "the posted mint ABI");
        // The PQ account layer.
        PQAccountFactory f = PQAccountFactory(run.pqFactory);
        PQAccount impl = PQAccount(payable(run.pqImplementation));
        assertEq(impl.entryPoint(), run.entryPoint, "the implementation's EntryPoint is the block-0 EntryPoint");
        assertEq(address(f.implementation()), run.pqImplementation, "the factory clones the block-0 implementation");
        vm.expectRevert();
        impl.initialize(_holderConfig("x"));
        Tok1bCeremony.Params memory p = _params();
        assertEq(run.holders.length, p.holders.length, "every committed holder was created");
        for (uint256 i; i < p.holders.length; ++i) {
            address h = run.holders[i];
            assertEq(h, f.getAddress(p.holders[i].config, p.holders[i].userSalt), p.holders[i].label);
            assertEq(
                PQAccount(payable(h)).currentConfigHash(),
                impl.configHash(p.holders[i].config),
                "the holder's stored config == the committed config"
            );
            assertEq(h.balance, 0, "funding is the allocation step, never the ceremony");
        }
        Tok1bTeamVesting tv = Tok1bTeamVesting(payable(run.teamVesting));
        assertEq(tv.owner(), run.holders[Tok1bCeremony.beneficiaryIndex(p.holders)], "the beneficiary is the committed PQAccount");
        assertEq(uint256(tv.start()), VEST_START, "vesting start == the book");
        assertEq(uint256(tv.duration()), tv.VEST_SECONDS(), "48-month vest fixed in code");
        assertEq(uint256(tv.cliff()), uint256(VEST_START) + tv.CLIFF_SECONDS(), "12-month cliff fixed in code");
    }

    /// Every funded block-0 address (the allocation's non-zero balances; the dry run reads them
    /// from the allocation file).
    function _funded() internal view returns (address[] memory f) {
        f = new address[](8);
        (f[0], f[1], f[2], f[3]) = (address(treasury), address(pool), run.teamVesting, 0x000000000000000000000000000000c17a7eE001);
        (f[4], f[5], f[6]) = (run.holders[0], run.holders[1], run.holders[2]);
        f[7] = run.entryPoint; // D of TREASURY, deposited for the paymaster
    }

    /// REVIEWER-X on #566: the holder-account policy. Every funded address is a factory PQAccount
    /// of the book, an allow-listed protocol contract holding its bucket, or the emission
    /// account; the funded list covers the whole supply, so none is left out.
    function test_09f_genesisCheckHolderAccountPolicy() public {
        if (!_ready()) return;
        _clearPrecompileMocks();
        Tok1bCeremony.Params memory p = _params();
        address[] memory f = _funded();
        uint256[8] memory want = [
            E.ALLOCATION_TREASURY_GRAINS - PM_DEPOSIT,
            E.ALLOCATION_NODE_GRANT_POOL_GRAINS,
            E.ALLOCATION_TEAM_VESTING_GRAINS,
            E.ALLOCATION_EMISSION_POOL_GRAINS,
            E.ALLOCATION_RESERVE_A_GRAINS,
            E.ALLOCATION_RESERVE_B_GRAINS,
            E.ALLOCATION_RESERVE_C_GRAINS,
            PM_DEPOSIT
        ];
        for (uint256 k; k < 8; ++k) {
            vm.deal(f[k], want[k]);
        }
        Tok1bGenesisCheck c = new Tok1bGenesisCheck();
        Tok1bGenesisCheck.Input memory i = Tok1bGenesisCheck.Input({
            run: run,
            holders: p.holders,
            ceremonyDeployer: deployer,
            teamVestingStart: VEST_START,
            latestGm: BACKSTOP,
            checkBalances: true,
            funded: f,
            floorMin: FLOOR_SENTINEL,
            floorMax: FLOOR_SENTINEL * 2,
            membershipMode: 1,
            paymasterDeposit: PM_DEPOSIT,
            genesisTimestamp: uint64(block.timestamp),
            goTime: uint64(block.timestamp) + 1 hours,
            rootGrace: GRACE,
            bookInputs: _bookInputs(p),
            keepProfile: Tok1bBlock0Book.PROFILE_SOAK,
            bookNames: _bookNames(run),
            bookAddrs: _bookAddrs(run),
            codeAccounts: _codeAccounts(run)
        });
        Tok1bGenesisCheck.Result memory r = c.run(i);
        assertEq(r.failed, "", "the policy holds");
        // A key (an EOA) holding SALT is refused by name.
        address[] memory f2 = new address[](9);
        for (uint256 k; k < 8; ++k) {
            f2[k] = f[k];
        }
        f2[8] = address(0xE0A);
        vm.deal(f2[8], 1);
        vm.deal(f[0], want[0] - 1); // the supply stays the cap
        i.funded = f2;
        r = c.run(i);
        assertTrue(vm.contains(r.failed, "funded.policy"), r.failed);
        // A protocol contract that is not on the allow-list holding SALT is refused.
        vm.deal(f2[8], 0);
        f2[8] = address(router);
        vm.deal(address(router), 1);
        r = c.run(i);
        assertTrue(vm.contains(r.failed, "funded.policy"), r.failed);
        // A funded address left out of the list: the listed balances fall short of the supply.
        vm.deal(address(router), 0);
        vm.deal(f[0], want[0]);
        address[] memory f3 = new address[](6);
        for (uint256 k; k < 6; ++k) {
            f3[k] = f[k];
        }
        i.funded = f3;
        r = c.run(i);
        assertTrue(vm.contains(r.failed, "funded.sum==cap"), r.failed);
    }

    /// Lead decision D6: guardian, emergency, orchestrator and the initial attestor are the
    /// committed factory PQAccounts, bound where each contract reads them; a ceremony without a
    /// role PQAccount stops before any contract is built.
    function test_09g_everyRoleIsAFactoryPqAccount() public {
        if (!_ready()) return;
        PQAccountFactory f = PQAccountFactory(run.pqFactory);
        Tok1bCeremony.Params memory p = _params();
        for (uint256 k = 4; k < 8; ++k) {
            assertEq(run.holders[k], f.getAddress(p.holders[k].config, p.holders[k].userSalt), p.holders[k].label);
            assertGt(run.holders[k].code.length, 0, p.holders[k].label);
        }
        assertEq(treasury.guardian(), guardian, "Treasury guardian = role:Guardian");
        assertEq(gov.guardian(), guardian, "SbtGovernor guardian = role:Guardian");
        assertEq(attestors.guardian(), guardian, "AttestorRegistry guardian = role:Guardian");
        assertEq(pauser.emergency(), emergency, "EmergencyPause emergency = role:Emergency");
        assertEq(parameters.emergency(), emergency, "GovernedParameters emergency = role:Emergency");
        assertEq(pool.orchestrator(), orchestrator, "NodeGrantPool orchestrator = role:Orchestrator");
        assertTrue(attestors.hasScope(kycA, 1), "the initial attestor is role:InitialAttestor");
        // Without one role: a fresh ceremony (from the pre-ceremony state) stops, naming it.
        Tok1bCeremony.Holder[] memory h = new Tok1bCeremony.Holder[](7);
        for (uint256 k; k < 7; ++k) {
            h[k] = p.holders[k]; // role:InitialAttestor dropped
        }
        p.holders = h;
        vm.revertToState(preCeremony);
        vm.startPrank(deployer, deployer);
        Tok1bCeremony.Run memory r2 = Tok1bCeremony.run(p);
        vm.stopPrank();
        assertEq(r2.failure, "holders: exactly one role:InitialAttestor PQAccount (lead decision D6)");
        assertEq(r2.attestors, address(0), "nothing that names a role was built");
    }

    /// Owner round 7 item 5: the same ceremony cut in the AttestorRegistry fallback mode builds,
    /// passes the shipped GenesisCheck with that mode, and refuses a mode the book did not cut.
    function test_09i_theCeremonyCutsTheAttestorFallback() public {
        Tok1bCeremony.Params memory p = _params();
        p.membershipMode = 2;
        vm.revertToState(preCeremony);
        vm.deal(deployer, GAS_BUDGET + PM_DEPOSIT);
        vm.startPrank(deployer, deployer);
        Tok1bCeremony.Run memory r2 = Tok1bCeremony.run(p);
        if (bytes(r2.failure).length == 0) Tok1bCeremony.relinquish(p);
        vm.stopPrank();
        assertEq(r2.failure, "", "the fallback ceremony completes");
        MemberSBTv2 s2 = MemberSBTv2(r2.memberSbt);
        assertEq(s2.membershipMode(), s2.MODE_ATTESTOR());
        vm.etch(ED25519, "");
        vm.etch(MLDSA65, "");
        vm.clearMockedCalls();
        Tok1bGenesisCheck c = new Tok1bGenesisCheck();
        Tok1bGenesisCheck.Input memory i = Tok1bGenesisCheck.Input({
            run: r2,
            holders: p.holders,
            ceremonyDeployer: deployer,
            teamVestingStart: VEST_START,
            latestGm: BACKSTOP,
            checkBalances: false,
            funded: new address[](0),
            floorMin: FLOOR_SENTINEL,
            floorMax: FLOOR_SENTINEL * 2,
            membershipMode: 2,
            paymasterDeposit: PM_DEPOSIT,
            genesisTimestamp: uint64(block.timestamp),
            goTime: uint64(block.timestamp) + 1 hours,
            rootGrace: GRACE,
            bookInputs: _bookInputs(p),
            keepProfile: Tok1bBlock0Book.PROFILE_SOAK,
            bookNames: _bookNames(r2),
            bookAddrs: _bookAddrs(r2),
            codeAccounts: _codeAccounts(r2)
        });
        Tok1bGenesisCheck.Result memory res = c.run(i);
        assertEq(res.failed, "", "GenesisCheck passes on the fallback cut");
        i.membershipMode = 1;
        res = c.run(i);
        assertTrue(vm.contains(res.failed, "sbt.membershipMode"), res.failed);
        // The role:InitialAttestor PQAccount mints through the attestor path.
        vm.prank(r2.holders[7]);
        assertEq(s2.mintByAttestor(alice, keccak256("person alice")), 1);
    }

    /// Lead decision D5: the six V060 keep-list contracts that take no classical owner are in
    /// block 0, governed by the SbtGovernor, the guardian seat is role:Guardian.
    function test_09j_theV060PhaseHasNoClassicalOwner() public {
        if (!_ready()) return;
        address[] memory va = Tok1bCeremony.v060Addresses(run);
        for (uint256 i; i < va.length; ++i) {
            assertGt(va[i].code.length, 0, Tok1bCeremony.v060Names()[i]);
            assertTrue(Tok1bBlock0Book.isKept(Tok1bCeremony.v060Names()[i], Tok1bBlock0Book.PROFILE_FINAL));
        }
        ProviderRegistry pr = ProviderRegistry(run.providerRegistry);
        assertEq(pr.governance(), address(gov));
        assertEq(pr.guardian(), guardian, "the guardian seat is role:Guardian");
        assertEq(DatasetRegistry(run.datasetRegistry).governance(), address(gov));
        ModelRegistry mr = ModelRegistry(run.modelRegistry);
        assertTrue(mr.hasRole(0x00, address(gov)) && !mr.hasRole(0x00, deployer));
        assertEq(address(InferenceRouter(run.inferenceRouter).modelRegistry()), run.modelRegistry);
    }

    /// Owner round 7 item 8: the seven producer coinbases are factory PQAccounts, and the
    /// verifying paymaster is owned by role:PaymasterOwner, bound to the block-0 EntryPoint and
    /// holds exactly D there.
    function test_09k_producerCoinbasesAndThePaymaster() public {
        if (!_ready()) return;
        Tok1bCeremony.Params memory p = _params();
        PQAccountFactory f = PQAccountFactory(run.pqFactory);
        for (uint256 k = 11; k < 18; ++k) {
            assertEq(p.holders[k].label, string.concat("producer:", vm.toString(k - 11)));
            assertEq(run.holders[k], f.getAddress(p.holders[k].config, p.holders[k].userSalt));
            assertGt(run.holders[k].code.length, 0, "a coinbase with code (E-6: rewards are credited)");
            assertEq(run.holders[k].balance, 0, "unfunded at genesis");
        }
        Tok1bVerifyingPaymaster pm = Tok1bVerifyingPaymaster(run.paymaster);
        assertEq(pm.owner(), run.holders[8], "owner = role:PaymasterOwner");
        assertEq(pm.governance(), address(gov), "value out only through the governor's timelock");
        assertEq(address(pm.entryPoint()), run.entryPoint);
        assertEq(EntryPoint(payable(run.entryPoint)).balanceOf(address(pm)), PM_DEPOSIT, "deposit D");
        assertEq(run.entryPoint.balance, PM_DEPOSIT, "the EntryPoint holds exactly D");
        assertEq(pm.sponsorPkHash(), keccak256("test sponsor key"));
        assertEq(Tok1bCeremony.addresses(run)[15], run.paymaster, "booked as Paymaster");
        assertTrue(Tok1bBlock0Book.isKept("Paymaster", Tok1bBlock0Book.PROFILE_FINAL));
    }

    /// Lead decision D7: the owner's floor bounds are GovernedParameters' emission.topup_trigger_floor,
    /// at the storage positions the Rust builder reads (slot 0 mapping; value, min, max, maxStep,
    /// exists): a layout tripwire for core tok1b_block0::check_floor_bounds.
    function test_09h_theFloorBoundsAreBlock0Config() public {
        if (!_ready()) return;
        bytes32 id = keccak256("emission.topup_trigger_floor");
        assertEq(id, Tok1bCeremony.TOPUP_TRIGGER_FLOOR);
        (uint256 mn, uint256 mx, uint256 step) = parameters.bounds(id);
        assertEq(mn, FLOOR_SENTINEL);
        assertEq(mx, FLOOR_SENTINEL * 2);
        assertEq(step, FLOOR_SENTINEL);
        assertEq(parameters.value(id), FLOOR_SENTINEL, "starts at the minimum");
        uint256 base = uint256(keccak256(abi.encode(id, uint256(0))));
        uint256[5] memory want = [FLOOR_SENTINEL, FLOOR_SENTINEL, FLOOR_SENTINEL * 2, FLOOR_SENTINEL, uint256(1)];
        for (uint256 k; k < 5; ++k) {
            assertEq(uint256(vm.load(address(parameters), bytes32(base + k))), want[k], "Param word (builder layout)");
        }
    }

    /// The ONE GenesisCheck the dry run and the ceremony run (script/Tok1bGenesisCheck.s.sol over a
    /// node started from the allocation) passes on this ceremony once the allocation step has
    /// placed every bucket, and names what it refuses.
    function test_09e_theShippedGenesisCheckPassesAndNamesFailures() public {
        if (!_ready()) return;
        _clearPrecompileMocks();
        Tok1bCeremony.Params memory p = _params();
        vm.deal(address(pool), E.ALLOCATION_NODE_GRANT_POOL_GRAINS);
        vm.deal(address(treasury), E.ALLOCATION_TREASURY_GRAINS - PM_DEPOSIT);
        vm.deal(run.teamVesting, E.ALLOCATION_TEAM_VESTING_GRAINS);
        vm.deal(0x000000000000000000000000000000c17a7eE001, E.ALLOCATION_EMISSION_POOL_GRAINS);
        vm.deal(run.holders[0], E.ALLOCATION_RESERVE_A_GRAINS);
        vm.deal(run.holders[1], E.ALLOCATION_RESERVE_B_GRAINS);
        vm.deal(run.holders[2], E.ALLOCATION_RESERVE_C_GRAINS);
        Tok1bGenesisCheck c = new Tok1bGenesisCheck();
        Tok1bGenesisCheck.Input memory i = Tok1bGenesisCheck.Input({
            run: run,
            holders: p.holders,
            ceremonyDeployer: deployer,
            teamVestingStart: VEST_START,
            latestGm: BACKSTOP,
            checkBalances: true,
            funded: _funded(),
            floorMin: FLOOR_SENTINEL,
            floorMax: FLOOR_SENTINEL * 2,
            membershipMode: 1,
            paymasterDeposit: PM_DEPOSIT,
            genesisTimestamp: uint64(block.timestamp),
            goTime: uint64(block.timestamp) + 1 hours,
            rootGrace: GRACE,
            bookInputs: _bookInputs(p),
            keepProfile: Tok1bBlock0Book.PROFILE_SOAK,
            bookNames: _bookNames(run),
            bookAddrs: _bookAddrs(run),
            codeAccounts: _codeAccounts(run)
        });
        Tok1bGenesisCheck.Result memory r = c.run(i);
        emit log_named_uint("genesischeck.checks", r.checks); // the step 22b minimum tracks this
        assertEq(r.failed, "", "no failing check");
        assertEq(r.failures, 0);
        assertGt(r.checks, 60, "the whole book is checked");
        // A company bucket one grain short, and a beneficiary that is not the vesting owner.
        vm.deal(run.holders[1], E.ALLOCATION_RESERVE_B_GRAINS - 1);
        i.teamVestingStart = VEST_START + 1;
        r = c.run(i);
        assertEq(r.failures, 4, "balance + start + cliff + the funded list no longer sums to the cap");
        assertTrue(vm.contains(r.failed, "holder.RESERVE_B.balance"), r.failed);
        assertTrue(vm.contains(r.failed, "teamVesting.start"), r.failed);
        // The registry unsealed is refused by name (REGISTRY-V2's check and the seal check).
        vm.store(address(vr), bytes32(uint256(3)), bytes32(0));
        r = c.run(i);
        assertTrue(vm.contains(r.failed, "vr2.assertBlock0") && vm.contains(r.failed, "vr2.sealed"), r.failed);
    }

    function test_09b_aDeployerKeepingGasMoneyFailsTheCheck() public {
        if (!_ready()) return;
        assertEq(_deployerCheck(), "", "the real ceremony leaves the deployer powerless");
        vm.deal(deployer, 1);
        assertEq(_deployerCheck(), "the ceremony deployer holds SALT", "one grain left on the deployer is caught");
    }

    /// Without `relinquish` the deployer keeps its gas money (so the step is load-bearing).
    function test_09c_withoutRelinquishTheDeployerKeepsItsGasMoney() public {
        address other = address(0xCE2F);
        vm.deal(other, GAS_BUDGET);
        Tok1bCeremony.Params memory p = _params();
        p.ceremonyDeployer = other;
        p.gasFunder = address(0x6A60);
        vm.prank(other, other);
        Tok1bCeremony.relinquish(p);
        assertEq(other.balance, 0, "relinquish leaves exactly 0 (gas price 0 in the test EVM)");
        assertEq(p.gasFunder.balance, GAS_BUDGET, "and returns it all to the funder");
    }

    // ───────────────────────────── 10: the X22 book ─────────────────────────────

    function _stand(uint256 i) internal returns (address a) {
        a = address(uint160(0xB00C0000 + i));
        vm.etch(a, hex"00");
    }

    /// GenesisCheck over a fresh ceremony cut with `p` (the in-memory soak block 0).
    function _checkCut(Tok1bCeremony.Params memory p) internal returns (Tok1bGenesisCheck.Result memory res) {
        vm.revertToState(preCeremony);
        vm.mockCall(ED25519, bytes(""), abi.encode(uint256(1)));
        vm.mockCall(P256_VERIFIER, bytes(""), abi.encode(uint256(1)));
        vm.mockCall(MLDSA65, bytes(""), abi.encode(uint256(1)));
        vm.deal(deployer, GAS_BUDGET + PM_DEPOSIT);
        vm.startPrank(deployer, deployer);
        Tok1bCeremony.Run memory r2 = Tok1bCeremony.run(p);
        if (bytes(r2.failure).length == 0) Tok1bCeremony.relinquish(p);
        vm.stopPrank();
        assertEq(r2.failure, "", "the cut completes");
        vm.etch(ED25519, "");
        vm.etch(MLDSA65, "");
        vm.clearMockedCalls();
        Tok1bGenesisCheck c = new Tok1bGenesisCheck();
        res = c.run(
            Tok1bGenesisCheck.Input({
                run: r2,
                holders: p.holders,
                ceremonyDeployer: deployer,
                teamVestingStart: VEST_START,
                latestGm: BACKSTOP,
                checkBalances: false,
                funded: new address[](0),
                floorMin: FLOOR_SENTINEL,
                floorMax: FLOOR_SENTINEL * 2,
                membershipMode: 1,
                paymasterDeposit: PM_DEPOSIT,
                genesisTimestamp: uint64(block.timestamp),
                goTime: uint64(block.timestamp) + 1 hours,
                rootGrace: GRACE,
                bookInputs: _bookInputs(p),
            keepProfile: Tok1bBlock0Book.PROFILE_SOAK,
                bookNames: _bookNames(r2),
                bookAddrs: _bookAddrs(r2),
                codeAccounts: _codeAccounts(r2)
            })
        );
    }

    /// Lead decision 2026-12-09 (soak; citrate-pqc#30): role:InitialAttestor is exactly one
    /// hybrid signer pair (threshold 1) with 2-of-3 hybrid guardians and a 14-day delay; it is
    /// the AttestorRegistry's registered attestor and holds no SALT. Every other holder is
    /// 3-of-5; a holder below that is refused by name.
    function test_09m_theInitialAttestorIsOneHybridSignerAndOnlyIt() public {
        Tok1bCeremony.Params memory p = _params();
        Tok1bGenesisCheck.Result memory res = _checkCut(p);
        assertEq(res.failed, "", "the soak cut: attestor 1-of-1, every other holder 3-of-5");
        assertGe(res.checks, 153 + 18 + 3, "a shape check per holder (18) + the attestor checks (3)");
        // The attestor at 3-of-5: refused (its shape is exact).
        p = _params();
        p.holders[7].config = _fiveConfig("role:InitialAttestor");
        res = _checkCut(p);
        assertTrue(vm.contains(res.failed, "holder.role:InitialAttestor.shape"), res.failed);
        assertTrue(vm.contains(res.failed, "attestor.config"), res.failed);
        // Any other holder below 3-of-5: refused by name.
        uint256[4] memory others = [uint256(0), 4, 8, 17]; // RESERVE_A, role:Guardian, role:PaymasterOwner, producer:6
        for (uint256 k; k < others.length; ++k) {
            p = _params();
            p.holders[others[k]].config = _oneSigner(p.holders[others[k]].config);
            res = _checkCut(p);
            assertTrue(
                vm.contains(res.failed, string.concat("holder.", p.holders[others[k]].label, ".shape")), res.failed
            );
        }
        p = _params();
        p.holders[5].config.threshold = 2; // role:Emergency 2-of-5
        res = _checkCut(p);
        assertTrue(vm.contains(res.failed, "holder.role:Emergency.shape"), res.failed);
    }

    /// The attestor holds no SALT and is the registry's active KYC-individual attestor.
    function test_09n_theInitialAttestorIsRegisteredAndUnfunded() public {
        if (!_ready()) return;
        _clearPrecompileMocks();
        Tok1bCeremony.Params memory p = _params();
        Tok1bGenesisCheck c = new Tok1bGenesisCheck();
        Tok1bGenesisCheck.Input memory i = Tok1bGenesisCheck.Input({
            run: run,
            holders: p.holders,
            ceremonyDeployer: deployer,
            teamVestingStart: VEST_START,
            latestGm: BACKSTOP,
            checkBalances: false,
            funded: new address[](0),
            floorMin: FLOOR_SENTINEL,
            floorMax: FLOOR_SENTINEL * 2,
            membershipMode: 1,
            paymasterDeposit: PM_DEPOSIT,
            genesisTimestamp: uint64(block.timestamp),
            goTime: uint64(block.timestamp) + 1 hours,
            rootGrace: GRACE,
            bookInputs: _bookInputs(p),
            keepProfile: Tok1bBlock0Book.PROFILE_SOAK,
            bookNames: _bookNames(run),
            bookAddrs: _bookAddrs(run),
            codeAccounts: _codeAccounts(run)
        });
        assertEq(c.run(i).failed, "");
        address a = run.holders[7];
        vm.deal(a, 1);
        assertTrue(vm.contains(c.run(i).failed, "attestor.noSalt"), "a funded attestor is refused");
        vm.deal(a, 0);
        vm.mockCall(run.attestors, abi.encodeCall(AttestorRegistry.isActive, (a)), abi.encode(false));
        assertTrue(vm.contains(c.run(i).failed, "attestor.registered"), "an inactive attestor is refused");
    }

    /// Owner round 8 (2026-12-09T16:55:19Z) + lead decisions: every V060 contract is in the soak
    /// block 0. The six that were excluded get ceremony phases; their governance routes through an
    /// OZ TimelockController (proposer = executor = SbtGovernor, canceller = GuardianCancellerV2
    /// only, no admin, delay = the governance timelock); FederatedRoundLedger (CUTOVER G-7),
    /// GuardianRecoveryModule v1, OrganizationSBT and AgentSBT are their block-0 dependencies.
    function test_09o_theRound8PhaseIsWiredWithoutAPlainOwner() public {
        if (!_ready()) return;
        TimelockController tl = TimelockController(payable(_bookAt(run, "GovernanceTimelock")));
        address canceller = _bookAt(run, "GuardianCancellerV2");
        assertGt(address(tl).code.length, 0, "GovernanceTimelock in block 0");
        assertEq(tl.getMinDelay(), E.GOVERNANCE_TIMELOCK_SECONDS, "minDelay = the governance timelock");
        assertTrue(tl.hasRole(tl.PROPOSER_ROLE(), address(gov)), "proposer = SbtGovernor");
        assertTrue(tl.hasRole(tl.EXECUTOR_ROLE(), address(gov)), "executor = SbtGovernor");
        assertTrue(tl.hasRole(tl.CANCELLER_ROLE(), canceller), "canceller = GuardianCancellerV2");
        assertFalse(tl.hasRole(tl.CANCELLER_ROLE(), address(gov)), "the governor is not a canceller");
        assertFalse(tl.hasRole(tl.DEFAULT_ADMIN_ROLE(), deployer), "no admin: the deployer renounced");
        assertFalse(tl.hasRole(tl.DEFAULT_ADMIN_ROLE(), address(gov)), "no admin: not the governor");
        assertTrue(tl.hasRole(tl.DEFAULT_ADMIN_ROLE(), address(tl)), "self-administered only");
        GuardianCancellerV2 gc = GuardianCancellerV2(canceller);
        assertEq(gc.governanceTimelock(), address(tl));
        assertEq(gc.guardian(), guardian, "guardian = role:Guardian");
        assertEq(gc.providerRegistry(), run.providerRegistry);
        address frl = _bookAt(run, "FederatedRoundLedger");
        assertGt(frl.code.length, 0, "FederatedRoundLedger in block 0 (CUTOVER G-7)");
        FLRoundVerifier flv = FLRoundVerifier(_bookAt(run, "FLRoundVerifier"));
        assertEq(address(flv.frl()), frl);
        WorkMarket wm = WorkMarket(payable(_bookAt(run, "WorkMarket")));
        assertEq(wm.governance(), address(tl), "WorkMarket governance = the TimelockController");
        assertEq(wm.guardian(), guardian);
        assertEq(wm.slashSink(), address(treasury), "slashSink = Treasury");
        assertTrue(wm.verifierAllowed(address(flv)) && wm.verifierAllowed(run.taskVerifier));
        assertEq(uint256(wm.defaultCoordinatorBond()), 1_000 ether);
        assertEq(uint256(wm.minCoordinatorBond()), 100 ether);
        assertEq(uint256(wm.minJoinBond()), 10 ether);
        address v1 = _bookAt(run, "GuardianRecoveryModule");
        assertGt(v1.code.length, 0);
        assertEq(address(GuardianRecoveryModuleV2(_bookAt(run, "GuardianRecoveryModuleV2")).v1()), v1);
        OrganizationSBT orgs = OrganizationSBT(_bookAt(run, "OrganizationSBT"));
        AgentSBT agents = AgentSBT(_bookAt(run, "AgentSBT"));
        assertEq(orgs.owner(), address(tl), "OrganizationSBT owner = the TimelockController");
        assertEq(agents.owner(), address(tl), "AgentSBT owner = the TimelockController");
        assertEq(address(agents.orgContract()), address(orgs));
        assertEq(address(agents.memberSbt()), run.memberSbt);
        OrgBudgets ob = OrgBudgets(_bookAt(run, "OrgBudgets"));
        assertEq(ob.governance(), address(tl));
        assertEq(address(ob.orgs()), address(orgs));
        assertEq(address(WorkAttestations(_bookAt(run, "WorkAttestations")).agents()), address(agents));
        // The FL roles (CUTOVER G-16): committed 1-of-1 PQAccounts, unfunded, no admin anywhere.
        for (uint256 k = 9; k < 11; ++k) {
            assertGt(run.holders[k].code.length, 0, "FL role PQAccount");
            assertEq(run.holders[k].balance, 0);
            assertFalse(tl.hasRole(tl.PROPOSER_ROLE(), run.holders[k]));
        }
    }

    /// The ceremony book's names and addresses (the TOK1B phase + the deployable V060 phase).
    function _bookNames(Tok1bCeremony.Run memory) internal pure returns (string[] memory n) {
        string[19] memory a = Tok1bCeremony.names();
        string[] memory v = Tok1bCeremony.v060Names();
        n = new string[](19 + v.length);
        for (uint256 i; i < n.length; ++i) {
            n[i] = i < 19 ? a[i] : v[i - 19];
        }
    }

    function _bookAddrs(Tok1bCeremony.Run memory r) internal pure returns (address[] memory x) {
        address[19] memory a = Tok1bCeremony.addresses(r);
        address[] memory v = Tok1bCeremony.v060Addresses(r);
        x = new address[](19 + v.length);
        for (uint256 i; i < x.length; ++i) {
            x[i] = i < 19 ? a[i] : v[i - 19];
        }
    }

    /// The book address of `name` in this ceremony (address(0) when it is not booked).
    function _bookAt(Tok1bCeremony.Run memory r, string memory name) internal pure returns (address) {
        string[] memory n = _bookNames(r);
        address[] memory a = _bookAddrs(r);
        for (uint256 i; i < n.length; ++i) {
            if (keccak256(bytes(n[i])) == keccak256(bytes(name))) return a[i];
        }
        return address(0);
    }

    /// The code accounts an allocation of this ceremony carries: the book, every committed
    /// PQAccount, the Arachnid factory.
    function _codeAccounts(Tok1bCeremony.Run memory r) internal pure returns (address[] memory c) {
        address[] memory b = _bookAddrs(r);
        c = new address[](b.length + r.holders.length + 1);
        uint256 k;
        for (uint256 i; i < b.length; ++i) c[k++] = b[i];
        for (uint256 i; i < r.holders.length; ++i) c[k++] = r.holders[i];
        c[k] = Tok1bBlock0Book.ARACHNID;
    }

    /// Owner round 8 (2026-12-09T16:55:19Z; supersedes the 09:18Z exclusion): the soak block 0
    /// is the full system, soak == final (36 names); the profile stays explicit, never inferred.
    function test_10i_theSoakAndFinalKeepLists() public {
        string[] memory fin = Tok1bBlock0Book.keepList(Tok1bBlock0Book.PROFILE_FINAL);
        string[] memory soak = Tok1bBlock0Book.keepList(Tok1bBlock0Book.PROFILE_SOAK);
        assertEq(fin.length, 36);
        assertEq(soak.length, 36);
        for (uint256 i; i < fin.length; ++i) {
            assertEq(soak[i], fin[i]);
            assertFalse(Tok1bBlock0Book.isSoakExcluded(fin[i]), fin[i]);
        }
        assertEq(Tok1bBlock0Book.profileOf("soak"), Tok1bBlock0Book.PROFILE_SOAK);
        assertEq(Tok1bBlock0Book.profileOf("final"), Tok1bBlock0Book.PROFILE_FINAL);
        // The ceremony's book is the whole list under either profile.
        string[] memory n = _bookNames(run);
        address[] memory a = new address[](n.length);
        for (uint256 i; i < n.length; ++i) {
            a[i] = _stand(300 + i);
        }
        assertEq(Tok1bBlock0Book.checkCodeSet(n, a, Tok1bBlock0Book.PROFILE_SOAK), "", "the soak book");
        assertEq(Tok1bBlock0Book.checkCodeSet(n, a, Tok1bBlock0Book.PROFILE_FINAL), "", "the final book");
    }

    function profileOfExt(string memory name) external pure returns (uint8) {
        return Tok1bBlock0Book.profileOf(name);
    }

    function test_10i2_anyOtherProfileIsRefused() public {
        string[4] memory bad = ["", "both", "SOAK", "rehearsal"];
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(bytes(Tok1bBlock0Book.PROFILE_REQUIRED));
            this.profileOfExt(bad[i]);
        }
    }

    /// The ceremony book records its profile (genesis.keepProfile, core's book shape) and a
    /// soak book never carries one of the six; a FINAL book cannot be cut from this ceremony.
    function test_10j_theBookRecordsItsKeepProfile() public {
        if (!_ready()) return;
        DeployTok1bGenesis script = new DeployTok1bGenesis();
        string memory book = script.bookJson(deployer, run, Tok1bBlock0Book.PROFILE_SOAK);
        assertEq(vm.parseJsonString(book, ".genesis.keepProfile"), "soak");
        _assertCoreShape(book);
        // Owner round 8: the same 36-name book under final (soak == final).
        string memory fin = script.bookJson(deployer, run, Tok1bBlock0Book.PROFILE_FINAL);
        assertEq(vm.parseJsonString(fin, ".genesis.keepProfile"), "final");
        assertEq(vm.parseJsonKeys(fin, ".contracts").length, 36);
    }

    /// The deploy script reads TOK1B_KEEP_PROFILE (no default) and refuses a profile this
    /// ceremony cannot cut before anything is deployed.
    function test_10k_theScriptReadsTheKeepProfile() public {
        DeployTok1bGenesis script = new DeployTok1bGenesis();
        vm.setEnv("TOK1B_KEEP_PROFILE", "soak");
        assertEq(script.keepProfile(), Tok1bBlock0Book.PROFILE_SOAK);
        vm.setEnv("TOK1B_KEEP_PROFILE", "final");
        assertEq(script.keepProfile(), Tok1bBlock0Book.PROFILE_FINAL, "every name has a ceremony phase (round 8)");
        vm.setEnv("TOK1B_KEEP_PROFILE", "auto");
        vm.expectRevert(bytes(Tok1bBlock0Book.PROFILE_REQUIRED));
        script.keepProfile();
    }

    /// The GenesisCheck script reads the book's profile, names and addresses, and the code
    /// accounts of the allocation.
    function test_10l_theCheckScriptReadsTheBookAndTheCodeAccounts() public {
        Tok1bGenesisCheckScript s = new Tok1bGenesisCheckScript();
        string memory alloc = string.concat(
            '{"accounts":[{"address":"0x00000000000000000000000000000000000000a1","balance":"0x0","nonce":1,"code":"0x6080"},',
            '{"address":"0x00000000000000000000000000000000000000a2","balance":"0x2a","nonce":1},',
            '{"address":"0x00000000000000000000000000000000000000a3","balance":"0x0","nonce":1,"code":"0x"},',
            '{"address":"0x00000000000000000000000000000000000000a4","balance":"0x0","nonce":1,"code":"0x00"}]}'
        );
        address[] memory c = s.codeAccountsFrom(alloc);
        assertEq(c.length, 2, "only accounts with code");
        assertEq(c[0], address(0xa1));
        assertEq(c[1], address(0xa4));
        string memory book =
            '{"contracts":{"Treasury":"0x00000000000000000000000000000000000000b1","Burner":"0x00000000000000000000000000000000000000b2"},"genesis":{"keepProfile":"soak"}}';
        (uint8 profile, string[] memory n, address[] memory a) = s.keepFrom(book);
        assertEq(profile, Tok1bBlock0Book.PROFILE_SOAK);
        assertEq(n.length, 2);
        assertEq(a.length, 2);
        for (uint256 i; i < 2; ++i) {
            assertEq(vm.parseJsonAddress(book, string.concat(".contracts.", n[i])), a[i], n[i]);
        }
    }

    /// The GenesisCheck script reads EVERY ceremony address back from the book it checks: the 19
    /// core names, the Paymaster and all V060 / owner-round-8 names. One it does not read stays
    /// zero and fails `book.<name>` on the devnet (the 2026-12-09 re-cut dry run: the 11 round-8
    /// names were never read, so the on-devnet check could not pass).
    function test_10n_theCheckScriptReadsEveryBookAddress() public {
        if (!_ready()) return;
        string memory book = new DeployTok1bGenesis().bookJson(deployer, run, Tok1bBlock0Book.PROFILE_SOAK);
        Tok1bCeremony.Run memory r = new Tok1bGenesisCheckScript().runFrom(book);
        string[19] memory n = Tok1bCeremony.names();
        address[19] memory want = Tok1bCeremony.addresses(run);
        address[19] memory got = Tok1bCeremony.addresses(r);
        for (uint256 k; k < n.length; ++k) {
            assertEq(got[k], want[k], n[k]);
        }
        string[] memory vn = Tok1bCeremony.v060Names();
        address[] memory vw = Tok1bCeremony.v060Addresses(run);
        address[] memory vg = Tok1bCeremony.v060Addresses(r);
        assertEq(vg.length, vw.length);
        for (uint256 k; k < vn.length; ++k) {
            assertTrue(vw[k] != address(0), vn[k]);
            assertEq(vg[k], vw[k], vn[k]);
        }
        assertEq(r.paymaster, run.paymaster, "Paymaster");
    }

    /// GenesisCheck asserts the book equals the profile's list (owner round 8: the full list in the
    /// soak too), that no code account lies outside the book, the committed PQAccounts and the
    /// Arachnid factory, and the profile itself.
    function test_09l_genesisCheckAssertsTheKeepProfile() public {
        if (!_ready()) return;
        _clearPrecompileMocks();
        Tok1bCeremony.Params memory p = _params();
        Tok1bGenesisCheck c = new Tok1bGenesisCheck();
        Tok1bGenesisCheck.Input memory i = Tok1bGenesisCheck.Input({
            run: run,
            holders: p.holders,
            ceremonyDeployer: deployer,
            teamVestingStart: VEST_START,
            latestGm: BACKSTOP,
            checkBalances: false,
            funded: new address[](0),
            floorMin: FLOOR_SENTINEL,
            floorMax: FLOOR_SENTINEL * 2,
            membershipMode: 1,
            paymasterDeposit: PM_DEPOSIT,
            genesisTimestamp: uint64(block.timestamp),
            goTime: uint64(block.timestamp) + 1 hours,
            rootGrace: GRACE,
            bookInputs: _bookInputs(p),
            keepProfile: Tok1bBlock0Book.PROFILE_SOAK,
            bookNames: _bookNames(run),
            bookAddrs: _bookAddrs(run),
            codeAccounts: _codeAccounts(run)
        });
        Tok1bGenesisCheck.Result memory r = c.run(i);
        assertEq(r.failed, "", "the soak block 0");
        uint256 base = r.checks;
        // A soak book short of one round-8 contract: refused by the set check.
        uint256 m = i.bookNames.length - 1;
        string[] memory n = new string[](m);
        address[] memory a = new address[](m);
        uint256 w;
        for (uint256 k; k < i.bookNames.length; ++k) {
            if (keccak256(bytes(i.bookNames[k])) == keccak256("WorkAttestations")) continue;
            (n[w], a[w]) = (i.bookNames[k], i.bookAddrs[k]);
            ++w;
        }
        (i.bookNames, i.bookAddrs) = (n, a);
        r = c.run(i);
        assertTrue(vm.contains(r.failed, "keep.book"), r.failed);
        assertEq(r.checks, base, "the same checks run");
        // Code outside the book (an unbooked contract at any address): refused.
        (i.bookNames, i.bookAddrs) = (_bookNames(run), _bookAddrs(run));
        address[] memory code = _codeAccounts(run);
        address[] memory more = new address[](code.length + 1);
        for (uint256 k; k < code.length; ++k) more[k] = code[k];
        more[code.length] = _stand(42);
        i.codeAccounts = more;
        r = c.run(i);
        assertTrue(vm.contains(r.failed, "keep.codeAccounts"), r.failed);
        // The final profile on this book passes too (soak == final), a profile that is neither not.
        i.codeAccounts = code;
        i.keepProfile = Tok1bBlock0Book.PROFILE_FINAL;
        r = c.run(i);
        assertEq(r.failed, "", "soak == final");
        i.keepProfile = 0;
        r = c.run(i);
        assertTrue(vm.contains(r.failed, "keep.profile"), r.failed);
    }

    function _rootGraceEnv(string memory v) internal {
        vm.setEnv("DEPLOYER_ADDRESS", vm.toString(deployer));
        vm.setEnv("TOK1B_GAS_FUNDER", vm.toString(gasFunder));
        vm.setEnv("GENESIS_MAINNET_BACKSTOP_TIMESTAMP", "1830297599");
        vm.setEnv("TOK1B_INITIAL_ATTESTOR_CAP", "100");
        vm.setEnv("TOK1B_INITIAL_ATTESTOR_GOV_CAP_BPS", "3300");
        vm.setEnv("TOK1B_ROOT_GRACE_SECONDS", v);
    }

    /// Lead decision 2026-12-09: the soak book sets TOK1B_ROOT_GRACE_SECONDS = 3600; the deploy
    /// script refuses anything under 900 s and over the verifier's 1-day maximum before deploying.
    function test_10m_theScriptBoundsTheRootGrace() public {
        DeployTok1bGenesis script = new DeployTok1bGenesis();
        _rootGraceEnv("899");
        vm.expectRevert(bytes("TOK1B_ROOT_GRACE_SECONDS: at least 900 s and at most 86400 s (lead 2026-12-09)"));
        script.params();
        _rootGraceEnv("86401");
        vm.expectRevert(bytes("TOK1B_ROOT_GRACE_SECONDS: at least 900 s and at most 86400 s (lead 2026-12-09)"));
        script.params();
    }

    /// REVIEWER-GEN2 F1 (2026-12-10): the block-0 storage the ceremony writes from book inputs is
    /// checked for EQUALITY with the book, not only non-zero: WorkMarket's three bonds and the
    /// paymaster's sponsor key hash and per-op cap. Another book value fails exactly its item.
    function test_09q_genesisCheckAssertsTheBondsAndTheSponsorFromTheBook() public {
        if (!_ready()) return;
        _clearPrecompileMocks();
        Tok1bCeremony.Params memory p = _params();
        Tok1bGenesisCheck c = new Tok1bGenesisCheck();
        Tok1bGenesisCheck.Input memory i = Tok1bGenesisCheck.Input({
            run: run,
            holders: p.holders,
            ceremonyDeployer: deployer,
            teamVestingStart: VEST_START,
            latestGm: BACKSTOP,
            checkBalances: false,
            funded: new address[](0),
            floorMin: FLOOR_SENTINEL,
            floorMax: FLOOR_SENTINEL * 2,
            membershipMode: 1,
            paymasterDeposit: PM_DEPOSIT,
            genesisTimestamp: uint64(block.timestamp),
            goTime: uint64(block.timestamp) + 1 hours,
            rootGrace: GRACE,
            bookInputs: _bookInputs(p),
            keepProfile: Tok1bBlock0Book.PROFILE_SOAK,
            bookNames: _bookNames(run),
            bookAddrs: _bookAddrs(run),
            codeAccounts: _codeAccounts(run)
        });
        Tok1bGenesisCheck.Result memory r = c.run(i);
        assertEq(r.failed, "", "the book values pass");
        uint256 base = r.checks;
        i.bookInputs.wmDefaultCoordinatorBond += 1;
        _failsOnly(c, i, "round8.workMarket.defaultCoordinatorBond==book", base);
        i.bookInputs.wmDefaultCoordinatorBond -= 1;
        i.bookInputs.wmMinCoordinatorBond += 1;
        _failsOnly(c, i, "round8.workMarket.minCoordinatorBond==book", base);
        i.bookInputs.wmMinCoordinatorBond -= 1;
        i.bookInputs.wmMinJoinBond += 1;
        _failsOnly(c, i, "round8.workMarket.minJoinBond==book", base);
        i.bookInputs.wmMinJoinBond -= 1;
        i.bookInputs.paymasterSponsorPkHash = keccak256("another sponsor key");
        _failsOnly(c, i, "paymaster.sponsorPkHash==book", base);
        i.bookInputs.paymasterSponsorPkHash = p.paymasterSponsorPkHash;
        i.bookInputs.paymasterMaxCostPerOp += 1;
        _failsOnly(c, i, "paymaster.maxCostPerOp==book", base);
    }

    function _bookInputs(Tok1bCeremony.Params memory p) internal pure returns (Tok1bGenesisCheck.BookInputs memory) {
        return Tok1bGenesisCheck.BookInputs({
            wmDefaultCoordinatorBond: p.workMarketDefaultCoordinatorBond,
            wmMinCoordinatorBond: p.workMarketMinCoordinatorBond,
            wmMinJoinBond: p.workMarketMinJoinBond,
            paymasterSponsorPkHash: p.paymasterSponsorPkHash,
            paymasterMaxCostPerOp: p.paymasterMaxCostPerOp
        });
    }

    function _failsOnly(Tok1bGenesisCheck c, Tok1bGenesisCheck.Input memory i, string memory tag, uint256 base)
        internal
    {
        Tok1bGenesisCheck.Result memory r = c.run(i);
        assertEq(r.failed, tag, tag);
        assertEq(r.failures, 1, tag);
        assertEq(r.checks, base, "the same checks run");
    }

    /// REVIEWER-GEN2 nit: a WorkMarket bond above uint128 is refused, never truncated.
    function test_10o_theScriptRefusesABondAboveUint128() public {
        DeployTok1bGenesis script = new DeployTok1bGenesis();
        _rootGraceEnv("3600");
        vm.setEnv("TOK1B_STAKING_REWARD_PERIOD_SECONDS", "604800");
        vm.setEnv("TOK1B_TEAM_VESTING_START", "1830297600");
        vm.setEnv("TOK1B_MEMBERSHIP_MODE", "1");
        vm.setEnv("TOK1B_PAYMASTER_SPONSOR_PK_HASH", vm.toString(keccak256("test sponsor key")));
        vm.setEnv("TOK1B_PAYMASTER_MAX_COST_PER_OP", "1000000000000000000");
        vm.setEnv("TOK1B_PAYMASTER_GENESIS_DEPOSIT", "1000000000000000000");
        // Floor values only through the test sentinel (the repository floor tripwire refuses a literal).
        vm.setEnv("TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MIN", vm.toString(FLOOR_SENTINEL));
        vm.setEnv("TOK1B_EMISSION_TOPUP_TRIGGER_FLOOR_MAX", vm.toString(FLOOR_SENTINEL + FLOOR_SENTINEL));
        vm.setEnv("WORKMARKET_DEFAULT_COORDINATOR_BOND", "1000000000000000000000");
        vm.setEnv("WORKMARKET_MIN_COORDINATOR_BOND", "100000000000000000000");
        // 2^128: uint128(...) would truncate it to 0.
        vm.setEnv("WORKMARKET_MIN_JOIN_BOND", "340282366920938463463374607431768211456");
        vm.expectRevert(bytes("WORKMARKET_MIN_JOIN_BOND: above uint128"));
        script.params();
    }

    /// GenesisCheck asserts the verifier's rootGrace is the book's value (and within the bounds).
    function test_09p_genesisCheckAssertsTheRootGrace() public {
        if (!_ready()) return;
        _clearPrecompileMocks();
        Tok1bCeremony.Params memory p = _params();
        Tok1bGenesisCheck c = new Tok1bGenesisCheck();
        Tok1bGenesisCheck.Input memory i = Tok1bGenesisCheck.Input({
            run: run,
            holders: p.holders,
            ceremonyDeployer: deployer,
            teamVestingStart: VEST_START,
            latestGm: BACKSTOP,
            checkBalances: false,
            funded: new address[](0),
            floorMin: FLOOR_SENTINEL,
            floorMax: FLOOR_SENTINEL * 2,
            membershipMode: 1,
            paymasterDeposit: PM_DEPOSIT,
            genesisTimestamp: uint64(block.timestamp),
            goTime: uint64(block.timestamp) + 1 hours,
            rootGrace: GRACE,
            bookInputs: _bookInputs(p),
            keepProfile: Tok1bBlock0Book.PROFILE_SOAK,
            bookNames: _bookNames(run),
            bookAddrs: _bookAddrs(run),
            codeAccounts: _codeAccounts(run)
        });
        assertEq(c.run(i).failed, "");
        i.rootGrace = GRACE + 1;
        assertTrue(vm.contains(c.run(i).failed, "V2.rootGrace==book"), "another book value is refused");
    }

    /// The phase book refuses a ceremony that did not complete (an absent phase contract).
    function test_10a_thePhaseBookRefusesAnAbsentContract() public {
        DeployTok1bGenesis script = new DeployTok1bGenesis();
        Tok1bCeremony.Run memory empty;
        vm.expectRevert(bytes("book: AttestorRegistry is absent"));
        script.bookJson(deployer, empty, Tok1bBlock0Book.PROFILE_SOAK);
    }

    /// X22: never a zero address, never a contract off the keep list, never an address without code.
    function test_10b_theBookRefusesZeroOffListAndCodeless() public {
        DeployTok1bGenesis script = new DeployTok1bGenesis();
        string[] memory n = new string[](1);
        address[] memory a = new address[](1);
        n[0] = "Treasury";
        vm.expectRevert(bytes("book: zero address: Treasury"));
        script.canonicalBookJson(deployer, n, a, Tok1bBlock0Book.PROFILE_FINAL);
        a[0] = address(0xC0DE1E55);
        vm.expectRevert(bytes("book: no code: Treasury"));
        script.canonicalBookJson(deployer, n, a, Tok1bBlock0Book.PROFILE_FINAL);
        n[0] = "TreasuryGovernor";
        a[0] = _stand(1);
        vm.expectRevert(bytes("book: not on the block-0 keep list: TreasuryGovernor"));
        script.canonicalBookJson(deployer, n, a, Tok1bBlock0Book.PROFILE_FINAL);
        n[0] = "MembershipStakeVault";
        vm.expectRevert(bytes("book: not on the block-0 keep list: MembershipStakeVault"));
        script.canonicalBookJson(deployer, n, a, Tok1bBlock0Book.PROFILE_FINAL);
    }

    /// An absent contract is absent: a partial book carries exactly what it was given, in
    /// core's 40204.canonical.json shape, and no zero address anywhere.
    function test_10c_aPartialBookOmitsAbsentContracts() public {
        DeployTok1bGenesis script = new DeployTok1bGenesis();
        string[] memory n = new string[](2);
        address[] memory a = new address[](2);
        (n[0], a[0]) = ("ModelRegistry", _stand(2));
        (n[1], a[1]) = ("WorkMarket", _stand(3));
        string memory book = script.canonicalBookJson(deployer, n, a, Tok1bBlock0Book.PROFILE_FINAL);
        assertFalse(vm.contains(book, "0x0000000000000000000000000000000000000000"), "no zero address");
        string[] memory keys = vm.parseJsonKeys(book, ".contracts");
        assertEq(keys.length, 2, "only the contracts present");
        assertFalse(vm.keyExistsJson(book, ".contracts.InferenceRouter"), "InferenceRouter absent, not zero");
        assertEq(vm.parseJsonAddress(book, ".contracts.WorkMarket"), a[1]);
        _assertCoreShape(book);
    }

    /// The top-level keys are core's (src-tauri/addresses/40204.canonical.json); genesisHash is
    /// absent until N1-4 computes it.
    function _assertCoreShape(string memory book) internal view {
        string[] memory top = vm.parseJsonKeys(book, "$");
        string[7] memory allowed = ["chainId", "chainName", "deployer", "regenerator", "comment", "contracts", "genesis"];
        for (uint256 i; i < top.length; ++i) {
            bool ok;
            for (uint256 j; j < allowed.length && !ok; ++j) {
                ok = keccak256(bytes(top[i])) == keccak256(bytes(allowed[j]));
            }
            assertTrue(ok, string.concat("a key outside core's book shape: ", top[i]));
        }
        assertEq(vm.parseJsonUint(book, ".chainId"), block.chainid, "chainId");
        assertEq(vm.parseJsonAddress(book, ".deployer"), deployer, "deployer");
        assertEq(
            vm.parseJsonAddress(book, ".genesis.ArachnidDeterministicDeployer"), Tok1bCeremony.ARACHNID, "the factory"
        );
        assertFalse(vm.keyExistsJson(book, ".genesisHash"), "no genesis hash before N1-4");
    }

    /// The ceremony's book names every TOK1B block-0 contract at its CREATE2 address, none zero.
    function test_10d_theCeremonyBookHasEveryPhaseContract() public {
        if (!_ready()) return;
        DeployTok1bGenesis script = new DeployTok1bGenesis();
        string memory book = script.bookJson(deployer, run, Tok1bBlock0Book.PROFILE_SOAK);
        assertFalse(vm.contains(book, "0x0000000000000000000000000000000000000000"), "no zero address");
        string[19] memory n = Tok1bCeremony.names();
        address[19] memory a = Tok1bCeremony.addresses(run);
        for (uint256 i; i < n.length; ++i) {
            assertEq(vm.parseJsonAddress(book, string.concat(".contracts.", n[i])), a[i], n[i]);
        }
        assertFalse(vm.keyExistsJson(book, ".contracts.SemaphoreVerifier"), "no Semaphore verifier (ADR G1)");
        assertEq(vm.parseJsonKeys(book, ".contracts").length, 36, "the TOK1B set (19) + the V060 phase (17, owner round 8)");
        string[] memory vn = Tok1bCeremony.v060Names();
        address[] memory va = Tok1bCeremony.v060Addresses(run);
        for (uint256 i; i < vn.length; ++i) {
            assertEq(vm.parseJsonAddress(book, string.concat(".contracts.", vn[i])), va[i], vn[i]);
        }
        _assertCoreShape(book);
    }

    /// Lead decision D: EntryPoint v0.7's SenderCreator is the EntryPoint's CREATE at nonce 1, has
    /// code, and is the only child the ceremony leaves in block 0 (vm.computeCreateAddress agrees).
    function test_10f_theSenderCreatorIsTheEntryPointsFirstChild() public {
        if (!_ready()) return;
        address sc = Tok1bCeremony.senderCreatorOf(run.entryPoint);
        assertEq(sc, vm.computeCreateAddress(run.entryPoint, 1), "CREATE(EntryPoint, 1)");
        assertTrue(sc.code.length != 0, "the EntryPoint deployed it");
        assertEq(vm.getNonce(run.entryPoint), 2, "the EntryPoint created exactly one child");
        assertEq(vm.computeCreateAddress(run.entryPoint, 2).code.length, 0, "no second child");
    }

    /// The K3 holder file the dry run and the sitting feed DeployTok1bGenesis (public halves) is
    /// parsed into exactly the committed configs (the dry run found `.holders.length` is not a
    /// Foundry JSONPath).
    function test_10g_theScriptReadsTheHolderFile() public {
        DeployTok1bGenesis script = new DeployTok1bGenesis();
        Tok1bCeremony.Params memory p = _params();
        string memory json = "{\"holders\":[";
        for (uint256 i; i < p.holders.length; ++i) {
            PQAccount.Config memory c = p.holders[i].config;
            string memory o = "h";
            o = vm.serializeString(o, "label", p.holders[i].label);
            o = vm.serializeBytes32("h", "userSalt", p.holders[i].userSalt);
            o = vm.serializeBytes32("h", "signers", c.signers);
            o = vm.serializeAddress("h", "signerCosigners", c.signerCosigners);
            o = vm.serializeUint("h", "threshold", c.threshold);
            o = vm.serializeUint("h", "mode", uint256(c.mode));
            o = vm.serializeBytes32("h", "guardians", c.guardians);
            o = vm.serializeAddress("h", "guardianCosigners", c.guardianCosigners);
            o = vm.serializeUint("h", "guardianThreshold", c.guardianThreshold);
            o = vm.serializeUint("h", "recoveryDelay", c.recoveryDelay);
            json = string.concat(json, i == 0 ? "" : ",", o);
        }
        json = string.concat(json, "]}");
        Tok1bCeremony.Holder[] memory h = script.holdersFrom(json);
        assertEq(h.length, p.holders.length, "every holder");
        for (uint256 i; i < h.length; ++i) {
            assertEq(h[i].label, p.holders[i].label);
            assertEq(h[i].userSalt, p.holders[i].userSalt);
            assertEq(keccak256(abi.encode(h[i].config)), keccak256(abi.encode(p.holders[i].config)), h[i].label);
        }
    }

    /// The GenesisCheck script's funded list is every allocation account with a non-zero balance.
    function test_10h_theCheckScriptReadsTheFundedAccounts() public {
        Tok1bGenesisCheckScript s = new Tok1bGenesisCheckScript();
        string memory alloc = string.concat(
            '{"accounts":[{"address":"0x00000000000000000000000000000000000000a1","balance":"0x0","nonce":1},',
            '{"address":"0x00000000000000000000000000000000000000a2","balance":"0x2a","nonce":1},',
            '{"address":"0x000000000000000000000000000000c17a7ee001","balance":"0x19d971e4fe8401e74000000","nonce":0}]}'
        );
        address[] memory f = s.fundedFrom(alloc);
        assertEq(f.length, 2, "zero balances are not funded");
        assertEq(f[0], address(0xa2));
        assertEq(f[1], 0x000000000000000000000000000000c17a7eE001);
    }

    /// The script refuses any backstop but 1830297599 (2027-12-31T23:59:59Z).
    function test_10e_theScriptRefusesAnotherBackstop() public {
        DeployTok1bGenesis script = new DeployTok1bGenesis();
        vm.setEnv("DEPLOYER_ADDRESS", vm.toString(deployer));
        vm.setEnv("TOK1B_GUARDIAN", vm.toString(guardian));
        vm.setEnv("TOK1B_EMERGENCY", vm.toString(emergency));
        vm.setEnv("TOK1B_ORCHESTRATOR", vm.toString(orchestrator));
        vm.setEnv("TOK1B_GAS_FUNDER", vm.toString(gasFunder));
        vm.setEnv("GENESIS_MAINNET_BACKSTOP_TIMESTAMP", "1830211200");
        vm.expectRevert(
            bytes(
                "REQUIRED INPUT: GENESIS_MAINNET_BACKSTOP_TIMESTAMP must be 1830297599 (2027-12-31T23:59:59Z, lead decision 2026-11-30)"
            )
        );
        script.params();
    }

    // ───────────────────────────── 11: the block-0 keep list ─────────────────────────────

    function _strip(string memory genesisName) internal pure returns (string memory) {
        bytes memory b = bytes(genesisName);
        bytes memory prefix = bytes("Genesis.");
        require(b.length > prefix.length, "short");
        for (uint256 i; i < prefix.length; ++i) {
            require(b[i] == prefix[i], "no Genesis. prefix");
        }
        bytes memory out = new bytes(b.length - prefix.length);
        for (uint256 i; i < out.length; ++i) {
            out[i] = b[i + prefix.length];
        }
        return string(out);
    }

    /// Keep list = TOK1B (the ceremony phase, 19) + the V060GenesisSpec set +
    /// ModelRegistry + InferenceRouter (lead decision 08:04Z), read from the specs themselves.
    function test_11a_theKeepListIsTheLeadDecision() public pure {
        string[] memory k = Tok1bBlock0Book.keepList(Tok1bBlock0Book.PROFILE_FINAL);
        assertEq(k.length, 36, "19 TOK1B + 10 V060 + ModelRegistry + InferenceRouter + 5 round-8 dependencies (= core tok1b::KEEP_LIST)");
        string[5] memory r8 = ["GovernanceTimelock", "FederatedRoundLedger", "GuardianRecoveryModule", "OrganizationSBT", "AgentSBT"];
        for (uint256 i; i < r8.length; ++i) {
            assertTrue(Tok1bBlock0Book.isKept(r8[i], Tok1bBlock0Book.PROFILE_FINAL), r8[i]);
        }
        string[19] memory phase = Tok1bCeremony.names();
        for (uint256 i; i < phase.length; ++i) {
            assertTrue(Tok1bBlock0Book.isKept(phase[i], Tok1bBlock0Book.PROFILE_FINAL), phase[i]);
        }
        assertFalse(Tok1bBlock0Book.isKept("SemaphoreVerifier", Tok1bBlock0Book.PROFILE_FINAL), "ADR G1: no BN254 verifier in block 0");
        assertFalse(Tok1bBlock0Book.isKept("CitrateMembershipVerifier", Tok1bBlock0Book.PROFILE_FINAL), "ADR G1: the V1 (Semaphore) verifier is out");
        string[10] memory v = [
            _strip(V060GenesisSpec.WORK_MARKET),
            _strip(V060GenesisSpec.FL_ROUND_VERIFIER),
            _strip(V060GenesisSpec.TASK_VERIFIER),
            _strip(V060GenesisSpec.DATASET_REGISTRY),
            _strip(V060GovernanceSpec.PROVIDER_REGISTRY),
            _strip(V060GovernanceSpec.GUARDIAN_CANCELLER_V2),
            _strip(V060GenesisSpec.GUARDIAN_RECOVERY_V2),
            _strip(V060GenesisSpec.USAGE_RECEIPTS),
            _strip(V060GenesisSpec.ORG_BUDGETS),
            _strip(V060GenesisSpec.WORK_ATTESTATIONS)
        ];
        for (uint256 i; i < v.length; ++i) {
            assertTrue(Tok1bBlock0Book.isKept(v[i], Tok1bBlock0Book.PROFILE_FINAL), v[i]);
        }
        assertTrue(Tok1bBlock0Book.isKept("ModelRegistry", Tok1bBlock0Book.PROFILE_FINAL) && Tok1bBlock0Book.isKept("InferenceRouter", Tok1bBlock0Book.PROFILE_FINAL));
    }

    /// Post-genesis contracts and the legacy membership stake contracts are never in block 0.
    function test_11b_excludedAndLegacyContractsAreNotKept() public pure {
        string[15] memory out = [
            "TreasuryGovernor",
            "LoRAFactory",
            "IPFSIncentives",
            "ComputeMarketplace",
            "ComputePool",
            "ComputeVerifier",
            "ModelMarketplace",
            "NematocystSlashing",
            "X402Paywall",
            "BulkComputeGateway",
            "CitrateMemberSBT",
            "MemberBond",
            "MembershipStakeVault",
            "MembershipStakeVaultImpl",
            "ValidatorRegistry"
        ];
        for (uint256 i; i < out.length; ++i) {
            assertFalse(Tok1bBlock0Book.isKept(out[i], Tok1bBlock0Book.PROFILE_FINAL), out[i]);
        }
    }

    function _fullSet() internal returns (string[] memory n, address[] memory a) {
        n = Tok1bBlock0Book.keepList(Tok1bBlock0Book.PROFILE_FINAL);
        a = new address[](n.length);
        for (uint256 i; i < n.length; ++i) {
            a[i] = _stand(100 + i);
        }
    }

    /// GenesisCheck equality: the block-0 code set == the keep list, exactly.
    function test_11c_theCodeSetMustEqualTheKeepList() public {
        (string[] memory n, address[] memory a) = _fullSet();
        assertEq(Tok1bBlock0Book.checkCodeSet(n, a, Tok1bBlock0Book.PROFILE_FINAL), "", "the full keep list passes");
        // one missing
        string[] memory n2 = new string[](n.length - 1);
        address[] memory a2 = new address[](n.length - 1);
        for (uint256 i; i < n2.length; ++i) {
            (n2[i], a2[i]) = (n[i], a[i]);
        }
        assertEq(Tok1bBlock0Book.checkCodeSet(n2, a2, Tok1bBlock0Book.PROFILE_FINAL), "missing from block 0: AgentSBT"); // the last keep-list name (round 8)
        // one extra
        string[] memory n3 = new string[](n.length + 1);
        address[] memory a3 = new address[](n.length + 1);
        for (uint256 i; i < n.length; ++i) {
            (n3[i], a3[i]) = (n[i], a[i]);
        }
        (n3[n.length], a3[n.length]) = ("TreasuryGovernor", _stand(999));
        assertEq(Tok1bBlock0Book.checkCodeSet(n3, a3, Tok1bBlock0Book.PROFILE_FINAL), "not on the block-0 keep list: TreasuryGovernor");
        // a zero address
        address keep = a[5];
        a[5] = address(0);
        assertEq(Tok1bBlock0Book.checkCodeSet(n, a, Tok1bBlock0Book.PROFILE_FINAL), string.concat("zero address: ", n[5]));
        // one address for two names
        a[5] = a[4];
        assertEq(Tok1bBlock0Book.checkCodeSet(n, a, Tok1bBlock0Book.PROFILE_FINAL), string.concat("one address for two names: ", n[5]));
        a[5] = keep;
        assertEq(Tok1bBlock0Book.checkCodeSet(n, a, Tok1bBlock0Book.PROFILE_FINAL), "", "restored");
    }

    /// GenesisCheck: no code account outside the book except the Arachnid factory (an anvil
    /// Prague dump's system predeploys are refused).
    function test_11d_noCodeAccountOutsideTheBook() public {
        (, address[] memory a) = _fullSet();
        address[] memory code = new address[](a.length + 1);
        for (uint256 i; i < a.length; ++i) {
            code[i] = a[i];
        }
        code[a.length] = Tok1bBlock0Book.ARACHNID;
        assertEq(Tok1bBlock0Book.checkCodeAccounts(code, a), "", "book + factory pass");
        code[a.length] = EIP2935;
        assertEq(
            Tok1bBlock0Book.checkCodeAccounts(code, a),
            "a code account that is not in the book: 0x0000f90827f1c53a10cb7a02335b175320002935"
        );
    }

    /// The ceremony's real addresses plus the other phases pass the equality check.
    function test_11e_theCeremonyPhaseFitsTheKeepList() public {
        if (!_ready()) return;
        (string[] memory n, address[] memory a) = _fullSet();
        string[19] memory phase = Tok1bCeremony.names();
        address[19] memory pa = Tok1bCeremony.addresses(run);
        for (uint256 i; i < phase.length; ++i) {
            assertEq(n[i], phase[i], "the keep list starts with the ceremony phase, in order");
            a[i] = pa[i];
        }
        assertEq(Tok1bBlock0Book.checkCodeSet(n, a, Tok1bBlock0Book.PROFILE_FINAL), "");
    }
}
