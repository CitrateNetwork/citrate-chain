// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AttestorRegistry} from "../../src/identity/AttestorRegistry.sol";
import {MemberSBTv2} from "../../src/identity/MemberSBTv2.sol";
import {CitrateMembershipVerifier} from "../../src/identity/zk/CitrateMembershipVerifier.sol";
import {ValidatorRegistryV2} from "../../src/consensus/ValidatorRegistryV2.sol";
import {NodeGrantPool} from "../../src/econ/NodeGrantPool.sol";
import {Treasury} from "../../src/econ/Treasury.sol";
import {SbtGovernor} from "../../src/governance/SbtGovernor.sol";
import {PrivilegedSunset} from "../../src/governance/PrivilegedSunset.sol";
import {EmergencyPause} from "../../src/governance/EmergencyPause.sol";
import {Burner} from "../../src/lib/Burner.sol";

/// @title Tok1bCeremony: the TOK1B block-0 deployment, the ONE reference path (GEN-S1 N1-3)
/// @notice Lead decision BLOCK-0 DEPLOY METHOD (2026-11-30): every block-0 contract deploys by
///         CREATE2 through the Arachnid factory (0x4e59…956C) with its REAL init code, salt
///         keccak256("citrate.v2." ++ name). No constructor takes a contract deployed after it;
///         every cyclic link is set by a one-shot `bind*` callable only by the immutable
///         `ceremonyDeployer`, then `seal()` removes the deployer's power for good. Nothing is
///         gated on the block number: the ceremony runs on a devnet whose state is dumped into
///         block 0.
///
///         The target shapes below are the interface posted in codex LOG.md ("TOK1B INTERFACE
///         BLOCK-0 BIND/SEAL"). Binds and seals go through low-level calls, so this compiles
///         against the PR heads before the authors land the interface: a missing piece is
///         reported by name in `Run.failure` (the integration test fails with it), never
///         skipped. The address book is computed from the init codes (`book`), never predicted
///         from nonces.
///
///         The deployer must be the account that calls the factory and every bind/seal (the
///         ceremony script's broadcaster; the integration test pranks it).
library Tok1bCeremony {
    address internal constant ARACHNID = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    string internal constant SALT_VERSION = "citrate.v2.";

    /// Ceremony values. Ceremony inputs and generated constants in the real run; the
    /// integration test passes harness values.
    struct Params {
        address ceremonyDeployer;
        address guardian;
        address emergency;
        address orchestrator;
        uint64 latestGm; // G1-3 backstop (owner 05:20Z: 2027-12-31T23:59:59Z)
        uint32 mintEpochSeconds;
        uint32 maxMintCap;
        uint16 maxGovCapBps;
        AttestorRegistry.InitialAttestor[] initialAttestors;
        address semaphoreVerifier; // deployed by the caller's verifier step (its own profile)
        uint64 rootGrace;
        uint64 revocationLimit;
        uint64 votingPeriod;
        uint64 revealPeriod;
        uint64 timelockDelay;
        uint64 executionWindow;
        uint16 quorumBps;
        uint64 treasuryDelay;
        uint256 grantGrains;
        uint64 unbondingSeconds;
        uint64 evidenceWindowSeconds;
    }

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
        address emergencyPause;
        string failure; // empty when every step succeeded
    }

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

    function attestorsInit(Params memory p, address sunset_) internal pure returns (bytes memory) {
        // Config without governor and minter (both bound): (guardian, sunset, epoch, cap, govCap),
        // then the ceremony deployer and the initial attestors.
        return abi.encodePacked(
            type(AttestorRegistry).creationCode,
            abi.encode(
                p.guardian,
                sunset_,
                p.mintEpochSeconds,
                p.maxMintCap,
                p.maxGovCapBps,
                p.ceremonyDeployer,
                p.initialAttestors
            )
        );
    }

    function verifierInit(Params memory p, address attestors_) internal pure returns (bytes memory) {
        return abi.encodePacked(
            type(CitrateMembershipVerifier).creationCode, abi.encode(p.semaphoreVerifier, attestors_, p.rootGrace)
        );
    }

    function registryInit(Params memory p, address attestors_) internal pure returns (bytes memory) {
        return abi.encodePacked(type(ValidatorRegistryV2).creationCode, abi.encode(p.ceremonyDeployer, attestors_));
    }

    function sbtInit(Params memory p, address attestors_, address verifier_) internal pure returns (bytes memory) {
        return abi.encodePacked(
            type(MemberSBTv2).creationCode, abi.encode(attestors_, verifier_, p.revocationLimit, p.ceremonyDeployer)
        );
    }

    function governorInit(Params memory p, address sbt_, address sunset_) internal pure returns (bytes memory) {
        return abi.encodePacked(
            type(SbtGovernor).creationCode,
            abi.encode(
                sbt_, p.votingPeriod, p.revealPeriod, p.timelockDelay, p.executionWindow, p.quorumBps, p.guardian, sunset_
            )
        );
    }

    function treasuryInit(Params memory p, address governor_, address sunset_) internal pure returns (bytes memory) {
        return abi.encodePacked(
            type(Treasury).creationCode, abi.encode(governor_, governor_, p.guardian, sunset_, p.treasuryDelay)
        );
    }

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
                p.grantGrains,
                p.unbondingSeconds,
                p.evidenceWindowSeconds
            )
        );
    }

    function pauseInit(Params memory p, address sunset_, address[] memory targets) internal pure returns (bytes memory) {
        return abi.encodePacked(type(EmergencyPause).creationCode, abi.encode(p.emergency, sunset_, p.guardian, targets));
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

    /// Deploy, bind, seal. Stops at the first failing step and names it in `failure`.
    function run(Params memory p) internal returns (Run memory r) {
        r.sunset = _deploy(
            r,
            "Genesis.PrivilegedSunset",
            sunsetInit(p),
            "PrivilegedSunset(ceremonyDeployer, latestGm) (TOK-GOV-B #519)"
        );
        r.attestors = _deploy(
            r,
            "Genesis.AttestorRegistry",
            attestorsInit(p, r.sunset),
            "AttestorRegistry((guardian, sunset, epoch, cap, govCap), ceremonyDeployer, initial) with governor and KYC minter by bind (TOK-ID2 #521)"
        );
        r.membershipVerifier = _deploy(
            r, "Genesis.CitrateMembershipVerifier", verifierInit(p, r.attestors), "CitrateMembershipVerifier (TOK-ZK #525)"
        );
        r.validatorRegistry = _deploy(
            r,
            "Genesis.ValidatorRegistryV2",
            registryInit(p, r.attestors),
            "ValidatorRegistryV2(ceremonyDeployer, attestors) with sbt, freshness and grant pool by bind (TOK-CONS #524)"
        );
        r.memberSbt = _deploy(
            r,
            "Genesis.MemberSBTv2",
            sbtInit(p, r.attestors, r.membershipVerifier),
            "MemberSBTv2(registry, verifier, revocationLimit, ceremonyDeployer) with slasher and governance by bind (TOK-ID2 #530)"
        );
        r.governor = _deploy(
            r,
            "Genesis.SbtGovernor",
            governorInit(p, r.memberSbt, r.sunset),
            "SbtGovernor(electorate, ..., sunset) without the activator check at construction (TOK-GOV-B #514/#519)"
        );
        r.treasury =
            _deploy(r, "Genesis.Treasury", treasuryInit(p, r.governor, r.sunset), "Treasury (TOK-ECON2 #543)");
        r.burner = _deploy(r, "Genesis.Burner", type(Burner).creationCode, "Burner");
        r.grantPool = _deploy(
            r,
            "Genesis.NodeGrantPool",
            grantPoolInit(p, r.governor, r.validatorRegistry, r.treasury, r.memberSbt, r.burner),
            "NodeGrantPool (TOK-ECON2 #528)"
        );

        _bind(r, r.sunset, abi.encodeWithSignature("bindActivator(address)", r.governor), "PrivilegedSunset.bindActivator(governor) (TOK-GOV-B #519)");
        _bind(r, r.attestors, abi.encodeWithSignature("bindGovernor(address)", r.governor), "AttestorRegistry.bindGovernor(governor) (TOK-ID2 #521)");
        _bind(r, r.attestors, abi.encodeWithSignature("bindKycMinter(address)", r.memberSbt), "AttestorRegistry.bindKycMinter(memberSbt) (TOK-ID2 #521)");
        _bind(r, r.memberSbt, abi.encodeWithSignature("bindSlasher(address)", r.validatorRegistry), "MemberSBTv2.bindSlasher(validatorRegistry) (TOK-ID2 #530)");
        _bind(r, r.memberSbt, abi.encodeWithSignature("bindGovernance(address)", r.governor), "MemberSBTv2.bindGovernance(governor) (TOK-ID2 #530)");
        _bind(r, r.validatorRegistry, abi.encodeWithSignature("bindMemberSbt(address)", r.memberSbt), "ValidatorRegistryV2.bindMemberSbt(memberSbt) without a block-number check (TOK-CONS #524)");
        _bind(r, r.validatorRegistry, abi.encodeWithSignature("bindGrantPool(address)", r.grantPool), "ValidatorRegistryV2.bindGrantPool(grantPool) (TOK-CONS #524)");

        if (bytes(r.failure).length == 0) {
            address[] memory named = new address[](4);
            (named[0], named[1], named[2], named[3]) = (r.grantPool, r.treasury, r.validatorRegistry, r.memberSbt);
            r.emergencyPause =
                _deploy(r, "Genesis.EmergencyPause", pauseInit(p, r.sunset, named), "EmergencyPause (TOK-GOV-B #519)");
        }

        _bind(r, r.sunset, abi.encodeWithSignature("seal()"), "PrivilegedSunset.seal() (TOK-GOV-B #519)");
        _bind(r, r.attestors, abi.encodeWithSignature("seal()"), "AttestorRegistry.seal() (TOK-ID2 #521)");
        _bind(r, r.memberSbt, abi.encodeWithSignature("seal()"), "MemberSBTv2.seal() (TOK-ID2 #530)");
        _bind(r, r.validatorRegistry, abi.encodeWithSignature("seal()"), "ValidatorRegistryV2.seal() (TOK-CONS #524)");
    }

    /// The block-0 contracts this ceremony deploys, by book name (X22 shape is applied by the
    /// book writer; an absent contract is never written as the zero address).
    function names() internal pure returns (string[10] memory n) {
        n = [
            "PrivilegedSunset",
            "AttestorRegistry",
            "CitrateMembershipVerifier",
            "ValidatorRegistryV2",
            "MemberSBTv2",
            "SbtGovernor",
            "Treasury",
            "Burner",
            "NodeGrantPool",
            "EmergencyPause"
        ];
    }

    function addresses(Run memory r) internal pure returns (address[10] memory a) {
        a = [
            r.sunset,
            r.attestors,
            r.membershipVerifier,
            r.validatorRegistry,
            r.memberSbt,
            r.governor,
            r.treasury,
            r.burner,
            r.grantPool,
            r.emergencyPause
        ];
    }
}
