// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation as AaUserOp} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {PQAccount} from "../../../src/aa/pq/PQAccount.sol";
import {PQAccountFactory} from "../../../src/aa/pq/PQAccountFactory.sol";
import {MLDSA65} from "../../../src/aa/pq/MLDSA65.sol";
import {MLDSA65TestOracle, PQTestKeys} from "./PQTestKeys.sol";

/// Attacker handler. It holds (a) the ECDSA co-signer key, (b) separately, the
/// account's ML-DSA signer key (a stolen PQ half), and (c) the ML-DSA keys of the FULL
/// guardian threshold but none of the guardians' classical halves (D1: guardians
/// sign hybrid). It never holds both halves of anything. Every path it can reach,
/// including re-initialisation, must leave funds and configuration unchanged.
contract PQAttacker is Test {
    EntryPoint public ep;
    PQAccount public acct;
    uint256 public cosignerPk;
    uint256 public guardianSeed;

    constructor(EntryPoint ep_, PQAccount acct_, uint256 cosignerPk_, uint256 guardianSeed_) {
        (ep, acct, cosignerPk, guardianSeed) = (ep_, acct_, cosignerPk_, guardianSeed_);
    }

    function _op(bytes memory callData) internal view returns (AaUserOp memory op) {
        op.sender = address(acct);
        op.nonce = ep.getNonce(address(acct), 0);
        op.callData = callData;
        op.accountGasLimits = bytes32((uint256(2_000_000) << 128) | uint256(500_000));
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(1 gwei));
    }

    /// A drain UserOp carrying a valid co-signer ECDSA signature plus a PQ
    /// signature from a key that is not the account's (or none at all).
    function drainWithEcdsa(uint256 foreignSeed, bool includePq) external {
        AaUserOp memory op = _op(abi.encodeCall(PQAccount.execute, (address(this), 1 ether, "")));
        bytes32 h = ep.getUserOpHash(op);
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(cosignerPk, keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", h)));
        PQAccount.PQSig[] memory pq = new PQAccount.PQSig[](includePq ? 1 : 0);
        if (includePq) {
            uint256 seed = 1000 + (foreignSeed % 1000);
            pq[0] = PQAccount.PQSig(0, PQTestKeys.pk(seed), PQTestKeys.sign(seed, "citrate-pq-account/v1/userop", h));
        }
        bytes[] memory ec = new bytes[](pq.length == 0 ? 1 : pq.length);
        ec[0] = abi.encodePacked(r, s, v);
        op.signature = abi.encode(pq, ec);
        AaUserOp[] memory ops = new AaUserOp[](1);
        ops[0] = op;
        vm.prank(address(this), address(this));
        try ep.handleOps(ops, payable(address(this))) {} catch {}
    }

    /// Raw junk as the signature.
    function drainWithJunk(bytes calldata junk) external {
        AaUserOp memory op = _op(abi.encodeCall(PQAccount.execute, (address(this), 1 ether, "")));
        op.signature = junk;
        AaUserOp[] memory ops = new AaUserOp[](1);
        ops[0] = op;
        vm.prank(address(this), address(this));
        try ep.handleOps(ops, payable(address(this))) {} catch {}
    }

    /// Recovery with one guardian signature (threshold is 2).
    function recoverWithOneGuardian(uint256 newSeed) external {
        PQAccount.Config memory n;
        n.signers = new bytes32[](1);
        n.signers[0] = PQTestKeys.pkHash(5000 + (newSeed % 1000));
        n.threshold = 1;
        n.mode = PQAccount.Mode.HYBRID;
        n.signerCosigners = new address[](1);
        n.signerCosigners[0] = address(this);
        bytes32 d = acct.recoveryDigest(acct.configHash(n));
        PQAccount.PQSig[] memory g = new PQAccount.PQSig[](1);
        g[0] = PQAccount.PQSig(
            0, PQTestKeys.pk(guardianSeed), PQTestKeys.sign(guardianSeed, "citrate-pq-account/v1/recovery", d)
        );
        // Index 0 may not be this guardian's slot; both cases must fail.
        try acct.initiateRecovery(n, g, new bytes[](1)) {} catch {}
        g[0].index = 1;
        try acct.initiateRecovery(n, g, new bytes[](1)) {} catch {}
    }

    /// Direct calls to self-only and EntryPoint-only entry points.
    function directCalls(uint256 x) external {
        PQAccount.Config memory n;
        n.signers = new bytes32[](1);
        n.signers[0] = bytes32(x | 1);
        n.threshold = 1;
        try acct.rotate(n) {} catch {}
        try acct.execute(address(this), 1 ether, "") {} catch {}
        try acct.cancelRecovery() {} catch {}
        try acct.finalizeRecovery(n) {} catch {}
    }

    /// A stolen ML-DSA signer key plus the attacker's own ECDSA key (not the co-signer).
    function drainWithStolenMldsa(uint256 attackerKey) external {
        AaUserOp memory op = _op(abi.encodeCall(PQAccount.execute, (address(this), 1 ether, "")));
        bytes32 h = ep.getUserOpHash(op);
        uint256 k = attackerKey % 1000 + 7;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(k, keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", h)));
        PQAccount.PQSig[] memory pq = new PQAccount.PQSig[](1);
        pq[0] = PQAccount.PQSig(0, PQTestKeys.pk(1), PQTestKeys.sign(1, "citrate-pq-account/v1/userop", h));
        bytes[] memory ec = new bytes[](pq.length == 0 ? 1 : pq.length);
        ec[0] = abi.encodePacked(r, s, v);
        op.signature = abi.encode(pq, ec);
        AaUserOp[] memory ops = new AaUserOp[](1);
        ops[0] = op;
        vm.prank(address(this), address(this));
        try ep.handleOps(ops, payable(address(this))) {} catch {}
    }

    /// The full guardian ML-DSA threshold with classical halves from the wrong keys.
    function recoverWithGuardianMldsaOnly(uint256 newSeed, uint256 attackerKey) external {
        PQAccount.Config memory n;
        n.signers = new bytes32[](1);
        n.signers[0] = PQTestKeys.pkHash(5000 + (newSeed % 1000));
        n.threshold = 1;
        n.mode = PQAccount.Mode.HYBRID;
        n.signerCosigners = new address[](1);
        n.signerCosigners[0] = address(this);
        bytes32 d = acct.recoveryDigest(acct.configHash(n));
        bytes32[] memory gs = acct.guardians();
        PQAccount.PQSig[] memory g = new PQAccount.PQSig[](2);
        bytes[] memory ec = new bytes[](2);
        for (uint256 i = 0; i < 2; ++i) {
            uint256 seed = PQTestKeys.pkHash(21) == gs[i] ? 21 : 22;
            g[i] = PQAccount.PQSig(
                uint8(i), PQTestKeys.pk(seed), PQTestKeys.sign(seed, "citrate-pq-account/v1/recovery", d)
            );
            (uint8 v, bytes32 r, bytes32 s) =
                vm.sign(attackerKey % 1000 + 11 + i, keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", d)));
            ec[i] = abi.encodePacked(r, s, v);
        }
        try acct.initiateRecovery(n, g, ec) {} catch {}
        try acct.initiateRecovery(n, g, new bytes[](2)) {} catch {}
    }

    /// Re-initialisation of the live clone with an attacker config.
    function reinitialize(uint256 x) external {
        PQAccount.Config memory n;
        n.signers = new bytes32[](1);
        n.signers[0] = bytes32(x | 1);
        n.threshold = 1;
        try acct.initialize(n) {} catch {}
    }

    receive() external payable {}
}

contract PQAccountInvariantTest is Test {
    EntryPoint internal ep;
    PQAccount internal acct;
    PQAttacker internal attacker;
    bytes32 internal initialHash;
    uint256 internal constant FUNDS = 100 ether;

    function setUp() public {
        vm.etch(MLDSA65.PRECOMPILE, address(new MLDSA65TestOracle()).code);
        ep = new EntryPoint();
        PQAccount impl = new PQAccount(address(ep));
        PQAccountFactory factory = new PQAccountFactory(impl);

        uint256 cosignerPk = 0xC0C0;
        PQAccount.Config memory c;
        c.signers = new bytes32[](1);
        c.signers[0] = PQTestKeys.pkHash(1);
        c.threshold = 1;
        c.mode = PQAccount.Mode.HYBRID;
        c.signerCosigners = new address[](1);
        c.signerCosigners[0] = vm.addr(cosignerPk);
        bytes32 g1 = PQTestKeys.pkHash(21);
        bytes32 g2 = PQTestKeys.pkHash(22);
        c.guardians = new bytes32[](2);
        (c.guardians[0], c.guardians[1]) = g1 < g2 ? (g1, g2) : (g2, g1);
        c.guardianThreshold = 2;
        c.recoveryDelay = 14 days;
        c.guardianCosigners = new address[](2);
        (c.guardianCosigners[0], c.guardianCosigners[1]) = (vm.addr(0x6A1), vm.addr(0x6A2));

        acct = factory.createAccount(c, 0);
        vm.deal(address(acct), FUNDS);
        initialHash = acct.currentConfigHash();
        attacker = new PQAttacker(ep, acct, cosignerPk, 21);
        targetContract(address(attacker));
    }

    /// The classical co-signer key and a sub-threshold guardian cannot move
    /// funds, change the config or start a recovery.
    function invariant_funds_and_config_hold() public view {
        assertEq(address(acct).balance, FUNDS, "funds moved");
        assertEq(acct.currentConfigHash(), initialHash, "config changed");
        assertEq(acct.pendingRecoveryHash(), bytes32(0), "recovery started");
        assertEq(acct.configNonce(), 1, "nonce moved");
    }
}
