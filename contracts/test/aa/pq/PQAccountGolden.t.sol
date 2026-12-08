// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation as AaUserOp} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {LibClone} from "../../../lib/kernel/lib/solady/src/utils/LibClone.sol";
import {PQAccount} from "../../../src/aa/pq/PQAccount.sol";
import {PQAccountFactory} from "../../../src/aa/pq/PQAccountFactory.sol";

/// Cross-implementation goldens: wallet-core (`wallet-core/tests/pq_account_golden.rs`)
/// asserts the same constants, so the contract and the wallet cannot drift on the
/// config hash, factory address, UserOp hash, ERC-1271 / recovery digests or the
/// signature encoding.
contract PQAccountGoldenTest is Test {
    function _cfg() internal pure returns (PQAccount.Config memory c) {
        c.signers = new bytes32[](2);
        c.signers[0] = bytes32(uint256(0x1111111111111111111111111111111111111111111111111111111111111111));
        c.signers[1] = bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222));
        c.threshold = 2;
        c.mode = PQAccount.Mode.HYBRID;
        c.signerCosigners = new address[](2);
        c.signerCosigners[0] = address(0x000000000000000000000000000000000000c051);
        c.signerCosigners[1] = address(0x000000000000000000000000000000000000c052);
        c.guardians = new bytes32[](2);
        c.guardians[0] = bytes32(uint256(0x3333333333333333333333333333333333333333333333333333333333333333));
        c.guardians[1] = bytes32(uint256(0x4444444444444444444444444444444444444444444444444444444444444444));
        c.guardianCosigners = new address[](2);
        c.guardianCosigners[0] = address(0x0000000000000000000000000000000000006A01);
        c.guardianCosigners[1] = address(0x0000000000000000000000000000000000006A02);
        c.guardianThreshold = 2;
        c.recoveryDelay = 14 days;
    }

    address internal constant IMPL = 0x1111111111111111111111111111111111111111;
    address internal constant FACTORY = 0xFac7000000000000000000000000000000000001;
    address internal constant ACCOUNT = 0xAcc0000000000000000000000000000000000001;
    address internal constant EP = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    bytes32 internal constant USER_SALT = bytes32(uint256(1));
    uint256 internal constant CHAIN = 40204;

    function test_goldens() public {
        vm.chainId(CHAIN);
        PQAccount impl = new PQAccount(address(0xE9));
        bytes32 ch = impl.configHash(_cfg());
        bytes32 salt = keccak256(abi.encodePacked(ch, USER_SALT));
        address predicted = LibClone.predictDeterministicAddress(IMPL, salt, FACTORY);

        // ERC-1271 and recovery digests are computed by the account at ACCOUNT.
        vm.etch(ACCOUNT, address(impl).code);
        bytes32 d1271 = PQAccount(payable(ACCOUNT)).erc1271Digest(keccak256("hello"));
        bytes32 dRec = PQAccount(payable(ACCOUNT)).recoveryDigest(ch); // configNonce 0 in fresh storage

        // UserOp hash by the real EntryPoint v0.7 runtime at the canonical address.
        vm.etch(EP, address(new EntryPoint()).code);
        AaUserOp memory op;
        op.sender = ACCOUNT;
        op.nonce = 5;
        op.initCode = hex"aabb";
        op.callData = hex"b61d27f6";
        op.accountGasLimits = bytes32((uint256(2_000_000) << 128) | uint256(500_000));
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(2 gwei));
        op.paymasterAndData = hex"";
        bytes32 uoh = EntryPoint(payable(EP)).getUserOpHash(op);

        // Signature encoding with short parts (the encoder is length-generic).
        PQAccount.PQSig[] memory parts = new PQAccount.PQSig[](2);
        parts[0] = PQAccount.PQSig(0, hex"01020304", hex"0a0b");
        parts[1] = PQAccount.PQSig(1, new bytes(33), hex"ff");
        bytes[] memory ecs = new bytes[](2);
        (ecs[0], ecs[1]) = (hex"c0c0c0", hex"d1");
        bytes memory enc = abi.encode(parts, ecs);

        assertEq(enc.length, 864, "signature encoding length");
        assertEq(ch, GOLDEN_CONFIG_HASH, "configHash");
        assertEq(predicted, GOLDEN_ADDRESS, "factory address");
        assertEq(d1271, GOLDEN_1271, "erc1271Digest");
        assertEq(dRec, GOLDEN_RECOVERY, "recoveryDigest");
        assertEq(uoh, GOLDEN_USEROP, "getUserOpHash");
        assertEq(keccak256(enc), GOLDEN_SIG_ENC, "signature encoding");
    }

    /// Storage layout golden: the words `initialize(cfg)` leaves in a factory clone. wallet-core
    /// `expected_genesis_storage` (used by the TOK1B genesis holder check) asserts the same words,
    /// so a layout change in PQAccount cannot pass the block-0 check unnoticed.
    function test_storage_layout_golden() public {
        PQAccount impl = new PQAccount(address(0xE9));
        PQAccountFactory f = new PQAccountFactory(impl);
        PQAccount.Config memory c = _cfg();
        address a = address(f.createAccount(c, USER_SALT));
        // Dynamic arrays: length at the slot, elements at keccak256(slot) + i.
        bytes32[4] memory bases = [bytes32(uint256(0)), bytes32(uint256(2)), bytes32(uint256(3)), bytes32(uint256(4))];
        for (uint256 k = 0; k < 4; ++k) {
            assertEq(vm.load(a, bases[k]), bytes32(uint256(2)), "array length");
        }
        bytes32 e0 = keccak256(abi.encode(uint256(0)));
        bytes32 e2 = keccak256(abi.encode(uint256(2)));
        bytes32 e3 = keccak256(abi.encode(uint256(3)));
        bytes32 e4 = keccak256(abi.encode(uint256(4)));
        for (uint256 i = 0; i < 2; ++i) {
            assertEq(vm.load(a, bytes32(uint256(e0) + i)), c.signers[i], "signer");
            assertEq(vm.load(a, bytes32(uint256(e2) + i)), bytes32(uint256(uint160(c.signerCosigners[i]))), "signer co");
            assertEq(vm.load(a, bytes32(uint256(e3) + i)), c.guardians[i], "guardian");
            assertEq(vm.load(a, bytes32(uint256(e4) + i)), bytes32(uint256(uint160(c.guardianCosigners[i]))), "guardian co");
        }
        assertEq(vm.load(a, bytes32(uint256(1))), GOLDEN_SLOT1, "slot 1: threshold | mode");
        assertEq(vm.load(a, bytes32(uint256(5))), GOLDEN_SLOT5, "slot 5: gThreshold | delay | nonce | init");
        assertEq(vm.load(a, bytes32(uint256(6))), bytes32(0), "pendingRecoveryHash");
        assertEq(vm.load(a, bytes32(uint256(7))), bytes32(0), "recoveryExecuteAfter");
    }

    /// threshold 2 (byte 0) | mode HYBRID (byte 1).
    bytes32 internal constant GOLDEN_SLOT1 = bytes32(uint256(0x0102));
    /// guardianThreshold 2 (byte 0) | recoveryDelay 14 d (bytes 1..5) | configNonce 1 (bytes 5..13)
    /// | _initialized (byte 13).
    bytes32 internal constant GOLDEN_SLOT5 = bytes32(uint256(0x100000000000000010012750002));

    // wallet-core asserts the same values (wallet-core/tests/pq_account_golden.rs).
    bytes32 internal constant GOLDEN_CONFIG_HASH = 0x99815600fe3815718a957b2c2ca12d8af08ef684cc9322a4c152cb2540975c8b;
    address internal constant GOLDEN_ADDRESS = 0x5aD411c52aF440461aDC66C13078aFb6801Ba843;
    bytes32 internal constant GOLDEN_1271 = 0xa3665ec1bc9b62c7b0fe5e71dcf84cf95bbf694131ce0a3ba0efc0e5348da15b;
    bytes32 internal constant GOLDEN_RECOVERY = 0xe27001220f184c8a2ea08d07d7c0680513d4d44cf0056e9dab927c7dbab5beed;
    bytes32 internal constant GOLDEN_USEROP = 0xe5b26d710d79216df9dbbebb6ab998c262432cffe76fc12d494fbfd270973fdf;
    bytes32 internal constant GOLDEN_SIG_ENC = 0x79d6a00a1d619335a5c2984b2ec29989b1faa198199df4c03edc78f6c33b4f5d;
}
