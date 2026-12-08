// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation as AaUserOp} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {LibClone} from "../../../lib/kernel/lib/solady/src/utils/LibClone.sol";
import {PQAccount} from "../../../src/aa/pq/PQAccount.sol";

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

        assertEq(enc.length, 704, "signature encoding length");
        assertEq(ch, GOLDEN_CONFIG_HASH, "configHash");
        assertEq(predicted, GOLDEN_ADDRESS, "factory address");
        assertEq(d1271, GOLDEN_1271, "erc1271Digest");
        assertEq(dRec, GOLDEN_RECOVERY, "recoveryDigest");
        assertEq(uoh, GOLDEN_USEROP, "getUserOpHash");
        assertEq(keccak256(enc), GOLDEN_SIG_ENC, "signature encoding");
    }

    // wallet-core asserts the same values (wallet-core/tests/pq_account_golden.rs).
    bytes32 internal constant GOLDEN_CONFIG_HASH = 0x59deabf2d9a1fdb41a4e17742e58c44f668246f848202517b19117baa9d695c9;
    address internal constant GOLDEN_ADDRESS = 0xA9789F261025ca13198b32B7876B23c1E1854870;
    bytes32 internal constant GOLDEN_1271 = 0xa3665ec1bc9b62c7b0fe5e71dcf84cf95bbf694131ce0a3ba0efc0e5348da15b;
    bytes32 internal constant GOLDEN_RECOVERY = 0x7db74047ac6c5299be0c53a51961db5bf0e8b2716b067f05c0f93037d03db20e;
    bytes32 internal constant GOLDEN_USEROP = 0xe5b26d710d79216df9dbbebb6ab998c262432cffe76fc12d494fbfd270973fdf;
    bytes32 internal constant GOLDEN_SIG_ENC = 0x9ee0663199a1362dfda0ea321a6520d1c2b86ffbe77452460b6927375a6dab38;
}
