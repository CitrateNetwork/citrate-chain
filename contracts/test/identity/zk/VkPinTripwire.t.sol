// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SemaphoreVerifier} from "../../../src/identity/zk/vendor/semaphore-4.14.5/base/SemaphoreVerifier.sol";
import {SemaphoreVerifierKeyPts} from "../../../src/identity/zk/vendor/semaphore-4.14.5/base/SemaphoreVerifierKeyPts.sol";
import {ISemaphoreVerifier} from "../../../src/identity/zk/vendor/semaphore-4.14.5/interfaces/ISemaphoreVerifier.sol";
import {CitrateMembershipVerifier} from "../../../src/identity/zk/CitrateMembershipVerifier.sol";
import {MockRootSource} from "./CitrateMembershipVerifier.t.sol";
import {VkPins} from "./fixtures/VkPins.sol";
import {AuditFixtures as AF} from "./fixtures/AuditFixtures.sol";

/// @dev Exposes the vendored key points per depth (internal library).
contract KeyPtsReader {
    function pts(uint256 depth) external pure returns (uint256[14] memory) {
        return SemaphoreVerifierKeyPts.getPts(depth);
    }
}

/// @dev The A2-2b pin check: a key set must equal its pin and must not be a known unsafe set.
contract VkPinChecker {
    error DeniedKey(uint256 depth, bytes32 digest);
    error PinMismatch(uint256 depth, bytes32 digest);

    function check(uint256 depth, uint256[14] calldata pts) external pure {
        bytes32 h = sha256(abi.encodePacked(pts));
        bytes32[64] memory bad = VkPins.bad();
        for (uint256 i; i < VkPins.N_BAD; ++i) {
            if (bad[i] == h) revert DeniedKey(depth, h);
        }
        if (VkPins.good()[depth - 1] != h) revert PinMismatch(depth, h);
    }
}

/// @notice TOK1B I3-1, crypto audit fed#753 A2K-04: the A2-2b verification-key tripwire.
///         Pins the sha256 of every vendored verification key (depths 1..32, v4.14.5) and the
///         alpha/beta/gamma constants, and refuses every v4.0.0..v4.12.x (and 4.13 beta) key.
///         A pin change needs a remediation-register row.
contract VkPinTripwireTest is Test {
    KeyPtsReader internal reader;
    VkPinChecker internal checker;
    SemaphoreVerifier internal semaphore;

    function setUp() public {
        reader = new KeyPtsReader();
        checker = new VkPinChecker();
        semaphore = new SemaphoreVerifier();
    }

    function test_everyVendoredKeyMatchesItsPin() public view {
        for (uint256 d = 1; d <= 32; ++d) {
            checker.check(d, reader.pts(d));
        }
    }

    function test_seededOldKeyIsRefused() public {
        // Red-first vector: the v4.0.0 ceremony key for depth 20 (used through v4.12.x).
        uint256[14] memory old = VkPins.oldDepth20();
        bytes32 h = sha256(abi.encodePacked(old));
        vm.expectRevert(abi.encodeWithSelector(VkPinChecker.DeniedKey.selector, uint256(20), h));
        checker.check(20, old);
    }

    function test_keyForAnotherDepthIsRefused() public {
        uint256[14] memory k19 = reader.pts(19);
        bytes32 h = sha256(abi.encodePacked(k19));
        vm.expectRevert(abi.encodeWithSelector(VkPinChecker.PinMismatch.selector, uint256(20), h));
        checker.check(20, k19);
    }

    function test_pinsAndDenylistAreDisjoint() public pure {
        assertEq(VkPins.N_BAD, 64, "denylist size changed: regenerate and review");
        bytes32[32] memory g = VkPins.good();
        bytes32[64] memory b = VkPins.bad();
        for (uint256 i; i < 32; ++i) {
            for (uint256 j; j < VkPins.N_BAD; ++j) {
                assertTrue(g[i] != b[j]);
            }
        }
    }

    /// The shared constants appear in the deployed verifier as PUSH32 immediates.
    function test_alphaBetaGammaPinnedInBytecode() public view {
        bytes memory code = address(semaphore).code;
        uint256[10] memory c = VkPins.constants();
        for (uint256 k; k < 10; ++k) {
            assertTrue(_hasPush32(code, bytes32(c[k])), "constant missing from verifier bytecode");
        }
    }

    function test_seededWrongConstantIsNotFound() public view {
        assertFalse(_hasPush32(address(semaphore).code, bytes32(VkPins.constants()[0] + 1)));
    }

    /// A real proof made with the v4.0.0 circuit and key is rejected by the vendored verifier.
    function test_oldKeyProofIsRejected() public view {
        (uint256 root, uint256 nul, uint256[8] memory pt) = AF.OLD_KEY();
        bool ok = ISemaphoreVerifier(address(semaphore)).verifyProof(
            [pt[0], pt[1]], [[pt[2], pt[3]], [pt[4], pt[5]]], [pt[6], pt[7]],
            [root, nul, _hash(AF.MESSAGE), _hash(AF.SCOPE)], 20
        );
        assertFalse(ok, "a v4.0.0-key proof must not verify");
    }

    function _hasPush32(bytes memory code, bytes32 v) internal pure returns (bool) {
        uint256 n = code.length;
        for (uint256 i; i + 33 <= n; ++i) {
            if (uint8(code[i]) != 0x7f) continue;
            bytes32 w;
            assembly {
                w := mload(add(add(code, 33), i))
            }
            if (w == v) return true;
        }
        return false;
    }

    function _hash(uint256 x) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(x))) >> 8;
    }
}

/// @notice Crypto audit fed#753 A2K-05: Semaphore 4.14.5 does not range-check
///         merkleProofLength, so a length above MAX_DEPTH gives a VALID proof of root 0 for any
///         secret. The verifier must refuse root 0 itself, not rely on the registry.
contract RootZeroTest is Test {
    uint8 internal constant KYC = 1;
    address internal constant ATTESTOR = address(0xA77E);
    SemaphoreVerifier internal semaphore;
    MockRootSource internal roots;
    CitrateMembershipVerifier internal v;

    function setUp() public {
        semaphore = new SemaphoreVerifier();
        roots = new MockRootSource();
        v = new CitrateMembershipVerifier(ISemaphoreVerifier(address(semaphore)), roots, 1 hours);
        roots.setScope(ATTESTOR, KYC, true);
        roots.setRoot(ATTESTOR, KYC, 0, true, 0); // a faulty root source that reports root 0
    }

    function test_outOfRangeLengthProofIsValidUpstream() public view {
        (uint256 root, uint256 nul, uint256[8] memory pt) = AF.OOR_ROOT_0();
        assertEq(root, 0);
        bool ok = ISemaphoreVerifier(address(semaphore)).verifyProof(
            [pt[0], pt[1]], [[pt[2], pt[3]], [pt[4], pt[5]]], [pt[6], pt[7]],
            [root, nul, uint256(keccak256(abi.encodePacked(AF.MESSAGE))) >> 8, uint256(keccak256(abi.encodePacked(AF.SCOPE))) >> 8], 20
        );
        assertTrue(ok, "documents the upstream gap: the root-0 proof verifies at the vendored layer");
    }

    function test_rootZeroRefusedByVerifier() public {
        (uint256 root, uint256 nul, uint256[8] memory pt) = AF.OOR_ROOT_0();
        CitrateMembershipVerifier.MembershipProof memory p =
            CitrateMembershipVerifier.MembershipProof(20, root, nul, AF.SCOPE, pt);
        assertEq(v.sbtScope(), AF.SCOPE);
        vm.expectRevert(abi.encodeWithSelector(CitrateMembershipVerifier.UnknownRoot.selector, uint256(0)));
        v.verify(ATTESTOR, KYC, p, AF.MESSAGE);
    }
}
