// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import "forge-std/Test.sol";

import {SoulboundHandler} from "./SoulboundProperties.sol";
import {AttestorRegistry} from "../../../src/identity/AttestorRegistry.sol";
import {MemberSBTv2} from "../../../src/identity/MemberSBTv2.sol";
import {CitrateMembershipVerifier} from "../../../src/identity/zk/CitrateMembershipVerifier.sol";
import {SignalBoundSemaphoreVerifier} from "../../identity/fixtures/SignalBoundSemaphoreVerifier.sol";

/// TOK1B A1-3 on MemberSBT v2 (I3-3): the INV-I6 soulbound suite of SoulboundHandler. Mints go
/// through the real CitrateMembershipVerifier and AttestorRegistry; only the Groth16 pairing check
/// is the I3-3 test fixture. v2 has no burn (tokens are suspended, never destroyed), so the fuzzer
/// suspends and unsuspends instead. The handler is governance, the KYC attestor and the slasher.
contract MemberSBTv2Handler is SoulboundHandler {
    uint256 internal constant ROOT = 99;
    uint256 internal constant DEPTH = 20;
    AttestorRegistry public immutable reg;
    SignalBoundSemaphoreVerifier public immutable sem;
    CitrateMembershipVerifier public immutable ver;
    MemberSBTv2 public immutable sbt;
    uint256 internal nextNullifier = 1_000;

    constructor() {
        reg = new AttestorRegistry(address(this), 1 days);
        sem = new SignalBoundSemaphoreVerifier();
        ver = new CitrateMembershipVerifier(sem, reg, 1 hours);
        sbt = new MemberSBTv2(reg, ver, address(this), 30 days);
        reg.addAttestor(address(this), 1, 100, 5000);
        reg.setMinter(1, address(sbt));
        sbt.bindSlasher(address(this));
        uint256[] memory c = new uint256[](1);
        c[0] = 7;
        reg.commit(1, c, ROOT);
    }

    function token() public view override returns (address) {
        return address(sbt);
    }

    function _h(uint256 x) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(x))) >> 8;
    }

    function _mint(address to) internal override returns (bool, uint256) {
        CitrateMembershipVerifier.MembershipProof memory p;
        p.merkleTreeDepth = DEPTH;
        p.merkleTreeRoot = ROOT;
        p.nullifier = nextNullifier++;
        p.scope = ver.sbtScope();
        p.points[0] = sem.expected([ROOT, p.nullifier, _h(ver.mintMessage(address(sbt), to)), _h(p.scope)], DEPTH);
        try sbt.mint(address(this), p, to) returns (uint256 id) {
            return (true, id);
        } catch {
            return (false, 0);
        }
    }

    /// No burn path exists in v2.
    function _burn(uint256) internal pure override returns (bool) {
        return false;
    }

    function _ownerOf(uint256 id) internal view override returns (address) {
        try sbt.ownerOf(id) returns (address o) {
            return o;
        } catch {
            return address(0);
        }
    }

    /// Suspension must not open a transfer path either.
    function suspend(uint256 seed, bool lift) external {
        if (minted.length == 0) return;
        uint256 id = minted[seed % minted.length];
        if (lift) {
            try sbt.unsuspend(id) {} catch {}
        } else {
            try sbt.suspend(id) {} catch {}
        }
    }
}

contract MemberSBTv2SoulboundInvariant is Test {
    MemberSBTv2Handler internal h;

    function setUp() public {
        h = new MemberSBTv2Handler();
        bytes4[] memory sels = new bytes4[](3);
        sels[0] = SoulboundHandler.mint.selector;
        sels[1] = SoulboundHandler.attack.selector;
        sels[2] = MemberSBTv2Handler.suspend.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sels}));
        targetContract(address(h));
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 64
    function invariant_soulbound() public view {
        assertTrue(h.checkNoTransferSucceeded(), "INV-I6: a transfer path succeeded");
        assertTrue(h.checkHolderNeverChanges(), "INV-I6: a token changed holder");
        assertTrue(h.checkNoTokenIdReuse(), "a tokenId was minted twice");
    }

    function test_everyPathRevertsOnMemberSBTv2() public {
        h.mint(0);
        h.mint(1);
        assertEq(h.mintedCount(), 2, "fixture mint failed");
        for (uint8 p = 0; p < 5; p++) {
            h.attack(0, p);
            h.attack(1, p);
        }
        h.suspend(0, false);
        h.attack(0, 0);
        h.suspend(0, true);
        h.attack(0, 3);
        assertTrue(h.checkNoTransferSucceeded());
        assertTrue(h.checkHolderNeverChanges());
    }
}
