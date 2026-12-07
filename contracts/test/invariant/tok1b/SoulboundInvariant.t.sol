// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import "forge-std/Test.sol";
import "@openzeppelin/contracts/token/ERC721/ERC721.sol";

import {SoulboundHandler} from "./SoulboundProperties.sol";
import {CitrateMemberSBT} from "../../../src/core_membership/CitrateMemberSBT.sol";
import {MembershipSBT} from "../../../src/coop/MembershipSBT.sol";

/// TOK1B A1-3: INV-I6 (the membership SBT is non-transferable) as Foundry invariants, on the two
/// membership SBTs on main. MemberSBT v2 (ID-S3 I3-3) plugs in the same way once its PR is up
/// (stacked draft). The handler owns each SBT, standing in for the mint orchestrator / registrar.

contract CitrateMemberSBTHandler is SoulboundHandler {
    CitrateMemberSBT public immutable sbt;
    uint256 internal subNonce;

    constructor() {
        sbt = new CitrateMemberSBT(address(this));
    }

    function token() public view override returns (address) {
        return address(sbt);
    }

    function _mint(address to) internal override returns (bool, uint256) {
        bytes32 sub = keccak256(abi.encode("sub", subNonce++));
        try sbt.mintMember(to, sub, uint64(block.timestamp), uint64(block.timestamp + 365 days)) returns (uint256 id) {
            return (true, id);
        } catch {
            return (false, 0);
        }
    }

    function _burn(uint256 id) internal override returns (bool) {
        try sbt.revoke(id) {
            return true;
        } catch {
            return false;
        }
    }

    function _ownerOf(uint256 id) internal view override returns (address) {
        try sbt.ownerOf(id) returns (address o) {
            return o;
        } catch {
            return address(0);
        }
    }

    /// Quarantine must not open a transfer path either.
    function quarantine(uint256 seed) external {
        if (minted.length == 0) return;
        try sbt.quarantine(minted[seed % minted.length]) {} catch {}
    }
}

/// Test fixture: a KYC oracle where every account is verified with its own identity.
contract AllVerifiedKyc {
    function isVerified(address) external pure returns (bool) {
        return true;
    }

    function identityOf(address a) external pure returns (bytes32) {
        return keccak256(abi.encode(a));
    }
}

contract CoopMembershipSBTHandler is SoulboundHandler {
    MembershipSBT public immutable sbt;

    constructor() {
        sbt = new MembershipSBT(address(new AllVerifiedKyc()), new bytes32[](0), address(this), address(this));
    }

    function token() public view override returns (address) {
        return address(sbt);
    }

    function _mint(address to) internal override returns (bool, uint256) {
        try sbt.mint(to, MembershipSBT.MemberClass.Worker, new bytes32[](0)) returns (uint256 id) {
            return (true, id);
        } catch {
            return (false, 0);
        }
    }

    function _burn(uint256 id) internal override returns (bool) {
        try sbt.expel(sbt.ownerOf(id)) {
            return true;
        } catch {
            return false;
        }
    }

    function _ownerOf(uint256 id) internal view override returns (address) {
        return sbt.ownerOf(id);
    }
}

/// Seeded-bad fixture: an ordinary transferable ERC-721. The properties must fail on it.
contract TransferableNft is ERC721 {
    uint256 public next;

    constructor() ERC721("Transferable", "T") {}

    function mintTo(address to) external returns (uint256 id) {
        id = next++;
        _mint(to, id);
    }

    function burn(uint256 id) external {
        _burn(id);
    }

    function ownerOrZero(uint256 id) external view returns (address) {
        return _ownerOf(id);
    }
}

contract TransferableHandler is SoulboundHandler {
    TransferableNft public immutable nft = new TransferableNft();

    function token() public view override returns (address) {
        return address(nft);
    }

    function _mint(address to) internal override returns (bool, uint256 id) {
        return (true, nft.mintTo(to));
    }

    function _burn(uint256 id) internal override returns (bool) {
        nft.burn(id);
        return true;
    }

    function _ownerOf(uint256 id) internal view override returns (address) {
        return nft.ownerOrZero(id);
    }
}

abstract contract SoulboundInvariantBase is Test {
    SoulboundHandler internal h;

    function _target(SoulboundHandler handler, bytes4 extra) internal {
        h = handler;
        bytes4[] memory sels = new bytes4[](extra == bytes4(0) ? 3 : 4);
        sels[0] = SoulboundHandler.mint.selector;
        sels[1] = SoulboundHandler.burn.selector;
        sels[2] = SoulboundHandler.attack.selector;
        if (extra != bytes4(0)) sels[3] = extra;
        targetSelector(FuzzSelector({addr: address(handler), selectors: sels}));
        targetContract(address(handler));
    }

    // Inline forge-config applies only to functions declared in the concrete contract, so each
    // concrete suite declares its own invariant_* entry points and calls these.
    function _assertAll() internal view {
        assertTrue(h.checkNoTransferSucceeded(), "INV-I6: a transfer path succeeded");
        assertTrue(h.checkHolderNeverChanges(), "INV-I6: a token changed holder");
        assertTrue(h.checkNoTokenIdReuse(), "a tokenId was minted twice");
    }
}

contract CitrateMemberSBTSoulboundInvariant is SoulboundInvariantBase {
    function setUp() public {
        _target(new CitrateMemberSBTHandler(), CitrateMemberSBTHandler.quarantine.selector);
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 64
    function invariant_soulbound() public view {
        _assertAll();
    }
}

contract CoopMembershipSBTSoulboundInvariant is SoulboundInvariantBase {
    function setUp() public {
        _target(new CoopMembershipSBTHandler(), bytes4(0));
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 64
    function invariant_soulbound() public view {
        _assertAll();
    }
}

/// The properties bite: on a transferable token the same actions break them.
contract SoulboundPropertiesBiteTest is Test {
    function test_propertiesFailOnATransferableToken() public {
        TransferableHandler h = new TransferableHandler();
        h.mint(0);
        h.attack(0, 0); // direct transferFrom by the holder
        assertFalse(h.checkNoTransferSucceeded(), "transfer success not counted");
        assertFalse(h.checkHolderNeverChanges(), "holder change not detected");
    }

    function test_everyPathIsCountedOnATransferableToken() public {
        for (uint8 p = 0; p < 5; p++) {
            TransferableHandler h = new TransferableHandler();
            h.mint(0);
            h.attack(0, p);
            assertEq(h.transferSuccesses(), 1, "path not exercised");
        }
    }

    function test_propertiesHoldOnCitrateMemberSBTForEveryPath() public {
        CitrateMemberSBTHandler h = new CitrateMemberSBTHandler();
        h.mint(0);
        h.mint(1);
        for (uint8 p = 0; p < 5; p++) {
            h.attack(0, p);
            h.attack(1, p);
        }
        h.quarantine(0);
        h.attack(0, 0);
        h.burn(1);
        h.attack(1, 0);
        assertTrue(h.checkNoTransferSucceeded());
        assertTrue(h.checkHolderNeverChanges());
        assertEq(h.mintedCount(), 2);
    }
}
