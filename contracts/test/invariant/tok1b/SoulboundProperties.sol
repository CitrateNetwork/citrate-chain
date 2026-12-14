// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import "forge-std/Test.sol";

/// @title SoulboundHandler: TOK1B A1-3 property suite for INV-I6 (the membership SBT is non-transferable)
/// @notice Target-agnostic. A concrete handler wires one SBT contract in through four hooks
///         (`_mint`, `_burn`, `_ownerOf`, `token`). The fuzzer then mints and burns, and every actor
///         tries every ERC-721 transfer path: direct transferFrom, both safeTransferFrom overloads,
///         and transfers by an approved spender or operator after approve / setApprovalForAll.
///         Attack calls are raw ABI calls, so a target that does not implement a selector is still
///         probed. Properties are `check*` views, so the invariant contract asserts them and the
///         negative test shows each one fails on a seeded transferable token.
abstract contract SoulboundHandler is Test {
    address[] public actors;
    uint256[] public minted;
    /// tokenId => holder recorded at mint (address(0) once burned)
    mapping(uint256 => address) public ghostOwner;
    mapping(uint256 => bool) public everMinted;

    /// Transfer-path calls that returned success. Must stay zero.
    uint256 public transferSuccesses;
    /// A token that came back after a burn, or a tokenId minted twice. Must stay zero.
    uint256 public reuseCount;

    bytes4 internal constant SEL_TRANSFER_FROM = bytes4(keccak256("transferFrom(address,address,uint256)"));
    bytes4 internal constant SEL_SAFE3 = bytes4(keccak256("safeTransferFrom(address,address,uint256)"));
    bytes4 internal constant SEL_SAFE4 = bytes4(keccak256("safeTransferFrom(address,address,uint256,bytes)"));
    bytes4 internal constant SEL_APPROVE = bytes4(keccak256("approve(address,uint256)"));
    bytes4 internal constant SEL_APPROVE_ALL = bytes4(keccak256("setApprovalForAll(address,bool)"));

    constructor() {
        for (uint256 i = 0; i < 4; i++) {
            actors.push(address(uint160(0xA11CE0 + i)));
        }
    }

    // ---- hooks a concrete handler implements ----
    function token() public view virtual returns (address);
    function _mint(address to) internal virtual returns (bool ok, uint256 tokenId);
    function _burn(uint256 tokenId) internal virtual returns (bool ok);
    /// Holder of `tokenId`, or address(0) if unminted or burned (must not revert).
    function _ownerOf(uint256 tokenId) internal view virtual returns (address);

    // ---- fuzzed actions ----
    function mint(uint256 seed) external {
        address to = actors[seed % actors.length];
        (bool ok, uint256 id) = _mint(to);
        if (!ok) return;
        if (everMinted[id]) reuseCount++;
        everMinted[id] = true;
        ghostOwner[id] = to;
        minted.push(id);
    }

    function burn(uint256 seed) external {
        if (minted.length == 0) return;
        uint256 id = minted[seed % minted.length];
        if (ghostOwner[id] == address(0)) return;
        if (_burn(id)) ghostOwner[id] = address(0);
    }

    /// Every transfer path, by the holder, an approved spender and an approved operator.
    function attack(uint256 seed, uint8 path) external {
        if (minted.length == 0) return;
        uint256 id = minted[seed % minted.length];
        address holder = _ownerOf(id);
        address to = actors[(seed / 7 + 1) % actors.length];
        if (to == holder) to = address(uint160(0xBEEF));
        address spender = actors[(seed / 13 + 2) % actors.length];
        address from = holder == address(0) ? actors[seed % actors.length] : holder;

        uint8 p = path % 5;
        if (p == 0) {
            _try(from, abi.encodeWithSelector(SEL_TRANSFER_FROM, from, to, id));
        } else if (p == 1) {
            _try(from, abi.encodeWithSelector(SEL_SAFE3, from, to, id));
        } else if (p == 2) {
            _try(from, abi.encodeWithSelector(SEL_SAFE4, from, to, id, bytes("")));
        } else if (p == 3) {
            _raw(from, abi.encodeWithSelector(SEL_APPROVE, spender, id));
            _try(spender, abi.encodeWithSelector(SEL_TRANSFER_FROM, from, to, id));
        } else {
            _raw(from, abi.encodeWithSelector(SEL_APPROVE_ALL, spender, true));
            _try(spender, abi.encodeWithSelector(SEL_SAFE3, from, to, id));
        }
    }

    function _raw(address as_, bytes memory data) internal returns (bool ok) {
        vm.prank(as_);
        (ok,) = token().call(data);
    }

    function _try(address as_, bytes memory data) internal {
        if (_raw(as_, data)) transferSuccesses++;
    }

    // ---- properties ----
    /// INV-I6: no transfer path ever succeeds.
    function checkNoTransferSucceeded() public view returns (bool) {
        return transferSuccesses == 0;
    }

    /// INV-I6: every token is still held by the address it was minted to; a burned token has no holder.
    function checkHolderNeverChanges() public view returns (bool) {
        for (uint256 i = 0; i < minted.length; i++) {
            if (_ownerOf(minted[i]) != ghostOwner[minted[i]]) return false;
        }
        return true;
    }

    /// A tokenId is never minted twice, so a burned token never comes back to a new holder.
    function checkNoTokenIdReuse() public view returns (bool) {
        return reuseCount == 0;
    }

    function mintedCount() external view returns (uint256) {
        return minted.length;
    }
}
