// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

/// @title ISbtElectorate: everything SbtGovernor reads from the membership SBT
/// @notice TOK1B GOV-S1 interface (posted in codex/LOG.md before code, cross-program rule). The
///         MemberSBT v2 of ID-S3 I3-3 implements it. The governor reads nothing else from any
///         contract: no balance, no stake, no SALT (INV-V2, INV-F2; tripwire G1-4).
interface ISbtElectorate {
    /// @notice Holder of `tokenId`; reverts or returns address(0) if it was never minted.
    function ownerOf(uint256 tokenId) external view returns (address);

    /// @notice True while `tokenId` is minted and neither quarantined nor revoked.
    function isLive(uint256 tokenId) external view returns (bool);

    /// @notice Mint time of `tokenId`, unix seconds (0 if never minted).
    function mintedAt(uint256 tokenId) external view returns (uint64);

    /// @notice Number of live tokens now.
    function liveCount() external view returns (uint256);

    /// @notice Whether `tokenId` was live once every status change with time <= `t` applied.
    function liveAt(uint256 tokenId, uint64 t) external view returns (bool);

    /// @notice Number of live tokens once every status change with time <= `t` applied.
    function liveCountAt(uint64 t) external view returns (uint256);

    /// @notice The attestor that minted `tokenId`, the key of its attestor's live count (INV-I8).
    function mintAttestorOf(uint256 tokenId) external view returns (address);

    /// @notice INV-I8: how many of `attestor`'s tokens may count in an attestor-governance vote,
    ///         min(live tokens it backed, its governance cap share of the live electorate), with
    ///         EVERY term as of time `t` (status changes and cap changes with time <= t applied),
    ///         so nothing done after a proposal's snapshot moves it (TOK-REV-9 on #567).
    function countedForAttestorVoteAt(address attestor, uint64 t) external view returns (uint256);
}
