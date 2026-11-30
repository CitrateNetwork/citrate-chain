// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {Checkpoints} from "@openzeppelin/contracts/utils/structs/Checkpoints.sol";
import {Governable} from "../lib/Governable.sol";
import {ISbtElectorate} from "../governance/ISbtElectorate.sol";
import {MemberEmblem} from "../core_membership/MemberEmblem.sol";
import {IAttestorRegistry} from "./IAttestorRegistry.sol";
import {ICitrateMembershipVerifier} from "./ICitrateMembershipVerifier.sol";

/// @title MemberSBT v2: one soulbound membership token per nullifier, minted by a ZK proof
/// @notice TOK1B ID-S3 I3-3. Spec: specs/tla/tok1b/AttestorRegistry.tla (T2-3, the Mint, Payout
///         and Transfer actions); planset 02 section 2.2; BDD 04 F2. ABI: X5 chain side, posted in
///         codex/LOG.md before this code. Implements ISbtElectorate (TOK-GOV) exactly.
///
///         Mint. Anyone may submit a Semaphore v4 membership proof (a relayer included). The
///         verifier (CitrateMembershipVerifier, I3-1, chain#525; the audited circuit reused
///         unchanged) checks the per-chain scope, the attestor's KYC-individual scope, the root's
///         status in AttestorRegistry and the message, which this contract builds from its own
///         address and the recipient, so a proof cannot be redirected. It returns `asOf`, the time
///         membership (hence non-revocation) is proven. The registry then burns the nullifier
///         forever and counts the mint against the attestor's cap.
///
///         INV-I1: a token stores its owner, mint time, attestation time, status, minting
///         attestor and nullifier. No subHash, no KYC flag, no name, birth date, document,
///         nationality or any hash of one (tripwire I3-7). Metadata shows token id and status only.
///         INV-I2/I3: one token per nullifier, held in AttestorRegistry; a revoked token's
///         nullifier stays used, so the same credential holder can never mint again.
///         INV-I6: soulbound; every transfer and approval entry point reverts (ERC-5192 locked).
///         INV-I8: `countedForAttestorVote` caps one attestor's minted share of the live electorate.
///
///         Status. Active -> Quarantined by governance or the slasher (consensus misconduct);
///         Quarantined -> Active by governance only; Active or Quarantined -> Revoked by governance
///         only (burns the token). A chain-side link from a revoked credential to a token does not
///         exist by design: credential revocation reaches the token through the 30-day re-proof
///         (`attestedUntil`; I3-8, TOK-ZK, adds `reprove` through `_bindAttestation`), never
///         through an on-chain identifier (INV-I7).
contract MemberSBTv2 is ERC721, Governable, ISbtElectorate {
    using Strings for uint256;
    using Checkpoints for Checkpoints.Trace208;

    // ── constants ──────────────────────────────────────────────────────

    /// @notice AttestorRegistry.SCOPE_KYC_INDIVIDUAL.
    uint8 public constant SCOPE = 1;
    uint256 internal constant BPS = 10_000;

    uint8 public constant STATUS_NONE = 0;
    uint8 public constant STATUS_ACTIVE = 1;
    uint8 public constant STATUS_QUARANTINED = 2;
    uint8 public constant STATUS_REVOKED = 3;

    // ── storage (INV-I1: no identity data) ─────────────────────────────

    struct Token {
        uint64 mintedAt;
        uint64 attestedAsOf; // time the last accepted membership proof holds for
        uint8 status;
        address attestor; // the attestor whose tree backed the mint (INV-I8)
        uint256 nullifier;
    }

    IAttestorRegistry public immutable registry;
    /// @notice Validity of one membership proof (genesis: IDENTITY_REVOCATION_TIME_LIMIT_DAYS).
    uint64 public immutable attestationWindow;
    ICitrateMembershipVerifier public verifier;
    /// @notice May quarantine (the validator registry's slashing path); zero = none.
    address public slasher;

    mapping(uint256 => Token) private _tokens;
    mapping(uint256 => uint256) private _tokenOfNullifier;
    mapping(address => uint256) private _tokenOfWallet; // cleared on revoke
    mapping(address => uint256) private _liveByAttestor;
    uint256 private _live;
    uint256 private _minted;
    /// History for snapshots (ISbtElectorate liveAt / liveCountAt): 1 = live, 0 = not.
    mapping(uint256 => Checkpoints.Trace208) private _liveHistory;
    Checkpoints.Trace208 private _liveCountHistory;

    // ── errors and events ──────────────────────────────────────────────

    error ZeroAddress();
    error InvalidWindow();
    error WalletHasToken(address wallet);
    error Soulbound();
    error NotStatusAuthority(address caller);
    error BadStatus(uint256 tokenId, uint8 status);

    /// @notice ERC-5192: the token is locked (soulbound) from mint.
    event Locked(uint256 tokenId);
    event Minted(uint256 indexed tokenId, address indexed to, address indexed attestor, uint256 nullifier);
    event Quarantined(uint256 indexed tokenId);
    event Unquarantined(uint256 indexed tokenId);
    event Revoked(uint256 indexed tokenId);
    event VerifierSet(address indexed verifier);
    event SlasherSet(address indexed slasher);

    // ── construction ───────────────────────────────────────────────────

    /// @param registry_          AttestorRegistry; governance must name this contract as the
    ///                           SCOPE minter (`setMinter(1, this)`) before the first mint
    /// @param verifier_          CitrateMembershipVerifier (I3-1), reading `registry_` as root source
    /// @param governance_        SbtGovernor's executor (two-step transfer via Governable)
    /// @param attestationWindow_ seconds one proof keeps a token attested
    constructor(
        IAttestorRegistry registry_,
        ICitrateMembershipVerifier verifier_,
        address governance_,
        uint64 attestationWindow_
    ) ERC721("Citrate Member", "CIT-MEMBER") Governable(governance_) {
        if (address(registry_) == address(0) || address(verifier_) == address(0)) revert ZeroAddress();
        if (attestationWindow_ == 0) revert InvalidWindow();
        registry = registry_;
        verifier = verifier_;
        attestationWindow = attestationWindow_;
    }

    // ── mint and re-proof ──────────────────────────────────────────────

    /// @notice Mints the next token to `to` from a Semaphore v4 membership proof against
    ///         `attestor`'s KYC-individual tree. Permissionless: the proof's message binds `to`.
    function mint(address attestor, ICitrateMembershipVerifier.MembershipProof calldata p, address to)
        external
        returns (uint256 tokenId)
    {
        if (to == address(0)) revert ZeroAddress();
        if (_tokenOfWallet[to] != 0) revert WalletHasToken(to);
        uint256 message = verifier.mintMessage(address(this), to);
        // scope, attestor scope, root status, Groth16 proof; reverts on any failure
        uint64 asOf = verifier.verify(attestor, SCOPE, p, message);
        // attestor active and scoped, nullifier fresh (then burned), under the cap
        registry.consumeMint(SCOPE, attestor, p.nullifier);

        tokenId = ++_minted;
        _tokens[tokenId] = Token({
            mintedAt: uint64(block.timestamp),
            attestedAsOf: 0,
            status: STATUS_ACTIVE,
            attestor: attestor,
            nullifier: p.nullifier
        });
        _tokenOfNullifier[p.nullifier] = tokenId;
        _tokenOfWallet[to] = tokenId;
        _enterLive(tokenId, attestor);
        _bindAttestation(tokenId, p.nullifier, attestor, asOf);
        _mint(to, tokenId); // no receiver callback: no re-entry before state is final
        emit Locked(tokenId);
        emit Minted(tokenId, to, attestor, p.nullifier);
    }

    /// @dev Records the attestation a proof established. I3-8 (TOK-ZK) overrides it to add the
    ///      re-proof schedule and payout eligibility; it must keep this write.
    function _bindAttestation(uint256 tokenId, uint256, address, uint64 asOf) internal virtual {
        _tokens[tokenId].attestedAsOf = asOf;
    }

    // ── status ─────────────────────────────────────────────────────────

    function quarantine(uint256 tokenId) external {
        if (msg.sender != governance() && (msg.sender != slasher || slasher == address(0))) {
            revert NotStatusAuthority(msg.sender);
        }
        Token storage t = _requireStatus(tokenId, STATUS_ACTIVE);
        t.status = STATUS_QUARANTINED;
        _leaveLive(tokenId, t.attestor);
        emit Quarantined(tokenId);
    }

    function unquarantine(uint256 tokenId) external onlyGovernance {
        Token storage t = _requireStatus(tokenId, STATUS_QUARANTINED);
        t.status = STATUS_ACTIVE;
        _enterLive(tokenId, t.attestor);
        emit Unquarantined(tokenId);
    }

    /// @notice Permanent: burns the token; its nullifier stays used in the registry.
    function revoke(uint256 tokenId) external onlyGovernance {
        Token storage t = _tokens[tokenId];
        uint8 s = t.status;
        if (s != STATUS_ACTIVE && s != STATUS_QUARANTINED) revert BadStatus(tokenId, s);
        if (s == STATUS_ACTIVE) _leaveLive(tokenId, t.attestor);
        t.status = STATUS_REVOKED;
        delete _tokenOfWallet[_ownerOf(tokenId)];
        _burn(tokenId);
        emit Revoked(tokenId);
    }

    // ── governance ─────────────────────────────────────────────────────

    function setVerifier(address verifier_) external onlyGovernance {
        if (verifier_ == address(0)) revert ZeroAddress();
        verifier = ICitrateMembershipVerifier(verifier_);
        emit VerifierSet(verifier_);
    }

    function setSlasher(address slasher_) external onlyGovernance {
        slasher = slasher_;
        emit SlasherSet(slasher_);
    }

    // ── ISbtElectorate ─────────────────────────────────────────────────

    /// @inheritdoc ISbtElectorate
    /// @dev Reverts (ERC721NonexistentToken) for a token never minted or revoked.
    function ownerOf(uint256 tokenId) public view override(ERC721, ISbtElectorate) returns (address) {
        return super.ownerOf(tokenId);
    }

    /// @inheritdoc ISbtElectorate
    function isLive(uint256 tokenId) public view returns (bool) {
        return _tokens[tokenId].status == STATUS_ACTIVE;
    }

    /// @inheritdoc ISbtElectorate
    function mintedAt(uint256 tokenId) external view returns (uint64) {
        return _tokens[tokenId].mintedAt;
    }

    /// @inheritdoc ISbtElectorate
    function liveCount() public view returns (uint256) {
        return _live;
    }

    /// @inheritdoc ISbtElectorate
    function liveAt(uint256 tokenId, uint64 t) external view returns (bool) {
        return _liveHistory[tokenId].upperLookup(_key(t)) == 1;
    }

    /// @inheritdoc ISbtElectorate
    function liveCountAt(uint64 t) external view returns (uint256) {
        return _liveCountHistory.upperLookup(_key(t));
    }

    // ── other views ────────────────────────────────────────────────────

    /// @notice Same as isLive (X7 name): minted, not quarantined, not revoked.
    function isActive(uint256 tokenId) external view returns (bool) {
        return isLive(tokenId);
    }

    function statusOf(uint256 tokenId) external view returns (uint8) {
        return _tokens[tokenId].status;
    }

    /// @notice Time the last accepted membership proof holds for (0 if none).
    function attestedAsOf(uint256 tokenId) external view returns (uint64) {
        return _tokens[tokenId].attestedAsOf;
    }

    /// @notice When the token's attestation lapses: attestedAsOf + attestationWindow (0 if none).
    function attestedUntil(uint256 tokenId) public view returns (uint64) {
        uint64 asOf = _tokens[tokenId].attestedAsOf;
        return asOf == 0 ? 0 : asOf + attestationWindow;
    }

    function attestorOf(uint256 tokenId) external view returns (address) {
        return _tokens[tokenId].attestor;
    }

    function tokenOfNullifier(uint256 nullifier) external view returns (uint256) {
        return _tokenOfNullifier[nullifier];
    }

    function liveByAttestor(address attestor) external view returns (uint256) {
        return _liveByAttestor[attestor];
    }

    /// @notice INV-I8: tokens of `attestor` counted in an attestor-governance vote,
    ///         min(live tokens it backed, its governance cap share of the live electorate).
    function countedForAttestorVote(address attestor) external view returns (uint256) {
        uint256 mine = _liveByAttestor[attestor];
        uint256 cap = (uint256(registry.govCapBps(attestor)) * _live) / BPS;
        return mine < cap ? mine : cap;
    }

    function totalMinted() external view returns (uint256) {
        return _minted;
    }

    /// @notice The wallet's token (0 = none), its status and attestation expiry (L3-WP06 cards).
    function memberOf(address wallet) external view returns (uint256 tokenId, uint8 status, uint64 until) {
        tokenId = _tokenOfWallet[wallet];
        return (tokenId, _tokens[tokenId].status, attestedUntil(tokenId));
    }

    /// @notice ERC-5192.
    function locked(uint256 tokenId) external view returns (bool) {
        _requireOwned(tokenId);
        return true;
    }

    function supportsInterface(bytes4 interfaceId) public view override returns (bool) {
        return interfaceId == 0xb45a3c0e // ERC-5192
            || interfaceId == type(ISbtElectorate).interfaceId || super.supportsInterface(interfaceId);
    }

    /// @notice On-chain metadata: the emblem from the holder wallet (as v1) and token id and
    ///         status only. No identifier of any kind (INV-I1).
    function tokenURI(uint256 tokenId) public view override returns (string memory) {
        address holder = _requireOwned(tokenId);
        (string memory svg,) = MemberEmblem.render(holder);
        string memory status = _tokens[tokenId].status == STATUS_ACTIVE ? "active" : "quarantined";
        bytes memory json = abi.encodePacked(
            '{"name":"Citrate Member #',
            tokenId.toString(),
            '","description":"Soulbound Citrate membership token, minted by a zero-knowledge proof. It carries no personal data.","image":"data:image/svg+xml;base64,',
            Base64.encode(bytes(svg)),
            '","attributes":[{"trait_type":"Status","value":"',
            status,
            '"}]}'
        );
        return string(abi.encodePacked("data:application/json;base64,", Base64.encode(json)));
    }

    // ── soulbound (INV-I6) ─────────────────────────────────────────────

    function approve(address, uint256) public pure override {
        revert Soulbound();
    }

    function setApprovalForAll(address, bool) public pure override {
        revert Soulbound();
    }

    function transferFrom(address, address, uint256) public pure override {
        revert Soulbound();
    }

    /// @dev The 3-argument safeTransferFrom routes here.
    function safeTransferFrom(address, address, uint256, bytes memory) public pure override {
        revert Soulbound();
    }

    /// @dev Belt and braces: only mint (from 0) and burn (to 0) move a token.
    function _update(address to, uint256 tokenId, address auth) internal override returns (address) {
        address from = _ownerOf(tokenId);
        if (from != address(0) && to != address(0)) revert Soulbound();
        return super._update(to, tokenId, auth);
    }

    // ── internals ──────────────────────────────────────────────────────

    function _requireStatus(uint256 tokenId, uint8 want) internal view returns (Token storage t) {
        t = _tokens[tokenId];
        if (t.status != want) revert BadStatus(tokenId, t.status);
    }

    function _enterLive(uint256 tokenId, address attestor) internal {
        ++_liveByAttestor[attestor];
        uint256 live = ++_live;
        _record(tokenId, 1, live);
    }

    function _leaveLive(uint256 tokenId, address attestor) internal {
        --_liveByAttestor[attestor];
        uint256 live = --_live;
        _record(tokenId, 0, live);
    }

    /// @dev A second change in the same block overwrites the first (Checkpoints same-key push).
    function _record(uint256 tokenId, uint208 liveFlag, uint256 live) internal {
        uint48 nowKey = uint48(block.timestamp);
        _liveHistory[tokenId].push(nowKey, liveFlag);
        _liveCountHistory.push(nowKey, uint208(live));
    }

    function _key(uint64 t) internal pure returns (uint48) {
        return t > type(uint48).max ? type(uint48).max : uint48(t);
    }
}
