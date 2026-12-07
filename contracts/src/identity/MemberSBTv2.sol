// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {Checkpoints} from "@openzeppelin/contracts/utils/structs/Checkpoints.sol";
import {InitialAdmin} from "../lib/InitialAdmin.sol";
import {ISbtElectorate} from "../governance/ISbtElectorate.sol";
import {MemberEmblem} from "../core_membership/MemberEmblem.sol";
import {IAttestorRegistry} from "./IAttestorRegistry.sol";
import {CitrateMembershipVerifier} from "./zk/CitrateMembershipVerifier.sol";
import {NonRevocationReproof} from "./zk/NonRevocationReproof.sol";

/// @title MemberSBT v2: one soulbound membership token per nullifier, minted by a ZK proof
/// @notice TOK1B ID-S3 I3-3. Spec: specs/tla/tok1b/AttestorRegistry.tla (T2-3, the Mint and
///         Transfer actions); planset 02 section 2.2; BDD 04 F2. ABI: X5 chain side, posted in
///         codex/LOG.md before this code. Implements ISbtElectorate (TOK-GOV) exactly, and takes
///         its attestation state (re-proof, attestedUntil, payout eligibility) from TOK-ZK's
///         NonRevocationReproof (I3-8, chain#529), so that state has one owner.
///
///         Mint. Anyone may submit a Semaphore v4 membership proof (a relayer included). The
///         verifier (CitrateMembershipVerifier, I3-1, chain#525; the audited circuit reused
///         unchanged; immutable here) checks the per-chain scope, the attestor's KYC-individual
///         scope, the root's status in AttestorRegistry and the message, which this contract builds
///         from its own address and the recipient, so a proof cannot be redirected. It returns
///         `asOf`, the time membership (hence non-revocation) is proven. The registry then burns the
///         nullifier forever and counts the mint against the attestor's cap.
///
///         INV-I1: a token stores its owner, mint time, status, minting attestor and nullifier
///         (the re-proof state lives in NonRevocationReproof: nullifier, attestor, asOf, nonce).
///         No subHash, no KYC flag, no name, birth date, document, nationality or any hash of one
///         (tripwire I3-7). Metadata shows token id and status only.
///         INV-I2/I3: one token per nullifier, held in AttestorRegistry.
///         INV-I6: soulbound; every transfer and approval entry point reverts (ERC-5192 locked).
///         INV-I8: `countedForAttestorVote` caps the minting attestor's share of the live electorate.
///
///         Powers (paper G.7). Governance holds no power over individual tokens: there is no
///         governance revoke, and the verifier cannot be replaced. Credential revocation is the
///         attestor's, and reaches the token through the re-proof (attestedUntil lapses after d).
///         The slasher (fixed at construction: the validator registry's consensus-misconduct
///         path, whose CREATE2 address the genesis builder computes first) may SUSPEND a token;
///         the slasher or governance may lift a suspension. Nothing burns a token.
///
///         Lapse (owner 2026-11-30 05:20Z). A token whose attestation lapsed (attestedUntil passed)
///         does not vote until it re-proves. `isLive` is exact at any time. `liveAt(t)` also
///         requires the token's current attestation to cover t. The live COUNT moves on
///         `syncAttestation(tokenId)`, permissionless and idempotent: an Active token past its
///         attestedUntil becomes Lapsed (checkpointed out of the electorate), and a Lapsed token
///         with a fresh re-proof becomes Active again. Nothing loops over all tokens; keepers and
///         proposers sync the tokens they see lapse (`syncAttestations` takes a batch).
///         KNOWN PROPERTY (TOK-REV-6; OWNER DECISION 2026-11-30, recorded in codex/LOG.md as a
///         LEAD DECISION): `liveCount`, `liveCountAt(t)` and `liveByAttestorAt(a, t)` include a
///         lapsed token until someone syncs it, so they can overstate the electorate; they never
///         understate it. Accepted: quorum only gets stricter, and the delegation cap (INV-V4)
///         and per-attestor cap (INV-I8) loosen by at most the unsynced-lapsed share. Mitigation:
///         keepers and proposers sync lapsed tokens before a snapshot (anyone may). SbtGovernor's quorum must use `liveCountAt(snapshot)` (which counts only synced
///         lapses), and a voter must be `liveAt(voter, snapshot)` (exact, never counts a lapsed
///         token). Syncing before proposing keeps the denominator tight.
///
///         Block-0 deploy method (lead decision 2026-11-30 ~09:00Z). Governance is SbtGovernor,
///         which depends on this contract, so it is not a constructor argument: the immutable
///         `ceremonyDeployer` binds it once (`bindGovernor`) and calls `seal()`, after which it has
///         no power. Nothing mints before the seal.
contract MemberSBTv2 is ERC721, ISbtElectorate, NonRevocationReproof {
    using Strings for uint256;
    using Checkpoints for Checkpoints.Trace208;

    // ── constants ──────────────────────────────────────────────────────

    /// @notice AttestorRegistry.SCOPE_KYC_INDIVIDUAL.
    uint8 public constant SCOPE = 1;
    uint256 internal constant BPS = 10_000;

    uint8 public constant STATUS_NONE = 0;
    uint8 public constant STATUS_ACTIVE = 1;
    /// @notice Removed from the electorate and from validation by the slasher (not a lapse:
    ///         a lapse is NonRevocationReproof.attestationStatus).
    uint8 public constant STATUS_SUSPENDED = 2;
    /// @notice Out of the electorate because its attestation lapsed (owner 2026-11-30 05:20Z: a
    ///         lapsed token does not vote until it re-proves). Set and cleared by syncAttestation.
    uint8 public constant STATUS_LAPSED = 3;

    // ── storage (INV-I1: no identity data) ─────────────────────────────

    struct Token {
        uint64 mintedAt;
        address mintAttestor; // the attestor whose tree backed the mint (INV-I8)
        uint256 nullifier;
    }

    IAttestorRegistry public immutable registry;
    /// @notice May suspend (the validator registry's slashing path). Immutable.
    address public immutable slasher;
    /// @notice The ceremony key: binds governance once, then seals; no other power.
    address public immutable ceremonyDeployer;
    /// @notice SbtGovernor's executor (may lift a suspension). Bound once by the ceremonyDeployer.
    address public governance;
    /// @notice True once governance is bound; nothing can be bound after.
    bool public isSealed;

    mapping(uint256 => Token) private _tokens;
    /// Status kept apart from the time fields (Slither incorrect-equality on a mixed struct).
    mapping(uint256 => uint8) private _status;
    mapping(uint256 => uint256) private _tokenOfNullifier;
    mapping(address => uint256) private _tokenOfWallet;
    mapping(address => uint256) private _liveByAttestor;
    uint256 private _live;
    uint256 private _minted;
    /// History for snapshots (ISbtElectorate liveAt / liveCountAt): 1 = live, 0 = not.
    mapping(uint256 => Checkpoints.Trace208) private _liveHistory;
    Checkpoints.Trace208 private _liveCountHistory;
    /// attestedUntil in force over time, per token (A2C-15: liveAt reads the attestation AT t).
    mapping(uint256 => Checkpoints.Trace208) private _untilHistory;
    /// live tokens per minting attestor over time (INV-I8 at a snapshot, #567).
    mapping(address => Checkpoints.Trace208) private _liveByAttestorHistory;

    // ── errors and events ──────────────────────────────────────────────

    error ZeroAddress();
    error WalletHasToken(address wallet);
    error Soulbound();
    error NotSlasher(address caller);
    error NotStatusAuthority(address caller);
    error BadStatus(uint256 tokenId, uint8 status);
    error NotCeremonyDeployer(address caller);
    error GovernanceAlreadyBound();
    error GovernanceIsCeremonyDeployer(address governance);
    error BindMissing();
    error Sealed();
    error NotSealed();

    /// @notice ERC-5192: the token is locked (soulbound) from mint.
    event Locked(uint256 tokenId);
    event Minted(uint256 indexed tokenId, address indexed to, address indexed attestor, uint256 nullifier);
    event Suspended(uint256 indexed tokenId);
    event Unsuspended(uint256 indexed tokenId);
    event Lapsed(uint256 indexed tokenId);
    event GovernanceBound(address indexed governance);
    event SbtSealed();
    event Rejoined(uint256 indexed tokenId);
    /// Checkpoint writes, with both values Checkpoints.push returns (none is dropped; TOK-REV-9 P1).
    event LiveCheckpointed(uint256 indexed tokenId, uint256 previousFlag, uint256 flag, uint256 previousCount, uint256 count);
    event AttestorLiveCheckpointed(address indexed attestor, uint256 previousCount, uint256 count);
    event AttestedUntilCheckpointed(uint256 indexed tokenId, uint256 previousUntil, uint256 until);

    // ── construction ───────────────────────────────────────────────────

    /// @param registry_        AttestorRegistry; governance must name this contract as the
    ///                         SCOPE minter (`setMinter(1, this)`) before the first mint
    /// @param verifier_        CitrateMembershipVerifier (I3-1) reading `registry_` as root source
    /// @param ceremonyDeployer_ the ceremony key (explicit: under CREATE2 msg.sender is the factory)
    /// @param revocationLimit_ d: seconds one proof keeps a token attested
    ///                         (genesis: IDENTITY_REVOCATION_TIME_LIMIT_DAYS x 86400)
    /// @param slasher_         ValidatorRegistry v2's slashing path (its precomputed CREATE2
    ///                         address); never changeable, so governance can never suspend
    constructor(
        IAttestorRegistry registry_,
        CitrateMembershipVerifier verifier_,
        address ceremonyDeployer_,
        uint64 revocationLimit_,
        address slasher_
    )
        ERC721("Citrate Member", "CIT-MEMBER")
        NonRevocationReproof(verifier_, SCOPE, revocationLimit_)
    {
        if (address(registry_) == address(0) || address(verifier_) == address(0) || slasher_ == address(0)) {
            revert ZeroAddress();
        }
        registry = registry_;
        slasher = slasher_;
        if (ceremonyDeployer_ == address(0)) revert ZeroAddress();
        ceremonyDeployer = InitialAdmin.check(ceremonyDeployer_);
    }

    // ── mint ───────────────────────────────────────────────────────────

    /// @notice Mints the next token to `to` from a Semaphore v4 membership proof against
    ///         `attestor`'s KYC-individual tree. Permissionless: the proof's message binds `to`.
    function mint(address attestor, CitrateMembershipVerifier.MembershipProof calldata p, address to)
        external
        returns (uint256 tokenId)
    {
        if (!isSealed) revert NotSealed();
        if (to == address(0)) revert ZeroAddress();
        if (_tokenOfWallet[to] != 0) revert WalletHasToken(to);
        uint256 message = membershipVerifier.mintMessage(address(this), to);
        // scope, attestor scope, root status, Groth16 proof; reverts on any failure
        uint64 asOf = membershipVerifier.verify(attestor, SCOPE, p, message);

        tokenId = ++_minted;
        _tokens[tokenId] = Token({
            mintedAt: uint64(block.timestamp),
            mintAttestor: attestor,
            nullifier: p.nullifier
        });
        _status[tokenId] = STATUS_ACTIVE;
        _tokenOfNullifier[p.nullifier] = tokenId;
        _tokenOfWallet[to] = tokenId;
        _enterLive(tokenId, attestor);
        _bindAttestation(tokenId, p.nullifier, attestor, asOf);
        _mint(to, tokenId); // no receiver callback
        emit Locked(tokenId);
        emit Minted(tokenId, to, attestor, p.nullifier);
        // Interaction last (checks-effects-interactions): attestor active and scoped, nullifier
        // fresh (then burned), under the cap. A revert here undoes the whole mint.
        registry.consumeMint(SCOPE, attestor, p.nullifier);
    }

    /// @dev NonRevocationReproof hook: a re-proof is accepted for an Active or a Lapsed token
    ///      (re-proving is how a lapsed token comes back), never for a suspended one.
    function _isTokenLive(uint256 tokenId) internal view override returns (bool) {
        uint8 st = _status[tokenId];
        return st == STATUS_ACTIVE || st == STATUS_LAPSED;
    }

    /// @dev Every accepted attestation (mint and re-proof): record attestedUntil from now on, and
    ///      bring a Lapsed token straight back (A2C-15). Never touches Suspended (A2C-02).
    function _onAttested(uint256 tokenId, uint64 asOf) internal override {
        (uint208 prevUntil, uint208 until) =
            _untilHistory[tokenId].push(uint48(block.timestamp), uint208(asOf) + revocationLimit);
        emit AttestedUntilCheckpointed(tokenId, prevUntil, until);
        if (_status[tokenId] == STATUS_LAPSED && block.timestamp < uint256(asOf) + revocationLimit) {
            _status[tokenId] = STATUS_ACTIVE;
            _enterLive(tokenId, _tokens[tokenId].mintAttestor);
            emit Rejoined(tokenId);
        }
    }

    // ── lapse sync (owner 2026-11-30 05:20Z) ──────────────────────────

    /// @notice Moves `tokenId` out of the electorate if its attestation lapsed, or back in if it
    ///         re-proved. Permissionless and idempotent. Returns true iff the status changed.
    function syncAttestation(uint256 tokenId) public returns (bool changed) {
        uint8 st = _status[tokenId];
        if (st == STATUS_ACTIVE && !isAttested(tokenId)) {
            _status[tokenId] = STATUS_LAPSED;
            _leaveLive(tokenId, _tokens[tokenId].mintAttestor);
            emit Lapsed(tokenId);
            return true;
        }
        if (st == STATUS_LAPSED && block.timestamp < attestedUntil(tokenId)) {
            _status[tokenId] = STATUS_ACTIVE;
            _enterLive(tokenId, _tokens[tokenId].mintAttestor);
            emit Rejoined(tokenId);
            return true;
        }
        return false;
    }

    /// @notice Batch form of syncAttestation; returns how many statuses changed.
    function syncAttestations(uint256[] calldata tokenIds) external returns (uint256 changed) {
        for (uint256 i; i < tokenIds.length; ++i) {
            if (syncAttestation(tokenIds[i])) ++changed;
        }
    }

    // ── suspension ─────────────────────────────────────────────────────

    /// @notice Consensus misconduct (the slasher only): out of the electorate and validation, from
    ///         Active or Lapsed. Only `unsuspend` (slasher or governance) ever leaves Suspended.
    function suspend(uint256 tokenId) external {
        if (msg.sender != slasher) revert NotSlasher(msg.sender);
        uint8 st = _status[tokenId];
        // A2C-02: also from Lapsed, so a lapse (which the holder can trigger) never evades it.
        if (st != STATUS_ACTIVE && st != STATUS_LAPSED) revert BadStatus(tokenId, st);
        _status[tokenId] = STATUS_SUSPENDED; // sticky: no re-proof and no sync leaves it
        if (st == STATUS_ACTIVE) _leaveLive(tokenId, _tokens[tokenId].mintAttestor);
        emit Suspended(tokenId);
    }

    /// @notice Lifts a suspension (the slasher, or governance).
    function unsuspend(uint256 tokenId) external {
        if ((msg.sender != governance || governance == address(0)) && msg.sender != slasher) {
            revert NotStatusAuthority(msg.sender);
        }
        _requireStatus(tokenId, STATUS_SUSPENDED);
        emit Unsuspended(tokenId);
        if (block.timestamp < attestedUntil(tokenId)) {
            _status[tokenId] = STATUS_ACTIVE;
            _enterLive(tokenId, _tokens[tokenId].mintAttestor);
        } else {
            _status[tokenId] = STATUS_LAPSED; // still out of the electorate until it re-proves
            emit Lapsed(tokenId);
        }
    }

    // ── block-0 binds (ceremonyDeployer only, once, then seal) ─────────

    function bindGovernor(address governance_) external {
        _onlyCeremonyUnsealed();
        if (governance_ == address(0)) revert ZeroAddress();
        // Not the CREATE2 factory and not the deployer itself, like every block-0 bind.
        address g = InitialAdmin.check(governance_);
        if (g == ceremonyDeployer) revert GovernanceIsCeremonyDeployer(g);
        if (governance != address(0)) revert GovernanceAlreadyBound();
        governance = g;
        emit GovernanceBound(g);
    }

    function seal() external {
        _onlyCeremonyUnsealed();
        if (governance == address(0)) revert BindMissing();
        isSealed = true;
        emit SbtSealed();
    }

    function _onlyCeremonyUnsealed() internal view {
        if (msg.sender != ceremonyDeployer) revert NotCeremonyDeployer(msg.sender);
        if (isSealed) revert Sealed();
    }

    // ── ISbtElectorate ─────────────────────────────────────────────────

    /// @inheritdoc ISbtElectorate
    /// @dev Reverts (ERC721NonexistentToken) for a token never minted (tokens are never burned).
    function ownerOf(uint256 tokenId) public view override(ERC721, ISbtElectorate) returns (address) {
        return super.ownerOf(tokenId);
    }

    /// @inheritdoc ISbtElectorate
    /// @dev Exact without a sync: Active and attested now.
    function isLive(uint256 tokenId) public view returns (bool) {
        return _status[tokenId] == STATUS_ACTIVE && block.timestamp < attestedUntil(tokenId);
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
    /// @dev Live in the status history at t AND covered at t by the attestation in force at t
    ///      (A2C-15), so a lapsed token that nobody has synced cannot vote, even after a later
    ///      re-proof.
    function liveAt(uint256 tokenId, uint64 t) external view returns (bool) {
        uint48 k = _key(t);
        return _liveHistory[tokenId].upperLookup(k) == 1 && uint256(t) < _untilHistory[tokenId].upperLookup(k);
    }

    /// @inheritdoc ISbtElectorate
    function liveCountAt(uint64 t) external view returns (uint256) {
        return _liveCountHistory.upperLookup(_key(t));
    }

    // ── other views ────────────────────────────────────────────────────

    /// @notice Same as isLive (X7 name): minted and not suspended. Freshness of the
    ///         attestation is separate: isAttested / attestedUntil (NonRevocationReproof).
    function isActive(uint256 tokenId) external view returns (bool) {
        return isLive(tokenId);
    }

    function statusOf(uint256 tokenId) external view returns (uint8) {
        return _status[tokenId];
    }

    /// @notice Per-person identity key for NodeGrantPool (X8, INV-G5: a slash is recorded per
    ///         identity): the token's nullifier N = Poseidon(scope, secret). Fixed at mint; a
    ///         re-proof must carry the same nullifier (NonRevocationReproof.NullifierMismatch), and
    ///         a renewal keeps the holder secret, so it never changes; distinct secrets give
    ///         distinct values. 0 for an unminted token. Not personal data (INV-I1): it is the
    ///         public nullifier the mint already emitted.
    function identityOf(uint256 tokenId) external view returns (bytes32) {
        return bytes32(_tokens[tokenId].nullifier);
    }

    /// @notice Grant eligibility for NodeGrantPool (X8): live (Active and attested now) AND the
    ///         attestation is dated after the bound attestor's latest revocation (a fresh
    ///         re-proof, NonRevocationReproof.isPayoutEligible).
    function isEligible(uint256 tokenId) external view returns (bool) {
        return isLive(tokenId) && isPayoutEligible(tokenId);
    }

    /// @notice The attestor whose tree backed the mint; INV-I8 counts the token for it even if a
    ///         later re-proof uses another attestor (NonRevocationReproof.attestorOf).
    function mintAttestorOf(uint256 tokenId) external view returns (address) {
        return _tokens[tokenId].mintAttestor;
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

    /// @notice Live tokens backed by `attestor` as of time `t` (synced lapses only, like
    ///         liveCountAt).
    function liveByAttestorAt(address attestor, uint64 t) public view returns (uint256) {
        return _liveByAttestorHistory[attestor].upperLookup(_key(t));
    }

    /// @inheritdoc ISbtElectorate
    /// @dev min(liveByAttestorAt(a, t), registry.govCapBpsAt(a, t) x liveCountAt(t) / 10000):
    ///      every term as of t, so nothing done after a proposal's snapshot moves it.
    function countedForAttestorVoteAt(address attestor, uint64 t) external view returns (uint256) {
        uint48 k = _key(t);
        uint256 mine = _liveByAttestorHistory[attestor].upperLookup(k);
        uint256 cap = (uint256(registry.govCapBpsAt(attestor, t)) * _liveCountHistory.upperLookup(k)) / BPS;
        return mine < cap ? mine : cap;
    }

    function totalMinted() external view returns (uint256) {
        return _minted;
    }

    /// @notice The wallet's token (0 = none), its status and attestation expiry (L3-WP06 cards).
    function memberOf(address wallet) external view returns (uint256 tokenId, uint8 status, uint64 until) {
        tokenId = _tokenOfWallet[wallet];
        return (tokenId, _status[tokenId], attestedUntil(tokenId));
    }

    /// @notice Human-readable status for metadata and cards (A2C-15).
    function statusName(uint256 tokenId) public view returns (string memory) {
        uint8 st = _status[tokenId];
        if (st == STATUS_ACTIVE) return "active";
        if (st == STATUS_SUSPENDED) return "suspended";
        if (st == STATUS_LAPSED) return "lapsed";
        return "none";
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
        (string memory svg, uint256 palette) = MemberEmblem.render(holder);
        string memory status = statusName(tokenId);
        bytes memory json = abi.encodePacked(
            '{"name":"Citrate Member #',
            tokenId.toString(),
            '","description":"Soulbound Citrate membership token, minted by a zero-knowledge proof. It carries no personal data.","image":"data:image/svg+xml;base64,',
            Base64.encode(bytes(svg)),
            '","attributes":[{"trait_type":"Status","value":"',
            status,
            '"},{"trait_type":"Palette","value":"',
            palette.toString(),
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

    function _requireStatus(uint256 tokenId, uint8 want) internal view {
        uint8 st = _status[tokenId];
        if (st != want) revert BadStatus(tokenId, st);
    }

    function _enterLive(uint256 tokenId, address attestor) internal {
        (uint208 prevA, uint208 curA) =
            _liveByAttestorHistory[attestor].push(uint48(block.timestamp), uint208(++_liveByAttestor[attestor]));
        emit AttestorLiveCheckpointed(attestor, prevA, curA);
        uint256 live = ++_live;
        _record(tokenId, 1, live);
    }

    function _leaveLive(uint256 tokenId, address attestor) internal {
        (uint208 prevA, uint208 curA) =
            _liveByAttestorHistory[attestor].push(uint48(block.timestamp), uint208(--_liveByAttestor[attestor]));
        emit AttestorLiveCheckpointed(attestor, prevA, curA);
        uint256 live = --_live;
        _record(tokenId, 0, live);
    }

    /// @dev A second change in the same block overwrites the first (Checkpoints same-key push).
    function _record(uint256 tokenId, uint208 liveFlag, uint256 live) internal {
        uint48 nowKey = uint48(block.timestamp);
        (uint208 prevFlag, uint208 flag) = _liveHistory[tokenId].push(nowKey, liveFlag);
        (uint208 prevCount, uint208 count) = _liveCountHistory.push(nowKey, uint208(live));
        emit LiveCheckpointed(tokenId, prevFlag, flag, prevCount, count);
    }

    function _key(uint64 t) internal pure returns (uint48) {
        return t > type(uint48).max ? type(uint48).max : uint48(t);
    }
}
