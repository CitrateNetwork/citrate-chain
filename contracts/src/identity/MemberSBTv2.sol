// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {Governable} from "../lib/Governable.sol";
import {ISbtElectorate} from "../governance/ISbtElectorate.sol";
import {IAttestorRegistry} from "./IAttestorRegistry.sol";
import {IMembershipVerifier} from "./IMembershipVerifier.sol";

/// RED STUB (TOK1B I3-3): signatures only. Replaced by the implementation.
contract MemberSBTv2 is ERC721, Governable, ISbtElectorate {
    uint8 public constant SCOPE = 1;
    uint256 public constant NULLIFIER_DOMAIN = 0;
    uint64 public constant MAX_PROOF_AGE = 0;
    IAttestorRegistry public immutable registry;
    IMembershipVerifier public verifier;
    uint64 public immutable attestationWindow;

    error ZeroAddress();
    error InvalidWindow();
    error InvalidProof();
    error InvalidFieldElement();
    error ProofTimeOutOfRange(uint64 validAt);
    error WalletHasToken(address wallet);
    error Soulbound();
    error NotStatusAuthority(address caller);
    error BadStatus(uint256 tokenId, uint8 status);
    error UnknownRoot(uint256 root);
    error StaleRevocationRoot(uint256 root);
    error OutOfScope(address attestor);

    event Locked(uint256 tokenId);
    event Minted(uint256 indexed tokenId, address indexed to, address indexed attestor, uint256 nullifier);

    constructor(IAttestorRegistry r, IMembershipVerifier v, address g, uint64 w) ERC721("x", "x") Governable(g) {
        registry = r;
        verifier = v;
        attestationWindow = w;
    }

    function mint(address, address, uint256, uint256, uint256, uint64, uint256[8] calldata) external returns (uint256) {}
    function reprove(uint256, address, uint256, uint256, uint64, uint256[8] calldata) external {}
    function quarantine(uint256) external {}
    function unquarantine(uint256) external {}
    function revoke(uint256) external {}
    function setSlasher(address) external {}
    function setVerifier(address) external {}
    function ownerOf(uint256 id) public view override(ERC721, ISbtElectorate) returns (address) { return super.ownerOf(id); }
    function isLive(uint256) external pure returns (bool) { return false; }
    function isActive(uint256) external pure returns (bool) { return false; }
    function mintedAt(uint256) external pure returns (uint64) { return 0; }
    function liveCount() external pure returns (uint256) { return 0; }
    function statusOf(uint256) external pure returns (uint8) { return 0; }
    function attestedUntil(uint256) external pure returns (uint64) { return 0; }
    function attestorOf(uint256) external pure returns (address) { return address(0); }
    function tokenOfNullifier(uint256) external pure returns (uint256) { return 0; }
    function liveByAttestor(address) external pure returns (uint256) { return 0; }
    function countedForAttestorVote(address) external pure returns (uint256) { return 0; }
    function totalMinted() external pure returns (uint256) { return 0; }
    function memberOf(address) external pure returns (uint256, uint8, uint64) { return (0, 0, 0); }
    function locked(uint256) external pure returns (bool) { return false; }
}
