// SPDX-License-Identifier: Apache-2.0
// Fixture for no-pii-storage.yml (TOK1B I3-7, INV-I1). `semgrep --test` checks that every
// `ruleid:` line is matched and every `ok:` line is not. Never compiled; not under src/.
pragma solidity ^0.8.26;

contract PiiInStorage {
    // ruleid: tok1b-i3-7-pii-state-variable
    bytes32 public subHash;
    // ruleid: tok1b-i3-7-pii-state-variable
    string private email;
    // ruleid: tok1b-i3-7-pii-state-variable
    uint64 internal dateOfBirth;
    // ruleid: tok1b-i3-7-pii-state-variable
    mapping(address => bytes32) public kycIdentity;
    // ruleid: tok1b-i3-7-pii-state-variable
    mapping(bytes32 => uint256) private _tokenIdPlusOneBySub;
    // ruleid: tok1b-i3-7-pii-state-variable
    bytes32 public passportNumberHash;
    // ruleid: tok1b-i3-7-pii-state-variable
    string public legalName;
    // ruleid: tok1b-i3-7-pii-state-variable
    bytes public faceTemplate;
    // ruleid: tok1b-i3-7-pii-state-variable
    bytes32 internal nationalIdHash;
    // ruleid: tok1b-i3-7-pii-state-variable
    string public nationality;
    // ruleid: tok1b-i3-7-pii-state-variable
    bytes32 public blindIndex;

    struct Member {
        // ruleid: tok1b-i3-7-pii-struct-field
        bytes32 subHash;
        // ruleid: tok1b-i3-7-pii-struct-field
        string phoneNumber;
        // ruleid: tok1b-i3-7-pii-struct-field
        bytes32 documentHash;
        // ok: tok1b-i3-7-pii-struct-field
        uint64 mintedAt;
        // ok: tok1b-i3-7-pii-struct-field
        uint8 status;
    }

    // ruleid: tok1b-i3-7-pii-event-param
    event MemberMinted(uint256 indexed tokenId, bytes32 indexed subHash);
    // ruleid: tok1b-i3-7-pii-event-param
    event Verified(address account, string email);

    bytes32 public tag;

    function setTag(string calldata email) external {
        // ruleid: tok1b-i3-7-pii-hash-of-string
        tag = keccak256(bytes(email));
    }

    function setDob(bytes memory dateOfBirth) external {
        // ruleid: tok1b-i3-7-pii-hash-of-string
        tag = sha256(dateOfBirth);
    }
}

abstract contract PiiInAbstractBase {
    // ruleid: tok1b-i3-7-pii-state-variable
    bytes32 internal emailHash;
}

// TOK-REV-2 #523 bypass cases (ordinary spellings of the same data).
contract PiiOrdinarySpellings {
    // ruleid: tok1b-i3-7-pii-state-variable
    mapping(bytes32 => uint256) private tokenOfSubHash;
    // ruleid: tok1b-i3-7-pii-state-variable
    mapping(bytes32 => uint256) private subHashToToken;
    // ruleid: tok1b-i3-7-pii-state-variable
    bytes32 public hashedSub;
    // ruleid: tok1b-i3-7-pii-state-variable
    bytes32 public nameHash;
    // ruleid: tok1b-i3-7-pii-state-variable
    string public userName;
    // ruleid: tok1b-i3-7-pii-state-variable
    bytes32 public kycTag;
    // ruleid: tok1b-i3-7-pii-state-variable
    uint16 public birthYear;
    // ruleid: tok1b-i3-7-pii-state-variable
    bytes32 public emailHash;

    // ruleid: tok1b-i3-7-pii-event-param
    event Bound(uint256 id, bytes32 hashedSub, string userName);

    bytes32 public last;

    function reg(string calldata name, string calldata oidcSubject) external {
        // ruleid: tok1b-i3-7-pii-hash-of-string
        last = keccak256(bytes(oidcSubject));
        // ok: tok1b-i3-7-pii-hash-of-string
        last = keccak256(bytes(name));
    }
}

contract AllowedInStorage {
    // ok: tok1b-i3-7-pii-state-variable
    mapping(uint8 => mapping(uint256 => bool)) private _nullifierUsed;
    // ok: tok1b-i3-7-pii-state-variable
    uint256 public commitmentRoot;
    // ok: tok1b-i3-7-pii-state-variable
    uint256 public revocationRoot;
    // ok: tok1b-i3-7-pii-state-variable
    mapping(uint256 => address) private _owner;
    // ok: tok1b-i3-7-pii-state-variable
    uint256 public liveCount;
    // ok: tok1b-i3-7-pii-state-variable
    address public subscriber;
    // ok: tok1b-i3-7-pii-state-variable
    string public className;
    // ok: tok1b-i3-7-pii-state-variable
    uint256 public subscriptionCount;
    // ok: tok1b-i3-7-pii-state-variable
    mapping(address => uint256) public submissions;
    // ok: tok1b-i3-7-pii-state-variable
    string public name;

    // ok: tok1b-i3-7-pii-event-param
    event Minted(uint256 indexed tokenId, address indexed to, address indexed attestor, uint256 nullifier);

    // ok: tok1b-i3-7-pii-hash-of-string
    bytes32 public constant ROLE = keccak256("REGISTRAR_ROLE");

    // ok: tok1b-i3-7-pii-state-variable
    uint256 public constant LIVENESS_SLASH_BPS = 10;

    // ok: tok1b-i3-7-pii-struct-field
    struct Claim {
        bytes32 subject;
        bytes4 interfaceId;
    }

    function stateHash(string calldata state) external pure returns (bytes32) {
        // ok: tok1b-i3-7-pii-hash-of-string
        return keccak256(bytes(state));
    }

    function domain() external pure returns (uint256) {
        // ok: tok1b-i3-7-pii-hash-of-string
        return uint256(keccak256("citrate-sbt")) >> 8;
    }
}
