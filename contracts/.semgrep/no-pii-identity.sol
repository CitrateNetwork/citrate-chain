// SPDX-License-Identifier: Apache-2.0
// Fixture for no-pii-identity.yml (TOK1B I3-7, INV-I1, identity contracts). semgrep --test
// checks each annotated line. Never compiled; not under src/.
pragma solidity ^0.8.26;

contract IdentityContractBad {
    // ruleid: tok1b-i3-7-identity-no-string-storage
    string public label;
    // ruleid: tok1b-i3-7-identity-no-string-storage
    string internal note = "x";
    // ruleid: tok1b-i3-7-identity-no-string-storage
    mapping(uint256 => string) public memo;
    // ruleid: tok1b-i3-7-identity-no-string-storage
    mapping(string => uint256) public byText;
    // ruleid: tok1b-i3-7-identity-no-string-storage
    event Noted(uint256 id, string text);

    mapping(bytes32 => uint256) public tokenOf;
    bytes32 public last;

    function bind(string calldata anything, uint256 id) external {
        // ruleid: tok1b-i3-7-identity-no-hash-of-input
        last = keccak256(bytes(anything));
        // ruleid: tok1b-i3-7-identity-no-hash-keyed-storage
        tokenOf[keccak256(abi.encode(id))] = id;
    }

    /// TOK-REV-2 #523 probe: one local variable must not hide the flow.
    function reg(bytes calldata subject) external {
        bytes memory b = subject;
        // ruleid: tok1b-i3-7-identity-no-hash-of-input
        bytes32 k = keccak256(b);
        // ruleid: tok1b-i3-7-identity-no-hash-keyed-storage
        tokenOf[k] = 1;
    }

    function bindBytes(bytes calldata blob) external {
        // ruleid: tok1b-i3-7-identity-no-hash-of-input
        last = sha256(blob);
    }
}

contract IdentityContractOk {
    // ok: tok1b-i3-7-identity-no-string-storage
    uint256 public commitmentRoot;
    // ok: tok1b-i3-7-identity-no-hash-keyed-storage
    mapping(uint256 => uint256) public tokenOfNullifier;
    // ok: tok1b-i3-7-identity-no-string-storage
    event Minted(uint256 indexed tokenId, address indexed to, uint256 nullifier);
    bytes32 public log;

    function append(uint256 c) external {
        // ok: tok1b-i3-7-identity-no-hash-of-input
        log = keccak256(abi.encode(log, c));
    }

    function uri(uint256 id) external pure returns (string memory s) {
        // ok: tok1b-i3-7-identity-no-string-storage
        s = id == 0 ? "none" : "token";
    }
}
