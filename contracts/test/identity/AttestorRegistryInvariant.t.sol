// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {AttestorRegistry} from "../../src/identity/AttestorRegistry.sol";
import {ClassGovernorHarness, SunsetHarness} from "./fixtures/ClassGovernorHarness.sol";
import {IPausable} from "../../src/governance/IPausable.sol";
import {PauseSwitch} from "../helpers/PauseSwitch.sol";

/// @notice Random walks over the actions of specs/tla/tok1b/AttestorRegistry.tla (Commit,
///         Revoke, Mint, RemoveAttestor, AddAttestor, Tick). Ghosts record what the spec's
///         ghosts record; the invariants are INV_I3, INV_I4 and INV_I5 (mint half).
contract AttestorRegistryHandler is Test {
    AttestorRegistry public reg;
    ClassGovernorHarness public gov;
    address public minter;
    address[2] public atts;
    uint8 internal constant KYC = 1;
    uint8 internal constant KYB = 2;
    uint32 public constant CAP = 2;
    uint64 public constant EPOCH = 1 hours;

    // ghosts
    mapping(uint256 => uint256) public consumedCount; // nullifier -> successful consumes
    uint256[] public consumed;
    bool public badCommit; // a commit succeeded out of scope or while inactive
    bool public badMint; // a mint succeeded for an inactive or unscoped attestor
    mapping(address => mapping(uint256 => uint256)) public mintsAt; // attestor -> epoch -> count
    uint256 public nextC = 1;
    uint256[] public committed;
    mapping(uint256 => address) public cAtt;
    mapping(uint256 => uint8) public cScope;

    constructor(AttestorRegistry reg_, ClassGovernorHarness gov_, address minter_, address a0, address a1) {
        reg = reg_;
        gov = gov_;
        minter = minter_;
        atts[0] = a0;
        atts[1] = a1;
    }

    function _att(uint256 i) internal view returns (address) {
        return atts[i % 2];
    }

    /// 12-limb test digest of id `x` (48 bytes, canonical for x < p).
    function d(uint256 x) public pure returns (bytes memory) {
        return bytes.concat(bytes16(0), bytes32(x));
    }

    function commit(uint256 ai, uint8 scopePick, uint256 root) external {
        address a = _att(ai);
        uint8 scope = scopePick % 2 == 0 ? KYC : KYB;
        root = bound(root, 1, 1000);
        bytes[] memory b = new bytes[](1);
        b[0] = d(nextC);
        bool inScope = reg.hasScope(a, scope);
        vm.prank(a);
        try reg.commit(scope, b, d(root)) {
            if (!inScope) badCommit = true;
            committed.push(nextC);
            cAtt[nextC] = a;
            cScope[nextC] = scope;
            nextC++;
        } catch {}
    }

    function revoke(uint256 ci, uint256 newRoot) external {
        if (committed.length == 0) return;
        uint256 c = committed[ci % committed.length];
        address a = cAtt[c];
        bytes[] memory b = new bytes[](1);
        b[0] = d(c);
        vm.prank(a);
        try reg.revoke(cScope[c], b, d(bound(newRoot, 1, 1000))) {} catch {}
    }

    function mint(uint256 ai, uint256 nullifier) external {
        address a = _att(ai);
        nullifier = bound(nullifier, 1, 20); // small space so reuse is attempted often
        bool ok = reg.hasScope(a, KYC);
        vm.prank(minter);
        try reg.consumeMint(KYC, a, d(nullifier)) {
            if (!ok) badMint = true;
            if (consumedCount[nullifier] == 0) consumed.push(nullifier);
            consumedCount[nullifier]++;
            mintsAt[a][block.timestamp / EPOCH]++;
        } catch {}
    }

    function removeAttestor(uint256 ai) external {
        try gov.exec(2, address(reg), abi.encodeCall(AttestorRegistry.removeAttestor, (_att(ai)))) {} catch {}
    }

    function addAttestor(uint256 ai, uint8 scopes) external {
        scopes = uint8(bound(scopes, 1, 3));
        try gov.exec(2, address(reg), abi.encodeCall(AttestorRegistry.addAttestor, (_att(ai), scopes, CAP, uint16(3300))))
        {} catch {}
    }

    function setScopes(uint256 ai, uint8 scopes) external {
        scopes = uint8(bound(scopes, 1, 7));
        try gov.exec(2, address(reg), abi.encodeCall(AttestorRegistry.setScopes, (_att(ai), scopes))) {} catch {}
    }

    function tick(uint256 dt) external {
        vm.warp(block.timestamp + bound(dt, 1, 2 * EPOCH));
    }

    function consumedLength() external view returns (uint256) {
        return consumed.length;
    }
}

contract AttestorRegistryInvariantTest is Test {
    AttestorRegistry internal reg;
    AttestorRegistryHandler internal h;
    ClassGovernorHarness internal gov;
    address internal minter = address(0x5B7);
    address internal a0 = address(0xA1);
    address internal a1 = address(0xA2);

    function setUp() public {
        vm.warp(1_800_000_000);
        gov = new ClassGovernorHarness();
        SunsetHarness sunset = new SunsetHarness();
        AttestorRegistry.InitialAttestor[] memory init = new AttestorRegistry.InitialAttestor[](2);
        init[0] = AttestorRegistry.InitialAttestor(a0, 1, 2, 3300);
        init[1] = AttestorRegistry.InitialAttestor(a1, 3, 2, 3300);
        reg = new AttestorRegistry(
            address(this),
            AttestorRegistry.Bounds({guardian: address(0x6A7D), mintEpochSeconds: 1 hours, maxMintCap: 500, maxGovCapBps: 3300}),
            init
        );
        reg.bindGovernor(address(gov));
        reg.bindSunset(address(sunset));
        reg.bindMinter(minter);
        reg.bindPause(IPausable(address(new PauseSwitch())));
        reg.seal();
        h = new AttestorRegistryHandler(reg, gov, minter, a0, a1);
        targetContract(address(h));
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 200
    /// INV_I3 (and INV_I2 per nullifier): every nullifier was consumed at most once.
    function invariant_I3_nullifierConsumedAtMostOnce() public view {
        uint256 n = h.consumedLength();
        for (uint256 i; i < n; ++i) {
            uint256 x = h.consumed(i);
            assertEq(h.consumedCount(x), 1);
            assertTrue(reg.isNullifierUsed(1, keccak256(h.d(x))));
        }
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 200
    /// INV_I4: no commit and no mint succeeded outside an active attestor's scope.
    function invariant_I4_onlyInScope() public view {
        assertFalse(h.badCommit());
        assertFalse(h.badMint());

    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 200
    /// INV_I5 (mint half): mints per attestor in the current epoch <= the cap.
    function invariant_I5_capPerEpoch() public view {
        uint256 e = block.timestamp / 1 hours;
        assertLe(h.mintsAt(a0, e), h.CAP());
        assertLe(h.mintsAt(a1, e), h.CAP());
        assertEq(reg.mintsThisEpoch(a0), h.mintsAt(a0, e));
        assertEq(reg.mintsThisEpoch(a1), h.mintsAt(a1, e));
    }
}
