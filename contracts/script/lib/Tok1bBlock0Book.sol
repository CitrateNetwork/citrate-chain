// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

/// @title Tok1bBlock0Book: the TOK1B block-0 keep list and the code-set check (GEN-S1 N1-3)
/// @notice LEAD DECISION (OWNER-DELEGATED, both leads, 2026-11-30 08:04Z/08:05Z, crosswalk X22):
///         block 0 = the TOK1B set + the V060GenesisSpec set + ModelRegistry + InferenceRouter.
///         Everything else in DeployAll deploys after genesis by governance (TreasuryGovernor,
///         LoRAFactory, IPFSIncentives, ComputeMarketplace, ComputePool, ComputeVerifier,
///         ModelMarketplace, NematocystSlashing, X402Paywall, BulkComputeGateway), and nothing of
///         the legacy membership stake contracts is carried over (crosswalk, no carry-over).
///         GenesisCheck asserts the exact set: `checkCodeSet` refuses a missing keep-list
///         contract, any contract not on the list, a zero address, an address without code and
///         an address used twice; `checkCodeAccounts` refuses any block-0 code account that is
///         neither a book entry nor the Arachnid factory (TOK-CEREMONY F1: an anvil dump carries
///         the EIP-2935/4788/7002/7251 system predeploys).
///
///         Book names are the X22 names (core src-tauri/addresses/40204.canonical.json
///         `contracts` keys); an absent contract is absent from the book, never a zero address.
library Tok1bBlock0Book {
    address internal constant ARACHNID = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    uint256 internal constant TOK1B_COUNT = 19;
    uint256 internal constant V060_COUNT = 10;
    uint256 internal constant COUNT = TOK1B_COUNT + V060_COUNT + 2;

    /// The TOK1B set = the Tok1bCeremony phase (B21/B22, 2026-12-08): no Semaphore verifier (ADR
    /// G1); CitrateMembershipVerifierV2 (0x0131 STARK, G2); the ERC-4337 v0.7 EntryPoint and the
    /// PQAccount implementation and factory (every genesis holder is a factory PQAccount); the
    /// TEAM_VESTING wallet (owner round 6 item 5); the EntryPoint's SenderCreator child, booked at
    /// CREATE(EntryPoint, 1) (lead decision D). Equals core/economics tok1b::KEEP_LIST with the
    /// V060 set and ModelRegistry/InferenceRouter (30).
    function tok1b() internal pure returns (string[TOK1B_COUNT] memory n) {
        n = [
            "AttestorRegistry",
            "CitrateMembershipVerifierV2",
            "ValidatorRegistryV2",
            "MemberSBTv2",
            "PrivilegedSunset",
            "SbtGovernor",
            "Treasury",
            "Burner",
            "NodeGrantPool",
            "StakingTiers",
            "GovernedParameters",
            "FeeRouter",
            "EmergencyPause",
            "EntryPoint",
            "SenderCreator",
            "Paymaster",
            "PQAccount",
            "PQAccountFactory",
            "TeamVesting"
        ];
    }

    /// The V060GenesisSpec set (chain#461/#463; ProviderRegistry and GuardianCancellerV2 come
    /// from V060GovernanceSpec), as listed in the lead decision.
    function v060() internal pure returns (string[V060_COUNT] memory n) {
        n = [
            "WorkMarket",
            "FLRoundVerifier",
            "TaskVerifier",
            "DatasetRegistry",
            "ProviderRegistry",
            "GuardianCancellerV2",
            "GuardianRecoveryModuleV2",
            "UsageReceipts",
            "OrgBudgets",
            "WorkAttestations"
        ];
    }

    /// The whole keep list: TOK1B + V060GenesisSpec + ModelRegistry + InferenceRouter.
    function keepList() internal pure returns (string[] memory n) {
        n = new string[](COUNT);
        string[TOK1B_COUNT] memory a = tok1b();
        string[V060_COUNT] memory b = v060();
        uint256 k;
        for (uint256 i; i < a.length; ++i) {
            n[k++] = a[i];
        }
        for (uint256 i; i < b.length; ++i) {
            n[k++] = b[i];
        }
        n[k++] = "ModelRegistry";
        n[k++] = "InferenceRouter";
    }

    function _eq(string memory x, string memory y) private pure returns (bool) {
        return keccak256(bytes(x)) == keccak256(bytes(y));
    }

    function isKept(string memory name) internal pure returns (bool) {
        string[] memory k = keepList();
        for (uint256 i; i < k.length; ++i) {
            if (_eq(k[i], name)) return true;
        }
        return false;
    }

    /// One entry of a book: a keep-list name, a non-zero address with code. "" when it holds.
    function checkEntry(string memory name, address a) internal view returns (string memory) {
        if (!isKept(name)) return string.concat("not on the block-0 keep list: ", name);
        if (a == address(0)) return string.concat("zero address: ", name);
        if (a.code.length == 0) return string.concat("no code: ", name);
        return "";
    }

    /// GenesisCheck: the block-0 book equals the keep list exactly. "" when it holds.
    function checkCodeSet(string[] memory names, address[] memory addrs) internal view returns (string memory) {
        if (names.length != addrs.length) return "names/addresses length mismatch";
        for (uint256 i; i < names.length; ++i) {
            string memory e = checkEntry(names[i], addrs[i]);
            if (bytes(e).length != 0) return e;
            for (uint256 j; j < i; ++j) {
                if (_eq(names[i], names[j])) return string.concat("listed twice: ", names[i]);
                if (addrs[i] == addrs[j]) return string.concat("one address for two names: ", names[i]);
            }
        }
        string[] memory k = keepList();
        for (uint256 i; i < k.length; ++i) {
            bool found;
            for (uint256 j; j < names.length && !found; ++j) {
                found = _eq(k[i], names[j]);
            }
            if (!found) return string.concat("missing from block 0: ", k[i]);
        }
        return "";
    }

    /// GenesisCheck: every code account of the block-0 alloc is a book entry or the Arachnid
    /// factory. "" when it holds.
    function checkCodeAccounts(address[] memory codeAccounts, address[] memory bookAddrs)
        internal
        pure
        returns (string memory)
    {
        for (uint256 i; i < codeAccounts.length; ++i) {
            address c = codeAccounts[i];
            if (c == ARACHNID) continue;
            bool found;
            for (uint256 j; j < bookAddrs.length && !found; ++j) {
                found = bookAddrs[j] == c;
            }
            if (!found) return string.concat("a code account that is not in the book: ", _hex(c));
        }
        return "";
    }

    function _hex(address a) private pure returns (string memory) {
        bytes memory s = new bytes(42);
        bytes16 digits = "0123456789abcdef";
        s[0] = "0";
        s[1] = "x";
        uint160 v = uint160(a);
        for (uint256 i; i < 20; ++i) {
            uint8 b = uint8(v >> (8 * (19 - i)));
            s[2 + 2 * i] = digits[b >> 4];
            s[3 + 2 * i] = digits[b & 0x0f];
        }
        return string(s);
    }
}
