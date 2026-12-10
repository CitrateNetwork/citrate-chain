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
///         Two profiles, written explicitly in the ceremony book (`genesis.keepProfile`) and never
///         inferred from what is booked (lead decision 2026-12-09T09:18Z item 1): FINAL is the whole
///         keep list (31); SOAK is the keep list without the six V060 contracts that have no
///         ceremony phase yet (`soakExcluded`, 25), and GenesisCheck asserts them ABSENT from a
///         soak block 0. Equals core/economics tok1b::KeepProfile.
///
///         Book names are the X22 names (core src-tauri/addresses/40204.canonical.json
///         `contracts` keys); an absent contract is absent from the book, never a zero address.
library Tok1bBlock0Book {
    address internal constant ARACHNID = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    uint256 internal constant TOK1B_COUNT = 19;
    uint256 internal constant V060_COUNT = 10;
    uint256 internal constant ROUND8_COUNT = 5;
    uint256 internal constant COUNT = TOK1B_COUNT + V060_COUNT + 2 + ROUND8_COUNT;
    uint8 internal constant PROFILE_SOAK = 1;
    uint8 internal constant PROFILE_FINAL = 2;
    string internal constant PROFILE_REQUIRED = "keep profile: \"soak\" or \"final\" (never inferred)";

    /// Keep-list contracts left out of the SOAK block 0 (= core tok1b::SOAK_EXCLUDED). Empty since
    /// owner round 8 (2026-12-09T16:55:19Z: the soak is the full system), which superseded the
    /// 09:18Z exclusion of six V060 contracts; the switch stays explicit, soak == final.
    function soakExcluded() internal pure returns (string[] memory n) {
        n = new string[](0);
    }

    /// The block-0 dependencies of the six V060 contracts (owner round 8 item 2/4; lead decisions
    /// 2026-12-09): the GovernanceTimelock (OZ TimelockController), FederatedRoundLedger (CUTOVER
    /// G-7), GuardianRecoveryModule v1, OrganizationSBT and AgentSBT.
    function round8() internal pure returns (string[ROUND8_COUNT] memory n) {
        n = ["GovernanceTimelock", "FederatedRoundLedger", "GuardianRecoveryModule", "OrganizationSBT", "AgentSBT"];
    }

    /// The book's `genesis.keepProfile` string -> PROFILE_SOAK / PROFILE_FINAL; anything else reverts.
    function profileOf(string memory name) internal pure returns (uint8) {
        if (_eq(name, "soak")) return PROFILE_SOAK;
        if (_eq(name, "final")) return PROFILE_FINAL;
        revert(PROFILE_REQUIRED);
    }

    function profileName(uint8 profile) internal pure returns (string memory) {
        if (profile == PROFILE_SOAK) return "soak";
        if (profile == PROFILE_FINAL) return "final";
        revert(PROFILE_REQUIRED);
    }

    function isSoakExcluded(string memory name) internal pure returns (bool) {
        string[] memory x = soakExcluded();
        for (uint256 i; i < x.length; ++i) {
            if (_eq(x[i], name)) return true;
        }
        return false;
    }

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

    /// The keep list of `profile`: FINAL = TOK1B + V060GenesisSpec + ModelRegistry +
    /// InferenceRouter (31); SOAK = that without `soakExcluded` (25), in the same order.
    function keepList(uint8 profile) internal pure returns (string[] memory n) {
        string[] memory full = _fullList();
        if (profile == PROFILE_FINAL) return full;
        if (profile != PROFILE_SOAK) revert(PROFILE_REQUIRED);
        uint256 kept;
        for (uint256 i; i < full.length; ++i) {
            if (!isSoakExcluded(full[i])) ++kept;
        }
        n = new string[](kept);
        uint256 k;
        for (uint256 i; i < full.length; ++i) {
            if (!isSoakExcluded(full[i])) n[k++] = full[i];
        }
    }

    function _fullList() private pure returns (string[] memory n) {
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
        string[ROUND8_COUNT] memory c = round8();
        for (uint256 i; i < c.length; ++i) {
            n[k++] = c[i];
        }
    }

    function _eq(string memory x, string memory y) private pure returns (bool) {
        return keccak256(bytes(x)) == keccak256(bytes(y));
    }

    function isKept(string memory name, uint8 profile) internal pure returns (bool) {
        string[] memory k = keepList(profile);
        for (uint256 i; i < k.length; ++i) {
            if (_eq(k[i], name)) return true;
        }
        return false;
    }

    /// One entry of a book: a name on the profile's keep list, a non-zero address with code.
    /// "" when it holds.
    function checkEntry(string memory name, address a, uint8 profile) internal view returns (string memory) {
        if (profile == PROFILE_SOAK && isSoakExcluded(name)) {
            return string.concat("excluded from the soak block 0: ", name);
        }
        if (!isKept(name, profile)) return string.concat("not on the block-0 keep list: ", name);
        if (a == address(0)) return string.concat("zero address: ", name);
        if (a.code.length == 0) return string.concat("no code: ", name);
        return "";
    }

    /// GenesisCheck: the block-0 book equals the profile's keep list exactly. "" when it holds.
    function checkCodeSet(string[] memory names, address[] memory addrs, uint8 profile)
        internal
        view
        returns (string memory)
    {
        if (names.length != addrs.length) return "names/addresses length mismatch";
        for (uint256 i; i < names.length; ++i) {
            string memory e = checkEntry(names[i], addrs[i], profile);
            if (bytes(e).length != 0) return e;
            for (uint256 j; j < i; ++j) {
                if (_eq(names[i], names[j])) return string.concat("listed twice: ", names[i]);
                if (addrs[i] == addrs[j]) return string.concat("one address for two names: ", names[i]);
            }
        }
        string[] memory k = keepList(profile);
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
