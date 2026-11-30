// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

/// @title IPausable: what a named block-0 contract reads from the emergency pause
/// @notice TOK1B GOV-S1 G1-3 / internal audit A2C-08 (interface posted in codex/LOG.md
///         2026-11-30T08:08Z). Owner 2026-11-30 05:20Z (Q9): the emergency multisig may pause
///         NAMED contracts only, for at most 72 hours, with auto-expiry and no renewal without
///         governance. EmergencyPause (src/governance/EmergencyPause.sol) answers `isPaused`.
///         Block-0 contracts are immutable. EmergencyPause needs a sealed PrivilegedSunset and the
///         named targets in its constructor, so it is deployed after the named contracts; each
///         named contract therefore takes the pause by a one-shot `bindPause(IPausable)` (only its
///         ceremonyDeployer, once, before its `seal()`, which reverts BindMissing without it; the
///         canonical TOK1B BIND/SEAL INTERFACE, codex/LOG.md 08:41Z), and starts each named
///         function, which works only once sealed, with:
///
///             if (pause.isPaused(address(this))) revert IPausable.ContractPaused(address(this));
///
///         Named functions at the TOK1B genesis: Treasury.execute, FeeRouter.withdraw,
///         NodeGrantPool.grant, AttestorRegistry.commit. Nothing else consults the pause.
interface IPausable {
    /// @notice A named function was called while its contract is paused.
    error ContractPaused(address target);

    /// @notice True while `target` is paused; false once the pause expires or the transitional
    ///         roles end.
    function isPaused(address target) external view returns (bool);
}
