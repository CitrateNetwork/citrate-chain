//! TOK1B consensus hardening: the stricter signature and VRF rules that apply ONLY on a
//! TOK1B genesis.
//!
//! WHAT SWITCHES ON (from block 0 of a listed genesis; there is no height, because the
//! TOK1B genesis is a new chain and nothing before its block 0 is ever judged):
//!   * block signatures and the 0x0120 precompile use [`crate::crypto::verify_ed25519_strict`]
//!     (canonical key and signature encodings, no small-order or mixed-order key, canonical
//!     S, no small-order R);
//!   * the block VRF is RFC 9381 ECVRF-P256-SHA256-TAI checked against the VRF key bound
//!     to the proposer in the validator registry, never a key carried in the block.
//!
//! WHAT DOES NOT CHANGE: every genesis that exists today (r1005, r1006, r1007 and every
//! devnet profile) has no entry, so those rules stay exactly as they were. The table is
//! keyed by (chain id, block-0 hash) like [`crate::hardening::GENESIS_ACTIVATIONS`],
//! because r1005..r1007 and the TOK1B genesis all run chain id 40204. There is no env or
//! config override for any release, compiled or activated genesis: a node that switched the
//! rules on by itself would fork from its peers. The one opt-in (N1-4, below) applies only to
//! a rehearsal block 0 the node itself built, whose state carries a rehearsal note, so its
//! hash is never a ceremony hash.
//!
//! The TOK1B genesis entry is added by GEN-S1 (the block-0 builder) together with its other
//! per-genesis tables. Until then [`TOK1B_HARDENED_GENESES`] is empty.
//!
//! One process-wide store, published once at start-up by [`init_for_genesis`] before any
//! component that reads it is built.
//!
//! REHEARSAL GENESIS (N1-4, owner round 7 soak dry run): a local rehearsal node builds its own
//! TOK1B block 0 from a REHEARSAL ceremony allocation through the genesis builder, and only
//! then registers that block 0 here ([`register_rehearsal_genesis`]), so the TOK1B rules and
//! tables apply to it without a per-hash recompile. It is a two-key opt-in, never a silent
//! override: the node needs both its `[chain.tok1b_rehearsal]` section and the exact env
//! value [`REHEARSAL_OPT_IN_ENV`]` = 1` ([`RehearsalOptIn`]), it can register only the hash it
//! has just built, and only once per process. A release genesis, a genesis with compiled
//! activations and a compiled TOK1B genesis are refused ([`check_rehearsal`]), so a rehearsal
//! never changes the rules of a block 0 this release knows; the handshake's genesis check
//! keeps a rehearsal node off every other network. Production stays fail-closed: the
//! network cut compiles the TOK1B rows into the tables above (owner merge).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{OnceLock, RwLock};

/// The geneses on which the TOK1B hardening applies, as (chain id, block-0 hash): the network
/// cut's TOK1B genesis ([`crate::tok1b_cut`]).
pub const TOK1B_HARDENED_GENESES: &[(u64, [u8; 32])] =
    &[(crate::tok1b_cut::CHAIN_ID, crate::tok1b_cut::GENESIS)];

/// TOK1B launch requirement (lead decision 2026-12-08, REVIEWER-3 on chain#626/#548): the
/// ValidatorRegistryV2 genesis hash is recorded in the first blocks, while `blockhash(0)` is
/// still readable. Per TOK1B genesis, the block-0 address of ValidatorRegistryV2, as (chain
/// id, block-0 hash, registry address). Every node then makes the `recordGenesisHash()`
/// system call at the end of each block at heights 1..=[`GENESIS_HASH_RECORD_LAST_HEIGHT`]
/// (citrate-execution `Executor::record_genesis_hash`); the registry refuses every call after
/// the first, so it records once. The network cut's row ([`crate::tok1b_cut`]), with
/// [`TOK1B_HARDENED_GENESES`].
pub const TOK1B_GENESIS_HASH_RECORDERS: &[(u64, [u8; 32], [u8; 20])] = &[(
    crate::tok1b_cut::CHAIN_ID,
    crate::tok1b_cut::GENESIS,
    crate::tok1b_cut::VALIDATOR_REGISTRY_V2,
)];

/// The last height at which the record call is made: BLOCKHASH answers for the 256 most
/// recent blocks only, so block 0's hash is readable up to height 256.
pub const GENESIS_HASH_RECORD_LAST_HEIGHT: u64 = 256;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static RECORDER: RwLock<Option<[u8; 20]>> = RwLock::new(None);

/// Whether `(chain_id, genesis)` is a TOK1B genesis in `table`. No genesis known: `false`.
pub fn listed_in(table: &[(u64, [u8; 32])], chain_id: u64, genesis: Option<&[u8; 32]>) -> bool {
    genesis.is_some_and(|g| table.iter().any(|(c, h)| *c == chain_id && h == g))
}

/// Whether the TOK1B hardening governs a node on `chain_id` with block 0 `genesis`: a
/// compiled TOK1B genesis, or the rehearsal this process registered.
pub fn is_tok1b_genesis(chain_id: u64, genesis: Option<&[u8; 32]>) -> bool {
    listed_in(TOK1B_HARDENED_GENESES, chain_id, genesis)
        || rehearsal_in(registered_rehearsal().as_ref(), chain_id, genesis).is_some()
}

/// The env switch a rehearsal node must set to exactly `1` (with its `[chain.tok1b_rehearsal]`
/// section) before it may register a rehearsal TOK1B genesis.
pub const REHEARSAL_OPT_IN_ENV: &str = "CITRATE_TOK1B_REHEARSAL";

/// The operator's opt-in to a rehearsal TOK1B genesis: the exact value `1` of
/// [`REHEARSAL_OPT_IN_ENV`]. [`register_rehearsal_genesis`] takes it and also re-reads the env,
/// so no code path registers a rehearsal in a process that was not opted in.
#[derive(Debug)]
pub struct RehearsalOptIn(());

impl RehearsalOptIn {
    /// The opt-in from the process environment.
    pub fn from_env() -> Option<Self> {
        Self::from_value(std::env::var(REHEARSAL_OPT_IN_ENV).ok().as_deref())
    }

    /// The opt-in from a raw value: exactly `1`, nothing else.
    pub fn from_value(v: Option<&str>) -> Option<Self> {
        (v == Some("1")).then_some(Self(()))
    }
}

/// A rehearsal TOK1B genesis: the block 0 a rehearsal node built from a rehearsal ceremony
/// allocation (citrate-economics `tok1b::build_genesis`, `BuildMode::Rehearsal`), with the
/// per-genesis rows the builder's `tok1b-genesis-tables/1` record carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RehearsalGenesis {
    pub chain_id: u64,
    pub genesis_hash: [u8; 32],
    /// ValidatorRegistryV2's block-0 address (the `TOK1B_GENESIS_HASH_RECORDERS` row).
    pub genesis_hash_recorder: [u8; 20],
    /// The block-0 PQAccountFactory (bootstrap-EOA system table).
    pub pq_account_factory: [u8; 20],
    /// The block-0 ERC-4337 EntryPoint (bootstrap-EOA system table).
    pub entry_point: [u8; 20],
    /// The block-0 membership mint contract (MemberSBTv2; the `TOK1B_MEMBERSHIP_MINT` row the
    /// tx-size rule exempts, chain#627). STARK mode 1 member mints arrive wrapped in
    /// `EntryPoint.handleOps`, so the tx-size rule reads both this and [`Self::entry_point`].
    pub membership_mint: [u8; 20],
}

static REHEARSAL: OnceLock<RehearsalGenesis> = OnceLock::new();

/// Refuse a rehearsal that names a block 0 this release already knows (a release genesis, a
/// genesis with compiled activations, a compiled TOK1B genesis) or carries a zero hash or a
/// zero table address.
pub fn check_rehearsal(r: &RehearsalGenesis) -> Result<(), String> {
    let g = &r.genesis_hash;
    let hex_g = hex::encode(g);
    if *g == [0u8; 32] {
        return Err("a rehearsal TOK1B genesis needs a non-zero block-0 hash".into());
    }
    if crate::hardening::RELEASE_GENESIS
        .iter()
        .any(|(_, h)| h == g)
    {
        return Err(format!(
            "0x{hex_g} is a release genesis; it cannot be registered as a rehearsal"
        ));
    }
    if crate::hardening::GENESIS_ACTIVATIONS
        .iter()
        .any(|(_, h, _)| h == g)
    {
        return Err(format!(
            "0x{hex_g} has compiled genesis activations; it cannot be registered as a rehearsal"
        ));
    }
    if TOK1B_HARDENED_GENESES.iter().any(|(_, h)| h == g) {
        return Err(format!(
            "0x{hex_g} is a compiled TOK1B genesis; run it as compiled, not as a rehearsal"
        ));
    }
    for (what, a) in [
        (
            "ValidatorRegistryV2 (genesis-hash recorder)",
            r.genesis_hash_recorder,
        ),
        ("PQAccountFactory", r.pq_account_factory),
        ("EntryPoint", r.entry_point),
        ("membership mint (MemberSBTv2)", r.membership_mint),
    ] {
        if a == [0u8; 20] {
            return Err(format!(
                "a rehearsal TOK1B genesis needs a non-zero {what} address"
            ));
        }
    }
    Ok(())
}

/// Register the rehearsal TOK1B genesis for this process, before [`init_for_genesis`] and
/// before any component that reads a TOK1B table is built. Once per process: registering the
/// same rehearsal again is a no-op; a different one is refused.
///
/// The env opt-in is re-read here as well, so a token minted from a raw value cannot register a
/// rehearsal in a process the operator did not opt in.
pub fn register_rehearsal_genesis(
    r: RehearsalGenesis,
    _opt_in: &RehearsalOptIn,
) -> Result<(), String> {
    if RehearsalOptIn::from_env().is_none() {
        return Err(format!(
            "a rehearsal TOK1B genesis needs {REHEARSAL_OPT_IN_ENV}=1 in this process"
        ));
    }
    check_rehearsal(&r)?;
    let got = REHEARSAL.get_or_init(|| r);
    if *got != r {
        return Err(format!(
            "a different rehearsal TOK1B genesis (0x{}) is already registered in this process",
            hex::encode(got.genesis_hash)
        ));
    }
    Ok(())
}

/// The rehearsal TOK1B genesis this process registered, if any.
pub fn registered_rehearsal() -> Option<RehearsalGenesis> {
    REHEARSAL.get().copied()
}

/// `r` if it is the rehearsal for `(chain_id, genesis)` (pure).
pub fn rehearsal_in(
    r: Option<&RehearsalGenesis>,
    chain_id: u64,
    genesis: Option<&[u8; 32]>,
) -> Option<RehearsalGenesis> {
    let (r, g) = (r?, genesis?);
    (r.chain_id == chain_id && r.genesis_hash == *g).then_some(*r)
}

/// The registered rehearsal for `(chain_id, genesis)`, if this process registered one for it.
pub fn rehearsal_for(chain_id: u64, genesis: Option<&[u8; 32]>) -> Option<RehearsalGenesis> {
    rehearsal_in(registered_rehearsal().as_ref(), chain_id, genesis)
}

/// The membership mint of the rehearsal TOK1B genesis this process is running (registered and
/// published active by [`init_for_genesis`]), else `None`. The per-genesis rows that are compiled
/// constants elsewhere (chain#627 `tx_size::TOK1B_MEMBERSHIP_MINT` / `TOK1B_ENTRY_POINT`) fall back
/// to these so a rehearsal devnet runs the same STARK mint size rule as the cut.
pub fn rehearsal_membership_mint() -> Option<[u8; 20]> {
    if !active() {
        return None;
    }
    registered_rehearsal().map(|r| r.membership_mint)
}

/// The EntryPoint of the rehearsal TOK1B genesis this process is running (see
/// [`rehearsal_membership_mint`]).
pub fn rehearsal_entry_point() -> Option<[u8; 20]> {
    if !active() {
        return None;
    }
    registered_rehearsal().map(|r| r.entry_point)
}

/// The ValidatorRegistryV2 whose genesis hash a node on `(chain_id, genesis)` records: the
/// compiled row, else the registered rehearsal's.
pub fn resolve_recorder(chain_id: u64, genesis: Option<&[u8; 32]>) -> Option<[u8; 20]> {
    recorder_in(TOK1B_GENESIS_HASH_RECORDERS, chain_id, genesis)
        .or_else(|| rehearsal_for(chain_id, genesis).map(|r| r.genesis_hash_recorder))
}

/// The ValidatorRegistryV2 address `table` lists for `(chain_id, genesis)`, if any.
pub fn recorder_in(
    table: &[(u64, [u8; 32], [u8; 20])],
    chain_id: u64,
    genesis: Option<&[u8; 32]>,
) -> Option<[u8; 20]> {
    let g = genesis?;
    table
        .iter()
        .find(|(c, h, _)| *c == chain_id && h == g)
        .map(|(_, _, a)| *a)
}

/// Resolve from the compiled tables and publish process-wide. Returns the published value
/// of [`active`]. The genesis-hash recorder is published only for a hardened genesis.
pub fn init_for_genesis(chain_id: u64, genesis: Option<&[u8; 32]>) -> bool {
    let on = is_tok1b_genesis(chain_id, genesis);
    ACTIVE.store(on, Ordering::SeqCst);
    // The wrapped re-proof's large-cap height (owner decision 2026-12-20), from the ONE
    // genesis-keyed table, published with the TOK1B flag so every binary that calls this
    // (node, RPC node, reference tools) applies the same size rule. Off TOK1B: unset.
    crate::tx_size::set_membership_reprove_activation(if on {
        genesis
            .and_then(|g| crate::hardening::rules_for_genesis(chain_id, g))
            .and_then(|a| a.membership_reprove_large_input)
    } else {
        None
    });
    let recorder = if on {
        resolve_recorder(chain_id, genesis)
    } else {
        None
    };
    match RECORDER.write() {
        Ok(mut r) => *r = recorder,
        Err(p) => *p.into_inner() = recorder,
    }
    on
}

/// The process-wide ValidatorRegistryV2 address whose genesis hash every node records in
/// blocks 1..=256 (see [`TOK1B_GENESIS_HASH_RECORDERS`]). `None` off TOK1B.
pub fn genesis_hash_recorder() -> Option<[u8; 20]> {
    match RECORDER.read() {
        Ok(r) => *r,
        Err(p) => *p.into_inner(),
    }
}

/// Test hook (feature `test-hooks`, never in a node build): publish the flag
/// directly so integration tests can run the TOK1B-only rules (for example the
/// 0x0123 ML-DSA-65 precompile) before the TOK1B genesis entry exists. A node
/// binary cannot call it: the feature is only enabled as a dev-dependency.
#[cfg(feature = "test-hooks")]
pub fn publish_for_tests(on: bool) {
    ACTIVE.store(on, Ordering::SeqCst);
}

/// The process-wide value: `true` only on a TOK1B genesis. Default `false`.
pub fn active() -> bool {
    ACTIVE.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_release_genesis_is_hardened() {
        for (chain_id, genesis) in crate::hardening::RELEASE_GENESIS {
            assert_eq!(
                is_tok1b_genesis(*chain_id, Some(genesis)),
                *genesis == crate::tok1b_cut::GENESIS,
                "release genesis 0x{} must keep its rules (only the network cut's TOK1B genesis \
                 is hardened)",
                hex::encode(genesis)
            );
        }
        assert!(!is_tok1b_genesis(
            40204,
            Some(&crate::hardening::R1007_GENESIS)
        ));
        assert!(!is_tok1b_genesis(40204, None));
    }

    #[test]
    fn no_release_genesis_records_a_genesis_hash() {
        for (chain_id, genesis) in crate::hardening::RELEASE_GENESIS {
            let want = (*genesis == crate::tok1b_cut::GENESIS)
                .then_some(crate::tok1b_cut::VALIDATOR_REGISTRY_V2);
            assert_eq!(
                recorder_in(TOK1B_GENESIS_HASH_RECORDERS, *chain_id, Some(genesis)),
                want
            );
        }
        // The two tables list the same geneses (ToB sharp-edges review): a recorder for a
        // non-TOK1B genesis would change its state; a TOK1B genesis without one would skip the
        // launch-required record and leave every ValidatorRegistryV2 exit waiting for the
        // governance recovery.
        for (c, h, _) in TOK1B_GENESIS_HASH_RECORDERS {
            assert!(listed_in(TOK1B_HARDENED_GENESES, *c, Some(h)));
        }
        for (c, h) in TOK1B_HARDENED_GENESES {
            assert!(
                recorder_in(TOK1B_GENESIS_HASH_RECORDERS, *c, Some(h)).is_some(),
                "TOK1B genesis 0x{} has no genesis-hash recorder",
                hex::encode(h)
            );
        }
        let table = [(40204u64, [7u8; 32], [0x42u8; 20])];
        assert_eq!(
            recorder_in(&table, 40204, Some(&[7u8; 32])),
            Some([0x42u8; 20])
        );
        assert_eq!(recorder_in(&table, 40204, Some(&[8u8; 32])), None);
        assert_eq!(recorder_in(&table, 40205, Some(&[7u8; 32])), None);
        assert_eq!(recorder_in(&table, 40204, None), None);
    }

    #[test]
    fn a_listed_genesis_matches_on_chain_id_and_hash_only() {
        let table = [(40204u64, [7u8; 32])];
        assert!(listed_in(&table, 40204, Some(&[7u8; 32])));
        assert!(!listed_in(&table, 40205, Some(&[7u8; 32])));
        assert!(!listed_in(&table, 40204, Some(&[8u8; 32])));
        assert!(!listed_in(&table, 40204, None));
    }

    fn rehearsal(hash: [u8; 32]) -> RehearsalGenesis {
        RehearsalGenesis {
            chain_id: 40204,
            genesis_hash: hash,
            genesis_hash_recorder: [0x42; 20],
            pq_account_factory: [0x43; 20],
            entry_point: [0x44; 20],
            membership_mint: [0x45; 20],
        }
    }

    /// N1-4 (GENESIS-NODE): a rehearsal TOK1B genesis turns the TOK1B tables on for its own
    /// (chain id, block-0 hash) and nothing else: another hash, another chain id, or no
    /// genesis keeps every rule off.
    #[test]
    fn a_rehearsal_genesis_matches_its_own_chain_and_hash_only() {
        let r = rehearsal([0x5a; 32]);
        assert_eq!(rehearsal_in(Some(&r), 40204, Some(&[0x5a; 32])), Some(r));
        assert_eq!(rehearsal_in(Some(&r), 40204, Some(&[0x5b; 32])), None);
        assert_eq!(rehearsal_in(Some(&r), 1337, Some(&[0x5a; 32])), None);
        assert_eq!(rehearsal_in(Some(&r), 40204, None), None);
        assert_eq!(rehearsal_in(None, 40204, Some(&[0x5a; 32])), None);
    }

    /// No release genesis, no genesis with compiled activations, no compiled TOK1B genesis and
    /// the zero hash can ever be registered as a rehearsal: a rehearsal never changes the
    /// rules of a block 0 this release already knows.
    #[test]
    fn known_geneses_cannot_be_registered_as_rehearsals() {
        for (_, g) in crate::hardening::RELEASE_GENESIS {
            let e = check_rehearsal(&rehearsal(*g)).expect_err("a release genesis is refused");
            assert!(
                e.contains("release genesis"),
                "the refusal names a release genesis"
            );
        }
        for (_, g, _) in crate::hardening::GENESIS_ACTIVATIONS {
            assert!(check_rehearsal(&rehearsal(*g)).is_err());
        }
        for (_, g) in TOK1B_HARDENED_GENESES {
            assert!(check_rehearsal(&rehearsal(*g)).is_err());
        }
        assert!(check_rehearsal(&rehearsal([0; 32])).is_err());
        let mut zero_recorder = rehearsal([0x5a; 32]);
        zero_recorder.genesis_hash_recorder = [0; 20];
        assert!(check_rehearsal(&zero_recorder).is_err());
        let mut zero_factory = rehearsal([0x5a; 32]);
        zero_factory.pq_account_factory = [0; 20];
        assert!(check_rehearsal(&zero_factory).is_err());
        let mut zero_ep = rehearsal([0x5a; 32]);
        zero_ep.entry_point = [0; 20];
        assert!(check_rehearsal(&zero_ep).is_err());
        let mut zero_mint = rehearsal([0x5a; 32]);
        zero_mint.membership_mint = [0; 20];
        assert!(check_rehearsal(&zero_mint).is_err());
        assert_eq!(check_rehearsal(&rehearsal([0x5a; 32])), Ok(()));
    }

    /// The opt-in is the exact value "1"; anything else (unset, empty, "true", " 1") is off.
    #[test]
    fn the_rehearsal_opt_in_is_exactly_one() {
        assert!(RehearsalOptIn::from_value(Some("1")).is_some());
        for v in [
            None,
            Some(""),
            Some("0"),
            Some("true"),
            Some(" 1"),
            Some("1 "),
            Some("yes"),
        ] {
            assert!(RehearsalOptIn::from_value(v).is_none(), "{v:?}");
        }
    }

    /// With no rehearsal registered in this process (the test binary never registers one),
    /// nothing is a TOK1B genesis and no recorder resolves: the default is off.
    #[test]
    fn no_rehearsal_is_registered_by_default() {
        assert_eq!(registered_rehearsal(), None);
        assert_eq!(rehearsal_membership_mint(), None);
        assert_eq!(rehearsal_entry_point(), None);
        assert!(!is_tok1b_genesis(40204, Some(&[0x5a; 32])));
        assert_eq!(resolve_recorder(40204, Some(&[0x5a; 32])), None);
    }
}
