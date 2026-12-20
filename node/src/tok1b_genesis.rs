//! TOK1B N1-4 node path (GEN-S1, lane GENESIS-NODE): build a TOK1B block 0 from the ceremony
//! outputs and start a node on it.
//!
//! WHAT IT BUILDS: the allocation `tok1b-genesis-alloc/4` plus the GenesisCheck PASS file, the
//! code-account transfers PASS, the prior-genesis nonce-floor snapshots and the ceremony inputs
//! (env, `citrate_economics::tok1b_inputs`) go through the ONE genesis builder,
//! `citrate_economics::tok1b::build_genesis` (inputs from the env), which refuses on any check failure. Its
//! configuration is then seeded by the shared genesis function under the MPT state root rule
//! from block 0 (`citrate_consensus::hardening::TOK1B_ACTIVATIONS`), stamped with the ceremony's
//! genesis timestamp, and hashed exactly as a node stores its block 0
//! ([`block0`]). The same function backs `citrate genesis hash` (the activation-table input of
//! the network cut) and the rehearsal node, so the hash the command prints is the block 0 the
//! node runs.
//!
//! THE SOAK AND FINAL GENESES NEVER USE THE REHEARSAL PATH (lead rule 2026-12-09T07:05:08Z):
//! they are cut through the real network-cut path. That path compiles `tok1b` into
//! `COMPILED_GENESIS_PROFILES`, puts the TOK1B hash, its table rows and `GENESIS_ACTIVATIONS` row
//! into the compiled tables, and sets the boot nodes. X17 is satisfied there by the merged
//! pool-debit emission (#535/#537/#576), and there is no X17 waiver. The rehearsal path below is
//! only for rehearsals and canaries with test keys. It cannot build a ceremony block 0 anyway: a
//! `final` allocation is refused and the rehearsal note changes the hash.
//!
//! X17 STAYS: the `tok1b` profile is not in `genesis::COMPILED_GENESIS_PROFILES`, so a
//! production build refuses it on every chain id until the network cut compiles the TOK1B hash,
//! its table rows and the boot nodes (owner merge, after the pool-debit emission). The only way
//! a node runs a TOK1B block 0 before that is a REHEARSAL: `[chain] genesis_profile = "tok1b"`,
//! a `[chain.tok1b_rehearsal]` section naming the ceremony outputs, an allocation whose
//! `inputs_status` is `rehearsal` (a `final` allocation is refused on this path), and the exact
//! env opt-in `CITRATE_TOK1B_REHEARSAL=1`
//! (`citrate_consensus::tok1b_hardening::RehearsalOptIn`). A rehearsal block 0 carries the
//! rehearsal note ([`REHEARSAL_NOTE_ADDRESS`]), so its hash is never the hash of a ceremony
//! block 0 built from the same allocation (the command prints both). The node then registers
//! ONLY the block 0 it has just built; on every restart it rebuilds it and refuses a data
//! directory whose block 0 differs, and a node (or `citrate-node-app`) that opens a rehearsal
//! data directory without that registration is refused ([`DATA_DIR_MARKER`]). Rehearsals use
//! test keys and test ceremony inputs only: the chain id is 40204, so a transaction signed for
//! a rehearsal is a valid 40204 transaction.
//!
//! Data sources: the files named in `[chain.tok1b_rehearsal]` (or the command's flags), the
//! ceremony-input env, and the compiled builder (code pins, keep list, generated economics).

use anyhow::{anyhow, bail, Context, Result};
use citrate_consensus::tok1b_hardening::{
    register_rehearsal_genesis, RehearsalGenesis, RehearsalOptIn, REHEARSAL_OPT_IN_ENV,
};
use citrate_consensus::types::{Block, Hash};
use citrate_economics::genesis::GenesisConfig as EconomicsGenesisConfig;
use citrate_economics::nonce_floor::PriorChainSnapshot;
use citrate_economics::tok1b::{self, BuildMode};
use citrate_economics::tok1b_inputs::CeremonyInputs;
use citrate_economics::tok1b_pq::Tok1bGenesisTables;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

/// `[chain.tok1b_rehearsal]`: the ceremony outputs a rehearsal node builds its TOK1B block 0
/// from. Every field is required; there are no defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tok1bRehearsalConfig {
    /// The ceremony allocation, `tok1b-genesis-alloc/4`, `inputs_status = "rehearsal"`.
    pub alloc: PathBuf,
    /// The GenesisCheck PASS file (`scripts/genesis/tok1b_genesischeck_result.py`).
    pub genesis_check: PathBuf,
    /// The code-account value-transfer suite's PASS (`consensus/tok1b-code-account-transfers.result`).
    pub transfers_result: PathBuf,
    /// Final-head nonce-floor snapshots of every earlier 40204 genesis
    /// (`tok1b-nonce-floor-snapshot/1`); at least one.
    pub prior: Vec<PathBuf>,
    /// The label of this producer's coinbase PQAccount in the ceremony book (`pq_accounts`,
    /// owner round 7 item 8a). A producing rehearsal node takes its coinbase from the book,
    /// never from `[mining] coinbase` (which may only repeat it).
    #[serde(default)]
    pub producer: Option<String>,
}

/// A TOK1B block 0 the builder accepted.
#[derive(Debug, Clone)]
pub struct BuiltTok1bGenesis {
    /// The builder's configuration (what the node seeds).
    pub config: EconomicsGenesisConfig,
    /// Block 0's timestamp.
    pub timestamp: u64,
    /// Block 0's hash, as the node stores it.
    pub genesis_hash: [u8; 32],
    /// Block 0's state root.
    pub state_root: [u8; 32],
    /// The per-genesis table rows (`tok1b-genesis-tables/1`) for this block 0.
    pub tables: Tok1bGenesisTables,
    /// The ceremony book's PQAccounts (`pq_accounts`): (label, address).
    pub book_pq_accounts: Vec<(String, [u8; 20])>,
    /// The block-0 hash the same builder output has WITHOUT the rehearsal note: what a ceremony
    /// with this allocation would build. Equal to `genesis_hash` in ceremony mode; never equal
    /// to it in rehearsal mode ([`REHEARSAL_NOTE_ADDRESS`]).
    pub ceremony_equivalent_hash: [u8; 32],
}

/// Where a REHEARSAL TOK1B block 0 carries its note (a Solidity `string` at slot 0 of an
/// account with no code, nonce 1 and no balance, the r1006/r1007 note layout):
/// `0x000000000000000000000000000000C17A7E1B4E`. A rehearsal block 0 therefore never has the
/// hash of a ceremony block 0 built from the same allocation, and the builder refuses
/// code-less storage in any allocation, so no ceremony block 0 can carry it.
pub const REHEARSAL_NOTE_ADDRESS: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xC1, 0x7A, 0x7E, 0x1B, 0x4E,
];

/// The rehearsal note (part of the rehearsal block 0's state, so of its hash).
pub const REHEARSAL_NOTE: &str = "Citrate TOK1B: REHEARSAL genesis, not a release network";

/// `cfg` with the rehearsal note added (refused when the address already holds an account).
pub fn with_rehearsal_note(mut cfg: EconomicsGenesisConfig) -> Result<EconomicsGenesisConfig> {
    use citrate_execution::types::Address;
    let note = Address(REHEARSAL_NOTE_ADDRESS);
    if cfg.accounts.iter().any(|a| a.address == note) {
        bail!("the TOK1B allocation already holds an account at the rehearsal note address");
    }
    cfg.accounts
        .push(citrate_economics::genesis::GenesisAccount {
            address: note,
            balance: Default::default(),
            nonce: 1,
            code: None,
            storage: citrate_economics::r1006::solidity_string_slots(REHEARSAL_NOTE),
        });
    cfg.accounts.sort_by_key(|a| a.address.0);
    Ok(cfg)
}

impl BuiltTok1bGenesis {
    /// The rehearsal record the TOK1B tables resolve against for this block 0.
    pub fn rehearsal(&self) -> RehearsalGenesis {
        RehearsalGenesis {
            chain_id: self.tables.chain_id,
            genesis_hash: self.genesis_hash,
            genesis_hash_recorder: self.tables.genesis_hash_recorder,
            pq_account_factory: self.tables.factory,
            entry_point: self.tables.entry_point,
            membership_mint: self.tables.membership_mint,
        }
    }
}

fn read(path: &Path, what: &str) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("{what}: cannot read {}", path.display()))
}

/// Read the ceremony outputs and run the builder in `mode`; refuses on any check failure.
/// The ceremony inputs come from the env, exactly as the builder's ceremony host reads them
/// (a refusal names the input, never its value).
pub fn build(src: &Tok1bRehearsalConfig, mode: BuildMode) -> Result<BuiltTok1bGenesis> {
    let inputs = CeremonyInputs::read(&|k| std::env::var(k).ok())
        .map_err(|e| anyhow!("TOK1B ceremony inputs: {e}"))?;
    build_with_inputs(src, mode, &inputs)
}

/// [`build`] with the checked ceremony inputs `inputs`.
pub fn build_with_inputs(
    src: &Tok1bRehearsalConfig,
    mode: BuildMode,
    inputs: &CeremonyInputs,
) -> Result<BuiltTok1bGenesis> {
    let alloc = read(&src.alloc, "allocation")?;
    let check = read(&src.genesis_check, "GenesisCheck result")?;
    let transfers = read(&src.transfers_result, "code-account transfers result")?;
    if src.prior.is_empty() {
        bail!("the TOK1B builder needs at least one prior-genesis nonce-floor snapshot");
    }
    let prior = src
        .prior
        .iter()
        .map(|p| {
            let text = read(p, "prior-genesis snapshot")?;
            serde_json::from_str::<PriorChainSnapshot>(&text)
                .with_context(|| format!("prior-genesis snapshot {}", p.display()))
        })
        .collect::<Result<Vec<_>>>()?;
    let config = tok1b::build_genesis(&alloc, &prior, inputs, mode, Some(&transfers), Some(&check))
        .map_err(|e| anyhow!("TOK1B builder refused the allocation: {e}"))?;
    // Block 0's timestamp is the book's `genesis_timestamp` (the builder checks it is set, at or
    // before go time and not before any deployedAt; #561 a92f06f9, GENESIS-NODE T-1).
    let genesis_timestamp =
        tok1b::genesis_timestamp(&alloc).map_err(|e| anyhow!("TOK1B genesis timestamp: {e}"))?;
    let ceremony_block = block0(&config, genesis_timestamp)?;
    let ceremony_equivalent_hash = *ceremony_block.header.block_hash.as_bytes();
    // A rehearsal block 0 carries the rehearsal note, so its hash is never the ceremony's.
    let (config, block) = match mode {
        BuildMode::Ceremony => (config, ceremony_block),
        BuildMode::Rehearsal => {
            let marked = with_rehearsal_note(config)?;
            let b = block0(&marked, genesis_timestamp)?;
            (marked, b)
        }
    };
    let genesis_hash = *block.header.block_hash.as_bytes();
    if mode == BuildMode::Rehearsal && genesis_hash == ceremony_equivalent_hash {
        bail!("the rehearsal note did not change the block-0 hash");
    }
    let tables = tok1b::genesis_tables(&alloc, genesis_hash)
        .map_err(|e| anyhow!("TOK1B genesis tables: {e}"))?;
    if tables.chain_id != config.chain_id {
        bail!(
            "TOK1B genesis tables name chain {} but the builder built chain {}",
            tables.chain_id,
            config.chain_id
        );
    }
    Ok(BuiltTok1bGenesis {
        timestamp: genesis_timestamp,
        genesis_hash,
        state_root: *block.state_root.as_bytes(),
        config,
        tables,
        ceremony_equivalent_hash,
        book_pq_accounts: book_pq_accounts(&alloc)?,
    })
}

/// The ceremony book's PQAccounts from the allocation's `pq_accounts` map (address -> entry
/// with a `label`), as (label, address).
pub fn book_pq_accounts(alloc_json: &str) -> Result<Vec<(String, [u8; 20])>> {
    let v: serde_json::Value = serde_json::from_str(alloc_json).context("allocation: not JSON")?;
    let Some(map) = v.get("pq_accounts").and_then(|m| m.as_object()) else {
        return Ok(Vec::new());
    };
    map.iter()
        .map(|(addr, entry)| {
            let label = entry
                .get("label")
                .and_then(|l| l.as_str())
                .ok_or_else(|| anyhow!("pq_accounts {addr}: no label"))?;
            let bytes = hex::decode(addr.trim_start_matches("0x"))
                .with_context(|| format!("pq_accounts {addr}: not hex"))?;
            let a: [u8; 20] = bytes
                .try_into()
                .map_err(|_| anyhow!("pq_accounts {addr}: not 20 bytes"))?;
            Ok((label.to_string(), a))
        })
        .collect()
}

/// The coinbase of the producer labelled `label` in the ceremony book: exactly one book
/// PQAccount carries the label (owner round 7 item 8a: every producer's coinbase is its own
/// block-0 PQAccount).
pub fn producer_coinbase(book: &[(String, [u8; 20])], label: &str) -> Result<[u8; 20]> {
    if !is_producer_label(label) {
        bail!(
            "producer {label:?}: a producer coinbase is a book PQAccount labelled \
             producer:<0..6> (never a reserve, role or vesting account)"
        );
    }
    let mut hits = book.iter().filter(|(l, _)| l == label);
    match (hits.next(), hits.next()) {
        (Some((_, a)), None) => Ok(*a),
        (None, _) => bail!("the ceremony book has no PQAccount labelled {label:?} (producer)"),
        _ => bail!("the ceremony book labels more than one PQAccount {label:?}"),
    }
}

/// Whether `label` is one of the builder's compiled producer coinbase labels
/// (`citrate_economics::tok1b_block0::PRODUCER_LABELS`, `producer:0` .. `producer:6`).
pub fn is_producer_label(label: &str) -> bool {
    citrate_economics::tok1b_block0::PRODUCER_LABELS.contains(&label)
}

/// On a rehearsal TOK1B genesis the coinbase must be one of the book's producer PQAccounts,
/// not merely some code account (pure).
pub fn check_coinbase_in_book(book: &[(String, [u8; 20])], coinbase: [u8; 20]) -> Result<()> {
    if book
        .iter()
        .any(|(l, a)| *a == coinbase && is_producer_label(l))
    {
        return Ok(());
    }
    bail!(
        "TOK1B rehearsal: coinbase 0x{} is not a producer PQAccount of the ceremony book \
         (producer:<0..6>); set [chain.tok1b_rehearsal] producer",
        hex::encode(coinbase)
    )
}

/// The node's coinbase for a TOK1B producer: the book's address for its label. A
/// `[mining] coinbase` that names another address is refused (pure).
pub fn coinbase_from_book(configured: &str, book_coinbase: [u8; 20]) -> Result<String> {
    let want = hex::encode(book_coinbase);
    let have = configured.trim_start_matches("0x").to_ascii_lowercase();
    if !have.is_empty() && have != want {
        bail!(
            "[mining] coinbase 0x{have} is not this producer's coinbase PQAccount 0x{want} from \
             the ceremony book; leave it empty or set it to the book's address"
        );
    }
    Ok(want)
}

/// keccak256 of empty code (what an account without code may carry as its code hash).
const KECCAK_EMPTY: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

/// Whether an account with code hash `code_hash` has code (neither zero nor keccak(empty)).
pub fn has_code(code_hash: &[u8; 32]) -> bool {
    *code_hash != [0u8; 32] && *code_hash != KECCAK_EMPTY
}

/// Owner round 7 item 8: on a TOK1B genesis a producing node's coinbase must be a code account
/// (its own PQAccount). A codeless coinbase would earn nothing (chain#634 burns its reward), so
/// the node refuses to start producing with one instead of producing for nothing (pure).
pub fn tok1b_coinbase_guard(
    tok1b: bool,
    mining: bool,
    coinbase: Option<[u8; 20]>,
    coinbase_code_hash: [u8; 32],
) -> Result<()> {
    if !tok1b || !mining {
        return Ok(());
    }
    let Some(cb) = coinbase else {
        bail!(
            "TOK1B genesis: a producing node needs a coinbase PQAccount (set \
             [chain.tok1b_rehearsal] producer to its ceremony-book label)"
        );
    };
    if !has_code(&coinbase_code_hash) {
        bail!(
            "TOK1B genesis: coinbase 0x{} has no code. Every producer's coinbase is its own \
             block-0 PQAccount (owner round 7 item 8); a codeless coinbase's reward burns \
             (chain#634). Refusing to start producing.",
            hex::encode(cb)
        );
    }
    Ok(())
}

/// Block 0 for the TOK1B configuration `cfg` stamped `timestamp`, built exactly as a node
/// builds and stores it (the shared genesis function, the canonical block layout and hash).
/// The TOK1B genesis runs the MPT state root rule from block 0
/// (`citrate_consensus::hardening::TOK1B_ACTIVATIONS`), so this publishes it from 0 for the
/// process first; the shared genesis function refuses a TOK1B block 0 under any other rule.
pub fn block0(cfg: &EconomicsGenesisConfig, timestamp: u64) -> Result<Block> {
    use citrate_execution::executor::Executor;
    use citrate_execution::StateDB;
    citrate_execution::mpt_state_root::set_mpt_state_root_height(
        citrate_consensus::hardening::TOK1B_ACTIVATIONS.mpt_state_root,
    );
    let ex = Arc::new(Executor::with_chain_id(
        Arc::new(StateDB::new()),
        cfg.chain_id,
    ));
    let root = citrate_economics::genesis::initialize_shared_genesis_state(&ex, cfg)
        .map_err(|e| anyhow!("TOK1B block 0: {e}"))?;
    let mut block = citrate_economics::genesis::create_canonical_genesis_block(timestamp);
    block.state_root = Hash::new(root);
    block.header.block_hash = citrate_economics::genesis::calculate_canonical_block_hash(&block);
    Ok(block)
}

/// The rehearsal TOK1B block 0 this process built and registered (node start-up only).
static BUILT: OnceLock<BuiltTok1bGenesis> = OnceLock::new();

/// The network cut's compiled TOK1B block 0 (`citrate_consensus::tok1b_cut`), built once per
/// process from the embedded block-0 inputs (`citrate_economics::tok1b_cut`) through the ONE
/// builder (`tok1b::compiled_genesis_config`) and seeded exactly as a node stores block 0. The
/// result must have the compiled hash: a build whose embedded inputs do not hash to
/// `tok1b_cut::GENESIS` is refused (the cut wrote inconsistent values).
static COMPILED: OnceLock<std::result::Result<BuiltTok1bGenesis, String>> = OnceLock::new();

/// [`COMPILED`]: the compiled TOK1B genesis, or why it does not build.
pub fn compiled() -> Result<&'static BuiltTok1bGenesis> {
    COMPILED
        .get_or_init(|| build_compiled().map_err(|e| format!("{e:#}")))
        .as_ref()
        .map_err(|e| anyhow!("the compiled TOK1B genesis (network cut): {e}"))
}

/// Build the compiled TOK1B block 0 (see [`compiled`]).
pub fn build_compiled() -> Result<BuiltTok1bGenesis> {
    let alloc = citrate_economics::tok1b_cut::ALLOC_JSON;
    let config = tok1b::compiled_genesis_config()
        .map_err(|e| anyhow!("TOK1B builder refused the compiled allocation: {e}"))?;
    let genesis_timestamp =
        tok1b::genesis_timestamp(alloc).map_err(|e| anyhow!("TOK1B genesis timestamp: {e}"))?;
    if genesis_timestamp != citrate_consensus::tok1b_cut::GENESIS_TIMESTAMP {
        bail!(
            "the compiled allocation's genesis timestamp {genesis_timestamp} is not the cut's {}",
            citrate_consensus::tok1b_cut::GENESIS_TIMESTAMP
        );
    }
    let block = block0(&config, genesis_timestamp)?;
    let genesis_hash = *block.header.block_hash.as_bytes();
    if genesis_hash != citrate_consensus::tok1b_cut::GENESIS {
        bail!(
            "the compiled block-0 inputs build 0x{}, not the cut's TOK1B genesis 0x{}",
            hex::encode(genesis_hash),
            hex::encode(citrate_consensus::tok1b_cut::GENESIS)
        );
    }
    let tables = tok1b::genesis_tables(alloc, genesis_hash)
        .map_err(|e| anyhow!("TOK1B genesis tables: {e}"))?;
    Ok(BuiltTok1bGenesis {
        timestamp: genesis_timestamp,
        genesis_hash,
        state_root: *block.state_root.as_bytes(),
        config,
        tables,
        ceremony_equivalent_hash: genesis_hash,
        book_pq_accounts: book_pq_accounts(alloc)?,
    })
}

/// The registered rehearsal block 0 for `chain_id`, if this process built one.
pub fn built_for(chain_id: u64) -> Option<&'static BuiltTok1bGenesis> {
    BUILT.get().filter(|b| b.config.chain_id == chain_id)
}

/// Whether a `tok1b` profile config asks for the rehearsal path, and whether it may: `None`
/// without a `[chain.tok1b_rehearsal]` section (the profile then stays refused, X17); the
/// section with any other profile, or without the env opt-in, is refused (pure).
pub fn rehearsal_sources<'a>(
    profile: Option<&str>,
    section: Option<&'a Tok1bRehearsalConfig>,
    opt_in: Option<RehearsalOptIn>,
) -> Result<Option<(&'a Tok1bRehearsalConfig, RehearsalOptIn)>> {
    let Some(src) = section else {
        return Ok(None);
    };
    if profile != Some(tok1b::PROFILE) {
        bail!(
            "[chain.tok1b_rehearsal] is set but genesis_profile is {profile:?}; a TOK1B \
             rehearsal runs only under genesis_profile = \"{}\"",
            tok1b::PROFILE
        );
    }
    let opt_in = opt_in.ok_or_else(|| {
        anyhow!(
            "[chain.tok1b_rehearsal] builds a REHEARSAL TOK1B block 0, which is not a release \
             network; set {REHEARSAL_OPT_IN_ENV}=1 to run one (local devnets with test keys \
             only)"
        )
    })?;
    Ok(Some((src, opt_in)))
}

/// Node start-up, before the chain database is opened: for a TOK1B rehearsal config, build
/// block 0 from the ceremony outputs (rehearsal mode), check it is for this chain id, register
/// it with the TOK1B tables, and keep it for the genesis build. Returns its hash; `None` for any
/// other config.
pub fn prepare_rehearsal(
    chain_id: u64,
    profile: Option<&str>,
    section: Option<&Tok1bRehearsalConfig>,
) -> Result<Option<[u8; 32]>> {
    Ok(prepare_rehearsal_node(chain_id, profile, section)?.map(|r| r.genesis_hash))
}

/// What a rehearsal node start-up resolved: its block 0 and, for a producer, its coinbase
/// PQAccount from the ceremony book.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreparedRehearsal {
    pub genesis_hash: [u8; 32],
    pub producer_coinbase: Option<[u8; 20]>,
}

/// [`prepare_rehearsal`], also resolving `producer` (the coinbase label) from the book.
pub fn prepare_rehearsal_node(
    chain_id: u64,
    profile: Option<&str>,
    section: Option<&Tok1bRehearsalConfig>,
) -> Result<Option<PreparedRehearsal>> {
    let Some((src, opt_in)) = rehearsal_sources(profile, section, RehearsalOptIn::from_env())?
    else {
        return Ok(None);
    };
    let built = build(src, BuildMode::Rehearsal)?;
    if built.config.chain_id != chain_id {
        bail!(
            "the TOK1B rehearsal allocation is for chain {}, but this node is configured for \
             chain {chain_id}",
            built.config.chain_id
        );
    }
    let producer_coinbase = src
        .producer
        .as_deref()
        .map(|label| producer_coinbase(&built.book_pq_accounts, label))
        .transpose()?;
    register_rehearsal_genesis(built.rehearsal(), &opt_in).map_err(|e| anyhow!("{e}"))?;
    let hash = built.genesis_hash;
    let kept = BUILT.get_or_init(|| built);
    if kept.genesis_hash != hash {
        bail!("a different TOK1B rehearsal block 0 is already built in this process");
    }
    tracing::warn!(
        "TOK1B REHEARSAL genesis 0x{} ({REHEARSAL_OPT_IN_ENV}=1): a local rehearsal, NOT a \
         release network. TOK1B rules and tables apply to this block 0 only. Emission runs \
         this build's rule (crosswalk X17 is cleared only by the network cut).",
        hex::encode(hash)
    );
    Ok(Some(PreparedRehearsal {
        genesis_hash: hash,
        producer_coinbase,
    }))
}

/// The `citrate genesis hash` report: the block-0 hash, its state root, the hash the same
/// allocation builds as a ceremony block 0, and the `tok1b-genesis-tables/1` rows the network
/// cut pastes into the compiled tables.
pub fn hash_report(b: &BuiltTok1bGenesis) -> String {
    format!(
        "TOK1B_GENESIS_HASH=0x{}\nBLOCK0_STATE_ROOT=0x{}\nCEREMONY_EQUIVALENT_HASH=0x{}\n\
         GENESIS_TIMESTAMP={}\nCHAIN_ID={}\nTABLES={}\n",
        hex::encode(b.genesis_hash),
        hex::encode(b.state_root),
        hex::encode(b.ceremony_equivalent_hash),
        b.timestamp,
        b.config.chain_id,
        b.tables.to_json()
    )
}

/// The file a rehearsal node writes into its data directory (the block-0 hash, hex): a node
/// that later opens that directory without rebuilding and registering the same rehearsal is
/// refused instead of running the rehearsal block 0 without the TOK1B rules.
pub const DATA_DIR_MARKER: &str = "TOK1B_REHEARSAL_GENESIS";

/// Refuse a data directory that holds a rehearsal block 0 unless this process registered that
/// same rehearsal (`registered`).
pub fn check_data_dir_marker(data_dir: &Path, registered: Option<[u8; 32]>) -> Result<()> {
    let path = data_dir.join(DATA_DIR_MARKER);
    let marked = match std::fs::read_to_string(&path) {
        Ok(t) => t.trim().to_string(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => bail!("{}: {e}", path.display()),
    };
    match registered {
        Some(h) if marked == hex::encode(h) => Ok(()),
        _ => bail!(
            "{} holds the TOK1B rehearsal genesis 0x{marked}; this node did not rebuild and \
             register it (it needs genesis_profile = \"tok1b\", [chain.tok1b_rehearsal] and \
             {REHEARSAL_OPT_IN_ENV}=1). Refusing to run it without the TOK1B rules.",
            data_dir.display()
        ),
    }
}

/// Record the rehearsal block 0 in its data directory (see [`DATA_DIR_MARKER`]).
pub fn write_data_dir_marker(data_dir: &Path, genesis: [u8; 32]) -> Result<()> {
    let path = data_dir.join(DATA_DIR_MARKER);
    std::fs::write(&path, hex::encode(genesis))
        .with_context(|| format!("cannot write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test sentinel, not a floor value.
    const TEST_SENTINEL: &str = "424242";

    fn section() -> Tok1bRehearsalConfig {
        Tok1bRehearsalConfig {
            alloc: "alloc.json".into(),
            genesis_check: "check.result".into(),
            transfers_result: "transfers.result".into(),
            prior: vec!["prior.json".into()],
            producer: None,
        }
    }

    /// The rehearsal path needs all three keys: the section, the `tok1b` profile and the
    /// exact env opt-in. Without the section nothing changes (the profile stays refused).
    #[test]
    fn a_rehearsal_needs_the_section_the_profile_and_the_opt_in() {
        let s = section();
        let tok1b = Some(tok1b::PROFILE);
        assert!(
            rehearsal_sources(tok1b, None, RehearsalOptIn::from_value(Some("1")))
                .expect("no section")
                .is_none()
        );
        assert!(
            rehearsal_sources(tok1b, Some(&s), RehearsalOptIn::from_value(Some("1")))
                .expect("all three keys")
                .is_some()
        );
        let e = rehearsal_sources(tok1b, Some(&s), RehearsalOptIn::from_value(None))
            .expect_err("no opt-in")
            .to_string();
        assert!(e.contains(REHEARSAL_OPT_IN_ENV), "{e}");
        for p in [None, Some("default"), Some("r1007")] {
            let e = rehearsal_sources(p, Some(&s), RehearsalOptIn::from_value(Some("1")))
                .expect_err("not the tok1b profile")
                .to_string();
            assert!(e.contains("genesis_profile"), "{e}");
        }
    }

    /// The section is strict TOML: every field required, no unknown keys.
    #[test]
    fn the_rehearsal_section_is_strict() {
        let ok = r#"
            alloc = "a.json"
            genesis_check = "c.result"
            transfers_result = "t.result"
            prior = ["p.json"]
        "#;
        let s: Tok1bRehearsalConfig = toml::from_str(ok).expect("full section");
        assert_eq!(s.prior.len(), 1);
        assert!(
            toml::from_str::<Tok1bRehearsalConfig>(&ok.replace("prior = [\"p.json\"]", ""))
                .is_err()
        );
        // Block 0's timestamp comes from the book, never from the node config.
        assert!(toml::from_str::<Tok1bRehearsalConfig>(&format!(
            "{ok}\ngenesis_timestamp = 1830297600"
        ))
        .is_err());
        assert!(toml::from_str::<Tok1bRehearsalConfig>(&format!("{ok}\nextra = 1")).is_err());
    }

    /// The builder refuses a FINAL (ceremony) allocation on the rehearsal path, before any
    /// block 0 is built: a rehearsal node can never register the ceremony genesis.
    #[test]
    fn a_final_allocation_is_refused_on_the_rehearsal_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let w = |name: &str, body: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, body).expect("write fixture");
            p
        };
        let src = Tok1bRehearsalConfig {
            alloc: w(
                "alloc.json",
                r#"{"format":"tok1b-genesis-alloc/4","profile":"tok1b","inputs_status":"final"}"#,
            ),
            genesis_check: w("check.result", "schema=1\nresult=PASS\n"),
            transfers_result: w("t.result", "schema=1\ncases=1\nfailures=0\nresult=PASS\n"),
            prior: vec![w(
                "prior.json",
                r#"{"schema":"tok1b-nonce-floor-snapshot/1","chain_id":40204,"genesis":"0x"#
                    .to_string()
                    .as_str(),
            )],
            producer: None,
        };
        // Test values (not the ceremony's): one sentinel for both floor bounds (no real bound
        // is ever written in the repository; tok1b_inputs' repository tripwire) and the
        // owner's backstop.
        use citrate_economics::tok1b_inputs as ti;
        let env = |k: &str| {
            if k == ti::EMISSION_TOPUP_TRIGGER_FLOOR_MIN.env
                || k == ti::EMISSION_TOPUP_TRIGGER_FLOOR_MAX.env
            {
                Some(TEST_SENTINEL.to_string())
            } else if k == ti::GENESIS_MAINNET_BACKSTOP_TIMESTAMP.env {
                Some(ti::OWNER_MAINNET_BACKSTOP_TIMESTAMP.to_string())
            } else {
                None
            }
        };
        let inputs = CeremonyInputs::read(&env).expect("test ceremony inputs");
        // A malformed prior snapshot is refused first (it is read before the builder runs).
        assert!(build_with_inputs(&src, BuildMode::Rehearsal, &inputs).is_err());
        let src = Tok1bRehearsalConfig {
            prior: vec![w(
                "prior2.json",
                r#"{"schema":"tok1b-nonce-floor-snapshot/1","chain_id":40204,"genesis":"0x0101010101010101010101010101010101010101010101010101010101010101","head_height":1,"head_hash":"0x0202020202020202020202020202020202020202020202020202020202020202","accounts":[]}"#,
            )],
            ..src
        };
        let e = format!(
            "{:#}",
            build_with_inputs(&src, BuildMode::Rehearsal, &inputs)
                .expect_err("a final alloc on the rehearsal path")
        );
        assert!(e.contains("inputs_status"), "{e}");
        // No prior snapshot: refused.
        let none = Tok1bRehearsalConfig {
            prior: vec![],
            ..src
        };
        assert!(build_with_inputs(&none, BuildMode::Rehearsal, &inputs).is_err());
    }

    /// A rehearsal block 0 carries the rehearsal note: refused when the address is taken,
    /// and the note changes the state (so the hash) of any configuration.
    #[test]
    fn the_rehearsal_note_is_added_once() {
        use citrate_execution::types::Address;
        let cfg = EconomicsGenesisConfig::default();
        let n = cfg.accounts.len();
        let marked = with_rehearsal_note(cfg).expect("note added");
        assert_eq!(marked.accounts.len(), n + 1);
        let note = marked
            .accounts
            .iter()
            .find(|a| a.address == Address(REHEARSAL_NOTE_ADDRESS))
            .expect("note account");
        assert!(note.balance.is_zero() && note.code.is_none() && note.nonce == 1);
        assert!(!note.storage.is_empty());
        assert!(
            with_rehearsal_note(marked).is_err(),
            "a second note is refused"
        );
    }

    /// The data-directory marker: absent is fine; present needs the same registered rehearsal.
    #[test]
    fn a_rehearsal_data_dir_needs_its_registered_rehearsal() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(check_data_dir_marker(dir.path(), None).is_ok());
        write_data_dir_marker(dir.path(), [0x5a; 32]).expect("marker");
        assert!(check_data_dir_marker(dir.path(), Some([0x5a; 32])).is_ok());
        let e = check_data_dir_marker(dir.path(), None)
            .expect_err("unregistered")
            .to_string();
        assert!(e.contains(REHEARSAL_OPT_IN_ENV), "{e}");
        assert!(check_data_dir_marker(dir.path(), Some([0x5b; 32])).is_err());
    }

    /// The child-process switch for [`rehearsal_child_parity`] (it registers the process-wide
    /// rehearsal and publishes the MPT rule, so it never runs in the shared test process).
    const TOK1B_CHILD_ENV: &str = "CITRATE_TOK1B_REHEARSAL_GENESIS_CHILD";

    /// N1-4 parity: the block 0 `citrate genesis hash` computes ([`block0`]) is the block 0 the
    /// node's genesis build stores under the `tok1b` profile for the registered rehearsal, and
    /// the rehearsal note moves the hash off the ceremony-equivalent one. Runs in a child.
    #[test]
    fn the_hash_command_block0_is_the_node_block0() {
        let exe = std::env::current_exe().expect("exe");
        let out = std::process::Command::new(exe)
            .args([
                "tok1b_genesis::tests::rehearsal_child_parity",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(TOK1B_CHILD_ENV, "1")
            .env(REHEARSAL_OPT_IN_ENV, "1")
            .env_remove(citrate_execution::mpt_state_root::MPT_STATE_ROOT_ENV)
            .output()
            .expect("spawn child");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "child failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn rehearsal_child_parity() {
        if std::env::var(TOK1B_CHILD_ENV).is_err() {
            return;
        }
        use citrate_execution::types::Address;
        use citrate_execution::StateDB;
        use citrate_storage::pruning::PruningConfig;
        // A TOK1B-shaped configuration (test values): the emission account holds its bucket
        // and one holder the rest, so it is the generated distribution in shape.
        let emission = tok1b::bucket_grains(tok1b::EMISSION_BUCKET).expect("bucket");
        let rest = citrate_economics::generated::MAX_SUPPLY_GRAINS - emission;
        let acct = |a: [u8; 20], g: u128| citrate_economics::genesis::GenesisAccount {
            address: Address(a),
            balance: primitive_types::U256::from(g),
            nonce: 0,
            code: None,
            storage: vec![],
        };
        let base = EconomicsGenesisConfig {
            chain_id: 40204,
            accounts: vec![
                acct(tok1b::EMISSION_POOL_ADDRESS.0, emission),
                acct([0x11; 20], rest),
            ],
            mining_pool_max: Default::default(),
            ..EconomicsGenesisConfig::default()
        };
        let ts = 1_830_297_600;
        let ceremony = block0(&base, ts).expect("ceremony-equivalent block 0");
        let marked = with_rehearsal_note(base).expect("note");
        let rehearsal = block0(&marked, ts).expect("rehearsal block 0");
        assert_ne!(ceremony.header.block_hash, rehearsal.header.block_hash);
        let hash = *rehearsal.header.block_hash.as_bytes();
        let built = BuiltTok1bGenesis {
            config: marked,
            timestamp: ts,
            genesis_hash: hash,
            state_root: *rehearsal.state_root.as_bytes(),
            tables: Tok1bGenesisTables {
                chain_id: 40204,
                genesis_hash: hash,
                genesis_hash_recorder: [0x42; 20],
                membership_mint: [0x45; 20],
                factory: [0x43; 20],
                entry_point: [0x44; 20],
                exempt_holders: vec![tok1b::EMISSION_POOL_ADDRESS.0],
                producer_coinbases: vec![],
            },
            ceremony_equivalent_hash: *ceremony.header.block_hash.as_bytes(),
            book_pq_accounts: vec![],
        };
        let opt_in = RehearsalOptIn::from_env().expect("child opt-in");
        register_rehearsal_genesis(built.rehearsal(), &opt_in).expect("register");
        assert!(BUILT.set(built).is_ok());
        // The node path: the rule published for the genesis build, then the profile build.
        crate::publish_mpt_rule_for_genesis_build(40204, Some(tok1b::PROFILE), None)
            .expect("the TOK1B rule publishes for the registered rehearsal");
        assert_eq!(
            citrate_execution::mpt_state_root::mpt_state_root_height(),
            Some(0)
        );
        let rt = tokio::runtime::Runtime::new().expect("rt");
        let stored = rt.block_on(async {
            let dir = tempfile::tempdir().expect("tempdir");
            let st = Arc::new(
                citrate_storage::StorageManager::new(dir.path(), PruningConfig::default())
                    .expect("storage"),
            );
            let ex = Arc::new(
                citrate_execution::executor::Executor::with_storage_and_chain_id(
                    Arc::new(StateDB::new()),
                    Some(st.state.clone()),
                    40204,
                ),
            );
            let cfg = crate::genesis::GenesisConfig {
                chain_id: 40204,
                ..Default::default()
            };
            crate::genesis::initialize_genesis_state_with_profile(
                st,
                ex,
                &cfg,
                Some(tok1b::PROFILE),
            )
            .await
            .expect("the node builds the registered rehearsal block 0")
        });
        assert_eq!(*stored.as_bytes(), hash);
        assert!(citrate_consensus::tok1b_hardening::is_tok1b_genesis(
            40204,
            Some(&hash)
        ));
        assert_eq!(
            citrate_consensus::hardening::rules_for_genesis(40204, &hash),
            Some(citrate_consensus::hardening::TOK1B_REHEARSAL_ACTIVATIONS)
        );
        // STARK mode 1 (owner round 8): the tx-size rule's per-genesis rows (chain#627) resolve
        // the registered rehearsal once the node publishes the TOK1B hardening for it.
        assert!(citrate_consensus::tok1b_hardening::init_for_genesis(
            40204,
            Some(&hash)
        ));
        assert_eq!(
            citrate_consensus::tok1b_hardening::rehearsal_membership_mint(),
            Some([0x45; 20])
        );
        assert_eq!(
            citrate_consensus::tok1b_hardening::rehearsal_entry_point(),
            Some([0x44; 20])
        );
        assert_eq!(
            citrate_consensus::tok1b_hardening::genesis_hash_recorder(),
            Some([0x42; 20])
        );
        println!("TOK1B rehearsal parity ok 0x{}", hex::encode(hash));
    }

    /// Owner round 7 item 8a: the producer's coinbase is the book's PQAccount for its label,
    /// exactly once; a configured coinbase may only repeat it.
    #[test]
    fn the_producer_coinbase_comes_from_the_book() {
        let alloc = r#"{"pq_accounts":{
            "0x1111111111111111111111111111111111111111":{"label":"producer:1"},
            "0x2222222222222222222222222222222222222222":{"label":"producer:2"},
            "0x3333333333333333333333333333333333333333":{"label":"producer:5"},
            "0x4444444444444444444444444444444444444444":{"label":"producer:5"},
            "0x5555555555555555555555555555555555555555":{"label":"RESERVE_A"}}}"#;
        let book = book_pq_accounts(alloc).expect("book");
        assert_eq!(
            producer_coinbase(&book, "producer:2").expect("one"),
            [0x22; 20]
        );
        assert!(producer_coinbase(&book, "producer:9").is_err());
        assert!(
            producer_coinbase(&book, "producer:5").is_err(),
            "duplicate label"
        );
        for not_a_producer in ["RESERVE_A", "producer:", "producer:x", "role:Guardian"] {
            assert!(
                producer_coinbase(&book, not_a_producer).is_err(),
                "{not_a_producer}"
            );
        }
        assert!(check_coinbase_in_book(&book, [0x11; 20]).is_ok());
        assert!(
            check_coinbase_in_book(&book, [0x55; 20]).is_err(),
            "a reserve PQAccount"
        );
        assert!(
            check_coinbase_in_book(&book, [0x66; 20]).is_err(),
            "not in the book"
        );
        let cb = [0x22u8; 20];
        assert_eq!(coinbase_from_book("", cb).expect("empty"), hex::encode(cb));
        assert_eq!(
            coinbase_from_book(&format!("0x{}", hex::encode(cb).to_uppercase()), cb)
                .expect("same address"),
            hex::encode(cb)
        );
        assert!(coinbase_from_book("0x1111111111111111111111111111111111111111", cb).is_err());
    }

    /// Owner round 7 item 8: a TOK1B producer refuses a codeless (or missing) coinbase; a
    /// non-producing node and every other genesis are not this guard's concern.
    #[test]
    fn a_tok1b_producer_refuses_a_codeless_coinbase() {
        let code = [0x5a; 32];
        let cb = Some([0x22u8; 20]);
        assert!(tok1b_coinbase_guard(true, true, cb, code).is_ok());
        for empty in [[0u8; 32], KECCAK_EMPTY] {
            let e = tok1b_coinbase_guard(true, true, cb, empty)
                .expect_err("codeless coinbase")
                .to_string();
            assert!(e.contains("has no code"), "{e}");
        }
        assert!(tok1b_coinbase_guard(true, true, None, code).is_err());
        assert!(tok1b_coinbase_guard(true, false, cb, [0u8; 32]).is_ok());
        assert!(tok1b_coinbase_guard(false, true, cb, [0u8; 32]).is_ok());
    }

    /// The network cut (go-day runbook D1 go/no-go): the compiled block-0 inputs build the
    /// compiled hash, and every compiled TOK1B table carries exactly that genesis's rows
    /// (`tok1b_pq::check_compiled_tables` against the builder's own tables: hardening, the
    /// ValidatorRegistryV2 recorder, the MemberSBTv2 mint, the EntryPoint, the bootstrap-EOA
    /// system table and the D1 emission profile).
    #[test]
    fn the_compiled_tables_carry_the_compiled_genesis() {
        crate::genesis::tok1b_cut_child(
            "tok1b_genesis::tests::tok1b_cut_child_compiled_tables_carry_the_compiled_genesis",
        );
    }

    #[test]
    fn tok1b_cut_child_compiled_tables_carry_the_compiled_genesis() {
        if std::env::var(crate::genesis::TOK1B_CUT_CHILD_ENV).is_err() {
            return;
        }
        use citrate_consensus::{
            tok1b_cut as cut, tok1b_eoa, tok1b_hardening, tok1b_profile, tx_size,
        };
        let built = compiled().expect("the compiled TOK1B genesis builds");
        assert_eq!(built.genesis_hash, cut::GENESIS);
        let exempt = [cut::EMISSION_POOL_HOLDER];
        let system: Vec<citrate_economics::tok1b_pq::SystemRow<'_>> =
            tok1b_eoa::TOK1B_SYSTEM_TABLES
                .iter()
                .map(|(c, g, t)| (*c, *g, t.pq_account_factory, t.entry_point, &exempt[..]))
                .collect();
        citrate_economics::tok1b_pq::check_compiled_tables(
            &built.tables,
            &citrate_economics::tok1b_pq::CompiledTables {
                hardened: tok1b_hardening::TOK1B_HARDENED_GENESES,
                recorders: tok1b_hardening::TOK1B_GENESIS_HASH_RECORDERS,
                membership_mint: tx_size::TOK1B_MEMBERSHIP_MINT,
                system: &system,
                entry_point: tx_size::TOK1B_ENTRY_POINT,
                emission_profiles: tok1b_profile::TOK1B_EMISSION_PROFILES,
            },
        )
        .expect("the compiled tables are the compiled genesis's rows");
        assert_eq!(built.tables.exempt_holders, exempt.to_vec());
        // The emission profile's clock window is the generated one the rule requires.
        assert_eq!(
            u128::from(tok1b_profile::TOK1B_EMISSION_CLOCK_WINDOW),
            citrate_economics::generated::EMISSION_CLOCK_MEDIAN_WINDOW
        );
        // Every producer coinbase of the cut is the book's producer:<i> PQAccount.
        for (i, cb) in cut::PRODUCER_COINBASES.iter().enumerate() {
            assert_eq!(
                producer_coinbase(&built.book_pq_accounts, &format!("producer:{i}")).expect("book"),
                *cb
            );
        }
        // The compiled genesis is a release genesis with the TOK1B activations.
        assert!(citrate_consensus::hardening::RELEASE_GENESIS
            .iter()
            .any(|(c, g)| *c == cut::CHAIN_ID && *g == cut::GENESIS));
        assert_eq!(
            citrate_consensus::hardening::rules_for_genesis(cut::CHAIN_ID, &cut::GENESIS),
            Some(citrate_consensus::hardening::TOK1B_ACTIVATIONS)
        );
    }

    /// EXPECTED RED while the cut is pre-staged (B-2): the values are a REHEARSAL run's until
    /// `scripts/genesis/tok1b/network_cut.py apply --final <final run>` writes the go-day ones.
    /// A placeholder cut can therefore never pass CI or merge.
    #[test]
    // The point of the test: CI fails while the generated constant says placeholder.
    #[allow(clippy::assertions_on_constants)]
    fn the_network_cut_carries_final_values() {
        assert!(
            !citrate_consensus::tok1b_cut::PLACEHOLDER,
            "the network cut still carries placeholder values ({}): run \
             scripts/genesis/tok1b/network_cut.py apply --final <the final gf.sh run>",
            citrate_consensus::tok1b_cut::CUT_LABEL
        );
    }
}
