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
    /// Block 0's timestamp (unix seconds), chosen by the ceremony.
    pub genesis_timestamp: u64,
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
    if src.genesis_timestamp == 0 {
        bail!("the TOK1B genesis timestamp must be set (unix seconds, chosen by the ceremony)");
    }
    let ceremony_block = block0(&config, src.genesis_timestamp)?;
    let ceremony_equivalent_hash = *ceremony_block.header.block_hash.as_bytes();
    // A rehearsal block 0 carries the rehearsal note, so its hash is never the ceremony's.
    let (config, block) = match mode {
        BuildMode::Ceremony => (config, ceremony_block),
        BuildMode::Rehearsal => {
            let marked = with_rehearsal_note(config)?;
            let b = block0(&marked, src.genesis_timestamp)?;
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
        timestamp: src.genesis_timestamp,
        genesis_hash,
        state_root: *block.state_root.as_bytes(),
        config,
        tables,
        ceremony_equivalent_hash,
    })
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
    Ok(Some(hash))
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
            genesis_timestamp: 1_830_297_600,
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
            genesis_timestamp = 1830297600
        "#;
        let s: Tok1bRehearsalConfig = toml::from_str(ok).expect("full section");
        assert_eq!(s.genesis_timestamp, 1_830_297_600);
        assert!(toml::from_str::<Tok1bRehearsalConfig>(
            &ok.replace("genesis_timestamp = 1830297600", "")
        )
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
            genesis_timestamp: 1,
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
            },
            ceremony_equivalent_hash: *ceremony.header.block_hash.as_bytes(),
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
            Some(citrate_consensus::hardening::TOK1B_ACTIVATIONS)
        );
        println!("TOK1B rehearsal parity ok 0x{}", hex::encode(hash));
    }
}
