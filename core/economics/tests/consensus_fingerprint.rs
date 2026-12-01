//! Consensus fingerprint components (TOK1B-FP; `scripts/ci/consensus_fingerprint.py`).
//!
//! This test renders three of the four components of the chain-side consensus fingerprint
//! as plain `name=value` lines. The fourth (the source fingerprint of the consensus-critical
//! Rust files) is computed from git objects by the script, without a build.
//!
//! * `genesis.<profile>`: block 0 of every genesis profile the node compiles, built with
//!   the shared genesis code the node calls (`initialize_shared_genesis_state`,
//!   `create_canonical_genesis_block`, `calculate_canonical_block_hash`).
//! * `params`: the consensus parameters: the genesis-keyed chain parameters and hardening
//!   activations, the release genesis and checkpoint pins, and the finality, checkpoint,
//!   committee, GHOSTDAG, slot and gas constants.
//! * `vote_layout`: the `canonical_vote_message` byte layout, probed field by field (the
//!   173-byte vote message v2), plus the sha256 of a fixed sample message.
//!
//! Output: one line per value, `<component>|<line>`, written to the file named by
//! `CONSENSUS_FP_OUT` when set (the script sets it) and printed otherwise. The script
//! digests the lines and compares them with `consensus/FINGERPRINT.toml`. No digest is
//! pinned here: the declaration is that file, so a change shows up there in review.
//!
//! The MPT state root rule is process-wide, so everything runs in ONE test function in its
//! own test binary: the legacy profiles build with the rule unset, r1007 with it from 0.

use citrate_consensus::checkpoint::{
    canonical_vote_message, empty_accepted_root, VoteBinding, CITRATE_VOTE_DOMAIN_SEPARATOR,
};
use citrate_consensus::types::Hash;
use citrate_economics::genesis::{
    calculate_canonical_block_hash, create_canonical_genesis_block,
    initialize_shared_genesis_state, GenesisConfig, CANONICAL_GENESIS_TIMESTAMP,
};
use citrate_execution::executor::Executor;
use citrate_execution::StateDB;
use sha3::Digest as _;
use std::fmt::Write as _;
use std::sync::Arc;

/// Every genesis profile `node/src/genesis.rs` compiles, in its own order. A profile added
/// there without being added here fails `profile_list_matches_the_node`.
const PROFILES: &[&str] = &[
    "default",
    "testnet_beta",
    "team_testnet",
    "mainnet",
    "r1006",
    "r1007",
];

const NODE_GENESIS_SRC: &str = include_str!("../../../node/src/genesis.rs");

fn hex32(b: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(b))
}

fn config_for(profile: &str) -> GenesisConfig {
    match profile {
        "default" => GenesisConfig::default(),
        "testnet_beta" => GenesisConfig::testnet_beta(),
        "team_testnet" => GenesisConfig::team_testnet_genesis(),
        // Historical profile bytes remain pinned even though runtime selection rejects it.
        "mainnet" => GenesisConfig::mainnet_layout(),
        "r1006" => GenesisConfig::r1006().expect("the r1006 profile builds"),
        "r1007" => GenesisConfig::r1007().expect("the r1007 profile builds"),
        other => panic!("profile {other} has no config here; add it to config_for"),
    }
}

/// Block 0 of `profile` as the node builds it: r1007 is stamped at its ceremony timestamp
/// (`node/src/genesis.rs` initialize_genesis_state_with_profile), every other profile at
/// the canonical genesis timestamp.
fn genesis_lines(profile: &str) -> Vec<String> {
    let cfg = config_for(profile);
    let timestamp = if profile == "r1007" {
        citrate_economics::r1007::GENESIS_TIMESTAMP
    } else {
        CANONICAL_GENESIS_TIMESTAMP
    };
    let ex = Arc::new(Executor::with_chain_id(
        Arc::new(StateDB::new()),
        cfg.chain_id,
    ));
    let root = initialize_shared_genesis_state(&ex, &cfg).expect("genesis state builds");
    let mut block = create_canonical_genesis_block(timestamp);
    block.state_root = Hash::new(root);
    block.header.block_hash = calculate_canonical_block_hash(&block);
    let hash = *block.header.block_hash.as_bytes();
    let release_pinned = citrate_consensus::hardening::RELEASE_GENESIS
        .iter()
        .any(|(_, g)| *g == hash);
    let mut sorted: Vec<_> = cfg.accounts.iter().collect();
    sorted.sort_by_key(|a| a.address.0);
    let mut h = sha3::Sha3_256::new();
    for a in sorted {
        let mut line = format!(
            "{} {} {} code={} storage=",
            hex::encode(a.address.0),
            a.balance,
            a.nonce,
            a.code.as_deref().map(hex::encode).unwrap_or_default()
        );
        for (k, v) in &a.storage {
            let _ = write!(line, "{}:{},", hex::encode(k), hex::encode(v));
        }
        h.update(line.as_bytes());
        h.update(b"\n");
    }
    let alloc_digest: [u8; 32] = h.finalize().into();
    vec![
        format!("block_hash={}", hex32(&hash)),
        format!("state_root={}", hex32(&root)),
        format!("timestamp={timestamp}"),
        format!("chain_id={}", cfg.chain_id),
        format!("accounts={}", cfg.accounts.len()),
        format!("alloc_sha3={}", hex32(&alloc_digest)),
        format!("mining_pool_max={}", cfg.mining_pool_max),
        format!("total_preallocation={:?}", cfg.total_preallocation()),
        format!("release_genesis_pinned={release_pinned}"),
    ]
}

fn params_lines() -> Vec<String> {
    use citrate_consensus::{
        acceptance, checkpoint, checkpoint_gadget, genesis_params, ghostdag, hardening, slots,
        types, vrf,
    };
    let mut out = Vec::new();
    for (chain, g, p) in genesis_params::GENESIS_CHAIN_PARAMS {
        out.push(format!("chain_params.{chain}.{}={}", hex32(g), p.render()));
    }
    for (chain, g, a) in hardening::GENESIS_ACTIVATIONS {
        let rules = a
            .entries()
            .iter()
            .map(|(n, h)| {
                format!(
                    "{n}:{}",
                    h.map(|h| h.to_string()).unwrap_or_else(|| "unset".into())
                )
            })
            .collect::<Vec<_>>()
            .join("|");
        out.push(format!("activations.{chain}.{}={rules}", hex32(g)));
    }
    out.push(format!(
        "activations.wired={}",
        hardening::GenesisActivations::WIRED.join("|")
    ));
    out.push(format!(
        "pinned_activations={:?}",
        hardening::PINNED_ACTIVATIONS
    ));
    out.push(format!(
        "agent_precompiles_pins={:?}",
        citrate_execution::agent_fork::AGENT_PRECOMPILES_PINS
    ));
    for (chain, g) in hardening::RELEASE_GENESIS {
        out.push(format!("release_genesis.{chain}={}", hex32(g)));
    }
    for (g, h, b) in hardening::CANONICAL_CHECKPOINTS {
        out.push(format!(
            "canonical_checkpoint.{}.{h}={}",
            hex32(g),
            hex32(b)
        ));
    }
    for (chain, g) in checkpoint_gadget::CHECKPOINT_ENFORCEMENT_GENESES {
        out.push(format!("checkpoint_enforcement.{chain}={}", hex32(g)));
    }
    let consts: Vec<(&str, String)> = vec![
        // Finality and checkpoints.
        (
            "checkpoint.interval",
            checkpoint::CHECKPOINT_INTERVAL.to_string(),
        ),
        (
            "checkpoint.committee_size",
            checkpoint::CHECKPOINT_COMMITTEE_SIZE.to_string(),
        ),
        (
            "checkpoint.vote_depth",
            checkpoint::DEFAULT_VOTE_DEPTH.to_string(),
        ),
        (
            "checkpoint.min_finality_committee",
            checkpoint::MIN_FINALITY_COMMITTEE.to_string(),
        ),
        (
            "checkpoint.max_pending",
            checkpoint::MAX_PENDING_CHECKPOINTS.to_string(),
        ),
        (
            "checkpoint.max_finalized_in_memory",
            checkpoint::MAX_FINALIZED_IN_MEMORY.to_string(),
        ),
        (
            "checkpoint.committee_epoch_seed_domain",
            hex::encode(checkpoint::COMMITTEE_EPOCH_SEED_DOMAIN),
        ),
        (
            "gadget.voting_from_genesis",
            checkpoint_gadget::CHECKPOINT_VOTING_FROM_GENESIS.to_string(),
        ),
        (
            "gadget.genesis_committee_epoch",
            checkpoint_gadget::GENESIS_COMMITTEE_EPOCH.to_string(),
        ),
        (
            "gadget.early_vote_horizon",
            checkpoint_gadget::EARLY_VOTE_HORIZON_BLOCKS.to_string(),
        ),
        // GHOSTDAG and slots.
        ("ghostdag.k", ghostdag::GHOSTDAG_K.to_string()),
        ("ghostdag.max_parents", ghostdag::MAX_PARENTS.to_string()),
        (
            "ghostdag.mergeset_size_limit",
            ghostdag::MERGESET_SIZE_LIMIT.to_string(),
        ),
        ("ghostdag.merge_depth", ghostdag::MERGE_DEPTH.to_string()),
        (
            "ghostdag.merge_score_window",
            ghostdag::MERGE_SCORE_WINDOW.to_string(),
        ),
        ("ghostdag.window", ghostdag::GHOSTDAG_WINDOW.to_string()),
        (
            "ghostdag.pruning_depth",
            ghostdag::PRUNING_DEPTH.to_string(),
        ),
        (
            "ghostdag.merge_depth_activation_height",
            ghostdag::MERGE_DEPTH_ACTIVATION_HEIGHT.to_string(),
        ),
        ("slots.duration_secs", slots::SLOT_DURATION_SECS.to_string()),
        (
            "slots.max_future_drift_secs",
            slots::MAX_FUTURE_SLOT_DRIFT_SECS.to_string(),
        ),
        (
            "slots.held_future_horizon_secs",
            slots::HELD_FUTURE_HORIZON_SECS.to_string(),
        ),
        (
            "hardening.max_block_timestamp_advance_secs",
            hardening::MAX_BLOCK_TIMESTAMP_ADVANCE_SECS.to_string(),
        ),
        (
            "vrf.legacy_cutoff_height",
            vrf::DEFAULT_LEGACY_VRF_CUTOFF_HEIGHT.to_string(),
        ),
        ("types.work_unit", types::WORK_UNIT.to_string()),
        // Acceptance and gas.
        (
            "acceptance.include_gas_limit",
            acceptance::INCLUDE_GAS_LIMIT.to_string(),
        ),
        (
            "acceptance.accept_gas_limit",
            acceptance::ACCEPT_GAS_LIMIT.to_string(),
        ),
        (
            "acceptance.emission_attribution",
            format!("{:?}", acceptance::EMISSION_ATTRIBUTION),
        ),
        (
            "acceptance.red_fee_recipient",
            format!("{:?}", acceptance::RED_FEE_RECIPIENT),
        ),
        (
            "acceptance.commitment_validation",
            format!("{:?}", acceptance::COMMITMENT_VALIDATION),
        ),
        (
            "acceptance.model",
            format!("{:?}", acceptance::ACCEPTANCE_MODEL),
        ),
        (
            "acceptance.accepted_root_domain",
            hex::encode(acceptance::ACCEPTED_ROOT_DOMAIN),
        ),
        (
            "acceptance.receipt_root_domain",
            hex::encode(acceptance::RECEIPT_ROOT_DOMAIN),
        ),
        (
            "types.accepted_root_commit_domain",
            hex::encode(types::ACCEPTED_ROOT_COMMIT_DOMAIN),
        ),
        (
            "execution.canonical_base_fee_per_gas",
            citrate_execution::block_rewards::CANONICAL_BASE_FEE_PER_GAS.to_string(),
        ),
        (
            "execution.system_call_gas_limit",
            citrate_execution::block_rewards::SYSTEM_CALL_GAS_LIMIT.to_string(),
        ),
        (
            "execution.activation_gated",
            citrate_execution::build_features::ACTIVATION_GATED.join("|"),
        ),
        (
            "genesis.canonical_timestamp",
            CANONICAL_GENESIS_TIMESTAMP.to_string(),
        ),
        (
            "genesis.r1007_timestamp",
            citrate_economics::r1007::GENESIS_TIMESTAMP.to_string(),
        ),
    ];
    for (k, v) in consts {
        out.push(format!("{k}={v}"));
    }
    out
}

/// The vote message layout, probed: each input is changed in every byte and the changed
/// byte range is that field's offset and width. The ranges must tile the message after
/// the domain separator, in order, with nothing left over.
fn vote_layout_lines() -> Vec<String> {
    let chain = 0x0102_0304_0506_0708u64;
    let height = 0x1112_1314_1516_1718u64;
    let genesis = Hash::new([0x21; 32]);
    let block = Hash::new([0x31; 32]);
    let binding = VoteBinding {
        epoch: 0x4142_4344_4546_4748,
        state_root: Hash::new([0x51; 32]),
        accepted_root: Hash::new([0x61; 32]),
    };
    let base = canonical_vote_message(chain, &genesis, height, &block, &binding);
    let flip = |h: &Hash| {
        let mut b = *h.as_bytes();
        for x in &mut b {
            *x = !*x;
        }
        Hash::new(b)
    };
    let probes: Vec<(&str, Vec<u8>)> = vec![
        (
            "chain_id",
            canonical_vote_message(!chain, &genesis, height, &block, &binding),
        ),
        (
            "genesis_hash",
            canonical_vote_message(chain, &flip(&genesis), height, &block, &binding),
        ),
        (
            "epoch",
            canonical_vote_message(
                chain,
                &genesis,
                height,
                &block,
                &VoteBinding {
                    epoch: !binding.epoch,
                    ..binding
                },
            ),
        ),
        (
            "height",
            canonical_vote_message(chain, &genesis, !height, &block, &binding),
        ),
        (
            "block_hash",
            canonical_vote_message(chain, &genesis, height, &flip(&block), &binding),
        ),
        (
            "state_root",
            canonical_vote_message(
                chain,
                &genesis,
                height,
                &block,
                &VoteBinding {
                    state_root: flip(&binding.state_root),
                    ..binding
                },
            ),
        ),
        (
            "accepted_root",
            canonical_vote_message(
                chain,
                &genesis,
                height,
                &block,
                &VoteBinding {
                    accepted_root: flip(&binding.accepted_root),
                    ..binding
                },
            ),
        ),
    ];
    let mut fields = Vec::new();
    for (name, m) in &probes {
        assert_eq!(
            m.len(),
            base.len(),
            "{name}: the message length depends on a value"
        );
        let changed: Vec<usize> = (0..base.len()).filter(|&i| m[i] != base[i]).collect();
        let (first, last) = match (changed.first(), changed.last()) {
            (Some(f), Some(l)) => (*f, *l),
            _ => panic!("{name} is not bound by the vote message"),
        };
        assert_eq!(
            changed.len(),
            last - first + 1,
            "{name}: its bytes are not one contiguous range"
        );
        fields.push((first, changed.len(), *name));
    }
    fields.sort();
    let sep = CITRATE_VOTE_DOMAIN_SEPARATOR.len();
    assert_eq!(
        &base[..sep],
        CITRATE_VOTE_DOMAIN_SEPARATOR,
        "the message starts with the domain"
    );
    let mut at = sep;
    for (off, len, name) in &fields {
        assert_eq!(*off, at, "{name}: a gap or overlap before it");
        at += len;
    }
    assert_eq!(
        at,
        base.len(),
        "bytes after the last field are bound to nothing"
    );
    let mut out = vec![
        format!(
            "domain={}",
            String::from_utf8_lossy(CITRATE_VOTE_DOMAIN_SEPARATOR)
        ),
        format!("domain_len={sep}"),
    ];
    for (off, len, name) in &fields {
        out.push(format!("field.{name}=offset:{off},len:{len}"));
    }
    out.push(format!("len={}", base.len()));
    // The endianness and byte order of the integers are pinned by the sample's digest.
    let sample: [u8; 32] = sha3::Sha3_256::digest(&base).into();
    out.push(format!("sample_sha3={}", hex32(&sample)));
    out.push(format!(
        "empty_accepted_root={}",
        hex32(empty_accepted_root().as_bytes())
    ));
    out
}

/// The profile names `initialize_genesis_state_with_profile` refuses with ("known: ...").
fn node_known_profiles() -> Vec<String> {
    let start = NODE_GENESIS_SRC
        .find("is not compiled into this build (known:")
        .expect("node/src/genesis.rs names its known profiles");
    let rest = &NODE_GENESIS_SRC[start..];
    let open = rest.find("(known:").expect("known list") + "(known:".len();
    let close = rest[open..].find(')').expect("known list closes") + open;
    rest[open..close]
        .replace(['\\', '\n'], " ")
        .split(',')
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(""))
        .filter(|s| !s.is_empty())
        .collect()
}

#[test]
fn profile_list_matches_the_node() {
    let known = node_known_profiles();
    assert_eq!(
        known,
        PROFILES.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        "node/src/genesis.rs compiles another profile set: add it to PROFILES and config_for \
         (and declare the new genesis in consensus/FINGERPRINT.toml)"
    );
}

#[test]
fn consensus_fingerprint_components() {
    let mut out = String::new();
    citrate_execution::mpt_state_root::set_mpt_state_root_height(None);
    for p in PROFILES.iter().filter(|p| **p != "r1007") {
        for l in genesis_lines(p) {
            let _ = writeln!(out, "genesis.{p}|{l}");
        }
    }
    citrate_execution::mpt_state_root::set_mpt_state_root_height(Some(0));
    for l in genesis_lines("r1007") {
        let _ = writeln!(out, "genesis.r1007|{l}");
    }
    citrate_execution::mpt_state_root::set_mpt_state_root_height(None);
    for l in params_lines() {
        let _ = writeln!(out, "params|{l}");
    }
    for l in vote_layout_lines() {
        let _ = writeln!(out, "vote_layout|{l}");
    }
    assert!(!out.contains('\r'));
    match std::env::var_os("CONSENSUS_FP_OUT") {
        Some(path) => std::fs::write(&path, out.as_bytes()).expect("write CONSENSUS_FP_OUT"),
        None => print!("{out}"),
    }
}
