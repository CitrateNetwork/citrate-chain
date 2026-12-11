#!/usr/bin/env python3
"""network_cut.py: write the TOK1B network cut from the final genesis run, in one command.

The chain network cut (go-day runbook D1, GENESIS-NODE section 4 step 1, blocker B-2) compiles ONE
TOK1B genesis into this release. Every value it compiles comes from the public outputs of the final
`gf.sh` run (GENESIS-FINAL section 5): nothing here is typed by hand, so go day is

    python3 scripts/genesis/tok1b/network_cut.py apply --final <dir>   # rewrite every value site
    python3 scripts/genesis/tok1b/network_cut.py check --final <dir>   # the tree equals <dir>

then the FINGERPRINT re-declare (clean clone, host 2) and review of a value-only diff.

<dir> holds the run's public files, exactly as gf.sh writes them to out/ (plus the priors):
    builder-1.txt              TOK1B_DRYRUN_GENESIS, GENESIS_TIMESTAMP, ALLOC_STATE_ROOT, TABLES
    tok1b-alloc.json           the allocation the builder accepted (tok1b-genesis-alloc/4, final)
    tok1b-genesischeck.result  its GenesisCheck PASS
    pins.json                  the ceremony compile's code pins
    book.json                  the ceremony book (DeployTok1bGenesis TOK1B_BOOK_OUT)
    holders-out.json           the holder PQAccounts (TOK1B_HOLDERS_OUT)
    prior-*.json               every earlier-genesis nonce-floor snapshot the builder took
                               (`citrate genesis prior-snapshot`), in file-name order
    bootnodes.txt              (optional) the soak boot list, one `noise_<key>@host:port` per line;
                               default: the r1007 fleet's boot1-3 + rpc (Noise keys survive a reroll)
    LABEL                      one line naming the run. ONLY a label starting with `FINAL ` (e.g.
                               `FINAL 2026-12-16T18:00Z: gf.sh final host 1, host-2 MATCH`) makes a
                               final cut; no LABEL, or any other label, is a PLACEHOLDER (fail closed)

What it writes (all generated; never edit by hand):
    core/consensus/src/tok1b_cut.rs          the genesis values every compiled table reads
    core/economics/src/tok1b_cut.rs          the block-0 code pins + the embedded block-0 inputs
    core/economics/assets/tok1b/*            the run's files themselves, byte for byte (the record
                                             CI re-checks: `check --final core/economics/assets/tok1b`)
    contracts/addresses/40204.json           the ROOT book every consumer reads, as the TOK1B root book
                                             (core#1680 / CUTOVER B-13 shape, see render_book); the r1007
                                             root book is archived at contracts/addresses/r1007/40204.root.json
    node/config/tok1b.toml                   the soak node config template (profile, hash, boots)
    core/economics/assets/tok1b/CUT_INPUTS.json  the sha256 of every input file and the label

Fail closed (exit 1, nothing written): a missing input, TABLES that disagree with the book or the
holders, a builder hash that is not the TABLES hash, a PASS whose alloc_sha256 is not the
allocation's, an allocation that is not `final`, a prior that is not tok1b-nonce-floor-snapshot/1
on chain 40204, or a malformed address/hash. Deterministic: no clock, no network.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CHAIN_ID = 40204
EMISSION_POOL = "0x000000000000000000000000000000c17a7ee001"
PRODUCERS = 7
ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")
HASH = re.compile(r"^0x[0-9a-f]{64}$")
NOISE = re.compile(r"^noise_[0-9a-f]{64}@[A-Za-z0-9.-]+:[0-9]{1,5}$")
R1007_FLEET = "scripts/ops/r1007/fleet.r1007.json"

OUT_CONSENSUS = "core/consensus/src/tok1b_cut.rs"
OUT_ECONOMICS = "core/economics/src/tok1b_cut.rs"
ASSETS = "core/economics/assets/tok1b"
OUT_BOOK = "contracts/addresses/40204.json"
FINAL_LABEL_PREFIX = "FINAL "
TRANSFERS_RESULT = "consensus/tok1b-code-account-transfers.result"
# Root-book fields consumers read (check_address_code.py rpcUrl; explorer links; core#1680's TOK1B
# book carries rpcUrl/explorerUrl too). Same hosts as r1007: the soak takes them over at the cut
# (runbook E5 confirms rpc.citrate.ai answers chain 40204 with the new block 0).
RPC_URL = "https://rpc.citrate.ai"
EXPLORER_URL = "https://explorer.citrate.ai"
# The precompiles a TOK1B node serves (core/execution/src/precompiles/mod.rs): r1007's set, minus
# 0x0108 InferenceProofVerify (TOK1B_RETIRED_PRECOMPILE_ADDRESSES; 0x0130 was never in the book),
# plus the post-quantum pair PQ_PRECOMPILE_ADDRESSES (0x0123 ML-DSA-65 verify, 0x0131 STARK verify).
TOK1B_PRECOMPILES = {
    "ModelDeploy": "0x0000000000000000000000000000000000000100",
    "ModelInference": "0x0000000000000000000000000000000000000101",
    "BatchInference": "0x0000000000000000000000000000000000000102",
    "ModelMetadata": "0x0000000000000000000000000000000000000103",
    "ModelBenchmark": "0x0000000000000000000000000000000000000105",
    "ModelEncryption": "0x0000000000000000000000000000000000000106",
    "TensorCommit": "0x0000000000000000000000000000000000000107",
    "MerkleVerifyTensor": "0x0000000000000000000000000000000000000109",
    "TensorMatmulQ16": "0x000000000000000000000000000000000000010a",
    "TensorDotQ16": "0x000000000000000000000000000000000000010b",
    "TensorSoftmaxQ16": "0x000000000000000000000000000000000000010c",
    "TensorReluQ16": "0x000000000000000000000000000000000000010d",
    "TensorLinearQ16": "0x000000000000000000000000000000000000010e",
    "TensorTransposeQ16": "0x000000000000000000000000000000000000010f",
    "BelnapAggregate": "0x0000000000000000000000000000000000000110",
    "RoutingInference": "0x0000000000000000000000000000000000000111",
    "Ed25519Verify": "0x0000000000000000000000000000000000000120",
    "Mldsa65Verify": "0x0000000000000000000000000000000000000123",
    "StarkVerify": "0x0000000000000000000000000000000000000131",
    "X402Eip712Verify": "0x0000000000000000000000000000000000000200",
    "X402TransferAuthVerify": "0x0000000000000000000000000000000000000201",
    "X402BatchPaymentVerify": "0x0000000000000000000000000000000000000202",
}
# The marker core (sync-addresses.py, network-profile.py, addresses.rs; core#1680) recognises a TOK1B
# block-0 root book by: the regenerator DeployTok1bGenesis.s.sol writes into its book.
TOK1B_REGENERATOR = "contracts/script/DeployTok1bGenesis.s.sol"
# Names that exist only in the r1007 book; a TOK1B root book naming one is refused (core#1680 R1007_ONLY).
R1007_ONLY = ("CitrateMemberSBT", "MembershipStakeVault", "ValidatorRegistry", "CitrateWalletFactory",
              "ContributionAccounting", "CitratePaymaster", "SkillRegistry")
# What core reads from a TOK1B root book (core#1680 TOK1B_REQUIRED), plus exactly one *Paymaster*.
CORE_TOK1B_REQUIRED = ("MemberSBTv2", "AttestorRegistry", "ValidatorRegistryV2", "PQAccountFactory", "PQAccount",
                       "EntryPoint", "ModelRegistry")
OUT_CONFIG = "node/config/tok1b.toml"
OUT_MANIFEST = "core/economics/assets/tok1b/CUT_INPUTS.json"
INPUTS = ("builder-1.txt", "tok1b-alloc.json", "tok1b-genesischeck.result", "pins.json", "book.json",
          "holders-out.json")
BANNER = ("GENERATED by scripts/genesis/tok1b/network_cut.py from the final genesis run's public outputs "
          "(core/economics/assets/tok1b/CUT_INPUTS.json). Never edit by hand: `network_cut.py check` and CI "
          "refuse a hand edit.")


class CutError(Exception):
    pass


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def addr(where: str, v: object) -> str:
    if not isinstance(v, str) or not ADDR.match(v):
        raise CutError(f"{where}: not a 20-byte address: {v!r}")
    return v.lower()


def h32(where: str, v: object) -> str:
    if not isinstance(v, str) or not HASH.match(v):
        raise CutError(f"{where}: not 0x + 64 lowercase hex: {v!r}")
    return v


def rs_bytes(hexstr: str) -> str:
    b = bytes.fromhex(hexstr[2:])
    return "[" + ", ".join(f"0x{x:02x}" for x in b) + "]"


def kv_lines(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            if re.fullmatch(r"[A-Z0-9_a-z]+", k):
                out[k] = v
    return out


class Run:
    """The final run's files, read and cross-checked."""

    def __init__(self, final: Path):
        self.dir = final
        missing = [n for n in INPUTS if not (final / n).is_file()]
        if missing:
            raise CutError(f"{final}: missing {', '.join(missing)}")
        self.raw = {n: (final / n).read_bytes() for n in INPUTS}
        self.priors = sorted(p for p in final.glob("prior-*.json") if p.is_file())
        if not self.priors:
            raise CutError(f"{final}: no prior-*.json (the builder needs every earlier-genesis snapshot)")
        self.prior_raw = {p.name: p.read_bytes() for p in self.priors}
        label = final / "LABEL"
        self.label = label.read_text().strip() if label.is_file() else f"no LABEL: run in {final.name}"
        self.extra = {n: (final / n).read_bytes() for n in ("LABEL", "bootnodes.txt") if (final / n).is_file()}
        if not self.label or "\n" in self.label or '"' in self.label or "\\" in self.label:
            raise CutError("LABEL: one line, no quotes or backslashes")
        # Fail closed: only a label that positively says FINAL makes a final cut (REVIEWER-C4).
        self.placeholder = not (label.is_file() and self.label.startswith(FINAL_LABEL_PREFIX))
        self._read_builder()
        self._read_alloc()
        self._read_book()
        self._read_priors()
        self._read_pins()
        self.bootnodes = self._bootnodes()

    def _read_builder(self):
        kv = kv_lines(self.raw["builder-1.txt"].decode())
        for k in ("TOK1B_DRYRUN_GENESIS", "GENESIS_TIMESTAMP", "ALLOC_STATE_ROOT", "TABLES"):
            if k not in kv:
                raise CutError(f"builder-1.txt: no {k}= line")
        if not kv.get("BUILDER_ACCEPTED") and "BUILDER_ACCEPTED" not in self.raw["builder-1.txt"].decode():
            raise CutError("builder-1.txt: the builder did not accept the allocation")
        self.genesis = h32("builder-1.txt TOK1B_DRYRUN_GENESIS", kv["TOK1B_DRYRUN_GENESIS"])
        if not kv["GENESIS_TIMESTAMP"].isdigit():
            raise CutError("builder-1.txt: GENESIS_TIMESTAMP is not unix seconds")
        self.timestamp = int(kv["GENESIS_TIMESTAMP"])
        self.state_root = h32("builder-1.txt ALLOC_STATE_ROOT", kv["ALLOC_STATE_ROOT"])
        t = json.loads(kv["TABLES"])
        if t.get("format") != "tok1b-genesis-tables/1" or t.get("chain_id") != CHAIN_ID:
            raise CutError("TABLES: not tok1b-genesis-tables/1 for chain 40204")
        if t.get("genesis_hash") != self.genesis:
            raise CutError("TABLES: genesis_hash is not the builder's TOK1B_DRYRUN_GENESIS")
        if t["TOK1B_HARDENED_GENESES"] != [[CHAIN_ID, self.genesis]]:
            raise CutError("TABLES: TOK1B_HARDENED_GENESES is not exactly this genesis")
        rec = t["TOK1B_GENESIS_HASH_RECORDERS"]
        if len(rec) != 1 or rec[0][:2] != [CHAIN_ID, self.genesis]:
            raise CutError("TABLES: TOK1B_GENESIS_HASH_RECORDERS is not one row for this genesis")
        self.vr2 = addr("TABLES recorder", rec[0][2])
        self.mint = addr("TABLES TOK1B_MEMBERSHIP_MINT", t["TOK1B_MEMBERSHIP_MINT"])
        self.entry_point = addr("TABLES TOK1B_ENTRY_POINT", t["TOK1B_ENTRY_POINT"])
        sys_rows = t["TOK1B_SYSTEM_TABLES"]
        if len(sys_rows) != 1 or sys_rows[0]["genesis_hash"] != self.genesis or sys_rows[0]["chain_id"] != CHAIN_ID:
            raise CutError("TABLES: TOK1B_SYSTEM_TABLES is not one row for this genesis")
        self.factory = addr("TABLES factory", sys_rows[0]["factory"])
        if addr("TABLES system entry_point", sys_rows[0]["entry_point"]) != self.entry_point:
            raise CutError("TABLES: the system table's EntryPoint is not TOK1B_ENTRY_POINT")
        if [a.lower() for a in sys_rows[0]["exempt_holders"]] != [EMISSION_POOL]:
            raise CutError("TABLES: the exempt list is not exactly the emission pool account")
        d1 = t["TOK1B_EMISSION_PROFILE_D1"]
        if addr("TABLES D1 registry", d1["validator_registry_v2"]) != self.vr2:
            raise CutError("TABLES: the D1 registry is not the recorder (ValidatorRegistryV2)")
        if addr("TABLES D1 pool", d1["emission_pool_holder"]) != EMISSION_POOL:
            raise CutError("TABLES: the D1 pool holder is not the emission pool account")
        cbs = t["PRODUCER_COINBASES"]
        if [c[0] for c in cbs] != list(range(PRODUCERS)):
            raise CutError(f"TABLES: PRODUCER_COINBASES is not producer 0..{PRODUCERS - 1}")
        self.coinbases = [addr(f"TABLES producer {i}", c[1]) for i, c in enumerate(cbs)]

    def _read_alloc(self):
        a = json.loads(self.raw["tok1b-alloc.json"])
        if a.get("inputs_status") != "final":
            raise CutError(f"tok1b-alloc.json: inputs_status {a.get('inputs_status')!r}, the cut needs 'final'")
        if a.get("genesis_timestamp") != self.timestamp:
            raise CutError("tok1b-alloc.json: genesis_timestamp is not the builder's GENESIS_TIMESTAMP")
        p = kv_lines(self.raw["tok1b-genesischeck.result"].decode())
        if p.get("result") != "PASS" or p.get("failures") != "0":
            raise CutError("tok1b-genesischeck.result: not a PASS")
        if p.get("alloc_sha256") != sha256(self.raw["tok1b-alloc.json"]):
            raise CutError("tok1b-genesischeck.result: alloc_sha256 is not the allocation's sha256")
        if p.get("state_root") != self.state_root:
            raise CutError("tok1b-genesischeck.result: state_root is not the builder's ALLOC_STATE_ROOT")
        self.pass_kv = p

    def _read_book(self):
        b = json.loads(self.raw["book.json"])
        if b.get("chainId") != CHAIN_ID:
            raise CutError("book.json: chainId is not 40204")
        if b.get("regenerator") != TOK1B_REGENERATOR:
            raise CutError(f"book.json: regenerator is not {TOK1B_REGENERATOR} (not a DeployTok1bGenesis book)")
        if "aaStack" in b:
            raise CutError("book.json: a TOK1B block-0 book has no aaStack section")
        self.deployer = addr("book.json deployer", b.get("deployer"))
        self.contracts = {k: addr(f"book.json contracts.{k}", v) for k, v in b["contracts"].items()}
        g = b.get("genesis") or {}
        self.genesis_addrs = {k: addr(f"book.json genesis.{k}", v) for k, v in g.items() if k != "keepProfile"}
        self.keep_profile = g.get("keepProfile")
        if self.keep_profile is not None and not isinstance(self.keep_profile, str):
            raise CutError("book.json: genesis.keepProfile is not a string")
        mixed = [n for n in R1007_ONLY if n in self.contracts]
        if mixed:
            raise CutError(f"book.json: names r1007-only contracts {mixed}")
        missing = [n for n in CORE_TOK1B_REQUIRED if n not in self.contracts]
        if missing:
            raise CutError(f"book.json: lacks what core reads from a TOK1B root book: {missing}")
        if "GovernanceTimelock" not in self.contracts:
            raise CutError("book.json: no GovernanceTimelock (the root book's governance.GOVERNANCE)")
        paymasters = [n for n in self.contracts if "paymaster" in n.lower()]
        if len(paymasters) != 1:
            raise CutError(f"book.json: exactly one *Paymaster* contract is required, found {paymasters}")
        for name, want in (("ValidatorRegistryV2", self.vr2), ("MemberSBTv2", self.mint),
                           ("EntryPoint", self.entry_point), ("PQAccountFactory", self.factory)):
            if self.contracts.get(name) != want:
                raise CutError(f"book.json: {name} is not the TABLES address")
        h = json.loads(self.raw["holders-out.json"])
        self.holders = {k: addr(f"holders-out.json {k}", v) for k, v in h.items()}
        for i, cb in enumerate(self.coinbases):
            if self.holders.get(f"producer:{i}") != cb:
                raise CutError(f"holders-out.json: producer:{i} is not the TABLES coinbase")
        for role in ("role:FLCoordinator", "role:FLCommitter", "role:InitialAttestor", "role:Guardian"):
            if role not in self.holders:
                raise CutError(f"holders-out.json: no {role}")

    def _read_priors(self):
        self.prior_meta = []
        for p in self.priors:
            s = json.loads(self.prior_raw[p.name])
            if s.get("schema") != "tok1b-nonce-floor-snapshot/1" or s.get("chain_id") != CHAIN_ID:
                raise CutError(f"{p.name}: not a tok1b-nonce-floor-snapshot/1 of chain 40204")
            h32(f"{p.name} genesis", s.get("genesis"))
            self.prior_meta.append({"file": p.name, "genesis": s["genesis"], "head_height": s["head_height"],
                                    "accounts": len(s["accounts"]), "sha256": sha256(self.prior_raw[p.name])})
        if len({m["genesis"] for m in self.prior_meta}) != len(self.prior_meta):
            raise CutError("two prior snapshots of the same genesis")

    def _read_pins(self):
        pins = json.loads(self.raw["pins.json"])
        for need in ("PQAccount", "PQAccountFactory"):
            if need not in pins:
                raise CutError(f"pins.json: no {need}")
        self.pins = pins

    def _bootnodes(self):
        f = self.dir / "bootnodes.txt"
        if f.is_file():
            nodes = [line.strip() for line in f.read_text().splitlines() if line.strip() and not line.startswith("#")]
            source = "bootnodes.txt"
        else:
            fleet = json.loads((ROOT / R1007_FLEET).read_text())
            nodes = [f"{h['peer_id']}@{h['p2p_host']}:{fleet['p2p_port']}" for h in fleet["hosts"]
                     if h["role"] in ("boot", "rpc")]
            source = f"{R1007_FLEET} (boot1-3 + rpc; Noise keys survive a reroll)"
        if not nodes:
            raise CutError("no boot nodes")
        for n in nodes:
            if not NOISE.match(n):
                raise CutError(f"boot node {n!r}: not noise_<64 hex>@host:port")
        self.bootnodes_source = source
        return nodes


def render_consensus(r: Run) -> str:
    cb = "\n".join(f"    {rs_bytes(c)}," for c in r.coinbases)
    flag = "true" if r.placeholder else "false"
    return f"""//! The TOK1B network cut (go-day runbook D1, GENESIS-NODE section 4 step 1): the values of the ONE
//! TOK1B genesis this release compiles. Every compiled TOK1B table reads them from here:
//! `tok1b_hardening::{{TOK1B_HARDENED_GENESES, TOK1B_GENESIS_HASH_RECORDERS}}`,
//! `tx_size::{{TOK1B_MEMBERSHIP_MINT, TOK1B_ENTRY_POINT}}`, `tok1b_eoa::TOK1B_SYSTEM_TABLES`,
//! `tok1b_profile::TOK1B_EMISSION_PROFILES`, `hardening::{{RELEASE_GENESIS, GENESIS_ACTIVATIONS}}`
//! and citrate-execution `tok1b_exec::TOK1B_EXEC_GENESES`.
//!
//! {BANNER}
//!
//! Run: {r.label}

/// The run these values come from.
pub const CUT_LABEL: &str = "{r.label}";

/// `true` while the values are a REHEARSAL run's (pre-staged cut). The cut test
/// `the_network_cut_carries_final_values` fails until the final run's values replace them, so a
/// placeholder cut cannot pass CI.
pub const PLACEHOLDER: bool = {flag};

/// The TOK1B chain id.
pub const CHAIN_ID: u64 = {CHAIN_ID};

/// The TOK1B block-0 hash ({r.genesis}).
pub const GENESIS: [u8; 32] = {rs_bytes(r.genesis)};

/// Block 0's timestamp, also the emission beta start.
pub const GENESIS_TIMESTAMP: u64 = {r.timestamp};

/// The block-0 ValidatorRegistryV2 ({r.vr2}): the genesis-hash recorder and the D1 payee registry.
pub const VALIDATOR_REGISTRY_V2: [u8; 20] = {rs_bytes(r.vr2)};

/// The block-0 MemberSBTv2 ({r.mint}): the STARK mode 1 membership mint.
pub const MEMBERSHIP_MINT: [u8; 20] = {rs_bytes(r.mint)};

/// The block-0 ERC-4337 v0.7 EntryPoint ({r.entry_point}).
pub const ENTRY_POINT: [u8; 20] = {rs_bytes(r.entry_point)};

/// The block-0 PQAccountFactory ({r.factory}).
pub const PQ_ACCOUNT_FACTORY: [u8; 20] = {rs_bytes(r.factory)};

/// The emission pool holder ({EMISSION_POOL}), the only exempt holder.
pub const EMISSION_POOL_HOLDER: [u8; 20] = {rs_bytes(EMISSION_POOL)};

/// The producers' coinbase PQAccounts, `producer:0` .. `producer:6` of the book.
pub const PRODUCER_COINBASES: [[u8; 20]; {PRODUCERS}] = [
{cb}
];
"""


def render_economics(r: Run) -> str:
    items = []
    for name, p in sorted(r.pins.items()):
        if name in ("PQAccount", "PQAccountFactory"):
            continue
        refs = ", ".join(f'ImmutableRef {{ name: "{n}", offset: {o} }}' for n, o in p["immutables"])
        items.append(f'    ContractPin {{ name: "{name}", len: {p["len"]}, masked_keccak: '
                     f'{rs_bytes(h32(f"pins.json {name}", p["masked_keccak"]))}, immutables: &[{refs}] }},')
    priors = "\n".join(f'    include_str!("../assets/tok1b/{p.name}"),' for p in r.priors)
    impl, fac = r.pins["PQAccount"], r.pins["PQAccountFactory"]
    return f"""//! The TOK1B network cut, economics half: the block-0 code pins of the ceremony compile and the
//! embedded block-0 inputs a node builds the compiled TOK1B genesis from
//! (`tok1b::compiled_genesis`). {BANNER}
//!
//! Run: {r.label}
//! (`#[rustfmt::skip]` on the module declaration: the generator owns this layout.)

use crate::tok1b_block0::{{ContractPin, ImmutableRef}};
use crate::tok1b_pq::CodePin;

/// The compiled pins of every block-0 book contract except the PQ pair.
pub const BLOCK0_CONTRACT_PINS: &[ContractPin<'static>] = &[
{chr(10).join(items)}
];

/// `PQAccount` runtime code pin.
pub const PQ_ACCOUNT_IMPLEMENTATION_RUNTIME: CodePin = CodePin {{ len: {impl["len"]}, keccak: {rs_bytes(h32("pins.json PQAccount", impl["full_keccak"]))} }};

/// `PQAccountFactory` runtime code pin.
pub const PQ_ACCOUNT_FACTORY_RUNTIME: CodePin = CodePin {{ len: {fac["len"]}, keccak: {rs_bytes(h32("pins.json PQAccountFactory", fac["full_keccak"]))} }};

/// The allocation the ceremony's builder accepted (bytes as the GenesisCheck PASS binds them).
pub const ALLOC_JSON: &str = include_str!("../assets/tok1b/tok1b-alloc.json");

/// The allocation's GenesisCheck PASS.
pub const GENESIS_CHECK_RESULT: &str = include_str!("../assets/tok1b/tok1b-genesischeck.result");

/// The earlier-genesis nonce-floor snapshots (`tok1b-nonce-floor-snapshot/1`), one per earlier
/// 40204 genesis the ceremony floored.
pub const PRIOR_SNAPSHOTS: &[&str] = &[
{priors}
];
"""


def render_book(r: Run) -> str:
    """The ROOT book (contracts/addresses/40204.json) as the TOK1B root book.

    Shape (core#1680 / CUTOVER B-13): `regenerator` = DeployTok1bGenesis.s.sol is the marker;
    chainId, chainName, deployer, contracts and genesis are required; no aaStack; none of the
    r1007-only names; exactly one *Paymaster*; every value in contracts and genesis is an address
    (network-profile.py check_book), so the ceremony book's `genesis.keepProfile` string moves to the
    top-level `keepProfile`. `genesisHash` is the compiled block 0. `accounts` are the holder
    PQAccounts created in block 0 (TOK1B_HOLDERS_OUT); like the r1007 root book's `accounts`, no
    consumer reads them as contracts.
    """
    book = {
        "chainId": CHAIN_ID,
        "chainName": "Citrate Network",
        "rpcUrl": RPC_URL,
        "explorerUrl": EXPLORER_URL,
        "genesisHash": r.genesis,
        "genesisTimestamp": r.timestamp,
        "deployedAt": datetime.datetime.fromtimestamp(r.timestamp, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "deployer": r.deployer,
        "regenerator": TOK1B_REGENERATOR,
        "generator": "scripts/genesis/tok1b/network_cut.py",
        "bookKind": "tok1b",
        "comment": ("Canonical contract-address table for chain 40204, the TOK1B network (block-0 hash in "
                    "genesisHash): every contract in block 0 (`contracts`, from the ceremony book "
                    "DeployTok1bGenesis.s.sol writes) and the holder PQAccounts created in block 0 "
                    "(`accounts`, from TOK1B_HOLDERS_OUT). Absent contracts are absent, never a zero address. "
                    "The r1007 root book is archived as contracts/addresses/r1007/40204.root.json. " + BANNER),
        "label": r.label,
        "placeholder": r.placeholder,
        "contracts": dict(sorted(r.contracts.items())),
        "genesis": dict(sorted(r.genesis_addrs.items())),
        "precompiles": dict(TOK1B_PRECOMPILES),
        # The governance timelock (book GovernanceTimelock) and the guardian authority (the
        # role:Guardian PQAccount holder), the r1007 root book's two governance keys.
        "governance": {"GOVERNANCE": r.contracts["GovernanceTimelock"], "GUARDIAN": r.holders["role:Guardian"]},
        "keepProfile": r.keep_profile,
        "accounts": dict(sorted(r.holders.items())),
        "emissionPoolHolder": EMISSION_POOL,
        "source": {n: sha256(r.raw[n]) for n in ("book.json", "holders-out.json")},
    }
    return json.dumps(book, indent=2) + "\n"


def render_config(r: Run) -> str:
    boots = "\n".join(f'  "{n}",' for n in r.bootnodes)
    return f"""# TOK1B soak node config TEMPLATE (boots, rpc-1 and producers; go-day runbook E2).
# {BANNER}
# Run: {r.label}
# Per host: set [storage] data_dir, the listen addresses, and for a producer [mining] enabled = true
# with coinbase = that producer's `producer:<N-1>` PQAccount (contracts/addresses/40204.json
# `accounts`); the node refuses a codeless coinbase. Never add a [chain.tok1b_rehearsal] section.
[chain]
chain_id = {CHAIN_ID}
genesis_profile = "tok1b"
genesis_hash = "{r.genesis}"
block_time = 1
ghostdag_k = 18

[network]
listen_addr = "0.0.0.0:30303"
# {r.bootnodes_source}
bootstrap_nodes = [
{boots}
]
max_peers = 50

[rpc]
# Behind its trusted proxy only (CUT-323); a producer keeps it on loopback.
enabled = true
listen_addr = "127.0.0.1:8545"
ws_addr = "127.0.0.1:8546"

[storage]
data_dir = "/var/lib/citrate/tok1b/data"
pruning = false
keep_blocks = 100000

[mining]
enabled = false
coinbase = ""
target_block_time = 1
min_gas_price = 1000000000

[checkpoint]
interval = 50
committee_size = 100
quorum_threshold = 67
vote_depth = 3
"""


def render_manifest(r: Run) -> str:
    m = {
        "schema": "tok1b-network-cut-inputs/1",
        "label": r.label,
        "placeholder": r.placeholder,
        "genesis": r.genesis,
        "genesis_timestamp": r.timestamp,
        "state_root": r.state_root,
        "genesischeck": {k: r.pass_kv.get(k) for k in ("alloc_sha256", "book_sha256", "script_commit", "checks")},
        "inputs": {n: sha256(r.raw[n]) for n in INPUTS},
        "priors": r.prior_meta,
        "bootnodes": r.bootnodes,
        "bootnodes_source": r.bootnodes_source,
    }
    return json.dumps(m, indent=2) + "\n"


def outputs(r: Run) -> dict:
    out = {
        OUT_CONSENSUS: render_consensus(r).encode(),
        OUT_ECONOMICS: render_economics(r).encode(),
        OUT_BOOK: render_book(r).encode(),
        OUT_CONFIG: render_config(r).encode(),
        OUT_MANIFEST: render_manifest(r).encode(),
    }
    for name, raw in {**r.raw, **r.prior_raw, **r.extra}.items():
        out[f"{ASSETS}/{name}"] = raw
    # The code-account transfers PASS the compiled genesis embeds (include_str! from the crate's
    # assets: the consensus source set). Copied from the committed consensus result, so `check`
    # fails when TOK1B_CAT_WRITE rewrites the result and the copy is stale.
    out[f"{ASSETS}/code-account-transfers.result"] = (ROOT / TRANSFERS_RESULT).read_bytes()
    return out


def stale_assets(want: dict) -> list:
    d = ROOT / ASSETS
    if not d.is_dir():
        return []
    return [f"{ASSETS}/{p.name}" for p in sorted(d.iterdir()) if f"{ASSETS}/{p.name}" not in want]


def write_all(want: dict) -> None:
    # Read every source before writing anything: --final may be the assets dir itself.
    for p in stale_assets(want):
        (ROOT / p).unlink()
    for p, b in want.items():
        (ROOT / p).parent.mkdir(parents=True, exist_ok=True)
        (ROOT / p).write_bytes(b)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("mode", choices=("apply", "check"))
    ap.add_argument("--final", required=True, type=Path, help="the final gf.sh run's public files")
    a = ap.parse_args(argv)
    try:
        r = Run(a.final)
        want = outputs(r)
    except (CutError, KeyError, ValueError, json.JSONDecodeError) as e:
        print(f"network_cut: REFUSED: {e}", file=sys.stderr)
        return 1
    if a.mode == "check":
        bad = [p for p, b in want.items() if not (ROOT / p).is_file() or (ROOT / p).read_bytes() != b]
        bad += stale_assets(want)
        for p in bad:
            print(f"network_cut: differs from {a.final}: {p}", file=sys.stderr)
        if not bad:
            print(f"network_cut: OK ({r.label}; genesis {r.genesis})")
        return 1 if bad else 0
    write_all(want)
    print(f"network_cut: wrote {len(want)} files ({r.label}; genesis {r.genesis}; "
          f"placeholder={str(r.placeholder).lower()})")
    print("next: FINGERPRINT re-declare in a CLEAN clone at the exact commit on build host 2 "
          "(python3 -I scripts/ci/consensus_fingerprint.py write --run-cargo), then the cut tests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
