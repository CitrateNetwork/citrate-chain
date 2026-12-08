#!/usr/bin/env python3
"""econ_gen.py: generate every TOK1B economics consumer from economics/salt-economics.toml.

TOK1B ECON-S0 (E0-1..E0-4). One source of truth (planset 03, Rule 9): the TOML is the only
place a constant is written; every other copy is generated here and checked by the parity
tripwire (scripts/ci/econ_parity_tripwire.sh, which runs `econ_gen.py --check`).

Usage:
  econ_gen.py                 write every generated file
  econ_gen.py --check         regenerate in memory; exit 1 and print a diff if any file differs
  econ_gen.py --validate      only validate the TOML (schema and invariant checks)
  econ_gen.py --root DIR      operate on another tree (tests, self-test)

Needs only the Python 3.11+ standard library (tomllib), so CI runs it with no toolchain.
Emitters are plain functions registered in EMITTERS: (relative path, function(cfg, src) -> str).
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import sys
try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11 (e.g. Ubuntu 22.04's 3.10): the API-compatible backport
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError:
        sys.exit("econ_gen.py needs Python 3.11+ (tomllib) or the tomli package")
from pathlib import Path

TOML_REL = "economics/salt-economics.toml"
BPS = 10_000
SCALAR_SECTIONS = ("units", "supply", "emission", "beta", "grant_pool", "weight", "identity",
                   "committee", "fees", "staking", "governance", "oracle", "attestor", "treasury",
                   "genesis", "tla")
BOOL_SCALARS = {"fees.base_fee_burned"}
STRING_SCALARS = {"units.calendar", "weight.stake_factor_curve",
                  "weight.institution_pool_clamp", "weight.total_weight_basis",
                  "committee.full_set_rule"}


class EconError(Exception):
    """A schema or invariant violation in salt-economics.toml."""


# ---------------------------------------------------------------- validation

def _req_int(d: dict, key: str, where: str, minimum: int = 0) -> int:
    if key not in d:
        raise EconError(f"{where}.{key}: missing")
    v = d[key]
    if isinstance(v, bool) or not isinstance(v, int):
        raise EconError(f"{where}.{key}: must be an integer, got {v!r}")
    if v < minimum:
        raise EconError(f"{where}.{key}: must be >= {minimum}, got {v}")
    return v


# Replaced by committee.quorum_bps and committee.full_set_rule (TOK-REV-6). Refused outright:
# the Rust and JSON emitters would publish them while TLA+ would not.
RETIRED_COMMITTEE_KEYS = ("quorum_num", "quorum_den", "full_set_below_multiple")

# Oracle v2 keys (ADR fed#745): (key, minimum, maximum or None). Checked as integers once set.
ORACLE_V2_INT_KEYS = (
    ("min_update_interval_seconds", 1, None),
    ("max_report_lag_seconds", 1, None),
    ("quote_twap_window_seconds", 1, None),
    ("max_venue_dispersion_bps", 1, BPS),
    ("committee_min_members", 1, None),
    ("committee_quorum_bps", 1, BPS),
    ("committee_min_quorum_count", 1, None),
    ("committee_max_term_seconds", 1, None),
)


def validate(cfg: dict) -> None:
    """Fail on anything that would make a consumer wrong. Each check names its invariant."""
    if cfg.get("schema_version") != 1:
        raise EconError("schema_version: expected 1")
    # The generated constant emitters skip floats, while canonical JSON would retain them.
    # Reject booleans in integer slots as well; only declared boolean keys may emit as bool.
    for sec in SCALAR_SECTIONS:
        for key, value in cfg.get(sec, {}).items():
            if isinstance(value, float):
                raise EconError(f"{sec}.{key}: must be an integer; floating point scalar would be omitted from generated constants")
            if isinstance(value, bool) and f"{sec}.{key}" not in BOOL_SCALARS:
                raise EconError(f"{sec}.{key}: must be an integer; boolean scalar in an integer slot")
            if isinstance(value, str) and f"{sec}.{key}" not in STRING_SCALARS:
                raise EconError(f"{sec}.{key}: must be an integer; string scalar would be omitted from generated constants")
    u = cfg["units"]
    for k in ("decimals", "seconds_per_day", "seconds_per_year", "seconds_per_month"):
        _req_int(u, k, "units", 1)
    if u["seconds_per_month"] * 12 != u["seconds_per_year"]:
        raise EconError("units: seconds_per_month x 12 must equal seconds_per_year")

    max_salt = _req_int(cfg["supply"], "max_supply_salt", "supply", 1)

    alloc = cfg["allocation"]
    expected = ["EMISSION_POOL", "NODE_GRANT_POOL", "TEAM_VESTING", "TREASURY",
                "RESERVE_A", "RESERVE_B", "RESERVE_C"]
    if list(alloc.keys()) != expected:
        raise EconError(f"allocation: buckets must be exactly {expected} in this order")
    for k in expected:
        _req_int(alloc, k, "allocation", 1)
    if sum(alloc.values()) != BPS:
        raise EconError(f"allocation: buckets sum to {sum(alloc.values())} bps, not {BPS} (INV-S2)")
    for k, bps in alloc.items():
        if (max_salt * bps) % BPS:
            raise EconError(f"allocation.{k}: {bps} bps of max supply is not a whole SALT amount")

    v = cfg["vesting"]["TEAM_VESTING"]
    if _req_int(v, "cliff_months", "vesting.TEAM_VESTING") > _req_int(v, "vest_months", "vesting.TEAM_VESTING", 1):
        raise EconError("vesting.TEAM_VESTING: cliff longer than vest (INV-V1)")

    e = cfg["emission"]
    for k in ("first_epoch_salt", "halving_period_months", "floor_salt_per_year",
              "consensus_share_bps", "participation_share_bps", "topup_max_bps_of_base",
              "topup_twap_days", "topup_min_venues"):
        _req_int(e, k, "emission")
    if e["consensus_share_bps"] + e["participation_share_bps"] != BPS:
        raise EconError("emission: consensus + participation shares must be 10,000 bps (INV-E6)")
    if e["topup_max_bps_of_base"] > BPS:
        raise EconError("emission.topup_max_bps_of_base: top-up above base emission (INV-E5)")
    if e["topup_min_venues"] < 3:
        raise EconError("emission.topup_min_venues: fewer than 3 venues (INV-E8)")
    if e["halving_period_months"] % 12:
        raise EconError("emission.halving_period_months: must be whole years")

    b = cfg["beta"]
    for k in ("release_salt_per_month", "duration_min_months", "duration_max_months", "per_identity_cap_bps"):
        _req_int(b, k, "beta", 1)
    if b["duration_min_months"] > b["duration_max_months"]:
        raise EconError("beta: min duration above max")

    f = cfg["fees"]
    if f["burn_share_bps"] + f["stakers_share_bps"] + f["treasury_share_bps"] != BPS:
        raise EconError("fees: burn + stakers + treasury must be 10,000 bps (INV-F1)")
    if not f["marketplace_fee_bps"] <= f["marketplace_fee_max_bps"] <= BPS:
        raise EconError("fees: marketplace fee outside its bound (INV-P1)")
    if f.get("base_fee_burned") is not True:
        raise EconError("fees.base_fee_burned must be true (INV-F3)")

    tiers = cfg["staking"]["tier"]
    for i, tier in enumerate(tiers):
        for key in ("lock_months", "multiplier_bps"):
            _req_int(tier, key, f"staking.tier[{i}]")
    locks = [t["lock_months"] for t in tiers]
    mults = [t["multiplier_bps"] for t in tiers]
    if locks != sorted(set(locks)) or mults != sorted(mults) or mults[0] != BPS:
        raise EconError("staking.tier: locks strictly increasing, multipliers non-decreasing from 1.0x (INV-F5)")

    w = cfg["weight"]
    if not 1 <= w["stake_factor_min"] < w["stake_factor_max"]:
        raise EconError("weight: need 1 <= stake_factor_min < stake_factor_max (INV-W2)")
    caps = w["institution_cap"]
    for i, cap in enumerate(caps):
        for key in ("min_institutions", "cap_bps"):
            _req_int(cap, key, f"weight.institution_cap[{i}]")
    if [c["min_institutions"] for c in caps] != sorted({c["min_institutions"] for c in caps}) \
            or caps[0]["min_institutions"] != 0:
        raise EconError("weight.institution_cap: thresholds must start at 0 and increase (INV-W4)")
    if [c["cap_bps"] for c in caps] != sorted((c["cap_bps"] for c in caps), reverse=True):
        raise EconError("weight.institution_cap: caps must not rise with more institutions (INV-W4)")
    if w["institution_pool_cap_bps"] * 3 >= BPS:
        raise EconError("weight.institution_pool_cap_bps: institutions must stay below one third (H.3)")

    c = cfg["committee"]
    if not 3 * _req_int(c, "quorum_bps", "committee", 1) > 2 * BPS or c["quorum_bps"] >= BPS:
        raise EconError("committee: quorum_bps must be above 2/3 (>= 6,667) and below 10,000 (INV-C2)")
    if c.get("full_set_rule") != "count_below_size":
        raise EconError('committee.full_set_rule: only "count_below_size" is defined (INV-C1, Q6)')
    retired = sorted(set(c) & set(RETIRED_COMMITTEE_KEYS))
    if retired:
        raise EconError(f"committee.{retired[0]}: retired key (one quorum_bps, one full_set_rule); "
                        "remove it so every consumer reads the same rule (INV-C1, INV-C2)")

    g = cfg["governance"]
    if _req_int(g, "delegation_cap_floor", "governance", 1) < 1:
        raise EconError("governance.delegation_cap_floor: must be >= 1 (INV-V4)")
    if g["delegation_max_hops"] != 1:
        raise EconError("governance.delegation_max_hops: one hop only (INV-V3)")
    if not set(g["immutable"]) >= {"supply.max_supply_salt", "emission.halving_period_months", "allocation"}:
        raise EconError("governance.immutable: must list max supply, halving period, allocation (INV-P4)")

    unit = _req_int(cfg["tla"], "supply_unit_salt", "tla", 1)
    for name, salt in salt_amounts(cfg).items():
        if salt % unit:
            raise EconError(f"tla.supply_unit_salt: {name} = {salt} SALT is not a multiple of {unit}")
    if max_salt // unit > 2**31 - 1:
        raise EconError("tla.supply_unit_salt: max supply in model units overflows TLC's 32-bit integers")

    sched = emission_schedule(cfg)
    if sched[-1]["cumulative_base_salt"] > max_salt * alloc["EMISSION_POOL"] // BPS:
        raise EconError("emission: schedule table exceeds the emission pool (INV-E4)")

    validate_owner_values(cfg)
    validate_open(cfg)


def validate_owner_values(cfg: dict) -> None:
    """Relations between the owner's 2026-11-30 06:45Z values; each check names its invariant."""
    gp, c, g, f, a = cfg["grant_pool"], cfg["committee"], cfg["governance"], cfg["fees"], cfg["attestor"]
    if _req_int(gp, "unbonding_seconds", "grant_pool", 1) <= _req_int(c, "evidence_window_seconds", "committee", 1):
        raise EconError("grant_pool.unbonding_seconds must exceed committee.evidence_window_seconds (INV-G3, INV-C3)")
    _req_int(gp, "grant_salt", "grant_pool", 1)
    if 3 * _req_int(c, "quorum_bps", "committee", 1) <= 2 * BPS or c["quorum_bps"] > BPS:
        raise EconError("committee.quorum_bps must be above 2/3 and at most 10,000 (INV-C2)")
    _req_int(c, "checkpoint_step_seconds", "committee", 1)
    if _req_int(cfg["emission"], "clock_median_window", "emission", 1) % 2 == 0:
        raise EconError("emission.clock_median_window must be odd (a median needs one) (INV-E1)")
    for k in ("timelock_seconds", "voting_period_seconds", "reveal_period_seconds",
              "execution_window_seconds", "emergency_pause_max_seconds"):
        _req_int(g, k, "governance", 1)
    if not 0 < _req_int(g, "quorum_bps", "governance", 1) < _req_int(a, "governance_share_cap_bps", "attestor", 1) <= BPS:
        raise EconError("governance.quorum_bps must sit below attestor.governance_share_cap_bps (INV-I8)")
    if 3 * a["governance_share_cap_bps"] >= BPS:
        raise EconError("attestor.governance_share_cap_bps must stay below one third (<= 3,333 bps) (INV-I8)")
    if not _req_int(f, "marketplace_fee_min_bps", "fees") <= f["marketplace_fee_bps"] \
            or not 0 < _req_int(f, "marketplace_fee_step_bps", "fees", 1) <= f["marketplace_fee_max_bps"]:
        raise EconError("fees: marketplace fee below its lower bound or step outside (0, max] (INV-P1, INV-P3)")
    # X20: block-0 marketplace amounts are grains and never round to zero (SALT SUPPLY SCALE).
    for k in ("model_registration_fee_grains", "inference_provider_min_stake_grains"):
        _req_int(f, k, "fees", 1)
    o = cfg["oracle"]
    _req_int(o, "min_venues", "oracle", 1)
    for k in ("staleness_seconds", "max_move_bps_per_update"):
        _req_int(o, k, "oracle", 1)
    # Oracle v2 constraints (ADR fed#745 s4, s9), checked once the owner sets the values.
    # Each set value must be an integer in range first: _flat emits only ints, so a float
    # would vanish from Rust while canonical.json still carried it.
    for k, lo, hi in ORACLE_V2_INT_KEYS:
        if k not in o:
            continue
        v = _req_int(o, k, "oracle", lo)
        if hi is not None and v > hi:
            raise EconError(f"oracle.{k}: must be <= {hi}, got {v}")
    if "max_report_lag_seconds" in o and not 0 < o["max_report_lag_seconds"] < o["staleness_seconds"]:
        raise EconError("oracle.max_report_lag_seconds must be below oracle.staleness_seconds (INV-O2)")
    if "committee_min_members" in o and o["committee_min_members"] < 3:
        raise EconError("oracle.committee_min_members must be >= 3 (INV-O1)")
    if "committee_quorum_bps" in o and not 5_000 < o["committee_quorum_bps"] <= BPS:
        raise EconError("oracle.committee_quorum_bps must be a strict majority (INV-O1)")
    if "committee_min_quorum_count" in o and (
            o["committee_min_quorum_count"] < 2
            or 2 * o["committee_min_quorum_count"] <= o.get("committee_min_members", 0)):
        raise EconError("oracle.committee_min_quorum_count must be >= 2 and over half the minimum members (INV-O1)")
    for k in ("mint_epoch_seconds", "mint_cap_per_epoch"):
        _req_int(a, k, "attestor", 1)
    if cfg["units"].get("calendar") != "julian":
        raise EconError("units.calendar: only the Julian year is defined (seconds_per_year = 365.25 days)")


OPEN_KEY_FIELDS = ("unit", "invariants", "meaning", "consumers")


def open_keys(cfg: dict) -> dict[str, dict]:
    """Named [open.key.<section>_<name>] entries: metadata only, never a value."""
    return cfg.get("open", {}).get("key", {})


def validate_open(cfg: dict) -> None:
    """A named open key carries no value: values come only from the owner. It names a real
    section, does not shadow a constant that section already sets, and documents itself."""
    if not isinstance(cfg.get("open", {}).get("names"), list):
        raise EconError("open.names: missing free-text list")
    flat = {name for name, _ in _flat(cfg)}
    sections = sorted((k for k, v in cfg.items() if isinstance(v, dict) and k != "open"),
                      key=len, reverse=True)
    for key, meta in open_keys(cfg).items():
        where = f"open.key.{key}"
        if not isinstance(meta, dict):
            raise EconError(f"{where}: must be a table")
        if "value" in meta or any(isinstance(v, (bool, int, float)) for v in meta.values()):
            raise EconError(f"{where}: carries a value; values come only from the owner "
                            "(the owner-decision PR moves the key to its section)")
        if sorted(meta) != sorted(OPEN_KEY_FIELDS) or not all(
                isinstance(meta[f], str) and meta[f].strip() for f in OPEN_KEY_FIELDS):
            raise EconError(f"{where}: needs exactly the text fields {list(OPEN_KEY_FIELDS)}")
        if not key.isidentifier() or key != key.lower():
            raise EconError(f"{where}: name must be lower_snake_case")
        sec = next((x for x in sections if key.startswith(x + "_")), None)
        if sec is None:
            raise EconError(f"{where}: name must start with a section name and '_'")
        if key.upper() in flat or key[len(sec) + 1:] in cfg[sec]:
            raise EconError(f"{where}: {sec} already sets this constant; an open key cannot shadow it")
    validate_treasury(cfg)


# The treasury delay is governance.timelock_seconds (lead decision 2026-11-30): the controller IS
# the governance timelock. A name match alone would let a delay through under another name
# (spend_wait, cooldown, ...), so every [treasury] scalar and every treasury_* open key must be
# on these allowlists; adding a treasury constant is a reviewed change to this file.
TREASURY_SCALAR_ALLOWLIST: frozenset[str] = frozenset()
TREASURY_OPEN_KEY_ALLOWLIST: frozenset[str] = frozenset()
_TREASURY_REFUSAL = ("is not on the treasury allowlist in econ_gen.py; no separate treasury delay "
                     "(it is governance.timelock_seconds)")


def validate_treasury(cfg: dict) -> None:
    for k in open_keys(cfg):
        if k.startswith("treasury_") and (k not in TREASURY_OPEN_KEY_ALLOWLIST
                                          or "timelock" in k or "delay" in k):
            raise EconError(f"open.key.{k}: {_TREASURY_REFUSAL}")
    for k in cfg.get("treasury", {}):
        if k not in TREASURY_SCALAR_ALLOWLIST or "timelock" in k or "delay" in k:
            raise EconError(f"treasury.{k}: {_TREASURY_REFUSAL}")


def salt_amounts(cfg: dict) -> dict[str, int]:
    """Every whole-SALT amount the specs see, by name."""
    max_salt = cfg["supply"]["max_supply_salt"]
    out = {"max_supply": max_salt}
    for k, bps in cfg["allocation"].items():
        out[f"allocation.{k}"] = max_salt * bps // BPS
    out["emission.first_epoch"] = cfg["emission"]["first_epoch_salt"]
    out["emission.floor_per_year"] = cfg["emission"]["floor_salt_per_year"]
    out["beta.release_per_month"] = cfg["beta"]["release_salt_per_month"]
    out["grant_pool.topup_cap_per_year"] = max_salt * cfg["grant_pool"]["treasury_topup_cap_bps_per_year"] // BPS
    return out


def emission_schedule(cfg: dict, epochs: int = 6) -> list[dict]:
    """Base schedule per halving epoch (INV-E1, INV-E3): each epoch releases half the previous
    epoch's amount until that would fall below the floor rate, then the floor. Whole SALT."""
    e = cfg["emission"]
    years = e["halving_period_months"] // 12
    floor_epoch = e["floor_salt_per_year"] * years
    amount, cum, rows = e["first_epoch_salt"], 0, []
    for i in range(epochs):
        if i:
            amount = max(amount // 2, floor_epoch)
        cum += amount
        rows.append({"epoch": i, "ends_after_years": years * (i + 1), "base_salt": amount,
                     "cumulative_base_salt": cum,
                     "cumulative_max_with_topup_salt": cum * (BPS + e["topup_max_bps_of_base"]) // BPS})
    return rows


# ---------------------------------------------------------------- emitters

def _flat(cfg: dict) -> list[tuple[str, object]]:
    """(SECTION_KEY, value) for every scalar, in file order, skipping tables handled elsewhere."""
    out = []
    for sec in SCALAR_SECTIONS:
        for k, v in cfg.get(sec, {}).items():
            if isinstance(v, (bool, int)):
                out.append((f"{sec}_{k}".upper(), v))
    return out


def _rs_int(n: int) -> str:
    s = str(n)
    if len(s) <= 4:
        return s
    parts = []
    while s:
        parts.insert(0, s[-3:])
        s = s[:-3]
    return "_".join(parts)


def header(src: str, comment: str) -> str:
    digest = hashlib.sha256(src.encode()).hexdigest()
    return (f"{comment} GENERATED by scripts/econ/econ_gen.py from {TOML_REL}. Do not edit.\n"
            f"{comment} source sha256: {digest}\n")


def emit_rust(cfg: dict, src: str) -> str:
    dec = cfg["units"]["decimals"]
    grain = 10 ** dec
    max_salt = cfg["supply"]["max_supply_salt"]
    lines = [header(src, "//").rstrip("\n").replace("// ", "//! ", 2),
             "//! TOK1B economic constants (1B SALT genesis). Grains are 10^-18 SALT.",
             "//! Not yet read by any consensus path: the genesis PR wires them in (owner merge).",
             "",
             f"pub const SCHEMA_VERSION: u32 = {cfg['schema_version']};",
             f"pub const GRAINS_PER_SALT: u128 = {_rs_int(grain)};",
             f"pub const MAX_SUPPLY_GRAINS: u128 = {_rs_int(max_salt * grain)};", ""]
    for name, v in _flat(cfg):
        if name == "COMMITTEE_QUORUM_BPS":
            lines.append("/// INV-C2, the one committee quorum. STRICT: quorum when signed * 10_000 > expected * COMMITTEE_QUORUM_BPS, never >=.")
        if name == "COMMITTEE_COMMITTEE_SIZE":
            lines.append("/// INV-C1: expected committee weight per step; all eligible validators vote while their count is below it (Q6).")
        if isinstance(v, bool):
            lines.append(f"pub const {name}: bool = {'true' if v else 'false'};")
        else:
            lines.append(f"pub const {name}: u128 = {_rs_int(v)};")
    lines += ["", "/// Genesis buckets: (neutral identifier, basis points, grains). Sum = MAX_SUPPLY_GRAINS (INV-S2).",
              "#[rustfmt::skip]",
              f"pub const ALLOCATION: [(&str, u128, u128); {len(cfg['allocation'])}] = ["]
    for k, bps in cfg["allocation"].items():
        lines.append(f"    (\"{k}\", {_rs_int(bps)}, {_rs_int(max_salt * bps // BPS * grain)}),")
    lines += ["];", ""]
    v = cfg["vesting"]["TEAM_VESTING"]
    lines += [f"pub const TEAM_VESTING_VEST_MONTHS: u128 = {v['vest_months']};",
              f"pub const TEAM_VESTING_CLIFF_MONTHS: u128 = {v['cliff_months']};", ""]
    tiers = cfg["staking"]["tier"]
    lines += ["/// Staking tiers (INV-F5): (lock months, multiplier bps).",
              "#[rustfmt::skip]",
              f"pub const STAKING_TIERS: [(u128, u128); {len(tiers)}] = ["]
    lines += [f"    ({t['lock_months']}, {_rs_int(t['multiplier_bps'])})," for t in tiers]
    caps = cfg["weight"]["institution_cap"]
    lines += ["];", "", "/// Per beneficial owner institution cap (INV-W4): (min institutions, cap bps).",
              "#[rustfmt::skip]",
              f"pub const INSTITUTION_CAPS: [(u128, u128); {len(caps)}] = ["]
    lines += [f"    ({_rs_int(c['min_institutions'])}, {c['cap_bps']})," for c in caps]
    sched = emission_schedule(cfg)
    lines += ["];", "", "/// Base emission per halving epoch in whole SALT (INV-E1, INV-E3; paper G.6).",
              "#[rustfmt::skip]",
              f"pub const EMISSION_SCHEDULE_SALT: [u128; {len(sched)}] = ["]
    lines += [f"    {_rs_int(r['base_salt'])}," for r in sched]
    lines += ["];", ""]
    lines += ["/// A constant listed under [open] in salt-economics.toml: the owner has not set it.",
              "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
              "pub struct OpenConstant(pub &'static str);",
              "",
              "impl core::fmt::Display for OpenConstant {",
              "    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {",
              "        write!(",
              "            f,",
              "            \"economics constant {} is [open]: no owner value yet\",",
              "            self.0",
              "        )",
              "    }",
              "}",
              "",
              "impl std::error::Error for OpenConstant {}",
              "",
              "/// Fail closed on an [open] constant: Err until the owner sets the value.",
              "pub const fn require(value: Option<u128>, name: &'static str) -> Result<u128, OpenConstant> {",
              "    match value {",
              "        Some(v) => Ok(v),",
              "        None => Err(OpenConstant(name)),",
              "    }",
              "}",
              ""]
    for key, meta in open_keys(cfg).items():
        lines.append(f"/// [open] {meta['invariants']}, {meta['unit']}: {meta['meaning']}.")
        lines.append(f"pub const {key.upper()}: Option<u128> = None;")
    keys = list(open_keys(cfg))
    lines += ["", "/// Every named [open] constant: (generated name, value). All None until the owner sets them.",
              "#[rustfmt::skip]",
              f"pub const OPEN_CONSTANTS: [(&str, Option<u128>); {len(keys)}] = ["]
    lines += [f"    (\"{k.upper()}\", {k.upper()})," for k in keys]
    lines += ["];", ""]
    return "\n".join(lines)


def emit_tla(cfg: dict, src: str) -> str:
    unit = cfg["tla"]["supply_unit_salt"]
    a = salt_amounts(cfg)
    e, f, g, w, c = cfg["emission"], cfg["fees"], cfg["governance"], cfg["weight"], cfg["committee"]
    sched = emission_schedule(cfg)
    defs = [
        ("SupplyUnitSalt", unit, "SALT per model unit"),
        ("MaxSupply", a["max_supply"] // unit, "INV-S1"),
    ]
    for k in cfg["allocation"]:
        defs.append((f"Alloc_{k}", a[f"allocation.{k}"] // unit, "INV-S2"))
    defs += [
        ("HalvingPeriodMonths", e["halving_period_months"], "INV-E1, INV-P4"),
        ("FirstEpochEmission", e["first_epoch_salt"] // unit, "INV-E1"),
        ("FloorPerYear", e["floor_salt_per_year"] // unit, "INV-E3"),
        ("ConsensusShareBps", e["consensus_share_bps"], "INV-E6"),
        ("ParticipationShareBps", e["participation_share_bps"], "INV-E6"),
        ("TopupMaxBpsOfBase", e["topup_max_bps_of_base"], "INV-E5"),
        ("TopupMinVenues", e["topup_min_venues"], "INV-E8"),
        ("OracleMinVenues", cfg["oracle"]["min_venues"], "INV-O1"),
        ("LivenessMissedSteps", c["liveness_missed_steps"], "INV-C6"),
        ("StakeFactorMin", w["stake_factor_min"], "INV-W2"),
        ("FleetFullCountNodes", w["fleet_full_count_nodes"], "INV-W3"),
        ("FleetSqrtCoefficient", w["fleet_sqrt_coefficient"], "INV-W3"),
        ("FleetStaffMultiplier", w["fleet_staff_multiplier"], "INV-W3"),
        ("RevocationTimeLimitDays", cfg["identity"]["revocation_time_limit_days"], "INV-W1, INV-I7"),
        ("NonceFloorMargin", cfg["genesis"]["nonce_floor_margin"], "INV-S4"),
        ("BetaPerMonth", a["beta.release_per_month"] // unit, "INV-E7"),
        ("BetaPerIdentityCapBps", cfg["beta"]["per_identity_cap_bps"], "INV-E9"),
        ("BetaDurationMinMonths", cfg["beta"]["duration_min_months"], "E.9"),
        ("BetaDurationMaxMonths", cfg["beta"]["duration_max_months"], "E.9"),
        ("GrantTopupCapPerYear", a["grant_pool.topup_cap_per_year"] // unit, "INV-G4"),
        ("MarketplaceFeeBps", f["marketplace_fee_bps"], "INV-F1"),
        ("MarketplaceFeeMaxBps", f["marketplace_fee_max_bps"], "INV-P1"),
        ("BurnShareBps", f["burn_share_bps"], "INV-F1"),
        ("StakersShareBps", f["stakers_share_bps"], "INV-F1"),
        ("TreasuryShareBps", f["treasury_share_bps"], "INV-F1"),
        ("StakeFactorMax", w["stake_factor_max"], "INV-W2"),
        ("InstitutionPoolCapBps", w["institution_pool_cap_bps"], "INV-W4"),
        ("CommitteeSize", c["committee_size"], "INV-C1"),
        ("CommitteeQuorumBps", c["quorum_bps"], "INV-C2: STRICT, signed * 10000 > expected * this"),
        ("CheckpointStepSeconds", c["checkpoint_step_seconds"], "INV-C1, INV-C6"),
        ("DelegationCapBps", g["delegation_cap_bps_of_live_sbts"], "INV-V4"),
        ("DelegationCapFloor", g["delegation_cap_floor"], "INV-V4"),
        ("DelegationExpiryMonths", g["delegation_expiry_months"], "INV-V4"),
        ("VoterMinSbtAgeDays", g["voter_min_sbt_age_days"], "INV-V4"),
        ("PrivilegedExpiryMonths", g["privileged_expiry_months_after_gm"], "INV-P5"),
        ("TeamVestMonths", cfg["vesting"]["TEAM_VESTING"]["vest_months"], "INV-V1"),
        ("TeamCliffMonths", cfg["vesting"]["TEAM_VESTING"]["cliff_months"], "INV-V1"),
    ]
    width = max(len(n) for n, _, _ in defs)
    body = [f"{n.ljust(width)} == {v}  \\* {why}" for n, v, why in defs]
    body.append("Buckets == <<" + ", ".join(f'"{k}"' for k in cfg["allocation"]) + ">>")
    body.append("AllocOf(b) == CASE " + "\n    [] ".join(
        f'b = "{k}" -> Alloc_{k}' for k in cfg["allocation"]))
    body.append("\\* Base emission per halving epoch, model units (INV-E1, INV-E3).")
    body.append("EmissionSchedule == <<" + ", ".join(str(r["base_salt"] // unit) for r in sched) + ">>")
    body.append("InstitutionCaps == <<" + ", ".join(f"<<{x['min_institutions']}, {x['cap_bps']}>>" for x in cfg["weight"]["institution_cap"]) + ">>  \\* INV-W4 (min institutions, cap bps)")
    body.append("StakingTierLockMonths == <<" + ", ".join(str(t["lock_months"]) for t in cfg["staking"]["tier"]) + ">>")
    body.append("StakingTierMultBps == <<" + ", ".join(str(t["multiplier_bps"]) for t in cfg["staking"]["tier"]) + ">>")
    hdr = header(src, "\\*")
    return ("---- MODULE EconConstants ----\n" + hdr +
            "\\* TOK1B constants in model units (TLC integers are 32-bit). Amounts are SALT / SupplyUnitSalt.\n\n" +
            "\n".join(body) + "\n====\n")


def emit_md(cfg: dict, src: str) -> str:
    a = salt_amounts(cfg)
    e, f, g = cfg["emission"], cfg["fees"], cfg["governance"]
    out = ["---", "created: 2026-11-30", "branch: generated", "author: Larry Klosowski",
           "status: generated", "---",
           f"<!-- GENERATED by scripts/econ/econ_gen.py from {TOML_REL}. Do not edit. -->",
           f"<!-- source sha256: {hashlib.sha256(src.encode()).hexdigest()} -->", "",
           "# SALT constant tables (generated)", "",
           "## Allocation of the maximum supply", "",
           "| Bucket | Share | SALT |", "|---|---|---|"]
    for k, bps in cfg["allocation"].items():
        out.append(f"| {k} | {bps / 100:g}% | {a[f'allocation.{k}']:,} |")
    out += [f"| **Total** | **100%** | **{a['max_supply']:,}** |", "",
            "## Maximum cumulative emission after mainnet", "",
            "| After | Base schedule | Maximum with top-up |", "|---|---|---|"]
    for r in emission_schedule(cfg)[:4]:
        out.append(f"| {r['ends_after_years']} years | {r['cumulative_base_salt']:,} SALT | "
                   f"{r['cumulative_max_with_topup_salt']:,} SALT |")
    fl = e["floor_salt_per_year"]
    out += [f"| Each later year | +{fl:,} SALT | +{fl * (BPS + e['topup_max_bps_of_base']) // BPS:,} SALT |", "",
            "## Emission, fees and governance", "", "| Constant | Value |", "|---|---|",
            f"| First halving epoch | {e['first_epoch_salt']:,} SALT over {e['halving_period_months']} months |",
            f"| Floor | {fl:,} SALT a year |",
            f"| Split | {e['consensus_share_bps'] / 100:g}% consensus duties, {e['participation_share_bps'] / 100:g}% node participation |",
            f"| Top-up trigger | {e['topup_twap_days']}-day TWAP, at least {e['topup_min_venues']} venues |",
            f"| Beta release | {cfg['beta']['release_salt_per_month']:,} SALT a month, cap {cfg['beta']['per_identity_cap_bps'] / 100:g}% of the beta pool per identity |",
            f"| Grant pool replenishment | at most {cfg['grant_pool']['treasury_topup_cap_bps_per_year'] / 100:g}% of supply a year |",
            f"| Marketplace fee | {f['marketplace_fee_bps'] / 100:g}% (bound {f['marketplace_fee_max_bps'] / 100:g}%): {f['burn_share_bps'] / 100:g}% burn, {f['stakers_share_bps'] / 100:g}% stakers, {f['treasury_share_bps'] / 100:g}% treasury |",
            "| Staking tiers | " + ", ".join(
                f"{'flexible' if t['lock_months'] == 0 else str(t['lock_months']) + ' months'} {t['multiplier_bps'] / BPS:g}x"
                for t in cfg["staking"]["tier"]) + " |",
            f"| Team vesting | {cfg['vesting']['TEAM_VESTING']['vest_months']} months, {cfg['vesting']['TEAM_VESTING']['cliff_months']}-month cliff |",
            f"| Voting | SBT age >= {g['voter_min_sbt_age_days']} days; delegations expire after {g['delegation_expiry_months']} months; a delegate receives at most max({g['delegation_cap_floor']}, {g['delegation_cap_bps_of_live_sbts'] / 100:g}% of live SBTs) |",
            "", "## Open constants (no value until the owner sets one; consumers fail closed)", "",
            "| Constant | Unit | Invariants | Meaning |", "|---|---|---|---|"]
    out += [f"| `{k}` | {m['unit']} | {m['invariants']} | {m['meaning']} |" for k, m in open_keys(cfg).items()]
    out.append("")
    return "\n".join(out)


def emit_json(cfg: dict, src: str) -> str:
    grain = 10 ** cfg["units"]["decimals"]
    doc = {
        "_generated": f"scripts/econ/econ_gen.py from citrate-chain {TOML_REL}; do not edit",
        "source_sha256": hashlib.sha256(src.encode()).hexdigest(),
        "config": {k: v for k, v in cfg.items() if k != "open"},
        "open": cfg["open"]["names"],
        "open_keys": open_keys(cfg),
        "derived": {
            "max_supply_grains": str(cfg["supply"]["max_supply_salt"] * grain),
            "allocation_salt": {k: v for k, v in salt_amounts(cfg).items() if k.startswith("allocation.")},
            "emission_schedule": emission_schedule(cfg),
        },
    }
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def emit_solidity(cfg: dict, src: str) -> str:
    """contracts/src/lib/SaltEconomics.sol (TOK1B E0-2, Solidity half). Same names as the Rust
    constants; tables become per-row constants plus a bounds-checked pure getter, since Solidity
    has no constant arrays. Every integer is uint256; open items are never emitted."""
    grain = 10 ** cfg["units"]["decimals"]
    max_salt = cfg["supply"]["max_supply_salt"]
    alloc = cfg["allocation"]
    tiers = cfg["staking"]["tier"]
    caps = cfg["weight"]["institution_cap"]
    sched = emission_schedule(cfg)
    ind = "    "
    hdr = header(src, "//")
    out = ["// SPDX-License-Identifier: Apache-2.0", hdr.rstrip("\n"), "pragma solidity ^0.8.26;", "",
           "/// @title SaltEconomics: TOK1B economic constants for the 1B SALT genesis",
           "/// @notice Generated from economics/salt-economics.toml; the parity tripwire",
           "///         (scripts/ci/econ_parity_tripwire.sh) fails CI if this file differs from it.",
           "///         Amounts in grains (10^-18 SALT) unless the name says SALT; shares in basis",
           "///         points; durations in the unit the name says. Constants the sources do not",
           "///         fix are absent, so a consumer that needs one cannot compile against a guess.",
           "///         No contract reads this library yet; the genesis PR wires it in (owner merge).",
           "library SaltEconomics {",
           f"{ind}/// @notice A table getter was asked for a row it does not have.",
           f"{ind}error IndexOutOfRange(uint256 index);", "",
           f"{ind}uint256 internal constant SCHEMA_VERSION = {cfg['schema_version']};",
           f"{ind}uint256 internal constant GRAINS_PER_SALT = {_rs_int(grain)};",
           f"{ind}/// @notice INV-S1: {max_salt:,} SALT.",
           f"{ind}uint256 internal constant MAX_SUPPLY_GRAINS = {_rs_int(max_salt * grain)};", ""]
    for name, v in _flat(cfg):
        if isinstance(v, bool):
            out.append(f"{ind}bool internal constant {name} = {'true' if v else 'false'};")
        else:
            out.append(f"{ind}uint256 internal constant {name} = {_rs_int(v)};")
    out += ["", f"{ind}// Genesis buckets (INV-S2): basis points of max supply and grains; they sum to",
            f"{ind}// 10,000 bps and MAX_SUPPLY_GRAINS. Neutral identifiers, amounts only.",
            f"{ind}uint256 internal constant ALLOCATION_COUNT = {len(alloc)};"]
    for k, bps in alloc.items():
        out.append(f"{ind}uint256 internal constant ALLOCATION_{k}_BPS = {_rs_int(bps)};")
        out.append(f"{ind}uint256 internal constant ALLOCATION_{k}_GRAINS = {_rs_int(max_salt * bps // BPS * grain)};")
    v = cfg["vesting"]["TEAM_VESTING"]
    out += ["", f"{ind}// INV-V1.",
            f"{ind}uint256 internal constant TEAM_VESTING_VEST_MONTHS = {v['vest_months']};",
            f"{ind}uint256 internal constant TEAM_VESTING_CLIFF_MONTHS = {v['cliff_months']};", "",
            f"{ind}// Staking tiers (INV-F5): lock months and multiplier bps, by index.",
            f"{ind}uint256 internal constant STAKING_TIER_COUNT = {len(tiers)};", "",
            f"{ind}// Per beneficial owner institution cap (INV-W4), by registered institution count.",
            f"{ind}uint256 internal constant INSTITUTION_CAP_COUNT = {len(caps)};", "",
            f"{ind}// Base emission per halving epoch in whole SALT (INV-E1, INV-E3; paper G.6): the listed",
            f"{ind}// rows, then the floor epoch amount for every later epoch.",
            f"{ind}uint256 internal constant EMISSION_SCHEDULE_COUNT = {len(sched)};",
            f"{ind}uint256 internal constant EMISSION_FLOOR_EPOCH_SALT = "
            f"{_rs_int(cfg['emission']['floor_salt_per_year'] * (cfg['emission']['halving_period_months'] // 12))};", ""]

    def getter(sig: str, rets: str, rows: list[str]) -> list[str]:
        body = [f"{ind}function {sig} internal pure returns ({rets}) {{"]
        body += [f"{ind}{ind}{r}" for r in rows]
        body += [f"{ind}{ind}revert IndexOutOfRange(i);", f"{ind}}}"]
        return body

    out += [f"{ind}/// @notice Bucket i in genesis order: (neutral identifier, bps, grains)."]
    out += getter("allocation(uint256 i)", "bytes32 name, uint256 bps, uint256 grains",
                  [f'if (i == {n}) return ("{k}", ALLOCATION_{k}_BPS, ALLOCATION_{k}_GRAINS);'
                   for n, k in enumerate(alloc)])
    out += ["", f"{ind}/// @notice Staking tier i: (lock months, multiplier bps)."]
    out += getter("stakingTier(uint256 i)", "uint256 lockMonths, uint256 multiplierBps",
                  [f"if (i == {n}) return ({t['lock_months']}, {_rs_int(t['multiplier_bps'])});"
                   for n, t in enumerate(tiers)])
    out += ["", f"{ind}/// @notice Base emission of halving epoch i, whole SALT (INV-E1, INV-E3). Past the rows",
            f"{ind}///         listed, emission continues at the floor epoch amount; stopping at pool",
            f"{ind}///         exhaustion (INV-E4) is the emission executor's job, not this table's.",
            f"{ind}function emissionScheduleSalt(uint256 i) internal pure returns (uint256) {{"]
    out += [f"{ind}{ind}if (i == {n}) return {_rs_int(r['base_salt'])};" for n, r in enumerate(sched)]
    out += [f"{ind}{ind}return EMISSION_FLOOR_EPOCH_SALT;", f"{ind}}}"]
    out += ["", f"{ind}/// @notice INV-W4 cap in bps of total weight for a beneficial owner when",
            f"{ind}///         nInstitutions institutions are registered.",
            f"{ind}function institutionCapBps(uint256 nInstitutions) internal pure returns (uint256) {{"]
    for c in reversed(caps[1:]):
        out.append(f"{ind}{ind}if (nInstitutions >= {_rs_int(c['min_institutions'])}) return {c['cap_bps']};")
    out += [f"{ind}{ind}return {caps[0]['cap_bps']};", f"{ind}}}", "}", ""]
    return "\n".join(out)


# Registered consumers.
EMITTERS = [
    ("contracts/src/lib/SaltEconomics.sol", emit_solidity),
    ("core/economics/src/generated.rs", emit_rust),
    ("specs/tla/tok1b/generated/EconConstants.tla", emit_tla),
    ("economics/generated/constants.md", emit_md),
    ("economics/generated/canonical.json", emit_json),
]


# ---------------------------------------------------------------- driver

def load(root: Path) -> tuple[dict, str]:
    src = (root / TOML_REL).read_text()
    try:
        cfg = tomllib.loads(src)
    except tomllib.TOMLDecodeError as exc:
        raise EconError(f"{TOML_REL}: {exc}") from exc
    try:
        validate(cfg)
    except (KeyError, TypeError) as exc:
        raise EconError(f"schema: {exc!r}") from exc
    return cfg, src


def render(root: Path) -> dict[str, str]:
    cfg, src = load(root)
    return {rel: fn(cfg, src) for rel, fn in EMITTERS}


def check(root: Path) -> int:
    rc = 0
    for rel, want in render(root).items():
        p = root / rel
        have = p.read_text() if p.exists() else ""
        if have != want:
            rc = 1
            print(f"parity: {rel} differs from {TOML_REL} (regenerate: python3 scripts/econ/econ_gen.py)")
            sys.stdout.writelines(list(difflib.unified_diff(
                have.splitlines(True), want.splitlines(True), f"a/{rel}", f"b/{rel} (generated)"))[:40])
    return rc


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--validate", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.validate:
            load(args.root)
            print("econ: salt-economics.toml valid")
            return 0
        if args.check:
            rc = check(args.root)
            print("econ parity: clean" if rc == 0 else "econ parity: FAILED")
            return rc
        for rel, text in render(args.root).items():
            p = args.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
            print(f"wrote {rel}")
        return 0
    except EconError as exc:
        print(f"econ: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
