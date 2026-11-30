#!/usr/bin/env python3
"""Audit-freeze, remediation-register and genesis-pin tripwire (TOK1B A1-4; ADR CV-13).

Offline, stdlib + git only. One freeze for the genesis that 0.6.0 ships (TOK1B block 0, which also
carries the V60-GEN contracts): the convention is the r1007 one, a signed tag `audit-freeze/<net>`
on the genesis commit (CV-13, RUNBOOK P2). Data lives in two files:

  audits/AUDIT_FREEZE.json         the tag, its commit (null until frozen), the in-scope paths,
                                   and the genesis hash with every file that pins it
  audits/REMEDIATION_REGISTER.json one row per finding from the internal suite (A2-x) or any audit

The freeze is the TAG: once `refs/tags/audit-freeze/<name>` exists and its own tree carries a
manifest naming it, that copy is binding (scope, allowed_signers). HEAD may widen the scope but
cannot narrow it, rename the tag or switch the freeze off. The manifest, this checker and the
claims-truth workflow are always frozen scope.

`check` (every PR, via claims-truth) fails when:
  1. either file is malformed;
  2. a register row is malformed: unique id, severity and status from the fixed sets; `fixed` needs
     a red test that exists in the tree and a 40-hex fix commit; `accepted` needs `accepted_by` =
     owner and `evidence`;
  3. an active freeze tag is unsigned (when `allowed_signers` is set, `git tag -v` must pass), the
     HEAD manifest names another tag, drops frozen scope, or records a different commit; or the
     manifest records a commit with no tag;
  4. the freeze commit is not an ancestor of the checked head (`--allow-unrelated` to skip);
  5. a non-merge commit after the freeze touches frozen scope without a `Remediates: <ID>` trailer,
     or names a row that was not in the register before that commit, or a row that is not open or
     fixed (no self-issued or accepted rows);
  6. a contract the genesis deploy specs create lives outside the freeze scope;
  7. the genesis hash is set and a pin file disagrees with it, or a pin is listed while the hash
     is null.
`gate` (g6-freeze, before the genesis build) also fails without an active freeze tag, with
`allowed_signers` null, or with any critical or high finding open.
The checked head is `--head`, else $AUDIT_FREEZE_HEAD (claims-truth sets the PR head sha), else HEAD.

Run: python3 verification/check_audit_freeze.py check|gate [--root DIR]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

SEVERITIES = {"critical", "high", "medium", "low", "info"}
STATUSES = {"open", "fixed", "accepted"}
ID_RE = re.compile(r"^[A-Z][A-Z0-9]*(-[A-Z0-9]+)*-[0-9]{3,}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HASH_RE = re.compile(r"^0x[0-9a-f]{64}$")
TRAILER_RE = re.compile(r"^Remediates:\s*([A-Z0-9-]+(?:\s*,\s*[A-Z0-9-]+)*)\s*$", re.M)
SIG_MARKERS = ("-----BEGIN SSH SIGNATURE-----", "-----BEGIN PGP SIGNATURE-----")


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)


def _load(path: Path, errs: list[str]):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        errs.append(f"{path}: cannot read JSON ({e})")
        return None


def check_register(root: Path, reg, errs: list[str]) -> list[dict]:
    rows = reg.get("findings") if isinstance(reg, dict) else None
    if not isinstance(rows, list):
        errs.append("register: `findings` must be a list")
        return []
    seen = set()
    for r in rows:
        rid = r.get("id") if isinstance(r, dict) else None
        where = f"register {rid!r}"
        if not isinstance(rid, str) or not ID_RE.match(rid):
            errs.append(f"{where}: id must look like TOK1B-AUD-001")
            continue
        if rid in seen:
            errs.append(f"{where}: duplicate id")
        seen.add(rid)
        sev, st = r.get("severity"), r.get("status")
        if sev not in SEVERITIES:
            errs.append(f"{where}: severity {sev!r} not in {sorted(SEVERITIES)}")
        if st not in STATUSES:
            errs.append(f"{where}: status {st!r} not in {sorted(STATUSES)}")
        if not r.get("title") or not r.get("source"):
            errs.append(f"{where}: title and source are required")
        if st == "fixed":
            test = r.get("red_test")
            if not test or not (root / str(test).split("::")[0]).exists():
                errs.append(f"{where}: fixed needs a red_test that exists in the tree (got {test!r})")
            if not SHA_RE.match(str(r.get("fix_commit", ""))):
                errs.append(f"{where}: fixed needs a 40-hex fix_commit")
        if st == "accepted":
            if not r.get("accepted_by") or not r.get("evidence"):
                errs.append(f"{where}: accepted needs accepted_by and evidence")
            elif r.get("accepted_by") != "owner":
                errs.append(f"{where}: a finding can be accepted only by the owner")
    return rows


PROTECTED = ["audits/AUDIT_FREEZE.json", "verification/check_audit_freeze.py", ".github/workflows/claims-truth.yml"]
CREATES_RE = re.compile(r"type\(\s*([A-Za-z0-9_]+)\s*\)\.creationCode|\bnew\s+([A-Z][A-Za-z0-9_]*)\s*\(")


def _json_at(root: Path, rev: str, path: str):
    r = _git(root, "show", f"{rev}:{path}")
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout)
    except ValueError:
        return None


def _active_freezes(root: Path) -> list[tuple[str, str, dict]]:
    """Every signed-or-not `audit-freeze/*` tag whose own tree carries a manifest naming it.

    The freeze is defined by the tag, never by HEAD: HEAD cannot switch it off by nulling the
    commit, renaming the tag or shrinking the scope (review of chain#522, P1-1).
    """
    out = []
    tags = _git(root, "tag", "--list", "audit-freeze/*").stdout.split()
    for tag in tags:
        c = _git(root, "rev-parse", "--verify", "-q", f"refs/tags/{tag}^{{commit}}")
        man = _json_at(root, f"refs/tags/{tag}", "audits/AUDIT_FREEZE.json")
        if c.returncode == 0 and isinstance(man, dict) and (man.get("freeze") or {}).get("tag") == tag:
            out.append((tag, c.stdout.strip(), man))
    return out


def _scope_of(man) -> list[str]:
    s = (man.get("freeze") or {}).get("scope") or []
    return [x for x in s if isinstance(x, str) and x]


def _covered(path: str, scope: list[str]) -> bool:
    return any(path == s or (s.endswith("/") and path.startswith(s)) for s in scope)


def check_genesis_coverage(root: Path, man, errs: list[str]) -> None:
    """Every contract the genesis spec creates must be inside the freeze scope (review P1-2)."""
    specs = (man.get("genesis") or {}).get("deploy_specs") or []
    scope = _scope_of(man)
    where: dict[str, str] = {}
    src = root / "contracts/src"
    for f in src.rglob("*.sol") if src.is_dir() else []:
        for m in re.finditer(r"^\s*(?:abstract\s+)?contract\s+([A-Za-z0-9_]+)", f.read_text(encoding="utf-8", errors="replace"), re.M):
            where.setdefault(m.group(1), str(f.relative_to(root)))
    for spec in specs:
        f = root / spec
        if not f.is_file():
            errs.append(f"genesis coverage: deploy spec {spec} does not exist")
            continue
        for m in CREATES_RE.finditer(f.read_text(encoding="utf-8")):
            name = m.group(1) or m.group(2)
            path = where.get(name)
            if path and not _covered(path, scope):
                errs.append(f"genesis coverage: {spec} deploys {name} ({path}), outside freeze.scope")


def check_freeze(root: Path, man, rows: list[dict], errs: list[str], head: str, allow_unrelated: bool) -> None:
    fz = man.get("freeze")
    if not isinstance(fz, dict) or not isinstance(fz.get("tag"), str) or not fz["tag"].startswith("audit-freeze/"):
        errs.append("manifest: freeze.tag must be `audit-freeze/<name>` (CV-13)")
        return
    if not _scope_of(man):
        errs.append("manifest: freeze.scope must be a non-empty list of paths")
        return
    commit = fz.get("commit")
    if commit is not None and not SHA_RE.match(str(commit)):
        errs.append("manifest: freeze.commit must be null or a 40-hex sha")
        return
    active = _active_freezes(root)
    if commit is not None and fz["tag"] not in {t for t, _, _ in active}:
        errs.append(f"freeze: tag {fz['tag']} not found (fetch tags: actions/checkout fetch-depth 0)")
    for tag, tcommit, frozen in active:
        if fz["tag"] != tag:
            errs.append(f"freeze: {tag} is active, but the manifest at HEAD names {fz['tag']}")
        if commit is not None and commit != tcommit:
            errs.append(f"freeze: tag {tag} points at {tcommit}, manifest says {commit}")
        missing = [x for x in _scope_of(frozen) if x not in _scope_of(man)]
        if missing:
            errs.append(f"freeze: HEAD scope dropped frozen paths {missing}")
        obj = _git(root, "cat-file", "-p", f"refs/tags/{tag}").stdout
        if _git(root, "cat-file", "-t", f"refs/tags/{tag}").stdout.strip() != "tag" or not any(m in obj for m in SIG_MARKERS):
            errs.append(f"freeze: tag {tag} must be an annotated, signed tag")
        signers = frozen.get("allowed_signers") or man.get("allowed_signers")
        if signers:
            v = _git(root, "-c", "gpg.format=ssh", "-c", f"gpg.ssh.allowedSignersFile={root / signers}", "tag", "-v", tag)
            if v.returncode != 0:
                errs.append(f"freeze: `git tag -v {tag}` failed against {signers}")
        if _git(root, "merge-base", "--is-ancestor", tcommit, head).returncode != 0:
            if not allow_unrelated:
                errs.append(f"freeze: {tag} ({tcommit[:12]}) is not an ancestor of {head} (rewritten history?)")
            continue
        scope = sorted(set(_scope_of(frozen)) | set(_scope_of(man)) | set(PROTECTED))
        log = _git(root, "log", "--no-merges", "--format=%H%x00%B%x01", f"{tcommit}..{head}", "--", *scope)
        if log.returncode != 0:
            errs.append(f"freeze: cannot read history after {tcommit} ({log.stderr.strip()})")
            continue
        at_head = {r.get("id"): r for r in rows if isinstance(r, dict)}
        for entry in filter(None, (e.strip() for e in log.stdout.split("\x01"))):
            sha, _, body = entry.partition("\x00")
            named = {i.strip() for m in TRAILER_RE.finditer(body) for i in m.group(1).split(",")}
            if not named:
                errs.append(f"freeze: {sha[:12]} changes frozen scope without a `Remediates: <ID>` trailer")
                continue
            before = _json_at(root, f"{sha}^", "audits/REMEDIATION_REGISTER.json") or {}
            prior = {r.get("id") for r in before.get("findings", []) if isinstance(r, dict)}
            for rid in sorted(named):
                if rid not in prior:
                    errs.append(f"freeze: {sha[:12]} names {rid}, not in the register before that commit")
                elif (at_head.get(rid) or {}).get("status") not in ("open", "fixed"):
                    errs.append(f"freeze: {sha[:12]} names {rid}, which is not open or fixed")


def _pin_value(root: Path, pin: dict, errs: list[str]):
    f = root / str(pin.get("file", ""))
    if not f.is_file():
        errs.append(f"genesis pin: {pin.get('file')!r} does not exist")
        return None
    text = f.read_text(encoding="utf-8")
    if "json_path" in pin:
        try:
            v = json.loads(text)
            for k in str(pin["json_path"]).split("."):
                v = v[k]
            return str(v).lower()
        except (ValueError, KeyError, TypeError):
            errs.append(f"genesis pin: {pin['file']} has no {pin['json_path']}")
            return None
    m = re.search(str(pin.get("regex", "$^")), text)
    if not m or not m.groups():
        errs.append(f"genesis pin: {pin['file']} does not match {pin.get('regex')!r}")
        return None
    return m.group(1).lower()


def check_genesis(root: Path, man, errs: list[str]) -> None:
    g = man.get("genesis")
    if not isinstance(g, dict) or not isinstance(g.get("pins", []), list):
        errs.append("manifest: genesis must hold `hash` and a `pins` list")
        return
    h, pins = g.get("hash"), g.get("pins", [])
    if h is None:
        if pins:
            errs.append("genesis: pins are listed but genesis.hash is null")
        return
    if not HASH_RE.match(str(h)):
        errs.append("genesis: hash must be 0x + 64 lowercase hex")
        return
    for pin in pins:
        v = _pin_value(root, pin, errs)
        if v is not None and v != h:
            errs.append(f"genesis pin: {pin['file']} has {v}, manifest has {h}")


def run(root: Path, gate: bool, head: str | None = None, allow_unrelated: bool = False) -> list[str]:
    errs: list[str] = []
    man = _load(root / "audits/AUDIT_FREEZE.json", errs)
    reg = _load(root / "audits/REMEDIATION_REGISTER.json", errs)
    if man is None or reg is None:
        return errs
    rows = check_register(root, reg, errs)
    head = head or os.environ.get("AUDIT_FREEZE_HEAD") or "HEAD"
    check_freeze(root, man, rows, errs, head, allow_unrelated)
    check_genesis(root, man, errs)
    check_genesis_coverage(root, man, errs)
    if gate:
        tag = (man.get("freeze") or {}).get("tag")
        if tag not in {t for t, _, _ in _active_freezes(root)}:
            errs.append("gate: no active freeze tag (tag the genesis commit first)")
        if not man.get("allowed_signers"):
            errs.append("gate: allowed_signers is null, so the tag signature is not verified")
        for r in rows:
            if isinstance(r, dict) and r.get("status") == "open" and r.get("severity") in ("critical", "high"):
                errs.append(f"gate: {r.get('id')} ({r.get('severity')}) is still open")
    return errs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("mode", choices=["check", "gate"])
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--head", default=None, help="history end (default $AUDIT_FREEZE_HEAD or HEAD)")
    ap.add_argument("--allow-unrelated", action="store_true", help="skip a freeze that is not an ancestor")
    a = ap.parse_args(argv)
    errs = run(Path(a.root), a.mode == "gate", a.head, a.allow_unrelated)
    for e in errs:
        print(f"audit-freeze: {e}", file=sys.stderr)
    print(f"audit-freeze {a.mode}: {'FAIL' if errs else 'ok'} ({len(errs)} problem(s))")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
