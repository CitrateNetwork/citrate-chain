#!/usr/bin/env python3
"""Audit-freeze, remediation-register and genesis-pin tripwire (TOK1B A1-4; ADR CV-13).

Offline, stdlib + git only. One freeze for the genesis that 0.6.0 ships (TOK1B block 0, which also
carries the V60-GEN contracts): the convention is the r1007 one, a signed tag `audit-freeze/<net>`
on the genesis commit (CV-13, RUNBOOK P2). Data lives in two files:

  audits/AUDIT_FREEZE.json         the tag, its commit (null until frozen), the in-scope paths,
                                   and the genesis hash with every file that pins it
  audits/REMEDIATION_REGISTER.json one row per finding from the internal suite (A2-x) or any audit

`check` (every PR, via claims-truth) fails when:
  1. either file is malformed;
  2. a register row is malformed: unique id, severity and status from the fixed sets; `fixed` needs
     a red test that exists in the tree and a 40-hex fix commit; `accepted` needs `accepted_by` and
     `evidence`, and a critical or high finding can be accepted only by the owner;
  3. the freeze commit is set and the tag is missing, points elsewhere or is unsigned (when
     `allowed_signers` is set, `git tag -v` must pass against it);
  4. the freeze commit is set and a commit after it touches an in-scope path without a
     `Remediates: <ID>` trailer naming a register row (the freeze is not silently reopened);
  5. the genesis hash is set and a pin file disagrees with it, or a pin is listed while the hash
     is null.
`gate` (g6-freeze, before the genesis build) also fails while the freeze commit is null or any
critical or high finding is open.

Run: python3 verification/check_audit_freeze.py check|gate [--root DIR]
"""
from __future__ import annotations

import argparse
import json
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
            elif sev in ("critical", "high") and r.get("accepted_by") != "owner":
                errs.append(f"{where}: a {sev} finding can be accepted only by the owner")
    return rows


def check_freeze(root: Path, man, ids: set[str], errs: list[str]) -> None:
    fz = man.get("freeze")
    if not isinstance(fz, dict) or not isinstance(fz.get("tag"), str) or not fz["tag"].startswith("audit-freeze/"):
        errs.append("manifest: freeze.tag must be `audit-freeze/<name>` (CV-13)")
        return
    scope = fz.get("scope")
    if not isinstance(scope, list) or not scope or not all(isinstance(s, str) and s for s in scope):
        errs.append("manifest: freeze.scope must be a non-empty list of paths")
        return
    commit = fz.get("commit")
    if commit is None:
        return
    if not SHA_RE.match(str(commit)):
        errs.append("manifest: freeze.commit must be null or a 40-hex sha")
        return
    tag = fz["tag"]
    got = _git(root, "rev-parse", "--verify", "-q", f"refs/tags/{tag}^{{commit}}")
    if got.returncode != 0:
        errs.append(f"freeze: tag {tag} not found (fetch tags: actions/checkout fetch-depth 0)")
        return
    if got.stdout.strip() != commit:
        errs.append(f"freeze: tag {tag} points at {got.stdout.strip()}, manifest says {commit}")
    obj = _git(root, "cat-file", "-p", f"refs/tags/{tag}")
    if _git(root, "cat-file", "-t", f"refs/tags/{tag}").stdout.strip() != "tag" or not any(
        m in obj.stdout for m in SIG_MARKERS
    ):
        errs.append(f"freeze: tag {tag} must be an annotated, signed tag")
    signers = man.get("allowed_signers")
    if signers:
        v = _git(root, "-c", "gpg.format=ssh", "-c", f"gpg.ssh.allowedSignersFile={root / signers}", "tag", "-v", tag)
        if v.returncode != 0:
            errs.append(f"freeze: `git tag -v {tag}` failed against {signers}")
    if _git(root, "merge-base", "--is-ancestor", commit, "HEAD").returncode != 0:
        return  # HEAD is not after the freeze (an older branch); nothing to police here
    log = _git(root, "log", "--format=%H%x00%B%x01", f"{commit}..HEAD", "--", *scope)
    if log.returncode != 0:
        errs.append(f"freeze: cannot read history after {commit} ({log.stderr.strip()})")
        return
    for entry in filter(None, (e.strip() for e in log.stdout.split("\x01"))):
        sha, _, body = entry.partition("\x00")
        named = {i.strip() for m in TRAILER_RE.finditer(body) for i in m.group(1).split(",")}
        if not named:
            errs.append(f"freeze: {sha[:12]} changes frozen scope without a `Remediates: <ID>` trailer")
        elif not named <= ids:
            errs.append(f"freeze: {sha[:12]} names {sorted(named - ids)}, not in the register")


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


def run(root: Path, gate: bool) -> list[str]:
    errs: list[str] = []
    man = _load(root / "audits/AUDIT_FREEZE.json", errs)
    reg = _load(root / "audits/REMEDIATION_REGISTER.json", errs)
    if man is None or reg is None:
        return errs
    rows = check_register(root, reg, errs)
    check_freeze(root, man, {r.get("id") for r in rows if isinstance(r, dict)}, errs)
    check_genesis(root, man, errs)
    if gate:
        if (man.get("freeze") or {}).get("commit") is None:
            errs.append("gate: freeze.commit is null (tag the genesis commit first)")
        for r in rows:
            if isinstance(r, dict) and r.get("status") == "open" and r.get("severity") in ("critical", "high"):
                errs.append(f"gate: {r.get('id')} ({r.get('severity')}) is still open")
    return errs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("mode", choices=["check", "gate"])
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    a = ap.parse_args(argv)
    errs = run(Path(a.root), a.mode == "gate")
    for e in errs:
        print(f"audit-freeze: {e}", file=sys.stderr)
    print(f"audit-freeze {a.mode}: {'FAIL' if errs else 'ok'} ({len(errs)} problem(s))")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
