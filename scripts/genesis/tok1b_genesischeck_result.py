#!/usr/bin/env python3
"""Write the TOK1B GenesisCheck result file the genesis builder requires (chain#561).

The builder (core/economics tok1b_block0::check_genesis_check_result) refuses every TOK1B build
unless ops/tok1b-genesischeck.result is a PASS for the exact allocation it is given:

    schema=1
    alloc_sha256=<sha256 of the allocation file bytes>
    book_sha256=<sha256 of the canonical JSON of the allocation minus "accounts">
    script_commit=<40-hex citrate-chain commit of the GenesisCheck script that ran>
    checks=<positive count>
    failures=0
    result=PASS

Inputs: the allocation file, and the counts JSON that script/Tok1bGenesisCheck.s.sol wrote
({"checks", "failures", "failed"}) after running read-only against a node started FROM that
allocation. The script commit is the chain checkout's HEAD, refused when the GenesisCheck sources
have uncommitted changes (the result must name code that exists). A FAIL is written too (so the
failing checks are on record) and exits 1. Never touches keys; reads public files only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

DEFAULT_OUT = "ops/tok1b-genesischeck.result"
CHECK_SOURCES = (
    "contracts/script/Tok1bGenesisCheck.s.sol",
    "contracts/script/lib/Tok1bGenesisCheck.sol",
    "contracts/script/lib/Tok1bCeremony.sol",
    "contracts/src/consensus/Vr2GenesisCheck.sol",
    "scripts/genesis/tok1b_genesischeck_result.py",
)


class Fail(Exception):
    pass


def canonical_json(v) -> str:
    """Rust tok1b_block0::canonical_json: sorted keys, no whitespace, UTF-8 kept."""
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def book_sha256(alloc_bytes: bytes) -> str:
    v = json.loads(alloc_bytes)
    if not isinstance(v, dict):
        raise Fail("the allocation is not a JSON object")
    v.pop("accounts", None)
    return hashlib.sha256(canonical_json(v).encode()).hexdigest()


def script_commit(chain: Path) -> str:
    def git(*a):
        return subprocess.run(["git", "-C", str(chain), *a], capture_output=True, text=True)

    head = git("rev-parse", "HEAD")
    if head.returncode != 0:
        raise Fail(f"not a git checkout: {chain}")
    dirty = git("status", "--porcelain", "--", *CHECK_SOURCES).stdout.strip()
    if dirty:
        raise Fail("the GenesisCheck sources have uncommitted changes:\n" + dirty)
    c = head.stdout.strip()
    if len(c) != 40 or any(ch not in "0123456789abcdef" for ch in c):
        raise Fail(f"unexpected commit id {c!r}")
    return c


def render(alloc_bytes: bytes, counts: dict, commit: str) -> tuple[str, bool]:
    checks, failures = counts.get("checks"), counts.get("failures")
    if not isinstance(checks, int) or not isinstance(failures, int) or checks < 0 or failures < 0:
        raise Fail("counts: checks and failures must be non-negative integers")
    ok = checks > 0 and failures == 0
    lines = [
        "# TOK1B GenesisCheck result (scripts/genesis/tok1b_genesischeck_result.py)",
        "schema=1",
        f"alloc_sha256={hashlib.sha256(alloc_bytes).hexdigest()}",
        f"book_sha256={book_sha256(alloc_bytes)}",
        f"script_commit={commit}",
        f"checks={checks}",
        f"failures={failures}",
        f"result={'PASS' if ok else 'FAIL'}",
    ]
    if not ok and counts.get("failed"):
        lines.insert(1, "# failed: " + str(counts["failed"]).replace("\n", " "))
    return "\n".join(lines) + "\n", ok


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--alloc", required=True, type=Path)
    ap.add_argument("--counts", required=True, type=Path)
    ap.add_argument("--chain", default=Path("."), type=Path, help="citrate-chain checkout")
    ap.add_argument("--out", type=Path, help=f"default <chain>/{DEFAULT_OUT}")
    a = ap.parse_args(argv)
    try:
        alloc = a.alloc.read_bytes()
        counts = json.loads(a.counts.read_text())
        text, ok = render(alloc, counts, script_commit(a.chain))
    except (Fail, OSError, json.JSONDecodeError) as e:
        print(f"tok1b-genesischeck: {e}", file=sys.stderr)
        return 2
    out = a.out or a.chain / DEFAULT_OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    print(text, end="")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
