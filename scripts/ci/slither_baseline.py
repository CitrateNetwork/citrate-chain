#!/usr/bin/env python3
# created: 2026-11-30 | branch: ci/tok1b-slither-baseline
# author: Larry Klosowski + Claude Opus 5.5 (TOK1B-SLB)
# status: active
"""Slither baseline gate: fail only on High/Medium findings that are not in the committed baseline.

citrate-chain's repo-wide Slither run carries pre-existing findings, so a plain "no High/Medium"
gate is red on every head. security/slither-baseline.json records the High/Medium findings of
main, one stable entry per finding:

  detector, impact, file, contract, function, src_sha256 (the finding's primary source span with
  whitespace collapsed; never a line number), count (identical findings), and for VENDORED code
  (contracts/lib/) file_sha256 of the whole file, so a vendored entry matches only byte-identical
  audited code (contracts/SLITHER_TRIAGE.md, owner rule 2026-11-30).

Rules:
  - A High/Medium finding not in the baseline fails `check` and is printed; nothing else is.
  - Removing an entry once its finding is fixed is allowed (`check` lists entries no longer found).
  - ADDING an entry needs a reviewer note in the PR body under a `## Slither baseline additions`
    heading; `additions` enforces it against the PR base's baseline.
  - The baseline is byte-stable (sorted, LF, no time, no absolute path): `write` regenerates it.

Usage:
  slither_baseline.py check --report slither.json [--root contracts] [--slither-version V]
  slither_baseline.py write --report slither.json [--root contracts] [--slither-version V]
  slither_baseline.py additions --base-baseline FILE [--pr-body FILE]
  slither_baseline.py --self-test
  slither_baseline.py --live-self-test --report slither.json [--root contracts]
Exit: 0 ok, 1 new High/Medium or a refused baseline, 2 usage.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import tempfile

BASELINE = "security/slither-baseline.json"
GATED = ("High", "Medium")
VENDORED = ("lib/",)
NOTE_HEADING = "## Slither baseline additions"


class Fail(Exception):
    def __init__(self, msg, code=1):
        super().__init__(msg)
        self.code = code


def collapse(text):
    return " ".join(text.split())


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load_report(path):
    try:
        with open(path, encoding="utf-8") as f:
            rep = json.load(f)
    except (OSError, ValueError) as e:
        raise Fail(f"cannot read the Slither report {path}: {e}")
    if not isinstance(rep, dict) or rep.get("success") is not True:
        err = rep.get("error") if isinstance(rep, dict) else None
        raise Fail(f"the Slither run did not succeed: {err or 'no success flag in the report'}")
    dets = (rep.get("results") or {}).get("detectors", [])
    if not isinstance(dets, list):
        raise Fail("the Slither report has no results.detectors list")
    return dets


def where(el):
    """(contract, function) of a Slither element, '-' where it has none."""
    tsf = el.get("type_specific_fields") or {}
    parent = tsf.get("parent") or {}
    kind = el.get("type")
    if kind == "contract":
        return el.get("name") or "-", "-"
    if kind == "function":
        return parent.get("name") or "-", tsf.get("signature") or el.get("name") or "-"
    if kind == "node":
        ptsf = parent.get("type_specific_fields") or {}
        contract = (ptsf.get("parent") or {}).get("name") or "-"
        return contract, ptsf.get("signature") or parent.get("name") or "-"
    if parent.get("type") == "contract":
        return parent.get("name") or "-", "-"
    if parent.get("type") == "function":
        ptsf = parent.get("type_specific_fields") or {}
        return (ptsf.get("parent") or {}).get("name") or "-", ptsf.get("signature") or parent.get("name") or "-"
    return "-", "-"


def entry_of(det, root, cache):
    """(key dict, human label) for one detector result."""
    el = next((e for e in det.get("elements", []) if (e.get("source_mapping") or {}).get("filename_relative")), None)
    desc = (det.get("description") or "").strip().split("\n")[0]
    key = {"detector": det.get("check") or "-", "impact": det.get("impact") or "-"}
    if el is None:
        key.update(file="-", contract="-", function="-",
                   src_sha256=sha(collapse(re.sub(r"#\d+(?:-\d+)?", "", desc)).encode()))
        return key, desc
    sm = el["source_mapping"]
    path = os.path.normpath(sm["filename_relative"]).replace(os.sep, "/")
    if path.startswith("../") or os.path.isabs(path):
        raise Fail(f"a finding outside {root}: {path}")
    if path not in cache:
        try:
            with open(os.path.join(root, path), "rb") as f:
                cache[path] = f.read()
        except OSError:
            raise Fail(f"a finding names {path}, which is not under {root}")
    raw = cache[path]
    st, ln = int(sm.get("start", 0)), int(sm.get("length", 0))
    if st < 0 or ln < 0 or st + ln > len(raw):
        raise Fail(f"a finding's source span is outside {path}")
    contract, function = where(el)
    key.update(file=path, contract=contract, function=function,
               src_sha256=sha(collapse(raw[st:st + ln].decode("utf-8", "replace")).encode()))
    if path.startswith(VENDORED):
        key["file_sha256"] = sha(raw)
    lines = sm.get("lines") or []
    at = f"{path}#{lines[0]}-{lines[-1]}" if lines else path
    return key, f"{contract}.{function} ({at}): {desc}"


def ktuple(k):
    return tuple(k.get(f, "") for f in ("detector", "impact", "file", "contract", "function", "src_sha256", "file_sha256"))


def entries_of(report_path, root):
    """Counter of gated keys and {key: first human label} for a report."""
    from collections import Counter
    counts, labels, cache = Counter(), {}, {}
    for det in load_report(report_path):
        if det.get("impact") not in GATED:
            continue
        k, label = entry_of(det, root, cache)
        t = ktuple(k)
        counts[t] += 1
        labels.setdefault(t, label)
    return counts, labels


NOTES = [
    "citrate-chain Slither baseline (TOK1B-SLB): the High/Medium findings on main, one stable entry per finding.",
    "Generated by `python3 scripts/ci/slither_baseline.py write`; never edit it by hand (CI refuses a non-canonical file).",
    "CI fails only on a High/Medium finding that is not here, and prints only those.",
    "REMOVING an entry once its finding is fixed is allowed.",
    f"ADDING an entry needs a reviewer note in the PR body under a `{NOTE_HEADING}` heading (CI enforces it).",
    "Entries under lib/ (vendored code) carry file_sha256 and match only byte-identical audited code (contracts/SLITHER_TRIAGE.md).",
    "Keys hold no line numbers: src_sha256 is the finding's primary source span with whitespace collapsed.",
]
FIELDS = ("detector", "impact", "file", "contract", "function", "src_sha256", "file_sha256")


def render(counts, slither_version):
    entries = []
    for t in sorted(counts):
        e = {f: v for f, v in zip(FIELDS, t) if v != "" or f != "file_sha256"}
        e["count"] = counts[t]
        entries.append(e)
    doc = {"version": 1, "notes": NOTES, "tool": {"slither": slither_version, "gated_impacts": list(GATED)},
           "entries": entries}
    return json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n"


def load_baseline(path, must_exist=True):
    """(Counter of keys, slither version) or None when absent and not required."""
    from collections import Counter
    try:
        raw = open(path, encoding="utf-8", newline="").read()
    except OSError:
        if must_exist:
            raise Fail(f"no baseline at {path}: generate it with `slither_baseline.py write` on main")
        return None
    try:
        doc = json.loads(raw)
        ver = doc["tool"]["slither"]
        counts = Counter()
        for e in doc["entries"]:
            counts[ktuple(e)] += int(e["count"])
    except (ValueError, KeyError, TypeError) as e:
        raise Fail(f"{path} is not a version 1 Slither baseline ({e})")
    if doc.get("version") != 1:
        raise Fail(f"{path} is not a version 1 Slither baseline")
    if raw != render(counts, ver):
        raise Fail(f"{path} is not in canonical form (byte-stable): regenerate it with `slither_baseline.py write`")
    return counts, ver


def cmd_check(a):
    if not a.slither_version:
        raise Fail("give --slither-version (the version that produced the report)", 2)
    base, ver = load_baseline(a.baseline)
    if ver != a.slither_version:
        raise Fail(f"the baseline was generated with Slither {ver}; this report is from {a.slither_version}. "
                   "A Slither upgrade regenerates the baseline on purpose, in its own PR")
    counts, labels = entries_of(a.report, a.root)
    new = counts - base
    stale = base - counts
    if stale:
        print(f"{sum(stale.values())} baselined finding(s) no longer found (their entries may be removed):")
        for t in sorted(stale):
            print(f"  - {t[0]} [{t[1]}] {t[3]}.{t[4]} ({t[2]})")
    if new:
        print(f"NEW High/Medium Slither findings not in {a.baseline} ({sum(new.values())}):")
        for t in sorted(new):
            print(f"  + {t[0]} [{t[1]}] {labels[t]}" + (f" (x{new[t]})" if new[t] > 1 else ""))
        print("Refused: fix them, or (when a reviewer agrees they are not defects) regenerate the baseline and "
              f"add a `{NOTE_HEADING}` section with the reviewer note to the PR body.")
        return 1
    print(f"slither baseline: no new High/Medium finding ({sum(counts.values())} High/Medium, all baselined)")
    return 0


def cmd_write(a):
    if not a.slither_version:
        raise Fail("give --slither-version (the version that produced the report)", 2)
    counts, _ = entries_of(a.report, a.root)
    os.makedirs(os.path.dirname(os.path.abspath(a.baseline)), exist_ok=True)
    with open(a.baseline, "w", encoding="utf-8", newline="\n") as f:
        f.write(render(counts, a.slither_version))
    print(f"wrote {a.baseline} ({sum(counts.values())} High/Medium findings, {len(counts)} entries)")
    return 0


def note_present(body):
    lines = body.replace("\r\n", "\n").split("\n")
    for i, line in enumerate(lines):
        if line.strip() == NOTE_HEADING:
            text = []
            for nxt in lines[i + 1:]:
                if nxt.startswith("## "):
                    break
                text.append(nxt)
            return bool("".join(text).strip())
    return False


def cmd_additions(a):
    head, _ = load_baseline(a.baseline)
    prev = load_baseline(a.base_baseline, must_exist=False) if a.base_baseline else None
    if prev is None:
        print("no baseline at the PR base: this PR introduces it")
        return 0
    added = head - prev[0]
    removed = prev[0] - head
    if removed:
        print(f"baseline entries removed: {sum(removed.values())} (allowed)")
    if not added:
        print("baseline adds no entry")
        return 0
    print(f"baseline ADDS {sum(added.values())} entr{'y' if sum(added.values()) == 1 else 'ies'}:")
    for t in sorted(added):
        print(f"  + {t[0]} [{t[1]}] {t[3]}.{t[4]} ({t[2]})")
    body = ""
    if a.pr_body:
        try:
            body = open(a.pr_body, encoding="utf-8").read()
        except OSError:
            body = ""
    if not note_present(body):
        print(f"Refused: additions need a reviewer note in the PR body under `{NOTE_HEADING}`.")
        return 1
    print("reviewer note present in the PR body")
    return 0


def live_self_test(a):
    """On the real report: it passes against the committed baseline, and the same report with one
    seeded High finding fails and names it."""
    import shutil
    if not a.slither_version or not a.report:
        raise Fail("--live-self-test needs --report and --slither-version", 2)
    code, out = _run(["check", "--report", a.report, "--root", a.root, "--baseline", a.baseline,
                      "--slither-version", a.slither_version])
    ok1 = code == 0
    print(f"{'ok  ' if ok1 else 'FAIL'} live: this report passes against the baseline")
    with open(a.report, encoding="utf-8") as f:
        rep = json.load(f)
    dets = rep["results"]["detectors"]
    seed_from = next((d for d in dets if any((e.get("source_mapping") or {}).get("filename_relative")
                                             for e in d.get("elements", []))), None)
    if seed_from is None:
        raise Fail("the report has no finding with a source location to seed from")
    seeded = dict(seed_from, check="seeded-selftest-high", impact="High")
    dets.append(seeded)
    with tempfile.TemporaryDirectory(prefix="slither-live-") as d:
        p = os.path.join(d, "seeded.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(rep, f)
        code, out2 = _run(["check", "--report", p, "--root", a.root, "--baseline", a.baseline,
                           "--slither-version", a.slither_version])
        shutil.rmtree(d, ignore_errors=True)
    ok2 = code == 1 and "seeded-selftest-high" in out2 and out2.count("\n  + ") == 1
    print(f"{'ok  ' if ok2 else 'FAIL'} live: a seeded new High fails and is the only one printed")
    if not (ok1 and ok2):
        print(out if not ok1 else out2, file=sys.stderr)
        return 1
    print("slither_baseline live self-test: all passed")
    return 0


# --- self-test ------------------------------------------------------------------------------------
SRC_A = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

contract Vault {
    mapping(address => uint256) public bal;

    function withdraw() external {
        (bool ok, ) = msg.sender.call{value: bal[msg.sender]}("");
        require(ok);
        bal[msg.sender] = 0;
    }

    function sweep(address to) external {
        payable(to).transfer(address(this).balance);
    }

    function quote(uint256 a, uint256 b) external pure returns (uint256) {
        return a / b * 3;
    }
}
"""
SRC_LIB = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

library Math {
    function inv(uint256 d) internal pure returns (uint256 x) {
        x = (3 * d) ^ 2;
    }
}
"""


def _finding(root, file, contract, func, sig, detector, impact, needle=None):
    """A Slither-shaped detector result whose primary element is `func` in `file`."""
    text = open(os.path.join(root, file), encoding="utf-8").read()
    start = text.index(f"function {func}(")
    depth, j, opened = 0, start, False
    while j < len(text):
        if text[j] == "{":
            depth, opened = depth + 1, True
        elif text[j] == "}":
            depth -= 1
            if opened and depth == 0:
                j += 1
                break
        j += 1
    raw = text.encode("utf-8")
    bstart = len(text[:start].encode("utf-8"))
    blen = len(text[start:j].encode("utf-8"))
    first = text[:start].count("\n") + 1
    lines = list(range(first, first + text[start:j].count("\n") + 1))
    assert raw[bstart:bstart + blen].decode() == text[start:j]
    return {
        "check": detector, "impact": impact, "confidence": "Medium",
        "description": f"{contract}.{sig} ({file}#{lines[0]}-{lines[-1]}) {needle or detector}\n",
        "elements": [{
            "type": "function", "name": func,
            "source_mapping": {"start": bstart, "length": blen, "filename_relative": file, "lines": lines},
            "type_specific_fields": {"parent": {"type": "contract", "name": contract}, "signature": sig},
        }],
    }


def _report(root, extra=(), drop=()):
    base = [
        ("src/Vault.sol", "Vault", "withdraw", "withdraw()", "reentrancy-eth", "High"),
        ("src/Vault.sol", "Vault", "sweep", "sweep(address)", "arbitrary-send-eth", "High"),
        ("src/Vault.sol", "Vault", "quote", "quote(uint256,uint256)", "divide-before-multiply", "Medium"),
        ("src/Vault.sol", "Vault", "quote", "quote(uint256,uint256)", "naming-convention", "Informational"),
        ("lib/oz/Math.sol", "Math", "inv", "inv(uint256)", "incorrect-exp", "High"),
    ]
    rows = [r for r in base if r[4] not in drop] + list(extra)
    return {"success": True, "error": None, "results": {"detectors": [_finding(root, *r) for r in rows]}}


def _put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def _run(argv):
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        try:
            code = main(argv)
        except Exception as e:  # a crash is a failed case, reported with the rest
            code, _ = 99, print(f"crash: {type(e).__name__}: {e}")
    return code, buf.getvalue()


def self_test():
    failures = []

    def expect(label, cond, detail=""):
        print(f"{'ok  ' if cond else 'FAIL'} {label}")
        if not cond:
            failures.append(f"{label}\n{detail}")

    with tempfile.TemporaryDirectory(prefix="slither-baseline-") as d:
        root = os.path.join(d, "contracts")
        _put(os.path.join(root, "src/Vault.sol"), SRC_A)
        _put(os.path.join(root, "lib/oz/Math.sol"), SRC_LIB)
        base = os.path.join(d, BASELINE)
        rep = os.path.join(d, "report.json")

        def report(obj):
            with open(rep, "w", encoding="utf-8") as f:
                json.dump(obj, f)

        def run(cmd, *extra, version="0.11.3"):
            return _run([cmd, "--report", rep, "--root", root, "--baseline", base,
                         "--slither-version", version, *extra])

        report(_report(root))
        code, out = run("check")
        expect("no baseline yet: refused", code == 1 and "no baseline" in out, out)
        code, out = run("write")
        expect("write succeeds", code == 0, out)
        first = open(base, "rb").read()
        code, out = run("write")
        expect("write is byte-stable", open(base, "rb").read() == first, out)
        expect("baseline has no absolute path, no CR, no line numbers",
               d.encode() not in first and b"\r" not in first and b'"lines"' not in first, first.decode()[:400])
        expect("baseline holds only High/Medium", b"naming-convention" not in first and b"divide-before" in first)
        expect("baseline header names the additions rule", NOTE_HEADING.encode() in first)
        code, out = run("check")
        expect("unchanged tree passes", code == 0, out)

        # A seeded new High: must fail and be the only finding printed.
        src2 = SRC_A.replace("    function quote(", "    function drain(address to) external {\n"
                             "        (bool ok, ) = to.call{value: address(this).balance}(\"\");\n"
                             "        require(ok);\n    }\n\n    function quote(")
        _put(os.path.join(root, "src/Vault.sol"), src2)
        report(_report(root, extra=[("src/Vault.sol", "Vault", "drain", "drain(address)", "arbitrary-send-eth", "High")]))
        code, out = run("check")
        expect("seeded new High FAILS", code == 1, out)
        expect("  ...prints the new finding", "Vault.drain(address)" in out and "arbitrary-send-eth" in out, out)
        expect("  ...and only the new one", "withdraw" not in out and "incorrect-exp" not in out, out)

        report(_report(root, extra=[("src/Vault.sol", "Vault", "drain", "drain(address)", "unchecked-lowlevel", "Medium")]))
        code, out = run("check")
        expect("seeded new Medium FAILS", code == 1 and "unchecked-lowlevel" in out, out)
        report(_report(root, extra=[("src/Vault.sol", "Vault", "drain", "drain(address)", "low-level-calls", "Low"),
                                    ("src/Vault.sol", "Vault", "drain", "drain(address)", "solc-version", "Informational")]))
        code, out = run("check")
        expect("new Low / Informational pass", code == 0, out)

        # Code moved by lines elsewhere: no line number in the key, so still baselined.
        _put(os.path.join(root, "src/Vault.sol"), SRC_A.replace("contract Vault {", "// moved\n// down\n\ncontract Vault {"))
        report(_report(root))
        code, out = run("check")
        expect("findings shifted by unrelated lines pass", code == 0, out)

        # An edit inside a baselined finding's span: it is a different finding now.
        _put(os.path.join(root, "src/Vault.sol"), SRC_A.replace("require(ok);", "require(ok, \"x\");"))
        report(_report(root))
        code, out = run("check")
        expect("an edited baselined function FAILS", code == 1 and "Vault.withdraw()" in out, out)
        _put(os.path.join(root, "src/Vault.sol"), SRC_A)

        # Fixed: the finding is gone. Passes, and the stale entry is listed for removal.
        report(_report(root, drop=("arbitrary-send-eth",)))
        code, out = run("check")
        expect("a fixed finding passes", code == 0, out)
        expect("  ...and the stale entry is listed", "no longer found" in out and "arbitrary-send-eth" in out, out)

        # Identical findings are counted: a third copy of a twice-baselined finding is new.
        dup = _report(root)
        dup["results"]["detectors"].append(dict(dup["results"]["detectors"][0]))
        report(dup)
        run("write")
        dup["results"]["detectors"].append(dict(dup["results"]["detectors"][0]))
        report(dup)
        code, out = run("check")
        expect("one more copy of a counted finding FAILS", code == 1 and "withdraw" in out, out)
        report(_report(root))
        run("write")

        # Vendored code: an entry matches only the byte-identical file.
        _put(os.path.join(root, "lib/oz/Math.sol"), SRC_LIB.replace("library Math {", "// patched\nlibrary Math {"))
        report(_report(root))
        code, out = run("check")
        expect("a byte change in a vendored file FAILS its entry", code == 1 and "incorrect-exp" in out, out)
        _put(os.path.join(root, "lib/oz/Math.sol"), SRC_LIB)

        # Fail closed.
        report({"success": False, "error": "compile failed", "results": {}})
        code, out = run("check")
        expect("a failed Slither run FAILS", code == 1 and "compile failed" in out, out)
        bad = _report(root)
        bad["results"]["detectors"][0]["elements"][0]["source_mapping"]["filename_relative"] = "src/Gone.sol"
        report(bad)
        code, out = run("check")
        expect("a finding in a missing file FAILS", code == 1 and "src/Gone.sol" in out, out)
        report(_report(root))
        code, out = run("check", version="0.11.4")
        expect("another Slither version FAILS (regenerate on purpose)", code == 1 and "0.11.4" in out, out)
        good = open(base, encoding="utf-8").read()
        _put(base, good.replace('"version": 1', '"version":  1'))
        code, out = run("check")
        expect("a hand-reformatted baseline FAILS", code == 1 and "canonical" in out, out)
        _put(base, good)
        code, out = run("check")
        expect("restored baseline passes", code == 0, out)

        # Additions against the PR base need the reviewer note; removals do not.
        prev = os.path.join(d, "base-baseline.json")
        report(_report(root, drop=("arbitrary-send-eth",)))
        run("write")
        os.replace(base, prev)
        report(_report(root))
        run("write")
        body = os.path.join(d, "body.md")
        _put(body, "## What\nstuff\n")
        code, out = _run(["additions", "--baseline", base, "--base-baseline", prev, "--pr-body", body])
        expect("an addition without the reviewer note FAILS", code == 1 and "arbitrary-send-eth" in out, out)
        _put(body, f"## What\nstuff\n\n{NOTE_HEADING}\n\n- arbitrary-send-eth in Vault.sweep: reviewed, see thread.\n")
        code, out = _run(["additions", "--baseline", base, "--base-baseline", prev, "--pr-body", body])
        expect("an addition with the reviewer note passes", code == 0, out)
        _put(body, f"## What\n\n{NOTE_HEADING}\n\n## Next\n")
        code, out = _run(["additions", "--baseline", base, "--base-baseline", prev, "--pr-body", body])
        expect("an empty reviewer note FAILS", code == 1, out)
        _put(body, "## What\n")
        code, out = _run(["additions", "--baseline", prev, "--base-baseline", base, "--pr-body", body])
        expect("a removal needs no note", code == 0, out)
        code, out = _run(["additions", "--baseline", base, "--base-baseline", os.path.join(d, "none.json"),
                          "--pr-body", body])
        expect("no baseline at the base (this PR adds it): allowed", code == 0, out)

    if failures:
        print(f"\nslither_baseline self-test: {len(failures)} FAILED", file=sys.stderr)
        for f in failures:
            print(f"--- {f}", file=sys.stderr)
        return 1
    print("slither_baseline self-test: all passed")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", nargs="?", choices=["check", "write", "additions"])
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--live-self-test", action="store_true")
    ap.add_argument("--report")
    ap.add_argument("--root", default="contracts")
    ap.add_argument("--baseline", default=BASELINE)
    ap.add_argument("--base-baseline")
    ap.add_argument("--pr-body")
    ap.add_argument("--slither-version")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    try:
        if a.live_self_test:
            return live_self_test(a)
        if a.cmd in ("check", "write") and not a.report:
            raise Fail(f"{a.cmd} needs --report", 2)
        if a.cmd == "check":
            return cmd_check(a)
        if a.cmd == "write":
            return cmd_write(a)
        if a.cmd == "additions":
            return cmd_additions(a)
        ap.error("check, write, additions, --self-test or --live-self-test")
    except Fail as e:
        print(f"slither-baseline: {e}", file=sys.stderr)
        return e.code


if __name__ == "__main__":
    sys.exit(main())
