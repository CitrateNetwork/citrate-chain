#!/usr/bin/env python3
# created: 2026-11-30 | branch: ci/tok1b-semgrep-parse-gate
# author: Larry Klosowski + Claude Opus 5.5 (TOK1B-SGP)
# status: active
"""Every semgrep rule file must load: a rule semgrep refuses to parse never runs, silently.

contracts/.semgrep/fwa-c3-tripwires.yml was invalid YAML (an unquoted `{value: $V}`), so semgrep
refused the whole file and the FWA-C3 tripwire never ran. This gate runs
`semgrep --validate --config <file>` on every *.yml / *.yaml rule file under the rule roots and:

  - fails on any file that does not load, unless it is listed in tools/semgrep/PARSE_KNOWN_BROKEN.txt
    (`<path> | <why>`), the dated list of pre-existing broken rules waiting for a rewrite;
  - fails on a listed file that now loads (ratchet: remove it from the list) or no longer exists;
  - with --base-known (the PR base's list), fails on any line the PR adds: the list only shrinks;
  - fails closed when no rule file is found or semgrep cannot run.
The list never weakens a rule; it only records which ones do not run yet.

Usage:
  semgrep_rules_parse.py [--semgrep BIN] [--known FILE] [ROOT ...]
  semgrep_rules_parse.py --self-test [--semgrep BIN]
Exit: 0 every rule loads (or is listed), 1 otherwise, 2 usage.
"""
import argparse
import os
import subprocess
import sys
import tempfile

ROOTS = ["contracts/.semgrep", "tools/semgrep/rules"]
KNOWN = "tools/semgrep/PARSE_KNOWN_BROKEN.txt"


class Fail(Exception):
    pass


def loads(semgrep, path):
    """(loads, first error line) for one rule file."""
    try:
        r = subprocess.run([semgrep, "--metrics=off", "--disable-version-check", "--validate", "--config", path],
                           capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Fail(f"cannot run semgrep ({semgrep}): {e}")
    if r.returncode == 0:
        return True, ""
    err = next((ln.strip() for ln in (r.stdout + r.stderr).splitlines()
                if "error" in ln.lower() or "invalid" in ln.lower()), f"exit {r.returncode}")
    return False, err


def read_known(path):
    try:
        raw = open(path, encoding="utf-8").read()
    except OSError as e:
        raise Fail(f"cannot read the known-broken list {path}: {e}")
    known, bad = {}, []
    for n, line in enumerate(raw.split("\n"), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        rule, sep, why = (x.strip() for x in line.partition("|"))
        if not sep or not why:
            bad.append(f"{path}:{n}: `{line}` has no reason (`<path> | <why>`)")
        known[rule] = why
    return known, bad


def rule_files(base, roots):
    out = []
    for root in roots:
        top = os.path.join(base, root)
        for d, _dirs, files in os.walk(top):
            for f in files:
                if f.endswith((".yml", ".yaml")):
                    out.append(os.path.relpath(os.path.join(d, f), base).replace(os.sep, "/"))
    return sorted(out)


def gate(semgrep, roots, known_path, base=".", out=None, base_known=None):
    out = out or sys.stdout
    try:
        known, problems = read_known(known_path)
        prior = read_known(base_known)[0] if base_known and os.path.exists(base_known) else None
    except Fail as e:
        print(f"Refused: {e} (fail closed)", file=out)
        return 1
    if prior is not None:
        for f in sorted(set(known) - set(prior)):
            problems.append(f"{f} is ADDED to {known_path}: the list only shrinks (fix the rule instead)")
    files = rule_files(base, roots)
    if not files:
        print(f"Refused: no rule file under {', '.join(roots)} (fail closed)", file=out)
        return 1
    broken_listed = 0
    for f in files:
        ok, err = loads(semgrep, os.path.join(base, f))
        if ok and f in known:
            problems.append(f"{f} now loads: remove it from {known_path}")
        elif ok:
            print(f"  loads     {f}", file=out)
        elif f in known:
            broken_listed += 1
            print(f"  LISTED    {f}: {known[f]}", file=out)
        else:
            problems.append(f"{f} does not load: {err}")
    for f in sorted(set(known) - set(files)):
        problems.append(f"{f} is listed in {known_path} but no longer exists: remove it")
    if problems:
        print("\nRefused:", file=out)
        for p in problems:
            print(f"  {p}", file=out)
        return 1
    print(f"semgrep rules: {len(files) - broken_listed} of {len(files)} load; {broken_listed} listed as "
          f"pre-existing broken in {known_path}", file=out)
    return 0


# --- self-test ------------------------------------------------------------------------------------
GOOD = """rules:
  - id: good-rule
    languages: [solidity]
    severity: ERROR
    message: raw ecrecover
    pattern: ecrecover(...)
"""
# The fwa-c3 defect, byte for byte: an unquoted flow mapping inside a plain scalar.
BROKEN_YAML = """rules:
  - id: broken-yaml
    languages: [solidity]
    severity: WARNING
    message: forwarder call
    patterns:
      - pattern: $T.call($DATA)
      - pattern-not: $T.call{value: $V}(abi.encodePacked(...))
"""
BROKEN_PATTERN = """rules:
  - id: broken-pattern
    languages: [rust]
    severity: ERROR
    message: receiverless method pattern
    pattern: .unwrap_or(Address([0x11; 20]))
"""


def _put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def self_test(semgrep):
    import contextlib
    import io
    failures = []

    def run(roots, known, base, base_known=None):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            try:
                code = gate(semgrep, roots, known, base, base_known=base_known)
            except Exception as e:  # a crash is a failed case
                code, _ = 99, print(f"crash: {type(e).__name__}: {e}")
        return code, buf.getvalue()

    def expect(label, cond, detail=""):
        print(f"{'ok  ' if cond else 'FAIL'} {label}")
        if not cond:
            failures.append(f"{label}\n{detail}")

    with tempfile.TemporaryDirectory(prefix="semgrep-parse-") as d:
        known = os.path.join(d, "known.txt")
        _put(known, "# none\n")
        _put(os.path.join(d, "rules/good.yaml"), GOOD)
        code, out = run(["rules"], known, d)
        expect("every rule loads: passes", code == 0, out)
        _put(os.path.join(d, "rules/seeded.yml"), BROKEN_YAML)
        code, out = run(["rules"], known, d)
        expect("a seeded invalid-YAML rule FAILS and is named", code == 1 and "rules/seeded.yml" in out, out)
        os.remove(os.path.join(d, "rules/seeded.yml"))
        _put(os.path.join(d, "rules/sub/pattern.yaml"), BROKEN_PATTERN)
        code, out = run(["rules"], known, d)
        expect("a seeded pattern-parse error in a subdirectory FAILS",
               code == 1 and "rules/sub/pattern.yaml" in out, out)
        _put(known, "rules/sub/pattern.yaml | receiverless method pattern, rewrite pending\n")
        code, out = run(["rules"], known, d)
        expect("a listed broken rule passes", code == 0 and "rules/sub/pattern.yaml" in out, out)
        prior = os.path.join(d, "prior.txt")
        _put(prior, "# none\n")
        code, out = run(["rules"], known, d, base_known=prior)
        expect("breaking a rule and listing it in the same PR FAILS (the list only shrinks)",
               code == 1 and "only shrinks" in out, out)
        _put(prior, "rules/sub/pattern.yaml | pre-existing\n")
        code, out = run(["rules"], known, d, base_known=prior)
        expect("a line already in the base's list passes", code == 0, out)
        _put(os.path.join(d, "rules/sub/pattern.yaml"), GOOD.replace("good-rule", "fixed-rule"))
        code, out = run(["rules"], known, d)
        expect("a listed rule that now loads FAILS (ratchet: remove it)", code == 1 and "remove" in out, out)
        os.remove(os.path.join(d, "rules/sub/pattern.yaml"))
        code, out = run(["rules"], known, d)
        expect("a listed rule that no longer exists FAILS", code == 1 and "no longer exists" in out, out)
        _put(known, "rules/sub/pattern.yaml\n")
        code, out = run(["rules"], known, d)
        expect("a list line without a reason FAILS", code == 1 and "reason" in out, out)
        _put(known, "# none\n")
        code, out = run(["empty"], known, d)
        expect("no rule file found FAILS closed", code == 1 and "no rule file" in out, out)
        code, out = run(["rules"], os.path.join(d, "missing.txt"), d)
        expect("a missing list FAILS closed", code == 1, out)
    if failures:
        print(f"\nsemgrep_rules_parse self-test: {len(failures)} FAILED", file=sys.stderr)
        for f in failures:
            print(f"--- {f}", file=sys.stderr)
        return 1
    print("semgrep_rules_parse self-test: all passed")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("roots", nargs="*", default=ROOTS)
    ap.add_argument("--semgrep", default="semgrep")
    ap.add_argument("--known", default=KNOWN)
    ap.add_argument("--base-known", help="the PR base's list; a line the PR adds fails")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test(a.semgrep)
    try:
        return gate(a.semgrep, a.roots, a.known, base_known=a.base_known)
    except Fail as e:
        print(f"semgrep-rules-parse: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
