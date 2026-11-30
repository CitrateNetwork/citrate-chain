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
    raise NotImplementedError("loads")


def gate(semgrep, roots, known_path, base=".", out=None):
    raise NotImplementedError("gate")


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

    def run(roots, known, base):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            try:
                code = gate(semgrep, roots, known, base)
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
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test(a.semgrep)
    try:
        return gate(a.semgrep, a.roots, a.known)
    except Fail as e:
        print(f"semgrep-rules-parse: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
