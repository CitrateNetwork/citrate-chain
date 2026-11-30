#!/usr/bin/env python3
# created: 2026-11-30 | branch: ci/tok1b-consensus-fingerprint
# author: Larry Klosowski + Claude Opus 5.5 (TOK1B-FP)
# status: active
"""Chain-side consensus fingerprint: refuse any UNDECLARED change to consensus-relevant state.

The declaration is consensus/FINGERPRINT.toml. It holds one digest per component and the
lines each digest is computed from. A PR that changes a component must regenerate that
file in the same PR (`write`); `check` prints which component changed and fails otherwise.

Components:
  genesis.<profile>  block 0 of every compiled genesis profile (hash, state root, alloc)
  params             chain params, hardening activations, release genesis and checkpoint
                     pins, finality / checkpoint / committee / GHOSTDAG / slot / gas constants
  vote_layout        the canonical_vote_message byte layout, probed field by field
  source             the consensus-critical sources, read from git objects (no build)

The first three come from `cargo test -p citrate-economics --test consensus_fingerprint`
(core/economics/tests/consensus_fingerprint.rs), which builds every block 0 with the shared
genesis code the node calls; it writes `<component>|<line>` lines to $CONSENSUS_FP_OUT.
`source` is computed here, the same idea as citrate-core's LQ-WP06 source fingerprint
(scripts/ci/lq/consensus-source-fingerprint.py), over this repo's own consensus set.

Usage:
  consensus_fingerprint.py check [--run-cargo | --components FILE] [--rev REV] [--base REV]
  consensus_fingerprint.py write [--run-cargo | --components FILE] [--rev REV]
  consensus_fingerprint.py --self-test
Exit: 0 declared, 1 undeclared change or not fingerprintable, 2 usage or dirty checkout.
The node and app binaries are never built or run by this script.
"""
import argparse
import difflib
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

DECLARATION = "consensus/FINGERPRINT.toml"
SELF = "scripts/ci/consensus_fingerprint.py"
COMPONENT_TEST = "core/economics/tests/consensus_fingerprint.rs"
SOURCE_TAG = "citrate-chain-consensus-src-v1"
COMPONENT_TAG = "citrate-chain-fp-v1"


class Fail(Exception):
    def __init__(self, msg, code=1):
        super().__init__(msg)
        self.code = code


def compute_source(chain, rev):
    raise NotImplementedError("source fingerprint")


def render(components):
    raise NotImplementedError("render")


def check(chain, rev, components, base=None, out=sys.stdout):
    raise NotImplementedError("check")


# --- self-test ------------------------------------------------------------------------------------
def _git(d, *args, env_extra=None):
    env = dict(os.environ, GIT_AUTHOR_NAME="fp", GIT_AUTHOR_EMAIL="fp@test", GIT_COMMITTER_NAME="fp",
               GIT_COMMITTER_EMAIL="fp@test", GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
               GIT_COMMITTER_DATE="2026-01-01T00:00:00Z", **(env_extra or {}))
    r = subprocess.run(["git", "-C", d, "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
                       capture_output=True, env=env)
    if r.returncode != 0:
        raise AssertionError(f"git {' '.join(args)}: {r.stderr.decode(errors='replace')}")
    return r.stdout.decode().strip()


def _write(d, path, text, mode=None):
    p = os.path.join(d, path)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    if mode:
        os.chmod(p, mode)


def _lock(extra_ver="1.0.0", outside_ver="2.0.0"):
    pkgs = [(n, [] if n == "citrate-consensus" else ["citrate-consensus"]) for n in ROOT_CRATES]
    out = "version = 3\n\n"
    for name, deps in pkgs:
        deps = deps + (["sha3"] if name == "citrate-consensus" else [])
        out += f'[[package]]\nname = "{name}"\nversion = "0.1.0"\ndependencies = [\n'
        out += "".join(f' "{x}",\n' for x in deps) + "]\n\n"
    out += f'[[package]]\nname = "sha3"\nversion = "{extra_ver}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "aa"\n\n'
    out += f'[[package]]\nname = "unrelated-tool"\nversion = "{outside_ver}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "bb"\n'
    return out


def _fixture(d):
    _git(d, "init", "-q", "-b", "main")
    _write(d, "Cargo.toml", '[workspace]\nmembers = ["core/consensus"]\n')
    _write(d, "Cargo.lock", _lock())
    _write(d, "rust-toolchain.toml", '[toolchain]\nchannel = "1.96.0"\n')
    for name in ROOT_CRATES:
        sub = name.replace("citrate-", "")
        _write(d, f"core/{sub}/Cargo.toml", f'[package]\nname = "{name}"\nversion = "0.1.0"\n')
        _write(d, f"core/{sub}/src/lib.rs", f"// {name}\npub const X: u64 = 1;\n")
        _write(d, f"core/{sub}/tests/t.rs", "#[test]\nfn t() {}\n")
        _write(d, f"core/{sub}/README.md", "# crate\n")
    for f in NODE_FILES:
        if not f.endswith(".toml") and not f.endswith("build.rs"):
            _write(d, f, "// node\n")
    _write(d, "node/Cargo.toml", '[package]\nname = "citrate-node"\nversion = "0.1.0"\n')
    _write(d, "node/build.rs", "fn main() {}\n")
    _write(d, "node/src/finality_driver.rs", "// finality\n")
    _write(d, "node/src/api_glue.rs", "// not consensus\n")
    _write(d, "scripts/genesis/r1007/inputs.env", "A=1\n")
    _write(d, "contracts/src/X.sol", "contract X {}\n")
    _write(d, "README.md", "# chain\n")
    _write(d, SELF, open(os.path.abspath(__file__), encoding="utf-8").read())
    _write(d, COMPONENT_TEST, "// component test\n")
    _git(d, "add", "-A")
    _git(d, "commit", "-q", "-m", "fixture")


SAMPLE = [
    ("genesis.default", ["block_hash=0x01", "state_root=0x02"]),
    ("genesis.r1007", ["block_hash=0x03", "state_root=0x04"]),
    ("params", ["checkpoint.interval=50", "checkpoint.committee_size=100"]),
    ("vote_layout", ["domain=CITRATE-CHECKPOINT-V2", "len=173"]),
]


def _components_file(d, items):
    p = os.path.join(d, ".fp-components")
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        for name, lines in items:
            for line in lines:
                f.write(f"{name}|{line}\n")
    return p


def _run(argv):
    """(exit code, stdout+stderr) of main(argv)."""
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        try:
            code = main(argv)
        except Exception as e:  # a crash is a failed case, reported with the rest
            code, _ = 99, print(f"crash: {type(e).__name__}: {e}")
    return code, buf.getvalue()


def _commit(d, msg):
    _git(d, "add", "-A")
    _git(d, "commit", "-q", "--allow-empty", "-m", msg)
    return _git(d, "rev-parse", "HEAD")


def self_test():
    failures = []

    def expect(label, cond, detail=""):
        print(f"{'ok  ' if cond else 'FAIL'} {label}")
        if not cond:
            failures.append(f"{label}\n{detail}")

    with tempfile.TemporaryDirectory(prefix="consensus-fp-") as d:
        _fixture(d)
        comp = os.path.join(d, ".git", "fp-components")
        shutil.move(_components_file(d, SAMPLE), comp)

        def run(*cmd, components=comp, base=None):
            argv = [cmd[0], "--chain", d, "--components", components]
            if base:
                argv += ["--base", base]
            return _run(argv + list(cmd[1:]))

        code, out = run("check")
        expect("no declaration yet: refused", code == 1 and "no declaration" in out, out)
        code, out = run("write")
        expect("write succeeds", code == 0, out)
        first = open(os.path.join(d, DECLARATION), "rb").read()
        base = _commit(d, "declare")
        code, out = run("check")
        expect("declared state passes", code == 0, out)
        code, out = run("write")
        expect("write is byte-stable (X11)", open(os.path.join(d, DECLARATION), "rb").read() == first, out)
        expect("declaration is LF-only, no rev or time in it",
               b"\r" not in first and base.encode() not in first and b"2026-" not in first)

        # 1. Seeded UNDECLARED consensus source change: must fail and name the component and path.
        _write(d, "core/consensus/src/lib.rs", "// citrate-consensus\npub const X: u64 = 2;\n")
        _commit(d, "seeded undeclared change")
        code, out = run("check", base=base)
        expect("seeded undeclared source change FAILS", code == 1, out)
        expect("  ...and names the component", "source" in out and "UNDECLARED" in out, out)
        expect("  ...and names the changed path", "core/consensus/src/lib.rs" in out, out)

        # 2. The same change, DECLARED in the same PR: must pass and list the declaration.
        code, out = run("write")
        expect("write after the change", code == 0, out)
        _commit(d, "declare the change")
        code, out = run("check", base=base)
        expect("declared change PASSES", code == 0, out)
        expect("  ...and lists what this PR declares", "declared in this PR: source" in out, out)
        base = _git(d, "rev-parse", "HEAD")

        # 3. Changes outside consensus: tests, docs, contracts, a non-consensus node file.
        for path, text in [("core/consensus/tests/t.rs", "#[test]\nfn u() {}\n"),
                           ("core/consensus/README.md", "# changed\n"), ("README.md", "# x\n"),
                           ("contracts/src/X.sol", "contract Y {}\n"), ("node/src/api_glue.rs", "// y\n")]:
            _write(d, path, text)
        _commit(d, "non-consensus edits")
        code, out = run("check", base=base)
        expect("non-consensus edits pass undeclared", code == 0, out)

        # 4. Each consensus input class moves the source digest.
        for label, path, text, mode in [
            ("node consensus file", "node/src/genesis.rs", "// node 2\n", None),
            ("finality glob", "node/src/finality_driver.rs", "// finality 2\n", None),
            ("genesis script input", "scripts/genesis/r1007/inputs.env", "A=2\n", None),
            ("toolchain", "rust-toolchain.toml", '[toolchain]\nchannel = "1.101.0"\n', None),
            ("in-closure lock bump", "Cargo.lock", _lock(extra_ver="1.0.1"), None),
            ("file mode", "core/execution/src/lib.rs", "// citrate-execution\npub const X: u64 = 1;\n", 0o755),
            ("the checker itself", SELF, open(os.path.abspath(__file__), encoding="utf-8").read() + "# x\n", None),
        ]:
            head = _git(d, "rev-parse", "HEAD")
            _write(d, path, text, mode)
            _commit(d, label)
            code, out = run("check", base=head)
            expect(f"undeclared {label} change FAILS", code == 1 and "source" in out, out)
            run("write")
            _commit(d, f"declare {label}")
            code, out = run("check")
            expect(f"  ...declared {label} passes", code == 0, out)

        head = _git(d, "rev-parse", "HEAD")
        _write(d, "Cargo.lock", _lock(extra_ver="1.0.1", outside_ver="2.0.1"))
        _commit(d, "lock bump outside the closure")
        code, out = run("check", base=head)
        expect("lock bump outside the consensus closure passes", code == 0, out)

        # 5. Rendered components: a changed genesis, a new profile, a missing component.
        def variant(items, label, needle):
            p = _components_file(d, items)
            try:
                code, out = run("check", components=p)
            finally:
                os.remove(p)
            expect(f"{label} FAILS", code == 1 and needle in out, out)

        changed = [(n, (["block_hash=0x99", "state_root=0x04"] if n == "genesis.r1007" else ls)) for n, ls in SAMPLE]
        variant(changed, "undeclared genesis.r1007 change", "genesis.r1007")
        variant(changed, "  ...shows the changed line", "+block_hash=0x99")
        variant(SAMPLE + [("genesis.tok1b", ["block_hash=0x05"])], "undeclared new profile genesis.tok1b",
                "genesis.tok1b")
        variant([x for x in SAMPLE if x[0] != "params"], "a missing component", "params")
        variant(SAMPLE + [("source", ["files=1"])], "a test that renders the source component", "source")
        variant([], "an empty components file", "components")

        # 6. Hand edits to the declaration: a forged digest, and a non-canonical layout.
        decl = os.path.join(d, DECLARATION)
        good = open(decl, encoding="utf-8").read()
        _write(d, DECLARATION, re.sub(r'(params = ")0x[0-9a-f]+', r"\g<1>0x" + "0" * 64, good))
        _commit(d, "forged digest")
        code, out = run("check")
        expect("a forged digest FAILS", code == 1 and "params" in out, out)
        _write(d, DECLARATION, good.replace("version = 1\n", "version  =  1\n"))
        _commit(d, "reformatted")
        code, out = run("check")
        expect("a non-canonical declaration FAILS (X11 byte-stable)", code == 1 and "canonical" in out, out)
        _write(d, DECLARATION, good)
        _commit(d, "restored")
        code, out = run("check")
        expect("restored declaration passes", code == 0, out)

        # 7. Fail closed on what cannot be fingerprinted.
        _write(d, "core/consensus/src/lib.rs", 'pub const Y: &str = include_str!("../../../elsewhere/x.txt");\n')
        _write(d, "elsewhere/x.txt", "x\n")
        _commit(d, "include from outside the set")
        code, out = run("check")
        expect("an include of a file outside the set FAILS closed", code == 1 and "elsewhere/x.txt" in out, out)
        _write(d, "core/consensus/src/lib.rs", "pub const Y: &str = include_str!(concat!(\"a\", \"b\"));\n")
        _commit(d, "unresolvable include")
        code, out = run("check")
        expect("an include that is not a literal FAILS closed", code == 1 and "include" in out, out)

    if failures:
        print(f"\nconsensus_fingerprint self-test: {len(failures)} FAILED", file=sys.stderr)
        for f in failures:
            print(f"--- {f}", file=sys.stderr)
        return 1
    print("consensus_fingerprint self-test: all passed")
    return 0


ROOT_CRATES = ["citrate-consensus", "citrate-execution", "citrate-sequencer", "citrate-economics",
               "citrate-storage", "citrate-network", "citrate-signing"]
NODE_FILES = ["node/src/genesis.rs", "node/src/consensus_manifest.rs", "node/Cargo.toml", "node/build.rs"]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", nargs="?", choices=["check", "write"])
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--chain", default=os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))
    ap.add_argument("--rev", default="HEAD")
    ap.add_argument("--base")
    ap.add_argument("--components")
    ap.add_argument("--run-cargo", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    try:
        raise NotImplementedError(a.cmd)
    except Fail as e:
        print(f"consensus-fingerprint: {e}", file=sys.stderr)
        return e.code


if __name__ == "__main__":
    sys.exit(main())
