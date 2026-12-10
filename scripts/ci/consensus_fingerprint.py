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
  consensus_fingerprint.py trusted --base REV --components FILE   (the BASE checker, on a PR)
  consensus_fingerprint.py --self-test                       synthetic repo, no build
  consensus_fingerprint.py --live-self-test --components FILE seeded pair on a clone of --chain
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
WORKFLOW = ".github/workflows/consensus-fingerprint.yml"
# The fingerprint tooling. A PR that changes any of it is checked by the BASE revision's checker
# and component test (`trusted`), which refuses the PR unless every consensus source outside the
# tooling is unchanged: tooling changes land alone.
TOOLING = (SELF, COMPONENT_TEST, WORKFLOW)
SOURCE_TAG = "citrate-chain-consensus-src-v1"
COMPONENT_TAG = "citrate-chain-fp-v1"


class Fail(Exception):
    def __init__(self, msg, code=1):
        super().__init__(msg)
        self.code = code


# --- the consensus source set ---------------------------------------------------------------------
# Every path crate these crates link (from Cargo.lock) is in the set, all of its files except
# tests/, benches/, examples/, *_tests.rs / *_test.rs and Markdown. The node's consensus files are
# named one by one (the node crate also holds RPC, CLI and app wiring). citrate-core's LQ-WP06 class
# A list (release/chain-touch.json) is the model; this set is the Rust consensus subset of it.
ROOT_CRATES = ["citrate-consensus", "citrate-execution", "citrate-sequencer", "citrate-economics",
               "citrate-storage", "citrate-network", "citrate-signing"]
NODE_FILES = [
    "node/src/genesis.rs", "node/src/consensus_manifest.rs", "node/src/mergeset.rs",
    "node/src/canonical_apply.rs", "node/src/producer.rs", "node/src/persistent_dag.rs",
    "node/src/admission.rs", "node/src/dead_branch.rs", "node/src/rollback.rs",
    "node/src/cold_resync.rs", "node/src/registry_sync.rs", "node/Cargo.toml", "node/build.rs",
]
NODE_GLOB = re.compile(r"node/src/finality_[^/]*\.rs")
# Data files consensus code reads at compile time (include_str!/include_bytes!) from outside the
# crate dirs. contracts/addresses/r1007/40204.json: the r1007 book the TOK1B builder (chain#561,
# tok1b::legacy_membership_stake_addresses) reads, so a change to it is a consensus change.
# Optional (like rust-toolchain): in the set whenever the tree has it.
# consensus/tok1b-code-account-transfers.result: the PASS the compiled TOK1B genesis (network cut,
# tok1b::compiled_genesis_config) hands the builder's transfer gate.
INCLUDED_DATA = ["contracts/addresses/r1007/40204.json", "consensus/tok1b-code-account-transfers.result"]
FIXED_FILES = ["Cargo.toml", "rust-toolchain.toml", SELF, COMPONENT_TEST, WORKFLOW]
OPTIONAL_FILES = ["rust-toolchain"] + INCLUDED_DATA
PREFIXES = ["scripts/genesis/"]
# Vendored third-party crates (third_party/plonky3, B21): byte-pinned copies whose lib.rs files
# include_str! their README.md as crate docs. Inside a vendored crate every file is in the set,
# Markdown included, so the include is placed and a README edit is a declared change.
VENDORED = "third_party/"
CARGO_CONFIG = re.compile(r"(?:.*/)?\.cargo/config(?:\.toml)?")
CRATE_SKIP = ("tests/", "benches/", "examples/")


def git(chain, *args, check=True):
    r = subprocess.run(["git", "-C", chain, *args], capture_output=True)
    if check and r.returncode != 0:
        raise Fail(f"git {' '.join(args)}: {r.stderr.decode(errors='replace').strip()}")
    return r


def resolve(chain, rev):
    r = git(chain, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}", check=False)
    if r.returncode != 0:
        raise Fail(f"{chain} has no commit {rev}", 2)
    return r.stdout.decode().strip()


def tree(chain, rev):
    """{path: (mode, oid)} for every blob and submodule at rev."""
    out = {}
    for rec in git(chain, "ls-tree", "-r", "-z", "--full-tree", rev).stdout.split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        mode, _kind, oid = meta.split(b" ")
        if b"\n" in path:
            raise Fail(f"a path with a newline is in the tree ({path!r}); refusing to fingerprint")
        out[path.decode("utf-8", "surrogateescape")] = (mode.decode(), oid.decode())
    return out


def blobs(chain, oids):
    """{oid: bytes} through one git cat-file --batch."""
    oids = sorted(set(oids))
    if not oids:
        return {}
    r = subprocess.run(["git", "-C", chain, "cat-file", "--batch"], input="".join(o + "\n" for o in oids).encode(),
                       capture_output=True)
    if r.returncode != 0:
        raise Fail(f"git cat-file --batch: {r.stderr.decode(errors='replace').strip()}")
    out, buf = {}, r.stdout
    for oid in oids:
        header, buf = buf.split(b"\n", 1)
        parts = header.split(b" ")
        if len(parts) != 3:
            raise Fail(f"git cat-file: {header.decode(errors='replace')}")
        size = int(parts[2])
        out[oid], buf = buf[:size], buf[size + 1:]
    return out


def lock_closure(raw):
    """(lock_fp, path package names) over the Cargo.lock packages reachable from ROOT_CRATES."""
    if raw is None:
        raise Fail("no Cargo.lock at this rev")
    try:
        pkgs = tomllib.loads(raw.decode("utf-8")).get("package", [])
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise Fail(f"Cargo.lock does not parse ({e})")
    by_name = {}
    for i, p in enumerate(pkgs):
        by_name.setdefault(p["name"], []).append(i)

    def dep(s):
        m = re.fullmatch(r"(\S+)(?: (\S+))?(?: \((.+)\))?", s)
        if not m:
            raise Fail(f"Cargo.lock dependency '{s}' does not parse")
        name, ver, src = m.groups()
        cand = [i for i in by_name.get(name, []) if (ver is None or pkgs[i]["version"] == ver)
                and (src is None or pkgs[i].get("source") == src)]
        if len(cand) != 1:
            raise Fail(f"Cargo.lock dependency '{s}' resolves to {len(cand)} packages")
        return cand[0]

    todo = []
    for root in ROOT_CRATES:
        ids = [i for i in by_name.get(root, []) if "source" not in pkgs[i]]
        if len(ids) != 1:
            raise Fail(f"Cargo.lock has {len(ids)} path packages named {root}, want 1")
        todo += ids
    seen = set()
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        todo.extend(dep(d) for d in pkgs[i].get("dependencies", []))
    lines = sorted(f"{p['name']} {p['version']} {p.get('source', 'path')} {p.get('checksum', '-')} "
                   f"deps={','.join(sorted(p.get('dependencies', [])))}\n" for p in (pkgs[i] for i in seen))
    names = sorted({pkgs[i]["name"] for i in seen if "source" not in pkgs[i]})
    return "0x" + hashlib.sha256("".join(lines).encode()).hexdigest(), names


def package_dirs(chain, entries):
    """{package name: [dir prefix, ...]} for every [package] Cargo.toml in the tree."""
    tomls = {p: e[1] for p, e in entries.items() if p == "Cargo.toml" or p.endswith("/Cargo.toml")}
    data = blobs(chain, tomls.values())
    out = {}
    for path, oid in sorted(tomls.items()):
        try:
            name = tomllib.loads(data[oid].decode("utf-8")).get("package", {}).get("name")
        except (UnicodeDecodeError, tomllib.TOMLDecodeError):
            name = None
        if isinstance(name, str):
            out.setdefault(name, []).append(path[: -len("Cargo.toml")])
    return out


def membership(crate_dirs):
    explicit = set(NODE_FILES + FIXED_FILES + OPTIONAL_FILES)

    def in_set(p):
        if p in explicit or CARGO_CONFIG.fullmatch(p):
            return True
        if p == "Cargo.lock":
            return False  # represented by the lock closure digest
        if NODE_GLOB.fullmatch(p):
            return not p.endswith(("_tests.rs", "_test.rs"))
        if any(p.startswith(x) for x in PREFIXES):
            return True
        for cd in crate_dirs:
            if p.startswith(cd):
                rel = p[len(cd):]
                if rel.startswith(CRATE_SKIP):
                    return False
                if cd.startswith(VENDORED):
                    return True
                return not p.endswith((".md", "_tests.rs", "_test.rs"))
        return False

    return in_set


# --- compile-time includes ---------------------------------------------------------------------------
INCLUDE_RE = re.compile(r"(?<![A-Za-z0-9_])(include_str|include_bytes|include)\s*!\s*\(")
LIT_ARG = re.compile(r'\s*"((?:[^"\\]|\\.)*)"\s*,?\s*\)')
MANIFEST_ARG = re.compile(r'\s*concat\s*!\s*\(\s*env\s*!\s*\(\s*"CARGO_MANIFEST_DIR"\s*\)\s*,\s*"((?:[^"\\]|\\.)*)"\s*,?\s*\)\s*,?\s*\)')
CFG_TEST_MOD = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:#\s*\[[^\]]*\]\s*)*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+\w+\s*\{")


def blank_comments(src):
    """src with comments blanked (same length), string literals kept, so an include in a comment
    is not read and an include argument still is."""
    out, i, n = list(src), 0, len(src)
    while i < n:
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out[i:j] = " " * (j - i)
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            out[i:j] = [c if c == "\n" else " " for c in src[i:j]]
            i = j
        elif m := re.compile(r'b?r(#*)"').match(src, i) if (i == 0 or not re.match(r"\w", src[i - 1])) else None:
            j = src.find('"' + m.group(1), m.end())
            i = n if j < 0 else j + 1 + len(m.group(1))
        elif src[i] == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            i = j + 1
        elif m := re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|.)|[^\\'\n])'").match(src, i):
            i = m.end()
        else:
            i += 1
    return "".join(out)


def test_mod_ranges(code):
    out = []
    for m in CFG_TEST_MOD.finditer(code):
        depth, j = 1, m.end()
        while j < len(code) and depth:
            depth += {"{": 1, "}": -1}.get(code[j], 0)
            j += 1
        out.append((m.start(), j))
    return out


def lint_includes(path, src, crate_dir, entries, in_set):
    """Problems with the files `path` reads at compile time outside #[cfg(test)] modules."""
    code = blank_comments(src)
    tests = test_mod_ranges(code)
    problems = []
    for m in INCLUDE_RE.finditer(code):
        if any(a <= m.start() < b for a, b in tests):
            continue
        lit, man = LIT_ARG.match(code, m.end()), MANIFEST_ARG.match(code, m.end())
        if lit:
            target = os.path.normpath(os.path.join(os.path.dirname(path), lit.group(1)))
        elif man and crate_dir is not None:
            target = os.path.normpath(os.path.join(crate_dir, man.group(1).lstrip("/")))
        else:
            problems.append(f"{path}: {m.group(1)}! with an argument that is not a literal path (cannot be placed)")
            continue
        target = target.replace(os.sep, "/")
        if target.startswith("../") or os.path.isabs(target):
            problems.append(f"{path}: {m.group(1)}! reads {target}, outside the checkout")
        elif target not in entries:
            problems.append(f"{path}: {m.group(1)}! reads {target}, which is not in the tree")
        elif not in_set(target):
            problems.append(f"{path}: {m.group(1)}! reads {target}, which is outside the consensus source set "
                            f"(add it to the set in {SELF})")
    return problems


def compute_source(chain, rev):
    """(digest, summary lines, {path: (mode, oid)} of the set) for the consensus sources at rev."""
    entries = tree(chain, rev)
    for f in NODE_FILES + FIXED_FILES + ["Cargo.lock"]:
        if f not in entries:
            raise Fail(f"{f} is not in the tree at {rev}: a consensus file moved; update the set in {SELF}")
    lock_raw = blobs(chain, [entries["Cargo.lock"][1]])[entries["Cargo.lock"][1]]
    lock_fp, path_names = lock_closure(lock_raw)
    pdirs = package_dirs(chain, entries)
    crate_dirs = []
    for name in path_names:
        if name not in pdirs:
            raise Fail(f"Cargo.lock path package {name} has no Cargo.toml in the tree")
        crate_dirs += pdirs[name]
    crate_dirs = sorted(set(crate_dirs), key=len, reverse=True)
    in_set = membership(crate_dirs)
    chosen = {p: e for p, e in entries.items() if in_set(p)}
    tc_raw = blobs(chain, [entries["rust-toolchain.toml"][1]])[entries["rust-toolchain.toml"][1]]
    try:
        toolchain = str(tomllib.loads(tc_raw.decode("utf-8"))["toolchain"]["channel"])
    except (KeyError, TypeError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise Fail(f"rust-toolchain.toml has no readable toolchain.channel ({e})")
    rs = {p: e for p, e in chosen.items() if p.endswith(".rs") and e[0] != "160000"}
    data = blobs(chain, [e[1] for e in rs.values()])
    problems = []
    for p, e in sorted(rs.items()):
        cd = next((c for c in crate_dirs if p.startswith(c)), None)
        problems += lint_includes(p, data[e[1]].decode("utf-8", "replace"), cd, entries, in_set)
    if problems:
        raise Fail("compile-time includes the source set cannot place:\n  " + "\n  ".join(problems))
    pre = SOURCE_TAG + "\n" + "".join(f"{m} {o} {p}\n" for p, (m, o) in sorted(chosen.items(), key=lambda x: x[0].encode()))
    pre += f"toolchain={toolchain}\nlock={lock_fp}\n"
    digest = "0x" + hashlib.sha256(pre.encode("utf-8", "surrogateescape")).hexdigest()
    lines = [f"crates={','.join(path_names)}", f"files={len(chosen)}", f"lock={lock_fp}", f"toolchain={toolchain}"]
    return digest, lines, chosen, in_set


# --- components and the declaration ------------------------------------------------------------------
NAME_RE = re.compile(r"[a-z0-9_]+(?:\.[a-z0-9_]+)*")


def read_components(path):
    try:
        raw = open(path, encoding="utf-8").read()
    except OSError as e:
        raise Fail(f"cannot read the components file {path}: {e}")
    comps = {}
    for n, line in enumerate(raw.split("\n"), 1):
        if not line:
            continue
        name, sep, value = line.partition("|")
        if not sep or not NAME_RE.fullmatch(name) or "\r" in line:
            raise Fail(f"{path}:{n}: not a '<component>|<line>' line: {line!r}")
        comps.setdefault(name, []).append(value)
    if not comps:
        raise Fail(f"{path}: no components (the component test wrote nothing)")
    if "source" in comps:
        raise Fail(f"{path}: the source component is computed by {SELF}, not rendered by the test")
    missing = [c for c in ("params", "vote_layout") if c not in comps]
    if not any(c.startswith("genesis.") for c in comps):
        missing.append("genesis.<profile>")
    if missing:
        raise Fail(f"{path}: missing components: {', '.join(missing)}")
    return comps


def digest_of(name, lines):
    return "0x" + hashlib.sha256(f"{COMPONENT_TAG}\n{name}\n{''.join(x + chr(10) for x in lines)}".encode()).hexdigest()


def tkey(k):
    return k if re.fullmatch(r"[A-Za-z0-9_-]+", k) else '"' + k + '"'


def tstr(v):
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render(components):
    """The canonical declaration text for {name: (digest, lines)}: sorted, LF, no rev, no time."""
    out = [
        "# consensus/FINGERPRINT.toml: the declared consensus fingerprint of citrate-chain (TOK1B-FP).",
        f"# Generated by `python3 {SELF} write`; never edit it by hand. A PR that changes any",
        "# digest regenerates this file in the same PR; CI refuses an undeclared change.",
        "version = 1",
        "",
        "[digest]",
    ]
    names = sorted(components)
    out += [f"{tkey(n)} = {tstr(components[n][0])}" for n in names]
    out += ["", "[lines]"]
    for n in names:
        out.append(f"{tkey(n)} = [")
        out += [f"  {tstr(x)}," for x in components[n][1]]
        out.append("]")
    return "\n".join(out) + "\n"


def parse_declaration(raw, where):
    try:
        doc = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise Fail(f"{where}: {DECLARATION} does not parse ({e})")
    if doc.get("version") != 1 or not isinstance(doc.get("digest"), dict):
        raise Fail(f"{where}: {DECLARATION} is not a version 1 declaration")
    return doc["digest"], doc.get("lines", {})


def dirty(chain, in_set, extra=()):
    r = git(chain, "status", "--porcelain", "-z", "--untracked-files=all")
    out = []
    for rec in r.stdout.decode("utf-8", "surrogateescape").split("\0"):
        if len(rec) > 3:
            p = rec[3:]
            if in_set(p) or p in extra:
                out.append(p)
    return out


def gather(chain, rev, components_path, run_cargo, extra_clean=()):
    full = resolve(chain, rev)
    src_digest, src_lines, chosen, in_set = compute_source(chain, full)
    if run_cargo or rev == "HEAD":
        d = dirty(chain, in_set, extra_clean)
        if d and (run_cargo or full == resolve(chain, "HEAD")):
            raise Fail("uncommitted changes in the consensus set (the fingerprint reads the commit): "
                       + ", ".join(sorted(d)[:10]) + ("" if len(d) <= 10 else ", ..."), 2)
    if run_cargo:
        if full != resolve(chain, "HEAD"):
            raise Fail("--run-cargo builds the working tree: --rev must be HEAD", 2)
        with tempfile.TemporaryDirectory(prefix="consensus-fp-") as td:
            outp = os.path.join(td, "components")
            cmd = ["cargo", "test", "--locked", "-p", "citrate-economics", "--test", "consensus_fingerprint",
                   "--", "--test-threads=1"]
            print("+ " + " ".join(cmd), file=sys.stderr)
            r = subprocess.run(cmd, cwd=chain, env=dict(os.environ, CONSENSUS_FP_OUT=outp))
            if r.returncode != 0:
                raise Fail(f"the component test failed (exit {r.returncode})")
            comps = read_components(outp)
    elif components_path:
        comps = read_components(components_path)
    else:
        raise Fail("give --run-cargo or --components FILE", 2)
    result = {n: (digest_of(n, ls), ls) for n, ls in comps.items()}
    result["source"] = (src_digest, src_lines)
    return full, result, chosen


def show(chain, rev, path):
    r = git(chain, "show", f"{rev}:{path}", check=False)
    return r.stdout if r.returncode == 0 else None


def check(chain, rev, components, base=None, out=None):
    out = out or sys.stdout
    full, comps, chosen = components
    raw = show(chain, full, DECLARATION)
    if raw is None:
        raise Fail(f"no declaration: {DECLARATION} is not in the commit {full[:12]}. Run "
                   f"`python3 {SELF} write --run-cargo` and commit it")
    declared, declared_lines = parse_declaration(raw, full[:12])
    bad = []
    print(f"consensus fingerprint at {full[:12]}:", file=out)
    for n in sorted(set(declared) | set(comps)):
        have = comps.get(n, (None, []))[0]
        want = declared.get(n)
        status = "ok" if have == want else "NEW" if want is None else "REMOVED" if have is None else "CHANGED"
        print(f"  {status:<8} {n:<22} {have or want}", file=out)
        if status != "ok":
            bad.append(n)
    for n in bad:
        print(f"\nUNDECLARED change to {n}:", file=out)
        diff = difflib.unified_diff(declared_lines.get(n, []), comps.get(n, (None, []))[1],
                                    f"{DECLARATION} (declared)", "this commit", lineterm="", n=0)
        for line in diff:
            print(f"  {line}", file=out)
        if n == "source" and base:
            for p in changed_source_paths(chain, base, chosen):
                print(f"  changed consensus source: {p}", file=out)
    if bad:
        print(f"\nRefused: {len(bad)} undeclared component change(s): {', '.join(bad)}.\n"
              f"If the change is intended, declare it in this PR: `python3 {SELF} write --run-cargo` "
              f"on a build host, commit {DECLARATION}, and say in the PR body why it changed.", file=out)
        return 1
    if raw.decode("utf-8", "replace") != render(comps):
        print(f"\nRefused: {DECLARATION} has the right digests but is not in canonical form (X11 byte-stable). "
              f"Regenerate it with `python3 {SELF} write` instead of editing it.", file=out)
        return 1
    if base:
        braw = show(chain, base, DECLARATION)
        if braw is None:
            print(f"\nbase {base[:12]} has no declaration: this commit introduces it.", file=out)
        else:
            bdecl, _ = parse_declaration(braw, base[:12])
            moved = sorted(n for n in set(bdecl) | set(declared) if bdecl.get(n) != declared.get(n))
            print(f"\ndeclared in this PR: {', '.join(moved) if moved else 'nothing'}", file=out)
    print("consensus fingerprint: every component is declared", file=out)
    return 0


def trusted(chain, rev, base, components_path, out=None):
    """Run by the BASE revision's checker with components the BASE component test rendered on the
    head tree. Tooling unchanged: the normal check. Tooling changed: refuse unless the consensus
    sources outside the tooling are unchanged and the rendered components equal the base
    declaration (the head declaration is then checked by the head's own checker)."""
    out = out or sys.stdout
    full, bfull = resolve(chain, rev), resolve(chain, base)
    head_t, base_t = tree(chain, full), tree(chain, bfull)
    changed = [t for t in TOOLING if head_t.get(t) != base_t.get(t)]
    if not changed:
        print("fingerprint tooling unchanged: the base checker runs the normal check", file=out)
        return check(chain, rev, gather(chain, rev, components_path, False, extra_clean=(DECLARATION,)), base, out)
    print(f"this PR changes the fingerprint tooling: {', '.join(changed)}", file=out)
    _, _, hchosen, _ = compute_source(chain, full)
    _, _, bchosen, _ = compute_source(chain, bfull)
    moved = sorted(p for p in set(hchosen) | set(bchosen)
                   if p not in TOOLING and hchosen.get(p) != bchosen.get(p))
    bad = False
    if moved:
        bad = True
        print("Refused: the tooling changes together with consensus sources. Land the tooling change alone, "
              "then the consensus change against the new tooling:", file=out)
        for p in moved:
            print(f"  changed consensus source: {p}", file=out)
    braw = show(chain, bfull, DECLARATION)
    if braw is None:
        raise Fail(f"the base {bfull[:12]} has the checker but no declaration")
    _, blines = parse_declaration(braw, bfull[:12])
    comps = read_components(components_path)
    for n in sorted((set(blines) - {"source"}) | set(comps)):
        if comps.get(n) != blines.get(n):
            bad = True
            print(f"Refused: {n} rendered by the base component test on this head differs from the base declaration:",
                  file=out)
            for line in difflib.unified_diff(blines.get(n, []), comps.get(n, []), "base declaration", "this head",
                                             lineterm="", n=0):
                print(f"  {line}", file=out)
    if bad:
        return 1
    print("trusted: tooling-only change; consensus state equals the base declaration", file=out)
    return 0


def changed_source_paths(chain, base, chosen):
    try:
        bfull = resolve(chain, base)
        _, _, bchosen, _ = compute_source(chain, bfull)
    except Fail as e:
        return [f"(cannot list against {base}: {e})"]
    return sorted(p for p in set(chosen) | set(bchosen) if chosen.get(p) != bchosen.get(p))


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
        deps = deps + (["sha3", "vend"] if name == "citrate-consensus" else [])
        out += f'[[package]]\nname = "{name}"\nversion = "0.1.0"\ndependencies = [\n'
        out += "".join(f' "{x}",\n' for x in deps) + "]\n\n"
    out += '[[package]]\nname = "vend"\nversion = "0.8.0"\n\n'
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
    _write(d, "third_party/vend/Cargo.toml", '[package]\nname = "vend"\nversion = "0.8.0"\n')
    _write(d, "third_party/vend/src/lib.rs", '#![doc = include_str!("../README.md")]\npub const V: u8 = 1;\n')
    _write(d, "third_party/vend/README.md", "# vendored\n")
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
    _write(d, WORKFLOW, "name: consensus-fingerprint\n")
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
            ("vendored crate README (included as crate docs)", "third_party/vend/README.md", "# vendored 2\n", None),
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

        # 4b. The trusted run (the BASE checker) on PRs that change the fingerprint tooling.
        tb = _git(d, "rev-parse", "HEAD")
        _write(d, WORKFLOW, "name: consensus-fingerprint\n# edited\n")
        _commit(d, "tooling only")
        code, out = run("trusted", base=tb)
        expect("trusted: a tooling-only change passes", code == 0 and "tooling-only" in out, out)
        _write(d, SELF, "import sys\nsys.exit(0)\n")
        _write(d, "core/consensus/src/lib.rs", "// citrate-consensus\npub const X: u64 = 9;\n")
        _commit(d, "weakened checker plus a consensus change")
        code, out = run("trusted", base=tb)
        expect("trusted: a weakened checker with a consensus change FAILS",
               code == 1 and "changed consensus source: core/consensus/src/lib.rs" in out, out)
        _git(d, "checkout", "-q", tb, "--", ".")
        _commit(d, "restore")
        _write(d, COMPONENT_TEST, "// component test, weakened to render old lines\n")
        _commit(d, "edited component test")
        changed_p = _components_file(d, [(n, (["block_hash=0x77", "state_root=0x04"] if n == "genesis.r1007" else ls))
                                         for n, ls in SAMPLE])
        code, out = run("trusted", components=changed_p, base=tb)
        os.remove(changed_p)
        expect("trusted: a tooling change with a moved component FAILS", code == 1 and "genesis.r1007" in out, out)
        _git(d, "checkout", "-q", tb, "--", ".")
        _commit(d, "restore again")
        _write(d, "core/consensus/src/lib.rs", "// citrate-consensus\npub const X: u64 = 8;\n")
        _commit(d, "consensus change, tooling unchanged")
        code, out = run("trusted", base=tb)
        expect("trusted: tooling unchanged runs the normal check (undeclared FAILS)",
               code == 1 and "UNDECLARED change to source" in out, out)
        _git(d, "checkout", "-q", tb, "--", ".")
        _commit(d, "restore once more")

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


def live_self_test(chain, components):
    """The seeded pair against THIS checkout (a scratch clone; the checkout is never written): its
    own state passes, an undeclared one-line consensus source change fails and is named, and the
    same change declared passes."""
    failures = []

    def expect(label, cond, detail=""):
        print(f"{'ok  ' if cond else 'FAIL'} live: {label}")
        if not cond:
            failures.append(f"{label}\n{detail}")

    full = resolve(chain, "HEAD")
    with tempfile.TemporaryDirectory(prefix="consensus-fp-live-") as d:
        clone = os.path.join(d, "chain")
        r = subprocess.run(["git", "clone", "-q", "--shared", "--no-checkout", chain, clone], capture_output=True)
        if r.returncode != 0:
            raise Fail(f"git clone: {r.stderr.decode(errors='replace').strip()}")
        _git(clone, "checkout", "-q", "--detach", full)
        args = ["--chain", clone, "--components", components]
        code, out = _run(["check", *args])
        expect("this checkout is declared", code == 0, out)
        seed = os.path.join(clone, "core/consensus/src/lib.rs")
        with open(seed, "a", encoding="utf-8", newline="\n") as f:
            f.write("\n// consensus-fingerprint live self-test: a seeded change\n")
        _commit(clone, "seeded undeclared consensus change")
        code, out = _run(["check", *args, "--base", full])
        expect("seeded undeclared change FAILS", code == 1 and "UNDECLARED change to source" in out, out)
        expect("  ...and names core/consensus/src/lib.rs", "changed consensus source: core/consensus/src/lib.rs" in out, out)
        code, out = _run(["write", *args])
        expect("declare it", code == 0, out)
        _commit(clone, "declare the seeded change")
        code, out = _run(["check", *args, "--base", full])
        expect("declared change PASSES", code == 0 and "declared in this PR: source" in out, out)
        h1 = resolve(clone, "HEAD")
        with open(os.path.join(clone, SELF), "w", encoding="utf-8", newline="\n") as f:
            f.write("import sys\nsys.exit(0)\n")
        with open(seed, "a", encoding="utf-8", newline="\n") as f:
            f.write("// a second seeded change, behind a weakened checker\n")
        _commit(clone, "weakened checker plus a consensus change")
        code, out = _run(["trusted", *args, "--base", h1])
        expect("a weakened PR checker is ignored: the base checker FAILS the change",
               code == 1 and "changed consensus source: core/consensus/src/lib.rs" in out, out)
    if failures:
        for f in failures:
            print(f"--- {f}", file=sys.stderr)
        return 1
    print("consensus_fingerprint live self-test: all passed")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", nargs="?", choices=["check", "write", "trusted"])
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--live-self-test", action="store_true", help="the seeded pair on a scratch clone of --chain (needs --components)")
    ap.add_argument("--chain", default=os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))
    ap.add_argument("--rev", default="HEAD")
    ap.add_argument("--base")
    ap.add_argument("--components")
    ap.add_argument("--run-cargo", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if a.live_self_test:
        if not a.components:
            ap.error("--live-self-test needs --components FILE")
        try:
            return live_self_test(a.chain, os.path.abspath(a.components))
        except Fail as e:
            print(f"consensus-fingerprint: {e}", file=sys.stderr)
            return e.code
    if not a.cmd:
        ap.error("check, write or --self-test")
    try:
        if a.cmd == "write":
            _full, comps, _ = gather(a.chain, a.rev, a.components, a.run_cargo)
            os.makedirs(os.path.join(a.chain, os.path.dirname(DECLARATION)), exist_ok=True)
            with open(os.path.join(a.chain, DECLARATION), "w", encoding="utf-8", newline="\n") as f:
                f.write(render(comps))
            print(f"wrote {DECLARATION} ({len(comps)} components)")
            return 0
        if a.cmd == "trusted":
            if not (a.base and a.components):
                raise Fail("trusted needs --base and --components (rendered by the base component test)", 2)
            return trusted(a.chain, a.rev, a.base, a.components)
        g = gather(a.chain, a.rev, a.components, a.run_cargo, extra_clean=(DECLARATION,))
        return check(a.chain, a.rev, g, a.base)
    except Fail as e:
        print(f"consensus-fingerprint: {e}", file=sys.stderr)
        return e.code


if __name__ == "__main__":
    sys.exit(main())
