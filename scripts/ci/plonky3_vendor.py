#!/usr/bin/env python3
"""Vendored Plonky3 (third_party/plonky3): build, integrity check, and no-curve gate.

B21 (hash-based proofs in block 0). The chain owns a pinned copy of the Plonky3
crates its STARK verifier needs. This script is the one place that knows how the
copy is made and what it may contain.

Modes
  normalize <cargo-vendor-dir> <dest>
      Turn a `cargo vendor --versioned-dirs` output (of a project that depends on the
      pinned Plonky3 revision by git) into third_party/plonky3: keep only p3-* crates,
      rename `p3-foo-0.8.0` to `foo` (the upstream directory name, so the crates' own
      `path = "../foo"` dependencies resolve unchanged), drop tests/benches/examples and
      every dev-dependency and test/bench/example target from each manifest, and write
      MANIFEST.sha256 (one line per file). Deterministic: same input, same bytes.
  check [root]
      Fail if any vendored file differs from MANIFEST.sha256, or a file was added or
      removed, or the pinned revision in VENDOR.toml is not the expected one.
  no-curves [root]
      Fail if any vendored manifest names an elliptic-curve or pairing crate, or if
      `cargo metadata` (normal + build dependencies) of the given packages reaches one.
      Packages default to the STARK crates (STARK_PACKAGES below).
  advisories
      Fail on any published security advisory for the vendored code that is not in
      VENDOR.toml [advisories] reviewed: GitHub security advisories of Plonky3/Plonky3 and
      RustSec advisory-db entries for every vendored p3-* crate. cargo-audit and cargo-deny
      cannot see path crates, so this is their check (PQB-17). Network or API errors fail
      closed. Uses GH_TOKEN / GITHUB_TOKEN when set.
  self-test
      Prove the curve matcher and the manifest check still detect their classes.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

PLONKY3_REV = "0d803737b681774186cd283b1fd2d8e493655c82"
PLONKY3_VERSION = "0.8.0"
VENDOR_REL = "third_party/plonky3"

# The crates this repo may vendor (upstream directory names). Anything else in a
# cargo-vendor output is a new dependency and needs its own intake row first.
ALLOWED_CRATES = {
    "air", "challenger", "commit", "dft", "field", "fri", "keccak", "koala-bear",
    "matrix", "maybe-rayon", "mds", "merkle-tree", "monty-31", "poseidon1",
    "poseidon2", "poseidon2-air", "security", "symmetric", "uni-stark", "util",
}

# Workspace packages whose dependency tree must be curve-free.
STARK_PACKAGES = ["citrate-stark"]

# Elliptic-curve, pairing and curve-based commitment crates. Matched against crate
# names (exact or by prefix where marked). Hash and field crates are fine.
CURVE_EXACT = {
    "k256", "p256", "p384", "p521", "secp256k1", "secp256k1-sys", "libsecp256k1",
    "elliptic-curve", "ecdsa", "curve25519-dalek", "ed25519", "ed25519-dalek",
    "x25519-dalek", "group", "pairing", "ff_derive", "bls12_381", "blst", "c-kzg",
    "kzg-rs", "substrate-bn", "bn", "pasta_curves", "jubjub", "babyjubjub-rs",
    "grumpkin", "nova-snark", "bellpepper", "bellpepper-core", "bellman",
    "p3-bn254", "p3-bn254-fr", "zeroknight", "ecvrf", "vrf", "schnorrkel",
}
CURVE_PREFIX = (
    "ark-", "halo2", "bls12", "bn254", "bls-", "blstrs", "curve25519", "ed448",
    "secp", "starknet-curve", "kzg", "snark-verifier", "plonky2",
)

# testdata/ is kept: p3-keccak's src/nist_tests.rs (a #[cfg(test)] module) include_str!s it,
# and the consensus fingerprint places every include of a crate in the closure.
SKIP_DIRS = {"tests", "benches", "examples"}
SKIP_FILES = {".cargo-checksum.json", "Cargo.toml.orig", "generate_constants.py",
              ".cargo_vcs_info.json"}


def is_curve_crate(name: str) -> bool:
    n = name.lower()
    return n in CURVE_EXACT or any(n.startswith(p) for p in CURVE_PREFIX)


# ---------------------------------------------------------------- manifest edit

_TABLE_RE = re.compile(r"^\[\[?([^\]]+)\]\]?\s*$")


def strip_manifest(text: str) -> str:
    """Drop [[test]]/[[bench]]/[[example]] targets and every dev-dependency table."""
    out: list[str] = []
    drop = False
    for line in text.splitlines():
        m = _TABLE_RE.match(line.strip())
        if m:
            name = m.group(1).strip()
            drop = (
                line.strip().startswith("[[") and name in {"test", "bench", "example"}
            ) or name == "dev-dependencies" or name.startswith("dev-dependencies.") or (
                name.startswith("target.") and ".dev-dependencies" in name
            )
        if not drop:
            out.append(line)
    body = "\n".join(out).rstrip("\n") + "\n"
    return re.sub(r"\n{3,}", "\n\n", body)


def manifest_dep_names(text: str) -> set[str]:
    """Crate names a manifest depends on (normal, build, target-specific)."""
    names: set[str] = set()
    section = ""
    for line in text.splitlines():
        s = line.strip()
        m = _TABLE_RE.match(s)
        if m:
            section = m.group(1).strip()
            parts = section.split(".")
            if "dependencies" in parts[-2:-1] or parts[-2:-1] == ["build-dependencies"]:
                names.add(parts[-1].strip('"'))
            continue
        if section.endswith("dependencies") and "=" in s and not s.startswith("#"):
            key = s.split("=", 1)[0].strip().strip('"')
            names.add(key)
            pk = re.search(r'package\s*=\s*"([^"]+)"', s)
            if pk:
                names.add(pk.group(1))
        if section.split(".")[-2:-1] in (["dependencies"], ["build-dependencies"]) and s.startswith("package"):
            pk = re.search(r'"([^"]+)"', s)
            if pk:
                names.add(pk.group(1))
    return names


# ---------------------------------------------------------------- sha manifest

def walk_files(root: str) -> list[str]:
    files = []
    for d, dirs, fs in os.walk(root):
        dirs.sort()
        for f in sorted(fs):
            p = os.path.relpath(os.path.join(d, f), root)
            if p != "MANIFEST.sha256":
                files.append(p.replace(os.sep, "/"))
    return sorted(files)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def render_manifest(root: str) -> str:
    """sha256 lines for the vendored crate directories only (not our own files)."""
    return "".join(
        f"{sha256_file(os.path.join(root, p))}  {p}\n"
        for p in walk_files(root)
        if p.split("/")[0] in ALLOWED_CRATES
    )


# ---------------------------------------------------------------- modes

def normalize(src: str, dest: str) -> int:
    crates = sorted(d for d in os.listdir(src) if d.startswith("p3-"))
    seen = set()
    os.makedirs(dest, exist_ok=True)
    for d in crates:
        m = re.fullmatch(r"p3-(.+)-(\d+\.\d+\.\d+)", d)
        if not m or m.group(2) != PLONKY3_VERSION:
            print(f"normalize: unexpected vendored dir {d}", file=sys.stderr)
            return 1
        name = m.group(1)
        if name not in ALLOWED_CRATES:
            print(f"normalize: p3-{name} is not in ALLOWED_CRATES (needs an intake row)", file=sys.stderr)
            return 1
        seen.add(name)
        out = os.path.join(dest, name)
        if os.path.exists(out):
            shutil.rmtree(out)
        for d2, dirs, fs in os.walk(os.path.join(src, d)):
            rel = os.path.relpath(d2, os.path.join(src, d))
            top = rel.split(os.sep)[0]
            if top in SKIP_DIRS:
                continue
            dirs[:] = sorted(x for x in dirs if not (rel == "." and x in SKIP_DIRS))
            os.makedirs(os.path.join(out, rel), exist_ok=True)
            for f in sorted(fs):
                if f in SKIP_FILES:
                    continue
                s = os.path.join(d2, f)
                t = os.path.join(out, rel, f)
                if rel == "." and f == "Cargo.toml":
                    with open(s, encoding="utf-8") as fh:
                        txt = strip_manifest(fh.read())
                    with open(t, "w", encoding="utf-8") as fh:
                        fh.write(txt)
                else:
                    shutil.copyfile(s, t)
    missing = ALLOWED_CRATES - seen
    if missing:
        print(f"normalize: cargo vendor output lacks {sorted(missing)}", file=sys.stderr)
        return 1
    with open(os.path.join(dest, "MANIFEST.sha256"), "w", encoding="utf-8") as fh:
        fh.write(render_manifest(dest))
    print(f"normalize: {len(seen)} crates -> {dest}")
    return 0


def check(root: str) -> int:
    vdir = os.path.join(root, VENDOR_REL)
    errs = []
    try:
        with open(os.path.join(vdir, "VENDOR.toml"), encoding="utf-8") as fh:
            vt = fh.read()
        if f'rev = "{PLONKY3_REV}"' not in vt:
            errs.append(f"VENDOR.toml does not pin rev {PLONKY3_REV}")
    except OSError as e:
        errs.append(f"VENDOR.toml: {e}")
    try:
        with open(os.path.join(vdir, "MANIFEST.sha256"), encoding="utf-8") as fh:
            want = fh.read()
    except OSError as e:
        errs.append(f"MANIFEST.sha256: {e}")
        want = ""
    crate_dirs = sorted(d for d in os.listdir(vdir) if os.path.isdir(os.path.join(vdir, d)))
    if set(crate_dirs) != ALLOWED_CRATES:
        errs.append(f"vendored crate set {crate_dirs} != allowed {sorted(ALLOWED_CRATES)}")
    # Hash only the crate directories (VENDOR.toml / README / licences are ours).
    got = render_manifest(vdir)
    if want and got != want:
        w = dict(reversed(l.split("  ", 1)) for l in want.splitlines())
        g = dict(reversed(l.split("  ", 1)) for l in got.splitlines())
        for p in sorted(set(w) | set(g)):
            if w.get(p) != g.get(p):
                errs.append(f"vendored file changed/added/removed: {p}")
    for e in errs:
        print(f"plonky3 vendor check: {e}")
    if not errs:
        print(f"plonky3 vendor check: OK ({len(got.splitlines())} files, rev {PLONKY3_REV[:12]})")
    return 1 if errs else 0


def manifest_curve_hits(vdir: str) -> list[str]:
    hits = []
    for c in sorted(ALLOWED_CRATES):
        p = os.path.join(vdir, c, "Cargo.toml")
        if not os.path.exists(p):
            continue
        with open(p, encoding="utf-8") as fh:
            for n in sorted(manifest_dep_names(fh.read())):
                if is_curve_crate(n):
                    hits.append(f"{VENDOR_REL}/{c}/Cargo.toml depends on {n}")
    return hits


def metadata_curve_hits(root: str, packages: list[str]) -> list[str]:
    """Walk resolve graph from each package over normal+build edges; flag curve crates."""
    cmd = ["cargo", "metadata", "--format-version", "1", "--locked",
           "--manifest-path", os.path.join(root, "Cargo.toml")]
    meta = json.loads(subprocess.run(cmd, check=True, capture_output=True, text=True).stdout)
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    hits = []
    for want in packages:
        roots = [i for i, p in pkgs.items() if p["name"] == want and i in nodes]
        if not roots:
            hits.append(f"package {want} not found in the workspace resolve graph")
            continue
        seen, stack, parent = set(), list(roots), {}
        while stack:
            i = stack.pop()
            if i in seen:
                continue
            seen.add(i)
            name = pkgs[i]["name"]
            if is_curve_crate(name):
                chain, j = [name], i
                while j in parent:
                    j = parent[j]
                    chain.append(pkgs[j]["name"])
                hits.append(f"{want} reaches curve crate {name} via {' <- '.join(chain)}")
            for dep in nodes[i]["deps"]:
                kinds = {k.get("kind") for k in dep.get("dep_kinds", [])}
                if kinds & {None, "build"}:  # None = normal
                    if dep["pkg"] not in seen:
                        parent.setdefault(dep["pkg"], i)
                        stack.append(dep["pkg"])
    return hits


def no_curves(root: str, packages: list[str]) -> int:
    hits = manifest_curve_hits(os.path.join(root, VENDOR_REL))
    hits += metadata_curve_hits(root, packages or STARK_PACKAGES)
    for h in hits:
        print(f"no-curves: {h}")
    if not hits:
        print(f"no-curves: OK ({', '.join(packages or STARK_PACKAGES)} and {VENDOR_REL} reach no curve/pairing crate)")
    return 1 if hits else 0


def _gh_get(path: str):
    """GET api.github.com/<path> as JSON; raises on any error (fail closed)."""
    import urllib.request
    req = urllib.request.Request(f"https://api.github.com/{path}",
                                 headers={"Accept": "application/vnd.github+json",
                                          "User-Agent": "citrate-plonky3-vendor"})
    tok = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if tok:
        req.add_header("Authorization", f"Bearer {tok}")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


def _reviewed(root: str) -> set[str]:
    with open(os.path.join(root, VENDOR_REL, "VENDOR.toml"), encoding="utf-8") as fh:
        text = fh.read()
    m = re.search(r"^\[advisories\]$.*?^reviewed\s*=\s*\[(.*?)^\]", text, re.M | re.S)
    return set(re.findall(r'"([^"]+)"', m.group(1))) if m else set()


def advisories(root: str) -> int:
    import urllib.error
    reviewed = _reviewed(root)
    found: list[str] = []
    try:
        for adv in _gh_get("repos/Plonky3/Plonky3/security-advisories?state=published&per_page=100"):
            found.append(f"{adv.get('ghsa_id')} (Plonky3/Plonky3: {adv.get('summary', '')[:80]})")
        for c in sorted(ALLOWED_CRATES):
            try:
                entries = _gh_get(f"repos/rustsec/advisory-db/contents/crates/p3-{c}")
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    continue  # no advisory for this crate
                raise
            for ent in entries:
                name = ent.get("name", "")
                if name.endswith(".md"):
                    found.append(f"{name[:-3]} (RustSec p3-{c})")
    except Exception as e:  # noqa: BLE001 - fail closed on anything
        print(f"advisories: cannot query advisories ({type(e).__name__}: {e}); failing closed")
        return 1
    new = [f for f in found if f.split(" ", 1)[0] not in reviewed]
    for f in new:
        print(f"advisories: NEW advisory for vendored Plonky3 @ {PLONKY3_REV[:12]}: {f}")
    if not new:
        print(f"advisories: OK ({len(found)} published, all reviewed)")
    return 1 if new else 0


def self_test() -> int:
    ok = True
    for n in ["ark-bn254", "halo2_proofs", "k256", "blst", "p3-bn254", "curve25519-dalek",
              "bls12_381", "substrate-bn", "elliptic-curve", "ark-ff"]:
        if not is_curve_crate(n):
            print(f"self-test: {n} not flagged"); ok = False
    for n in ["p3-koala-bear", "tiny-keccak", "sha3", "p3-keccak", "num-bigint", "rand",
              "p3-poseidon2", "serde", "p3-field", "blake3"]:
        if is_curve_crate(n):
            print(f"self-test: {n} wrongly flagged"); ok = False
    m = "[dependencies.p3-field]\npath = \"../field\"\n\n[dependencies]\nark-bn254 = \"0.4\"\n" \
        "[target.'cfg(unix)'.dependencies]\nfoo = { package = \"k256\", version = \"1\" }\n" \
        "[dev-dependencies.p3-bn254]\npath = \"../bn254\"\n[[test]]\nname = \"t\"\n"
    names = manifest_dep_names(m)
    for n in ["p3-field", "ark-bn254", "k256"]:
        if n not in names:
            print(f"self-test: manifest parser missed {n}"); ok = False
    stripped = strip_manifest(m)
    if "p3-bn254" in stripped or "[[test]]" in stripped or "ark-bn254" not in stripped:
        print("self-test: strip_manifest wrong"); ok = False
    with tempfile.TemporaryDirectory() as td:
        v = os.path.join(td, VENDOR_REL)
        for c in ALLOWED_CRATES:
            os.makedirs(os.path.join(v, c, "src"))
            with open(os.path.join(v, c, "src", "lib.rs"), "w") as fh:
                fh.write("// x\n")
        with open(os.path.join(v, "VENDOR.toml"), "w") as fh:
            fh.write(f'rev = "{PLONKY3_REV}"\n')
        with open(os.path.join(v, "MANIFEST.sha256"), "w") as fh:
            fh.write(render_manifest(v))
        if check(td) != 0:
            print("self-test: clean fixture failed check"); ok = False
        with open(os.path.join(v, "air", "src", "lib.rs"), "a") as fh:
            fh.write("// tampered\n")
        if check(td) == 0:
            print("self-test: tampered fixture passed check"); ok = False
    print("self-test: OK" if ok else "self-test: FAILED")
    return 0 if ok else 1


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    mode, rest = argv[0], argv[1:]
    here = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    if mode == "normalize" and len(rest) == 2:
        return normalize(rest[0], rest[1])
    if mode == "check":
        return check(rest[0] if rest else here)
    if mode == "no-curves":
        return no_curves(here, rest)
    if mode == "self-test":
        return self_test()
    if mode == "advisories":
        return advisories(here)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
