#!/usr/bin/env python3
r"""Keep the RUSTSEC-2026-0620 audit ignore honest (curve25519-dalek < 5.1.0).

The advisory is a scalar multiplication bug in curve25519-dalek's AVX-512
(IFMA) backend, fixed in 5.1.0. The audit step ignores it, and this check
fails CI when the reason for that ignore stops being true:

1. lockfile: a curve25519-dalek row below 5.1.0 that is not on the 4.x line
   (5.0.x selects the AVX-512 backend from target features, not only from a
   nightly compiler: bump it to 5.1.0, never accept it); or no 4.x row at all
   (the acceptance is stale: delete the ignore, and this check with it);
2. toolchain: a workflow `toolchain:` or `RUSTUP_TOOLCHAIN`, the release
   config's toolchain.rust, a rust-toolchain.toml channel or a legacy
   rust-toolchain file's first line that is not an exact stable 1.N.M (rustup
   prefers the legacy file when both exist), or a build file that names a
   nightly or beta toolchain (`+nightly`, `toolchain: nightly`,
   `channel = "nightly..."`, `RUSTUP_TOOLCHAIN=nightly`, `rustup default |
   override set | run | toolchain install nightly`);
3. flags: a build file that sets `curve25519_dalek_backend` to simd, avx512
   or unstable_avx512, names `avx512ifma` or `avx512vl`, sets
   `target-cpu=native`, sets RUSTC_BOOTSTRAP, forces `--cfg nightly`, or
   takes RUSTFLAGS, RUSTC_BOOTSTRAP or RUSTUP_TOOLCHAIN from a `${{ }}`
   expression the guard cannot read. Matching runs on the whole file after
   decoding \x1f / \037 / \u001f / \^_ / \t / \n escapes and escaped quotes,
   so a flag split over lines (a TOML array, a YAML list, a heredoc) or over
   an encoded separator (CARGO_ENCODED_RUSTFLAGS) still matches. Build
   files: everything under .github/ (workflows and actions), scripts/,
   deploy/ and release/*.json, and anywhere: Dockerfile*, Makefile*, *.mk,
   justfile, *.sh, *.bash, *.ps1, .env*, *.env, .envrc, Cargo.toml, build.rs,
   package.json, .cargo/config*, rust-toolchain*. Tests, fixtures, this script and the probe
   are not scanned. A scanned file that is not UTF-8 fails;
4. fail closed: `git ls-files` fails, or its list is blind (Cargo.lock or
   .github/workflows/ci.yml not in it);
5. today is after EXPIRES (decide again; do not renew by reflex).

Verified 2026-11-29 for citrate-chain (core #1045 measured the crate itself; the source facts
below are the same 4.1.3 registry copy):

- Three tracked lockfiles hold curve25519-dalek, each at 4.1.3 only: Cargo.lock (root
  workspace: the node, CLI and wallet-core), core/federated/Cargo.lock and fuzz/Cargo.lock.
  Its only parent is ed25519-dalek 2.2.0 (and x25519-dalek 2.0.1 in the root and fuzz locks).
- In 4.1.3 every AVX-512 code path is behind cfg(nightly): the backend::vector::ifma module
  and each spec_avx512ifma_avx512vl dispatch. build.rs sets cfg(nightly) only when rustc
  reports the nightly channel. On x86_64 the default backend is "simd", which without
  cfg(nightly) is AVX2 only. RUSTC_BOOTSTRAP=1 with --cfg nightly also compiles it, so both
  are refused.
- Every cargo call in this repo runs under rust-toolchain.toml (exact 1.96.0, consensus build
  reproducibility), which rustup applies below the repo root, core/federated and fuzz
  included. The workflows' dtolnay `toolchain: stable` only installs a default that file
  overrides, so `stable` is accepted in a workflow `toolchain:` input; nightly and beta are
  not, and the root rust-toolchain.toml must exist and name an exact 1.N.M.
- The nightly builds are the fuzz harness (.github/workflows/fuzz.yml: scheduled and manual,
  `cargo +nightly fuzz run`; it ships nothing) and its probe (dalek-0620-fuzz.yml). Each is
  allowed only while its workflow-level env sets a RUSTFLAGS forcing
  `--cfg curve25519_dalek_backend="serial"` (so it covers every job and step, however the
  toolchain is chosen: a literal +nightly, a matrix value, a shell variable), every other
  RUSTFLAGS it sets (YAML or shell) forces it too, nothing unsets it, and no step writes
  RUSTFLAGS or RUSTUP_TOOLCHAIN into $GITHUB_ENV (check_fuzz). The serial backend compiles no
  vector code at all, so the AVX-512 code is not built even with cfg(nightly). The probe
  checks that build.
- No compatible upgrade: 5.1.0 needs ed25519-dalek 3.0 (curve25519-dalek ^5.0.0, a
  semver-major API move) in the consensus, network and wallet signing code, which is an
  owner-reviewed change; the 4.1.3 entry leaves when chain and core move together.

Deliberate obfuscation (a name split across string concatenation, a value
built in shell variables) is out of scope for this text check. The second
layer, scripts/ci/probe_dalek_backend.py, builds the crate with the job's real
toolchain, config and environment and fails if the IFMA backend is in it.

Usage: check_dalek_avx512.py [--lock PATH]... [--root .] [--self-test]
"""
import argparse
import json
import re
import subprocess
import sys
import tomllib
from datetime import date, timedelta
from pathlib import Path

ADVISORY = "RUSTSEC-2026-0620"
EXPIRES = date(2027, 2, 28)
FIXED = (5, 1, 0, 1)  # 5.1.0 itself; 5.1.0-rc.N is below it
ALLOWED_LINE = 4

SELF = "scripts/ci/check_dalek_avx512.py"
PROBE = "scripts/ci/probe_dalek_backend.py"
LOCKS = ("Cargo.lock", "core/federated/Cargo.lock", "fuzz/Cargo.lock")
FUZZ = ".github/workflows/fuzz.yml"
PROBE_WF = ".github/workflows/dalek-0620.yml"  # root probe, stable only
PROBE_FUZZ_WF = ".github/workflows/dalek-0620-fuzz.yml"  # fuzz probe, nightly + serial
# The workflows that may build on nightly, each only with the serial backend forced.
NIGHTLY_OK = (FUZZ, PROBE_FUZZ_WF)
SERIAL = re.compile(r"""--cfg[\s=]+["']?curve25519_dalek_backend=\\?["']?serial\\?["']?""")  # forces the backend on in its self-test, by design

SEP = r"""[\s"',\[\]\\=-]*"""
REFUSED = [
    ("RUSTC_BOOTSTRAP", re.compile(r"RUSTC_BOOTSTRAP")),
    ("cfg(nightly) from a build script", re.compile(r"rustc-cfg" + SEP + r"nightly\b")),
    ("a rustc override (RUSTC, a rustc wrapper, [build] rustc)", re.compile(
        r"(?:^|[^\w])(?:RUSTC|RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|CARGO_BUILD_RUSTC|CARGO_BUILD_RUSTC_WRAPPER"
        r"|CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER)\s*[:=]|^\s*rustc(?:-wrapper|-workspace-wrapper)?\s*=", re.MULTILINE)),
    ("--cfg nightly", re.compile(r"--cfg" + SEP + r"nightly\b")),
    ("curve25519_dalek_backend = simd/avx512", re.compile(
        r"curve25519_dalek_backend" + SEP + r"(?:simd|avx512|unstable_avx512)\b")),
    ("an AVX-512 target feature", re.compile(r"avx512(?:ifma|vl)", re.IGNORECASE)),
    ("target-cpu=native", re.compile(r"target-cpu" + SEP + r"native\b")),
    ("a nightly or beta toolchain", re.compile(
        r"""\+(?:[0-9.]+-)?(?:nightly|beta)\b|rust-toolchain@(?:nightly|beta)|toolchain:\s*["']?(?:nightly|beta)"""
        r"""|RUSTUP_TOOLCHAIN\s*[:=]\s*["']?(?:nightly|beta)|channel\s*=\s*["'](?:nightly|beta)"""
        # Options may come first (`--profile minimal`); a trailing comment never counts.
        r"""|rustup\s+(?:default|override\s+set|run|toolchain\s+install|install)\b[^\n#]*?["']?\b(?:nightly|beta)\b""")),
    ("a build variable from an expression the guard cannot read", re.compile(
        r"""(?:RUSTFLAGS|RUSTC_BOOTSTRAP|RUSTUP_TOOLCHAIN)\w*\s*[:=][^\n]*\$\{\{""")),
]
ESCAPES = re.compile(r"\\(?:x1[fF]|037|u001[fF]|\^_|t|n)")
NUMBERED = re.compile(r"^1\.\d+\.\d+$")
WORKFLOW_TOOLCHAIN = re.compile(r"""^\s*(?:toolchain|RUSTUP_TOOLCHAIN)\s*:\s*["']?([^"'\s#]+)""")
TOOLCHAIN_CHANNEL = re.compile(r"""^\s*channel\s*=\s*["']([^"']+)["']""")
MUST_SEE = (*LOCKS, ".github/workflows/rust-ci.yml", ".github/workflows/cargo-audit.yml", "rust-toolchain.toml", PROBE_WF, *NIGHTLY_OK)


def vtuple(v: str) -> tuple[int, ...]:
    """(major, minor, patch, release): a pre-release (5.1.0-rc.1) sorts before its release."""
    core = v.split("+")[0]
    nums = tuple(int(p) for p in core.split("-")[0].split(".")[:3])
    return nums + ((0,) if "-" in core else (1,))


def check_locks(locks: dict[str, dict], today: date) -> list[str]:
    """Every tracked lockfile: only 4.x below 5.1.0; the ignore is stale once none has one."""
    errors = []
    if today > EXPIRES:
        errors.append(f"the {ADVISORY} ignore expired on {EXPIRES}: decide again")
    any_old = False
    for name, lock in sorted(locks.items()):
        for e in check_lock(lock, EXPIRES):
            if "is stale" in e:
                continue
            errors.append(f"{name}: {e}")
        any_old |= any(p.get("name") == "curve25519-dalek" and vtuple(p["version"]) < FIXED
                       for p in lock.get("package", []))
    if not any_old:
        errors.append(f"no tracked lockfile has curve25519-dalek below 5.1.0: the {ADVISORY} ignore is stale, "
                      f"remove it and this check")
    return errors


def check_lock(lock: dict, today: date) -> list[str]:
    """Return one lockfile's failures (empty list = pass)."""
    pkgs = lock.get("package", [])
    versions = [p["version"] for p in pkgs if p.get("name") == "curve25519-dalek"]
    old = {v for v in versions if vtuple(v) < FIXED}
    errors = []
    if today > EXPIRES:
        errors.append(f"the {ADVISORY} ignore expired on {EXPIRES}: decide again")
    if not old:
        errors.append(
            f"no curve25519-dalek below 5.1.0 in Cargo.lock: "
            f"the {ADVISORY} ignore is stale, remove it and this check"
        )
        return errors
    for v in sorted(old):
        if vtuple(v)[0] != ALLOWED_LINE:
            errors.append(
                f"curve25519-dalek {v}: only the {ALLOWED_LINE}.x line is covered by the {ADVISORY} "
                f"ignore; move it to 5.1.0 or later"
            )
    return errors


def scanned(path: str) -> bool:
    """The build configuration this check reads: never tests, fixtures or this script."""
    p = Path(path)
    name = p.name
    if path in (SELF, PROBE) or re.search(r"\.test\.[cm]?[jt]sx?$|_tests?\.(py|rs)$", name) or "fixtures" in p.parts:
        return False
    if path.startswith((".github/", "scripts/", "deploy/")):
        return True
    if path.startswith("release/") and name.endswith(".json"):
        return True
    if name in ("Cargo.toml", "package.json", "build.rs", "justfile", "Justfile", ".envrc", "rust-toolchain", "rust-toolchain.toml"):
        return True
    if name.startswith(("Dockerfile", "Makefile", ".env")) or name.endswith((".sh", ".bash", ".ps1", ".mk", ".env")):
        return True
    return p.parent.name == ".cargo" and name in ("config", "config.toml")


def normalized(text: str) -> str:
    """Escaped separators and newlines become spaces, escaped quotes plain quotes; lengths change."""
    return re.sub(r"\\([\"'])", r"\1", ESCAPES.sub(" ", text))


def uncommented(text: str) -> str:
    """The text without `#` comments (TOML, YAML, shell), so a comment between two tokens of a
    split setting does not hide it. Only for the whole-file pass; each line is also read as is."""
    return re.sub(r"(?m)(^|[ \t])#[^\n]*", r"\1", text)


FLAGS_LINE = re.compile(r"\s*(?:CARGO_ENCODED_)?RUSTFLAGS\s*:")
SHELL_FLAGS = re.compile(r"(?:^|[\s;&|(])(?:export\s+)?(?:CARGO_ENCODED_)?RUSTFLAGS=")
UNSET_FLAGS = re.compile(r"\bunset\s+(?:[\w\s-]*\s)?(?:CARGO_ENCODED_)?RUSTFLAGS\b|\benv\s+(?:[^\n]*\s)?-u\s*(?:CARGO_ENCODED_)?RUSTFLAGS\b")
GITHUB_ENV_SET = re.compile(r"(?:CARGO_ENCODED_)?RUSTFLAGS|RUSTUP_TOOLCHAIN")


def workflow_env(text: str) -> list[str]:
    """The lines of the top-level `env:` block (indented under a column-0 `env:`)."""
    out, inside = [], False
    for line in text.splitlines():
        if re.match(r"env:\s*(?:#.*)?$", line):
            inside = True
            continue
        if inside:
            if line.strip() and not line.startswith((" ", "\t")) and not line.lstrip().startswith("#"):
                break
            out.append(line)
    return out


def check_fuzz(text: str, path: str = FUZZ) -> list[str]:
    """A NIGHTLY_OK workflow exists only for a nightly build, so the serial backend is forced for
    the whole file, however a job or step picks its toolchain (a literal +nightly, a matrix
    value, a shell variable, RUSTUP_TOOLCHAIN): the workflow-level env sets a RUSTFLAGS forcing
    it; every RUSTFLAGS a job or step sets (YAML or shell) forces it too; nothing unsets it, and
    no step writes RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS or RUSTUP_TOOLCHAIN into $GITHUB_ENV."""
    errors = []
    lines = uncommented(text).splitlines()
    if not any(FLAGS_LINE.match(l) and SERIAL.search(normalized(l)) for l in workflow_env(uncommented(text))):
        errors.append(f"{path}: no workflow-level env RUSTFLAGS forcing --cfg curve25519_dalek_backend=\"serial\" "
                      f"on this nightly workflow ({ADVISORY})")
    for n, l in enumerate(lines, 1):
        flat = normalized(l)
        if (FLAGS_LINE.match(l) or SHELL_FLAGS.search(flat)) and not SERIAL.search(flat):
            errors.append(f"{path}:{n}: RUSTFLAGS without --cfg curve25519_dalek_backend=\"serial\" on the nightly "
                          f"workflow ({ADVISORY})")
        if UNSET_FLAGS.search(flat):
            errors.append(f"{path}:{n}: unsets RUSTFLAGS on the nightly workflow ({ADVISORY})")
        if "GITHUB_ENV" in flat and GITHUB_ENV_SET.search(flat):
            errors.append(f"{path}:{n}: writes a build variable into $GITHUB_ENV on the nightly workflow ({ADVISORY})")
    return errors


FUZZ_ALLOWED = {"a nightly or beta toolchain"}
# fuzz/Cargo.toml documents `cargo +nightly fuzz run` commands; each such line must force the
# serial backend itself (cargo-fuzz appends its flags to the caller's RUSTFLAGS).
FUZZ_LINE_FILES = ("fuzz/Cargo.toml",)


def check_text(path: str, text: str) -> list[str]:
    """The refused build settings and unnumbered toolchains in one file."""
    if path in NIGHTLY_OK:
        # Nightly is the fuzz harness's own toolchain (and its probe's); every other refusal
        # still applies.
        errs = [e for e in _check_text(path, text) if not any(w in e for w in FUZZ_ALLOWED)
                and "toolchain 'nightly'" not in e]
        return errs + check_fuzz(text, path)
    if path in FUZZ_LINE_FILES:
        lines = text.splitlines()
        def serial_line(e: str) -> bool:
            m = re.match(re.escape(path) + r":(\d+): a nightly or beta toolchain", e)
            return bool(m) and bool(SERIAL.search(normalized(lines[int(m.group(1)) - 1])))
        return [e for e in _check_text(path, text) if not serial_line(e)]
    return _check_text(path, text)


def _check_text(path: str, text: str) -> list[str]:
    errors = []
    # Each line, and the whole file normalized (a setting split over lines or escapes).
    seen = set()
    for n, line in enumerate(text.splitlines(), 1):
        for what, rx in REFUSED:
            if rx.search(normalized(line)):
                seen.add(what)
                errors.append(f"{path}:{n}: {what} can compile the curve25519-dalek 4.x AVX-512 backend ({ADVISORY})")
    flat = normalized(uncommented(text))
    for what, rx in REFUSED:
        if what not in seen and rx.search(flat):
            errors.append(f"{path}: {what} (across lines or escapes) can compile the curve25519-dalek 4.x AVX-512 backend ({ADVISORY})")
    if Path(path).name == "build.rs" and re.search(r"(?<![\w])nightly(?![\w])", text):
        # A build script can emit any cfg from a formatted string; none here has a reason to
        # name nightly, so the bare word is refused in build scripts.
        errors.append(f"{path}: a build script names nightly (it could emit cfg(nightly)) ({ADVISORY})")
    for n, line in enumerate(text.splitlines(), 1):
        if path.startswith(".github/"):
            m = WORKFLOW_TOOLCHAIN.match(line)
            # `stable` is overridden by rust-toolchain.toml (exact 1.N.M, checked below).
            if m and not NUMBERED.match(m.group(1)) and m.group(1) != "stable":
                errors.append(f"{path}:{n}: Rust toolchain '{m.group(1)}' is not stable or an exact 1.N.M ({ADVISORY})")
        if Path(path).name == "rust-toolchain.toml":
            m = TOOLCHAIN_CHANNEL.match(line)
            if m and not NUMBERED.match(m.group(1)):
                errors.append(f"{path}:{n}: channel '{m.group(1)}' is not an exact stable 1.N.M ({ADVISORY})")
    if Path(path).name == "rust-toolchain":
        # The legacy file: a bare toolchain name, or TOML. rustup prefers it over rust-toolchain.toml.
        first = next((l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")), "")
        m = TOOLCHAIN_CHANNEL.match(first)
        value = m.group(1) if m else first
        if first.startswith("[toolchain]"):
            m = next((TOOLCHAIN_CHANNEL.match(l) for l in text.splitlines() if TOOLCHAIN_CHANNEL.match(l)), None)
            value = m.group(1) if m else ""
        if not NUMBERED.match(value):
            errors.append(f"{path}: legacy rust-toolchain names '{value}', not an exact stable 1.N.M ({ADVISORY})")
    if path == "rust-toolchain.toml" and not any(
            (m := TOOLCHAIN_CHANNEL.match(l)) and NUMBERED.match(m.group(1)) for l in text.splitlines()):
        errors.append(f"{path}: the root toolchain file must pin an exact stable 1.N.M ({ADVISORY})")
    if path == "release/components.json":
        try:
            rust = json.loads(text).get("toolchain", {}).get("rust", "")
        except (ValueError, AttributeError):
            rust = ""
        if not NUMBERED.match(str(rust)):
            errors.append(f"{path}: toolchain.rust '{rust}' is not an exact stable 1.N.M ({ADVISORY})")
    return errors


def tracked(root: Path) -> list[str] | None:
    """The tracked files, or None when git cannot list them (the check then fails closed)."""
    r = subprocess.run(["git", "-c", f"safe.directory={root.resolve()}", "ls-files", "-z"], cwd=root, capture_output=True)
    if r.returncode != 0:
        return None
    return [f for f in r.stdout.decode().split("\0") if f]


def check_tree(root: Path, files: list[str] | None) -> list[str]:
    if files is None:
        return [f"git ls-files failed in {root}: the build files cannot be checked ({ADVISORY})"]
    missing = [f for f in MUST_SEE if f not in files]
    if missing:
        return [f"git ls-files in {root} does not list {', '.join(missing)}: the list is blind ({ADVISORY})"]
    errors = []
    for path in sorted(f for f in files if scanned(f)):
        try:
            text = (root / path).read_bytes().decode("utf-8")
        except FileNotFoundError:
            continue  # deleted in the work tree; git still lists it until the change is staged
        except UnicodeDecodeError:
            errors.append(f"{path}: not UTF-8, so it cannot be checked ({ADVISORY})")
            continue
        errors += check_text(path, text)
    return errors


def _lock(*pkgs: tuple[str, str, list[str]]) -> dict:
    return {"package": [{"name": n, "version": v, "dependencies": d} for n, v, d in pkgs]}


def self_test() -> None:
    # Dates derive from EXPIRES, so renewing the window can never leave the
    # expiry case testing a day that is no longer past it.
    ok_day = EXPIRES - timedelta(days=30)
    base = [("curve25519-dalek", "4.1.3", []), ("ed25519-dalek", "2.2.0", ["curve25519-dalek"])]
    lock_cases = [
        ("4.x accepted", _lock(*base), ok_day, 0),
        ("last day of the window", _lock(*base), EXPIRES, 0),
        ("expired", _lock(*base), EXPIRES + timedelta(days=1), 1),
        ("5.0.0 is never accepted",
         _lock(("curve25519-dalek", "5.0.0", []), ("ed25519-dalek", "3.0.0", ["curve25519-dalek"])), ok_day, 1),
        ("4.x beside 5.0.0", _lock(*base, ("curve25519-dalek", "5.0.0", [])), ok_day, 1),
        ("4.x beside 5.1.0", _lock(*base, ("curve25519-dalek", "5.1.0", [])), ok_day, 0),
        ("stale: only 5.1.0",
         _lock(("curve25519-dalek", "5.1.0", []), ("ed25519-dalek", "3.0.0", ["curve25519-dalek"])), ok_day, 1),
        ("stale: none at all", _lock(("serde", "1.0.0", [])), ok_day, 1),
        ("5.1.0-rc.1 is below the fix", _lock(*base, ("curve25519-dalek", "5.1.0-rc.1", [])), ok_day, 1),
        ("only 5.1.0-rc.1 is not stale but not covered",
         _lock(("curve25519-dalek", "5.1.0-rc.1", []), ("ed25519-dalek", "3.0.0", ["curve25519-dalek"])), ok_day, 1),
    ]
    wf = ".github/workflows/x.yml"
    text_cases = [
        ("pinned toolchain", wf, '          toolchain: "1.99.1"\n', 0),
        ("crt-static flag", "release/components.json", '{"toolchain": {"rust": "1.96.0"}, "env": "-Ctarget-feature=+crt-static"}', 0),
        ("serial backend", ".cargo/config.toml", "[build]\nrustflags = ['--cfg', 'curve25519_dalek_backend=\"serial\"']\n", 0),
        ("pinned toolchain file", "rust-toolchain.toml", '[toolchain]\nchannel = "1.96.0"\n', 0),
        ("root toolchain file without a channel", "rust-toolchain.toml", '[toolchain]\ncomponents = ["clippy"]\n', 1),
        ("bootstrap override", wf, "        env:\n          RUSTC_BOOTSTRAP: 1\n", 1),
        ("cfg nightly", "scripts/build.sh", 'RUSTFLAGS="--cfg nightly" cargo build\n', 1),
        ("cfg=nightly", "scripts/build.sh", "RUSTFLAGS=--cfg=nightly cargo build\n", 1),
        ("cfg nightly in config", "src-tauri/.cargo/config.toml", '[build]\nrustflags = ["--cfg", "nightly"]\n', 1),
        ("backend simd", "scripts/build.sh", 'RUSTFLAGS=\'--cfg curve25519_dalek_backend="simd"\' cargo build\n', 1),
        ("backend simd in config", ".cargo/config.toml", "[build]\nrustflags = ['--cfg', 'curve25519_dalek_backend=\"simd\"']\n", 1),
        ("backend avx512", "Dockerfile", 'ENV RUSTFLAGS=--cfg=curve25519_dalek_backend=\\"avx512\\"\n', 1),
        ("backend unstable_avx512", "deploy/build.sh", "--cfg curve25519_dalek_backend=unstable_avx512\n", 1),
        ("avx512 features", wf, "  RUSTFLAGS: -Ctarget-feature=+avx512ifma,+avx512vl\n", 1),
        ("avx512vl alone", "build.rs", 'println!("cargo:rustc-env=X=+avx512vl");\n', 1),
        ("native cpu", "scripts/build.sh", "export RUSTFLAGS='-C target-cpu=native'\n", 1),
        ("cargo +nightly", "scripts/build.sh", "cargo +nightly build\n", 1),
        ("cargo +beta", "Dockerfile.node", "RUN cargo +beta build\n", 1),
        ("nightly toolchain action", wf, "      - uses: dtolnay/rust-toolchain@nightly\n", 1),
        ("nightly toolchain input", wf, "          toolchain: nightly\n", 2),
        ("RUSTUP_TOOLCHAIN nightly", wf, "      RUSTUP_TOOLCHAIN: nightly-2026-11-01\n", 2),
        ("floating stable (rust-toolchain.toml overrides it)", wf, "          toolchain: stable\n", 0),
        ("beta toolchain input", wf, "          toolchain: beta\n", 2),
        ("toolchain file nightly", "rust-toolchain.toml", '[toolchain]\nchannel = "nightly-2026-11-01"\n', 3),
        ("toolchain file stable", "rust-toolchain.toml", '[toolchain]\nchannel = "stable"\n', 2),
        ("unpinned release toolchain", "release/components.json", '{"toolchain": {"rust": "stable"}}', 1),
        # Review of #1045, one case per gap.
        ("a: encoded separator in YAML", wf, '      CARGO_ENCODED_RUSTFLAGS: "--cfg\\x1fnightly"\n', 1),
        ("a: octal separator in printf", "scripts/b.sh", "export CARGO_ENCODED_RUSTFLAGS=$(printf -- '--cfg\\037nightly')\n", 1),
        ("a: unicode separator in JSON", "package.json", '{"scripts": {"b": "CARGO_ENCODED_RUSTFLAGS=--cfg\\u001fnightly cargo build"}}', 1),
        ("b: TOML array over lines", ".cargo/config.toml", '[build]\nrustflags = [\n  "--cfg",\n  "nightly",\n]\n', 1),
        ("b: target table over lines", ".cargo/config.toml", "[target.'cfg(all())']\nrustflags = [\n  '--cfg',\n  'curve25519_dalek_backend=\"simd\"',\n]\n", 1),
        ("b: YAML list", wf, "        with:\n          flags:\n            - --cfg\n            - nightly\n", 1),
        ("b: heredoc writing a config", wf, "        run: |\n          cat > .cargo/config.toml <<EOF\n          [build]\n          rustflags = [\"--cfg\",\n            \"nightly\"]\n          EOF\n", 1),
        ("c: escaped quotes in a JSON string", "package.json", '{"scripts": {"b": "cargo build --config \\"build.rustflags=[\\\\\\"--cfg\\\\\\",\\\\\\"nightly\\\\\\"]\\""}}', 1),
        ("d: legacy rust-toolchain nightly", "rust-toolchain", "nightly-2026-11-01\n", 1),
        ("d: legacy rust-toolchain stable", "rust-toolchain", "stable\n", 1),
        ("d: legacy rust-toolchain pinned", "rust-toolchain", "1.99.1\n", 0),
        ("d: legacy rust-toolchain TOML nightly", "rust-toolchain", '[toolchain]\nchannel = "nightly"\n', 2),
        ("e: rustup default", "scripts/b.sh", "rustup default nightly\n", 1),
        ("e: rustup override", "Makefile", "\trustup override set nightly\n", 1),
        ("e: rustup run", "justfile", "build:\n    rustup run beta cargo build\n", 1),
        ("e: rustup toolchain install", ".github/actions/setup/action.yml", "      run: rustup toolchain install nightly\n", 1),
        ("f: composite action", ".github/actions/setup/action.yml", "    env:\n      RUSTC_BOOTSTRAP: 1\n", 1),
        ("f: env file", "deploy/.env", "RUSTFLAGS=--cfg nightly\n", 1),
        ("f: env file at the root", ".env", "RUSTC_BOOTSTRAP=1\n", 1),
        ("f: script outside scripts/", "src-tauri/scripts/b.sh", "cargo +nightly build\n", 1),
        ("nit: flags from an expression", wf, "      RUSTFLAGS: ${{ vars.RUSTFLAGS }}\n", 1),
        # Review round 2.
        ("TOML comment between the tokens", ".cargo/config.toml", '[build]\nrustflags = [\n  "--cfg", # needed for x\n  "nightly",\n]\n', 1),
        ("rustup install with options first", "scripts/b.sh", "rustup toolchain install --profile minimal nightly\n", 1),
        ("rustup default quoted", "scripts/b.sh", 'rustup default "nightly"\n', 1),
        ("rustup default pinned with a comment", "scripts/b.sh", "rustup default 1.99.1 # not nightly\n", 0),
        ("expression after literal flags", wf, '      RUSTFLAGS: "-D warnings ${{ vars.EXTRA }}"\n', 1),
        ("encoded flags from an expression", wf, "      CARGO_ENCODED_RUSTFLAGS: ${{ env.X }}\n", 1),
        # Signals shared with citrate-comms#73.
        ("RUSTC override", wf, "      RUSTC: /opt/rustc-nightly/bin/rustc\n", 1),
        ("rustc wrapper", "scripts/b.sh", "export RUSTC_WRAPPER=/usr/local/bin/w\n", 1),
        ("cargo build rustc", ".github/actions/a/action.yml", "    env:\n      CARGO_BUILD_RUSTC: x\n", 1),
        ("[build] rustc in config", ".cargo/config.toml", '[build]\nrustc = "/opt/x/rustc"\n', 1),
        ("[build] rustc-wrapper in config", ".cargo/config.toml", '[build]\nrustc-wrapper = "sccache"\n', 1),
        ("cargo +1.N.M-nightly", "scripts/b.sh", "cargo +1.99.0-nightly build\n", 1),
        ("build.rs emits cfg nightly", "crate/build.rs", 'fn main() { println!("cargo:rustc-cfg=nightly"); }\n', 2),
        ("build.rs names nightly", "crate/build.rs", 'fn main() { let c = "night"; println!("cargo:rustc-cfg={}ly", c); let _ = "nightly"; }\n', 1),
        ("build.rs without it", "crate/build.rs", 'fn main() { println!("cargo:rerun-if-changed=build.rs"); }\n', 0),
        # citrate-chain: the nightly fuzz harness and its probe, allowed only with the serial
        # backend forced for the whole workflow (review of #505 and #507).
        ("fuzz: workflow env serial", FUZZ, "env:\n  RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - uses: a@b\n        with:\n          toolchain: nightly\n      - run: cargo +nightly fuzz run t\n", 0),
        ("fuzz: workflow env serial, quoted form", FUZZ, 'env:\n  RUSTFLAGS: "--cfg curve25519_dalek_backend=\\"serial\\""\njobs:\n  f:\n    steps:\n      - run: cargo +nightly build\n', 0),
        ("fuzz: step override keeps serial with sancov", FUZZ, "env:\n  RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - uses: a@b\n        with:\n          toolchain: nightly\n      - run: cargo +nightly fuzz run t\n        env:\n          RUSTFLAGS: \"--cfg curve25519_dalek_backend=\\\"serial\\\" -Cpasses=sancov-module\"\n", 0),
        ("fuzz: serial only at step level is not enough", FUZZ, "jobs:\n  f:\n    steps:\n      - run: cargo +nightly fuzz run t\n        env:\n          RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\n", 1),
        ("fuzz: no RUSTFLAGS at all", FUZZ, "jobs:\n  f:\n    steps:\n      - run: cargo +nightly fuzz run x\n", 1),
        ("fuzz: a job RUSTFLAGS without serial", FUZZ, "env:\n  RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - uses: a@b\n        with:\n          toolchain: nightly\n      - run: cargo +nightly fuzz run t\n    env:\n      RUSTFLAGS: -Cpasses=sancov-module\n", 1),
        ("fuzz: a shell RUSTFLAGS without serial", FUZZ, "env:\n  RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - uses: a@b\n        with:\n          toolchain: nightly\n      - run: cargo +nightly fuzz run t\n      - run: RUSTFLAGS=-Copt-level=3 cargo +nightly test\n", 1),
        ("fuzz: export RUSTFLAGS without serial", FUZZ, "env:\n  RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - uses: a@b\n        with:\n          toolchain: nightly\n      - run: cargo +nightly fuzz run t\n      - run: export RUSTFLAGS='-C opt-level=3' && cargo test\n", 1),
        ("fuzz: unset RUSTFLAGS", FUZZ, "env:\n  RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - uses: a@b\n        with:\n          toolchain: nightly\n      - run: cargo +nightly fuzz run t\n      - run: unset RUSTFLAGS; cargo +nightly test\n", 1),
        ("fuzz: env -u RUSTFLAGS", FUZZ, "env:\n  RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - uses: a@b\n        with:\n          toolchain: nightly\n      - run: cargo +nightly fuzz run t\n      - run: env -u RUSTFLAGS cargo +nightly test\n", 1),
        ("fuzz: GITHUB_ENV RUSTUP_TOOLCHAIN", FUZZ, "env:\n  RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - uses: a@b\n        with:\n          toolchain: nightly\n      - run: cargo +nightly fuzz run t\n      - run: echo RUSTUP_TOOLCHAIN=nightly >> $GITHUB_ENV\n", 1),
        ("fuzz: GITHUB_ENV RUSTFLAGS quoted", FUZZ, "env:\n  RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - uses: a@b\n        with:\n          toolchain: nightly\n      - run: cargo +nightly fuzz run t\n      - run: echo 'RUSTFLAGS=--cfg=curve25519_dalek_backend=serial' >> \"$GITHUB_ENV\"\n", 1),
        ("fuzz: matrix toolchain is covered by the workflow env", FUZZ, "env:\n  RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - uses: a@b\n        with:\n          toolchain: nightly\n      - run: cargo +nightly fuzz run t\n  m:\n    strategy:\n      matrix:\n        tc: [nightly]\n    steps:\n      - run: cd fuzz && cargo +${{ matrix.tc }} test\n", 0),
        ("fuzz: matrix toolchain without the workflow env", FUZZ, "jobs:\n  m:\n    strategy:\n      matrix:\n        tc: [nightly]\n    steps:\n      - run: cd fuzz && cargo +${{ matrix.tc }} test\n", 1),
        ("fuzz: shell variable toolchain without the workflow env", FUZZ, "jobs:\n  s:\n    steps:\n      - run: TC=nightly; cargo +$TC test\n", 1),
        ("fuzz: a commented-out workflow env does not count", FUZZ, "# env:\n#   RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  f:\n    steps:\n      - run: cargo +nightly build\n", 1),
        ("fuzz: other refusals still apply", FUZZ, "env:\n  RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - uses: a@b\n        with:\n          toolchain: nightly\n      - run: cargo +nightly fuzz run t\n          RUSTC_BOOTSTRAP: 1\n", 1),
        ("fuzz: the simd backend is still refused", FUZZ, "env:\n  RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  fuzz:\n    runs-on: x\n    steps:\n      - uses: a@b\n        with:\n          toolchain: nightly\n      - run: cargo +nightly fuzz run t\n        env:\n          RUSTFLAGS: \"--cfg curve25519_dalek_backend=\\\"simd\\\"\"\n", 2),
        ("fuzz manifest command with serial", "fuzz/Cargo.toml", "# Run: `RUSTFLAGS='--cfg curve25519_dalek_backend=\"serial\"' cargo +nightly fuzz run x`\n", 0),
        ("fuzz manifest command without serial", "fuzz/Cargo.toml", "# Run: `cargo +nightly fuzz run x -- -runs=1`\n", 1),
        ("fuzz probe workflow with serial", PROBE_FUZZ_WF, "env:\n  RUSTUP_TOOLCHAIN: nightly\n  RUSTFLAGS: --cfg=curve25519_dalek_backend=serial\njobs:\n  f:\n    steps:\n      - run: python3 probe.py --serial\n", 0),
        ("fuzz probe workflow without serial", PROBE_FUZZ_WF, "env:\n  RUSTUP_TOOLCHAIN: nightly\njobs:\n  f:\n    steps:\n      - run: python3 probe.py\n", 1),
        ("the root probe workflow may not use nightly", PROBE_WF, "          toolchain: nightly\n", 2),
        ("nightly outside the fuzz workflow", ".github/workflows/rust-ci.yml", "          toolchain: nightly\n", 2),
    ]
    scan_cases = [
        (".github/workflows/rust-ci.yml", True), ("scripts/build-release.sh", True),
        ("scripts/build-component.test.mjs", False), (SELF, False), (PROBE, False), ("release/components.json", True),
        ("src-tauri/Cargo.toml", True), ("kit/.cargo/config.toml", True), ("rust-toolchain", True),
        ("src-tauri/build.rs", True), ("Dockerfile", True), ("deploy/x.sh", True),
        ("src-tauri/src/lib.rs", False), ("scripts/fixtures/x.sh", False), ("src-tauri/src/a_tests.rs", False),
        # f: paths that can drive a build outside scripts/ and the workflows.
        (".github/actions/setup/action.yml", True), ("Makefile", True), ("justfile", True),
        ("src-tauri/scripts/build-sidecar.sh", True), ("templates/scripts/verify-templates.sh", True),
        (".env", True), ("deploy/prod.env", True), (".envrc", True), ("kit/x.mk", True),
    ]
    multi = {"Cargo.lock": _lock(*base), "fuzz/Cargo.lock": _lock(("serde", "1.0.0", []))}
    multi_cases = [
        ("4.x in one lock, none in another", multi, ok_day, 0),
        ("5.0.0 in the fuzz lock", {**multi, "fuzz/Cargo.lock": _lock(("curve25519-dalek", "5.0.0", []))}, ok_day, 1),
        ("stale across every lock", {"Cargo.lock": _lock(("curve25519-dalek", "5.1.0", []))}, ok_day, 1),
        ("expired once, not per lock", {"a": _lock(*base), "b": _lock(*base)}, EXPIRES + timedelta(days=1), 1),
    ]
    tree_cases = [
        ("git failed", None, 1),
        ("blind list", ["README.md"], 1),
    ]
    bad = []
    for name, lock, day, want in lock_cases:
        got = len(check_lock(lock, day))
        if got != want:
            bad.append(f"lock {name}: expected {want} failure(s), got {got}")
    for name, path, text, want in text_cases:
        got = len(check_text(path, text))
        if got != want:
            bad.append(f"text {name}: expected {want} failure(s), got {got}")
    for name, locks, day, want in multi_cases:
        got = len(check_locks(locks, day))
        if got != want:
            bad.append(f"locks {name}: expected {want} failure(s), got {got}")
    for path, want in scan_cases:
        if scanned(path) != want:
            bad.append(f"scanned({path}) should be {want}")
    for name, files, want in tree_cases:
        got = len(check_tree(Path("."), files))
        if got != want:
            bad.append(f"tree {name}: expected {want} failure(s), got {got}")
    # g: a scanned file that is not UTF-8 fails; it is never skipped.
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / ".github/workflows").mkdir(parents=True)
        for f in MUST_SEE:
            (root / f).parent.mkdir(parents=True, exist_ok=True)
            (root / f).write_text("")
        (root / ".github/workflows/rust-ci.yml").write_bytes(b"# caf\xe9\nenv:\n  RUSTC_BOOTSTRAP: 1\n")
        got = check_tree(root, list(MUST_SEE))
        if not any("not UTF-8" in e for e in got):
            bad.append(f"tree g: a Latin-1 workflow should fail as not UTF-8, got {got}")
    if bad:
        print("self-test FAILED:", *bad, sep="\n  ")
        sys.exit(1)
    print(f"self-test: {len(lock_cases) + len(multi_cases) + len(text_cases) + len(scan_cases) + len(tree_cases) + 1} cases pass")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", action="append", default=None, help="repeatable; default: every lock in LOCKS")
    ap.add_argument("--root", default=".")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return
    root = Path(args.root)
    locks = {}
    for name in args.lock or LOCKS:
        with open(root / name, "rb") as f:
            locks[name] = tomllib.load(f)
    errors = check_locks(locks, date.today()) + check_tree(root, tracked(root))
    if errors:
        print(f"{ADVISORY} ignore check failed:", *errors, sep="\n  ")
        sys.exit(1)
    print(
        f"{ADVISORY}: curve25519-dalek < 5.1.0 only on the 4.x line, no build setting "
        f"compiles its AVX-512 backend; ignore expires {EXPIRES}"
    )


if __name__ == "__main__":
    main()
