#!/usr/bin/env python3
"""RUSTSEC-2026-0620 semantic probe: build curve25519-dalek 4.x as this job would, and look.

check_dalek_avx512.py reads the build files for settings that could compile the AVX-512 (IFMA)
backend of curve25519-dalek 4.x. This probe does not depend on reading them: it builds every
curve25519-dalek below 5.1.0 in Cargo.lock with the repo's own toolchain, .cargo config and
the job's environment (RUSTFLAGS and friends are inherited, not set), then fails if
(the same signals as citrate-comms#73's check_dalek_build.py; keep them in step)

1. the build script reported cfg(nightly), or a backend other than serial, fiat or simd, in
   cargo's JSON build-script-executed message;
2. the compiled rlib carries AVX-512 IFMA code: a vpmadd52luq/vpmadd52huq instruction
   (objdump -d) or an ifma symbol (nm -C);
3. the probe is blind: no build-script message or rlib, no objdump or nm, a target that is not
   x86_64, or the control fails (the default build must show the AVX2 backend's symbols, so an
   empty scan means "absent", not "unread").

It builds the release profile, as the shipped build does, with one change: LTO off. The root
release profile sets lto = true, which makes cargo emit dependency rlibs as LLVM bitcode only
(objdump and nm cannot read them; the probe would be blind). The backend is chosen by cfg at
compile time (build.rs and RUSTFLAGS), which LTO does not touch, and LTO only removes code from
the link, never adds it, so the non-LTO rlib is a superset of what the shipped binary links.

Ported from citrate-core #1045 (scripts/probe-dalek-backend.py). In citrate-chain
.github/workflows/dalek-0620.yml (root) and dalek-0620-fuzz.yml (fuzz) run it, each after its --self-test:

- the root workspace (node, CLI, wallet-core) with the job's dtolnay `stable` install, which
  rust-toolchain.toml (1.96.0) overrides; that is the toolchain every shipped build uses;
- the fuzz workspace (`--dir fuzz --serial`) on nightly with the serial backend forced, as
  fuzz.yml builds it. Under --serial, cfg(nightly) is expected; the backend must be serial,
  there must be no IFMA code, and the control is the serial backend's own symbols.

core/federated is not probed: it needs the private citrate-fed-types git dependency, and it
builds under the same root rust-toolchain.toml and .cargo/config.toml as the root workspace.

--self-test builds the same crate with RUSTC_BOOTSTRAP=1 and RUSTFLAGS=--cfg=nightly and fails
unless the probe detects the backend.

Usage: probe_dalek_backend.py [--self-test] [--dir DIR] [--serial] [--target TRIPLE] [--target-dir DIR]
"""
import argparse
import json
import os
import platform
import shutil
import re
import subprocess
import sys
from pathlib import Path

ADVISORY = "RUSTSEC-2026-0620"
FIXED = (5, 1, 0)
IFMA = re.compile(r"ifma", re.IGNORECASE)
IFMA_INSN = re.compile(r"\bvpmadd52[lh]uq\b")
AVX2 = re.compile(r"avx2")
SERIAL_SYM = re.compile(r"backend::serial::")
OK_BACKENDS = {"serial", "fiat", "simd"}
PROFILE = ["--release", "--config", "profile.release.lto=false"]


def vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split("-")[0].split("+")[0].split(".")[:3])


def old_versions(lock_path: Path) -> list[str]:
    # Cargo.lock writes each package as name = "..." then version = "..."; no TOML parser needed.
    text = lock_path.read_text(encoding="utf-8")
    found = re.findall(r'^name = "curve25519-dalek"\nversion = "([^"]+)"$', text, re.MULTILINE)
    return sorted({v for v in found if vtuple(v) < FIXED})


def probe(version: str, target_dir: Path, env: dict, triple: str | None = None, cwd: Path = Path("."),
          serial: bool = False) -> list[str]:
    """Build curve25519-dalek@version and return the findings (empty = backend not compiled)."""
    cmd = ["cargo", "build", "--locked", *PROFILE, "-p", f"curve25519-dalek@{version}", "--message-format=json"]
    if triple:
        cmd += ["--target", triple]
    r = subprocess.run(cmd, env={**env, "CARGO_TARGET_DIR": str(target_dir.resolve())}, capture_output=True, text=True, cwd=cwd)
    if r.returncode != 0:
        return [f"curve25519-dalek {version}: the probe build failed:\n{r.stderr[-2000:]}"]
    rlib = None
    cfgs = None
    for line in r.stdout.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if f"curve25519-dalek@{version}" not in m.get("package_id", "") and f"curve25519-dalek#{version}" not in m.get("package_id", ""):
            continue
        if m.get("reason") == "compiler-artifact" and m.get("target", {}).get("name") == "curve25519_dalek":
            rlib = next((f for f in m.get("filenames", []) if f.endswith(".rlib")), rlib)
        if m.get("reason") == "build-script-executed":
            cfgs = m.get("cfgs")
    findings = []
    if not isinstance(cfgs, list):
        return [f"curve25519-dalek {version}: blind: cargo reported no build-script message for it"]
    if rlib is None:
        return [f"curve25519-dalek {version}: blind: no rlib in the build output"]
    if "nightly" in cfgs and not serial:
        findings.append(f"curve25519-dalek {version}: its build script set cfg(nightly) (a nightly compiler)")
    backends = {m.group(1) for c in cfgs if (m := re.fullmatch(r'curve25519_dalek_backend="?([a-z0-9_]+)"?', c))}
    if serial and backends != {"serial"}:
        findings.append(f"curve25519-dalek {version}: backend cfg {sorted(backends) or 'missing'} is not serial on the nightly build")
    elif not backends or not backends <= OK_BACKENDS:
        findings.append(f"curve25519-dalek {version}: backend cfg {sorted(backends) or 'missing'} is not one of {sorted(OK_BACKENDS)}")
    dis = subprocess.run(["objdump", "-d", rlib], capture_output=True, text=True)
    if dis.returncode != 0:
        return findings + [f"curve25519-dalek {version}: blind: objdump could not read {rlib}: {dis.stderr[-300:]}"]
    if IFMA_INSN.search(dis.stdout):
        findings.append(f"curve25519-dalek {version}: AVX-512 IFMA instructions (vpmadd52*) in {Path(rlib).name}")
    nm = subprocess.run(["nm", "-C", rlib], capture_output=True, text=True)
    if nm.returncode != 0:
        return findings + [f"curve25519-dalek {version}: blind: nm could not read {rlib}: {nm.stderr[-300:]}"]
    hits = sorted({l.split()[-1] for l in nm.stdout.splitlines() if IFMA.search(l)})
    if hits:
        findings.append(f"curve25519-dalek {version}: {len(hits)} AVX-512 IFMA symbol(s) in {Path(rlib).name}, e.g. {hits[0]}")
    if serial:
        if not SERIAL_SYM.search(nm.stdout):
            findings.append(f"curve25519-dalek {version}: control failed: no serial backend symbols, so the scan may be blind")
    elif not AVX2.search(nm.stdout):
        findings.append(f"curve25519-dalek {version}: control failed: no AVX2 backend symbols, so the scan may be blind")
    return findings


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--dir", default=".", help="the cargo workspace to probe (its Cargo.lock is read)")
    ap.add_argument("--serial", action="store_true",
                    help="the nightly build with --cfg curve25519_dalek_backend=\"serial\" (the fuzz harness)")
    ap.add_argument("--target", default=None, help="target triple (default: the host)")
    ap.add_argument("--target-dir", default="target/dalek-probe")
    args = ap.parse_args()
    arch = args.target.split("-")[0] if args.target else platform.machine()
    if arch not in ("x86_64", "AMD64"):
        print(f"{ADVISORY} probe: blind: must probe an x86_64 target (AVX-512 is x86_64 only), not {arch}")
        sys.exit(1)
    for tool in ("cargo", "objdump", "nm"):
        if shutil.which(tool) is None:
            print(f"{ADVISORY} probe: blind: {tool} not found")
            sys.exit(1)
    cwd = Path(args.dir)
    lock = cwd / "Cargo.lock"
    versions = old_versions(lock)
    if not versions:
        print(f"{ADVISORY} probe: no curve25519-dalek below 5.1.0 in {lock}: the acceptance is stale, remove it")
        sys.exit(1)
    rustc = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, cwd=cwd)
    print(f"{ADVISORY} probe in {cwd}: " + " ".join(l for l in rustc.stdout.splitlines() if l.startswith(("rustc ", "host:"))))
    if args.serial and 'curve25519_dalek_backend="serial"' not in os.environ.get("RUSTFLAGS", "").replace("\\", ""):
        print(f"{ADVISORY} probe: --serial needs RUSTFLAGS to force --cfg curve25519_dalek_backend=\"serial\"")
        sys.exit(1)
    target = Path(args.target_dir)
    if args.self_test:
        if args.serial:
            # The nightly build without the serial override must show the backend.
            flags = re.sub(r"""--cfg[\s=]+["']?curve25519_dalek_backend=\\?["']?serial\\?["']?""", "",
                           os.environ.get("RUSTFLAGS", "")).strip()
            env = {**os.environ, "RUSTFLAGS": flags}
        else:
            env = {**os.environ, "RUSTC_BOOTSTRAP": "1", "RUSTFLAGS": (os.environ.get("RUSTFLAGS", "") + " --cfg=nightly").strip()}
        missed = {}
        for v in versions:
            found = probe(v, target / "self-test", env, args.target, cwd)
            if not any("IFMA" in f and "control" not in f for f in found):
                missed[v] = found
        if missed:
            print(f"{ADVISORY} probe self-test FAILED: the forced backend was not detected:",
                  *(f"{v}: {f}" for v, fs in missed.items() for f in (fs or ["no findings"])), sep="\n  ")
            sys.exit(1)
        print(f"{ADVISORY} probe self-test: the forced AVX-512 backend is detected ({', '.join(versions)})")
        return
    findings = [f for v in versions for f in probe(v, target / "job", dict(os.environ), args.target, cwd, args.serial)]
    if findings:
        print(f"{ADVISORY} probe failed:", *findings, sep="\n  ")
        sys.exit(1)
    tail = "the serial backend only (cfg(nightly) is expected on this nightly build)" if args.serial \
        else "no AVX-512 IFMA backend and no nightly cfg"
    print(f"{ADVISORY} probe: curve25519-dalek {', '.join(versions)} built with this job's toolchain, config and "
          f"environment{' for ' + args.target if args.target else ''} has {tail}")


if __name__ == "__main__":
    main()
