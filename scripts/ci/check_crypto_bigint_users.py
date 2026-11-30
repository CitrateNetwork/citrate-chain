#!/usr/bin/env python3
"""Keep the RUSTSEC-2026-0387 audit ignore honest (crypto-bigint < 0.7.6).

The advisory is fixed only in crypto-bigint 0.7.6. Here it comes in through
elliptic-curve 0.13 (the k256 / p256 / p384 0.13 line), and no 0.13.x release
accepts crypto-bigint 0.7, so the lockfile cannot move it. The audit step
ignores the advisory, and this check fails CI when the reason for that ignore
stops being true, in ANY tracked Cargo.lock (not only the root one):

1. a crate other than elliptic-curve 0.13.x depends on a crypto-bigint below
   0.7.6 (the ignore does not cover a new user);
2. no crypto-bigint below 0.7.6 is left in any tracked Cargo.lock (the ignore
   is stale: delete it, and this check with it);
3. today is after EXPIRES (decide again; do not renew by reflex).

EXPIRES is the owner-approved window (2027-01-31): the upstream curve stack
(alloy / revm / openmls) does not move to the patched line before then.

Usage: check_crypto_bigint_users.py [--lock PATH]... [--self-test]
       (no --lock: every Cargo.lock tracked by git in this repository)
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from datetime import date, timedelta

ADVISORY = "RUSTSEC-2026-0387"
EXPIRES = date(2027, 1, 31)
FIXED = (0, 7, 6)
ALLOWED_USER = "elliptic-curve"
ALLOWED_USER_LINE = (0, 13)


def vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split("-")[0].split("+")[0].split(".")[:3])


def lock_users(lock: dict) -> tuple[list[str], bool]:
    """For one parsed Cargo.lock: (uncovered users, any crypto-bigint < FIXED)."""
    pkgs = lock.get("package", [])
    versions = [p["version"] for p in pkgs if p.get("name") == "crypto-bigint"]
    old = {v for v in versions if vtuple(v) < FIXED}
    errors = []
    if not old:
        return errors, False
    for p in pkgs:
        for dep in p.get("dependencies", []):
            parts = dep.split()
            if parts[0] != "crypto-bigint":
                continue
            # A bare name means the lock holds exactly one crypto-bigint.
            dv = parts[1] if len(parts) > 1 else (versions[0] if len(versions) == 1 else None)
            if dv is not None and dv not in old:
                continue
            ok = p["name"] == ALLOWED_USER and vtuple(p["version"])[:2] == ALLOWED_USER_LINE
            if not ok:
                errors.append(
                    f"{p['name']} {p['version']} -> crypto-bigint {dv or '?'}: "
                    f"not covered by the {ADVISORY} ignore"
                )
    return errors, True


def check_all(locks: dict[str, dict], today: date) -> list[str]:
    """Return the failures across every lockfile (path -> parsed lock); empty = pass."""
    errors = []
    if today > EXPIRES:
        errors.append(f"the {ADVISORY} ignore expired on {EXPIRES}: decide again")
    any_old = False
    for path, lock in locks.items():
        users, has_old = lock_users(lock)
        any_old |= has_old
        errors.extend(f"{path}: {u}" for u in users)
    if not any_old:
        errors.append(
            f"no crypto-bigint below {'.'.join(map(str, FIXED))} in any tracked Cargo.lock: "
            f"the {ADVISORY} ignore is stale, remove it and this check"
        )
    return errors


def check(lock: dict, today: date) -> list[str]:
    """Single-lockfile form of check_all."""
    return check_all({"Cargo.lock": lock}, today)


def tracked_lockfiles(start: str = ".") -> tuple[str, list[str]]:
    """(repo root, every Cargo.lock git tracks, relative to the root). Fails closed."""
    root = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], cwd=start,
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", "Cargo.lock", "*/Cargo.lock"], cwd=root,
        check=True, capture_output=True, text=True,
    ).stdout
    paths = sorted(p for p in out.split("\0") if p)
    if not paths:
        sys.exit(f"{ADVISORY} ignore check: no tracked Cargo.lock under {root}")
    return root, paths


def load(paths: list[str], root: str = ".") -> dict[str, dict]:
    locks = {}
    for p in paths:
        with open(os.path.join(root, p), "rb") as f:
            locks[p] = tomllib.load(f)
    return locks



# --- secret-key paths ------------------------------------------------------------------------
#
# The ignore above covers crypto-bigint 0.5 code that runs on PUBLIC inputs (signature
# verification, public-key recovery, point parsing). Secret-key operations (loading or
# generating a key, signing, ECDH, BIP32 derivation) run on libsecp256k1 (the `secp256k1`
# crate), not on k256. This check fails when non-test Rust code names a k256 secret-key API,
# so a new secret path cannot quietly rely on the ignore. Test code is exempt: tests use k256
# as the differential oracle for libsecp256k1.

SECRET_API = [
    (re.compile(r"\bk256\s*::\s*(ecdsa|schnorr)\s*::\s*SigningKey\b"), "k256 SigningKey"),
    (re.compile(r"\bk256\s*::\s*(elliptic_curve\s*::\s*)?(SecretKey|NonZeroScalar)\b"),
     "k256 SecretKey/NonZeroScalar"),
    (re.compile(r"\bk256\s*::\s*(elliptic_curve\s*::\s*)?ecdh\b"), "k256 ecdh"),
    (re.compile(r"\buse\s+(::\s*)?k256\s*::\s*(ecdsa|schnorr)\s*::\s*\{[^;]*\bSigningKey\b"),
     "k256 SigningKey"),
    (re.compile(r"\buse\s+(::\s*)?k256\s*::\s*\{[^;]*\b(SecretKey|NonZeroScalar|ecdh|SigningKey)\b"),
     "k256 secret-key import"),
    # Glob imports bring the secret-key types in without naming them: `k256::*`,
    # `k256::ecdsa::*`, `k256::schnorr::*`, `k256::elliptic_curve::*`, also inside a group.
    (re.compile(r"\buse\s+(::\s*)?k256\s*::\s*((ecdsa|schnorr|elliptic_curve)\s*::\s*)?\*"),
     "k256 glob import"),
    (re.compile(r"\buse\s+(::\s*)?k256\s*::\s*\{([^;]*[{,])?\s*((ecdsa|schnorr|elliptic_curve)\s*::\s*)?\*"),
     "k256 glob import"),
    # A crate alias hides every k256 path from the patterns above.
    (re.compile(r"\b(use|extern\s+crate)\s+(::\s*)?k256\s+as\s+\w+"), "k256 crate alias"),
    # Generic secret-key types over the k256 curve (`elliptic_curve::SecretKey<Secp256k1>`).
    (re.compile(r"\b(SigningKey|SecretKey|NonZeroScalar)\s*(::\s*)?<\s*(::\s*)?(k256\s*::\s*)?Secp256k1\s*>"),
     "k256 generic secret key"),
    (re.compile(r"\bbip32\s*::\s*XPrv\b|\buse\s+bip32\s*::\s*\{[^;]*\bXPrv\b"),
     "bip32 XPrv (the k256 backend)"),
]

# A k256 module imported by name (`use k256::ecdsa;`, `use k256::{ecdsa, PublicKey};`,
# `use k256::ecdsa as e;`, `use k256::ecdsa::{self, ..}`, `use k256::ecdsa::{self as e}`) and
# then a secret-key type reached through a module path (`ecdsa::SigningKey`). libsecp256k1's
# own `secp256k1::SecretKey` is not a hit. Also a curve alias (`use k256::Secp256k1 as C;`)
# used in a generic secret-key type (`SecretKey<C>`, `SecretKey::<C>`).
# Limit: this is a per-file text scan. A re-export (`pub use k256::ecdsa::SigningKey;`) is
# flagged in the re-exporting file, not where `crate::m::SigningKey` is used.
SECRET_API_MODULE = [
    (re.compile(r"\buse\s+(::\s*)?k256\s*::\s*(ecdsa|schnorr|elliptic_curve)\s*(as\s+\w+\s*)?;"
                r"|\buse\s+(::\s*)?k256\s*::\s*\{[^;]*\b(ecdsa|schnorr|elliptic_curve)\b\s*(as\s+\w+\s*)?[,}]"
                r"|\buse\s+(::\s*)?k256\s*::\s*(\{[^;]*\b)?(ecdsa|schnorr|elliptic_curve)\s*::\s*\{[^;]*\bself\b"),
     re.compile(r"\b(?!secp256k1\b)\w+\s*::\s*(SigningKey|SecretKey|NonZeroScalar)\b"),
     "k256 secret key through a module import"),
    (re.compile(r"\buse\s+(::\s*)?k256\s*::\s*(\{[^;]*\b)?Secp256k1\s+as\s+\w+"),
     re.compile(r"\b(SigningKey|SecretKey|NonZeroScalar)\s*(::\s*)?<\s*\w+\s*>"),
     "k256 generic secret key through a curve alias"),
]


def blank_comments_and_strings(src: str) -> str:
    """Return `src` with comments and string/char literal contents replaced by spaces
    (newlines kept), so braces and names inside them are not seen as code."""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif c == "/" and nxt == "*":
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            out.append("".join(ch if ch == "\n" else " " for ch in src[i:j]))
            i = j
        elif c == "r" and re.match(r'r#*"', src[i:i + 300]) and not (i and (src[i - 1].isalnum() or src[i - 1] == "_")):
            hashes = re.match(r'r(#*)"', src[i:]).group(1)
            end = src.find('"' + hashes, i + 2 + len(hashes))
            end = n if end < 0 else end + 1 + len(hashes)
            out.append("".join(ch if ch == "\n" else " " for ch in src[i:end]))
            i = end
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
            out.append("".join(ch if ch == "\n" else " " for ch in src[i:j]))
            i = j
        elif c == "'" and re.match(r"'(\\.[^']*|[^'\\])'", src[i:i + 12]):
            m = re.match(r"'(\\.[^']*|[^'\\])'", src[i:i + 12])
            out.append(" " * len(m.group(0)))
            i += len(m.group(0))
        else:
            out.append(c)
            i += 1
    return "".join(out)


_CFG_TEST = re.compile(r"^[ \t]*#\[cfg\((test|all\(test\b[^\]]*)\)\][ \t]*$", re.M)


def strip_test_items(code: str) -> str:
    """Drop every `#[cfg(test)]` item (a `mod x;` declaration or a braced item) from code
    that already went through `blank_comments_and_strings`."""
    out, pos = [], 0
    for m in _CFG_TEST.finditer(code):
        if m.start() < pos:
            continue
        out.append(code[pos:m.start()])
        j = m.end()
        # Skip further attributes on the same item, then find where the item ends.
        while True:
            k = re.match(r"\s*#\[[^\]]*\]", code[j:])
            if not k:
                break
            j += k.end()
        semi, brace = code.find(";", j), code.find("{", j)
        if brace < 0 or (0 <= semi < brace):
            pos = (semi + 1) if semi >= 0 else len(code)
            continue
        depth, k = 0, brace
        while k < len(code):
            if code[k] == "{":
                depth += 1
            elif code[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        pos = k + 1
    out.append(code[pos:])
    return "".join(out)


def is_test_path(path: str) -> bool:
    parts = path.replace("\\", "/").split("/")
    name = parts[-1]
    return (
        any(p in ("tests", "benches", "examples", "fuzz", "fixtures") for p in parts[:-1])
        or name in ("tests.rs", "test.rs")
        or name.endswith("_tests.rs")
        or name.endswith("_test.rs")
    )


def secret_api_hits(src: str) -> list[str]:
    code = strip_test_items(blank_comments_and_strings(src))
    hits = {label for rx, label in SECRET_API if rx.search(code)}
    hits |= {label for imp, use, label in SECRET_API_MODULE if imp.search(code) and use.search(code)}
    return sorted(hits)


def check_secret_paths(files: dict[str, str], pending: dict[str, str]) -> list[str]:
    """files: path -> Rust source. pending: path -> why it is not migrated yet. Fails on a
    secret-key k256 API in non-test code outside `pending`, and on a `pending` entry that no
    longer uses one (the list must shrink as files move, never rot)."""
    errors = []
    for path in sorted(files):
        if is_test_path(path):
            continue
        hits = secret_api_hits(files[path])
        if hits and path not in pending:
            errors.append(
                f"{path}: {', '.join(hits)} in non-test code; secret-key operations run on "
                f"libsecp256k1 (the `secp256k1` crate), not k256"
            )
        if not hits and path in pending:
            errors.append(f"{path}: listed as a pending secret path but no longer uses one: "
                          f"remove it from SECRET_PATH_PENDING")
    for path in sorted(set(pending) - set(files)):
        errors.append(f"{path}: listed in SECRET_PATH_PENDING but not tracked: remove it")
    return errors


def tracked_rust_sources(root: str) -> dict[str, str]:
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.rs"], cwd=root,
        check=True, capture_output=True, text=True,
    ).stdout
    files = {}
    for p in sorted(x for x in out.split("\0") if x):
        with open(os.path.join(root, p), encoding="utf-8", errors="replace") as f:
            files[p] = f.read()
    return files


def secret_path_self_test() -> list[str]:
    signing = "use k256::ecdsa::SigningKey;\nfn f() { let _k = SigningKey::random(&mut OsRng); }\n"
    grouped = "use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};\n"
    ecdh = "use k256::ecdh::diffie_hellman;\n"
    nested = "use k256::{elliptic_curve::sec1::ToEncodedPoint, PublicKey, SecretKey};\n"
    verify = "use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};\nfn v() {}\n"
    in_test = "fn ok() {}\n#[cfg(test)]\nmod tests {\n    use k256::ecdsa::SigningKey;\n    fn t() { let s = \"}\"; }\n}\n"
    in_test_decl = "#[cfg(test)]\n#[path = \"x_vectors.rs\"]\nmod vectors;\nfn ok() {}\n"
    in_comment = "// k256::ecdsa::SigningKey used to live here\n/* use k256::SecretKey; */\nfn ok() {}\n"
    in_string = "const S: &str = \"k256::ecdsa::SigningKey\";\nconst R: &str = r#\"k256::SecretKey\"#;\n"
    after_test = in_test + "fn later() { let _ = k256::ecdsa::SigningKey::random(&mut OsRng); }\n"
    xprv = "fn d() { let _ = bip32::XPrv::derive_from_path(seed, &path); }\n"
    cases = [
        ("signing key in prod code", {"src/a.rs": signing}, {}, 1),
        ("grouped import", {"src/a.rs": grouped}, {}, 1),
        ("ecdh", {"src/a.rs": ecdh}, {}, 1),
        ("nested import", {"src/a.rs": nested}, {}, 1),
        ("bip32 k256 backend", {"src/a.rs": xprv}, {}, 1),
        ("verification only is fine", {"src/a.rs": verify}, {}, 0),
        ("glob import of ecdsa", {"src/a.rs": "use k256::ecdsa::*;\nfn f() { let _k = SigningKey::random(&mut OsRng); }\n"}, {}, 1),
        ("glob import of the crate", {"src/a.rs": "use k256::*;\n"}, {}, 1),
        ("glob import inside a group", {"src/a.rs": "use k256::{ecdsa::*, PublicKey};\n"}, {}, 1),
        ("module import then path", {"src/a.rs": "use k256::ecdsa;\nfn f() { let _k = ecdsa::SigningKey::random(&mut OsRng); }\n"}, {}, 1),
        ("aliased module in a group", {"src/a.rs": "use k256::{ecdsa as e, PublicKey};\nfn f() { let _k = e::SigningKey::random(&mut OsRng); }\n"}, {}, 1),
        ("crate alias", {"src/a.rs": "use k256 as curve;\n"}, {}, 1),
        ("extern crate alias", {"src/a.rs": "extern crate k256 as curve;\n"}, {}, 1),
        ("generic secret key", {"src/a.rs": "fn f(k: elliptic_curve::SecretKey<k256::Secp256k1>) {}\n"}, {}, 1),
        ("schnorr signing key", {"src/a.rs": "fn f() { let _ = k256::schnorr::SigningKey::random(&mut OsRng); }\n"}, {}, 1),
        ("full path through elliptic_curve", {"src/a.rs": "fn f() { let _ = ::k256::elliptic_curve::SecretKey::random(&mut OsRng); }\n"}, {}, 1),
        ("self in a group import", {"src/a.rs": "use k256::ecdsa::{self, VerifyingKey};\nfn f() { let _k = ecdsa::SigningKey::random(&mut OsRng); }\n"}, {}, 1),
        ("self as alias in a group", {"src/a.rs": "use k256::ecdsa::{self as e};\nfn f() { let _k = e::SigningKey::random(&mut OsRng); }\n"}, {}, 1),
        ("self in a nested group", {"src/a.rs": "use k256::{ecdsa::{self, Signature}};\nfn f() { let _k = ecdsa::SigningKey::random(&mut OsRng); }\n"}, {}, 1),
        ("turbofish generic", {"src/a.rs": "fn f() { let _ = elliptic_curve::SecretKey::<k256::Secp256k1>::random(&mut OsRng); }\n"}, {}, 1),
        ("curve alias in a generic", {"src/a.rs": "use k256::Secp256k1 as C;\nfn f() { let _ = elliptic_curve::SecretKey::<C>::random(&mut OsRng); }\n"}, {}, 1),
        ("curve alias, verification only", {"src/a.rs": "use k256::Secp256k1 as C;\nfn v(k: ecdsa::VerifyingKey<C>) {}\n"}, {}, 0),
        ("self import, verification only", {"src/a.rs": "use k256::ecdsa::{self, VerifyingKey};\nfn v(s: ecdsa::Signature) {}\n"}, {}, 0),
        ("module import, verification only", {"src/a.rs": "use k256::ecdsa;\nfn v(s: ecdsa::Signature, k: ecdsa::VerifyingKey) {}\n"}, {}, 0),
        ("glob of a non-secret submodule", {"src/a.rs": "use k256::{elliptic_curve::sec1::*, PublicKey};\n"}, {}, 0),
        ("libsecp256k1 key beside a k256 module import", {"src/a.rs": "use k256::ecdsa;\nfn f(k: &secp256k1::SecretKey, s: ecdsa::Signature) {}\n"}, {}, 0),
        ("cfg(test) module is exempt", {"src/a.rs": in_test}, {}, 0),
        ("cfg(test) mod declaration is exempt", {"src/a.rs": in_test_decl}, {}, 0),
        ("comments are exempt", {"src/a.rs": in_comment}, {}, 0),
        ("strings are exempt", {"src/a.rs": in_string}, {}, 0),
        ("code after a test module is still checked", {"src/a.rs": after_test}, {}, 1),
        ("test files are exempt", {"src/a_tests.rs": signing, "tests/b.rs": signing,
                                   "benches/c.rs": signing}, {}, 0),
        ("pending entry still in use", {"src/a.rs": signing}, {"src/a.rs": "follow-up"}, 0),
        ("pending entry gone clean", {"src/a.rs": verify}, {"src/a.rs": "follow-up"}, 1),
        ("pending entry untracked", {}, {"src/gone.rs": "follow-up"}, 1),
    ]
    bad = []
    for name, files, pending, want in cases:
        got = check_secret_paths(files, pending)
        if len(got) != want:
            bad.append(f"secret paths, {name}: expected {want} failure(s), got {got}")
    return bad

# Non-test files that still hold a secp256k1 secret in k256. They are the tracked follow-up
# (outside the wallet-core / core / comms lane) and expire with the ignore: each must move to
# libsecp256k1 before EXPIRES, and an entry fails once its file is clean.
SECRET_PATH_PENDING = {
    "core/execution/src/crypto/ecdh.rs": "execution ECDH helper",
    "faucet/src/main.rs": "faucet hot key",
    "node/src/host_identity.rs": "node host identity key",
    "node/src/main.rs": "node key handling",
    "tools/citrate-bench/src/signers/mod.rs": "benchmark load-generator signers",
    "tools/citrate-bench/src/tx/legacy.rs": "benchmark load-generator signers",
    "wallet-aa/src/permit.rs": "account-abstraction permit signer",
    "wallet-sdk/src/wasm.rs": "browser (wasm32) SDK signer; libsecp256k1 needs a wasm C toolchain",
}


def _lock(*pkgs: tuple[str, str, list[str]]) -> dict:
    return {"package": [{"name": n, "version": v, "dependencies": d} for n, v, d in pkgs]}


def _lock_text(lock: dict) -> str:
    out = ["version = 3", ""]
    for p in lock["package"]:
        out += ["[[package]]", f'name = "{p["name"]}"', f'version = "{p["version"]}"']
        if p["dependencies"]:
            out.append("dependencies = [" + ", ".join(f'"{d}"' for d in p["dependencies"]) + "]")
        out.append("")
    return "\n".join(out)


def _repo_case(files: dict[str, dict]) -> list[str]:
    """Run discovery + check against a throwaway git repo holding `files`."""
    with tempfile.TemporaryDirectory(prefix="cb0387-selftest-") as d:
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run(["git", "init", "-q", d], check=True, env=env)
        for rel, lock in files.items():
            os.makedirs(os.path.join(d, os.path.dirname(rel)), exist_ok=True)
            with open(os.path.join(d, rel), "w") as f:
                f.write(_lock_text(lock))
        subprocess.run(["git", "add", "-A"], cwd=d, check=True, env=env)
        root, paths = tracked_lockfiles(d)
        return check_all(load(paths, root), EXPIRES)


def self_test() -> None:
    ok_day = EXPIRES
    base = [("crypto-bigint", "0.5.5", []), ("elliptic-curve", "0.13.8", ["crypto-bigint"])]
    rsa_old = [("crypto-bigint", "0.5.5", []), ("rsa", "0.9.8", ["crypto-bigint"])]
    fixed_only = _lock(("crypto-bigint", "0.7.10", []), ("elliptic-curve", "0.14.3", ["crypto-bigint"]))
    no_bigint = _lock(("serde", "1.0.228", []))
    cases = [
        ("allowed user only", _lock(*base), ok_day, 0),
        ("owner window: 2027-01-31 still inside", _lock(*base), date(2027, 1, 31), 0),
        ("owner window: 2027-02-01 expired", _lock(*base), date(2027, 2, 1), 1),
        ("expired", _lock(*base), EXPIRES + timedelta(days=1), 1),
        ("new direct user", _lock(*base, ("rsa", "0.9.8", ["crypto-bigint"])), ok_day, 1),
        ("elliptic-curve 0.14 on old bigint",
         _lock(("crypto-bigint", "0.5.5", []), ("elliptic-curve", "0.14.3", ["crypto-bigint"])), ok_day, 1),
        ("unpatched 0.7.x below the floor",
         _lock(("crypto-bigint", "0.7.5", []), ("rsa", "0.10.0", ["crypto-bigint"])), ok_day, 1),
        ("stale: only fixed bigint", fixed_only, ok_day, 1),
        ("two versions, new user on the fixed one",
         _lock(("crypto-bigint", "0.5.5", []), ("crypto-bigint", "0.7.10", []),
               ("elliptic-curve", "0.13.8", ["crypto-bigint 0.5.5"]),
               ("rsa", "0.10.0", ["crypto-bigint 0.7.10"])), ok_day, 0),
        ("two versions, new user on the old one",
         _lock(("crypto-bigint", "0.5.5", []), ("crypto-bigint", "0.7.10", []),
               ("elliptic-curve", "0.13.8", ["crypto-bigint 0.5.5"]),
               ("rsa", "0.9.8", ["crypto-bigint 0.5.5"])), ok_day, 1),
    ]
    multi = [
        ("every lockfile: new user in a nested lock",
         {"Cargo.lock": _lock(*base), "tools/x/Cargo.lock": _lock(*rsa_old)}, 1),
        ("every lockfile: allowed in all",
         {"Cargo.lock": _lock(*base), "tools/x/Cargo.lock": _lock(*base)}, 0),
        ("stale is repo-wide: old bigint only in a nested lock",
         {"Cargo.lock": no_bigint, "tools/x/Cargo.lock": _lock(*base)}, 0),
        ("stale is repo-wide: no old bigint in any lock",
         {"Cargo.lock": fixed_only, "tools/x/Cargo.lock": no_bigint}, 1),
    ]
    bad = []
    for name, lock, day, want in cases:
        got = len(check(lock, day))
        if got != want:
            bad.append(f"{name}: expected {want} failure(s), got {got}")
    for name, locks, want in multi:
        got = check_all(locks, ok_day)
        if len(got) != want:
            bad.append(f"{name}: expected {want} failure(s), got {got}")
    # End to end: discovery must find a nested tracked lockfile in a real git repo.
    got = _repo_case({"Cargo.lock": _lock(*base), "tools/x/Cargo.lock": _lock(*rsa_old)})
    if len(got) != 1 or not got[0].startswith("tools/x/Cargo.lock:"):
        bad.append(f"git discovery of a nested Cargo.lock: expected 1 failure in tools/x, got {got}")
    secret_bad = secret_path_self_test()
    bad.extend(secret_bad)
    if bad:
        print("self-test FAILED:", *bad, sep="\n  ")
        sys.exit(1)
    print(f"self-test: {len(cases) + len(multi) + 1} lockfile cases + the secret-path cases pass")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", action="append", help="repeatable; default: every tracked Cargo.lock")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return
    sources: dict[str, str] = {}
    if args.lock:
        locks = load(args.lock)
    else:
        root, paths = tracked_lockfiles()
        locks = load(paths, root)
        sources = tracked_rust_sources(root)
    errors = check_all(locks, date.today())
    if not args.lock:
        errors += check_secret_paths(sources, SECRET_PATH_PENDING)
    if errors:
        print(f"{ADVISORY} ignore check failed:", *errors, sep="\n  ")
        sys.exit(1)
    print(f"{ADVISORY}: crypto-bigint < 0.7.6 only via {ALLOWED_USER} 0.13 "
          f"across {len(locks)} lockfile(s); ignore expires {EXPIRES}")
    if not args.lock:
        print(f"secret-key paths: no k256 secret-key API in {len(sources)} tracked Rust file(s) "
              f"outside tests ({len(SECRET_PATH_PENDING)} pending)")


if __name__ == "__main__":
    main()
