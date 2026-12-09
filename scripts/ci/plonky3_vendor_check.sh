#!/usr/bin/env bash
# plonky3_vendor_check.sh: gate for the vendored Plonky3 copy in third_party/plonky3
# (B21, verifier precompile 0x0131).
#
# third_party/plonky3 is in the root Cargo.toml `exclude` list: its crates are path
# dependencies of crates/citrate-stark, not workspace members, so `cargo test
# --workspace` never builds their own (stripped) test targets. Their behaviour is
# covered by crates/citrate-stark's tests, which this script also runs, and their
# bytes are pinned by third_party/plonky3/MANIFEST.sha256.
#
# Checks, in order:
#   1. the vendor script's self-test (the curve matcher and the byte check still bite);
#   2. every vendored file matches MANIFEST.sha256 and the pinned rev in VENDOR.toml;
#   3. no vendored manifest, and nothing in citrate-stark's normal/build dependency
#      tree, is an elliptic-curve or pairing crate;
#   4. cargo test -p citrate-stark (exercises the vendored crates end to end).
#
# Usage: plonky3_vendor_check.sh [--no-test]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PY="$ROOT/scripts/ci/plonky3_vendor.py"
VENDOR_DIR="third_party/plonky3"

python3 "$PY" self-test
python3 "$PY" check "$ROOT"
python3 "$PY" no-curves citrate-stark
# Upstream advisories (cargo-audit/deny cannot see vendored path crates; PQB-17).
python3 "$PY" advisories

if [ "${1:-}" != "--no-test" ]; then
  cargo test --locked --release -p citrate-stark
fi
echo "plonky3_vendor_check: OK ($VENDOR_DIR)"
