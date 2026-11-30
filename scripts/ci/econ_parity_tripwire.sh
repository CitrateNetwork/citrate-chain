#!/usr/bin/env bash
# econ_parity_tripwire.sh: every TOK1B economics consumer equals what
# economics/salt-economics.toml generates (TOK1B ECON-S0 E0-4, gate g1-parity).
#
# The scan regenerates every consumer registered in scripts/econ/econ_gen.py
# (Rust constants, TLA+ constants module, paper constant tables, salt_1b
# canonical.json, and the Solidity library once E0-2-sol registers it) and
# fails on any byte difference. The self-test seeds divergences into a copy
# of the tree and proves each one is caught:
#   1. a hand-edited generated file (Rust constant changed);
#   2. a TOML change that was not regenerated;
#   3. a missing generated file;
#   4. a TOML whose buckets no longer sum to the maximum supply (INV-S2);
# and it runs the generator's unit tests.
#
# Usage: econ_parity_tripwire.sh              # scan the tree
#        econ_parity_tripwire.sh --self-test  # prove the scan detects drift
# Needs python3 >= 3.11 (tomllib), no toolchain.
set -uo pipefail

REPO_ROOT="${ECON_PARITY_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
GEN="$REPO_ROOT/scripts/econ/econ_gen.py"

scan() { python3 "$GEN" --root "$1" --check; }

self_test() {
  local d rc=0
  d="$(mktemp -d)"; trap 'rm -rf "${d:?}"' RETURN
  copy() {
    rm -rf "${d:?}/t"; mkdir -p "$d/t"
    (cd "$REPO_ROOT" && tar cf - economics scripts/econ core/economics/src/generated.rs \
       specs/tla/tok1b/generated $( [ -f contracts/src/lib/SaltEconomics.sol ] && echo contracts/src/lib/SaltEconomics.sol )) \
      | (cd "$d/t" && tar xf -)
  }
  copy
  scan "$d/t" >/dev/null || { echo "self-test: flagged a clean tree"; rc=1; }

  copy
  sed -i.bak 's/^pub const EMISSION_FLOOR_SALT_PER_YEAR: u128 = 2_500_000;/pub const EMISSION_FLOOR_SALT_PER_YEAR: u128 = 2_500_001;/' \
    "$d/t/core/economics/src/generated.rs"
  cmp -s "$d/t/core/economics/src/generated.rs" "$d/t/core/economics/src/generated.rs.bak" \
    && { echo "self-test: seed 1 did not apply"; rc=1; }
  scan "$d/t" >/dev/null && { echo "self-test: missed a hand-edited generated Rust constant"; rc=1; }

  copy
  sed -i.bak 's/^stakers_share_bps = 2_500 /stakers_share_bps = 2_400 /; s/^treasury_share_bps = 2_500 /treasury_share_bps = 2_600 /' \
    "$d/t/economics/salt-economics.toml"
  cmp -s "$d/t/economics/salt-economics.toml" "$d/t/economics/salt-economics.toml.bak" \
    && { echo "self-test: seed 2 did not apply"; rc=1; }
  scan "$d/t" >/dev/null && { echo "self-test: missed a TOML change that was not regenerated"; rc=1; }

  copy
  rm -f "$d/t/economics/generated/canonical.json"
  scan "$d/t" >/dev/null && { echo "self-test: missed a missing generated file"; rc=1; }

  copy
  sed -i.bak 's/^RESERVE_C = 200 /RESERVE_C = 300 /' "$d/t/economics/salt-economics.toml"
  scan "$d/t" >/dev/null 2>&1 && { echo "self-test: accepted buckets that do not sum to max supply"; rc=1; }

  python3 -m unittest -q "$REPO_ROOT/scripts/econ/test_econ_gen.py" 2>&1 | tail -3 \
    | grep -q '^OK' || { echo "self-test: econ_gen unit tests failed"; rc=1; }

  [ $rc -eq 0 ] && echo "econ parity tripwire self-test: ok"
  return $rc
}

if [ "${1:-}" = "--self-test" ]; then self_test; exit $?; fi
if ! scan "$REPO_ROOT"; then
  echo "econ parity tripwire: FAILED (edit economics/salt-economics.toml, then python3 scripts/econ/econ_gen.py)"
  exit 1
fi
echo "econ parity tripwire: clean"
