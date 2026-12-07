#!/usr/bin/env bash
# stark_mutation.sh: constraint-deletion mutation testing for AIR_MEMBERSHIP_V1 (B21).
#
# For every constraint id k of the membership AIR (crates/citrate-stark, 229 in total),
# run the AIR test suite with constraint k deleted (feature `mutation`, env
# CITRATE_STARK_MUTANT=k). Each run MUST fail: a constraint whose deletion no test
# notices is either redundant or, worse, an untested soundness hole (the STARK spike's
# first mutation run found exactly that for the nullifier-row secret binding).
#
# Controls, so a broken harness cannot pass:
#   - with no mutant the suite passes;
#   - with a non-existent id (CITRATE_STARK_MUTANT=100000) the suite passes;
#   - tests/mutation_sanity.rs checks that each forgery is accepted by its own mutant
#     and rejected by the full AIR;
#   - no manifest outside crates/citrate-stark enables the `mutation` feature.
#
# Usage: stark_mutation.sh            # full run (all constraints)
#        stark_mutation.sh --sample N # every N-th constraint (local smoke)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
STEP=1
if [ "${1:-}" = "--sample" ]; then STEP="${2:?--sample N}"; fi

# The feature must never be enabled by a dependent crate.
if python3 - "$ROOT" <<'PY'
import os, re, sys
root = sys.argv[1]
bad = []
for d, dirs, files in os.walk(root):
    dirs[:] = [x for x in dirs if x not in {".git", "target", "node_modules", "third_party", "lib"}]
    if "Cargo.toml" in files and os.path.relpath(d, root) != "crates/citrate-stark":
        t = open(os.path.join(d, "Cargo.toml"), encoding="utf-8", errors="replace").read()
        for line in t.splitlines():
            if "citrate-stark" in line and re.search(r'"mutation"', line):
                bad.append(os.path.relpath(os.path.join(d, "Cargo.toml"), root))
        if re.search(r'citrate-stark/mutation', t):
            bad.append(os.path.relpath(os.path.join(d, "Cargo.toml"), root))
for b in sorted(set(bad)):
    print(f"stark_mutation: {b} enables citrate-stark's mutation feature")
sys.exit(1 if bad else 0)
PY
then :; else exit 1; fi

T=(cargo test --locked --release -q -p citrate-stark --features mutation --test membership_air --test mutation_sanity)
N=$(sed -n 's/^const _: () = assert!(NUM_CONSTRAINTS == \([0-9]*\).*/\1/p' crates/citrate-stark/src/membership.rs)
[ -n "$N" ] || { echo "stark_mutation: could not read NUM_CONSTRAINTS"; exit 1; }

echo "stark_mutation: controls"
"${T[@]}" >/dev/null
CITRATE_STARK_MUTANT=100000 "${T[@]}" >/dev/null

survivors=()
for ((k = 0; k < N; k += STEP)); do
  if CITRATE_STARK_MUTANT=$k "${T[@]}" >/dev/null 2>&1; then
    survivors+=("$k")
  fi
done
if [ ${#survivors[@]} -gt 0 ]; then
  echo "stark_mutation: SURVIVING mutants (constraint deleted, every test still passed): ${survivors[*]}"
  exit 1
fi
echo "stark_mutation: OK ($(( (N + STEP - 1) / STEP )) of $N constraint deletions killed)"
