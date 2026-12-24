#!/usr/bin/env bash
# tla_tok1b_economics.sh: gating TLC run of the TOK1B economics and governance specs
# (planset tok1b-mainnet 03, SPEC-S1 T1-6; gate G2 g2-modules).
#
# Every specs/tla/tok1b/economics-governance/*.cfg carries two header lines:
#   \* SPEC: <Module>                 the module it checks
#   \* EXPECT: pass                   TLC must finish with no error, or
#   \* EXPECT: violated <Invariant>   TLC must report exactly that invariant violated
# Each module ships at least one *.negative.cfg (a seeded bug the invariant must catch), so a
# vacuous invariant fails this job. A cfg without both headers fails the job, and so does a
# module without a negative cfg. Constants come from specs/tla/tok1b/generated/EconConstants.tla,
# generated from economics/salt-economics.toml (econ parity tripwire keeps them equal).
#
# Requires Java 11+. tla2tools.jar: $TLC_JAR, else specs/tla/tla2tools.jar, else downloaded
# (TLC 1.7.1, sha256-pinned; the same pin as scripts/ci/tla_finality.sh). $JAVA overrides java.
# Usage: scripts/ci/tla_tok1b_economics.sh [cfg-name-substring]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SPECS="$ROOT/specs/tla/tok1b/economics-governance"
JAR="${TLC_JAR:-$ROOT/specs/tla/tla2tools.jar}"
JAVA="${JAVA:-java}"
TLC_URL="https://github.com/tlaplus/tlaplus/releases/download/v1.7.1/tla2tools.jar"
TLC_SHA256="d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5"
WORKERS="${TLC_WORKERS:-2}"
HEAP="${TLC_HEAP:-2g}"
TIMEOUT="${TLC_TIMEOUT:-900}"
FILTER="${1:-}"

if [ ! -f "$JAR" ]; then
  echo "Downloading TLC 1.7.1 -> $JAR"
  curl -sSfLo "$JAR" "$TLC_URL"
fi
got="$(sha256sum "$JAR" 2>/dev/null || shasum -a 256 "$JAR")"; got="${got%% *}"
if [ "$got" != "$TLC_SHA256" ]; then
  echo "tla2tools.jar sha256 $got != pinned $TLC_SHA256 (TLC 1.7.1)" >&2
  exit 1
fi

fails=0
selected=0
for module in Emission FeeRouter GrantPool SaltSupply SbtGovernance; do
  if [ ! -f "$SPECS/$module.tla" ] || [ ! -f "$SPECS/$module.cfg" ]; then
    echo "Missing module or baseline: $module" >&2
    exit 1
  fi
done
declare -A has_negative=()

for cfg in "$SPECS"/*.cfg; do
  name="$(basename "$cfg")"
  [ -n "$FILTER" ] && [[ "$name" != *"$FILTER"* ]] && continue
  selected=$((selected + 1))
  spec="$(sed -nE 's/^\\\* SPEC: ([A-Za-z0-9_]+).*/\1/p' "$cfg" | head -1)"
  expect="$(sed -nE 's/^\\\* EXPECT: (.*)$/\1/p' "$cfg" | head -1)"
  if [ -z "$spec" ] || [ -z "$expect" ] || [ ! -f "$SPECS/$spec.tla" ]; then
    printf '  FAIL  %-48s missing "\\* SPEC:" / "\\* EXPECT:" header or module\n' "$name"
    fails=$((fails + 1)); continue
  fi
  [[ "$name" == *.negative.cfg ]] && has_negative[$spec]=1
  : "${has_negative[$spec]:=0}"
  tmp="$(mktemp -d)"
  start=$(date +%s)
  out="$(cd "$SPECS" && timeout "$TIMEOUT" "$JAVA" "-Xmx${HEAP}" "-DTLA-Library=$ROOT/specs/tla/tok1b/generated" -XX:+UseParallelGC -cp "$JAR" \
          tlc2.TLC -config "$cfg" -workers "$WORKERS" -metadir "$tmp" -deadlock "$spec.tla" 2>&1)" || true
  rm -rf "${tmp:?}"
  secs=$(( $(date +%s) - start ))
  states="$(grep -oE '[0-9,]+ distinct states found' <<<"$out" | tail -1 | tr -d ',' | cut -d' ' -f1 || true)"
  if [ "$expect" = "pass" ]; then
    if grep -q "Model checking completed. No error has been found." <<<"$out"; then
      printf '  PASS        %-48s %s states, %ss\n' "$name" "${states:-?}" "$secs"
    else
      printf '  FAIL        %-48s expected no violation\n' "$name"
      grep -E "Error|violated|Exception|Assum" <<<"$out" | head -6 | sed 's/^/      /'
      fails=$((fails + 1))
    fi
  else
    inv="${expect#violated }"
    # TLC 1.7.1 words a violation in a reachable state and in the initial state differently.
    if grep -qE "^Error: (Invariant $inv is violated|The invariant of $inv is equal to FALSE)" <<<"$out"; then
      printf '  VIOLATED    %-48s %s (as expected), %ss\n' "$name" "$inv" "$secs"
    else
      printf '  FAIL        %-48s expected %s violated\n' "$name" "$inv"
      grep -E "Error|violated|Exception|No error" <<<"$out" | head -6 | sed 's/^/      /'
      fails=$((fails + 1))
    fi
  fi
done

if [ "$selected" -eq 0 ] || { [ -z "$FILTER" ] && [ "$selected" -lt 49 ]; }; then
  echo "Unexpected number of selected economics and governance configs: $selected" >&2
  exit 1
fi
if [ -z "$FILTER" ]; then
  for spec in "${!has_negative[@]}"; do
    if [ "${has_negative[$spec]}" != 1 ]; then
      echo "  FAIL  $spec has no *.negative.cfg (a seeded bug its invariants must catch)"
      fails=$((fails + 1))
    fi
  done
fi

if [ "$fails" -ne 0 ]; then
  echo "tla-tok1b-economics: $fails failure(s)"
  exit 1
fi
echo "tla-tok1b-economics: all configs met their EXPECT"
