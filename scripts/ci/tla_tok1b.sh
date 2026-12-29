#!/usr/bin/env bash
# tla_tok1b.sh: gating TLC run of the TOK1B specs in specs/tla/tok1b/ (planset tok1b-mainnet 03,
# SPEC-S1 T1-6; gate G2 g2-modules). Written by TOK-ECON on chain#518; landed alone off main as
# the TLC gate (TOK1B-TLCG, audit finding A2K-S1) so every spec PR is gated as it lands.
#
# Every specs/tla/tok1b/*.cfg carries two header lines:
#   \* SPEC: <Module>                 the module it checks
#   \* EXPECT: pass                   TLC must finish with no error, or
#   \* EXPECT: violated <Name>        named invariant or a sole, final PROPERTY selector
# Each module ships at least one *.negative.cfg (a seeded bug the invariant must catch), so a
# vacuous invariant fails this job. A cfg without both headers fails the job, and so does a
# module without a negative cfg. Generated constants, when present, are read from
# specs/tla/tok1b/generated/ (TLA-Library).
#
# Requires Java 11+ and bash 4. tla2tools.jar: $TLC_JAR, else specs/tla/tla2tools.jar, else
# downloaded (TLC 1.7.1, sha256-pinned; the same pin as scripts/ci/tla_finality.sh). $JAVA
# overrides java. $TOK1B_SPECS overrides the spec directory (the self-test uses it).
# Usage: scripts/ci/tla_tok1b.sh [cfg-name-substring]
#        scripts/ci/tla_tok1b.sh --self-test
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SPECS="${TOK1B_SPECS:-$ROOT/specs/tla/tok1b}"
JAR="${TLC_JAR:-$ROOT/specs/tla/tla2tools.jar}"
JAVA="${JAVA:-java}"
TLC_URL="https://github.com/tlaplus/tlaplus/releases/download/v1.7.1/tla2tools.jar"
TLC_SHA256="d532ba31aafe17afba1130f92410d9257454ff7393d1eb2fe032f0c07f352da5"
WORKERS="${TLC_WORKERS:-2}"
HEAP="${TLC_HEAP:-2g}"
TIMEOUT="${TLC_TIMEOUT:-900}"
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"

self_test() {
  local d fails=0
  d="$(mktemp -d)"
  # A small module: x counts up to Max. Inv holds; Bound (x < 2) is the seeded bug a negative
  # cfg must catch.
  mk() { # dir
    mkdir -p "$1"
    cat > "$1/Counter.tla" <<'TLA'
---- MODULE Counter ----
EXTENDS Naturals
CONSTANT Max
VARIABLE x
Init == x = 0
Next == x < Max /\ x' = x + 1
Inv == x <= Max
Bound == x < 2
EventuallyMax == <>(x = Max)
EventuallyZero == <>(x = 0)
====
TLA
  }
  cfg() { # path spec expect invariant
    printf '\\* SPEC: %s\n\\* EXPECT: %s\nCONSTANT Max = 3\nINIT Init\nNEXT Next\nINVARIANT %s\n' "$2" "$3" "$4" > "$1"
  }
  case_run() { # label want-exit dir
    local got=0 out
    out="$(TOK1B_SPECS="$3" bash "$SELF" 2>&1)" || got=$?
    if { [ "$2" = 0 ] && [ "$got" = 0 ]; } || { [ "$2" != 0 ] && [ "$got" != 0 ]; }; then
      echo "ok   $1"
    else
      echo "FAIL $1 (exit $got, want $2)"; echo "$out" | sed 's/^/      /' | tail -8; fails=$((fails + 1))
    fi
  }
  mk "$d/good"; cfg "$d/good/Counter.cfg" Counter pass Inv
  cfg "$d/good/Counter_bound.negative.cfg" Counter "violated Bound" Bound
  case_run "a passing cfg and a caught negative pass" 0 "$d/good"

  mk "$d/neg-as-pass"; cfg "$d/neg-as-pass/Counter.cfg" Counter pass Inv
  cfg "$d/neg-as-pass/Counter_bound.negative.cfg" Counter pass Bound
  case_run "a seeded negative cfg marked EXPECT pass FAILS" 1 "$d/neg-as-pass"

  mk "$d/pass-as-neg"; cfg "$d/pass-as-neg/Counter.cfg" Counter "violated Inv" Inv
  cfg "$d/pass-as-neg/Counter_bound.negative.cfg" Counter "violated Bound" Bound
  case_run "a holding invariant marked EXPECT violated FAILS" 1 "$d/pass-as-neg"

  mk "$d/wrong-inv"; cfg "$d/wrong-inv/Counter.cfg" Counter pass Inv
  cfg "$d/wrong-inv/Counter_bound.negative.cfg" Counter "violated Inv" Bound
  case_run "a negative violating another invariant than its EXPECT FAILS" 1 "$d/wrong-inv"

  mk "$d/live"
  live_cfg() {
    printf '\\* SPEC: Counter\n\\* EXPECT: violated %s\nCONSTANT Max = 3\nINIT Init\nNEXT Next\n%s\n' "$1" "$2" > "$d/live/Counter_live.negative.cfg"
  }
  live_cfg EventuallyMax "PROPERTY EventuallyMax"
  case_run "a single matching temporal property violation passes" 0 "$d/live"
  live_cfg EventuallyZero "PROPERTY EventuallyMax"
  case_run "a different temporal property FAILS" 1 "$d/live"
  live_cfg EventuallyZero $'PROPERTY EventuallyMax\nPROPERTY EventuallyZero'
  case_run "an ambiguous temporal violation FAILS" 1 "$d/live"
  live_cfg EventuallyZero $'PROPERTY EventuallyZero\n  EventuallyMax'
  case_run "a continued property list FAILS" 1 "$d/live"

  mk "$d/no-neg"; cfg "$d/no-neg/Counter.cfg" Counter pass Inv
  case_run "a module without a negative cfg FAILS" 1 "$d/no-neg"

  mk "$d/no-header"; cfg "$d/no-header/Counter_bound.negative.cfg" Counter "violated Bound" Bound
  printf 'CONSTANT Max = 3\nINIT Init\nNEXT Next\nINVARIANT Inv\n' > "$d/no-header/Counter.cfg"
  case_run "a cfg without SPEC/EXPECT headers FAILS" 1 "$d/no-header"

  mk "$d/no-module"; cfg "$d/no-module/Counter.cfg" Missing pass Inv
  cfg "$d/no-module/Counter_bound.negative.cfg" Counter "violated Bound" Bound
  case_run "a cfg naming a missing module FAILS" 1 "$d/no-module"

  mkdir -p "$d/empty"
  case_run "no TOK1B spec yet: passes (and says so)" 0 "$d/empty"
  case_run "no spec directory at all: passes (and says so)" 0 "$d/absent"

  rm -rf "${d:?}"
  if [ "$fails" -ne 0 ]; then echo "tla_tok1b self-test: $fails FAILED"; return 1; fi
  echo "tla_tok1b self-test: all passed"
}

if [ "${1:-}" = "--self-test" ]; then
  self_test
  exit $?
fi
FILTER="${1:-}"

shopt -s nullglob
cfgs=("$SPECS"/*.cfg)
if [ "${#cfgs[@]}" -eq 0 ]; then
  echo "tla-tok1b: no TOK1B spec under ${SPECS#"$ROOT"/} yet; nothing to check (each spec PR is gated as it lands)"
  exit 0
fi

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
declare -A has_negative=()
lib=()
[ -d "$SPECS/generated" ] && lib=("-DTLA-Library=$SPECS/generated")

# TLC 1.7.1 does not identify the violated temporal property. Attribute that
# diagnostic only for a sole PROPERTY <Name> on the last content line. Reject
# lists, continuation lines and ambiguous syntax instead of guessing.
sole_property() {
  awk -v expected="$2" '
    { sub(/\\\*.*/, "") }
    !NF { next }
    {
      if (index($0, "(*") || index($0, "*)")) ambiguous=1
      if (/(^|[^A-Za-z0-9_])PROPERT(Y|IES)([^A-Za-z0-9_]|$)/) count++
      match_last = (NF==2 && $1=="PROPERTY" && $2==expected)
    }
    END { exit !(!ambiguous && count==1 && match_last) }
  ' "$1"
}

for cfg in "${cfgs[@]}"; do
  name="$(basename "$cfg")"
  [ -n "$FILTER" ] && [[ "$name" != *"$FILTER"* ]] && continue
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
  status=0
  out="$(cd "$SPECS" && timeout "$TIMEOUT" "$JAVA" "-Xmx${HEAP}" "${lib[@]}" -XX:+UseParallelGC -cp "$JAR" \
          tlc2.TLC -config "$cfg" -workers "$WORKERS" -metadir "$tmp" -deadlock "$spec.tla" 2>&1)" || status=$?
  rm -rf "${tmp:?}"
  secs=$(( $(date +%s) - start ))
  states="$(grep -oE '[0-9,]+ distinct states found' <<<"$out" | tail -1 | tr -d ',' | cut -d' ' -f1 || true)"
  if [ "$expect" = "pass" ]; then
    if [ "$status" = 0 ] && grep -qF "Model checking completed. No error has been found." <<<"$out"; then
      printf '  PASS        %-48s %s states, %ss\n' "$name" "${states:-?}" "$secs"
    else
      printf '  FAIL        %-48s expected no violation (exit %s)\n' "$name" "$status"
      awk '/Error|violated|Exception|Assum/ && ++n<=6 { print "      " $0 }' <<<"$out"
      fails=$((fails + 1))
    fi
  else
    inv="${expect#violated }"
    if [ "$inv" = "$expect" ] || [[ ! "$inv" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
      printf '  FAIL        %-48s EXPECT must be "pass" or "violated <Name>", got "%s"\n' "$name" "$expect"
      fails=$((fails + 1)); continue
    fi
    # TLC 1.7.1 words a violation in a reachable state and in the initial state differently.
    # Pinned tlc2.output.EC.ExitStatus: 12 = safety, 13 = liveness.
    if { [ "$status" = 12 ] && grep -qE "^Error: (Invariant $inv is violated|The invariant of $inv is equal to FALSE)" <<<"$out"; } ||
       { [ "$status" = 13 ] && grep -qxF "Error: Temporal properties were violated." <<<"$out" && sole_property "$cfg" "$inv"; }; then
      printf '  VIOLATED    %-48s %s (as expected), %ss\n' "$name" "$inv" "$secs"
    else
      printf '  FAIL        %-48s expected %s violated (exit %s)\n' "$name" "$inv" "$status"
      awk '/Error|violated|Exception|No error/ && ++n<=6 { print "      " $0 }' <<<"$out"
      fails=$((fails + 1))
    fi
  fi
done

if [ -z "$FILTER" ]; then
  for spec in "${!has_negative[@]}"; do
    if [ "${has_negative[$spec]}" != 1 ]; then
      echo "  FAIL  $spec has no *.negative.cfg (a seeded bug its invariants must catch)"
      fails=$((fails + 1))
    fi
  done
fi

if [ "$fails" -ne 0 ]; then
  echo "tla-tok1b: $fails failure(s)"
  exit 1
fi
echo "tla-tok1b: all configs met their EXPECT"
