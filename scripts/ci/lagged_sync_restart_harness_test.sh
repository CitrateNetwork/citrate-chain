#!/usr/bin/env bash
# Executed success, setup-error, hermetic-RPC, retention, and cleanup coverage.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
HARNESS="$HERE/lagged_sync_restart_harness.sh"
TMP="$(mktemp -d -t lagged-sync-harness-test.XXXXXX)" || exit 2
PASS=0
FAIL=0

cleanup() { [ -n "${TMP:-}" ] && [ -d "$TMP" ] && rm -rf -- "${TMP:?}"; }
trap cleanup EXIT
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$*"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n' "$*" >&2; }

if command -v git >/dev/null 2>&1 && git -C "$ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
  HEAD_SHA="$(git -C "$ROOT" rev-parse --verify 'HEAD^{commit}')" || exit 2
elif [ -x '/mnt/c/Program Files/Git/cmd/git.exe' ]; then
  HEAD_SHA="$(/mnt/c/Program\ Files/Git/cmd/git.exe -C "$(wslpath -w "$ROOT")" rev-parse --verify 'HEAD^{commit}')" || exit 2
else
  exit 2
fi
SHORT_SHA="${HEAD_SHA:0:12}"
mkdir -p "$TMP/bin" "$TMP/scratch-parent"
mkdir -p "$TMP/operator-home/.citrate"
printf '[chain]\nchain_id = 999999\ngenesis_profile = "operator-conflict"\n' >"$TMP/operator-home/.citrate/node.toml"
OPERATOR_CONFIG="$TMP/operator-home/.citrate/node.toml"
CONSENSUS_FP=0x1234567890abcdef1234567890abcdef
ACTIVATION_FP=0xfedcba0987654321fedcba0987654321

write_fake_node() {
  cat >"$1" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = "--help" ]; then exit 0; fi
original="\$*"
[ -z "\${CITRATE_CHAIN_ID:-}\${CITRATE_PBA_HARDENING_HEIGHT:-}\${CITRATE_VALIDATOR_REGISTRY:-}\${CITRATE_VALIDATOR_ACTIVATION_HEIGHT:-}" ] || exit 96
[ "\${CITRATE_STORAGE_KEY:-}" = 0000000000000000000000000000000000000000000000000000000000000001 ] || exit 97
[ "\${CITRATE_BLOCK_V2:-}" = 1 ] || exit 98
config=""; data=""; chain=""; kind=runtime
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    --config) config="\${2:-}"; shift 2 ;;
    --data-dir) data="\${2:-}"; shift 2 ;;
    --chain-id) chain="\${2:-}"; shift 2 ;;
    consensus) kind=probe; shift; [ "\${1:-}" = --json ] || exit 95; shift ;;
    *) shift ;;
  esac
done
[ -n "\$config" ] && [ -n "\$data" ] && [ -n "\$chain" ] || exit 96
[ "\${CITRATE_CONFIG:-}" = "\$config" ] && [ "\$HOME" = "\$USERPROFILE" ] || exit 97
[ "\${CITRATE_CONFIG:-}" != "\${FAKE_OPERATOR_CONFIG:-}" ] && [ "\$HOME" != "\${FAKE_OPERATOR_HOME:-}" ] || exit 98
case "\$config" in "\$HOME"*) ;; *) exit 99 ;; esac
printf 'KIND=%s HOME=%s USERPROFILE=%s CITRATE_CONFIG=%s ARGS=%s\n' \
  "\$kind" "\$HOME" "\$USERPROFILE" "\${CITRATE_CONFIG:-}" "\$original" >>"\${FAKE_LAUNCH_FILE:?}"
if [ "\$kind" = probe ]; then
  printf '%s\n' '{"git_sha":"$SHORT_SHA","git_dirty":false,"fingerprint":"$CONSENSUS_FP"}'
  exit 0
fi
printf '%s\n' "\$\$" >>"\${FAKE_PID_FILE:?}"
case "\$original" in *127.0.0.1:18921*) printf 'run\n' >>"\${FAKE_FOLLOWER_RUNS:?}" ;; esac
runtime_fp="$CONSENSUS_FP"
case "\${FAKE_MISMATCH_RUNTIME:-0}:\$original" in 1:*127.0.0.1:18921*) runtime_fp=0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;; esac
printf 'Consensus manifest: git=$SHORT_SHA halo2=false pba_hardening_height=Some(0) fingerprint=%s\n' "\$runtime_fp"
printf 'Consensus fingerprint %s with activation chain %s = $ACTIVATION_FP\n' "\$runtime_fp" "\$chain"
printf 'private_key=must-not-survive\n'
printf '%s\n' '-----BEGIN PRIVATE KEY-----' 'PRIVATE-KEY-BODY-MUST-NOT-SURVIVE'
if [ "\${FAKE_UNCLOSED_PEM:-0}" != 1 ]; then printf '%s\n' '-----END PRIVATE KEY-----'; fi
if [ "\${FAKE_WRITE_SECRET:-0}" = 1 ]; then
  case "\$data" in /*) printf secret >"\$data/generated.key" ;; esac
fi
sleep 300 & child=\$!
printf '%s\n' "\$child" >>"\${FAKE_PID_FILE:?}"
trap 'kill "\$child" 2>/dev/null || true; wait "\$child" 2>/dev/null || true; exit 0' TERM INT
while :; do sleep 1; done
EOF
  chmod 0755 "$1"
}

write_fake_rpc() {
  cat >"$1" <<'EOF'
#!/usr/bin/env bash
[ "${1:-}" = -q ] || exit 91
[ -z "${http_proxy:-}${HTTP_PROXY:-}${https_proxy:-}${HTTPS_PROXY:-}${all_proxy:-}${ALL_PROXY:-}${no_proxy:-}${NO_PROXY:-}" ] || exit 92
printf '%s\n' "$*" >>"${FAKE_RPC_CALLS:?}"
all="$*"
case "$all" in *'--max-filesize 65536'*) ;; *) exit 90 ;; esac
if [ "${FAKE_OVERSIZED_RPC:-0}" = 1 ]; then
  awk 'BEGIN { for (i = 0; i < 65537; i++) printf "x" }'
  exit 0
fi
case "$all" in
  *eth_getBlockByNumber*)
    printf '{"jsonrpc":"2.0","id":1,"result":{"hash" : "0xaaaaaaaaaaaaaaaa","stateRoot" : "0xbbbbbbbbbbbbbbbb"}}\n'
    exit 0
    ;;
  *eth_blockNumber*) ;;
  *) exit 93 ;;
esac
if [[ "$all" == *:18920* ]]; then
  n=200; [ ! -f "$FAKE_COUNTER_DIR/miner" ] || read -r n <"$FAKE_COUNTER_DIR/miner"
  n=$((n + 1)); printf '%s\n' "$n" >"$FAKE_COUNTER_DIR/miner"
elif [[ "$all" == *:18921* ]]; then
  runs=0; [ ! -f "$FAKE_FOLLOWER_RUNS" ] || runs=$(grep -c '^run$' "$FAKE_FOLLOWER_RUNS")
  if [ "$runs" -ge 2 ]; then
    n=200; [ ! -f "$FAKE_COUNTER_DIR/miner" ] || read -r n <"$FAKE_COUNTER_DIR/miner"
  else
    n=0; [ ! -f "$FAKE_COUNTER_DIR/follower" ] || read -r n <"$FAKE_COUNTER_DIR/follower"
    n=$((n + 1)); printf '%s\n' "$n" >"$FAKE_COUNTER_DIR/follower"
  fi
else
  exit 94
fi
printf '{"jsonrpc":"2.0","id":1,"result" : "0x%x"}\n' "$n"
EOF
  chmod 0755 "$1"
}

write_fake_node "$TMP/fake-citrate"
write_fake_node "$TMP/fake-citrate.exe"
write_fake_rpc "$TMP/bin/curl"
write_fake_rpc "$TMP/bin/curl.exe"
cat >"$TMP/bin/wslpath" <<'EOF'
#!/usr/bin/env bash
[ "${1:-}" = -w ] && [ "$#" -eq 2 ] || exit 2
printf 'C:'; printf '%s' "$2" | sed 's|/|\\|g'; printf '\n'
EOF
chmod 0755 "$TMP/bin/wslpath"

reset_case() {
  CASE="$1"; CASE_DIR="$TMP/$CASE"; mkdir -p "$CASE_DIR/counters"
  : >"$CASE_DIR/pids"; : >"$CASE_DIR/launches"; : >"$CASE_DIR/follower-runs"; : >"$CASE_DIR/rpc-calls"
  export FAKE_PID_FILE="$CASE_DIR/pids" FAKE_LAUNCH_FILE="$CASE_DIR/launches"
  export FAKE_FOLLOWER_RUNS="$CASE_DIR/follower-runs" FAKE_COUNTER_DIR="$CASE_DIR/counters"
  export FAKE_RPC_CALLS="$CASE_DIR/rpc-calls" FAKE_WRITE_SECRET=1
  export FAKE_OPERATOR_CONFIG="$OPERATOR_CONFIG" FAKE_OPERATOR_HOME="$TMP/operator-home"
  export FAKE_MISMATCH_RUNTIME=0 FAKE_UNCLOSED_PEM=0 FAKE_OVERSIZED_RPC=0
  EVIDENCE="$CASE_DIR/evidence.kv"
}

run_harness() {
  local binary="$1" path_prefix="$2" windows_client="${3:-}" keep="${4:-0}" chain_mode="${5:-explicit}"
  local -a chain_env=(-u CHAIN_ID)
  if [ "$chain_mode" = default ]; then
    EXPECTED_CHAIN_ID=1337
  else
    EXPECTED_CHAIN_ID=777
    chain_env+=(CHAIN_ID="$EXPECTED_CHAIN_ID")
  fi
  set +e
  OUTPUT="$(PATH="$path_prefix" HOME="$TMP/operator-home" USERPROFILE="$TMP/operator-home" CITRATE_CONFIG="$OPERATOR_CONFIG" \
    BIN="$binary" SCRATCH="$TMP/scratch-parent" KEEP_SCRATCH="$keep" \
    HARNESS_TEST_MODE=1 HARNESS_TEST_WINDOWS_CURL="$windows_client" \
    EVIDENCE_OUT="$EVIDENCE" START_TIMEOUT=2 LAG_TIMEOUT=3 CONVERGE_TIMEOUT=3 \
    STOP_TIMEOUT=1 BINARY_PROBE_TIMEOUT=1 POLL_INTERVAL=1 LAG_OBSERVE_INTERVAL=0.01 \
    LAG_START_HEIGHT=1 BASE_RPC=18920 BASE_P2P=30920 \
    SOURCE_SHA=ffffffffffffffffffffffffffffffffffffffff MIN_LAG=0 LAG_SAMPLES=1 \
    CITRATE_GIT_SHA=000000000000 CITRATE_GIT_DIRTY=true \
    CITRATE_CHAIN_ID=999999 CITRATE_PBA_HARDENING_HEIGHT=999 \
    CITRATE_VALIDATOR_REGISTRY=0xdead CITRATE_VALIDATOR_ACTIVATION_HEIGHT=999 \
    CITRATE_STORAGE_KEY=caller-secret CITRATE_BLOCK_V2=0 \
    HEIGHT_SPREAD=999 COMMON_DEPTH=0 THRASH_MAX=999 MISMATCH_PATTERN='^$' THRASH_PATTERN='^$' \
    http_proxy=http://bad.invalid:1 HTTPS_PROXY=http://bad.invalid:1 \
    env "${chain_env[@]}" "$HARNESS" 2>&1)"
  RC=$?
  set -e
}

all_recorded_dead() {
  local pid args
  while IFS= read -r pid; do
    [ -n "$pid" ] || continue
    if kill -0 "$pid" 2>/dev/null; then
      args="$(ps -o args= -p "$pid" 2>/dev/null)" || args=""
      case "$args" in *fake-citrate*|*'sleep 300'*) return 1 ;; esac
    fi
  done <"$CASE_DIR/pids"
}

check_success() {
  CHECK_REASON=""
  [ "$RC" -eq 0 ] || { CHECK_REASON="rc=$RC"; return 1; }
  all_recorded_dead || { CHECK_REASON="recorded process survived"; return 1; }
  for field in source_sha binary_sha256 binary_git_sha consensus_fingerprint rpc_client rpc_client_path rpc_max_bytes chain_id \
    old_pid new_pid common_height common_hash common_state_root old_pid_dead same_binary \
    same_data_dir interruption_outcome recovery_outcome result minimum_lag required_lag_samples \
    height_spread_max common_depth rebuild_thrash_max mismatch_pattern rebuild_thrash_pattern \
    miner_runtime_consensus_fingerprint miner_runtime_activation_fingerprint \
    follower_run1_runtime_consensus_fingerprint follower_run1_runtime_activation_fingerprint \
    follower_run2_runtime_consensus_fingerprint follower_run2_runtime_activation_fingerprint; do
    grep -q "^${field}=" "$EVIDENCE" || { CHECK_REASON="missing field $field"; return 1; }
  done
  grep -qx 'acceptance_mode=test' "$EVIDENCE" || { CHECK_REASON="mode"; return 1; }
  grep -qx 'result=TEST_PASS' "$EVIDENCE" || { CHECK_REASON="result"; return 1; }
  ! grep -q 'ACCEPTANCE PASS:' <<<"$OUTPUT" || { CHECK_REASON="production claim"; return 1; }
  grep -qx "chain_id=$EXPECTED_CHAIN_ID" "$EVIDENCE" || { CHECK_REASON="chain"; return 1; }
  grep -qx "source_sha=${HEAD_SHA,,}" "$EVIDENCE" || { CHECK_REASON="source provenance"; return 1; }
  grep -qx "binary_git_sha=${SHORT_SHA,,}" "$EVIDENCE" || { CHECK_REASON="binary provenance"; return 1; }
  grep -qx 'minimum_lag=10' "$EVIDENCE" || { CHECK_REASON="lag policy"; return 1; }
  grep -qx 'required_lag_samples=3' "$EVIDENCE" || { CHECK_REASON="sample policy"; return 1; }
  grep -qx 'height_spread_max=5' "$EVIDENCE" || { CHECK_REASON="spread policy"; return 1; }
  grep -qx 'common_depth=5' "$EVIDENCE" || { CHECK_REASON="depth policy"; return 1; }
  grep -qx 'rebuild_thrash_max=3' "$EVIDENCE" || { CHECK_REASON="thrash policy"; return 1; }
  grep -Fqx 'mismatch_pattern=state[- ]root mismatch|inconsistent block|Rejected inconsistent|REJECT block' "$EVIDENCE" || { CHECK_REASON="mismatch policy"; return 1; }
  grep -Fqx 'rebuild_thrash_pattern=rebuilding state from genesis|beyond the in-memory reorg window|same-height-sibling wedge remediation' "$EVIDENCE" || { CHECK_REASON="rebuild policy"; return 1; }
  grep -qx 'rpc_max_bytes=65536' "$EVIDENCE" || { CHECK_REASON="rpc cap"; return 1; }
  for field in consensus_fingerprint miner_runtime_consensus_fingerprint follower_run1_runtime_consensus_fingerprint follower_run2_runtime_consensus_fingerprint; do
    grep -qx "$field=$CONSENSUS_FP" "$EVIDENCE" || { CHECK_REASON="runtime consensus parity"; return 1; }
  done
  for field in miner_runtime_activation_fingerprint follower_run1_runtime_activation_fingerprint follower_run2_runtime_activation_fingerprint; do
    grep -qx "$field=$ACTIVATION_FP" "$EVIDENCE" || { CHECK_REASON="runtime activation parity"; return 1; }
  done
  grep -q -- '--- BEGIN LAGGED_SYNC_RESTART_EVIDENCE ---' <<<"$OUTPUT" || { CHECK_REASON="begin delimiter"; return 1; }
  grep -q -- '--- END LAGGED_SYNC_RESTART_EVIDENCE ---' <<<"$OUTPUT" || { CHECK_REASON="end delimiter"; return 1; }
  grep -Fq -- '--noproxy *' "$CASE_DIR/rpc-calls" || { CHECK_REASON="curl flags"; return 1; }
}

printf 'case: native Linux executed success path\n'
reset_case native-success
run_harness "$TMP/fake-citrate" "$TMP/bin:$PATH" "" 1
ARTIFACT_DIR="$(sed -n 's/^sanitized artifacts preserved: //p' <<<"$OUTPUT" | tail -1)"
retained_ok=1
[ -d "$ARTIFACT_DIR" ] || retained_ok=0
grep -Fq 'chain_id = 777' "$ARTIFACT_DIR/config/miner-node.toml" || retained_ok=0
grep -Fq 'private_key=<redacted>' "$ARTIFACT_DIR/logs/miner.log" || retained_ok=0
grep -Fq '[REDACTED PRIVATE KEY BLOCK]' "$ARTIFACT_DIR/logs/miner.log" || retained_ok=0
grep -Fq 'PRIVATE-KEY-BODY-MUST-NOT-SURVIVE' "$ARTIFACT_DIR/logs/miner.log" && retained_ok=0
find "$ARTIFACT_DIR" -type f \( -name '*.key' -o -name '*.sst' -o -name '*.db' -o -name 'CURRENT' \) -print -quit | grep -q . && retained_ok=0
grep -Fq "$TMP/operator-home" "$CASE_DIR/launches" && retained_ok=0
probe_count="$(grep -c '^KIND=probe ' "$CASE_DIR/launches")"
[ "$probe_count" -eq 1 ] || retained_ok=0
grep -Eq '^KIND=probe .*ARGS=--config .* --network local --data-dir .* --chain-id 777 consensus --json$' "$CASE_DIR/launches" || retained_ok=0
probe_config="$(sed -n 's/^KIND=probe .*CITRATE_CONFIG=\([^ ]*\) ARGS=.*/\1/p' "$CASE_DIR/launches")"
miner_config="$(grep 'KIND=runtime .*--p2p-addr 127.0.0.1:30920' "$CASE_DIR/launches" | sed -n 's/^.*CITRATE_CONFIG=\([^ ]*\) ARGS=.*/\1/p')"
[ -n "$probe_config" ] && [ "$probe_config" = "$miner_config" ] || retained_ok=0
if check_success && grep -qx 'rpc_client=linux-curl' "$EVIDENCE" && [ "$retained_ok" -eq 1 ]; then
  ok 'native success pins policy and retains only sanitized artifacts despite generated keys'
else bad "native success failed: ${CHECK_REASON:-bundle/client} retained=$retained_ok output=$OUTPUT"; fi

printf 'case: unterminated private-key blocks make retention fail closed\n'
reset_case unclosed-private-key
export FAKE_UNCLOSED_PEM=1
run_harness "$TMP/fake-citrate" "$TMP/bin:$PATH" "" 1
if [ "$RC" -eq 2 ] && grep -q 'failed to retain sanitized artifacts' <<<"$OUTPUT" \
  && ! grep -R -Fq 'PRIVATE-KEY-BODY-MUST-NOT-SURVIVE' "$TMP/scratch-parent"; then
  ok 'unterminated private-key material is never retained'
else bad "unterminated PEM rc=$RC output=$OUTPUT"; fi

printf 'case: WSL Windows executed success path\n'
reset_case wsl-success
WSL_DISTRO_NAME=HarnessTest run_harness "$TMP/fake-citrate.exe" "$TMP/bin:$PATH" "$TMP/bin/curl.exe" 0 default
retained_ok=1
grep -qx 'rpc_client=windows-curl' "$EVIDENCE" || retained_ok=0
grep -Fq -- '--config C:' "$CASE_DIR/launches" || retained_ok=0
grep -Fq -- '--chain-id 1337' "$CASE_DIR/launches" || retained_ok=0
grep -Fq "$TMP/operator-home" "$CASE_DIR/launches" && retained_ok=0
find "$TMP/scratch-parent" -maxdepth 1 -type d -name 'citrate-lagged-restart.*' ! -name 'citrate-lagged-restart-artifacts.*' -print -quit | grep -q . && retained_ok=0
if check_success && [ "$retained_ok" -eq 1 ]; then
  ok 'WSL success uses constrained Windows RPC, pinned policy, evidence, and cleanup'
else bad "WSL success failed: ${CHECK_REASON:-check} retained=$retained_ok output=$OUTPUT"; fi

printf 'case: evidence output is never overwritten\n'
run_harness "$TMP/fake-citrate" "$TMP/bin:$PATH"
if [ "$RC" -eq 2 ] && grep -q 'refusing overwrite' <<<"$OUTPUT"; then ok 'existing evidence is refused'; else bad "overwrite rc=$RC output=$OUTPUT"; fi

printf 'case: oversized RPC responses fail closed\n'
reset_case oversized-rpc
export FAKE_OVERSIZED_RPC=1
run_harness "$TMP/fake-citrate" "$TMP/bin:$PATH"
if [ "$RC" -eq 1 ] && all_recorded_dead && grep -q 'did not reach pre-mine height' <<<"$OUTPUT"; then
  ok 'RPC responses above 65536 bytes are rejected and processes are cleaned'
else bad "oversized RPC rc=$RC output=$OUTPUT"; fi
export FAKE_OVERSIZED_RPC=0

printf 'case: binary provenance must match the worktree\n'
reset_case provenance-mismatch
sed 's/"git_sha":"[0-9a-f]*"/"git_sha":"000000000000"/' "$TMP/fake-citrate" >"$TMP/fake-citrate-mismatch"
chmod 0755 "$TMP/fake-citrate-mismatch"
run_harness "$TMP/fake-citrate-mismatch" "$TMP/bin:$PATH"
if [ "$RC" -eq 2 ] && grep -q 'does not match worktree HEAD' <<<"$OUTPUT"; then
  ok 'caller provenance variables cannot authorize a mismatched binary'
else bad "provenance mismatch rc=$RC output=$OUTPUT"; fi

printf 'case: runtime fingerprints must match the isolated probe\n'
reset_case runtime-mismatch
export FAKE_MISMATCH_RUNTIME=1
run_harness "$TMP/fake-citrate" "$TMP/bin:$PATH"
if [ "$RC" -eq 1 ] && grep -q 'does not match isolated probe' <<<"$OUTPUT"; then
  ok 'runtime fingerprint mismatch is rejected'
else bad "runtime mismatch rc=$RC output=$OUTPUT"; fi

printf 'case: production mode requires an expected binary digest\n'
reset_case production-contract
set +e
OUTPUT="$(PATH="$TMP/bin:$PATH" BIN="$TMP/fake-citrate" SCRATCH="$TMP/scratch-parent" \
  EVIDENCE_OUT="$EVIDENCE" HARNESS_TEST_MODE=0 "$HARNESS" 2>&1)"
RC=$?
set -e
if [ "$RC" -eq 2 ] && grep -q 'EXPECTED_BIN_SHA256' <<<"$OUTPUT"; then
  ok 'production mode rejects fixture execution without an expected digest contract'
else bad "production contract rc=$RC output=$OUTPUT"; fi

printf 'case: test fixtures cannot emit production PASS with a matching digest\n'
reset_case production-fixture
fixture_sha="$(sha256sum "$TMP/fake-citrate" | awk '{print $1}')"
set +e
OUTPUT="$(PATH="$TMP/bin:$PATH" BIN="$TMP/fake-citrate" EXPECTED_BIN_SHA256="$fixture_sha" \
  SCRATCH="$TMP/scratch-parent" EVIDENCE_OUT="$EVIDENCE" HARNESS_TEST_MODE=0 \
  START_TIMEOUT=1 LAG_TIMEOUT=1 CONVERGE_TIMEOUT=1 BINARY_PROBE_TIMEOUT=1 "$HARNESS" 2>&1)"
RC=$?
set -e
if [ "$RC" -ne 0 ] && [ ! -e "$EVIDENCE" ] && ! grep -q 'ACCEPTANCE PASS:' <<<"$OUTPUT"; then
  ok 'matching fixture digest still cannot produce production acceptance evidence'
else bad "production fixture rc=$RC output=$OUTPUT"; fi

printf 'case: missing and non-executable binaries are setup errors\n'
reset_case invalid-bin
run_harness "$TMP/missing" "$TMP/bin:$PATH"
missing_rc=$RC
printf '#!/usr/bin/env bash\nexit 0\n' >"$TMP/nonexec"; chmod 0644 "$TMP/nonexec"
run_harness "$TMP/nonexec" "$TMP/bin:$PATH"
nonexec_rc=$RC
set +e
default_scratch_output="$(env -u SCRATCH BIN="$TMP/missing" "$HARNESS" 2>&1)"
default_scratch_rc=$?
set -e
if [ "$missing_rc" -eq 2 ] && [ "$nonexec_rc" -eq 2 ] && [ "$default_scratch_rc" -eq 2 ] && \
  grep -q 'binary not found' <<<"$default_scratch_output"; then
  ok 'binary validation exits 2 and default /tmp scratch parent is accepted'
else bad "binary validation rc=$missing_rc/$nonexec_rc default-scratch=$default_scratch_rc output=$default_scratch_output"; fi

printf 'case: partial startup failure cleans every process and owned scratch\n'
reset_case cleanup-failure
cat >"$TMP/bin/fail-curl" <<'EOF'
#!/usr/bin/env bash
exit 7
EOF
chmod 0755 "$TMP/bin/fail-curl"
mkdir -p "$CASE_DIR/path"; cp "$TMP/bin/fail-curl" "$CASE_DIR/path/curl"
run_harness "$TMP/fake-citrate" "$CASE_DIR/path:$PATH"
if [ "$RC" -eq 1 ] && all_recorded_dead \
  && ! find "$TMP/scratch-parent" -maxdepth 1 -type d -name 'citrate-lagged-restart.*' ! -name 'citrate-lagged-restart-artifacts.*' -print -quit | grep -q .; then
  ok 'acceptance failure exits 1 and cleans processes/private scratch'
else bad "cleanup failure rc=$RC output=$OUTPUT"; fi

printf 'case: process-group fallback cleans descendants when ps races\n'
reset_case process-group-race
mkdir -p "$CASE_DIR/path"
cat >"$CASE_DIR/path/ps" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
chmod 0755 "$CASE_DIR/path/ps"
cp "$TMP/bin/curl" "$CASE_DIR/path/curl"
run_harness "$TMP/fake-citrate" "$CASE_DIR/path:$TMP/bin:$PATH"
if [ "$RC" -eq 1 ] && all_recorded_dead \
  && grep -q 'miner failed to start' <<<"$OUTPUT"; then
  ok 'setsid PID fallback terminates the full process group after ps discovery failure'
else bad "process-group fallback rc=$RC output=$OUTPUT"; fi

printf '\nlagged-sync restart harness tests: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
