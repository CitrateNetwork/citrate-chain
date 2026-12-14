#!/usr/bin/env bash
# Interrupt a genuinely lagged, advancing follower and prove that the same
# packaged binary safely resumes from the same data directory.
#
# Exit: 0 acceptance passed; 1 acceptance failed; 2 setup/usage error.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN_EXPLICIT=0
[ -z "${BIN+x}" ] || BIN_EXPLICIT=1
BIN="${BIN:-$ROOT/target/release/citrate}"
EXPECTED_BIN_SHA256="${EXPECTED_BIN_SHA256:-}"
EVIDENCE_OUT="${EVIDENCE_OUT:-${EVIDENCE_FILE:-$PWD/lagged-sync-restart-evidence.kv}}"
SCRATCH_PARENT_REQUESTED="${SCRATCH:-${TMPDIR:-/tmp}}"
KEEP_SCRATCH="${KEEP_SCRATCH:-0}"
HARNESS_TEST_MODE="${HARNESS_TEST_MODE:-0}"
HARNESS_TEST_WINDOWS_CURL="${HARNESS_TEST_WINDOWS_CURL:-}"
START_TIMEOUT="${START_TIMEOUT:-60}"
LAG_TIMEOUT="${LAG_TIMEOUT:-120}"
CONVERGE_TIMEOUT="${CONVERGE_TIMEOUT:-120}"
STOP_TIMEOUT="${STOP_TIMEOUT:-10}"
BINARY_PROBE_TIMEOUT="${BINARY_PROBE_TIMEOUT:-10}"
POLL_INTERVAL="${POLL_INTERVAL:-1}"
LAG_OBSERVE_INTERVAL="${LAG_OBSERVE_INTERVAL:-0.02}"
LAG_START_HEIGHT="${LAG_START_HEIGHT:-100}"
# Acceptance policy is intentionally not caller-overridable.
LAG_SAMPLES=3
MIN_LAG=10
HEIGHT_SPREAD=5
COMMON_DEPTH=5
THRASH_MAX=3
RPC_MAX_BYTES=65536
BASE_RPC="${BASE_RPC:-18920}"
BASE_P2P="${BASE_P2P:-30920}"
CHAIN_ID="${CHAIN_ID:-1337}"
COINBASE="${COINBASE:-0x4fAB35c8c5033c80b3a0452A873B81e6ED4ED732}"
THRASH_PATTERN='rebuilding state from genesis|beyond the in-memory reorg window|same-height-sibling wedge remediation'
MISMATCH_PATTERN='state[- ]root mismatch|inconsistent block|Rejected inconsistent|REJECT block'

CITRATE_STORAGE_KEY_VALUE=0000000000000000000000000000000000000000000000000000000000000001
CITRATE_BLOCK_V2_VALUE=1
ISOLATED_ENV_UNSETS=(
  -u CITRATE_CHAIN_ID
  -u CITRATE_PBA_HARDENING_HEIGHT
  -u CITRATE_AGENT_PRECOMPILES_HEIGHT
  -u CITRATE_EXACT_CREATE_CODE_HEIGHT
  -u CITRATE_VRF_CANONICAL_ENCODING_HEIGHT
  -u CITRATE_SUPPLY_HARDENING_HEIGHT
  -u CITRATE_STORAGE_ROOT_HARDENING_HEIGHT
  -u CITRATE_MPT_STATE_ROOT_HEIGHT
  -u CITRATE_VALUE_TRANSFER_ACTIVATION_HEIGHT
  -u CITRATE_CREATE_NONCE_FIX_ACTIVATION_HEIGHT
  -u CITRATE_MERGE_DEPTH_ACTIVATION_HEIGHT
  -u CITRATE_VALIDATOR_REGISTRY
  -u CITRATE_VALIDATOR_ACTIVATION_HEIGHT
)

declare -a TRACKED_PIDS=()
declare -a TRACKED_PGIDS=()
SCRATCH=""
SCRATCH_PARENT_PHYSICAL=""
SCRATCH_PHYSICAL=""
SCRATCH_ID=""
SCRATCH_SENTINEL_VALUE=""
ARTIFACT_DIR=""
EVIDENCE_TMP=""
IS_WSL_WINDOWS=0
RPC_CLIENT=""
RPC_CLIENT_NAME=""
STARTED_AT=$SECONDS

setup_error() { printf 'SETUP ERROR: %s\n' "$*" >&2; exit 2; }
acceptance_fail() { printf 'ACCEPTANCE FAIL: %s\n' "$*" >&2; exit 1; }

is_uint() { [[ "$1" =~ ^[0-9]+$ ]]; }
require_uint() {
  local name="$1" value="$2" minimum="$3"
  is_uint "$value" && [ "$value" -ge "$minimum" ] \
    || setup_error "$name must be an integer >= $minimum (got: $value)"
}

if [ "$#" -ne 0 ]; then
  setup_error "usage: $0 (configure with environment variables)"
fi

if [ "$HARNESS_TEST_MODE" = 0 ]; then
  PATH=/usr/bin:/bin
  export PATH
fi
for tool in awk basename cat cp dd dirname env find grep ln mkdir mktemp mv nohup ps rm sed setsid sleep stat timeout uname wc; do
  command -v "$tool" >/dev/null 2>&1 || setup_error "required tool not found: $tool"
done
if command -v sha256sum >/dev/null 2>&1; then
  SHA_TOOL=sha256sum
elif command -v shasum >/dev/null 2>&1; then
  SHA_TOOL=shasum
else
  setup_error "required SHA-256 tool not found (sha256sum or shasum)"
fi

require_uint START_TIMEOUT "$START_TIMEOUT" 1
require_uint LAG_TIMEOUT "$LAG_TIMEOUT" 1
require_uint CONVERGE_TIMEOUT "$CONVERGE_TIMEOUT" 1
require_uint STOP_TIMEOUT "$STOP_TIMEOUT" 1
require_uint BINARY_PROBE_TIMEOUT "$BINARY_PROBE_TIMEOUT" 1
require_uint POLL_INTERVAL "$POLL_INTERVAL" 1
is_positive_duration() {
  [[ "$1" =~ ^([0-9]+([.][0-9]+)?|[.][0-9]+)$ ]] && [[ "$1" =~ [1-9] ]]
}
is_positive_duration "$LAG_OBSERVE_INTERVAL" \
  || setup_error "LAG_OBSERVE_INTERVAL must be a positive decimal number of seconds (got: $LAG_OBSERVE_INTERVAL)"
require_uint LAG_START_HEIGHT "$LAG_START_HEIGHT" 1
require_uint BASE_RPC "$BASE_RPC" 1024
require_uint BASE_P2P "$BASE_P2P" 1024
require_uint CHAIN_ID "$CHAIN_ID" 1
case "$KEEP_SCRATCH" in
  0|1) ;;
  *) setup_error "KEEP_SCRATCH must be 0 or 1 (got: $KEEP_SCRATCH)" ;;
esac
case "$HARNESS_TEST_MODE" in
  0|1) ;;
  *) setup_error "HARNESS_TEST_MODE must be 0 or 1" ;;
esac
[ "$BASE_RPC" -lt 65434 ] || setup_error "BASE_RPC must leave room for follower and WebSocket ports"
[ "$BASE_P2P" -lt 65535 ] || setup_error "BASE_P2P must leave room for the follower port"
validate_ere() {
  local pattern="$1" rc
  printf '' | grep -Eq "$pattern"
  rc=$?
  [ "$rc" -le 1 ] || setup_error "invalid extended regular expression: $pattern"
}
validate_ere "$THRASH_PATTERN"
validate_ere "$MISMATCH_PATTERN"

validate_scratch_parent() {
  local path="$1"
  case "$path" in
    *$'\n'*|*$'\r'*) setup_error "SCRATCH must be a single-line path" ;;
    /*) ;;
    *) setup_error "caller-provided SCRATCH must be an absolute path" ;;
  esac
  case "$path" in
    /|*/.|*/..|*/./*|*/../*|*//*)
      setup_error "refusing dangerous SCRATCH parent: $path"
      ;;
  esac
  [ -d "$path" ] || setup_error "SCRATCH parent does not exist: $path"
}
validate_scratch_parent "$SCRATCH_PARENT_REQUESTED"

[ -f "$BIN" ] || setup_error "binary not found: $BIN"
[ -x "$BIN" ] || setup_error "binary is not executable: $BIN"
case "$BIN" in /*) ;; *) setup_error "binary path must be absolute: $BIN" ;; esac
if [ "$HARNESS_TEST_MODE" = 0 ]; then
  [ "$BIN_EXPLICIT" -eq 1 ] \
    || setup_error "BIN must explicitly name the extracted candidate release executable in production mode"
  [ ! -L "$BIN" ] || setup_error "production binary must not be a symlink: $BIN"
  [[ "$EXPECTED_BIN_SHA256" =~ ^[0-9a-fA-F]{64}$ ]] \
    || setup_error "EXPECTED_BIN_SHA256 must be a 64-digit SHA-256 in production mode"
  EXPECTED_BIN_SHA256="${EXPECTED_BIN_SHA256,,}"
fi
BIN_DIR="$(cd "$(dirname "$BIN")" && pwd)" || setup_error "cannot resolve binary directory"
BIN="$BIN_DIR/$(basename "$BIN")"
case "$BIN$EVIDENCE_OUT$HARNESS_TEST_WINDOWS_CURL" in *$'\n'*|*$'\r'*) setup_error "binary, evidence, and client paths must be single-line" ;; esac

case "$BIN" in
  *.exe|*.EXE)
    if [ -n "${WSL_DISTRO_NAME:-}" ] || [ -e /proc/sys/fs/binfmt_misc/WSLInterop ]; then
      IS_WSL_WINDOWS=1
    fi
    ;;
esac
if [ "$IS_WSL_WINDOWS" -eq 1 ]; then
  if [ "$HARNESS_TEST_MODE" = 1 ]; then
    WSLPATH="$(command -v wslpath)" || setup_error "wslpath is required for a Windows binary under WSL"
  else
    WSLPATH=/usr/bin/wslpath
    [ -x "$WSLPATH" ] || setup_error "system wslpath is required for a Windows binary under WSL"
  fi
  if [ "$HARNESS_TEST_MODE" = 1 ] && [ -n "$HARNESS_TEST_WINDOWS_CURL" ]; then
    RPC_CLIENT="$HARNESS_TEST_WINDOWS_CURL"
  elif [ -f /mnt/c/Windows/System32/curl.exe ] && [ -x /mnt/c/Windows/System32/curl.exe ] \
    && [ ! -L /mnt/c/Windows/System32/curl.exe ]; then
    RPC_CLIENT=/mnt/c/Windows/System32/curl.exe
  else
    setup_error "Windows curl.exe is required to query a Windows node's loopback RPC from WSL"
  fi
  [ -x "$RPC_CLIENT" ] || setup_error "Windows RPC client is not executable: $RPC_CLIENT"
  RPC_CLIENT_NAME=windows-curl
else
  if [ "$HARNESS_TEST_MODE" = 1 ]; then
    RPC_CLIENT="$(command -v curl)" || setup_error "required tool not found: curl"
  elif [ -f /usr/bin/curl ] && [ -x /usr/bin/curl ] && [ ! -L /usr/bin/curl ]; then
    RPC_CLIENT=/usr/bin/curl
  elif [ -f /bin/curl ] && [ -x /bin/curl ] && [ ! -L /bin/curl ]; then
    RPC_CLIENT=/bin/curl
  else
    setup_error "approved system curl not found at /usr/bin/curl or /bin/curl"
  fi
  RPC_CLIENT_NAME=linux-curl
fi

binary_digest() {
  local output digest
  if [ "$SHA_TOOL" = sha256sum ]; then
    output="$(sha256sum -- "$BIN")" || return 1
  else
    output="$(shasum -a 256 -- "$BIN")" || return 1
  fi
  digest="${output%%[[:space:]]*}"
  [[ "$digest" =~ ^[0-9a-fA-F]{64}$ ]] || return 1
  printf '%s\n' "${digest,,}"
}
BINARY_SHA256="$(binary_digest)" || setup_error "failed to hash binary: $BIN"
if [ "$HARNESS_TEST_MODE" = 0 ] && [ "$BINARY_SHA256" != "$EXPECTED_BIN_SHA256" ]; then
  setup_error "binary SHA-256 mismatch: expected $EXPECTED_BIN_SHA256, got $BINARY_SHA256"
fi
# Verify the digest contract before executing even the side-effect-free help probe.
timeout "$BINARY_PROBE_TIMEOUT" "$BIN" --help >/dev/null 2>&1 \
  || setup_error "binary failed the bounded --help probe: $BIN"

GIT_CLIENT_NAME=git
GIT_ROOT="$ROOT"
if command -v git >/dev/null 2>&1 && git -C "$ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
  GIT_CLIENT="$(command -v git)"
elif { [ -n "${WSL_DISTRO_NAME:-}" ] || [ -e /proc/sys/fs/binfmt_misc/WSLInterop ]; } \
  && [ -x '/mnt/c/Program Files/Git/cmd/git.exe' ]; then
  GIT_CLIENT='/mnt/c/Program Files/Git/cmd/git.exe'
  [ -x /usr/bin/wslpath ] || setup_error "system wslpath is unavailable for Windows Git"
  GIT_ROOT="$(/usr/bin/wslpath -w "$ROOT")" || setup_error "cannot convert worktree path for Windows Git"
  GIT_CLIENT_NAME=windows-git
else
  setup_error "no Git client can resolve this worktree"
fi
SOURCE_SHA="$("$GIT_CLIENT" -C "$GIT_ROOT" rev-parse --verify 'HEAD^{commit}' 2>/dev/null)" \
  || setup_error "repository HEAD cannot be resolved"
SOURCE_SHA="${SOURCE_SHA,,}"
[[ "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]] || setup_error "repository HEAD is not a full SHA-1 commit ID"
WORKTREE_DIRTY=false
GIT_STATUS="$("$GIT_CLIENT" -C "$GIT_ROOT" status --porcelain --untracked-files=all 2>/dev/null)" \
  || setup_error "repository worktree status cannot be determined"
[ -z "$GIT_STATUS" ] || WORKTREE_DIRTY=true
if [ "$HARNESS_TEST_MODE" = 0 ] && [ "$WORKTREE_DIRTY" = true ]; then
  setup_error "production acceptance requires a clean worktree, including no untracked files"
fi

physical_dir() { (cd -P "$1" 2>/dev/null && pwd -P); }
stat_identity() {
  stat -c '%d:%i:%u' "$1" 2>/dev/null || stat -f '%d:%i:%u' "$1" 2>/dev/null
}
SCRATCH_PARENT_PHYSICAL="$(physical_dir "$SCRATCH_PARENT_REQUESTED")" \
  || setup_error "cannot resolve SCRATCH parent physically"
SCRATCH="$(mktemp -d "$SCRATCH_PARENT_PHYSICAL/citrate-lagged-restart.XXXXXX")" \
  || setup_error "cannot create private scratch child"
chmod 700 "$SCRATCH" || setup_error "cannot make scratch private"
SCRATCH_PHYSICAL="$(physical_dir "$SCRATCH")" || setup_error "cannot resolve scratch physically"
case "$SCRATCH_PHYSICAL" in "$SCRATCH_PARENT_PHYSICAL"/citrate-lagged-restart.*) ;; *) setup_error "scratch escaped its parent" ;; esac
SCRATCH_ID="$(stat_identity "$SCRATCH_PHYSICAL")" || setup_error "cannot identify scratch"
SCRATCH_SENTINEL_VALUE="citrate-lagged-restart:$SCRATCH_ID:${BASHPID:-$$}:$RANDOM"
printf '%s\n' "$SCRATCH_SENTINEL_VALUE" >"$SCRATCH/.citrate-harness-owner" \
  || setup_error "cannot write scratch ownership sentinel"
chmod 600 "$SCRATCH/.citrate-harness-owner" || setup_error "cannot protect scratch ownership sentinel"

safe_remove_scratch() {
  local now_physical now_id now_sentinel
  [ -n "$SCRATCH" ] && [ -d "$SCRATCH" ] && [ ! -L "$SCRATCH" ] || return 1
  now_physical="$(physical_dir "$SCRATCH")" || return 1
  now_id="$(stat_identity "$SCRATCH")" || return 1
  now_sentinel="$(cat "$SCRATCH/.citrate-harness-owner" 2>/dev/null)" || return 1
  [ "$now_physical" = "$SCRATCH_PHYSICAL" ] && [ "$now_id" = "$SCRATCH_ID" ] \
    && [ "$now_sentinel" = "$SCRATCH_SENTINEL_VALUE" ] || return 1
  case "$now_physical" in "$SCRATCH_PARENT_PHYSICAL"/citrate-lagged-restart.*) ;; *) return 1 ;; esac
  rm -rf -- "${SCRATCH:?}"
}
trap 'safe_remove_scratch || true' EXIT

case "$EVIDENCE_OUT" in
  /*) ;;
  *) EVIDENCE_OUT="$PWD/$EVIDENCE_OUT" ;;
esac
[ ! -e "$EVIDENCE_OUT" ] && [ ! -L "$EVIDENCE_OUT" ] \
  || setup_error "evidence output already exists; refusing overwrite: $EVIDENCE_OUT"
EVIDENCE_PARENT="$(physical_dir "$(dirname "$EVIDENCE_OUT")")" \
  || setup_error "evidence parent must already exist"
EVIDENCE_OUT="$EVIDENCE_PARENT/$(basename "$EVIDENCE_OUT")"

sanitize_file() {
  local input="$1" output="$2" staged="$2.pem-redacted"
  if ! awk '
    /-----BEGIN [A-Z0-9 _-]*PRIVATE KEY-----/ { in_key=1; print "[REDACTED PRIVATE KEY BLOCK]"; next }
    in_key && /-----END [A-Z0-9 _-]*PRIVATE KEY-----/ { in_key=0; next }
    in_key { next }
    { print }
    END { if (in_key) exit 42 }
  ' "$input" >"$staged"; then
    rm -f -- "$staged" "$output"
    return 1
  fi
  if ! sed -E \
    -e 's/((storage|private|secret)[_ -]?key[[:space:]]*[:=][[:space:]]*)[^[:space:]]+/\1<redacted>/Ig' \
    "$staged" >"$output"; then
    rm -f -- "$staged" "$output"
    return 1
  fi
  rm -f -- "$staged"
  if grep -Eiq -- '-----BEGIN [A-Z0-9 _-]*PRIVATE KEY-----|-----END [A-Z0-9 _-]*PRIVATE KEY-----' "$output"; then
    rm -f -- "$output"
    return 1
  fi
}

retain_sanitized_artifacts() {
  [ "$KEEP_SCRATCH" = 1 ] || return 0
  ARTIFACT_DIR="$(mktemp -d "$SCRATCH_PARENT_PHYSICAL/citrate-lagged-restart-artifacts.XXXXXX")" || return 1
  chmod 700 "$ARTIFACT_DIR" || return 1
  mkdir "$ARTIFACT_DIR/logs" "$ARTIFACT_DIR/config" || return 1
  local src name
  for src in "$SCRATCH/logs/miner.log" "$SCRATCH/logs/follower-run1.log" "$SCRATCH/logs/follower-run2.log"; do
    [ -f "$src" ] || continue
    name="$(basename "$src")"
    sanitize_file "$src" "$ARTIFACT_DIR/logs/$name" || return 1
  done
  [ ! -f "$SCRATCH/miner/profile/node.toml" ] || sanitize_file "$SCRATCH/miner/profile/node.toml" "$ARTIFACT_DIR/config/miner-node.toml" || return 1
  [ ! -f "$SCRATCH/follower/profile/node.toml" ] || sanitize_file "$SCRATCH/follower/profile/node.toml" "$ARTIFACT_DIR/config/follower-node.toml" || return 1
  [ ! -f "$EVIDENCE_OUT" ] || cp "$EVIDENCE_OUT" "$ARTIFACT_DIR/evidence.kv" || return 1
  printf 'allowlist=logs/*.log,config/*-node.toml,evidence.kv\nsource_sha=%s\nbinary_sha256=%s\n' \
    "$SOURCE_SHA" "$BINARY_SHA256" >"$ARTIFACT_DIR/MANIFEST.kv" || return 1
  printf 'sanitized artifacts preserved: %s\n' "$ARTIFACT_DIR" >&2
}

group_alive() {
  local pgid="$1"
  kill -0 -- "-$pgid" 2>/dev/null
}

stop_tracked() {
  local wanted_pid="$1" i pid pgid deadline
  for i in "${!TRACKED_PIDS[@]}"; do
    pid="${TRACKED_PIDS[$i]}"
    [ "$pid" = "$wanted_pid" ] || continue
    pgid="${TRACKED_PGIDS[$i]}"
    if [ -n "$pgid" ] && [ "$pgid" = "$pid" ]; then
      kill -TERM -- "-$pgid" 2>/dev/null || true
      deadline=$((SECONDS + STOP_TIMEOUT))
      while group_alive "$pgid" && [ "$SECONDS" -lt "$deadline" ]; do sleep 1; done
      group_alive "$pgid" && kill -KILL -- "-$pgid" 2>/dev/null || true
    else
      kill -TERM -- "$pid" 2>/dev/null || true
    fi
    wait "$pid" 2>/dev/null || true
    TRACKED_PIDS[$i]=""
    TRACKED_PGIDS[$i]=""
    return 0
  done
  return 1
}

cleanup() {
  local rc=$? i pid
  for i in "${!TRACKED_PIDS[@]}"; do
    pid="${TRACKED_PIDS[$i]}"
    [ -n "$pid" ] && stop_tracked "$pid" || true
  done
  retain_sanitized_artifacts || { printf 'cleanup: failed to retain sanitized artifacts\n' >&2; [ "$rc" -ne 0 ] || rc=2; }
  if [ -n "$EVIDENCE_TMP" ]; then
    rm -f -- "$EVIDENCE_TMP" || { printf 'cleanup: failed to remove staged evidence\n' >&2; [ "$rc" -ne 0 ] || rc=2; }
    EVIDENCE_TMP=""
  fi
  safe_remove_scratch || { printf 'cleanup: refused unsafe scratch deletion: %s\n' "$SCRATCH" >&2; [ "$rc" -ne 0 ] || rc=2; }
  trap - EXIT
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

track_process_group() {
  local pid="$1" pgid="" attempt
  TRACKED_PIDS+=("$pid")
  # setsid makes the launched PID the process-group leader. Keep that safe
  # fallback even when ps races with an early startup failure.
  TRACKED_PGIDS+=("$pid")
  for attempt in 1 2 3 4 5; do
    kill -0 "$pid" 2>/dev/null || return 1
    pgid="$(ps -o pgid= -p "$pid" 2>/dev/null)" || pgid=""
    pgid="${pgid//[[:space:]]/}"
    if [ "$pgid" = "$pid" ]; then
      TRACKED_PGIDS[$((${#TRACKED_PGIDS[@]} - 1))]="$pgid"
      return 0
    fi
    sleep 1
  done
  return 1
}

node_path_arg() {
  if [ "$IS_WSL_WINDOWS" -eq 1 ]; then
    "$WSLPATH" -w "$1"
  else
    printf '%s\n' "$1"
  fi
}

toml_escape() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  printf '%s\n' "$value"
}

write_node_config() {
  local role="$1" data_dir_arg="$2" config_file="$3" rpc_port="$4" p2p_port="$5" ws_port="$6"
  local mining_enabled=false escaped_data_dir
  [ "$role" = miner ] && mining_enabled=true
  escaped_data_dir="$(toml_escape "$data_dir_arg")" || return 1
  {
    printf '[chain]\n'
    printf 'chain_id = %s\n' "$CHAIN_ID"
    printf 'block_time = 1\n'
    printf 'genesis_profile = "default"\n'
    printf 'ghostdag_k = 18\n'
    printf 'pba_hardening_height = 0\n'
    printf 'vrf_canonical_encoding_height = 0\n'
    printf 'dev_profile = true\n\n'
    printf '[network]\n'
    printf 'listen_addr = "127.0.0.1:%s"\n' "$p2p_port"
    printf 'bootstrap_nodes = []\n'
    printf 'max_peers = 50\n\n'
    printf '[rpc]\n'
    printf 'enabled = true\n'
    printf 'listen_addr = "127.0.0.1:%s"\n' "$rpc_port"
    printf 'ws_addr = "127.0.0.1:%s"\n\n' "$ws_port"
    printf '[storage]\n'
    printf 'data_dir = "%s"\n' "$escaped_data_dir"
    printf 'pruning = false\n'
    printf 'keep_blocks = 100000\n\n'
    printf '[mining]\n'
    printf 'enabled = %s\n' "$mining_enabled"
    printf 'coinbase = "0000000000000000000000000000000000000000000000000000000000000000"\n'
    printf 'target_block_time = 1\n'
    printf 'min_gas_price = 1000000000\n'
  } >"$config_file"
}

MINER_DIR="$SCRATCH/miner"
FOLLOWER_DIR="$SCRATCH/follower"
LOG_DIR="$SCRATCH/logs"
MINER_PROFILE_DIR="$MINER_DIR/profile"
MINER_CONFIG="$MINER_PROFILE_DIR/node.toml"
mkdir -p "$LOG_DIR" "$MINER_PROFILE_DIR" || setup_error "cannot create isolated miner directories"
MINER_DATA_ARG="$(node_path_arg "$MINER_DIR")" || setup_error "cannot convert isolated miner data path"
MINER_PROFILE_ARG="$(node_path_arg "$MINER_PROFILE_DIR")" || setup_error "cannot convert isolated miner profile path"
MINER_CONFIG_ARG="$(node_path_arg "$MINER_CONFIG")" || setup_error "cannot convert isolated miner config path"
write_node_config miner "$MINER_DATA_ARG" "$MINER_CONFIG" "$BASE_RPC" "$BASE_P2P" "$((BASE_RPC + 100))" \
  || setup_error "cannot write isolated miner config"

PROBE_ENV=(env)
if [ "$HARNESS_TEST_MODE" = 1 ]; then PROBE_ENV+=("${ISOLATED_ENV_UNSETS[@]}"); else PROBE_ENV+=(-i); fi
PROBE_ENV+=(PATH="$PATH" HOME="$MINER_PROFILE_ARG" USERPROFILE="$MINER_PROFILE_ARG" \
  CITRATE_CONFIG="$MINER_CONFIG_ARG" CITRATE_STORAGE_KEY="$CITRATE_STORAGE_KEY_VALUE" \
  CITRATE_BLOCK_V2="$CITRATE_BLOCK_V2_VALUE")
if [ "$IS_WSL_WINDOWS" -eq 1 ] && [ -n "${WSL_INTEROP:-}" ]; then PROBE_ENV+=(WSL_INTEROP="$WSL_INTEROP"); fi
if [ "$IS_WSL_WINDOWS" -eq 1 ] && [ -n "${WSL_DISTRO_NAME:-}" ]; then PROBE_ENV+=(WSL_DISTRO_NAME="$WSL_DISTRO_NAME"); fi
PROVENANCE_JSON="$("${PROBE_ENV[@]}" timeout "$BINARY_PROBE_TIMEOUT" "$BIN" \
    --config "$MINER_CONFIG_ARG" --network local \
    --data-dir "$MINER_DATA_ARG" --chain-id "$CHAIN_ID" consensus --json 2>/dev/null)" \
  || setup_error "binary failed the bounded isolated consensus provenance probe"
if [[ "$PROVENANCE_JSON" =~ \"git_sha\"[[:space:]]*:[[:space:]]*\"([0-9a-fA-F]{12,40})\" ]]; then
  BINARY_GIT_SHA="${BASH_REMATCH[1],,}"
else
  setup_error "binary consensus manifest has no valid embedded git_sha"
fi
[[ "$PROVENANCE_JSON" =~ \"git_dirty\"[[:space:]]*:[[:space:]]*false ]] \
  || setup_error "binary consensus manifest reports a dirty or malformed build"
[[ "$PROVENANCE_JSON" =~ \"fingerprint\"[[:space:]]*:[[:space:]]*\"(0x[0-9a-fA-F]{32})\" ]] \
  || setup_error "binary consensus manifest has no valid 32-hex fingerprint"
CONSENSUS_FINGERPRINT="${BASH_REMATCH[1],,}"
[ "${SOURCE_SHA:0:${#BINARY_GIT_SHA}}" = "$BINARY_GIT_SHA" ] \
  || setup_error "binary embedded git $BINARY_GIT_SHA does not match worktree HEAD $SOURCE_SHA"

# start_node <miner|follower> <data-dir> <log-file> <output-variable>
# The caller receives the exact PID started by this shell; no process-name
# lookup is used anywhere in the harness.
start_node() {
  local role="$1" data_dir="$2" log_file="$3" output_var="$4"
  local rpc_port p2p_port ws_port pid profile_dir="$data_dir/profile"
  local data_dir_arg profile_arg config_file config_arg
  local -a args node_env
  if [ "$role" = miner ]; then
    rpc_port="$BASE_RPC"; p2p_port="$BASE_P2P"; ws_port=$((BASE_RPC + 100))
  else
    rpc_port=$((BASE_RPC + 1)); p2p_port=$((BASE_P2P + 1)); ws_port=$((BASE_RPC + 101))
  fi
  mkdir -p "$data_dir" "$profile_dir" || return 1
  data_dir_arg="$(node_path_arg "$data_dir")" || return 1
  profile_arg="$(node_path_arg "$profile_dir")" || return 1
  config_file="$profile_dir/node.toml"
  config_arg="$(node_path_arg "$config_file")" || return 1
  if [ ! -f "$config_file" ]; then
    write_node_config "$role" "$data_dir_arg" "$config_file" "$rpc_port" "$p2p_port" "$ws_port" || return 1
  fi
  args=(--config "$config_arg" --network local --data-dir "$data_dir_arg" --p2p-addr "127.0.0.1:$p2p_port" \
        --rpc-addr "127.0.0.1:$rpc_port" --chain-id "$CHAIN_ID")
  if [ "$role" = miner ]; then
    args+=(--mine --coinbase "$COINBASE" --bootstrap)
  else
    args+=(--bootstrap-nodes "127.0.0.1:$BASE_P2P")
  fi
  node_env=(env)
  if [ "$HARNESS_TEST_MODE" = 1 ]; then node_env+=("${ISOLATED_ENV_UNSETS[@]}"); else node_env+=(-i); fi
  node_env+=(PATH="$PATH" HOME="$profile_arg" USERPROFILE="$profile_arg" CITRATE_CONFIG="$config_arg" \
    CITRATE_STORAGE_KEY="$CITRATE_STORAGE_KEY_VALUE" CITRATE_BLOCK_V2="$CITRATE_BLOCK_V2_VALUE")
  if [ "$IS_WSL_WINDOWS" -eq 1 ] && [ -n "${WSL_INTEROP:-}" ]; then node_env+=(WSL_INTEROP="$WSL_INTEROP"); fi
  if [ "$IS_WSL_WINDOWS" -eq 1 ] && [ -n "${WSL_DISTRO_NAME:-}" ]; then node_env+=(WSL_DISTRO_NAME="$WSL_DISTRO_NAME"); fi
  "${node_env[@]}" setsid nohup "$BIN" "${args[@]}" </dev/null >"$log_file" 2>&1 &
  pid=$!
  if ! track_process_group "$pid"; then
    stop_tracked "$pid" 2>/dev/null || true
    return 1
  fi
  printf -v "$output_var" '%s' "$pid"
}

rpc() {
  local port="$1" payload="$2" body bytes
  local -a statuses
  body="$(mktemp "$SCRATCH/.rpc-response.XXXXXX")" || return 1
  env -u http_proxy -u HTTP_PROXY -u https_proxy -u HTTPS_PROXY \
    -u all_proxy -u ALL_PROXY -u no_proxy -u NO_PROXY \
    "$RPC_CLIENT" -q --noproxy '*' -fsS --max-time 5 --max-filesize "$RPC_MAX_BYTES" \
    -X POST "http://127.0.0.1:$port" -H 'content-type: application/json' --data "$payload" 2>/dev/null \
    | dd bs=$((RPC_MAX_BYTES + 1)) count=1 iflag=fullblock status=none >"$body"
  statuses=("${PIPESTATUS[@]}")
  bytes="$(wc -c <"$body")" || { rm -f -- "$body"; return 1; }
  if [ "${statuses[0]}" -ne 0 ] || [ "${statuses[1]}" -ne 0 ] || [ "$bytes" -gt "$RPC_MAX_BYTES" ]; then
    rm -f -- "$body"
    return 1
  fi
  cat -- "$body"
  local rc=$?
  rm -f -- "$body"
  return "$rc"
}

tracked_alive() {
  local wanted_pid="$1" pid
  kill -0 "$wanted_pid" 2>/dev/null || return 1
  for pid in "${TRACKED_PIDS[@]}"; do [ "$pid" = "$wanted_pid" ] && return 0; done
  return 1
}

height() {
  local response hex
  response="$(rpc "$1" '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}')" || return 1
  [[ "$response" =~ \"result\"[[:space:]]*:[[:space:]]*\"0x([0-9a-fA-F]+)\" ]] || return 1
  hex="${BASH_REMATCH[1]}"
  printf '%d\n' "$((16#$hex))"
}

height_for_node() {
  local pid="$1" port="$2" h
  tracked_alive "$pid" || return 1
  h="$(height "$port")" || return 1
  tracked_alive "$pid" || return 1
  printf '%s\n' "$h"
}

block_field() {
  local port="$1" block_height="$2" field="$3" response pattern
  response="$(rpc "$port" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$(printf '0x%x' "$block_height")\",false]}")" || return 1
  pattern="\"${field}\"[[:space:]]*:[[:space:]]*\"(0x[0-9a-fA-F]+)\""
  [[ "$response" =~ $pattern ]] || return 1
  printf '%s\n' "${BASH_REMATCH[1],,}"
}

block_field_for_node() {
  local pid="$1" port="$2" block_height="$3" field="$4" value
  tracked_alive "$pid" || return 1
  value="$(block_field "$port" "$block_height" "$field")" || return 1
  tracked_alive "$pid" || return 1
  printf '%s\n' "$value"
}

marker_count() {
  local pattern="$1" total=0 file count rc
  shift
  for file in "$@"; do
    count="$(grep -Eic "$pattern" "$file" 2>/dev/null)"
    rc=$?
    if [ "$rc" -eq 1 ]; then
      count=0
    elif [ "$rc" -ne 0 ]; then
      acceptance_fail "failed to scan follower log: $file"
    fi
    is_uint "$count" || acceptance_fail "invalid marker count while scanning $file"
    total=$((total + count))
  done
  printf '%d\n' "$total"
}

runtime_fingerprints() {
  local file="$1"
  local -a manifests combined
  mapfile -t manifests < <(sed -nE 's/.*Consensus manifest:.*fingerprint=(0x[0-9a-fA-F]{32})([^0-9a-fA-F]|$).*/\1/p' "$file")
  mapfile -t combined < <(sed -nE 's/.*Consensus fingerprint (0x[0-9a-fA-F]{32}) with activation .* = (0x[0-9a-fA-F]{32})([^0-9a-fA-F]|$).*/\1 \2/p' "$file")
  [ "${#manifests[@]}" -eq 1 ] && [ "${#combined[@]}" -eq 1 ] || return 1
  manifests[0]="${manifests[0],,}"
  combined[0]="${combined[0],,}"
  [ "${combined[0]%% *}" = "${manifests[0]}" ] || return 1
  printf '%s %s\n' "${manifests[0]}" "${combined[0]#* }"
}

wait_for_height() {
  local pid="$1" port="$2" target="$3" timeout="$4" deadline h
  deadline=$((SECONDS + timeout))
  while [ "$SECONDS" -lt "$deadline" ]; do
    tracked_alive "$pid" || return 1
    h="$(height_for_node "$pid" "$port")" || h=0
    [ "$h" -ge "$target" ] && return 0
    sleep "$POLL_INTERVAL"
  done
  return 1
}

MINER_LOG="$LOG_DIR/miner.log"
FOLLOWER_LOG_1="$LOG_DIR/follower-run1.log"
FOLLOWER_LOG_2="$LOG_DIR/follower-run2.log"

printf 'lagged-sync restart acceptance: binary=%s sha256=%s scratch=%s\n' \
  "$BIN" "$BINARY_SHA256" "$SCRATCH"

MINER_PID=""
FOLLOWER_OLD_PID=""
FOLLOWER_NEW_PID=""
# The production pipeline engages above a 64-height gap and advances in
# 64-height windows. Reserve one real window per required increase so a short
# caller target cannot collapse into the single legacy-sync burst seen in #502.
SYNC_WINDOW_HEIGHTS=64
REQUIRED_LAG_START=$((MIN_LAG + SYNC_WINDOW_HEIGHTS * (LAG_SAMPLES - 1)))
if [ "$LAG_START_HEIGHT" -ge "$REQUIRED_LAG_START" ]; then
  PREMINE_TARGET="$LAG_START_HEIGHT"
else
  PREMINE_TARGET="$REQUIRED_LAG_START"
fi
PREMINE_TIMEOUT=$((PREMINE_TARGET * 2 + 30))
[ "$START_TIMEOUT" -ge "$PREMINE_TIMEOUT" ] && PREMINE_TIMEOUT="$START_TIMEOUT"
if [ "$HARNESS_TEST_MODE" = 1 ]; then PREMINE_TIMEOUT="$START_TIMEOUT"; fi
printf 'lag observation setup: requested_height=%s premine_target=%s production_timeout=%ss samples=%s minimum_lag=%s observe_interval=%ss\n' \
  "$LAG_START_HEIGHT" "$PREMINE_TARGET" "$PREMINE_TIMEOUT" "$LAG_SAMPLES" "$MIN_LAG" "$LAG_OBSERVE_INTERVAL"
start_node miner "$MINER_DIR" "$MINER_LOG" MINER_PID \
  || acceptance_fail "miner failed to start (see $MINER_LOG)"
wait_for_height "$MINER_PID" "$BASE_RPC" "$PREMINE_TARGET" "$PREMINE_TIMEOUT" \
  || acceptance_fail "miner did not reach pre-mine height $PREMINE_TARGET within ${PREMINE_TIMEOUT}s"

start_node follower "$FOLLOWER_DIR" "$FOLLOWER_LOG_1" FOLLOWER_OLD_PID \
  || acceptance_fail "follower failed to start (see $FOLLOWER_LOG_1)"

sample_count=0
previous_follower=-1
first_follower=-1
pre_miner=0
pre_follower=0
lag_deadline=$((SECONDS + LAG_TIMEOUT))
while [ "$SECONDS" -lt "$lag_deadline" ] && [ "$sample_count" -lt "$LAG_SAMPLES" ]; do
  miner_height="$(height_for_node "$MINER_PID" "$BASE_RPC")" || acceptance_fail "miner exited or RPC became unavailable during lag sampling"
  follower_height="$(height_for_node "$FOLLOWER_OLD_PID" "$((BASE_RPC + 1))")" || follower_height=-1
  if [ "$follower_height" -gt "$previous_follower" ] && [ "$follower_height" -ge 0 ]; then
    lag=$((miner_height - follower_height))
    if [ "$lag" -lt "$MIN_LAG" ]; then
      acceptance_fail "follower caught too close to miner before interruption (lag=$lag, minimum=$MIN_LAG)"
    fi
    [ "$first_follower" -ge 0 ] || first_follower="$follower_height"
    previous_follower="$follower_height"
    pre_miner="$miner_height"
    pre_follower="$follower_height"
    sample_count=$((sample_count + 1))
    printf 'lag sample %d/%d: miner=%d follower=%d lag=%d\n' \
      "$sample_count" "$LAG_SAMPLES" "$miner_height" "$follower_height" "$lag"
  fi
  [ "$sample_count" -lt "$LAG_SAMPLES" ] && sleep "$LAG_OBSERVE_INTERVAL"
done
[ "$sample_count" -eq "$LAG_SAMPLES" ] \
  || acceptance_fail "did not observe $LAG_SAMPLES increasing lagged-follower samples within ${LAG_TIMEOUT}s"
[ "$pre_follower" -gt "$first_follower" ] \
  || acceptance_fail "follower height did not increase across interruption samples"

printf 'interrupting follower pid=%s at miner=%d follower=%d\n' \
  "$FOLLOWER_OLD_PID" "$pre_miner" "$pre_follower"
stop_tracked "$FOLLOWER_OLD_PID" \
  || acceptance_fail "old follower PID was not tracked"
kill -0 "$FOLLOWER_OLD_PID" 2>/dev/null \
  && acceptance_fail "old follower PID $FOLLOWER_OLD_PID is still alive after stop"
RESTART_BINARY_SHA256="$(binary_digest)" \
  || setup_error "failed to re-hash binary before follower restart"
[ "$RESTART_BINARY_SHA256" = "$BINARY_SHA256" ] \
  || setup_error "binary changed in place before follower restart"

# FOLLOWER_DIR is deliberately reused without deletion or mutation.
start_node follower "$FOLLOWER_DIR" "$FOLLOWER_LOG_2" FOLLOWER_NEW_PID \
  || acceptance_fail "replacement follower failed to start (see $FOLLOWER_LOG_2)"
[ "$FOLLOWER_NEW_PID" != "$FOLLOWER_OLD_PID" ] \
  || acceptance_fail "replacement follower reused old PID $FOLLOWER_OLD_PID"

post_miner=0
post_follower=0
common_height=0
common_hash=""
common_state_root=""
converged=0
converge_deadline=$((SECONDS + CONVERGE_TIMEOUT))
while [ "$SECONDS" -lt "$converge_deadline" ]; do
  post_miner="$(height_for_node "$MINER_PID" "$BASE_RPC")" || acceptance_fail "miner exited or RPC became unavailable during convergence"
  post_follower="$(height_for_node "$FOLLOWER_NEW_PID" "$((BASE_RPC + 1))")" || post_follower=0
  if [ "$post_miner" -gt "$pre_miner" ]; then
    if [ "$post_miner" -ge "$post_follower" ]; then spread=$((post_miner - post_follower)); else spread=$((post_follower - post_miner)); fi
    if [ "$spread" -le "$HEIGHT_SPREAD" ]; then
      if [ "$post_miner" -le "$post_follower" ]; then common_height="$post_miner"; else common_height="$post_follower"; fi
      common_height=$((common_height - COMMON_DEPTH))
      if [ "$common_height" -gt 0 ]; then
        miner_hash="$(block_field_for_node "$MINER_PID" "$BASE_RPC" "$common_height" hash)" || miner_hash=""
        follower_hash="$(block_field_for_node "$FOLLOWER_NEW_PID" "$((BASE_RPC + 1))" "$common_height" hash)" || follower_hash=""
        miner_root="$(block_field_for_node "$MINER_PID" "$BASE_RPC" "$common_height" stateRoot)" || miner_root=""
        follower_root="$(block_field_for_node "$FOLLOWER_NEW_PID" "$((BASE_RPC + 1))" "$common_height" stateRoot)" || follower_root=""
        if [ -n "$miner_hash" ] && [ "$miner_hash" = "$follower_hash" ] \
          && [ -n "$miner_root" ] && [ "$miner_root" = "$follower_root" ]; then
          common_hash="$miner_hash"
          common_state_root="$miner_root"
          converged=1
          break
        fi
      fi
    fi
  fi
  sleep "$POLL_INTERVAL"
done
[ "$converged" -eq 1 ] \
  || acceptance_fail "nodes did not safely converge within ${CONVERGE_TIMEOUT}s (miner=$post_miner follower=$post_follower)"

read -r MINER_RUNTIME_FINGERPRINT MINER_ACTIVATION_FINGERPRINT < <(runtime_fingerprints "$MINER_LOG") \
  || acceptance_fail "miner log has missing, duplicate, or malformed runtime fingerprints"
read -r FOLLOWER_RUN1_RUNTIME_FINGERPRINT FOLLOWER_RUN1_ACTIVATION_FINGERPRINT < <(runtime_fingerprints "$FOLLOWER_LOG_1") \
  || acceptance_fail "first follower log has missing, duplicate, or malformed runtime fingerprints"
read -r FOLLOWER_RUN2_RUNTIME_FINGERPRINT FOLLOWER_RUN2_ACTIVATION_FINGERPRINT < <(runtime_fingerprints "$FOLLOWER_LOG_2") \
  || acceptance_fail "restarted follower log has missing, duplicate, or malformed runtime fingerprints"
for runtime_fingerprint in "$MINER_RUNTIME_FINGERPRINT" "$FOLLOWER_RUN1_RUNTIME_FINGERPRINT" "$FOLLOWER_RUN2_RUNTIME_FINGERPRINT"; do
  [ "$runtime_fingerprint" = "$CONSENSUS_FINGERPRINT" ] \
    || acceptance_fail "runtime consensus fingerprint $runtime_fingerprint does not match isolated probe $CONSENSUS_FINGERPRINT"
done
[ "$MINER_ACTIVATION_FINGERPRINT" = "$FOLLOWER_RUN1_ACTIVATION_FINGERPRINT" ] \
  && [ "$MINER_ACTIVATION_FINGERPRINT" = "$FOLLOWER_RUN2_ACTIVATION_FINGERPRINT" ] \
  || acceptance_fail "runtime activation fingerprints differ across miner/follower launches"

mismatch_count="$(marker_count "$MISMATCH_PATTERN" "$FOLLOWER_LOG_1" "$FOLLOWER_LOG_2")"
thrash_count="$(marker_count "$THRASH_PATTERN" "$FOLLOWER_LOG_1" "$FOLLOWER_LOG_2")"
[ "$mismatch_count" -eq 0 ] \
  || acceptance_fail "follower logs contain $mismatch_count mismatch/inconsistent/rejection marker(s)"
[ "$thrash_count" -le "$THRASH_MAX" ] \
  || acceptance_fail "follower logs contain $thrash_count rebuild-thrash marker(s), maximum is $THRASH_MAX"

PLATFORM="$(uname -srm)" || setup_error "cannot determine platform"
DURATION=$((SECONDS - STARTED_AT))
EVIDENCE_TMP="$(mktemp "$EVIDENCE_PARENT/.lagged-sync-evidence.XXXXXX")" \
  || setup_error "cannot create temporary evidence file"
if ! {
  printf 'source_sha=%s\n' "$SOURCE_SHA"
  printf 'binary_sha256=%s\n' "$BINARY_SHA256"
  printf 'expected_binary_sha256=%s\n' "$([ "$HARNESS_TEST_MODE" = 1 ] && printf test-fixture || printf '%s' "$EXPECTED_BIN_SHA256")"
  printf 'binary_git_sha=%s\n' "$BINARY_GIT_SHA"
  printf 'consensus_fingerprint=%s\n' "$CONSENSUS_FINGERPRINT"
  printf 'worktree_dirty=%s\n' "$WORKTREE_DIRTY"
  printf 'git_client=%s\n' "$GIT_CLIENT_NAME"
  printf 'acceptance_mode=%s\n' "$([ "$HARNESS_TEST_MODE" = 1 ] && printf test || printf production)"
  printf 'platform=%s\n' "$PLATFORM"
  printf 'binary_path=%s\n' "$BIN"
  printf 'rpc_client=%s\n' "$RPC_CLIENT_NAME"
  printf 'rpc_client_path=%s\n' "$RPC_CLIENT"
  printf 'rpc_max_bytes=%s\n' "$RPC_MAX_BYTES"
  printf 'chain_id=%s\n' "$CHAIN_ID"
  printf 'follower_data_dir=%s\n' "$FOLLOWER_DIR"
  printf 'old_pid=%s\n' "$FOLLOWER_OLD_PID"
  printf 'new_pid=%s\n' "$FOLLOWER_NEW_PID"
  printf 'pre_interruption_miner_height=%s\n' "$pre_miner"
  printf 'pre_interruption_follower_height=%s\n' "$pre_follower"
  printf 'post_restart_miner_height=%s\n' "$post_miner"
  printf 'post_restart_follower_height=%s\n' "$post_follower"
  printf 'common_height=%s\n' "$common_height"
  printf 'common_hash=%s\n' "$common_hash"
  printf 'common_state_root=%s\n' "$common_state_root"
  printf 'miner_runtime_consensus_fingerprint=%s\n' "$MINER_RUNTIME_FINGERPRINT"
  printf 'miner_runtime_activation_fingerprint=%s\n' "$MINER_ACTIVATION_FINGERPRINT"
  printf 'follower_run1_runtime_consensus_fingerprint=%s\n' "$FOLLOWER_RUN1_RUNTIME_FINGERPRINT"
  printf 'follower_run1_runtime_activation_fingerprint=%s\n' "$FOLLOWER_RUN1_ACTIVATION_FINGERPRINT"
  printf 'follower_run2_runtime_consensus_fingerprint=%s\n' "$FOLLOWER_RUN2_RUNTIME_FINGERPRINT"
  printf 'follower_run2_runtime_activation_fingerprint=%s\n' "$FOLLOWER_RUN2_ACTIVATION_FINGERPRINT"
  printf 'duration_seconds=%s\n' "$DURATION"
  printf 'mismatch_marker_count=%s\n' "$mismatch_count"
  printf 'rebuild_thrash_marker_count=%s\n' "$thrash_count"
  printf 'premine_target_height=%s\n' "$PREMINE_TARGET"
  printf 'premine_timeout_seconds=%s\n' "$PREMINE_TIMEOUT"
  printf 'lag_observe_interval_seconds=%s\n' "$LAG_OBSERVE_INTERVAL"
  printf 'required_lag_samples=%s\n' "$LAG_SAMPLES"
  printf 'minimum_lag=%s\n' "$MIN_LAG"
  printf 'height_spread_max=%s\n' "$HEIGHT_SPREAD"
  printf 'common_depth=%s\n' "$COMMON_DEPTH"
  printf 'rebuild_thrash_max=%s\n' "$THRASH_MAX"
  printf 'mismatch_pattern=%s\n' "$MISMATCH_PATTERN"
  printf 'rebuild_thrash_pattern=%s\n' "$THRASH_PATTERN"
  printf 'old_pid_dead=true\n'
  printf 'same_binary=true\n'
  printf 'same_data_dir=true\n'
  printf 'interruption_outcome=PASS\n'
  printf 'recovery_outcome=PASS\n'
  printf 'result=%s\n' "$([ "$HARNESS_TEST_MODE" = 1 ] && printf TEST_PASS || printf PASS)"
} >"$EVIDENCE_TMP"; then
  rm -f -- "$EVIDENCE_TMP"
  setup_error "cannot write evidence file"
fi
chmod 600 "$EVIDENCE_TMP" || setup_error "cannot protect evidence file"
[ ! -e "$EVIDENCE_OUT" ] && [ ! -L "$EVIDENCE_OUT" ] \
  || setup_error "evidence output appeared during run; refusing overwrite: $EVIDENCE_OUT"
ln -- "$EVIDENCE_TMP" "$EVIDENCE_OUT" || setup_error "cannot publish evidence without overwrite"
rm -f -- "$EVIDENCE_TMP"
EVIDENCE_TMP=""
if ! {
  printf '%s\n' '--- BEGIN LAGGED_SYNC_RESTART_EVIDENCE ---'
  cat -- "$EVIDENCE_OUT"
  printf '%s\n' '--- END LAGGED_SYNC_RESTART_EVIDENCE ---'
}; then
  setup_error "cannot emit published evidence to stdout"
fi

if [ "$HARNESS_TEST_MODE" = 1 ]; then
  printf 'TEST PASS (not production acceptance): converged at common height %d (spread=%d); evidence=%s\n' \
    "$common_height" "$spread" "$EVIDENCE_OUT"
else
  printf 'ACCEPTANCE PASS: converged at common height %d (spread=%d); evidence=%s\n' \
    "$common_height" "$spread" "$EVIDENCE_OUT"
fi
exit 0
