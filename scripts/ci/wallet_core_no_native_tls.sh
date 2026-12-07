#!/usr/bin/env bash
# PQ transport tripwire (L9 PQ-TRANSIT): citrate-wallet-core's HTTP client must be reqwest on
# rustls, never native-tls. native-tls is the host's classical TLS (OpenSSL 3.0 on Ubuntu,
# Security.framework on macOS); rustls takes the process crypto provider, which the binaries
# install as aws-lc-rs with X25519MLKEM768 first.
# Fails when native-tls, openssl or hyper-tls is in wallet-core's normal dependency graph,
# under its default features and under `native`. Fails closed when `cargo tree` fails or the
# wallet-core tree does not show reqwest on rustls (the crate under test was really scanned).
# Positive control: the same scan must find native-tls in a crate that still uses it.
set -euo pipefail
rc=0
TREE=""
tree() { # crate [cargo tree args]; sets TREE (one package name per line) or fails the run
  local out
  if ! out=$(cargo tree --locked -p "$1" "${@:2}" -e normal --prefix none --no-dedupe); then
    echo "FAIL: cargo tree -p $* exited non-zero (scan not done)"; rc=1; TREE=""; return 1
  fi
  TREE=$(printf '%s\n' "$out" | awk '{print $1}' | sort -u)
}
bad_of() { printf '%s\n' "$TREE" | grep -E '^(native-tls|openssl|openssl-sys|hyper-tls|tokio-native-tls)$' || true; }
for feats in "" "--no-default-features --features native"; do
  label="citrate-wallet-core ${feats:-(default features)}"
  # shellcheck disable=SC2086
  tree citrate-wallet-core $feats || continue
  for need in reqwest rustls; do
    printf '%s\n' "$TREE" | grep -qx "$need" || { echo "FAIL: $label: $need not in the tree (scan not meaningful)"; rc=1; }
  done
  bad=$(bad_of)
  if [ -n "$bad" ]; then
    echo "FAIL: $label links: $(echo $bad)"; rc=1
  else
    echo "ok: $label has no native-tls/openssl (reqwest on rustls)"
  fi
done
control="${NATIVE_TLS_CONTROL_CRATE:-citrate-cli}"
if tree "$control"; then
  if [ -z "$(bad_of)" ]; then
    echo "FAIL: positive control $control shows no native-tls; the scan is not working (or $control moved to rustls: pick another control)"; rc=1
  else
    echo "ok: positive control $control still shows native-tls (the scan works)"
  fi
fi
exit $rc
