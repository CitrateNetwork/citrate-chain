#!/usr/bin/env bash
# PQ transport tripwire (L9 PQ-TRANSIT, private security #224 CR-5/CR-7): citrate-wallet-core's
# HTTP client must be reqwest on rustls, never native-tls. native-tls is the host's classical
# TLS (OpenSSL 3.0 on Ubuntu, Security.framework on macOS); rustls takes the process
# crypto provider, which the binaries install as aws-lc-rs with X25519MLKEM768 first.
# Fails when native-tls, openssl or hyper-tls is in wallet-core's normal dependency graph,
# under its default features and under `native`. Positive control: the same scan must find
# native-tls in a crate that still uses it, or the scan itself is broken (fail closed).
set -euo pipefail
scan() { cargo tree --locked -p "$1" "${@:2}" -e normal --prefix none --no-dedupe 2>/dev/null \
  | awk '{print $1}' | grep -E '^(native-tls|openssl|openssl-sys|hyper-tls|tokio-native-tls)$' | sort -u || true; }
rc=0
for feats in "" "--no-default-features --features native"; do
  # shellcheck disable=SC2086
  bad=$(scan citrate-wallet-core $feats)
  if [ -n "$bad" ]; then
    echo "FAIL: citrate-wallet-core ${feats:-(default features)} links: $(echo $bad)"; rc=1
  else
    echo "ok: citrate-wallet-core ${feats:-(default features)} has no native-tls/openssl"
  fi
done
control="${NATIVE_TLS_CONTROL_CRATE:-citrate-cli}"
if [ -z "$(scan "$control")" ]; then
  echo "FAIL: positive control $control shows no native-tls; the scan is not working (or $control moved to rustls: pick another control)"; rc=1
else
  echo "ok: positive control $control still shows native-tls (the scan works)"
fi
exit $rc
