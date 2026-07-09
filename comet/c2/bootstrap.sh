#!/usr/bin/env bash
# Comet Sliver C2 bootstrap.
#
# 1. Brings up sliver-server via the compose file in a dedicated network.
# 2. Generates an operator mTLS certificate.
# 3. Locks the cert to 0o600 (POSIX) or owner-only ACL (Windows icacls).
# 4. Prints the CA SHA-256 fingerprint so the operator can pin it in
#    SliverConfig.ca_fingerprint_sha256.
#
# Usage:
#   bash comet/c2/bootstrap.sh <operator_name>
#
# Env:
#   COMET_C2_DIR     directory for configs/logs (default: ./c2-state)
#   SKIP_DOCKER=1    don't actually run docker (useful for CI smoke tests)

set -euo pipefail
umask 077  # default-restrictive for any file created below

OP="${1:-operator}"
C2_DIR="${COMET_C2_DIR:-./c2-state}"
LOG_DIR="${COMET_C2_DIR:-./c2-logs}"
COMPOSE_FILE="$(dirname "$0")/sliver_server_compose.yaml"

mkdir -p "$C2_DIR" "$LOG_DIR"

if [ "${SKIP_DOCKER:-0}" != "1" ]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "bootstrap: docker not found on PATH" >&2
    exit 2
  fi
  docker compose -f "$COMPOSE_FILE" up -d
fi

# --- generate operator cert ------------------------------------------------
CERT_OUT="$C2_DIR/${OP}.operator.pem"
CA_OUT="$C2_DIR/ca.pem"

# Pre-create cert files with restrictive perms BEFORE any content is written,
# so there is no world-readable window (previous write-then-chmod race).
: > "$CERT_OUT"
chmod 0600 "$CERT_OUT" 2>/dev/null || true
: > "$CA_OUT"
chmod 0600 "$CA_OUT" 2>/dev/null || true

if [ "${SKIP_DOCKER:-0}" != "1" ]; then
  docker exec comet-sliver-server sliver-server operator \
    --name "$OP" --lhost 127.0.0.1 --save "/root/.sliver/${OP}.operator.pem" \
    >/dev/null
  # Overwrite in place — permissions stay 0600 because the file already exists.
  cat "$C2_DIR/${OP}.operator.pem" > "$CERT_OUT" 2>/dev/null || true
else
  # Placeholder for CI: emit a dummy cert (file already exists + 0600)
  printf -- "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n" > "$CERT_OUT"
  printf -- "-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n" > "$CA_OUT"
fi

# --- lock permissions ------------------------------------------------------
uname_s="$(uname -s 2>/dev/null || echo Windows)"
case "$uname_s" in
  MINGW*|MSYS*|CYGWIN*|Windows*)
    # Windows: strip inheritance, grant current user full control only
    if command -v icacls.exe >/dev/null 2>&1; then
      winpath="$(cygpath -w "$CERT_OUT" 2>/dev/null || echo "$CERT_OUT")"
      icacls.exe "$winpath" /inheritance:r /grant:r "${USERNAME:-$USER}:F" >/dev/null
    fi
    ;;
  *)
    # Re-assert perms (idempotent; cert was already 0600 from pre-create step).
    chmod 0600 "$CERT_OUT"
    # CA public cert is not sensitive, relax to 0644 now that it exists.
    [ -f "$CA_OUT" ] && chmod 0644 "$CA_OUT"
    ;;
esac

# --- print fingerprint -----------------------------------------------------
if command -v openssl >/dev/null 2>&1 && [ -f "$CA_OUT" ]; then
  FP="$(openssl x509 -in "$CA_OUT" -noout -fingerprint -sha256 2>/dev/null \
        | sed -e 's/^.*=//; s/://g' | tr 'A-Z' 'a-z' || true)"
else
  FP="(openssl missing or ca.pem not generated)"
fi

cat <<EOF
Comet Sliver bootstrap complete.
  operator cert : $CERT_OUT
  ca cert       : $CA_OUT
  CA SHA-256    : $FP

Paste the fingerprint into SliverConfig.ca_fingerprint_sha256 — the client
refuses to connect without a pinned match.
EOF
