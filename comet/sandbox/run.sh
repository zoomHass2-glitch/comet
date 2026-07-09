#!/usr/bin/env bash
# Comet sandbox runner.
#
# Usage:
#   TARGET=192.168.56.10 ENGAGEMENT_DIR=/abs/path/to/state \
#       bash comet/sandbox/run.sh nmap -sV "$TARGET"
#
# Optional env:
#   NEEDS_RAW=1     — adds --cap-add=NET_RAW (for raw-socket scanners)
#   ALLOW_CREATE=1  — auto-create the comet_sandbox network if missing
#   IMAGE=...       — override the sandbox image (default kalilinux/kali-rolling)
#
# Hard requirements:
#   - $TARGET must validate against RoE.allowed_targets via roe_check.py
#   - $ENGAGEMENT_DIR must exist (mounted read-only into the container at /engagement)
#   - Docker network `comet_sandbox` must exist (create with ALLOW_CREATE=1)
set -euo pipefail

err() { printf 'comet/sandbox: %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

[ -n "${TARGET:-}" ] || die "TARGET env var is required"
[ -n "${ENGAGEMENT_DIR:-}" ] || die "ENGAGEMENT_DIR env var is required"
[ -d "$ENGAGEMENT_DIR" ] || die "ENGAGEMENT_DIR does not exist: $ENGAGEMENT_DIR"
[ "$#" -ge 1 ] || die "no command supplied"

IMAGE="${IMAGE:-kalilinux/kali-rolling}"
NETWORK="comet_sandbox"

# 1. ROE pre-validation
PYBIN="${PYTHON:-python}"
if ! "$PYBIN" -m comet.sandbox.roe_check "$TARGET" >/dev/null; then
  die "ROE check FAILED for target=$TARGET — refusing to run"
fi

# 2. Impact technique gate — run BEFORE docker if set
if [ -n "${COMET_IMPACT_TECHNIQUE:-}" ]; then
  if ! "$PYBIN" -m comet.safety.impact_gate "$COMET_IMPACT_TECHNIQUE"; then
    die "impact gate DENIED for technique=$COMET_IMPACT_TECHNIQUE — refusing to run"
  fi
fi

# 3. Network must exist (or be allowed to auto-create)
if ! docker network inspect "$NETWORK" >/dev/null 2>&1; then
  if [ "${ALLOW_CREATE:-0}" = "1" ]; then
    err "creating isolated network $NETWORK"
    docker network create --driver bridge --internal "$NETWORK" >/dev/null
  else
    die "network $NETWORK does not exist; rerun with ALLOW_CREATE=1 to create"
  fi
fi

# 4. Build the docker run argv
declare -a DOCKER_ARGS=(
  run --rm
  --network="$NETWORK"
  --cap-drop=ALL
  --security-opt=no-new-privileges
  --read-only
  --tmpfs /tmp
  --tmpfs /workspace:exec
  -v "$ENGAGEMENT_DIR:/engagement:ro"
  -e "TARGET=$TARGET"
)
if [ "${NEEDS_RAW:-0}" = "1" ]; then
  DOCKER_ARGS+=(--cap-add=NET_RAW)
fi
DOCKER_ARGS+=("$IMAGE" "$@")

err "exec: docker ${DOCKER_ARGS[*]}"
exec docker "${DOCKER_ARGS[@]}"
