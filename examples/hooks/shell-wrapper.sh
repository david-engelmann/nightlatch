#!/bin/sh
# Minimal POSIX supervisor hook wrapping one tool invocation with nightlatch.
set -eu

STATE_PATH="${1:-vault.json}"
SCOPE="${2:-bucket:read}"
ENV_VAR="${3:-SERVICE_TOKEN}"
shift 3 || {
  echo "usage: shell-wrapper.sh <state_path> <scope> <env_var> <command...>" >&2
  exit 2
}

exec python3 "$(dirname "$0")/../redeem_wrapper.py" \
  --state "$STATE_PATH" \
  --scope "$SCOPE" \
  --env-var "$ENV_VAR" \
  -- "$@"
