#!/usr/bin/env bash
set -euo pipefail

tmp_binary="$(mktemp)"
trap 'rm -f "$tmp_binary"' EXIT

if ! go build -o "$tmp_binary" ./scripts/sqlguard; then
  echo 'SQL guard tool error: analyzer failed to build' >&2
  exit 2
fi

set +e
"$tmp_binary"
status=$?
set -e
case "$status" in
  0) exit 0 ;;
  1) exit 1 ;;
  *) echo "SQL guard tool error: analyzer exited with status $status" >&2; exit 2 ;;
esac
