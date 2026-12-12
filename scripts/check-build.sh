#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

log=$(mktemp)
trap 'rm -f "$log"' EXIT
set +e
cmake --build build --clean-first -j"$(nproc)" >"$log" 2>&1
rc=$?
set -e
if [ "$rc" -ne 0 ]; then
  echo "BUILD_FAILED"
  tail -40 "$log"
  exit 1
fi
if grep -q "warning:" "$log"; then
  echo "BUILD_WARNINGS"
  grep "warning:" "$log" | head -20
  exit 1
fi
echo "BUILD_OK"
