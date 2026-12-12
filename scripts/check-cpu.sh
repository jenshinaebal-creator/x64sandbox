#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(./build/cpu_tests)
if ! grep -q "OK failures=0" <<<"$out"; then
  echo "CPU_TESTS_FAILED"
  echo "$out"
  exit 1
fi
echo "CPU_TESTS_OK"
