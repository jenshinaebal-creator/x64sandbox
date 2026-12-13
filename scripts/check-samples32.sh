#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
declare -A expected=( [hello32.exe]=7 [arith32.exe]=15 [threads32.exe]=42 [sse32.exe]=202 [peb32.exe]=0 )
for name in "${!expected[@]}"; do
  code="${expected[$name]}"
  out=$(timeout 30 ./build/x64sandbox --headless "samples32/$name" 2>&1 || true)
  if ! grep -q "finished=1 faulted=0 exit=$code" <<<"$out"; then
    echo "FAIL $name (wanted finished=1 faulted=0 exit=$code)"
    grep -E "finished=|faulted" <<<"$out" | head -3 || true
    exit 1
  fi
done
echo "SAMPLES32_OK"
