#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

declare -A expected=(
  [hello.exe]=7
  [complex.exe]=15
  [threads.exe]=42
  [sse.exe]=202
  [fmt.exe]=17
  [decrypt.exe]=0
  [mapping.exe]=0
  [xlat.exe]=15
  [avx.exe]=0
  [anti_vm.exe]=0
)

for name in "${!expected[@]}"; do
  code="${expected[$name]}"
  out=$(timeout 30 ./build/x64sandbox --headless "samples/$name" 2>&1 || true)
  if ! grep -q "finished=1 faulted=0 exit=$code" <<<"$out"; then
    echo "FAIL $name (wanted finished=1 faulted=0 exit=$code)"
    grep -E "finished=|faulted" <<<"$out" | head -3 || true
    exit 1
  fi
done

# 32-bit gates are covered by their own checks; keep the x64 contract separate.
echo "REGRESSION_OK"
