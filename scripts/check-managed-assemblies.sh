#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/build-managed-fixtures.sh >/dev/null
out=$( (ulimit -v 2097152; timeout 30 ./build/x64sandbox --headless build/managed-fixtures/multi.exe 2>&1) )
grep -q "finished=1 faulted=0 exit=0" <<<"$out"
grep -q "clr: loaded assembly LibA" <<<"$out"
grep -q "clr: loaded assembly LibB" <<<"$out"
grep -q "multi 11 + 31" <<<"$out"
echo "MANAGED_ASSEMBLIES_OK"
