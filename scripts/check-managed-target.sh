#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

target=${X64SANDBOX_MANAGED_TARGET:-/home/pidaras/Projects/random/malware/f6f86ec6bb1e8934a650efcbdb6402f9f7746a3f2f4ca462c9ad23fc31a7df0c.exe}
if [ -f samples_managed/samples/CacheSyncSvc.exe ]; then
  target=samples_managed/samples/CacheSyncSvc.exe
fi
if [ ! -f "$target" ]; then
  echo "managed target not found (set X64SANDBOX_MANAGED_TARGET)"
  exit 1
fi
out=$( (ulimit -v 2097152; timeout 60 ./build/x64sandbox --headless "$target" 2>&1) )
grep -q "clr: loaded assembly CacheSyncSvc" <<<"$out"
grep -q "clr: entry CacheSyncHost::Main" <<<"$out"
grep -q "clr: loaded assembly CacheSyncSvc" <<<"$out"
grep -q "finished=1 faulted=0 exit=10" <<<"$out"
grep -q "System.IO.File::AppendAllText" <<<"$out"
grep -q "System.Collections.Generic.Dictionary" <<<"$out"
if grep -q "unsupported BCL method" <<<"$out"; then
  echo "target hit an unsupported BCL method"
  grep "unsupported" <<<"$out" | head -5
  exit 1
fi
echo "MANAGED_TARGET_OK"
