#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/build-managed-fixtures.sh >/dev/null
out=$( (ulimit -v 2097152; timeout 30 ./build/x64sandbox --headless build/managed-fixtures/unsupported.exe 2>&1) || true )
grep -q "finished=0 faulted=1" <<<"$out"
grep -q "unsupported BCL method System.Text.RegularExpressions.Regex::IsMatch" <<<"$out"
grep -q "token 0x0" <<<"$out"
out=$( (ulimit -v 2097152; timeout 30 ./build/x64sandbox --headless build/managed-fixtures/unsupported_opcode.exe 2>&1) || true )
grep -q "finished=0 faulted=1" <<<"$out"
grep -q "unsupported IL instruction 0xF0" <<<"$out"
grep -q "token 0x6000001" <<<"$out"
grep -q "IL_0000" <<<"$out"
echo "MANAGED_DIAGNOSTICS_OK"
