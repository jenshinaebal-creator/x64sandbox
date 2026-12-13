#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

cmake --build build --target mdreport clr_tests >/dev/null
bash scripts/build-managed-fixtures.sh >/dev/null
dotnet build tools/mdinspect -v q --nologo -o build/mdinspect >/dev/null
oracle=(dotnet build/mdinspect/mdinspect.dll)

target=${X64SANDBOX_MANAGED_TARGET:-/home/pidaras/Projects/random/malware/f6f86ec6bb1e8934a650efcbdb6402f9f7746a3f2f4ca462c9ad23fc31a7df0c.exe}
if [ -f samples_managed/samples/CacheSyncSvc.exe ]; then
  target=samples_managed/samples/CacheSyncSvc.exe
fi

fixtures=(build/managed-fixtures/exit7.exe build/managed-fixtures/generics.exe build/managed-fixtures/structs.exe build/managed-fixtures/loadbytes.exe build/managed-fixtures/multi.exe build/managed-fixtures/LibB.dll)
if [ -f "$target" ]; then fixtures+=("$target"); fi
./build/clr_tests "${fixtures[@]}" > /tmp/clr_tests.out
grep -q "CLR_TESTS_OK failures=0" /tmp/clr_tests.out

python3 - "$target" "${oracle[@]}" <<'PY'
import json, os, subprocess, sys
target = sys.argv[1]
oracle = sys.argv[2:]
fixtures = [
    "build/managed-fixtures/exit7.exe",
    "build/managed-fixtures/generics.exe",
    "build/managed-fixtures/structs.exe",
    "build/managed-fixtures/loadbytes.exe",
    "build/managed-fixtures/multi.exe",
    "build/managed-fixtures/LibB.dll",
]
if os.path.isfile(target):
    fixtures.append(target)
errors = []
for path in fixtures:
    ours = json.loads(subprocess.check_output(["./build/mdreport", "--json", path]))
    ref = json.loads(subprocess.check_output(oracle + [path]))
    if ours["assembly"]["name"] != ref["assembly"]:
        errors.append(f"{path}: assembly {ours['assembly']['name']} != {ref['assembly']}")
    if ours["entry_token"] != ref["entry"]:
        errors.append(f"{path}: entry {ours['entry_token']} != {ref['entry']}")
    for key, value in ref["counts"].items():
        have = ours["counts"].get(key)
        if have != value:
            errors.append(f"{path}: count {key} {have} != {value}")
if errors:
    print("\n".join(errors))
    sys.exit(1)
if os.path.isfile(target):
    ours = json.loads(subprocess.check_output(["./build/mdreport", "--json", target]))
    if ours["assembly"]["name"] != "CacheSyncSvc":
        print("target assembly mismatch:", ours["assembly"]["name"]); sys.exit(1)
    if ours["entry_token"] != 0x06000017:
        print("target entry token mismatch:", hex(ours["entry_token"])); sys.exit(1)
    expected = {"typedef": 2, "typeref": 70, "method": 61, "memberref": 154, "implmap": 10}
    for key, value in expected.items():
        if ours["counts"].get(key) != value:
            print(f"target {key} {ours['counts'].get(key)} != {value}"); sys.exit(1)
    if len(ours["pinvokes"]) != 10:
        print("target pinvoke count", len(ours["pinvokes"])); sys.exit(1)
    if not ours.get("exception_handlers"):
        print("target exception handlers missing"); sys.exit(1)
print("metadata cross-check passed for", len(fixtures), "images")
PY
echo "MANAGED_METADATA_OK"
