#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

mode="${1:-normal}"
out=$(mktemp /tmp/x64sandbox-dump-XXXXXX.json)
trap 'rm -f "$out"' EXIT

args=(samples32/hello32.exe --run --no-mcp --dump-all "$out")
if [ "$mode" = "memory" ]; then args+=(--dump-all-memory); fi
QT_QPA_PLATFORM=offscreen timeout 25 ./build/x64sandbox "${args[@]}" >/dev/null 2>&1 || true

MODE="$mode" OUT="$out" python3 - <<'PY'
import json, os, sys
path = os.environ["OUT"]
try:
    doc = json.load(open(path))
except Exception as exc:
    print("FAIL cannot parse dump:", exc)
    sys.exit(1)
required = {"schema", "sample", "machine", "threads", "modules", "memory", "pe",
            "strings", "api_calls", "trace", "environment", "analysis", "ui", "counts"}
missing = required - set(doc)
if missing:
    print("FAIL missing top-level keys:", sorted(missing))
    sys.exit(1)
if not doc["sample"].get("sha256"):
    print("FAIL sample hash missing")
    sys.exit(1)
if len(doc["pe"].get("imports", [])) == 0:
    print("FAIL PE imports missing")
    sys.exit(1)
if len(doc["environment"].get("files", [])) == 0:
    print("FAIL sandbox files missing")
    sys.exit(1)
if len(doc["analysis"].get("iocs", [])) == 0:
    print("FAIL analysis IOCs missing")
    sys.exit(1)
if len(doc["ui"].get("disassembly_view", [])) == 0:
    print("FAIL disassembly view missing")
    sys.exit(1)
if os.environ["MODE"] == "memory":
    regions = doc["memory"].get("regions", [])
    if not doc["memory"].get("include_bytes"):
        print("FAIL memory bytes flag not set")
        sys.exit(1)
    if not any("bytes_base64" in r for r in regions):
        print("FAIL no region bytes in memory dump")
        sys.exit(1)
print("DUMP_OK")
PY
