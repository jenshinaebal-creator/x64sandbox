#!/usr/bin/env bash
# Install the Ghidra decompiler used by the disassembly tab and the MCP
# decompile_function tool. Keeps everything under third_party/ so the repo can
# stay source-only; the build discovers the install automatically.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
THIRD_PARTY="$ROOT/third_party"
GHIDRA_VERSION="12.2"
GHIDRA_DIR="$THIRD_PARTY/ghidra_${GHIDRA_VERSION}_PUBLIC"
GHIDRA_ZIP_URL="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_20261016.zip"
VENV="$THIRD_PARTY/ghidra-venv"
PYTHON="${PYTHON:-python3}"

mkdir -p "$THIRD_PARTY"

if [ ! -d "$GHIDRA_DIR/Ghidra" ]; then
    echo "Downloading Ghidra ${GHIDRA_VERSION}..."
    archive="$THIRD_PARTY/ghidra-${GHIDRA_VERSION}.zip"
    curl -L --fail --retry 3 -o "$archive" "$GHIDRA_ZIP_URL"
    "$PYTHON" - "$archive" "$THIRD_PARTY" <<'PY'
import sys, zipfile
archive, target = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(archive) as zf:
    zf.extractall(target)
PY
    rm -f "$archive"
fi

if [ ! -x "$GHIDRA_DIR/support/analyzeHeadless" ]; then
    chmod +x "$GHIDRA_DIR"/support/*.sh \
             "$GHIDRA_DIR/support/analyzeHeadless" \
             "$GHIDRA_DIR/support/pyghidraRun" \
             "$GHIDRA_DIR/ghidraRun" 2>/dev/null || true
fi
# Zip extraction does not preserve the executable bit on the native
# decompiler. Without this chmod every decompile fails with "permission denied".
find "$GHIDRA_DIR" -type f \( -name decompile -o -name sleigh -o -path "*/os/*/*" \) \
    -exec chmod +x {} + 2>/dev/null || true

if [ ! -x "$VENV/bin/python3" ]; then
    echo "Creating PyGhidra virtual environment at $VENV..."
    "$PYTHON" -m venv "$VENV"
fi
"$VENV/bin/pip" install --quiet --upgrade pip
"$VENV/bin/pip" install --quiet "pyghidra==3.2.0" 2>/dev/null \
    || "$VENV/bin/pip" install --quiet pyghidra

cat <<EOF
Ghidra ready.
  GHIDRA_INSTALL_DIR=$GHIDRA_DIR
  X64SANDBOX_GHIDRA_PYTHON=$VENV/bin/python3

The GUI and MCP server locate these automatically. Override with those
environment variables if you keep Ghidra somewhere else.
EOF
