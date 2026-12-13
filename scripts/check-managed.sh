#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/build-managed-fixtures.sh
bash scripts/check-managed-metadata.sh
bash scripts/check-managed-runtime.sh
bash scripts/check-managed-assemblies.sh
bash scripts/check-managed-diagnostics.sh
bash scripts/check-managed-target.sh
echo "MANAGED_OK"
