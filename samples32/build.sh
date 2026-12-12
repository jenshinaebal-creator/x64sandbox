#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

CC=${CC:-i686-w64-mingw32-gcc}
command -v "$CC" >/dev/null || { echo "missing $CC (mingw-w64 32-bit)"; exit 1; }

echo "[+] hello32.exe"
$CC hello32.c -o hello32.exe -O0 -static

echo "[+] arith32.exe"
$CC arith32.c -o arith32.exe -O0 -static

echo "[+] threads32.exe"
$CC threads32.c -o threads32.exe -O1 -static

echo "[+] sse32.exe"
$CC sse32.c -o sse32.exe -O2 -msse4.2 -mno-avx -static

echo "[+] peb32.exe"
$CC peb32.c -o peb32.exe -O0 -static

echo "[+] done"
