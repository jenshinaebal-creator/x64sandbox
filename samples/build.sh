#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

CC=${CC:-x86_64-w64-mingw32-gcc}
CXX=${CXX:-x86_64-w64-mingw32-g++}

command -v "$CC" >/dev/null || { echo "missing $CC (mingw-w64)"; exit 1; }

echo "[+] hello.exe"
$CC hello.c -o hello.exe -O0 -static

echo "[+] complex.exe"
$CXX complex.cpp -o complex.exe -O1 -static

echo "[+] threads.exe"
$CC threads.c -o threads.exe -O1 -static

echo "[+] sse.exe"
$CC sse.c -o sse.exe -O2 -msse4.2 -mno-avx -static

echo "[+] decrypt.exe"
$CC decrypt.c -o decrypt.exe -O0 -static

echo "[+] fmt.exe"
$CC fmt.c -o fmt.exe -O0 -static

echo "[+] net.exe"
$CC net.c -o net.exe -O0 -static -lws2_32

echo "[+] mapping.exe"
$CC mapping.c -o mapping.exe -O0 -static

echo "[+] anti_vm.exe"
$CC anti_vm.c -o anti_vm.exe -O1 -mno-avx -static -liphlpapi

echo "[+] xlat.exe"
$CC xlat.c -o xlat.exe -O0 -static

echo "[+] avx.exe"
$CC avx.c -o avx.exe -O2 -mavx2 -mbmi2 -msse4.2 -static

echo "[+] done"
