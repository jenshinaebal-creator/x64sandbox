#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

DOTNET=${DOTNET:-dotnet}
command -v "$DOTNET" >/dev/null || { echo "missing dotnet"; exit 1; }
DOTNET_ROOT=$(dirname "$(readlink -f "$(command -v "$DOTNET")")")
CSC=$(ls "$DOTNET_ROOT"/sdk/*/Roslyn/bincore/csc.dll 2>/dev/null | sort | tail -1)
REFDIR=$(ls -d "$DOTNET_ROOT"/packs/Microsoft.NETCore.App.Ref/*/ref/net* 2>/dev/null | sort | tail -1)
[ -n "$CSC" ] || { echo "missing Roslyn csc"; exit 1; }
[ -n "$REFDIR" ] || { echo "missing .NET reference pack"; exit 1; }
OUT=build/managed-fixtures
mkdir -p "$OUT"

REFS=()
for d in "$REFDIR"/*.dll; do REFS+=("-r:$d"); done

compile() {
    local out=$1; shift
    "$DOTNET" "$CSC" -nologo -target:exe -optimize+ -out:"$OUT/$out" "${REFS[@]}" "$@"
}
compile_lib() {
    local out=$1; shift
    "$DOTNET" "$CSC" -nologo -target:library -optimize+ -out:"$OUT/$out" "${REFS[@]}" "$@"
}
compile_unsafe() {
    local out=$1; shift
    "$DOTNET" "$CSC" -nologo -target:exe -optimize+ -unsafe -out:"$OUT/$out" "${REFS[@]}" "$@"
}

compile exit7.exe samples_managed/basic/exit7.cs
compile arith.exe samples_managed/basic/arith.cs
compile strings.exe samples_managed/basic/strings.cs
compile arrays.exe samples_managed/basic/arrays.cs
compile exceptions.exe samples_managed/basic/exceptions.cs
compile generics.exe samples_managed/basic/generics.cs
compile structs.exe samples_managed/basic/structs.cs
compile io.exe samples_managed/basic/io.cs
compile usergenerics.exe samples_managed/basic/usergenerics.cs
compile interfaces.exe samples_managed/basic/interfaces.cs
compile filters.exe samples_managed/basic/filters.cs
compile enums.exe samples_managed/basic/enums.cs
compile fieldinit.exe samples_managed/basic/fieldinit.cs
compile fpcompare.exe samples_managed/basic/fpcompare.cs
compile ldlenwidth.exe samples_managed/basic/ldlenwidth.cs
compile_unsafe stackalloc.exe samples_managed/basic/stackalloc.cs
compile memops.exe samples_managed/basic/memops.cs
compile_unsafe memlimits.exe samples_managed/basic/memlimits.cs
python3 scripts/patch-il-fixtures.py "$OUT/memops.exe" \
    "ProbeCpblkNullDst=16e012001efe17172a" \
    "ProbeCpblkNullSrc=120016e01efe17172a" \
    "ProbeCpblkZeroNull=16e016e016fe171d2a" \
    "ProbeInitblkNullDst=16e0161efe18172a" \
    "ProbeInitobjNull=16e0fe15????????172a" \
    "ProbeCpobjNullDst=16e0120070????????172a" \
    "ProbeCpobjNullSrc=120016e070????????172a" \
    "ProbeInitLocals=06075808582a"
compile unsupported.exe samples_managed/basic/unsupported.cs
compile_lib LibA.dll samples_managed/multi/LibA.cs
compile_lib LibB.dll samples_managed/multi/LibB.cs
"$DOTNET" "$CSC" -nologo -target:exe -optimize+ -out:"$OUT/multi.exe" "${REFS[@]}" -r:"$OUT/LibA.dll" samples_managed/multi/multi.cs

python3 - "$OUT/LibB.dll" "$OUT/loadbytes.cs" <<'PYGEN'
import base64, sys
src, dst = sys.argv[1], sys.argv[2]
blob = base64.b64encode(open(src, "rb").read()).decode()
open(dst, "w").write(f"""using System;
using System.Reflection;
static class Program
{{
    static int Main()
    {{
        byte[] bytes = Convert.FromBase64String("{blob}");
        Assembly asm = Assembly.Load(bytes);
        Type t = asm.GetType("LibB");
        MethodInfo m = t.GetMethod("Value");
        int v = (int)m.Invoke(null, null);
        Console.WriteLine("loadbytes " + v);
        return v == 31 ? 0 : 1;
    }}
}}
""")
PYGEN
compile loadbytes.exe "$OUT/loadbytes.cs"

python3 - "$OUT/exit7.exe" "$OUT/unsupported_opcode.exe" <<'PY'
import json, struct, subprocess, sys
src, dst = sys.argv[1], sys.argv[2]
doc = json.loads(subprocess.check_output(["./build/mdreport", "--json", src]))
rva = doc["entry"]["token"] and next(m for t in doc["types"] for m in t["methods"] if m["token"] == doc["entry"]["token"])["rva"]
data = bytearray(open(src, "rb").read())
peoff = struct.unpack_from("<I", data, 0x3C)[0]
nsec = struct.unpack_from("<H", data, peoff + 6)[0]
optsize = struct.unpack_from("<H", data, peoff + 20)[0]
secbase = peoff + 24 + optsize
off = None
for i in range(nsec):
    o = secbase + i * 40
    vs, va, rs, ro = struct.unpack_from("<IIII", data, o + 8)
    if va <= rva < va + max(vs, rs):
        off = ro + rva - va
        break
assert off is not None, "entry RVA not inside a section"
first = data[off]
if first & 3 == 2:
    il = off + 1
elif first & 3 == 3:
    il = off + (struct.unpack_from("<H", data, off)[0] >> 12) * 4
else:
    raise SystemExit("bad method header")
data[il] = 0xF0
open(dst, "wb").write(data)
PY

echo "FIXTURES_OK"
