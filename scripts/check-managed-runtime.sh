#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

bash scripts/build-managed-fixtures.sh >/dev/null
run() {
    local name=$1 expected=$2 marker=$3
    local out
    out=$( (ulimit -v 2097152; timeout 30 ./build/x64sandbox --headless "build/managed-fixtures/$name.exe" 2>&1) )
    if ! grep -q "finished=1 faulted=0 exit=$expected" <<<"$out"; then
        echo "FAIL $name (wanted exit $expected)"
        grep -E "finished=|error=|clr: init" <<<"$out" | tail -6
        exit 1
    fi
    if [ -n "$marker" ] && ! grep -q "$marker" <<<"$out"; then
        echo "FAIL $name (missing marker $marker)"
        grep -E "event|clr" <<<"$out" | tail -10
        exit 1
    fi
    echo "ok $name exit=$expected"
}
run exit7 7 ""
run arith 0 "arith ok"
run strings 0 "strings ok"
run arrays 0 "arrays ok"
run exceptions 0 "exceptions ok"
run generics 0 "generics ok"
run structs 0 "structs ok"
run io 0 "io ok"
run usergenerics 0 "usergenerics ok"
run interfaces 0 "interfaces ok"
run filters 0 "filters ok"
run enums 0 "enums ok"
run fieldinit 0 "fieldinit ok"
run loadbytes 0 "loadbytes 31"
run fpcompare 0 "fpcompare ok"
run ldlenwidth 0 "ldlen ok"
run stackalloc 0 "stackalloc ok"
run memops 0 "initLocals=0"
run memlimits 0 "negative threw StackOverflowException"
echo "MANAGED_RUNTIME_OK"
