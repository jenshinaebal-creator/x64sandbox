#!/usr/bin/env python3
"""Overwrite fixture method bodies with hand-written IL.

C# cannot express a null cpblk/initblk/initobj/cpobj or a read of an
uninitialised local, so the fixtures declare stub methods and this script
replaces their bodies with the IL under test. The patched image still runs on
the real runtime, which is how the expected output is captured.

usage: patch-il-fixtures.py <assembly> <method-name>=<hex il> ...
"""
import json
import os
import struct
import subprocess
import sys


def section_offset(data, rva):
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    optsize = struct.unpack_from("<H", data, pe + 20)[0]
    base = pe + 24 + optsize
    for i in range(nsec):
        o = base + i * 40
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, o + 8)
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return raddr + rva - vaddr
    raise SystemExit(f"rva {rva:#x} is not inside a section")


def body_offset(data, rva):
    off = section_offset(data, rva)
    first = data[off]
    if (first & 3) != 3:
        raise SystemExit(f"rva {rva:#x} is not a fat method body")
    header = struct.unpack_from("<H", data, off)[0]
    dwords = header >> 12
    if dwords < 3:
        raise SystemExit(f"rva {rva:#x} header has no code-size field")
    code_size = struct.unpack_from("<I", data, off + 4)[0]
    return off, off + dwords * 4, code_size


def method_rvas(data):
    out = subprocess.check_output(["./build/mdreport", "--json", data])
    doc = json.loads(out)
    table = {}
    for t in doc["types"]:
        for m in t["methods"]:
            table.setdefault(m["name"], []).append(m["rva"])
    return table


def main(argv):
    if len(argv) < 3:
        raise SystemExit(__doc__)
    path = argv[1]
    patches = {}
    for spec in argv[2:]:
        name, _, hexed = spec.partition("=")
        patches[name] = hexed
    data = bytearray(open(path, "rb").read())
    rvas = method_rvas(path)
    for name, hexed in patches.items():
        if name not in rvas:
            raise SystemExit(f"method {name} not found")
        if len(rvas[name]) != 1:
            raise SystemExit(f"method {name} is not unique")
        off, il_off, code_size = body_offset(data, rvas[name][0])
        if "????????" in hexed:
            # The token operand of the stub's own `initobj Pair` fills the
            # placeholder, so the patch cannot drift from the metadata row.
            original = bytes(data[il_off:il_off + code_size])
            at = original.find(b"\xfe\x15")
            if at < 0 or at + 6 > len(original):
                raise SystemExit(f"{name}: no initobj in the original body")
            hexed = hexed.replace("????????", original[at + 2:at + 6].hex())
        il = bytes.fromhex(hexed)
        if len(il) > code_size:
            raise SystemExit(f"{name}: patch is {len(il)} bytes, body has {code_size}")
        data[il_off:il_off + len(il)] = il
        struct.pack_into("<I", data, off + 4, len(il))
        # Hand-written patches never exceed the stub's stack needs, but the
        # stubs can shrink after C# optimises them, so state the ceiling.
        struct.pack_into("<H", data, off + 2, 8)
    open(path, "wb").write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
