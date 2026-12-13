# x64 Sandbox

A Windows x64 and x86 user-mode emulator and malware analysis bench for Linux.
It loads PE32+ and PE32 executables, builds a Windows-like process environment
(PEB/TEB, KUSER shared data, registry, virtual filesystem), executes the sample
instruction by instruction on a software x86-64/x86 CPU, and exposes the whole
machine through a Qt GUI.

The goal is debugging malware in a contained environment, not perfect Windows
compatibility. Everything runs inside the emulator; the guest never gains
access to the host filesystem, network, or host processes.

## Build

Requirements:

- CMake 3.20+
- A C++20 compiler (GCC 12+ or Clang 15+)
- Qt 6 Widgets, Network and Concurrent
- Capstone (x86 disassembler; `pacman -S capstone` / `apt install libcapstone-dev`)
- Optional: Ghidra 12.2 + PyGhidra for the decompiler pane. Install with
  `bash tools/ghidra/setup_ghidra.sh` (downloads under `third_party/`)

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build -j$(nproc)
./build/x64sandbox
```

Linux x64 only for now: the x87 `fld tbyte`/`fstp tbyte` path relies on the
host's 80-bit `long double` layout.

## Usage

Open a `.exe` with **Open sample** (`Ctrl+O`), then **Run** (`F5`) or **Step**
(`F10`).

Command line:

```bash
./build/x64sandbox sample.exe
./build/x64sandbox sample.exe --run
./build/x64sandbox --headless sample.exe     # terminal run + API log
./build/x64sandbox sample.exe --net-response payload.bin --run

./build/x64sandbox sample.exe --tab 5 --screenshot out.png   # QA helper
```

## GUI

- **Disassembly** — an IDA-style static listing plus the live execution trace.
  The left pane lists discovered functions (entry, exports, import thunks, call
  targets and prologues); selecting one jumps to its banner and decompiles it.
  Every call is annotated with its symbol (`call 0x... ; Kernel32!WriteFile`),
  strings are shown inline, and double-click toggles a breakpoint. `Ctrl+click`
  follows a branch, `Back`/`Forward` walk the navigation history, and the trace
  tab keeps the executed-instruction log. With Ghidra installed the right pane
  shows decompiled C for the selected function and Ghidra's names/prototypes are
  merged into the listing.
- **Registers** — GP registers, RIP, RFLAGS, GS/FS bases, MXCSR and XMM values.
- **Strings** — ASCII and UTF-16 strings currently mapped in guest memory,
  refreshed while the sample runs.
- **Memory Dump** — dumps every mapped guest page to a `.bin` image and writes
  a `.json` region index next to it; includes a hex viewer.
- **Files** — the virtual sandbox filesystem. Create, edit and delete files as
  the sample sees them (`C:\Users\david\Desktop`, `C:\Windows\System32`, ...).
- **API Calls** — every intercepted Win32/NT call with plaintext arguments
  (strings resolved, handles described, buffers shown as hex + ASCII plus a
  quoted plaintext string when the buffer contains one) and the return value.
  Unimplemented imports are visibly marked. Right-click a row for a menu that
  copies the call, or dumps the arguments and what they point at: a `.txt`
  report with per-argument hex previews plus one `.bin` per resolved pointer,
  following one nested level so a struct's own pointers come along too.
- **Console** — timestamped runtime log: sample loading, mapped image details,
  execution state, faults, sandbox file operations, unimplemented API warnings
  and MCP activity.

## What is emulated

### CPU

- x86-64 legacy, REX, `0F`, `0F 38` and `0F 3A` instruction maps.
- Integer ALU, shifts, bit operations, string operations, x87 basics,
  SSE/SSE2/SSSE3/SSE4 subset (moves, scalar/packed float math, integer SIMD,
  `pshufb`, `palignr`, `pcmpistri`/`pcmpestri`, `crc32`, BMI1/BMI2, AES is not
  implemented).
- Control flow (short/near `jcc`, `loop`/`jrcxz`, near and far `call`/`jmp`/
  `ret`), `syscall`, `cpuid`, `rdtsc`, `rdtscp`, fences, system registers,
  `sidt/sgdt`, `int 0x2e` (32-bit stack ABI).
- `AVX/VEX` integer and floating-point subset, FMA, broadcasts, lane insert/
  extract, packed shifts and vector moves. AVX-512, gather/scatter and AES-NI
  are not implemented.

### PE

- PE32+ (x64) parsing, sections, base relocations (DIR64/HIGHLOW/HIGH),
  imports by name/ordinal, delay imports, exports, TLS callbacks.
- Images are mapped at their preferred base, or relocated if occupied.
- TLS callbacks run before the entry point.
- `LoadLibrary` can map dropped DLLs; `GetProcAddress` resolves real exports,
  forwarded exports and API shims.

### Windows environment

- PEB, per-thread TEB, PEB_LDR_DATA module lists, RTL_USER_PROCESS_PARAMETERS
  (image path, command line, current directory, environment block).
- KUSER_SHARED_DATA at `0x7FFE0000` with ticking time fields.
- Virtual filesystem with a seeded Windows tree and a mutable registry.
- Kernel32/KernelBase/NTDLL/ADVAPI32/USER32/WS2_32/WININET/WINHTTP/SHELL32/
  MSVCRT/UCRT/PSAPI/BCRYPT/IPHLPAPI, and more.
- Guest threads with per-thread stacks and TEBs, cooperative scheduling,
  `CreateThread`, `NtCreateThreadEx`, `WaitForSingleObject` (thread wait runs
  the target thread to completion).
- Virtual time: `GetTickCount(64)`, `QueryPerformanceCounter`,
  `GetSystemTimeAsFileTime`, `NtQuerySystemTime`, `Sleep`, `NtDelayExecution`
  all derive from one virtual TSC.

### Static analysis and Ghidra

The disassembly tab decodes every executable section with Capstone, discovers
function starts from the entry point, PE exports, import thunks, direct call
targets and prologue patterns, and builds a `sub_<addr>` name map before Ghidra
is ready. The listing annotates direct calls with the target symbol, resolves
RIP-relative IAT slots to `Module!Function`, and shows string operands inline.
A function browser, navigation history, breakpoints and a MCP-visible JSON query
surface all read the same analysis.

The decompiler panel drives Ghidra headless through `tools/ghidra/ghidra_bridge.py`
(PyGhidra over a JSON-line pipe). Install it once:

```bash
bash tools/ghidra/setup_ghidra.sh
```

The script downloads Ghidra 12.2 into `third_party/`, creates
`third_party/ghidra-venv`, and fixes the native decompiler's executable bit.
The GUI and MCP server find it automatically; override with
`GHIDRA_INSTALL_DIR`, `X64SANDBOX_GHIDRA_DIR` or `X64SANDBOX_GHIDRA_PYTHON`.
In the GUI, Ghidra analysis runs once per sample in the background; until it
finishes the listing uses analyzer names and decompile requests wait for the
session. `--mcp-stdio` starts its private Ghidra session on the first
`decompile_function` call.

### MCP daemon

The GUI hosts an MCP (Model Context Protocol) daemon on loopback:

```
http://127.0.0.1:8765/mcp
```

Change the port with `--mcp-port N` or `X64SANDBOX_MCP_PORT=N`; disable it with
`--no-mcp` or `X64SANDBOX_NO_MCP=1`. The server speaks JSON-RPC 2.0 over
Streamable HTTP (`POST /mcp`) and also supports MCP stdio mode for clients that
spawn their servers:

```bash
./build/x64sandbox --mcp-stdio
```

A typical client entry (Claude Desktop, Cursor, etc.):

```json
{
  "mcpServers": {
    "x64sandbox": {
      "command": "/absolute/path/to/build/x64sandbox",
      "args": ["--mcp-stdio"]
    }
  }
}
```

Tools exposed to the model: `load_sample`, `state`, `registers`, `run`,
`pause`, `step`, `run_until`, `read_memory`, `write_memory`, `memory_map`,
`modules`, `strings`, `api_calls`, `api_call_args`, `dump_api_call`,
`disassembly`, `static_functions`, `static_disassembly`, `xrefs`, `imports`,
`decompile_function`, `list_files`, `read_file`, `write_file`, `delete_file`,
`dump_memory`, `set_register`, `allocate_memory`, `protect_memory`,
`create_thread`, `console_log`. Reads and writes go through the same worker
thread as the GUI, so the model drives the live sandbox. Static tools read the
loaded image on disk and are what you use for unexecuted branches; in GUI mode
they share the disassembly tab's analysis and Ghidra session.

`api_call_args` resolves one logged call against current guest memory (name,
kind, raw value, pointer target, size). `dump_api_call` writes the same
information as a `.txt` report plus one `.bin` per resolved pointer, which is
the same output the GUI context menu produces:

```bash
curl -s -X POST http://127.0.0.1:8765/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
        "name":"dump_api_call",
        "arguments":{"seq":25,"path":"/tmp/api_25.txt"}}}'
```

Quick check with curl:

```bash
curl -s -X POST http://127.0.0.1:8765/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

The daemon is loopback-only and has no authentication; keep it bound to a
trusted desktop.

### Network responses

Download-and-execute samples treat the socket reply as raw shellcode. `recv`
serves whatever is in `C:\sandbox\net_response.bin`, and that file is armed
automatically at load time from the first match of:

1. `<sample>.net`, `<sample>.net_response.bin`, `<sample>.payload.bin`,
   `<sample>.c2` beside the sample.
2. `net_response.bin` in the sample's directory.
3. `$X64SANDBOX_NET_DIR/net_response.bin` or `$X64SANDBOX_NET_DIR/<sample>.net`.

So a captured payload only has to sit next to the sample — no flags. Explicit
arming still wins over autodetection:

- GUI: create `C:\sandbox\net_response.bin` in the **Files** tab.
- CLI: `--net-response <host-file>`.
- MCP: `write_file` with `{"path":"C:\\sandbox\\net_response.bin","base64":"..."}`.

With nothing armed, `recv` answers a synthetic `HTTP/1.1 200 OK` body. If the
stager then calls into that buffer, the call is unwound instead of executed:
`RAX` is zeroed and control returns to the caller, which the Console reports.

```
[NET] neutralised placeholder network reply at 0x100004000, returned to 0x140001448 with RAX=0
```

The run finishes normally instead of faulting inside header bytes. A real
captured payload is executed for real; if it faults there, that fault is real
and is annotated with the address it landed in.

### Anti-VM / anti-debug surface

- CPUID presents a Coffee Lake i7-9700K, hides the hypervisor bit, returns
  zeroes for `0x40000000-0x400000FF`, and reports invariant TSC.
- `RDTSC`/`RDTSCP` return a monotonic virtual TSC; `QueryPerformanceCounter`
  is consistent with it (10 MHz), so timing-delta sandbox checks stay small.
- `SIDT`/`SGDT` report plausible kernel addresses, not QEMU/VMware ranges.
- `IN`/`OUT` do not expose a VMware backdoor.
- PEB `BeingDebugged = 0`, `NtGlobalFlag = 0`, heap `Flags/ForceFlags` are
  normal, debug object/port queries return "no debugger".
- `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, thread-hide,
  `NtQueryInformationProcess` debug classes, `NtQueryObject` type names and
  `SystemKernelDebuggerInformation` are handled.
- SMBIOS via `GetSystemFirmwareTable("RSMB")` returns ASUS/Intel/Samsung
  hardware with 16 GB RAM, an i7-9700K and a 500 GB SSD.
- Registry reports Windows 10 Pro 22H2 (19045), Disk Enum entries, BIOS and
  baseboard strings. No VMware/VirtualBox artifacts are seeded.
- MAC address (Intel OUI `3C:97:0E`), volume serial, computer/user names,
  processor count, memory size and system metrics are consistent.
- `GetAdaptersInfo` reports one Intel Ethernet adapter on `192.168.1.42`.

Anti-VM is best-effort. A sample that compares exact build-specific syscall
numbers, parses ACPI tables, or hashes `ntdll.dll` will still notice the
difference. Fake system modules only expose a small MZ header and the stubs
that are actually used.

## 32-bit PE images

PE32 (i386) samples load through the same pipeline with a 32-bit process view:

- PE32 optional header, 32-bit preferred base, 4-byte IAT and ordinal thunks,
  HIGHLOW/HIGH/LOW base relocations and 32-bit TLS callback arrays.
- CPU compatibility mode: default 32-bit operand and address size, no REX
  prefixes, `INC`/`DEC` short forms, `PUSHAD`/`POPAD`, 32-bit ModRM/absolute
  addressing, 32-bit stack pushes, calls and returns.
- Win32 calling conventions: API arguments come from the stack, stdcall
  handlers clean their own arguments, cdecl/CRT imports leave cleanup to the
  caller, and results return in `EAX`.
- 32-bit TEB at `fs:[0x30]` with 32-bit PEB, LDR list, TLS slots at `0xE10`,
  and `LastErrorValue` at `0x34`.
- Module and stub allocation stays below 4 GiB; the sentinel module moves to
  `0x7FFD0000`.

`samples32/build.sh` builds the regression set with i686 mingw-w64:
`hello32.exe`, `arith32.exe`, `threads32.exe`, `sse32.exe`.

### Dump everything to JSON

`File → Dump all data to JSON...` (`Ctrl+Shift+J`) writes one JSON document with
every record the bench has gathered:

- sample bytes (base64), SHA-256/MD5, PE headers, sections, imports with resolved
  IAT values, exports, TLS callbacks and relocation directory
- registers (GPR/XMM/x87), flags, full thread list, modules, memory regions,
  allocations and optional base64 memory bytes per region
- all strings, all API calls with raw argument words, the execution trace,
  console log, breakpoints, sandbox files with contents, registry keys/values and
  live handles
- GUI analysis: sample hashes/entropy/sections, IOCs, API frequency, the
  disassembly view, API table and strings view

The second menu entry, `Dump all data + guest memory to JSON...`, additionally
embeds base64 bytes for every mapped region (large files; expect tens of MB for
normal samples). The MCP tool `dump_all_json` exposes the worker-side core
document with `{"path": "...", "include_memory": false}`; when driven by the GUI
it also includes the live analysis block. For scripted GUI dumps:

```bash
./build/x64sandbox sample.exe --run --dump-all all.json
./build/x64sandbox sample.exe --run --dump-all all.json --dump-all-memory
```

## Memory dump format

```
"X64SBX01"       8 bytes
region_count     u64
regions[]        { u64 base, u64 size } * region_count
pages            contiguous 4 KiB pages for each region, in region order
```

A sidecar `<dump>.json` records the same region table. Load it in Ghidra/IDA
with the datablock offsets, or use the JSON to rebuild a sparse image.

## Layout

```
src/common/       types, sparse paged memory, dump writer
src/cpu/          decoder/interpreter, SSE/AVX map, flags, x87 subset
src/pe/           PE32/PE32+ parser, mapper, imports/exports/relocations/TLS
src/clr/          CLR metadata, type system, IL interpreter, heap, BCL shims,
                  P/Invoke marshalling, managed assembly loader
src/runtime/      virtual environment, API registry/handlers, anti-VM,
                  machine (PEB/TEB, threads, time, stubs, syscalls)
src/mcp/          MCP JSON-RPC protocol + Streamable HTTP daemon
src/gui/          Qt6 Widgets UI, worker thread, console and analysis tabs
docs/             managed-surface.md (target inventory + runtime contract)
samples/          x64 test programs built with mingw-w64
samples32/        x86 test programs built with mingw-w64
samples_managed/  C# fixtures compiled with the installed .NET SDK
```

## Known limits

- AVX/AVX2/FMA coverage targets the subset emitted by CRT and math code:
  vector moves, integer/logic/shift/pack/compare ops, scalar and packed
  float/double arithmetic, FMA, broadcasts and 128-bit lane insert/extract.
  No gather/scatter, no AVX-512, no AES-NI/VAES, no x87 transcendental edge
  cases.
- Managed .NET assemblies execute in-process through a CLR subset: metadata,
  type system, managed heap, IL interpreter, BCL shims and P/Invoke. A Run
  executes the managed entry token and exits with the managed result. The
  supported surface, inventory and diagnostics contract live in
  `docs/managed-surface.md`. Unsupported IL/BCL members fault with their token
  and name instead of returning zero.
- No TLS stack. `ws2_32` ordinal imports are mapped to their real handlers and
  `recv` can replay a captured payload, but a sample that performs its own TLS
  handshake will fail at the handshake unless the capture is a matching server
  transcript.
- Page 0 is mapped as a read/write scratch page so samples survive guest-side
  null-terminator writes after a simulated network failure. Set
  `X64SANDBOX_NO_NULL_PAGE=1` to keep it unmapped for anti-VM-sensitive
  analysis.
- Guest memory is capped at 2 GiB by default; allocate-heavy samples stop with
  a "guest memory limit exceeded" fault instead of taking the host down. Set
  `X64SANDBOX_MAX_GUEST_MB=N` to raise or lower the ceiling.
- 32-bit coverage is strongest on Win32, CRT and SSE/x87 paths. C++ STL or
  locale-heavy x86 binaries can still reach unimplemented CRT internals that the
  x64 CRT path does not touch.
- No real SEH unwinding; `__C_specific_handler` is a stub. C++ exceptions in
  guest code are not unwound.
- No kernel, no driver emulation, no real network. TCP connect/send/recv are
  simulated; `recv` answers with a canned HTTP response unless a payload is
  replayed from `C:\sandbox\net_response.bin` (see below).
- Child processes created with `CreateProcess` are recorded but not executed.
- `NtCreateSection`/`NtMapViewOfSection` and process hollowing are not
  implemented yet.
- The syscall table targets Windows 10 22H2 numbers for common calls; unknown
  call numbers are logged as unimplemented. Dynamically resolved syscalls from
  the emulated `ntdll` stubs are self-consistent.
- API coverage is broad but not exhaustive; unknown imports are logged with
  their arguments and return zero.

## Samples

`samples/build.sh` builds the test programs with `x86_64-w64-mingw32-gcc`:

- `hello.exe` — MessageBox, file drop, exit code.
- `complex.exe` — C++ strings/vectors, registry, timing, file write.
- `threads.exe` — worker thread, `WaitForSingleObject`, exit code.
- `sse.exe` — SSE/x87 arithmetic and float formatting.
- `fmt.c` — guest CRT sprintf/snprintf formatting.
- `decrypt.c` — runtime-decrypted strings in API arguments.
- `mapping.c` — CreateFileMapping + MapViewOfFile.
- `net.c` — Winsock connect/send/recv with a canned HTTP response.
- `anti_vm.exe` — CPUID, RDTSC delta, debugger checks, SMBIOS, registry,
  adapter list, and a summary message box.
- `xlat.exe` — SALC (`0xD6`) and XLAT (`0xD7`), exit code `0x0F` when all four
  checks pass.
- `avx.exe` — AVX2/SSE4.2/BMI2 integer paths (shifts, unpack, compare, `palignr`,
  `pmovzx`, `pmuludq`, `pmaddwd`, `psadbw`, `pavgw`, `pmulhuw/hw`, CRC32,
  `pdep`/`pext`, `bzhi`, `rorx`); exit 0 when every check matches.

## Analysis UI, threading and breakpoints

The bench runs three cooperating pipelines instead of one serial loop:

- **Emulation thread** — owns the `Machine`, executes slices, services the MCP
  bridge, drains trace/API records and answers snapshot requests.
- **Update/analysis thread** — an `UpdateWorker` hashes the sample, parses PE
  sections and entropy, extracts IOCs (URLs, domains, IPv4/IPv6, email,
  registry keys, paths, mutexes), and aggregates API call frequency. It only
  consumes copies of finished records and never touches guest memory.
- **Render pipeline** — worker signals land in bounded queues and are flushed by
  a 16 ms frame timer, so emulation speed never dictates repaint frequency.
  The execution-coverage heatmap rasterizes on a `QThreadPool` worker and the
  GUI thread only blits the finished image.

UI features:

- **Analysis tab** — sample hashes/size/entropy/machine/sections, executed-code
  heatmap, top API call frequency with share, and an indicator table with CSV
  export.
- **Breakpoints** — double-click a listing, trace or disassembly line or press
  `Ctrl+B` at RIP. Execution parks *before* the instruction at the address.
  Breakpoints are persisted per sample and can also be armed over MCP with
  `set_breakpoints` and inspected with `breakpoints`.
- **Memory map tab** — page-accurate guest regions with decoded Win32
  protection, executable highlighting, filtering, and jump-to-memory.
- **Command palette** — `Ctrl+K`, fuzzy search over every action and tab.
- **Quick filter** — one toolbar field drives the function browser, trace,
  Strings and API Calls views; each view also keeps its own local filter.
- **Execution speed** — toolbar selector from 5% to 800% of the default
  instruction budget per tick.
- **Instruction budget** — the `max instr` field stops a run after that many
  guest instructions (total for the loaded sample); `0` means unlimited.
- **Reports** — `Ctrl+E` exports a Markdown report; the File menu also writes a
  JSON snapshot containing hashes, IOCs, API frequency, interesting strings
  and the memory map.
- **Themes** — dark and light stylesheets, persisted in `QSettings`.
- **Recent samples and drag-and-drop** — drop a PE on the window to load it.
- **Status chips** — live instruction rate, IOC count, queue depth, short
  SHA-256, thread count and emulator state.

Command-line additions:

```
--break <hex-address>    arm a breakpoint before the sample starts
--tab <index>            select a tab at startup (existing)
```

