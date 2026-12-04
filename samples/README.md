# Samples

These are small mingw-w64 test programs for the emulator. Build everything:

```bash
./build.sh
```

Then from the repository root:

```bash
./build/x64sandbox samples/hello.exe
./build/x64sandbox --headless samples/anti_vm.exe
```

| File | Exercises |
|---|---|
| `hello.c` | MessageBox, CreateFile/WriteFile/CloseHandle, exit code |
| `complex.cpp` | C++ STL, sprintf, registry read, Sleep, QueryPerformanceCounter |
| `threads.c` | CreateThread, Sleep, WaitForSingleObject, thread exit |
| `sse.c` | SSE float math, x87/Double math, MessageBox formatting |
| `fmt.c` | sprintf/snprintf through the guest C runtime |
| `decrypt.c` | runtime string decryption visible in the API Calls tab |
| `mapping.c` | CreateFileMapping + MapViewOfFile |
| `net.c` | WSAStartup, socket, connect, send, recv (simulated HTTP) |
| `anti_vm.c` | CPUID, RDTSC delta, PEB BeingDebugged, NtGlobalFlag, heap flags, debugger APIs, SMBIOS, BIOS registry, Disk Enum, adapters, computer name |
| `xlat.c` | SALC (`0xD6`) and XLAT (`0xD7`) decode, exit code `0x0F` when all four checks pass |

`vshell_response.bin` is a 3-byte replay payload for XOR-0x99 stagers
(`xor eax,eax; ret` encoded). Use it with `--net-response` when testing a
VShell-style downloader so the final `call` returns cleanly.


`anti_vm.exe` is the useful one when changing the anti-VM layer: its message box
prints what the sample observed, so a regression in CPUID, timing, PEB or
registry spoofing is visible immediately.
