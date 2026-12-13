# Lua mods — docs

A mod is one Lua 5.4 chunk that can claim a CPU instruction, an IL opcode, a
managed method, a BCL call or a Win32/NT import before the emulator handles it.
This directory holds the contract, the operator workflow, and four mods that run
as written.

| file | what it is |
|---|---|
| `../mods-api.md` | the contract: every function, when it fires, what it returns, what it may not rely on |
| `SKILL.md` | when to reach for a mod instead of a C++ patch, the five hooks, the load/reload loop |
| `examples/winforms_shim.lua` | claims `Application::EnableVisualStyles` and `MessageBox::Show` so a WinForms assembly runs headless |
| `examples/il_trace.lua` | counts IL opcode dispatches, prints every 1000th |
| `examples/cpu_debug.lua` | watches one instruction address and dumps registers, with a hit cap |
| `examples/hot_reload.lua` | one `init()` registration, sized to prove reload drops the old one |

## Run an example

Mods load with the sample, from `<program_dir>/luas/` by default, so either copy
the file there or point at it:

```bash
./build/x64sandbox --headless sample.exe \
  --mod docs/mods/examples/winforms_shim.lua
```

```bash
# keep a scratch tree and load everything in it
mkdir -p /tmp/opencode/luas
cp docs/mods/examples/*.lua /tmp/opencode/luas/
./build/x64sandbox --headless sample.exe --mods-dir /tmp/opencode/luas
```

`<program_dir>` is the directory holding the emulator binary, not the working
directory, so `./build/x64sandbox` scans `./build/luas/`.

## Read the Console

Every mod writes one `[mod]` line per load, per registration and per fault. That
prefix is the whole observability surface: no load line means the file was not
found or did not compile, no registration line means `init()` did not run, and a
shim with neither a log line nor an error line was never matched.

## Before writing one

Read `../mods-api.md` first, particularly the return convention and the threading
section. The two mistakes that cost the most time are returning `false` instead of
`nil` when the intent is "carry on", and blocking inside a hook — a hook runs on
the emulation thread, so a call that does not return stalls the whole emulator.

Registration belongs in `init()`. Reload re-runs the chunk and drops the previous
version's hooks, but it does not undo guest memory the old version wrote.
