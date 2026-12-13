# Lua mods — host contract

This document is the contract for the Lua mod host in `src/mods/`. It fixes the
`emu` table a mod sees, when each hook fires, what a mod may expect back, and
what it may not rely on. Anything not written here is not part of the contract.
The operator workflow is `docs/mods/SKILL.md`; the runnable examples are
`docs/mods/examples/`.

## Overview

A **mod** is one Lua 5.4 chunk with the standard library plus a single global
table, `emu`. Hooks are how a mod changes behaviour: the emulator asks the mod
host before it executes an instruction, before it dispatches an IL opcode,
before it runs a method body, before it matches a BCL call, and before it hands a
Win32/NT import to the built-in handler.

The host is deliberately small, and honest about its scope:

- It is **not a plugin ABI.** There is no rebuild, no C++ registration and no
  stable struct — a mod is a text file.
- It is **not a sandbox.** A mod runs with the emulator's own authority. See
  [Permission model](#permission-model).
- It is **not a debugger.** There is no single-step, no breakpoint list and no
  source mapping. `emu.log` plus the Console and the execution trace are the
  observability surface.

The primary use is the escape hatch the runtime cannot give itself: a sample
calls a BCL method the runtime has no shim for, or a Win32 import the registry
does not implement, and instead of faulting, a mod claims the call.

```lua
-- the canonical case: a method the BCL matcher does not know yet
emu.bcl.shim("System.Windows.Forms.Application::EnableVisualStyles", function()
    return nil -- claimed, void, and no "unsupported BCL method" fault
end)
```

## Where mods live

| source | resolution |
|---|---|
| default directory | `<program_dir>/luas/` — `<program_dir>` is the directory holding the emulator binary |
| `--mods-dir <dir>` | replaces the default scan directory |
| `--mod <file.lua>` | loads exactly that file, after the directory scan, in command-line order |
| MCP `write_lua` | writes `<program_dir>/luas/<name>.lua` |
| MCP `load_lua` | loads a named file from that directory, or an explicit path |

`<program_dir>` is resolved from the running executable, not the current working
directory, so `./build/x64sandbox` scans `./build/luas/`. The directory may be
missing or empty; that is not an error. Files are scanned by filename in byte
order. Subdirectories are not walked. Only `<name>.lua` is loaded.

A mod loaded twice under two names is two mods with two hook sets.

## Loading

1. `Machine::load` maps the sample and prepares the environment.
2. The host opens the Lua state and registers the `emu` table.
3. `<program_dir>/luas/*.lua` is loaded in filename order.
4. Each `--mod` file is loaded next.
5. A load that fails is logged and skipped; the remaining mods still load.
6. `init()` is called on every mod that defines it.

All of that happens at sample load, before the first instruction slice, so a hook
registered in `init()` is in place for the first instruction the sample executes.

```bash
./build/x64sandbox --headless sample.exe --mod ./luas/winforms_shim.lua
./build/x64sandbox --headless sample.exe --mods-dir /tmp/opencode/luas
```

`--mods-dir` changes the scan root; `--mod` is independent of it and can name a
file outside the tree.

### MCP tools

| tool | effect |
|---|---|
| `write_lua` | writes `{"name": "<mod>", "source": "<lua source>"}` to `<program_dir>/luas/<mod>.lua` |
| `load_lua` | loads `{"name": "<mod>"}` from the mods directory, or `{"path": "<file.lua>"}` from anywhere on the host |
| `list_mods` | returns the loaded mod names and the files present in the mods directory |
| `mod_status` | returns per-mod state for the load, the registration count and the last fault |
| `reload_mod` | re-executes `{"name": "<mod>"}` with the semantics in [Reload](#reload) |

Argument names follow the tool schema; read the live schema from `tools/list` if
a client disagrees. Static-analysis tools never load mods: a `disassembly` or
`decompile_function` session with no running machine has nothing to hook.

## The `emu` table

| function | signature | when it fires | cost when idle | return contract |
|---|---|---|---|---|
| `emu.log` | `emu.log(msg)` | on demand | none | none; writes one `[mod]` line to the Console |
| `emu.cpu.on_instruction` | `emu.cpu.on_instruction(addr_or_nil, fn)` | before decode, per instruction; `nil` = every instruction, a number = that address only | one branch per instruction while any hook is registered | `nil` runs the instruction; any value takes over that step and becomes its result |
| `emu.cpu.patch` | `emu.cpu.patch(addr, fn)` | before the instruction at `addr`, for the rest of the run | one hash probe per execution of `addr` | as `emu.cpu.on_instruction` |
| `emu.cpu.register_decoder` | `emu.cpu.register_decoder(name, fn)` | in place of the built-in decoder for that instruction | one probe when a decoder override exists | `nil` runs the built-in decoder; any value takes over the decode step |
| `emu.il.on_opcode` | `emu.il.on_opcode(op, fn)` | before the IL interpreter dispatches `op` | one probe per IL instruction that uses `op` | `nil` dispatches normally; any value takes over that step |
| `emu.il.override` | `emu.il.override(method_token, fn)` | on entry to that method, before its IL body runs | one probe per managed call | `nil` runs the body; any value is used as the method's result |
| `emu.bcl.shim` | `emu.bcl.shim(key, fn)` | on a BCL call whose resolved key matches | one probe on the built-in matcher's miss path | `nil` means `void`; any value is the return value; the call no longer faults |
| `emu.api.override` | `emu.api.override(module, name, fn)` | instead of the existing Win32/NT handler | one probe per intercepted call | `nil` keeps the built-in handler; any value becomes the return register |
| `emu.api.register` | `emu.api.register(module, name, fn)` | for an import with no built-in handler | one probe per intercepted call | as `emu.api.override` |
| `emu.mem.read` | `emu.mem.read(addr, size)` | on demand | none | binary string; `nil, err` when any byte of the range is not addressable |
| `emu.mem.write` | `emu.mem.write(addr, bytes)` | on demand | none | `true` on success; `false, err` when the range is not writable |
| `emu.mem.readstring` | `emu.mem.readstring(addr, wide)` | on demand | none | the NUL-terminated string; `nil, err` when not addressable; `wide` reads UTF-16LE |
| `emu.mem.writestring` | `emu.mem.writestring(addr, str, wide)` | on demand | none | `true` on success; `false, err` when the range is not writable |
| `emu.reg.get` | `emu.reg.get(name)` | on demand | none | integer value; `nil, err` for an unknown register name |
| `emu.reg.set` | `emu.reg.set(name, value)` | on demand | none | `true` on success; `false, err` for an unknown register name |
| `emu.ui.notify` | `emu.ui.notify(table)` | on demand | none | none; queued to the GUI thread, no-op under `--headless` |

Notes on the contract:

- **Return convention, once.** Return `nil` to continue normally: the emulator's
  own behaviour runs exactly as if no mod had claimed the event. Return any value
  to take over that step, and the value is used as the step's result. `false` is a
  value, not a decline — return `nil` when you mean "carry on".
- **`emu.log` takes one string.** It does not format. Use `string.format` when a
  line needs values; a mod that logs every instruction with a format call pays for
  the formatting on the hot path.
- **Address hooks are range-checked.** A registration for an address that is not
  inside a loaded module is rejected at registration time and logged. There are no
  per-byte address tables: the watch list is the set of addresses you named, plus
  one optional catch-all.
- **`emu.cpu.patch` is the cheap watcher.** It pins a handler to one address for
  the rest of the run and survives the decoder re-decoding that address. Watching
  ten addresses costs ten hash probes. `emu.cpu.on_instruction(nil, fn)` costs a
  Lua call on every instruction the sample executes.
- **`emu.cpu.register_decoder`** swaps one slot in the decoder/dispatcher table.
  `name` is that slot's key: the mnemonic the disassembly view prints for the
  instruction, or the opcode as a string. A name that matches no slot is accepted,
  never fires, and is reported by `mod_status` as registered-but-unfired.
- **BCL keys** are namespace + type + name, with `::` before the member:
  `System.Windows.Forms.MessageBox::Show`. The key carries **no signature**, so one
  registration covers every overload and the mod dispatches on the arity the host
  hands it. An instance method's first argument is `this`.
- **`emu.il.override`** takes an `0x06000000`-range method token,
  `0x06000017` style. It replaces the whole method; there is no per-offset
  override, and a mod that wants to observe without replacing uses
  `emu.il.on_opcode` and filters on the opcode.
- **`emu.mem.read`** returns a binary string, not a number, so it carries structs
  and buffers straight into `string.unpack`. `readstring`/`writestring` exist for
  the NUL-terminated case; pass `wide = true` for UTF-16LE.
- **`emu.reg`** names are the x64 mnemonics the register file is keyed by:
  `RAX` through `R15`, plus `RIP`, `RSP`, `RBP` and the flag groups.
- **`emu.ui.notify`** takes a table and is the only call that leaves the emulation
  thread. See [Threading](#threading).

## Hook ordering

1. **Registration order inside one event.** Hooks for one address, opcode or
   event run in the order they were registered; after a reload, in the order
   `init()` registers them.
2. **Load order between mods.** Directory scan by filename, then `--mod` flags in
   command-line order.
3. **Single-slot events do not fan out.** `emu.cpu.patch`,
   `emu.cpu.register_decoder`, `emu.il.override`, `emu.bcl.shim`,
   `emu.api.override` and `emu.api.register` keep one handler per key.
   Registering the same key twice replaces the handler: the later registration
   wins and the earlier one is never called. Two mods claiming one key therefore
   resolve deterministically instead of by race.
4. **`emu.cpu.on_instruction` and `emu.il.on_opcode` fan out.** Every hook for
   the event runs. The first non-`nil` return decides the step; the remaining
   hooks still run as observers. A hook that must win registers first.

The order is stable across runs and is not configurable.

## Threading

**Mod code runs only on the emulation thread, inside the instruction slice.
Nothing else may touch guest state.**

- Hooks fire from the execution loop — the CPU, the IL interpreter, the API
  registry, the BCL matcher — all of which already run on the emulation thread,
  so a hook never races guest state.
- MCP tools queue onto that same thread. A `write_lua` or `reload_mod` arriving
  while the guest runs takes effect between execution slices, not inside a hook.
- Hooks are not reentrant. A hook that issues an MCP request and waits for the
  answer deadlocks: the emulation thread is inside the hook.
- `emu.ui.notify` is the one path to the GUI. It posts to the GUI thread and
  returns; under `--headless` it is a no-op.
- There is no preemption and no instruction budget for Lua. A blocking call in a
  hook stalls the whole emulator, MCP daemon included. Every loop in a mod must
  terminate on guest data or on a constant bound.

Multiple mods share one Lua state. Globals written by one mod are visible to the
others; locals declared inside `init()` give each generation a clean scope.

## Permission model

Trust, then log. Mods have full host authority in v1.

| a mod can | a mod cannot |
|---|---|
| read and write any mapped guest byte through `emu.mem.*` | reach guest state from a non-emulation thread |
| claim any CPU, IL, BCL or API event | raise privileges — it already holds the emulator's own |
| use the Lua standard library, including `io`, `os` and `require` | be capability-gated, signature-checked or prompted; there is none |
| write the Console, the trace and the API call log | draw, or touch the GUI except through `emu.ui.notify` |
| patch guest code through `emu.mem.write` | expect the patch to be undone by a reload |

Every load, reload, registration and fault writes one `[mod]` line to the Console
tab:

```
[mod] loaded winforms_shim.lua
[mod] registered bcl shim System.Windows.Forms.Application::EnableVisualStyles
[mod] reloaded winforms_shim.lua
[mod] error in bcl shim System.Windows.Forms.MessageBox::Show: ...
```

The `[mod]` prefix and the one-line-per-event rule are contract. The rest of the
line is diagnostic text and may change.

Nothing about the mod is verified: the file is executable code and is treated as
such. Keep the MCP daemon on a trusted desktop.

## Reload

`reload(name)` — the MCP `reload_mod` tool, or a fresh `--mod` after a restart —
does this:

- the chunk is compiled and executed again from the top;
- **every hook the previous version registered is dropped**, in every registry;
- `init()` runs again, and its registrations are live for the next slice.

Nothing outside Lua is rolled back:

| not undone by a reload | why it matters |
|---|---|
| guest memory written through `emu.mem.write` | a mod that patched guest code stays patched; the sample does not return to its original bytes |
| sandbox files, registry keys, the API call log, Console lines | the run continues from where it was, with its history intact |
| the sample's execution state | reload is not a rewind: RIP, threads and the managed heap are where the sample left them |
| other mods | each mod reloads independently |

The reset is about the mod's *registration*, not about the world. Editing a shim's
return value and reloading is safe. Reloading after the mod wrote guest memory is
safe for the emulator, and the write is permanent for the run.

The Lua state itself is not reset either: globals and `require`d modules survive a
reload. That is why registration and per-run counters belong inside `init()` — a
top-level counter runs again while the previous generation's global is still
there, which is how a counter ends up double-counting.

## Debugging

Cheapest loop first:

1. **Console `[mod]` lines.** Every load, every registration summary, every fault,
   and everything `emu.log` writes lands in the Console tab. Edit, reload, read.
2. **One line at the boundary of the behaviour you changed.** A shim with no log
   line and no error line was never matched — the key is wrong, not the body.
3. **`mod_status` and `list_mods`.** `list_mods` answers "which mods are live and
   which files are on disk", including a file written by `write_lua` but never
   loaded. `mod_status` answers "did this hook ever fire".

Rules that keep a mod harmless to the run it is watching:

- Log on state changes, not on every event. A line per instruction drowns the
  Console ring and costs more than the hook.
- Bound every counter and every loop. The Console is a ring buffer; a mod that
  emits a million lines has made the log useless for the sample under test.
- Never call `emu.log` from an unscoped `emu.cpu.on_instruction`.
- Reproduce with the mods directory empty before blaming a mod.

## Failure behaviour

A Lua error inside a hook is contained:

1. the error is caught, formatted with the mod name and the event, and written to
   the Console;
2. the hook is **skipped** — the emulator falls back to its own behaviour for that
   event, exactly as if no mod had claimed it;
3. the guest is never faulted by mod code. A broken mod cannot make the sample
   crash; it can only fail to help it;
4. the hook stays registered and is tried again on the next event. Nothing
   auto-disables a failing hook — one that errors on every instruction spams the
   Console until the mod is reloaded.

Errors in the lifecycle are separated from hook errors: a chunk that fails to
compile does not load and the other mods still do; a failing `init()` leaves that
mod effectively off, because the previous generation's hooks were already dropped.

`pcall` inside a mod is allowed and is the right tool for a per-call fallback: a
shim that guards its own argument handling logs a precise line and returns a safe
value instead of letting the host skip the whole claim.

## Known limits — honest list

- **No JIT.** Lua 5.4 is vendored and interpreted, not LuaJIT. A per-instruction
  hook is a real Lua call, and its cost is visible in the run.
- **No per-byte address tables.** Address hooks are range-checked against loaded
  modules; the watch list is exactly the addresses a mod named, plus one optional
  catch-all. There is no "hook this 4 KiB page" form.
- **No unsubscribe.** There is no way to drop one hook without reloading the mod
  that registered it. A hook that has served its purpose keeps its per-event cost
  for the rest of the run.
- **No guest threads from a mod.** A mod cannot create a guest thread, a managed
  thread or a new execution context. It observes and redirects the threads the
  sample has.
- **One shared Lua state.** Globals are common property between mods.
- **No preemption.** A hook that does not return hangs the emulator and the MCP
  daemon. There is no Lua instruction budget here.
- **No per-offset IL control.** `emu.il.override` replaces a method;
  `emu.il.on_opcode` observes an opcode across every method that executes it.
- **Hooks are global, not per-thread.** Guest threads are cooperatively
  scheduled, but a CPU hook sees every thread's instructions.
- **No static-analysis hooks.** Mods do not load without a running machine, and
  `disassembly`/`decompile_function` never enter the hook path.
- **A mod can corrupt the run.** `emu.mem.write` and a decoder override are real
  effects on real state. Nothing validates them, and the Console will not
  distinguish "the sample did this" from "the mod made it do this".
