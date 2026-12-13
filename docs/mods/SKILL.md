# Lua mods — skill

Reach for a Lua mod when the sample needs the environment to do something the
fixed surface will not, and the fix is "claim this one call". The full contract is
`docs/mods-api.md`; runnable examples are in `docs/mods/examples/`.

## Mod or C++ patch

| the problem | reach for |
|---|---|
| `unsupported BCL method ... token 0x0600....` stops `Main` | a Lua mod — `emu.bcl.shim` |
| an import is listed as unimplemented and the sample branches on its result | a Lua mod — `emu.api.register` |
| one run needs a specific address, opcode or register watched | a Lua mod |
| a check needs a deterministic value instead of the virtual clock | a Lua mod |
| a Win32 handler is wrong for every sample | `src/` — a C++ fix |
| the IL interpreter mis-decodes an opcode | `src/` — a C++ fix |
| the BCL matcher resolves the wrong overload | `src/` — a C++ fix |

The rule: if the same fix would be right for every sample, it belongs in `src/`.
If it is about this sample's expectations, it is a mod. A mod that papers over a
runtime bug hides the bug; a mod that supplies this sample's missing world is the
whole point.

## The five hooks worth knowing

1. **`emu.bcl.shim(key, fn)`** — claim a BCL method by
   `Namespace.Type::Member`. No signature in the key, so dispatch on arity.
   `return nil` means `void`; any other value is the return value.
2. **`emu.api.register(module, name, fn)`** — add a handler for an import nothing
   implements. `emu.api.override` replaces one that already exists; use it to
   observe and still keep the built-in by returning `nil`.
3. **`emu.il.override(method_token, fn)`** — replace a whole managed method with a
   Lua function. The cheapest way past a `Main` that does setup you do not want.
4. **`emu.il.on_opcode(op, fn)`** — observe one IL opcode. Registered per opcode;
   there is no catch-all, so name the set you care about.
5. **`emu.cpu.on_instruction(addr, fn)`** — per-address watch point. Use the
   address form, not `nil`: the catch-all puts a Lua call on every instruction in
   the run.

`emu.mem.*` and `emu.reg.*` are the read/write side of all five, and
`emu.ui.notify` is the only way to reach the GUI.

## Load and reload loop

```bash
# directory scan: <program_dir>/luas/*.lua, loaded at sample load
./build/x64sandbox --headless sample.exe

# one file, no directory
./build/x64sandbox --headless sample.exe --mod /tmp/opencode/demo.lua

# a tree of mods somewhere else
./build/x64sandbox --headless sample.exe --mods-dir /tmp/opencode/luas
```

From the model side, without an emulator restart:

1. `write_lua` — `{"name": "demo", "source": "<lua>"}` writes
   `<program_dir>/luas/demo.lua`.
2. `load_lua` — `{"name": "demo"}` runs it.
3. `mod_status` — did the hook register, did it ever fire, what was the last
   fault.
4. edit, `write_lua`, `reload_mod` — the file re-runs and the previous version's
   registrations are dropped.

Put registration and every counter inside `init()`. Reload re-runs the chunk, so
a top-level counter runs again while the old global is still in the table. Reload
does **not** undo guest memory writes: a mod that used `emu.mem.write` stays
written for the rest of the run.

## The one gotcha

**Mod code runs on the emulation thread, inside the instruction slice.** Every
hook you register is called from the CPU loop, the IL interpreter or the API
registry — never from a worker.

Consequence: a blocking call in a hook stalls the entire emulator. A `while true`
loop, an `io.read`, a sleep, an MCP request that waits for its answer — each of
those freezes the guest, the GUI and the MCP daemon, and nothing times it out.
There is no preemption and no Lua instruction budget.

Bound every loop on guest data or a constant. Log on state changes, not on every
event. Use `pcall` around risky argument handling so one bad call logs a precise
line instead of skipping the whole claim. When in doubt, make the hook return
`nil` and let the emulator do its job.

## Minimal mod

```lua
-- /tmp/opencode/demo.lua — claim one BCL method and say so once
local KEY = "System.Windows.Forms.Application::EnableVisualStyles"

function init()
    emu.bcl.shim(KEY, function()
        emu.log("demo: claimed " .. KEY)
        return nil -- void, no fault
    end)
end
```

If nothing appears in the Console, the key was never matched — the body is not
the problem. That is the first thing to check, every time.
