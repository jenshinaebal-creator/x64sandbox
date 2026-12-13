-- il_trace.lua
--
-- Counts IL opcode dispatches and prints every 1000th, so the shape of a run is
-- visible without one Console line per opcode. IL hooks are registered per
-- opcode and there is no catch-all, so the watch set is explicit: the four
-- opcodes that account for most of the calls in a typical managed sample.

-- ECMA-335 opcode values as the interpreter tables them. Add or remove entries to
-- move the watch set; the counter is shared, so reports stay comparable between
-- runs with different watch sets.
local WATCH = {
    { name = "call",     op = 0x28 },
    { name = "callvirt", op = 0x6F },
    { name = "newobj",   op = 0x73 },
    { name = "ret",      op = 0x2A },
}

-- Every 1000 is a compromise: frequent enough to see progress on a slow run,
-- rare enough that the Console ring is not spent on the tracer.
local REPORT_EVERY = 1000

local seen = 0
local per_opcode = {}

-- One closure per watched opcode. The name is captured rather than read from the
-- callback arguments, because the hook is registered for exactly this opcode and
-- the closure already knows which one it is.
local function counter(name)
    return function()
        seen = seen + 1
        per_opcode[name] = (per_opcode[name] or 0) + 1
        if seen % REPORT_EVERY == 0 then
            emu.log(string.format(
                "il_trace: %d opcodes since load, %s reached %d",
                seen, name, per_opcode[name]))
        end
        -- nil dispatches the opcode normally. This mod observes; it never takes
        -- over a step.
        return nil
    end
end

function init()
    for _, entry in ipairs(WATCH) do
        emu.il.on_opcode(entry.op, counter(entry.name))
    end
    emu.log(string.format("il_trace: watching %d opcodes", #WATCH))
end
