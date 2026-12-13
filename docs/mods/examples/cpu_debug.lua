-- cpu_debug.lua
--
-- Watches one instruction address and dumps the register file when it executes.
-- The address is a constant on purpose: a watch point that moves is not a watch
-- point. Pin it, run, read the dump, change the constant, reload.

-- Must be inside a loaded module. An address outside every module range is
-- rejected at registration time and logged, so a silent mod means "wrong
-- address", not "instruction never ran".
local WATCH_ADDR = 0x00401000

-- A hot address executes millions of times. The cap keeps the Console readable
-- and stops the dump from costing more than the code being watched.
local MAX_DUMPS = 8

-- RSP and RBP are in the list because the call frame is usually the question, and
-- the argument registers because the answer usually is.
local REGS = {
    "RAX", "RBX", "RCX", "RDX",
    "RSI", "RDI", "RBP", "RSP",
    "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15",
}

local hits = 0
local dumped = 0

local function on_hit()
    hits = hits + 1
    if dumped >= MAX_DUMPS then
        -- Past the cap the hook still counts, so the final total is honest, but
        -- it stops formatting. nil runs the instruction normally.
        return nil
    end

    local rip = emu.reg.get("RIP")
    if not rip then
        emu.log("cpu_debug: RIP unreadable, watch point is not addressable")
        return nil
    end

    local parts = {}
    for _, name in ipairs(REGS) do
        local value = emu.reg.get(name)
        -- A missing register is reported as missing, not as zero: "could not
        -- read" and "holds zero" are different answers about the same call frame.
        parts[#parts + 1] = value
            and string.format("%s=%016X", name, value)
            or string.format("%s=?", name)
    end

    dumped = dumped + 1
    emu.log(string.format("cpu_debug: hit %d RIP=%016X %s",
        hits, rip, table.concat(parts, " ")))
    return nil
end

function init()
    hits = 0
    dumped = 0
    -- Address-scoped form: it is consulted only when RIP equals the address. The
    -- nil form would put a Lua call on every instruction in the run.
    emu.cpu.on_instruction(WATCH_ADDR, on_hit)
    emu.log(string.format("cpu_debug: watching %016X", WATCH_ADDR))
end
