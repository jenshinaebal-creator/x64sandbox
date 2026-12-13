-- hot_reload.lua
--
-- The smallest mod that shows the reload loop. init() registers one hook. Edit
-- VERSION below, reload the mod, and the next line printed carries the new
-- version: the file ran again and the previous registration is gone.
--
-- Exactly one line per Sleep call is the check. Two lines means the old
-- registration survived and the reload did not happen.
--
-- The hook only reads, so the loop is safe to repeat. Reload does not undo guest
-- memory writes: a mod that patched guest code would stay patched across the
-- reload, and there is no rewind for that.

local VERSION = 1

-- Guards the log, not the counter. A sample can call Sleep in a tight retry loop
-- and the Console ring has to survive it.
local LOG_LIMIT = 3

local calls = 0

local function on_sleep(...)
    calls = calls + 1
    if calls <= LOG_LIMIT then
        -- The first argument is the requested duration. It is forwarded as a
        -- string because the host hands over whatever integer width the import
        -- declared.
        local first = select(1, ...)
        emu.log(string.format("hot_reload: v%d Sleep(%s), call %d",
            VERSION, tostring(first), calls))
    end
    -- nil keeps the built-in handler. The override observes the call; it does not
    -- replace the behaviour, which is why the sandbox still advances its clock.
    return nil
end

function init()
    calls = 0
    -- kernel32.dll!Sleep is imported by nearly every sample, so this needs no
    -- address constant and works on any target. It is an override rather than a
    -- register because the sandbox already implements Sleep.
    emu.api.override("kernel32.dll", "Sleep", on_sleep)
    emu.log(string.format("hot_reload: v%d armed", VERSION))
end
