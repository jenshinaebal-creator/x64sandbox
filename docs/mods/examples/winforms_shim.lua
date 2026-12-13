-- winforms_shim.lua
--
-- A staged WinForms assembly calls
-- System.Windows.Forms.Application::EnableVisualStyles() during startup, before
-- it does any of the work worth watching. The BCL matcher has no shim for it, so
-- the run stops at
--
--   unsupported BCL method System.Windows.Forms.Application::EnableVisualStyles()
--
-- and the sample never gets past its own UI setup. Claiming the two calls the
-- setup needs turns that fault into a run that finishes. There is no window and
-- nothing draws: the Console is the window, and the dialog text lands there.

local ENABLE_STYLES = "System.Windows.Forms.Application::EnableVisualStyles"
local MESSAGE_BOX = "System.Windows.Forms.MessageBox::Show"

-- The Console is a bounded ring buffer, so the shim logs a bounded number of
-- dialogs. A sample that opens a message box in a loop must not evict its own
-- diagnostics from the log the analyst is reading.
local LOG_LIMIT = 32

-- DialogResult.OK. A sample typically branches on the dialog result, so it gets
-- a defined answer instead of an undefined return register.
local DLG_OK = 1

local logged = 0

-- Find the text argument. MessageBox::Show has many overloads behind one key, and
-- the key carries no signature, so the shim cannot assume a fixed position. The
-- caption is a string too; the first non-empty string is the message body in
-- every overload a stub actually calls.
local function dialog_text(...)
    local count = select("#", ...)
    for i = 1, count do
        local v = select(i, ...)
        if type(v) == "string" then
            if #v > 0 then
                return v
            end
        end
    end
    return "<no text>"
end

local function on_enable_styles()
    -- Void method: returning nil writes nothing to the return slot, and the call
    -- is claimed, so the runtime does not fault on a missing shim.
    return nil
end

local function on_message_box(...)
    if logged < LOG_LIMIT then
        logged = logged + 1
        emu.log(string.format("winforms_shim: MessageBox::Show(%s)", dialog_text(...)))
    elseif logged == LOG_LIMIT then
        logged = logged + 1
        emu.log(string.format("winforms_shim: dialog log capped at %d", LOG_LIMIT))
    end
    return DLG_OK
end

-- Registration lives in init() because reload re-runs the file and drops the
-- previous version's hooks. Registers at chunk scope would work once, then
-- double-count on the first reload.
function init()
    emu.bcl.shim(ENABLE_STYLES, on_enable_styles)
    emu.bcl.shim(MESSAGE_BOX, on_message_box)
    emu.log("winforms_shim: WinForms setup claimed")
end
