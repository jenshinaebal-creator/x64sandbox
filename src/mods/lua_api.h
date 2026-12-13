#pragma once

#include "mods/mod_host.h"

struct lua_State;

namespace emu::mods {

// Registers the global `emu` table and reroutes `print` through the host log
// sink. `host` must outlive the state; it is stored as a registry light
// userdata so every closure can recover it.
void registerEmuTable(lua_State* L, ModHost* host);

// Compact, deterministic rendering of a Lua table used by emu.ui.notify. Pure
// text so the GUI can forward it without a Qt dependency here.
std::string serializeTableCompact(lua_State* L, int index);

} // namespace emu::mods
