#include "mods/lua_api.h"

#include <cstdio>
#include <string>
#include <vector>

extern "C" {
#include "lauxlib.h"
#include "lua.h"
}

namespace emu::mods {

namespace {

constexpr size_t kMaxMemRead = 1u * 1024u * 1024u;
constexpr size_t kMaxStringRead = 4096u;

ModHost* hostOf(lua_State* L)
{
    return (ModHost*)lua_touserdata(L, lua_upvalueindex(1));
}

bool isFunction(lua_State* L, int index)
{
    return lua_type(L, index) == LUA_TFUNCTION;
}

// Registers every argument pair on the stack as a hook. The key comes from the
// mod so two chunks can claim different addresses without sharing a table.
int addHookAt(lua_State* L, const char* event, const std::string& key)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    if (!isFunction(L, -1)) {
        host->emitLog(std::string(event) + ": last argument must be a function");
        return 0;
    }
    lua_pushvalue(L, -1);
    const int ref = luaL_ref(L, LUA_REGISTRYINDEX);
    host->addHook(event, key, ref);
    return 0;
}

// Numeric argument rendered the way the lookup maps store it: decimal, no
// prefix, so `0x1000` and `4096` land on the same hook.
bool numericKey(lua_State* L, int index, std::string& out)
{
    if (lua_type(L, index) == LUA_TNUMBER) {
        lua_Number n = lua_tonumber(L, index);
        if (n < 0) return false;
        out = std::to_string((unsigned long long)n);
        return true;
    }
    if (lua_type(L, index) == LUA_TSTRING) {
        size_t len = 0;
        const char* s = lua_tolstring(L, index, &len);
        out.assign(s, len);
        return true;
    }
    return false;
}

std::string stringArg(lua_State* L, int index, const char* fallback = "")
{
    size_t len = 0;
    const char* s = lua_tolstring(L, index, &len);
    if (!s) return fallback;
    return std::string(s, len);
}

unsigned long long uintArg(lua_State* L, int index, unsigned long long fallback)
{
    if (lua_type(L, index) != LUA_TNUMBER) return fallback;
    lua_Number n = lua_tonumber(L, index);
    if (!(n >= 0)) return fallback;
    return (unsigned long long)n;
}

void setFn(lua_State* L, int tableIdx, const char* name, lua_CFunction fn,
           ModHost* host)
{
    lua_pushlightuserdata(L, host);
    lua_pushcclosure(L, fn, 1);
    lua_setfield(L, tableIdx, name);
}

int newTableField(lua_State* L, int tableIdx, const char* name)
{
    lua_newtable(L);
    lua_pushvalue(L, -1);
    lua_setfield(L, tableIdx, name);
    return lua_gettop(L);
}

// --- emu.log / print -------------------------------------------------------

int emuLog(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    const int n = lua_gettop(L);
    std::string line;
    for (int i = 1; i <= n; i++) {
        size_t len = 0;
        const char* s = lua_tolstring(L, i, &len);
        if (!s) {
            s = lua_typename(L, lua_type(L, i));
            len = std::char_traits<char>::length(s);
        }
        if (i > 1) line.push_back(' ');
        line.append(s, len);
    }
    host->emitLog(line);
    return 0;
}

// --- emu.cpu ---------------------------------------------------------------

int cpuOnInstruction(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    std::string key;
    if (lua_type(L, 1) != LUA_TNIL && !numericKey(L, 1, key)) {
        host->emitLog("cpu.on_instruction: address must be a number or nil");
        return 0;
    }
    if (!isFunction(L, 2)) {
        host->emitLog("cpu.on_instruction: callback must be a function");
        return 0;
    }
    lua_pushvalue(L, 2);
    const int ref = luaL_ref(L, LUA_REGISTRYINDEX);
    host->addHook("instruction", key, ref);
    return 0;
}

int cpuPatch(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    std::string key;
    if (!numericKey(L, 1, key)) {
        host->emitLog("cpu.patch: address must be a number");
        return 0;
    }
    return addHookAt(L, "patch", key);
}

int cpuRegisterDecoder(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    std::string key;
    if (!numericKey(L, 1, key)) {
        host->emitLog("cpu.register_decoder: name must be a string");
        return 0;
    }
    return addHookAt(L, "decoder", key);
}

// --- emu.il ----------------------------------------------------------------

int ilOnOpcode(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    if (lua_type(L, 1) != LUA_TNUMBER) {
        host->emitLog("il.on_opcode: opcode must be a number");
        return 0;
    }
    return addHookAt(L, "il_opcode", ilOpcodeKey((unsigned int)uintArg(L, 1, 0)));
}

int ilOverride(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    std::string token;
    if (!numericKey(L, 1, token)) {
        host->emitLog("il.override: method token must be a string or number");
        return 0;
    }
    return addHookAt(L, "il_override", token);
}

// --- emu.bcl / emu.api -----------------------------------------------------

int bclShim(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    std::string key;
    if (!numericKey(L, 1, key)) {
        host->emitLog("bcl.shim: key must be a string");
        return 0;
    }
    return addHookAt(L, "bcl_shim", key);
}

int apiHook(lua_State* L, const char* event)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    const int base = lua_gettop(L);
    if (base < 3 || lua_type(L, 1) != LUA_TSTRING ||
        lua_type(L, 2) != LUA_TSTRING) {
        host->emitLog(std::string(event) +
                      ": expected (module, name, function)");
        return 0;
    }
    const std::string module = stringArg(L, 1);
    const std::string name = stringArg(L, 2);
    if (!isFunction(L, 3)) {
        host->emitLog(std::string(event) + ": callback must be a function");
        return 0;
    }
    lua_pushvalue(L, 3);
    const int ref = luaL_ref(L, LUA_REGISTRYINDEX);
    host->addHook(event, apiKey(module, name), ref);
    return 0;
}

int apiOverride(lua_State* L) { return apiHook(L, "api"); }
int apiRegister(lua_State* L) { return apiHook(L, "api_register"); }

// --- emu.ui ----------------------------------------------------------------

int uiNotify(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    if (lua_type(L, 1) != LUA_TTABLE) {
        host->emitLog("ui.notify: expected a table");
        return 0;
    }
    host->emitLog("ui.notify " + serializeTableCompact(L, 1));
    return 0;
}

// --- emu.mem ---------------------------------------------------------------

int memRead(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    const unsigned long long addr = uintArg(L, 1, 0);
    unsigned long long size = uintArg(L, 2, 0);
    if (addr == 0 || size == 0) {
        lua_pushnil(L);
        return 1;
    }
    if (size > kMaxMemRead) size = kMaxMemRead;
    std::string buf((size_t)size, '\0');
    if (!host->readGuest(addr, buf.data(), size)) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushlstring(L, buf.data(), buf.size());
    return 1;
}

int memWrite(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    const unsigned long long addr = uintArg(L, 1, 0);
    if (addr == 0) {
        lua_pushboolean(L, 0);
        return 1;
    }
    bool ok = false;
    if (lua_type(L, 2) == LUA_TSTRING) {
        size_t len = 0;
        const char* s = lua_tolstring(L, 2, &len);
        if (len > kMaxMemRead) len = kMaxMemRead;
        ok = len == 0 || host->writeGuest(addr, s, len);
    } else if (lua_type(L, 2) == LUA_TTABLE) {
        std::string bytes;
        const size_t count = lua_rawlen(L, 2);
        bytes.reserve(count > kMaxMemRead ? kMaxMemRead : count);
        for (size_t i = 1; i <= count && i <= kMaxMemRead; i++) {
            lua_rawgeti(L, 2, (lua_Integer)i);
            bytes.push_back((char)(unsigned char)uintArg(L, -1, 0));
            lua_pop(L, 1);
        }
        ok = bytes.empty() || host->writeGuest(addr, bytes.data(), bytes.size());
    } else {
        host->emitLog("mem.write: expected string or byte table");
    }
    lua_pushboolean(L, ok ? 1 : 0);
    return 1;
}

int memReadString(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    const unsigned long long addr = uintArg(L, 1, 0);
    unsigned long long limit = uintArg(L, 2, 256);
    if (limit == 0 || limit > kMaxStringRead) limit = kMaxStringRead;
    if (addr == 0) {
        lua_pushnil(L);
        return 1;
    }
    std::string out;
    out.reserve((size_t)limit);
    for (unsigned long long i = 0; i < limit; i++) {
        unsigned char byte = 0;
        if (!host->readGuest(addr + i, &byte, 1)) {
            lua_pushnil(L);
            return 1;
        }
        if (byte == 0) break;
        out.push_back((char)byte);
    }
    lua_pushlstring(L, out.data(), out.size());
    return 1;
}

int memWriteString(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    const unsigned long long addr = uintArg(L, 1, 0);
    if (lua_type(L, 2) != LUA_TSTRING) {
        lua_pushboolean(L, 0);
        return 1;
    }
    size_t len = 0;
    const char* s = lua_tolstring(L, 2, &len);
    if (len > kMaxMemRead) len = kMaxMemRead;
    std::string buf(s, len);
    buf.push_back('\0');
    const bool ok = host->writeGuest(addr, buf.data(), buf.size());
    lua_pushboolean(L, ok ? 1 : 0);
    return 1;
}

// --- emu.reg ---------------------------------------------------------------

int regGet(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    if (lua_type(L, 1) != LUA_TSTRING) {
        lua_pushnil(L);
        return 1;
    }
    unsigned long long value = 0;
    if (!host->readRegister(stringArg(L, 1), value)) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushinteger(L, (lua_Integer)value);
    return 1;
}

int regSet(lua_State* L)
{
    ModHost* host = hostOf(L);
    if (!host) return 0;
    if (lua_type(L, 1) != LUA_TSTRING) {
        lua_pushboolean(L, 0);
        return 1;
    }
    const bool ok = host->writeRegister(stringArg(L, 1), uintArg(L, 2, 0));
    lua_pushboolean(L, ok ? 1 : 0);
    return 1;
}

} // namespace

void registerEmuTable(lua_State* L, ModHost* host)
{
    if (!L) return;

    lua_newtable(L); // emu
    const int emu = lua_gettop(L);
    setFn(L, emu, "log", emuLog, host);

    const int cpu = newTableField(L, emu, "cpu");
    setFn(L, cpu, "on_instruction", cpuOnInstruction, host);
    setFn(L, cpu, "patch", cpuPatch, host);
    setFn(L, cpu, "register_decoder", cpuRegisterDecoder, host);

    const int il = newTableField(L, emu, "il");
    setFn(L, il, "on_opcode", ilOnOpcode, host);
    setFn(L, il, "override", ilOverride, host);

    const int bcl = newTableField(L, emu, "bcl");
    setFn(L, bcl, "shim", bclShim, host);

    const int api = newTableField(L, emu, "api");
    setFn(L, api, "override", apiOverride, host);
    setFn(L, api, "register", apiRegister, host);

    const int ui = newTableField(L, emu, "ui");
    setFn(L, ui, "notify", uiNotify, host);

    const int mem = newTableField(L, emu, "mem");
    setFn(L, mem, "read", memRead, host);
    setFn(L, mem, "write", memWrite, host);
    setFn(L, mem, "readstring", memReadString, host);
    setFn(L, mem, "writestring", memWriteString, host);

    const int reg = newTableField(L, emu, "reg");
    setFn(L, reg, "get", regGet, host);
    setFn(L, reg, "set", regSet, host);

    lua_settop(L, emu);
    lua_setglobal(L, "emu");

    // print becomes another log channel, so mods do not need a distinct call
    // just to say a line.
    lua_pushlightuserdata(L, host);
    lua_pushcclosure(L, emuLog, 1);
    lua_setglobal(L, "print");
}

namespace {

void serializeInto(lua_State* L, int index, int depth, std::string& out)
{
    if (depth > 4) {
        out += "...";
        return;
    }
    switch (lua_type(L, index)) {
    case LUA_TNIL: out += "nil"; return;
    case LUA_TBOOLEAN:
        out += lua_toboolean(L, index) ? "true" : "false";
        return;
    case LUA_TNUMBER: {
        if (lua_isinteger(L, index)) {
            out += std::to_string((long long)lua_tointeger(L, index));
        } else {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%.17g",
                          (double)lua_tonumber(L, index));
            out += buf;
        }
        return;
    }
    case LUA_TSTRING: {
        size_t len = 0;
        const char* s = lua_tolstring(L, index, &len);
        out.push_back('"');
        for (size_t i = 0; i < len && i < 512; i++) {
            const char c = s[i];
            if (c == '"' || c == '\\') {
                out.push_back('\\');
                out.push_back(c);
            } else if ((unsigned char)c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\x%02x", (unsigned char)c);
                out += buf;
            } else {
                out.push_back(c);
            }
        }
        out.push_back('"');
        return;
    }
    case LUA_TTABLE: {
        out.push_back('{');
        const int abs = index < 0 ? lua_gettop(L) + index + 1 : index;
        lua_pushnil(L);
        int written = 0;
        while (lua_next(L, abs) != 0) {
            if (written >= 64) {
                lua_pop(L, 2);
                out += "...";
                break;
            }
            if (written) out += ", ";
            lua_pushvalue(L, -2);
            serializeInto(L, lua_gettop(L), depth + 1, out);
            lua_pop(L, 1);
            out += "=";
            serializeInto(L, -1, depth + 1, out);
            lua_pop(L, 1);
            written++;
        }
        out.push_back('}');
        return;
    }
    default:
        out += lua_typename(L, lua_type(L, index));
        return;
    }
}

} // namespace

std::string serializeTableCompact(lua_State* L, int index)
{
    std::string out;
    if (!L) return out;
    serializeInto(L, index, 0, out);
    return out;
}

} // namespace emu::mods
