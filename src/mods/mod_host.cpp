#include "mods/mod_host.h"

#include "mods/lua_api.h"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <sstream>

extern "C" {
#include "lauxlib.h"
#include "lua.h"
#include "lualib.h"
}

namespace emu::mods {

namespace {

// Registry key holding the ModHost pointer. One light userdata under a static
// address keeps the bindings independent of any global variable.
char kHostKey = 0;

constexpr size_t kMaxChunkBytes = 8u * 1024u * 1024u;

std::string deriveName(const std::string& path)
{
    std::filesystem::path p(path);
    return p.stem().string();
}

bool readWholeFile(const std::string& path, std::string& out, std::string& err)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        err = "cannot open " + path;
        return false;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    if (out.size() > kMaxChunkBytes) {
        err = "mod larger than 8 MiB: " + path;
        return false;
    }
    return true;
}

} // namespace

struct ModHostImpl {
    struct HookRef {
        int ref = LUA_NOREF;
        std::string owner;
    };
    struct Event {
        std::map<std::string, HookRef> byKey;
        std::vector<std::string> order;
    };

    struct Loaded {
        std::string path;
        std::string src;
        bool fromSource = false;
    };

    lua_State* L = nullptr;
    std::string owner; // mod currently executing load; empty outside load
    std::map<std::string, Event> events;
    std::map<std::string, Loaded> mods;
    std::function<bool(const std::string&, bool, unsigned long long&)> regs;

    void dropOwner(const std::string& name)
    {
        for (auto& [event, table] : events) {
            for (auto it = table.byKey.begin(); it != table.byKey.end();) {
                if (it->second.owner != name) {
                    ++it;
                    continue;
                }
                if (L && it->second.ref != LUA_NOREF && it->second.ref != LUA_REFNIL)
                    luaL_unref(L, LUA_REGISTRYINDEX, it->second.ref);
                it = table.byKey.erase(it);
            }
            table.order.erase(
                std::remove_if(table.order.begin(), table.order.end(),
                               [&](const std::string& key) {
                                   return table.byKey.find(key) == table.byKey.end();
                               }),
                table.order.end());
        }
    }

    void dropAll()
    {
        for (auto& [event, table] : events) {
            if (!L) continue;
            for (auto& [key, hook] : table.byKey) {
                if (hook.ref != LUA_NOREF && hook.ref != LUA_REFNIL)
                    luaL_unref(L, LUA_REGISTRYINDEX, hook.ref);
            }
        }
        events.clear();
    }
};

namespace {

void pushValue(lua_State* L, const Value& v)
{
    switch (v.kind) {
    case Value::Nil: lua_pushnil(L); break;
    case Value::Bool: lua_pushboolean(L, v.b ? 1 : 0); break;
    case Value::Int: lua_pushinteger(L, (lua_Integer)v.i); break;
    case Value::UInt: lua_pushinteger(L, (lua_Integer)v.u); break;
    case Value::Double: lua_pushnumber(L, (lua_Number)v.d); break;
    case Value::Str: lua_pushlstring(L, v.s.data(), v.s.size()); break;
    }
}

Value readValue(lua_State* L, int index)
{
    Value v;
    switch (lua_type(L, index)) {
    case LUA_TBOOLEAN:
        v.kind = Value::Bool;
        v.b = lua_toboolean(L, index) != 0;
        break;
    case LUA_TNUMBER:
        if (lua_isinteger(L, index)) {
            const lua_Integer n = lua_tointeger(L, index);
            if (n < 0) {
                v.kind = Value::Int;
                v.i = (long long)n;
            } else {
                v.kind = Value::UInt;
                v.u = (unsigned long long)n;
            }
        } else {
            v.kind = Value::Double;
            v.d = (double)lua_tonumber(L, index);
        }
        break;
    case LUA_TSTRING: {
        size_t len = 0;
        const char* s = lua_tolstring(L, index, &len);
        v.kind = Value::Str;
        v.s.assign(s, len);
        break;
    }
    default: break;
    }
    return v;
}

// Candidate hook keys for one dispatch: the catch-all first, then the key the
// event arguments select. Both may match, and both run.
std::vector<std::string> eventKeys(const std::string& event, const Args& args)
{
    std::vector<std::string> keys;
    keys.emplace_back();
    auto numberAt = [&](size_t idx) -> bool {
        if (idx >= args.size()) return false;
        const Value& v = args[idx];
        return v.kind == Value::Int || v.kind == Value::UInt ||
               v.kind == Value::Double;
    };
    auto integerAt = [&](size_t idx) -> unsigned long long {
        const Value& v = args[idx];
        if (v.kind == Value::Int) return (unsigned long long)v.i;
        if (v.kind == Value::UInt) return v.u;
        return (unsigned long long)v.d;
    };
    auto stringAt = [&](size_t idx) -> const std::string* {
        if (idx >= args.size() || args[idx].kind != Value::Str) return nullptr;
        return &args[idx].s;
    };

    if (event == "instruction" || event == "patch") {
        if (numberAt(0)) keys.push_back(insnKey(integerAt(0)));
    } else if (event == "decoder") {
        if (const std::string* s = stringAt(0)) keys.push_back(*s);
    } else if (event == "il_opcode") {
        if (numberAt(0)) keys.push_back(ilOpcodeKey((unsigned int)integerAt(0)));
    } else if (event == "il_override" || event == "bcl_shim") {
        if (const std::string* s = stringAt(0)) keys.push_back(*s);
        else if (numberAt(0)) keys.push_back(std::to_string(integerAt(0)));
    } else if (event == "api" || event == "api_register") {
        const std::string* module = stringAt(0);
        const std::string* name = stringAt(1);
        if (module && name) keys.push_back(apiKey(*module, *name));
    }
    return keys;
}

} // namespace

ModHost::ModHost() = default;

ModHost::~ModHost()
{
    if (!impl_) return;
    if (impl_->L) {
        impl_->dropAll();
        lua_close(impl_->L);
        impl_->L = nullptr;
    }
    delete impl_;
    impl_ = nullptr;
}

bool ModHost::init(const std::string& luasDir, std::string& err)
{
    if (impl_ && impl_->L) return true;
    if (!impl_) impl_ = new ModHostImpl();
    impl_->L = luaL_newstate();
    if (!impl_->L) {
        err = "luaL_newstate failed";
        return false;
    }
    luaL_openlibs(impl_->L);
    lua_pushlightuserdata(impl_->L, this);
    lua_rawsetp(impl_->L, LUA_REGISTRYINDEX, &kHostKey);
    registerEmuTable(impl_->L, this);
    luasDir_ = luasDir;
    return true;
}

void ModHost::setLog(std::function<void(const std::string&)> sink)
{
    log_ = std::move(sink);
}

void ModHost::emitLog(const std::string& line)
{
    if (!log_) return;
    // A log sink that raises would unwind through the Lua VM; callers never
    // pass one, and the guard keeps a stray failure local anyway.
    log_(line);
}

lua_State* ModHost::state()
{
    return impl_ ? impl_->L : nullptr;
}

bool ModHost::readGuest(unsigned long long addr, void* out,
                        unsigned long long size) const
{
    if (!impl_ || !guestMem_ || size == 0) return false;
    return guestMem_(addr, (unsigned char*)out, size, true);
}

bool ModHost::writeGuest(unsigned long long addr, const void* in,
                         unsigned long long size)
{
    if (!impl_ || !guestMem_ || size == 0) return false;
    return guestMem_(addr, (unsigned char*)const_cast<void*>(in), size, false);
}

void ModHost::setGuestMemory(
    std::function<bool(unsigned long long, unsigned char*, unsigned long long,
                       bool)> cb)
{
    guestMem_ = std::move(cb);
}

void ModHost::setRegisterAccess(
    std::function<bool(const std::string&, bool, unsigned long long&)> cb)
{
    if (!impl_) impl_ = new ModHostImpl();
    impl_->regs = std::move(cb);
}

bool ModHost::readRegister(const std::string& name,
                           unsigned long long& out) const
{
    if (!impl_ || !impl_->regs) return false;
    return impl_->regs(name, false, out);
}

bool ModHost::writeRegister(const std::string& name, unsigned long long value)
{
    if (!impl_ || !impl_->regs) return false;
    return impl_->regs(name, true, value);
}

void ModHost::addHook(const std::string& event, const std::string& key, int ref)
{
    if (!impl_) return;
    ModHostImpl::Event& table = impl_->events[event];
    auto it = table.byKey.find(key);
    if (it != table.byKey.end()) {
        if (impl_->L && it->second.ref != LUA_NOREF &&
            it->second.ref != LUA_REFNIL)
            luaL_unref(impl_->L, LUA_REGISTRYINDEX, it->second.ref);
        it->second.ref = ref;
        it->second.owner = impl_->owner;
        return;
    }
    table.byKey.emplace(key, ModHostImpl::HookRef{ref, impl_->owner});
    table.order.push_back(key);
}

int ModHost::hookRef(const std::string& event, const std::string& key) const
{
    if (!impl_) return LUA_NOREF;
    auto e = impl_->events.find(event);
    if (e == impl_->events.end()) return LUA_NOREF;
    auto h = e->second.byKey.find(key);
    if (h == e->second.byKey.end()) return LUA_NOREF;
    return h->second.ref;
}

bool ModHost::hasKey(const std::string& event, const std::string& key) const
{
    return hookRef(event, key) != LUA_NOREF;
}

bool ModHost::hasEvent(const std::string& event) const
{
    if (!impl_) return false;
    auto it = impl_->events.find(event);
    return it != impl_->events.end() && !it->second.order.empty();
}

bool ModHost::hasInsnHook(unsigned long long addr) const
{
    return hasKey("instruction", insnKey(addr)) ||
           hasKey("instruction", std::string());
}

bool ModHost::hasAnyInsnHook() const
{
    return hasEvent("instruction");
}

bool ModHost::hasIlHook(unsigned int opcode) const
{
    return hasKey("il_opcode", ilOpcodeKey(opcode)) ||
           hasKey("il_opcode", std::string());
}

bool ModHost::hasBclShim(const std::string& key) const
{
    return hasKey("bcl_shim", key);
}

bool ModHost::hasApiOverride(const std::string& module,
                             const std::string& name) const
{
    return hasKey("api", apiKey(module, name));
}

Result ModHost::dispatch(const std::string& event, const Args& args)
{
    Result result;
    if (!impl_ || !impl_->L) return result;
    auto e = impl_->events.find(event);
    if (e == impl_->events.end()) return result;

    const std::vector<std::string> keys = eventKeys(event, args);
    for (const std::string& key : keys) {
        auto h = e->second.byKey.find(key);
        if (h == e->second.byKey.end()) continue;
        const int ref = h->second.ref;
        if (ref == LUA_NOREF || ref == LUA_REFNIL) continue;

        lua_State* L = impl_->L;
        const int base = lua_gettop(L);
        lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
        for (const Value& v : args) pushValue(L, v);
        const int status = lua_pcall(L, (int)args.size(), LUA_MULTRET, 0);
        if (status != LUA_OK) {
            const char* msg = lua_tostring(L, -1);
            emitLog(std::string("hook error (") + event + "): " +
                    (msg ? msg : "unknown error"));
            lua_settop(L, base);
            continue;
        }
        result.handled = true;
        const int top = lua_gettop(L);
        for (int i = base + 1; i <= top; i++)
            result.values.push_back(readValue(L, i));
        lua_settop(L, base);
    }
    return result;
}

bool ModHost::loadSource(const std::string& name, const std::string& src,
                         std::string& err)
{
    if (!impl_ || !impl_->L) {
        err = "mod host not initialized";
        return false;
    }
    if (src.size() > kMaxChunkBytes) {
        err = "chunk larger than 8 MiB: " + name;
        return false;
    }
    impl_->dropOwner(name);
    lua_State* L = impl_->L;
    const std::string chunkName = "@" + name;
    if (luaL_loadbuffer(L, src.data(), src.size(), chunkName.c_str()) != LUA_OK) {
        const char* msg = lua_tostring(L, -1);
        err = msg ? msg : "load failed";
        emitLog(name + ": " + err);
        lua_pop(L, 1);
        return false;
    }
    impl_->owner = name;
    const int status = lua_pcall(L, 0, 0, 0);
    impl_->owner.clear();
    if (status != LUA_OK) {
        const char* msg = lua_tostring(L, -1);
        err = msg ? msg : "runtime error";
        emitLog(name + ": " + err);
        lua_pop(L, 1);
        return false;
    }
    // Docs guarantee init() runs; a failed init must drop the mod, not leave it half-registered.
    lua_getglobal(L, "init");
    if (lua_isfunction(L, -1)) {
        impl_->owner = name;
        const int initStatus = lua_pcall(L, 0, 0, 0);
        impl_->owner.clear();
        if (initStatus != LUA_OK) {
            const char* msg = lua_tostring(L, -1);
            err = msg ? msg : "init failed";
            emitLog(name + ": init failed: " + err);
            lua_pop(L, 1);
            return false;
        }
    } else {
        lua_pop(L, 1);
    }
    ModHostImpl::Loaded& entry = impl_->mods[name];
    entry.src = src;
    entry.fromSource = true;
    return true;
}

bool ModHost::loadFile(const std::string& path, std::string& err)
{
    if (!impl_ || !impl_->L) {
        err = "mod host not initialized";
        return false;
    }
    std::string src;
    if (!readWholeFile(path, src, err)) {
        emitLog(err);
        return false;
    }
    const std::string name = deriveName(path);
    if (name.empty()) {
        err = "invalid mod path: " + path;
        return false;
    }
    impl_->mods.erase(name);
    if (!loadSource(name, src, err)) {
        impl_->mods.erase(name);
        return false;
    }
    ModHostImpl::Loaded& entry = impl_->mods[name];
    entry.path = path;
    entry.src.clear();
    entry.fromSource = false;
    return true;
}

bool ModHost::reload(const std::string& name, std::string& err)
{
    if (!impl_) {
        err = "mod host not initialized";
        return false;
    }
    auto it = impl_->mods.find(name);
    if (it == impl_->mods.end()) {
        err = "no such mod: " + name;
        return false;
    }
    // Guest-memory writes performed by the previous version are NOT undone.
    // The hook registry is rebuilt from scratch, but anything the old chunk
    // patched into guest RAM, files or notices stays as it was.
    const ModHostImpl::Loaded copy = it->second;
    if (copy.fromSource) return loadSource(name, copy.src, err);
    return loadFile(copy.path, err);
}

void ModHost::scanDirectory()
{
    if (!impl_ || !impl_->L || luasDir_.empty()) return;
    std::error_code ec;
    std::filesystem::path dir(luasDir_);
    if (!std::filesystem::is_directory(dir, ec)) return;

    std::vector<std::filesystem::path> files;
    for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end;
         it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        if (it->path().extension() != ".lua") continue;
        files.push_back(it->path());
    }
    std::sort(files.begin(), files.end());
    for (const auto& file : files) {
        const std::string name = file.stem().string();
        if (impl_->mods.count(name)) continue;
        std::string err;
        if (!loadFile(file.string(), err)) emitLog("scan: " + err);
    }
}

std::vector<std::string> ModHost::names() const
{
    std::vector<std::string> out;
    if (!impl_) return out;
    out.reserve(impl_->mods.size());
    for (const auto& [name, entry] : impl_->mods) out.push_back(name);
    return out;
}

} // namespace emu::mods
