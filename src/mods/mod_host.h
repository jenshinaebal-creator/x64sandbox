#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct lua_State;

namespace emu::mods {

// Tagged union crossing the Lua/C++ boundary. One Kind set, one field per
// primitive, so engines switch on kind without touching the interpreter.
struct Value {
    enum Kind { Nil, Bool, Int, UInt, Double, Str } kind = Nil;
    bool b = false;
    long long i = 0;
    unsigned long long u = 0;
    double d = 0.0;
    std::string s;
};

using Args = std::vector<Value>;

// Handled=false means no mod claimed the event; the caller keeps its default
// behavior. Values carry any return payload registered for the event.
struct Result {
    bool handled = false;
    std::vector<Value> values;
};

// Opened interpreter plus its registries. Defined in mod_host.cpp; the
// indirection keeps <lua.h> out of every translation unit that includes this.
struct ModHostImpl;

class ModHost {
public:
    ModHost();
    ~ModHost();

    ModHost(const ModHost&) = delete;
    ModHost& operator=(const ModHost&) = delete;

    // Opens the Lua state and registers the `emu` table. luasDir is where the
    // boot loader looks for chunks; it need not exist. err receives a message
    // on failure and is left untouched on success.
    bool init(const std::string& luasDir, std::string& err);

    // Errors raised inside a hook go here instead of aborting the emulator.
    void setLog(std::function<void(const std::string&)> sink);

    bool loadFile(const std::string& path, std::string& err);
    bool loadSource(const std::string& name, const std::string& src, std::string& err);
    bool reload(const std::string& name, std::string& err);
    void scanDirectory();

    std::vector<std::string> names() const;

    // Hook registries. Every lookup is O(1) so the hot paths stay cheap.
    bool hasInsnHook(unsigned long long addr) const;
    bool hasAnyInsnHook() const;
    bool hasIlHook(unsigned int opcode) const;
    bool hasBclShim(const std::string& key) const;
    bool hasApiOverride(const std::string& module, const std::string& name) const;

    // Runs every Lua callback registered for `event`. A callback that errors
    // is logged and skipped; the call as a whole never throws.
    Result dispatch(const std::string& event, const Args& args);

    // Guest memory accessor installed by the runtime. read=false means write.
    // Returns false when the range is not addressable. Absent callback means
    // emu.mem.* return an error string.
    void setGuestMemory(std::function<bool(unsigned long long, unsigned char*, unsigned long long, bool)> cb);

    // Thin wrappers the `emu.mem.*` bindings call. They fail closed (return
    // false, touch nothing) when no accessor is installed.
    bool readGuest(unsigned long long addr, void* out, unsigned long long size) const;
    bool writeGuest(unsigned long long addr, const void* in, unsigned long long size);

    // Guest register accessor installed by the runtime. `write=false` reads.
    // Returns false for unknown names or when no accessor is installed.
    void setRegisterAccess(
        std::function<bool(const std::string&, bool, unsigned long long&)> cb);
    bool readRegister(const std::string& name, unsigned long long& out) const;
    bool writeRegister(const std::string& name, unsigned long long value);

    lua_State* state();

    // --- Internals used by lua_api.cpp ------------------------------------
    // Records a Lua registry ref for `event`/`key`. The key is empty for the
    // catch-all hook. A key that already exists is replaced.
    void addHook(const std::string& event, const std::string& key, int ref);
    int hookRef(const std::string& event, const std::string& key) const;
    bool hasKey(const std::string& event, const std::string& key) const;
    bool hasEvent(const std::string& event) const;
    const std::string& luasDir() const { return luasDir_; }

    void emitLog(const std::string& line);

private:
    ModHostImpl* impl_ = nullptr;

    std::function<void(const std::string&)> log_;
    std::function<bool(unsigned long long, unsigned char*, unsigned long long, bool)>
        guestMem_;
    std::string luasDir_;
};

// Hook keys are built in exactly one place so the registries in lua_api.cpp
// and the lookups in mod_host.cpp cannot drift apart.
inline std::string insnKey(unsigned long long addr) { return std::to_string(addr); }
inline std::string ilOpcodeKey(unsigned int opcode) { return std::to_string(opcode); }
// Unit separator: module and name are arbitrary strings, so neither can
// contain the delimiter by accident.
inline std::string apiKey(const std::string& module, const std::string& name)
{
    return module + '\x1f' + name;
}

} // namespace emu::mods
