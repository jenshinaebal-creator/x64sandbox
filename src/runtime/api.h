#pragma once

#include "common/types.h"

#include <functional>
#include <map>
#include <string>
#include <vector>

namespace emu {

// The Lua mod host is owned by the runtime; the registry only borrows it, so a
// forward declaration is enough here and keeps this header Lua-free.
namespace mods { class ModHost; }

class Machine;
class Memory;

enum class ArgKind : u8 {
    Hex,
    Decimal,
    Signed,
    Bool,
    Handle,
    AnsiString,
    WideString,
    OutputAnsi,
    OutputWide,
    Buffer,
    OutputBuffer,
    Pointer,
    Status,
    AccessMask,
    FileAttributes,
    RegType,
    SizeArg,
    OutSize,
    Pid,
    Tid,
    HResult,
    Unknown,
};

const char* arg_kind_name(ArgKind kind);

struct ApiParam {
    const char* name;
    ArgKind kind;
    int aux = -1; // for buffers: argument index holding the byte count
};

using ApiHandler = std::function<u64(Machine&, const u64*)>;

struct ApiDef {
    std::string module;
    std::string name;
    std::vector<ApiParam> params;
    ApiHandler handler;
    bool returnsNtStatus = false;
    bool returnsBool = false;
};

// One argument of a logged call, resolved against the live guest memory at the
// moment the user asks. Kept out of ApiCallRecord because only the raw argv has
// to survive: names, kinds and pointer targets are all derivable from the
// ApiDef plus memory.
struct ApiArgInfo {
    const char* name = "";
    ArgKind kind = ArgKind::Unknown;
    u64 value = 0;   // raw register/stack value
    u64 target = 0;  // address the argument points at; 0 when it is not a pointer
    u64 size = 0;    // best-effort readable byte count at `target`
};

std::vector<ApiArgInfo> describe_api_args(Machine& m, const ApiDef& def, const u64* args);
std::vector<ApiArgInfo> describe_unknown_args(Machine& m, const u64* args, int count);

struct ApiCallRecord {
    u64 seq = 0;
    u64 tick = 0;
    u32 threadId = 0;
    u64 rip = 0;
    std::string module;
    std::string name;
    std::string args;
    std::string resultText;
    u64 result = 0;
    bool unimplemented = false;
    std::vector<u64> rawArgs; // captured argv, so the call can be re-described later
};

struct SyscallEntry {
    u32 number;
    const char* name;
};

class ApiRegistry {
public:
    void add(ApiDef def);
    const ApiDef* find(const std::string& module, const std::string& name) const;
    std::vector<std::string> modules() const;
    const std::vector<ApiDef>& all() const { return defs_; }

    // Lua mod integration. The host is owned by the runtime and outlives the
    // registry's use of it; a null host disables overrides.
    void setModHost(mods::ModHost* h) { modHost_ = h; }
    mods::ModHost* modHost() const { return modHost_; }

    // Runs a Lua `api.override` for one call before the native handler. Returns
    // true when a mod claimed the call: `result` is the override return value
    // and `resultText` is a ready-to-log value string carrying the [mod]
    // marker. When it returns false the caller runs the native handler and logs
    // its result as usual. Emulation thread only.
    bool modOverride(Machine& m, const ApiDef& def, const u64* args, u64& result,
                     std::string& resultText);

    // Replace a handler for the remainder of the run. Emulation thread only:
    // the registry is read without locking while the guest executes, so a write
    // from any other thread races the call path.
    bool overrideHandler(const std::string& module, const std::string& name,
                         std::function<u64(Machine&, const u64*)> fn);

    // Register or replace a whole definition, keeping the lookup index in sync.
    // Emulation thread only, same reason as overrideHandler().
    bool registerHandler(ApiDef def);

private:
    // Installs the mod-override guard in front of def.handler so overrides fire
    // from the existing call path without the runtime having to know about Lua.
    void wrapHandler(ApiDef& def);
    size_t indexOf(const std::string& module, const std::string& name) const;

    std::vector<ApiDef> defs_;
    std::map<std::string, std::map<std::string, size_t>> index_;
    mods::ModHost* modHost_ = nullptr;
    // Set by modOverride() for the call it just claimed, so the wrapped handler
    // does not dispatch the Lua hook a second time if the caller still invokes
    // the native handler.
    std::string modClaimedModule_;
    std::string modClaimedName_;
};

void register_kernel32(ApiRegistry& r);
void register_ntdll(ApiRegistry& r);
void register_advapi32(ApiRegistry& r);
void register_user32(ApiRegistry& r);
void register_network(ApiRegistry& r);
void register_msvcrt(ApiRegistry& r);
void register_shell32(ApiRegistry& r);
void register_misc(ApiRegistry& r);
void register_all_apis(ApiRegistry& r);

const SyscallEntry* lookup_syscall(u32 number);
u32 syscall_number(const std::string& name);
std::string ntstatus_name(u32 status);

// Guest string helpers.
std::string read_ansi_string(Machine& m, u64 addr, size_t maxLen = 4096);
std::string read_wide_string(Machine& m, u64 addr, size_t maxChars = 4096);
bool write_ansi_string(Machine& m, u64 addr, const std::string& s, size_t capacity);
bool write_wide_string(Machine& m, u64 addr, const std::string& s, size_t capacityChars);
// std::wstring is 4-byte wchar_t on Linux; guest UTF-16 needs 2-byte units.
bool write_utf16_units(Memory& mem, u64 addr, const std::wstring& w, size_t units);
std::wstring utf8_to_utf16(const std::string& s);
std::string utf16_to_utf8(const std::wstring& w);
u64 allocate_guest(Machine& m, size_t size, bool exec = false);

std::string format_api_args(Machine& m, const ApiDef& def, const u64* args);
std::string format_unknown_args(Machine& m, const u64* args, int count = 8);

} // namespace emu
