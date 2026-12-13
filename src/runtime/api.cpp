#include "runtime/api.h"
#include "runtime/machine.h"

#if __has_include("mods/mod_host.h")
#include "mods/mod_host.h"
#define EMU_API_HAS_MOD_HOST 1
#else
#define EMU_API_HAS_MOD_HOST 0
#endif

#include <algorithm>
#include <cctype>
#include <cstring>
#include <sstream>

namespace emu {

namespace {

std::string quote(const std::string& s)
{
    std::string out = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') out += '\\';
        if (c >= 0x20 && c < 0x7F) out += (char)c;
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else { char b[8]; std::snprintf(b, sizeof(b), "\\x%02X", c); out += b; }
    }
    out += "\"";
    return out;
}

std::string flags_to_string(u32 v, const std::vector<std::pair<u32, const char*>>& flags,
                            const char* prefix)
{
    std::string s;
    u32 rem = v;
    for (auto& f : flags) {
        if ((v & f.first) == f.first && f.first != 0) {
            if (!s.empty()) s += "|";
            s += f.second;
            rem &= ~f.first;
        }
    }
    if (rem || s.empty()) {
        char b[32];
        std::snprintf(b, sizeof(b), "%s%X", prefix, rem);
        if (!s.empty()) s += "|";
        s += b;
    }
    return s;
}

} // namespace

void ApiRegistry::add(ApiDef def)
{
    size_t idx = defs_.size();
    std::string mod = lower_ascii(def.module);
    std::string nm = lower_ascii(def.name);
    // One guard in front of the native handler keeps the mod-override path
    // available from the existing call site without touching handleStub.
    wrapHandler(def);
    index_[mod][nm] = idx;
    defs_.push_back(std::move(def));
}

const ApiDef* ApiRegistry::find(const std::string& module, const std::string& name) const
{
    std::string mod = lower_ascii(module);
    std::string nm = lower_ascii(name);
    // Zw* exports alias the matching Nt* implementation.
    auto lookup = [&](const std::string& moduleKey, const std::string& func) -> const ApiDef* {
        auto m = index_.find(moduleKey);
        if (m == index_.end()) return nullptr;
        auto it = m->second.find(func);
        return it == m->second.end() ? nullptr : &defs_[it->second];
    };
    if (nm.rfind("zw", 0) == 0) {
        if (const ApiDef* d = lookup(mod, "nt" + nm.substr(2))) return d;
    }
    auto m = index_.find(mod);
    if (m != index_.end()) {
        auto it = m->second.find(nm);
        if (it != m->second.end()) return &defs_[it->second];
    }
    if (mod == "kernelbase.dll" || mod == "kernel32.dll") {
        const char* alt = mod == "kernelbase.dll" ? "kernel32.dll" : "kernelbase.dll";
        auto a = index_.find(alt);
        if (a != index_.end()) {
            auto it = a->second.find(nm);
            if (it != a->second.end()) return &defs_[it->second];
        }
    }
    for (auto& kv : index_) {
        auto it = kv.second.find(nm);
        if (it != kv.second.end()) return &defs_[it->second];
    }
    return nullptr;
}

std::vector<std::string> ApiRegistry::modules() const
{
    std::vector<std::string> out;
    for (auto& kv : index_) out.push_back(kv.first);
    return out;
}

// ------------------------------------------------------------- mod hooks

size_t ApiRegistry::indexOf(const std::string& module, const std::string& name) const
{
    // find() owns the alias rules (Zw->Nt, kernel32/kernelbase, unique name),
    // so resolve through it and recover the slot by pointer arithmetic. The
    // vector is contiguous and only grows through add(), which never moves a
    // slot after find(); callers are emulation-thread only.
    const ApiDef* def = find(module, name);
    if (!def || defs_.empty()) return static_cast<size_t>(-1);
    return static_cast<size_t>(def - defs_.data());
}

bool ApiRegistry::modOverride(Machine& m, const ApiDef& def, const u64* args,
                              u64& result, std::string& resultText)
{
#if EMU_API_HAS_MOD_HOST
    if (!modHost_ || !modHost_->hasApiOverride(def.module, def.name)) return false;
    // lua_api.cpp's apiHook() stores the callback under apiKey(module, name);
    // dispatch("api") resolves that key from the first two arguments.
    mods::Args call;
    mods::Value module;
    module.kind = mods::Value::Str;
    module.s = def.module;
    mods::Value name;
    name.kind = mods::Value::Str;
    name.s = def.name;
    call.push_back(std::move(module));
    call.push_back(std::move(name));
    for (int i = 0; i < 16; i++) {
        mods::Value arg;
        arg.kind = mods::Value::UInt;
        arg.u = args ? args[i] : 0;
        call.push_back(std::move(arg));
    }
    mods::Result r = modHost_->dispatch("api", call);
    if (!r.handled) return false;
    result = 0;
    if (!r.values.empty()) {
        const mods::Value& v = r.values.front();
        if (v.kind == mods::Value::UInt) result = v.u;
        else if (v.kind == mods::Value::Int) result = (u64)v.i;
        else if (v.kind == mods::Value::Bool) result = v.b ? 1 : 0;
        else if (v.kind == mods::Value::Double) result = (u64)v.d;
    }
    std::ostringstream text;
    text << "[mod] " << def.module << "!" << def.name << " -> 0x" << std::hex
         << result;
    resultText = text.str();
    modClaimedModule_ = lower_ascii(def.module);
    modClaimedName_ = lower_ascii(def.name);
    (void)m;
    return true;
#else
    (void)m;
    (void)def;
    (void)args;
    (void)result;
    (void)resultText;
    return false;
#endif
}

void ApiRegistry::wrapHandler(ApiDef& def)
{
    auto native = std::move(def.handler);
    const std::string module = def.module;
    const std::string name = def.name;
    def.handler = [this, module, name, native](Machine& m, const u64* argv) -> u64 {
        const bool claimed =
            modClaimedModule_ == lower_ascii(module) &&
            modClaimedName_ == lower_ascii(name);
        if (!claimed) {
            ApiDef probe;
            probe.module = module;
            probe.name = name;
            u64 result = 0;
            std::string text;
            if (modOverride(m, probe, argv, result, text)) {
                // The caller (handleStub) logs its own result text, so the
                // probe result is only the return value. Clear the marker so
                // the next unrelated call is not treated as pre-claimed.
                modClaimedModule_.clear();
                modClaimedName_.clear();
                return result;
            }
        }
        modClaimedModule_.clear();
        modClaimedName_.clear();
        return native ? native(m, argv) : 0;
    };
}

bool ApiRegistry::overrideHandler(const std::string& module,
                                  const std::string& name,
                                  std::function<u64(Machine&, const u64*)> fn)
{
    const size_t idx = indexOf(module, name);
    if (idx == static_cast<size_t>(-1)) return false;
    defs_[idx].handler = std::move(fn);
    return true;
}

bool ApiRegistry::registerHandler(ApiDef def)
{
    const size_t idx = indexOf(def.module, def.name);
    if (idx == static_cast<size_t>(-1)) {
        add(std::move(def));
        return true;
    }
    // Keep the slot stable so wrappers holding a probe by module/name keep
    // resolving to this definition.
    defs_[idx] = std::move(def);
    index_[lower_ascii(defs_[idx].module)][lower_ascii(defs_[idx].name)] = idx;
    return true;
}

// ---------------------------------------------------------------- syscalls

namespace {
const SyscallEntry kSyscalls[] = {
    {0x00, "NtAccessCheck"},
    {0x01, "NtWorkerFactoryWorkerReady"},
    {0x02, "NtAcceptConnectPort"},
    {0x03, "NtMapUserPhysicalPagesScatter"},
    {0x04, "NtWaitForSingleObject"},
    {0x05, "NtCallbackReturn"},
    {0x06, "NtReadFile"},
    {0x07, "NtDeviceIoControlFile"},
    {0x08, "NtWriteFile"},
    {0x09, "NtRemoveIoCompletion"},
    {0x0A, "NtReleaseSemaphore"},
    {0x0B, "NtReplyWaitReceivePort"},
    {0x0C, "NtReplyPort"},
    {0x0D, "NtSetInformationThread"},
    {0x0E, "NtSetInformationProcess"},
    {0x0F, "NtSetInformationFile"},
    {0x10, "NtUnmapViewOfSection"},
    {0x11, "NtWriteVirtualMemory"},
    {0x12, "NtDuplicateObject"},
    {0x13, "NtGetContextThread"},
    {0x14, "NtSetContextThread"},
    {0x15, "NtProbeForWrite"},
    {0x16, "NtClose"},
    {0x17, "NtQueryObject"},
    {0x18, "NtQueryInformationFile"},
    {0x19, "NtOpenKey"},
    {0x1A, "NtEnumerateValueKey"},
    {0x1B, "NtFindAtom"},
    {0x1C, "NtQueryDefaultLocale"},
    {0x1D, "NtQueryKey"},
    {0x1E, "NtQueryValueKey"},
    {0x1F, "NtAllocateVirtualMemory"},
    {0x20, "NtQueryInformationProcess"},
    {0x21, "NtWaitForMultipleObjects32"},
    {0x22, "NtWriteFileGather"},
    {0x23, "NtCreateKey"},
    {0x24, "NtFreeVirtualMemory"},
    {0x25, "NtImpersonateClientOfPort"},
    {0x26, "NtReleaseMutant"},
    {0x27, "NtQueryInformationToken"},
    {0x28, "NtRequestWaitReplyPort"},
    {0x29, "NtQueryVirtualMemory"},
    {0x2A, "NtOpenThreadToken"},
    {0x2B, "NtQueryInformationThread"},
    {0x2C, "NtOpenProcess"},
    {0x2D, "NtQuerySection"},
    {0x2E, "NtResumeThread"},
    {0x2F, "NtTerminateThread"},
    {0x30, "NtAssignProcessToJobObject"},
    {0x31, "NtSuspendThread"},
    {0x32, "NtUserReadyThread"},
    {0x33, "NtSetInformationObject"},
    {0x34, "NtContinue"},
    {0x35, "NtQueryDefaultUILanguage"},
    {0x36, "NtQuerySystemInformation"},
    {0x37, "NtQuerySystemTime"},
    {0x38, "NtQueryTimerResolution"},
    {0x39, "NtAllocateUserPhysicalPages"},
    {0x3A, "NtMapUserPhysicalPages"},
    {0x3B, "NtOpenProcessToken"},
    {0x3C, "NtOpenThread"},
    {0x3D, "NtSetSystemTime"},
    {0x3E, "NtQuerySystemEnvironmentValue"},
    {0x3F, "NtReadVirtualMemory"},
    {0x40, "NtQueryTimer"},
    {0x41, "NtCreatePagingFile"},
    {0x42, "NtSetInformationToken"},
    {0x43, "NtCreateProcess"},
    {0x44, "NtCreateThread"},
    {0x45, "NtMapViewOfSectionEx"},
    {0x46, "NtQueryAttributesFile"},
    {0x47, "NtQueryFullAttributesFile"},
    {0x48, "NtQueryEaFile"},
    {0x49, "NtSetEaFile"},
    {0x4A, "NtCreateSection"},
    {0x4B, "NtOpenSection"},
    {0x50, "NtProtectVirtualMemory"},
    {0x55, "NtCreateFile"},
    {0x56, "NtOpenFile"},
    {0x57, "NtDeleteFile"},
    {0x5C, "NtCreateMutant"},
    {0x5D, "NtCreateEvent"},
    {0x5E, "NtSetEvent"},
    {0x5F, "NtResetEvent"},
    {0x60, "NtWaitForMultipleObjects"},
    {0x61, "NtCreateSemaphore"},
    {0x62, "NtReleaseSemaphore"},
    {0x6D, "NtCreateThreadEx"},
    {0x6E, "NtTerminateProcess"},
    {0x6F, "NtQueryInformationJobObject"},
    {0x70, "NtFsControlFile"},
    {0x71, "NtDelayExecution"},
    {0x72, "NtYieldExecution"},
    {0x73, "NtQueryPerformanceCounter"},
    {0xC1, "NtCreateThreadEx"},
    {0xC2, "NtMapViewOfSection"},
    {0xC3, "NtCreateUserProcess"},
    {0xC4, "NtSignalAndWaitForSingleObject"},
    {0x200, "NtProtectVirtualMemoryEx"},
    {0x201, "NtSetValueKey"},
    {0x202, "NtDeleteKey"},
    {0x203, "NtDeleteValueKey"},
    {0x204, "NtEnumerateKey"},
    {0x205, "NtOpenProcessTokenEx"},
    {0x206, "NtAdjustPrivilegesToken"},
    {0x207, "NtQueryInformationTokenEx"},
    {0x208, "NtQuerySystemInformationEx"},
    {0x209, "NtQueryObjectEx"},
};
} // namespace

const SyscallEntry* lookup_syscall(u32 number)
{
    for (auto& e : kSyscalls) if (e.number == number) return &e;
    return nullptr;
}

u32 syscall_number(const std::string& name)
{
    for (auto& e : kSyscalls)
        if (name == e.name) return e.number;
    // Stable synthetic numbers keep dynamically resolved syscall stubs
    // self-consistent for names outside the table.
    u32 h = 0x800;
    for (unsigned char c : name) h = h * 131 + c;
    return 0x400 + (h % 0x3F00);
}

std::string ntstatus_name(u32 status)
{
    switch (status) {
    case 0x00000000: return "STATUS_SUCCESS";
    case 0x00000001: return "STATUS_WAIT_1";
    case 0x00000102: return "STATUS_TIMEOUT";
    case 0x00000103: return "STATUS_PENDING";
    case 0x80000005: return "STATUS_BUFFER_OVERFLOW";
    case 0x80000006: return "STATUS_NO_MORE_FILES";
    case 0xC0000001: return "STATUS_UNSUCCESSFUL";
    case 0xC0000002: return "STATUS_NOT_IMPLEMENTED";
    case 0xC0000003: return "STATUS_INVALID_INFO_CLASS";
    case 0xC0000004: return "STATUS_INFO_LENGTH_MISMATCH";
    case 0xC0000005: return "STATUS_ACCESS_VIOLATION";
    case 0xC0000006: return "STATUS_IN_PAGE_ERROR";
    case 0xC0000008: return "STATUS_INVALID_HANDLE";
    case 0xC000000D: return "STATUS_INVALID_PARAMETER";
    case 0xC0000010: return "STATUS_INVALID_DEVICE_REQUEST";
    case 0xC0000017: return "STATUS_NO_MEMORY";
    case 0xC0000018: return "STATUS_CONFLICTING_ADDRESSES";
    case 0xC0000022: return "STATUS_ACCESS_DENIED";
    case 0xC0000023: return "STATUS_BUFFER_TOO_SMALL";
    case 0xC0000033: return "STATUS_OBJECT_NAME_INVALID";
    case 0xC0000034: return "STATUS_OBJECT_NAME_NOT_FOUND";
    case 0xC0000035: return "STATUS_OBJECT_NAME_COLLISION";
    case 0xC000003A: return "STATUS_OBJECT_PATH_NOT_FOUND";
    case 0xC0000043: return "STATUS_FILE_LOCK_CONFLICT";
    case 0xC0000054: return "STATUS_FILE_LOCKED_WITH_ONLY_READERS";
    case 0xC0000055: return "STATUS_FILE_LOCKED_WITH_WRITERS";
    case 0xC000007A: return "STATUS_PROCEDURE_NOT_FOUND";
    case 0xC000007B: return "STATUS_INVALID_IMAGE_FORMAT";
    case 0xC00000BB: return "STATUS_NOT_SUPPORTED";
    case 0xC00000F4: return "STATUS_INVALID_PARAMETER_1";
    case 0xC0000135: return "STATUS_DLL_NOT_FOUND";
    case 0xC0000138: return "STATUS_ORDINAL_NOT_FOUND";
    case 0xC0000139: return "STATUS_ENTRYPOINT_NOT_FOUND";
    case 0xC0000142: return "STATUS_DLL_INIT_FAILED";
    case 0xC0000143: return "STATUS_MESSAGE_LOST";
    case 0xC0000225: return "STATUS_NOT_FOUND";
    default: return "";
    }
}

// ---------------------------------------------------------------- strings

std::wstring utf8_to_utf16(const std::string& s)
{
    std::wstring out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = (unsigned char)s[i];
        u32 cp = c;
        int extra = 0;
        if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; extra = 1; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; extra = 2; }
        else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; extra = 3; }
        i++;
        for (int k = 0; k < extra && i < s.size(); k++, i++)
            cp = (cp << 6) | ((unsigned char)s[i] & 0x3F);
        if (cp < 0x10000) {
            out.push_back((wchar_t)cp);
        } else {
            cp -= 0x10000;
            out.push_back((wchar_t)(0xD800 + (cp >> 10)));
            out.push_back((wchar_t)(0xDC00 + (cp & 0x3FF)));
        }
    }
    return out;
}

std::string utf16_to_utf8(const std::wstring& w)
{
    std::string out;
    for (size_t i = 0; i < w.size(); i++) {
        u32 cp = (u32)(u16)w[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < w.size()) {
            u32 lo = (u32)(u16)w[i + 1];
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                i++;
            }
        }
        if (cp < 0x80) out.push_back((char)cp);
        else if (cp < 0x800) {
            out.push_back((char)(0xC0 | (cp >> 6)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back((char)(0xE0 | (cp >> 12)));
            out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        } else {
            out.push_back((char)(0xF0 | (cp >> 18)));
            out.push_back((char)(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        }
    }
    return out;
}

std::string read_ansi_string(Machine& m, u64 addr, size_t maxLen)
{
    if (!addr) return {};
    std::string out;
    out.reserve(64);
    for (size_t i = 0; i < maxLen; i++) {
        u8 c = 0;
        if (!m.memory().read(addr + i, c)) break;
        if (c == 0) break;
        out.push_back((char)c);
    }
    return out;
}

std::string read_wide_string(Machine& m, u64 addr, size_t maxChars)
{
    if (!addr) return {};
    std::wstring w;
    w.reserve(64);
    for (size_t i = 0; i < maxChars; i++) {
        u16 c = 0;
        if (!m.memory().read(addr + i * 2, c)) break;
        if (c == 0) break;
        w.push_back((wchar_t)c);
    }
    return utf16_to_utf8(w);
}

bool write_ansi_string(Machine& m, u64 addr, const std::string& s, size_t capacity)
{
    if (!addr) return false;
    size_t n = std::min(s.size(), capacity > 0 ? capacity - 1 : 0);
    if (n && !m.memory().write(addr, s.data(), n)) return false;
    return m.memory().write<u8>(addr + n, 0);
}

bool write_utf16_units(Memory& mem, u64 addr, const std::wstring& w, size_t units)
{
    size_t n = std::min(units, w.size());
    for (size_t i = 0; i < n; i++) {
        if (!mem.write<u16>(addr + i * 2, (u16)w[i])) return false;
    }
    return true;
}

bool write_wide_string(Machine& m, u64 addr, const std::string& s, size_t capacityChars)
{
    if (!addr) return false;
    std::wstring w = utf8_to_utf16(s);
    size_t n = std::min(w.size(), capacityChars > 0 ? capacityChars - 1 : 0);
    if (n && !write_utf16_units(m.memory(), addr, w, n)) return false;
    return m.memory().write<u16>(addr + n * 2, 0);
}

u64 allocate_guest(Machine& m, size_t size, bool exec)
{
    return m.allocGuest(size, exec);
}

// ---------------------------------------------------------------- formatting


static std::string detect_guest_string(Machine& m, u64 addr, bool& wide, size_t maxChars = 256)
{
    wide = false;
    if (!addr || !m.isMemoryReadable(addr, 1)) return {};
    std::string ascii;
    bool terminated = false;
    for (size_t i = 0; i < maxChars; i++) {
        unsigned char c = 0;
        if (!m.memory().read(addr + i, c)) break;
        if (c == 0) { terminated = true; break; }
        if ((c >= 0x20 && c < 0x7F) || c == '\n' || c == '\r' || c == '\t')
            ascii.push_back((char)c);
        else { ascii.clear(); break; }
    }
    if (terminated && ascii.size() >= 4) return ascii;

    std::string wtext;
    terminated = false;
    for (size_t i = 0; i < maxChars; i++) {
        u16 c = 0;
        if (!m.memory().read(addr + i * 2, c)) break;
        if (c == 0) { terminated = true; break; }
        if (c >= 0x20 && c < 0x7F) wtext.push_back((char)c);
        else { wtext.clear(); break; }
    }
    if (terminated && wtext.size() >= 4) {
        wide = true;
        return wtext;
    }
    return {};
}

static std::string format_unknown_arg(Machine& m, u64 v)
{
    if (!v) return "NULL";
    bool wide = false;
    std::string s = detect_guest_string(m, v, wide, 200);
    if (!s.empty())
        return "0x" + hex_pad(v, (int)(sizeof(void*) * 2)) + " " +
               (wide ? "L" : "") + quote(s);
    return hex(v);
}

static std::string format_arg(Machine& m, const ApiDef& def, size_t idx, u64 v)
{
    ArgKind kind = idx < def.params.size() ? def.params[idx].kind : ArgKind::Hex;
    switch (kind) {
    case ArgKind::Decimal:
        return std::to_string((u32)v);
    case ArgKind::SizeArg:
        return std::to_string(v);
    case ArgKind::Signed:
        return std::to_string((s64)v);
    case ArgKind::Bool:
        return v ? "TRUE" : "FALSE";
    case ArgKind::Handle: {
        if (!v) return "NULL";
        switch ((u32)v) {
        case 0x80000000: return "HKEY_CLASSES_ROOT";
        case 0x80000001: return "HKEY_CURRENT_USER";
        case 0x80000002: return "HKEY_LOCAL_MACHINE";
        case 0x80000003: return "HKEY_USERS";
        case 0x80000005: return "HKEY_CURRENT_CONFIG";
        default: break;
        }
        return m.env().describeHandle(v);
    }
    case ArgKind::AnsiString:
    case ArgKind::OutputAnsi: {
        if (!v) return "NULL";
        std::string s = read_ansi_string(m, v);
        return "0x" + hex_pad(v, (int)(sizeof(void*) * 2)) + " " + quote(s);
    }
    case ArgKind::WideString:
    case ArgKind::OutputWide: {
        if (!v) return "NULL";
        std::string s = read_wide_string(m, v);
        return "0x" + hex_pad(v, (int)(sizeof(void*) * 2)) + " L" + quote(s);
    }
    case ArgKind::Buffer:
    case ArgKind::OutputBuffer: {
        if (!v) return "NULL";
        return "0x" + hex_pad(v, (int)(sizeof(void*) * 2));
    }
    case ArgKind::Pointer:
        return format_unknown_arg(m, v);
    case ArgKind::Unknown:
        return format_unknown_arg(m, v);
    case ArgKind::Status:
        return hex(v) + (ntstatus_name((u32)v).empty() ? "" : " " + ntstatus_name((u32)v));
    case ArgKind::AccessMask: {
        u32 a = (u32)v;
        switch (a) {
        case 0x20019: return "KEY_READ";
        case 0x20006: return "KEY_WRITE";
        case 0x2001F: return "KEY_EXECUTE";
        case 0xF003F: return "KEY_ALL_ACCESS";
        case 0x80000000: return "GENERIC_READ";
        case 0x40000000: return "GENERIC_WRITE";
        case 0x10000000: return "GENERIC_ALL";
        case 0x0012019F: return "FILE_ALL_ACCESS";
        case 0x120089: return "FILE_GENERIC_READ";
        case 0x120116: return "FILE_GENERIC_WRITE";
        default: break;
        }
        static const std::vector<std::pair<u32, const char*>> access = {
            {0x80000000, "GENERIC_READ"}, {0x40000000, "GENERIC_WRITE"},
            {0x20000000, "GENERIC_EXECUTE"}, {0x10000000, "GENERIC_ALL"},
            {0x00100000, "SYNCHRONIZE"}, {0x00010000, "DELETE"},
            {0x00020000, "READ_CONTROL"}, {0x00040000, "WRITE_DAC"},
            {0x00080000, "WRITE_OWNER"},
        };
        return flags_to_string(a, access, "0x");
    }
    case ArgKind::OutSize: {
        if (!v) return "NULL";
        u32 n = 0;
        m.memory().read(v, n);
        return "0x" + hex_pad(v, 16) + " -> " + std::to_string(n);
    }
    case ArgKind::FileAttributes: {
        static const std::vector<std::pair<u32, const char*>> attrs = {
            {0x01, "READONLY"}, {0x02, "HIDDEN"}, {0x04, "SYSTEM"},
            {0x10, "DIRECTORY"}, {0x20, "ARCHIVE"}, {0x80, "NORMAL"},
            {0x100, "TEMPORARY"}, {0x400, "REPARSE_POINT"},
        };
        return flags_to_string((u32)v, attrs, "0x");
    }
    case ArgKind::RegType: {
        switch (v) {
        case 0: return "REG_NONE";
        case 1: return "REG_SZ";
        case 2: return "REG_EXPAND_SZ";
        case 3: return "REG_BINARY";
        case 4: return "REG_DWORD";
        case 5: return "REG_DWORD_BIG_ENDIAN";
        case 6: return "REG_LINK";
        case 7: return "REG_MULTI_SZ";
        case 11: return "REG_QWORD";
        default: return std::to_string(v);
        }
    }
    case ArgKind::Pid:
    case ArgKind::Tid:
        return std::to_string((u32)v);
    case ArgKind::HResult:
        return hex((u32)v);
    case ArgKind::Hex:
        // Most Win32 HEX params are DWORDs; stack slots may carry stale high
        // bits that the callee must ignore.
        return hex((u32)v);
    default:
        return hex(v);
    }
}

const char* arg_kind_name(ArgKind kind)
{
    switch (kind) {
    case ArgKind::Hex: return "Hex";
    case ArgKind::Decimal: return "Decimal";
    case ArgKind::Signed: return "Signed";
    case ArgKind::Bool: return "Bool";
    case ArgKind::Handle: return "Handle";
    case ArgKind::AnsiString: return "AnsiString";
    case ArgKind::WideString: return "WideString";
    case ArgKind::OutputAnsi: return "OutputAnsi";
    case ArgKind::OutputWide: return "OutputWide";
    case ArgKind::Buffer: return "Buffer";
    case ArgKind::OutputBuffer: return "OutputBuffer";
    case ArgKind::Pointer: return "Pointer";
    case ArgKind::Status: return "Status";
    case ArgKind::AccessMask: return "AccessMask";
    case ArgKind::FileAttributes: return "FileAttributes";
    case ArgKind::RegType: return "RegType";
    case ArgKind::SizeArg: return "SizeArg";
    case ArgKind::OutSize: return "OutSize";
    case ArgKind::Pid: return "Pid";
    case ArgKind::Tid: return "Tid";
    case ArgKind::HResult: return "HResult";
    default: return "Unknown";
    }
}

std::string format_api_args(Machine& m, const ApiDef& def, const u64* args)
{
    std::string out = def.name + "(";
    for (size_t i = 0; i < def.params.size(); i++) {
        if (i) out += ", ";
        const auto& p = def.params[i];
        out += p.name;
        out += "=";
        u64 v = args[i];
        if ((p.kind == ArgKind::Buffer || p.kind == ArgKind::OutputBuffer) && p.aux >= 0) {
            size_t size = (size_t)args[p.aux];
            if ((size_t)p.aux < def.params.size() &&
                def.params[p.aux].kind == ArgKind::Decimal)
                size = (size_t)(u32)args[p.aux];
            if ((size_t)p.aux < def.params.size() &&
                (def.params[p.aux].kind == ArgKind::Pointer ||
                 def.params[p.aux].kind == ArgKind::OutSize)) {
                u32 n = 0;
                m.memory().read(args[p.aux], n);
                size = n;
            }
            if (v == 0) {
                out += "NULL";
            } else if (size == 0) {
                out += "0x" + hex_pad(v, 16) + " (0 bytes)";
            } else {
                size_t show = std::min<size_t>(size, 48);
                std::vector<u8> bytes(show);
                size_t got = 0;
                for (; got < show; got++)
                    if (!m.memory().read(v + got, &bytes[got], 1)) break;
                std::string hexs, asciis, text;
                bool printable = true;
                bool textEnded = false;
                for (size_t k = 0; k < got; k++) {
                    char b[4];
                    std::snprintf(b, sizeof(b), "%02X ", bytes[k]);
                    hexs += b;
                    unsigned char c = bytes[k];
                    if (!textEnded) {
                        if (c == 0) textEnded = true;
                        else if (c >= 0x20 && c < 0x7F) text.push_back((char)c);
                        else printable = false;
                    }
                    asciis += (c >= 0x20 && c < 0x7F) ? (char)c : '.';
                }
                if (printable && text.size() >= 3) out += quote(text) + " ";
                out += "0x" + hex_pad(v, 16) + " (" + std::to_string(size) + " bytes";
                if (size > show) out += ", first " + std::to_string(show);
                out += ": " + hexs + "|" + asciis + "|)";
                if (got < show) out += " [unreadable]";
            }
        } else if (p.kind == ArgKind::OutputAnsi || p.kind == ArgKind::OutputWide) {
            out += format_arg(m, def, i, v);
        } else {
            out += format_arg(m, def, i, v);
        }
    }
    out += ")";
    return out;
}


namespace {

u64 mapped_run(const Memory& mem, u64 addr, u64 limit)
{
    u64 n = 0;
    while (n < limit && (mem.perm_at(addr + n) & PERM_READ)) n++;
    return n;
}

u64 ansi_length_bounded(Machine& m, u64 addr, u64 limit)
{
    for (u64 i = 0; i < limit; i++) {
        u8 c = 0;
        if (!m.memory().read(addr + i, &c, 1) || c == 0) return i;
    }
    return limit;
}

u64 wide_length_bounded(Machine& m, u64 addr, u64 units)
{
    for (u64 i = 0; i < units; i++) {
        u16 c = 0;
        if (!m.memory().read(addr + i * 2, &c, 2) || c == 0) return i;
    }
    return units;
}

} // namespace

std::vector<ApiArgInfo> describe_api_args(Machine& m, const ApiDef& def, const u64* args)
{
    std::vector<ApiArgInfo> out;
    out.reserve(def.params.size());
    for (size_t i = 0; i < def.params.size(); i++) {
        const ApiParam& p = def.params[i];
        ApiArgInfo a;
        a.name = p.name;
        a.kind = p.kind;
        a.value = args[i];
        switch (p.kind) {
        case ArgKind::AnsiString:
            if (a.value) {
                a.target = a.value;
                a.size = ansi_length_bounded(m, a.value, 1024) + 1;
            }
            break;
        case ArgKind::WideString:
            if (a.value) {
                a.target = a.value;
                a.size = (wide_length_bounded(m, a.value, 512) + 1) * 2;
            }
            break;
        case ArgKind::OutputAnsi: {
            u64 cap = 1024;
            if (i + 1 < def.params.size() &&
                (def.params[i + 1].kind == ArgKind::Decimal ||
                 def.params[i + 1].kind == ArgKind::SizeArg) && args[i + 1])
                cap = std::min<u64>(args[i + 1], 4096);
            if (a.value) {
                a.target = a.value;
                a.size = std::min<u64>(ansi_length_bounded(m, a.value, cap) + 1, cap);
            }
            break;
        }
        case ArgKind::OutputWide: {
            u64 cap = 512;
            if (i + 1 < def.params.size() &&
                (def.params[i + 1].kind == ArgKind::Decimal ||
                 def.params[i + 1].kind == ArgKind::SizeArg) && args[i + 1])
                cap = std::min<u64>(args[i + 1], 2048);
            if (a.value) {
                a.target = a.value;
                a.size = std::min<u64>((wide_length_bounded(m, a.value, cap) + 1) * 2, cap * 2);
            }
            break;
        }
        case ArgKind::Buffer:
        case ArgKind::OutputBuffer: {
            u64 size = 0;
            if (p.aux >= 0) {
                size = args[p.aux];
                if ((size_t)p.aux < def.params.size() &&
                    def.params[p.aux].kind == ArgKind::Decimal)
                    size = (u32)args[p.aux];
                if ((size_t)p.aux < def.params.size() &&
                    (def.params[p.aux].kind == ArgKind::Pointer ||
                     def.params[p.aux].kind == ArgKind::OutSize)) {
                    u32 n = 0;
                    if (m.memory().read(args[p.aux], n)) size = n;
                }
            }
            if (a.value) { a.target = a.value; a.size = size; }
            break;
        }
        case ArgKind::Pointer:
            if (a.value) {
                a.target = a.value;
                // Struct pointers carry no length; show the head of the object.
                a.size = std::min<u64>(mapped_run(m.memory(), a.value, 0x100), 0x100);
            }
            break;
        default:
            break;
        }
        // Fallback: anything that lands in readable guest memory can be
        // followed. This is what makes variadic pointers declared as plain Hex
        // (wsprintfA, printf, ...) dumpable at all.
        if (!a.target && a.value >= 0x10000) {
            u64 run = mapped_run(m.memory(), a.value, 0x1000);
            if (run >= 8) {
                a.target = a.value;
                a.size = std::min<u64>(run, 0x1000);
            }
        }
        out.push_back(a);
    }
    return out;
}

std::vector<ApiArgInfo> describe_unknown_args(Machine& m, const u64* args, int count)
{
    static const char* names[8] = {"arg0", "arg1", "arg2", "arg3",
                                   "arg4", "arg5", "arg6", "arg7"};
    std::vector<ApiArgInfo> out;
    out.reserve((size_t)count);
    for (int i = 0; i < count; i++) {
        ApiArgInfo a;
        a.name = i < 8 ? names[i] : "arg";
        a.kind = ArgKind::Unknown;
        a.value = args[i];
        if (args[i] >= 0x10000) {
            u64 run = mapped_run(m.memory(), args[i], 0x400);
            if (run >= 8) {
                a.target = args[i];
                a.size = run;
            }
        }
        out.push_back(a);
    }
    return out;
}

std::string format_unknown_args(Machine& m, const u64* args, int count)
{
    std::string out;
    for (int i = 0; i < count; i++) {
        if (i && i < 4) out += ", ";
        else if (i == 4) out += ", ";
        else if (i > 4) out += ", ";
        if (i < 4) out += format_unknown_arg(m, args[i]);
        else {
            if (!args[i] && i >= 6) continue;
            out += format_unknown_arg(m, args[i]);
        }
    }
    return out;
}

} // namespace emu
