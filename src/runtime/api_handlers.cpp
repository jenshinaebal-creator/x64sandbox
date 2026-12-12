#include "runtime/api.h"
#include "runtime/api_helpers.h"
#include "runtime/machine.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>

namespace emu {
namespace {

using namespace emu::api;

std::string pathBasename(const std::string& p)
{
    size_t pos = p.find_last_of("\\/");
    return pos == std::string::npos ? p : p.substr(pos + 1);
}

std::vector<u8> fileBytes(Machine& m, const HandleInfo& h)
{
    auto data = m.env().readFile(h.path);
    if (data) return *data;
    return {};
}

u64 createFileCommon(Machine& m, const std::string& rawPath, u32 access,
                     u32 disposition, u32 flags)
{
    if (rawPath.empty()) {
        setLastError(m, ERROR_PATH_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    if (rawPath == "CONOUT$" || rawPath == "CONIN$" || starts_with(rawPath, "\\\\.\\")) {
        HandleInfo h;
        h.type = HandleInfo::File;
        h.desc = rawPath;
        h.path = "";
        h.access = access;
        return m.env().allocHandle(h);
    }

    std::string path = m.env().normalizePath(rawPath);
    bool exists = m.env().fileExists(path);
    bool dir = m.env().isDirectory(path);

    if (exists && dir && !(flags & 0x02000000)) {
        setLastError(m, ERROR_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }

    switch (disposition) {
    case 1: // CREATE_NEW
        if (exists) { setLastError(m, ERROR_FILE_EXISTS); return INVALID_HANDLE_VALUE; }
        break;
    case 2: // CREATE_ALWAYS
        if (!dir) m.env().writeFile(path, {});
        break;
    case 3: // OPEN_EXISTING
        if (!exists) { setLastError(m, ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
        break;
    case 4: // OPEN_ALWAYS
        if (!exists && !dir) m.env().writeFile(path, {});
        break;
    case 5: // TRUNCATE_EXISTING
        if (!exists) { setLastError(m, ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
        if (!dir) m.env().writeFile(path, {});
        break;
    default:
        break;
    }

    if (!exists && !dir && (disposition == 0)) {
        setLastError(m, ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }

    HandleInfo h;
    h.type = HandleInfo::File;
    h.path = path;
    h.desc = path;
    h.access = access;
    if (exists && (disposition == 2 || disposition == 4))
        setLastError(m, ERROR_ALREADY_EXISTS);
    else
        setLastError(m, ERROR_SUCCESS);
    return m.env().allocHandle(h);
}

u64 readFileCommon(Machine& m, u64 hFile, u64 buffer, u32 toRead, u64 bytesReadPtr)
{
    HandleInfo* h = getFileHandle(m, hFile);
    if (!h) {
        setLastError(m, ERROR_INVALID_HANDLE);
        if (bytesReadPtr) writeVal<u32>(m, bytesReadPtr, 0);
        return 0;
    }
    if (h->path.empty() || m.env().isDirectory(h->path)) {
        if (bytesReadPtr) writeVal<u32>(m, bytesReadPtr, 0);
        return 1;
    }
    auto data = fileBytes(m, *h);
    u64 avail = data.size() > h->pos ? data.size() - h->pos : 0;
    u32 n = (u32)std::min<u64>(avail, toRead);
    if (n && buffer) {
        if (!m.memory().write(buffer, data.data() + h->pos, n)) {
            if (bytesReadPtr) writeVal<u32>(m, bytesReadPtr, 0);
            return 0;
        }
    }
    h->pos += n;
    if (bytesReadPtr) writeVal<u32>(m, bytesReadPtr, n);
    setLastError(m, ERROR_SUCCESS);
    return 1;
}

u64 writeFileCommon(Machine& m, u64 hFile, u64 buffer, u32 toWrite, u64 bytesWrittenPtr)
{
    HandleInfo* h = getFileHandle(m, hFile);
    if (!h) {
        setLastError(m, ERROR_INVALID_HANDLE);
        if (bytesWrittenPtr) writeVal<u32>(m, bytesWrittenPtr, 0);
        return 0;
    }
    if (h->path.empty()) {
        if (bytesWrittenPtr) writeVal<u32>(m, bytesWrittenPtr, toWrite);
        setLastError(m, ERROR_SUCCESS);
        return 1;
    }
    // Guest-controlled file offsets and lengths must not become host
    // allocations or wild pointers.
    constexpr u64 kMaxFile = 64ull * 1024 * 1024;
    if (h->pos > kMaxFile || toWrite > kMaxFile || h->pos + toWrite < h->pos) {
        if (bytesWrittenPtr) writeVal<u32>(m, bytesWrittenPtr, 0);
        setLastError(m, ERROR_INVALID_PARAMETER);
        return 0;
    }
    std::vector<u8> data = fileBytes(m, *h);
    u64 end = h->pos + toWrite;
    if (end > data.size()) data.resize((size_t)end);
    if (toWrite && buffer) {
        if (!m.memory().read(buffer, data.data() + h->pos, toWrite)) {
            if (bytesWrittenPtr) writeVal<u32>(m, bytesWrittenPtr, 0);
            setLastError(m, ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    m.env().writeFile(h->path, data);
    h->pos += toWrite;
    if (bytesWrittenPtr) writeVal<u32>(m, bytesWrittenPtr, toWrite);
    setLastError(m, ERROR_SUCCESS);
    return 1;
}

void fillFindData(Machine& m, u64 ptr, bool wide, const std::string& name,
                  const std::string& fullPath, bool isDir, u64 size)
{
    if (!ptr) return;
    m.memory().zero(ptr, wide ? 0x250 : 0x140);
    m.memory().write<u32>(ptr + 0x00, isDir ? 0x10u : 0x80u);
    m.memory().write<u64>(ptr + 0x1C, 0);
    m.memory().write<u32>(ptr + 0x20, (u32)size);
    m.memory().write<u32>(ptr + 0x24, 0);
    if (wide) {
        std::wstring w = utf8_to_utf16(name);
        size_t n = std::min<size_t>(w.size(), 259);
        if (n) write_utf16_units(m.memory(), ptr + 0x2C, w, n);
    } else {
        size_t n = std::min<size_t>(name.size(), 259);
        if (n) m.memory().write(ptr + 0x2C, name.data(), n);
    }
    (void)fullPath;
}

u64 findFirstCommon(Machine& m, const std::string& pattern, u64 findData, bool wide)
{
    std::string norm = m.env().normalizePath(pattern);
    size_t pos = norm.find_last_of('\\');
    std::string dir = pos == std::string::npos ? "" : norm.substr(0, pos);
    std::string pat = pos == std::string::npos ? norm : norm.substr(pos + 1);
    if (dir.empty()) dir = m.env().currentDir();
    if (pat.empty()) pat = "*";

    bool ok = false;
    auto names = m.env().findFiles(dir, pat, ok);
    if (!ok || names.empty()) {
        setLastError(m, ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    HandleInfo h;
    h.type = HandleInfo::Find;
    h.path = dir;
    h.findList = names;
    h.findIndex = 0;
    h.desc = "find " + pattern;
    u64 handle = m.env().allocHandle(h);

    const std::string& n = names[0];
    bool isDir = (n == "." || n == "..") || m.env().isDirectory(dir + "\\" + n);
    fillFindData(m, findData, wide, n, dir + "\\" + n, isDir,
                 m.env().isDirectory(dir + "\\" + n) ? 0 : m.env().fileSize(dir + "\\" + n));
    if (wide) fillFindData(m, findData, true, n, dir + "\\" + n, isDir, 0);
    setLastError(m, ERROR_SUCCESS);
    return handle;
}

u64 findNextCommon(Machine& m, u64 handle, u64 findData, bool wide)
{
    HandleInfo* h = m.env().getHandle(handle);
    if (!h || h->type != HandleInfo::Find) {
        setLastError(m, ERROR_INVALID_HANDLE);
        return 0;
    }
    h->findIndex++;
    if (h->findIndex >= h->findList.size()) {
        setLastError(m, ERROR_NO_MORE_FILES);
        return 0;
    }
    const std::string& n = h->findList[h->findIndex];
    bool isDir = (n == "." || n == "..") || m.env().isDirectory(h->path + "\\" + n);
    u64 size = isDir ? 0 : m.env().fileSize(h->path + "\\" + n);
    m.memory().zero(findData, wide ? 0x250 : 0x140);
    m.memory().write<u32>(findData + 0x00, isDir ? 0x10u : 0x80u);
    m.memory().write<u32>(findData + 0x20, (u32)size);
    if (wide) {
        std::wstring w = utf8_to_utf16(n);
        if (!w.empty()) write_utf16_units(m.memory(), findData + 0x2C, w, std::min<size_t>(w.size(), 259));
    } else {
        if (!n.empty()) m.memory().write(findData + 0x2C, n.data(), std::min<size_t>(n.size(), 259));
    }
    setLastError(m, ERROR_SUCCESS);
    return 1;
}

std::string modulePathCommon(Machine& m, u64 base, bool& found)
{
    found = true;
    if (base == 0 || base == m.imageBase()) return m.imagePath();
    std::string name = m.moduleNameForAddress(base);
    if (name.empty()) { found = false; return {}; }
    return "C:\\Windows\\System32\\" + name;
}

u64 moduleFileNameCommon(Machine& m, u64 base, u64 buffer, u32 size, bool wide)
{
    bool found = false;
    std::string path = modulePathCommon(m, base, found);
    if (!found) { setLastError(m, ERROR_INVALID_HANDLE); return 0; }
    u64 needed = (u64)path.size() + 5;
    if (!buffer || size == 0) { setLastError(m, ERROR_SUCCESS); return needed; }
    if (wide) {
        std::wstring w = utf8_to_utf16(path);
        size_t n = std::min<size_t>(w.size(), size > 1 ? size - 1 : 0);
        if (n) write_utf16_units(m.memory(), buffer, w, n);
        m.memory().write<u16>(buffer + n * 2, 0);
        return n;
    }
    size_t n = std::min<size_t>(path.size(), size > 1 ? size - 1 : 0);
    if (n) m.memory().write(buffer, path.data(), n);
    m.memory().write<u8>(buffer + n, 0);
    return n;
}

u64 processHeap(Machine& m)
{
    if (m.processHeapHandle() && m.env().getHandle(m.processHeapHandle()))
        return m.processHeapHandle();
    return m.processHeapHandle();
}

u64 heapAllocCommon(Machine& m, u64 heap, u64 size)
{
    HandleInfo* h = m.env().getHandle(heap);
    if (!h || h->type != HandleInfo::Heap) h = m.env().getHandle(m.processHeapHandle());
    if (!h) return 0;
    if (!h->value) {
        u64 region = m.allocGuest(16ull * 1024 * 1024);
        if (!region) return 0;
        h->value = region;
        h->pos = 0;
        h->access = 16u * 1024 * 1024;
    }
    size = (size + 15) & ~15ull;
    if (h->pos + size > h->access) {
        u64 region = m.allocGuest(size + 0x1000);
        return region;
    }
    u64 addr = h->value + h->pos;
    h->pos += size;
    m.memory().zero(addr, (size_t)size);
    return addr;
}

u64 waitCommon(Machine& m, u64 handle, u32 timeoutMs)
{
    if (handle == INVALID_HANDLE_VALUE || handle == 0) {
        setLastError(m, ERROR_INVALID_HANDLE);
        return WAIT_FAILED;
    }
    if (handle == m.currentProcessHandle() || handle == m.currentThreadPseudoHandle())
        return WAIT_OBJECT_0;
    HandleInfo* h = m.env().getHandle(handle);
    if (!h) {
        // Process/thread pseudo handles sometimes arrive as small values.
        setLastError(m, ERROR_INVALID_HANDLE);
        return WAIT_FAILED;
    }
    bool ready = h->signalled;
    if (h->type == HandleInfo::Thread && (u32)h->tid != m.currentThreadId()) {
        if (timeoutMs == 0) ready = !m.threadAlive((u32)h->tid);
        else ready = m.runThreadUntilExit((u32)h->tid);
    }
    if (ready) return WAIT_OBJECT_0;
    if (timeoutMs == 0) return WAIT_TIMEOUT;
    u32 wait = timeoutMs == 0xFFFFFFFFu ? 1000 : std::min<u32>(timeoutMs, 5000);
    m.sleepThreadMs(wait);
    setLastError(m, 121); // ERROR_SEM_TIMEOUT
    return WAIT_TIMEOUT;
}

void fillVersionInfo(Machine& m, u64 ptr, u32 size, bool wide)
{
    if (!ptr) return;
    // OSVERSIONINFO{A,W}: 0x94/0x114. The EX tail (service pack, suite,
    // product type) lives at 0x94/0x114 and extends to 0x9C/0x11C.
    const u32 plain = wide ? 0x114u : 0x94u;
    const u32 ex = wide ? 0x11Cu : 0x9Cu;
    u32 cap = size ? std::min<u32>(size, ex) : ex;
    if (cap > 0x400) cap = 0x400;
    m.memory().zero(ptr, cap);
    m.memory().write<u32>(ptr + 0x00, size ? size : ex);
    m.memory().write<u32>(ptr + 0x04, 10);
    m.memory().write<u32>(ptr + 0x08, 0);
    m.memory().write<u32>(ptr + 0x0C, 19045);
    m.memory().write<u32>(ptr + 0x10, 2);
    if (size >= (plain + 8)) {
        const u32 off = plain;
        m.memory().write<u16>(ptr + off, 0);
        m.memory().write<u16>(ptr + off + 2, 0);
        m.memory().write<u16>(ptr + off + 4, 0x0100);
        m.memory().write<u8>(ptr + off + 6, 1);
        m.memory().write<u8>(ptr + off + 7, 0);
    }
}

// --------------------------------------------------------------- APIs

void register_kernel32_anon(ApiRegistry& r)
{
    auto add = [&](const char* name, std::vector<ApiParam> params, ApiHandler fn,
                   bool retBool = false) {
        r.add({"kernel32.dll", name, std::move(params), std::move(fn), false, retBool});
    };

    add("GetLastError", {}, [](Machine& m, const u64*) -> u64 {
        const u64 teb = m.teb();
        u32 err = 0;
        if (teb && m.memory().read<u32>(teb + (m.is64() ? 0x68 : 0x34), err))
            return err;
        return m.env().lastError();
    });
    add("SetLastError", {{"dwErrCode", ArgKind::Hex}}, [](Machine& m, const u64* a) -> u64 {
        m.setLastError((u32)a[0]);
        return 0;
    });
    add("GetCurrentProcess", {}, [](Machine&, const u64*) -> u64 { return ~0ull; });
    add("GetCurrentProcessId", {}, [](Machine& m, const u64*) -> u64 { return m.processId(); });
    add("GetCurrentThread", {}, [](Machine&, const u64*) -> u64 { return ~1ull; });
    add("GetCurrentThreadId", {}, [](Machine& m, const u64*) -> u64 { return m.currentThreadId(); });
    add("GetCurrentProcessorNumber", {}, [](Machine&, const u64*) -> u64 { return 0; });
    add("IsDebuggerPresent", {}, [](Machine&, const u64*) -> u64 { return 0; });
    add("CheckRemoteDebuggerPresent",
        {{"hProcess", ArgKind::Handle}, {"pbDebuggerPresent", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) writeVal<u32>(m, a[1], 0);
            return 1;
        }, true);
    add("OutputDebugStringA", {{"lpOutputString", ArgKind::AnsiString}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("OutputDebugStringW", {{"lpOutputString", ArgKind::WideString}},
        [](Machine&, const u64*) -> u64 { return 0; });

    add("GetModuleHandleA", {{"lpModuleName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name = a[0] ? ansiArg(m, a[0]) : "";
            return m.getModuleBase(name);
        });
    add("GetModuleHandleW", {{"lpModuleName", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name = a[0] ? wideArg(m, a[0]) : "";
            return m.getModuleBase(name);
        });
    add("GetModuleHandleExA",
        {{"dwFlags", ArgKind::Hex}, {"lpModuleName", ArgKind::AnsiString},
         {"phModule", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name = a[1] ? ansiArg(m, a[1]) : "";
            u64 base = m.getModuleBase(name);
            if (a[2]) writeVal<u64>(m, a[2], base);
            return base ? 1 : 0;
        }, true);
    add("GetModuleHandleExW",
        {{"dwFlags", ArgKind::Hex}, {"lpModuleName", ArgKind::WideString},
         {"phModule", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name = a[1] ? wideArg(m, a[1]) : "";
            u64 base = m.getModuleBase(name);
            if (a[2]) writeVal<u64>(m, a[2], base);
            return base ? 1 : 0;
        }, true);
    add("GetModuleFileNameA",
        {{"hModule", ArgKind::Pointer}, {"lpFilename", ArgKind::OutputAnsi},
         {"nSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            return moduleFileNameCommon(m, a[0], a[1], (u32)a[2], false);
        });
    add("GetModuleFileNameW",
        {{"hModule", ArgKind::Pointer}, {"lpFilename", ArgKind::OutputWide},
         {"nSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            return moduleFileNameCommon(m, a[0], a[1], (u32)a[2], true);
        });
    add("GetModuleFileNameExA",
        {{"hProcess", ArgKind::Handle}, {"hModule", ArgKind::Pointer},
         {"lpFilename", ArgKind::OutputAnsi}, {"nSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            return moduleFileNameCommon(m, a[1], a[2], (u32)a[3], false);
        });
    add("GetModuleFileNameExW",
        {{"hProcess", ArgKind::Handle}, {"hModule", ArgKind::Pointer},
         {"lpFilename", ArgKind::OutputWide}, {"nSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            return moduleFileNameCommon(m, a[1], a[2], (u32)a[3], true);
        });

    add("GetProcAddress", {{"hModule", ArgKind::Pointer}, {"lpProcName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            u64 base = a[0];
            if (base == 0) base = m.imageBase();
            std::string name;
            if (a[1] < 0x10000) name = "#" + std::to_string((u16)a[1]);
            else name = ansiArg(m, a[1]);
            return m.getProcAddress(base, name);
        });
    add("LoadLibraryA", {{"lpLibFileName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name = ansiArg(m, a[0]);
            u64 base = m.getModuleBase(name);
            if (base) return base;
            std::string err;
            if (m.loadLibraryGuest(name, base, err)) return base;
            setLastError(m, 126);
            return 0;
        });
    add("LoadLibraryW", {{"lpLibFileName", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name = wideArg(m, a[0]);
            u64 base = m.getModuleBase(name);
            if (base) return base;
            std::string err;
            if (m.loadLibraryGuest(name, base, err)) return base;
            setLastError(m, 126);
            return 0;
        });
    add("FreeLibrary", {{"hLibModule", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0] == m.imageBase()) return 1;
            return m.freeLibraryGuest(a[0]) ? 1 : 0;
        }, true);
    add("GetCommandLineA", {}, [](Machine& m, const u64*) -> u64 {
        return allocAnsiString(m, m.commandLine());
    });
    add("GetCommandLineW", {}, [](Machine& m, const u64*) -> u64 {
        return allocWideString(m, m.commandLine());
    });

    add("GetTickCount", {}, [](Machine& m, const u64*) -> u64 {
        return (u32)m.tickCountMs();
    });
    add("GetTickCount64", {}, [](Machine& m, const u64*) -> u64 {
        return m.tickCountMs();
    });
    add("QueryPerformanceCounter", {{"lpPerformanceCount", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) writeVal<u64>(m, a[0], m.qpc());
            return 1;
        }, true);
    add("QueryPerformanceFrequency", {{"lpFrequency", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) writeVal<u64>(m, a[0], m.qpcFrequency());
            return 1;
        }, true);
    add("GetSystemTime", {{"lpSystemTime", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            writeSystemTime(m, a[0], filetimeToParts(m.systemTime100ns()));
            return 0;
        });
    add("GetLocalTime", {{"lpSystemTime", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            writeSystemTime(m, a[0], filetimeToParts(m.systemTime100ns()));
            return 0;
        });
    add("IsValidCodePage", {{"CodePage", ArgKind::Decimal}},
        [](Machine&, const u64* a) -> u64 {
            const u32 cp = (u32)a[0];
            switch (cp) {
            case 0: case 437: case 850: case 932: case 936: case 949: case 950:
            case 1200: case 1201: case 1250: case 1251: case 1252: case 1253:
            case 1254: case 1255: case 1256: case 1257: case 1258:
            case 20127: case 28591: case 65000: case 65001:
                return 1;
            default:
                return 0;
            }
        });
    add("InitializeSListHead", {{"ListHead", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) m.memory().write<u64>(a[0], 0);
            return 0;
        }, true);
    add("AppPolicyGetProcessTerminationMethod",
        {{"processToken", ArgKind::Handle}, {"policy", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) m.memory().write<u32>(a[1], 0); // AppPolicyProcessTerminationMethod_ExitProcess
            return 0;
        }, true);

    add("GetSystemTimeAsFileTime", {{"lpSystemTimeAsFileTime", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            writeFiletime(m, a[0], m.systemTime100ns());
            return 0;
        });
    add("GetSystemTimePreciseAsFileTime", {{"lpSystemTimeAsFileTime", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            writeFiletime(m, a[0], m.systemTime100ns());
            return 0;
        });
    add("GetSystemTimes",
        {{"lpIdleTime", ArgKind::Pointer}, {"lpKernelTime", ArgKind::Pointer},
         {"lpUserTime", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 idle = m.tickCountMs() * 10000ull;
            if (a[0]) writeVal<u64>(m, a[0], 0);
            if (a[1]) writeVal<u64>(m, a[1], idle);
            if (a[2]) writeVal<u64>(m, a[2], idle / 2);
            return 1;
        }, true);
    add("GetProcessTimes",
        {{"hProcess", ArgKind::Handle}, {"lpCreationTime", ArgKind::Pointer},
         {"lpExitTime", ArgKind::Pointer}, {"lpKernelTime", ArgKind::Pointer},
         {"lpUserTime", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 base = m.systemTime100ns() - 5ull * 600000000ull;
            if (a[1]) writeVal<u64>(m, a[1], base);
            if (a[2]) writeVal<u64>(m, a[2], 0);
            if (a[3]) writeVal<u64>(m, a[3], 1000000);
            if (a[4]) writeVal<u64>(m, a[4], 500000);
            return 1;
        }, true);

    add("Sleep", {{"dwMilliseconds", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            u64 ms = a[0];
            if (ms == 0xFFFFFFFFu) ms = 1;
            if (ms > 60000) ms = 60000;
            m.sleepThreadMs(ms);
            return 0;
        });
    add("SleepEx", {{"dwMilliseconds", ArgKind::Decimal}, {"bAlertable", ArgKind::Bool}},
        [](Machine& m, const u64* a) -> u64 {
            u64 ms = std::min<u64>(a[0], 60000);
            m.sleepThreadMs(ms);
            return 0;
        });
    add("SwitchToThread", {}, [](Machine& m, const u64*) -> u64 { m.yield(); return 1; });
    add("ExitProcess", {{"uExitCode", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            m.exitProcess((u32)a[0]);
            return 0;
        });
    add("ExitThread", {{"dwExitCode", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            m.exitCurrentThread((u32)a[0]);
            return 0;
        });
    add("TerminateProcess",
        {{"hProcess", ArgKind::Handle}, {"uExitCode", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            m.exitProcess((u32)a[1]);
            return 1;
        }, true);
    add("TerminateThread",
        {{"hThread", ArgKind::Handle}, {"dwExitCode", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (h && h->type == HandleInfo::Thread) m.terminateThread((u32)h->tid, (u32)a[1]);
            return 1;
        }, true);

    add("CreateThread",
        {{"lpThreadAttributes", ArgKind::Pointer}, {"dwStackSize", ArgKind::SizeArg},
         {"lpStartAddress", ArgKind::Pointer}, {"lpParameter", ArgKind::Pointer},
         {"dwCreationFlags", ArgKind::Hex}, {"lpThreadId", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 tid = 0;
            u64 h = m.createGuestThread(a[2], a[3], a[1], tid, false);
            if (a[5]) writeVal<u32>(m, a[5], tid);
            if (!h) { setLastError(m, 8); return 0; }
            return h;
        });
    add("OpenThread",
        {{"dwDesiredAccess", ArgKind::AccessMask}, {"bInheritHandle", ArgKind::Bool},
         {"dwThreadId", ArgKind::Tid}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Thread;
            h.tid = a[2];
            h.desc = "thread " + std::to_string(a[2]);
            if ((u32)a[2] != m.currentThreadId()) {
                setLastError(m, ERROR_INVALID_PARAMETER);
                return 0;
            }
            return m.env().allocHandle(h);
        });
    add("SuspendThread", {{"hThread", ArgKind::Handle}},
        [](Machine& m, const u64*) -> u64 { m.yield(); return 0; });
    add("ResumeThread", {{"hThread", ArgKind::Handle}},
        [](Machine& m, const u64*) -> u64 { m.yield(); return 1; });
    add("GetExitCodeThread",
        {{"hThread", ArgKind::Handle}, {"lpExitCode", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 code = 259; // STILL_ACTIVE
            HandleInfo* h = m.env().getHandle(a[0]);
            if (h && h->type == HandleInfo::Thread) code = m.threadExitCode((u32)h->tid);
            if (a[1]) writeVal<u32>(m, a[1], code);
            return 1;
        }, true);
    add("SetThreadPriority", {{"hThread", ArgKind::Handle}, {"nPriority", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("GetThreadPriority", {{"hThread", ArgKind::Handle}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("SetThreadContext", {{"hThread", ArgKind::Handle}, {"lpContext", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("GetThreadContext", {{"hThread", ArgKind::Handle}, {"lpContext", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) m.memory().zero(a[1], 0x4D0);
            return 1;
        }, true);

    add("CreateEventA",
        {{"lpEventAttributes", ArgKind::Pointer}, {"bManualReset", ArgKind::Bool},
         {"bInitialState", ArgKind::Bool}, {"lpName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Event;
            h.signalled = a[2] != 0;
            h.desc = a[3] ? ansiArg(m, a[3]) : "event";
            return m.env().allocHandle(h);
        });
    add("CreateEventW",
        {{"lpEventAttributes", ArgKind::Pointer}, {"bManualReset", ArgKind::Bool},
         {"bInitialState", ArgKind::Bool}, {"lpName", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Event;
            h.signalled = a[2] != 0;
            h.desc = a[3] ? wideArg(m, a[3]) : "event";
            return m.env().allocHandle(h);
        });
    add("OpenEventA", {{"dwDesiredAccess", ArgKind::AccessMask}, {"bInheritHandle", ArgKind::Bool},
                       {"lpName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Event;
            h.signalled = true;
            h.desc = a[2] ? ansiArg(m, a[2]) : "event";
            return m.env().allocHandle(h);
        });
    add("SetEvent", {{"hEvent", ArgKind::Handle}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (h) h->signalled = true;
            return 1;
        }, true);
    add("ResetEvent", {{"hEvent", ArgKind::Handle}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (h) h->signalled = false;
            return 1;
        }, true);
    add("CreateMutexA",
        {{"lpMutexAttributes", ArgKind::Pointer}, {"bInitialOwner", ArgKind::Bool},
         {"lpName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Mutex;
            h.signalled = true;
            h.desc = a[2] ? ansiArg(m, a[2]) : "mutex";
            return m.env().allocHandle(h);
        });
    add("CreateMutexW",
        {{"lpMutexAttributes", ArgKind::Pointer}, {"bInitialOwner", ArgKind::Bool},
         {"lpName", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Mutex;
            h.signalled = true;
            h.desc = a[2] ? wideArg(m, a[2]) : "mutex";
            return m.env().allocHandle(h);
        });
    add("OpenMutexA", {{"dwDesiredAccess", ArgKind::AccessMask}, {"bInheritHandle", ArgKind::Bool},
                       {"lpName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Mutex;
            h.signalled = true;
            h.desc = a[2] ? ansiArg(m, a[2]) : "mutex";
            return m.env().allocHandle(h);
        });
    add("ReleaseMutex", {{"hMutex", ArgKind::Handle}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("WaitForSingleObject",
        {{"hHandle", ArgKind::Handle}, {"dwMilliseconds", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            return waitCommon(m, a[0], (u32)a[1]);
        });
    add("WaitForSingleObjectEx",
        {{"hHandle", ArgKind::Handle}, {"dwMilliseconds", ArgKind::Decimal},
         {"bAlertable", ArgKind::Bool}},
        [](Machine& m, const u64* a) -> u64 {
            return waitCommon(m, a[0], (u32)a[1]);
        });
    add("WaitForMultipleObjects",
        {{"nCount", ArgKind::Decimal}, {"lpHandles", ArgKind::Pointer},
         {"bWaitAll", ArgKind::Bool}, {"dwMilliseconds", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            u32 n = (u32)std::min<u64>(a[0], 64);
            for (u32 i = 0; i < n; i++) {
                u64 h = 0;
                m.memory().read(a[1] + i * 8ull, h);
                if (waitCommon(m, h, 0) == WAIT_OBJECT_0) return WAIT_OBJECT_0 + i;
            }
            m.sleepThreadMs(std::min<u64>(a[3], 1000));
            return WAIT_TIMEOUT;
        });

    add("InitializeCriticalSection", {{"lpCriticalSection", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) m.memory().zero(a[0], 40);
            return 0;
        });
    add("InitializeCriticalSectionEx",
        {{"lpCriticalSection", ArgKind::Pointer}, {"dwSpinCount", ArgKind::Decimal},
         {"Flags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) m.memory().zero(a[0], 40);
            return 1;
        }, true);
    add("EnterCriticalSection", {{"lpCriticalSection", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("LeaveCriticalSection", {{"lpCriticalSection", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("DeleteCriticalSection", {{"lpCriticalSection", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("TryEnterCriticalSection", {{"lpCriticalSection", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("InitializeSRWLock", {{"SRWLock", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 { if (a[0]) writeVal<u64>(m, a[0], 0); return 0; });
    add("AcquireSRWLockExclusive", {{"SRWLock", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("ReleaseSRWLockExclusive", {{"SRWLock", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });

    add("CreateFileA",
        {{"lpFileName", ArgKind::AnsiString}, {"dwDesiredAccess", ArgKind::AccessMask},
         {"dwShareMode", ArgKind::Hex}, {"lpSecurityAttributes", ArgKind::Pointer},
         {"dwCreationDisposition", ArgKind::Decimal}, {"dwFlagsAndAttributes", ArgKind::Hex},
         {"hTemplateFile", ArgKind::Handle}},
        [](Machine& m, const u64* a) -> u64 {
            return createFileCommon(m, ansiArg(m, a[0]), (u32)a[1], (u32)a[4], (u32)a[5]);
        });
    add("CreateFileW",
        {{"lpFileName", ArgKind::WideString}, {"dwDesiredAccess", ArgKind::AccessMask},
         {"dwShareMode", ArgKind::Hex}, {"lpSecurityAttributes", ArgKind::Pointer},
         {"dwCreationDisposition", ArgKind::Decimal}, {"dwFlagsAndAttributes", ArgKind::Hex},
         {"hTemplateFile", ArgKind::Handle}},
        [](Machine& m, const u64* a) -> u64 {
            return createFileCommon(m, wideArg(m, a[0]), (u32)a[1], (u32)a[4], (u32)a[5]);
        });
    add("ReadFile",
        {{"hFile", ArgKind::Handle}, {"lpBuffer", ArgKind::OutputBuffer, 2},
         {"nNumberOfBytesToRead", ArgKind::Decimal}, {"lpNumberOfBytesRead", ArgKind::OutSize},
         {"lpOverlapped", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            return readFileCommon(m, a[0], a[1], (u32)a[2], a[3]);
        }, true);
    add("WriteFile",
        {{"hFile", ArgKind::Handle}, {"lpBuffer", ArgKind::Buffer, 2},
         {"nNumberOfBytesToWrite", ArgKind::Decimal}, {"lpNumberOfBytesWritten", ArgKind::OutSize},
         {"lpOverlapped", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            return writeFileCommon(m, a[0], a[1], (u32)a[2], a[3]);
        }, true);
    add("FlushFileBuffers", {{"hFile", ArgKind::Handle}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("CloseHandle", {{"hObject", ArgKind::Handle}},
        [](Machine& m, const u64* a) -> u64 {
            m.env().closeHandle(a[0]);
            return 1;
        }, true);
    add("DuplicateHandle",
        {{"hSourceProcessHandle", ArgKind::Handle}, {"hSourceHandle", ArgKind::Handle},
         {"hTargetProcessHandle", ArgKind::Handle}, {"lpTargetHandle", ArgKind::Pointer},
         {"dwDesiredAccess", ArgKind::AccessMask}, {"bInheritHandle", ArgKind::Bool},
         {"dwOptions", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* src = m.env().getHandle(a[1]);
            HandleInfo pseudo;
            if (!src) {
                if (a[1] == 0xFFFFFFFFull || a[1] == 0xFFFFFFFEull ||
                    a[1] == ~0ull || a[1] == ~1ull) {
                    pseudo.type = (a[1] == 0xFFFFFFFEull || a[1] == ~1ull)
                                      ? HandleInfo::Thread : HandleInfo::Process;
                    pseudo.desc = "pseudo handle";
                    pseudo.signalled = true;
                    src = &pseudo;
                } else {
                    setLastError(m, ERROR_INVALID_HANDLE);
                    return 0;
                }
            }
            u64 nh = m.env().allocHandle(*src);
            if (a[3]) {
                if (m.is64()) m.memory().write<u64>(a[3], nh);
                else m.memory().write<u32>(a[3], (u32)nh);
            }
            return 1;
        }, true);
    add("GetFileSize",
        {{"hFile", ArgKind::Handle}, {"lpFileSizeHigh", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = getFileHandle(m, a[0]);
            if (!h) { setLastError(m, ERROR_INVALID_HANDLE); return 0xFFFFFFFFu; }
            u64 size = m.env().fileSize(h->path);
            if (a[1]) writeVal<u32>(m, a[1], (u32)(size >> 32));
            return (u32)size;
        });
    add("GetFileSizeEx", {{"hFile", ArgKind::Handle}, {"lpFileSize", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = getFileHandle(m, a[0]);
            if (!h) { setLastError(m, ERROR_INVALID_HANDLE); return 0; }
            if (a[1]) writeVal<u64>(m, a[1], m.env().fileSize(h->path));
            return 1;
        }, true);
    add("SetFilePointer",
        {{"hFile", ArgKind::Handle}, {"lDistanceToMove", ArgKind::Signed},
         {"lpDistanceToMoveHigh", ArgKind::Pointer}, {"dwMoveMethod", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = getFileHandle(m, a[0]);
            if (!h) { setLastError(m, ERROR_INVALID_HANDLE); return 0xFFFFFFFFu; }
            s64 dist = (s32)a[1];
            if (a[2]) {
                u32 high = 0;
                m.memory().read(a[2], high);
                dist = (s64)(((u64)high << 32) | (u32)a[1]);
            }
            u64 size = m.env().fileSize(h->path);
            s64 base = a[3] == 2 ? (s64)size : a[3] == 1 ? (s64)h->pos : 0;
            s64 np = base + dist;
            if (np < 0) { setLastError(m, 87); return 0xFFFFFFFFu; }
            h->pos = (u64)np;
            if (a[2]) writeVal<u32>(m, a[2], (u32)(h->pos >> 32));
            setLastError(m, 0);
            return (u32)h->pos;
        });
    add("SetFilePointerEx",
        {{"hFile", ArgKind::Handle}, {"liDistanceToMove", ArgKind::Signed},
         {"lpNewFilePointer", ArgKind::Pointer}, {"dwMoveMethod", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = getFileHandle(m, a[0]);
            if (!h) { setLastError(m, ERROR_INVALID_HANDLE); return 0; }
            s64 dist = (s64)a[1];
            u64 size = m.env().fileSize(h->path);
            s64 base = a[3] == 2 ? (s64)size : a[3] == 1 ? (s64)h->pos : 0;
            s64 np = base + dist;
            if (np < 0) { setLastError(m, 87); return 0; }
            h->pos = (u64)np;
            if (a[2]) writeVal<u64>(m, a[2], h->pos);
            return 1;
        }, true);
    add("SetEndOfFile", {{"hFile", ArgKind::Handle}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = getFileHandle(m, a[0]);
            if (!h) return 0;
            auto data = m.env().readFile(h->path);
            if (!data) return 0;
            if (data->size() > h->pos) data->resize((size_t)h->pos);
            m.env().writeFile(h->path, *data);
            return 1;
        }, true);
    add("DeleteFileA", {{"lpFileName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            if (m.env().deleteFile(ansiArg(m, a[0]))) return 1;
            setLastError(m, ERROR_FILE_NOT_FOUND);
            return 0;
        }, true);
    add("DeleteFileW", {{"lpFileName", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            if (m.env().deleteFile(wideArg(m, a[0]))) return 1;
            setLastError(m, ERROR_FILE_NOT_FOUND);
            return 0;
        }, true);
    add("CopyFileA",
        {{"lpExistingFileName", ArgKind::AnsiString}, {"lpNewFileName", ArgKind::AnsiString},
         {"bFailIfExists", ArgKind::Bool}},
        [](Machine& m, const u64* a) -> u64 {
            std::string src = ansiArg(m, a[0]), dst = ansiArg(m, a[1]);
            auto data = m.env().readFile(src);
            if (!data) { setLastError(m, ERROR_FILE_NOT_FOUND); return 0; }
            if (a[2] && m.env().fileExists(dst)) { setLastError(m, ERROR_FILE_EXISTS); return 0; }
            m.env().writeFile(dst, *data);
            return 1;
        }, true);
    add("CopyFileW",
        {{"lpExistingFileName", ArgKind::WideString}, {"lpNewFileName", ArgKind::WideString},
         {"bFailIfExists", ArgKind::Bool}},
        [](Machine& m, const u64* a) -> u64 {
            std::string src = wideArg(m, a[0]), dst = wideArg(m, a[1]);
            auto data = m.env().readFile(src);
            if (!data) { setLastError(m, ERROR_FILE_NOT_FOUND); return 0; }
            if (a[2] && m.env().fileExists(dst)) { setLastError(m, ERROR_FILE_EXISTS); return 0; }
            m.env().writeFile(dst, *data);
            return 1;
        }, true);
    add("MoveFileA", {{"lpExistingFileName", ArgKind::AnsiString},
                      {"lpNewFileName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string src = ansiArg(m, a[0]), dst = ansiArg(m, a[1]);
            auto data = m.env().readFile(src);
            if (!data) { setLastError(m, ERROR_FILE_NOT_FOUND); return 0; }
            m.env().writeFile(dst, *data);
            m.env().deleteFile(src);
            return 1;
        }, true);
    add("MoveFileW", {{"lpExistingFileName", ArgKind::WideString},
                      {"lpNewFileName", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string src = wideArg(m, a[0]), dst = wideArg(m, a[1]);
            auto data = m.env().readFile(src);
            if (!data) { setLastError(m, ERROR_FILE_NOT_FOUND); return 0; }
            m.env().writeFile(dst, *data);
            m.env().deleteFile(src);
            return 1;
        }, true);
    add("MoveFileExA",
        {{"lpExistingFileName", ArgKind::AnsiString}, {"lpNewFileName", ArgKind::AnsiString},
         {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            std::string src = ansiArg(m, a[0]), dst = ansiArg(m, a[1]);
            auto data = m.env().readFile(src);
            if (!data) { setLastError(m, ERROR_FILE_NOT_FOUND); return 0; }
            m.env().writeFile(dst, *data);
            if (!(a[2] & 0x8)) m.env().deleteFile(src);
            return 1;
        }, true);

    add("CreateDirectoryA", {{"lpPathName", ArgKind::AnsiString},
                             {"lpSecurityAttributes", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (!m.env().createDirectory(ansiArg(m, a[0]))) {
                setLastError(m, 183); // ERROR_ALREADY_EXISTS
                return 0;
            }
            return 1;
        }, true);
    add("CreateDirectoryW", {{"lpPathName", ArgKind::WideString},
                             {"lpSecurityAttributes", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (!m.env().createDirectory(wideArg(m, a[0]))) {
                setLastError(m, 183);
                return 0;
            }
            return 1;
        }, true);
    add("RemoveDirectoryA", {{"lpPathName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            return m.env().removeDirectory(ansiArg(m, a[0])) ? 1 : 0;
        }, true);
    add("RemoveDirectoryW", {{"lpPathName", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            return m.env().removeDirectory(wideArg(m, a[0])) ? 1 : 0;
        }, true);

    add("FindFirstFileA", {{"lpFileName", ArgKind::AnsiString},
                           {"lpFindFileData", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            return findFirstCommon(m, ansiArg(m, a[0]), a[1], false);
        });
    add("FindFirstFileW", {{"lpFileName", ArgKind::WideString},
                           {"lpFindFileData", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            return findFirstCommon(m, wideArg(m, a[0]), a[1], true);
        });
    add("FindNextFileA", {{"hFindFile", ArgKind::Handle},
                          {"lpFindFileData", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            return findNextCommon(m, a[0], a[1], false);
        }, true);
    add("FindNextFileW", {{"hFindFile", ArgKind::Handle},
                          {"lpFindFileData", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            return findNextCommon(m, a[0], a[1], true);
        }, true);
    add("FindClose", {{"hFindFile", ArgKind::Handle}},
        [](Machine& m, const u64* a) -> u64 {
            m.env().closeHandle(a[0]);
            return 1;
        }, true);

    add("GetFileAttributesA", {{"lpFileName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p = ansiArg(m, a[0]);
            if (m.env().isDirectory(p)) return 0x10;
            if (m.env().fileExists(p)) return 0x80;
            setLastError(m, ERROR_FILE_NOT_FOUND);
            return 0xFFFFFFFFu;
        });
    add("GetFileAttributesW", {{"lpFileName", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p = wideArg(m, a[0]);
            if (m.env().isDirectory(p)) return 0x10;
            if (m.env().fileExists(p)) return 0x80;
            setLastError(m, ERROR_FILE_NOT_FOUND);
            return 0xFFFFFFFFu;
        });
    add("SetFileAttributesA", {{"lpFileName", ArgKind::AnsiString},
                               {"dwFileAttributes", ArgKind::FileAttributes}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("SetFileAttributesW", {{"lpFileName", ArgKind::WideString},
                               {"dwFileAttributes", ArgKind::FileAttributes}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);

    add("GetCurrentDirectoryA", {{"nBufferLength", ArgKind::Decimal},
                                 {"lpBuffer", ArgKind::OutputAnsi}},
        [](Machine& m, const u64* a) -> u64 {
            std::string d = m.env().currentDir();
            write_ansi_string(m, a[1], d, (size_t)a[0]);
            return d.size();
        });
    add("GetCurrentDirectoryW", {{"nBufferLength", ArgKind::Decimal},
                                 {"lpBuffer", ArgKind::OutputWide}},
        [](Machine& m, const u64* a) -> u64 {
            std::string d = m.env().currentDir();
            write_wide_string(m, a[1], d, (size_t)a[0]);
            return d.size();
        });
    add("SetCurrentDirectoryA", {{"lpPathName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            m.env().setCurrentDir(ansiArg(m, a[0]));
            return 1;
        }, true);
    add("SetCurrentDirectoryW", {{"lpPathName", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            m.env().setCurrentDir(wideArg(m, a[0]));
            return 1;
        }, true);
    add("GetFullPathNameA",
        {{"lpFileName", ArgKind::AnsiString}, {"nBufferLength", ArgKind::Decimal},
         {"lpBuffer", ArgKind::OutputAnsi}, {"lpFilePart", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p = m.env().normalizePath(ansiArg(m, a[0]));
            write_ansi_string(m, a[2], p, (size_t)a[1]);
            if (a[3]) {
                size_t pos = p.find_last_of('\\');
                u64 off = pos == std::string::npos ? 0 : pos + 1;
                writeVal<u64>(m, a[3], a[2] + off);
            }
            return p.size();
        });
    add("GetFullPathNameW",
        {{"lpFileName", ArgKind::WideString}, {"nBufferLength", ArgKind::Decimal},
         {"lpBuffer", ArgKind::OutputWide}, {"lpFilePart", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p = m.env().normalizePath(wideArg(m, a[0]));
            write_wide_string(m, a[2], p, (size_t)a[1]);
            if (a[3]) {
                size_t pos = p.find_last_of('\\');
                u64 off = pos == std::string::npos ? 0 : pos + 1;
                writeVal<u64>(m, a[3], a[2] + off * 2);
            }
            return p.size();
        });

    auto tempPath = [](Machine& m, u64 buf, u32 len, bool wide) -> u64 {
        std::string p = "C:\\Users\\" + m.profile().userName + "\\AppData\\Local\\Temp\\";
        if (wide) write_wide_string(m, buf, p, len);
        else write_ansi_string(m, buf, p, len);
        return p.size();
    };
    add("GetTempPathA", {{"nBufferLength", ArgKind::Decimal}, {"lpBuffer", ArgKind::OutputAnsi}},
        [tempPath](Machine& m, const u64* a) -> u64 { return tempPath(m, a[1], (u32)a[0], false); });
    add("GetTempPathW", {{"nBufferLength", ArgKind::Decimal}, {"lpBuffer", ArgKind::OutputWide}},
        [tempPath](Machine& m, const u64* a) -> u64 { return tempPath(m, a[1], (u32)a[0], true); });
    add("GetTempFileNameA",
        {{"lpPathName", ArgKind::AnsiString}, {"lpPrefixString", ArgKind::AnsiString},
         {"uUnique", ArgKind::Decimal}, {"lpTempFileName", ArgKind::OutputAnsi}},
        [](Machine& m, const u64* a) -> u64 {
            std::string dir = ansiArg(m, a[0]);
            std::string prefix = ansiArg(m, a[1]);
            u32 uniq = a[2] ? (u32)a[2] : (u32)(rand() & 0xFFFF);
            std::string file = m.env().normalizePath(dir + "\\" + prefix + hex_pad(uniq, 4) + ".tmp");
            m.env().writeFile(file, {});
            write_ansi_string(m, a[3], file, 260);
            return uniq;
        });
    add("GetTempFileNameW",
        {{"lpPathName", ArgKind::WideString}, {"lpPrefixString", ArgKind::WideString},
         {"uUnique", ArgKind::Decimal}, {"lpTempFileName", ArgKind::OutputWide}},
        [](Machine& m, const u64* a) -> u64 {
            std::string dir = wideArg(m, a[0]);
            std::string prefix = wideArg(m, a[1]);
            u32 uniq = a[2] ? (u32)a[2] : (u32)(rand() & 0xFFFF);
            std::string file = m.env().normalizePath(dir + "\\" + prefix + hex_pad(uniq, 4) + ".tmp");
            m.env().writeFile(file, {});
            write_wide_string(m, a[3], file, 260);
            return uniq;
        });
    add("GetWindowsDirectoryA", {{"lpBuffer", ArgKind::OutputAnsi}, {"uSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            write_ansi_string(m, a[0], "C:\\Windows", (size_t)a[1]);
            return 10;
        });
    add("GetWindowsDirectoryW", {{"lpBuffer", ArgKind::OutputWide}, {"uSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            write_wide_string(m, a[0], "C:\\Windows", (size_t)a[1]);
            return 10;
        });
    add("GetSystemDirectoryA", {{"lpBuffer", ArgKind::OutputAnsi}, {"uSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            write_ansi_string(m, a[0], "C:\\Windows\\System32", (size_t)a[1]);
            return 19;
        });
    add("GetSystemDirectoryW", {{"lpBuffer", ArgKind::OutputWide}, {"uSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            write_wide_string(m, a[0], "C:\\Windows\\System32", (size_t)a[1]);
            return 19;
        });

    add("GetComputerNameA", {{"lpBuffer", ArgKind::OutputAnsi}, {"nSize", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 size = 0;
            if (a[1]) m.memory().read(a[1], size);
            std::string n = m.profile().computerName;
            write_ansi_string(m, a[0], n, size);
            if (a[1]) writeVal<u32>(m, a[1], (u32)n.size());
            return 1;
        }, true);
    add("GetComputerNameW", {{"lpBuffer", ArgKind::OutputWide}, {"nSize", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 size = 0;
            if (a[1]) m.memory().read(a[1], size);
            std::string n = m.profile().computerName;
            write_wide_string(m, a[0], n, size);
            if (a[1]) writeVal<u32>(m, a[1], (u32)n.size());
            return 1;
        }, true);
    add("GetUserNameA", {{"lpBuffer", ArgKind::OutputAnsi}, {"pcbBuffer", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 size = 0;
            if (a[1]) m.memory().read(a[1], size);
            std::string n = m.profile().userName;
            write_ansi_string(m, a[0], n, size);
            if (a[1]) writeVal<u32>(m, a[1], (u32)n.size() + 1);
            return 1;
        }, true);
    add("GetUserNameW", {{"lpBuffer", ArgKind::OutputWide}, {"pcbBuffer", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 size = 0;
            if (a[1]) m.memory().read(a[1], size);
            std::string n = m.profile().userName;
            write_wide_string(m, a[0], n, size / 2);
            if (a[1]) writeVal<u32>(m, a[1], (u32)(n.size() + 1) * 2);
            return 1;
        }, true);

    add("GetEnvironmentVariableA",
        {{"lpName", ArgKind::AnsiString}, {"lpBuffer", ArgKind::OutputAnsi},
         {"nSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name = ansiArg(m, a[0]);
            RegValue v;
            if (!m.env().regQueryValue("HKCU\\Environment", name, v)) {
                setLastError(m, 203);
                return 0;
            }
            std::string data = v.data;
            while (!data.empty() && data.back() == '\0') data.pop_back();
            if (a[1] && a[2] >= data.size() + 1) write_ansi_string(m, a[1], data, (size_t)a[2]);
            return data.size() + 1;
        });
    add("GetEnvironmentVariableW",
        {{"lpName", ArgKind::WideString}, {"lpBuffer", ArgKind::OutputWide},
         {"nSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name = wideArg(m, a[0]);
            RegValue v;
            if (!m.env().regQueryValue("HKCU\\Environment", name, v)) {
                setLastError(m, 203);
                return 0;
            }
            std::string data = v.data;
            while (!data.empty() && data.back() == '\0') data.pop_back();
            if (a[1] && a[2] >= data.size() + 1) write_wide_string(m, a[1], data, (size_t)a[2]);
            return data.size() + 1;
        });
    add("SetEnvironmentVariableA",
        {{"lpName", ArgKind::AnsiString}, {"lpValue", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            RegValue v;
            v.type = REG_SZ;
            v.data = ansiArg(m, a[1]);
            v.data.push_back('\0');
            m.env().regSetValue("HKCU\\Environment", ansiArg(m, a[0]), v);
            return 1;
        }, true);
    add("SetEnvironmentVariableW",
        {{"lpName", ArgKind::WideString}, {"lpValue", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            RegValue v;
            v.type = REG_SZ;
            v.data = wideArg(m, a[1]);
            v.data.push_back('\0');
            m.env().regSetValue("HKCU\\Environment", wideArg(m, a[0]), v);
            return 1;
        }, true);
    add("ExpandEnvironmentStringsA",
        {{"lpSrc", ArgKind::AnsiString}, {"lpDst", ArgKind::OutputAnsi},
         {"nSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string src = ansiArg(m, a[0]);
            std::string out;
            for (size_t i = 0; i < src.size();) {
                if (src[i] == '%') {
                    size_t e = src.find('%', i + 1);
                    if (e != std::string::npos) {
                        std::string name = src.substr(i + 1, e - i - 1);
                        RegValue v;
                        if (m.env().regQueryValue("HKCU\\Environment", name, v)) {
                            std::string d = v.data;
                            while (!d.empty() && d.back() == '\0') d.pop_back();
                            out += d;
                        }
                        i = e + 1;
                        continue;
                    }
                }
                out.push_back(src[i++]);
            }
            write_ansi_string(m, a[1], out, (size_t)a[2]);
            return out.size() + 1;
        });
    add("GetEnvironmentStringsW", {}, [](Machine& m, const u64*) -> u64 {
        std::wstring block;
        auto vals = m.env().regEnumValues("HKCU\\Environment");
        for (auto& [name, val] : vals) {
            std::string data = val.data;
            while (!data.empty() && data.back() == '\0') data.pop_back();
            std::wstring line = utf8_to_utf16(name + "=" + data);
            block += line;
            block.push_back(L'\0');
        }
        block.push_back(L'\0');
        u64 p = m.allocGuest((block.size() + 1) * 2);
        if (p) {
            write_utf16_units(m.memory(), p, block, block.size());
            m.memory().write<u16>(p + block.size() * 2, 0);
        }
        return p;
    });
    add("GetEnvironmentStringsA", {}, [](Machine& m, const u64*) -> u64 {
        std::string block;
        auto vals = m.env().regEnumValues("HKCU\\Environment");
        for (auto& [name, val] : vals) {
            std::string data = val.data;
            while (!data.empty() && data.back() == '\0') data.pop_back();
            block += name + "=" + data;
            block.push_back('\0');
        }
        block.push_back('\0');
        u64 p = m.allocGuest(block.size() + 1);
        if (p) {
            m.memory().write(p, block.data(), block.size());
            m.memory().write<u8>(p + block.size(), 0);
        }
        return p;
    });
    add("FreeEnvironmentStringsA", {{"penv", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("FreeEnvironmentStringsW", {{"penv", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);

    add("VirtualAlloc",
        {{"lpAddress", ArgKind::Pointer}, {"dwSize", ArgKind::SizeArg},
         {"flAllocationType", ArgKind::Hex}, {"flProtect", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            u64 size = a[1];
            if (size == 0) { setLastError(m, ERROR_INVALID_PARAMETER); return 0; }
            if (size > 0x40000000ull) { setLastError(m, ERROR_NOT_ENOUGH_MEMORY); return 0; }
            u64 addr = a[0] ? m.allocGuestAt(a[0], size, false) : m.allocGuest(size, false);
            if (!addr) { setLastError(m, ERROR_NOT_ENOUGH_MEMORY); return 0; }
            m.protectGuest(addr, size, (u32)a[3]);
            m.memory().zero(addr, (size_t)size);
            setLastError(m, 0);
            return addr;
        });
    add("VirtualAllocEx",
        {{"hProcess", ArgKind::Handle}, {"lpAddress", ArgKind::Pointer},
         {"dwSize", ArgKind::SizeArg}, {"flAllocationType", ArgKind::Hex},
         {"flProtect", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            u64 size = a[2];
            if (!size) { setLastError(m, ERROR_INVALID_PARAMETER); return 0; }
            u64 addr = a[1] ? m.allocGuestAt(a[1], size, false) : m.allocGuest(size, false);
            if (!addr) { setLastError(m, ERROR_NOT_ENOUGH_MEMORY); return 0; }
            m.protectGuest(addr, size, (u32)a[4]);
            m.memory().zero(addr, (size_t)size);
            return addr;
        });
    add("VirtualFree", {{"lpAddress", ArgKind::Pointer}, {"dwSize", ArgKind::SizeArg},
                        {"dwFreeType", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[2] & 0x8000) return m.freeGuest(a[0]) ? 1 : 1;
            return 1;
        }, true);
    add("VirtualFreeEx", {{"hProcess", ArgKind::Handle}, {"lpAddress", ArgKind::Pointer},
                          {"dwSize", ArgKind::SizeArg}, {"dwFreeType", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[3] & 0x8000) return m.freeGuest(a[1]) ? 1 : 1;
            return 1;
        }, true);
    add("VirtualProtect",
        {{"lpAddress", ArgKind::Pointer}, {"dwSize", ArgKind::SizeArg},
         {"flNewProtect", ArgKind::Hex}, {"lpflOldProtect", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[3]) writeVal<u32>(m, a[3], m.protectOfGuest(a[0]));
            return m.protectGuest(a[0], a[1], (u32)a[2]) ? 1 : 0;
        }, true);
    add("VirtualProtectEx",
        {{"hProcess", ArgKind::Handle}, {"lpAddress", ArgKind::Pointer},
         {"dwSize", ArgKind::SizeArg}, {"flNewProtect", ArgKind::Hex},
         {"lpflOldProtect", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[4]) writeVal<u32>(m, a[4], m.protectOfGuest(a[1]));
            return m.protectGuest(a[1], a[2], (u32)a[3]) ? 1 : 0;
        }, true);
    add("VirtualQuery",
        {{"lpAddress", ArgKind::Pointer}, {"lpBuffer", ArgKind::Pointer},
         {"dwLength", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            u64 addr = a[0];
            u64 base = addr & PAGE_MASK;
            u64 size = PAGE_SIZE;
            for (auto& kv : m.allocationsSnapshot()) {
                if (addr >= kv.first && addr < kv.first + kv.second) {
                    base = kv.first;
                    size = kv.second;
                    break;
                }
            }
            if (m.is64()) {
                m.memory().zero(a[1], 0x30);
                m.memory().write<u64>(a[1] + 0x00, base);
                m.memory().write<u64>(a[1] + 0x08, base);
                m.memory().write<u32>(a[1] + 0x10, m.protectOfGuest(base));
                m.memory().write<u64>(a[1] + 0x18, size);
                m.memory().write<u32>(a[1] + 0x20, m.memory().is_mapped(base) ? 0x1000 : 0x10000);
                m.memory().write<u32>(a[1] + 0x24, m.protectOfGuest(base));
                m.memory().write<u32>(a[1] + 0x28, m.memory().is_mapped(base) ? 0x20000 : 0);
                return 0x30;
            }
            m.memory().zero(a[1], 0x1C);
            m.memory().write<u32>(a[1] + 0x00, (u32)base);
            m.memory().write<u32>(a[1] + 0x04, (u32)base);
            m.memory().write<u32>(a[1] + 0x08, m.protectOfGuest(base));
            m.memory().write<u32>(a[1] + 0x0C, (u32)size);
            m.memory().write<u32>(a[1] + 0x10, m.memory().is_mapped(base) ? 0x1000 : 0x10000);
            m.memory().write<u32>(a[1] + 0x14, m.protectOfGuest(base));
            m.memory().write<u32>(a[1] + 0x18, m.memory().is_mapped(base) ? 0x20000 : 0);
            return 0x1C;
        });
    add("VirtualQueryEx",
        {{"hProcess", ArgKind::Handle}, {"lpAddress", ArgKind::Pointer},
         {"lpBuffer", ArgKind::Pointer}, {"dwLength", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            u64 addr = a[1];
            u64 base = addr & PAGE_MASK;
            u64 size = PAGE_SIZE;
            for (auto& kv : m.allocationsSnapshot()) {
                if (addr >= kv.first && addr < kv.first + kv.second) {
                    base = kv.first;
                    size = kv.second;
                    break;
                }
            }
            if (m.is64()) {
                m.memory().zero(a[2], 0x30);
                m.memory().write<u64>(a[2] + 0x00, base);
                m.memory().write<u64>(a[2] + 0x08, base);
                m.memory().write<u32>(a[2] + 0x10, m.protectOfGuest(base));
                m.memory().write<u64>(a[2] + 0x18, size);
                m.memory().write<u32>(a[2] + 0x20, 0x1000);
                m.memory().write<u32>(a[2] + 0x24, m.protectOfGuest(base));
                m.memory().write<u32>(a[2] + 0x28, 0x20000);
                return 0x30;
            }
            m.memory().zero(a[2], 0x1C);
            m.memory().write<u32>(a[2] + 0x00, (u32)base);
            m.memory().write<u32>(a[2] + 0x04, (u32)base);
            m.memory().write<u32>(a[2] + 0x08, m.protectOfGuest(base));
            m.memory().write<u32>(a[2] + 0x0C, (u32)size);
            m.memory().write<u32>(a[2] + 0x10, 0x1000);
            m.memory().write<u32>(a[2] + 0x14, m.protectOfGuest(base));
            m.memory().write<u32>(a[2] + 0x18, 0x20000);
            return 0x1C;
        });

    add("CreateFileMappingA",
        {{"hFile", ArgKind::Handle}, {"lpFileMappingAttributes", ArgKind::Pointer},
         {"flProtect", ArgKind::Hex}, {"dwMaximumSizeHigh", ArgKind::Hex},
         {"dwMaximumSizeLow", ArgKind::Hex}, {"lpName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::vector<u8> data;
            std::string path;
            if (a[0] && a[0] != INVALID_HANDLE_VALUE) {
                HandleInfo* fh = getFileHandle(m, a[0]);
                if (!fh) { setLastError(m, ERROR_INVALID_HANDLE); return 0; }
                auto d = m.env().readFile(fh->path);
                if (d) data = *d;
                path = fh->path;
            }
            u64 size = ((u64)(u32)a[3] << 32) | (u32)a[4];
            if (size < data.size()) size = data.size();
            if (size == 0) size = PAGE_SIZE;
            u64 base = m.allocGuest(size, false);
            if (!base) { setLastError(m, ERROR_NOT_ENOUGH_MEMORY); return 0; }
            if (!data.empty()) m.memory().write(base, data.data(), data.size());
            HandleInfo h;
            h.type = HandleInfo::Section;
            h.value = base;
            h.pos = size;
            h.desc = path.empty() ? "file mapping" : "file mapping " + path;
            return m.env().allocHandle(h);
        });
    add("CreateFileMappingW",
        {{"hFile", ArgKind::Handle}, {"lpFileMappingAttributes", ArgKind::Pointer},
         {"flProtect", ArgKind::Hex}, {"dwMaximumSizeHigh", ArgKind::Hex},
         {"dwMaximumSizeLow", ArgKind::Hex}, {"lpName", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            std::vector<u8> data;
            std::string path;
            if (a[0] && a[0] != INVALID_HANDLE_VALUE) {
                HandleInfo* fh = getFileHandle(m, a[0]);
                if (!fh) { setLastError(m, ERROR_INVALID_HANDLE); return 0; }
                auto d = m.env().readFile(fh->path);
                if (d) data = *d;
                path = fh->path;
            }
            u64 size = ((u64)(u32)a[3] << 32) | (u32)a[4];
            if (size < data.size()) size = data.size();
            if (size == 0) size = PAGE_SIZE;
            u64 base = m.allocGuest(size, false);
            if (!base) { setLastError(m, ERROR_NOT_ENOUGH_MEMORY); return 0; }
            if (!data.empty()) m.memory().write(base, data.data(), data.size());
            HandleInfo h;
            h.type = HandleInfo::Section;
            h.value = base;
            h.pos = size;
            h.desc = path.empty() ? "file mapping" : "file mapping " + path;
            return m.env().allocHandle(h);
        });
    add("MapViewOfFile",
        {{"hFileMappingObject", ArgKind::Handle}, {"dwDesiredAccess", ArgKind::AccessMask},
         {"dwFileOffsetHigh", ArgKind::Hex}, {"dwFileOffsetLow", ArgKind::Hex},
         {"dwNumberOfBytesToMap", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h || h->type != HandleInfo::Section) { setLastError(m, ERROR_INVALID_HANDLE); return 0; }
            u64 offset = ((u64)(u32)a[2] << 32) | (u32)a[3];
            u64 size = a[4] ? a[4] : (h->pos > offset ? h->pos - offset : 0);
            if (!size) size = PAGE_SIZE;
            u64 base = m.allocGuest(size, false);
            if (!base) { setLastError(m, ERROR_NOT_ENOUGH_MEMORY); return 0; }
            if (h->value && offset < h->pos) {
                u64 copy = std::min(size, h->pos - offset);
                std::vector<u8> tmp((size_t)copy);
                if (m.memory().read(h->value + offset, tmp.data(), tmp.size()))
                    m.memory().write(base, tmp.data(), tmp.size());
            }
            return base;
        });
    add("MapViewOfFileEx",
        {{"hFileMappingObject", ArgKind::Handle}, {"dwDesiredAccess", ArgKind::AccessMask},
         {"dwFileOffsetHigh", ArgKind::Hex}, {"dwFileOffsetLow", ArgKind::Hex},
         {"dwNumberOfBytesToMap", ArgKind::SizeArg}, {"lpBaseAddress", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h || h->type != HandleInfo::Section) return 0;
            u64 offset = ((u64)(u32)a[2] << 32) | (u32)a[3];
            u64 size = a[4] ? a[4] : (h->pos > offset ? h->pos - offset : PAGE_SIZE);
            u64 base = a[5] ? m.allocGuestAt(a[5], size, false) : m.allocGuest(size, false);
            if (!base) return 0;
            if (h->value && offset < h->pos) {
                u64 copy = std::min(size, h->pos - offset);
                std::vector<u8> tmp((size_t)copy);
                if (m.memory().read(h->value + offset, tmp.data(), tmp.size()))
                    m.memory().write(base, tmp.data(), tmp.size());
            }
            return base;
        });
    add("UnmapViewOfFile", {{"lpBaseAddress", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            m.freeGuest(a[0]);
            return 1;
        }, true);
    add("FlushViewOfFile", {{"lpBaseAddress", ArgKind::Pointer},
                            {"dwNumberOfBytesToFlush", ArgKind::SizeArg}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("CreateRemoteThread",
        {{"hProcess", ArgKind::Handle}, {"lpThreadAttributes", ArgKind::Pointer},
         {"dwStackSize", ArgKind::SizeArg}, {"lpStartAddress", ArgKind::Pointer},
         {"lpParameter", ArgKind::Pointer}, {"dwCreationFlags", ArgKind::Hex},
         {"lpThreadId", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 tid = 0;
            u64 h = m.createGuestThread(a[3], a[4], a[2], tid, false);
            if (a[6]) writeVal<u32>(m, a[6], tid);
            return h;
        });
    add("QueueUserAPC",
        {{"pfnAPC", ArgKind::Pointer}, {"hThread", ArgKind::Handle},
         {"dwData", ArgKind::SizeArg}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("GetProcessHeap", {}, [](Machine& m, const u64*) -> u64 {
        return processHeap(m);
    });
    add("HeapCreate", {{"flOptions", ArgKind::Hex}, {"dwInitialSize", ArgKind::SizeArg},
                       {"dwMaximumSize", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Heap;
            h.desc = "heap";
            h.access = (u32)std::min<u64>(a[2] ? a[2] : 0x1000000, 0x40000000);
            return m.env().allocHandle(h);
        });
    add("HeapAlloc", {{"hHeap", ArgKind::Handle}, {"dwFlags", ArgKind::Hex},
                      {"dwBytes", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            return heapAllocCommon(m, a[0], a[2]);
        });
    add("HeapReAlloc", {{"hHeap", ArgKind::Handle}, {"dwFlags", ArgKind::Hex},
                        {"lpMem", ArgKind::Pointer}, {"dwBytes", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[3] > 64 * 1024 * 1024) return 0;
            u64 p = heapAllocCommon(m, a[0], a[3]);
            if (p && a[2]) {
                std::vector<u8> tmp(a[3]);
                m.memory().read(a[2], tmp.data(), tmp.size());
                m.memory().write(p, tmp.data(), tmp.size());
            }
            return p;
        });
    add("HeapFree", {{"hHeap", ArgKind::Handle}, {"dwFlags", ArgKind::Hex},
                     {"lpMem", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("HeapSize", {{"hHeap", ArgKind::Handle}, {"dwFlags", ArgKind::Hex},
                     {"lpMem", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 { return m.allocationSize(a[2]); });
    add("HeapDestroy", {{"hHeap", ArgKind::Handle}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (h && h->value) m.freeGuest(h->value);
            m.env().closeHandle(a[0]);
            return 1;
        }, true);
    add("GlobalAlloc", {{"uFlags", ArgKind::Hex}, {"dwBytes", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            return heapAllocCommon(m, processHeap(m), a[1]);
        });
    add("GlobalFree", {{"hMem", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("GlobalSize", {{"hMem", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 { return m.allocationSize(a[0]); });
    add("LocalAlloc", {{"uFlags", ArgKind::Hex}, {"uBytes", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            return heapAllocCommon(m, processHeap(m), a[1]);
        });
    add("LocalFree", {{"hMem", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("LocalSize", {{"hMem", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 { return m.allocationSize(a[0]); });

    add("OpenProcess",
        {{"dwDesiredAccess", ArgKind::AccessMask}, {"bInheritHandle", ArgKind::Bool},
         {"dwProcessId", ArgKind::Pid}},
        [](Machine& m, const u64* a) -> u64 {
            if ((u32)a[2] != m.processId()) { setLastError(m, 5); return 0; }
            HandleInfo h;
            h.type = HandleInfo::Process;
            h.pid = a[2];
            h.desc = "process " + std::to_string(a[2]);
            return m.env().allocHandle(h);
        });
    add("ReadProcessMemory",
        {{"hProcess", ArgKind::Handle}, {"lpBaseAddress", ArgKind::Pointer},
         {"lpBuffer", ArgKind::OutputBuffer, 3}, {"nSize", ArgKind::SizeArg},
         {"lpNumberOfBytesRead", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)std::min<u64>(a[3], 64 * 1024 * 1024);
            std::vector<u8> tmp(n);
            if (!m.memory().read(a[1], tmp.data(), n)) {
                setLastError(m, 299);
                return 0;
            }
            if (a[2]) m.memory().write(a[2], tmp.data(), n);
            if (a[4]) {
                if (m.is64()) writeVal<u64>(m, a[4], n);
                else writeVal<u32>(m, a[4], (u32)n);
            }
            return 1;
        }, true);
    add("WriteProcessMemory",
        {{"hProcess", ArgKind::Handle}, {"lpBaseAddress", ArgKind::Pointer},
         {"lpBuffer", ArgKind::Buffer, 3}, {"nSize", ArgKind::SizeArg},
         {"lpNumberOfBytesWritten", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)std::min<u64>(a[3], 64 * 1024 * 1024);
            std::vector<u8> tmp(n);
            if (a[2] && !m.memory().read(a[2], tmp.data(), n)) {
                setLastError(m, 299);
                return 0;
            }
            if (a[1] && !m.memory().write(a[1], tmp.data(), n)) {
                setLastError(m, 299);
                return 0;
            }
            if (a[4]) {
                if (m.is64()) writeVal<u64>(m, a[4], n);
                else writeVal<u32>(m, a[4], (u32)n);
            }
            return 1;
        }, true);

    add("GetDiskFreeSpaceExA",
        {{"lpDirectoryName", ArgKind::AnsiString}, {"lpFreeBytesAvailableToCaller", ArgKind::Pointer},
         {"lpTotalNumberOfBytes", ArgKind::Pointer}, {"lpTotalNumberOfFreeBytes", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 total = 500ull * 1024 * 1024 * 1024;
            if (a[1]) writeVal<u64>(m, a[1], total / 2);
            if (a[2]) writeVal<u64>(m, a[2], total);
            if (a[3]) writeVal<u64>(m, a[3], total / 2);
            return 1;
        }, true);
    add("GetDiskFreeSpaceExW",
        {{"lpDirectoryName", ArgKind::WideString}, {"lpFreeBytesAvailableToCaller", ArgKind::Pointer},
         {"lpTotalNumberOfBytes", ArgKind::Pointer}, {"lpTotalNumberOfFreeBytes", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 total = 500ull * 1024 * 1024 * 1024;
            if (a[1]) writeVal<u64>(m, a[1], total / 2);
            if (a[2]) writeVal<u64>(m, a[2], total);
            if (a[3]) writeVal<u64>(m, a[3], total / 2);
            return 1;
        }, true);
    add("GetDiskFreeSpaceA",
        {{"lpRootPathName", ArgKind::AnsiString}, {"lpSectorsPerCluster", ArgKind::Pointer},
         {"lpBytesPerSector", ArgKind::Pointer}, {"lpNumberOfFreeClusters", ArgKind::Pointer},
         {"lpTotalNumberOfClusters", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) writeVal<u32>(m, a[1], 8);
            if (a[2]) writeVal<u32>(m, a[2], 512);
            if (a[3]) writeVal<u32>(m, a[3], 0x3A00000);
            if (a[4]) writeVal<u32>(m, a[4], 0x7400000);
            return 1;
        }, true);
    add("GetDiskFreeSpaceW",
        {{"lpRootPathName", ArgKind::WideString}, {"lpSectorsPerCluster", ArgKind::Pointer},
         {"lpBytesPerSector", ArgKind::Pointer}, {"lpNumberOfFreeClusters", ArgKind::Pointer},
         {"lpTotalNumberOfClusters", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) writeVal<u32>(m, a[1], 8);
            if (a[2]) writeVal<u32>(m, a[2], 512);
            if (a[3]) writeVal<u32>(m, a[3], 0x3A00000);
            if (a[4]) writeVal<u32>(m, a[4], 0x7400000);
            return 1;
        }, true);
    add("GetPhysicallyInstalledSystemMemory", {{"TotalMemoryInKilobytes", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) writeVal<u64>(m, a[0], 16ull * 1024 * 1024);
            return 1;
        }, true);
    add("GetSystemInfo", {{"lpSystemInfo", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 p = a[0];
            if (!p) return 0;
            if (m.is64()) {
                m.memory().zero(p, 0x30);
                m.memory().write<u16>(p + 0x00, 9); // PROCESSOR_ARCHITECTURE_AMD64
                m.memory().write<u32>(p + 0x04, 0x1000);
                m.memory().write<u64>(p + 0x08, 0x10000);
                m.memory().write<u64>(p + 0x10, 0x00007FFFFFFEFFFFull);
                m.memory().write<u64>(p + 0x18, 0xFF);
                m.memory().write<u32>(p + 0x20, m.profile().processorCount);
                m.memory().write<u32>(p + 0x24, 8664);
                m.memory().write<u32>(p + 0x28, 0x10000);
                m.memory().write<u16>(p + 0x2C, 6);
                m.memory().write<u16>(p + 0x2E, 0x9E00);
            } else {
                m.memory().zero(p, 0x24);
                m.memory().write<u16>(p + 0x00, 0); // PROCESSOR_ARCHITECTURE_INTEL
                m.memory().write<u32>(p + 0x04, 0x1000);
                m.memory().write<u32>(p + 0x08, 0x10000);
                m.memory().write<u32>(p + 0x0C, 0x7FFEFFFF);
                m.memory().write<u32>(p + 0x10, 0xFF);
                m.memory().write<u32>(p + 0x14, m.profile().processorCount);
                m.memory().write<u32>(p + 0x18, 586);
                m.memory().write<u32>(p + 0x1C, 0x10000);
                m.memory().write<u16>(p + 0x20, 6);
                m.memory().write<u16>(p + 0x22, 0x9E00);
            }
            return 0;
        });
    add("GetNativeSystemInfo", {{"lpSystemInfo", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 p = a[0];
            if (!p) return 0;
            if (m.is64()) {
                m.memory().zero(p, 0x30);
                m.memory().write<u16>(p + 0x00, 9);
                m.memory().write<u32>(p + 0x04, 0x1000);
                m.memory().write<u64>(p + 0x08, 0x10000);
                m.memory().write<u64>(p + 0x10, 0x00007FFFFFFEFFFFull);
                m.memory().write<u64>(p + 0x18, 0xFF);
                m.memory().write<u32>(p + 0x20, m.profile().processorCount);
                m.memory().write<u32>(p + 0x24, 8664);
                m.memory().write<u32>(p + 0x28, 0x10000);
                m.memory().write<u16>(p + 0x2C, 6);
                m.memory().write<u16>(p + 0x2E, 0x9E00);
            } else {
                m.memory().zero(p, 0x24);
                m.memory().write<u16>(p + 0x00, 9); // native machine is AMD64
                m.memory().write<u32>(p + 0x04, 0x1000);
                m.memory().write<u32>(p + 0x08, 0x10000);
                m.memory().write<u32>(p + 0x0C, 0x7FFEFFFF);
                m.memory().write<u32>(p + 0x10, 0xFF);
                m.memory().write<u32>(p + 0x14, m.profile().processorCount);
                m.memory().write<u32>(p + 0x18, 8664);
                m.memory().write<u32>(p + 0x1C, 0x10000);
                m.memory().write<u16>(p + 0x20, 6);
                m.memory().write<u16>(p + 0x22, 0x9E00);
            }
            return 0;
        });
    add("GlobalMemoryStatusEx", {{"lpBuffer", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 p = a[0];
            if (!p) return 0;
            m.memory().zero(p, 64);
            m.memory().write<u32>(p + 0x00, 64);
            m.memory().write<u32>(p + 0x04, 37);
            u64 total = 16ull * 1024 * 1024 * 1024;
            m.memory().write<u64>(p + 0x08, total);
            m.memory().write<u64>(p + 0x10, total / 3 * 2);
            m.memory().write<u64>(p + 0x18, total);
            m.memory().write<u64>(p + 0x20, total / 2);
            m.memory().write<u64>(p + 0x28, 0x7FFFFFFE0000ull);
            m.memory().write<u64>(p + 0x30, 0x7FFFFFFE0000ull);
            return 1;
        }, true);
    add("GetVersion", {}, [](Machine&, const u64*) -> u64 {
        return 0x4A65000Au;
    });
    add("GetVersionExA", {{"lpVersionInformation", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 size = 0;
            if (a[0]) m.memory().read(a[0], size);
            fillVersionInfo(m, a[0], size, false);
            return 1;
        }, true);
    add("GetVersionExW", {{"lpVersionInformation", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 size = 0;
            if (a[0]) m.memory().read(a[0], size);
            fillVersionInfo(m, a[0], size, true);
            return 1;
        }, true);
    add("IsProcessorFeaturePresent", {{"ProcessorFeature", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("IsWow64Process", {{"hProcess", ArgKind::Handle}, {"Wow64Process", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) writeVal<u32>(m, a[1], 0);
            return 1;
        }, true);
    add("GetACP", {}, [](Machine&, const u64*) -> u64 { return 1252; });
    add("GetOEMCP", {}, [](Machine&, const u64*) -> u64 { return 437; });
    add("GetSystemDefaultLangID", {}, [](Machine&, const u64*) -> u64 { return 0x0409; });
    add("GetUserDefaultLangID", {}, [](Machine&, const u64*) -> u64 { return 0x0409; });
    add("GetThreadLocale", {}, [](Machine&, const u64*) -> u64 { return 0x0409; });
    add("GetSystemDefaultLCID", {}, [](Machine&, const u64*) -> u64 { return 0x0409; });
    add("GetUserDefaultLCID", {}, [](Machine&, const u64*) -> u64 { return 0x0409; });

    add("GetVolumeInformationA",
        {{"lpRootPathName", ArgKind::AnsiString}, {"lpVolumeNameBuffer", ArgKind::OutputAnsi},
         {"nVolumeNameSize", ArgKind::Decimal}, {"lpVolumeSerialNumber", ArgKind::Pointer},
         {"lpMaximumComponentLength", ArgKind::Pointer}, {"lpFileSystemFlags", ArgKind::Pointer},
         {"lpFileSystemNameBuffer", ArgKind::OutputAnsi}, {"nFileSystemNameSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            write_ansi_string(m, a[1], "Windows", (size_t)a[2]);
            if (a[3]) writeVal<u32>(m, a[3], (u32)m.profile().volumeSerial);
            if (a[4]) writeVal<u32>(m, a[4], 255);
            if (a[5]) writeVal<u32>(m, a[5], 0);
            write_ansi_string(m, a[6], "NTFS", (size_t)a[7]);
            return 1;
        }, true);
    add("GetVolumeInformationW",
        {{"lpRootPathName", ArgKind::WideString}, {"lpVolumeNameBuffer", ArgKind::OutputWide},
         {"nVolumeNameSize", ArgKind::Decimal}, {"lpVolumeSerialNumber", ArgKind::Pointer},
         {"lpMaximumComponentLength", ArgKind::Pointer}, {"lpFileSystemFlags", ArgKind::Pointer},
         {"lpFileSystemNameBuffer", ArgKind::OutputWide}, {"nFileSystemNameSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            write_wide_string(m, a[1], "Windows", (size_t)a[2]);
            if (a[3]) writeVal<u32>(m, a[3], (u32)m.profile().volumeSerial);
            if (a[4]) writeVal<u32>(m, a[4], 255);
            if (a[5]) writeVal<u32>(m, a[5], 0);
            write_wide_string(m, a[6], "NTFS", (size_t)a[7]);
            return 1;
        }, true);
    add("GetDriveTypeA", {{"lpRootPathName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p = ansiArg(m, a[0]);
            if (p.size() >= 2 && (p[0] == 'C' || p[0] == 'c')) return 3;
            return 3;
        });
    add("GetDriveTypeW", {{"lpRootPathName", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p = wideArg(m, a[0]);
            if (p.size() >= 2 && (p[0] == 'C' || p[0] == 'c')) return 3;
            return 3;
        });
    add("GetLogicalDrives", {}, [](Machine&, const u64*) -> u64 { return 0x4; });
    add("GetLogicalDriveStringsA", {{"nBufferLength", ArgKind::Decimal},
                                    {"lpBuffer", ArgKind::OutputAnsi}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) {
                write_ansi_string(m, a[1], "C:\\", (size_t)a[0]);
                m.memory().write<u8>(a[1] + 4, 0);
            }
            return 5;
        });

    add("GetStartupInfoA", {{"lpStartupInfo", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) {
                m.memory().zero(a[0], 104);
                m.memory().write<u32>(a[0], 104);
            }
            return 0;
        });
    add("GetStartupInfoW", {{"lpStartupInfo", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) {
                m.memory().zero(a[0], 104);
                m.memory().write<u32>(a[0], 104);
            }
            return 0;
        });
    add("GetStdHandle", {{"nStdHandle", ArgKind::Decimal}},
        [](Machine&, const u64* a) -> u64 {
            u64 n = a[0];
            if (n == 0xFFFFFFF6ull) return 0x200;
            if (n == 0xFFFFFFF5ull) return 0x204;
            if (n == 0xFFFFFFF4ull) return 0x208;
            return 0x200;
        });
    add("SetStdHandle", {{"nStdHandle", ArgKind::Decimal}, {"hHandle", ArgKind::Handle}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("WriteConsoleA",
        {{"hConsoleOutput", ArgKind::Handle}, {"lpBuffer", ArgKind::Buffer},
         {"nNumberOfCharsToWrite", ArgKind::Decimal}, {"lpNumberOfCharsWritten", ArgKind::Pointer},
         {"lpReserved", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[3]) writeVal<u32>(m, a[3], (u32)a[2]);
            return 1;
        }, true);
    add("WriteConsoleW",
        {{"hConsoleOutput", ArgKind::Handle}, {"lpBuffer", ArgKind::Buffer},
         {"nNumberOfCharsToWrite", ArgKind::Decimal}, {"lpNumberOfCharsWritten", ArgKind::Pointer},
         {"lpReserved", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[3]) writeVal<u32>(m, a[3], (u32)a[2]);
            return 1;
        }, true);
    add("ReadConsoleA",
        {{"hConsoleInput", ArgKind::Handle}, {"lpBuffer", ArgKind::Pointer},
         {"nNumberOfCharsToRead", ArgKind::Decimal}, {"lpNumberOfCharsRead", ArgKind::Pointer},
         {"pInputControl", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[3]) writeVal<u32>(m, a[3], 0);
            return 1;
        }, true);
    add("SetHandleInformation",
        {{"hObject", ArgKind::Handle}, {"dwMask", ArgKind::Hex}, {"dwFlags", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);

    add("CreateToolhelp32Snapshot",
        {{"dwFlags", ArgKind::Hex}, {"th32ProcessID", ArgKind::Pid}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Find;
            h.desc = "toolhelp snapshot";
            if (a[0] & 0x2) { // processes
                h.findList = {
                    pathBasename(m.imagePath()) + "|" + std::to_string(m.processId()),
                    "system idle|0", "System|4", "smss.exe|392", "csrss.exe|524",
                    "wininit.exe|612", "services.exe|696", "lsass.exe|708",
                    "svchost.exe|880", "explorer.exe|3124", "dwm.exe|1048",
                    "RuntimeBroker.exe|4020", "svchost.exe|1444",
                    "svchost.exe|2196", "Schost.exe|3120",
                };
            } else if (a[0] & 0x8) { // modules
                h.findList = {
                    "sample.exe|0|0xC00000", "ntdll.dll|0|0x1E0000",
                    "KERNEL32.DLL|0|0xB0000", "KERNELBASE.dll|0|0x2C0000",
                    "USER32.dll|0|0x1A0000", "ADVAPI32.dll|0|0xA0000",
                    "WS2_32.dll|0|0x60000", "msvcrt.dll|0|0x9E000",
                };
            } else if (a[0] & 0x4) { // threads
                h.findList = {std::to_string(m.processId()) + "|" + std::to_string(m.currentThreadId()) + "|0"};
            }
            return m.env().allocHandle(h);
        });
    add("Process32First", {{"hSnapshot", ArgKind::Handle}, {"lppe", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h || h->findList.empty()) return 0;
            h->findIndex = 0;
            std::string item = h->findList[0];
            size_t bar = item.find('|');
            std::string name = item.substr(0, bar);
            u32 pid = (u32)std::stoul(item.substr(bar + 1));
            u64 p = a[1];
            m.memory().zero(p, 0x130);
            m.memory().write<u32>(p, 0x130);
            m.memory().write<u32>(p + 0x08, pid);
            m.memory().write<u32>(p + 0x1C, 3);
            m.memory().write<u32>(p + 0x20, 4);
            m.memory().write<u32>(p + 0x24, 8);
            write_ansi_string(m, p + 0x2C, name, 260);
            return 1;
        }, true);
    add("Process32Next", {{"hSnapshot", ArgKind::Handle}, {"lppe", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h) return 0;
            h->findIndex++;
            if (h->findIndex >= h->findList.size()) return 0;
            std::string item = h->findList[h->findIndex];
            size_t bar = item.find('|');
            std::string name = item.substr(0, bar);
            u32 pid = (u32)std::stoul(item.substr(bar + 1));
            u64 p = a[1];
            m.memory().zero(p, 0x130);
            m.memory().write<u32>(p, 0x130);
            m.memory().write<u32>(p + 0x08, pid);
            m.memory().write<u32>(p + 0x1C, 3);
            m.memory().write<u32>(p + 0x20, 4);
            m.memory().write<u32>(p + 0x24, 8);
            write_ansi_string(m, p + 0x2C, name, 260);
            return 1;
        }, true);
    add("Thread32First", {{"hSnapshot", ArgKind::Handle}, {"lpte", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h) return 0;
            h->findIndex = 0;
            u64 p = a[1];
            m.memory().zero(p, 28);
            m.memory().write<u32>(p, 28);
            m.memory().write<u32>(p + 0x08, m.currentThreadId());
            m.memory().write<u32>(p + 0x0C, m.processId());
            return 1;
        }, true);
    add("Thread32Next", {{"hSnapshot", ArgKind::Handle}, {"lpte", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("Module32First", {{"hSnapshot", ArgKind::Handle}, {"lpme", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h) return 0;
            h->findIndex = 0;
            u64 p = a[1];
            m.memory().zero(p, 568);
            m.memory().write<u32>(p, 568);
            m.memory().write<u32>(p + 0x08, m.processId());
            m.memory().write<u64>(p + 0x18, m.imageBase());
            m.memory().write<u32>(p + 0x20, (u32)m.image().sizeOfImage);
            m.memory().write<u64>(p + 0x28, m.imageBase());
            write_ansi_string(m, p + 0x30, pathBasename(m.imagePath()), 256);
            return 1;
        }, true);
    add("Module32Next", {{"hSnapshot", ArgKind::Handle}, {"lpme", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("GetProcessId", {{"hProcess", ArgKind::Handle}},
        [](Machine& m, const u64*) -> u64 { return m.processId(); });
    add("GetThreadId", {{"hThread", ArgKind::Handle}},
        [](Machine& m, const u64*) -> u64 { return m.currentThreadId(); });
    add("ProcessIdToSessionId",
        {{"dwProcessId", ArgKind::Pid}, {"pSessionId", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) writeVal<u32>(m, a[1], 1);
            return 1;
        }, true);
    add("WTSGetActiveConsoleSessionId", {}, [](Machine&, const u64*) -> u64 { return 1; });
    add("GetPriorityClass", {{"hProcess", ArgKind::Handle}},
        [](Machine&, const u64*) -> u64 { return 0x20; });
    add("SetPriorityClass", {{"hProcess", ArgKind::Handle}, {"dwPriorityClass", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("SetErrorMode", {{"uMode", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("GetSystemDEPPolicy", {}, [](Machine&, const u64*) -> u64 { return 1; });
    add("SetProcessDEPPolicy", {{"dwFlags", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("AreFileApisANSI", {}, [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("GetDateFormatA",
        {{"Locale", ArgKind::Hex}, {"dwFlags", ArgKind::Hex}, {"lpDate", ArgKind::Pointer},
         {"lpFormat", ArgKind::AnsiString}, {"lpDateStr", ArgKind::OutputAnsi},
         {"cchDate", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            write_ansi_string(m, a[4], "12/04/2026", (size_t)a[5]);
            return 10;
        });
    add("lstrlenA", {{"lpString", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 { return ansiArg(m, a[0]).size(); });
    add("lstrlenW", {{"lpString", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 { return utf8_to_utf16(wideArg(m, a[0])).size(); });
    add("lstrcpyA", {{"lpString1", ArgKind::OutputAnsi}, {"lpString2", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = ansiArg(m, a[1]);
            write_ansi_string(m, a[0], s, s.size() + 1);
            return a[0];
        });
    add("lstrcpyW", {{"lpString1", ArgKind::OutputWide}, {"lpString2", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = wideArg(m, a[1]);
            write_wide_string(m, a[0], s, s.size() + 1);
            return a[0];
        });
    add("lstrcatA", {{"lpString1", ArgKind::OutputAnsi}, {"lpString2", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = ansiArg(m, a[0]) + ansiArg(m, a[1]);
            write_ansi_string(m, a[0], s, s.size() + 1);
            return a[0];
        });
    add("lstrcpynA",
        {{"lpString1", ArgKind::OutputAnsi}, {"lpString2", ArgKind::AnsiString},
         {"iMaxLength", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = ansiArg(m, a[1]);
            write_ansi_string(m, a[0], s, (size_t)a[2]);
            return a[0];
        });
    add("lstrcpynW",
        {{"lpString1", ArgKind::OutputWide}, {"lpString2", ArgKind::WideString},
         {"iMaxLength", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            if (!a[0]) return 0;
            size_t cap = (size_t)(u32)a[2];
            if (!cap) return a[0];
            std::string s = a[1] ? wideArg(m, a[1]) : std::string();
            write_wide_string(m, a[0], s, cap);
            return a[0];
        });
    add("MultiByteToWideChar",
        {{"CodePage", ArgKind::Decimal}, {"dwFlags", ArgKind::Hex},
         {"lpMultiByteStr", ArgKind::AnsiString}, {"cbMultiByte", ArgKind::Decimal},
         {"lpWideCharStr", ArgKind::OutputWide}, {"cchWideChar", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s;
            if (a[3] == 0xFFFFFFFFull) s = ansiArg(m, a[2]);
            else {
                if (a[3] > 16 * 1024 * 1024) return 0;
                s.resize((size_t)a[3]);
                if (a[3]) m.memory().read(a[2], s.data(), (size_t)a[3]);
            }
            std::wstring w = utf8_to_utf16(s);
            if (!a[4]) return w.size() + 1;
            write_wide_string(m, a[4], s, (size_t)a[5]);
            return w.size();
        });
    add("WideCharToMultiByte",
        {{"CodePage", ArgKind::Decimal}, {"dwFlags", ArgKind::Hex},
         {"lpWideCharStr", ArgKind::WideString}, {"cchWideChar", ArgKind::Decimal},
         {"lpMultiByteStr", ArgKind::OutputAnsi}, {"cbMultiByte", ArgKind::Decimal},
         {"lpDefaultChar", ArgKind::Pointer}, {"lpUsedDefaultChar", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = wideArg(m, a[2], a[3] == 0xFFFFFFFFull ? 4096 : (size_t)a[3]);
            if (!a[4]) return s.size() + 1;
            write_ansi_string(m, a[4], s, (size_t)a[5]);
            return s.size();
        });
    add("GetFileType", {{"hFile", ArgKind::Handle}},
        [](Machine&, const u64*) -> u64 { return 1; });
    add("GetConsoleMode", {{"hConsoleHandle", ArgKind::Handle}, {"lpMode", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) writeVal<u32>(m, a[1], 3);
            return 1;
        }, true);
    add("SetConsoleMode", {{"hConsoleHandle", ArgKind::Handle}, {"dwMode", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("Beep", {{"dwFreq", ArgKind::Decimal}, {"dwDuration", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("FreeConsole", {}, [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("AllocConsole", {}, [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("SetThreadExecutionState", {{"esFlags", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 0x80000000; });
    add("GetLastInputInfo", {{"plii", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) {
                writeVal<u32>(m, a[0], 12);
                writeVal<u32>(m, a[0] + 4, (u32)m.tickCountMs());
            }
            return 1;
        }, true);

    add("TlsAlloc", {}, [](Machine& m, const u64*) -> u64 {
        for (size_t i = 0; i < 64; i++) {
            if (!m.tlsGet(i)) return i;
        }
        return 0;
    });
    add("TlsFree", {{"dwTlsIndex", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 { m.tlsSet((size_t)a[0], 0); return 1; }, true);
    add("TlsGetValue", {{"dwTlsIndex", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 { return m.tlsGet((size_t)a[0]); });
    add("TlsSetValue", {{"dwTlsIndex", ArgKind::Decimal}, {"lpTlsValue", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 { m.tlsSet((size_t)a[0], a[1]); return 1; }, true);
    add("FlsAlloc", {{"lpCallback", ArgKind::Pointer}},
        [](Machine& m, const u64*) -> u64 {
            for (size_t i = 0; i < 64; i++)
                if (!m.tlsGet(i)) return i;
            return 0;
        });
    add("FlsFree", {{"dwFlsIndex", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 { m.tlsSet((size_t)a[0], 0); return 1; }, true);
    add("FlsGetValue", {{"dwFlsIndex", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 { return m.tlsGet((size_t)a[0]); });
    add("FlsSetValue", {{"dwFlsIndex", ArgKind::Decimal}, {"lpFlsData", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 { m.tlsSet((size_t)a[0], a[1]); return 1; }, true);
    // Undocumented fast-path exports resolved dynamically by newer CRTs.
    add("FlsGetValue2", {{"dwFlsIndex", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 { return m.tlsGet((size_t)a[0]); });
    add("FlsSetValue2", {{"dwFlsIndex", ArgKind::Decimal}, {"lpFlsData", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 { m.tlsSet((size_t)a[0], a[1]); return 1; }, true);

    add("InterlockedIncrement", {{"Addend", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 v = 0;
            m.memory().read(a[0], v);
            v++;
            m.memory().write(a[0], v);
            return v;
        });
    add("InterlockedDecrement", {{"Addend", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 v = 0;
            m.memory().read(a[0], v);
            v--;
            m.memory().write(a[0], v);
            return v;
        });
    add("InterlockedExchange", {{"Target", ArgKind::Pointer}, {"Value", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            u32 old = 0;
            m.memory().read(a[0], old);
            m.memory().write<u32>(a[0], (u32)a[1]);
            return old;
        });
    add("InterlockedCompareExchange",
        {{"Destination", ArgKind::Pointer}, {"ExChange", ArgKind::Decimal},
         {"Comperand", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            u32 old = 0;
            m.memory().read(a[0], old);
            if (old == (u32)a[2]) m.memory().write<u32>(a[0], (u32)a[1]);
            return old;
        });

    add("GetFileAttributesExA",
        {{"lpFileName", ArgKind::AnsiString}, {"fInfoLevelId", ArgKind::Decimal},
         {"lpFileInformation", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p = ansiArg(m, a[0]);
            if (!m.env().fileExists(p)) { setLastError(m, ERROR_FILE_NOT_FOUND); return 0; }
            u64 ptr = a[2];
            m.memory().zero(ptr, 64);
            u32 attr = m.env().isDirectory(p) ? 0x10 : 0x80;
            m.memory().write<u32>(ptr + 0x00, attr);
            m.memory().write<u64>(ptr + 0x20, m.env().fileSize(p));
            return 1;
        }, true);
    add("GetFileAttributesExW",
        {{"lpFileName", ArgKind::WideString}, {"fInfoLevelId", ArgKind::Decimal},
         {"lpFileInformation", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p = wideArg(m, a[0]);
            if (!m.env().fileExists(p)) { setLastError(m, ERROR_FILE_NOT_FOUND); return 0; }
            u64 ptr = a[2];
            m.memory().zero(ptr, 64);
            u32 attr = m.env().isDirectory(p) ? 0x10 : 0x80;
            m.memory().write<u32>(ptr + 0x00, attr);
            m.memory().write<u64>(ptr + 0x20, m.env().fileSize(p));
            return 1;
        }, true);
    add("LockFile", {{"hFile", ArgKind::Handle}, {"dwFileOffsetLow", ArgKind::Hex},
                     {"dwFileOffsetHigh", ArgKind::Hex}, {"nNumberOfBytesToLockLow", ArgKind::Hex},
                     {"nNumberOfBytesToLockHigh", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);

    add("CreateSemaphoreA",
        {{"lpSemaphoreAttributes", ArgKind::Pointer}, {"lInitialCount", ArgKind::Decimal},
         {"lMaximumCount", ArgKind::Decimal}, {"lpName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Event;
            h.signalled = true;
            h.value = a[1];
            h.desc = a[3] ? ansiArg(m, a[3]) : "semaphore";
            return m.env().allocHandle(h);
        });
    add("CreateSemaphoreW",
        {{"lpSemaphoreAttributes", ArgKind::Pointer}, {"lInitialCount", ArgKind::Decimal},
         {"lMaximumCount", ArgKind::Decimal}, {"lpName", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Event;
            h.signalled = true;
            h.value = a[1];
            h.desc = a[3] ? wideArg(m, a[3]) : "semaphore";
            return m.env().allocHandle(h);
        });
    add("ReleaseSemaphore",
        {{"hSemaphore", ArgKind::Handle}, {"lReleaseCount", ArgKind::Decimal},
         {"lpPreviousCount", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[2]) writeVal<u32>(m, a[2], 1);
            return 1;
        }, true);

    // Registry and token APIs live in advapi32 but kernel32 forwards several.
    add("GetComputerNameExA", {{"NameType", ArgKind::Hex}, {"lpBuffer", ArgKind::OutputAnsi},
                               {"nSize", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string n = m.profile().computerName;
            u32 size = 0;
            if (a[2]) m.memory().read(a[2], size);
            write_ansi_string(m, a[1], n, size);
            if (a[2]) writeVal<u32>(m, a[2], (u32)n.size() + 1);
            return 1;
        }, true);
}

void register_ntdll_anon(ApiRegistry& r)
{
    auto add = [&](const char* name, std::vector<ApiParam> params, ApiHandler fn) {
        r.add({"ntdll.dll", name, std::move(params), std::move(fn), true, false});
    };

    add("NtQueryInformationProcess",
        {{"ProcessHandle", ArgKind::Handle}, {"ProcessInformationClass", ArgKind::Hex},
         {"ProcessInformation", ArgKind::Pointer}, {"ProcessInformationLength", ArgKind::SizeArg},
         {"ReturnLength", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            u32 cls = (u32)a[1];
            u64 out = a[2];
            u32 len = (u32)a[3];
            u32 needed = 0;
            switch (cls) {
            case 0: { // ProcessBasicInformation
                if (m.is64()) {
                    needed = 0x30;
                    if (len < needed) { if (a[4]) writeVal<u32>(m, a[4], needed); return STATUS_INFO_LENGTH_MISMATCH; }
                    m.memory().zero(out, needed);
                    writeVal<u64>(m, out + 0x08, m.peb());
                    writeVal<u64>(m, out + 0x18, 1);
                    writeVal<u64>(m, out + 0x20, m.processId());
                    writeVal<u64>(m, out + 0x28, 4);
                } else {
                    needed = 0x18;
                    if (len < needed) { if (a[4]) writeVal<u32>(m, a[4], needed); return STATUS_INFO_LENGTH_MISMATCH; }
                    m.memory().zero(out, needed);
                    writeVal<u32>(m, out + 0x04, (u32)m.peb());
                    writeVal<u32>(m, out + 0x08, 1);
                    writeVal<u32>(m, out + 0x0C, 8);
                    writeVal<u32>(m, out + 0x10, m.processId());
                    writeVal<u32>(m, out + 0x14, 4);
                }
                break;
            }
            case 7: // ProcessDebugPort
                needed = 8;
                if (len < 8) return STATUS_INFO_LENGTH_MISMATCH;
                writeVal<u64>(m, out, 0);
                break;
            case 0x1E: // ProcessDebugObjectHandle
                if (a[4]) writeVal<u32>(m, a[4], 8);
                if (len >= 8) writeVal<u64>(m, out, 0);
                return STATUS_PORT_NOT_SET;
            case 0x1F: // ProcessDebugFlags
                needed = 4;
                if (len < 4) return STATUS_INFO_LENGTH_MISMATCH;
                writeVal<u32>(m, out, 1);
                break;
            case 0x24: // ProcessHandleTracing
                return STATUS_NOT_IMPLEMENTED;
            default:
                needed = std::min<u32>(len, 8);
                m.memory().zero(out, len);
                break;
            }
            if (a[4]) writeVal<u32>(m, a[4], needed);
            return STATUS_SUCCESS;
        });
    add("NtSetInformationProcess",
        {{"ProcessHandle", ArgKind::Handle}, {"ProcessInformationClass", ArgKind::Hex},
         {"ProcessInformation", ArgKind::Pointer}, {"ProcessInformationLength", ArgKind::SizeArg}},
        [](Machine&, const u64*) -> u64 { return STATUS_SUCCESS; });
    add("NtQueryInformationThread",
        {{"ThreadHandle", ArgKind::Handle}, {"ThreadInformationClass", ArgKind::Hex},
         {"ThreadInformation", ArgKind::Pointer}, {"ThreadInformationLength", ArgKind::SizeArg},
         {"ReturnLength", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            u32 cls = (u32)a[1];
            u64 out = a[2];
            u32 len = (u32)a[3];
            if (cls == 0) {
                if (m.is64()) {
                    if (len < 0x30) return STATUS_INFO_LENGTH_MISMATCH;
                    m.memory().zero(out, 0x30);
                    writeVal<u64>(m, out + 0x08, m.teb());
                    writeVal<u32>(m, out + 0x10, m.processId());
                    writeVal<u32>(m, out + 0x14, m.currentThreadId());
                    writeVal<u64>(m, out + 0x20, 0xFFF);
                    writeVal<u32>(m, out + 0x28, 8);
                    writeVal<u32>(m, out + 0x2C, 8);
                } else {
                    if (len < 0x1C) return STATUS_INFO_LENGTH_MISMATCH;
                    m.memory().zero(out, 0x1C);
                    writeVal<u32>(m, out + 0x04, (u32)m.teb());
                    writeVal<u32>(m, out + 0x08, m.processId());
                    writeVal<u32>(m, out + 0x0C, m.currentThreadId());
                    writeVal<u32>(m, out + 0x10, 0xFFF);
                    writeVal<u32>(m, out + 0x14, 8);
                    writeVal<u32>(m, out + 0x18, 8);
                }
            } else if (cls == 9) {
                const u32 need = m.is64() ? 8u : 4u;
                if (len < need) return STATUS_INFO_LENGTH_MISMATCH;
                if (m.is64()) writeVal<u64>(m, out, m.cpu().r.rip);
                else writeVal<u32>(m, out, (u32)m.cpu().r.rip);
            } else {
                if (len >= 4) writeVal<u32>(m, out, 0);
            }
            if (a[4]) writeVal<u32>(m, a[4], len >= (m.is64() ? 0x30u : 0x1Cu)
                                                 ? (m.is64() ? 0x30u : 0x1Cu) : 4u);
            return STATUS_SUCCESS;
        });
    add("NtSetInformationThread",
        {{"ThreadHandle", ArgKind::Handle}, {"ThreadInformationClass", ArgKind::Hex},
         {"ThreadInformation", ArgKind::Pointer}, {"ThreadInformationLength", ArgKind::SizeArg}},
        [](Machine&, const u64*) -> u64 { return STATUS_SUCCESS; });
    add("NtAllocateVirtualMemory",
        {{"ProcessHandle", ArgKind::Handle}, {"BaseAddress", ArgKind::Pointer},
         {"ZeroBits", ArgKind::SizeArg}, {"RegionSize", ArgKind::Pointer},
         {"AllocationType", ArgKind::Hex}, {"Protect", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            u64 desired = 0, size = 0;
            if (m.is64()) {
                if (a[1]) m.memory().read(a[1], desired);
                if (a[3]) m.memory().read(a[3], size);
            } else {
                u32 d32 = 0, s32 = 0;
                if (a[1]) m.memory().read(a[1], d32);
                if (a[3]) m.memory().read(a[3], s32);
                desired = d32;
                size = s32;
            }
            if (!size) return STATUS_INVALID_PARAMETER;
            if (size > 0x40000000ull) return STATUS_INVALID_PARAMETER;
            u64 addr = desired ? m.allocGuestAt(desired, size, false)
                               : m.allocGuest(size, false);
            if (!addr) return 0xC0000017; // STATUS_NO_MEMORY
            m.protectGuest(addr, size, (u32)a[5]);
            m.memory().zero(addr, (size_t)size);
            if (m.is64()) {
                if (a[1]) writeVal<u64>(m, a[1], addr);
                if (a[3]) writeVal<u64>(m, a[3], (size + 0xFFF) & ~0xFFFull);
            } else {
                if (a[1]) writeVal<u32>(m, a[1], (u32)addr);
                if (a[3]) writeVal<u32>(m, a[3], (u32)((size + 0xFFF) & ~0xFFFull));
            }
            return STATUS_SUCCESS;
        });
    add("NtFreeVirtualMemory",
        {{"ProcessHandle", ArgKind::Handle}, {"BaseAddress", ArgKind::Pointer},
         {"RegionSize", ArgKind::Pointer}, {"FreeType", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            u64 base = 0;
            if (a[1]) {
                if (m.is64()) m.memory().read(a[1], base);
                else { u32 v = 0; m.memory().read(a[1], v); base = v; }
            }
            if (a[3] & 0x8000) m.freeGuest(base);
            return STATUS_SUCCESS;
        });
    add("NtProtectVirtualMemory",
        {{"ProcessHandle", ArgKind::Handle}, {"BaseAddress", ArgKind::Pointer},
         {"RegionSize", ArgKind::Pointer}, {"NewProtect", ArgKind::Hex},
         {"OldProtect", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 base = 0, size = 0;
            if (m.is64()) {
                if (a[1]) m.memory().read(a[1], base);
                if (a[2]) m.memory().read(a[2], size);
            } else {
                u32 b32 = 0, s32 = 0;
                if (a[1]) m.memory().read(a[1], b32);
                if (a[2]) m.memory().read(a[2], s32);
                base = b32;
                size = s32;
            }
            if (a[4]) writeVal<u32>(m, a[4], m.protectOfGuest(base));
            m.protectGuest(base, size, (u32)a[3]);
            return STATUS_SUCCESS;
        });
    add("NtWriteVirtualMemory",
        {{"ProcessHandle", ArgKind::Handle}, {"BaseAddress", ArgKind::Pointer},
         {"Buffer", ArgKind::Pointer}, {"NumberOfBytesToWrite", ArgKind::SizeArg},
         {"NumberOfBytesWritten", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)std::min<u64>(a[3], 64 * 1024 * 1024);
            std::vector<u8> tmp(n);
            if (n && !m.memory().read(a[2], tmp.data(), n)) return STATUS_ACCESS_DENIED;
            if (n && !m.memory().write(a[1], tmp.data(), n)) return STATUS_ACCESS_DENIED;
            if (a[4]) {
                if (m.is64()) writeVal<u64>(m, a[4], n);
                else writeVal<u32>(m, a[4], (u32)n);
            }
            return STATUS_SUCCESS;
        });
    add("NtReadVirtualMemory",
        {{"ProcessHandle", ArgKind::Handle}, {"BaseAddress", ArgKind::Pointer},
         {"Buffer", ArgKind::Pointer}, {"NumberOfBytesToRead", ArgKind::SizeArg},
         {"NumberOfBytesRead", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)std::min<u64>(a[3], 64 * 1024 * 1024);
            std::vector<u8> tmp(n);
            if (n && !m.memory().read(a[1], tmp.data(), n)) return STATUS_ACCESS_DENIED;
            if (n && !m.memory().write(a[2], tmp.data(), n)) return STATUS_ACCESS_DENIED;
            if (a[4]) {
                if (m.is64()) writeVal<u64>(m, a[4], n);
                else writeVal<u32>(m, a[4], (u32)n);
            }
            return STATUS_SUCCESS;
        });
    add("NtQueryVirtualMemory",
        {{"ProcessHandle", ArgKind::Handle}, {"BaseAddress", ArgKind::Pointer},
         {"MemoryInformationClass", ArgKind::Hex}, {"MemoryInformation", ArgKind::Pointer},
         {"MemoryInformationLength", ArgKind::SizeArg}, {"ReturnLength", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            u64 addr = a[1];
            u64 base = addr & PAGE_MASK;
            u64 size = PAGE_SIZE;
            for (auto& kv : m.allocationsSnapshot())
                if (addr >= kv.first && addr < kv.first + kv.second) {
                    base = kv.first; size = kv.second; break;
                }
            u64 out = a[3];
            if (a[4] < 0x30) return STATUS_INFO_LENGTH_MISMATCH;
            m.memory().zero(out, 0x30);
            writeVal<u64>(m, out + 0x00, base);
            writeVal<u64>(m, out + 0x08, base);
            writeVal<u32>(m, out + 0x10, m.protectOfGuest(base));
            writeVal<u64>(m, out + 0x18, size);
            writeVal<u32>(m, out + 0x20, 0x1000);
            writeVal<u32>(m, out + 0x24, m.protectOfGuest(base));
            writeVal<u32>(m, out + 0x28, 0x20000);
            if (a[5]) writeVal<u64>(m, a[5], 0x30);
            return STATUS_SUCCESS;
        });
    add("NtQuerySystemTime", {{"SystemTime", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) writeVal<u64>(m, a[0], m.systemTime100ns());
            return STATUS_SUCCESS;
        });
    add("NtQueryPerformanceCounter",
        {{"PerformanceCounter", ArgKind::Pointer}, {"PerformanceFrequency", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) writeVal<u64>(m, a[0], m.qpc());
            if (a[1]) writeVal<u64>(m, a[1], m.qpcFrequency());
            return STATUS_SUCCESS;
        });
    add("NtDelayExecution",
        {{"Alertable", ArgKind::Bool}, {"DelayInterval", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 interval = 0;
            if (a[1]) m.memory().read(a[1], interval);
            s64 ms = (s64)interval / 10000;
            if (ms < 0) ms = 0;
            if (ms > 60000) ms = 60000;
            m.sleepThreadMs((u64)ms);
            return STATUS_SUCCESS;
        });
    add("NtYieldExecution", {}, [](Machine& m, const u64*) -> u64 {
        m.yield();
        return 0x103; // STATUS_PENDING
    });
    add("NtClose", {{"Handle", ArgKind::Handle}}, [](Machine& m, const u64* a) -> u64 {
        if (a[0] == ~0ull || a[0] == ~1ull) return STATUS_SUCCESS;
        if (!m.env().getHandle(a[0])) return STATUS_INVALID_HANDLE;
        m.env().closeHandle(a[0]);
        return STATUS_SUCCESS;
    });
    add("NtTerminateProcess", {{"ProcessHandle", ArgKind::Handle}, {"ExitStatus", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            m.exitProcess((u32)a[1]);
            return STATUS_SUCCESS;
        });
    add("NtTerminateThread", {{"ThreadHandle", ArgKind::Handle}, {"ExitStatus", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (h && h->type == HandleInfo::Thread) m.terminateThread((u32)h->tid, (u32)a[1]);
            return STATUS_SUCCESS;
        });
    add("NtCreateThreadEx",
        {{"ThreadHandle", ArgKind::Pointer}, {"DesiredAccess", ArgKind::AccessMask},
         {"ObjectAttributes", ArgKind::Pointer}, {"ProcessHandle", ArgKind::Handle},
         {"StartRoutine", ArgKind::Pointer}, {"Argument", ArgKind::Pointer},
         {"CreateFlags", ArgKind::Hex}, {"ZeroBits", ArgKind::SizeArg},
         {"StackSize", ArgKind::SizeArg}, {"MaximumStackSize", ArgKind::SizeArg},
         {"AttributeList", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 tid = 0;
            u64 h = m.createGuestThread(a[4], a[5], a[8], tid, false);
            if (!h) return 0xC0000017;
            if (a[0]) writeVal<u64>(m, a[0], h);
            return STATUS_SUCCESS;
        });
    add("NtGetContextThread",
        {{"ThreadHandle", ArgKind::Handle}, {"ThreadContext", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) {
                m.memory().zero(a[1], 0x4D0);
                // CONTEXT.MxCsr and segment bases are enough for most checks.
                writeVal<u32>(m, a[1] + 0x34, 0x1F80); // MxCsr
                writeVal<u64>(m, a[1] + 0x38, m.cpu().r.gsbase); // SegGs
            }
            return STATUS_SUCCESS;
        });
    add("NtSetContextThread",
        {{"ThreadHandle", ArgKind::Handle}, {"ThreadContext", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return STATUS_SUCCESS; });
    add("NtCreateDebugObject",
        {{"DebugObjectHandle", ArgKind::Pointer}, {"DesiredAccess", ArgKind::AccessMask},
         {"ObjectAttributes", ArgKind::Pointer}, {"Flags", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return STATUS_ACCESS_DENIED; });
    add("NtOpenProcess",
        {{"ProcessHandle", ArgKind::Pointer}, {"DesiredAccess", ArgKind::AccessMask},
         {"ObjectAttributes", ArgKind::Pointer}, {"ClientId", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 pid = 0;
            if (a[3]) m.memory().read(a[3], pid);
            if (pid != 0 && pid != m.processId()) return STATUS_ACCESS_DENIED;
            HandleInfo h;
            h.type = HandleInfo::Process;
            h.pid = pid ? pid : m.processId();
            h.desc = "process " + std::to_string(h.pid);
            u64 hh = m.env().allocHandle(h);
            if (a[0]) writeVal<u64>(m, a[0], hh);
            return STATUS_SUCCESS;
        });
    add("NtOpenThread",
        {{"ThreadHandle", ArgKind::Pointer}, {"DesiredAccess", ArgKind::AccessMask},
         {"ObjectAttributes", ArgKind::Pointer}, {"ClientId", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Thread;
            h.tid = m.currentThreadId();
            h.desc = "thread";
            u64 hh = m.env().allocHandle(h);
            if (a[0]) writeVal<u64>(m, a[0], hh);
            return STATUS_SUCCESS;
        });
    add("NtDuplicateObject",
        {{"SourceProcessHandle", ArgKind::Handle}, {"SourceHandle", ArgKind::Handle},
         {"TargetProcessHandle", ArgKind::Handle}, {"TargetHandle", ArgKind::Pointer},
         {"DesiredAccess", ArgKind::AccessMask}, {"HandleAttributes", ArgKind::Hex},
         {"Options", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* src = m.env().getHandle(a[1]);
            if (!src) return STATUS_INVALID_HANDLE;
            u64 hh = m.env().allocHandle(*src);
            if (a[3]) writeVal<u64>(m, a[3], hh);
            return STATUS_SUCCESS;
        });
    add("NtQueryObject",
        {{"Handle", ArgKind::Handle}, {"ObjectInformationClass", ArgKind::Hex},
         {"ObjectInformation", ArgKind::Pointer}, {"ObjectInformationLength", ArgKind::SizeArg},
         {"ReturnLength", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h && a[0] != ~0ull && a[0] != ~1ull) return STATUS_INVALID_HANDLE;
            const char* typeName = "File";
            if (h) {
                switch (h->type) {
                case HandleInfo::File: typeName = "File"; break;
                case HandleInfo::Event: typeName = "Event"; break;
                case HandleInfo::Mutex: typeName = "Mutant"; break;
                case HandleInfo::Process: typeName = "Process"; break;
                case HandleInfo::Thread: typeName = "Thread"; break;
                case HandleInfo::RegistryKey: typeName = "Key"; break;
                case HandleInfo::Socket: typeName = "File"; break;
                case HandleInfo::Token: typeName = "Token"; break;
                case HandleInfo::Section: typeName = "Section"; break;
                case HandleInfo::Heap: typeName = "Heap"; break;
                default: typeName = "File"; break;
                }
            }
            std::wstring w = utf8_to_utf16(typeName);
            u32 need = 16 + (u32)(w.size() * 2) + 2 + 0x60;
            if (a[4]) writeVal<u32>(m, a[4], need);
            if (a[3] < need) {
                if (a[4]) writeVal<u32>(m, a[4], need);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            u64 out = a[2];
            m.memory().zero(out, a[3]);
            u16 len = (u16)(w.size() * 2);
            writeVal<u16>(m, out, len);
            writeVal<u16>(m, out + 2, len + 2);
            u64 sbuf = out + 0x40;
            writeVal<u64>(m, out + 8, sbuf);
            if (!w.empty()) write_utf16_units(m.memory(), sbuf, w, w.size());
            return STATUS_SUCCESS;
        });
    add("NtQuerySystemInformation",
        {{"SystemInformationClass", ArgKind::Hex}, {"SystemInformation", ArgKind::Pointer},
         {"SystemInformationLength", ArgKind::SizeArg}, {"ReturnLength", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            u32 cls = (u32)a[0];
            u64 out = a[1];
            u32 len = (u32)a[2];
            if (cls == 0) { // SystemBasicInformation, 0x40 bytes
                if (len < 0x40) return STATUS_INFO_LENGTH_MISMATCH;
                m.memory().zero(out, 0x40);
                writeVal<u32>(m, out + 0x00, 0);
                writeVal<u32>(m, out + 0x04, 0x1000);
                writeVal<u64>(m, out + 0x18, m.profile().processorCount);
                if (a[3]) writeVal<u32>(m, a[3], 0x40);
                return STATUS_SUCCESS;
            }
            if (cls == 2) { // SystemPerformanceInformation
                u32 need = 0x138;
                if (a[3]) writeVal<u32>(m, a[3], need);
                if (len < need) return STATUS_INFO_LENGTH_MISMATCH;
                m.memory().zero(out, need);
                writeVal<u32>(m, out + 0x00, (u32)m.tickCountMs());
                return STATUS_SUCCESS;
            }
            if (cls == 5 || cls == 0x40) { // SystemProcessInformation
                // Minimal single-entry buffer. Callers that need the full
                // process list get one correctly-shaped entry.
                u32 need = 0x100;
                if (a[3]) writeVal<u32>(m, a[3], need);
                if (len < need) return STATUS_INFO_LENGTH_MISMATCH;
                m.memory().zero(out, need);
                writeVal<u32>(m, out + 0x00, 0);
                writeVal<u32>(m, out + 0x2C, m.processId());
                writeVal<u32>(m, out + 0x50, 1);
                writeVal<u32>(m, out + 0x58, 0x01D00000);
                return STATUS_SUCCESS;
            }
            if (cls == 0x0B) { // SystemModuleInformation
                u32 count = 4;
                u32 need = 4 + count * 0x128;
                if (a[3]) writeVal<u32>(m, a[3], need);
                if (len < need) return STATUS_INFO_LENGTH_MISMATCH;
                m.memory().zero(out, need);
                writeVal<u32>(m, out, count);
                struct Mod { const char* path; u64 base; u64 size; };
                Mod list[4] = {
                    {"\\SystemRoot\\System32\\ntdll.dll", m.getModuleBase("ntdll.dll"), 0x1E0000},
                    {"\\SystemRoot\\System32\\kernel32.dll", m.getModuleBase("kernel32.dll"), 0xB0000},
                    {"\\SystemRoot\\System32\\kernelbase.dll", m.getModuleBase("kernelbase.dll"), 0x2C0000},
                    {"\\??\\C:\\Users\\david\\Desktop\\sample.exe", m.imageBase(), (u64)m.image().sizeOfImage},
                };
                for (u32 i = 0; i < count; i++) {
                    u64 e = out + 4 + i * 0x128ull;
                    write_ansi_string(m, e, list[i].path, 256);
                    writeVal<u64>(m, e + 0x100, list[i].base);
                    writeVal<u32>(m, e + 0x110, (u32)list[i].size);
                    writeVal<u16>(m, e + 0x114, 0x400);
                    writeVal<u16>(m, e + 0x116, (u16)i);
                    writeVal<u16>(m, e + 0x118, (u16)i);
                    writeVal<u16>(m, e + 0x11A, 1);
                }
                return STATUS_SUCCESS;
            }
            if (cls == 0x23) { // SystemKernelDebuggerInformation
                if (len < 2) return STATUS_INFO_LENGTH_MISMATCH;
                m.memory().write<u8>(out, 0);
                m.memory().write<u8>(out + 1, 0);
                if (a[3]) writeVal<u32>(m, a[3], 2);
                return STATUS_SUCCESS;
            }
            if (cls == 0x49) { // SystemFirmwareTableInformation
                if (len < 12) return STATUS_INFO_LENGTH_MISMATCH;
                u32 provider = 0, tableId = 0, bufLen = 0;
                m.memory().read(out, provider);
                m.memory().read(out + 4, tableId);
                m.memory().read(out + 8, bufLen);
                if (provider != 0x52534D42) return STATUS_NOT_IMPLEMENTED;
                // Reuse the RSMB table builder through GetSystemFirmwareTable's
                // provider shape: header signature + length + SMBIOS bytes.
                u32 need = 0;
                (void)tableId;
                std::vector<u8> table;
                {
                    // Mirror of the kernel32 handler's table layout.
                    // Keep this minimal: 0x18 + strings for BIOS + system.
                    std::vector<u8> t;
                    auto hdr = [&](u8 type, u8 ln, u16 handle) {
                        t.push_back(type); t.push_back(ln);
                        t.push_back((u8)handle); t.push_back((u8)(handle >> 8));
                        size_t base = t.size(); t.resize(base + ln - 4, 0); return base;
                    };
                    auto strs = [&](const std::vector<std::string>& ss) {
                        for (auto& s : ss) { t.insert(t.end(), s.begin(), s.end()); t.push_back(0); }
                        t.push_back(0);
                    };
                    {
                        size_t b = hdr(0, 0x18, 0);
                        t[b + 0] = 1; t[b + 1] = 2; t[b + 6] = 3;
                        strs({"American Megatrends Inc.", "ALASKA - 1072009", "06/12/2020"});
                    }
                    {
                        size_t b = hdr(1, 0x1B, 1);
                        t[b + 0] = 1; t[b + 1] = 2; t[b + 2] = 3; t[b + 3] = 4;
                        for (int i = 0; i < 16; i++) t[b + 4 + i] = (u8)(0x10 + i);
                        strs({"System manufacturer", "System Product Name", "1.0", "Default string"});
                    }
                    table.push_back('R'); table.push_back('S'); table.push_back('M'); table.push_back('B');
                    u32 tl = (u32)t.size();
                    table.push_back((u8)tl); table.push_back((u8)(tl >> 8));
                    table.push_back((u8)(tl >> 16)); table.push_back((u8)(tl >> 24));
                    table.insert(table.end(), t.begin(), t.end());
                    need = (u32)table.size();
                }
                u32 req = 12 + need;
                if (a[3]) writeVal<u32>(m, a[3], req);
                if (len < req) return STATUS_BUFFER_TOO_SMALL;
                m.memory().write<u32>(out + 8, need);
                if (need) m.memory().write(out + 12, table.data(), need);
                return STATUS_SUCCESS;
            }
            return STATUS_NOT_IMPLEMENTED;
        });

    add("NtQueryValueKey",
        {{"KeyHandle", ArgKind::Handle}, {"ValueName", ArgKind::Pointer},
         {"KeyValueInformationClass", ArgKind::Hex}, {"KeyValueInformation", ArgKind::Pointer},
         {"Length", ArgKind::SizeArg}, {"ResultLength", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h || h->type != HandleInfo::RegistryKey) return STATUS_INVALID_HANDLE;
            std::string name = readUnicodeString(m, a[1]);
            RegValue v;
            if (!m.env().regQueryValue(h->path, name, v)) return STATUS_OBJECT_NAME_NOT_FOUND;
            std::wstring wn = utf8_to_utf16(name);
            u32 nameBytes = (u32)(wn.size() * 2);
            u32 dataLen = (u32)v.data.size();
            std::vector<u8> out;
            if ((u32)a[2] == 0) { // KeyValueBasicInformation
                out.resize(12 + nameBytes);
                std::memcpy(out.data() + 0x00, &a[0], 0); // unused TitleIndex, zero below
                std::memset(out.data(), 0, 12);
                std::memcpy(out.data() + 0x04, &v.type, 4);
                std::memcpy(out.data() + 0x08, &nameBytes, 4);
                if (nameBytes) std::memcpy(out.data() + 12, wn.data(), nameBytes);
            } else if ((u32)a[2] == 1) { // KeyValueFullInformation
                u32 dataOffset = 20 + nameBytes;
                out.resize(20 + nameBytes + dataLen);
                std::memset(out.data(), 0, 20);
                std::memcpy(out.data() + 0x04, &v.type, 4);
                std::memcpy(out.data() + 0x08, &dataOffset, 4);
                std::memcpy(out.data() + 0x0C, &dataLen, 4);
                std::memcpy(out.data() + 0x10, &nameBytes, 4);
                if (nameBytes) std::memcpy(out.data() + 20, wn.data(), nameBytes);
                if (dataLen) std::memcpy(out.data() + dataOffset, v.data.data(), dataLen);
            } else { // KeyValuePartialInformation
                out.resize(12 + dataLen);
                std::memset(out.data(), 0, 12);
                std::memcpy(out.data() + 0x04, &v.type, 4);
                std::memcpy(out.data() + 0x08, &dataLen, 4);
                if (dataLen) std::memcpy(out.data() + 12, v.data.data(), dataLen);
            }
            if (a[5]) writeVal<u32>(m, a[5], (u32)out.size());
            if ((size_t)a[4] < out.size()) {
                size_t n = (size_t)std::min<u64>(a[4], out.size());
                if (a[3] && n) m.memory().write(a[3], out.data(), n);
                return 0x80000005; // STATUS_BUFFER_OVERFLOW
            }
            if (a[3] && !out.empty()) m.memory().write(a[3], out.data(), out.size());
            return STATUS_SUCCESS;
        });
    add("NtCreateFile",
        {{"FileHandle", ArgKind::Pointer}, {"DesiredAccess", ArgKind::AccessMask},
         {"ObjectAttributes", ArgKind::Pointer}, {"IoStatusBlock", ArgKind::Pointer},
         {"AllocationSize", ArgKind::Pointer}, {"FileAttributes", ArgKind::Hex},
         {"ShareAccess", ArgKind::Hex}, {"CreateDisposition", ArgKind::Hex},
         {"CreateOptions", ArgKind::Hex}, {"EaBuffer", ArgKind::Pointer},
         {"EaLength", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            std::string path = objectAttributesName(m, a[2]);
            if (path.empty()) return STATUS_INVALID_PARAMETER;
            if (starts_with(path, "\\??\\")) path = path.substr(4);
            if (starts_with(path, "\\Device\\") || starts_with(path, "\\FileSystem\\"))
                return STATUS_OBJECT_NAME_NOT_FOUND;
            u32 disp = (u32)a[7];
            u32 wdisp = 3;
            if (disp == 0) wdisp = 4;
            else if (disp == 1) wdisp = 4;
            else if (disp == 2) wdisp = 1;
            else if (disp == 3) wdisp = 3;
            else if (disp == 4) wdisp = 2;
            else if (disp == 5) wdisp = 4;
            u64 h = createFileCommon(m, path, (u32)a[1], wdisp, (u32)a[9]);
            if (h == INVALID_HANDLE_VALUE) {
                u32 st = m.env().lastError() == ERROR_FILE_NOT_FOUND
                             ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_ACCESS_DENIED;
                if (a[3]) writeVal<u32>(m, a[3], st);
                return st;
            }
            if (a[0]) writeVal<u64>(m, a[0], h);
            if (a[3]) {
                writeVal<u32>(m, a[3], 0);
                writeVal<u64>(m, a[3] + 8, 1);
            }
            return STATUS_SUCCESS;
        });
    add("NtOpenFile",
        {{"FileHandle", ArgKind::Pointer}, {"DesiredAccess", ArgKind::AccessMask},
         {"ObjectAttributes", ArgKind::Pointer}, {"IoStatusBlock", ArgKind::Pointer},
         {"ShareAccess", ArgKind::Hex}, {"OpenOptions", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            std::string path = objectAttributesName(m, a[2]);
            if (starts_with(path, "\\??\\")) path = path.substr(4);
            u64 h = createFileCommon(m, path, (u32)a[1], 3, 0);
            if (h == INVALID_HANDLE_VALUE) return STATUS_OBJECT_NAME_NOT_FOUND;
            if (a[0]) writeVal<u64>(m, a[0], h);
            if (a[3]) {
                writeVal<u32>(m, a[3], 0);
                writeVal<u64>(m, a[3] + 8, 1);
            }
            return STATUS_SUCCESS;
        });
    add("NtReadFile",
        {{"FileHandle", ArgKind::Handle}, {"Event", ArgKind::Handle},
         {"ApcRoutine", ArgKind::Pointer}, {"ApcContext", ArgKind::Pointer},
         {"IoStatusBlock", ArgKind::Pointer}, {"Buffer", ArgKind::OutputBuffer, 6},
         {"Length", ArgKind::SizeArg}, {"ByteOffset", ArgKind::Pointer},
         {"Key", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = getFileHandle(m, a[0]);
            if (!h) return STATUS_INVALID_HANDLE;
            if (a[7]) {
                u64 off = 0;
                m.memory().read(a[7], off);
                h->pos = off;
            }
            if (!readFileCommon(m, a[0], a[5], (u32)a[6], 0)) return STATUS_ACCESS_DENIED;
            u32 n = 0;
            if (a[4]) m.memory().read(a[4] + 8, n);
            if (a[4]) {
                u32 st = 0;
                writeVal<u32>(m, a[4], st);
                writeVal<u64>(m, a[4] + 8, n);
            }
            return STATUS_SUCCESS;
        });
    add("NtWriteFile",
        {{"FileHandle", ArgKind::Handle}, {"Event", ArgKind::Handle},
         {"ApcRoutine", ArgKind::Pointer}, {"ApcContext", ArgKind::Pointer},
         {"IoStatusBlock", ArgKind::Pointer}, {"Buffer", ArgKind::Buffer, 6},
         {"Length", ArgKind::SizeArg}, {"ByteOffset", ArgKind::Pointer},
         {"Key", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = getFileHandle(m, a[0]);
            if (!h) return STATUS_INVALID_HANDLE;
            if (a[7]) {
                u64 off = 0;
                m.memory().read(a[7], off);
                h->pos = off;
            }
            if (!writeFileCommon(m, a[0], a[5], (u32)a[6], 0)) return STATUS_ACCESS_DENIED;
            if (a[4]) {
                writeVal<u32>(m, a[4], 0);
                writeVal<u64>(m, a[4] + 8, a[6]);
            }
            return STATUS_SUCCESS;
        });
    add("NtSetInformationFile",
        {{"FileHandle", ArgKind::Handle}, {"IoStatusBlock", ArgKind::Pointer},
         {"FileInformation", ArgKind::Pointer}, {"Length", ArgKind::SizeArg},
         {"FileInformationClass", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return STATUS_SUCCESS; });
    add("NtQueryInformationFile",
        {{"FileHandle", ArgKind::Handle}, {"IoStatusBlock", ArgKind::Pointer},
         {"FileInformation", ArgKind::Pointer}, {"Length", ArgKind::SizeArg},
         {"FileInformationClass", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[4] == 6 && a[3] >= 8) { // FilePositionInformation
                HandleInfo* h = getFileHandle(m, a[0]);
                writeVal<u64>(m, a[2], h ? h->pos : 0);
            }
            return STATUS_SUCCESS;
        });
    add("NtOpenKey",
        {{"KeyHandle", ArgKind::Pointer}, {"DesiredAccess", ArgKind::AccessMask},
         {"ObjectAttributes", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name = objectAttributesName(m, a[2]);
            std::string key;
            if (starts_with(name, "\\Registry\\Machine\\"))
                key = "HKLM\\" + name.substr(18);
            else if (starts_with(name, "\\Registry\\Machine"))
                key = "HKLM";
            else if (starts_with(name, "\\Registry\\User\\")) {
                std::string rest = name.substr(15);
                size_t slash = rest.find('\\');
                key = "HKCU" + (slash == std::string::npos ? "" : rest.substr(slash));
            } else if (starts_with(name, "\\Registry\\")) {
                key = "HKLM\\" + name.substr(10);
            } else if (name.empty()) {
                key = "HKLM";
            } else {
                key = name;
            }
            std::string full;
            if (!m.env().regOpenKey(key, "", full)) return STATUS_OBJECT_NAME_NOT_FOUND;
            u64 h = allocRegistryHandle(m, full);
            if (a[0]) writeVal<u64>(m, a[0], h);
            return STATUS_SUCCESS;
        });
    add("NtCreateKey",
        {{"KeyHandle", ArgKind::Pointer}, {"DesiredAccess", ArgKind::AccessMask},
         {"ObjectAttributes", ArgKind::Pointer}, {"TitleIndex", ArgKind::Hex},
         {"Class", ArgKind::Pointer}, {"CreateOptions", ArgKind::Hex},
         {"Disposition", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name = objectAttributesName(m, a[2]);
            std::string full;
            std::string key = name.empty() ? "HKLM\\Software" : "HKLM\\" + name;
            m.env().regCreateKey(key, "", full);
            u64 h = allocRegistryHandle(m, full);
            if (a[0]) writeVal<u64>(m, a[0], h);
            if (a[6]) writeVal<u32>(m, a[6], 1);
            return STATUS_SUCCESS;
        });
    add("NtSetValueKey",
        {{"KeyHandle", ArgKind::Handle}, {"ValueName", ArgKind::Pointer},
         {"TitleIndex", ArgKind::Hex}, {"Type", ArgKind::RegType},
         {"Data", ArgKind::Buffer, 5}, {"DataSize", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h || h->type != HandleInfo::RegistryKey) return STATUS_INVALID_HANDLE;
            std::string name = readUnicodeString(m, a[1]);
            RegValue v;
            v.type = (u32)a[3];
            size_t n = (size_t)std::min<u64>(a[5], 16 * 1024 * 1024);
            v.data.resize(n);
            if (n && a[4]) m.memory().read(a[4], v.data.data(), n);
            if ((v.type == REG_SZ || v.type == REG_EXPAND_SZ) &&
                (v.data.empty() || v.data.back() != 0))
                v.data.push_back(0);
            m.env().regSetValue(h->path, name, v);
            return STATUS_SUCCESS;
        });
    add("NtDeleteKey", {{"KeyHandle", ArgKind::Handle}},
        [](Machine&, const u64*) -> u64 { return STATUS_SUCCESS; });
    add("NtDeleteValueKey",
        {{"KeyHandle", ArgKind::Handle}, {"ValueName", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return STATUS_SUCCESS; });
    add("NtEnumerateKey",
        {{"KeyHandle", ArgKind::Handle}, {"Index", ArgKind::Decimal},
         {"KeyInformationClass", ArgKind::Hex}, {"KeyInformation", ArgKind::Pointer},
         {"Length", ArgKind::SizeArg}, {"ResultLength", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h || h->type != HandleInfo::RegistryKey) return STATUS_INVALID_HANDLE;
            auto keys = m.env().regEnumKeys(h->path);
            if (a[1] >= keys.size()) return STATUS_NO_MORE_FILES;
            std::wstring wn = utf8_to_utf16(keys[(size_t)a[1]]);
            u32 nameBytes = (u32)(wn.size() * 2);
            std::vector<u8> out(16 + nameBytes, 0);
            std::memcpy(out.data() + 0x08, &nameBytes, 4);
            if (nameBytes) std::memcpy(out.data() + 16, wn.data(), nameBytes);
            if (a[5]) writeVal<u32>(m, a[5], (u32)out.size());
            if ((size_t)a[4] < out.size()) return 0x80000005;
            if (a[3] && !out.empty()) m.memory().write(a[3], out.data(), out.size());
            return STATUS_SUCCESS;
        });
    add("NtEnumerateValueKey",
        {{"KeyHandle", ArgKind::Handle}, {"Index", ArgKind::Decimal},
         {"KeyValueInformationClass", ArgKind::Hex}, {"KeyValueInformation", ArgKind::Pointer},
         {"Length", ArgKind::SizeArg}, {"ResultLength", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h || h->type != HandleInfo::RegistryKey) return STATUS_INVALID_HANDLE;
            auto vals = m.env().regEnumValues(h->path);
            if (a[1] >= vals.size()) return STATUS_NO_MORE_FILES;
            const std::string& name = vals[(size_t)a[1]].first;
            const RegValue& v = vals[(size_t)a[1]].second;
            std::wstring wn = utf8_to_utf16(name);
            u32 nameBytes = (u32)(wn.size() * 2);
            u32 dataLen = (u32)v.data.size();
            std::vector<u8> out;
            if ((u32)a[2] == 0) {
                out.resize(12 + nameBytes, 0);
                std::memcpy(out.data() + 0x04, &v.type, 4);
                std::memcpy(out.data() + 0x08, &nameBytes, 4);
                if (nameBytes) std::memcpy(out.data() + 12, wn.data(), nameBytes);
            } else {
                u32 dataOffset = 20 + nameBytes;
                out.resize(20 + nameBytes + dataLen, 0);
                std::memcpy(out.data() + 0x04, &v.type, 4);
                std::memcpy(out.data() + 0x08, &dataOffset, 4);
                std::memcpy(out.data() + 0x0C, &dataLen, 4);
                std::memcpy(out.data() + 0x10, &nameBytes, 4);
                if (nameBytes) std::memcpy(out.data() + 20, wn.data(), nameBytes);
                if (dataLen) std::memcpy(out.data() + dataOffset, v.data.data(), dataLen);
            }
            if (a[5]) writeVal<u32>(m, a[5], (u32)out.size());
            if ((size_t)a[4] < out.size()) return 0x80000005;
            if (a[3] && !out.empty()) m.memory().write(a[3], out.data(), out.size());
            return STATUS_SUCCESS;
        });
    add("NtCreateSection",
        {{"SectionHandle", ArgKind::Pointer}, {"DesiredAccess", ArgKind::AccessMask},
         {"ObjectAttributes", ArgKind::Pointer}, {"MaximumSize", ArgKind::Pointer},
         {"SectionPageProtection", ArgKind::Hex}, {"AllocationAttributes", ArgKind::Hex},
         {"FileHandle", ArgKind::Handle}},
        [](Machine& m, const u64* a) -> u64 {
            u64 sectionBase = 0;
            u64 sectionSize = 0;
            std::string desc = "section";
            if (a[6] && a[6] != INVALID_HANDLE_VALUE) {
                HandleInfo* fh = getFileHandle(m, a[6]);
                if (!fh) return STATUS_INVALID_HANDLE;
                auto data = m.env().readFile(fh->path);
                if (!data) data = std::vector<u8>();
                sectionSize = (u64)data->size();
                sectionBase = m.allocGuest(sectionSize ? sectionSize : PAGE_SIZE, false);
                if (!sectionBase) return 0xC0000017;
                if (sectionSize) m.memory().write(sectionBase, data->data(), sectionSize);
                desc = "section " + fh->path;
            } else {
                u64 maxSize = 0;
                if (a[3]) m.memory().read(a[3], maxSize);
                sectionSize = maxSize ? maxSize : PAGE_SIZE;
                sectionBase = m.allocGuest(sectionSize, false);
                if (!sectionBase) return 0xC0000017;
                desc = "section anonymous";
            }
            HandleInfo h;
            h.type = HandleInfo::Section;
            h.value = sectionBase;
            h.pos = sectionSize;
            h.access = (u32)a[4];
            h.desc = desc;
            u64 hh = m.env().allocHandle(h);
            if (a[0]) writeVal<u64>(m, a[0], hh);
            return STATUS_SUCCESS;
        });
    add("NtMapViewOfSection",
        {{"SectionHandle", ArgKind::Handle}, {"ProcessHandle", ArgKind::Handle},
         {"BaseAddress", ArgKind::Pointer}, {"ZeroBits", ArgKind::SizeArg},
         {"CommitSize", ArgKind::SizeArg}, {"SectionOffset", ArgKind::Pointer},
         {"ViewSize", ArgKind::Pointer}, {"InheritDisposition", ArgKind::Hex},
         {"AllocationType", ArgKind::Hex}, {"Win32Protect", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* sec = m.env().getHandle(a[0]);
            if (!sec || sec->type != HandleInfo::Section) return STATUS_INVALID_HANDLE;
            u64 reqBase = 0, viewSize = 0, offset = 0;
            if (a[2]) m.memory().read(a[2], reqBase);
            if (a[6]) m.memory().read(a[6], viewSize);
            if (a[5]) m.memory().read(a[5], offset);
            if (!viewSize || viewSize > sec->pos) viewSize = sec->pos;
            u64 base = 0;
            if (reqBase) base = m.allocGuestAt(reqBase, viewSize, false);
            if (!base) base = m.allocGuest(viewSize, false);
            if (!base) return 0xC0000017;
            m.memory().zero(base, (size_t)viewSize);
            if (sec->value && offset < sec->pos) {
                u64 copy = std::min(viewSize, sec->pos - offset);
                std::vector<u8> tmp((size_t)copy);
                if (m.memory().read(sec->value + offset, tmp.data(), tmp.size()))
                    m.memory().write(base, tmp.data(), tmp.size());
            }
            m.protectGuest(base, viewSize, (u32)a[9]);
            if (a[2]) writeVal<u64>(m, a[2], base);
            if (a[6]) writeVal<u64>(m, a[6], viewSize);
            return STATUS_SUCCESS;
        });
    add("NtUnmapViewOfSection",
        {{"ProcessHandle", ArgKind::Handle}, {"BaseAddress", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            m.freeGuest(a[1]);
            return STATUS_SUCCESS;
        });
    add("NtCreateEvent",
        {{"EventHandle", ArgKind::Pointer}, {"DesiredAccess", ArgKind::AccessMask},
         {"ObjectAttributes", ArgKind::Pointer}, {"EventType", ArgKind::Hex},
         {"InitialState", ArgKind::Bool}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Event;
            h.signalled = a[4] != 0;
            h.desc = "event";
            u64 hh = m.env().allocHandle(h);
            if (a[0]) writeVal<u64>(m, a[0], hh);
            return STATUS_SUCCESS;
        });
    add("NtSetEvent", {{"EventHandle", ArgKind::Handle}, {"PreviousState", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (h) h->signalled = true;
            if (a[1]) writeVal<u32>(m, a[1], 0);
            return STATUS_SUCCESS;
        });
    add("NtResetEvent", {{"EventHandle", ArgKind::Handle}, {"PreviousState", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (h) h->signalled = false;
            if (a[1]) writeVal<u32>(m, a[1], 1);
            return STATUS_SUCCESS;
        });
    add("NtCreateMutant",
        {{"MutantHandle", ArgKind::Pointer}, {"DesiredAccess", ArgKind::AccessMask},
         {"ObjectAttributes", ArgKind::Pointer}, {"InitialOwner", ArgKind::Bool}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Mutex;
            h.signalled = true;
            h.desc = "mutant";
            u64 hh = m.env().allocHandle(h);
            if (a[0]) writeVal<u64>(m, a[0], hh);
            return STATUS_SUCCESS;
        });
    add("NtReleaseMutant", {{"MutantHandle", ArgKind::Handle}, {"PreviousCount", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return STATUS_SUCCESS; });
    add("NtWaitForSingleObject",
        {{"Handle", ArgKind::Handle}, {"Alertable", ArgKind::Bool},
         {"Timeout", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            s64 timeout100 = -1;
            if (a[2]) m.memory().read(a[2], timeout100);
            u32 ms = timeout100 < 0 ? 0xFFFFFFFFu : (u32)(timeout100 / 10000);
            u32 r = waitCommon(m, a[0], ms);
            if (r == WAIT_TIMEOUT) return 0x102; // STATUS_TIMEOUT
            return STATUS_SUCCESS;
        });
    add("RtlGetVersion", {{"lpVersionInformation", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 size = 0;
            if (a[0]) m.memory().read(a[0], size);
            fillVersionInfo(m, a[0], size, true);
            return 0;
        });
    add("RtlGetNtVersionNumbers",
        {{"pMajorVersion", ArgKind::Pointer}, {"pMinorVersion", ArgKind::Pointer},
         {"pBuildNumber", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) writeVal<u32>(m, a[0], 10);
            if (a[1]) writeVal<u32>(m, a[1], 0);
            if (a[2]) writeVal<u32>(m, a[2], 19045);
            return 0;
        });
    add("RtlGetProcessHeaps",
        {{"NumberOfHeaps", ArgKind::Decimal}, {"ProcessHeaps", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1] && a[0] >= 1) writeVal<u64>(m, a[1], m.processHeap());
            return 1;
        });
    add("NtSetSystemInformation",
        {{"SystemInformationClass", ArgKind::Hex}, {"SystemInformation", ArgKind::Pointer},
         {"SystemInformationLength", ArgKind::SizeArg}},
        [](Machine&, const u64*) -> u64 { return STATUS_SUCCESS; });
    add("NtTestAlert", {}, [](Machine&, const u64*) -> u64 { return STATUS_SUCCESS; });
    add("RtlAddFunctionTable",
        {{"FunctionTable", ArgKind::Pointer}, {"EntryCount", ArgKind::Decimal},
         {"BaseAddress", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; });
}

void register_advapi32_anon(ApiRegistry& r)
{
    auto add = [&](const char* name, std::vector<ApiParam> params, ApiHandler fn,
                   bool retBool = false) {
        r.add({"advapi32.dll", name, std::move(params), std::move(fn), false, retBool});
    };

    auto openKey = [](Machine& m, u64 hKey, const std::string& sub, u64 outPtr) -> u64 {
        std::string base = regBaseFromHandle(m, hKey);
        std::string full;
        if (!m.env().regOpenKey(base, sub, full)) {
            setLastError(m, ERROR_FILE_NOT_FOUND);
            return ERROR_FILE_NOT_FOUND;
        }
        u64 h = allocRegistryHandle(m, full);
        if (outPtr) writeVal<u64>(m, outPtr, h);
        setLastError(m, ERROR_SUCCESS);
        return ERROR_SUCCESS;
    };

    add("RegOpenKeyExA",
        {{"hKey", ArgKind::Handle}, {"lpSubKey", ArgKind::AnsiString},
         {"ulOptions", ArgKind::Hex}, {"samDesired", ArgKind::AccessMask},
         {"phkResult", ArgKind::Pointer}},
        [openKey](Machine& m, const u64* a) -> u64 {
            return openKey(m, a[0], ansiArg(m, a[1]), a[4]);
        });
    add("RegOpenKeyExW",
        {{"hKey", ArgKind::Handle}, {"lpSubKey", ArgKind::WideString},
         {"ulOptions", ArgKind::Hex}, {"samDesired", ArgKind::AccessMask},
         {"phkResult", ArgKind::Pointer}},
        [openKey](Machine& m, const u64* a) -> u64 {
            return openKey(m, a[0], wideArg(m, a[1]), a[4]);
        });
    add("RegCreateKeyExA",
        {{"hKey", ArgKind::Handle}, {"lpSubKey", ArgKind::AnsiString},
         {"Reserved", ArgKind::Hex}, {"lpClass", ArgKind::AnsiString},
         {"dwOptions", ArgKind::Hex}, {"samDesired", ArgKind::AccessMask},
         {"lpSecurityAttributes", ArgKind::Pointer}, {"phkResult", ArgKind::Pointer},
         {"lpdwDisposition", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string base = regBaseFromHandle(m, a[0]);
            const std::string sub = ansiArg(m, a[1]);
            std::string candidate = base;
            if (!sub.empty()) candidate += (candidate.empty() || candidate.back() == '\\') ? sub : ("\\" + sub);
            const bool existed = m.env().regKeyExists(candidate);
            std::string full;
            m.env().regCreateKey(base, sub, full);
            if (a[7]) writeVal<u64>(m, a[7], allocRegistryHandle(m, full));
            if (a[8]) writeVal<u32>(m, a[8], existed ? 2u : 1u);
            return ERROR_SUCCESS;
        });
    add("RegCreateKeyExW",
        {{"hKey", ArgKind::Handle}, {"lpSubKey", ArgKind::WideString},
         {"Reserved", ArgKind::Hex}, {"lpClass", ArgKind::WideString},
         {"dwOptions", ArgKind::Hex}, {"samDesired", ArgKind::AccessMask},
         {"lpSecurityAttributes", ArgKind::Pointer}, {"phkResult", ArgKind::Pointer},
         {"lpdwDisposition", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string base = regBaseFromHandle(m, a[0]);
            const std::string sub = wideArg(m, a[1]);
            std::string candidate = base;
            if (!sub.empty()) candidate += (candidate.empty() || candidate.back() == '\\') ? sub : ("\\" + sub);
            const bool existed = m.env().regKeyExists(candidate);
            std::string full;
            m.env().regCreateKey(base, sub, full);
            if (a[7]) writeVal<u64>(m, a[7], allocRegistryHandle(m, full));
            if (a[8]) writeVal<u32>(m, a[8], existed ? 2u : 1u);
            return ERROR_SUCCESS;
        });
    add("RegCloseKey", {{"hKey", ArgKind::Handle}},
        [](Machine& m, const u64* a) -> u64 {
            m.env().closeHandle(a[0]);
            return ERROR_SUCCESS;
        });
    add("RegQueryValueExA",
        {{"hKey", ArgKind::Handle}, {"lpValueName", ArgKind::AnsiString},
         {"lpReserved", ArgKind::Pointer}, {"lpType", ArgKind::Pointer},
         {"lpData", ArgKind::OutputBuffer, 5}, {"lpcbData", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            std::string name = a[1] ? ansiArg(m, a[1]) : "";
            RegValue v;
            if (!m.env().regQueryValue(key, name, v)) {
                setLastError(m, ERROR_FILE_NOT_FOUND);
                return ERROR_FILE_NOT_FOUND;
            }
            if (a[3]) writeVal<u32>(m, a[3], v.type);
            u32 cap = 0;
            if (a[5]) m.memory().read(a[5], cap);
            if (!a[4]) {
                if (a[5]) writeVal<u32>(m, a[5], (u32)v.data.size());
                return ERROR_SUCCESS;
            }
            if (cap < v.data.size()) {
                if (a[5]) writeVal<u32>(m, a[5], (u32)v.data.size());
                setLastError(m, ERROR_MORE_DATA);
                return ERROR_MORE_DATA;
            }
            if (!v.data.empty()) m.memory().write(a[4], v.data.data(), v.data.size());
            if (a[5]) writeVal<u32>(m, a[5], (u32)v.data.size());
            return ERROR_SUCCESS;
        });
    add("RegQueryValueExW",
        {{"hKey", ArgKind::Handle}, {"lpValueName", ArgKind::WideString},
         {"lpReserved", ArgKind::Pointer}, {"lpType", ArgKind::Pointer},
         {"lpData", ArgKind::OutputBuffer, 5}, {"lpcbData", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            std::string name = a[1] ? wideArg(m, a[1]) : "";
            RegValue v;
            if (!m.env().regQueryValue(key, name, v)) {
                setLastError(m, ERROR_FILE_NOT_FOUND);
                return ERROR_FILE_NOT_FOUND;
            }
            if (a[3]) writeVal<u32>(m, a[3], v.type);
            u32 cap = 0;
            if (a[5]) m.memory().read(a[5], cap);
            if (!a[4]) {
                if (a[5]) writeVal<u32>(m, a[5], (u32)v.data.size());
                return ERROR_SUCCESS;
            }
            if (cap < v.data.size()) {
                if (a[5]) writeVal<u32>(m, a[5], (u32)v.data.size());
                return ERROR_MORE_DATA;
            }
            if (!v.data.empty()) m.memory().write(a[4], v.data.data(), v.data.size());
            if (a[5]) writeVal<u32>(m, a[5], (u32)v.data.size());
            return ERROR_SUCCESS;
        });
    add("RegSetValueExA",
        {{"hKey", ArgKind::Handle}, {"lpValueName", ArgKind::AnsiString},
         {"Reserved", ArgKind::Hex}, {"dwType", ArgKind::RegType},
         {"lpData", ArgKind::Buffer, 5}, {"cbData", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            RegValue v;
            v.type = (u32)a[3];
            // cbData is a DWORD; the upper half of the stack slot is not
            // guaranteed to be written by the caller on x64.
            size_t n = (size_t)(u32)a[5];
            // A malformed or hostile cbData must not turn into an allocation.
            if (n > 16 * 1024 * 1024) return ERROR_INVALID_PARAMETER;
            std::vector<u8> tmp(n);
            if (n && (!a[4] || !m.memory().read(a[4], tmp.data(), n)))
                return ERROR_INVALID_PARAMETER;
            v.data.assign((char*)tmp.data(), tmp.size());
            if ((v.type == REG_SZ || v.type == REG_EXPAND_SZ) &&
                (v.data.empty() || v.data.back() != '\0'))
                v.data.push_back('\0');
            m.env().regSetValue(key, ansiArg(m, a[1]), v);
            return ERROR_SUCCESS;
        });
    add("RegSetValueExW",
        {{"hKey", ArgKind::Handle}, {"lpValueName", ArgKind::WideString},
         {"Reserved", ArgKind::Hex}, {"dwType", ArgKind::RegType},
         {"lpData", ArgKind::Buffer, 5}, {"cbData", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            RegValue v;
            v.type = (u32)a[3];
            size_t n = (size_t)(u32)a[5];
            if (n > 16 * 1024 * 1024) return ERROR_INVALID_PARAMETER;
            std::vector<u8> tmp(n);
            if (n && (!a[4] || !m.memory().read(a[4], tmp.data(), n)))
                return ERROR_INVALID_PARAMETER;
            v.data.assign((char*)tmp.data(), tmp.size());
            if ((v.type == REG_SZ || v.type == REG_EXPAND_SZ) &&
                (v.data.empty() || v.data.back() != '\0'))
                v.data.push_back('\0');
            m.env().regSetValue(key, wideArg(m, a[1]), v);
            return ERROR_SUCCESS;
        });
    add("RegEnumKeyExA",
        {{"hKey", ArgKind::Handle}, {"dwIndex", ArgKind::Decimal},
         {"lpName", ArgKind::OutputAnsi}, {"lpcchName", ArgKind::OutSize},
         {"lpReserved", ArgKind::Pointer}, {"lpClass", ArgKind::OutputAnsi},
         {"lpcchClass", ArgKind::Pointer}, {"lpftLastWriteTime", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            auto keys = m.env().regEnumKeys(key);
            if (a[1] >= keys.size()) return ERROR_NO_MORE_ITEMS;
            const std::string& name = keys[(size_t)a[1]];
            u32 cap = 0;
            if (a[3]) m.memory().read(a[3], cap);
            if (a[2]) {
                write_ansi_string(m, a[2], name, cap);
                if (a[3]) writeVal<u32>(m, a[3], (u32)name.size());
            }
            return ERROR_SUCCESS;
        });
    add("RegEnumValueA",
        {{"hKey", ArgKind::Handle}, {"dwIndex", ArgKind::Decimal},
         {"lpValueName", ArgKind::OutputAnsi}, {"lpcchValueName", ArgKind::OutSize},
         {"lpReserved", ArgKind::Pointer}, {"lpType", ArgKind::Pointer},
         {"lpData", ArgKind::OutputBuffer, 7}, {"lpcbData", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            auto vals = m.env().regEnumValues(key);
            if (a[1] >= vals.size()) return ERROR_NO_MORE_ITEMS;
            const auto& [name, val] = vals[(size_t)a[1]];
            u32 nameCap = 0;
            if (a[3]) m.memory().read(a[3], nameCap);
            if (a[2]) {
                write_ansi_string(m, a[2], name, nameCap);
                if (a[3]) writeVal<u32>(m, a[3], (u32)name.size());
            }
            if (a[5]) writeVal<u32>(m, a[5], val.type);
            u32 dataCap = 0;
            if (a[7]) m.memory().read(a[7], dataCap);
            if (a[6]) {
                size_t n = std::min<size_t>(dataCap, val.data.size());
                if (n) m.memory().write(a[6], val.data.data(), n);
            }
            if (a[7]) writeVal<u32>(m, a[7], (u32)val.data.size());
            return ERROR_SUCCESS;
        });
    add("RegDeleteValueA", {{"hKey", ArgKind::Handle}, {"lpValueName", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            return m.env().regDeleteValue(key, ansiArg(m, a[1])) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
        });
    add("RegDeleteKeyA", {{"hKey", ArgKind::Handle}, {"lpSubKey", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            std::string sub = ansiArg(m, a[1]);
            std::string full;
            if (!m.env().regOpenKey(key, sub, full)) return ERROR_FILE_NOT_FOUND;
            return m.env().regDeleteKey(full) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
        });
    add("RegEnumKeyExW",
        {{"hKey", ArgKind::Handle}, {"dwIndex", ArgKind::Decimal},
         {"lpName", ArgKind::OutputWide}, {"lpcchName", ArgKind::OutSize},
         {"lpReserved", ArgKind::Pointer}, {"lpClass", ArgKind::OutputWide},
         {"lpcchClass", ArgKind::Pointer}, {"lpftLastWriteTime", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            auto keys = m.env().regEnumKeys(key);
            if (a[1] >= keys.size()) return ERROR_NO_MORE_ITEMS;
            const std::string& name = keys[(size_t)a[1]];
            u32 cap = 0;
            if (a[3]) m.memory().read(a[3], cap);
            if (a[2]) {
                write_wide_string(m, a[2], name, cap);
                if (a[3]) writeVal<u32>(m, a[3], (u32)utf8_to_utf16(name).size());
            }
            return ERROR_SUCCESS;
        });
    add("RegEnumKeyW",
        {{"hKey", ArgKind::Handle}, {"dwIndex", ArgKind::Decimal},
         {"lpName", ArgKind::OutputWide}, {"cchName", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            auto keys = m.env().regEnumKeys(key);
            if (a[1] >= keys.size()) return ERROR_NO_MORE_ITEMS;
            const std::string& name = keys[(size_t)a[1]];
            u32 cap = 0;
            if (a[3]) m.memory().read(a[3], cap);
            if (a[2]) write_wide_string(m, a[2], name, cap);
            return ERROR_SUCCESS;
        });
    add("RegEnumValueW",
        {{"hKey", ArgKind::Handle}, {"dwIndex", ArgKind::Decimal},
         {"lpValueName", ArgKind::OutputWide}, {"lpcchValueName", ArgKind::OutSize},
         {"lpReserved", ArgKind::Pointer}, {"lpType", ArgKind::Pointer},
         {"lpData", ArgKind::OutputBuffer, 7}, {"lpcbData", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            auto vals = m.env().regEnumValues(key);
            if (a[1] >= vals.size()) return ERROR_NO_MORE_ITEMS;
            const auto& [name, val] = vals[(size_t)a[1]];
            u32 nameCap = 0;
            if (a[3]) m.memory().read(a[3], nameCap);
            if (a[2]) {
                write_wide_string(m, a[2], name, nameCap);
                if (a[3]) writeVal<u32>(m, a[3], (u32)utf8_to_utf16(name).size());
            }
            if (a[5]) writeVal<u32>(m, a[5], val.type);
            u32 dataCap = 0;
            if (a[7]) m.memory().read(a[7], dataCap);
            if (a[6]) {
                size_t n = std::min<size_t>(dataCap, val.data.size());
                if (n) m.memory().write(a[6], val.data.data(), n);
            }
            if (a[7]) writeVal<u32>(m, a[7], (u32)val.data.size());
            return ERROR_SUCCESS;
        });
    add("RegDeleteValueW", {{"hKey", ArgKind::Handle}, {"lpValueName", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            return m.env().regDeleteValue(key, wideArg(m, a[1])) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
        });
    add("RegDeleteKeyW", {{"hKey", ArgKind::Handle}, {"lpSubKey", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            std::string sub = wideArg(m, a[1]);
            std::string full;
            if (!m.env().regOpenKey(key, sub, full)) return ERROR_FILE_NOT_FOUND;
            return m.env().regDeleteKey(full) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
        });
    add("RegQueryInfoKeyW",
        {{"hKey", ArgKind::Handle}, {"lpClass", ArgKind::OutputWide},
         {"lpcchClass", ArgKind::Pointer}, {"lpReserved", ArgKind::Pointer},
         {"lpcSubKeys", ArgKind::Pointer}, {"lpcbMaxSubKeyLen", ArgKind::Pointer},
         {"lpcbMaxClassLen", ArgKind::Pointer}, {"lpcValues", ArgKind::Pointer},
         {"lpcbMaxValueNameLen", ArgKind::Pointer}, {"lpcbMaxValueLen", ArgKind::Pointer},
         {"lpcbSecurityDescriptor", ArgKind::Pointer}, {"lpftLastWriteTime", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            auto keys = m.env().regEnumKeys(key);
            auto vals = m.env().regEnumValues(key);
            if (a[4]) writeVal<u32>(m, a[4], (u32)keys.size());
            if (a[5]) writeVal<u32>(m, a[5], 32);
            if (a[7]) writeVal<u32>(m, a[7], (u32)vals.size());
            if (a[8]) writeVal<u32>(m, a[8], 64);
            if (a[9]) writeVal<u32>(m, a[9], 1024);
            return ERROR_SUCCESS;
        });

    add("RegQueryInfoKeyA",
        {{"hKey", ArgKind::Handle}, {"lpClass", ArgKind::OutputAnsi},
         {"lpcchClass", ArgKind::Pointer}, {"lpReserved", ArgKind::Pointer},
         {"lpcSubKeys", ArgKind::Pointer}, {"lpcbMaxSubKeyLen", ArgKind::Pointer},
         {"lpcbMaxClassLen", ArgKind::Pointer}, {"lpcValues", ArgKind::Pointer},
         {"lpcbMaxValueNameLen", ArgKind::Pointer}, {"lpcbMaxValueLen", ArgKind::Pointer},
         {"lpcbSecurityDescriptor", ArgKind::Pointer}, {"lpftLastWriteTime", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string key = regBaseFromHandle(m, a[0]);
            auto keys = m.env().regEnumKeys(key);
            auto vals = m.env().regEnumValues(key);
            if (a[4]) writeVal<u32>(m, a[4], (u32)keys.size());
            if (a[5]) writeVal<u32>(m, a[5], 32);
            if (a[7]) writeVal<u32>(m, a[7], (u32)vals.size());
            if (a[8]) writeVal<u32>(m, a[8], 64);
            if (a[9]) writeVal<u32>(m, a[9], 1024);
            return ERROR_SUCCESS;
        });

    add("OpenProcessToken",
        {{"ProcessHandle", ArgKind::Handle}, {"DesiredAccess", ArgKind::AccessMask},
         {"TokenHandle", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Token;
            h.desc = "process token";
            h.pid = m.processId();
            u64 hh = m.env().allocHandle(h);
            if (a[2]) writeVal<u64>(m, a[2], hh);
            return 1;
        }, true);
    add("GetTokenInformation",
        {{"TokenHandle", ArgKind::Handle}, {"TokenInformationClass", ArgKind::Hex},
         {"TokenInformation", ArgKind::Pointer}, {"TokenInformationLength", ArgKind::SizeArg},
         {"ReturnLength", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 cls = (u32)a[1];
            if (cls == 0x14) { // TokenElevation
                if (a[4]) writeVal<u32>(m, a[4], 4);
                if (a[3] >= 4 && a[2]) writeVal<u32>(m, a[2], 0);
            } else if (cls == 0x12) { // TokenElevationType
                if (a[4]) writeVal<u32>(m, a[4], 4);
                if (a[3] >= 4 && a[2]) writeVal<u32>(m, a[2], 2);
            } else if (cls == 1) { // TokenUser
                u32 need = 8 + 12;
                if (a[4]) writeVal<u32>(m, a[4], need);
                if (a[3] < need) return 0;
                m.memory().zero(a[2], need);
                writeVal<u32>(m, a[2] + 8, 1);
                writeVal<u32>(m, a[2] + 12, 5);
            } else {
                if (a[2] && a[3]) m.memory().zero(a[2], a[3]);
                if (a[4]) writeVal<u32>(m, a[4], (u32)a[3]);
            }
            m.setLastError(0);
            return 1;
        }, true);
    add("LookupPrivilegeValueA",
        {{"lpSystemName", ArgKind::AnsiString}, {"lpName", ArgKind::AnsiString},
         {"lpLuid", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[2]) writeVal<u64>(m, a[2], 0);
            return 1;
        }, true);
    add("AdjustTokenPrivileges",
        {{"TokenHandle", ArgKind::Handle}, {"DisableAllPrivileges", ArgKind::Bool},
         {"NewState", ArgKind::Pointer}, {"BufferLength", ArgKind::Decimal},
         {"PreviousState", ArgKind::Pointer}, {"ReturnLength", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("CheckTokenMembership",
        {{"TokenHandle", ArgKind::Handle}, {"SidToCheck", ArgKind::Pointer},
         {"IsMember", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[2]) writeVal<u32>(m, a[2], 0);
            return 1;
        }, true);
    add("AllocateAndInitializeSid",
        {{"pIdentifierAuthority", ArgKind::Pointer}, {"nSubAuthorityCount", ArgKind::Decimal},
         {"nSubAuthority0", ArgKind::Hex}, {"nSubAuthority1", ArgKind::Hex},
         {"nSubAuthority2", ArgKind::Hex}, {"nSubAuthority3", ArgKind::Hex},
         {"nSubAuthority4", ArgKind::Hex}, {"nSubAuthority5", ArgKind::Hex},
         {"nSubAuthority6", ArgKind::Hex}, {"nSubAuthority7", ArgKind::Hex},
         {"pSid", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 p = m.allocGuest(32);
            m.memory().zero(p, 32);
            if (a[10]) writeVal<u64>(m, a[10], p);
            return 1;
        }, true);
    add("FreeSid", {{"pSid", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("CryptAcquireContextA",
        {{"phProv", ArgKind::Pointer}, {"szContainer", ArgKind::AnsiString},
         {"szProvider", ArgKind::AnsiString}, {"dwProvType", ArgKind::Decimal},
         {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) writeVal<u64>(m, a[0], 0x12345678);
            return 1;
        }, true);
    add("CryptAcquireContextW",
        {{"phProv", ArgKind::Pointer}, {"szContainer", ArgKind::WideString},
         {"szProvider", ArgKind::WideString}, {"dwProvType", ArgKind::Decimal},
         {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) writeVal<u64>(m, a[0], 0x12345678);
            return 1;
        }, true);
    add("CryptReleaseContext", {{"hProv", ArgKind::Handle}, {"dwFlags", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("CryptGenRandom",
        {{"hProv", ArgKind::Handle}, {"dwLen", ArgKind::Decimal},
         {"pbBuffer", ArgKind::OutputBuffer}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)(u32)a[1];
            if (n > 1024 * 1024) return 0;
            std::vector<u8> tmp(n);
            for (size_t i = 0; i < n; i++) tmp[i] = (u8)(rand() ^ (rand() >> 8));
            if (a[2] && n) m.memory().write(a[2], tmp.data(), n);
            return 1;
        }, true);
    add("CryptCreateHash",
        {{"hProv", ArgKind::Handle}, {"Algid", ArgKind::Hex}, {"hKey", ArgKind::Handle},
         {"dwFlags", ArgKind::Hex}, {"phHash", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[4]) writeVal<u64>(m, a[4], 0x4242);
            return 1;
        }, true);
    add("CryptHashData",
        {{"hHash", ArgKind::Handle}, {"pbData", ArgKind::Buffer}, {"dwDataLen", ArgKind::Decimal},
         {"dwFlags", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("CryptGetHashParam",
        {{"hHash", ArgKind::Handle}, {"dwParam", ArgKind::Hex}, {"pbData", ArgKind::OutputBuffer},
         {"pdwDataLen", ArgKind::Pointer}, {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            u32 needed = 20;
            if (a[3]) writeVal<u32>(m, a[3], needed);
            if (a[2]) m.memory().zero(a[2], needed);
            return 1;
        }, true);
    add("CryptDestroyHash", {{"hHash", ArgKind::Handle}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("SystemFunction036", {{"RandomBuffer", ArgKind::OutputBuffer},
                              {"RandomBufferLength", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)(u32)a[1];
            if (n > 1024 * 1024) return 0;
            std::vector<u8> tmp(n);
            for (size_t i = 0; i < n; i++) tmp[i] = (u8)(rand() ^ (rand() >> 8));
            if (a[0] && n) m.memory().write(a[0], tmp.data(), n);
            return 1;
        }, true);
    add("SystemFunction007", {{"String", ArgKind::AnsiString}, {"Hash", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) m.memory().zero(a[1], 16);
            return 1;
        }, true);
    add("RtlGenRandom", {{"RandomBuffer", ArgKind::OutputBuffer},
                         {"RandomBufferLength", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)(u32)a[1];
            if (n > 1024 * 1024) return 0;
            std::vector<u8> tmp(n);
            for (size_t i = 0; i < n; i++) tmp[i] = (u8)(rand() ^ (rand() >> 8));
            if (a[0] && n) m.memory().write(a[0], tmp.data(), n);
            return 1;
        }, true);
    add("InitiateSystemShutdownA",
        {{"lpMachineName", ArgKind::AnsiString}, {"lpMessage", ArgKind::AnsiString},
         {"dwTimeout", ArgKind::Decimal}, {"bForceAppsClosed", ArgKind::Bool},
         {"bRebootAfterShutdown", ArgKind::Bool}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
}

} // namespace

void register_kernel32(ApiRegistry& r) { register_kernel32_anon(r); }
void register_ntdll(ApiRegistry& r) { register_ntdll_anon(r); }
void register_advapi32(ApiRegistry& r) { register_advapi32_anon(r); }

} // namespace emu
