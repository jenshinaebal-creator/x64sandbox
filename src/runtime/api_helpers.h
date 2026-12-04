#pragma once

#include "runtime/api.h"
#include "runtime/machine.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

namespace emu::api {

constexpr u64 INVALID_HANDLE_VALUE = ~0ull;
constexpr u32 ERROR_SUCCESS = 0;
constexpr u32 ERROR_FILE_NOT_FOUND = 2;
constexpr u32 ERROR_PATH_NOT_FOUND = 3;
constexpr u32 ERROR_ACCESS_DENIED = 5;
constexpr u32 ERROR_INVALID_HANDLE = 6;
constexpr u32 ERROR_NOT_ENOUGH_MEMORY = 8;
constexpr u32 ERROR_NO_MORE_FILES = 18;
constexpr u32 ERROR_ALREADY_EXISTS = 183;
constexpr u32 ERROR_FILE_EXISTS = 80;
constexpr u32 ERROR_MORE_DATA = 234;
constexpr u32 ERROR_NO_MORE_ITEMS = 259;
constexpr u32 ERROR_INVALID_PARAMETER = 87;
constexpr u32 WAIT_OBJECT_0 = 0;
constexpr u32 WAIT_TIMEOUT = 258;
constexpr u32 WAIT_FAILED = 0xFFFFFFFFu;
constexpr u32 STILL_ACTIVE = 259;
constexpr u32 REG_NONE = 0, REG_SZ = 1, REG_EXPAND_SZ = 2, REG_BINARY = 3,
               REG_DWORD = 4, REG_QWORD = 11;

constexpr u32 STATUS_SUCCESS = 0x00000000;
constexpr u32 STATUS_INVALID_HANDLE = 0xC0000008;
constexpr u32 STATUS_INVALID_PARAMETER = 0xC000000D;
constexpr u32 STATUS_ACCESS_DENIED = 0xC0000022;
constexpr u32 STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034;
constexpr u32 STATUS_OBJECT_NAME_COLLISION = 0xC0000035;
constexpr u32 STATUS_INFO_LENGTH_MISMATCH = 0xC0000004;
constexpr u32 STATUS_BUFFER_TOO_SMALL = 0xC0000023;
constexpr u32 STATUS_NOT_IMPLEMENTED = 0xC0000002;
constexpr u32 STATUS_PORT_NOT_SET = 0xC0000353;
constexpr u32 STATUS_NO_MORE_FILES = 0x80000006;

inline std::string ansiArg(Machine& m, u64 p, size_t max = 4096)
{
    return read_ansi_string(m, p, max);
}

inline std::string wideArg(Machine& m, u64 p, size_t max = 4096)
{
    return read_wide_string(m, p, max);
}

inline bool writeGuest(Machine& m, u64 addr, const void* data, size_t n)
{
    return m.memory().write(addr, data, n);
}

template <typename T> inline bool writeVal(Machine& m, u64 addr, const T& v)
{
    return m.memory().write<T>(addr, v);
}

inline u64 allocAnsiString(Machine& m, const std::string& s)
{
    u64 p = m.allocGuest(s.size() + 1);
    if (p) {
        if (!s.empty()) m.memory().write(p, s.data(), s.size());
        m.memory().write<u8>(p + s.size(), 0);
    }
    return p;
}

inline u64 allocWideString(Machine& m, const std::string& s)
{
    std::wstring w = utf8_to_utf16(s);
    u64 p = m.allocGuest((w.size() + 1) * 2);
    if (p) {
        if (!w.empty()) write_utf16_units(m.memory(), p, w, w.size());
        m.memory().write<u16>(p + w.size() * 2, 0);
    }
    return p;
}

inline u64 addHandle(Machine& m, HandleInfo::Type type, const std::string& desc,
                     const std::string& path = {})
{
    HandleInfo h;
    h.type = type;
    h.desc = desc;
    h.path = path;
    return m.env().allocHandle(h);
}

inline HandleInfo* getFileHandle(Machine& m, u64 h)
{
    HandleInfo* hi = m.env().getHandle(h);
    if (!hi || hi->type != HandleInfo::File) return nullptr;
    return hi;
}

inline u64 allocFileHandle(Machine& m, const std::string& path, u32 access)
{
    HandleInfo h;
    h.type = HandleInfo::File;
    h.path = path;
    h.desc = path;
    h.access = access;
    return m.env().allocHandle(h);
}

inline u64 allocMemoryHandle(Machine& m, u64 base, u64 size, u32 protect,
                             HandleInfo::Type type = HandleInfo::Section)
{
    HandleInfo h;
    h.type = type;
    h.value = base;
    h.pos = size;
    h.access = protect;
    h.desc = "memory " + hex(base);
    return m.env().allocHandle(h);
}

struct SystemTimeParts {
    u16 year = 2026;
    u16 month = 12;
    u16 dayOfWeek = 5;
    u16 day = 4;
    u16 hour = 9;
    u16 minute = 15;
    u16 second = 0;
    u16 millis = 0;
};

// Converts 100ns-since-1601 into local calendar fields (UTC, no DST).
inline SystemTimeParts filetimeToParts(u64 ft)
{
    SystemTimeParts p;
    u64 totalSec = ft / 10000000ull;
    u32 rem100 = (u32)((ft % 10000000ull) / 10000ull);
    if (totalSec < 11644473600ull) return p;
    u64 unixSec = totalSec - 11644473600ull;
    u64 days = unixSec / 86400ull;
    u32 secOfDay = (u32)(unixSec % 86400ull);

    // Howard Hinnant's civil_from_days algorithm.
    s64 z = (s64)days + 719468;
    s64 era = (z >= 0 ? z : z - 146096) / 146097;
    u64 doe = (u64)(z - era * 146097);
    u64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    s64 y = (s64)yoe + era * 400;
    u64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    u64 mp = (5 * doy + 2) / 153;
    u64 d = doy - (153 * mp + 2) / 5 + 1;
    u64 m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) y++;

    p.year = (u16)y;
    p.month = (u16)m;
    p.day = (u16)d;
    p.hour = (u16)(secOfDay / 3600);
    p.minute = (u16)((secOfDay / 60) % 60);
    p.second = (u16)(secOfDay % 60);
    p.millis = (u16)rem100;
    // 1970-01-01 was a Thursday (4).
    p.dayOfWeek = (u16)((days + 4) % 7);
    return p;
}

inline void writeSystemTime(Machine& m, u64 addr, const SystemTimeParts& p)
{
    if (!addr) return;
    m.memory().write<u16>(addr + 0x00, p.year);
    m.memory().write<u16>(addr + 0x02, p.month);
    m.memory().write<u16>(addr + 0x04, p.dayOfWeek);
    m.memory().write<u16>(addr + 0x06, p.day);
    m.memory().write<u16>(addr + 0x08, p.hour);
    m.memory().write<u16>(addr + 0x0A, p.minute);
    m.memory().write<u16>(addr + 0x0C, p.second);
    m.memory().write<u16>(addr + 0x0E, p.millis);
}

inline void writeFiletime(Machine& m, u64 addr, u64 ft)
{
    if (addr) m.memory().write<u64>(addr, ft);
}

inline std::string readUnicodeString(Machine& m, u64 rec)
{
    if (!rec) return {};
    u16 len = 0;
    u64 buf = 0;
    m.memory().read(rec, len);
    m.memory().read(rec + 8, buf);
    if (!buf || !len) return {};
    std::wstring w;
    for (u32 i = 0; i < len / 2 && i < 4096; i++) {
        u16 c = 0;
        if (!m.memory().read(buf + i * 2, c)) break;
        w.push_back((wchar_t)c);
    }
    return utf16_to_utf8(w);
}

inline std::string objectAttributesName(Machine& m, u64 attrs)
{
    if (!attrs) return {};
    u64 namePtr = 0;
    if (!m.memory().read(attrs + 0x10, namePtr) || !namePtr) return {};
    u16 len = 0;
    u64 buf = 0;
    m.memory().read(namePtr, len);
    m.memory().read(namePtr + 8, buf);
    if (!buf) return {};
    std::wstring w;
    for (u32 i = 0; i < len / 2 && i < 512; i++) {
        u16 c = 0;
        if (!m.memory().read(buf + i * 2, c)) break;
        w.push_back((wchar_t)c);
    }
    return utf16_to_utf8(w);
}

inline std::string regBaseFromHandle(Machine& m, u64 hKey)
{
    u64 root = (u32)hKey; // predefined roots arrive sign-extended from 32-bit code
    switch (root) {
    case 0x80000000ull: return "HKCR";
    case 0x80000001ull: return "HKCU";
    case 0x80000002ull: return "HKLM";
    case 0x80000003ull: return "HKU";
    case 0x80000005ull: return "HKCC";
    default: {
        HandleInfo* h = m.env().getHandle(hKey);
        if (h && h->type == HandleInfo::RegistryKey) return h->path;
        return {};
    }
    }
}

inline u64 allocRegistryHandle(Machine& m, const std::string& path)
{
    HandleInfo h;
    h.type = HandleInfo::RegistryKey;
    h.path = path;
    h.desc = path;
    return m.env().allocHandle(h);
}

inline u32 win32ErrorFromStatus(u32 status)
{
    switch (status) {
    case STATUS_OBJECT_NAME_NOT_FOUND: return ERROR_FILE_NOT_FOUND;
    case STATUS_OBJECT_NAME_COLLISION: return ERROR_ALREADY_EXISTS;
    case STATUS_ACCESS_DENIED: return ERROR_ACCESS_DENIED;
    case STATUS_INVALID_HANDLE: return ERROR_INVALID_HANDLE;
    case STATUS_BUFFER_TOO_SMALL: return ERROR_MORE_DATA;
    default: return ERROR_INVALID_PARAMETER;
    }
}

inline u32 lastErrorOf(Machine& m) { return m.env().lastError(); }
inline void setLastError(Machine& m, u32 e) { m.setLastError(e); }

} // namespace emu::api
