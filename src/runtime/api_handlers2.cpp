#include "runtime/api.h"
#include "runtime/api_helpers.h"
#include "runtime/machine.h"

#include <algorithm>
#include <cstdlib>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace emu {

namespace {

using namespace emu::api;

namespace {

u64 next_arg_word(Machine& m, size_t& pos)
{
    if (m.is64()) {
        u64 v = 0;
        m.memory().read(pos, v);
        pos += 8;
        return v;
    }
    u32 v = 0;
    m.memory().read(pos, v);
    pos += 4;
    return v;
}

} // namespace

std::string format_guest_printf(Machine& m, const std::string& fmt,
                                const std::function<u64()>& next)
{
    enum Len { LEN_INT, LEN_HH, LEN_H, LEN_L, LEN_LL, LEN_Z, LEN_J, LEN_T, LEN_BIGL };
    std::string out;
    out.reserve(fmt.size() + 64);
    auto next64 = [&]() -> u64 {
        if (m.is64()) return next();
        const u64 lo = next();
        const u64 hi = next();
        return lo | (hi << 32);
    };
    size_t i = 0;
    while (i < fmt.size() && out.size() < (1u << 20)) {
        if (fmt[i] != '%') { out.push_back(fmt[i++]); continue; }
        i++;
        if (i < fmt.size() && fmt[i] == '%') { out.push_back('%'); i++; continue; }
        std::string spec = "%";
        while (i < fmt.size() && std::strchr("-+ #0'", fmt[i])) spec.push_back(fmt[i++]);
        if (i < fmt.size() && fmt[i] == '*') {
            int w = (int)next();
            if (w < 0) { spec += '-'; w = -w; }
            spec += std::to_string(w);
            i++;
        } else {
            while (i < fmt.size() && std::isdigit((unsigned char)fmt[i])) spec.push_back(fmt[i++]);
        }
        if (i < fmt.size() && fmt[i] == '.') {
            spec.push_back('.');
            i++;
            if (i < fmt.size() && fmt[i] == '*') {
                int p = (int)next();
                spec += std::to_string(p);
                i++;
            } else {
                while (i < fmt.size() && std::isdigit((unsigned char)fmt[i])) spec.push_back(fmt[i++]);
            }
        }
        Len len = LEN_INT;
        if (i + 1 < fmt.size() && fmt[i] == 'h' && fmt[i + 1] == 'h') { len = LEN_HH; i += 2; }
        else if (i < fmt.size() && fmt[i] == 'h') { len = LEN_H; i++; }
        else if (i + 1 < fmt.size() && fmt[i] == 'l' && fmt[i + 1] == 'l') { len = LEN_LL; i += 2; }
        else if (i < fmt.size() && fmt[i] == 'l') { len = LEN_L; i++; }
        else if (i < fmt.size() && fmt[i] == 'z') { len = LEN_Z; i++; }
        else if (i < fmt.size() && fmt[i] == 'j') { len = LEN_J; i++; }
        else if (i < fmt.size() && fmt[i] == 't') { len = LEN_T; i++; }
        else if (i < fmt.size() && fmt[i] == 'L') { len = LEN_BIGL; i++; }
        else if (i + 2 < fmt.size() && fmt[i] == 'I' && fmt[i + 1] == '6' && fmt[i + 2] == '4') { len = LEN_LL; i += 3; }
        else if (i + 2 < fmt.size() && fmt[i] == 'I' && fmt[i + 1] == '3' && fmt[i + 2] == '2') { len = LEN_INT; i += 3; }
        if (i >= fmt.size()) break;
        char conv = fmt[i++];
        char tmp[8192];
        int n = 0;
        auto intValue = [&]() -> u64 {
            u64 v = 0;
            switch (len) {
            case LEN_LL: v = next64(); break;
            case LEN_Z: case LEN_J: case LEN_T: v = next(); break;
            case LEN_HH: v = next() & 0xFF; break;
            case LEN_H: v = next() & 0xFFFF; break;
            case LEN_L: v = next(); break;
            default: v = next() & 0xFFFFFFFFull; break;
            }
            return v;
        };
        switch (conv) {
        case 'd': case 'i': {
            u64 v = intValue();
            long long sv;
            switch (len) {
            case LEN_HH: sv = (signed char)(v & 0xFF); break;
            case LEN_H: sv = (short)(v & 0xFFFF); break;
            case LEN_L: case LEN_LL: case LEN_Z: case LEN_J: case LEN_T: sv = (long long)v; break;
            default: sv = (int)(u32)v; break;
            }
            n = std::snprintf(tmp, sizeof(tmp), (spec + "lld").c_str(), sv);
            break;
        }
        case 'u': case 'o': case 'x': case 'X': {
            u64 v = intValue();
            switch (len) {
            case LEN_HH: v &= 0xFF; break;
            case LEN_H: v &= 0xFFFF; break;
            case LEN_L: case LEN_LL: case LEN_Z: case LEN_J: case LEN_T: break;
            default: v &= 0xFFFFFFFFull; break;
            }
            std::string f = spec;
            f.push_back('l'); f.push_back('l'); f.push_back(conv);
            n = std::snprintf(tmp, sizeof(tmp), f.c_str(), (unsigned long long)v);
            break;
        }
        case 'c': {
            n = std::snprintf(tmp, sizeof(tmp), (spec + "c").c_str(), (int)(next() & 0xFF));
            break;
        }
        case 's': {
            u64 p = next();
            std::string sv;
            if (p) {
                if (len == LEN_L || len == LEN_BIGL) sv = wideArg(m, p);
                else sv = ansiArg(m, p, 1u << 16);
            }
            std::string f = spec + "s";
            n = std::snprintf(tmp, sizeof(tmp), f.c_str(), sv.c_str());
            break;
        }
        case 'S': {
            u64 p = next();
            std::string sv = p ? wideArg(m, p) : "";
            std::string f = spec + "s";
            n = std::snprintf(tmp, sizeof(tmp), f.c_str(), sv.c_str());
            break;
        }
        case 'p': {
            u64 p = next();
            n = std::snprintf(tmp, sizeof(tmp), (spec + "p").c_str(), (void*)(uintptr_t)p);
            break;
        }
        case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A': {
            u64 bits = next64();
            double d = 0;
            std::memcpy(&d, &bits, 8);
            n = std::snprintf(tmp, sizeof(tmp), (spec + conv).c_str(), d);
            break;
        }
        case 'n': {
            u64 p = next();
            if (p) writeVal<u32>(m, p, (u32)out.size());
            continue;
        }
        default:
            out.push_back('%');
            out += spec.substr(1);
            out.push_back(conv);
            continue;
        }
        if (n > 0) out.append(tmp, (size_t)std::min<int>(n, (int)sizeof(tmp) - 1));
    }
    return out;
}



std::string pathBasename2(const std::string& p)
{
    size_t pos = p.find_last_of("\\/");
    return pos == std::string::npos ? p : p.substr(pos + 1);
}

u64 allocWide(Machine& m, const std::string& s) { return allocWideString(m, s); }

u64 fakeCreateProcess(Machine& m, const std::string& path, u64 piPtr)
{
    u64 pid = m.env().nextPid();
    HandleInfo ph;
    ph.type = HandleInfo::Process;
    ph.pid = pid;
    ph.signalled = true;
    ph.desc = "process " + path;
    u64 hp = m.env().allocHandle(ph);

    HandleInfo th;
    th.type = HandleInfo::Thread;
    th.tid = m.env().nextTid();
    th.signalled = true;
    th.desc = "thread";
    u64 ht = m.env().allocHandle(th);

    if (piPtr) {
        writeVal<u64>(m, piPtr + 0x00, hp);
        writeVal<u64>(m, piPtr + 0x08, ht);
        writeVal<u32>(m, piPtr + 0x10, (u32)pid);
        writeVal<u32>(m, piPtr + 0x14, (u32)th.tid);
    }
    setLastError(m, 0);
    return 1;
}

void writeCannedHttp(Machine& m, HandleInfo* h, u64 buffer, u32 bytesToRead, u64 bytesReadPtr)
{
    static const std::string resp =
        "HTTP/1.1 200 OK\r\n"
        "Server: Microsoft-IIS/10.0\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: 0\r\n"
        "Connection: close\r\n\r\n";
    u32 n = (u32)std::min<size_t>(bytesToRead, resp.size());
    if (buffer && n) m.memory().write(buffer, resp.data(), n);
    if (bytesReadPtr) writeVal<u32>(m, bytesReadPtr, n);
    if (h) h->subKey = "read";
}

std::vector<u8> buildSmbios(const HostProfile& p)
{
    std::vector<u8> t;

    auto hdr = [&](u8 type, u8 len, u16 handle) {
        t.push_back(type);
        t.push_back(len);
        t.push_back((u8)(handle & 0xFF));
        t.push_back((u8)(handle >> 8));
        size_t base = t.size();
        t.resize(base + len - 4, 0);
        return base;
    };
    auto addStrings = [&](const std::vector<std::string>& strs) {
        for (auto& s : strs) {
            t.insert(t.end(), s.begin(), s.end());
            t.push_back(0);
        }
        t.push_back(0);
    };

    // Type 0 - BIOS
    {
        size_t b = hdr(0, 0x18, 0);
        t[b + 0] = 1;  // vendor
        t[b + 1] = 2;  // version
        t[b + 6] = 3;  // release date
        addStrings({p.biosVendor, p.biosVersion, p.biosDate});
    }
    // Type 1 - System
    {
        size_t b = hdr(1, 0x1B, 1);
        t[b + 0] = 1;
        t[b + 1] = 2;
        t[b + 2] = 3;
        t[b + 3] = 4;
        for (int i = 0; i < 16; i++) t[b + 4 + i] = (u8)(0x10 + i);
        t[b + 0x18] = 6; // SKU index
        t[b + 0x19] = 5; // family index
        addStrings({p.systemVendor, p.systemProduct, "1.0", "Default string",
                    "Default string", "Default string"});
    }
    // Type 2 - Baseboard
    {
        size_t b = hdr(2, 0x0F, 2);
        t[b + 0] = 1;
        t[b + 1] = 2;
        t[b + 2] = 3;
        t[b + 3] = 4;
        t[b + 4] = 5;
        addStrings({p.baseboard, p.baseboardProd, "Rev 1.0", "Default string",
                    "Default string"});
    }
    // Type 4 - Processor
    {
        size_t b = hdr(4, 0x30, 4);
        t[b + 0] = 1; // socket
        t[b + 1] = 2; // manufacturer
        t[b + 2] = 3; // version
        u16 ext = 100, max = p.cpuMhz + 1300, cur = p.cpuMhz;
        std::memcpy(&t[b + 0x0A], &ext, 2);
        std::memcpy(&t[b + 0x0C], &max, 2);
        std::memcpy(&t[b + 0x0E], &cur, 2);
        t[b + 0x10] = 0x41; // populated, enabled
        t[b + 0x11] = 0x01; // other
        t[b + 0x12] = 0x03; // L1
        t[b + 0x13] = 0x03;
        t[b + 0x14] = 0x03; // L2
        t[b + 0x15] = 0x03;
        t[b + 0x16] = 0x03; // L3
        t[b + 0x17] = 0x03;
        t[b + 0x19] = 4; // serial
        t[b + 0x1A] = 5; // asset
        t[b + 0x1B] = 6; // part
        t[b + 0x23] = (u8)p.processorCount;
        t[b + 0x24] = (u8)p.processorCount;
        t[b + 0x25] = (u8)p.processorCount;
        addStrings({"LGA1151", "GenuineIntel",
                    "Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz",
                    "To Be Filled By O.E.M.", "To Be Filled By O.E.M.",
                    "To Be Filled By O.E.M."});
    }
    // Type 17 - Memory Device
    {
        size_t b = hdr(17, 0x28, 17);
        t[b + 0] = 1;
        t[b + 1] = 2;
        t[b + 2] = 3;
        t[b + 3] = 4;
        t[b + 4] = 5;
        u16 sizeMb = (u16)(p.ramMegabytes / 8);
        std::memcpy(&t[b + 0x0C], &sizeMb, 2);
        t[b + 0x10] = 2; // DDR4
        addStrings({"Samsung", "S3Z8NB0K512345", "M378A2K43CB1-CRC",
                    "DIMM_A1", "BANK 0"});
    }

    std::vector<u8> out;
    out.reserve(t.size() + 8);
    out.insert(out.end(), {'R', 'S', 'M', 'B'});
    u32 len = (u32)t.size();
    out.push_back((u8)len);
    out.push_back((u8)(len >> 8));
    out.push_back((u8)(len >> 16));
    out.push_back((u8)(len >> 24));
    out.insert(out.end(), t.begin(), t.end());
    return out;
}

void writeAddrinfo(Machine& m, u64 base, const std::string& ip, u16 port)
{
    m.memory().zero(base, 0x30);
    u32 addr = 0;
    unsigned a = 127, b = 0, c = 0, d = 1;
    std::sscanf(ip.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d);
    addr = (a) | (b << 8) | (c << 16) | (d << 24);
    u64 sa = m.allocGuest(16);
    writeVal<u16>(m, sa, 2);
    writeVal<u16>(m, sa + 2, (u16)((port >> 8) | (port << 8)));
    writeVal<u32>(m, sa + 4, addr);
    m.memory().zero(sa + 8, 8);
    writeVal<u32>(m, base + 0x00, 0);
    writeVal<u32>(m, base + 0x04, 2); // AF_INET
    writeVal<u32>(m, base + 0x08, 1); // SOCK_STREAM
    writeVal<u32>(m, base + 0x0C, 6); // IPPROTO_TCP
    writeVal<u64>(m, base + 0x10, 16);
    writeVal<u64>(m, base + 0x18, 0);
    writeVal<u64>(m, base + 0x20, sa);
    writeVal<u64>(m, base + 0x28, 0);
    (void)addr;
}

} // namespace

void register_user32_anon(ApiRegistry& r)
{
    auto add = [&](const char* name, std::vector<ApiParam> params, ApiHandler fn,
                   bool retBool = false) {
        r.add({"user32.dll", name, std::move(params), std::move(fn), false, retBool});
    };
    add("MessageBoxA",
        {{"hWnd", ArgKind::Pointer}, {"lpText", ArgKind::AnsiString},
         {"lpCaption", ArgKind::AnsiString}, {"uType", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; });
    add("MessageBoxW",
        {{"hWnd", ArgKind::Pointer}, {"lpText", ArgKind::WideString},
         {"lpCaption", ArgKind::WideString}, {"uType", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; });
    add("MessageBeep", {{"uType", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("GetForegroundWindow", {}, [](Machine&, const u64*) -> u64 { return 0x000A0B0C; });
    add("GetDesktopWindow", {}, [](Machine&, const u64*) -> u64 { return 0x00010010; });
    add("FindWindowA", {{"lpClassName", ArgKind::AnsiString},
                        {"lpWindowName", ArgKind::AnsiString}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("FindWindowW", {{"lpClassName", ArgKind::WideString},
                        {"lpWindowName", ArgKind::WideString}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("GetWindowTextA",
        {{"hWnd", ArgKind::Pointer}, {"lpString", ArgKind::OutputAnsi},
         {"nMaxCount", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) write_ansi_string(m, a[1], "", (size_t)a[2]);
            return 0;
        });
    add("GetWindowTextW",
        {{"hWnd", ArgKind::Pointer}, {"lpString", ArgKind::OutputWide},
         {"nMaxCount", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) write_wide_string(m, a[1], "", (size_t)a[2]);
            return 0;
        });
    add("SetWindowTextA", {{"hWnd", ArgKind::Pointer}, {"lpString", ArgKind::AnsiString}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("GetSystemMetrics", {{"nIndex", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            switch (a[0]) {
            case 0: return m.profile().screenWidth;
            case 1: return m.profile().screenHeight;
            case 2: return 1920;
            case 3: return 1080;
            case 4: return 23;
            case 5: return 1;
            case 6: return 3;
            case 7: return 3;
            case 8: return 45;
            case 9: return 75;
            case 10: return 15;
            case 11: return 15;
            case 12: return 1;
            default: return 0;
            }
        });
    add("GetDC", {{"hWnd", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0x00DC0001; });
    add("ReleaseDC", {{"hWnd", ArgKind::Pointer}, {"hDC", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; });
    add("ShowWindow", {{"hWnd", ArgKind::Pointer}, {"nCmdShow", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 0; }, true);
    add("UpdateWindow", {{"hWnd", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("GetAsyncKeyState", {{"vKey", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("GetKeyState", {{"nVirtKey", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("GetKeyboardType", {{"nTypeFlag", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 1; });
    add("GetCursorPos", {{"lpPoint", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) {
                writeVal<u32>(m, a[0], 960);
                writeVal<u32>(m, a[0] + 4, 540);
            }
            return 1;
        }, true);
    add("SystemParametersInfoA",
        {{"uiAction", ArgKind::Hex}, {"uiParam", ArgKind::Decimal},
         {"pvParam", ArgKind::Pointer}, {"fWinIni", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("SystemParametersInfoW",
        {{"uiAction", ArgKind::Hex}, {"uiParam", ArgKind::Decimal},
         {"pvParam", ArgKind::Pointer}, {"fWinIni", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("CharUpperA", {{"lpsz", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = ansiArg(m, a[0]);
            for (auto& c : s) c = (char)std::toupper((unsigned char)c);
            write_ansi_string(m, a[0], s, s.size() + 1);
            return a[0];
        });
    add("CharLowerA", {{"lpsz", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = ansiArg(m, a[0]);
            for (auto& c : s) c = (char)std::tolower((unsigned char)c);
            write_ansi_string(m, a[0], s, s.size() + 1);
            return a[0];
        });
    add("wsprintfA",
        {{"lpOut", ArgKind::OutputBuffer}, {"lpFmt", ArgKind::AnsiString},
         {"arg1", ArgKind::Hex}, {"arg2", ArgKind::Hex}, {"arg3", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            std::string fmt = ansiArg(m, a[1]);
            std::string out;
            int arg = 0;
            // x64 varargs: r8/r9 hold the first two, the rest live above the
            // 32-byte shadow space. Fixed a[] only carries three slots.
            auto next_arg = [&]() -> u64 {
                u64 v = 0;
                if (arg == 0) v = a[2];
                else if (arg == 1) v = a[3];
                else if (arg == 2) v = a[4];
                else {
                    u64 sp = m.cpu().r.gpr[RSP];
                    m.memory().read(sp + 0x28 + (u64)(arg - 2) * 8, v);
                }
                arg++;
                return v;
            };
            for (size_t i = 0; i < fmt.size(); i++) {
                if (fmt[i] == '%' && i + 1 < fmt.size()) {
                    char c = fmt[i + 1];
                    if (c == 's') {
                        u64 p = next_arg();
                        out += p ? ansiArg(m, p, 512) : "(null)";
                        i++;
                        continue;
                    }
                    if (c == 'd' || c == 'i' || c == 'u') {
                        s64 v = (s64)next_arg();
                        out += std::to_string(v);
                        i++;
                        continue;
                    }
                    if (c == 'x' || c == 'X') {
                        u64 v = next_arg();
                        out += hex(v);
                        i++;
                        continue;
                    }
                    if (c == '%') { out += '%'; i++; continue; }
                }
                out += fmt[i];
            }
            write_ansi_string(m, a[0], out, out.size() + 1);
            return out.size();
        });
    add("wsprintfW",
        {{"lpOut", ArgKind::OutputWide}, {"lpFmt", ArgKind::WideString},
         {"arg1", ArgKind::Hex}, {"arg2", ArgKind::Hex}, {"arg3", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            std::string fmt = wideArg(m, a[1], 4096);
            int arg = 0;
            auto next_arg = [&]() -> u64 {
                u64 v = 0;
                if (!m.is64()) {
                    if (arg < 14) v = a[arg + 2];
                } else if (arg == 0) v = a[2];
                else if (arg == 1) v = a[3];
                else if (arg == 2) v = a[4];
                else {
                    u64 sp = m.cpu().r.gpr[RSP];
                    m.memory().read(sp + 0x28 + (u64)(arg - 2) * 8, v);
                }
                arg++;
                return v;
            };
            std::string out;
            for (size_t i = 0; i < fmt.size(); i++) {
                if (fmt[i] != '%' || i + 1 >= fmt.size()) { out += fmt[i]; continue; }
                size_t j = i + 1;
                bool zero = false;
                int width = 0;
                while (j < fmt.size() &&
                       (fmt[j] == '0' || fmt[j] == '-' || fmt[j] == '+' ||
                        fmt[j] == ' ' || fmt[j] == '#')) {
                    if (fmt[j] == '0') zero = true;
                    j++;
                }
                while (j < fmt.size() && fmt[j] >= '0' && fmt[j] <= '9') {
                    width = width * 10 + (fmt[j] - '0');
                    j++;
                }
                while (j < fmt.size() &&
                       (fmt[j] == 'l' || fmt[j] == 'h' || fmt[j] == 'I' ||
                        fmt[j] == '6' || fmt[j] == '4')) j++;
                if (j >= fmt.size()) { out += '%'; break; }
                const char conv = fmt[j];
                std::string piece;
                if (conv == 's') {
                    u64 p = next_arg();
                    piece = p ? wideArg(m, p, 4096) : "(null)";
                } else if (conv == 'S') {
                    u64 p = next_arg();
                    piece = p ? ansiArg(m, p, 4096) : "(null)";
                } else if (conv == 'c') {
                    std::wstring w(1, (wchar_t)(u16)next_arg());
                    piece = utf16_to_utf8(w);
                } else if (conv == 'C') {
                    piece.push_back((char)(u8)next_arg());
                } else if (conv == 'd' || conv == 'i') {
                    piece = std::to_string((s64)(s32)next_arg());
                } else if (conv == 'u') {
                    piece = std::to_string((u32)next_arg());
                } else if (conv == 'x' || conv == 'X') {
                    u32 v = (u32)next_arg();
                    const char* digits = conv == 'x' ? "0123456789abcdef" : "0123456789ABCDEF";
                    do { piece.insert(piece.begin(), digits[v & 15]); v >>= 4; } while (v);
                } else if (conv == '%') {
                    out += '%';
                    i = j;
                    continue;
                } else {
                    out += '%';
                    out += conv;
                    i = j;
                    continue;
                }
                if (zero && width > (int)piece.size()) {
                    bool neg = !piece.empty() && piece[0] == '-';
                    std::string pad((size_t)width - piece.size(), '0');
                    piece = neg ? "-" + pad + piece.substr(1) : pad + piece;
                }
                out += piece;
                i = j;
            }
            write_wide_string(m, a[0], out, 1024);
            return (u64)utf8_to_utf16(out).size();
        });
    add("GetWindowRect", {{"hWnd", ArgKind::Pointer}, {"lpRect", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) {
                writeVal<u32>(m, a[1], 0);
                writeVal<u32>(m, a[1] + 4, 0);
                writeVal<u32>(m, a[1] + 8, 1920);
                writeVal<u32>(m, a[1] + 12, 1080);
            }
            return 1;
        }, true);
    add("GetClientRect", {{"hWnd", ArgKind::Pointer}, {"lpRect", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) m.memory().zero(a[1], 16);
            return 1;
        }, true);
    add("LoadStringA", {{"hInstance", ArgKind::Pointer}, {"uID", ArgKind::Decimal},
                        {"lpBuffer", ArgKind::OutputAnsi}, {"nBufferMax", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[2]) write_ansi_string(m, a[2], "", (size_t)a[3]);
            return 0;
        });
    add("LoadCursorA", {{"hInstance", ArgKind::Pointer}, {"lpCursorName", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0x00010020; });
    add("LoadIconA", {{"hInstance", ArgKind::Pointer}, {"lpIconName", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0x00010030; });
    add("SetWindowsHookExA",
        {{"idHook", ArgKind::Decimal}, {"lpfn", ArgKind::Pointer},
         {"hmod", ArgKind::Pointer}, {"dwThreadId", ArgKind::Tid}},
        [](Machine&, const u64*) -> u64 { return 0x00020010; });
    add("UnhookWindowsHookEx", {{"hhk", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("GetMessageA", {{"lpMsg", ArgKind::Pointer}, {"hWnd", ArgKind::Pointer},
                        {"wMsgFilterMin", ArgKind::Decimal}, {"wMsgFilterMax", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) m.memory().zero(a[0], 48);
            m.sleepThreadMs(10);
            return 0; // WM_QUIT
        });
    add("DispatchMessageA", {{"lpMsg", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
}

void register_network_anon(ApiRegistry& r)
{
    auto add = [&](const char* mod, const char* name, std::vector<ApiParam> params,
                   ApiHandler fn, bool retBool = false) {
        r.add({mod, name, std::move(params), std::move(fn), false, retBool});
    };

    add("ws2_32.dll", "WSAStartup", {{"wVersionRequested", ArgKind::Hex},
                                     {"lpWSAData", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) {
                m.memory().zero(a[1], 0x198);
                writeVal<u16>(m, a[1], 0x0202);
                writeVal<u16>(m, a[1] + 2, 0x0202);
                write_ansi_string(m, a[1] + 4, "WinSock 2.0", 257);
            }
            return 0;
        });
    add("ws2_32.dll", "WSACleanup", {}, [](Machine&, const u64*) -> u64 { return 0; });
    add("ws2_32.dll", "WSAGetLastError", {},
        [](Machine& m, const u64*) -> u64 { return m.env().lastError(); });
    add("ws2_32.dll", "WSASetLastError", {{"iError", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            m.setLastError((u32)a[0]);
            return 0;
        });
    add("ws2_32.dll", "WSASocketA",
        {{"af", ArgKind::Decimal}, {"type", ArgKind::Decimal}, {"protocol", ArgKind::Decimal},
         {"lpProtocolInfo", ArgKind::Pointer}, {"g", ArgKind::Hex}, {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64*) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Socket;
            h.desc = "socket";
            return m.env().allocHandle(h);
        });
    add("ws2_32.dll", "WSASocketW",
        {{"af", ArgKind::Decimal}, {"type", ArgKind::Decimal}, {"protocol", ArgKind::Decimal},
         {"lpProtocolInfo", ArgKind::Pointer}, {"g", ArgKind::Hex}, {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64*) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Socket;
            h.desc = "socket";
            return m.env().allocHandle(h);
        });
    add("ws2_32.dll", "socket",
        {{"af", ArgKind::Decimal}, {"type", ArgKind::Decimal}, {"protocol", ArgKind::Decimal}},
        [](Machine& m, const u64*) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Socket;
            h.desc = "socket";
            return m.env().allocHandle(h);
        });
    add("ws2_32.dll", "connect",
        {{"s", ArgKind::Handle}, {"name", ArgKind::Pointer}, {"namelen", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            u32 addr = 0;
            u16 port = 0;
            if (a[1]) {
                m.memory().read(a[1] + 2, port);
                m.memory().read(a[1] + 4, addr);
            }
            port = (u16)((port >> 8) | (port << 8));
            std::string ip = std::to_string(addr & 0xFF) + "." +
                             std::to_string((addr >> 8) & 0xFF) + "." +
                             std::to_string((addr >> 16) & 0xFF) + "." +
                             std::to_string((addr >> 24) & 0xFF);
            if (h) {
                h->path = ip;
                h->subKey = "connected";
                h->value = port;
                h->signalled = true;
                h->desc = "socket " + ip + ":" + std::to_string(port);
            }
            m.setLastError(0);
            return 0;
        });
    add("ws2_32.dll", "send",
        {{"s", ArgKind::Handle}, {"buf", ArgKind::Buffer, 2}, {"len", ArgKind::Decimal},
         {"flags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (h) h->subKey = "sent";
            return a[2];
        });
    add("ws2_32.dll", "recv",
        {{"s", ArgKind::Handle}, {"buf", ArgKind::OutputBuffer, 2}, {"len", ArgKind::Decimal},
         {"flags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h || (h->subKey != "sent" && h->subKey != "read")) return 0;
            // A captured server payload can be replayed from the sandbox VFS;
            // otherwise answer like a benign HTTP endpoint.
            static const std::string fallback =
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                "Content-Length: 0\r\nConnection: close\r\n\r\n";
            std::vector<u8> data;
            bool placeholder = false;
            if (auto f = m.env().readFile("C:\\sandbox\\net_response.bin")) {
                data = *f;
            } else {
                data.assign(fallback.begin(), fallback.end());
                placeholder = true;
            }
            if (h->pos >= data.size()) { h->subKey = "read"; return 0; }
            size_t left = data.size() - (size_t)h->pos;
            u32 n = (u32)std::min<size_t>((size_t)a[2], left);
            if (a[1] && n) {
                m.memory().write(a[1], data.data() + h->pos, n);
                // Stagers routinely call straight into the reply buffer, so the
                // runtime needs to know whether these are attacker bytes or the
                // synthetic placeholder it produced itself.
                m.noteReceivedData(a[1], n, placeholder);
            }
            h->pos += n;
            h->subKey = "read";
            return n;
        });
    add("ws2_32.dll", "closesocket", {{"s", ArgKind::Handle}},
        [](Machine& m, const u64* a) -> u64 {
            m.env().closeHandle(a[0]);
            return 0;
        });
    add("ws2_32.dll", "bind",
        {{"s", ArgKind::Handle}, {"name", ArgKind::Pointer}, {"namelen", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("ws2_32.dll", "listen", {{"s", ArgKind::Handle}, {"backlog", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("ws2_32.dll", "accept",
        {{"s", ArgKind::Handle}, {"addr", ArgKind::Pointer}, {"addrlen", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Socket;
            h.desc = "accepted socket";
            h.signalled = true;
            return m.env().allocHandle(h);
        });
    add("ws2_32.dll", "select",
        {{"nfds", ArgKind::Decimal}, {"readfds", ArgKind::Pointer},
         {"writefds", ArgKind::Pointer}, {"exceptfds", ArgKind::Pointer},
         {"timeout", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[4]) {
                u32 sec = 0;
                m.memory().read(a[4], sec);
                if (sec > 60) sec = 60;
                m.sleepThreadMs(sec * 1000ull);
            }
            return 0;
        });
    add("ws2_32.dll", "gethostbyname", {{"name", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string host = ansiArg(m, a[0]);
            // A literal dotted quad must resolve to itself; the sandbox only
            // needs the address, not a resolver.
            unsigned x = 127, y = 0, z = 0, w = 1;
            if (std::sscanf(host.c_str(), "%u.%u.%u.%u", &x, &y, &z, &w) != 4 ||
                x > 255 || y > 255 || z > 255 || w > 255) {
                x = 127; y = 0; z = 0; w = 1;
            }
            u64 addr = m.allocGuest(4);
            writeVal<u32>(m, addr, x | (y << 8) | (z << 16) | (w << 24));
            u64 list = m.allocGuest(16);
            writeVal<u64>(m, list, addr);
            writeVal<u64>(m, list + 8, 0);
            u64 name = allocAnsiString(m, host);
            u64 hostent = m.allocGuest(0x20);
            m.memory().zero(hostent, 0x20);
            writeVal<u64>(m, hostent, name);
            writeVal<u64>(m, hostent + 0x08, 0);
            writeVal<u16>(m, hostent + 0x10, 2);
            writeVal<u16>(m, hostent + 0x12, 4);
            writeVal<u64>(m, hostent + 0x18, list);
            return hostent;
        });
    add("ws2_32.dll", "gethostname",
        {{"name", ArgKind::OutputAnsi}, {"namelen", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            write_ansi_string(m, a[0], m.profile().computerName, (size_t)a[1]);
            return 0;
        });
    add("ws2_32.dll", "getaddrinfo",
        {{"pNodeName", ArgKind::AnsiString}, {"pServiceName", ArgKind::AnsiString},
         {"pHints", ArgKind::Pointer}, {"ppResult", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string host = a[0] ? ansiArg(m, a[0]) : "";
            u64 ai = m.allocGuest(0x30);
            writeAddrinfo(m, ai, "127.0.0.1", 80);
            if (a[3]) writeVal<u64>(m, a[3], ai);
            (void)host;
            return 0;
        });
    add("ws2_32.dll", "freeaddrinfo", {{"pAddrInfo", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("ws2_32.dll", "inet_addr", {{"cp", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = ansiArg(m, a[0]);
            unsigned x = 127, y = 0, z = 0, w = 1;
            std::sscanf(s.c_str(), "%u.%u.%u.%u", &x, &y, &z, &w);
            return (u64)(x | (y << 8) | (z << 16) | (w << 24));
        });
    add("ws2_32.dll", "inet_ntoa", {{"in", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 ip = 0;
            if (a[0]) m.memory().read(a[0], ip);
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                          ip & 0xFF, (ip >> 8) & 0xFF, (ip >> 16) & 0xFF, (ip >> 24) & 0xFF);
            return allocAnsiString(m, buf);
        });
    add("ws2_32.dll", "htons", {{"hostshort", ArgKind::Hex}},
        [](Machine&, const u64* a) -> u64 {
            return (u16)(((u16)a[0] >> 8) | ((u16)a[0] << 8));
        });
    add("ws2_32.dll", "ntohs", {{"netshort", ArgKind::Hex}},
        [](Machine&, const u64* a) -> u64 {
            return (u16)(((u16)a[0] >> 8) | ((u16)a[0] << 8));
        });
    add("ws2_32.dll", "htonl", {{"hostlong", ArgKind::Hex}},
        [](Machine&, const u64* a) -> u64 {
            u32 v = (u32)a[0];
            return (u32)((v >> 24) | ((v >> 8) & 0xFF00) | ((v << 8) & 0xFF0000) | (v << 24));
        });
    add("ws2_32.dll", "ntohl", {{"netlong", ArgKind::Hex}},
        [](Machine&, const u64* a) -> u64 {
            u32 v = (u32)a[0];
            return (u32)((v >> 24) | ((v >> 8) & 0xFF00) | ((v << 8) & 0xFF0000) | (v << 24));
        });
    add("ws2_32.dll", "setsockopt",
        {{"s", ArgKind::Handle}, {"level", ArgKind::Decimal}, {"optname", ArgKind::Decimal},
         {"optval", ArgKind::Pointer}, {"optlen", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("ws2_32.dll", "getsockopt",
        {{"s", ArgKind::Handle}, {"level", ArgKind::Decimal}, {"optname", ArgKind::Decimal},
         {"optval", ArgKind::Pointer}, {"optlen", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("ws2_32.dll", "ioctlsocket",
        {{"s", ArgKind::Handle}, {"cmd", ArgKind::Hex}, {"argp", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[2] && (a[1] == 0x4004667F)) writeVal<u32>(m, a[2], 0);
            return 0;
        });
    add("ws2_32.dll", "sendto",
        {{"s", ArgKind::Handle}, {"buf", ArgKind::Buffer, 2}, {"len", ArgKind::Decimal},
         {"flags", ArgKind::Hex}, {"to", ArgKind::Pointer}, {"tolen", ArgKind::Decimal}},
        [](Machine&, const u64* a) -> u64 { return a[2]; });
    add("ws2_32.dll", "recvfrom",
        {{"s", ArgKind::Handle}, {"buf", ArgKind::OutputBuffer}, {"len", ArgKind::Decimal},
         {"flags", ArgKind::Hex}, {"from", ArgKind::Pointer}, {"fromlen", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("ws2_32.dll", "shutdown", {{"s", ArgKind::Handle}, {"how", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("ws2_32.dll", "getsockname",
        {{"s", ArgKind::Handle}, {"name", ArgKind::Pointer}, {"namelen", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) m.memory().zero(a[1], 16);
            if (a[2]) writeVal<u32>(m, a[2], 16);
            return 0;
        });
    add("ws2_32.dll", "getpeername",
        {{"s", ArgKind::Handle}, {"name", ArgKind::Pointer}, {"namelen", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) m.memory().zero(a[1], 16);
            if (a[2]) writeVal<u32>(m, a[2], 16);
            return 0;
        });
    add("ws2_32.dll", "WSAIoctl",
        {{"s", ArgKind::Handle}, {"dwIoControlCode", ArgKind::Hex},
         {"lpvInBuffer", ArgKind::Pointer}, {"cbInBuffer", ArgKind::Decimal},
         {"lpvOutBuffer", ArgKind::Pointer}, {"cbOutBuffer", ArgKind::Decimal},
         {"lpcbBytesReturned", ArgKind::Pointer}, {"lpOverlapped", ArgKind::Pointer},
         {"lpCompletionRoutine", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[6]) writeVal<u32>(m, a[6], 0);
            return 0;
        });

    auto inetOpen = [](Machine& m, const u64* a) -> u64 {
        HandleInfo h;
        h.type = HandleInfo::Internet;
        h.desc = a[1] ? ansiArg(m, a[1]) : "internet";
        h.path = h.desc;
        h.subKey = "open";
        return m.env().allocHandle(h);
    };
    add("wininet.dll", "InternetOpenA",
        {{"lpszAgent", ArgKind::AnsiString}, {"dwAccessType", ArgKind::Hex},
         {"lpszProxy", ArgKind::AnsiString}, {"lpszProxyBypass", ArgKind::AnsiString},
         {"dwFlags", ArgKind::Hex}},
        [inetOpen](Machine& m, const u64* a) -> u64 { return inetOpen(m, a); });
    add("wininet.dll", "InternetOpenW",
        {{"lpszAgent", ArgKind::WideString}, {"dwAccessType", ArgKind::Hex},
         {"lpszProxy", ArgKind::WideString}, {"lpszProxyBypass", ArgKind::WideString},
         {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Internet;
            h.desc = a[0] ? wideArg(m, a[0]) : "internet";
            h.subKey = "open";
            return m.env().allocHandle(h);
        });
    add("wininet.dll", "InternetConnectA",
        {{"hInternet", ArgKind::Handle}, {"lpszServerName", ArgKind::AnsiString},
         {"nServerPort", ArgKind::Decimal}, {"lpszUserName", ArgKind::AnsiString},
         {"lpszPassword", ArgKind::AnsiString}, {"dwService", ArgKind::Hex},
         {"dwFlags", ArgKind::Hex}, {"dwContext", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Internet;
            h.desc = ansiArg(m, a[1]);
            h.path = h.desc;
            h.value = a[2];
            h.subKey = "connected";
            return m.env().allocHandle(h);
        });
    add("wininet.dll", "InternetOpenUrlA",
        {{"hInternet", ArgKind::Handle}, {"lpszUrl", ArgKind::AnsiString},
         {"lpszHeaders", ArgKind::AnsiString}, {"dwHeadersLength", ArgKind::Decimal},
         {"dwFlags", ArgKind::Hex}, {"dwContext", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Internet;
            h.desc = ansiArg(m, a[1]);
            h.path = h.desc;
            h.subKey = "openurl";
            return m.env().allocHandle(h);
        });
    add("wininet.dll", "HttpOpenRequestA",
        {{"hConnect", ArgKind::Handle}, {"lpszVerb", ArgKind::AnsiString},
         {"lpszObjectName", ArgKind::AnsiString}, {"lpszVersion", ArgKind::AnsiString},
         {"lpszReferrer", ArgKind::AnsiString}, {"lplpszAcceptTypes", ArgKind::Pointer},
         {"dwFlags", ArgKind::Hex}, {"dwContext", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Internet;
            h.desc = ansiArg(m, a[2]);
            h.path = h.desc;
            h.subKey = "request";
            return m.env().allocHandle(h);
        });
    add("wininet.dll", "HttpSendRequestA",
        {{"hRequest", ArgKind::Handle}, {"lpszHeaders", ArgKind::AnsiString},
         {"dwHeadersLength", ArgKind::Decimal}, {"lpOptional", ArgKind::Buffer, 4},
         {"dwOptionalLength", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (h) h->subKey = "sent";
            return 1;
        }, true);
    add("wininet.dll", "InternetReadFile",
        {{"hFile", ArgKind::Handle}, {"lpBuffer", ArgKind::OutputBuffer, 2},
         {"dwNumberOfBytesToRead", ArgKind::Decimal},
         {"lpdwNumberOfBytesRead", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h || h->subKey == "read") {
                if (a[3]) writeVal<u32>(m, a[3], 0);
                return 1;
            }
            writeCannedHttp(m, h, a[1], (u32)a[2], a[3]);
            return 1;
        }, true);
    add("wininet.dll", "InternetCloseHandle", {{"hInternet", ArgKind::Handle}},
        [](Machine& m, const u64* a) -> u64 {
            m.env().closeHandle(a[0]);
            return 1;
        }, true);
    add("wininet.dll", "InternetQueryDataAvailable",
        {{"hFile", ArgKind::Handle}, {"lpdwNumberOfBytesAvailable", ArgKind::Pointer},
         {"dwFlags", ArgKind::Hex}, {"dwContext", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) writeVal<u32>(m, a[1], 0);
            return 1;
        }, true);
    add("wininet.dll", "InternetSetOptionA",
        {{"hInternet", ArgKind::Handle}, {"dwOption", ArgKind::Decimal},
         {"lpBuffer", ArgKind::Pointer}, {"dwBufferLength", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);

    add("winhttp.dll", "WinHttpOpen",
        {{"pszAgentW", ArgKind::WideString}, {"dwAccessType", ArgKind::Hex},
         {"pszProxyW", ArgKind::WideString}, {"pszProxyBypassW", ArgKind::WideString},
         {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Internet;
            h.desc = "winhttp";
            h.path = a[0] ? wideArg(m, a[0]) : "winhttp";
            h.subKey = "open";
            return m.env().allocHandle(h);
        });
    add("winhttp.dll", "WinHttpConnect",
        {{"hSession", ArgKind::Handle}, {"pswzServerName", ArgKind::WideString},
         {"wPort", ArgKind::Decimal}, {"dwReserved", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Internet;
            h.desc = wideArg(m, a[1]);
            h.path = h.desc;
            h.value = a[2];
            h.subKey = "connected";
            return m.env().allocHandle(h);
        });
    add("winhttp.dll", "WinHttpOpenRequest",
        {{"hConnect", ArgKind::Handle}, {"pwszVerb", ArgKind::WideString},
         {"pwszObjectName", ArgKind::WideString}, {"pwszVersion", ArgKind::WideString},
         {"pwszReferrer", ArgKind::WideString}, {"ppwszAcceptTypes", ArgKind::Pointer},
         {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo h;
            h.type = HandleInfo::Internet;
            h.desc = a[2] ? wideArg(m, a[2]) : "/";
            h.path = h.desc;
            h.subKey = "request";
            return m.env().allocHandle(h);
        });
    add("winhttp.dll", "WinHttpSendRequest",
        {{"hRequest", ArgKind::Handle}, {"pwszHeaders", ArgKind::WideString},
         {"dwHeadersLength", ArgKind::Decimal}, {"lpOptional", ArgKind::Buffer, 4},
         {"dwOptionalLength", ArgKind::Decimal}, {"dwTotalLength", ArgKind::Decimal},
         {"dwContext", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (h) h->subKey = "sent";
            return 1;
        }, true);
    add("winhttp.dll", "WinHttpReceiveResponse",
        {{"hRequest", ArgKind::Handle}, {"lpReserved", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (h) h->subKey = "response";
            return 1;
        }, true);
    add("winhttp.dll", "WinHttpReadData",
        {{"hRequest", ArgKind::Handle}, {"lpBuffer", ArgKind::OutputBuffer},
         {"dwNumberOfBytesToRead", ArgKind::Decimal},
         {"lpdwNumberOfBytesRead", ArgKind::OutSize}},
        [](Machine& m, const u64* a) -> u64 {
            HandleInfo* h = m.env().getHandle(a[0]);
            if (!h || h->subKey == "read") {
                if (a[3]) writeVal<u32>(m, a[3], 0);
                return 1;
            }
            writeCannedHttp(m, h, a[1], (u32)a[2], a[3]);
            return 1;
        }, true);
    add("winhttp.dll", "WinHttpCloseHandle", {{"hInternet", ArgKind::Handle}},
        [](Machine& m, const u64* a) -> u64 {
            m.env().closeHandle(a[0]);
            return 1;
        }, true);
    add("winhttp.dll", "WinHttpQueryHeaders",
        {{"hRequest", ArgKind::Handle}, {"dwInfoLevel", ArgKind::Hex},
         {"pwszName", ArgKind::WideString}, {"lpBuffer", ArgKind::OutputWide},
         {"lpdwBufferLength", ArgKind::Pointer}, {"lpdwIndex", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[4]) writeVal<u32>(m, a[4], 0);
            return 1;
        }, true);
    add("winhttp.dll", "WinHttpSetOption",
        {{"hInternet", ArgKind::Handle}, {"dwOption", ArgKind::Hex},
         {"lpBuffer", ArgKind::Pointer}, {"dwBufferLength", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("winhttp.dll", "WinHttpAddRequestHeaders",
        {{"hRequest", ArgKind::Handle}, {"pwszHeaders", ArgKind::WideString},
         {"dwHeadersLength", ArgKind::Decimal}, {"dwModifiers", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("winhttp.dll", "WinHttpSetTimeouts",
        {{"hInternet", ArgKind::Handle}, {"nResolveTimeout", ArgKind::Decimal},
         {"nConnectTimeout", ArgKind::Decimal}, {"nSendTimeout", ArgKind::Decimal},
         {"nReceiveTimeout", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("winhttp.dll", "WinHttpQueryDataAvailable",
        {{"hRequest", ArgKind::Handle}, {"lpdwNumberOfBytesAvailable", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) writeVal<u32>(m, a[1], 0);
            return 1;
        }, true);
}

void register_msvcrt_anon(ApiRegistry& r)
{
    auto add = [&](const char* name, std::vector<ApiParam> params, ApiHandler fn,
                   bool retBool = false) {
        r.add({"msvcrt.dll", name, std::move(params), std::move(fn), false, retBool});
    };

    add("malloc", {{"size", ArgKind::SizeArg}}, [](Machine& m, const u64* a) -> u64 {
        return m.allocGuest(a[0] ? a[0] : 1);
    });
    add("calloc", {{"num", ArgKind::SizeArg}, {"size", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            u64 sz = a[0] * a[1];
            if (sz > 0x40000000ull) return 0;
            u64 p = m.allocGuest(sz ? sz : 1);
            if (p) m.memory().zero(p, (size_t)sz);
            return p;
        });
    add("realloc", {{"ptr", ArgKind::Pointer}, {"size", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            u64 p = m.allocGuest(a[1] ? a[1] : 1);
            if (p && a[0]) {
                std::vector<u8> tmp((size_t)std::min<u64>(a[1], 0x100000));
                if (m.memory().read(a[0], tmp.data(), tmp.size()))
                    m.memory().write(p, tmp.data(), tmp.size());
            }
            return p;
        });
    add("free", {{"ptr", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("memcpy", {{"dst", ArgKind::Pointer}, {"src", ArgKind::Buffer, 2},
                   {"size", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)std::min<u64>(a[2], 64 * 1024 * 1024);
            std::vector<u8> tmp(n);
            if (n && m.memory().read(a[1], tmp.data(), n)) m.memory().write(a[0], tmp.data(), n);
            return a[0];
        });
    add("memmove", {{"dst", ArgKind::Pointer}, {"src", ArgKind::Pointer},
                    {"size", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)std::min<u64>(a[2], 64 * 1024 * 1024);
            std::vector<u8> tmp(n);
            if (n && m.memory().read(a[1], tmp.data(), n)) m.memory().write(a[0], tmp.data(), n);
            return a[0];
        });
    add("memset", {{"dst", ArgKind::Pointer}, {"value", ArgKind::Decimal},
                   {"size", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)std::min<u64>(a[2], 64 * 1024 * 1024);
            m.memory().zero(a[0], n);
            if (a[1]) {
                std::vector<u8> tmp(n, (u8)a[1]);
                m.memory().write(a[0], tmp.data(), n);
            }
            return a[0];
        });
    add("memcmp", {{"buf1", ArgKind::Buffer, 2}, {"buf2", ArgKind::Buffer, 2},
                   {"size", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)std::min<u64>(a[2], 4096);
            for (size_t i = 0; i < n; i++) {
                u8 x = 0, y = 0;
                m.memory().read(a[0] + i, x);
                m.memory().read(a[1] + i, y);
                if (x != y) return (u64)((s64)x - (s64)y);
            }
            return 0;
        });
    add("strlen", {{"str", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 { return ansiArg(m, a[0]).size(); });
    add("strcmp", {{"a", ArgKind::AnsiString}, {"b", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string x = ansiArg(m, a[0]), y = ansiArg(m, a[1]);
            int r = x.compare(y);
            return (u64)(s64)(r < 0 ? -1 : r > 0 ? 1 : 0);
        });
    add("strncmp", {{"a", ArgKind::AnsiString}, {"b", ArgKind::AnsiString},
                    {"n", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            std::string x = ansiArg(m, a[0]), y = ansiArg(m, a[1]);
            int r = x.compare(0, (size_t)a[2], y, 0, (size_t)a[2]);
            return (u64)(s64)(r < 0 ? -1 : r > 0 ? 1 : 0);
        });
    add("_access", {{"path", ArgKind::AnsiString}, {"mode", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p = ansiArg(m, a[0]);
            // mode 0 = F_OK. The stager uses this as a kill-switch check and
            // quits when the marker file is present.
            if (!m.env().fileExists(p)) {
                setLastError(m, ERROR_FILE_NOT_FOUND);
                return ~0ull;
            }
            return 0;
        });
    add("_waccess", {{"path", ArgKind::WideString}, {"mode", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p = wideArg(m, a[0]);
            if (!m.env().fileExists(p)) {
                setLastError(m, ERROR_FILE_NOT_FOUND);
                return ~0ull;
            }
            return 0;
        });

    add("_stricmp", {{"a", ArgKind::AnsiString}, {"b", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string x = lower_ascii(ansiArg(m, a[0])), y = lower_ascii(ansiArg(m, a[1]));
            int r = x.compare(y);
            return (u64)(s64)(r < 0 ? -1 : r > 0 ? 1 : 0);
        });
    add("strcpy", {{"dst", ArgKind::OutputAnsi}, {"src", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = ansiArg(m, a[1]);
            write_ansi_string(m, a[0], s, s.size() + 1);
            return a[0];
        });
    add("strncpy", {{"dst", ArgKind::OutputAnsi}, {"src", ArgKind::AnsiString},
                    {"n", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = ansiArg(m, a[1]);
            write_ansi_string(m, a[0], s, (size_t)a[2]);
            return a[0];
        });
    add("strcat", {{"dst", ArgKind::OutputAnsi}, {"src", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = ansiArg(m, a[0]) + ansiArg(m, a[1]);
            write_ansi_string(m, a[0], s, s.size() + 1);
            return a[0];
        });
    add("strchr", {{"str", ArgKind::AnsiString}, {"c", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = ansiArg(m, a[0]);
            char c = (char)a[1];
            size_t pos = s.find(c);
            if (pos == std::string::npos) return 0;
            return a[0] + pos;
        });
    add("strrchr", {{"str", ArgKind::AnsiString}, {"c", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = ansiArg(m, a[0]);
            char c = (char)a[1];
            size_t pos = s.rfind(c);
            if (pos == std::string::npos) return 0;
            return a[0] + pos;
        });
    add("strstr", {{"haystack", ArgKind::AnsiString}, {"needle", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = ansiArg(m, a[0]), n = ansiArg(m, a[1]);
            size_t pos = s.find(n);
            if (pos == std::string::npos) return 0;
            return a[0] + pos;
        });
    add("atoi", {{"str", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            return (u64)(s64)std::strtoll(ansiArg(m, a[0]).c_str(), nullptr, 10);
        });
    add("atol", {{"str", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            return (u64)(s64)std::strtoll(ansiArg(m, a[0]).c_str(), nullptr, 10);
        });
    add("_atoi64", {{"str", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            return (u64)(s64)std::strtoll(ansiArg(m, a[0]).c_str(), nullptr, 10);
        });
    add("strtol", {{"str", ArgKind::AnsiString}, {"endptr", ArgKind::Pointer},
                   {"base", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = ansiArg(m, a[0]);
            char* end = nullptr;
            long long v = std::strtoll(s.c_str(), &end, (int)a[2]);
            if (a[1]) writeVal<u64>(m, a[1], a[0] + (u64)(end - s.c_str()));
            return (u64)v;
        });
    add("rand", {}, [](Machine&, const u64*) -> u64 { return (u64)(rand() & 0x7FFF); });
    add("srand", {{"seed", ArgKind::Decimal}},
        [](Machine&, const u64* a) -> u64 { srand((unsigned)a[0]); return 0; });
    add("time", {{"destTime", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 unixSec = m.systemTime100ns() / 10000000ull - 11644473600ull;
            if (a[0]) writeVal<u64>(m, a[0], unixSec);
            return unixSec;
        });
    add("_time64", {{"destTime", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 unixSec = m.systemTime100ns() / 10000000ull - 11644473600ull;
            if (a[0]) writeVal<u64>(m, a[0], unixSec);
            return unixSec;
        });
    add("clock", {}, [](Machine& m, const u64*) -> u64 { return m.tickCountMs(); });
    add("exit", {{"code", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 { m.exitProcess((u32)a[0]); return 0; });
    add("_exit", {{"code", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 { m.exitProcess((u32)a[0]); return 0; });
    add("abort", {}, [](Machine& m, const u64*) -> u64 { m.exitProcess(3); return 0; });
    add("_beginthreadex",
        {{"security", ArgKind::Pointer}, {"stack_size", ArgKind::SizeArg},
         {"start_address", ArgKind::Pointer}, {"arglist", ArgKind::Pointer},
         {"initflag", ArgKind::Hex}, {"thrdaddr", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 tid = 0;
            u64 h = m.createGuestThread(a[2], a[3], a[1], tid, false);
            if (a[5]) writeVal<u32>(m, a[5], tid);
            return h;
        });
    add("wcslen", {{"str", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            return utf8_to_utf16(wideArg(m, a[0])).size();
        });
    add("wcscmp", {{"a", ArgKind::WideString}, {"b", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string x = wideArg(m, a[0]), y = wideArg(m, a[1]);
            int r = x.compare(y);
            return (u64)(s64)(r < 0 ? -1 : r > 0 ? 1 : 0);
        });
    add("_wcsicmp", {{"a", ArgKind::WideString}, {"b", ArgKind::WideString}},
        [](Machine& m, const u64* a) -> u64 {
            std::string x = lower_ascii(wideArg(m, a[0])), y = lower_ascii(wideArg(m, a[1]));
            int r = x.compare(y);
            return (u64)(s64)(r < 0 ? -1 : r > 0 ? 1 : 0);
        });
    add("puts", {{"str", ArgKind::AnsiString}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("printf", {{"format", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            size_t idx = 1;
            auto next = [&]() -> u64 { return idx < 16 ? a[idx++] : 0; };
            std::string out = format_guest_printf(m, ansiArg(m, a[0], 1u << 16), next);
            return out.size();
        });
}

void register_shell32_anon(ApiRegistry& r)
{
    auto add = [&](const char* name, std::vector<ApiParam> params, ApiHandler fn,
                   bool retBool = false) {
        r.add({"shell32.dll", name, std::move(params), std::move(fn), false, retBool});
    };
    add("ShellExecuteA",
        {{"hwnd", ArgKind::Pointer}, {"lpOperation", ArgKind::AnsiString},
         {"lpFile", ArgKind::AnsiString}, {"lpParameters", ArgKind::AnsiString},
         {"lpDirectory", ArgKind::AnsiString}, {"nShowCmd", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 42; });
    add("ShellExecuteW",
        {{"hwnd", ArgKind::Pointer}, {"lpOperation", ArgKind::WideString},
         {"lpFile", ArgKind::WideString}, {"lpParameters", ArgKind::WideString},
         {"lpDirectory", ArgKind::WideString}, {"nShowCmd", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 42; });
    add("IsUserAnAdmin", {}, [](Machine&, const u64*) -> u64 { return 0; }, true);
    add("SHGetFolderPathA",
        {{"hwnd", ArgKind::Pointer}, {"csidl", ArgKind::Decimal}, {"hToken", ArgKind::Handle},
         {"dwFlags", ArgKind::Hex}, {"pszPath", ArgKind::OutputAnsi}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p;
            switch (a[1] & 0xFF) {
            case 0x00: p = "C:\\Users\\" + m.profile().userName + "\\Desktop"; break;
            case 0x05: p = "C:\\Users\\" + m.profile().userName + "\\Documents"; break;
            case 0x1A: p = "C:\\Users\\" + m.profile().userName + "\\AppData\\Roaming"; break;
            case 0x1C: p = "C:\\Users\\" + m.profile().userName + "\\AppData\\Local"; break;
            case 0x23: p = "C:\\ProgramData"; break;
            case 0x28: p = "C:\\Windows\\System32"; break;
            default: p = "C:\\Users\\" + m.profile().userName; break;
            }
            write_ansi_string(m, a[4], p, 260);
            return 0;
        });
    add("SHGetFolderPathW",
        {{"hwnd", ArgKind::Pointer}, {"csidl", ArgKind::Decimal}, {"hToken", ArgKind::Handle},
         {"dwFlags", ArgKind::Hex}, {"pszPath", ArgKind::OutputWide}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p;
            switch (a[1] & 0xFF) {
            case 0x00: p = "C:\\Users\\" + m.profile().userName + "\\Desktop"; break;
            case 0x05: p = "C:\\Users\\" + m.profile().userName + "\\Documents"; break;
            case 0x1A: p = "C:\\Users\\" + m.profile().userName + "\\AppData\\Roaming"; break;
            case 0x1C: p = "C:\\Users\\" + m.profile().userName + "\\AppData\\Local"; break;
            case 0x23: p = "C:\\ProgramData"; break;
            case 0x28: p = "C:\\Windows\\System32"; break;
            default: p = "C:\\Users\\" + m.profile().userName; break;
            }
            write_wide_string(m, a[4], p, 260);
            return 0;
        });
    add("SHGetSpecialFolderPathA",
        {{"hwnd", ArgKind::Pointer}, {"pszPath", ArgKind::OutputAnsi},
         {"csidl", ArgKind::Decimal}, {"fCreate", ArgKind::Bool}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p = "C:\\Users\\" + m.profile().userName;
            if ((a[2] & 0xFF) == 0x1A) p += "\\AppData\\Roaming";
            else if ((a[2] & 0xFF) == 0x1C) p += "\\AppData\\Local";
            else if ((a[2] & 0xFF) == 0x23) p = "C:\\ProgramData";
            write_ansi_string(m, a[1], p, 260);
            return 1;
        }, true);
    add("SHGetSpecialFolderPathW",
        {{"hwnd", ArgKind::Pointer}, {"pszPath", ArgKind::OutputWide},
         {"csidl", ArgKind::Decimal}, {"fCreate", ArgKind::Bool}},
        [](Machine& m, const u64* a) -> u64 {
            std::string p = "C:\\Users\\" + m.profile().userName;
            if ((a[2] & 0xFF) == 0x1A) p += "\\AppData\\Roaming";
            else if ((a[2] & 0xFF) == 0x1C) p += "\\AppData\\Local";
            else if ((a[2] & 0xFF) == 0x23) p = "C:\\ProgramData";
            write_wide_string(m, a[1], p, 260);
            return 1;
        }, true);
    add("SHGetKnownFolderPath",
        {{"rfid", ArgKind::Pointer}, {"dwFlags", ArgKind::Hex}, {"hToken", ArgKind::Handle},
         {"ppszPath", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 p = allocWide(m, "C:\\Users\\" + m.profile().userName + "\\AppData\\Local");
            if (a[3]) writeVal<u64>(m, a[3], p);
            return 0;
        });
    add("SHGetFileInfoW",
        {{"pszPath", ArgKind::WideString}, {"dwFileAttributes", ArgKind::Hex},
         {"psfi", ArgKind::Pointer}, {"cbFileInfo", ArgKind::Decimal},
         {"uFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[2] && a[3]) m.memory().zero(a[2], std::min<u64>(a[3], 0x400));
            return 0;
        });
    add("CoTaskMemFree", {{"pv", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
}

void register_misc_anon(ApiRegistry& r)
{
    auto add = [&](const char* mod, const char* name, std::vector<ApiParam> params,
                   ApiHandler fn, bool retBool = false) {
        r.add({mod, name, std::move(params), std::move(fn), false, retBool});
    };

    // ole32: NSIS calls these through the IAT; stdcall cleanup needs the arity
    // even when the implementation is a stub.
    add("ole32.dll", "OleInitialize", {{"pvReserved", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("ole32.dll", "OleUninitialize", {},
        [](Machine&, const u64*) -> u64 { return 0; });

    // comctl32 ordinal 17 is InitCommonControls (no arguments, void).
    add("comctl32.dll", "#17", {},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("comctl32.dll", "ImageList_Create",
        {{"cx", ArgKind::Decimal}, {"cy", ArgKind::Decimal}, {"flags", ArgKind::Hex},
         {"cInitial", ArgKind::Decimal}, {"cGrow", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 0x1001; });
    add("comctl32.dll", "ImageList_AddMasked",
        {{"himl", ArgKind::Handle}, {"hbmImage", ArgKind::Handle}, {"crMask", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("comctl32.dll", "ImageList_Destroy", {{"himl", ArgKind::Handle}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);

    // version.dll
    add("version.dll", "GetFileVersionInfoSizeA",
        {{"lptstrFilename", ArgKind::AnsiString}, {"lpdwHandle", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("version.dll", "GetFileVersionInfoSizeW",
        {{"lptstrFilename", ArgKind::WideString}, {"lpdwHandle", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("version.dll", "GetFileVersionInfoA",
        {{"lptstrFilename", ArgKind::AnsiString}, {"dwHandle", ArgKind::Hex},
         {"dwLen", ArgKind::Decimal}, {"lpData", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("version.dll", "GetFileVersionInfoW",
        {{"lptstrFilename", ArgKind::WideString}, {"dwHandle", ArgKind::Hex},
         {"dwLen", ArgKind::Decimal}, {"lpData", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("version.dll", "VerQueryValueA",
        {{"pBlock", ArgKind::Pointer}, {"lpSubBlock", ArgKind::AnsiString},
         {"lplpBuffer", ArgKind::Pointer}, {"puLen", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[3]) writeVal<u32>(m, a[3], 0);
            return 0;
        });
    add("version.dll", "VerQueryValueW",
        {{"pBlock", ArgKind::Pointer}, {"lpSubBlock", ArgKind::WideString},
         {"lplpBuffer", ArgKind::Pointer}, {"puLen", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[3]) writeVal<u32>(m, a[3], 0);
            return 0;
        });

    // psapi.dll
    auto enumProcesses = [](Machine& m, const u64* a) -> u64 {
        std::vector<u32> pids = {(u32)m.processId(), 4, 524, 696, 708, 880, 1024, 1444, 3124, 4020};
        u32 needed = (u32)(pids.size() * sizeof(u32));
        u32 cap = (u32)a[1];
        u32 n = 0;
        if (cap >= needed) {
            for (u32 i = 0; i < (u32)pids.size(); i++) writeVal<u32>(m, a[0] + i * 4ull, pids[i]);
            n = needed;
        }
        if (a[2]) writeVal<u32>(m, a[2], n ? n : needed);
        return 1;
    };
    add("psapi.dll", "EnumProcesses",
        {{"lpidProcess", ArgKind::OutputBuffer}, {"cb", ArgKind::SizeArg},
         {"lpcbNeeded", ArgKind::Pointer}},
        enumProcesses, true);
    add("kernel32.dll", "K32EnumProcesses",
        {{"lpidProcess", ArgKind::OutputBuffer}, {"cb", ArgKind::SizeArg},
         {"lpcbNeeded", ArgKind::Pointer}},
        enumProcesses, true);
    add("psapi.dll", "EnumProcessModules",
        {{"hProcess", ArgKind::Handle}, {"lphModule", ArgKind::OutputBuffer},
         {"cb", ArgKind::SizeArg}, {"lpcbNeeded", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 mods[] = {m.imageBase(), m.getModuleBase("ntdll.dll"),
                          m.getModuleBase("kernel32.dll"), m.getModuleBase("kernelbase.dll"),
                          m.getModuleBase("user32.dll"), m.getModuleBase("advapi32.dll"),
                          m.getModuleBase("ws2_32.dll"), m.getModuleBase("msvcrt.dll")};
            u32 needed = (u32)(sizeof(mods));
            if (a[2] >= needed) {
                for (size_t i = 0; i < sizeof(mods) / 8; i++)
                    writeVal<u64>(m, a[1] + i * 8, mods[i]);
            }
            if (a[3]) writeVal<u32>(m, a[3], needed);
            return 1;
        }, true);
    add("psapi.dll", "GetModuleBaseNameA",
        {{"hProcess", ArgKind::Handle}, {"hModule", ArgKind::Pointer},
         {"lpBaseName", ArgKind::OutputAnsi}, {"nSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name;
            if (a[1] == m.imageBase() || a[1] == 0) name = pathBasename2(m.imagePath());
            else name = m.moduleNameForAddress(a[1]);
            write_ansi_string(m, a[2], name, (size_t)a[3]);
            return name.size();
        });
    add("psapi.dll", "GetModuleBaseNameW",
        {{"hProcess", ArgKind::Handle}, {"hModule", ArgKind::Pointer},
         {"lpBaseName", ArgKind::OutputWide}, {"nSize", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name;
            if (a[1] == m.imageBase() || a[1] == 0) name = pathBasename2(m.imagePath());
            else name = m.moduleNameForAddress(a[1]);
            write_wide_string(m, a[2], name, (size_t)a[3]);
            return name.size();
        });
    add("psapi.dll", "GetModuleInformation",
        {{"hProcess", ArgKind::Handle}, {"hModule", ArgKind::Pointer},
         {"lpmodinfo", ArgKind::Pointer}, {"cb", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            u64 base = a[1] ? a[1] : m.imageBase();
            u64 size = base == m.imageBase() ? m.image().sizeOfImage : 0x100000;
            if (a[2]) {
                writeVal<u64>(m, a[2], base);
                writeVal<u32>(m, a[2] + 8, (u32)size);
                writeVal<u64>(m, a[2] + 16, base + 0x1000);
            }
            return 1;
        }, true);
    add("psapi.dll", "GetProcessMemoryInfo",
        {{"hProcess", ArgKind::Handle}, {"ppsai", ArgKind::Pointer}, {"cb", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) {
                m.memory().zero(a[1], 0x50);
                writeVal<u32>(m, a[1], 0x50);
                writeVal<u64>(m, a[1] + 0x10, 24ull * 1024 * 1024);
                writeVal<u64>(m, a[1] + 0x38, 12ull * 1024 * 1024);
            }
            return 1;
        }, true);

    // bcrypt.dll
    add("bcrypt.dll", "BCryptGenRandom",
        {{"hAlgorithm", ArgKind::Handle}, {"pbBuffer", ArgKind::OutputBuffer, 2},
         {"cbBuffer", ArgKind::Decimal}, {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)a[2];
            if (n > 1024 * 1024) return 0xC000000D; // STATUS_INVALID_PARAMETER
            std::vector<u8> tmp(n);
            for (size_t i = 0; i < n; i++) tmp[i] = (u8)(rand() ^ (rand() >> 8));
            if (a[1] && n) m.memory().write(a[1], tmp.data(), n);
            return 0;
        });
    add("bcrypt.dll", "BCryptOpenAlgorithmProvider",
        {{"phAlgorithm", ArgKind::Pointer}, {"pszAlgId", ArgKind::WideString},
         {"pszImplementation", ArgKind::WideString}, {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) writeVal<u64>(m, a[0], 0x7101);
            return 0;
        });
    add("bcrypt.dll", "BCryptCloseAlgorithmProvider",
        {{"hAlgorithm", ArgKind::Handle}, {"dwFlags", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("bcrypt.dll", "BCryptCreateHash",
        {{"hAlgorithm", ArgKind::Handle}, {"phHash", ArgKind::Pointer},
         {"pbHashObject", ArgKind::Pointer}, {"cbHashObject", ArgKind::Decimal},
         {"pbSecret", ArgKind::Pointer}, {"cbSecret", ArgKind::Decimal},
         {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) writeVal<u64>(m, a[1], 0x7201);
            return 0;
        });
    add("bcrypt.dll", "BCryptHashData",
        {{"hHash", ArgKind::Handle}, {"pbInput", ArgKind::Buffer, 2},
         {"cbInput", ArgKind::Decimal}, {"dwFlags", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("bcrypt.dll", "BCryptFinishHash",
        {{"hHash", ArgKind::Handle}, {"pbOutput", ArgKind::OutputBuffer},
         {"cbOutput", ArgKind::Decimal}, {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) m.memory().zero(a[1], (size_t)a[2]);
            return 0;
        });
    add("bcrypt.dll", "BCryptDestroyHash", {{"hHash", ArgKind::Handle}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("bcrypt.dll", "BCryptGenerateSymmetricKey",
        {{"hAlgorithm", ArgKind::Handle}, {"phKey", ArgKind::Pointer},
         {"pbKeyObject", ArgKind::Pointer},
         {"cbKeyObject", ArgKind::Decimal}, {"pbSecret", ArgKind::Pointer},
         {"cbSecret", ArgKind::Decimal}, {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) writeVal<u64>(m, a[1], 0x7301);
            return 0;
        });
    add("bcrypt.dll", "BCryptDestroyKey", {{"hKey", ArgKind::Handle}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("bcrypt.dll", "BCryptEncrypt",
        {{"hKey", ArgKind::Handle}, {"pbInput", ArgKind::Buffer, 2},
         {"cbInput", ArgKind::Decimal}, {"pPaddingInfo", ArgKind::Pointer},
         {"pbIV", ArgKind::Pointer}, {"cbIV", ArgKind::Decimal},
         {"pbOutput", ArgKind::OutputBuffer}, {"cbOutput", ArgKind::Decimal},
         {"pcbResult", ArgKind::Pointer}, {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)std::min<u64>(a[2], a[7]);
            std::vector<u8> tmp(n);
            if (n && m.memory().read(a[1], tmp.data(), n)) m.memory().write(a[6], tmp.data(), n);
            if (a[8]) writeVal<u32>(m, a[8], (u32)n);
            return 0;
        });
    add("bcrypt.dll", "BCryptDecrypt",
        {{"hKey", ArgKind::Handle}, {"pbInput", ArgKind::Buffer, 2},
         {"cbInput", ArgKind::Decimal}, {"pPaddingInfo", ArgKind::Pointer},
         {"pbIV", ArgKind::Pointer}, {"cbIV", ArgKind::Decimal},
         {"pbOutput", ArgKind::OutputBuffer}, {"cbOutput", ArgKind::Decimal},
         {"pcbResult", ArgKind::Pointer}, {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            size_t n = (size_t)std::min<u64>(a[2], a[7]);
            std::vector<u8> tmp(n);
            if (n && m.memory().read(a[1], tmp.data(), n)) m.memory().write(a[6], tmp.data(), n);
            if (a[8]) writeVal<u32>(m, a[8], (u32)n);
            return 0;
        });
    add("bcrypt.dll", "BCryptSetProperty",
        {{"hObject", ArgKind::Handle}, {"pszProperty", ArgKind::WideString},
         {"pbInput", ArgKind::Pointer}, {"cbInput", ArgKind::Decimal},
         {"dwFlags", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 0; });

    // iphlpapi.dll
    add("iphlpapi.dll", "GetAdaptersInfo",
        {{"pAdapterInfo", ArgKind::Pointer}, {"pOutBufLen", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            const u32 need = 0x2A0;
            u32 cap = 0;
            if (a[1]) m.memory().read(a[1], cap);
            if (!a[0] || cap < need) {
                if (a[1]) writeVal<u32>(m, a[1], need);
                return 111; // ERROR_BUFFER_OVERFLOW
            }
            u64 p = a[0];
            m.memory().zero(p, need);
            write_ansi_string(m, p + 0x0C, "{1B4F6A2E-7C3D-4E5F-9A8B-0C1D2E3F4A5B}", 260);
            write_ansi_string(m, p + 0x110, "Intel(R) I219-V Gigabit Network Connection", 132);
            writeVal<u32>(m, p + 0x194, 6);
            u8 mac[6] = {0x3C, 0x97, 0x0E, 0x5A, 0x7F, 0x21};
            m.memory().write(p + 0x198, mac, 6);
            writeVal<u32>(m, p + 0x1A0, 1);
            writeVal<u32>(m, p + 0x1A4, 6);
            writeVal<u32>(m, p + 0x1A8, 1);
            write_ansi_string(m, p + 0x1B8 + 0x08, "192.168.1.42", 16);
            write_ansi_string(m, p + 0x1B8 + 0x18, "255.255.255.0", 16);
            write_ansi_string(m, p + 0x1E0 + 0x08, "192.168.1.1", 16);
            write_ansi_string(m, p + 0x1E0 + 0x18, "255.255.255.0", 16);
            write_ansi_string(m, p + 0x208 + 0x08, "192.168.1.1", 16);
            return 0;
        });
    add("iphlpapi.dll", "GetAdaptersAddresses",
        {{"Family", ArgKind::Decimal}, {"Flags", ArgKind::Hex},
         {"Reserved", ArgKind::Pointer}, {"AdapterAddresses", ArgKind::Pointer},
         {"SizePointer", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u32 need = 0x2C0;
            u32 cap = 0;
            if (a[4]) m.memory().read(a[4], cap);
            if (!a[3] || cap < need) {
                if (a[4]) writeVal<u32>(m, a[4], need);
                return 111; // ERROR_BUFFER_OVERFLOW
            }
            u64 p = a[3];
            m.memory().zero(p, need);
            writeVal<u32>(m, p + 0x00, (u32)need); // Length
            writeVal<u32>(m, p + 0x04, 1);         // IfIndex
            writeVal<u64>(m, p + 0x08, 0);         // Next
            writeVal<u64>(m, p + 0x10, allocAnsiString(m, "{1B4F6A2E-7C3D-4E5F-9A8B-0C1D2E3F4A5B}")); // AdapterName
            {
                u64 sa = m.allocGuest(16);
                m.memory().zero(sa, 16);
                writeVal<u16>(m, sa, 2);
                writeVal<u16>(m, sa + 2, 0x5000); // port 80 (big endian)
                writeVal<u32>(m, sa + 4, 0x2A01A8C0); // 192.168.1.42
                u64 ua = m.allocGuest(0x38);
                m.memory().zero(ua, 0x38);
                writeVal<u64>(m, ua + 0x08, sa); // Address.lpSockaddr
                writeVal<u32>(m, ua + 0x10, 16); // Address.iSockaddrLength
                writeVal<u32>(m, ua + 0x18, 1);  // PrefixOrigin
                writeVal<u32>(m, ua + 0x1C, 1);  // SuffixOrigin
                writeVal<u32>(m, ua + 0x20, 4);  // DadState preferred
                writeVal<u32>(m, ua + 0x24, 0xFFFFFFFF);
                writeVal<u32>(m, ua + 0x28, 0xFFFFFFFF);
                writeVal<u32>(m, ua + 0x2C, 0xFFFFFFFF);
                m.memory().write<u8>(ua + 0x30, 24);
                writeVal<u64>(m, p + 0x18, ua); // FirstUnicastAddress
            }
            // FirstUnicastAddress is left null; PhysicalAddress is what most
            // samples consume.
            u8 mac[8] = {0x3C, 0x97, 0x0E, 0x5A, 0x7F, 0x21, 0, 0};
            m.memory().write(p + 0x50, mac, 8);
            writeVal<u32>(m, p + 0x58, 6);
            writeVal<u32>(m, p + 0x60, 1500);   // Mtu
            writeVal<u32>(m, p + 0x64, 6);      // IfType (ethernet)
            writeVal<u32>(m, p + 0x68, 1);      // OperStatus up
            writeVal<u32>(m, p + 0xE0, 1);      // Ipv4Metric
            writeVal<u32>(m, p + 0xF0, 0x200000);// CompartmentId? spare
            writeVal<u32>(m, p + 0x1A6, 1);     // Dhcpv6ClientDuidLength
            return 0;
        });
    add("iphlpapi.dll", "GetMacAddress",
        {{"pMacAddr", ArgKind::Pointer}, {"PhyAddrLen", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) {
                u8 mac[6] = {0x3C, 0x97, 0x0E, 0x5A, 0x7F, 0x21};
                m.memory().write(a[0], mac, 6);
            }
            if (a[1]) writeVal<u32>(m, a[1], 6);
            return 0;
        });

    // kernel32 misc
    add("kernel32.dll", "CreateProcessA",
        {{"lpApplicationName", ArgKind::AnsiString},
         {"lpCommandLine", ArgKind::AnsiString}, {"lpProcessAttributes", ArgKind::Pointer},
         {"lpThreadAttributes", ArgKind::Pointer}, {"bInheritHandles", ArgKind::Bool},
         {"dwCreationFlags", ArgKind::Hex}, {"lpEnvironment", ArgKind::Pointer},
         {"lpCurrentDirectory", ArgKind::AnsiString}, {"lpStartupInfo", ArgKind::Pointer},
         {"lpProcessInformation", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string path = a[0] ? ansiArg(m, a[0]) : "";
            if (path.empty() && a[1]) path = ansiArg(m, a[1]);
            return fakeCreateProcess(m, path, a[9]);
        }, true);
    add("kernel32.dll", "CreateProcessW",
        {{"lpApplicationName", ArgKind::WideString},
         {"lpCommandLine", ArgKind::WideString}, {"lpProcessAttributes", ArgKind::Pointer},
         {"lpThreadAttributes", ArgKind::Pointer}, {"bInheritHandles", ArgKind::Bool},
         {"dwCreationFlags", ArgKind::Hex}, {"lpEnvironment", ArgKind::Pointer},
         {"lpCurrentDirectory", ArgKind::WideString}, {"lpStartupInfo", ArgKind::Pointer},
         {"lpProcessInformation", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            std::string path = a[0] ? wideArg(m, a[0]) : "";
            if (path.empty() && a[1]) path = wideArg(m, a[1]);
            return fakeCreateProcess(m, path, a[9]);
        }, true);
    add("kernel32.dll", "WinExec", {{"lpCmdLine", ArgKind::AnsiString},
                                    {"uCmdShow", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 33; });
    add("kernel32.dll", "LoadLibraryExA",
        {{"lpLibFileName", ArgKind::AnsiString}, {"hFile", ArgKind::Handle},
         {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name = ansiArg(m, a[0]);
            u64 base = m.getModuleBase(name);
            if (base) return base;
            std::string err;
            if (m.loadLibraryGuest(name, base, err)) return base;
            return 0;
        });
    add("kernel32.dll", "LoadLibraryExW",
        {{"lpLibFileName", ArgKind::WideString}, {"hFile", ArgKind::Handle},
         {"dwFlags", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            std::string name = wideArg(m, a[0]);
            u64 base = m.getModuleBase(name);
            if (base) return base;
            std::string err;
            if (m.loadLibraryGuest(name, base, err)) return base;
            return 0;
        });
    add("kernel32.dll", "GetSystemFirmwareTable",
        {{"FirmwareTableProviderSignature", ArgKind::Hex}, {"FirmwareTableID", ArgKind::Hex},
         {"pFirmwareTableBuffer", ArgKind::Pointer}, {"BufferSize", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            u32 provider = (u32)a[0];
            u32 tableId = (u32)a[1];
            std::vector<u8> table;
            if (provider == 0x52534D42) { // RSMB
                table = buildSmbios(m.profile());
            } else if (provider == 0x41435049) { // ACPI
                table.assign(0x114, 0);
                auto putId = [&](size_t off, u32 id, size_t n) {
                    for (size_t i = 0; i < n; i++) table[off + i] = (u8)(id >> (8 * i));
                };
                putId(0x00, tableId ? tableId : 0x50434146, 4); // FACP default
                u32 len = 0x114;
                std::memcpy(table.data() + 0x04, &len, 4);
                table[0x08] = 5;
                std::memcpy(table.data() + 0x0A, "ALASKA", 6);
                std::memcpy(table.data() + 0x10, "A M I   ", 8);
                u32 rev = 1;
                std::memcpy(table.data() + 0x18, &rev, 4);
                std::memcpy(table.data() + 0x1C, "MSFT", 4);
                u32 crev = 0x01000013;
                std::memcpy(table.data() + 0x24, &crev, 4);
                // A minimal FADT tail: SCI interrupt, PM1 ports, etc. Values
                // are plausible for an AMI board; most checks only read the
                // OEM strings and table length.
                table[0x30] = 1; // preferred PM profile
                u8 sum = 0;
                for (size_t i = 0; i < table.size(); i++) sum = (u8)(sum + table[i]);
                table[0x09] = (u8)(0 - sum);
            } else {
                return 0;
            }
            if (!a[2] || a[3] < table.size()) return (u64)table.size();
            m.memory().write(a[2], table.data(), table.size());
            return (u64)table.size();
        });
    add("kernel32.dll", "EnumSystemFirmwareTables",
        {{"FirmwareTableProviderSignature", ArgKind::Hex}, {"pFirmwareTableEnumBuffer", ArgKind::Pointer},
         {"BufferSize", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            u32 ids[2] = {0x41435049, 0x52534D42};
            if (!a[1] || a[2] < 8) return 8;
            m.memory().write(a[1], ids, 8);
            return 8;
        });
    add("kernel32.dll", "GetUserDefaultUILanguage", {},
        [](Machine&, const u64*) -> u64 { return 0x0409; });
    add("kernel32.dll", "GetSystemDefaultUILanguage", {},
        [](Machine&, const u64*) -> u64 { return 0x0409; });
    add("kernel32.dll", "SetUnhandledExceptionFilter",
        {{"lpTopLevelExceptionFilter", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("kernel32.dll", "UnhandledExceptionFilter",
        {{"ExceptionInfo", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; });
    add("kernel32.dll", "AddVectoredExceptionHandler",
        {{"First", ArgKind::Bool}, {"Handler", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; });
    add("kernel32.dll", "RemoveVectoredExceptionHandler",
        {{"Handler", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; });
    add("kernel32.dll", "RaiseException",
        {{"dwExceptionCode", ArgKind::Hex}, {"dwExceptionFlags", ArgKind::Hex},
         {"nNumberOfArguments", ArgKind::Decimal}, {"lpArguments", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("kernel32.dll", "GetSystemTimeAdjustment",
        {{"lpTimeAdjustment", ArgKind::Pointer}, {"lpTimeIncrement", ArgKind::Pointer},
         {"lpTimeAdjustmentDisabled", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[0]) writeVal<u32>(m, a[0], 156250);
            if (a[1]) writeVal<u32>(m, a[1], 156250);
            if (a[2]) writeVal<u32>(m, a[2], 1);
            return 1;
        }, true);
    add("kernel32.dll", "GetLargePageMinimum", {},
        [](Machine&, const u64*) -> u64 { return 0x200000; });
    add("kernel32.dll", "CreateJobObjectA",
        {{"lpJobAttributes", ArgKind::Pointer}, {"lpName", ArgKind::AnsiString}},
        [](Machine& m, const u64*) -> u64 {
            return addHandle(m, HandleInfo::Other, "job");
        });
    add("kernel32.dll", "AssignProcessToJobObject",
        {{"hJob", ArgKind::Handle}, {"hProcess", ArgKind::Handle}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("kernel32.dll", "TerminateJobObject",
        {{"hJob", ArgKind::Handle}, {"uExitCode", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("kernel32.dll", "IsWow64Process2",
        {{"hProcess", ArgKind::Handle}, {"pProcessMachine", ArgKind::Pointer},
         {"pNativeMachine", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[1]) writeVal<u16>(m, a[1], 0);
            if (a[2]) writeVal<u16>(m, a[2], 0x8664);
            return 1;
        }, true);
    add("kernel32.dll", "VerifyVersionInfoW",
        {{"lpVersionInformation", ArgKind::Pointer}, {"dwTypeMask", ArgKind::Hex},
         {"dwlConditionMask", ArgKind::SizeArg}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("kernel32.dll", "VerifyVersionInfoA",
        {{"lpVersionInformation", ArgKind::Pointer}, {"dwTypeMask", ArgKind::Hex},
         {"dwlConditionMask", ArgKind::SizeArg}},
        [](Machine&, const u64*) -> u64 { return 1; }, true);
    add("kernel32.dll", "VerSetConditionMask",
        {{"ConditionMask", ArgKind::SizeArg}, {"TypeMask", ArgKind::Hex},
         {"Condition", ArgKind::Hex}},
        [](Machine&, const u64* a) -> u64 {
            u64 mask = a[0];
            u32 type = (u32)a[1];
            u8 cond = (u8)a[2];
            for (int i = 0; i < 8; i++)
                if (type & (1u << i)) {
                    mask &= ~(0xFFull << (i * 8));
                    mask |= (u64)cond << (i * 8);
                }
            return mask;
        });
    add("kernel32.dll", "GetProductInfo",
        {{"dwOSMajorVersion", ArgKind::Decimal}, {"dwOSMinorVersion", ArgKind::Decimal},
         {"dwSpMajorVersion", ArgKind::Decimal}, {"dwSpMinorVersion", ArgKind::Decimal},
         {"pdwReturnedProductType", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (a[4]) writeVal<u32>(m, a[4], 0x30); // PRODUCT_PROFESSIONAL
            return 1;
        }, true);
    add("kernel32.dll", "GetActiveProcessorCount", {{"GroupNumber", ArgKind::Decimal}},
        [](Machine& m, const u64*) -> u64 { return m.profile().processorCount; });

    // ole32 minimal
    add("ole32.dll", "CoInitialize", {{"pvReserved", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 1; });
    add("ole32.dll", "CoInitializeEx",
        {{"pvReserved", ArgKind::Pointer}, {"dwCoInit", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 1; });
    add("ole32.dll", "CoUninitialize", {}, [](Machine&, const u64*) -> u64 { return 0; });
    add("ole32.dll", "CoCreateInstance",
        {{"rclsid", ArgKind::Pointer}, {"pUnkOuter", ArgKind::Pointer},
         {"dwClsContext", ArgKind::Hex}, {"riid", ArgKind::Pointer},
         {"ppv", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0x80004005; });
    add("ole32.dll", "CoTaskMemFree", {{"pv", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
}



void register_crt_anon(ApiRegistry& r)
{
    auto add = [&](const char* name, std::vector<ApiParam> params, ApiHandler fn,
                   bool retBool = false) {
        r.add({"ucrtbase.dll", name, std::move(params), std::move(fn), false, retBool});
    };

    add("__p___argc", {}, [](Machine& m, const u64*) -> u64 {
        u64 p = m.allocGuest(4);
        if (p) writeVal<u32>(m, p, 1);
        return p;
    });
    add("__p___argv", {}, [](Machine& m, const u64*) -> u64 {
        u64 arr = m.allocGuest(16);
        u64 s = allocAnsiString(m, m.commandLine());
        writeVal<u64>(m, arr, s);
        writeVal<u64>(m, arr + 8, 0);
        u64 pp = m.allocGuest(8);
        writeVal<u64>(m, pp, arr);
        return pp;
    });
    add("__p__environ", {}, [](Machine& m, const u64*) -> u64 {
        u64 arr = m.allocGuest(8);
        if (arr) writeVal<u64>(m, arr, 0);
        u64 pp = m.allocGuest(8);
        if (pp) writeVal<u64>(m, pp, arr);
        return pp;
    });
    add("__p__wenviron", {}, [](Machine& m, const u64*) -> u64 {
        u64 arr = m.allocGuest(8);
        if (arr) writeVal<u64>(m, arr, 0);
        u64 pp = m.allocGuest(8);
        if (pp) writeVal<u64>(m, pp, arr);
        return pp;
    });
    add("_get_initial_narrow_environment", {}, [](Machine& m, const u64*) -> u64 {
        u64 arr = m.allocGuest(8);
        if (arr) writeVal<u64>(m, arr, 0);
        return arr;
    });
    add("__p__commode", {}, [](Machine& m, const u64*) -> u64 {
        u64 p = m.allocGuest(4);
        if (p) writeVal<u32>(m, p, 0);
        return p;
    });
    add("__p__fmode", {}, [](Machine& m, const u64*) -> u64 {
        u64 p = m.allocGuest(4);
        if (p) writeVal<u32>(m, p, 0);
        return p;
    });
    add("_configure_narrow_argv", {{"mode", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("_configure_wide_argv", {{"mode", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("_initialize_narrow_environment", {},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("_initialize_wide_environment", {},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("_set_app_type", {{"appType", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("_set_new_mode", {{"newMode", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("_set_invalid_parameter_handler", {{"handler", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("_set_abort_behavior", {{"flags", ArgKind::Hex}, {"mask", ArgKind::Hex}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("_configthreadlocale", {{"per_thread_locale_type", ArgKind::Decimal}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("_crt_atexit", {{"function", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("atexit", {{"function", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("_onexit", {{"function", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("_cexit", {}, [](Machine&, const u64*) -> u64 { return 0; });
    add("__setusermatherr", {{"pfn", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("signal", {{"sig", ArgKind::Decimal}, {"handler", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("_errno", {}, [](Machine& m, const u64*) -> u64 {
        u64 p = m.allocGuest(4);
        if (p) writeVal<u32>(m, p, 0);
        return p;
    });
    add("__acrt_iob_func", {{"index", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            u64 p = m.allocGuest(0x100);
            if (p) m.memory().zero(p, 0x100);
            return p;
        });
    add("_initterm", {{"pfbegin", ArgKind::Pointer}, {"pfend", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 start = a[0], end = a[1];
            if (!start || !end || end <= start) return 0;
            for (u64 p = start; p + 8 <= end; p += 8) {
                u64 fn = 0;
                if (!m.memory().read(p, fn) || !fn) continue;
                bool ok = false;
                m.callGuestFunction(fn, {}, 200000, &ok);
                if (m.faulted()) break;
            }
            return 0;
        });
    add("_initterm_e", {{"pfbegin", ArgKind::Pointer}, {"pfend", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            u64 start = a[0], end = a[1];
            if (!start || !end || end <= start) return 0;
            for (u64 p = start; p + 8 <= end; p += 8) {
                u64 fn = 0;
                if (!m.memory().read(p, fn) || !fn) continue;
                bool ok = false;
                u64 rc = m.callGuestFunction(fn, {}, 200000, &ok);
                if (m.faulted()) break;
                if (rc) return rc;
            }
            return 0;
        });
    add("localeconv", {}, [](Machine& m, const u64*) -> u64 {
        u64 p = m.allocGuest(0x100);
        if (!p) return 0;
        m.memory().zero(p, 0x100);
        u64 dot = allocAnsiString(m, ".");
        u64 empty = allocAnsiString(m, "");
        u64 neg = allocAnsiString(m, "-");
        u64 dollar = allocAnsiString(m, "$");
        writeVal<u64>(m, p + 0x00, dot);   // decimal_point
        writeVal<u64>(m, p + 0x08, empty); // thousands_sep
        writeVal<u64>(m, p + 0x10, empty); // grouping
        writeVal<u64>(m, p + 0x18, empty); // int_curr_symbol
        writeVal<u64>(m, p + 0x20, dollar);// currency_symbol
        writeVal<u64>(m, p + 0x28, empty);
        writeVal<u64>(m, p + 0x30, empty);
        writeVal<u64>(m, p + 0x38, empty);
        writeVal<u64>(m, p + 0x40, empty); // positive_sign
        writeVal<u64>(m, p + 0x48, neg);   // negative_sign
        m.memory().write<u8>(p + 0x50, 127); // int_frac_digits
        m.memory().write<u8>(p + 0x51, 127); // frac_digits
        m.memory().write<u8>(p + 0x52, 0);
        m.memory().write<u8>(p + 0x58, 0);
        return p;
    });
    add("setlocale", {{"category", ArgKind::Decimal}, {"locale", ArgKind::AnsiString}},
        [](Machine& m, const u64*) -> u64 { return allocAnsiString(m, "C"); });
    add("_wsetlocale", {{"category", ArgKind::Decimal}, {"locale", ArgKind::WideString}},
        [](Machine& m, const u64*) -> u64 { return allocWideString(m, "C"); });
    add("mbrtowc",
        {{"pwc", ArgKind::Pointer}, {"s", ArgKind::AnsiString},
         {"n", ArgKind::SizeArg}, {"ps", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (!a[1]) return 0;
            if (!a[2]) return (u64)-2;
            u8 c = 0;
            if (!m.memory().read(a[1], c)) return (u64)-1;
            if (a[0]) writeVal<u16>(m, a[0], c);
            return c == 0 ? 0 : 1;
        });
    add("wcrtomb",
        {{"s", ArgKind::Pointer}, {"wc", ArgKind::Decimal}, {"ps", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            if (!a[0]) return 1;
            m.memory().write<u8>(a[0], (u8)a[1]);
            return 1;
        });
    add("mbrlen",
        {{"s", ArgKind::AnsiString}, {"n", ArgKind::SizeArg}, {"ps", ArgKind::Pointer}},
        [](Machine&, const u64* a) -> u64 {
            if (!a[0]) return 0;
            if (!a[1]) return (u64)-2;
            return 1;
        });
    add("strerror", {{"errnum", ArgKind::Decimal}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = "Unknown error " + std::to_string((u32)a[0]);
            return allocAnsiString(m, s);
        });
    add("strnlen", {{"str", ArgKind::AnsiString}, {"maxlen", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = read_ansi_string(m, a[0], (size_t)std::min<u64>(a[1], 1u << 20));
            return std::min<u64>(s.size(), a[1]);
        });
    add("wcsnlen", {{"str", ArgKind::WideString}, {"maxlen", ArgKind::SizeArg}},
        [](Machine& m, const u64* a) -> u64 {
            std::string s = read_wide_string(m, a[0], (size_t)std::min<u64>(a[1], 1u << 20));
            size_t n = utf8_to_utf16(s).size();
            return std::min<u64>(n, a[1]);
        });
    add("fputc", {{"c", ArgKind::Decimal}, {"stream", ArgKind::Pointer}},
        [](Machine&, const u64* a) -> u64 { return (u32)a[0]; });
    add("fgetc", {{"stream", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return (u64)-1; });
    add("__C_specific_handler",
        {{"ExceptionRecord", ArgKind::Pointer}, {"EstablisherFrame", ArgKind::Pointer},
         {"ContextRecord", ArgKind::Pointer}, {"DispatcherContext", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("__stdio_common_vfprintf",
        {{"options", ArgKind::Pointer}, {"stream", ArgKind::Pointer},
         {"format", ArgKind::AnsiString}, {"locale", ArgKind::Pointer},
         {"arglist", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("__stdio_common_vsprintf",
        {{"options", ArgKind::Hex}, {"buffer", ArgKind::OutputBuffer, 2},
         {"count", ArgKind::SizeArg}, {"format", ArgKind::AnsiString},
         {"locale", ArgKind::Pointer}, {"arglist", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            // x86 passes the 64-bit `options` in two stack slots; every later
            // argument shifts by one.
            const int k = m.is64() ? 0 : 1;
            size_t pos = (size_t)a[5 + k];
            auto next = [&m, &pos]() -> u64 { return next_arg_word(m, pos); };
            std::string out = format_guest_printf(m, ansiArg(m, a[3 + k], 1u << 16), next);
            if (a[1 + k]) write_ansi_string(m, a[1 + k], out, out.size() + 1);
            return out.size();
        });
    add("__stdio_common_vsnprintf_s",
        {{"options", ArgKind::Hex}, {"buffer", ArgKind::OutputBuffer, 2},
         {"count", ArgKind::SizeArg}, {"maxCount", ArgKind::SizeArg},
         {"format", ArgKind::AnsiString}, {"locale", ArgKind::Pointer},
         {"arglist", ArgKind::Pointer}},
        [](Machine& m, const u64* a) -> u64 {
            const int k = m.is64() ? 0 : 1;
            size_t pos = (size_t)a[6 + k];
            auto next = [&m, &pos]() -> u64 { return next_arg_word(m, pos); };
            std::string out = format_guest_printf(m, ansiArg(m, a[4 + k], 1u << 16), next);
            size_t cap = (size_t)std::min<u64>(a[2 + k], 1u << 20);
            if (a[1 + k] && cap) write_ansi_string(m, a[1 + k], out, cap);
            return out.size();
        });
    add("fprintf",
        {{"stream", ArgKind::Pointer}, {"format", ArgKind::AnsiString},
         {"varargs...", ArgKind::Hex}, {"", ArgKind::Hex}, {"", ArgKind::Hex}},
        [](Machine& m, const u64* a) -> u64 {
            size_t idx = 2;
            auto next = [&]() -> u64 { return idx < 16 ? a[idx++] : 0; };
            std::string out = format_guest_printf(m, ansiArg(m, a[1], 1u << 16), next);
            return out.size();
        });
    add("vfprintf",
        {{"stream", ArgKind::Pointer}, {"format", ArgKind::AnsiString},
         {"arglist", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("fflush", {{"stream", ArgKind::Pointer}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("setvbuf",
        {{"stream", ArgKind::Pointer}, {"buffer", ArgKind::Pointer},
         {"mode", ArgKind::Decimal}, {"size", ArgKind::SizeArg}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("puts", {{"str", ArgKind::AnsiString}},
        [](Machine&, const u64*) -> u64 { return 0; });
    add("printf", {{"format", ArgKind::AnsiString}},
        [](Machine& m, const u64* a) -> u64 {
            size_t idx = 1;
            auto next = [&]() -> u64 { return idx < 16 ? a[idx++] : 0; };
            std::string out = format_guest_printf(m, ansiArg(m, a[0], 1u << 16), next);
            return out.size();
        });
}

} // namespace emu

// Registration entry points used by Machine.
namespace emu {

void register_user32(ApiRegistry& r) { register_user32_anon(r); }
void register_network(ApiRegistry& r) { register_network_anon(r); }
void register_msvcrt(ApiRegistry& r) { register_msvcrt_anon(r); }
void register_shell32(ApiRegistry& r) { register_shell32_anon(r); }
void register_misc(ApiRegistry& r) { register_misc_anon(r); register_crt_anon(r); }

void register_fallback_stubs(ApiRegistry& r)
{
    // Imports that have no native handler still need a definition: in 32-bit
    // mode the stub pops the arguments (stdcall), and the arity comes from
    // params.size(). A missing definition leaves the argument bytes on the
    // stack and the next `ret` jumps into one of them.
    static const char* argNames[16] = {
        "a0","a1","a2","a3","a4","a5","a6","a7",
        "a8","a9","a10","a11","a12","a13","a14","a15"};
    auto paramsFor = [](int argc) {
        std::vector<ApiParam> p;
        for (int i = 0; i < argc && i < 16; i++) p.push_back({argNames[i], ArgKind::Hex});
        return p;
    };
    auto addRet = [&](const char* name, int argc, u64 ret, bool retBool = false) {
        r.add({"compat.dll", name, paramsFor(argc),
               [ret](Machine&, const u64*) -> u64 { return ret; }, false, retBool});
    };
    auto addFn = [&](const char* name, int argc, ApiHandler fn, bool retBool = false) {
        r.add({"compat.dll", name, paramsFor(argc), std::move(fn), false, retBool});
    };

    addRet("RegEnumValueW", 8, 0);
    addRet("RegEnumKeyW", 4, 0);
    addRet("RegDeleteValueW", 2, 0);
    addRet("RegDeleteKeyW", 2, 0);
    addRet("LookupPrivilegeValueW", 3, 1);
    addRet("SHGetPathFromIDListW", 2, 0);
    addRet("SHBrowseForFolderW", 1, 0);
    addRet("SHFileOperationW", 1, 0);
    addRet("ShellExecuteExW", 1, 1);

    addRet("MessageBoxIndirectW", 1, 1); // IDOK
    addFn("GetDlgItemTextW", 4, [](Machine& m, const u64* a) -> u64 {
        if (a[2] && a[3]) write_wide_string(m, a[2], "", (size_t)(u32)a[3]);
        return 0;
    });
    addRet("SetDlgItemTextW", 3, 1);
    addRet("CreatePopupMenu", 0, 0x00DC0002);
    addRet("AppendMenuW", 4, 1);
    addRet("TrackPopupMenu", 7, 0);
    addRet("OpenClipboard", 1, 1);
    addRet("EmptyClipboard", 0, 1);
    addRet("CloseClipboard", 0, 1);
    addRet("IsWindowVisible", 1, 1);
    addRet("CallWindowProcW", 5, 0);
    addRet("GetMessagePos", 0, 0);
    addRet("CheckDlgButton", 3, 1);
    addRet("SetCursor", 1, 1);
    addRet("SetWindowPos", 7, 1);
    addRet("GetWindowLongW", 2, 0);
    addRet("IsWindowEnabled", 1, 1);
    addRet("SetClassLongW", 3, 0);
    addRet("GetSystemMenu", 2, 0);
    addRet("EnableMenuItem", 3, 0);
    addRet("ScreenToClient", 2, 1);
    addRet("EndDialog", 2, 1);
    addRet("RegisterClassW", 1, 1);
    addRet("GetClassInfoW", 3, 0);
    addRet("DialogBoxParamW", 5, 1);
    addRet("ExitWindowsEx", 2, 0);
    addRet("DestroyWindow", 1, 1);
    addRet("CreateDialogParamW", 5, 0x00DC0004);
    addRet("SetTimer", 4, 1);
    addRet("SetWindowTextW", 2, 1);
    addRet("PostQuitMessage", 1, 0);
    addRet("SetForegroundWindow", 1, 1);
    addRet("FindWindowExW", 4, 0);
    addRet("IsWindow", 1, 1);
    addRet("GetDlgItem", 2, 0);
    addRet("SetWindowLongW", 3, 0);
    addRet("LoadImageW", 6, 0x00DC0005);
    addRet("EnableWindow", 2, 1);
    addRet("InvalidateRect", 3, 1);
    addRet("SendMessageW", 4, 0);
    addRet("DefWindowProcW", 4, 0);
    addRet("FillRect", 3, 1);
    addRet("DrawTextW", 5, 0);
    addRet("EndPaint", 2, 1);
    addRet("DispatchMessageW", 1, 0);
    addRet("CreateWindowExW", 12, 0x00DC0006);
    addRet("PeekMessageW", 5, 0);

    addRet("SetBkColor", 2, 0);
    addRet("DeleteObject", 1, 1);
    addRet("CreateBrushIndirect", 1, 0x00DC0007);
    addRet("CreateFontIndirectW", 1, 0x00DC0008);
    addRet("SetBkMode", 2, 1);
    addRet("SetTextColor", 2, 0);

    addRet("SetFileTime", 4, 1);
    addRet("WritePrivateProfileStringW", 4, 1);
    addRet("MoveFileExW", 3, 1);
    // Common Win32 imports missing from the explicit handlers. Correct arity
    // is what keeps 32-bit stdcall cleanup balanced; returns stay benign.
    addRet("DeviceIoControl", 8, 0);
    addRet("GetFileInformationByHandle", 2, 0);
    addRet("GetFileInformationByHandleEx", 4, 0);
    addRet("GetFileTime", 4, 1);
    addRet("InitializeCriticalSectionAndSpinCount", 2, 1);
    addRet("FlushInstructionCache", 3, 1);
    addRet("QueryFullProcessImageNameW", 4, 0);
    addRet("GetTimeZoneInformation", 1, 0);
    addRet("SystemTimeToFileTime", 2, 1);
    addRet("FileTimeToSystemTime", 2, 1);
    addRet("FindFirstFileExW", 6, 0xFFFFFFFFFFFFFFFFull);
    addRet("GetLogicalDriveStringsW", 2, 0);
    addRet("CreateEventExW", 4, 0x00DC0010);
    addRet("OpenEventW", 3, 0);
    addRet("OpenMutexW", 3, 0);
    addRet("WaitForMultipleObjectsEx", 5, 0);
    addRet("CommandLineToArgvW", 2, 0);
    addRet("GetWindowThreadProcessId", 2, 0);
    addRet("PostMessageW", 4, 1);
    addRet("GetMessageW", 4, 0);
    addRet("GetLocaleInfoW", 4, 0);
    addRet("CompareStringW", 6, 0);
    addRet("GetCPInfo", 2, 0);
    addRet("RegGetValueW", 7, 0xFFFFFFFFu);
    addRet("RegQueryInfoKeyW", 12, 0);
    addRet("RegEnumKeyExW", 8, 0);
    addRet("GetLengthSid", 1, 0);
    addRet("CopySid", 3, 0);
    addRet("ConvertSidToStringSidW", 2, 0);
    addRet("DuplicateTokenEx", 7, 0);
    addRet("LogonUserW", 6, 0);
    addRet("CryptDecodeObjectEx", 8, 0);
    addRet("CryptEncrypt", 7, 0);
    addRet("CryptDecrypt", 6, 0);
    addRet("CertOpenSystemStoreW", 2, 0);
    addRet("PathFileExistsW", 1, 1);
    addRet("PathCombineW", 3, 0);
    addRet("SysAllocString", 1, 0);
    addRet("CoTaskMemAlloc", 1, 0);
    addRet("IsOS", 1, 0);
    addRet("SetDefaultDllDirectories", 1, 1);

    // String and pointer APIs where a zero return would break the caller.
    addFn("CharNextW", 1, [](Machine& m, const u64* a) -> u64 {
        u16 c = 0;
        if (!m.memory().read(a[0], c) || !c) return a[0];
        if (c >= 0xD800 && c <= 0xDBFF) {
            u16 lo = 0;
            if (m.memory().read(a[0] + 2, lo) && lo >= 0xDC00 && lo <= 0xDFFF)
                return a[0] + 4;
        }
        return a[0] + 2;
    });
    addFn("CharNextA", 1, [](Machine& m, const u64* a) -> u64 {
        u8 c = 0;
        if (!m.memory().read(a[0], c) || !c) return a[0];
        return a[0] + 1;
    });
    addFn("CharPrevW", 2, [](Machine& m, const u64* a) -> u64 {
        if (a[1] <= a[0] + 2) return a[0];
        u16 prev = 0;
        if (m.memory().read(a[1] - 2, prev) && prev >= 0xDC00 && prev <= 0xDFFF) {
            u16 hi = 0;
            if (m.memory().read(a[1] - 4, hi) && hi >= 0xD800 && hi <= 0xDBFF)
                return a[1] - 4;
        }
        return a[1] - 2;
    });

    auto strcmpFn = [](bool wide, bool ci) {
        return [wide, ci](Machine& m, const u64* a) -> u64 {
            std::string x = wide ? wideArg(m, a[0]) : ansiArg(m, a[0]);
            std::string y = wide ? wideArg(m, a[1]) : ansiArg(m, a[1]);
            auto lower = [ci](unsigned char c) {
                return ci ? (unsigned char)std::tolower(c) : c;
            };
            size_t n = std::min(x.size(), y.size());
            for (size_t i = 0; i < n; i++) {
                unsigned char cx = lower((unsigned char)x[i]);
                unsigned char cy = lower((unsigned char)y[i]);
                if (cx != cy) return (u64)(s64)((int)cx - (int)cy);
            }
            return (u64)(s64)((int)x.size() - (int)y.size());
        };
    };
    addFn("lstrcmpW", 2, strcmpFn(true, false));
    addFn("lstrcmpiW", 2, strcmpFn(true, true));
    addFn("lstrcmpA", 2, strcmpFn(false, false));
    addFn("lstrcmpiA", 2, strcmpFn(false, true));

    addFn("lstrcatW", 2, [](Machine& m, const u64* a) -> u64 {
        std::string s = wideArg(m, a[0]) + wideArg(m, a[1]);
        write_wide_string(m, a[0], s, 4096);
        return a[0];
    });
    addFn("GlobalLock", 1, [](Machine&, const u64* a) -> u64 { return a[0]; });
    addFn("GlobalUnlock", 1, [](Machine&, const u64*) -> u64 { return 1; });
    addFn("MulDiv", 3, [](Machine&, const u64* a) -> u64 {
        s64 n = (s32)a[0], num = (s32)a[1], den = (s32)a[2];
        if (!den) return 0xFFFFFFFFull;
        __int128 v = (__int128)n * num;
        if ((v >= 0) == (den > 0)) v += den / 2;
        else v -= den / 2;
        return (u64)(s64)(v / den);
    });
    addFn("CompareFileTime", 2, [](Machine& m, const u64* a) -> u64 {
        u64 x = 0, y = 0;
        m.memory().read(a[0], x);
        m.memory().read(a[1], y);
        return (u64)(s64)(x < y ? -1 : x > y ? 1 : 0);
    });
    addFn("GetExitCodeProcess", 2, [](Machine& m, const u64* a) -> u64 {
        if (a[1]) writeVal<u32>(m, a[1], 259); // STILL_ACTIVE
        return 1;
    });
    addFn("ExpandEnvironmentStringsW", 3, [](Machine& m, const u64* a) -> u64 {
        std::string s = wideArg(m, a[0]);
        size_t chars = utf8_to_utf16(s).size();
        if (a[1] && a[2]) write_wide_string(m, a[1], s, (size_t)(u32)a[2]);
        return (u64)chars + 1;
    });
    addFn("GetShortPathNameW", 3, [](Machine& m, const u64* a) -> u64 {
        std::string s = wideArg(m, a[0]);
        size_t chars = utf8_to_utf16(s).size();
        if (a[1] && a[2]) write_wide_string(m, a[1], s, (size_t)(u32)a[2]);
        return (u64)chars;
    });
    addFn("SearchPathW", 6, [](Machine& m, const u64* a) -> u64 {
        std::string s = wideArg(m, a[1]);
        if (a[2]) {
            std::string ext = wideArg(m, a[2]);
            if (!ext.empty() && ext[0] != '.') ext = "." + ext;
            s += ext;
        }
        size_t chars = utf8_to_utf16(s).size();
        if (a[4] && a[3]) write_wide_string(m, a[4], s, (size_t)(u32)a[3]);
        if (a[5]) {
            size_t slash = s.find_last_of("\\/");
            writeVal<u32>(m, a[5], (u32)(a[4] + (slash == std::string::npos ? 0 : slash + 1) * 2));
        }
        return (u64)chars;
    });
    addFn("GetPrivateProfileStringW", 6, [](Machine& m, const u64* a) -> u64 {
        std::string def = wideArg(m, a[2]);
        if (a[3] && a[4]) write_wide_string(m, a[3], def, (size_t)(u32)a[4]);
        return (u64)utf8_to_utf16(def).size();
    });
    addFn("GetSysColor", 1, [](Machine&, const u64* a) -> u64 {
        switch (a[0]) {
        case 15: return 0x00F0F0F0; // COLOR_BTNFACE
        case 18: return 0x00000000; // COLOR_BTNTEXT
        default: return 0;
        }
    });
    addFn("GetDeviceCaps", 2, [](Machine&, const u64* a) -> u64 {
        switch (a[1]) {
        case 8: return 1920;  // HORZRES
        case 10: return 1080; // VERTRES
        case 12: return 32;   // BITSPIXEL
        case 14: return 1;    // PLANES
        case 88: case 90: return 96; // LOGPIXELSY/X
        default: return 0;
        }
    });
    addFn("SetClipboardData", 2, [](Machine&, const u64* a) -> u64 {
        return a[1] ? 1 : 0;
    });
    addFn("LoadCursorW", 2, [](Machine&, const u64* a) -> u64 {
        return a[1] ? a[1] : 1;
    });
    addFn("SelectObject", 2, [](Machine&, const u64* a) -> u64 {
        return a[1] ? a[1] : 1;
    });
    addFn("BeginPaint", 2, [](Machine& m, const u64* a) -> u64 {
        if (a[1]) {
            m.memory().zero(a[1], 64);
            writeVal<u32>(m, a[1], 0x00DC0009); // hdc
        }
        return 0x00DC0009;
    });
    addFn("SendMessageTimeoutW", 7, [](Machine& m, const u64* a) -> u64 {
        if (a[6]) writeVal<u32>(m, a[6], 0);
        return 1;
    });
    addFn("IIDFromString", 2, [](Machine& m, const u64* a) -> u64 {
        std::string s = wideArg(m, a[0]);
        unsigned char out[16] = {};
        int hex[32] = {};
        int n = 0;
        for (char c : s) {
            if (c == '{' || c == '-' || c == '}') continue;
            int d = -1;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            if (d < 0) continue;
            if (n < 32) hex[n++] = d;
        }
        if (n < 32 || !a[1]) return 0x80070057u; // E_INVALIDARG
        auto group = [&](int first, int count) -> unsigned {
            unsigned v = 0;
            for (int i = 0; i < count; i++) v = (v << 4) | (unsigned)hex[first + i];
            return v;
        };
        const unsigned d1 = group(0, 8);
        const unsigned d2 = group(8, 4);
        const unsigned d3 = group(12, 4);
        out[0] = (unsigned char)d1; out[1] = (unsigned char)(d1 >> 8);
        out[2] = (unsigned char)(d1 >> 16); out[3] = (unsigned char)(d1 >> 24);
        out[4] = (unsigned char)d2; out[5] = (unsigned char)(d2 >> 8);
        out[6] = (unsigned char)d3; out[7] = (unsigned char)(d3 >> 8);
        for (int i = 0; i < 8; i++)
            out[8 + i] = (unsigned char)group(16 + i * 2, 2);
        m.memory().write(a[1], out, 16);
        return 0;
    });
}

void register_all_apis(ApiRegistry& r)
{
    register_kernel32(r);
    register_ntdll(r);
    register_advapi32(r);
    register_user32(r);
    register_network(r);
    register_msvcrt(r);
    register_shell32(r);
    register_misc(r);
    register_fallback_stubs(r);
}

} // namespace emu
