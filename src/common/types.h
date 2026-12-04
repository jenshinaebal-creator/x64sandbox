#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>
#include <optional>
#include <functional>

namespace emu {

using u8  = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;
using s8  = int8_t;
using s16 = int16_t;
using s32 = int32_t;
using s64 = int64_t;
using u128 = unsigned __int128;
using s128 = __int128;

inline std::string hex(u64 v, int width = 0)
{
    char buf[40];
    if (width > 0)
        std::snprintf(buf, sizeof(buf), "0x%0*llX", width, (unsigned long long)v);
    else
        std::snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)v);
    return buf;
}

inline std::string hex_pad(u64 v, int digits)
{
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%0*llX", digits, (unsigned long long)v);
    return buf;
}

inline std::string dec(u64 v) { return std::to_string(v); }

inline bool starts_with(std::string_view s, std::string_view p)
{
    return s.size() >= p.size() && s.compare(0, p.size(), p) == 0;
}

inline bool iends_with(std::string_view s, std::string_view p)
{
    if (s.size() < p.size()) return false;
    for (size_t i = 0; i < p.size(); i++)
        if (std::tolower((unsigned char)s[s.size() - p.size() + i]) !=
            std::tolower((unsigned char)p[i]))
            return false;
    return true;
}

inline std::string lower_ascii(std::string s)
{
    for (auto& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

inline std::string replace_all(std::string s, std::string_view from, std::string_view to)
{
    if (from.empty()) return s;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

// Runtime environment descriptor used by the anti-VM layer and API handlers.
struct HostProfile {
    std::string computerName  = "DESKTOP-D7Q2M8K";
    std::string userName      = "david";
    std::string biosVendor    = "American Megatrends Inc.";
    std::string biosVersion   = "ALASKA - 1072009";
    std::string biosDate      = "06/12/2020";
    std::string baseboard     = "ASUSTeK COMPUTER INC.";
    std::string baseboardProd = "PRIME Z390-A";
    std::string systemVendor  = "System manufacturer";
    std::string systemProduct = "System Product Name";
    std::string diskModel     = "Samsung SSD 860 EVO 500GB";
    std::string diskSerial    = "S3Z8NB0K512345";
    std::string gpuName       = "NVIDIA GeForce RTX 2070 SUPER";
    u64         volumeSerial  = 0x9C4A2B71;
    u32         cpuMhz        = 3600;
    u32         processorCount = 8;
    u32         ramMegabytes  = 16384;
    int         screenWidth   = 1920;
    int         screenHeight  = 1080;
};

} // namespace emu
