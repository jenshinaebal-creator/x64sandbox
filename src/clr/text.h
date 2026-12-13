#pragma once

#include "common/types.h"

#include <string>

namespace emu::clr {

// Managed strings are UTF-16 code units (System.Char). Guest-facing helpers
// keep them as std::u16string and convert at the host boundary.
inline std::string utf16ToUtf8(const std::u16string& s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        u32 cp = s[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < s.size()) {
            const u32 lo = s[i + 1];
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                i++;
            }
        }
        if (cp < 0x80) {
            out += (char)cp;
        } else if (cp < 0x800) {
            out += (char)(0xC0 | (cp >> 6));
            out += (char)(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            out += (char)(0xE0 | (cp >> 12));
            out += (char)(0x80 | ((cp >> 6) & 0x3F));
            out += (char)(0x80 | (cp & 0x3F));
        } else {
            out += (char)(0xF0 | (cp >> 18));
            out += (char)(0x80 | ((cp >> 12) & 0x3F));
            out += (char)(0x80 | ((cp >> 6) & 0x3F));
            out += (char)(0x80 | (cp & 0x3F));
        }
    }
    return out;
}

// Decodes UTF-8 into UTF-16 code units. Invalid sequences become U+FFFD so a
// hostile guest string can never desynchronise the interpreter.
inline std::u16string utf8ToUtf16(const std::string& s)
{
    std::u16string out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        const u8 c = (u8)s[i];
        u32 cp = 0xFFFD;
        size_t extra = 0;
        if (c < 0x80) { cp = c; extra = 0; }
        else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; extra = 1; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; extra = 2; }
        else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; extra = 3; }
        if (extra && i + extra < s.size()) {
            bool ok = true;
            for (size_t k = 1; k <= extra; k++) {
                const u8 cc = (u8)s[i + k];
                if ((cc & 0xC0) != 0x80) { ok = false; break; }
                cp = (cp << 6) | (cc & 0x3F);
            }
            if (!ok) { cp = 0xFFFD; extra = 0; }
        } else if (extra) {
            cp = 0xFFFD;
            extra = 0;
        }
        i += extra + 1;
        if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) cp = 0xFFFD;
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out.push_back((char16_t)(0xD800 + (cp >> 10)));
            out.push_back((char16_t)(0xDC00 + (cp & 0x3FF)));
        } else {
            out.push_back((char16_t)cp);
        }
    }
    return out;
}

inline std::string jsonEscape(const std::string& s)
{
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if ((u8)c < 0x20) {
                static const char* hexDigits = "0123456789abcdef";
                out += "\\u00";
                out += hexDigits[((u8)c >> 4) & 0xF];
                out += hexDigits[(u8)c & 0xF];
            } else {
                out += c;
            }
        }
    }
    return out;
}

inline std::string sanitizeForLog(const std::string& s, size_t maxLen = 300)
{
    std::string out;
    out.reserve(s.size() < maxLen ? s.size() : maxLen);
    for (size_t i = 0; i < s.size() && out.size() < maxLen; i++) {
        const u8 c = (u8)s[i];
        if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c < 0x20) out += ' ';
        else out += (char)c;
    }
    if (s.size() > maxLen) out += "...";
    return out;
}

} // namespace emu::clr
