// System.String conveniences, System.Text.StringBuilder completion, the
// System.Math numeric surface, System.Convert coercions and the
// DateTime/TimeSpan/Guid value types that the monolithic BCL block leaves thin.
//
// Keys that bcl.cpp already registers are deliberately absent: installShims is
// a flat name+arity map, so a duplicate here would silently replace a working
// shim instead of extending the surface.
#include "clr/runtime.h"

#include "clr/text.h"
#include "runtime/machine.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <functional>
#include <limits>
#include <string>
#include <vector>

namespace emu::clr {

namespace {

// ---- shim plumbing (file-local; each BCL unit stands alone) --------------
Value& argAt(CallContext& c, size_t i) { return c.args[i]; }

u64 argU64(CallContext& c, size_t i) { return argAt(c, i).bits; }
s32 argS32(CallContext& c, size_t i) { return (s32)argAt(c, i).bits; }

std::u16string argU16(CallContext& c, size_t i) { return c.rt.readString(argAt(c, i).bits); }
std::string argUtf8(CallContext& c, size_t i) { return utf16ToUtf8(argU16(c, i)); }

void retVoid(CallContext& c) { c.ret = Value{}; }
void retInt(CallContext& c, Elem e, u64 v) { c.ret = Value{v, c.rt.primitiveType(e)}; }
void retI32(CallContext& c, s32 v) { retInt(c, Elem::I4, (u64)(s64)v); }
void retI64(CallContext& c, s64 v) { retInt(c, Elem::I8, (u64)v); }
void retBool(CallContext& c, bool v) { retInt(c, Elem::Bool, v ? 1 : 0); }
void retStr(CallContext& c, const std::u16string& s)
{
    c.ret = Value{c.rt.allocString(s), c.rt.stringType(), false};
}
void retUtf8(CallContext& c, const std::string& s) { retStr(c, utf8ToUtf16(s)); }
void retObj(CallContext& c, u64 obj, ClrType* t) { c.ret = Value{obj, t, false}; }

void retDouble(CallContext& c, double v)
{
    u64 bits = 0;
    std::memcpy(&bits, &v, 8);
    retInt(c, Elem::R8, bits);
}

void retSingle(CallContext& c, float v)
{
    u32 bits = 0;
    std::memcpy(&bits, &v, 4);
    retInt(c, Elem::R4, bits);
}

u64 retPayload(CallContext& c, ClrType* t)
{
    if (!t) { c.ret = Value{}; return 0; }
    c.rt.ensureLayout(t);
    const u32 size = t->size ? t->size : 8;
    const u64 p = c.rt.frameAlloc(c.rt.frame(), size, 8);
    if (p) {
        std::vector<u8> zero(size, 0);
        c.rt.writeGuest(p, zero.data(), size);
    }
    c.ret = Value{p, t, false};
    return p;
}

u64 retPayload(CallContext& c, const char* typeName)
{
    return retPayload(c, c.rt.ensureBuiltinType(typeName));
}

u64 selfPayload(CallContext& c)
{
    if (!c.self) return 0;
    return c.selfBoxed ? c.self + 8 : c.self;
}

void throwRange(CallContext& c, const char* what)
{
    c.rt.throwManaged("System.ArgumentOutOfRangeException", what);
}

void throwFormat(CallContext& c, const char* what)
{
    c.rt.throwManaged("System.FormatException", what);
}

// ---- untrusted-shape guards --------------------------------------------
// Guest strings are capped at 16Mi code units by readString; every loop that
// walks a guest array or repeats a value is capped here as well so a corrupted
// length can never turn into a host-side allocation storm.
constexpr u64 kMaxArrayWalk = 0x100000;
constexpr size_t kMaxPad = 1u << 20;
constexpr size_t kMaxBuilder = 1u << 24;

bool readArray(Runtime& rt, u64 arr, u64& len, ClrType*& elem, u32& elemSize)
{
    len = 0;
    elem = nullptr;
    elemSize = 0;
    if (!arr) return false;
    u32 elemId = 0;
    if (!rt.readGuest<u64>(arr + 16, len)) return false;
    if (!rt.readGuest<u32>(arr + 8, elemId)) return false;
    if (!rt.readGuest<u32>(arr + 12, elemSize)) return false;
    elem = rt.typeFromId(elemId);
    return elem != nullptr || elemSize == 0;
}

// Reads a char[] (or any 1/2-byte element array) as UTF-16 units. A string[]
// yields its elements' textual form instead, which is what every caller here
// wants when the declared separator type is an array.
std::u16string arrayChars(Runtime& rt, u64 arr)
{
    u64 len = 0;
    ClrType* elem = nullptr;
    u32 esize = 0;
    std::u16string out;
    if (!readArray(rt, arr, len, elem, esize)) return out;
    if (len > kMaxArrayWalk) len = kMaxArrayWalk;
    if (elem && elem->kind == TypeKind::String) return out;
    for (u64 i = 0; i < len; i++) {
        u16 ch = 0;
        if (!rt.readGuest<u16>(arr + 24 + i * (esize ? esize : 2), ch)) break;
        out.push_back((char16_t)ch);
    }
    return out;
}

Value arrayElement(Runtime& rt, u64 arr, u64 index)
{
    Value out;
    u64 len = 0;
    ClrType* elem = nullptr;
    u32 esize = 0;
    if (!readArray(rt, arr, len, elem, esize) || index >= len) return out;
    if (!elem) elem = rt.objectType();
    rt.readMemoryValue(rt.frame(), elem, arr + 24 + index * esize, out);
    return out;
}

// String.Format and StringBuilder.AppendFormat take either a params array or a
// single boxed argument under the same arity; the array shape decides.
void appendFormatArgs(CallContext& c, const Value& v, std::vector<Value>& out)
{
    if (v.type && v.type->kind == TypeKind::Array) {
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 esize = 0;
        if (!readArray(c.rt, v.bits, len, elem, esize)) return;
        if (len > kMaxArrayWalk) len = kMaxArrayWalk;
        for (u64 i = 0; i < len; i++) out.push_back(arrayElement(c.rt, v.bits, i));
        return;
    }
    out.push_back(v);
}

// ---- scalar decoding ----------------------------------------------------
// Arguments arrive either as scalars (primitives) or as pointers to a frame
// copy (value types). Both shapes have to decode to the same number.
bool scalarOf(Runtime& rt, const Value& v, ClrType*& t, u64& bits)
{
    t = v.type;
    if (v.boxed) {
        ClrType* bt = rt.runtimeTypeOf(v.bits);
        const u32 size = bt && bt->size ? bt->size : 8;
        u64 raw = 0;
        if (!rt.readGuest(v.bits + 8, &raw, size > 8 ? 8 : size)) return false;
        t = bt ? bt : t;
        bits = raw;
        return true;
    }
    if (v.type && v.type->isValueType &&
        (v.address || !v.type->isPrimitive)) {
        const u32 size = v.type->size ? v.type->size : 8;
        if (!v.bits) { bits = 0; return true; }
        u64 raw = 0;
        if (!rt.readGuest(v.bits, &raw, size > 8 ? 8 : size)) return false;
        bits = raw;
        return true;
    }
    if (!t && v.bits) t = rt.runtimeTypeOf(v.bits);
    bits = v.bits;
    return true;
}

bool parseIntegerText(const std::string& s, s64& out)
{
    size_t i = 0;
    size_t n = s.size();
    while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
    while (n > i && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' ||
                     s[n - 1] == '\n'))
        n--;
    if (i >= n) return false;
    bool neg = false;
    if (s[i] == '+' || s[i] == '-') { neg = s[i] == '-'; i++; }
    if (i >= n) return false;
    u64 v = 0;
    bool any = false;
    for (; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        const u64 d = (u64)(s[i] - '0');
        if (v > (0xFFFFFFFFFFFFFFFFull - d) / 10) return false;
        v = v * 10 + d;
        any = true;
    }
    if (!any) return false;
    out = neg ? (s64)(0 - v) : (s64)v;
    return true;
}

bool parseRealText(const std::string& s, double& out)
{
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
    if (i >= s.size()) return false;
    char* end = nullptr;
    const double v = std::strtod(s.c_str() + i, &end);
    if (!end || end == s.c_str() + i) return false;
    while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') end++;
    if (*end) return false;
    out = v;
    return true;
}

bool valueToDouble(Runtime& rt, const Value& v, double& out)
{
    ClrType* t = nullptr;
    u64 bits = 0;
    if (!scalarOf(rt, v, t, bits)) return false;
    if (t && t->kind == TypeKind::String) {
        double d = 0;
        if (!bits || !parseRealText(utf16ToUtf8(rt.readString(bits)), d)) {
            out = 0;
            return false;
        }
        out = d;
        return true;
    }
    if (!t) { out = (double)(s64)bits; return true; }
    switch (t->kind) {
    case TypeKind::R8: std::memcpy(&out, &bits, 8); return true;
    case TypeKind::R4: {
        u32 raw = (u32)bits;
        float f = 0;
        std::memcpy(&f, &raw, 4);
        out = (double)f;
        return true;
    }
    case TypeKind::Bool: out = bits ? 1.0 : 0.0; return true;
    case TypeKind::Char: out = (double)(u16)bits; return true;
    case TypeKind::U1: out = (double)(u8)bits; return true;
    case TypeKind::U2: out = (double)(u16)bits; return true;
    case TypeKind::U4: out = (double)(u32)bits; return true;
    case TypeKind::U8: out = (double)bits; return true;
    case TypeKind::I1: out = (double)(s8)bits; return true;
    case TypeKind::I2: out = (double)(s16)bits; return true;
    case TypeKind::I4: out = (double)(s32)bits; return true;
    case TypeKind::I8: out = (double)(s64)bits; return true;
    default: out = (double)(s64)bits; return true;
    }
}

// Math.Round (and Convert's double-to-integer coercion) round a midpoint to
// the nearest even value. Spelled out rather than left to std::nearbyint so the
// result cannot depend on the host FP environment.
double roundHalfEven(double v)
{
    const double f = std::floor(v);
    const double diff = v - f;
    if (diff > 0.5) return f + 1.0;
    if (diff < 0.5) return f;
    // Exactly .5, or NaN/Inf where diff is NaN and both tests fail.
    return std::fmod(f, 2.0) == 0.0 ? f : f + 1.0;
}

// Convert.ToInt64 rounds a fractional double to the nearest even integer, and
// a string that only parses as a real number is rounded the same way.
bool valueToS64(Runtime& rt, const Value& v, s64& out)
{
    ClrType* t = nullptr;
    u64 bits = 0;
    if (!scalarOf(rt, v, t, bits)) return false;
    if (t && t->kind == TypeKind::String) {
        if (!bits) { out = 0; return false; }
        const std::string s = utf16ToUtf8(rt.readString(bits));
        if (parseIntegerText(s, out)) return true;
        double d = 0;
        if (!parseRealText(s, d)) { out = 0; return false; }
        out = (s64)roundHalfEven(d);
        return true;
    }
    if (!t) { out = (s64)bits; return true; }
    switch (t->kind) {
    case TypeKind::R8: {
        double d = 0;
        std::memcpy(&d, &bits, 8);
        out = (s64)roundHalfEven(d);
        return true;
    }
    case TypeKind::R4: {
        u32 raw = (u32)bits;
        float f = 0;
        std::memcpy(&f, &raw, 4);
        out = (s64)roundHalfEven((double)f);
        return true;
    }
    case TypeKind::Bool: out = bits ? 1 : 0; return true;
    case TypeKind::Char: out = (s64)(u16)bits; return true;
    case TypeKind::U1: out = (s64)(u8)bits; return true;
    case TypeKind::U2: out = (s64)(u16)bits; return true;
    case TypeKind::U4: out = (s64)(u32)bits; return true;
    case TypeKind::U8: out = (s64)bits; return true;
    case TypeKind::I1: out = (s64)(s8)bits; return true;
    case TypeKind::I2: out = (s64)(s16)bits; return true;
    case TypeKind::I4: out = (s64)(s32)bits; return true;
    default: out = (s64)bits; return true;
    }
}

s64 argSigned(CallContext& c, size_t i)
{
    const Value& v = argAt(c, i);
    if (!v.type) return (s64)v.bits;
    switch (v.type->kind) {
    case TypeKind::I1: return (s64)(s8)v.bits;
    case TypeKind::I2: return (s64)(s16)v.bits;
    case TypeKind::I4: return (s64)(s32)v.bits;
    case TypeKind::U1: case TypeKind::Bool: return (s64)(u8)v.bits;
    case TypeKind::U2: case TypeKind::Char: return (s64)(u16)v.bits;
    case TypeKind::U4: return (s64)(u32)v.bits;
    default: return (s64)v.bits;
    }
}

u64 argUnsigned(CallContext& c, size_t i)
{
    const Value& v = argAt(c, i);
    if (!v.type) return v.bits;
    switch (v.type->kind) {
    case TypeKind::I1: return (u64)(u8)v.bits;
    case TypeKind::I2: return (u64)(u16)v.bits;
    case TypeKind::I4: return (u64)(u32)v.bits;
    case TypeKind::U1: case TypeKind::Bool: return (u64)(u8)v.bits;
    case TypeKind::U2: case TypeKind::Char: return (u64)(u16)v.bits;
    case TypeKind::U4: return (u64)(u32)v.bits;
    default: return v.bits;
    }
}

double argDouble(CallContext& c, size_t i)
{
    double d = 0;
    if (!valueToDouble(c.rt, argAt(c, i), d)) return 0;
    return d;
}

unsigned widthOfKind(TypeKind k)
{
    switch (k) {
    case TypeKind::Bool: case TypeKind::I1: case TypeKind::U1: return 8;
    case TypeKind::Char: case TypeKind::I2: case TypeKind::U2: return 16;
    case TypeKind::I4: case TypeKind::U4: case TypeKind::R4: return 32;
    default: return 64;
    }
}

unsigned argWidth(CallContext& c, size_t i)
{
    const Value& v = argAt(c, i);
    return v.type ? widthOfKind(v.type->kind) : 32u;
}

// ---- text formatting ----------------------------------------------------
std::string groupDigits(const std::string& digits)
{
    std::string out;
    const size_t n = digits.size();
    out.reserve(n + n / 3 + 1);
    for (size_t i = 0; i < n; i++) {
        if (i && ((n - i) % 3) == 0) out += ',';
        out += digits[i];
    }
    return out;
}

std::string formatFixed(double v, int digits, bool group)
{
    if (digits < 0) digits = 0;
    if (digits > 20) digits = 20;
    char buf[420];
    std::snprintf(buf, sizeof(buf), "%.*f", digits, v);
    std::string s = buf;
    if (!group) return s;
    const bool neg = !s.empty() && s[0] == '-';
    const size_t start = neg ? 1 : 0;
    const size_t dot = s.find('.');
    const std::string whole =
        s.substr(start, (dot == std::string::npos ? s.size() : dot) - start);
    std::string out = neg ? "-" : "";
    out += groupDigits(whole);
    if (dot != std::string::npos) out += s.substr(dot);
    return out;
}

std::string upperExponent(std::string s)
{
    const size_t at = s.find('e');
    if (at != std::string::npos) s[at] = 'E';
    return s;
}

int specPrecision(const std::string& spec)
{
    if (spec.size() < 2) return -1;
    int v = 0;
    for (size_t i = 1; i < spec.size(); i++) {
        if (spec[i] < '0' || spec[i] > '9') return -1;
        v = v * 10 + (spec[i] - '0');
        if (v > 99) return -1;
    }
    return v;
}

bool isCustomPattern(const std::string& spec)
{
    if (spec.empty()) return false;
    const char c = spec[0];
    return c == '0' || c == '#' || c == ',' || c == '.';
}

int customFractionDigits(const std::string& spec)
{
    const size_t dot = spec.find('.');
    if (dot == std::string::npos) return 0;
    int n = 0;
    for (size_t i = dot + 1; i < spec.size(); i++) {
        if (spec[i] == '0' || spec[i] == '#') n++;
        else break;
    }
    return n;
}

std::string formatInteger(u64 raw, bool isSigned, unsigned width, const std::string& spec)
{
    if (width == 0 || width > 64) width = 64;
    const bool neg = isSigned && (s64)raw < 0;
    const u64 magnitude = neg ? (0 - raw) : raw;
    const std::string digits = std::to_string(magnitude);
    const char code = spec.empty() ? '\0' : spec[0];
    const int precision = specPrecision(spec);

    if (isCustomPattern(spec)) {
        std::string out = neg ? "-" : "";
        const std::string whole =
            spec.find(',') != std::string::npos ? groupDigits(digits) : digits;
        out += whole;
        const int frac = customFractionDigits(spec);
        if (frac > 0) {
            out += '.';
            out.append((size_t)frac, '0');
        }
        return out;
    }

    switch (code) {
    case 'D': case 'd': {
        std::string body = digits;
        if (precision > (int)body.size()) body.insert(0, (size_t)precision - body.size(), '0');
        return neg ? "-" + body : body;
    }
    case 'X': case 'x': {
        const u64 mask = width >= 64 ? ~0ull : ((1ull << width) - 1);
        const u64 masked = raw & mask;
        std::string body;
        char buf[32];
        std::snprintf(buf, sizeof(buf), code == 'X' ? "%llX" : "%llx",
                      (unsigned long long)masked);
        body = buf;
        if (precision > (int)body.size()) body.insert(0, (size_t)precision - body.size(), '0');
        return body;
    }
    case 'N': case 'n': {
        const int frac = precision < 0 ? 2 : precision;
        std::string out = neg ? "-" : "";
        out += groupDigits(digits);
        if (frac > 0) {
            out += '.';
            out.append((size_t)frac, '0');
        }
        return out;
    }
    case 'F': case 'f': {
        const int frac = precision < 0 ? 2 : precision;
        std::string out = neg ? "-" : "";
        out += digits;
        if (frac > 0) {
            out += '.';
            out.append((size_t)frac, '0');
        }
        return out;
    }
    case 'E': case 'e': {
        const int frac = precision < 0 ? 6 : precision;
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%.*E", frac,
                      neg ? -(double)magnitude : (double)magnitude);
        return buf;
    }
    case 'P': case 'p': {
        const int frac = precision < 0 ? 2 : precision;
        const double scaled = (neg ? -(double)magnitude : (double)magnitude) * 100.0;
        return formatFixed(scaled, frac, true) + " %";
    }
    case 'C': case 'c': {
        const int frac = precision < 0 ? 2 : precision;
        const std::string body =
            formatFixed(neg ? -(double)magnitude : (double)magnitude, frac, true);
        return neg ? "-$" + body.substr(1) : "$" + body;
    }
    default:
        return neg ? "-" + digits : digits;
    }
}

std::string formatReal(double v, bool single, const std::string& spec)
{
    if (std::isnan(v)) return "NaN";
    if (std::isinf(v)) return v < 0 ? "-Infinity" : "Infinity";

    const char code = spec.empty() ? '\0' : spec[0];
    const int precision = specPrecision(spec);
    const int generalDefault = single ? 7 : 15;

    if (isCustomPattern(spec)) {
        const int frac = customFractionDigits(spec);
        const bool group = spec.find(',') != std::string::npos;
        return formatFixed(v, frac, group);
    }

    switch (code) {
    case 'F': case 'f':
        return formatFixed(v, precision < 0 ? 2 : precision, false);
    case 'N': case 'n':
        return formatFixed(v, precision < 0 ? 2 : precision, true);
    case 'E': case 'e': {
        char buf[160];
        std::snprintf(buf, sizeof(buf), "%.*E", precision < 0 ? 6 : precision, v);
        return buf;
    }
    case 'P': case 'p':
        return formatFixed(v * 100.0, precision < 0 ? 2 : precision, true) + " %";
    case 'C': case 'c': {
        const std::string body = formatFixed(v, precision < 0 ? 2 : precision, true);
        return (!body.empty() && body[0] == '-') ? "-$" + body.substr(1) : "$" + body;
    }
    case 'R': case 'r': {
        char buf[80];
        std::snprintf(buf, sizeof(buf), "%.*g", single ? 9 : 17, v);
        return upperExponent(buf);
    }
    case 'G': case 'g': {
        // Precision is capped at 99 by specPrecision, so 160 bytes covers the
        // widest "%.99g" expansion the guest can ask for.
        char buf[160];
        std::snprintf(buf, sizeof(buf), "%.*g", precision < 0 ? generalDefault : precision, v);
        return upperExponent(buf);
    }
    default: {
        char buf[160];
        std::snprintf(buf, sizeof(buf), "%.*g", generalDefault, v);
        return upperExponent(buf);
    }
    }
}

// ---- calendar -----------------------------------------------------------
constexpr s64 kTicksPerMillisecond = 10000;
constexpr s64 kTicksPerSecond = 10000000;
constexpr s64 kTicksPerMinute = 600000000;
constexpr s64 kTicksPerHour = 36000000000;
constexpr s64 kTicksPerDay = 864000000000;

struct Civil {
    s64 year = 1;
    s64 month = 1;
    s64 day = 1;
    s64 hour = 0;
    s64 minute = 0;
    s64 second = 0;
    s64 fraction = 0;   // 100ns ticks inside the second
    s64 dayOfWeek = 0;  // 0 = Sunday
    s64 dayOfYear = 1;
};

Civil civilFromTicks(u64 ticks)
{
    Civil c;
    s64 days = (s64)(ticks / (u64)kTicksPerDay);
    s64 rem = (s64)(ticks % (u64)kTicksPerDay);
    c.hour = rem / kTicksPerHour;
    rem %= kTicksPerHour;
    c.minute = rem / kTicksPerMinute;
    rem %= kTicksPerMinute;
    c.second = rem / kTicksPerSecond;
    c.fraction = rem % kTicksPerSecond;

    c.dayOfWeek = (days + 1) % 7;
    if (c.dayOfWeek < 0) c.dayOfWeek += 7;

    // Howard Hinnant's civil_from_days, which counts days since 1970-01-01.
    // The .NET epoch is 719162 days earlier, so the shift is +306, not +719162.
    s64 z = days - 719162 + 719468;
    const s64 era = (z >= 0 ? z : z - 146096) / 146097;
    const u64 doe = (u64)(z - era * 146097);
    const u64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    s64 y = (s64)yoe + era * 400;
    const u64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const u64 mp = (5 * doy + 2) / 153;
    const u64 d = doy - (153 * mp + 2) / 5 + 1;
    const u64 m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) y++;
    c.year = y;
    c.month = (s64)m;
    c.day = (s64)d;
    // Hinnant's doy counts from 1 March (the era month is shifted), so the
    // calendar day-of-year has to be rebuilt from the civil month.
    static const s64 kCumulative[13] = {0, 0, 31, 59, 90, 120, 151,
                                        181, 212, 243, 273, 304, 334};
    const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    c.dayOfYear = kCumulative[c.month] + c.day + ((c.month > 2 && leap) ? 1 : 0);
    return c;
}

bool isLeapYear(s64 y)
{
    return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

s64 daysInMonth(s64 y, s64 m)
{
    static const s64 days[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m < 1 || m > 12) return 0;
    if (m == 2 && isLeapYear(y)) return 29;
    return days[m - 1];
}

u64 ticksFromCivil(s64 year, s64 month, s64 day, s64 hour, s64 minute, s64 second,
                   s64 millisecond)
{
    s64 y = year;
    s64 m = month;
    const s64 d = day;
    y -= m <= 2 ? 1 : 0;
    const s64 era = (y >= 0 ? y : y - 399) / 400;
    const u64 yoe = (u64)(y - era * 400);
    const u64 mp = (u64)(m + (m > 2 ? -3 : 9));
    const u64 doy = (153 * mp + 2) / 5 + (u64)(d - 1);
    const u64 doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    // Hinnant's days_from_civil yields days since 1970-01-01; the .NET epoch
    // (0001-01-01) is 719162 days earlier.
    const s64 days = (s64)doe + era * 146097 - 719468 + 719162;
    s64 ticks = days * kTicksPerDay;
    ticks += hour * kTicksPerHour + minute * kTicksPerMinute + second * kTicksPerSecond +
             millisecond * kTicksPerMillisecond;
    return (u64)(ticks < 0 ? 0 : ticks);
}

std::string pad2(s64 v)
{
    std::string s = std::to_string(v);
    if (s.size() < 2) s.insert(0, 2 - s.size(), '0');
    return s;
}

std::string formatDateTimeText(u64 ticks, const std::string& format)
{
    const Civil c = civilFromTicks(ticks);
    static const char* const monthNames[12] = {
        "January", "February", "March", "April", "May", "June",
        "July", "August", "September", "October", "November", "December"};
    static const char* const dayNames[7] = {
        "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};

    const std::string f = format.empty() ? "MM/dd/yyyy HH:mm:ss" : format;
    const bool pm = c.hour >= 12;
    const s64 hour12 = c.hour % 12 == 0 ? 12 : c.hour % 12;
    std::string out;

    auto frac = [&](int digits) {
        std::string s = std::to_string(c.fraction);
        if (s.size() < 7) s.insert(0, 7 - s.size(), '0');
        return s.substr(0, (size_t)digits);
    };

    for (size_t i = 0; i < f.size();) {
        auto take = [&](const char* tok) {
            const size_t n = std::strlen(tok);
            if (f.compare(i, n, tok) != 0) return false;
            i += n;
            return true;
        };
        if (take("yyyy")) out += std::to_string(c.year);
        else if (take("yyy")) out += std::to_string(c.year);
        else if (take("yy")) out += pad2(c.year % 100);
        else if (take("y")) out += std::to_string(c.year % 100);
        else if (take("MMMM")) out += monthNames[(c.month >= 1 && c.month <= 12) ? c.month - 1 : 0];
        else if (take("MMM")) out += std::string(monthNames[(c.month >= 1 && c.month <= 12) ? c.month - 1 : 0]).substr(0, 3);
        else if (take("MM")) out += pad2(c.month);
        else if (take("M")) out += std::to_string(c.month);
        else if (take("dddd")) out += dayNames[c.dayOfWeek % 7];
        else if (take("ddd")) out += std::string(dayNames[c.dayOfWeek % 7]).substr(0, 3);
        else if (take("dd")) out += pad2(c.day);
        else if (take("d")) out += std::to_string(c.day);
        else if (take("HH")) out += pad2(c.hour);
        else if (take("H")) out += std::to_string(c.hour);
        else if (take("hh")) out += pad2(hour12);
        else if (take("h")) out += std::to_string(hour12);
        else if (take("mm")) out += pad2(c.minute);
        else if (take("m")) out += std::to_string(c.minute);
        else if (take("ss")) out += pad2(c.second);
        else if (take("s")) out += std::to_string(c.second);
        else if (take("fffffff")) out += frac(7);
        else if (take("ffffff")) out += frac(6);
        else if (take("fffff")) out += frac(5);
        else if (take("ffff")) out += frac(4);
        else if (take("fff")) out += frac(3);
        else if (take("ff")) out += frac(2);
        else if (take("f")) out += frac(1);
        else if (take("tt")) out += pm ? "PM" : "AM";
        else if (take("t")) out += pm ? "P" : "A";
        else out += f[i++];
    }
    return out;
}

std::string formatTimeSpanText(s64 ticks)
{
    const bool neg = ticks < 0;
    const u64 mag = neg ? (0 - (u64)ticks) : (u64)ticks;
    u64 rest = mag;
    const u64 days = rest / (u64)kTicksPerDay;
    rest %= (u64)kTicksPerDay;
    const u64 hours = rest / (u64)kTicksPerHour;
    rest %= (u64)kTicksPerHour;
    const u64 minutes = rest / (u64)kTicksPerMinute;
    rest %= (u64)kTicksPerMinute;
    const u64 seconds = rest / (u64)kTicksPerSecond;
    rest %= (u64)kTicksPerSecond;

    std::string out = neg ? "-" : "";
    char buf[64];
    if (days) {
        std::snprintf(buf, sizeof(buf), "%llu.%02llu:%02llu:%02llu",
                      (unsigned long long)days, (unsigned long long)hours,
                      (unsigned long long)minutes, (unsigned long long)seconds);
    } else {
        std::snprintf(buf, sizeof(buf), "%02llu:%02llu:%02llu",
                      (unsigned long long)hours, (unsigned long long)minutes,
                      (unsigned long long)seconds);
    }
    out += buf;
    if (rest) {
        // .NET keeps all seven fractional digits when the fraction is non-zero
        // ("00:00:01.5000000") and omits the whole field when it is zero.
        std::string frac = std::to_string(rest);
        if (frac.size() < 7) frac.insert(0, 7 - frac.size(), '0');
        out += "." + frac;
    }
    return out;
}

std::string formatGuidText(Runtime& rt, u64 payload)
{
    u8 b[16] = {};
    if (payload) rt.readGuest(payload, b, 16);
    char buf[48];
    std::snprintf(buf, sizeof(buf),
                  "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10],
                  b[11], b[12], b[13], b[14], b[15]);
    return buf;
}

std::string formatValueText(Runtime& rt, const Value& v, const std::string& spec);

std::string formatObjectText(Runtime& rt, u64 obj)
{
    if (!obj) return "";
    ClrType* actual = rt.runtimeTypeOf(obj);
    if (!actual) return "?";
    if (actual->kind == TypeKind::String) return utf16ToUtf8(rt.readString(obj));
    if (actual->isValueType && actual->isPrimitive) {
        Value raw{0, actual, false};
        rt.readGuest(obj + 8, &raw.bits, actual->size ? actual->size : 8);
        return formatValueText(rt, raw, "");
    }
    MethodDesc* m = rt.findMethodByName(actual, "ToString", 0, false);
    if (m && m->owner != rt.objectType()) {
        Value out;
        if (rt.invokeManagedSync(m, obj, {}, out) && out.bits)
            return utf16ToUtf8(rt.readString(out.bits));
    }
    return actual->displayName();
}

std::string formatValueText(Runtime& rt, const Value& v, const std::string& spec)
{
    // A null reference is empty text; a zero value type is still a value.
    if (!v.bits && (!v.type || !v.type->isValueType)) return "";
    ClrType* st = v.type ? v.type : (v.bits ? rt.runtimeTypeOf(v.bits) : nullptr);
    const u64 payload = v.bits ? (v.boxed ? v.bits + 8 : v.bits) : 0;
    if (st) {
        // Builtin value types hold their payload behind the address, so they
        // are decoded before the scalar path flattens the argument.
        if (st->builtinKind == Builtin::DateTime) {
            u64 ticks = 0;
            if (payload) rt.readGuest<u64>(payload, ticks);
            return formatDateTimeText(ticks, spec);
        }
        if (st->builtinKind == Builtin::TimeSpan) {
            u64 ticks = 0;
            if (payload) rt.readGuest<u64>(payload, ticks);
            return formatTimeSpanText((s64)ticks);
        }
        if (st->builtinKind == Builtin::Guid) return formatGuidText(rt, payload);
        if (st->isEnum && payload) {
            u64 raw = 0;
            const u32 size = st->size ? st->size : 4;
            rt.readGuest(payload, &raw, size > 8 ? 8 : size);
            return formatInteger(raw, true, size >= 8 ? 64u : (unsigned)(size * 8), spec);
        }
    }

    ClrType* t = nullptr;
    u64 bits = 0;
    if (!scalarOf(rt, v, t, bits)) return "";
    if (!t) return std::to_string((s64)bits);

    switch (t->kind) {
    case TypeKind::String:
        return bits ? utf16ToUtf8(rt.readString(bits)) : std::string();
    case TypeKind::Bool:
        return bits ? "True" : "False";
    case TypeKind::Char:
        return bits ? utf16ToUtf8(std::u16string(1, (char16_t)(u16)bits)) : std::string();
    case TypeKind::R8: {
        double d = 0;
        std::memcpy(&d, &bits, 8);
        return formatReal(d, false, spec);
    }
    case TypeKind::R4: {
        u32 raw = (u32)bits;
        float f = 0;
        std::memcpy(&f, &raw, 4);
        return formatReal((double)f, true, spec);
    }
    case TypeKind::U1: case TypeKind::U2: case TypeKind::U4: case TypeKind::U8:
        return formatInteger(bits, false, widthOfKind(t->kind), spec);
    case TypeKind::I1: case TypeKind::I2: case TypeKind::I4: case TypeKind::I8:
        return formatInteger(bits, true, widthOfKind(t->kind), spec);
    default:
        break;
    }

    if (t->isValueType && bits) {
        const u64 boxed = rt.boxValue(t, bits);
        if (boxed) return formatObjectText(rt, boxed);
    }
    return formatObjectText(rt, bits);
}

// {index[,alignment][:format]}, with {{ and }} escapes. An index that does not
// resolve, and a specifier this engine does not model, leave the placeholder
// text intact so a UI string can never turn into a numeric mess.
std::string formatComposite(Runtime& rt, const std::string& fmt,
                            const std::vector<Value>& args)
{
    std::string out;
    for (size_t i = 0; i < fmt.size();) {
        if (fmt[i] == '{') {
            if (i + 1 < fmt.size() && fmt[i + 1] == '{') { out += '{'; i += 2; continue; }
            const size_t close = fmt.find('}', i + 1);
            if (close == std::string::npos) { out += fmt.substr(i); break; }
            const std::string inner = fmt.substr(i + 1, close - i - 1);
            i = close + 1;

            const size_t colon = inner.find(':');
            const std::string head = colon == std::string::npos ? inner : inner.substr(0, colon);
            const std::string spec = colon == std::string::npos ? "" : inner.substr(colon + 1);
            const size_t comma = head.find(',');
            const std::string indexPart = comma == std::string::npos ? head : head.substr(0, comma);
            int align = 0;
            bool alignOk = true;
            if (comma != std::string::npos) {
                const std::string alignPart = head.substr(comma + 1);
                if (alignPart.empty()) alignOk = false;
                int v = 0;
                size_t k = 0;
                bool neg = false;
                if (k < alignPart.size() && (alignPart[k] == '-' || alignPart[k] == '+')) {
                    neg = alignPart[k] == '-';
                    k++;
                }
                for (; k < alignPart.size() && alignOk; k++) {
                    if (alignPart[k] < '0' || alignPart[k] > '9') { alignOk = false; break; }
                    v = v * 10 + (alignPart[k] - '0');
                    if (v > 100000) alignOk = false;
                }
                align = neg ? -v : v;
            }
            int index = -1;
            if (!indexPart.empty()) {
                int v = 0;
                size_t k = 0;
                bool ok = true;
                for (; k < indexPart.size(); k++) {
                    if (indexPart[k] < '0' || indexPart[k] > '9') { ok = false; break; }
                    v = v * 10 + (indexPart[k] - '0');
                    if (v > 100000) { ok = false; break; }
                }
                if (ok) index = v;
            }
            if (index < 0 || (size_t)index >= args.size() || !alignOk) {
                out += "{" + inner + "}";
                continue;
            }
            std::string text = formatValueText(rt, args[(size_t)index], spec);
            if (align > 0 && text.size() < (size_t)align)
                text.insert(0, (size_t)align - text.size(), ' ');
            else if (align < 0 && text.size() < (size_t)(-align))
                text.append((size_t)(-align) - text.size(), ' ');
            out += text;
        } else if (fmt[i] == '}' && i + 1 < fmt.size() && fmt[i + 1] == '}') {
            out += '}';
            i += 2;
        } else {
            out += fmt[i++];
        }
    }
    return out;
}

// ---- string machinery ---------------------------------------------------
bool isWhite16(char16_t ch)
{
    if (ch == u' ' || ch == u'\t' || ch == u'\n' || ch == u'\v' || ch == u'\f' ||
        ch == u'\r' || ch == 0x0085 || ch == 0x00A0)
        return true;
    if (ch >= 0x2000 && ch <= 0x200A) return true;
    return ch == 0x1680 || ch == 0x2028 || ch == 0x2029 || ch == 0x202F ||
           ch == 0x205F || ch == 0x3000;
}

char16_t lower16(char16_t ch)
{
    return (char16_t)(u32)std::towlower((wint_t)(u32)ch);
}

std::u16string lowerCopy(std::u16string s)
{
    for (auto& ch : s) ch = lower16(ch);
    return s;
}

bool ignoreCaseMode(CallContext& c, size_t i)
{
    // StringComparison: odd values are the *IgnoreCase variants (1, 3, 5).
    return (argS32(c, i) & 1) != 0;
}

// A char argument carries its code unit in bits; a string argument carries an
// address. Callers that accept either (Replace, Append, Trim) share this.
std::u16string argCharOrString(CallContext& c, size_t i)
{
    const Value& v = argAt(c, i);
    if (v.type && v.type->kind == TypeKind::Char)
        return std::u16string(1, (char16_t)(u16)v.bits);
    if (v.type && v.type->kind == TypeKind::String) return argU16(c, i);
    if (v.type && v.type->kind == TypeKind::Array) return arrayChars(c.rt, v.bits);
    return argU16(c, i);
}

std::string base64Encode(const u8* p, size_t n)
{
    static const char* const table =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((n + 2) / 3 * 4);
    for (size_t i = 0; i < n; i += 3) {
        const u32 b0 = p[i];
        const u32 b1 = i + 1 < n ? p[i + 1] : 0;
        const u32 b2 = i + 2 < n ? p[i + 2] : 0;
        out += table[b0 >> 2];
        out += table[((b0 & 3) << 4) | (b1 >> 4)];
        out += i + 1 < n ? table[((b1 & 15) << 2) | (b2 >> 6)] : '=';
        out += i + 2 < n ? table[b2 & 63] : '=';
    }
    return out;
}

void retByteArray(CallContext& c, const std::vector<u8>& bytes)
{
    ClrType* b = c.rt.primitiveType(Elem::U1);
    const u64 arr = c.rt.allocArray(b, (u32)bytes.size());
    if (arr && !bytes.empty()) c.rt.writeGuest(arr + 24, bytes.data(), bytes.size());
    c.ret = Value{arr, c.rt.arrayType(b), false};
}

std::vector<u8> byteArrayArg(CallContext& c, size_t i, u64& length)
{
    std::vector<u8> bytes;
    u64 len = 0;
    ClrType* elem = nullptr;
    u32 esize = 0;
    length = 0;
    if (!readArray(c.rt, argAt(c, i).bits, len, elem, esize)) return bytes;
    length = len;
    if (len > kMaxArrayWalk) len = kMaxArrayWalk;
    bytes.resize((size_t)len);
    if (len) c.rt.readGuest(argAt(c, i).bits + 24, bytes.data(), (size_t)len);
    return bytes;
}

int hexDigit(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

bool parseGuidText(const std::u16string& s, u8 (&out)[16])
{
    std::string hex;
    hex.reserve(32);
    for (char16_t ch : s) {
        if (ch == u'-' || ch == u'{' || ch == u'}' || ch == u'(' || ch == u')') continue;
        if (ch > 0x7F) return false;
        const int v = hexDigit((char)ch);
        if (v < 0) return false;
        hex += (char)ch;
        if (hex.size() > 32) return false;
    }
    if (hex.size() != 32) return false;
    auto group = [&](size_t at, size_t digits, u64& value) -> bool {
        u64 v = 0;
        for (size_t i = 0; i < digits; i++) {
            const int d = hexDigit(hex[at + i]);
            if (d < 0) return false;
            v = (v << 4) | (u64)d;
        }
        value = v;
        return true;
    };
    u64 a = 0, b = 0, c = 0;
    if (!group(0, 8, a) || !group(8, 4, b) || !group(12, 4, c)) return false;
    out[0] = (u8)(a & 0xFF);
    out[1] = (u8)((a >> 8) & 0xFF);
    out[2] = (u8)((a >> 16) & 0xFF);
    out[3] = (u8)((a >> 24) & 0xFF);
    out[4] = (u8)(b & 0xFF);
    out[5] = (u8)((b >> 8) & 0xFF);
    out[6] = (u8)(c & 0xFF);
    out[7] = (u8)((c >> 8) & 0xFF);
    for (size_t i = 8; i < 16; i++) {
        u64 v = 0;
        if (!group(16 + (i - 8) * 2, 2, v)) return false;
        out[i] = (u8)v;
    }
    return true;
}

bool valueGuidBytes(Runtime& rt, const Value& v, u8 (&out)[16])
{
    if (!v.bits) {
        std::memset(out, 0, 16);
        return false;
    }
    const u64 p = v.boxed ? v.bits + 8 : v.bits;
    return rt.readGuest(p, out, 16);
}

bool valueTicks(Runtime& rt, const Value& v, u64& out)
{
    if (!v.bits) { out = 0; return false; }
    const u64 p = v.boxed ? v.bits + 8 : v.bits;
    return rt.readGuest<u64>(p, out);
}

u64 selfTicks(CallContext& c)
{
    u64 v = 0;
    if (c.self) c.rt.readGuest<u64>(selfPayload(c), v);
    return v;
}

bool isTimeSpanType(ClrType* t)
{
    return t && t->builtinKind == Builtin::TimeSpan;
}

// DateTime::Subtract and the +/- operators are overloaded on the right-hand
// type with the same arity, so the declared parameter decides; the argument's
// own type is the fallback for a fabricated signature.
bool argIsTimeSpan(CallContext& c, size_t i)
{
    if (c.method && i < c.method->sig.params.size()) {
        ClrType* pt = c.method->sig.params[i].resolvedType;
        if (pt) return isTimeSpanType(pt);
    }
    return isTimeSpanType(argAt(c, i).type);
}

void retDateTime(CallContext& c, u64 ticks)
{
    const u64 p = retPayload(c, "System.DateTime");
    if (p) c.rt.writeGuest<u64>(p, ticks);
}

void retTimeSpan(CallContext& c, s64 ticks)
{
    const u64 p = retPayload(c, "System.TimeSpan");
    if (p) c.rt.writeGuest<u64>(p, (u64)ticks);
}

// 2026-01-01T00:00:00Z in .NET ticks. get_Now/get_UtcNow (below) read the
// clock through this, so the constant and the comment cannot drift apart.
constexpr u64 kNowEpochTicks = 639028224000000000ull;

u64 nowTicks(CallContext& c)
{
    // Virtual clock: the epoch above plus emulated uptime, so a run is
    // reproducible and a sample always starts in the same week.
    return kNowEpochTicks + c.rt.machine().tickCountMs() * 10000ull;
}

} // namespace

void installTextShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add)
{
    // ---- System.String -------------------------------------------------
    add("System.String::Format/1", [](CallContext& c) {
        retUtf8(c, formatComposite(c.rt, argUtf8(c, 0), {}));
        return true;
    });

    add("System.String::.ctor/2", [](CallContext& c) {
        const Value& first = argAt(c, 0);
        if (first.type && first.type->kind == TypeKind::Char) {
            const s32 count = argS32(c, 1);
            if (count < 0) { throwRange(c, "String count"); return true; }
            if ((size_t)count > kMaxPad) { throwRange(c, "String count too large"); return true; }
            retStr(c, std::u16string((size_t)count, (char16_t)(u16)first.bits));
            return true;
        }
        retStr(c, arrayChars(c.rt, first.bits));
        return true;
    });
    add("System.String::.ctor/3", [](CallContext& c) {
        const std::u16string chars = arrayChars(c.rt, argAt(c, 0).bits);
        const s32 start = argS32(c, 1);
        const s32 length = argS32(c, 2);
        if (start < 0 || length < 0 || (size_t)start + (size_t)length > chars.size()) {
            throwRange(c, "String range");
            return true;
        }
        retStr(c, chars.substr((size_t)start, (size_t)length));
        return true;
    });

    add("System.String::Clone/0", [](CallContext& c) {
        c.ret = Value{c.self, c.rt.stringType(), false};
        return true;
    });
    add("System.String::Copy/1", [](CallContext& c) {
        c.ret = Value{argU64(c, 0), c.rt.stringType(), false};
        return true;
    });
    add("System.String::Intern/1", [](CallContext& c) {
        c.ret = Value{argU64(c, 0), c.rt.stringType(), false};
        return true;
    });
    add("System.String::IsInterned/1", [](CallContext& c) {
        c.ret = Value{argU64(c, 0), c.rt.stringType(), false};
        return true;
    });

    add("System.String::TrimStart/0", [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        size_t b = 0;
        while (b < s.size() && isWhite16(s[b])) b++;
        retStr(c, s.substr(b));
        return true;
    });
    add("System.String::TrimStart/1", [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const std::u16string set = argCharOrString(c, 0);
        size_t b = 0;
        while (b < s.size() && set.find(s[b]) != std::u16string::npos) b++;
        retStr(c, s.substr(b));
        return true;
    });
    add("System.String::TrimEnd/0", [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        size_t e = s.size();
        while (e > 0 && isWhite16(s[e - 1])) e--;
        retStr(c, s.substr(0, e));
        return true;
    });
    add("System.String::TrimEnd/1", [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const std::u16string set = argCharOrString(c, 0);
        size_t e = s.size();
        while (e > 0 && set.find(s[e - 1]) != std::u16string::npos) e--;
        retStr(c, s.substr(0, e));
        return true;
    });

    const std::function<bool(CallContext&)> pad = [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        const s32 width = argS32(c, 0);
        const char16_t fill = c.args.size() > 1 ? (char16_t)argAt(c, 1).bits : u' ';
        if (width < 0) { throwRange(c, "Pad width"); return true; }
        if ((size_t)width > kMaxPad) { throwRange(c, "Pad width too large"); return true; }
        if ((s32)s.size() >= width) { retStr(c, s); return true; }
        s.append((size_t)width - s.size(), fill);
        retStr(c, s);
        return true;
    };
    add("System.String::PadRight/2", pad);

    add("System.String::Insert/2", [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const s32 index = argS32(c, 0);
        const std::u16string value = argU16(c, 1);
        if (index < 0 || (size_t)index > s.size()) { throwRange(c, "Insert index"); return true; }
        if (s.size() + value.size() > kMaxBuilder) { throwRange(c, "Insert too large"); return true; }
        std::u16string out = s;
        out.insert((size_t)index, value);
        retStr(c, out);
        return true;
    });
    add("System.String::Remove/1", [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const s32 start = argS32(c, 0);
        if (start < 0 || (size_t)start > s.size()) { throwRange(c, "Remove start"); return true; }
        retStr(c, s.substr(0, (size_t)start));
        return true;
    });
    add("System.String::Remove/2", [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const s32 start = argS32(c, 0);
        const s32 count = argS32(c, 1);
        if (start < 0 || count < 0 || (size_t)start + (size_t)count > s.size()) {
            throwRange(c, "Remove range");
            return true;
        }
        std::u16string out = s;
        out.erase((size_t)start, (size_t)count);
        retStr(c, out);
        return true;
    });

    add("System.String::IndexOfAny/1", [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const std::u16string set = arrayChars(c.rt, argAt(c, 0).bits);
        const size_t at = s.find_first_of(set);
        retI32(c, at == std::u16string::npos ? -1 : (s32)at);
        return true;
    });
    add("System.String::IndexOfAny/2", [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const std::u16string set = arrayChars(c.rt, argAt(c, 0).bits);
        s32 start = argS32(c, 1);
        if (start < 0) start = 0;
        if ((size_t)start > s.size()) { retI32(c, -1); return true; }
        const size_t at = s.find_first_of(set, (size_t)start);
        retI32(c, at == std::u16string::npos ? -1 : (s32)at);
        return true;
    });
    add("System.String::LastIndexOfAny/1", [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const std::u16string set = arrayChars(c.rt, argAt(c, 0).bits);
        const size_t at = s.find_last_of(set);
        retI32(c, at == std::u16string::npos ? -1 : (s32)at);
        return true;
    });
    add("System.String::LastIndexOfAny/2", [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const std::u16string set = arrayChars(c.rt, argAt(c, 0).bits);
        s32 start = argS32(c, 1);
        if (start < 0) { retI32(c, -1); return true; }
        if ((size_t)start >= s.size()) start = (s32)s.size() - 1;
        const size_t at = s.find_last_of(set, (size_t)start);
        retI32(c, at == std::u16string::npos ? -1 : (s32)at);
        return true;
    });

    add("System.String::CompareOrdinal/2", [](CallContext& c) {
        const std::u16string a = argU16(c, 0);
        const std::u16string b = argU16(c, 1);
        retI32(c, a < b ? -1 : a > b ? 1 : 0);
        return true;
    });

    add("System.String::StartsWith/2", [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        std::u16string p = argU16(c, 0);
        if (ignoreCaseMode(c, 1)) { s = lowerCopy(s); p = lowerCopy(p); }
        retBool(c, s.size() >= p.size() && s.compare(0, p.size(), p) == 0);
        return true;
    });
    add("System.String::EndsWith/2", [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        std::u16string p = argU16(c, 0);
        if (ignoreCaseMode(c, 1)) { s = lowerCopy(s); p = lowerCopy(p); }
        retBool(c, s.size() >= p.size() &&
                       s.compare(s.size() - p.size(), p.size(), p) == 0);
        return true;
    });

    add("System.String::Join/4", [](CallContext& c) {
        const std::u16string sep = argU16(c, 0);
        const u64 arr = argAt(c, 1).bits;
        s32 start = argS32(c, 2);
        s32 count = argS32(c, 3);
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 esize = 0;
        if (!readArray(c.rt, arr, len, elem, esize)) { retStr(c, std::u16string()); return true; }
        if (start < 0) start = 0;
        if (count < 0 || (u64)count > len) count = (s32)((u64)start < len ? len - (u64)start : 0);
        if ((u64)start > len) start = (s32)len;
        std::u16string out;
        const u64 last = std::min<u64>((u64)start + (u64)count, std::min<u64>(len, kMaxArrayWalk));
        for (u64 i = (u64)start; i < last; i++) {
            if (i != (u64)start) out += sep;
            out += utf8ToUtf16(formatValueText(c.rt, arrayElement(c.rt, arr, i), ""));
            if (out.size() > kMaxBuilder) break;
        }
        retStr(c, out);
        return true;
    });

    // ---- System.Text.StringBuilder -------------------------------------
    add("System.Text.StringBuilder::.ctor/2", [](CallContext& c) {
        Runtime::StringBuilderState& st = c.rt.builders[c.self];
        const Value& first = argAt(c, 0);
        if (first.type && first.type->kind == TypeKind::String)
            st.text = c.rt.readString(first.bits);
        else
            st.text.clear();
        retVoid(c);
        return true;
    });
    add("System.Text.StringBuilder::get_Chars/1", [](CallContext& c) {
        const std::u16string& t = c.rt.builders[c.self].text;
        const s32 i = argS32(c, 0);
        if (i < 0 || (size_t)i >= t.size()) {
            c.rt.throwManaged("System.IndexOutOfRangeException", "builder index");
            return true;
        }
        retInt(c, Elem::Char, (u16)t[(size_t)i]);
        return true;
    });
    add("System.Text.StringBuilder::set_Chars/2", [](CallContext& c) {
        std::u16string& t = c.rt.builders[c.self].text;
        const s32 i = argS32(c, 0);
        if (i < 0 || (size_t)i >= t.size()) {
            c.rt.throwManaged("System.IndexOutOfRangeException", "builder index");
            return true;
        }
        t[(size_t)i] = (char16_t)(u16)argAt(c, 1).bits;
        retVoid(c);
        return true;
    });
    add("System.Text.StringBuilder::Append/2", [](CallContext& c) {
        std::u16string& t = c.rt.builders[c.self].text;
        const Value& value = argAt(c, 0);
        const bool textual = value.type && (value.type->kind == TypeKind::Char ||
                                            value.type->kind == TypeKind::String ||
                                            value.type->kind == TypeKind::Array);
        const std::u16string text =
            textual ? argCharOrString(c, 0)
                    : utf8ToUtf16(formatValueText(c.rt, value, ""));
        const s32 repeat = argS32(c, 1);
        if (repeat < 0) { throwRange(c, "Append repeatCount"); return true; }
        if (!text.empty() && (size_t)repeat > kMaxBuilder / text.size()) {
            throwRange(c, "Append too large");
            return true;
        }
        for (s32 i = 0; i < repeat; i++) t += text;
        retObj(c, c.self, c.owner);
        return true;
    });
    add("System.Text.StringBuilder::Append/3", [](CallContext& c) {
        std::u16string& t = c.rt.builders[c.self].text;
        const std::u16string chars = arrayChars(c.rt, argAt(c, 0).bits);
        const s32 start = argS32(c, 1);
        const s32 count = argS32(c, 2);
        if (start < 0 || count < 0 || (size_t)start + (size_t)count > chars.size()) {
            throwRange(c, "Append range");
            return true;
        }
        t += chars.substr((size_t)start, (size_t)count);
        retObj(c, c.self, c.owner);
        return true;
    });
    add("System.Text.StringBuilder::AppendFormat/3", [](CallContext& c) {
        std::u16string& t = c.rt.builders[c.self].text;
        std::vector<Value> list{argAt(c, 1), argAt(c, 2)};
        t += utf8ToUtf16(formatComposite(c.rt, argUtf8(c, 0), list));
        retObj(c, c.self, c.owner);
        return true;
    });
    add("System.Text.StringBuilder::AppendFormat/4", [](CallContext& c) {
        std::u16string& t = c.rt.builders[c.self].text;
        std::vector<Value> list{argAt(c, 1), argAt(c, 2), argAt(c, 3)};
        t += utf8ToUtf16(formatComposite(c.rt, argUtf8(c, 0), list));
        retObj(c, c.self, c.owner);
        return true;
    });
    add("System.Text.StringBuilder::Insert/3", [](CallContext& c) {
        std::u16string& t = c.rt.builders[c.self].text;
        const s32 index = argS32(c, 0);
        const std::u16string value = argCharOrString(c, 1);
        const s32 count = argS32(c, 2);
        if (index < 0 || (size_t)index > t.size() || count < 0) {
            throwRange(c, "Insert range");
            return true;
        }
        if (!value.empty() && (size_t)count > kMaxBuilder / value.size()) {
            throwRange(c, "Insert too large");
            return true;
        }
        std::u16string block;
        for (s32 i = 0; i < count; i++) block += value;
        t.insert((size_t)index, block);
        retObj(c, c.self, c.owner);
        return true;
    });
    add("System.Text.StringBuilder::Remove/2", [](CallContext& c) {
        std::u16string& t = c.rt.builders[c.self].text;
        const s32 start = argS32(c, 0);
        const s32 count = argS32(c, 1);
        if (start < 0 || count < 0 || (size_t)start + (size_t)count > t.size()) {
            throwRange(c, "Remove range");
            return true;
        }
        t.erase((size_t)start, (size_t)count);
        retObj(c, c.self, c.owner);
        return true;
    });
    add("System.Text.StringBuilder::Replace/3", [](CallContext& c) {
        std::u16string& t = c.rt.builders[c.self].text;
        const std::u16string from = argCharOrString(c, 0);
        const std::u16string to = argCharOrString(c, 1);
        s32 start = argS32(c, 2);
        if (start < 0 || (size_t)start > t.size()) { throwRange(c, "Replace start"); return true; }
        if (!from.empty()) {
            size_t pos = (size_t)start;
            while ((pos = t.find(from, pos)) != std::u16string::npos) {
                t.replace(pos, from.size(), to);
                pos += to.size();
            }
        }
        retObj(c, c.self, c.owner);
        return true;
    });
    add("System.Text.StringBuilder::Replace/4", [](CallContext& c) {
        std::u16string& t = c.rt.builders[c.self].text;
        const std::u16string from = argCharOrString(c, 0);
        const std::u16string to = argCharOrString(c, 1);
        s32 start = argS32(c, 2);
        const s32 count = argS32(c, 3);
        if (start < 0 || count < 0 || (size_t)start + (size_t)count > t.size()) {
            throwRange(c, "Replace range");
            return true;
        }
        if (!from.empty()) {
            const size_t end = (size_t)start + (size_t)count;
            size_t pos = (size_t)start;
            while (pos < end &&
                   (pos = t.find(from, pos)) != std::u16string::npos && pos < end) {
                t.replace(pos, from.size(), to);
                pos += to.size();
            }
        }
        retObj(c, c.self, c.owner);
        return true;
    });
    add("System.Text.StringBuilder::ToString/2", [](CallContext& c) {
        const std::u16string& t = c.rt.builders[c.self].text;
        const s32 start = argS32(c, 0);
        const s32 length = argS32(c, 1);
        if (start < 0 || length < 0 || (size_t)start + (size_t)length > t.size()) {
            throwRange(c, "builder range");
            return true;
        }
        retStr(c, t.substr((size_t)start, (size_t)length));
        return true;
    });
    add("System.Text.StringBuilder::get_Capacity/0", [](CallContext& c) {
        const size_t n = c.rt.builders[c.self].text.size();
        retI32(c, n > 0x7FFFFFFF ? 0x7FFFFFFF : (s32)n);
        return true;
    });
    add("System.Text.StringBuilder::set_Capacity/1", [](CallContext& c) {
        const s32 capacity = argS32(c, 0);
        if (capacity < 0) { throwRange(c, "capacity"); return true; }
        if ((size_t)capacity < c.rt.builders[c.self].text.size()) {
            throwRange(c, "capacity below length");
            return true;
        }
        retVoid(c);
        return true;
    });
    add("System.Text.StringBuilder::get_MaxCapacity/0", [](CallContext& c) {
        retI32(c, 0x7FFFFFFF);
        return true;
    });
    add("System.Text.StringBuilder::EnsureCapacity/1", [](CallContext& c) {
        const s32 requested = argS32(c, 0);
        const size_t n = c.rt.builders[c.self].text.size();
        const size_t capacity = std::max<size_t>(n, requested > 0 ? (size_t)requested : 0);
        retI32(c, capacity > 0x7FFFFFFF ? 0x7FFFFFFF : (s32)capacity);
        return true;
    });

    // ---- System.Math ---------------------------------------------------
    add("System.Math::Truncate/1", [](CallContext& c) {
        retDouble(c, std::trunc(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Round/2", [](CallContext& c) {
        const double v = argDouble(c, 0);
        ClrType* p1 = c.method && c.method->sig.params.size() > 1
                          ? c.method->sig.params[1].resolvedType
                          : nullptr;
        if (p1 && p1->isEnum) {
            // MidpointRounding: 0 = ToEven, 1 = AwayFromZero.
            retDouble(c, argS32(c, 1) == 1 ? std::round(v) : std::nearbyint(v));
            return true;
        }
        const s32 digits = argS32(c, 1);
        if (digits < 0 || digits > 15) { throwRange(c, "Round digits"); return true; }
        const double scale = std::pow(10.0, (double)digits);
        retDouble(c, std::nearbyint(v * scale) / scale);
        return true;
    });
    add("System.Math::Log/1", [](CallContext& c) {
        retDouble(c, std::log(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Log/2", [](CallContext& c) {
        retDouble(c, std::log(argDouble(c, 0)) / std::log(argDouble(c, 1)));
        return true;
    });
    add("System.Math::Log10/1", [](CallContext& c) {
        retDouble(c, std::log10(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Log2/1", [](CallContext& c) {
        retDouble(c, std::log2(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Exp/1", [](CallContext& c) {
        retDouble(c, std::exp(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Sin/1", [](CallContext& c) {
        retDouble(c, std::sin(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Cos/1", [](CallContext& c) {
        retDouble(c, std::cos(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Tan/1", [](CallContext& c) {
        retDouble(c, std::tan(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Asin/1", [](CallContext& c) {
        retDouble(c, std::asin(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Acos/1", [](CallContext& c) {
        retDouble(c, std::acos(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Atan/1", [](CallContext& c) {
        retDouble(c, std::atan(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Atan2/2", [](CallContext& c) {
        retDouble(c, std::atan2(argDouble(c, 0), argDouble(c, 1)));
        return true;
    });
    add("System.Math::Sinh/1", [](CallContext& c) {
        retDouble(c, std::sinh(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Cosh/1", [](CallContext& c) {
        retDouble(c, std::cosh(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Tanh/1", [](CallContext& c) {
        retDouble(c, std::tanh(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Cbrt/1", [](CallContext& c) {
        retDouble(c, std::cbrt(argDouble(c, 0)));
        return true;
    });
    add("System.Math::IEEERemainder/2", [](CallContext& c) {
        retDouble(c, std::remainder(argDouble(c, 0), argDouble(c, 1)));
        return true;
    });
    add("System.Math::BigMul/2", [](CallContext& c) {
        retI64(c, (s64)(s32)argSigned(c, 0) * (s64)(s32)argSigned(c, 1));
        return true;
    });
    add("System.Math::DivRem/3", [](CallContext& c) {
        const bool wide = argWidth(c, 0) > 32;
        if (wide) {
            const s64 a = argSigned(c, 0);
            const s64 b = argSigned(c, 1);
            if (!b) { c.rt.throwManaged("System.DivideByZeroException", "DivRem"); return true; }
            c.rt.writeGuest<s64>(argU64(c, 2), a % b);
            retI64(c, a / b);
        } else {
            const s32 a = (s32)argSigned(c, 0);
            const s32 b = (s32)argSigned(c, 1);
            if (!b) { c.rt.throwManaged("System.DivideByZeroException", "DivRem"); return true; }
            c.rt.writeGuest<s32>(argU64(c, 2), a % b);
            retI32(c, a / b);
        }
        return true;
    });
    add("System.Math::DivRem/4", [](CallContext& c) {
        const bool wide = argWidth(c, 0) > 32;
        if (wide) {
            const s64 a = argSigned(c, 0);
            const s64 b = argSigned(c, 1);
            if (!b) { c.rt.throwManaged("System.DivideByZeroException", "DivRem"); return true; }
            c.rt.writeGuest<s64>(argU64(c, 2), a / b);
            c.rt.writeGuest<s64>(argU64(c, 3), a % b);
            retI64(c, a % b);
        } else {
            const s32 a = (s32)argSigned(c, 0);
            const s32 b = (s32)argSigned(c, 1);
            if (!b) { c.rt.throwManaged("System.DivideByZeroException", "DivRem"); return true; }
            c.rt.writeGuest<s32>(argU64(c, 2), a / b);
            c.rt.writeGuest<s32>(argU64(c, 3), a % b);
            retI32(c, a % b);
        }
        return true;
    });
    add("System.Math::Clamp/3", [](CallContext& c) {
        ClrType* t = argAt(c, 0).type;
        if (!t) { retI32(c, (s32)argSigned(c, 0)); return true; }
        switch (t->kind) {
        case TypeKind::R8:
            retDouble(c, std::min(std::max(argDouble(c, 0), argDouble(c, 1)), argDouble(c, 2)));
            return true;
        case TypeKind::R4: {
            const double v = std::min(std::max(argDouble(c, 0), argDouble(c, 1)),
                                      argDouble(c, 2));
            retSingle(c, (float)v);
            return true;
        }
        case TypeKind::U1: case TypeKind::U2: case TypeKind::U4: case TypeKind::U8: {
            const u64 v = argUnsigned(c, 0);
            const u64 lo = argUnsigned(c, 1);
            const u64 hi = argUnsigned(c, 2);
            c.ret = Value{v < lo ? lo : (v > hi ? hi : v), t};
            return true;
        }
        default: {
            const s64 v = argSigned(c, 0);
            const s64 lo = argSigned(c, 1);
            const s64 hi = argSigned(c, 2);
            c.ret = Value{(u64)(v < lo ? lo : (v > hi ? hi : v)), t};
            return true;
        }
        }
    });
    add("System.Math::MaxMagnitude/2", [](CallContext& c) {
        const double a = argDouble(c, 0);
        const double b = argDouble(c, 1);
        const double r = std::fabs(a) > std::fabs(b) ? a
                         : std::fabs(a) < std::fabs(b) ? b
                                                       : std::max(a, b);
        retDouble(c, r);
        return true;
    });
    add("System.Math::MinMagnitude/2", [](CallContext& c) {
        const double a = argDouble(c, 0);
        const double b = argDouble(c, 1);
        const double r = std::fabs(a) < std::fabs(b) ? a
                         : std::fabs(a) > std::fabs(b) ? b
                                                       : std::min(a, b);
        retDouble(c, r);
        return true;
    });
    add("System.Math::CopySign/2", [](CallContext& c) {
        retDouble(c, std::copysign(argDouble(c, 0), argDouble(c, 1)));
        return true;
    });
    add("System.Math::BitIncrement/1", [](CallContext& c) {
        retDouble(c, std::nextafter(argDouble(c, 0),
                                    std::numeric_limits<double>::infinity()));
        return true;
    });
    add("System.Math::BitDecrement/1", [](CallContext& c) {
        retDouble(c, std::nextafter(argDouble(c, 0),
                                    -std::numeric_limits<double>::infinity()));
        return true;
    });

    // ---- System.Convert ------------------------------------------------
    add("System.Convert::ToDouble/1", [](CallContext& c) {
        double d = 0;
        valueToDouble(c.rt, argAt(c, 0), d);
        retDouble(c, d);
        return true;
    });
    add("System.Convert::ToDouble/2", [](CallContext& c) {
        double d = 0;
        valueToDouble(c.rt, argAt(c, 0), d);
        retDouble(c, d);
        return true;
    });
    add("System.Convert::ToSingle/1", [](CallContext& c) {
        double d = 0;
        valueToDouble(c.rt, argAt(c, 0), d);
        retSingle(c, (float)d);
        return true;
    });
    add("System.Convert::ToChar/1", [](CallContext& c) {
        const Value& v = argAt(c, 0);
        ClrType* t = nullptr;
        u64 bits = 0;
        if (!scalarOf(c.rt, v, t, bits)) { retInt(c, Elem::Char, 0); return true; }
        if (t && t->kind == TypeKind::String) {
            const std::u16string s = c.rt.readString(bits);
            retInt(c, Elem::Char, s.empty() ? 0 : (u16)s[0]);
            return true;
        }
        s64 iv = 0;
        valueToS64(c.rt, v, iv);
        retInt(c, Elem::Char, (u16)iv);
        return true;
    });
    add("System.Convert::ToChar/2", [](CallContext& c) {
        const Value& v = argAt(c, 0);
        ClrType* t = nullptr;
        u64 bits = 0;
        if (!scalarOf(c.rt, v, t, bits)) { retInt(c, Elem::Char, 0); return true; }
        if (t && t->kind == TypeKind::String) {
            const std::u16string s = c.rt.readString(bits);
            retInt(c, Elem::Char, s.empty() ? 0 : (u16)s[0]);
            return true;
        }
        s64 iv = 0;
        valueToS64(c.rt, v, iv);
        retInt(c, Elem::Char, (u16)iv);
        return true;
    });
    add("System.Convert::ToInt16/1", [](CallContext& c) {
        s64 v = 0;
        valueToS64(c.rt, argAt(c, 0), v);
        retInt(c, Elem::I2, (u64)(s64)(s16)v);
        return true;
    });
    add("System.Convert::ToUInt16/1", [](CallContext& c) {
        s64 v = 0;
        valueToS64(c.rt, argAt(c, 0), v);
        retInt(c, Elem::U2, (u64)(u16)v);
        return true;
    });
    add("System.Convert::ToSByte/1", [](CallContext& c) {
        s64 v = 0;
        valueToS64(c.rt, argAt(c, 0), v);
        retInt(c, Elem::I1, (u64)(s64)(s8)v);
        return true;
    });
    // ToInt64/ToUInt64 with two arguments is either (value, provider) or
    // (text, fromBase). A small base literal is unambiguous.
    const std::function<bool(CallContext&)> toWide = [](CallContext& c) {
        const Value& first = argAt(c, 0);
        const bool isText = first.type && first.type->kind == TypeKind::String;
        const s32 base = argS32(c, 1);
        const bool fromBase = isText && (base == 2 || base == 8 || base == 10 || base == 16) &&
                              argAt(c, 1).type && argAt(c, 1).type->isPrimitive;
        const bool wide = c.method && c.method->name == "ToUInt64";
        if (fromBase) {
            const std::string text = argUtf8(c, 0);
            s64 acc = 0;
            bool neg = false;
            size_t i = 0;
            while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) i++;
            if (i < text.size() && (text[i] == '-' || text[i] == '+')) {
                neg = text[i] == '-';
                i++;
            }
            bool ok = i < text.size();
            for (; i < text.size() && ok; i++) {
                const int d = hexDigit(text[i]);
                if (d < 0 || d >= base) { ok = false; break; }
                acc = acc * base + d;
            }
            if (!ok) acc = 0;
            if (neg) acc = -acc;
            if (wide) retInt(c, Elem::U8, (u64)acc);
            else retI64(c, acc);
            return true;
        }
        s64 v = 0;
        valueToS64(c.rt, argAt(c, 0), v);
        if (wide) retInt(c, Elem::U8, (u64)v);
        else retI64(c, v);
        return true;
    };
    add("System.Convert::ToInt64/2", toWide);
    add("System.Convert::ToUInt64/2", toWide);

    add("System.Convert::ToString/2", [](CallContext& c) {
        std::string spec;
        const Value& fmt = argAt(c, 1);
        if (fmt.type && fmt.type->kind == TypeKind::String) spec = argUtf8(c, 1);
        retUtf8(c, formatValueText(c.rt, argAt(c, 0), spec));
        return true;
    });
    add("System.Convert::ToBase64String/3", [](CallContext& c) {
        u64 length = 0;
        const std::vector<u8> bytes = byteArrayArg(c, 0, length);
        const s32 offset = argS32(c, 1);
        const s32 count = argS32(c, 2);
        if (offset < 0 || count < 0 || (u64)offset > length ||
            (u64)count > length - (u64)offset) {
            throwRange(c, "ToBase64String range");
            return true;
        }
        // byteArrayArg caps the read at kMaxArrayWalk, so clamp against the
        // bytes actually materialised rather than the declared array length.
        const size_t begin = std::min<size_t>((size_t)offset, bytes.size());
        const size_t end = std::min<size_t>(begin + (size_t)count, bytes.size());
        retUtf8(c, base64Encode(bytes.data() + begin, end - begin));
        return true;
    });
    add("System.Convert::ToHexString/1", [](CallContext& c) {
        u64 length = 0;
        const std::vector<u8> bytes = byteArrayArg(c, 0, length);
        std::string out;
        out.reserve(bytes.size() * 2);
        static const char* const digits = "0123456789ABCDEF";
        for (u8 b : bytes) {
            out += digits[(b >> 4) & 0xF];
            out += digits[b & 0xF];
        }
        retUtf8(c, out);
        return true;
    });
    add("System.Convert::FromHexString/1", [](CallContext& c) {
        const std::string text = argUtf8(c, 0);
        if (text.size() % 2 != 0) { throwFormat(c, "odd hex length"); return true; }
        std::vector<u8> bytes;
        bytes.reserve(text.size() / 2);
        for (size_t i = 0; i + 1 < text.size(); i += 2) {
            const int hi = hexDigit(text[i]);
            const int lo = hexDigit(text[i + 1]);
            if (hi < 0 || lo < 0) { throwFormat(c, "bad hex digit"); return true; }
            bytes.push_back((u8)((hi << 4) | lo));
        }
        retByteArray(c, bytes);
        return true;
    });
    add("System.Convert::ChangeType/2", [](CallContext& c) {
        ClrType* target = c.rt.typeFromObject(argU64(c, 1));
        if (!target) { c.ret = Value{0, c.rt.objectType(), false}; return true; }
        if (target->kind == TypeKind::String) {
            retUtf8(c, formatValueText(c.rt, argAt(c, 0), ""));
            return true;
        }
        u64 scalar = 0;
        ClrType* src = nullptr;
        scalarOf(c.rt, argAt(c, 0), src, scalar);
        (void)src;
        if (target->kind == TypeKind::R8) {
            double d = 0;
            valueToDouble(c.rt, argAt(c, 0), d);
            std::memcpy(&scalar, &d, 8);
        } else if (target->kind == TypeKind::R4) {
            double d = 0;
            valueToDouble(c.rt, argAt(c, 0), d);
            const float asFloat = (float)d;
            scalar = 0;
            std::memcpy(&scalar, &asFloat, 4);
        } else if (target->kind == TypeKind::Bool) {
            s64 v = 0;
            valueToS64(c.rt, argAt(c, 0), v);
            scalar = v != 0 ? 1 : 0;
        } else if (target->isPrimitive) {
            s64 v = 0;
            valueToS64(c.rt, argAt(c, 0), v);
            scalar = (u64)v;
            if (target->kind == TypeKind::U1) scalar = (u8)v;
            else if (target->kind == TypeKind::U2) scalar = (u16)v;
            else if (target->kind == TypeKind::U4) scalar = (u32)v;
            else if (target->kind == TypeKind::I1) scalar = (u64)(s64)(s8)v;
            else if (target->kind == TypeKind::I2) scalar = (u64)(s64)(s16)v;
            else if (target->kind == TypeKind::I4) scalar = (u64)(s64)(s32)v;
        }
        const u64 boxed = c.rt.boxValue(target, scalar);
        c.ret = Value{boxed, c.rt.objectType(), false};
        return true;
    });

    // ---- System.Guid ---------------------------------------------------
    add("System.Guid::Parse/1", [](CallContext& c) {
        u8 bytes[16] = {};
        if (!parseGuidText(argU16(c, 0), bytes)) {
            throwFormat(c, "bad Guid");
            return true;
        }
        const u64 p = retPayload(c, "System.Guid");
        if (p) c.rt.writeGuest(p, bytes, 16);
        return true;
    });
    add("System.Guid::TryParse/2", [](CallContext& c) {
        u8 bytes[16] = {};
        const bool ok = parseGuidText(argU16(c, 0), bytes);
        if (ok && argU64(c, 1)) c.rt.writeGuest(argU64(c, 1), bytes, 16);
        retBool(c, ok);
        return true;
    });
    add("System.Guid::Equals/1", [](CallContext& c) {
        u8 a[16] = {};
        u8 b[16] = {};
        c.rt.readGuest(selfPayload(c), a, 16);
        valueGuidBytes(c.rt, argAt(c, 0), b);
        retBool(c, std::memcmp(a, b, 16) == 0);
        return true;
    });
    add("System.Guid::Equals/2", [](CallContext& c) {
        u8 a[16] = {};
        u8 b[16] = {};
        valueGuidBytes(c.rt, argAt(c, 0), a);
        valueGuidBytes(c.rt, argAt(c, 1), b);
        retBool(c, std::memcmp(a, b, 16) == 0);
        return true;
    });
    add("System.Guid::CompareTo/1", [](CallContext& c) {
        u8 a[16] = {};
        u8 b[16] = {};
        c.rt.readGuest(selfPayload(c), a, 16);
        valueGuidBytes(c.rt, argAt(c, 0), b);
        // .NET orders by the first three fields (little-endian on the wire)
        // before the trailing bytes.
        const u32 a0 = (u32)a[0] | ((u32)a[1] << 8) | ((u32)a[2] << 16) | ((u32)a[3] << 24);
        const u32 b0 = (u32)b[0] | ((u32)b[1] << 8) | ((u32)b[2] << 16) | ((u32)b[3] << 24);
        int r = a0 < b0 ? -1 : a0 > b0 ? 1 : 0;
        if (!r) {
            const u32 a1 = (u32)a[4] | ((u32)a[5] << 8);
            const u32 b1 = (u32)b[4] | ((u32)b[5] << 8);
            r = a1 < b1 ? -1 : a1 > b1 ? 1 : 0;
        }
        if (!r) {
            const u32 a2 = (u32)a[6] | ((u32)a[7] << 8);
            const u32 b2 = (u32)b[6] | ((u32)b[7] << 8);
            r = a2 < b2 ? -1 : a2 > b2 ? 1 : 0;
        }
        for (size_t i = 8; i < 16 && !r; i++) r = a[i] < b[i] ? -1 : a[i] > b[i] ? 1 : 0;
        retI32(c, r);
        return true;
    });
    const std::function<bool(CallContext&)> guidCompare = [](CallContext& c) {
        u8 a[16] = {};
        u8 b[16] = {};
        valueGuidBytes(c.rt, argAt(c, 0), a);
        valueGuidBytes(c.rt, argAt(c, 1), b);
        const int r = std::memcmp(a, b, 16);
        const bool equal = r == 0;
        if (c.method && c.method->name == "op_Inequality") retBool(c, !equal);
        else retBool(c, equal);
        return true;
    };
    add("System.Guid::op_Equality/2", guidCompare);
    add("System.Guid::op_Inequality/2", guidCompare);

    // ---- System.DateTime -----------------------------------------------
    add("System.DateTime::.ctor/1", [](CallContext& c) {
        if (selfPayload(c)) c.rt.writeGuest<u64>(selfPayload(c), argU64(c, 0));
        retVoid(c);
        return true;
    });
    add("System.DateTime::.ctor/2", [](CallContext& c) {
        if (selfPayload(c)) c.rt.writeGuest<u64>(selfPayload(c), argU64(c, 0));
        retVoid(c);
        return true;
    });
    add("System.DateTime::.ctor/3", [](CallContext& c) {
        const s64 y = argS32(c, 0), mo = argS32(c, 1), d = argS32(c, 2);
        if (y < 1 || y > 9999 || mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo)) {
            throwRange(c, "DateTime parts");
            return true;
        }
        if (selfPayload(c))
            c.rt.writeGuest<u64>(selfPayload(c), ticksFromCivil(y, mo, d, 0, 0, 0, 0));
        retVoid(c);
        return true;
    });
    add("System.DateTime::.ctor/6", [](CallContext& c) {
        const s64 y = argS32(c, 0), mo = argS32(c, 1), d = argS32(c, 2);
        const s64 h = argS32(c, 3), mi = argS32(c, 4), s = argS32(c, 5);
        if (y < 1 || y > 9999 || mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo) ||
            h < 0 || h > 23 || mi < 0 || mi > 59 || s < 0 || s > 59) {
            throwRange(c, "DateTime parts");
            return true;
        }
        if (selfPayload(c))
            c.rt.writeGuest<u64>(selfPayload(c), ticksFromCivil(y, mo, d, h, mi, s, 0));
        retVoid(c);
        return true;
    });
    add("System.DateTime::.ctor/7", [](CallContext& c) {
        const s64 y = argS32(c, 0), mo = argS32(c, 1), d = argS32(c, 2);
        const s64 h = argS32(c, 3), mi = argS32(c, 4), s = argS32(c, 5), ms = argS32(c, 6);
        if (y < 1 || y > 9999 || mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo) ||
            h < 0 || h > 23 || mi < 0 || mi > 59 || s < 0 || s > 59 || ms < 0 || ms > 999) {
            throwRange(c, "DateTime parts");
            return true;
        }
        if (selfPayload(c))
            c.rt.writeGuest<u64>(selfPayload(c), ticksFromCivil(y, mo, d, h, mi, s, ms));
        retVoid(c);
        return true;
    });

    add("System.DateTime::get_Today/0", [](CallContext& c) {
        retDateTime(c, nowTicks(c) / (u64)kTicksPerDay * (u64)kTicksPerDay);
        return true;
    });
    const std::function<bool(CallContext&)> dateField = [](CallContext& c) {
        const Civil v = civilFromTicks(selfTicks(c));
        const std::string name = c.method ? c.method->name : std::string();
        if (name == "get_Year") retI32(c, (s32)v.year);
        else if (name == "get_Month") retI32(c, (s32)v.month);
        else if (name == "get_Day") retI32(c, (s32)v.day);
        else if (name == "get_Hour") retI32(c, (s32)v.hour);
        else if (name == "get_Minute") retI32(c, (s32)v.minute);
        else if (name == "get_Second") retI32(c, (s32)v.second);
        else if (name == "get_Millisecond") retI32(c, (s32)(v.fraction / kTicksPerMillisecond));
        else if (name == "get_DayOfWeek") retI32(c, (s32)v.dayOfWeek);
        else if (name == "get_DayOfYear") retI32(c, (s32)v.dayOfYear);
        else retI32(c, 0);
        return true;
    };
    add("System.DateTime::get_Year/0", dateField);
    add("System.DateTime::get_Month/0", dateField);
    add("System.DateTime::get_Day/0", dateField);
    add("System.DateTime::get_Hour/0", dateField);
    add("System.DateTime::get_Minute/0", dateField);
    add("System.DateTime::get_Second/0", dateField);
    add("System.DateTime::get_Millisecond/0", dateField);
    add("System.DateTime::get_DayOfWeek/0", dateField);
    add("System.DateTime::get_DayOfYear/0", dateField);

    add("System.DateTime::get_Date/0", [](CallContext& c) {
        retDateTime(c, selfTicks(c) / (u64)kTicksPerDay * (u64)kTicksPerDay);
        return true;
    });
    add("System.DateTime::get_TimeOfDay/0", [](CallContext& c) {
        retTimeSpan(c, (s64)(selfTicks(c) % (u64)kTicksPerDay));
        return true;
    });

    const std::function<bool(CallContext&)> dateAdd = [](CallContext& c) {
        const u64 ticks = selfTicks(c);
        const std::string name = c.method ? c.method->name : std::string();
        if (name == "AddTicks") {
            retDateTime(c, ticks + (u64)argSigned(c, 0));
            return true;
        }
        if (name == "AddDays" || name == "AddHours" || name == "AddMinutes") {
            const double amount = argDouble(c, 0);
            const double perUnit = name == "AddDays" ? (double)kTicksPerDay
                                  : name == "AddHours" ? (double)kTicksPerHour
                                                       : (double)kTicksPerMinute;
            const s64 delta = (s64)std::llround(amount * perUnit);
            retDateTime(c, ticks + (u64)delta);
            return true;
        }
        const Civil civ = civilFromTicks(ticks);
        if (name == "AddYears") {
            const s64 years = argS32(c, 0);
            s64 y = civ.year + years;
            if (y < 1) y = 1;
            if (y > 9999) y = 9999;
            const s64 d = std::min(civ.day, daysInMonth(y, civ.month));
            retDateTime(c, ticksFromCivil(y, civ.month, d, civ.hour, civ.minute, civ.second,
                                          civ.fraction / kTicksPerMillisecond));
            return true;
        }
        // AddMonths
        const s64 months = argS32(c, 0);
        s64 total = civ.year * 12 + (civ.month - 1) + months;
        s64 y = total / 12;
        s64 m = total % 12;
        if (m < 0) { m += 12; y -= 1; }
        m += 1;
        if (y < 1) y = 1;
        if (y > 9999) y = 9999;
        const s64 d = std::min(civ.day, daysInMonth(y, m));
        retDateTime(c, ticksFromCivil(y, m, d, civ.hour, civ.minute, civ.second,
                                      civ.fraction / kTicksPerMillisecond));
        return true;
    };
    add("System.DateTime::AddDays/1", dateAdd);
    add("System.DateTime::AddHours/1", dateAdd);
    add("System.DateTime::AddMinutes/1", dateAdd);
    add("System.DateTime::AddMonths/1", dateAdd);
    add("System.DateTime::AddYears/1", dateAdd);
    add("System.DateTime::AddTicks/1", dateAdd);

    add("System.DateTime::Subtract/1", [](CallContext& c) {
        const u64 self = selfTicks(c);
        u64 other = 0;
        valueTicks(c.rt, argAt(c, 0), other);
        if (argIsTimeSpan(c, 0)) {
            retDateTime(c, self - other);
            return true;
        }
        retTimeSpan(c, (s64)(self - other));
        return true;
    });

    add("System.DateTime::Equals/1", [](CallContext& c) {
        u64 other = 0;
        valueTicks(c.rt, argAt(c, 0), other);
        retBool(c, selfTicks(c) == other);
        return true;
    });
    add("System.DateTime::CompareTo/1", [](CallContext& c) {
        u64 other = 0;
        valueTicks(c.rt, argAt(c, 0), other);
        const u64 self = selfTicks(c);
        retI32(c, self < other ? -1 : self > other ? 1 : 0);
        return true;
    });

    const std::function<bool(CallContext&)> dateCompare = [](CallContext& c) {
        u64 a = 0;
        u64 b = 0;
        valueTicks(c.rt, argAt(c, 0), a);
        valueTicks(c.rt, argAt(c, 1), b);
        const std::string name = c.method ? c.method->name : std::string();
        if (name == "op_Equality") retBool(c, a == b);
        else if (name == "op_Inequality") retBool(c, a != b);
        else if (name == "op_LessThan") retBool(c, a < b);
        else if (name == "op_LessThanOrEqual") retBool(c, a <= b);
        else if (name == "op_GreaterThan") retBool(c, a > b);
        else retBool(c, a >= b);
        return true;
    };
    add("System.DateTime::op_Equality/2", dateCompare);
    add("System.DateTime::op_Inequality/2", dateCompare);
    add("System.DateTime::op_LessThan/2", dateCompare);
    add("System.DateTime::op_LessThanOrEqual/2", dateCompare);
    add("System.DateTime::op_GreaterThan/2", dateCompare);
    add("System.DateTime::op_GreaterThanOrEqual/2", dateCompare);

    // ---- System.TimeSpan -----------------------------------------------
    add("System.TimeSpan::.ctor/1", [](CallContext& c) {
        if (selfPayload(c)) c.rt.writeGuest<u64>(selfPayload(c), argU64(c, 0));
        retVoid(c);
        return true;
    });
    add("System.TimeSpan::.ctor/3", [](CallContext& c) {
        const s64 h = argS32(c, 0), m = argS32(c, 1), s = argS32(c, 2);
        if (selfPayload(c))
            c.rt.writeGuest<u64>(selfPayload(c),
                                 (u64)(h * kTicksPerHour + m * kTicksPerMinute +
                                       s * kTicksPerSecond));
        retVoid(c);
        return true;
    });
    add("System.TimeSpan::.ctor/4", [](CallContext& c) {
        const s64 d = argS32(c, 0), h = argS32(c, 1), m = argS32(c, 2), s = argS32(c, 3);
        if (selfPayload(c))
            c.rt.writeGuest<u64>(selfPayload(c),
                                 (u64)(d * kTicksPerDay + h * kTicksPerHour +
                                       m * kTicksPerMinute + s * kTicksPerSecond));
        retVoid(c);
        return true;
    });
    add("System.TimeSpan::.ctor/5", [](CallContext& c) {
        const s64 d = argS32(c, 0), h = argS32(c, 1), m = argS32(c, 2), s = argS32(c, 3);
        const s64 ms = argS32(c, 4);
        if (selfPayload(c))
            c.rt.writeGuest<u64>(selfPayload(c),
                                 (u64)(d * kTicksPerDay + h * kTicksPerHour +
                                       m * kTicksPerMinute + s * kTicksPerSecond +
                                       ms * kTicksPerMillisecond));
        retVoid(c);
        return true;
    });

    add("System.TimeSpan::get_TotalSeconds/0", [](CallContext& c) {
        retDouble(c, (double)(s64)selfTicks(c) / (double)kTicksPerSecond);
        return true;
    });
    add("System.TimeSpan::get_TotalMinutes/0", [](CallContext& c) {
        retDouble(c, (double)(s64)selfTicks(c) / (double)kTicksPerMinute);
        return true;
    });
    add("System.TimeSpan::get_TotalHours/0", [](CallContext& c) {
        retDouble(c, (double)(s64)selfTicks(c) / (double)kTicksPerHour);
        return true;
    });
    add("System.TimeSpan::get_TotalDays/0", [](CallContext& c) {
        retDouble(c, (double)(s64)selfTicks(c) / (double)kTicksPerDay);
        return true;
    });

    const std::function<bool(CallContext&)> spanField = [](CallContext& c) {
        const s64 ticks = (s64)selfTicks(c);
        const s64 mag = ticks < 0 ? -ticks : ticks;
        const s64 days = mag / kTicksPerDay;
        const s64 hours = (mag % kTicksPerDay) / kTicksPerHour;
        const s64 minutes = (mag % kTicksPerHour) / kTicksPerMinute;
        const s64 seconds = (mag % kTicksPerMinute) / kTicksPerSecond;
        const s64 millis = (mag % kTicksPerSecond) / kTicksPerMillisecond;
        const std::string name = c.method ? c.method->name : std::string();
        if (name == "get_Days") retI32(c, (s32)days);
        else if (name == "get_Hours") retI32(c, (s32)hours);
        else if (name == "get_Minutes") retI32(c, (s32)minutes);
        else if (name == "get_Seconds") retI32(c, (s32)seconds);
        else retI32(c, (s32)millis);
        return true;
    };
    add("System.TimeSpan::get_Days/0", spanField);
    add("System.TimeSpan::get_Hours/0", spanField);
    add("System.TimeSpan::get_Minutes/0", spanField);
    add("System.TimeSpan::get_Seconds/0", spanField);
    add("System.TimeSpan::get_Milliseconds/0", spanField);

    add("System.TimeSpan::ToString/0", [](CallContext& c) {
        retUtf8(c, formatTimeSpanText((s64)selfTicks(c)));
        return true;
    });
    add("System.TimeSpan::ToString/1", [](CallContext& c) {
        retUtf8(c, formatTimeSpanText((s64)selfTicks(c)));
        return true;
    });

    const std::function<bool(CallContext&)> spanFrom = [](CallContext& c) {
        const double amount = argDouble(c, 0);
        const std::string name = c.method ? c.method->name : std::string();
        double perUnit = (double)kTicksPerMillisecond;
        if (name == "FromTicks") {
            retTimeSpan(c, argSigned(c, 0));
            return true;
        }
        if (name == "FromSeconds") perUnit = (double)kTicksPerSecond;
        else if (name == "FromMinutes") perUnit = (double)kTicksPerMinute;
        else if (name == "FromHours") perUnit = (double)kTicksPerHour;
        else if (name == "FromDays") perUnit = (double)kTicksPerDay;
        retTimeSpan(c, (s64)std::llround(amount * perUnit));
        return true;
    };
    add("System.TimeSpan::FromTicks/1", spanFrom);
    add("System.TimeSpan::FromSeconds/1", spanFrom);
    add("System.TimeSpan::FromMinutes/1", spanFrom);
    add("System.TimeSpan::FromHours/1", spanFrom);
    add("System.TimeSpan::FromDays/1", spanFrom);

    add("System.TimeSpan::Add/1", [](CallContext& c) {
        u64 other = 0;
        valueTicks(c.rt, argAt(c, 0), other);
        retTimeSpan(c, (s64)(selfTicks(c) + other));
        return true;
    });
    add("System.TimeSpan::Subtract/1", [](CallContext& c) {
        u64 other = 0;
        valueTicks(c.rt, argAt(c, 0), other);
        retTimeSpan(c, (s64)(selfTicks(c) - other));
        return true;
    });
    add("System.TimeSpan::Negate/0", [](CallContext& c) {
        retTimeSpan(c, (s64)(0 - selfTicks(c)));
        return true;
    });
    add("System.TimeSpan::Equals/1", [](CallContext& c) {
        u64 other = 0;
        valueTicks(c.rt, argAt(c, 0), other);
        retBool(c, selfTicks(c) == other);
        return true;
    });
    add("System.TimeSpan::CompareTo/1", [](CallContext& c) {
        u64 other = 0;
        valueTicks(c.rt, argAt(c, 0), other);
        const u64 self = selfTicks(c);
        retI32(c, self < other ? -1 : self > other ? 1 : 0);
        return true;
    });

    const std::function<bool(CallContext&)> spanCompare = [](CallContext& c) {
        u64 a = 0;
        u64 b = 0;
        valueTicks(c.rt, argAt(c, 0), a);
        valueTicks(c.rt, argAt(c, 1), b);
        const std::string name = c.method ? c.method->name : std::string();
        if (name == "op_Equality") retBool(c, a == b);
        else if (name == "op_Inequality") retBool(c, a != b);
        else if (name == "op_Addition") retTimeSpan(c, (s64)(a + b));
        else if (name == "op_Subtraction") retTimeSpan(c, (s64)(a - b));
        else if (name == "op_LessThan") retBool(c, a < b);
        else if (name == "op_LessThanOrEqual") retBool(c, a <= b);
        else if (name == "op_GreaterThan") retBool(c, a > b);
        else retBool(c, a >= b);
        return true;
    };
    add("System.TimeSpan::op_Equality/2", spanCompare);
    add("System.TimeSpan::op_Inequality/2", spanCompare);
    add("System.TimeSpan::op_Addition/2", spanCompare);
    add("System.TimeSpan::op_Subtraction/2", spanCompare);
    add("System.TimeSpan::op_LessThan/2", spanCompare);
    add("System.TimeSpan::op_LessThanOrEqual/2", spanCompare);
    add("System.TimeSpan::op_GreaterThan/2", spanCompare);
    add("System.TimeSpan::op_GreaterThanOrEqual/2", spanCompare);

    // ---- DateTime arithmetic -------------------------------------------
    add("System.DateTime::Add/1", [](CallContext& c) {
        u64 span = 0;
        valueTicks(c.rt, argAt(c, 0), span);
        retDateTime(c, selfTicks(c) + span);
        return true;
    });

    const std::function<bool(CallContext&)> dateArith = [](CallContext& c) {
        u64 a = 0;
        u64 b = 0;
        valueTicks(c.rt, argAt(c, 0), a);
        valueTicks(c.rt, argAt(c, 1), b);
        const bool spanRight = argIsTimeSpan(c, 1);
        const std::string name = c.method ? c.method->name : std::string();
        if (name == "op_Subtraction") {
            if (spanRight) retDateTime(c, a - b);
            else retTimeSpan(c, (s64)(a - b));
            return true;
        }
        // op_Addition: DateTime + TimeSpan. Both operands are tick counts, so
        // the unsigned sum is the result whichever side carries the span.
        retDateTime(c, a + b);
        return true;
    };
    add("System.DateTime::op_Subtraction/2", dateArith);
    add("System.DateTime::op_Addition/2", dateArith);

    // ---- Re-registered bcl.cpp keys ------------------------------------
    // installTextShims runs after the monolithic block, so these replace the
    // older shims: the double-taking Math members used to read the IEEE bit
    // pattern as an integer, DateTime.ToString used a calendar shifted by
    // 719162 days, String.Format dropped N/F, StringBuilder(string) lost its
    // seed text, and Guid(byte[]) rejected the string constructor.
    add("System.Math::Sqrt/1", [](CallContext& c) {
        retDouble(c, std::sqrt(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Floor/1", [](CallContext& c) {
        retDouble(c, std::floor(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Ceiling/1", [](CallContext& c) {
        retDouble(c, std::ceil(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Round/1", [](CallContext& c) {
        retDouble(c, roundHalfEven(argDouble(c, 0)));
        return true;
    });
    add("System.Math::Pow/2", [](CallContext& c) {
        retDouble(c, std::pow(argDouble(c, 0), argDouble(c, 1)));
        return true;
    });

    const std::function<bool(CallContext&)> dateToString = [](CallContext& c) {
        const std::string format = c.args.empty() ? std::string() : argUtf8(c, 0);
        retUtf8(c, formatDateTimeText(selfTicks(c), format));
        return true;
    };
    add("System.DateTime::ToString/0", dateToString);
    add("System.DateTime::ToString/1", dateToString);

    const std::function<bool(CallContext&)> dateNow = [](CallContext& c) {
        retDateTime(c, nowTicks(c));
        return true;
    };
    add("System.DateTime::get_Now/0", dateNow);
    add("System.DateTime::get_UtcNow/0", dateNow);

    add("System.String::Format/2", [](CallContext& c) {
        std::vector<Value> list;
        appendFormatArgs(c, argAt(c, 1), list);
        retUtf8(c, formatComposite(c.rt, argUtf8(c, 0), list));
        return true;
    });
    add("System.String::Format/3", [](CallContext& c) {
        std::vector<Value> list{argAt(c, 1), argAt(c, 2)};
        retUtf8(c, formatComposite(c.rt, argUtf8(c, 0), list));
        return true;
    });
    add("System.String::Format/4", [](CallContext& c) {
        std::vector<Value> list{argAt(c, 1), argAt(c, 2), argAt(c, 3)};
        retUtf8(c, formatComposite(c.rt, argUtf8(c, 0), list));
        return true;
    });
    add("System.Text.StringBuilder::AppendFormat/2", [](CallContext& c) {
        std::u16string& t = c.rt.builders[c.self].text;
        std::vector<Value> list;
        appendFormatArgs(c, argAt(c, 1), list);
        t += utf8ToUtf16(formatComposite(c.rt, argUtf8(c, 0), list));
        retObj(c, c.self, c.owner);
        return true;
    });
    add("System.Text.StringBuilder::.ctor/1", [](CallContext& c) {
        Runtime::StringBuilderState& st = c.rt.builders[c.self];
        const Value& first = argAt(c, 0);
        if (first.type && first.type->kind == TypeKind::String) st.text = c.rt.readString(first.bits);
        else st.text.clear();  // int capacity: no seed text
        retVoid(c);
        return true;
    });
    add("System.Guid::.ctor/1", [](CallContext& c) {
        const Value& first = argAt(c, 0);
        u8 bytes[16] = {};
        if (first.type && first.type->kind == TypeKind::String) {
            if (!parseGuidText(argU16(c, 0), bytes)) {
                throwFormat(c, "bad Guid");
                return true;
            }
        } else {
            u64 len = 0;
            ClrType* elem = nullptr;
            u32 esize = 0;
            if (readArray(c.rt, first.bits, len, elem, esize) && len >= 16)
                c.rt.readGuest(first.bits + 24, bytes, 16);
        }
        if (selfPayload(c)) c.rt.writeGuest(selfPayload(c), bytes, 16);
        retVoid(c);
        return true;
    });
}

} // namespace emu::clr
