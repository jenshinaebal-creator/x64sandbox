#include "clr/runtime.h"

#include "clr/text.h"
#include "runtime/machine.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <cwctype>

namespace emu::clr {

namespace {

ClrType* ownerOf(CallContext& c) { return c.method ? c.method->owner : nullptr; }
Value& argAt(CallContext& c, size_t i) { return c.args[i]; }
bool argsAtLeast(CallContext& c, size_t n) { return c.args.size() >= n; }

u64 arena(Runtime& rt, u32 size, u32 align = 8)
{
    if (size == 0) size = 8;
    return rt.frameAlloc(rt.frame(), size, align);
}

u64 selfPayload(CallContext& c)
{
    if (!c.self) return 0;
    if (c.selfBoxed) return c.self + 8;
    return c.self;
}

u64 selfScalar(CallContext& c)
{
    ClrType* t = ownerOf(c);
    if (!t || !t->isValueType) return c.self;
    u64 p = selfPayload(c);
    u64 v = 0;
    const u32 size = t->size ? std::min<u32>(t->size, 8) : 8;
    if (!c.rt.readGuest(p, &v, size)) return 0;
    switch (t->kind) {
    case TypeKind::I1: return (u64)(s64)(s8)v;
    case TypeKind::I2: return (u64)(s64)(s16)v;
    case TypeKind::I4: return (u64)(s64)(s32)v;
    case TypeKind::U1: case TypeKind::Bool: return v & 0xFF;
    case TypeKind::U2: case TypeKind::Char: return v & 0xFFFF;
    case TypeKind::U4: return v & 0xFFFFFFFFull;
    default: return v;
    }
}


std::string argUtf8(CallContext& c, size_t i)
{
    return utf16ToUtf8(c.rt.readString(argAt(c, i).bits));
}

std::u16string argU16(CallContext& c, size_t i)
{
    return c.rt.readString(argAt(c, i).bits);
}

u64 argU64(CallContext& c, size_t i) { return argAt(c, i).bits; }
s32 argS32(CallContext& c, size_t i) { return (s32)argAt(c, i).bits; }
bool argBool(CallContext& c, size_t i) { return argAt(c, i).bits != 0; }

void retVoid(CallContext& c) { c.ret = Value{}; }
void retInt(CallContext& c, Elem e, u64 v) { c.ret = Value{v, c.rt.primitiveType(e)}; }
void retBool(CallContext& c, bool v) { retInt(c, Elem::Bool, v ? 1 : 0); }
void retU32(CallContext& c, u32 v) { retInt(c, Elem::U4, v); }
void retI32(CallContext& c, s32 v) { retInt(c, Elem::I4, (u64)(s64)v); }
void retI64(CallContext& c, s64 v) { retInt(c, Elem::I8, (u64)v); }
void retStr(CallContext& c, const std::u16string& s)
{
    const u64 a = c.rt.allocString(s);
    c.ret = Value{a, c.rt.stringType(), false};
}
void retUtf8(CallContext& c, const std::string& s) { retStr(c, utf8ToUtf16(s)); }
void retNullStr(CallContext& c) { c.ret = Value{0, c.rt.stringType(), false}; }
void retObj(CallContext& c, u64 obj, ClrType* t) { c.ret = Value{obj, t, false}; }

u64 retPayload(CallContext& c, ClrType* t)
{
    if (!t) return 0;
    c.rt.ensureLayout(t);
    const u32 size = t->size ? t->size : 8;
    const u64 p = arena(c.rt, size, 8);
    if (p) {
        std::vector<u8> zero(size, 0);
        c.rt.writeGuest(p, zero.data(), size);
    }
    c.ret = Value{p, t, false};
    return p;
}

std::string formatNumber(Runtime& rt, const Value& v);
std::string toStringValue(Runtime& rt, const Value& v);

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

u64 makeByteArray(Runtime& rt, const std::vector<u8>& bytes)
{
    ClrType* b = rt.primitiveType(Elem::U1);
    const u64 arr = rt.allocArray(b, (u32)bytes.size());
    if (arr && !bytes.empty()) rt.writeGuest(arr + 24, bytes.data(), bytes.size());
    return arr;
}

Value arrayGet(Runtime& rt, u64 arr, u64 index)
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

bool arraySet(Runtime& rt, u64 arr, u64 index, const Value& v)
{
    u64 len = 0;
    ClrType* elem = nullptr;
    u32 esize = 0;
    if (!readArray(rt, arr, len, elem, esize) || index >= len) return false;
    return rt.writeMemoryValue(rt.frame(), elem ? elem : rt.objectType(),
                               arr + 24 + index * esize, v);
}

bool stringEquals(Runtime& rt, u64 a, u64 b)
{
    if (a == b) return true;
    if (!a || !b) return false;
    return rt.readString(a) == rt.readString(b);
}

bool valueEquals(Runtime& rt, const Value& a, const Value& b)
{
    if (a.bits == b.bits) return true;
    if (!a.bits || !b.bits) return false;
    ClrType* at = a.type ? a.type : rt.runtimeTypeOf(a.bits);
    ClrType* bt = b.type ? b.type : rt.runtimeTypeOf(b.bits);
    if (at && at->kind == TypeKind::String) return stringEquals(rt, a.bits, b.bits);
    if (bt && bt->kind == TypeKind::String) return stringEquals(rt, a.bits, b.bits);
    if (at && bt && at->isPrimitive && bt->isPrimitive) {
        if (at->id != bt->id) return false;
        switch (at->kind) {
        case TypeKind::Bool: return (a.bits != 0) == (b.bits != 0);
        case TypeKind::R4: {
            float x = 0, y = 0;
            u32 xb = (u32)a.bits, yb = (u32)b.bits;
            std::memcpy(&x, &xb, 4); std::memcpy(&y, &yb, 4);
            return x == y;
        }
        case TypeKind::R8: {
            double x = 0, y = 0;
            std::memcpy(&x, &a.bits, 8); std::memcpy(&y, &b.bits, 8);
            return x == y;
        }
        default: return a.bits == b.bits;
        }
    }
    if (at && at->isValueType && bt && bt->isValueType && at->id == bt->id) {
        std::vector<u8> x(at->size ? at->size : 8), y(at->size ? at->size : 8);
        if (!rt.readGuest(a.bits, x.data(), x.size())) return false;
        if (!rt.readGuest(b.bits, y.data(), y.size())) return false;
        return x == y;
    }
    return false;
}

std::u16string formatDateTimeValue(u64 ticks, const std::string& format)
{
    const s64 ticksPerSecond = 10000000LL;
    const s64 ticksPerDay = 86400LL * ticksPerSecond;
    s64 days = (s64)(ticks / (u64)ticksPerDay);
    s64 rem = (s64)(ticks % (u64)ticksPerDay);
    s64 hour = rem / (3600 * ticksPerSecond);
    rem %= 3600 * ticksPerSecond;
    s64 minute = rem / (60 * ticksPerSecond);
    rem %= 60 * ticksPerSecond;
    s64 second = rem / ticksPerSecond;
    s64 fraction = rem % ticksPerSecond;
    // Howard Hinnant's civil_from_days, offset for the .NET epoch (0001-01-01).
    s64 z = days + 719162;
    z += 719468;
    const s64 era = (z >= 0 ? z : z - 146096) / 146097;
    const u64 doe = (u64)(z - era * 146097);
    const u64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    s64 y = (s64)yoe + era * 400;
    const u64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const u64 mp = (5 * doy + 2) / 153;
    const u64 d = doy - (153 * mp + 2) / 5 + 1;
    const u64 m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) y++;
    std::string f = format.empty() ? "MM/dd/yyyy HH:mm:ss" : format;
    std::string out;
    auto pad = [](s64 v, int n) {
        std::string s = std::to_string(v);
        while ((int)s.size() < n) s = "0" + s;
        return s;
    };
    for (size_t i = 0; i < f.size();) {
        auto match = [&](const char* tok) {
            const size_t n = std::strlen(tok);
            if (f.compare(i, n, tok) == 0) { i += n; return true; }
            return false;
        };
        if (match("yyyy")) out += pad(y, 4);
        else if (match("yy")) out += pad(y % 100, 2);
        else if (match("MM")) out += pad((s64)m, 2);
        else if (match("dd")) out += pad((s64)d, 2);
        else if (match("HH")) out += pad(hour, 2);
        else if (match("mm")) out += pad(minute, 2);
        else if (match("ss")) out += pad(second, 2);
        else if (match("fffffff")) out += pad(fraction / 10, 7);
        else if (match("ffffff")) out += pad(fraction / 100, 6);
        else if (match("fffff")) out += pad(fraction / 1000, 5);
        else if (match("ffff")) out += pad(fraction / 10000, 4);
        else if (match("fff")) out += pad(fraction / 100000, 3);
        else if (match("ff")) out += pad(fraction / 1000000, 2);
        else if (match("f")) out += pad(fraction / 10000000, 1);
        else out += f[i++];
    }
    return utf8ToUtf16(out);
}

std::u16string formatGuidValue(Runtime& rt, u64 payload, const std::string& format)
{
    u8 b[16] = {};
    rt.readGuest(payload, b, 16);
    char buf[64];
    std::snprintf(buf, sizeof(buf),
                  "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10],
                  b[11], b[12], b[13], b[14], b[15]);
    std::string s = buf;
    if (format == "N") {
        s.erase(std::remove(s.begin(), s.end(), '-'), s.end());
    } else if (format == "B") {
        s = "{" + s + "}";
    } else if (format == "P") {
        s = "(" + s + ")";
    }
    return utf8ToUtf16(s);
}

std::string formatNumber(Runtime&, const Value& v)
{
    if (!v.type) return hex(v.bits);
    switch (v.type->kind) {
    case TypeKind::Bool: return v.bits ? "True" : "False";
    case TypeKind::Char: {
        char16_t c = (char16_t)v.bits;
        return utf16ToUtf8(std::u16string(1, c));
    }
    case TypeKind::I1: return std::to_string((s32)(s8)v.bits);
    case TypeKind::U1: return std::to_string((u32)(u8)v.bits);
    case TypeKind::I2: return std::to_string((s32)(s16)v.bits);
    case TypeKind::U2: return std::to_string((u32)(u16)v.bits);
    case TypeKind::I4: return std::to_string((s32)v.bits);
    case TypeKind::U4: return std::to_string((u32)v.bits);
    case TypeKind::I8: return std::to_string((s64)v.bits);
    case TypeKind::U8: return std::to_string(v.bits);
    case TypeKind::R4: {
        float f = 0;
        u32 bits = (u32)v.bits;
        std::memcpy(&f, &bits, 4);
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%.9g", (double)f);
        return buf;
    }
    case TypeKind::R8: {
        double d = 0;
        std::memcpy(&d, &v.bits, 8);
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%.17g", d);
        return buf;
    }
    case TypeKind::IntPtr: case TypeKind::UIntPtr: return std::to_string(v.bits);
    default: return hex(v.bits);
    }
}

std::string toStringValue(Runtime& rt, const Value& v)
{
    if (!v.bits && (!v.type || !v.type->isValueType)) return "";
    ClrType* type = v.type ? v.type : rt.runtimeTypeOf(v.bits);
    if (type && type->kind == TypeKind::String) return utf16ToUtf8(rt.readString(v.bits));
    if (type && type->isPrimitive) {
        Value raw = v;
        if (v.boxed) {
            u64 payload = v.bits + 8;
            u64 bits = 0;
            rt.readGuest(payload, &bits, type->size ? type->size : 8);
            raw.bits = bits;
            raw.boxed = false;
        } else if (v.address) {
            u64 bits = 0;
            rt.readGuest(v.bits, &bits, type->size ? type->size : 8);
            raw.bits = bits;
        }
        if (type->kind == TypeKind::Bool) return raw.bits ? "True" : "False";
        return formatNumber(rt, raw);
    }
    if (type && type->builtinKind == Builtin::DateTime) {
        u64 p = v.boxed ? v.bits + 8 : v.bits;
        u64 ticks = 0;
        rt.readGuest(p, &ticks, 8);
        return utf16ToUtf8(formatDateTimeValue(ticks, "MM/dd/yyyy HH:mm:ss"));
    }
    if (type && type->builtinKind == Builtin::Guid) {
        u64 p = v.boxed ? v.bits + 8 : v.bits;
        return utf16ToUtf8(formatGuidValue(rt, p, "D"));
    }
    if (type && type->isValueType && !v.boxed) {
        const u64 boxed = rt.boxValue(type, v.bits);
        if (boxed) {
            Value bv{boxed, type, false};
            bv.boxed = true;
            return toStringValue(rt, bv);
        }
    }
    const u64 obj = v.bits;
    if (!obj) return "";
    ClrType* rtType = rt.runtimeTypeOf(obj);
    if (!rtType) return "?";
    if (rtType->kind == TypeKind::String) return utf16ToUtf8(rt.readString(obj));
    if (rtType->isValueType && rtType->isPrimitive) {
        Value raw{0, rtType, false};
        rt.readGuest(obj + 8, &raw.bits, rtType->size ? rtType->size : 8);
        return formatNumber(rt, raw);
    }
    if (rtType->builtinKind == Builtin::DateTime) {
        u64 ticks = 0;
        rt.readGuest(obj + 8, &ticks, 8);
        return utf16ToUtf8(formatDateTimeValue(ticks, "MM/dd/yyyy HH:mm:ss"));
    }
    if (rtType->builtinKind == Builtin::Guid)
        return utf16ToUtf8(formatGuidValue(rt, obj + 8, "D"));
    MethodDesc* m = rt.findMethodByName(rtType, "ToString", 0, false);
    if (m && m->owner != rt.objectType()) {
        Value out;
        if (rt.invokeManagedSync(m, obj, {}, out) && out.bits)
            return utf16ToUtf8(rt.readString(out.bits));
    }
    return rtType->displayName();
}

std::string formatWith(Runtime& rt, const std::string& fmt, const std::vector<Value>& args)
{
    std::string out;
    for (size_t i = 0; i < fmt.size();) {
        if (fmt[i] == '{') {
            if (i + 1 < fmt.size() && fmt[i + 1] == '{') { out += '{'; i += 2; continue; }
            size_t close = fmt.find('}', i + 1);
            if (close == std::string::npos) { out += fmt.substr(i); break; }
            std::string spec = fmt.substr(i + 1, close - i - 1);
            size_t colon = spec.find(':');
            std::string indexPart = colon == std::string::npos ? spec : spec.substr(0, colon);
            std::string formatPart = colon == std::string::npos ? "" : spec.substr(colon + 1);
            size_t comma = indexPart.find(',');
            int align = 0;
            if (comma != std::string::npos) {
                align = std::atoi(indexPart.substr(comma + 1).c_str());
                indexPart = indexPart.substr(0, comma);
            }
            const int idx = std::atoi(indexPart.c_str());
            std::string text;
            if (idx >= 0 && (size_t)idx < args.size()) {
                text = toStringValue(rt, args[(size_t)idx]);
                const Value& v = args[(size_t)idx];
                ClrType* t = v.type ? v.type : (v.bits ? rt.runtimeTypeOf(v.bits) : nullptr);
                const bool integral = t && (t->kind == TypeKind::I4 || t->kind == TypeKind::U4 ||
                                            t->kind == TypeKind::I8 || t->kind == TypeKind::U8 ||
                                            t->kind == TypeKind::I2 || t->kind == TypeKind::U2);
                if (integral && !formatPart.empty()) {
                    u64 raw = v.bits;
                    if (v.boxed) {
                        ClrType* bt = rt.runtimeTypeOf(v.bits);
                        rt.readGuest(v.bits + 8, &raw,
                                     bt && bt->size && bt->size < 8 ? bt->size : 8);
                    }
                    if (formatPart[0] == 'X' || formatPart[0] == 'x') {
                        char buf[64];
                        std::snprintf(buf, sizeof(buf), formatPart[0] == 'X' ? "%llX" : "%llx",
                                      (unsigned long long)raw);
                        text = buf;
                    } else if (formatPart[0] == 'D' || formatPart[0] == 'd') {
                        text = std::to_string((s64)raw);
                    }
                }
                if (align > 0 && (int)text.size() < align) text.append(align - text.size(), ' ');
                if (align < 0 && (int)text.size() < -align) text.insert(0, -align - text.size(), ' ');
            }
            out += text;
            i = close + 1;
        } else if (fmt[i] == '}' && i + 1 < fmt.size() && fmt[i + 1] == '}') {
            out += '}';
            i += 2;
        } else {
            out += fmt[i++];
        }
    }
    return out;
}


std::string baseName(const std::string& path)
{
    const size_t pos = path.find_last_of("/\\");
    return pos == std::string::npos ? path : path.substr(pos + 1);
}

std::string normPath(Runtime& rt, const std::string& p)
{
    return rt.machine().env().normalizePath(p);
}

void flushFile(Runtime& rt, Runtime::FileStreamState& st)
{
    if (st.closed) return;
    if (st.canWrite) rt.machine().env().writeFile(st.path, st.data);
    st.dirty = false;
}

Runtime::FileStreamState* fileStream(CallContext& c)
{
    auto it = c.rt.fileStreams.find(c.self);
    return it == c.rt.fileStreams.end() ? nullptr : &it->second;
}

Runtime::MemoryStreamState* memoryStream(CallContext& c)
{
    auto it = c.rt.memoryStreams.find(c.self);
    return it == c.rt.memoryStreams.end() ? nullptr : &it->second;
}



ClrType* listElem(CallContext& c)
{
    ClrType* t = ownerOf(c);
    return (t && !t->args.empty()) ? t->args[0] : c.rt.objectType();
}

void storeBytes(Runtime& rt, ClrType* type, u8* dst, const Value& v)
{
    if (!type) return;
    if (type->isPrimitive) {
        u64 bits = v.bits;
        std::memcpy(dst, &bits, std::min<u32>(type->size ? type->size : 8, 8));
        if (type->size < 8) std::memset(dst + type->size, 0, 8 - type->size);
    } else if (type->isValueType) {
        const u32 size = type->size ? type->size : 8;
        if (v.bits) rt.readGuest(v.bits, dst, size);
        else std::memset(dst, 0, size);
    } else {
        u64 bits = v.bits;
        std::memcpy(dst, &bits, 8);
    }
}

Value loadBytes(Runtime& rt, ClrType* type, const u8* src, u32 size)
{
    Value out;
    out.type = type;
    if (!type) return out;
    if (type->isPrimitive) {
        u64 bits = 0;
        std::memcpy(&bits, src, std::min<u32>(type->size ? type->size : 8, 8));
        switch (type->kind) {
        case TypeKind::I1: bits = (u64)(s64)(s8)bits; break;
        case TypeKind::I2: bits = (u64)(s64)(s16)bits; break;
        case TypeKind::I4: bits = (u64)(s64)(s32)bits; break;
        case TypeKind::U1: case TypeKind::Bool: bits &= 0xFF; break;
        case TypeKind::U2: case TypeKind::Char: bits &= 0xFFFF; break;
        case TypeKind::U4: case TypeKind::R4: bits &= 0xFFFFFFFFull; break;
        default: break;
        }
        out.bits = bits;
        return out;
    }
    if (type->isValueType) {
        const u64 p = arena(rt, type->size ? type->size : 8);
        if (p) rt.writeGuest(p, src, type->size ? type->size : 8);
        out.bits = p;
        return out;
    }
    u64 ref = 0;
    std::memcpy(&ref, src, 8);
    out.bits = ref;
    (void)size;
    return out;
}

bool listEnsure(Runtime& rt, Runtime::ListState& ls, u32 capacity)
{
    if (ls.elemSize == 0) return false;
    if (capacity <= ls.storage.size() / ls.elemSize) return true;
    if (capacity > 0x04000000u / ls.elemSize) return false;
    const size_t old = ls.storage.size();
    ls.storage.resize((size_t)capacity * ls.elemSize, 0);
    (void)old;
    (void)rt;
    return true;
}

Value listGet(Runtime& rt, Runtime::ListState& ls, u32 i)
{
    Value out;
    if (i >= ls.count || !ls.elem) return out;
    return loadBytes(rt, ls.elem, ls.storage.data() + (size_t)i * ls.elemSize, ls.elemSize);
}

bool listSet(Runtime& rt, Runtime::ListState& ls, u32 i, const Value& v)
{
    if (i >= ls.count || !ls.elem) return false;
    storeBytes(rt, ls.elem, ls.storage.data() + (size_t)i * ls.elemSize, v);
    return true;
}

bool dictFind(Runtime& rt, Runtime::DictState& ds, const Value& key, u32& index)
{
    index = (u32)-1;
    for (u32 i = 0; i < ds.count; i++) {
        Value k = loadBytes(rt, ds.keyType, ds.keys.data() + (size_t)i * ds.elemSize, ds.elemSize);
        if (valueEquals(rt, k, key)) { index = i; return true; }
    }
    return false;
}

bool dictEnsure(Runtime& rt, Runtime::DictState& ds, u32 capacity)
{
    (void)rt;
    if (capacity <= ds.keys.size() / ds.elemSize) return true;
    if (capacity > 0x04000000u / ds.elemSize) return false;
    ds.keys.resize((size_t)capacity * ds.elemSize, 0);
    ds.vals.resize((size_t)capacity * ds.valSize, 0);
    return true;
}

bool dictGet(Runtime& rt, Runtime::DictState& ds, u32 i, Value& key, Value& val)
{
    if (i >= ds.count) return false;
    key = loadBytes(rt, ds.keyType, ds.keys.data() + (size_t)i * ds.elemSize, ds.elemSize);
    val = loadBytes(rt, ds.valType, ds.vals.data() + (size_t)i * ds.valSize, ds.valSize);
    return true;
}

void dictSetAt(Runtime& rt, Runtime::DictState& ds, u32 i, const Value& key, const Value& val)
{
    storeBytes(rt, ds.keyType, ds.keys.data() + (size_t)i * ds.elemSize, key);
    storeBytes(rt, ds.valType, ds.vals.data() + (size_t)i * ds.valSize, val);
}


bool parseInteger(const std::string& text, s64& out)
{
    std::string s;
    for (char ch : text) if (ch != ' ' && ch != '\t') s += ch;
    if (s.empty()) return false;
    char* end = nullptr;
    errno = 0;
    const long long v = std::strtoll(s.c_str(), &end, 10);
    if (errno != 0 || !end || *end != '\0') return false;
    out = v;
    return true;
}

bool parseUInteger(const std::string& text, u64& out)
{
    std::string s;
    for (char ch : text) if (ch != ' ' && ch != '\t') s += ch;
    if (s.empty() || s[0] == '-') return false;
    char* end = nullptr;
    errno = 0;
    const unsigned long long v = std::strtoull(s.c_str(), &end, 10);
    if (errno != 0 || !end || *end != '\0') return false;
    out = v;
    return true;
}

bool parseReal(const std::string& text, double& out)
{
    if (text.empty()) return false;
    char* end = nullptr;
    errno = 0;
    const double v = std::strtod(text.c_str(), &end);
    if (errno != 0 || !end || *end != '\0') return false;
    out = v;
    return true;
}

void retBoxedValue(CallContext& c, ClrType* type, u64 payload)
{
    if (!type) { retVoid(c); return; }
    if (!type->isValueType) { retObj(c, payload, type); return; }
    const u64 boxed = c.rt.boxValue(type, payload);
    Value v{boxed, type, false};
    v.boxed = true;
    c.ret = v;
}

} // namespace

// Registered by bcl_winforms.cpp: headless System.Windows.Forms / System.Drawing.
void installWinFormsShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add);
// Registered by bcl_reflection.cpp: assembly identity, manifest resources,
// and System.Resources.ResourceManager.
void installReflectionShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add);
// Registered by bcl_linq.cpp: System.Linq.Enumerable over a lazy sequence.
void installLinqShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add);
// Registered by bcl_io.cpp: streams, binary/text readers and writers over the
// sandbox filesystem.
void installIoShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add);
// Registered by bcl_threading.cpp: delegate invocation, tasks and wait handles.
void installThreadingShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add);
// Registered by bcl_collections.cpp: List/Dictionary/Array and the enumerator
// protocol foreach depends on.
void installCollectionsShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add);
// Registered by bcl_text.cpp: String formatting, StringBuilder, Math, Convert,
// Guid, DateTime and TimeSpan.
void installTextShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add);
// Registered by bcl_buffer.cpp: Buffer/BlockCopy, BitConverter, BitArray, the
// managed hash algorithms and GC/Environment stubs packers reach for.
void installBufferShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add);
// Registered by bcl_console.cpp: Console mode/colour/cancel, app config, URI,
// StringReader and the AppContext/IntPtr singletons tools read at startup.
void installConsoleShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add);

MethodDesc* Runtime::findMethodByName(ClrType* type, const std::string& name, int paramCount,
                                      bool requireStatic)
{
    if (!type) return nullptr;
    if (type->builtin) {
        MethodSig sig;
        sig.callConv = requireStatic ? 0 : 0x20;
        sig.params.resize((size_t)std::max(0, paramCount));
        return makeBuiltinMethod(type, name, sig);
    }
    for (ClrType* walk = type; walk; walk = walk->base) {
        ensureLayout(walk);
        for (MethodDesc* m : walk->methods) {
            if (m->name != name) continue;
            if (paramCount >= 0 && (int)m->sig.params.size() != paramCount) continue;
            if (m->isStatic != requireStatic) continue;
            return m;
        }
    }
    return nullptr;
}

u64 Runtime::fieldHandle(FieldDesc* field)
{
    if (!field) return 0;
    for (size_t i = 0; i < fieldHandles.size(); i++) {
        if (fieldHandles[i].first == field->owner->assembly &&
            fieldHandles[i].second == field->row)
            return i + 1;
    }
    fieldHandles.push_back({field->owner->assembly, field->row});
    return fieldHandles.size();
}

FieldDesc* Runtime::fieldFromHandle(u64 handle)
{
    if (handle == 0 || handle > fieldHandles.size()) return nullptr;
    const auto& p = fieldHandles[(size_t)handle - 1];
    if (!p.first || p.second == 0) return nullptr;
    ensureLayout(p.first->types.empty() ? nullptr : p.first->types[1]);
    // Search the assembly's field table (ensureLayout populated it).
    for (u32 t = 1; t <= p.first->md.rowCount(Table::TypeDef); t++) {
        ClrType* type = p.first->types[t];
        ensureLayout(type);
        for (FieldDesc* f : type->fields) {
            if (f->row == p.second) return f;
        }
    }
    return nullptr;
}

bool Runtime::invokeBuiltin(MethodDesc* method, const Value& self, std::vector<Value>& args,
                            Value& ret)
{
    if (!method) return false;
    if (!method->shim) {
        fault("unsupported BCL method " + method->displayName() + " token " +
              hex(method->token) + " (shim key " + method->key + ")");
        return false;
    }
    CallContext c{*this, method, method->owner, self.bits, self.address, self.boxed, {}, Value{},
                  false};
    c.args = args;
    const bool ok = method->shim(c);
    ret = c.ret;
    std::string resultText = method->sig.ret.elem == Elem::Void ? "void" : valueText(ret);
    logShim(method->displayName(), args, resultText, ret.bits);
    if (!ok && !faulted_ && pendingException_ == 0) {
        fault("BCL shim failed: " + method->displayName());
        return false;
    }
    return true;
}

void Runtime::installShims()
{
    auto add = [this](const std::string& key, std::function<bool(CallContext&)> fn) {
        shims[key] = std::move(fn);
    };
    auto addType = [&](const std::string& typeName, const std::string& method, int arity,
                       std::function<bool(CallContext&)> fn) {
        add(typeName + "::" + method + "/" + std::to_string(arity), std::move(fn));
    };

    // ---- System.Object -------------------------------------------------
    addType("System.Object", ".ctor", 0, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Object", "ToString", 0, [](CallContext& c) {
        ClrType* t = ownerOf(c);
        if (t && t->isValueType) {
            // A value type without a registered override: format the payload.
            Value self{c.selfBoxed ? c.self + 8 : c.self, t, true};
            std::string s = toStringValue(c.rt, self);
            retUtf8(c, s);
            return true;
        }
        ClrType* actual = c.self ? c.rt.runtimeTypeOf(c.self) : t;
        retUtf8(c, actual ? actual->displayName() : "?");
        return true;
    });
    addType("System.Object", "GetType", 0, [](CallContext& c) {
        ClrType* t = nullptr;
        if (c.selfBoxed) t = c.rt.runtimeTypeOf(c.self);
        else if (ownerOf(c) && ownerOf(c)->isValueType) t = ownerOf(c);
        else if (c.self) t = c.rt.runtimeTypeOf(c.self);
        retObj(c, c.rt.makeTypeObject(t), c.rt.ensureBuiltinType("System.Type"));
        return true;
    });
    addType("System.Object", "Equals", 1, [](CallContext& c) {
        Value self{c.self, ownerOf(c), false};
        bool eq = valueEquals(c.rt, self, argAt(c, 0));
        retBool(c, eq);
        return true;
    });
    addType("System.Object", "GetHashCode", 0, [](CallContext& c) {
        ClrType* t = c.rt.runtimeTypeOf(c.self);
        if (t && t->kind == TypeKind::String) {
            const std::u16string s = c.rt.readString(c.self);
            u64 h = 2166136261u;
            for (char16_t ch : s) h = (h ^ ch) * 16777619u;
            retI32(c, (s32)h);
        } else {
            retI32(c, (s32)(c.self * 2654435761u));
        }
        return true;
    });

    // ---- primitives ----------------------------------------------------
    const struct { const char* name; Elem elem; } prims[] = {
        {"System.Boolean", Elem::Bool}, {"System.Char", Elem::Char},
        {"System.SByte", Elem::I1}, {"System.Byte", Elem::U1},
        {"System.Int16", Elem::I2}, {"System.UInt16", Elem::U2},
        {"System.Int32", Elem::I4}, {"System.UInt32", Elem::U4},
        {"System.Int64", Elem::I8}, {"System.UInt64", Elem::U8},
        {"System.Single", Elem::R4}, {"System.Double", Elem::R8},
        {"System.IntPtr", Elem::I}, {"System.UIntPtr", Elem::U},
    };
    for (const auto& p : prims) {
        const std::string name = p.name;
        addType(name, "ToString", 0, [p](CallContext& c) {
            Value self{selfScalar(c), c.rt.primitiveType(p.elem), false};
            retUtf8(c, formatNumber(c.rt, self));
            return true;
        });
        addType(name, "GetHashCode", 0, [](CallContext& c) {
            retI32(c, (s32)selfScalar(c));
            return true;
        });
        addType(name, "Equals", 1, [](CallContext& c) {
            u64 other = argAt(c, 0).bits;
            const Value& o = argAt(c, 0);
            if (o.boxed) c.rt.readGuest(o.bits + 8, &other, 8);
            retBool(c, selfScalar(c) == other);
            return true;
        });
        addType(name, "CompareTo", 1, [](CallContext& c) {
            const s64 a = (s64)selfScalar(c);
            s64 b = (s64)argAt(c, 0).bits;
            if (argAt(c, 0).boxed) c.rt.readGuest(argAt(c, 0).bits + 8, &b, 8);
            retI32(c, a < b ? -1 : a > b ? 1 : 0);
            return true;
        });
    }
    addType("System.Boolean", "ToString", 0, [](CallContext& c) {
        retUtf8(c, selfScalar(c) ? "True" : "False");
        return true;
    });
    addType("System.Char", "ToString", 0, [](CallContext& c) {
        retStr(c, std::u16string(1, (char16_t)selfScalar(c)));
        return true;
    });
    addType("System.Int32", "ToString", 1, [](CallContext& c) {
        const s32 v = (s32)selfScalar(c);
        const std::string f = argUtf8(c, 0);
        char buf[64];
        if (!f.empty() && (f[0] == 'X' || f[0] == 'x'))
            std::snprintf(buf, sizeof(buf), f[0] == 'X' ? "%X" : "%x", (unsigned)v);
        else
            std::snprintf(buf, sizeof(buf), "%d", v);
        retUtf8(c, buf);
        return true;
    });
    addType("System.Int32", "TryParse", 2, [](CallContext& c) {
        s64 v = 0;
        const bool ok = parseInteger(argUtf8(c, 0), v) && v >= INT32_MIN && v <= INT32_MAX;
        if (ok) c.rt.writeGuest<u32>(argAt(c, 1).bits, (u32)(s32)v);
        retBool(c, ok);
        return true;
    });
    addType("System.Int32", "Parse", 1, [](CallContext& c) {
        s64 v = 0;
        if (!parseInteger(argUtf8(c, 0), v)) {
            c.rt.throwManaged("System.FormatException", "bad Int32: " + argUtf8(c, 0));
            return true;
        }
        retI32(c, (s32)v);
        return true;
    });
    addType("System.Int64", "TryParse", 2, [](CallContext& c) {
        s64 v = 0;
        const bool ok = parseInteger(argUtf8(c, 0), v);
        if (ok) c.rt.writeGuest<u64>(argAt(c, 1).bits, (u64)v);
        retBool(c, ok);
        return true;
    });
    addType("System.UInt32", "TryParse", 2, [](CallContext& c) {
        u64 v = 0;
        const bool ok = parseUInteger(argUtf8(c, 0), v) && v <= UINT32_MAX;
        if (ok) c.rt.writeGuest<u32>(argAt(c, 1).bits, (u32)v);
        retBool(c, ok);
        return true;
    });
    addType("System.UInt64", "TryParse", 2, [](CallContext& c) {
        u64 v = 0;
        const bool ok = parseUInteger(argUtf8(c, 0), v);
        if (ok) c.rt.writeGuest<u64>(argAt(c, 1).bits, v);
        retBool(c, ok);
        return true;
    });
    addType("System.Double", "TryParse", 2, [](CallContext& c) {
        double v = 0;
        const bool ok = parseReal(argUtf8(c, 0), v);
        if (ok) c.rt.writeGuest<u64>(argAt(c, 1).bits, [&] {
            u64 bits = 0;
            std::memcpy(&bits, &v, 8);
            return bits;
        }());
        retBool(c, ok);
        return true;
    });
    addType("System.IntPtr", "op_Equality", 2, [](CallContext& c) {
        retBool(c, argU64(c, 0) == argU64(c, 1));
        return true;
    });
    addType("System.IntPtr", "op_Inequality", 2, [](CallContext& c) {
        retBool(c, argU64(c, 0) != argU64(c, 1));
        return true;
    });
    addType("System.IntPtr", "ToInt64", 0, [](CallContext& c) {
        retI64(c, (s64)selfScalar(c));
        return true;
    });
    addType("System.IntPtr", "ToInt32", 0, [](CallContext& c) {
        retI32(c, (s32)selfScalar(c));
        return true;
    });
    addType("System.IntPtr", ".ctor", 1, [](CallContext& c) {
        c.rt.writeGuest<u64>(selfPayload(c), argU64(c, 0));
        retVoid(c);
        return true;
    });
    addType("System.UInt32", "ToString", 0, [](CallContext& c) {
        retUtf8(c, std::to_string((u32)selfScalar(c)));
        return true;
    });

    // ---- System.String -------------------------------------------------
    addType("System.String", ".ctor", 1, [](CallContext& c) {
        if (!argsAtLeast(c, 1)) { retVoid(c); return true; }
        // char[] ctor
        std::u16string s;
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 es = 0;
        if (readArray(c.rt, argAt(c, 0).bits, len, elem, es)) {
            for (u64 i = 0; i < len; i++) {
                Value v = arrayGet(c.rt, argAt(c, 0).bits, i);
                s.push_back((char16_t)v.bits);
            }
        }
        retStr(c, s);
        return true;
    });
    addType("System.String", "get_Length", 0, [](CallContext& c) {
        retI32(c, (s32)c.rt.readString(c.self).size());
        return true;
    });
    addType("System.String", "get_Chars", 1, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const s32 i = argS32(c, 0);
        if (i < 0 || (size_t)i >= s.size()) {
            c.rt.throwManaged("System.IndexOutOfRangeException", "string index");
            return true;
        }
        retInt(c, Elem::Char, s[(size_t)i]);
        return true;
    });
    addType("System.String", "IsNullOrEmpty", 1, [](CallContext& c) {
        const u64 s = argAt(c, 0).bits;
        retBool(c, !s || c.rt.readString(s).empty());
        return true;
    });
    addType("System.String", "IsNullOrWhiteSpace", 1, [](CallContext& c) {
        const u64 s = argAt(c, 0).bits;
        if (!s) { retBool(c, true); return true; }
        for (char16_t ch : c.rt.readString(s))
            if (ch != u' ' && ch != u'\t' && ch != u'\r' && ch != u'\n') { retBool(c, false); return true; }
        retBool(c, true);
        return true;
    });
    addType("System.String", "Concat", 1, [](CallContext& c) {
        std::u16string out;
        const Value& v = argAt(c, 0);
        if (v.type && v.type->kind == TypeKind::Array) {
            u64 len = 0; ClrType* e = nullptr; u32 es = 0;
            readArray(c.rt, v.bits, len, e, es);
            for (u64 i = 0; i < len; i++)
                out += utf8ToUtf16(toStringValue(c.rt, arrayGet(c.rt, v.bits, i)));
        } else {
            out = utf8ToUtf16(toStringValue(c.rt, v));
        }
        retStr(c, out);
        return true;
    });
    for (int n = 2; n <= 4; n++) {
        addType("System.String", "Concat", n, [n](CallContext& c) {
            std::u16string out;
            for (int i = 0; i < n; i++) out += utf8ToUtf16(toStringValue(c.rt, argAt(c, (size_t)i)));
            retStr(c, out);
            return true;
        });
    }
    addType("System.String", "op_Equality", 2, [](CallContext& c) {
        retBool(c, stringEquals(c.rt, argAt(c, 0).bits, argAt(c, 1).bits));
        return true;
    });
    addType("System.String", "op_Inequality", 2, [](CallContext& c) {
        retBool(c, !stringEquals(c.rt, argAt(c, 0).bits, argAt(c, 1).bits));
        return true;
    });
    addType("System.String", "Equals", 1, [](CallContext& c) {
        retBool(c, stringEquals(c.rt, c.self, argAt(c, 0).bits));
        return true;
    });
    addType("System.String", "Equals", 2, [](CallContext& c) {
        if (c.method && c.method->sig.hasThis()) {
            // instance Equals(string, StringComparison)
            const std::u16string a = c.rt.readString(c.self), b = argU16(c, 0);
            if (a == b) { retBool(c, true); return true; }
            if (argS32(c, 1) == 5) {
                std::u16string la = a, lb = b;
                for (auto& ch : la) ch = (char16_t)std::towlower(ch);
                for (auto& ch : lb) ch = (char16_t)std::towlower(ch);
                retBool(c, la == lb);
                return true;
            }
            retBool(c, false);
            return true;
        }
        retBool(c, stringEquals(c.rt, argAt(c, 0).bits, argAt(c, 1).bits));
        return true;
    });
    addType("System.String", "Equals", 3, [](CallContext& c) {
        const std::u16string a = argU16(c, 0), b = argU16(c, 1);
        if (a == b) { retBool(c, true); return true; }
        const s32 mode = argS32(c, 2);
        if (mode == 5) {
            std::u16string la = a, lb = b;
            for (auto& ch : la) ch = (char16_t)std::towlower(ch);
            for (auto& ch : lb) ch = (char16_t)std::towlower(ch);
            retBool(c, la == lb);
            return true;
        }
        retBool(c, false);
        return true;
    });
    addType("System.String", "GetHashCode", 0, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        u64 h = 2166136261u;
        for (char16_t ch : s) h = (h ^ ch) * 16777619u;
        retI32(c, (s32)h);
        return true;
    });
    addType("System.String", "ToString", 0, [](CallContext& c) {
        c.ret = Value{c.self, c.rt.stringType()};
        return true;
    });
    addType("System.String", "Substring", 1, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const s32 start = argS32(c, 0);
        if (start < 0 || (size_t)start > s.size()) {
            c.rt.throwManaged("System.ArgumentOutOfRangeException", "Substring start");
            return true;
        }
        retStr(c, s.substr((size_t)start));
        return true;
    });
    addType("System.String", "Substring", 2, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const s32 start = argS32(c, 0), len = argS32(c, 1);
        if (start < 0 || len < 0 || (size_t)start + (size_t)len > s.size()) {
            c.rt.throwManaged("System.ArgumentOutOfRangeException", "Substring length");
            return true;
        }
        retStr(c, s.substr((size_t)start, (size_t)len));
        return true;
    });
    addType("System.String", "IndexOf", 1, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const Value& v = argAt(c, 0);
        s32 at = -1;
        if (v.type && v.type->kind == TypeKind::Char) at = (s32)s.find((char16_t)v.bits);
        else if (v.type && v.type->kind == TypeKind::String)
            at = (s32)s.find(c.rt.readString(v.bits));
        else at = (s32)s.find((char16_t)v.bits);
        retI32(c, at);
        return true;
    });
    addType("System.String", "IndexOf", 2, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const Value& v = argAt(c, 0);
        s32 at = -1;
        if (v.type && v.type->kind == TypeKind::String) {
            const std::u16string needle = c.rt.readString(v.bits);
            const s32 mode = argS32(c, 1);
            std::u16string hay = s, nd = needle;
            if (mode == 5) {
                for (auto& ch : hay) ch = (char16_t)std::towlower(ch);
                for (auto& ch : nd) ch = (char16_t)std::towlower(ch);
            }
            at = (s32)hay.find(nd);
        } else {
            s32 start = argS32(c, 1);
            if (start < 0) start = 0;
            at = (s32)s.find((char16_t)v.bits, (size_t)start);
        }
        retI32(c, at);
        return true;
    });
    addType("System.String", "LastIndexOf", 1, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const Value& v = argAt(c, 0);
        s32 at = -1;
        if (v.type && v.type->kind == TypeKind::Char) at = (s32)s.rfind((char16_t)v.bits);
        else if (v.type && v.type->kind == TypeKind::String) at = (s32)s.rfind(c.rt.readString(v.bits));
        retI32(c, at);
        return true;
    });
    addType("System.String", "LastIndexOf", 2, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        const std::u16string needle = argU16(c, 0);
        const s32 at = (s32)s.rfind(needle);
        retI32(c, at);
        return true;
    });
    addType("System.String", "StartsWith", 1, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self), p = argU16(c, 0);
        retBool(c, s.size() >= p.size() && s.compare(0, p.size(), p) == 0);
        return true;
    });
    addType("System.String", "EndsWith", 1, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self), p = argU16(c, 0);
        retBool(c, s.size() >= p.size() && s.compare(s.size() - p.size(), p.size(), p) == 0);
        return true;
    });
    addType("System.String", "Contains", 1, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self), p = argU16(c, 0);
        retBool(c, s.find(p) != std::u16string::npos);
        return true;
    });
    addType("System.String", "ToLowerInvariant", 0, [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        for (auto& ch : s) ch = (char16_t)std::towlower(ch);
        retStr(c, s);
        return true;
    });
    addType("System.String", "ToUpperInvariant", 0, [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        for (auto& ch : s) ch = (char16_t)std::towupper(ch);
        retStr(c, s);
        return true;
    });
    addType("System.String", "ToLower", 0, [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        for (auto& ch : s) ch = (char16_t)std::towlower(ch);
        retStr(c, s);
        return true;
    });
    addType("System.String", "ToUpper", 0, [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        for (auto& ch : s) ch = (char16_t)std::towupper(ch);
        retStr(c, s);
        return true;
    });
    addType("System.String", "Trim", 0, [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        size_t b = 0, e = s.size();
        while (b < e && (s[b] == u' ' || s[b] == u'\t' || s[b] == u'\r' || s[b] == u'\n')) b++;
        while (e > b && (s[e - 1] == u' ' || s[e - 1] == u'\t' || s[e - 1] == u'\r' || s[e - 1] == u'\n')) e--;
        retStr(c, s.substr(b, e - b));
        return true;
    });
    addType("System.String", "Trim", 1, [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        std::u16string chars;
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        if (readArray(c.rt, argAt(c, 0).bits, len, e, es))
            for (u64 i = 0; i < len; i++) chars.push_back((char16_t)arrayGet(c.rt, argAt(c, 0).bits, i).bits);
        auto isTrim = [&](char16_t ch) { return chars.find(ch) != std::u16string::npos; };
        size_t b = 0, e2 = s.size();
        while (b < e2 && isTrim(s[b])) b++;
        while (e2 > b && isTrim(s[e2 - 1])) e2--;
        retStr(c, s.substr(b, e2 - b));
        return true;
    });
    addType("System.String", "Replace", 2, [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        const Value& from = argAt(c, 0);
        if (from.type && from.type->kind == TypeKind::Char) {
            char16_t a = (char16_t)from.bits, b = (char16_t)argAt(c, 1).bits;
            for (auto& ch : s) if (ch == a) ch = b;
        } else {
            const std::u16string a = argU16(c, 0), b = argU16(c, 1);
            if (!a.empty()) {
                size_t pos = 0;
                while ((pos = s.find(a, pos)) != std::u16string::npos) {
                    s.replace(pos, a.size(), b);
                    pos += b.size();
                }
            }
        }
        retStr(c, s);
        return true;
    });
    addType("System.String", "Split", 1, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        std::u16string seps;
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        if (readArray(c.rt, argAt(c, 0).bits, len, e, es))
            for (u64 i = 0; i < len; i++) seps.push_back((char16_t)arrayGet(c.rt, argAt(c, 0).bits, i).bits);
        std::vector<std::u16string> parts;
        std::u16string cur;
        for (char16_t ch : s) {
            if (seps.find(ch) != std::u16string::npos) { parts.push_back(cur); cur.clear(); }
            else cur.push_back(ch);
        }
        parts.push_back(cur);
        const u64 arr = c.rt.allocArray(c.rt.stringType(), (u32)parts.size());
        for (size_t i = 0; i < parts.size(); i++)
            c.rt.writeGuest<u64>(arr + 24 + i * 8, c.rt.allocString(parts[i]));
        c.ret = Value{arr, c.rt.arrayType(c.rt.stringType())};
        return true;
    });
    addType("System.String", "Split", 2, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        std::u16string seps;
        ClrType* p0 = c.method->sig.params.size() > 0
                          ? c.method->sig.params[0].resolvedType
                          : nullptr;
        if (p0 && p0->kind == TypeKind::Char) {
            seps.push_back((char16_t)argAt(c, 0).bits);
        } else {
            u64 len = 0; ClrType* e = nullptr; u32 es = 0;
            if (readArray(c.rt, argAt(c, 0).bits, len, e, es))
                for (u64 i = 0; i < len; i++) seps.push_back((char16_t)arrayGet(c.rt, argAt(c, 0).bits, i).bits);
        }
        const bool removeEmpty = argS32(c, 1) == 1;
        std::vector<std::u16string> parts;
        std::u16string cur;
        for (char16_t ch : s) {
            if (seps.find(ch) != std::u16string::npos) {
                if (!removeEmpty || !cur.empty()) parts.push_back(cur);
                cur.clear();
            } else cur.push_back(ch);
        }
        if (!removeEmpty || !cur.empty()) parts.push_back(cur);
        const u64 arr = c.rt.allocArray(c.rt.stringType(), (u32)parts.size());
        for (size_t i = 0; i < parts.size(); i++)
            c.rt.writeGuest<u64>(arr + 24 + i * 8, c.rt.allocString(parts[i]));
        c.ret = Value{arr, c.rt.arrayType(c.rt.stringType())};
        return true;
    });
    addType("System.String", "ToCharArray", 0, [](CallContext& c) {
        const std::u16string s = c.rt.readString(c.self);
        ClrType* ch = c.rt.primitiveType(Elem::Char);
        const u64 arr = c.rt.allocArray(ch, (u32)s.size());
        for (size_t i = 0; i < s.size(); i++) c.rt.writeGuest<u16>(arr + 24 + i * 2, (u16)s[i]);
        c.ret = Value{arr, c.rt.arrayType(ch)};
        return true;
    });
    addType("System.String", "ToString", 1, [](CallContext& c) {
        c.ret = Value{c.self, c.rt.stringType()};
        return true;
    });
    addType("System.String", "GetTypeCode", 0, [](CallContext& c) {
        retI32(c, 18);
        return true;
    });
    addType("System.String", "Join", 2, [](CallContext& c) {
        const std::u16string sep = argU16(c, 0);
        std::u16string out;
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        if (readArray(c.rt, argAt(c, 1).bits, len, e, es)) {
            for (u64 i = 0; i < len; i++) {
                if (i) out += sep;
                out += utf8ToUtf16(toStringValue(c.rt, arrayGet(c.rt, argAt(c, 1).bits, i)));
            }
        }
        retStr(c, out);
        return true;
    });
    addType("System.String", "Format", 2, [](CallContext& c) {
        const std::string fmt = argUtf8(c, 0);
        std::vector<Value> list;
        const Value& v = argAt(c, 1);
        if (v.type && v.type->kind == TypeKind::Array) {
            u64 len = 0; ClrType* e = nullptr; u32 es = 0;
            readArray(c.rt, v.bits, len, e, es);
            for (u64 i = 0; i < len; i++) list.push_back(arrayGet(c.rt, v.bits, i));
        } else {
            list.push_back(v);
        }
        retUtf8(c, formatWith(c.rt, fmt, list));
        return true;
    });
    addType("System.String", "Format", 3, [](CallContext& c) {
        const std::string fmt = argUtf8(c, 0);
        std::vector<Value> list{argAt(c, 1), argAt(c, 2)};
        retUtf8(c, formatWith(c.rt, fmt, list));
        return true;
    });
    addType("System.String", "Format", 4, [](CallContext& c) {
        const std::string fmt = argUtf8(c, 0);
        std::vector<Value> list{argAt(c, 1), argAt(c, 2), argAt(c, 3)};
        retUtf8(c, formatWith(c.rt, fmt, list));
        return true;
    });
    addType("System.String", "PadLeft", 1, [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        const s32 width = argS32(c, 0);
        if ((s32)s.size() < width) s.insert(0, (size_t)(width - (s32)s.size()), u' ');
        retStr(c, s);
        return true;
    });
    addType("System.String", "PadLeft", 2, [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        const s32 width = argS32(c, 0);
        const char16_t pad = (char16_t)argAt(c, 1).bits;
        if ((s32)s.size() < width) s.insert(0, (size_t)(width - (s32)s.size()), pad);
        retStr(c, s);
        return true;
    });
    addType("System.String", "PadRight", 1, [](CallContext& c) {
        std::u16string s = c.rt.readString(c.self);
        const s32 width = argS32(c, 0);
        if ((s32)s.size() < width) s.append((size_t)(width - (s32)s.size()), u' ');
        retStr(c, s);
        return true;
    });
    addType("System.String", "Compare", 2, [](CallContext& c) {
        const std::u16string a = argU16(c, 0), b = argU16(c, 1);
        retI32(c, a < b ? -1 : a > b ? 1 : 0);
        return true;
    });
    addType("System.String", "CompareTo", 1, [](CallContext& c) {
        const std::u16string a = c.rt.readString(c.self), b = argU16(c, 0);
        retI32(c, a < b ? -1 : a > b ? 1 : 0);
        return true;
    });

    // ---- StringBuilder -------------------------------------------------
    addType("System.Text.StringBuilder", ".ctor", 0, [](CallContext& c) {
        c.rt.builders[c.self];
        retVoid(c);
        return true;
    });
    addType("System.Text.StringBuilder", ".ctor", 1, [](CallContext& c) {
        c.rt.builders[c.self];
        retVoid(c);
        return true;
    });
    addType("System.Text.StringBuilder", "get_Length", 0, [](CallContext& c) {
        retI32(c, (s32)c.rt.builders[c.self].text.size());
        return true;
    });
    addType("System.Text.StringBuilder", "set_Length", 1, [](CallContext& c) {
        std::u16string& t = c.rt.builders[c.self].text;
        const s32 n = argS32(c, 0);
        if (n < 0) { c.rt.throwManaged("System.ArgumentOutOfRangeException", "negative length"); return true; }
        if ((size_t)n < t.size()) t.resize((size_t)n);
        else t.append((size_t)n - t.size(), u'\0');
        retVoid(c);
        return true;
    });
    addType("System.Text.StringBuilder", "Append", 1, [](CallContext& c) {
        ClrType* pt = c.method->sig.params.empty() ? nullptr
                                                   : c.method->sig.params[0].resolvedType;
        std::u16string text;
        if (pt && pt->kind == TypeKind::Bool) text = argAt(c, 0).bits ? u"True" : u"False";
        else if (pt && pt->kind == TypeKind::Char) text = std::u16string(1, (char16_t)argAt(c, 0).bits);
        else if (pt && pt->isPrimitive) {
            Value raw{argAt(c, 0).bits, pt, false};
            text = utf8ToUtf16(formatNumber(c.rt, raw));
        } else {
            text = utf8ToUtf16(toStringValue(c.rt, argAt(c, 0)));
        }
        c.rt.builders[c.self].text += text;
        retObj(c, c.self, ownerOf(c));
        return true;
    });
    addType("System.Text.StringBuilder", "AppendLine", 0, [](CallContext& c) {
        c.rt.builders[c.self].text += u"\r\n";
        retObj(c, c.self, ownerOf(c));
        return true;
    });
    addType("System.Text.StringBuilder", "AppendLine", 1, [](CallContext& c) {
        c.rt.builders[c.self].text += utf8ToUtf16(toStringValue(c.rt, argAt(c, 0)));
        c.rt.builders[c.self].text += u"\r\n";
        retObj(c, c.self, ownerOf(c));
        return true;
    });
    addType("System.Text.StringBuilder", "AppendFormat", 2, [](CallContext& c) {
        const std::string fmt = argUtf8(c, 0);
        std::vector<Value> list;
        const Value& v = argAt(c, 1);
        if (v.type && v.type->kind == TypeKind::Array) {
            u64 len = 0; ClrType* e = nullptr; u32 es = 0;
            readArray(c.rt, v.bits, len, e, es);
            for (u64 i = 0; i < len; i++) list.push_back(arrayGet(c.rt, v.bits, i));
        }
        c.rt.builders[c.self].text += utf8ToUtf16(formatWith(c.rt, fmt, list));
        retObj(c, c.self, ownerOf(c));
        return true;
    });
    addType("System.Text.StringBuilder", "ToString", 0, [](CallContext& c) {
        retStr(c, c.rt.builders[c.self].text);
        return true;
    });
    addType("System.Text.StringBuilder", "Clear", 0, [](CallContext& c) {
        c.rt.builders[c.self].text.clear();
        retObj(c, c.self, ownerOf(c));
        return true;
    });
    addType("System.Text.StringBuilder", "Insert", 2, [](CallContext& c) {
        std::u16string& t = c.rt.builders[c.self].text;
        const s32 idx = argS32(c, 0);
        if (idx < 0 || (size_t)idx > t.size()) { c.rt.throwManaged("System.ArgumentOutOfRangeException", "Insert"); return true; }
        t.insert((size_t)idx, utf8ToUtf16(toStringValue(c.rt, argAt(c, 1))));
        retObj(c, c.self, ownerOf(c));
        return true;
    });
    addType("System.Text.StringBuilder", "Replace", 2, [](CallContext& c) {
        std::u16string& t = c.rt.builders[c.self].text;
        const std::u16string a = argU16(c, 0), b = argU16(c, 1);
        if (!a.empty()) {
            size_t pos = 0;
            while ((pos = t.find(a, pos)) != std::u16string::npos) {
                t.replace(pos, a.size(), b);
                pos += b.size();
            }
        }
        retObj(c, c.self, ownerOf(c));
        return true;
    });

    // ---- Encoding ------------------------------------------------------
    auto encodingObj = [](CallContext& c, int kind) {
        ClrType* t = c.rt.ensureBuiltinType("System.Text.Encoding");
        c.rt.ensureLayout(t);
        const u64 obj = c.rt.allocObject(t);
        if (obj) c.rt.writeGuest<u64>(obj + 8, (u64)kind);
        retObj(c, obj, t);
        return true;
    };
    addType("System.Text.Encoding", "get_UTF8", 0, [encodingObj](CallContext& c) { return encodingObj(c, 0); });
    addType("System.Text.Encoding", "get_Unicode", 0, [encodingObj](CallContext& c) { return encodingObj(c, 1); });
    addType("System.Text.Encoding", "get_ASCII", 0, [encodingObj](CallContext& c) { return encodingObj(c, 2); });
    addType("System.Text.Encoding", "get_Default", 0, [encodingObj](CallContext& c) { return encodingObj(c, 3); });
    addType("System.Text.Encoding", "GetBytes", 1, [](CallContext& c) {
        const std::u16string s = argU16(c, 0);
        u64 kind = 0;
        c.rt.readGuest<u64>(c.self + 8, kind);
        std::vector<u8> out;
        if (kind == 1) {
            out.resize(s.size() * 2);
            for (size_t i = 0; i < s.size(); i++) {
                out[i * 2] = (u8)(s[i] & 0xFF);
                out[i * 2 + 1] = (u8)(s[i] >> 8);
            }
        } else {
            const std::string u = utf16ToUtf8(s);
            out.assign(u.begin(), u.end());
        }
        const u64 arr = makeByteArray(c.rt, out);
        c.ret = Value{arr, c.rt.arrayType(c.rt.primitiveType(Elem::U1))};
        return true;
    });
    addType("System.Text.Encoding", "GetString", 1, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        std::vector<u8> bytes((size_t)len);
        if (len) c.rt.readGuest(argAt(c, 0).bits + 24, bytes.data(), (size_t)len);
        u64 kind = 0;
        c.rt.readGuest<u64>(c.self + 8, kind);
        if (kind == 1) {
            std::u16string s;
            for (size_t i = 0; i + 1 < bytes.size(); i += 2)
                s.push_back((char16_t)(bytes[i] | (bytes[i + 1] << 8)));
            retStr(c, s);
        } else {
            retStr(c, utf8ToUtf16(std::string(bytes.begin(), bytes.end())));
        }
        return true;
    });
    addType("System.Text.Encoding", "GetString", 3, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        const u32 off = (u32)argS32(c, 1), count = (u32)argS32(c, 2);
        std::vector<u8> bytes;
        if (off <= len && count <= len - off) {
            bytes.resize(count);
            if (count) c.rt.readGuest(argAt(c, 0).bits + 24 + off, bytes.data(), count);
        }
        u64 kind = 0;
        c.rt.readGuest<u64>(c.self + 8, kind);
        if (kind == 1) {
            std::u16string s;
            for (size_t i = 0; i + 1 < bytes.size(); i += 2)
                s.push_back((char16_t)(bytes[i] | (bytes[i + 1] << 8)));
            retStr(c, s);
        } else {
            retStr(c, utf8ToUtf16(std::string(bytes.begin(), bytes.end())));
        }
        return true;
    });
    addType("System.Text.Encoding", "GetBytes", 3, [](CallContext& c) {
        const std::u16string all = argU16(c, 0);
        const u32 off = (u32)argS32(c, 1), count = (u32)argS32(c, 2);
        std::u16string s = (off <= all.size() && count <= all.size() - off)
                               ? all.substr(off, count)
                               : std::u16string();
        std::vector<u8> out;
        for (char16_t ch : s) { if (ch < 128) out.push_back((u8)ch); else out.push_back('?'); }
        const u64 arr = makeByteArray(c.rt, out);
        c.ret = Value{arr, c.rt.arrayType(c.rt.primitiveType(Elem::U1))};
        return true;
    });

    // ---- Convert -------------------------------------------------------
    auto toS64 = [](Runtime& rt, const Value& v) -> s64 {
        if (!v.bits) return 0;
        ClrType* t = v.type ? v.type : rt.runtimeTypeOf(v.bits);
        if (t && t->kind == TypeKind::String) {
            s64 out = 0;
            parseInteger(utf16ToUtf8(rt.readString(v.bits)), out);
            return out;
        }
        if (v.boxed) {
            ClrType* bt = rt.runtimeTypeOf(v.bits);
            u64 bits = 0;
            const u32 size = bt && bt->isValueType ? (bt->size ? bt->size : 8) : 8;
            rt.readGuest(v.bits + 8, &bits, size > 8 ? 8 : size);
            switch (bt ? bt->kind : TypeKind::I8) {
            case TypeKind::I1: return (s64)(s8)bits;
            case TypeKind::I2: return (s64)(s16)bits;
            case TypeKind::I4: return (s64)(s32)bits;
            case TypeKind::U1: case TypeKind::Bool: return (s64)(u8)bits;
            case TypeKind::U2: case TypeKind::Char: return (s64)(u16)bits;
            case TypeKind::U4: return (s64)(u32)bits;
            default: return (s64)bits;
            }
        }
        if (t && t->isValueType && v.address) { u64 bits = 0; rt.readGuest(v.bits, &bits, t->size ? t->size : 8); return (s64)bits; }
        return (s64)v.bits;
    };
    addType("System.Convert", "ToInt32", 1, [toS64](CallContext& c) { retI32(c, (s32)toS64(c.rt, argAt(c, 0))); return true; });
    addType("System.Convert", "ToInt32", 2, [](CallContext& c) {
        s64 v = 0;
        parseInteger(argUtf8(c, 0), v);
        retI32(c, (s32)v);
        return true;
    });
    addType("System.Convert", "ToUInt32", 1, [toS64](CallContext& c) { retInt(c, Elem::U4, (u32)toS64(c.rt, argAt(c, 0))); return true; });
    addType("System.Convert", "ToUInt32", 2, [](CallContext& c) {
        u64 v = 0;
        parseUInteger(argUtf8(c, 0), v);
        retInt(c, Elem::U4, (u32)v);
        return true;
    });
    addType("System.Convert", "ToInt64", 1, [toS64](CallContext& c) { retI64(c, toS64(c.rt, argAt(c, 0))); return true; });
    addType("System.Convert", "ToUInt64", 1, [toS64](CallContext& c) { retInt(c, Elem::U8, (u64)toS64(c.rt, argAt(c, 0))); return true; });
    addType("System.Convert", "ToBoolean", 1, [toS64](CallContext& c) { retBool(c, toS64(c.rt, argAt(c, 0)) != 0); return true; });
    addType("System.Convert", "ToByte", 1, [toS64](CallContext& c) { retInt(c, Elem::U1, (u8)toS64(c.rt, argAt(c, 0))); return true; });
    addType("System.Convert", "ToString", 1, [](CallContext& c) { retUtf8(c, toStringValue(c.rt, argAt(c, 0))); return true; });
    addType("System.Convert", "ToBase64String", 1, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        std::vector<u8> bytes((size_t)len);
        if (len) c.rt.readGuest(argAt(c, 0).bits + 24, bytes.data(), (size_t)len);
        static const char* table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        for (size_t i = 0; i < bytes.size(); i += 3) {
            const u32 b0 = bytes[i];
            const u32 b1 = i + 1 < bytes.size() ? bytes[i + 1] : 0;
            const u32 b2 = i + 2 < bytes.size() ? bytes[i + 2] : 0;
            out += table[b0 >> 2];
            out += table[((b0 & 3) << 4) | (b1 >> 4)];
            out += i + 1 < bytes.size() ? table[((b1 & 15) << 2) | (b2 >> 6)] : '=';
            out += i + 2 < bytes.size() ? table[b2 & 63] : '=';
        }
        retUtf8(c, out);
        return true;
    });
    addType("System.Convert", "FromBase64String", 1, [](CallContext& c) {
        const std::string s = argUtf8(c, 0);
        auto val = [](char ch) -> int {
            if (ch >= 'A' && ch <= 'Z') return ch - 'A';
            if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
            if (ch >= '0' && ch <= '9') return ch - '0' + 52;
            if (ch == '+') return 62;
            if (ch == '/') return 63;
            return -1;
        };
        std::vector<u8> out;
        u32 acc = 0; int bits = 0;
        for (char ch : s) {
            const int v = val(ch);
            if (v < 0) continue;
            acc = (acc << 6) | (u32)v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.push_back((u8)((acc >> bits) & 0xFF));
            }
        }
        const u64 arr = makeByteArray(c.rt, out);
        c.ret = Value{arr, c.rt.arrayType(c.rt.primitiveType(Elem::U1))};
        return true;
    });

    // ---- Math ----------------------------------------------------------
    auto mathBin = [](CallContext& c, bool minOp, bool maxOp) {
        const Value& a = argAt(c, 0);
        const Value& b = argAt(c, 1);
        ClrType* at = a.type;
        if (at && (at->kind == TypeKind::R4 || at->kind == TypeKind::R8)) {
            double x = 0, y = 0;
            if (at->kind == TypeKind::R4) {
                u32 xb = (u32)a.bits, yb = (u32)b.bits;
                float xf = 0, yf = 0;
                std::memcpy(&xf, &xb, 4); std::memcpy(&yf, &yb, 4);
                x = xf; y = yf;
            } else {
                std::memcpy(&x, &a.bits, 8); std::memcpy(&y, &b.bits, 8);
            }
            const double r = minOp ? std::min(x, y) : std::max(x, y);
            if (at->kind == TypeKind::R4) {
                float rf = (float)r; u32 bits = 0; std::memcpy(&bits, &rf, 4);
                retInt(c, Elem::R4, bits);
            } else {
                u64 bits = 0; std::memcpy(&bits, &r, 8); retInt(c, Elem::R8, bits);
            }
            return true;
        }
        const s64 x = (s64)a.bits, y = (s64)b.bits;
        const s64 r = minOp ? std::min(x, y) : std::max(x, y);
        ClrType* t = at ? at : c.rt.primitiveType(Elem::I4);
        c.ret = Value{(u64)r, t};
        return true;
    };
    addType("System.Math", "Min", 2, [mathBin](CallContext& c) { return mathBin(c, true, false); });
    addType("System.Math", "Max", 2, [mathBin](CallContext& c) { return mathBin(c, false, true); });
    addType("System.Math", "Abs", 1, [](CallContext& c) {
        const Value& v = argAt(c, 0);
        if (v.type && (v.type->kind == TypeKind::R8 || v.type->kind == TypeKind::R4)) {
            if (v.type->kind == TypeKind::R4) {
                u32 bits = (u32)v.bits; float f = 0; std::memcpy(&f, &bits, 4);
                f = std::fabs(f); std::memcpy(&bits, &f, 4);
                retInt(c, Elem::R4, bits);
            } else {
                double d = 0; std::memcpy(&d, &v.bits, 8); d = std::fabs(d);
                u64 bits = 0; std::memcpy(&bits, &d, 8);
                retInt(c, Elem::R8, bits);
            }
        } else if (v.type && (v.type->kind == TypeKind::I8 || v.type->kind == TypeKind::U8)) {
            s64 x = (s64)v.bits; if (x < 0) x = -x;
            retI64(c, x);
        } else {
            s32 x = (s32)v.bits; if (x < 0) x = -x;
            retI32(c, x);
        }
        return true;
    });
    addType("System.Math", "Sqrt", 1, [](CallContext& c) {
        const double d = (double)(s64)argAt(c, 0).bits;
        const double r = std::sqrt(d);
        u64 bits = 0; std::memcpy(&bits, &r, 8); retInt(c, Elem::R8, bits);
        return true;
    });
    addType("System.Math", "Round", 1, [](CallContext& c) {
        const double d = (double)(s64)argAt(c, 0).bits;
        u64 bits = 0; const double r = std::floor(d + 0.5); std::memcpy(&bits, &r, 8);
        retInt(c, Elem::R8, bits);
        return true;
    });
    addType("System.Math", "Floor", 1, [](CallContext& c) {
        const double d = (double)(s64)argAt(c, 0).bits;
        u64 bits = 0; const double r = std::floor(d); std::memcpy(&bits, &r, 8);
        retInt(c, Elem::R8, bits);
        return true;
    });
    addType("System.Math", "Ceiling", 1, [](CallContext& c) {
        const double d = (double)(s64)argAt(c, 0).bits;
        u64 bits = 0; const double r = std::ceil(d); std::memcpy(&bits, &r, 8);
        retInt(c, Elem::R8, bits);
        return true;
    });
    addType("System.Math", "Sign", 1, [](CallContext& c) {
        const s64 v = (s64)argAt(c, 0).bits;
        retI32(c, v < 0 ? -1 : v > 0 ? 1 : 0);
        return true;
    });
    addType("System.Math", "Pow", 2, [](CallContext& c) {
        const double x = (double)(s64)argAt(c, 0).bits, y = (double)(s64)argAt(c, 1).bits;
        const double r = std::pow(x, y);
        u64 bits = 0; std::memcpy(&bits, &r, 8); retInt(c, Elem::R8, bits);
        return true;
    });

    // ---- BitConverter --------------------------------------------------
    addType("System.BitConverter", "GetBytes", 1, [](CallContext& c) {
        const Value& v = argAt(c, 0);
        u32 size = 4;
        if (v.type) {
            switch (v.type->kind) {
            case TypeKind::Bool: case TypeKind::I1: case TypeKind::U1: size = 1; break;
            case TypeKind::Char: case TypeKind::I2: case TypeKind::U2: size = 2; break;
            case TypeKind::I4: case TypeKind::U4: case TypeKind::R4: size = 4; break;
            case TypeKind::I8: case TypeKind::U8: case TypeKind::R8: size = 8; break;
            default: size = 4; break;
            }
        }
        std::vector<u8> bytes(size);
        for (u32 i = 0; i < size; i++) bytes[i] = (u8)((v.bits >> (i * 8)) & 0xFF);
        const u64 arr = makeByteArray(c.rt, bytes);
        c.ret = Value{arr, c.rt.arrayType(c.rt.primitiveType(Elem::U1))};
        return true;
    });
    addType("System.BitConverter", "ToInt32", 2, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        const u32 off = (u32)argS32(c, 1);
        u32 v = 0;
        if ((u64)off + 4 <= len) c.rt.readGuest<u32>(argAt(c, 0).bits + 24 + off, v);
        retI32(c, (s32)v);
        return true;
    });
    addType("System.BitConverter", "ToUInt32", 2, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        const u32 off = (u32)argS32(c, 1);
        u32 v = 0;
        if ((u64)off + 4 <= len) c.rt.readGuest<u32>(argAt(c, 0).bits + 24 + off, v);
        retU32(c, v);
        return true;
    });
    addType("System.BitConverter", "ToInt64", 2, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        const u32 off = (u32)argS32(c, 1);
        u64 v = 0;
        if ((u64)off + 8 <= len) c.rt.readGuest<u64>(argAt(c, 0).bits + 24 + off, v);
        retI64(c, (s64)v);
        return true;
    });
    addType("System.BitConverter", "ToUInt16", 2, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        const u32 off = (u32)argS32(c, 1);
        u16 v = 0;
        if ((u64)off + 2 <= len) c.rt.readGuest<u16>(argAt(c, 0).bits + 24 + off, v);
        retInt(c, Elem::U2, v);
        return true;
    });
    addType("System.BitConverter", "ToDouble", 2, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        const u32 off = (u32)argS32(c, 1);
        u64 v = 0;
        if ((u64)off + 8 <= len) c.rt.readGuest<u64>(argAt(c, 0).bits + 24 + off, v);
        retInt(c, Elem::R8, v);
        return true;
    });
    addType("System.BitConverter", "ToString", 1, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        std::vector<u8> bytes((size_t)len);
        if (len) c.rt.readGuest(argAt(c, 0).bits + 24, bytes.data(), (size_t)len);
        std::string out;
        for (size_t i = 0; i < bytes.size(); i++) {
            if (i) out += "-";
            char buf[4]; std::snprintf(buf, sizeof(buf), "%02X", bytes[i]);
            out += buf;
        }
        retUtf8(c, out);
        return true;
    });

    // ---- DateTime / TimeSpan / Guid / Random ---------------------------
    auto dateNow = [](CallContext& c) {
        // Deterministic virtual clock: 2026-01-01T00:00:00Z plus emulator time.
        const u64 base = 639036288000000000ull;
        const u64 ticks = base + (c.rt.machine().tickCountMs() + 1700000000000ull) * 10000ull % 1000000000ull;
        ClrType* t = c.rt.ensureBuiltinType("System.DateTime");
        const u64 p = retPayload(c, t);
        if (p) c.rt.writeGuest<u64>(p, ticks);
        return true;
    };
    addType("System.DateTime", "get_UtcNow", 0, dateNow);
    addType("System.DateTime", "get_Now", 0, dateNow);
    addType("System.DateTime", "get_Ticks", 0, [](CallContext& c) {
        u64 v = 0;
        c.rt.readGuest(selfPayload(c), &v, 8);
        retI64(c, (s64)v);
        return true;
    });
    addType("System.DateTime", "ToString", 0, [](CallContext& c) {
        u64 v = 0; c.rt.readGuest(selfPayload(c), &v, 8);
        retStr(c, formatDateTimeValue(v, ""));
        return true;
    });
    addType("System.DateTime", "ToString", 1, [](CallContext& c) {
        u64 v = 0; c.rt.readGuest(selfPayload(c), &v, 8);
        retStr(c, formatDateTimeValue(v, argUtf8(c, 0)));
        return true;
    });
    addType("System.DateTime", "AddMilliseconds", 1, [](CallContext& c) {
        u64 v = 0; c.rt.readGuest(selfPayload(c), &v, 8);
        const s64 ms = (s64)argAt(c, 0).bits;
        ClrType* t = c.rt.ensureBuiltinType("System.DateTime");
        const u64 p = retPayload(c, t);
        if (p) c.rt.writeGuest<u64>(p, v + (u64)(ms * 10000));
        return true;
    });
    addType("System.DateTime", "AddSeconds", 1, [](CallContext& c) {
        u64 v = 0; c.rt.readGuest(selfPayload(c), &v, 8);
        const s64 ms = (s64)argAt(c, 0).bits;
        ClrType* t = c.rt.ensureBuiltinType("System.DateTime");
        const u64 p = retPayload(c, t);
        if (p) c.rt.writeGuest<u64>(p, v + (u64)(ms * 10000000ull));
        return true;
    });
    addType("System.TimeSpan", "get_Ticks", 0, [](CallContext& c) {
        u64 v = 0; c.rt.readGuest(selfPayload(c), &v, 8);
        retI64(c, (s64)v);
        return true;
    });
    addType("System.TimeSpan", "get_TotalMilliseconds", 0, [](CallContext& c) {
        u64 v = 0; c.rt.readGuest(selfPayload(c), &v, 8);
        u64 bits = 0; const double d = (double)(s64)v / 10000.0; std::memcpy(&bits, &d, 8);
        retInt(c, Elem::R8, bits);
        return true;
    });
    addType("System.TimeSpan", "FromMilliseconds", 1, [](CallContext& c) {
        ClrType* t = c.rt.ensureBuiltinType("System.TimeSpan");
        const u64 p = retPayload(c, t);
        if (p) c.rt.writeGuest<u64>(p, (u64)((s64)argAt(c, 0).bits * 10000));
        return true;
    });
    addType("System.Guid", "NewGuid", 0, [](CallContext& c) {
        ClrType* t = c.rt.ensureBuiltinType("System.Guid");
        const u64 p = retPayload(c, t);
        if (p) {
            static u64 counter = 0;
            u64 seed = c.rt.machine().rdtsc() + ++counter * 0x9E3779B97F4A7C15ull;
            u8 bytes[16];
            for (int i = 0; i < 16; i++) {
                seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                bytes[i] = (u8)seed;
            }
            bytes[6] = (u8)((bytes[6] & 0x0F) | 0x40);
            bytes[8] = (u8)((bytes[8] & 0x3F) | 0x80);
            c.rt.writeGuest(p, bytes, 16);
        }
        return true;
    });
    addType("System.Guid", "ToString", 0, [](CallContext& c) {
        retStr(c, formatGuidValue(c.rt, selfPayload(c), "D"));
        return true;
    });
    addType("System.Guid", "ToString", 1, [](CallContext& c) {
        retStr(c, formatGuidValue(c.rt, selfPayload(c), argUtf8(c, 0)));
        return true;
    });
    addType("System.Guid", "ToByteArray", 0, [](CallContext& c) {
        std::vector<u8> bytes(16);
        c.rt.readGuest(selfPayload(c), bytes.data(), 16);
        const u64 arr = makeByteArray(c.rt, bytes);
        c.ret = Value{arr, c.rt.arrayType(c.rt.primitiveType(Elem::U1))};
        return true;
    });
    addType("System.Guid", ".ctor", 1, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        std::vector<u8> bytes(16, 0);
        if (len >= 16) c.rt.readGuest(argAt(c, 0).bits + 24, bytes.data(), 16);
        c.rt.writeGuest(selfPayload(c), bytes.data(), 16);
        retVoid(c);
        return true;
    });
    addType("System.Random", ".ctor", 0, [](CallContext& c) {
        c.rt.writeGuest<u64>(c.self + 8, 0x123456789ABCDEFull);
        retVoid(c);
        return true;
    });
    addType("System.Random", ".ctor", 1, [](CallContext& c) {
        u64 seed = argU64(c, 0) ? argU64(c, 0) : 0x9E3779B97F4A7C15ull;
        c.rt.writeGuest<u64>(c.self + 8, seed);
        retVoid(c);
        return true;
    });
    addType("System.Random", "Next", 0, [](CallContext& c) {
        u64 s = 0; c.rt.readGuest<u64>(c.self + 8, s);
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        c.rt.writeGuest<u64>(c.self + 8, s);
        retI32(c, (s32)(s & 0x7FFFFFFF));
        return true;
    });
    addType("System.Random", "Next", 1, [](CallContext& c) {
        u64 s = 0; c.rt.readGuest<u64>(c.self + 8, s);
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        c.rt.writeGuest<u64>(c.self + 8, s);
        const s32 max = argS32(c, 0);
        retI32(c, max > 0 ? (s32)(s % (u64)max) : 0);
        return true;
    });
    addType("System.Random", "Next", 2, [](CallContext& c) {
        u64 s = 0; c.rt.readGuest<u64>(c.self + 8, s);
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        c.rt.writeGuest<u64>(c.self + 8, s);
        const s32 lo = argS32(c, 0), hi = argS32(c, 1);
        retI32(c, hi > lo ? lo + (s32)(s % (u64)(hi - lo)) : lo);
        return true;
    });
    addType("System.Random", "NextDouble", 0, [](CallContext& c) {
        u64 s = 0; c.rt.readGuest<u64>(c.self + 8, s);
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        c.rt.writeGuest<u64>(c.self + 8, s);
        u64 bits = 0; const double d = (double)(s & 0xFFFFFF) / 16777216.0;
        std::memcpy(&bits, &d, 8);
        retInt(c, Elem::R8, bits);
        return true;
    });

    // ---- Console -------------------------------------------------------
    auto consoleWrite = [](CallContext& c, bool newline) {
        std::string text;
        if (argsAtLeast(c, 1)) {
            text = toStringValue(c.rt, argAt(c, 0));
            if (argsAtLeast(c, 2)) {
                std::vector<Value> rest;
                for (size_t i = 1; i < c.args.size(); i++) rest.push_back(argAt(c, i));
                text = formatWith(c.rt, text, rest);
            }
        }
        if (newline) text += "\n";
        c.rt.stdoutBuffer += text;
        c.rt.notice("[out] " + sanitizeForLog(text, 4000));
        retVoid(c);
        return true;
    };
    addType("System.Console", "WriteLine", 0, [consoleWrite](CallContext& c) { return consoleWrite(c, true); });
    addType("System.Console", "WriteLine", 1, [consoleWrite](CallContext& c) { return consoleWrite(c, true); });
    addType("System.Console", "WriteLine", 2, [consoleWrite](CallContext& c) { return consoleWrite(c, true); });
    addType("System.Console", "WriteLine", 3, [consoleWrite](CallContext& c) { return consoleWrite(c, true); });
    addType("System.Console", "Write", 0, [consoleWrite](CallContext& c) { return consoleWrite(c, false); });
    addType("System.Console", "Write", 1, [consoleWrite](CallContext& c) { return consoleWrite(c, false); });
    addType("System.Console", "ReadLine", 0, [](CallContext& c) { retNullStr(c); return true; });
    addType("System.Console", "Read", 0, [](CallContext& c) { retI32(c, -1); return true; });

    // ---- Environment ---------------------------------------------------
    addType("System.Environment", "get_NewLine", 0, [](CallContext& c) { retUtf8(c, "\r\n"); return true; });
    addType("System.Environment", "get_TickCount", 0, [](CallContext& c) { retI32(c, (s32)c.rt.machine().tickCountMs()); return true; });
    addType("System.Environment", "GetEnvironmentVariable", 1, [](CallContext& c) {
        const std::string name = argUtf8(c, 0);
        auto it = c.rt.envVars.find(name);
        if (it == c.rt.envVars.end()) { retNullStr(c); return true; }
        retUtf8(c, it->second);
        return true;
    });
    addType("System.Environment", "SetEnvironmentVariable", 3, [](CallContext& c) {
        const std::string name = argUtf8(c, 0);
        if (argAt(c, 1).bits) c.rt.envVars[name] = argUtf8(c, 1);
        else c.rt.envVars.erase(name);
        retVoid(c);
        return true;
    });
    addType("System.Environment", "ExpandEnvironmentVariables", 1, [](CallContext& c) {
        std::string in = argUtf8(c, 0), out;
        for (size_t i = 0; i < in.size();) {
            if (in[i] == '%') {
                const size_t end = in.find('%', i + 1);
                if (end != std::string::npos) {
                    const std::string name = in.substr(i + 1, end - i - 1);
                    auto it = c.rt.envVars.find(name);
                    if (it != c.rt.envVars.end()) out += it->second;
                    i = end + 1;
                    continue;
                }
            }
            out += in[i++];
        }
        retUtf8(c, out);
        return true;
    });
    addType("System.Environment", "GetFolderPath", 1, [](CallContext& c) {
        const s32 folder = argS32(c, 0);
        std::string path;
        switch (folder) {
        case 26: path = "C:\\Users\\david\\AppData\\Roaming"; break;
        case 28: path = "C:\\Users\\david\\AppData\\Local"; break;
        case 32: path = "C:\\Users\\david\\AppData\\Local\\Temp"; break;
        case 35: path = "C:\\ProgramData"; break;
        case 36: path = "C:\\Windows"; break;
        case 37: path = "C:\\Windows\\System32"; break;
        case 38: case 42: path = "C:\\Program Files"; break;
        case 40: path = "C:\\Users\\david"; break;
        case 0: case 16: path = "C:\\Users\\david\\Desktop"; break;
        case 5: path = "C:\\Users\\david\\Documents"; break;
        default: path = "C:\\Users\\david"; break;
        }
        c.rt.machine().env().createDirectory(path);
        retUtf8(c, path);
        return true;
    });
    addType("System.Environment", "get_CurrentDirectory", 0, [](CallContext& c) {
        retUtf8(c, c.rt.machine().env().currentDir());
        return true;
    });
    addType("System.Environment", "set_CurrentDirectory", 1, [](CallContext& c) {
        c.rt.machine().env().setCurrentDir(argUtf8(c, 0));
        retVoid(c);
        return true;
    });
    addType("System.Environment", "get_MachineName", 0, [](CallContext& c) {
        retUtf8(c, c.rt.machine().profile().computerName);
        return true;
    });
    addType("System.Environment", "get_UserName", 0, [](CallContext& c) {
        retUtf8(c, c.rt.machine().profile().userName);
        return true;
    });
    addType("System.Environment", "get_ProcessorCount", 0, [](CallContext& c) {
        retI32(c, (s32)c.rt.machine().profile().processorCount);
        return true;
    });
    addType("System.Environment", "get_Is64BitOperatingSystem", 0, [](CallContext& c) { retBool(c, true); return true; });
    addType("System.Environment", "get_Is64BitProcess", 0, [](CallContext& c) { retBool(c, true); return true; });
    addType("System.Environment", "get_CommandLine", 0, [](CallContext& c) {
        retUtf8(c, "\"" + c.rt.machine().commandLine() + "\"");
        return true;
    });
    addType("System.Environment", "get_SystemDirectory", 0, [](CallContext& c) { retUtf8(c, "C:\\Windows\\System32"); return true; });
    addType("System.Environment", "get_ExitCode", 0, [](CallContext& c) { retI32(c, (s32)c.rt.exitCode()); return true; });
    addType("System.Environment", "set_ExitCode", 1, [](CallContext& c) {
        c.rt.setExitCode((u32)argS32(c, 0));
        retVoid(c);
        return true;
    });
    addType("System.Environment", "Exit", 1, [](CallContext& c) { c.rt.requestExit((u32)argS32(c, 0)); return true; });

    // ---- Path / File / Directory --------------------------------------
    addType("System.IO.Path", "Combine", 2, [](CallContext& c) {
        std::string a = argUtf8(c, 0), b = argUtf8(c, 1);
        if (!a.empty() && (a.back() == '\\' || a.back() == '/')) a.pop_back();
        if (!b.empty() && (b.front() == '\\' || b.front() == '/')) b.erase(b.begin());
        retUtf8(c, a + "\\" + b);
        return true;
    });
    addType("System.IO.Path", "Combine", 3, [](CallContext& c) {
        std::string a = argUtf8(c, 0), b = argUtf8(c, 1), d = argUtf8(c, 2);
        if (!a.empty() && (a.back() == '\\' || a.back() == '/')) a.pop_back();
        retUtf8(c, a + "\\" + b + "\\" + d);
        return true;
    });
    addType("System.IO.Path", "GetFileName", 1, [](CallContext& c) {
        const std::string p = argUtf8(c, 0);
        const size_t pos = p.find_last_of("\\/");
        retUtf8(c, pos == std::string::npos ? p : p.substr(pos + 1));
        return true;
    });
    addType("System.IO.Path", "GetDirectoryName", 1, [](CallContext& c) {
        const std::string p = argUtf8(c, 0);
        const size_t pos = p.find_last_of("\\/");
        retUtf8(c, pos == std::string::npos ? "" : p.substr(0, pos));
        return true;
    });
    addType("System.IO.Path", "GetExtension", 1, [](CallContext& c) {
        const std::string p = argUtf8(c, 0);
        const size_t dot = p.find_last_of('.');
        retUtf8(c, dot == std::string::npos ? "" : p.substr(dot));
        return true;
    });
    addType("System.IO.Path", "GetFileNameWithoutExtension", 1, [](CallContext& c) {
        std::string p = argUtf8(c, 0);
        const size_t slash = p.find_last_of("\\/");
        if (slash != std::string::npos) p = p.substr(slash + 1);
        const size_t dot = p.find_last_of('.');
        retUtf8(c, dot == std::string::npos ? p : p.substr(0, dot));
        return true;
    });
    addType("System.IO.Path", "GetFullPath", 1, [](CallContext& c) {
        retUtf8(c, normPath(c.rt, argUtf8(c, 0)));
        return true;
    });
    // Windows roots: "C:\", "C:", "\", "\\server\share", or "" for a relative
    // path. .NET returns null for a null/empty/whitespace path and normalises
    // the separators that survive the root slice to '\'.
    addType("System.IO.Path", "GetPathRoot", 1, [](CallContext& c) {
        const std::string p = argUtf8(c, 0);
        bool effectivelyEmpty = true;
        for (char ch : p) {
            if (ch != ' ') { effectivelyEmpty = false; break; }
        }
        if (effectivelyEmpty) { retNullStr(c); return true; }
        auto isSep = [](char ch) { return ch == '\\' || ch == '/'; };
        auto isDrive = [](char ch) { return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z'); };
        const size_t n = p.size();
        size_t rootLen = 0;
        if (isSep(p[0])) {
            if (n > 1 && isSep(p[1])) {
                // UNC: scan past server\share, stopping after the second separator.
                rootLen = 2;
                int separatorsLeft = 2;
                while (rootLen < n && (!isSep(p[rootLen]) || --separatorsLeft > 0)) rootLen++;
            } else {
                rootLen = 1;
            }
        } else if (n >= 2 && p[1] == ':' && isDrive(p[0])) {
            rootLen = 2;
            if (n > 2 && isSep(p[2])) rootLen = 3;
        }
        std::string root = p.substr(0, rootLen);
        bool normalised = true;
        for (size_t i = 0; i < root.size(); i++) {
            if (isSep(root[i]) && (root[i] != '\\' ||
                                   (i > 0 && i + 1 < root.size() && isSep(root[i + 1])))) {
                normalised = false;
                break;
            }
        }
        if (normalised) {
            retUtf8(c, root);
            return true;
        }
        std::string out;
        size_t start = 0;
        if (isSep(root[0])) {
            start = 1;
            out.push_back('\\');
        }
        for (size_t i = start; i < root.size(); i++) {
            char ch = root[i];
            if (isSep(ch)) {
                if (i + 1 < root.size() && isSep(root[i + 1])) continue;
                ch = '\\';
            }
            out.push_back(ch);
        }
        retUtf8(c, out);
        return true;
    });
    addType("System.IO.Path", "GetTempPath", 0, [](CallContext& c) {
        retUtf8(c, "C:\\Users\\david\\AppData\\Local\\Temp\\");
        return true;
    });
    addType("System.IO.Path", "GetTempFileName", 0, [](CallContext& c) {
        retUtf8(c, "C:\\Users\\david\\AppData\\Local\\Temp\\tmp" +
                       std::to_string(c.rt.machine().tickCountMs()) + ".tmp");
        return true;
    });
    addType("System.IO.Path", "GetRandomFileName", 0, [](CallContext& c) {
        retUtf8(c, std::to_string(c.rt.machine().rdtsc()) + ".tmp");
        return true;
    });
    addType("System.IO.Path", "ChangeExtension", 2, [](CallContext& c) {
        std::string p = argUtf8(c, 0);
        const size_t dot = p.find_last_of('.');
        if (dot != std::string::npos) p = p.substr(0, dot);
        retUtf8(c, p + argUtf8(c, 1));
        return true;
    });

    addType("System.IO.File", "Exists", 1, [](CallContext& c) {
        retBool(c, c.rt.machine().env().fileExists(argUtf8(c, 0)));
        return true;
    });
    addType("System.IO.File", "ReadAllText", 1, [](CallContext& c) {
        auto data = c.rt.machine().env().readFile(argUtf8(c, 0));
        if (!data) { c.rt.throwManaged("System.IO.FileNotFoundException", argUtf8(c, 0)); return true; }
        std::string s((const char*)data->data(), data->size());
        if (s.size() >= 3 && (u8)s[0] == 0xEF && (u8)s[1] == 0xBB && (u8)s[2] == 0xBF) s = s.substr(3);
        retStr(c, utf8ToUtf16(s));
        return true;
    });
    addType("System.IO.File", "ReadAllText", 2, [](CallContext& c) {
        auto data = c.rt.machine().env().readFile(argUtf8(c, 0));
        if (!data) { c.rt.throwManaged("System.IO.FileNotFoundException", argUtf8(c, 0)); return true; }
        std::string s((const char*)data->data(), data->size());
        if (s.size() >= 3 && (u8)s[0] == 0xEF && (u8)s[1] == 0xBB && (u8)s[2] == 0xBF) s = s.substr(3);
        retStr(c, utf8ToUtf16(s));
        return true;
    });
    addType("System.IO.File", "WriteAllText", 2, [](CallContext& c) {
        const std::string s = utf16ToUtf8(argU16(c, 1));
        std::vector<u8> bytes(s.begin(), s.end());
        c.rt.machine().env().writeFile(argUtf8(c, 0), bytes);
        retVoid(c);
        return true;
    });
    addType("System.IO.File", "AppendAllText", 3, [](CallContext& c) {
        const std::string s = utf16ToUtf8(argU16(c, 1));
        std::vector<u8> bytes(s.begin(), s.end());
        c.rt.machine().env().writeFile(argUtf8(c, 0), bytes, true);
        retVoid(c);
        return true;
    });
    addType("System.IO.File", "AppendAllText", 2, [](CallContext& c) {
        const std::string s = utf16ToUtf8(argU16(c, 1));
        std::vector<u8> bytes(s.begin(), s.end());
        c.rt.machine().env().writeFile(argUtf8(c, 0), bytes, true);
        retVoid(c);
        return true;
    });
    addType("System.IO.File", "ReadAllBytes", 1, [](CallContext& c) {
        auto data = c.rt.machine().env().readFile(argUtf8(c, 0));
        if (!data) { c.rt.throwManaged("System.IO.FileNotFoundException", argUtf8(c, 0)); return true; }
        const u64 arr = makeByteArray(c.rt, *data);
        c.ret = Value{arr, c.rt.arrayType(c.rt.primitiveType(Elem::U1))};
        return true;
    });
    addType("System.IO.File", "WriteAllBytes", 2, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 1).bits, len, e, es);
        std::vector<u8> bytes((size_t)len);
        if (len) c.rt.readGuest(argAt(c, 1).bits + 24, bytes.data(), (size_t)len);
        c.rt.machine().env().writeFile(argUtf8(c, 0), bytes);
        retVoid(c);
        return true;
    });
    addType("System.IO.File", "Delete", 1, [](CallContext& c) {
        c.rt.machine().env().deleteFile(argUtf8(c, 0));
        retVoid(c);
        return true;
    });
    addType("System.IO.File", "Copy", 2, [](CallContext& c) {
        auto data = c.rt.machine().env().readFile(argUtf8(c, 0));
        if (!data) { c.rt.throwManaged("System.IO.FileNotFoundException", argUtf8(c, 0)); return true; }
        c.rt.machine().env().writeFile(argUtf8(c, 1), *data);
        retVoid(c);
        return true;
    });
    addType("System.IO.File", "Move", 2, [](CallContext& c) {
        auto data = c.rt.machine().env().readFile(argUtf8(c, 0));
        if (data) c.rt.machine().env().writeFile(argUtf8(c, 1), *data);
        c.rt.machine().env().deleteFile(argUtf8(c, 0));
        retVoid(c);
        return true;
    });
    addType("System.IO.File", "Replace", 3, [](CallContext& c) {
        auto data = c.rt.machine().env().readFile(argUtf8(c, 1));
        if (data) c.rt.machine().env().writeFile(argUtf8(c, 0), *data);
        c.rt.machine().env().deleteFile(argUtf8(c, 1));
        retVoid(c);
        return true;
    });

    addType("System.IO.Directory", "Exists", 1, [](CallContext& c) {
        retBool(c, c.rt.machine().env().isDirectory(argUtf8(c, 0)));
        return true;
    });
    addType("System.IO.Directory", "CreateDirectory", 1, [](CallContext& c) {
        const std::string p = argUtf8(c, 0);
        c.rt.machine().env().createDirectory(p);
        ClrType* t = c.rt.ensureBuiltinType("System.IO.DirectoryInfo");
        c.rt.ensureLayout(t);
        const u64 obj = c.rt.allocObject(t);
        if (obj) c.rt.writeGuest<u64>(obj + 8, c.rt.allocString(utf8ToUtf16(normPath(c.rt, p))));
        retObj(c, obj, t);
        return true;
    });
    auto dirFiles = [](CallContext& c, bool dirs) {
        const std::string path = argUtf8(c, 0);
        const std::string pattern = argsAtLeast(c, 2) ? argUtf8(c, 1) : "*";
        bool ok = false;
        std::vector<std::string> names = c.rt.machine().env().findFiles(path, pattern, ok);
        if (!ok) {
            c.rt.throwManaged("System.IO.DirectoryNotFoundException", path);
            return true;
        }
        std::vector<std::string> out;
        for (const std::string& n : names) {
            if (n == "." || n == "..") continue;
            const std::string full = normPath(c.rt, path) + "\\" + n;
            if (dirs == c.rt.machine().env().isDirectory(full)) out.push_back(full);
        }
        const u64 arr = c.rt.allocArray(c.rt.stringType(), (u32)out.size());
        for (size_t i = 0; i < out.size(); i++)
            c.rt.writeGuest<u64>(arr + 24 + i * 8, c.rt.allocString(utf8ToUtf16(out[i])));
        c.ret = Value{arr, c.rt.arrayType(c.rt.stringType())};
        return true;
    };
    addType("System.IO.Directory", "GetFiles", 1, [dirFiles](CallContext& c) { return dirFiles(c, false); });
    addType("System.IO.Directory", "GetFiles", 2, [dirFiles](CallContext& c) { return dirFiles(c, false); });
    addType("System.IO.Directory", "GetDirectories", 1, [dirFiles](CallContext& c) { return dirFiles(c, true); });
    addType("System.IO.Directory", "GetDirectories", 2, [dirFiles](CallContext& c) { return dirFiles(c, true); });
    addType("System.IO.Directory", "Delete", 1, [](CallContext& c) {
        c.rt.machine().env().removeDirectory(argUtf8(c, 0));
        retVoid(c);
        return true;
    });

    auto infoCtor = [](CallContext& c) {
        const std::string p = normPath(c.rt, argUtf8(c, 0));
        c.rt.writeGuest<u64>(c.self + 8, c.rt.allocString(utf8ToUtf16(p)));
        retVoid(c);
        return true;
    };
    addType("System.IO.FileInfo", ".ctor", 1, infoCtor);
    addType("System.IO.DirectoryInfo", ".ctor", 1, infoCtor);
    addType("System.IO.FileSystemInfo", "get_Exists", 0, [](CallContext& c) {
        u64 s = 0; c.rt.readGuest<u64>(c.self + 8, s);
        const std::string p = utf16ToUtf8(c.rt.readString(s));
        retBool(c, c.rt.machine().env().fileExists(p) || c.rt.machine().env().isDirectory(p));
        return true;
    });
    addType("System.IO.FileInfo", "get_Exists", 0, [](CallContext& c) {
        u64 s = 0; c.rt.readGuest<u64>(c.self + 8, s);
        retBool(c, c.rt.machine().env().fileExists(utf16ToUtf8(c.rt.readString(s))));
        return true;
    });
    addType("System.IO.DirectoryInfo", "get_Exists", 0, [](CallContext& c) {
        u64 s = 0; c.rt.readGuest<u64>(c.self + 8, s);
        retBool(c, c.rt.machine().env().isDirectory(utf16ToUtf8(c.rt.readString(s))));
        return true;
    });
    addType("System.IO.FileInfo", "get_Length", 0, [](CallContext& c) {
        u64 s = 0; c.rt.readGuest<u64>(c.self + 8, s);
        retI64(c, (s64)c.rt.machine().env().fileSize(utf16ToUtf8(c.rt.readString(s))));
        return true;
    });
    addType("System.IO.FileSystemInfo", "get_Name", 0, [](CallContext& c) {
        u64 s = 0; c.rt.readGuest<u64>(c.self + 8, s);
        const std::string p = utf16ToUtf8(c.rt.readString(s));
        const size_t pos = p.find_last_of("\\/");
        retUtf8(c, pos == std::string::npos ? p : p.substr(pos + 1));
        return true;
    });
    addType("System.IO.FileSystemInfo", "get_FullName", 0, [](CallContext& c) {
        u64 s = 0; c.rt.readGuest<u64>(c.self + 8, s);
        retStr(c, c.rt.readString(s));
        return true;
    });

    // ---- Streams -------------------------------------------------------
    auto fsOpen = [](CallContext& c, int argc) {
        const std::string path = normPath(c.rt, argUtf8(c, 0));
        const int mode = argc >= 2 ? argS32(c, 1) : 3;
        const int access = argc >= 3 ? argS32(c, 2) : 3;
        Runtime::FileStreamState st;
        st.path = path;
        st.canRead = (access & 1) != 0;
        st.canWrite = (access & 2) != 0;
        auto existing = c.rt.machine().env().readFile(path);
        if (existing) st.data = *existing;
        if (mode == 1 && existing) { c.rt.throwManaged("System.IO.IOException", "file exists"); return true; }
        if (mode == 2) st.data.clear();
        if (mode == 5 && existing) st.data.clear();
        if (mode == 6) {
            st.pos = st.data.size();
            st.canWrite = true;
        }
        if (!existing && mode == 3) {
            c.rt.throwManaged("System.IO.FileNotFoundException", path);
            return true;
        }
        c.rt.fileStreams[c.self] = std::move(st);
        retVoid(c);
        return true;
    };
    addType("System.IO.FileStream", ".ctor", 2, [fsOpen](CallContext& c) { return fsOpen(c, 2); });
    addType("System.IO.FileStream", ".ctor", 3, [fsOpen](CallContext& c) { return fsOpen(c, 3); });
    addType("System.IO.FileStream", ".ctor", 4, [fsOpen](CallContext& c) { return fsOpen(c, 4); });
    addType("System.IO.Stream", "Read", 3, [](CallContext& c) {
        Runtime::FileStreamState* fs = fileStream(c);
        Runtime::MemoryStreamState* ms = memoryStream(c);
        const u32 off = (u32)argS32(c, 1), count = (u32)argS32(c, 2);
        std::vector<u8> out(count);
        u32 got = 0;
        if (fs) {
            const u64 remain = fs->pos < fs->data.size() ? fs->data.size() - fs->pos : 0;
            got = (u32)std::min<u64>(remain, count);
            if (got) std::memcpy(out.data(), fs->data.data() + fs->pos, got);
            fs->pos += got;
            if (fs->pos > fs->data.size()) fs->pos = fs->data.size();
        } else if (ms) {
            const u64 remain = ms->pos < ms->data.size() ? ms->data.size() - ms->pos : 0;
            got = (u32)std::min<u64>(remain, count);
            if (got) std::memcpy(out.data(), ms->data.data() + ms->pos, got);
            ms->pos += got;
        }
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        if ((u64)off + got <= len) c.rt.writeGuest(argAt(c, 0).bits + 24 + off, out.data(), got);
        retI32(c, (s32)got);
        return true;
    });
    addType("System.IO.Stream", "Write", 3, [](CallContext& c) {
        Runtime::FileStreamState* fs = fileStream(c);
        Runtime::MemoryStreamState* ms = memoryStream(c);
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        const u32 off = (u32)argS32(c, 1), count = (u32)argS32(c, 2);
        std::vector<u8> bytes(count);
        if ((u64)off + count <= len)
            c.rt.readGuest(argAt(c, 0).bits + 24 + off, bytes.data(), count);
        if (fs) {
            if (fs->data.size() < fs->pos + count) fs->data.resize((size_t)(fs->pos + count));
            std::memcpy(fs->data.data() + fs->pos, bytes.data(), count);
            fs->pos += count;
            fs->dirty = true;
            flushFile(c.rt, *fs);
        } else if (ms) {
            if (ms->data.size() < ms->pos + count) ms->data.resize((size_t)(ms->pos + count));
            std::memcpy(ms->data.data() + ms->pos, bytes.data(), count);
            ms->pos += count;
        }
        retVoid(c);
        return true;
    });
    addType("System.IO.Stream", "WriteByte", 1, [](CallContext& c) {
        const u8 v = (u8)argU64(c, 0);
        Runtime::FileStreamState* fs = fileStream(c);
        Runtime::MemoryStreamState* ms = memoryStream(c);
        if (fs) {
            if (fs->data.size() < fs->pos + 1) fs->data.resize((size_t)(fs->pos + 1));
            fs->data[(size_t)fs->pos++] = v;
            flushFile(c.rt, *fs);
        } else if (ms) {
            if (ms->data.size() < ms->pos + 1) ms->data.resize((size_t)(ms->pos + 1));
            ms->data[(size_t)ms->pos++] = v;
        }
        retVoid(c);
        return true;
    });
    addType("System.IO.Stream", "ReadByte", 0, [](CallContext& c) {
        Runtime::FileStreamState* fs = fileStream(c);
        Runtime::MemoryStreamState* ms = memoryStream(c);
        s32 v = -1;
        if (fs && fs->pos < fs->data.size()) v = fs->data[(size_t)fs->pos++];
        else if (ms && ms->pos < ms->data.size()) v = ms->data[(size_t)ms->pos++];
        retI32(c, v);
        return true;
    });
    addType("System.IO.Stream", "get_Length", 0, [](CallContext& c) {
        Runtime::FileStreamState* fs = fileStream(c);
        Runtime::MemoryStreamState* ms = memoryStream(c);
        retI64(c, (s64)(fs ? fs->data.size() : ms ? ms->data.size() : 0));
        return true;
    });
    addType("System.IO.Stream", "get_Position", 0, [](CallContext& c) {
        Runtime::FileStreamState* fs = fileStream(c);
        Runtime::MemoryStreamState* ms = memoryStream(c);
        retI64(c, (s64)(fs ? fs->pos : ms ? ms->pos : 0));
        return true;
    });
    addType("System.IO.Stream", "set_Position", 1, [](CallContext& c) {
        Runtime::FileStreamState* fs = fileStream(c);
        Runtime::MemoryStreamState* ms = memoryStream(c);
        const u64 p = argU64(c, 0);
        if (fs) fs->pos = std::min<u64>(p, fs->data.size());
        else if (ms) ms->pos = std::min<u64>(p, ms->data.size());
        retVoid(c);
        return true;
    });
    addType("System.IO.Stream", "Seek", 2, [](CallContext& c) {
        Runtime::FileStreamState* fs = fileStream(c);
        Runtime::MemoryStreamState* ms = memoryStream(c);
        const s64 off = (s64)argAt(c, 0).bits;
        const s32 origin = argS32(c, 1);
        const s64 base = origin == 1 ? (s64)(fs ? fs->pos : ms ? ms->pos : 0)
                                   : origin == 2 ? (s64)(fs ? fs->data.size() : ms ? ms->data.size() : 0)
                                                 : 0;
        s64 target = base + off;
        if (target < 0) target = 0;
        if (fs) fs->pos = std::min<u64>((u64)target, fs->data.size());
        else if (ms) ms->pos = std::min<u64>((u64)target, ms->data.size());
        retI64(c, target);
        return true;
    });
    addType("System.IO.Stream", "Flush", 0, [](CallContext& c) {
        Runtime::FileStreamState* fs = fileStream(c);
        if (fs) flushFile(c.rt, *fs);
        retVoid(c);
        return true;
    });
    addType("System.IO.FileStream", "Flush", 1, [](CallContext& c) {
        Runtime::FileStreamState* fs = fileStream(c);
        if (fs) flushFile(c.rt, *fs);
        retVoid(c);
        return true;
    });
    addType("System.IO.Stream", "Dispose", 0, [](CallContext& c) {
        Runtime::FileStreamState* fs = fileStream(c);
        if (fs && !fs->closed) { flushFile(c.rt, *fs); fs->closed = true; }
        c.rt.memoryStreams.erase(c.self);
        retVoid(c);
        return true;
    });
    addType("System.IO.FileStream", "Dispose", 0, [](CallContext& c) {
        Runtime::FileStreamState* fs = fileStream(c);
        if (fs && !fs->closed) { flushFile(c.rt, *fs); fs->closed = true; }
        retVoid(c);
        return true;
    });
    addType("System.IDisposable", "Dispose", 0, [](CallContext& c) {
        Runtime::FileStreamState* fs = fileStream(c);
        if (fs && !fs->closed) { flushFile(c.rt, *fs); fs->closed = true; }
        retVoid(c);
        return true;
    });
    addType("System.IO.MemoryStream", ".ctor", 0, [](CallContext& c) {
        c.rt.memoryStreams[c.self];
        retVoid(c);
        return true;
    });
    addType("System.IO.MemoryStream", ".ctor", 1, [](CallContext& c) {
        Runtime::MemoryStreamState st;
        const Value& v = argAt(c, 0);
        if (v.type && v.type->kind == TypeKind::Array) {
            u64 len = 0; ClrType* e = nullptr; u32 es = 0;
            readArray(c.rt, v.bits, len, e, es);
            st.data.resize((size_t)len);
            if (len) c.rt.readGuest(v.bits + 24, st.data.data(), (size_t)len);
            // A MemoryStream over a caller's byte[] shares it: writes must land
            // in the guest array or managed code reading it back sees zeros.
            st.array = v.bits;
            st.arrayCount = len;
        }
        c.rt.memoryStreams[c.self] = std::move(st);
        retVoid(c);
        return true;
    });
    addType("System.IO.MemoryStream", "ToArray", 0, [](CallContext& c) {
        Runtime::MemoryStreamState* ms = memoryStream(c);
        const u64 arr = makeByteArray(c.rt, ms ? ms->data : std::vector<u8>{});
        c.ret = Value{arr, c.rt.arrayType(c.rt.primitiveType(Elem::U1))};
        return true;
    });

    // ---- Collections: List<T> -----------------------------------------
    auto getList = [](Runtime& rt, u64 obj, ClrType* elem) -> Runtime::ListState* {
        auto it = rt.lists.find(obj);
        if (it != rt.lists.end()) return &it->second;
        Runtime::ListState st;
        st.elem = elem ? elem : rt.objectType();
        st.elemSize = st.elem->isValueType ? (st.elem->size ? st.elem->size : 8) : 8;
        auto [pos, ok] = rt.lists.emplace(obj, std::move(st));
        return &pos->second;
    };
    addType("System.Collections.Generic.List`1", ".ctor", 0, [getList](CallContext& c) {
        c.rt.lists[c.self] = Runtime::ListState{listElem(c),
            {}, 0, listElem(c)->isValueType ? (listElem(c)->size ? listElem(c)->size : 8) : 8};
        (void)getList;
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", ".ctor", 1, [getList](CallContext& c) {
        ClrType* e = listElem(c);
        Runtime::ListState st;
        st.elem = e;
        st.elemSize = e->isValueType ? (e->size ? e->size : 8) : 8;
        listEnsure(c.rt, st, (u32)std::max<s64>(0, argS32(c, 0)));
        c.rt.lists[c.self] = std::move(st);
        (void)getList;
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "get_Count", 0, [getList](CallContext& c) {
        retI32(c, (s32)getList(c.rt, c.self, listElem(c))->count);
        return true;
    });
    addType("System.Collections.Generic.List`1", "get_Capacity", 0, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        retI32(c, (s32)(ls->storage.size() / (ls->elemSize ? ls->elemSize : 1)));
        return true;
    });
    addType("System.Collections.Generic.List`1", "set_Capacity", 1, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        listEnsure(c.rt, *ls, (u32)std::max<s64>(0, argS32(c, 0)));
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "Add", 1, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        if (ls->count + 1 > ls->storage.size() / (ls->elemSize ? ls->elemSize : 1)) {
            u32 cap = (u32)(ls->storage.size() / (ls->elemSize ? ls->elemSize : 1));
            cap = cap < 4 ? 4 : cap * 2;
            if (!listEnsure(c.rt, *ls, cap)) {
                c.rt.throwManaged("System.OutOfMemoryException", "List capacity");
                return true;
            }
        }
        ls->count++;
        listSet(c.rt, *ls, ls->count - 1, argAt(c, 0));
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "AddRange", 1, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        for (u64 i = 0; i < len; i++) {
            Value v = arrayGet(c.rt, argAt(c, 0).bits, i);
            if (ls->count + 1 > ls->storage.size() / (ls->elemSize ? ls->elemSize : 1)) {
                u32 cap = (u32)(ls->storage.size() / (ls->elemSize ? ls->elemSize : 1));
                cap = cap < 4 ? 4 : cap * 2;
                listEnsure(c.rt, *ls, cap);
            }
            ls->count++;
            listSet(c.rt, *ls, ls->count - 1, v);
        }
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "get_Item", 1, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        const s32 i = argS32(c, 0);
        if (i < 0 || (u32)i >= ls->count) {
            c.rt.throwManaged("System.ArgumentOutOfRangeException", "List index");
            return true;
        }
        c.ret = listGet(c.rt, *ls, (u32)i);
        return true;
    });
    addType("System.Collections.Generic.List`1", "set_Item", 2, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        const s32 i = argS32(c, 0);
        if (i < 0 || (u32)i >= ls->count) {
            c.rt.throwManaged("System.ArgumentOutOfRangeException", "List index");
            return true;
        }
        listSet(c.rt, *ls, (u32)i, argAt(c, 1));
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "Contains", 1, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        for (u32 i = 0; i < ls->count; i++) {
            Value v = listGet(c.rt, *ls, i);
            if (valueEquals(c.rt, v, argAt(c, 0))) { retBool(c, true); return true; }
        }
        retBool(c, false);
        return true;
    });
    addType("System.Collections.Generic.List`1", "IndexOf", 1, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        for (u32 i = 0; i < ls->count; i++) {
            Value v = listGet(c.rt, *ls, i);
            if (valueEquals(c.rt, v, argAt(c, 0))) { retI32(c, (s32)i); return true; }
        }
        retI32(c, -1);
        return true;
    });
    addType("System.Collections.Generic.List`1", "Remove", 1, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        for (u32 i = 0; i < ls->count; i++) {
            Value v = listGet(c.rt, *ls, i);
            if (valueEquals(c.rt, v, argAt(c, 0))) {
                const size_t off = (size_t)i * ls->elemSize;
                const size_t remain = (size_t)(ls->count - i - 1) * ls->elemSize;
                if (remain) std::memmove(ls->storage.data() + off, ls->storage.data() + off + ls->elemSize, remain);
                ls->count--;
                retBool(c, true);
                return true;
            }
        }
        retBool(c, false);
        return true;
    });
    addType("System.Collections.Generic.List`1", "RemoveAt", 1, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        const s32 i = argS32(c, 0);
        if (i < 0 || (u32)i >= ls->count) { c.rt.throwManaged("System.ArgumentOutOfRangeException", "RemoveAt"); return true; }
        const size_t off = (size_t)i * ls->elemSize;
        const size_t remain = (size_t)(ls->count - (u32)i - 1) * ls->elemSize;
        if (remain) std::memmove(ls->storage.data() + off, ls->storage.data() + off + ls->elemSize, remain);
        ls->count--;
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "Clear", 0, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        ls->count = 0;
        std::fill(ls->storage.begin(), ls->storage.end(), (u8)0);
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "Insert", 2, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        const s32 i = argS32(c, 0);
        if (i < 0 || (u32)i > ls->count) { c.rt.throwManaged("System.ArgumentOutOfRangeException", "Insert"); return true; }
        if (ls->count + 1 > ls->storage.size() / (ls->elemSize ? ls->elemSize : 1)) {
            u32 cap = (u32)(ls->storage.size() / (ls->elemSize ? ls->elemSize : 1));
            cap = cap < 4 ? 4 : cap * 2;
            listEnsure(c.rt, *ls, cap);
        }
        const size_t off = (size_t)i * ls->elemSize;
        const size_t remain = (size_t)(ls->count - (u32)i) * ls->elemSize;
        if (remain) std::memmove(ls->storage.data() + off + ls->elemSize, ls->storage.data() + off, remain);
        ls->count++;
        listSet(c.rt, *ls, (u32)i, argAt(c, 1));
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "ToArray", 0, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        ClrType* e = ls->elem;
        const u64 arr = c.rt.allocArray(e, ls->count);
        u64 len = 0; ClrType* et = nullptr; u32 es = 0;
        readArray(c.rt, arr, len, et, es);
        if (ls->count && es == ls->elemSize)
            c.rt.writeGuest(arr + 24, ls->storage.data(), (size_t)ls->count * es);
        c.ret = Value{arr, c.rt.arrayType(e)};
        return true;
    });
    addType("System.Collections.Generic.List`1", "GetEnumerator", 0, [](CallContext& c) {
        ClrType* e = listElem(c);
        ClrType* en = c.rt.ensureBuiltinType("System.Collections.Generic.List`1/Enumerator");
        en = c.rt.makeGenericInstance(en, {e});
        const u64 p = retPayload(c, en);
        if (p) {
            c.rt.writeGuest<u64>(p, c.self);
            c.rt.writeGuest<s32>(p + 8, -1);
            c.rt.writeGuest<s32>(p + 12, 0);
        }
        return true;
    });
    addType("System.Collections.Generic.List`1/Enumerator", "MoveNext", 0, [getList](CallContext& c) {
        const u64 p = selfPayload(c);
        u64 list = 0;
        s32 index = -1;
        c.rt.readGuest<u64>(p, list);
        c.rt.readGuest<s32>(p + 8, index);
        ClrType* e = ownerOf(c) && !ownerOf(c)->args.empty() ? ownerOf(c)->args[0] : c.rt.objectType();
        Runtime::ListState* ls = getList(c.rt, list, e);
        index++;
        c.rt.writeGuest<s32>(p + 8, index);
        retBool(c, (u32)index < ls->count);
        return true;
    });
    addType("System.Collections.Generic.List`1/Enumerator", "get_Current", 0, [getList](CallContext& c) {
        const u64 p = selfPayload(c);
        u64 list = 0;
        s32 index = 0;
        c.rt.readGuest<u64>(p, list);
        c.rt.readGuest<s32>(p + 8, index);
        ClrType* e = ownerOf(c) && !ownerOf(c)->args.empty() ? ownerOf(c)->args[0] : c.rt.objectType();
        Runtime::ListState* ls = getList(c.rt, list, e);
        if (index < 0 || (u32)index >= ls->count) {
            c.rt.throwManaged("System.InvalidOperationException", "enumerator out of range");
            return true;
        }
        c.ret = listGet(c.rt, *ls, (u32)index);
        return true;
    });
    addType("System.Collections.Generic.List`1/Enumerator", "Dispose", 0, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Collections.Generic.List`1", "Sort", 0, [getList](CallContext& c) {
        Runtime::ListState* ls = getList(c.rt, c.self, listElem(c));
        auto less = [&](const Value& a, const Value& b) {
            ClrType* t = ls->elem;
            if (t->kind == TypeKind::String) {
                const std::u16string x = a.bits ? c.rt.readString(a.bits) : u"";
                const std::u16string y = b.bits ? c.rt.readString(b.bits) : u"";
                return x < y;
            }
            return (s64)a.bits < (s64)b.bits;
        };
        for (u32 i = 0; i + 1 < ls->count; i++) {
            for (u32 j = 0; j + 1 < ls->count - i; j++) {
                Value a = listGet(c.rt, *ls, j), b = listGet(c.rt, *ls, j + 1);
                if (less(b, a)) {
                    listSet(c.rt, *ls, j, b);
                    listSet(c.rt, *ls, j + 1, a);
                }
            }
        }
        retVoid(c);
        return true;
    });

    // ---- Collections: Dictionary<K,V> ----------------------------------
    auto getDict = [](Runtime& rt, u64 obj, ClrType* owner) -> Runtime::DictState* {
        auto it = rt.dictionaries.find(obj);
        if (it != rt.dictionaries.end()) return &it->second;
        Runtime::DictState st;
        st.keyType = (owner && owner->args.size() > 0) ? owner->args[0] : rt.objectType();
        st.valType = (owner && owner->args.size() > 1) ? owner->args[1] : rt.objectType();
        st.elemSize = st.keyType->isValueType ? (st.keyType->size ? st.keyType->size : 8) : 8;
        st.valSize = st.valType->isValueType ? (st.valType->size ? st.valType->size : 8) : 8;
        auto [pos, ok] = rt.dictionaries.emplace(obj, std::move(st));
        return &pos->second;
    };
    addType("System.Collections.Generic.Dictionary`2", ".ctor", 0, [](CallContext& c) {
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", ".ctor", 1, [](CallContext& c) {
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", ".ctor", 2, [](CallContext& c) {
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "get_Count", 0, [getDict](CallContext& c) {
        retI32(c, (s32)getDict(c.rt, c.self, ownerOf(c))->count);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "Add", 2, [getDict](CallContext& c) {
        Runtime::DictState* ds = getDict(c.rt, c.self, ownerOf(c));
        u32 idx = 0;
        if (dictFind(c.rt, *ds, argAt(c, 0), idx)) {
            c.rt.throwManaged("System.ArgumentException", "duplicate dictionary key");
            return true;
        }
        if (!dictEnsure(c.rt, *ds, ds->count + 1)) { c.rt.throwManaged("System.OutOfMemoryException", "dict"); return true; }
        dictSetAt(c.rt, *ds, ds->count, argAt(c, 0), argAt(c, 1));
        ds->count++;
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "set_Item", 2, [getDict](CallContext& c) {
        Runtime::DictState* ds = getDict(c.rt, c.self, ownerOf(c));
        u32 idx = 0;
        if (dictFind(c.rt, *ds, argAt(c, 0), idx)) {
            Value key, old;
            dictGet(c.rt, *ds, idx, key, old);
            storeBytes(c.rt, ds->valType, ds->vals.data() + (size_t)idx * ds->valSize,
                       argAt(c, 1));
            retVoid(c);
            return true;
        }
        if (!dictEnsure(c.rt, *ds, ds->count + 1)) { c.rt.throwManaged("System.OutOfMemoryException", "dict"); return true; }
        dictSetAt(c.rt, *ds, ds->count, argAt(c, 0), argAt(c, 1));
        ds->count++;
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "get_Item", 1, [getDict](CallContext& c) {
        Runtime::DictState* ds = getDict(c.rt, c.self, ownerOf(c));
        u32 idx = 0;
        if (!dictFind(c.rt, *ds, argAt(c, 0), idx)) {
            c.rt.throwManaged("System.Collections.Generic.KeyNotFoundException", "missing key");
            return true;
        }
        Value key, val;
        dictGet(c.rt, *ds, idx, key, val);
        c.ret = val;
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "TryGetValue", 2, [getDict](CallContext& c) {
        Runtime::DictState* ds = getDict(c.rt, c.self, ownerOf(c));
        u32 idx = 0;
        const bool found = dictFind(c.rt, *ds, argAt(c, 0), idx);
        Value key, val;
        if (found) dictGet(c.rt, *ds, idx, key, val);
        if (found) {
            if (argAt(c, 1).bits)
                c.rt.writeMemoryValue(c.rt.frame(), ds->valType, argAt(c, 1).bits, val);
        } else {
            std::vector<u8> zero(ds->valSize, 0);
            if (argAt(c, 1).bits) c.rt.writeGuest(argAt(c, 1).bits, zero.data(), ds->valSize);
        }
        retBool(c, found);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "ContainsKey", 1, [getDict](CallContext& c) {
        u32 idx = 0;
        retBool(c, dictFind(c.rt, *getDict(c.rt, c.self, ownerOf(c)), argAt(c, 0), idx));
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "Remove", 1, [getDict](CallContext& c) {
        Runtime::DictState* ds = getDict(c.rt, c.self, ownerOf(c));
        u32 idx = 0;
        if (!dictFind(c.rt, *ds, argAt(c, 0), idx)) { retBool(c, false); return true; }
        const size_t koff = (size_t)idx * ds->elemSize;
        const size_t krem = (size_t)(ds->count - idx - 1) * ds->elemSize;
        if (krem) std::memmove(ds->keys.data() + koff, ds->keys.data() + koff + ds->elemSize, krem);
        const size_t voff = (size_t)idx * ds->valSize;
        const size_t vrem = (size_t)(ds->count - idx - 1) * ds->valSize;
        if (vrem) std::memmove(ds->vals.data() + voff, ds->vals.data() + voff + ds->valSize, vrem);
        ds->count--;
        retBool(c, true);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "Clear", 0, [getDict](CallContext& c) {
        Runtime::DictState* ds = getDict(c.rt, c.self, ownerOf(c));
        ds->count = 0;
        std::fill(ds->keys.begin(), ds->keys.end(), (u8)0);
        std::fill(ds->vals.begin(), ds->vals.end(), (u8)0);
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "GetEnumerator", 0, [](CallContext& c) {
        ClrType* en = c.rt.ensureBuiltinType("System.Collections.Generic.Dictionary`2/Enumerator");
        const u64 p = retPayload(c, en);
        if (p) {
            c.rt.writeGuest<u64>(p, c.self);
            c.rt.writeGuest<s32>(p + 8, -1);
        }
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2/Enumerator", "MoveNext", 0, [getDict](CallContext& c) {
        const u64 p = selfPayload(c);
        u64 dict = 0;
        s32 index = -1;
        c.rt.readGuest<u64>(p, dict);
        c.rt.readGuest<s32>(p + 8, index);
        Runtime::DictState* ds = getDict(c.rt, dict, ownerOf(c));
        index++;
        c.rt.writeGuest<s32>(p + 8, index);
        retBool(c, (u32)index < ds->count);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2/Enumerator", "get_Current", 0, [getDict](CallContext& c) {
        const u64 p = selfPayload(c);
        u64 dict = 0;
        s32 index = 0;
        c.rt.readGuest<u64>(p, dict);
        c.rt.readGuest<s32>(p + 8, index);
        ClrType* owner = ownerOf(c);
        Runtime::DictState* ds = getDict(c.rt, dict, owner);
        if (index < 0 || (u32)index >= ds->count) {
            c.rt.throwManaged("System.InvalidOperationException", "dictionary enumerator");
            return true;
        }
        ClrType* kp = c.rt.ensureBuiltinType("System.Collections.Generic.KeyValuePair`2");
        kp = c.rt.makeGenericInstance(kp, {ds->keyType, ds->valType});
        const u64 out = retPayload(c, kp);
        Value key, val;
        dictGet(c.rt, *ds, (u32)index, key, val);
        std::vector<u8> kbuf(ds->elemSize, 0), vbuf(ds->valSize, 0);
        storeBytes(c.rt, ds->keyType, kbuf.data(), key);
        storeBytes(c.rt, ds->valType, vbuf.data(), val);
        c.rt.writeGuest(out, kbuf.data(), kbuf.size());
        const u32 voff = (ds->elemSize + 7) & ~7u;
        c.rt.writeGuest(out + voff, vbuf.data(), vbuf.size());
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2/Enumerator", "Dispose", 0, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Collections.Generic.KeyValuePair`2", "get_Key", 0, [getDict](CallContext& c) {
        ClrType* owner = ownerOf(c);
        ClrType* kt = owner && !owner->args.empty() ? owner->args[0] : c.rt.objectType();
        const u64 p = selfPayload(c);
        std::vector<u8> tmp(kt->isValueType ? (kt->size ? kt->size : 8) : 8);
        c.rt.readGuest(p, tmp.data(), tmp.size());
        c.ret = loadBytes(c.rt, kt, tmp.data(), (u32)tmp.size());
        (void)getDict;
        return true;
    });
    addType("System.Collections.Generic.KeyValuePair`2", "get_Value", 0, [getDict](CallContext& c) {
        ClrType* owner = ownerOf(c);
        ClrType* kt = owner && !owner->args.empty() ? owner->args[0] : c.rt.objectType();
        ClrType* vt = owner && owner->args.size() > 1 ? owner->args[1] : c.rt.objectType();
        const u32 ko = kt->isValueType ? (kt->size ? kt->size : 8) : 8;
        const u32 vo = (ko + 7) & ~7u;
        const u64 p = selfPayload(c);
        std::vector<u8> tmp(vt->isValueType ? (vt->size ? vt->size : 8) : 8);
        c.rt.readGuest(p + vo, tmp.data(), tmp.size());
        c.ret = loadBytes(c.rt, vt, tmp.data(), (u32)tmp.size());
        (void)getDict;
        return true;
    });

    // ---- System.Array --------------------------------------------------
    addType("System.Array", "get_Length", 0, [](CallContext& c) {
        u64 len = 0;
        c.rt.readGuest<u64>(c.self + 16, len);
        retI32(c, (s32)len);
        return true;
    });
    addType("System.Array", "get_LongLength", 0, [](CallContext& c) {
        u64 len = 0;
        c.rt.readGuest<u64>(c.self + 16, len);
        retI64(c, (s64)len);
        return true;
    });
    addType("System.Array", "GetLength", 1, [](CallContext& c) {
        u64 len = 0;
        c.rt.readGuest<u64>(c.self + 16, len);
        retI32(c, (s32)len);
        return true;
    });
    addType("System.Array", "GetValue", 1, [](CallContext& c) {
        Value v = arrayGet(c.rt, c.self, argU64(c, 0));
        ClrType* t = v.type;
        if (t && t->isValueType) retBoxedValue(c, t, v.bits);
        else c.ret = Value{v.bits, t ? t : c.rt.objectType(), false};
        return true;
    });
    addType("System.Array", "SetValue", 2, [](CallContext& c) {
        const Value& boxed = argAt(c, 1);
        Value raw = boxed;
        ClrType* t = boxed.type;
        if (t && t->isValueType) {
            if (boxed.boxed) {
                const u64 p = arena(c.rt, t->size ? t->size : 8);
                std::vector<u8> tmp(t->size ? t->size : 8);
                c.rt.readGuest(boxed.bits + 8, tmp.data(), tmp.size());
                c.rt.writeGuest(p, tmp.data(), tmp.size());
                raw = Value{p, t, false};
            }
        }
        arraySet(c.rt, c.self, argU64(c, 0), raw);
        retVoid(c);
        return true;
    });
    addType("System.Array", "Copy", 3, [](CallContext& c) {
        u64 slen = 0; ClrType* se = nullptr; u32 ses = 0;
        u64 dlen = 0; ClrType* de = nullptr; u32 des = 0;
        readArray(c.rt, argAt(c, 0).bits, slen, se, ses);
        readArray(c.rt, argAt(c, 1).bits, dlen, de, des);
        const u64 count = std::min<u64>(argU64(c, 2), std::min(slen, dlen));
        const u32 size = std::min(ses, des);
        if (count && size) {
            const size_t bytes = (size_t)count * size;
            std::vector<u8> tmp(bytes);
            c.rt.readGuest(argAt(c, 0).bits + 24, tmp.data(), bytes);
            c.rt.writeGuest(argAt(c, 1).bits + 24, tmp.data(), bytes);
        }
        retVoid(c);
        return true;
    });
    addType("System.Array", "Copy", 5, [](CallContext& c) {
        u64 slen = 0; ClrType* se = nullptr; u32 ses = 0;
        u64 dlen = 0; ClrType* de = nullptr; u32 des = 0;
        readArray(c.rt, argAt(c, 0).bits, slen, se, ses);
        readArray(c.rt, argAt(c, 2).bits, dlen, de, des);
        const u64 sidx = argU64(c, 1), didx = argU64(c, 3), count = argU64(c, 4);
        const u32 size = std::min(ses, des);
        if (count && size && sidx + count <= slen && didx + count <= dlen) {
            const size_t bytes = (size_t)count * size;
            std::vector<u8> tmp(bytes);
            c.rt.readGuest(argAt(c, 0).bits + 24 + sidx * ses, tmp.data(), bytes);
            c.rt.writeGuest(argAt(c, 2).bits + 24 + didx * des, tmp.data(), bytes);
        }
        retVoid(c);
        return true;
    });
    addType("System.Array", "Clear", 3, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        const u64 idx = argU64(c, 1), count = argU64(c, 2);
        if (idx + count <= len && es) {
            std::vector<u8> zero((size_t)count * es, 0);
            c.rt.writeGuest(argAt(c, 0).bits + 24 + idx * es, zero.data(), zero.size());
        }
        retVoid(c);
        return true;
    });
    addType("System.Array", "Resize", 2, [](CallContext& c) {
        u64 addr = argAt(c, 0).bits;
        u64 oldRef = 0;
        c.rt.readGuest<u64>(addr, oldRef);
        u64 oldLen = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, oldRef, oldLen, e, es);
        const u64 newLen = argU64(c, 1);
        if (!e) e = c.rt.objectType();
        const u64 arr = c.rt.allocArray(e, (u32)newLen);
        if (arr && oldRef) {
            const u64 count = std::min(newLen, oldLen);
            if (count && es) {
                std::vector<u8> tmp((size_t)count * es);
                c.rt.readGuest(oldRef + 24, tmp.data(), tmp.size());
                c.rt.writeGuest(arr + 24, tmp.data(), tmp.size());
            }
        }
        c.rt.writeGuest<u64>(addr, arr);
        retVoid(c);
        return true;
    });
    addType("System.Array", "Reverse", 1, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argAt(c, 0).bits, len, e, es);
        if (len > 1 && es) {
            std::vector<u8> tmp((size_t)len * es);
            c.rt.readGuest(argAt(c, 0).bits + 24, tmp.data(), tmp.size());
            std::vector<u8> swap(es);
            for (u64 i = 0; i < len / 2; i++) {
                std::memcpy(swap.data(), tmp.data() + (size_t)i * es, es);
                std::memcpy(tmp.data() + (size_t)i * es,
                            tmp.data() + (size_t)(len - i - 1) * es, es);
                std::memcpy(tmp.data() + (size_t)(len - i - 1) * es, swap.data(), es);
            }
            c.rt.writeGuest(argAt(c, 0).bits + 24, tmp.data(), tmp.size());
        }
        retVoid(c);
        return true;
    });
    addType("System.Array", "Clone", 0, [](CallContext& c) {
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, c.self, len, e, es);
        ClrType* elem = e ? e : c.rt.objectType();
        const u64 arr = c.rt.allocArray(elem, (u32)len);
        if (arr && len && es) {
            std::vector<u8> tmp((size_t)len * es);
            c.rt.readGuest(c.self + 24, tmp.data(), tmp.size());
            c.rt.writeGuest(arr + 24, tmp.data(), tmp.size());
        }
        c.ret = Value{arr, c.rt.arrayType(elem), false};
        return true;
    });
    addType("System.Array", "CreateInstance", 2, [](CallContext& c) {
        ClrType* elem = c.rt.typeFromObject(argU64(c, 0));
        const u64 len = argU64(c, 1);
        const u64 arr = c.rt.allocArray(elem, (u32)len);
        c.ret = Value{arr, c.rt.arrayType(elem)};
        return true;
    });

    // ---- System.Type ---------------------------------------------------
    addType("System.Type", "GetTypeFromHandle", 1, [](CallContext& c) {
        ClrType* t = c.rt.typeFromHandle(argU64(c, 0));
        retObj(c, c.rt.makeTypeObject(t), c.rt.ensureBuiltinType("System.Type"));
        return true;
    });
    addType("System.Type", "GetType", 1, [](CallContext& c) {
        ClrType* t = c.rt.typeByName(argUtf8(c, 0));
        if (!t) { c.ret = Value{0, c.rt.ensureBuiltinType("System.Type")}; return true; }
        retObj(c, c.rt.makeTypeObject(t), c.rt.ensureBuiltinType("System.Type"));
        return true;
    });
    addType("System.Type", "get_Name", 0, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retUtf8(c, t ? t->name : "");
        return true;
    });
    addType("System.Type", "get_FullName", 0, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retUtf8(c, t ? t->displayName() : "");
        return true;
    });
    addType("System.Type", "get_Namespace", 0, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retUtf8(c, t ? t->ns : "");
        return true;
    });
    addType("System.Type", "get_IsArray", 0, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retBool(c, t && t->kind == TypeKind::Array);
        return true;
    });
    addType("System.Type", "get_IsValueType", 0, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retBool(c, t && t->isValueType);
        return true;
    });
    addType("System.Type", "get_IsEnum", 0, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retBool(c, t && t->isEnum);
        return true;
    });
    addType("System.Type", "get_IsInterface", 0, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retBool(c, t && t->isInterface);
        return true;
    });
    addType("System.Type", "get_IsClass", 0, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retBool(c, t && !t->isValueType && !t->isInterface);
        return true;
    });
    addType("System.Type", "get_IsPrimitive", 0, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retBool(c, t && t->isPrimitive && !t->isEnum);
        return true;
    });
    addType("System.Type", "get_BaseType", 0, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retObj(c, c.rt.makeTypeObject(t ? t->base : nullptr), c.rt.ensureBuiltinType("System.Type"));
        return true;
    });
    addType("System.Type", "IsAssignableFrom", 1, [](CallContext& c) {
        ClrType* a = c.rt.typeFromObject(c.self);
        ClrType* b = c.rt.typeFromObject(argU64(c, 0));
        retBool(c, c.rt.assignable(b, a));
        return true;
    });
    addType("System.Type", "GetElementType", 0, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retObj(c, c.rt.makeTypeObject(t ? t->element : nullptr), c.rt.ensureBuiltinType("System.Type"));
        return true;
    });
    addType("System.Type", "op_Equality", 2, [](CallContext& c) {
        ClrType* a = c.rt.typeFromObject(argU64(c, 0));
        ClrType* b = c.rt.typeFromObject(argU64(c, 1));
        retBool(c, a && b && a == b);
        return true;
    });
    addType("System.Type", "op_Inequality", 2, [](CallContext& c) {
        ClrType* a = c.rt.typeFromObject(argU64(c, 0));
        ClrType* b = c.rt.typeFromObject(argU64(c, 1));
        retBool(c, !(a && b && a == b));
        return true;
    });
    addType("System.Type", "Equals", 1, [](CallContext& c) {
        ClrType* a = c.rt.typeFromObject(c.self);
        ClrType* b = c.rt.typeFromObject(argU64(c, 0));
        retBool(c, a && b && a == b);
        return true;
    });
    addType("System.Type", "GetHashCode", 0, [](CallContext& c) {
        retI32(c, (s32)c.self);
        return true;
    });
    addType("System.Type", "ToString", 0, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retUtf8(c, t ? t->displayName() : "");
        return true;
    });
    addType("System.Type", "GetMethod", 1, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        const std::string name = argUtf8(c, 0);
        MethodDesc* m = c.rt.findMethodByName(t, name, -1, false);
        if (!m) m = c.rt.findMethodByName(t, name, -1, true);
        ClrType* mi = c.rt.ensureBuiltinType("System.Reflection.MethodInfo");
        retObj(c, c.rt.makeMethodObject(m), mi);
        return true;
    });
    addType("System.Type", "GetMethod", 2, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        MethodDesc* m = c.rt.findMethodByName(t, argUtf8(c, 0), -1, false);
        if (!m) m = c.rt.findMethodByName(t, argUtf8(c, 0), -1, true);
        retObj(c, c.rt.makeMethodObject(m), c.rt.ensureBuiltinType("System.Reflection.MethodInfo"));
        return true;
    });

    // ---- Reflection: Assembly / MethodInfo ----------------------------
    auto assemblyFullName = [](Runtime& rt, Assembly* a) {
        return a->name + ", Version=" + a->version + ", Culture=neutral, PublicKeyToken=null";
    };
    addType("System.Reflection.Assembly", "Load", 1, [assemblyFullName](CallContext& c) {
        (void)assemblyFullName;
        const Value& v = argAt(c, 0);
        Assembly* a = nullptr;
        if (v.type && v.type->kind == TypeKind::Array) {
            u64 len = 0; ClrType* e = nullptr; u32 es = 0;
            readArray(c.rt, v.bits, len, e, es);
            std::vector<u8> bytes((size_t)len);
            if (len) c.rt.readGuest(v.bits + 24, bytes.data(), (size_t)len);
            std::string err;
            a = c.rt.loadAssemblyBytes(std::move(bytes), "<assembly-load>", "<memory>", err);
        } else {
            a = c.rt.resolveAssembly(argUtf8(c, 0), true);
        }
        if (!a) {
            c.rt.throwManaged("System.IO.FileNotFoundException", "assembly not found: " + argUtf8(c, 0));
            return true;
        }
        retObj(c, c.rt.makeAssemblyObject(a), c.rt.ensureBuiltinType("System.Reflection.Assembly"));
        return true;
    });
    addType("System.Reflection.Assembly", "LoadFrom", 1, [](CallContext& c) {
        const std::string path = argUtf8(c, 0);
        Assembly* a = c.rt.resolveAssembly(baseName(path), false);
        if (!a) {
            auto data = c.rt.machine().env().readFile(path);
            if (data) {
                std::string err;
                a = c.rt.loadAssemblyBytes(*data, path, path, err);
            }
        }
        if (!a) {
            c.rt.throwManaged("System.IO.FileNotFoundException", "assembly not found: " + path);
            return true;
        }
        retObj(c, c.rt.makeAssemblyObject(a), c.rt.ensureBuiltinType("System.Reflection.Assembly"));
        return true;
    });
    addType("System.Reflection.Assembly", "GetEntryPoint", 0, [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        MethodDesc* m = nullptr;
        if (a && a->entryToken) {
            TypeContext ctx;
            m = c.rt.resolveMethod(a, a->entryToken, ctx);
        }
        retObj(c, c.rt.makeMethodObject(m), c.rt.ensureBuiltinType("System.Reflection.MethodInfo"));
        return true;
    });
    addType("System.Reflection.Assembly", "get_FullName", 0, [assemblyFullName](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        retUtf8(c, a ? assemblyFullName(c.rt, a) : "");
        return true;
    });
    addType("System.Reflection.Assembly", "get_Location", 0, [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        retUtf8(c, a ? a->path : "");
        return true;
    });
    addType("System.Reflection.Assembly", "GetType", 1, [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        ClrType* t = nullptr;
        if (a) {
            auto it = a->typeByFullName.find(argUtf8(c, 0));
            if (it != a->typeByFullName.end()) t = it->second;
        }
        retObj(c, c.rt.makeTypeObject(t), c.rt.ensureBuiltinType("System.Type"));
        return true;
    });
    addType("System.Reflection.Assembly", "GetTypes", 0, [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        std::vector<ClrType*> types;
        if (a) {
            for (u32 i = 1; i <= a->md.rowCount(Table::TypeDef); i++)
                if (i < a->types.size() && a->types[i]) types.push_back(a->types[i]);
        }
        const u64 arr = c.rt.allocArray(c.rt.ensureBuiltinType("System.Type"), (u32)types.size());
        for (size_t i = 0; i < types.size(); i++)
            c.rt.writeGuest<u64>(arr + 24 + i * 8, c.rt.makeTypeObject(types[i]));
        c.ret = Value{arr, c.rt.arrayType(c.rt.ensureBuiltinType("System.Type"))};
        return true;
    });
    addType("System.Reflection.Assembly", "GetExecutingAssembly", 0, [](CallContext& c) {
        Assembly* a = c.rt.findAssembly(c.rt.assemblyName());
        retObj(c, c.rt.makeAssemblyObject(a), c.rt.ensureBuiltinType("System.Reflection.Assembly"));
        return true;
    });
    addType("System.Reflection.Assembly", "GetEntryAssembly", 0, [](CallContext& c) {
        Assembly* a = c.rt.findAssembly(c.rt.assemblyName());
        retObj(c, c.rt.makeAssemblyObject(a), c.rt.ensureBuiltinType("System.Reflection.Assembly"));
        return true;
    });
    addType("System.Reflection.Assembly", "op_Equality", 2, [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(argU64(c, 0));
        Assembly* b = c.rt.assemblyFromObject(argU64(c, 1));
        retBool(c, a && b && a == b);
        return true;
    });
    addType("System.Reflection.Assembly", "op_Inequality", 2, [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(argU64(c, 0));
        Assembly* b = c.rt.assemblyFromObject(argU64(c, 1));
        retBool(c, !(a && b && a == b));
        return true;
    });
    addType("System.Reflection.Assembly", "ToString", 0, [assemblyFullName](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        retUtf8(c, a ? assemblyFullName(c.rt, a) : "");
        return true;
    });
    addType("System.Reflection.MemberInfo", "get_Name", 0, [](CallContext& c) {
        MethodDesc* m = c.rt.methodFromObject(c.self);
        retUtf8(c, m ? m->name : "");
        return true;
    });
    addType("System.Reflection.MethodInfo", "op_Equality", 2, [](CallContext& c) {
        MethodDesc* a = c.rt.methodFromObject(argU64(c, 0));
        MethodDesc* b = c.rt.methodFromObject(argU64(c, 1));
        retBool(c, a && b && a == b);
        return true;
    });
    addType("System.Reflection.MethodInfo", "op_Inequality", 2, [](CallContext& c) {
        MethodDesc* a = c.rt.methodFromObject(argU64(c, 0));
        MethodDesc* b = c.rt.methodFromObject(argU64(c, 1));
        retBool(c, !(a && b && a == b));
        return true;
    });
    addType("System.Reflection.MethodBase", "Invoke", 2, [](CallContext& c) {
        MethodDesc* m = c.rt.methodFromObject(c.self);
        if (!m) { c.rt.throwManaged("System.NullReferenceException", "null MethodInfo"); return true; }
        std::vector<Value> callArgs;
        const u64 argsArr = argAt(c, 1).bits;
        u64 len = 0; ClrType* e = nullptr; u32 es = 0;
        readArray(c.rt, argsArr, len, e, es);
        std::vector<u64> byrefTemps;
        for (size_t i = 0; i < m->sig.params.size(); i++) {
            ClrType* pt = m->sig.params[i].resolvedType;
            Value boxed = i < len ? arrayGet(c.rt, argsArr, i) : Value{};
            if (pt && pt->kind == TypeKind::ByRef) {
                ClrType* inner = pt->element;
                const u32 size = inner && inner->isValueType ? (inner->size ? inner->size : 8) : 8;
                const u64 tmp = arena(c.rt, size);
                if (boxed.bits) {
                    std::vector<u8> tmpBytes(size);
                    c.rt.readGuest(boxed.bits + 8, tmpBytes.data(), size);
                    c.rt.writeGuest(tmp, tmpBytes.data(), size);
                }
                byrefTemps.push_back(tmp);
                callArgs.push_back(Value{tmp, inner, true});
            } else if (pt && pt->isValueType) {
                if (boxed.bits) {
                    const u64 p = arena(c.rt, pt->size ? pt->size : 8);
                    std::vector<u8> tmp(pt->size ? pt->size : 8);
                    c.rt.readGuest(boxed.bits + 8, tmp.data(), tmp.size());
                    c.rt.writeGuest(p, tmp.data(), tmp.size());
                    callArgs.push_back(Value{p, pt, false});
                } else {
                    const u64 p = arena(c.rt, pt->size ? pt->size : 8);
                    std::vector<u8> zero(pt->size ? pt->size : 8, 0);
                    c.rt.writeGuest(p, zero.data(), zero.size());
                    callArgs.push_back(Value{p, pt, false});
                }
            } else {
                callArgs.push_back(Value{boxed.bits, pt ? pt : c.rt.objectType(), false});
            }
        }
        const u64 target = argAt(c, 0).bits;
        Value out;
        if (m->isStatic) {
            if (!c.rt.invokeManagedSync(m, 0, std::move(callArgs), out)) return true;
        } else {
            if (!c.rt.invokeManagedSync(m, target, std::move(callArgs), out)) return true;
        }
        if (m->sig.ret.elem == Elem::Void) {
            c.ret = Value{0, c.rt.objectType()};
            return true;
        }
        ClrType* rt = m->sig.ret.resolvedType;
        if (rt && rt->isValueType) {
            const u64 boxed = c.rt.boxValue(rt, out.bits);
            Value v{boxed, rt, false};
            v.boxed = true;
            c.ret = v;
        } else {
            c.ret = Value{out.bits, rt ? rt : c.rt.objectType(), false};
        }
        return true;
    });
    addType("System.Reflection.MethodBase", "get_Name", 0, [](CallContext& c) {
        MethodDesc* m = c.rt.methodFromObject(c.self);
        retUtf8(c, m ? m->name : "");
        return true;
    });
    addType("System.Reflection.MethodInfo", "ToString", 0, [](CallContext& c) {
        MethodDesc* m = c.rt.methodFromObject(c.self);
        retUtf8(c, m ? m->displayName() : "");
        return true;
    });

    // ---- Exceptions ----------------------------------------------------
    addType("System.Exception", ".ctor", 0, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Exception", ".ctor", 1, [](CallContext& c) {
        c.rt.writeGuest<u64>(c.self + 8, argAt(c, 0).bits);
        retVoid(c);
        return true;
    });
    addType("System.Exception", "get_Message", 0, [](CallContext& c) {
        u64 msg = 0;
        c.rt.readGuest<u64>(c.self + 8, msg);
        if (!msg) { retUtf8(c, "Exception of type '" + (ownerOf(c) ? ownerOf(c)->displayName() : std::string("System.Exception")) + "' was thrown."); return true; }
        retStr(c, c.rt.readString(msg));
        return true;
    });
    addType("System.Exception", "ToString", 0, [](CallContext& c) {
        u64 msg = 0;
        c.rt.readGuest<u64>(c.self + 8, msg);
        std::string type = ownerOf(c) ? ownerOf(c)->displayName() : "System.Exception";
        retUtf8(c, type + ": " + (msg ? utf16ToUtf8(c.rt.readString(msg)) : std::string()));
        return true;
    });
    addType("System.Exception", "get_StackTrace", 0, [](CallContext& c) { retNullStr(c); return true; });

    // ---- AppDomain / ResolveEventArgs ---------------------------------
    addType("System.AppDomain", "get_CurrentDomain", 0, [](CallContext& c) {
        ClrType* t = c.rt.ensureBuiltinType("System.AppDomain");
        c.rt.ensureLayout(t);
        const u64 obj = c.rt.allocObject(t);
        retObj(c, obj, t);
        return true;
    });
    addType("System.AppDomain", "add_AssemblyResolve", 1, [](CallContext& c) {
        if (argAt(c, 0).bits) c.rt.assemblyResolveHandlers_.push_back(argAt(c, 0).bits);
        retVoid(c);
        return true;
    });
    addType("System.AppDomain", "remove_AssemblyResolve", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.ResolveEventArgs", "get_Name", 0, [](CallContext& c) {
        u64 s = 0;
        c.rt.readGuest<u64>(c.self + 8, s);
        retStr(c, c.rt.readString(s));
        return true;
    });

    // ---- Threading -----------------------------------------------------
    addType("System.Threading.Thread", ".ctor", 1, [](CallContext& c) {
        c.rt.writeGuest<u64>(c.self + 8, argAt(c, 0).bits);
        retVoid(c);
        return true;
    });
    addType("System.Threading.Thread", "Start", 0, [](CallContext& c) {
        u64 deleg = 0;
        c.rt.readGuest<u64>(c.self + 8, deleg);
        if (deleg) {
            Value ret;
            c.rt.invokeDelegate(deleg, {}, ret);
            c.rt.writeGuest<u64>(c.self + 8, 0);
        }
        retVoid(c);
        return true;
    });
    addType("System.Threading.Thread", "Join", 0, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Threading.Thread", "Join", 1, [](CallContext& c) { retBool(c, true); return true; });
    addType("System.Threading.Thread", "Sleep", 1, [](CallContext& c) {
        c.rt.machine().sleepThreadMs(std::max<s64>(0, argS32(c, 0)));
        retVoid(c);
        return true;
    });
    addType("System.Threading.Thread", "get_CurrentThread", 0, [](CallContext& c) {
        ClrType* t = c.rt.ensureBuiltinType("System.Threading.Thread");
        c.rt.ensureLayout(t);
        const u64 obj = c.rt.allocObject(t);
        c.rt.writeGuest<u64>(obj + 8, 1);
        retObj(c, obj, t);
        return true;
    });
    addType("System.Threading.Thread", "get_ManagedThreadId", 0, [](CallContext& c) { retI32(c, 1); return true; });
    addType("System.Threading.Thread", "set_CurrentCulture", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Threading.Thread", "set_CurrentUICulture", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Threading.Thread", "get_IsAlive", 0, [](CallContext& c) { retBool(c, false); return true; });
    addType("System.Threading.Thread", "Dispose", 0, [](CallContext& c) { retVoid(c); return true; });

    addType("System.Threading.Monitor", "Enter", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Threading.Monitor", "Exit", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Threading.Monitor", "TryEnter", 1, [](CallContext& c) { retBool(c, true); return true; });

    addType("System.Threading.WaitHandle", "WaitOne", 0, [](CallContext& c) { retBool(c, true); return true; });
    addType("System.Threading.WaitHandle", "WaitOne", 1, [](CallContext& c) { retBool(c, true); return true; });
    addType("System.Threading.WaitHandle", "WaitOne", 2, [](CallContext& c) { retBool(c, true); return true; });
    addType("System.Threading.WaitHandle", "Dispose", 0, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Threading.Mutex", ".ctor", 2, [](CallContext& c) {
        const std::string name = argAt(c, 1).bits ? argUtf8(c, 1) : "";
        auto& s = c.rt.syncObjects[name];
        s.mutex = true;
        s.owned = argBool(c, 0);
        retVoid(c);
        return true;
    });
    addType("System.Threading.Mutex", "ReleaseMutex", 0, [](CallContext& c) {
        retVoid(c);
        return true;
    });
    addType("System.Threading.Semaphore", ".ctor", 3, [](CallContext& c) {
        const std::string name = argAt(c, 2).bits ? argUtf8(c, 2) : "";
        auto& s = c.rt.syncObjects[name];
        s.mutex = false;
        s.count = argS32(c, 0);
        s.max = argS32(c, 1);
        retVoid(c);
        return true;
    });
    addType("System.Threading.Semaphore", "OpenExisting", 1, [](CallContext& c) {
        const std::string name = argUtf8(c, 0);
        if (c.rt.syncObjects.find(name) == c.rt.syncObjects.end()) {
            c.rt.throwManaged("System.Threading.WaitHandleCannotBeOpenedException", "semaphore not found: " + name);
            return true;
        }
        ClrType* t = c.rt.ensureBuiltinType("System.Threading.Semaphore");
        c.rt.ensureLayout(t);
        retObj(c, c.rt.allocObject(t), t);
        return true;
    });
    addType("System.Threading.Semaphore", "Release", 0, [](CallContext& c) {
        auto it = c.rt.syncObjects.find("");
        retI32(c, it == c.rt.syncObjects.end() ? 0 : it->second.count);
        return true;
    });
    addType("System.Threading.Semaphore", "Release", 1, [](CallContext& c) {
        retI32(c, 0);
        return true;
    });

    // ---- Diagnostics.Process ------------------------------------------
    addType("System.Diagnostics.Process", "GetCurrentProcess", 0, [](CallContext& c) {
        ClrType* t = c.rt.ensureBuiltinType("System.Diagnostics.Process");
        c.rt.ensureLayout(t);
        const u64 obj = c.rt.allocObject(t);
        c.rt.writeGuest<u64>(obj + 8, c.rt.machine().processId());
        c.rt.processes[obj] = Runtime::ProcessState{c.rt.machine().processId(), c.rt.samplePath()};
        retObj(c, obj, t);
        return true;
    });
    addType("System.Diagnostics.Process", "get_MainModule", 0, [](CallContext& c) {
        ClrType* t = c.rt.ensureBuiltinType("System.Diagnostics.ProcessModule");
        c.rt.ensureLayout(t);
        const u64 obj = c.rt.allocObject(t);
        const std::string path = c.rt.machine().imagePath();
        c.rt.writeGuest<u64>(obj + 8, c.rt.allocString(utf8ToUtf16(path)));
        retObj(c, obj, t);
        return true;
    });
    addType("System.Diagnostics.ProcessModule", "get_FileName", 0, [](CallContext& c) {
        u64 s = 0;
        c.rt.readGuest<u64>(c.self + 8, s);
        retStr(c, c.rt.readString(s));
        return true;
    });
    addType("System.Diagnostics.Process", "get_Id", 0, [](CallContext& c) {
        u64 id = 0;
        c.rt.readGuest<u64>(c.self + 8, id);
        retI32(c, (s32)id);
        return true;
    });
    addType("System.Diagnostics.Process", "get_HasExited", 0, [](CallContext& c) { retBool(c, true); return true; });
    addType("System.Diagnostics.Process", "get_ExitCode", 0, [](CallContext& c) { retI32(c, 0); return true; });
    addType("System.Diagnostics.Process", "WaitForExit", 0, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Diagnostics.Process", "WaitForExit", 1, [](CallContext& c) { retBool(c, true); return true; });
    addType("System.Diagnostics.Process", "Kill", 0, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Diagnostics.Process", "Dispose", 0, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Diagnostics.ProcessStartInfo", ".ctor", 0, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Diagnostics.ProcessStartInfo", ".ctor", 2, [](CallContext& c) {
        c.rt.writeGuest<u64>(c.self + 8, argAt(c, 0).bits);
        c.rt.writeGuest<u64>(c.self + 16, argAt(c, 1).bits);
        retVoid(c);
        return true;
    });
    addType("System.Diagnostics.ProcessStartInfo", "set_FileName", 1, [](CallContext& c) {
        c.rt.writeGuest<u64>(c.self + 8, argAt(c, 0).bits);
        retVoid(c);
        return true;
    });
    addType("System.Diagnostics.ProcessStartInfo", "get_FileName", 0, [](CallContext& c) {
        u64 s = 0;
        c.rt.readGuest<u64>(c.self + 8, s);
        retStr(c, c.rt.readString(s));
        return true;
    });
    addType("System.Diagnostics.ProcessStartInfo", "set_Arguments", 1, [](CallContext& c) {
        c.rt.writeGuest<u64>(c.self + 16, argAt(c, 0).bits);
        retVoid(c);
        return true;
    });
    addType("System.Diagnostics.ProcessStartInfo", "set_UseShellExecute", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Diagnostics.ProcessStartInfo", "set_CreateNoWindow", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Diagnostics.ProcessStartInfo", "set_WindowStyle", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Diagnostics.ProcessStartInfo", "set_RedirectStandardOutput", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Diagnostics.ProcessStartInfo", "set_RedirectStandardError", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Diagnostics.Process", "Start", 1, [](CallContext& c) {
        const u64 psi = argAt(c, 0).bits;
        std::string file, args;
        if (psi) {
            u64 fs = 0, as = 0;
            c.rt.readGuest<u64>(psi + 8, fs);
            c.rt.readGuest<u64>(psi + 16, as);
            file = utf16ToUtf8(c.rt.readString(fs));
            args = utf16ToUtf8(c.rt.readString(as));
        }
        ClrType* t = c.rt.ensureBuiltinType("System.Diagnostics.Process");
        c.rt.ensureLayout(t);
        const u64 obj = c.rt.allocObject(t);
        const u32 pid = c.rt.nextProcessId++;
        c.rt.writeGuest<u64>(obj + 8, pid);
        c.rt.processes[obj] = Runtime::ProcessState{pid, file};
        c.rt.notice("[proc] managed Process.Start recorded (not executed): " + file +
                    (args.empty() ? "" : " " + args));
        c.rt.logApiRecord("Process.Start", file + " " + args, "recorded pid " + std::to_string(pid), pid);
        retObj(c, obj, t);
        return true;
    });
    addType("System.Diagnostics.Process", "Start", 2, [](CallContext& c) {
        const std::string file = argUtf8(c, 0) + " " + argUtf8(c, 1);
        c.rt.notice("[proc] managed Process.Start recorded (not executed): " + file);
        c.rt.logApiRecord("Process.Start", file, "recorded", 0);
        retVoid(c);
        return true;
    });

    // ---- Security.Principal -------------------------------------------
    // The emulated token is an ordinary, authenticated interactive user, which
    // is what a freshly-created Windows account looks like. Nothing here is
    // elevated, so only User is in role and Administrator (544) answers false.
    addType("System.Security.Principal.WindowsIdentity", "GetCurrent", 0, [](CallContext& c) {
        ClrType* t = c.rt.ensureBuiltinType("System.Security.Principal.WindowsIdentity");
        c.rt.ensureLayout(t);
        const u64 obj = c.rt.allocObject(t);
        if (obj) {
            const std::string name = c.rt.machine().profile().computerName + "\\" +
                                     c.rt.machine().profile().userName;
            c.rt.writeGuest<u64>(obj + 8, c.rt.allocString(utf8ToUtf16(name)));
        }
        retObj(c, obj, t);
        return true;
    });
    addType("System.Security.Principal.WindowsIdentity", "get_Name", 0, [](CallContext& c) {
        u64 s = 0;
        c.rt.readGuest<u64>(c.self + 8, s);
        retStr(c, c.rt.readString(s));
        return true;
    });
    addType("System.Security.Principal.WindowsIdentity", "get_IsAuthenticated", 0, [](CallContext& c) {
        retBool(c, c.self != 0);
        return true;
    });
    addType("System.Security.Principal.WindowsPrincipal", ".ctor", 1, [](CallContext& c) {
        // The token is a constant in this runtime; the constructor's only real
        // work is the null-identity rejection .NET performs.
        if (!argAt(c, 0).bits) {
            c.rt.throwManaged("System.ArgumentNullException", "identity");
            return true;
        }
        retVoid(c);
        return true;
    });
    addType("System.Security.Principal.WindowsPrincipal", "IsInRole", 1, [](CallContext& c) {
        // WindowsBuiltInRole.User == 545; every other built-in role needs a
        // privilege this token does not hold.
        retBool(c, argS32(c, 0) == 545);
        return true;
    });

    // ---- Marshal / RuntimeHelpers -------------------------------------
    addType("System.Runtime.InteropServices.Marshal", "GetLastWin32Error", 0, [](CallContext& c) {
        retI32(c, (s32)c.rt.lastWin32Error());
        return true;
    });
    addType("System.Runtime.InteropServices.Marshal", "AllocHGlobal", 1, [](CallContext& c) {
        u64 addr = 0;
        std::string err;
        if (!c.rt.allocHeap(std::max<u64>(1, argU64(c, 0)), 8, addr, err)) {
            c.rt.throwManaged("System.OutOfMemoryException", err);
            return true;
        }
        std::vector<u8> zero(std::max<u64>(1, argU64(c, 0)), 0);
        c.rt.writeGuest(addr, zero.data(), zero.size());
        retInt(c, Elem::I, addr);
        return true;
    });
    addType("System.Runtime.InteropServices.Marshal", "FreeHGlobal", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Runtime.InteropServices.Marshal", "PtrToStringUni", 1, [](CallContext& c) {
        std::u16string s;
        u64 p = argU64(c, 0);
        for (u32 i = 0; i < 8192 && p; i++) {
            u16 ch = 0;
            if (!c.rt.readGuest<u16>(p + i * 2, ch) || ch == 0) break;
            s.push_back((char16_t)ch);
        }
        retStr(c, s);
        return true;
    });
    addType("System.Runtime.InteropServices.Marshal", "PtrToStringAnsi", 1, [](CallContext& c) {
        std::string s;
        u64 p = argU64(c, 0);
        for (u32 i = 0; i < 8192 && p; i++) {
            u8 ch = 0;
            if (!c.rt.readGuest<u8>(p + i, ch) || ch == 0) break;
            s += (char)ch;
        }
        retUtf8(c, s);
        return true;
    });
    addType("System.Runtime.InteropServices.Marshal", "PtrToStringAuto", 1, [](CallContext& c) {
        retUtf8(c, "?");
        return true;
    });
    addType("System.Runtime.InteropServices.Marshal", "StringToHGlobalUni", 1, [](CallContext& c) {
        const std::u16string s = argU16(c, 0);
        u64 addr = 0; std::string err;
        if (!c.rt.allocHeap((s.size() + 1) * 2, 8, addr, err)) { retInt(c, Elem::I, 0); return true; }
        for (size_t i = 0; i < s.size(); i++) c.rt.writeGuest<u16>(addr + i * 2, (u16)s[i]);
        c.rt.writeGuest<u16>(addr + s.size() * 2, 0);
        retInt(c, Elem::I, addr);
        return true;
    });
    addType("System.Runtime.InteropServices.Marshal", "StringToHGlobalAnsi", 1, [](CallContext& c) {
        const std::string s = argUtf8(c, 0);
        u64 addr = 0; std::string err;
        if (!c.rt.allocHeap(s.size() + 1, 8, addr, err)) { retInt(c, Elem::I, 0); return true; }
        c.rt.writeGuest(addr, s.data(), s.size() + 1);
        retInt(c, Elem::I, addr);
        return true;
    });
    addType("System.Runtime.InteropServices.Marshal", "ReadInt32", 1, [](CallContext& c) {
        s32 v = 0; c.rt.readGuest<s32>(argU64(c, 0), v); retI32(c, v); return true;
    });
    addType("System.Runtime.InteropServices.Marshal", "WriteInt32", 2, [](CallContext& c) {
        c.rt.writeGuest<s32>(argU64(c, 0), (s32)argS32(c, 1)); retVoid(c); return true;
    });
    addType("System.Runtime.InteropServices.Marshal", "ReadByte", 1, [](CallContext& c) {
        u8 v = 0; c.rt.readGuest<u8>(argU64(c, 0), v); retInt(c, Elem::U1, v); return true;
    });
    addType("System.Runtime.InteropServices.Marshal", "WriteByte", 2, [](CallContext& c) {
        c.rt.writeGuest<u8>(argU64(c, 0), (u8)argU64(c, 1)); retVoid(c); return true;
    });
    addType("System.Runtime.InteropServices.Marshal", "SizeOf", 1, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(argU64(c, 0));
        retI32(c, (s32)(t && t->isValueType ? (t->size ? t->size : 8) : 8));
        return true;
    });
    addType("System.Runtime.CompilerServices.RuntimeHelpers", "InitializeArray", 2, [](CallContext& c) {
        FieldDesc* f = c.rt.fieldFromHandle(argU64(c, 1));
        if (!f || !f->owner || !f->owner->assembly) { retVoid(c); return true; }
        for (u32 i = 1; i <= f->owner->assembly->md.rowCount(Table::FieldRVA); i++) {
            FieldRVARow rv = f->owner->assembly->md.fieldRVA(i);
            if (rv.field != f->row) continue;
            const u64 arr = argAt(c, 0).bits;
            u64 len = 0; ClrType* e = nullptr; u32 es = 0;
            readArray(c.rt, arr, len, e, es);
            u32 off = 0;
            if (f->owner->assembly->md.image().rvaToOffset(rv.rva, off)) {
                const std::vector<u8>& d = f->owner->assembly->pe.data;
                const u64 n = std::min<u64>((u64)len * es, d.size() - off);
                if (n) c.rt.writeGuest(arr + 24, d.data() + off, (size_t)n);
            }
            break;
        }
        retVoid(c);
        return true;
    });
    addType("System.Runtime.CompilerServices.RuntimeHelpers", "GetHashCode", 1, [](CallContext& c) {
        retI32(c, (s32)argU64(c, 0));
        return true;
    });
    addType("System.Runtime.CompilerServices.RuntimeHelpers", "RunClassConstructor", 1, [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(argU64(c, 0));
        c.rt.ensureInitialized(t, &c.rt.frame());
        retVoid(c);
        return true;
    });

    // ---- Globalization / Interlocked ----------------------------------
    addType("System.Globalization.CultureInfo", ".ctor", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.Globalization.CultureInfo", "get_Name", 0, [](CallContext& c) { retUtf8(c, "en-US"); return true; });
    addType("System.Threading.Interlocked", "Increment", 1, [](CallContext& c) {
        s32 v = 0; c.rt.readGuest<s32>(argU64(c, 0), v); v++;
        c.rt.writeGuest<s32>(argU64(c, 0), v); retI32(c, v); return true;
    });
    addType("System.Threading.Interlocked", "Decrement", 1, [](CallContext& c) {
        s32 v = 0; c.rt.readGuest<s32>(argU64(c, 0), v); v--;
        c.rt.writeGuest<s32>(argU64(c, 0), v); retI32(c, v); return true;
    });
    addType("System.Threading.Interlocked", "Add", 2, [](CallContext& c) {
        s32 v = 0; c.rt.readGuest<s32>(argU64(c, 0), v); v += argS32(c, 1);
        c.rt.writeGuest<s32>(argU64(c, 0), v); retI32(c, v); return true;
    });

    installWinFormsShims(add);
    installReflectionShims(add);
    installLinqShims(add);
    installIoShims(add);
    installThreadingShims(add);
    installCollectionsShims(add);
    installTextShims(add);
    installBufferShims(add);
    installConsoleShims(add);
}

} // namespace emu::clr
