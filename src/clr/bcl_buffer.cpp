// Registered by bcl.cpp: array/byte buffer and primitive conversion surface.
//
// System.Buffer, ArraySegment<T>, the BitConverter overloads bcl.cpp does not
// register, BitArray, the hash providers a packer decrypts with, and the GC /
// Environment members that only report state. Guest arrays are read through the
// shared header layout (element id at +8, element size at +12, length at +16,
// payload at +24) exactly like bcl_io.cpp and bcl_collections.cpp.
//
// Objects whose BCL type is fabricated at run time have no instance fields in
// this runtime, so BitArray and ArraySegment state is keyed by the guest object
// address, the scheme ResourceManager in bcl_reflection.cpp already uses.
#include "clr/runtime.h"

#include "clr/text.h"
#include "runtime/machine.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace emu::clr {

namespace {

// Array declarations and BlockCopy counts arrive from guest IL; nothing below
// may size a host allocation from them without a ceiling.
constexpr u64 kMaxElements = 0x04000000u;   // matching bcl_collections.cpp
constexpr u64 kMaxCopyBytes = 64ull << 20;  // one BlockCopy call
constexpr u64 kCopyChunk = 64ull << 10;     // host buffer per memcpy

Value& argAt(CallContext& c, size_t i) { return c.args[i]; }
u64 argU64(CallContext& c, size_t i) { return argAt(c, i).bits; }
s32 argS32(CallContext& c, size_t i) { return (s32)argAt(c, i).bits; }
s64 argS64(CallContext& c, size_t i) { return (s64)argAt(c, i).bits; }
bool argBool(CallContext& c, size_t i) { return argAt(c, i).bits != 0; }

std::string argUtf8(CallContext& c, size_t i)
{
    return utf16ToUtf8(c.rt.readString(argAt(c, i).bits));
}

void retVoid(CallContext& c) { c.ret = Value{}; }
void retInt(CallContext& c, Elem e, u64 v) { c.ret = Value{v, c.rt.primitiveType(e)}; }
void retI32(CallContext& c, s32 v) { retInt(c, Elem::I4, (u64)(s64)v); }
void retI64(CallContext& c, s64 v) { retInt(c, Elem::I8, (u64)v); }
void retBool(CallContext& c, bool v) { retInt(c, Elem::Bool, v ? 1 : 0); }
void retChar(CallContext& c, u16 ch) { retInt(c, Elem::Char, (u64)ch); }
void retSingle(CallContext& c, u32 bits) { retInt(c, Elem::R4, (u64)bits); }
void retDoubleBits(CallContext& c, u64 bits) { retInt(c, Elem::R8, bits); }
void retStr(CallContext& c, const std::u16string& s)
{
    c.ret = Value{c.rt.allocString(s), c.rt.stringType(), false};
}
void retUtf8(CallContext& c, const std::string& s) { retStr(c, utf8ToUtf16(s)); }
void retObj(CallContext& c, u64 obj, ClrType* t)
{
    c.ret = Value{obj, t ? t : c.rt.objectType(), false};
}

bool fail(CallContext& c, const char* typeName, const std::string& message)
{
    c.rt.throwManaged(typeName, message);
    return true;
}

bool argOutOfRange(CallContext& c, const char* what)
{
    return fail(c, "System.ArgumentOutOfRangeException", std::string("BlockCopy: ") + what);
}

// Array header: element id +8, element size +12, length +16, payload +24.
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
    return len <= kMaxElements;
}

// Total payload bytes, saturating rather than wrapping: a corrupt header must
// not turn a bounds check into a pass.
u64 arrayBytes(u64 len, u32 elemSize)
{
    if (!elemSize) return 0;
    if (len > kMaxElements) return 0;
    return len * (u64)elemSize;
}

ClrType* byteArrayType(Runtime& rt) { return rt.arrayType(rt.primitiveType(Elem::U1)); }

u64 makeByteArray(Runtime& rt, const std::vector<u8>& bytes)
{
    const u64 arr = rt.allocArray(rt.primitiveType(Elem::U1), (u32)bytes.size());
    if (arr && !bytes.empty()) rt.writeGuest(arr + 24, bytes.data(), bytes.size());
    return arr;
}

bool readByteArray(Runtime& rt, u64 arr, std::vector<u8>& out, std::string& err)
{
    u64 len = 0;
    ClrType* elem = nullptr;
    u32 elemSize = 0;
    if (!readArray(rt, arr, len, elem, elemSize)) {
        err = "not an array";
        return false;
    }
    if (elemSize != 1) {
        err = "not a byte array";
        return false;
    }
    const u64 bytes = arrayBytes(len, elemSize);
    if (bytes > kMaxCopyBytes) {
        err = "byte array too large";
        return false;
    }
    out.assign((size_t)bytes, 0);
    if (bytes && !rt.readGuest(arr + 24, out.data(), (size_t)bytes)) {
        err = "unreadable array payload";
        return false;
    }
    return true;
}

// ---- digests ------------------------------------------------------------
// Packer decoders derive keys from the digest, so these are the real
// algorithms over the guest bytes, not placeholders. Kept free of runtime
// types: pure u8*/size_t in, fixed buffer out.

inline u32 rotl32(u32 x, int n) { return (x << n) | (x >> (32 - n)); }
inline u32 rotr32(u32 x, int n) { return (x >> n) | (x << (32 - n)); }

void digestMd5(const u8* data, size_t len, u8 out[16])
{
    static const u32 k[64] = {
        0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au,
        0xa8304613u, 0xfd469501u, 0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
        0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u, 0xf61e2562u, 0xc040b340u,
        0x265e5a51u, 0xe9b6c7aau, 0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
        0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu, 0xa9e3e905u, 0xfcefa3f8u,
        0x676f02d9u, 0x8d2a4c8au, 0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
        0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u, 0x289b7ec6u, 0xeaa127fau,
        0xd4ef3085u, 0x04881d05u, 0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
        0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u,
        0xffeff47du, 0x85845dd1u, 0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
        0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u};
    static const int s[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                              5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
                              4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                              6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
    u32 h0 = 0x67452301u, h1 = 0xefcdab89u, h2 = 0x98badcfeu, h3 = 0x10325476u;

    const u64 padLen = ((u64)len + 9 + 63) / 64 * 64;
    std::vector<u8> msg((size_t)padLen, 0);
    if (len) std::memcpy(msg.data(), data, len);
    msg[len] = 0x80;
    const u64 bits = (u64)len * 8;
    for (int i = 0; i < 8; i++) msg[(size_t)(padLen - 8 + (u64)i)] = (u8)(bits >> (8 * i));

    for (size_t off = 0; off < msg.size(); off += 64) {
        u32 m[16];
        for (int i = 0; i < 16; i++) {
            const u8* p = msg.data() + off + (size_t)i * 4;
            m[i] = (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
        }
        u32 a = h0, b = h1, cc = h2, d = h3;
        for (int i = 0; i < 64; i++) {
            u32 f = 0;
            int g = 0;
            if (i < 16) {
                f = (b & cc) | (~b & d);
                g = i;
            } else if (i < 32) {
                f = (d & b) | (~d & cc);
                g = (5 * i + 1) & 15;
            } else if (i < 48) {
                f = b ^ cc ^ d;
                g = (3 * i + 5) & 15;
            } else {
                f = cc ^ (b | ~d);
                g = (7 * i) & 15;
            }
            const u32 tmp = d;
            d = cc;
            cc = b;
            b = b + rotl32(a + f + k[i] + m[g], s[i]);
            a = tmp;
        }
        h0 += a;
        h1 += b;
        h2 += cc;
        h3 += d;
    }
    const u32 hs[4] = {h0, h1, h2, h3};
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++) out[i * 4 + j] = (u8)(hs[i] >> (8 * j));
}

void digestSha1(const u8* data, size_t len, u8 out[20])
{
    u32 h[5] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u};

    const u64 padLen = ((u64)len + 9 + 63) / 64 * 64;
    std::vector<u8> msg((size_t)padLen, 0);
    if (len) std::memcpy(msg.data(), data, len);
    msg[len] = 0x80;
    const u64 bits = (u64)len * 8;
    for (int i = 0; i < 8; i++)
        msg[(size_t)(padLen - 1 - (u64)i)] = (u8)(bits >> (8 * i));

    for (size_t off = 0; off < msg.size(); off += 64) {
        u32 w[80];
        for (int i = 0; i < 16; i++) {
            const u8* p = msg.data() + off + (size_t)i * 4;
            w[i] = ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
        }
        for (int i = 16; i < 80; i++) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        u32 a = h[0], b = h[1], c2 = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            u32 f = 0, k = 0;
            if (i < 20) {
                f = (b & c2) | (~b & d);
                k = 0x5a827999u;
            } else if (i < 40) {
                f = b ^ c2 ^ d;
                k = 0x6ed9eba1u;
            } else if (i < 60) {
                f = (b & c2) | (b & d) | (c2 & d);
                k = 0x8f1bbcdcu;
            } else {
                f = b ^ c2 ^ d;
                k = 0xca62c1d6u;
            }
            const u32 tmp = rotl32(a, 5) + f + e + k + w[i];
            e = d;
            d = c2;
            c2 = rotl32(b, 30);
            b = a;
            a = tmp;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c2;
        h[3] += d;
        h[4] += e;
    }
    for (int i = 0; i < 5; i++)
        for (int j = 0; j < 4; j++) out[i * 4 + j] = (u8)(h[i] >> (24 - 8 * j));
}

void digestSha256(const u8* data, size_t len, u8 out[32])
{
    static const u32 k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
        0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
        0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
        0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
        0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};
    u32 h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};

    const u64 padLen = ((u64)len + 9 + 63) / 64 * 64;
    std::vector<u8> msg((size_t)padLen, 0);
    if (len) std::memcpy(msg.data(), data, len);
    msg[len] = 0x80;
    const u64 bits = (u64)len * 8;
    for (int i = 0; i < 8; i++)
        msg[(size_t)(padLen - 1 - (u64)i)] = (u8)(bits >> (8 * i));

    for (size_t off = 0; off < msg.size(); off += 64) {
        u32 w[64];
        for (int i = 0; i < 16; i++) {
            const u8* p = msg.data() + off + (size_t)i * 4;
            w[i] = ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
        }
        for (int i = 16; i < 64; i++) {
            const u32 s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const u32 s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        u32 a = h[0], b = h[1], c2 = h[2], d = h[3];
        u32 e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            const u32 S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const u32 ch = (e & f) ^ (~e & g);
            const u32 t1 = hh + S1 + ch + k[i] + w[i];
            const u32 S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const u32 maj = (a & b) ^ (a & c2) ^ (b & c2);
            const u32 t2 = S0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c2;
            c2 = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c2;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 4; j++) out[i * 4 + j] = (u8)(h[i] >> (24 - 8 * j));
}

// ---- shim-owned object state -------------------------------------------

struct BitArrayState {
    std::vector<u8> bits;   // one byte per bit keeps Get/Set index arithmetic honest
};

struct ArraySegmentState {
    u64 array = 0;
    s32 offset = 0;
    s32 count = 0;
};

std::map<u64, BitArrayState> bitArrays;
std::map<u64, ArraySegmentState> arraySegments;

BitArrayState* bitArrayOf(Runtime& rt, u64 obj)
{
    if (!obj) return nullptr;
    auto it = bitArrays.find(obj);
    if (it != bitArrays.end()) return &it->second;
    return nullptr;
}

ArraySegmentState* segmentOf(Runtime& rt, u64 obj)
{
    if (!obj) return nullptr;
    auto it = arraySegments.find(obj);
    if (it != arraySegments.end()) return &it->second;
    return nullptr;
}

// Digest selection by the receiver's declared name; MD5.Create returns an
// instance of the type Create was called on, so the name is the algorithm.
enum class Digest { None, Md5, Sha1, Sha256 };

Digest digestFor(const std::string& typeName)
{
    if (typeName == "System.Security.Cryptography.MD5" ||
        typeName == "System.Security.Cryptography.MD5CryptoServiceProvider")
        return Digest::Md5;
    if (typeName == "System.Security.Cryptography.SHA1" ||
        typeName == "System.Security.Cryptography.SHA1CryptoServiceProvider" ||
        typeName == "System.Security.Cryptography.SHA1Managed")
        return Digest::Sha1;
    if (typeName == "System.Security.Cryptography.SHA256" ||
        typeName == "System.Security.Cryptography.SHA256CryptoServiceProvider" ||
        typeName == "System.Security.Cryptography.SHA256Managed")
        return Digest::Sha256;
    return Digest::None;
}

std::string typeFullName(ClrType* t)
{
    if (!t) return {};
    if (t->genericDef) return t->genericDef->fullName();
    return t->fullName();
}

// Reference equality with value-type payload and string content folded in, the
// shape System.Object.Equals uses.
bool refEquals(Runtime& rt, const Value& a, const Value& b)
{
    if (a.bits == b.bits) return true;
    if (!a.bits || !b.bits) return false;
    ClrType* at = a.type ? a.type : rt.runtimeTypeOf(a.bits);
    ClrType* bt = b.type ? b.type : rt.runtimeTypeOf(b.bits);
    if (at && at->kind == TypeKind::String && bt && bt->kind == TypeKind::String)
        return rt.readString(a.bits) == rt.readString(b.bits);
    if (at && bt && at->isValueType && at->id == bt->id) {
        const u32 size = at->size ? at->size : 8;
        std::vector<u8> x(size, 0), y(size, 0);
        if (!rt.readGuest(a.bits, x.data(), size)) return false;
        if (!rt.readGuest(b.bits, y.data(), size)) return false;
        return x == y;
    }
    return false;
}

u64 makeBuiltinObject(Runtime& rt, const char* typeName)
{
    return rt.allocObject(rt.ensureBuiltinType(typeName));
}

} // namespace

void installBufferShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add)
{
    auto addType = [&](const std::string& typeName, const std::string& method, int arity,
                       std::function<bool(CallContext&)> fn) {
        add(typeName + "::" + method + "/" + std::to_string(arity), std::move(fn));
    };

    // ---- System.Buffer --------------------------------------------------
    addType("System.Buffer", "BlockCopy", 5, [](CallContext& c) {
        const u64 src = argU64(c, 0), dst = argU64(c, 2);
        if (!src || !dst)
            return fail(c, "System.ArgumentNullException", "BlockCopy: null array");
        u64 slen = 0, dlen = 0;
        ClrType* se = nullptr;
        ClrType* de = nullptr;
        u32 ses = 0, des = 0;
        if (!readArray(c.rt, src, slen, se, ses) || !readArray(c.rt, dst, dlen, de, des))
            return fail(c, "System.ArgumentException", "BlockCopy: unreadable array header");
        if (!ses || !des || !se || !de || !se->isPrimitive || !de->isPrimitive)
            return fail(c, "System.ArgumentException", "BlockCopy: arrays must be primitive");
        if (ses != des)
            return fail(c, "System.ArgumentException", "BlockCopy: element sizes differ");

        const s64 srcOff = argS64(c, 1), dstOff = argS64(c, 3), count = argS64(c, 4);
        if (srcOff < 0) return argOutOfRange(c, "srcOffset is negative");
        if (dstOff < 0) return argOutOfRange(c, "dstOffset is negative");
        if (count < 0) return argOutOfRange(c, "count is negative");
        const u64 n = (u64)count;
        if (n > kMaxCopyBytes)
            return fail(c, "System.ArgumentException", "BlockCopy: count exceeds the copy limit");
        const u64 srcBytes = arrayBytes(slen, ses), dstBytes = arrayBytes(dlen, des);
        if (n > srcBytes || (u64)srcOff > srcBytes - n)
            return fail(c, "System.ArgumentException",
                        "BlockCopy: srcOffset + count exceeds the source length");
        if (n > dstBytes || (u64)dstOff > dstBytes - n)
            return fail(c, "System.ArgumentException",
                        "BlockCopy: dstOffset + count exceeds the destination length");

        std::vector<u8> buf((size_t)std::min<u64>(n, kCopyChunk));
        u64 done = 0;
        while (done < n) {
            const u64 step = std::min<u64>(n - done, (u64)buf.size());
            if (!c.rt.readGuest(src + 24 + (u64)srcOff + done, buf.data(), (size_t)step))
                return fail(c, "System.ArgumentException", "BlockCopy: source unreadable");
            if (!c.rt.writeGuest(dst + 24 + (u64)dstOff + done, buf.data(), (size_t)step))
                return fail(c, "System.ArgumentException", "BlockCopy: destination unwritable");
            done += step;
        }
        retVoid(c);
        return true;
    });

    addType("System.Buffer", "ByteLength", 1, [](CallContext& c) {
        const u64 arr = argU64(c, 0);
        if (!arr) return fail(c, "System.ArgumentNullException", "ByteLength: null array");
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArray(c.rt, arr, len, elem, elemSize) || !elem || !elem->isPrimitive)
            return fail(c, "System.ArgumentException", "ByteLength: array must be primitive");
        retI32(c, (s32)arrayBytes(len, elemSize));
        return true;
    });

    addType("System.Buffer", "GetByte", 2, [](CallContext& c) {
        const u64 arr = argU64(c, 0);
        if (!arr) return fail(c, "System.ArgumentNullException", "GetByte: null array");
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArray(c.rt, arr, len, elem, elemSize) || !elem || !elem->isPrimitive)
            return fail(c, "System.ArgumentException", "GetByte: array must be primitive");
        const s64 index = argS64(c, 1);
        const u64 bytes = arrayBytes(len, elemSize);
        if (index < 0 || (u64)index >= bytes)
            return fail(c, "System.ArgumentOutOfRangeException", "GetByte: index outside array");
        u8 v = 0;
        c.rt.readGuest<u8>(arr + 24 + (u64)index, v);
        retInt(c, Elem::U1, v);
        return true;
    });

    addType("System.Buffer", "SetByte", 3, [](CallContext& c) {
        const u64 arr = argU64(c, 0);
        if (!arr) return fail(c, "System.ArgumentNullException", "SetByte: null array");
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArray(c.rt, arr, len, elem, elemSize) || !elem || !elem->isPrimitive)
            return fail(c, "System.ArgumentException", "SetByte: array must be primitive");
        const s64 index = argS64(c, 1);
        const u64 bytes = arrayBytes(len, elemSize);
        if (index < 0 || (u64)index >= bytes)
            return fail(c, "System.ArgumentOutOfRangeException", "SetByte: index outside array");
        c.rt.writeGuest<u8>(arr + 24 + (u64)index, (u8)argU64(c, 2));
        retVoid(c);
        return true;
    });

    // ---- System.ArraySegment`1 -----------------------------------------
    // The fabricated BCL type carries no fields, so the triples live host-side
    // keyed by the guest object address.
    addType("System.ArraySegment`1", ".ctor", 3, [](CallContext& c) {
        if (!c.self) return fail(c, "System.NullReferenceException", "ArraySegment ctor on null");
        ArraySegmentState st;
        st.array = argU64(c, 0);
        st.offset = argS32(c, 1);
        st.count = argS32(c, 2);
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (st.array && !readArray(c.rt, st.array, len, elem, elemSize))
            return fail(c, "System.ArgumentException", "ArraySegment: bad array");
        if (st.offset < 0 || st.count < 0 || (u64)st.offset + (u64)st.count > len)
            return fail(c, "System.ArgumentException", "ArraySegment: range outside the array");
        arraySegments[c.self] = st;
        retVoid(c);
        return true;
    });
    addType("System.ArraySegment`1", "get_Array", 0, [](CallContext& c) {
        ArraySegmentState* st = segmentOf(c.rt, c.self);
        retObj(c, st ? st->array : 0, c.rt.objectType());
        return true;
    });
    addType("System.ArraySegment`1", "get_Offset", 0, [](CallContext& c) {
        ArraySegmentState* st = segmentOf(c.rt, c.self);
        retI32(c, st ? st->offset : 0);
        return true;
    });
    addType("System.ArraySegment`1", "get_Count", 0, [](CallContext& c) {
        ArraySegmentState* st = segmentOf(c.rt, c.self);
        retI32(c, st ? st->count : 0);
        return true;
    });

    // ---- System.BitConverter: the overloads bcl.cpp leaves out ---------
    addType("System.BitConverter", "GetBytes", 2, [](CallContext& c) {
        // (value, byte[] destination): the little-endian bytes land in the
        // caller's buffer; the count is returned so an `int` declaration binds.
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
        const u64 dst = argU64(c, 1);
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!dst || !readArray(c.rt, dst, len, elem, elemSize) || elemSize != 1)
            return fail(c, "System.ArgumentException", "GetBytes: destination is not a byte[]");
        std::vector<u8> bytes((size_t)size, 0);
        for (u32 i = 0; i < size; i++) bytes[i] = (u8)((v.bits >> (i * 8)) & 0xFF);
        const u32 n = (u32)std::min<u64>(size, len);
        if (n) c.rt.writeGuest(dst + 24, bytes.data(), n);
        retI32(c, (s32)n);
        return true;
    });

    auto readAt = [](CallContext& c, u32 count, u64& out) -> bool {
        const u64 arr = argU64(c, 0);
        if (!arr) {
            fail(c, "System.ArgumentNullException", "BitConverter: null array");
            return false;
        }
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArray(c.rt, arr, len, elem, elemSize)) {
            fail(c, "System.ArgumentException", "BitConverter: unreadable array");
            return false;
        }
        const s64 off = argS64(c, 1);
        const u64 bytes = arrayBytes(len, elemSize);
        if (off < 0 || (u64)off > bytes || (u64)count > bytes - (u64)off) {
            fail(c, "System.ArgumentOutOfRangeException",
                 "BitConverter: offset outside the array");
            return false;
        }
        u64 v = 0;
        if (!c.rt.readGuest(arr + 24 + (u64)off, &v, count)) {
            fail(c, "System.ArgumentException", "BitConverter: unreadable payload");
            return false;
        }
        out = v;
        return true;
    };

    addType("System.BitConverter", "ToInt16", 2, [readAt](CallContext& c) {
        u64 v = 0;
        if (!readAt(c, 2, v)) return true;
        retInt(c, Elem::I2, (u64)(s64)(s16)(u16)v);
        return true;
    });
    addType("System.BitConverter", "ToChar", 2, [readAt](CallContext& c) {
        u64 v = 0;
        if (!readAt(c, 2, v)) return true;
        retChar(c, (u16)v);
        return true;
    });
    addType("System.BitConverter", "ToUInt64", 2, [readAt](CallContext& c) {
        u64 v = 0;
        if (!readAt(c, 8, v)) return true;
        retInt(c, Elem::U8, v);
        return true;
    });
    addType("System.BitConverter", "ToSingle", 2, [readAt](CallContext& c) {
        u64 v = 0;
        if (!readAt(c, 4, v)) return true;
        retSingle(c, (u32)v);
        return true;
    });
    addType("System.BitConverter", "ToBoolean", 2, [](CallContext& c) {
        const u64 arr = argU64(c, 0);
        if (!arr) {
            fail(c, "System.ArgumentNullException", "ToBoolean: null array");
            return true;
        }
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArray(c.rt, arr, len, elem, elemSize)) {
            fail(c, "System.ArgumentException", "ToBoolean: unreadable array");
            return true;
        }
        const s64 off = argS64(c, 1);
        const u64 bytes = arrayBytes(len, elemSize);
        if (off < 0 || (u64)off >= bytes) {
            fail(c, "System.ArgumentOutOfRangeException", "ToBoolean: offset outside the array");
            return true;
        }
        u8 v = 0;
        c.rt.readGuest<u8>(arr + 24 + (u64)off, v);
        retBool(c, v != 0);
        return true;
    });
    addType("System.BitConverter", "ToString", 2, [](CallContext& c) {
        const u64 arr = argU64(c, 0);
        if (!arr) {
            fail(c, "System.ArgumentNullException", "ToString: null array");
            return true;
        }
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArray(c.rt, arr, len, elem, elemSize)) {
            fail(c, "System.ArgumentException", "ToString: unreadable array");
            return true;
        }
        const s64 start = argS64(c, 1);
        if (start < 0 || (u64)start > len) {
            fail(c, "System.ArgumentOutOfRangeException", "ToString: startIndex outside the array");
            return true;
        }
        std::string out;
        for (u64 i = (u64)start; i < len; i++) {
            if (i != (u64)start) out += "-";
            u8 b = 0;
            c.rt.readGuest<u8>(arr + 24 + i, b);
            char buf[4];
            std::snprintf(buf, sizeof(buf), "%02X", b);
            out += buf;
        }
        retUtf8(c, out);
        return true;
    });
    addType("System.BitConverter", "DoubleToInt64Bits", 1, [](CallContext& c) {
        retI64(c, (s64)argU64(c, 0));
        return true;
    });
    addType("System.BitConverter", "Int64BitsToDouble", 1, [](CallContext& c) {
        retDoubleBits(c, argU64(c, 0));
        return true;
    });

    // ---- System.Collections.BitArray ------------------------------------
    addType("System.Collections.BitArray", ".ctor", 1, [](CallContext& c) {
        if (!c.self) return fail(c, "System.NullReferenceException", "BitArray ctor on null");
        const Value& p = argAt(c, 0);
        BitArrayState st;
        if (p.type && p.type->kind == TypeKind::Array) {
            u64 len = 0;
            ClrType* elem = nullptr;
            u32 elemSize = 0;
            if (!readArray(c.rt, p.bits, len, elem, elemSize))
                return fail(c, "System.ArgumentException", "BitArray: bad bool[]");
            st.bits.assign((size_t)len, 0);
            for (u64 i = 0; i < len; i++) {
                u8 b = 0;
                c.rt.readGuest<u8>(p.bits + 24 + i * (elemSize ? elemSize : 1), b);
                st.bits[(size_t)i] = b ? 1 : 0;
            }
        } else {
            const s64 length = argS64(c, 0);
            if (length < 0)
                return fail(c, "System.ArgumentOutOfRangeException", "BitArray: negative length");
            if ((u64)length > kMaxElements)
                return fail(c, "System.ArgumentException", "BitArray: length exceeds the limit");
            st.bits.assign((size_t)length, 0);
        }
        bitArrays[c.self] = std::move(st);
        retVoid(c);
        return true;
    });
    addType("System.Collections.BitArray", ".ctor", 2, [](CallContext& c) {
        if (!c.self) return fail(c, "System.NullReferenceException", "BitArray ctor on null");
        const s64 length = argS64(c, 0);
        if (length < 0)
            return fail(c, "System.ArgumentOutOfRangeException", "BitArray: negative length");
        if ((u64)length > kMaxElements)
            return fail(c, "System.ArgumentException", "BitArray: length exceeds the limit");
        BitArrayState st;
        st.bits.assign((size_t)length, argBool(c, 1) ? 1 : 0);
        bitArrays[c.self] = std::move(st);
        retVoid(c);
        return true;
    });

    auto bitLength = [](CallContext& c) -> s32 {
        BitArrayState* st = bitArrayOf(c.rt, c.self);
        return st ? (s32)st->bits.size() : 0;
    };
    addType("System.Collections.BitArray", "get_Length", 0, [bitLength](CallContext& c) {
        retI32(c, bitLength(c));
        return true;
    });
    addType("System.Collections.BitArray", "get_Count", 0, [bitLength](CallContext& c) {
        retI32(c, bitLength(c));
        return true;
    });
    addType("System.Collections.BitArray", "Get", 1, [](CallContext& c) {
        BitArrayState* st = bitArrayOf(c.rt, c.self);
        if (!st) return fail(c, "System.NullReferenceException", "BitArray.Get on unset object");
        const s64 index = argS64(c, 0);
        if (index < 0 || (u64)index >= st->bits.size())
            return fail(c, "System.ArgumentOutOfRangeException", "BitArray: index outside length");
        retBool(c, st->bits[(size_t)index] != 0);
        return true;
    });
    addType("System.Collections.BitArray", "get_Item", 1, [](CallContext& c) {
        BitArrayState* st = bitArrayOf(c.rt, c.self);
        if (!st) return fail(c, "System.NullReferenceException", "BitArray indexer on unset object");
        const s64 index = argS64(c, 0);
        if (index < 0 || (u64)index >= st->bits.size())
            return fail(c, "System.ArgumentOutOfRangeException", "BitArray: index outside length");
        retBool(c, st->bits[(size_t)index] != 0);
        return true;
    });
    auto setBit = [](CallContext& c, size_t index, bool value) {
        BitArrayState* st = bitArrayOf(c.rt, c.self);
        if (!st) return fail(c, "System.NullReferenceException", "BitArray.Set on unset object");
        if (index >= st->bits.size())
            return fail(c, "System.ArgumentOutOfRangeException", "BitArray: index outside length");
        st->bits[index] = value ? 1 : 0;
        retVoid(c);
        return true;
    };
    addType("System.Collections.BitArray", "Set", 2, [setBit](CallContext& c) {
        const s64 index = argS64(c, 0);
        if (index < 0)
            return fail(c, "System.ArgumentOutOfRangeException", "BitArray: index outside length");
        return setBit(c, (size_t)index, argBool(c, 1));
    });
    addType("System.Collections.BitArray", "set_Item", 2, [setBit](CallContext& c) {
        const s64 index = argS64(c, 0);
        if (index < 0)
            return fail(c, "System.ArgumentOutOfRangeException", "BitArray: index outside length");
        return setBit(c, (size_t)index, argBool(c, 1));
    });
    addType("System.Collections.BitArray", "SetAll", 1, [](CallContext& c) {
        BitArrayState* st = bitArrayOf(c.rt, c.self);
        if (!st) return fail(c, "System.NullReferenceException", "BitArray.SetAll on unset object");
        std::fill(st->bits.begin(), st->bits.end(), (u8)(argBool(c, 0) ? 1 : 0));
        retVoid(c);
        return true;
    });

    auto bitwise = [](CallContext& c, int op) -> bool {
        BitArrayState* st = bitArrayOf(c.rt, c.self);
        if (!st) return fail(c, "System.NullReferenceException", "BitArray op on unset object");
        if (op < 0) {   // Not: no other operand
            for (u8& b : st->bits) b = (u8)(b ? 0 : 1);
            retVoid(c);
            return true;
        }
        const u64 otherObj = argU64(c, 0);
        if (!otherObj)
            return fail(c, "System.ArgumentNullException", "BitArray: null operand");
        BitArrayState* other = bitArrayOf(c.rt, otherObj);
        if (!other)
            return fail(c, "System.ArgumentException", "BitArray: operand is not a BitArray");
        if (other->bits.size() != st->bits.size())
            return fail(c, "System.ArgumentException",
                        "BitArray: operands must have the same length");
        for (size_t i = 0; i < st->bits.size(); i++) {
            const u8 x = st->bits[i] ? 1 : 0, y = other->bits[i] ? 1 : 0;
            switch (op) {
            case 0: st->bits[i] = (u8)(x & y); break;
            case 1: st->bits[i] = (u8)(x | y); break;
            default: st->bits[i] = (u8)(x ^ y); break;
            }
        }
        retVoid(c);
        return true;
    };
    addType("System.Collections.BitArray", "And", 1,
            [bitwise](CallContext& c) { return bitwise(c, 0); });
    addType("System.Collections.BitArray", "Or", 1,
            [bitwise](CallContext& c) { return bitwise(c, 1); });
    addType("System.Collections.BitArray", "Xor", 1,
            [bitwise](CallContext& c) { return bitwise(c, 2); });
    addType("System.Collections.BitArray", "Not", 0,
            [bitwise](CallContext& c) { return bitwise(c, -1); });

    // ---- hash providers -------------------------------------------------
    // Create() returns an instance of the type it was called on so the later
    // ComputeHash dispatch lands on the same name and the digest is known.
    auto createHash = [](CallContext& c) -> bool {
        ClrType* owner = c.owner ? c.owner : c.rt.ensureBuiltinType("System.Security.Cryptography.SHA256");
        retObj(c, c.rt.allocObject(owner), owner);
        return true;
    };
    addType("System.Security.Cryptography.MD5", "Create", 0, createHash);
    addType("System.Security.Cryptography.SHA1", "Create", 0, createHash);
    addType("System.Security.Cryptography.SHA256", "Create", 0, createHash);

    auto digestBytes = [](CallContext& c, const std::vector<u8>& data, s32 start,
                          s32 count) -> bool {
        const Digest kind = digestFor(typeFullName(c.owner));
        if (kind == Digest::None)
            return fail(c, "System.NotSupportedException",
                        "ComputeHash: no digest for " + typeFullName(c.owner));
        if (start < 0 || count < 0 || (u64)start + (u64)count > data.size())
            return fail(c, "System.ArgumentException", "ComputeHash: range outside the buffer");
        static const u8 kEmpty = 0;
        const u8* base = data.empty() ? &kEmpty : data.data();
        std::vector<u8> digest(kind == Digest::Md5 ? 16 : kind == Digest::Sha1 ? 20 : 32, 0);
        if (kind == Digest::Md5) digestMd5(base + (size_t)start, (size_t)count, digest.data());
        else if (kind == Digest::Sha1) digestSha1(base + (size_t)start, (size_t)count, digest.data());
        else digestSha256(base + (size_t)start, (size_t)count, digest.data());
        const u64 arr = makeByteArray(c.rt, digest);
        retObj(c, arr, byteArrayType(c.rt));
        return true;
    };
    auto computeHashRange = [digestBytes](CallContext& c, s32 start, s32 count) -> bool {
        std::vector<u8> data;
        std::string err;
        if (!readByteArray(c.rt, argU64(c, 0), data, err))
            return fail(c, "System.ArgumentException", "ComputeHash: " + err);
        return digestBytes(c, data, start, count);
    };
    const char* hashes[] = {"System.Security.Cryptography.MD5",
                            "System.Security.Cryptography.MD5CryptoServiceProvider",
                            "System.Security.Cryptography.SHA1",
                            "System.Security.Cryptography.SHA1CryptoServiceProvider",
                            "System.Security.Cryptography.SHA1Managed",
                            "System.Security.Cryptography.SHA256",
                            "System.Security.Cryptography.SHA256CryptoServiceProvider",
                            "System.Security.Cryptography.SHA256Managed"};
    for (const char* name : hashes) {
        const std::string hashName = name;
        addType(hashName, "ComputeHash", 1, [computeHashRange](CallContext& c) {
            std::vector<u8> data;
            std::string err;
            if (!readByteArray(c.rt, argU64(c, 0), data, err))
                return fail(c, "System.ArgumentException", "ComputeHash: " + err);
            if (data.size() > kMaxCopyBytes)
                return fail(c, "System.ArgumentException", "ComputeHash: buffer too large");
            return computeHashRange(c, 0, (s32)std::min<u64>(data.size(), 0x7FFFFFFFull));
        });
        addType(hashName, "ComputeHash", 3, [computeHashRange](CallContext& c) {
            return computeHashRange(c, argS32(c, 1), argS32(c, 2));
        });
        addType(hashName, "get_HashSize", 0, [hashName](CallContext& c) {
            const Digest kind = digestFor(hashName);
            retI32(c, (s32)(kind == Digest::Md5 ? 128 : kind == Digest::Sha1 ? 160 : 256));
            return true;
        });
    }

    // ---- RuntimeHelpers ------------------------------------------------
    // InitializeArray / GetHashCode / RunClassConstructor already live in
    // bcl.cpp; only Equals(object, object) is missing.
    addType("System.Runtime.CompilerServices.RuntimeHelpers", "Equals", 2, [](CallContext& c) {
        retBool(c, refEquals(c.rt, argAt(c, 0), argAt(c, 1)));
        return true;
    });

    // ---- System.GC: never blocks ---------------------------------------
    addType("System.GC", "Collect", 0, [](CallContext& c) { retVoid(c); return true; });
    addType("System.GC", "Collect", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.GC", "get_MaxGeneration", 0, [](CallContext& c) { retI32(c, 2); return true; });
    addType("System.GC", "KeepAlive", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.GC", "SuppressFinalize", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.GC", "ReRegisterForFinalize", 1, [](CallContext& c) { retVoid(c); return true; });
    addType("System.GC", "WaitForPendingFinalizers", 0, [](CallContext& c) {
        retVoid(c);
        return true;
    });

    // ---- Environment gaps ----------------------------------------------
    addType("System.Environment", "get_TickCount64", 0, [](CallContext& c) {
        retI64(c, (s64)c.rt.machine().tickCount64());
        return true;
    });
    addType("System.Environment", "GetEnvironmentVariable", 2, [](CallContext& c) {
        const std::string name = argUtf8(c, 0);
        auto it = c.rt.envVars.find(name);
        if (it == c.rt.envVars.end()) {
            if (!argAt(c, 1).bits) {
                c.ret = Value{0, c.rt.stringType(), false};
                return true;
            }
            retUtf8(c, argUtf8(c, 1));
            return true;
        }
        retUtf8(c, it->second);
        return true;
    });
    addType("System.Environment", "SetEnvironmentVariable", 2, [](CallContext& c) {
        const std::string name = argUtf8(c, 0);
        if (argAt(c, 1).bits) c.rt.envVars[name] = argUtf8(c, 1);
        else c.rt.envVars.erase(name);
        retVoid(c);
        return true;
    });
    addType("System.Environment", "get_Version", 0, [](CallContext& c) {
        const u64 obj = makeBuiltinObject(c.rt, "System.Version");
        retObj(c, obj, c.rt.ensureBuiltinType("System.Version"));
        return true;
    });
    addType("System.Environment", "get_OSVersion", 0, [](CallContext& c) {
        const u64 obj = makeBuiltinObject(c.rt, "System.OperatingSystem");
        retObj(c, obj, c.rt.ensureBuiltinType("System.OperatingSystem"));
        return true;
    });
    addType("System.Environment", "get_StackTrace", 0, [](CallContext& c) {
        // Not a member of System.Environment in .NET; registered so a
        // fabricated memberref reports "no frames" rather than a fault.
        retUtf8(c, "");
        return true;
    });
    addType("System.Version", "ToString", 0, [](CallContext& c) {
        retUtf8(c, "4.0.30319.42000");
        return true;
    });
    addType("System.OperatingSystem", "ToString", 0, [](CallContext& c) {
        retUtf8(c, "Microsoft Windows NT 10.0.19045.0");
        return true;
    });
}

} // namespace emu::clr
