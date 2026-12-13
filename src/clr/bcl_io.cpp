// System.IO stream, binary/text reader and writer surface. File-backed streams
// live entirely in the sandbox virtual filesystem owned by Machine::env(); no
// host path is ever touched. State that cannot live in the guest object (a
// fabricated BCL type has no instance fields here) is keyed by the guest
// object address, like the ResourceManager state in bcl_reflection.cpp.
#include "clr/runtime.h"

#include "clr/text.h"
#include "runtime/machine.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace emu::clr {

namespace {

// A single Read/Write call and a stream's backing store are both bounded: the
// count arrives from guest IL and must never size an allocation directly.
constexpr u64 kMaxChunk = 16ull << 20;
constexpr u64 kMaxStreamBytes = 64ull << 20;
constexpr int kMaxTreeDepth = 32;
constexpr size_t kMaxTreeEntries = 4096;

Value& argAt(CallContext& c, size_t i) { return c.args[i]; }

u64 argU64(CallContext& c, size_t i) { return argAt(c, i).bits; }
s32 argS32(CallContext& c, size_t i) { return (s32)argAt(c, i).bits; }
s64 argS64(CallContext& c, size_t i) { return (s64)argAt(c, i).bits; }
bool argBool(CallContext& c, size_t i) { return argAt(c, i).bits != 0; }

std::string argUtf8(CallContext& c, size_t i)
{
    return utf16ToUtf8(c.rt.readString(argAt(c, i).bits));
}

std::u16string argU16(CallContext& c, size_t i) { return c.rt.readString(argAt(c, i).bits); }

void retVoid(CallContext& c) { c.ret = Value{}; }
void retI32(CallContext& c, s32 v) { c.ret = Value{(u64)(s64)v, c.rt.primitiveType(Elem::I4)}; }
void retU32(CallContext& c, u32 v) { c.ret = Value{(u64)v, c.rt.primitiveType(Elem::U4)}; }
void retI64(CallContext& c, s64 v) { c.ret = Value{(u64)v, c.rt.primitiveType(Elem::I8)}; }
void retBool(CallContext& c, bool v)
{
    c.ret = Value{(u64)(v ? 1 : 0), c.rt.primitiveType(Elem::Bool)};
}
void retChar(CallContext& c, u16 ch) { c.ret = Value{(u64)ch, c.rt.primitiveType(Elem::Char)}; }
void retSingle(CallContext& c, float f)
{
    u32 bits = 0;
    std::memcpy(&bits, &f, 4);
    c.ret = Value{(u64)bits, c.rt.primitiveType(Elem::R4)};
}
void retDouble(CallContext& c, double d)
{
    u64 bits = 0;
    std::memcpy(&bits, &d, 8);
    c.ret = Value{bits, c.rt.primitiveType(Elem::R8)};
}
void retStr(CallContext& c, const std::u16string& s)
{
    c.ret = Value{c.rt.allocString(s), c.rt.stringType(), false};
}
void retUtf8(CallContext& c, const std::string& s) { retStr(c, utf8ToUtf16(s)); }
void retNullStr(CallContext& c) { c.ret = Value{0, c.rt.stringType(), false}; }
void retObj(CallContext& c, u64 obj, ClrType* t)
{
    c.ret = Value{obj, t ? t : c.rt.objectType(), false};
}

bool fail(CallContext& c, const char* typeName, const std::string& message)
{
    c.rt.throwManaged(typeName, message);
    return true;
}

// Array header layout shared by every shim file: element id at +8, element
// size at +12, length at +16, payload at +24.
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

u64 makeStringArray(Runtime& rt, const std::vector<std::string>& items)
{
    ClrType* s = rt.stringType();
    const u64 arr = rt.allocArray(s, (u32)items.size());
    if (arr) {
        for (size_t i = 0; i < items.size(); i++) {
            rt.writeGuest<u64>(arr + 24 + (u64)i * 8, rt.allocString(utf8ToUtf16(items[i])));
        }
    }
    return arr;
}

// ---- stream state -------------------------------------------------------

Runtime::FileStreamState* fsOf(Runtime& rt, u64 obj)
{
    if (!obj) return nullptr;
    auto it = rt.fileStreams.find(obj);
    return it == rt.fileStreams.end() ? nullptr : &it->second;
}

Runtime::MemoryStreamState* msOf(Runtime& rt, u64 obj)
{
    if (!obj) return nullptr;
    auto it = rt.memoryStreams.find(obj);
    return it == rt.memoryStreams.end() ? nullptr : &it->second;
}

// MemoryStreamState carries no closed flag, so a close is recorded here and the
// backing bytes are kept: ToArray must still answer after Dispose.
struct MemFlags {
    const Runtime* rt = nullptr;
    bool closed = false;
};
std::map<u64, MemFlags> memFlags;

bool msClosed(Runtime& rt, u64 obj)
{
    auto it = memFlags.find(obj);
    return it != memFlags.end() && it->second.rt == &rt && it->second.closed;
}

void setMsClosed(Runtime& rt, u64 obj, bool closed)
{
    MemFlags f;
    f.rt = &rt;
    f.closed = closed;
    memFlags[obj] = f;
}

bool streamClosed(Runtime& rt, u64 obj)
{
    if (Runtime::FileStreamState* fs = fsOf(rt, obj)) return fs->closed;
    return msOf(rt, obj) != nullptr && msClosed(rt, obj);
}

struct StreamView {
    std::vector<u8>* data = nullptr;
    u64* pos = nullptr;
    bool canRead = false;
    bool canWrite = false;
    bool canSeek = false;
};

bool viewOf(Runtime& rt, u64 obj, StreamView& out)
{
    if (Runtime::FileStreamState* fs = fsOf(rt, obj)) {
        out.data = &fs->data;
        out.pos = &fs->pos;
        const bool open = !fs->closed;
        out.canRead = fs->canRead && open;
        out.canWrite = fs->canWrite && open;
        out.canSeek = open;
        return true;
    }
    if (Runtime::MemoryStreamState* ms = msOf(rt, obj)) {
        out.data = &ms->data;
        out.pos = &ms->pos;
        const bool open = !msClosed(rt, obj);
        out.canRead = open;
        out.canWrite = open;
        out.canSeek = open;
        return true;
    }
    return false;
}

void flushFile(Runtime& rt, Runtime::FileStreamState& st)
{
    if (st.closed || !st.canWrite) return;
    rt.machine().env().writeFile(st.path, st.data);
    st.dirty = false;
}

void flushIfFile(Runtime& rt, u64 obj)
{
    if (Runtime::FileStreamState* fs = fsOf(rt, obj)) {
        fs->dirty = true;
        flushFile(rt, *fs);
    }
}

void closeStream(Runtime& rt, u64 obj)
{
    if (Runtime::FileStreamState* fs = fsOf(rt, obj)) {
        flushFile(rt, *fs);
        fs->closed = true;
        return;
    }
    if (msOf(rt, obj)) setMsClosed(rt, obj, true);
}

// A MemoryStream built over a caller's array shares that array in .NET: every
// write must land there too, or managed code reading the original buffer keeps
// seeing the zeroed copy the guest allocated. `at` is the stream position, so
// it maps to array element arrayOffset + at (MemoryStream(buffer, index, n)
// positions 0 at buffer[index]).
void syncBackingArray(Runtime& rt, u64 obj, u64 at, const u8* bytes, size_t n)
{
    Runtime::MemoryStreamState* ms = msOf(rt, obj);
    if (!ms || !ms->array || n == 0) return;
    if (at >= ms->arrayCount) return;
    const u64 start = ms->arrayOffset + at;
    const u64 count = std::min<u64>((u64)n, ms->arrayCount - at);
    rt.writeGuest(ms->array + 24 + start, bytes, (size_t)count);
}

size_t streamRead(const StreamView& v, u8* out, size_t want)
{
    if (!v.canRead || !v.data || !v.pos) return 0;
    if ((u64)want > kMaxChunk) want = (size_t)kMaxChunk;
    const u64 remain = *v.pos < v.data->size() ? v.data->size() - *v.pos : 0;
    const size_t n = (size_t)std::min<u64>(remain, (u64)want);
    if (n) std::memcpy(out, v.data->data() + *v.pos, n);
    *v.pos += n;
    return n;
}

bool streamWrite(Runtime& rt, u64 obj, const StreamView& v, const u8* src, size_t n)
{
    if (!v.canWrite || !v.data || !v.pos) return false;
    if ((u64)n > kMaxChunk) return false;
    const u64 at = *v.pos;
    const u64 end = at + (u64)n;
    if (end > kMaxStreamBytes) return false;
    if (end > v.data->size()) v.data->resize((size_t)end, 0);
    if (n) std::memcpy(v.data->data() + at, src, n);
    *v.pos = end;
    syncBackingArray(rt, obj, at, src, n);
    flushIfFile(rt, obj);
    return true;
}

std::string normPath(Runtime& rt, const std::string& p)
{
    return rt.machine().env().normalizePath(p);
}

std::string joinPath(Runtime& rt, const std::string& dir, const std::string& name)
{
    const std::string base = normPath(rt, dir);
    if (!base.empty() && base.back() == '\\') return base + name;
    return base + "\\" + name;
}

// ---- file stream construction ------------------------------------------

enum class OpenStatus { Ok, Missing, Exists };

// Mirrors the FileStream constructor registered in bcl.cpp: File.Open and the
// text readers/writers build the same guest state from one place.
OpenStatus initFileStream(Runtime& rt, u64 obj, const std::string& rawPath, int mode, int access)
{
    const std::string path = normPath(rt, rawPath);
    Runtime::FileStreamState st;
    st.path = path;
    st.mode = mode;
    st.canRead = (access & 1) != 0;
    st.canWrite = (access & 2) != 0;
    const auto existing = rt.machine().env().readFile(path);
    if (existing) st.data = *existing;
    switch (mode) {
    case 1: // CreateNew
        if (existing) return OpenStatus::Exists;
        st.data.clear();
        break;
    case 2: // Create
        st.data.clear();
        break;
    case 3: // Open
        if (!existing) return OpenStatus::Missing;
        break;
    case 5: // Truncate
        if (!existing) return OpenStatus::Missing;
        st.data.clear();
        break;
    case 6: // Append — the only mode that implies write access
        st.pos = st.data.size();
        st.canWrite = true;
        break;
    default: // OpenOrCreate
        break;
    }
    // BCL truncates or creates the file when the stream is opened, not on the
    // first write, so persist that state before the stream goes live.
    if (st.canWrite) rt.machine().env().writeFile(path, st.data);
    rt.fileStreams[obj] = std::move(st);
    return OpenStatus::Ok;
}

u64 openFileStreamObject(CallContext& c, const std::string& path, int mode, int access,
                         OpenStatus& status)
{
    ClrType* t = c.rt.ensureBuiltinType("System.IO.FileStream");
    if (!t) {
        status = OpenStatus::Missing;
        return 0;
    }
    c.rt.ensureLayout(t);
    const u64 obj = c.rt.allocObject(t);
    if (!obj) {
        status = OpenStatus::Missing;
        return 0;
    }
    status = initFileStream(c.rt, obj, path, mode, access);
    if (status != OpenStatus::Ok) {
        c.rt.fileStreams.erase(obj);
        return 0;
    }
    return obj;
}

void throwOpenFailure(CallContext& c, OpenStatus status, const std::string& path)
{
    if (status == OpenStatus::Exists) {
        c.rt.throwManaged("System.IO.IOException", "file exists: " + path);
    } else if (status == OpenStatus::Missing) {
        c.rt.throwManaged("System.IO.FileNotFoundException", path);
    } else {
        c.rt.throwManaged("System.IO.IOException", "cannot open " + path);
    }
}

// ---- text encoding ------------------------------------------------------

bool encodingIsUtf16(CallContext& c, size_t i)
{
    const Value& v = argAt(c, i);
    if (!v.bits || !v.type) return false;
    ClrType* t = c.rt.runtimeTypeOf(v.bits);
    return t && t->fullName() == "System.Text.UnicodeEncoding";
}

// A BOM always wins; otherwise the caller's encoding decides UTF-16, and the
// fallback is UTF-8 with invalid sequences replaced by U+FFFD.
std::u16string decodeText(const std::string& raw, bool utf16)
{
    size_t start = 0;
    bool wide = utf16;
    if (raw.size() >= 2) {
        const u8 b0 = (u8)raw[0], b1 = (u8)raw[1];
        if (b0 == 0xFF && b1 == 0xFE) {
            wide = true;
            start = 2;
        } else if (b0 == 0xFE && b1 == 0xFF) {
            // Big-endian UTF-16 has no writer in this runtime; decode as LE so
            // the text is at least readable instead of byte-swapped garbage.
            wide = true;
            start = 2;
        }
    }
    if (!wide && raw.size() >= 3 && (u8)raw[0] == 0xEF && (u8)raw[1] == 0xBB &&
        (u8)raw[2] == 0xBF) {
        start = 3;
    }
    if (!wide) return utf8ToUtf16(raw.substr(start));
    std::u16string out;
    out.reserve((raw.size() - start) / 2);
    for (size_t i = start; i + 1 < raw.size(); i += 2) {
        out.push_back((char16_t)((u8)raw[i] | ((u16)(u8)raw[i + 1] << 8)));
    }
    return out;
}

std::string encodeText(const std::u16string& s, bool utf16)
{
    if (!utf16) return utf16ToUtf8(s);
    std::string out;
    out.reserve(s.size() * 2);
    for (char16_t ch : s) {
        out.push_back((char)((u16)ch & 0xFF));
        out.push_back((char)((u16)ch >> 8));
    }
    return out;
}

// TextWriter overloads share one shim key, so numbers arrive here as typed
// Value payloads and are formatted the way .NET would print them.
std::string formatValue(Runtime& rt, const Value& v)
{
    const TypeKind k = v.type ? v.type->kind : TypeKind::Object;
    switch (k) {
    case TypeKind::Bool:
        return (v.bits & 1) ? "True" : "False";
    case TypeKind::Char: {
        std::u16string one(1, (char16_t)(u16)v.bits);
        return utf16ToUtf8(one);
    }
    case TypeKind::I1:
        return std::to_string((s64)(s8)v.bits);
    case TypeKind::U1:
        return std::to_string((u64)(u8)v.bits);
    case TypeKind::I2:
        return std::to_string((s64)(s16)v.bits);
    case TypeKind::U2:
        return std::to_string((u64)(u16)v.bits);
    case TypeKind::I4:
        return std::to_string((s64)(s32)v.bits);
    case TypeKind::U4:
        return std::to_string((u64)(u32)v.bits);
    case TypeKind::I8:
        return std::to_string((s64)v.bits);
    case TypeKind::U8:
        return std::to_string(v.bits);
    case TypeKind::R4: {
        u32 bits = (u32)v.bits;
        float f = 0;
        std::memcpy(&f, &bits, 4);
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%.7g", (double)f);
        return buf;
    }
    case TypeKind::R8: {
        double d = 0;
        std::memcpy(&d, &v.bits, 8);
        char buf[40];
        std::snprintf(buf, sizeof(buf), "%.15g", d);
        return buf;
    }
    case TypeKind::String:
        return utf16ToUtf8(rt.readString(v.bits));
    default:
        return std::string();
    }
}

// ---- BinaryReader / BinaryWriter state ---------------------------------

struct BinaryReaderState {
    const Runtime* rt = nullptr;
    u64 stream = 0;
    bool leaveOpen = false;
};

struct BinaryWriterState {
    const Runtime* rt = nullptr;
    u64 stream = 0;
    bool leaveOpen = false;
};

std::map<u64, BinaryReaderState> binaryReaders;
std::map<u64, BinaryWriterState> binaryWriters;

BinaryReaderState* readerFor(CallContext& c)
{
    auto it = binaryReaders.find(c.self);
    if (it == binaryReaders.end() || it->second.rt != &c.rt) return nullptr;
    return &it->second;
}

BinaryWriterState* writerFor(CallContext& c)
{
    auto it = binaryWriters.find(c.self);
    if (it == binaryWriters.end() || it->second.rt != &c.rt) return nullptr;
    return &it->second;
}

bool readerView(CallContext& c, BinaryReaderState& st, StreamView& v)
{
    return viewOf(c.rt, st.stream, v) && v.canRead;
}

bool readerRead(CallContext& c, void* out, size_t n)
{
    BinaryReaderState* st = readerFor(c);
    if (!st) {
        c.rt.throwManaged("System.ObjectDisposedException", "reader is closed");
        return false;
    }
    if (n > 8) return false;
    StreamView v;
    if (!readerView(c, *st, v)) {
        c.rt.throwManaged("System.IO.IOException", "reader has no readable stream");
        return false;
    }
    return streamRead(v, (u8*)out, n) == n;
}

size_t readerReadSome(CallContext& c, u8* out, size_t want)
{
    BinaryReaderState* st = readerFor(c);
    if (!st) {
        c.rt.throwManaged("System.ObjectDisposedException", "reader is closed");
        return 0;
    }
    StreamView v;
    if (!readerView(c, *st, v)) {
        c.rt.throwManaged("System.IO.IOException", "reader has no readable stream");
        return 0;
    }
    return streamRead(v, out, want);
}

bool readerSevenBit(CallContext& c, u32& value)
{
    u32 result = 0;
    for (int shift = 0; shift <= 28; shift += 7) {
        u8 b = 0;
        if (!readerRead(c, &b, 1)) return false;
        result |= (u32)(b & 0x7F) << shift;
        if ((b & 0x80) == 0) {
            value = result;
            return true;
        }
    }
    return false;
}

template <typename T> bool readerReadValue(CallContext& c, T& out)
{
    u8 buf[8] = {};
    if (!readerRead(c, buf, sizeof(T))) return false;
    std::memcpy(&out, buf, sizeof(T));
    return true;
}

bool writerWrite(CallContext& c, const u8* src, size_t n)
{
    BinaryWriterState* st = writerFor(c);
    if (!st) {
        c.rt.throwManaged("System.ObjectDisposedException", "writer is closed");
        return false;
    }
    StreamView v;
    if (!viewOf(c.rt, st->stream, v) || !v.canWrite) {
        c.rt.throwManaged("System.NotSupportedException", "writer stream is not writable");
        return false;
    }
    return streamWrite(c.rt, st->stream, v, src, n);
}

template <typename T> bool writerWriteValue(CallContext& c, const T& value)
{
    u8 buf[8] = {};
    std::memcpy(buf, &value, sizeof(T));
    return writerWrite(c, buf, sizeof(T));
}

bool writerWriteString(CallContext& c, const std::string& text)
{
    const u64 len = text.size();
    if (len > kMaxChunk) return false;
    u32 remaining = (u32)len;
    for (int i = 0; i < 5; i++) {
        u8 b = (u8)(remaining & 0x7F);
        remaining >>= 7;
        if (remaining) b |= 0x80;
        if (!writerWrite(c, &b, 1)) return false;
        if (!remaining) break;
    }
    if (len == 0) return true;
    return writerWrite(c, (const u8*)text.data(), text.size());
}

bool readerEof(CallContext& c)
{
    if (!c.rt.hasPendingException()) {
        c.rt.throwManaged("System.IO.IOException", "unexpected end of stream");
    }
    return true;
}

bool writerFailed(CallContext& c)
{
    if (c.rt.hasPendingException()) return true;
    return fail(c, "System.IO.IOException", "stream write failed");
}

// Decodes one UTF-8 character from the stream, advancing past it.
s32 readerReadChar(Runtime& rt, StreamView& v)
{
    u8 first = 0;
    if (streamRead(v, &first, 1) != 1) return -1;
    size_t extra = 0;
    if (first < 0x80) extra = 0;
    else if ((first & 0xE0) == 0xC0) extra = 1;
    else if ((first & 0xF0) == 0xE0) extra = 2;
    else if ((first & 0xF8) == 0xF0) extra = 3;
    std::string seq(1, (char)first);
    for (size_t i = 0; i < extra; i++) {
        u8 b = 0;
        if (streamRead(v, &b, 1) != 1) break;
        seq.push_back((char)b);
    }
    const std::u16string u = utf8ToUtf16(seq);
    return u.empty() ? -1 : (s32)u[0];
}

// ---- StreamReader / StreamWriter state ---------------------------------

struct TextReaderState {
    const Runtime* rt = nullptr;
    u64 stream = 0;
    bool leaveOpen = false;
    bool utf16 = false;
    bool loaded = false;
    std::u16string chars;
    size_t at = 0;
};

struct TextWriterState {
    const Runtime* rt = nullptr;
    u64 stream = 0;
    bool leaveOpen = false;
    bool utf16 = false;
    bool autoFlush = false;
    std::string newLine = "\r\n";
    std::u16string buffer;
};

std::map<u64, TextReaderState> textReaders;
std::map<u64, TextWriterState> textWriters;

TextReaderState* textReaderFor(CallContext& c)
{
    auto it = textReaders.find(c.self);
    if (it == textReaders.end() || it->second.rt != &c.rt) return nullptr;
    return &it->second;
}

TextWriterState* textWriterFor(CallContext& c)
{
    auto it = textWriters.find(c.self);
    if (it == textWriters.end() || it->second.rt != &c.rt) return nullptr;
    return &it->second;
}

bool loadReaderText(Runtime& rt, TextReaderState& st)
{
    if (st.loaded) return true;
    StreamView v;
    if (!viewOf(rt, st.stream, v) || !v.canRead) return false;
    std::string raw;
    u8 buf[4096];
    for (;;) {
        const size_t n = streamRead(v, buf, sizeof(buf));
        if (n == 0) break;
        raw.append((const char*)buf, n);
        if ((u64)raw.size() > kMaxStreamBytes) return false;
    }
    st.chars = decodeText(raw, st.utf16);
    st.loaded = true;
    return true;
}

bool flushWriter(Runtime& rt, TextWriterState& st)
{
    if (st.buffer.empty()) return true;
    StreamView v;
    if (!st.stream || !viewOf(rt, st.stream, v) || !v.canWrite) return false;
    const std::string bytes = encodeText(st.buffer, st.utf16);
    if (!streamWrite(rt, st.stream, v, (const u8*)bytes.data(), bytes.size())) return false;
    st.buffer.clear();
    return true;
}

bool appendText(CallContext& c, TextWriterState& st, const Value& v)
{
    const TypeKind k = v.type ? v.type->kind : TypeKind::Object;
    if (k == TypeKind::String) {
        st.buffer += c.rt.readString(v.bits);
        return true;
    }
    if (k == TypeKind::Char) {
        st.buffer.push_back((char16_t)(u16)v.bits);
        return true;
    }
    if (k == TypeKind::Array) {
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArray(c.rt, v.bits, len, elem, elemSize) || !elem ||
            elem->kind != TypeKind::Char || len > kMaxChunk) {
            return false;
        }
        std::vector<u16> units((size_t)len);
        if (len && !c.rt.readGuest(v.bits + 24, units.data(), (size_t)len * 2)) return false;
        for (u16 unit : units) st.buffer.push_back((char16_t)unit);
        return true;
    }
    st.buffer += utf8ToUtf16(formatValue(c.rt, v));
    return true;
}

// ---- directory walk -----------------------------------------------------

void collectEntries(Runtime& rt, const std::string& dir, const std::string& pattern, bool wantDirs,
                    int depth, std::vector<std::string>& out)
{
    if (depth > kMaxTreeDepth || out.size() >= kMaxTreeEntries) return;
    bool ok = false;
    const std::vector<std::string> names = rt.machine().env().findFiles(dir, pattern, ok);
    if (!ok) return;
    for (const std::string& n : names) {
        if (n == "." || n == "..") continue;
        if (out.size() >= kMaxTreeEntries) return;
        const std::string full = joinPath(rt, dir, n);
        const bool isDir = rt.machine().env().isDirectory(full);
        if (isDir == wantDirs) out.push_back(full);
        if (isDir) collectEntries(rt, full, pattern, wantDirs, depth + 1, out);
    }
}

bool removeTree(Runtime& rt, const std::string& dir, int depth)
{
    if (depth > kMaxTreeDepth) return false;
    bool ok = false;
    const std::vector<std::string> names = rt.machine().env().findFiles(dir, "*", ok);
    if (!ok) return false;
    size_t touched = 0;
    for (const std::string& n : names) {
        if (n == "." || n == "..") continue;
        if (++touched > kMaxTreeEntries) return false;
        const std::string full = joinPath(rt, dir, n);
        if (rt.machine().env().isDirectory(full)) removeTree(rt, full, depth + 1);
        else rt.machine().env().deleteFile(full);
    }
    return rt.machine().env().removeDirectory(dir);
}

// One synthetic fixed volume per drive letter; the guest filesystem has no real
// capacity, so the numbers are a plausible NTFS system drive. They must be
// non-zero: the packer compares TotalSize against 40 GiB and takes its abort
// path on anything smaller.
constexpr u64 kVolumeTotalBytes = 256ull << 30;
constexpr u64 kVolumeFreeBytes = 176ull << 30;

struct DriveState {
    const Runtime* rt = nullptr;
    std::string name; // "C:\"
};
std::map<u64, DriveState> drives;

DriveState* driveFor(CallContext& c)
{
    auto it = drives.find(c.self);
    if (it == drives.end() || it->second.rt != &c.rt) return nullptr;
    return &it->second;
}

std::vector<std::string> splitLines(const std::string& text)
{
    constexpr size_t kMaxLines = 1u << 20; // a hostile file must not fan out
    std::vector<std::string> lines;
    if (text.empty()) return lines;
    size_t start = 0;
    while (start <= text.size() && lines.size() < kMaxLines) {
        const size_t nl = text.find('\n', start);
        const size_t end = nl == std::string::npos ? text.size() : nl;
        std::string line = text.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    // A trailing newline terminates the last line; it does not add an empty one.
    if (!lines.empty() && lines.back().empty() && !text.empty() && text.back() == '\n') {
        lines.pop_back();
    }
    return lines;
}

} // namespace

void installIoShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add)
{
    // ---- System.IO.Stream: members no other file registers ---------------
    add("System.IO.Stream::Close/0", [](CallContext& c) {
        closeStream(c.rt, c.self);
        retVoid(c);
        return true;
    });
    add("System.IO.Stream::Dispose/1", [](CallContext& c) {
        (void)argBool(c, 0);
        closeStream(c.rt, c.self);
        retVoid(c);
        return true;
    });
    add("System.IO.Stream::get_CanRead/0", [](CallContext& c) {
        StreamView v;
        retBool(c, viewOf(c.rt, c.self, v) && v.canRead);
        return true;
    });
    add("System.IO.Stream::get_CanWrite/0", [](CallContext& c) {
        StreamView v;
        retBool(c, viewOf(c.rt, c.self, v) && v.canWrite);
        return true;
    });
    add("System.IO.Stream::get_CanSeek/0", [](CallContext& c) {
        StreamView v;
        retBool(c, viewOf(c.rt, c.self, v) && v.canSeek);
        return true;
    });

    const std::function<bool(CallContext&)> copyTo = [](CallContext& c) {
        if (streamClosed(c.rt, c.self)) {
            return fail(c, "System.ObjectDisposedException", "source stream is closed");
        }
        StreamView src;
        if (!viewOf(c.rt, c.self, src)) {
            return fail(c, "System.ObjectDisposedException", "source stream is closed");
        }
        if (!src.canRead) {
            return fail(c, "System.NotSupportedException", "source stream is not readable");
        }
        const u64 dest = argU64(c, 0);
        StreamView dst;
        if (!viewOf(c.rt, dest, dst) || !dst.canWrite) {
            return fail(c, "System.IO.IOException", "destination stream is not writable");
        }
        u8 buf[8192];
        u64 total = 0;
        for (;;) {
            const size_t n = streamRead(src, buf, sizeof(buf));
            if (n == 0) break;
            if (!streamWrite(c.rt, dest, dst, buf, n)) {
                return fail(c, "System.IO.IOException", "copy failed");
            }
            total += n;
            if (total > kMaxStreamBytes) {
                return fail(c, "System.IO.IOException", "copy exceeds the stream cap");
            }
        }
        retVoid(c);
        return true;
    };
    add("System.IO.Stream::CopyTo/1", copyTo);
    add("System.IO.Stream::CopyTo/2", [copyTo](CallContext& c) {
        (void)argS32(c, 1);
        return copyTo(c);
    });

    // ---- shared stream bodies -------------------------------------------
    // Registered under both MemoryStream and FileStream so Seek/Position keep
    // BCL semantics past the end of the data, which the inherited base shims
    // clamp. Arity-keyed dispatch inside each handler covers the overloads.
    const std::function<bool(CallContext&)> readBytes = [](CallContext& c) {
        if (streamClosed(c.rt, c.self)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        StreamView v;
        if (!viewOf(c.rt, c.self, v)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        if (!v.canRead) return fail(c, "System.NotSupportedException", "stream is not readable");
        const s32 off = argS32(c, 1);
        const s32 count = argS32(c, 2);
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArray(c.rt, argU64(c, 0), len, elem, elemSize) || elemSize != 1) {
            return fail(c, "System.ArgumentException", "destination is not a byte array");
        }
        if (off < 0 || count < 0 || (u64)off > len || (u64)count > len - (u64)off) {
            return fail(c, "System.ArgumentException", "buffer bounds are outside the array");
        }
        const u32 want = (u32)std::min<u64>((u64)count, kMaxChunk);
        std::vector<u8> tmp((size_t)want);
        const size_t got = streamRead(v, tmp.data(), (size_t)want);
        if (got) c.rt.writeGuest(argU64(c, 0) + 24 + (u64)off, tmp.data(), got);
        retI32(c, (s32)got);
        return true;
    };

    const std::function<bool(CallContext&)> writeBytes = [](CallContext& c) {
        if (streamClosed(c.rt, c.self)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        StreamView v;
        if (!viewOf(c.rt, c.self, v)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        if (!v.canWrite) return fail(c, "System.NotSupportedException", "stream is not writable");
        const s32 off = argS32(c, 1);
        const s32 count = argS32(c, 2);
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArray(c.rt, argU64(c, 0), len, elem, elemSize) || elemSize != 1) {
            return fail(c, "System.ArgumentException", "source is not a byte array");
        }
        if (off < 0 || count < 0 || (u64)off > len || (u64)count > len - (u64)off) {
            return fail(c, "System.ArgumentException", "buffer bounds are outside the array");
        }
        if ((u64)count > kMaxChunk) {
            return fail(c, "System.IO.IOException", "write exceeds the chunk cap");
        }
        std::vector<u8> tmp((size_t)count);
        if (count && !c.rt.readGuest(argU64(c, 0) + 24 + (u64)off, tmp.data(), (size_t)count)) {
            return fail(c, "System.ArgumentException", "source array is unreadable");
        }
        if (!streamWrite(c.rt, c.self, v, tmp.data(), (size_t)count)) {
            return fail(c, "System.IO.IOException", "stream write failed");
        }
        retVoid(c);
        return true;
    };

    const std::function<bool(CallContext&)> readByte = [](CallContext& c) {
        if (streamClosed(c.rt, c.self)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        StreamView v;
        if (!viewOf(c.rt, c.self, v)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        if (!v.canRead) return fail(c, "System.NotSupportedException", "stream is not readable");
        u8 b = 0;
        retI32(c, streamRead(v, &b, 1) == 1 ? (s32)b : -1);
        return true;
    };

    const std::function<bool(CallContext&)> writeByte = [](CallContext& c) {
        if (streamClosed(c.rt, c.self)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        StreamView v;
        if (!viewOf(c.rt, c.self, v)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        if (!v.canWrite) return fail(c, "System.NotSupportedException", "stream is not writable");
        const u8 b = (u8)argU64(c, 0);
        if (!streamWrite(c.rt, c.self, v, &b, 1)) {
            return fail(c, "System.IO.IOException", "stream write failed");
        }
        retVoid(c);
        return true;
    };

    const std::function<bool(CallContext&)> seek = [](CallContext& c) {
        if (streamClosed(c.rt, c.self)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        StreamView v;
        if (!viewOf(c.rt, c.self, v)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        if (!v.canSeek) return fail(c, "System.NotSupportedException", "stream is not seekable");
        const s64 offset = argS64(c, 0);
        const s32 origin = argS32(c, 1);
        const s64 base = origin == 1 ? (s64)*v.pos
                       : origin == 2 ? (s64)v.data->size()
                                     : 0;
        if (origin < 0 || origin > 2) {
            return fail(c, "System.ArgumentException", "invalid seek origin");
        }
        const s64 target = base + offset;
        if (target < 0) {
            return fail(c, "System.IO.IOException", "seek before the start of the stream");
        }
        *v.pos = (u64)target;
        retI64(c, target);
        return true;
    };

    const std::function<bool(CallContext&)> length = [](CallContext& c) {
        if (streamClosed(c.rt, c.self)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        StreamView v;
        if (!viewOf(c.rt, c.self, v)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        retI64(c, (s64)v.data->size());
        return true;
    };

    const std::function<bool(CallContext&)> position = [](CallContext& c) {
        if (streamClosed(c.rt, c.self)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        StreamView v;
        if (!viewOf(c.rt, c.self, v)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        retI64(c, (s64)*v.pos);
        return true;
    };

    const std::function<bool(CallContext&)> setPosition = [](CallContext& c) {
        if (streamClosed(c.rt, c.self)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        StreamView v;
        if (!viewOf(c.rt, c.self, v)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        const s64 p = argS64(c, 0);
        if (p < 0) return fail(c, "System.ArgumentOutOfRangeException", "negative position");
        *v.pos = (u64)p;
        retVoid(c);
        return true;
    };

    const std::function<bool(CallContext&)> setLength = [](CallContext& c) {
        if (streamClosed(c.rt, c.self)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        StreamView v;
        if (!viewOf(c.rt, c.self, v)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        if (!v.canWrite) return fail(c, "System.NotSupportedException", "stream is not writable");
        const s64 n = argS64(c, 0);
        if (n < 0) return fail(c, "System.ArgumentOutOfRangeException", "negative length");
        if ((u64)n > kMaxStreamBytes) return fail(c, "System.IO.IOException", "length exceeds cap");
        v.data->resize((size_t)n, 0);
        flushIfFile(c.rt, c.self);
        retVoid(c);
        return true;
    };

    const std::function<bool(CallContext&)> flush = [](CallContext& c) {
        flushIfFile(c.rt, c.self);
        retVoid(c);
        return true;
    };

    const std::function<bool(CallContext&)> close = [](CallContext& c) {
        closeStream(c.rt, c.self);
        retVoid(c);
        return true;
    };

    const std::function<bool(CallContext&)> canRead = [](CallContext& c) {
        StreamView v;
        retBool(c, viewOf(c.rt, c.self, v) && v.canRead);
        return true;
    };
    const std::function<bool(CallContext&)> canWrite = [](CallContext& c) {
        StreamView v;
        retBool(c, viewOf(c.rt, c.self, v) && v.canWrite);
        return true;
    };
    const std::function<bool(CallContext&)> canSeek = [](CallContext& c) {
        StreamView v;
        retBool(c, viewOf(c.rt, c.self, v) && v.canSeek);
        return true;
    };

    // ---- System.IO.Stream: SetLength -------------------------------------
    // The virtual the derived streams override; a call through a Stream
    // reference must reach the same body as the typed call.
    add("System.IO.Stream::SetLength/1", setLength);

    // ---- System.IO.MemoryStream -----------------------------------------
    add("System.IO.MemoryStream::.ctor/2", [](CallContext& c) {
        Runtime::MemoryStreamState st;
        const Value& v = argAt(c, 0);
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (v.type && v.type->kind == TypeKind::Array && readArray(c.rt, v.bits, len, elem, elemSize)) {
            st.data.resize((size_t)len);
            if (len && !c.rt.readGuest(v.bits + 24, st.data.data(), (size_t)len)) {
                st.data.clear();
            }
            // The caller's array is the stream's storage: mirror every write.
            st.array = v.bits;
            st.arrayCount = len;
        }
        // The writable flag is accepted but ignored: every sandbox memory
        // stream stays writable so a caller that writes anyway keeps working.
        c.rt.memoryStreams[c.self] = std::move(st);
        setMsClosed(c.rt, c.self, false);
        retVoid(c);
        return true;
    });
    add("System.IO.MemoryStream::.ctor/3", [](CallContext& c) {
        Runtime::MemoryStreamState st;
        const Value& v = argAt(c, 0);
        const s32 index = argS32(c, 1);
        const s32 count = argS32(c, 2);
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (v.type && v.type->kind == TypeKind::Array && readArray(c.rt, v.bits, len, elem, elemSize) &&
            index >= 0 && count >= 0 && (u64)index <= len && (u64)count <= len - (u64)index) {
            st.data.resize((size_t)count);
            if (count && !c.rt.readGuest(v.bits + 24 + (u64)index, st.data.data(), (size_t)count)) {
                st.data.clear();
            }
            st.array = v.bits;
            st.arrayOffset = (u64)index;
            st.arrayCount = (u64)count;
        }
        c.rt.memoryStreams[c.self] = std::move(st);
        setMsClosed(c.rt, c.self, false);
        retVoid(c);
        return true;
    });
    add("System.IO.MemoryStream::Read/3", readBytes);
    add("System.IO.MemoryStream::ReadByte/0", readByte);
    add("System.IO.MemoryStream::Write/3", writeBytes);
    add("System.IO.MemoryStream::WriteByte/1", writeByte);
    add("System.IO.MemoryStream::Seek/2", seek);
    add("System.IO.MemoryStream::get_Length/0", length);
    add("System.IO.MemoryStream::get_Position/0", position);
    add("System.IO.MemoryStream::set_Position/1", setPosition);
    add("System.IO.MemoryStream::SetLength/1", setLength);
    add("System.IO.MemoryStream::get_Capacity/0", length);
    add("System.IO.MemoryStream::set_Capacity/1", [](CallContext& c) {
        Runtime::MemoryStreamState* ms = msOf(c.rt, c.self);
        if (!ms || msClosed(c.rt, c.self)) {
            return fail(c, "System.ObjectDisposedException", "stream is closed");
        }
        const s32 n = argS32(c, 0);
        if (n < 0) return fail(c, "System.ArgumentOutOfRangeException", "negative capacity");
        if ((u64)n > kMaxStreamBytes) {
            return fail(c, "System.IO.IOException", "capacity exceeds cap");
        }
        ms->data.resize((size_t)n, 0);
        if (ms->pos > (u64)n) ms->pos = (u64)n;
        retVoid(c);
        return true;
    });
    add("System.IO.MemoryStream::Flush/0", flush);
    add("System.IO.MemoryStream::Close/0", close);
    add("System.IO.MemoryStream::Dispose/0", close);
    add("System.IO.MemoryStream::get_CanRead/0", canRead);
    add("System.IO.MemoryStream::get_CanWrite/0", canWrite);
    add("System.IO.MemoryStream::get_CanSeek/0", canSeek);

    // ---- System.IO.FileStream -------------------------------------------
    // Constructors and Dispose stay owned by bcl.cpp; everything below either
    // adds a key bcl.cpp never registered or fixes past-end seek semantics.
    add("System.IO.FileStream::Read/3", readBytes);
    add("System.IO.FileStream::ReadByte/0", readByte);
    add("System.IO.FileStream::Write/3", writeBytes);
    add("System.IO.FileStream::WriteByte/1", writeByte);
    add("System.IO.FileStream::Seek/2", seek);
    add("System.IO.FileStream::get_Length/0", length);
    add("System.IO.FileStream::get_Position/0", position);
    add("System.IO.FileStream::set_Position/1", setPosition);
    add("System.IO.FileStream::SetLength/1", setLength);
    add("System.IO.FileStream::Flush/0", flush);
    add("System.IO.FileStream::Close/0", close);
    add("System.IO.FileStream::get_CanRead/0", canRead);
    add("System.IO.FileStream::get_CanWrite/0", canWrite);
    add("System.IO.FileStream::get_CanSeek/0", canSeek);
    add("System.IO.FileStream::get_Name/0", [](CallContext& c) {
        Runtime::FileStreamState* fs = fsOf(c.rt, c.self);
        retUtf8(c, fs ? fs->path : std::string());
        return true;
    });

    // ---- System.IO.BinaryReader -----------------------------------------
    const std::function<bool(CallContext&)> readerCtor = [](CallContext& c) {
        BinaryReaderState st;
        st.rt = &c.rt;
        st.stream = argU64(c, 0);
        if (c.args.size() >= 3) st.leaveOpen = argBool(c, 2);
        binaryReaders[c.self] = st;
        retVoid(c);
        return true;
    };
    add("System.IO.BinaryReader::.ctor/1", readerCtor);
    add("System.IO.BinaryReader::.ctor/2", readerCtor);
    add("System.IO.BinaryReader::.ctor/3", readerCtor);

    add("System.IO.BinaryReader::ReadByte/0", [](CallContext& c) {
        u8 b = 0;
        if (!readerReadValue(c, b)) return readerEof(c);
        retI32(c, (s32)b);
        return true;
    });
    add("System.IO.BinaryReader::ReadBytes/1", [](CallContext& c) {
        const s32 want = argS32(c, 0);
        if (want < 0) return fail(c, "System.ArgumentOutOfRangeException", "negative count");
        const u32 count = (u32)std::min<s64>((s64)want, (s64)kMaxChunk);
        std::vector<u8> bytes((size_t)count);
        const size_t got = readerReadSome(c, bytes.data(), (size_t)count);
        bytes.resize(got);
        const u64 arr = makeByteArray(c.rt, bytes);
        retObj(c, arr, c.rt.arrayType(c.rt.primitiveType(Elem::U1)));
        return true;
    });
    add("System.IO.BinaryReader::Read/3", [](CallContext& c) {
        const s32 off = argS32(c, 1);
        const s32 count = argS32(c, 2);
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArray(c.rt, argU64(c, 0), len, elem, elemSize) || elemSize != 1) {
            return fail(c, "System.ArgumentException", "destination is not a byte array");
        }
        if (off < 0 || count < 0 || (u64)off > len || (u64)count > len - (u64)off) {
            return fail(c, "System.ArgumentException", "buffer bounds are outside the array");
        }
        const u32 want = (u32)std::min<u64>((u64)count, kMaxChunk);
        std::vector<u8> tmp((size_t)want);
        const size_t got = readerReadSome(c, tmp.data(), (size_t)want);
        if (got) c.rt.writeGuest(argU64(c, 0) + 24 + (u64)off, tmp.data(), got);
        retI32(c, (s32)got);
        return true;
    });
    add("System.IO.BinaryReader::ReadBoolean/0", [](CallContext& c) {
        u8 b = 0;
        if (!readerReadValue(c, b)) return readerEof(c);
        retBool(c, b != 0);
        return true;
    });
    add("System.IO.BinaryReader::ReadSByte/0", [](CallContext& c) {
        s8 v = 0;
        if (!readerReadValue(c, v)) return readerEof(c);
        retI32(c, (s32)v);
        return true;
    });
    add("System.IO.BinaryReader::ReadInt16/0", [](CallContext& c) {
        s16 v = 0;
        if (!readerReadValue(c, v)) return readerEof(c);
        retI32(c, (s32)v);
        return true;
    });
    add("System.IO.BinaryReader::ReadUInt16/0", [](CallContext& c) {
        u16 v = 0;
        if (!readerReadValue(c, v)) return readerEof(c);
        c.ret = Value{(u64)v, c.rt.primitiveType(Elem::U2)};
        return true;
    });
    add("System.IO.BinaryReader::ReadInt32/0", [](CallContext& c) {
        s32 v = 0;
        if (!readerReadValue(c, v)) return readerEof(c);
        retI32(c, v);
        return true;
    });
    add("System.IO.BinaryReader::ReadUInt32/0", [](CallContext& c) {
        u32 v = 0;
        if (!readerReadValue(c, v)) return readerEof(c);
        retU32(c, v);
        return true;
    });
    add("System.IO.BinaryReader::ReadInt64/0", [](CallContext& c) {
        s64 v = 0;
        if (!readerReadValue(c, v)) return readerEof(c);
        retI64(c, v);
        return true;
    });
    add("System.IO.BinaryReader::ReadUInt64/0", [](CallContext& c) {
        u64 v = 0;
        if (!readerReadValue(c, v)) return readerEof(c);
        c.ret = Value{v, c.rt.primitiveType(Elem::U8)};
        return true;
    });
    add("System.IO.BinaryReader::ReadSingle/0", [](CallContext& c) {
        u32 bits = 0;
        if (!readerReadValue(c, bits)) return readerEof(c);
        float f = 0;
        std::memcpy(&f, &bits, 4);
        retSingle(c, f);
        return true;
    });
    add("System.IO.BinaryReader::ReadDouble/0", [](CallContext& c) {
        u64 bits = 0;
        if (!readerReadValue(c, bits)) return readerEof(c);
        double d = 0;
        std::memcpy(&d, &bits, 8);
        retDouble(c, d);
        return true;
    });
    add("System.IO.BinaryReader::ReadChar/0", [](CallContext& c) {
        BinaryReaderState* st = readerFor(c);
        StreamView v;
        if (!st || !readerView(c, *st, v)) {
            return fail(c, "System.IO.IOException", "reader has no readable stream");
        }
        const s32 ch = readerReadChar(c.rt, v);
        if (ch < 0) return readerEof(c);
        retChar(c, (u16)ch);
        return true;
    });
    add("System.IO.BinaryReader::ReadChars/1", [](CallContext& c) {
        const s32 want = argS32(c, 0);
        if (want < 0) return fail(c, "System.ArgumentOutOfRangeException", "negative count");
        const u32 count = (u32)std::min<s64>((s64)want, (s64)kMaxChunk);
        BinaryReaderState* st = readerFor(c);
        StreamView v;
        if (!st || !readerView(c, *st, v)) {
            return fail(c, "System.IO.IOException", "reader has no readable stream");
        }
        std::vector<u16> units;
        units.reserve((size_t)count);
        for (u32 i = 0; i < count; i++) {
            const s32 ch = readerReadChar(c.rt, v);
            if (ch < 0) break;
            units.push_back((u16)ch);
        }
        ClrType* charType = c.rt.primitiveType(Elem::Char);
        const u64 arr = c.rt.allocArray(charType, (u32)units.size());
        if (arr && !units.empty()) c.rt.writeGuest(arr + 24, units.data(), units.size() * 2);
        retObj(c, arr, c.rt.arrayType(charType));
        return true;
    });
    add("System.IO.BinaryReader::ReadString/0", [](CallContext& c) {
        u32 len = 0;
        if (!readerSevenBit(c, len)) return readerEof(c);
        if ((u64)len > kMaxChunk) {
            return fail(c, "System.IO.IOException", "binary string length exceeds cap");
        }
        std::string raw((size_t)len, '\0');
        if (len) {
            BinaryReaderState* st = readerFor(c);
            StreamView v;
            if (!st || !readerView(c, *st, v)) {
                return fail(c, "System.IO.IOException", "reader has no readable stream");
            }
            if (streamRead(v, (u8*)&raw[0], (size_t)len) != (size_t)len) return readerEof(c);
        }
        retStr(c, utf8ToUtf16(raw));
        return true;
    });
    add("System.IO.BinaryReader::PeekChar/0", [](CallContext& c) {
        BinaryReaderState* st = readerFor(c);
        StreamView v;
        if (!st || !readerView(c, *st, v)) {
            return fail(c, "System.IO.IOException", "reader has no readable stream");
        }
        const u64 saved = *v.pos;
        const s32 ch = readerReadChar(c.rt, v);
        *v.pos = saved;
        retI32(c, ch);
        return true;
    });
    add("System.IO.BinaryReader::get_BaseStream/0", [](CallContext& c) {
        BinaryReaderState* st = readerFor(c);
        const u64 stream = st ? st->stream : 0;
        retObj(c, stream, c.rt.ensureBuiltinType("System.IO.Stream"));
        return true;
    });
    add("System.IO.BinaryReader::Close/0", [](CallContext& c) {
        BinaryReaderState* st = readerFor(c);
        if (st && !st->leaveOpen) closeStream(c.rt, st->stream);
        binaryReaders.erase(c.self);
        retVoid(c);
        return true;
    });
    add("System.IO.BinaryReader::Dispose/0", [](CallContext& c) {
        BinaryReaderState* st = readerFor(c);
        if (st && !st->leaveOpen) closeStream(c.rt, st->stream);
        binaryReaders.erase(c.self);
        retVoid(c);
        return true;
    });

    // ---- System.IO.BinaryWriter -----------------------------------------
    const std::function<bool(CallContext&)> writerCtor = [](CallContext& c) {
        BinaryWriterState st;
        st.rt = &c.rt;
        st.stream = argU64(c, 0);
        if (c.args.size() >= 3) st.leaveOpen = argBool(c, 2);
        binaryWriters[c.self] = st;
        retVoid(c);
        return true;
    };
    add("System.IO.BinaryWriter::.ctor/1", writerCtor);
    add("System.IO.BinaryWriter::.ctor/2", writerCtor);
    add("System.IO.BinaryWriter::.ctor/3", writerCtor);

    const std::function<bool(CallContext&)> writerWriteOne = [](CallContext& c) {
        const Value& v = argAt(c, 0);
        const TypeKind k = v.type ? v.type->kind : TypeKind::Object;
        bool ok = false;
        switch (k) {
        case TypeKind::Bool: {
            u8 b = (v.bits & 1) ? 1 : 0;
            ok = writerWrite(c, &b, 1);
            break;
        }
        case TypeKind::I1:
        case TypeKind::U1: {
            u8 b = (u8)v.bits;
            ok = writerWrite(c, &b, 1);
            break;
        }
        case TypeKind::Char: {
            std::u16string one(1, (char16_t)(u16)v.bits);
            const std::string bytes = utf16ToUtf8(one);
            ok = writerWrite(c, (const u8*)bytes.data(), bytes.size());
            break;
        }
        case TypeKind::I2:
        case TypeKind::U2: {
            const u16 x = (u16)v.bits;
            ok = writerWriteValue(c, x);
            break;
        }
        case TypeKind::I4:
        case TypeKind::U4: {
            const u32 x = (u32)v.bits;
            ok = writerWriteValue(c, x);
            break;
        }
        case TypeKind::I8:
        case TypeKind::U8: {
            ok = writerWriteValue(c, v.bits);
            break;
        }
        case TypeKind::R4: {
            const u32 bits = (u32)v.bits;
            ok = writerWriteValue(c, bits);
            break;
        }
        case TypeKind::R8: {
            ok = writerWriteValue(c, v.bits);
            break;
        }
        case TypeKind::String:
            ok = writerWriteString(c, argUtf8(c, 0));
            break;
        case TypeKind::Array: {
            u64 len = 0;
            ClrType* elem = nullptr;
            u32 elemSize = 0;
            if (!readArray(c.rt, v.bits, len, elem, elemSize) || len > kMaxChunk) break;
            if (elemSize == 1) {
                std::vector<u8> bytes((size_t)len);
                if (len && !c.rt.readGuest(v.bits + 24, bytes.data(), (size_t)len)) break;
                ok = writerWrite(c, bytes.data(), bytes.size());
            } else if (elem && elem->kind == TypeKind::Char) {
                std::vector<u16> units((size_t)len);
                if (len && !c.rt.readGuest(v.bits + 24, units.data(), (size_t)len * 2)) break;
                std::u16string text;
                text.reserve((size_t)len);
                for (u16 unit : units) text.push_back((char16_t)unit);
                const std::string bytes = utf16ToUtf8(text);
                ok = writerWrite(c, (const u8*)bytes.data(), bytes.size());
            }
            break;
        }
        default:
            break;
        }
        if (!ok) {
            if (c.rt.hasPendingException()) return true;
            return fail(c, "System.NotSupportedException", "unsupported BinaryWriter.Write");
        }
        retVoid(c);
        return true;
    };
    add("System.IO.BinaryWriter::Write/1", writerWriteOne);

    // Element-wise writes shared by the array overloads.
    const std::function<bool(CallContext&)> writeArrayRange = [](CallContext& c) {
        const size_t arity = c.args.size();
        const s32 index = arity >= 2 ? argS32(c, 1) : 0;
        const s32 want = arity >= 3 ? argS32(c, 2) : -1;
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArray(c.rt, argU64(c, 0), len, elem, elemSize)) {
            return fail(c, "System.ArgumentException", "source is not an array");
        }
        if (index < 0 || (u64)index > len) {
            return fail(c, "System.ArgumentOutOfRangeException", "index is outside the array");
        }
        const u64 available = len - (u64)index;
        const u64 count = want < 0 ? available : (u64)want;
        if (want >= 0 && count > available) {
            return fail(c, "System.ArgumentException", "count is outside the array");
        }
        if (count > kMaxChunk) return fail(c, "System.IO.IOException", "array slice exceeds cap");
        if (elemSize == 1) {
            std::vector<u8> bytes((size_t)count);
            if (count && !c.rt.readGuest(argU64(c, 0) + 24 + (u64)index, bytes.data(),
                                          (size_t)count)) {
                return fail(c, "System.ArgumentException", "source array is unreadable");
            }
            if (!writerWrite(c, bytes.data(), bytes.size())) {
                return writerFailed(c);
            }
        } else if (elem && elem->kind == TypeKind::Char) {
            std::vector<u16> units((size_t)count);
            if (count && !c.rt.readGuest(argU64(c, 0) + 24 + (u64)index * 2, units.data(),
                                          (size_t)count * 2)) {
                return fail(c, "System.ArgumentException", "source array is unreadable");
            }
            std::u16string text;
            text.reserve((size_t)count);
            for (u16 unit : units) text.push_back((char16_t)unit);
            const std::string bytes = utf16ToUtf8(text);
            if (!writerWrite(c, (const u8*)bytes.data(), bytes.size())) {
                return writerFailed(c);
            }
        } else {
            return fail(c, "System.NotSupportedException", "unsupported element type");
        }
        retVoid(c);
        return true;
    };
    add("System.IO.BinaryWriter::Write/2", writeArrayRange);
    add("System.IO.BinaryWriter::Write/3", writeArrayRange);

    add("System.IO.BinaryWriter::Write7BitEncodedInt/1", [](CallContext& c) {
        u32 v = (u32)argS32(c, 0);
        for (int i = 0; i < 5; i++) {
            u8 b = (u8)(v & 0x7F);
            v >>= 7;
            if (v) b |= 0x80;
            if (!writerWrite(c, &b, 1)) {
                return writerFailed(c);
            }
            if (!v) break;
        }
        retVoid(c);
        return true;
    });
    add("System.IO.BinaryWriter::get_BaseStream/0", [](CallContext& c) {
        BinaryWriterState* st = writerFor(c);
        const u64 stream = st ? st->stream : 0;
        retObj(c, stream, c.rt.ensureBuiltinType("System.IO.Stream"));
        return true;
    });
    add("System.IO.BinaryWriter::Seek/2", [](CallContext& c) {
        BinaryWriterState* st = writerFor(c);
        StreamView v;
        if (!st || !viewOf(c.rt, st->stream, v) || !v.canSeek) {
            return fail(c, "System.IO.IOException", "writer stream is not seekable");
        }
        const s64 offset = argS64(c, 0);
        const s32 origin = argS32(c, 1);
        const s64 base = origin == 1 ? (s64)*v.pos : origin == 2 ? (s64)v.data->size() : 0;
        const s64 target = base + offset;
        if (target < 0) return fail(c, "System.IO.IOException", "seek before stream start");
        *v.pos = (u64)target;
        retI64(c, target);
        return true;
    });
    add("System.IO.BinaryWriter::Flush/0", [](CallContext& c) {
        BinaryWriterState* st = writerFor(c);
        if (st) flushIfFile(c.rt, st->stream);
        retVoid(c);
        return true;
    });
    const std::function<bool(CallContext&)> writerDispose = [](CallContext& c) {
        BinaryWriterState* st = writerFor(c);
        if (st) {
            flushIfFile(c.rt, st->stream);
            if (!st->leaveOpen) closeStream(c.rt, st->stream);
        }
        binaryWriters.erase(c.self);
        retVoid(c);
        return true;
    };
    add("System.IO.BinaryWriter::Close/0", writerDispose);
    add("System.IO.BinaryWriter::Dispose/0", writerDispose);

    // ---- System.IO.StreamReader -----------------------------------------
    const std::function<bool(CallContext&)> readerTextCtor = [](CallContext& c) {
        TextReaderState st;
        st.rt = &c.rt;
        const Value& first = argAt(c, 0);
        if (first.type && first.type->kind == TypeKind::String) {
            const std::string path = argUtf8(c, 0);
            OpenStatus status = OpenStatus::Ok;
            const u64 obj = openFileStreamObject(c, path, 3, 1, status);
            if (!obj) {
                throwOpenFailure(c, status, path);
                return true;
            }
            st.stream = obj;
            st.utf16 = c.args.size() >= 2 && encodingIsUtf16(c, 1);
        } else {
            st.stream = argU64(c, 0);
            st.utf16 = c.args.size() >= 2 && encodingIsUtf16(c, 1);
        }
        textReaders[c.self] = std::move(st);
        retVoid(c);
        return true;
    };
    add("System.IO.StreamReader::.ctor/1", readerTextCtor);
    add("System.IO.StreamReader::.ctor/2", readerTextCtor);
    add("System.IO.StreamReader::.ctor/3", readerTextCtor);
    add("System.IO.StreamReader::.ctor/4", readerTextCtor);

    add("System.IO.StreamReader::ReadToEnd/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (!st) return fail(c, "System.ObjectDisposedException", "reader is closed");
        if (!loadReaderText(c.rt, *st)) {
            return fail(c, "System.IO.IOException", "reader stream is not readable");
        }
        const std::u16string rest = st->chars.substr(st->at);
        st->at = st->chars.size();
        retStr(c, rest);
        return true;
    });
    add("System.IO.StreamReader::ReadLine/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (!st) return fail(c, "System.ObjectDisposedException", "reader is closed");
        if (!loadReaderText(c.rt, *st)) {
            return fail(c, "System.IO.IOException", "reader stream is not readable");
        }
        if (st->at >= st->chars.size()) {
            retNullStr(c);
            return true;
        }
        const size_t nl = st->chars.find(u'\n', st->at);
        std::u16string line;
        if (nl == std::u16string::npos) {
            line = st->chars.substr(st->at);
            st->at = st->chars.size();
        } else {
            line = st->chars.substr(st->at, nl - st->at);
            st->at = nl + 1;
            if (!line.empty() && line.back() == u'\r') line.pop_back();
        }
        retStr(c, line);
        return true;
    });
    add("System.IO.StreamReader::Read/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (!st) return fail(c, "System.ObjectDisposedException", "reader is closed");
        if (!loadReaderText(c.rt, *st)) {
            return fail(c, "System.IO.IOException", "reader stream is not readable");
        }
        if (st->at >= st->chars.size()) {
            retI32(c, -1);
            return true;
        }
        retI32(c, (s32)st->chars[st->at++]);
        return true;
    });
    add("System.IO.StreamReader::Peek/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (!st) return fail(c, "System.ObjectDisposedException", "reader is closed");
        if (!loadReaderText(c.rt, *st)) {
            return fail(c, "System.IO.IOException", "reader stream is not readable");
        }
        retI32(c, st->at < st->chars.size() ? (s32)st->chars[st->at] : -1);
        return true;
    });
    add("System.IO.StreamReader::ReadBlock/3", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (!st) return fail(c, "System.ObjectDisposedException", "reader is closed");
        if (!loadReaderText(c.rt, *st)) {
            return fail(c, "System.IO.IOException", "reader stream is not readable");
        }
        const s32 index = argS32(c, 1);
        const s32 want = argS32(c, 2);
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArray(c.rt, argU64(c, 0), len, elem, elemSize) || elemSize != 2) {
            return fail(c, "System.ArgumentException", "destination is not a char array");
        }
        if (index < 0 || want < 0 || (u64)index > len || (u64)want > len - (u64)index) {
            return fail(c, "System.ArgumentException", "buffer bounds are outside the array");
        }
        const size_t available = st->chars.size() - st->at;
        const size_t got = std::min<size_t>((size_t)want, available);
        if (got) {
            std::vector<u16> units(got);
            for (size_t i = 0; i < got; i++) units[i] = (u16)st->chars[st->at + i];
            c.rt.writeGuest(argU64(c, 0) + 24 + (u64)index * 2, units.data(), got * 2);
            st->at += got;
        }
        retI32(c, (s32)got);
        return true;
    });
    add("System.IO.StreamReader::get_EndOfStream/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (!st) {
            retBool(c, true);
            return true;
        }
        if (!loadReaderText(c.rt, *st)) {
            return fail(c, "System.IO.IOException", "reader stream is not readable");
        }
        retBool(c, st->at >= st->chars.size());
        return true;
    });
    add("System.IO.StreamReader::get_BaseStream/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        retObj(c, st ? st->stream : 0, c.rt.ensureBuiltinType("System.IO.Stream"));
        return true;
    });
    add("System.IO.StreamReader::Close/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (st && !st->leaveOpen) closeStream(c.rt, st->stream);
        textReaders.erase(c.self);
        retVoid(c);
        return true;
    });
    add("System.IO.StreamReader::Dispose/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (st && !st->leaveOpen) closeStream(c.rt, st->stream);
        textReaders.erase(c.self);
        retVoid(c);
        return true;
    });

    // ---- System.IO.StreamWriter -----------------------------------------
    const std::function<bool(CallContext&)> writerTextCtor = [](CallContext& c) {
        TextWriterState st;
        st.rt = &c.rt;
        const Value& first = argAt(c, 0);
        if (first.type && first.type->kind == TypeKind::String) {
            const std::string path = argUtf8(c, 0);
            const bool append = c.args.size() >= 2 && argAt(c, 1).type &&
                                argAt(c, 1).type->kind == TypeKind::Bool && argBool(c, 1);
            OpenStatus status = OpenStatus::Ok;
            const u64 obj = openFileStreamObject(c, path, append ? 6 : 2, 2, status);
            if (!obj) {
                throwOpenFailure(c, status, path);
                return true;
            }
            st.stream = obj;
            const size_t encIndex = append ? 2 : 1;
            st.utf16 = c.args.size() > encIndex && encodingIsUtf16(c, encIndex);
        } else {
            st.stream = argU64(c, 0);
            st.utf16 = c.args.size() >= 2 && encodingIsUtf16(c, 1);
            for (size_t i = 1; i < c.args.size(); i++) {
                const Value& v = argAt(c, i);
                if (v.type && v.type->kind == TypeKind::Bool) {
                    st.leaveOpen = v.bits != 0;
                    break;
                }
            }
        }
        textWriters[c.self] = std::move(st);
        retVoid(c);
        return true;
    };
    add("System.IO.StreamWriter::.ctor/1", writerTextCtor);
    add("System.IO.StreamWriter::.ctor/2", writerTextCtor);
    add("System.IO.StreamWriter::.ctor/3", writerTextCtor);
    add("System.IO.StreamWriter::.ctor/4", writerTextCtor);

    // Text is pushed to the stream on every write. Real StreamWriter buffers
    // until Flush/Dispose, but a `using` block reaches IDisposable.Dispose,
    // whose handler is owned by bcl.cpp and cannot flush this buffer, so
    // buffering here would silently drop the last chunk.
    const std::function<bool(CallContext&)> textWriteOne = [](CallContext& c) {
        TextWriterState* st = textWriterFor(c);
        if (!st) return fail(c, "System.ObjectDisposedException", "writer is closed");
        if (!appendText(c, *st, argAt(c, 0))) {
            return fail(c, "System.NotSupportedException", "unsupported text write");
        }
        if (!flushWriter(c.rt, *st)) {
            return fail(c, "System.IO.IOException", "writer stream is not writable");
        }
        retVoid(c);
        return true;
    };
    add("System.IO.StreamWriter::Write/1", textWriteOne);

    const std::function<bool(CallContext&)> textWriteLine = [](CallContext& c) {
        TextWriterState* st = textWriterFor(c);
        if (!st) return fail(c, "System.ObjectDisposedException", "writer is closed");
        if (!c.args.empty() && !appendText(c, *st, argAt(c, 0))) {
            return fail(c, "System.NotSupportedException", "unsupported text write");
        }
        st->buffer += utf8ToUtf16(st->newLine);
        if (!flushWriter(c.rt, *st)) {
            return fail(c, "System.IO.IOException", "writer stream is not writable");
        }
        retVoid(c);
        return true;
    };
    add("System.IO.StreamWriter::WriteLine/1", textWriteLine);
    add("System.IO.StreamWriter::WriteLine/0", textWriteLine);

    const std::function<bool(CallContext&)> textWriterFlush = [](CallContext& c) {
        TextWriterState* st = textWriterFor(c);
        if (st && !flushWriter(c.rt, *st)) {
            return fail(c, "System.IO.IOException", "writer stream is not writable");
        }
        retVoid(c);
        return true;
    };
    add("System.IO.StreamWriter::Flush/0", textWriterFlush);
    add("System.IO.StreamWriter::get_AutoFlush/0", [](CallContext& c) {
        TextWriterState* st = textWriterFor(c);
        retBool(c, st ? st->autoFlush : false);
        return true;
    });
    add("System.IO.StreamWriter::set_AutoFlush/1", [](CallContext& c) {
        TextWriterState* st = textWriterFor(c);
        if (st) st->autoFlush = argBool(c, 0);
        retVoid(c);
        return true;
    });
    add("System.IO.StreamWriter::get_NewLine/0", [](CallContext& c) {
        TextWriterState* st = textWriterFor(c);
        retUtf8(c, st ? st->newLine : std::string("\r\n"));
        return true;
    });
    add("System.IO.StreamWriter::set_NewLine/1", [](CallContext& c) {
        TextWriterState* st = textWriterFor(c);
        if (st) st->newLine = argUtf8(c, 0);
        retVoid(c);
        return true;
    });
    add("System.IO.StreamWriter::get_BaseStream/0", [](CallContext& c) {
        TextWriterState* st = textWriterFor(c);
        retObj(c, st ? st->stream : 0, c.rt.ensureBuiltinType("System.IO.Stream"));
        return true;
    });
    const std::function<bool(CallContext&)> textWriterDispose = [](CallContext& c) {
        TextWriterState* st = textWriterFor(c);
        if (st) {
            flushWriter(c.rt, *st);
            if (!st->leaveOpen) closeStream(c.rt, st->stream);
        }
        textWriters.erase(c.self);
        retVoid(c);
        return true;
    };
    add("System.IO.StreamWriter::Close/0", textWriterDispose);
    add("System.IO.StreamWriter::Dispose/0", textWriterDispose);

    // ---- System.IO.TextWriter (virtual calls through the base type) ------
    add("System.IO.TextWriter::Write/1", textWriteOne);
    add("System.IO.TextWriter::WriteLine/0", textWriteLine);
    add("System.IO.TextWriter::WriteLine/1", textWriteLine);
    add("System.IO.TextWriter::Flush/0", textWriterFlush);
    add("System.IO.TextWriter::get_NewLine/0", [](CallContext& c) {
        TextWriterState* st = textWriterFor(c);
        retUtf8(c, st ? st->newLine : std::string("\r\n"));
        return true;
    });
    add("System.IO.TextWriter::set_NewLine/1", [](CallContext& c) {
        TextWriterState* st = textWriterFor(c);
        if (st) st->newLine = argUtf8(c, 0);
        retVoid(c);
        return true;
    });
    add("System.IO.TextWriter::Close/0", textWriterDispose);
    add("System.IO.TextWriter::Dispose/0", textWriterDispose);

    add("System.IO.TextReader::ReadToEnd/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (!st) return fail(c, "System.ObjectDisposedException", "reader is closed");
        if (!loadReaderText(c.rt, *st)) {
            return fail(c, "System.IO.IOException", "reader stream is not readable");
        }
        const std::u16string rest = st->chars.substr(st->at);
        st->at = st->chars.size();
        retStr(c, rest);
        return true;
    });
    add("System.IO.TextReader::ReadLine/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (!st) return fail(c, "System.ObjectDisposedException", "reader is closed");
        if (!loadReaderText(c.rt, *st)) {
            return fail(c, "System.IO.IOException", "reader stream is not readable");
        }
        if (st->at >= st->chars.size()) {
            retNullStr(c);
            return true;
        }
        const size_t nl = st->chars.find(u'\n', st->at);
        std::u16string line;
        if (nl == std::u16string::npos) {
            line = st->chars.substr(st->at);
            st->at = st->chars.size();
        } else {
            line = st->chars.substr(st->at, nl - st->at);
            st->at = nl + 1;
            if (!line.empty() && line.back() == u'\r') line.pop_back();
        }
        retStr(c, line);
        return true;
    });
    add("System.IO.TextReader::Read/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (!st) return fail(c, "System.ObjectDisposedException", "reader is closed");
        if (!loadReaderText(c.rt, *st)) {
            return fail(c, "System.IO.IOException", "reader stream is not readable");
        }
        if (st->at >= st->chars.size()) {
            retI32(c, -1);
            return true;
        }
        retI32(c, (s32)st->chars[st->at++]);
        return true;
    });
    add("System.IO.TextReader::Peek/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (!st) return fail(c, "System.ObjectDisposedException", "reader is closed");
        if (!loadReaderText(c.rt, *st)) {
            return fail(c, "System.IO.IOException", "reader stream is not readable");
        }
        retI32(c, st->at < st->chars.size() ? (s32)st->chars[st->at] : -1);
        return true;
    });
    add("System.IO.TextReader::Close/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (st && !st->leaveOpen) closeStream(c.rt, st->stream);
        textReaders.erase(c.self);
        retVoid(c);
        return true;
    });
    add("System.IO.TextReader::Dispose/0", [](CallContext& c) {
        TextReaderState* st = textReaderFor(c);
        if (st && !st->leaveOpen) closeStream(c.rt, st->stream);
        textReaders.erase(c.self);
        retVoid(c);
        return true;
    });

    // ---- System.IO.File: the entry points bcl.cpp does not register ------
    const std::function<bool(CallContext&)> fileOpen = [](CallContext& c) {
        const std::string path = argUtf8(c, 0);
        const int mode = argS32(c, 1);
        const int access = c.args.size() >= 3 ? argS32(c, 2) : 3;
        OpenStatus status = OpenStatus::Ok;
        const u64 obj = openFileStreamObject(c, path, mode, access, status);
        if (!obj) {
            throwOpenFailure(c, status, path);
            return true;
        }
        retObj(c, obj, c.rt.ensureBuiltinType("System.IO.FileStream"));
        return true;
    };
    add("System.IO.File::Open/2", fileOpen);
    add("System.IO.File::Open/3", fileOpen);
    add("System.IO.File::Open/4", [fileOpen](CallContext& c) {
        (void)argS32(c, 3);
        return fileOpen(c);
    });

    const std::function<bool(CallContext&)> openRead = [](CallContext& c) {
        const std::string path = argUtf8(c, 0);
        OpenStatus status = OpenStatus::Ok;
        const u64 obj = openFileStreamObject(c, path, 3, 1, status);
        if (!obj) {
            throwOpenFailure(c, status, path);
            return true;
        }
        retObj(c, obj, c.rt.ensureBuiltinType("System.IO.FileStream"));
        return true;
    };
    add("System.IO.File::OpenRead/1", openRead);
    add("System.IO.File::OpenWrite/1", [](CallContext& c) {
        const std::string path = argUtf8(c, 0);
        OpenStatus status = OpenStatus::Ok;
        const u64 obj = openFileStreamObject(c, path, 4, 2, status);
        if (!obj) {
            throwOpenFailure(c, status, path);
            return true;
        }
        retObj(c, obj, c.rt.ensureBuiltinType("System.IO.FileStream"));
        return true;
    });
    add("System.IO.File::OpenText/1", [](CallContext& c) {
        const std::string path = argUtf8(c, 0);
        OpenStatus status = OpenStatus::Ok;
        const u64 stream = openFileStreamObject(c, path, 3, 1, status);
        if (!stream) {
            throwOpenFailure(c, status, path);
            return true;
        }
        ClrType* t = c.rt.ensureBuiltinType("System.IO.StreamReader");
        c.rt.ensureLayout(t);
        const u64 obj = c.rt.allocObject(t);
        if (!obj) {
            return fail(c, "System.OutOfMemoryException", "cannot allocate StreamReader");
        }
        TextReaderState st;
        st.rt = &c.rt;
        st.stream = stream;
        textReaders[obj] = std::move(st);
        retObj(c, obj, t);
        return true;
    });
    add("System.IO.File::Create/1", [](CallContext& c) {
        const std::string path = argUtf8(c, 0);
        OpenStatus status = OpenStatus::Ok;
        const u64 obj = openFileStreamObject(c, path, 2, 3, status);
        if (!obj) {
            throwOpenFailure(c, status, path);
            return true;
        }
        retObj(c, obj, c.rt.ensureBuiltinType("System.IO.FileStream"));
        return true;
    });
    add("System.IO.File::CreateText/1", [](CallContext& c) {
        const std::string path = argUtf8(c, 0);
        OpenStatus status = OpenStatus::Ok;
        const u64 stream = openFileStreamObject(c, path, 2, 2, status);
        if (!stream) {
            throwOpenFailure(c, status, path);
            return true;
        }
        ClrType* t = c.rt.ensureBuiltinType("System.IO.StreamWriter");
        c.rt.ensureLayout(t);
        const u64 obj = c.rt.allocObject(t);
        if (!obj) {
            return fail(c, "System.OutOfMemoryException", "cannot allocate StreamWriter");
        }
        TextWriterState st;
        st.rt = &c.rt;
        st.stream = stream;
        textWriters[obj] = std::move(st);
        retObj(c, obj, t);
        return true;
    });
    add("System.IO.File::AppendText/1", [](CallContext& c) {
        const std::string path = argUtf8(c, 0);
        OpenStatus status = OpenStatus::Ok;
        const u64 stream = openFileStreamObject(c, path, 6, 2, status);
        if (!stream) {
            throwOpenFailure(c, status, path);
            return true;
        }
        ClrType* t = c.rt.ensureBuiltinType("System.IO.StreamWriter");
        c.rt.ensureLayout(t);
        const u64 obj = c.rt.allocObject(t);
        if (!obj) {
            return fail(c, "System.OutOfMemoryException", "cannot allocate StreamWriter");
        }
        TextWriterState st;
        st.rt = &c.rt;
        st.stream = stream;
        textWriters[obj] = std::move(st);
        retObj(c, obj, t);
        return true;
    });

    const std::function<bool(CallContext&)> readAllLines = [](CallContext& c) {
        const std::string path = argUtf8(c, 0);
        auto data = c.rt.machine().env().readFile(path);
        if (!data) {
            c.rt.throwManaged("System.IO.FileNotFoundException", path);
            return true;
        }
        if ((u64)data->size() > kMaxStreamBytes) {
            return fail(c, "System.IO.IOException", "text file exceeds cap");
        }
        const std::string text((const char*)data->data(), data->size());
        const std::vector<std::string> lines = splitLines(text);
        const u64 arr = makeStringArray(c.rt, lines);
        retObj(c, arr, c.rt.arrayType(c.rt.stringType()));
        return true;
    };
    add("System.IO.File::ReadAllLines/1", readAllLines);
    add("System.IO.File::ReadAllLines/2", [readAllLines](CallContext& c) {
        (void)argU64(c, 1);
        return readAllLines(c);
    });

    const std::function<bool(CallContext&)> writeAllLines = [](CallContext& c) {
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArray(c.rt, argU64(c, 1), len, elem, elemSize) || len > kMaxStreamBytes) {
            return fail(c, "System.ArgumentException", "lines is not a string array");
        }
        std::string text;
        for (u64 i = 0; i < len; i++) {
            u64 str = 0;
            if (!c.rt.readGuest<u64>(argU64(c, 1) + 24 + i * 8, str)) break;
            if (i) text += "\r\n";
            text += utf16ToUtf8(c.rt.readString(str));
            if ((u64)text.size() > kMaxStreamBytes) {
                return fail(c, "System.IO.IOException", "text exceeds cap");
            }
        }
        std::vector<u8> bytes(text.begin(), text.end());
        c.rt.machine().env().writeFile(argUtf8(c, 0), bytes);
        retVoid(c);
        return true;
    };
    add("System.IO.File::WriteAllLines/2", writeAllLines);
    add("System.IO.File::WriteAllLines/3", [writeAllLines](CallContext& c) {
        (void)argU64(c, 2);
        return writeAllLines(c);
    });
    add("System.IO.File::Copy/3", [](CallContext& c) {
        auto data = c.rt.machine().env().readFile(argUtf8(c, 0));
        if (!data) {
            c.rt.throwManaged("System.IO.FileNotFoundException", argUtf8(c, 0));
            return true;
        }
        const std::string dest = argUtf8(c, 1);
        if (!argBool(c, 2) && c.rt.machine().env().fileExists(dest)) {
            return fail(c, "System.IO.IOException", "destination already exists: " + dest);
        }
        c.rt.machine().env().writeFile(dest, *data);
        retVoid(c);
        return true;
    });

    // ---- System.IO.Directory --------------------------------------------
    const std::function<bool(CallContext&, bool)> dirEntries = [](CallContext& c, bool wantDirs) {
        const std::string path = argUtf8(c, 0);
        const std::string pattern = c.args.size() >= 2 ? argUtf8(c, 1) : std::string("*");
        const bool recursive = c.args.size() >= 3 && argS32(c, 2) == 1;
        std::vector<std::string> out;
        bool ok = false;
        const std::vector<std::string> names =
            c.rt.machine().env().findFiles(path, pattern, ok);
        if (!ok) {
            c.rt.throwManaged("System.IO.DirectoryNotFoundException", path);
            return true;
        }
        for (const std::string& n : names) {
            if (n == "." || n == "..") continue;
            const std::string full = joinPath(c.rt, path, n);
            const bool isDir = c.rt.machine().env().isDirectory(full);
            if (isDir == wantDirs) out.push_back(full);
            if (recursive && isDir) {
                collectEntries(c.rt, full, pattern, wantDirs, 1, out);
            }
        }
        const u64 arr = makeStringArray(c.rt, out);
        retObj(c, arr, c.rt.arrayType(c.rt.stringType()));
        return true;
    };
    add("System.IO.Directory::GetFiles/3", [dirEntries](CallContext& c) {
        return dirEntries(c, false);
    });
    add("System.IO.Directory::GetDirectories/3", [dirEntries](CallContext& c) {
        return dirEntries(c, true);
    });
    add("System.IO.Directory::GetCurrentDirectory/0", [](CallContext& c) {
        retUtf8(c, c.rt.machine().env().currentDir());
        return true;
    });
    add("System.IO.Directory::SetCurrentDirectory/1", [](CallContext& c) {
        c.rt.machine().env().setCurrentDir(argUtf8(c, 0));
        retVoid(c);
        return true;
    });
    add("System.IO.Directory::Delete/2", [](CallContext& c) {
        const std::string path = argUtf8(c, 0);
        if (argBool(c, 1)) removeTree(c.rt, path, 0);
        else c.rt.machine().env().removeDirectory(path);
        retVoid(c);
        return true;
    });

    // ---- System.IO.DriveInfo --------------------------------------------
    // Every letter resolves to the same synthetic fixed volume; the guest file
    // system has no capacity of its own. Real DriveInfo accepts only "C", "C:"
    // or "C:\" and normalises the name, so anything else is an ArgumentException.
    add("System.IO.DriveInfo::.ctor/1", [](CallContext& c) {
        const std::string arg = argUtf8(c, 0);
        const char letter = arg.empty() ? '\0' : (char)std::toupper((unsigned char)arg[0]);
        const bool driveLetter = letter >= 'A' && letter <= 'Z';
        const bool rootShape = arg.size() == 1 ||
                               (arg.size() == 2 && arg[1] == ':') ||
                               (arg.size() == 3 && arg[1] == ':' &&
                                (arg[2] == '\\' || arg[2] == '/'));
        if (!driveLetter || !rootShape) {
            return fail(c, "System.ArgumentException", "drive name is not a root: " + arg);
        }
        DriveState st;
        st.rt = &c.rt;
        st.name = std::string(1, letter) + ":\\";
        drives[c.self] = std::move(st);
        retVoid(c);
        return true;
    });
    add("System.IO.DriveInfo::get_Name/0", [](CallContext& c) {
        DriveState* st = driveFor(c);
        retUtf8(c, st ? st->name : std::string());
        return true;
    });
    // DriveType.Fixed (3): the emulated volume is a local NTFS disk.
    add("System.IO.DriveInfo::get_DriveType/0", [](CallContext& c) {
        (void)c;
        retI32(c, 3);
        return true;
    });
    add("System.IO.DriveInfo::get_IsReady/0", [](CallContext& c) {
        retBool(c, true);
        return true;
    });
    add("System.IO.DriveInfo::get_TotalSize/0", [](CallContext& c) {
        retI64(c, (s64)kVolumeTotalBytes);
        return true;
    });
    add("System.IO.DriveInfo::get_TotalFreeSpace/0", [](CallContext& c) {
        retI64(c, (s64)kVolumeFreeBytes);
        return true;
    });
    add("System.IO.DriveInfo::get_AvailableFreeSpace/0", [](CallContext& c) {
        retI64(c, (s64)kVolumeFreeBytes);
        return true;
    });
    add("System.IO.DriveInfo::get_DriveFormat/0", [](CallContext& c) {
        retUtf8(c, "NTFS");
        return true;
    });

    // ---- System.Diagnostics.Process: enumeration ------------------------
    // The packer asserts Process.GetProcesses().Length >= 30 (a real desktop
    // has hundreds; a stripped sandbox has a handful) and then walks the
    // current process's module names looking for injected sandbox DLLs. Both
    // answers are real lists: this image, and genuine Windows modules.
    add("System.Diagnostics.Process::GetProcesses/0", [](CallContext& c) {
        static const char* const kNames[] = {
            "System", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
            "services.exe", "lsass.exe", "svchost.exe", "fontdrvhost.exe",
            "dwm.exe", "explorer.exe", "spoolsv.exe", "taskhostw.exe",
            "SearchIndexer.exe", "SecurityHealthService.exe", "audiodg.exe",
        };
        constexpr size_t kNameCount = sizeof(kNames) / sizeof(kNames[0]);
        constexpr u32 kProcessCount = 32;
        ClrType* t = c.rt.ensureBuiltinType("System.Diagnostics.Process");
        c.rt.ensureLayout(t);
        const u64 arr = c.rt.allocArray(t, kProcessCount);
        if (!arr) return fail(c, "System.OutOfMemoryException", "process list");
        for (u32 i = 0; i < kProcessCount; i++) {
            const u64 obj = c.rt.allocObject(t);
            if (!obj) break;
            u64 pid = 0;
            std::string path;
            if (i == 0) {
                pid = c.rt.machine().processId();
                path = c.rt.samplePath();
            } else {
                const std::string name = kNames[i % kNameCount];
                pid = 300 + (u64)i * 4;
                if (name.find('.') != std::string::npos) path = "C:\\Windows\\System32\\" + name;
            }
            c.rt.writeGuest<u64>(obj + 8, pid);
            c.rt.processes[obj] = Runtime::ProcessState{(u32)pid, path};
            c.rt.writeGuest<u64>(arr + 24 + (u64)i * 8, obj);
        }
        c.ret = Value{arr, c.rt.arrayType(t), false};
        return true;
    });
    // Declared as ProcessModuleCollection; the guest object is the backing
    // ProcessModule[] because the collection is walked purely through the
    // enumerator protocol, and the array's own enumerator is the one
    // bcl_collections installs.
    add("System.Diagnostics.Process::get_Modules/0", [](CallContext& c) {
        ClrType* t = c.rt.ensureBuiltinType("System.Diagnostics.ProcessModule");
        c.rt.ensureLayout(t);
        std::vector<std::string> paths = {
            "C:\\Windows\\System32\\ntdll.dll",
            "C:\\Windows\\System32\\kernel32.dll",
            "C:\\Windows\\System32\\advapi32.dll",
            "C:\\Windows\\System32\\ucrtbase.dll",
            "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\mscorlib.dll",
        };
        if (!c.rt.samplePath().empty()) paths.push_back(c.rt.samplePath());
        const u64 arr = c.rt.allocArray(t, (u32)paths.size());
        if (!arr) return fail(c, "System.OutOfMemoryException", "module list");
        for (size_t i = 0; i < paths.size(); i++) {
            const u64 obj = c.rt.allocObject(t);
            if (!obj) break;
            c.rt.writeGuest<u64>(obj + 8, c.rt.allocString(utf8ToUtf16(paths[i])));
            c.rt.writeGuest<u64>(arr + 24 + (u64)i * 8, obj);
        }
        retObj(c, arr, c.rt.ensureBuiltinType("System.Diagnostics.ProcessModuleCollection"));
        return true;
    });
    add("System.Diagnostics.ProcessModule::get_ModuleName/0", [](CallContext& c) {
        u64 s = 0;
        c.rt.readGuest<u64>(c.self + 8, s);
        const std::string path = utf16ToUtf8(c.rt.readString(s));
        const size_t slash = path.find_last_of("\\/");
        retUtf8(c, slash == std::string::npos ? path : path.substr(slash + 1));
        return true;
    });
    // ProcessModuleCollection derives from ReadOnlyCollectionBase, which is the
    // declaring type of the GetEnumerator token; its cursor protocol belongs to
    // bcl_collections, so hand the call to that implementation.
    add("System.Collections.ReadOnlyCollectionBase::GetEnumerator/0", [](CallContext& c) {
        auto it = c.rt.shims.find("System.Collections.IEnumerable::GetEnumerator/0");
        if (it == c.rt.shims.end() || !it->second) {
            return fail(c, "System.NotSupportedException", "no enumerator protocol installed");
        }
        return it->second(c);
    });
}

} // namespace emu::clr
