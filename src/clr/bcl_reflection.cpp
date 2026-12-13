// System.Reflection assembly identity, manifest-resource access and the
// System.Resources.ResourceManager surface the WinForms designer generates.
// Resource payloads are decoded straight from the .resources container; no
// Stream object has to round-trip through managed code.
#include "clr/runtime.h"

#include "clr/text.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace emu::clr {

namespace {

Value& argAt(CallContext& c, size_t i) { return c.args[i]; }

u64 argU64(CallContext& c, size_t i) { return argAt(c, i).bits; }

std::string argUtf8(CallContext& c, size_t i)
{
    return utf16ToUtf8(c.rt.readString(argAt(c, i).bits));
}

void retVoid(CallContext& c) { c.ret = Value{}; }
void retObj(CallContext& c, u64 obj, ClrType* t) { c.ret = Value{obj, t, false}; }
void retStr(CallContext& c, const std::u16string& s)
{
    c.ret = Value{c.rt.allocString(s), c.rt.stringType(), false};
}
void retNullObj(CallContext& c) { c.ret = Value{0, c.rt.objectType(), false}; }

// ResourceManager is a fabricated builtin with no instance fields, so the
// base name and owning assembly live host-side, keyed by the guest address.
struct ResourceManagerState {
    std::string baseName;
    Assembly* assembly = nullptr;
};
std::map<u64, ResourceManagerState> resourceManagers;

constexpr u32 kMagic = 0xBEEFCACE;
constexpr u32 kComDescriptorDirectory = 14;
constexpr u32 kTypeCodeUserTypes = 64;

// Bounds-checked little-endian cursor over one resource blob.
struct Reader {
    const u8* p = nullptr;
    size_t n = 0;
    size_t at = 0;

    bool need(size_t k) const { return p && at <= n && k <= n - at; }
    bool u8r(u8& v)
    {
        if (!need(1)) return false;
        v = p[at++];
        return true;
    }
    bool u32r(u32& v)
    {
        if (!need(4)) return false;
        std::memcpy(&v, p + at, 4);
        at += 4;
        return true;
    }
    bool i32r(s32& v)
    {
        u32 raw = 0;
        if (!u32r(raw)) return false;
        v = (s32)raw;
        return true;
    }
    // 7-bit encoded integer (ECMA-335 II.23.2 and BinaryWriter).
    bool sevenBit(u32& v)
    {
        u32 result = 0;
        int shift = 0;
        for (;;) {
            u8 b = 0;
            if (!u8r(b)) return false;
            result |= (u32)(b & 0x7F) << shift;
            if ((b & 0x80) == 0) break;
            shift += 7;
            if (shift > 28) return false;
        }
        v = result;
        return true;
    }
    bool bytes(std::string& out)
    {
        u32 len = 0;
        if (!sevenBit(len)) return false;
        if (!need(len)) return false;
        out.assign((const char*)(p + at), len);
        at += len;
        return true;
    }
};

bool u32At(const std::vector<u8>& d, size_t off, u32& v)
{
    if (off + 4 > d.size()) return false;
    std::memcpy(&v, d.data() + off, 4);
    return true;
}

// .resources writers under .NET Framework store the designer strings as
// UTF-16 code units behind a byte count. Older writers use UTF-8. Both are
// unambiguous by looking at the high bytes.
std::string decodeText(const char* p, size_t n)
{
    if (n == 0) return std::string();
    bool utf16 = (n % 2) == 0 && n >= 2;
    if (utf16) {
        size_t highZero = 0;
        for (size_t i = 1; i < n; i += 2) {
            if (p[i] == 0) highZero++;
        }
        utf16 = highZero * 3 >= n / 2;
    }
    if (!utf16) return std::string(p, n);
    std::u16string wide;
    wide.reserve(n / 2);
    for (size_t i = 0; i + 1 < n; i += 2) {
        u16 unit = 0;
        std::memcpy(&unit, p + i, 2);
        wide.push_back((char16_t)unit);
    }
    return utf16ToUtf8(wide);
}

bool printable(const std::string& s)
{
    for (unsigned char ch : s) {
        if (ch < 0x20 || ch == 0x7F) return false;
    }
    return true;
}

bool u32AtPtr(const u8* p, size_t size, size_t off, u32& v)
{
    if (off + 4 > size) return false;
    std::memcpy(&v, p + off, 4);
    return true;
}

bool cliHeaderFileOffset(const PeImage& img, u32& out)
{
    const std::vector<u8>& d = img.data;
    u32 lfanew = 0;
    if (!u32At(d, 0x3C, lfanew)) return false;
    if ((size_t)lfanew + 24 + 2 > d.size()) return false;
    u16 magic = 0;
    std::memcpy(&magic, d.data() + (size_t)lfanew + 24, 2);
    size_t opt = (size_t)lfanew + 24;
    size_t dirs = 0;
    if (magic == 0x10B) dirs = opt + 0x60;
    else if (magic == 0x20B) dirs = opt + 0x70;
    else return false;
    u32 rva = 0;
    if (!u32At(d, dirs + (size_t)kComDescriptorDirectory * 8, rva)) return false;
    if (rva == 0) return false;
    u32 off = 0;
    if (!img.rvaToOffset(rva, off)) return false;
    out = off;
    return true;
}

bool resourcesSection(const PeImage& img, const u8*& data, u32& size)
{
    u32 cli = 0;
    if (!cliHeaderFileOffset(img, cli)) return false;
    u32 rva = 0, len = 0;
    if (!u32At(img.data, (size_t)cli + 0x18, rva)) return false;
    if (!u32At(img.data, (size_t)cli + 0x1C, len)) return false;
    if (rva == 0 || len == 0) return false;
    u32 off = 0;
    if (!img.rvaToOffset(rva, off)) return false;
    if (off >= img.data.size()) return false;
    size = (u32)std::min<size_t>(len, img.data.size() - off);
    data = img.data.data() + off;
    return size > 0;
}

// Locate the bytes of an assembly-embedded manifest resource. Resources that
// live in a separate File row are not followed.
bool findManifestResource(const Assembly& a, const std::string& name, const u8*& ptr, u32& len)
{
    const u8* section = nullptr;
    u32 sectionSize = 0;
    if (!resourcesSection(a.pe, section, sectionSize)) return false;
    const u32 rows = a.md.rowCount(Table::ManifestResource);
    u32 start = 0;
    bool found = false;
    for (u32 row = 1; row <= rows; row++) {
        const ManifestResourceRow r = a.md.manifestResource(row);
        if (r.name == name && r.implementation == 0) {
            start = r.offset;
            found = true;
            break;
        }
    }
    if (!found || start >= sectionSize) return false;
    // The table stores no size: the blob runs to the next embedded resource.
    u32 end = sectionSize;
    for (u32 row = 1; row <= rows; row++) {
        const ManifestResourceRow r = a.md.manifestResource(row);
        if (r.implementation != 0) continue;
        if (r.offset > start && r.offset < end) end = r.offset;
    }
    ptr = section + start;
    len = end - start;
    // Embedded resources carry an int32 byte count before the blob itself; the
    // table only records the start of that pair.
    u32 stored = 0;
    if (len >= 4) {
        std::memcpy(&stored, ptr, 4);
        if (stored >= 4 && stored <= len - 4) {
            ptr += 4;
            len = stored;
        }
    }
    return true;
}

struct ResourceSet {
    u32 setVersion = 0;
    std::vector<std::string> typeNames;
    std::vector<std::string> names;
    std::vector<u32> positions;
    const u8* bytes = nullptr;
    size_t size = 0;
    size_t dataBase = 0;
    bool v2() const { return setVersion >= 2; }
};

bool parseResourceSet(const u8* data, size_t size, ResourceSet& out)
{
    out.bytes = data;
    out.size = size;
    Reader r{data, size, 0};
    u32 magic = 0, headerVersion = 0, skip = 0;
    if (!r.u32r(magic) || magic != kMagic) return false;
    if (!r.u32r(headerVersion)) return false;
    if (headerVersion > 2) return false;
    // The reader/resource-set type names sit in this skipped region; only the
    // resource set itself matters here.
    if (!r.u32r(skip)) return false;
    if (skip > size || r.at + skip > size) return false;
    r.at += skip;
    u32 numResources = 0, numTypes = 0;
    if (!r.u32r(out.setVersion)) return false;
    if (out.setVersion != 1 && out.setVersion != 2) return false;
    if (!r.u32r(numResources) || !r.u32r(numTypes)) return false;
    if (numResources > 0x4000 || numTypes > 0x400) return false;
    const u32 typeStrings = out.v2() ? numTypes : numTypes + 1;
    for (u32 i = 0; i < typeStrings; i++) {
        std::string raw;
        if (!r.bytes(raw)) return false;
        out.typeNames.push_back(decodeText(raw.data(), raw.size()));
    }
    // Writers pad the type table with 'P' bytes up to an 8-byte boundary.
    const size_t aligned = (r.at + 7) & ~(size_t)7;
    if (aligned <= size) r.at = aligned;
    while (r.at < size && data[r.at] == 'P') r.at++;
    if (r.at > size) return false;

    std::vector<u32> hashes(numResources, 0);
    out.positions.assign(numResources, 0);
    for (u32 i = 0; i < numResources; i++) {
        if (!r.u32r(hashes[i])) return false;
    }
    for (u32 i = 0; i < numResources; i++) {
        if (!r.u32r(out.positions[i])) return false;
    }

    // Two layouts exist: the v2 writer records the data-section offset before
    // the name section, older writers put the names straight after the
    // position table. Probe both and keep whichever yields readable names.
    struct Candidate {
        size_t nameBase = 0;
        size_t dataBase = 0;
        bool haveDataBase = false;
    };
    Candidate candidates[2];
    size_t count = 0;
    {
        u32 maybeData = 0;
        if (u32AtPtr(data, size, r.at, maybeData) && maybeData > r.at + 4 && maybeData <= size) {
            Candidate a;
            a.nameBase = r.at + 4;
            a.dataBase = maybeData;
            a.haveDataBase = true;
            candidates[count++] = a;
        }
    }
    candidates[count++] = Candidate{r.at, 0, false};

    for (size_t c = 0; c < count; c++) {
        std::vector<std::string> names(numResources);
        bool ok = true;
        size_t namesEnd = candidates[c].nameBase;
        for (u32 i = 0; i < numResources && ok; i++) {
            const size_t base = candidates[c].nameBase;
            const u32 pos = out.positions[i];
            Reader nr{data, size, base + pos};
            size_t after = nr.at;
            std::string raw;
            if (!nr.bytes(raw)) { ok = false; break; }
            after = nr.at;
            names[i] = decodeText(raw.data(), raw.size());
            if (!printable(names[i])) ok = false;
            namesEnd = std::max(namesEnd, after);
        }
        if (!ok) continue;
        size_t dataBase = candidates[c].haveDataBase ? candidates[c].dataBase
                                                     : ((namesEnd + 7) & ~(size_t)7);
        if (dataBase >= size) continue;
        // Probe the first value so a layout that cannot decode is skipped.
        Reader vr{data, size, dataBase + out.positions[0]};
        bool probe = false;
        if (out.v2()) {
            u32 code = 0;
            probe = vr.sevenBit(code);
        } else {
            s32 index = 0;
            probe = vr.i32r(index);
        }
        if (!probe) continue;
        out.names = std::move(names);
        out.dataBase = dataBase;
        return true;
    }
    return false;
}

enum class ResourceKind { None, Null, String, Bytes, Scalar, Object };

struct ResourceValue {
    ResourceKind kind = ResourceKind::None;
    std::string text;
    std::vector<u8> bytes;
    u64 scalar = 0;
    std::string typeName;
};

bool scalarSize(const std::string& typeName, u32& bytes, Elem& elem)
{
    struct Spec { const char* name; u32 bytes; Elem elem; };
    static const Spec specs[] = {
        {"System.Boolean", 1, Elem::Bool}, {"System.Char", 2, Elem::Char},
        {"System.SByte", 1, Elem::I1}, {"System.Byte", 1, Elem::U1},
        {"System.Int16", 2, Elem::I2}, {"System.UInt16", 2, Elem::U2},
        {"System.Int32", 4, Elem::I4}, {"System.UInt32", 4, Elem::U4},
        {"System.Int64", 8, Elem::I8}, {"System.UInt64", 8, Elem::U8},
        {"System.Single", 4, Elem::R4}, {"System.Double", 8, Elem::R8},
    };
    for (const auto& spec : specs) {
        if (typeName != spec.name) continue;
        bytes = spec.bytes;
        elem = spec.elem;
        return true;
    }
    return false;
}

// ResourceTypeCode values used by the v2 container (System.Resources).
Elem elemForTypeCode(u32 code, u32& size)
{
    switch (code) {
    case 2: size = 1; return Elem::Bool;
    case 3: size = 2; return Elem::Char;
    case 4: size = 1; return Elem::U1;
    case 5: size = 1; return Elem::I1;
    case 6: size = 2; return Elem::I2;
    case 7: size = 2; return Elem::U2;
    case 8: size = 4; return Elem::I4;
    case 9: size = 4; return Elem::U4;
    case 10: size = 8; return Elem::I8;
    case 11: size = 8; return Elem::U8;
    case 12: size = 4; return Elem::R4;
    default: size = 8; return Elem::R8;
    }
}

bool readResourceValue(const ResourceSet& set, u32 position, ResourceValue& out)
{
    if ((size_t)position >= set.size) return false;
    Reader r{set.bytes, set.size, set.dataBase + position};
    if (set.v2()) {
        u32 code = 0;
        if (!r.sevenBit(code)) return false;
        if (code == 0) { out.kind = ResourceKind::Null; return true; }
        if (code == 1) {
            std::string raw;
            if (!r.bytes(raw)) return false;
            out.text = decodeText(raw.data(), raw.size());
            out.kind = ResourceKind::String;
            return true;
        }
        if (code == 32) {
            std::string raw;
            if (!r.bytes(raw)) return false;
            out.bytes.assign(raw.begin(), raw.end());
            out.kind = ResourceKind::Bytes;
            return true;
        }
        if (code >= kTypeCodeUserTypes) {
            const u32 index = code - kTypeCodeUserTypes;
            if (index >= set.typeNames.size()) return false;
            out.typeName = set.typeNames[index];
            out.kind = ResourceKind::Object;
            return true;
        }
        u32 size = 0;
        const Elem elem = elemForTypeCode(code, size);
        (void)elem;
        if (!r.need(size)) return false;
        out.scalar = 0;
        std::memcpy(&out.scalar, r.p + r.at, size);
        out.typeName = "System.Int64";
        out.kind = ResourceKind::Scalar;
        return true;
    }
    // Version 1: int32 type index into the type table, -1 for null.
    s32 typeIndex = 0;
    if (!r.i32r(typeIndex)) return false;
    if (typeIndex < 0) { out.kind = ResourceKind::Null; return true; }
    if ((size_t)typeIndex >= set.typeNames.size() + 1) return false;
    const std::string typeName = typeIndex == 0 ? std::string("System.String")
                                                : set.typeNames[(size_t)typeIndex - 1];
    out.typeName = typeName;
    if (typeName == "System.String" || typeName.rfind("System.String,", 0) == 0) {
        std::string raw;
        if (!r.bytes(raw)) return false;
        out.text = decodeText(raw.data(), raw.size());
        out.kind = ResourceKind::String;
        return true;
    }
    if (typeName == "System.Byte[]") {
        s32 len = 0;
        if (!r.i32r(len) || len < 0) return false;
        if (!r.need((size_t)len)) return false;
        out.bytes.assign(r.p + r.at, r.p + r.at + (size_t)len);
        r.at += (size_t)len;
        out.kind = ResourceKind::Bytes;
        return true;
    }
    u32 size = 0;
    Elem elem = Elem::I8;
    if (!scalarSize(typeName, size, elem)) {
        out.kind = ResourceKind::Object;
        return true;
    }
    if (!r.need(size)) return false;
    out.scalar = 0;
    std::memcpy(&out.scalar, r.p + r.at, size);
    out.kind = ResourceKind::Scalar;
    return true;
}

bool lookupResourceValue(Assembly* assembly, const std::string& baseName,
                         const std::string& entryName, ResourceValue& out)
{
    if (!assembly) return false;
    const u8* blob = nullptr;
    u32 blobSize = 0;
    if (!findManifestResource(*assembly, baseName + ".resources", blob, blobSize)) return false;
    ResourceSet set;
    if (!parseResourceSet(blob, blobSize, set)) return false;
    for (size_t i = 0; i < set.names.size(); i++) {
        if (set.names[i] != entryName) continue;
        if (i >= set.positions.size()) return false;
        return readResourceValue(set, set.positions[i], out);
    }
    return false;
}

std::string stripAssemblyQualifier(const std::string& typeName)
{
    const size_t comma = typeName.find(',');
    return comma == std::string::npos ? typeName : typeName.substr(0, comma);
}

void noteImage(Runtime& rt, u64 obj, const std::string& typeName);

void returnResourceValue(CallContext& c, const ResourceValue& value)
{
    switch (value.kind) {
    case ResourceKind::String:
        retStr(c, utf8ToUtf16(value.text));
        break;
    case ResourceKind::Bytes: {
        ClrType* byteType = c.rt.primitiveType(Elem::U1);
        const u64 arr = c.rt.allocArray(byteType, (u32)value.bytes.size());
        if (arr && !value.bytes.empty())
            c.rt.writeGuest(arr + 24, value.bytes.data(), value.bytes.size());
        c.ret = Value{arr, c.rt.arrayType(byteType), false};
        break;
    }
    case ResourceKind::Scalar: {
        const std::string& name = value.typeName;
        u32 size = 8;
        Elem elem = Elem::I8;
        if (!scalarSize(name, size, elem)) size = 8;
        ClrType* type = c.rt.primitiveType(elem);
        (void)size;
        const u64 boxed = c.rt.boxValue(type, value.scalar);
        Value v{boxed, type, false};
        v.boxed = true;
        c.ret = v;
        break;
    }
    case ResourceKind::Object: {
        // Payload is a BinaryFormatter stream; the object itself is opaque to
        // this runtime, so hand back a typed, zero-initialised instance.
        const std::string fullName = stripAssemblyQualifier(value.typeName);
        if (fullName.empty()) {
            retNullObj(c);
            break;
        }
        ClrType* type = c.rt.ensureBuiltinType(fullName);
        const u64 obj = type ? c.rt.allocObject(type) : 0;
        if (obj) noteImage(c.rt, obj, fullName);
        retObj(c, obj, type ? type : c.rt.objectType());
        break;
    }
    default:
        retNullObj(c);
        break;
    }
}

Assembly* assemblyForRet(CallContext& c, ClrType* t)
{
    if (t && t->assembly) return t->assembly;
    const std::string name = c.rt.assemblyName();
    Assembly* a = name.empty() ? nullptr : c.rt.findAssembly(name);
    return a ? a : c.rt.findAssembly("mscorlib");
}

ResourceManagerState* managerFor(CallContext& c)
{
    auto it = resourceManagers.find(c.self);
    return it == resourceManagers.end() ? nullptr : &it->second;
}

// Resource image payloads are BinaryFormatter GDI+ streams this subset does
// not decode, so an image object gets a fixed, plausible pixel size. Both
// dimensions are non-zero because managed code divides by the height when it
// walks the bitmap.
constexpr s32 kImageWidth = 128;
constexpr s32 kImageHeight = 96;
std::map<u64, std::pair<s32, s32>> imageSizes;

std::pair<s32, s32> imageSizeOf(u64 obj)
{
    auto it = imageSizes.find(obj);
    if (it != imageSizes.end()) return it->second;
    return {kImageWidth, kImageHeight};
}

void noteImage(Runtime& rt, u64 obj, const std::string& typeName)
{
    if (typeName != "System.Drawing.Bitmap" && typeName != "System.Drawing.Image") return;
    (void)rt;
    imageSizes[obj] = {kImageWidth, kImageHeight};
}

} // namespace

// Defined in bcl_assembly.cpp: the assembly / Type / member-invocation surface.
void installAssemblyShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add);

void installReflectionShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add)
{
    // ---- System.Type::get_Assembly -------------------------------------
    add("System.Type::get_Assembly/0", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        Assembly* a = assemblyForRet(c, t);
        retObj(c, c.rt.makeAssemblyObject(a), c.rt.ensureBuiltinType("System.Reflection.Assembly"));
        return true;
    });

    // ---- Assembly manifest resources -----------------------------------
    const std::function<bool(CallContext&)> openManifest = [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        const std::string name = argUtf8(c, 0);
        const u8* blob = nullptr;
        u32 blobSize = 0;
        ClrType* streamType = c.rt.ensureBuiltinType("System.IO.MemoryStream");
        if (!a || !findManifestResource(*a, name, blob, blobSize)) {
            retNullObj(c);
            return true;
        }
        const u64 obj = c.rt.allocObject(streamType);
        if (obj) {
            Runtime::MemoryStreamState st;
            st.data.assign(blob, blob + blobSize);
            c.rt.memoryStreams[obj] = std::move(st);
        }
        retObj(c, obj, streamType);
        return true;
    };
    add("System.Reflection.Assembly::GetManifestResourceStream/1", openManifest);
    add("System.Reflection.Assembly::GetManifestResourceStream/2", openManifest);
    add("System.Reflection.Assembly::GetManifestResourceNames/0", [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        ClrType* strType = c.rt.stringType();
        const u32 rows = a ? a->md.rowCount(Table::ManifestResource) : 0;
        const u64 arr = c.rt.allocArray(strType, rows);
        if (a && arr) {
            for (u32 row = 1; row <= rows; row++) {
                const ManifestResourceRow r = a->md.manifestResource(row);
                c.rt.writeGuest<u64>(arr + 24 + (u64)(row - 1) * 8,
                                     c.rt.allocString(utf8ToUtf16(r.name)));
            }
        }
        c.ret = Value{arr, c.rt.arrayType(strType), false};
        return true;
    });

    // ---- ResourceManager ------------------------------------------------
    add("System.Resources.ResourceManager::.ctor/1", [](CallContext& c) {
        ResourceManagerState st;
        st.baseName = argUtf8(c, 0);
        ClrType* self = c.rt.runtimeTypeOf(c.self);
        st.assembly = assemblyForRet(c, self);
        resourceManagers[c.self] = std::move(st);
        retVoid(c);
        return true;
    });
    add("System.Resources.ResourceManager::.ctor/2", [](CallContext& c) {
        ResourceManagerState st;
        st.baseName = argUtf8(c, 0);
        st.assembly = argU64(c, 1) ? c.rt.assemblyFromObject(argU64(c, 1)) : nullptr;
        if (!st.assembly) {
            ClrType* self = c.rt.runtimeTypeOf(c.self);
            st.assembly = assemblyForRet(c, self);
        }
        resourceManagers[c.self] = std::move(st);
        retVoid(c);
        return true;
    });
    const std::function<bool(CallContext&)> getObject = [](CallContext& c) {
        ResourceManagerState* st = managerFor(c);
        if (!st) {
            retNullObj(c);
            return true;
        }
        ResourceValue value;
        if (!lookupResourceValue(st->assembly, st->baseName, argUtf8(c, 0), value)) {
            retNullObj(c);
            return true;
        }
        returnResourceValue(c, value);
        return true;
    };
    add("System.Resources.ResourceManager::GetObject/1", getObject);
    add("System.Resources.ResourceManager::GetObject/2", getObject);
    const std::function<bool(CallContext&)> getString = [](CallContext& c) {
        ResourceManagerState* st = managerFor(c);
        ResourceValue value;
        if (!st || !lookupResourceValue(st->assembly, st->baseName, argUtf8(c, 0), value)) {
            c.ret = Value{0, c.rt.stringType(), false};
            return true;
        }
        if (value.kind == ResourceKind::String) retStr(c, utf8ToUtf16(value.text));
        else c.ret = Value{0, c.rt.stringType(), false};
        return true;
    };
    add("System.Resources.ResourceManager::GetString/1", getString);
    add("System.Resources.ResourceManager::GetString/2", getString);
    add("System.Resources.ResourceManager::get_BaseNameField/0", [](CallContext& c) {
        ResourceManagerState* st = managerFor(c);
        retStr(c, utf8ToUtf16(st ? st->baseName : std::string()));
        return true;
    });

    // ---- image objects --------------------------------------------------
    // These override the headless zero-size shims: a resource-loaded image is
    // opaque here, but managed code reads its size and divides by the height.
    const std::function<bool(CallContext&)> width = [](CallContext& c) {
        c.ret = Value{(u64)(s64)imageSizeOf(c.self).first, c.rt.primitiveType(Elem::I4)};
        return true;
    };
    const std::function<bool(CallContext&)> height = [](CallContext& c) {
        c.ret = Value{(u64)(s64)imageSizeOf(c.self).second, c.rt.primitiveType(Elem::I4)};
        return true;
    };
    add("System.Drawing.Bitmap::get_Width/0", width);
    add("System.Drawing.Bitmap::get_Height/0", height);
    add("System.Drawing.Image::get_Width/0", width);
    add("System.Drawing.Image::get_Height/0", height);
    add("System.Drawing.Bitmap::get_Size/0", [](CallContext& c) {
        ClrType* type = c.rt.ensureBuiltinType("System.Drawing.Size");
        c.rt.ensureLayout(type);
        const u32 size = type && type->size ? type->size : 8;
        const u64 p = c.rt.frameAlloc(c.rt.frame(), size, 8);
        const std::pair<s32, s32> wh = imageSizeOf(c.self);
        if (p) {
            std::vector<u8> zeros(size, 0);
            c.rt.writeGuest(p, zeros.data(), size);
            c.rt.writeGuest<s32>(p, wh.first);
            c.rt.writeGuest<s32>(p + 4, wh.second);
        }
        retObj(c, p, type);
        return true;
    });
    add("System.Drawing.Bitmap::GetPixel/2", [](CallContext& c) {
        (void)argAt(c, 0);
        (void)argAt(c, 1);
        ClrType* type = c.rt.ensureBuiltinType("System.Drawing.Color");
        c.rt.ensureLayout(type);
        const u32 size = type && type->size ? type->size : 8;
        const u64 p = c.rt.frameAlloc(c.rt.frame(), size, 8);
        if (p) {
            std::vector<u8> zeros(size, 0);
            c.rt.writeGuest(p, zeros.data(), size);
        }
        retObj(c, p, type);
        return true;
    });
    add("System.Drawing.Image::get_HorizontalResolution/0", [](CallContext& c) {
        c.ret = Value{96, c.rt.primitiveType(Elem::R4)};
        return true;
    });
    add("System.Drawing.Image::get_VerticalResolution/0", [](CallContext& c) {
        c.ret = Value{96, c.rt.primitiveType(Elem::R4)};
        return true;
    });

    installAssemblyShims(add);
}

} // namespace emu::clr
