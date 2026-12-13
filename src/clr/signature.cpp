#include "clr/signature.h"

#include <algorithm>

namespace emu::clr {

namespace {

class Reader {
public:
    Reader(const u8* data, u32 size, std::string& err) : p_(data), size_(size), err_(err) {}

    bool empty() const { return pos_ >= size_; }
    u32 pos() const { return pos_; }
    u32 remaining() const { return size_ - pos_; }

    bool readU8(u8& v)
    {
        if (pos_ >= size_) { err_ = "signature truncated"; return false; }
        v = p_[pos_++];
        return true;
    }
    bool readU16(u16& v)
    {
        if (pos_ + 2 > size_) { err_ = "signature truncated"; return false; }
        v = (u16)(p_[pos_] | (p_[pos_ + 1] << 8));
        pos_ += 2;
        return true;
    }
    bool readU32(u32& v)
    {
        if (pos_ + 4 > size_) { err_ = "signature truncated"; return false; }
        v = (u32)p_[pos_] | ((u32)p_[pos_ + 1] << 8) | ((u32)p_[pos_ + 2] << 16) |
            ((u32)p_[pos_ + 3] << 24);
        pos_ += 4;
        return true;
    }
    bool compressed(u32& v)
    {
        if (pos_ >= size_) { err_ = "signature truncated"; return false; }
        u8 b = p_[pos_++];
        if ((b & 0x80) == 0) { v = b; return true; }
        if ((b & 0xC0) == 0x80) {
            if (pos_ >= size_) { err_ = "signature truncated"; return false; }
            v = ((u32)(b & 0x3F) << 8) | p_[pos_++];
            return true;
        }
        if ((b & 0xE0) == 0xC0) {
            if (pos_ + 1 >= size_) { err_ = "signature truncated"; return false; }
            v = ((u32)(b & 0x1F) << 16) | ((u32)p_[pos_] << 8) | p_[pos_ + 1];
            pos_ += 2;
            return true;
        }
        if ((b & 0xF0) == 0xE0) {
            if (pos_ + 3 > size_) { err_ = "signature truncated"; return false; }
            v = ((u32)(b & 0x0F) << 24) | ((u32)p_[pos_] << 16) |
                ((u32)p_[pos_ + 1] << 8) | p_[pos_ + 2];
            pos_ += 3;
            return true;
        }
        err_ = "bad compressed integer";
        return false;
    }
    bool compressedSigned(s32& v)
    {
        u32 raw = 0;
        if (!compressed(raw)) return false;
        // ECMA-335 II.23.2: the low bit is the sign; rotate right by one and
        // sign-extend to 32 bits. Array lower bounds are the only consumer and
        // multdim arrays are rejected later, so a conservative decode is fine.
        u32 val = raw >> 1;
        if (raw & 1) val |= 0x80000000u;
        v = (s32)val;
        return true;
    }

private:
    const u8* p_;
    u32 size_;
    u32 pos_ = 0;
    std::string& err_;
};

bool typeDefOrRef(Reader& r, const Metadata& md, u32& token)
{
    u32 raw = 0;
    if (!r.compressed(raw)) return false;
    CodedRef ref = md.decode(Coded::TypeDefOrRef, raw);
    if (!ref.valid) return false; // nil type token
    token = ref.token;
    return true;
}

bool parseType(Reader& r, const Metadata& md, SigType& out, std::string& err,
               int depth = 0);

bool parseMethodSigBody(Reader& r, const Metadata& md, MethodSig& sig, std::string& err,
                        int depth)
{
    u8 cc = 0;
    if (!r.readU8(cc)) return false;
    sig.callConv = cc;
    if (sig.isVararg()) { err = "vararg signatures are not supported"; return false; }
    if (sig.isGeneric()) {
        if (!r.compressed(sig.genericParamCount)) return false;
    }
    if (!r.compressed(sig.paramCount)) return false;
    if (sig.paramCount > 0x10000) { err = "implausible parameter count"; return false; }
    if (!parseType(r, md, sig.ret, err, depth + 1)) return false;
    for (u32 i = 0; i < sig.paramCount; i++) {
        SigType p;
        if (!parseType(r, md, p, err, depth + 1)) return false;
        if (p.elem == Elem::Sentinel) {
            if (!parseType(r, md, p, err, depth + 1)) return false;
        }
        sig.params.push_back(std::move(p));
    }
    return true;
}

bool parseType(Reader& r, const Metadata& md, SigType& out, std::string& err, int depth)
{
    if (depth > 32) { err = "signature nesting too deep"; return false; }
    u8 b = 0;
    if (!r.readU8(b)) return false;
    out = SigType{};
    out.elem = (Elem)b;
    switch (out.elem) {
    case Elem::Void:
    case Elem::Bool:
    case Elem::Char:
    case Elem::I1:
    case Elem::U1:
    case Elem::I2:
    case Elem::U2:
    case Elem::I4:
    case Elem::U4:
    case Elem::I8:
    case Elem::U8:
    case Elem::R4:
    case Elem::R8:
    case Elem::String:
    case Elem::Object:
    case Elem::I:
    case Elem::U:
    case Elem::TypedByRef:
        return true;
    case Elem::Class:
    case Elem::ValueType:
        return typeDefOrRef(r, md, out.token);
    case Elem::Var:
    case Elem::MVar:
        return r.compressed(out.genericParam);
    case Elem::Ptr:
    case Elem::ByRef: {
        SigType inner;
        if (!parseType(r, md, inner, err, depth + 1)) return false;
        out.args.push_back(std::move(inner));
        return true;
    }
    case Elem::SzArray: {
        SigType inner;
        if (!parseType(r, md, inner, err, depth + 1)) return false;
        out.args.push_back(std::move(inner));
        out.rank = 1;
        return true;
    }
    case Elem::Array: {
        SigType inner;
        if (!parseType(r, md, inner, err, depth + 1)) return false;
        out.args.push_back(std::move(inner));
        u32 rank = 0;
        if (!r.compressed(rank)) return false;
        out.rank = rank;
        u32 sizes = 0;
        if (!r.compressed(sizes)) return false;
        for (u32 i = 0; i < sizes; i++) {
            u32 sz = 0;
            if (!r.compressed(sz)) return false;
        }
        u32 loBounds = 0;
        if (!r.compressed(loBounds)) return false;
        for (u32 i = 0; i < loBounds; i++) {
            s32 lo = 0;
            if (!r.compressedSigned(lo)) return false;
        }
        return true;
    }
    case Elem::GenericInst: {
        u8 kind = 0;
        if (!r.readU8(kind)) return false;
        if (kind != (u8)Elem::Class && kind != (u8)Elem::ValueType) {
            err = "generic instance without class/valuetype";
            return false;
        }
        u32 token = 0;
        if (!typeDefOrRef(r, md, token)) return false;
        out.token = token;
        u32 count = 0;
        if (!r.compressed(count)) return false;
        if (count > 128) { err = "implausible generic arity"; return false; }
        out.elem = Elem::GenericInst;
        for (u32 i = 0; i < count; i++) {
            SigType a;
            if (!parseType(r, md, a, err, depth + 1)) return false;
            out.args.push_back(std::move(a));
        }
        return true;
    }
    case Elem::FnPtr: {
        MethodSig nested;
        if (!parseMethodSigBody(r, md, nested, err, depth + 1)) return false;
        return true;
    }
    case Elem::CModReqd:
    case Elem::CModOpt: {
        SigType mod;
        u32 token = 0;
        if (!typeDefOrRef(r, md, token)) return false;
        mod.elem = Elem::Class;
        mod.token = token;
        SigType actual;
        if (!parseType(r, md, actual, err, depth + 1)) return false;
        actual.mods.push_back(std::move(mod));
        out = std::move(actual);
        return true;
    }
    case Elem::Pinned: {
        SigType actual;
        if (!parseType(r, md, actual, err, depth + 1)) return false;
        actual.pinned = true;
        out = std::move(actual);
        return true;
    }
    case Elem::Sentinel:
        return true;
    case Elem::Internal:
    case Elem::Modifier: {
        u32 ignored = 0;
        if (!r.compressed(ignored)) return false;
        return true;
    }
    default:
        err = "unknown element type 0x" + hex(b, 2);
        return false;
    }
}

std::string typeRefDisplay(const Metadata& md, u32 token)
{
    const Table t = table_of_token(token);
    const u32 row = row_of_token(token);
    if (t == Table::TypeDef) {
        const TypeDefRow d = md.typeDef(row);
        return d.fullName();
    }
    if (t == Table::TypeRef) {
        const TypeRefRow r = md.typeRef(row);
        std::string name = r.name;
        if (!r.resolutionScope.valid) return r.fullName();
        if (r.resolutionScope.table == Table::TypeRef)
            return typeRefDisplay(md, r.resolutionScope.token) + "/" + name;
        std::string asmName;
        if (r.resolutionScope.table == Table::AssemblyRef)
            asmName = md.assemblyRef(r.resolutionScope.row).name;
        return asmName.empty() ? r.fullName() : "[" + asmName + "]" + r.fullName();
    }
    if (t == Table::TypeSpec) return "<typespec " + hex(token) + ">";
    return "<type " + hex(token) + ">";
}

} // namespace

bool parseMethodSig(const Metadata& md, u32 blobIndex, MethodSig& out, std::string& err)
{
    out = MethodSig{};
    BlobView blob = md.blobAt(blobIndex);
    if (!blob.data) { err = "method signature missing"; return false; }
    Reader r(blob.data, blob.size, err);
    return parseMethodSigBody(r, md, out, err, 0);
}

bool parseFieldSig(const Metadata& md, u32 blobIndex, FieldSig& out, std::string& err)
{
    out = FieldSig{};
    BlobView blob = md.blobAt(blobIndex);
    if (!blob.data) { err = "field signature missing"; return false; }
    Reader r(blob.data, blob.size, err);
    u8 cc = 0;
    if (!r.readU8(cc)) return false;
    if ((cc & 0x0F) != 0x06) { err = "field signature has bad calling convention"; return false; }
    return parseType(r, md, out.type, err);
}

bool parseLocalSig(const Metadata& md, u32 blobIndex, LocalSig& out, std::string& err)
{
    out = LocalSig{};
    BlobView blob = md.blobAt(blobIndex);
    if (!blob.data) { err = "local signature missing"; return false; }
    Reader r(blob.data, blob.size, err);
    u8 cc = 0;
    if (!r.readU8(cc)) return false;
    if ((cc & 0x0F) != 0x07) { err = "local signature has bad calling convention"; return false; }
    u32 count = 0;
    if (!r.compressed(count)) return false;
    if (count > 0x10000) { err = "implausible local count"; return false; }
    for (u32 i = 0; i < count; i++) {
        SigType t;
        if (!parseType(r, md, t, err)) return false;
        out.locals.push_back(std::move(t));
    }
    return true;
}

bool parseTypeSig(const Metadata& md, u32 blobIndex, SigType& out, std::string& err)
{
    out = SigType{};
    BlobView blob = md.blobAt(blobIndex);
    if (!blob.data) { err = "type signature missing"; return false; }
    Reader r(blob.data, blob.size, err);
    return parseType(r, md, out, err);
}

bool parseMethodSpecSig(const Metadata& md, u32 blobIndex, std::vector<SigType>& out,
                        std::string& err)
{
    out.clear();
    BlobView blob = md.blobAt(blobIndex);
    if (!blob.data) { err = "method spec signature missing"; return false; }
    Reader r(blob.data, blob.size, err);
    u8 cc = 0;
    if (!r.readU8(cc)) return false;
    if ((cc & 0x0F) != 0x0A) { err = "method spec signature has bad calling convention"; return false; }
    u32 count = 0;
    if (!r.compressed(count)) return false;
    if (count > 128) { err = "implausible method generic arity"; return false; }
    for (u32 i = 0; i < count; i++) {
        SigType t;
        if (!parseType(r, md, t, err)) return false;
        out.push_back(std::move(t));
    }
    return true;
}

std::string sigTypeToString(const Metadata& md, const SigType& t)
{
    switch (t.elem) {
    case Elem::Void: return "void";
    case Elem::Bool: return "bool";
    case Elem::Char: return "char";
    case Elem::I1: return "int8";
    case Elem::U1: return "uint8";
    case Elem::I2: return "int16";
    case Elem::U2: return "uint16";
    case Elem::I4: return "int32";
    case Elem::U4: return "uint32";
    case Elem::I8: return "int64";
    case Elem::U8: return "uint64";
    case Elem::R4: return "float32";
    case Elem::R8: return "float64";
    case Elem::String: return "string";
    case Elem::Object: return "object";
    case Elem::I: return "nativeint";
    case Elem::U: return "nativeuint";
    case Elem::TypedByRef: return "typedref";
    case Elem::Class:
    case Elem::ValueType: {
        std::string s = typeRefDisplay(md, t.token);
        if (!t.mods.empty()) s += " modopt(...)";
        return s;
    }
    case Elem::Var: return "!" + std::to_string(t.genericParam);
    case Elem::MVar: return "!!" + std::to_string(t.genericParam);
    case Elem::Ptr:
        return t.args.empty() ? "ptr" : sigTypeToString(md, t.args[0]) + "*";
    case Elem::ByRef:
        return t.args.empty() ? "byref" : sigTypeToString(md, t.args[0]) + "&";
    case Elem::SzArray:
        return t.args.empty() ? "array" : sigTypeToString(md, t.args[0]) + "[]";
    case Elem::Array:
        return t.args.empty() ? "array" : sigTypeToString(md, t.args[0]) + "[,]";
    case Elem::GenericInst: {
        std::string s = typeRefDisplay(md, t.token);
        s += "<";
        for (size_t i = 0; i < t.args.size(); i++) {
            if (i) s += ",";
            s += sigTypeToString(md, t.args[i]);
        }
        s += ">";
        return s;
    }
    case Elem::FnPtr: return "fnptr";
    case Elem::Internal: return "internal";
    case Elem::Sentinel: return "...";
    case Elem::Pinned: return "pinned";
    default: return "elem?";
    }
}

std::string methodSigToString(const Metadata& md, const std::string& name,
                              const MethodSig& sig)
{
    std::string s;
    if (sig.hasThis()) s += "instance ";
    s += sigTypeToString(md, sig.ret);
    s += " ";
    s += name;
    s += "(";
    for (size_t i = 0; i < sig.params.size(); i++) {
        if (i) s += ", ";
        s += sigTypeToString(md, sig.params[i]);
    }
    s += ")";
    return s;
}

const char* elemName(Elem e)
{
    switch (e) {
    case Elem::Void: return "void";
    case Elem::Bool: return "bool";
    case Elem::Char: return "char";
    case Elem::I1: return "i1";
    case Elem::U1: return "u1";
    case Elem::I2: return "i2";
    case Elem::U2: return "u2";
    case Elem::I4: return "i4";
    case Elem::U4: return "u4";
    case Elem::I8: return "i8";
    case Elem::U8: return "u8";
    case Elem::R4: return "r4";
    case Elem::R8: return "r8";
    case Elem::String: return "string";
    case Elem::Ptr: return "ptr";
    case Elem::ByRef: return "byref";
    case Elem::ValueType: return "valuetype";
    case Elem::Class: return "class";
    case Elem::Var: return "var";
    case Elem::Array: return "array";
    case Elem::GenericInst: return "genericinst";
    case Elem::TypedByRef: return "typedbyref";
    case Elem::I: return "i";
    case Elem::U: return "u";
    case Elem::FnPtr: return "fnptr";
    case Elem::Object: return "object";
    case Elem::SzArray: return "szarray";
    case Elem::MVar: return "mvar";
    case Elem::CModReqd: return "modreq";
    case Elem::CModOpt: return "modopt";
    case Elem::Pinned: return "pinned";
    default: return "?";
    }
}

const char* primitiveName(Elem e)
{
    switch (e) {
    case Elem::Bool: return "Boolean";
    case Elem::Char: return "Char";
    case Elem::I1: return "SByte";
    case Elem::U1: return "Byte";
    case Elem::I2: return "Int16";
    case Elem::U2: return "UInt16";
    case Elem::I4: return "Int32";
    case Elem::U4: return "UInt32";
    case Elem::I8: return "Int64";
    case Elem::U8: return "UInt64";
    case Elem::R4: return "Single";
    case Elem::R8: return "Double";
    case Elem::String: return "String";
    case Elem::Object: return "Object";
    case Elem::I: return "IntPtr";
    case Elem::U: return "UIntPtr";
    case Elem::Void: return "Void";
    default: return "";
    }
}

} // namespace emu::clr
