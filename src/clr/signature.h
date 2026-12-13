#pragma once

#include "clr/metadata.h"

#include <string>
#include <vector>

namespace emu::clr {

// ECMA-335 II.23.1.16 element types.
enum class Elem : u8 {
    End = 0x00,
    Void = 0x01,
    Bool = 0x02,
    Char = 0x03,
    I1 = 0x04,
    U1 = 0x05,
    I2 = 0x06,
    U2 = 0x07,
    I4 = 0x08,
    U4 = 0x09,
    I8 = 0x0A,
    U8 = 0x0B,
    R4 = 0x0C,
    R8 = 0x0D,
    String = 0x0E,
    Ptr = 0x0F,
    ByRef = 0x10,
    ValueType = 0x11,
    Class = 0x12,
    Var = 0x13,
    Array = 0x14,
    GenericInst = 0x15,
    TypedByRef = 0x16,
    I = 0x18,
    U = 0x19,
    FnPtr = 0x1B,
    Object = 0x1C,
    SzArray = 0x1D,
    MVar = 0x1E,
    CModReqd = 0x1F,
    CModOpt = 0x20,
    Internal = 0x21,
    Modifier = 0x40,
    Sentinel = 0x41,
    Pinned = 0x45,
    CustomMod = 0x45, // disambiguated by position; Pinned only appears as a prefix
};

struct ClrType;

struct SigType {
    Elem elem = Elem::Void;
    u32 token = 0;                 // TypeDef/TypeRef/TypeSpec token for Class/ValueType
    std::vector<SigType> args;     // generic args, array element
    u32 genericParam = 0;          // Var/MVar index
    u32 rank = 0;                  // Array rank
    bool pinned = false;
    bool byRef = false;
    std::vector<SigType> mods;     // custom modifiers on this type
    ClrType* resolvedType = nullptr; // set by the runtime after resolution
};

struct MethodSig {
    u8 callConv = 0;
    u32 genericParamCount = 0;
    u32 paramCount = 0;
    SigType ret;
    std::vector<SigType> params;
    bool hasThis() const { return (callConv & 0x20) != 0; }
    bool explicitThis() const { return (callConv & 0x40) != 0; }
    bool isGeneric() const { return (callConv & 0x10) != 0; }
    bool isVararg() const { return (callConv & 0x0F) == 0x05; }
};

struct FieldSig {
    SigType type;
};

struct LocalSig {
    std::vector<SigType> locals;
};

// Signature parsers. They never throw; malformed blobs return false with a
// human-readable reason.
bool parseMethodSig(const Metadata& md, u32 blobIndex, MethodSig& out, std::string& err);
bool parseFieldSig(const Metadata& md, u32 blobIndex, FieldSig& out, std::string& err);
bool parseLocalSig(const Metadata& md, u32 blobIndex, LocalSig& out, std::string& err);
bool parseTypeSig(const Metadata& md, u32 blobIndex, SigType& out, std::string& err);
bool parseMethodSpecSig(const Metadata& md, u32 blobIndex, std::vector<SigType>& out,
                        std::string& err);

// Display form used by reports and diagnostics, e.g.
//   instance int32 [mscorlib]System.String::Substring(int32, int32)
std::string sigTypeToString(const Metadata& md, const SigType& t);
std::string methodSigToString(const Metadata& md, const std::string& name,
                              const MethodSig& sig);
const char* elemName(Elem e);
const char* primitiveName(Elem e);

} // namespace emu::clr
