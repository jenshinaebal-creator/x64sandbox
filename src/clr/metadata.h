#pragma once

#include "common/types.h"
#include "pe/pe.h"

#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace emu::clr {

// ECMA-335 II.22 metadata tables. Values match the table stream order and the
// high byte of metadata tokens.
enum class Table : u8 {
    Module = 0x00,
    TypeRef = 0x01,
    TypeDef = 0x02,
    FieldPtr = 0x03,
    Field = 0x04,
    MethodPtr = 0x05,
    MethodDef = 0x06,
    ParamPtr = 0x07,
    Param = 0x08,
    InterfaceImpl = 0x09,
    MemberRef = 0x0A,
    Constant = 0x0B,
    CustomAttribute = 0x0C,
    FieldMarshal = 0x0D,
    DeclSecurity = 0x0E,
    ClassLayout = 0x0F,
    FieldLayout = 0x10,
    StandAloneSig = 0x11,
    EventMap = 0x12,
    EventPtr = 0x13,
    Event = 0x14,
    PropertyMap = 0x15,
    PropertyPtr = 0x16,
    Property = 0x17,
    MethodSemantics = 0x18,
    MethodImpl = 0x19,
    ModuleRef = 0x1A,
    TypeSpec = 0x1B,
    ImplMap = 0x1C,
    FieldRVA = 0x1D,
    ENCLog = 0x1E,
    ENCMap = 0x1F,
    Assembly = 0x20,
    AssemblyProcessor = 0x21,
    AssemblyOS = 0x22,
    AssemblyRef = 0x23,
    AssemblyRefProcessor = 0x24,
    AssemblyRefOS = 0x25,
    File = 0x26,
    ExportedType = 0x27,
    ManifestResource = 0x28,
    NestedClass = 0x29,
    GenericParam = 0x2A,
    MethodSpec = 0x2B,
    GenericParamConstraint = 0x2C,
    Count = 0x2D,
};

inline u32 token_of(Table t, u32 row) { return ((u32)t << 24) | row; }
inline Table table_of_token(u32 token) { return (Table)(token >> 24); }
inline u32 row_of_token(u32 token) { return token & 0x00FFFFFFu; }
inline u32 coded_row_of_token(u32 token) { return token & 0x00FFFFFFu; }
inline bool valid_token(u32 token)
{
    const Table t = table_of_token(token);
    return (u32)t < (u32)Table::Count && row_of_token(token) != 0;
}

struct BlobView {
    const u8* data = nullptr;
    u32 size = 0;
    bool empty() const { return size == 0; }
};

// Coded index kinds; order is fixed by ECMA-335 II.24.2.6.
enum class Coded : u8 {
    TypeDefOrRef = 0,
    HasConstant,
    HasCustomAttribute,
    HasFieldMarshal,
    HasDeclSecurity,
    MemberRefParent,
    HasSemantics,
    MethodDefOrRef,
    MemberForwarded,
    Implementation,
    CustomAttributeType,
    ResolutionScope,
    TypeOrMethodDef,
    Count,
};

struct CodedRef {
    bool valid = false;
    Table table = Table::Module;
    u32 row = 0;
    u32 token = 0;
};

// A parsed metadata row, materialised lazily from the raw table stream.
struct TypeRefRow {
    CodedRef resolutionScope;
    std::string name;
    std::string ns;
    std::string fullName() const { return ns.empty() ? name : ns + "." + name; }
};

struct TypeDefRow {
    u32 flags = 0;
    std::string name;
    std::string ns;
    CodedRef extends;
    u32 fieldList = 0;
    u32 methodList = 0;
    std::string fullName() const { return ns.empty() ? name : ns + "." + name; }
};

struct FieldRow {
    u16 flags = 0;
    std::string name;
    u32 signature = 0;
};

struct MethodDefRow {
    u32 rva = 0;
    u16 implFlags = 0;
    u16 flags = 0;
    std::string name;
    u32 signature = 0;
    u32 paramList = 0;
};

struct ParamRow {
    u16 flags = 0;
    u16 sequence = 0;
    std::string name;
};

struct MemberRefRow {
    CodedRef parent;
    std::string name;
    u32 signature = 0;
};

struct TypeSpecRow {
    u32 signature = 0;
};

struct ImplMapRow {
    u16 mappingFlags = 0;
    CodedRef memberForwarded;
    std::string importName;
    u32 importScope = 0; // ModuleRef row
};

struct AssemblyRow {
    u32 hashAlgId = 0;
    u16 major = 0, minor = 0, build = 0, revision = 0;
    u32 flags = 0;
    u32 publicKey = 0; // blob heap index
    std::string name;
    std::string culture;
};

struct AssemblyRefRow {
    u16 major = 0, minor = 0, build = 0, revision = 0;
    u32 flags = 0;
    u32 publicKeyOrToken = 0;
    std::string name;
    std::string culture;
    u32 hashValue = 0;
};

struct NestedClassRow {
    u32 nested = 0;
    u32 enclosing = 0;
};

struct MethodImplRow {
    u32 cls = 0;
    u32 methodBody = 0; // MethodDefOrRef coded
    u32 methodDecl = 0; // MethodDefOrRef coded
};

struct MethodSpecRow {
    CodedRef method; // MethodDefOrRef coded
    u32 instantiation = 0;
};

struct GenericParamRow {
    u16 number = 0;
    u16 flags = 0;
    u32 owner = 0; // TypeOrMethodDef coded
    std::string name;
    u32 constraintsStart = 0;
};

struct ConstantRow {
    u8 type = 0;
    CodedRef parent;
    u32 value = 0;
};

struct ClassLayoutRow {
    u16 packingSize = 0;
    u32 classSize = 0;
    u32 parent = 0;
};

struct FieldLayoutRow {
    u32 offset = 0;
    u32 field = 0;
};

struct FieldRVARow {
    u32 rva = 0;
    u32 field = 0;
};

struct CustomAttributeRow {
    CodedRef parent;
    CodedRef ctor;
    u32 value = 0;
};

struct ExportedTypeRow {
    u32 flags = 0;
    u32 typeDefId = 0;
    std::string name;
    std::string ns;
    u32 implementation = 0;
};

struct ManifestResourceRow {
    u32 offset = 0;
    u32 flags = 0;
    std::string name;
    u32 implementation = 0;
};

struct FileRow {
    u32 flags = 0;
    std::string name;
    u32 hashValue = 0;
};

enum class EhKind : u8 { Catch = 0, Filter = 1, Finally = 2, Fault = 4 };

struct EhClause {
    EhKind kind = EhKind::Catch;
    u32 tryOffset = 0;
    u32 tryLength = 0;
    u32 handlerOffset = 0;
    u32 handlerLength = 0;
    u32 filterOffset = 0;
    u32 catchToken = 0; // TypeDefOrRef token for Catch clauses
};

struct MethodBodyInfo {
    const u8* il = nullptr;
    u32 ilSize = 0;
    u16 maxStack = 8;
    u32 localSigToken = 0;
    bool fat = false;
    std::vector<EhClause> clauses;
};

// MethodDef flags relied on by the runtime.
constexpr u16 MD_STATIC = 0x0010;
constexpr u16 MD_FINAL = 0x0020;
constexpr u16 MD_VIRTUAL = 0x0040;
constexpr u16 MD_HIDE_BYSIG = 0x0080;
constexpr u16 MD_ABSTRACT = 0x0400;
constexpr u16 MD_SPECIALNAME = 0x0800;
constexpr u16 MD_RTSPECIALNAME = 0x1000;
constexpr u16 MD_PINVOKE = 0x2000;
constexpr u32 MD_IMPL_IL = 0x0000;
constexpr u32 MD_IMPL_NATIVE = 0x0001;
constexpr u32 MD_IMPL_RUNTIME = 0x0003;
constexpr u32 MD_IMPL_INTERNALCALL = 0x1000;

constexpr u32 TD_INTERFACE = 0x00000020;
constexpr u32 TD_ABSTRACT = 0x00000080;
constexpr u32 TD_SEALED = 0x00000100;
constexpr u32 TD_SPECIALNAME = 0x00000400;
constexpr u32 TD_IMPORT = 0x00001000;
constexpr u32 TD_BEFOREFIELDINIT = 0x00100000;

constexpr u16 FD_STATIC = 0x0010;
constexpr u16 FD_LITERAL = 0x0040;
constexpr u16 FD_INITONLY = 0x0020;
constexpr u16 FD_RTS = 0x0400;

constexpr u16 PARAM_FIELD = 0x0001;
constexpr u16 PARAM_OUT = 0x0002;
constexpr u16 PARAM_OPTIONAL = 0x0010;
constexpr u16 PARAM_HASDEFAULT = 0x1000;

// ImplMap mapping flags.
constexpr u16 PINVOKE_NO_MANGLE = 0x0001;
constexpr u16 PINVOKE_CHARSET_MASK = 0x0006;
constexpr u16 PINVOKE_CHARSET_ANSI = 0x0000;
constexpr u16 PINVOKE_CHARSET_UNICODE = 0x0004;
constexpr u16 PINVOKE_CHARSET_AUTO = 0x0006;
constexpr u16 PINVOKE_SUPPORTS_LAST_ERROR = 0x0040;
constexpr u16 PINVOKE_CALL_CONV_MASK = 0x0700;
constexpr u16 PINVOKE_CALL_CONV_WINAPI = 0x0100;
constexpr u16 PINVOKE_CALL_CONV_CDECL = 0x0200;
constexpr u16 PINVOKE_CALL_CONV_STDCALL = 0x0300;
constexpr u16 PINVOKE_CALL_CONV_THISCALL = 0x0400;
constexpr u16 PINVOKE_CALL_CONV_FASTCALL = 0x0500;

// A raw ECMA-335 metadata reader over one mapped PE image. Every read is
// bounds-checked; malformed metadata produces an error string, never a crash.
class Metadata {
public:
    struct SchemaColumn {
        enum class Type : u8 { U8, U16, U32, String, Guid, Blob, Table, Coded };
        Type type = Type::U8;
        Table table = Table::Module;
        Coded coded = Coded::TypeDefOrRef;
    };

    Metadata();
    bool parse(const PeImage& image, std::string& err);

    bool valid() const { return valid_; }
    const PeImage& image() const { return *image_; }
    const std::string& error() const { return error_; }
    const std::string& version() const { return version_; }
    u32 clrFlags() const { return clrFlags_; }
    u32 entryToken() const { return entryToken_; }
    u32 metadataRva() const { return metadataRva_; }

    u32 rowCount(Table t) const;
    u32 tableRowSize(Table t) const;
    u32 tableOffset(Table t) const;
    u32 colOffset(Table t, u32 col) const;

    u32 readU16(Table t, u32 row, u32 byteOffset) const;
    u32 readU32(Table t, u32 row, u32 byteOffset) const;
    u32 readU8(Table t, u32 row, u32 byteOffset) const;
    u32 readColumn(Table t, u32 row, u32 col) const;

    std::string stringAt(u32 index) const;
    BlobView blobAt(u32 index) const;
    std::array<u8, 16> guidAt(u32 index) const;
    bool userString(u32 token, std::u16string& out) const;

    CodedRef decode(Coded coded, u32 value) const;
    static u32 tokenFromCoded(CodedRef ref) { return ref.valid ? ref.token : 0; }

    // Typed table accessors. Row numbers are 1-based; out-of-range returns an
    // empty/default row.
    TypeRefRow typeRef(u32 row) const;
    TypeDefRow typeDef(u32 row) const;
    FieldRow field(u32 row) const;
    MethodDefRow methodDef(u32 row) const;
    ParamRow param(u32 row) const;
    MemberRefRow memberRef(u32 row) const;
    TypeSpecRow typeSpec(u32 row) const;
    ImplMapRow implMap(u32 row) const;
    AssemblyRow assembly() const;
    AssemblyRefRow assemblyRef(u32 row) const;
    NestedClassRow nestedClass(u32 row) const;
    MethodImplRow methodImpl(u32 row) const;
    MethodSpecRow methodSpec(u32 row) const;
    GenericParamRow genericParam(u32 row) const;
    ConstantRow constant(u32 row) const;
    ClassLayoutRow classLayout(u32 row) const;
    FieldLayoutRow fieldLayout(u32 row) const;
    FieldRVARow fieldRVA(u32 row) const;
    CustomAttributeRow customAttribute(u32 row) const;
    ExportedTypeRow exportedType(u32 row) const;
    ManifestResourceRow manifestResource(u32 row) const;
    FileRow file(u32 row) const;

    // Method list ranges.
    u32 typeDefFieldStart(u32 typeDefRow) const;
    u32 typeDefFieldEnd(u32 typeDefRow) const;
    u32 typeDefMethodStart(u32 typeDefRow) const;
    u32 typeDefMethodEnd(u32 typeDefRow) const;
    u32 fieldRowForListIndex(u32 index) const;   // dereferences FieldPtr
    u32 methodRowForListIndex(u32 index) const;  // dereferences MethodPtr

    u32 enclosingTypeOf(u32 nestedTypeDefRow) const; // 0 when not nested
    u32 findNestedClass(u32 enclosingRow, const std::string& name) const;
    u32 findTypeDef(const std::string& fullName) const;

    bool methodBody(u32 methodDefRow, MethodBodyInfo& out) const;
    bool rvaPointer(u32 rva, u32 size, const u8*& ptr) const;

    u32 implMapForMethod(u32 methodDefRow) const; // 0 when not P/Invoke
    std::string moduleRefName(u32 row) const;

    // The raw metadata root pointer inside the mapped image (for diagnostics).
    u32 metadataOffset() const { return mdOffset_; }
    const std::vector<u8>& peData() const { return image_->data; }

    const std::vector<SchemaColumn>& schema(Table t) const;
    const char* tableName(Table t) const;

    u32 declaredGenericParams(u32 typeOrMethodToken) const;

    // Version-independent display helpers.
    std::string methodName(u32 methodDefRow) const;
    std::string typeFullNameFromToken(u32 token) const;
    u32 assemblyNameIndex() const;

    static std::string versionString(const AssemblyRow& a);

private:
    bool parseStreams(u32 rootOffset, std::string& err);
    bool parseTables(std::string& err);
    bool buildSchemas();
    bool readBlobIndex(u32 index, u32& offset, u32& size) const;
    bool rvaToOffset(u32 rva, u32& offset) const;

    const PeImage* image_ = nullptr;
    bool valid_ = false;
    std::string error_;
    std::string version_;
    u32 clrFlags_ = 0;
    u32 entryToken_ = 0;
    u32 metadataRva_ = 0;
    u32 metadataSize_ = 0;
    u32 mdOffset_ = 0;

    std::vector<u8> strings_;
    std::vector<u8> blobs_;
    std::vector<u8> userStrings_;
    std::vector<u8> guids_;
    std::vector<u8> tables_;

    u32 hashAlg_ = 0;
    u8 heapSizes_ = 0;
    u64 validTables_ = 0;
    u64 sortedTables_ = 0;
    std::array<u32, (size_t)Table::Count> rows_{};
    std::array<u32, (size_t)Table::Count> rowSizes_{};
    std::array<u32, (size_t)Table::Count> tableOffsets_{};
    std::array<std::vector<SchemaColumn>, (size_t)Table::Count> schemas_;
    std::array<std::vector<u32>, (size_t)Table::Count> colOffsets_;
    std::array<std::vector<u32>, (size_t)Table::Count> colSizes_;
    u32 tablesDataOffset_ = 0;
    u32 heapIndex_(bool stringHeap, bool guidHeap, bool blobHeap) const;
};

} // namespace emu::clr
