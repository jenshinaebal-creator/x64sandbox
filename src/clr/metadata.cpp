#include "clr/metadata.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>

namespace emu::clr {

namespace {

struct CodedDef {
    const Table* tables;
    u8 count;
    u8 tagBits;
};

const Table kTypeDefOrRef[] = {Table::TypeDef, Table::TypeRef, Table::TypeSpec};
const Table kHasConstant[] = {Table::Field, Table::Param, Table::Property};
const Table kHasCustomAttribute[] = {
    Table::MethodDef, Table::Field, Table::TypeRef, Table::TypeDef, Table::Param,
    Table::InterfaceImpl, Table::MemberRef, Table::Module, Table::DeclSecurity,
    Table::Property, Table::Event, Table::StandAloneSig, Table::ModuleRef,
    Table::TypeSpec, Table::Assembly, Table::AssemblyRef, Table::File,
    Table::ExportedType, Table::ManifestResource, Table::GenericParam,
    Table::GenericParamConstraint, Table::MethodSpec};
const Table kHasFieldMarshal[] = {Table::Field, Table::Param};
const Table kHasDeclSecurity[] = {Table::TypeDef, Table::MethodDef, Table::Assembly};
const Table kMemberRefParent[] = {Table::TypeDef, Table::TypeRef, Table::ModuleRef,
                                  Table::MethodDef, Table::TypeSpec};
const Table kHasSemantics[] = {Table::Event, Table::Property};
const Table kMethodDefOrRef[] = {Table::MethodDef, Table::MemberRef};
const Table kMemberForwarded[] = {Table::Field, Table::MethodDef};
const Table kImplementation[] = {Table::File, Table::AssemblyRef, Table::ExportedType};
const Table kCustomAttributeType[] = {Table::MethodDef, Table::MemberRef};
const Table kResolutionScope[] = {Table::Module, Table::ModuleRef, Table::AssemblyRef,
                                  Table::TypeRef};
const Table kTypeOrMethodDef[] = {Table::TypeDef, Table::MethodDef};

const CodedDef kCodedDefs[] = {
    {kTypeDefOrRef, 3, 2},
    {kHasConstant, 3, 2},
    {kHasCustomAttribute, 22, 5},
    {kHasFieldMarshal, 2, 1},
    {kHasDeclSecurity, 3, 2},
    {kMemberRefParent, 5, 3},
    {kHasSemantics, 2, 1},
    {kMethodDefOrRef, 2, 1},
    {kMemberForwarded, 2, 1},
    {kImplementation, 3, 2},
    {kCustomAttributeType, 2, 3},
    {kResolutionScope, 4, 2},
    {kTypeOrMethodDef, 2, 1},
};

} // namespace

Metadata::Metadata() = default;

bool Metadata::parse(const PeImage& image, std::string& err)
{
    image_ = &image;
    valid_ = false;
    error_.clear();
    rows_.fill(0);
    rowSizes_.fill(0);
    tableOffsets_.fill(0);
    tables_.clear();
    strings_.clear();
    blobs_.clear();
    userStrings_.clear();
    guids_.clear();

    entryToken_ = image.clrEntryToken;
    clrFlags_ = image.clrFlags;
    metadataRva_ = image.metadataRva;
    metadataSize_ = image.metadataSize;
    if (!image.hasClr || !image.metadataRva || !image.metadataSize) {
        err = "image has no CLR metadata";
        return false;
    }
    u32 mdOff = 0;
    if (!image.rvaToOffset(image.metadataRva, mdOff)) {
        err = "CLR metadata RVA is not mapped";
        return false;
    }
    mdOffset_ = mdOff;
    const std::vector<u8>& d = image.data;
    auto need = [&](u64 off, u64 n) { return off <= d.size() && n <= d.size() - off; };
    if (!need(mdOff, 20)) {
        err = "truncated metadata root";
        return false;
    }
    u32 sig = 0, verLen = 0;
    std::memcpy(&sig, d.data() + mdOff, 4);
    if (sig != 0x424A5342u) { // "BSJB"
        err = "bad metadata signature";
        return false;
    }
    verLen = 0;
    std::memcpy(&verLen, d.data() + mdOff + 12, 4);
    if (verLen > 512 || !need(mdOff + 16, verLen)) {
        err = "bad metadata version length";
        return false;
    }
    version_.assign((const char*)d.data() + mdOff + 16, verLen);
    while (!version_.empty() && (version_.back() == '\0' || version_.back() == ' '))
        version_.pop_back();
    u32 streamsOff = mdOff + 16 + ((verLen + 3) & ~3u);
    if (!need(streamsOff, 4)) {
        err = "truncated stream header";
        return false;
    }
    u16 streamCount = 0;
    std::memcpy(&streamCount, d.data() + streamsOff + 2, 2);
    u32 pos = streamsOff + 4;
    bool haveTables = false, haveStrings = false, haveBlob = false, haveUs = false;
    for (u16 i = 0; i < streamCount; i++) {
        if (!need(pos, 8)) { err = "truncated stream entry"; return false; }
        u32 relOff = 0, size = 0;
        std::memcpy(&relOff, d.data() + pos, 4);
        std::memcpy(&size, d.data() + pos + 4, 4);
        pos += 8;
        // Stream offsets are relative to the metadata root, not the image.
        if (relOff > d.size() - mdOff) { err = "stream offset outside metadata"; return false; }
        u32 off = mdOff + relOff;
        u32 nameStart = pos;
        while (pos < d.size() && d[pos] != 0) pos++;
        if (pos >= d.size()) { err = "unterminated stream name"; return false; }
        std::string name((const char*)d.data() + nameStart, pos - nameStart);
        pos = (pos + 4) & ~3u;
        if (off > d.size() || size > d.size() - off) {
            err = "stream outside image: " + name;
            return false;
        }
        if (size > 64u * 1024 * 1024) {
            err = "metadata stream too large: " + name;
            return false;
        }
        const u8* p = d.data() + off;
        if (name == "#~" || name == "#-") {
            tables_.assign(p, p + size);
            haveTables = true;
        } else if (name == "#Strings") {
            strings_.assign(p, p + size);
            haveStrings = true;
        } else if (name == "#Blob") {
            blobs_.assign(p, p + size);
            haveBlob = true;
        } else if (name == "#US") {
            userStrings_.assign(p, p + size);
            haveUs = true;
        } else if (name == "#GUID") {
            guids_.assign(p, p + size);
        }
    }
    (void)haveUs;
    if (!haveTables || !haveStrings || !haveBlob) {
        err = "missing required metadata streams";
        return false;
    }
    if (!parseTables(err)) return false;
    valid_ = true;
    return true;
}

bool Metadata::parseTables(std::string& err)
{
    if (tables_.size() < 24) { err = "truncated table stream"; return false; }
    std::memcpy(&hashAlg_, tables_.data(), 4);
    heapSizes_ = tables_[6];
    std::memcpy(&validTables_, tables_.data() + 8, 8);
    std::memcpy(&sortedTables_, tables_.data() + 16, 8);
    u32 pos = 24;
    for (u32 i = 0; i < (u32)Table::Count; i++) {
        if ((validTables_ >> i) & 1) {
            if (pos + 4 > tables_.size()) { err = "truncated table row counts"; return false; }
            std::memcpy(&rows_[i], tables_.data() + pos, 4);
            pos += 4;
            if (rows_[i] > 20000000u) { err = "implausible table row count"; return false; }
        }
    }
    if (!buildSchemas()) { err = "internal table schema error"; return false; }

    auto tableIndexSize = [&](Table t) -> u32 {
        return rows_[(u32)t] < 65536 ? 2u : 4u;
    };
    auto codedSize = [&](Coded c) -> u32 {
        const CodedDef& def = kCodedDefs[(u32)c];
        u32 maxRows = 0;
        for (u8 i = 0; i < def.count; i++)
            maxRows = std::max(maxRows, rows_[(u32)def.tables[i]]);
        const u32 limit = 1u << (16 - def.tagBits);
        return maxRows < limit ? 2u : 4u;
    };

    for (u32 t = 0; t < (u32)Table::Count; t++) {
        u32 size = 0;
        for (const SchemaColumn& col : schemas_[t]) {
            switch (col.type) {
            case SchemaColumn::Type::U8: size += 1; break;
            case SchemaColumn::Type::U16: size += 2; break;
            case SchemaColumn::Type::U32: size += 4; break;
            case SchemaColumn::Type::String: size += heapIndex_(true, false, false); break;
            case SchemaColumn::Type::Guid: size += heapIndex_(false, true, false); break;
            case SchemaColumn::Type::Blob: size += heapIndex_(false, false, true); break;
            case SchemaColumn::Type::Table: size += tableIndexSize(col.table); break;
            case SchemaColumn::Type::Coded: size += codedSize(col.coded); break;
            }
        }
        rowSizes_[t] = size;
        std::vector<u32> offsets;
        std::vector<u32> sizes;
        u32 off = 0;
        for (const SchemaColumn& col : schemas_[t]) {
            offsets.push_back(off);
            u32 colSize = 0;
            switch (col.type) {
            case SchemaColumn::Type::U8: colSize = 1; break;
            case SchemaColumn::Type::U16: colSize = 2; break;
            case SchemaColumn::Type::U32: colSize = 4; break;
            case SchemaColumn::Type::String: colSize = heapIndex_(true, false, false); break;
            case SchemaColumn::Type::Guid: colSize = heapIndex_(false, true, false); break;
            case SchemaColumn::Type::Blob: colSize = heapIndex_(false, false, true); break;
            case SchemaColumn::Type::Table: colSize = tableIndexSize(col.table); break;
            case SchemaColumn::Type::Coded: colSize = codedSize(col.coded); break;
            }
            sizes.push_back(colSize);
            off += colSize;
        }
        colOffsets_[t] = std::move(offsets);
        colSizes_[t] = std::move(sizes);
    }
    u32 cursor = pos;
    for (u32 t = 0; t < (u32)Table::Count; t++) {
        tableOffsets_[t] = cursor;
        u64 tableSize = (u64)rows_[t] * rowSizes_[t];
        if (tableSize > tables_.size() || cursor > tables_.size() - tableSize) {
            err = "metadata table exceeds stream";
            return false;
        }
        cursor += (u32)tableSize;
    }
    tablesDataOffset_ = pos;
    return true;
}

bool Metadata::buildSchemas()
{
    using C = SchemaColumn;
    auto none = [](Table t) { (void)t; };
    (void)none;
    auto table = [](Table t) { C c; c.type = C::Type::Table; c.table = t; return c; };
    auto coded = [](Coded c) { C v; v.type = C::Type::Coded; v.coded = c; return v; };
    auto cU8 = [] { C c; c.type = C::Type::U8; return c; };
    auto cU16 = [] { C c; c.type = C::Type::U16; return c; };
    auto cU32 = [] { C c; c.type = C::Type::U32; return c; };
    auto str = [] { C c; c.type = C::Type::String; return c; };
    auto guid = [] { C c; c.type = C::Type::Guid; return c; };
    auto blob = [] { C c; c.type = C::Type::Blob; return c; };

    for (auto& v : schemas_) v.clear();
    schemas_[(u32)Table::Module] = {cU16(), str(), guid(), guid(), guid()};
    schemas_[(u32)Table::TypeRef] = {coded(Coded::ResolutionScope), str(), str()};
    schemas_[(u32)Table::TypeDef] = {cU32(), str(), str(), coded(Coded::TypeDefOrRef),
                                     table(Table::Field), table(Table::MethodDef)};
    schemas_[(u32)Table::FieldPtr] = {table(Table::Field)};
    schemas_[(u32)Table::Field] = {cU16(), str(), blob()};
    schemas_[(u32)Table::MethodPtr] = {table(Table::MethodDef)};
    schemas_[(u32)Table::MethodDef] = {cU32() , cU16(), cU16(), str(), blob(),
                                       table(Table::Param)};
    schemas_[(u32)Table::ParamPtr] = {table(Table::Param)};
    schemas_[(u32)Table::Param] = {cU16(), cU16(), str()};
    schemas_[(u32)Table::InterfaceImpl] = {table(Table::TypeDef),
                                           coded(Coded::TypeDefOrRef)};
    schemas_[(u32)Table::MemberRef] = {coded(Coded::MemberRefParent), str(), blob()};
    // ECMA-335 II.22.9: Type, PaddingZero, Parent, Value.
    schemas_[(u32)Table::Constant] = {cU8(), cU8(), coded(Coded::HasConstant), blob()};
    schemas_[(u32)Table::CustomAttribute] = {coded(Coded::HasCustomAttribute),
                                             coded(Coded::CustomAttributeType), blob()};
    schemas_[(u32)Table::FieldMarshal] = {coded(Coded::HasFieldMarshal), blob()};
    schemas_[(u32)Table::DeclSecurity] = {cU16(), coded(Coded::HasDeclSecurity), blob()};
    schemas_[(u32)Table::ClassLayout] = {cU16(), cU32(), table(Table::TypeDef)};
    schemas_[(u32)Table::FieldLayout] = {cU32(), table(Table::Field)};
    schemas_[(u32)Table::StandAloneSig] = {blob()};
    schemas_[(u32)Table::EventMap] = {table(Table::TypeDef), table(Table::Event)};
    schemas_[(u32)Table::EventPtr] = {table(Table::Event)};
    schemas_[(u32)Table::Event] = {cU16(), str(), coded(Coded::TypeDefOrRef)};
    schemas_[(u32)Table::PropertyMap] = {table(Table::TypeDef), table(Table::Property)};
    schemas_[(u32)Table::PropertyPtr] = {table(Table::Property)};
    schemas_[(u32)Table::Property] = {cU16(), str(), blob()};
    schemas_[(u32)Table::MethodSemantics] = {cU16(), table(Table::MethodDef),
                                             coded(Coded::HasSemantics)};
    schemas_[(u32)Table::MethodImpl] = {table(Table::TypeDef),
                                        coded(Coded::MethodDefOrRef),
                                        coded(Coded::MethodDefOrRef)};
    schemas_[(u32)Table::ModuleRef] = {str()};
    schemas_[(u32)Table::TypeSpec] = {blob()};
    schemas_[(u32)Table::ImplMap] = {cU16(), coded(Coded::MemberForwarded), str(),
                                     table(Table::ModuleRef)};
    schemas_[(u32)Table::FieldRVA] = {cU32(), table(Table::Field)};
    schemas_[(u32)Table::ENCLog] = {cU32(), cU32()};
    schemas_[(u32)Table::ENCMap] = {cU32()};
    schemas_[(u32)Table::Assembly] = {cU32() , cU16(), cU16() , cU16(), cU16(), cU32(),
                                      blob(), str(), str()};
    schemas_[(u32)Table::AssemblyProcessor] = {cU32()};
    schemas_[(u32)Table::AssemblyOS] = {cU32(), cU32(), cU32()};
    schemas_[(u32)Table::AssemblyRef] = {cU16() , cU16(), cU16() , cU16(), cU32(), blob(),
                                         str(), str(), blob()};
    schemas_[(u32)Table::AssemblyRefProcessor] = {cU32(), table(Table::AssemblyRef)};
    schemas_[(u32)Table::AssemblyRefOS] = {cU32(), cU32(), cU32(),
                                           table(Table::AssemblyRef)};
    schemas_[(u32)Table::File] = {cU32(), str(), blob()};
    schemas_[(u32)Table::ExportedType] = {cU32(), cU32(), str(), str(),
                                          coded(Coded::Implementation)};
    schemas_[(u32)Table::ManifestResource] = {cU32(), cU32(), str(),
                                              coded(Coded::Implementation)};
    schemas_[(u32)Table::NestedClass] = {table(Table::TypeDef), table(Table::TypeDef)};
    schemas_[(u32)Table::GenericParam] = {cU16() , cU16(), coded(Coded::TypeOrMethodDef),
                                          str()};
    schemas_[(u32)Table::MethodSpec] = {coded(Coded::MethodDefOrRef), blob()};
    schemas_[(u32)Table::GenericParamConstraint] = {table(Table::GenericParam),
                                                    coded(Coded::TypeDefOrRef)};
    return true;
}

u32 Metadata::heapIndex_(bool stringHeap, bool guidHeap, bool blobHeap) const
{
    u32 size = 2;
    if (stringHeap && (heapSizes_ & 0x01)) size = 4;
    if (guidHeap && (heapSizes_ & 0x02)) size = 4;
    if (blobHeap && (heapSizes_ & 0x04)) size = 4;
    return size;
}

u32 Metadata::rowCount(Table t) const
{
    const u32 i = (u32)t;
    return i < (u32)Table::Count ? rows_[i] : 0;
}

u32 Metadata::tableRowSize(Table t) const { return rowSizes_[(u32)t]; }
u32 Metadata::tableOffset(Table t) const { return tableOffsets_[(u32)t]; }
u32 Metadata::colOffset(Table t, u32 col) const
{
    const auto& offsets = colOffsets_[(u32)t];
    return col < offsets.size() ? offsets[col] : 0;
}

u32 Metadata::readU8(Table t, u32 row, u32 byteOffset) const
{
    if (row == 0 || row > rowCount(t)) return 0;
    const u64 off = (u64)tableOffsets_[(u32)t] + (u64)(row - 1) * rowSizes_[(u32)t] + byteOffset;
    if (off >= tables_.size()) return 0;
    return tables_[(size_t)off];
}

u32 Metadata::readU16(Table t, u32 row, u32 byteOffset) const
{
    if (row == 0 || row > rowCount(t)) return 0;
    const u64 off = (u64)tableOffsets_[(u32)t] + (u64)(row - 1) * rowSizes_[(u32)t] + byteOffset;
    if (off + 2 > tables_.size()) return 0;
    u16 v = 0;
    std::memcpy(&v, tables_.data() + off, 2);
    return v;
}

u32 Metadata::readU32(Table t, u32 row, u32 byteOffset) const
{
    if (row == 0 || row > rowCount(t)) return 0;
    const u64 off = (u64)tableOffsets_[(u32)t] + (u64)(row - 1) * rowSizes_[(u32)t] + byteOffset;
    if (off + 4 > tables_.size()) return 0;
    u32 v = 0;
    std::memcpy(&v, tables_.data() + off, 4);
    return v;
}

u32 Metadata::readColumn(Table t, u32 row, u32 col) const
{
    if (row == 0 || row > rowCount(t)) return 0;
    const auto& schema = schemas_[(u32)t];
    if (col >= schema.size()) return 0;
    const u32 off = colOffsets_[(u32)t][col];
    const u32 size = colSizes_[(u32)t][col];
    if (size == 1) return readU8(t, row, off);
    if (size == 2) return readU16(t, row, off);
    return readU32(t, row, off);
}

std::string Metadata::stringAt(u32 index) const
{
    if (index == 0 || index >= strings_.size()) return {};
    const char* p = (const char*)strings_.data() + index;
    size_t maxLen = strings_.size() - index;
    size_t len = strnlen(p, maxLen);
    return std::string(p, len);
}

bool Metadata::readBlobIndex(u32 index, u32& offset, u32& size) const
{
    offset = 0;
    size = 0;
    if (index == 0 || index >= blobs_.size()) return false;
    u32 pos = index;
    u32 length = 0;
    u8 b = blobs_[pos++];
    if ((b & 0x80) == 0) {
        length = b;
    } else if ((b & 0xC0) == 0x80) {
        if (pos >= blobs_.size()) return false;
        length = ((b & 0x3F) << 8) | blobs_[pos++];
    } else if ((b & 0xE0) == 0xC0) {
        if (pos + 1 >= blobs_.size()) return false;
        length = ((b & 0x1F) << 16) | (blobs_[pos] << 8) | blobs_[pos + 1];
        pos += 2;
    } else if ((b & 0xF0) == 0xE0) {
        if (pos + 3 > blobs_.size()) return false;
        length = ((b & 0x0F) << 24) | (blobs_[pos] << 16) | (blobs_[pos + 1] << 8) |
                 blobs_[pos + 2];
        pos += 3;
    } else {
        return false;
    }
    if (pos > blobs_.size() || length > blobs_.size() - pos) return false;
    offset = pos;
    size = length;
    return true;
}

BlobView Metadata::blobAt(u32 index) const
{
    BlobView out;
    u32 off = 0, size = 0;
    if (!readBlobIndex(index, off, size)) return out;
    out.data = blobs_.data() + off;
    out.size = size;
    return out;
}

std::array<u8, 16> Metadata::guidAt(u32 index) const
{
    std::array<u8, 16> out{};
    if (index == 0 || (u64)index * 16 + 16 > guids_.size()) return out;
    std::memcpy(out.data(), guids_.data() + (index - 1) * 16, 16);
    return out;
}

bool Metadata::userString(u32 token, std::u16string& out) const
{
    out.clear();
    if (table_of_token(token) != (Table)0x70) return false;
    u32 pos = token & 0x00FFFFFFu;
    if (pos == 0 || pos >= userStrings_.size()) return false;
    u32 len = 0;
    u8 b = userStrings_[pos++];
    if ((b & 0x80) == 0) len = b;
    else if ((b & 0xC0) == 0x80) {
        if (pos >= userStrings_.size()) return false;
        len = ((b & 0x3F) << 8) | userStrings_[pos++];
    } else if ((b & 0xE0) == 0xC0) {
        if (pos + 1 >= userStrings_.size()) return false;
        len = ((b & 0x1F) << 16) | (userStrings_[pos] << 8) | userStrings_[pos + 1];
        pos += 2;
    } else {
        return false;
    }
    if (pos + len > userStrings_.size()) return false;
    out.reserve(len / 2);
    for (u32 i = 0; i + 1 < len; i += 2)
        out.push_back((char16_t)(userStrings_[pos + i] | (userStrings_[pos + i + 1] << 8)));
    return true;
}

CodedRef Metadata::decode(Coded coded, u32 value) const
{
    CodedRef out;
    if (value == 0 || (u32)coded >= (u32)Coded::Count) return out;
    const CodedDef& def = kCodedDefs[(u32)coded];
    const u32 tagMask = (1u << def.tagBits) - 1;
    const u32 tag = value & tagMask;
    const u32 row = value >> def.tagBits;
    if (tag >= def.count || row == 0) return out;
    const Table t = def.tables[tag];
    if (row > rows_[(u32)t]) return out;
    out.valid = true;
    out.table = t;
    out.row = row;
    out.token = token_of(t, row);
    return out;
}

TypeRefRow Metadata::typeRef(u32 row) const
{
    TypeRefRow r;
    if (row == 0 || row > rowCount(Table::TypeRef)) return r;
    r.resolutionScope = decode(Coded::ResolutionScope, readColumn(Table::TypeRef, row, 0));
    r.name = stringAt(readColumn(Table::TypeRef, row, 1));
    r.ns = stringAt(readColumn(Table::TypeRef, row, 2));
    return r;
}

TypeDefRow Metadata::typeDef(u32 row) const
{
    TypeDefRow r;
    if (row == 0 || row > rowCount(Table::TypeDef)) return r;
    r.flags = readColumn(Table::TypeDef, row, 0);
    r.name = stringAt(readColumn(Table::TypeDef, row, 1));
    r.ns = stringAt(readColumn(Table::TypeDef, row, 2));
    r.extends = decode(Coded::TypeDefOrRef, readColumn(Table::TypeDef, row, 3));
    r.fieldList = readColumn(Table::TypeDef, row, 4);
    r.methodList = readColumn(Table::TypeDef, row, 5);
    return r;
}

FieldRow Metadata::field(u32 row) const
{
    FieldRow r;
    if (row == 0 || row > rowCount(Table::Field)) return r;
    r.flags = (u16)readColumn(Table::Field, row, 0);
    r.name = stringAt(readColumn(Table::Field, row, 1));
    r.signature = readColumn(Table::Field, row, 2);
    return r;
}

MethodDefRow Metadata::methodDef(u32 row) const
{
    MethodDefRow r;
    if (row == 0 || row > rowCount(Table::MethodDef)) return r;
    r.rva = readColumn(Table::MethodDef, row, 0);
    r.implFlags = (u16)readColumn(Table::MethodDef, row, 1);
    r.flags = (u16)readColumn(Table::MethodDef, row, 2);
    r.name = stringAt(readColumn(Table::MethodDef, row, 3));
    r.signature = readColumn(Table::MethodDef, row, 4);
    r.paramList = readColumn(Table::MethodDef, row, 5);
    return r;
}

ParamRow Metadata::param(u32 row) const
{
    ParamRow r;
    if (row == 0 || row > rowCount(Table::Param)) return r;
    r.flags = (u16)readColumn(Table::Param, row, 0);
    r.sequence = (u16)readColumn(Table::Param, row, 1);
    r.name = stringAt(readColumn(Table::Param, row, 2));
    return r;
}

MemberRefRow Metadata::memberRef(u32 row) const
{
    MemberRefRow r;
    if (row == 0 || row > rowCount(Table::MemberRef)) return r;
    r.parent = decode(Coded::MemberRefParent, readColumn(Table::MemberRef, row, 0));
    r.name = stringAt(readColumn(Table::MemberRef, row, 1));
    r.signature = readColumn(Table::MemberRef, row, 2);
    return r;
}

TypeSpecRow Metadata::typeSpec(u32 row) const
{
    TypeSpecRow r;
    if (row == 0 || row > rowCount(Table::TypeSpec)) return r;
    r.signature = readColumn(Table::TypeSpec, row, 0);
    return r;
}

ImplMapRow Metadata::implMap(u32 row) const
{
    ImplMapRow r;
    if (row == 0 || row > rowCount(Table::ImplMap)) return r;
    r.mappingFlags = (u16)readColumn(Table::ImplMap, row, 0);
    r.memberForwarded = decode(Coded::MemberForwarded, readColumn(Table::ImplMap, row, 1));
    r.importName = stringAt(readColumn(Table::ImplMap, row, 2));
    r.importScope = readColumn(Table::ImplMap, row, 3);
    return r;
}

AssemblyRow Metadata::assembly() const
{
    AssemblyRow r;
    if (rowCount(Table::Assembly) == 0) return r;
    r.hashAlgId = readColumn(Table::Assembly, 1, 0);
    r.major = (u16)readColumn(Table::Assembly, 1, 1);
    r.minor = (u16)readColumn(Table::Assembly, 1, 2);
    r.build = (u16)readColumn(Table::Assembly, 1, 3);
    r.revision = (u16)readColumn(Table::Assembly, 1, 4);
    r.flags = readColumn(Table::Assembly, 1, 5);
    r.publicKey = readColumn(Table::Assembly, 1, 6);
    r.name = stringAt(readColumn(Table::Assembly, 1, 7));
    r.culture = stringAt(readColumn(Table::Assembly, 1, 8));
    return r;
}

AssemblyRefRow Metadata::assemblyRef(u32 row) const
{
    AssemblyRefRow r;
    if (row == 0 || row > rowCount(Table::AssemblyRef)) return r;
    r.major = (u16)readColumn(Table::AssemblyRef, row, 0);
    r.minor = (u16)readColumn(Table::AssemblyRef, row, 1);
    r.build = (u16)readColumn(Table::AssemblyRef, row, 2);
    r.revision = (u16)readColumn(Table::AssemblyRef, row, 3);
    r.flags = readColumn(Table::AssemblyRef, row, 4);
    r.publicKeyOrToken = readColumn(Table::AssemblyRef, row, 5);
    r.name = stringAt(readColumn(Table::AssemblyRef, row, 6));
    r.culture = stringAt(readColumn(Table::AssemblyRef, row, 7));
    r.hashValue = readColumn(Table::AssemblyRef, row, 8);
    return r;
}

NestedClassRow Metadata::nestedClass(u32 row) const
{
    NestedClassRow r;
    if (row == 0 || row > rowCount(Table::NestedClass)) return r;
    r.nested = readColumn(Table::NestedClass, row, 0);
    r.enclosing = readColumn(Table::NestedClass, row, 1);
    return r;
}

MethodImplRow Metadata::methodImpl(u32 row) const
{
    MethodImplRow r;
    if (row == 0 || row > rowCount(Table::MethodImpl)) return r;
    r.cls = readColumn(Table::MethodImpl, row, 0);
    r.methodBody = readColumn(Table::MethodImpl, row, 1);
    r.methodDecl = readColumn(Table::MethodImpl, row, 2);
    return r;
}

MethodSpecRow Metadata::methodSpec(u32 row) const
{
    MethodSpecRow r;
    if (row == 0 || row > rowCount(Table::MethodSpec)) return r;
    r.method = decode(Coded::MethodDefOrRef, readColumn(Table::MethodSpec, row, 0));
    r.instantiation = readColumn(Table::MethodSpec, row, 1);
    return r;
}

GenericParamRow Metadata::genericParam(u32 row) const
{
    GenericParamRow r;
    if (row == 0 || row > rowCount(Table::GenericParam)) return r;
    r.number = (u16)readColumn(Table::GenericParam, row, 0);
    r.flags = (u16)readColumn(Table::GenericParam, row, 1);
    r.owner = readColumn(Table::GenericParam, row, 2);
    r.name = stringAt(readColumn(Table::GenericParam, row, 3));
    return r;
}

ConstantRow Metadata::constant(u32 row) const
{
    ConstantRow r;
    if (row == 0 || row > rowCount(Table::Constant)) return r;
    r.type = (u8)readColumn(Table::Constant, row, 0);
    r.parent = decode(Coded::HasConstant, readColumn(Table::Constant, row, 2));
    r.value = readColumn(Table::Constant, row, 3);
    return r;
}

ClassLayoutRow Metadata::classLayout(u32 row) const
{
    ClassLayoutRow r;
    if (row == 0 || row > rowCount(Table::ClassLayout)) return r;
    r.packingSize = (u16)readColumn(Table::ClassLayout, row, 0);
    r.classSize = readColumn(Table::ClassLayout, row, 1);
    r.parent = readColumn(Table::ClassLayout, row, 2);
    return r;
}

FieldLayoutRow Metadata::fieldLayout(u32 row) const
{
    FieldLayoutRow r;
    if (row == 0 || row > rowCount(Table::FieldLayout)) return r;
    r.offset = readColumn(Table::FieldLayout, row, 0);
    r.field = readColumn(Table::FieldLayout, row, 1);
    return r;
}

FieldRVARow Metadata::fieldRVA(u32 row) const
{
    FieldRVARow r;
    if (row == 0 || row > rowCount(Table::FieldRVA)) return r;
    r.rva = readColumn(Table::FieldRVA, row, 0);
    r.field = readColumn(Table::FieldRVA, row, 1);
    return r;
}

CustomAttributeRow Metadata::customAttribute(u32 row) const
{
    CustomAttributeRow r;
    if (row == 0 || row > rowCount(Table::CustomAttribute)) return r;
    r.parent = decode(Coded::HasCustomAttribute, readColumn(Table::CustomAttribute, row, 0));
    r.ctor = decode(Coded::CustomAttributeType, readColumn(Table::CustomAttribute, row, 1));
    r.value = readColumn(Table::CustomAttribute, row, 2);
    return r;
}

ExportedTypeRow Metadata::exportedType(u32 row) const
{
    ExportedTypeRow r;
    if (row == 0 || row > rowCount(Table::ExportedType)) return r;
    r.flags = readColumn(Table::ExportedType, row, 0);
    r.typeDefId = readColumn(Table::ExportedType, row, 1);
    r.name = stringAt(readColumn(Table::ExportedType, row, 2));
    r.ns = stringAt(readColumn(Table::ExportedType, row, 3));
    r.implementation = readColumn(Table::ExportedType, row, 4);
    return r;
}

ManifestResourceRow Metadata::manifestResource(u32 row) const
{
    ManifestResourceRow r;
    if (row == 0 || row > rowCount(Table::ManifestResource)) return r;
    r.offset = readColumn(Table::ManifestResource, row, 0);
    r.flags = readColumn(Table::ManifestResource, row, 1);
    r.name = stringAt(readColumn(Table::ManifestResource, row, 2));
    r.implementation = readColumn(Table::ManifestResource, row, 3);
    return r;
}

FileRow Metadata::file(u32 row) const
{
    FileRow r;
    if (row == 0 || row > rowCount(Table::File)) return r;
    r.flags = readColumn(Table::File, row, 0);
    r.name = stringAt(readColumn(Table::File, row, 1));
    r.hashValue = readColumn(Table::File, row, 2);
    return r;
}

u32 Metadata::typeDefFieldStart(u32 typeDefRow) const
{
    return typeDef(typeDefRow).fieldList;
}

u32 Metadata::typeDefFieldEnd(u32 typeDefRow) const
{
    const u32 n = rowCount(Table::TypeDef);
    if (typeDefRow == 0 || typeDefRow > n) return 1;
    const u32 next = typeDefRow < n ? typeDef(typeDefRow + 1).fieldList
                                    : rowCount(Table::Field) + 1;
    return next;
}

u32 Metadata::typeDefMethodStart(u32 typeDefRow) const
{
    return typeDef(typeDefRow).methodList;
}

u32 Metadata::typeDefMethodEnd(u32 typeDefRow) const
{
    const u32 n = rowCount(Table::TypeDef);
    if (typeDefRow == 0 || typeDefRow > n) return 1;
    const u32 next = typeDefRow < n ? typeDef(typeDefRow + 1).methodList
                                    : rowCount(Table::MethodDef) + 1;
    return next;
}

u32 Metadata::fieldRowForListIndex(u32 index) const
{
    if (rowCount(Table::FieldPtr) == 0) return index;
    if (index == 0 || index > rowCount(Table::FieldPtr)) return 0;
    return readColumn(Table::FieldPtr, index, 0);
}

u32 Metadata::methodRowForListIndex(u32 index) const
{
    if (rowCount(Table::MethodPtr) == 0) return index;
    if (index == 0 || index > rowCount(Table::MethodPtr)) return 0;
    return readColumn(Table::MethodPtr, index, 0);
}

u32 Metadata::enclosingTypeOf(u32 nestedTypeDefRow) const
{
    for (u32 row = 1; row <= rowCount(Table::NestedClass); row++) {
        if (readColumn(Table::NestedClass, row, 0) == nestedTypeDefRow)
            return readColumn(Table::NestedClass, row, 1);
    }
    return 0;
}

u32 Metadata::findNestedClass(u32 enclosingRow, const std::string& name) const
{
    for (u32 row = 1; row <= rowCount(Table::NestedClass); row++) {
        if (readColumn(Table::NestedClass, row, 1) != enclosingRow) continue;
        const u32 nested = readColumn(Table::NestedClass, row, 0);
        if (typeDef(nested).name == name) return nested;
    }
    return 0;
}

u32 Metadata::findTypeDef(const std::string& fullName) const
{
    for (u32 row = 1; row <= rowCount(Table::TypeDef); row++) {
        const TypeDefRow t = typeDef(row);
        if (t.fullName() == fullName) return row;
    }
    return 0;
}

bool Metadata::rvaToOffset(u32 rva, u32& offset) const
{
    return image_->rvaToOffset(rva, offset);
}

bool Metadata::rvaPointer(u32 rva, u32 size, const u8*& ptr) const
{
    u32 off = 0;
    if (!rvaToOffset(rva, off)) return false;
    if (off > image_->data.size() || size > image_->data.size() - off) return false;
    ptr = image_->data.data() + off;
    return true;
}

bool Metadata::methodBody(u32 methodDefRow, MethodBodyInfo& out) const
{
    out = MethodBodyInfo{};
    const MethodDefRow m = methodDef(methodDefRow);
    if (m.rva == 0) return false;
    u32 off = 0;
    if (!rvaToOffset(m.rva, off)) return false;
    const std::vector<u8>& d = image_->data;
    if (off >= d.size()) return false;
    const u8 first = d[off];
    u32 ilStart = 0;
    if ((first & 3) == 2) {
        out.ilSize = first >> 2;
        out.maxStack = 8;
        out.localSigToken = 0;
        ilStart = off + 1;
    } else if ((first & 3) == 3) {
        if (off + 12 > d.size()) return false;
        u16 header = 0;
        std::memcpy(&header, d.data() + off, 2);
        const u16 headerDwords = (u16)(header >> 12);
        const u32 codeSize = (u32)d[off + 4] | ((u32)d[off + 5] << 8) |
                             ((u32)d[off + 6] << 16) | ((u32)d[off + 7] << 24);
        u32 localSig = 0;
        std::memcpy(&localSig, d.data() + off + 8, 4);
        out.maxStack = (u16)(d[off + 2] | (d[off + 3] << 8));
        out.ilSize = codeSize;
        out.localSigToken = localSig;
        out.fat = true;
        if (headerDwords < 3) return false;
        ilStart = off + headerDwords * 4;
    } else {
        return false;
    }
    if (ilStart > d.size() || out.ilSize > d.size() - ilStart) return false;
    out.il = d.data() + ilStart;

    if (!out.fat) return true;
    // Extra sections: EH tables and opt-IL mappings. Only EH is relevant.
    u64 pos = (u64)ilStart + out.ilSize;
    pos = (pos + 3) & ~3ull;
    while (pos + 4 <= d.size()) {
        const u64 sectionStart = pos;
        const u8 kind = d[(size_t)pos];
        // Only 0x01 (small) and 0x41 (fat) are valid extra-section kinds; a
        // method body can be followed by unrelated bytes when it has no EH.
        if ((kind & 0x3F) != 0x01) break;
        const bool fat = (kind & 0x40) != 0;
        // Fat sections carry a 3-byte byte count; small sections a 1-byte
        // count plus two reserved bytes. Both count the 4-byte header.
        u32 dataSize = 0;
        if (fat) {
            dataSize = (u32)d[(size_t)pos + 1] | ((u32)d[(size_t)pos + 2] << 8) |
                       ((u32)d[(size_t)pos + 3] << 16);
        } else {
            dataSize = d[(size_t)pos + 1];
        }
        pos += 4;
        u32 count = 0;
        const u32 chunk = fat ? 24 : 12;
        if (dataSize < 4) break;
        count = ((u32)dataSize - 4) / chunk;
        if (count > 100000) break;
        for (u32 i = 0; i < count; i++) {
            if (pos + chunk > d.size()) break;
            EhClause c;
            if (!fat) {
                c.kind = (EhKind)(u16)(d[(size_t)pos] | (d[(size_t)pos + 1] << 8));
                c.tryOffset = (u32)d[(size_t)pos + 2] | ((u32)d[(size_t)pos + 3] << 8);
                c.tryLength = d[(size_t)pos + 4];
                c.handlerOffset = (u32)d[(size_t)pos + 5] | ((u32)d[(size_t)pos + 6] << 8);
                c.handlerLength = d[(size_t)pos + 7];
                u32 token = 0;
                std::memcpy(&token, d.data() + pos + 8, 4);
                if (c.kind == EhKind::Filter) {
                    c.filterOffset = token;
                    c.catchToken = 0;
                } else {
                    c.catchToken = token;
                    c.filterOffset = c.handlerOffset;
                }
            } else {
                c.kind = (EhKind)(u32)d[(size_t)pos];
                c.tryOffset = (u32)d[(size_t)pos + 4] | ((u32)d[(size_t)pos + 5] << 8) |
                              ((u32)d[(size_t)pos + 6] << 16) | ((u32)d[(size_t)pos + 7] << 24);
                c.tryLength = (u32)d[(size_t)pos + 8] | ((u32)d[(size_t)pos + 9] << 8) |
                              ((u32)d[(size_t)pos + 10] << 16) | ((u32)d[(size_t)pos + 11] << 24);
                c.handlerOffset = (u32)d[(size_t)pos + 12] | ((u32)d[(size_t)pos + 13] << 8) |
                                  ((u32)d[(size_t)pos + 14] << 16) | ((u32)d[(size_t)pos + 15] << 24);
                c.handlerLength = (u32)d[(size_t)pos + 16] | ((u32)d[(size_t)pos + 17] << 8) |
                                  ((u32)d[(size_t)pos + 18] << 16) | ((u32)d[(size_t)pos + 19] << 24);
                u32 token = 0;
                std::memcpy(&token, d.data() + pos + 20, 4);
                if (c.kind == EhKind::Filter) {
                    c.filterOffset = token;
                    c.catchToken = 0;
                } else {
                    c.catchToken = token;
                    c.filterOffset = c.handlerOffset;
                }
            }
            out.clauses.push_back(c);
            pos += chunk;
        }
        if ((kind & 0x80) == 0) break;
        pos = sectionStart + dataSize;
        pos = (pos + 3) & ~3ull;
    }
    return true;
}

u32 Metadata::implMapForMethod(u32 methodDefRow) const
{
    for (u32 row = 1; row <= rowCount(Table::ImplMap); row++) {
        const ImplMapRow r = implMap(row);
        if (r.memberForwarded.valid && r.memberForwarded.table == Table::MethodDef &&
            r.memberForwarded.row == methodDefRow)
            return row;
    }
    return 0;
}

std::string Metadata::moduleRefName(u32 row) const
{
    if (row == 0 || row > rowCount(Table::ModuleRef)) return {};
    return stringAt(readColumn(Table::ModuleRef, row, 0));
}

u32 Metadata::declaredGenericParams(u32 typeOrMethodToken) const
{
    u32 n = 0;
    for (u32 row = 1; row <= rowCount(Table::GenericParam); row++) {
        CodedRef owner = decode(Coded::TypeOrMethodDef, readColumn(Table::GenericParam, row, 2));
        if (owner.valid && owner.token == typeOrMethodToken) n++;
    }
    return n;
}

std::string Metadata::methodName(u32 methodDefRow) const
{
    return methodDef(methodDefRow).name;
}

std::string Metadata::typeFullNameFromToken(u32 token) const
{
    const Table t = table_of_token(token);
    const u32 row = row_of_token(token);
    if (t == Table::TypeDef) return typeDef(row).fullName();
    if (t == Table::TypeRef) return typeRef(row).fullName();
    if (t == Table::TypeSpec) return "<typespec " + hex(token) + ">";
    return "<type " + hex(token) + ">";
}

u32 Metadata::assemblyNameIndex() const
{
    return rowCount(Table::Assembly) ? readColumn(Table::Assembly, 1, 7) : 0;
}

std::string Metadata::versionString(const AssemblyRow& a)
{
    return std::to_string(a.major) + "." + std::to_string(a.minor) + "." +
           std::to_string(a.build) + "." + std::to_string(a.revision);
}

const std::vector<Metadata::SchemaColumn>& Metadata::schema(Table t) const
{
    return schemas_[(u32)t];
}

const char* Metadata::tableName(Table t) const
{
    static const char* names[] = {
        "Module", "TypeRef", "TypeDef", "FieldPtr", "Field", "MethodPtr", "MethodDef",
        "ParamPtr", "Param", "InterfaceImpl", "MemberRef", "Constant", "CustomAttribute",
        "FieldMarshal", "DeclSecurity", "ClassLayout", "FieldLayout", "StandAloneSig",
        "EventMap", "EventPtr", "Event", "PropertyMap", "PropertyPtr", "Property",
        "MethodSemantics", "MethodImpl", "ModuleRef", "TypeSpec", "ImplMap", "FieldRVA",
        "ENCLog", "ENCMap", "Assembly", "AssemblyProcessor", "AssemblyOS", "AssemblyRef",
        "AssemblyRefProcessor", "AssemblyRefOS", "File", "ExportedType",
        "ManifestResource", "NestedClass", "GenericParam", "MethodSpec",
        "GenericParamConstraint"};
    const u32 i = (u32)t;
    return i < (u32)Table::Count ? names[i] : "?";
}

} // namespace emu::clr
