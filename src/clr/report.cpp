#include "clr/report.h"

#include "clr/disasm.h"
#include "clr/signature.h"
#include "clr/text.h"

#include <algorithm>
#include <map>
#include <sstream>

namespace emu::clr {

namespace {

std::string typeOwner(const Metadata& md, u32 methodRow)
{
    for (u32 t = 1; t <= md.rowCount(Table::TypeDef); t++) {
        const u32 start = md.typeDefMethodStart(t);
        const u32 end = md.typeDefMethodEnd(t);
        if (methodRow >= start && methodRow < end) {
            const TypeDefRow d = md.typeDef(t);
            return d.ns.empty() ? d.name : d.ns + "." + d.name;
        }
    }
    return "?";
}

std::map<std::string, u32> opcodeHistogram(const Metadata& md)
{
    std::map<std::string, u32> hist;
    for (u32 m = 1; m <= md.rowCount(Table::MethodDef); m++) {
        MethodBodyInfo body;
        if (!md.methodBody(m, body) || !body.il) continue;
        u32 ip = 0;
        while (ip < body.ilSize) {
            const OpInfo* info = nullptr;
            u32 len = 0;
            if (!decode_instruction(body.il, body.ilSize, ip, len, info) || len == 0) {
                hist["<invalid>"]++;
                break;
            }
            hist[info->prefix == 0xFE ? std::string("fe:") + info->name
                                      : std::string(info->name)]++;
            ip += len;
        }
    }
    return hist;
}

std::string memberRefSignature(const Metadata& md, const MemberRefRow& ref)
{
    MethodSig sig;
    std::string err;
    if (parseMethodSig(md, ref.signature, sig, err)) {
        return methodSigToString(md, ref.name, sig);
    }
    FieldSig fs;
    if (parseFieldSig(md, ref.signature, fs, err)) {
        return sigTypeToString(md, fs.type) + " " + ref.name;
    }
    return ref.name + " <bad signature>";
}

std::string memberRefOwner(const Metadata& md, const MemberRefRow& ref)
{
    if (!ref.parent.valid) return "?";
    if (ref.parent.table == Table::TypeSpec) {
        SigType t;
        std::string err;
        if (parseTypeSig(md, md.typeSpec(ref.parent.row).signature, t, err))
            return sigTypeToString(md, t);
        return "typespec";
    }
    return md.typeFullNameFromToken(ref.parent.token);
}

std::string methodDisplay(const Metadata& md, u32 row)
{
    const MethodDefRow m = md.methodDef(row);
    MethodSig sig;
    std::string err;
    std::string text = m.name;
    if (parseMethodSig(md, m.signature, sig, err))
        text = methodSigToString(md, m.name, sig);
    return text;
}

} // namespace

EntryPointInfo findEntryPoint(const Metadata& md)
{
    EntryPointInfo e;
    const u32 token = md.entryToken();
    e.token = token;
    const Table t = table_of_token(token);
    const u32 row = row_of_token(token);
    if (t == Table::MethodDef && row >= 1 && row <= md.rowCount(Table::MethodDef)) {
        e.hasEntry = true;
        e.methodRow = row;
        e.methodName = md.methodDef(row).name;
        e.typeName = typeOwner(md, row);
        for (u32 tr = 1; tr <= md.rowCount(Table::TypeDef); tr++) {
            if (row >= md.typeDefMethodStart(tr) && row < md.typeDefMethodEnd(tr)) {
                e.typeRow = tr;
                break;
            }
        }
    }
    return e;
}

std::string managedReportText(const Metadata& md, bool includeIl)
{
    std::ostringstream o;
    const AssemblyRow asmRow = md.assembly();
    const EntryPointInfo entry = findEntryPoint(md);
    o << "CLR metadata report\n";
    o << "image: " << md.image().path << "\n";
    o << "assembly: " << asmRow.name;
    if (md.rowCount(Table::Assembly))
        o << " v" << Metadata::versionString(asmRow);
    o << "\n";
    if (md.rowCount(Table::Module))
        o << "module: " << md.stringAt(md.readColumn(Table::Module, 1, 1)) << "\n";
    o << "metadata: " << md.version() << " rva " << hex(md.metadataRva())
      << " size " << dec(md.image().metadataSize) << "\n";
    o << "flags: 0x" << hex(md.clrFlags()) << "\n";
    o << "entry: " << (entry.hasEntry ? hex(entry.token) + " " + entry.typeName + "::" +
                                           entry.methodName
                                     : hex(entry.token) + " (not a MethodDef)");
    o << "\n";
    o << "counts: typedef=" << md.rowCount(Table::TypeDef)
      << " typeref=" << md.rowCount(Table::TypeRef)
      << " method=" << md.rowCount(Table::MethodDef)
      << " field=" << md.rowCount(Table::Field)
      << " memberref=" << md.rowCount(Table::MemberRef)
      << " typespec=" << md.rowCount(Table::TypeSpec)
      << " implmap=" << md.rowCount(Table::ImplMap)
      << " assemblyref=" << md.rowCount(Table::AssemblyRef)
      << " standalonesig=" << md.rowCount(Table::StandAloneSig) << "\n";

    o << "\nassemblies referenced:\n";
    for (u32 r = 1; r <= md.rowCount(Table::AssemblyRef); r++) {
        const AssemblyRefRow a = md.assemblyRef(r);
        o << "  " << a.name << " v" << a.major << "." << a.minor << "." << a.build
          << "." << a.revision << "\n";
    }

    o << "\ntypes:\n";
    for (u32 t = 1; t <= md.rowCount(Table::TypeDef); t++) {
            const TypeDefRow d = md.typeDef(t);
        o << "  " << d.fullName() << " flags=0x" << hex(d.flags);
        if (d.extends.valid) o << " extends " << md.typeFullNameFromToken(d.extends.token);
        o << "\n";
            for (u32 fi = md.typeDefFieldStart(t); fi < md.typeDefFieldEnd(t); fi++) {
            const u32 frow = md.fieldRowForListIndex(fi);
            if (!frow) continue;
            const FieldRow f = md.field(frow);
            FieldSig fs;
            std::string err;
            std::string type = "?";
            if (parseFieldSig(md, f.signature, fs, err))
                type = sigTypeToString(md, fs.type);
            o << "    field " << hex(token_of(Table::Field, frow)) << " " << type << " "
              << f.name << " flags=0x" << hex(f.flags) << "\n";
        }
        for (u32 mi = md.typeDefMethodStart(t); mi < md.typeDefMethodEnd(t); mi++) {
            const u32 mrow = md.methodRowForListIndex(mi);
            if (!mrow) continue;
            const MethodDefRow m = md.methodDef(mrow);
            MethodBodyInfo body;
            const bool hasBody = md.methodBody(mrow, body);
            o << "    method " << hex(token_of(Table::MethodDef, mrow)) << " "
              << methodDisplay(md, mrow) << " rva=" << hex(m.rva)
              << " flags=0x" << hex(m.flags) << " impl=0x" << hex(m.implFlags)
              << " il=" << (hasBody ? dec(body.ilSize) : "0")
              << " eh=" << (hasBody ? dec(body.clauses.size()) : "0") << "\n";
        }
    }

    o << "\ntypes referenced:\n";
    for (u32 r = 1; r <= md.rowCount(Table::TypeRef); r++) {
        const TypeRefRow t = md.typeRef(r);
        std::string scope = "?";
        if (t.resolutionScope.valid) {
            if (t.resolutionScope.table == Table::AssemblyRef)
                scope = md.assemblyRef(t.resolutionScope.row).name;
            else if (t.resolutionScope.table == Table::TypeRef)
                scope = md.typeRef(t.resolutionScope.row).fullName();
            else
                scope = md.tableName(t.resolutionScope.table);
        }
        o << "  " << scope << " :: " << t.fullName() << "\n";
    }

    o << "\nmembers referenced:\n";
    for (u32 r = 1; r <= md.rowCount(Table::MemberRef); r++) {
        const MemberRefRow m = md.memberRef(r);
        o << "  " << memberRefOwner(md, m) << " :: " << memberRefSignature(md, m) << "\n";
    }

    o << "\nP/Invoke declarations:\n";
    for (u32 r = 1; r <= md.rowCount(Table::ImplMap); r++) {
        const ImplMapRow im = md.implMap(r);
        std::string method = "?";
        if (im.memberForwarded.valid && im.memberForwarded.table == Table::MethodDef)
            method = methodDisplay(md, im.memberForwarded.row);
        o << "  " << method << " -> " << im.importName << " from "
          << md.moduleRefName(im.importScope) << " flags=0x" << hex(im.mappingFlags)
          << "\n";
    }

    o << "\nexception handlers:\n";
    u32 totalEh = 0;
    for (u32 m = 1; m <= md.rowCount(Table::MethodDef); m++) {
        MethodBodyInfo body;
        if (!md.methodBody(m, body)) continue;
        for (const EhClause& eh : body.clauses) {
            totalEh++;
            const char* kind = eh.kind == EhKind::Catch ? "catch"
                             : eh.kind == EhKind::Filter ? "filter"
                             : eh.kind == EhKind::Finally ? "finally"
                             : eh.kind == EhKind::Fault ? "fault" : "?";
            o << "  " << methodDisplay(md, m) << " " << kind << " try IL_"
              << hex_pad(eh.tryOffset, 4) << "+" << dec(eh.tryLength) << " handler IL_"
              << hex_pad(eh.handlerOffset, 4) << "+" << dec(eh.handlerLength);
            if (eh.kind == EhKind::Catch)
                o << " catch " << md.typeFullNameFromToken(eh.catchToken);
            o << "\n";
        }
    }
    o << "  total=" << totalEh << "\n";

    if (includeIl) {
        const auto hist = opcodeHistogram(md);
        o << "\nIL opcode histogram:\n";
        for (const auto& [name, count] : hist) o << "  " << name << " " << count << "\n";
    }
    return o.str();
}

std::string managedReportJson(const Metadata& md, bool includeIl)
{
    const AssemblyRow asmRow = md.assembly();
    const EntryPointInfo entry = findEntryPoint(md);
    std::ostringstream o;
    o << "{";
    o << "\"image\":\"" << jsonEscape(md.image().path) << "\",";
    o << "\"assembly\":{\"name\":\"" << jsonEscape(asmRow.name) << "\",\"version\":\""
      << Metadata::versionString(asmRow) << "\"},";
    std::string moduleName;
    if (md.rowCount(Table::Module)) moduleName = md.stringAt(md.readColumn(Table::Module, 1, 1));
    o << "\"module\":\"" << jsonEscape(moduleName) << "\",";
    o << "\"metadata_version\":\"" << jsonEscape(md.version()) << "\",";
    o << "\"clr_flags\":" << md.clrFlags() << ",";
    o << "\"entry_token\":" << md.entryToken() << ",";
    o << "\"entry\":{";
    o << "\"valid\":" << (entry.hasEntry ? "true" : "false") << ",";
    o << "\"token\":" << entry.token << ",";
    o << "\"type\":\"" << jsonEscape(entry.typeName) << "\",";
    o << "\"method\":\"" << jsonEscape(entry.methodName) << "\"},";
    o << "\"counts\":{";
    const std::pair<const char*, Table> countTables[] = {
        {"typedef", Table::TypeDef}, {"typeref", Table::TypeRef},
        {"method", Table::MethodDef}, {"field", Table::Field},
        {"memberref", Table::MemberRef}, {"typespec", Table::TypeSpec},
        {"implmap", Table::ImplMap}, {"assemblyref", Table::AssemblyRef},
        {"standalonesig", Table::StandAloneSig}, {"param", Table::Param},
        {"genericparam", Table::GenericParam}, {"methodspec", Table::MethodSpec},
        {"fieldrva", Table::FieldRVA}, {"classlayout", Table::ClassLayout},
        {"fieldlayout", Table::FieldLayout}, {"nestedclass", Table::NestedClass},
    };
    bool first = true;
    for (const auto& [name, table] : countTables) {
        if (!first) o << ",";
        first = false;
        o << "\"" << name << "\":" << md.rowCount(table);
    }
    o << "},";

    o << "\"assembly_refs\":[";
    for (u32 r = 1; r <= md.rowCount(Table::AssemblyRef); r++) {
        const AssemblyRefRow a = md.assemblyRef(r);
        if (r > 1) o << ",";
        o << "{\"name\":\"" << jsonEscape(a.name) << "\",\"version\":\"" << a.major << "."
          << a.minor << "." << a.build << "." << a.revision << "\"}";
    }
    o << "],";

    o << "\"types\":[";
    bool firstType = true;
    for (u32 t = 1; t <= md.rowCount(Table::TypeDef); t++) {
            const TypeDefRow d = md.typeDef(t);
        if (!firstType) o << ",";
        firstType = false;
        o << "{\"token\":" << token_of(Table::TypeDef, t) << ",\"name\":\""
          << jsonEscape(d.name) << "\",\"namespace\":\"" << jsonEscape(d.ns)
          << "\",\"flags\":" << d.flags << ",\"base\":\""
          << jsonEscape(d.extends.valid ? md.typeFullNameFromToken(d.extends.token) : "")
          << "\",\"methods\":[";
        bool firstMethod = true;
        for (u32 mi = md.typeDefMethodStart(t); mi < md.typeDefMethodEnd(t); mi++) {
            const u32 mrow = md.methodRowForListIndex(mi);
            if (!mrow) continue;
            const MethodDefRow m = md.methodDef(mrow);
            MethodBodyInfo body;
            const bool hasBody = md.methodBody(mrow, body);
            if (!firstMethod) o << ",";
            firstMethod = false;
            o << "{\"token\":" << token_of(Table::MethodDef, mrow) << ",\"name\":\""
              << jsonEscape(m.name) << "\",\"rva\":" << m.rva << ",\"flags\":" << m.flags
              << ",\"impl\":" << m.implFlags << ",\"il\":" << (hasBody ? body.ilSize : 0)
              << ",\"eh\":" << (hasBody ? body.clauses.size() : 0) << ",\"signature\":\""
              << jsonEscape(hasBody ? "" : "") << "\"}";
        }
        o << "],\"fields\":[";
        bool firstField = true;
            for (u32 fi = md.typeDefFieldStart(t); fi < md.typeDefFieldEnd(t); fi++) {
            const u32 frow = md.fieldRowForListIndex(fi);
            if (!frow) continue;
            const FieldRow f = md.field(frow);
            if (!firstField) o << ",";
            firstField = false;
            o << "{\"token\":" << token_of(Table::Field, frow) << ",\"name\":\""
              << jsonEscape(f.name) << "\",\"flags\":" << f.flags << "}";
        }
        o << "]}";
    }
    o << "],";

    o << "\"type_refs\":[";
    for (u32 r = 1; r <= md.rowCount(Table::TypeRef); r++) {
        const TypeRefRow t = md.typeRef(r);
        std::string scope;
        if (t.resolutionScope.valid) {
            if (t.resolutionScope.table == Table::AssemblyRef)
                scope = md.assemblyRef(t.resolutionScope.row).name;
            else if (t.resolutionScope.table == Table::TypeRef)
                scope = md.typeRef(t.resolutionScope.row).fullName();
            else
                scope = md.tableName(t.resolutionScope.table);
        }
        if (r > 1) o << ",";
        o << "{\"scope\":\"" << jsonEscape(scope) << "\",\"name\":\"" << jsonEscape(t.name)
          << "\",\"namespace\":\"" << jsonEscape(t.ns) << "\"}";
    }
    o << "],";

    o << "\"member_refs\":[";
    for (u32 r = 1; r <= md.rowCount(Table::MemberRef); r++) {
        const MemberRefRow m = md.memberRef(r);
        if (r > 1) o << ",";
        o << "{\"parent\":\"" << jsonEscape(memberRefOwner(md, m)) << "\",\"name\":\""
          << jsonEscape(m.name) << "\",\"signature\":\""
          << jsonEscape(memberRefSignature(md, m)) << "\"}";
    }
    o << "],";

    o << "\"pinvokes\":[";
    bool firstP = true;
    for (u32 r = 1; r <= md.rowCount(Table::ImplMap); r++) {
        const ImplMapRow im = md.implMap(r);
        if (!firstP) o << ",";
        firstP = false;
        std::string method;
        if (im.memberForwarded.valid && im.memberForwarded.table == Table::MethodDef)
            method = md.methodDef(im.memberForwarded.row).name;
        o << "{\"method\":\"" << jsonEscape(method) << "\",\"import\":\""
          << jsonEscape(im.importName) << "\",\"module\":\""
          << jsonEscape(md.moduleRefName(im.importScope)) << "\",\"flags\":"
          << im.mappingFlags << "}";
    }
    o << "],";

    o << "\"exception_handlers\":[";
    bool firstEh = true;
    for (u32 m = 1; m <= md.rowCount(Table::MethodDef); m++) {
        MethodBodyInfo body;
        if (!md.methodBody(m, body)) continue;
        for (const EhClause& eh : body.clauses) {
            if (!firstEh) o << ",";
            firstEh = false;
            o << "{\"method\":" << token_of(Table::MethodDef, m) << ",\"kind\":"
              << (u32)eh.kind << ",\"try\":" << eh.tryOffset << ",\"try_len\":"
              << eh.tryLength << ",\"handler\":" << eh.handlerOffset
              << ",\"handler_len\":" << eh.handlerLength << ",\"catch\":\""
              << jsonEscape(eh.kind == EhKind::Catch
                                ? md.typeFullNameFromToken(eh.catchToken)
                                : std::string())
              << "\"}";
        }
    }
    o << "]";

    if (includeIl) {
        o << ",\"opcode_histogram\":{";
        const auto hist = opcodeHistogram(md);
        bool firstH = true;
        for (const auto& [name, count] : hist) {
            if (!firstH) o << ",";
            firstH = false;
            o << "\"" << jsonEscape(name) << "\":" << count;
        }
        o << "}";
    }
    o << "}";
    return o.str();
}

} // namespace emu::clr
