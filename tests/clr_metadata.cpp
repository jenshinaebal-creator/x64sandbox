// Metadata reader consistency checks. Every assertion is derived from the PE
// itself (table counts, signature blobs, IL streams), so this catches internal
// drift on any managed image, not only the sample that motivated the runtime.
#include "clr/disasm.h"
#include "clr/metadata.h"
#include "clr/report.h"
#include "clr/signature.h"
#include "pe/pe.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

namespace c = emu::clr;
using emu::u32;
using emu::hex;
using emu::hex_pad;

struct TestState {
    int failures = 0;
    std::string path;

    void fail(const std::string& what)
    {
        failures++;
        std::fprintf(stderr, "FAIL %s: %s\n", path.c_str(), what.c_str());
    }

    void check(bool cond, const std::string& what)
    {
        if (!cond) fail(what);
    }
};

void testImage(TestState& t)
{
    emu::PeImage image;
    std::string err;
    if (!emu::PeLoader::parseFile(t.path, image, err)) {
        t.fail("parse: " + err);
        return;
    }
    t.check(image.hasClr, "image is not managed");
    if (!image.hasClr) return;

    emu::clr::Metadata md;
    if (!md.parse(image, err)) {
        t.fail("metadata: " + err);
        return;
    }

    const c::AssemblyRow asmRow = md.assembly();
    t.check(!asmRow.name.empty(), "assembly name is empty");
    t.check(md.rowCount(c::Table::Module) == 1, "module table row count is not 1");
    t.check(md.rowCount(c::Table::TypeDef) >= 1, "no TypeDef rows");
    t.check(md.rowCount(c::Table::MethodDef) >= 1, "no MethodDef rows");
    t.check(md.rowCount(c::Table::TypeRef) > 0, "no TypeRef rows");
    t.check(!md.version().empty(), "metadata version is empty");

    // Every signature in the image must decode.
    for (u32 row = 1; row <= md.rowCount(c::Table::MethodDef); row++) {
        c::MethodSig sig;
        std::string sigErr;
        if (!c::parseMethodSig(md, md.methodDef(row).signature, sig, sigErr))
            t.fail("method " + md.methodDef(row).name + " signature: " + sigErr);
    }
    for (u32 row = 1; row <= md.rowCount(c::Table::Field); row++) {
        c::FieldSig sig;
        std::string sigErr;
        if (!c::parseFieldSig(md, md.field(row).signature, sig, sigErr))
            t.fail("field " + md.field(row).name + " signature: " + sigErr);
    }
    for (u32 row = 1; row <= md.rowCount(c::Table::MemberRef); row++) {
        const c::MemberRefRow r = md.memberRef(row);
        std::string sigErr;
        c::MethodSig msig;
        c::FieldSig fsig;
        const bool ok = c::parseMethodSig(md, r.signature, msig, sigErr) ||
                        c::parseFieldSig(md, r.signature, fsig, sigErr);
        if (!ok) t.fail("memberref " + r.name + " signature: " + sigErr);
    }
    for (u32 row = 1; row <= md.rowCount(c::Table::TypeSpec); row++) {
        c::SigType sigType;
        std::string sigErr;
        if (!c::parseTypeSig(md, md.typeSpec(row).signature, sigType, sigErr))
            t.fail("typespec " + std::to_string(row) + ": " + sigErr);
    }
    for (u32 row = 1; row <= md.rowCount(c::Table::StandAloneSig); row++) {
        c::MethodSig msig;
        c::LocalSig lsig;
        std::string sigErr;
        const u32 blob = md.readColumn(c::Table::StandAloneSig, row, 0);
        const bool ok = c::parseMethodSig(md, blob, msig, sigErr) ||
                        c::parseLocalSig(md, blob, lsig, sigErr);
        if (!ok) t.fail("standalonesig " + std::to_string(row) + ": " + sigErr);
    }

    // Every IL body must decode end to end, and every handler must sit inside it.
    u32 totalInstructions = 0;
    u32 totalEh = 0;
    u32 methodsWithBody = 0;
    for (u32 row = 1; row <= md.rowCount(c::Table::MethodDef); row++) {
        const c::MethodDefRow m = md.methodDef(row);
        c::MethodBodyInfo body;
        if (!md.methodBody(row, body)) {
            if (m.rva != 0) t.fail("method " + m.name + " has an unreadable body");
            continue;
        }
        methodsWithBody++;
        u32 ip = 0;
        while (ip < body.ilSize) {
            const c::OpInfo* info = nullptr;
            u32 len = 0;
            if (!c::decode_instruction(body.il, body.ilSize, ip, len, info) || len == 0) {
                std::string detail = "method " + m.name + " has an invalid opcode at IL_" +
                       emu::hex_pad(ip, 4) + " byte 0x" + emu::hex(ip < body.ilSize ? body.il[ip] : 0, 2);
                if (ip > 0) detail += " prev 0x" + emu::hex(body.il[ip - 1], 2);
                t.fail(detail);
                break;
            }
            totalInstructions++;
            ip += len;
        }
        for (const c::EhClause& eh : body.clauses) {
            totalEh++;
            if (eh.tryOffset + eh.tryLength > body.ilSize)
                t.fail("method " + m.name + " EH try range outside IL");
            if (eh.handlerOffset + eh.handlerLength > body.ilSize)
                t.fail("method " + m.name + " EH handler range outside IL");
            if (eh.kind == c::EhKind::Catch &&
                c::table_of_token(eh.catchToken) != c::Table::TypeDef &&
                c::table_of_token(eh.catchToken) != c::Table::TypeRef &&
                c::table_of_token(eh.catchToken) != c::Table::TypeSpec)
                t.fail("method " + m.name + " catch token is not a type");
        }
    }
    t.check(methodsWithBody > 0, "no method bodies found");
    t.check(totalInstructions > 0, "no IL instructions decoded");

    const c::EntryPointInfo entry = c::findEntryPoint(md);
    if (md.entryToken() != 0) {
        t.check(entry.hasEntry, "entry token does not resolve to a MethodDef");
        if (entry.hasEntry) {
            t.check(!entry.methodName.empty(), "entry method has no name");
            t.check(entry.methodRow <= md.rowCount(c::Table::MethodDef),
                    "entry method row out of range");
        }
    }

    for (u32 row = 1; row <= md.rowCount(c::Table::TypeRef); row++) {
        const c::TypeRefRow tr = md.typeRef(row);
        t.check(!tr.name.empty(), "TypeRef with empty name");
        if (tr.resolutionScope.valid &&
            tr.resolutionScope.table == c::Table::AssemblyRef)
            t.check(!md.assemblyRef(tr.resolutionScope.row).name.empty(),
                    "TypeRef scoped to an unnamed AssemblyRef");
    }

    for (u32 row = 1; row <= md.rowCount(c::Table::ImplMap); row++) {
        const c::ImplMapRow im = md.implMap(row);
        t.check(!im.importName.empty(), "ImplMap with empty import name");
        t.check(im.memberForwarded.valid, "ImplMap without a forwarded member");
        t.check(!md.moduleRefName(im.importScope).empty(),
                "ImplMap without a module reference");
    }

    // ldstr operands must decode from the #US heap.
    u32 ldstrCount = 0;
    for (u32 row = 1; row <= md.rowCount(c::Table::MethodDef); row++) {
        c::MethodBodyInfo body;
        if (!md.methodBody(row, body)) continue;
        u32 ip = 0;
        while (ip < body.ilSize) {
            const c::OpInfo* info = nullptr;
            u32 len = 0;
            if (!c::decode_instruction(body.il, body.ilSize, ip, len, info) || len == 0)
                break;
            if (info->prefix == 0 && info->code == 0x72 && ip + 5 <= body.ilSize) {
                u32 token = 0;
                std::memcpy(&token, body.il + ip + 1, 4);
                std::u16string s;
                t.check(md.userString(token, s), "ldstr token does not decode");
                ldstrCount++;
            }
            ip += len;
        }
    }
    (void)ldstrCount;

    std::printf("image %s assembly=%s entry=%s methods=%u body=%u il=%u eh=%u\n",
                t.path.c_str(), asmRow.name.c_str(),
                entry.hasEntry ? (entry.typeName + "::" + entry.methodName).c_str() : "-",
                md.rowCount(c::Table::MethodDef), methodsWithBody, totalInstructions,
                totalEh);
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::fprintf(stderr, "usage: clr_tests <managed-pe> [more...]\n");
        return 2;
    }
    TestState t;
    for (int i = 1; i < argc; i++) {
        t.path = argv[i];
        testImage(t);
    }
    if (t.failures) {
        std::printf("CLR_TESTS_FAILED failures=%d\n", t.failures);
        return 1;
    }
    std::printf("CLR_TESTS_OK failures=0\n");
    return 0;
}
