#include "clr/disasm.h"
#include "clr/report.h"

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>

int main(int argc, char** argv)
{
    std::string path;
    bool json = false;
    bool il = false;
    bool disasm = false;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--json") json = true;
        else if (a == "--il") il = true;
        else if (a == "--disasm") disasm = true;
        else if (a == "--help" || a == "-h") {
            std::printf("usage: mdreport <pe> [--json] [--il]\n");
            return 0;
        } else if (!a.empty() && a[0] == '-') {
            std::fprintf(stderr, "mdreport: unknown option %s\n", a.c_str());
            return 2;
        } else {
            path = a;
        }
    }
    if (path.empty()) {
        std::fprintf(stderr, "usage: mdreport <pe> [--json] [--il]\n");
        return 2;
    }
    emu::PeImage image;
    std::string err;
    if (!emu::PeLoader::parseFile(path, image, err)) {
        std::fprintf(stderr, "mdreport: %s\n", err.c_str());
        return 1;
    }
    emu::clr::Metadata md;
    if (!md.parse(image, err)) {
        std::fprintf(stderr, "mdreport: %s\n", err.c_str());
        return 1;
    }
    if (disasm) {
        for (emu::u32 row = 1; row <= md.rowCount(emu::clr::Table::MethodDef); row++) {
            emu::clr::MethodBodyInfo body;
            if (!md.methodBody(row, body) || !body.il) continue;
            std::printf("\nmethod %s token %08X\n", md.methodDef(row).name.c_str(),
                        emu::clr::token_of(emu::clr::Table::MethodDef, row));
            emu::u32 ip = 0;
            while (ip < body.ilSize) {
                emu::u32 len = 0;
                std::string text;
                emu::clr::disassemble(md, body.il, body.ilSize, ip, len, text);
                std::printf("  IL_%04X  %s\n", ip, text.c_str());
                if (len == 0) break;
                ip += len;
            }
        }
        return 0;
    }
    if (json) {
        std::string out = emu::clr::managedReportJson(md, il);
        std::printf("%s\n", out.c_str());
    } else {
        std::string out = emu::clr::managedReportText(md, il);
        std::printf("%s", out.c_str());
    }
    return 0;
}
