#include "pe/pe.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <map>

namespace emu {

namespace {

template <typename T> bool rd(const std::vector<u8>& d, size_t off, T& v)
{
    if (off + sizeof(T) > d.size()) return false;
    std::memcpy(&v, d.data() + off, sizeof(T));
    return true;
}

struct DosHeader {
    u16 e_magic;
};

struct CoffHeader {
    u16 machine;
    u16 numberOfSections;
    u32 timestamp;
    u32 pointerToSymbolTable;
    u32 numberOfSymbols;
    u16 sizeOfOptionalHeader;
    u16 characteristics;
};

struct DataDir {
    u32 virtualAddress;
    u32 size;
};

struct OptHeader32 {
    u16 magic;
    u8  majorLinkerVersion;
    u8  minorLinkerVersion;
    u32 sizeOfCode;
    u32 sizeOfInitializedData;
    u32 sizeOfUninitializedData;
    u32 addressOfEntryPoint;
    u32 baseOfCode;
    u32 baseOfData;
    u32 imageBase;
    u32 sectionAlignment;
    u32 fileAlignment;
    u16 osMajor;
    u16 osMinor;
    u16 imageMajor;
    u16 imageMinor;
    u16 subsystemMajor;
    u16 subsystemMinor;
    u32 win32VersionValue;
    u32 sizeOfImage;
    u32 sizeOfHeaders;
    u32 checksum;
    u16 subsystem;
    u16 dllCharacteristics;
    u32 sizeOfStackReserve;
    u32 sizeOfStackCommit;
    u32 sizeOfHeapReserve;
    u32 sizeOfHeapCommit;
    u32 loaderFlags;
    u32 numberOfRvaAndSizes;
    DataDir directories[16];
};

struct OptHeader64 {
    u16 magic;
    u8  majorLinkerVersion;
    u8  minorLinkerVersion;
    u32 sizeOfCode;
    u32 sizeOfInitializedData;
    u32 sizeOfUninitializedData;
    u32 addressOfEntryPoint;
    u32 baseOfCode;
    u64 imageBase;
    u32 sectionAlignment;
    u32 fileAlignment;
    u16 osMajor;
    u16 osMinor;
    u16 imageMajor;
    u16 imageMinor;
    u16 subsystemMajor;
    u16 subsystemMinor;
    u32 win32VersionValue;
    u32 sizeOfImage;
    u32 sizeOfHeaders;
    u32 checksum;
    u16 subsystem;
    u16 dllCharacteristics;
    u64 sizeOfStackReserve;
    u64 sizeOfStackCommit;
    u64 sizeOfHeapReserve;
    u64 sizeOfHeapCommit;
    u32 loaderFlags;
    u32 numberOfRvaAndSizes;
    DataDir directories[16];
};

constexpr u32 DIR_EXPORT = 0;
constexpr u32 DIR_IMPORT = 1;
constexpr u32 DIR_BASERELOC = 5;
constexpr u32 DIR_TLS = 9;
constexpr u32 DIR_CLR = 14;
constexpr u32 DIR_DELAY_IMPORT = 13;

} // namespace

const PeSection* PeImage::sectionForRva(u32 rva) const
{
    for (auto& s : sections) {
        u32 span = std::max(s.virtualSize, s.rawSize);
        if (rva >= s.rva && rva < s.rva + span) return &s;
    }
    return nullptr;
}

bool PeImage::rvaToOffset(u32 rva, u32& offset) const
{
    if (rva < sizeOfHeaders) { offset = rva; return true; }
    for (auto& s : sections) {
        u32 span = std::max(s.virtualSize, s.rawSize);
        if (rva >= s.rva && rva < s.rva + span) {
            u32 delta = rva - s.rva;
            if (delta >= s.rawSize) return false;
            offset = s.rawPtr + delta;
            return offset < data.size();
        }
    }
    return false;
}

bool PeLoader::parseFile(const std::string& path, PeImage& out, std::string& err)
{
    std::ifstream f(path, std::ios::binary);
    if (!f) { err = "cannot open file"; return false; }
    f.seekg(0, std::ios::end);
    std::streamoff sz = f.tellg();
    if (sz <= 0 || sz > (std::streamoff)(256u * 1024u * 1024u)) {
        err = "invalid file size";
        return false;
    }
    f.seekg(0, std::ios::beg);
    std::vector<u8> buf((size_t)sz);
    f.read((char*)buf.data(), sz);
    if (!f) { err = "read failed"; return false; }
    return parseBuffer(std::move(buf), path, out, err);
}

bool PeLoader::parseBuffer(std::vector<u8> data, const std::string& name,
                           PeImage& out, std::string& err)
{
    out = PeImage{};
    out.data = std::move(data);
    out.path = name;
    const auto& d = out.data;

    DosHeader dos{};
    if (!rd(d, 0, dos) || dos.e_magic != 0x5A4D) { err = "missing MZ header"; return false; }
    u32 e_lfanew = 0;
    if (!rd(d, 0x3C, e_lfanew)) { err = "truncated DOS header"; return false; }
    if (e_lfanew == 0 || e_lfanew > d.size()) { err = "bad e_lfanew"; return false; }

    u32 peSig = 0;
    if (!rd(d, e_lfanew, peSig) || peSig != 0x00004550) { err = "missing PE signature"; return false; }

    CoffHeader coff{};
    size_t coffOff = (size_t)e_lfanew + 4;
    if (!rd(d, coffOff, coff) || coff.numberOfSections == 0 || coff.numberOfSections > 96) {
        err = "bad COFF header";
        return false;
    }
    out.machine = coff.machine;
    out.timestamp = coff.timestamp;
    out.isDll = (coff.characteristics & 0x2000) != 0;

    size_t optOff = coffOff + 20;
    u16 magic = 0;
    if (!rd(d, optOff, magic)) { err = "missing optional header"; return false; }

    DataDir dirs[16] = {};
    u32 numDirs = 0;
    if (magic == 0x10B) {
        OptHeader32 opt{};
        if (!rd(d, optOff, opt)) { err = "truncated optional header"; return false; }
        out.is64 = false;
        out.preferredBase = opt.imageBase;
        out.entryPointRva = opt.addressOfEntryPoint;
        out.sizeOfImage = opt.sizeOfImage;
        out.sizeOfHeaders = opt.sizeOfHeaders;
        out.subsystem = opt.subsystem;
        out.dllCharacteristics = opt.dllCharacteristics;
        out.checksum = opt.checksum;
        out.stackReserve = opt.sizeOfStackReserve;
        out.stackCommit = opt.sizeOfStackCommit;
        numDirs = std::min<u32>(opt.numberOfRvaAndSizes, 16);
        for (u32 i = 0; i < numDirs; i++) dirs[i] = opt.directories[i];
    } else if (magic == 0x20B) {
        OptHeader64 opt{};
        if (!rd(d, optOff, opt)) { err = "truncated optional header"; return false; }
        out.is64 = true;
        out.preferredBase = opt.imageBase;
        out.entryPointRva = opt.addressOfEntryPoint;
        out.sizeOfImage = opt.sizeOfImage;
        out.sizeOfHeaders = opt.sizeOfHeaders;
        out.subsystem = opt.subsystem;
        out.dllCharacteristics = opt.dllCharacteristics;
        out.checksum = opt.checksum;
        out.stackReserve = opt.sizeOfStackReserve;
        out.stackCommit = opt.sizeOfStackCommit;
        numDirs = std::min<u32>(opt.numberOfRvaAndSizes, 16);
        for (u32 i = 0; i < numDirs; i++) dirs[i] = opt.directories[i];
    } else {
        err = "bad optional header magic";
        return false;
    }

    if (out.sizeOfImage == 0 || out.sizeOfImage > 0x40000000) {
        err = "implausible SizeOfImage";
        return false;
    }
    if (out.sizeOfHeaders > d.size()) { err = "SizeOfHeaders exceeds file"; return false; }

    size_t secOff = optOff + coff.sizeOfOptionalHeader;
    for (u16 i = 0; i < coff.numberOfSections; i++) {
        size_t o = secOff + i * 40;
        if (o + 40 > d.size()) { err = "truncated section table"; return false; }
        PeSection s;
        char nm[9] = {};
        std::memcpy(nm, d.data() + o, 8);
        s.name = nm;
        std::memcpy(&s.virtualSize, d.data() + o + 8, 4);
        std::memcpy(&s.rva, d.data() + o + 12, 4);
        std::memcpy(&s.rawSize, d.data() + o + 16, 4);
        std::memcpy(&s.rawPtr, d.data() + o + 20, 4);
        std::memcpy(&s.characteristics, d.data() + o + 36, 4);
        out.sections.push_back(s);
    }

    // Imports
    auto readRvaString = [&](u32 rva, std::string& s) -> bool {
        u32 off = 0;
        if (!out.rvaToOffset(rva, off)) return false;
        s.clear();
        for (size_t i = off; i < d.size() && s.size() < 512; i++) {
            if (d[i] == 0) return true;
            s.push_back((char)d[i]);
        }
        return false;
    };

    if (numDirs > DIR_IMPORT && dirs[DIR_IMPORT].virtualAddress) {
        u32 off = 0;
        if (out.rvaToOffset(dirs[DIR_IMPORT].virtualAddress, off)) {
            for (int i = 0; i < 512; i++) {
                size_t o = off + (size_t)i * 20;
                u32 oft = 0, ts = 0, fc = 0, nameRva = 0, ft = 0;
                if (!rd(d, o, oft) || !rd(d, o + 4, ts) || !rd(d, o + 8, fc) ||
                    !rd(d, o + 12, nameRva) || !rd(d, o + 16, ft))
                    break;
                if (nameRva == 0) break;
                std::string mod;
                if (!readRvaString(nameRva, mod)) break;
                u32 thunkRva = oft ? oft : ft;
                u32 thunkOff = 0;
                if (!out.rvaToOffset(thunkRva, thunkOff)) continue;
                const int thunkSize = out.is64 ? 8 : 4;
                for (int j = 0; j < 65536; j++) {
                    u64 val = 0;
                    if (out.is64) {
                        if (!rd(d, thunkOff + (size_t)j * thunkSize, val)) break;
                    } else {
                        u32 v32 = 0;
                        if (!rd(d, thunkOff + (size_t)j * thunkSize, v32)) break;
                        val = v32;
                    }
                    if (val == 0) break;
                    PeImport imp;
                    imp.module = mod;
                    imp.iatRva = ft + (u32)j * (u32)thunkSize;
                    const u64 ordinalFlag = out.is64 ? (1ull << 63) : 0x80000000ull;
                    if (val & ordinalFlag) {
                        imp.ordinal = (u16)(val & 0xFFFF);
                    } else {
                        u32 hintRva = (u32)(val & 0x7FFFFFFF);
                        u32 hnOff = 0;
                        if (out.rvaToOffset(hintRva, hnOff) && hnOff + 2 < d.size()) {
                            const char* p = (const char*)d.data() + hnOff + 2;
                            imp.name = std::string(p, strnlen(p, 512));
                        }
                    }
                    out.imports.push_back(std::move(imp));
                }
            }
        }
    }

    // Delay imports
    if (numDirs > DIR_DELAY_IMPORT && dirs[DIR_DELAY_IMPORT].virtualAddress) {
        u32 off = 0;
        if (out.rvaToOffset(dirs[DIR_DELAY_IMPORT].virtualAddress, off)) {
            for (int i = 0; i < 256; i++) {
                size_t o = off + (size_t)i * 32;
                u32 attrs = 0, nameRva = 0, hmod = 0, iat = 0, intRva = 0;
                if (!rd(d, o, attrs) || !rd(d, o + 4, nameRva) || !rd(d, o + 8, hmod) ||
                    !rd(d, o + 12, iat) || !rd(d, o + 16, intRva))
                    break;
                if (nameRva == 0) break;
                if (!(attrs & 1)) { /* old-style VA descriptors are not supported */ continue; }
                std::string mod;
                if (!readRvaString(nameRva, mod)) break;
                u32 thunkRva = intRva ? intRva : iat;
                u32 thunkOff = 0;
                if (!out.rvaToOffset(thunkRva, thunkOff)) continue;
                const int thunkSize = out.is64 ? 8 : 4;
                for (int j = 0; j < 65536; j++) {
                    u64 val = 0;
                    if (out.is64) {
                        if (!rd(d, thunkOff + (size_t)j * thunkSize, val)) break;
                    } else {
                        u32 v32 = 0;
                        if (!rd(d, thunkOff + (size_t)j * thunkSize, v32)) break;
                        val = v32;
                    }
                    if (val == 0) break;
                    PeImport imp;
                    imp.module = mod;
                    imp.iatRva = iat + (u32)j * (u32)thunkSize;
                    const u64 ordinalFlag = out.is64 ? (1ull << 63) : 0x80000000ull;
                    if (val & ordinalFlag) {
                        imp.ordinal = (u16)(val & 0xFFFF);
                    } else {
                        u32 hintRva = (u32)(val & 0x7FFFFFFF);
                        u32 hnOff = 0;
                        if (out.rvaToOffset(hintRva, hnOff) && hnOff + 2 < d.size()) {
                            const char* p = (const char*)d.data() + hnOff + 2;
                            imp.name = std::string(p, strnlen(p, 512));
                        }
                    }
                    out.imports.push_back(std::move(imp));
                }
            }
        }
    }

    // Exports
    if (numDirs > DIR_EXPORT && dirs[DIR_EXPORT].virtualAddress) {
        u32 off = 0;
        if (out.rvaToOffset(dirs[DIR_EXPORT].virtualAddress, off) && off + 40 <= d.size()) {
            u32 nameRva = 0, baseOrd = 0, numFuncs = 0, numNames = 0, funcsRva = 0, namesRva = 0, ordsRva = 0;
            std::memcpy(&nameRva, d.data() + off + 12, 4);
            std::memcpy(&baseOrd, d.data() + off + 16, 4);
            std::memcpy(&numFuncs, d.data() + off + 20, 4);
            std::memcpy(&numNames, d.data() + off + 24, 4);
            std::memcpy(&funcsRva, d.data() + off + 28, 4);
            std::memcpy(&namesRva, d.data() + off + 32, 4);
            std::memcpy(&ordsRva, d.data() + off + 36, 4);
            u32 funcsOff = 0, namesOff = 0, ordsOff = 0;
            if (numFuncs < 65536 && numNames < 65536 &&
                out.rvaToOffset(funcsRva, funcsOff) &&
                out.rvaToOffset(namesRva, namesOff) &&
                out.rvaToOffset(ordsRva, ordsOff)) {
                for (u32 i = 0; i < numNames; i++) {
                    u32 nrva = 0;
                    u16 ord = 0;
                    if (!rd(d, namesOff + (size_t)i * 4, nrva)) break;
                    if (!rd(d, ordsOff + (size_t)i * 2, ord)) break;
                    if (ord >= numFuncs) continue;
                    u32 frva = 0;
                    if (!rd(d, funcsOff + (size_t)ord * 4, frva)) continue;
                    PeExport ex;
                    ex.ordinal = (u32)(baseOrd + ord);
                    ex.rva = frva;
                    if (frva >= dirs[DIR_EXPORT].virtualAddress &&
                        frva < dirs[DIR_EXPORT].virtualAddress + dirs[DIR_EXPORT].size) {
                        ex.forwarded = true;
                        readRvaString(frva, ex.forward);
                    }
                    std::string nm;
                    if (readRvaString(nrva, nm)) ex.name = nm;
                    out.exports.push_back(std::move(ex));
                }
                for (u32 i = 0; i < numFuncs; i++) {
                    u32 frva = 0;
                    if (!rd(d, funcsOff + (size_t)i * 4, frva)) break;
                    if (frva == 0) continue;
                    bool named = false;
                    for (auto& e : out.exports)
                        if (e.ordinal == baseOrd + i && !e.name.empty()) { named = true; break; }
                    if (!named) {
                        PeExport ex;
                        ex.ordinal = baseOrd + i;
                        ex.rva = frva;
                        out.exports.push_back(std::move(ex));
                    }
                }
            }
        }
    }

    // CLR (managed .NET) header: entry token and metadata root version.
    if (numDirs > DIR_CLR && dirs[DIR_CLR].virtualAddress && dirs[DIR_CLR].size >= 0x48) {
        u32 off = 0;
        if (out.rvaToOffset(dirs[DIR_CLR].virtualAddress, off) &&
            (size_t)off + 0x48 <= d.size()) {
            u32 mdRva = 0, mdSize = 0, flags = 0, entry = 0;
            std::memcpy(&mdRva, d.data() + off + 0x08, 4);
            std::memcpy(&mdSize, d.data() + off + 0x0C, 4);
            std::memcpy(&flags, d.data() + off + 0x10, 4);
            std::memcpy(&entry, d.data() + off + 0x14, 4);
            out.hasClr = true;
            out.metadataRva = mdRva;
            out.metadataSize = mdSize;
            out.clrFlags = flags;
            out.clrEntryToken = entry;
            u32 moff = 0;
            if (mdRva && out.rvaToOffset(mdRva, moff) &&
                (size_t)moff + 16 <= d.size() &&
                std::memcmp(d.data() + moff, "BSJB", 4) == 0) {
                u32 verLen = 0;
                std::memcpy(&verLen, d.data() + moff + 12, 4);
                if (verLen && verLen < 256 && (size_t)moff + 16 + verLen <= d.size()) {
                    out.clrVersion.assign((const char*)d.data() + moff + 16, verLen);
                    while (!out.clrVersion.empty() && out.clrVersion.back() == '\0')
                        out.clrVersion.pop_back();
                }
            }
        }
    }

    // TLS directory
    if (numDirs > DIR_TLS && dirs[DIR_TLS].virtualAddress) {
        out.tlsDirectoryRva = dirs[DIR_TLS].virtualAddress;
    }

    out.hasRelocations = numDirs > DIR_BASERELOC && dirs[DIR_BASERELOC].virtualAddress != 0;
    out.relocRva = numDirs > DIR_BASERELOC ? dirs[DIR_BASERELOC].virtualAddress : 0;
    out.relocSize = numDirs > DIR_BASERELOC ? dirs[DIR_BASERELOC].size : 0;
    return true;
}

bool PeLoader::mapImage(Memory& mem, PeImage& img, const ImportResolver& resolver,
                        std::string& err)
{
    u64 base = img.preferredBase;
    bool ok = mem.alloc_at(base, img.sizeOfImage, PERM_RW);
    if (!ok) {
        const u64 hi = img.is64 ? 0x00007FF000000000ull : 0x000000007FFF0000ull;
        auto alt = mem.alloc(img.sizeOfImage, 0x0000000001000000ull, hi, PERM_RW);
        if (!alt) { err = "out of guest address space"; return false; }
        base = *alt;
    }
    if (!img.is64 && base + img.sizeOfImage > 0x100000000ull) {
        err = "32-bit image does not fit the guest address space";
        return false;
    }
    img.imageBase = base;

    // Headers
    u32 headerBytes = (u32)std::min<size_t>(img.sizeOfHeaders, img.data.size());
    if (headerBytes) mem.write(base, img.data.data(), headerBytes);
    if (img.sizeOfHeaders < img.sizeOfImage)
        mem.map(base + img.sizeOfHeaders, img.sizeOfImage - img.sizeOfHeaders, PERM_RW);
    // zero-fill remainder of headers
    if (img.sizeOfHeaders > headerBytes)
        mem.zero(base + headerBytes, img.sizeOfHeaders - headerBytes);

    for (auto& s : img.sections) {
        // Keep the whole image writable while relocations and IAT entries are
        // applied; final protections are restored below.
        u8 perm = PERM_RW;
        const u32 mapped = std::max<u32>(std::max(s.virtualSize, s.rawSize), 1u);
        mem.map(base + s.rva, mapped, perm);
        u32 copy = s.rawSize;
        copy = std::min(copy, (u32)(img.data.size() > s.rawPtr ? img.data.size() - s.rawPtr : 0));
        if (copy && s.rawPtr + copy <= img.data.size())
            mem.write(base + s.rva, img.data.data() + s.rawPtr, copy);
    }

    // Section mapping zeroes any page it touches. The PE header often shares
    // the first page with an early section, so restore it after mapping.
    if (headerBytes) mem.write(base, img.data.data(), headerBytes);

    // Base relocations
    s64 delta = (s64)base - (s64)img.preferredBase;
    if (delta != 0) {
        if (!img.hasRelocations) {
            err = "image requires relocation but has no relocation directory";
            return false;
        }
        if (img.relocRva) {
            u32 off = 0;
            if (img.rvaToOffset(img.relocRva, off)) {
                size_t pos = off;
                while (pos + 8 <= img.data.size()) {
                    u32 pageRva = 0, blockSize = 0;
                    std::memcpy(&pageRva, img.data.data() + pos, 4);
                    std::memcpy(&blockSize, img.data.data() + pos + 4, 4);
                    if (blockSize < 8 || pos + blockSize > img.data.size()) break;
                    u32 count = (blockSize - 8) / 2;
                    for (u32 i = 0; i < count; i++) {
                        u16 entry = 0;
                        std::memcpy(&entry, img.data.data() + pos + 8 + i * 2, 2);
                        u32 type = entry >> 12;
                        u32 ofs = entry & 0xFFF;
                        u64 target = base + pageRva + ofs;
                        if (type == 0) continue;
                        if (type == 10) { // DIR64
                            u64 v = 0;
                            if (!mem.read(target, v)) continue;
                            v += (u64)delta;
                            mem.write(target, v);
                        } else if (type == 3) { // HIGHLOW
                            u32 v = 0;
                            if (!mem.read(target, v)) continue;
                            v += (u32)delta;
                            mem.write(target, v);
                        } else if (type == 2) { // HIGH
                            u16 v = 0;
                            if (!mem.read(target, v)) continue;
                            v = (u16)(v + (u16)(delta >> 16));
                            mem.write(target, v);
                        } else if (type == 1) { // LOW
                            u16 v = 0;
                            if (!mem.read(target, v)) continue;
                            v = (u16)(v + (u16)delta);
                            mem.write(target, v);
                        }
                    }
                    pos += blockSize;
                }
            }
        }
    }

    // Imports
    for (auto& imp : img.imports) {
        u64 stub = resolver(imp.module, imp.name, imp.ordinal);
        if (!img.is64) {
            if (!mem.write<u32>(base + imp.iatRva, (u32)stub)) {
                err = "failed to write IAT entry";
                return false;
            }
        } else if (!mem.write(base + imp.iatRva, stub)) {
            err = "failed to write IAT entry";
            return false;
        }
    }

    // TLS directory: raw template, index cell and zero-fill length.
    if (img.tlsDirectoryRva && img.tlsDirectoryRva + (img.is64 ? 40 : 24) <= img.sizeOfImage) {
        const u64 td = base + img.tlsDirectoryRva;
        if (img.is64) {
            mem.read(td + 0x00, img.tlsRawStart);
            mem.read(td + 0x08, img.tlsRawEnd);
            mem.read(td + 0x10, img.tlsIndexVa);
            mem.read(td + 0x20, img.tlsZeroFill);
        } else {
            u32 a = 0, b = 0, c = 0, z = 0;
            mem.read(td + 0x00, a); mem.read(td + 0x04, b);
            mem.read(td + 0x08, c); mem.read(td + 0x10, z);
            img.tlsRawStart = a; img.tlsRawEnd = b; img.tlsIndexVa = c;
            img.tlsZeroFill = z;
        }
    }

    // TLS callbacks
    img.tlsCallbacks.clear();
    if (img.tlsDirectoryRva && img.tlsDirectoryRva + (img.is64 ? 24 : 12) <= img.sizeOfImage) {
        u64 cbVa = 0;
        if (img.is64) {
            mem.read(base + img.tlsDirectoryRva + 24, cbVa);
        } else {
            u32 cb32 = 0;
            if (mem.read<u32>(base + img.tlsDirectoryRva + 12, cb32)) cbVa = cb32;
        }
        if (cbVa) {
            for (int i = 0; i < 256; i++) {
                u64 cb = 0;
                if (img.is64) {
                    if (!mem.read(cbVa + (u64)i * 8, cb)) break;
                } else {
                    u32 cb32 = 0;
                    if (!mem.read<u32>(cbVa + (u64)i * 4, cb32)) break;
                    cb = cb32;
                }
                if (cb == 0) break;
                img.tlsCallbacks.push_back(cb);
            }
        }
    }

    // Restore section protections (imports/relocs touched RW pages).
    for (auto& s : img.sections) {
        u8 perm = 0;
        if (s.characteristics & 0x40000000) perm |= PERM_READ;
        if (s.characteristics & 0x80000000) perm |= PERM_WRITE;
        if (s.characteristics & 0x20000000) perm |= PERM_EXEC;
        if (!perm) perm = PERM_READ;
        mem.protect(base + s.rva, std::max<u32>(std::max(s.virtualSize, s.rawSize), 1u), perm);
    }
    if (img.sizeOfHeaders)
        mem.protect(base, img.sizeOfHeaders, PERM_READ);
    return true;
}

const PeExport* PeLoader::findExport(const PeImage& img, const std::string& name, u16 ordinal)
{
    for (auto& e : img.exports) {
        if (!name.empty() && e.name == name) return &e;
    }
    if (name.empty()) {
        for (auto& e : img.exports)
            if (e.ordinal == ordinal) return &e;
    }
    return nullptr;
}

} // namespace emu
