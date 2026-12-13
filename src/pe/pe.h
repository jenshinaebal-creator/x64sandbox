#pragma once

#include "common/memory.h"

#include <functional>
#include <string>
#include <vector>

namespace emu {

struct PeSection {
    std::string name;
    u32 rva = 0;
    u32 virtualSize = 0;
    u32 rawSize = 0;
    u32 rawPtr = 0;
    u32 characteristics = 0;
};

struct PeImport {
    std::string module;
    std::string name;   // empty when imported by ordinal
    u16 ordinal = 0;
    u32 iatRva = 0;
};

struct PeExport {
    std::string name;
    u32 ordinal = 0;
    u32 rva = 0;
    bool forwarded = false;
    std::string forward;
};

struct PeImage {
    std::string path;
    std::vector<u8> data;
    bool is64 = true;
    u16 machine = 0;
    u32 timestamp = 0;
    u64 preferredBase = 0;
    u64 imageBase = 0;
    u32 entryPointRva = 0;
    u32 sizeOfImage = 0;
    u32 sizeOfHeaders = 0;
    u16 subsystem = 0;
    u16 dllCharacteristics = 0;
    u32 checksum = 0;
    bool hasRelocations = false;
    bool isDll = false;
    u32 relocRva = 0;
    u32 relocSize = 0;
    u64 stackReserve = 0;
    u64 stackCommit = 0;

    std::vector<PeSection> sections;
    std::vector<PeImport> imports;
    std::vector<PeExport> exports;
    std::vector<u64> tlsCallbacks;
    u32 tlsDirectoryRva = 0;
    bool hasClr = false;
    u32 clrFlags = 0;
    u32 clrEntryToken = 0;
    u32 metadataRva = 0;
    u32 metadataSize = 0;
    std::string clrVersion;
    u64 tlsRawStart = 0;
    u64 tlsRawEnd = 0;
    u64 tlsIndexVa = 0;
    u32 tlsZeroFill = 0;

    const PeSection* sectionForRva(u32 rva) const;
    bool rvaToOffset(u32 rva, u32& offset) const;
};

class PeLoader {
public:
    using ImportResolver = std::function<u64(const std::string& module,
                                             const std::string& name,
                                             u16 ordinal)>;

    static bool parseFile(const std::string& path, PeImage& out, std::string& err);
    static bool parseBuffer(std::vector<u8> data, const std::string& name,
                            PeImage& out, std::string& err);

    // Maps the image, applies relocations, writes import stubs and collects TLS
    // callbacks. The resolver returns a guest address for each imported symbol.
    static bool mapImage(Memory& mem, PeImage& img, const ImportResolver& resolver,
                         std::string& err);

    static const PeExport* findExport(const PeImage& img, const std::string& name, u16 ordinal);
};

} // namespace emu
