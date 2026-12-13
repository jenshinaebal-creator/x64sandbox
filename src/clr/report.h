#pragma once

#include "clr/metadata.h"

#include <string>

namespace emu::clr {

// Human-readable Phase 0 inventory used by the Console and mdreport.
std::string managedReportText(const Metadata& md, bool includeIl);
// Machine-readable form for tests and state JSON. Field values are derived
// directly from the metadata tables.
std::string managedReportJson(const Metadata& md, bool includeIl);

struct EntryPointInfo {
    bool hasEntry = false;
    u32 token = 0;
    u32 typeRow = 0;
    u32 methodRow = 0;
    std::string typeName;
    std::string methodName;
};

EntryPointInfo findEntryPoint(const Metadata& md);

} // namespace emu::clr
