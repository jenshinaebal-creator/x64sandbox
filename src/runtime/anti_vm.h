#pragma once

#include "common/types.h"

namespace emu {

struct HostProfile;

// Presents a consistent Coffee-Lake class CPU and hides any hypervisor
// signature. Leaves 0x40000000..0x400000FF return zero, which is what a
// bare-metal machine reports for the hypervisor namespace.
void cpuid_spoof(const HostProfile& profile, u32 leaf, u32 sub,
                 u32& eax, u32& ebx, u32& ecx, u32& edx);

} // namespace emu
