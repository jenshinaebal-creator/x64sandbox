#include "runtime/anti_vm.h"
#include "common/types.h"

#include <cstring>

namespace emu {

namespace {

void put_brand(u32 index, u32& a, u32& b, u32& c, u32& d)
{
    static const char brand[48] =
        "Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz   ";
    char buf[16] = {};
    std::memcpy(buf, brand + index * 16, 16);
    std::memcpy(&a, buf + 0, 4);
    std::memcpy(&b, buf + 4, 4);
    std::memcpy(&c, buf + 8, 4);
    std::memcpy(&d, buf + 12, 4);
}

} // namespace

void cpuid_spoof(const HostProfile& p, u32 leaf, u32 sub,
                 u32& eax, u32& ebx, u32& ecx, u32& edx)
{
    eax = ebx = ecx = edx = 0;

    if (leaf >= 0x40000000 && leaf <= 0x400000FF) {
        // No hypervisor present: all zeroes, including the disclosure leaves.
        return;
    }

    switch (leaf) {
    case 0x00000000:
        eax = 0x00000016;
        ebx = 0x756E6547; // Genu
        ecx = 0x6C65746E; // ntel
        edx = 0x49656E69; // ineI
        break;
    case 0x00000001:
        eax = 0x000906ED;              // Coffee Lake-S, family 6
        ebx = 0x00080800;              // brand 0, CLFLUSH 64B, 8 logical CPUs
        ecx = 0x7FFAF3DFu;             // no VMX, no hypervisor-present bit
        edx = 0x178BFBFFu;             // FPU/SSE/SSE2/HTT etc.
        break;
    case 0x00000007:
        if (sub == 0) {
            eax = 0x00000000;
            ebx = 0x009C67A8;          // BMI1/2, AVX2, SMEP, ERMS, INVPCID
            ecx = 0x00000000;          // no AVX512
            edx = 0xBC000400;          // MD_CLEAR, IBRS/STIBP/SSBD
        }
        break;
    case 0x0000000B:
    case 0x0000001F:
        if (sub == 0) {
            eax = 1; ebx = (u32)p.processorCount; ecx = 0x00000100; edx = 0;
        } else if (sub == 1) {
            eax = 2; ebx = (u32)p.processorCount; ecx = 0x00000201; edx = 0;
        }
        break;
    case 0x0000000D:
        if (sub == 0) {
            eax = 0x00000207;          // x87, SSE, AVX state
            ebx = 0x00000240;
            ecx = 0x00000340;
            edx = 0;
        } else if (sub == 2) {
            eax = 0x00000100;
            ebx = 0x00000240;
            ecx = 0x00000000;
            edx = 0;
        }
        break;
    case 0x00000015:
        eax = 2;
        ebx = (p.cpuMhz * 2) / 24;     // 24 MHz crystal, 3.6 GHz TSC
        ecx = 0;
        edx = 0;
        break;
    case 0x00000016:
        eax = p.cpuMhz;
        ebx = p.cpuMhz + 1300;         // turbo
        ecx = 100;
        edx = 0;
        break;
    case 0x80000000:
        eax = 0x80000008;
        ebx = 0; ecx = 0; edx = 0;
        break;
    case 0x80000001:
        eax = 0;
        ebx = 0;
        ecx = 0x00000121;              // LAHF/SAHF, PREFETCHW
        edx = 0x2C100800;              // NX, RDTSCP, long mode, 1GB pages
        break;
    case 0x80000002: put_brand(0, eax, ebx, ecx, edx); break;
    case 0x80000003: put_brand(1, eax, ebx, ecx, edx); break;
    case 0x80000004: put_brand(2, eax, ebx, ecx, edx); break;
    case 0x80000007:
        edx = 0x00000100;              // invariant TSC
        break;
    case 0x80000008:
        eax = 0x00003027;              // 39-bit phys, 48-bit virtual
        ebx = 0;
        break;
    default:
        break;
    }
}

} // namespace emu
