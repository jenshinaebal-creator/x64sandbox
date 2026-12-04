// Anti-VM / anti-debug self check. All checks go through normal Win32 APIs,
// CPUID/RDTSC, the PEB and the registry. The report is shown in a message box
// and is useful to see which checks the sandbox spoofs.
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <iphlpapi.h>
#include <intrin.h>
#include <stdio.h>
#include <string.h>

typedef UINT(WINAPI* PFN_GetSystemFirmwareTable)(DWORD, DWORD, PVOID, DWORD);

int main(void)
{
    char report[4096];
    int off = 0;
#define ADD(...) off += snprintf(report + off, sizeof(report) - (size_t)off, __VA_ARGS__)

    int cpu[4] = {0, 0, 0, 0};
    __cpuid(cpu, 0);
    char vendor[13];
    memcpy(vendor + 0, &cpu[1], 4);
    memcpy(vendor + 4, &cpu[3], 4);
    memcpy(vendor + 8, &cpu[2], 4);
    vendor[12] = 0;

    __cpuid(cpu, 0x40000000);
    int hvMax = cpu[0];
    __cpuid(cpu, 1);
    int hvBit = (cpu[2] >> 31) & 1;

    unsigned long long t1 = __rdtsc();
    volatile unsigned long long spin = 0;
    for (int i = 0; i < 2000; i++) spin += (unsigned)i;
    unsigned long long t2 = __rdtsc();

    unsigned char* peb = (unsigned char*)__readgsqword(0x60);
    unsigned char beingDebugged = *(unsigned char*)(peb + 0x02);
    unsigned int ntGlobalFlag = *(unsigned int*)(peb + 0xBC);
    void* processHeap = *(void**)(peb + 0x30);
    unsigned int heapFlags = processHeap ? *(unsigned int*)((unsigned char*)processHeap + 0x70) : 0;

    DWORD tick0 = GetTickCount();
    Sleep(20);
    DWORD tick1 = GetTickCount();

    BOOL remoteDebug = 1;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remoteDebug);
    int nativeDebug = IsDebuggerPresent();

    char biosVendor[128] = "<missing>";
    DWORD cb = sizeof(biosVendor), type = 0;
    HKEY hk = NULL;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "HARDWARE\\DESCRIPTION\\System\\BIOS", 0, KEY_READ, &hk) == 0) {
        RegQueryValueExA(hk, "SystemManufacturer", NULL, &type, (BYTE*)biosVendor, &cb);
        RegCloseKey(hk);
    }

    char disk[128] = "<missing>";
    cb = sizeof(disk);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "SYSTEM\\CurrentControlSet\\Services\\Disk\\Enum",
                      0, KEY_READ, &hk) == 0) {
        RegQueryValueExA(hk, "0", NULL, &type, (BYTE*)disk, &cb);
        RegCloseKey(hk);
    }

    char comp[128] = "";
    DWORD compSize = sizeof(comp);
    GetComputerNameA(comp, &compSize);

    char mac[32] = "<none>";
    IP_ADAPTER_INFO ai;
    ULONG aiSize = sizeof(ai);
    if (GetAdaptersInfo(&ai, &aiSize) == 0 && ai.AddressLength >= 6) {
        snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
                 ai.Address[0], ai.Address[1], ai.Address[2],
                 ai.Address[3], ai.Address[4], ai.Address[5]);
    }

    DWORD smbSize = 0;
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PFN_GetSystemFirmwareTable fw =
        (PFN_GetSystemFirmwareTable)GetProcAddress(k32, "GetSystemFirmwareTable");
    if (fw) smbSize = fw(0x52534D42 /* RSMB */, 0, NULL, 0);

    ADD("CPU vendor: %s\n", vendor);
    ADD("Hypervisor bit: %d   max 0x40000000 leaf: 0x%X\n", hvBit, hvMax);
    ADD("RDTSC delta over 2000 iterations: %llu cycles\n", t2 - t1);
    ADD("PEB: %p  BeingDebugged=%u  NtGlobalFlag=0x%X\n",
        peb, (unsigned)beingDebugged, ntGlobalFlag);
    ADD("Process heap flags: 0x%X\n", heapFlags);
    ADD("IsDebuggerPresent=%d  CheckRemoteDebuggerPresent=%d (flag=%d)\n",
        nativeDebug, remoteDebug ? 1 : 0, remoteDebug);
    ADD("GetTickCount delta across Sleep(20): %lu ms\n", (unsigned long)(tick1 - tick0));
    ADD("BIOS SystemManufacturer: %s\n", biosVendor);
    ADD("Disk Enum 0: %s\n", disk);
    ADD("Computer name: %s\n", comp);
    ADD("NIC MAC: %s\n", mac);
    ADD("SMBIOS table size: %lu bytes\n", (unsigned long)smbSize);
    DWORD acpiSize = fw ? fw(0x41435049 /* ACPI */, 0x50434146 /* FACP */, NULL, 0) : 0;
    ADD("ACPI FACP table size: %lu bytes\n", (unsigned long)acpiSize);
    ADD("KUSER: build=%lu tick=%lu mult=0x%lX\n",
        (unsigned long)*(volatile unsigned*)0x7FFE0260,
        (unsigned long)*(volatile unsigned*)0x7FFE0320,
        (unsigned long)*(volatile unsigned*)0x7FFE0324);

    MessageBoxA(0, report, "x64sandbox anti-VM self check", MB_OK);
    return 0;
#undef ADD
}
