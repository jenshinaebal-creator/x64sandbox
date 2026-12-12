// 32-bit TEB/PEB surface: fs:[0x30], image base, LDR, parameters, heap.
#include <windows.h>

int main(void)
{
    unsigned char* peb = (unsigned char*)__readfsdword(0x30);
    if (!peb) return 1;

    void* imageBase = *(void**)(peb + 0x08);
    unsigned char beingDebugged = peb[0x02];
    void* ldr = *(void**)(peb + 0x0C);
    void* params = *(void**)(peb + 0x10);
    void* heap = *(void**)(peb + 0x18);
    DWORD globalFlag = *(DWORD*)(peb + 0x68);

    if (imageBase != GetModuleHandleA(NULL)) return 2;
    if (beingDebugged) return 3;
    if (!ldr || !params || !heap) return 4;
    if (globalFlag != 0) return 5;
    return 0;
}
