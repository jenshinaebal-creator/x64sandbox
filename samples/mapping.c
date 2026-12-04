// File mapping: CreateFileMappingA + MapViewOfFile.
#include <windows.h>

int main(void)
{
    HANDLE f = CreateFileA("C:\\Users\\david\\Desktop\\map_test.bin",
                           GENERIC_READ | GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    DWORD w = 0;
    WriteFile(f, "MAPPED-CONTENT", 14, &w, 0);

    HANDLE m = CreateFileMappingA(f, 0, PAGE_READONLY, 0, 0, 0);
    char* p = (char*)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
    MessageBoxA(0, p ? p : "<null>", "mapping test", 0);

    if (p) UnmapViewOfFile(p);
    CloseHandle(m);
    CloseHandle(f);
    return 0;
}
