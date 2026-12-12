// 32-bit baseline: MessageBox, kernel32 file drop, process exit.
#include <windows.h>

int main(void)
{
    MessageBoxA(0, "hello from the 32-bit sandbox", "x64sandbox x86 test", MB_OK);

    HANDLE h = CreateFileA("C:\\Users\\david\\Desktop\\dropped32.bin",
                           GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wrote = 0;
        WriteFile(h, "payload32", 9, &wrote, NULL);
        CloseHandle(h);
    }
    return 7;
}
