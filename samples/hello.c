// Baseline: user32 MessageBox, kernel32 file drop, process exit.
#include <windows.h>

int main(void)
{
    MessageBoxA(0, "hello from the sandbox", "x64sandbox test", MB_OK);

    HANDLE h = CreateFileA("C:\\Users\\david\\Desktop\\dropped.bin",
                           GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wrote = 0;
        WriteFile(h, "payload", 7, &wrote, NULL);
        CloseHandle(h);
    }
    return 7;
}
