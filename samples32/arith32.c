// 32-bit arithmetic, cdecl formatting, heap and a dropped file.
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

int main(void)
{
    int sum = 0;
    for (int i = 1; i <= 5; i++) sum += i;

    char* heap = (char*)malloc(128);
    sprintf(heap, "sum=%d", sum);

    HANDLE h = CreateFileA("C:\\Users\\david\\Desktop\\arith32.txt",
                           GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wrote = 0;
        WriteFile(h, heap, (DWORD)strlen(heap), &wrote, NULL);
        CloseHandle(h);
    }
    free(heap);
    return sum;
}
