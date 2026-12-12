// 32-bit guest thread creation and a blocking wait.
#include <windows.h>
#include <stdio.h>

static DWORD WINAPI worker(LPVOID p)
{
    Sleep(10);
    *(int*)p = 42;
    return 0;
}

int main(void)
{
    int x = 0;
    HANDLE t = CreateThread(0, 0, worker, &x, 0, 0);
    WaitForSingleObject(t, INFINITE);

    char b[64];
    sprintf(b, "x=%d", x);
    MessageBoxA(0, b, "threads32", 0);
    return x;
}
