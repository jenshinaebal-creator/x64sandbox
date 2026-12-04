// C++ STL, registry, virtual time, formatted strings and a file write.
#include <windows.h>
#include <string>
#include <vector>
#include <cstdio>
#include <cstdint>

int main()
{
    std::string s = "hello ";
    for (int i = 0; i < 5; i++) s += std::to_string(i);

    std::vector<int> v{1, 2, 3, 4, 5};
    int sum = 0;
    for (auto x : v) sum += x;

    DWORD t0 = GetTickCount();
    Sleep(25);
    DWORD t1 = GetTickCount();

    uint64_t q = 0;
    QueryPerformanceCounter((LARGE_INTEGER*)&q);

    char buf[256];
    sprintf(buf, "%s sum=%d dt=%lu q=%llu",
            s.c_str(), sum, t1 - t0, (unsigned long long)q);

    HANDLE h = CreateFileA("C:\\Users\\david\\Desktop\\log.txt",
                           GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    DWORD w = 0;
    WriteFile(h, buf, (DWORD)strlen(buf), &w, 0);
    CloseHandle(h);

    HKEY k = NULL;
    char prod[256] = "?";
    DWORD cb = sizeof(prod), type = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                      0, KEY_READ, &k) == ERROR_SUCCESS) {
        RegQueryValueExA(k, "ProductName", 0, &type, (BYTE*)prod, &cb);
        RegCloseKey(k);
    }

    MessageBoxA(0, buf, prod, 0);
    return sum;
}
