// Formatting through the C runtime (sprintf / snprintf wrappers).
#include <windows.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    char buf[256];
    sprintf(buf, "abc %s %d %x %c", "def", 42, 255, 'Z');
    MessageBoxA(0, buf, "fmt test", 0);

    int n = snprintf(buf, sizeof(buf), "float %.2f int %d", 3.14159, 77);
    MessageBoxA(0, buf, "snprintf test", 0);
    return n;
}
