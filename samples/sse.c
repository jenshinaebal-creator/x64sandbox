// SSE / x87 arithmetic and formatted floating-point output.
#include <windows.h>
#include <stdio.h>

struct Vec3 {
    float x, y, z, pad;
};

int main(void)
{
    volatile float a[8] = {1.5f, 2.5f, 3.5f, 4.5f, 5.5f, 6.5f, 7.5f, 8.5f};
    volatile float b[8] = {0.5f, 1.5f, 2.5f, 3.5f, 4.5f, 5.5f, 6.5f, 7.5f};

    float s = 0;
    for (int i = 0; i < 8; i++) s += a[i] * b[i];

    double d = 0;
    for (int i = 0; i < 8; i++) d += (double)a[i] + (double)b[i];

    struct Vec3 v = {1.0f, 2.0f, 3.0f, 0};
    float t = v.x + v.y + v.z;

    char buf[128];
    sprintf(buf, "dot=%.2f sum=%.2f v=%.1f", s, d, t);
    MessageBoxA(0, buf, "sse test", 0);
    return (int)s;
}
