using System;

// ECMA-335 III.3.52: localloc hands out a zeroed, aligned block from the local
// dynamic memory pool. A write-and-read-back through the returned pointer is
// the only way to see the allocation really happened.
static unsafe class Program
{
    static int Sum()
    {
        byte* p = stackalloc byte[16];
        for (int i = 0; i < 16; i++) p[i] = (byte)(i * 3);
        int sum = 0;
        for (int i = 0; i < 16; i++) sum += p[i];
        return sum;
    }

    static int Nested()
    {
        int* a = stackalloc int[4];
        a[0] = 7;
        a[1] = 11;
        a[2] = 13;
        a[3] = 17;
        int* b = stackalloc int[2];
        b[0] = a[0] + a[3];
        b[1] = a[1] + a[2];
        return b[0] * 100 + b[1];
    }

    static int Main()
    {
        int s = Sum();
        int n = Nested();
        Console.WriteLine("localloc sum=" + s + " nested=" + n);
        bool ok = s == 360 && n == 2424;
        Console.WriteLine(ok ? "stackalloc ok" : "stackalloc FAILED");
        return ok ? 0 : 1;
    }
}
