using System;

static class Program
{
    static int Main()
    {
        int a = 17, b = 5;
        if (a + b != 22 || a - b != 12 || a * b != 85 || a / b != 3 || a % b != 2) return 1;
        long l = 1L << 40;
        if (l / 1024 != (1L << 30)) return 2;
        double d = 1.5;
        if (Math.Abs(d * 4 - 6) > 0.0001) return 3;
        int s = 0;
        for (int i = 0; i < 100; i++) s += i;
        if (s != 4950) return 4;
        int sw = 0;
        switch (a) { case 17: sw = 1; break; default: return 5; }
        if (sw != 1) return 6;
        unchecked
        {
            uint u = (uint)(-1);
            if (u != 0xFFFFFFFF) return 7;
            byte bb = (byte)300;
            if (bb != 44) return 8;
        }
        int conv = (int)3.9;
        if (conv != 3) return 9;
        Console.WriteLine("arith ok");
        return 0;
    }
}
