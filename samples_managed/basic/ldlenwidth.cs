using System;
using System.Collections.Generic;

// ECMA-335 III.3.46: ldlen pushes the array length. The pushed value must stay
// correct when it feeds a 64-bit computation, and it must not pick up high bits
// from the reference or the array header.
static class Program
{
    static int Main()
    {
        int[] a = new int[5];
        List<byte> l = new List<byte>();
        for (int i = 0; i < 9; i++) l.Add(0);

        int[] big = new int[0x12345];
        ulong fromArray = (ulong)a.Length;
        ulong shifted = ((ulong)a.Length + 1) * 0x100000001UL;
        ulong fromBig = (ulong)big.Length;
        int sum = 0;
        for (int i = 0; i < a.Length; i++) sum += i;

        Console.WriteLine("ldlen a=" + fromArray + " big=" + fromBig + " shifted=" + shifted +
                          " sum=" + sum + " list=" + l.Count);
        bool ok = fromArray == 5 && fromBig == 0x12345 && sum == 10 && l.Count == 9;
        Console.WriteLine(ok ? "ldlen ok" : "ldlen FAILED");
        return ok ? 0 : 1;
    }
}
