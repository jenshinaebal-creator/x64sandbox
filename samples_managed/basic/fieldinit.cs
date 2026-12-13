using System;

static class Program
{
    static int Main()
    {
        int[] values = { 1, 2, 3, 4, 5, 6, 7, 8 };
        int sum = 0;
        foreach (int v in values) sum += v;
        if (sum != 36) return 1;
        int[] copy = (int[])values.Clone();
        if (copy[7] != 8) return 2;
        Console.WriteLine("fieldinit ok");
        return 0;
    }
}
