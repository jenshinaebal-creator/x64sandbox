using System;

static class Program
{
    static int Main()
    {
        int[] a = new int[8];
        for (int i = 0; i < a.Length; i++) a[i] = i * i;
        if (a[7] != 49) return 1;
        Array.Reverse(a);
        if (a[0] != 49) return 2;
        int[] b = new int[8];
        Array.Copy(a, b, 8);
        if (b[7] != 0) return 3;
        int sum = 0;
        foreach (int v in b) sum += v;
        if (sum != 140) return 4;
        string[] names = { "a", "b", "c" };
        if (names[2] != "c") return 5;
        int[][] jag = new int[2][];
        jag[0] = new int[] { 1, 2 };
        if (jag[0][1] != 2) return 6;
        char[] chars = "abc".ToCharArray();
        if (chars[1] != 'b') return 7;
        Console.WriteLine("arrays ok");
        return 0;
    }
}
