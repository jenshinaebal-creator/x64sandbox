using System;
using System.Text;

static class Program
{
    static int Main()
    {
        string s = "Hello, World";
        if (s.Length != 12) return 1;
        if (s.Substring(7) != "World") return 2;
        if (s.IndexOf(',') != 5) return 3;
        if (!s.StartsWith("Hello")) return 4;
        if (!s.EndsWith("World")) return 5;
        if (s.Replace("World", "Cache") != "Hello, Cache") return 6;
        if (s.ToUpperInvariant() != "HELLO, WORLD") return 7;
        if (s.Split(',')[1].Trim() != "World") return 8;
        var sb = new StringBuilder();
        sb.Append("a").Append(1).Append(true);
        if (sb.ToString() != "a1True") return 9;
        if (String.Format("{0}:{1}", "x", 42) != "x:42") return 10;
        if (String.Concat("a", "b", 1) != "ab1") return 11;
        if (String.IsNullOrEmpty("x") || !String.IsNullOrEmpty("")) return 12;
        if (int.TryParse("123", out int parsed) == false || parsed != 123) return 13;
        if (long.TryParse("9876543210", out long big) == false || big != 9876543210L) return 14;
        Console.WriteLine("strings ok");
        return 0;
    }
}
