using System;
using System.Collections.Generic;

static class Program
{
    static int Main()
    {
        var list = new List<int>();
        for (int i = 0; i < 5; i++) list.Add(i * 2);
        if (list.Count != 5 || list[3] != 6) return 1;
        int sum = 0;
        foreach (int v in list) sum += v;
        if (sum != 20) return 2;
        list.Remove(4);
        if (list.Count != 4 || list.Contains(4)) return 3;
        var dict = new Dictionary<string, int>();
        dict["a"] = 1;
        dict["b"] = 2;
        if (dict["a"] != 1 || dict.Count != 2 || !dict.ContainsKey("b")) return 4;
        int total = 0;
        foreach (var kv in dict) total += kv.Value;
        if (total != 3) return 5;
        if (!dict.TryGetValue("a", out int got) || got != 1) return 6;
        Console.WriteLine("generics ok");
        return 0;
    }
}
