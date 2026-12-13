using System;
using System.Collections.Generic;

class Box<T>
{
    public T Value;
    public Box(T value) { Value = value; }
    public T Get() { return Value; }
}

static class Program
{
    static int Main()
    {
        var b = new Box<int>(7);
        if (b.Get() != 7 || b.Value != 7) return 1;
        var s = new Box<string>("x");
        if (s.Get() != "x") return 2;
        Box<int>[] arr = new Box<int>[1];
        arr[0] = b;
        if (arr[0].Value != 7) return 3;
        var list = new List<Box<int>>();
        list.Add(b);
        if (list[0].Get() != 7) return 4;
        Console.WriteLine("usergenerics ok");
        return 0;
    }
}
