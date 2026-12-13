using System;

enum Color
{
    Red = 1,
    Green = 2,
    Blue = 7
}

static class Program
{
    static int Main()
    {
        Color c = Color.Green;
        if ((int)c != 2) return 1;
        if (c == Color.Red) return 2;
        object boxed = c;
        if ((int)boxed != 2) return 3;
        Color[] colors = new Color[3];
        colors[1] = Color.Blue;
        if ((int)colors[1] != 7) return 4;
        int sum = 0;
        foreach (Color v in colors) sum += (int)v;
        if (sum != 7) return 5;
        Console.WriteLine("enums ok");
        return 0;
    }
}
