using System;

struct Point
{
    public int X;
    public int Y;
    public Point(int x, int y) { X = x; Y = y; }
    public override string ToString() => X + "," + Y;
}

struct Wrapper
{
    public Point P;
    public int Tag;
}

static class Program
{
    static Point Make(int x)
    {
        var p = new Point();
        p.X = x;
        p.Y = x + 1;
        return p;
    }

    static int Main()
    {
        var p = Make(3);
        if (p.X != 3 || p.Y != 4) return 1;
        var w = new Wrapper();
        w.P = p;
        w.Tag = 9;
        if (w.P.Y != 4 || w.Tag != 9) return 2;
        object boxed = p;
        if (!(boxed is Point)) return 3;
        var q = (Point)boxed;
        if (q.X != 3) return 4;
        if (p.ToString() != "3,4") return 5;
        var arr = new Point[2];
        arr[1] = p;
        if (arr[1].Y != 4) return 6;
        Console.WriteLine("structs ok");
        return 0;
    }
}
