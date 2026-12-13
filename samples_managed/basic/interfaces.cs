using System;

interface IShape
{
    int Area();
}

class Square : IShape
{
    private int side;
    public Square(int side) { this.side = side; }
    public int Area() { return side * side; }
}

class Rect : IShape
{
    private int w;
    private int h;
    public Rect(int w, int h) { this.w = w; this.h = h; }
    public int Area() { return w * h; }
}

static class Program
{
    static int Main()
    {
        IShape a = new Square(3);
        if (a.Area() != 9) return 1;
        IShape b = new Rect(2, 4);
        if (b.Area() != 8) return 2;
        object o = a;
        if (!(o is IShape)) return 3;
        var cast = (IShape)o;
        if (cast.Area() != 9) return 4;
        Console.WriteLine("interfaces ok");
        return 0;
    }
}
