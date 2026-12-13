using System;

static class Program
{
    static int Thrower(int x)
    {
        if (x > 0) throw new InvalidOperationException("boom");
        return 1;
    }

    static int Main()
    {
        int r = 0;
        bool fin = false;
        try
        {
            Thrower(1);
            r = 1;
        }
        catch (InvalidOperationException e)
        {
            r = e.Message == "boom" ? 2 : 3;
        }
        finally
        {
            fin = true;
        }
        if (r != 2 || !fin) return 1;
        try { throw new ArgumentException("bad"); }
        catch (Exception e) { if (e.Message != "bad") return 2; }
        fin = true;
        try
        {
            try { throw new Exception("inner"); }
            finally { fin = false; }
        }
        catch (Exception)
        {
            if (fin) return 3;
        }
        Console.WriteLine("exceptions ok");
        return 0;
    }
}
