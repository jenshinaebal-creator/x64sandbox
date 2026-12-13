using System;

static class Program
{
    static bool Never() { return false; }

    static int Main()
    {
        int hits = 0;
        try { throw new Exception("boom"); }
        catch (Exception e) when (e.Message == "boom") { hits += 1; }
        if (hits != 1) return 1;
        try { throw new Exception("other"); }
        catch (Exception e) when (e.Message == "boom") { hits += 100; }
        catch (Exception e) when (e.Message == "other") { hits += 2; }
        if (hits != 3) return 2;
        try { throw new InvalidOperationException("x"); }
        catch (Exception) when (Never()) { return 3; }
        catch (InvalidOperationException) { hits += 4; }
        if (hits != 7) return 4;
        Console.WriteLine("filters ok");
        return 0;
    }
}
