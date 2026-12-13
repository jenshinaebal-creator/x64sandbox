using System;

public struct Pair
{
    public int a;
    public int b;
}

// The Probe* bodies below are overwritten by scripts/patch-il-fixtures.py with
// hand-written IL that C# cannot emit (null cpblk/initblk/initobj/cpobj, a
// localloc the pool cannot satisfy, and a read of an uninitialised local).
// Each stub keeps enough declared locals and code size to hold the patch.
static class Program
{
    static int ProbeCpblkNullDst()
    {
        Pair p = default(Pair);
        Pair q = p;
        int a = p.a + q.b;
        int b = a * 3;
        int c = b - a;
        return a + b + c;
    }

    static int ProbeCpblkNullSrc()
    {
        Pair p = default(Pair);
        Pair q = p;
        int a = p.a + q.b;
        int b = a * 3;
        int c = b - a;
        return a + b + c;
    }

    static int ProbeCpblkZeroNull()
    {
        Pair p = default(Pair);
        Pair q = p;
        int a = p.a + q.b;
        int b = a * 3;
        int c = b - a;
        return a + b + c;
    }

    static int ProbeInitblkNullDst()
    {
        Pair p = default(Pair);
        Pair q = p;
        int a = p.a + q.b;
        int b = a * 3;
        int c = b - a;
        return a + b + c;
    }

    static int ProbeInitobjNull()
    {
        Pair p = default(Pair);
        Pair q = p;
        int a = p.a + q.b;
        int b = a * 3;
        int c = b - a;
        return a + b + c;
    }

    static int ProbeCpobjNullDst()
    {
        Pair p = default(Pair);
        Pair q = p;
        int a = p.a + q.b;
        int b = a * 3;
        int c = b - a;
        return a + b + c;
    }

    static int ProbeCpobjNullSrc()
    {
        Pair p = default(Pair);
        Pair q = p;
        int a = p.a + q.b;
        int b = a * 3;
        int c = b - a;
        return a + b + c;
    }

    // Address-taking keeps all three locals in the signature; the patched
    // body then reads them before storing anything.
    static void Touch(ref int x, ref int y, ref int z)
    {
        x = 0x11111111;
        y = 0x22222222;
        z = 0x33333333;
    }

    static int ProbeInitLocals()
    {
        int a = 0, b = 0, c = 0;
        Touch(ref a, ref b, ref c);
        return a + b + c;
    }

    static int Dirty()
    {
        int a = 0, b = 0, c = 0;
        Touch(ref a, ref b, ref c);
        return a + b + c;
    }

    static void Run(string name, Func<int> f)
    {
        try
        {
            Console.WriteLine(name + "=" + f());
        }
        catch (Exception e)
        {
            Console.WriteLine(name + " threw " + e.GetType().Name);
        }
    }

    static int Main()
    {
        Run("cpblkNullDst", ProbeCpblkNullDst);
        Run("cpblkNullSrc", ProbeCpblkNullSrc);
        Run("cpblkZeroNull", ProbeCpblkZeroNull);
        Run("initblkNullDst", ProbeInitblkNullDst);
        Run("initobjNull", ProbeInitobjNull);
        Run("cpobjNullDst", ProbeCpobjNullDst);
        Run("cpobjNullSrc", ProbeCpobjNullSrc);
        Dirty();
        Run("initLocals", ProbeInitLocals);
        return 0;
    }
}
