using System;

// Sandbox-only regression: a localloc the local dynamic memory pool cannot
// satisfy must raise a managed exception instead of running off the mapped
// arena. Real .NET turns the same request into an uncatchable stack overflow
// that aborts the process, so this fixture has no .NET-observable result.
static unsafe class Program
{
    static int Big(int n)
    {
        byte* p = stackalloc byte[n];
        p[0] = 1;
        return p[0];
    }

    static void Try(string name, Func<int> f)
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

    static int Huge() => Big(0x40000000);
    static int Negative() => Big(-1);

    static int Main()
    {
        Try("huge", Huge);
        Try("negative", Negative);
        return 0;
    }
}
