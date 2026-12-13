using System;
using System.Reflection;

static class Program
{
    static int Main()
    {
        int a = LibA.Value();
        Assembly asm = Assembly.Load("LibB");
        Type t = asm.GetType("LibB");
        MethodInfo m = t.GetMethod("Value");
        int b = (int)m.Invoke(null, null);
        Console.WriteLine("multi " + a + " + " + b);
        return a + b == 42 ? 0 : 1;
    }
}
