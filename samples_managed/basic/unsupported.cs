using System;
using System.Text.RegularExpressions;

static class Program
{
    static int Main()
    {
        bool ok = Regex.IsMatch("abc", "b");
        Console.WriteLine("regex " + ok);
        return 0;
    }
}
