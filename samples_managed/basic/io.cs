using System;
using System.IO;

static class Program
{
    static int Main()
    {
        string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "ManagedFixture");
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "test.txt");
        File.WriteAllText(path, "hello io");
        if (!File.Exists(path)) return 1;
        if (File.ReadAllText(path) != "hello io") return 2;
        File.AppendAllText(path, "!");
        if (File.ReadAllText(path) != "hello io!") return 3;
        string[] files = Directory.GetFiles(dir, "*.txt");
        if (files.Length != 1) return 4;
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var buf = new byte[9];
            int n = fs.Read(buf, 0, buf.Length);
            if (n != 9) return 5;
            if (buf[0] != (byte)'h') return 6;
        }
        var ms = new MemoryStream();
        ms.WriteByte(65);
        ms.WriteByte(66);
        if (ms.ToArray().Length != 2) return 7;
        File.Delete(path);
        Console.WriteLine("io ok");
        return 0;
    }
}
