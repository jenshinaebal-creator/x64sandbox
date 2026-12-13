// Independent metadata oracle for check-managed-metadata.sh. This is dev
// tooling: it uses System.Reflection.Metadata only to cross-check the C++
// reader, never to execute guest IL.
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text.Json;

if (args.Length < 1)
{
    Console.Error.WriteLine("usage: mdinspect <managed-pe>");
    return 2;
}
using var fs = File.OpenRead(args[0]);
using var pe = new PEReader(fs);
if (!pe.HasMetadata)
{
    Console.Error.WriteLine("not a managed image");
    return 1;
}
var md = pe.GetMetadataReader();
var asm = md.GetAssemblyDefinition();
var counts = new Dictionary<string, int>
{
    ["typedef"] = md.TypeDefinitions.Count,
    ["typeref"] = md.TypeReferences.Count,
    ["method"] = md.MethodDefinitions.Count,
    ["field"] = md.FieldDefinitions.Count,
    ["memberref"] = md.MemberReferences.Count,
    ["typespec"] = md.GetTableRowCount(TableIndex.TypeSpec),
    ["implmap"] = md.GetTableRowCount(TableIndex.ImplMap),
    ["assemblyref"] = md.AssemblyReferences.Count,
    ["standalonesig"] = md.GetTableRowCount(TableIndex.StandAloneSig),
};
var cor = pe.PEHeaders.CorHeader;
var result = new Dictionary<string, object>
{
    ["assembly"] = md.GetString(asm.Name),
    ["entry"] = cor?.EntryPointTokenOrRelativeVirtualAddress ?? 0,
    ["counts"] = counts,
};
Console.WriteLine(JsonSerializer.Serialize(result));
return 0;
