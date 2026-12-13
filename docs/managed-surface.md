# Managed .NET runtime — supported surface

This document is the Phase 0 inventory of the target assembly and the contract
for the CLR subset implemented in `src/clr/`. It is generated from the sample's
own metadata and updated by hand as the surface grows.

## Target identity

| field | value |
|---|---|
| path | `f6f86ec6bb1e8934a650efcbdb6402f9f7746a3f2f4ca462c9ad23fc31a7df0c.exe` |
| assembly | `CacheSyncSvc` v10.0.26100.1742 |
| module | `CacheSyncSvc.exe` |
| runtime | BSJB `v4.0.30319`, ILONLY (`clrFlags=0x1`) |
| entry token | `0x06000017` — `CacheSyncHost::Main(string[])` |
| type definitions | 2 (`<Module>`, `.CacheSyncHost`) |
| methods / fields | 61 / 22 |
| TypeRefs / MemberRefs | 70 / 154 |
| TypeSpecs | 7 |
| P/Invoke declarations | 10 (all `winhttp.dll`) |
| exception handlers | 61 |
| assembly references | `mscorlib` 4.0.0.0, `System` 4.0.0.0 |

Run it:

```bash
./build/x64sandbox --headless \
  /home/pidaras/Projects/random/malware/f6f86ec6bb1e8934a650efcbdb6402f9f7746a3f2f4ca462c9ad23fc31a7df0c.exe
./build/x64sandbox --headless <sample> --managed-report
./build/x64sandbox --headless <sample> --managed-json
```

The sample exits with the managed `Main` result (`10` in the offline sandbox),
not `STATUS_UNSUCCESSFUL`. Every runtime call and every Win32 shim is visible in
the Console and the API Calls tab/log.

## TypeRefs by assembly (target)

`mscorlib`:

```
System.Object, System.String, System.Exception, System.Type, System.Int32,
System.Int64, System.UInt32, System.Boolean, System.Char, System.Byte,
System.IntPtr, System.Math, System.Array, System.Convert, System.DateTime,
System.Guid, System.Text.Encoding, System.Text.StringBuilder,
System.Collections.Generic.List`1, System.Collections.Generic.Dictionary`2,
System.Collections.Generic.KeyValuePair`2, System.Globalization.CultureInfo,
System.Threading.Thread, System.Threading.Mutex, System.Threading.WaitHandle,
System.Threading.AbandonedMutexException, System.AppDomain,
System.ResolveEventHandler, System.ResolveEventArgs, System.IDisposable,
System.Reflection.Assembly, System.Reflection.AssemblyName,
System.Reflection.MemberInfo, System.Reflection.MethodBase,
System.Reflection.MethodInfo, System.IO.FileInfo, System.IO.DirectoryInfo,
System.IO.FileSystemInfo, System.IO.File, System.IO.Directory,
System.IO.FileStream, System.IO.FileMode, System.IO.FileAccess,
System.IO.FileShare, System.IO.Stream, System.IO.MemoryStream,
System.Runtime.InteropServices.Marshal,
System.Runtime.InteropServices.OutAttribute, assembly attribute types
```

`System`:

```
System.Threading.Semaphore, System.Diagnostics.Process,
System.Diagnostics.ProcessModule, System.Diagnostics.ProcessStartInfo
```

Nested: `System.Environment/SpecialFolder`,
`System.Collections.Generic.Dictionary`2/Enumerator`.

## BCL surface implemented

The runtime matches BCL methods by assembly-agnostic namespace + type + name +
resolved parameter signature, so both `mscorlib` and
`System.Private.CoreLib`/`System.Runtime` names resolve. The target's executed
surface is implemented and exercised end to end.

### System

- `Object`: `.ctor`, `ToString`, `GetType`, `Equals`, `GetHashCode`
- primitives (`Boolean`, `Char`, all integer widths, `Single`, `Double`,
  `IntPtr`, `UIntPtr`): `ToString`, `GetHashCode`, `Equals`, `CompareTo`;
  `Int32`/`Int64`/`UInt32`/`UInt64`/`Double` `TryParse`; `Int32.Parse`
- `String`: constructors, `Length`, indexer, `Concat` (1–4 and arrays),
  `Format`, `Join`, `Substring`, `IndexOf`, `LastIndexOf`, `StartsWith`,
  `EndsWith`, `Contains`, `Replace`, `Split` (char and char[] overloads),
  `Trim`, `ToUpper(Invariant)`, `ToLower(Invariant)`, `PadLeft`, `PadRight`,
  `Equals`, `Compare`, `CompareTo`, `IsNullOrEmpty`, `IsNullOrWhiteSpace`,
  `ToCharArray`, `GetHashCode`, `op_Equality`/`op_Inequality`
- `StringBuilder`: constructors, `Length`, `Append` (string/char/bool/numbers),
  `AppendLine`, `AppendFormat`, `Insert`, `Replace`, `Clear`, `ToString`
- `Convert`: `ToInt32`, `ToUInt32`, `ToInt64`, `ToUInt64`, `ToBoolean`,
  `ToByte`, `ToString`, Base64 encode/decode
- `Math`: `Min`, `Max`, `Abs`, `Sqrt`, `Pow`, `Round`, `Floor`, `Ceiling`,
  `Sign`
- `BitConverter`: `GetBytes`, `ToInt32`, `ToUInt32`, `ToInt64`, `ToUInt16`,
  `ToDouble`, `ToString`
- `DateTime`: `Now`, `UtcNow`, `Ticks`, `ToString` (custom format),
  `AddMilliseconds`, `AddSeconds`
- `TimeSpan`: `Ticks`, `TotalMilliseconds`, `FromMilliseconds`
- `Guid`: `NewGuid`, `ToString` (`D/N/B/P`), `ToByteArray`, `byte[]` ctor
- `Random`: `Next`, `Next(int)`, `Next(int,int)`, `NextDouble`
- `Console`: `Write`/`WriteLine` (0–3 args), `ReadLine`, `Read`
- `Environment`: folder paths, environment variables, `ExpandEnvironmentVariables`,
  current directory, names, `TickCount`, `NewLine`, OS bitness, command line,
  `Exit`/`ExitCode`
- `Type`: `GetTypeFromHandle`, `GetType`, name/namespace/base/element type,
  array/value/enum/interface/class/primitive flags, `IsAssignableFrom`,
  equality, `GetMethod`
- `Array`: `Length`, `GetLength`, `GetValue`, `SetValue`, `Copy` (3/5 args),
  `Clear`, `Reverse`, `Resize<T>`, `Clone`, `CreateInstance`

### System.IO

- `File`: `Exists`, `ReadAllText`, `WriteAllText`, `AppendAllText`,
  `ReadAllBytes`, `WriteAllBytes`, `Delete`, `Copy`, `Move`, `Replace`
- `Directory`: `Exists`, `CreateDirectory`, `GetFiles`, `GetDirectories`,
  `Delete`
- `Path`: `Combine`, `GetFileName`, `GetDirectoryName`, `GetExtension`,
  `GetFileNameWithoutExtension`, `GetFullPath`, `GetTempPath`,
  `GetTempFileName`, `GetRandomFileName`, `ChangeExtension`
- `FileInfo` / `DirectoryInfo` / `FileSystemInfo`: path, name, full name,
  exists, length
- `Stream`, `FileStream`, `MemoryStream`: read/write, byte I/O, seek, length,
  position, flush, dispose, `ToArray`, `GetBuffer`

All file I/O goes through the guest virtual filesystem. No host path is
reachable through a `System.IO` call.

### System.Text

- `Encoding`: `UTF8`, `Unicode`, `ASCII`, `Default`; `GetBytes`, `GetString`
  (whole array and range overloads)

### System.Collections.Generic

- `List<T>`: `.ctor`, `Count`, `Capacity`, `Add`, `AddRange`, `Clear`,
  `Contains`, indexer, `IndexOf`, `Insert`, `Remove`, `RemoveAt`, `Sort`,
  `ToArray`, `GetEnumerator` (struct enumerator)
- `Dictionary<K,V>`: `.ctor`, `Count`, `Add`, indexer, `TryGetValue`,
  `ContainsKey`, `Remove`, `Clear`, `GetEnumerator` (struct enumerator)
- `KeyValuePair<K,V>`: `Key`, `Value`
- `List<T>/Enumerator`, `Dictionary<K,V>/Enumerator`: `MoveNext`, `Current`,
  `Dispose`

Collections store elements in guest byte arrays keyed by the object; element
types are fully substituted (`List<int>`, `Dictionary<string,int>`, nested
value types). Enumeration is insertion ordered for the dictionary so traces are
deterministic.

### System.Threading / Diagnostics / Reflection / Interop

- `Thread`: `CurrentThread`, `Sleep`, `Start` (delegate executed
  deterministically), `Join`, culture setters, `ManagedThreadId`
- `Monitor`: `Enter`, `Exit`, `TryEnter` (single-threaded guest; no host lock)
- `Mutex`, `Semaphore`, `WaitHandle`: named in-process objects, `WaitOne`,
  `Release`, `ReleaseMutex`, `OpenExisting`, `Dispose`
- `Process`: current process, main module/file name, `Start` (recorded, never
  executed on the host), id/exited/exit code/wait/kill/dispose
- `ProcessStartInfo`: file name, arguments, shell/window flags
- `Assembly`: `Load` (name or `byte[]`), `LoadFrom`, `FullName`, `Location`,
  `GetType`, `GetTypes`, `GetEntryPoint`, equality, executing/entry assembly
- `MethodBase`/`MethodInfo`/`MemberInfo`: invoke, name, equality, `ToString`
- `AppDomain`: `CurrentDomain`, `add_AssemblyResolve`
- `ResolveEventArgs`: `Name`
- `Marshal`: `GetLastWin32Error`, `AllocHGlobal`/`FreeHGlobal`,
  `PtrToStringAnsi`/`Uni`, `StringToHGlobalAnsi`/`Uni`, 32-bit read/write
- `RuntimeHelpers`: `InitializeArray` (array initializers), `RunClassConstructor`,
  `GetHashCode`
- `Interlocked`: `Increment`, `Decrement`, `Add`

Anything not in this table is **not** stubbed. A call to an unimplemented BCL
method faults with:

```
unsupported BCL method <Type>::<Method>(<signature>) token 0x0600....
  managed stack:
    at <method> IL_xxxx (token 0x0600....)
```

## P/Invoke surface (target)

| method | import | marshaling |
|---|---|---|
| `WinHttpOpen` | `winhttp.dll!WinHttpOpen` | `string` → UTF-16 buffer, flags → i32 |
| `WinHttpConnect` | `winhttp.dll!WinHttpConnect` | handle, UTF-16 host, port |
| `WinHttpOpenRequest` | `winhttp.dll!WinHttpOpenRequest` | `string[]` → pointer array of UTF-16 strings |
| `WinHttpSendRequest` | `winhttp.dll!WinHttpSendRequest` | headers string, pointer/int pass-through |
| `WinHttpReceiveResponse` | `winhttp.dll!WinHttpReceiveResponse` | pass-through |
| `WinHttpReadData` | `winhttp.dll!WinHttpReadData` | `byte[]` data pointer, `ref int` read |
| `WinHttpSetTimeouts` | `winhttp.dll!WinHttpSetTimeouts` | integers |
| `WinHttpSetOption` | `winhttp.dll!WinHttpSetOption` | `ref int` buffer |
| `WinHttpQueryHeaders` | `winhttp.dll!WinHttpQueryHeaders` | `byte[]` + two `ref int` |
| `WinHttpCloseHandle` | `winhttp.dll!WinHttpCloseHandle` | handle |

Calls are dispatched through the existing `ApiRegistry`, so they appear in the
API Calls tab exactly like native imports. Charset flags, `SetLastError` and
unsupported imports are honored; an unknown import faults with its managed
method token and native name.

## IL inventory

All 51 methods with bodies decode end to end. Opcode histogram (top 25):

```
ldloc.s 746, call 462, ldstr 332, stloc.s 329, ldc.i4.0 247, callvirt 217,
stelem.ref 180, ldc.i4.1 165, ldarg.0 158, add 139, brfalse.s 136,
ldc.i4.s 134, ldloc.0 117, ret 116, leave.s 115, ldloc.2 112, ldloc.1 109,
br.s 100, box 95, brtrue.s 75, ldelem.u1 73, ldnull 72, conv.i4 62,
ldlen 62, ldloca.s 60
```

The interpreter implements the primary opcode set (all integer/float
arithmetic, conversions including checked forms, branches/switch, arrays,
fields, calls, boxing, object model, `ldtoken`, `sizeof`, `initobj`,
`cpobj`/`ldobj`/`stobj`, `cpblk`/`initblk`, prefixes). Unsupported
instructions fault with the opcode, method token and IL offset; they never
silently return zero.

## Runtime architecture

```
Machine::load
  └─ CLR header present → clr::Runtime
       ├─ Metadata (this component; streams, tables, heaps, signatures, EH)
       ├─ Runtime type system (TypeDef/Ref/Spec, generics, arrays, delegates,
       │  enum/value types, interfaces, static storage, layout)
       ├─ Managed heap in guest pages (bump allocator, 64 MiB cap)
       ├─ Frame stack arena in guest pages (8 MiB, 512-frame cap)
       ├─ IL interpreter (explicit frames, instruction budget, stop support)
       ├─ BCL shim registry (namespace + signature keyed)
       ├─ P/Invoke marshaller → existing Win32 ApiRegistry
       └─ Assembly loader (main image, sibling DLLs, guest VFS, Assembly.Load/
          LoadFrom, AssemblyResolve handlers)
```

Determinism and bounds:

- `X64SANDBOX_MANAGED_HEAP_MB` (default 64, max 2048)
- `X64SANDBOX_MANAGED_STACK_MB` (default 8, max 256)
- `X64SANDBOX_MANAGED_STACK_FRAMES` (default 512)
- Every allocation is capped; every array index, field and indirect access is
  bounds checked; null dereferences become managed `NullReferenceException`s.
- No host filesystem/network/process access is exposed to IL. `System.IO` uses
  the guest VFS, `Console` writes through the Console tab, `Process.Start` is
  recorded, `Thread.Sleep` advances virtual time.

## Separate managed binaries

`Assembly.Load(string)` and `Assembly.LoadFrom(string)` support additional
managed assemblies:

1. already loaded assemblies;
2. sibling `.dll`/`.exe` files beside the sample (CLR-header checked, size
   capped, only used to load metadata);
3. guest VFS probing (`C:\Users\david\Desktop`, `C:\sandbox`, current dir);
4. `AppDomain.AssemblyResolve` handlers (the target's own resolver path);
5. `Assembly.Load(byte[])` parses a managed PE from a managed byte array.

The `multi` fixture proves a static DLL reference, an explicit
`Assembly.Load("LibB")`, `GetType`/`GetMethod` reflection and
`MethodBase.Invoke` all resolve and run. `loadbytes` loads a second assembly
from an in-memory `byte[]` through `Assembly.Load(byte[])` and invokes its
entry surface through reflection. Additional fixtures cover
user-defined generic classes, interface dispatch, exception filters, enums and
`RuntimeHelpers.InitializeArray` array initializers.

## Limits — honest list

- No GC. The heap is a bounded bump allocator; allocation-heavy long runs fail
  with a managed `OutOfMemoryException` instead of growing the host.
- No `calli`, `localloc`, `arglist`, `refany*`, or `jmp`; each faults loudly.
- No generic method inference without a MethodSpec; no multidimensional array
  runtime (`Array.CreateInstance` with rank > 1 is not implemented).
- No host crypto, networking or `System.Linq`; those calls fault with the
  method token rather than pretending.
- Managed threads execute synchronously and deterministically; there is no
  preemptive managed scheduler.
- BCL shims cover the inventory above, not all of .NET. Unsupported members
  stop with a precise diagnostic; they are never zero-filled.
