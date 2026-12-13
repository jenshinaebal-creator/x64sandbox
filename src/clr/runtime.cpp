#include "clr/runtime.h"

#include "clr/report.h"
#include "clr/text.h"
#include "pe/pe.h"
#include "runtime/machine.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace emu::clr {

namespace {

bool isBclAssemblyName(const std::string& name)
{
    const std::string n = lower_ascii(name);
    return n == "mscorlib" || n == "netstandard" || n == "system" ||
           n == "system.private.corelib" || starts_with(n, "system.") ||
           starts_with(n, "microsoft.") || starts_with(n, "mono.");
}

std::string pathBase(const std::string& path)
{
    const size_t pos = path.find_last_of("/\\");
    return pos == std::string::npos ? path : path.substr(pos + 1);
}

std::string pathDir(const std::string& path)
{
    const size_t pos = path.find_last_of("/\\");
    return pos == std::string::npos ? std::string(".") : path.substr(0, pos);
}

u32 primSize(Elem e)
{
    switch (e) {
    case Elem::Bool: case Elem::I1: case Elem::U1: return 1;
    case Elem::Char: case Elem::I2: case Elem::U2: return 2;
    case Elem::I4: case Elem::U4: case Elem::R4: return 4;
    case Elem::I8: case Elem::U8: case Elem::R8: case Elem::I: case Elem::U: return 8;
    default: return 0;
    }
}

TypeKind primKind(Elem e)
{
    switch (e) {
    case Elem::Bool: return TypeKind::Bool;
    case Elem::Char: return TypeKind::Char;
    case Elem::I1: return TypeKind::I1;
    case Elem::U1: return TypeKind::U1;
    case Elem::I2: return TypeKind::I2;
    case Elem::U2: return TypeKind::U2;
    case Elem::I4: return TypeKind::I4;
    case Elem::U4: return TypeKind::U4;
    case Elem::I8: return TypeKind::I8;
    case Elem::U8: return TypeKind::U8;
    case Elem::R4: return TypeKind::R4;
    case Elem::R8: return TypeKind::R8;
    case Elem::I: return TypeKind::IntPtr;
    case Elem::U: return TypeKind::UIntPtr;
    case Elem::String: return TypeKind::String;
    case Elem::Object: return TypeKind::Object;
    default: return TypeKind::Void;
    }
}

const char* primTypeName(Elem e)
{
    switch (e) {
    case Elem::Void: return "System.Void";
    case Elem::Bool: return "System.Boolean";
    case Elem::Char: return "System.Char";
    case Elem::I1: return "System.SByte";
    case Elem::U1: return "System.Byte";
    case Elem::I2: return "System.Int16";
    case Elem::U2: return "System.UInt16";
    case Elem::I4: return "System.Int32";
    case Elem::U4: return "System.UInt32";
    case Elem::I8: return "System.Int64";
    case Elem::U8: return "System.UInt64";
    case Elem::R4: return "System.Single";
    case Elem::R8: return "System.Double";
    case Elem::String: return "System.String";
    case Elem::Object: return "System.Object";
    case Elem::I: return "System.IntPtr";
    case Elem::U: return "System.UIntPtr";
    default: return "";
    }
}

Elem elemForName(const std::string& full)
{
    if (full == "System.Boolean") return Elem::Bool;
    if (full == "System.Char") return Elem::Char;
    if (full == "System.SByte") return Elem::I1;
    if (full == "System.Byte") return Elem::U1;
    if (full == "System.Int16") return Elem::I2;
    if (full == "System.UInt16") return Elem::U2;
    if (full == "System.Int32") return Elem::I4;
    if (full == "System.UInt32") return Elem::U4;
    if (full == "System.Int64") return Elem::I8;
    if (full == "System.UInt64") return Elem::U8;
    if (full == "System.Single") return Elem::R4;
    if (full == "System.Double") return Elem::R8;
    if (full == "System.IntPtr") return Elem::I;
    if (full == "System.UIntPtr") return Elem::U;
    if (full == "System.Void") return Elem::Void;
    return Elem::End;
}

} // namespace

std::string ClrType::displayName() const
{
    if (kind == TypeKind::Array && element) return element->displayName() + "[]";
    if (kind == TypeKind::ByRef && element) return element->displayName() + "&";
    if (kind == TypeKind::Pointer && element) return element->displayName() + "*";
    if (kind == TypeKind::GenericInst && genericDef) {
        std::string s = genericDef->displayName();
        s += "<";
        for (size_t i = 0; i < args.size(); i++) {
            if (i) s += ",";
            s += args[i] ? args[i]->displayName() : "?";
        }
        s += ">";
        return s;
    }
    if (kind == TypeKind::GenericParam) return "!" + std::to_string(genericParam);
    if (kind == TypeKind::MethodParam) return "!!" + std::to_string(genericParam);
    return fullName();
}

std::string MethodDesc::displayName() const
{
    std::string s = owner ? owner->displayName() : "?";
    s += "::";
    s += name;
    if (!sig.params.empty()) {
        s += "(";
        for (size_t i = 0; i < sig.params.size(); i++) {
            if (i) s += ",";
            if (sig.params[i].elem == Elem::Class || sig.params[i].elem == Elem::ValueType)
                s += "T";
            else
                s += elemName(sig.params[i].elem);
        }
        s += ")";
    }
    return s;
}

Runtime::Runtime(Machine& machine, const PeImage& image)
    : machine_(machine)
    , samplePath_(machine.samplePath())
    , sampleDir_(pathDir(machine.samplePath()))
{
    (void)image;
    u64 heapMb = 64;
    if (const char* e = std::getenv("X64SANDBOX_MANAGED_HEAP_MB")) {
        const long v = std::strtol(e, nullptr, 10);
        if (v > 0 && v <= 2048) heapMb = (u64)v;
    }
    heapCapacity_ = heapMb * 1024 * 1024;
    heapCursor_ = heapBase_;
    heapMapped_ = 0;
    u64 stackMb = 8;
    if (const char* e = std::getenv("X64SANDBOX_MANAGED_STACK_MB")) {
        const long v = std::strtol(e, nullptr, 10);
        if (v > 0 && v <= 256) stackMb = (u64)v;
    }
    frameCapacity_ = stackMb * 1024 * 1024;
    frameTop_ = frameBase_;
    if (const char* e = std::getenv("X64SANDBOX_MANAGED_STACK_FRAMES")) {
        const long v = std::strtol(e, nullptr, 10);
        if (v > 8 && v <= 100000) stackLimit_ = (u64)v;
    }
}

Runtime::~Runtime() = default;

ClrType* Runtime::registerType(ClrType* type)
{
    if (!type) return nullptr;
    if (type->id == 0) {
        type->id = (u32)nextTypeId_++;
        typeById_[type->id] = type;
    }
    if (!type->key.empty()) typeCache[type->key] = type;
    return type;
}

ClrType* Runtime::newType(const std::string& key)
{
    ClrType* t = new ClrType();
    t->key = key;
    return registerType(t);
}

ClrType* Runtime::primitiveType(Elem elem)
{
    const std::string name = primTypeName(elem);
    if (name.empty()) return nullptr;
    auto it = typeCache.find("prim:" + name);
    if (it != typeCache.end()) return it->second;
    ClrType* t = newType("prim:" + name);
    t->name = name.substr(7);
    t->ns = "System";
    t->kind = primKind(elem);
    t->builtin = true;
    t->builtinKind = Builtin::Primitive;
    t->isPrimitive = elem != Elem::String && elem != Elem::Object;
    t->isValueType = elem != Elem::String && elem != Elem::Object;
    t->size = elem == Elem::String || elem == Elem::Object ? 8 : primSize(elem);
    if (t->size == 0) t->size = 8;
    t->align = t->size > 8 ? 8 : t->size;
    return t;
}

ClrType* Runtime::ensureBuiltinType(const std::string& fullName)
{
    if (fullName.empty()) return nullptr;
    const Elem pe = elemForName(fullName);
    if (pe != Elem::End) return primitiveType(pe);
    if (fullName == "System.String") return stringType_;
    if (fullName == "System.Object") return objectType_;

    auto it = typeCache.find("builtin:" + fullName);
    if (it != typeCache.end()) return it->second;

    struct Desc {
        const char* name;
        Builtin kind;
        bool valueType;
        int size;
        const char* base;
        bool iface;
        bool generic;
        int arity;
    };
    static const Desc descs[] = {
        {"System.Object", Builtin::Object, false, 0, nullptr, false, false, 0},
        {"System.ValueType", Builtin::None, false, 0, "System.Object", false, false, 0},
        {"System.Enum", Builtin::None, false, 0, "System.ValueType", false, false, 0},
        {"System.Array", Builtin::Array, false, 0, "System.Object", false, false, 0},
        {"System.Type", Builtin::Type, false, 8, "System.Object", false, false, 0},
        {"System.Reflection.MemberInfo", Builtin::MemberInfo, false, 0, "System.Object", false, false, 0},
        {"System.Reflection.MethodBase", Builtin::MethodInfo, false, 0, "System.Reflection.MemberInfo", false, false, 0},
        {"System.Reflection.MethodInfo", Builtin::MethodInfo, false, 8, "System.Reflection.MethodBase", false, false, 0},
        {"System.Reflection.ConstructorInfo", Builtin::MethodInfo, false, 8, "System.Reflection.MethodBase", false, false, 0},
        {"System.Reflection.FieldInfo", Builtin::FieldInfo, false, 8, "System.Reflection.MemberInfo", false, false, 0},
        {"System.Reflection.Assembly", Builtin::Assembly, false, 8, "System.Object", false, false, 0},
        {"System.Reflection.AssemblyName", Builtin::None, false, 0, "System.Object", false, false, 0},
        {"System.ResolveEventArgs", Builtin::ResolveEventArgs, false, 8, "System.EventArgs", false, false, 0},
        {"System.EventArgs", Builtin::None, false, 0, "System.Object", false, false, 0},
        {"System.RuntimeTypeHandle", Builtin::RuntimeTypeHandle, true, 8, "System.ValueType", false, false, 0},
        {"System.RuntimeMethodHandle", Builtin::RuntimeMethodHandle, true, 8, "System.ValueType", false, false, 0},
        {"System.IDisposable", Builtin::None, false, 0, nullptr, true, false, 0},
        {"System.IComparable", Builtin::None, false, 0, nullptr, true, false, 0},
        {"System.ICloneable", Builtin::None, false, 0, nullptr, true, false, 0},
        {"System.Collections.IEnumerable", Builtin::None, false, 0, nullptr, true, false, 0},
        {"System.Collections.IEnumerator", Builtin::None, false, 0, nullptr, true, false, 0},
        {"System.Collections.Generic.IEnumerable`1", Builtin::None, false, 0, nullptr, true, true, 1},
        {"System.Collections.Generic.IEnumerator`1", Builtin::None, false, 0, nullptr, true, true, 1},
        {"System.Collections.Generic.IList`1", Builtin::None, false, 0, nullptr, true, true, 1},
        {"System.Collections.Generic.ICollection`1", Builtin::None, false, 0, nullptr, true, true, 1},
        {"System.Collections.Generic.IReadOnlyList`1", Builtin::None, false, 0, nullptr, true, true, 1},
        {"System.Collections.Generic.List`1", Builtin::List, false, 0, "System.Object", false, true, 1},
        {"System.Collections.Generic.List`1/Enumerator", Builtin::ListEnumerator, true, 24, "System.ValueType", false, true, 1},
        {"System.Collections.Generic.Dictionary`2", Builtin::Dictionary, false, 0, "System.Object", false, true, 2},
        {"System.Collections.Generic.Dictionary`2/Enumerator", Builtin::DictionaryEnumerator, true, 32, "System.ValueType", false, true, 2},
        {"System.Collections.Generic.Dictionary`2/KeyCollection", Builtin::None, false, 0, "System.Object", false, true, 2},
        {"System.Collections.Generic.Dictionary`2/ValueCollection", Builtin::None, false, 0, "System.Object", false, true, 2},
        {"System.Collections.Generic.KeyValuePair`2", Builtin::KeyValuePair, true, 0, "System.ValueType", false, true, 2},
        {"System.Text.StringBuilder", Builtin::StringBuilder, false, 0, "System.Object", false, false, 0},
        {"System.Text.Encoding", Builtin::Encoding, false, 0, "System.Object", false, false, 0},
        {"System.Text.UTF8Encoding", Builtin::Encoding, false, 0, "System.Text.Encoding", false, false, 0},
        {"System.Text.UnicodeEncoding", Builtin::Encoding, false, 0, "System.Text.Encoding", false, false, 0},
        {"System.IO.Stream", Builtin::FileStream, false, 0, "System.Object", false, false, 0},
        {"System.IO.FileStream", Builtin::FileStream, false, 0, "System.IO.Stream", false, false, 0},
        {"System.IO.MemoryStream", Builtin::MemoryStream, false, 0, "System.IO.Stream", false, false, 0},
        {"System.IO.FileSystemInfo", Builtin::FileInfo, false, 8, "System.Object", false, false, 0},
        {"System.IO.FileInfo", Builtin::FileInfo, false, 8, "System.IO.FileSystemInfo", false, false, 0},
        {"System.IO.DirectoryInfo", Builtin::DirectoryInfo, false, 8, "System.IO.FileSystemInfo", false, false, 0},
        {"System.Threading.WaitHandle", Builtin::None, false, 0, "System.Object", false, false, 0},
        {"System.Threading.Mutex", Builtin::Mutex, false, 0, "System.Threading.WaitHandle", false, false, 0},
        {"System.Threading.Semaphore", Builtin::Semaphore, false, 0, "System.Threading.WaitHandle", false, false, 0},
        {"System.Threading.Thread", Builtin::Thread, false, 0, "System.Object", false, false, 0},
        {"System.Diagnostics.Process", Builtin::Process, false, 8, "System.Object", false, false, 0},
        {"System.Diagnostics.ProcessStartInfo", Builtin::ProcessStartInfo, false, 0, "System.Object", false, false, 0},
        {"System.Diagnostics.ProcessModule", Builtin::ProcessModule, false, 8, "System.Object", false, false, 0},
        {"System.Globalization.CultureInfo", Builtin::CultureInfo, false, 0, "System.Object", false, false, 0},
        {"System.AppDomain", Builtin::AppDomain, false, 0, "System.Object", false, false, 0},
        {"System.DateTime", Builtin::DateTime, true, 8, "System.ValueType", false, false, 0},
        {"System.TimeSpan", Builtin::TimeSpan, true, 8, "System.ValueType", false, false, 0},
        {"System.Guid", Builtin::Guid, true, 16, "System.ValueType", false, false, 0},
        {"System.Random", Builtin::Random, false, 0, "System.Object", false, false, 0},
        {"System.Console", Builtin::Console, false, 0, "System.Object", false, false, 0},
        {"System.Environment", Builtin::Environment, false, 0, "System.Object", false, false, 0},
        {"System.Convert", Builtin::None, false, 0, "System.Object", false, false, 0},
        {"System.Math", Builtin::None, false, 0, "System.Object", false, false, 0},
        {"System.BitConverter", Builtin::None, false, 0, "System.Object", false, false, 0},
        {"System.Runtime.InteropServices.Marshal", Builtin::None, false, 0, "System.Object", false, false, 0},
        {"System.Runtime.CompilerServices.RuntimeHelpers", Builtin::None, false, 0, "System.Object", false, false, 0},
        {"System.Delegate", Builtin::Delegate, false, 16, "System.Object", false, false, 0},
        {"System.MulticastDelegate", Builtin::Delegate, false, 16, "System.Delegate", false, false, 0},
        {"System.Exception", Builtin::Exception, false, 8, "System.Object", false, false, 0},
        {"System.SystemException", Builtin::Exception, false, 8, "System.Exception", false, false, 0},
        // 16-byte payload: message at +8, InnerException object at +16. The
        // failed type initializer wrapper needs both slots (ECMA-335 II.10.5.3).
        {"System.TypeInitializationException", Builtin::Exception, false, 16,
         "System.SystemException", false, false, 0},
        {"System.ApplicationException", Builtin::Exception, false, 8, "System.Exception", false, false, 0},
        {"System.NullReferenceException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.IndexOutOfRangeException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.ArrayTypeMismatchException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.DivideByZeroException", Builtin::Exception, false, 8, "System.ArithmeticException", false, false, 0},
        {"System.OverflowException", Builtin::Exception, false, 8, "System.ArithmeticException", false, false, 0},
        {"System.ArithmeticException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.FormatException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.InvalidCastException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.InvalidOperationException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.ArgumentException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.ArgumentNullException", Builtin::Exception, false, 8, "System.ArgumentException", false, false, 0},
        {"System.ArgumentOutOfRangeException", Builtin::Exception, false, 8, "System.ArgumentException", false, false, 0},
        {"System.NotSupportedException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.NotImplementedException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.ObjectDisposedException", Builtin::Exception, false, 8, "System.InvalidOperationException", false, false, 0},
        {"System.IO.IOException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.IO.FileNotFoundException", Builtin::Exception, false, 8, "System.IO.IOException", false, false, 0},
        {"System.IO.DirectoryNotFoundException", Builtin::Exception, false, 8, "System.IO.IOException", false, false, 0},
        {"System.IO.PathTooLongException", Builtin::Exception, false, 8, "System.IO.IOException", false, false, 0},
        {"System.UnauthorizedAccessException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.Security.SecurityException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.Threading.ThreadInterruptedException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.Threading.AbandonedMutexException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.Threading.WaitHandleCannotBeOpenedException", Builtin::Exception, false, 8, "System.ApplicationException", false, false, 0},
        {"System.TimeoutException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.OutOfMemoryException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.StackOverflowException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.AccessViolationException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.Reflection.TargetInvocationException", Builtin::Exception, false, 8, "System.ApplicationException", false, false, 0},
        {"System.MissingMethodException", Builtin::Exception, false, 8, "System.MemberAccessException", false, false, 0},
        {"System.MissingFieldException", Builtin::Exception, false, 8, "System.MemberAccessException", false, false, 0},
        {"System.MemberAccessException", Builtin::Exception, false, 8, "System.ApplicationException", false, false, 0},
        {"System.TypeLoadException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.BadImageFormatException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.DllNotFoundException", Builtin::Exception, false, 8, "System.TypeLoadException", false, false, 0},
        {"System.EntryPointNotFoundException", Builtin::Exception, false, 8, "System.TypeLoadException", false, false, 0},
        {"System.CryptographicException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
        {"System.Xml.XmlException", Builtin::Exception, false, 8, "System.SystemException", false, false, 0},
    };

    const Desc* d = nullptr;
    for (const Desc& cand : descs) {
        if (fullName == cand.name) { d = &cand; break; }
    }
    const bool looksDelegate =
        fullName == "System.EventHandler" || fullName == "System.ResolveEventHandler" ||
        fullName == "System.AsyncCallback" || fullName == "System.Action" ||
        starts_with(fullName, "System.Action`") || starts_with(fullName, "System.Func`") ||
        iends_with(fullName, "EventHandler") || iends_with(fullName, "Callback") ||
        // Delegate families outside the EventHandler/Callback naming pattern.
        // The (object, native int) constructor check in findMethodOnType is the
        // general fallback; these names just get the shape right up front.
        fullName == "System.Threading.ThreadStart" ||
        fullName == "System.Threading.ParameterizedThreadStart" ||
        fullName == "System.Predicate`1" || fullName == "System.Comparison`1" ||
        fullName == "System.Converter`2" ||
        fullName == "System.Windows.Forms.MethodInvoker";
    if (!d && !looksDelegate) {
        // Unknown BCL type: create an inert builtin so metadata resolution
        // succeeds, but any method call on it faults with a precise diagnostic.
        ClrType* t = newType("builtin:" + fullName);
        const size_t dot = fullName.find_last_of('.');
        t->ns = dot == std::string::npos ? "" : fullName.substr(0, dot);
        t->name = dot == std::string::npos ? fullName : fullName.substr(dot + 1);
        t->builtin = true;
        t->builtinKind = Builtin::None;
        t->base = objectType_;
        return t;
    }

    ClrType* t = newType("builtin:" + fullName);
    t->ns = fullName.substr(0, fullName.find_last_of('.') == std::string::npos
                                   ? 0
                                   : fullName.find_last_of('.'));
    t->name = fullName.substr(fullName.find_last_of('.') == std::string::npos
                                  ? 0
                                  : fullName.find_last_of('.') + 1);
    t->builtin = true;
    if (d) {
        t->builtinKind = d->kind;
        t->isValueType = d->valueType;
        t->size = (u32)d->size;
        t->isInterface = d->iface;
        t->isGenericDef = d->generic;
        t->genericArity = (u32)d->arity;
        if (d->valueType && d->size) t->kind = TypeKind::ValueType;
    }
    if (looksDelegate) {
        t->builtinKind = Builtin::Delegate;
        t->isDelegate = true;
        t->size = 16;
        t->base = ensureBuiltinType("System.MulticastDelegate");
        return t;
    }
    if (d && d->base) t->base = ensureBuiltinType(d->base);
    if (fullName == "System.Collections.Generic.KeyValuePair`2") {
        t->size = 0; // computed from args on instantiation
    }
    return t;
}

ClrType* Runtime::typeByName(const std::string& fullName)
{
    if (fullName.empty()) return nullptr;
    if (fullName == "System.String") return stringType_;
    if (fullName == "System.Object") return objectType_;
    const Elem pe = elemForName(fullName);
    if (pe != Elem::End) return primitiveType(pe);
    auto it = typeCache.find("builtin:" + fullName);
    if (it != typeCache.end()) return it->second;
    for (Assembly* a : assemblies_) {
        auto fit = a->typeByFullName.find(fullName);
        if (fit != a->typeByFullName.end()) return fit->second;
    }
    if (isBclAssemblyName(fullName.substr(0, fullName.find('.'))) ||
        starts_with(fullName, "System.") || starts_with(fullName, "Microsoft."))
        return ensureBuiltinType(fullName);
    return nullptr;
}

ClrType* Runtime::arrayType(ClrType* element)
{
    if (!element) element = objectType_;
    const std::string key = "arr:" + element->key;
    auto it = arrayCache_.find(key);
    if (it != arrayCache_.end()) return it->second;
    ClrType* t = newType(key);
    t->kind = TypeKind::Array;
    t->name = element->name + "[]";
    t->ns = element->ns;
    t->element = element;
    t->isValueType = false;
    t->size = 8;
    t->base = arrayType_;
    arrayCache_[key] = t;
    return t;
}

ClrType* Runtime::byRefType(ClrType* target)
{
    if (!target) return nullptr;
    const std::string key = "byref:" + target->key;
    auto it = typeCache.find(key);
    if (it != typeCache.end()) return it->second;
    ClrType* t = newType(key);
    t->kind = TypeKind::ByRef;
    t->element = target;
    t->name = target->name + "&";
    t->ns = target->ns;
    t->size = 8;
    return t;
}

ClrType* Runtime::resolveType(Assembly* assembly, const SigType& sig, const TypeContext& ctx)
{
    switch (sig.elem) {
    case Elem::Void:
    case Elem::Bool:
    case Elem::Char:
    case Elem::I1:
    case Elem::U1:
    case Elem::I2:
    case Elem::U2:
    case Elem::I4:
    case Elem::U4:
    case Elem::I8:
    case Elem::U8:
    case Elem::R4:
    case Elem::R8:
    case Elem::I:
    case Elem::U:
        return primitiveType(sig.elem);
    case Elem::String:
        return stringType_;
    case Elem::Object:
        return objectType_;
    case Elem::TypedByRef: {
        auto it = typeCache.find("typedref");
        if (it != typeCache.end()) return it->second;
        ClrType* t = newType("typedref");
        t->kind = TypeKind::TypedRef;
        t->name = "TypedReference";
        t->ns = "System";
        t->isValueType = true;
        t->size = 16;
        return t;
    }
    case Elem::Class:
    case Elem::ValueType:
        return typeFromToken(assembly, sig.token, ctx);
    case Elem::Var: {
        if ((size_t)sig.genericParam < ctx.typeArgs.size() && ctx.typeArgs[sig.genericParam])
            return ctx.typeArgs[sig.genericParam];
        const std::string key = "var:" + std::to_string(sig.genericParam);
        auto it = typeCache.find(key);
        if (it != typeCache.end()) return it->second;
        ClrType* t = newType(key);
        t->kind = TypeKind::GenericParam;
        t->genericParam = sig.genericParam;
        t->name = "!" + std::to_string(sig.genericParam);
        return t;
    }
    case Elem::MVar: {
        if ((size_t)sig.genericParam < ctx.methodArgs.size() && ctx.methodArgs[sig.genericParam])
            return ctx.methodArgs[sig.genericParam];
        const std::string key = "mvar:" + std::to_string(sig.genericParam);
        auto it = typeCache.find(key);
        if (it != typeCache.end()) return it->second;
        ClrType* t = newType(key);
        t->kind = TypeKind::MethodParam;
        t->methodGenericParam = true;
        t->genericParam = sig.genericParam;
        t->name = "!!" + std::to_string(sig.genericParam);
        return t;
    }
    case Elem::SzArray:
    case Elem::Array:
        return arrayType(resolveType(assembly, sig.args.empty() ? SigType() : sig.args[0], ctx));
    case Elem::ByRef:
        return byRefType(resolveType(assembly, sig.args.empty() ? SigType() : sig.args[0], ctx));
    case Elem::Ptr: {
        ClrType* inner = resolveType(assembly, sig.args.empty() ? SigType() : sig.args[0], ctx);
        const std::string key = "ptr:" + inner->key;
        auto it = typeCache.find(key);
        if (it != typeCache.end()) return it->second;
        ClrType* t = newType(key);
        t->kind = TypeKind::Pointer;
        t->element = inner;
        t->name = inner->name + "*";
        t->size = 8;
        return t;
    }
    case Elem::GenericInst: {
        ClrType* def = typeFromToken(assembly, sig.token, ctx);
        std::vector<ClrType*> args;
        for (const SigType& a : sig.args) args.push_back(resolveType(assembly, a, ctx));
        return makeGenericInstance(def, args);
    }
    case Elem::FnPtr: {
        auto it = typeCache.find("fnptr");
        if (it != typeCache.end()) return it->second;
        ClrType* t = newType("fnptr");
        t->kind = TypeKind::FnPtr;
        t->name = "fnptr";
        t->size = 8;
        return t;
    }
    default:
        return objectType_;
    }
}

ClrType* Runtime::makeGenericInstance(ClrType* def, std::vector<ClrType*> args)
{
    if (!def) return nullptr;
    if (args.empty()) return def;
    std::string key = "ginst:" + def->key + "<";
    for (size_t i = 0; i < args.size(); i++) {
        if (i) key += ",";
        key += args[i] ? args[i]->key : "?";
    }
    key += ">";
    auto it = typeCache.find(key);
    if (it != typeCache.end()) return it->second;
    ClrType* t = newType(key);
    t->kind = TypeKind::GenericInst;
    t->genericDef = def;
    t->args = std::move(args);
    t->name = def->name;
    t->ns = def->ns;
    t->builtin = def->builtin;
    t->builtinKind = def->builtinKind;
    t->isValueType = def->isValueType;
    t->isPrimitive = def->isPrimitive;
    t->assembly = def->assembly;
    t->typeDefRow = def->typeDefRow;
    t->isDelegate = def->isDelegate;
    t->isEnum = def->isEnum;
    t->isInterface = def->isInterface;
    t->base = def->base;
    if (def->builtin) {
        t->size = def->size;
        t->align = def->align;
    }
    if (def->builtinKind == Builtin::KeyValuePair && t->args.size() == 2) {
        ClrType* k = t->args[0];
        ClrType* v = t->args[1];
        ensureLayout(k);
        ensureLayout(v);
        const u32 ks = k->isValueType ? k->size : 8;
        const u32 vs = v->isValueType ? v->size : 8;
        u32 off = (ks + 7) & ~7u;
        t->size = off + vs;
        t->align = 8;
    }
    registerType(t);
    return t;
}

ClrType* Runtime::typeFromToken(Assembly* assembly, u32 token, const TypeContext& ctx)
{
    if (!valid_token(token)) return nullptr;
    const Table table = table_of_token(token);
    const u32 row = row_of_token(token);
    if (table == Table::TypeDef) {
        if (!assembly) return nullptr;
        if ((size_t)row >= assembly->types.size()) return nullptr;
        ClrType* t = assembly->types[row];
        // A MethodDef/TypeDef used inside its own generic type must be
        // instantiated with the active owner arguments.
        if (ctx.owner && t && ctx.owner->typeDefRow == row && !ctx.typeArgs.empty())
            return ctx.owner;
        return t;
    }
    if (table == Table::TypeRef) return resolveTypeRef(assembly, row);
    if (table == Table::TypeSpec) {
        if (!assembly) return nullptr;
        SigType sig;
        std::string err;
        if (!parseTypeSig(assembly->md, assembly->md.typeSpec(row).signature, sig, err)) {
            fault("bad TypeSpec " + hex(token) + ": " + err);
            return nullptr;
        }
        return resolveType(assembly, sig, ctx);
    }
    return nullptr;
}

ClrType* Runtime::resolveTypeRef(Assembly* assembly, u32 row)
{
    if (!assembly) return nullptr;
    const std::string cacheKey = "tr:" + assembly->name + ":" + std::to_string(row);
    auto cached = typeRefCache_.find(cacheKey);
    if (cached != typeRefCache_.end()) return cached->second;
    const TypeRefRow tr = assembly->md.typeRef(row);
    ClrType* result = nullptr;

    // Nested types first: the scope is the enclosing TypeRef.
    if (tr.resolutionScope.valid && tr.resolutionScope.table == Table::TypeRef) {
        ClrType* enclosing = resolveTypeRef(assembly, tr.resolutionScope.row);
        if (enclosing) {
            ClrType* def = enclosing->genericDef ? enclosing->genericDef : enclosing;
            const std::string nestedName = def->fullName() + "/" + tr.name;
            if (def->builtin) {
                ClrType* nested = ensureBuiltinType(nestedName);
                if (enclosing->kind == TypeKind::GenericInst && nested)
                    result = makeGenericInstance(nested, enclosing->args);
                else
                    result = nested;
            } else if (def->assembly) {
                const u32 nestedRow =
                    def->assembly->md.findNestedClass(def->typeDefRow, tr.name);
                if (nestedRow && (size_t)nestedRow < def->assembly->types.size()) {
                    ClrType* nested = def->assembly->types[nestedRow];
                    if (enclosing->kind == TypeKind::GenericInst)
                        result = makeGenericInstance(nested, enclosing->args);
                    else
                        result = nested;
                }
            }
        }
        if (result) {
            typeRefCache_[cacheKey] = result;
            return result;
        }
    }

    const std::string full = tr.fullName();
    // A type reference scoped to another assembly.
    if (tr.resolutionScope.valid &&
        tr.resolutionScope.table == Table::AssemblyRef) {
        const AssemblyRefRow aref = assembly->md.assemblyRef(tr.resolutionScope.row);
        if (isBclAssemblyName(aref.name)) {
            result = ensureBuiltinType(full);
        } else {
            Assembly* target = resolveAssembly(aref.name, true);
            if (target) {
                auto it = target->typeByFullName.find(full);
                if (it != target->typeByFullName.end()) result = it->second;
                else {
                    const u32 td = target->md.findTypeDef(full);
                    if (td && target->types.size() > td) result = target->types[td];
                }
            }
        }
    } else if (tr.resolutionScope.valid &&
               tr.resolutionScope.table == Table::ModuleRef) {
        result = ensureBuiltinType(full);
    } else {
        // Same-assembly or module-scoped type.
        auto it = assembly->typeByFullName.find(full);
        if (it != assembly->typeByFullName.end()) result = it->second;
        else if (isBclAssemblyName(assembly->name) || starts_with(full, "System."))
            result = ensureBuiltinType(full);
    }
    if (!result) result = ensureBuiltinType(full);
    typeRefCache_[cacheKey] = result;
    return result;
}

FieldDesc* Runtime::ensureField(ClrType* type, const std::string& name, ClrType* fieldType,
                               bool isStatic)
{
    const std::string key = (type ? type->key : "?") + "::f:" + name;
    auto it = fieldCache.find(key);
    if (it != fieldCache.end()) return it->second;
    FieldDesc* f = new FieldDesc();
    f->owner = type;
    f->name = name;
    f->type = fieldType ? fieldType : objectType_;
    f->isStatic = isStatic;
    f->size = f->type->isValueType ? f->type->size : 8;
    f->builtin = type && type->builtin;
    fieldCache[key] = f;
    if (type) type->fields.push_back(f);
    return f;
}

void Runtime::ensureLayout(ClrType* type)
{
    if (!type || type->layoutDone) return;
    if (type->layoutRunning) {
        fault("recursive type layout for " + type->displayName());
        return;
    }
    type->layoutRunning = true;
    if (type->builtin && !type->genericDef && type->kind != TypeKind::GenericInst) {
        if (type->isPrimitive) type->instanceSize = (int)(type->size ? type->size : 8);
        else if (type->builtinKind == Builtin::Exception)
            type->instanceSize = type->size > 8 ? (int)type->size : 8;
        else if (type->builtinKind == Builtin::Type) type->instanceSize = 8;
        else if (type->builtinKind == Builtin::Assembly) type->instanceSize = 8;
        else if (type->builtinKind == Builtin::MethodInfo ||
                 type->builtinKind == Builtin::MemberInfo) type->instanceSize = 8;
        else if (type->builtinKind == Builtin::Delegate) type->instanceSize = 16;
        else if (type->builtinKind == Builtin::Encoding) type->instanceSize = 8;
        else if (type->builtinKind == Builtin::Thread) type->instanceSize = 8;
        else if (type->builtinKind == Builtin::Process) type->instanceSize = 8;
        else if (type->builtinKind == Builtin::ProcessStartInfo) type->instanceSize = 16;
        else if (type->builtinKind == Builtin::ProcessModule) type->instanceSize = 8;
        else if (type->builtinKind == Builtin::Random) type->instanceSize = 8;
        else if (type->builtinKind == Builtin::FileInfo ||
                 type->builtinKind == Builtin::DirectoryInfo) type->instanceSize = 8;
        type->layoutDone = true;
        type->layoutRunning = false;
        return;
    }
    if (type->kind == TypeKind::GenericInst) {
        ClrType* def = type->genericDef;
        if (def && def->builtin) {
            if (def->builtinKind == Builtin::List) type->instanceSize = 0;
            else if (def->builtinKind == Builtin::Dictionary) type->instanceSize = 0;
            else if (def->builtinKind == Builtin::ListEnumerator) {
                type->size = 24;
                type->instanceSize = 24;
            } else if (def->builtinKind == Builtin::DictionaryEnumerator) {
                type->size = 32;
                type->instanceSize = 32;
            } else if (def->builtinKind == Builtin::KeyValuePair) {
                // makeGenericInstance already computed size
                type->instanceSize = type->size;
            } else {
                // A generic instantiation reuses the definition's payload size,
                // so the definition must be laid out first: an unlaid-out
                // builtin delegate definition reports 0 and hands back an
                // 8-byte object with no +8/+16 slots.
                if (!def->layoutDone) ensureLayout(def);
                type->instanceSize = def->instanceSize;
            }
            type->layoutDone = true;
            type->layoutRunning = false;
            return;
        }
        if (def) {
            // User generic instantiation: lay out the definition with the
            // instantiation as the active context.
            type->layoutDone = false;
            type->layoutRunning = false;
            // Fall through to the metadata layout path below using owner args.
        }
    }

    Assembly* assembly = type->assembly;
    if (!assembly || type->typeDefRow == 0) {
        type->layoutDone = true;
        type->layoutRunning = false;
        return;
    }
    const TypeDefRow td = assembly->md.typeDef(type->typeDefRow);
    TypeContext ctx;
    ctx.owner = type;
    ctx.typeArgs = type->args;
    if (type->kind == TypeKind::GenericInst && type->genericDef) {
        ctx.owner = type;
        ctx.typeArgs = type->args;
    }

    ClrType* base = nullptr;
    if (td.extends.valid) {
        base = typeFromToken(assembly, td.extends.token, ctx);
        type->base = base;
    }
    if (!base && type->kind != TypeKind::GenericInst) type->base = objectType_;
    if (base && base->fullName() == "System.ValueType") type->isValueType = true;
    if (base && base->fullName() == "System.Enum") {
        type->isValueType = true;
        type->isEnum = true;
    }
    if (base && base->isInterface) type->base = objectType_;

    // Interfaces.
    for (u32 i = 1; i <= assembly->md.rowCount(Table::InterfaceImpl); i++) {
        if (assembly->md.readColumn(Table::InterfaceImpl, i, 0) != type->typeDefRow) continue;
        CodedRef iface = assembly->md.decode(
            Coded::TypeDefOrRef, assembly->md.readColumn(Table::InterfaceImpl, i, 1));
        if (!iface.valid) continue;
        ClrType* it = typeFromToken(assembly, iface.token, ctx);
        if (it) type->interfaces.push_back(it);
    }

    // Fields.
    std::vector<FieldDesc*> ownFields;
    u32 offset = 0;
    u32 maxAlign = 1;
    if (!type->isValueType && base) {
        ensureLayout(base);
        offset = (u32)std::max(0, base->instanceSize);
        maxAlign = base->align ? base->align : 8;
    }
    for (u32 fi = assembly->md.typeDefFieldStart(type->typeDefRow);
         fi < assembly->md.typeDefFieldEnd(type->typeDefRow); fi++) {
        const u32 frow = assembly->md.fieldRowForListIndex(fi);
        if (!frow) continue;
        const FieldRow fr = assembly->md.field(frow);
        std::string sigErr;
        FieldSig fsig;
        ClrType* ftype = objectType_;
        if (parseFieldSig(assembly->md, fr.signature, fsig, sigErr))
            ftype = resolveType(assembly, fsig.type, ctx);
        else
            fault("field signature failed for " + fr.name + ": " + sigErr);
        FieldDesc* f = new FieldDesc();
        f->owner = type;
        f->row = frow;
        f->token = token_of(Table::Field, frow);
        f->name = fr.name;
        f->type = ftype;
        f->flags = fr.flags;
        f->isStatic = (fr.flags & FD_STATIC) != 0;
        f->literal = (fr.flags & FD_LITERAL) != 0;
        // A value-type field's size is only known after its own layout runs.
        // Before layout the type still reports isValueType == false and size 0,
        // so the old code fell back to 8 bytes and every following field of the
        // containing type overlapped the struct's tail. Decide value-type-ness
        // from the TypeDef's base, which is available before layout.
        bool fieldValueType = f->type && f->type->isValueType;
        if (!fieldValueType && f->type && f->type != type && f->type->typeDefRow &&
            f->type->assembly) {
            const TypeDefRow ftd = f->type->assembly->md.typeDef(f->type->typeDefRow);
            if (ftd.extends.valid) {
                TypeContext fctx;
                fctx.owner = f->type;
                fctx.typeArgs = f->type->args;
                ClrType* fb = typeFromToken(f->type->assembly, ftd.extends.token, fctx);
                fieldValueType = fb && fb->fullName() == "System.ValueType";
            }
        }
        // A field's value type must be laid out before its size is known, for
        // instance layout and static storage alike. A field that names the type
        // being laid out (an enum's own members) is skipped: it would recurse.
        if (f->type && f->type != type && fieldValueType)
            ensureLayout(f->type);
        f->size = fieldValueType ? (f->type->size ? f->type->size : 8) : 8;
        // Literal value.
        for (u32 ci = 1; ci <= assembly->md.rowCount(Table::Constant); ci++) {
            ConstantRow c = assembly->md.constant(ci);
            if (c.parent.valid && c.parent.table == Table::Field && c.parent.row == frow) {
                f->hasLiteral = true;
                BlobView bv = assembly->md.blobAt(c.value);
                u64 v = 0;
                if (bv.data && bv.size <= 8) std::memcpy(&v, bv.data, bv.size);
                f->literalValue = v;
                break;
            }
        }
        type->fields.push_back(f);
        assembly->fields.resize(std::max<size_t>(assembly->fields.size(), (size_t)frow + 1), nullptr);
        assembly->fields[frow] = f;
        if (f->isStatic) continue;
        ownFields.push_back(f);
        u32 falign = f->size >= 8 ? 8 : f->size;
        if (falign == 0) falign = 1;
        if (falign > maxAlign) maxAlign = falign;
        offset = (offset + falign - 1) & ~(falign - 1);
        f->offset = offset;
        offset += f->size;
    }
    u32 explicitSize = 0;
    for (u32 ci = 1; ci <= assembly->md.rowCount(Table::ClassLayout); ci++) {
        ClassLayoutRow cl = assembly->md.classLayout(ci);
        if (cl.parent == type->typeDefRow) {
            explicitSize = cl.classSize;
            if (cl.packingSize) maxAlign = cl.packingSize;
            break;
        }
    }
    u32 total = offset;
    if (explicitSize) total = std::max(total, explicitSize);
    if (maxAlign == 0) maxAlign = 1;
    total = (total + maxAlign - 1) & ~(maxAlign - 1);
    if (type->isValueType) {
        // Date/Guid-style builtins already carry an explicit size.
        if (type->size == 0 || (type->kind == TypeKind::GenericInst && type->builtinKind == Builtin::KeyValuePair))
            type->size = total ? total : 1;
        type->instanceSize = (int)type->size;
    } else {
        type->instanceSize = (int)total;
    }
    type->align = maxAlign;

    // Methods.
    for (u32 mi = assembly->md.typeDefMethodStart(type->typeDefRow);
         mi < assembly->md.typeDefMethodEnd(type->typeDefRow); mi++) {
        const u32 mrow = assembly->md.methodRowForListIndex(mi);
        if (!mrow) continue;
        bool present = false;
        for (MethodDesc* m : type->methods) {
            if (m->row == mrow) { present = true; break; }
        }
        if (!present) buildMethod(assembly, mrow, type, {});
    }
    if (type->isEnum) {
        for (FieldDesc* f : type->fields) {
            if (!f->isStatic && f->name == "value__") {
                type->kind = f->type->kind;
                type->isPrimitive = true;
                type->size = f->type->size ? f->type->size : 4;
                type->align = f->type->align ? f->type->align : 4;
                break;
            }
        }
    }
    type->layoutDone = true;
    type->layoutRunning = false;
}

void Runtime::ensureStatics(ClrType* type)
{
    if (!type || type->staticsAllocated) return;
    type->staticsAllocated = true;
    u32 offset = 0;
    for (FieldDesc* f : type->fields) {
        if (!f->isStatic || f->literal) continue;
        u32 falign = f->size >= 8 ? 8 : (f->size ? f->size : 1);
        offset = (offset + falign - 1) & ~(falign - 1);
        f->offset = offset;
        offset += f->size ? f->size : 8;
    }
    if (offset == 0) return;
    std::string err;
    if (!allocHeap(offset, 8, type->statics, err)) {
        fault("static storage allocation failed for " + type->displayName() + ": " + err);
        return;
    }
    writeGuest(type->statics, std::vector<u8>(offset, 0).data(), offset);
    // FieldRVA initialisers (static arrays).
    for (FieldDesc* f : type->fields) {
        if (!f->isStatic || f->literal) continue;
        for (u32 ri = 1; ri <= type->assembly->md.rowCount(Table::FieldRVA); ri++) {
            FieldRVARow rv = type->assembly->md.fieldRVA(ri);
            if (rv.field != f->row) continue;
            u32 off = 0;
            if (!type->assembly->md.image().rvaToOffset(rv.rva, off)) break;
            const std::vector<u8>& d = type->assembly->pe.data;
            const u32 n = f->size;
            if (off + n <= d.size())
                writeGuest(type->statics + f->offset, d.data() + off, n);
            break;
        }
    }
}

bool Runtime::ensureInitialized(ClrType* type, Frame* caller)
{
    (void)caller;
    if (!type || type->builtin) return true;
    if (type->cctorState) return true;
    if (type->cctorFailed) {
        // ECMA-335 II.10.5.3: later access to a failed type re-raises the
        // failure. It never re-runs the initializer and never ends the run.
        const u64 again = makeTypeInitializationException(type, type->cctorException);
        if (again) throwExceptionObject(again);
        else throwManaged("System.TypeInitializationException",
                          "The type initializer for '" + type->displayName() +
                              "' threw an exception.");
        return false;
    }
    if (type->cctorRunning) return true; // recursive static access on the same thread
    ensureLayout(type);
    ensureStatics(type);
    MethodDesc* cctor = nullptr;
    for (MethodDesc* m : type->methods) {
        if (m->name == ".cctor") { cctor = m; break; }
    }
    if (!cctor) {
        type->cctorState = true;
        return true;
    }
    type->cctorRunning = true;
    Value ret;
    const size_t baseDepth = frames_.size();
    const size_t savedFloor = unwindFloor_;
    unwindFloor_ = baseDepth;
    if (!pushFrame(cctor, {}, nullptr)) {
        unwindFloor_ = savedFloor;
        return false;
    }
    bool ok = true;
    u64 guard = 0;
    while (frames_.size() > baseDepth && !faulted_ && !finished_) {
        const bool stepped = step();
        if (pendingException_ != 0) {
            // The initializer's own clauses see its throws first; only what
            // escapes the whole initializer reaches the triggering instruction.
            const u64 thrown = pendingException_;
            if (!beginUnwind(nullptr, thrown)) break;
            continue;
        }
        if (!stepped) { ok = false; break; }
        if (++guard > 20000000ull) {
            fault("type initializer exceeded instruction budget: " + type->displayName());
            ok = false;
            break;
        }
    }
    if (pendingException_ != 0) {
        // ECMA-335 II.10.5.3: the throw becomes a catchable
        // System.TypeInitializationException at the triggering instruction,
        // with the original exception as InnerException.
        const u64 inner = pendingException_;
        const std::string text = exceptionText(inner);
        pendingException_ = 0;
        type->cctorRunning = false;
        type->cctorFailed = true;
        type->cctorError = text;
        type->cctorException = inner;
        ok = false;
        while (frames_.size() > baseDepth) popFrame(nullptr);
        unwindFloor_ = savedFloor;
        const u64 wrapper = makeTypeInitializationException(type, inner);
        pendingException_ = wrapper ? wrapper : inner;
        return false;
    }
    while (frames_.size() > baseDepth) popFrame(nullptr);
    unwindFloor_ = savedFloor;
    if (ok && !faulted_) {
        type->cctorRunning = false;
        type->cctorState = true;
        hasLastReturn_ = false;
        (void)ret;
    }
    return ok;
}

Assembly* Runtime::loadAssemblyBytes(std::vector<u8> bytes, const std::string& nameHint,
                                     const std::string& path, std::string& err, bool main)
{
    if (bytes.size() < 64 || bytes.size() > 256ull * 1024 * 1024) {
        err = "managed assembly size refused";
        return nullptr;
    }
    PeImage pe;
    if (!PeLoader::parseBuffer(std::move(bytes), nameHint, pe, err)) return nullptr;
    if (!pe.hasClr) { err = "image has no CLR header"; return nullptr; }
    Assembly* a = new Assembly();
    a->pe = std::move(pe);
    a->path = path;
    a->main = main;
    if (!a->md.parse(a->pe, err)) {
        delete a;
        return nullptr;
    }
    const AssemblyRow ar = a->md.assembly();
    a->name = ar.name.empty() ? pathBase(nameHint) : ar.name;
    a->version = Metadata::versionString(ar);
    a->entryToken = a->md.entryToken();
    for (Assembly* existing : assemblies_) {
        if (lower_ascii(existing->name) == lower_ascii(a->name)) {
            delete a;
            return existing;
        }
    }
    const u32 typeCount = a->md.rowCount(Table::TypeDef);
    a->types.assign(typeCount + 1, nullptr);
    for (u32 row = 1; row <= typeCount; row++) {
        const TypeDefRow td = a->md.typeDef(row);
        ClrType* t = new ClrType();
        t->assembly = a;
        t->typeDefRow = row;
        t->name = td.name;
        t->ns = td.ns;
        t->flags = td.flags;
        t->isInterface = (td.flags & TD_INTERFACE) != 0;
        t->size = 0; // user value types compute their payload size in layout
        t->align = 1;
        t->key = "t:" + a->name + ":" + std::to_string(row);
        registerType(t);
        a->types[row] = t;
        std::string full = td.fullName();
        const u32 enclosing = a->md.enclosingTypeOf(row);
        if (enclosing) {
            ClrType* outer = a->types[enclosing];
            if (outer) full = outer->fullName() + "/" + td.name;
            t->ns = outer ? outer->ns : td.ns;
        }
        a->typeByFullName[full] = t;
        a->typeByFullName[td.name] = t; // nested-name fallback
        // Generic arity from GenericParam rows owned by this TypeDef.
        t->genericArity = a->md.declaredGenericParams(token_of(Table::TypeDef, row));
        t->isGenericDef = t->genericArity > 0;
    }
    a->fields.assign(a->md.rowCount(Table::Field) + 1, nullptr);
    a->methods.assign(a->md.rowCount(Table::MethodDef) + 1, nullptr);
    assemblies_.push_back(a);
    assemblyByName_[lower_ascii(a->name)] = a;
    if (main) {
        mainAssembly_ = a;
        entryMethod = nullptr;
        entryResolved = false;
    }
    notice("clr: loaded assembly " + a->name + " v" + a->version + " (" +
           std::to_string(typeCount) + " types, " +
           std::to_string(a->md.rowCount(Table::MethodDef)) + " methods)" +
           (main ? " [entry]" : ""));
    return a;
}

Assembly* Runtime::findAssembly(const std::string& name)
{
    auto it = assemblyByName_.find(lower_ascii(name));
    if (it != assemblyByName_.end()) return it->second;
    return nullptr;
}

Assembly* Runtime::resolveAssembly(const std::string& name, bool raiseEvent)
{
    Assembly* a = findAssembly(name);
    if (a) return a;
    if (isBclAssemblyName(name)) return nullptr;
    // Sibling files beside the sample are the controlled source for separate
    // managed binaries. Only PE images with a CLR header are accepted.
    const char* exts[] = {".dll", ".exe", ""};
    for (const char* ext : exts) {
        std::string candidate = sampleDir_ + "/" + name + ext;
        std::error_code ec;
        if (!std::filesystem::is_regular_file(candidate, ec)) continue;
        const auto size = std::filesystem::file_size(candidate, ec);
        if (ec || size > 128ull * 1024 * 1024) continue;
        std::ifstream in(candidate, std::ios::binary);
        if (!in) continue;
        std::vector<u8> bytes((size_t)size);
        in.read((char*)bytes.data(), (std::streamsize)size);
        if (!in) continue;
        std::string err;
        Assembly* loaded = loadAssemblyBytes(std::move(bytes), candidate, candidate, err, false);
        if (loaded) return loaded;
        notice("clr: assembly load failed for " + candidate + ": " + err);
    }
    // Guest VFS lookup in the usual probing paths.
    const std::string names[] = {
        name + ".dll", name + ".exe",
        "C:\\Users\\david\\Desktop\\" + name + ".dll",
        "C:\\Users\\david\\Desktop\\" + name + ".exe",
        "C:\\sandbox\\" + name + ".dll",
        "C:\\sandbox\\" + name + ".exe",
    };
    for (const std::string& n : names) {
        auto data = machine_.env().readFile(n);
        if (!data) continue;
        std::string err;
        Assembly* loaded = loadAssemblyBytes(*data, n, n, err, false);
        if (loaded) return loaded;
        notice("clr: guest assembly load failed for " + n + ": " + err);
    }
    if (raiseEvent && !assemblyResolveHandlers_.empty()) {
        const u64 argsObj = allocObject(ensureBuiltinType("System.ResolveEventArgs"));
        if (argsObj) {
            const u64 nameStr = allocString(utf8ToUtf16(name));
            writeGuest<u64>(argsObj + 8, nameStr);
            for (u64 handler : assemblyResolveHandlers_) {
                Value ret;
                std::vector<Value> argv{Value{argsObj, ensureBuiltinType("System.ResolveEventArgs"), false}};
                if (invokeDelegate(handler, argv, ret) && ret.bits) {
                    Assembly* fromObj = assemblyFromObject(ret.bits);
                    if (fromObj) return fromObj;
                }
                if (faulted_) return nullptr;
            }
        }
    }
    return nullptr;
}

Assembly* Runtime::assemblyFromObject(u64 obj)
{
    if (!obj) return nullptr;
    u64 id = 0;
    if (!readGuest<u64>(obj + 8, id)) return nullptr;
    if (id == 0 || id > assemblies_.size()) return nullptr;
    return assemblies_[(size_t)id - 1];
}

u64 Runtime::makeAssemblyObject(Assembly* assembly)
{
    if (!assembly) return 0;
    ClrType* t = ensureBuiltinType("System.Reflection.Assembly");
    ensureLayout(t);
    u64 obj = allocObject(t);
    if (!obj) return 0;
    const size_t index = (size_t)(std::find(assemblies_.begin(), assemblies_.end(), assembly) -
                                  assemblies_.begin()) + 1;
    writeGuest<u64>(obj + 8, index);
    return obj;
}

u64 Runtime::makeTypeObject(ClrType* type)
{
    if (!type) return 0;
    ClrType* t = typeType_;
    ensureLayout(t);
    u64 obj = allocObject(t);
    if (!obj) return 0;
    writeGuest<u64>(obj + 8, type->id);
    return obj;
}

ClrType* Runtime::typeFromObject(u64 obj)
{
    if (!obj) return nullptr;
    u64 id = 0;
    if (!readGuest<u64>(obj + 8, id)) return nullptr;
    return typeFromId((u32)id);
}

u64 Runtime::makeMethodObject(MethodDesc* method)
{
    if (!method) return 0;
    ClrType* t = ensureBuiltinType("System.Reflection.MethodInfo");
    ensureLayout(t);
    u64 obj = allocObject(t);
    if (!obj) return 0;
    writeGuest<u64>(obj + 8, methodHandle(method));
    return obj;
}

MethodDesc* Runtime::methodFromObject(u64 obj)
{
    if (!obj) return nullptr;
    u64 handle = 0;
    if (!readGuest<u64>(obj + 8, handle)) return nullptr;
    return methodFromHandle(handle);
}

u64 Runtime::methodHandle(MethodDesc* method)
{
    if (!method) return 0;
    if (method->handle) return method->handle;
    methodHandles.push_back(method);
    method->handle = methodHandles.size();
    return method->handle;
}

MethodDesc* Runtime::methodFromHandle(u64 handle)
{
    if (handle == 0 || handle > methodHandles.size()) return nullptr;
    return methodHandles[(size_t)handle - 1];
}

u64 Runtime::typeHandle(ClrType* type)
{
    if (!type) return 0;
    if (type->id < typeHandles.size() && typeHandles[type->id] == type) return type->id;
    if (typeHandles.size() <= type->id) typeHandles.resize(type->id + 1);
    typeHandles[type->id] = type;
    return type->id;
}

ClrType* Runtime::typeFromHandle(u64 handle)
{
    if (handle < typeHandles.size() && typeHandles[(size_t)handle]) return typeHandles[(size_t)handle];
    return typeFromId((u32)handle);
}

ClrType* Runtime::typeFromId(u32 id) const
{
    auto it = typeById_.find(id);
    return it == typeById_.end() ? nullptr : it->second;
}

FieldDesc* Runtime::resolveField(Assembly* assembly, u32 token, const TypeContext& ctx)
{
    if (!valid_token(token)) return nullptr;
    const Table t = table_of_token(token);
    const u32 row = row_of_token(token);
    if (t == Table::Field) {
        if (row < assembly->fields.size() && assembly->fields[row]) return assembly->fields[row];
        for (u32 tr = 1; tr <= assembly->md.rowCount(Table::TypeDef); tr++) {
            if (row >= assembly->md.typeDefFieldStart(tr) && row < assembly->md.typeDefFieldEnd(tr)) {
                ClrType* owner = assembly->types[tr];
                if (ctx.owner && ctx.owner->typeDefRow == tr) owner = ctx.owner;
                ensureLayout(owner);
                if (row < assembly->fields.size()) return assembly->fields[row];
                break;
            }
        }
        return nullptr;
    }
    if (t == Table::MemberRef) {
        MemberRefRow mr = assembly->md.memberRef(row);
        if (!mr.parent.valid) return nullptr;
        ClrType* owner = typeFromToken(assembly, mr.parent.token, ctx);
        if (!owner) return nullptr;
        TypeContext fctx;
        fctx.owner = owner;
        fctx.typeArgs = owner->args;
        fctx.methodArgs = ctx.methodArgs;
        // Search declared and inherited fields.
        for (ClrType* walk = owner; walk; walk = walk->base) {
            ensureLayout(walk);
            for (FieldDesc* f : walk->fields) {
                if (f->name == mr.name) return f;
            }
        }
        if (owner->builtin) {
            FieldDesc* f = new FieldDesc();
            f->owner = owner;
            f->name = mr.name;
            f->builtin = true;
            if (mr.name == "Zero") { f->hasBuiltinValue = true; f->builtinValue = 0; }
            else if (mr.name == "Empty") { f->hasBuiltinValue = true; f->builtinValue = allocString(u""); }
            else if (mr.name == "MinValue") { f->hasBuiltinValue = true; f->builtinValue = 0; }
            else if (mr.name == "MaxValue") {
                f->hasBuiltinValue = true;
                f->builtinValue = 0x2B2B2B2B2B2B2B3Full;
            }
            else if (owner->fullName() == "System.BitConverter" && mr.name == "IsLittleEndian") {
                // static readonly bool the BCL cctor sets to true on x86/x64.
                // Builtin types never run a cctor, so the field has no storage:
                // a plain ldsfld would dereference statics == 0.
                f->type = primitiveType(Elem::Bool);
                f->hasBuiltinValue = true;
                f->builtinValue = 1;
            }
            return f;
        }
        return nullptr;
    }
    return nullptr;
}

MethodDesc* Runtime::buildMethod(Assembly* assembly, u32 row, ClrType* owner,
                                 const std::vector<ClrType*>& methodArgs)
{
    if (!assembly || row == 0 || row > assembly->md.rowCount(Table::MethodDef)) return nullptr;
    std::string key = "m:" + assembly->name + ":" + std::to_string(row) + ":" +
                      (owner ? owner->key : std::string("-")) + ":";
    for (ClrType* a : methodArgs) key += (a ? a->key : "?") + std::string(";");
    auto cached = methodCache.find(key);
    if (cached != methodCache.end()) return cached->second;

    const MethodDefRow mr = assembly->md.methodDef(row);
    MethodDesc* m = new MethodDesc();
    m->assembly = assembly;
    m->owner = owner;
    m->row = row;
    m->token = token_of(Table::MethodDef, row);
    m->name = mr.name;
    m->flags = mr.flags;
    m->implFlags = mr.implFlags;
    m->isStatic = (mr.flags & MD_STATIC) != 0;
    m->isVirtual = (mr.flags & MD_VIRTUAL) != 0;
    m->isAbstract = (mr.flags & MD_ABSTRACT) != 0;
    m->isCtor = mr.name == ".ctor";
    m->isCctor = mr.name == ".cctor";
    m->typeArgs = owner ? owner->args : std::vector<ClrType*>{};
    m->methodArgs = methodArgs;
    m->genericArity = assembly->md.declaredGenericParams(m->token);
    TypeContext ctx;
    ctx.owner = owner;
    ctx.typeArgs = owner ? owner->args : std::vector<ClrType*>{};
    ctx.methodArgs = methodArgs;
    std::string err;
    if (!parseMethodSig(assembly->md, mr.signature, m->sig, err)) {
        fault("method signature failed for " + m->displayName() + ": " + err);
        delete m;
        return nullptr;
    }
    MethodSig resolved = m->sig;
    for (SigType& p : resolved.params) p.resolvedType = resolveType(assembly, p, ctx);
    resolved.ret.resolvedType = resolveType(assembly, resolved.ret, ctx);
    m->sig = resolved;
    const u32 implRow = assembly->md.implMapForMethod(row);
    if (implRow) {
        const ImplMapRow im = assembly->md.implMap(implRow);
        m->isPinvoke = true;
        m->implMapRow = implRow;
        m->importName = im.importName;
        m->importModule = assembly->md.moduleRefName(im.importScope);
        m->mappingFlags = im.mappingFlags;
    }
    m->key = key;
    methodCache[key] = m;
    if (owner) {
        bool present = false;
        for (MethodDesc* e : owner->methods) if (e->key == key) { present = true; break; }
        if (!present) owner->methods.push_back(m);
    }
    if ((size_t)row >= assembly->methods.size()) assembly->methods.resize(row + 1, nullptr);
    if (!assembly->methods[row]) assembly->methods[row] = m;
    return m;
}

MethodDesc* Runtime::makeBuiltinMethod(ClrType* owner, const std::string& name,
                                       const MethodSig& sig)
{
    const std::string baseKey =
        (owner && owner->genericDef) ? owner->genericDef->key : (owner ? owner->key : "?");
    std::string sigKey;
    for (const SigType& p : sig.params) {
        if (p.resolvedType) sigKey += p.resolvedType->key;
        else sigKey += std::string(elemName(p.elem));
        sigKey += ";";
    }
    const std::string key = "bm:" + baseKey + "::" + name + "/" +
                            std::to_string(sig.params.size()) + ":" + sigKey;
    auto it = methodCache.find(key);
    if (it != methodCache.end()) return it->second;
    MethodDesc* m = new MethodDesc();
    m->owner = owner;
    m->name = name;
    m->sig = sig;
    m->builtin = true;
    m->isStatic = !sig.hasThis();
    m->isCtor = name == ".ctor";
    m->isCctor = name == ".cctor";
    m->typeArgs = owner ? owner->args : std::vector<ClrType*>{};
    m->key = key;
    // Shim lookups key on the declaring type's full name. A fabricated external
    // type can lack the namespace/name split, so fall back to the type cache key
    // ("builtin:<full name>") before giving up on the lookup.
    auto shimTypeName = [](ClrType* t) -> std::string {
        if (!t) return {};
        std::string full = t->fullName();
        if (!full.empty()) return full;
        const std::string prefix = "builtin:";
        if (t->key.rfind(prefix, 0) == 0) return t->key.substr(prefix.size());
        return {};
    };
    auto findShim = [&](ClrType* t) -> std::function<bool(CallContext&)> {
        const std::string typeName = shimTypeName(t);
        if (typeName.empty()) return {};
        const std::string shimKey = typeName + "::" + name;
        auto sit = shims.find(shimKey + "/" + std::to_string(sig.params.size()));
        if (sit != shims.end()) return sit->second;
        // Permissive fallback: a shim registered under the bare full name still
        // binds, so an arity-only mismatch cannot turn into a missing BCL fault.
        auto nit = shims.find(shimKey);
        if (nit != shims.end()) return nit->second;
        // A Lua mod may claim the signature-free key. The body runs on the
        // emulation thread; nil means void, any other value is the return value.
        if (mods::ModHost* host = modHost()) {
            if (host->hasBclShim(shimKey)) {
                return [this, shimKey](CallContext& c) -> bool {
                    mods::ModHost* live = modHost();
                    if (!live) return false;
                    mods::Args args;
                    args.reserve(c.args.size() + 2);
                    mods::Value key;
                    key.kind = mods::Value::Str;
                    key.s = shimKey;
                    args.push_back(std::move(key));
                    if (!c.method->isStatic) {
                        Value selfValue;
                        selfValue.bits = c.self;
                        selfValue.type = c.owner;
                        selfValue.boxed = c.selfBoxed;
                        args.push_back(toModValue(selfValue));
                    }
                    for (const Value& a : c.args) args.push_back(toModValue(a));
                    mods::Result r = live->dispatch("bcl_shim", args);
                    if (!r.handled || r.values.empty()) return false;
                    c.ret = fromModValue(r.values[0]);
                    return true;
                };
            }
        }
        return {};
    };
    if (owner) {
        ClrType* shimOwner = owner->genericDef ? owner->genericDef : owner;
        m->shim = findShim(shimOwner);
        if (!m->shim && shimOwner != owner) m->shim = findShim(owner);
    }
    if (!m->shim && owner) {
        for (ClrType* base = owner->base; base && !m->shim; base = base->base) {
            m->shim = findShim(base);
        }
    }
    methodCache[key] = m;
    if (owner) owner->methods.push_back(m);
    return m;
}

MethodDesc* Runtime::instantiateMethod(MethodDesc* def,
                                       const std::vector<ClrType*>& methodArgs)
{
    if (!def) return nullptr;
    if (def->builtin) {
        MethodDesc* copy = new MethodDesc(*def);
        copy->methodArgs = methodArgs;
        copy->typeArgs = def->typeArgs;
        std::string key = def->key + "<";
        for (ClrType* a : methodArgs) key += (a ? a->key : "?") + std::string(";");
        key += ">";
        copy->key = key;
        copy->handle = 0;
        methodCache[key] = copy;
        return copy;
    }
    return buildMethod(def->assembly, def->row, def->owner, methodArgs);
}

namespace {

// ECMA-335 II.14.6: a delegate constructor is always
// `.ctor(object target, native int method)`.
bool isDelegateCtorSig(const MethodSig& sig)
{
    if (sig.params.size() != 2) return false;
    const SigType& target = sig.params[0];
    const bool targetOk = target.elem == Elem::Object || target.elem == Elem::Class;
    if (!targetOk) return false;
    if (target.resolvedType && target.resolvedType->fullName() != "System.Object") return false;
    const SigType& method = sig.params[1];
    return method.elem == Elem::I || method.elem == Elem::U ||
           method.elem == Elem::I8 || method.elem == Elem::U8;
}

// Promote a fabricated BCL type to the delegate shape the interpreter builds
// (+8 target object, +16 method handle). Sizes are re-derived by ensureLayout
// from the Delegate builtin branch; a generic instantiation also marks its
// definition so the definition's payload size is not read as zero.
void markDelegateType(Runtime& rt, ClrType* type)
{
    if (!type) return;
    ClrType* shapes[2] = {type,
                          type->kind == TypeKind::GenericInst ? type->genericDef : nullptr};
    for (ClrType* t : shapes) {
        if (!t || t->isDelegate) continue;
        t->isDelegate = true;
        t->builtinKind = Builtin::Delegate;
        t->size = 16;
        t->align = 8;
        if (t->instanceSize < 16) {
            t->instanceSize = 16;
            t->layoutDone = false;
        }
        if (!t->base || t->base->fullName() == "System.Object")
            t->base = rt.ensureBuiltinType("System.MulticastDelegate");
    }
}

} // namespace

MethodDesc* Runtime::findMethodOnType(ClrType* type, const std::string& name,
                                      const MethodSig& sig, bool staticCall,
                                      const TypeContext& ctx)
{
    (void)ctx;
    if (!type) return nullptr;
    if (type->builtin || (type->kind == TypeKind::GenericInst && type->builtin)) {
        // A fabricated BCL type whose .ctor is (object, native int) is a
        // delegate: ECMA-335 II.14.6 gives every delegate exactly that
        // constructor, and no other type family shares the shape. Deciding it
        // from the call-site signature is what makes ANY external delegate
        // type constructible (Predicate<T>, ThreadStart, MethodInvoker, user
        // delegates declared in a not-loaded assembly) without a name list.
        if (name == ".ctor" && isDelegateCtorSig(sig)) markDelegateType(*this, type);
        MethodDesc* m = makeBuiltinMethod(type, name, sig);
        return m;
    }
    ensureLayout(type);
    auto arity = sig.params.size();
    for (ClrType* walk = type; walk; walk = walk->base) {
        if (walk->builtin) break;
        ensureLayout(walk);
        for (MethodDesc* m : walk->methods) {
            if (m->name != name) continue;
            if (m->sig.params.size() != arity) continue;
            if (m->isStatic != staticCall) continue;
            bool same = true;
            for (size_t i = 0; i < arity; i++) {
                ClrType* want = i < sig.params.size() ? sig.params[i].resolvedType : nullptr;
                ClrType* have = i < m->sig.params.size() ? m->sig.params[i].resolvedType : nullptr;
                if (want && have && want != have && want->key != have->key)
                    same = false;
            }
            if (same) return m;
        }
    }
    // Interface implementation by name/signature search.
    for (ClrType* walk = type; walk; walk = walk->base) {
        for (ClrType* itf : walk->interfaces) {
            if (!itf) continue;
            for (MethodDesc* m : itf->methods) {
                if (m->name == name && m->sig.params.size() == arity) {
                    for (MethodDesc* impl : type->methods) {
                        if (impl->name == name && impl->sig.params.size() == arity &&
                            impl->isStatic == staticCall)
                            return impl;
                    }
                }
            }
        }
    }
    return nullptr;
}

MethodDesc* Runtime::resolveMethod(Assembly* assembly, u32 token, const TypeContext& ctx)
{
    if (!valid_token(token)) return nullptr;
    const Table t = table_of_token(token);
    const u32 row = row_of_token(token);
    if (t == Table::MethodDef) {
        if (assembly->methods.size() > row && assembly->methods[row]) return assembly->methods[row];
        // Find the declaring type.
        for (u32 tr = 1; tr <= assembly->md.rowCount(Table::TypeDef); tr++) {
            if (row >= assembly->md.typeDefMethodStart(tr) && row < assembly->md.typeDefMethodEnd(tr)) {
                ClrType* owner = assembly->types[tr];
                if (ctx.owner && ctx.owner->typeDefRow == tr) owner = ctx.owner;
                return buildMethod(assembly, row, owner, ctx.methodArgs);
            }
        }
        return nullptr;
    }
    if (t == Table::MemberRef) return resolveMemberRef(assembly, row, ctx);
    if (t == Table::MethodSpec) {
        const MethodSpecRow ms = assembly->md.methodSpec(row);
        if (!ms.method.valid) return nullptr;
        MethodDesc* def = resolveMethod(assembly, ms.method.token, ctx);
        if (!def) return nullptr;
        std::vector<SigType> argSigs;
        std::string err;
        if (!parseMethodSpecSig(assembly->md, ms.instantiation, argSigs, err)) {
            fault("method spec signature failed: " + err);
            return nullptr;
        }
        std::vector<ClrType*> args;
        for (const SigType& s : argSigs) args.push_back(resolveType(assembly, s, ctx));
        return instantiateMethod(def, args);
    }
    return nullptr;
}

MethodDesc* Runtime::resolveMemberRef(Assembly* assembly, u32 row, const TypeContext& ctx)
{
    if (!assembly) return nullptr;
    const MemberRefRow mr = assembly->md.memberRef(row);
    if (!mr.parent.valid) return nullptr;
    if (mr.parent.table == Table::MethodDef) return resolveMethod(assembly, mr.parent.token, ctx);
    ClrType* parent = typeFromToken(assembly, mr.parent.token, ctx);
    if (!parent) {
        fault("cannot resolve memberref parent for " + mr.name + " in " + assembly->name);
        return nullptr;
    }
    BlobView blob = assembly->md.blobAt(mr.signature);
    if (!blob.data || blob.size == 0) {
        fault("empty memberref signature for " + mr.name);
        return nullptr;
    }
    if (((blob.data[0] & 0x0F) == 0x06)) {
        FieldDesc* f = new FieldDesc();
        f->owner = parent;
        f->name = mr.name;
        f->builtin = parent->builtin;
        if (parent->builtin) {
            if (mr.name == "Zero") { f->hasBuiltinValue = true; f->builtinValue = 0; }
            else if (mr.name == "Empty") { f->hasBuiltinValue = true; f->builtinValue = allocString(u""); }
            else if (mr.name == "MinValue") { f->hasBuiltinValue = true; f->builtinValue = 0; }
            else if (mr.name == "MaxValue") {
                f->hasBuiltinValue = true;
                f->builtinValue = 0x2B2B2B2B2B2B2B3Full;
            }
        }
        return nullptr; // caller should use resolveField for fields
    }
    MethodSig rawSig;
    std::string err;
    if (!parseMethodSig(assembly->md, mr.signature, rawSig, err)) {
        fault("memberref signature failed for " + mr.name + ": " + err);
        return nullptr;
    }
    MethodSig sig = rawSig;
    TypeContext sctx;
    sctx.owner = parent;
    sctx.typeArgs = parent->kind == TypeKind::GenericInst ? parent->args : ctx.typeArgs;
    sctx.methodArgs = ctx.methodArgs;
    for (SigType& p : sig.params) p.resolvedType = resolveType(assembly, p, sctx);
    sig.ret.resolvedType = resolveType(assembly, sig.ret, sctx);
    MethodDesc* method = findMethodOnType(parent, mr.name, sig, !sig.hasThis(), sctx);
    if (!method) {
        if (parent->isInterface) {
            // Interface dispatch is resolved against the runtime object type.
            method = makeBuiltinMethod(parent, mr.name, sig);
        }
    }
    if (!method) {
        fault("unsupported method " + parent->displayName() + "::" + mr.name +
              " (memberref token " + hex(token_of(Table::MemberRef, row)) + ")");
        return nullptr;
    }
    // Fabricated/builtin declarations carry no MethodDef token; keep the source
    // MemberRef token so a missing shim can name the real row.
    if (method->builtin && method->declToken == 0) {
        method->declToken = token_of(Table::MemberRef, row);
        method->declTable = (u32)Table::MemberRef;
        method->declRid = row;
    }
    if (!method->builtin && method->owner != parent &&
        parent->kind == TypeKind::GenericInst) {
        method->owner = parent;
    }
    return method;
}

bool Runtime::assignable(ClrType* from, ClrType* to)
{
    if (from == to) return true;
    if (!from || !to) return false;
    if (to == objectType_) return true;
    if (to == arrayType_ && from->kind == TypeKind::Array) return true;
    if (from->kind == TypeKind::Array && to->kind == TypeKind::Array) {
        if (from->element == to->element) return true;
        if (from->element && to->element && !from->element->isValueType &&
            !to->element->isValueType && assignable(from->element, to->element))
            return true;
        return false;
    }
    for (ClrType* walk = from; walk; walk = walk->base) {
        if (walk == to) return true;
        for (ClrType* itf : walk->interfaces) {
            if (itf == to) return true;
            if (itf->genericDef && to->genericDef && itf->genericDef == to->genericDef)
                return true;
        }
        if (walk->genericDef && to->genericDef && walk->genericDef == to->genericDef)
            return true;
    }
    return false;
}

bool Runtime::isNumeric(ClrType* t) const
{
    if (!t) return false;
    switch (t->kind) {
    case TypeKind::Bool: case TypeKind::Char:
    case TypeKind::I1: case TypeKind::U1: case TypeKind::I2: case TypeKind::U2:
    case TypeKind::I4: case TypeKind::U4: case TypeKind::I8: case TypeKind::U8:
    case TypeKind::R4: case TypeKind::R8: case TypeKind::IntPtr: case TypeKind::UIntPtr:
        return true;
    default: return false;
    }
}

bool Runtime::isDelegateType(ClrType* type) const
{
    if (!type) return false;
    for (ClrType* walk = type; walk; walk = walk->base) {
        if (walk->isDelegate) return true;
        if (walk == delegateBase_) return true;
    }
    return false;
}

u64 Runtime::delegateMethod(u64 delegateObj) const
{
    u64 handle = 0;
    if (!delegateObj) return 0;
    if (!machine_.memory().read(delegateObj + 16, &handle, 8)) return 0;
    return handle;
}

u64 Runtime::delegateTarget(u64 delegateObj) const
{
    u64 target = 0;
    if (!delegateObj) return 0;
    machine_.memory().read(delegateObj + 8, &target, 8);
    return target;
}

bool Runtime::invokeDelegate(u64 delegateObj, std::vector<Value> args, Value& ret)
{
    if (!delegateObj) {
        throwManaged("System.NullReferenceException", "delegate is null");
        return false;
    }
    const u64 handle = delegateMethod(delegateObj);
    MethodDesc* target = methodFromHandle(handle);
    if (!target) {
        ClrType* owner = runtimeTypeOf(delegateObj);
        fault("delegate target method handle is invalid: handle " + hex(handle) +
              " on " + (owner ? owner->displayName() : std::string("<unknown>")) +
              " (method handle table holds " + std::to_string(methodHandles.size()) +
              ", target=" + hex(delegateTarget(delegateObj)) + ")");
        return false;
    }
    if (!target->builtin && !target->isStatic) {
        return invokeManagedSync(target, delegateTarget(delegateObj), std::move(args), ret);
    }
    return invokeManagedSync(target, 0, std::move(args), ret);
}

bool Runtime::loadBody(MethodDesc* method)
{
    if (!method || method->builtin) return true;
    if (method->bodyLoaded) return !method->bodyBroken;
    method->bodyLoaded = true;
    if (method->isPinvoke || method->isAbstract) return true;
    MethodBodyInfo body;
    if (!method->assembly->md.methodBody(method->row, body) || !body.il) {
        // A method with RVA 0 and no pinvoke/abstract flag is a runtime
        // internal that this subset does not provide.
        method->bodyBroken = true;
        fault("no IL body for " + method->displayName() + " token " + hex(method->token));
        return false;
    }
    method->il = body.il;
    method->ilSize = body.ilSize;
    method->maxStack = body.maxStack;
    method->eh = body.clauses;
    method->localSigToken = body.localSigToken;
    if (body.localSigToken) {
        const Table t = table_of_token(body.localSigToken);
        const u32 row = row_of_token(body.localSigToken);
        if (t == Table::StandAloneSig && row <= method->assembly->md.rowCount(Table::StandAloneSig)) {
            const u32 blob = method->assembly->md.readColumn(Table::StandAloneSig, row, 0);
            LocalSig lsig;
            std::string err;
            if (parseLocalSig(method->assembly->md, blob, lsig, err))
                method->localSigTypes = lsig.locals;
            else
                fault("local signature failed for " + method->displayName() + ": " + err);
        }
    }
    return true;
}

bool Runtime::init(std::string& err)
{
    // Primitive universe.
    objectType_ = primitiveType(Elem::Object);
    stringType_ = primitiveType(Elem::String);
    for (Elem e : {Elem::Void, Elem::Bool, Elem::Char, Elem::I1, Elem::U1, Elem::I2,
                   Elem::U2, Elem::I4, Elem::U4, Elem::I8, Elem::U8, Elem::R4,
                   Elem::R8, Elem::I, Elem::U})
        primitiveType(e);
    arrayType_ = ensureBuiltinType("System.Array");
    arrayType_->size = 8;
    valueTypeBase_ = ensureBuiltinType("System.ValueType");
    enumBase_ = ensureBuiltinType("System.Enum");
    delegateBase_ = ensureBuiltinType("System.Delegate");
    exceptionType_ = ensureBuiltinType("System.Exception");
    typeType_ = ensureBuiltinType("System.Type");

    if (!machine_.memory().map(frameBase_, frameCapacity_, PERM_RW)) {
        err = "cannot map managed frame arena";
        return false;
    }

    Assembly* main = loadAssemblyBytes(machine_.image().data, machine_.samplePath(),
                                       machine_.samplePath(), err, true);
    if (!main) return false;
    envVars["APPDATA"] = "C:\\Users\\david\\AppData\\Roaming";
    envVars["LOCALAPPDATA"] = "C:\\Users\\david\\AppData\\Local";
    envVars["USERPROFILE"] = "C:\\Users\\david";
    envVars["USERNAME"] = "david";
    envVars["COMPUTERNAME"] = machine_.profile().computerName;
    envVars["TEMP"] = "C:\\Users\\david\\AppData\\Local\\Temp";
    envVars["TMP"] = "C:\\Users\\david\\AppData\\Local\\Temp";
    envVars["SystemRoot"] = "C:\\Windows";
    envVars["windir"] = "C:\\Windows";
    envVars["PROCESSOR_ARCHITECTURE"] = "AMD64";
    envVars["PUBLIC"] = "C:\\Users\\Public";
    envVars["ProgramData"] = "C:\\ProgramData";
    envVars["ProgramFiles"] = "C:\\Program Files";
    envVars["CommonProgramFiles"] = "C:\\Program Files\\Common Files";
    // Later registration wins, so the dedicated units must install after the
    // base block: bcl_io's MemoryStream shims carry the array write-back the
    // array-backed ctor needs, and support.cpp's older pair would shadow them.
    installExceptionShims();
    installShims();
    if (!executeEntry()) {
        if (fault_.empty()) fault_ = "failed to start managed entry point";
        err = fault_;
        return false;
    }
    inited_ = true;
    return true;
}

bool Runtime::resolveEntry()
{
    if (entryResolved) return entryMethod != nullptr;
    entryResolved = true;
    if (!mainAssembly_) return false;
    const u32 token = mainAssembly_->entryToken;
    if (table_of_token(token) != Table::MethodDef) {
        fault("managed entry token " + hex(token) + " is not a MethodDef");
        return false;
    }
    TypeContext ctx;
    entryMethod = resolveMethod(mainAssembly_, token, ctx);
    if (!entryMethod) {
        fault("managed entry token " + hex(token) + " could not be resolved");
        return false;
    }
    return true;
}

bool Runtime::executeEntry()
{
    if (!resolveEntry()) return false;
    MethodDesc* m = entryMethod;
    std::vector<Value> args;
    if (!m->sig.params.empty()) {
        if (m->sig.params.size() == 1) {
            ClrType* p = resolveType(m->assembly, m->sig.params[0], TypeContext{});
            if (p && p->kind == TypeKind::Array && p->element == stringType_) {
                const u64 arr = allocArray(stringType_, (u32)commandLineArgs.size());
                for (size_t i = 0; i < commandLineArgs.size() && arr; i++) {
                    const u64 s = allocString(commandLineArgs[i]);
                    writeGuest<u64>(arr + 24 + i * 8, s);
                }
                args.push_back(Value{arr, p, false});
            } else {
                fault("unsupported Main signature: parameter is not string[]");
                return false;
            }
        } else {
            fault("unsupported Main signature: " + std::to_string(m->sig.params.size()) +
                  " parameters");
            return false;
        }
    }
    if (!pushFrame(m, std::move(args), nullptr)) return false;
    started_ = true;
    // The entry type's initializer is not run here. ECMA-335 II.10.5.3 runs it
    // at the first static access, which the interpreter performs at that
    // instruction; a host-side pre-run would move a failing initializer's throw
    // outside the entry body, where its own try/catch cannot see it.
    notice("clr: entry " + m->displayName());
    return true;
}

void Runtime::run(u64 budget)
{
    if (!inited_ || faulted_ || finished_) return;
    if (!started_) {
        if (!executeEntry()) return;
    }
    u64 n = 0;
    while (n < budget && !finished_ && !faulted_ && !stopRequested()) {
        const bool ok = step();
        ticks_++;
        n++;
        if (pendingException_ != 0) {
            if (!beginUnwind(nullptr, pendingException_)) break;
        } else if (!ok) {
            break;
        }
    }
    if (frames_.empty() && !finished_ && !faulted_) {
        finished_ = true;
        exitCode_ = lastExitCode;
    }
}

bool Runtime::stopRequested() const
{
    return machine_.managedStopRequested();
}

} // namespace emu::clr
