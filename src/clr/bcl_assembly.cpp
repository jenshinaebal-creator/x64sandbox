// System.Reflection surface beyond assembly identity: calling/entry assembly
// discovery, AssemblyName/Module handles, the Type member lookup family,
// Activator, and the member descriptors that can invoke back into the
// interpreter (MethodInfo/ConstructorInfo/FieldInfo/PropertyInfo).
//
// Descriptor layouts, matching what makeMethodObject/makeTypeObject already
// write:
//   Assembly        +8  index into Runtime::assemblies (1-based)
//   Module          +8  same index
//   Type            +8  ClrType id
//   Method/ctor     +8  method handle (Runtime::methodHandle)
//   FieldInfo       +8  field handle (Runtime::fieldHandle)
//   PropertyInfo    +8  owner ClrType id, +16 name string address
//   AssemblyName    +8  assembly index, +16 simple name string
#include "clr/runtime.h"

#include "clr/text.h"
#include "runtime/machine.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <set>
#include <string>
#include <vector>

namespace emu::clr {

namespace {

Value& argAt(CallContext& c, size_t i) { return c.args[i]; }
u64 argU64(CallContext& c, size_t i) { return argAt(c, i).bits; }
s32 argS32(CallContext& c, size_t i) { return (s32)argAt(c, i).bits; }

std::string argUtf8(CallContext& c, size_t i)
{
    return utf16ToUtf8(c.rt.readString(argAt(c, i).bits));
}

void retVoid(CallContext& c) { c.ret = Value{}; }
void retInt(CallContext& c, Elem e, u64 v) { c.ret = Value{v, c.rt.primitiveType(e)}; }
void retBool(CallContext& c, bool v) { retInt(c, Elem::Bool, v ? 1 : 0); }
void retStr(CallContext& c, const std::u16string& s)
{
    c.ret = Value{c.rt.allocString(s), c.rt.stringType(), false};
}
void retUtf8(CallContext& c, const std::string& s) { retStr(c, utf8ToUtf16(s)); }
void retObj(CallContext& c, u64 obj, ClrType* t) { c.ret = Value{obj, t, false}; }
void retNullObj(CallContext& c, const char* typeName)
{
    c.ret = Value{0, c.rt.ensureBuiltinType(typeName), false};
}

// Primitives are carried by value as well even though the type record only
// sets isPrimitive for them.
bool byValue(ClrType* t) { return t && (t->isValueType || t->isPrimitive); }

bool readArray(Runtime& rt, u64 arr, u64& len, ClrType*& elem, u32& elemSize)
{
    len = 0;
    elem = nullptr;
    elemSize = 0;
    if (!arr) return false;
    u32 elemId = 0;
    if (!rt.readGuest<u64>(arr + 16, len)) return false;
    if (!rt.readGuest<u32>(arr + 8, elemId)) return false;
    if (!rt.readGuest<u32>(arr + 12, elemSize)) return false;
    elem = rt.typeFromId(elemId);
    return true;
}

Value arrayGet(Runtime& rt, u64 arr, u64 index)
{
    Value out;
    u64 len = 0;
    ClrType* elem = nullptr;
    u32 elemSize = 0;
    if (!readArray(rt, arr, len, elem, elemSize) || index >= len) return out;
    if (!elem) elem = rt.objectType();
    rt.readMemoryValue(rt.frame(), elem, arr + 24 + index * elemSize, out);
    return out;
}

u64 makeArrayOf(Runtime& rt, ClrType* elem, const std::vector<u64>& objects)
{
    const u64 arr = rt.allocArray(elem, (u32)objects.size());
    if (!arr) return 0;
    for (size_t i = 0; i < objects.size(); i++) {
        rt.writeGuest<u64>(arr + 24 + i * 8, objects[i]);
    }
    return arr;
}

Assembly* callingAssembly(Runtime& rt)
{
    const std::string name = rt.assemblyName();
    Assembly* a = name.empty() ? nullptr : rt.findAssembly(name);
    return a ? a : rt.findAssembly("mscorlib");
}

// ---- descriptor construction -----------------------------------------
// FieldInfo, PropertyInfo, AssemblyName and Module are inert builtins with no
// payload, so their identity lives host-side keyed by guest address.
std::map<u64, FieldDesc*> fieldObjects;

struct PropertyRef {
    ClrType* owner = nullptr;
    std::string name;
};
std::map<u64, PropertyRef> propertyObjects;

struct NameRef {
    std::string simple;
    std::string full;
};
std::map<u64, NameRef> assemblyNames;
std::map<u64, std::string> moduleNames;

u64 makeFieldObject(Runtime& rt, FieldDesc* field)
{
    if (!field) return 0;
    ClrType* t = rt.ensureBuiltinType("System.Reflection.FieldInfo");
    rt.ensureLayout(t);
    const u64 obj = rt.allocObject(t);
    if (!obj) return 0;
    fieldObjects[obj] = field;
    return obj;
}

// An instance field address is <object>+8+offset; the descriptor helpers take
// the payload base, so skip the object header here (a byref receiver already
// points at the payload).
u64 fieldBase(const FieldDesc* f, const Value& self)
{
    if (!f || f->isStatic || !self.bits) return self.bits;
    return self.address ? self.bits : self.bits + 8;
}

FieldDesc* fieldFromObject(Runtime& rt, u64 obj)
{
    (void)rt;
    auto it = fieldObjects.find(obj);
    return it == fieldObjects.end() ? nullptr : it->second;
}

u64 makePropertyObject(Runtime& rt, ClrType* owner, const std::string& name)
{
    if (!owner) return 0;
    ClrType* t = rt.ensureBuiltinType("System.Reflection.PropertyInfo");
    rt.ensureLayout(t);
    const u64 obj = rt.allocObject(t);
    if (!obj) return 0;
    propertyObjects[obj] = PropertyRef{owner, name};
    return obj;
}

std::string propertyName(Runtime& rt, u64 obj)
{
    (void)rt;
    auto it = propertyObjects.find(obj);
    return it == propertyObjects.end() ? std::string() : it->second.name;
}

ClrType* propertyOwner(Runtime& rt, u64 obj)
{
    (void)rt;
    auto it = propertyObjects.find(obj);
    return it == propertyObjects.end() ? nullptr : it->second.owner;
}

// Boxes a scalar. Runtime::boxValue takes the scalar itself for primitives
// (its payload argument is the value, not a pointer to one).
Value boxScalar(CallContext& c, ClrType* type, u64 bits)
{
    const u64 boxed = c.rt.boxValue(type, bits);
    Value v{boxed, type, false};
    v.boxed = true;
    return v;
}

// AssemblyName carries its simple name at +8 and the display name at +16.
u64 makeAssemblyNameObject(Runtime& rt, Assembly* a)
{
    if (!a) return 0;
    ClrType* t = rt.ensureBuiltinType("System.Reflection.AssemblyName");
    rt.ensureLayout(t);
    const u64 obj = rt.allocObject(t);
    if (!obj) return 0;
    assemblyNames[obj] = NameRef{a->name, a->name + ", Version=" + a->version +
                                               ", Culture=neutral, PublicKeyToken=null"};
    return obj;
}

u64 makeAssemblyNameObject(Runtime& rt, const std::string& name)
{
    ClrType* t = rt.ensureBuiltinType("System.Reflection.AssemblyName");
    rt.ensureLayout(t);
    const u64 obj = rt.allocObject(t);
    if (!obj) return 0;
    assemblyNames[obj] = NameRef{name, name + ", Version=4.0.0.0, Culture=neutral, "
                                       "PublicKeyToken=null"};
    return obj;
}

std::string assemblyNameField(Runtime& rt, u64 obj, bool simple)
{
    (void)rt;
    auto it = assemblyNames.find(obj);
    if (it == assemblyNames.end()) return std::string();
    return simple ? it->second.simple : it->second.full;
}

// ---- argument marshalling for reflective invocation -------------------
// MethodDesc signatures come out of metadata unresolved; resolve on first use
// and cache in the SigType so repeated reflection calls do not redo the walk.
ClrType* paramTypeOf(CallContext& c, MethodDesc* m, size_t i)
{
    if (!m || i >= m->sig.params.size()) return nullptr;
    SigType& sig = m->sig.params[i];
    if (sig.resolvedType) return sig.resolvedType;
    TypeContext ctx;
    ctx.owner = m->owner;
    ctx.typeArgs = m->typeArgs;
    ctx.methodArgs = m->methodArgs;
    sig.resolvedType = c.rt.resolveType(m->assembly, sig, ctx);
    return sig.resolvedType;
}

ClrType* returnTypeOf(CallContext& c, MethodDesc* m)
{
    if (!m) return nullptr;
    SigType& sig = m->sig.ret;
    if (sig.resolvedType) return sig.resolvedType;
    TypeContext ctx;
    ctx.owner = m->owner;
    ctx.typeArgs = m->typeArgs;
    ctx.methodArgs = m->methodArgs;
    sig.resolvedType = c.rt.resolveType(m->assembly, sig, ctx);
    return sig.resolvedType;
}

// A reflected argument can arrive as a direct reference or as an address of a
// stack slot holding one (a byref-style temp). Normalise to the reference.
u64 refOf(Runtime& rt, const Value& v)
{
    if (!v.bits) return 0;
    if (!v.address) return v.bits;
    u64 ref = 0;
    if (!rt.readGuest(v.bits, &ref, 8)) return v.bits;
    return ref;
}

bool marshalArgs(CallContext& c, MethodDesc* m, const std::vector<Value>& raw,
                 std::vector<Value>& out)
{
    out.clear();
    for (size_t i = 0; i < m->sig.params.size(); i++) {
        ClrType* pt = paramTypeOf(c, m, i);
        Value v = i < raw.size() ? raw[i] : Value{};
        if (pt && pt->kind == TypeKind::ByRef) {
            ClrType* inner = pt->element;
            const u32 size = byValue(inner) ? (inner->size ? inner->size : 8) : 8;
            const u64 tmp = c.rt.frameAlloc(c.rt.frame(), size, 8);
            if (v.bits && v.boxed) {
                std::vector<u8> bytes(size, 0);
                c.rt.readGuest(v.bits + 8, bytes.data(), size);
                c.rt.writeGuest(tmp, bytes.data(), size);
            }
            out.push_back(Value{tmp, inner, true});
        } else if (byValue(pt) && !pt->isPrimitive) {
            const u32 size = pt->size ? pt->size : 8;
            const u64 slot = c.rt.frameAlloc(c.rt.frame(), size, 8);
            if (slot) {
                std::vector<u8> bytes(size, 0);
                if (v.boxed && v.bits) c.rt.readGuest(v.bits + 8, bytes.data(), size);
                c.rt.writeGuest(slot, bytes.data(), size);
            }
            out.push_back(Value{slot, pt, false});
        } else if (pt && pt->isPrimitive && v.bits) {
            // A boxed primitive arrives as an object reference: read its payload.
            const u64 ref = refOf(c.rt, v);
            ClrType* actual = ref ? c.rt.runtimeTypeOf(ref) : nullptr;
            if (actual && actual->isPrimitive) {
                u64 bits = 0;
                c.rt.readGuest(ref + 8, &bits, actual->size ? actual->size : 8);
                out.push_back(Value{bits, pt});
            } else {
                out.push_back(Value{v.bits, pt});
            }
        } else {
            out.push_back(Value{v.bits, pt ? pt : c.rt.objectType(), false});
        }
    }
    return true;
}

void retInvocationResult(CallContext& c, MethodDesc* m, const Value& out)
{
    if (!m || m->sig.ret.elem == Elem::Void) {
        retNullObj(c, "System.Object");
        return;
    }
    ClrType* rt = returnTypeOf(c, m);
    if (rt && rt->isPrimitive) {
        c.ret = boxScalar(c, rt, out.bits);
        return;
    }
    if (rt && rt->isValueType) {
        const u64 boxed = c.rt.boxValue(rt, out.bits);
        Value v{boxed, rt, false};
        v.boxed = true;
        c.ret = v;
        return;
    }
    c.ret = Value{out.bits, rt ? rt : c.rt.objectType(), false};
}

bool invokeReflected(CallContext& c, MethodDesc* m, u64 target, const std::vector<Value>& raw,
                     Value& out)
{
    if (!m) {
        c.rt.throwManaged("System.NullReferenceException", "member not found");
        return false;
    }
    std::vector<Value> args;
    marshalArgs(c, m, raw, args);
    if (m->isStatic) return c.rt.invokeManagedSync(m, 0, std::move(args), out);
    return c.rt.invokeManagedSync(m, target, std::move(args), out);
}

std::vector<Value> arrayElements(Runtime& rt, u64 arr)
{
    std::vector<Value> out;
    u64 len = 0;
    ClrType* elem = nullptr;
    u32 elemSize = 0;
    if (!readArray(rt, arr, len, elem, elemSize)) return out;
    for (u64 i = 0; i < len; i++) out.push_back(arrayGet(rt, arr, i));
    return out;
}

} // namespace


// ---- install-shaped environment ---------------------------------------
// A packer that locates its own image asks Assembly.Location/CodeBase for a
// Windows path and then probes that path in the virtual file system. Report a
// stable install path and stage the loaded bytes there, so File.Exists and
// File.ReadAllBytes answer for the same file the CLR reported.
// The emulated process runs from the sandbox profile's working directory, so
// the image reports itself next to it and is staged there.
std::string installDir(CallContext& c)
{
    std::string dir = c.rt.machine().env().currentDir();
    if (dir.empty()) dir = "C:\\Users\\david\\Desktop";
    if (dir.back() == '\\') dir.pop_back();
    return dir + "\\";
}

std::string installNameFor(const Assembly& a)
{
    std::string name = a.name.empty() ? std::string("sample") : a.name;
    return name + ".exe";
}

std::string locationFor(CallContext& c, const Assembly& a)
{
    return installDir(c) + installNameFor(a);
}

std::string codeBaseFor(CallContext& c, const Assembly& a)
{
    std::string path = locationFor(c, a);
    for (char& ch : path) {
        if (ch == '\\') ch = '/';
    }
    return "file:///" + path;
}

void stageSelf(CallContext& c, Assembly* a)
{
    if (!a || a->pe.data.empty()) return;
    static std::set<std::string> staged;
    const std::string path = locationFor(c, *a);
    if (!staged.insert(path).second) return;
    auto& env = c.rt.machine().env();
    if (!env.readFile(path)) env.writeFile(path, a->pe.data);
}

void installAssemblyShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add)
{
    // ---- assembly location / staging ------------------------------------
    add("System.Reflection.Assembly::get_Location/0", [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        if (!a) { retUtf8(c, std::string()); return true; }
        stageSelf(c, a);
        retUtf8(c, locationFor(c, *a));
        return true;
    });
    add("System.Reflection.Assembly::get_CodeBase/0", [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        if (!a) { retUtf8(c, std::string()); return true; }
        stageSelf(c, a);
        retUtf8(c, codeBaseFor(c, *a));
        return true;
    });
    add("System.Reflection.Assembly::get_EscapedCodeBase/0", [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        if (!a) { retUtf8(c, std::string()); return true; }
        stageSelf(c, a);
        retUtf8(c, codeBaseFor(c, *a));
        return true;
    });

    // ---- AppDomain -------------------------------------------------------
    add("System.AppDomain::get_BaseDirectory/0", [](CallContext& c) {
        retUtf8(c, installDir(c));
        return true;
    });
    add("System.AppDomain::GetAssemblies/0", [](CallContext& c) {
        ClrType* asmType = c.rt.ensureBuiltinType("System.Reflection.Assembly");
        std::vector<u64> objects;
        if (Assembly* main = callingAssembly(c.rt)) objects.push_back(c.rt.makeAssemblyObject(main));
        if (Assembly* core = c.rt.findAssembly("mscorlib"))
            objects.push_back(c.rt.makeAssemblyObject(core));
        const u64 arr = makeArrayOf(c.rt, asmType, objects);
        c.ret = Value{arr, c.rt.arrayType(asmType), false};
        return true;
    });
    add("System.AppDomain::get_SetupInformation/0", [](CallContext& c) {
        ClrType* t = c.rt.ensureBuiltinType("System.AppDomainSetup");
        c.rt.ensureLayout(t);
        retObj(c, c.rt.allocObject(t), t);
        return true;
    });
    add("System.AppDomainSetup::get_ApplicationBase/0", [](CallContext& c) {
        (void)argAt(c, 0);
        retUtf8(c, installDir(c));
        return true;
    });
    add("System.AppDomainSetup::get_TargetFrameworkName/0", [](CallContext& c) {
        retUtf8(c, ".NETFramework,Version=v4.0");
        return true;
    });
    add("System.AppDomainSetup::get_ConfigurationFile/0", [](CallContext& c) {
        retUtf8(c, installDir(c) + "installer.exe.config");
        return true;
    });

    // ---- command line ----------------------------------------------------
    add("System.Environment::GetCommandLineArgs/0", [](CallContext& c) {
        ClrType* strType = c.rt.stringType();
        std::vector<std::string> parts;
        if (Assembly* main = callingAssembly(c.rt)) parts.push_back(locationFor(c, *main));
        for (const std::u16string& extra : c.rt.commandLineArgs)
            parts.push_back(utf16ToUtf8(extra));
        const u64 arr = c.rt.allocArray(strType, (u32)parts.size());
        if (arr) {
            for (size_t i = 0; i < parts.size(); i++)
                c.rt.writeGuest<u64>(arr + 24 + i * 8, c.rt.allocString(utf8ToUtf16(parts[i])));
        }
        c.ret = Value{arr, c.rt.arrayType(strType), false};
        return true;
    });

    // ---- assembly discovery ---------------------------------------------
    add("System.Reflection.Assembly::GetCallingAssembly/0", [](CallContext& c) {
        Assembly* a = callingAssembly(c.rt);
        retObj(c, c.rt.makeAssemblyObject(a),
               c.rt.ensureBuiltinType("System.Reflection.Assembly"));
        return true;
    });
    add("System.Reflection.Assembly::GetEntryAssembly/0", [](CallContext& c) {
        Assembly* a = callingAssembly(c.rt);
        retObj(c, c.rt.makeAssemblyObject(a),
               c.rt.ensureBuiltinType("System.Reflection.Assembly"));
        return true;
    });
    add("System.Reflection.Assembly::get_CodeBase/0", [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        retUtf8(c, a ? ("file:///" + a->path) : std::string());
        return true;
    });
    add("System.Reflection.Assembly::get_EscapedCodeBase/0", [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        retUtf8(c, a ? ("file:///" + a->path) : std::string());
        return true;
    });
    add("System.Reflection.Assembly::get_ManifestModule/0", [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        ClrType* t = c.rt.ensureBuiltinType("System.Reflection.Module");
        c.rt.ensureLayout(t);
        u64 obj = 0;
        if (a) {
            obj = c.rt.allocObject(t);
            if (obj) moduleNames[obj] = a->name + ".dll";
        }
        retObj(c, obj, t);
        return true;
    });
    add("System.Reflection.Assembly::GetName/0", [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        retObj(c, makeAssemblyNameObject(c.rt, a),
               c.rt.ensureBuiltinType("System.Reflection.AssemblyName"));
        return true;
    });
    add("System.Reflection.AssemblyName::get_Name/0", [](CallContext& c) {
        retUtf8(c, assemblyNameField(c.rt, c.self, true));
        return true;
    });
    add("System.Reflection.AssemblyName::ToString/0", [](CallContext& c) {
        retUtf8(c, assemblyNameField(c.rt, c.self, false));
        return true;
    });
    add("System.Reflection.AssemblyName::get_FullName/0", [](CallContext& c) {
        retUtf8(c, assemblyNameField(c.rt, c.self, false));
        return true;
    });
    add("System.Reflection.Module::get_Name/0", [](CallContext& c) {
        auto it = moduleNames.find(c.self);
        retUtf8(c, it == moduleNames.end() ? std::string() : it->second);
        return true;
    });
    add("System.Reflection.Module::get_FullyQualifiedName/0", [](CallContext& c) {
        auto it = moduleNames.find(c.self);
        retUtf8(c, it == moduleNames.end() ? std::string() : it->second);
        return true;
    });
    add("System.Reflection.Assembly::GetReferencedAssemblies/0", [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        ClrType* nameType = c.rt.ensureBuiltinType("System.Reflection.AssemblyName");
        std::vector<u64> objects;
        if (a) {
            const u32 rows = a->md.rowCount(Table::AssemblyRef);
            for (u32 row = 1; row <= rows; row++) {
                const AssemblyRefRow ref = a->md.assemblyRef(row);
                Assembly* resolved = c.rt.findAssembly(ref.name);
                objects.push_back(resolved ? makeAssemblyNameObject(c.rt, resolved)
                                           : makeAssemblyNameObject(c.rt, ref.name));
            }
        }
        const u64 arr = makeArrayOf(c.rt, nameType, objects);
        c.ret = Value{arr, c.rt.arrayType(nameType), false};
        return true;
    });
    add("System.Reflection.Assembly::GetExportedTypes/0", [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        ClrType* typeType = c.rt.ensureBuiltinType("System.Type");
        std::vector<u64> objects;
        if (a) {
            for (size_t i = 1; i < a->types.size(); i++) {
                ClrType* t = a->types[i];
                if (!t || t->name == "<Module>") continue;
                objects.push_back(c.rt.makeTypeObject(t));
            }
        }
        const u64 arr = makeArrayOf(c.rt, typeType, objects);
        c.ret = Value{arr, c.rt.arrayType(typeType), false};
        return true;
    });

    // ---- System.Type member lookup --------------------------------------
    add("System.Type::GetTypeFromProgID/1", [](CallContext& c) {
        // No COM activation in this subset; the probe is answered with null.
        (void)argUtf8(c, 0);
        retNullObj(c, "System.Type");
        return true;
    });
    add("System.Type::GetMethods/0", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        ClrType* mi = c.rt.ensureBuiltinType("System.Reflection.MethodInfo");
        std::vector<u64> objects;
        if (t) {
            c.rt.ensureLayout(t);
            for (MethodDesc* m : t->methods) objects.push_back(c.rt.makeMethodObject(m));
        }
        const u64 arr = makeArrayOf(c.rt, mi, objects);
        c.ret = Value{arr, c.rt.arrayType(mi), false};
        return true;
    });
    add("System.Type::GetConstructors/0", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        ClrType* ci = c.rt.ensureBuiltinType("System.Reflection.ConstructorInfo");
        std::vector<u64> objects;
        if (t) {
            c.rt.ensureLayout(t);
            for (MethodDesc* m : t->methods) {
                if (m->isCtor && !m->isStatic) objects.push_back(c.rt.makeMethodObject(m));
            }
        }
        const u64 arr = makeArrayOf(c.rt, ci, objects);
        c.ret = Value{arr, c.rt.arrayType(ci), false};
        return true;
    });
    add("System.Type::GetConstructor/1", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        // The public overload takes Type[]; a raw arity is accepted too.
        s32 want = argS32(c, 0);
        if (argAt(c, 0).type && argAt(c, 0).type->kind == TypeKind::Array)
            want = (s32)arrayElements(c.rt, argU64(c, 0)).size();
        ClrType* ci = c.rt.ensureBuiltinType("System.Reflection.ConstructorInfo");
        u64 obj = 0;
        if (t) {
            c.rt.ensureLayout(t);
            for (MethodDesc* m : t->methods) {
                if (!m->isCtor || m->isStatic) continue;
                if (want >= 0 && (s32)m->sig.params.size() != want) continue;
                obj = c.rt.makeMethodObject(m);
                break;
            }
        }
        retObj(c, obj, ci);
        return true;
    });
    add("System.Type::GetField/1", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        const std::string name = argUtf8(c, 0);
        FieldDesc* found = nullptr;
        if (t) {
            c.rt.ensureLayout(t);
            for (FieldDesc* f : t->fields) {
                if (f->name == name) { found = f; break; }
            }
        }
        retObj(c, makeFieldObject(c.rt, found),
               c.rt.ensureBuiltinType("System.Reflection.FieldInfo"));
        return true;
    });
    add("System.Type::GetFields/0", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        ClrType* fi = c.rt.ensureBuiltinType("System.Reflection.FieldInfo");
        std::vector<u64> objects;
        if (t) {
            c.rt.ensureLayout(t);
            for (FieldDesc* f : t->fields) objects.push_back(makeFieldObject(c.rt, f));
        }
        const u64 arr = makeArrayOf(c.rt, fi, objects);
        c.ret = Value{arr, c.rt.arrayType(fi), false};
        return true;
    });
    add("System.Type::GetProperty/1", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        const std::string name = argUtf8(c, 0);
        retObj(c, makePropertyObject(c.rt, t, name),
               c.rt.ensureBuiltinType("System.Reflection.PropertyInfo"));
        return true;
    });
    add("System.Type::GetProperties/0", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        ClrType* pi = c.rt.ensureBuiltinType("System.Reflection.PropertyInfo");
        std::vector<u64> objects;
        if (t) {
            c.rt.ensureLayout(t);
            std::vector<std::string> names;
            for (MethodDesc* m : t->methods) {
                if (m->name.rfind("get_", 0) != 0 || m->sig.params.size() != 0) continue;
                const std::string prop = m->name.substr(4);
                if (std::find(names.begin(), names.end(), prop) != names.end()) continue;
                names.push_back(prop);
                objects.push_back(makePropertyObject(c.rt, t, prop));
            }
        }
        const u64 arr = makeArrayOf(c.rt, pi, objects);
        c.ret = Value{arr, c.rt.arrayType(pi), false};
        return true;
    });
    add("System.Type::GetInterfaces/0", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        ClrType* typeType = c.rt.ensureBuiltinType("System.Type");
        std::vector<u64> objects;
        if (t) {
            for (ClrType* i : t->interfaces) objects.push_back(c.rt.makeTypeObject(i));
        }
        const u64 arr = makeArrayOf(c.rt, typeType, objects);
        c.ret = Value{arr, c.rt.arrayType(typeType), false};
        return true;
    });
    add("System.Type::get_IsAbstract/0", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retBool(c, t && (t->flags & TD_ABSTRACT) != 0);
        return true;
    });
    add("System.Type::get_IsSealed/0", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        retBool(c, t && (t->flags & TD_SEALED) != 0);
        return true;
    });
    add("System.Type::GetMember/1", [](CallContext& c) {
        // A member of any kind is offered as a MethodInfo when one matches by
        // name, otherwise the lookup answers empty.
        ClrType* t = c.rt.typeFromObject(c.self);
        const std::string name = argUtf8(c, 0);
        ClrType* mi = c.rt.ensureBuiltinType("System.Reflection.MethodInfo");
        std::vector<u64> objects;
        if (t) {
            c.rt.ensureLayout(t);
            for (MethodDesc* m : t->methods) {
                if (m->name != name) continue;
                objects.push_back(c.rt.makeMethodObject(m));
            }
        }
        const u64 arr = makeArrayOf(c.rt, mi, objects);
        c.ret = Value{arr, c.rt.arrayType(mi), false};
        return true;
    });
    add("System.Type::InvokeMember/5", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(c.self);
        const std::string name = argUtf8(c, 0);
        const u64 target = argU64(c, 3);
        const u64 argsArr = argU64(c, 4);
        std::vector<Value> raw = arrayElements(c.rt, argsArr);
        MethodDesc* m = nullptr;
        MethodDesc* fallback = nullptr;
        if (t) {
            c.rt.ensureLayout(t);
            for (MethodDesc* cand : t->methods) {
                if (cand->name != name) continue;
                if ((int)cand->sig.params.size() != (int)raw.size()) {
                    if (!fallback) fallback = cand;
                    continue;
                }
                m = cand;
                break;
            }
        }
        if (!m) m = fallback;
        if (!m) {
            retNullObj(c, "System.Object");
            return true;
        }
        Value out;
        if (!invokeReflected(c, m, target, raw, out)) return true;
        retInvocationResult(c, m, out);
        return true;
    });

    // ---- Activator -------------------------------------------------------
    add("System.Activator::CreateInstance/1", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(argU64(c, 0));
        if (!t) { retNullObj(c, "System.Object"); return true; }
        c.rt.ensureLayout(t);
        MethodDesc* ctor = nullptr;
        for (MethodDesc* m : t->methods) {
            if (m->isCtor && !m->isStatic && m->sig.params.empty()) { ctor = m; break; }
        }
        if (ctor && !t->builtin) {
            const u64 obj = c.rt.allocObject(t);
            Value out;
            if (obj && c.rt.invokeManagedSync(ctor, obj, {}, out)) {
                retObj(c, obj, t);
                return true;
            }
            retNullObj(c, "System.Object");
            return true;
        }
        const u64 obj = c.rt.allocObject(t);
        if (ctor && obj) {
            Value out;
            c.rt.invokeManagedSync(ctor, obj, {}, out);
        }
        retObj(c, obj, t);
        return true;
    });
    add("System.Activator::CreateInstance/2", [](CallContext& c) {
        ClrType* t = c.rt.typeFromObject(argU64(c, 0));
        if (!t) { retNullObj(c, "System.Object"); return true; }
        c.rt.ensureLayout(t);
        std::vector<Value> raw = arrayElements(c.rt, argU64(c, 1));
        MethodDesc* ctor = nullptr;
        for (MethodDesc* m : t->methods) {
            if (m->isCtor && !m->isStatic &&
                m->sig.params.size() == raw.size()) { ctor = m; break; }
        }
        const u64 obj = c.rt.allocObject(t);
        if (ctor && obj) {
            std::vector<Value> args;
            marshalArgs(c, ctor, raw, args);
            Value out;
            c.rt.invokeManagedSync(ctor, obj, std::move(args), out);
        }
        retObj(c, obj, t);
        return true;
    });

    // ---- reflective invocation ------------------------------------------
    const std::function<bool(CallContext&)> methodInvoke = [](CallContext& c) {
        MethodDesc* m = c.rt.methodFromObject(c.self);
        const u64 target = argU64(c, 0);
        std::vector<Value> raw = arrayElements(c.rt, argU64(c, 1));
        Value out;
        if (!invokeReflected(c, m, target, raw, out)) return true;
        retInvocationResult(c, m, out);
        return true;
    };
    add("System.Reflection.MethodBase::Invoke/2", methodInvoke);
    add("System.Reflection.MethodInfo::Invoke/2", methodInvoke);
    add("System.Reflection.MethodInfo::Invoke/3", methodInvoke);
    add("System.Reflection.ConstructorInfo::Invoke/1", [](CallContext& c) {
        MethodDesc* m = c.rt.methodFromObject(c.self);
        if (!m) { retNullObj(c, "System.Object"); return true; }
        std::vector<Value> raw = arrayElements(c.rt, argU64(c, 0));
        ClrType* owner = m->owner;
        const u64 obj = owner ? c.rt.allocObject(owner) : 0;
        std::vector<Value> args;
        marshalArgs(c, m, raw, args);
        Value out;
        c.rt.invokeManagedSync(m, obj, std::move(args), out);
        retObj(c, obj, owner ? owner : c.rt.objectType());
        return true;
    });
    add("System.Reflection.ConstructorInfo::Invoke/3", [](CallContext& c) {
        MethodDesc* m = c.rt.methodFromObject(c.self);
        if (!m) { retNullObj(c, "System.Object"); return true; }
        std::vector<Value> raw = arrayElements(c.rt, argU64(c, 0));
        ClrType* owner = m->owner;
        const u64 obj = owner ? c.rt.allocObject(owner) : 0;
        std::vector<Value> args;
        marshalArgs(c, m, raw, args);
        Value out;
        c.rt.invokeManagedSync(m, obj, std::move(args), out);
        retObj(c, obj, owner ? owner : c.rt.objectType());
        return true;
    });

    // ---- fields ----------------------------------------------------------
    add("System.Reflection.FieldInfo::GetValue/1", [](CallContext& c) {
        FieldDesc* f = fieldFromObject(c.rt, c.self);
        const u64 target = fieldBase(f, argAt(c, 0));
        if (!f) { retNullObj(c, "System.Object"); return true; }
        Value out;
        if (!c.rt.fieldRead(c.rt.frame(), f, target, out)) { retNullObj(c, "System.Object"); return true; }
        if (f->type && f->type->isPrimitive) {
            c.ret = boxScalar(c, f->type, out.bits);
            return true;
        }
        if (f->type && f->type->isValueType) {
            const u64 boxed = c.rt.boxValue(f->type, out.bits);
            Value v{boxed, f->type, false};
            v.boxed = true;
            c.ret = v;
            return true;
        }
        retObj(c, out.bits, f->type ? f->type : c.rt.objectType());
        return true;
    });
    add("System.Reflection.FieldInfo::SetValue/2", [](CallContext& c) {
        FieldDesc* f = fieldFromObject(c.rt, c.self);
        if (!f) { retVoid(c); return true; }
        const u64 target = fieldBase(f, argAt(c, 0));
        Value value = argAt(c, 1);
        Value raw = value;
        if (byValue(f->type)) {
            const u64 ref = refOf(c.rt, value);
            ClrType* actual = ref ? c.rt.runtimeTypeOf(ref) : nullptr;
            if (actual && actual->isPrimitive) {
                // Primitive values travel inline, not as a payload pointer.
                u64 bits = 0;
                c.rt.readGuest(ref + 8, &bits, actual->size ? actual->size : 8);
                raw = Value{bits, f->type};
            } else if (byValue(actual)) {
                raw = Value{ref + 8, f->type, false};
            }
        }
        c.rt.fieldWrite(c.rt.frame(), f, target, raw);
        retVoid(c);
        return true;
    });
    add("System.Reflection.FieldInfo::GetRawConstantValue/0", [](CallContext& c) {
        FieldDesc* f = fieldFromObject(c.rt, c.self);
        if (!f || !f->hasLiteral) { retNullObj(c, "System.Object"); return true; }
        ClrType* t = f->type;
        if (t && t->isPrimitive) {
            const u32 size = t->size ? t->size : 8;
            const u64 payload = c.rt.frameAlloc(c.rt.frame(), size, 8);
            if (payload) {
                std::vector<u8> slot(size, 0);
                std::memcpy(slot.data(), &f->literalValue, std::min<size_t>(size, 8));
                c.rt.writeGuest(payload, slot.data(), size);
                const u64 boxed = c.rt.boxValue(t, payload);
                Value v{boxed, t, false};
                v.boxed = true;
                c.ret = v;
                return true;
            }
        }
        if (t && t->kind == TypeKind::String) {
            retStr(c, c.rt.readString(f->literalValue));
            return true;
        }
        retNullObj(c, "System.Object");
        return true;
    });
    add("System.Reflection.FieldInfo::get_Name/0", [](CallContext& c) {
        FieldDesc* f = fieldFromObject(c.rt, c.self);
        retUtf8(c, f ? f->name : std::string());
        return true;
    });
    add("System.Reflection.FieldInfo::get_FieldType/0", [](CallContext& c) {
        FieldDesc* f = fieldFromObject(c.rt, c.self);
        retObj(c, f ? c.rt.makeTypeObject(f->type) : 0, c.rt.ensureBuiltinType("System.Type"));
        return true;
    });

    // ---- properties -------------------------------------------------------
    add("System.Reflection.PropertyInfo::GetValue/1", [](CallContext& c) {
        ClrType* owner = propertyOwner(c.rt, c.self);
        const std::string name = propertyName(c.rt, c.self);
        const u64 target = argU64(c, 0);
        MethodDesc* m = owner ? c.rt.findMethodByName(owner, "get_" + name, 0, false) : nullptr;
        Value out;
        if (!m || !c.rt.invokeManagedSync(m, target, {}, out)) {
            retNullObj(c, "System.Object");
            return true;
        }
        retInvocationResult(c, m, out);
        return true;
    });
    add("System.Reflection.PropertyInfo::GetValue/2", [](CallContext& c) {
        ClrType* owner = propertyOwner(c.rt, c.self);
        const std::string name = propertyName(c.rt, c.self);
        const u64 target = argU64(c, 0);
        std::vector<Value> raw = arrayElements(c.rt, argU64(c, 1));
        MethodDesc* m = owner
                            ? c.rt.findMethodByName(owner, "get_" + name, (int)raw.size(), false)
                            : nullptr;
        Value out;
        if (!m || !invokeReflected(c, m, target, raw, out)) {
            retNullObj(c, "System.Object");
            return true;
        }
        retInvocationResult(c, m, out);
        return true;
    });
    add("System.Reflection.PropertyInfo::SetValue/2", [](CallContext& c) {
        ClrType* owner = propertyOwner(c.rt, c.self);
        const std::string name = propertyName(c.rt, c.self);
        const u64 target = argU64(c, 0);
        std::vector<Value> raw;
        raw.push_back(argAt(c, 1));
        MethodDesc* m =
            owner ? c.rt.findMethodByName(owner, "set_" + name, (int)raw.size(), false) : nullptr;
        Value out;
        if (m) invokeReflected(c, m, target, raw, out);
        retVoid(c);
        return true;
    });
    add("System.Reflection.PropertyInfo::SetValue/3", [](CallContext& c) {
        ClrType* owner = propertyOwner(c.rt, c.self);
        const std::string name = propertyName(c.rt, c.self);
        const u64 target = argU64(c, 0);
        std::vector<Value> raw;
        raw.push_back(argAt(c, 1));
        MethodDesc* m =
            owner ? c.rt.findMethodByName(owner, "set_" + name, (int)raw.size(), false) : nullptr;
        Value out;
        if (m) invokeReflected(c, m, target, raw, out);
        retVoid(c);
        return true;
    });
    add("System.Reflection.PropertyInfo::get_Name/0", [](CallContext& c) {
        retUtf8(c, propertyName(c.rt, c.self));
        return true;
    });

    // ---- identity --------------------------------------------------------
    add("System.Reflection.Assembly::Equals/1", [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        Assembly* b = c.rt.assemblyFromObject(argU64(c, 0));
        retBool(c, a && b && a == b);
        return true;
    });
    add("System.Reflection.Assembly::GetHashCode/0", [](CallContext& c) {
        Assembly* a = c.rt.assemblyFromObject(c.self);
        retInt(c, Elem::I4, (u64)(s64)(a ? (s32)(uintptr_t)a : 0));
        return true;
    });
    add("System.Reflection.Type::Equals/1", [](CallContext& c) {
        ClrType* a = c.rt.typeFromObject(c.self);
        ClrType* b = c.rt.typeFromObject(argU64(c, 0));
        retBool(c, a && b && a == b);
        return true;
    });

    // ---- descriptor identity --------------------------------------------
    const struct { const char* type; } identTypes[] = {
        {"System.Reflection.ConstructorInfo"}, {"System.Reflection.FieldInfo"},
        {"System.Reflection.PropertyInfo"}, {"System.Reflection.AssemblyName"},
        {"System.Reflection.Module"},
    };
    for (const auto& it : identTypes) {
        const std::string type = it.type;
        add(type + "::op_Equality/2", [](CallContext& c) {
            retBool(c, argU64(c, 0) == argU64(c, 1));
            return true;
        });
        add(type + "::op_Inequality/2", [](CallContext& c) {
            retBool(c, argU64(c, 0) != argU64(c, 1));
            return true;
        });
        add(type + "::Equals/1", [](CallContext& c) {
            retBool(c, c.self == argU64(c, 0));
            return true;
        });
        add(type + "::GetHashCode/0", [](CallContext& c) {
            retInt(c, Elem::I4, c.self);
            return true;
        });
    }

    // ---- attributes -------------------------------------------------------
    // No custom-attribute blobs are decoded: every attribute query answers an
    // empty array, which is what an obfuscator's own types produce anyway.
    const std::function<bool(CallContext&)> emptyAttrs = [](CallContext& c) {
        ClrType* t = c.rt.ensureBuiltinType("System.Attribute");
        const u64 arr = c.rt.allocArray(t, 0);
        c.ret = Value{arr, c.rt.arrayType(t), false};
        return true;
    };
    add("System.Reflection.Assembly::GetCustomAttributes/0", emptyAttrs);
    add("System.Reflection.Assembly::GetCustomAttributes/1", emptyAttrs);
    add("System.Reflection.MemberInfo::GetCustomAttributes/0", emptyAttrs);
    add("System.Reflection.MemberInfo::GetCustomAttributes/1", emptyAttrs);
    add("System.Reflection.MemberInfo::IsDefined/1", [](CallContext& c) {
        retBool(c, false);
        return true;
    });
}

} // namespace emu::clr
