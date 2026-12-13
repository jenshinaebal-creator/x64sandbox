// System.Linq.Enumerable surface over a host-side lazy sequence.
//
// The designer/compiler pattern this subset meets is
//   Enumerable.Range(a, n).Select(f).SelectMany(g).Take(k).ToList()
// so a sequence is a kind tag plus its source, its delegate and a cursor.
// Terminal operators pull values through that cursor; nothing materialises
// until ToList/ToArray/OrderBy asks for an array.
#include "clr/runtime.h"

#include "clr/text.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace emu::clr {

namespace {

Value& argAt(CallContext& c, size_t i) { return c.args[i]; }
u64 argU64(CallContext& c, size_t i) { return argAt(c, i).bits; }
s32 argS32(CallContext& c, size_t i) { return (s32)argAt(c, i).bits; }

void retInt(CallContext& c, Elem e, u64 v) { c.ret = Value{v, c.rt.primitiveType(e)}; }
void retBool(CallContext& c, bool v) { retInt(c, Elem::Bool, v ? 1 : 0); }
void retI32(CallContext& c, s32 v) { retInt(c, Elem::I4, (u64)(s64)v); }
void retI64(CallContext& c, s64 v) { retInt(c, Elem::I8, (u64)v); }
void retObj(CallContext& c, u64 obj, ClrType* t) { c.ret = Value{obj, t, false}; }
void retNullObj(CallContext& c) { c.ret = Value{0, c.rt.objectType(), false}; }

enum class SeqKind {
    Range,
    Select,
    SelectMany,
    Take,
    Skip,
    Where,
    ArraySource,
    ListSource,
};

// One lazy sequence. `produced` doubles as the cursor, so a sequence is
// single-pass: that matches Enumerable's contract for a non-reiterable source
// and keeps the state one struct wide.
struct Seq {
    SeqKind kind = SeqKind::Range;
    u64 src = 0;                 // source sequence, array or List<T> object
    u64 fn = 0;                  // delegate for Select/SelectMany/Where
    s64 start = 0;               // Range first value, or Skip count
    s64 count = 0;               // Range length, or Take limit
    ClrType* elem = nullptr;     // element type this sequence yields
    ClrType* rawElem = nullptr;  // element type of an array/List source
    size_t produced = 0;
    s64 skipped = 0;
    // SelectMany inner enumerable state (an array or List<T> per invocation).
    bool innerActive = false;
    u64 innerObj = 0;
    size_t innerIndex = 0;
    ClrType* innerElem = nullptr;
};

std::map<u64, std::unique_ptr<Seq>> sequences;

// A constructed Func<>/Action<> gets its instance size from its generic
// definition, and that definition is only laid out on demand. Without this,
// the delegate object is one header wide and the runtime's target/handle
// stores land in the following heap block. Laying the definitions out before
// the first LINQ call gives every later delegate instance room.
bool warmDelegateLayouts(Runtime& rt)
{
    static bool done = false;
    if (done) return true;
    done = true;
    for (int n = 1; n <= 5; n++) {
        ClrType* f = rt.ensureBuiltinType("System.Func`" + std::to_string(n));
        ClrType* a = rt.ensureBuiltinType("System.Action`" + std::to_string(n));
        if (f) rt.ensureLayout(f);
        if (a) rt.ensureLayout(a);
    }
    ClrType* plain = rt.ensureBuiltinType("System.Action");
    if (plain) rt.ensureLayout(plain);
    return true;
}

Seq* seqOf(u64 obj)
{
    auto it = sequences.find(obj);
    return it == sequences.end() ? nullptr : it->second.get();
}

// The element type of an IEnumerable<T>/List<T>/T[] shape.
ClrType* elementOf(ClrType* type)
{
    if (!type) return nullptr;
    if (type->kind == TypeKind::Array) return type->element;
    if (!type->args.empty()) return type->args[0];
    return type->element;
}

bool readArrayHeader(Runtime& rt, u64 arr, u64& len, ClrType*& elem, u32& elemSize)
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

// Copies a value-type payload into the current frame so it survives the
// managed frame that produced it (delegate returns point into a popped arena).
Value pinValue(CallContext& c, ClrType* type, const Value& v)
{
    if (!type || !type->isValueType || type->isPrimitive) return v;
    const u32 size = type->size ? type->size : 8;
    const u64 slot = c.rt.frameAlloc(c.rt.frame(), size, 8);
    if (!slot) return v;
    std::vector<u8> bytes(size, 0);
    if (v.bits) c.rt.readGuest(v.bits, bytes.data(), size);
    c.rt.writeGuest(slot, bytes.data(), size);
    Value out{slot, type, false};
    return out;
}

bool invokeFn(CallContext& c, u64 fn, const Value& arg, Value& out)
{
    if (!fn) return false;
    std::vector<Value> args;
    args.push_back(arg);
    return c.rt.invokeDelegate(fn, std::move(args), out);
}
bool listStateOf(Runtime& rt, u64 obj, ClrType* elem, Runtime::ListState*& out)
{
    auto it = rt.lists.find(obj);
    if (it == rt.lists.end()) return false;
    (void)elem;
    out = &it->second;
    return true;
}

bool nextSequence(CallContext& c, Seq& s, Value& out);

// Reads one element out of a managed array / List<T> cursor.
bool nextRaw(CallContext& c, const Seq& s, size_t index, Value& out)
{
    if (s.kind == SeqKind::ArraySource) {
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 elemSize = 0;
        if (!readArrayHeader(c.rt, s.src, len, elem, elemSize)) return false;
        if (index >= (size_t)len) return false;
        ClrType* et = elem ? elem : c.rt.objectType();
        if (!c.rt.readMemoryValue(c.rt.frame(), et, s.src + 24 + (u64)index * elemSize, out))
            return false;
        return true;
    }
    Runtime::ListState* ls = nullptr;
    if (!listStateOf(c.rt, s.src, s.rawElem, ls)) return false;
    if (index >= (size_t)ls->count) return false;
    const size_t at = index * ls->elemSize;
    if (at + ls->elemSize > ls->storage.size()) return false;
    ClrType* et = ls->elem ? ls->elem : c.rt.objectType();
    // ListState stores raw bytes host-side; rebuild the Value from them.
    const u8* p = ls->storage.data() + at;
    if (et->isPrimitive) {
        u64 bits = 0;
        std::memcpy(&bits, p, std::min<u32>(et->size ? et->size : 8, 8));
        switch (et->kind) {
        case TypeKind::I1: bits = (u64)(s64)(s8)bits; break;
        case TypeKind::I2: bits = (u64)(s64)(s16)bits; break;
        case TypeKind::I4: bits = (u64)(s64)(s32)bits; break;
        case TypeKind::U1: case TypeKind::Bool: bits &= 0xFF; break;
        case TypeKind::U2: case TypeKind::Char: bits &= 0xFFFF; break;
        case TypeKind::U4: case TypeKind::R4: bits &= 0xFFFFFFFFull; break;
        default: break;
        }
        out.bits = bits;
        out.type = et;
        return true;
    }
    if (et->isValueType) {
        const u32 size = et->size ? et->size : 8;
        const u64 slot = c.rt.frameAlloc(c.rt.frame(), size, 8);
        if (!slot) return false;
        c.rt.writeGuest(slot, p, size);
        out.bits = slot;
        out.type = et;
        return true;
    }
    u64 ref = 0;
    std::memcpy(&ref, p, 8);
    out.bits = ref;
    out.type = et;
    return true;
}

bool nextInner(CallContext& c, Seq& s, Value& out)
{
    if (!s.innerActive) return false;
    Seq raw;
    raw.kind = SeqKind::ArraySource;
    raw.src = s.innerObj;
    raw.rawElem = s.innerElem;
    // A List<T> inner source is not distinguishable from an array here; the
    // array header read fails for a list, so probe the list map first.
    if (c.rt.lists.find(s.innerObj) != c.rt.lists.end()) raw.kind = SeqKind::ListSource;
    const bool ok = nextRaw(c, raw, s.innerIndex, out);
    if (!ok) return false;
    s.innerIndex++;
    return true;
}

bool nextSelectMany(CallContext& c, Seq& s, Value& out)
{
    for (;;) {
        if (!s.innerActive) {
            Seq* src = seqOf(s.src);
            if (!src) return false;
            Value in;
            if (!nextSequence(c, *src, in)) return false;
            in = pinValue(c, src->elem, in);
            Value listObj;
            if (!invokeFn(c, s.fn, in, listObj)) return false;
            if (!listObj.bits) continue;
            s.innerObj = listObj.bits;
            s.innerElem = elementOf(listObj.type);
            s.innerIndex = 0;
            s.innerActive = true;
        }
        if (nextInner(c, s, out)) return true;
        s.innerActive = false;
    }
}

bool nextSequence(CallContext& c, Seq& s, Value& out)
{
    switch (s.kind) {
    case SeqKind::Range:
        if ((s64)s.produced >= s.count) return false;
        out = Value{(u64)(s.start + (s64)s.produced), c.rt.primitiveType(Elem::I4)};
        s.produced++;
        return true;
    case SeqKind::Select: {
        Seq* src = seqOf(s.src);
        if (!src) return false;
        Value in;
        if (!nextSequence(c, *src, in)) return false;
        in = pinValue(c, src->elem, in);
        Value res;
        if (!invokeFn(c, s.fn, in, res)) return false;
        out = pinValue(c, s.elem, res);
        s.produced++;
        return true;
    }
    case SeqKind::SelectMany:
        if (!nextSelectMany(c, s, out)) return false;
        s.produced++;
        return true;
    case SeqKind::Take: {
        if ((s64)s.produced >= s.count) return false;
        Seq* src = seqOf(s.src);
        if (!src || !nextSequence(c, *src, out)) return false;
        s.produced++;
        return true;
    }
    case SeqKind::Skip: {
        Seq* src = seqOf(s.src);
        if (!src) return false;
        while (s.skipped < s.start) {
            Value discard;
            if (!nextSequence(c, *src, discard)) return false;
            s.skipped++;
        }
        if (!nextSequence(c, *src, out)) return false;
        s.produced++;
        return true;
    }
    case SeqKind::Where: {
        Seq* src = seqOf(s.src);
        if (!src) return false;
        for (;;) {
            Value in;
            if (!nextSequence(c, *src, in)) return false;
            Value keep = pinValue(c, src->elem, in);
            Value pred;
            if (!invokeFn(c, s.fn, keep, pred)) return false;
            if (pred.bits != 0) {
                out = in;
                s.produced++;
                return true;
            }
        }
    }
    case SeqKind::ArraySource:
    case SeqKind::ListSource: {
        const bool ok = nextRaw(c, s, s.produced, out);
        if (ok) s.produced++;
        return ok;
    }
    }
    return false;
}

u64 allocSequence(CallContext& c, ClrType* seqType, Seq&& value)
{
    const u64 obj = c.rt.allocObject(seqType);
    if (!obj) return 0;
    sequences[obj] = std::make_unique<Seq>(std::move(value));
    return obj;
}

Seq sourceSequence(CallContext& c, const Value& v)
{
    Seq s;
    if (v.type && v.type->kind == TypeKind::Array) {
        s.kind = SeqKind::ArraySource;
        s.src = v.bits;
        s.rawElem = v.type->element;
        s.elem = s.rawElem;
        return s;
    }
    s.kind = SeqKind::ListSource;
    s.src = v.bits;
    s.rawElem = elementOf(v.type);
    s.elem = s.rawElem;
    return s;
}

// A source object handed to a terminal operator is wrapped in a fresh
// sequence so the operator has a cursor to advance.
Seq* beginSequence(CallContext& c, const Value& v)
{
    if (Seq* existing = seqOf(v.bits)) return existing;
    Seq wrapper = sourceSequence(c, v);
    const u64 obj = allocSequence(c, v.type ? v.type : c.rt.objectType(), std::move(wrapper));
    if (!obj) return nullptr;
    return seqOf(obj);
}

double numericOf(Runtime& rt, const Value& v)
{
    ClrType* t = v.type;
    if (!t) return (double)(s64)v.bits;
    switch (t->kind) {
    case TypeKind::I1: return (double)(s8)v.bits;
    case TypeKind::U1: case TypeKind::Bool: return (double)(u8)v.bits;
    case TypeKind::I2: return (double)(s16)v.bits;
    case TypeKind::U2: case TypeKind::Char: return (double)(u16)v.bits;
    case TypeKind::I4: return (double)(s32)v.bits;
    case TypeKind::U4: return (double)(u32)v.bits;
    case TypeKind::I8: return (double)(s64)v.bits;
    case TypeKind::R4: {
        const u32 raw = (u32)v.bits;
        float f = 0;
        std::memcpy(&f, &raw, 4);
        return (double)f;
    }
    case TypeKind::R8: {
        double d = 0;
        std::memcpy(&d, &v.bits, 8);
        return d;
    }
    default:
        (void)rt;
        return (double)(s64)v.bits;
    }
}

bool storeValueBytes(Runtime& rt, ClrType* type, u8* dst, const Value& v)
{
    if (!type) return false;
    if (type->isPrimitive) {
        u64 bits = v.bits;
        const u32 size = type->size ? type->size : 8;
        std::memcpy(dst, &bits, std::min<u32>(size, 8));
        return true;
    }
    if (type->isValueType) {
        const u32 size = type->size ? type->size : 8;
        if (v.bits) return rt.readGuest(v.bits, dst, size);
        std::memset(dst, 0, size);
        return true;
    }
    const u64 bits = v.bits;
    std::memcpy(dst, &bits, 8);
    return true;
}

u64 listElemSize(ClrType* elem)
{
    if (!elem) return 8;
    if (elem->isPrimitive || elem->isValueType) return elem->size ? elem->size : 8;
    return 8;
}

void retElement(CallContext& c, ClrType* elem, const Value& v)
{
    if (elem && elem->isValueType && !elem->isPrimitive) {
        Value pinned = pinValue(c, elem, v);
        retObj(c, pinned.bits, elem);
        c.ret.address = false;
        return;
    }
    c.ret = Value{v.bits, elem ? elem : v.type};
}

} // namespace

void installLinqShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add)
{
    // Every entry point may be the call that precedes a delegate construction,
    // so all of them warm the delegate layout map first.
    auto addWarm = [add](const std::string& key, std::function<bool(CallContext&)> fn) {
        add(key, [fn](CallContext& c) {
            warmDelegateLayouts(c.rt);
            return fn(c);
        });
    };

    // ---- creation ------------------------------------------------------
    addWarm("System.Linq.Enumerable::Range/2", [](CallContext& c) {
        const s32 start = argS32(c, 0);
        const s32 count = argS32(c, 1);
        ClrType* retType = c.method ? c.method->sig.ret.resolvedType : nullptr;
        Seq s;
        s.kind = SeqKind::Range;
        s.start = start;
        s.count = count < 0 ? 0 : count;
        s.elem = c.rt.primitiveType(Elem::I4);
        const u64 obj = allocSequence(c, retType ? retType : c.rt.objectType(), std::move(s));
        retObj(c, obj, retType ? retType : c.rt.objectType());
        return true;
    });

    // ---- operators -----------------------------------------------------
    const std::function<bool(CallContext&)> select = [](CallContext& c) {
        ClrType* retType = c.method ? c.method->sig.ret.resolvedType : nullptr;
        Seq s;
        s.kind = SeqKind::Select;
        s.src = argU64(c, 0);
        s.fn = argU64(c, 1);
        s.elem = elementOf(retType);
        const u64 obj = allocSequence(c, retType ? retType : c.rt.objectType(), std::move(s));
        retObj(c, obj, retType ? retType : c.rt.objectType());
        return true;
    };
    addWarm("System.Linq.Enumerable::Select/2", select);

    addWarm("System.Linq.Enumerable::SelectMany/2", [](CallContext& c) {
        ClrType* retType = c.method ? c.method->sig.ret.resolvedType : nullptr;
        Seq s;
        s.kind = SeqKind::SelectMany;
        s.src = argU64(c, 0);
        s.fn = argU64(c, 1);
        s.elem = elementOf(retType);
        const u64 obj = allocSequence(c, retType ? retType : c.rt.objectType(), std::move(s));
        retObj(c, obj, retType ? retType : c.rt.objectType());
        return true;
    });

    addWarm("System.Linq.Enumerable::Where/2", [](CallContext& c) {
        ClrType* retType = c.method ? c.method->sig.ret.resolvedType : nullptr;
        Seq s;
        s.kind = SeqKind::Where;
        s.src = argU64(c, 0);
        s.fn = argU64(c, 1);
        s.elem = elementOf(retType);
        const u64 obj = allocSequence(c, retType ? retType : c.rt.objectType(), std::move(s));
        retObj(c, obj, retType ? retType : c.rt.objectType());
        return true;
    });

    addWarm("System.Linq.Enumerable::Take/2", [](CallContext& c) {
        ClrType* retType = c.method ? c.method->sig.ret.resolvedType : nullptr;
        Seq s;
        s.kind = SeqKind::Take;
        s.src = argU64(c, 0);
        s.count = argS32(c, 1);
        s.elem = elementOf(retType);
        const u64 obj = allocSequence(c, retType ? retType : c.rt.objectType(), std::move(s));
        retObj(c, obj, retType ? retType : c.rt.objectType());
        return true;
    });

    addWarm("System.Linq.Enumerable::Skip/2", [](CallContext& c) {
        ClrType* retType = c.method ? c.method->sig.ret.resolvedType : nullptr;
        Seq s;
        s.kind = SeqKind::Skip;
        s.src = argU64(c, 0);
        s.start = argS32(c, 1);
        s.elem = elementOf(retType);
        const u64 obj = allocSequence(c, retType ? retType : c.rt.objectType(), std::move(s));
        retObj(c, obj, retType ? retType : c.rt.objectType());
        return true;
    });

    // ---- terminals -----------------------------------------------------
    addWarm("System.Linq.Enumerable::ToList/1", [](CallContext& c) {
        Seq* src = beginSequence(c, argAt(c, 0));
        if (!src) { retNullObj(c); return true; }
        ClrType* retType = c.method ? c.method->sig.ret.resolvedType : nullptr;
        ClrType* elem = elementOf(retType);
        if (!elem) elem = src->elem ? src->elem : c.rt.objectType();
        const u32 elemSize = (u32)listElemSize(elem);
        const u64 listObj = c.rt.allocObject(retType ? retType : c.rt.objectType());
        Runtime::ListState ls;
        ls.elem = elem;
        ls.elemSize = elemSize;
        Value v;
        while (nextSequence(c, *src, v)) {
            ls.storage.resize(ls.storage.size() + elemSize, 0);
            storeValueBytes(c.rt, elem, ls.storage.data() + ls.storage.size() - elemSize, v);
            ls.count++;
            if (ls.count > 0x04000000u) break;
        }
        c.rt.lists[listObj] = std::move(ls);
        retObj(c, listObj, retType ? retType : c.rt.objectType());
        return true;
    });

    addWarm("System.Linq.Enumerable::ToArray/1", [](CallContext& c) {
        Seq* src = beginSequence(c, argAt(c, 0));
        if (!src) { retNullObj(c); return true; }
        ClrType* retType = c.method ? c.method->sig.ret.resolvedType : nullptr;
        ClrType* elem = elementOf(retType);
        if (!elem) elem = src->elem ? src->elem : c.rt.objectType();
        const u32 elemSize = (u32)listElemSize(elem);
        std::vector<u8> bytes;
        Value v;
        while (nextSequence(c, *src, v)) {
            bytes.resize(bytes.size() + elemSize, 0);
            storeValueBytes(c.rt, elem, bytes.data() + bytes.size() - elemSize, v);
            if (bytes.size() / elemSize > 0x04000000u) break;
        }
        const u32 count = elemSize ? (u32)(bytes.size() / elemSize) : 0;
        const u64 arr = c.rt.allocArray(elem, count);
        if (arr && !bytes.empty()) c.rt.writeGuest(arr + 24, bytes.data(), bytes.size());
        c.ret = Value{arr, c.rt.arrayType(elem)};
        return true;
    });

    addWarm("System.Linq.Enumerable::Count/1", [](CallContext& c) {
        Seq* src = beginSequence(c, argAt(c, 0));
        if (!src) { retI32(c, 0); return true; }
        s32 n = 0;
        Value v;
        while (nextSequence(c, *src, v)) n++;
        retI32(c, n);
        return true;
    });

    addWarm("System.Linq.Enumerable::Count/2", [](CallContext& c) {
        Seq* src = beginSequence(c, argAt(c, 0));
        if (!src) { retI32(c, 0); return true; }
        const u64 fn = argU64(c, 1);
        s32 n = 0;
        Value v;
        while (nextSequence(c, *src, v)) {
            Value keep = pinValue(c, src->elem, v);
            Value pred;
            if (!invokeFn(c, fn, keep, pred)) return true;
            if (pred.bits) n++;
        }
        retI32(c, n);
        return true;
    });

    const std::function<bool(CallContext&)> sum = [](CallContext& c) {
        Seq* src = beginSequence(c, argAt(c, 0));
        if (!src) { retI32(c, 0); return true; }
        double total = 0;
        Value v;
        while (nextSequence(c, *src, v)) total += numericOf(c.rt, v);
        ClrType* elem = src->elem;
        const bool integral = elem && (elem->kind == TypeKind::I4 || elem->kind == TypeKind::I8 ||
                                       elem->kind == TypeKind::U4 || elem->kind == TypeKind::U8 ||
                                       elem->kind == TypeKind::I1 || elem->kind == TypeKind::U1 ||
                                       elem->kind == TypeKind::I2 || elem->kind == TypeKind::U2);
        if (integral && elem->kind != TypeKind::I8 && elem->kind != TypeKind::U8) {
            retI32(c, (s32)total);
        } else if (integral) {
            retI64(c, (s64)total);
        } else {
            u64 raw = 0;
            std::memcpy(&raw, &total, 8);
            c.ret = Value{raw, c.rt.primitiveType(Elem::R8)};
        }
        return true;
    };
    addWarm("System.Linq.Enumerable::Sum/1", sum);

    addWarm("System.Linq.Enumerable::Average/1", [](CallContext& c) {
        Seq* src = beginSequence(c, argAt(c, 0));
        if (!src) { c.ret = Value{0, c.rt.primitiveType(Elem::R8)}; return true; }
        double total = 0;
        s64 n = 0;
        Value v;
        while (nextSequence(c, *src, v)) {
            total += numericOf(c.rt, v);
            n++;
        }
        const double d = n ? total / (double)n : 0.0;
        u64 raw = 0;
        std::memcpy(&raw, &d, 8);
        c.ret = Value{raw, c.rt.primitiveType(Elem::R8)};
        return true;
    });

    const std::function<bool(CallContext&)> minmax = [](CallContext& c) {
        const bool wantMax = c.method && c.method->name == "Max";
        Seq* src = beginSequence(c, argAt(c, 0));
        if (!src) { retI32(c, 0); return true; }
        Value v;
        bool have = false;
        double best = 0;
        Value bestValue;
        while (nextSequence(c, *src, v)) {
            const double d = numericOf(c.rt, v);
            if (!have || (wantMax ? d > best : d < best)) {
                best = d;
                bestValue = v;
                have = true;
            }
        }
        if (!have) { retI32(c, 0); return true; }
        ClrType* elem = src->elem ? src->elem : c.rt.primitiveType(Elem::I4);
        retElement(c, elem, bestValue);
        return true;
    };
    addWarm("System.Linq.Enumerable::Min/1", minmax);
    addWarm("System.Linq.Enumerable::Max/1", minmax);

    const std::function<bool(CallContext&)> first = [](CallContext& c) {
        Seq* src = beginSequence(c, argAt(c, 0));
        const bool orDefault = c.method && c.method->name.find("OrDefault") != std::string::npos;
        Value v;
        if (!src || !nextSequence(c, *src, v)) {
            if (orDefault) { retNullObj(c); return true; }
            c.rt.throwManaged("System.InvalidOperationException", "Sequence contains no elements");
            return true;
        }
        ClrType* elem = src->elem ? src->elem : v.type;
        retElement(c, elem, v);
        return true;
    };
    addWarm("System.Linq.Enumerable::First/1", first);
    addWarm("System.Linq.Enumerable::FirstOrDefault/1", first);

    const std::function<bool(CallContext&)> last = [](CallContext& c) {
        Seq* src = beginSequence(c, argAt(c, 0));
        const bool orDefault = c.method && c.method->name.find("OrDefault") != std::string::npos;
        Value v;
        Value kept;
        bool have = false;
        if (src) {
            while (nextSequence(c, *src, v)) {
                kept = v;
                have = true;
            }
        }
        if (!have) {
            if (orDefault) { retNullObj(c); return true; }
            c.rt.throwManaged("System.InvalidOperationException", "Sequence contains no elements");
            return true;
        }
        ClrType* elem = src && src->elem ? src->elem : kept.type;
        retElement(c, elem, kept);
        return true;
    };
    addWarm("System.Linq.Enumerable::Last/1", last);
    addWarm("System.Linq.Enumerable::LastOrDefault/1", last);

    addWarm("System.Linq.Enumerable::ElementAt/2", [](CallContext& c) {
        Seq* src = beginSequence(c, argAt(c, 0));
        const s32 want = argS32(c, 1);
        Value v;
        s32 i = 0;
        if (src) {
            while (nextSequence(c, *src, v)) {
                if (i == want) {
                    ClrType* elem = src->elem ? src->elem : v.type;
                    retElement(c, elem, v);
                    return true;
                }
                i++;
            }
        }
        c.rt.throwManaged("System.ArgumentOutOfRangeException", "index out of range");
        return true;
    });

    const std::function<bool(CallContext&)> any = [](CallContext& c) {
        Seq* src = beginSequence(c, argAt(c, 0));
        if (!src) { retBool(c, false); return true; }
        if (c.args.size() < 2) {
            Value v;
            retBool(c, nextSequence(c, *src, v));
            return true;
        }
        const u64 fn = argU64(c, 1);
        Value v;
        while (nextSequence(c, *src, v)) {
            Value keep = pinValue(c, src->elem, v);
            Value pred;
            if (!invokeFn(c, fn, keep, pred)) return true;
            if (pred.bits) { retBool(c, true); return true; }
        }
        retBool(c, false);
        return true;
    };
    addWarm("System.Linq.Enumerable::Any/1", any);
    addWarm("System.Linq.Enumerable::Any/2", any);

    addWarm("System.Linq.Enumerable::All/2", [](CallContext& c) {
        Seq* src = beginSequence(c, argAt(c, 0));
        if (!src) { retBool(c, true); return true; }
        const u64 fn = argU64(c, 1);
        Value v;
        while (nextSequence(c, *src, v)) {
            Value keep = pinValue(c, src->elem, v);
            Value pred;
            if (!invokeFn(c, fn, keep, pred)) return true;
            if (!pred.bits) { retBool(c, false); return true; }
        }
        retBool(c, true);
        return true;
    });

    addWarm("System.Linq.Enumerable::Cast/1", [](CallContext& c) {
        // A cast over a sequence this subset yields is already the right shape.
        Seq* src = beginSequence(c, argAt(c, 0));
        ClrType* retType = c.method ? c.method->sig.ret.resolvedType : nullptr;
        if (!src) { retNullObj(c); return true; }
        retObj(c, argAt(c, 0).bits, retType ? retType : argAt(c, 0).type);
        return true;
    });

    addWarm("System.Linq.Enumerable::OrderBy/2", [](CallContext& c) {
        Seq* src = beginSequence(c, argAt(c, 0));
        if (!src) { retNullObj(c); return true; }
        const u64 fn = argU64(c, 1);
        struct Entry {
            double key = 0;
            std::vector<u8> bytes;
        };
        ClrType* elem = src->elem ? src->elem : c.rt.objectType();
        const u32 elemSize = (u32)listElemSize(elem);
        std::vector<Entry> entries;
        Value v;
        while (nextSequence(c, *src, v)) {
            Value keep = pinValue(c, elem, v);
            Value keyValue;
            if (!invokeFn(c, fn, keep, keyValue)) return true;
            Entry e;
            e.key = numericOf(c.rt, keyValue);
            e.bytes.resize(elemSize, 0);
            storeValueBytes(c.rt, elem, e.bytes.data(), v);
            entries.push_back(std::move(e));
            if (entries.size() > 0x01000000u) break;
        }
        std::stable_sort(entries.begin(), entries.end(),
                         [](const Entry& a, const Entry& b) { return a.key < b.key; });
        std::vector<u8> bytes;
        bytes.reserve(entries.size() * elemSize);
        for (const auto& e : entries) bytes.insert(bytes.end(), e.bytes.begin(), e.bytes.end());
        ClrType* retType = c.method ? c.method->sig.ret.resolvedType : nullptr;
        const u64 obj = c.rt.allocObject(retType ? retType : c.rt.objectType());
        c.rt.lists[obj] = Runtime::ListState{
            elem, std::move(bytes), (u32)entries.size(), elemSize};
        retObj(c, obj, retType ? retType : c.rt.objectType());
        return true;
    });
}

} // namespace emu::clr
