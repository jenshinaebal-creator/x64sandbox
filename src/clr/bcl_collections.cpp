// Remaining System.Collections surface: enumerator protocols, the List<T> and
// Dictionary<K,V> members bcl.cpp does not register, System.Array lookups, and
// the non-generic containers with their generic Queue/Stack/HashSet siblings.
//
// Every collection keeps its storage host-side keyed by the guest object
// address, the scheme Runtime::ListState/DictState already use. Enumerators are
// the exception: their cursor (source object + index) lives inside the managed
// value/object the caller holds, so a boxed `constrained.` copy still works.
#include "clr/runtime.h"

#include "clr/text.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace emu::clr {

namespace {

Value& argAt(CallContext& c, size_t i) { return c.args[i]; }
u64 argU64(CallContext& c, size_t i) { return argAt(c, i).bits; }
s32 argS32(CallContext& c, size_t i) { return (s32)argAt(c, i).bits; }

void retVoid(CallContext& c) { c.ret = Value{}; }
void retInt(CallContext& c, Elem e, u64 v) { c.ret = Value{v, c.rt.primitiveType(e)}; }
void retI32(CallContext& c, s32 v) { retInt(c, Elem::I4, (u64)(s64)v); }
void retBool(CallContext& c, bool v) { retInt(c, Elem::Bool, v ? 1 : 0); }
void retObj(CallContext& c, u64 obj, ClrType* t) { c.ret = Value{obj, t, false}; }
void retObjNull(CallContext& c) { c.ret = Value{0, c.rt.objectType(), false}; }

bool endsWith(const std::string& s, const std::string& tail)
{
    return s.size() >= tail.size() && s.compare(s.size() - tail.size(), tail.size(), tail) == 0;
}

ClrType* genericArg(CallContext& c, size_t i)
{
    ClrType* owner = c.owner;
    if (owner && owner->args.size() > i) return owner->args[i];
    return c.rt.objectType();
}

// Object-typed collection element: reference types keep their address, value
// types are boxed once so a collection of objects always holds references.
u64 boxRef(Runtime& rt, const Value& v)
{
    if (!v.type || !v.type->isValueType) return v.bits;
    if (v.boxed) return v.bits;
    const u32 size = v.type->size ? v.type->size : 8;
    if (!v.type->isPrimitive) return rt.boxValue(v.type, v.bits);
    const u64 payload = rt.frameAlloc(rt.frame(), size, 8);
    if (!payload) return 0;
    std::vector<u8> buf(size, 0);
    u64 bits = v.bits;
    std::memcpy(buf.data(), &bits, std::min<u32>(size, 8));
    rt.writeGuest(payload, buf.data(), buf.size());
    return rt.boxValue(v.type, payload);
}

// Value types reach a shim either as raw bits (primitives) or as a payload
// address. Both shapes mean the same scalar here.
u64 scalarOf(Runtime& rt, const Value& v)
{
    if (!v.type || !v.type->isPrimitive) return v.bits;
    if (!v.boxed && !v.address) return v.bits;
    const u32 size = v.type->size ? v.type->size : 8;
    u64 bits = 0;
    rt.readGuest(v.bits, &bits, std::min<u32>(size, 8));
    return bits;
}

bool keyEquals(Runtime& rt, const Value& a, const Value& b)
{
    if (a.bits == b.bits) return true;
    if (!a.bits || !b.bits) return false;
    ClrType* at = a.type;
    ClrType* bt = b.type;
    if (!at) at = rt.runtimeTypeOf(a.bits);
    if (!bt) bt = rt.runtimeTypeOf(b.bits);
    if (at && at->kind == TypeKind::String) return rt.readString(a.bits) == rt.readString(b.bits);
    if (bt && bt->kind == TypeKind::String) return rt.readString(a.bits) == rt.readString(b.bits);
    if (at && bt && at->isPrimitive && bt->isPrimitive) {
        if (at->kind != bt->kind) return false;
        return scalarOf(rt, a) == scalarOf(rt, b);
    }
    if (at && bt && at->isValueType && bt->isValueType && at->id == bt->id) {
        const u32 size = at->size ? at->size : 8;
        std::vector<u8> x(size, 0), y(size, 0);
        if (!rt.readGuest(a.bits, x.data(), x.size())) return false;
        if (!rt.readGuest(b.bits, y.data(), y.size())) return false;
        return x == y;
    }
    return false;
}

bool keyEqualsRefs(Runtime& rt, u64 a, u64 b)
{
    if (a == b) return true;
    if (!a || !b) return false;
    ClrType* at = rt.runtimeTypeOf(a);
    ClrType* bt = rt.runtimeTypeOf(b);
    if (at && at->kind == TypeKind::String && bt && bt->kind == TypeKind::String)
        return rt.readString(a) == rt.readString(b);
    if (at && bt && at->isValueType && at->id == bt->id) {
        const u32 size = at->size ? at->size : 8;
        std::vector<u8> x(size, 0), y(size, 0);
        if (!rt.readGuest(a + 8, x.data(), x.size())) return false;
        if (!rt.readGuest(b + 8, y.data(), y.size())) return false;
        return x == y;
    }
    return false;
}

// ---- sequence adapters ----------------------------------------------------
// One view over whatever collection an address denotes. Enumerator cursors are
// just (source, index), so MoveNext/get_Current re-resolve the source here.

enum class SeqKind {
    None,
    Array,
    List,
    Dictionary,
    ArrayList,
    Queue,
    Stack,
    HashSet,
    HashTable,
    DictKeys,
    DictValues,
};

struct RawList {
    ClrType* elem = nullptr;
    std::vector<u8> storage;
    u32 count = 0;
    u32 elemSize = 8;
};

struct HashTableState {
    std::vector<u64> keys;
    std::vector<u64> vals;
};

struct DictViewState {
    u64 dict = 0;
    bool values = false;
};

std::map<u64, RawList> arrayLists;
std::map<u64, RawList> queues;
std::map<u64, RawList> stacks;
std::map<u64, RawList> hashSets;
std::map<u64, HashTableState> hashTables;
std::map<u64, DictViewState> dictViews;
// Rank > 1 arrays: Array.CreateInstance over two dimensions records the shape;
// the storage stays the flat allocation allocArray produced.
std::map<u64, std::vector<u32>> arrayDims;

struct SeqRef {
    SeqKind kind = SeqKind::None;
    u64 obj = 0;
    Runtime::ListState* list = nullptr;
    RawList* raw = nullptr;
};

constexpr u32 kMaxElements = 0x04000000u;

bool arrayHeader(Runtime& rt, u64 arr, u64& len, ClrType*& elem, u32& elemSize)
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
    return len <= (u64)kMaxElements;
}

bool lookupSeq(Runtime& rt, u64 obj, SeqRef& out)
{
    out = SeqRef{};
    out.obj = obj;
    if (!obj) return false;
    auto lit = rt.lists.find(obj);
    if (lit != rt.lists.end()) {
        out.kind = SeqKind::List;
        out.list = &lit->second;
        return true;
    }
    auto dit = rt.dictionaries.find(obj);
    if (dit != rt.dictionaries.end()) {
        out.kind = SeqKind::Dictionary;
        return true;
    }
    auto rit = arrayLists.find(obj);
    if (rit != arrayLists.end()) {
        out.kind = SeqKind::ArrayList;
        out.raw = &rit->second;
        return true;
    }
    rit = queues.find(obj);
    if (rit != queues.end()) {
        out.kind = SeqKind::Queue;
        out.raw = &rit->second;
        return true;
    }
    rit = stacks.find(obj);
    if (rit != stacks.end()) {
        out.kind = SeqKind::Stack;
        out.raw = &rit->second;
        return true;
    }
    rit = hashSets.find(obj);
    if (rit != hashSets.end()) {
        out.kind = SeqKind::HashSet;
        out.raw = &rit->second;
        return true;
    }
    auto hit = hashTables.find(obj);
    if (hit != hashTables.end()) {
        out.kind = SeqKind::HashTable;
        return true;
    }
    auto vit = dictViews.find(obj);
    if (vit != dictViews.end()) {
        out.kind = vit->second.values ? SeqKind::DictValues : SeqKind::DictKeys;
        return true;
    }
    ClrType* t = rt.runtimeTypeOf(obj);
    if (t && t->kind == TypeKind::Array) {
        out.kind = SeqKind::Array;
        return true;
    }
    return false;
}

u32 seqCount(Runtime& rt, const SeqRef& seq)
{
    switch (seq.kind) {
    case SeqKind::Array: {
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 esize = 0;
        if (!arrayHeader(rt, seq.obj, len, elem, esize)) return 0;
        return (u32)len;
    }
    case SeqKind::List:
        return seq.list ? seq.list->count : 0;
    case SeqKind::Dictionary: {
        auto it = rt.dictionaries.find(seq.obj);
        return it == rt.dictionaries.end() ? 0 : it->second.count;
    }
    case SeqKind::ArrayList:
    case SeqKind::Queue:
    case SeqKind::Stack:
    case SeqKind::HashSet:
        return seq.raw ? seq.raw->count : 0;
    case SeqKind::HashTable: {
        auto it = hashTables.find(seq.obj);
        return it == hashTables.end() ? 0 : (u32)it->second.keys.size();
    }
    case SeqKind::DictKeys:
    case SeqKind::DictValues: {
        auto vit = dictViews.find(seq.obj);
        if (vit == dictViews.end()) return 0;
        auto it = rt.dictionaries.find(vit->second.dict);
        return it == rt.dictionaries.end() ? 0 : it->second.count;
    }
    default:
        return 0;
    }
}

u32 grownCapacity(u32 current, u32 wanted)
{
    u32 cap = std::max<u32>(4, current);
    while (cap < wanted && cap <= kMaxElements / 2) cap *= 2;
    return std::max(cap, wanted);
}

bool rawEnsure(RawList& rl, u32 capacity)
{
    if (rl.elemSize == 0) return false;
    if (capacity <= rl.storage.size() / rl.elemSize) return true;
    if (capacity > kMaxElements / rl.elemSize) return false;
    const u32 cap = grownCapacity((u32)(rl.storage.size() / rl.elemSize), capacity);
    if (cap > kMaxElements / rl.elemSize) return false;
    rl.storage.resize((size_t)cap * rl.elemSize, 0);
    return true;
}

void storeElem(Runtime& rt, ClrType* type, u8* dst, const Value& v)
{
    if (!type) return;
    if (type->isPrimitive) {
        const u32 size = type->size ? type->size : 8;
        u64 bits = v.bits;
        std::memcpy(dst, &bits, std::min<u32>(size, 8));
        if (size < 8) std::memset(dst + size, 0, 8 - size);
    } else if (type->isValueType) {
        const u32 size = type->size ? type->size : 8;
        if (v.bits && !v.boxed)
            rt.readGuest(v.bits, dst, size);
        else if (v.boxed)
            rt.readGuest(v.bits + 8, dst, size);
        else
            std::memset(dst, 0, size);
    } else {
        u64 bits = v.bits;
        std::memcpy(dst, &bits, 8);
    }
}

Value loadElem(Runtime& rt, ClrType* type, const u8* src)
{
    Value out;
    out.type = type;
    if (!type) return out;
    if (type->isPrimitive) {
        u64 bits = 0;
        const u32 size = type->size ? type->size : 8;
        std::memcpy(&bits, src, std::min<u32>(size, 8));
        switch (type->kind) {
        case TypeKind::I1: bits = (u64)(s64)(s8)bits; break;
        case TypeKind::I2: bits = (u64)(s64)(s16)bits; break;
        case TypeKind::I4: bits = (u64)(s64)(s32)bits; break;
        case TypeKind::U1: case TypeKind::Bool: bits &= 0xFF; break;
        case TypeKind::U2: case TypeKind::Char: bits &= 0xFFFF; break;
        case TypeKind::U4: case TypeKind::R4: bits &= 0xFFFFFFFFull; break;
        default: break;
        }
        out.bits = bits;
        return out;
    }
    if (type->isValueType) {
        const u32 size = type->size ? type->size : 8;
        const u64 p = rt.frameAlloc(rt.frame(), size, 8);
        if (p) rt.writeGuest(p, src, size);
        out.bits = p;
        out.address = true;
        return out;
    }
    u64 ref = 0;
    std::memcpy(&ref, src, 8);
    out.bits = ref;
    return out;
}

Value listElemAt(Runtime& rt, Runtime::ListState& ls, u32 i)
{
    Value out;
    if (i >= ls.count || !ls.elem) return out;
    return loadElem(rt, ls.elem, ls.storage.data() + (size_t)i * ls.elemSize);
}

bool listStoreAt(Runtime& rt, Runtime::ListState& ls, u32 i, const Value& v)
{
    if (i >= ls.count || !ls.elem) return false;
    storeElem(rt, ls.elem, ls.storage.data() + (size_t)i * ls.elemSize, v);
    (void)rt;
    return true;
}

bool listGrow(Runtime& rt, Runtime::ListState& ls, u32 capacity)
{
    if (ls.elemSize == 0) return false;
    if (capacity <= ls.storage.size() / ls.elemSize) return true;
    if (capacity > kMaxElements / ls.elemSize) return false;
    const u32 cap = grownCapacity((u32)(ls.storage.size() / ls.elemSize), capacity);
    if (cap > kMaxElements / ls.elemSize) return false;
    ls.storage.resize((size_t)cap * ls.elemSize, 0);
    (void)rt;
    return true;
}

Value arrayElemAt(Runtime& rt, u64 arr, u64 index)
{
    Value out;
    u64 len = 0;
    ClrType* elem = nullptr;
    u32 esize = 0;
    if (!arrayHeader(rt, arr, len, elem, esize) || index >= len) return out;
    if (!elem) elem = rt.objectType();
    rt.readMemoryValue(rt.frame(), elem, arr + 24 + index * esize, out);
    return out;
}

bool arrayStoreAt(Runtime& rt, u64 arr, u64 index, const Value& v)
{
    u64 len = 0;
    ClrType* elem = nullptr;
    u32 esize = 0;
    if (!arrayHeader(rt, arr, len, elem, esize) || index >= len) return false;
    return rt.writeMemoryValue(rt.frame(), elem ? elem : rt.objectType(),
                               arr + 24 + index * esize, v);
}

ClrType* dictionaryEntryType(Runtime& rt)
{
    ClrType* t = rt.ensureBuiltinType("System.Collections.DictionaryEntry");
    if (!t) return nullptr;
    // The descriptor table has no DictionaryEntry entry, so the fabricated type
    // starts as an empty class. foreach over a Hashtable needs a 16-byte value.
    if (!t->isValueType || t->size < 16) {
        t->isValueType = true;
        t->kind = TypeKind::ValueType;
        t->size = 16;
        t->instanceSize = 16;
        t->layoutDone = true;
    }
    return t;
}

bool fillDictionaryEntryValue(Runtime& rt, u64 key, u64 val, Value& out)
{
    ClrType* t = dictionaryEntryType(rt);
    if (!t) return false;
    const u64 p = rt.frameAlloc(rt.frame(), 16, 8);
    if (!p) return false;
    rt.writeGuest<u64>(p, key);
    rt.writeGuest<u64>(p + 8, val);
    out = Value{p, t, false};
    out.address = true;
    return true;
}

u64 retStructPayload(CallContext& c, ClrType* t, u32 size)
{
    if (!t) return 0;
    c.rt.ensureLayout(t);
    const u32 n = size ? size : (t->size ? t->size : 8);
    const u64 p = c.rt.frameAlloc(c.rt.frame(), n, 8);
    if (!p) return 0;
    std::vector<u8> zero(n, 0);
    c.rt.writeGuest(p, zero.data(), zero.size());
    return p;
}

bool fillDictionaryEntry(CallContext& c, u64 key, u64 val)
{
    ClrType* t = c.rt.ensureBuiltinType("System.Collections.DictionaryEntry");
    if (!t) return false;
    const u64 p = retStructPayload(c, t, 16);
    if (!p) return false;
    c.rt.writeGuest<u64>(p, key);
    c.rt.writeGuest<u64>(p + 8, val);
    c.ret = Value{p, t, false};
    return true;
}

Value keyValuePair(Runtime& rt, const Runtime::DictState& ds, u32 i)
{
    ClrType* def = rt.ensureBuiltinType("System.Collections.Generic.KeyValuePair`2");
    ClrType* kp = def ? rt.makeGenericInstance(def, {ds.keyType, ds.valType}) : nullptr;
    Value out;
    if (!kp || i >= ds.count) return out;
    const u32 ks = ds.elemSize ? ds.elemSize : 8;
    const u32 vs = ds.valSize ? ds.valSize : 8;
    const u32 vo = (ks + 7) & ~7u;
    const u32 size = vo + vs;
    const u64 p = rt.frameAlloc(rt.frame(), size, 8);
    if (!p) return out;
    std::vector<u8> buf(size, 0);
    std::memcpy(buf.data(), ds.keys.data() + (size_t)i * ks, ks);
    std::memcpy(buf.data() + vo, ds.vals.data() + (size_t)i * vs, vs);
    rt.writeGuest(p, buf.data(), buf.size());
    out.bits = p;
    out.type = kp;
    out.address = true;
    return out;
}

// Index into a sequence, honouring Stack's top-down enumeration order.
bool seqGetAt(Runtime& rt, const SeqRef& seq, u32 index, Value& out)
{
    const u32 n = seqCount(rt, seq);
    if (index >= n) return false;
    switch (seq.kind) {
    case SeqKind::Array:
        out = arrayElemAt(rt, seq.obj, index);
        return out.type != nullptr;
    case SeqKind::List:
        if (!seq.list) return false;
        out = listElemAt(rt, *seq.list, index);
        return out.type != nullptr;
    case SeqKind::ArrayList:
    case SeqKind::Queue:
    case SeqKind::HashSet:
        if (!seq.raw || index >= seq.raw->count) return false;
        out = loadElem(rt, seq.raw->elem, seq.raw->storage.data() + (size_t)index * seq.raw->elemSize);
        return out.type != nullptr;
    case SeqKind::Stack: {
        if (!seq.raw) return false;
        const u32 pos = seq.raw->count - 1 - index;
        out = loadElem(rt, seq.raw->elem, seq.raw->storage.data() + (size_t)pos * seq.raw->elemSize);
        return out.type != nullptr;
    }
    case SeqKind::Dictionary: {
        auto it = rt.dictionaries.find(seq.obj);
        if (it == rt.dictionaries.end()) return false;
        out = keyValuePair(rt, it->second, index);
        return out.type != nullptr;
    }
    case SeqKind::HashTable: {
        auto it = hashTables.find(seq.obj);
        if (it == hashTables.end() || index >= it->second.keys.size()) return false;
        return fillDictionaryEntryValue(rt, it->second.keys[index], it->second.vals[index], out);
    }
    case SeqKind::DictKeys:
    case SeqKind::DictValues: {
        auto vit = dictViews.find(seq.obj);
        if (vit == dictViews.end()) return false;
        auto it = rt.dictionaries.find(vit->second.dict);
        if (it == rt.dictionaries.end() || index >= it->second.count) return false;
        const Runtime::DictState& ds = it->second;
        out = loadElem(rt, vit->second.values ? ds.valType : ds.keyType,
                       vit->second.values ? ds.vals.data() + (size_t)index * ds.valSize
                                          : ds.keys.data() + (size_t)index * ds.elemSize);
        return out.type != nullptr;
    }
    default:
        return false;
    }
}

// ---- enumerator cursor ----------------------------------------------------
// An enumerator is a guest word holding a key into `cursors`. The key is the
// address the cursor lives at (the struct slot) or the heap object address, so
// a boxed copy, a slot holding a reference, and a direct object call all resolve
// to the same entry.

struct CursorState {
    u64 source = 0;
    s32 index = -1;
};

std::map<u64, CursorState> cursors;

u64 cursorWordAddr(CallContext& c)
{
    if (c.selfBoxed) return c.self + 8;
    ClrType* t = c.rt.runtimeTypeOf(c.self);
    if (t && c.owner && t == c.owner) return c.self + 8;
    return c.self;
}

CursorState* cursorOf(CallContext& c)
{
    u64 word = 0;
    if (!c.rt.readGuest<u64>(cursorWordAddr(c), word)) return nullptr;
    auto it = cursors.find(word);
    return it == cursors.end() ? nullptr : &it->second;
}

u64 makeEnumerator(CallContext& c, u64 source)
{
    ClrType* declared = c.method ? c.method->sig.ret.resolvedType : nullptr;
    if (declared && declared->isValueType) {
        c.rt.ensureLayout(declared);
        u32 size = declared->size ? declared->size : 8;
        if (size < 8) size = 8;
        const u64 p = c.rt.frameAlloc(c.rt.frame(), size, 8);
        if (!p) {
            retVoid(c);
            return 0;
        }
        std::vector<u8> zero(size, 0);
        c.rt.writeGuest(p, zero.data(), zero.size());
        cursors[p] = CursorState{source, -1};
        c.rt.writeGuest<u64>(p, p);
        retObj(c, p, declared);
        return p;
    }
    ClrType* iface = nullptr;
    if (c.owner && !c.owner->args.empty()) {
        ClrType* def = c.rt.ensureBuiltinType("System.Collections.Generic.IEnumerator`1");
        if (def) iface = c.rt.makeGenericInstance(def, {c.owner->args[0]});
    }
    if (!iface) iface = c.rt.ensureBuiltinType("System.Collections.IEnumerator");
    if (!iface) {
        retVoid(c);
        return 0;
    }
    if (iface->instanceSize < 8) iface->instanceSize = 8;
    iface->layoutDone = true;
    const u64 obj = c.rt.allocObject(iface);
    if (!obj) {
        retVoid(c);
        return 0;
    }
    cursors[obj] = CursorState{source, -1};
    c.rt.writeGuest<u64>(obj + 8, obj);
    retObj(c, obj, iface);
    return obj;
}

RawList& arrayListOf(CallContext& c)
{
    auto it = arrayLists.find(c.self);
    if (it != arrayLists.end()) return it->second;
    RawList rl;
    rl.elem = c.rt.objectType();
    rl.elemSize = 8;
    return arrayLists.emplace(c.self, std::move(rl)).first->second;
}

int compareValues(Runtime& rt, const Value& a, const Value& b)
{
    ClrType* at = a.type;
    ClrType* bt = b.type;
    if (!at) at = a.bits ? rt.runtimeTypeOf(a.bits) : nullptr;
    if (!bt) bt = b.bits ? rt.runtimeTypeOf(b.bits) : nullptr;
    if (at && at->kind == TypeKind::String) {
        const std::u16string x = a.bits ? rt.readString(a.bits) : std::u16string();
        const std::u16string y = b.bits ? rt.readString(b.bits) : std::u16string();
        if (x < y) return -1;
        return x == y ? 0 : 1;
    }
    if (at && bt && at->isPrimitive && bt->isPrimitive) {
        const u64 x = scalarOf(rt, a);
        const u64 y = scalarOf(rt, b);
        switch (at->kind) {
        case TypeKind::I1: case TypeKind::I2: case TypeKind::I4: case TypeKind::I8:
            return (s64)x < (s64)y ? -1 : ((s64)x == (s64)y ? 0 : 1);
        case TypeKind::R4: {
            float f = 0, g = 0;
            u32 xb = (u32)x, yb = (u32)y;
            std::memcpy(&f, &xb, 4);
            std::memcpy(&g, &yb, 4);
            return f < g ? -1 : (f == g ? 0 : 1);
        }
        case TypeKind::R8: {
            double f = 0, g = 0;
            std::memcpy(&f, &x, 8);
            std::memcpy(&g, &y, 8);
            return f < g ? -1 : (f == g ? 0 : 1);
        }
        default:
            return x < y ? -1 : (x == y ? 0 : 1);
        }
    }
    if (at && bt && at->isValueType && bt->isValueType) {
        const u32 size = std::min(at->size ? at->size : 8, bt->size ? bt->size : 8);
        std::vector<u8> x(size, 0), y(size, 0);
        rt.readGuest(a.bits, x.data(), x.size());
        rt.readGuest(b.bits, y.data(), y.size());
        const int cmp = std::memcmp(x.data(), y.data(), size);
        return cmp < 0 ? -1 : (cmp == 0 ? 0 : 1);
    }
    return a.bits < b.bits ? -1 : (a.bits == b.bits ? 0 : 1);
}

int compareElements(Runtime& rt, ClrType* elem, u32 esize, const u8* a, const u8* b)
{
    if (elem && elem->kind == TypeKind::String) {
        u64 xa = 0, xb = 0;
        std::memcpy(&xa, a, 8);
        std::memcpy(&xb, b, 8);
        const std::u16string x = xa ? rt.readString(xa) : std::u16string();
        const std::u16string y = xb ? rt.readString(xb) : std::u16string();
        if (x < y) return -1;
        return x == y ? 0 : 1;
    }
    if (elem && elem->isPrimitive) {
        const u32 size = std::min<u32>(elem->size ? elem->size : 8, esize);
        u64 x = 0, y = 0;
        std::memcpy(&x, a, size);
        std::memcpy(&y, b, size);
        switch (elem->kind) {
        case TypeKind::I1: return (s8)x < (s8)y ? -1 : ((s8)x == (s8)y ? 0 : 1);
        case TypeKind::I2: return (s16)x < (s16)y ? -1 : ((s16)x == (s16)y ? 0 : 1);
        case TypeKind::I4: return (s32)x < (s32)y ? -1 : ((s32)x == (s32)y ? 0 : 1);
        case TypeKind::I8: return (s64)x < (s64)y ? -1 : ((s64)x == (s64)y ? 0 : 1);
        case TypeKind::R4: {
            float f = 0, g = 0;
            u32 xb = (u32)x, yb = (u32)y;
            std::memcpy(&f, &xb, 4);
            std::memcpy(&g, &yb, 4);
            return f < g ? -1 : (f == g ? 0 : 1);
        }
        case TypeKind::R8: {
            double f = 0, g = 0;
            std::memcpy(&f, &x, 8);
            std::memcpy(&g, &y, 8);
            return f < g ? -1 : (f == g ? 0 : 1);
        }
        default: return x < y ? -1 : (x == y ? 0 : 1);
        }
    }
    if (elem && elem->isValueType) {
        const int cmp = std::memcmp(a, b, esize);
        return cmp < 0 ? -1 : (cmp == 0 ? 0 : 1);
    }
    u64 x = 0, y = 0;
    std::memcpy(&x, a, 8);
    std::memcpy(&y, b, 8);
    return x < y ? -1 : (x == y ? 0 : 1);
}

void sortArrayRange(Runtime& rt, u64 arr, s64 start, s64 count)
{
    u64 len = 0;
    ClrType* elem = nullptr;
    u32 esize = 0;
    if (!arrayHeader(rt, arr, len, elem, esize) || esize == 0 || len < 2) return;
    if (start < 0) start = 0;
    if ((u64)start >= len) return;
    u64 n = count < 0 ? len - (u64)start : (u64)count;
    n = std::min(n, len - (u64)start);
    if (n < 2) return;
    std::vector<u8> tmp((size_t)n * esize);
    const u64 base = arr + 24 + (u64)start * esize;
    if (!rt.readGuest(base, tmp.data(), tmp.size())) return;
    std::vector<u32> order((size_t)n);
    for (u32 i = 0; i < (u32)n; i++) order[(size_t)i] = i;
    std::stable_sort(order.begin(), order.end(), [&](u32 x, u32 y) {
        return compareElements(rt, elem, esize, tmp.data() + (size_t)x * esize,
                               tmp.data() + (size_t)y * esize) < 0;
    });
    std::vector<u8> out(tmp.size(), 0);
    for (u32 i = 0; i < (u32)n; i++)
        std::memcpy(out.data() + (size_t)i * esize,
                    tmp.data() + (size_t)order[(size_t)i] * esize, esize);
    rt.writeGuest(base, out.data(), out.size());
}

} // namespace

void installCollectionsShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add)
{
    auto addType = [&](const std::string& typeName, const std::string& method, int arity,
                       std::function<bool(CallContext&)> fn) {
        add(typeName + "::" + method + "/" + std::to_string(arity), std::move(fn));
    };

    auto seqOfSelf = [](CallContext& c) {
        SeqRef seq;
        lookupSeq(c.rt, c.self, seq);
        return seq;
    };

    // ---- IEnumerator / IDictionaryEnumerator protocol -------------------
    std::function<bool(CallContext&)> enumMoveNext = [](CallContext& c) {
        CursorState* cur = cursorOf(c);
        if (!cur) {
            retBool(c, false);
            return true;
        }
        SeqRef seq;
        if (!lookupSeq(c.rt, cur->source, seq)) {
            retBool(c, false);
            return true;
        }
        cur->index++;
        retBool(c, cur->index >= 0 && (u32)cur->index < seqCount(c.rt, seq));
        return true;
    };
    std::function<bool(CallContext&)> enumCurrent = [](CallContext& c) {
        CursorState* cur = cursorOf(c);
        if (!cur) {
            c.rt.throwManaged("System.InvalidOperationException", "enumerator has no source");
            return true;
        }
        SeqRef seq;
        Value v;
        if (cur->index < 0 || !lookupSeq(c.rt, cur->source, seq) ||
            !seqGetAt(c.rt, seq, (u32)cur->index, v)) {
            c.rt.throwManaged("System.InvalidOperationException", "enumerator out of range");
            return true;
        }
        if (v.type && v.type->isValueType && !v.boxed) {
            const bool generic = c.owner && !c.owner->args.empty();
            if (!generic) {
                retObj(c, boxRef(c.rt, v), c.rt.objectType());
                return true;
            }
        }
        c.ret = v;
        return true;
    };
    std::function<bool(CallContext&)> enumReset = [](CallContext& c) {
        CursorState* cur = cursorOf(c);
        if (cur) cur->index = -1;
        retVoid(c);
        return true;
    };
    std::function<bool(CallContext&)> enumDispose = [](CallContext& c) {
        u64 word = 0;
        if (c.rt.readGuest<u64>(cursorWordAddr(c), word)) cursors.erase(word);
        retVoid(c);
        return true;
    };

    add("System.Collections.IEnumerator::MoveNext/0", enumMoveNext);
    add("System.Collections.IEnumerator::get_Current/0", enumCurrent);
    add("System.Collections.IEnumerator::Reset/0", enumReset);
    add("System.Collections.IEnumerator::Dispose/0", enumDispose);
    add("System.Collections.Generic.IEnumerator`1::MoveNext/0", enumMoveNext);
    add("System.Collections.Generic.IEnumerator`1::get_Current/0", enumCurrent);
    add("System.Collections.Generic.IEnumerator`1::Reset/0", enumReset);
    add("System.Collections.Generic.IEnumerator`1::Dispose/0", enumDispose);

    const char* const enumeratorTypes[] = {
        "System.Collections.Generic.Queue`1/Enumerator",
        "System.Collections.Generic.Stack`1/Enumerator",
        "System.Collections.Generic.HashSet`1/Enumerator",
        "System.Collections.Generic.Dictionary`2/KeyCollection/Enumerator",
        "System.Collections.Generic.Dictionary`2/ValueCollection/Enumerator",
    };
    for (const char* name : enumeratorTypes) {
        const std::string type = name;
        add(type + "::MoveNext/0", enumMoveNext);
        add(type + "::get_Current/0", enumCurrent);
        add(type + "::Reset/0", enumReset);
        add(type + "::Dispose/0", enumDispose);
    }

    add("System.Collections.IDictionaryEnumerator::MoveNext/0", enumMoveNext);
    add("System.Collections.IDictionaryEnumerator::Reset/0", enumReset);
    add("System.Collections.IDictionaryEnumerator::Dispose/0", enumDispose);
    add("System.Collections.IDictionaryEnumerator::get_Current/0", [enumCurrent](CallContext& c) {
        return enumCurrent(c);
    });
    auto dictionaryEnumerator = [](CallContext& c) -> const HashTableState* {
        CursorState* cur = cursorOf(c);
        if (!cur) return nullptr;
        auto it = hashTables.find(cur->source);
        if (it == hashTables.end()) return nullptr;
        if (cur->index < 0 || (size_t)cur->index >= it->second.keys.size()) return nullptr;
        return &it->second;
    };
    add("System.Collections.IDictionaryEnumerator::get_Entry/0", [dictionaryEnumerator](CallContext& c) {
        const HashTableState* ht = dictionaryEnumerator(c);
        if (!ht) {
            c.rt.throwManaged("System.InvalidOperationException", "enumerator out of range");
            return true;
        }
        CursorState* cur = cursorOf(c);
        fillDictionaryEntry(c, ht->keys[(size_t)cur->index], ht->vals[(size_t)cur->index]);
        return true;
    });
    add("System.Collections.IDictionaryEnumerator::get_Key/0", [dictionaryEnumerator](CallContext& c) {
        const HashTableState* ht = dictionaryEnumerator(c);
        if (!ht) {
            retObjNull(c);
            return true;
        }
        CursorState* cur = cursorOf(c);
        retObj(c, ht->keys[(size_t)cur->index], c.rt.objectType());
        return true;
    });
    add("System.Collections.IDictionaryEnumerator::get_Value/0", [dictionaryEnumerator](CallContext& c) {
        const HashTableState* ht = dictionaryEnumerator(c);
        if (!ht) {
            retObjNull(c);
            return true;
        }
        CursorState* cur = cursorOf(c);
        retObj(c, ht->vals[(size_t)cur->index], c.rt.objectType());
        return true;
    });
    add("System.Collections.DictionaryEntry::get_Key/0", [](CallContext& c) {
        const u64 p = c.selfBoxed ? c.self + 8 : c.self;
        u64 key = 0;
        c.rt.readGuest<u64>(p, key);
        retObj(c, key, c.rt.objectType());
        return true;
    });
    add("System.Collections.DictionaryEntry::get_Value/0", [](CallContext& c) {
        const u64 p = c.selfBoxed ? c.self + 8 : c.self;
        u64 val = 0;
        c.rt.readGuest<u64>(p + 8, val);
        retObj(c, val, c.rt.objectType());
        return true;
    });

    // ---- IEnumerable: one cursor over any collection --------------------
    auto startEnumeration = [](CallContext& c) -> bool {
        SeqRef seq;
        if (!lookupSeq(c.rt, c.self, seq)) {
            retObjNull(c);
            return true;
        }
        makeEnumerator(c, c.self);
        return true;
    };
    add("System.Collections.IEnumerable::GetEnumerator/0", startEnumeration);
    add("System.Collections.Generic.IEnumerable`1::GetEnumerator/0", startEnumeration);

    // ---- List<T> --------------------------------------------------------
    auto listState = [](CallContext& c) -> Runtime::ListState* {
        auto it = c.rt.lists.find(c.self);
        if (it != c.rt.lists.end()) return &it->second;
        Runtime::ListState st;
        st.elem = genericArg(c, 0);
        st.elemSize = st.elem->isValueType ? (st.elem->size ? st.elem->size : 8) : 8;
        return &c.rt.lists.emplace(c.self, std::move(st)).first->second;
    };

    addType("System.Collections.Generic.List`1", "Reverse", 0, [listState](CallContext& c) {
        Runtime::ListState* ls = listState(c);
        if (!ls || ls->elemSize == 0) { retVoid(c); return true; }
        std::vector<u8> swap((size_t)ls->elemSize);
        for (u32 i = 0; i < ls->count / 2; i++) {
            u8* a = ls->storage.data() + (size_t)i * ls->elemSize;
            u8* b = ls->storage.data() + (size_t)(ls->count - i - 1) * ls->elemSize;
            std::memcpy(swap.data(), a, ls->elemSize);
            std::memcpy(a, b, ls->elemSize);
            std::memcpy(b, swap.data(), ls->elemSize);
        }
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "TrimExcess", 0, [](CallContext& c) {
        auto it = c.rt.lists.find(c.self);
        if (it != c.rt.lists.end() && it->second.elemSize)
            it->second.storage.resize((size_t)it->second.count * it->second.elemSize);
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "LastIndexOf", 1, [listState](CallContext& c) {
        Runtime::ListState* ls = listState(c);
        if (!ls) { retI32(c, -1); return true; }
        for (u32 i = ls->count; i-- > 0;) {
            Value v = listElemAt(c.rt, *ls, i);
            if (keyEquals(c.rt, v, argAt(c, 0))) { retI32(c, (s32)i); return true; }
        }
        retI32(c, -1);
        return true;
    });
    addType("System.Collections.Generic.List`1", "IndexOf", 2, [listState](CallContext& c) {
        Runtime::ListState* ls = listState(c);
        if (!ls) { retI32(c, -1); return true; }
        const s32 start = std::max(0, argS32(c, 1));
        for (u32 i = (u32)start; i < ls->count; i++) {
            Value v = listElemAt(c.rt, *ls, i);
            if (keyEquals(c.rt, v, argAt(c, 0))) { retI32(c, (s32)i); return true; }
        }
        retI32(c, -1);
        return true;
    });
    addType("System.Collections.Generic.List`1", "CopyTo", 1, [listState](CallContext& c) {
        Runtime::ListState* ls = listState(c);
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 esize = 0;
        if (!ls || !arrayHeader(c.rt, argU64(c, 0), len, elem, esize)) { retVoid(c); return true; }
        const u32 n = std::min<u32>(ls->count, (u32)len);
        if (esize == ls->elemSize && n)
            c.rt.writeGuest(argU64(c, 0) + 24, ls->storage.data(), (size_t)n * esize);
        else
            for (u32 i = 0; i < n; i++)
                arrayStoreAt(c.rt, argU64(c, 0), i, listElemAt(c.rt, *ls, i));
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "CopyTo", 2, [listState](CallContext& c) {
        Runtime::ListState* ls = listState(c);
        if (!ls) { retVoid(c); return true; }
        const u64 dst = argU64(c, 0);
        u64 dlen = 0;
        ClrType* delem = nullptr;
        u32 dsize = 0;
        if (!arrayHeader(c.rt, dst, dlen, delem, dsize)) { retVoid(c); return true; }
        const u64 at = (u64)std::max(0, argS32(c, 1));
        if (at > dlen || ls->count > dlen - at) {
            c.rt.throwManaged("System.ArgumentException", "destination array too small");
            return true;
        }
        for (u32 i = 0; i < ls->count; i++)
            arrayStoreAt(c.rt, dst, at + i, listElemAt(c.rt, *ls, i));
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "CopyTo", 3, [listState](CallContext& c) {
        Runtime::ListState* ls = listState(c);
        if (!ls) { retVoid(c); return true; }
        const u32 start = std::min<u32>((u32)std::max(0, argS32(c, 1)), ls->count);
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 esize = 0;
        if (!arrayHeader(c.rt, argU64(c, 0), len, elem, esize)) { retVoid(c); return true; }
        const s32 count = std::max(0, argS32(c, 2));
        const u32 n = std::min<u32>((u32)count, std::min<u32>(ls->count - start, (u32)len));
        for (u32 i = 0; i < n; i++)
            arrayStoreAt(c.rt, argU64(c, 0), i, listElemAt(c.rt, *ls, start + i));
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "Sort", 1, [listState](CallContext& c) {
        Runtime::ListState* ls = listState(c);
        const u64 comparer = argU64(c, 0);
        if (!ls || ls->count < 2) { retVoid(c); return true; }
        std::vector<Value> items;
        items.reserve(ls->count);
        for (u32 i = 0; i < ls->count; i++) items.push_back(listElemAt(c.rt, *ls, i));
        if (!comparer) {
            std::stable_sort(items.begin(), items.end(), [&](const Value& a, const Value& b) {
                return compareValues(c.rt, a, b) < 0;
            });
        } else {
            bool failed = false;
            std::stable_sort(items.begin(), items.end(), [&](const Value& a, const Value& b) {
                if (failed) return false;
                Value out;
                if (!c.rt.invokeDelegate(comparer, {a, b}, out)) {
                    failed = true;
                    return false;
                }
                return (s32)out.bits < 0;
            });
            if (failed) return true;
        }
        for (u32 i = 0; i < items.size(); i++) listStoreAt(c.rt, *ls, i, items[i]);
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "Find", 1, [listState](CallContext& c) {
        Runtime::ListState* ls = listState(c);
        const u64 pred = argU64(c, 0);
        if (!ls || !pred) { retObjNull(c); return true; }
        for (u32 i = 0; i < ls->count; i++) {
            Value item = listElemAt(c.rt, *ls, i);
            Value out;
            if (!c.rt.invokeDelegate(pred, {item}, out)) return true;
            if (out.bits) { c.ret = item; return true; }
        }
        retObjNull(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "FindIndex", 1, [listState](CallContext& c) {
        Runtime::ListState* ls = listState(c);
        const u64 pred = argU64(c, 0);
        if (!ls || !pred) { retI32(c, -1); return true; }
        for (u32 i = 0; i < ls->count; i++) {
            Value item = listElemAt(c.rt, *ls, i);
            Value out;
            if (!c.rt.invokeDelegate(pred, {item}, out)) return true;
            if (out.bits) { retI32(c, (s32)i); return true; }
        }
        retI32(c, -1);
        return true;
    });
    addType("System.Collections.Generic.List`1", "Exists", 1, [listState](CallContext& c) {
        Runtime::ListState* ls = listState(c);
        const u64 pred = argU64(c, 0);
        if (!ls || !pred) { retBool(c, false); return true; }
        for (u32 i = 0; i < ls->count; i++) {
            Value out;
            if (!c.rt.invokeDelegate(pred, {listElemAt(c.rt, *ls, i)}, out)) return true;
            if (out.bits) { retBool(c, true); return true; }
        }
        retBool(c, false);
        return true;
    });
    addType("System.Collections.Generic.List`1", "ForEach", 1, [listState](CallContext& c) {
        Runtime::ListState* ls = listState(c);
        const u64 action = argU64(c, 0);
        if (!ls || !action) { retVoid(c); return true; }
        const u32 n = ls->count;
        for (u32 i = 0; i < n; i++) {
            if (i >= ls->count) break;
            Value out;
            if (!c.rt.invokeDelegate(action, {listElemAt(c.rt, *ls, i)}, out)) return true;
        }
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.List`1", "RemoveAll", 1, [listState](CallContext& c) {
        Runtime::ListState* ls = listState(c);
        const u64 pred = argU64(c, 0);
        if (!ls || !pred || ls->elemSize == 0) { retI32(c, 0); return true; }
        u32 kept = 0;
        const u32 n = ls->count;
        for (u32 i = 0; i < n; i++) {
            Value item = listElemAt(c.rt, *ls, i);
            Value out;
            if (!c.rt.invokeDelegate(pred, {item}, out)) return true;
            if (!out.bits) {
                if (kept != i)
                    std::memmove(ls->storage.data() + (size_t)kept * ls->elemSize,
                                 ls->storage.data() + (size_t)i * ls->elemSize, ls->elemSize);
                kept++;
            }
        }
        const s32 removed = (s32)(n - kept);
        ls->count = kept;
        if (kept < n)
            std::fill(ls->storage.begin() + (size_t)kept * ls->elemSize, ls->storage.end(), (u8)0);
        retI32(c, removed);
        return true;
    });

    // ---- Dictionary<K,V> -----------------------------------------------
    addType("System.Collections.Generic.Dictionary`2", ".ctor", 3, [](CallContext& c) {
        retVoid(c);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "get_Keys", 0, [](CallContext& c) {
        ClrType* def = c.rt.ensureBuiltinType("System.Collections.Generic.Dictionary`2/KeyCollection");
        ClrType* t = def ? c.rt.makeGenericInstance(def, {genericArg(c, 0), genericArg(c, 1)})
                         : nullptr;
        if (!t) { retObjNull(c); return true; }
        const u64 obj = c.rt.allocObject(t);
        dictViews[obj] = DictViewState{c.self, false};
        retObj(c, obj, t);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "get_Values", 0, [](CallContext& c) {
        ClrType* def = c.rt.ensureBuiltinType("System.Collections.Generic.Dictionary`2/ValueCollection");
        ClrType* t = def ? c.rt.makeGenericInstance(def, {genericArg(c, 0), genericArg(c, 1)})
                         : nullptr;
        if (!t) { retObjNull(c); return true; }
        const u64 obj = c.rt.allocObject(t);
        dictViews[obj] = DictViewState{c.self, true};
        retObj(c, obj, t);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "ContainsValue", 1, [](CallContext& c) {
        auto it = c.rt.dictionaries.find(c.self);
        if (it == c.rt.dictionaries.end()) { retBool(c, false); return true; }
        Runtime::DictState& ds = it->second;
        for (u32 i = 0; i < ds.count; i++) {
            Value v = loadElem(c.rt, ds.valType, ds.vals.data() + (size_t)i * ds.valSize);
            if (keyEquals(c.rt, v, argAt(c, 0))) { retBool(c, true); return true; }
        }
        retBool(c, false);
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "EnsureCapacity", 1, [](CallContext& c) {
        retI32(c, std::max(0, argS32(c, 0)));
        return true;
    });
    addType("System.Collections.Generic.Dictionary`2", "TrimExcess", 0, [](CallContext& c) {
        retVoid(c);
        return true;
    });

    const char* const dictViewsNames[] = {"System.Collections.Generic.Dictionary`2/KeyCollection",
                                          "System.Collections.Generic.Dictionary`2/ValueCollection"};
    for (const char* name : dictViewsNames) {
        const std::string type = name;
        addType(type, "get_Count", 0, [](CallContext& c) {
            auto vit = dictViews.find(c.self);
            if (vit == dictViews.end()) { retI32(c, 0); return true; }
            auto it = c.rt.dictionaries.find(vit->second.dict);
            retI32(c, it == c.rt.dictionaries.end() ? 0 : (s32)it->second.count);
            return true;
        });
        addType(type, "GetEnumerator", 0, [](CallContext& c) {
            makeEnumerator(c, c.self);
            return true;
        });
        addType(type, "CopyTo", 1, [](CallContext& c) {
            auto vit = dictViews.find(c.self);
            auto it = vit == dictViews.end() ? c.rt.dictionaries.end()
                                             : c.rt.dictionaries.find(vit->second.dict);
            if (it == c.rt.dictionaries.end()) { retVoid(c); return true; }
            const Runtime::DictState& ds = it->second;
            const bool values = vit->second.values;
            for (u32 i = 0; i < ds.count; i++) {
                Value v = loadElem(c.rt, values ? ds.valType : ds.keyType,
                                   values ? ds.vals.data() + (size_t)i * ds.valSize
                                          : ds.keys.data() + (size_t)i * ds.elemSize);
                arrayStoreAt(c.rt, argU64(c, 0), i, Value{boxRef(c.rt, v), c.rt.objectType(), false});
            }
            retVoid(c);
            return true;
        });
    }

    // ---- System.Array ---------------------------------------------------
    addType("System.Array", "get_Rank", 0, [](CallContext& c) {
        auto it = arrayDims.find(c.self);
        retI32(c, it == arrayDims.end() ? 1 : (s32)it->second.size());
        return true;
    });
    addType("System.Array", "GetUpperBound", 1, [](CallContext& c) {
        const s32 dim = argS32(c, 0);
        auto it = arrayDims.find(c.self);
        if (it != arrayDims.end() && dim >= 0 && (size_t)dim < it->second.size()) {
            retI32(c, (s32)it->second[(size_t)dim] - 1);
            return true;
        }
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 esize = 0;
        if (!arrayHeader(c.rt, c.self, len, elem, esize) || dim != 0) { retI32(c, -1); return true; }
        retI32(c, (s32)len - 1);
        return true;
    });
    addType("System.Array", "GetLowerBound", 1, [](CallContext& c) {
        (void)argAt(c, 0);
        retI32(c, 0);
        return true;
    });
    addType("System.Array", "CreateInstance", 3, [](CallContext& c) {
        ClrType* elem = c.rt.typeFromObject(argU64(c, 0));
        const s32 d0 = std::max(0, argS32(c, 1));
        const s32 d1 = std::max(0, argS32(c, 2));
        if (!elem) elem = c.rt.objectType();
        if ((s64)d0 * (s64)d1 > (s64)kMaxElements) {
            c.rt.throwManaged("System.OutOfMemoryException", "array dimensions");
            return true;
        }
        const u64 arr = c.rt.allocArray(elem, (u32)((s64)d0 * (s64)d1));
        if (!arr) { retObjNull(c); return true; }
        arrayDims[arr] = std::vector<u32>{(u32)d0, (u32)d1};
        retObj(c, arr, c.rt.arrayType(elem));
        return true;
    });
    addType("System.Array", "GetValue", 2, [](CallContext& c) {
        const u64 i0 = argU64(c, 0);
        const u64 i1 = argU64(c, 1);
        auto dims = arrayDims.find(c.self);
        u64 index = i0;
        if (dims != arrayDims.end() && dims->second.size() == 2) {
            if (i0 >= dims->second[0] || i1 >= dims->second[1]) {
                c.rt.throwManaged("System.IndexOutOfRangeException", "array index");
                return true;
            }
            index = i0 * dims->second[1] + i1;
        }
        Value v = arrayElemAt(c.rt, c.self, index);
        if (!v.type) { retObjNull(c); return true; }
        if (v.type->isValueType) {
            retObj(c, boxRef(c.rt, v), c.rt.objectType());
            return true;
        }
        c.ret = v;
        return true;
    });
    addType("System.Array", "GetValue", 3, [](CallContext& c) {
        const u64 i0 = argU64(c, 0);
        const u64 i1 = argU64(c, 1);
        const u64 i2 = argU64(c, 2);
        const u64 dim1 = std::max<u64>(1, i1 + 1);
        const u64 index = (i0 * dim1 + i1) * std::max<u64>(1, i2 + 1);
        Value v = arrayElemAt(c.rt, c.self, index);
        if (!v.type) { retObjNull(c); return true; }
        if (v.type->isValueType) {
            retObj(c, boxRef(c.rt, v), c.rt.objectType());
            return true;
        }
        c.ret = v;
        return true;
    });
    addType("System.Array", "SetValue", 3, [](CallContext& c) {
        const u64 i0 = argU64(c, 0);
        const u64 i1 = argU64(c, 1);
        auto dims = arrayDims.find(c.self);
        u64 index = i0;
        if (dims != arrayDims.end() && dims->second.size() == 2) {
            if (i0 >= dims->second[0] || i1 >= dims->second[1]) {
                c.rt.throwManaged("System.IndexOutOfRangeException", "array index");
                return true;
            }
            index = i0 * dims->second[1] + i1;
        }
        const Value& boxed = argAt(c, 2);
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 esize = 0;
        if (!arrayHeader(c.rt, c.self, len, elem, esize) || index >= len) {
            c.rt.throwManaged("System.IndexOutOfRangeException", "array index");
            return true;
        }
        if (boxed.boxed && boxed.type && boxed.type->isValueType) {
            const u32 size = boxed.type->size ? boxed.type->size : 8;
            const u64 p = c.rt.frameAlloc(c.rt.frame(), size, 8);
            if (p) {
                std::vector<u8> buf(size, 0);
                c.rt.readGuest(boxed.bits + 8, buf.data(), size);
                c.rt.writeGuest(p, buf.data(), buf.size());
                arrayStoreAt(c.rt, c.self, index, Value{p, boxed.type, true});
            }
        } else {
            arrayStoreAt(c.rt, c.self, index, boxed);
        }
        retVoid(c);
        return true;
    });
    addType("System.Array", "IndexOf", 2, [](CallContext& c) {
        const u64 arr = argU64(c, 0);
        if (!arr) { retI32(c, -1); return true; }
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 esize = 0;
        if (!arrayHeader(c.rt, arr, len, elem, esize)) { retI32(c, -1); return true; }
        for (u64 i = 0; i < len; i++) {
            Value v = arrayElemAt(c.rt, arr, i);
            if (keyEquals(c.rt, v, argAt(c, 1))) { retI32(c, (s32)i); return true; }
        }
        retI32(c, -1);
        return true;
    });
    addType("System.Array", "LastIndexOf", 2, [](CallContext& c) {
        const u64 arr = argU64(c, 0);
        if (!arr) { retI32(c, -1); return true; }
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 esize = 0;
        if (!arrayHeader(c.rt, arr, len, elem, esize)) { retI32(c, -1); return true; }
        for (u64 i = len; i-- > 0;) {
            Value v = arrayElemAt(c.rt, arr, i);
            if (keyEquals(c.rt, v, argAt(c, 1))) { retI32(c, (s32)i); return true; }
        }
        retI32(c, -1);
        return true;
    });
    addType("System.Array", "Sort", 1, [](CallContext& c) {
        sortArrayRange(c.rt, argU64(c, 0), 0, -1);
        retVoid(c);
        return true;
    });
    addType("System.Array", "Sort", 2, [](CallContext& c) {
        sortArrayRange(c.rt, argU64(c, 0), 0, -1);
        retVoid(c);
        return true;
    });
    addType("System.Array", "Sort", 3, [](CallContext& c) {
        sortArrayRange(c.rt, argU64(c, 0), std::max(0, argS32(c, 1)),
                       std::max(0, argS32(c, 2)));
        retVoid(c);
        return true;
    });
    addType("System.Array", "Reverse", 3, [](CallContext& c) {
        const u64 arr = argU64(c, 0);
        u64 len = 0;
        ClrType* elem = nullptr;
        u32 esize = 0;
        if (!arrayHeader(c.rt, arr, len, elem, esize) || esize == 0) { retVoid(c); return true; }
        const u64 start = (u64)std::max(0, argS32(c, 1));
        u64 count = (u64)std::max(0, argS32(c, 2));
        if (start >= len) { retVoid(c); return true; }
        count = std::min(count, len - start);
        std::vector<u8> tmp((size_t)count * esize);
        c.rt.readGuest(arr + 24 + start * esize, tmp.data(), tmp.size());
        std::vector<u8> swap((size_t)esize);
        for (u64 i = 0; i < count / 2; i++) {
            std::memcpy(swap.data(), tmp.data() + (size_t)i * esize, esize);
            std::memcpy(tmp.data() + (size_t)i * esize,
                        tmp.data() + (size_t)(count - i - 1) * esize, esize);
            std::memcpy(tmp.data() + (size_t)(count - i - 1) * esize, swap.data(), esize);
        }
        c.rt.writeGuest(arr + 24 + start * esize, tmp.data(), tmp.size());
        retVoid(c);
        return true;
    });
    addType("System.Array", "GetEnumerator", 0, [](CallContext& c) {
        makeEnumerator(c, c.self);
        return true;
    });
    addType("System.Array", "CopyTo", 2, [](CallContext& c) {
        u64 slen = 0;
        ClrType* se = nullptr;
        u32 ses = 0;
        u64 dlen = 0;
        ClrType* de = nullptr;
        u32 des = 0;
        if (!arrayHeader(c.rt, c.self, slen, se, ses) ||
            !arrayHeader(c.rt, argU64(c, 0), dlen, de, des)) {
            retVoid(c);
            return true;
        }
        const u64 start = std::max<u64>(0, argU64(c, 1));
        if (start >= dlen) {
            c.rt.throwManaged("System.ArgumentException", "array too small");
            return true;
        }
        const u64 count = std::min(slen, dlen - start);
        for (u64 i = 0; i < count; i++)
            arrayStoreAt(c.rt, argU64(c, 0), start + i, arrayElemAt(c.rt, c.self, i));
        retVoid(c);
        return true;
    });

    // ---- ICollection<T> / IList<T> --------------------------------------
    const char* const listInterfaces[] = {
        "System.Collections.Generic.ICollection`1",
        "System.Collections.Generic.IList`1",
        "System.Collections.Generic.IReadOnlyList`1",
    };
    for (const char* name : listInterfaces) {
        const std::string type = name;
        addType(type, "get_Count", 0, [seqOfSelf](CallContext& c) {
            SeqRef seq = seqOfSelf(c);
            retI32(c, (s32)seqCount(c.rt, seq));
            return true;
        });
        addType(type, "get_Item", 1, [seqOfSelf](CallContext& c) {
            SeqRef seq = seqOfSelf(c);
            Value v;
            if (!seqGetAt(c.rt, seq, (u32)std::max(0, argS32(c, 0)), v)) {
                c.rt.throwManaged("System.ArgumentOutOfRangeException", "index");
                return true;
            }
            c.ret = v;
            return true;
        });
        addType(type, "set_Item", 2, [seqOfSelf](CallContext& c) {
            SeqRef seq = seqOfSelf(c);
            const s32 i = argS32(c, 0);
            if (seq.kind == SeqKind::List && seq.list && i >= 0 && (u32)i < seq.list->count)
                listStoreAt(c.rt, *seq.list, (u32)i, argAt(c, 1));
            else if (seq.kind == SeqKind::ArrayList && seq.raw && i >= 0 && (u32)i < seq.raw->count)
                storeElem(c.rt, seq.raw->elem,
                          seq.raw->storage.data() + (size_t)i * seq.raw->elemSize, argAt(c, 1));
            else {
                c.rt.throwManaged("System.ArgumentOutOfRangeException", "index");
                return true;
            }
            retVoid(c);
            return true;
        });
        addType(type, "Add", 1, [seqOfSelf](CallContext& c) {
            SeqRef seq = seqOfSelf(c);
            if (seq.kind == SeqKind::List && seq.list) {
                Runtime::ListState& ls = *seq.list;
                if (ls.count + 1 > ls.storage.size() / (ls.elemSize ? ls.elemSize : 1)) {
                    u32 cap = (u32)(ls.storage.size() / (ls.elemSize ? ls.elemSize : 1));
                    cap = cap < 4 ? 4 : cap * 2;
                    if (!listGrow(c.rt, ls, cap)) {
                        c.rt.throwManaged("System.OutOfMemoryException", "list");
                        return true;
                    }
                }
                ls.count++;
                listStoreAt(c.rt, ls, ls.count - 1, argAt(c, 0));
            } else if (seq.kind == SeqKind::ArrayList && seq.raw) {
                RawList& rl = *seq.raw;
                if (!rawEnsure(rl, rl.count + 1)) {
                    c.rt.throwManaged("System.OutOfMemoryException", "array list");
                    return true;
                }
                rl.count++;
                storeElem(c.rt, rl.elem, rl.storage.data() + (size_t)(rl.count - 1) * rl.elemSize,
                          argAt(c, 0));
            } else {
                c.rt.throwManaged("System.NotSupportedException", "fixed-size collection");
                return true;
            }
            retVoid(c);
            return true;
        });
        addType(type, "Contains", 1, [seqOfSelf](CallContext& c) {
            SeqRef seq = seqOfSelf(c);
            const u32 n = seqCount(c.rt, seq);
            for (u32 i = 0; i < n; i++) {
                Value v;
                if (!seqGetAt(c.rt, seq, i, v)) break;
                if (keyEquals(c.rt, v, argAt(c, 0))) { retBool(c, true); return true; }
            }
            retBool(c, false);
            return true;
        });
        addType(type, "IndexOf", 1, [seqOfSelf](CallContext& c) {
            SeqRef seq = seqOfSelf(c);
            const u32 n = seqCount(c.rt, seq);
            for (u32 i = 0; i < n; i++) {
                Value v;
                if (!seqGetAt(c.rt, seq, i, v)) break;
                if (keyEquals(c.rt, v, argAt(c, 0))) { retI32(c, (s32)i); return true; }
            }
            retI32(c, -1);
            return true;
        });
        addType(type, "Insert", 2, [seqOfSelf](CallContext& c) {
            SeqRef seq = seqOfSelf(c);
            if (seq.kind != SeqKind::List || !seq.list) {
                c.rt.throwManaged("System.NotSupportedException", "insert");
                return true;
            }
            Runtime::ListState& ls = *seq.list;
            const s32 at = argS32(c, 0);
            if (at < 0 || (u32)at > ls.count) {
                c.rt.throwManaged("System.ArgumentOutOfRangeException", "insert");
                return true;
            }
            if (ls.count + 1 > ls.storage.size() / (ls.elemSize ? ls.elemSize : 1)) {
                u32 cap = (u32)(ls.storage.size() / (ls.elemSize ? ls.elemSize : 1));
                cap = cap < 4 ? 4 : cap * 2;
                if (!listGrow(c.rt, ls, cap)) {
                    c.rt.throwManaged("System.OutOfMemoryException", "list");
                    return true;
                }
            }
            const size_t off = (size_t)at * ls.elemSize;
            const size_t remain = (size_t)(ls.count - (u32)at) * ls.elemSize;
            if (remain) std::memmove(ls.storage.data() + off + ls.elemSize,
                                     ls.storage.data() + off, remain);
            ls.count++;
            listStoreAt(c.rt, ls, (u32)at, argAt(c, 1));
            retVoid(c);
            return true;
        });
        addType(type, "Remove", 1, [seqOfSelf](CallContext& c) {
            SeqRef seq = seqOfSelf(c);
            if (seq.kind != SeqKind::List || !seq.list) { retBool(c, false); return true; }
            Runtime::ListState& ls = *seq.list;
            for (u32 i = 0; i < ls.count; i++) {
                Value v = listElemAt(c.rt, ls, i);
                if (!keyEquals(c.rt, v, argAt(c, 0))) continue;
                const size_t off = (size_t)i * ls.elemSize;
                const size_t remain = (size_t)(ls.count - i - 1) * ls.elemSize;
                if (remain) std::memmove(ls.storage.data() + off,
                                         ls.storage.data() + off + ls.elemSize, remain);
                ls.count--;
                retBool(c, true);
                return true;
            }
            retBool(c, false);
            return true;
        });
        addType(type, "RemoveAt", 1, [seqOfSelf](CallContext& c) {
            SeqRef seq = seqOfSelf(c);
            const s32 at = argS32(c, 0);
            if (seq.kind != SeqKind::List || !seq.list) {
                c.rt.throwManaged("System.NotSupportedException", "RemoveAt");
                return true;
            }
            Runtime::ListState& ls = *seq.list;
            if (at < 0 || (u32)at >= ls.count) {
                c.rt.throwManaged("System.ArgumentOutOfRangeException", "RemoveAt");
                return true;
            }
            const size_t off = (size_t)at * ls.elemSize;
            const size_t remain = (size_t)(ls.count - (u32)at - 1) * ls.elemSize;
            if (remain) std::memmove(ls.storage.data() + off,
                                     ls.storage.data() + off + ls.elemSize, remain);
            ls.count--;
            retVoid(c);
            return true;
        });
        addType(type, "Clear", 0, [seqOfSelf](CallContext& c) {
            SeqRef seq = seqOfSelf(c);
            if (seq.kind == SeqKind::List && seq.list) {
                seq.list->count = 0;
                std::fill(seq.list->storage.begin(), seq.list->storage.end(), (u8)0);
            }
            retVoid(c);
            return true;
        });
        addType(type, "CopyTo", 1, [seqOfSelf](CallContext& c) {
            SeqRef seq = seqOfSelf(c);
            const u32 n = seqCount(c.rt, seq);
            for (u32 i = 0; i < n; i++) {
                Value v;
                if (!seqGetAt(c.rt, seq, i, v)) break;
                arrayStoreAt(c.rt, argU64(c, 0), i, v);
            }
            retVoid(c);
            return true;
        });
        addType(type, "get_IsReadOnly", 0, [](CallContext& c) {
            retBool(c, false);
            return true;
        });
    }

    // ---- ArrayList ------------------------------------------------------
    auto rawOf = [](CallContext& c, std::map<u64, RawList>& store) -> RawList& {
        auto it = store.find(c.self);
        if (it != store.end()) return it->second;
        RawList rl;
        rl.elem = c.owner && !c.owner->args.empty() ? c.owner->args[0] : c.rt.objectType();
        rl.elemSize = rl.elem->isValueType ? (rl.elem->size ? rl.elem->size : 8) : 8;
        return store.emplace(c.self, std::move(rl)).first->second;
    };

    addType("System.Collections.ArrayList", ".ctor", 0, [rawOf](CallContext& c) {
        (void)rawOf(c, arrayLists);
        retVoid(c);
        return true;
    });
    addType("System.Collections.ArrayList", ".ctor", 1, [rawOf](CallContext& c) {
        RawList& rl = rawOf(c, arrayLists);
        rawEnsure(rl, (u32)std::max(0, argS32(c, 0)));
        retVoid(c);
        return true;
    });
    addType("System.Collections.ArrayList", "Add", 1, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        if (!rawEnsure(rl, rl.count + 1)) {
            c.rt.throwManaged("System.OutOfMemoryException", "array list");
            return true;
        }
        rl.count++;
        storeElem(c.rt, rl.elem, rl.storage.data() + (size_t)(rl.count - 1) * rl.elemSize, argAt(c, 0));
        retI32(c, (s32)(rl.count - 1));
        return true;
    });
    addType("System.Collections.ArrayList", "AddRange", 1, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        SeqRef src;
        if (!lookupSeq(c.rt, argU64(c, 0), src)) { retVoid(c); return true; }
        const u32 n = seqCount(c.rt, src);
        for (u32 i = 0; i < n; i++) {
            Value v;
            if (!seqGetAt(c.rt, src, i, v)) break;
            if (!rawEnsure(rl, rl.count + 1)) break;
            rl.count++;
            storeElem(c.rt, rl.elem, rl.storage.data() + (size_t)(rl.count - 1) * rl.elemSize, v);
        }
        retVoid(c);
        return true;
    });
    addType("System.Collections.ArrayList", "get_Count", 0, [](CallContext& c) {
        retI32(c, (s32)arrayListOf(c).count);
        return true;
    });
    addType("System.Collections.ArrayList", "get_Capacity", 0, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        retI32(c, (s32)(rl.storage.size() / (rl.elemSize ? rl.elemSize : 1)));
        return true;
    });
    addType("System.Collections.ArrayList", "get_Item", 1, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        const s32 i = argS32(c, 0);
        if (i < 0 || (u32)i >= rl.count) {
            c.rt.throwManaged("System.ArgumentOutOfRangeException", "index");
            return true;
        }
        c.ret = loadElem(c.rt, rl.elem, rl.storage.data() + (size_t)i * rl.elemSize);
        return true;
    });
    addType("System.Collections.ArrayList", "set_Item", 2, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        const s32 i = argS32(c, 0);
        if (i < 0 || (u32)i >= rl.count) {
            c.rt.throwManaged("System.ArgumentOutOfRangeException", "index");
            return true;
        }
        storeElem(c.rt, rl.elem, rl.storage.data() + (size_t)i * rl.elemSize, argAt(c, 1));
        retVoid(c);
        return true;
    });
    addType("System.Collections.ArrayList", "Insert", 2, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        const s32 at = argS32(c, 0);
        if (at < 0 || (u32)at > rl.count) {
            c.rt.throwManaged("System.ArgumentOutOfRangeException", "insert");
            return true;
        }
        if (!rawEnsure(rl, rl.count + 1)) {
            c.rt.throwManaged("System.OutOfMemoryException", "array list");
            return true;
        }
        u8* base = rl.storage.data();
        std::memmove(base + (size_t)(at + 1) * rl.elemSize, base + (size_t)at * rl.elemSize,
                     (size_t)(rl.count - (u32)at) * rl.elemSize);
        rl.count++;
        storeElem(c.rt, rl.elem, base + (size_t)at * rl.elemSize, argAt(c, 1));
        retVoid(c);
        return true;
    });
    addType("System.Collections.ArrayList", "Remove", 1, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        for (u32 i = 0; i < rl.count; i++) {
            if (!keyEquals(c.rt, loadElem(c.rt, rl.elem, rl.storage.data() + (size_t)i * rl.elemSize),
                           argAt(c, 0)))
                continue;
            std::memmove(rl.storage.data() + (size_t)i * rl.elemSize,
                         rl.storage.data() + (size_t)(i + 1) * rl.elemSize,
                         (size_t)(rl.count - i - 1) * rl.elemSize);
            rl.count--;
            retVoid(c);
            return true;
        }
        retVoid(c);
        return true;
    });
    addType("System.Collections.ArrayList", "RemoveAt", 1, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        const s32 at = argS32(c, 0);
        if (at < 0 || (u32)at >= rl.count) {
            c.rt.throwManaged("System.ArgumentOutOfRangeException", "RemoveAt");
            return true;
        }
        std::memmove(rl.storage.data() + (size_t)at * rl.elemSize,
                     rl.storage.data() + (size_t)(at + 1) * rl.elemSize,
                     (size_t)(rl.count - (u32)at - 1) * rl.elemSize);
        rl.count--;
        retVoid(c);
        return true;
    });
    addType("System.Collections.ArrayList", "Clear", 0, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        rl.count = 0;
        std::fill(rl.storage.begin(), rl.storage.end(), (u8)0);
        retVoid(c);
        return true;
    });
    addType("System.Collections.ArrayList", "Contains", 1, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        for (u32 i = 0; i < rl.count; i++)
            if (keyEquals(c.rt, loadElem(c.rt, rl.elem, rl.storage.data() + (size_t)i * rl.elemSize),
                          argAt(c, 0))) { retBool(c, true); return true; }
        retBool(c, false);
        return true;
    });
    addType("System.Collections.ArrayList", "IndexOf", 1, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        for (u32 i = 0; i < rl.count; i++)
            if (keyEquals(c.rt, loadElem(c.rt, rl.elem, rl.storage.data() + (size_t)i * rl.elemSize),
                          argAt(c, 0))) { retI32(c, (s32)i); return true; }
        retI32(c, -1);
        return true;
    });
    addType("System.Collections.ArrayList", "ToArray", 0, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        const u64 arr = c.rt.allocArray(c.rt.objectType(), rl.count);
        for (u32 i = 0; i < rl.count; i++) {
            Value v = loadElem(c.rt, rl.elem, rl.storage.data() + (size_t)i * rl.elemSize);
            arrayStoreAt(c.rt, arr, i, Value{boxRef(c.rt, v), c.rt.objectType(), false});
        }
        retObj(c, arr, c.rt.arrayType(c.rt.objectType()));
        return true;
    });
    addType("System.Collections.ArrayList", "Reverse", 0, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        std::vector<u8> swap((size_t)rl.elemSize);
        for (u32 i = 0; i < rl.count / 2; i++) {
            u8* a = rl.storage.data() + (size_t)i * rl.elemSize;
            u8* b = rl.storage.data() + (size_t)(rl.count - i - 1) * rl.elemSize;
            std::memcpy(swap.data(), a, rl.elemSize);
            std::memcpy(a, b, rl.elemSize);
            std::memcpy(b, swap.data(), rl.elemSize);
        }
        retVoid(c);
        return true;
    });
    addType("System.Collections.ArrayList", "Sort", 0, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        if (rl.count < 2) { retVoid(c); return true; }
        std::vector<Value> items;
        for (u32 i = 0; i < rl.count; i++)
            items.push_back(loadElem(c.rt, rl.elem, rl.storage.data() + (size_t)i * rl.elemSize));
        std::stable_sort(items.begin(), items.end(), [&](const Value& a, const Value& b) {
            return compareValues(c.rt, a, b) < 0;
        });
        for (u32 i = 0; i < items.size(); i++)
            storeElem(c.rt, rl.elem, rl.storage.data() + (size_t)i * rl.elemSize, items[i]);
        retVoid(c);
        return true;
    });
    addType("System.Collections.ArrayList", "GetEnumerator", 0, [](CallContext& c) {
        makeEnumerator(c, c.self);
        return true;
    });
    addType("System.Collections.ArrayList", "CopyTo", 1, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        for (u32 i = 0; i < rl.count; i++) {
            Value v = loadElem(c.rt, rl.elem, rl.storage.data() + (size_t)i * rl.elemSize);
            arrayStoreAt(c.rt, argU64(c, 0), i, Value{boxRef(c.rt, v), c.rt.objectType(), false});
        }
        retVoid(c);
        return true;
    });
    addType("System.Collections.ArrayList", "TrimToSize", 0, [](CallContext& c) {
        RawList& rl = arrayListOf(c);
        if (rl.elemSize) rl.storage.resize((size_t)rl.count * rl.elemSize);
        retVoid(c);
        return true;
    });
    addType("System.Collections.ArrayList", "get_IsReadOnly", 0, [](CallContext& c) {
        retBool(c, false);
        return true;
    });
    addType("System.Collections.ArrayList", "get_IsFixedSize", 0, [](CallContext& c) {
        retBool(c, false);
        return true;
    });

    // ---- non-generic ICollection / IList --------------------------------
    add("System.Collections.ICollection::get_Count/0", [seqOfSelf](CallContext& c) {
        SeqRef seq = seqOfSelf(c);
        retI32(c, (s32)seqCount(c.rt, seq));
        return true;
    });
    add("System.Collections.IList::Add/1", [seqOfSelf](CallContext& c) {
        SeqRef seq = seqOfSelf(c);
        if (seq.kind == SeqKind::ArrayList && seq.raw) {
            RawList& rl = *seq.raw;
            if (!rawEnsure(rl, rl.count + 1)) {
                c.rt.throwManaged("System.OutOfMemoryException", "array list");
                return true;
            }
            rl.count++;
            storeElem(c.rt, rl.elem, rl.storage.data() + (size_t)(rl.count - 1) * rl.elemSize,
                      argAt(c, 0));
            retI32(c, (s32)(rl.count - 1));
            return true;
        }
        c.rt.throwManaged("System.NotSupportedException", "Add");
        return true;
    });

    // ---- Hashtable ------------------------------------------------------
    addType("System.Collections.Hashtable", ".ctor", 0, [](CallContext& c) {
        hashTables[c.self];
        retVoid(c);
        return true;
    });
    addType("System.Collections.Hashtable", ".ctor", 1, [](CallContext& c) {
        hashTables[c.self];
        (void)argAt(c, 0);
        retVoid(c);
        return true;
    });
    addType("System.Collections.Hashtable", "get_Count", 0, [](CallContext& c) {
        auto it = hashTables.find(c.self);
        retI32(c, it == hashTables.end() ? 0 : (s32)it->second.keys.size());
        return true;
    });
    addType("System.Collections.Hashtable", "Add", 2, [](CallContext& c) {
        HashTableState& ht = hashTables[c.self];
        for (u64 k : ht.keys) {
            if (keyEqualsRefs(c.rt, k, argU64(c, 0))) {
                c.rt.throwManaged("System.ArgumentException", "duplicate key");
                return true;
            }
        }
        if (ht.keys.size() >= kMaxElements) {
            c.rt.throwManaged("System.OutOfMemoryException", "hashtable");
            return true;
        }
        ht.keys.push_back(argU64(c, 0));
        ht.vals.push_back(argU64(c, 1));
        retVoid(c);
        return true;
    });
    addType("System.Collections.Hashtable", "set_Item", 2, [](CallContext& c) {
        HashTableState& ht = hashTables[c.self];
        for (size_t i = 0; i < ht.keys.size(); i++) {
            if (keyEqualsRefs(c.rt, ht.keys[i], argU64(c, 0))) {
                ht.vals[i] = argU64(c, 1);
                retVoid(c);
                return true;
            }
        }
        if (ht.keys.size() >= kMaxElements) {
            c.rt.throwManaged("System.OutOfMemoryException", "hashtable");
            return true;
        }
        ht.keys.push_back(argU64(c, 0));
        ht.vals.push_back(argU64(c, 1));
        retVoid(c);
        return true;
    });
    addType("System.Collections.Hashtable", "get_Item", 1, [](CallContext& c) {
        auto it = hashTables.find(c.self);
        if (it == hashTables.end()) { retObjNull(c); return true; }
        for (size_t i = 0; i < it->second.keys.size(); i++) {
            if (keyEqualsRefs(c.rt, it->second.keys[i], argU64(c, 0))) {
                retObj(c, it->second.vals[i], c.rt.objectType());
                return true;
            }
        }
        retObjNull(c);
        return true;
    });
    addType("System.Collections.Hashtable", "ContainsKey", 1, [](CallContext& c) {
        auto it = hashTables.find(c.self);
        bool found = false;
        if (it != hashTables.end())
            for (u64 k : it->second.keys)
                if (keyEqualsRefs(c.rt, k, argU64(c, 0))) { found = true; break; }
        retBool(c, found);
        return true;
    });
    addType("System.Collections.Hashtable", "Contains", 1, [](CallContext& c) {
        auto it = hashTables.find(c.self);
        bool found = false;
        if (it != hashTables.end())
            for (u64 k : it->second.keys)
                if (keyEqualsRefs(c.rt, k, argU64(c, 0))) { found = true; break; }
        retBool(c, found);
        return true;
    });
    addType("System.Collections.Hashtable", "ContainsValue", 1, [](CallContext& c) {
        auto it = hashTables.find(c.self);
        bool found = false;
        if (it != hashTables.end())
            for (u64 v : it->second.vals)
                if (keyEqualsRefs(c.rt, v, argU64(c, 0))) { found = true; break; }
        retBool(c, found);
        return true;
    });
    addType("System.Collections.Hashtable", "Remove", 1, [](CallContext& c) {
        auto it = hashTables.find(c.self);
        if (it == hashTables.end()) { retVoid(c); return true; }
        HashTableState& ht = it->second;
        for (size_t i = 0; i < ht.keys.size(); i++) {
            if (!keyEqualsRefs(c.rt, ht.keys[i], argU64(c, 0))) continue;
            ht.keys.erase(ht.keys.begin() + (long)i);
            ht.vals.erase(ht.vals.begin() + (long)i);
            break;
        }
        retVoid(c);
        return true;
    });
    addType("System.Collections.Hashtable", "Clear", 0, [](CallContext& c) {
        auto it = hashTables.find(c.self);
        if (it != hashTables.end()) { it->second.keys.clear(); it->second.vals.clear(); }
        retVoid(c);
        return true;
    });
    addType("System.Collections.Hashtable", "get_Keys", 0, [](CallContext& c) {
        auto it = hashTables.find(c.self);
        const size_t n = it == hashTables.end() ? 0 : it->second.keys.size();
        const u64 arr = c.rt.allocArray(c.rt.objectType(), (u32)n);
        for (size_t i = 0; i < n; i++) {
            arrayStoreAt(c.rt, arr, i, Value{it->second.keys[i], c.rt.objectType(), false});
        }
        retObj(c, arr, c.rt.arrayType(c.rt.objectType()));
        return true;
    });
    addType("System.Collections.Hashtable", "get_Values", 0, [](CallContext& c) {
        auto it = hashTables.find(c.self);
        const size_t n = it == hashTables.end() ? 0 : it->second.vals.size();
        const u64 arr = c.rt.allocArray(c.rt.objectType(), (u32)n);
        for (size_t i = 0; i < n; i++) {
            arrayStoreAt(c.rt, arr, i, Value{it->second.vals[i], c.rt.objectType(), false});
        }
        retObj(c, arr, c.rt.arrayType(c.rt.objectType()));
        return true;
    });
    addType("System.Collections.Hashtable", "GetEnumerator", 0, [](CallContext& c) {
        makeEnumerator(c, c.self);
        return true;
    });
    addType("System.Collections.Hashtable", "Clone", 0, [](CallContext& c) {
        auto it = hashTables.find(c.self);
        const u64 obj = c.rt.allocObject(c.owner ? c.owner : c.rt.objectType());
        if (it != hashTables.end()) hashTables[obj] = it->second;
        retObj(c, obj, c.owner ? c.owner : c.rt.objectType());
        return true;
    });
    addType("System.Collections.Hashtable", "get_IsReadOnly", 0, [](CallContext& c) {
        retBool(c, false);
        return true;
    });

    // ---- Queue / Stack / HashSet ---------------------------------------
    struct ContainerSpec {
        const char* generic;
        const char* legacy;
        std::map<u64, RawList>* store;
    };
    const ContainerSpec containerSpecs[] = {
        {"System.Collections.Generic.Queue`1", "System.Collections.Queue", &queues},
        {"System.Collections.Generic.Stack`1", "System.Collections.Stack", &stacks},
        {"System.Collections.Generic.HashSet`1", nullptr, &hashSets},
    };
    for (const ContainerSpec& spec : containerSpecs) {
        std::map<u64, RawList>* store = spec.store;
        auto containerOf = [store](CallContext& c) -> RawList& {
            auto it = store->find(c.self);
            if (it != store->end()) return it->second;
            RawList rl;
            rl.elem = c.owner && !c.owner->args.empty() ? c.owner->args[0] : c.rt.objectType();
            rl.elemSize = rl.elem->isValueType ? (rl.elem->size ? rl.elem->size : 8) : 8;
            return store->emplace(c.self, std::move(rl)).first->second;
        };
        const bool isQueue = spec.store == &queues;
        const bool isStack = spec.store == &stacks;
        const bool isSet = spec.store == &hashSets;

        std::vector<std::string> names;
        names.push_back(spec.generic);
        if (spec.legacy) names.push_back(spec.legacy);

        for (const std::string& type : names) {
            auto count = [containerOf](CallContext& c) {
                retI32(c, (s32)containerOf(c).count);
                return true;
            };
            addType(type, ".ctor", 0, [containerOf](CallContext& c) {
                (void)containerOf(c);
                retVoid(c);
                return true;
            });
            addType(type, ".ctor", 1, [containerOf](CallContext& c) {
                (void)containerOf(c);
                retVoid(c);
                return true;
            });
            addType(type, "get_Count", 0, count);
            addType(type, "Clear", 0, [containerOf](CallContext& c) {
                RawList& rl = containerOf(c);
                rl.count = 0;
                std::fill(rl.storage.begin(), rl.storage.end(), (u8)0);
                retVoid(c);
                return true;
            });
            addType(type, "Contains", 1, [containerOf](CallContext& c) {
                RawList& rl = containerOf(c);
                for (u32 i = 0; i < rl.count; i++)
                    if (keyEquals(c.rt,
                                  loadElem(c.rt, rl.elem,
                                           rl.storage.data() + (size_t)i * rl.elemSize),
                                  argAt(c, 0)))
                        { retBool(c, true); return true; }
                retBool(c, false);
                return true;
            });
            addType(type, "ToArray", 0, [containerOf](CallContext& c) {
                RawList& rl = containerOf(c);
                ClrType* e = rl.elem ? rl.elem : c.rt.objectType();
                const u64 arr = c.rt.allocArray(e, rl.count);
                if (arr && rl.count && rl.elemSize)
                    c.rt.writeGuest(arr + 24, rl.storage.data(), (size_t)rl.count * rl.elemSize);
                retObj(c, arr, c.rt.arrayType(e));
                return true;
            });
            addType(type, "CopyTo", 1, [containerOf](CallContext& c) {
                RawList& rl = containerOf(c);
                for (u32 i = 0; i < rl.count; i++) {
                    Value v = loadElem(c.rt, rl.elem,
                                       rl.storage.data() + (size_t)i * rl.elemSize);
                    arrayStoreAt(c.rt, argU64(c, 0), i,
                                 Value{boxRef(c.rt, v), c.rt.objectType(), false});
                }
                retVoid(c);
                return true;
            });
            addType(type, "GetEnumerator", 0, [](CallContext& c) {
                makeEnumerator(c, c.self);
                return true;
            });
            addType(type, "TrimExcess", 0, [containerOf](CallContext& c) {
                RawList& rl = containerOf(c);
                if (rl.elemSize) rl.storage.resize((size_t)rl.count * rl.elemSize);
                retVoid(c);
                return true;
            });

            if (isQueue) {
                addType(type, "Enqueue", 1, [containerOf](CallContext& c) {
                    RawList& rl = containerOf(c);
                    if (!rawEnsure(rl, rl.count + 1)) {
                        c.rt.throwManaged("System.OutOfMemoryException", "queue");
                        return true;
                    }
                    rl.count++;
                    storeElem(c.rt, rl.elem,
                              rl.storage.data() + (size_t)(rl.count - 1) * rl.elemSize,
                              argAt(c, 0));
                    retVoid(c);
                    return true;
                });
                addType(type, "Dequeue", 0, [containerOf](CallContext& c) {
                    RawList& rl = containerOf(c);
                    if (rl.count == 0) {
                        c.rt.throwManaged("System.InvalidOperationException", "queue empty");
                        return true;
                    }
                    c.ret = loadElem(c.rt, rl.elem, rl.storage.data());
                    std::memmove(rl.storage.data(), rl.storage.data() + rl.elemSize,
                                 (size_t)(rl.count - 1) * rl.elemSize);
                    rl.count--;
                    return true;
                });
                addType(type, "Peek", 0, [containerOf](CallContext& c) {
                    RawList& rl = containerOf(c);
                    if (rl.count == 0) {
                        c.rt.throwManaged("System.InvalidOperationException", "queue empty");
                        return true;
                    }
                    c.ret = loadElem(c.rt, rl.elem, rl.storage.data());
                    return true;
                });
            } else if (isStack) {
                addType(type, "Push", 1, [containerOf](CallContext& c) {
                    RawList& rl = containerOf(c);
                    if (!rawEnsure(rl, rl.count + 1)) {
                        c.rt.throwManaged("System.OutOfMemoryException", "stack");
                        return true;
                    }
                    rl.count++;
                    storeElem(c.rt, rl.elem,
                              rl.storage.data() + (size_t)(rl.count - 1) * rl.elemSize,
                              argAt(c, 0));
                    retVoid(c);
                    return true;
                });
                addType(type, "Pop", 0, [containerOf](CallContext& c) {
                    RawList& rl = containerOf(c);
                    if (rl.count == 0) {
                        c.rt.throwManaged("System.InvalidOperationException", "stack empty");
                        return true;
                    }
                    rl.count--;
                    c.ret = loadElem(c.rt, rl.elem,
                                     rl.storage.data() + (size_t)rl.count * rl.elemSize);
                    return true;
                });
                addType(type, "Peek", 0, [containerOf](CallContext& c) {
                    RawList& rl = containerOf(c);
                    if (rl.count == 0) {
                        c.rt.throwManaged("System.InvalidOperationException", "stack empty");
                        return true;
                    }
                    c.ret = loadElem(c.rt, rl.elem,
                                     rl.storage.data() + (size_t)(rl.count - 1) * rl.elemSize);
                    return true;
                });
            } else if (isSet) {
                addType(type, "Add", 1, [containerOf](CallContext& c) {
                    RawList& rl = containerOf(c);
                    for (u32 i = 0; i < rl.count; i++) {
                        if (keyEquals(c.rt,
                                      loadElem(c.rt, rl.elem,
                                               rl.storage.data() + (size_t)i * rl.elemSize),
                                      argAt(c, 0))) {
                            retBool(c, false);
                            return true;
                        }
                    }
                    if (!rawEnsure(rl, rl.count + 1)) {
                        c.rt.throwManaged("System.OutOfMemoryException", "hash set");
                        return true;
                    }
                    rl.count++;
                    storeElem(c.rt, rl.elem,
                              rl.storage.data() + (size_t)(rl.count - 1) * rl.elemSize,
                              argAt(c, 0));
                    retBool(c, true);
                    return true;
                });
                addType(type, "Remove", 1, [containerOf](CallContext& c) {
                    RawList& rl = containerOf(c);
                    for (u32 i = 0; i < rl.count; i++) {
                        if (!keyEquals(c.rt,
                                       loadElem(c.rt, rl.elem,
                                                rl.storage.data() + (size_t)i * rl.elemSize),
                                       argAt(c, 0)))
                            continue;
                        std::memmove(rl.storage.data() + (size_t)i * rl.elemSize,
                                     rl.storage.data() + (size_t)(i + 1) * rl.elemSize,
                                     (size_t)(rl.count - i - 1) * rl.elemSize);
                        rl.count--;
                        retBool(c, true);
                        return true;
                    }
                    retBool(c, false);
                    return true;
                });
                addType(type, "UnionWith", 1, [containerOf](CallContext& c) {
                    RawList& rl = containerOf(c);
                    SeqRef src;
                    if (!lookupSeq(c.rt, argU64(c, 0), src)) { retVoid(c); return true; }
                    const u32 n = seqCount(c.rt, src);
                    for (u32 i = 0; i < n; i++) {
                        Value v;
                        if (!seqGetAt(c.rt, src, i, v)) break;
                        bool present = false;
                        for (u32 j = 0; j < rl.count; j++)
                            if (keyEquals(c.rt,
                                          loadElem(c.rt, rl.elem,
                                                   rl.storage.data() + (size_t)j * rl.elemSize),
                                          v)) { present = true; break; }
                        if (present || !rawEnsure(rl, rl.count + 1)) continue;
                        rl.count++;
                        storeElem(c.rt, rl.elem,
                                  rl.storage.data() + (size_t)(rl.count - 1) * rl.elemSize, v);
                    }
                    retVoid(c);
                    return true;
                });
                addType(type, "ExceptWith", 1, [containerOf](CallContext& c) {
                    RawList& rl = containerOf(c);
                    SeqRef src;
                    if (!lookupSeq(c.rt, argU64(c, 0), src)) { retVoid(c); return true; }
                    const u32 n = seqCount(c.rt, src);
                    for (u32 i = 0; i < n; i++) {
                        Value v;
                        if (!seqGetAt(c.rt, src, i, v)) break;
                        for (u32 j = rl.count; j-- > 0;) {
                            if (!keyEquals(c.rt,
                                           loadElem(c.rt, rl.elem,
                                                    rl.storage.data() + (size_t)j * rl.elemSize),
                                           v))
                                continue;
                            std::memmove(rl.storage.data() + (size_t)j * rl.elemSize,
                                         rl.storage.data() + (size_t)(j + 1) * rl.elemSize,
                                         (size_t)(rl.count - j - 1) * rl.elemSize);
                            rl.count--;
                        }
                    }
                    retVoid(c);
                    return true;
                });
                addType(type, "IntersectWith", 1, [containerOf](CallContext& c) {
                    RawList& rl = containerOf(c);
                    SeqRef src;
                    if (!lookupSeq(c.rt, argU64(c, 0), src)) {
                        rl.count = 0;
                        retVoid(c);
                        return true;
                    }
                    std::vector<Value> keep;
                    const u32 n = seqCount(c.rt, src);
                    for (u32 i = 0; i < rl.count; i++) {
                        Value v = loadElem(c.rt, rl.elem,
                                           rl.storage.data() + (size_t)i * rl.elemSize);
                        for (u32 j = 0; j < n; j++) {
                            Value other;
                            if (!seqGetAt(c.rt, src, j, other)) break;
                            if (keyEquals(c.rt, v, other)) { keep.push_back(v); break; }
                        }
                    }
                    if (keep.size() > kMaxElements) keep.resize(kMaxElements);
                    rl.count = 0;
                    for (const Value& v : keep) {
                        if (!rawEnsure(rl, rl.count + 1)) break;
                        rl.count++;
                        storeElem(c.rt, rl.elem,
                                  rl.storage.data() + (size_t)(rl.count - 1) * rl.elemSize, v);
                    }
                    retVoid(c);
                    return true;
                });
            }
        }
    }
}

} // namespace emu::clr
