#include "clr/runtime.h"

#include "clr/text.h"
#include "runtime/machine.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cmath>
#include <cstring>

namespace emu::clr {

namespace {

s64 asS64(const Value& v)
{
    if (!v.type) return (s64)v.bits;
    switch (v.type->kind) {
    case TypeKind::I1: return (s8)v.bits;
    case TypeKind::I2: return (s16)v.bits;
    case TypeKind::I4: return (s32)v.bits;
    case TypeKind::Bool: case TypeKind::Char: case TypeKind::U1: return (u8)v.bits;
    case TypeKind::U2: return (u16)v.bits;
    case TypeKind::U4: return (u32)v.bits;
    default: return (s64)v.bits;
    }
}

u64 asU64(const Value& v)
{
    if (!v.type) return v.bits;
    switch (v.type->kind) {
    case TypeKind::I1: return (u8)(s8)v.bits;
    case TypeKind::I2: return (u16)(s16)v.bits;
    case TypeKind::I4: return (u32)(s32)v.bits;
    case TypeKind::U1: case TypeKind::Bool: return (u8)v.bits;
    case TypeKind::U2: case TypeKind::Char: return (u16)v.bits;
    case TypeKind::U4: return (u32)v.bits;
    default: return v.bits;
    }
}

bool isFloatType(ClrType* t)
{
    return t && (t->kind == TypeKind::R4 || t->kind == TypeKind::R8);
}

// ECMA-335 III.3.2/19/50/53/59/62: integer IL instructions operate at the
// stack type's width, which is int32 for everything narrower than int64 and
// int64 for int64/native int.
bool isWideInt(ClrType* t)
{
    if (!t) return false;
    switch (t->kind) {
    case TypeKind::I8: case TypeKind::U8:
    case TypeKind::IntPtr: case TypeKind::UIntPtr:
        return true;
    default:
        return false;
    }
}

double asDouble(const Value& v, bool uns)
{
    if (isFloatType(v.type)) {
        if (v.type->kind == TypeKind::R4) {
            u32 b = (u32)v.bits;
            float f = 0;
            std::memcpy(&f, &b, 4);
            return (double)f;
        }
        double d = 0;
        std::memcpy(&d, &v.bits, 8);
        return d;
    }
    return uns ? (double)asU64(v) : (double)asS64(v);
}

bool isTrue(const Value& v)
{
    if (isFloatType(v.type)) return asDouble(v, false) != 0.0;
    return asS64(v) != 0;
}

Value makeInt(ClrType* t, u64 bits)
{
    Value v;
    v.type = t;
    v.bits = bits;
    return v;
}

int cmpSigned(const Value& a, const Value& b)
{
    const s64 x = asS64(a), y = asS64(b);
    return x < y ? -1 : x > y ? 1 : 0;
}

int cmpUnsigned(const Value& a, const Value& b)
{
    const u64 x = asU64(a), y = asU64(b);
    return x < y ? -1 : x > y ? 1 : 0;
}

} // namespace

// Defined in heap.cpp: reads the fat method header's InitLocals flag.
bool methodInitLocals(MethodDesc* method);

u32 Runtime::valueSize(ClrType* type) const
{
    if (!type) return 8;
    if (type->isPrimitive || type->isValueType) return type->size ? type->size : 8;
    return 8;
}

bool Runtime::pushValue(Value v)
{
    if (frames_.empty()) return false;
    Frame& f = frames_.back();
    if (f.stack.size() >= 8192) {
        fault("evaluation stack limit exceeded in " + (f.method ? f.method->displayName() : "?"));
        return false;
    }
    f.stack.push_back(v);
    return true;
}

Value Runtime::popValue()
{
    if (frames_.empty()) return {};
    Frame& f = frames_.back();
    if (f.stack.empty()) {
        fault("evaluation stack underflow in " + (f.method ? f.method->displayName() : "?") +
              " at IL_" + hex_pad(f.ip, 4));
        return {};
    }
    Value v = f.stack.back();
    f.stack.pop_back();
    return v;
}

bool Runtime::readSlot(Frame& f, const Value& slot, Value& out)
{
    out = Value{};
    out.type = slot.type;
    if (!slot.type) { out.bits = 0; return true; }
    if (slot.type->isValueType && !slot.type->isPrimitive) {
        const u32 size = valueSize(slot.type);
        const u64 dst = frameAlloc(f, size, 8);
        if (!dst) { fault("frame arena exhausted copying value"); return false; }
        std::vector<u8> tmp(size);
        if (!readGuest(slot.bits, tmp.data(), size)) {
            fault("cannot read value local at " + hex(slot.bits));
            return false;
        }
        writeGuest(dst, tmp.data(), size);
        out.bits = dst;
        return true;
    }
    u64 v = 0;
    if (!readGuest<u64>(slot.bits, v)) {
        fault("cannot read argument/local at " + hex(slot.bits));
        return false;
    }
    out.bits = v;
    return true;
}

bool Runtime::writeSlot(Frame& f, const Value& slot, const Value& value)
{
    (void)f;
    if (!slot.type) return true;
    if (slot.type->isValueType && !slot.type->isPrimitive) {
        const u32 size = valueSize(slot.type);
        if (value.type && value.type->isValueType && value.bits) {
            std::vector<u8> tmp(size);
            if (!readGuest(value.bits, tmp.data(), size)) {
                fault("cannot read value argument at " + hex(value.bits));
                return false;
            }
            if (!writeGuest(slot.bits, tmp.data(), size)) {
                fault("cannot write value slot at " + hex(slot.bits));
                return false;
            }
        } else {
            std::vector<u8> zero(size, 0);
            writeGuest(slot.bits, zero.data(), size);
        }
        return true;
    }
    return writeGuest<u64>(slot.bits, value.bits);
}

bool Runtime::readMemoryValue(Frame& f, ClrType* type, u64 addr, Value& out)
{
    out = Value{};
    out.type = type;
    if (!type) type = objectType_;
    if (!type) { fault("memory read with no type at " + hex(addr)); return false; }
    if (!addr) {
        // Reading address zero is a guest null dereference, not a host read.
        throwManaged("System.NullReferenceException", "null pointer read at " + hex(addr));
        return false;
    }
    if (type->isPrimitive) {
        const u32 size = type->size ? type->size : 8;
        u64 bits = 0;
        if (!readGuest(addr, &bits, size > 8 ? 8 : size)) {
            fault("guest memory read failed at " + hex(addr) + " for " + type->displayName());
            return false;
        }
        switch (type->kind) {
        case TypeKind::Bool: case TypeKind::U1: bits &= 0xFF; break;
        case TypeKind::I1: bits = (u64)(s64)(s8)bits; break;
        case TypeKind::Char: case TypeKind::U2: bits &= 0xFFFF; break;
        case TypeKind::I2: bits = (u64)(s64)(s16)bits; break;
        case TypeKind::I4: bits = (u64)(s64)(s32)bits; break;
        case TypeKind::U4: bits &= 0xFFFFFFFFull; break;
        case TypeKind::R4: bits &= 0xFFFFFFFFull; break;
        default: break;
        }
        out.bits = bits;
        out.type = type;
        return true;
    }
    if (type->isValueType) {
        const u32 size = valueSize(type);
        std::vector<u8> tmp(size);
        if (!readGuest(addr, tmp.data(), size)) {
            fault("guest memory read failed at " + hex(addr) + " for " + type->displayName());
            return false;
        }
        const u64 dst = frameAlloc(f, size, 8);
        if (!dst) { fault("frame arena exhausted"); return false; }
        writeGuest(dst, tmp.data(), size);
        out.bits = dst;
        out.type = type;
        return true;
    }
    u64 bits = 0;
    if (!readGuest<u64>(addr, bits)) {
        fault("guest memory read failed at " + hex(addr));
        return false;
    }
    switch (type->kind) {
    case TypeKind::Bool: case TypeKind::U1: bits &= 0xFF; break;
    case TypeKind::I1: bits = (u64)(s64)(s8)bits; break;
    case TypeKind::Char: case TypeKind::U2: bits &= 0xFFFF; break;
    case TypeKind::I2: bits = (u64)(s64)(s16)bits; break;
    case TypeKind::I4: bits = (u64)(s64)(s32)bits; break;
    case TypeKind::U4: bits &= 0xFFFFFFFFull; break;
    case TypeKind::R4: bits &= 0xFFFFFFFFull; break;
    default: break;
    }
    out.bits = bits;
    return true;
}

bool Runtime::writeMemoryValue(Frame& f, ClrType* type, u64 addr, const Value& value)
{
    (void)f;
    if (!type) type = value.type;
    if (!type) type = objectType_;
    if (!addr) {
        throwManaged("System.NullReferenceException", "null pointer write");
        return false;
    }
    if (type->isPrimitive) {
        const u32 size = type->size ? type->size : 8;
        if (!writeGuest(addr, &value.bits, size > 8 ? 8 : size)) {
            fault("guest memory write failed at " + hex(addr));
            return false;
        }
        return true;
    }
    if (type->isValueType) {
        const u32 size = valueSize(type);
        if (value.type && value.bits) {
            std::vector<u8> tmp(size);
            if (!readGuest(value.bits, tmp.data(), size)) {
                fault("cannot read value source at " + hex(value.bits));
                return false;
            }
            if (!writeGuest(addr, tmp.data(), size)) {
                fault("cannot write value at " + hex(addr));
                return false;
            }
        } else if (!machine_.memory().zero(addr, size)) {
            fault("cannot zero value at " + hex(addr));
            return false;
        }
        return true;
    }
    if (!writeGuest<u64>(addr, value.bits)) {
        fault("guest memory write failed at " + hex(addr));
        return false;
    }
    return true;
}

bool Runtime::fieldRead(Frame& f, FieldDesc* field, u64 obj, Value& out)
{
    if (!field) { fault("null field descriptor"); return false; }
    if (field->builtin && field->hasBuiltinValue) {
        out = Value{field->builtinValue, field->type ? field->type : objectType_, false};
        return true;
    }
    u64 addr = 0;
    if (field->isStatic) {
        ensureStatics(field->owner);
        addr = field->owner->statics + field->offset;
    } else {
        if (!obj) {
            throwManaged("System.NullReferenceException", "field access on null");
            return false;
        }
        if (field->offset >= 0x10000000u) { fault("implausible field offset"); return false; }
        // address flag on the object value means obj already points at the
        // payload (a byref to a value type); object references point at the
        // header and fields start after it.
        addr = obj + field->offset;
    }
    return readMemoryValue(f, field->type, addr, out);
}

bool Runtime::fieldWrite(Frame& f, FieldDesc* field, u64 obj, const Value& value)
{
    if (!field) { fault("null field descriptor"); return false; }
    u64 addr = 0;
    if (field->isStatic) {
        ensureStatics(field->owner);
        addr = field->owner->statics + field->offset;
    } else {
        if (!obj) {
            throwManaged("System.NullReferenceException", "field write on null");
            return false;
        }
        addr = obj + field->offset;
    }
    return writeMemoryValue(f, field->type, addr, value);
}

bool Runtime::arrayElementAddress(Frame& f, u64 array, u64 index, ClrType* element, u64& addr)
{
    (void)f;
    if (!array) {
        throwManaged("System.NullReferenceException", "array access on null");
        return false;
    }
    u64 len = 0;
    u32 elemSize = 0;
    u32 elemTypeId = 0;
    if (!readGuest<u64>(array + 16, len) || !readGuest<u32>(array + 12, elemSize) ||
        !readGuest<u32>(array + 8, elemTypeId)) {
        fault("array header unreadable at " + hex(array));
        return false;
    }
    if (element) {
        ClrType* actual = typeFromId(elemTypeId);
        if (actual && actual != element && !assignable(actual, element) &&
            !assignable(element, actual)) {
            throwManaged("System.ArrayTypeMismatchException",
                         "array element type mismatch in " + (element->displayName()));
            return false;
        }
    }
    if (index >= len) {
        throwManaged("System.IndexOutOfRangeException",
                     "index " + std::to_string(index) + " outside array length " +
                         std::to_string(len));
        return false;
    }
    if (elemSize == 0 || elemSize > 0x10000) { fault("corrupt array element size"); return false; }
    addr = array + 24 + index * elemSize;
    return true;
}

ClrType* Runtime::runtimeTypeOf(u64 obj) const
{
    if (!obj) return nullptr;
    u64 header = 0;
    if (!readGuest<u64>(obj, header)) return nullptr;
    return typeFromId((u32)header);
}

std::vector<u32> Runtime::coveringClauses(Frame& f, u32 ip) const
{
    std::vector<u32> out;
    if (!f.method) return out;
    const u32 offset = ip;
    for (u32 i = 0; i < f.method->eh.size(); i++) {
        const EhClause& c = f.method->eh[i];
        if (offset >= c.tryOffset && offset < c.tryOffset + c.tryLength) out.push_back(i);
    }
    std::stable_sort(out.begin(), out.end(), [&](u32 a, u32 b) {
        return f.method->eh[a].tryLength < f.method->eh[b].tryLength;
    });
    return out;
}

void Runtime::enterCatch(Frame& f, u64 exception)
{
    f.stack.clear();
    ClrType* t = runtimeTypeOf(exception);
    f.stack.push_back(Value{exception, t ? t : exceptionType_, false});
    f.caughtException = exception;
    f.hasCaught = true;
    f.unwind = Frame::Unwind::None;
    pendingException_ = 0;
}

bool Runtime::tryEnterClauses(Frame& f, u64 exception, const std::vector<u32>& clauses,
                              size_t start)
{
    if (!f.method) return false;
    ClrType* excType = runtimeTypeOf(exception);
    for (size_t i = start; i < clauses.size(); i++) {
        const u32 idx = clauses[i];
        if (idx >= f.method->eh.size()) continue;
        const EhClause& c = f.method->eh[idx];
        if (c.kind == EhKind::Catch) {
            ClrType* catchType = nullptr;
            TypeContext ctx;
            ctx.owner = f.method->owner;
            ctx.typeArgs = f.method->typeArgs;
            ctx.methodArgs = f.method->methodArgs;
            if (c.catchToken) catchType = typeFromToken(f.method->assembly, c.catchToken, ctx);
            if (catchType && assignable(excType, catchType)) {
                f.ip = c.handlerOffset;
                enterCatch(f, exception);
                return true;
            }
        } else if (c.kind == EhKind::Filter) {
            f.stack.clear();
            f.stack.push_back(Value{exception, excType ? excType : exceptionType_, false});
            f.ip = c.filterOffset;
            f.unwind = Frame::Unwind::Filter;
            f.unwindException = exception;
            f.unwindSearchIp = f.lastIp;
            f.unwindClauses = clauses;
            f.unwindResumeClause = (u32)i + 1;
            f.unwindFilterClause = idx;
            pendingException_ = 0;
            return true;
        } else if (c.kind == EhKind::Finally || c.kind == EhKind::Fault) {
            f.stack.clear();
            f.ip = c.handlerOffset;
            f.unwind = Frame::Unwind::Finally;
            f.unwindException = exception;
            f.unwindSearchIp = f.lastIp;
            f.unwindClauses = clauses;
            f.unwindResumeClause = (u32)i + 1;
            pendingException_ = 0;
            return true;
        }
    }
    return false;
}

bool Runtime::beginUnwind(Frame* from, u64 exception)
{
    (void)from;
    pendingException_ = 0;
    while (!frames_.empty()) {
        if (frames_.size() <= unwindFloor_) {
            pendingException_ = exception;
            return false;
        }
        Frame& f = frames_.back();
        if (!f.method) {
            frames_.pop_back();
            continue;
        }
        const std::vector<u32> clauses = coveringClauses(f, f.lastIp);
        if (tryEnterClauses(f, exception, clauses, 0)) return true;
        // No handler here: unwind this frame and continue in the caller.
        const u64 exceptionCopy = exception;
        const bool wasCctor = f.method->isCctor;
        ClrType* cctorOwner = f.method->owner;
        frameTop_ = f.arenaBase;
        frames_.pop_back();
        if (wasCctor && cctorOwner) {
            cctorOwner->cctorRunning = false;
            cctorOwner->cctorFailed = true;
            cctorOwner->cctorError = exceptionText(exceptionCopy);
            // Kept so a later access re-raises the same failure as the
            // InnerException of a fresh TypeInitializationException.
            cctorOwner->cctorException = exceptionCopy;
        }
    }
    fault("unhandled managed exception: " + exceptionText(exception));
    return false;
}

FieldDesc* Runtime::resolveFieldToken(Assembly* assembly, u32 token, const TypeContext& ctx)
{
    if (!valid_token(token)) return nullptr;
    if (table_of_token(token) == Table::MemberRef) {
        MemberRefRow mr = assembly->md.memberRef(row_of_token(token));
        BlobView blob = assembly->md.blobAt(mr.signature);
        if (!blob.data || blob.size == 0 || ((blob.data[0] & 0x0F) != 0x06)) return nullptr;
    }
    return resolveField(assembly, token, ctx);
}


bool Runtime::ensureTypeReady(ClrType* type)
{
    if (!type) return true;
    ensureLayout(type);
    ensureStatics(type);
    return ensureInitialized(type, nullptr);
}

bool Runtime::step()
{
    if (frames_.empty() || faulted_ || finished_) return false;
    Frame& f = frames_.back();
    MethodDesc* method = f.method;
    if (!method || !method->il) {
        fault("attempt to execute a method without IL: " +
              (method ? method->displayName() : std::string("?")));
        return false;
    }
    const u8* il = method->il;
    const u32 ilSize = method->ilSize;
    u32 ip = f.ip;
    if (ip >= ilSize) {
        fault("IL past end in " + method->displayName() + " at IL_" + hex_pad(ip, 4));
        return false;
    }
    // Lua mods may replace the whole method on entry. nil (or no hook) runs the
    // IL body; any other value is handed back to the caller exactly like a ret.
    if (!f.entryHooked) {
        f.entryHooked = true;
        if (mods::ModHost* host = modHost()) {
            if (method->token && host->hasKey("il_override", std::to_string(method->token))) {
                mods::Args args;
                args.reserve(f.args.size() + 1);
                mods::Value tokenValue;
                tokenValue.kind = mods::Value::UInt;
                tokenValue.u = method->token;
                args.push_back(std::move(tokenValue));
                for (const Value& a : f.args) args.push_back(toModValue(a));
                mods::Result r = host->dispatch("il_override", args);
                if (r.handled && !r.values.empty() &&
                    r.values[0].kind != mods::Value::Nil) {
                    const bool hasReturn = method->sig.ret.elem != Elem::Void;
                    const bool syncTop = (frames_.size() == syncBase_ + 1);
                    const Value rv = hasReturn ? fromModValue(r.values[0]) : Value{};
                    popFrame(nullptr);
                    if (syncTop) {
                        lastReturn_ = rv;
                        hasLastReturn_ = true;
                        return true;
                    }
                    if (frames_.empty()) {
                        finished_ = true;
                        exitCode_ = hasReturn ? (u32)(asS64(rv) & 0xFFFFFFFF) : 0;
                        return true;
                    }
                    if (hasReturn) frames_.back().stack.push_back(rv);
                    return true;
                }
            }
        }
    }
    f.lastIp = ip;
    const u8 op = il[ip];
    u8 op2 = 0;
    u32 p = ip + 1;
    if (op == 0xFE) {
        if (p >= ilSize) { fault("truncated two-byte opcode"); return false; }
        op2 = il[p++];
    }
    auto need = [&](u32 n) {
        if (p + n > ilSize) {
            fault("truncated IL operand in " + method->displayName() + " at IL_" +
                  hex_pad(ip, 4));
            return false;
        }
        return true;
    };
    auto readU8 = [&]() -> u32 { return need(1) ? il[p++] : 0; };
    auto readU16 = [&]() -> u32 {
        if (!need(2)) return 0;
        u32 v = (u32)il[p] | ((u32)il[p + 1] << 8);
        p += 2;
        return v;
    };
    auto readU32 = [&]() -> u32 {
        if (!need(4)) return 0;
        u32 v = (u32)il[p] | ((u32)il[p + 1] << 8) | ((u32)il[p + 2] << 16) |
                ((u32)il[p + 3] << 24);
        p += 4;
        return v;
    };
    auto readU64 = [&]() -> u64 {
        if (!need(8)) return 0;
        u64 v = 0;
        std::memcpy(&v, il + p, 8);
        p += 8;
        return v;
    };
    auto branchTarget = [&](s32 delta) { return (u32)((s64)ip + (s64)(p - ip) + delta); };
    auto failOpcode = [&](const char* why) {
        const OpInfo* info = lookup_opcode(op, op == 0xFE ? 0xFE : 0);
        std::string code = info ? info->name : (op == 0xFE ? "fe:" + hex(op2, 2) : hex(op, 2));
        fault("unsupported IL instruction " + code + " in " + method->displayName() +
              " token " + hex(method->token) + " at IL_" + hex_pad(ip, 4) +
              (why && *why ? std::string(": ") + why : std::string()));
        return false;
    };
    auto throwNull = [&](const char* what) {
        throwManaged("System.NullReferenceException", what);
        return true;
    };

    auto ctx = [&]() {
        TypeContext c;
        c.owner = method->owner;
        c.typeArgs = method->typeArgs;
        c.methodArgs = method->methodArgs;
        return c;
    };

    // Prefixes.
    if (op == 0xFE && op2 == 0x12) { readU8(); f.ip = p; return true; } // unaligned.
    if (op == 0xFE && op2 == 0x13) { f.ip = p; return true; }          // volatile.
    if (op == 0xFE && op2 == 0x14) { f.ip = p; return true; }          // tail.
    if (op == 0xFE && op2 == 0x1E) { f.readonlyPrefix = true; f.ip = p; return true; }
    if (op == 0xFE && op2 == 0x19) { readU8(); f.ip = p; return true; } // no.
    if (op == 0xFE && op2 == 0x16) {
        u32 token = readU32();
        f.constrained = true;
        f.constrainedType = typeFromToken(method->assembly, token, ctx());
        f.ip = p;
        return true;
    }

    auto loadArg = [&](u32 index) -> bool {
        if (index >= f.args.size()) { fault("argument index out of range"); return false; }
        Value out;
        if (index == 0 && !method->isStatic && method->owner && method->owner->isValueType) {
            u64 addr = 0;
            if (!readGuest<u64>(f.args[0].bits, addr)) { fault("cannot read this pointer"); return false; }
            out = Value{addr, method->owner, true};
        } else if (f.args[index].type && f.args[index].type->kind == TypeKind::ByRef) {
            u64 addr = 0;
            if (!readGuest<u64>(f.args[index].bits, addr)) { fault("cannot read byref arg"); return false; }
            out = Value{addr, f.args[index].type->element, true};
        } else {
            if (!readSlot(f, f.args[index], out)) return false;
        }
        return pushValue(out);
    };
    auto storeArg = [&](u32 index) -> bool {
        if (index >= f.args.size()) { fault("argument index out of range"); return false; }
        Value v = popValue();
        if (faulted_) return false;
        return writeSlot(f, f.args[index], v);
    };
    auto loadLocal = [&](u32 index) -> bool {
        if (index >= f.locals.size()) {
            fault("local index " + std::to_string(index) + " out of range in " +
                  method->displayName());
            return false;
        }
        Value out;
        if (!readSlot(f, f.locals[index], out)) return false;
        return pushValue(out);
    };
    auto loadLocalAddr = [&](u32 index) -> bool {
        if (index >= f.locals.size()) { fault("local index out of range"); return false; }
        return pushValue(Value{f.locals[index].bits, f.locals[index].type, true});
    };
    auto storeLocal = [&](u32 index) -> bool {
        if (index >= f.locals.size()) { fault("local index out of range"); return false; }
        Value v = popValue();
        if (faulted_) return false;
        return writeSlot(f, f.locals[index], v);
    };
    auto currentType = [&]() { return primitiveType(Elem::I4); };
    auto typeOfToken = [&](u32 token) { return typeFromToken(method->assembly, token, ctx()); };

    auto doCeq = [&]() -> bool {
        Value b = popValue(), a = popValue();
        bool r = false;
        if (isFloatType(a.type) || isFloatType(b.type))
            r = asDouble(a, false) == asDouble(b, false);
        else
            r = a.bits == b.bits;
        return pushValue(makeInt(primitiveType(Elem::I4), r ? 1 : 0));
    };
    // ECMA-335 III.3.15-18: branch comparisons honour the operand type. For
    // r4/r8 operands the comparison is IEEE, so -0.0 equals 0.0 and NaN is
    // never equal; the `.un` forms also branch when either side is NaN.
    auto floatBranch = [&](u8 code, const Value& a, const Value& b) -> bool {
        const double x = asDouble(a, false), y = asDouble(b, false);
        const bool nan = std::isnan(x) || std::isnan(y);
        const int base = code >= 0x3B ? (int)(code - 0x3B) : (int)(code - 0x2E);
        switch (base) {
        case 0: return !nan && x == y; // beq
        case 1: return !nan && x >= y; // bge
        case 2: return !nan && x > y;  // bgt
        case 3: return !nan && x <= y; // ble
        case 4: return !nan && x < y;  // blt
        case 5: return nan || x != y;  // bne.un
        case 6: return nan || x >= y;  // bge.un
        case 7: return nan || x > y;   // bgt.un
        case 8: return nan || x <= y;  // ble.un
        default: return nan || x < y;  // blt.un
        }
    };
    auto doCmp = [&](bool greater, bool unsignedCmp, bool unorderedTrue) -> bool {
        Value b = popValue(), a = popValue();
        bool r = false;
        if (isFloatType(a.type) || isFloatType(b.type)) {
            const double x = asDouble(a, false), y = asDouble(b, false);
            if (std::isnan(x) || std::isnan(y)) r = unorderedTrue;
            else r = greater ? x > y : x < y;
        } else if (unsignedCmp) {
            const u64 x = asU64(a), y = asU64(b);
            r = greater ? x > y : x < y;
        } else {
            const s64 x = asS64(a), y = asS64(b);
            r = greater ? x > y : x < y;
        }
        return pushValue(makeInt(primitiveType(Elem::I4), r ? 1 : 0));
    };
    auto doArith = [&](int kind) -> bool {
        Value b = popValue(), a = popValue();
        if (faulted_) return false;
        const bool floats = isFloatType(a.type) || isFloatType(b.type);
        if (floats) {
            const bool f32 = (a.type && a.type->kind == TypeKind::R4) ||
                             (b.type && b.type->kind == TypeKind::R4);
            const double x = asDouble(a, false), y = asDouble(b, false);
            double r = 0;
            switch (kind) {
            case 0: r = x + y; break;
            case 1: r = x - y; break;
            case 2: r = x * y; break;
            case 3: r = x / y; break;
            case 4: r = std::fmod(x, y); break;
            default: break;
            }
            if (f32) {
                float fr = (float)r;
                u32 bits = 0;
                std::memcpy(&bits, &fr, 4);
                return pushValue(Value{bits, primitiveType(Elem::R4)});
            }
            u64 bits = 0;
            std::memcpy(&bits, &r, 8);
            return pushValue(Value{bits, primitiveType(Elem::R8)});
        }
        if (kind == 3 || kind == 4) {
            const s64 x = asS64(a), y = asS64(b);
            if (y == 0) {
                throwManaged("System.DivideByZeroException", "integer division by zero");
                return true;
            }
            // ECMA-335 III.3.19 / III.3.53: the minimum value divided by -1
            // does not fit the operand width and throws, it does not wrap.
            const bool wide = isWideInt(a.type) || isWideInt(b.type);
            if (y == -1 && (wide ? x == INT64_MIN : (s32)x == INT32_MIN)) {
                throwManaged("System.OverflowException", "integer division overflow");
                return true;
            }
            const s64 r = kind == 3 ? (x / y) : (x % y);
            return pushValue(makeInt(a.type, (u64)r));
        }
        const u64 x = a.bits, y = b.bits;
        u64 r = kind == 0 ? x + y : kind == 1 ? x - y : x * y;
        ClrType* t = a.type ? a.type : primitiveType(Elem::I4);
        switch (t->kind) {
        case TypeKind::I1: case TypeKind::U1: r &= 0xFF; break;
        case TypeKind::I2: case TypeKind::U2: case TypeKind::Char: r &= 0xFFFF; break;
        case TypeKind::I4: case TypeKind::U4: r = (u64)(s64)(s32)r; break;
        default: break;
        }
        return pushValue(makeInt(t, r));
    };
    auto doDivUn = [&]() -> bool {
        Value b = popValue(), a = popValue();
        const u64 y = asU64(b);
        if (y == 0) { throwManaged("System.DivideByZeroException", "integer division by zero"); return true; }
        return pushValue(makeInt(a.type, asU64(a) / y));
    };
    auto doRemUn = [&]() -> bool {
        Value b = popValue(), a = popValue();
        const u64 y = asU64(b);
        if (y == 0) { throwManaged("System.DivideByZeroException", "integer division by zero"); return true; }
        return pushValue(makeInt(a.type, asU64(a) % y));
    };
    auto doBit = [&](int kind) -> bool {
        Value b = popValue(), a = popValue();
        // ECMA-335 III.3.62-64: the shift count is masked to the operand width
        // (5 bits for int32, 6 bits for int64/native int), never a fixed 0x3F.
        const s64 shift = asS64(b) & (isWideInt(a.type) ? 63 : 31);
        u64 r = 0;
        switch (kind) {
        case 0: r = a.bits & b.bits; break;
        case 1: r = a.bits | b.bits; break;
        case 2: r = a.bits ^ b.bits; break;
        case 3: r = a.bits << shift; break;
        case 4: r = (u64)(asS64(a) >> shift); break;
        case 5: r = asU64(a) >> shift; break;
        default: break;
        }
        return pushValue(makeInt(a.type, r));
    };
    auto convertTo = [&](Elem target, bool unsignedSource, bool checked) -> bool {
        Value v = popValue();
        ClrType* t = primitiveType(target);
        if (!t) return failOpcode("conversion target");
        if (target == Elem::R4 || target == Elem::R8) {
            const double d = asDouble(v, unsignedSource);
            if (target == Elem::R4) {
                float f = (float)d;
                u32 bits = 0;
                std::memcpy(&bits, &f, 4);
                return pushValue(Value{bits, t});
            }
            u64 bits = 0;
            std::memcpy(&bits, &d, 8);
            return pushValue(Value{bits, t});
        }
        bool overflow = false;
        s64 r = 0;
        if (isFloatType(v.type)) {
            // ECMA-335 III.3.25-30: conversions from r4/r8 truncate toward
            // zero. An out-of-range unchecked result is unspecified; .NET
            // saturates it, and the checked forms throw.
            const double d = asDouble(v, false);
            if (checked) {
                if (!std::isfinite(d)) {
                    overflow = true;
                } else {
                    const double t2 = std::trunc(d);
                    switch (target) {
                    case Elem::I1: overflow = t2 < -128.0 || t2 > 127.0; break;
                    case Elem::U1: overflow = t2 < 0.0 || t2 > 255.0; break;
                    case Elem::I2: overflow = t2 < -32768.0 || t2 > 32767.0; break;
                    case Elem::U2: case Elem::Char:
                        overflow = t2 < 0.0 || t2 > 65535.0; break;
                    case Elem::I4:
                        overflow = t2 < -2147483648.0 || t2 > 2147483647.0; break;
                    case Elem::U4:
                        overflow = t2 < 0.0 || t2 > 4294967295.0; break;
                    case Elem::I8: case Elem::I:
                        overflow = t2 < -9223372036854775808.0 ||
                                   t2 >= 9223372036854775808.0;
                        break;
                    case Elem::U8: case Elem::U:
                        overflow = t2 < 0.0 || t2 >= 18446744073709551616.0;
                        break;
                    default: break;
                    }
                    if (!overflow) r = (s64)t2;
                }
            } else if (std::isnan(d)) {
                r = 0;
            } else if (target == Elem::I8 || target == Elem::I) {
                r = d >= 9223372036854775808.0 ? INT64_MAX
                  : d <= -9223372036854775808.0 ? INT64_MIN : (s64)d;
            } else if (target == Elem::U8 || target == Elem::U) {
                r = (s64)(d <= 0.0 ? 0ull
                        : d >= 18446744073709551616.0 ? UINT64_MAX : (u64)d);
            } else if (target == Elem::U4) {
                const double t2 = std::trunc(d);
                r = (s64)(u32)(t2 <= 0.0 ? 0u
                        : t2 >= 4294967296.0 ? UINT32_MAX : (u32)t2);
            } else {
                const double t2 = std::trunc(d);
                r = (s64)(s32)(t2 >= 2147483648.0 ? INT32_MAX
                        : t2 < -2147483648.0 ? INT32_MIN : (s64)t2);
            }
        } else if (v.address && (target == Elem::I || target == Elem::U)) {
            // Native-int conversion of a managed pointer keeps its bits.
            return pushValue(makeInt(t, v.bits));
        } else {
            // ECMA-335 III.3.25-30: a signed source sign-extends and an
            // unsigned one zero-extends before the target width applies, so
            // conv.u8 of int32 -1 is 0xFFFF_FFFF_FFFF_FFFF. III.3.22-24
            // (.un forms) reinterpret the source as unsigned.
            const bool srcUn = unsignedSource;
            const s64 sv = asS64(v);
            const u64 uv = asU64(v);
            const s64 sval = srcUn ? (s64)uv : sv;
            const u64 uval = srcUn ? uv : (u64)sv;
            switch (target) {
            case Elem::I1:
                r = (s8)sval;
                overflow = checked && (srcUn ? uv > 127u : (sv < -128 || sv > 127));
                break;
            case Elem::U1:
                r = (u8)uval;
                overflow = checked && (srcUn ? uv > 255u : (sv < 0 || (u64)sv > 255u));
                break;
            case Elem::I2:
                r = (s16)sval;
                overflow = checked && (srcUn ? uv > 32767u : (sv < -32768 || sv > 32767));
                break;
            case Elem::U2: case Elem::Char:
                r = (u16)uval;
                overflow = checked && (srcUn ? uv > 65535u : (sv < 0 || (u64)sv > 65535u));
                break;
            case Elem::I4:
                r = (s32)sval;
                overflow = checked && (srcUn ? uv > (u64)INT32_MAX
                                             : (sv < INT32_MIN || sv > INT32_MAX));
                break;
            case Elem::U4:
                r = (u32)uval;
                overflow = checked && (srcUn ? uv > (u64)UINT32_MAX
                                             : (sv < 0 || (u64)sv > UINT32_MAX));
                break;
            case Elem::I8: case Elem::I:
                r = sval;
                overflow = checked && srcUn && uv > (u64)INT64_MAX;
                break;
            case Elem::U8: case Elem::U:
                r = (s64)uval;
                overflow = checked && !srcUn && sv < 0;
                break;
            case Elem::Bool:
                r = uval ? 1 : 0;
                break;
            default:
                r = (s64)uval;
                break;
            }
        }
        if (overflow) {
            throwManaged("System.OverflowException", "checked conversion overflow");
            return true;
        }
        return pushValue(makeInt(t, (u64)r));
    };
    auto doLdind = [&](int kind) -> bool {
        Value addr = popValue();
        if (faulted_) return false;
        if (!addr.bits) return throwNull("indirect load through null");
        ClrType* t = addr.address ? addr.type : nullptr;
        ClrType* loadType = t;
        if (!loadType) loadType = primitiveType(Elem::I4);
        if (kind >= 0 && kind <= 5) {
            Elem e = kind == 0 ? Elem::I1 : kind == 1 ? Elem::U1 : kind == 2 ? Elem::I2
                     : kind == 3 ? Elem::U2 : kind == 4 ? Elem::I4 : Elem::U4;
            loadType = primitiveType(e);
        } else if (kind == 6) loadType = primitiveType(Elem::I8);
        else if (kind == 7) loadType = primitiveType(Elem::I);
        else if (kind == 8) loadType = primitiveType(Elem::R4);
        else if (kind == 9) loadType = primitiveType(Elem::R8);
        else if (kind == 10) loadType = objectType_;
        Value out;
        if (!readMemoryValue(f, loadType, addr.bits, out)) return false;
        return pushValue(out);
    };
    auto doStind = [&](int kind) -> bool {
        Value v = popValue();
        Value addr = popValue();
        if (!addr.bits) return throwNull("indirect store through null");
        // ECMA-335 III.3.57-59: the store width follows the opcode, not the
        // type of the value on the stack.
        ClrType* t = nullptr;
        switch (kind) {
        case 0: t = objectType_; break;                  // stind.ref
        case 1: t = primitiveType(Elem::I1); break;      // stind.i1
        case 2: t = primitiveType(Elem::I2); break;      // stind.i2
        case 3: t = primitiveType(Elem::I4); break;      // stind.i4
        case 4: t = primitiveType(Elem::I8); break;      // stind.i8
        case 5: t = primitiveType(Elem::R4); break;      // stind.r4
        case 6: t = primitiveType(Elem::R8); break;      // stind.r8
        default: t = primitiveType(Elem::I); break;      // stind.i
        }
        return writeMemoryValue(f, t, addr.bits, v);
    };
    auto resolveMethodToken = [&](u32 token) {
        MethodDesc* m = resolveMethod(method->assembly, token, ctx());
        if (!m) {
            if (!faulted_)
                fault("unresolved call token " + hex(token) + " in " + method->displayName() +
                      " at IL_" + hex_pad(ip, 4));
        }
        return m;
    };
    // Builtin targets without a registered shim must report the real declaration
    // identity; invokeBuiltin alone only knows the fabricated 0x0 token.
    auto invokeBuiltinChecked = [&](MethodDesc* target, const Value& self,
                                    std::vector<Value>& args, Value& ret,
                                    u32 siteToken, u32 siteIp) -> bool {
        if (target->builtin && !target->shim)
            return faultUnsupportedBuiltin(target, &f, siteToken, siteIp);
        return invokeBuiltin(target, self, args, ret);
    };
    auto doCall = [&](bool virt) -> bool {
        u32 token = readU32();
        if (faulted_) return false;
        MethodDesc* target = resolveMethodToken(token);
        if (!target) return false;
        const int argc = (int)target->sig.params.size();
        std::vector<Value> args((size_t)argc);
        for (int i = argc - 1; i >= 0; i--) {
            args[(size_t)i] = popValue();
            if (faulted_) return false;
        }
        Value self;
        bool hasSelf = !target->isStatic;
        if (hasSelf) {
            self = popValue();
            if (faulted_) return false;
            if (!self.bits) return throwNull(("call on null to " + target->name).c_str());
        }
        ClrType* selfType = nullptr;
        if (self.bits) {
            if (self.type && self.type->isValueType && !self.boxed) selfType = self.type;
            else selfType = runtimeTypeOf(self.bits);
        }
        if (virt && selfType) {
            if (target->name == "Invoke" && isDelegateType(selfType)) {
                Value ret;
                f.ip = p;
                if (!invokeDelegate(self.bits, std::move(args), ret)) return false;
                if (target->sig.ret.elem != Elem::Void) pushValue(ret);
                return true;
            }
            MethodDesc* impl = nullptr;
            ClrType* dispatchOn = target->owner;
            if (selfType != dispatchOn) {
                impl = findMethodOnType(selfType, target->name, target->sig, false, ctx());
            }
            if (!impl && f.constrained && f.constrainedType) {
                impl = findMethodOnType(f.constrainedType, target->name, target->sig, false, ctx());
            }
            if (impl) target = impl;
        }
        f.ip = p;
        if (f.constrained && hasSelf && self.type && self.type->isValueType && !self.boxed)
            self.address = true;
        f.constrained = false;
        f.constrainedType = nullptr;
        if (target->isPinvoke) {
            Value ret;
            if (!invokePInvoke(target, args, ret)) return false;
            if (target->sig.ret.elem != Elem::Void) return pushValue(ret);
            return true;
        }
        // Unbox before any builtin sees the receiver. `box` pushes the object
        // handle, but a store/load through a reference-typed slot keeps only the
        // handle, so the value type is known from the runtime type (selfType),
        // not from self.type. Reading the handle as the payload reads the header.
        const bool receivesBoxed = self.boxed ||
            (self.bits && !self.address && selfType && selfType->isValueType &&
             !(self.type && self.type->isValueType));
        if (hasSelf && self.bits && receivesBoxed) {
            self.bits += 8;
            self.boxed = false;
            self.address = true;
        } else if (hasSelf && self.type && self.type->isValueType) {
            if (self.type->isPrimitive && !self.address) {
                const u64 payload = frameAlloc(f, 8, 8);
                if (!payload) return failOpcode("constrained self arena");
                writeGuest<u64>(payload, self.bits);
                self.bits = payload;
                self.address = true;
            } else {
                self.address = true;
            }
        }
        if (target->builtin) {
            Value ret;
            Value selfArg = self;
            if (!hasSelf) selfArg = Value{};
            if (!invokeBuiltinChecked(target, selfArg, args, ret, token, ip)) return false;
            if (target->sig.ret.elem != Elem::Void && target->name != ".ctor") return pushValue(ret);
            return true;
        }
        if (hasSelf) {
            return pushFrame(target, std::move(args), &self);
        }
        Value nullRet;
        if (!callMethod(target, 0, std::move(args), nullRet, false)) return false;
        return true;
    };

    // Lua mods observing one IL opcode. nil leaves the built-in dispatch alone;
    // any other value becomes the opcode's result and the instruction is skipped.
    if (mods::ModHost* host = modHost()) {
        if (host->hasIlHook(op)) {
            mods::Args args;
            args.reserve(3);
            mods::Value opValue;
            opValue.kind = mods::Value::UInt;
            opValue.u = op;
            args.push_back(std::move(opValue));
            mods::Value tokenValue;
            tokenValue.kind = mods::Value::UInt;
            tokenValue.u = method->token;
            args.push_back(std::move(tokenValue));
            mods::Value ipValue;
            ipValue.kind = mods::Value::UInt;
            ipValue.u = ip;
            args.push_back(std::move(ipValue));
            mods::Result r = host->dispatch("il_opcode", args);
            if (r.handled && !r.values.empty() && r.values[0].kind != mods::Value::Nil) {
                u32 length = 0;
                const OpInfo* info = nullptr;
                f.ip = decode_instruction(il, ilSize, ip, length, info) ? ip + length : p;
                return pushValue(fromModValue(r.values[0]));
            }
        }
    }

    switch (op) {
    case 0x00: // nop
        f.ip = p;
        return true;
    case 0x01: // break
        f.ip = p;
        return true;
    case 0x02: case 0x03: case 0x04: case 0x05:
        f.ip = p;
        return loadArg(op - 0x02);
    case 0x06: case 0x07: case 0x08: case 0x09:
        f.ip = p;
        return loadLocal(op - 0x06);
    case 0x0A: case 0x0B: case 0x0C: case 0x0D:
        f.ip = p;
        return storeLocal(op - 0x0A);
    case 0x0E: case 0x0F: case 0x10: {
        u32 idx = readU8();
        f.ip = p;
        return op == 0x0E ? loadArg(idx) : op == 0x0F
                   ? (idx < f.args.size() ? pushValue(Value{f.args[idx].bits, f.args[idx].type, true}) : failOpcode("ldarga"))
                   : storeArg(idx);
    }
    case 0x11: { u32 i = readU8(); f.ip = p; return loadLocal(i); }
    case 0x12: { u32 i = readU8(); f.ip = p; return loadLocalAddr(i); }
    case 0x13: { u32 i = readU8(); f.ip = p; return storeLocal(i); }
    case 0x14:
        f.ip = p;
        return pushValue(Value{0, objectType_, false});
    case 0x15: f.ip = p; return pushValue(makeInt(currentType(), (u64)(s64)-1));
    case 0x16: case 0x17: case 0x18: case 0x19: case 0x1A:
    case 0x1B: case 0x1C: case 0x1D: case 0x1E:
        f.ip = p;
        return pushValue(makeInt(currentType(), (u64)(op - 0x16)));
    case 0x1F: { s32 v = (s8)readU8(); f.ip = p; return pushValue(makeInt(currentType(), (u64)(s64)v)); }
    case 0x20: { s32 v = (s32)readU32(); f.ip = p; return pushValue(makeInt(currentType(), (u64)(s64)v)); }
    case 0x21: { u64 v = readU64(); f.ip = p; return pushValue(makeInt(primitiveType(Elem::I8), v)); }
    case 0x22: {
        u32 bits = readU32();
        f.ip = p;
        return pushValue(Value{bits, primitiveType(Elem::R4)});
    }
    case 0x23: {
        u64 bits = readU64();
        f.ip = p;
        return pushValue(Value{bits, primitiveType(Elem::R8)});
    }
    case 0x25: {
        if (f.stack.empty()) return failOpcode("dup on empty stack");
        f.ip = p;
        return pushValue(f.stack.back());
    }
    case 0x26: popValue(); f.ip = p; return !faulted_;
    case 0x27:
        return failOpcode("jmp is not supported");
    case 0x28: case 0x29:
        if (op == 0x29) return failOpcode("calli is not supported");
        return doCall(false);
    case 0x2A: {
        const bool hasReturn = method->sig.ret.elem != Elem::Void;
        Value rv;
        if (hasReturn) {
            rv = popValue();
            if (faulted_) return false;
        }
        const bool syncTop = (frames_.size() == syncBase_ + 1);
        const bool isCctor = method->isCctor;
        ClrType* cctorOwner = method->owner;
        popFrame(nullptr);
        if (isCctor && cctorOwner) {
            cctorOwner->cctorRunning = false;
            cctorOwner->cctorState = true;
        }
        if (syncTop) {
            lastReturn_ = rv;
            hasLastReturn_ = true;
            return true;
        }
        if (frames_.empty()) {
            finished_ = true;
            exitCode_ = hasReturn ? (u32)(asS64(rv) & 0xFFFFFFFF) : 0;
            return true;
        }
        if (hasReturn) frames_.back().stack.push_back(rv);
        return true;
    }
    case 0x2B: { s32 d = (s8)readU8(); f.ip = branchTarget(d); return true; }
    case 0x2C: case 0x2D: {
        s32 d = (s8)readU8();
        Value c = popValue();
        f.ip = (isTrue(c) == (op == 0x2D)) ? branchTarget(d) : p;
        return !faulted_;
    }
    case 0x2E: case 0x2F: case 0x30: case 0x31: case 0x32:
    case 0x33: case 0x34: case 0x35: case 0x36: case 0x37: {
        s32 d = (s8)readU8();
        Value b = popValue(), a = popValue();
        if (faulted_) return false;
        bool take = false;
        if (isFloatType(a.type) || isFloatType(b.type)) {
            take = floatBranch(op, a, b);
        } else {
            const int cmp = (op >= 0x33) ? cmpUnsigned(a, b) : cmpSigned(a, b);
            switch (op) {
            case 0x2E: take = cmp == 0; break;
            case 0x2F: take = cmp >= 0; break;
            case 0x30: take = cmp > 0; break;
            case 0x31: take = cmp <= 0; break;
            case 0x32: take = cmp < 0; break;
            case 0x33: take = cmp != 0; break;
            case 0x34: take = cmp >= 0; break;
            case 0x35: take = cmp > 0; break;
            case 0x36: take = cmp <= 0; break;
            case 0x37: take = cmp < 0; break;
            }
        }
        f.ip = take ? branchTarget(d) : p;
        return true;
    }
    case 0x38: { s32 d = (s32)readU32(); f.ip = branchTarget(d); return true; }
    case 0x39: case 0x3A: {
        s32 d = (s32)readU32();
        Value c = popValue();
        f.ip = (isTrue(c) == (op == 0x3A)) ? branchTarget(d) : p;
        return !faulted_;
    }
    case 0x3B: case 0x3C: case 0x3D: case 0x3E: case 0x3F:
    case 0x40: case 0x41: case 0x42: case 0x43: case 0x44: {
        s32 d = (s32)readU32();
        Value b = popValue(), a = popValue();
        if (faulted_) return false;
        bool take = false;
        if (isFloatType(a.type) || isFloatType(b.type)) {
            take = floatBranch(op, a, b);
        } else {
            const int cmp = (op >= 0x40) ? cmpUnsigned(a, b) : cmpSigned(a, b);
            switch (op) {
            case 0x3B: take = cmp == 0; break;
            case 0x3C: take = cmp >= 0; break;
            case 0x3D: take = cmp > 0; break;
            case 0x3E: take = cmp <= 0; break;
            case 0x3F: take = cmp < 0; break;
            case 0x40: take = cmp != 0; break;
            case 0x41: take = cmp >= 0; break;
            case 0x42: take = cmp > 0; break;
            case 0x43: take = cmp <= 0; break;
            case 0x44: take = cmp < 0; break;
            }
        }
        f.ip = take ? branchTarget(d) : p;
        return true;
    }
    case 0x45: {
        u32 n = readU32();
        Value idx = popValue();
        const u32 i = (u32)asS64(idx);
        // ECMA-335 III.3.66: delta is relative to the first byte after the
        // whole jump table, not to the table start (p, already past `n`).
        if (i >= n) { f.ip = (u32)(p + n * 4); return true; }
        if (!need(n * 4)) return false;
        s32 d = 0;
        std::memcpy(&d, il + p + i * 4, 4);
        f.ip = (u32)((s64)p + (s64)n * 4 + (s64)d);
        return true;
    }
    case 0x46: case 0x47: case 0x48: case 0x49: case 0x4A:
    case 0x4B: case 0x4C: case 0x4D: case 0x4E: case 0x4F: case 0x50: {
        f.ip = p;
        return doLdind(op - 0x46);
    }
    case 0x51: case 0x52: case 0x53: case 0x54:
    case 0x55: case 0x56: case 0x57: {
        f.ip = p;
        return doStind(op - 0x51);
    }
    case 0x58: f.ip = p; return doArith(0);
    case 0x59: f.ip = p; return doArith(1);
    case 0x5A: f.ip = p; return doArith(2);
    case 0x5B: f.ip = p; return doArith(3);
    case 0x5C: f.ip = p; return doDivUn();
    case 0x5D: f.ip = p; return doArith(4);
    case 0x5E: f.ip = p; return doRemUn();
    case 0x5F: f.ip = p; return doBit(0);
    case 0x60: f.ip = p; return doBit(1);
    case 0x61: f.ip = p; return doBit(2);
    case 0x62: f.ip = p; return doBit(3);
    case 0x63: f.ip = p; return doBit(4);
    case 0x64: f.ip = p; return doBit(5);
    case 0x65: { // neg
        Value v = popValue();
        f.ip = p;
        if (isFloatType(v.type)) {
            // ECMA-335 III.3.51: neg flips the sign of a floating value; the
            // integer path below would negate the bit pattern instead.
            if (v.type->kind == TypeKind::R4) {
                u32 b = (u32)v.bits;
                float fv = 0;
                std::memcpy(&fv, &b, 4);
                fv = -fv;
                std::memcpy(&b, &fv, 4);
                return pushValue(Value{b, v.type});
            }
            double dv = 0;
            std::memcpy(&dv, &v.bits, 8);
            dv = -dv;
            u64 b = 0;
            std::memcpy(&b, &dv, 8);
            return pushValue(Value{b, v.type});
        }
        return pushValue(makeInt(v.type, (u64)(-asS64(v))));
    }
    case 0x66: { Value v = popValue(); f.ip = p; return pushValue(makeInt(v.type, ~v.bits)); }
    case 0x67: f.ip = p; return convertTo(Elem::I1, false, false);
    case 0x68: f.ip = p; return convertTo(Elem::I2, false, false);
    case 0x69: f.ip = p; return convertTo(Elem::I4, false, false);
    case 0x6A: f.ip = p; return convertTo(Elem::I8, false, false);
    case 0x6B: f.ip = p; return convertTo(Elem::R4, false, false);
    case 0x6C: f.ip = p; return convertTo(Elem::R8, false, false);
    case 0x6D: f.ip = p; return convertTo(Elem::U4, false, false);
    case 0x6E: f.ip = p; return convertTo(Elem::U8, false, false);
    case 0x6F: return doCall(true);
    case 0x70: { // cpobj
        u32 token = readU32();
        Value dst = popValue(), src = popValue();
        if (faulted_) return false;
        ClrType* t = typeOfToken(token);
        f.ip = p;
        if (!t) return failOpcode("cpobj type");
        // ECMA-335 Partition III cpobj: a null source or destination is a
        // null reference.
        if (!src.bits || !dst.bits) return throwNull("cpobj through null");
        ensureLayout(t);
        u32 size = valueSize(t);
        std::vector<u8> tmp(size);
        if (!readGuest(src.bits, tmp.data(), size) || !writeGuest(dst.bits, tmp.data(), size))
            return failOpcode("cpobj memory");
        return true;
    }
    case 0x71: { // ldobj
        u32 token = readU32();
        Value addr = popValue();
        if (faulted_) return false;
        ClrType* t = typeOfToken(token);
        f.ip = p;
        if (!t) return failOpcode("ldobj type");
        ensureLayout(t);
        Value out;
        if (!readMemoryValue(f, t, addr.bits, out)) return false;
        return pushValue(out);
    }
    case 0x72: { // ldstr
        u32 token = readU32();
        f.ip = p;
        std::u16string s;
        if (!method->assembly->md.userString(token, s)) return failOpcode("ldstr token");
        const std::string key = "str:" + method->assembly->name + ":" + std::to_string(token);
        u64 addr = 0;
        auto it = literals.find(key);
        if (it != literals.end()) {
            addr = it->second;
        } else {
            addr = allocString(s);
            if (!addr) return false;
            literals[key] = addr;
        }
        return pushValue(Value{addr, stringType_, false});
    }
    case 0x73: { // newobj
        u32 token = readU32();
        MethodDesc* ctor = resolveMethod(method->assembly, token, ctx());
        if (!ctor) {
            if (!faulted_)
                fault("unresolved newobj token " + hex(token) + " at IL_" + hex_pad(ip, 4));
            return false;
        }
        const int argc = (int)ctor->sig.params.size();
        std::vector<Value> args((size_t)argc);
        for (int i = argc - 1; i >= 0; i--) args[(size_t)i] = popValue();
        if (faulted_) return false;
        ClrType* owner = ctor->owner;
        f.ip = p;
        if (!owner) return failOpcode("newobj without owner");
        if (isDelegateType(owner)) {
            if (args.size() != 2) return failOpcode("delegate ctor arity");
            const u64 obj = allocObject(owner);
            if (!obj) return false;
            writeGuest<u64>(obj + 8, args[0].bits);
            writeGuest<u64>(obj + 16, args[1].bits);
            return pushValue(Value{obj, owner, false});
        }
        if (owner->isValueType) {
            ensureLayout(owner);
            const u32 size = owner->size ? owner->size : 8;
            const u64 payload = frameAlloc(f, size, 8);
            if (!payload) return failOpcode("value type ctor frame arena");
            std::vector<u8> zero(size, 0);
            writeGuest(payload, zero.data(), size);
            Value thisV{payload, owner, true};
            if (!pushValue(Value{payload, owner, false})) return false;
            if (ctor->builtin) {
                Value ret;
                if (!invokeBuiltinChecked(ctor, thisV, args, ret, token, ip)) return false;
                return true;
            }
            return pushFrame(ctor, std::move(args), &thisV);
        }
        if (owner == stringType_) {
            Value ret;
            Value noSelf{};
            if (!invokeBuiltinChecked(ctor, noSelf, args, ret, token, ip)) return false;
            return pushValue(ret);
        }
        const u64 obj = allocObject(owner);
        if (!obj) return false;
        Value thisV{obj, owner, false};
        if (!pushValue(thisV)) return false;
        if (ctor->builtin) {
            Value ret;
            if (!invokeBuiltinChecked(ctor, thisV, args, ret, token, ip)) return false;
            return true;
        }
        return pushFrame(ctor, std::move(args), &thisV);
    }
    case 0x74: case 0x75: { // castclass / isinst
        u32 token = readU32();
        Value obj = popValue();
        if (faulted_) return false;
        f.ip = p;
        ClrType* want = typeOfToken(token);
        if (want) ensureLayout(want);
        if (!obj.bits) return pushValue(Value{0, want ? want : objectType_, false});
        ClrType* actual = runtimeTypeOf(obj.bits);
        const bool ok = want && assignable(actual, want);
        if (op == 0x75) {
            return pushValue(Value{ok ? obj.bits : 0, want ? want : objectType_, false});
        }
        if (!ok) {
            throwManaged("System.InvalidCastException",
                         "cannot cast " + (actual ? actual->displayName() : std::string("?")) +
                             " to " + (want ? want->displayName() : std::string("?")));
            return true;
        }
        return pushValue(Value{obj.bits, want, false});
    }
    case 0x76: { f.ip = p; return convertTo(Elem::R8, true, false); }
    case 0x79: { // unbox
        u32 token = readU32();
        Value obj = popValue();
        f.ip = p;
        ClrType* want = typeOfToken(token);
        if (!obj.bits) return throwNull("unbox null");
        if (!want) return failOpcode("unbox type");
        ClrType* actual = runtimeTypeOf(obj.bits);
        const bool enumToUnderlying = actual && actual->isEnum && want->isPrimitive &&
                                      actual->size == want->size;
        if (!actual || (actual->id != want->id && !enumToUnderlying)) {
            throwManaged("System.InvalidCastException", "unbox type mismatch");
            return true;
        }
        return pushValue(Value{obj.bits + 8, want, true});
    }
    case 0x7A: { // throw
        Value v = popValue();
        if (faulted_) return false;
        f.ip = p;
        if (!v.bits) return throwNull("throw null");
        pendingException_ = v.bits;
        f.ip = p;
        return true;
    }
    case 0x7B: case 0x7C: { // ldfld / ldflda
        u32 token = readU32();
        Value obj = popValue();
        if (faulted_) return false;
        f.ip = p;
        FieldDesc* field = resolveFieldToken(method->assembly, token, ctx());
        if (!field) {
            field = resolveField(method->assembly, token, ctx());
        }
        if (!field) {
            fault("unresolved field token " + hex(token) + " in " + method->displayName() +
                  " at IL_" + hex_pad(ip, 4));
            return false;
        }
        if (!obj.bits) return throwNull("field access on null");
        if (!obj.address) {
            ClrType* rt = runtimeTypeOf(obj.bits);
            if (rt && rt->isEnum) { /* field access on boxed enum not used */ }
        }
        const bool inlineValue = obj.type && obj.type->isValueType && !obj.boxed;
        const u64 base = (obj.address || inlineValue) ? obj.bits : obj.bits + 8;
        if (op == 0x7C) {
            return pushValue(Value{base + field->offset, field->type, true});
        }
        Value out;
        if (!readMemoryValue(f, field->type, base + field->offset, out)) return false;
        return pushValue(out);
    }
    case 0x7D: { // stfld
        u32 token = readU32();
        Value val = popValue();
        Value obj = popValue();
        if (faulted_) return false;
        f.ip = p;
        FieldDesc* field = resolveFieldToken(method->assembly, token, ctx());
        if (!field) field = resolveField(method->assembly, token, ctx());
        if (!field) {
            fault("unresolved field token " + hex(token) + " at IL_" + hex_pad(ip, 4));
            return false;
        }
        if (!obj.bits) return throwNull("field store on null");
        const bool inlineValue = obj.type && obj.type->isValueType && !obj.boxed;
        const u64 base = (obj.address || inlineValue) ? obj.bits : obj.bits + 8;
        return writeMemoryValue(f, field->type, base + field->offset, val);
    }
    case 0x7E: case 0x7F: { // ldsfld / ldsflda
        u32 token = readU32();
        f.ip = p;
        FieldDesc* field = resolveField(method->assembly, token, ctx());
        if (!field) field = resolveFieldToken(method->assembly, token, ctx());
        if (!field) {
            fault("unresolved static field token " + hex(token) + " at IL_" + hex_pad(ip, 4));
            return false;
        }
        if (field->literal && field->hasLiteral) {
            if (op == 0x7E)
                return pushValue(makeInt(field->type ? field->type : currentType(),
                                         field->literalValue));
            return failOpcode("ldsflda on literal");
        }
        if (!ensureTypeReady(field->owner)) return false;
        ensureStatics(field->owner);
        const u64 addr = field->owner->statics + field->offset;
        if (op == 0x7F) return pushValue(Value{addr, field->type, true});
        Value out;
        if (field->builtin && field->hasBuiltinValue) {
            out = Value{field->builtinValue, field->type ? field->type : objectType_, false};
        } else if (!readMemoryValue(f, field->type, addr, out)) {
            return false;
        }
        return pushValue(out);
    }
    case 0x80: { // stsfld
        u32 token = readU32();
        Value val = popValue();
        if (faulted_) return false;
        f.ip = p;
        FieldDesc* field = resolveField(method->assembly, token, ctx());
        if (!field) field = resolveFieldToken(method->assembly, token, ctx());
        if (!field) {
            fault("unresolved static field token " + hex(token));
            return false;
        }
        if (!ensureTypeReady(field->owner)) return false;
        ensureStatics(field->owner);
        return writeMemoryValue(f, field->type, field->owner->statics + field->offset, val);
    }
    case 0x81: { // stobj
        u32 token = readU32();
        Value val = popValue();
        Value addr = popValue();
        if (faulted_) return false;
        ClrType* t = typeOfToken(token);
        f.ip = p;
        if (!t) return failOpcode("stobj type");
        ensureLayout(t);
        return writeMemoryValue(f, t, addr.bits, val);
    }
    case 0x82: case 0x83: case 0x84: case 0x85:
        f.ip = p;
        return convertTo(op == 0x82 ? Elem::I1 : op == 0x83 ? Elem::I2
                         : op == 0x84 ? Elem::I4 : Elem::I8, true, true);
    case 0x86: case 0x87: case 0x88: case 0x89:
        f.ip = p;
        return convertTo(op == 0x86 ? Elem::U1 : op == 0x87 ? Elem::U2
                         : op == 0x88 ? Elem::U4 : Elem::U8, true, true);
    case 0x8A: case 0x8B: // conv.ovf.i / conv.ovf.u
        f.ip = p;
        return convertTo(op == 0x8A ? Elem::I : Elem::U, false, true);
    case 0xB3: case 0xB4: case 0xB5: case 0xB6:
    case 0xB7: case 0xB8: case 0xB9: case 0xBA: // conv.ovf.*
        f.ip = p;
        return convertTo(op == 0xB3 ? Elem::I1 : op == 0xB4 ? Elem::U1
                         : op == 0xB5 ? Elem::I2 : op == 0xB6 ? Elem::U2
                         : op == 0xB7 ? Elem::I4 : op == 0xB8 ? Elem::U4
                         : op == 0xB9 ? Elem::I8 : Elem::U8, false, true);
    case 0x8C: { // box
        u32 token = readU32();
        Value v = popValue();
        f.ip = p;
        ClrType* t = typeOfToken(token);
        if (!t) return failOpcode("box type");
        ensureLayout(t);
        if (!t->isValueType) return pushValue(Value{v.bits, t, false});
        if (v.boxed) return pushValue(v);
        const u64 boxed = boxValue(t, v.bits);
        if (!boxed) return false;
        Value out{boxed, t, false};
        out.boxed = true;
        return pushValue(out);
    }
    case 0x8D: { // newarr
        u32 token = readU32();
        Value lenV = popValue();
        f.ip = p;
        ClrType* elem = typeOfToken(token);
        if (!elem) return failOpcode("newarr element");
        ensureLayout(elem);
        const s64 len = asS64(lenV);
        if (len < 0) {
            throwManaged("System.OverflowException", "negative array length");
            return true;
        }
        if (len > 0x10000000) {
            throwManaged("System.OutOfMemoryException", "array length " + std::to_string(len));
            return true;
        }
        const u64 arr = allocArray(elem, (u32)len);
        if (!arr) return false;
        return pushValue(Value{arr, arrayType(elem), false});
    }
    case 0x8E: { // ldlen
        Value arr = popValue();
        if (faulted_) return false;
        f.ip = p;
        if (!arr.bits) return throwNull("ldlen null");
        u64 len = 0;
        if (!readGuest<u64>(arr.bits + 16, len)) return failOpcode("ldlen header");
        return pushValue(makeInt(primitiveType(Elem::U4), len));
    }
    case 0x8F: { // ldelema
        u32 token = readU32();
        Value idx = popValue(), arr = popValue();
        if (faulted_) return false;
        f.ip = p;
        ClrType* elem = typeOfToken(token);
        if (elem) ensureLayout(elem);
        u64 addr = 0;
        if (!arrayElementAddress(f, arr.bits, asU64(idx), elem, addr)) return false;
        return pushValue(Value{addr, elem, true});
    }
    case 0x90: case 0x91: case 0x92: case 0x93: case 0x94:
    case 0x95: case 0x96: case 0x97: case 0x98: case 0x99: case 0x9A: {
        Value idx = popValue(), arr = popValue();
        if (faulted_) return false;
        f.ip = p;
        ClrType* elem = arr.type && arr.type->element ? arr.type->element : objectType_;
        u64 addr = 0;
        if (!arrayElementAddress(f, arr.bits, asU64(idx), elem, addr)) return false;
        ClrType* loadType = elem;
        if (op == 0x90) loadType = primitiveType(Elem::I1);
        else if (op == 0x91) loadType = primitiveType(Elem::U1);
        else if (op == 0x92) loadType = primitiveType(Elem::I2);
        else if (op == 0x93) loadType = primitiveType(Elem::U2);
        else if (op == 0x94) loadType = primitiveType(Elem::I4);
        else if (op == 0x95) loadType = primitiveType(Elem::U4);
        else if (op == 0x96) loadType = primitiveType(Elem::I8);
        else if (op == 0x97) loadType = primitiveType(Elem::I);
        else if (op == 0x98) loadType = primitiveType(Elem::R4);
        else if (op == 0x99) loadType = primitiveType(Elem::R8);
        else if (op == 0x9A) loadType = objectType_;
        Value out;
        if (!readMemoryValue(f, loadType, addr, out)) return false;
        return pushValue(out);
    }
    case 0x9B: case 0x9C: case 0x9D: case 0x9E:
    case 0x9F: case 0xA0: case 0xA1: case 0xA2: {
        Value val = popValue(), idx = popValue(), arr = popValue();
        if (faulted_) return false;
        f.ip = p;
        ClrType* elem = arr.type && arr.type->element ? arr.type->element : objectType_;
        u64 addr = 0;
        if (!arrayElementAddress(f, arr.bits, asU64(idx), elem, addr)) return false;
        ClrType* storeType = elem;
        if (op == 0x9B) storeType = primitiveType(Elem::I);
        else if (op == 0x9C) storeType = primitiveType(Elem::U1);
        else if (op == 0x9D) storeType = primitiveType(Elem::U2);
        else if (op == 0x9E) storeType = primitiveType(Elem::I4);
        else if (op == 0x9F) storeType = primitiveType(Elem::I8);
        else if (op == 0xA0) storeType = primitiveType(Elem::R4);
        else if (op == 0xA1) storeType = primitiveType(Elem::R8);
        else if (op == 0xA2) {
            if (val.bits && elem && elem != objectType_) {
                ClrType* actual = runtimeTypeOf(val.bits);
                if (actual && !assignable(actual, elem)) {
                    throwManaged("System.ArrayTypeMismatchException",
                                 "cannot store " + actual->displayName() + " in " +
                                     elem->displayName() + "[]");
                    return true;
                }
            }
            storeType = objectType_;
        }
        return writeMemoryValue(f, storeType, addr, val);
    }
    case 0xA3: { // ldelem token
        u32 token = readU32();
        Value idx = popValue(), arr = popValue();
        if (faulted_) return false;
        f.ip = p;
        ClrType* elem = typeOfToken(token);
        u64 addr = 0;
        if (!arrayElementAddress(f, arr.bits, asU64(idx), elem, addr)) return false;
        Value out;
        if (!readMemoryValue(f, elem, addr, out)) return false;
        return pushValue(out);
    }
    case 0xA4: { // stelem token
        u32 token = readU32();
        Value val = popValue(), idx = popValue(), arr = popValue();
        if (faulted_) return false;
        f.ip = p;
        ClrType* elem = typeOfToken(token);
        u64 addr = 0;
        if (!arrayElementAddress(f, arr.bits, asU64(idx), elem, addr)) return false;
        return writeMemoryValue(f, elem, addr, val);
    }
    case 0xA5: { // unbox.any
        u32 token = readU32();
        Value obj = popValue();
        f.ip = p;
        ClrType* want = typeOfToken(token);
        if (!want) return failOpcode("unbox.any type");
        ensureLayout(want);
        if (!want->isValueType) {
            if (!obj.bits) return pushValue(Value{0, want, false});
            ClrType* actual = runtimeTypeOf(obj.bits);
            if (!assignable(actual, want)) {
                throwManaged("System.InvalidCastException", "unbox.any reference cast");
                return true;
            }
            return pushValue(Value{obj.bits, want, false});
        }
        if (!obj.bits) return throwNull("unbox.any null");
        ClrType* actual = runtimeTypeOf(obj.bits);
        const bool enumToUnderlying = actual && actual->isEnum && want->isPrimitive &&
                                      actual->size == want->size;
        if (!actual || (actual->id != want->id && !enumToUnderlying)) {
            throwManaged("System.InvalidCastException",
                         "unbox.any type mismatch: " +
                             (actual ? actual->displayName() : std::string("?")) + " -> " +
                             (want ? want->displayName() : std::string("?")));
            return true;
        }
        Value out;
        if (!readMemoryValue(f, want, obj.bits + 8, out)) return false;
        return pushValue(out);
    }
    case 0xC2: return failOpcode("refanyval");
    case 0xC3: {
        Value v = popValue();
        f.ip = p;
        if (isFloatType(v.type)) {
            const double d = asDouble(v, false);
            if (!std::isfinite(d)) {
                throwManaged("System.ArithmeticException", "ckfinite on NaN/Inf");
                return true;
            }
        }
        return pushValue(v);
    }
    case 0xC6: return failOpcode("mkrefany");
    case 0xD0: { // ldtoken
        u32 token = readU32();
        f.ip = p;
        const Table t = table_of_token(token);
        if (t == Table::TypeDef || t == Table::TypeRef || t == Table::TypeSpec) {
            ClrType* type = typeOfToken(token);
            if (!type) return failOpcode("ldtoken type");
            ClrType* handleType = ensureBuiltinType("System.RuntimeTypeHandle");
            return pushValue(Value{typeHandle(type), handleType, false});
        }
        if (t == Table::MethodDef || t == Table::MethodSpec) {
            MethodDesc* m = resolveMethod(method->assembly, token, ctx());
            if (!m) return failOpcode("ldtoken method");
            ClrType* handleType = ensureBuiltinType("System.RuntimeMethodHandle");
            return pushValue(Value{methodHandle(m), handleType, false});
        }
        if (t == Table::Field) {
            FieldDesc* f = resolveField(method->assembly, token, ctx());
            if (!f) return failOpcode("ldtoken field");
            ClrType* handleType = ensureBuiltinType("System.RuntimeFieldHandle");
            return pushValue(Value{fieldHandle(f), handleType, false});
        }
        if (t == Table::MemberRef) {
            const MemberRefRow mr = method->assembly->md.memberRef(row_of_token(token));
            const BlobView blob = method->assembly->md.blobAt(mr.signature);
            if (blob.data && blob.size && (blob.data[0] & 0x0F) == 0x06) {
                FieldDesc* f = resolveField(method->assembly, token, ctx());
                if (!f) return failOpcode("ldtoken field ref");
                ClrType* handleType = ensureBuiltinType("System.RuntimeFieldHandle");
                return pushValue(Value{fieldHandle(f), handleType, false});
            }
            MethodDesc* m = resolveMethod(method->assembly, token, ctx());
            if (!m) return failOpcode("ldtoken method ref");
            ClrType* handleType = ensureBuiltinType("System.RuntimeMethodHandle");
            return pushValue(Value{methodHandle(m), handleType, false});
        }
        return failOpcode("ldtoken kind");
    }
    case 0xD1: f.ip = p; return convertTo(Elem::U2, false, false);
    case 0xD2: f.ip = p; return convertTo(Elem::U1, false, false);
    case 0xD3: f.ip = p; return convertTo(Elem::I, false, false);
    case 0xD4: f.ip = p; return convertTo(Elem::I, false, true);
    case 0xD5: f.ip = p; return convertTo(Elem::U, false, true);
    case 0xD6: case 0xD7: case 0xD8: case 0xD9: case 0xDA: case 0xDB: {
        f.ip = p;
        Value b = popValue(), a = popValue();
        if (faulted_) return false;
        const bool uns = (op == 0xD7 || op == 0xD9 || op == 0xDB);
        const bool mul = (op == 0xD8 || op == 0xD9);
        const bool sub = (op == 0xDA || op == 0xDB);
        // ECMA-335 III.3.2/50/59: add.ovf/mul.ovf/sub.ovf throw only when the
        // result does not fit the operand width; int32 operands wrap at 32
        // bits, and the .un forms use unsigned arithmetic.
        const bool wide = isWideInt(a.type) || isWideInt(b.type);
        bool ovf = false;
        u64 bits = 0;
        if (uns) {
            if (wide) {
                const u64 x = asU64(a), y = asU64(b);
                u64 r = 0;
                if (mul) ovf = __builtin_mul_overflow(x, y, &r);
                else if (sub) ovf = __builtin_sub_overflow(x, y, &r);
                else ovf = __builtin_add_overflow(x, y, &r);
                bits = r;
            } else {
                const u32 x = (u32)asU64(a), y = (u32)asU64(b);
                u32 r = 0;
                if (mul) ovf = __builtin_mul_overflow(x, y, &r);
                else if (sub) ovf = __builtin_sub_overflow(x, y, &r);
                else ovf = __builtin_add_overflow(x, y, &r);
                bits = r;
            }
        } else {
            if (wide) {
                const s64 x = asS64(a), y = asS64(b);
                s64 r = 0;
                if (mul) ovf = __builtin_mul_overflow(x, y, &r);
                else if (sub) ovf = __builtin_sub_overflow(x, y, &r);
                else ovf = __builtin_add_overflow(x, y, &r);
                bits = (u64)r;
            } else {
                const s32 x = (s32)asS64(a), y = (s32)asS64(b);
                s32 r = 0;
                if (mul) ovf = __builtin_mul_overflow(x, y, &r);
                else if (sub) ovf = __builtin_sub_overflow(x, y, &r);
                else ovf = __builtin_add_overflow(x, y, &r);
                bits = (u64)(s64)r;
            }
        }
        if (ovf) { throwManaged("System.OverflowException", "checked arithmetic overflow"); return true; }
        ClrType* t = a.type ? a.type : primitiveType(Elem::I4);
        switch (t->kind) {
        case TypeKind::I1: case TypeKind::U1: bits &= 0xFF; break;
        case TypeKind::I2: case TypeKind::U2: case TypeKind::Char: bits &= 0xFFFF; break;
        case TypeKind::I4: case TypeKind::U4: bits = (u64)(s64)(s32)bits; break;
        default: break;
        }
        return pushValue(makeInt(t, bits));
    }
    case 0xDC: { // endfinally
        if (f.unwind == Frame::Unwind::Finally) {
            const u64 exc = f.unwindException;
            const auto list = f.unwindClauses;
            const u32 resume = f.unwindResumeClause;
            f.unwind = Frame::Unwind::None;
            if (resume < list.size()) {
                if (tryEnterClauses(f, exc, list, resume)) return true;
            }
            // No further handler in this frame.
            ClrType* owner = method->owner;
            const bool wasCctor = method->isCctor;
            frameTop_ = f.arenaBase;
            frames_.pop_back();
            if (wasCctor && owner) { owner->cctorRunning = false; owner->cctorFailed = true; }
            return beginUnwind(nullptr, exc);
        }
        if (f.unwind == Frame::Unwind::Leave) {
            f.pendingFinallyIndex++;
            if (f.pendingFinallyIndex < f.pendingFinallys.size()) {
                f.ip = method->eh[f.pendingFinallys[f.pendingFinallyIndex]].handlerOffset;
                return true;
            }
            f.ip = f.leaveTarget;
            f.unwind = Frame::Unwind::None;
            f.pendingFinallys.clear();
            return true;
        }
        f.ip = p;
        return true;
    }
    case 0xDD: { s32 d = (s32)readU32(); u32 target = branchTarget(d); f.ip = p; f.stack.clear(); std::vector<u32> fins; for (u32 i = 0; i < method->eh.size(); i++) { const EhClause& c = method->eh[i]; if (c.kind != EhKind::Finally) continue; if (!(ip >= c.tryOffset && ip < c.tryOffset + c.tryLength)) continue; if (target >= c.tryOffset && target < c.tryOffset + c.tryLength) continue; fins.push_back(i); } std::stable_sort(fins.begin(), fins.end(), [&](u32 a, u32 b){ return method->eh[a].tryLength < method->eh[b].tryLength; }); if (fins.empty()) { f.ip = target; f.unwind = Frame::Unwind::None; } else { f.unwind = Frame::Unwind::Leave; f.pendingFinallys = fins; f.pendingFinallyIndex = 0; f.leaveTarget = target; f.ip = method->eh[fins[0]].handlerOffset; } return true; }
    case 0xDE: { s32 d = (s8)readU8(); u32 target = branchTarget(d); f.ip = p; f.stack.clear(); std::vector<u32> fins; for (u32 i = 0; i < method->eh.size(); i++) { const EhClause& c = method->eh[i]; if (c.kind != EhKind::Finally) continue; if (!(ip >= c.tryOffset && ip < c.tryOffset + c.tryLength)) continue; if (target >= c.tryOffset && target < c.tryOffset + c.tryLength) continue; fins.push_back(i); } std::stable_sort(fins.begin(), fins.end(), [&](u32 a, u32 b){ return method->eh[a].tryLength < method->eh[b].tryLength; }); if (fins.empty()) { f.ip = target; f.unwind = Frame::Unwind::None; } else { f.unwind = Frame::Unwind::Leave; f.pendingFinallys = fins; f.pendingFinallyIndex = 0; f.leaveTarget = target; f.ip = method->eh[fins[0]].handlerOffset; } return true; }
    case 0xDF: { f.ip = p; return doStind(7); }
    case 0xE0: { // conv.u
        // ECMA-335 III.3.30: zero-extend to native unsigned int. A managed
        // pointer is already native sized and keeps its bits.
        Value v = popValue();
        f.ip = p;
        if (v.address) return pushValue(Value{v.bits, primitiveType(Elem::U)});
        return pushValue(makeInt(primitiveType(Elem::U), asU64(v)));
    }
    case 0xFE:
        break;
    default:
        break;
    }

    if (op == 0xFE) {
        switch (op2) {
        case 0x00: return failOpcode("arglist");
        case 0x01: f.ip = p; return doCeq();
        case 0x02: f.ip = p; return doCmp(true, false, false);
        case 0x03: f.ip = p; return doCmp(true, false, true);
        case 0x04: f.ip = p; return doCmp(false, false, false);
        case 0x05: f.ip = p; return doCmp(false, false, true);
        case 0x06: case 0x07: { // ldftn / ldvirtftn
            u32 token = readU32();
            f.ip = p;
            MethodDesc* m = resolveMethod(method->assembly, token, ctx());
            if (!m) return failOpcode("ldftn target");
            return pushValue(Value{methodHandle(m), primitiveType(Elem::I)});
        }
        case 0x09: { u32 i = readU16(); f.ip = p; return loadArg(i); }
        case 0x0A: { u32 i = readU16(); f.ip = p; return i < f.args.size() ? pushValue(Value{f.args[i].bits, f.args[i].type, true}) : failOpcode("ldarga"); }
        case 0x0B: { u32 i = readU16(); f.ip = p; return storeArg(i); }
        case 0x0C: { u32 i = readU16(); f.ip = p; return loadLocal(i); }
        case 0x0D: { u32 i = readU16(); f.ip = p; return loadLocalAddr(i); }
        case 0x0E: { u32 i = readU16(); f.ip = p; return storeLocal(i); }
        case 0x0F: { // localloc
            Value n = popValue();
            f.ip = p;
            if (faulted_) return false;
            const u64 size = asU64(n);
            // ECMA-335 III.3.52: the block comes from the local dynamic memory
            // pool, is aligned for any primitive, and is zeroed when the method
            // asked for InitLocals. A request the pool cannot satisfy throws
            // instead of running off the mapped arena.
            const u64 room = f.arenaEnd > f.arenaTop ? f.arenaEnd - f.arenaTop : 0;
            if (size > room) {
                throwManaged("System.StackOverflowException",
                             "localloc of " + std::to_string(size) + " bytes");
                return true;
            }
            const u64 addr = frameAlloc(f, size ? (u32)size : 1, 8);
            if (!addr) {
                throwManaged("System.StackOverflowException", "localloc pool exhausted");
                return true;
            }
            if (size && methodInitLocals(method) &&
                !machine_.memory().zero(addr, size))
                return failOpcode("localloc zero");
            return pushValue(Value{addr, primitiveType(Elem::U)});
        }
        case 0x11: { // endfilter
            Value r = popValue();
            if (faulted_) return false;
            const u64 exc = f.unwindException;
            const auto list = f.unwindClauses;
            const u32 resume = f.unwindResumeClause;
            const u32 filterClause = f.unwindFilterClause;
            f.unwind = Frame::Unwind::None;
            if (isTrue(r)) {
                f.ip = method->eh[filterClause].handlerOffset;
                f.caughtException = exc;
                f.hasCaught = true;
                enterCatch(f, exc);
                f.ip = method->eh[filterClause].handlerOffset;
                return true;
            }
            if (tryEnterClauses(f, exc, list, resume)) return true;
            return beginUnwind(nullptr, exc);
        }
        case 0x15: { // initobj
            u32 token = readU32();
            Value addr = popValue();
            f.ip = p;
            ClrType* t = typeOfToken(token);
            if (!t) return failOpcode("initobj type");
            if (!addr.bits) return throwNull("initobj through null");
            ensureLayout(t);
            const u32 size = valueSize(t);
            std::vector<u8> zero(size, 0);
            if (!writeGuest(addr.bits, zero.data(), size)) return failOpcode("initobj memory");
            return true;
        }
        case 0x17: { // cpblk
            Value n = popValue(), src = popValue(), dst = popValue();
            f.ip = p;
            const u64 count = asU64(n);
            // ECMA-335 Partition III cpblk: a null source or destination is a
            // null reference, and a zero-count block touches neither pointer.
            if (count && (!src.bits || !dst.bits)) return throwNull("cpblk through null");
            if (count > 0x10000000) return failOpcode("cpblk length");
            std::vector<u8> tmp((size_t)count);
            if (count && (!readGuest(src.bits, tmp.data(), (size_t)count) ||
                          !writeGuest(dst.bits, tmp.data(), (size_t)count)))
                return failOpcode("cpblk memory");
            return true;
        }
        case 0x18: { // initblk
            Value n = popValue(), val = popValue(), dst = popValue();
            f.ip = p;
            const u64 count = asU64(n);
            // ECMA-335 Partition III initblk: a null destination with a
            // non-zero size is a null reference; a zero-size block writes
            // nothing.
            if (count && !dst.bits) return throwNull("initblk through null");
            if (count > 0x10000000) return failOpcode("initblk length");
            std::vector<u8> tmp((size_t)count, (u8)val.bits);
            if (count && !writeGuest(dst.bits, tmp.data(), (size_t)count))
                return failOpcode("initblk memory");
            return true;
        }
        case 0x1C: { // sizeof
            u32 token = readU32();
            f.ip = p;
            ClrType* t = typeOfToken(token);
            if (!t) return failOpcode("sizeof type");
            ensureLayout(t);
            return pushValue(makeInt(primitiveType(Elem::U4), valueSize(t)));
        }
        case 0x1D: return failOpcode("refanytype");
        default:
            break;
        }
    }
    return failOpcode(nullptr);
}

} // namespace emu::clr
