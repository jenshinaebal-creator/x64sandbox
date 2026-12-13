#include "clr/runtime.h"
#include "runtime/machine.h"

#include <algorithm>
#include <cstdlib>

namespace emu::clr {

namespace {
u64 alignUp(u64 v, u64 a)
{
    if (a <= 1) return v;
    return (v + a - 1) & ~(a - 1);
}
}

// ECMA-335 II.15.4.1.4: the fat method header's InitLocals flag (0x10) asks the
// runtime to zero the frame's locals before the body runs. Tiny headers carry
// no flags, so they never ask for it.
bool methodInitLocals(MethodDesc* method)
{
    if (!method || method->builtin || !method->assembly) return false;
    const Metadata& md = method->assembly->md;
    const MethodDefRow row = md.methodDef(method->row);
    const u8* p = nullptr;
    if (row.rva == 0 || !md.rvaPointer(row.rva, 12, p)) return false;
    const u16 header = (u16)((u16)p[0] | ((u16)p[1] << 8));
    if ((header & 3) != 3) return false;
    return (header & 0x10) != 0;
}

bool Runtime::allocHeap(u64 size, u32 align, u64& out, std::string& err)
{
    if (size == 0) size = 8;
    if (align < 8) align = 8;
    if (size > heapCapacity_) { err = "managed allocation larger than heap"; return false; }
    const u64 cursor = alignUp(heapCursor_, align);
    if (cursor < heapBase_ || cursor + size > heapBase_ + heapCapacity_) {
        err = "managed heap exhausted (" + std::to_string(heapCapacity_ / (1024 * 1024)) +
              " MiB cap)";
        return false;
    }
    const u64 need = cursor + size;
    const u64 mappedEnd = heapBase_ + heapMapped_;
    if (need > mappedEnd) {
        const u64 chunk = 1ull << 20;
        u64 newMapped = ((need - heapBase_ + chunk - 1) / chunk) * chunk;
        if (newMapped > heapCapacity_) newMapped = heapCapacity_;
        const u64 start = heapBase_ + heapMapped_;
        if (!machine_.memory().map(start, newMapped - heapMapped_, PERM_RW)) {
            err = "cannot map managed heap pages";
            return false;
        }
        heapMapped_ = newMapped;
    }
    heapCursor_ = need;
    out = cursor;
    return true;
}

u64 Runtime::frameAlloc(Frame& f, u32 size, u32 align)
{
    if (size == 0) size = 8;
    if (align == 0) align = 8;
    if (align > 8) align = 8;
    u64 addr = (f.arenaTop + align - 1) & ~(u64)(align - 1);
    if (addr + size > f.arenaEnd) return 0;
    f.arenaTop = addr + size;
    frameTop_ = f.arenaTop;
    return addr;
}

u64 Runtime::allocObject(ClrType* type, std::string* err)
{
    ensureLayout(type);
    const u64 size = 8 + (u64)std::max(0, type->instanceSize);
    u64 addr = 0;
    std::string localErr;
    if (!allocHeap(size, 8, addr, localErr)) {
        if (err) *err = localErr;
        fault("managed allocation failed: " + localErr);
        return 0;
    }
    u64 header = (u64)type->id;
    writeGuest<u64>(addr, header);
    return addr;
}

u64 Runtime::allocString(const std::u16string& s)
{
    const u64 len = s.size();
    const u64 size = 16 + (len + 1) * 2;
    u64 addr = 0;
    std::string err;
    if (!allocHeap(size, 8, addr, err)) {
        fault("string allocation failed: " + err);
        return 0;
    }
    writeGuest<u64>(addr, (u64)stringType_->id);
    writeGuest<u32>(addr + 8, (u32)len);
    writeGuest<u32>(addr + 12, 0);
    for (u64 i = 0; i < len; i++) writeGuest<u16>(addr + 16 + i * 2, (u16)s[i]);
    writeGuest<u16>(addr + 16 + len * 2, 0);
    return addr;
}

u64 Runtime::allocArray(ClrType* elementType, u32 length, std::string* err)
{
    if (!elementType) elementType = objectType_;
    u64 elemSize = 8;
    if (elementType->isPrimitive)
        elemSize = elementType->size ? elementType->size : 8;
    else if (elementType->isValueType)
        elemSize = elementType->size ? elementType->size : 8;
    u64 size = 24 + (u64)length * elemSize;
    if (length > 0x10000000u || size > heapCapacity_) {
        if (err) *err = "array length too large";
        fault("array allocation refused: length " + std::to_string(length));
        return 0;
    }
    u64 addr = 0;
    std::string localErr;
    if (!allocHeap(size, 8, addr, localErr)) {
        if (err) *err = localErr;
        fault("array allocation failed: " + localErr);
        return 0;
    }
    writeGuest<u64>(addr, (u64)arrayType(elementType)->id);
    writeGuest<u32>(addr + 8, elementType->id);
    writeGuest<u32>(addr + 12, (u32)elemSize);
    writeGuest<u64>(addr + 16, (u64)length);
    return addr;
}

u64 Runtime::boxValue(ClrType* type, u64 payloadAddr)
{
    if (!type) return 0;
    if (!type->isValueType) return payloadAddr;
    std::string err;
    u64 obj = allocObject(type, &err);
    if (!obj) return 0;
    ensureLayout(type);
    const u32 size = type->size ? type->size : 8;
    if (type->isPrimitive) {
        // Primitive stack values are scalars, not pointers to payload bytes.
        writeGuest(obj + 8, &payloadAddr, size > 8 ? 8 : size);
    } else if (payloadAddr) {
        std::vector<u8> tmp(size);
        if (readGuest(payloadAddr, tmp.data(), size)) writeGuest(obj + 8, tmp.data(), size);
    }
    return obj;
}

std::u16string Runtime::readString(u64 addr) const
{
    std::u16string out;
    if (!addr) return out;
    u32 len = 0;
    if (!readGuest<u32>(addr + 8, len)) return out;
    if (len > 0x1000000) return out;
    out.resize(len);
    if (len) {
        std::vector<u16> tmp(len);
        if (!readGuest(addr + 16, tmp.data(), (size_t)len * 2)) return {};
        for (u32 i = 0; i < len; i++) out[i] = (char16_t)tmp[i];
    }
    return out;
}

bool Runtime::readGuest(u64 addr, void* out, size_t n) const
{
    return machine_.memory().read(addr, out, n);
}

bool Runtime::writeGuest(u64 addr, const void* in, size_t n)
{
    return machine_.memory().write(addr, in, n);
}

bool Runtime::pushFrame(MethodDesc* method, std::vector<Value> args, Value* thisValue)
{
    if (!method) return false;
    if (frames_.size() >= stackLimit_) {
        fault("managed call stack exhausted (" + std::to_string(stackLimit_) +
              " frames) at " + method->displayName());
        return false;
    }
    if (!method->builtin && !method->bodyLoaded) {
        if (!loadBody(method)) return false;
    }
    Frame f;
    f.method = method;
    f.owner = method->owner;
    f.arenaBase = frameTop_;
    f.arenaTop = frameTop_;
    const u64 perFrame = 512 * 1024;
    f.arenaEnd = std::min(frameBase_ + frameCapacity_, frameTop_ + perFrame);
    if (f.arenaEnd < f.arenaBase) {
        fault("managed frame arena exhausted");
        return false;
    }
    frameTop_ = f.arenaTop;

    const bool valueThis = !method->isStatic && method->owner && method->owner->isValueType;
    if (method->isStatic) {
        f.args = std::move(args);
    } else {
        Value self = thisValue ? *thisValue : Value{};
        if (valueThis) self.address = true;
        f.args.reserve(args.size() + 1);
        f.args.push_back(self);
        for (auto& a : args) f.args.push_back(a);
    }
    // Materialise argument slots in the frame arena so ldarga/starg and
    // byref marshalling have guest addresses that live as long as the frame.
    for (size_t ai = 0; ai < f.args.size(); ai++) {
        Value& a = f.args[ai];
        if (valueThis && ai == 0) {
            const u64 slot = frameAlloc(f, 8, 8);
            if (!slot) {
                fault("managed frame arena exhausted while passing this pointer");
                return false;
            }
            writeGuest<u64>(slot, a.bits);
            a.bits = slot;
            continue;
        }
        const u32 size = (a.type && a.type->isValueType && !a.type->isPrimitive)
                             ? (a.type->size ? a.type->size : 8)
                             : 8;
        const u64 slot = frameAlloc(f, size ? size : 8, 8);
        if (!slot) {
            fault("managed frame arena exhausted while passing arguments to " +
                  method->displayName());
            return false;
        }
        if (a.type && a.type->isValueType && !a.type->isPrimitive) {
            if (a.bits) {
                std::vector<u8> tmp(a.type->size ? a.type->size : 8);
                if (readGuest(a.bits, tmp.data(), tmp.size())) writeGuest(slot, tmp.data(), tmp.size());
            }
        } else {
            writeGuest<u64>(slot, a.bits);
        }
        a.bits = slot;
    }
    f.locals.resize(method->localSigTypes.size());
    const u64 localsBase = f.arenaTop;
    const bool initLocals = methodInitLocals(method);
    for (size_t i = 0; i < method->localSigTypes.size(); i++) {
        ClrType* t = nullptr;
        TypeContext ctx;
        ctx.owner = method->owner;
        ctx.typeArgs = method->typeArgs;
        ctx.methodArgs = method->methodArgs;
        t = resolveType(method->assembly, method->localSigTypes[i], ctx);
        f.locals[i].type = t;
        const u32 size = (t && t->isValueType && !t->isPrimitive)
                             ? (t->size ? t->size : 8)
                             : 8;
        const u64 slot = frameAlloc(f, size, 8);
        if (!slot) {
            fault("managed frame arena exhausted while allocating locals of " +
                  method->displayName());
            return false;
        }
        f.locals[i].bits = slot;
    }
    if (initLocals && f.arenaTop > localsBase) {
        // The frame arena is reused after popFrame rewinds it, so a local read
        // before its first store would otherwise see the previous frame.
        if (!machine_.memory().zero(localsBase, f.arenaTop - localsBase)) {
            fault("cannot zero locals of " + method->displayName());
            return false;
        }
    }
    frames_.push_back(std::move(f));
    if (frames_.size() <= 64) {
        logManagedCall(method, thisValue ? thisValue->bits : 0, args);
    }
    return true;
}

void Runtime::popFrame(Value* retOut)
{
    if (frames_.empty()) return;
    Frame& f = frames_.back();
    Value ret;
    if (retOut) ret = *retOut;
    if (f.unwind == Frame::Unwind::Search && pendingException_ == 0) pendingException_ = f.unwindException;
    if (f.method && f.method->isCctor) {
        ClrType* owner = f.method->owner;
        if (owner) {
            owner->cctorRunning = false;
            owner->cctorState = true;
        }
    }
    frameTop_ = f.arenaBase;
    frames_.pop_back();
    if (retOut && !frames_.empty()) {
        if (ret.type) frames_.back().stack.push_back(ret);
    }
}

} // namespace emu::clr
