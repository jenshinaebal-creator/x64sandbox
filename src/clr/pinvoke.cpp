#include "clr/runtime.h"

#include "clr/text.h"
#include "runtime/machine.h"

#include <cstring>

namespace emu::clr {

bool Runtime::invokePInvoke(MethodDesc* method, const std::vector<Value>& args, Value& ret)
{
    if (!method || !method->isPinvoke) {
        fault("invokePInvoke on a non-P/Invoke method");
        return false;
    }
    if (method->importModule.empty() || method->importName.empty()) {
        fault("P/Invoke metadata missing for " + method->displayName());
        return false;
    }
    const u16 charset = method->mappingFlags & PINVOKE_CHARSET_MASK;
    const bool wide = charset == PINVOKE_CHARSET_UNICODE;
    std::vector<u64> argv(16, 0);
    if (args.size() > 16) {
        fault("P/Invoke with more than 16 arguments: " + method->displayName());
        return false;
    }
    std::vector<std::vector<u8>> keepAlive;
    auto allocRaw = [&](u64 size) -> u64 {
        u64 addr = 0;
        std::string err;
        if (!allocHeap(size, 8, addr, err)) {
            fault("P/Invoke marshalling allocation failed: " + err);
            return 0;
        }
        return addr;
    };
    auto stringBuffer = [&](const std::u16string& s) -> u64 {
        if (wide) {
            const u64 bytes = ((u64)s.size() + 1) * 2;
            const u64 addr = allocRaw(bytes);
            if (!addr) return 0;
            std::vector<u8> tmp((size_t)bytes, 0);
            for (size_t i = 0; i < s.size(); i++) {
                tmp[i * 2] = (u8)(s[i] & 0xFF);
                tmp[i * 2 + 1] = (u8)(s[i] >> 8);
            }
            writeGuest(addr, tmp.data(), tmp.size());
            return addr;
        }
        const std::string utf8 = utf16ToUtf8(s);
        const u64 addr = allocRaw(utf8.size() + 1);
        if (!addr) return 0;
        writeGuest(addr, utf8.data(), utf8.size() + 1);
        return addr;
    };

    for (size_t i = 0; i < args.size(); i++) {
        const Value& v = args[i];
        ClrType* t = i < method->sig.params.size() ? method->sig.params[i].resolvedType : nullptr;
        if (!t && v.type) t = v.type;
        if (!t) {
            argv[i] = v.bits;
            continue;
        }
        if (t->kind == TypeKind::ByRef) {
            if (v.address && v.bits) {
                argv[i] = v.bits;
            } else {
                ClrType* inner = t->element;
                u32 size = inner && inner->isValueType ? valueSize(inner) : 8;
                const u64 tmp = allocRaw(size);
                if (!tmp) return false;
                writeMemoryValue(frames_.back(), inner ? inner : objectType_, tmp, v);
                argv[i] = tmp;
            }
            continue;
        }
        if (t->kind == TypeKind::String) {
            const u64 buf = stringBuffer(readString(v.bits));
            if (!buf) return false;
            argv[i] = buf;
            continue;
        }
        if (t->kind == TypeKind::Array) {
            ClrType* elem = t->element;
            if (!v.bits) { argv[i] = 0; continue; }
            u64 data = v.bits + 24;
            u64 len = 0;
            readGuest<u64>(v.bits + 16, len);
            if (elem && elem->kind == TypeKind::String) {
                const u64 ptrs = allocRaw((len + 1) * 8);
                if (!ptrs) return false;
                for (u64 k = 0; k < len; k++) {
                    u64 sref = 0;
                    readGuest<u64>(data + k * 8, sref);
                    const u64 buf = stringBuffer(readString(sref));
                    if (!buf) return false;
                    writeGuest<u64>(ptrs + k * 8, buf);
                }
                writeGuest<u64>(ptrs + len * 8, 0);
                argv[i] = ptrs;
            } else if (elem && (elem->kind == TypeKind::U1 || elem->kind == TypeKind::I1 ||
                                elem->kind == TypeKind::Char || elem->kind == TypeKind::U2 ||
                                elem->kind == TypeKind::I2 || elem->kind == TypeKind::I4 ||
                                elem->kind == TypeKind::U4 || elem->kind == TypeKind::I8 ||
                                elem->kind == TypeKind::U8 || elem->kind == TypeKind::R4 ||
                                elem->kind == TypeKind::R8)) {
                argv[i] = data;
            } else {
                fault("P/Invoke array marshalling unsupported for " +
                      (elem ? elem->displayName() : std::string("?")) + " in " +
                      method->displayName());
                return false;
            }
            continue;
        }
        if (t->isValueType && t->kind == TypeKind::ValueType) {
            argv[i] = v.bits;
            continue;
        }
        argv[i] = v.bits;
    }
    u64 result = 0;
    if (!machine_.invokeApi(method->importModule, method->importName, argv.data(),
                            (int)args.size(), result)) {
        fault("unsupported P/Invoke " + method->importModule + "!" + method->importName +
              " for managed method " + method->displayName() + " token " +
              hex(method->token));
        return false;
    }
    lastWin32Error_ = machine_.env().lastError();
    ClrType* rt = method->sig.ret.resolvedType;
    if (!rt || method->sig.ret.elem == Elem::Void) {
        ret = Value{};
        return true;
    }
    switch (rt->kind) {
    case TypeKind::Bool:
        ret = Value{(u64)(result ? 1 : 0), rt, false};
        break;
    case TypeKind::I1: ret = Value{(u64)(s64)(s8)result, rt, false}; break;
    case TypeKind::U1: ret = Value{(u64)(u8)result, rt, false}; break;
    case TypeKind::I2: ret = Value{(u64)(s64)(s16)result, rt, false}; break;
    case TypeKind::U2: ret = Value{(u64)(u16)result, rt, false}; break;
    case TypeKind::I4: ret = Value{(u64)(s64)(s32)result, rt, false}; break;
    case TypeKind::U4: ret = Value{(u64)(u32)result, rt, false}; break;
    default: ret = Value{result, rt, false}; break;
    }
    pushNotice("[pinvoke] " + method->importModule + "!" + method->importName + " -> " +
               hex(result));
    return true;
}

} // namespace emu::clr
