// System.Threading, System.Threading.Tasks, System.Delegate and System.Lazy.
// Guest threads are cooperative and the emulator drives them, so every wait
// primitive here completes immediately instead of blocking. Delegate work
// re-enters the interpreter through Runtime::invokeDelegate; task bodies run
// inline to completion before the call returns.
#include "clr/runtime.h"

#include "clr/text.h"

#include <cstddef>
#include <functional>
#include <map>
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
void retI32(CallContext& c, s32 v) { c.ret = Value{(u64)(s64)v, c.rt.primitiveType(Elem::I4)}; }
void retI64(CallContext& c, s64 v) { c.ret = Value{(u64)v, c.rt.primitiveType(Elem::I8)}; }
void retBool(CallContext& c, bool v)
{
    c.ret = Value{(u64)(v ? 1 : 0), c.rt.primitiveType(Elem::Bool)};
}
void retObj(CallContext& c, u64 obj, ClrType* t) { c.ret = Value{obj, t, false}; }
void retNullObj(CallContext& c) { c.ret = Value{0, c.rt.objectType(), false}; }
void retNullStr(CallContext& c) { c.ret = Value{0, c.rt.stringType(), false}; }
void retStr(CallContext& c, const std::u16string& s)
{
    c.ret = Value{c.rt.allocString(s), c.rt.stringType(), false};
}

// ---- delegate bookkeeping ----------------------------------------------
// A combined delegate carries a synthetic builtin method whose shim replays
// the leaf delegates. invokeDelegate hands a builtin target self == 0, so the
// chain rides on the MethodDesc, not on the delegate object.
std::map<u64, std::vector<u64>> combinedChains;

std::vector<u64> chainOf(u64 deleg)
{
    auto it = combinedChains.find(deleg);
    if (it != combinedChains.end()) return it->second;
    if (!deleg) return {};
    return {deleg};
}

bool sameDelegate(Runtime& rt, u64 a, u64 b)
{
    if (a == b) return true;
    if (!a || !b) return false;
    return rt.delegateTarget(a) == rt.delegateTarget(b) &&
           rt.delegateMethod(a) == rt.delegateMethod(b);
}

u64 makeCombinedDelegate(Runtime& rt, ClrType* type, std::vector<u64> leaves)
{
    if (!type) {
        rt.fault("delegate combine without a delegate type");
        return 0;
    }
    rt.ensureLayout(type);
    if (type->instanceSize < 16) {
        rt.fault("delegate type " + type->displayName() + " has no target/method slots");
        return 0;
    }
    // One synthetic method per combined delegate; the cache it lands in is
    // bounded by the combine cap.
    static u64 chainSerial = 0;
    if (chainSerial >= 65536) {
        rt.fault("delegate combine limit reached (65536 chains)");
        return 0;
    }
    const u64 obj = rt.allocObject(type);
    if (!obj) return 0;
    MethodDesc* chain =
        rt.makeBuiltinMethod(type, "InvokeChain#" + std::to_string(++chainSerial), MethodSig{});
    if (!chain) {
        rt.fault("cannot build delegate invocation chain");
        return 0;
    }
    chain->shim = [leaves](CallContext& c) -> bool {
        Value last;
        for (u64 leaf : leaves) {
            if (!leaf) continue;
            Value out;
            if (!c.rt.invokeDelegate(leaf, c.args, out)) return false;
            last = out;
        }
        c.ret = last;
        return true;
    };
    rt.writeGuest<u64>(obj + 8, 0);
    rt.writeGuest<u64>(obj + 16, rt.methodHandle(chain));
    combinedChains[obj] = std::move(leaves);
    return obj;
}

// A delegate that cannot be reached through invokeDelegate is a structural
// fault, never a silent null.
bool invokeOrFault(CallContext& c, u64 deleg, std::vector<Value> args, Value& out)
{
    if (!deleg) {
        c.rt.fault("delegate invocation on a null delegate");
        return false;
    }
    return c.rt.invokeDelegate(deleg, std::move(args), out);
}

// Struct results produced inside a shim point at the producing frame arena,
// which dies with the frame. Copy them to the heap so a stored Task result
// stays readable after the delegate returns.
Value stableResult(Runtime& rt, const Value& v)
{
    if (!v.type || !v.type->isValueType || v.type->isPrimitive || !v.bits) return v;
    const u32 size = v.type->size ? v.type->size : 8;
    u64 copy = 0;
    std::string err;
    if (!rt.allocHeap(size, 8, copy, err)) return v;
    std::vector<u8> tmp(size, 0);
    if (!rt.readGuest(v.bits, tmp.data(), size)) return v;
    rt.writeGuest(copy, tmp.data(), size);
    Value out = v;
    out.bits = copy;
    return out;
}

// ---- host-side state ----------------------------------------------------
std::map<u64, std::string> threadNames;
std::map<u64, Value> taskResults;
std::map<u64, u64> taskActions;
std::map<u64, u64> lazyFactories;
std::map<u64, Value> lazyValues;
std::map<u64, bool> lazyCreated;

enum class SlotKind { I32, I64, Ref };

// Interlocked overloads share a shim key across widths, so the width comes
// from the declared ref parameter rather than the arity.
SlotKind slotKind(CallContext& c, size_t i)
{
    if (!c.method || i >= c.method->sig.params.size()) return SlotKind::I32;
    const SigType& s = c.method->sig.params[i];
    const SigType* t = &s;
    if (t->elem == Elem::ByRef && !t->args.empty()) t = &t->args[0];
    if (t->resolvedType && !t->resolvedType->isValueType) return SlotKind::Ref;
    switch (t->elem) {
    case Elem::Class: case Elem::Object: case Elem::String:
    case Elem::SzArray: case Elem::Array:
        return SlotKind::Ref;
    case Elem::I8: case Elem::U8: case Elem::I: case Elem::U:
        return SlotKind::I64;
    default:
        return SlotKind::I32;
    }
}

void returnSlotValue(CallContext& c, SlotKind kind, u64 raw)
{
    switch (kind) {
    case SlotKind::Ref: retObj(c, raw, c.rt.objectType()); break;
    case SlotKind::I64: retI64(c, (s64)raw); break;
    default: retI32(c, (s32)raw); break;
    }
}

} // namespace

void installThreadingShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add)
{
    // ---- System.Delegate / System.MulticastDelegate ---------------------
    // Registered on both bases: a builtin delegate type resolves Invoke through
    // its base chain, and the interpreter intercepts the common callvirt path
    // before any shim runs.
    const std::function<bool(CallContext&)> invoke = [](CallContext& c) {
        Value out;
        if (!invokeOrFault(c, c.self, c.args, out)) return false;
        c.ret = out;
        return true;
    };
    for (int arity = 0; arity <= 4; arity++) {
        const std::string suffix = "/" + std::to_string(arity);
        add("System.Delegate::Invoke" + suffix, invoke);
        add("System.MulticastDelegate::Invoke" + suffix, invoke);
    }

    const std::function<bool(CallContext&)> dynamicInvoke = [](CallContext& c) {
        if (!c.self) {
            c.rt.fault("DynamicInvoke on a null delegate");
            return false;
        }
        const u64 handle = c.rt.delegateMethod(c.self);
        MethodDesc* target = c.rt.methodFromHandle(handle);
        // A combined delegate points at a synthetic chain method with no
        // signature; the first leaf carries the real parameter list.
        if (target && target->name.rfind("InvokeChain#", 0) == 0) {
            for (u64 leaf : chainOf(c.self)) {
                if (!leaf) continue;
                MethodDesc* impl = c.rt.methodFromHandle(c.rt.delegateMethod(leaf));
                if (impl) {
                    target = impl;
                    break;
                }
            }
        }
        if (!target) {
            ClrType* owner = c.self ? c.rt.runtimeTypeOf(c.self) : nullptr;
            c.rt.fault("DynamicInvoke: delegate target method handle is invalid: handle " +
                       std::to_string(handle) + " on " +
                       (owner ? owner->displayName() : std::string("<null delegate>")));
            return false;
        }
        u64 arr = argU64(c, 0);
        std::vector<Value> args;
        const size_t want = target->sig.params.size();
        if (arr) {
            u64 len = 0;
            u32 elemSize = 0;
            if (!c.rt.readGuest<u64>(arr + 16, len) || !c.rt.readGuest<u32>(arr + 12, elemSize) ||
                elemSize != 8 || len > 0x10000) {
                c.rt.fault("DynamicInvoke: argument list is not an object[]");
                return false;
            }
            if (len != want) {
                c.rt.throwManaged("System.ArgumentException",
                                  "DynamicInvoke argument count " + std::to_string(len) +
                                      " does not match parameter count " +
                                      std::to_string(want));
                return true;
            }
            for (size_t i = 0; i < want; i++) {
                u64 raw = 0;
                if (!c.rt.readGuest<u64>(arr + 24 + i * 8, raw)) {
                    c.rt.fault("DynamicInvoke: cannot read argument " + std::to_string(i));
                    return false;
                }
                ClrType* type = target->sig.params[i].resolvedType;
                if (type && type->isValueType) {
                    // object[] carries the boxed payload behind the header.
                    Value v;
                    v.type = type;
                    v.bits = raw ? raw + 8 : 0;
                    v.address = true;
                    args.push_back(v);
                } else {
                    Value v;
                    v.bits = raw;
                    v.type = type ? type : c.rt.objectType();
                    args.push_back(v);
                }
            }
        } else if (want != 0) {
            c.rt.throwManaged("System.ArgumentException",
                              "DynamicInvoke requires an argument list");
            return true;
        }
        Value out;
        if (!invokeOrFault(c, c.self, std::move(args), out)) return false;
        c.ret = out;
        return true;
    };
    add("System.Delegate::DynamicInvoke/1", dynamicInvoke);
    add("System.MulticastDelegate::DynamicInvoke/1", dynamicInvoke);

    const std::function<bool(CallContext&)> getTarget = [](CallContext& c) {
        if (!c.self) {
            retNullObj(c);
            return true;
        }
        const u64 target = c.rt.delegateTarget(c.self);
        retObj(c, target, target ? c.rt.runtimeTypeOf(target) : c.rt.objectType());
        return true;
    };
    const std::function<bool(CallContext&)> getMethod = [](CallContext& c) {
        const u64 handle = c.self ? c.rt.delegateMethod(c.self) : 0;
        MethodDesc* m = c.self ? c.rt.methodFromHandle(handle) : nullptr;
        if (!m) {
            ClrType* owner = c.self ? c.rt.runtimeTypeOf(c.self) : nullptr;
            c.rt.fault("delegate has no target method: handle " + std::to_string(handle) +
                       " on " + (owner ? owner->displayName() : std::string("<null delegate>")));
            return false;
        }
        retObj(c, c.rt.makeMethodObject(m), c.rt.ensureBuiltinType("System.Reflection.MethodInfo"));
        return true;
    };
    add("System.Delegate::get_Target/0", getTarget);
    add("System.MulticastDelegate::get_Target/0", getTarget);
    add("System.Delegate::get_Method/0", getMethod);
    add("System.MulticastDelegate::get_Method/0", getMethod);

    const std::function<bool(CallContext&)> equality = [](CallContext& c) {
        retBool(c, sameDelegate(c.rt, argU64(c, 0), argU64(c, 1)));
        return true;
    };
    const std::function<bool(CallContext&)> inequality = [](CallContext& c) {
        retBool(c, !sameDelegate(c.rt, argU64(c, 0), argU64(c, 1)));
        return true;
    };
    add("System.Delegate::op_Equality/2", equality);
    add("System.MulticastDelegate::op_Equality/2", equality);
    add("System.Delegate::op_Inequality/2", inequality);
    add("System.MulticastDelegate::op_Inequality/2", inequality);

    const std::function<bool(CallContext&)> combine = [](CallContext& c) {
        const u64 a = argU64(c, 0);
        const u64 b = argU64(c, 1);
        ClrType* type = a ? c.rt.runtimeTypeOf(a) : (b ? c.rt.runtimeTypeOf(b) : nullptr);
        if (!a) {
            retObj(c, b, b ? c.rt.runtimeTypeOf(b) : type);
            return true;
        }
        if (!b) {
            retObj(c, a, type);
            return true;
        }
        std::vector<u64> leaves = chainOf(a);
        std::vector<u64> right = chainOf(b);
        if (leaves.size() + right.size() > 1024) {
            c.rt.fault("delegate combine chain exceeds 1024 entries");
            return false;
        }
        leaves.insert(leaves.end(), right.begin(), right.end());
        const u64 obj = makeCombinedDelegate(c.rt, type, std::move(leaves));
        if (!obj) return false;
        retObj(c, obj, type);
        return true;
    };
    add("System.Delegate::Combine/2", combine);
    add("System.MulticastDelegate::Combine/2", combine);

    const std::function<bool(CallContext&)> remove = [](CallContext& c) {
        const u64 a = argU64(c, 0);
        const u64 b = argU64(c, 1);
        if (!a || !b) {
            retObj(c, a, a ? c.rt.runtimeTypeOf(a) : nullptr);
            return true;
        }
        std::vector<u64> leaves = chainOf(a);
        for (size_t i = leaves.size(); i-- > 0;) {
            if (sameDelegate(c.rt, leaves[i], b)) {
                leaves.erase(leaves.begin() + (ptrdiff_t)i);
                break;
            }
        }
        if (leaves.empty()) {
            retNullObj(c);
            return true;
        }
        if (leaves.size() == 1) {
            retObj(c, leaves[0], c.rt.runtimeTypeOf(leaves[0]));
            return true;
        }
        ClrType* type = c.rt.runtimeTypeOf(a);
        const u64 obj = makeCombinedDelegate(c.rt, type, std::move(leaves));
        if (!obj) return false;
        retObj(c, obj, type);
        return true;
    };
    add("System.Delegate::Remove/2", remove);
    add("System.MulticastDelegate::Remove/2", remove);

    // ---- System.Threading.Interlocked -----------------------------------
    // Increment/Decrement/Add already live in the base table with int widths.
    add("System.Threading.Interlocked::Exchange/2", [](CallContext& c) {
        const u64 addr = argU64(c, 0);
        const SlotKind kind = slotKind(c, 0);
        if (kind == SlotKind::Ref) {
            u64 old = 0;
            c.rt.readGuest<u64>(addr, old);
            c.rt.writeGuest<u64>(addr, argU64(c, 1));
            retObj(c, old, c.rt.objectType());
        } else if (kind == SlotKind::I64) {
            s64 old = 0;
            c.rt.readGuest<s64>(addr, old);
            c.rt.writeGuest<s64>(addr, (s64)argU64(c, 1));
            retI64(c, old);
        } else {
            s32 old = 0;
            c.rt.readGuest<s32>(addr, old);
            c.rt.writeGuest<s32>(addr, argS32(c, 1));
            retI32(c, old);
        }
        return true;
    });
    add("System.Threading.Interlocked::CompareExchange/3", [](CallContext& c) {
        const u64 addr = argU64(c, 0);
        const SlotKind kind = slotKind(c, 0);
        if (kind == SlotKind::Ref) {
            u64 old = 0;
            c.rt.readGuest<u64>(addr, old);
            if (old == argU64(c, 2)) c.rt.writeGuest<u64>(addr, argU64(c, 1));
            retObj(c, old, c.rt.objectType());
        } else if (kind == SlotKind::I64) {
            s64 old = 0;
            c.rt.readGuest<s64>(addr, old);
            if (old == (s64)argU64(c, 2)) c.rt.writeGuest<s64>(addr, (s64)argU64(c, 1));
            retI64(c, old);
        } else {
            s32 old = 0;
            c.rt.readGuest<s32>(addr, old);
            if (old == argS32(c, 2)) c.rt.writeGuest<s32>(addr, argS32(c, 1));
            retI32(c, old);
        }
        return true;
    });
    add("System.Threading.Interlocked::Read/1", [](CallContext& c) {
        const u64 addr = argU64(c, 0);
        const SlotKind kind = slotKind(c, 0);
        if (kind == SlotKind::Ref) {
            u64 raw = 0;
            c.rt.readGuest<u64>(addr, raw);
            returnSlotValue(c, kind, raw);
        } else if (kind == SlotKind::I64) {
            s64 raw = 0;
            c.rt.readGuest<s64>(addr, raw);
            returnSlotValue(c, kind, (u64)raw);
        } else {
            s32 raw = 0;
            c.rt.readGuest<s32>(addr, raw);
            returnSlotValue(c, kind, (u64)(s64)raw);
        }
        return true;
    });

    // ---- System.Threading.Monitor ---------------------------------------
    // A single guest thread cannot contend, so every monitor call succeeds
    // without blocking and Wait behaves like a fast pulse/wait round trip.
    add("System.Threading.Monitor::Enter/2", [](CallContext& c) {
        if (c.args.size() > 1 && argU64(c, 1)) c.rt.writeGuest<u8>(argU64(c, 1), 1);
        retVoid(c);
        return true;
    });
    add("System.Threading.Monitor::TryEnter/2", [](CallContext& c) { retBool(c, true); return true; });
    add("System.Threading.Monitor::TryEnter/3", [](CallContext& c) {
        if (c.args.size() > 2 && argU64(c, 2)) c.rt.writeGuest<u8>(argU64(c, 2), 1);
        retBool(c, true);
        return true;
    });
    add("System.Threading.Monitor::Wait/1", [](CallContext& c) { retBool(c, true); return true; });
    add("System.Threading.Monitor::Wait/2", [](CallContext& c) { retBool(c, true); return true; });
    add("System.Threading.Monitor::Wait/3", [](CallContext& c) { retBool(c, true); return true; });
    add("System.Threading.Monitor::Pulse/1", [](CallContext& c) { retVoid(c); return true; });
    add("System.Threading.Monitor::PulseAll/1", [](CallContext& c) { retVoid(c); return true; });

    // ---- System.Threading.Thread ----------------------------------------
    add("System.Threading.Thread::get_Name/0", [](CallContext& c) {
        auto it = threadNames.find(c.self);
        if (it == threadNames.end()) {
            retNullStr(c);
            return true;
        }
        retStr(c, utf8ToUtf16(it->second));
        return true;
    });
    add("System.Threading.Thread::set_Name/1", [](CallContext& c) {
        threadNames[c.self] = argUtf8(c, 0);
        retVoid(c);
        return true;
    });
    // One guest thread model: background/foreground only gates process exit,
    // which the emulator decides from the main thread, so the flag is inert.
    add("System.Threading.Thread::get_IsBackground/0", [](CallContext& c) {
        retBool(c, false);
        return true;
    });
    add("System.Threading.Thread::set_IsBackground/1", [](CallContext& c) {
        retVoid(c);
        return true;
    });

    // ---- System.Threading.ThreadPool ------------------------------------
    // Work items run inline on the current guest thread and finish before the
    // queue call returns; there is no pool thread to hand them to.
    const std::function<bool(CallContext&)> queueItem = [](CallContext& c) {
        const u64 deleg = argU64(c, 0);
        std::vector<Value> args;
        if (c.args.size() > 1) {
            MethodDesc* target =
                deleg ? c.rt.methodFromHandle(c.rt.delegateMethod(deleg)) : nullptr;
            const size_t want = target ? target->sig.params.size() : 0;
            if (want >= 1) args.push_back(argAt(c, 1));
        }
        Value out;
        if (!invokeOrFault(c, deleg, std::move(args), out)) return false;
        retBool(c, true);
        return true;
    };
    add("System.Threading.ThreadPool::QueueUserWorkItem/1", queueItem);
    add("System.Threading.ThreadPool::QueueUserWorkItem/2", queueItem);

    // ---- System.Threading events ----------------------------------------
    // A single guest thread cannot be parked, so Set/Reset/Dispose are no-ops
    // and WaitOne reports the handle as signalled instead of blocking.
    const std::function<bool(CallContext&)> noop = [](CallContext& c) {
        retVoid(c);
        return true;
    };
    const std::function<bool(CallContext&)> waitOne = [](CallContext& c) {
        retBool(c, true);
        return true;
    };
    for (const char* type : {"System.Threading.ManualResetEvent", "System.Threading.AutoResetEvent"}) {
        const std::string base = std::string(type) + "::";
        add(base + ".ctor/1", noop);
        add(base + ".ctor/2", noop);
        add(base + "Set/0", noop);
        add(base + "Reset/0", noop);
        add(base + "WaitOne/0", waitOne);
        add(base + "WaitOne/1", waitOne);
        add(base + "Dispose/0", noop);
    }
    const std::string ewh = "System.Threading.EventWaitHandle::";
    add(ewh + ".ctor/2", noop);
    add(ewh + ".ctor/3", noop);
    add(ewh + ".ctor/4", noop);
    add(ewh + "Set/0", noop);
    add(ewh + "Reset/0", noop);
    add(ewh + "WaitOne/0", waitOne);
    add(ewh + "WaitOne/1", waitOne);
    add(ewh + "Dispose/0", noop);

    // ---- System.Threading.Tasks.Task ------------------------------------
    // Every task completes synchronously: the body runs to completion inside
    // Run/Start/ContinueWith, so IsCompleted is always true.
    add("System.Threading.Tasks.Task::Run/1", [](CallContext& c) {
        ClrType* taskType = c.method ? c.method->sig.ret.resolvedType : nullptr;
        const std::string name = taskType ? taskType->fullName() : std::string();
        if (name.rfind("System.Threading.Tasks.Task", 0) != 0)
            taskType = c.rt.ensureBuiltinType("System.Threading.Tasks.Task");
        const u64 deleg = argU64(c, 0);
        Value out;
        if (!invokeOrFault(c, deleg, {}, out)) return false;
        const u64 obj = c.rt.allocObject(taskType);
        if (!obj) return false;
        taskResults[obj] = stableResult(c.rt, out);
        retObj(c, obj, taskType);
        return true;
    });
    add("System.Threading.Tasks.Task::.ctor/1", [](CallContext& c) {
        taskActions[c.self] = argU64(c, 0);
        retVoid(c);
        return true;
    });
    add("System.Threading.Tasks.Task::Start/0", [](CallContext& c) {
        auto it = taskActions.find(c.self);
        if (it == taskActions.end()) {
            retVoid(c);
            return true;
        }
        const u64 deleg = it->second;
        taskActions.erase(it);
        Value out;
        if (!invokeOrFault(c, deleg, {}, out)) return false;
        taskResults[c.self] = stableResult(c.rt, out);
        retVoid(c);
        return true;
    });
    add("System.Threading.Tasks.Task::get_IsCompleted/0", [](CallContext& c) {
        retBool(c, true);
        return true;
    });
    add("System.Threading.Tasks.Task::get_CompletedTask/0", [](CallContext& c) {
        static u64 completed = 0;
        ClrType* taskType = c.rt.ensureBuiltinType("System.Threading.Tasks.Task");
        if (!completed) completed = c.rt.allocObject(taskType);
        if (!completed) return false;
        retObj(c, completed, taskType);
        return true;
    });
    add("System.Threading.Tasks.Task::Wait/0", [](CallContext& c) { retVoid(c); return true; });
    add("System.Threading.Tasks.Task::Wait/1", [](CallContext& c) { retBool(c, true); return true; });
    add("System.Threading.Tasks.Task::ContinueWith/1", [](CallContext& c) {
        const u64 deleg = argU64(c, 0);
        Value out;
        if (!invokeOrFault(c, deleg, {Value{c.self, c.rt.objectType(), false}}, out)) return false;
        ClrType* taskType = c.rt.ensureBuiltinType("System.Threading.Tasks.Task");
        const u64 obj = c.rt.allocObject(taskType);
        if (!obj) return false;
        taskResults[obj] = stableResult(c.rt, out);
        retObj(c, obj, taskType);
        return true;
    });

    const std::string taskOfOne = "System.Threading.Tasks.Task`1::";
    add(taskOfOne + "get_Result/0", [](CallContext& c) {
        auto it = taskResults.find(c.self);
        c.ret = it == taskResults.end() ? Value{} : it->second;
        return true;
    });
    add(taskOfOne + "get_IsCompleted/0", [](CallContext& c) { retBool(c, true); return true; });
    add(taskOfOne + "Wait/0", [](CallContext& c) { retVoid(c); return true; });
    add(taskOfOne + "Wait/1", [](CallContext& c) { retBool(c, true); return true; });
    add(taskOfOne + "Start/0", [](CallContext& c) {
        auto it = taskActions.find(c.self);
        if (it == taskActions.end()) {
            retVoid(c);
            return true;
        }
        const u64 deleg = it->second;
        taskActions.erase(it);
        Value out;
        if (!invokeOrFault(c, deleg, {}, out)) return false;
        taskResults[c.self] = stableResult(c.rt, out);
        retVoid(c);
        return true;
    });
    add(taskOfOne + "ContinueWith/1", [](CallContext& c) {
        const u64 deleg = argU64(c, 0);
        Value out;
        if (!invokeOrFault(c, deleg, {Value{c.self, c.rt.objectType(), false}}, out)) return false;
        ClrType* taskType = c.rt.ensureBuiltinType("System.Threading.Tasks.Task");
        const u64 obj = c.rt.allocObject(taskType);
        if (!obj) return false;
        taskResults[obj] = stableResult(c.rt, out);
        retObj(c, obj, taskType);
        return true;
    });

    // ---- System.Lazy<T> --------------------------------------------------
    const std::string lazy = "System.Lazy`1::";
    add(lazy + ".ctor/1", [](CallContext& c) {
        lazyFactories[c.self] = argU64(c, 0);
        retVoid(c);
        return true;
    });
    add(lazy + ".ctor/2", [](CallContext& c) {
        lazyFactories[c.self] = argU64(c, 0);
        retVoid(c);
        return true;
    });
    add(lazy + "get_IsValueCreated/0", [](CallContext& c) {
        auto it = lazyCreated.find(c.self);
        retBool(c, it != lazyCreated.end() && it->second);
        return true;
    });
    add(lazy + "get_Value/0", [](CallContext& c) {
        auto created = lazyCreated.find(c.self);
        if (created != lazyCreated.end() && created->second) {
            auto cached = lazyValues.find(c.self);
            c.ret = cached == lazyValues.end() ? Value{} : cached->second;
            return true;
        }
        auto factory = lazyFactories.find(c.self);
        if (factory == lazyFactories.end() || !factory->second) {
            c.rt.fault("Lazy<T>.Value read before a factory was supplied");
            return false;
        }
        Value out;
        if (!invokeOrFault(c, factory->second, {}, out)) return false;
        lazyCreated[c.self] = true;
        lazyValues[c.self] = stableResult(c.rt, out);
        c.ret = lazyValues[c.self];
        return true;
    });
}

} // namespace emu::clr
