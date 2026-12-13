#include "clr/runtime.h"

#include "clr/report.h"
#include "clr/text.h"
#include "runtime/machine.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <sstream>

namespace emu::clr {

namespace {
std::string fmtPrimitive(const Value& v)
{
    if (!v.type) return hex(v.bits);
    switch (v.type->kind) {
    case TypeKind::Bool: return v.bits ? "true" : "false";
    case TypeKind::Char: {
        char16_t c = (char16_t)v.bits;
        std::u16string s(1, c);
        return "'" + utf16ToUtf8(s) + "'";
    }
    case TypeKind::I1: return std::to_string((s32)(s8)v.bits);
    case TypeKind::U1: return std::to_string((u32)(u8)v.bits);
    case TypeKind::I2: return std::to_string((s32)(s16)v.bits);
    case TypeKind::U2: return std::to_string((u32)(u16)v.bits);
    case TypeKind::I4: return std::to_string((s32)v.bits);
    case TypeKind::U4: return std::to_string((u32)v.bits);
    case TypeKind::I8: return std::to_string((s64)v.bits);
    case TypeKind::U8: return std::to_string(v.bits);
    case TypeKind::R4: {
        float f = 0;
        u32 bits = (u32)v.bits;
        std::memcpy(&f, &bits, 4);
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%g", (double)f);
        return buf;
    }
    case TypeKind::R8: {
        double d = 0;
        std::memcpy(&d, &v.bits, 8);
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%g", d);
        return buf;
    }
    case TypeKind::IntPtr: case TypeKind::UIntPtr: case TypeKind::Pointer:
        return hex(v.bits);
    default: return hex(v.bits);
    }
}
}

void Runtime::pushNotice(const std::string& s)
{
    if (draining_) return;
    if (notices_.size() >= 20000) {
        noticesDropped_++;
        return;
    }
    notices_.push_back(s);
}

void Runtime::notice(const std::string& text)
{
    pushNotice(text);
}

std::vector<std::string> Runtime::takeNotices()
{
    std::vector<std::string> out;
    out.swap(notices_);
    if (noticesDropped_) {
        out.push_back("clr: " + std::to_string(noticesDropped_) +
                      " managed notices dropped (bounded console queue)");
        noticesDropped_ = 0;
    }
    return out;
}

void Runtime::logApiRecord(const std::string& name, const std::string& args,
                           const std::string& result, u64 resultValue)
{
    machine_.logApi("clr", name, args, result, resultValue, false);
}

std::string Runtime::valueText(const Value& v) const
{
    if (v.address) return "<addr " + hex(v.bits) + ">";
    if (v.bits == 0 && v.type && !v.type->isValueType) return "null";
    if (!v.type) return hex(v.bits);
    if (v.boxed && v.type->isValueType) {
        if (v.type->isPrimitive) {
            u64 bits = 0;
            readGuest(v.bits + 8, &bits, v.type->size ? v.type->size : 8);
            Value raw{bits, v.type, false};
            if (v.type->kind == TypeKind::Bool) return raw.bits ? "True" : "False";
            return fmtPrimitive(raw);
        }
        if (v.type->builtinKind == Builtin::DateTime) {
            u64 ticks = 0;
            readGuest(v.bits + 8, &ticks, 8);
            return "DateTime(" + std::to_string(ticks) + ")";
        }
        if (v.type->builtinKind == Builtin::Guid) return "Guid";
        return v.type->displayName() + " boxed";
    }
    if (v.type->kind == TypeKind::String) {
        const std::u16string s = readString(v.bits);
        return "\"" + sanitizeForLog(utf16ToUtf8(s), 120) + "\"";
    }
    if (v.type->kind == TypeKind::Array) {
        u64 len = 0;
        readGuest<u64>(v.bits + 16, len);
        return (v.type->element ? v.type->element->displayName() : std::string("?")) +
               "[" + std::to_string(len) + "]";
    }
    if (v.type->isPrimitive || v.type->kind == TypeKind::String) return fmtPrimitive(v);
    return v.type->displayName() + " @" + hex(v.bits);
}

void Runtime::logManagedCall(MethodDesc* method, u64 self, const std::vector<Value>& args)
{
    std::string line = "[il] ";
    for (size_t i = 1; i < frames_.size() && i < 12; i++) line += "  ";
    line += method->displayName();
    if (!args.empty()) {
        line += "(";
        for (size_t i = 0; i < args.size() && i < 6; i++) {
            if (i) line += ", ";
            line += valueText(args[i]);
        }
        if (args.size() > 6) line += ", ...";
        line += ")";
    } else if (!method->isStatic) {
        Value selfV{self, method->owner, false};
        line += " [this=" + valueText(selfV) + "]";
    }
    (void)self;
    pushNotice(line);
    if (trace_.size() < 4096) trace_.push_back(line);
    else trace_[(ticks_ / 7) % 4096] = line;
}

void Runtime::logShim(const std::string& name, const std::vector<Value>& args,
                      const std::string& resultText, u64 result)
{
    std::string argText;
    for (size_t i = 0; i < args.size() && i < 8; i++) {
        if (i) argText += ", ";
        argText += valueText(args[i]);
    }
    logApiRecord(name, argText, resultText, result);
    static size_t logged = 0;
    if (logged < 4000) {
        logged++;
        pushNotice("[cli] " + name + "(" + sanitizeForLog(argText, 160) + ") -> " +
                   resultText);
    }
}

// A MemoryStream built on a caller's array must publish its writes there: the
// guest keeps reading the array object, not the shim's private copy. bcl_io owns
// the stream surface; this hop exists so the two views cannot drift.
void Runtime::memoryStreamSync(u64 obj, u64 at, const u8* bytes, u64 n)
{
    auto it = memoryStreams.find(obj);
    if (it == memoryStreams.end()) return;
    const MemoryStreamState& ms = it->second;
    if (!ms.array || !n) return;
    if (at < ms.arrayOffset) return;
    u64 start = at - ms.arrayOffset;
    if (start >= ms.arrayCount) return;
    n = std::min<u64>(n, ms.arrayCount - start);
    writeGuest(ms.array + 24 + start, bytes, (size_t)n);
}

void Runtime::fault(const std::string& message)
{
    if (faulted_) return;
    if (frames_.empty()) {
        fault_ = message;
    } else {
        fault_ = message + "\n  managed stack:\n" + stackTraceText();
    }
    faulted_ = true;
    frames_.clear();
    frameTop_ = frameBase_;
}

std::string Runtime::methodIdentity(const MethodDesc* method) const
{
    if (!method) return "?";
    std::string typeName;
    if (method->owner) {
        typeName = method->owner->fullName();
        // Fabricated external types keep their identity in the type cache key.
        if (typeName.empty()) {
            typeName = method->owner->key;
            const std::string prefix = "builtin:";
            if (typeName.rfind(prefix, 0) == 0) typeName = typeName.substr(prefix.size());
        }
    }
    if (typeName.empty()) return method->name.empty() ? std::string("?") : method->name;
    return typeName + "::" + method->name;
}

mods::ModHost* Runtime::modHost()
{
    mods::ModHost& host = machine_.mods();
    // One pointer compare while Lua is closed; the emulation path stays free.
    if (!host.state()) return nullptr;
    return &host;
}

mods::Value Runtime::toModValue(const Value& v)
{
    mods::Value out;
    const ClrType* t = v.type;
    if (!t) {
        out.kind = mods::Value::UInt;
        out.u = v.bits;
        return out;
    }
    switch (t->kind) {
    case TypeKind::Bool:
        out.kind = mods::Value::Bool;
        out.b = v.bits != 0;
        break;
    case TypeKind::I1: case TypeKind::I2: case TypeKind::I4: case TypeKind::I8:
    case TypeKind::IntPtr:
        out.kind = mods::Value::Int;
        out.i = (long long)v.bits;
        break;
    case TypeKind::R4: {
        float f = 0;
        const u32 bits = (u32)v.bits;
        std::memcpy(&f, &bits, 4);
        out.kind = mods::Value::Double;
        out.d = (double)f;
        break;
    }
    case TypeKind::R8: {
        double d = 0;
        std::memcpy(&d, &v.bits, 8);
        out.kind = mods::Value::Double;
        out.d = d;
        break;
    }
    case TypeKind::String:
        out.kind = mods::Value::Str;
        out.s = v.bits ? utf16ToUtf8(readString(v.bits)) : std::string();
        break;
    default:
        out.kind = mods::Value::UInt;
        out.u = v.bits;
        break;
    }
    return out;
}

Value Runtime::fromModValue(const mods::Value& v)
{
    switch (v.kind) {
    case mods::Value::Nil: return Value{};
    case mods::Value::Bool: return Value{(u64)(v.b ? 1 : 0), primitiveType(Elem::Bool)};
    case mods::Value::Int: return Value{(u64)v.i, primitiveType(Elem::I8)};
    case mods::Value::UInt: return Value{v.u, primitiveType(Elem::U8)};
    case mods::Value::Double: {
        u64 bits = 0;
        std::memcpy(&bits, &v.d, 8);
        return Value{bits, primitiveType(Elem::R8)};
    }
    case mods::Value::Str:
        return Value{allocString(utf8ToUtf16(v.s)), stringType_, false};
    }
    return Value{};
}

bool Runtime::faultUnsupportedBuiltin(MethodDesc* method, const Frame* caller, u32 siteToken,
                                      u32 siteIp)
{
    if (!method) return false;
    std::string text = "unsupported BCL method " + methodIdentity(method) + " token ";
    // Builtin declarations have no MethodDef token of their own; the MemberRef
    // (or MethodSpec/MethodDef) token the resolver started from is the real one.
    u32 declToken = method->declToken ? method->declToken : method->token;
    if (!declToken) declToken = siteToken;
    text += hex(declToken);
    if (!declToken) {
        // Nothing in the metadata named this declaration: log the raw row once so
        // the next report can point at the reader that lost it.
        std::string table = "none";
        if (method->declTable) {
            table = std::to_string(method->declTable);
            if (method->assembly)
                table = method->assembly->md.tableName((Table)method->declTable);
        }
        notice("clr: builtin declaration without token: " + methodIdentity(method) +
               " table=" + table + " rid=" + std::to_string(method->declRid) +
               " key=" + method->key);
    }
    const Frame* site = caller;
    if (!site && !frames_.empty()) site = &frames_.back();
    // Callers inside step() pass the call instruction's own offset; out-of-band
    // callers fall back to the frame's resume offset.
    const u32 siteOffset = caller ? siteIp : (site ? site->ip : 0u);
    text += " (site " + methodIdentity(site ? site->method : nullptr) + " IL_" +
            hex(siteOffset, 4) + ")";
    fault(text);
    return false;
}

std::string Runtime::stackTraceText() const
{
    std::string out;
    size_t n = 0;
    for (size_t i = frames_.size(); i-- > 0 && n < 24; n++) {
        const Frame& f = frames_[i];
        out += "    at " + (f.method ? f.method->displayName() : std::string("?")) +
               " IL_" + hex_pad(f.ip, 4);
        if (f.method && f.method->token) out += " (token " + hex(f.method->token) + ")";
        out += "\n";
    }
    return out;
}

namespace {
// Exception payload slots shared by every BCL exception type: message at +8,
// InnerException at +16. Types narrower than a slot simply have no value there.
constexpr int kExceptionChainDepth = 8;
}

std::string Runtime::exceptionText(u64 obj) const
{
    if (!obj) return "<no exception>";
    std::string text;
    u64 seen[kExceptionChainDepth] = {};
    u64 current = obj;
    for (int depth = 0; current && depth < kExceptionChainDepth; depth++) {
        for (int i = 0; i < depth; i++) {
            if (seen[i] == current) return text;  // a self-referential chain would loop
        }
        seen[depth] = current;
        u64 header = 0;
        if (!readGuest<u64>(current, header)) break;
        ClrType* type = typeFromId((u32)header);
        std::string line = type ? type->displayName() : "unknown exception";
        u64 msg = 0;
        if (readGuest<u64>(current + 8, msg) && msg) {
            line += ": " + sanitizeForLog(utf16ToUtf8(readString(msg)), 300);
        }
        // Prefix every entry of the chain so a nested failure is never mistaken
        // for the outer one. The runtime-only TypeInitializationException wrapper
        // is what makes the outer/inner distinction matter here.
        text += depth ? "\n  InnerException: " + line : line;
        // get_InnerException/0 reads +16 and the slot only exists when the
        // runtime layout reaches it: same rule, one place.
        if (!type || type->instanceSize < 16) break;
        u64 inner = 0;
        if (!readGuest<u64>(current + 16, inner)) break;
        current = inner;
    }
    return text;
}

u64 Runtime::makeException(const std::string& fullTypeName, const std::string& message)
{
    ClrType* type = ensureBuiltinType(fullTypeName);
    if (!type) type = exceptionType_;
    ensureLayout(type);
    const u64 obj = allocObject(type);
    if (!obj) return 0;
    if (type->instanceSize >= 8) {
        const u64 msg = allocString(utf8ToUtf16(message));
        writeGuest<u64>(obj + 8, msg);
    }
    return obj;
}

u64 Runtime::makeTypeInitializationException(ClrType* type, u64 inner)
{
    const std::string name = type ? type->displayName() : std::string("<Module>");
    const u64 obj = makeException("System.TypeInitializationException",
                                  "The type initializer for '" + name + "' threw an exception.");
    if (!obj) return 0;
    ClrType* t = runtimeTypeOf(obj);
    if (t) ensureLayout(t);
    if (t && t->instanceSize >= 16) writeGuest<u64>(obj + 16, inner);
    return obj;
}

void Runtime::installExceptionShims()
{
    // Array-backed MemoryStream: bcl_io keeps the bytes in a private copy, so a
    // stream built over the caller's buffer would leave that buffer stale while
    // the guest reads it directly. Record the array here and publish every write.
    shims["System.IO.MemoryStream::.ctor/2"] = [](CallContext& c) {
        MemoryStreamState st;
        const Value& v = c.args[0];
        u64 len = 0;
        if (v.type && v.type->kind == TypeKind::Array && c.rt.readGuest<u64>(v.bits + 16, len)) {
            st.data.resize((size_t)len);
            if (len) c.rt.readGuest(v.bits + 24, st.data.data(), (size_t)len);
            st.array = v.bits;
            st.arrayCount = len;
        }
        c.rt.memoryStreams[c.self] = std::move(st);
        c.ret = Value{};
        return true;
    };
    shims["System.IO.MemoryStream::.ctor/3"] = [](CallContext& c) {
        MemoryStreamState st;
        const Value& v = c.args[0];
        const s64 index = (s32)(u32)c.args[1].bits;
        const s64 count = (s32)(u32)c.args[2].bits;
        u64 len = 0;
        if (v.type && v.type->kind == TypeKind::Array && c.rt.readGuest<u64>(v.bits + 16, len) &&
            index >= 0 && count >= 0 && (u64)index <= len && (u64)count <= len - (u64)index) {
            st.data.resize((size_t)count);
            if (count) c.rt.readGuest(v.bits + 24 + (u64)index, st.data.data(), (size_t)count);
            st.array = v.bits;
            st.arrayOffset = (u64)index;
            st.arrayCount = (u64)count;
        }
        c.rt.memoryStreams[c.self] = std::move(st);
        c.ret = Value{};
        return true;
    };
    shims["System.IO.MemoryStream::Write/3"] = [](CallContext& c) {
        auto it = c.rt.memoryStreams.find(c.self);
        if (it == c.rt.memoryStreams.end()) { c.ret = Value{}; return true; }
        MemoryStreamState& ms = it->second;
        const u64 src = c.args[0].bits;
        const s64 off = (s32)(u32)c.args[1].bits;
        const s64 count = (s32)(u32)c.args[2].bits;
        u64 slen = 0;
        if (!c.rt.readGuest<u64>(src + 16, slen) || off < 0 || count < 0 ||
            (u64)off > slen || (u64)count > slen - (u64)off) {
            c.rt.throwManaged("System.ArgumentException", "offset and length were out of bounds");
            return true;
        }
        std::vector<u8> bytes((size_t)count);
        if (count) c.rt.readGuest(src + 24 + (u64)off, bytes.data(), (size_t)count);
        if (ms.pos + bytes.size() > ms.data.size()) ms.data.resize(ms.pos + bytes.size());
        std::memcpy(ms.data.data() + ms.pos, bytes.data(), bytes.size());
        c.rt.memoryStreamSync(c.self, ms.pos, bytes.data(), bytes.size());
        ms.pos += bytes.size();
        c.ret = Value{};
        return true;
    };
    shims["System.IO.MemoryStream::WriteByte/1"] = [](CallContext& c) {
        auto it = c.rt.memoryStreams.find(c.self);
        if (it == c.rt.memoryStreams.end()) { c.ret = Value{}; return true; }
        MemoryStreamState& ms = it->second;
        const u8 b = (u8)c.args[0].bits;
        if (ms.pos >= ms.data.size()) ms.data.resize(ms.pos + 1);
        ms.data[ms.pos] = b;
        c.rt.memoryStreamSync(c.self, ms.pos, &b, 1);
        ms.pos++;
        c.ret = Value{};
        return true;
    };
    // System.Exception owns one payload slot (+8, the message); the failed
    // initializer wrapper is laid out with a second (+16, InnerException).
    // Neither belongs to a BCL surface unit: the runtime produces them itself.
    shims["System.Exception::get_InnerException/0"] = [](CallContext& c) {
        u64 inner = 0;
        ClrType* t = c.self ? c.rt.runtimeTypeOf(c.self) : nullptr;
        if (t) c.rt.ensureLayout(t);
        if (t && t->instanceSize >= 16) c.rt.readGuest<u64>(c.self + 16, inner);
        c.ret = Value{inner, c.rt.exceptionType(), false};
        return true;
    };
    // new TypeInitializationException(string, Exception), for a guest that
    // raises the wrapper itself.
    shims["System.Exception::.ctor/2"] = [](CallContext& c) {
        ClrType* t = c.self ? c.rt.runtimeTypeOf(c.self) : nullptr;
        if (t) c.rt.ensureLayout(t);
        if (t && t->instanceSize >= 8) c.rt.writeGuest<u64>(c.self + 8, c.args[0].bits);
        if (t && t->instanceSize >= 16) c.rt.writeGuest<u64>(c.self + 16, c.args[1].bits);
        c.ret = Value{};
        return true;
    };
}

void Runtime::throwManaged(const std::string& fullTypeName, const std::string& message)
{
    const u64 obj = makeException(fullTypeName, message);
    if (!obj) return;
    throwExceptionObject(obj);
}

void Runtime::throwExceptionObject(u64 obj)
{
    pendingException_ = obj;
}

std::string Runtime::managedInfo() const
{
    if (!mainAssembly_) return "no managed assembly";
    std::string entry = "-";
    if (entryMethod) entry = entryMethod->displayName();
    return "CLR " + mainAssembly_->md.version() + " assembly " + mainAssembly_->name +
           " v" + mainAssembly_->version + " entry " + entry + " (" +
           std::to_string(mainAssembly_->md.rowCount(Table::TypeDef)) + " types, " +
           std::to_string(mainAssembly_->md.rowCount(Table::MethodDef)) + " methods)";
}

std::string Runtime::reportText(bool includeIl) const
{
    std::ostringstream o;
    o << managedInfo() << "\n";
    o << "managed heap: " << ((heapCursor_ - heapBase_) / 1024) << " KiB used, "
      << (heapCapacity_ / (1024 * 1024)) << " MiB cap\n";
    o << "instruction ticks: " << ticks_ << "\n";
    if (faulted_) o << "fault: " << fault_ << "\n";
    if (mainAssembly_) {
        o << "\n";
        o << managedReportText(mainAssembly_->md, includeIl);
    }
    return o.str();
}

std::string Runtime::reportJson() const
{
    std::ostringstream o;
    o << "{";
    o << "\"assembly\":\"" << jsonEscape(mainAssembly_ ? mainAssembly_->name : "") << "\",";
    o << "\"version\":\"" << jsonEscape(mainAssembly_ ? mainAssembly_->version : "") << "\",";
    o << "\"entry\":\"" << jsonEscape(entryMethod ? entryMethod->displayName() : "") << "\",";
    o << "\"ticks\":" << ticks_ << ",";
    o << "\"frames\":" << frames_.size() << ",";
    o << "\"heap_kib\":" << ((heapCursor_ - heapBase_) / 1024) << ",";
    o << "\"shims\":" << shims.size() << ",";
    o << "\"faulted\":" << (faulted_ ? "true" : "false") << ",";
    o << "\"fault\":\"" << jsonEscape(fault_) << "\"";
    if (mainAssembly_) {
        o << ",\"metadata\":";
        std::string md = managedReportJson(mainAssembly_->md, false);
        o << md;
    }
    o << "}";
    return o.str();
}

std::string Runtime::stateJson() const
{
    std::ostringstream o;
    o << "{";
    o << "\"assembly\":\"" << jsonEscape(mainAssembly_ ? mainAssembly_->name : "") << "\",";
    o << "\"entry\":\"" << jsonEscape(entryMethod ? entryMethod->displayName() : "") << "\",";
    o << "\"ticks\":" << ticks_ << ",";
    o << "\"frames\":" << frames_.size() << ",";
    o << "\"heap_kib\":" << ((heapCursor_ - heapBase_) / 1024) << ",";
    o << "\"faulted\":" << (faulted_ ? "true" : "false") << ",";
    o << "\"fault\":\"" << jsonEscape(fault_) << "\",";
    o << "\"stack\":[";
    for (size_t i = frames_.size(); i-- > 0;) {
        if (i + 1 < frames_.size()) o << ",";
        o << "{\"method\":\"" << jsonEscape(frames_[i].method ? frames_[i].method->displayName() : "") << "\",";
        o << "\"il\":" << frames_[i].ip << "}";
    }
    o << "],\"trace\":[";
    size_t start = trace_.size() > 16 ? trace_.size() - 16 : 0;
    for (size_t i = start; i < trace_.size(); i++) {
        if (i > start) o << ",";
        o << "\"" << jsonEscape(trace_[i]) << "\"";
    }
    o << "]}";
    return o.str();
}

std::vector<std::string> Runtime::traceSnapshot(size_t max) const
{
    std::vector<std::string> out;
    const size_t start = trace_.size() > max ? trace_.size() - max : 0;
    for (size_t i = start; i < trace_.size(); i++) out.push_back(trace_[i]);
    return out;
}

bool Runtime::invokeManagedSync(MethodDesc* method, u64 self, std::vector<Value> args,
                                Value& out)
{
    if (!method) return false;
    if (faulted_) return false;
    if (method->builtin) {
        if (!method->shim)
            return faultUnsupportedBuiltin(method, nullptr, method->declToken, 0);
        Value selfValue{self, method->owner, false};
        return invokeBuiltin(method, selfValue, args, out);
    }
    if (method->isPinvoke) return invokePInvoke(method, args, out);
    const size_t baseDepth = frames_.size();
    const size_t savedFloor = unwindFloor_;
    const size_t savedSync = syncBase_;
    unwindFloor_ = baseDepth;
    syncBase_ = baseDepth;
    hasLastReturn_ = false;
    Value thisV{self, method->owner, false};
    if (!pushFrame(method, std::move(args), method->isStatic ? nullptr : &thisV)) {
        unwindFloor_ = savedFloor;
        syncBase_ = savedSync;
        return false;
    }
    u64 guard = 0;
    while (frames_.size() > baseDepth && !faulted_ && !finished_) {
        if (pendingException_ != 0) break;
        if (!step()) break;
        if (++guard > 50000000ull) {
            fault("managed call exceeded nested instruction budget: " + method->displayName());
            break;
        }
    }
    while (frames_.size() > baseDepth) popFrame(nullptr);
    unwindFloor_ = savedFloor;
    syncBase_ = savedSync;
    if (faulted_ || pendingException_ != 0) return false;
    if (hasLastReturn_) {
        out = lastReturn_;
        hasLastReturn_ = false;
    } else {
        out = Value{};
    }
    return true;
}

bool Runtime::callMethod(MethodDesc* method, u64 self, std::vector<Value> args, Value& ret,
                         bool sync)
{
    if (sync) return invokeManagedSync(method, self, std::move(args), ret);
    if (!method) return false;
    if (method->builtin) {
        if (!method->shim)
            return faultUnsupportedBuiltin(method, nullptr, method->declToken, 0);
        Value selfValue{self, method->owner, false};
        return invokeBuiltin(method, selfValue, args, ret);
    }
    if (method->isPinvoke) return invokePInvoke(method, args, ret);
    Value thisV{self, method->owner, false};
    return pushFrame(method, std::move(args), method->isStatic ? nullptr : &thisV);
}

} // namespace emu::clr
