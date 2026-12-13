#pragma once

#include "clr/disasm.h"
#include "clr/metadata.h"
#include "clr/signature.h"
#include "common/memory.h"
#include "mods/mod_host.h"

#include <functional>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace emu {
class Machine;
}

namespace emu::clr {

class Runtime;
class ClrType;
struct Assembly;
struct MethodDesc;
struct FieldDesc;
struct Frame;

struct Value {
    u64 bits = 0;                 // primitive value, object address, or value payload address
    ClrType* type = nullptr;
    bool address = false;         // bits is a guest address of a value/field
    bool boxed = false;           // value type stored behind an object header
    bool isNull() const { return bits == 0; }
};

struct TypeContext {
    ClrType* owner = nullptr;
    std::vector<ClrType*> typeArgs;
    std::vector<ClrType*> methodArgs;
};

enum class TypeKind : u8 {
    Void,
    Bool,
    Char,
    I1,
    U1,
    I2,
    U2,
    I4,
    U4,
    I8,
    U8,
    R4,
    R8,
    String,
    Object,
    IntPtr,
    UIntPtr,
    TypedRef,
    ValueType,
    Class,
    Array,
    ByRef,
    Pointer,
    GenericInst,
    GenericParam,
    MethodParam,
    FnPtr,
};

enum class Builtin : u16 {
    None = 0,
    Object,
    String,
    Primitive,
    Array,
    Exception,
    Type,
    RuntimeTypeHandle,
    RuntimeMethodHandle,
    Assembly,
    MemberInfo,
    MethodInfo,
    FieldInfo,
    Delegate,
    StringBuilder,
    FileStream,
    MemoryStream,
    FileInfo,
    DirectoryInfo,
    List,
    Dictionary,
    KeyValuePair,
    ListEnumerator,
    DictionaryEnumerator,
    Mutex,
    Semaphore,
    Thread,
    Process,
    ProcessStartInfo,
    ProcessModule,
    Encoding,
    CultureInfo,
    AppDomain,
    ResolveEventArgs,
    DateTime,
    TimeSpan,
    Guid,
    Random,
    Console,
    Environment,
};

struct ClrType {
    u32 id = 0;
    std::string name;
    std::string ns;
    std::string key;
    TypeKind kind = TypeKind::Class;
    Builtin builtinKind = Builtin::None;
    bool builtin = false;
    bool isValueType = false;
    bool isPrimitive = false;
    bool isEnum = false;
    bool isInterface = false;
    bool isDelegate = false;
    bool isGenericDef = false;
    u32 genericArity = 0;
    u32 flags = 0;
    Assembly* assembly = nullptr;
    u32 typeDefRow = 0;
    ClrType* element = nullptr;
    ClrType* genericDef = nullptr;
    std::vector<ClrType*> args;       // generic instance arguments
    u32 genericParam = 0;
    bool methodGenericParam = false;
    ClrType* base = nullptr;
    std::vector<ClrType*> interfaces;
    std::vector<FieldDesc*> fields;
    std::vector<MethodDesc*> methods;
    u32 size = 8;                     // value type payload size; 8 for references
    u32 align = 8;
    int instanceSize = 0;             // payload bytes after the object header
    bool layoutDone = false;
    bool layoutRunning = false;
    bool staticsAllocated = false;
    u64 statics = 0;
    bool cctorState = false;          // .cctor has run
    bool cctorRunning = false;
    bool cctorFailed = false;
    u64 cctorException = 0;           // original throw, re-wrapped on later access
    std::string cctorError;
    std::string fullName() const
    {
        if (!ns.empty()) return ns + "." + name;
        return name;
    }
    std::string displayName() const;
};

struct MethodDesc {
    Assembly* assembly = nullptr;
    ClrType* owner = nullptr;
    u32 token = 0;
    u32 row = 0;
    // Provenance of a builtin/fabricated declaration: the MemberRef (or MethodDef)
    // token the resolver started from, plus its raw row. Keep these so a missing
    // shim can report the real identity instead of token 0x0.
    u32 declToken = 0;
    u32 declTable = 0;
    u32 declRid = 0;
    std::string name;
    MethodSig sig;
    std::vector<ClrType*> typeArgs;    // owner type arguments (copied from owner)
    std::vector<ClrType*> methodArgs;  // method generic arguments
    u16 flags = 0;
    u16 implFlags = 0;
    bool isStatic = false;
    bool isVirtual = false;
    bool isAbstract = false;
    bool isCtor = false;
    bool isCctor = false;
    bool isPinvoke = false;
    bool builtin = false;
    bool bodyLoaded = false;
    bool bodyBroken = false;
    bool generic = false;
    u32 genericArity = 0;
    u32 implMapRow = 0;
    std::string importModule;
    std::string importName;
    u16 mappingFlags = 0;
    const u8* il = nullptr;
    u32 ilSize = 0;
    u32 maxStack = 0;
    u32 localSigToken = 0;
    std::vector<SigType> localSigTypes;
    std::vector<EhClause> eh;
    std::function<bool(class CallContext&)> shim;
    std::string key;
    u32 handle = 0;
    std::string displayName() const;
};

struct FieldDesc {
    ClrType* owner = nullptr;
    u32 token = 0;
    u32 row = 0;
    std::string name;
    ClrType* type = nullptr;
    u16 flags = 0;
    bool isStatic = false;
    bool literal = false;
    bool hasLiteral = false;
    u64 literalValue = 0;
    bool builtin = false;
    bool hasBuiltinValue = false;
    u64 builtinValue = 0;
    u32 offset = 0;      // relative to the object payload / struct start
    u32 size = 8;
};

struct Assembly {
    PeImage pe;
    Metadata md;
    std::string name;
    std::string version;
    std::string path;
    bool main = false;
    bool initialized = false;
    u32 entryToken = 0;
    std::vector<ClrType*> types;     // index == TypeDef row
    std::vector<FieldDesc*> fields;  // index == Field row
    std::vector<MethodDesc*> methods; // index == MethodDef row
    std::unordered_map<std::string, ClrType*> typeByFullName;
};

struct CallContext {
    Runtime& rt;
    MethodDesc* method = nullptr;
    ClrType* owner = nullptr;
    u64 self = 0;
    bool selfAddress = false;
    bool selfBoxed = false;
    std::vector<Value> args;
    Value ret;
    bool faulted = false;
};

struct ExceptionClauseState {
    Frame* frame = nullptr;
    u32 clause = 0;
    u32 resumeIp = 0;
    bool active = false;
};

struct Frame {
    MethodDesc* method = nullptr;
    ClrType* owner = nullptr;
    u32 ip = 0;
    std::vector<Value> stack;
    std::vector<Value> args;      // indexed like IL arguments (this first)
    std::vector<Value> locals;
    u64 arenaBase = 0;
    u64 arenaTop = 0;
    u64 arenaEnd = 0;
    u64 caughtException = 0;
    bool hasCaught = false;
    u32 lastIp = 0;
    bool entryHooked = false;     // il_override probe already ran for this frame

    // Exception unwinding state.
    enum class Unwind : u8 { None, Search, Finally, Leave, Filter };
    Unwind unwind = Unwind::None;
    u32 unwindSearchIp = 0;
    u32 unwindResumeClause = 0;
    u64 unwindException = 0;
    u32 unwindFilterClause = 0;
    std::vector<u32> pendingFinallys;
    std::vector<u32> unwindClauses;
    size_t pendingFinallyIndex = 0;
    u32 leaveTarget = 0;

    // Prefixes.
    bool constrained = false;
    ClrType* constrainedType = nullptr;
    bool readonlyPrefix = false;
    bool volatilePrefix = false;

    u64 allocArena(u32 size, u32 align);
    Value* localAt(u32 index);
    Value* argAt(u32 index);
};

struct HeapObject {
    u64 addr = 0;
};

class Runtime {
public:
    Runtime(Machine& machine, const PeImage& image);
    ~Runtime();

    bool init(std::string& err);
    bool finished() const { return finished_; }
    bool faulted() const { return faulted_; }
    u32 exitCode() const { return exitCode_; }
    const std::string& faultText() const { return fault_; }
    const std::string& assemblyName() const { return mainAssembly_ ? mainAssembly_->name : empty_; }

    // Execution. run() executes at most `budget` IL instructions; it returns
    // early when the process finishes, faults, or the guest asks to stop.
    void run(u64 budget);
    bool stopRequested() const;

    // Surface for the machine / GUI / MCP.
    std::vector<std::string> takeNotices();
    std::string reportText(bool includeIl = false) const;
    std::string reportJson() const;
    std::string stateJson() const;
    u64 instructions() const { return ticks_; }
    std::vector<std::string> traceSnapshot(size_t max = 64) const;
    std::string managedInfo() const;

    // Heap helpers (used by the interpreter and shims).
    u64 allocObject(ClrType* type, std::string* err = nullptr);
    u64 allocString(const std::u16string& s);
    u64 allocArray(ClrType* elementType, u32 length, std::string* err = nullptr);
    u64 boxValue(ClrType* type, u64 payloadAddr);
    bool valuePayload(ClrType* type, u64& addr, u32 size);
    std::u16string readString(u64 addr) const;
    bool readGuest(u64 addr, void* out, size_t n) const;
    bool writeGuest(u64 addr, const void* in, size_t n);
    template <typename T> bool readGuest(u64 addr, T& out) const { return readGuest(addr, &out, sizeof(T)); }
    template <typename T> bool writeGuest(u64 addr, const T& in) { return writeGuest(addr, &in, sizeof(in)); }
    u64 frameAlloc(Frame& f, u32 size, u32 align);
    bool allocHeap(u64 size, u32 align, u64& out, std::string& err);

    // MemoryStream writes land in the caller's array as well when the stream was
    // constructed over one; the guest reads that array directly.
    void memoryStreamSync(u64 obj, u64 at, const u8* bytes, u64 n);

    // Type system.
    ClrType* typeByName(const std::string& fullName);
    ClrType* typeFromToken(Assembly* assembly, u32 token, const TypeContext& ctx);
    ClrType* resolveType(Assembly* assembly, const SigType& sig, const TypeContext& ctx);
    ClrType* arrayType(ClrType* element);
    ClrType* byRefType(ClrType* target);
    ClrType* primitiveType(Elem elem);
    ClrType* objectType() { return objectType_; }
    ClrType* stringType() { return stringType_; }
    ClrType* exceptionType() { return exceptionType_; }
    ClrType* typeType() { return typeType_; }
    FieldDesc* resolveField(Assembly* assembly, u32 token, const TypeContext& ctx);
    MethodDesc* resolveMethod(Assembly* assembly, u32 token, const TypeContext& ctx);
    MethodDesc* findMethodOnType(ClrType* type, const std::string& name, const MethodSig& sig,
                                 bool staticCall, const TypeContext& ctx);
    MethodDesc* instantiateMethod(MethodDesc* def, const std::vector<ClrType*>& methodArgs);
    MethodDesc* makeBuiltinMethod(ClrType* owner, const std::string& name, const MethodSig& sig);
    ClrType* ensureBuiltinType(const std::string& fullName);
    FieldDesc* ensureField(ClrType* type, const std::string& name, ClrType* fieldType, bool isStatic);
    MethodDesc* findMethodByName(ClrType* type, const std::string& name, int paramCount,
                                 bool requireStatic);
    void ensureLayout(ClrType* type);
    void ensureStatics(ClrType* type);
    bool ensureInitialized(ClrType* type, Frame* caller);
    bool assignable(ClrType* from, ClrType* to);
    bool isNumeric(ClrType* t) const;

    // Assembly loading for separate managed binaries.
    Assembly* loadAssemblyBytes(std::vector<u8> bytes, const std::string& nameHint,
                                const std::string& path, std::string& err, bool main = false);
    Assembly* findAssembly(const std::string& name);
    Assembly* resolveAssembly(const std::string& name, bool raiseEvent);
    Assembly* assemblyFromObject(u64 obj);
    u64 makeAssemblyObject(Assembly* assembly);
    u64 makeTypeObject(ClrType* type);
    ClrType* typeFromObject(u64 obj);
    u64 makeMethodObject(MethodDesc* method);
    MethodDesc* methodFromObject(u64 obj);
    MethodDesc* methodFromHandle(u64 handle);
    u64 methodHandle(MethodDesc* method);
    ClrType* typeFromHandle(u64 handle);
    u64 typeHandle(ClrType* type);

    // Type/interpreter helpers shared with shims.
    bool pushValue(Value v);
    Value popValue();
    bool readSlot(Frame& f, const Value& slot, Value& out);
    bool writeSlot(Frame& f, const Value& slot, const Value& value);
    bool readMemoryValue(Frame& f, ClrType* type, u64 addr, Value& out);
    bool writeMemoryValue(Frame& f, ClrType* type, u64 addr, const Value& value);
    bool fieldRead(Frame& f, FieldDesc* field, u64 obj, Value& out);
    bool fieldWrite(Frame& f, FieldDesc* field, u64 obj, const Value& value);
    bool arrayElementAddress(Frame& f, u64 array, u64 index, ClrType* element, u64& addr);
    u32 valueSize(ClrType* type) const;
    ClrType* runtimeTypeOf(u64 obj) const;
    std::vector<u32> coveringClauses(Frame& f, u32 ip) const;
    bool tryEnterClauses(Frame& f, u64 exception, const std::vector<u32>& clauses,
                         size_t start);
    void enterCatch(Frame& f, u64 exception);
    FieldDesc* resolveFieldToken(Assembly* assembly, u32 token, const TypeContext& ctx);
    bool ensureTypeReady(ClrType* type);
    ClrType* makeGenericInstance(ClrType* def, std::vector<ClrType*> args);
    std::vector<u64> assemblyResolveHandlers_;

    // Execution helpers used by shims.
    bool invokeManagedSync(MethodDesc* method, u64 self, std::vector<Value> args, Value& out);
    void throwManaged(const std::string& fullTypeName, const std::string& message);
    void throwExceptionObject(u64 obj);
    bool hasPendingException() const { return pendingException_ != 0; }
    u64 pendingException() const { return pendingException_; }
    void clearPendingException() { pendingException_ = 0; }
    u64 makeException(const std::string& fullTypeName, const std::string& message);
    // Failed type initializer wrapper: message names the type, InnerException
    // holds the original throw (null `inner` still yields the wrapper).
    u64 makeTypeInitializationException(ClrType* type, u64 inner);
    std::string exceptionText(u64 obj) const;
    void fault(const std::string& message);
    // Canonical "no shim for this builtin" fault. Names the declaring type and
    // method, reports the declaration token (or the call-site token when the
    // declaration was fabricated), and pins the caller's call-site offset.
    bool faultUnsupportedBuiltin(MethodDesc* method, const Frame* caller, u32 siteToken,
                                 u32 siteIp);
    std::string methodIdentity(const MethodDesc* method) const;
    // Lua mod boundary. The host accessor returns null until the Lua state is
    // open, so the IL and BCL hook checks cost one pointer compare when idle.
    // The value helpers copy across the Lua/guest boundary; neither allocates
    // unless a string actually crosses.
    mods::ModHost* modHost();
    mods::Value toModValue(const Value& v);
    Value fromModValue(const mods::Value& v);
    void notice(const std::string& text);
    void logShim(const std::string& name, const std::vector<Value>& args,
                 const std::string& resultText, u64 result);
    void logManagedCall(MethodDesc* method, u64 self, const std::vector<Value>& args);
    std::string valueText(const Value& v) const;
    std::string stackTraceText() const;
    Machine& machine() { return machine_; }
    const std::string& samplePath() const { return samplePath_; }
    const std::string& sampleDir() const { return sampleDir_; }
    u32 lastWin32Error() const { return lastWin32Error_; }
    void setLastWin32Error(u32 e) { lastWin32Error_ = e; }
    void setExitCode(u32 code) { exitCode_ = code; }
    void requestExit(u32 code) { exitCode_ = code; finished_ = true; frames_.clear(); }
    std::map<std::string, std::string> envVars;
    std::vector<std::pair<Assembly*, u32>> fieldHandles;
    u64 fieldHandle(FieldDesc* field);
    FieldDesc* fieldFromHandle(u64 handle);

    // Shims and P/Invoke.
    void installShims();
    // Exception members the runtime itself depends on (InnerException on the
    // failed-initializer wrapper); registered after installShims().
    void installExceptionShims();
    bool invokeBuiltin(MethodDesc* method, const Value& self, std::vector<Value>& args, Value& ret);
    bool invokePInvoke(MethodDesc* method, const std::vector<Value>& args, Value& ret);

    // Host-side state for shim-owned objects. Keyed by the guest object
    // address; the guest layout remains opaque to managed code.
    struct FileStreamState {
        std::string path;
        std::vector<u8> data;
        u64 pos = 0;
        int mode = 0;
        bool canRead = true;
        bool canWrite = false;
        bool dirty = false;
        bool closed = false;
    };
    struct ListState {
        ClrType* elem = nullptr;
        std::vector<u8> storage;
        u32 count = 0;
        u32 elemSize = 8;
    };
    struct DictState {
        ClrType* keyType = nullptr;
        ClrType* valType = nullptr;
        std::vector<u8> keys;
        std::vector<u8> vals;
        u32 count = 0;
        u32 elemSize = 8;
        u32 valSize = 8;
    };
    struct StringBuilderState {
        std::u16string text;
    };
    struct MemoryStreamState {
        std::vector<u8> data;
        u64 pos = 0;
        // A MemoryStream constructed over a caller's array shares that array in
        // real .NET: writes are visible to the caller, and reads past the last
        // write see the array's original bytes. Without this the guest reads a
        // stale buffer while the shim's copy holds the data.
        u64 array = 0;       // guest byte[] object the stream was built on
        u64 arrayOffset = 0; // element index in `array` where data[0] lands
        u64 arrayCount = 0;  // elements the stream may touch
    };
    struct ProcessState {
        u32 pid = 0;
        std::string path;
    };
    std::map<u64, FileStreamState> fileStreams;
    std::map<u64, ListState> lists;
    std::map<u64, DictState> dictionaries;
    std::map<u64, StringBuilderState> builders;
    std::map<u64, MemoryStreamState> memoryStreams;
    std::map<u64, ProcessState> processes;
    u32 nextProcessId = 4200;

    // Sync primitives used by threading shims.
    struct SyncObject {
        bool mutex = false;
        int count = 0;
        int max = 0;
        bool owned = false;
    };
    std::map<std::string, SyncObject> syncObjects;

    // Frames.
    Frame& frame() { return frames_.back(); }
    bool pushFrame(MethodDesc* method, std::vector<Value> args, Value* thisValue);
    bool step();
    bool beginUnwind(Frame* from, u64 exception);
    void popFrame(Value* retOut);
    bool callMethod(MethodDesc* method, u64 self, std::vector<Value> args, Value& ret,
                    bool sync);
    bool isDelegateType(ClrType* type) const;
    bool invokeDelegate(u64 delegateObj, std::vector<Value> args, Value& ret);
    u64 delegateMethod(u64 delegateObj) const;
    u64 delegateTarget(u64 delegateObj) const;

    // Interpreter input.
    std::vector<std::u16string> commandLineArgs;
    std::string stdoutBuffer;
    u32 lastExitCode = 0;
    bool exitRequested = false;
    ClrType* typeFromId(u32 id) const;
    u64 typeIdOf(ClrType* type) const { return type ? type->id : 0; }

    // Shim registry.
    std::unordered_map<std::string, std::function<bool(CallContext&)>> shims;
    std::unordered_map<std::string, ClrType*> typeCache;
    std::unordered_map<std::string, u64> literals;
    std::unordered_map<std::string, MethodDesc*> methodCache;
    std::unordered_map<std::string, FieldDesc*> fieldCache;

    // Method handle registry.
    std::vector<MethodDesc*> methodHandles;
    std::vector<ClrType*> typeHandles;
    u64 delegateTypeId = 0;

    MethodDesc* entryMethod = nullptr;
    bool entryResolved = false;

private:
    friend struct Frame;
    bool resolveEntry();
    bool executeEntry();

    MethodDesc* resolveMemberRef(Assembly* assembly, u32 row, const TypeContext& ctx);
    bool loadBodyInternal(MethodDesc* method);
    MethodDesc* buildMethod(Assembly* assembly, u32 row, ClrType* owner,
                            const std::vector<ClrType*>& methodArgs);
    ClrType* resolveTypeRef(Assembly* assembly, u32 row);
    ClrType* registerType(ClrType* type);
    ClrType* newType(const std::string& key);
    bool loadBody(MethodDesc* method);
    void runOneFrame();
    void pushNotice(const std::string& s);
    void logApiRecord(const std::string& name, const std::string& args,
                      const std::string& result, u64 resultValue);

    Machine& machine_;
    std::string samplePath_;
    std::string sampleDir_;
    std::string empty_;
    std::string fault_;
    std::string cctorDiagnostic_;
    bool inited_ = false;
    bool finished_ = false;
    bool faulted_ = false;
    u32 exitCode_ = 0;
    u64 ticks_ = 0;
    u64 runLimit_ = 0;
    bool started_ = false;
    Value lastReturn_;
    bool hasLastReturn_ = false;
    size_t unwindFloor_ = 0;
    size_t syncBase_ = (size_t)-1;
    u64 nextTypeId_ = 1;
    u64 heapBase_ = 0x0000000200000000ull;
    u64 heapCursor_ = 0;
    u64 heapCapacity_ = 0;
    u64 heapMapped_ = 0;
    u64 frameBase_ = 0x0000000340000000ull;
    u64 frameTop_ = 0;
    u64 frameCapacity_ = 0;
    u64 stackLimit_ = 512;
    bool stopFlag_ = false;
    u64 pendingException_ = 0;
    u32 lastWin32Error_ = 0;
    bool draining_ = false;

    std::vector<Assembly*> assemblies_;
    std::unordered_map<std::string, Assembly*> assemblyByName_;
    std::unordered_map<u32, ClrType*> typeById_;
    std::unordered_map<std::string, ClrType*> typeRefCache_;
    std::unordered_map<std::string, ClrType*> arrayCache_;
    Assembly* mainAssembly_ = nullptr;
    ClrType* objectType_ = nullptr;
    ClrType* stringType_ = nullptr;
    ClrType* exceptionType_ = nullptr;
    ClrType* typeType_ = nullptr;
    ClrType* arrayType_ = nullptr;
    ClrType* valueTypeBase_ = nullptr;
    ClrType* enumBase_ = nullptr;
    ClrType* delegateBase_ = nullptr;

    std::vector<Frame> frames_;
    std::vector<std::string> notices_;
    size_t noticesDropped_ = 0;
    std::vector<std::string> trace_;
};

} // namespace emu::clr
