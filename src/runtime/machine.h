#pragma once

#include "common/memory.h"
#include "cpu/cpu.h"
#include "mods/mod_host.h"
#include "pe/pe.h"
#include "runtime/api.h"
#include "runtime/environment.h"

#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace emu {

namespace clr { class Runtime; }

struct GuestThread {
    u32 id = 0;
    u64 handle = 0;
    u64 teb = 0;
    u64 stackBase = 0;
    u64 stackSize = 0;
    u64 startRoutine = 0;
    u64 startParam = 0;
    Registers regs;
    bool alive = true;
    bool sleeping = false;
    bool main = false;
    u64 wakeTick = 0;
    u64 waitHandle = 0;
    u32 exitCode = 0;
    std::string name;
};

struct FakeModule {
    std::string name;
    std::string fullPath;
    u64 base = 0;
    u64 size = 0x200000;
    u64 entryPoint = 0;
    u32 nextStub = 0;
    bool systemModule = true;
    bool hasPe = false;
    PeImage pe;
    std::map<std::string, u64> funcs;
};

struct MemoryString {
    u64 addr = 0;
    std::string text;
    bool wide = false;
};

struct MachineSnapshot {
    u64 gpr[16] = {};
    u64 rip = 0;
    u64 rflags = 0;
    u64 fsbase = 0;
    u64 gsbase = 0;
    u32 mxcsr = 0;
    u64 xmmLo[16] = {};
    u64 instructions = 0;
    u64 tickMs = 0;
    u64 tsc = 0;
    u32 processId = 0;
    u32 activeThreadId = 0;
    u32 threadCount = 1;
    bool running = false;
    bool faulted = false;
    bool finished = false;
    std::string error;
    std::vector<std::string> threadSummary;
};

class Machine {
public:
    Machine();
    ~Machine();

    bool load(const std::string& path, std::string& err);
    void runSlice(int budget);
    void stop();
    void resetStop() { stopRequested_ = false; }

    // Debugger breakpoints. The predicate is consulted before every instruction;
    // returning true parks runSlice() without faulting or finishing the guest.
    void setBreakpointCheck(std::function<bool(u64)> check) { onBreakpoint_ = std::move(check); }
    bool breakHit() const { return breakHit_; }
    u64 breakRip() const { return breakRip_; }
    void clearBreakHit() { breakHit_ = false; }

    bool loaded() const { return loaded_; }
    bool is64() const { return is64_; }
    bool faulted() const { return faulted_; }
    bool finished() const { return finished_; }
    const std::string& error() const { return error_; }
    const std::string& samplePath() const { return samplePath_; }
    const std::string& sampleWindowsPath() const { return sampleWindowsPath_; }

    Memory& memory() { return mem_; }
    CPU& cpu() { return cpu_; }
    Environment& env() { return env_; }
    const PeImage& image() const { return image_; }
    bool managed() const { return managed_; }
    const std::string& managedInfo() const { return managedInfo_; }
    clr::Runtime* managedRuntime() const { return clr_.get(); }
    bool managedStopRequested() const { return stopRequested_; }
    std::string managedStateJson() const;
    std::string managedReportText() const;
    // Invokes a registered Win32 API handler from managed P/Invoke and logs it
    // exactly like the native stub path. Returns false when unimplemented.
    bool invokeApi(const std::string& module, const std::string& name, u64* argv,
                   int argc, u64& result);
    const HostProfile& profile() const { return profile_; }

    MachineSnapshot snapshot() const;
    std::vector<TraceEntry> takeTrace();
    std::vector<ApiCallRecord> takeApiCalls();
    std::vector<TraceEntry> recentTrace(size_t maxEntries) const;
    std::vector<ApiCallRecord> recentApiCalls(size_t maxEntries) const;
    std::vector<TraceEntry> traceSnapshot() const;
    std::vector<ApiCallRecord> allApiCalls() const;
    std::vector<GuestThread> threadsSnapshot() const;

    struct ModuleInfo {
        std::string name;
        std::string path;
        u64 base = 0;
        u64 size = 0;
        u64 entryPoint = 0;
        size_t exports = 0;
    };
    std::vector<ModuleInfo> modulesSnapshot() const;
    std::vector<MemoryString> scanStrings(size_t maxStrings = 20000) const;
    bool dumpMemory(const std::string& path, std::string& err) const;

    u64 imageBase() const { return imageBase_; }
    u64 entryPoint() const { return entryPoint_; }
    u64 peb() const { return peb_; }
    u64 teb() const;
    u64 processHeap() const { return processHeap_; }
    u64 processHeapHandle() const { return processHeapHandle_; }
    u32 processId() const { return processId_; }
    u32 currentThreadId() const;
    u64 currentThreadHandle() const;
    u64 currentProcessHandle() const { return ~0ull; }
    u64 currentThreadPseudoHandle() const { return ~1ull; }

    std::string imagePath() const { return sampleWindowsPath_; }
    std::string commandLine() const { return commandLine_; }
    std::string commandLineWide() const { return commandLine_; }

    // Modules
    u64 getModuleBase(const std::string& name) const;
    std::string moduleNameForAddress(u64 addr) const;
    u64 getProcAddress(u64 moduleBase, const std::string& funcName);
    bool loadLibraryGuest(const std::string& guestPath, u64& base, std::string& err);
    bool freeLibraryGuest(u64 base);
    u64 resolveImport(const std::string& module, const std::string& name, u16 ordinal);

    // Guest memory helpers
    u64 allocGuest(u64 size, bool exec = false);
    void setGuestMemoryLimit(u64 bytes) { guestMemoryLimit_ = bytes; }
    u64 guestMemoryLimit() const { return guestMemoryLimit_; }
    u64 allocGuestAt(u64 addr, u64 size, bool exec = false);
    bool freeGuest(u64 addr);
    bool protectGuest(u64 addr, u64 size, u32 winProtect);
    u32 protectOfGuest(u64 addr) const;
    u64 allocationSize(u64 addr) const;
    std::map<u64, u64> allocationsSnapshot() const { return allocs_; }
    bool isMemoryReadable(u64 addr, size_t size) const;

    // Time / anti-VM
    u64 rdtsc() const { return tscBase_ + tsc_; }
    u64 qpc() const { return tsc_ / 360; } // 10 MHz counter
    u64 qpcFrequency() const { return 10000000; }
    u64 tickCountMs() const { return bootTick_ + tsc_ / 3600000; }
    u64 systemTime100ns() const { return systemTimeBase_ + tsc_ / 360; }
    u64 tickCount64() const { return tickCountMs(); }
    void sleepThreadMs(u64 ms);
    void advanceTsc(u64 cycles) { tsc_ += cycles; }

    // Threads
    u64 createGuestThread(u64 start, u64 param, u64 stackSize, u32& tid,
                          bool main = false);
    void exitCurrentThread(u32 code);
    void terminateThread(u32 tid, u32 code);
    void exitProcess(u32 code) { finished_ = true; exitCode_ = code; }
    u32 exitCode() const { return exitCode_; }
    void yield();
    u64 callGuestFunction(u64 fn, const std::vector<u64>& args,
                          u32 maxInstructions = 500000, bool* ok = nullptr);
    bool runThreadUntilExit(u32 tid, u32 maxInstructions = 4000000);
    bool threadAlive(u32 tid) const;
    u32 threadExitCode(u32 tid) const;

    // Last error (mirrors TEB)
    void setLastError(u32 e);
    void syncLastError();
    u64 tlsGet(size_t slot) const;
    void tlsSet(size_t slot, u64 v);

    // Handled by the CPU when RIP hits an API stub or a syscall executes.
    bool handleStub(u64 addr);
    void handleSyscall(u32 ssn);
    void handleInt2e(u32 ssn);
    void initStaticTls(u64 teb);

    // Bytes returned by recv. Execution landing here means the guest is
    // running attacker data, which changes how a fault should be read.
    void noteReceivedData(u64 addr, u64 len, bool placeholder);
    bool inReceivedData(u64 addr) const;

    // Console-side events that are not API calls (network payload decisions,
    // placeholder unwinds). Drained by the GUI worker and by headless mode.
    std::vector<std::string> takeNotices();
    void notice(const std::string& text);

    void logApi(const std::string& module, const std::string& name,
                const std::string& args, const std::string& resultText,
                u64 result, bool unimplemented,
                const u64* rawArgs = nullptr, size_t rawCount = 0);

    // Re-describes a logged call against current guest memory. Returns false
    // when the sequence number is no longer in the log.
    bool apiCallArgs(u64 seq, std::vector<ApiArgInfo>& out) const;
    bool apiCallBySeq(u64 seq, ApiCallRecord& out) const;

    ApiRegistry& apis() { return registry_; }

    // Lua mod host. init() opens the interpreter and is called from load();
    // loadMod()/scanMods() are the entry points main.cpp uses for --mod and
    // --mods-dir. All state lives here so the GUI only forwards notices.
    mods::ModHost& mods() { return mods_; }
    const mods::ModHost& mods() const { return mods_; }
    bool loadMod(const std::string& path, std::string& err);
    void scanMods();
    const std::string& modsDir() const { return modsDir_; }
    // Overrides the default <program_dir>/luas search path. Must be called
    // before load(); X64SANDBOX_MODS_DIR is the GUI-side equivalent.
    void setModsDir(const std::string& dir) { modsDirOverride_ = dir; }

private:
    friend class MachineAccess;

    void setupSystemRegions();
    void setupFakeModules();
    bool setupProcess();
    void setupModHost();
    void setupThreads();
    void annotateFault();
    void autoArmNetworkResponse();
    bool placeholderAt(u64 addr) const;
    void neutralisePlaceholder();
    void switchThread();
    void markThreadDead(GuestThread& t, u32 code);
    GuestThread* activeThread();
    const GuestThread* activeThread() const;

    FakeModule* ensureModule(const std::string& moduleName);
    FakeModule* findModuleByName(const std::string& name);
    u64 addStub(FakeModule& mod, const std::string& funcName, u16 ordinal);
    void buildModuleHeaders(FakeModule& mod);
    std::string canonicalModule(const std::string& module) const;
    std::string stubKey(const std::string& module, const std::string& name) const;

    u64 bumpArenaAlloc(u64 size, u64 align = 16);
    void writeUnicodeString(u64 recordVa, const std::string& utf8);
    void writeUnicodeStringInline(u64 fieldVa, const std::string& utf8);
    void writeGuestPtr(u64 addr, u64 value);
    u64 readGuestPtr(u64 addr) const;
    u64 buildUnicodeString(const std::string& utf8);
    void buildPebAndTeb(u64 teb, u32 tid, u64 stackLow, u64 stackHigh,
                        const std::string& threadName);
    void buildLdrData();
    void buildTeb(u64 teb, u32 tid, u64 stackLow, u64 stackHigh);
    u64 createTeb(u32 tid, u64 stackLow, u64 stackHigh);
    void setupMainStackAndEntry();
    void initCpuForThread(GuestThread& t);
    void logThreadTrace(const char* what);
    void updateKuser();

    Memory mem_;
    CPU cpu_;
    Environment env_;
    ApiRegistry registry_;
    mods::ModHost mods_;
    std::string modsDir_;
    std::string modsDirOverride_;
    bool modsInited_ = false;
    PeImage image_;
    HostProfile profile_;

    bool loaded_ = false;
    bool is64_ = true;
    bool faulted_ = false;
    bool finished_ = false;
    bool stopRequested_ = false;
    bool breakHit_ = false;
    u64 breakRip_ = 0;
    std::function<bool(u64)> onBreakpoint_;
    std::string error_;
    std::string samplePath_;
    std::string sampleWindowsPath_;
    std::string commandLine_;
    u64 imageBase_ = 0;
    u64 entryPoint_ = 0;
    u64 peb_ = 0;
    u64 ldr_ = 0;
    u64 processParams_ = 0;
    u64 processHeap_ = 0;
    u64 heapHeader_ = 0;
    u64 arenaBase_ = 0;
    u64 arenaNext_ = 0;
    u64 arenaEnd_ = 0;
    u64 tebArenaNext_ = 0;
    bool tlsIndexAssigned_ = false;
    bool managed_ = false;
    std::string managedInfo_;
    std::unique_ptr<clr::Runtime> clr_;
    u64 guestMemoryLimit_ = 2ull * 1024 * 1024 * 1024;
    std::set<std::string> loadingModules_;
    u64 stackTop_ = 0;
    u64 stackLow_ = 0;
    u64 tlsSentinel_ = 0;
    u64 threadSentinel_ = 0;
    u64 processSentinel_ = 0;
    u64 sentinelBase_ = 0x00007FFBFFF00000ull;
    std::vector<u64> tlsQueue_;
    size_t tlsIndex_ = 0;
    bool atMainEntry_ = false;

    struct ReceivedRange {
        u64 addr = 0;
        u64 len = 0;
        bool placeholder = false; // dummy reply, not a captured payload
    };
    std::vector<ReceivedRange> received_;
    std::deque<std::string> notices_;
    size_t noticeDrain_ = 0;
    u32 placeholderUnwinds_ = 0;

    u64 processHeapHandle_ = 0;
    u64 heapBump_ = 0;
    std::map<u64, u64> allocs_; // base -> size
    u64 allocHint_ = 0x0000000020000000ull;

    u64 tsc_ = 0;
    u64 tscBase_ = 0x00000A1B2C3D4E5Full;
    u64 bootTick_ = 4ull * 3600 * 1000 + 37 * 60 * 1000;
    u64 systemTimeBase_ = 0;

    u32 processId_ = 0;
    u32 exitCode_ = 0;
    std::vector<GuestThread> threads_;
    int activeThread_ = 0;
    bool switchPending_ = false;
    u32 threadSwitchCounter_ = 0;
    u64 instrSinceSwitch_ = 0;

    std::vector<FakeModule> modules_;
    u64 moduleBaseNext_ = 0x00007FFB00000000ull;
    std::map<std::string, size_t> moduleIndex_;
    std::map<std::string, u64> stubAddrs_;
    std::map<u64, std::string> stubKeys_;
    u64 stubArenaUsed_ = 0;

    std::vector<TraceEntry> traceBuf_;
    std::deque<TraceEntry> traceHistory_;
    std::vector<ApiCallRecord> apiLog_;
    size_t apiDrain_ = 0;
    u64 apiSeq_ = 0;
    size_t traceDropped_ = 0;

    u64 initialRsp_ = 0;
    u64 guestCallSentinel_ = 0;
    int callDepth_ = 0;
    int threadRunDepth_ = 0;
    u64 argcPtr_ = 0;
    u64 argvPtr_ = 0;
    u64 environPtr_ = 0;
    u64 commodePtr_ = 0;
    u64 fmodePtr_ = 0;
};

} // namespace emu
