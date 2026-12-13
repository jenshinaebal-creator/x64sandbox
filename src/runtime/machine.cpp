#include "runtime/machine.h"

#include "clr/runtime.h"
#include "runtime/anti_vm.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>

namespace emu {

namespace {

constexpr u64 KUSER_BASE = 0x00007FFE0000ull;
constexpr u64 PEB_ARENA = 0x0000000000200000ull;
constexpr u64 PEB_ARENA_SIZE = 0x00100000ull;
constexpr u64 TEB_ARENA = 0x0000000000300000ull;
constexpr u64 TEB_ARENA_SIZE = 0x00100000ull;
constexpr u64 MAIN_STACK = 0x0000000001000000ull;
constexpr u64 MAIN_STACK_SIZE = 0x00100000ull;
// PE entries are called by the loader, not started at the page edge. The
// sample may address positive RBP offsets that live above its own frame.
constexpr u64 ENTRY_STACK_HEADROOM = 0x1000ull;
constexpr u64 SENTINEL_BASE = 0x00007FFBFFF00000ull;
constexpr u64 SENTINEL_BASE32 = 0x000000007FFD0000ull;

std::string pathBasename(const std::string& p)
{
    size_t pos = p.find_last_of("\\/");
    return pos == std::string::npos ? p : p.substr(pos + 1);
}

// PE imports by ordinal arrive with an empty name. Map the common ws2_32
// ordinals so send/recv/connect reach their real handlers instead of a
// generic "#19" stub.
std::string ordinalImportName(const std::string& module, u16 ordinal)
{
    if (module == "shlwapi.dll") {
        if (ordinal == 437) return "IsOS";
        return {};
    }
    if (module != "ws2_32.dll") return {};
    switch (ordinal) {
    case 1: return "accept";
    case 2: return "bind";
    case 3: return "closesocket";
    case 4: return "connect";
    case 5: return "getpeername";
    case 6: return "getsockname";
    case 7: return "getsockopt";
    case 8: return "htonl";
    case 9: return "htons";
    case 10: return "ioctlsocket";
    case 11: return "inet_addr";
    case 12: return "inet_ntoa";
    case 13: return "listen";
    case 14: return "ntohl";
    case 15: return "ntohs";
    case 16: return "recv";
    case 17: return "recvfrom";
    case 18: return "select";
    case 19: return "send";
    case 20: return "sendto";
    case 21: return "setsockopt";
    case 22: return "shutdown";
    case 23: return "socket";
    case 24: return "gethostbyaddr";
    case 25: return "gethostbyname";
    case 26: return "getprotobyname";
    case 27: return "getprotobynumber";
    case 28: return "getservbyname";
    case 29: return "getservbyport";
    case 30: return "gethostname";
    case 111: return "WSAGetLastError";
    case 112: return "WSASetLastError";
    case 115: return "WSAStartup";
    case 116: return "WSACleanup";
    default: return {};
    }
}

} // namespace

Machine::Machine() : cpu_(mem_)
{
    if (const char* mb = std::getenv("X64SANDBOX_MAX_GUEST_MB")) {
        const u64 v = std::strtoull(mb, nullptr, 0);
        if (v) guestMemoryLimit_ = v * 1024 * 1024;
    }
    cpu_.onTrace = [this](const TraceEntry& e) {
        if (traceBuf_.size() >= 250000) {
            traceBuf_.erase(traceBuf_.begin(), traceBuf_.begin() + 125000);
            traceDropped_ += 125000;
        }
        traceBuf_.push_back(e);
        traceHistory_.push_back(e);
        if (traceHistory_.size() > 4096) traceHistory_.pop_front();
        if (modsInited_ && mods_.hasAnyInsnHook()) {
            mods::Value addr;
            addr.kind = mods::Value::UInt;
            addr.u = e.rip;
            mods::Args args{addr};
            mods_.dispatch("instruction", args);
        }
    };
    cpu_.trace = true;
    cpu_.onApiStub = [this](u64 addr) { return handleStub(addr); };
    cpu_.onSyscall = [this](u32 ssn) { handleSyscall(ssn); };
    cpu_.onInt2e = [this](u32 ssn) { handleInt2e(ssn); };
    cpu_.onRdtsc = [this]() { return rdtsc(); };
    cpu_.onCpuid = [this](u32 leaf, u32 sub, u32& a, u32& b, u32& c, u32& d) {
        cpuid_spoof(profile_, leaf, sub, a, b, c, d);
    };
    register_all_apis(registry_);
    systemTimeBase_ = 134408493000000000ull; // 2026-12-04 09:15:00 UTC
}

Machine::~Machine() = default;

bool Machine::load(const std::string& path, std::string& err)
{
    mem_.reset();
    env_.reset();
    modules_.clear();
    moduleIndex_.clear();
    stubAddrs_.clear();
    stubKeys_.clear();
    allocs_.clear();
    threads_.clear();
    traceBuf_.clear();
    traceHistory_.clear();
    apiLog_.clear();
    apiDrain_ = 0;
    traceDropped_ = 0;
    tlsQueue_.clear();
    tlsIndex_ = 0;
    received_.clear();
    notices_.clear();
    noticeDrain_ = 0;
    placeholderUnwinds_ = 0;
    loaded_ = false;
    faulted_ = false;
    finished_ = false;
    error_.clear();
    stopRequested_ = false;
    activeThread_ = 0;
    switchPending_ = false;
    instrSinceSwitch_ = 0;
    tsc_ = 0;
    bootTick_ = 4ull * 3600 * 1000 + 37 * 60 * 1000;
    moduleBaseNext_ = 0x00007FFB00000000ull;
    allocHint_ = 0x0000000020000000ull;
    heapBump_ = 0;
    processHeapHandle_ = 0;
    tebArenaNext_ = TEB_ARENA;
    tlsIndexAssigned_ = false;

    if (!PeLoader::parseFile(path, image_, err)) return false;
    managed_ = image_.hasClr;
    managedInfo_.clear();
    if (managed_) {
        managedInfo_ = "entry token " + hex(image_.clrEntryToken) +
                       ", metadata " + hex(image_.metadataRva) +
                       ", " + (image_.clrVersion.empty() ? "unknown runtime" : image_.clrVersion);
    }
    is64_ = image_.is64;
    cpu_.setMode64(is64_);
    moduleBaseNext_ = is64_ ? 0x00007FFB00000000ull : 0x0000000070000000ull;
    mem_.set_alloc_hint(is64_ ? 0x0000000100000000ull : 0x0000000001000000ull);
    sentinelBase_ = is64_ ? SENTINEL_BASE : SENTINEL_BASE32;
    samplePath_ = path;
    sampleWindowsPath_ = "C:\\Users\\" + profile_.userName + "\\Desktop\\" + pathBasename(path);
    commandLine_ = "\"" + sampleWindowsPath_ + "\"";
    imageBase_ = 0;
    entryPoint_ = 0;
    processId_ = (u32)env_.nextPid();

    setupSystemRegions();
    setupFakeModules();
    env_.seedDefaultRegistry(profile_);
    env_.seedDefaultFilesystem(sampleWindowsPath_, image_.data);

    PeLoader::ImportResolver resolver =
        [this](const std::string& module, const std::string& name, u16 ordinal) -> u64 {
            return resolveImport(module, name, ordinal);
        };
    if (!PeLoader::mapImage(mem_, image_, resolver, err)) return false;
    imageBase_ = image_.imageBase;
    entryPoint_ = imageBase_ + image_.entryPointRva;

    FakeModule sample;
    sample.name = lower_ascii(pathBasename(path));
    sample.fullPath = sampleWindowsPath_;
    sample.base = imageBase_;
    sample.size = image_.sizeOfImage;
    sample.entryPoint = entryPoint_;
    sample.systemModule = false;
    sample.hasPe = true;
    sample.pe = image_;
    modules_.push_back(std::move(sample));
    moduleIndex_[modules_.back().name] = modules_.size() - 1;

    if (!setupProcess()) {
        err = "failed to build process environment";
        return false;
    }
    setupMainStackAndEntry();
    if (managed_) {
        clr_ = std::make_unique<clr::Runtime>(*this, image_);
        std::string clrErr;
        if (!clr_->init(clrErr)) notice("clr: init failed: " + clrErr);
        managedInfo_ = clr_->managedInfo();
        for (const std::string& n : clr_->takeNotices()) notice(n);
    }
    loaded_ = true;
    autoArmNetworkResponse();
    setupModHost();
    return true;
}

// Opens the interpreter against <program_dir>/luas and forwards hook output to
// the Console. The guest memory accessor lets emu.mem.* reach the same sparse
// pages the CPU executes from.
void Machine::setupModHost()
{
    // --mods-dir wins; the GUI passes it through the environment because the
    // worker owns the Machine and loads the sample before main() can reach it.
    modsDir_ = modsDirOverride_;
    if (modsDir_.empty()) {
        if (const char* env = std::getenv("X64SANDBOX_MODS_DIR")) modsDir_ = env;
    }
    if (modsDir_.empty())
        modsDir_ = (std::filesystem::path(samplePath_).parent_path() / "luas").string();
    mods_.setLog([this](const std::string& line) { notice("[mod] " + line); });
    mods_.setGuestMemory([this](unsigned long long addr, unsigned char* buf,
                                unsigned long long size, bool read) -> bool {
        if (size == 0) return true;
        // The sparse map decides addressability; a rejected access writes
        // nothing, so the caller never sees a half-filled buffer.
        if (read) return mem_.read((u64)addr, buf, (size_t)size);
        return mem_.write((u64)addr, buf, (size_t)size);
    });
    mods_.setRegisterAccess([this](const std::string& name, bool write,
                                   unsigned long long& value) -> bool {
        static const char* gprNames[16] = {
            "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
        u64* slot = nullptr;
        if (name == "rip") slot = &cpu_.r.rip;
        else if (name == "rflags" || name == "eflags") slot = &cpu_.r.rflags;
        else if (name == "fsbase") slot = &cpu_.r.fsbase;
        else if (name == "gsbase") slot = &cpu_.r.gsbase;
        else {
            for (int i = 0; i < 16; i++) {
                if (name == gprNames[i]) {
                    slot = &cpu_.r.gpr[i];
                    break;
                }
            }
        }
        if (!slot) return false;
        if (write) *slot = (u64)value;
        else value = *slot;
        return true;
    });
    std::string err;
    modsInited_ = mods_.init(modsDir_, err);
    if (!modsInited_) {
        notice("[mod] init failed: " + err);
        return;
    }
    registry_.setModHost(&mods_);
    mods_.scanDirectory();
    for (const std::string& name : mods_.names())
        notice("[mod] loaded " + name);
    // Extra files named on the command line by the GUI path. ';' and the
    // platform separator are both accepted; empty entries are ignored.
    if (const char* list = std::getenv("X64SANDBOX_MODS")) {
        std::string spec(list);
        std::string cur;
        auto flush = [&] {
            if (cur.empty()) return;
            std::string modErr;
            if (!mods_.loadFile(cur, modErr)) notice("[mod] " + modErr);
            else notice("[mod] loaded " + cur);
            cur.clear();
        };
        for (char c : spec) {
            if (c == ';' || c == ':') flush();
            else cur.push_back(c);
        }
        flush();
    }
}

bool Machine::loadMod(const std::string& path, std::string& err)
{
    if (!modsInited_) {
        setupModHost();
        if (!modsInited_) { err = "mod host not initialized"; return false; }
    }
    if (!mods_.loadFile(path, err)) return false;
    notice("[mod] loaded " + path);
    return true;
}

void Machine::scanMods()
{
    if (!modsInited_) {
        setupModHost();
        if (!modsInited_) return;
    }
    mods_.scanDirectory();
    for (const std::string& name : mods_.names())
        notice("[mod] loaded " + name);
}

void Machine::setupSystemRegions()
{
    // KUSER is read-only for the guest, but the emulator refreshes its time
    // fields, so keep the page writable on our side.
    mem_.map(KUSER_BASE, PAGE_SIZE, PERM_RW);
    // Many samples terminate a failed download by writing a NUL through a null
    // buffer. Keep a single scratch page at 0 so analysis continues past that
    // guest-side error path. Set X64SANDBOX_NO_NULL_PAGE=1 for strict behavior.
    if (!std::getenv("X64SANDBOX_NO_NULL_PAGE"))
        mem_.map(0, PAGE_SIZE, PERM_RW);
    mem_.map(PEB_ARENA, PEB_ARENA_SIZE, PERM_RW);
    mem_.map(TEB_ARENA, TEB_ARENA_SIZE, PERM_RW);
    mem_.map(MAIN_STACK, MAIN_STACK_SIZE, PERM_RW);
    mem_.map(SENTINEL_BASE, 0x1000, PERM_RWX);
    stackLow_ = MAIN_STACK;
    stackTop_ = MAIN_STACK + MAIN_STACK_SIZE;

    // KUSER_SHARED_DATA essentials. Anti-VM checks read TickCount and time here.
    std::string root = "C:\\Windows";
    for (size_t i = 0; i < root.size(); i++)
        mem_.write<u16>(KUSER_BASE + 0x30 + i * 2, (u16)(u8)root[i]);
    mem_.write<u16>(KUSER_BASE + 0x30 + root.size() * 2, 0);
    u32 multiplier = 0x0FA00000;
    mem_.write<u32>(KUSER_BASE + 0x04, multiplier);
    u32 build = 19045;
    mem_.write<u32>(KUSER_BASE + 0x260, build);
    u32 productType = 1;
    mem_.write<u32>(KUSER_BASE + 0x264, productType);
    u8 valid = 1;
    mem_.write<u8>(KUSER_BASE + 0x268, valid);
    updateKuser();
}

void Machine::updateKuser()
{
    u64 tick = tickCountMs();
    mem_.write<u32>(KUSER_BASE + 0x320, (u32)tick);
    mem_.write<u32>(KUSER_BASE + 0x324, (u32)(tick >> 32));
    mem_.write<u32>(KUSER_BASE + 0x328, (u32)(tick >> 32));
    u64 sysTime = systemTime100ns();
    mem_.write<u32>(KUSER_BASE + 0x14, (u32)sysTime);
    mem_.write<u32>(KUSER_BASE + 0x18, (u32)(sysTime >> 32));
    mem_.write<u32>(KUSER_BASE + 0x1C, (u32)(sysTime >> 32));
    u64 interrupt = tsc_ / 100;
    mem_.write<u32>(KUSER_BASE + 0x08, (u32)interrupt);
    mem_.write<u32>(KUSER_BASE + 0x0C, (u32)(interrupt >> 32));
    mem_.write<u32>(KUSER_BASE + 0x10, (u32)(interrupt >> 32));
}

void Machine::setupFakeModules()
{
    const char* systemModules[] = {
        "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "advapi32.dll",
        "ws2_32.dll", "msvcrt.dll", "ucrtbase.dll", "shell32.dll", "ole32.dll",
        "oleaut32.dll", "wininet.dll", "winhttp.dll", "psapi.dll", "version.dll",
        "crypt32.dll", "bcrypt.dll", "iphlpapi.dll", "shlwapi.dll", "dnsapi.dll",
        "netapi32.dll", "userenv.dll", "secur32.dll", "winmm.dll", "setupapi.dll",
        "rpcrt4.dll", "gdi32.dll", "comctl32.dll",
    };
    for (const char* name : systemModules) ensureModule(name);

    FakeModule sandbox;
    sandbox.name = "sandbox";
    sandbox.fullPath = "";
    sandbox.base = sentinelBase_;
    sandbox.size = 0x1000;
    sandbox.systemModule = true;
    modules_.push_back(std::move(sandbox));
    moduleIndex_["sandbox"] = modules_.size() - 1;

    auto sentinel = [&](u64 off, const char* tag) {
        u64 addr = sentinelBase_ + off;
        stubKeys_[addr] = std::string("sandbox!") + tag;
    };
    threadSentinel_ = sentinelBase_ + 0x100;
    processSentinel_ = sentinelBase_ + 0x200;
    tlsSentinel_ = sentinelBase_ + 0x300;
    guestCallSentinel_ = sentinelBase_ + 0x400;
    sentinel(0x100, "__thread_exit");
    sentinel(0x200, "__process_exit");
    sentinel(0x300, "__tls_next");
    sentinel(0x400, "__guest_call");

    // Seed the system modules with the API surface we implement. This makes
    // GetProcAddress, export walking and module-header inspection see a
    // populated ntdll/kernel32 instead of an empty stub module.
    for (auto& def : registry_.all()) {
        std::string modName = canonicalModule(def.module);
        FakeModule* mod = ensureModule(modName);
        if (mod) addStub(*mod, def.name, 0);
    }
}

FakeModule* Machine::findModuleByName(const std::string& name)
{
    std::string key = lower_ascii(pathBasename(name));
    auto it = moduleIndex_.find(key);
    if (it == moduleIndex_.end()) return nullptr;
    return &modules_[it->second];
}

FakeModule* Machine::ensureModule(const std::string& moduleName)
{
    std::string key = lower_ascii(pathBasename(moduleName));
    auto it = moduleIndex_.find(key);
    if (it != moduleIndex_.end()) return &modules_[it->second];

    FakeModule m;
    m.name = key;
    m.fullPath = "C:\\Windows\\System32\\" + key;
    m.base = moduleBaseNext_;
    moduleBaseNext_ += 0x00100000ull;
    m.size = 0x00100000ull;
    m.entryPoint = m.base + 0x1000;
    m.systemModule = true;
    mem_.map(m.base, m.size, PERM_RWX);
    modules_.push_back(std::move(m));
    buildModuleHeaders(modules_.back());
    moduleIndex_[key] = modules_.size() - 1;
    return &modules_.back();
}

std::string Machine::canonicalModule(const std::string& module) const
{
    std::string m = lower_ascii(pathBasename(module));
    if (starts_with(m, "api-ms-win-crt-"))
        return "ucrtbase.dll";
    if (starts_with(m, "api-ms-win-") || starts_with(m, "ext-ms-win-"))
        return "kernel32.dll";
    if (m == "ntdll" || m == "ntdll.dll") return "ntdll.dll";
    if (m.find('.') == std::string::npos) m += ".dll";
    return m;
}

std::string Machine::stubKey(const std::string& module, const std::string& name) const
{
    return lower_ascii(module) + "!" + name;
}

u64 Machine::addStub(FakeModule& mod, const std::string& funcName, u16 ordinal)
{
    std::string key = funcName.empty() ? ("#" + std::to_string(ordinal)) : funcName;
    // GetProcAddress(h, MAKEINTRESOURCE(n)) arrives as "#n"; give known
    // ordinals their real name so the registry can find a handler.
    if (!funcName.empty() && funcName[0] == '#') {
        const u16 ord = (u16)std::strtoul(funcName.c_str() + 1, nullptr, 10);
        const std::string mapped = ordinalImportName(mod.name, ord);
        if (!mapped.empty()) key = mapped;
    }
    auto it = mod.funcs.find(key);
    if (it != mod.funcs.end()) return it->second;

    u64 addr = mod.base + 0x2000 + (u64)mod.nextStub * 0x20ull;
    mod.nextStub++;
    if (addr + 0x20 >= mod.base + mod.size) return 0;

    u8 stub[16] = {};
    if (is64_ && mod.name == "ntdll.dll" && starts_with(key, "Nt")) {
        u32 ssn = syscall_number(key);
        stub[0] = 0x4C; stub[1] = 0x8B; stub[2] = 0xD1; // mov r10, rcx
        stub[3] = 0xB8;                                  // mov eax, ssn
        std::memcpy(stub + 4, &ssn, 4);
        stub[8] = 0x0F; stub[9] = 0x05;                  // syscall
        stub[10] = 0xC3;                                 // ret
    } else {
        u32 id = (u32)((mod.base >> 4) + mod.nextStub);
        stub[0] = 0xB8;
        std::memcpy(stub + 1, &id, 4);
        stub[5] = 0xC3;
    }
    mem_.write(addr, stub, sizeof(stub));
    mod.funcs[key] = addr;
    stubAddrs_[stubKey(mod.name, key)] = addr;
    stubKeys_[addr] = stubKey(mod.name, key);
    buildModuleHeaders(mod);
    return addr;
}

u64 Machine::resolveImport(const std::string& module, const std::string& name, u16 ordinal)
{
    const std::string modName = canonicalModule(module);
    // A dependency shipped next to the sample (or seeded into the sandbox)
    // is a real PE: map it, run its DllMain, and bind real exports.
    if (moduleIndex_.find(modName) == moduleIndex_.end() &&
        !loadingModules_.count(modName)) {
        const std::string candidates[] = {
            "C:\\Windows\\System32\\" + modName,
            "C:\\Users\\" + profile_.userName + "\\Desktop\\" + modName,
            modName
        };
        for (const std::string& path : candidates) {
            if (!env_.readFile(path)) continue;
            loadingModules_.insert(modName);
            u64 loadedBase = 0;
            std::string err;
            const bool ok = loadLibraryGuest(path, loadedBase, err);
            loadingModules_.erase(modName);
            if (ok) break;
        }
    }
    FakeModule* mod = nullptr;
    auto mi = moduleIndex_.find(modName);
    if (mi != moduleIndex_.end()) mod = &modules_[mi->second];
    else mod = ensureModule(modName);
    if (!mod) return 0;

    if (mod->hasPe) {
        const u64 real = getProcAddress(mod->base, name.empty()
                                            ? ("#" + std::to_string(ordinal))
                                            : name);
        if (real) return real;
    }
    std::string func = name;
    if (func.empty()) func = ordinalImportName(modName, ordinal);
    return addStub(*mod, func, ordinal);
}

u64 Machine::getModuleBase(const std::string& name) const
{
    std::string key = lower_ascii(pathBasename(name));
    if (key.empty()) return imageBase_;
    auto it = moduleIndex_.find(key);
    if (it == moduleIndex_.end()) {
        if (starts_with(key, "api-ms-win-")) {
            auto k32 = moduleIndex_.find("kernel32.dll");
            if (k32 != moduleIndex_.end()) return modules_[k32->second].base;
        }
        return 0;
    }
    return modules_[it->second].base;
}

std::string Machine::moduleNameForAddress(u64 addr) const
{
    for (auto& m : modules_) {
        if (m.base && addr >= m.base && addr < m.base + m.size) return m.name;
    }
    return {};
}

u64 Machine::getProcAddress(u64 moduleBase, const std::string& funcName)
{
    FakeModule* mod = nullptr;
    for (auto& m : modules_) {
        if (m.base == moduleBase) { mod = &m; break; }
    }
    if (!mod) return 0;

    if (mod->hasPe) {
        u16 ord = 0;
        bool haveOrd = false;
        if (!funcName.empty() && funcName[0] == '#') {
            ord = (u16)std::strtoul(funcName.c_str() + 1, nullptr, 10);
            haveOrd = true;
        }
        const PeExport* ex = haveOrd
            ? PeLoader::findExport(mod->pe, "", ord)
            : PeLoader::findExport(mod->pe, funcName, 0);
        if (!ex && !haveOrd) {
            for (auto& e : mod->pe.exports)
                if (!e.name.empty() && lower_ascii(e.name) == lower_ascii(funcName)) { ex = &e; break; }
        }
        if (ex) {
            if (ex->forwarded) {
                size_t dot = ex->forward.find('.');
                if (dot != std::string::npos) {
                    std::string targetModule = ex->forward.substr(0, dot);
                    std::string targetFunc = ex->forward.substr(dot + 1);
                    if (!starts_with(lower_ascii(targetModule), "api-ms-")) targetModule += ".dll";
                    u64 b = getModuleBase(targetModule);
                    if (b) return getProcAddress(b, targetFunc);
                    return resolveImport(targetModule, targetFunc, 0);
                }
            }
            return mod->base + ex->rva;
        }
        return 0;
    }

    auto f = mod->funcs.find(funcName);
    if (f != mod->funcs.end()) return f->second;
    if (!funcName.empty() && funcName[0] == '#') {
        const u16 ordinal = (u16)std::strtoul(funcName.c_str() + 1, nullptr, 10);
        const std::string mapped = ordinalImportName(mod->name, ordinal);
        if (!mapped.empty()) {
            auto g = mod->funcs.find(mapped);
            if (g != mod->funcs.end()) return g->second;
        }
    }
    // Resolve case-insensitively when requested.
    for (auto& kv : mod->funcs)
        if (lower_ascii(kv.first) == lower_ascii(funcName)) return kv.second;
    return addStub(*mod, funcName, 0);
}

bool Machine::loadLibraryGuest(const std::string& guestPath, u64& base, std::string& err)
{
    std::string key = lower_ascii(pathBasename(guestPath));
    auto it = moduleIndex_.find(key);
    if (it != moduleIndex_.end()) {
        base = modules_[it->second].base;
        return true;
    }
    auto data = env_.readFile(guestPath);
    if (!data) data = env_.readFile("C:\\Windows\\System32\\" + guestPath);
    if (!data) { err = "file not found"; return false; }
    PeImage pe;
    if (!PeLoader::parseBuffer(*data, guestPath, pe, err)) return false;
    PeLoader::ImportResolver resolver =
        [this](const std::string& module, const std::string& name, u16 ordinal) -> u64 {
            return resolveImport(module, name, ordinal);
        };
    if (!PeLoader::mapImage(mem_, pe, resolver, err)) return false;

    FakeModule m;
    m.name = lower_ascii(pathBasename(guestPath));
    m.fullPath = guestPath;
    m.base = pe.imageBase;
    m.size = pe.sizeOfImage;
    m.entryPoint = pe.imageBase + pe.entryPointRva;
    m.systemModule = false;
    m.hasPe = true;
    m.pe = std::move(pe);
    base = m.base;
    modules_.push_back(std::move(m));
    moduleIndex_[modules_.back().name] = modules_.size() - 1;

    // A guest-loaded DLL runs its TLS callbacks and DllMain(DLL_PROCESS_ATTACH)
    // before LoadLibrary returns, exactly like the Windows loader.
    FakeModule& loaded = modules_.back();
    for (u64 cb : loaded.pe.tlsCallbacks) {
        bool ok = false;
        callGuestFunction(cb, {base, 1, 0}, 4000000, &ok);
        if (!ok) break;
    }
    if (loaded.pe.isDll && loaded.entryPoint) {
        bool ok = false;
        callGuestFunction(loaded.entryPoint, {base, 1, 0}, 4000000, &ok);
        (void)ok;
    }
    return true;
}

bool Machine::freeLibraryGuest(u64 base)
{
    for (size_t i = 0; i < modules_.size(); i++) {
        if (modules_[i].base == base && !modules_[i].systemModule) {
            mem_.unmap(base, modules_[i].size);
            moduleIndex_.erase(modules_[i].name);
            modules_.erase(modules_.begin() + i);
            return true;
        }
    }
    return false;
}

u64 Machine::bumpArenaAlloc(u64 size, u64 align)
{
    if (align < 1) align = 1;
    arenaNext_ = (arenaNext_ + align - 1) & ~(align - 1);
    if (arenaNext_ + size > arenaEnd_) return 0;
    u64 va = arenaNext_;
    arenaNext_ += size;
    return va;
}

void Machine::writeGuestPtr(u64 addr, u64 value)
{
    if (is64_) mem_.write<u64>(addr, value);
    else mem_.write<u32>(addr, (u32)value);
}

u64 Machine::readGuestPtr(u64 addr) const
{
    u64 v = 0;
    if (is64_) mem_.read(addr, v);
    else {
        u32 v32 = 0;
        mem_.read(addr, v32);
        v = v32;
    }
    return v;
}

u64 Machine::buildUnicodeString(const std::string& utf8)
{
    std::wstring w = utf8_to_utf16(utf8);
    u64 buf = bumpArenaAlloc((w.size() + 1) * 2, 2);
    u64 rec = bumpArenaAlloc(is64_ ? 16 : 8, 4);
    if (!buf || !rec) return 0;
    if (!w.empty()) write_utf16_units(mem_, buf, w, w.size());
    mem_.write<u16>(buf + w.size() * 2, 0);
    mem_.write<u16>(rec, (u16)(w.size() * 2));
    mem_.write<u16>(rec + 2, (u16)((w.size() + 1) * 2));
    if (is64_) mem_.write<u32>(rec + 4, 0);
    writeGuestPtr(rec + (is64_ ? 8 : 4), buf);
    return rec;
}

void Machine::writeUnicodeString(u64 recordVa, const std::string& utf8)
{
    std::wstring w = utf8_to_utf16(utf8);
    u64 buf = bumpArenaAlloc((w.size() + 1) * 2, 2);
    if (!buf || !recordVa) return;
    if (!w.empty()) write_utf16_units(mem_, buf, w, w.size());
    mem_.write<u16>(buf + w.size() * 2, 0);
    mem_.write<u16>(recordVa, (u16)(w.size() * 2));
    mem_.write<u16>(recordVa + 2, (u16)((w.size() + 1) * 2));
    if (is64_) mem_.write<u32>(recordVa + 4, 0);
    writeGuestPtr(recordVa + (is64_ ? 8 : 4), buf);
}

void Machine::writeUnicodeStringInline(u64 fieldVa, const std::string& utf8)
{
    std::wstring w = utf8_to_utf16(utf8);
    u64 buf = bumpArenaAlloc((w.size() + 1) * 2, 2);
    if (!buf || !fieldVa) return;
    if (!w.empty()) write_utf16_units(mem_, buf, w, w.size());
    mem_.write<u16>(buf + w.size() * 2, 0);
    mem_.write<u16>(fieldVa, (u16)(w.size() * 2));
    mem_.write<u16>(fieldVa + 2, (u16)((w.size() + 1) * 2));
    if (is64_) mem_.write<u32>(fieldVa + 4, 0);
    writeGuestPtr(fieldVa + (is64_ ? 8 : 4), buf);
}

void Machine::buildLdrData()
{
    ldr_ = PEB_ARENA + 0x1000;
    const int ps = is64_ ? 8 : 4;
    if (is64_) {
        mem_.write<u32>(ldr_, 0x40);
        mem_.write<u8>(ldr_ + 4, 0);
        const u64 headOffs[3] = {0x10, 0x20, 0x30};
        for (u64 h : headOffs) {
            mem_.write<u64>(ldr_ + h, ldr_ + h);
            mem_.write<u64>(ldr_ + h + 8, ldr_ + h);
        }
    } else {
        mem_.write<u32>(ldr_, 0x24);
        mem_.write<u8>(ldr_ + 4, 0);
        const u64 headOffs[3] = {0x0C, 0x14, 0x1C};
        for (u64 h : headOffs) {
            mem_.write<u32>(ldr_ + h, (u32)(ldr_ + h));
            mem_.write<u32>(ldr_ + h + 4, (u32)(ldr_ + h));
        }
    }

    auto insertTail = [&](u64 headOffset, int linkOffset, u64 entry) {
        const u64 head = ldr_ + headOffset;
        const u64 tail = readGuestPtr(head + ps);
        writeGuestPtr(entry + linkOffset, head);
        writeGuestPtr(entry + linkOffset + ps, tail);
        writeGuestPtr(tail, entry + linkOffset);
        writeGuestPtr(head + ps, entry + linkOffset);
    };

    std::vector<FakeModule*> ordered;
    for (auto& m : modules_) {
        if (m.name == "sandbox") continue;
        ordered.push_back(&m);
    }
    std::sort(ordered.begin(), ordered.end(), [](FakeModule* a, FakeModule* b) {
        if (a->base == b->base) return false;
        return a->base < b->base;
    });
    // Put the main image first, as the loader does.
    for (size_t i = 0; i < ordered.size(); i++) {
        if (ordered[i]->base == imageBase_) {
            std::rotate(ordered.begin(), ordered.begin() + i, ordered.begin() + i + 1);
            break;
        }
    }

    for (FakeModule* m : ordered) {
        u64 entry = bumpArenaAlloc(is64_ ? 0x100 : 0x80, 16);
        if (!entry) break;
        std::string baseName = m->name;
        std::string fullPath = m->fullPath.empty()
                                   ? ("C:\\Windows\\System32\\" + baseName)
                                   : m->fullPath;
        if (m->base == imageBase_) fullPath = sampleWindowsPath_;

        if (is64_) {
            // LDR_DATA_TABLE_ENTRY embeds UNICODE_STRING by value at +0x48 and
            // +0x58. Storing a pointer here makes Length/MaxLength read the pointer
            // bits and leaves Buffer zero.
            writeUnicodeStringInline(entry + 0x48, fullPath);
            writeUnicodeStringInline(entry + 0x58, baseName);

            mem_.write<u64>(entry + 0x00, entry + 0x00);
            mem_.write<u64>(entry + 0x08, entry + 0x00);
            mem_.write<u64>(entry + 0x10, entry + 0x10);
            mem_.write<u64>(entry + 0x18, entry + 0x10);
            mem_.write<u64>(entry + 0x20, entry + 0x20);
            mem_.write<u64>(entry + 0x28, entry + 0x20);
            mem_.write<u64>(entry + 0x30, m->base);
            mem_.write<u64>(entry + 0x38, m->entryPoint ? m->entryPoint : (m->base + 0x1000));
            mem_.write<u32>(entry + 0x40, (u32)m->size);
            mem_.write<u32>(entry + 0x68, 0x00005002);
            mem_.write<u16>(entry + 0x6C, 0xFFFF);
            mem_.write<u32>(entry + 0x80, image_.timestamp);

            insertTail(0x10, 0x00, entry);
            insertTail(0x20, 0x10, entry);
            insertTail(0x30, 0x20, entry);
        } else {
            writeUnicodeStringInline(entry + 0x24, fullPath);
            writeUnicodeStringInline(entry + 0x2C, baseName);

            mem_.write<u32>(entry + 0x00, (u32)entry);
            mem_.write<u32>(entry + 0x04, (u32)entry);
            mem_.write<u32>(entry + 0x08, (u32)(entry + 0x08));
            mem_.write<u32>(entry + 0x0C, (u32)(entry + 0x08));
            mem_.write<u32>(entry + 0x10, (u32)(entry + 0x10));
            mem_.write<u32>(entry + 0x14, (u32)(entry + 0x10));
            mem_.write<u32>(entry + 0x18, (u32)m->base);
            mem_.write<u32>(entry + 0x1C, (u32)(m->entryPoint ? m->entryPoint : (m->base + 0x1000)));
            mem_.write<u32>(entry + 0x20, (u32)m->size);
            mem_.write<u32>(entry + 0x34, 0x00005002);
            mem_.write<u16>(entry + 0x38, 0xFFFF);
            mem_.write<u32>(entry + 0x44, image_.timestamp);

            insertTail(0x0C, 0x00, entry);
            insertTail(0x14, 0x08, entry);
            insertTail(0x1C, 0x10, entry);
        }
    }
}

void Machine::buildModuleHeaders(FakeModule& mod)
{
    if (!mod.systemModule || mod.name == "sandbox" || mod.size < 0x100000) return;
    const u64 base = mod.base;
    const u32 exportRva = 0x80000;
    const u32 offFuncs = 0x1000, offNames = 0x2000, offOrds = 0x3000, offStrings = 0x4000;

    // Keep the header page and export arrays clean between rebuilds.
    mem_.zero(base, 0x400);
    mem_.zero(base + exportRva, 0x4000);

    mem_.write<u16>(base + 0x00, 0x5A4D);
    mem_.write<u32>(base + 0x3C, 0x80);
    mem_.write<u32>(base + 0x80, 0x00004550);
    mem_.write<u16>(base + 0x84, is64_ ? 0x8664 : 0x014C); // machine
    mem_.write<u16>(base + 0x86, 1);            // sections
    mem_.write<u32>(base + 0x88, 0x5F000000);   // timestamp
    mem_.write<u16>(base + 0x94, is64_ ? 0x00F0 : 0x00E0); // SizeOfOptionalHeader
    mem_.write<u16>(base + 0x96, is64_ ? 0x2022 : 0x2102);

    const u32 opt = 0x98;
    const u32 optSize = is64_ ? 0x00F0 : 0x00E0;
    const u32 dirBase = is64_ ? 0x0070 : 0x0060;
    mem_.write<u16>(base + opt + 0x00, is64_ ? 0x20B : 0x10B);
    mem_.write<u8>(base + opt + 0x02, 14);
    mem_.write<u8>(base + opt + 0x03, 0);
    mem_.write<u32>(base + opt + 0x10, 0x1000); // entry
    mem_.write<u32>(base + opt + 0x14, 0x1000); // base of code
    if (is64_) mem_.write<u64>(base + opt + 0x18, base);
    else mem_.write<u32>(base + opt + 0x1C, (u32)base);
    mem_.write<u32>(base + opt + 0x20, 0x1000); // section align
    mem_.write<u32>(base + opt + 0x24, 0x200);  // file align
    mem_.write<u16>(base + opt + 0x28, 10);     // OS major
    mem_.write<u16>(base + opt + 0x2A, 0);
    mem_.write<u16>(base + opt + 0x2C, 10);     // image major
    mem_.write<u16>(base + opt + 0x2E, 0);
    mem_.write<u16>(base + opt + 0x30, 6);      // subsystem major
    mem_.write<u16>(base + opt + 0x32, 0);
    mem_.write<u32>(base + opt + 0x38, mod.size); // SizeOfImage
    mem_.write<u32>(base + opt + 0x3C, 0x400);  // SizeOfHeaders
    mem_.write<u16>(base + opt + 0x44, 2);      // GUI
    mem_.write<u16>(base + opt + 0x46, 0x8160); // dll characteristics
    if (is64_) {
        mem_.write<u64>(base + opt + 0x48, 0x100000);
        mem_.write<u64>(base + opt + 0x50, 0x1000);
        mem_.write<u64>(base + opt + 0x58, 0x100000);
        mem_.write<u64>(base + opt + 0x60, 0x1000);
        mem_.write<u32>(base + opt + 0x6C, 16); // NumberOfRvaAndSizes
    } else {
        mem_.write<u32>(base + opt + 0x48, 0x100000);
        mem_.write<u32>(base + opt + 0x4C, 0x1000);
        mem_.write<u32>(base + opt + 0x50, 0x100000);
        mem_.write<u32>(base + opt + 0x54, 0x1000);
        mem_.write<u32>(base + opt + 0x5C, 16); // NumberOfRvaAndSizes
    }

    // Section table: one executable .text covering the module.
    u32 sec = opt + optSize;
    const char name[8] = {'.', 't', 'e', 'x', 't', 0, 0, 0};
    mem_.write(base + sec, name, 8);
    mem_.write<u32>(base + sec + 0x08, 0xFF000);
    mem_.write<u32>(base + sec + 0x0C, 0x1000);
    mem_.write<u32>(base + sec + 0x24, 0x60000020); // code|execute|read

    // Export directory and arrays.
    std::vector<std::pair<std::string, u64>> funcs;
    funcs.reserve(mod.funcs.size());
    for (auto& kv : mod.funcs) funcs.emplace_back(kv.first, kv.second);

    u32 stringRva = exportRva + offStrings;
    std::string dllName = mod.name;
    u32 dllNameRva = stringRva;
    stringRva += (u32)dllName.size() + 1;
    std::vector<u32> nameRvas;
    nameRvas.reserve(funcs.size());
    for (auto& f : funcs) {
        nameRvas.push_back(stringRva);
        stringRva += (u32)f.first.size() + 1;
    }

    u64 edir = base + exportRva;
    mem_.write<u32>(edir + 0x04, 0x5F000000);
    mem_.write<u32>(edir + 0x0C, dllNameRva);
    mem_.write<u32>(edir + 0x10, 1); // ordinal base
    mem_.write<u32>(edir + 0x14, (u32)funcs.size());
    mem_.write<u32>(edir + 0x18, (u32)funcs.size());
    mem_.write<u32>(edir + 0x1C, exportRva + offFuncs);
    mem_.write<u32>(edir + 0x20, exportRva + offNames);
    mem_.write<u32>(edir + 0x24, exportRva + offOrds);

    for (u32 i = 0; i < funcs.size(); i++) {
        mem_.write<u32>(base + exportRva + offFuncs + i * 4, (u32)(funcs[i].second - base));
        mem_.write<u32>(base + exportRva + offNames + i * 4, nameRvas[i]);
        mem_.write<u16>(base + exportRva + offOrds + i * 2, (u16)i);
    }
    mem_.write(base + exportRva + offStrings, dllName.data(), dllName.size() + 1);
    u32 pos = exportRva + offStrings + (u32)dllName.size() + 1;
    for (auto& f : funcs) {
        mem_.write(base + pos, f.first.data(), f.first.size() + 1);
        pos += (u32)f.first.size() + 1;
    }
    u32 dirSize = pos - exportRva;
    mem_.write<u32>(base + opt + dirBase, exportRva); // data dir[0] RVA
    mem_.write<u32>(base + opt + dirBase + 4, dirSize);
}

bool Machine::setupProcess()
{
    peb_ = PEB_ARENA;
    arenaBase_ = PEB_ARENA;
    arenaEnd_ = PEB_ARENA + PEB_ARENA_SIZE;
    arenaNext_ = PEB_ARENA + 0x20000;
    ldr_ = PEB_ARENA + 0x1000;
    processParams_ = PEB_ARENA + 0x2000;
    heapHeader_ = PEB_ARENA + 0x4000;

    // Heap header fields anti-debug checks read.
    mem_.write<u32>(heapHeader_ + 0x00, 0xEEFFEEFFu);
    // _HEAP.Flags/ForceFlags are at 0x40/0x44 on x86 and 0x70/0x74 on x64.
    mem_.write<u32>(heapHeader_ + (is64_ ? 0x70 : 0x40), 0x00000002); // HEAP_GROWABLE
    mem_.write<u32>(heapHeader_ + (is64_ ? 0x74 : 0x44), 0x00000000); // ForceFlags
    mem_.write<u32>(heapHeader_ + 0x18, 0x00000002);
    processHeap_ = heapHeader_;

    if (!processHeapHandle_) {
        HandleInfo ph;
        ph.type = HandleInfo::Heap;
        ph.desc = "process heap";
        ph.access = 0x01000000;
        processHeapHandle_ = env_.allocHandle(ph);
    }

    mem_.write<u8>(peb_ + 0x02, 0);       // BeingDebugged
    if (is64_) {
        mem_.write<u64>(peb_ + 0x10, imageBase_);
        mem_.write<u64>(peb_ + 0x18, ldr_);
        mem_.write<u64>(peb_ + 0x20, processParams_);
        mem_.write<u64>(peb_ + 0x30, processHeap_);
        mem_.write<u32>(peb_ + 0xBC, 0);      // NtGlobalFlag
        mem_.write<u32>(peb_ + 0x118, 10);    // OSMajorVersion
        mem_.write<u32>(peb_ + 0x11C, 0);     // OSMinorVersion
        mem_.write<u32>(peb_ + 0x120, 19045); // OSBuildNumber
        mem_.write<u32>(peb_ + 0x124, 2);     // OSPlatformId
        mem_.write<u32>(peb_ + 0x128, image_.subsystem);
        mem_.write<u32>(peb_ + 0x12C, 6);
        mem_.write<u32>(peb_ + 0x130, 1);
        mem_.write<u32>(peb_ + 0xE8, 1);      // NumberOfHeaps
        mem_.write<u32>(peb_ + 0xEC, 16);     // MaximumNumberOfHeaps
        mem_.write<u64>(peb_ + 0xF0, peb_ + 0x600); // ProcessHeaps
        mem_.write<u64>(peb_ + 0x600, heapHeader_);
        mem_.write<u32>(peb_ + 0x2C0, 1);     // SessionId
    } else {
        mem_.write<u32>(peb_ + 0x08, (u32)imageBase_);
        mem_.write<u32>(peb_ + 0x0C, (u32)ldr_);
        mem_.write<u32>(peb_ + 0x10, (u32)processParams_);
        mem_.write<u32>(peb_ + 0x18, (u32)processHeap_);
        mem_.write<u32>(peb_ + 0x68, 0);      // NtGlobalFlag
        mem_.write<u32>(peb_ + 0x88, 1);      // NumberOfHeaps
        mem_.write<u32>(peb_ + 0x8C, 16);     // MaximumNumberOfHeaps
        mem_.write<u32>(peb_ + 0x90, (u32)(peb_ + 0x600));
        mem_.write<u32>(peb_ + 0xA4, 10);     // OSMajorVersion
        mem_.write<u32>(peb_ + 0xA8, 0);      // OSMinorVersion
        mem_.write<u32>(peb_ + 0xAC, 19045);  // OSBuildNumber
        mem_.write<u32>(peb_ + 0xB0, 2);      // OSPlatformId
        mem_.write<u32>(peb_ + 0xB4, image_.subsystem);
        mem_.write<u32>(peb_ + 0xB8, 6);
        mem_.write<u32>(peb_ + 0xBC, 1);
        mem_.write<u32>(peb_ + 0x600, (u32)heapHeader_);
        mem_.write<u32>(peb_ + 0x1D4, 1);     // SessionId
    }

    buildLdrData();

    // RTL_USER_PROCESS_PARAMETERS
    mem_.write<u32>(processParams_ + 0x00, 0x1000);
    mem_.write<u32>(processParams_ + 0x04, 0x1000);
    mem_.write<u32>(processParams_ + 0x08, 0);
    mem_.write<u32>(processParams_ + 0x0C, 0);
    if (is64_) {
        mem_.write<u64>(processParams_ + 0x10, 0);
        mem_.write<u64>(processParams_ + 0x20, 0);
        mem_.write<u64>(processParams_ + 0x28, 0);
        mem_.write<u64>(processParams_ + 0x30, 0);
        writeUnicodeString(processParams_ + 0x38, env_.currentDir());
        mem_.write<u64>(processParams_ + 0x48, 0);
        writeUnicodeString(processParams_ + 0x50, "C:\\Windows\\system32");
        writeUnicodeString(processParams_ + 0x60, sampleWindowsPath_);
        writeUnicodeString(processParams_ + 0x70, commandLine_);
        writeUnicodeString(processParams_ + 0xB0, pathBasename(sampleWindowsPath_));
        writeUnicodeString(processParams_ + 0xC0, "Winsta0\\Default");
        writeUnicodeString(processParams_ + 0xD0, "WinSta0\\Default");
    } else {
        mem_.write<u32>(processParams_ + 0x10, 0);
        mem_.write<u32>(processParams_ + 0x14, 0);
        mem_.write<u32>(processParams_ + 0x18, 0);
        mem_.write<u32>(processParams_ + 0x1C, 0);
        mem_.write<u32>(processParams_ + 0x20, 0);
        writeUnicodeString(processParams_ + 0x24, env_.currentDir());
        mem_.write<u32>(processParams_ + 0x2C, 0);
        writeUnicodeString(processParams_ + 0x30, "C:\\Windows\\system32");
        writeUnicodeString(processParams_ + 0x38, sampleWindowsPath_);
        writeUnicodeString(processParams_ + 0x40, commandLine_);
        writeUnicodeString(processParams_ + 0x70, pathBasename(sampleWindowsPath_));
        writeUnicodeString(processParams_ + 0x78, "Winsta0\\Default");
        writeUnicodeString(processParams_ + 0x80, "WinSta0\\Default");
    }

    std::wstring envBlock;
    auto addEnv = [&](const std::string& k, const std::string& v) {
        std::wstring line = utf8_to_utf16(k + "=" + v);
        envBlock += line;
        envBlock.push_back(L'\0');
    };
    addEnv("SystemRoot", "C:\\Windows");
    addEnv("windir", "C:\\Windows");
    addEnv("TEMP", "C:\\Users\\" + profile_.userName + "\\AppData\\Local\\Temp");
    addEnv("TMP", "C:\\Users\\" + profile_.userName + "\\AppData\\Local\\Temp");
    addEnv("USERNAME", profile_.userName);
    addEnv("COMPUTERNAME", profile_.computerName);
    addEnv("USERPROFILE", "C:\\Users\\" + profile_.userName);
    addEnv("APPDATA", "C:\\Users\\" + profile_.userName + "\\AppData\\Roaming");
    addEnv("LOCALAPPDATA", "C:\\Users\\" + profile_.userName + "\\AppData\\Local");
    addEnv("ProgramData", "C:\\ProgramData");
    addEnv("ProgramFiles", "C:\\Program Files");
    addEnv("ProgramFiles(x86)", "C:\\Program Files (x86)");
    addEnv("CommonProgramFiles", "C:\\Program Files\\Common Files");
    addEnv("HOMEDRIVE", "C:");
    addEnv("HOMEPATH", "\\Users\\" + profile_.userName);
    addEnv("COMSPEC", "C:\\Windows\\System32\\cmd.exe");
    addEnv("PATH", "C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\Wbem;"
                   "C:\\Windows\\System32\\WindowsPowerShell\\v1.0");
    addEnv("OS", "Windows_NT");
    addEnv("PROCESSOR_ARCHITECTURE", is64_ ? "AMD64" : "x86");
    addEnv("NUMBER_OF_PROCESSORS", std::to_string(profile_.processorCount));
    addEnv("SESSIONNAME", "Console");
    envBlock.push_back(L'\0');
    u64 envVa = bumpArenaAlloc((envBlock.size() + 1) * 2, 2);
    if (envVa) {
        mem_.write(envVa, envBlock.data(), envBlock.size() * 2);
        mem_.write<u16>(envVa + envBlock.size() * 2, 0);
        writeGuestPtr(processParams_ + (is64_ ? 0x80 : 0x48), envVa);
    }
    return true;
}

u64 Machine::createTeb(u32 tid, u64 stackLow, u64 stackHigh)
{
    if (tebArenaNext_ + 0x2000 > TEB_ARENA + TEB_ARENA_SIZE) return 0;
    u64 teb = tebArenaNext_;
    tebArenaNext_ += 0x2000;
    mem_.map(teb, 0x2000, PERM_RW);
    buildTeb(teb, tid, stackLow, stackHigh);
    return teb;
}

void Machine::buildTeb(u64 teb, u32 tid, u64 stackLow, u64 stackHigh)
{
    if (is64_) {
        mem_.write<u64>(teb + 0x00, 0xFFFFFFFFFFFFFFFFull); // ExceptionList
        mem_.write<u64>(teb + 0x08, stackHigh);
        mem_.write<u64>(teb + 0x10, stackLow);
        mem_.write<u64>(teb + 0x18, 0);
        mem_.write<u64>(teb + 0x20, 0);
        mem_.write<u64>(teb + 0x28, 0);
        mem_.write<u64>(teb + 0x30, teb);
        mem_.write<u32>(teb + 0x40, processId_);
        mem_.write<u32>(teb + 0x44, tid);
        mem_.write<u64>(teb + 0x58, 0);
        mem_.write<u64>(teb + 0x60, peb_);
        mem_.write<u32>(teb + 0x68, 0);
        for (int i = 0; i < 64; i++) mem_.write<u64>(teb + 0x1480 + i * 8ull, 0);
    } else {
        mem_.write<u32>(teb + 0x00, 0xFFFFFFFFu); // ExceptionList
        mem_.write<u32>(teb + 0x04, (u32)stackHigh);
        mem_.write<u32>(teb + 0x08, (u32)stackLow);
        mem_.write<u32>(teb + 0x0C, 0);
        mem_.write<u32>(teb + 0x10, 0);
        mem_.write<u32>(teb + 0x14, 0);
        mem_.write<u32>(teb + 0x18, (u32)teb);
        mem_.write<u32>(teb + 0x20, processId_);
        mem_.write<u32>(teb + 0x24, tid);
        mem_.write<u32>(teb + 0x2C, 0);
        mem_.write<u32>(teb + 0x30, (u32)peb_);
        mem_.write<u32>(teb + 0x34, 0);
        for (int i = 0; i < 64; i++) mem_.write<u32>(teb + 0xE10 + i * 4ull, 0);
    }
}

void Machine::initStaticTls(u64 teb)
{
    if (!teb || !image_.tlsIndexVa || image_.tlsRawEnd <= image_.tlsRawStart) return;
    const u32 index = 0;
    if (!tlsIndexAssigned_) {
        mem_.write<u32>(image_.tlsIndexVa, index);
        tlsIndexAssigned_ = true;
    }
    const u64 rawSize = image_.tlsRawEnd - image_.tlsRawStart;
    const u64 total = rawSize + image_.tlsZeroFill;
    u64 block = allocGuest(std::max<u64>(total, 1));
    if (!block) return;
    if (rawSize) {
        std::vector<u8> raw((size_t)rawSize);
        if (mem_.read(image_.tlsRawStart, raw.data(), raw.size()))
            mem_.write(block, raw.data(), raw.size());
    }
    if (image_.tlsZeroFill) mem_.zero(block + rawSize, image_.tlsZeroFill);
    const int ps = is64_ ? 8 : 4;
    u64 array = allocGuest(64ull * ps, false);
    if (!array) return;
    mem_.zero(array, 64ull * ps);
    if (is64_) {
        mem_.write<u64>(array + index * 8ull, block);
        mem_.write<u64>(teb + 0x58, array);
    } else {
        mem_.write<u32>(array + index * 4ull, (u32)block);
        mem_.write<u32>(teb + 0x2C, (u32)array);
    }
}

void Machine::setupMainStackAndEntry()
{
    u32 tid = processId_;
    u64 teb = createTeb(tid, stackLow_, stackTop_);
    initStaticTls(teb);
    GuestThread t;
    t.id = tid;
    t.teb = teb;
    t.stackBase = stackLow_;
    t.stackSize = stackTop_ - stackLow_;
    t.main = true;
    t.name = "main";
    t.regs = Registers{};
    t.regs.rflags = 0x202;
    t.regs.gpr[RAX] = 0;
    t.regs.rip = entryPoint_;
    t.handle = env_.allocHandle([&] {
        HandleInfo h;
        h.type = HandleInfo::Thread;
        h.desc = "main thread";
        h.tid = tid;
        h.pid = processId_;
        return h;
    }());

    tlsQueue_ = managed_ ? std::vector<u64>{} : image_.tlsCallbacks;
    tlsIndex_ = 0;
    const u64 stackTop = stackTop_ - ENTRY_STACK_HEADROOM;
    if (managed_) {
        // Managed IL cannot be executed by the native interpreter. Park on the
        // process sentinel so a Run ends cleanly with a distinct status instead
        // of fetching the PE header at RVA 0.
        t.regs.gpr[RSP] = stackTop;
        if (is64_) mem_.write<u64>(t.regs.gpr[RSP], processSentinel_);
        else mem_.write<u32>(t.regs.gpr[RSP], (u32)processSentinel_);
        t.regs.rip = processSentinel_;
        t.regs.gpr[RAX] = 0xC0000001u; // STATUS_UNSUCCESSFUL
        t.regs.gsbase = is64_ ? teb : 0;
        threads_.push_back(t);
        activeThread_ = 0;
        cpu_.reset(t.regs.rip, t.regs.gpr[RSP], is64_ ? 0 : teb);
        cpu_.r = t.regs;
        return;
    }
    if (!tlsQueue_.empty()) {
        t.regs.rip = tlsQueue_[0];
        if (is64_) {
            t.regs.gpr[RCX] = imageBase_;
            t.regs.gpr[RDX] = 1; // DLL_PROCESS_ATTACH
            t.regs.gpr[R8] = 0;
            t.regs.gpr[RSP] = stackTop;
            mem_.write<u64>(t.regs.gpr[RSP], tlsSentinel_);
        } else {
            t.regs.gpr[RSP] = stackTop;
            mem_.write<u32>(t.regs.gpr[RSP], (u32)tlsSentinel_);
            mem_.write<u32>(t.regs.gpr[RSP] + 4, (u32)imageBase_);
            mem_.write<u32>(t.regs.gpr[RSP] + 8, 1);
            mem_.write<u32>(t.regs.gpr[RSP] + 12, 0);
        }
    } else {
        t.regs.gpr[RSP] = stackTop;
        // A DLL entry point is DllMain: it gets the module handle and
        // DLL_PROCESS_ATTACH. Without this, a packed DLL stub takes the
        // "detach" path and jumps into an image that was never unpacked.
        const bool dllEntry = image_.isDll;
        if (is64_) {
            mem_.write<u64>(t.regs.gpr[RSP], processSentinel_);
            if (dllEntry) {
                t.regs.gpr[RCX] = imageBase_;
                t.regs.gpr[RDX] = 1; // DLL_PROCESS_ATTACH
                t.regs.gpr[R8] = 0;
            }
        } else {
            mem_.write<u32>(t.regs.gpr[RSP], (u32)processSentinel_);
            if (dllEntry) {
                mem_.write<u32>(t.regs.gpr[RSP] + 4, (u32)imageBase_);
                mem_.write<u32>(t.regs.gpr[RSP] + 8, 1);
                mem_.write<u32>(t.regs.gpr[RSP] + 12, 0);
            }
        }
        atMainEntry_ = true;
    }
    threads_.push_back(t);
    activeThread_ = 0;
    t.regs.gsbase = is64_ ? teb : 0;
    t.regs.fsbase = is64_ ? 0 : teb;
    cpu_.reset(t.regs.rip, t.regs.gpr[RSP], is64_ ? 0 : teb);
    cpu_.r = t.regs;
}

u64 Machine::allocGuest(u64 size, bool exec)
{
    if (size == 0) size = PAGE_SIZE;
    const u64 rounded = (size + PAGE_SIZE - 1) & PAGE_MASK;
    if (mem_.bytes_allocated() + rounded > guestMemoryLimit_) return 0;
    u8 perm = exec ? PERM_RWX : PERM_RW;
    const u64 hi = is64_ ? 0x00007FF000000000ull : 0x000000007FFF0000ull;
    auto va = mem_.alloc(size, 0x0000000002000000ull, hi, perm);
    if (!va) return 0;
    allocs_[*va] = (size + PAGE_SIZE - 1) & PAGE_MASK;
    return *va;
}

u64 Machine::allocGuestAt(u64 addr, u64 size, bool exec)
{
    if (size == 0) size = PAGE_SIZE;
    const u64 rounded = (size + PAGE_SIZE - 1) & PAGE_MASK;
    if (mem_.bytes_allocated() + rounded > guestMemoryLimit_) return 0;
    u8 perm = exec ? PERM_RWX : PERM_RW;
    if (!mem_.alloc_at(addr, size, perm)) return 0;
    allocs_[addr] = (size + PAGE_SIZE - 1) & PAGE_MASK;
    return addr;
}

bool Machine::freeGuest(u64 addr)
{
    auto it = allocs_.find(addr);
    if (it == allocs_.end()) {
        // Allow freeing by any address inside an allocation.
        for (auto i = allocs_.begin(); i != allocs_.end(); ++i) {
            if (addr >= i->first && addr < i->first + i->second) { it = i; break; }
        }
    }
    if (it == allocs_.end()) return false;
    u64 base = it->first;
    u64 size = it->second;
    mem_.unmap(base, size);
    allocs_.erase(it);
    return true;
}

bool Machine::protectGuest(u64 addr, u64 size, u32 winProtect)
{
    u8 perm = PERM_READ;
    switch (winProtect & 0xFF) {
    case 0x01: perm = PERM_NONE; break;
    case 0x02: perm = PERM_READ; break;
    case 0x04: case 0x08: perm = PERM_RW; break;
    case 0x10: perm = PERM_EXEC; break;
    case 0x20: perm = PERM_RX; break;
    case 0x40: perm = PERM_RWX; break;
    case 0x80: perm = PERM_READ; break;
    default: perm = PERM_RW; break;
    }
    return mem_.protect(addr, size, perm);
}

u32 Machine::protectOfGuest(u64 addr) const
{
    u8 p = mem_.perm_at(addr);
    if (p == PERM_NONE) return 0x01;
    if (p == PERM_READ) return 0x02;
    if (p == PERM_RW) return 0x04;
    if (p == PERM_EXEC) return 0x10;
    if (p == PERM_RX) return 0x20;
    if (p == PERM_RWX) return 0x40;
    return 0x04;
}

u64 Machine::allocationSize(u64 addr) const
{
    for (auto it = allocs_.begin(); it != allocs_.end(); ++it) {
        if (addr >= it->first && addr < it->first + it->second)
            return it->second - (addr - it->first);
    }
    return 0;
}

bool Machine::isMemoryReadable(u64 addr, size_t size) const
{
    for (size_t i = 0; i < size; i += PAGE_SIZE) {
        if (!(mem_.perm_at(addr + i) & PERM_READ)) return false;
    }
    u8 last = mem_.perm_at(addr + size - 1);
    return (last & PERM_READ) != 0;
}

GuestThread* Machine::activeThread()
{
    if (activeThread_ < 0 || (size_t)activeThread_ >= threads_.size()) return nullptr;
    return &threads_[activeThread_];
}

const GuestThread* Machine::activeThread() const
{
    if (activeThread_ < 0 || (size_t)activeThread_ >= threads_.size()) return nullptr;
    return &threads_[activeThread_];
}

u64 Machine::teb() const
{
    if (const GuestThread* t = activeThread()) return t->teb;
    return 0;
}

u32 Machine::currentThreadId() const
{
    if (const GuestThread* t = activeThread()) return t->id;
    return 0;
}

u64 Machine::currentThreadHandle() const
{
    if (const GuestThread* t = activeThread()) return t->handle;
    return 0;
}

u64 Machine::createGuestThread(u64 start, u64 param, u64 stackSize, u32& tid, bool main)
{
    if (stackSize == 0) stackSize = 0x100000;
    stackSize = std::clamp<u64>(stackSize, 0x10000, 0x1000000);
    u64 stack = allocGuest(stackSize);
    if (!stack) return 0;
    u64 top = stack + stackSize;
    tid = (u32)env_.nextTid();
    u64 teb = createTeb(tid, stack, top);
    if (!teb) { freeGuest(stack); return 0; }
    initStaticTls(teb);

    GuestThread t;
    t.id = tid;
    t.teb = teb;
    t.stackBase = stack;
    t.stackSize = stackSize;
    t.startRoutine = start;
    t.startParam = param;
    t.main = main;
    t.name = "thread-" + std::to_string(tid);
    t.regs = Registers{};
    t.regs.rflags = 0x202;
    t.regs.rip = start;
    if (is64_) {
        t.regs.gpr[RSP] = top - ENTRY_STACK_HEADROOM;
        t.regs.gpr[RCX] = param;
        mem_.write<u64>(t.regs.gpr[RSP], threadSentinel_);
        t.regs.gsbase = teb;
    } else {
        t.regs.gpr[RSP] = top - ENTRY_STACK_HEADROOM;
        mem_.write<u32>(t.regs.gpr[RSP], (u32)threadSentinel_);
        mem_.write<u32>(t.regs.gpr[RSP] + 4, (u32)param);
        t.regs.fsbase = teb;
    }
    t.handle = env_.allocHandle([&] {
        HandleInfo h;
        h.type = HandleInfo::Thread;
        h.desc = "thread " + std::to_string(tid);
        h.tid = tid;
        h.pid = processId_;
        return h;
    }());
    threads_.push_back(std::move(t));
    return threads_.back().handle;
}

void Machine::markThreadDead(GuestThread& t, u32 code)
{
    t.alive = false;
    t.exitCode = code;
    t.sleeping = false;
    if (t.main) {
        finished_ = true;
        exitCode_ = code;
    }
}

void Machine::exitCurrentThread(u32 code)
{
    GuestThread* t = activeThread();
    if (!t) return;
    markThreadDead(*t, code);
    switchPending_ = true;
}

void Machine::terminateThread(u32 tid, u32 code)
{
    for (auto& t : threads_) {
        if (t.id == tid) {
            markThreadDead(t, code);
            if (t.main) finished_ = true;
            if (&t == activeThread()) switchPending_ = true;
            return;
        }
    }
}

void Machine::sleepThreadMs(u64 ms)
{
    GuestThread* t = activeThread();
    if (!t) return;
    t->sleeping = true;
    t->wakeTick = tickCountMs() + ms;
    tsc_ += ms * 3600000ull;
    switchPending_ = true;
}

void Machine::yield()
{
    switchPending_ = true;
}

void Machine::switchThread()
{
    switchPending_ = false;
    if (threads_.empty()) { finished_ = true; return; }
    GuestThread* cur = activeThread();
    if (cur && cur->alive) cur->regs = cpu_.r;

    u64 now = tickCountMs();
    for (size_t step = 1; step <= threads_.size(); step++) {
        size_t idx = (activeThread_ + step) % threads_.size();
        GuestThread& t = threads_[idx];
        if (!t.alive) continue;
        if (t.sleeping && t.wakeTick > now) continue;
        t.sleeping = false;
        activeThread_ = (int)idx;
        cpu_.r = t.regs;
        cpu_.r.fsbase = is64_ ? 0 : t.teb;
        cpu_.r.gsbase = is64_ ? t.teb : 0;
        instrSinceSwitch_ = 0;
        return;
    }

    u64 earliest = ~0ull;
    for (auto& t : threads_)
        if (t.alive && t.sleeping && t.wakeTick < earliest) earliest = t.wakeTick;
    if (earliest == ~0ull) {
        // No runnable threads at all.
        bool anyAlive = false;
        for (auto& t : threads_) anyAlive |= t.alive;
        if (!anyAlive) finished_ = true;
        return;
    }
    if (earliest > now) tsc_ += (earliest - now) * 3600000ull;
    now = tickCountMs();
    for (auto& t : threads_)
        if (t.alive && t.sleeping && t.wakeTick <= now) t.sleeping = false;
    switchThread();
}

void Machine::noteReceivedData(u64 addr, u64 len, bool placeholder)
{
    if (!addr || !len) return;
    received_.push_back({addr, len, placeholder});
    if (received_.size() > 64) received_.erase(received_.begin());
}

bool Machine::inReceivedData(u64 addr) const
{
    for (const ReceivedRange& r : received_)
        if (addr >= r.addr && addr < r.addr + r.len) return true;
    return false;
}

bool Machine::placeholderAt(u64 addr) const
{
    for (const ReceivedRange& r : received_)
        if (r.placeholder && addr >= r.addr && addr < r.addr + r.len) return true;
    return false;
}

void Machine::notice(const std::string& text)
{
    notices_.push_back(text);
    if (notices_.size() > 4096) {
        notices_.erase(notices_.begin(), notices_.begin() + 2048);
        noticeDrain_ = noticeDrain_ > 2048 ? noticeDrain_ - 2048 : 0;
    }
}

std::vector<std::string> Machine::takeNotices()
{
    std::vector<std::string> out;
    if (noticeDrain_ >= notices_.size()) return out;
    out.assign(notices_.begin() + (long)noticeDrain_, notices_.end());
    noticeDrain_ = notices_.size();
    return out;
}

void Machine::neutralisePlaceholder()
{
    // The stager called into the reply buffer. With no capture armed the buffer
    // holds a synthetic body, so unwinding is the honest outcome: the payload
    // was reached, it just is not emulatable data.
    u64 rsp = cpu_.r.gpr[RSP];
    u64 retAddr = 0;
    if (!mem_.read(rsp, retAddr) || !retAddr) {
        faulted_ = true;
        error_ = "execution reached a placeholder network reply with no return"
                 " address";
        annotateFault();
        return;
    }
    if (++placeholderUnwinds_ > 64) {
        faulted_ = true;
        error_ = "placeholder network reply re-entered more than 64 times";
        return;
    }
    u64 entry = cpu_.r.rip;
    cpu_.r.gpr[RSP] = rsp + 8;
    cpu_.r.rip = retAddr;
    cpu_.r.gpr[RAX] = 0;
    char buf[160];
    std::snprintf(buf, sizeof(buf),
                  "neutralised placeholder network reply at 0x%llx,"
                  " returned to 0x%llx with RAX=0",
                  (unsigned long long)entry, (unsigned long long)retAddr);
    notice(buf);
}

void Machine::autoArmNetworkResponse()
{
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path sample(samplePath_);
    fs::path dir = sample.parent_path();
    if (dir.empty()) dir = fs::current_path(ec);
    const std::string base = sample.filename().string();

    std::vector<fs::path> candidates;
    // Per-sample sidecars win: they name the exact capture for this binary.
    for (const char* suffix : {".net", ".net_response.bin", ".payload.bin", ".c2"})
        candidates.push_back(dir / (base + suffix));
    candidates.push_back(dir / "net_response.bin");
    if (const char* env = std::getenv("X64SANDBOX_NET_DIR")) {
        fs::path edir(env);
        candidates.push_back(edir / "net_response.bin");
        candidates.push_back(edir / (base + ".net"));
    }
    for (const fs::path& c : candidates) {
        if (!fs::is_regular_file(c, ec)) continue;
        std::ifstream in(c, std::ios::binary);
        if (!in) continue;
        std::vector<u8> bytes((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
        if (bytes.empty() || bytes.size() > 8u * 1024 * 1024) continue;
        if (!env_.writeFile("C:\\sandbox\\net_response.bin", bytes)) continue;
        notice("network payload armed from " + c.string() + " (" +
               std::to_string(bytes.size()) + " bytes)");
        return;
    }
}

void Machine::annotateFault()
{
    if (error_.empty()) return;
    if (!inReceivedData(cpu_.faultRip())) return;
    // A stager that jumps into its own socket buffer has no payload unless a
    // response was replayed; say which file turns the fault into a clean run.
    error_ += " (executing bytes returned by recv; arm a captured payload with"
              " --net-response <file> or write C:\\sandbox\\net_response.bin)";
}

void Machine::runSlice(int budget)
{
    if (!loaded_ || faulted_ || finished_ || stopRequested_) return;
    if (clr_) {
        if (clr_->finished()) {
            finished_ = true;
            exitCode_ = clr_->exitCode();
            return;
        }
        if (clr_->faulted()) {
            faulted_ = true;
            error_ = clr_->faultText();
            return;
        }
        clr_->run((u64)std::max(budget, 0));
        for (const std::string& n : clr_->takeNotices()) notice(n);
        if (clr_->finished()) {
            finished_ = true;
            exitCode_ = clr_->exitCode();
        } else if (clr_->faulted()) {
            faulted_ = true;
            error_ = clr_->faultText();
        }
        return;
    }
    updateKuser();
    for (int i = 0; i < budget; i++) {
        GuestThread* t = activeThread();
        if (!t || !t->alive) {
            switchThread();
            t = activeThread();
            if (!t || !t->alive) {
                if (finished_) return;
                continue;
            }
        }
        if (onBreakpoint_ && onBreakpoint_(cpu_.r.rip)) {
            breakHit_ = true;
            breakRip_ = cpu_.r.rip;
            return;
        }
        if (placeholderAt(cpu_.r.rip)) {
            neutralisePlaceholder();
            if (faulted_) return;
            continue;
        }
        instrSinceSwitch_++;
        bool ok = cpu_.step();
        tsc_ += 4 + (cpu_.seq() & 3);
        if (!ok) {
            const std::string& err = cpu_.lastError();
            if (err.rfind("HLT", 0) == 0) {
                finished_ = true;
            } else {
                faulted_ = true;
                error_ = err;
                annotateFault();
            }
            return;
        }
        if (switchPending_) switchThread();
        else if (instrSinceSwitch_ > 50000 && threads_.size() > 1) switchThread();
        if (finished_ || faulted_) return;
        if ((cpu_.seq() & 0xFFFF) == 0) {
            updateKuser();
            if (mem_.bytes_allocated() > guestMemoryLimit_) {
                faulted_ = true;
                error_ = "guest memory limit exceeded (" +
                         std::to_string(guestMemoryLimit_ / (1024 * 1024)) + " MiB)";
                return;
            }
        }
    }
}

void Machine::stop()
{
    stopRequested_ = true;
}

u64 Machine::callGuestFunction(u64 fn, const std::vector<u64>& args,
                               u32 maxInstructions, bool* ok)
{
    if (ok) *ok = false;
    if (!fn || callDepth_ > 4) return 0;
    Registers saved = cpu_.r;
    bool savedPending = switchPending_;
    callDepth_++;

    u64 base = 0;
    if (is64_) {
        base = (cpu_.r.gpr[RSP] & ~0xFull) - 0x28;
        mem_.write<u64>(base, guestCallSentinel_);
        cpu_.r.gpr[RSP] = base;
        static const int argRegs[4] = {RCX, RDX, R8, R9};
        for (int i = 0; i < 4; i++)
            cpu_.r.gpr[argRegs[i]] = i < (int)args.size() ? args[(size_t)i] : 0;
    } else {
        // Win32 stdcall: push arguments right-to-left, then the return
        // sentinel. The callee's ret pops the sentinel.
        base = (u32)cpu_.r.gpr[RSP] & ~0xFull;
        for (size_t i = args.size(); i-- > 0;) {
            base -= 4;
            mem_.write<u32>(base, (u32)args[i]);
        }
        base -= 4;
        mem_.write<u32>(base, (u32)guestCallSentinel_);
        cpu_.r.gpr[RSP] = base;
    }
    u64 retVal = 0;
    cpu_.r.rip = fn;
    bool failed = false;
    for (u32 i = 0; i < maxInstructions; i++) {
        if (cpu_.r.rip == guestCallSentinel_) { retVal = cpu_.r.gpr[RAX]; break; }
        if (faulted_ || finished_) { failed = true; break; }
        if (placeholderAt(cpu_.r.rip)) {
            neutralisePlaceholder();
            if (faulted_) { failed = true; break; }
            continue;
        }
        if (!cpu_.step()) { failed = true; faulted_ = true; error_ = cpu_.lastError(); annotateFault(); break; }
        tsc_ += 5;
    }
    callDepth_--;
    cpu_.r = saved;
    switchPending_ = savedPending;
    if (ok) *ok = !failed;
    return retVal;
}

bool Machine::threadAlive(u32 tid) const
{
    for (const GuestThread& t : threads_)
        if (t.id == tid) return t.alive;
    return false;
}

u32 Machine::threadExitCode(u32 tid) const
{
    for (const GuestThread& t : threads_)
        if (t.id == tid) return t.alive ? 259u : t.exitCode;
    return 259u;
}

bool Machine::runThreadUntilExit(u32 tid, u32 maxInstructions)
{
    if (threadRunDepth_ > 4) return false;
    int target = -1;
    for (size_t i = 0; i < threads_.size(); i++)
        if (threads_[i].id == tid) { target = (int)i; break; }
    if (target < 0) return true;
    if (!threads_[target].alive) return true;

    Registers saved = cpu_.r;
    int savedActive = activeThread_;
    bool savedPending = switchPending_;
    bool failed = false;
    threadRunDepth_++;
    for (u32 i = 0; i < maxInstructions; i++) {
        GuestThread& t = threads_[target];
        if (!t.alive) break;
        if (t.sleeping) {
            u64 now = tickCountMs();
            if (t.wakeTick > now) tsc_ += (t.wakeTick - now) * 3600000ull;
            t.sleeping = false;
        }
        activeThread_ = target;
        cpu_.r = t.regs;
        cpu_.r.fsbase = is64_ ? 0 : t.teb;
        cpu_.r.gsbase = is64_ ? t.teb : 0;
        if (placeholderAt(cpu_.r.rip)) {
            neutralisePlaceholder();
            if (faulted_) { failed = true; break; }
            t.regs = cpu_.r;
            continue;
        }
        if (!cpu_.step()) {
            if (!cpu_.lastError().empty() && cpu_.lastError().rfind("HLT", 0) != 0) {
                faulted_ = true;
                error_ = cpu_.lastError();
                annotateFault();
            }
            failed = true;
            break;
        }
        threads_[target].regs = cpu_.r;
        tsc_ += 5;
        if (finished_) break;
    }
    threadRunDepth_--;
    activeThread_ = savedActive;
    cpu_.r = saved;
    switchPending_ = savedPending;
    (void)failed;
    return !threads_[target].alive;
}

MachineSnapshot Machine::snapshot() const
{
    MachineSnapshot s;
    for (int i = 0; i < 16; i++) {
        s.gpr[i] = cpu_.r.gpr[i];
        s.xmmLo[i] = cpu_.r.xmm[i].lo;
    }
    s.rip = cpu_.r.rip;
    s.rflags = cpu_.r.rflags;
    s.fsbase = cpu_.r.fsbase;
    s.gsbase = cpu_.r.gsbase;
    s.mxcsr = cpu_.r.mxcsr;
    s.instructions = cpu_.instructions();
    s.tickMs = tickCountMs();
    s.tsc = tsc_;
    s.processId = processId_;
    s.activeThreadId = currentThreadId();
    s.threadCount = (u32)threads_.size();
    s.running = !finished_ && !faulted_;
    s.faulted = faulted_;
    s.finished = finished_;
    s.error = error_;
    for (auto& t : threads_) {
        std::string line = "#" + std::to_string(t.id) + " " + t.name +
                           " RIP=" + hex(cpu_.r.rip) +
                           (t.alive ? "" : " (exited)") +
                           (t.sleeping ? " (sleeping)" : "");
        s.threadSummary.push_back(std::move(line));
    }
    return s;
}

std::vector<TraceEntry> Machine::takeTrace()
{
    std::vector<TraceEntry> out;
    out.swap(traceBuf_);
    return out;
}

std::vector<TraceEntry> Machine::recentTrace(size_t maxEntries) const
{
    std::vector<TraceEntry> out;
    size_t n = std::min(maxEntries, traceHistory_.size());
    out.assign(traceHistory_.end() - (long)n, traceHistory_.end());
    return out;
}

std::vector<ApiCallRecord> Machine::recentApiCalls(size_t maxEntries) const
{
    std::vector<ApiCallRecord> out;
    size_t n = std::min(maxEntries, apiLog_.size());
    out.assign(apiLog_.end() - (long)n, apiLog_.end());
    return out;
}

std::vector<TraceEntry> Machine::traceSnapshot() const
{
    std::vector<TraceEntry> out;
    out.assign(traceHistory_.begin(), traceHistory_.end());
    return out;
}

std::vector<ApiCallRecord> Machine::allApiCalls() const
{
    return apiLog_;
}

std::vector<GuestThread> Machine::threadsSnapshot() const
{
    return threads_;
}

std::vector<Machine::ModuleInfo> Machine::modulesSnapshot() const
{
    std::vector<ModuleInfo> out;
    out.reserve(modules_.size());
    for (auto& m : modules_) {
        ModuleInfo mi;
        mi.name = m.name;
        mi.path = m.fullPath;
        mi.base = m.base;
        mi.size = m.size;
        mi.entryPoint = m.entryPoint;
        mi.exports = m.funcs.size();
        out.push_back(std::move(mi));
    }
    return out;
}

std::vector<ApiCallRecord> Machine::takeApiCalls()
{
    std::vector<ApiCallRecord> out;
    if (apiDrain_ >= apiLog_.size()) return out;
    out.assign(apiLog_.begin() + (long)apiDrain_, apiLog_.end());
    apiDrain_ = apiLog_.size();
    if (apiLog_.size() > 100000) {
        apiLog_.erase(apiLog_.begin(), apiLog_.begin() + 50000);
        apiDrain_ = apiLog_.size();
    }
    return out;
}

std::vector<MemoryString> Machine::scanStrings(size_t maxStrings) const
{
    std::vector<MemoryString> out;
    auto pages = mem_.pages();
    std::vector<u8> buf(PAGE_SIZE);
    for (auto& [pageNo, perm] : pages) {
        if (!(perm & PERM_READ)) continue;
        if (!mem_.read(pageNo, buf.data(), PAGE_SIZE)) continue;

        size_t i = 0;
        while (i < PAGE_SIZE) {
            if (buf[i] >= 0x20 && buf[i] < 0x7F) {
                size_t j = i;
                while (j < PAGE_SIZE && buf[j] >= 0x20 && buf[j] < 0x7F) j++;
                if (j - i >= 5) {
                    MemoryString ms;
                    ms.addr = pageNo + i;
                    ms.text = std::string((const char*)buf.data() + i, j - i);
                    out.push_back(std::move(ms));
                    if (out.size() >= maxStrings) return out;
                }
                i = j;
            } else i++;
        }

        i = 0;
        while (i + 4 < PAGE_SIZE) {
            bool ok = true;
            size_t j = i;
            std::string w;
            while (j + 1 < PAGE_SIZE) {
                u8 lo = buf[j], hi = buf[j + 1];
                if (hi != 0 || lo < 0x20 || lo >= 0x7F) break;
                w.push_back((char)lo);
                j += 2;
            }
            (void)ok;
            if (w.size() >= 4) {
                MemoryString ms;
                ms.addr = pageNo + i;
                ms.text = std::move(w);
                ms.wide = true;
                out.push_back(std::move(ms));
                if (out.size() >= maxStrings) return out;
                i = j;
            } else {
                i += 2;
            }
        }
    }
    return out;
}

bool Machine::dumpMemory(const std::string& path, std::string& err) const
{
    return mem_.dump_flat(path, &err);
}

void Machine::setLastError(u32 e)
{
    env_.setLastError(e);
    u64 tebVa = teb();
    if (tebVa) mem_.write<u32>(tebVa + (is64_ ? 0x68 : 0x34), e);
}

void Machine::syncLastError()
{
    u64 tebVa = teb();
    if (tebVa) mem_.write<u32>(tebVa + (is64_ ? 0x68 : 0x34), env_.lastError());
}

u64 Machine::tlsGet(size_t slot) const
{
    u64 tebVa = teb();
    if (!tebVa || slot >= 64) return 0;
    u64 v = 0;
    if (is64_) mem_.read(tebVa + 0x1480 + slot * 8, v);
    else {
        u32 v32 = 0;
        mem_.read(tebVa + 0xE10 + slot * 4, v32);
        v = v32;
    }
    return v;
}

void Machine::tlsSet(size_t slot, u64 v)
{
    u64 tebVa = teb();
    if (!tebVa || slot >= 64) return;
    if (is64_) mem_.write(tebVa + 0x1480 + slot * 8, v);
    else mem_.write<u32>(tebVa + 0xE10 + slot * 4, (u32)v);
}

bool Machine::invokeApi(const std::string& module, const std::string& name, u64* argv,
                        int argc, u64& result)
{
    const std::string mod = canonicalModule(module);
    const ApiDef* def = registry_.find(mod, name);
    u64 raw[16] = {};
    for (int i = 0; i < argc && i < 16; i++) raw[i] = argv[i];
    bool unimplemented = false;
    if (def && def->handler) {
        result = def->handler(*this, raw);
    } else {
        unimplemented = true;
        result = 0;
        env_.setLastError(127);
    }
    std::string argsText = def ? format_api_args(*this, *def, raw)
                               : format_unknown_args(*this, raw, std::min(argc, 8));
    std::string resultText;
    if (def && def->returnsNtStatus) resultText = hex((u32)result) + " " + ntstatus_name((u32)result);
    else if (def && def->returnsBool) resultText = result ? "TRUE" : "FALSE";
    else resultText = hex(result) + " (" + std::to_string((s64)result) + ")";
    logApi(def ? def->module : mod, def ? def->name : name, argsText, resultText, result,
           unimplemented, raw, (size_t)std::min(argc, 16));
    return !unimplemented;
}

std::string Machine::managedStateJson() const
{
    if (!clr_) return "{}";
    return clr_->stateJson();
}

std::string Machine::managedReportText() const
{
    if (!clr_) return {};
    return clr_->reportText(true);
}

void Machine::logApi(const std::string& module, const std::string& name,
                     const std::string& args, const std::string& resultText,
                     u64 result, bool unimplemented,
                     const u64* rawArgs, size_t rawCount)
{
    ApiCallRecord r;
    r.seq = ++apiSeq_;
    r.tick = tickCountMs();
    r.threadId = currentThreadId();
    r.rip = cpu_.r.rip;
    r.module = module;
    r.name = name;
    r.args = args;
    r.resultText = resultText;
    r.result = result;
    r.unimplemented = unimplemented;
    if (rawArgs && rawCount) r.rawArgs.assign(rawArgs, rawArgs + rawCount);
    apiLog_.push_back(std::move(r));
    if (apiLog_.size() > 200000) {
        apiLog_.erase(apiLog_.begin(), apiLog_.begin() + 100000);
        apiDrain_ = apiDrain_ > 100000 ? apiDrain_ - 100000 : 0;
    }
}

bool Machine::apiCallBySeq(u64 seq, ApiCallRecord& out) const
{
    if (apiLog_.empty()) return false;
    // The log is append-only, so the newest records are the likely target.
    for (size_t i = apiLog_.size(); i-- > 0;) {
        if (apiLog_[i].seq < seq) break;
        if (apiLog_[i].seq == seq) { out = apiLog_[i]; return true; }
    }
    return false;
}

bool Machine::apiCallArgs(u64 seq, std::vector<ApiArgInfo>& out) const
{
    out.clear();
    ApiCallRecord r;
    if (!apiCallBySeq(seq, r) || r.rawArgs.empty()) return false;
    Machine& self = const_cast<Machine&>(*this);
    const ApiDef* def = registry_.find(r.module, r.name);
    if (def) {
        out = describe_api_args(self, *def, r.rawArgs.data());
    } else {
        out = describe_unknown_args(self, r.rawArgs.data(),
                                    (int)std::min<size_t>(r.rawArgs.size(), 8));
    }
    return true;
}

bool Machine::handleStub(u64 addr)
{
    if (addr == threadSentinel_) {
        exitCurrentThread((u32)cpu_.r.gpr[RAX]);
        return true;
    }
    if (addr == processSentinel_) {
        finished_ = true;
        exitCode_ = (u32)cpu_.r.gpr[RAX];
        return true;
    }
    if (addr == tlsSentinel_) {
        tlsIndex_++;
        if (tlsIndex_ < tlsQueue_.size()) {
            cpu_.r.rip = tlsQueue_[tlsIndex_];
            cpu_.r.gpr[RSP] = stackTop_ - ENTRY_STACK_HEADROOM;
            if (is64_) {
                mem_.write<u64>(cpu_.r.gpr[RSP], tlsSentinel_);
                cpu_.r.gpr[RCX] = imageBase_;
                cpu_.r.gpr[RDX] = 1;
                cpu_.r.gpr[R8] = 0;
            } else {
                mem_.write<u32>(cpu_.r.gpr[RSP], (u32)tlsSentinel_);
                mem_.write<u32>(cpu_.r.gpr[RSP] + 4, (u32)imageBase_);
                mem_.write<u32>(cpu_.r.gpr[RSP] + 8, 1);
                mem_.write<u32>(cpu_.r.gpr[RSP] + 12, 0);
            }
        } else {
            cpu_.r.rip = entryPoint_;
            cpu_.r.gpr[RSP] = stackTop_ - ENTRY_STACK_HEADROOM;
            if (is64_) {
                mem_.write<u64>(cpu_.r.gpr[RSP], processSentinel_);
                if (image_.isDll) {
                    cpu_.r.gpr[RCX] = imageBase_;
                    cpu_.r.gpr[RDX] = 1; // DLL_PROCESS_ATTACH
                    cpu_.r.gpr[R8] = 0;
                } else {
                    cpu_.r.gpr[RCX] = 0;
                }
            } else {
                mem_.write<u32>(cpu_.r.gpr[RSP], (u32)processSentinel_);
                if (image_.isDll) {
                    mem_.write<u32>(cpu_.r.gpr[RSP] + 4, (u32)imageBase_);
                    mem_.write<u32>(cpu_.r.gpr[RSP] + 8, 1);
                    mem_.write<u32>(cpu_.r.gpr[RSP] + 12, 0);
                }
            }
            atMainEntry_ = true;
        }
        return true;
    }

    auto it = stubKeys_.find(addr);
    if (it == stubKeys_.end()) return false;

    std::string key = it->second;
    size_t bang = key.find('!');
    std::string module = bang == std::string::npos ? key : key.substr(0, bang);
    std::string name = bang == std::string::npos ? "" : key.substr(bang + 1);

    u64 rsp = cpu_.r.gpr[RSP];
    u64 argv[16] = {};
    const ApiDef* def = registry_.find(module, name);
    int argc = def ? (int)def->params.size() : 0;
    if (is64_) {
        argv[0] = cpu_.r.gpr[RCX];
        argv[1] = cpu_.r.gpr[RDX];
        argv[2] = cpu_.r.gpr[R8];
        argv[3] = cpu_.r.gpr[R9];
        for (int i = 4; i < 16; i++) {
            u64 v = 0;
            mem_.read(rsp + 0x28 + (u64)(i - 4) * 8, v);
            argv[i] = v;
        }
    } else {
        // Win32 stdcall/cdecl: every argument is a 32-bit stack slot starting
        // above the return address.
        for (int i = 0; i < 16; i++) {
            u32 v = 0;
            if (!mem_.read<u32>(rsp + 4 + (u64)i * 4, v)) break;
            argv[i] = v;
        }
    }

    bool unimplemented = false;
    u64 result = 0;
    if (def && def->handler) {
        result = def->handler(*this, argv);
    } else {
        unimplemented = true;
        if (module == "ntdll.dll" || starts_with(name, "Nt")) result = 0xC0000002u;
        else result = 0;
        env_.setLastError(127);
    }

    std::string argsText;
    if (def) argsText = format_api_args(*this, *def, argv);
    else argsText = format_unknown_args(*this, argv, is64_ ? 4 : 8);
    bool nt = (def && def->returnsNtStatus) ||
              module == "ntdll.dll" || starts_with(name, "Nt");
    std::string resultText;
    if (nt) resultText = hex((u32)result) + " " + ntstatus_name((u32)result);
    else if (def && def->returnsBool) resultText = result ? "TRUE" : "FALSE";
    else resultText = hex(result) + " (" + std::to_string((s64)result) + ")";
    logApi(module, name, argsText, resultText, result, unimplemented,
           argv, def ? std::min<size_t>(def->params.size(), 16) : (is64_ ? 4 : 8));

    u64 retAddr = 0;
    if (!mem_.read(rsp, &retAddr, is64_ ? 8 : 4)) {
        faulted_ = true;
        error_ = "API return address unreadable";
        return true;
    }
    if (is64_) {
        cpu_.set_reg(RAX, 8, result);
        cpu_.r.rip = retAddr;
        cpu_.r.gpr[RSP] = rsp + 8;
    } else {
        // cdecl callers clean their own arguments; stdcall APIs clean here.
        const bool cdeclCall = module == "msvcrt.dll" || module == "ucrtbase.dll" ||
                               starts_with(name, "wsprintf") || starts_with(name, "wvsprintf") ||
                               starts_with(name, "sprintf") ||
                               starts_with(name, "vsnprintf") ||
                               starts_with(name, "_snprintf");
        const int clean = cdeclCall ? 0 : std::min(argc, 16);
        cpu_.set_reg(RAX, 4, (u32)result);
        cpu_.set_reg(RDX, 4, (u32)(result >> 32));
        cpu_.r.rip = (u32)retAddr;
        cpu_.r.gpr[RSP] = ((u32)rsp + 4 + (u32)clean * 4) & 0xFFFFFFFFull;
    }
    return true;
}

void Machine::handleSyscall(u32 ssn)
{    const SyscallEntry* ent = lookup_syscall(ssn);
    std::string name = ent ? ent->name : ("syscall_" + std::to_string(ssn));
    u64 rsp = cpu_.r.gpr[RSP];
    u64 argv[16] = {};
    argv[0] = cpu_.r.gpr[R10];
    argv[1] = cpu_.r.gpr[RDX];
    argv[2] = cpu_.r.gpr[R8];
    argv[3] = cpu_.r.gpr[R9];
    for (int i = 4; i < 16; i++) {
        u64 v = 0;
        mem_.read(rsp + 0x28 + (u64)(i - 4) * 8, v);
        argv[i] = v;
    }
    const ApiDef* def = ent ? registry_.find("ntdll.dll", name) : nullptr;
    bool unimplemented = false;
    u64 result = 0;
    if (def && def->handler) {
        result = def->handler(*this, argv);
    } else {
        unimplemented = true;
        result = 0xC0000002u;
    }

    std::string argsText;
    if (def) argsText = format_api_args(*this, *def, argv);
    else argsText = format_unknown_args(*this, argv, 4);
    logApi("ntdll.dll", name, argsText,
           hex((u32)result) + " " + ntstatus_name((u32)result), result, unimplemented,
           argv, def ? std::min<size_t>(def->params.size(), 16) : 4);

    cpu_.set_reg(RAX, 8, result);
    cpu_.r.rip = cpu_.r.gpr[RCX];
}

void Machine::handleInt2e(u32 ssn)
{
    // 32-bit int 2e: EAX=SSN, args on the guest stack after the return
    // address, return continues at the instruction after int 2e. The caller's
    // own ret cleans the stdcall arguments.
    const SyscallEntry* ent = lookup_syscall(ssn);
    std::string name = ent ? ent->name : ("syscall_" + std::to_string(ssn));
    const u64 rsp = cpu_.r.gpr[RSP];
    u64 argv[16] = {};
    for (int i = 0; i < 16; i++) {
        u32 v = 0;
        mem_.read<uint32_t>(rsp + 4 + (u64)i * 4, v);
        argv[i] = v;
    }
    const ApiDef* def = ent ? registry_.find("ntdll.dll", name) : nullptr;
    bool unimplemented = false;
    u64 result = 0;
    if (def && def->handler) {
        result = def->handler(*this, argv);
    } else {
        unimplemented = true;
        result = 0xC0000002u;
    }
    std::string argsText;
    if (def) argsText = format_api_args(*this, *def, argv);
    else argsText = format_unknown_args(*this, argv, 4);
    logApi("ntdll.dll", name, argsText,
           hex((u32)result) + " " + ntstatus_name((u32)result), result, unimplemented,
           argv, def ? std::min<size_t>(def->params.size(), 16) : 4);
    cpu_.set_reg(RAX, 4, (u32)result);
}

} // namespace emu
