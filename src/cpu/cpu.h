#pragma once

#include "common/memory.h"

#include <array>
#include <functional>
#include <string>

namespace emu {

struct Xmm {
    u64 lo = 0, hi = 0;
    // AVX upper 128 bits. Legacy SSE only touches lo/hi; VEX.128 writes zero
    // here and VEX.256 writes the second half of the ymm register.
    u64 upperLo = 0, upperHi = 0;
};

struct Registers {
    u64 gpr[16] = {};
    u64 rip = 0;
    u64 rflags = 0x202; // IF set, reserved bit 1
    u64 fsbase = 0;
    u64 gsbase = 0;
    Xmm xmm[16];
    u32 mxcsr = 0x1F80;
    // Aliasing a 64-bit slot through a double pointer is UB; the union gives
    // the interpreter a legal double view of the same 8 bytes.
    union X87Slot {
        u64 u;
        double d;
    };
    X87Slot x87[8] = {};
    int x87Top = 0;
    u16 fpuControl = 0x037F;
    u16 fpuStatus = 0;
};

enum GprIndex : int {
    RAX = 0, RCX = 1, RDX = 2, RBX = 3,
    RSP = 4, RBP = 5, RSI = 6, RDI = 7,
    R8 = 8, R9 = 9, R10 = 10, R11 = 11,
    R12 = 12, R13 = 13, R14 = 14, R15 = 15,
};

enum FlagBits : u64 {
    FLAG_CF = 1ull << 0,
    FLAG_PF = 1ull << 2,
    FLAG_AF = 1ull << 4,
    FLAG_ZF = 1ull << 6,
    FLAG_SF = 1ull << 7,
    FLAG_TF = 1ull << 8,
    FLAG_IF = 1ull << 9,
    FLAG_DF = 1ull << 10,
    FLAG_OF = 1ull << 11,
};

const char* gpr_name(int idx, int size);

struct TraceEntry {
    u64 rip = 0;
    u8 bytes[16] = {};
    int len = 0;
    std::string text;
    u64 seq = 0;
};

class CPU {
public:
    explicit CPU(Memory& mem);

    Registers r;

    void push(u64 v) { push64(v); }
    u64 pop() { return pop64(); }

    bool curRex_ = false;

    u64 seq() const { return seq_; }
    u64 instructions() const { return instrCount_; }
    const std::string& lastError() const { return lastError_; }
    u64 faultRip() const { return faultRip_; }
    bool halted() const { return halted_; }
    void reset(u64 rip, u64 rsp, u64 fsbase = 0);

    // Executes a single instruction. Returns false when execution stopped on a
    // fault or an explicit halt; lastError() then describes the stop reason.
    bool step();

    // Selects the instruction-set mode: true for PE32+ (long mode), false for
    // 32-bit PE images (compatibility mode with flat segments).
    void setMode64(bool mode64) { mode64_ = mode64; }
    bool mode64() const { return mode64_; }

    bool trace = false;
    std::function<void(const TraceEntry&)> onTrace;
    std::function<bool(u64 rip)> onApiStub;              // true when consumed
    std::function<void(u32 ssn)> onSyscall;
    std::function<void(u32 ssn)> onInt2e;              // 32-bit int 2e (stack args)              // syscall number in eax
    std::function<u64()> onRdtsc;                        // virtual time stamp
    std::function<void(u32 leaf, u32 sub, u32& a, u32& b, u32& c, u32& d)> onCpuid;
    std::function<bool(u64 target)> onCall;              // observe far calls
    std::function<void(u64 addr)> onExecutePage;         // execute tracking

    // Flag helpers
    bool cf() const { return (r.rflags & FLAG_CF) != 0; }
    bool pf() const { return (r.rflags & FLAG_PF) != 0; }
    bool zf() const { return (r.rflags & FLAG_ZF) != 0; }
    bool sf() const { return (r.rflags & FLAG_SF) != 0; }
    bool of() const { return (r.rflags & FLAG_OF) != 0; }
    bool df() const { return (r.rflags & FLAG_DF) != 0; }
    void setf(u64 f, bool on) { if (on) r.rflags |= f; else r.rflags &= ~f; }

    u64 get_reg(int idx, int size) const;
    void set_reg(int idx, int size, u64 v);
    u64 get_reg8(int idx) const;                        // honours AH/CH/DH/BH
    void set_reg8(int idx, u64 v);

    std::string disasmAt(u64 addr, int maxLen = 15) const; // static-ish preview

private:
    bool fault(const std::string& msg);
    void traceInsn(u64 rip, const u8* bytes, int len, const std::string& text);
    void push64(u64 v);
    u64  pop64();

    Memory& mem_;
    std::string lastError_;
    u64 faultRip_ = 0;
    u64 instrCount_ = 0;
    u64 seq_ = 0;
    bool halted_ = false;
    bool traceArmed_ = false;
    bool mode64_ = true;
};

} // namespace emu
