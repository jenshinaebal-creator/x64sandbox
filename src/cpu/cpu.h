#pragma once

#include "common/memory.h"

#include <array>
#include <functional>
#include <string>

namespace emu {

namespace detail {
struct DecodeCtx;
struct RM;
} // namespace detail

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

// Instruction handler tables. Every opcode map is a flat 256-entry table of
// raw function pointers: one lookup per instruction, no allocation, no
// std::function. A mod replaces a single entry (or a whole map) and the
// dispatcher never notices.
//
//   0 = legacy one-byte map
//   1 = 0F map
//   2 = 0F 38 map
//   3 = 0F 3A map
enum HandlerMap : int {
    HMAP_LEGACY = 0,
    HMAP_0F = 1,
    HMAP_0F38 = 2,
    HMAP_0F3A = 3,
    HMAP_COUNT = 4,
};

class CPU {
public:
    explicit CPU(Memory& mem);

    using HandlerFn = bool (*)(CPU&);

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

    // Instruction-level mod seam. Consulted before fetch; returning true means
    // the hook consumed the step (it owns RIP and the instruction count).
    // Guarded by a plain bool so the unused path costs one branch.
    std::function<bool(CPU&)> onInstructionHook;
    bool hasInstructionHooks = false;

    // Handler table, indexed by [HandlerMap][opcode byte]. Public so a mod can
    // swap an instruction body, a whole map, or the dispatcher itself.
    HandlerFn handlers_[HMAP_COUNT][256] = {};

    // Installs `fn` at [map][index]. Returns false for an out-of-range map,
    // index >= 256, or a null handler; the table then stays untouched.
    bool setHandler(int map, unsigned index, HandlerFn fn);
    // Restores the built-in handler at [map][index].
    void resetHandler(int map, unsigned index);
    // Current entry, or nullptr for an out-of-range lookup.
    HandlerFn handlerAt(int map, unsigned index) const;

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

    // ---- instruction pipeline -------------------------------------------
    // step() is fetch -> decode -> execute. fetch() consumes prefixes and the
    // opcode byte, decode() resolves the handler map/index, execute() calls
    // the table entry. ctx_ points at step()'s DecodeCtx for the duration.
    bool fetch();
    bool decode();
    bool execute();
    void initHandlerTables();

    // Operand helpers shared by the handlers. They act on ctx_ so a handler
    // body is the original switch body with no context plumbing.
    int opsize() const;
    void T(std::string t);
    std::string regS(int idx, int size) const;
    std::string rmS(const detail::RM& m, int size) const;
    u64 getR(int idx, int size);
    void setR(int idx, int size, u64 v);
    bool read_rm(const detail::RM& m, int size, u64& v);
    bool write_rm(const detail::RM& m, int size, u64 v);
    u64 alu(int g, u64 a, u64 b, int size);
    void jmp_to(u64 target);
    void pushSized(u64 v, int n);
    u64 popSized(int n);

    // ---- one-byte map handlers ------------------------------------------
    bool op_alu_group();
    bool op_inc_r();
    bool op_dec_r();
    bool op_push_rr();
    bool op_pop_rr();
    bool op_pushad();
    bool op_popad();
    bool op_movsxd();
    bool op_push_imm();
    bool op_imul_rm_imm();
    bool op_push_imm8();
    bool op_imul_rm_imm8();
    bool op_jcc_rel8();
    bool op_grp1();
    bool op_test_rm_r();
    bool op_xchg_rm_r();
    bool op_mov_rm_r();
    bool op_mov_r_rm();
    bool op_mov_rm_sreg();
    bool op_mov_sreg_rm();
    bool op_lea();
    bool op_pop_rm();
    bool op_nop_xchg();
    bool op_cbw();
    bool op_cwd();
    bool op_fwait();
    bool op_pushfq();
    bool op_popfq();
    bool op_sahf();
    bool op_lahf();
    bool op_mov_moffs();
    bool op_movs();
    bool op_cmps();
    bool op_test_rax_imm();
    bool op_stos_lods_scas();
    bool op_mov_r8_imm8();
    bool op_mov_r_imm();
    bool op_grp2_shift();
    bool op_ret_imm16();
    bool op_ret();
    bool op_vex();
    bool op_mov_rm_imm();
    bool op_enter();
    bool op_leave();
    bool op_retf();
    bool op_int3();
    bool op_int();
    bool op_into();
    bool op_iret();
    bool op_legacy_only();
    bool op_salc();
    bool op_xlat();
    bool op_x87();
    bool op_loop();
    bool op_in_out();
    bool op_call_rel32();
    bool op_jmp_rel32();
    bool op_jmp_far();
    bool op_jmp_rel8();
    bool op_call_far();
    bool op_int1();
    bool op_hlt();
    bool op_cmc();
    bool op_grp3();
    bool op_clc();
    bool op_stc();
    bool op_cli();
    bool op_sti();
    bool op_cld();
    bool op_std();
    bool op_grp4();
    bool op_grp5();
    bool op_0f();
    bool op_invalid();

    // ---- escape-map dispatch defaults -----------------------------------
    // Every slot starts on the map dispatcher; overriding one slot replaces
    // exactly that instruction. The arm bodies live in cpu_sse.cpp.
    bool op_0f_dispatch();
    bool op_0f38_dispatch();
    bool op_0f3a_dispatch();

    // Handler binding. The table stores plain function pointers, so a member
    // instruction body is wrapped in a per-body thunk at compile time.
    template <bool (CPU::*M)()>
    static bool invokeThunk(CPU& c) { return (c.*M)(); }
    template <bool (CPU::*M)()>
    static HandlerFn bind() { return &invokeThunk<M>; }

    HandlerFn defaultHandlers_[HMAP_COUNT][256] = {};
    detail::DecodeCtx* ctx_ = nullptr;
    u8 pendingOpcode_ = 0;
    int pendingMap_ = HMAP_LEGACY;
    u8 pendingIndex_ = 0;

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
