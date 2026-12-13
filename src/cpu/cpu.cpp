#include "cpu/cpu.h"
#include "cpu/cpu_internal.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace emu {

using namespace detail;

const char* gpr_name(int idx, int size)
{
    static const char* n64[16] = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                                  "r8","r9","r10","r11","r12","r13","r14","r15"};
    static const char* n32[16] = {"eax","ecx","edx","ebx","esp","ebp","esi","edi",
                                  "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"};
    static const char* n16[16] = {"ax","cx","dx","bx","sp","bp","si","di",
                                  "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"};
    static const char* n8[16]  = {"al","cl","dl","bl","spl","bpl","sil","dil",
                                  "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"};
    static const char* nh8[4]  = {"ah","ch","dh","bh"};
    int i = idx & 15;
    switch (size) {
    case 1: return (i >= 4 && i < 8) ? nh8[i - 4] : n8[i];
    case 2: return n16[i];
    case 4: return n32[i];
    default: return n64[i];
    }
}

CPU::CPU(Memory& mem) : mem_(mem)
{
    initHandlerTables();
    r = Registers{};
    r.rflags = 0x202;
}

void CPU::reset(u64 rip, u64 rsp, u64 fsbase)
{
    r = Registers{};
    r.rip = rip;
    r.gpr[RSP] = rsp;
    r.fsbase = fsbase;
    r.rflags = 0x202;
    r.mxcsr = 0x1F80;
    r.fpuControl = 0x037F;
    lastError_.clear();
    halted_ = false;
    instrCount_ = 0;
    faultRip_ = 0;
}

u64 CPU::get_reg(int idx, int size) const
{
    u64 v = r.gpr[idx & 15];
    if (size == 8) return v;
    if (size == 4) return v & 0xFFFFFFFFull;
    if (size == 2) return v & 0xFFFFull;
    return v & 0xFFull;
}

void CPU::set_reg(int idx, int size, u64 v)
{
    idx &= 15;
    if (size == 8) r.gpr[idx] = v;
    else if (size == 4) r.gpr[idx] = v & 0xFFFFFFFFull;
    else if (size == 2) r.gpr[idx] = (r.gpr[idx] & ~0xFFFFull) | (v & 0xFFFFull);
    else r.gpr[idx] = (r.gpr[idx] & ~0xFFull) | (v & 0xFFull);
}

u64 CPU::get_reg8(int idx) const
{
    int i = idx & 15;
    if (!curRex_ && i >= 4 && i < 8)
        return (r.gpr[i - 4] >> 8) & 0xFF;
    return r.gpr[i] & 0xFF;
}

void CPU::set_reg8(int idx, u64 v)
{
    int i = idx & 15;
    if (!curRex_ && i >= 4 && i < 8) {
        r.gpr[i - 4] = (r.gpr[i - 4] & ~0xFF00ull) | ((v & 0xFF) << 8);
        return;
    }
    r.gpr[i] = (r.gpr[i] & ~0xFFull) | (v & 0xFF);
}

bool CPU::fault(const std::string& msg)
{
    lastError_ = msg + " at RIP=" + hex(r.rip);
    faultRip_ = r.rip;
    return false;
}

void CPU::traceInsn(u64 rip, const u8* bytes, int len, const std::string& text)
{
    if (!trace || !onTrace) return;
    TraceEntry e;
    e.rip = rip;
    e.len = len;
    std::memcpy(e.bytes, bytes, (size_t)std::min(len, 16));
    e.text = text;
    e.seq = ++seq_;
    onTrace(e);
}

void CPU::push64(u64 v)
{
    if (mode64_) {
        r.gpr[RSP] -= 8;
        mem_.write(r.gpr[RSP], &v, 8);
    } else {
        const u32 sp = (u32)r.gpr[RSP] - 4;
        r.gpr[RSP] = sp;
        const u32 v32 = (u32)v;
        mem_.write(sp, &v32, 4);
    }
}

u64 CPU::pop64()
{
    if (mode64_) {
        u64 v = 0;
        mem_.read(r.gpr[RSP], &v, 8);
        r.gpr[RSP] += 8;
        return v;
    }
    const u32 sp = (u32)r.gpr[RSP];
    u32 v32 = 0;
    mem_.read(sp, &v32, 4);
    r.gpr[RSP] = sp + 4;
    return v32;
}

std::string CPU::disasmAt(u64 addr, int maxLen) const
{
    u8 b[16] = {};
    std::string s;
    for (int i = 0; i < maxLen && i < 16; i++) {
        if (!mem_.read(addr + i, &b[i], 1)) break;
        s += hex_pad(b[i], 2) + " ";
    }
    return s;
}

// ---------------------------------------------------------------------------
// Instruction pipeline: fetch -> decode -> execute.
//
// fetch()   consumes prefixes and the opcode byte into the decode buffer.
// decode()  resolves which handler map and opcode index apply.
// execute() calls handlers_[map][index] — one table lookup, no allocation.
// ---------------------------------------------------------------------------

bool CPU::fetch()
{
    auto& c = *ctx_;

    auto peek = [&](u8& b) -> bool {
        if (!(mem_.perm_at(c.ip) & PERM_EXEC)) return false;
        return mem_.read(c.ip, &b, 1);
    };

    // Prefix soup. REX is only meaningful as the last prefix group.
    for (;;) {
        u8 b = 0;
        if (!peek(b)) {
            c.faulted = true;
            c.fault = "instruction fetch fault";
            return false;
        }
        bool rexByte = mode64_ && (b >= 0x40 && b <= 0x4F);
        const bool legacyPrefix = b == 0x66 || b == 0x67 || b == 0xF0 ||
                                  b == 0xF2 || b == 0xF3 || b == 0x2E ||
                                  b == 0x36 || b == 0x3E || b == 0x26 ||
                                  b == 0x64 || b == 0x65;
        if (legacyPrefix && c.rexPresent) {
            // A legacy prefix after REX makes the REX byte inert.
            c.rexPresent = false;
            c.rex = 0;
        }
        if (b == 0x66) { c.op16 = true; c.fetch(b); }
        else if (b == 0x67) { c.addr32 = true; c.fetch(b); }
        else if (b == 0xF0) { c.lock = true; c.fetch(b); }
        else if (b == 0xF2) { c.repF2 = true; c.repF3 = false; c.fetch(b); }
        else if (b == 0xF3) { c.repF3 = true; c.repF2 = false; c.fetch(b); }
        else if (b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26) { c.fetch(b); }
        else if (b == 0x64) { c.seg = 1; c.fetch(b); }
        else if (b == 0x65) { c.seg = 2; c.fetch(b); }
        else if (rexByte) {
            c.rex = b;
            c.rexPresent = true;
            c.fetch(b);
        } else break;
        if (c.faulted) return false;
        if (c.len > 14) {
            c.faulted = true;
            c.fault = "instruction exceeds 15 bytes";
            return false;
        }
    }

    curRex_ = c.rexPresent;

    u8 op = 0;
    if (!c.fetch(op)) {
        if (c.fault.empty()) c.fault = "instruction fetch fault";
        c.faulted = true;
        return false;
    }
    pendingOpcode_ = op;
    return true;
}

bool CPU::decode()
{
    auto& c = *ctx_;
    pendingMap_ = HMAP_LEGACY;
    pendingIndex_ = pendingOpcode_;
    if (pendingOpcode_ != 0x0F) return true;

    // 0F escape: the second byte names the arm. 0F 38 and 0F 3A open the
    // three-byte maps, whose third byte is the index.
    u8 op2 = 0;
    if (!c.fetch(op2)) {
        c.faulted = true;
        c.fault = "truncated 0F opcode";
        return false;
    }
    pendingMap_ = HMAP_0F;
    pendingIndex_ = op2;
    if (op2 != 0x38 && op2 != 0x3A) return true;

    u8 op3 = 0;
    if (!c.fetch(op3)) {
        c.faulted = true;
        c.fault = op2 == 0x38 ? "truncated 0F38 opcode" : "truncated 0F3A opcode";
        return false;
    }
    pendingMap_ = op2 == 0x38 ? HMAP_0F38 : HMAP_0F3A;
    pendingIndex_ = op3;
    return true;
}

bool CPU::execute()
{
    HandlerFn fn = handlerAt(pendingMap_, pendingIndex_);
    if (!fn) {
        ctx_->faulted = true;
        ctx_->fault = "no handler for map " + std::to_string(pendingMap_) +
                      " opcode " + hex(pendingIndex_, 2);
        return false;
    }
    return fn(*this);
}

bool CPU::step()
{
    halted_ = false;
    lastError_.clear();

    if (hasInstructionHooks && onInstructionHook && onInstructionHook(*this)) {
        // The hook consumed the step; it owns RIP and the instruction count.
        return true;
    }

    if (onApiStub && onApiStub(r.rip)) {
        return true;
    }

    DecodeCtx c{*this, mem_};
    c.startIp = r.rip;
    c.ip = r.rip;
    c.mode64 = mode64_;
    // Handlers reach the decode context through ctx_. Save the previous value
    // so a hook that re-enters step() does not strand the outer frame.
    detail::DecodeCtx* const prevCtx = ctx_;
    ctx_ = &c;

    const bool ok = fetch() && decode() && execute();

    if (!ok || c.faulted) {
        ctx_ = prevCtx;
        if (c.faulted) return fault(c.fault.empty() ? "decode fault" : c.fault);
        if (halted_) return false; // HLT recorded its own reason
        return fault("unimplemented instruction stream at " + hex(c.startIp));
    }

    if (c.text.empty()) c.text = "db " + hex(pendingOpcode_, 2);

    r.rip = c.ip;
    instrCount_++;
    traceInsn(c.startIp, c.bytes, c.len, c.text);
    ctx_ = prevCtx;
    return true;
}

// ---------------------------------------------------------------------------
// Operand helpers. Handlers reach them by the same names the old inline
// lambdas used, so a moved switch body needs no rewriting.
// ---------------------------------------------------------------------------

int CPU::opsize() const
{
    const bool rexW = ctx_->rexPresent && (ctx_->rex & 8);
    return rexW ? 8 : (ctx_->op16 ? 2 : 4);
}

void CPU::T(std::string t) { ctx_->text = std::move(t); }

std::string CPU::regS(int idx, int size) const { return reg_name(idx, size, ctx_->rexPresent); }

std::string CPU::rmS(const RM& m, int size) const { return rm_text(*ctx_, m, size); }

// Register operands reached through ModRM still honour AH/CH/DH/BH in legacy
// encodings; the raw get_reg/set_reg helpers only see the low byte.
u64 CPU::getR(int idx, int size) { return size == 1 ? get_reg8(idx) : get_reg(idx, size); }

void CPU::setR(int idx, int size, u64 v)
{
    if (size == 1) set_reg8(idx, v);
    else set_reg(idx, size, v);
}

bool CPU::read_rm(const RM& m, int size, u64& v)
{
    if (!rm_read(*ctx_, m, size, v)) {
        ctx_->faulted = true;
        ctx_->fault = "memory read fault";
        return false;
    }
    return true;
}

bool CPU::write_rm(const RM& m, int size, u64 v)
{
    if (!rm_write(*ctx_, m, size, v)) {
        ctx_->faulted = true;
        ctx_->fault = "memory write fault";
        return false;
    }
    return true;
}

u64 CPU::alu(int g, u64 a, u64 b, int size)
{
    switch (g) {
    case 0: return add_flags(*this, a, b, size, false);
    case 1: return logic_flags(*this, a | b, size);
    case 2: return add_flags(*this, a, b, size, true);
    case 3: return sub_flags(*this, a, b, size, true);
    case 4: return logic_flags(*this, a & b, size);
    case 5: return sub_flags(*this, a, b, size, false);
    case 6: return logic_flags(*this, a ^ b, size);
    default: { sub_flags(*this, a, b, size, false); return a - b; }
    }
}

// Branch helpers write c.ip so the epilogue sets RIP consistently.
void CPU::jmp_to(u64 target) { ctx_->ip = mode64_ ? target : (target & 0xFFFFFFFFull); }

void CPU::pushSized(u64 v, int n)
{
    if ((!mode64_ && n == 4) || (mode64_ && n == 8)) { push64(v); return; }
    u64 sp = get_reg(RSP, mode64_ ? 8 : 4) - (u64)n;
    if (!mode64_) sp &= 0xFFFFFFFFull;
    set_reg(RSP, mode64_ ? 8 : 4, sp);
    if (n == 8) mem_.write(sp, v);
    else if (n == 4) { u32 x = (u32)v; mem_.write(sp, x); }
    else { u16 x = (u16)v; mem_.write(sp, x); }
}

u64 CPU::popSized(int n)
{
    if ((!mode64_ && n == 4) || (mode64_ && n == 8)) return pop64();
    u64 sp = get_reg(RSP, mode64_ ? 8 : 4);
    u64 v = 0;
    if (n == 4) { u32 x = 0; mem_.read(sp, x); v = x; }
    else { u16 x = 0; mem_.read(sp, x); v = x; }
    sp += (u64)n;
    if (!mode64_) sp &= 0xFFFFFFFFull;
    set_reg(RSP, mode64_ ? 8 : 4, sp);
    return v;
}

// ---------------------------------------------------------------------------
// Handler table
// ---------------------------------------------------------------------------

void CPU::initHandlerTables()
{
    for (int map = 0; map < HMAP_COUNT; map++)
        for (int i = 0; i < 256; i++)
            handlers_[map][i] = bind<&CPU::op_invalid>();

    // Every escape-map slot starts on its map dispatcher, so overriding one
    // index replaces exactly one instruction without touching the decoder.
    for (int i = 0; i < 256; i++) {
        handlers_[HMAP_0F][i] = bind<&CPU::op_0f_dispatch>();
        handlers_[HMAP_0F38][i] = bind<&CPU::op_0f38_dispatch>();
        handlers_[HMAP_0F3A][i] = bind<&CPU::op_0f3a_dispatch>();
    }

    for (int i = 0x00; i < 0x40; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_alu_group>();
    handlers_[HMAP_LEGACY][0x0F] = bind<&CPU::op_0f>();
    for (int i = 0x40; i <= 0x47; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_inc_r>();
    for (int i = 0x48; i <= 0x4F; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_dec_r>();
    for (int i = 0x50; i <= 0x57; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_push_rr>();
    for (int i = 0x58; i <= 0x5F; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_pop_rr>();
    handlers_[HMAP_LEGACY][0x60] = bind<&CPU::op_pushad>();
    handlers_[HMAP_LEGACY][0x61] = bind<&CPU::op_popad>();
    handlers_[HMAP_LEGACY][0x63] = bind<&CPU::op_movsxd>();
    handlers_[HMAP_LEGACY][0x68] = bind<&CPU::op_push_imm>();
    handlers_[HMAP_LEGACY][0x69] = bind<&CPU::op_imul_rm_imm>();
    handlers_[HMAP_LEGACY][0x6A] = bind<&CPU::op_push_imm8>();
    handlers_[HMAP_LEGACY][0x6B] = bind<&CPU::op_imul_rm_imm8>();
    for (int i = 0x70; i <= 0x7F; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_jcc_rel8>();
    for (int i = 0x80; i <= 0x83; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_grp1>();
    handlers_[HMAP_LEGACY][0x84] = bind<&CPU::op_test_rm_r>();
    handlers_[HMAP_LEGACY][0x85] = bind<&CPU::op_test_rm_r>();
    handlers_[HMAP_LEGACY][0x86] = bind<&CPU::op_xchg_rm_r>();
    handlers_[HMAP_LEGACY][0x87] = bind<&CPU::op_xchg_rm_r>();
    handlers_[HMAP_LEGACY][0x88] = bind<&CPU::op_mov_rm_r>();
    handlers_[HMAP_LEGACY][0x89] = bind<&CPU::op_mov_rm_r>();
    handlers_[HMAP_LEGACY][0x8A] = bind<&CPU::op_mov_r_rm>();
    handlers_[HMAP_LEGACY][0x8B] = bind<&CPU::op_mov_r_rm>();
    handlers_[HMAP_LEGACY][0x8C] = bind<&CPU::op_mov_rm_sreg>();
    handlers_[HMAP_LEGACY][0x8D] = bind<&CPU::op_lea>();
    handlers_[HMAP_LEGACY][0x8E] = bind<&CPU::op_mov_sreg_rm>();
    handlers_[HMAP_LEGACY][0x8F] = bind<&CPU::op_pop_rm>();
    for (int i = 0x90; i <= 0x97; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_nop_xchg>();
    handlers_[HMAP_LEGACY][0x98] = bind<&CPU::op_cbw>();
    handlers_[HMAP_LEGACY][0x99] = bind<&CPU::op_cwd>();
    handlers_[HMAP_LEGACY][0x9A] = bind<&CPU::op_call_far>();
    handlers_[HMAP_LEGACY][0x9B] = bind<&CPU::op_fwait>();
    handlers_[HMAP_LEGACY][0x9C] = bind<&CPU::op_pushfq>();
    handlers_[HMAP_LEGACY][0x9D] = bind<&CPU::op_popfq>();
    handlers_[HMAP_LEGACY][0x9E] = bind<&CPU::op_sahf>();
    handlers_[HMAP_LEGACY][0x9F] = bind<&CPU::op_lahf>();
    for (int i = 0xA0; i <= 0xA3; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_mov_moffs>();
    handlers_[HMAP_LEGACY][0xA4] = bind<&CPU::op_movs>();
    handlers_[HMAP_LEGACY][0xA5] = bind<&CPU::op_movs>();
    handlers_[HMAP_LEGACY][0xA6] = bind<&CPU::op_cmps>();
    handlers_[HMAP_LEGACY][0xA7] = bind<&CPU::op_cmps>();
    handlers_[HMAP_LEGACY][0xA8] = bind<&CPU::op_test_rax_imm>();
    handlers_[HMAP_LEGACY][0xA9] = bind<&CPU::op_test_rax_imm>();
    for (int i = 0xAA; i <= 0xAF; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_stos_lods_scas>();
    for (int i = 0xB0; i <= 0xB7; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_mov_r8_imm8>();
    for (int i = 0xB8; i <= 0xBF; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_mov_r_imm>();
    handlers_[HMAP_LEGACY][0xC0] = bind<&CPU::op_grp2_shift>();
    handlers_[HMAP_LEGACY][0xC1] = bind<&CPU::op_grp2_shift>();
    handlers_[HMAP_LEGACY][0xC2] = bind<&CPU::op_ret_imm16>();
    handlers_[HMAP_LEGACY][0xC3] = bind<&CPU::op_ret>();
    handlers_[HMAP_LEGACY][0xC4] = bind<&CPU::op_vex>();
    handlers_[HMAP_LEGACY][0xC5] = bind<&CPU::op_vex>();
    handlers_[HMAP_LEGACY][0xC6] = bind<&CPU::op_mov_rm_imm>();
    handlers_[HMAP_LEGACY][0xC7] = bind<&CPU::op_mov_rm_imm>();
    handlers_[HMAP_LEGACY][0xC8] = bind<&CPU::op_enter>();
    handlers_[HMAP_LEGACY][0xC9] = bind<&CPU::op_leave>();
    handlers_[HMAP_LEGACY][0xCA] = bind<&CPU::op_retf>();
    handlers_[HMAP_LEGACY][0xCB] = bind<&CPU::op_retf>();
    handlers_[HMAP_LEGACY][0xCC] = bind<&CPU::op_int3>();
    handlers_[HMAP_LEGACY][0xCD] = bind<&CPU::op_int>();
    handlers_[HMAP_LEGACY][0xCE] = bind<&CPU::op_into>();
    handlers_[HMAP_LEGACY][0xCF] = bind<&CPU::op_iret>();
    handlers_[HMAP_LEGACY][0xD0] = bind<&CPU::op_grp2_shift>();
    handlers_[HMAP_LEGACY][0xD1] = bind<&CPU::op_grp2_shift>();
    handlers_[HMAP_LEGACY][0xD2] = bind<&CPU::op_grp2_shift>();
    handlers_[HMAP_LEGACY][0xD3] = bind<&CPU::op_grp2_shift>();
    handlers_[HMAP_LEGACY][0xD4] = bind<&CPU::op_legacy_only>();
    handlers_[HMAP_LEGACY][0xD5] = bind<&CPU::op_legacy_only>();
    handlers_[HMAP_LEGACY][0xD6] = bind<&CPU::op_salc>();
    handlers_[HMAP_LEGACY][0xD7] = bind<&CPU::op_xlat>();
    for (int i = 0xD8; i <= 0xDF; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_x87>();
    for (int i = 0xE0; i <= 0xE3; i++) handlers_[HMAP_LEGACY][i] = bind<&CPU::op_loop>();
    handlers_[HMAP_LEGACY][0xE4] = bind<&CPU::op_in_out>();
    handlers_[HMAP_LEGACY][0xE5] = bind<&CPU::op_in_out>();
    handlers_[HMAP_LEGACY][0xE6] = bind<&CPU::op_in_out>();
    handlers_[HMAP_LEGACY][0xE7] = bind<&CPU::op_in_out>();
    handlers_[HMAP_LEGACY][0xE8] = bind<&CPU::op_call_rel32>();
    handlers_[HMAP_LEGACY][0xE9] = bind<&CPU::op_jmp_rel32>();
    handlers_[HMAP_LEGACY][0xEA] = bind<&CPU::op_jmp_far>();
    handlers_[HMAP_LEGACY][0xEB] = bind<&CPU::op_jmp_rel8>();
    handlers_[HMAP_LEGACY][0xEC] = bind<&CPU::op_in_out>();
    handlers_[HMAP_LEGACY][0xED] = bind<&CPU::op_in_out>();
    handlers_[HMAP_LEGACY][0xEE] = bind<&CPU::op_in_out>();
    handlers_[HMAP_LEGACY][0xEF] = bind<&CPU::op_in_out>();
    handlers_[HMAP_LEGACY][0xF1] = bind<&CPU::op_int1>();
    handlers_[HMAP_LEGACY][0xF4] = bind<&CPU::op_hlt>();
    handlers_[HMAP_LEGACY][0xF5] = bind<&CPU::op_cmc>();
    handlers_[HMAP_LEGACY][0xF6] = bind<&CPU::op_grp3>();
    handlers_[HMAP_LEGACY][0xF7] = bind<&CPU::op_grp3>();
    handlers_[HMAP_LEGACY][0xF8] = bind<&CPU::op_clc>();
    handlers_[HMAP_LEGACY][0xF9] = bind<&CPU::op_stc>();
    handlers_[HMAP_LEGACY][0xFA] = bind<&CPU::op_cli>();
    handlers_[HMAP_LEGACY][0xFB] = bind<&CPU::op_sti>();
    handlers_[HMAP_LEGACY][0xFC] = bind<&CPU::op_cld>();
    handlers_[HMAP_LEGACY][0xFD] = bind<&CPU::op_std>();
    handlers_[HMAP_LEGACY][0xFE] = bind<&CPU::op_grp4>();
    handlers_[HMAP_LEGACY][0xFF] = bind<&CPU::op_grp5>();

    std::memcpy(defaultHandlers_, handlers_, sizeof handlers_);
}

bool CPU::setHandler(int map, unsigned index, HandlerFn fn)
{
    if (map < 0 || map >= HMAP_COUNT || index >= 256 || fn == nullptr) return false;
    handlers_[map][index] = fn;
    return true;
}

void CPU::resetHandler(int map, unsigned index)
{
    if (map < 0 || map >= HMAP_COUNT || index >= 256) return;
    handlers_[map][index] = defaultHandlers_[map][index];
}

CPU::HandlerFn CPU::handlerAt(int map, unsigned index) const
{
    if (map < 0 || map >= HMAP_COUNT || index >= 256) return nullptr;
    return handlers_[map][index];
}

// ---------------------------------------------------------------------------
// One-byte map handlers. Bodies are the original switch arms, moved.
// ---------------------------------------------------------------------------

bool CPU::op_alu_group()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
    static const char* aluNames[8] = {"add","or","adc","sbb","and","sub","xor","cmp"};
    int g = op >> 3;
            int form = op & 7;
            if (form >= 6) {
                c.faulted = true;
                c.fault = "invalid opcode " + hex(op, 2);
            } else if (form <= 3) {
                RM m;
                if (parse_modrm(c, m)) {
                    int size = (form == 0 || form == 2) ? 1 : osz;
                    u64 a = 0;
                    if (read_rm(m, size, a)) {
                        u64 b = getR(m.regField, size);
                        u64 res = (form <= 1) ? alu(g, a, b, size) : alu(g, b, a, size);
                        if (g != 7) {
                            if (form <= 1) write_rm(m, size, res);
                            else setR(m.regField, size, res);
                        }
                        if (form <= 1)
                            T(std::string(aluNames[g]) + " " + rmS(m, size) + ", " + regS(m.regField, size));
                        else
                            T(std::string(aluNames[g]) + " " + regS(m.regField, size) + ", " + rmS(m, size));
                    }
                }
            } else {
                int size = (form == 4) ? 1 : osz;
                u64 imm = 0;
                if (form == 4) { u8 b; if (c.imm8(b)) imm = b; else { c.faulted = true; c.fault = "truncated immediate"; } }
                else if (size == 2) { u16 w; if (c.imm16(w)) imm = w; else { c.faulted = true; c.fault = "truncated immediate"; } }
                else { u32 v; if (c.imm32(v)) imm = sext(v, 4); else { c.faulted = true; c.fault = "truncated immediate"; } }
                u64 a = get_reg(RAX, size);
                u64 res = alu(g, a, imm, size);
                if (g != 7) set_reg(RAX, size, res);
                T(std::string(aluNames[g]) + " " + regS(RAX, size) + ", " + hex(imm & width_mask(size)));
            }
    return true;
}

bool CPU::op_inc_r()
{
    const u8 op = pendingIndex_;
    const int osz = opsize();
            int idx = (op - 0x40) & 7;
            const int sz = osz;
            u64 v = get_reg(idx, sz);
            const bool carry = cf();
            set_reg(idx, sz, add_flags(*this, v, 1, sz, false));
            setf(FLAG_CF, carry);
            T("inc " + regS(idx, sz));
    return true;
}

bool CPU::op_dec_r()
{
    const u8 op = pendingIndex_;
    const int osz = opsize();
            int idx = (op - 0x48) & 7;
            const int sz = osz;
            u64 v = get_reg(idx, sz);
            const bool carry = cf();
            set_reg(idx, sz, sub_flags(*this, v, 1, sz, false));
            setf(FLAG_CF, carry);
            T("dec " + regS(idx, sz));
    return true;
}

bool CPU::op_push_rr()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
            int idx = (op - 0x50) | (c.rexPresent && (c.rex & 1) ? 8 : 0);
            const int rs = mode64_ ? (c.op16 ? 2 : 8) : (c.op16 ? 2 : 4);
            pushSized(get_reg(idx, rs), rs);
            T("push " + regS(idx, rs));
    return true;
}

bool CPU::op_pop_rr()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
            int idx = (op - 0x58) | (c.rexPresent && (c.rex & 1) ? 8 : 0);
            const int rs = mode64_ ? (c.op16 ? 2 : 8) : (c.op16 ? 2 : 4);
            set_reg(idx, rs, popSized(rs));
            T("pop " + regS(idx, rs));
    return true;
}
bool CPU::op_pushad()
{
    auto& c = *ctx_;
            if (mode64_) { c.faulted = true; c.fault = "invalid opcode 60 in long mode"; return true; }
            const u32 sp = (u32)get_reg(RSP, 4);
            for (int idx : {RAX, RCX, RDX, RBX}) push64(get_reg(idx, 4));
            push64(sp);
            for (int idx : {RBP, RSI, RDI}) push64(get_reg(idx, 4));
            T("pushad");
    return true;
}

bool CPU::op_popad()
{
    auto& c = *ctx_;
            if (mode64_) { c.faulted = true; c.fault = "invalid opcode 61 in long mode"; return true; }
            set_reg(RDI, 4, pop64());
            set_reg(RSI, 4, pop64());
            set_reg(RBP, 4, pop64());
            (void)pop64(); // saved ESP
            set_reg(RBX, 4, pop64());
            set_reg(RDX, 4, pop64());
            set_reg(RCX, 4, pop64());
            set_reg(RAX, 4, pop64());
            T("popad");
    return true;
}

bool CPU::op_movsxd()
{
    auto& c = *ctx_;
    const int osz = opsize();
            RM m;
            if (parse_modrm(c, m)) {
                u64 v = 0;
                if (read_rm(m, 4, v)) {
                    set_reg(m.regField, osz, sext(v, 4));
                    T(std::string("movsxd ") + regS(m.regField, osz) + ", " + rmS(m, 4));
                }
            }
    return true;
}

bool CPU::op_push_imm()
{
    auto& c = *ctx_;
            if (c.op16) {
                u16 w = 0;
                if (c.imm16(w)) { pushSized((u64)(s16)w, 2); T("push " + hex((u64)(s16)w)); }
                else { c.faulted = true; c.fault = "truncated immediate"; }
            } else {
                u32 v = 0;
                if (c.imm32(v)) { pushSized(sext(v, 4), mode64_ ? 8 : 4); T("push " + hex(sext(v, 4))); }
                else { c.faulted = true; c.fault = "truncated immediate"; }
            }
    return true;
}

bool CPU::op_imul_rm_imm()
{
    auto& c = *ctx_;
    const int osz = opsize();
            RM m;
            if (parse_modrm(c, m)) {
                u64 iv = 0;
                if (osz == 2) { u16 w = 0; if (!c.imm16(w)) { c.faulted = true; c.fault = "truncated immediate"; return true; } iv = sext(w, 2); }
                else { u32 v = 0; if (!c.imm32(v)) { c.faulted = true; c.fault = "truncated immediate"; return true; } iv = sext(v, 4); }
                u64 a = 0;
                if (read_rm(m, osz, a)) {
                    s128 prod = (s128)sext(a, osz) * (s128)(s64)iv;
                    u64 res = (u64)prod & width_mask(osz);
                    set_reg(m.regField, osz, res);
                    bool ovf = prod != (s128)sext(res, osz);
                    setf(FLAG_CF, ovf); setf(FLAG_OF, ovf);
                    T(std::string("imul ") + regS(m.regField, osz) + ", " + rmS(m, osz) + ", " + hex(iv));
                }
            }
    return true;
}

bool CPU::op_push_imm8()
{
    auto& c = *ctx_;
            u8 v = 0;
            if (c.imm8(v)) { pushSized(sext(v, 1), mode64_ ? (c.op16 ? 2 : 8) : (c.op16 ? 2 : 4)); T("push " + hex(sext(v, 1))); }
            else { c.faulted = true; c.fault = "truncated immediate"; }
    return true;
}

bool CPU::op_imul_rm_imm8()
{
    auto& c = *ctx_;
    const int osz = opsize();
            RM m;
            if (parse_modrm(c, m)) {
                u8 iv = 0;
                if (!c.imm8(iv)) { c.faulted = true; c.fault = "truncated immediate"; return true; }
                u64 a = 0;
                if (read_rm(m, osz, a)) {
                    s128 prod = (s128)sext(a, osz) * (s128)sext(iv, 1);
                    u64 res = (u64)prod & width_mask(osz);
                    set_reg(m.regField, osz, res);
                    bool ovf = prod != (s128)sext(res, osz);
                    setf(FLAG_CF, ovf); setf(FLAG_OF, ovf);
                    T(std::string("imul ") + regS(m.regField, osz) + ", " + rmS(m, osz) + ", " + hex(sext(iv, 1)));
                }
            }
    return true;
}

bool CPU::op_jcc_rel8()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
            u8 rel = 0;
            if (!c.imm8(rel)) { c.faulted = true; c.fault = "truncated immediate"; return true; }
            int cc = op & 0xF;
            u64 target = c.ip + (s64)(s8)rel;
            T(std::string("j") + cond_name(cc) + " " + hex(target));
            if (eval_cc(*this, cc)) jmp_to(target);
    return true;
}
bool CPU::op_grp1()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
            if (op == 0x82) { c.faulted = true; c.fault = "invalid opcode 82"; return true; }
            RM m;
            if (parse_modrm(c, m)) {
                int size = (op == 0x80) ? 1 : osz;
                u64 iv = 0;
                bool ok = true;
                if (op == 0x80) { u8 b; ok = c.imm8(b); iv = b; }
                else if (op == 0x81 && size == 2) { u16 w; ok = c.imm16(w); iv = w; }
                else if (op == 0x81) { u32 v; ok = c.imm32(v); iv = sext(v, 4); }
                else { u8 b; ok = c.imm8(b); iv = sext(b, 1); }
                if (!ok) { c.faulted = true; c.fault = "truncated immediate"; return true; }
                u64 a = 0;
                if (read_rm(m, size, a)) {
                    int g = m.regField & 7;
                    u64 res = alu(g, a, iv, size);
                    if (g != 7) write_rm(m, size, res);
                    static const char* aluNames[8] = {"add","or","adc","sbb","and","sub","xor","cmp"};
                    T(std::string(aluNames[g]) + " " + rmS(m, size) + ", " + hex(iv & width_mask(size)));
                }
            }
    return true;
}

bool CPU::op_test_rm_r()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
            RM m;
            if (parse_modrm(c, m)) {
                int size = (op == 0x84) ? 1 : osz;
                u64 a = 0;
                if (read_rm(m, size, a)) {
                    u64 b = getR(m.regField, size);
                    logic_flags(*this, a & b, size);
                    T(std::string("test ") + rmS(m, size) + ", " + regS(m.regField, size));
                }
            }
    return true;
}

bool CPU::op_xchg_rm_r()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
            RM m;
            if (parse_modrm(c, m)) {
                int size = (op == 0x86) ? 1 : osz;
                u64 a = 0;
                if (read_rm(m, size, a)) {
                    u64 b = getR(m.regField, size);
                    write_rm(m, size, b);
                    setR(m.regField, size, a);
                    T(std::string("xchg ") + rmS(m, size) + ", " + regS(m.regField, size));
                }
            }
    return true;
}

bool CPU::op_mov_rm_r()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
            RM m;
            if (parse_modrm(c, m)) {
                int size = (op == 0x88) ? 1 : osz;
                write_rm(m, size, getR(m.regField, size));
                T(std::string("mov ") + rmS(m, size) + ", " + regS(m.regField, size));
            }
    return true;
}

bool CPU::op_mov_r_rm()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
            RM m;
            if (parse_modrm(c, m)) {
                int size = (op == 0x8A) ? 1 : osz;
                u64 v = 0;
                if (read_rm(m, size, v)) {
                    setR(m.regField, size, v);
                    T(std::string("mov ") + regS(m.regField, size) + ", " + rmS(m, size));
                }
            }
    return true;
}

bool CPU::op_mov_rm_sreg()
{
    auto& c = *ctx_;
            RM m;
            if (parse_modrm(c, m)) {
                static const u16 sregs[8] = {0x2B, 0x33, 0x2B, 0x2B, 0x53, 0x2B, 0, 0};
                u16 sel = sregs[m.regField & 7];
                write_rm(m, 2, sel);
                T("mov " + rmS(m, 2) + ", sreg");
            }
    return true;
}

bool CPU::op_mov_sreg_rm()
{
    auto& c = *ctx_;
            RM m;
            if (parse_modrm(c, m)) T("mov sreg, " + rmS(m, 2));
    return true;
}

bool CPU::op_lea()
{
    auto& c = *ctx_;
    const int osz = opsize();
            RM m;
            if (parse_modrm(c, m)) {
                u64 ea = rm_ea(c, m);
                if (m.seg == 1) ea -= r.fsbase;
                else if (m.seg == 2) ea -= r.gsbase;
                set_reg(m.regField, osz, ea);
                T(std::string("lea ") + regS(m.regField, osz) + ", " + rmS(m, 8));
            }
    return true;
}

bool CPU::op_pop_rm()
{
    auto& c = *ctx_;
            RM m;
            if (parse_modrm(c, m)) {
                const int ps = mode64_ ? (c.op16 ? 2 : 8) : (c.op16 ? 2 : 4);
                u64 v = popSized(ps);
                write_rm(m, ps, v);
                T("pop " + rmS(m, ps));
            }
    return true;
}
bool CPU::op_nop_xchg()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
            int idx = (op - 0x90) | (c.rexPresent && (c.rex & 1) ? 8 : 0);
            const int rs = mode64_ ? 8 : 4;
            if (idx == 0) {
                T("nop");
            } else {
                u64 a = get_reg(RAX, rs), b = get_reg(idx, rs);
                set_reg(RAX, rs, b);
                set_reg(idx, rs, a);
                T("xchg " + regS(RAX, rs) + ", " + regS(idx, rs));
            }
    return true;
}

bool CPU::op_cbw()
{
    const int osz = opsize();
            if (osz == 8) { set_reg(RAX, 8, sext(get_reg(RAX, 4), 4)); T("cdqe"); }
            else if (osz == 2) { set_reg(RAX, 2, sext(get_reg(RAX, 1), 1)); T("cbw"); }
            else { set_reg(RAX, 4, sext(get_reg(RAX, 2), 2)); T("cwde"); }
    return true;
}

bool CPU::op_cwd()
{
    const int osz = opsize();
            if (osz == 8) { set_reg(RDX, 8, (u64)((s64)get_reg(RAX, 8) >> 63)); T("cqo"); }
            else if (osz == 2) { set_reg(RDX, 2, (u64)(s64)(s16)get_reg(RAX, 2)); T("cwd"); }
            else { set_reg(RDX, 4, (u64)((s32)get_reg(RAX, 4) >> 31)); T("cdq"); }
    return true;
}

bool CPU::op_fwait()
{
    T("fwait"); // no queued x87 exceptions
    return true;
}

bool CPU::op_pushfq()
{
    push64(r.rflags | 0x2);
    T("pushfq");
    return true;
}

bool CPU::op_popfq()
{
    r.rflags = (pop64() & ~0x2ull) | 0x2;
    T("popfq");
    return true;
}

bool CPU::op_sahf()
{
            u64 ah = (get_reg(RAX, 8) >> 8) & 0xFF;
            r.rflags &= ~(u64)(FLAG_CF | FLAG_PF | FLAG_AF | FLAG_ZF | FLAG_SF);
            if (ah & 0x01) r.rflags |= FLAG_CF;
            if (ah & 0x04) r.rflags |= FLAG_PF;
            if (ah & 0x10) r.rflags |= FLAG_AF;
            if (ah & 0x40) r.rflags |= FLAG_ZF;
            if (ah & 0x80) r.rflags |= FLAG_SF;
            T("sahf");
    return true;
}

bool CPU::op_lahf()
{
            u64 ah = (r.rflags & 0xD5) | 0x2;
            r.gpr[RAX] = (r.gpr[RAX] & ~0xFF00ull) | (ah << 8);
            T("lahf");
    return true;
}
bool CPU::op_mov_moffs()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
            u64 addr = 0;
            if (mode64_ && !c.addr32) {
                if (!c.imm64(addr)) { c.faulted = true; c.fault = "truncated immediate"; return true; }
            } else {
                u32 a = 0;
                if (!c.imm32(a)) { c.faulted = true; c.fault = "truncated immediate"; return true; }
                addr = a;
            }
            int size = (op <= 0xA1) ? 1 : osz;
            if (op == 0xA0 || op == 0xA2) size = 1;
            else size = osz;
            u64 v = 0;
            if (op <= 0xA1) {
                if (!mem_.read(addr, &v, (size_t)size)) { c.faulted = true; c.fault = "memory read fault"; return true; }
                set_reg(RAX, size, v);
                T(std::string("mov ") + regS(RAX, size) + ", [" + hex(addr) + "]");
            } else {
                v = get_reg(RAX, size);
                if (!mem_.write(addr, &v, (size_t)size)) { c.faulted = true; c.fault = "memory write fault"; return true; }
                T(std::string("mov [") + hex(addr) + "], " + regS(RAX, size));
            }
    return true;
}

bool CPU::op_movs()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
            int size = (op == 0xA4) ? 1 : osz;
            bool rep = c.repF3 || c.repF2;
            const int asz = (!mode64_ && c.addr32) ? 2 : ((!mode64_ || c.addr32) ? 4 : 8);
            const u64 amask = asz == 2 ? 0xFFFFull : asz == 4 ? 0xFFFFFFFFull : ~0ull;
            const u64 segb = c.seg == 1 ? r.fsbase : c.seg == 2 ? r.gsbase : 0;
            u64 count = rep ? get_reg(RCX, asz) : 1;
            constexpr u64 kRepChunk = 1ull << 16;
            u64 iterations = std::min(count, kRepChunk);
            s64 dstep = df() ? -(s64)size : (s64)size;
            for (u64 i = 0; i < iterations; i++) {
                u64 v = 0;
                const u64 src = (get_reg(RSI, asz) + segb) & amask;
                const u64 dst = get_reg(RDI, asz) & amask;
                if (!mem_.read(src, &v, (size_t)size)) {
                    c.faulted = true; c.fault = "rep movs read fault"; break;
                }
                if (!mem_.write(dst, &v, (size_t)size)) {
                    c.faulted = true; c.fault = "rep movs write fault"; break;
                }
                set_reg(RSI, asz, get_reg(RSI, asz) + dstep);
                set_reg(RDI, asz, get_reg(RDI, asz) + dstep);
                if (rep) set_reg(RCX, asz, get_reg(RCX, asz) - 1);
            }
            if (rep && !c.faulted && count > iterations) c.ip = c.startIp;
            T(std::string(rep ? "rep " : "") + (size == 8 ? "movsq" : size == 4 ? "movsd" : size == 2 ? "movsw" : "movsb"));
    return true;
}

bool CPU::op_cmps()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
            int size = (op == 0xA6) ? 1 : osz;
            bool rep = c.repF3 || c.repF2;
            const int asz = (!mode64_ && c.addr32) ? 2 : ((!mode64_ || c.addr32) ? 4 : 8);
            const u64 amask = asz == 2 ? 0xFFFFull : asz == 4 ? 0xFFFFFFFFull : ~0ull;
            const u64 segb = c.seg == 1 ? r.fsbase : c.seg == 2 ? r.gsbase : 0;
            u64 count = rep ? get_reg(RCX, asz) : 1;
            constexpr u64 kRepChunk = 1ull << 16;
            u64 iterations = std::min(count, kRepChunk);
            bool terminated = false;
            s64 dstep = df() ? -(s64)size : (s64)size;
            for (u64 i = 0; i < iterations; i++) {
                u64 a = 0, b = 0;
                const u64 srcea = (get_reg(RSI, asz) + segb) & amask;
                const u64 dstea = get_reg(RDI, asz) & amask;
                if (!mem_.read(srcea, &a, (size_t)size) ||
                    !mem_.read(dstea, &b, (size_t)size)) {
                    c.faulted = true; c.fault = "cmps read fault"; break;
                }
                sub_flags(*this, a, b, size, false);
                set_reg(RSI, asz, get_reg(RSI, asz) + dstep);
                set_reg(RDI, asz, get_reg(RDI, asz) + dstep);
                if (rep) {
                    set_reg(RCX, asz, get_reg(RCX, asz) - 1);
                    if ((c.repF3 && !zf()) || (c.repF2 && zf())) { terminated = true; break; }
                }
            }
            if (rep && !c.faulted && !terminated && count > iterations) c.ip = c.startIp;
            T(std::string(c.repF3 ? "repe " : c.repF2 ? "repne " : "") +
              (size == 8 ? "cmpsq" : size == 4 ? "cmpsd" : size == 2 ? "cmpsw" : "cmpsb"));
    return true;
}

bool CPU::op_test_rax_imm()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
            int size = (op == 0xA8) ? 1 : osz;
            u64 iv = 0;
            if (op == 0xA8) { u8 b; if (!c.imm8(b)) { c.faulted = true; c.fault = "trunc"; return true; } iv = b; }
            else if (size == 2) { u16 w; if (!c.imm16(w)) { c.faulted = true; c.fault = "trunc"; return true; } iv = w; }
            else { u32 v; if (!c.imm32(v)) { c.faulted = true; c.fault = "trunc"; return true; } iv = sext(v, 4); }
            u64 a = get_reg(RAX, size);
            logic_flags(*this, a & iv, size);
            T(std::string("test ") + regS(RAX, size) + ", " + hex(iv & width_mask(size)));
    return true;
}

bool CPU::op_stos_lods_scas()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
            bool is_stos = op == 0xAA || op == 0xAB;
            bool is_lods = op == 0xAC || op == 0xAD;
            int size = (op == 0xAA || op == 0xAC || op == 0xAE) ? 1 : osz;
            bool rep = c.repF3 || c.repF2;
            const int asz = (!mode64_ && c.addr32) ? 2 : ((!mode64_ || c.addr32) ? 4 : 8);
            const u64 amask = asz == 2 ? 0xFFFFull : asz == 4 ? 0xFFFFFFFFull : ~0ull;
            const u64 segb = c.seg == 1 ? r.fsbase : c.seg == 2 ? r.gsbase : 0;
            u64 count = rep ? get_reg(RCX, asz) : 1;
            constexpr u64 kRepChunk = 1ull << 16;
            u64 iterations = std::min(count, kRepChunk);
            bool terminated = false;
            s64 dstep = df() ? -(s64)size : (s64)size;
            for (u64 i = 0; i < iterations; i++) {
                if (is_stos) {
                    const u64 dst = get_reg(RDI, asz) & amask;
                    if (!mem_.write(dst, &r.gpr[RAX], (size_t)size)) {
                        c.faulted = true; c.fault = "stos write fault"; break;
                    }
                    set_reg(RDI, asz, get_reg(RDI, asz) + dstep);
                } else if (is_lods) {
                    u64 v = 0;
                    const u64 src = (get_reg(RSI, asz) + segb) & amask;
                    if (!mem_.read(src, &v, (size_t)size)) {
                        c.faulted = true; c.fault = "lods read fault"; break;
                    }
                    set_reg(RAX, size, v);
                    set_reg(RSI, asz, get_reg(RSI, asz) + dstep);
                } else {
                    u64 v = 0;
                    const u64 dst = get_reg(RDI, asz) & amask;
                    if (!mem_.read(dst, &v, (size_t)size)) {
                        c.faulted = true; c.fault = "scas read fault"; break;
                    }
                    sub_flags(*this, get_reg(RAX, size), v, size, false);
                    set_reg(RDI, asz, get_reg(RDI, asz) + dstep);
                }
                if (rep) {
                    set_reg(RCX, asz, get_reg(RCX, asz) - 1);
                    if (!is_stos && !is_lods) {
                        if ((c.repF3 && !zf()) || (c.repF2 && zf())) { terminated = true; break; }
                    }
                }
            }
            if (rep && !c.faulted && !terminated && count > iterations) c.ip = c.startIp;
            const char* base = is_stos ? "stos" : is_lods ? "lods" : "scas";
            T(std::string(rep ? "rep " : "") + base + (size == 8 ? "q" : size == 4 ? "d" : size == 2 ? "w" : "b"));
    return true;
}
bool CPU::op_mov_r8_imm8()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
            int idx = (op - 0xB0) | (c.rexPresent && (c.rex & 1) ? 8 : 0);
            u8 b = 0;
            if (c.imm8(b)) { set_reg8(idx, b); T("mov " + regS(idx, 1) + ", " + hex(b)); }
            else { c.faulted = true; c.fault = "truncated immediate"; }
    return true;
}

bool CPU::op_mov_r_imm()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
            int idx = (op - 0xB8) | (c.rexPresent && (c.rex & 1) ? 8 : 0);
            u64 v = 0;
            bool ok = true;
            if (osz == 8) ok = c.imm64(v);
            else if (osz == 2) { u16 w; ok = c.imm16(w); v = w; }
            else { u32 d; ok = c.imm32(d); v = d; }
            if (ok) { set_reg(idx, osz, v); T("mov " + regS(idx, osz) + ", " + hex(v & width_mask(osz))); }
            else { c.faulted = true; c.fault = "truncated immediate"; }
    return true;
}

bool CPU::op_grp2_shift()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
            RM m;
            if (parse_modrm(c, m)) {
                int size = (op == 0xC0 || op == 0xD0 || op == 0xD2) ? 1 : osz;
                u64 count = 0;
                if (op == 0xC0 || op == 0xC1) {
                    u8 b; if (c.imm8(b)) count = b; else { c.faulted = true; c.fault = "trunc"; return true; }
                } else if (op == 0xD0 || op == 0xD1) count = 1;
                else count = get_reg(RCX, 1) & 0xFF;
                u64 a = 0;
                if (!read_rm(m, size, a)) return true;
                int sub = m.regField & 7;
                int bits = size * 8;
                count &= (bits == 64) ? 0x3F : 0x1F;
                if (count == 0) { T("shift by 0"); return true; }
                u64 res = a;
                bool carry = false;
                switch (sub) {
                case 0: { // rol
                    int c2 = (int)(count % bits);
                    res = (a << c2) | (c2 ? (a >> (bits - c2)) : 0);
                    res &= width_mask(size);
                    carry = (res & 1) != 0;
                    if (count == 1) setf(FLAG_OF, ((res >> (bits - 1)) & 1) ^ carry);
                    break;
                }
                case 1: { // ror
                    int c2 = (int)(count % bits);
                    res = (a >> c2) | (c2 ? (a << (bits - c2)) : 0);
                    res &= width_mask(size);
                    carry = (res >> (bits - 1)) & 1;
                    if (count == 1) setf(FLAG_OF, ((res >> (bits - 1)) & 1) ^ ((res >> (bits - 2)) & 1));
                    break;
                }
                case 2: case 3: { // rcl/rcr
                    bool cflag = cf();
                    for (u64 i = 0; i < count; i++) {
                        if (sub == 2) { bool nc = (a >> (bits - 1)) & 1; a = ((a << 1) | (cflag ? 1 : 0)) & width_mask(size); cflag = nc; }
                        else { bool nc = a & 1; a = (a >> 1) | (cflag ? (1ull << (bits - 1)) : 0); cflag = nc; }
                    }
                    res = a; carry = cflag;
                    if (count == 1) setf(FLAG_OF, (((res >> (bits - 1)) & 1) ^ (carry ? 1 : 0)) != 0);
                    break;
                }
                case 4: case 6: { // shl
                    carry = (bits >= (int)count) ? ((a >> (bits - count)) & 1) : 0;
                    res = (a << count) & width_mask(size);
                    if (count == 1) setf(FLAG_OF, ((res >> (bits - 1)) & 1) ^ (carry ? 1 : 0));
                    break;
                }
                case 5: { // shr
                    carry = ((a >> (count - 1)) & 1);
                    res = (a >> count) & width_mask(size);
                    if (count == 1) setf(FLAG_OF, (a >> (bits - 1)) & 1);
                    break;
                }
                case 7: { // sar
                    s64 sval = (s64)sext(a, size);
                    carry = ((sval >> (count - 1)) & 1);
                    sval >>= count;
                    res = (u64)sval & width_mask(size);
                    if (count == 1) setf(FLAG_OF, false);
                    break;
                }
                }
                setf(FLAG_CF, carry);
                if (sub >= 4) set_szp(*this, res, size); // rotates leave SZP alone
                write_rm(m, size, res);
                static const char* shn[8] = {"rol","ror","rcl","rcr","shl","shr","sal","sar"};
                T(std::string(shn[sub]) + " " + rmS(m, size) + ", " + hex(count));
            }
    return true;
}
bool CPU::op_legacy_only()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
            // AAM/AAD only exist in legacy mode; a 64-bit decoder that meets
            // them is either desynced or executing data.
            c.faulted = true;
            c.fault = "invalid opcode " + hex(op, 2) + " (legacy-only in 64-bit mode)";
    return true;
}

bool CPU::op_salc()
{
            // SALC, undocumented: AL = CF ? 0xFF : 0x00, flags untouched
            set_reg(RAX, 1, cf() ? 0xFF : 0x00);
            T("salc");
    return true;
}

bool CPU::op_xlat()
{
    auto& c = *ctx_;
            // XLAT: AL = [RBX + zero-extended AL]
            u64 base = get_reg(RBX, 8) & (c.addr32 ? 0xFFFFFFFFull : ~0ull);
            u64 off = get_reg(RAX, 1);
            u8 v = 0;
            if (!mem_.read(base + off, v)) {
                c.faulted = true;
                c.fault = "xlat table read fault";
                return true;
            }
            set_reg(RAX, 1, v);
            T("xlat");
    return true;
}

bool CPU::op_ret_imm16()
{
    auto& c = *ctx_;
            u16 imm = 0;
            if (!c.imm16(imm)) { c.faulted = true; c.fault = "trunc"; return true; }
            u64 target = pop64();
            set_reg(RSP, 8, get_reg(RSP, 8) + imm);
            c.ip = target;
            T("ret " + hex(imm));
    return true;
}

bool CPU::op_ret()
{
    auto& c = *ctx_;
            u64 target = pop64();
            c.ip = target;
            T("ret");
    return true;
}

bool CPU::op_vex()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    return exec_vex(c, op);
}

bool CPU::op_mov_rm_imm()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
            RM m;
            if (parse_modrm(c, m)) {
                int size = (op == 0xC6) ? 1 : osz;
                u64 v = 0;
                if (op == 0xC6) { u8 b; if (!c.imm8(b)) { c.faulted = true; c.fault = "trunc"; return true; } v = b; }
                else if (size == 2) { u16 w; if (!c.imm16(w)) { c.faulted = true; c.fault = "trunc"; return true; } v = w; }
                else { u32 d; if (!c.imm32(d)) { c.faulted = true; c.fault = "trunc"; return true; } v = sext(d, 4); }
                write_rm(m, size, v);
                T(std::string("mov ") + rmS(m, size) + ", " + hex(v & width_mask(size)));
            }
    return true;
}

bool CPU::op_enter()
{
    auto& c = *ctx_;
            u16 alloc = 0; u8 nest = 0;
            if (!c.imm16(alloc) || !c.imm8(nest)) { c.faulted = true; c.fault = "trunc"; return true; }
            push64(get_reg(RBP, 8));
            set_reg(RBP, 8, get_reg(RSP, 8));
            set_reg(RSP, 8, get_reg(RSP, 8) - alloc);
            T("enter " + hex(alloc) + ", " + hex(nest));
    return true;
}

bool CPU::op_leave()
{
            set_reg(RSP, 8, get_reg(RBP, 8));
            set_reg(RBP, 8, pop64());
            T("leave");
    return true;
}

bool CPU::op_retf()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
            u16 imm = 0;
            if (op == 0xCA && !c.imm16(imm)) { c.faulted = true; c.fault = "trunc"; return true; }
            // Far returns default to 32-bit operand size even in long mode;
            // REX.W selects the 64-bit form.
            const int osize = mode64_ ? ((c.rexPresent && (c.rex & 8)) ? 8 : (c.op16 ? 2 : 4))
                                      : (c.op16 ? 2 : 4);
            auto popSizedLocal = [&](int n) -> u64 {
                u64 v = 0;
                const u64 sp = get_reg(RSP, mode64_ ? 8 : 4);
                if (n == 8) mem_.read(sp, &v, 8);
                else if (n == 4) { u32 x = 0; mem_.read(sp, &x, 4); v = x; }
                else { u16 x = 0; mem_.read(sp, &x, 2); v = x; }
                u64 nsp = sp + (u64)n;
                if (!mode64_) nsp &= 0xFFFFFFFFull;
                set_reg(RSP, mode64_ ? 8 : 4, nsp);
                return v;
            };
            u64 target = popSizedLocal(osize);
            (void)popSizedLocal(osize); // cs
            u64 sp = get_reg(RSP, mode64_ ? 8 : 4) + imm;
            if (!mode64_) sp &= 0xFFFFFFFFull;
            set_reg(RSP, mode64_ ? 8 : 4, sp);
            if (osize == 2) target &= 0xFFFFull;
            else if (osize == 4) target &= 0xFFFFFFFFull;
            c.ip = target;
            T("retf");
    return true;
}

bool CPU::op_int3()
{
    T("int3");
    return true;
}

bool CPU::op_into()
{
    auto& c = *ctx_;
            if (of()) { c.faulted = true; c.fault = "into overflow trap"; }
            else T("into");
    return true;
}

bool CPU::op_int()
{
    auto& c = *ctx_;
            u8 vec = 0;
            if (!c.imm8(vec)) { c.faulted = true; c.fault = "trunc"; return true; }
            if (vec == 0x2E) {
                u32 ssn = (u32)get_reg(RAX, 4);
                if (mode64_) {
                    if (onSyscall) onSyscall(ssn);
                } else if (onInt2e) {
                    onInt2e(ssn);
                }
                T("int 2e syscall " + hex(ssn));
            } else {
                T("int " + hex(vec, 2));
            }
    return true;
}

bool CPU::op_iret()
{
    auto& c = *ctx_;
            if (mode64_) {
                u64 rip = pop64(); pop64(); u64 fl = pop64(); pop64(); pop64();
                r.rflags = (fl & ~0x2ull) | 2;
                c.ip = rip;
            } else {
                u64 eip = pop64();
                (void)pop64();
                u64 fl = pop64();
                r.rflags = (fl & ~0x2ull) | 2;
                c.ip = (u32)eip;
            }
            T(mode64_ ? "iretq" : "iretd");
    return true;
}
bool CPU::op_x87()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    // Single-exit block: the original switch breaks stay breaks.
    do {
            // Minimal x87: memory load/store, stack arithmetic, compare.
            u8 modrm = 0;
            if (!c.fetch(modrm)) { c.faulted = true; c.fault = "trunc"; break; }
            int mod = modrm >> 6, reg = (modrm >> 3) & 7, rm = modrm & 7;
            auto xpush = [&](double d) { r.x87Top = (r.x87Top - 1) & 7; r.x87[r.x87Top].d = d; };
            auto xpop = [&]() -> double { double d = r.x87[r.x87Top].d; r.x87Top = (r.x87Top + 1) & 7; return d; };
            auto xst = [&](int i) -> double& { return r.x87[(r.x87Top + i) & 7].d; };
            auto set_cmp = [&](double x, double y, bool setEflags) {
                r.fpuStatus &= ~(u16)0x4700; // C3,C2,C1,C0
                u16 st = 0;
                unsigned cf = 0, zf = 0, pf = 0;
                if (std::isnan(x) || std::isnan(y)) {
                    st = 0x4500; // C3+C2+C0
                    cf = zf = pf = 1;
                } else if (x < y) {
                    st = 0x0100; // C0
                    cf = 1;
                } else if (x == y) {
                    st = 0x4000; // C3
                    zf = 1;
                }
                r.fpuStatus |= st;
                if (setEflags) {
                    r.rflags &= ~(u64)(FLAG_CF | FLAG_ZF | FLAG_PF | FLAG_OF | FLAG_SF | FLAG_AF);
                    if (cf) r.rflags |= FLAG_CF;
                    if (zf) r.rflags |= FLAG_ZF;
                    if (pf) r.rflags |= FLAG_PF;
                }
            };
            if (mod != 3) {
                // Compute operand address for the few memory forms we support.
                RM m;
                // Rebuild an RM from the already read modrm is awkward; parse remainder manually.
                m.regField = reg;
                if (rm == 4) {
                    u8 sib = 0; if (!c.fetch(sib)) { c.faulted = true; c.fault = "trunc"; break; }
                    int base = sib & 7; int idx = (sib >> 3) & 7; m.scale = 1 << ((sib >> 6) & 3);
                    if (!(idx == 4 && !(c.rex & 2))) m.indexReg = idx | (c.rex & 2 ? 8 : 0);
                    if (base == 5 && mod == 0) { u32 d; if (!c.imm32(d)) { c.faulted = true; break; } m.absolute = true; m.absAddr = (u64)(s64)(s32)d; }
                    else m.baseReg = base | (c.rex & 1 ? 8 : 0);
                } else if (rm == 5 && mod == 0) {
                    u32 d; if (!c.imm32(d)) { c.faulted = true; break; }
                    if (c.mode64) {
                        m.ripRel = true; m.ripDisp = (s32)d;
                    } else {
                        m.absolute = true;
                        m.absAddr = d;
                    }
                } else {
                    m.baseReg = rm | (c.rex & 1 ? 8 : 0);
                }
                if (mod == 1) { u8 d; if (!c.fetch(d)) { c.faulted = true; break; } m.disp = (s8)d; m.hasDisp = true; }
                else if (mod == 2) { u32 d; if (!c.imm32(d)) { c.faulted = true; break; } m.disp = (s32)d; m.hasDisp = true; }
                m.seg = c.seg;
                u64 ea = rm_ea(c, m);
                auto rdmem = [&](int sz, double& out) -> bool {
                    if (sz == 4) { u32 v; if (!mem_.read(ea, v)) return false; float f; std::memcpy(&f, &v, 4); out = f; return true; }
                    if (sz == 8) { u64 v; if (!mem_.read(ea, v)) return false; std::memcpy(&out, &v, 8); return true; }
                    return false;
                };
                auto wrmem = [&](int sz, double v) -> bool {
                    if (sz == 4) { float f = (float)v; u32 o; std::memcpy(&o, &f, 4); return mem_.write(ea, o); }
                    if (sz == 8) { u64 o; std::memcpy(&o, &v, 8); return mem_.write(ea, o); }
                    return false;
                };
                double d = 0;
                if (op == 0xD8 && reg == 2) { if (!rdmem(4, d)) { c.faulted = true; break; } set_cmp(xst(0), d, false); T("fcom dword"); }
                else if (op == 0xD8 && reg == 3) { if (!rdmem(4, d)) { c.faulted = true; break; } set_cmp(xst(0), d, false); xpop(); T("fcomp dword"); }
                else if (op == 0xDC && reg == 2) { if (!rdmem(8, d)) { c.faulted = true; break; } set_cmp(xst(0), d, false); T("fcom qword"); }
                else if (op == 0xDC && reg == 3) { if (!rdmem(8, d)) { c.faulted = true; break; } set_cmp(xst(0), d, false); xpop(); T("fcomp qword"); }
                else if (op == 0xDB && reg == 1) { const s32 v = (s32)std::trunc(xst(0)); mem_.write(ea, v); xpop(); T("fisttp dword"); }
                else if (op == 0xDF && reg == 1) { const s16 v = (s16)std::trunc(xst(0)); mem_.write(ea, v); xpop(); T("fisttp word"); }
                else if (op == 0xDF && reg == 6) { const s64 v = (s64)std::trunc(xst(0)); mem_.write(ea, v); xpop(); T("fisttp qword"); }
                else if (op == 0xD9 && reg == 0) { if (!rdmem(4, d)) { c.faulted = true; c.fault = "fld fault"; break; } xpush(d); T("fld dword [" + hex(ea) + "]"); }
                else if (op == 0xDD && reg == 0) { if (!rdmem(8, d)) { c.faulted = true; c.fault = "fld fault"; break; } xpush(d); T("fld qword [" + hex(ea) + "]"); }
                else if (op == 0xD9 && reg == 2) { wrmem(4, xst(0)); T("fst dword [" + hex(ea) + "]"); }
                else if (op == 0xD9 && reg == 3) { d = xpop(); wrmem(4, d); T("fstp dword [" + hex(ea) + "]"); }
                else if (op == 0xDD && reg == 2) { wrmem(8, xst(0)); T("fst qword [" + hex(ea) + "]"); }
                else if (op == 0xDD && reg == 3) { d = xpop(); wrmem(8, d); T("fstp qword [" + hex(ea) + "]"); }
                else if (op == 0xDB && reg == 0) {
                    s32 v = 0;
                    if (!mem_.read(ea, v)) { c.faulted = true; c.fault = "fild dword fault"; break; }
                    xpush((double)v);
                    T("fild dword [" + hex(ea) + "]");
                } else if (op == 0xDB && (reg == 1 || reg == 2 || reg == 3)) {
                    const s32 v = (reg == 1) ? (s32)xst(0) : (s32)std::nearbyint(xst(0));
                    if (!mem_.write(ea, v)) { c.faulted = true; c.fault = "fist dword fault"; break; }
                    if (reg != 2) xpop();
                    T(reg == 1 ? "fisttp dword" : reg == 2 ? "fist dword" : "fistp dword");
                } else if (op == 0xDF && reg == 0) {
                    s16 v = 0;
                    if (!mem_.read(ea, v)) { c.faulted = true; c.fault = "fild word fault"; break; }
                    xpush((double)v);
                    T("fild word");
                } else if (op == 0xDF && reg == 5) {
                    s64 v = 0;
                    if (!mem_.read(ea, v)) { c.faulted = true; c.fault = "fild qword fault"; break; }
                    xpush((double)v);
                    T("fild qword");
                } else if (op == 0xDF && reg == 7) {
                    const s64 v = (s64)std::nearbyint(xst(0));
                    if (!mem_.write(ea, v)) { c.faulted = true; c.fault = "fistp qword fault"; break; }
                    xpop();
                    T("fistp qword");
                }
                else if (op == 0xD8 && reg == 0) { rdmem(4, d); xst(0) += d; T("fadd dword"); }
                else if (op == 0xDC && reg == 0) { rdmem(8, d); xst(0) += d; T("fadd qword"); }
                else if (op == 0xD8 && reg == 1) { rdmem(4, d); xst(0) *= d; T("fmul dword"); }
                else if (op == 0xDC && reg == 1) { rdmem(8, d); xst(0) *= d; T("fmul qword"); }
                else if (op == 0xD8 && reg == 4) { rdmem(4, d); xst(0) -= d; T("fsub dword"); }
                else if (op == 0xDC && reg == 4) { rdmem(8, d); xst(0) -= d; T("fsub qword"); }
                else if (op == 0xD8 && reg == 6) { rdmem(4, d); xst(0) /= d; T("fdiv dword"); }
                else if (op == 0xDC && reg == 6) { rdmem(8, d); xst(0) /= d; T("fdiv qword"); }
                else if (op == 0xDF && reg == 0) { u16 v; if (!mem_.read(ea, v)) { c.faulted = true; break; } xpush((double)(s16)v); T("fild word"); }
                else if (op == 0xDF && reg == 2) { u16 v = (u16)(s16)llround(xst(0)); mem_.write(ea, v); T("fist word"); }
                else if (op == 0xDF && reg == 3) { u16 v = (u16)(s16)llround(xpop()); mem_.write(ea, v); T("fistp word"); }
                else if (op == 0xDF && reg == 5) { s64 v; if (!mem_.read(ea, v)) { c.faulted = true; break; } xpush((double)v); T("fild qword"); }
                else if (op == 0xDF && reg == 7) { s64 v = (s64)llround(xpop()); mem_.write(ea, v); T("fistp qword"); }
                else if (op == 0xDB && reg == 0) { u32 v; if (!mem_.read(ea, v)) { c.faulted = true; break; } xpush((double)(s32)v); T("fild dword"); }
                else if (op == 0xDB && reg == 2) { u32 v = (u32)(s32)llround(xst(0)); mem_.write(ea, v); T("fist dword"); }
                else if (op == 0xDB && reg == 3) { u32 v = (u32)(s32)llround(xpop()); mem_.write(ea, v); T("fistp dword"); }
                else if (op == 0xDB && reg == 5) {
                    unsigned char b[10] = {};
                    if (!mem_.read(ea, b, 10)) { c.faulted = true; c.fault = "fld tbyte fault"; break; }
                    long double ld = 0;
                    std::memcpy(&ld, b, 10);
                    xpush((double)ld);
                    T("fld tbyte");
                }
                else if (op == 0xDB && reg == 7) {
                    long double ld = (long double)xpop();
                    unsigned char b[10] = {};
                    std::memcpy(b, &ld, 10);
                    mem_.write(ea, b, 10);
                    T("fstp tbyte");
                }
                else if (op == 0xD9 && reg == 5) { u16 v; if (!mem_.read(ea, v)) { c.faulted = true; break; } r.fpuControl = v; T("fldcw"); }
                else if (op == 0xD9 && reg == 7) { mem_.write(ea, r.fpuControl); T("fnstcw"); }
                else {
                    c.faulted = true; c.fault = "unsupported x87 memory op " + hex(op, 2) + "/" + std::to_string(reg);
                }
            } else {
                // Register forms: the common stack arithmetic plus x87 constants.
                int i = rm & 7;
                u16 full = (u16)((op << 8) | modrm);
                if (full == 0xDBE3) {
                    r.x87Top = 0;
                    r.fpuControl = 0x037F;
                    for (auto& v : r.x87) v.u = 0;
                    T("fninit");
                }
                else if (full == 0xDBE2) { T("fnclex"); }
                else if (full == 0xDFE0) { r.gpr[RAX] = (r.gpr[RAX] & ~0xFFFFull) | r.fpuStatus; T("fnstsw ax"); }
                else if (full == 0xD9E0) { xst(0) = -xst(0); T("fchs"); }
                else if (full == 0xD9E1) { xst(0) = std::fabs(xst(0)); T("fabs"); }
                else if (full == 0xD9E4) { set_cmp(xst(0), 0.0, false); T("ftst"); }
                else if (full == 0xD9E8) { xpush(1.0); T("fld1"); }
                else if (full == 0xD9EE) { xpush(0.0); T("fldz"); }
                else if (full == 0xD9FA) { xst(0) = std::sqrt(xst(0)); T("fsqrt"); }
                else if (full == 0xD9E5) { T("fxam"); }
                else if (full == 0xDED9) { set_cmp(xst(0), xst(1), false); xpop(); xpop(); T("fcompp"); }
                else if (op == 0xD8 && reg == 0) { xst(0) += xst(i); T("fadd st0, st" + std::to_string(i)); }
                else if (op == 0xD8 && reg == 1) { xst(0) *= xst(i); T("fmul st0, st" + std::to_string(i)); }
                else if (op == 0xD8 && reg == 4) { xst(0) -= xst(i); T("fsub st0, st" + std::to_string(i)); }
                else if (op == 0xD8 && reg == 5) { xst(0) = xst(i) - xst(0); T("fsubr st0, st" + std::to_string(i)); }
                else if (op == 0xD8 && reg == 6) { xst(0) /= xst(i); T("fdiv st0, st" + std::to_string(i)); }
                else if (op == 0xD8 && reg == 7) { xst(0) = xst(i) / xst(0); T("fdivr st0, st" + std::to_string(i)); }
                else if (op == 0xDE && reg == 0) { xst(1) += xst(0); xpop(); T("faddp"); }
                else if (op == 0xDE && reg == 1) { xst(1) *= xst(0); xpop(); T("fmulp"); }
                else if (op == 0xDE && reg == 4) { xst(1) = xst(0) - xst(1); xpop(); T("fsubrp"); }
                else if (op == 0xDE && reg == 5) { xst(1) -= xst(0); xpop(); T("fsubp"); }
                else if (op == 0xDE && reg == 6) { xst(1) = xst(0) / xst(1); xpop(); T("fdivrp"); }
                else if (op == 0xDE && reg == 7) { xst(1) /= xst(0); xpop(); T("fdivp"); }
                else if (op == 0xD9 && reg == 0) { xpush(xst(i)); T("fld st" + std::to_string(i)); }
                else if (op == 0xD9 && reg == 1) { std::swap(xst(0), xst(i)); T("fxch st" + std::to_string(i)); }
                else if (full == 0xD9F6) { r.x87Top = (r.x87Top + 1) & 7; T("fdecstp"); }
                else if (full == 0xD9F7) { r.x87Top = (r.x87Top - 1) & 7; T("fincstp"); }
                else if (full == 0xD9F0) { xst(0) = std::pow(2.0, xst(0)) - 1.0; T("f2xm1"); }
                else if (full == 0xD9F1) { xst(1) = xst(1) * std::log2(xst(0)); xpop(); T("fyl2x"); }
                else if (full == 0xD9F3) { xst(1) = std::atan2(xst(1), xst(0)); xpop(); T("fpatan"); }
                else if (full == 0xD9F2) { const double t = std::tan(xst(0)); xst(0) = t; xpush(1.0); T("fptan"); }
                else if (full == 0xD9F5 || full == 0xD9F8) { xst(0) = std::fmod(xst(0), xst(1)); T(full == 0xD9F5 ? "fprem1" : "fprem"); }
                else if (full == 0xD9F9) { xst(1) = xst(1) * std::log2(xst(0) + 1.0); xpop(); T("fyl2xp1"); }
                else if (full == 0xD9FC) { xst(0) = std::nearbyint(xst(0)); T("frndint"); }
                else if (full == 0xD9FD) { xst(0) *= std::pow(2.0, std::trunc(xst(1))); T("fscale"); }
                else if (full == 0xD9FE) { xst(0) = std::sin(xst(0)); T("fsin"); }
                else if (full == 0xD9FF) { xst(0) = std::cos(xst(0)); T("fcos"); }
                else if (full == 0xD9FB) { const double x = xst(0); const double s = std::sin(x); const double c = std::cos(x); xpush(c); std::swap(xst(0), xst(1)); xst(0) = s; T("fsincos"); }
                else if (op == 0xDB && reg == 6) { set_cmp(xst(0), xst(i), true); T("fcomi"); }
                else if (op == 0xDB && reg == 5) { set_cmp(xst(0), xst(i), true); T("fucomi"); }
                else if (op == 0xDF && reg == 6) { set_cmp(xst(0), xst(i), true); xpop(); T("fcomip"); }
                else if (op == 0xDF && reg == 5) { set_cmp(xst(0), xst(i), true); xpop(); T("fucomip"); }
                else {
                    c.faulted = true; c.fault = "unsupported x87 op " + hex(op, 2) + " /" + std::to_string(reg);
                }
            }
            break;
        } while (0);
    return true;
}

bool CPU::op_loop()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
            u8 rel = 0;
            if (!c.imm8(rel)) { c.faulted = true; c.fault = "trunc"; return true; }
            u64 target = c.ip + (s64)(s8)rel;
            if (!mode64_) target &= 0xFFFFFFFFull;
            bool take = false;
            const char* nm = "loop";
            // LOOP/JCXZ use RCX by default in long mode; the 67 prefix and
            // 32-bit compatibility mode select ECX (CX with 67 in 32-bit mode).
            const int csz = (!mode64_ && c.addr32) ? 2
                          : (!mode64_ || c.addr32) ? 4 : 8;
            if (op == 0xE0) {
                set_reg(RCX, csz, get_reg(RCX, csz) - 1);
                take = get_reg(RCX, csz) != 0 && !zf();
                nm = "loopne";
            } else if (op == 0xE1) {
                set_reg(RCX, csz, get_reg(RCX, csz) - 1);
                take = get_reg(RCX, csz) != 0 && zf();
                nm = "loope";
            } else if (op == 0xE2) {
                set_reg(RCX, csz, get_reg(RCX, csz) - 1);
                take = get_reg(RCX, csz) != 0;
            } else {
                take = get_reg(RCX, csz) == 0;
                nm = csz == 8 ? "jrcxz" : csz == 4 ? "jecxz" : "jcxz";
            }
            T(std::string(nm) + " " + hex(target));
            if (take) jmp_to(target);
    return true;
}

bool CPU::op_in_out()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
            bool isIn = (op == 0xE4 || op == 0xE5 || op == 0xEC || op == 0xED);
            bool isDx = (op == 0xEC || op == 0xED || op == 0xEE || op == 0xEF);
            bool wide = (op == 0xE5 || op == 0xED || op == 0xE7 || op == 0xEF);
            if (!isDx) { u8 port; if (!c.imm8(port)) { c.faulted = true; c.fault = "trunc"; return true; } }
            if (isIn) {
                // No hypervisor backdoor: return all-ones and scrub the VMX
                // magic registers a VMware probe would leave behind.
                r.gpr[RAX] = ~0ull;
                r.gpr[RBX] = 0;
                r.gpr[RCX] = 0;
                r.gpr[RDX] = 0;
                T(std::string("in ") + (wide ? "eax" : "al") + ", dx");
            } else {
                T(std::string("out dx, ") + (wide ? "eax" : "al"));
            }
    return true;
}
bool CPU::op_call_rel32()
{
    auto& c = *ctx_;
            u32 rel = 0;
            if (!c.imm32(rel)) { c.faulted = true; c.fault = "trunc"; return true; }
            u64 ret = c.ip;
            u64 target = c.ip + (s64)(s32)rel;
            push64(ret);
            jmp_to(target);
            T("call " + hex(c.ip));
    return true;
}

bool CPU::op_jmp_rel32()
{
    auto& c = *ctx_;
            u32 rel = 0;
            if (!c.imm32(rel)) { c.faulted = true; c.fault = "trunc"; return true; }
            u64 target = c.ip + (s64)(s32)rel;
            jmp_to(target);
            T("jmp " + hex(c.ip));
    return true;
}

bool CPU::op_jmp_far()
{
    auto& c = *ctx_;
            // Far jump ptr16:32. Only the flat 32-bit view exists; the
            // selector is accepted and ignored like Windows does for flat CS.
            if (mode64_) {
                c.faulted = true; c.fault = "invalid opcode EA in 64-bit mode";
                return true;
            }
            u32 off = 0;
            u16 sel = 0;
            if (c.op16) {
                u16 off16 = 0;
                if (!c.imm16(off16) || !c.imm16(sel)) { c.faulted = true; c.fault = "trunc"; return true; }
                off = off16;
            } else if (!c.imm32(off) || !c.imm16(sel)) {
                c.faulted = true; c.fault = "trunc"; return true;
            }
            c.ip = off;
            T("jmp far " + hex(sel) + ":" + hex(off));
    return true;
}

bool CPU::op_jmp_rel8()
{
    auto& c = *ctx_;
            u8 rel = 0;
            if (!c.imm8(rel)) { c.faulted = true; c.fault = "trunc"; return true; }
            u64 target = c.ip + (s64)(s8)rel;
            jmp_to(target);
            T("jmp " + hex(c.ip));
    return true;
}

bool CPU::op_call_far()
{
    auto& c = *ctx_;
            // Far call ptr16:32: selector then EIP on the stack, EIP on top.
            if (mode64_) {
                c.faulted = true; c.fault = "invalid opcode 9A in 64-bit mode";
                return true;
            }
            u32 off = 0;
            u16 sel = 0;
            if (c.op16) {
                u16 off16 = 0;
                if (!c.imm16(off16) || !c.imm16(sel)) { c.faulted = true; c.fault = "trunc"; return true; }
                off = off16;
            } else if (!c.imm32(off) || !c.imm16(sel)) {
                c.faulted = true; c.fault = "trunc"; return true;
            }
            const int n = c.op16 ? 2 : 4;
            auto pushN = [&](u64 v) {
                u64 sp = (u32)get_reg(RSP, 4) - (u64)n;
                set_reg(RSP, 4, sp);
                if (n == 4) { u32 x = (u32)v; mem_.write(sp, x); }
                else { u16 x = (u16)v; mem_.write(sp, x); }
            };
            pushN(sel);
            pushN(c.ip);
            c.ip = off;
            T("call far " + hex(sel) + ":" + hex(off));
    return true;
}
bool CPU::op_grp3()
{
    auto& c = *ctx_;
    const u8 op = pendingIndex_;
    const int osz = opsize();
    // Single-exit block: the original switch breaks stay breaks.
    do {
            RM m;
            if (parse_modrm(c, m)) {
                int size = (op == 0xF6) ? 1 : osz;
                int sub = m.regField & 7;
                u64 imm = 0;
                if (sub <= 1) {
                    if (size == 1) { u8 b; if (!c.imm8(b)) { c.faulted = true; c.fault = "trunc"; break; } imm = b; }
                    else if (size == 2) { u16 w; if (!c.imm16(w)) { c.faulted = true; c.fault = "trunc"; break; } imm = w; }
                    else { u32 d; if (!c.imm32(d)) { c.faulted = true; c.fault = "trunc"; break; } imm = sext(d, 4); }
                }
                u64 v = 0;
                if (!read_rm(m, size, v)) break;
                switch (sub) {
                case 0: case 1: {
                    logic_flags(*this, v & imm, size);
                    T("test " + rmS(m, size) + ", " + hex(imm & width_mask(size)));
                    break;
                }
                case 2: write_rm(m, size, (~v) & width_mask(size)); T("not " + rmS(m, size)); break;
                case 3: write_rm(m, size, sub_flags(*this, 0, v, size, false)); T("neg " + rmS(m, size)); break;
                case 4: { // mul
                    u64 high = 0;
                    if (size == 1) { u16 p = (u16)((u8)get_reg(RAX, 1)) * (u16)(u8)v; set_reg(RAX, 2, p); high = p >> 8; }
                    else if (size == 2) { u32 p = (u32)(u16)get_reg(RAX, 2) * (u32)(u16)v; set_reg(RAX, 2, p); set_reg(RDX, 2, p >> 16); high = p >> 16; }
                    else if (size == 4) { u64 p = (u64)(u32)get_reg(RAX, 4) * (u64)(u32)v; set_reg(RAX, 4, p); set_reg(RDX, 4, p >> 32); high = p >> 32; }
                    else { u128 p = (u128)get_reg(RAX, 8) * v; set_reg(RAX, 8, (u64)p); set_reg(RDX, 8, (u64)(p >> 64)); high = (u64)(p >> 64); }
                    setf(FLAG_CF, high != 0); setf(FLAG_OF, high != 0);
                    T("mul " + rmS(m, size));
                    break;
                }
                case 5: { // imul
                    if (size == 1) { s16 p = (s16)(s8)get_reg(RAX, 1) * (s16)(s8)v; set_reg(RAX, 2, (u16)p); setf(FLAG_CF, p != (s16)(s8)p); setf(FLAG_OF, p != (s16)(s8)p); }
                    else if (size == 2) { s32 p = (s32)(s16)get_reg(RAX, 2) * (s32)(s16)v; set_reg(RAX, 2, (u16)p); set_reg(RDX, 2, (u16)(p >> 16)); setf(FLAG_CF, p != (s32)(s16)p); setf(FLAG_OF, p != (s32)(s16)p); }
                    else if (size == 4) { s64 p = (s64)(s32)get_reg(RAX, 4) * (s64)(s32)v; set_reg(RAX, 4, (u32)p); set_reg(RDX, 4, (u32)(p >> 32)); setf(FLAG_CF, p != (s64)(s32)p); setf(FLAG_OF, p != (s64)(s32)p); }
                    else { s128 p = (s128)(s64)get_reg(RAX, 8) * (s128)(s64)v; set_reg(RAX, 8, (u64)p); set_reg(RDX, 8, (u64)(p >> 64)); setf(FLAG_CF, p != (s128)(s64)(u64)p); setf(FLAG_OF, p != (s128)(s64)(u64)p); }
                    T("imul " + rmS(m, size));
                    break;
                }
                case 6: { // div
                    if (v == 0) { c.faulted = true; c.fault = "divide by zero"; break; }
                    const u64 vv = v & width_mask(size);
                    auto overflow = [&] { c.faulted = true; c.fault = "divide error"; };
                    if (size == 1) {
                        u16 total = (u16)get_reg(RAX, 2);
                        u16 q = total / (u8)vv;
                        if (q > 0xFF) { overflow(); break; }
                        set_reg(RAX, 1, q); set_reg8(4, total % (u8)vv);
                    } else if (size == 2) {
                        u16 hi = (u16)get_reg(RDX, 2);
                        if (hi >= (u16)vv) { overflow(); break; }
                        u32 total = ((u32)hi << 16) | (u16)get_reg(RAX, 2);
                        set_reg(RAX, 2, total / (u16)vv); set_reg(RDX, 2, total % (u16)vv);
                    } else if (size == 4) {
                        u32 hi = (u32)get_reg(RDX, 4);
                        if (hi >= (u32)vv) { overflow(); break; }
                        u64 total = ((u64)hi << 32) | (u32)get_reg(RAX, 4);
                        set_reg(RAX, 4, total / (u32)vv); set_reg(RDX, 4, total % (u32)vv);
                    } else {
                        u64 hi = get_reg(RDX, 8);
                        if (hi >= vv) { overflow(); break; }
                        u128 total = ((u128)hi << 64) | get_reg(RAX, 8);
                        set_reg(RAX, 8, (u64)(total / vv)); set_reg(RDX, 8, (u64)(total % vv));
                    }
                    T("div " + rmS(m, size));
                    break;
                }
                case 7: { // idiv
                    if (v == 0) { c.faulted = true; c.fault = "divide by zero"; break; }
                    auto overflow = [&] { c.faulted = true; c.fault = "divide error"; };
                    if (size == 1) {
                        s16 total = (s16)get_reg(RAX, 2);
                        s16 d = (s8)v;
                        s32 q = (s32)total / d;
                        if (q < -128 || q > 127) { overflow(); break; }
                        set_reg(RAX, 1, (u8)q); set_reg8(4, (u8)((s32)total % d));
                    } else if (size == 2) {
                        s32 total = (s32)(((u32)(u16)get_reg(RDX, 2) << 16) | (u16)get_reg(RAX, 2));
                        s32 d = (s16)v;
                        s64 q = (s64)total / d;
                        if (q < -32768 || q > 32767) { overflow(); break; }
                        set_reg(RAX, 2, (u16)q); set_reg(RDX, 2, (u16)((s64)total % d));
                    } else if (size == 4) {
                        s64 total = (s64)(((u64)(u32)get_reg(RDX, 4) << 32) | (u32)get_reg(RAX, 4));
                        s64 d = (s32)v;
                        s128 q = (s128)total / d;
                        if (q < INT32_MIN || q > INT32_MAX) { overflow(); break; }
                        set_reg(RAX, 4, (u32)(s64)q); set_reg(RDX, 4, (u32)(s64)((s128)total % d));
                    } else {
                        u128 ut = ((u128)get_reg(RDX, 8) << 64) | get_reg(RAX, 8);
                        s128 total = (s128)ut;
                        s64 d = (s64)v;
                        s128 q = total / d;
                        if (q < INT64_MIN || q > INT64_MAX) { overflow(); break; }
                        set_reg(RAX, 8, (u64)(s64)q); set_reg(RDX, 8, (u64)(s64)(total % d));
                    }
                    T("idiv " + rmS(m, size));
                    break;
                }
                }
            }
            break;
        } while (0);
    return true;
}

bool CPU::op_clc()
{
    setf(FLAG_CF, false);
    T("clc");
    return true;
}

bool CPU::op_stc()
{
    setf(FLAG_CF, true);
    T("stc");
    return true;
}

bool CPU::op_cli()
{
    setf(FLAG_IF, false);
    T("cli");
    return true;
}

bool CPU::op_sti()
{
    setf(FLAG_IF, true);
    T("sti");
    return true;
}

bool CPU::op_cld()
{
    setf(FLAG_DF, false);
    T("cld");
    return true;
}

bool CPU::op_std()
{
    setf(FLAG_DF, true);
    T("std");
    return true;
}
bool CPU::op_grp4()
{
    auto& c = *ctx_;
            RM m;
            if (parse_modrm(c, m)) {
                u64 v = 0;
                if (read_rm(m, 1, v)) {
                    if ((m.regField & 7) == 0) {
                        const bool carry = cf();
                        write_rm(m, 1, add_flags(*this, v, 1, 1, false));
                        setf(FLAG_CF, carry);
                        T("inc " + rmS(m, 1));
                    } else if ((m.regField & 7) == 1) {
                        const bool carry = cf();
                        write_rm(m, 1, sub_flags(*this, v, 1, 1, false));
                        setf(FLAG_CF, carry);
                        T("dec " + rmS(m, 1));
                    } else { c.faulted = true; c.fault = "invalid group4"; }
                }
            }
    return true;
}

bool CPU::op_grp5()
{
    auto& c = *ctx_;
    const int osz = opsize();
    // Single-exit block: the original switch breaks stay breaks.
    do {
            RM m;
            if (parse_modrm(c, m)) {
                int sub = m.regField & 7;
                const int nearPs = mode64_ ? 8 : (c.op16 ? 2 : 4);
                const int farPs = mode64_ ? ((c.rexPresent && (c.rex & 8))
                                                 ? 8 : (c.op16 ? 2 : 4))
                                          : (c.op16 ? 2 : 4);
                auto pushSized = [&](u64 v, int n) {
                    u64 sp = get_reg(RSP, mode64_ ? 8 : 4) - (u64)n;
                    if (!mode64_) sp &= 0xFFFFFFFFull;
                    set_reg(RSP, mode64_ ? 8 : 4, sp);
                    if (n == 8) mem_.write(sp, v);
                    else if (n == 4) { u32 x = (u32)v; mem_.write(sp, x); }
                    else { u16 x = (u16)v; mem_.write(sp, x); }
                };
                if (sub == 2 || sub == 3) {
                    if (sub == 3) {
                        // Far call m16:32 / m16:64; operand size follows the
                        // segment selector size in memory and REX.W on the
                        // stack. Selectors are ignored in the flat model.
                        if (m.isReg) {
                            c.faulted = true;
                            c.fault = "far call requires a memory operand";
                            break;
                        }
                        u64 ea = rm_ea(c, m);
                        u64 off = 0;
                        u16 sel = 0;
                        bool ok = false;
                        if (farPs == 8) {
                            ok = mem_.read(ea, &off, 8) && mem_.read(ea + 8, sel);
                        } else if (farPs == 4) {
                            u32 x = 0;
                            ok = mem_.read(ea, &x, 4) && mem_.read(ea + 4, sel);
                            off = x;
                        } else {
                            u16 x = 0;
                            ok = mem_.read(ea, &x, 2) && mem_.read(ea + 2, sel);
                            off = x;
                        }
                        if (!ok) {
                            c.faulted = true;
                            c.fault = "far call deref fault";
                            break;
                        }
                        if (!mode64_) off &= 0xFFFFFFFFull;
                        pushSized(sel, farPs);
                        pushSized(c.ip, farPs);
                        c.ip = off;
                        T("call far " + hex(sel) + ":" + hex(off));
                    } else {
                        u64 target = 0;
                        if (m.isReg) target = get_reg(m.regIndex, nearPs);
                        else {
                            target = rm_ea(c, m);
                            if (nearPs == 8) {
                                if (!mem_.read(target, &target, 8)) {
                                    c.faulted = true; c.fault = "call deref fault"; break;
                                }
                            } else if (nearPs == 4) {
                                u32 x = 0;
                                if (!mem_.read(target, &x, 4)) {
                                    c.faulted = true; c.fault = "call deref fault"; break;
                                }
                                target = x;
                            } else {
                                u16 x = 0;
                                if (!mem_.read(target, &x, 2)) {
                                    c.faulted = true; c.fault = "call deref fault"; break;
                                }
                                target = x;
                            }
                            if (!mode64_) target &= 0xFFFFFFFFull;
                        }
                        pushSized(c.ip, nearPs);
                        c.ip = target;
                        T("call " + rmS(m, nearPs));
                        if (onCall) onCall(target);
                    }
                } else if (sub == 4 || sub == 5) {
                    if (sub == 5) {
                        // Far jump m16:32 / m16:64.
                        if (m.isReg) {
                            c.faulted = true;
                            c.fault = "far jmp requires a memory operand";
                            break;
                        }
                        u64 ea = rm_ea(c, m);
                        u64 off = 0;
                        u16 sel = 0;
                        bool ok = false;
                        if (farPs == 8) ok = mem_.read(ea, &off, 8) && mem_.read(ea + 8, sel);
                        else if (farPs == 4) {
                            u32 x = 0;
                            ok = mem_.read(ea, &x, 4) && mem_.read(ea + 4, sel);
                            off = x;
                        } else {
                            u16 x = 0;
                            ok = mem_.read(ea, &x, 2) && mem_.read(ea + 2, sel);
                            off = x;
                        }
                        if (!ok) {
                            c.faulted = true;
                            c.fault = "far jmp deref fault";
                            break;
                        }
                        if (!mode64_) off &= 0xFFFFFFFFull;
                        c.ip = off;
                        T("jmp far " + hex(sel) + ":" + hex(off));
                    } else {
                        u64 target = 0;
                        if (m.isReg) target = get_reg(m.regIndex, nearPs);
                        else if (nearPs == 8) {
                            if (!mem_.read(rm_ea(c, m), &target, 8)) {
                                c.faulted = true; c.fault = "jmp deref fault"; break;
                            }
                        } else if (nearPs == 4) {
                            u32 x = 0;
                            if (!mem_.read(rm_ea(c, m), &x, 4)) {
                                c.faulted = true; c.fault = "jmp deref fault"; break;
                            }
                            target = x;
                        } else {
                            u16 x = 0;
                            if (!mem_.read(rm_ea(c, m), &x, 2)) {
                                c.faulted = true; c.fault = "jmp deref fault"; break;
                            }
                            target = x;
                        }
                        if (!mode64_) target &= 0xFFFFFFFFull;
                        c.ip = target;
                        T("jmp " + rmS(m, nearPs));
                    }
                } else if (sub == 6) {
                    const int pushPs = mode64_ ? (c.op16 ? 2 : 8) : (c.op16 ? 2 : 4);
                    u64 v = 0;
                    if (m.isReg) v = get_reg(m.regIndex, pushPs);
                    else if (pushPs == 8) {
                        if (!mem_.read(rm_ea(c, m), &v, 8)) {
                            c.faulted = true; c.fault = "push deref fault"; break;
                        }
                    } else if (pushPs == 4) {
                        u32 x = 0;
                        if (!mem_.read(rm_ea(c, m), &x, 4)) {
                            c.faulted = true; c.fault = "push deref fault"; break;
                        }
                        v = x;
                    } else {
                        u16 x = 0;
                        if (!mem_.read(rm_ea(c, m), &x, 2)) {
                            c.faulted = true; c.fault = "push deref fault"; break;
                        }
                        v = x;
                    }
                    pushSized(v, pushPs);
                    T("push " + rmS(m, pushPs));
                } else {
                    u64 v = 0;
                    if (!read_rm(m, osz, v)) break;
                    if (sub == 0) {
                        const bool carry = cf();
                        write_rm(m, osz, add_flags(*this, v, 1, osz, false));
                        setf(FLAG_CF, carry);
                        T("inc " + rmS(m, osz));
                    } else if (sub == 1) {
                        const bool carry = cf();
                        write_rm(m, osz, sub_flags(*this, v, 1, osz, false));
                        setf(FLAG_CF, carry);
                        T("dec " + rmS(m, osz));
                    } else {
                        c.faulted = true;
                        c.fault = "unsupported group5 /" + std::to_string(sub);
                    }
                }
            }
            break;
        } while (0);
    return true;
}

bool CPU::op_0f()
{
    auto& c = *ctx_;
    u8 op2 = 0;
    if (!c.fetch(op2)) {
        c.faulted = true;
        c.fault = "truncated 0F opcode";
        return true;
    }
    return exec_map2(c, op2);
}

bool CPU::op_hlt()
{
    halted_ = true;
    lastError_ = "HLT at RIP=" + hex(r.rip);
    T("hlt");
    return false;
}

bool CPU::op_int1()
{
    T("int1");
    return true;
}

bool CPU::op_cmc()
{
    setf(FLAG_CF, !cf());
    T("cmc");
    return true;
}

bool CPU::op_invalid()
{
    auto& c = *ctx_;
    c.faulted = true;
    c.fault = "unimplemented opcode " + hex(pendingOpcode_, 2);
    return true;
}

bool CPU::op_0f_dispatch() { return exec_map2(*ctx_, pendingIndex_); }
bool CPU::op_0f38_dispatch() { return exec_map3(*ctx_, pendingIndex_); }
bool CPU::op_0f3a_dispatch() { return exec_map4(*ctx_, pendingIndex_); }

} // namespace emu
