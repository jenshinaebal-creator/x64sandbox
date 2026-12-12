#include "cpu/cpu_internal.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace emu::detail {

namespace {
// ModRM register operands with 8-bit size must go through the AH/CH/DH/BH
// aware accessors unless a REX prefix selected SPL/BPL/SIL/DIL.
inline u64 get_gpr_maybe8(CPU& c, int idx, int size)
{
    return size == 1 ? c.get_reg8(idx) : c.get_reg(idx, size);
}
inline void set_gpr_maybe8(CPU& c, int idx, int size, u64 v)
{
    if (size == 1) c.set_reg8(idx, v);
    else c.set_reg(idx, size, v);
}
} // namespace

std::string reg_name(int idx, int size, bool rex)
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
    if (size == 1 && !rex && i >= 4 && i < 8) return nh8[i - 4];
    switch (size) {
    case 1: return n8[i];
    case 2: return n16[i];
    case 4: return n32[i];
    default: return n64[i];
    }
}

bool parse_modrm(DecodeCtx& c, RM& m)
{
    u8 modrm = 0;
    if (!c.fetch(modrm)) return false;
    int mod = modrm >> 6;
    int reg = (modrm >> 3) & 7;
    int rm = modrm & 7;

    m.regField = reg | (c.mode64 && c.rexPresent && (c.rex & 4) ? 8 : 0);
    m.seg = c.seg;

    if (mod == 3) {
        m.isReg = true;
        m.regIndex = rm | (c.mode64 && c.rexPresent && (c.rex & 1) ? 8 : 0);
        return true;
    }

    if (rm == 4) {
        u8 sib = 0;
        if (!c.fetch(sib)) return false;
        m.scale = 1 << ((sib >> 6) & 3);
        int index = (sib >> 3) & 7;
        int base = sib & 7;
        if (!(index == 4 && !(c.mode64 && c.rexPresent && (c.rex & 2))))
            m.indexReg = index | (c.mode64 && c.rexPresent && (c.rex & 2) ? 8 : 0);
        if (base == 5 && mod == 0) {
            u32 disp = 0;
            if (!c.imm32(disp)) return false;
            m.absolute = true;
            m.absAddr = (u64)(s64)(s32)disp;
        } else {
            m.baseReg = base | (c.mode64 && c.rexPresent && (c.rex & 1) ? 8 : 0);
        }
        if (mod == 1) {
            u8 d = 0;
            if (!c.fetch(d)) return false;
            m.disp = (s8)d;
            m.hasDisp = true;
        } else if (mod == 2) {
            u32 d = 0;
            if (!c.imm32(d)) return false;
            m.disp = (s32)d;
            m.hasDisp = true;
        }
    } else if (rm == 5 && mod == 0) {
        u32 disp = 0;
        if (!c.imm32(disp)) return false;
        if (c.mode64 && !c.addr32) {
            m.ripRel = true;
            m.ripDisp = (s32)disp;
        } else {
            m.absolute = true;
            m.absAddr = disp;
        }
    } else {
        m.baseReg = rm | (c.mode64 && c.rexPresent && (c.rex & 1) ? 8 : 0);
        if (mod == 1) {
            u8 d = 0;
            if (!c.fetch(d)) return false;
            m.disp = (s8)d;
            m.hasDisp = true;
        } else if (mod == 2) {
            u32 d = 0;
            if (!c.imm32(d)) return false;
            m.disp = (s32)d;
            m.hasDisp = true;
        }
    }
    return true;
}

u64 rm_ea(const DecodeCtx& c, const RM& m)
{
    u64 ea = 0;
    if (m.absolute) {
        ea = m.absAddr;
        if (m.indexReg >= 0) ea += c.cpu.r.gpr[m.indexReg] * (u64)m.scale;
    } else if (m.ripRel) {
        ea = c.ip + (u64)m.ripDisp;
    } else {
        if (m.baseReg >= 0) ea += c.cpu.r.gpr[m.baseReg];
        if (m.indexReg >= 0) ea += c.cpu.r.gpr[m.indexReg] * (u64)m.scale;
        if (m.hasDisp) ea += (u64)m.disp;
    }
    if (!c.mode64 || c.addr32) ea &= 0xFFFFFFFFull;
    if (m.seg == 1) ea += c.cpu.r.fsbase;
    else if (m.seg == 2) ea += c.cpu.r.gsbase;
    if (!c.mode64) ea &= 0xFFFFFFFFull;
    return ea;
}

std::string rm_text(const DecodeCtx& c, const RM& m, int size)
{
    if (m.isReg) return reg_name(m.regIndex, size, c.rexPresent);
    std::string s;
    if (m.seg == 1) s += "fs:";
    else if (m.seg == 2) s += "gs:";
    s += "[";
    if (m.absolute) {
        s += hex(m.absAddr);
    } else if (m.ripRel) {
        s += "rip";
        if (m.ripDisp > 0) s += "+" + hex((u64)m.ripDisp);
        else if (m.ripDisp < 0) s += "-" + hex((u64)(-m.ripDisp));
    } else {
        bool any = false;
        if (m.baseReg >= 0) {
            s += reg_name(m.baseReg, 8, true);
            any = true;
        }
        if (m.indexReg >= 0) {
            if (any) s += "+";
            s += reg_name(m.indexReg, 8, true);
            if (m.scale > 1) s += "*" + std::to_string(m.scale);
            any = true;
        }
        if (m.hasDisp && m.disp != 0) {
            if (any) {
                s += m.disp > 0 ? "+" : "-";
                s += hex((u64)(m.disp > 0 ? m.disp : -m.disp));
            } else {
                s += hex((u64)m.disp);
            }
        } else if (!any) {
            s += "0x0";
        }
    }
    s += "]";
    return s;
}

static bool read_rm_bytes(DecodeCtx& c, const RM& m, int size, u128& out)
{
    if (m.isReg) {
        u128 full = ((u128)c.cpu.r.xmm[m.regIndex & 15].hi << 64) |
                    c.cpu.r.xmm[m.regIndex & 15].lo;
        out = size >= 16 ? full : (full & (((u128)1 << (size * 8)) - 1));
        return true;
    }
    unsigned char buf[16] = {};
    if (!c.mem.read(rm_ea(c, m), buf, (size_t)size)) return false;
    out = 0;
    for (int i = size - 1; i >= 0; i--) out = (out << 8) | buf[i];
    return true;
}

static bool write_rm_bytes(DecodeCtx& c, const RM& m, int size, u128 v)
{
    if (m.isReg) {
        u128 full = ((u128)c.cpu.r.xmm[m.regIndex & 15].hi << 64) |
                    c.cpu.r.xmm[m.regIndex & 15].lo;
        u128 mask = size >= 16 ? ~(u128)0 : (((u128)1 << (size * 8)) - 1);
        full = (full & ~mask) | (v & mask);
        c.cpu.r.xmm[m.regIndex & 15].lo = (u64)full;
        c.cpu.r.xmm[m.regIndex & 15].hi = (u64)(full >> 64);
        return true;
    }
    unsigned char buf[16];
    for (int i = 0; i < size; i++) { buf[i] = (unsigned char)(v & 0xFF); v >>= 8; }
    return c.mem.write(rm_ea(c, m), buf, (size_t)size);
}

bool rm_read(DecodeCtx& c, const RM& m, int size, u64& out)
{
    if (m.isReg) {
        if (size == 1) out = c.cpu.get_reg8(m.regIndex);
        else out = c.cpu.get_reg(m.regIndex, size);
        return true;
    }
    unsigned char buf[8] = {};
    if (!c.mem.read(rm_ea(c, m), buf, (size_t)size)) return false;
    out = 0;
    for (int i = size - 1; i >= 0; i--) out = (out << 8) | buf[i];
    return true;
}

bool rm_write(DecodeCtx& c, const RM& m, int size, u64 v)
{
    if (m.isReg) {
        if (size == 1) c.cpu.set_reg8(m.regIndex, v);
        else c.cpu.set_reg(m.regIndex, size, v);
        return true;
    }
    unsigned char buf[8];
    for (int i = 0; i < size; i++) { buf[i] = (unsigned char)(v & 0xFF); v >>= 8; }
    return c.mem.write(rm_ea(c, m), buf, (size_t)size);
}

static inline u32 lane32(u128 v, int i) { return (u32)(v >> (32 * i)); }
static inline u64 lane64(u128 v, int i) { return (u64)(v >> (64 * i)); }
static inline void setlane32(u128& v, int i, u32 x)
{
    v &= ~((u128)0xFFFFFFFFull << (32 * i));
    v |= (u128)x << (32 * i);
}
static inline void setlane64(u128& v, int i, u64 x)
{
    u128 mask = (u128)0xFFFFFFFFFFFFFFFFull << (64 * i);
    v = (v & ~mask) | ((u128)x << (64 * i));
}
static inline float f32(u128 v, int lane)
{
    u32 b = lane32(v, lane);
    float f;
    std::memcpy(&f, &b, 4);
    return f;
}
static inline void setf32(u128& v, int lane, float f)
{
    u32 b;
    std::memcpy(&b, &f, 4);
    setlane32(v, lane, b);
}
static inline double f64(u128 v, int lane)
{
    u64 b = lane64(v, lane);
    double d;
    std::memcpy(&d, &b, 8);
    return d;
}
static inline void setf64(u128& v, int lane, double d)
{
    u64 b;
    std::memcpy(&b, &d, 8);
    setlane64(v, lane, b);
}

static void set_sse_compare_flags(CPU& cpu, double x, double y)
{
    cpu.r.rflags &= ~(u64)(FLAG_CF | FLAG_ZF | FLAG_PF | FLAG_OF | FLAG_SF | FLAG_AF);
    if (std::isnan(x) || std::isnan(y)) {
        cpu.r.rflags |= FLAG_CF | FLAG_ZF | FLAG_PF;
    } else if (x < y) {
        cpu.r.rflags |= FLAG_CF;
    } else if (x == y) {
        cpu.r.rflags |= FLAG_ZF;
    }
}

static u128 sse_cmp_eq(u128 a, u128 b, int bits)
{
    u128 r = 0;
    for (int i = 0; i < 128 / bits; i++) {
        bool eq;
        if (bits == 8) eq = (u8)(a >> (8 * i)) == (u8)(b >> (8 * i));
        else if (bits == 16) eq = (u16)(a >> (16 * i)) == (u16)(b >> (16 * i));
        else if (bits == 32) eq = lane32(a, i) == lane32(b, i);
        else eq = lane64(a, i) == lane64(b, i);
        if (eq) {
            if (bits == 8) r |= (u128)0xFF << (8 * i);
            else if (bits == 16) r |= (u128)0xFFFF << (16 * i);
            else if (bits == 32) r |= (u128)0xFFFFFFFFull << (32 * i);
            else r |= (u128)~0ull << (64 * i);
        }
    }
    return r;
}

static u128 sse_cmp_gt(u128 a, u128 b, int bits, bool sign)
{
    u128 r = 0;
    for (int i = 0; i < 128 / bits; i++) {
        bool gt;
        if (bits == 8) {
            gt = sign ? (s8)(a >> (8*i)) > (s8)(b >> (8*i))
                      : (u8)(a >> (8*i)) > (u8)(b >> (8*i));
        } else if (bits == 16) {
            gt = sign ? (s16)(a >> (16*i)) > (s16)(b >> (16*i))
                      : (u16)(a >> (16*i)) > (u16)(b >> (16*i));
        } else if (bits == 32) {
            gt = sign ? (s32)lane32(a,i) > (s32)lane32(b,i)
                      : lane32(a,i) > lane32(b,i);
        } else {
            gt = sign ? (s64)lane64(a,i) > (s64)lane64(b,i)
                      : lane64(a,i) > lane64(b,i);
        }
        if (gt) {
            if (bits == 8) r |= (u128)0xFF << (8 * i);
            else if (bits == 16) r |= (u128)0xFFFF << (16 * i);
            else if (bits == 32) r |= (u128)0xFFFFFFFFull << (32 * i);
            else r |= (u128)~0ull << (64 * i);
        }
    }
    return r;
}

static void punpck(u128& r, u128 a, u128 b, int width, bool high)
{
    r = 0;
    int lanes = 128 / width;
    int half = lanes / 2;
    u64 mask = width == 8 ? ~0ull : ((1ull << (width * 8)) - 1);
    for (int i = 0; i < half; i++) {
        int ai = high ? half + i : i;
        int bi = high ? half + i : i;
        u64 av = (u64)(a >> (ai * width)) & mask;
        u64 bv = (u64)(b >> (bi * width)) & mask;
        r |= (u128)av << ((i * 2) * width);
        r |= (u128)bv << ((i * 2 + 1) * width);
    }
}

bool exec_map2(DecodeCtx& c)
{
    CPU& cpu = c.cpu;
    u8 op = 0;
    if (!c.fetch(op)) { c.faulted = true; c.fault = "truncated 0F opcode"; return true; }

    auto T = [&](std::string t) { c.text = std::move(t); };
    auto regS = [&](int idx, int size) { return reg_name(idx, size, c.rexPresent); };
    auto rmS = [&](const RM& m, int size) { return rm_text(c, m, size); };
    bool rexW = c.rexPresent && (c.rex & 8);
    int osz = rexW ? 8 : (c.op16 ? 2 : 4);

    auto read_rm = [&](const RM& m, int size, u64& v) {
        if (!rm_read(c, m, size, v)) {
            c.faulted = true;
            c.fault = "memory read fault";
            return false;
        }
        return true;
    };
    auto write_rm = [&](const RM& m, int size, u64 v) {
        if (!rm_write(c, m, size, v)) { c.faulted = true; c.fault = "memory write fault"; return false; }
        return true;
    };

    switch (op) {
    case 0x00: {
        RM m;
        if (parse_modrm(c, m)) {
            int sub = m.regField & 7;
            if (sub <= 3) {
                u64 sel = (sub == 1) ? 0x28 : (sub == 3) ? 0x28 : 0x00;
                write_rm(m, 2, sel);
                T(sub == 0 ? "sldt" : sub == 1 ? "str" : sub == 2 ? "lldt" : "ltr");
            } else {
                cpu.setf(FLAG_ZF, false);
                T("verr/verw");
            }
        }
        break;
    }
    case 0x01: {
        u8 modrm = 0;
        if (!c.fetch(modrm)) { c.faulted = true; break; }
        int mod = modrm >> 6, reg = (modrm >> 3) & 7, rm = modrm & 7;
        if (mod == 3 && reg == 2 && rm == 0) {
            cpu.set_reg(RAX, 4, 7);
            cpu.set_reg(RDX, 4, 0);
            T("xgetbv");
            break;
        }
        if (mod == 3 && reg == 7 && rm == 1) {
            u64 tsc = cpu.onRdtsc ? cpu.onRdtsc() : 0;
            cpu.set_reg(RAX, 4, (u32)tsc);
            cpu.set_reg(RDX, 4, (u32)(tsc >> 32));
            cpu.set_reg(RCX, 4, 0);
            T("rdtscp");
            break;
        }
        if (mod == 3) {
            if (reg == 4) cpu.set_reg(rm | ((c.rex & 1) ? 8 : 0), 2, 0x33);
            T(reg == 4 ? "smsw" : reg == 6 ? "lmsw" : "0f01");
            break;
        }
        RM m;
        m.regField = reg;
        if (rm == 4) {
            u8 sib = 0;
            if (!c.fetch(sib)) { c.faulted = true; break; }
            int base = sib & 7, idx = (sib >> 3) & 7;
            m.scale = 1 << ((sib >> 6) & 3);
            if (!(idx == 4 && !(c.rex & 2))) m.indexReg = idx | ((c.rex & 2) ? 8 : 0);
            if (base == 5 && mod == 0) {
                u32 d;
                if (!c.imm32(d)) { c.faulted = true; break; }
                m.absolute = true;
                m.absAddr = (u64)(s64)(s32)d;
            } else m.baseReg = base | ((c.rex & 1) ? 8 : 0);
        } else if (rm == 5 && mod == 0) {
            u32 d;
            if (!c.imm32(d)) { c.faulted = true; break; }
            m.ripRel = true;
            m.ripDisp = (s32)d;
        } else {
            m.baseReg = rm | ((c.rex & 1) ? 8 : 0);
        }
        if (mod == 1) { u8 d; if (!c.fetch(d)) { c.faulted = true; break; } m.disp = (s8)d; m.hasDisp = true; }
        else if (mod == 2) { u32 d; if (!c.imm32(d)) { c.faulted = true; break; } m.disp = (s32)d; m.hasDisp = true; }
        m.seg = c.seg;
        {
            u64 ea = rm_ea(c, m);
            if (reg == 0 || reg == 1) {
                u16 limit = 0x0FFF;
                u64 base = reg == 0 ? 0xFFFFF80000B9A000ull : 0xFFFFF80000B95080ull;
                c.mem.write(ea, limit);
                c.mem.write(ea + 2, base);
                T(reg == 0 ? "sgdt" : "sidt");
            } else if (reg == 2) {
                T("lgdt");
            } else if (reg == 3) {
                T("lidt");
            } else if (reg == 4) {
                u16 v = 0x33;
                c.mem.write(ea, v);
                T("smsw");
            } else {
                T("0f01/" + std::to_string(reg));
            }
        }
        break;
    }
    case 0x05: {
        u32 ssn = (u32)cpu.get_reg(RAX, 4);
        // SYSCALL architected state: return RIP in RCX, RFLAGS in R11.
        const u64 nextRip = c.ip;
        cpu.set_reg(RCX, 8, nextRip);
        cpu.set_reg(R11, 8, cpu.r.rflags);
        if (cpu.onSyscall) cpu.onSyscall(ssn);
        else cpu.r.rip = nextRip;
        c.ip = cpu.r.rip;
        T("syscall " + hex(ssn));
        break;
    }
    case 0x06: T("clts"); break;
    case 0x08: T("invd"); break;
    case 0x09: T("wbinvd"); break;
    case 0x0B: c.faulted = true; c.fault = "UD2 executed"; break;
    case 0x0D: { // prefetchw
        RM m;
        if (!parse_modrm(c, m)) break;
        (void)rm_ea(c, m);
        T("prefetchw");
        break;
    }
    case 0x0E: T("femms"); break;
    case 0x1E: {
        RM m;
        if (parse_modrm(c, m)) T("endbr64/nop");
        break;
    }
    case 0x1F: {
        RM m;
        if (parse_modrm(c, m)) T("nop");
        break;
    }
    case 0x10: case 0x11: {
        RM m;
        if (!parse_modrm(c, m)) break;
        int kind = c.repF3 ? 2 : c.repF2 ? 3 : c.op16 ? 1 : 0;
        int bytes = kind == 2 ? 4 : kind == 3 ? 8 : 16;
        const char* nm = kind == 2 ? "movss" : kind == 3 ? "movsd"
                         : kind == 1 ? "movupd" : "movups";
        if (op == 0x10) {
            u128 v = 0, old = 0;
            if (!read_rm_bytes(c, m, bytes, v)) { c.faulted = true; c.fault = "mov read fault"; break; }
            u128 full = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
            old = full;
            if (kind <= 1) full = v;
            else if (kind == 2) full = (old & ~(u128)0xFFFFFFFFull) | (v & 0xFFFFFFFFull);
            else full = (old & ~(u128)0xFFFFFFFFFFFFFFFFull) | (v & (u128)0xFFFFFFFFFFFFFFFFull);
            cpu.r.xmm[m.regField & 15].lo = (u64)full;
            cpu.r.xmm[m.regField & 15].hi = (u64)(full >> 64);
            T(std::string(nm) + " xmm" + std::to_string(m.regField) + ", " + rmS(m, bytes));
        } else {
            u128 v = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
            if (!write_rm_bytes(c, m, bytes, v)) { c.faulted = true; c.fault = "mov write fault"; break; }
            T(std::string(nm) + " " + rmS(m, bytes) + ", xmm" + std::to_string(m.regField));
        }
        break;
    }
    case 0x12: case 0x13: case 0x16: case 0x17: case 0x14: case 0x15: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 dst = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        if (op == 0x13 || op == 0x17) {
            if (c.repF3) { // movsldup/movshdup stores are invalid; treat as nop
                T("nop sse store");
                break;
            }
            if (op == 0x13) {
                if (!write_rm_bytes(c, m, 8, dst)) { c.faulted = true; c.fault = "movlps store fault"; break; }
                T(std::string(c.op16 ? "movlpd " : "movlps ") + rmS(m, 8) + ", xmm?");
            } else {
                u128 high = dst >> 64;
                if (!write_rm_bytes(c, m, 8, high)) { c.faulted = true; c.fault = "movhps store fault"; break; }
                T(std::string(c.op16 ? "movhpd " : "movhps ") + rmS(m, 8) + ", xmm?");
            }
            break;
        }
        if (op == 0x14 || op == 0x15) {
            u128 b = 0;
            if (!read_rm_bytes(c, m, 16, b)) { c.faulted = true; c.fault = "unpck read fault"; break; }
            u128 r = 0;
            if (c.op16) {
                setlane64(r, 0, lane64(dst, op == 0x14 ? 0 : 1));
                setlane64(r, 1, lane64(b, op == 0x14 ? 0 : 1));
            } else {
                int base = op == 0x14 ? 0 : 2;
                for (int i = 0; i < 2; i++) {
                    setlane32(r, i * 2, lane32(dst, base + i));
                    setlane32(r, i * 2 + 1, lane32(b, base + i));
                }
            }
            cpu.r.xmm[m.regField & 15].lo = (u64)r;
            cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
            T(c.op16 ? "unpcklpd/hpd" : "unpcklps/hps");
            break;
        }
        if (op == 0x12) {
            if (c.repF3) { // movsldup
                u128 b = 0;
                if (!read_rm_bytes(c, m, 16, b)) { c.faulted = true; c.fault = "movsldup read fault"; break; }
                u128 r = 0;
                for (int i = 0; i < 4; i++) setlane32(r, i, lane32(b, i & ~1));
                cpu.r.xmm[m.regField & 15].lo = (u64)r;
                cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
                T("movsldup");
                break;
            }
            if (c.repF2) { // movddup
                u128 b = 0;
                if (!read_rm_bytes(c, m, 8, b)) { c.faulted = true; c.fault = "movddup read fault"; break; }
                u128 r = dst;
                setlane64(r, 0, lane64(b, 0));
                setlane64(r, 1, lane64(b, 0));
                cpu.r.xmm[m.regField & 15].lo = (u64)r;
                cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
                T("movddup");
                break;
            }
            u128 b = 0;
            if (!read_rm_bytes(c, m, (m.isReg && !c.op16) ? 16 : 8, b)) {
                c.faulted = true; c.fault = "movlps read fault"; break;
            }
            u128 r = dst;
            if (m.isReg && !c.op16) {
                setlane64(r, 0, lane64(b, 1)); // movhlps
                T("movhlps");
            } else {
                setlane64(r, 0, lane64(b, 0));
                T(c.op16 ? "movlpd" : "movlps");
            }
            cpu.r.xmm[m.regField & 15].lo = (u64)r;
            cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
            break;
        }
        // op 0x16
        if (c.repF3) { // movshdup
            u128 b = 0;
            if (!read_rm_bytes(c, m, 16, b)) { c.faulted = true; c.fault = "movshdup read fault"; break; }
            u128 r = 0;
            for (int i = 0; i < 4; i++) setlane32(r, i, lane32(b, (i & ~1) + 1));
            cpu.r.xmm[m.regField & 15].lo = (u64)r;
            cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
            T("movshdup");
            break;
        }
        u128 b = 0;
        if (!read_rm_bytes(c, m, (m.isReg && !c.op16) ? 16 : 8, b)) {
            c.faulted = true; c.fault = "movhps read fault"; break;
        }
        u128 r = dst;
        if (m.isReg && !c.op16) {
            setlane64(r, 1, lane64(b, 0)); // movlhps: low of src into high
            T("movlhps");
        } else {
            setlane64(r, 1, lane64(b, 0));
            T(c.op16 ? "movhpd" : "movhps");
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        break;
    }
    case 0x28: case 0x29: {
        RM m;
        if (!parse_modrm(c, m)) break;
        if (op == 0x28) {
            u128 v = 0;
            if (!read_rm_bytes(c, m, 16, v)) { c.faulted = true; c.fault = "movap read fault"; break; }
            cpu.r.xmm[m.regField & 15].lo = (u64)v;
            cpu.r.xmm[m.regField & 15].hi = (u64)(v >> 64);
            T(std::string(c.op16 ? "movapd " : "movaps ") + "xmm?, " + rmS(m, 16));
        } else {
            u128 v = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
            if (!write_rm_bytes(c, m, 16, v)) { c.faulted = true; c.fault = "movap write fault"; break; }
            T(std::string(c.op16 ? "movapd " : "movaps ") + rmS(m, 16) + ", xmm?");
        }
        break;
    }
    case 0x2A: {
        RM m;
        if (!parse_modrm(c, m)) break;
        int srcSize = rexW ? 8 : 4;
        u64 v = 0;
        if (!read_rm(m, srcSize, v)) break;
        u128 cur = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        if (c.repF2) setf64(cur, 0, (double)(s64)sext(v, srcSize));
        else setf32(cur, 0, (float)(s64)sext(v, srcSize));
        cpu.r.xmm[m.regField & 15].lo = (u64)cur;
        cpu.r.xmm[m.regField & 15].hi = (u64)(cur >> 64);
        T(std::string(c.repF2 ? "cvtsi2sd " : "cvtsi2ss ") + "xmm?, " + rmS(m, srcSize));
        break;
    }
    case 0x2C: case 0x2D: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 v = 0;
        int bytes = c.repF2 ? 8 : 4;
        if (!read_rm_bytes(c, m, bytes, v)) break;
        s64 res = c.repF2 ? (s64)f64(v, 0) : (s64)f32(v, 0);
        cpu.set_reg(m.regField, rexW ? 8 : 4, (u64)res);
        T(std::string(c.repF2 ? "cvtsd2si" : "cvtss2si"));
        break;
    }
    case 0x2E: case 0x2F: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = 0, b = 0;
        a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        int bytes = c.op16 ? 8 : 4;
        if (!read_rm_bytes(c, m, bytes, b)) { c.faulted = true; c.fault = "comis read fault"; break; }
        if (bytes == 8) set_sse_compare_flags(cpu, f64(a, 0), f64(b, 0));
        else set_sse_compare_flags(cpu, f32(a, 0), f32(b, 0));
        T(bytes == 8 ? "comisd" : "comiss");
        break;
    }
    case 0x30: T("wrmsr"); break;
    case 0x31: {
        u64 tsc = cpu.onRdtsc ? cpu.onRdtsc() : 0;
        cpu.set_reg(RAX, 4, (u32)tsc);
        cpu.set_reg(RDX, 4, (u32)(tsc >> 32));
        T("rdtsc");
        break;
    }
    case 0x32:
        cpu.set_reg(RAX, 8, 0);
        cpu.set_reg(RDX, 8, 0);
        T("rdmsr");
        break;
    case 0x33:
        cpu.set_reg(RAX, 8, 0);
        cpu.set_reg(RDX, 8, 0);
        T("rdpmc");
        break;
    case 0x34: {
        // 32-bit fast syscall: EDX = user ESP, ECX = return EIP, EAX = SSN.
        if (cpu.onInt2e && !cpu.mode64()) {
            const u32 ssn = (u32)cpu.get_reg(RAX, 4);
            const u64 userEsp = cpu.get_reg(RDX, 4);
            const u64 retEip = cpu.get_reg(RCX, 4);
            cpu.r.gpr[RSP] = userEsp;
            cpu.onInt2e(ssn);
            cpu.r.gpr[RSP] = userEsp;
            cpu.r.rip = retEip;
            c.ip = retEip;
        }
        T("sysenter");
        break;
    }
    case 0x35: T("sysexit"); break;
    case 0x37: T("getsec"); break;
    case 0x38: return exec_map3(c);
    case 0x3A: return exec_map4(c);
    case 0x40: case 0x41: case 0x42: case 0x43:
    case 0x44: case 0x45: case 0x46: case 0x47:
    case 0x48: case 0x49: case 0x4A: case 0x4B:
    case 0x4C: case 0x4D: case 0x4E: case 0x4F: {
        RM m;
        if (parse_modrm(c, m)) {
            u64 v = 0;
            if (read_rm(m, osz, v)) {
                int cc = op & 0xF;
                if (eval_cc(cpu, cc)) cpu.set_reg(m.regField, osz, v);
                T(std::string("cmov") + cond_name(cc) + " " + regS(m.regField, osz) + ", " + rmS(m, osz));
            }
        }
        break;
    }
    case 0x50: {
        RM m;
        if (parse_modrm(c, m)) {
            u128 v = ((u128)cpu.r.xmm[m.regIndex & 15].hi << 64) | cpu.r.xmm[m.regIndex & 15].lo;
            u32 mask = 0;
            if (c.op16) {
                if ((u64)(v >> 63) & 1) mask |= 1;
                if ((u64)(v >> 127) & 1) mask |= 2;
            } else {
                for (int i = 0; i < 4; i++) if ((lane32(v, i) >> 31) & 1) mask |= 1u << i;
            }
            cpu.set_reg(m.regField, 4, mask);
            T("movmskps");
        }
        break;
    }
    case 0x51: case 0x54: case 0x55: case 0x56: case 0x57:
    case 0x58: case 0x59: case 0x5C: case 0x5D: case 0x5E: case 0x5F: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        int bytes = 16;
        if (c.repF3) bytes = 4;
        else if (c.repF2) bytes = 8;
        u128 b = 0;
        if (!read_rm_bytes(c, m, bytes, b)) { c.faulted = true; c.fault = "sse read fault"; break; }
        u128 r = a;
        if (op == 0x51) {
            if (c.repF3) setf32(r, 0, std::sqrt(f32(b, 0)));
            else if (c.repF2) setf64(r, 0, std::sqrt(f64(b, 0)));
            else if (c.op16) { for (int i = 0; i < 2; i++) setf64(r, i, std::sqrt(f64(b, i))); }
            else { for (int i = 0; i < 4; i++) setf32(r, i, std::sqrt(f32(b, i))); }
        } else if (op == 0x54) r = a & b;
        else if (op == 0x55) r = (~a) & b;
        else if (op == 0x56) r = a | b;
        else if (op == 0x57) r = a ^ b;
        else {
            bool scalarSS = c.repF3, scalarSD = c.repF2, pd = c.op16;
            auto apply = [&](auto x, auto y) {
                if (op == 0x58) return x + y;
                if (op == 0x59) return x * y;
                if (op == 0x5C) return x - y;
                if (op == 0x5E) return x / y;
                if (op == 0x5D) return x < y ? x : y;
                return x > y ? x : y;
            };
            if (scalarSS) setf32(r, 0, apply(f32(a,0), f32(b,0)));
            else if (scalarSD) setf64(r, 0, apply(f64(a,0), f64(b,0)));
            else if (pd) { for (int i = 0; i < 2; i++) setf64(r, i, apply(f64(a,i), f64(b,i))); }
            else { for (int i = 0; i < 4; i++) setf32(r, i, apply(f32(a,i), f32(b,i))); }
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("sse" + hex(op, 2));
        break;
    }
    case 0x5A: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 r = a, b = 0;
        if (c.repF3) {
            if (!read_rm_bytes(c, m, 4, b)) break;
            setf64(r, 0, (double)f32(b, 0));
            T("cvtss2sd");
        } else if (c.repF2) {
            if (!read_rm_bytes(c, m, 8, b)) break;
            setf32(r, 0, (float)f64(b, 0));
            T("cvtsd2ss");
        } else if (c.op16) {
            if (!read_rm_bytes(c, m, 16, b)) break;
            r = 0;
            for (int i = 0; i < 2; i++) setf32(r, i, (float)f64(b, i));
            T("cvtpd2ps");
        } else {
            if (!read_rm_bytes(c, m, 8, b)) break;
            r = 0;
            for (int i = 0; i < 2; i++) setf64(r, i, (double)f32(b, i));
            T("cvtps2pd");
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        break;
    }
    case 0x5B: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = 0;
        if (c.repF3 || c.op16) {
            for (int i = 0; i < 4; i++) setlane32(r, i, (u32)(s32)(c.repF3 ? f32(b,i) : std::nearbyint(f32(b,i))));
            T(c.repF3 ? "cvttps2dq" : "cvtps2dq");
        } else {
            for (int i = 0; i < 4; i++) setf32(r, i, (float)(s32)lane32(b, i));
            T("cvtdq2ps");
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        break;
    }
    case 0x6E: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u64 v = 0;
        int size = rexW ? 8 : 4;
        if (!read_rm(m, size, v)) break;
        u128 r = 0;
        if (size == 4) setlane32(r, 0, (u32)v);
        else setlane64(r, 0, v);
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T(std::string(size == 8 ? "movq " : "movd ") + "xmm?, " + rmS(m, size));
        break;
    }
    case 0x7E: {
        RM m;
        if (!parse_modrm(c, m)) break;
        if (c.repF3) {
            u128 v = 0;
            if (!read_rm_bytes(c, m, 8, v)) break;
            cpu.r.xmm[m.regField & 15].lo = (u64)v;
            cpu.r.xmm[m.regField & 15].hi = 0;
            T("movq xmm?, xmm/m64");
        } else {
            u128 v = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
            int size = rexW ? 8 : 4;
            write_rm(m, size, size == 8 ? lane64(v, 0) : lane32(v, 0));
            T(std::string(size == 8 ? "movq " : "movd ") + rmS(m, size) + ", xmm?");
        }
        break;
    }
    case 0x6F: case 0x7F: {
        RM m;
        if (!parse_modrm(c, m)) break;
        if (op == 0x6F) {
            u128 v = 0;
            if (!read_rm_bytes(c, m, 16, v)) { c.faulted = true; c.fault = "movdq read fault"; break; }
            cpu.r.xmm[m.regField & 15].lo = (u64)v;
            cpu.r.xmm[m.regField & 15].hi = (u64)(v >> 64);
            T(std::string(c.repF3 ? "movdqu " : "movdqa ") + "xmm?, " + rmS(m, 16));
        } else {
            u128 v = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
            if (!write_rm_bytes(c, m, 16, v)) { c.faulted = true; c.fault = "movdq write fault"; break; }
            T(std::string(c.repF3 ? "movdqu " : "movdqa ") + rmS(m, 16) + ", xmm?");
        }
        break;
    }
    case 0x70: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u8 imm = 0;
        if (!c.imm8(imm)) { c.faulted = true; break; }
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = 0;
        if (c.repF3) { // pshufhw: low words copied, high words shuffled
            for (int i = 0; i < 4; i++) {
                const u16 w = (u16)(b >> (16 * i));
                r |= (u128)w << (16 * i);
            }
            for (int i = 0; i < 4; i++) {
                const int sel = 4 + ((imm >> (2 * i)) & 3);
                const u16 w = (u16)(b >> (16 * sel));
                r |= (u128)w << (16 * (4 + i));
            }
        } else if (c.repF2) { // pshuflw: low words shuffled, high copied
            for (int i = 0; i < 4; i++) {
                const int sel = (imm >> (2 * i)) & 3;
                const u16 w = (u16)(b >> (16 * sel));
                r |= (u128)w << (16 * i);
            }
            for (int i = 4; i < 8; i++) {
                const u16 w = (u16)(b >> (16 * i));
                r |= (u128)w << (16 * i);
            }
        } else { // pshufd: four dwords
            for (int i = 0; i < 4; i++) setlane32(r, i, lane32(b, (imm >> (2 * i)) & 3));
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("pshufd/pshufhw/pshuflw");
        break;
    }
    case 0x71: case 0x72: case 0x73: {
        u8 modrm = 0;
        if (!c.fetch(modrm)) { c.faulted = true; break; }
        int mod = modrm >> 6, reg = (modrm >> 3) & 7, rm = modrm & 7;
        if (mod != 3) { c.faulted = true; c.fault = "invalid packed shift form"; break; }
        u8 imm = 0;
        if (!c.imm8(imm)) { c.faulted = true; break; }
        u128 v = ((u128)cpu.r.xmm[rm & 15].hi << 64) | cpu.r.xmm[rm & 15].lo;
        u128 r = v;
        int count = imm & 0xFF;
        // mode: 0 = logical right, 1 = arithmetic right, 2 = left
        auto shift_lanes = [&](int bits, int mode) {
            r = 0;
            for (int i = 0; i < 128 / bits; i++) {
                u64 mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
                u64 x = (u64)(v >> (bits * i)) & mask;
                u64 y;
                if (count >= bits) {
                    if (mode == 1 && ((x >> (bits - 1)) & 1)) y = mask;
                    else y = 0;
                } else if (mode == 2) {
                    y = (x << count) & mask;
                } else if (mode == 1) {
                    s64 sx = (s64)(x & mask);
                    if (sx & (1ll << (bits - 1))) sx -= (1ll << bits);
                    y = (u64)(sx >> count) & mask;
                } else {
                    y = (x >> count) & mask;
                }
                r |= (u128)y << (bits * i);
            }
        };
        if (op == 0x73 && reg == 3) {
            r = count < 16 ? (v >> (count * 8)) : 0; // psrldq
        } else if (op == 0x73 && reg == 7) {
            r = count < 16 ? (u128)(v << (count * 8)) : 0; // pslldq
        } else {
            const int bits = (op == 0x71) ? 16 : (op == 0x72) ? 32 : 64;
            const int mode = reg == 2 ? 0 : reg == 4 ? 1 : 2;
            shift_lanes(bits, mode);
        }
        cpu.r.xmm[rm & 15].lo = (u64)r;
        cpu.r.xmm[rm & 15].hi = (u64)(r >> 64);
        T(std::string(op == 0x71 ? "psll/psrl/psra w" :
                       op == 0x72 ? "psll/psrl/psra d" : "psll/psrl/psra q"));
        break;
    }
    case 0x74: case 0x75: case 0x76: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = sse_cmp_eq(a, b, op == 0x74 ? 8 : op == 0x75 ? 16 : 32);
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("pcmpeq");
        break;
    }
    case 0x77: T("emms"); break;
    case 0x7C: case 0x7D: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = a;
        for (int i = 0; i < 4; i += 2) {
            float x = f32(a, i), y = f32(a, i + 1);
            setf32(r, i, op == 0x7C ? x + y : x - y);
            setf32(r, i + 1, op == 0x7C ? f32(b,i) + f32(b,i+1) : f32(b,i) - f32(b,i+1));
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("haddps/hsubps");
        break;
    }
    case 0x63: case 0x67: case 0x6B: { // packsswb / packuswb / packssdw
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) { c.faulted = true; c.fault = "pack read fault"; break; }
        u128 r = 0;
        if (op == 0x6B) {
            for (int i = 0; i < 8; i++) {
                const u128 src = i < 4 ? a : b;
                const int lane = i < 4 ? i : i - 4;
                s32 v = (s32)lane32(src, lane);
                v = std::clamp(v, -32768, 32767);
                r |= (u128)(u16)v << (16 * i);
            }
            T("packssdw");
        } else {
            const bool us = (op == 0x67);
            for (int i = 0; i < 16; i++) {
                const u128 src = i < 8 ? a : b;
                const int lane = i < 8 ? i : i - 8;
                s16 v = (s16)(src >> (16 * lane));
                int out = v;
                out = us ? std::clamp(out, 0, 255) : std::clamp(out, -128, 127);
                r |= (u128)(u8)out << (8 * i);
            }
            T(us ? "packuswb" : "packsswb");
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        break;
    }
    case 0x60: case 0x61: case 0x62: case 0x68: case 0x69: case 0x6A:
    case 0x6C: case 0x6D: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = 0;
        if (op == 0x6C) {
            setlane64(r, 0, lane64(a, 0));
            setlane64(r, 1, lane64(b, 0));
        } else if (op == 0x6D) {
            setlane64(r, 0, lane64(a, 1));
            setlane64(r, 1, lane64(b, 1));
        } else {
            int width = (op == 0x60 || op == 0x68) ? 1 : (op == 0x61 || op == 0x69) ? 2 : 4;
            punpck(r, a, b, width, op >= 0x68);
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("punpck");
        break;
    }
    case 0x64: case 0x65: case 0x66: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = sse_cmp_gt(a, b, op == 0x64 ? 8 : op == 0x65 ? 16 : 32, true);
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("pcmpgt");
        break;
    }
    case 0x80: case 0x81: case 0x82: case 0x83:
    case 0x84: case 0x85: case 0x86: case 0x87:
    case 0x88: case 0x89: case 0x8A: case 0x8B:
    case 0x8C: case 0x8D: case 0x8E: case 0x8F: {
        u32 rel = 0;
        if (!c.imm32(rel)) { c.faulted = true; c.fault = "trunc"; break; }
        int cc = op & 0xF;
        u64 target = c.ip + (s64)(s32)rel;
        if (!cpu.mode64()) target &= 0xFFFFFFFFull;
        T(std::string("j") + cond_name(cc) + " " + hex(target));
        if (eval_cc(cpu, cc)) c.ip = target;
        break;
    }
    case 0x90: case 0x91: case 0x92: case 0x93:
    case 0x94: case 0x95: case 0x96: case 0x97:
    case 0x98: case 0x99: case 0x9A: case 0x9B:
    case 0x9C: case 0x9D: case 0x9E: case 0x9F: {
        RM m;
        if (!parse_modrm(c, m)) break;
        int cc = op & 0xF;
        write_rm(m, 1, eval_cc(cpu, cc) ? 1 : 0);
        T(std::string("set") + cond_name(cc) + " " + rmS(m, 1));
        break;
    }
    case 0xA0: cpu.push(0x2B); T("push fs"); break;
    case 0xA1: T("pop fs"); break;
    case 0xA2: {
        u32 leaf = (u32)cpu.get_reg(RAX, 4);
        u32 sub = (u32)cpu.get_reg(RCX, 4);
        u32 a = 0, b = 0, cc = 0, d = 0;
        if (cpu.onCpuid) cpu.onCpuid(leaf, sub, a, b, cc, d);
        cpu.set_reg(RAX, 4, a);
        cpu.set_reg(RBX, 4, b);
        cpu.set_reg(RCX, 4, cc);
        cpu.set_reg(RDX, 4, d);
        T("cpuid " + hex(leaf) + ", " + hex(sub));
        break;
    }
    case 0xA3: case 0xAB: case 0xB3: case 0xBB: {
        RM m;
        if (!parse_modrm(c, m)) break;
        int size = osz;
        const s64 bitReg = (s64)sext(cpu.get_reg(m.regField, size), size);
        u64 v = 0;
        u64 bit = 0;
        u64 ea = 0;
        if (m.isReg) {
            if (!read_rm(m, size, v)) break;
            bit = (u64)bitReg & (u64)(size * 8 - 1);
        } else {
            ea = rm_ea(c, m);
            const int shift = size == 8 ? 6 : size == 4 ? 5 : 4;
            ea += (u64)((bitReg >> shift) * size);
            bit = (u64)bitReg & (u64)(size * 8 - 1);
            if (!c.mem.read(ea, &v, (size_t)size)) break;
        }
        cpu.setf(FLAG_CF, ((v >> bit) & 1) != 0);
        if (op != 0xA3) {
            if (op == 0xAB) v |= (1ull << bit);
            else if (op == 0xB3) v &= ~(1ull << bit);
            else v ^= (1ull << bit);
            if (m.isReg) write_rm(m, size, v);
            else c.mem.write(ea, &v, (size_t)size);
        }
        T(std::string(op == 0xA3 ? "bt " : op == 0xAB ? "bts " : op == 0xB3 ? "btr " : "btc ") + rmS(m, size) + ", " + regS(m.regField, size));
        break;
    }
    case 0xBA: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u8 imm = 0;
        if (!c.imm8(imm)) break;
        u64 v = 0;
        if (!read_rm(m, osz, v)) break;
        u64 bit = imm & (osz * 8 - 1);
        cpu.setf(FLAG_CF, ((v >> bit) & 1) != 0);
        int sub = m.regField & 7;
        if (sub == 5) v |= (1ull << bit);
        else if (sub == 6) v &= ~(1ull << bit);
        else if (sub == 7) v ^= (1ull << bit);
        if (sub >= 5) write_rm(m, osz, v);
        T("bt/bts/btr/btc imm");
        break;
    }
    case 0xA4: case 0xA5: case 0xAC: case 0xAD: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u64 dst = 0;
        if (!read_rm(m, osz, dst)) break;
        const int bits = osz * 8;
        u64 count = 0;
        if (op == 0xA4 || op == 0xAC) { u8 b; if (!c.imm8(b)) break; count = b; }
        else count = cpu.get_reg(RCX, 1);
        count &= (bits == 64) ? 0x3F : 0x1F;
        u64 src = cpu.get_reg(m.regField, osz);
        bool left = (op == 0xA4 || op == 0xA5);
        u64 res = dst;
        if (count) {
            if (left) res = (dst << count) | (src >> (bits - count));
            else res = (dst >> count) | (src << (bits - count));
            res &= width_mask(osz);
            bool carry = left ? ((dst >> (bits - count)) & 1) : ((dst >> (count - 1)) & 1);
            cpu.setf(FLAG_CF, carry);
            set_szp(cpu, res, osz);
            if (count == 1) {
                bool of = ((dst >> (bits - 1)) & 1) ^ ((res >> (bits - 1)) & 1);
                cpu.setf(FLAG_OF, of);
            }
        }
        write_rm(m, osz, res);
        T("shld/shrd");
        break;
    }
    case 0xA8: cpu.push(0x2B); T("push gs"); break;
    case 0xA9: T("pop gs"); break;
    case 0xAE: {
        RM m;
        if (!parse_modrm(c, m)) break;
        const int reg = m.regField & 7;
        if (m.isReg) {
            if (reg == 5) T("lfence");
            else if (reg == 6) T("mfence");
            else if (reg == 7) T("sfence");
            else T("0fae");
        } else {
            const u64 ea = rm_ea(c, m);
            if (reg == 2) {
                u32 v = 0;
                if (c.mem.read(ea, v)) cpu.r.mxcsr = v;
                T("ldmxcsr");
            } else if (reg == 3) {
                c.mem.write(ea, cpu.r.mxcsr);
                T("stmxcsr");
            } else if (reg == 7) {
                T("clflush");
            } else {
                T("0fae mem");
            }
        }
        break;
    }
    case 0xAF: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u64 v = 0;
        if (!read_rm(m, osz, v)) break;
        s128 p = (s128)(s64)sext(cpu.get_reg(m.regField, osz), osz) *
                 (s128)(s64)sext(v, osz);
        u64 res = (u64)p & width_mask(osz);
        cpu.set_reg(m.regField, osz, res);
        bool ovf = p != (s128)(s64)sext(res, osz);
        cpu.setf(FLAG_CF, ovf);
        cpu.setf(FLAG_OF, ovf);
        T("imul " + regS(m.regField, osz) + ", " + rmS(m, osz));
        break;
    }
    case 0xB0: case 0xB1: {
        RM m;
        if (!parse_modrm(c, m)) break;
        int size = (op == 0xB0) ? 1 : osz;
        u64 dst = 0;
        if (!read_rm(m, size, dst)) break;
        u64 src = get_gpr_maybe8(cpu, m.regField, size);
        u64 acc = cpu.get_reg(RAX, size);
        bool equal = (dst & width_mask(size)) == (acc & width_mask(size));
        sub_flags(cpu, acc, dst, size, false);
        if (equal) {
            write_rm(m, size, src);
        } else {
            set_gpr_maybe8(cpu, RAX, size, dst);
        }
        T("cmpxchg");
        break;
    }
    case 0xB6: case 0xB7: case 0xBE: case 0xBF: {
        RM m;
        if (!parse_modrm(c, m)) break;
        int srcSize = (op == 0xB6 || op == 0xBE) ? 1 : 2;
        u64 v = 0;
        if (!read_rm(m, srcSize, v)) break;
        if (op == 0xB6 || op == 0xB7) cpu.set_reg(m.regField, osz, v & width_mask(srcSize));
        else cpu.set_reg(m.regField, osz, (u64)sext(v, srcSize));
        T(std::string((op == 0xB6 || op == 0xB7) ? "movzx " : "movsx ") + regS(m.regField, osz) + ", " + rmS(m, srcSize));
        break;
    }
    case 0xB8: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u64 v = 0;
        if (!read_rm(m, osz, v)) break;
        u64 masked = v & width_mask(osz);
        cpu.set_reg(m.regField, osz, (u64)__builtin_popcountll(masked));
        cpu.setf(FLAG_ZF, masked == 0);
        cpu.setf(FLAG_CF, false);
        cpu.setf(FLAG_OF, false);
        cpu.setf(FLAG_SF, false);
        cpu.setf(FLAG_AF, false);
        cpu.setf(FLAG_PF, false);
        T("popcnt");
        break;
    }
    case 0xBC: case 0xBD: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u64 v = 0;
        if (!read_rm(m, osz, v)) break;
        u64 masked = v & width_mask(osz);
        if (c.repF3) { // tzcnt / lzcnt: CF = source zero, ZF = result zero
            u64 res = masked == 0 ? (u64)(osz * 8)
                    : op == 0xBC ? (u64)__builtin_ctzll(masked)
                                 : (u64)(__builtin_clzll(masked) - (64 - osz * 8));
            cpu.set_reg(m.regField, osz, res);
            cpu.setf(FLAG_CF, masked == 0);
            cpu.setf(FLAG_ZF, res == 0);
            cpu.setf(FLAG_OF, false);
            cpu.setf(FLAG_SF, false);
            cpu.setf(FLAG_AF, false);
            cpu.setf(FLAG_PF, false);
        } else if (masked == 0) {
            cpu.setf(FLAG_ZF, true);
            cpu.set_reg(m.regField, osz, 0);
        } else {
            cpu.setf(FLAG_ZF, false);
            u64 res = op == 0xBC
                ? (u64)__builtin_ctzll(masked)
                : (u64)(63 - __builtin_clzll(masked));
            cpu.set_reg(m.regField, osz, res);
        }
        T(op == 0xBC ? (c.repF3 ? "tzcnt" : "bsf") : (c.repF3 ? "lzcnt" : "bsr"));
        break;
    }
    case 0xC0: case 0xC1: {
        RM m;
        if (!parse_modrm(c, m)) break;
        int size = (op == 0xC0) ? 1 : osz;
        u64 dst = 0;
        if (!read_rm(m, size, dst)) break;
        u64 src = get_gpr_maybe8(cpu, m.regField, size);
        u64 res = add_flags(cpu, dst, src, size, false);
        write_rm(m, size, res);
        set_gpr_maybe8(cpu, m.regField, size, dst);
        T("xadd");
        break;
    }
    case 0xC2: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u8 imm = 0;
        if (!c.imm8(imm)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        int bytes = c.repF3 ? 4 : c.repF2 ? 8 : 16;
        u128 b = 0;
        if (!read_rm_bytes(c, m, bytes, b)) break;
        u128 r = a;
        auto test = [&](auto x, auto y) -> bool {
            switch (imm & 7) {
            case 0: return x == y;
            case 1: return x < y;
            case 2: return x <= y;
            case 3: return std::isnan((double)x) || std::isnan((double)y);
            case 4: return x != y;
            case 5: return !(x < y);
            case 6: return !(x <= y);
            default: return !(std::isnan((double)x) || std::isnan((double)y));
            }
        };
        if (c.repF3) setlane32(r, 0, test(f32(a,0), f32(b,0)) ? 0xFFFFFFFFu : 0);
        else if (c.repF2) setlane64(r, 0, test(f64(a,0), f64(b,0)) ? ~0ull : 0);
        else if (c.op16) { for (int i = 0; i < 2; i++) setlane64(r, i, test(f64(a,i), f64(b,i)) ? ~0ull : 0); }
        else { for (int i = 0; i < 4; i++) setlane32(r, i, test(f32(a,i), f32(b,i)) ? 0xFFFFFFFFu : 0); }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("cmpps/cmppd");
        break;
    }
    case 0xC6: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u8 imm = 0;
        if (!c.imm8(imm)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = 0;
        if (c.op16) {
            setlane64(r, 0, lane64(a, imm & 1));
            setlane64(r, 1, lane64(b, (imm >> 1) & 1));
        } else {
            setlane32(r, 0, lane32(a, (imm >> 0) & 3));
            setlane32(r, 1, lane32(a, (imm >> 2) & 3));
            setlane32(r, 2, lane32(b, (imm >> 4) & 3));
            setlane32(r, 3, lane32(b, (imm >> 6) & 3));
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T(c.op16 ? "shufpd" : "shufps");
        break;
    }
    case 0xC7: {
        RM m;
        if (!parse_modrm(c, m)) break;
        int sub = m.regField & 7;
        if (sub == 6) {
            u64 rnd = ((u64)rand() << 32) ^ (u64)rand() ^ (u64)(uintptr_t)&m;
            cpu.set_reg(m.regIndex, osz, rnd & width_mask(osz));
            cpu.setf(FLAG_CF, true);
            T("rdrand");
        } else if (sub == 7) {
            u64 rnd = ((u64)rand() << 32) ^ (u64)rand();
            cpu.set_reg(m.regIndex, osz, rnd & width_mask(osz));
            cpu.setf(FLAG_CF, true);
            T("rdseed");
        } else if (sub == 1) {
            if (m.isReg) { T("cmpxchg8b reg (invalid)"); break; }
            u64 ea = rm_ea(c, m);
            if (c.rexPresent && (c.rex & 8)) {
                u128 memv = 0;
                unsigned char buf[16] = {};
                if (!c.mem.read(ea, buf, 16)) { c.faulted = true; c.fault = "cmpxchg16b read"; break; }
                for (int i = 15; i >= 0; i--) memv = (memv << 8) | buf[i];
                u128 expected = ((u128)cpu.r.gpr[RDX] << 64) | cpu.r.gpr[RAX];
                if (memv == expected) {
                    u128 nv = ((u128)cpu.r.gpr[RCX] << 64) | cpu.r.gpr[RBX];
                    for (int i = 0; i < 16; i++) { buf[i] = (unsigned char)(nv & 0xFF); nv >>= 8; }
                    c.mem.write(ea, buf, 16);
                    cpu.setf(FLAG_ZF, true);
                } else {
                    cpu.r.gpr[RAX] = (u64)memv;
                    cpu.r.gpr[RDX] = (u64)(memv >> 64);
                    cpu.setf(FLAG_ZF, false);
                }
                T("cmpxchg16b");
            } else {
                u64 memv = 0;
                if (!c.mem.read(ea, memv)) { c.faulted = true; c.fault = "cmpxchg8b read"; break; }
                u64 expected = ((u64)(u32)cpu.r.gpr[RDX] << 32) | (u32)cpu.r.gpr[RAX];
                if (memv == expected) {
                    u64 nv = ((u64)(u32)cpu.r.gpr[RCX] << 32) | (u32)cpu.r.gpr[RBX];
                    c.mem.write(ea, nv);
                    cpu.setf(FLAG_ZF, true);
                } else {
                    cpu.r.gpr[RAX] = (cpu.r.gpr[RAX] & ~0xFFFFFFFFull) | (u32)memv;
                    cpu.r.gpr[RDX] = (cpu.r.gpr[RDX] & ~0xFFFFFFFFull) | (u32)(memv >> 32);
                    cpu.setf(FLAG_ZF, false);
                }
                T("cmpxchg8b");
            }
        } else {
            T("0fc7/" + std::to_string(sub));
        }
        break;
    }
    case 0xC8: case 0xC9: case 0xCA: case 0xCB:
    case 0xCC: case 0xCD: case 0xCE: case 0xCF: {
        int reg = op & 7;
        u64 v = cpu.get_reg(reg, osz);
        u64 res = osz == 8 ? __builtin_bswap64(v)
                           : __builtin_bswap32((u32)v) & width_mask(osz);
        cpu.set_reg(reg, osz, res);
        T("bswap " + regS(reg, osz));
        break;
    }
    case 0xE3: { // pavgw
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = 0;
        for (int i = 0; i < 8; i++) {
            const u32 x = (u16)(a >> (16 * i)), y = (u16)(b >> (16 * i));
            r |= (u128)(u16)((x + y + 1) >> 1) << (16 * i);
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("pavgw");
        break;
    }
    case 0xE4: case 0xE5: { // pmulhuw / pmulhw
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = 0;
        for (int i = 0; i < 8; i++) {
            const u16 x = (u16)(a >> (16 * i)), y = (u16)(b >> (16 * i));
            u16 z;
            if (op == 0xE4) z = (u16)(((u32)x * y) >> 16);
            else z = (u16)(((s32)(s16)x * (s32)(s16)y) >> 16);
            r |= (u128)z << (16 * i);
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T(op == 0xE4 ? "pmulhuw" : "pmulhw");
        break;
    }
    case 0xC3: { // movnti
        RM m;
        if (!parse_modrm(c, m)) break;
        if (m.isReg) { c.faulted = true; c.fault = "movnti requires memory"; break; }
        const int size = (c.rexPresent && (c.rex & 8)) ? 8 : 4;
        const u64 v = cpu.get_reg(m.regField, size);
        if (!rm_write(c, m, size, v)) { c.faulted = true; c.fault = "movnti fault"; break; }
        T("movnti");
        break;
    }
    case 0xF7: { // maskmovdqu (66 form)
        if (!c.op16) { c.faulted = true; c.fault = "unsupported 0F F7 without 66"; break; }
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 maskv = 0;
        if (!read_rm_bytes(c, m, 16, maskv)) { c.faulted = true; c.fault = "maskmov read fault"; break; }
        const u128 src = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        const u64 di = cpu.get_reg(RDI, cpu.mode64() ? 8 : 4);
        for (int i = 0; i < 16; i++) {
            if (!((maskv >> (8 * i + 7)) & 1)) continue;
            const u8 v = (u8)(src >> (8 * i));
            if (!c.mem.write(di + (u64)i, v)) { c.faulted = true; c.fault = "maskmov write fault"; break; }
        }
        T("maskmovdqu");
        break;
    }
    case 0xE7: { // movntdq
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 v = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        if (!write_rm_bytes(c, m, 16, v)) { c.faulted = true; c.fault = "movntdq fault"; break; }
        T("movntdq");
        break;
    }
    case 0xF4: { // pmuludq
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = 0;
        setlane64(r, 0, (u64)lane32(a, 0) * lane32(b, 0));
        setlane64(r, 1, (u64)lane32(a, 2) * lane32(b, 2));
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("pmuludq");
        break;
    }
    case 0xF5: { // pmaddwd
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = 0;
        for (int i = 0; i < 4; i++) {
            const s32 p0 = (s16)(a >> (32 * i)) * (s16)(b >> (32 * i));
            const s32 p1 = (s16)(a >> (32 * i + 16)) * (s16)(b >> (32 * i + 16));
            setlane32(r, i, (u32)(p0 + p1));
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("pmaddwd");
        break;
    }
    case 0xF6: { // psadbw
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = 0;
        for (int half = 0; half < 2; half++) {
            u32 sum = 0;
            for (int i = 0; i < 8; i++) {
                const int shift = half * 64 + i * 8;
                const int x = (u8)(a >> shift), y = (u8)(b >> shift);
                sum += (u32)std::abs(x - y);
            }
            r |= (u128)(u16)sum << (64 * half);
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("psadbw");
        break;
    }
    case 0xC4: { // pinsrw
        RM m;
        if (!parse_modrm(c, m)) break;
        u8 imm = 0;
        if (!c.imm8(imm)) break;
        u64 v = 0;
        if (!read_rm(m, 2, v)) break;
        const int lane = imm & 7;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        a &= ~((u128)0xFFFF << (16 * lane));
        a |= (u128)(u16)v << (16 * lane);
        cpu.r.xmm[m.regField & 15].lo = (u64)a;
        cpu.r.xmm[m.regField & 15].hi = (u64)(a >> 64);
        T("pinsrw");
        break;
    }
    case 0xC5: { // pextrw
        RM m;
        if (!parse_modrm(c, m)) break;
        u8 imm = 0;
        if (!c.imm8(imm)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        const u64 v = (a >> (16 * (imm & 7))) & 0xFFFF;
        if (m.isReg) rm_write(c, m, 4, v);
        else rm_write(c, m, 2, v);
        T("pextrw");
        break;
    }
    case 0x18: { // prefetch: decode and ignore
        RM m;
        if (!parse_modrm(c, m)) break;
        (void)rm_ea(c, m);
        T("prefetch");
        break;
    }
    case 0x2B: { // movntps
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 v = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        if (!write_rm_bytes(c, m, 16, v)) { c.faulted = true; c.fault = "movntps fault"; break; }
        T("movntps");
        break;
    }
    case 0xD1: case 0xD2: case 0xD3: case 0xE1: case 0xE2:
    case 0xF1: case 0xF2: case 0xF3: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = 0;
        int bits = (op == 0xD1 || op == 0xE1 || op == 0xF1) ? 16
                 : (op == 0xD2 || op == 0xE2 || op == 0xF2) ? 32 : 64;
        bool left = (op == 0xF1 || op == 0xF2 || op == 0xF3);
        bool arith = (op == 0xE1 || op == 0xE2);
        u64 count = lane64(b, 0);
        for (int i = 0; i < 128 / bits; i++) {
            u64 mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
            u64 x = (u64)(a >> (bits * i)) & mask;
            u64 y;
            if (count >= (u64)bits) y = (arith && ((x >> (bits - 1)) & 1)) ? mask : 0;
            else if (left) y = (x << count) & mask;
            else if (arith) {
                s64 sx = (s64)(x & mask);
                if (sx & (1ll << (bits - 1))) sx -= (1ll << bits);
                y = (u64)(sx >> count) & mask;
            } else y = (x >> count) & mask;
            r &= ~((u128)mask << (bits * i));
            r |= (u128)y << (bits * i);
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("psll/psrl/psra");
        break;
    }
    case 0xD4: case 0xD5: case 0xDC: case 0xDD: case 0xEC: case 0xED:
    case 0xD8: case 0xD9: case 0xDA: case 0xDB: case 0xDE: case 0xDF:
    case 0xE8: case 0xE9: case 0xEA: case 0xEB: case 0xEE: case 0xEF:
    case 0xF8: case 0xF9: case 0xFA: case 0xFB: case 0xFC: case 0xFD: case 0xFE: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = a;
        if (op == 0xEF) r = a ^ b;
        else if (op == 0xDB) r = a & b;
        else if (op == 0xDF) r = (~a) & b;
        else if (op == 0xEB) r = a | b;
        else if (op == 0xD5) {
            for (int i = 0; i < 8; i++) {
                u16 x = (u16)(a >> (16 * i)), y = (u16)(b >> (16 * i));
                r = (r & ~((u128)0xFFFF << (16 * i))) | ((u128)(u16)(x * y) << (16 * i));
            }
        } else if (op == 0xE5) {
            for (int i = 0; i < 8; i++) {
                s32 x = (s16)(u16)(a >> (16 * i));
                s32 y = (s16)(u16)(b >> (16 * i));
                r = (r & ~((u128)0xFFFF << (16 * i))) | ((u128)(u16)((x * y) >> 16) << (16 * i));
            }
        } else if (op == 0xE4) {
            for (int i = 0; i < 8; i++) {
                u16 x = (u16)(a >> (16 * i)), y = (u16)(b >> (16 * i));
                r = (r & ~((u128)0xFFFF << (16 * i))) | ((u128)(u16)(((u32)x * y) >> 16) << (16 * i));
            }
        } else if (op == 0xDA || op == 0xDE) {
            for (int i = 0; i < 16; i++) {
                u8 x = (u8)(a >> (8 * i)), y = (u8)(b >> (8 * i));
                u8 z = op == 0xDA ? std::min(x, y) : std::max(x, y);
                r = (r & ~((u128)0xFF << (8 * i))) | ((u128)z << (8 * i));
            }
        } else if (op == 0xEA || op == 0xEE) {
            for (int i = 0; i < 8; i++) {
                u16 x = (u16)(a >> (16 * i)), y = (u16)(b >> (16 * i));
                u16 z = op == 0xEA ? std::min(x, y) : std::max(x, y);
                r = (r & ~((u128)0xFFFF << (16 * i))) | ((u128)z << (16 * i));
            }
        } else {
            int bits = (op == 0xD4 || op == 0xFB) ? 64
                     : (op == 0xFC || op == 0xF8 || op == 0xDC || op == 0xEC ||
                        op == 0xD8) ? 8
                     : (op == 0xFD || op == 0xF9 || op == 0xDD || op == 0xED ||
                        op == 0xD9) ? 16 : 32;
            bool sub = (op == 0xF8 || op == 0xF9 || op == 0xFA || op == 0xFB ||
                        op == 0xD8 || op == 0xD9);
            for (int i = 0; i < 128 / bits; i++) {
                u64 mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
                u64 x = (u64)(a >> (bits * i)) & mask;
                u64 y = (u64)(b >> (bits * i)) & mask;
                u64 z = sub ? ((x - y) & mask) : ((x + y) & mask);
                r &= ~((u128)mask << (bits * i));
                r |= (u128)z << (bits * i);
            }
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("packed integer");
        break;
    }
    case 0xE6: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 b = 0;
        if (c.repF3) {
            if (!read_rm_bytes(c, m, 8, b)) break;
            u128 r = 0;
            for (int i = 0; i < 2; i++) setf64(r, i, (double)(s32)lane32(b, i));
            cpu.r.xmm[m.regField & 15].lo = (u64)r;
            cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
            T("cvtdq2pd");
        } else if (c.repF2) { // cvtpd2dq: MXCSR rounding (host default nearest)
            if (!read_rm_bytes(c, m, 16, b)) break;
            u128 r = 0;
            for (int i = 0; i < 2; i++) setlane32(r, i, (u32)(s32)std::nearbyint(f64(b, i)));
            cpu.r.xmm[m.regField & 15].lo = (u64)r;
            cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
            T("cvtpd2dq");
        } else if (c.op16) {
            if (!read_rm_bytes(c, m, 16, b)) break;
            u128 r = 0;
            for (int i = 0; i < 2; i++) setlane32(r, i, (u32)(s32)std::trunc(f64(b, i)));
            cpu.r.xmm[m.regField & 15].lo = (u64)r;
            cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
            T("cvttpd2dq");
        } else {
            T("sse-e6");
        }
        break;
    }
    case 0xD7: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 v = ((u128)cpu.r.xmm[m.regIndex & 15].hi << 64) | cpu.r.xmm[m.regIndex & 15].lo;
        u32 mask = 0;
        for (int i = 0; i < 16; i++) if ((v >> (8 * i + 7)) & 1) mask |= 1u << i;
        cpu.set_reg(m.regField, 4, mask);
        T("pmovmskb");
        break;
    }
    case 0xD6: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 v = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        write_rm(m, 8, lane64(v, 0));
        T("movq");
        break;
    }
    default:
        c.faulted = true;
        c.fault = "unimplemented 0F opcode " + hex(op, 2);
        return false;
    }
    return true;
}

bool exec_map3(DecodeCtx& c)
{
    CPU& cpu = c.cpu;
    u8 op = 0;
    if (!c.fetch(op)) { c.faulted = true; c.fault = "truncated 0F38 opcode"; return true; }
    auto T = [&](std::string t) { c.text = std::move(t); };

    switch (op) {
    case 0x00: { // pshufb
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) { c.faulted = true; c.fault = "pshufb read fault"; break; }
        u128 r = 0;
        for (int i = 0; i < 16; i++) {
            u8 sel = (u8)(b >> (8 * i));
            u8 val = (sel & 0x80) ? 0 : (u8)(a >> (8 * (sel & 15)));
            r |= (u128)val << (8 * i);
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("pshufb");
        break;
    }
    case 0x17: { // ptest
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        cpu.setf(FLAG_ZF, (a & b) == 0);
        cpu.setf(FLAG_CF, (a & ~b) == 0);
        cpu.setf(FLAG_OF, false);
        cpu.setf(FLAG_SF, false);
        cpu.setf(FLAG_AF, false);
        cpu.setf(FLAG_PF, false);
        T("ptest");
        break;
    }
    case 0x1C: case 0x1D: case 0x1E: {
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = 0;
        int bits = (op == 0x1C) ? 8 : (op == 0x1D) ? 16 : 32;
        for (int i = 0; i < 128 / bits; i++) {
            u64 mask = bits == 64 ? ~0ull : ((1ull << bits) - 1);
            u64 x = (u64)(b >> (bits * i)) & mask;
            if (bits == 8) { s8 s = (s8)x; x = s < 0 ? (u64)(-s) : (u64)s; }
            else if (bits == 16) { s16 s = (s16)x; x = s < 0 ? (u64)(-s) : (u64)s; }
            else { s32 s = (s32)x; x = s < 0 ? (u64)(-(s64)s) : (u64)s; }
            r |= (u128)(x & mask) << (bits * i);
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("pabs");
        break;
    }
    case 0x28: { // pmuldq
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = 0;
        for (int i = 0; i < 2; i++) {
            s64 x = (s32)lane32(a, i * 2);
            s64 y = (s32)lane32(b, i * 2);
            setlane64(r, i, (u64)(x * y));
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("pmuldq");
        break;
    }
    case 0x29: { // pcmpeqq
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = sse_cmp_eq(a, b, 64);
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("pcmpeqq");
        break;
    }
    case 0x30: case 0x31: case 0x32: case 0x33:
    case 0x34: case 0x35: { // pmovzx
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 8, b)) break;
        int sb = 0, db = 0;
        switch (op) {
        case 0x30: sb = 1; db = 2; break;
        case 0x31: sb = 1; db = 4; break;
        case 0x32: sb = 1; db = 8; break;
        case 0x33: sb = 2; db = 4; break;
        case 0x34: sb = 2; db = 8; break;
        default:   sb = 4; db = 8; break;
        }
        u128 r = 0;
        const int elems = 128 / (db * 8);
        const u64 mask = (1ull << (sb * 8)) - 1;
        for (int i = 0; i < elems; i++) {
            const u64 x = ((u64)b >> (i * sb * 8)) & mask;
            r |= (u128)x << (i * db * 8);
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("pmovzx");
        break;
    }
    case 0x37: { // pcmpgtq
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = sse_cmp_gt(a, b, 64, true);
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("pcmpgtq");
        break;
    }
    case 0x40: { // pmulld
        RM m;
        if (!parse_modrm(c, m)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) break;
        u128 r = 0;
        for (int i = 0; i < 4; i++)
            setlane32(r, i, (u32)((u64)lane32(a, i) * lane32(b, i)));
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("pmulld");
        break;
    }
    case 0xF0: case 0xF1: { // crc32 (F2) / movbe
        RM m;
        if (!parse_modrm(c, m)) break;
        bool rexW = c.rexPresent && (c.rex & 8);
        if (c.repF2) { // crc32
            const int srcSize = op == 0xF0 ? 1 : (rexW ? 8 : (c.op16 ? 2 : 4));
            const int dstSize = (op == 0xF1 && rexW) ? 8 : 4;
            u64 src = 0;
            if (!rm_read(c, m, srcSize, src)) break;
            u64 crc = cpu.get_reg(m.regField, dstSize) & width_mask(dstSize);
            if (dstSize == 8) {
                for (int i = 0; i < srcSize; i++) {
                    crc ^= (src >> (8 * i)) & 0xFF;
                    for (int b = 0; b < 8; b++)
                        crc = (crc >> 1) ^ ((crc & 1) ? 0x82F63B78ull : 0);
                }
            } else {
                u32 c32 = (u32)crc;
                for (int i = 0; i < srcSize; i++) {
                    c32 ^= (u32)((src >> (8 * i)) & 0xFF);
                    for (int b = 0; b < 8; b++)
                        c32 = (c32 >> 1) ^ ((c32 & 1) ? 0x82F63B78u : 0);
                }
                crc = c32;
            }
            cpu.set_reg(m.regField, dstSize, crc);
            T("crc32");
            break;
        }
        int size = rexW ? 8 : c.op16 ? 2 : 4;
        if (op == 0xF0) {
            u64 v = 0;
            if (!rm_read(c, m, size, v)) break;
            u64 r = size == 8 ? __builtin_bswap64(v)
                   : size == 4 ? (u64)__builtin_bswap32((u32)v)
                               : (u64)__builtin_bswap16((u16)v);
            cpu.set_reg(m.regField, size, r);
            T("movbe load");
        } else {
            u64 v = cpu.get_reg(m.regField, size);
            u64 r = size == 8 ? __builtin_bswap64(v)
                   : size == 4 ? (u64)__builtin_bswap32((u32)v)
                               : (u64)__builtin_bswap16((u16)v);
            rm_write(c, m, size, r);
            T("movbe store");
        }
        break;
    }
    case 0xF6: { // adcx (F3) / adox (F2)
        RM m;
        if (!parse_modrm(c, m)) break;
        int size = c.rexPresent && (c.rex & 8) ? 8 : 4;
        u64 v = 0;
        if (!rm_read(c, m, size, v)) break;
        u64 a = cpu.get_reg(m.regField, size);
        const bool useOf = c.repF3; // ADOX is F3, ADCX is 66/F2
        u64 carry = (useOf ? cpu.of() : cpu.cf()) ? 1 : 0;
        u128 sum = (u128)a + v + carry;
        cpu.set_reg(m.regField, size, (u64)sum & width_mask(size));
        const bool overflow = (u64)(sum >> (size * 8)) != 0;
        if (useOf) cpu.setf(FLAG_OF, overflow);
        else cpu.setf(FLAG_CF, overflow);
        T(useOf ? "adox" : "adcx");
        break;
    }
    default:
        c.faulted = true;
        c.fault = "unimplemented 0F38 opcode " + hex(op, 2);
        return false;
    }
    return true;
}

bool exec_map4(DecodeCtx& c)
{
    CPU& cpu = c.cpu;
    u8 op = 0;
    if (!c.fetch(op)) { c.faulted = true; c.fault = "truncated 0F3A opcode"; return true; }
    auto T = [&](std::string t) { c.text = std::move(t); };

    switch (op) {
    case 0x0F: { // palignr: dest is high half, source is low half
        RM m;
        if (!parse_modrm(c, m)) break;
        u8 imm = 0;
        if (!c.imm8(imm)) break;
        u128 dst = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 src = 0;
        if (!read_rm_bytes(c, m, 16, src)) break;
        u128 r = 0;
        const int shift = imm & 0xFF;
        if (shift == 0) r = src;
        else if (shift < 16) r = (src >> (shift * 8)) | (dst << (128 - shift * 8));
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("palignr");
        break;
    }
    case 0x14: case 0x15: case 0x16: case 0x17: { // pextr
        RM m;
        if (!parse_modrm(c, m)) break;
        u8 imm = 0;
        if (!c.imm8(imm)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        if (op == 0x14) rm_write(c, m, 1, (u64)(a >> (imm * 8)) & 0xFF);
        else if (op == 0x15) rm_write(c, m, 2, (u64)(a >> (imm * 16)) & 0xFFFF);
        else if (op == 0x16) rm_write(c, m, 4, lane32(a, imm & 3));
        else rm_write(c, m, 4, lane32(a, imm & 3));
        T("pextr");
        break;
    }
    case 0x20: case 0x21: case 0x22: { // pinsr / insertps
        RM m;
        if (!parse_modrm(c, m)) break;
        u8 imm = 0;
        if (!c.imm8(imm)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        if (op == 0x20) {
            u64 v = 0;
            if (!rm_read(c, m, 1, v)) break;
            int idx = imm & 15;
            a = (a & ~((u128)0xFF << (idx * 8))) | ((u128)v << (idx * 8));
        } else if (op == 0x22) {
            int size = (c.rexPresent && (c.rex & 8)) ? 8 : 4;
            u64 v = 0;
            if (!rm_read(c, m, size, v)) break;
            int idx = imm & 3;
            if (size == 8) setlane64(a, idx & 1, v);
            else setlane32(a, idx, (u32)v);
        } else {
            u128 b = 0;
            if (!read_rm_bytes(c, m, 4, b)) break;
            int src = (imm >> 6) & 3;
            int dst = (imm >> 4) & 3;
            setlane32(a, dst, lane32(b, src));
        }
        cpu.r.xmm[m.regField & 15].lo = (u64)a;
        cpu.r.xmm[m.regField & 15].hi = (u64)(a >> 64);
        T("pinsr/insertps");
        break;
    }
    case 0x08: case 0x09: case 0x0A: case 0x0B: { // round
        RM m;
        if (!parse_modrm(c, m)) break;
        u8 imm = 0;
        if (!c.imm8(imm)) break;
        u128 b = 0;
        int bytes = (op == 0x0A) ? 4 : (op == 0x0B) ? 8 : 16;
        if (!read_rm_bytes(c, m, bytes, b)) break;
        u128 r = b;
        if (bytes == 4) setf32(r, 0, std::nearbyint(f32(b, 0)));
        else if (bytes == 8) setf64(r, 0, std::nearbyint(f64(b, 0)));
        else if (op == 0x08) { for (int i = 0; i < 4; i++) setf32(r, i, std::nearbyint(f32(b, i))); }
        else { for (int i = 0; i < 2; i++) setf64(r, i, std::nearbyint(f64(b, i))); }
        cpu.r.xmm[m.regField & 15].lo = (u64)r;
        cpu.r.xmm[m.regField & 15].hi = (u64)(r >> 64);
        T("round");
        break;
    }
    case 0x60: case 0x61: case 0x62: case 0x63: { // pcmp[ei]str[im]
        RM m;
        if (!parse_modrm(c, m)) break;
        u8 imm = 0;
        if (!c.imm8(imm)) break;
        u128 a = ((u128)cpu.r.xmm[m.regField & 15].hi << 64) | cpu.r.xmm[m.regField & 15].lo;
        u128 b = 0;
        if (!read_rm_bytes(c, m, 16, b)) { c.faulted = true; c.fault = "pcmpstr read fault"; break; }

        const bool is_word = (imm & 1) != 0;
        const bool is_signed = (imm & 2) != 0;
        const int agg = (imm >> 2) & 3;
        const int polarity = (imm >> 4) & 3;
        const bool selectHigh = (imm & 0x40) != 0;
        const int n = is_word ? 8 : 16;
        const u32 allMask = (n == 16) ? 0xFFFFu : 0xFFu;

        auto element = [&](u128 v, int idx) -> s64 {
            if (is_word) {
                u64 w = (u64)((v >> (idx * 16)) & 0xFFFF);
                return is_signed ? (s64)(s16)w : (s64)w;
            }
            u64 byte = (u64)((v >> (idx * 8)) & 0xFF);
            return is_signed ? (s64)(s8)byte : (s64)byte;
        };
        auto isNull = [&](u128 v, int idx) -> bool { return element(v, idx) == 0; };

        u64 len1 = n;
        u64 len2 = n;
        if (op == 0x61 || op == 0x60) {
            // Explicit length: absolute value of EAX/EDX (RAX/RDX with REX.W),
            // saturated at the register width.
            auto absLen = [&](int reg) -> u64 {
                s64 raw;
                if (c.mode64 && c.rexPresent && (c.rex & 8))
                    raw = (s64)cpu.r.gpr[reg];
                else
                    raw = (s64)(s32)cpu.r.gpr[reg];
                if (raw == INT64_MIN) return (u64)n;
                u64 v = raw < 0 ? (u64)(-raw) : (u64)raw;
                return std::min<u64>(v, (u64)n);
            };
            len1 = absLen(RAX);
            len2 = absLen(RDX);
        } else {
            for (int i = 0; i < n; i++) if (isNull(a, i)) { len1 = (u64)i; break; }
            for (int i = 0; i < n; i++) if (isNull(b, i)) { len2 = (u64)i; break; }
        }

        u32 intres = 0;
        for (int j = 0; j < n; j++) {
            bool bit = false;
            switch (agg) {
            case 0: // equal any
                for (int i = 0; i < (int)len1; i++) {
                    if ((u64)j < len2 && element(a, i) == element(b, j)) { bit = true; break; }
                }
                break;
            case 1: // ranges: (low, high) pairs in the first operand
                for (int i = 0; i + 1 < (int)len1; i += 2) {
                    if ((u64)j < len2) {
                        s64 y = element(b, j);
                        if (element(a, i) <= y && y <= element(a, i + 1)) { bit = true; break; }
                    }
                }
                break;
            case 2: // equal each, position by position
                if ((u64)j < len1 && (u64)j < len2) bit = element(a, j) == element(b, j);
                else if ((u64)j >= len1 && (u64)j >= len2) bit = true;
                break;
            default: { // equal ordered: first operand as substring of the second
                bit = true;
                int span = (int)std::min<u64>(len1, (u64)(n - j));
                for (int i = 0; i < span; i++) {
                    if ((u64)(j + i) >= len2 || element(a, i) != element(b, j + i)) {
                        bit = false;
                        break;
                    }
                }
                break;
            }
            }
            if (bit) intres |= 1u << j;
        }

        switch (polarity) {
        case 1: // negated
            intres = (~intres) & allMask;
            break;
        case 2: { // masked positive: keep only positions past the second string
            u32 keep = 0;
            for (int j = 0; j < n; j++) if ((u64)j >= len2) keep |= 1u << j;
            intres &= keep;
            break;
        }
        case 3: { // masked negative: flip only valid positions
            u32 flip = 0;
            for (int j = 0; j < n; j++) if ((u64)j < len2) flip |= 1u << j;
            intres ^= flip;
            intres &= allMask;
            break;
        }
        default:
            break;
        }

        cpu.setf(FLAG_CF, intres != 0);
        cpu.setf(FLAG_ZF, len2 < (u64)n);
        cpu.setf(FLAG_SF, len1 < (u64)n);
        cpu.setf(FLAG_OF, (intres & 1) != 0);
        cpu.setf(FLAG_AF, false);
        cpu.setf(FLAG_PF, false);

        const bool returnMask = (op == 0x60 || op == 0x62);
        if (returnMask) {
            u128 r = 0;
            if (!selectHigh) {
                r = (u128)intres;
            } else {
                for (int j = 0; j < n; j++) {
                    if (!(intres & (1u << j))) continue;
                    if (is_word) r |= (u128)0xFFFF << (j * 16);
                    else r |= (u128)0xFF << (j * 8);
                }
            }
            cpu.r.xmm[0].lo = (u64)r;
            cpu.r.xmm[0].hi = (u64)(r >> 64);
        } else {
            int idx = n;
            if (intres) {
                if (selectHigh) {
                    for (int j = n - 1; j >= 0; j--) if (intres & (1u << j)) { idx = j; break; }
                } else {
                    for (int j = 0; j < n; j++) if (intres & (1u << j)) { idx = j; break; }
                }
            }
            cpu.set_reg(RCX, 4, (u64)idx);
        }
        T(op == 0x60 ? "pcmpestrm" : op == 0x61 ? "pcmpestri" :
          op == 0x62 ? "pcmpistrm" : "pcmpistri");
        break;
    }
    default:
        c.faulted = true;
        c.fault = "unimplemented 0F3A opcode " + hex(op, 2);
        return false;
    }
    return true;
}

} // namespace emu::detail
