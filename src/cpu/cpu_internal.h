#pragma once

#include "cpu/cpu.h"

#include <string>

namespace emu::detail {

inline u64 width_mask(int size)
{
    if (size >= 8) return ~0ull;
    return (1ull << (size * 8)) - 1;
}

inline u64 sext(u64 v, int size)
{
    if (size >= 8) return v;
    int bits = size * 8;
    u64 sign = 1ull << (bits - 1);
    v &= width_mask(size);
    return (v ^ sign) - sign;
}

inline bool parity_even(u64 v)
{
    v &= 0xff;
    v ^= v >> 4;
    v ^= v >> 2;
    v ^= v >> 1;
    return (v & 1) == 0;
}

inline void set_szp(CPU& c, u64 res, int size)
{
    u64 m = width_mask(size);
    res &= m;
    c.r.rflags &= ~(u64)(FLAG_ZF | FLAG_SF | FLAG_PF);
    if (res == 0) c.r.rflags |= FLAG_ZF;
    if (res & (1ull << (size * 8 - 1))) c.r.rflags |= FLAG_SF;
    if (parity_even(res)) c.r.rflags |= FLAG_PF;
}

inline u64 add_flags(CPU& c, u64 a, u64 b, int size, bool carryIn)
{
    u64 m = width_mask(size);
    a &= m;
    b &= m;
    u64 cin = carryIn && c.cf() ? 1 : 0;
    u128 full = (u128)a + b + cin;
    u64 res = (u64)full & m;
    c.r.rflags &= ~(u64)(FLAG_CF | FLAG_OF | FLAG_AF | FLAG_ZF | FLAG_SF | FLAG_PF);
    if ((u64)(full >> (size * 8)) & 1) c.r.rflags |= FLAG_CF;
    if (((~(a ^ b) & (a ^ res)) >> (size * 8 - 1)) & 1) c.r.rflags |= FLAG_OF;
    if (((a ^ b ^ res) >> 4) & 1) c.r.rflags |= FLAG_AF;
    if (res == 0) c.r.rflags |= FLAG_ZF;
    if (res & (1ull << (size * 8 - 1))) c.r.rflags |= FLAG_SF;
    if (parity_even(res)) c.r.rflags |= FLAG_PF;
    return res;
}

inline u64 sub_flags(CPU& c, u64 a, u64 b, int size, bool carryIn)
{
    u64 m = width_mask(size);
    a &= m;
    b &= m;
    u64 cin = carryIn && c.cf() ? 1 : 0;
    u128 sub = (u128)b + cin;
    u64 res = (u64)((u128)a - sub) & m;
    c.r.rflags &= ~(u64)(FLAG_CF | FLAG_OF | FLAG_AF | FLAG_ZF | FLAG_SF | FLAG_PF);
    if ((u128)a < sub) c.r.rflags |= FLAG_CF;
    if (((a ^ b) & (a ^ res)) >> (size * 8 - 1) & 1) c.r.rflags |= FLAG_OF;
    if (((a ^ b ^ res) >> 4) & 1) c.r.rflags |= FLAG_AF;
    if (res == 0) c.r.rflags |= FLAG_ZF;
    if (res & (1ull << (size * 8 - 1))) c.r.rflags |= FLAG_SF;
    if (parity_even(res)) c.r.rflags |= FLAG_PF;
    return res;
}

inline u64 logic_flags(CPU& c, u64 res, int size)
{
    c.r.rflags &= ~(u64)(FLAG_CF | FLAG_OF | FLAG_AF);
    set_szp(c, res, size);
    return res & width_mask(size);
}

inline bool eval_cc(CPU& c, int cc)
{
    switch (cc & 0xF) {
    case 0x0: return c.of();
    case 0x1: return !c.of();
    case 0x2: return c.cf();
    case 0x3: return !c.cf();
    case 0x4: return c.zf();
    case 0x5: return !c.zf();
    case 0x6: return c.cf() || c.zf();
    case 0x7: return !c.cf() && !c.zf();
    case 0x8: return c.sf();
    case 0x9: return !c.sf();
    case 0xA: return c.pf();
    case 0xB: return !c.pf();
    case 0xC: return c.sf() != c.of();
    case 0xD: return c.sf() == c.of();
    case 0xE: return c.zf() || c.sf() != c.of();
    case 0xF: return !c.zf() && c.sf() == c.of();
    }
    return false;
}

inline const char* cond_name(int cc)
{
    static const char* n[16] = {
        "o", "no", "b", "ae", "e", "ne", "be", "a",
        "s", "ns", "p", "np", "l", "ge", "le", "g"};
    return n[cc & 15];
}

struct DecodeCtx {
    CPU& cpu;
    Memory& mem;
    u64 startIp = 0;
    u64 ip = 0;
    int len = 0;
    u8 bytes[16] = {};
    bool faulted = false;
    std::string fault;
    bool rexPresent = false;
    u8 rex = 0;
    bool mode64 = true;
    bool op16 = false;
    bool addr32 = false;
    u8 seg = 0; // 1 = fs, 2 = gs
    bool repF3 = false;
    bool repF2 = false;
    bool lock = false;
    std::string text;

    DecodeCtx(CPU& c, Memory& m) : cpu(c), mem(m) {}

    bool fetch(u8& out)
    {
        if (len >= 15) {
            faulted = true;
            fault = "instruction exceeds 15 bytes";
            return false;
        }
        if (!(mem.perm_at(ip) & PERM_EXEC)) {
            faulted = true;
            fault = "instruction fetch from non-executable memory";
            return false;
        }
        if (!mem.read(ip, &out, 1)) {
            faulted = true;
            fault = "instruction fetch fault";
            return false;
        }
        bytes[len++] = out;
        ip++;
        return true;
    }
    bool imm8(u8& v) { return fetch(v); }
    bool imm16(u16& v) { u8 a, b; if (!fetch(a) || !fetch(b)) return false; v = a | (b << 8); return true; }
    bool imm32(u32& v) { u16 lo, hi; if (!imm16(lo) || !imm16(hi)) return false; v = lo | ((u32)hi << 16); return true; }
    bool imm64(u64& v) { u32 lo, hi; if (!imm32(lo) || !imm32(hi)) return false; v = lo | ((u64)hi << 32); return true; }
};

struct RM {
    bool isReg = false;
    int regIndex = 0;
    int regField = 0;
    bool ripRel = false;
    s64 ripDisp = 0;
    bool absolute = false;
    u64 absAddr = 0;
    int baseReg = -1;
    int indexReg = -1;
    int scale = 1;
    s64 disp = 0;
    bool hasDisp = false;
    u8 seg = 0;
};

bool parse_modrm(DecodeCtx& c, RM& m);
u64 rm_ea(const DecodeCtx& c, const RM& m);
std::string rm_text(const DecodeCtx& c, const RM& m, int size);
std::string reg_name(int idx, int size, bool rex);
bool rm_read(DecodeCtx& c, const RM& m, int size, u64& out);
bool rm_write(DecodeCtx& c, const RM& m, int size, u64 v);

// Escape-map arms. The opcode byte has already been consumed by CPU::decode()
// and is passed in as `op`, so a table entry can run a single arm.
bool exec_map2(DecodeCtx& c, u8 op);
bool exec_map3(DecodeCtx& c, u8 op);
bool exec_map4(DecodeCtx& c, u8 op);

// VEX-encoded (AVX/AVX2/FMA) instructions. `opcodeByte` is 0xC4 or 0xC5; the
// VEX prefix bytes are read by the executor.
bool exec_vex(DecodeCtx& c, u8 opcodeByte);

} // namespace emu::detail
