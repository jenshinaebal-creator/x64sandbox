#include "cpu/cpu_internal.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace emu::detail {
namespace {

// 256-bit vector as four little-endian qwords. q[0..1] are the low xmm half,
// q[2..3] the AVX upper half.
struct V4 {
    u64 q[4] = {};
};

V4 vec_get(const CPU& cpu, int idx)
{
    V4 v;
    const Xmm& x = cpu.r.xmm[idx & 15];
    v.q[0] = x.lo;
    v.q[1] = x.hi;
    v.q[2] = x.upperLo;
    v.q[3] = x.upperHi;
    return v;
}

void vec_set(CPU& cpu, int idx, const V4& v, bool zeroUpper)
{
    Xmm& x = cpu.r.xmm[idx & 15];
    x.lo = v.q[0];
    x.hi = v.q[1];
    if (zeroUpper) {
        x.upperLo = 0;
        x.upperHi = 0;
    } else {
        x.upperLo = v.q[2];
        x.upperHi = v.q[3];
    }
}

bool read_rm_vec(DecodeCtx& c, const RM& m, int bytes, V4& v)
{
    v = V4{};
    if (m.isReg) {
        const V4 src = vec_get(c.cpu, m.regIndex);
        std::memcpy(&v, &src, (size_t)bytes);
        return true;
    }
    u8 buf[32] = {};
    if (!c.mem.read(rm_ea(c, m), buf, (size_t)bytes)) return false;
    std::memcpy(&v, buf, (size_t)bytes);
    return true;
}

bool write_rm_vec(DecodeCtx& c, const RM& m, int bytes, const V4& v, bool zeroUpper)
{
    if (m.isReg) {
        V4 dst = vec_get(c.cpu, m.regIndex);
        std::memcpy(&dst, &v, (size_t)bytes);
        vec_set(c.cpu, m.regIndex, dst, zeroUpper);
        return true;
    }
    u8 buf[32] = {};
    std::memcpy(buf, &v, (size_t)bytes);
    return c.mem.write(rm_ea(c, m), buf, (size_t)bytes);
}

inline u32 l32(const V4& v, int i)
{
    return (u32)(v.q[i >> 1] >> (32 * (i & 1)));
}

inline void set_l32(V4& v, int i, u32 x)
{
    const int shift = 32 * (i & 1);
    v.q[i >> 1] &= ~((u64)0xFFFFFFFFull << shift);
    v.q[i >> 1] |= (u64)x << shift;
}

inline float f32_at(const V4& v, int i)
{
    const u32 bits = l32(v, i);
    float f;
    std::memcpy(&f, &bits, 4);
    return f;
}

inline void set_f32(V4& v, int i, float f)
{
    u32 bits;
    std::memcpy(&bits, &f, 4);
    set_l32(v, i, bits);
}

inline double f64_at(const V4& v, int i)
{
    double d;
    std::memcpy(&d, &v.q[i], 8);
    return d;
}

inline void set_f64(V4& v, int i, double d)
{
    std::memcpy(&v.q[i], &d, 8);
}

void set_sse_flags(CPU& cpu, double x, double y)
{
    cpu.r.rflags &= ~(u64)(FLAG_CF | FLAG_ZF | FLAG_PF | FLAG_OF | FLAG_SF);
    if (std::isnan(x) || std::isnan(y)) {
        cpu.r.rflags |= FLAG_CF | FLAG_ZF | FLAG_PF;
    } else if (x < y) {
        cpu.r.rflags |= FLAG_CF;
    } else if (x == y) {
        cpu.r.rflags |= FLAG_ZF;
    }
}

} // namespace

bool exec_vex(DecodeCtx& c, u8 opcodeByte)
{
    CPU& cpu = c.cpu;
    u8 b1 = 0;
    if (!c.fetch(b1)) {
        c.faulted = true;
        c.fault = "truncated VEX prefix";
        return false;
    }

    bool R = false, X = false, B = false, W = false, L = false;
    int map = 1;
    int pp = 0;
    int vvvv = 0;

    if (opcodeByte == 0xC5) {
        R = !(b1 & 0x80);
        vvvv = (~(b1 >> 3)) & 0xF;
        L = (b1 & 0x04) != 0;
        pp = b1 & 0x03;
    } else {
        u8 b2 = 0;
        if (!c.fetch(b2)) {
            c.faulted = true;
            c.fault = "truncated VEX3 prefix";
            return false;
        }
        R = !(b1 & 0x80);
        X = !(b1 & 0x40);
        B = !(b1 & 0x20);
        map = b1 & 0x1F;
        W = (b2 & 0x80) != 0;
        vvvv = (~(b2 >> 3)) & 0xF;
        L = (b2 & 0x04) != 0;
        pp = b2 & 0x03;
    }

    // Reuse the legacy ModRM decoder by rebuilding the REX extension bits it
    // expects: W=8, R=4, X=2, B=1.
    c.rexPresent = true;
    c.rex = (W ? 8 : 0) | (R ? 4 : 0) | (X ? 2 : 0) | (B ? 1 : 0);
    c.op16 = (pp == 1);
    c.repF3 = (pp == 2);
    c.repF2 = (pp == 3);

    u8 op = 0;
    if (!c.fetch(op)) {
        c.faulted = true;
        c.fault = "truncated VEX opcode";
        return false;
    }

    auto T = [&](std::string t) { c.text = std::move(t); };
    auto need_modrm = [&](RM& m) -> bool {
        if (!parse_modrm(c, m)) {
            c.faulted = true;
            c.fault = "VEX modrm decode fault";
            return false;
        }
        return true;
    };

    if (map == 1) {
        switch (op) {
        case 0x10: case 0x11: {
            RM m;
            if (!need_modrm(m)) return false;
            if (op == 0x10) {
                if (c.repF3) { // vmovss
                    V4 b;
                    if (!read_rm_vec(c, m, 4, b)) { c.faulted = true; c.fault = "vmovss read fault"; return false; }
                    V4 r = (vvvv == 0xF) ? V4{} : vec_get(cpu, vvvv);
                    set_f32(r, 0, f32_at(b, 0));
                    vec_set(cpu, m.regField, r, true);
                    T("vmovss");
                } else if (c.repF2) { // vmovsd
                    V4 b;
                    if (!read_rm_vec(c, m, 8, b)) { c.faulted = true; c.fault = "vmovsd read fault"; return false; }
                    V4 r = (vvvv == 0xF) ? V4{} : vec_get(cpu, vvvv);
                    set_f64(r, 0, f64_at(b, 0));
                    vec_set(cpu, m.regField, r, true);
                    T("vmovsd");
                } else {
                    const int bytes = L ? 32 : 16;
                    V4 b;
                    if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "vmov read fault"; return false; }
                    vec_set(cpu, m.regField, b, !L);
                    T(std::string("vmovup") + (c.op16 ? "d" : "s"));
                }
            } else {
                V4 a = vec_get(cpu, m.regField);
                if (c.repF3) {
                    if (!write_rm_vec(c, m, 4, a, true)) { c.faulted = true; c.fault = "vmovss write fault"; return false; }
                    T("vmovss store");
                } else if (c.repF2) {
                    if (!write_rm_vec(c, m, 8, a, true)) { c.faulted = true; c.fault = "vmovsd write fault"; return false; }
                    T("vmovsd store");
                } else {
                    const int bytes = L ? 32 : 16;
                    if (!write_rm_vec(c, m, bytes, a, !L)) { c.faulted = true; c.fault = "vmov write fault"; return false; }
                    T(std::string("vmovup") + (c.op16 ? "d" : "s") + " store");
                }
            }
            return true;
        }
        case 0x14: case 0x15: { // vunpcklpd/hpd and vunpcklps/hps
            RM m;
            if (!need_modrm(m)) return false;
            const int bytes = L ? 32 : 16;
            V4 b;
            if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "vunpck read fault"; return false; }
            const V4 a = vec_get(cpu, vvvv);
            V4 r{};
            const bool high = (op == 0x15);
            const bool dbl = c.op16;
            const int lanes = L ? 2 : 1;
            for (int lane = 0; lane < lanes; lane++) {
                if (dbl) {
                    r.q[lane * 2] = a.q[lane * 2 + (high ? 1 : 0)];
                    r.q[lane * 2 + 1] = b.q[lane * 2 + (high ? 1 : 0)];
                } else {
                    const int base = lane * 4;
                    const int off = high ? 2 : 0;
                    set_l32(r, base + 0, l32(a, base + off));
                    set_l32(r, base + 1, l32(b, base + off));
                    set_l32(r, base + 2, l32(a, base + off + 1));
                    set_l32(r, base + 3, l32(b, base + off + 1));
                }
            }
            vec_set(cpu, m.regField, r, !L);
            T(std::string("vunpck") + (high ? "h" : "l") + (dbl ? "pd" : "ps"));
            return true;
        }
        case 0x28: case 0x29: {
            RM m;
            if (!need_modrm(m)) return false;
            const int bytes = L ? 32 : 16;
            if (op == 0x28) {
                V4 b;
                if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "vmovap read fault"; return false; }
                vec_set(cpu, m.regField, b, !L);
                T(std::string("vmovap") + (c.op16 ? "d" : "s"));
            } else {
                V4 a = vec_get(cpu, m.regField);
                if (!write_rm_vec(c, m, bytes, a, !L)) { c.faulted = true; c.fault = "vmovap write fault"; return false; }
                T(std::string("vmovap") + (c.op16 ? "d" : "s") + " store");
            }
            return true;
        }
        case 0x2E: case 0x2F: {
            RM m;
            if (!need_modrm(m)) return false;
            const int bytes = c.op16 ? 8 : 4;
            V4 b;
            if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "vcomis read fault"; return false; }
            const V4 a = vec_get(cpu, m.regField);
            if (bytes == 8) set_sse_flags(cpu, f64_at(a, 0), f64_at(b, 0));
            else set_sse_flags(cpu, (double)f32_at(a, 0), (double)f32_at(b, 0));
            T(bytes == 8 ? "vcomisd" : "vcomiss");
            return true;
        }
        case 0x51: { // vsqrt
            RM m;
            if (!need_modrm(m)) return false;
            const bool dbl = c.op16 || c.repF2;
            const int bytes = (c.repF3 || c.repF2) ? (dbl ? 8 : 4) : (L ? 32 : 16);
            V4 b, r{};
            if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "vsqrt read fault"; return false; }
            if (c.repF3) {
                set_f32(r, 0, std::sqrt(f32_at(b, 0)));
                T("vsqrtss");
            } else if (c.repF2) {
                set_f64(r, 0, std::sqrt(f64_at(b, 0)));
                T("vsqrtsd");
            } else {
                const int lanes = bytes / (c.op16 ? 8 : 4);
                for (int i = 0; i < lanes; i++) {
                    if (c.op16) set_f64(r, i, std::sqrt(f64_at(b, i)));
                    else set_f32(r, i, std::sqrt(f32_at(b, i)));
                }
                T(c.op16 ? "vsqrtpd" : "vsqrtps");
            }
            vec_set(cpu, m.regField, r, !L);
            return true;
        }
        case 0x54: case 0x55: case 0x56: case 0x57: {
            RM m;
            if (!need_modrm(m)) return false;
            const int bytes = L ? 32 : 16;
            V4 b;
            if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "vlogic read fault"; return false; }
            V4 a = vec_get(cpu, vvvv);
            V4 r{};
            if (op == 0x54) {
                for (int i = 0; i < 4; i++) r.q[i] = a.q[i] & b.q[i];
                T(c.op16 ? "vandpd" : "vandps");
            } else if (op == 0x55) {
                for (int i = 0; i < 4; i++) r.q[i] = (~a.q[i]) & b.q[i];
                T(c.op16 ? "vandnpd" : "vandnps");
            } else if (op == 0x56) {
                for (int i = 0; i < 4; i++) r.q[i] = a.q[i] | b.q[i];
                T(c.op16 ? "vorpd" : "vorps");
            } else {
                for (int i = 0; i < 4; i++) r.q[i] = a.q[i] ^ b.q[i];
                T(c.op16 ? "vxorpd" : "vxorps");
            }
            vec_set(cpu, m.regField, r, !L);
            return true;
        }
        case 0x58: case 0x59: case 0x5C: case 0x5D: case 0x5E: case 0x5F: {
            RM m;
            if (!need_modrm(m)) return false;
            const bool scalar = c.repF2 || c.repF3;
            const bool dbl = c.op16 || c.repF2;
            const int bytes = scalar ? (dbl ? 8 : 4) : (L ? 32 : 16);
            V4 b;
            if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "varith read fault"; return false; }
            V4 a = vec_get(cpu, vvvv);
            V4 r = a;
            auto apply_d = [&](double x, double y) -> double {
                if (op == 0x58) return x + y;
                if (op == 0x59) return x * y;
                if (op == 0x5C) return x - y;
                if (op == 0x5D) return x < y ? x : y;
                if (op == 0x5E) return x / y;
                return x > y ? x : y;
            };
            auto apply_f = [&](float x, float y) -> float {
                if (op == 0x58) return x + y;
                if (op == 0x59) return x * y;
                if (op == 0x5C) return x - y;
                if (op == 0x5D) return x < y ? x : y;
                if (op == 0x5E) return x / y;
                return x > y ? x : y;
            };
            if (scalar) {
                if (dbl) set_f64(r, 0, apply_d(f64_at(a, 0), f64_at(b, 0)));
                else set_f32(r, 0, apply_f(f32_at(a, 0), f32_at(b, 0)));
            } else {
                const int lanes = bytes / (dbl ? 8 : 4);
                for (int i = 0; i < lanes; i++) {
                    if (dbl) set_f64(r, i, apply_d(f64_at(a, i), f64_at(b, i)));
                    else set_f32(r, i, apply_f(f32_at(a, i), f32_at(b, i)));
                }
            }
            const char* base = op == 0x58 ? "add" : op == 0x59 ? "mul"
                             : op == 0x5C ? "sub" : op == 0x5D ? "min"
                             : op == 0x5E ? "div" : "max";
            T(std::string("v") + base + (scalar ? (dbl ? "sd" : "ss") : (dbl ? "pd" : "ps")));
            vec_set(cpu, m.regField, r, !L || scalar);
            return true;
        }
        case 0x6E: { // vmovd/vmovq from gpr/mem
            if (!c.op16) {
                c.faulted = true;
                c.fault = "unsupported VEX 6E prefix";
                return false;
            }
            RM m;
            if (!need_modrm(m)) return false;
            const int size = W ? 8 : 4;
            u64 value = 0;
            if (!rm_read(c, m, size, value)) { c.faulted = true; c.fault = "vmovd read fault"; return false; }
            V4 r{};
            r.q[0] = value;
            vec_set(cpu, m.regField, r, true);
            T(size == 8 ? "vmovq" : "vmovd");
            return true;
        }
        case 0x6F: case 0x7F: {
            RM m;
            if (!need_modrm(m)) return false;
            const int bytes = L ? 32 : 16;
            if (op == 0x6F) {
                V4 b;
                if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "vmovdq read fault"; return false; }
                vec_set(cpu, m.regField, b, !L);
                T(c.repF3 ? "vmovdqu" : "vmovdqa");
            } else {
                V4 a = vec_get(cpu, m.regField);
                if (!write_rm_vec(c, m, bytes, a, !L)) { c.faulted = true; c.fault = "vmovdq write fault"; return false; }
                T(c.repF3 ? "vmovdqu store" : "vmovdqa store");
            }
            return true;
        }
        case 0x73: { // packed shifts by immediate
            RM m;
            if (!need_modrm(m)) return false;
            if (!m.isReg) {
                c.faulted = true;
                c.fault = "VEX packed shift requires register destination";
                return false;
            }
            u8 imm = 0;
            if (!c.imm8(imm)) { c.faulted = true; c.fault = "truncated shift immediate"; return false; }
            const int ext = m.regField & 7;
            V4 r = vec_get(cpu, m.regIndex);
            const int lanes128 = L ? 2 : 1;
            const int count = imm & 0xFF;
            if (ext == 2 || ext == 6) { // vpsrlq / vpsllq
                for (int lane = 0; lane < lanes128 * 2; lane++) {
                    if (count >= 64) r.q[lane] = 0;
                    else if (ext == 2) r.q[lane] >>= count;
                    else r.q[lane] <<= count;
                }
                T(ext == 2 ? "vpsrlq" : "vpsllq");
            } else if (ext == 3 || ext == 7) { // vpsrldq / vpslldq
                for (int lane = 0; lane < lanes128; lane++) {
                    u128 v = ((u128)r.q[lane * 2 + 1] << 64) | r.q[lane * 2];
                    if (count >= 16) v = 0;
                    else if (ext == 3) v >>= (count * 8);
                    else v <<= (count * 8);
                    r.q[lane * 2] = (u64)v;
                    r.q[lane * 2 + 1] = (u64)(v >> 64);
                }
                T(ext == 3 ? "vpsrldq" : "vpslldq");
            } else {
                c.faulted = true;
                c.fault = "unsupported VEX 73 group " + hex(ext, 1);
                return false;
            }
            vec_set(cpu, m.regIndex, r, !L);
            return true;
        }
        case 0x74: case 0x75: case 0x76: { // vpcmpeq
            RM m;
            if (!need_modrm(m)) return false;
            const int bytes = L ? 32 : 16;
            V4 b;
            if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "vpcmpeq read fault"; return false; }
            V4 a = vec_get(cpu, vvvv);
            V4 r{};
            const int width = op == 0x74 ? 1 : op == 0x75 ? 2 : 4;
            const int lanes = bytes / width;
            for (int i = 0; i < lanes; i++) {
                bool eq = false;
                if (width == 1) {
                    eq = (u8)(a.q[i >> 3] >> (8 * (i & 7))) == (u8)(b.q[i >> 3] >> (8 * (i & 7)));
                    if (eq) r.q[i >> 3] |= (u64)0xFF << (8 * (i & 7));
                } else if (width == 2) {
                    const int shift = 16 * (i & 3);
                    eq = (u16)(a.q[i >> 2] >> shift) == (u16)(b.q[i >> 2] >> shift);
                    if (eq) r.q[i >> 2] |= (u64)0xFFFF << shift;
                } else {
                    eq = l32(a, i) == l32(b, i);
                    if (eq) set_l32(r, i, 0xFFFFFFFFu);
                }
            }
            vec_set(cpu, m.regField, r, !L);
            T(op == 0x74 ? "vpcmpeqb" : op == 0x75 ? "vpcmpeqw" : "vpcmpeqd");
            return true;
        }
        case 0x77: { // vzeroupper / vzeroall
            if (L) {
                for (int i = 0; i < 16; i++) cpu.r.xmm[i] = Xmm{};
                T("vzeroall");
            } else {
                for (int i = 0; i < 16; i++) {
                    cpu.r.xmm[i].upperLo = 0;
                    cpu.r.xmm[i].upperHi = 0;
                }
                T("vzeroupper");
            }
            return true;
        }
        case 0x7E: { // vmovq load/store
            RM m;
            if (!need_modrm(m)) return false;
            if (c.repF3) {
                V4 b;
                if (!read_rm_vec(c, m, 8, b)) { c.faulted = true; c.fault = "vmovq read fault"; return false; }
                V4 r{};
                r.q[0] = b.q[0];
                vec_set(cpu, m.regField, r, true);
                T("vmovq");
            } else if (c.op16) {
                // VEX.128.66.0F.W1 7E stores the low qword/dword to a GPR or
                // memory destination (ModRM.rm), not to another vector.
                V4 a = vec_get(cpu, m.regField);
                const int size = W ? 8 : 4;
                const u64 value = W ? a.q[0] : l32(a, 0);
                if (!rm_write(c, m, size, value)) { c.faulted = true; c.fault = "vmovq write fault"; return false; }
                T(W ? "vmovq r/m64, xmm" : "vmovd r/m32, xmm");
            } else {
                c.faulted = true;
                c.fault = "unsupported VEX 7E prefix";
                return false;
            }
            return true;
        }
        case 0xD4: { // vpaddq
            RM m;
            if (!need_modrm(m)) return false;
            const int bytes = L ? 32 : 16;
            V4 b;
            if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "vpaddq read fault"; return false; }
            V4 a = vec_get(cpu, vvvv), r{};
            for (int i = 0; i < bytes / 8; i++) r.q[i] = a.q[i] + b.q[i];
            vec_set(cpu, m.regField, r, !L);
            T("vpaddq");
            return true;
        }
        case 0xD7: { // vpmovmskb
            RM m;
            if (!need_modrm(m)) return false;
            const int bytes = L ? 32 : 16;
            V4 b;
            if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "vpmovmskb read fault"; return false; }
            u32 mask = 0;
            for (int i = 0; i < bytes; i++) {
                if ((b.q[i >> 3] >> (8 * (i & 7))) & 0x80) mask |= 1u << i;
            }
            cpu.set_reg(m.regField, 4, mask);
            T("vpmovmskb");
            return true;
        }
        case 0xDB: case 0xEB: case 0xEF: { // vpand/vpor/vpxor
            RM m;
            if (!need_modrm(m)) return false;
            const int bytes = L ? 32 : 16;
            V4 b;
            if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "vplogic read fault"; return false; }
            V4 a = vec_get(cpu, vvvv), r{};
            if (op == 0xDB) {
                for (int i = 0; i < 4; i++) r.q[i] = a.q[i] & b.q[i];
                T("vpand");
            } else if (op == 0xEB) {
                for (int i = 0; i < 4; i++) r.q[i] = a.q[i] | b.q[i];
                T("vpor");
            } else {
                for (int i = 0; i < 4; i++) r.q[i] = a.q[i] ^ b.q[i];
                T("vpxor");
            }
            vec_set(cpu, m.regField, r, !L);
            return true;
        }
        case 0xE6: { // vcvtdq2pd
            if (!c.repF3) {
                c.faulted = true;
                c.fault = "unsupported VEX E6 prefix";
                return false;
            }
            RM m;
            if (!need_modrm(m)) return false;
            const int srcBytes = L ? 16 : 8;
            const int lanes = L ? 4 : 2;
            V4 b, r{};
            if (!read_rm_vec(c, m, srcBytes, b)) { c.faulted = true; c.fault = "vcvtdq2pd read fault"; return false; }
            for (int i = 0; i < lanes; i++)
                set_f64(r, i, (double)(s32)l32(b, i));
            vec_set(cpu, m.regField, r, !L);
            T("vcvtdq2pd");
            return true;
        }
        case 0xE7: { // vmovntdq store
            RM m;
            if (!need_modrm(m)) return false;
            const int bytes = L ? 32 : 16;
            V4 a = vec_get(cpu, m.regField);
            if (!write_rm_vec(c, m, bytes, a, false)) { c.faulted = true; c.fault = "vmovntdq write fault"; return false; }
            T("vmovntdq");
            return true;
        }
        case 0xFA: { // vpsubd
            RM m;
            if (!need_modrm(m)) return false;
            const int bytes = L ? 32 : 16;
            V4 b;
            if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "vpsubd read fault"; return false; }
            V4 a = vec_get(cpu, vvvv), r{};
            for (int i = 0; i < bytes / 4; i++) set_l32(r, i, l32(a, i) - l32(b, i));
            vec_set(cpu, m.regField, r, !L);
            T("vpsubd");
            return true;
        }
        case 0xFB: { // vpsubq
            RM m;
            if (!need_modrm(m)) return false;
            const int bytes = L ? 32 : 16;
            V4 b;
            if (!read_rm_vec(c, m, bytes, b)) { c.faulted = true; c.fault = "vpsubq read fault"; return false; }
            V4 a = vec_get(cpu, vvvv), r{};
            for (int i = 0; i < bytes / 8; i++) r.q[i] = a.q[i] - b.q[i];
            vec_set(cpu, m.regField, r, !L);
            T("vpsubq");
            return true;
        }
        default:
            break;
        }
    } else if (map == 2) {
        if (op == 0x18 || op == 0x19 || op == 0x59) { // vbroadcastss/sd, vpbroadcastq
            RM m;
            if (!need_modrm(m)) return false;
            const bool dword = (op == 0x18);
            V4 b;
            if (!read_rm_vec(c, m, dword ? 4 : 8, b)) {
                c.faulted = true;
                c.fault = "vbroadcast read fault";
                return false;
            }
            V4 r{};
            const int count = dword ? (L ? 8 : 4) : (L ? 4 : 2);
            for (int i = 0; i < count; i++) {
                if (dword) set_l32(r, i, l32(b, 0));
                else r.q[i] = b.q[0];
            }
            vec_set(cpu, m.regField, r, !L);
            T(op == 0x18 ? "vbroadcastss" : op == 0x19 ? "vbroadcastsd" : "vpbroadcastq");
            return true;
        }
        const bool scalarFma = op == 0x99 || op == 0xA9 || op == 0xB9 ||
                               op == 0x9B || op == 0xAB || op == 0xBB;
        const bool packedFma = op == 0x98 || op == 0xA8 || op == 0xB8 ||
                               op == 0x9A || op == 0xAA || op == 0xBA;
        const bool subFma = op == 0x9A || op == 0x9B || op == 0xAA ||
                            op == 0xAB || op == 0xBA || op == 0xBB;
        if (scalarFma || packedFma) {
            RM m;
            if (!need_modrm(m)) return false;
            const bool dbl = W;
            const int bytes = scalarFma ? (dbl ? 8 : 4) : (L ? 32 : 16);
            V4 cc;
            if (!read_rm_vec(c, m, bytes, cc)) {
                c.faulted = true;
                c.fault = "vfmadd read fault";
                return false;
            }
            const V4 a = vec_get(cpu, m.regField);
            const V4 b = vec_get(cpu, vvvv);
            const int which = (op == 0x98 || op == 0x99 || op == 0x9A || op == 0x9B) ? 132
                            : (op == 0xA8 || op == 0xA9 || op == 0xAA || op == 0xAB) ? 213
                            : 231;
            const bool sub = subFma;
            const int lanes = scalarFma ? 1 : bytes / (dbl ? 8 : 4);
            V4 r{};
            if (dbl) {
                for (int i = 0; i < lanes; i++) {
                    const double x = f64_at(a, i), y = f64_at(b, i), z = f64_at(cc, i);
                    double v = 0.0;
                    if (which == 132) v = sub ? std::fma(x, z, -y) : std::fma(x, z, y);
                    else if (which == 213) v = sub ? std::fma(y, x, -z) : std::fma(y, x, z);
                    else v = sub ? std::fma(y, z, -x) : std::fma(y, z, x);
                    set_f64(r, i, v);
                }
            } else {
                for (int i = 0; i < lanes; i++) {
                    const float x = f32_at(a, i), y = f32_at(b, i), z = f32_at(cc, i);
                    float v = 0.0f;
                    if (which == 132) v = sub ? std::fma(x, z, -y) : std::fma(x, z, y);
                    else if (which == 213) v = sub ? std::fma(y, x, -z) : std::fma(y, x, z);
                    else v = sub ? std::fma(y, z, -x) : std::fma(y, z, x);
                    set_f32(r, i, v);
                }
            }
            if (scalarFma) {
                V4 scalar = b;
                if (dbl) set_f64(scalar, 0, f64_at(r, 0));
                else set_f32(scalar, 0, f32_at(r, 0));
                vec_set(cpu, m.regField, scalar, true);
            } else {
                vec_set(cpu, m.regField, r, !L);
            }
            T(std::string(sub ? "vfmsub" : "vfmadd") +
              std::to_string(which) + (scalarFma ? (dbl ? "sd" : "ss") : (dbl ? "pd" : "ps")));
            return true;
        }
    } else if (map == 3) {
        if (op == 0x18 || op == 0x38) { // vinsertf128 / vinserti128
            RM m;
            if (!need_modrm(m)) return false;
            u8 imm = 0;
            if (!c.imm8(imm)) { c.faulted = true; c.fault = "truncated insert immediate"; return false; }
            V4 src;
            if (!read_rm_vec(c, m, 16, src)) { c.faulted = true; c.fault = "vinsert read fault"; return false; }
            V4 r = vec_get(cpu, vvvv);
            const int lane = imm & 1;
            r.q[lane * 2] = src.q[0];
            r.q[lane * 2 + 1] = src.q[1];
            vec_set(cpu, m.regField, r, false);
            T(op == 0x18 ? "vinsertf128" : "vinserti128");
            return true;
        }
        if (op == 0x19 || op == 0x39) { // vextractf128 / vextracti128
            RM m;
            if (!need_modrm(m)) return false;
            u8 imm = 0;
            if (!c.imm8(imm)) { c.faulted = true; c.fault = "truncated extract immediate"; return false; }
            const V4 src = vec_get(cpu, m.regField);
            V4 slice{};
            const int lane = imm & 1;
            slice.q[0] = src.q[lane * 2];
            slice.q[1] = src.q[lane * 2 + 1];
            if (!write_rm_vec(c, m, 16, slice, true)) {
                c.faulted = true;
                c.fault = "vextract write fault";
                return false;
            }
            T(op == 0x19 ? "vextractf128" : "vextracti128");
            return true;
        }
        if (op == 0x14 || op == 0x15 || op == 0x16) { // vpextrb/w/d/q
            RM m;
            if (!need_modrm(m)) return false;
            u8 imm = 0;
            if (!c.imm8(imm)) { c.faulted = true; c.fault = "truncated pextr immediate"; return false; }
            const V4 src = vec_get(cpu, m.regField);
            u64 value = 0;
            int size = 1;
            if (op == 0x14) {
                value = (src.q[(imm >> 3) & 1] >> (8 * (imm & 7))) & 0xFF;
                size = 1;
            } else if (op == 0x15) {
                value = (src.q[(imm >> 2) & 1] >> (16 * (imm & 3))) & 0xFFFF;
                size = 2;
            } else if (W) {
                value = src.q[imm & 1];
                size = 8;
            } else {
                value = l32(src, imm & 3);
                size = 4;
            }
            if (!rm_write(c, m, size, value)) { c.faulted = true; c.fault = "vpextr write fault"; return false; }
            T(op == 0x14 ? "vpextrb" : op == 0x15 ? "vpextrw" : W ? "vpextrq" : "vpextrd");
            return true;
        }
    }

    c.faulted = true;
    c.fault = "unimplemented VEX opcode " + hex(op, 2) +
              " map " + std::to_string(map) + " pp " + std::to_string(pp);
    return false;
}

} // namespace emu::detail
