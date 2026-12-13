#include "cpu/cpu.h"
#include "cpu/cpu_internal.h"
#include "common/memory.h"

#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <string>
#include <vector>

using namespace emu;

static int failures = 0;

static void check(bool cond, const std::string& what)
{
    if (!cond) {
        std::printf("FAIL %s\n", what.c_str());
        failures++;
    }
}

struct Rig {
    Memory mem;
    CPU cpu{mem};
    u64 code = 0x1000;
    u64 stack = 0x100000;
    u64 data = 0x200000;
    bool mode64 = true;

    explicit Rig(bool m64) : mode64(m64)
    {
        cpu.setMode64(m64);
        cpu.trace = false;
        mem.map(0, 0x10000, PERM_RWX);
        mem.map(code, 0x10000, PERM_RWX);
        mem.map(stack, 0x10000, PERM_RW);
        mem.map(data, 0x10000, PERM_RW);
        mem.map(0xFFFF0000ull, 0x10000, PERM_RWX);
    }

    void reset(u64 rip, bool zeroStack = true)
    {
        cpu.r = Registers{};
        cpu.r.rflags = 0x202;
        cpu.r.rip = rip;
        cpu.r.gpr[RSP] = stack + 0x8000;
        if (mode64) cpu.r.gpr[RCX] = 0;
        if (zeroStack) mem.zero(stack, 0x10000);
    }

    void bytes(u64 addr, std::initializer_list<u8> bs)
    {
        size_t i = 0;
        for (u8 b : bs) { mem.write<u8>(addr + i, b); i++; }
    }

    bool step() { return cpu.step(); }

    u64 reg(int i) const { return cpu.r.gpr[i]; }
    u64 flags() const { return cpu.r.rflags; }
};

static void test_flags_table()
{
    // Every condition code over every combination of the five status flags.
    for (u32 mask = 0; mask < 32; mask++) {
        const bool cf = mask & 1, pf = mask & 2, zf = mask & 4, sf = mask & 8, of = mask & 16;
        for (int cc = 0; cc < 16; cc++) {
            Rig r(true);
            r.cpu.setf(FLAG_CF, cf);
            r.cpu.setf(FLAG_PF, pf);
            r.cpu.setf(FLAG_ZF, zf);
            r.cpu.setf(FLAG_SF, sf);
            r.cpu.setf(FLAG_OF, of);
            bool want = false;
            switch (cc) {
            case 0x0: want = of; break;
            case 0x1: want = !of; break;
            case 0x2: want = cf; break;
            case 0x3: want = !cf; break;
            case 0x4: want = zf; break;
            case 0x5: want = !zf; break;
            case 0x6: want = cf || zf; break;
            case 0x7: want = !cf && !zf; break;
            case 0x8: want = sf; break;
            case 0x9: want = !sf; break;
            case 0xA: want = pf; break;
            case 0xB: want = !pf; break;
            case 0xC: want = sf != of; break;
            case 0xD: want = sf == of; break;
            case 0xE: want = zf || (sf != of); break;
            case 0xF: want = !zf && (sf == of); break;
            }
            const char* names[16] = {"o","no","b","ae","e","ne","be","a",
                                     "s","ns","p","np","l","ge","le","g"};
            check(emu::detail::eval_cc(r.cpu, cc) == want,
                  std::string("eval_cc j") + names[cc] + " mask=" + std::to_string(mask));
        }
    }
}

static void test_jcc_short()
{
    // jz rel8 +2 from end 0x1002 => 0x1004
    for (int zf = 0; zf < 2; zf++) {
        Rig r(true);
        r.bytes(0x1000, {0x74, 0x02});
        r.reset(0x1000);
        r.cpu.setf(FLAG_ZF, zf != 0);
        check(r.step(), "jz short step");
        check(r.cpu.r.rip == (zf ? 0x1004ull : 0x1002ull),
              "jz short rip zf=" + std::to_string(zf));
    }
    // All 16 short conditions, taken.
    for (int cc = 0; cc < 16; cc++) {
        Rig r(true);
        r.bytes(0x1000, {(u8)(0x70 + cc), 0x02});
        r.reset(0x1000);
        // Set every flag so each condition has a defined expected value.
        r.cpu.r.rflags = 0x202 | FLAG_CF | FLAG_PF | FLAG_ZF | FLAG_SF | FLAG_OF;
        const bool want = emu::detail::eval_cc(r.cpu, cc);
        check(r.step(), "jcc short step");
        check(r.cpu.r.rip == (want ? 0x1004ull : 0x1002ull),
              "jcc short cc=" + std::to_string(cc));
    }
}

static void test_jcc_near()
{
    // 0F 84 rel32 = +0x1000 -> target 0x2002+0x1000 = 0x3002
    Rig r(true);
    r.bytes(0x1000, {0x0F, 0x84, 0x00, 0x10, 0x00, 0x00});
    r.reset(0x1000);
    r.cpu.setf(FLAG_ZF, true);
    check(r.step(), "jz near step");
    check(r.cpu.r.rip == 0x2006ull, "jz near taken target");

    r.reset(0x1000);
    r.cpu.setf(FLAG_ZF, false);
    check(r.step(), "jz near not taken step");
    check(r.cpu.r.rip == 0x1006ull, "jz near fallthrough");
}

static void test_jmp()
{
    // jmp rel8 +5 => 0x1007
    Rig r(true);
    r.bytes(0x1000, {0xEB, 0x05});
    r.reset(0x1000);
    check(r.step() && r.cpu.r.rip == 0x1007ull, "jmp rel8");

    // jmp rel32 +0x200 => 0x1205
    r.bytes(0x1000, {0xE9, 0x00, 0x02, 0x00, 0x00});
    r.reset(0x1000);
    check(r.step() && r.cpu.r.rip == 0x1205ull, "jmp rel32");

    // jmp rax
    r.bytes(0x1000, {0xFF, 0xE0});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x1234;
    check(r.step() && r.cpu.r.rip == 0x1234ull, "jmp rax");

    // jmp [rax]
    r.bytes(0x1000, {0xFF, 0x20});
    r.mem.write<u64>(r.data, 0x5678ull);
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = r.data;
    check(r.step() && r.cpu.r.rip == 0x5678ull, "jmp [rax]");
}

static void test_call_ret()
{
    Rig r(true);
    // call rel32 +0x100 => 0x1105, pushes 0x1005
    r.bytes(0x1000, {0xE8, 0x00, 0x01, 0x00, 0x00});
    r.reset(0x1000);
    const u64 sp = r.reg(RSP);
    check(r.step(), "call rel32 step");
    check(r.cpu.r.rip == 0x1105ull, "call rel32 target");
    check(r.reg(RSP) == sp - 8, "call rel32 rsp");
    u64 pushed = 0;
    r.mem.read(r.reg(RSP), pushed);
    check(pushed == 0x1005ull, "call rel32 pushed return");

    // call rax
    r.bytes(0x1000, {0xFF, 0xD0});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x2222;
    check(r.step() && r.cpu.r.rip == 0x2222ull, "call rax target");
    check(r.reg(RSP) == r.stack + 0x8000 - 8, "call rax rsp");

    // ret: put target on stack
    r.bytes(0x1000, {0xC3});
    r.reset(0x1000);
    const u64 sp0 = r.reg(RSP);
    r.mem.write<u64>(sp0, 0x3456ull);
    check(r.step() && r.cpu.r.rip == 0x3456ull, "ret target");
    check(r.reg(RSP) == sp0 + 8, "ret rsp");

    // ret imm16
    r.bytes(0x1000, {0xC2, 0x10, 0x00});
    r.reset(0x1000);
    const u64 sp1 = r.reg(RSP);
    r.mem.write<u64>(sp1, 0x4567ull);
    check(r.step() && r.cpu.r.rip == 0x4567ull, "ret imm target");
    check(r.reg(RSP) == sp1 + 8 + 0x10, "ret imm rsp");
}

static void test_loop()
{
    // loop rel8 -2 (to self) with rcx=2 -> rcx=1, taken
    Rig r(true);
    r.bytes(0x1000, {0xE2, 0xFE});
    r.reset(0x1000);
    r.cpu.r.gpr[RCX] = 2;
    check(r.step() && r.reg(RCX) == 1 && r.cpu.r.rip == 0x1000ull, "loop take");
    r.cpu.r.gpr[RCX] = 1;
    r.cpu.r.rip = 0x1000;
    check(r.step() && r.reg(RCX) == 0 && r.cpu.r.rip == 0x1002ull, "loop fallthrough");

    // jrcxz
    r.bytes(0x1000, {0xE3, 0x02});
    r.reset(0x1000);
    r.cpu.r.gpr[RCX] = 0;
    check(r.step() && r.cpu.r.rip == 0x1004ull, "jrcxz taken");
    r.reset(0x1000);
    r.cpu.r.gpr[RCX] = 1;
    check(r.step() && r.cpu.r.rip == 0x1002ull, "jrcxz not taken");

    // 67 E2: address-size 32, ECX decremented. RCX high half must not matter.
    r.bytes(0x1000, {0x67, 0xE2, 0xFE});
    r.reset(0x1000);
    r.cpu.r.gpr[RCX] = 0x100000001ull; // ECX = 1
    check(r.step(), "loop addr32 step");
    check(r.reg(RCX) == 0, "loop addr32 rcx wraps to 0");
    check(r.cpu.r.rip == 0x1003ull, "loop addr32 fallthrough");

    // 67 E3: JECXZ uses ECX, not RCX.
    r.bytes(0x1000, {0x67, 0xE3, 0x02});
    r.reset(0x1000);
    r.cpu.r.gpr[RCX] = 0x100000000ull; // ECX = 0
    check(r.step() && r.cpu.r.rip == 0x1005ull, "jecxz addr32 taken");
}

static void test_mode32()
{
    Rig r(false);
    // call rel32 from 0x1000 with +0x100: push 4 bytes
    r.bytes(0x1000, {0xE8, 0x00, 0x01, 0x00, 0x00});
    r.reset(0x1000);
    const u64 sp = r.reg(RSP);
    check(r.step(), "32 call step");
    check(r.cpu.r.rip == 0x1105ull, "32 call target");
    check(r.reg(RSP) == sp - 4, "32 call rsp");
    u32 pushed = 0;
    r.mem.read<u32>(r.reg(RSP), pushed);
    check(pushed == 0x1005u, "32 call pushed return");

    // 67 E3 in 32-bit mode selects CX, not ECX
    r.bytes(0x1000, {0x67, 0xE3, 0x02});
    r.reset(0x1000);
    r.cpu.r.gpr[RCX] = 0x00010000ull; // CX = 0, ECX != 0
    check(r.step() && r.cpu.r.rip == 0x1005ull, "32 jcxz addr16 uses CX");

    // loop must use ECX
    r.bytes(0x1000, {0xE2, 0xFE});
    r.reset(0x1000);
    r.cpu.r.gpr[RCX] = 0x100000001ull;
    check(r.step(), "32 loop step");
    check(r.reg(RCX) == 0, "32 loop decrements ECX and zero-extends");
    check(r.cpu.r.rip == 0x1002ull, "32 loop ECX=1 -> 0 falls through");

    // ret pops 4
    r.bytes(0x1000, {0xC3});
    r.reset(0x1000);
    const u64 sp0 = r.reg(RSP);
    r.mem.write<u32>(sp0, 0x3456u);
    check(r.step() && r.cpu.r.rip == 0x3456ull, "32 ret target");
    check(r.reg(RSP) == sp0 + 4, "32 ret rsp");

    // near jmp wraps at 4 GiB
    r.bytes(0xFFFFFFF0ull, {0xE9, 0x20, 0x00, 0x00, 0x00});
    r.reset(0xFFFFFFF0ull);
    check(r.step() && r.cpu.r.rip == 0x15ull, "32 jmp rel32 wraps");

    // near jcc wraps at 4 GiB
    r.bytes(0xFFFFFFF0ull, {0x0F, 0x85, 0x20, 0x00, 0x00, 0x00}); // jnz
    r.reset(0xFFFFFFF0ull);
    r.cpu.setf(FLAG_ZF, false);
    check(r.step() && r.cpu.r.rip == 0x16ull, "32 jnz rel32 wraps");

    // far jmp ptr16:32
    r.bytes(0x1000, {0xEA, 0x78, 0x56, 0x34, 0x12, 0x23, 0x00});
    r.reset(0x1000);
    check(r.step() && r.cpu.r.rip == 0x12345678ull, "32 jmp far ptr16:32");

    // far call ptr16:32: EIP on top, selector below
    r.bytes(0x1000, {0x9A, 0x78, 0x56, 0x34, 0x12, 0x23, 0x00});
    r.reset(0x1000);
    const u64 spf = r.reg(RSP);
    check(r.step(), "32 far call step");
    check(r.cpu.r.rip == 0x12345678ull, "32 far call target");
    u32 eip = 0, cs = 0;
    r.mem.read<u32>(spf - 8, eip);
    r.mem.read<u32>(spf - 4, cs);
    check(eip == 0x1007u, "32 far call pushed eip");
    check(cs == 0x23u, "32 far call pushed cs");
    check(r.reg(RSP) == spf - 8, "32 far call rsp");

    // retf pops eip then cs
    r.bytes(0x1000, {0xCB});
    r.reset(0x1000);
    const u64 sp2 = r.reg(RSP);
    r.mem.write<u32>(sp2, 0x2468u);
    r.mem.write<u32>(sp2 + 4, 0x33u);
    check(r.step() && r.cpu.r.rip == 0x2468ull, "32 retf target");
    check(r.reg(RSP) == sp2 + 8, "32 retf rsp");

    // call far [mem] (FF /3) and jmp far [mem] (FF /5)
    r.mem.write<u32>(r.data, 0x11112222u);
    r.mem.write<u16>(r.data + 4, 0x44u);
    r.bytes(0x1000, {0xFF, 0x18}); // call far [eax]
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = r.data;
    const u64 sp3 = r.reg(RSP);
    check(r.step() && r.cpu.r.rip == 0x11112222ull, "32 call far [mem] target");
    check(r.reg(RSP) == sp3 - 8, "32 call far [mem] rsp");

    r.bytes(0x1000, {0xFF, 0x28}); // jmp far [eax]
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = r.data;
    check(r.step() && r.cpu.r.rip == 0x11112222ull, "32 jmp far [mem] target");
}

static void test_far64()
{
    Rig r(true);
    // Default far call in long mode is m16:32: 4-byte offset + 2-byte selector,
    // and far pushes use the 32-bit operand size.
    r.mem.write<u32>(r.data, 0x11223344u);
    r.mem.write<u16>(r.data + 4, 0x44u);
    r.bytes(0x1000, {0xFF, 0x18});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = r.data;
    const u64 sp = r.reg(RSP);
    check(r.step() && r.cpu.r.rip == 0x11223344ull, "64 call far32 [mem] target");
    check(r.reg(RSP) == sp - 8, "64 call far32 [mem] rsp");
    u32 eip = 0, cs = 0;
    r.mem.read<u32>(sp - 8, eip);
    r.mem.read<u32>(sp - 4, cs);
    check(eip == 0x1002u, "64 call far32 pushed rip");
    check(cs == 0x44u, "64 call far32 pushed cs");

    // REX.W far call is m16:64: 8-byte offset + selector.
    r.mem.write<u64>(r.data, 0x0000000011223344ull);
    r.mem.write<u16>(r.data + 8, 0x44u);
    r.bytes(0x1000, {0x48, 0xFF, 0x18});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = r.data;
    const u64 sp64 = r.reg(RSP);
    check(r.step() && r.cpu.r.rip == 0x11223344ull, "64 call far64 [mem] target");
    check(r.reg(RSP) == sp64 - 16, "64 call far64 [mem] rsp");
    u64 eip64 = 0, cs64 = 0;
    r.mem.read<u64>(sp64 - 16, eip64);
    r.mem.read<u64>(sp64 - 8, cs64);
    check(eip64 == 0x1003ull, "64 call far64 pushed rip");
    check(cs64 == 0x44ull, "64 call far64 pushed cs");

    // jmp far default 32, REX.W 64
    r.bytes(0x1000, {0xFF, 0x28});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = r.data;
    check(r.step() && r.cpu.r.rip == 0x11223344ull, "64 jmp far32 [mem] target");

    r.bytes(0x1000, {0x48, 0xFF, 0x28});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = r.data;
    check(r.step() && r.cpu.r.rip == 0x11223344ull, "64 jmp far64 [mem] target");

    // retf default 32-bit: 4-byte eip + 4-byte cs
    r.bytes(0x1000, {0xCB});
    r.reset(0x1000);
    const u64 sp2 = r.reg(RSP);
    r.mem.write<u32>(sp2, 0x2468u);
    r.mem.write<u32>(sp2 + 4, 0x33u);
    check(r.step() && r.cpu.r.rip == 0x2468ull, "64 retf32 target");
    check(r.reg(RSP) == sp2 + 8, "64 retf32 rsp");

    // REX.W retf: 8-byte rip + 8-byte cs
    r.bytes(0x1000, {0x48, 0xCB});
    r.reset(0x1000);
    const u64 sp3 = r.reg(RSP);
    r.mem.write<u64>(sp3, 0x2468ull);
    r.mem.write<u64>(sp3 + 8, 0x33ull);
    check(r.step() && r.cpu.r.rip == 0x2468ull, "64 retf64 target");
    check(r.reg(RSP) == sp3 + 16, "64 retf64 rsp");
}


static void test_high_bytes()
{
    Rig r(true);
    // mov bl, ah
    r.bytes(0x1000, {0x88, 0xE3});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0xAB00;
    r.cpu.r.gpr[RBX] = 0x0000;
    check(r.step() && (r.reg(RBX) & 0xFF) == 0xAB, "mov bl, ah");

    // mov ah, bl
    r.bytes(0x1000, {0x88, 0xDC});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x1200;
    r.cpu.r.gpr[RBX] = 0xCD;
    check(r.step() && (r.reg(RAX) & 0xFF00) == 0xCD00, "mov ah, bl");

    // add al, ah
    r.bytes(0x1000, {0x00, 0xE0});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x0201;
    check(r.step() && (r.reg(RAX) & 0xFF) == 0x03, "add al, ah");

    // add ah, al
    r.bytes(0x1000, {0x00, 0xC4});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x0201;
    check(r.step() && (r.reg(RAX) & 0xFF00) == 0x0300, "add ah, al");

    // xchg ah, bl
    r.bytes(0x1000, {0x86, 0xDC});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x1100;
    r.cpu.r.gpr[RBX] = 0x22;
    check(r.step() && (r.reg(RAX) & 0xFF00) == 0x2200 && (r.reg(RBX) & 0xFF) == 0x11,
          "xchg ah, bl");

    // test ah, bl sets flags from 0x11 & 0x22 = 0
    r.bytes(0x1000, {0x84, 0xDC});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x1100;
    r.cpu.r.gpr[RBX] = 0x22;
    check(r.step() && r.cpu.zf(), "test ah, bl zero");

    // cmp ah, al
    r.bytes(0x1000, {0x38, 0xC4});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x0201;
    check(r.step() && r.cpu.zf() == false && r.cpu.cf() == false, "cmp ah, al");

    // xadd ah, bl
    r.bytes(0x1000, {0x0F, 0xC0, 0xDC});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x0200;
    r.cpu.r.gpr[RBX] = 0x03;
    check(r.step(), "xadd ah, bl step");
    check((r.reg(RAX) & 0xFF00) == 0x0500, "xadd ah result");
    check((r.reg(RBX) & 0xFF) == 0x02, "xadd bl old ah");

    // cmpxchg ah, bl: AL == AH -> AH = BL
    r.bytes(0x1000, {0x0F, 0xB0, 0xDC});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x0202;
    r.cpu.r.gpr[RBX] = 0x44;
    check(r.step() && (r.reg(RAX) & 0xFF00) == 0x4400, "cmpxchg ah equal");

    // REX selects SPL/BPL/SIL/DIL: mov spl, al (40 88 C4)
    r.bytes(0x1000, {0x40, 0x88, 0xC4});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x77;
    r.cpu.r.gpr[RSP] = r.stack + 0x8000;
    const u64 sp = r.reg(RSP);
    check(r.step() && (r.reg(RSP) & 0xFF) == 0x77, "rex mov spl, al");
    check((r.reg(RSP) & ~0xFFull) == (sp & ~0xFFull), "rex mov spl keeps upper rsp");
}


static void test_shifts()
{
    Rig r(true);
    // rol al, 1: 0x81 -> 0x03, CF=1, ZF/SF/PF untouched
    r.bytes(0x1000, {0xD0, 0xC0});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x81;
    r.cpu.setf(FLAG_ZF, true);
    r.cpu.setf(FLAG_SF, true);
    r.cpu.setf(FLAG_PF, true);
    check(r.step(), "rol al,1 step");
    check((r.reg(RAX) & 0xFF) == 0x03, "rol al,1 result");
    check(r.cpu.cf(), "rol al,1 cf");
    check(r.cpu.zf() && r.cpu.sf() && r.cpu.pf(), "rol leaves szp");

    // rol al, 32 -> count masked to 5 bits = 0, no change, no flags
    r.bytes(0x1000, {0xC0, 0xC0, 0x20});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x81;
    r.cpu.setf(FLAG_CF, false);
    r.cpu.setf(FLAG_ZF, true);
    check(r.step(), "rol al,32 step");
    check((r.reg(RAX) & 0xFF) == 0x81, "rol al,32 no rotate");
    check(!r.cpu.cf() && r.cpu.zf(), "rol al,32 flags untouched");

    // shl al, 9 -> 0, CF=0, ZF=1
    r.bytes(0x1000, {0xC0, 0xE0, 0x09});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x81;
    check(r.step(), "shl al,9 step");
    check((r.reg(RAX) & 0xFF) == 0, "shl al,9 result");
    check(!r.cpu.cf() && r.cpu.zf(), "shl al,9 flags");

    // shld eax, ecx, 1: dst 0x40000000 << 1 -> 0x80000000, CF=0, OF=1
    r.bytes(0x1000, {0x0F, 0xA4, 0xC8, 0x01});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x40000000ull;
    r.cpu.r.gpr[RCX] = 1;
    check(r.step(), "shld eax,ecx,1 step");
    check(r.cpu.r.gpr[RAX] == 0x80000000ull, "shld eax,ecx,1 result");
    check(!r.cpu.cf(), "shld eax,ecx,1 cf");
    check(r.cpu.of(), "shld eax,ecx,1 of");

    // shld eax, ecx, 32 via CL -> masked to 0, dst and flags unchanged
    r.bytes(0x1000, {0x0F, 0xA5, 0xC8});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0x12345678ull;
    r.cpu.r.gpr[RCX] = 32;
    r.cpu.setf(FLAG_CF, false);
    check(r.step(), "shld eax,ecx,32 step");
    check(r.cpu.r.gpr[RAX] == 0x12345678ull, "shld eax,ecx,32 no change");
    check(!r.cpu.cf(), "shld eax,ecx,32 flags untouched");

    // shrd eax, ecx, 4: dst 1, src 1 -> 0x10000000, CF from bit3 of dst = 0
    r.bytes(0x1000, {0x0F, 0xAC, 0xC8, 0x04});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 1;
    r.cpu.r.gpr[RCX] = 1;
    check(r.step(), "shrd eax,ecx,4 step");
    check(r.cpu.r.gpr[RAX] == 0x10000000ull, "shrd eax,ecx,4 result");
    check(!r.cpu.cf(), "shrd eax,ecx,4 cf");
}


static void test_simd_misc()
{
    Rig r(true);
    // pslld xmm0, 1
    r.bytes(0x1000, {0x66, 0x0F, 0x72, 0xF0, 0x01});
    r.reset(0x1000);
    r.cpu.r.xmm[0].lo = 1;
    check(r.step() && r.cpu.r.xmm[0].lo == 2, "pslld xmm0,1");

    // pslldq xmm0, 8
    r.bytes(0x1000, {0x66, 0x0F, 0x73, 0xF8, 0x08});
    r.reset(0x1000);
    r.cpu.r.xmm[0].lo = 0x1122334455667788ull;
    r.cpu.r.xmm[0].hi = 0;
    check(r.step() && r.cpu.r.xmm[0].hi == 0x1122334455667788ull &&
          r.cpu.r.xmm[0].lo == 0, "pslldq xmm0,8");

    // palignr xmm0, xmm2, 2: src xmm2 low bits, dest xmm0 high bits
    r.bytes(0x1000, {0x66, 0x0F, 0x3A, 0x0F, 0xC2, 0x02});
    r.reset(0x1000);
    r.cpu.r.xmm[0].lo = 0xAAAAAAAAAAAAAAAAull;
    r.cpu.r.xmm[0].hi = 0xBBBBBBBBBBBBBBBBull;
    r.cpu.r.xmm[2].lo = 0x1122334455667788ull;
    r.cpu.r.xmm[2].hi = 0x99AABBCCDDEEFF00ull;
    check(r.step(), "palignr step");
    u128 got = ((u128)r.cpu.r.xmm[0].hi << 64) | r.cpu.r.xmm[0].lo;
    u128 want = (((u128)0x99AABBCCDDEEFF00ull << 64) | 0x1122334455667788ull) >> 16;
    want |= ((u128)0xBBBBBBBBBBBBBBBBull << 64 | 0xAAAAAAAAAAAAAAAAull) << 112;
    check(got == want, "palignr result");

    // pmovzxbw xmm0, xmm1
    r.bytes(0x1000, {0x66, 0x0F, 0x38, 0x30, 0xC1});
    r.reset(0x1000);
    r.cpu.r.xmm[1].lo = 0x8877665544332211ull;
    r.cpu.r.xmm[1].hi = 0;
    check(r.step(), "pmovzxbw step");
    check(r.cpu.r.xmm[0].lo == 0x0044003300220011ull &&
          r.cpu.r.xmm[0].hi == 0x0088007700660055ull, "pmovzxbw result");

    // pshuflw xmm0, xmm1, 0x1B: words 3,2,1,0; high half copied
    r.bytes(0x1000, {0xF2, 0x0F, 0x70, 0xC1, 0x1B});
    r.reset(0x1000);
    r.cpu.r.xmm[1].lo = 0x4444333322221111ull;
    r.cpu.r.xmm[1].hi = 0x8888777766665555ull;
    check(r.step(), "pshuflw step");
    check(r.cpu.r.xmm[0].lo == 0x1111222233334444ull, "pshuflw low");
    check(r.cpu.r.xmm[0].hi == 0x8888777766665555ull, "pshuflw high copied");

    // bt dword [rax], ecx with ecx=32 -> bit 0 of [rax+4]
    r.bytes(0x1000, {0x0F, 0xA3, 0x08});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = r.data;
    r.cpu.r.gpr[RCX] = 32;
    r.mem.write<u32>(r.data, 0);
    r.mem.write<u32>(r.data + 4, 1);
    check(r.step() && r.cpu.cf(), "bt [mem], 32 uses next element");

    // crc32 eax, ecx
    r.bytes(0x1000, {0xF2, 0x0F, 0x38, 0xF1, 0xC1});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0;
    r.cpu.r.gpr[RCX] = 1;
    check(r.step(), "crc32 step");
    u32 crc = 0;
    for (int i = 0; i < 4; i++) {
        crc ^= (u32)((1ull >> (8 * i)) & 0xFF);
        for (int b = 0; b < 8; b++) crc = (crc >> 1) ^ ((crc & 1) ? 0x82F63B78u : 0);
    }
    check((u32)r.cpu.r.gpr[RAX] == crc, "crc32 result");

    // divide overflow: edx:eax = 1:0, div ecx=1 -> #DE
    r.bytes(0x1000, {0xF7, 0xF1});
    r.reset(0x1000);
    r.cpu.r.gpr[RAX] = 0;
    r.cpu.r.gpr[RDX] = 1;
    r.cpu.r.gpr[RCX] = 1;
    check(!r.step(), "div overflow faults");
    check(r.cpu.lastError().find("divide error") != std::string::npos, "div overflow error text");

    // x87: fld1; fldz; fcompp; fnstsw ax -> C0 set (0 < 1)
    r.bytes(0x1000, {0xD9, 0xE8, 0xD9, 0xEE, 0xDE, 0xD9, 0xDF, 0xE0});
    r.reset(0x1000);
    for (int i = 0; i < 4; i++) check(r.step(), "x87 compare step");
    check((r.cpu.r.gpr[RAX] & 0xFFFF) & 0x0100, "fnstsw C0 for less");

    // fld1; fldz; fcomi st0,st1 -> CF=1 (0 < 1)
    r.bytes(0x1000, {0xD9, 0xE8, 0xD9, 0xEE, 0xDB, 0xF1});
    r.reset(0x1000);
    check(r.step() && r.step() && r.step(), "fcomi steps");
    check(r.cpu.cf() && !r.cpu.zf() && !r.cpu.pf(), "fcomi flags less");
}


static void test_bmi()
{
    Rig r(true);
    auto run = [&](std::initializer_list<u8> bs, u64 rax, u64 rcx, u64 rdx) -> bool {
        r.bytes(0x1000, bs);
        r.reset(0x1000);
        r.cpu.r.gpr[RAX] = rax;
        r.cpu.r.gpr[RCX] = rcx;
        r.cpu.r.gpr[RDX] = rdx;
        return r.step();
    };
    // andn eax, ecx, edx
    check(run({0xC4,0xE2,0x70,0xF2,0xC2}, 0, 0xF0F0, 0xFFFF) &&
          r.cpu.r.gpr[RAX] == (~0xF0F0ull & 0xFFFF), "andn");
    // blsi eax, ecx
    check(run({0xC4,0xE2,0x78,0xF3,0xD9}, 0, 0x00F0, 0) &&
          r.cpu.r.gpr[RAX] == 0x10, "blsi");
    // blsr eax, ecx
    check(run({0xC4,0xE2,0x78,0xF3,0xC9}, 0, 0x00F0, 0) &&
          r.cpu.r.gpr[RAX] == 0x00E0, "blsr");
    // blsmsk eax, ecx
    check(run({0xC4,0xE2,0x78,0xF3,0xD1}, 0, 0x00F0, 0) &&
          r.cpu.r.gpr[RAX] == 0x001F, "blsmsk");
    // bextr eax, ecx, edx: start 4, len 4
    check(run({0xC4,0xE2,0x68,0xF7,0xC1}, 0, 0x1234F0, 0x00000404) &&
          r.cpu.r.gpr[RAX] == 0xF, "bextr");
    // bzhi eax, ecx, edx: index 4
    check(run({0xC4,0xE2,0x68,0xF5,0xC1}, 0, 0xFF, 4) &&
          r.cpu.r.gpr[RAX] == 0xF, "bzhi");
    // pdep eax, ecx, edx: deposit 0b11 into mask 0b1010 -> 0b1010
    check(run({0xC4,0xE2,0x73,0xF5,0xC2}, 0, 0x3, 0xA) && r.cpu.r.gpr[RAX] == 0xA, "pdep");
    // pext eax, ecx, edx: extract bits of 0xA at mask 0b11 -> 0b10
    check(run({0xC4,0xE2,0x72,0xF5,0xC2}, 0, 0xA, 0x3) &&
          r.cpu.r.gpr[RAX] == 0x2, "pext");
    // mulx eax, ecx, edx: edx * ecx -> eax low, ecx high
    { bool ok=run({0xC4,0xE2,0x73,0xF6,0xC2}, 0, 0x10000000ull, 0x10); check(ok && r.cpu.r.gpr[RAX] == 0x100 && r.cpu.r.gpr[RCX] == 0, "mulx"); }
    // shlx eax, ecx, edx: ecx << (edx & 31)
    check(run({0xC4,0xE2,0x69,0xF7,0xC1}, 0, 1, 4) &&
          r.cpu.r.gpr[RAX] == 0x10, "shlx");
    // sarx eax, ecx, edx
    check(run({0xC4,0xE2,0x6A,0xF7,0xC1}, 0, 0xFFFFFFF0ull, 4) && r.cpu.r.gpr[RAX] == 0xFFFFFFFFull, "sarx");
    // shrx eax, ecx, edx
    check(run({0xC4,0xE2,0x6B,0xF7,0xC1}, 0, 0xF0, 4) &&
          r.cpu.r.gpr[RAX] == 0xF, "shrx");
    // rorx eax, ecx, 7
    check(run({0xC4,0xE3,0x7B,0xF0,0xC1,0x07}, 0, 0x80000000ull, 0) &&
          r.cpu.r.gpr[RAX] == 0x01000000ull, "rorx");
}

static bool nop_override(CPU& cpu)
{
    cpu.r.gpr[RAX] = 0x1234;
    return true;
}

static void test_dispatch_split()
{
    // nop; mov rax, 5; add rax, 7; jmp +3; nop nop nop; mov rcx, 9
    Rig r(true);
    r.bytes(0x1000, {0x90});
    r.bytes(0x1001, {0x48, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
    r.bytes(0x100B, {0x48, 0x83, 0xC0, 0x07});
    r.bytes(0x100F, {0xEB, 0x03});
    r.bytes(0x1011, {0x90, 0x90, 0x90});
    r.bytes(0x1014, {0x48, 0xB9, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
    r.reset(0x1000);
    for (int i = 0; i < 5; i++) check(r.step(), "split pipeline step");
    check(r.cpu.r.gpr[RAX] == 12, "split pipeline add");
    check(r.cpu.r.gpr[RCX] == 9, "split pipeline jmp target");
    check(r.cpu.r.rip == 0x101E, "split pipeline rip");
    check(r.cpu.instructions() == 5, "split pipeline instruction count");
    check(!r.cpu.zf() && !r.cpu.cf(), "split pipeline flags");
}

static void test_handler_table()
{
    Rig r(true);
    r.bytes(0x1000, {0x90, 0x90});
    r.reset(0x1000);

    check(r.cpu.handlerAt(HMAP_LEGACY, 0x90) != nullptr, "legacy table populated");
    check(r.cpu.handlerAt(HMAP_0F, 0x10) != nullptr, "0F table populated");
    check(!r.cpu.setHandler(9, 0, &nop_override), "setHandler rejects bad map");
    check(!r.cpu.setHandler(HMAP_LEGACY, 256, &nop_override), "setHandler rejects bad index");
    check(!r.cpu.setHandler(HMAP_LEGACY, 0, nullptr), "setHandler rejects null");

    check(r.cpu.setHandler(HMAP_LEGACY, 0x90, &nop_override), "setHandler installs override");
    check(r.step(), "overridden nop steps");
    check(r.cpu.r.gpr[RAX] == 0x1234, "override body ran");
    check(r.cpu.r.rip == 0x1001, "override advanced rip by one byte");
    check(r.cpu.instructions() == 1, "override counted as instruction");

    r.cpu.resetHandler(HMAP_LEGACY, 0x90);
    check(r.cpu.handlerAt(HMAP_LEGACY, 0x90) != &nop_override, "resetHandler clears override");
    r.cpu.r.gpr[RAX] = 0;
    check(r.step(), "restored nop steps");
    check(r.cpu.r.gpr[RAX] == 0, "restored nop body ran");
    check(r.cpu.r.rip == 0x1002, "restored nop advanced rip");
}

static void test_instruction_hook()
{
    Rig r(true);
    r.bytes(0x1000, {0x90, 0x90, 0x90});
    r.reset(0x1000);

    r.cpu.onInstructionHook = [](CPU& cpu) { cpu.r.rip += 1; return true; };
    r.cpu.hasInstructionHooks = true;
    check(r.step(), "hook consumes step");
    check(r.cpu.r.rip == 0x1001, "hook advanced rip");
    check(r.cpu.instructions() == 0, "hook consumed instruction count");

    r.cpu.onInstructionHook = [](CPU&) { return false; };
    check(r.step(), "hook declines step");
    check(r.cpu.r.rip == 0x1002, "declined hook let the nop run");
    check(r.cpu.instructions() == 1, "declined hook counted the nop");

    r.cpu.hasInstructionHooks = false;
    check(r.step(), "hook disabled step");
    check(r.cpu.r.rip == 0x1003, "disabled hook let the nop run");
    check(r.cpu.instructions() == 2, "disabled hook counted the nop");
}

int main()
{
    test_flags_table();
    test_jcc_short();
    test_jcc_near();
    test_jmp();
    test_call_ret();
    test_loop();
    test_mode32();
    test_high_bytes();
    test_shifts();
    test_simd_misc();
    test_bmi();
    test_far64();
    test_dispatch_split();
    test_handler_table();
    test_instruction_hook();
    std::printf("%s failures=%d\n", failures ? "FAILED" : "OK", failures);
    return failures ? 1 : 0;
}
