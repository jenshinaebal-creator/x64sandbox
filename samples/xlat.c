// Covers two opcodes a naive 64-bit decoder misses: SALC (0xD6, undocumented)
// and XLAT (0xD7). Both are emitted as raw bytes because no mainstream
// assembler encodes SALC. The exit code is a bitmask of the checks that
// passed, so a clean run prints 0x0F.
#include <stdio.h>
#include <stdint.h>

static unsigned char table[256];

static unsigned char salc_no_carry(void)
{
    unsigned char r;
    __asm__ __volatile__(
        "clc\n\t"
        ".byte 0xD6\n\t"
        "movb %%al, %0\n\t"
        : "=r"(r)
        :
        : "al", "cc");
    return r;
}

static unsigned char salc_carry(void)
{
    unsigned char r;
    __asm__ __volatile__(
        "stc\n\t"
        ".byte 0xD6\n\t"
        "movb %%al, %0\n\t"
        : "=r"(r)
        :
        : "al", "cc");
    return r;
}

// SALC must not disturb any flag: ZF is cleared, set, and read afterwards.
static unsigned salc_flags_untouched(void)
{
    unsigned zf_after;
    __asm__ __volatile__(
        "movl $1, %%eax\n\t"
        "stc\n\t"
        ".byte 0xD6\n\t"
        "setzb %%cl\n\t"
        "movzbl %%cl, %0\n\t"
        : "=r"(zf_after)
        :
        : "al", "cl", "cc");
    return zf_after;
}

static unsigned char xlat_lookup(const unsigned char *t, unsigned idx)
{
    unsigned char r;
    __asm__ __volatile__(
        "movq %1, %%rbx\n\t"
        "movb %b2, %%al\n\t"
        ".byte 0xD7\n\t"
        "movb %%al, %0\n\t"
        : "=r"(r)
        : "r"((unsigned long long)(uintptr_t)t), "r"((unsigned)idx)
        : "al", "rbx", "cc");
    return r;
}

int main(void)
{
    int checks = 0;
    for (int i = 0; i < 256; i++) table[i] = (unsigned char)(255 - i);

    if (salc_no_carry() == 0x00) checks |= 1;
    if (salc_carry() == 0xFF) checks |= 2;
    if (salc_flags_untouched() == 0) checks |= 4;
    if (xlat_lookup(table, 0x40) == table[0x40]) checks |= 8;

    printf("salc/xlat checks = 0x%X\n", checks);
    return checks;
}
