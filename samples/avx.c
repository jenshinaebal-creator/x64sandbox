#include <immintrin.h>
#include <stdint.h>
#include <stdio.h>

static int fails;

static void check(int ok, int bit) { if (!ok) fails |= bit; }

int main(void)
{
    /* AVX2 integer: add, shift, compare, unpack, permute lanes. */
    __m256i a = _mm256_set_epi32(8, 7, 6, 5, 4, 3, 2, 1);
    __m256i b = _mm256_set1_epi32(3);
    __m256i s = _mm256_add_epi32(a, b);
    int sum = 0;
    int lanes[8];
    _mm256_storeu_si256((__m256i*)lanes, s);
    for (int i = 0; i < 8; i++) sum += lanes[i];
    check(sum == 60, 1); // (1+..+8) + 8*3

    __m256i sh = _mm256_slli_epi32(a, 4);
    int l2[8];
    _mm256_storeu_si256((__m256i*)l2, sh);
    check(l2[0] == 16 && l2[7] == 128, 2);

    __m256i eq = _mm256_cmpeq_epi32(a, b);
    int l3[8];
    _mm256_storeu_si256((__m256i*)l3, eq);
    check(l3[2] == -1 && l3[0] == 0, 4);

    __m256i lo = _mm256_unpacklo_epi32(a, b);
    int l4[8];
    _mm256_storeu_si256((__m256i*)l4, lo);
    check(l4[0] == 1 && l4[1] == 3 && l4[2] == 2, 8);

    __m256i pf = _mm256_shuffle_epi32(a, 0x1B);
    int l5[8];
    _mm256_storeu_si256((__m256i*)l5, pf);
    check(l5[0] == 4 && l5[3] == 1, 16);

    /* SSE4.2 string compare through the CRT is exercised elsewhere. */
    uint32_t crc = _mm_crc32_u32(0, 0x12345678u);
    check(crc != 0, 32);

    /* BMI1/BMI2. */
    uint64_t dep = _pdep_u64(0x3, 0xA);
    uint64_t ext = _pext_u64(0xA, 0x3);
    check(dep == 0xA && ext == 0x2, 64);
    uint64_t bz = _bzhi_u64(0xFFFFFFFFull, 16);
    check(bz == 0xFFFF, 128);


    /* SSE integer ops that compilers emit constantly. */
    __m128i x = _mm_set_epi8(16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1);
    __m128i y = _mm_set_epi8(8,7,6,5,4,3,2,1,16,15,14,13,12,11,10,9);
    __m128i al = _mm_alignr_epi8(x, y, 4);
    uint8_t ab[16];
    _mm_storeu_si128((__m128i*)ab, al);
    check(ab[0] == 13 && ab[3] == 16, 512);

    __m128i zx = _mm_cvtepu8_epi16(_mm_set_epi8(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xFF,0x80));
    int16_t zw[8];
    _mm_storeu_si128((__m128i*)zw, zx);
    check(zw[0] == 0x80 && zw[1] == 0xFF, 1024);

    uint16_t xw[8];
    _mm_storeu_si128((__m128i*)xw, x);
    __m128i hw = _mm_shufflehi_epi16(x, 0x1B);
    uint16_t hb[8];
    _mm_storeu_si128((__m128i*)hb, hw);
    check(hb[4] == xw[7] && hb[7] == xw[4], 2048);

    __m128i lw = _mm_shufflelo_epi16(x, 0x1B);
    uint16_t lb[8];
    _mm_storeu_si128((__m128i*)lb, lw);
    check(lb[0] == xw[3] && lb[3] == xw[0], 4096);

    __m128i mu = _mm_mul_epu32(_mm_set_epi32(0,0,0xFFFFFFFF,2), _mm_set_epi32(0,0,3,4));
    uint64_t muq[2];
    _mm_storeu_si128((__m128i*)muq, mu);
    check(muq[0] == 8 && muq[1] == 0, 8192);

    __m128i md = _mm_madd_epi16(_mm_set_epi16(1,2,3,4,5,6,7,8),
                                _mm_set_epi16(1,1,1,1,1,1,1,1));
    int32_t mdd[4];
    _mm_storeu_si128((__m128i*)mdd, md);
    check(mdd[0] == 15 && mdd[3] == 3, 16384);

    __m128i sad = _mm_sad_epu8(_mm_set1_epi8(10), _mm_set1_epi8(4));
    uint64_t sadq[2];
    _mm_storeu_si128((__m128i*)sadq, sad);
    check(sadq[0] == 48 && sadq[1] == 48, 32768);

    __m128i avgv = _mm_avg_epu16(_mm_set1_epi16(3), _mm_set1_epi16(4));
    uint16_t av[8];
    _mm_storeu_si128((__m128i*)av, avgv);
    check(av[0] == 4, 65536);

    __m128i mh = _mm_mulhi_epu16(_mm_set1_epi16(0x8000), _mm_set1_epi16(2));
    uint16_t mhv[8];
    _mm_storeu_si128((__m128i*)mhv, mh);
    check(mhv[0] == 1, 131072);

    __m128i ms = _mm_mulhi_epi16(_mm_set1_epi16(-0x8000), _mm_set1_epi16(2));
    int16_t msv[8];
    _mm_storeu_si128((__m128i*)msv, ms);
    check(msv[0] == -1, 262144);

    __m128i sl = _mm_slli_epi64(_mm_set1_epi64x(1), 40);
    uint64_t slq[2];
    _mm_storeu_si128((__m128i*)slq, sl);
    check(slq[0] == (1ull << 40), 524288);

    /* RORX through inline asm, if the assembler accepts it. */
    uint64_t ror = 0;
    __asm__ volatile ("rorx $1, %1, %0" : "=r"(ror) : "r"(0x8000000000000000ull));
    check(ror == 0x4000000000000000ull, 256);

#ifdef DEBUG
    printf("fails=%d\n", fails);
#endif
    return fails;
}
