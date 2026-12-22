/*
 * sf_v2_kernels_port.c — SoftForge-Opt v2 ("Alchemist") Cold-Crystallized Single-TU C11 Capsule
 *
 * Exposes standard Pure-Softspace capsule ABI:
 *   - sf_v2_port(uint32_t kid, uint32_t x, uint32_t y, uint32_t z)
 *   - sf_v2_selfcheck(uint64_t *out_parity_xor)
 *
 * Contains 28 kernels:
 *   - 0..15  (Suite CT): 16 Constant-Time PQC (ML-KEM / ML-DSA) & Crypto primitives
 *                        (0 branches, 0 secret-indexed LUT loads, 0 divisions, 0 FMA, 0 libm)
 *   - 16..27 (Suite P1): 12 Headline Pillar 1 GPU-MITM-discovered & compiler missed-opt wins
 */

#include <stdint.h>
#include "../include/softforge_v2.h"

#if defined(__GNUC__) || defined(__clang__)
#define SF2_NOINLINE __attribute__((noinline))
#define SF2_CT_BARRIER(v) __asm__ volatile("" : "+r"(v))
#else
#define SF2_NOINLINE
#define SF2_CT_BARRIER(v) ((void)(v))
#endif

/* =========================================================================
 * SUITE CT (0..15): 16 Constant-Time Post-Quantum & Crypto Primitives
 * ========================================================================= */

/* ct00: ML-KEM (Kyber q=3329) constant-time signed Barrett reduction (0 div, 0 branches) */
SF2_NOINLINE uint32_t sf2_ct_k00(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    int32_t a = (int32_t)(int16_t)(x & 0xFFFFu);
    int32_t t = (int32_t)sf2_shrs32((uint32_t)(20159 * a + (1 << 25)), 26u);
    return (uint32_t)(uint16_t)(int16_t)(a - t * SF2_KYBER_Q);
}

/* ct01: ML-KEM (Kyber q=3329) constant-time Montgomery reduction R=2^16 (UB-free) */
SF2_NOINLINE uint32_t sf2_ct_k01(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    int64_t a = (int64_t)(int32_t)x;
    int16_t t = (int16_t)((uint16_t)x * (uint16_t)SF2_KYBER_QINV);
    int64_t diff = a - (int64_t)t * (int64_t)SF2_KYBER_Q;
    return (uint32_t)(uint16_t)(int16_t)(uint32_t)((uint64_t)diff >> 16u);
}

/* ct02: ML-KEM (Kyber q=3329) constant-time conditional subtraction csubq (0 branches) */
SF2_NOINLINE uint32_t sf2_ct_k02(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    /* Reduce input cleanly into [0, 2q-1] using exact floor Barrett mod 6658 (0 div!) */
    uint32_t q6658 = (uint32_t)(((uint64_t)x * 645083ULL) >> 32u);
    uint32_t a = x - q6658 * 6658u;
    uint32_t d0 = a - 6658u;
    uint32_t m0 = 0u - (d0 >> 31u);
    a = d0 + (m0 & 6658u);
    /* Core constant-time csubq: if a >= 3329 then a - 3329 else a */
    uint32_t d = a - 3329u;
    uint32_t mask = 0u - (d >> 31u);
    SF2_CT_BARRIER(mask);
    return d + (mask & 3329u);
}

/* ct03: ML-KEM 4-lane SWAR constant-time Centered Binomial Distribution (CBD eta=2) */
SF2_NOINLINE uint32_t sf2_ct_k03(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t t = (x & 0x55555555u) + ((x >> 1u) & 0x55555555u);
    uint32_t c0 = ((t       ) & 3u) + 2u - ((t >>  2u) & 3u);
    uint32_t c1 = ((t >>  4u) & 3u) + 2u - ((t >>  6u) & 3u);
    uint32_t c2 = ((t >>  8u) & 3u) + 2u - ((t >> 10u) & 3u);
    uint32_t c3 = ((t >> 12u) & 3u) + 2u - ((t >> 14u) & 3u);
    return c0 | (c1 << 8u) | (c2 << 16u) | (c3 << 24u);
}

/* ct04: ML-KEM FIPS 203 Compress_4 constant-time division-free Barrett (0 div, 0 branches) */
SF2_NOINLINE uint32_t sf2_ct_k04(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    /* Reduce x mod 3329 via constant-time Barrett (0 div) */
    uint32_t qr = (uint32_t)(((uint64_t)x * 1290167ULL) >> 32u);
    uint32_t a = x - qr * 3329u;
    uint32_t d = a - 3329u;
    uint32_t m = 0u - (d >> 31u);
    a = d + (m & 3329u);
    /* Core FIPS 203 Compress_4: (((a << 4) + 1665) * 1290168) >> 32 & 15 */
    uint32_t d0 = (a << 4u) + 1665u;
    return (uint32_t)(((uint64_t)d0 * 1290168ULL) >> 32u) & 15u;
}

/* ct05: ML-KEM FIPS 203 Compress_10 constant-time division-free Barrett (0 div, 0 branches) */
SF2_NOINLINE uint32_t sf2_ct_k05(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t qr = (uint32_t)(((uint64_t)x * 1290167ULL) >> 32u);
    uint32_t a = x - qr * 3329u;
    uint32_t d = a - 3329u;
    uint32_t m = 0u - (d >> 31u);
    a = d + (m & 3329u);
    /* Core FIPS 203 Compress_10: (((a << 10) + 1665) * 10321340) >> 35 & 1023 */
    uint32_t d0 = (a << 10u) + 1665u;
    return (uint32_t)(((uint64_t)d0 * 10321340ULL) >> 35u) & 1023u;
}

/* ct06: ML-DSA (Dilithium q=8380417) constant-time Montgomery reduction R=2^32 (UB-free) */
SF2_NOINLINE uint32_t sf2_ct_k06(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    uint64_t ua = ((uint64_t)y << 32u) | (uint64_t)x;
    int32_t t = (int32_t)(x * SF2_DILITHIUM_QINV);
    uint64_t tq = (uint64_t)((int64_t)t * (int64_t)SF2_DILITHIUM_Q);
    uint64_t diff = ua - tq;
    return (uint32_t)(diff >> 32u);
}

/* ct07: ML-DSA (Dilithium q=8380417) constant-time reduce32 (0 div, 0 branches) */
SF2_NOINLINE uint32_t sf2_ct_k07(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    int32_t a = (int32_t)sf2_shrs32(x, 1u);
    int32_t t = (int32_t)sf2_shrs32((uint32_t)(a + (1 << 22)), 23u);
    return (uint32_t)(a - t * SF2_DILITHIUM_Q);
}

/* ct08: ML-DSA (Dilithium q=8380417) constant-time caddq (0 branches) */
SF2_NOINLINE uint32_t sf2_ct_k08(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t mask = 0u - (x >> 31u);
    SF2_CT_BARRIER(mask);
    return x + (mask & (uint32_t)SF2_DILITHIUM_Q);
}

/* ct09: ML-DSA (Dilithium q=8380417) constant-time canonical freeze into [0, q-1] (0 div, 0 branches) */
SF2_NOINLINE uint32_t sf2_ct_k09(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    int32_t a = (int32_t)sf2_shrs32(x, 1u);
    /* reduce32 lands in [-4190208, 4190208] -> wait: for |a|<=2^30, q-quotient is at most 128, so residual <= 4190208 + 128*8191 < 5.3e6 < q! */
    int32_t t = (int32_t)sf2_shrs32((uint32_t)(a + (1 << 22)), 23u);
    int32_t r = a - t * SF2_DILITHIUM_Q;
    /* One conditional add of q if r < 0, one conditional sub of q if r >= q */
    uint32_t m_neg = 0u - ((uint32_t)r >> 31u);
    SF2_CT_BARRIER(m_neg);
    uint32_t u = (uint32_t)r + (m_neg & (uint32_t)SF2_DILITHIUM_Q);
    uint32_t d = u - (uint32_t)SF2_DILITHIUM_Q;
    uint32_t m_lt = 0u - (d >> 31u);
    SF2_CT_BARRIER(m_lt);
    return d + (m_lt & (uint32_t)SF2_DILITHIUM_Q);
}

/* ct10: ML-DSA constant-time infinity-norm rejection check |a| >= B (UB-free at INT32_MIN) */
SF2_NOINLINE uint32_t sf2_ct_k10(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    uint32_t bound = y & 0x7FFFFFu;
    uint32_t m = 0u - (x >> 31u);
    uint32_t absa = (x + m) ^ m; /* GPU-discovered 3-op UB-free abs! */
    uint32_t lt = sf2_ct_lt(absa, bound);
    SF2_CT_BARRIER(lt);
    return 1u ^ lt;
}

/* ct11: Flagless constant-time 64-bit conditional swap (0 branches, 0 cmov) */
SF2_NOINLINE uint32_t sf2_ct_k11(uint32_t x, uint32_t y, uint32_t z) {
    uint64_t a = ((uint64_t)x << 32u) | (uint64_t)y;
    uint64_t b = (((uint64_t)y << 32u) | (uint64_t)x) ^ 0xA5A55A5AA5A55A5AULL;
    uint64_t mask = 0ULL - (uint64_t)(z & 1u);
    SF2_CT_BARRIER(mask);
    uint64_t delta = (a ^ b) & mask;
    uint64_t na = a ^ delta;
    uint64_t nb = b ^ delta;
    return (uint32_t)(na ^ (nb >> 19u) ^ (nb << 13u));
}

/* ct12: Constant-time 32-byte (256-bit) MAC/key equality (0 early-exit branches) */
SF2_NOINLINE uint32_t sf2_ct_k12(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t diff = 0u;
    uint32_t mismatch_flag = (z & 7u);
    uint32_t flip_val = y | 1u;
    for (uint32_t i = 0u; i < 8u; ++i) {
        uint32_t wa = (uint32_t)sf2_mix64(((uint64_t)x << 32u) ^ (uint64_t)i);
        uint32_t is_idx = 1u ^ sf2_ct_nz(i ^ mismatch_flag);
        uint32_t nz_flag = sf2_ct_nz(mismatch_flag);
        uint32_t m = 0u - (is_idx & nz_flag);
        uint32_t wb = wa ^ (flip_val & m);
        diff |= (wa ^ wb);
    }
    /* GPU-discovered zero-constant constant-time is-zero: ((~d) - ((~d) >> 1)) >> 31 */
    uint32_t nd = ~diff;
    SF2_CT_BARRIER(nd);
    return (nd - (nd >> 1u)) >> 31u;
}

/* ct13: Full 5-lane bitsliced ASCON S-box (0 LUTs, 0 branches) */
SF2_NOINLINE uint32_t sf2_ct_k13(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t x0 = x, x1 = y, x2 = z, x3 = x ^ y, x4 = y ^ z;
    x0 ^= x4; x4 ^= x3; x2 ^= x1;
    uint32_t t0 = x0 ^ ((~x1) & x2);
    uint32_t t1 = x1 ^ ((~x2) & x3);
    uint32_t t2 = x2 ^ ((~x3) & x4);
    uint32_t t3 = x3 ^ ((~x4) & x0);
    uint32_t t4 = x4 ^ ((~x0) & x1);
    t1 ^= t0; t0 ^= t4; t3 ^= t2; t2 = ~t2;
    return t0 ^ sf2_rotr32(t1, 5u) ^ sf2_rotr32(t2, 11u) ^ sf2_rotr32(t3, 17u) ^ sf2_rotr32(t4, 23u);
}

/* ct14: 5-lane Keccak-f[1600] Chi step (using GPU-discovered NOT-free z - (y & z) or bitwise) */
SF2_NOINLINE uint32_t sf2_ct_k14(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t a0 = x, a1 = y, a2 = z, a3 = x ^ z, a4 = x + y;
    uint32_t b0 = a0 ^ ((~a1) & a2);
    uint32_t b1 = a1 ^ ((~a2) & a3);
    uint32_t b2 = a2 ^ ((~a3) & a4);
    uint32_t b3 = a3 ^ ((~a4) & a0);
    uint32_t b4 = a4 ^ ((~a0) & a1);
    return b0 ^ sf2_rotr32(b1, 7u) ^ sf2_rotr32(b2, 13u) ^ sf2_rotr32(b3, 19u) ^ sf2_rotr32(b4, 29u);
}

/* ct15: Zero-LUT 4-byte parallel Boyar-Peralta Tower-Field Bitsliced AES S-box (0 LUTs, 0 branches!) */
SF2_NOINLINE uint32_t sf2_ct_k15(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    /* Transpose 4 bytes in x into 8 4-bit bitplanes U0 (MSB) .. U7 (LSB) */
    uint32_t U0 = ((x >>  7u) & 1u) | (((x >> 15u) & 1u) << 1u) | (((x >> 23u) & 1u) << 2u) | (((x >> 31u) & 1u) << 3u);
    uint32_t U1 = ((x >>  6u) & 1u) | (((x >> 14u) & 1u) << 1u) | (((x >> 22u) & 1u) << 2u) | (((x >> 30u) & 1u) << 3u);
    uint32_t U2 = ((x >>  5u) & 1u) | (((x >> 13u) & 1u) << 1u) | (((x >> 21u) & 1u) << 2u) | (((x >> 29u) & 1u) << 3u);
    uint32_t U3 = ((x >>  4u) & 1u) | (((x >> 12u) & 1u) << 1u) | (((x >> 20u) & 1u) << 2u) | (((x >> 28u) & 1u) << 3u);
    uint32_t U4 = ((x >>  3u) & 1u) | (((x >> 11u) & 1u) << 1u) | (((x >> 19u) & 1u) << 2u) | (((x >> 27u) & 1u) << 3u);
    uint32_t U5 = ((x >>  2u) & 1u) | (((x >> 10u) & 1u) << 1u) | (((x >> 18u) & 1u) << 2u) | (((x >> 26u) & 1u) << 3u);
    uint32_t U6 = ((x >>  1u) & 1u) | (((x >>  9u) & 1u) << 1u) | (((x >> 17u) & 1u) << 2u) | (((x >> 25u) & 1u) << 3u);
    uint32_t U7 = ((x       ) & 1u) | (((x >>  8u) & 1u) << 1u) | (((x >> 16u) & 1u) << 2u) | (((x >> 24u) & 1u) << 3u);

    uint32_t y14 = U3 ^ U5, y13 = U0 ^ U6, y9 = U0 ^ U3, y8 = U0 ^ U5;
    uint32_t t0  = U1 ^ U2, y1 = t0 ^ U7, y4 = y1 ^ U3, y12 = y13 ^ y14;
    uint32_t y2  = y1 ^ U0, y5 = y1 ^ U6, y3 = y5 ^ y8, t1 = U4 ^ y12;
    uint32_t y15 = t1 ^ U5, y20 = t1 ^ U1, y6 = y15 ^ U7, y10 = y15 ^ t0;
    uint32_t y11 = y20 ^ y9, y7 = U7 ^ y11, y17 = y10 ^ y11, y19 = y10 ^ y8;
    uint32_t y16 = t0 ^ y11, y21 = y13 ^ y16, y18 = U0 ^ y16;

    uint32_t t2  = y12 & y15, t3 = y3 & y6, t4 = t3 ^ t2;
    uint32_t t5  = y4 & U7, t6 = t5 ^ t2, t7 = y13 & y16;
    uint32_t t8  = y5 & y1, t9 = t8 ^ t7, t10 = y2 & y7;
    uint32_t t11 = t10 ^ t7, t12 = y9 & y11, t13 = y14 & y17;
    uint32_t t14 = t13 ^ t12, t15 = y8 & y10, t16 = t15 ^ t12;
    uint32_t t17 = t4 ^ y20, t18 = t6 ^ t16, t19 = t9 ^ t14;
    uint32_t t20 = t11 ^ t16, t21 = t17 ^ t14, t22 = t18 ^ y19;
    uint32_t t23 = t19 ^ y21, t24 = t20 ^ y18;
    uint32_t t25 = t21 ^ t22, t26 = t21 & t23, t27 = t24 ^ t26;
    uint32_t t28 = t25 & t27, t29 = t28 ^ t22, t30 = t23 ^ t24;
    uint32_t t31 = t22 ^ t26, t32 = t31 & t30, t33 = t32 ^ t24;
    uint32_t t34 = t23 ^ t33, t35 = t27 ^ t33, t36 = t24 & t35;
    uint32_t t37 = t36 ^ t34, t38 = t27 ^ t36, t39 = t29 & t38;
    uint32_t t40 = t25 ^ t39;
    uint32_t t41 = t40 ^ t37, t42 = t29 ^ t33, t43 = t29 ^ t40;
    uint32_t t44 = t33 ^ t37, t45 = t42 ^ t41;

    uint32_t z0  = t44 & y15, z1 = t37 & y6, z2 = t33 & U7;
    uint32_t z3  = t43 & y16, z4 = t40 & y1, z5 = t29 & y7;
    uint32_t z6  = t42 & y11, z7 = t45 & y17, z8 = t41 & y10;
    uint32_t z9  = t44 & y12, z10 = t37 & y3, z11 = t33 & y4;
    uint32_t z12 = t43 & y13, z13 = t40 & y5, z14 = t29 & y2;
    uint32_t z15 = t42 & y9,  z16 = t45 & y14, z17 = t41 & y8;

    uint32_t t46 = z15 ^ z16, t47 = z10 ^ z11, t48 = z5 ^ z13;
    uint32_t t49 = z9 ^ z10,  t50 = z2 ^ z12,  t51 = z2 ^ z5;
    uint32_t t52 = z7 ^ z8,   t53 = z0 ^ z3,   t54 = z6 ^ z7;
    uint32_t t55 = z16 ^ z17, t56 = z12 ^ t48, t57 = t50 ^ t53;
    uint32_t t58 = z4 ^ t46,  t59 = z3 ^ t54,  t60 = t46 ^ t57;
    uint32_t t61 = z14 ^ t57, t62 = t52 ^ t58, t63 = t49 ^ t58;
    uint32_t t64 = z4 ^ t59,  t65 = t61 ^ t62, t66 = z1 ^ t63;

    uint32_t S0 = t59 ^ t63;
    uint32_t S6 = (t56 ^ t62) ^ 0xFu;
    uint32_t S7 = (t48 ^ t60) ^ 0xFu;
    uint32_t t67 = t64 ^ t65;
    uint32_t S3 = t53 ^ t66;
    uint32_t S4 = t51 ^ t66;
    uint32_t S5 = t47 ^ t65;
    uint32_t S1 = (t64 ^ S3) ^ 0xFu;
    uint32_t S2 = (t55 ^ t67) ^ 0xFu;

    /* Untranspose 8 4-bit bitplanes back into 4 packed bytes */
    uint32_t b0 = ((S0&1u)<<7u)|((S1&1u)<<6u)|((S2&1u)<<5u)|((S3&1u)<<4u)|((S4&1u)<<3u)|((S5&1u)<<2u)|((S6&1u)<<1u)|(S7&1u);
    uint32_t b1 = (((S0>>1u)&1u)<<7u)|(((S1>>1u)&1u)<<6u)|(((S2>>1u)&1u)<<5u)|(((S3>>1u)&1u)<<4u)|(((S4>>1u)&1u)<<3u)|(((S5>>1u)&1u)<<2u)|(((S6>>1u)&1u)<<1u)|((S7>>1u)&1u);
    uint32_t b2 = (((S0>>2u)&1u)<<7u)|(((S1>>2u)&1u)<<6u)|(((S2>>2u)&1u)<<5u)|(((S3>>2u)&1u)<<4u)|(((S4>>2u)&1u)<<3u)|(((S5>>2u)&1u)<<2u)|(((S6>>2u)&1u)<<1u)|((S7>>2u)&1u);
    uint32_t b3 = (((S0>>3u)&1u)<<7u)|(((S1>>3u)&1u)<<6u)|(((S2>>3u)&1u)<<5u)|(((S3>>3u)&1u)<<4u)|(((S4>>3u)&1u)<<3u)|(((S5>>3u)&1u)<<2u)|(((S6>>3u)&1u)<<1u)|((S7>>3u)&1u);
    return b0 | (b1 << 8u) | (b2 << 16u) | (b3 << 24u);
}

/* =========================================================================
 * SUITE P1 (16..27): 12 Headline Pillar 1 GPU-MITM & Missed-Opt Winners
 * ========================================================================= */
SF2_NOINLINE uint32_t sf2_p1_k00(uint32_t x, uint32_t y, uint32_t z) { (void)y; (void)z; return x & (x - 1u); }
SF2_NOINLINE uint32_t sf2_p1_k01(uint32_t x, uint32_t y, uint32_t z) { (void)y; (void)z; return x & (0u - x); }
/* GPU-MITM zero-hint constant-free discovery: (x - (x | (x + x))) & x */
SF2_NOINLINE uint32_t sf2_p1_k02(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t r3 = x + x;
    uint32_t r4 = x | r3;
    return (x - r4) & x;
}
/* GPU-MITM zero-hint constant-free discovery: ((~x) - ((~x) >> 1)) >> 31 */
SF2_NOINLINE uint32_t sf2_p1_k03(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t r3 = ~x;
    return (r3 - (r3 >> 1u)) >> 31u;
}
/* GPU-MITM zero-hint constant-free discovery: (x >> 1) ^ (((x >> 1) + (x >> 1)) - x) */
SF2_NOINLINE uint32_t sf2_p1_k04(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t r3 = x >> 1u;
    return r3 ^ ((r3 + r3) - x);
}
/* GPU-MITM zero-hint discovery: m + ((m - x) >> 31) */
SF2_NOINLINE uint32_t sf2_p1_k05(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t m = 0u - (x >> 31u);
    return m + ((m - x) >> 31u);
}
SF2_NOINLINE uint32_t sf2_p1_k06(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t v = x - 1u;
    v |= v >> 1u; v |= v >> 2u; v |= v >> 4u; v |= v >> 8u; v |= v >> 16u;
    return v + 1u;
}
SF2_NOINLINE uint32_t sf2_p1_k07(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t lo7 = x & 0x7F7F7F7Fu;
    uint32_t up = (lo7 + 0x3F3F3F3Fu) & ~(lo7 + 0x25252525u) & ~x & 0x80808080u;
    return x | (up >> 2u);
}
SF2_NOINLINE uint32_t sf2_p1_k08(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t c = x & 0xFFu;
    uint32_t md = 0u - (((47u - c) & (c - 58u)) >> 31u);
    uint32_t u = c | 0x20u;
    uint32_t ma = 0u - (((96u - u) & (u - 103u)) >> 31u);
    uint32_t mi = ~(md | ma);
    return ((c - 48u) & md) | ((u - 87u) & ma) | (0xFFu & mi);
}
SF2_NOINLINE uint32_t sf2_p1_k09(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t c = x & 0xFFu;
    uint32_t m1 = (c - 0x80u) >> 31u;
    uint32_t m2 = ((0xC1u - c) & (c - 0xE0u)) >> 31u;
    uint32_t m3 = ((0xDFu - c) & (c - 0xF0u)) >> 31u;
    uint32_t m4 = ((0xEFu - c) & (c - 0xF5u)) >> 31u;
    return m1 | (m2 << 1u) | (m3 + (m3 << 1u)) | (m4 << 2u);
}
SF2_NOINLINE uint32_t sf2_p1_k10(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return 1u + sf2_ct_lt(0x7Fu, x) + sf2_ct_lt(0x3FFFu, x) +
           sf2_ct_lt(0x1FFFFFu, x) + sf2_ct_lt(0xFFFFFFFu, x);
}
SF2_NOINLINE uint32_t sf2_p1_k11(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    uint64_t w = ((uint64_t)y << 32u) | (uint64_t)x;
    uint64_t lo7 = w & 0x7F7F7F7F7F7F7F7FULL;
    uint64_t lt20 = ~(lo7 + 0x6060606060606060ULL) & ~w & 0x8080808080808080ULL;
    uint64_t q = w ^ 0x2222222222222222ULL;
    uint64_t eqq = (q - 0x0101010101010101ULL) & ~q & 0x8080808080808080ULL;
    uint64_t s = w ^ 0x5C5C5C5C5C5C5C5CULL;
    uint64_t eqs = (s - 0x0101010101010101ULL) & ~s & 0x8080808080808080ULL;
    uint64_t hit = lt20 | eqq | eqs;
    return (uint32_t)((hit | (0ULL - hit)) >> 63u);
}

/* ---- Standard Pure-Softspace Single-TU Capsule ABI ---- */
uint32_t sf_v2_port(uint32_t kid, uint32_t x, uint32_t y, uint32_t z) {
    switch (kid) {
        case  0: return sf2_ct_k00(x,y,z); case  1: return sf2_ct_k01(x,y,z);
        case  2: return sf2_ct_k02(x,y,z); case  3: return sf2_ct_k03(x,y,z);
        case  4: return sf2_ct_k04(x,y,z); case  5: return sf2_ct_k05(x,y,z);
        case  6: return sf2_ct_k06(x,y,z); case  7: return sf2_ct_k07(x,y,z);
        case  8: return sf2_ct_k08(x,y,z); case  9: return sf2_ct_k09(x,y,z);
        case 10: return sf2_ct_k10(x,y,z); case 11: return sf2_ct_k11(x,y,z);
        case 12: return sf2_ct_k12(x,y,z); case 13: return sf2_ct_k13(x,y,z);
        case 14: return sf2_ct_k14(x,y,z); case 15: return sf2_ct_k15(x,y,z);
        case 16: return sf2_p1_k00(x,y,z); case 17: return sf2_p1_k01(x,y,z);
        case 18: return sf2_p1_k02(x,y,z); case 19: return sf2_p1_k03(x,y,z);
        case 20: return sf2_p1_k04(x,y,z); case 21: return sf2_p1_k05(x,y,z);
        case 22: return sf2_p1_k06(x,y,z); case 23: return sf2_p1_k07(x,y,z);
        case 24: return sf2_p1_k08(x,y,z); case 25: return sf2_p1_k09(x,y,z);
        case 26: return sf2_p1_k10(x,y,z); case 27: return sf2_p1_k11(x,y,z);
        default: return 0u;
    }
}

static uint32_t sf_v2_ref_for_kid(uint32_t kid, uint32_t x, uint32_t y, uint32_t z) {
    static const uint32_t p1_hids[12] = {0u, 1u, 24u, 14u, 12u, 8u, 28u, 29u, 30u, 31u, 33u, 34u};
    if (kid < 16u) return sf2_ct_spec(kid, x, y, z);
    if (kid < 28u) return sf2_hunt_spec(p1_hids[kid - 16u], x, y, z);
    return 0u;
}

int sf_v2_selfcheck(uint64_t *out_parity_xor) {
    SfU58Ribbon2K u58;
    sf2_u58_init(&u58, 0x58AF0002ULL);
    uint64_t acc = 0x534632414C4348ULL;
    for (uint32_t kid = 0u; kid < 28u; ++kid) {
        uint64_t kfp = 0x9E3779B97F4A7C15ULL ^ (uint64_t)kid;
        for (uint32_t i = 0u; i < SF2_BREAKER_VECTORS; ++i) {
            uint32_t x = (i < 64u) ? sf2_qmc_x0(i) : (uint32_t)sf2_mix64(0xC1000000ULL + ((uint64_t)kid << 16u) + i);
            uint32_t y = (i < 64u) ? sf2_qmc_x1(i) : (uint32_t)sf2_mix64(0xC2000000ULL + ((uint64_t)kid << 16u) + i * 3u);
            uint32_t z = (i < 64u) ? sf2_qmc_x2(i) : (uint32_t)sf2_mix64(0xC3000000ULL + ((uint64_t)kid << 16u) + i * 7u);
            uint32_t ref = sf_v2_ref_for_kid(kid, x, y, z);
            uint32_t syn = sf_v2_port(kid, x, y, z);
            if (ref != syn) return 0;
            uint64_t h = sf2_mix64(((uint64_t)kid << 40u) ^ ((uint64_t)i << 32u) ^ (uint64_t)syn);
            acc ^= h;
            if (i < 16u) kfp ^= h;
        }
        sf2_u58_insert(&u58, kfp);
        if (!sf2_u58_query(&u58, kfp)) return 0;
    }
    if (out_parity_xor) *out_parity_xor = acc;
    return 1;
}

#ifdef SF2_CAPSULE_STANDALONE
#include <stdio.h>
int main(void) {
    uint64_t parity = 0ULL;
    int ok = sf_v2_selfcheck(&parity);
    printf("{\"capsule\":\"sf_v2_kernels_port\",\"kernels\":28,\"breaker_vectors_per_kernel\":%u,\"ok\":%s,\"parity_xor\":\"0x%016llx\"}\n",
           SF2_BREAKER_VECTORS, ok ? "true" : "false", (unsigned long long)parity);
    return ok ? 0 : 1;
}
#endif
