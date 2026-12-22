/*
 * sf_kernels_port.c — Cold-Crystallized Single-TU Branchless C11 Capsule
 *
 * Exposes standard Pure-Softspace capsule ABI:
 *   - sf_opt_port(uint32_t kid, uint32_t x, uint32_t y, uint32_t z)
 *   - sf_opt_selfcheck(uint64_t *out_parity_xor)
 *
 * All 36 kernels are strictly UB-free C11, zero libm, zero hot heap,
 * zero conditional branches, zero LUT loads, and universally proved
 * equivalent in Lean 4.37.1 (lean/SoftForgeBranchlessProofs.lean).
 */

#include <stdint.h>
#include "../include/softforge_opt.h"

#if defined(__GNUC__) || defined(__clang__)
#define SF_NOINLINE __attribute__((noinline))
#else
#define SF_NOINLINE
#endif

static inline uint32_t sf_ct_lt(uint32_t a, uint32_t b) {
    return (a ^ ((a ^ b) | ((a - b) ^ b))) >> 31u;
}

static inline uint32_t sf_ct_lts(uint32_t a, uint32_t b) {
    return sf_ct_lt(a ^ 0x80000000u, b ^ 0x80000000u);
}

static inline uint32_t sf_ct_sel(uint32_t cond01, uint32_t a, uint32_t b) {
    uint32_t m = 0u - cond01;
    return (a & m) | (b & ~m);
}

/* ---- Suite A: 16 Hacker's Delight Branchless Kernels ---- */
SF_NOINLINE uint32_t sf_synth_k00(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t m = 0u - (x >> 31u);
    return (x ^ m) - m;
}

SF_NOINLINE uint32_t sf_synth_k01(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t c0 = sf_ct_lt(y, z);
    uint32_t lo = sf_ct_sel(c0, y, z);
    uint32_t hi = sf_ct_sel(c0, z, y);
    uint32_t t0 = sf_ct_sel(sf_ct_lt(x, lo), lo, x);
    return sf_ct_sel(sf_ct_lt(hi, t0), hi, t0);
}

SF_NOINLINE uint32_t sf_synth_k02(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t c0 = sf_ct_lts(y, z);
    uint32_t lo = sf_ct_sel(c0, y, z);
    uint32_t hi = sf_ct_sel(c0, z, y);
    uint32_t t0 = sf_ct_sel(sf_ct_lts(x, lo), lo, x);
    return sf_ct_sel(sf_ct_lts(hi, t0), hi, t0);
}

SF_NOINLINE uint32_t sf_synth_k03(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return (0u - (x >> 31u)) | ((0u - x) >> 31u);
}

SF_NOINLINE uint32_t sf_synth_k04(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    return (x & y) + ((x ^ y) >> 1u);
}

SF_NOINLINE uint32_t sf_synth_k05(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    return (x | y) - ((x ^ y) >> 1u);
}

SF_NOINLINE uint32_t sf_synth_k06(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    uint32_t s = x + y;
    uint32_t m = 0u - sf_ct_lt(s, x);
    return s | m;
}

SF_NOINLINE uint32_t sf_synth_k07(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    uint32_t d = x - y;
    uint32_t m = 0u - (1u ^ sf_ct_lt(x, y));
    return d & m;
}

SF_NOINLINE uint32_t sf_synth_k08(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    uint32_t res = x + y;
    uint32_t sat = (x >> 31u) + 0x7FFFFFFFu;
    uint32_t ov = ((x ^ res) & (y ^ res)) >> 31u;
    return sf_ct_sel(ov, sat, res);
}

SF_NOINLINE uint32_t sf_synth_k09(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    uint32_t res = x - y;
    uint32_t sat = (x >> 31u) + 0x7FFFFFFFu;
    uint32_t ov = ((x ^ y) & (x ^ res)) >> 31u;
    return sf_ct_sel(ov, sat, res);
}

SF_NOINLINE uint32_t sf_synth_k10(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t nz = (x | (0u - x)) >> 31u;
    uint32_t t = x & (x - 1u);
    uint32_t ez = 1u ^ ((t | (0u - t)) >> 31u);
    return nz & ez;
}

SF_NOINLINE uint32_t sf_synth_k11(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t v = x - 1u;
    v |= v >> 1u;
    v |= v >> 2u;
    v |= v >> 4u;
    v |= v >> 8u;
    v |= v >> 16u;
    return v + 1u;
}

SF_NOINLINE uint32_t sf_synth_k12(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return x & (x - 1u);
}

SF_NOINLINE uint32_t sf_synth_k13(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return x & (0u - x);
}

SF_NOINLINE uint32_t sf_synth_k14(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t m = (x - 0x01010101u) & ~x & 0x80808080u;
    return (m | (0u - m)) >> 31u;
}

SF_NOINLINE uint32_t sf_synth_k15(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t lo7 = x & 0x7F7F7F7Fu;
    uint32_t is_up = (lo7 + 0x3F3F3F3Fu) & ~(lo7 + 0x25252525u) & ~x & 0x80808080u;
    return x | (is_up >> 2u);
}

/* ---- Suite B: 12 InstCombine / Branch-Elimination / Constant-Time Kernels ---- */
SF_NOINLINE uint32_t sf_synth_k16(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t c = x & 0xFFu;
    uint32_t md = 0u - (((47u - c) & (c - 58u)) >> 31u);
    uint32_t u = c | 0x20u;
    uint32_t ma = 0u - (((96u - u) & (u - 103u)) >> 31u);
    uint32_t mi = ~(md | ma);
    return ((c - 48u) & md) | ((u - 87u) & ma) | (0xFFu & mi);
}

SF_NOINLINE uint32_t sf_synth_k17(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t c = x & 0xFFu;
    uint32_t m1 = (c - 0x80u) >> 31u;
    uint32_t m2 = ((0xC1u - c) & (c - 0xE0u)) >> 31u;
    uint32_t m3 = ((0xDFu - c) & (c - 0xF0u)) >> 31u;
    uint32_t m4 = ((0xEFu - c) & (c - 0xF5u)) >> 31u;
    return m1 | (m2 << 1u) | (m3 + (m3 << 1u)) | (m4 << 2u);
}

static inline uint32_t sf_b64_one(uint32_t v) {
    v &= 0x3Fu;
    uint32_t c = v + 65u;
    c += (0u - ((25u - v) >> 31u)) & 6u;
    c -= (0u - ((51u - v) >> 31u)) & 75u;
    c -= (0u - ((61u - v) >> 31u)) & 15u;
    c += (0u - ((62u - v) >> 31u)) & 3u;
    return c;
}

SF_NOINLINE uint32_t sf_synth_k18(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return sf_b64_one(x);
}

SF_NOINLINE uint32_t sf_synth_k19(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t v = x & 0x0F0F0F0Fu;
    uint32_t t = ((v & 0x00FF00FFu) * 10u) + ((v >> 8u) & 0x00FF00FFu);
    return ((t & 0x0000FFFFu) * 100u) + (t >> 16u);
}

SF_NOINLINE uint32_t sf_synth_k20(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t q = sf_mulhi_u32(x, 0xAAAAAAABu) >> 1u;
    return x - (q + (q << 1u));
}

SF_NOINLINE uint32_t sf_synth_k21(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t q = sf_mulhi_u32(x, 0xCCCCCCCDu) >> 2u;
    return x - (q + (q << 2u));
}

SF_NOINLINE uint32_t sf_synth_k22(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return sf_mulhi_u32(x, 0xCCCCCCCDu) >> 3u;
}

SF_NOINLINE uint32_t sf_synth_k23(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t c0 = sf_ct_lt(x, y);
    uint32_t lo = sf_ct_sel(c0, x, y);
    uint32_t hi = sf_ct_sel(c0, y, x);
    uint32_t m1 = sf_ct_sel(sf_ct_lt(hi, z), hi, z);
    return sf_ct_sel(sf_ct_lt(lo, m1), m1, lo);
}

SF_NOINLINE uint32_t sf_synth_k24(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t nz = (z | (0u - z)) >> 31u;
    return sf_ct_sel(nz, x, y);
}

SF_NOINLINE uint32_t sf_synth_k25(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    uint32_t d = x ^ y;
    return 1u ^ ((d | (0u - d)) >> 31u);
}

SF_NOINLINE uint32_t sf_synth_k26(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    return sf_ct_lt(x, y);
}

SF_NOINLINE uint32_t sf_synth_k27(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return (x << 1u) ^ (0u - (x >> 31u));
}

/* ---- Suite C: 5 Real-World Drop-In Hot Micro-Kernels ---- */
SF_NOINLINE uint32_t sf_synth_k28(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    /* 4-lane SWAR constant-time Base64 encoder: 0 branches, 0 LUT loads, 0 cross-byte carry */
    uint32_t v = ((x >> 18u) & 0x3Fu)
               | (((x >> 12u) & 0x3Fu) << 8u)
               | (((x >>  6u) & 0x3Fu) << 16u)
               | ((x & 0x3Fu) << 24u);
    uint32_t m25 = ((v + 0x66666666u) & 0x80808080u) >> 7u;
    uint32_t m51 = ((v + 0x4C4C4C4Cu) & 0x80808080u) >> 7u;
    uint32_t m61 = ((v + 0x42424242u) & 0x80808080u) >> 7u;
    uint32_t m62 = ((v + 0x41414141u) & 0x80808080u) >> 7u;
    return (v + 0x41414141u) + (m25 * 6u) - (m51 * 75u) - (m61 * 15u) + (m62 * 3u);
}

SF_NOINLINE uint32_t sf_synth_k29(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t h = x & 0x80808080u;
    return 1u ^ ((h | (0u - h)) >> 31u);
}

SF_NOINLINE uint32_t sf_synth_k30(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return 1u + sf_ct_lt(0x7Fu, x) + sf_ct_lt(0x3FFFu, x) +
           sf_ct_lt(0x1FFFFFu, x) + sf_ct_lt(0xFFFFFFFu, x);
}

SF_NOINLINE uint32_t sf_synth_k31(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t a = x & 0xFFFFu;
    uint32_t b = y & 0xFFFFu;
    uint32_t t = z & 0xFFu;
    uint32_t diff = b - a;
    uint32_t prod = diff * t;
    uint32_t res = a + sf_shrs32(prod, 8u);
    uint32_t c0 = sf_ct_sel(sf_ct_lts(res, 0u), 0u, res);
    return sf_ct_sel(sf_ct_lts(65535u, c0), 65535u, c0);
}

SF_NOINLINE uint32_t sf_synth_k32(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    uint64_t w = ((uint64_t)y << 32u) | (uint64_t)x;
    uint64_t lo7 = w & 0x7F7F7F7F7F7F7F7FULL;
    uint64_t lt20 = ~(lo7 + 0x6060606060606060ULL) & ~w & 0x8080808080808080ULL;
    uint64_t q = w ^ 0x2222222222222222ULL;
    uint64_t eq_q = (q - 0x0101010101010101ULL) & ~q & 0x8080808080808080ULL;
    uint64_t s = w ^ 0x5C5C5C5C5C5C5C5CULL;
    uint64_t eq_s = (s - 0x0101010101010101ULL) & ~s & 0x8080808080808080ULL;
    uint64_t hit = lt20 | eq_q | eq_s;
    return (uint32_t)((hit | (0ULL - hit)) >> 63u);
}

/* ---- Control Suite: 3 Mandatory Honest Hardware-Optimal Tie Controls ---- */
SF_NOINLINE uint32_t sf_synth_k33(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return (uint32_t)__builtin_popcount(x);
}

SF_NOINLINE uint32_t sf_synth_k34(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return __builtin_bswap32(x);
}

SF_NOINLINE uint32_t sf_synth_k35(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return sf_rotr32(x, 7u);
}

uint32_t sf_opt_port(uint32_t kid, uint32_t x, uint32_t y, uint32_t z) {
    switch (kid) {
        case  0: return sf_synth_k00(x, y, z);
        case  1: return sf_synth_k01(x, y, z);
        case  2: return sf_synth_k02(x, y, z);
        case  3: return sf_synth_k03(x, y, z);
        case  4: return sf_synth_k04(x, y, z);
        case  5: return sf_synth_k05(x, y, z);
        case  6: return sf_synth_k06(x, y, z);
        case  7: return sf_synth_k07(x, y, z);
        case  8: return sf_synth_k08(x, y, z);
        case  9: return sf_synth_k09(x, y, z);
        case 10: return sf_synth_k10(x, y, z);
        case 11: return sf_synth_k11(x, y, z);
        case 12: return sf_synth_k12(x, y, z);
        case 13: return sf_synth_k13(x, y, z);
        case 14: return sf_synth_k14(x, y, z);
        case 15: return sf_synth_k15(x, y, z);
        case 16: return sf_synth_k16(x, y, z);
        case 17: return sf_synth_k17(x, y, z);
        case 18: return sf_synth_k18(x, y, z);
        case 19: return sf_synth_k19(x, y, z);
        case 20: return sf_synth_k20(x, y, z);
        case 21: return sf_synth_k21(x, y, z);
        case 22: return sf_synth_k22(x, y, z);
        case 23: return sf_synth_k23(x, y, z);
        case 24: return sf_synth_k24(x, y, z);
        case 25: return sf_synth_k25(x, y, z);
        case 26: return sf_synth_k26(x, y, z);
        case 27: return sf_synth_k27(x, y, z);
        case 28: return sf_synth_k28(x, y, z);
        case 29: return sf_synth_k29(x, y, z);
        case 30: return sf_synth_k30(x, y, z);
        case 31: return sf_synth_k31(x, y, z);
        case 32: return sf_synth_k32(x, y, z);
        case 33: return sf_synth_k33(x, y, z);
        case 34: return sf_synth_k34(x, y, z);
        case 35: return sf_synth_k35(x, y, z);
        default: return 0u;
    }
}

int sf_opt_selfcheck(uint64_t *out_parity_xor) {
    /* Merlin Funnel: U58 Ribbon behavioral dedupe + 4,096-vector Breaker verification */
    SfU58Ribbon2K merlin_u58;
    sf_u58_ribbon_init(&merlin_u58, 0x58C0DE01u);
    uint64_t acc = 0x534F4654464F5247ULL;
    for (uint32_t kid = 0u; kid < SF_NUM_KERNELS; ++kid) {
        uint64_t k_fp = 0x13579BDF2468ACE0ULL ^ kid;
        for (uint32_t i = 0u; i < SF_BREAKER_VECTORS; ++i) {
            uint32_t x = (i < 64u) ? sf_qmc_edge_x0(i) : (uint32_t)sf_mix64(0xB1000000ULL + ((uint64_t)kid << 16u) + i);
            uint32_t y = (i < 64u) ? sf_qmc_edge_x1(i) : (uint32_t)sf_mix64(0xB2000000ULL + ((uint64_t)kid << 16u) + i * 3u);
            uint32_t z = (i < 64u) ? sf_qmc_edge_x2(i) : (uint32_t)sf_mix64(0xB3000000ULL + ((uint64_t)kid << 16u) + i * 7u);
            uint32_t ref = sf_spec_eval32(kid, x, y, z);
            uint32_t syn = sf_opt_port(kid, x, y, z);
            if (ref != syn) return 0;
            uint64_t h = sf_mix64(((uint64_t)kid << 40u) ^ ((uint64_t)i << 32u) ^ (uint64_t)syn);
            acc ^= h;
            if (i < 16u) k_fp ^= h;
        }
        sf_u58_ribbon_insert(&merlin_u58, k_fp);
        if (!sf_u58_ribbon_query(&merlin_u58, k_fp)) return 0;
    }
    if (out_parity_xor) *out_parity_xor = acc;
    return 1;
}

#ifdef SF_CAPSULE_STANDALONE
#include <stdio.h>
int main(void) {
    uint64_t parity = 0ULL;
    int ok = sf_opt_selfcheck(&parity);
    printf("{\"capsule\":\"sf_kernels_port\",\"kernels\":%u,\"breaker_vectors_per_kernel\":%u,\"ok\":%s,\"parity_xor\":\"0x%016llx\"}\n",
           SF_NUM_KERNELS, SF_BREAKER_VECTORS, ok ? "true" : "false", (unsigned long long)parity);
    return ok ? 0 : 1;
}
#endif
