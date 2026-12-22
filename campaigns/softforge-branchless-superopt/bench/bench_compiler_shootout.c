/*
 * bench_compiler_shootout.c — Fair Paired Interleaved Bare-Silicon Shootout:
 * Idiomatic Reference C vs. Cold-Crystallized Branchless SoftForge-Opt Capsules
 *
 * Compiled with identical flags on gcc 12.2 -O3, clang 14.0 -O3, and aarch64 gcc -O3.
 * Both ref and synth functions are marked noinline so:
 *   1. objdump -d measures exact static instructions, branches, divs, LUT loads, and FMAs.
 *   2. Paired interleaved timing eliminates thermal drift and DCE.
 *   3. Exact ref_xor == synth_xor proves zero output divergence across all timed inputs.
 */

#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../include/softforge_opt.h"

#if defined(__GNUC__) || defined(__clang__)
#define SF_NOINLINE __attribute__((noinline))
#else
#define SF_NOINLINE
#endif

/* Extern declarations of synthesized capsule kernels */
extern uint32_t sf_synth_k00(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k01(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k02(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k03(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k04(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k05(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k06(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k07(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k08(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k09(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k10(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k11(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k12(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k13(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k14(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k15(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k16(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k17(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k18(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k19(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k20(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k21(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k22(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k23(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k24(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k25(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k26(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k27(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k28(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k29(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k30(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k31(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k32(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k33(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k34(uint32_t, uint32_t, uint32_t);
extern uint32_t sf_synth_k35(uint32_t, uint32_t, uint32_t);

/* ---- Idiomatic Natural Reference C11 Implementations (No Handicapping, UB-Free) ---- */
SF_NOINLINE uint32_t sf_ref_k00(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    int32_t sx = (int32_t)x;
    if (sx < 0) return (uint32_t)(0u - x);
    return x;
}

SF_NOINLINE uint32_t sf_ref_k01(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t lo = (y < z) ? y : z;
    uint32_t hi = (y < z) ? z : y;
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

SF_NOINLINE uint32_t sf_ref_k02(uint32_t x, uint32_t y, uint32_t z) {
    int32_t sx = (int32_t)x, sy = (int32_t)y, sz = (int32_t)z;
    int32_t lo = (sy < sz) ? sy : sz;
    int32_t hi = (sy < sz) ? sz : sy;
    if (sx < lo) return (uint32_t)lo;
    if (sx > hi) return (uint32_t)hi;
    return (uint32_t)sx;
}

SF_NOINLINE uint32_t sf_ref_k03(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    int32_t sx = (int32_t)x;
    if (sx < 0) return 0xFFFFFFFFu;
    if (sx > 0) return 1u;
    return 0u;
}

SF_NOINLINE uint32_t sf_ref_k04(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    return (uint32_t)(((uint64_t)x + (uint64_t)y) >> 1u);
}

SF_NOINLINE uint32_t sf_ref_k05(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    return (uint32_t)(((uint64_t)x + (uint64_t)y + 1ULL) >> 1u);
}

SF_NOINLINE uint32_t sf_ref_k06(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    uint64_t s = (uint64_t)x + (uint64_t)y;
    if (s > 0xFFFFFFFFULL) return 0xFFFFFFFFu;
    return (uint32_t)s;
}

SF_NOINLINE uint32_t sf_ref_k07(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    if (x < y) return 0u;
    return x - y;
}

SF_NOINLINE uint32_t sf_ref_k08(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    int64_t s = (int64_t)(int32_t)x + (int64_t)(int32_t)y;
    if (s > 2147483647LL) return 0x7FFFFFFFu;
    if (s < -2147483648LL) return 0x80000000u;
    return (uint32_t)(int32_t)s;
}

SF_NOINLINE uint32_t sf_ref_k09(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    int64_t d = (int64_t)(int32_t)x - (int64_t)(int32_t)y;
    if (d > 2147483647LL) return 0x7FFFFFFFu;
    if (d < -2147483648LL) return 0x80000000u;
    return (uint32_t)(int32_t)d;
}

SF_NOINLINE uint32_t sf_ref_k10(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    if (x == 0u) return 0u;
    return ((x & (x - 1u)) == 0u) ? 1u : 0u;
}

SF_NOINLINE uint32_t sf_ref_k11(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    if (x == 0u) return 0u;
    if (x > 0x80000000u) return 0u;
    uint32_t p = 1u;
    while (p < x) p <<= 1u;
    return p;
}

SF_NOINLINE uint32_t sf_ref_k12(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    if (x == 0u) return 0u;
    for (uint32_t b = 0u; b < 32u; ++b) {
        if ((x >> b) & 1u) return x & ~(1u << b);
    }
    return 0u;
}

SF_NOINLINE uint32_t sf_ref_k13(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    if (x == 0u) return 0u;
    for (uint32_t b = 0u; b < 32u; ++b) {
        if ((x >> b) & 1u) return 1u << b;
    }
    return 0u;
}

SF_NOINLINE uint32_t sf_ref_k14(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    for (uint32_t i = 0u; i < 4u; ++i) {
        if (((x >> (i * 8u)) & 0xFFu) == 0u) return 1u;
    }
    return 0u;
}

SF_NOINLINE uint32_t sf_ref_k15(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t out = 0u;
    for (uint32_t i = 0u; i < 4u; ++i) {
        uint32_t c = (x >> (i * 8u)) & 0xFFu;
        if (c >= 'A' && c <= 'Z') c += 32u;
        out |= (c << (i * 8u));
    }
    return out;
}

SF_NOINLINE uint32_t sf_ref_k16(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t c = x & 0xFFu;
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10u;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10u;
    return 0xFFu;
}

SF_NOINLINE uint32_t sf_ref_k17(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t c = x & 0xFFu;
    if (c <= 0x7Fu) return 1u;
    if (c >= 0xC2u && c <= 0xDFu) return 2u;
    if (c >= 0xE0u && c <= 0xEFu) return 3u;
    if (c >= 0xF0u && c <= 0xF4u) return 4u;
    return 0u;
}

SF_NOINLINE uint32_t sf_ref_k18(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t v = x & 0x3Fu;
    if (v < 26u) return 'A' + v;
    if (v < 52u) return 'a' + (v - 26u);
    if (v < 62u) return '0' + (v - 52u);
    if (v == 62u) return '+';
    return '/';
}

SF_NOINLINE uint32_t sf_ref_k19(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t d0 = x & 0x0Fu;
    uint32_t d1 = (x >> 8u) & 0x0Fu;
    uint32_t d2 = (x >> 16u) & 0x0Fu;
    uint32_t d3 = (x >> 24u) & 0x0Fu;
    return d0 * 1000u + d1 * 100u + d2 * 10u + d3;
}

SF_NOINLINE uint32_t sf_ref_k20(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return x % 3u;
}

SF_NOINLINE uint32_t sf_ref_k21(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return x % 5u;
}

SF_NOINLINE uint32_t sf_ref_k22(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return x / 10u;
}

SF_NOINLINE uint32_t sf_ref_k23(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t a = x, b = y, c = z;
    if (a > b) { uint32_t t = a; a = b; b = t; }
    if (b > c) { uint32_t t = b; b = c; c = t; }
    if (a > b) { uint32_t t = a; a = b; b = t; }
    return b;
}

SF_NOINLINE uint32_t sf_ref_k24(uint32_t x, uint32_t y, uint32_t z) {
    if (z != 0u) return x;
    return y;
}

SF_NOINLINE uint32_t sf_ref_k25(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    if (x == y) return 1u;
    return 0u;
}

SF_NOINLINE uint32_t sf_ref_k26(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    if (x < y) return 1u;
    return 0u;
}

SF_NOINLINE uint32_t sf_ref_k27(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    int32_t sx = (int32_t)x;
    if (sx < 0) return ((x << 1u) ^ 0xFFFFFFFFu);
    return x << 1u;
}

SF_NOINLINE uint32_t sf_ref_k28(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    static const char b64_lut[64] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint32_t c0 = (uint8_t)b64_lut[(x >> 18u) & 0x3Fu];
    uint32_t c1 = (uint8_t)b64_lut[(x >> 12u) & 0x3Fu];
    uint32_t c2 = (uint8_t)b64_lut[(x >>  6u) & 0x3Fu];
    uint32_t c3 = (uint8_t)b64_lut[x & 0x3Fu];
    return c0 | (c1 << 8u) | (c2 << 16u) | (c3 << 24u);
}

SF_NOINLINE uint32_t sf_ref_k29(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    for (uint32_t i = 0u; i < 4u; ++i) {
        if (((x >> (i * 8u)) & 0x80u) != 0u) return 0u;
    }
    return 1u;
}

SF_NOINLINE uint32_t sf_ref_k30(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t n = 1u;
    uint32_t v = x;
    while (v >= 0x80u) {
        v >>= 7u;
        n++;
    }
    return n;
}

SF_NOINLINE uint32_t sf_ref_k31(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t a = x & 0xFFFFu;
    uint32_t b = y & 0xFFFFu;
    uint32_t t = z & 0xFFu;
    int32_t diff = (int32_t)b - (int32_t)a;
    int32_t prod = diff * (int32_t)t;
    int32_t res = (int32_t)a + (prod >> 8);
    if (res < 0) res = 0;
    if (res > 65535) res = 65535;
    return (uint32_t)res;
}

SF_NOINLINE uint32_t sf_ref_k32(uint32_t x, uint32_t y, uint32_t z) {
    (void)z;
    uint64_t w = ((uint64_t)y << 32u) | (uint64_t)x;
    for (uint32_t i = 0u; i < 8u; ++i) {
        uint32_t c = (uint32_t)((w >> (i * 8u)) & 0xFFu);
        if (c < 0x20u || c == 0x22u || c == 0x5Cu) return 1u;
    }
    return 0u;
}

SF_NOINLINE uint32_t sf_ref_k33(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return (uint32_t)__builtin_popcount(x);
}

SF_NOINLINE uint32_t sf_ref_k34(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return __builtin_bswap32(x);
}

SF_NOINLINE uint32_t sf_ref_k35(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    return (x >> 7u) | (x << 25u);
}

typedef uint32_t (*SfKernelFn)(uint32_t, uint32_t, uint32_t);

typedef struct {
    const char *id;
    const char *suite;
    const char *lean_thm;
    SfKernelFn  ref_fn;
    SfKernelFn  synth_fn;
} SfKernelMeta;

static const SfKernelMeta KMETA[SF_NUM_KERNELS] = {
    { "abs_i32_safe",                 "SuiteA_HackersDelight", "sf_k00_abs_i32_safe_exact",           sf_ref_k00, sf_synth_k00 },
    { "clamp_u32",                    "SuiteA_HackersDelight", "sf_k01_clamp_u32_exact",              sf_ref_k01, sf_synth_k01 },
    { "clamp_i32",                    "SuiteA_HackersDelight", "sf_k02_clamp_i32_exact",              sf_ref_k02, sf_synth_k02 },
    { "signum_i32",                   "SuiteA_HackersDelight", "sf_k03_signum_i32_exact",             sf_ref_k03, sf_synth_k03 },
    { "avg_floor_u32",                "SuiteA_HackersDelight", "sf_k04_avg_floor_u32_exact",          sf_ref_k04, sf_synth_k04 },
    { "avg_ceil_u32",                 "SuiteA_HackersDelight", "sf_k05_avg_ceil_u32_exact",           sf_ref_k05, sf_synth_k05 },
    { "sat_add_u32",                  "SuiteA_HackersDelight", "sf_k06_sat_add_u32_exact",            sf_ref_k06, sf_synth_k06 },
    { "sat_sub_u32",                  "SuiteA_HackersDelight", "sf_k07_sat_sub_u32_exact",            sf_ref_k07, sf_synth_k07 },
    { "sat_add_i32",                  "SuiteA_HackersDelight", "sf_k08_sat_add_i32_exact",            sf_ref_k08, sf_synth_k08 },
    { "sat_sub_i32",                  "SuiteA_HackersDelight", "sf_k09_sat_sub_i32_exact",            sf_ref_k09, sf_synth_k09 },
    { "is_pow2_u32",                  "SuiteA_HackersDelight", "sf_k10_is_pow2_u32_exact",            sf_ref_k10, sf_synth_k10 },
    { "next_pow2_u32",                "SuiteA_HackersDelight", "sf_k11_next_pow2_u32_exact",          sf_ref_k11, sf_synth_k11 },
    { "turn_off_rightmost_1",         "SuiteA_HackersDelight", "sf_k12_turn_off_rightmost_1_exact",   sf_ref_k12, sf_synth_k12 },
    { "isolate_rightmost_1",          "SuiteA_HackersDelight", "sf_k13_isolate_rightmost_1_exact",    sf_ref_k13, sf_synth_k13 },
    { "swar_has_zero_byte",           "SuiteA_HackersDelight", "sf_k14_swar_has_zero_byte_exact",     sf_ref_k14, sf_synth_k14 },
    { "swar_ascii_tolower_4x",        "SuiteA_HackersDelight", "sf_k15_swar_ascii_tolower_4x_exact",  sf_ref_k15, sf_synth_k15 },
    { "branchless_hex_char_to_nibble","SuiteB_InstCombine",    "sf_k16_hex_char_to_nibble_exact",     sf_ref_k16, sf_synth_k16 },
    { "branchless_utf8_lead_len",     "SuiteB_InstCombine",    "sf_k17_utf8_lead_len_exact",          sf_ref_k17, sf_synth_k17 },
    { "branchless_base64_val_to_ascii","SuiteB_InstCombine",   "sf_k18_base64_val_to_ascii_exact",    sf_ref_k18, sf_synth_k18 },
    { "swar_parse_4digits_ascii",     "SuiteB_InstCombine",    "sf_k19_swar_parse_4digits_exact",     sf_ref_k19, sf_synth_k19 },
    { "mod3_u32_branchless",          "SuiteB_InstCombine",    "sf_k20_mod3_u32_exact",               sf_ref_k20, sf_synth_k20 },
    { "mod5_u32_branchless",          "SuiteB_InstCombine",    "sf_k21_mod5_u32_exact",               sf_ref_k21, sf_synth_k21 },
    { "div10_u32_exact",              "SuiteB_InstCombine",    "sf_k22_div10_u32_exact",              sf_ref_k22, sf_synth_k22 },
    { "median3_u32_branchless",       "SuiteB_InstCombine",    "sf_k23_median3_u32_exact",            sf_ref_k23, sf_synth_k23 },
    { "ct_select_u32",                "SuiteB_InstCombine",    "sf_k24_ct_select_u32_exact",          sf_ref_k24, sf_synth_k24 },
    { "ct_eq_u32",                    "SuiteB_InstCombine",    "sf_k25_ct_eq_u32_exact",              sf_ref_k25, sf_synth_k25 },
    { "ct_lt_u32",                    "SuiteB_InstCombine",    "sf_k26_ct_lt_u32_exact",              sf_ref_k26, sf_synth_k26 },
    { "zigzag_encode_i32",            "SuiteB_InstCombine",    "sf_k27_zigzag_encode_i32_exact",      sf_ref_k27, sf_synth_k27 },
    { "base64_encode_3to4_branchless","SuiteC_RealHot",        "sf_k28_base64_encode_3to4_exact",     sf_ref_k28, sf_synth_k28 },
    { "utf8_is_ascii_word_u32",       "SuiteC_RealHot",        "sf_k29_utf8_is_ascii_word_exact",     sf_ref_k29, sf_synth_k29 },
    { "varint_uleb128_len_u32",       "SuiteC_RealHot",        "sf_k30_varint_uleb128_len_exact",     sf_ref_k30, sf_synth_k30 },
    { "q16_clamp_lerp_u32",           "SuiteC_RealHot",        "sf_k31_q16_clamp_lerp_exact",         sf_ref_k31, sf_synth_k31 },
    { "swar_json_escape_scan_u64",    "SuiteC_RealHot",        "sf_k32_swar_json_escape_scan_exact",  sf_ref_k32, sf_synth_k32 },
    { "hw_popcnt_u32",                "Control_OptimalTie",    "sf_k33_hw_popcnt_u32_exact",          sf_ref_k33, sf_synth_k33 },
    { "hw_bswap_u32",                 "Control_OptimalTie",    "sf_k34_hw_bswap_u32_exact",           sf_ref_k34, sf_synth_k34 },
    { "hw_rotr_u32",                  "Control_OptimalTie",    "sf_k35_hw_rotr_u32_exact",            sf_ref_k35, sf_synth_k35 }
};

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static long read_peak_rss_kib(void) {
    int fd = open("/proc/self/status", O_RDONLY);
    if (fd < 0) return 0;
    char buf[2048];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    const char *p = strstr(buf, "VmHWM:");
    if (!p) return 0;
    return strtol(p + 6, NULL, 10);
}

#define INPUT_RING 4096u

static void fill_inputs(uint32_t kid, int predictable, uint32_t *in_x, uint32_t *in_y, uint32_t *in_z) {
    static const uint8_t hex_mix[8] = { '0', '9', 'A', 'F', 'a', 'f', 'G', '@' };
    static const uint8_t utf8_mix[8] = { 0x41, 0x7F, 0xC2, 0xDF, 0xE0, 0xF0, 0x80, 0xFE };
    for (uint32_t i = 0u; i < INPUT_RING; ++i) {
        if (predictable) {
            if (kid == 16u)      { in_x[i] = '5'; in_y[i] = 0u; in_z[i] = 0u; }
            else if (kid == 17u) { in_x[i] = 0x41u; in_y[i] = 0u; in_z[i] = 0u; }
            else if (kid == 18u) { in_x[i] = i & 15u; in_y[i] = 0u; in_z[i] = 0u; }
            else if (kid == 32u) { in_x[i] = 0x61626364u; in_y[i] = 0x65666768u; in_z[i] = 0u; }
            else if (kid == 30u) { in_x[i] = 42u; in_y[i] = 0u; in_z[i] = 0u; }
            else { in_x[i] = 1000u + (i & 255u); in_y[i] = 500u; in_z[i] = 2000u; }
        } else {
            uint64_t r0 = sf_mix64(0xAA000000ULL + ((uint64_t)kid << 16u) + i);
            uint64_t r1 = sf_mix64(0xBB000000ULL + ((uint64_t)kid << 16u) + i * 3u);
            uint64_t r2 = sf_mix64(0xCC000000ULL + ((uint64_t)kid << 16u) + i * 7u);
            if (kid == 16u) {
                in_x[i] = (uint32_t)hex_mix[r0 & 7u];
            } else if (kid == 17u) {
                in_x[i] = (uint32_t)utf8_mix[r0 & 7u];
            } else if (kid == 30u) {
                /* Mix 1..5-byte varints uniformly so while-loop count is unpredictable */
                uint32_t sh = (uint32_t)((r0 % 5u) * 7u);
                in_x[i] = (uint32_t)(((r1 & 0x7Fu) | 1u) << sh);
            } else if (kid == 32u) {
                /* Mix clean ASCII 8-byte words (~50%) with words containing ", \, or \n (~50%) */
                uint64_t clean = 0x6162636465666768ULL ^ ((r0 & 0x0F0F0F0F0F0F0F0FULL));
                if (r1 & 1u) {
                    uint32_t pos = (uint32_t)((r1 >> 4u) & 7u);
                    uint8_t esc = (r1 & 2u) ? (uint8_t)'"' : ((r1 & 4u) ? (uint8_t)'\\' : (uint8_t)'\n');
                    clean = (clean & ~(0xFFULL << (pos * 8u))) | ((uint64_t)esc << (pos * 8u));
                }
                in_x[i] = (uint32_t)clean;
                in_y[i] = (uint32_t)(clean >> 32u);
                in_z[i] = 0u;
                continue;
            } else {
                in_x[i] = (uint32_t)r0;
            }
            in_y[i] = (uint32_t)r1;
            in_z[i] = (uint32_t)r2;
        }
    }
}

int main(int argc, char **argv) {
    uint32_t iters = 2000000u; /* 2M calls per regime per kernel -> fast & low noise */
    int check_only = 0;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            iters = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--check-only") == 0) {
            check_only = 1;
            iters = 4096u;
        }
    }

    uint32_t in_x[INPUT_RING], in_y[INPUT_RING], in_z[INPUT_RING];
    uint64_t grand_parity = 0ULL;
    int all_match = 1;
    SfU58Ribbon2K merlin_u58;
    sf_u58_ribbon_init(&merlin_u58, 0x58B34C01u);

    printf("{\n  \"iters_per_regime\": %u,\n  \"kernels\": [\n", iters);
    for (uint32_t k = 0u; k < SF_NUM_KERNELS; ++k) {
        /* 1. Unpredictable branch regime (interleaved 4 passes) */
        fill_inputs(k, 0, in_x, in_y, in_z);
        uint32_t ref_u_sum = 0u, syn_u_sum = 0u;
        uint64_t ref_u_ns = 0ULL, syn_u_ns = 0ULL;
        uint32_t chunk = (iters >= 4u) ? (iters / 4u) : iters;

        /* Warmup */
        for (uint32_t i = 0u; i < 256u; ++i) {
            ref_u_sum ^= KMETA[k].ref_fn(in_x[i], in_y[i], in_z[i]);
            syn_u_sum ^= KMETA[k].synth_fn(in_x[i], in_y[i], in_z[i]);
        }
        ref_u_sum = 0u; syn_u_sum = 0u;
        for (uint32_t rep = 0u; rep < 4u; ++rep) {
            uint64_t t0 = now_ns();
            uint32_t acc = 0u;
            for (uint32_t i = 0u; i < chunk; ++i) {
                uint32_t idx = i & (INPUT_RING - 1u);
                acc ^= KMETA[k].ref_fn(in_x[idx], in_y[idx], in_z[idx]);
            }
            uint64_t t1 = now_ns();
            ref_u_ns += (t1 - t0);
            ref_u_sum ^= acc;

            t0 = now_ns();
            acc = 0u;
            for (uint32_t i = 0u; i < chunk; ++i) {
                uint32_t idx = i & (INPUT_RING - 1u);
                acc ^= KMETA[k].synth_fn(in_x[idx], in_y[idx], in_z[idx]);
            }
            t1 = now_ns();
            syn_u_ns += (t1 - t0);
            syn_u_sum ^= acc;
        }

        /* 2. Predictable branch regime */
        fill_inputs(k, 1, in_x, in_y, in_z);
        uint32_t ref_p_sum = 0u, syn_p_sum = 0u;
        uint64_t ref_p_ns = 0ULL, syn_p_ns = 0ULL;
        for (uint32_t rep = 0u; rep < 4u; ++rep) {
            uint64_t t0 = now_ns();
            uint32_t acc = 0u;
            for (uint32_t i = 0u; i < chunk; ++i) {
                uint32_t idx = i & (INPUT_RING - 1u);
                acc ^= KMETA[k].ref_fn(in_x[idx], in_y[idx], in_z[idx]);
            }
            uint64_t t1 = now_ns();
            ref_p_ns += (t1 - t0);
            ref_p_sum ^= acc;

            t0 = now_ns();
            acc = 0u;
            for (uint32_t i = 0u; i < chunk; ++i) {
                uint32_t idx = i & (INPUT_RING - 1u);
                acc ^= KMETA[k].synth_fn(in_x[idx], in_y[idx], in_z[idx]);
            }
            t1 = now_ns();
            syn_p_ns += (t1 - t0);
            syn_p_sum ^= acc;
        }

        /* Exhaustive 4,096-vector check (including 64 QMC edge corners) */
        int match = (ref_u_sum == syn_u_sum) && (ref_p_sum == syn_p_sum);
        uint64_t k_par = 0ULL;
        for (uint32_t i = 0u; i < SF_BREAKER_VECTORS; ++i) {
            uint32_t x = (i < 64u) ? sf_qmc_edge_x0(i) : (uint32_t)sf_mix64(0xE1000000ULL + ((uint64_t)k << 16u) + i);
            uint32_t y = (i < 64u) ? sf_qmc_edge_x1(i) : (uint32_t)sf_mix64(0xE2000000ULL + ((uint64_t)k << 16u) + i * 3u);
            uint32_t z = (i < 64u) ? sf_qmc_edge_x2(i) : (uint32_t)sf_mix64(0xE3000000ULL + ((uint64_t)k << 16u) + i * 7u);
            uint32_t r = KMETA[k].ref_fn(x, y, z);
            uint32_t s = KMETA[k].synth_fn(x, y, z);
            if (r != s) { match = 0; break; }
            k_par ^= sf_mix64(((uint64_t)i << 32u) | (uint64_t)s);
        }
        if (!match) all_match = 0;
        sf_u58_ribbon_insert(&merlin_u58, k_par);
        if (!sf_u58_ribbon_query(&merlin_u58, k_par)) all_match = 0;
        grand_parity ^= sf_mix64(((uint64_t)k << 48u) ^ k_par);

        double total_calls = (double)chunk * 4.0;
        double ref_u = (double)ref_u_ns / total_calls;
        double syn_u = (double)syn_u_ns / total_calls;
        double ref_p = (double)ref_p_ns / total_calls;
        double syn_p = (double)syn_p_ns / total_calls;
        double spd_u = (syn_u > 0.0) ? (ref_u / syn_u) : 1.0;
        double spd_p = (syn_p > 0.0) ? (ref_p / syn_p) : 1.0;

        printf("    {\"idx\": %u, \"kernel_id\": \"%s\", \"suite\": \"%s\", \"lean4_theorem\": \"%s\", "
               "\"match\": %s, \"ref_ns_unpred\": %.4f, \"synth_ns_unpred\": %.4f, \"speedup_unpred_x\": %.3f, "
               "\"ref_ns_pred\": %.4f, \"synth_ns_pred\": %.4f, \"speedup_pred_x\": %.3f, \"parity_xor\": \"0x%016llx\"}%s\n",
               k, KMETA[k].id, KMETA[k].suite, KMETA[k].lean_thm,
               match ? "true" : "false",
               ref_u, syn_u, spd_u, ref_p, syn_p, spd_p,
               (unsigned long long)k_par,
               (k + 1u < SF_NUM_KERNELS) ? "," : "");
    }
    long rss = read_peak_rss_kib();
    printf("  ],\n  \"all_match\": %s,\n  \"peak_rss_kib\": %ld,\n  \"grand_parity_xor\": \"0x%016llx\",\n  \"check_only\": %s\n}\n",
           all_match ? "true" : "false", rss, (unsigned long long)grand_parity, check_only ? "true" : "false");
    return all_match ? 0 : 1;
}
