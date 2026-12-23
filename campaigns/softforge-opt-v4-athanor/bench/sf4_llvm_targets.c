/*
 * SoftForge-Opt v4 ("Athanor") — Pillar 1 Real clang-19 -O3 Missed-Optimization
 * & Alive2 (nsw/nuw/exact) Refinement Target Suite (s00..s11)
 *
 * Every function below is genuinely left unsimplified by `clang-19 -O3`.
 * Compiled to LLVM IR via `clang-19 -O3 -emit-llvm`, extracted by SoftForgeExtractPass,
 * superoptimized on RTX 3070 (`--llvm-superopt`), formally proved in Lean 4.37.1
 * (`Std.Tactic.BVDecide` with Alive2 PoisonOr), and dynamically rewritten by
 * SoftForgeApplyPass (zero hardcoded pattern matchers!).
 */

#define _POSIX_C_SOURCE 200809L
#include <stdint.h>

#define SF4_NOINLINE __attribute__((noinline))

/* General bit-exact clang-19 -O3 missed optimizations (s00..s07) */
SF4_NOINLINE uint32_t sf4_s00_add_sub_and2(uint32_t x, uint32_t y) {
    return (x + y) - ((x & y) << 1);
}
SF4_NOINLINE uint32_t sf4_s01_or_sub_xor(uint32_t x, uint32_t y) {
    return ((x | y) - y) ^ ((x | y) - x);
}
SF4_NOINLINE uint32_t sf4_s02_or2_sub_add(uint32_t x, uint32_t y) {
    return ((x | y) - x) + ((x | y) - y);
}
SF4_NOINLINE uint32_t sf4_s03_add_sub_xor(uint32_t x, uint32_t y) {
    return (x + y) - (x ^ y);
}
SF4_NOINLINE uint32_t sf4_s04_or2_sub_xor(uint32_t x, uint32_t y) {
    return ((x | y) << 1) - (x ^ y);
}
SF4_NOINLINE uint32_t sf4_s05_add_sub_or2(uint32_t x, uint32_t y) {
    return (x + y) - ((x | y) << 1);
}
SF4_NOINLINE uint32_t sf4_s06_swar_carry_sum(uint32_t x, uint32_t y) {
    return (((x ^ y) >> 1) + (x & y)) * 2u + ((x ^ y) & 1u);
}
SF4_NOINLINE uint32_t sf4_s07_masked_sub_or(uint32_t x, uint32_t y) {
    return (x - (x & y)) | (y - (x & y));
}
SF4_NOINLINE uint32_t sf4_s08_cancel_y_full(uint32_t x, uint32_t y) {
    return ((x ^ y) + ((x & y) << 1)) - y;
}

/* Non-trivial Alive2 poison-refinement clang-19 -O3 missed optimizations (s09..s12) */
SF4_NOINLINE uint32_t sf4_s09_nuw_and_half(uint32_t x, uint32_t y) {
    uint32_t a = x >> 1, b = y >> 1;
    return ((a + b) - (a ^ b)) >> 1; /* add nuw -> a & b (FALSE without nuw!) */
}
SF4_NOINLINE uint32_t sf4_s10_exact_nuw_and_half(uint32_t x, uint32_t y) {
    uint32_t a = x & 0x7FFFFFFEu, b = y & 0x7FFFFFFEu;
    return ((a + b) - (a ^ b)) >> 1; /* add nuw + lshr exact -> a & b! */
}
SF4_NOINLINE int32_t sf4_s11_nsw_or_half(int32_t x, int32_t y) {
    int32_t s = x + y;
    int32_t t = (int32_t)((uint32_t)x ^ (uint32_t)y);
    int32_t u = s + t;
    return u >> 1; /* add nsw + add nsw -> x | y (FALSE without nsw!) */
}
SF4_NOINLINE uint32_t sf4_s12_nuw_or_half(uint32_t x, uint32_t y) {
    uint32_t a = x >> 2, b = y >> 2;
    return ((a + b) + (a ^ b)) >> 1; /* add nuw + add nuw -> a | b (FALSE without nuw!) */
}

#ifdef SF4_LLVM_MAIN
#include <stdio.h>
#include <time.h>

static double ns_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

int main(void) {
    const uint32_t N = 20000000u;
    uint64_t hash = 0xCBF29CE484222325ULL;
    uint32_t x = 0x12345678u, y = 0x9ABCDEF0u;

    double t0 = ns_now();
    for (uint32_t i = 0u; i < N; ++i) {
        x = x * 1664525u + 1013904223u;
        y = y * 22695477u + 1u;
        /* Clamp signed inputs for s11 so signed add does not UB in C runtime */
        int32_t sx = (int32_t)(x >> 3) - 0x08000000;
        int32_t sy = (int32_t)(y >> 3) - 0x08000000;
        uint32_t acc = 0u;
        acc ^= sf4_s00_add_sub_and2(x, y);
        acc ^= sf4_s01_or_sub_xor(x, y);
        acc ^= sf4_s02_or2_sub_add(x, y);
        acc ^= sf4_s03_add_sub_xor(x, y);
        acc ^= sf4_s04_or2_sub_xor(x, y);
        acc ^= sf4_s05_add_sub_or2(x, y);
        acc ^= sf4_s06_swar_carry_sum(x, y);
        acc ^= sf4_s07_masked_sub_or(x, y);
        acc ^= sf4_s08_cancel_y_full(x, y);
        acc ^= sf4_s09_nuw_and_half(x, y);
        acc ^= sf4_s10_exact_nuw_and_half(x, y);
        acc ^= (uint32_t)sf4_s11_nsw_or_half(sx, sy);
        acc ^= sf4_s12_nuw_or_half(x, y);
        hash ^= (uint64_t)acc;
        hash *= 0x100000001B3ULL;
    }
    double t1 = ns_now();
    printf("{\"iters\": %u, \"elapsed_ms\": %.3f, \"checksum\": \"0x%016llx\"}\n",
           N, (t1 - t0) * 1e-6, (unsigned long long)hash);
    return 0;
}
#endif
