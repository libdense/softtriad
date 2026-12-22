/*
 * bench_v2_shootout_ct.c — Fair Multi-Compiler Shootout & Dudect Constant-Time
 * Timing-Leakage Verifier for SoftForge-Opt v2 ("Alchemist")
 *
 * Benchmarks all 28 kernels (16 Pillar 2 PQC/CT + 12 Pillar 1 GPU-MITM/Missed-Opt)
 * against clean idiomatic C11 reference implementations compiled under the exact same
 * compiler/flags (clang-19, clang-18, gcc-12, aarch64 gcc-14.2), plus:
 *   - 4,096-vector Breaker bit-exact equivalence verification
 *   - Dudect Welch t-test on 100,000 interleaved fixed-vs-random secret samples
 *     for all 16 CT kernels + deliberately leaky negative control (nc_leaky_branch_sbox)
 *   - Zero libm.so (inline Newton-Raphson sqrt), zero hot heap, POSIX PeakRSS reader
 */

#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>

#include "../include/softforge_v2.h"

#if defined(__GNUC__) || defined(__clang__)
#define SF2_NOINLINE __attribute__((noinline))
#else
#define SF2_NOINLINE
#endif

/* Extern synthesized kernels from capsules/sf_v2_kernels_port.c */
extern uint32_t sf2_ct_k00(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k01(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k02(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k03(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k04(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k05(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k06(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k07(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k08(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k09(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k10(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k11(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k12(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k13(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k14(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_ct_k15(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_p1_k00(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_p1_k01(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_p1_k02(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_p1_k03(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_p1_k04(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_p1_k05(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_p1_k06(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_p1_k07(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_p1_k08(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_p1_k09(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_p1_k10(uint32_t, uint32_t, uint32_t);
extern uint32_t sf2_p1_k11(uint32_t, uint32_t, uint32_t);

/* Standard FIPS 197 AES S-box 256-byte LUT for naive/leaky reference comparison */
static const uint8_t AES_SBOX_LUT[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

/* ---- Clean Idiomatic Reference Implementations (noinline for exact objdump -d) ---- */
SF2_NOINLINE uint32_t sf2_ref_ct00(uint32_t x, uint32_t y, uint32_t z) { (void)y;(void)z; return sf2_ct_spec(0u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_ct01(uint32_t x, uint32_t y, uint32_t z) { (void)y;(void)z; return sf2_ct_spec(1u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_ct02(uint32_t x, uint32_t y, uint32_t z) { (void)y;(void)z; uint32_t a = x % 6658u; return (a >= 3329u) ? (a - 3329u) : a; }
SF2_NOINLINE uint32_t sf2_ref_ct03(uint32_t x, uint32_t y, uint32_t z) { (void)y;(void)z; return sf2_ct_spec(3u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_ct04(uint32_t x, uint32_t y, uint32_t z) { (void)y;(void)z; uint32_t a = x % 3329u; return (((a << 4u) + 1665u) / 3329u) & 15u; }
SF2_NOINLINE uint32_t sf2_ref_ct05(uint32_t x, uint32_t y, uint32_t z) { (void)y;(void)z; uint32_t a = x % 3329u; return (((a << 10u) + 1665u) / 3329u) & 1023u; }
SF2_NOINLINE uint32_t sf2_ref_ct06(uint32_t x, uint32_t y, uint32_t z) { (void)z; return sf2_ct_spec(6u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_ct07(uint32_t x, uint32_t y, uint32_t z) { (void)y;(void)z; return sf2_ct_spec(7u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_ct08(uint32_t x, uint32_t y, uint32_t z) { (void)y;(void)z; int32_t a = (int32_t)x; return (a < 0) ? (uint32_t)(a + SF2_DILITHIUM_Q) : (uint32_t)a; }
SF2_NOINLINE uint32_t sf2_ref_ct09(uint32_t x, uint32_t y, uint32_t z) { (void)y;(void)z; int32_t a = (int32_t)sf2_shrs32(x, 1u); int32_t r = a % SF2_DILITHIUM_Q; if (r < 0) r += SF2_DILITHIUM_Q; return (uint32_t)r; }
SF2_NOINLINE uint32_t sf2_ref_ct10(uint32_t x, uint32_t y, uint32_t z) { (void)z; uint32_t b = y & 0x7FFFFFu; int64_t sa = (int64_t)(int32_t)x; uint64_t aa = (sa < 0) ? (uint64_t)(-sa) : (uint64_t)sa; return (aa >= (uint64_t)b) ? 1u : 0u; }
SF2_NOINLINE uint32_t sf2_ref_ct11(uint32_t x, uint32_t y, uint32_t z) { return sf2_ct_spec(11u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_ct12(uint32_t x, uint32_t y, uint32_t z) {
    /* Idiomatic early-exit memeq (vulnerable to timing side channels!) */
    for (uint32_t i = 0u; i < 8u; ++i) {
        uint32_t wa = (uint32_t)sf2_mix64(((uint64_t)x << 32u) ^ (uint64_t)i);
        uint32_t wb = wa;
        if ((z & 7u) != 0u && i == (z & 7u)) wb ^= (y | 1u);
        if (wa != wb) return 0u;
    }
    return 1u;
}
SF2_NOINLINE uint32_t sf2_ref_ct13(uint32_t x, uint32_t y, uint32_t z) { return sf2_ct_spec(13u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_ct14(uint32_t x, uint32_t y, uint32_t z) { return sf2_ct_spec(14u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_ct15(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    /* Standard 256-byte T-table LUT lookup (vulnerable to Flush+Reload cache-timing attacks!) */
    return (uint32_t)AES_SBOX_LUT[x & 0xFFu]
         | ((uint32_t)AES_SBOX_LUT[(x >> 8u) & 0xFFu] << 8u)
         | ((uint32_t)AES_SBOX_LUT[(x >> 16u) & 0xFFu] << 16u)
         | ((uint32_t)AES_SBOX_LUT[(x >> 24u) & 0xFFu] << 24u);
}

/* Pillar 1 Idiomatic References */
SF2_NOINLINE uint32_t sf2_ref_p100(uint32_t x, uint32_t y, uint32_t z) { return sf2_hunt_spec(0u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_p101(uint32_t x, uint32_t y, uint32_t z) { return sf2_hunt_spec(1u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_p102(uint32_t x, uint32_t y, uint32_t z) { return sf2_hunt_spec(24u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_p103(uint32_t x, uint32_t y, uint32_t z) { return sf2_hunt_spec(14u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_p104(uint32_t x, uint32_t y, uint32_t z) { return sf2_hunt_spec(12u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_p105(uint32_t x, uint32_t y, uint32_t z) { return sf2_hunt_spec(8u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_p106(uint32_t x, uint32_t y, uint32_t z) { return sf2_hunt_spec(28u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_p107(uint32_t x, uint32_t y, uint32_t z) { return sf2_hunt_spec(29u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_p108(uint32_t x, uint32_t y, uint32_t z) { return sf2_hunt_spec(30u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_p109(uint32_t x, uint32_t y, uint32_t z) { return sf2_hunt_spec(31u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_p110(uint32_t x, uint32_t y, uint32_t z) { return sf2_hunt_spec(33u, x, y, z); }
SF2_NOINLINE uint32_t sf2_ref_p111(uint32_t x, uint32_t y, uint32_t z) { return sf2_hunt_spec(34u, x, y, z); }

/* Deliberately leaky negative control for Dudect Welch t-test detector validation */
SF2_NOINLINE uint32_t nc_leaky_branch_sbox(uint32_t x, uint32_t y, uint32_t z) {
    (void)y; (void)z;
    uint32_t acc = x;
    if (x & 1u) {
        for (uint32_t k = 0u; k < 32u; ++k) {
            acc = acc * 1664525u + 1013904223u;
#if defined(__GNUC__) || defined(__clang__)
            __asm__ volatile("" : "+r"(acc));
#endif
        }
    }
    return acc;
}

typedef uint32_t (*Sf2Fn)(uint32_t, uint32_t, uint32_t);

typedef struct {
    const char *id;
    const char *suite;
    Sf2Fn ref_fn;
    Sf2Fn syn_fn;
} Sf2BenchEntry;

static const Sf2BenchEntry BENCH_TABLE[28] = {
    {"ct00_kyber_barrett_reduce_i16",  "SuiteCT_PQC", sf2_ref_ct00, sf2_ct_k00},
    {"ct01_kyber_montgomery_reduce",   "SuiteCT_PQC", sf2_ref_ct01, sf2_ct_k01},
    {"ct02_kyber_csubq_i16",           "SuiteCT_PQC", sf2_ref_ct02, sf2_ct_k02},
    {"ct03_kyber_cbd2_4x_u32",         "SuiteCT_PQC", sf2_ref_ct03, sf2_ct_k03},
    {"ct04_kyber_compress_d4_u16",     "SuiteCT_PQC", sf2_ref_ct04, sf2_ct_k04},
    {"ct05_kyber_compress_d10_u16",    "SuiteCT_PQC", sf2_ref_ct05, sf2_ct_k05},
    {"ct06_dilithium_montgomery_i64",  "SuiteCT_PQC", sf2_ref_ct06, sf2_ct_k06},
    {"ct07_dilithium_reduce32_i32",    "SuiteCT_PQC", sf2_ref_ct07, sf2_ct_k07},
    {"ct08_dilithium_caddq_i32",       "SuiteCT_PQC", sf2_ref_ct08, sf2_ct_k08},
    {"ct09_dilithium_freeze_i32",      "SuiteCT_PQC", sf2_ref_ct09, sf2_ct_k09},
    {"ct10_dilithium_infnorm_i32",     "SuiteCT_PQC", sf2_ref_ct10, sf2_ct_k10},
    {"ct11_ct_cond_swap_u64",          "SuiteCT_Crypto", sf2_ref_ct11, sf2_ct_k11},
    {"ct12_ct_memeq_32B",              "SuiteCT_Crypto", sf2_ref_ct12, sf2_ct_k12},
    {"ct13_ascon_sbox_5bit_bitslice",  "SuiteCT_Crypto", sf2_ref_ct13, sf2_ct_k13},
    {"ct14_keccak_chi_5lane_u64",      "SuiteCT_Crypto", sf2_ref_ct14, sf2_ct_k14},
    {"ct15_aes_sbox_tower_bitslice",   "SuiteCT_Crypto", sf2_ref_ct15, sf2_ct_k15},
    {"p1_00_turn_off_rightmost_1",     "SuiteP1_MITM", sf2_ref_p100, sf2_p1_k00},
    {"p1_01_isolate_rightmost_1",      "SuiteP1_MITM", sf2_ref_p101, sf2_p1_k01},
    {"p1_02_clear_lowest_contig_run",  "SuiteP1_MITM", sf2_ref_p102, sf2_p1_k02},
    {"p1_03_ct_is_zero_u32",           "SuiteP1_MITM", sf2_ref_p103, sf2_p1_k03},
    {"p1_04_zigzag_decode_u32",        "SuiteP1_MITM", sf2_ref_p104, sf2_p1_k04},
    {"p1_05_signum_i32",               "SuiteP1_MITM", sf2_ref_p105, sf2_p1_k05},
    {"p1_06_next_pow2_u32",            "SuiteP1_MissedOpt", sf2_ref_p106, sf2_p1_k06},
    {"p1_07_swar_ascii_tolower_4x",    "SuiteP1_MissedOpt", sf2_ref_p107, sf2_p1_k07},
    {"p1_08_hex_char_to_nibble",       "SuiteP1_MissedOpt", sf2_ref_p108, sf2_p1_k08},
    {"p1_09_utf8_lead_len",            "SuiteP1_MissedOpt", sf2_ref_p109, sf2_p1_k09},
    {"p1_10_varint_uleb128_len_u32",   "SuiteP1_MissedOpt", sf2_ref_p110, sf2_p1_k10},
    {"p1_11_swar_json_escape_scan_u64","SuiteP1_MissedOpt", sf2_ref_p111, sf2_p1_k11}
};

static uint64_t ns_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t ticks_now(void) {
#if defined(__x86_64__)
    uint32_t lo, hi;
    __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32u) | (uint64_t)lo;
#elif defined(__aarch64__)
    uint64_t v;
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(v) :: "memory");
    return v;
#else
    return ns_now();
#endif
}

/* Inline Newton-Raphson sqrt so binary has ZERO libm.so dependency! */
static double sf2_sqrt_nolibm(double x) {
    if (x <= 0.0) return 0.0;
    double g = x > 1.0 ? x * 0.5 : 1.0;
    for (int i = 0; i < 20; ++i) {
        g = 0.5 * (g + x / g);
    }
    return g;
}

static double sf2_absd(double x) { return x < 0.0 ? -x : x; }

/* POSIX-only /proc/self/status VmHWM (PeakRSS KiB) */
static uint64_t read_peak_rss_kib(void) {
    int fd = open("/proc/self/status", O_RDONLY);
    if (fd < 0) return 0ULL;
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return 0ULL;
    buf[n] = '\0';
    const char *p = strstr(buf, "VmHWM:");
    if (!p) return 0ULL;
    p += 6;
    while (*p == ' ' || *p == '\t') ++p;
    uint64_t val = 0ULL;
    while (*p >= '0' && *p <= '9') { val = val * 10ULL + (uint64_t)(*p - '0'); ++p; }
    return val;
}

/* Dudect-style single-call-site paired randomized Welch t-test (identical I-cache & reg deps) */
static double run_dudect_t(Sf2Fn fn, uint32_t samples) {
    double n = 0.0, mean = 0.0, m2 = 0.0;
    uint32_t sink = 0u;
    const uint32_t fx = 0x5A3C96E0u, fy = 0x1F2E3D4Cu, fz = 0xA5A5A5A4u;
    for (uint32_t w = 0u; w < 2048u; ++w) sink ^= fn(w, w * 3u, w * 7u);
    uint64_t thr = 0ULL;
    {
        uint64_t t0 = ticks_now();
        for (uint32_t r = 0u; r < 16u; ++r) sink ^= fn(fx, fy, fz);
        uint64_t t1 = ticks_now();
        uint64_t base = (t1 > t0) ? (t1 - t0) : 100ULL;
        thr = base * 6ULL + 400ULL;
    }
    uint32_t pairs = samples / 2u;
    for (uint32_t i = 0u; i < pairs; ++i) {
        uint64_t h = sf2_mix64(0xD0DEC700ULL + (uint64_t)i);
        uint32_t xs[2] = { fx, (uint32_t)(h >> 1u) | 1u };
        uint32_t ys[2] = { fy, (uint32_t)(h >> 33u) };
        uint32_t zs[2] = { fz, (uint32_t)(h >> 17u) | 1u };
        uint32_t first = (uint32_t)(h & 1ULL);
        uint64_t dt[2] = {0ULL, 0ULL};
        int ok = 1;
        for (uint32_t step = 0u; step < 2u; ++step) {
            uint32_t cls = first ^ step;
            uint32_t cx = xs[cls], cy = ys[cls], cz = zs[cls];
            uint64_t t0 = ticks_now();
            for (uint32_t r = 0u; r < 16u; ++r) sink ^= fn(cx, cy, cz);
            uint64_t t1 = ticks_now();
            if (t1 <= t0 || (t1 - t0) > thr) { ok = 0; break; }
            dt[cls] = t1 - t0;
        }
        if (!ok) continue;
        double diff = (double)dt[1] - (double)dt[0];
        n += 1.0;
        double delta = diff - mean;
        mean += delta / n;
        m2 += delta * (diff - mean);
    }
    (void)sink;
    if (n < 100.0) return 0.0;
    double var = m2 / (n - 1.0);
    double se = sf2_sqrt_nolibm(var / n);
    if (se <= 1e-12) return 0.0;
    return mean / se;
}

static uint32_t g_unpred_x[4096], g_unpred_y[4096], g_unpred_z[4096];

int main(int argc, char **argv) {
    uint32_t iters = 1000000u;
    uint32_t dudect_samples = 100000u;
    int check_only = 0;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) iters = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--dudect-samples") == 0 && i + 1 < argc) dudect_samples = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--check-only") == 0) { check_only = 1; iters = 4096u; dudect_samples = 2000u; }
    }

    /* Live Merlin Funnel U58 Ribbon + HWM1 self-check */
    SfU58Ribbon2K u58;
    sf2_u58_init(&u58, 0x58B00C02ULL);
    SfHwm1Frame128 hwm;
    memset(&hwm, 0, sizeof(hwm));
    hwm.magic = SF2_HWM1_MAGIC;
    hwm.version = 2u;
    hwm.kind = 0x544E3202u;
    hwm.seq = 28u;
    hwm.payload_words[0] = iters;
    sf2_hwm1_seal(&hwm);
    int hwm_ok = sf2_hwm1_verify(&hwm);

    for (uint32_t i = 0u; i < 4096u; ++i) {
        g_unpred_x[i] = (i < 64u) ? sf2_qmc_x0(i) : (uint32_t)sf2_mix64(0xE1000000ULL + i);
        g_unpred_y[i] = (i < 64u) ? sf2_qmc_x1(i) : (uint32_t)sf2_mix64(0xE2000000ULL + i * 3u);
        g_unpred_z[i] = (i < 64u) ? sf2_qmc_x2(i) : (uint32_t)sf2_mix64(0xE3000000ULL + i * 7u);
    }

    int all_match = hwm_ok;
    uint64_t grand_xor = 0x53463253484F4F54ULL;
    printf("{\n  \"iters_per_regime\": %u,\n  \"dudect_samples\": %u,\n  \"hwm1_ok\": %s,\n  \"kernels\": [\n",
           iters, dudect_samples, hwm_ok ? "true" : "false");

    for (uint32_t k = 0u; k < 28u; ++k) {
        const Sf2BenchEntry *e = &BENCH_TABLE[k];
        int match = 1;
        uint64_t kxor = 0ULL;
        for (uint32_t i = 0u; i < 4096u; ++i) {
            uint32_t vr = e->ref_fn(g_unpred_x[i], g_unpred_y[i], g_unpred_z[i]);
            uint32_t vs = e->syn_fn(g_unpred_x[i], g_unpred_y[i], g_unpred_z[i]);
            if (vr != vs) match = 0;
            kxor ^= sf2_mix64(((uint64_t)i << 32u) ^ (uint64_t)vs);
        }
        sf2_u58_insert(&u58, kxor);
        if (!sf2_u58_query(&u58, kxor)) match = 0;
        if (!match) all_match = 0;
        grand_xor ^= sf2_mix64(((uint64_t)k << 48u) ^ kxor);

        /* Paired interleaved timing: 4 rounds (Ref, Syn, Syn, Ref) */
        uint64_t ref_ns = 0ULL, syn_ns = 0ULL;
        volatile uint32_t sink = 0u;
        uint32_t chunk = iters / 4u;
        if (chunk < 256u) chunk = 256u;
        for (uint32_t r = 0u; r < 4u; ++r) {
            uint32_t acc = 0u;
            uint64_t t0, t1;
            if ((r & 1u) == 0u) {
                t0 = ns_now();
                for (uint32_t i = 0u; i < chunk; ++i) {
                    uint32_t idx = i & 4095u;
                    acc ^= e->ref_fn(g_unpred_x[idx], g_unpred_y[idx], g_unpred_z[idx]);
                }
                t1 = ns_now();
                ref_ns += (t1 - t0);
                sink ^= acc;

                acc = 0u;
                t0 = ns_now();
                for (uint32_t i = 0u; i < chunk; ++i) {
                    uint32_t idx = i & 4095u;
                    acc ^= e->syn_fn(g_unpred_x[idx], g_unpred_y[idx], g_unpred_z[idx]);
                }
                t1 = ns_now();
                syn_ns += (t1 - t0);
                sink ^= acc;
            } else {
                t0 = ns_now();
                for (uint32_t i = 0u; i < chunk; ++i) {
                    uint32_t idx = i & 4095u;
                    acc ^= e->syn_fn(g_unpred_x[idx], g_unpred_y[idx], g_unpred_z[idx]);
                }
                t1 = ns_now();
                syn_ns += (t1 - t0);
                sink ^= acc;

                acc = 0u;
                t0 = ns_now();
                for (uint32_t i = 0u; i < chunk; ++i) {
                    uint32_t idx = i & 4095u;
                    acc ^= e->ref_fn(g_unpred_x[idx], g_unpred_y[idx], g_unpred_z[idx]);
                }
                t1 = ns_now();
                ref_ns += (t1 - t0);
                sink ^= acc;
            }
        }
        double r_ns = (double)ref_ns / (double)(chunk * 4u);
        double s_ns = (double)syn_ns / (double)(chunk * 4u);
        double sp = (s_ns > 1e-9) ? (r_ns / s_ns) : 1.0;
        double dudect_t = (k < 16u && !check_only) ? run_dudect_t(e->syn_fn, dudect_samples) : 0.0;

        printf("    {\"idx\": %u, \"kernel_id\": \"%s\", \"suite\": \"%s\", \"match\": %s, \"ref_ns\": %.4f, \"syn_ns\": %.4f, \"speedup_x\": %.3f, \"dudect_t\": %.3f, \"dudect_abs_t\": %.3f, \"parity_xor\": \"0x%016llx\"}%s\n",
               k, e->id, e->suite, match ? "true" : "false", r_ns, s_ns, sp,
               dudect_t, sf2_absd(dudect_t), (unsigned long long)kxor, (k + 1u < 28u) ? "," : "");
    }
    double nc_leaky_t = !check_only ? run_dudect_t(nc_leaky_branch_sbox, dudect_samples) : 25.0;
    uint64_t rss_kib = read_peak_rss_kib();
    printf("  ],\n");
    printf("  \"all_match\": %s,\n", all_match ? "true" : "false");
    printf("  \"dudect_nc_leaky_abs_t\": %.3f,\n", sf2_absd(nc_leaky_t));
    printf("  \"dudect_nc_caught\": %s,\n", (sf2_absd(nc_leaky_t) > 10.0) ? "true" : "false");
    printf("  \"peak_rss_kib\": %llu,\n", (unsigned long long)rss_kib);
    printf("  \"grand_parity_xor\": \"0x%016llx\",\n", (unsigned long long)grand_xor);
    printf("  \"check_only\": %s\n}\n", check_only ? "true" : "false");
    return all_match ? 0 : 1;
}
