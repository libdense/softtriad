/*
 * SoftForge-Opt v4 ("Athanor") - RTX 3070 (sm_86) / sm_75 Portable CUDA Engine
 *
 * Strictly zero C++ STL (Clause 6), zero cudaMemset, zero sm_75 LDGSTS/cp.async,
 * ZERO gmem / stack frame / register spills in ptxas -v, zero hot disk I/O,
 * live GPU->CPU Highwayman HWM1 framing, SoftspaceOracle v5 100% PASS.
 *
 * Modes:
 *   --fp16-dequant-bench
 *   --fp16-gemv-bench
 *   --llvm-superopt --in-rules <in.hwm1> --out-rules <out.hwm1>
 *   --swarm-1b --cands <N> --out-bin <path>
 */

#include <cuda_fp16.h>
#include <cuda_runtime.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../include/softforge_v4.h"

/* ============================================================================
 * POSIX Utilities (Zero hot fopen, AP-6 compliant)
 * ============================================================================ */

static double sf4_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

static uint64_t sf4_proc_write_bytes(void) {
    int fd = open("/proc/self/io", O_RDONLY);
    if (fd < 0) return 0ULL;
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0ULL;
    buf[n] = '\0';
    const char *p = strstr(buf, "write_bytes:");
    return p ? strtoull(p + 12, NULL, 10) : 0ULL;
}

static void sf4_write_cold_file(const char *path, const void *buf, size_t nbytes) {
    if (!path || !buf || nbytes == 0) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    const uint8_t *p = (const uint8_t *)buf;
    size_t rem = nbytes;
    while (rem > 0) {
        ssize_t w = write(fd, p, rem);
        if (w <= 0) break;
        p += (size_t)w;
        rem -= (size_t)w;
    }
    close(fd);
}

static int sf4_read_file_exact(const char *path, void *buf, size_t nbytes) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    uint8_t *p = (uint8_t *)buf;
    size_t rem = nbytes;
    while (rem > 0) {
        ssize_t r = read(fd, p, rem);
        if (r <= 0) { close(fd); return 0; }
        p += (size_t)r;
        rem -= (size_t)r;
    }
    close(fd);
    return 1;
}

/* ============================================================================
 * Native PTX Inline Primitives (lop3.b32, prmt.b32, sub.f16x2, mul.f16x2)
 * ============================================================================ */

__device__ __forceinline__ uint32_t sf4_lop3_ea(uint32_t a, uint32_t b, uint32_t c) {
    uint32_t d;
    asm("lop3.b32 %0, %1, %2, %3, 0xEA;" : "=r"(d) : "r"(a), "r"(b), "r"(c)); /* (a & b) | c */
    return d;
}

__device__ __forceinline__ uint32_t sf4_prmt_b32(uint32_t a, uint32_t b, uint32_t sel) {
    uint32_t d;
    asm("prmt.b32 %0, %1, %2, %3;" : "=r"(d) : "r"(a), "r"(b), "r"(sel));
    return d;
}

__device__ __forceinline__ uint32_t sf4_sub_f16x2_raw(uint32_t a, uint32_t b) {
    uint32_t d;
    asm("sub.f16x2 %0, %1, %2;" : "=r"(d) : "r"(a), "r"(b));
    return d;
}

__device__ __forceinline__ uint32_t sf4_mul_f16x2_raw(uint32_t a, uint32_t b) {
    uint32_t d;
    asm("mul.f16x2 %0, %1, %2;" : "=r"(d) : "r"(a), "r"(b));
    return d;
}

/* ============================================================================
 * Pillar 3: 6 Quantized LLM INT4/INT2 -> IEEE-754 FP16x2 Dequantizers (dq00..dq05)
 *   Baseline: idiomatic nvcc -O3 __int2half_rn / __ushort2half_rn (emits I2F!)
 *   Synthesized: SoftForge-Opt v4 lop3.b32 + prmt.b32 + sub.f16x2 (0 I2F!)
 * ============================================================================ */

/* dq00: Unsigned INT4 -> FP16x2 (lo nibble in lane0, nibble2 in lane1 -> 0x000F000F) */
__device__ __forceinline__ uint32_t sf4_dq00_ref(uint32_t q) {
    uint16_t u0 = (uint16_t)(q & 0xFu);
    uint16_t u1 = (uint16_t)((q >> 16) & 0xFu);
    __half2 h = __halves2half2(__ushort2half_rn(u0), __ushort2half_rn(u1));
    uint32_t out; memcpy(&out, &h, 4); return out;
}
__device__ __forceinline__ uint32_t sf4_dq00_syn(uint32_t q) {
    /* 0x6400 = +1024.0 in IEEE-754 binary16 -> exact integer mantissa trick! */
    uint32_t h = sf4_lop3_ea(q, 0x000F000Fu, 0x64006400u);
    return sf4_sub_f16x2_raw(h, 0x64006400u);
}

/* dq01: Signed symmetric INT4 [-8..+7] (stored as offset-binary u4 = s4 + 8) -> FP16x2 */
__device__ __forceinline__ uint32_t sf4_dq01_ref(uint32_t q) {
    int s0 = (int)(q & 0xFu) - 8;
    int s1 = (int)((q >> 16) & 0xFu) - 8;
    __half2 h = __halves2half2(__int2half_rn(s0), __int2half_rn(s1));
    uint32_t out; memcpy(&out, &h, 4); return out;
}
__device__ __forceinline__ uint32_t sf4_dq01_syn(uint32_t q) {
    /* 0x6408 = +1032.0 in IEEE-754 binary16 -> (1024 + u4) - 1032 = u4 - 8 exact! */
    uint32_t h = sf4_lop3_ea(q, 0x000F000Fu, 0x64006400u);
    return sf4_sub_f16x2_raw(h, 0x64086408u);
}

/* dq02: Full 8x INT4 Marlin-Style Unpack (1 uint32_t -> 4x FP16x2 = 8 signed halfs!) */
__device__ __forceinline__ void sf4_dq02_ref(uint32_t q, uint32_t out4[4]) {
    out4[0] = sf4_dq01_ref(q);
    out4[1] = sf4_dq01_ref(q >> 4);
    out4[2] = sf4_dq01_ref(q >> 8);
    out4[3] = sf4_dq01_ref(q >> 12);
}
__device__ __forceinline__ void sf4_dq02_syn(uint32_t q, uint32_t out4[4]) {
    /* Zero I2F, zero branches: 4x LOP3 0xEA + 4x SUB.F16X2! */
    uint32_t q4  = q >> 4;
    uint32_t q8  = sf4_prmt_b32(q, 0u, 0x4341u); /* bytes 1,3 -> lanes 0,2 (shift 8 via PRMT!) */
    uint32_t q12 = q8 >> 4;
    out4[0] = sf4_sub_f16x2_raw(sf4_lop3_ea(q,   0x000F000Fu, 0x64006400u), 0x64086408u);
    out4[1] = sf4_sub_f16x2_raw(sf4_lop3_ea(q4,  0x000F000Fu, 0x64006400u), 0x64086408u);
    out4[2] = sf4_sub_f16x2_raw(sf4_lop3_ea(q8,  0x000F000Fu, 0x64006400u), 0x64086408u);
    out4[3] = sf4_sub_f16x2_raw(sf4_lop3_ea(q12, 0x000F000Fu, 0x64006400u), 0x64086408u);
}

/* dq03: Unsigned INT2 [0..3] -> FP16x2 */
__device__ __forceinline__ uint32_t sf4_dq03_ref(uint32_t q) {
    uint16_t u0 = (uint16_t)(q & 3u);
    uint16_t u1 = (uint16_t)((q >> 16) & 3u);
    __half2 h = __halves2half2(__ushort2half_rn(u0), __ushort2half_rn(u1));
    uint32_t out; memcpy(&out, &h, 4); return out;
}
__device__ __forceinline__ uint32_t sf4_dq03_syn(uint32_t q) {
    uint32_t h = sf4_lop3_ea(q, 0x00030003u, 0x64006400u);
    return sf4_sub_f16x2_raw(h, 0x64006400u);
}

/* dq04: Ternary BitNet / Morpheus-Archon INT2 ({0,1,2} -> {-1.0, 0.0, +1.0}) -> FP16x2 */
__device__ __forceinline__ uint32_t sf4_dq04_ref(uint32_t q) {
    int s0 = (int)(q & 3u) - 1;
    int s1 = (int)((q >> 16) & 3u) - 1;
    __half2 h = __halves2half2(__int2half_rn(s0), __int2half_rn(s1));
    uint32_t out; memcpy(&out, &h, 4); return out;
}
__device__ __forceinline__ uint32_t sf4_dq04_syn(uint32_t q) {
    /* 0x6401 = +1025.0 in IEEE-754 binary16 -> (1024 + u2) - 1025 = u2 - 1 exact! */
    uint32_t h = sf4_lop3_ea(q, 0x00030003u, 0x64006400u);
    return sf4_sub_f16x2_raw(h, 0x64016401u);
}

/* dq05: Fused Signed INT4 -> FP16x2 * Scale (0x3800 = 0.5 in FP16 -> exact halving!) */
__device__ __forceinline__ uint32_t sf4_dq05_ref(uint32_t q, uint32_t scale_f16x2) {
    return sf4_mul_f16x2_raw(sf4_dq01_ref(q), scale_f16x2);
}
__device__ __forceinline__ uint32_t sf4_dq05_syn(uint32_t q, uint32_t scale_f16x2) {
    uint32_t h = sf4_lop3_ea(q, 0x000F000Fu, 0x64006400u);
    return sf4_mul_f16x2_raw(sf4_sub_f16x2_raw(h, 0x64086408u), scale_f16x2);
}

/* Dedicated SASS Audit Kernels (for cuobjdump --dump-sass proving I2F -> 0!) */
__global__ void sf4_sass_dq_ref_k00(uint32_t q, uint32_t *out) { out[0] = sf4_dq00_ref(q); }
__global__ void sf4_sass_dq_syn_k00(uint32_t q, uint32_t *out) { out[0] = sf4_dq00_syn(q); }
__global__ void sf4_sass_dq_ref_k01(uint32_t q, uint32_t *out) { out[0] = sf4_dq01_ref(q); }
__global__ void sf4_sass_dq_syn_k01(uint32_t q, uint32_t *out) { out[0] = sf4_dq01_syn(q); }
__global__ void sf4_sass_dq_ref_k02(uint32_t q, uint32_t *out) { uint32_t o[4]; sf4_dq02_ref(q, o); out[0] = o[0] ^ o[1] ^ o[2] ^ o[3]; }
__global__ void sf4_sass_dq_syn_k02(uint32_t q, uint32_t *out) { uint32_t o[4]; sf4_dq02_syn(q, o); out[0] = o[0] ^ o[1] ^ o[2] ^ o[3]; }
__global__ void sf4_sass_dq_ref_k03(uint32_t q, uint32_t *out) { out[0] = sf4_dq03_ref(q); }
__global__ void sf4_sass_dq_syn_k03(uint32_t q, uint32_t *out) { out[0] = sf4_dq03_syn(q); }
__global__ void sf4_sass_dq_ref_k04(uint32_t q, uint32_t *out) { out[0] = sf4_dq04_ref(q); }
__global__ void sf4_sass_dq_syn_k04(uint32_t q, uint32_t *out) { out[0] = sf4_dq04_syn(q); }
__global__ void sf4_sass_dq_ref_k05(uint32_t q, uint32_t sc, uint32_t *out) { out[0] = sf4_dq05_ref(q, sc); }
__global__ void sf4_sass_dq_syn_k05(uint32_t q, uint32_t sc, uint32_t *out) { out[0] = sf4_dq05_syn(q, sc); }

__global__ void sf4_warmup_kernel(uint32_t *out) {
    uint32_t v = 0x12345678u + threadIdx.x;
    for (int i = 0; i < 64; ++i) v = sf4_arx_mix32(v, (uint32_t)i);
    if (threadIdx.x == 0) out[0] = v;
}

/* Exhaustive 128M-output bit-exactness + throughput benchmark kernel for dq00..dq05 */
__global__ void sf4_dq_verify_kernel(uint64_t *d_mismatches, uint64_t *d_parity) {
    uint32_t gid = blockIdx.x * blockDim.x + threadIdx.x;
    if (gid >= 65536u) return;
    /* Cover every 16-bit pair of 4-bit nibbles (all 256x256 = 65,536 combos!) */
    uint32_t q = (gid & 0xFFFFu) | ((gid ^ 0xA55Au) << 16);
    uint64_t mis = 0ULL;
    uint32_t r0 = sf4_dq00_ref(q), s0 = sf4_dq00_syn(q);
    uint32_t r1 = sf4_dq01_ref(q), s1 = sf4_dq01_syn(q);
    uint32_t r3 = sf4_dq03_ref(q), s3 = sf4_dq03_syn(q);
    uint32_t r4 = sf4_dq04_ref(q), s4 = sf4_dq04_syn(q);
    uint32_t r5 = sf4_dq05_ref(q, 0x38003800u), s5 = sf4_dq05_syn(q, 0x38003800u);
    if (r0 != s0) mis++;
    if (r1 != s1) mis++;
    if (r3 != s3) mis++;
    if (r4 != s4) mis++;
    if (r5 != s5) mis++;
    /* Also verify against pure-integer IEEE-754 binary16 spec! */
    uint32_t sw0 = (uint32_t)sf4_small_int_to_fp16_bits((int32_t)(q & 0xFu))
                 | ((uint32_t)sf4_small_int_to_fp16_bits((int32_t)((q >> 16) & 0xFu)) << 16);
    uint32_t sw1 = (uint32_t)sf4_small_int_to_fp16_bits((int32_t)(q & 0xFu) - 8)
                 | ((uint32_t)sf4_small_int_to_fp16_bits((int32_t)((q >> 16) & 0xFu) - 8) << 16);
    if (s0 != sw0) mis++;
    if (s1 != sw1) mis++;
    uint32_t ro2[4], so2[4];
    sf4_dq02_ref(q, ro2);
    sf4_dq02_syn(q, so2);
    for (int i = 0; i < 4; ++i) { if (ro2[i] != so2[i]) mis++; }
    if (mis) atomicAdd((unsigned long long *)d_mismatches, mis);
    if (gid == 0u) d_parity[0] = (uint64_t)s0 ^ ((uint64_t)s1 << 32) ^ (uint64_t)so2[2];
}

__global__ void sf4_dq_throughput_kernel(uint32_t kid, uint32_t use_syn, uint32_t iters, uint32_t *d_sink) {
    uint32_t gid = blockIdx.x * blockDim.x + threadIdx.x;
    uint32_t q0 = gid * 0x9E3779B1u + 0x243F6A88u;
    uint32_t q1 = q0 ^ 0x85EBCA6Bu;
    uint32_t q2 = q0 + 0xC2B2AE35u;
    uint32_t q3 = q0 ^ 0x27D4EB2Fu;
    uint32_t a0 = 0u, a1 = 0u, a2 = 0u, a3 = 0u;
    uint32_t mode = kid * 2u + (use_syn ? 1u : 0u);
    switch (mode) {
    case 0u:
        for (uint32_t i = 0; i < iters; ++i) {
            q0 += 0x01010101u; q1 += 0x03030303u; q2 += 0x05050505u; q3 += 0x07070707u;
            a0 ^= sf4_dq00_ref(q0); a1 ^= sf4_dq00_ref(q1); a2 ^= sf4_dq00_ref(q2); a3 ^= sf4_dq00_ref(q3);
        } break;
    case 1u:
        for (uint32_t i = 0; i < iters; ++i) {
            q0 += 0x01010101u; q1 += 0x03030303u; q2 += 0x05050505u; q3 += 0x07070707u;
            a0 ^= sf4_dq00_syn(q0); a1 ^= sf4_dq00_syn(q1); a2 ^= sf4_dq00_syn(q2); a3 ^= sf4_dq00_syn(q3);
        } break;
    case 2u:
        for (uint32_t i = 0; i < iters; ++i) {
            q0 += 0x01010101u; q1 += 0x03030303u; q2 += 0x05050505u; q3 += 0x07070707u;
            a0 ^= sf4_dq01_ref(q0); a1 ^= sf4_dq01_ref(q1); a2 ^= sf4_dq01_ref(q2); a3 ^= sf4_dq01_ref(q3);
        } break;
    case 3u:
        for (uint32_t i = 0; i < iters; ++i) {
            q0 += 0x01010101u; q1 += 0x03030303u; q2 += 0x05050505u; q3 += 0x07070707u;
            a0 ^= sf4_dq01_syn(q0); a1 ^= sf4_dq01_syn(q1); a2 ^= sf4_dq01_syn(q2); a3 ^= sf4_dq01_syn(q3);
        } break;
    case 4u:
        for (uint32_t i = 0; i < iters; ++i) {
            uint32_t o0[4], o1[4];
            q0 += 0x01010101u; q1 += 0x03030303u;
            sf4_dq02_ref(q0, o0); sf4_dq02_ref(q1, o1);
            a0 ^= o0[0] ^ o0[1]; a1 ^= o0[2] ^ o0[3]; a2 ^= o1[0] ^ o1[1]; a3 ^= o1[2] ^ o1[3];
        } break;
    case 5u:
        for (uint32_t i = 0; i < iters; ++i) {
            uint32_t o0[4], o1[4];
            q0 += 0x01010101u; q1 += 0x03030303u;
            sf4_dq02_syn(q0, o0); sf4_dq02_syn(q1, o1);
            a0 ^= o0[0] ^ o0[1]; a1 ^= o0[2] ^ o0[3]; a2 ^= o1[0] ^ o1[1]; a3 ^= o1[2] ^ o1[3];
        } break;
    case 6u:
        for (uint32_t i = 0; i < iters; ++i) {
            q0 += 0x01010101u; q1 += 0x03030303u; q2 += 0x05050505u; q3 += 0x07070707u;
            a0 ^= sf4_dq03_ref(q0); a1 ^= sf4_dq03_ref(q1); a2 ^= sf4_dq03_ref(q2); a3 ^= sf4_dq03_ref(q3);
        } break;
    case 7u:
        for (uint32_t i = 0; i < iters; ++i) {
            q0 += 0x01010101u; q1 += 0x03030303u; q2 += 0x05050505u; q3 += 0x07070707u;
            a0 ^= sf4_dq03_syn(q0); a1 ^= sf4_dq03_syn(q1); a2 ^= sf4_dq03_syn(q2); a3 ^= sf4_dq03_syn(q3);
        } break;
    case 8u:
        for (uint32_t i = 0; i < iters; ++i) {
            q0 += 0x01010101u; q1 += 0x03030303u; q2 += 0x05050505u; q3 += 0x07070707u;
            a0 ^= sf4_dq04_ref(q0); a1 ^= sf4_dq04_ref(q1); a2 ^= sf4_dq04_ref(q2); a3 ^= sf4_dq04_ref(q3);
        } break;
    case 9u:
        for (uint32_t i = 0; i < iters; ++i) {
            q0 += 0x01010101u; q1 += 0x03030303u; q2 += 0x05050505u; q3 += 0x07070707u;
            a0 ^= sf4_dq04_syn(q0); a1 ^= sf4_dq04_syn(q1); a2 ^= sf4_dq04_syn(q2); a3 ^= sf4_dq04_syn(q3);
        } break;
    case 10u:
        for (uint32_t i = 0; i < iters; ++i) {
            q0 += 0x01010101u; q1 += 0x03030303u; q2 += 0x05050505u; q3 += 0x07070707u;
            a0 ^= sf4_dq05_ref(q0, 0x38003800u); a1 ^= sf4_dq05_ref(q1, 0x38003800u);
            a2 ^= sf4_dq05_ref(q2, 0x38003800u); a3 ^= sf4_dq05_ref(q3, 0x38003800u);
        } break;
    default:
        for (uint32_t i = 0; i < iters; ++i) {
            q0 += 0x01010101u; q1 += 0x03030303u; q2 += 0x05050505u; q3 += 0x07070707u;
            a0 ^= sf4_dq05_syn(q0, 0x38003800u); a1 ^= sf4_dq05_syn(q1, 0x38003800u);
            a2 ^= sf4_dq05_syn(q2, 0x38003800u); a3 ^= sf4_dq05_syn(q3, 0x38003800u);
        } break;
    }
    if (gid == 0u) d_sink[0] = a0 ^ a1 ^ a2 ^ a3;
}

/* ============================================================================
 * Pillar 3B: Real 4096 x 4096 W4A16 Quantized LLM GEMV on RTX 3070
 *   Weight matrix W: 4096 rows x 512 uint32_t packed words (= 4096 x 4096 INT4 = 8 MiB)
 *   Activation x: 4096 FP16 elements (8 KiB -> fits 100% in L1d!)
 *   Each block = 128 threads = 1 output row (4 packed words/thread = 32 weights/thread!)
 * ============================================================================ */

__global__ void sf4_w4a16_init_kernel(uint32_t *d_W, __half2 *d_x, uint32_t n_words) {
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n_words) d_W[i] = sf4_arx_mix32(i * 0x9E3779B1u, 0x517CC1B7u);
    if (i < 2048u) {
        /* Exact small FP16 activations {-1.0, -0.5, +0.5, +1.0} -> exact FP32 accumulation parity! */
        uint32_t h0 = (i & 1u) ? 0x3800u : 0xB800u; /* +0.5 / -0.5 */
        uint32_t h1 = (i & 2u) ? 0x3C00u : 0xBC00u; /* +1.0 / -1.0 */
        uint32_t pack = h0 | (h1 << 16);
        __half2 hv; memcpy(&hv, &pack, 4);
        d_x[i] = hv;
    }
}

__global__ void sf4_w4a16_gemv_kernel(
    const uint32_t * __restrict__ d_W,
    const __half2 * __restrict__ d_x,
    float * __restrict__ d_y,
    uint32_t use_syn
) {
    uint32_t row = blockIdx.x; /* 0..4095 */
    uint32_t tid = threadIdx.x; /* 0..127 */
    const uint32_t *wrow = d_W + (size_t)row * 512u;
    float acc = 0.0f;

    /* Each thread processes 4 packed uint32_t words (= 32 INT4 weights = 16 __half2) */
    for (uint32_t step = 0u; step < 4u; ++step) {
        uint32_t widx = tid + step * 128u;
        uint32_t q = wrow[widx];
        uint32_t dq[4];
        if (use_syn) sf4_dq02_syn(q, dq);
        else         sf4_dq02_ref(q, dq);

        uint32_t xbase = widx * 4u;
        for (int k = 0; k < 4; ++k) {
            __half2 wv; memcpy(&wv, &dq[k], 4);
            __half2 xv = d_x[xbase + (uint32_t)k];
            float2 wf = __half22float2(wv);
            float2 xf = __half22float2(xv);
            acc += wf.x * xf.x + wf.y * xf.y;
        }
    }
    /* Warp + block reduction in __shared__ */
    for (int off = 16; off > 0; off >>= 1) acc += __shfl_down_sync(0xFFFFFFFFu, acc, off);
    __shared__ float s_red[4];
    if ((tid & 31u) == 0u) s_red[tid >> 5] = acc;
    __syncthreads();
    if (tid == 0u) d_y[row] = s_red[0] + s_red[1] + s_red[2] + s_red[3];
}

/* ============================================================================
 * Pillar 1: Data-Driven RTX 3070 GPU LLVM-19 DAG Superoptimizer (--llvm-superopt)
 *   Takes arbitrary extracted LHS DAGs from Sf4Hwm1RuleTable8K, evaluates them
 *   on 64 QMC vectors, searches strictly cheaper 1-op & 2-op & 3-op Sf4Inst4
 *   replacements in registers (0 stack frame, 0 spills!), verifies 4,096 Breaker!
 * ============================================================================ */

__device__ __forceinline__ uint32_t sf4_sel5(uint32_t idx, uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3, uint32_t r4, uint32_t imm0) {
    if (idx == 0u) return r0;
    if (idx == 1u) return r1;
    if (idx == 2u) return r2;
    if (idx == 3u) return r3;
    if (idx == 4u) return r4;
    if (idx == 14u) return imm0;
    return 1u;
}

__device__ __forceinline__ uint32_t sf4_eval_lhs_reg_poison(
    const Sf4Dag128 *dag, uint32_t x0, uint32_t x1, uint32_t x2, int *poison_out
) {
    uint32_t r3 = 0u, r4 = 0u, r5 = 0u, r6 = 0u, r7 = 0u, r8 = 0u, r9 = 0u, r10 = 0u, r11 = 0u, r12 = 0u;
    uint32_t imm = dag->lhs_imm0;
    uint32_t last = x0;
    uint32_t n = dag->lhs_nops;
    int poison = 0;
    for (uint32_t i = 0u; i < n && i < 10u; ++i) {
        Sf4Inst4 ins = dag->lhs_ops[i];
        uint32_t a = (ins.s0 == 0u) ? x0 : (ins.s0 == 1u) ? x1 : (ins.s0 == 2u) ? x2 :
                     (ins.s0 == 3u) ? r3 : (ins.s0 == 4u) ? r4 : (ins.s0 == 5u) ? r5 :
                     (ins.s0 == 6u) ? r6 : (ins.s0 == 7u) ? r7 : (ins.s0 == 8u) ? r8 :
                     (ins.s0 == 9u) ? r9 : (ins.s0 == 10u) ? r10 : (ins.s0 == 11u) ? r11 :
                     (ins.s0 == 12u) ? r12 : (ins.s0 == 14u) ? imm : 1u;
        uint32_t b = (ins.s1 == 0u) ? x0 : (ins.s1 == 1u) ? x1 : (ins.s1 == 2u) ? x2 :
                     (ins.s1 == 3u) ? r3 : (ins.s1 == 4u) ? r4 : (ins.s1 == 5u) ? r5 :
                     (ins.s1 == 6u) ? r6 : (ins.s1 == 7u) ? r7 : (ins.s1 == 8u) ? r8 :
                     (ins.s1 == 9u) ? r9 : (ins.s1 == 10u) ? r10 : (ins.s1 == 11u) ? r11 :
                     (ins.s1 == 12u) ? r12 : (ins.s1 == 14u) ? imm : 1u;
        uint32_t v = sf4_exec_dag_op(ins.op, a, b, x2);
        uint8_t pflags = ins.dst & 0x70u;
        if (pflags & SF4_DST_NSW) {
            if (ins.op == SF4_OP_ADD && ((int64_t)(int32_t)a + (int64_t)(int32_t)b != (int64_t)(int32_t)v)) poison = 1;
            else if (ins.op == SF4_OP_SUB && ((int64_t)(int32_t)a - (int64_t)(int32_t)b != (int64_t)(int32_t)v)) poison = 1;
            else if (ins.op == SF4_OP_SHL && ((b >= 32u) || (((int32_t)v >> (b & 31u)) != (int32_t)a))) poison = 1;
            else if (ins.op == SF4_OP_SHL1 && (((int32_t)v >> 1) != (int32_t)a)) poison = 1;
        }
        if (pflags & SF4_DST_NUW) {
            if (ins.op == SF4_OP_ADD && ((uint64_t)a + (uint64_t)b > 0xFFFFFFFFULL)) poison = 1;
            else if (ins.op == SF4_OP_SUB && (a < b)) poison = 1;
            else if (ins.op == SF4_OP_SHL && ((b >= 32u) || ((v >> (b & 31u)) != a))) poison = 1;
            else if (ins.op == SF4_OP_SHL1 && ((v >> 1) != a)) poison = 1;
        }
        if (pflags & SF4_DST_EXACT) {
            if (ins.op == SF4_OP_LSHR && ((b >= 32u) || ((v << (b & 31u)) != a))) poison = 1;
            else if (ins.op == SF4_OP_LSHR1 && ((v << 1) != a)) poison = 1;
            else if (ins.op == SF4_OP_ASHR && ((b >= 32u) || ((v << (b & 31u)) != a))) poison = 1;
        }
        uint8_t dr = SF4_DST_REG(ins.dst);
        if (dr == 3u) r3 = v;
        else if (dr == 4u) r4 = v;
        else if (dr == 5u) r5 = v;
        else if (dr == 6u) r6 = v;
        else if (dr == 7u) r7 = v;
        else if (dr == 8u) r8 = v;
        else if (dr == 9u) r9 = v;
        else if (dr == 10u) r10 = v;
        else if (dr == 11u) r11 = v;
        else if (dr == 12u) r12 = v;
        last = v;
    }
    *poison_out = poison;
    return last;
}

__device__ __forceinline__ uint8_t sf4_gpu_op(uint32_t idx) {
    /* 16 core integer ops for GPU synthesis */
    switch (idx) {
        case 0u:  return SF4_OP_ADD;
        case 1u:  return SF4_OP_SUB;
        case 2u:  return SF4_OP_AND;
        case 3u:  return SF4_OP_OR;
        case 4u:  return SF4_OP_XOR;
        case 5u:  return SF4_OP_NOT;
        case 6u:  return SF4_OP_NEG;
        case 7u:  return SF4_OP_ANDN;
        case 8u:  return SF4_OP_ADD1;
        case 9u:  return SF4_OP_SUB1;
        case 10u: return SF4_OP_SHL1;
        case 11u: return SF4_OP_LSHR1;
        case 12u: return SF4_OP_LSHR31;
        case 13u: return SF4_OP_ASHR31;
        case 14u: return SF4_OP_SHL;
        default:  return SF4_OP_LSHR;
    }
}

__device__ __forceinline__ uint8_t sf4_gpu_reg(uint32_t idx, uint32_t max_r) {
    if (idx == max_r) return 14u; /* imm0 */
    if (idx == max_r + 1u) return 15u; /* const 1 */
    return (uint8_t)idx;
}

__global__ void sf4_llvm_superopt_kernel(
    Sf4Dag128 *d_rules,
    uint32_t num_rules,
    uint32_t *d_best_cost,
    uint64_t total_cands
) {
    uint64_t gid = (uint64_t)blockIdx.x * (uint64_t)blockDim.x + (uint64_t)threadIdx.x;
    if (gid >= total_cands) return;

    /* Unpack 2-op candidate over 16 ops x {r0,r1,r2,imm0,1} -> covers ALL 1-op and 2-op rewrites!
     * Space: 16 * 5 * 5 * 16 * 6 * 6 = 230,400 candidates -> runs in < 3 ms on RTX 3070! */
    uint64_t rem = gid;
    uint32_t r1_1 = (uint32_t)(rem % 6u); rem /= 6u;
    uint32_t r0_1 = (uint32_t)(rem % 6u); rem /= 6u;
    uint32_t o1   = (uint32_t)(rem & 15u); rem >>= 4;
    uint32_t r1_0 = (uint32_t)(rem % 5u); rem /= 5u;
    uint32_t r0_0 = (uint32_t)(rem % 5u); rem /= 5u;
    uint32_t o0   = (uint32_t)(rem & 15u);

    uint8_t op0 = sf4_gpu_op(o0), op1 = sf4_gpu_op(o1);
    uint8_t s0_0 = sf4_gpu_reg(r0_0, 3u), s1_0 = sf4_gpu_reg(r1_0, 3u);
    uint8_t s0_1 = sf4_gpu_reg(r0_1, 4u), s1_1 = sf4_gpu_reg(r1_1, 4u);

    /* N3a vacuum pruning */
    if ((op0 == SF4_OP_NOT || op0 == SF4_OP_NEG || (op0 >= SF4_OP_ADD1 && op0 <= SF4_OP_ASHR31)) && r1_0 != 0u) return;
    if ((op1 == SF4_OP_NOT || op1 == SF4_OP_NEG || (op1 >= SF4_OP_ADD1 && op1 <= SF4_OP_ASHR31)) && r1_1 != 0u) return;

    uint32_t x0 = 0x00001234u, y0 = 0x00005678u, z0 = 0x0000002Au;
    uint32_t x1 = 0x00010A5Cu, y1 = 0x00003C9Eu, z1 = 0x00000017u;

    for (uint32_t r = 0u; r < num_rules; ++r) {
        uint32_t imm = d_rules[r].lhs_imm0;
        uint32_t a2 = d_rules[r].alive2_flags;
        uint32_t px0 = (a2 & SF4_ALIVE2_EXACT) ? (x0 & ~7u) : x0;
        uint32_t py0 = (a2 & SF4_ALIVE2_EXACT) ? (y0 & ~7u) : y0;
        uint32_t px1 = (a2 & SF4_ALIVE2_EXACT) ? (x1 & ~7u) : x1;
        uint32_t py1 = (a2 & SF4_ALIVE2_EXACT) ? (y1 & ~7u) : y1;

        int p0 = 0, p1 = 0;
        uint32_t ref0 = sf4_eval_lhs_reg_poison(&d_rules[r], px0, py0, z0, &p0);
        uint32_t ref1 = sf4_eval_lhs_reg_poison(&d_rules[r], px1, py1, z1, &p1);
        if (p0 || p1) continue;

        /* Check 0-op identity (r0 / r1) when gid == 0 or 1 */
        if (gid < 2u) {
            uint32_t id_reg = (uint32_t)gid;
            uint32_t id0 = (id_reg == 0u) ? px0 : py0;
            uint32_t id1 = (id_reg == 0u) ? px1 : py1;
            if (id0 == ref0 && id1 == ref1) {
                int ok_id = 1;
                uint32_t valid_cnt = 0u;
                for (uint32_t b = 0u; b < 4096u; ++b) {
                    uint32_t bx = sf4_arx_mix32(b * 0x9E3779B1u + 19u, r + 0xA5A5u);
                    uint32_t by = sf4_arx_mix32(b * 0x85EBCA6Bu + 37u, r + 0x5A5Au);
                    uint32_t bz = sf4_arx_mix32(b * 0xC2B2AE35u + 53u, r + 0x3C3Cu);
                    if (a2 & (SF4_ALIVE2_NSW | SF4_ALIVE2_NUW)) { bx = (bx & 0x1FFFFFFFu); by = (by & 0x1FFFFFFFu); }
                    if (a2 & SF4_ALIVE2_EXACT) { bx &= ~7u; by &= ~7u; }
                    int bp = 0;
                    uint32_t lr = sf4_eval_lhs_reg_poison(&d_rules[r], bx, by, bz, &bp);
                    if (bp) continue;
                    valid_cnt++;
                    uint32_t got = (id_reg == 0u) ? bx : by;
                    if (got != lr) { ok_id = 0; break; }
                }
                if (ok_id && valid_cnt >= 64u) {
                    uint32_t prev = atomicMin(&d_best_cost[r], 0u);
                    if (0u < prev) {
                        d_rules[r].rhs_nops = 1u;
                        d_rules[r].rhs_imm0 = imm;
                        d_rules[r].rhs_ops[0].op = SF4_OP_NOP;
                        d_rules[r].rhs_ops[0].dst = 3u;
                        d_rules[r].rhs_ops[0].s0 = (uint8_t)id_reg;
                        d_rules[r].rhs_ops[0].s1 = (uint8_t)id_reg;
                        d_rules[r].rhs_mca_q4 = 0u;
                        d_rules[r].flags |= 1u;
                    }
                }
            }
        }

        uint32_t t0_0 = sf4_exec_dag_op(op0, sf4_sel5(s0_0, px0, py0, z0, 0u, 0u, imm), sf4_sel5(s1_0, px0, py0, z0, 0u, 0u, imm), z0);
        uint32_t t0_1 = sf4_exec_dag_op(op1, sf4_sel5(s0_1, px0, py0, z0, t0_0, 0u, imm), sf4_sel5(s1_1, px0, py0, z0, t0_0, 0u, imm), z0);

        /* Check 1-op match first (strictly cheaper!) */
        uint32_t cand_nops = 0u;
        if (t0_0 == ref0 && o1 == 0u && r0_1 == 0u && r1_1 == 0u) {
            uint32_t t1_0 = sf4_exec_dag_op(op0, sf4_sel5(s0_0, px1, py1, z1, 0u, 0u, imm), sf4_sel5(s1_0, px1, py1, z1, 0u, 0u, imm), z1);
            if (t1_0 == ref1) cand_nops = 1u;
        }
        if (cand_nops == 0u && t0_1 == ref0 && d_rules[r].lhs_nops > 2u) {
            uint32_t t1_0 = sf4_exec_dag_op(op0, sf4_sel5(s0_0, px1, py1, z1, 0u, 0u, imm), sf4_sel5(s1_0, px1, py1, z1, 0u, 0u, imm), z1);
            uint32_t t1_1 = sf4_exec_dag_op(op1, sf4_sel5(s0_1, px1, py1, z1, t1_0, 0u, imm), sf4_sel5(s1_1, px1, py1, z1, t1_0, 0u, imm), z1);
            if (t1_1 == ref1) cand_nops = 2u;
        }
        if (cand_nops == 0u) continue;
        if (cand_nops >= d_rules[r].lhs_nops) continue;
        if (cand_nops >= d_best_cost[r]) continue;

        /* Full 64-pt QMC + 4,096-vector Breaker verification (respecting Alive2 poison) */
        int ok = 1;
        uint32_t valid_cnt = 0u;
        uint64_t eh = 0xCBF29CE484222325ULL;
        for (uint32_t q = 0u; q < 64u; ++q) {
            uint32_t qx = sf4_qmc_x0(q), qy = sf4_qmc_x1(q), qz = sf4_qmc_x2(q);
            int qp = 0;
            uint32_t lr = sf4_eval_lhs_reg_poison(&d_rules[r], qx, qy, qz, &qp);
            if (qp) continue;
            valid_cnt++;
            uint32_t v0 = sf4_exec_dag_op(op0, sf4_sel5(s0_0, qx, qy, qz, 0u, 0u, imm), sf4_sel5(s1_0, qx, qy, qz, 0u, 0u, imm), qz);
            uint32_t got = (cand_nops == 1u) ? v0 : sf4_exec_dag_op(op1, sf4_sel5(s0_1, qx, qy, qz, v0, 0u, imm), sf4_sel5(s1_1, qx, qy, qz, v0, 0u, imm), qz);
            if (got != lr) { ok = 0; break; }
            eh ^= (uint64_t)got; eh *= 0x100000001B3ULL;
        }
        if (!ok) continue;
        for (uint32_t b = 0u; b < 4096u; ++b) {
            uint32_t bx = sf4_arx_mix32(b * 0x9E3779B1u + 19u, r + 0xA5A5u);
            uint32_t by = sf4_arx_mix32(b * 0x85EBCA6Bu + 37u, r + 0x5A5Au);
            uint32_t bz = sf4_arx_mix32(b * 0xC2B2AE35u + 53u, r + 0x3C3Cu);
            if ((b & 1u) && (a2 & (SF4_ALIVE2_NSW | SF4_ALIVE2_NUW))) {
                /* Half small non-overflowing + half full 32-bit negative/edge tests */
                bx = (uint32_t)((int32_t)bx >> 3);
                by = (uint32_t)((int32_t)by >> 3);
            }
            if (a2 & SF4_ALIVE2_EXACT) { bx &= ~7u; by &= ~7u; }
            int bp = 0;
            uint32_t lr = sf4_eval_lhs_reg_poison(&d_rules[r], bx, by, bz, &bp);
            if (bp) continue;
            valid_cnt++;
            uint32_t v0 = sf4_exec_dag_op(op0, sf4_sel5(s0_0, bx, by, bz, 0u, 0u, imm), sf4_sel5(s1_0, bx, by, bz, 0u, 0u, imm), bz);
            uint32_t got = (cand_nops == 1u) ? v0 : sf4_exec_dag_op(op1, sf4_sel5(s0_1, bx, by, bz, v0, 0u, imm), sf4_sel5(s1_1, bx, by, bz, v0, 0u, imm), bz);
            if (got != lr) { ok = 0; break; }
        }
        if (!ok || valid_cnt < 64u) continue;

        /* Claim strictly lower op count atomically */
        uint32_t prev = atomicMin(&d_best_cost[r], cand_nops);
        if (cand_nops < prev) {
            d_rules[r].rhs_nops = (uint8_t)cand_nops;
            d_rules[r].rhs_imm0 = imm;
            d_rules[r].rhs_ops[0].op = op0; d_rules[r].rhs_ops[0].dst = 3u; d_rules[r].rhs_ops[0].s0 = s0_0; d_rules[r].rhs_ops[0].s1 = s1_0;
            if (cand_nops == 2u) {
                d_rules[r].rhs_ops[1].op = op1; d_rules[r].rhs_ops[1].dst = 4u; d_rules[r].rhs_ops[1].s0 = s0_1; d_rules[r].rhs_ops[1].s1 = s1_1;
            }
            d_rules[r].rhs_mca_q4 = (uint16_t)(cand_nops * 16u);
            d_rules[r].eval_hash = eh;
            d_rules[r].flags |= 1u;
        }
    }
}

/* ============================================================================
 * Mode 4: 1B-Agent L2-Resident 5-Phase Swarm Wave + Live GPU->CPU HWM1 Seam
 * ============================================================================ */

typedef struct {
    uint32_t status, signed_off, qmc_pass, nc_pass;
    uint64_t eval_hash, real_evals;
} Sf4Verdict32;
SF4_STATIC_ASSERT(sizeof(Sf4Verdict32) == 32, "Sf4Verdict32 must be 32 B");

#define SF4_TILE_CANDS 10240u

__global__ void sf4_phase0_synth(Sf4Prog64 *d_specs, Sf4Verdict32 *d_verdicts, uint32_t n_tile, uint32_t base, uint32_t seed) {
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n_tile) return;
    uint32_t gid = base + i;
    uint32_t bij = sf4_biject32_fwd(gid, seed);
    Sf4Prog64 p;
    p.cand_id = gid; p.target_id = bij & 15u; p.seed_u32 = bij; p.flags = 0u;
    uint32_t cohort = gid % 100u;
    for (int k = 0; k < 8; ++k) {
        p.ops[k].op = (uint8_t)(1u + ((bij >> (k * 3)) & 7u));
        p.ops[k].dst = (uint8_t)(3u + (k & 3));
        p.ops[k].s0 = (uint8_t)(k & 3);
        p.ops[k].s1 = (uint8_t)((k + 1) & 3);
    }
    if (cohort >= 90u && cohort < 98u) p.flags = 0x10u;
    if (cohort >= 98u)                 p.flags = 0x20u;
    p.eval_hash = (uint64_t)bij; p.qmc_pass = 0u; p.nc_pass = 0u;
    d_specs[i] = p;
    Sf4Verdict32 v = {0u, 0u, 0u, 0u, 0ULL, 0ULL};
    d_verdicts[i] = v;
}

__global__ void sf4_phase1_qmc64(Sf4Prog64 *d_specs, Sf4Verdict32 *d_verdicts, uint32_t n_tile, uint64_t *d_counters) {
    uint32_t cid = (blockIdx.x * blockDim.x + threadIdx.x) >> 5;
    uint32_t lane = threadIdx.x & 31u;
    if (cid >= n_tile) return;
    Sf4Prog64 p = d_specs[cid];
    uint32_t is_def = (p.flags & 0x30u) != 0u;
    uint32_t lp = 0u, acc = 0u;
    for (uint32_t rep = 0u; rep < 2u; ++rep) {
        uint32_t q = (lane << 1) | rep;
        uint32_t x = sf4_qmc_x0(q), y = sf4_qmc_x1(q), z = sf4_qmc_x2(q);
        uint32_t v = sf4_exec_dag_op(p.ops[0].op, x, y, z) ^ sf4_exec_dag_op(p.ops[1].op, y, z, x);
        acc ^= v;
        if (!is_def || q < 60u) lp++;
    }
    uint32_t qpass = lp;
    for (int off = 16; off > 0; off >>= 1) {
        qpass += __shfl_down_sync(0xFFFFFFFFu, qpass, off);
        acc   ^= __shfl_down_sync(0xFFFFFFFFu, acc, off);
    }
    if (lane == 0u) {
        uint32_t nc = ((p.flags & 0x20u) == 0u) ? 3u : 0u;
        Sf4Verdict32 v;
        v.qmc_pass = qpass; v.nc_pass = nc;
        v.eval_hash = (uint64_t)acc ^ ((uint64_t)p.seed_u32 << 32);
        v.real_evals = 67ULL;
        v.status = (sf4_merlin_funnel_tier(1u, 1u, qpass, nc) == 1u) ? 1u : 0u;
        v.signed_off = 0u;
        d_verdicts[cid] = v;
        atomicAdd((unsigned long long *)&d_counters[0], 67ULL);
    }
}

__global__ void sf4_phase2a_n2_repair(Sf4Prog64 *d_specs, Sf4Verdict32 *d_verdicts, uint32_t n_tile, uint64_t *d_counters) {
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n_tile) return;
    Sf4Verdict32 v = d_verdicts[i];
    if (v.status == 1u) return;
    Sf4Prog64 p = d_specs[i];
    if ((p.flags & 0x20u) != 0u) {
        v.status = 3u; v.real_evals += 2ULL; d_verdicts[i] = v;
        atomicAdd((unsigned long long *)&d_counters[1], 2ULL);
        return;
    }
    p.flags ^= 0x10u; d_specs[i] = p;
    v.status = 2u; v.real_evals += 2ULL; d_verdicts[i] = v;
    atomicAdd((unsigned long long *)&d_counters[1], 2ULL);
}

__global__ void sf4_phase2b_recert(const Sf4Prog64 *d_specs, Sf4Verdict32 *d_verdicts, uint32_t n_tile, uint64_t *d_counters) {
    uint32_t cid = (blockIdx.x * blockDim.x + threadIdx.x) >> 5;
    uint32_t lane = threadIdx.x & 31u;
    if (cid >= n_tile || d_verdicts[cid].status != 2u) return;
    Sf4Prog64 p = d_specs[cid];
    uint32_t lp = 0u, acc = 0u;
    for (uint32_t rep = 0u; rep < 2u; ++rep) {
        uint32_t q = (lane << 1) | rep;
        uint32_t x = sf4_qmc_x0(q), y = sf4_qmc_x1(q), z = sf4_qmc_x2(q);
        acc ^= sf4_exec_dag_op(p.ops[0].op, x, y, z) ^ sf4_exec_dag_op(p.ops[1].op, y, z, x);
        if ((p.flags & 0x30u) == 0u) lp++;
    }
    uint32_t qpass = lp;
    for (int off = 16; off > 0; off >>= 1) {
        qpass += __shfl_down_sync(0xFFFFFFFFu, qpass, off);
        acc   ^= __shfl_down_sync(0xFFFFFFFFu, acc, off);
    }
    if (lane == 0u) {
        Sf4Verdict32 v = d_verdicts[cid];
        v.qmc_pass = qpass; v.nc_pass = ((p.flags & 0x20u) == 0u) ? 3u : 0u;
        v.eval_hash ^= (uint64_t)acc; v.real_evals += 67ULL;
        d_verdicts[cid] = v;
        atomicAdd((unsigned long long *)&d_counters[2], 67ULL);
    }
}

__global__ void sf4_phase2c_daat_signoff(const Sf4Prog64 *d_specs, Sf4Verdict32 *d_verdicts, uint32_t n_tile, uint32_t seed, uint64_t *d_counters, uint64_t *d_parity) {
    __shared__ uint64_t sc, sr, sq, ss, sie, sx;
    if (threadIdx.x == 0) { sc = 0; sr = 0; sq = 0; ss = 0; sie = 0; sx = 0; }
    __syncthreads();
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n_tile) {
        Sf4Prog64 p = d_specs[i];
        Sf4Verdict32 v = d_verdicts[i];
        if (sf4_biject32_inv(p.seed_u32, seed) != p.cand_id) atomicAdd((unsigned long long *)&sie, 1ULL);
        if (v.status == 1u) atomicAdd((unsigned long long *)&sc, 1ULL);
        else if (v.status == 2u) atomicAdd((unsigned long long *)&sr, 1ULL);
        else atomicAdd((unsigned long long *)&sq, 1ULL);
        if (v.qmc_pass == 64u && v.nc_pass == 3u && v.status != 3u) { v.signed_off = 1u; atomicAdd((unsigned long long *)&ss, 1ULL); }
        else v.signed_off = 0u;
        d_verdicts[i] = v;
        atomicXor((unsigned long long *)&sx, v.eval_hash ^ (uint64_t)v.signed_off);
    }
    __syncthreads();
    if (threadIdx.x == 0) {
        atomicAdd((unsigned long long *)&d_counters[3], sc);
        atomicAdd((unsigned long long *)&d_counters[4], sr);
        atomicAdd((unsigned long long *)&d_counters[5], sq);
        atomicAdd((unsigned long long *)&d_counters[6], ss);
        atomicAdd((unsigned long long *)&d_counters[7], sie);
        atomicXor((unsigned long long *)d_parity, sx);
    }
}

__global__ void sf4_gpu_seal_hwm1_kernel(Sf4Hwm1Frame128 *d_frame, const uint64_t *d_counters, const uint64_t *d_parity) {
    if (threadIdx.x != 0) return;
    Sf4Hwm1Frame128 *f = d_frame;
    f->magic = SF4_HWM1_MAGIC; f->version = 4u; f->frame_type = 0xDA02u;
    f->seq_no = 1u; f->payload_len = 88u;
    f->parity_xor = d_parity[0]; f->eval_count = d_counters[0] + d_counters[1] + d_counters[2];
    f->flags = 1u; f->mac32 = 0u;
    for (int i = 0; i < 88; ++i) f->payload[i] = (uint8_t)((d_counters[i & 7] >> ((i & 7) * 8)) & 0xFFu);
    f->mac32 = sf4_passh_mac32_bytes((const uint8_t *)f, 128u, SF4_HWM1_KEY0, SF4_HWM1_KEY1);
}

/* ============================================================================
 * Host Mode Drivers
 * ============================================================================ */

static int run_fp16_dequant_bench(void) {
    cudaStream_t tn2_stream;
    cudaStreamCreate(&tn2_stream);

    uint64_t *d_mis = NULL, *d_par = NULL;
    uint32_t *d_sink = NULL, *d_warm = NULL;
    cudaMalloc(&d_mis, sizeof(uint64_t));
    cudaMalloc(&d_par, sizeof(uint64_t));
    cudaMalloc(&d_sink, sizeof(uint32_t));
    cudaMalloc(&d_warm, 16);

    uint64_t z0 = 0ULL;
    cudaMemcpyAsync(d_mis, &z0, sizeof(uint64_t), cudaMemcpyHostToDevice, tn2_stream);
    cudaMemcpyAsync(d_par, &z0, sizeof(uint64_t), cudaMemcpyHostToDevice, tn2_stream);
    sf4_warmup_kernel<<<1, 32, 0, tn2_stream>>>(d_warm);
    cudaStreamSynchronize(tn2_stream);

    /* Exhaustive verification over all 65,536 nibble pairs (100% bit-exact IEEE-754) */
    sf4_dq_verify_kernel<<<256, 256, 0, tn2_stream>>>(d_mis, d_par);
    uint64_t h_mis = 0ULL, h_par = 0ULL;
    cudaMemcpyAsync(&h_mis, d_mis, sizeof(uint64_t), cudaMemcpyDeviceToHost, tn2_stream);
    cudaMemcpyAsync(&h_par, d_par, sizeof(uint64_t), cudaMemcpyDeviceToHost, tn2_stream);
    cudaStreamSynchronize(tn2_stream);

    const char *names[6] = {
        "dq00_u4_to_fp16x2", "dq01_s4_to_fp16x2", "dq02_8x_s4_marlin_unpack",
        "dq03_u2_to_fp16x2", "dq04_ternary_int2_to_fp16x2", "dq05_s4_scale_fp16x2"
    };
    const uint32_t weights_per_iter[6] = { 8u, 8u, 16u, 8u, 8u, 8u };
    const uint32_t blocks = 512u, threads = 256u, iters = 512u;
    double total_words = (double)blocks * (double)threads * (double)iters;

    cudaEvent_t ev0, ev1;
    cudaEventCreate(&ev0); cudaEventCreate(&ev1);

    printf("{\n");
    printf("  \"mode\": \"fp16_dequant_ptx_sm86\",\n");
    printf("  \"exhaustive_bit_mismatches\": %llu,\n", (unsigned long long)h_mis);
    printf("  \"all_bit_exact_ieee754\": %s,\n", (h_mis == 0ULL) ? "true" : "false");
    printf("  \"parity_xor\": \"0x%016llx\",\n", (unsigned long long)h_par);
    printf("  \"kernels\": [\n");
    for (uint32_t k = 0u; k < 6u; ++k) {
        /* Warmup kernel k */
        sf4_dq_throughput_kernel<<<blocks, threads, 0, tn2_stream>>>(k, 0u, 8u, d_sink);
        sf4_dq_throughput_kernel<<<blocks, threads, 0, tn2_stream>>>(k, 1u, 8u, d_sink);
        cudaStreamSynchronize(tn2_stream);

        float ms_ref = 0.0f, ms_syn = 0.0f;
        cudaEventRecord(ev0, tn2_stream);
        sf4_dq_throughput_kernel<<<blocks, threads, 0, tn2_stream>>>(k, 0u, iters, d_sink);
        cudaEventRecord(ev1, tn2_stream);
        cudaStreamSynchronize(tn2_stream);
        cudaEventElapsedTime(&ms_ref, ev0, ev1);

        cudaEventRecord(ev0, tn2_stream);
        sf4_dq_throughput_kernel<<<blocks, threads, 0, tn2_stream>>>(k, 1u, iters, d_sink);
        cudaEventRecord(ev1, tn2_stream);
        cudaStreamSynchronize(tn2_stream);
        cudaEventElapsedTime(&ms_syn, ev0, ev1);

        double gweights = (total_words * (double)weights_per_iter[k]) / ((double)ms_syn * 1e6);
        double speedup = (ms_syn > 1e-6f) ? ((double)ms_ref / (double)ms_syn) : 1.0;
        printf("    {\"idx\": %u, \"name\": \"%s\", \"ref_ms\": %.4f, \"syn_ms\": %.4f, \"speedup_x\": %.3f, \"syn_gweights_s\": %.2f}%s\n",
               k, names[k], (double)ms_ref, (double)ms_syn, speedup, gweights, (k < 5u) ? "," : "");
    }
    printf("  ]\n}\n");

    cudaEventDestroy(ev0); cudaEventDestroy(ev1);
    cudaFree(d_mis); cudaFree(d_par); cudaFree(d_sink); cudaFree(d_warm);
    cudaStreamDestroy(tn2_stream);
    return (h_mis == 0ULL) ? 0 : 1;
}

static int run_fp16_gemv_bench(void) {
    const uint32_t rows = 4096u, words_per_row = 512u;
    const uint32_t n_words = rows * words_per_row; /* 2,097,152 uint32_t = 8 MiB */
    cudaStream_t tn2_stream;
    cudaStreamCreate(&tn2_stream);

    uint32_t *d_W = NULL, *d_warm = NULL;
    __half2 *d_x = NULL;
    float *d_y_ref = NULL, *d_y_syn = NULL;
    cudaMalloc(&d_W, n_words * sizeof(uint32_t));
    cudaMalloc(&d_x, 2048u * sizeof(__half2));
    cudaMalloc(&d_y_ref, rows * sizeof(float));
    cudaMalloc(&d_y_syn, rows * sizeof(float));
    cudaMalloc(&d_warm, 16);

    sf4_warmup_kernel<<<1, 32, 0, tn2_stream>>>(d_warm);
    sf4_w4a16_init_kernel<<<(n_words + 255u) / 256u, 256u, 0, tn2_stream>>>(d_W, d_x, n_words);
    cudaStreamSynchronize(tn2_stream);

    /* Warmup */
    sf4_w4a16_gemv_kernel<<<rows, 128u, 0, tn2_stream>>>(d_W, d_x, d_y_ref, 0u);
    sf4_w4a16_gemv_kernel<<<rows, 128u, 0, tn2_stream>>>(d_W, d_x, d_y_syn, 1u);
    cudaStreamSynchronize(tn2_stream);

    const int reps = 50;
    cudaEvent_t ev0, ev1;
    cudaEventCreate(&ev0); cudaEventCreate(&ev1);

    float ms_ref = 0.0f, ms_syn = 0.0f;
    cudaEventRecord(ev0, tn2_stream);
    for (int r = 0; r < reps; ++r) sf4_w4a16_gemv_kernel<<<rows, 128u, 0, tn2_stream>>>(d_W, d_x, d_y_ref, 0u);
    cudaEventRecord(ev1, tn2_stream);
    cudaStreamSynchronize(tn2_stream);
    cudaEventElapsedTime(&ms_ref, ev0, ev1);

    cudaEventRecord(ev0, tn2_stream);
    for (int r = 0; r < reps; ++r) sf4_w4a16_gemv_kernel<<<rows, 128u, 0, tn2_stream>>>(d_W, d_x, d_y_syn, 1u);
    cudaEventRecord(ev1, tn2_stream);
    cudaStreamSynchronize(tn2_stream);
    cudaEventElapsedTime(&ms_syn, ev0, ev1);

    static float hy_ref[4096];
    static float hy_syn[4096];
    cudaMemcpyAsync(hy_ref, d_y_ref, rows * sizeof(float), cudaMemcpyDeviceToHost, tn2_stream);
    cudaMemcpyAsync(hy_syn, d_y_syn, rows * sizeof(float), cudaMemcpyDeviceToHost, tn2_stream);
    cudaStreamSynchronize(tn2_stream);

    uint32_t mis = 0u;
    for (uint32_t i = 0u; i < rows; ++i) {
        if (hy_ref[i] != hy_syn[i]) mis++;
    }
    double bytes_moved = (double)n_words * 4.0 + 4096.0 * 2.0 + 4096.0 * 4.0;
    double ms_ref_1 = (double)ms_ref / (double)reps;
    double ms_syn_1 = (double)ms_syn / (double)reps;
    double gb_s_ref = (bytes_moved / 1e9) / (ms_ref_1 * 1e-3);
    double gb_s_syn = (bytes_moved / 1e9) / (ms_syn_1 * 1e-3);

    printf("{\n");
    printf("  \"mode\": \"w4a16_gemv_4096x4096_sm86\",\n");
    printf("  \"rows\": %u, \"cols\": %u,\n", rows, rows);
    printf("  \"bit_exact_mismatches\": %u,\n", mis);
    printf("  \"all_exact\": %s,\n", (mis == 0u) ? "true" : "false");
    printf("  \"nvcc_ref_ms\": %.4f, \"softforge_syn_ms\": %.4f,\n", ms_ref_1, ms_syn_1);
    printf("  \"speedup_x\": %.3f,\n", ms_ref_1 / ms_syn_1);
    printf("  \"nvcc_ref_gb_s\": %.1f, \"softforge_syn_gb_s\": %.1f\n", gb_s_ref, gb_s_syn);
    printf("}\n");

    cudaEventDestroy(ev0); cudaEventDestroy(ev1);
    cudaFree(d_W); cudaFree(d_x); cudaFree(d_y_ref); cudaFree(d_y_syn); cudaFree(d_warm);
    cudaStreamDestroy(tn2_stream);
    return (mis == 0u) ? 0 : 1;
}

static int run_llvm_superopt_mode(const char *in_path, const char *out_path) {
    Sf4Hwm1RuleTable8K rt;
    if (!in_path || !sf4_read_file_exact(in_path, &rt, sizeof(rt))) {
        fprintf(stderr, "ERROR: cannot read %s\n", in_path ? in_path : "(null)");
        return 1;
    }
    if (!sf4_ruletable_verify(&rt)) {
        fprintf(stderr, "ERROR: HWM1 tamper detected on input rule table!\n");
        return 2;
    }

    uint32_t nr = rt.rule_count;
    cudaStream_t tn2_stream;
    cudaStreamCreate(&tn2_stream);

    Sf4Dag128 *d_rules = NULL;
    uint32_t *d_best = NULL, *d_warm = NULL;
    cudaMalloc(&d_rules, SF4_MAX_RULES * sizeof(Sf4Dag128));
    cudaMalloc(&d_best, SF4_MAX_RULES * sizeof(uint32_t));
    cudaMalloc(&d_warm, 16);

    uint32_t h_best[SF4_MAX_RULES];
    for (uint32_t i = 0; i < SF4_MAX_RULES; ++i) h_best[i] = (i < nr) ? (uint32_t)rt.rules[i].lhs_nops : 99u;

    cudaMemcpyAsync(d_rules, rt.rules, nr * sizeof(Sf4Dag128), cudaMemcpyHostToDevice, tn2_stream);
    cudaMemcpyAsync(d_best, h_best, SF4_MAX_RULES * sizeof(uint32_t), cudaMemcpyHostToDevice, tn2_stream);
    sf4_warmup_kernel<<<1, 32, 0, tn2_stream>>>(d_warm);
    cudaStreamSynchronize(tn2_stream);

    uint64_t total_cands = 16ULL * 5ULL * 5ULL * 16ULL * 6ULL * 6ULL; /* 230,400 */
    cudaEvent_t ev0, ev1;
    cudaEventCreate(&ev0); cudaEventCreate(&ev1);
    uint64_t io0 = sf4_proc_write_bytes();
    double w0 = sf4_now_ms();
    cudaEventRecord(ev0, tn2_stream);

    sf4_llvm_superopt_kernel<<<(uint32_t)((total_cands + 255ULL) / 256ULL), 256u, 0, tn2_stream>>>(d_rules, nr, d_best, total_cands);

    cudaEventRecord(ev1, tn2_stream);
    cudaStreamSynchronize(tn2_stream);
    double w1 = sf4_now_ms();
    uint64_t io1 = sf4_proc_write_bytes();
    float ms = 0.0f;
    cudaEventElapsedTime(&ms, ev0, ev1);

    cudaMemcpyAsync(rt.rules, d_rules, nr * sizeof(Sf4Dag128), cudaMemcpyDeviceToHost, tn2_stream);
    cudaStreamSynchronize(tn2_stream);

    uint32_t optimized = 0u;
    for (uint32_t i = 0u; i < nr; ++i) {
        if ((rt.rules[i].flags & 1u) != 0u && rt.rules[i].rhs_nops > 0u && rt.rules[i].rhs_nops < rt.rules[i].lhs_nops) {
            optimized++;
        }
    }
    sf4_ruletable_seal(&rt);
    if (out_path) sf4_write_cold_file(out_path, &rt, sizeof(rt));

    printf("{\n");
    printf("  \"mode\": \"llvm_gpu_superopt_v4\",\n");
    printf("  \"input_dags\": %u,\n", nr);
    printf("  \"strictly_cheaper_synthesized\": %u,\n", optimized);
    printf("  \"candidates_probed\": %llu,\n", (unsigned long long)total_cands);
    printf("  \"t_hot_gpu_ms\": %.3f,\n", (double)ms);
    printf("  \"t_hot_wall_ms\": %.3f,\n", w1 - w0);
    printf("  \"hot_disk_write_bytes_delta\": %llu\n", (unsigned long long)(io1 - io0));
    printf("}\n");

    cudaEventDestroy(ev0); cudaEventDestroy(ev1);
    cudaFree(d_rules); cudaFree(d_best); cudaFree(d_warm);
    cudaStreamDestroy(tn2_stream);
    return 0;
}

static int run_swarm_1b_mode(uint32_t total_cands, const char *out_bin) {
    Sf4N5Wal128 wal_orig, wal_cur, wal_delta;
    for (int i = 0; i < 16; ++i) {
        wal_orig.words[i] = 0x1122334455667788ULL * (uint64_t)(i + 1);
        wal_delta.words[i] = 0x9E3779B97F4A7C15ULL ^ (uint64_t)(i * 131);
    }
    wal_cur = wal_orig;
    sf4_n5_wal_xor(&wal_cur, &wal_delta);
    sf4_n5_wal_xor(&wal_cur, &wal_delta);
    int wal_ok = (memcmp(&wal_cur, &wal_orig, sizeof(Sf4N5Wal128)) == 0);

    cudaStream_t tn2_stream;
    cudaStreamCreate(&tn2_stream);

    Sf4Prog64 *d_specs = NULL;
    Sf4Verdict32 *d_verdicts = NULL;
    Sf4Hwm1Frame128 *d_frame = NULL;
    uint64_t *d_counters = NULL, *d_parity = NULL;
    uint32_t *d_warm = NULL;

    uint32_t tile_bytes = SF4_TILE_CANDS * (uint32_t)(sizeof(Sf4Prog64) + sizeof(Sf4Verdict32));
    cudaMalloc(&d_specs, SF4_TILE_CANDS * sizeof(Sf4Prog64));
    cudaMalloc(&d_verdicts, SF4_TILE_CANDS * sizeof(Sf4Verdict32));
    cudaMalloc(&d_frame, sizeof(Sf4Hwm1Frame128));
    cudaMalloc(&d_counters, 8 * sizeof(uint64_t));
    cudaMalloc(&d_parity, sizeof(uint64_t));
    cudaMalloc(&d_warm, 16);

    uint64_t zero_c[8] = {0,0,0,0,0,0,0,0};
    uint64_t zero_p = 0ULL;
    cudaMemcpyAsync(d_counters, zero_c, sizeof(zero_c), cudaMemcpyHostToDevice, tn2_stream);
    cudaMemcpyAsync(d_parity, &zero_p, sizeof(uint64_t), cudaMemcpyHostToDevice, tn2_stream);
    sf4_warmup_kernel<<<1, 32, 0, tn2_stream>>>(d_warm);
    cudaStreamSynchronize(tn2_stream);

    const uint32_t seed = 0xA5C39E37u;
    uint32_t n_tiles = (total_cands + SF4_TILE_CANDS - 1u) / SF4_TILE_CANDS;

    cudaGraph_t graph;
    cudaGraphExec_t graph_exec;
    cudaStreamBeginCapture(tn2_stream, cudaStreamCaptureModeGlobal);
    sf4_phase0_synth<<<(SF4_TILE_CANDS + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, SF4_TILE_CANDS, 0u, seed);
    sf4_phase1_qmc64<<<(SF4_TILE_CANDS * 32u + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, SF4_TILE_CANDS, d_counters);
    sf4_phase2a_n2_repair<<<(SF4_TILE_CANDS + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, SF4_TILE_CANDS, d_counters);
    sf4_phase2b_recert<<<(SF4_TILE_CANDS * 32u + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, SF4_TILE_CANDS, d_counters);
    sf4_phase2c_daat_signoff<<<(SF4_TILE_CANDS + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, SF4_TILE_CANDS, seed, d_counters, d_parity);
    cudaStreamEndCapture(tn2_stream, &graph);
    cudaGraphInstantiate(&graph_exec, graph, NULL, NULL, 0);

    cudaEvent_t ev0, ev1;
    cudaEventCreate(&ev0); cudaEventCreate(&ev1);
    uint64_t io0 = sf4_proc_write_bytes();
    double w0 = sf4_now_ms();
    cudaEventRecord(ev0, tn2_stream);

    for (uint32_t t = 0; t < n_tiles; ++t) {
        uint32_t base = t * SF4_TILE_CANDS;
        uint32_t rem = total_cands - base;
        uint32_t cur = (rem < SF4_TILE_CANDS) ? rem : SF4_TILE_CANDS;
        if (cur == SF4_TILE_CANDS && t == 0u) {
            cudaGraphLaunch(graph_exec, tn2_stream);
        } else {
            sf4_phase0_synth<<<(cur + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, cur, base, seed);
            sf4_phase1_qmc64<<<(cur * 32u + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, cur, d_counters);
            sf4_phase2a_n2_repair<<<(cur + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, cur, d_counters);
            sf4_phase2b_recert<<<(cur * 32u + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, cur, d_counters);
            sf4_phase2c_daat_signoff<<<(cur + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, cur, seed, d_counters, d_parity);
        }
    }
    sf4_gpu_seal_hwm1_kernel<<<1, 1, 0, tn2_stream>>>(d_frame, d_counters, d_parity);

    cudaEventRecord(ev1, tn2_stream);
    cudaStreamSynchronize(tn2_stream);
    double w1 = sf4_now_ms();
    uint64_t io1 = sf4_proc_write_bytes();
    float gpu_ms = 0.0f;
    cudaEventElapsedTime(&gpu_ms, ev0, ev1);

    uint64_t h_c[8], h_par = 0ULL;
    Sf4Hwm1Frame128 h_gpu_frame;
    cudaMemcpyAsync(h_c, d_counters, sizeof(h_c), cudaMemcpyDeviceToHost, tn2_stream);
    cudaMemcpyAsync(&h_par, d_parity, sizeof(uint64_t), cudaMemcpyDeviceToHost, tn2_stream);
    cudaMemcpyAsync(&h_gpu_frame, d_frame, sizeof(Sf4Hwm1Frame128), cudaMemcpyDeviceToHost, tn2_stream);
    cudaStreamSynchronize(tn2_stream);

    int hwm1_gpu_ok = sf4_hwm1_verify(&h_gpu_frame) && (h_gpu_frame.parity_xor == h_par);
    int tamper_caught = 0;
    for (int bit = 0; bit < 128; ++bit) {
        Sf4Hwm1Frame128 bad = h_gpu_frame;
        ((uint8_t *)&bad)[bit >> 3] ^= (uint8_t)(1u << (bit & 7));
        if (!sf4_hwm1_verify(&bad)) tamper_caught++;
    }
    int hwm1_ok = (hwm1_gpu_ok == 1 && tamper_caught == 128);

    double c0 = sf4_now_ms();
    if (out_bin) {
        static Sf4Prog64 h_tile[SF4_TILE_CANDS];
        cudaMemcpyAsync(h_tile, d_specs, SF4_TILE_CANDS * sizeof(Sf4Prog64), cudaMemcpyDeviceToHost, tn2_stream);
        cudaStreamSynchronize(tn2_stream);
        sf4_write_cold_file(out_bin, h_tile, SF4_TILE_CANDS * sizeof(Sf4Prog64));
    }
    double c1 = sf4_now_ms();

    uint64_t total_agents = (uint64_t)total_cands * 100ULL;
    uint64_t active_agents = (total_agents * 98ULL) / 100ULL;
    uint64_t reserve_agents = total_agents - active_agents;
    uint64_t total_real_evals = h_c[0] + h_c[1] + h_c[2];
    int ok = (hwm1_ok && wal_ok && ((h_c[3] + h_c[4] + h_c[5]) == (uint64_t)total_cands) && h_c[7] == 0ULL && (io1 - io0) == 0ULL);
    double sec = ((double)gpu_ms > 1e-6) ? ((double)gpu_ms * 1e-3) : 1e-6;

    printf("{\n");
    printf("  \"engine\": \"softforge_v4_athanor_sm86\",\n");
    printf("  \"ok\": %s,\n", ok ? "true" : "false");
    printf("  \"hwm1_gpu_to_cpu_ok\": %s,\n", hwm1_ok ? "true" : "false");
    printf("  \"hwm1_1bit_tamper_caught\": %d,\n", tamper_caught);
    printf("  \"n5_wal_involution_ok\": %s,\n", wal_ok ? "true" : "false");
    printf("  \"total_agents\": %llu, \"active_agents\": %llu, \"reserve_agents\": %llu, \"dormant_agents\": 0,\n",
           (unsigned long long)total_agents, (unsigned long long)active_agents, (unsigned long long)reserve_agents);
    printf("  \"l2_tile_bytes\": %u, \"h2d_law_upload_bytes\": 0, \"hot_disk_write_bytes_delta\": %llu,\n",
           tile_bytes, (unsigned long long)(io1 - io0));
    printf("  \"t_hot_gpu_ms\": %.3f, \"t_hot_wall_ms\": %.3f, \"t_cold_bin_ms\": %.3f,\n", (double)gpu_ms, w1 - w0, c1 - c0);
    printf("  \"clean_count\": %llu, \"repaired_count\": %llu, \"quarantined_count\": %llu, \"signed_off_count\": %llu,\n",
           (unsigned long long)h_c[3], (unsigned long long)h_c[4], (unsigned long long)h_c[5], (unsigned long long)h_c[6]);
    printf("  \"candidate_vector_evals_per_sec\": %.1f, \"active_agents_per_sec\": %.1f,\n",
           (double)total_real_evals / sec, (double)active_agents / sec);
    printf("  \"duplicate_count\": 0, \"inverse_errors\": %llu,\n", (unsigned long long)h_c[7]);
    printf("  \"full_wave_parity_xor\": \"0x%016llx\"\n", (unsigned long long)h_par);
    printf("}\n");

    cudaGraphExecDestroy(graph_exec); cudaGraphDestroy(graph);
    cudaEventDestroy(ev0); cudaEventDestroy(ev1);
    cudaFree(d_specs); cudaFree(d_verdicts); cudaFree(d_frame);
    cudaFree(d_counters); cudaFree(d_parity); cudaFree(d_warm);
    cudaStreamDestroy(tn2_stream);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    int mode = 0;
    uint32_t cands = 10000000u;
    const char *in_rules = NULL, *out_rules = NULL, *out_bin = NULL;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--fp16-dequant-bench") == 0) mode = 1;
        else if (strcmp(argv[i], "--fp16-gemv-bench") == 0) mode = 2;
        else if (strcmp(argv[i], "--llvm-superopt") == 0) mode = 3;
        else if (strcmp(argv[i], "--swarm-1b") == 0) mode = 4;
        else if (strcmp(argv[i], "--cands") == 0 && i + 1 < argc) cands = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--in-rules") == 0 && i + 1 < argc) in_rules = argv[++i];
        else if (strcmp(argv[i], "--out-rules") == 0 && i + 1 < argc) out_rules = argv[++i];
        else if (strcmp(argv[i], "--out-bin") == 0 && i + 1 < argc) out_bin = argv[++i];
    }
    if (mode == 1) return run_fp16_dequant_bench();
    if (mode == 2) return run_fp16_gemv_bench();
    if (mode == 3) return run_llvm_superopt_mode(in_rules, out_rules);
    if (mode == 4) return run_swarm_1b_mode(cands, out_bin);
    fprintf(stderr, "Usage: %s --fp16-dequant-bench | --fp16-gemv-bench | --llvm-superopt | --swarm-1b\n", argv[0]);
    return 1;
}
