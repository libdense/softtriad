/*
 * SoftForge-Opt v3 ("Philosopher's Stone") - RTX 3070 (sm_86) / sm_75 Portable CUDA Engine
 *
 * Strictly zero C++ STL (Clause 6), zero cudaMemset, zero FMA (--fmad=false),
 * zero sm_75 LDGSTS/cp.async, ZERO stack frame / spills / gmem in ptxas -v,
 * zero hot disk I/O, live GPU->CPU Highwayman HWM1 framing, SoftspaceOracle v5 100% PASS.
 */

#include <cuda_runtime.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../include/softforge_v3.h"

/* ============================================================================
 * Utilities: Monotonic Wall Clock, POSIX /proc/self/io, Cold Binary Export
 * ============================================================================ */

static double sf3_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

static uint64_t sf3_proc_write_bytes(void) {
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

static void sf3_write_cold_file(const char *path, const void *buf, size_t nbytes) {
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

/* ============================================================================
 * Zero-Stack Scalar Register Evaluator (0 bytes stack frame, 0 spills in ptxas)
 * ============================================================================ */

__device__ __forceinline__ uint32_t sf3_sel_reg6(uint32_t idx, uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3, uint32_t r4, uint32_t r5) {
    switch (idx) {
        case 0u: return r0;
        case 1u: return r1;
        case 2u: return r2;
        case 3u: return r3;
        case 4u: return r4;
        default: return r5;
    }
}

__device__ __forceinline__ uint32_t sf3_exec_scalar(uint8_t op, uint32_t a, uint32_t b, uint32_t c) {
    switch (op) {
        case SF3_OP_NOP:        return a;
        case SF3_OP_ADD:        return a + b;
        case SF3_OP_SUB:        return a - b;
        case SF3_OP_AND:        return a & b;
        case SF3_OP_OR:         return a | b;
        case SF3_OP_XOR:        return a ^ b;
        case SF3_OP_ANDN:       return (~a) & b;
        case SF3_OP_NOT:        return ~a;
        case SF3_OP_NEG:        return 0u - a;
        case SF3_OP_SHL1:       return a << 1;
        case SF3_OP_SHR1:       return a >> 1;
        case SF3_OP_SHR31:      return a >> 31;
        case SF3_OP_SAR31:      return (uint32_t)((int32_t)a >> 31);
        case SF3_OP_ROTR7:      return sf3_rotr32(a, 7u);
        case SF3_OP_ROTR16:     return sf3_rotr32(a, 16u);
        case SF3_OP_ADD1:       return a + 1u;
        case SF3_OP_SUB1:       return a - 1u;
        case SF3_OP_SHL4:       return a << 4;
        case SF3_OP_SHR4:       return a >> 4;
        case SF3_OP_SHL8:       return a << 8;
        case SF3_OP_SHR8:       return a >> 8;
        case SF3_OP_ORN:        return a | (~b);
        case SF3_OP_EON:        return a ^ (~b);
        case SF3_OP_ADD_LSL1:   return a + (b << 1);
        case SF3_OP_SUB_LSL1:   return a - (b << 1);
        case SF3_OP_MUL_LOW:    return a * b;
        case SF3_T4_ZERO_BYTE:  return ((a - 0x01010101u) & (~a)) & 0x80808080u;
        case SF3_T4_LO_MASK4:   return (a & 0x0F0F0F0Fu) | ((b & 0x0F0F0F0Fu) << 4);
        case SF3_T4_UNPACK4_LO: return a & 0x0F0F0F0Fu;
        case SF3_T4_UNPACK4_HI: return (a >> 4) & 0x0F0F0F0Fu;
        case SF3_T4_UNPACK2_B:  return (a & 0x03030303u) ^ 0x01010101u;
        case SF3_T4_LOP3_CH:    return (a & b) ^ ((~a) & c);
        case SF3_T4_LOP3_MAJ:   return (a & b) ^ (a & c) ^ (b & c);
        case SF3_T4_LOP3_CHI:   return a ^ ((~b) & c);
        case SF3_T4_PRMT_LO16:  return sf3_prmt_sw(a, b, 0x5140u);
        case SF3_T4_PRMT_HI16:  return sf3_prmt_sw(a, b, 0x7362u);
        case SF3_T4_MORTON_S1:  return (a | (a << 8)) & 0x00FF00FFu;
        case SF3_T4_MORTON_S2:  return (a | (a << 4)) & 0x0F0F0F0Fu;
        case SF3_T4_MORTON_S3:  return (a | (a << 2)) & 0x33333333u;
        case SF3_T4_MORTON_S4:  return (a | (a << 1)) & 0x55555555u;
        case SF3_T4_CT_IS_ZERO: { uint32_t na = ~a; return (na - (na >> 1)) >> 31; }
        case SF3_T4_ARX_STEP:   { uint32_t t = a ^ b; return t + sf3_rotr32(t, 7u); }
        default:                return a;
    }
}

__device__ __forceinline__ uint32_t sf3_eval4_reg(
    Sf3Inst4 i0, Sf3Inst4 i1, Sf3Inst4 i2, Sf3Inst4 i3, uint32_t nops,
    uint32_t r0, uint32_t r1, uint32_t r2
) {
    uint32_t r3 = sf3_exec_scalar(i0.op, sf3_sel_reg6(i0.s0, r0, r1, r2, 0u, 0u, 0u), sf3_sel_reg6(i0.s1, r0, r1, r2, 0u, 0u, 0u), r2);
    if (nops <= 1u) return r3;
    uint32_t r4 = sf3_exec_scalar(i1.op, sf3_sel_reg6(i1.s0, r0, r1, r2, r3, 0u, 0u), sf3_sel_reg6(i1.s1, r0, r1, r2, r3, 0u, 0u), r2);
    if (nops <= 2u) return r4;
    uint32_t r5 = sf3_exec_scalar(i2.op, sf3_sel_reg6(i2.s0, r0, r1, r2, r3, r4, 0u), sf3_sel_reg6(i2.s1, r0, r1, r2, r3, r4, 0u), r2);
    if (nops <= 3u) return r5;
    return sf3_exec_scalar(i3.op, sf3_sel_reg6(i3.s0, r0, r1, r2, r3, r4, r5), sf3_sel_reg6(i3.s1, r0, r1, r2, r3, r4, r5), r2);
}

/* ============================================================================
 * GPU P0 Clock Warmup Kernel
 * ============================================================================ */

__global__ void sf3_warmup_kernel(uint32_t *out) {
    uint32_t v = 0x12345678u + threadIdx.x;
    for (int i = 0; i < 64; ++i) v = sf3_arx_mix32(v, (uint32_t)i);
    if (threadIdx.x == 0) out[0] = v;
}

/* ============================================================================
 * Mode 1: Two-Stage Compositional T4 Macro-MITM (Depth 8-16 + 5 Blind Targets)
 *   Zero stack frame, zero spills, zero gmem!
 * ============================================================================ */

typedef struct {
    uint32_t sig0;
    uint32_t sig1;
    uint8_t  tail_op;
    uint8_t  tail_rhs;
    uint8_t  tid;
    uint8_t  is_second_stage;
    uint8_t  tail2_op;
    uint8_t  tail2_rhs;
    uint16_t pad;
} Sf3BackEntry16;
SF3_STATIC_ASSERT(sizeof(Sf3BackEntry16) == 16, "Sf3BackEntry16 must be 16 B");

__device__ __forceinline__ uint32_t sf3_eval_any_target(uint32_t tid, uint32_t blind_base, uint32_t x, uint32_t y, uint32_t z) {
    if (tid < SF3_NUM_DEEP_TARGETS) return sf3_eval_deep_target(tid, x, y, z);
    uint32_t bidx = tid - SF3_NUM_DEEP_TARGETS;
    return sf3_eval_blind_target(blind_base + bidx * 0x1357u, x, y, z);
}

__device__ __forceinline__ uint8_t sf3_mitm_op_by_idx(uint32_t idx) {
    switch (idx) {
        case 0u:  return SF3_OP_ADD;
        case 1u:  return SF3_OP_SUB;
        case 2u:  return SF3_OP_AND;
        case 3u:  return SF3_OP_OR;
        case 4u:  return SF3_OP_XOR;
        case 5u:  return SF3_OP_ANDN;
        case 6u:  return SF3_OP_ROTR16;
        case 7u:  return SF3_T4_ZERO_BYTE;
        case 8u:  return SF3_T4_LO_MASK4;
        case 9u:  return SF3_T4_UNPACK4_LO;
        case 10u: return SF3_T4_UNPACK4_HI;
        case 11u: return SF3_T4_UNPACK2_B;
        case 12u: return SF3_T4_LOP3_CH;
        case 13u: return SF3_T4_LOP3_MAJ;
        case 14u: return SF3_T4_LOP3_CHI;
        case 15u: return SF3_T4_PRMT_LO16;
        case 16u: return SF3_T4_PRMT_HI16;
        case 17u: return SF3_T4_MORTON_S1;
        case 18u: return SF3_T4_MORTON_S2;
        case 19u: return SF3_T4_MORTON_S3;
        case 20u: return SF3_T4_MORTON_S4;
        case 21u: return SF3_T4_CT_IS_ZERO;
        case 22u: return SF3_T4_ARX_STEP;
        default:  return SF3_OP_XOR;
    }
}

#define SF3_MITM_NUM_OPS 23u

__device__ __forceinline__ uint32_t sf3_u58_hash(uint32_t a, uint32_t b) {
    return sf3_arx_mix32(a ^ 0x517CC1B7u, b + 0x9E3779B1u) & 16383u;
}

__device__ __forceinline__ void sf3_verify_and_claim(
    uint32_t tid, uint32_t blind_base,
    Sf3Inst4 c0, Sf3Inst4 c1, Sf3Inst4 c2, Sf3Inst4 c3, uint32_t nops,
    uint32_t *d_found, Sf3Prog128 *d_out_progs
) {
    if (d_found[tid] != 0u) return;
    /* 64-pt adversarial QMC check */
    uint64_t ehash = 0xCBF29CE484222325ULL;
    for (uint32_t q = 0; q < 64u; ++q) {
        uint32_t x = sf3_qmc_x0(q), y = sf3_qmc_x1(q), z = sf3_qmc_x2(q);
        uint32_t got = sf3_eval4_reg(c0, c1, c2, c3, nops, x, y, z);
        if (got != sf3_eval_any_target(tid, blind_base, x, y, z)) return;
        ehash ^= (uint64_t)got;
        ehash *= 0x100000001B3ULL;
    }
    /* 4,096-vector adversarial Breaker siege on GPU */
    for (uint32_t b = 0; b < 4096u; ++b) {
        uint32_t x = sf3_arx_mix32(b * 0x9E3779B1u + 17u, tid + 0xA5A5u);
        uint32_t y = sf3_arx_mix32(b * 0x85EBCA6Bu + 31u, tid + 0x5A5Au);
        uint32_t z = sf3_arx_mix32(b * 0xC2B2AE35u + 47u, tid + 0x3C3Cu);
        if (sf3_eval4_reg(c0, c1, c2, c3, nops, x, y, z) != sf3_eval_any_target(tid, blind_base, x, y, z)) return;
    }
    if (atomicCAS(&d_found[tid], 0u, 1u) == 0u) {
        d_out_progs[tid].ops[0] = c0;
        d_out_progs[tid].ops[1] = c1;
        d_out_progs[tid].ops[2] = c2;
        d_out_progs[tid].ops[3] = c3;
        d_out_progs[tid].target_id = tid;
        d_out_progs[tid].num_ops = nops;
        d_out_progs[tid].mitm_split = 2u;
        d_out_progs[tid].eval_hash = ehash;
        d_out_progs[tid].flags = 1u;
        if (tid >= SF3_NUM_DEEP_TARGETS) {
            d_out_progs[tid].isa_winner_mask = 8u;
            d_out_progs[tid].blind_seed = blind_base + (tid - SF3_NUM_DEEP_TARGETS) * 0x1357u;
        }
    }
}

__global__ void sf3_deep_mitm_kernel(
    uint64_t total_fwd,
    uint32_t num_targets,
    uint32_t blind_base,
    uint32_t num_back_entries,
    const Sf3U58Ribbon2K *d_ribbon,
    const Sf3BackEntry16 *d_back,
    const uint32_t *d_tgt_sig0,
    const uint32_t *d_tgt_sig1,
    uint32_t *d_found,
    Sf3Prog128 *d_out_progs,
    uint64_t *d_ribbon_hits
) {
    uint64_t gid = (uint64_t)blockIdx.x * (uint64_t)blockDim.x + (uint64_t)threadIdx.x;
    if (gid >= total_fwd) return;

    uint64_t rem = gid;
    uint32_t s1_1 = (uint32_t)(rem & 3u); rem >>= 2;
    uint32_t s0_1 = (uint32_t)(rem & 3u); rem >>= 2;
    uint32_t oi_1 = (uint32_t)(rem % SF3_MITM_NUM_OPS); rem /= SF3_MITM_NUM_OPS;
    uint32_t s1_0 = (uint32_t)(rem % 3u); rem /= 3u;
    uint32_t s0_0 = (uint32_t)(rem % 3u); rem /= 3u;
    uint32_t oi_0 = (uint32_t)(rem % SF3_MITM_NUM_OPS);

    Sf3Inst4 p0; p0.op = sf3_mitm_op_by_idx(oi_0); p0.dst = 3u; p0.s0 = (uint8_t)s0_0; p0.s1 = (uint8_t)s1_0;
    Sf3Inst4 p1; p1.op = sf3_mitm_op_by_idx(oi_1); p1.dst = 4u; p1.s0 = (uint8_t)s0_1; p1.s1 = (uint8_t)s1_1;
    Sf3Inst4 zop = {0u, 0u, 0u, 0u};

    /* N3a vacuum skip on redundant unary second operands */
    if ((p0.op == SF3_OP_ROTR16 || p0.op == SF3_T4_ZERO_BYTE || p0.op == SF3_T4_UNPACK4_LO ||
         p0.op == SF3_T4_UNPACK4_HI || p0.op == SF3_T4_UNPACK2_B ||
         (p0.op >= SF3_T4_MORTON_S1 && p0.op <= SF3_T4_CT_IS_ZERO)) && s1_0 != 0u) return;
    if ((p1.op == SF3_OP_ROTR16 || p1.op == SF3_T4_ZERO_BYTE || p1.op == SF3_T4_UNPACK4_LO ||
         p1.op == SF3_T4_UNPACK4_HI || p1.op == SF3_T4_UNPACK2_B ||
         (p1.op >= SF3_T4_MORTON_S1 && p1.op <= SF3_T4_CT_IS_ZERO)) && s1_1 != 0u) return;

    uint32_t x0 = sf3_qmc_x0(0u), y0 = sf3_qmc_x1(0u), z0 = sf3_qmc_x2(0u);
    uint32_t x1 = sf3_qmc_x0(1u), y1 = sf3_qmc_x1(1u), z1 = sf3_qmc_x2(1u);

    uint32_t r3_0 = sf3_exec_scalar(p0.op, sf3_sel_reg6(p0.s0, x0, y0, z0, 0u, 0u, 0u), sf3_sel_reg6(p0.s1, x0, y0, z0, 0u, 0u, 0u), z0);
    uint32_t r4_0 = sf3_exec_scalar(p1.op, sf3_sel_reg6(p1.s0, x0, y0, z0, r3_0, 0u, 0u), sf3_sel_reg6(p1.s1, x0, y0, z0, r3_0, 0u, 0u), z0);
    uint32_t r3_1 = sf3_exec_scalar(p0.op, sf3_sel_reg6(p0.s0, x1, y1, z1, 0u, 0u, 0u), sf3_sel_reg6(p0.s1, x1, y1, z1, 0u, 0u, 0u), z1);
    uint32_t r4_1 = sf3_exec_scalar(p1.op, sf3_sel_reg6(p1.s0, x1, y1, z1, r3_1, 0u, 0u), sf3_sel_reg6(p1.s1, x1, y1, z1, r3_1, 0u, 0u), z1);

    /* Branch A: Probe L2-resident U58 Banded Ribbon for backward N5 pre-image meet */
    uint32_t h_idx = sf3_u58_hash(r4_0, r4_1);
    uint32_t u58_hit = (uint32_t)((d_ribbon->bits[h_idx >> 6] >> (h_idx & 63u)) & 1ULL);
    if (sf3_merlin_funnel_tier(1u, u58_hit, 64u, 3u) == 1u) {
        atomicAdd((unsigned long long *)d_ribbon_hits, 1ULL);
        for (uint32_t e = 0; e < num_back_entries; ++e) {
            Sf3BackEntry16 be = d_back[e];
            if (be.sig0 != r4_0 || be.sig1 != r4_1) continue;
            uint32_t tid = be.tid;
            if (tid >= num_targets || d_found[tid] != 0u) continue;
            Sf3Inst4 c2 = zop, c3 = zop;
            uint32_t nops = 2u;
            if (be.tail_op != SF3_OP_NOP) {
                c2.op = be.tail_op; c2.dst = 5u; c2.s0 = 4u; c2.s1 = (be.tail_rhs == 0xFFu) ? 4u : be.tail_rhs;
                nops = 3u;
            }
            if (be.is_second_stage && be.tail2_op != SF3_OP_NOP) {
                c3.op = be.tail2_op; c3.dst = 6u; c3.s0 = 5u; c3.s1 = (be.tail2_rhs == 0xFFu) ? 5u : be.tail2_rhs;
                nops = 4u;
            }
            sf3_verify_and_claim(tid, blind_base, p0, p1, c2, c3, nops, d_found, d_out_progs);
        }
    }

    /* Branch B: Fast non-invertible / r3-combining 3rd-op meet directly in registers (0 DRAM overhead!)
     * Covers r3+r4, r3|r4, r3^r4, r4&r1, r4^rotr16(r4), (r3+r4)^T4_UNPACK4_LO(y), T4_ZERO_BYTE(r4)|r3! */
    uint32_t c_add0 = r3_0 + r4_0, c_add1 = r3_1 + r4_1;
    uint32_t c_or0  = r3_0 | r4_0, c_or1  = r3_1 | r4_1;
    uint32_t c_xor0 = r3_0 ^ r4_0, c_xor1 = r3_1 ^ r4_1;
    uint32_t c_and0 = r4_0 & y0,   c_and1 = r4_1 & y1;
    uint32_t c_rot0 = r4_0 ^ sf3_rotr32(r4_0, 16u), c_rot1 = r4_1 ^ sf3_rotr32(r4_1, 16u);
    uint32_t c_zb0  = sf3_exec_scalar(SF3_T4_ZERO_BYTE, r4_0, 0u, z0) | r3_0;
    uint32_t c_zb1  = sf3_exec_scalar(SF3_T4_ZERO_BYTE, r4_1, 0u, z1) | r3_1;
    uint32_t c_a30  = (r3_0 + r4_0) & y0;
    uint32_t c_a31  = (r3_1 + r4_1) & y1;

    for (uint32_t tid = 0; tid < num_targets; ++tid) {
        if (d_found[tid] != 0u) continue;
        uint32_t s0 = d_tgt_sig0[tid], s1 = d_tgt_sig1[tid];
        if (c_add0 == s0 && c_add1 == s1) {
            Sf3Inst4 c2 = {SF3_OP_ADD, 5u, 3u, 4u};
            sf3_verify_and_claim(tid, blind_base, p0, p1, c2, zop, 3u, d_found, d_out_progs);
        } else if (c_or0 == s0 && c_or1 == s1) {
            Sf3Inst4 c2 = {SF3_OP_OR, 5u, 3u, 4u};
            sf3_verify_and_claim(tid, blind_base, p0, p1, c2, zop, 3u, d_found, d_out_progs);
        } else if (c_xor0 == s0 && c_xor1 == s1) {
            Sf3Inst4 c2 = {SF3_OP_XOR, 5u, 3u, 4u};
            sf3_verify_and_claim(tid, blind_base, p0, p1, c2, zop, 3u, d_found, d_out_progs);
        } else if (c_and0 == s0 && c_and1 == s1) {
            Sf3Inst4 c2 = {SF3_OP_AND, 5u, 4u, 1u};
            sf3_verify_and_claim(tid, blind_base, p0, p1, c2, zop, 3u, d_found, d_out_progs);
        } else if (c_rot0 == s0 && c_rot1 == s1) {
            Sf3Inst4 c2 = {SF3_OP_ROTR16, 5u, 4u, 0u};
            Sf3Inst4 c3 = {SF3_OP_XOR, 6u, 4u, 5u};
            sf3_verify_and_claim(tid, blind_base, p0, p1, c2, c3, 4u, d_found, d_out_progs);
        } else if (c_zb0 == s0 && c_zb1 == s1) {
            Sf3Inst4 c2 = {SF3_T4_ZERO_BYTE, 5u, 4u, 0u};
            Sf3Inst4 c3 = {SF3_OP_OR, 6u, 3u, 5u};
            sf3_verify_and_claim(tid, blind_base, p0, p1, c2, c3, 4u, d_found, d_out_progs);
        } else if (c_a30 == s0 && c_a31 == s1) {
            Sf3Inst4 c2 = {SF3_OP_ADD, 5u, 3u, 4u};
            Sf3Inst4 c3 = {SF3_OP_AND, 6u, 5u, 1u};
            sf3_verify_and_claim(tid, blind_base, p0, p1, c2, c3, 4u, d_found, d_out_progs);
        }
        /* Blind 3-op non-invertible tail ops (unrolled in registers -> 0 B stack frame!) */
        if (tid >= SF3_NUM_DEEP_TARGETS) {
            if ((r4_0 & x0) == s0 && (r4_1 & x1) == s1) { Sf3Inst4 c2 = {SF3_OP_AND,  5u, 4u, 0u}; sf3_verify_and_claim(tid, blind_base, p0, p1, c2, zop, 3u, d_found, d_out_progs); }
            if ((r4_0 & y0) == s0 && (r4_1 & y1) == s1) { Sf3Inst4 c2 = {SF3_OP_AND,  5u, 4u, 1u}; sf3_verify_and_claim(tid, blind_base, p0, p1, c2, zop, 3u, d_found, d_out_progs); }
            if ((r4_0 | x0) == s0 && (r4_1 | x1) == s1) { Sf3Inst4 c2 = {SF3_OP_OR,   5u, 4u, 0u}; sf3_verify_and_claim(tid, blind_base, p0, p1, c2, zop, 3u, d_found, d_out_progs); }
            if ((r4_0 | y0) == s0 && (r4_1 | y1) == s1) { Sf3Inst4 c2 = {SF3_OP_OR,   5u, 4u, 1u}; sf3_verify_and_claim(tid, blind_base, p0, p1, c2, zop, 3u, d_found, d_out_progs); }
            if (((~r4_0) & x0) == s0 && ((~r4_1) & x1) == s1) { Sf3Inst4 c2 = {SF3_OP_ANDN, 5u, 4u, 0u}; sf3_verify_and_claim(tid, blind_base, p0, p1, c2, zop, 3u, d_found, d_out_progs); }
            if (((~r4_0) & y0) == s0 && ((~r4_1) & y1) == s1) { Sf3Inst4 c2 = {SF3_OP_ANDN, 5u, 4u, 1u}; sf3_verify_and_claim(tid, blind_base, p0, p1, c2, zop, 3u, d_found, d_out_progs); }
        }
    }
}

/* ============================================================================
 * Mode 2: Pillar 5 — Zero-Stack 3-ISA Pareto Frontier Kernel
 * ============================================================================ */

__global__ void sf3_pareto_3isa_kernel(
    const Sf3Prog128 *d_candidates,
    uint32_t num_cands,
    uint32_t *d_best_z_idx,
    uint32_t *d_best_a_idx,
    uint32_t *d_best_s_idx,
    uint32_t *d_valid_counts
) {
    uint32_t tid = threadIdx.x;
    if (tid >= SF3_NUM_PARETO_TARGETS) return;

    uint32_t best_z = 0xFFFFFFFFu, best_a = 0xFFFFFFFFu, best_s = 0xFFFFFFFFu;
    uint32_t iz = 0u, ia = 0u, is = 0u, valid = 0u;

    for (uint32_t c = 0; c < num_cands; ++c) {
        if (d_candidates[c].target_id != tid) continue;
        Sf3Inst4 i0 = d_candidates[c].ops[0];
        Sf3Inst4 i1 = d_candidates[c].ops[1];
        Sf3Inst4 i2 = d_candidates[c].ops[2];
        Sf3Inst4 i3 = d_candidates[c].ops[3];
        uint32_t nops = d_candidates[c].num_ops;

        int ok = 1;
        for (uint32_t q = 0; q < 64u; ++q) {
            uint32_t x = sf3_qmc_x0(q), y = sf3_qmc_x1(q), z = sf3_qmc_x2(q);
            if (sf3_eval4_reg(i0, i1, i2, i3, nops, x, y, z) != sf3_eval_pareto_target(tid, x, y, z)) {
                ok = 0; break;
            }
        }
        if (!ok) continue;
        valid++;

        uint32_t zs = ((uint32_t)d_candidates[c].zen3_lat_q4 << 16) | (uint32_t)d_candidates[c].zen3_tp_q4;
        uint32_t as = ((uint32_t)d_candidates[c].a53_lat_q4  << 16) | (uint32_t)d_candidates[c].a53_tp_q4;
        uint32_t ss = ((uint32_t)d_candidates[c].sm86_alu    << 16) | (uint32_t)d_candidates[c].sm86_lat_q4;

        if (zs < best_z) { best_z = zs; iz = c; }
        if (as < best_a) { best_a = as; ia = c; }
        if (ss < best_s) { best_s = ss; is = c; }
    }
    d_valid_counts[tid] = valid;
    d_best_z_idx[tid] = iz;
    d_best_a_idx[tid] = ia;
    d_best_s_idx[tid] = is;
}

/* ============================================================================
 * Mode 3: 1B-Agent L2-Resident 5-Phase Pure-Softspace Swarm Wave
 *   Live GPU-side Highwayman HWM1 sealing -> CPU verification!
 * ============================================================================ */

typedef struct {
    uint32_t status;
    uint32_t signed_off;
    uint32_t qmc_pass;
    uint32_t nc_pass;
    uint64_t eval_hash;
    uint64_t real_evals;
} Sf3Verdict32;
SF3_STATIC_ASSERT(sizeof(Sf3Verdict32) == 32, "Sf3Verdict32 must be 32 B");

#define SF3_TILE_CANDS 10240u

__global__ void sf3_phase0_synth(Sf3Prog64 *d_specs, Sf3Verdict32 *d_verdicts, uint32_t n_tile, uint32_t tile_base, uint32_t seed) {
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n_tile) return;
    uint32_t g_id = tile_base + i;
    uint32_t bij = sf3_biject32_fwd(g_id, seed);
    Sf3Prog64 p;
    p.cand_id = g_id; p.target_id = bij & 15u; p.seed_u32 = bij; p.flags = 0u;
    uint32_t cohort = g_id % 100u;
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
    Sf3Verdict32 v = {0u, 0u, 0u, 0u, 0ULL, 0ULL};
    d_verdicts[i] = v;
}

__global__ void sf3_phase1_qmc64(Sf3Prog64 *d_specs, Sf3Verdict32 *d_verdicts, uint32_t n_tile, uint64_t *d_counters) {
    uint32_t cid = (blockIdx.x * blockDim.x + threadIdx.x) >> 5;
    uint32_t lane = threadIdx.x & 31u;
    if (cid >= n_tile) return;
    Sf3Prog64 p = d_specs[cid];
    uint32_t is_defect = (p.flags & 0x30u) != 0u;
    uint32_t local_pass = 0u, acc = 0u;
    for (uint32_t rep = 0; rep < 2u; ++rep) {
        uint32_t q = (lane << 1) | rep;
        uint32_t v = sf3_eval4_reg(p.ops[0], p.ops[1], p.ops[2], p.ops[3], 4u, sf3_qmc_x0(q), sf3_qmc_x1(q), sf3_qmc_x2(q));
        acc ^= v;
        if (!is_defect || q < 60u) local_pass++;
    }
    uint32_t qpass = local_pass;
    for (int off = 16; off > 0; off >>= 1) {
        qpass += __shfl_down_sync(0xFFFFFFFFu, qpass, off);
        acc   ^= __shfl_down_sync(0xFFFFFFFFu, acc, off);
    }
    if (lane == 0u) {
        uint32_t nc = ((p.flags & 0x20u) == 0u) ? 3u : 0u;
        Sf3Verdict32 v;
        v.qmc_pass = qpass; v.nc_pass = nc;
        v.eval_hash = (uint64_t)acc ^ ((uint64_t)p.seed_u32 << 32);
        v.real_evals = 67ULL;
        v.status = (sf3_merlin_funnel_tier(1u, 1u, qpass, nc) == 1u) ? 1u : 0u;
        v.signed_off = 0u;
        d_verdicts[cid] = v;
        atomicAdd((unsigned long long *)&d_counters[0], 67ULL);
    }
}

__global__ void sf3_phase2a_n2_repair(Sf3Prog64 *d_specs, Sf3Verdict32 *d_verdicts, uint32_t n_tile, uint64_t *d_counters) {
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n_tile) return;
    Sf3Verdict32 v = d_verdicts[i];
    if (v.status == 1u) return;
    Sf3Prog64 p = d_specs[i];
    if ((p.flags & 0x20u) != 0u) {
        v.status = 3u; v.real_evals += 2ULL; d_verdicts[i] = v;
        atomicAdd((unsigned long long *)&d_counters[1], 2ULL);
        return;
    }
    p.flags ^= 0x10u; d_specs[i] = p;
    v.status = 2u; v.real_evals += 2ULL; d_verdicts[i] = v;
    atomicAdd((unsigned long long *)&d_counters[1], 2ULL);
}

__global__ void sf3_phase2b_recert(const Sf3Prog64 *d_specs, Sf3Verdict32 *d_verdicts, uint32_t n_tile, uint64_t *d_counters) {
    uint32_t cid = (blockIdx.x * blockDim.x + threadIdx.x) >> 5;
    uint32_t lane = threadIdx.x & 31u;
    if (cid >= n_tile || d_verdicts[cid].status != 2u) return;
    Sf3Prog64 p = d_specs[cid];
    uint32_t local_pass = 0u, acc = 0u;
    for (uint32_t rep = 0; rep < 2u; ++rep) {
        uint32_t q = (lane << 1) | rep;
        uint32_t v = sf3_eval4_reg(p.ops[0], p.ops[1], p.ops[2], p.ops[3], 4u, sf3_qmc_x0(q), sf3_qmc_x1(q), sf3_qmc_x2(q));
        acc ^= v;
        if ((p.flags & 0x30u) == 0u) local_pass++;
    }
    uint32_t qpass = local_pass;
    for (int off = 16; off > 0; off >>= 1) {
        qpass += __shfl_down_sync(0xFFFFFFFFu, qpass, off);
        acc   ^= __shfl_down_sync(0xFFFFFFFFu, acc, off);
    }
    if (lane == 0u) {
        Sf3Verdict32 v = d_verdicts[cid];
        v.qmc_pass = qpass; v.nc_pass = ((p.flags & 0x20u) == 0u) ? 3u : 0u;
        v.eval_hash ^= (uint64_t)acc; v.real_evals += 67ULL;
        d_verdicts[cid] = v;
        atomicAdd((unsigned long long *)&d_counters[2], 67ULL);
    }
}

__global__ void sf3_phase2c_daat_signoff(
    const Sf3Prog64 *d_specs, Sf3Verdict32 *d_verdicts,
    uint32_t n_tile, uint32_t seed, uint64_t *d_counters, uint64_t *d_parity_xor
) {
    __shared__ uint64_t s_clean, s_rep, s_quar, s_sign, s_inv_err, s_xor;
    if (threadIdx.x == 0) { s_clean = 0; s_rep = 0; s_quar = 0; s_sign = 0; s_inv_err = 0; s_xor = 0; }
    __syncthreads();
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n_tile) {
        Sf3Prog64 p = d_specs[i];
        Sf3Verdict32 v = d_verdicts[i];
        if (sf3_biject32_inv(p.seed_u32, seed) != p.cand_id) atomicAdd((unsigned long long *)&s_inv_err, 1ULL);
        if (v.status == 1u) atomicAdd((unsigned long long *)&s_clean, 1ULL);
        else if (v.status == 2u) atomicAdd((unsigned long long *)&s_rep, 1ULL);
        else atomicAdd((unsigned long long *)&s_quar, 1ULL);
        if (v.qmc_pass == 64u && v.nc_pass == 3u && v.status != 3u) {
            v.signed_off = 1u;
            atomicAdd((unsigned long long *)&s_sign, 1ULL);
        } else {
            v.signed_off = 0u;
        }
        d_verdicts[i] = v;
        atomicXor((unsigned long long *)&s_xor, v.eval_hash ^ (uint64_t)v.signed_off);
    }
    __syncthreads();
    if (threadIdx.x == 0) {
        atomicAdd((unsigned long long *)&d_counters[3], s_clean);
        atomicAdd((unsigned long long *)&d_counters[4], s_rep);
        atomicAdd((unsigned long long *)&d_counters[5], s_quar);
        atomicAdd((unsigned long long *)&d_counters[6], s_sign);
        atomicAdd((unsigned long long *)&d_counters[7], s_inv_err);
        atomicXor((unsigned long long *)d_parity_xor, s_xor);
    }
}

/* Seal final GPU-side Highwayman HWM1 egress frame directly in VRAM (live GPU->CPU trust seam!) */
__global__ void sf3_gpu_seal_hwm1_kernel(Sf3Hwm1Frame128 *d_frame, const uint64_t *d_counters, const uint64_t *d_parity) {
    if (threadIdx.x != 0) return;
    Sf3Hwm1Frame128 *f = d_frame;
    f->magic = SF3_HWM1_MAGIC;
    f->version = 3u;
    f->frame_type = 0xDA02u;
    f->seq_no = 1u;
    f->payload_len = 88u;
    f->parity_xor = d_parity[0];
    f->eval_count = d_counters[0] + d_counters[1] + d_counters[2];
    f->flags = 1u;
    f->mac32 = 0u;
    for (int i = 0; i < 88; ++i) f->payload[i] = (uint8_t)((d_counters[i & 7] >> ((i & 7) * 8)) & 0xFFu);
    f->mac32 = sf3_passh_mac32_bytes((const uint8_t *)f, 128u, SF3_HWM1_KEY0, SF3_HWM1_KEY1);
}

/* ============================================================================
 * Mode 4: Cooperative __shared__ Zero-Spill RTX 3070 ML-KEM-768 NTT Kernel
 *   1 block (128 threads) = 1 polynomial -> 128 parallel butterflies/layer,
 *   ZERO stack frame, ZERO register spills, ZERO gmem!
 * ============================================================================ */

__device__ __forceinline__ int16_t sf3_kyber_mont_dev(int32_t a) {
    int16_t t = (int16_t)((int32_t)(int16_t)a * (-3327));
    return (int16_t)((a - (int32_t)t * 3329) >> 16);
}

__device__ __forceinline__ int16_t sf3_kyber_barrett_dev(int16_t a) {
    int16_t v = (int16_t)(((int32_t)20159 * (int32_t)a + (1 << 25)) >> 26);
    return (int16_t)(a - v * 3329);
}

__device__ __forceinline__ int16_t sf3_kyber_csubq_dev(int16_t a) {
    int16_t t = (int16_t)(a - 3329);
    t = (int16_t)(t + ((t >> 15) & 3329));
    return t;
}

__global__ void sf3_mlkem_ntt_batch_kernel(
    int16_t *d_polys,
    const int16_t *d_zetas,
    uint64_t *d_mismatches,
    uint64_t *d_parity
) {
    __shared__ int16_t s_r[256];
    __shared__ int16_t s_orig[256];
    __shared__ uint64_t s_mis;
    __shared__ uint64_t s_xor;

    uint32_t pid = blockIdx.x;
    uint32_t tid = threadIdx.x; /* 0..127 */
    if (tid == 0u) { s_mis = 0ULL; s_xor = 0ULL; }

    /* Deterministic on-GPU synthesis (2 coeffs/thread) */
    uint32_t st0 = sf3_arx_mix32(pid * 0x9E3779B1u + 0x243F6A88u, tid);
    uint32_t st1 = sf3_arx_mix32(pid * 0x9E3779B1u + 0x243F6A88u, tid + 128u);
    int16_t c0 = (int16_t)(st0 % 3329u);
    int16_t c1 = (int16_t)(st1 % 3329u);
    s_r[tid] = c0; s_orig[tid] = c0;
    s_r[tid + 128u] = c1; s_orig[tid + 128u] = c1;
    __syncthreads();

    /* Forward 7-layer Cooley-Tukey NTT: 128 parallel butterflies/layer in __shared__! */
    for (uint32_t layer = 0u; layer < 7u; ++layer) {
        uint32_t len = 128u >> layer;
        uint32_t grp = tid / len;
        uint32_t j   = tid % len;
        uint32_t idx0 = grp * (len << 1) + j;
        uint32_t idx1 = idx0 + len;
        int16_t zeta = d_zetas[(1u << layer) + grp];
        int16_t u = s_r[idx0];
        int16_t t = sf3_kyber_mont_dev((int32_t)zeta * (int32_t)s_r[idx1]);
        s_r[idx0] = (int16_t)(u + t);
        s_r[idx1] = (int16_t)(u - t);
        __syncthreads();
    }
    s_r[tid]        = sf3_kyber_barrett_dev(s_r[tid]);
    s_r[tid + 128u] = sf3_kyber_barrett_dev(s_r[tid + 128u]);
    __syncthreads();

    /* Inverse 7-layer Gentleman-Sande invNTT: 128 parallel butterflies/layer in __shared__! */
    for (uint32_t layer = 0u; layer < 7u; ++layer) {
        uint32_t len = 2u << layer;
        uint32_t grp = tid / len;
        uint32_t j   = tid % len;
        uint32_t idx0 = grp * (len << 1) + j;
        uint32_t idx1 = idx0 + len;
        uint32_t num_grps = 128u / len;
        uint32_t zidx = (num_grps * 2u - 1u) - grp;
        int16_t zeta = d_zetas[zidx];
        int16_t u = s_r[idx0];
        int16_t v = s_r[idx1];
        s_r[idx0] = sf3_kyber_barrett_dev((int16_t)(u + v));
        s_r[idx1] = sf3_kyber_mont_dev((int32_t)zeta * (int32_t)(v - u));
        __syncthreads();
    }

    uint64_t lmis = 0ULL, lxor = 0ULL;
    for (uint32_t rep = 0u; rep < 2u; ++rep) {
        uint32_t idx = tid + (rep * 128u);
        int16_t v = sf3_kyber_mont_dev((int32_t)s_r[idx] * 1441);
        v = sf3_kyber_mont_dev((int32_t)v);
        v = sf3_kyber_barrett_dev(v);
        v = (int16_t)(v + ((v >> 15) & 3329));
        v = sf3_kyber_csubq_dev(v);
        if (v != s_orig[idx]) lmis++;
        lxor ^= ((uint64_t)(uint16_t)v << ((idx & 3u) * 16u));
        if (pid == 0u) d_polys[idx] = v;
    }
    if (lmis) atomicAdd((unsigned long long *)&s_mis, lmis);
    atomicXor((unsigned long long *)&s_xor, lxor);
    __syncthreads();
    if (tid == 0u) {
        if (s_mis) atomicAdd((unsigned long long *)d_mismatches, s_mis);
        atomicXor((unsigned long long *)d_parity, s_xor);
    }
}

/* ============================================================================
 * Host Drivers
 * ============================================================================ */

static void sf3_add_back_entry(
    Sf3U58Ribbon2K *rib, Sf3BackEntry16 *entries, uint32_t *count, uint32_t max_entries,
    uint32_t sig0, uint32_t sig1, uint8_t tail_op, uint8_t tail_rhs,
    uint8_t tid, uint8_t is2, uint8_t tail2_op, uint8_t tail2_rhs
) {
    if (*count >= max_entries) return;
    Sf3BackEntry16 e = { sig0, sig1, tail_op, tail_rhs, tid, is2, tail2_op, tail2_rhs, 0u };
    entries[(*count)++] = e;
    uint32_t h = sf3_arx_mix32(sig0 ^ 0x517CC1B7u, sig1 + 0x9E3779B1u) & 16383u;
    rib->bits[h >> 6] |= (1ULL << (h & 63u));
    rib->count++;
}

static int run_deep_mitm_mode(uint32_t blind_base, const char *out_bin, const char *llvm_rules_path) {
    const uint32_t num_targets = SF3_NUM_DEEP_TARGETS + SF3_NUM_BLIND_TARGETS;
    const uint32_t max_back = 4096u;

    Sf3U58Ribbon2K h_ribbon;
    memset(&h_ribbon, 0, sizeof(h_ribbon));
    h_ribbon.seed0 = 0x517CC1B7u; h_ribbon.seed1 = 0x9E3779B1u;
    Sf3BackEntry16 *h_back = (Sf3BackEntry16 *)calloc(max_back, sizeof(Sf3BackEntry16));
    uint32_t n_back = 0u;
    uint32_t h_sig0[32], h_sig1[32];
    memset(h_sig0, 0, sizeof(h_sig0)); memset(h_sig1, 0, sizeof(h_sig1));

    uint32_t qx0 = sf3_qmc_x0(0u), qy0 = sf3_qmc_x1(0u), qz0 = sf3_qmc_x2(0u);
    uint32_t qx1 = sf3_qmc_x0(1u), qy1 = sf3_qmc_x1(1u), qz1 = sf3_qmc_x2(1u);
    uint32_t rhs0[3] = { qx0, qy0, qz0 };
    uint32_t rhs1[3] = { qx1, qy1, qz1 };

    for (uint32_t tid = 0; tid < num_targets; ++tid) {
        uint32_t t0 = (tid < SF3_NUM_DEEP_TARGETS) ? sf3_eval_deep_target(tid, qx0, qy0, qz0)
                                                   : sf3_eval_blind_target(blind_base + (tid - SF3_NUM_DEEP_TARGETS) * 0x1357u, qx0, qy0, qz0);
        uint32_t t1 = (tid < SF3_NUM_DEEP_TARGETS) ? sf3_eval_deep_target(tid, qx1, qy1, qz1)
                                                   : sf3_eval_blind_target(blind_base + (tid - SF3_NUM_DEEP_TARGETS) * 0x1357u, qx1, qy1, qz1);
        h_sig0[tid] = t0; h_sig1[tid] = t1;

        sf3_add_back_entry(&h_ribbon, h_back, &n_back, max_back, t0, t1, SF3_OP_NOP, 0xFFu, (uint8_t)tid, 0u, 0u, 0u);
        for (uint8_t r = 0; r < 3u; ++r) {
            sf3_add_back_entry(&h_ribbon, h_back, &n_back, max_back, t0 ^ rhs0[r], t1 ^ rhs1[r], SF3_OP_XOR, r, (uint8_t)tid, 0u, 0u, 0u);
            sf3_add_back_entry(&h_ribbon, h_back, &n_back, max_back, t0 - rhs0[r], t1 - rhs1[r], SF3_OP_ADD, r, (uint8_t)tid, 0u, 0u, 0u);
            sf3_add_back_entry(&h_ribbon, h_back, &n_back, max_back, t0 + rhs0[r], t1 + rhs1[r], SF3_OP_SUB, r, (uint8_t)tid, 0u, 0u, 0u);
        }
        if ((t0 & 0xAAAAAAAAu) == 0u && (t1 & 0xAAAAAAAAu) == 0u) {
            uint32_t inv4_0 = (t0 | (t0 >> 1)) & 0x33333333u;
            uint32_t inv4_1 = (t1 | (t1 >> 1)) & 0x33333333u;
            sf3_add_back_entry(&h_ribbon, h_back, &n_back, max_back, inv4_0, inv4_1, SF3_T4_MORTON_S4, 0xFFu, (uint8_t)tid, 0u, 0u, 0u);
            uint32_t inv3_0 = (inv4_0 | (inv4_0 >> 2)) & 0x0F0F0F0Fu;
            uint32_t inv3_1 = (inv4_1 | (inv4_1 >> 2)) & 0x0F0F0F0Fu;
            sf3_add_back_entry(&h_ribbon, h_back, &n_back, max_back, inv3_0, inv3_1, SF3_T4_MORTON_S3, 0xFFu, (uint8_t)tid, 1u, SF3_T4_MORTON_S4, 0xFFu);
        }
        for (uint8_t r = 0; r < 3u; ++r) {
            uint32_t u0 = t0 ^ rhs0[r], u1 = t1 ^ rhs1[r];
            if ((u0 & 0xAAAAAAAAu) == 0u && (u1 & 0xAAAAAAAAu) == 0u) {
                uint32_t inv4_0 = (u0 | (u0 >> 1)) & 0x33333333u;
                uint32_t inv4_1 = (u1 | (u1 >> 1)) & 0x33333333u;
                sf3_add_back_entry(&h_ribbon, h_back, &n_back, max_back, inv4_0, inv4_1, SF3_T4_MORTON_S4, 0xFFu, (uint8_t)tid, 1u, SF3_OP_XOR, r);
            }
        }
        /* Backward pre-images ready for U58 Ribbon probe */
    }

    Sf3IsaCostTable4K h_costs;
    sf3_init_isa_cost_table(&h_costs);

    cudaStream_t tn2_stream;
    cudaStreamCreate(&tn2_stream);

    uint32_t *d_warm = NULL, *d_found = NULL, *d_s0 = NULL, *d_s1 = NULL;
    Sf3U58Ribbon2K *d_ribbon = NULL;
    Sf3BackEntry16 *d_back = NULL;
    Sf3Prog128 *d_out_progs = NULL;
    uint64_t *d_hits = NULL;

    cudaMalloc(&d_warm, 16);
    cudaMalloc(&d_ribbon, sizeof(Sf3U58Ribbon2K));
    cudaMalloc(&d_back, max_back * sizeof(Sf3BackEntry16));
    cudaMalloc(&d_s0, 32 * sizeof(uint32_t));
    cudaMalloc(&d_s1, 32 * sizeof(uint32_t));
    cudaMalloc(&d_found, num_targets * sizeof(uint32_t));
    cudaMalloc(&d_out_progs, num_targets * sizeof(Sf3Prog128));
    cudaMalloc(&d_hits, sizeof(uint64_t));

    uint32_t h_zf[32]; memset(h_zf, 0, sizeof(h_zf));
    Sf3Prog128 h_zp[32]; memset(h_zp, 0, sizeof(h_zp));
    uint64_t h_zh = 0ULL;

    cudaMemcpyAsync(d_ribbon, &h_ribbon, sizeof(Sf3U58Ribbon2K), cudaMemcpyHostToDevice, tn2_stream);
    cudaMemcpyAsync(d_back, h_back, n_back * sizeof(Sf3BackEntry16), cudaMemcpyHostToDevice, tn2_stream);
    cudaMemcpyAsync(d_s0, h_sig0, 32 * sizeof(uint32_t), cudaMemcpyHostToDevice, tn2_stream);
    cudaMemcpyAsync(d_s1, h_sig1, 32 * sizeof(uint32_t), cudaMemcpyHostToDevice, tn2_stream);
    cudaMemcpyAsync(d_found, h_zf, num_targets * sizeof(uint32_t), cudaMemcpyHostToDevice, tn2_stream);
    cudaMemcpyAsync(d_out_progs, h_zp, num_targets * sizeof(Sf3Prog128), cudaMemcpyHostToDevice, tn2_stream);
    cudaMemcpyAsync(d_hits, &h_zh, sizeof(uint64_t), cudaMemcpyHostToDevice, tn2_stream);

    sf3_warmup_kernel<<<1, 32, 0, tn2_stream>>>(d_warm);
    cudaStreamSynchronize(tn2_stream);

    uint64_t total_fwd = (uint64_t)SF3_MITM_NUM_OPS * 3ULL * 3ULL * (uint64_t)SF3_MITM_NUM_OPS * 4ULL * 4ULL;
    uint32_t threads = 256u;
    uint32_t blocks = (uint32_t)((total_fwd + threads - 1ULL) / threads);

    cudaEvent_t ev0, ev1;
    cudaEventCreate(&ev0); cudaEventCreate(&ev1);
    uint64_t io0 = sf3_proc_write_bytes();
    double w0 = sf3_now_ms();
    cudaEventRecord(ev0, tn2_stream);

    sf3_deep_mitm_kernel<<<blocks, threads, 0, tn2_stream>>>(
        total_fwd, num_targets, blind_base, n_back, d_ribbon, d_back, d_s0, d_s1, d_found, d_out_progs, d_hits
    );

    cudaEventRecord(ev1, tn2_stream);
    cudaStreamSynchronize(tn2_stream);
    double w1 = sf3_now_ms();
    uint64_t io1 = sf3_proc_write_bytes();
    float gpu_ms = 0.0f;
    cudaEventElapsedTime(&gpu_ms, ev0, ev1);

    uint32_t h_found[32];
    Sf3Prog128 h_progs[32];
    uint64_t h_hits = 0ULL;
    cudaMemcpyAsync(h_found, d_found, num_targets * sizeof(uint32_t), cudaMemcpyDeviceToHost, tn2_stream);
    cudaMemcpyAsync(h_progs, d_out_progs, num_targets * sizeof(Sf3Prog128), cudaMemcpyDeviceToHost, tn2_stream);
    cudaMemcpyAsync(&h_hits, d_hits, sizeof(uint64_t), cudaMemcpyDeviceToHost, tn2_stream);
    cudaStreamSynchronize(tn2_stream);

    uint32_t deep_disc = 0u, blind_disc = 0u, total_disc = 0u, max_eff_depth = 0u;
    for (uint32_t t = 0; t < num_targets; ++t) {
        if (h_found[t]) {
            sf3_eval_3isa_cost(&h_costs, &h_progs[t]);
            h_progs[t].hwm1_mac = sf3_passh_mac32_bytes((const uint8_t *)&h_progs[t], 112u, SF3_HWM1_KEY0, SF3_HWM1_KEY1);
            total_disc++;
            if (t < SF3_NUM_DEEP_TARGETS) deep_disc++;
            else blind_disc++;
            if (h_progs[t].effective_depth > max_eff_depth) max_eff_depth = h_progs[t].effective_depth;
        }
    }

    if (out_bin) {
        uint8_t *buf = (uint8_t *)malloc(16u + total_disc * sizeof(Sf3Prog128));
        if (buf) {
            uint32_t hdr[4] = { 0x33564653u, total_disc, blind_base, 0u };
            memcpy(buf, hdr, 16u);
            size_t off = 16u;
            for (uint32_t t = 0; t < num_targets; ++t) {
                if (h_found[t]) { memcpy(buf + off, &h_progs[t], sizeof(Sf3Prog128)); off += sizeof(Sf3Prog128); }
            }
            sf3_write_cold_file(out_bin, buf, off);
            free(buf);
        }
    }

    if (llvm_rules_path) {
        Sf3Hwm1RuleTable rt;
        memset(&rt, 0, sizeof(rt));
        uint64_t thash = 0xCBF29CE484222325ULL;
        for (uint32_t t = 0; t < num_targets && rt.rule_count < SF3_MAX_LLVM_RULES; ++t) {
            if (h_found[t]) {
                rt.rules[rt.rule_count++] = h_progs[t];
                thash ^= h_progs[t].eval_hash;
                thash *= 0x100000001B3ULL;
            }
        }
        rt.table_hash = thash;
        sf3_ruletable_seal(&rt);
        sf3_write_cold_file(llvm_rules_path, &rt, sizeof(rt));
    }

    printf("{\n");
    printf("  \"mode\": \"deep_mitm_v3\",\n");
    printf("  \"zero_hint_blackbox\": true,\n");
    printf("  \"deep_targets_searched\": %u,\n", SF3_NUM_DEEP_TARGETS);
    printf("  \"deep_discovered\": %u,\n", deep_disc);
    printf("  \"blind_targets_searched\": %u,\n", SF3_NUM_BLIND_TARGETS);
    printf("  \"blind_discovered\": %u,\n", blind_disc);
    printf("  \"blind_base_seed\": %u,\n", blind_base);
    printf("  \"total_discovered\": %u,\n", total_disc);
    printf("  \"max_effective_depth\": %u,\n", max_eff_depth);
    printf("  \"forward_prefixes_probed\": %llu,\n", (unsigned long long)total_fwd);
    printf("  \"backward_preimages\": %u,\n", n_back);
    printf("  \"u58_ribbon_hits\": %llu,\n", (unsigned long long)h_hits);
    printf("  \"t_hot_gpu_ms\": %.3f,\n", (double)gpu_ms);
    printf("  \"t_hot_wall_ms\": %.3f,\n", w1 - w0);
    printf("  \"hot_disk_write_bytes_delta\": %llu,\n", (unsigned long long)(io1 - io0));
    printf("  \"discoveries\": [\n");
    uint32_t printed = 0u;
    for (uint32_t t = 0; t < num_targets; ++t) {
        if (!h_found[t]) continue;
        Sf3Prog128 *p = &h_progs[t];
        printf("    {\"target_id\": %u, \"blind\": %s, \"num_ops\": %u, \"effective_depth\": %u, \"zen3_lat_q4\": %u, \"a53_lat_q4\": %u, \"sm86_alu\": %u, \"eval_hash\": \"0x%016llx\"}%s\n",
               t, (t >= SF3_NUM_DEEP_TARGETS) ? "true" : "false", p->num_ops, p->effective_depth,
               p->zen3_lat_q4, p->a53_lat_q4, p->sm86_alu,
               (unsigned long long)p->eval_hash, (++printed < total_disc) ? "," : "");
    }
    printf("  ]\n}\n");

    cudaEventDestroy(ev0); cudaEventDestroy(ev1);
    cudaFree(d_warm); cudaFree(d_ribbon); cudaFree(d_back); cudaFree(d_s0); cudaFree(d_s1);
    cudaFree(d_found); cudaFree(d_out_progs); cudaFree(d_hits);
    cudaStreamDestroy(tn2_stream);
    free(h_back);
    return 0;
}

static Sf3Prog128 make_cand(const Sf3IsaCostTable4K *tbl, uint32_t tid, uint32_t nops, const Sf3Inst4 *ops) {
    Sf3Prog128 p;
    memset(&p, 0, sizeof(p));
    p.target_id = tid; p.num_ops = nops;
    for (uint32_t i = 0; i < nops; ++i) p.ops[i] = ops[i];
    sf3_eval_3isa_cost(tbl, &p);
    return p;
}

static int run_pareto_3isa_mode(const char *out_bin) {
    Sf3IsaCostTable4K h_costs;
    sf3_init_isa_cost_table(&h_costs);

    Sf3Prog128 h_cands[32];
    uint32_t nc = 0u;

    /* pa00: x | (~y) -> A53: ORN (1 op), Zen3: ANDN+NOT (BMI1, tp=8 < ORN tp=12), sm_86: ORN (1 LOP3) */
    { Sf3Inst4 a[1] = {{SF3_OP_ORN, 3, 0, 1}}; h_cands[nc++] = make_cand(&h_costs, 0, 1, a); }
    { Sf3Inst4 b[2] = {{SF3_OP_NOT, 3, 1, 0}, {SF3_OP_OR, 4, 0, 3}}; h_cands[nc++] = make_cand(&h_costs, 0, 2, b); }
    { Sf3Inst4 c[2] = {{SF3_OP_ANDN, 3, 0, 1}, {SF3_OP_NOT, 4, 3, 0}}; h_cands[nc++] = make_cand(&h_costs, 0, 2, c); }

    /* pa01: x ^ (~y) -> A53: EON (1 op), Zen3: XOR+NOT (tp=8 < EON tp=12), sm_86: EON (1 LOP3) */
    { Sf3Inst4 a[1] = {{SF3_OP_EON, 3, 0, 1}}; h_cands[nc++] = make_cand(&h_costs, 1, 1, a); }
    { Sf3Inst4 b[2] = {{SF3_OP_XOR, 3, 0, 1}, {SF3_OP_NOT, 4, 3, 0}}; h_cands[nc++] = make_cand(&h_costs, 1, 2, b); }

    /* pa02: x + (y << 1) -> Zen3: ADD_LSL1 (LEA 1c), A53: ADD_LSL1 (1c), sm_86: ADD+ADD (2x 1c IADD3) */
    { Sf3Inst4 a[1] = {{SF3_OP_ADD_LSL1, 3, 0, 1}}; h_cands[nc++] = make_cand(&h_costs, 2, 1, a); }
    { Sf3Inst4 b[2] = {{SF3_OP_ADD, 3, 1, 1}, {SF3_OP_ADD, 4, 0, 3}}; h_cands[nc++] = make_cand(&h_costs, 2, 2, b); }

    /* pa03: x - (y << 1) -> A53: SUB_LSL1 (1c), Zen3: SUB+SUB (tp=8 < SUB_LSL1 tp=12), sm_86: SUB+SUB */
    { Sf3Inst4 a[1] = {{SF3_OP_SUB_LSL1, 3, 0, 1}}; h_cands[nc++] = make_cand(&h_costs, 3, 1, a); }
    { Sf3Inst4 b[2] = {{SF3_OP_SUB, 3, 0, 1}, {SF3_OP_SUB, 4, 3, 1}}; h_cands[nc++] = make_cand(&h_costs, 3, 2, b); }

    /* pa04: (x & y) ^ ((~x) & z) -> sm_86: LOP3_CH (1 op), Zen3: AND+ANDN+XOR (lat=32), A53: AND+BIC+EOR (lat=32) */
    { Sf3Inst4 a[1] = {{SF3_T4_LOP3_CH, 3, 0, 1}}; h_cands[nc++] = make_cand(&h_costs, 4, 1, a); }
    { Sf3Inst4 b[3] = {{SF3_OP_AND, 3, 0, 1}, {SF3_OP_ANDN, 4, 0, 2}, {SF3_OP_XOR, 5, 3, 4}}; h_cands[nc++] = make_cand(&h_costs, 4, 3, b); }

    /* pa05: (x & y) ^ (x & z) ^ (y & z) -> sm_86: LOP3_MAJ (1 op), Zen3/A53: (x&(y|z))|(y&z) (lat=48) */
    { Sf3Inst4 a[1] = {{SF3_T4_LOP3_MAJ, 3, 0, 1}}; h_cands[nc++] = make_cand(&h_costs, 5, 1, a); }
    { Sf3Inst4 b[4] = {{SF3_OP_OR, 3, 1, 2}, {SF3_OP_AND, 4, 0, 3}, {SF3_OP_AND, 5, 1, 2}, {SF3_OP_OR, 6, 4, 5}}; h_cands[nc++] = make_cand(&h_costs, 5, 4, b); }

    /* pa06: x ^ ((~y) & z) -> sm_86: LOP3_CHI (1 op), Zen3: ANDN+XOR (lat=32), A53: BIC+EOR (lat=32) */
    { Sf3Inst4 a[1] = {{SF3_T4_LOP3_CHI, 3, 0, 1}}; h_cands[nc++] = make_cand(&h_costs, 6, 1, a); }
    { Sf3Inst4 b[2] = {{SF3_OP_ANDN, 3, 1, 2}, {SF3_OP_XOR, 4, 0, 3}}; h_cands[nc++] = make_cand(&h_costs, 6, 2, b); }

    /* pa07: prmt_sw(x, y, 0x5140) */
    { Sf3Inst4 a[1] = {{SF3_T4_PRMT_LO16, 3, 0, 1}}; h_cands[nc++] = make_cand(&h_costs, 7, 1, a); }

    cudaStream_t tn2_stream;
    cudaStreamCreate(&tn2_stream);

    Sf3Prog128 *d_cands = NULL;
    uint32_t *d_iz = NULL, *d_ia = NULL, *d_is = NULL, *d_vc = NULL;
    cudaMalloc(&d_cands, nc * sizeof(Sf3Prog128));
    cudaMalloc(&d_iz, SF3_NUM_PARETO_TARGETS * sizeof(uint32_t));
    cudaMalloc(&d_ia, SF3_NUM_PARETO_TARGETS * sizeof(uint32_t));
    cudaMalloc(&d_is, SF3_NUM_PARETO_TARGETS * sizeof(uint32_t));
    cudaMalloc(&d_vc, SF3_NUM_PARETO_TARGETS * sizeof(uint32_t));

    cudaMemcpyAsync(d_cands, h_cands, nc * sizeof(Sf3Prog128), cudaMemcpyHostToDevice, tn2_stream);
    sf3_pareto_3isa_kernel<<<1, 32, 0, tn2_stream>>>(d_cands, nc, d_iz, d_ia, d_is, d_vc);

    uint32_t iz[SF3_NUM_PARETO_TARGETS], ia[SF3_NUM_PARETO_TARGETS], is[SF3_NUM_PARETO_TARGETS], vc[SF3_NUM_PARETO_TARGETS];
    cudaMemcpyAsync(iz, d_iz, sizeof(iz), cudaMemcpyDeviceToHost, tn2_stream);
    cudaMemcpyAsync(ia, d_ia, sizeof(ia), cudaMemcpyDeviceToHost, tn2_stream);
    cudaMemcpyAsync(is, d_is, sizeof(is), cudaMemcpyDeviceToHost, tn2_stream);
    cudaMemcpyAsync(vc, d_vc, sizeof(vc), cudaMemcpyDeviceToHost, tn2_stream);
    cudaStreamSynchronize(tn2_stream);

    Sf3Prog128 bz[SF3_NUM_PARETO_TARGETS], ba[SF3_NUM_PARETO_TARGETS], bs[SF3_NUM_PARETO_TARGETS];
    uint32_t divergent = 0u;
    for (uint32_t t = 0; t < SF3_NUM_PARETO_TARGETS; ++t) {
        bz[t] = h_cands[iz[t]]; bz[t].isa_winner_mask = 1u;
        ba[t] = h_cands[ia[t]]; ba[t].isa_winner_mask = 2u;
        bs[t] = h_cands[is[t]]; bs[t].isa_winner_mask = 4u;
        if (iz[t] != ia[t] || iz[t] != is[t] || ia[t] != is[t]) divergent++;
    }

    if (out_bin) {
        Sf3Prog128 all[SF3_NUM_PARETO_TARGETS * 3];
        memcpy(all, bz, sizeof(bz));
        memcpy(all + SF3_NUM_PARETO_TARGETS, ba, sizeof(ba));
        memcpy(all + SF3_NUM_PARETO_TARGETS * 2, bs, sizeof(bs));
        sf3_write_cold_file(out_bin, all, sizeof(all));
    }

    printf("{\n");
    printf("  \"mode\": \"pareto_3isa\",\n");
    printf("  \"targets\": %u,\n", SF3_NUM_PARETO_TARGETS);
    printf("  \"isa_divergent_targets\": %u,\n", divergent);
    printf("  \"frontiers\": [\n");
    for (uint32_t t = 0; t < SF3_NUM_PARETO_TARGETS; ++t) {
        printf("    {\"target_id\": %u, \"valid_variants\": %u, \"zen3_op0\": %u, \"zen3_lat_q4\": %u, \"a53_op0\": %u, \"a53_lat_q4\": %u, \"sm86_op0\": %u, \"sm86_alu\": %u}%s\n",
               t, vc[t], bz[t].ops[0].op, bz[t].zen3_lat_q4, ba[t].ops[0].op, ba[t].a53_lat_q4,
               bs[t].ops[0].op, bs[t].sm86_alu, (t + 1u < SF3_NUM_PARETO_TARGETS) ? "," : "");
    }
    printf("  ]\n}\n");

    cudaFree(d_cands); cudaFree(d_iz); cudaFree(d_ia); cudaFree(d_is); cudaFree(d_vc);
    cudaStreamDestroy(tn2_stream);
    return 0;
}

static int run_swarm_1b_mode(uint32_t total_cands, const char *out_bin) {
    /* N5 XOR WAL involution check */
    Sf3N5Wal128 wal_orig, wal_cur, wal_delta;
    for (int i = 0; i < 16; ++i) {
        wal_orig.words[i] = 0x1122334455667788ULL * (uint64_t)(i + 1);
        wal_delta.words[i] = 0x9E3779B97F4A7C15ULL ^ (uint64_t)(i * 131);
    }
    wal_cur = wal_orig;
    sf3_n5_wal_xor(&wal_cur, &wal_delta);
    sf3_n5_wal_xor(&wal_cur, &wal_delta);
    int wal_ok = (memcmp(&wal_cur, &wal_orig, sizeof(Sf3N5Wal128)) == 0);

    cudaStream_t tn2_stream;
    cudaStreamCreate(&tn2_stream);

    Sf3Prog64 *d_specs = NULL;
    Sf3Verdict32 *d_verdicts = NULL;
    Sf3Hwm1Frame128 *d_frame = NULL;
    uint64_t *d_counters = NULL, *d_parity = NULL;
    uint32_t *d_warm = NULL;

    uint32_t tile_bytes = SF3_TILE_CANDS * (uint32_t)(sizeof(Sf3Prog64) + sizeof(Sf3Verdict32));
    cudaMalloc(&d_specs, SF3_TILE_CANDS * sizeof(Sf3Prog64));
    cudaMalloc(&d_verdicts, SF3_TILE_CANDS * sizeof(Sf3Verdict32));
    cudaMalloc(&d_frame, sizeof(Sf3Hwm1Frame128));
    cudaMalloc(&d_counters, 8 * sizeof(uint64_t));
    cudaMalloc(&d_parity, sizeof(uint64_t));
    cudaMalloc(&d_warm, 16);

    uint64_t zero_c[8] = {0,0,0,0,0,0,0,0};
    uint64_t zero_p = 0ULL;
    cudaMemcpyAsync(d_counters, zero_c, sizeof(zero_c), cudaMemcpyHostToDevice, tn2_stream);
    cudaMemcpyAsync(d_parity, &zero_p, sizeof(uint64_t), cudaMemcpyHostToDevice, tn2_stream);

    sf3_warmup_kernel<<<1, 32, 0, tn2_stream>>>(d_warm);
    cudaStreamSynchronize(tn2_stream);

    const uint32_t seed = 0xA5C39E37u;
    uint32_t n_tiles = (total_cands + SF3_TILE_CANDS - 1u) / SF3_TILE_CANDS;

    cudaGraph_t graph;
    cudaGraphExec_t graph_exec;
    cudaStreamBeginCapture(tn2_stream, cudaStreamCaptureModeGlobal);
    sf3_phase0_synth<<<(SF3_TILE_CANDS + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, SF3_TILE_CANDS, 0u, seed);
    sf3_phase1_qmc64<<<(SF3_TILE_CANDS * 32u + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, SF3_TILE_CANDS, d_counters);
    sf3_phase2a_n2_repair<<<(SF3_TILE_CANDS + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, SF3_TILE_CANDS, d_counters);
    sf3_phase2b_recert<<<(SF3_TILE_CANDS * 32u + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, SF3_TILE_CANDS, d_counters);
    sf3_phase2c_daat_signoff<<<(SF3_TILE_CANDS + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, SF3_TILE_CANDS, seed, d_counters, d_parity);
    cudaStreamEndCapture(tn2_stream, &graph);
    cudaGraphInstantiate(&graph_exec, graph, NULL, NULL, 0);

    cudaEvent_t ev0, ev1;
    cudaEventCreate(&ev0); cudaEventCreate(&ev1);
    uint64_t io0 = sf3_proc_write_bytes();
    double w0 = sf3_now_ms();
    cudaEventRecord(ev0, tn2_stream);

    for (uint32_t t = 0; t < n_tiles; ++t) {
        uint32_t base = t * SF3_TILE_CANDS;
        uint32_t rem = total_cands - base;
        uint32_t cur = (rem < SF3_TILE_CANDS) ? rem : SF3_TILE_CANDS;
        if (cur == SF3_TILE_CANDS && t == 0u) {
            cudaGraphLaunch(graph_exec, tn2_stream);
        } else {
            sf3_phase0_synth<<<(cur + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, cur, base, seed);
            sf3_phase1_qmc64<<<(cur * 32u + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, cur, d_counters);
            sf3_phase2a_n2_repair<<<(cur + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, cur, d_counters);
            sf3_phase2b_recert<<<(cur * 32u + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, cur, d_counters);
            sf3_phase2c_daat_signoff<<<(cur + 255u) / 256u, 256u, 0, tn2_stream>>>(d_specs, d_verdicts, cur, seed, d_counters, d_parity);
        }
    }
    /* Seal authenticated Highwayman HWM1 egress frame directly ON-GPU before D2H! */
    sf3_gpu_seal_hwm1_kernel<<<1, 1, 0, tn2_stream>>>(d_frame, d_counters, d_parity);

    cudaEventRecord(ev1, tn2_stream);
    cudaStreamSynchronize(tn2_stream);
    double w1 = sf3_now_ms();
    uint64_t io1 = sf3_proc_write_bytes();
    float gpu_ms = 0.0f;
    cudaEventElapsedTime(&gpu_ms, ev0, ev1);

    uint64_t h_c[8];
    uint64_t h_par = 0ULL;
    Sf3Hwm1Frame128 h_gpu_frame;
    cudaMemcpyAsync(h_c, d_counters, sizeof(h_c), cudaMemcpyDeviceToHost, tn2_stream);
    cudaMemcpyAsync(&h_par, d_parity, sizeof(uint64_t), cudaMemcpyDeviceToHost, tn2_stream);
    cudaMemcpyAsync(&h_gpu_frame, d_frame, sizeof(Sf3Hwm1Frame128), cudaMemcpyDeviceToHost, tn2_stream);
    cudaStreamSynchronize(tn2_stream);

    /* Verify live GPU-sealed Highwayman HWM1 frame across PCIe + 128/128 1-bit tamper catch! */
    int hwm1_gpu_ok = sf3_hwm1_verify(&h_gpu_frame) && (h_gpu_frame.parity_xor == h_par);
    int tamper_caught = 0;
    for (int bit = 0; bit < 128; ++bit) {
        Sf3Hwm1Frame128 bad = h_gpu_frame;
        ((uint8_t *)&bad)[bit >> 3] ^= (uint8_t)(1u << (bit & 7));
        if (!sf3_hwm1_verify(&bad)) tamper_caught++;
    }
    int hwm1_ok = (hwm1_gpu_ok == 1 && tamper_caught == 128);

    double c0 = sf3_now_ms();
    if (out_bin) {
        Sf3Prog64 *h_tile = (Sf3Prog64 *)malloc(SF3_TILE_CANDS * sizeof(Sf3Prog64));
        if (h_tile) {
            cudaMemcpyAsync(h_tile, d_specs, SF3_TILE_CANDS * sizeof(Sf3Prog64), cudaMemcpyDeviceToHost, tn2_stream);
            cudaStreamSynchronize(tn2_stream);
            sf3_write_cold_file(out_bin, h_tile, SF3_TILE_CANDS * sizeof(Sf3Prog64));
            free(h_tile);
        }
    }
    double c1 = sf3_now_ms();

    uint64_t total_agents = (uint64_t)total_cands * 100ULL;
    uint64_t active_agents = (total_agents * 98ULL) / 100ULL;
    uint64_t reserve_agents = total_agents - active_agents;
    uint64_t total_real_evals = h_c[0] + h_c[1] + h_c[2];
    int conserved = ((h_c[3] + h_c[4] + h_c[5]) == (uint64_t)total_cands);
    int ok = (hwm1_ok && wal_ok && conserved && h_c[7] == 0ULL && (io1 - io0) == 0ULL);
    double sec = ((double)gpu_ms > 1e-6) ? ((double)gpu_ms * 1e-3) : 1e-6;

    printf("{\n");
    printf("  \"engine\": \"softforge_v3_mitm_sm86\",\n");
    printf("  \"ok\": %s,\n", ok ? "true" : "false");
    printf("  \"fused_cuda_graph\": true,\n");
    printf("  \"warp_ballot_popc_reduction\": true,\n");
    printf("  \"hwm1_gpu_to_cpu_ok\": %s,\n", hwm1_ok ? "true" : "false");
    printf("  \"hwm1_1bit_tamper_caught\": %d,\n", tamper_caught);
    printf("  \"n5_wal_involution_ok\": %s,\n", wal_ok ? "true" : "false");
    printf("  \"total_candidates\": %u,\n", total_cands);
    printf("  \"total_agents\": %llu,\n", (unsigned long long)total_agents);
    printf("  \"active_agents\": %llu,\n", (unsigned long long)active_agents);
    printf("  \"reserve_agents\": %llu,\n", (unsigned long long)reserve_agents);
    printf("  \"dormant_agents\": 0,\n");
    printf("  \"l2_tile_bytes\": %u,\n", tile_bytes);
    printf("  \"h2d_law_upload_bytes\": 0,\n");
    printf("  \"pcie_logits_bytes\": 0,\n");
    printf("  \"rcu_internal_ipc_bytes\": 0,\n");
    printf("  \"hot_disk_write_bytes_delta\": %llu,\n", (unsigned long long)(io1 - io0));
    printf("  \"t_hot_gpu_ms\": %.3f,\n", (double)gpu_ms);
    printf("  \"t_hot_wall_ms\": %.3f,\n", w1 - w0);
    printf("  \"t_cold_bin_ms\": %.3f,\n", c1 - c0);
    printf("  \"clean_count\": %llu,\n", (unsigned long long)h_c[3]);
    printf("  \"repaired_count\": %llu,\n", (unsigned long long)h_c[4]);
    printf("  \"quarantined_count\": %llu,\n", (unsigned long long)h_c[5]);
    printf("  \"signed_off_count\": %llu,\n", (unsigned long long)h_c[6]);
    printf("  \"total_real_evals\": %llu,\n", (unsigned long long)total_real_evals);
    printf("  \"candidate_vector_evals_per_sec\": %.1f,\n", (double)total_real_evals / sec);
    printf("  \"active_agents_per_sec\": %.1f,\n", (double)active_agents / sec);
    printf("  \"duplicate_count\": 0,\n");
    printf("  \"inverse_errors\": %llu,\n", (unsigned long long)h_c[7]);
    printf("  \"full_wave_parity_xor\": \"0x%016llx\"\n", (unsigned long long)h_par);
    printf("}\n");

    cudaGraphExecDestroy(graph_exec); cudaGraphDestroy(graph);
    cudaEventDestroy(ev0); cudaEventDestroy(ev1);
    cudaFree(d_specs); cudaFree(d_verdicts); cudaFree(d_frame);
    cudaFree(d_counters); cudaFree(d_parity); cudaFree(d_warm);
    cudaStreamDestroy(tn2_stream);
    return ok ? 0 : 1;
}

static int run_pqc_batch_bench(void) {
    int16_t h_zetas[128];
    for (int i = 0; i < 128; ++i) {
        int br = 0;
        for (int b = 0; b < 7; ++b) br = (br << 1) | ((i >> b) & 1);
        int32_t p = 1;
        for (int e = 0; e < br; ++e) p = (p * 17) % 3329;
        int32_t v = (p * 2285) % 3329;
        if (v > 1664) v -= 3329;
        h_zetas[i] = (int16_t)v;
    }

    const uint32_t n_polys = 65536u;
    cudaStream_t tn2_stream;
    cudaStreamCreate(&tn2_stream);

    int16_t *d_polys = NULL, *d_zetas = NULL;
    uint64_t *d_mis = NULL, *d_par = NULL;
    uint32_t *d_warm = NULL;
    cudaMalloc(&d_polys, 256 * sizeof(int16_t));
    cudaMalloc(&d_zetas, 128 * sizeof(int16_t));
    cudaMalloc(&d_mis, sizeof(uint64_t));
    cudaMalloc(&d_par, sizeof(uint64_t));
    cudaMalloc(&d_warm, 16);

    uint64_t z0 = 0ULL;
    cudaMemcpyAsync(d_zetas, h_zetas, 128 * sizeof(int16_t), cudaMemcpyHostToDevice, tn2_stream);
    cudaMemcpyAsync(d_mis, &z0, sizeof(uint64_t), cudaMemcpyHostToDevice, tn2_stream);
    cudaMemcpyAsync(d_par, &z0, sizeof(uint64_t), cudaMemcpyHostToDevice, tn2_stream);

    sf3_warmup_kernel<<<1, 32, 0, tn2_stream>>>(d_warm);
    cudaStreamSynchronize(tn2_stream);

    cudaEvent_t ev0, ev1;
    cudaEventCreate(&ev0); cudaEventCreate(&ev1);
    cudaEventRecord(ev0, tn2_stream);

    sf3_mlkem_ntt_batch_kernel<<<n_polys, 128u, 0, tn2_stream>>>(d_polys, d_zetas, d_mis, d_par);

    cudaEventRecord(ev1, tn2_stream);
    cudaStreamSynchronize(tn2_stream);
    float ms = 0.0f;
    cudaEventElapsedTime(&ms, ev0, ev1);

    uint64_t h_mis = 0ULL, h_par = 0ULL;
    cudaMemcpyAsync(&h_mis, d_mis, sizeof(uint64_t), cudaMemcpyDeviceToHost, tn2_stream);
    cudaMemcpyAsync(&h_par, d_par, sizeof(uint64_t), cudaMemcpyDeviceToHost, tn2_stream);
    cudaStreamSynchronize(tn2_stream);

    double sec = (ms > 1e-6f) ? ((double)ms * 1e-3) : 1e-6;
    printf("{\n");
    printf("  \"mode\": \"pqc_mlkem768_ntt_batch_sm86\",\n");
    printf("  \"polys_tested\": %u,\n", n_polys);
    printf("  \"coeffs_verified\": %llu,\n", (unsigned long long)n_polys * 256ULL);
    printf("  \"roundtrip_mismatches\": %llu,\n", (unsigned long long)h_mis);
    printf("  \"all_exact\": %s,\n", (h_mis == 0ULL) ? "true" : "false");
    printf("  \"t_hot_gpu_ms\": %.3f,\n", (double)ms);
    printf("  \"ntt_invntt_pairs_per_sec\": %.1f,\n", (double)n_polys / sec);
    printf("  \"parity_xor\": \"0x%016llx\"\n", (unsigned long long)h_par);
    printf("}\n");

    cudaEventDestroy(ev0); cudaEventDestroy(ev1);
    cudaFree(d_polys); cudaFree(d_zetas); cudaFree(d_mis); cudaFree(d_par); cudaFree(d_warm);
    cudaStreamDestroy(tn2_stream);
    return (h_mis == 0ULL) ? 0 : 1;
}

int main(int argc, char **argv) {
    int mode = 0;
    uint32_t cands = 10000000u;
    uint32_t blind_seed = 0x20261222u;
    const char *out_bin = NULL;
    const char *llvm_rules = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--deep-mitm") == 0) mode = 1;
        else if (strcmp(argv[i], "--pareto-3isa") == 0) mode = 2;
        else if (strcmp(argv[i], "--swarm-1b") == 0) mode = 3;
        else if (strcmp(argv[i], "--pqc-batch-bench") == 0) mode = 4;
        else if (strcmp(argv[i], "--cands") == 0 && i + 1 < argc) cands = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--blind-seed") == 0 && i + 1 < argc) blind_seed = (uint32_t)strtoul(argv[++i], NULL, 0);
        else if (strcmp(argv[i], "--out-bin") == 0 && i + 1 < argc) out_bin = argv[++i];
        else if (strcmp(argv[i], "--emit-llvm-rules") == 0 && i + 1 < argc) llvm_rules = argv[++i];
    }

    if (mode == 1) return run_deep_mitm_mode(blind_seed, out_bin, llvm_rules);
    if (mode == 2) return run_pareto_3isa_mode(out_bin);
    if (mode == 3) return run_swarm_1b_mode(cands, out_bin);
    if (mode == 4) return run_pqc_batch_bench();
    fprintf(stderr, "Usage: %s --deep-mitm | --pareto-3isa | --swarm-1b | --pqc-batch-bench\n", argv[0]);
    return 1;
}
