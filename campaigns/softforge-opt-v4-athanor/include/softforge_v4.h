#ifndef SOFTFORGE_V4_H
#define SOFTFORGE_V4_H

/*
 * SoftForge-Opt v4 ("Athanor") - Pure-Softspace Dual-Compiled C11/CUDA Substrate
 *
 * Strictly zero C++ STL in CUDA, zero heap allocations, zero FMA in U60/CT/integer paths,
 * zero libm.so. Enforces AP-1..AP-8, N2..N6 purity (N1 banned), Highwayman HWM1 framing,
 * Track 2B 32/64-bit bijections, Merlin Funnel gating, data-driven LLVM-19 DAG bytecode,
 * and exact IEEE-754 binary16 bit-level reference specifications.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#if defined(__CUDACC__)
#define SF4_HD __host__ __device__ __forceinline__
#define SF4_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define SF4_HD static inline
#if defined(__cplusplus)
#define SF4_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define SF4_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif
#endif

/* ============================================================================
 * 1. Exact Cache-Line-Aligned POD Descriptors (_Static_assert-locked)
 * ============================================================================ */

typedef struct {
    uint8_t op;   /* Sf4Opcode */
    uint8_t dst;  /* virtual reg 3..13 */
    uint8_t s0;   /* 0..2=inputs x,y,z; 3..13=temps; 14=imm0; 15=const_1 */
    uint8_t s1;   /* 0..2=inputs x,y,z; 3..13=temps; 14=imm0; 15=const_1 */
} Sf4Inst4;
SF4_STATIC_ASSERT(sizeof(Sf4Inst4) == 4, "Sf4Inst4 must be 4 B");

typedef struct {
    uint32_t cand_id;
    uint32_t target_id;
    uint32_t seed_u32;
    uint32_t flags;
    Sf4Inst4 ops[8];
    uint64_t eval_hash;
    uint32_t qmc_pass;
    uint32_t nc_pass;
} Sf4Prog64;
SF4_STATIC_ASSERT(sizeof(Sf4Prog64) == 64, "Sf4Prog64 must be 64 B");

/* Data-driven LLVM-19 LHS->RHS Rewrite Descriptor (128 B = 2 cache lines) */
#define SF4_ALIVE2_NSW    0x01u
#define SF4_ALIVE2_NUW    0x02u
#define SF4_ALIVE2_EXACT  0x04u
#define SF4_ALIVE2_PROVED 0x08u

/* Per-instruction Alive2 poison flags packed in upper bits of Sf4Inst4.dst */
#define SF4_DST_REG(d)    ((uint8_t)((d) & 0x0Fu))
#define SF4_DST_NSW       0x10u
#define SF4_DST_NUW       0x20u
#define SF4_DST_EXACT     0x40u

typedef struct {
    uint64_t dag_sig64;      /* Canonical N6 structural signature of LHS DAG */
    uint64_t eval_hash;      /* 64-pt adversarial QMC hash */
    uint32_t rule_id;
    uint32_t alive2_flags;   /* bit0=nsw, bit1=nuw, bit2=exact, bit3=proved_lean_alive2 */
    uint8_t  lhs_nops;
    uint8_t  rhs_nops;
    uint8_t  num_inputs;
    uint8_t  bit_width;      /* 32 or 64 */
    uint16_t lhs_mca_q4;     /* llvm-mca-19 calibrated LHS cost (Q4 cycles) */
    uint16_t rhs_mca_q4;     /* llvm-mca-19 calibrated RHS cost (Q4 cycles) */
    uint32_t lhs_imm0;       /* Optional immediate operand for LHS (reg 14) */
    uint32_t rhs_imm0;       /* Optional immediate operand for RHS (reg 14) */
    Sf4Inst4 lhs_ops[10];    /* 40 B: extracted LLVM SSA DAG */
    Sf4Inst4 rhs_ops[10];    /* 40 B: GPU-synthesized & Lean-proved replacement */
    uint32_t hwm1_mac;
    uint32_t flags;
} Sf4Dag128;
SF4_STATIC_ASSERT(sizeof(Sf4Dag128) == 128, "Sf4Dag128 must be 128 B (2 cache lines)");

/* Highwayman HWM1 v4 Authenticated Frames */
#define SF4_HWM1_MAGIC      0x314D5748u /* "HWM1" */
#define SF4_HWM1_RULE_MAGIC 0x34465348u /* "HSF4" */
#define SF4_HWM1_KEY0       0xA5C39E37u
#define SF4_HWM1_KEY1       0x7F4A7C15u

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t frame_type;
    uint32_t seq_no;
    uint32_t payload_len;
    uint64_t parity_xor;
    uint64_t eval_count;
    uint32_t mac32;
    uint32_t flags;
    uint8_t  payload[88];
} Sf4Hwm1Frame128;
SF4_STATIC_ASSERT(sizeof(Sf4Hwm1Frame128) == 128, "Sf4Hwm1Frame128 must be 128 B");

#define SF4_MAX_RULES 62u

typedef struct {
    uint32_t  magic;
    uint32_t  version;
    uint32_t  rule_count;
    uint32_t  mac32;
    uint64_t  table_hash;
    uint8_t   reserved[232];
    Sf4Dag128 rules[SF4_MAX_RULES]; /* 62 * 128 = 7,936 B */
} Sf4Hwm1RuleTable8K;
SF4_STATIC_ASSERT(sizeof(Sf4Hwm1RuleTable8K) == 8192, "Sf4Hwm1RuleTable8K must be 8,192 B");

typedef struct {
    uint16_t zen3_lat_q4[32];
    uint16_t zen3_tp_q4[32];
    uint32_t table_mac;
    uint32_t version;
    uint8_t  pad[3960];
} Sf4IsaCostTable4K;
SF4_STATIC_ASSERT(sizeof(Sf4IsaCostTable4K) == 4096, "Sf4IsaCostTable4K must be 4,096 B");

typedef struct {
    uint64_t epoch;
    uint64_t active_claims;
    uint64_t completed_slices;
    uint64_t alert_bitmap;
    uint32_t mac32;
    uint32_t rcu_seq;
    uint8_t  pad[216];
} SsRcuBlackboard256;
SF4_STATIC_ASSERT(sizeof(SsRcuBlackboard256) == 256, "SsRcuBlackboard256 must be 256 B");

typedef struct {
    uint64_t words[16];
} Sf4N5Wal128;
SF4_STATIC_ASSERT(sizeof(Sf4N5Wal128) == 128, "Sf4N5Wal128 must be 128 B");

typedef struct {
    uint64_t bits[256];
    uint32_t seed0;
    uint32_t seed1;
    uint32_t count;
    uint32_t mac32;
} Sf4U58Ribbon2K;
SF4_STATIC_ASSERT(sizeof(Sf4U58Ribbon2K) == 2064, "Sf4U58Ribbon2K must be 2,064 B");

typedef struct {
    uint32_t basin_score[2048];
    uint32_t basin_hits[2048];
} Hwm1BasinTable16K;
SF4_STATIC_ASSERT(sizeof(Hwm1BasinTable16K) == 16384, "Hwm1BasinTable16K must be 16,384 B");

/* ============================================================================
 * 2. Pass-H Keyed ARX MAC32, Highwayman Seal/Verify, Merlin Funnel & Bijections
 * ============================================================================ */

SF4_HD uint32_t sf4_rotr32(uint32_t x, uint32_t r) {
    r &= 31u;
    return (x >> r) | (x << ((32u - r) & 31u));
}

SF4_HD uint32_t sf4_rotl32(uint32_t x, uint32_t r) {
    r &= 31u;
    return (x << r) | (x >> ((32u - r) & 31u));
}

SF4_HD uint32_t sf4_arx_mix32(uint32_t a, uint32_t b) {
    a ^= b;
    a += sf4_rotr32(a, 7u) ^ 0x9E3779B1u;
    a ^= a >> 13;
    a *= 0x85EBCA6Bu;
    a ^= a >> 16;
    return a;
}

SF4_HD uint32_t sf4_passh_mac32_bytes(const uint8_t *data, size_t len, uint32_t k0, uint32_t k1) {
    uint32_t h0 = k0 ^ (uint32_t)len;
    uint32_t h1 = k1 ^ 0x517CC1B7u;
    size_t i = 0;
    while (i + 4 <= len) {
        uint32_t w = (uint32_t)data[i]
                   | ((uint32_t)data[i + 1] << 8)
                   | ((uint32_t)data[i + 2] << 16)
                   | ((uint32_t)data[i + 3] << 24);
        h0 = sf4_arx_mix32(h0, w ^ h1);
        h1 = sf4_arx_mix32(h1 + w, sf4_rotl32(h0, 11u));
        i += 4;
    }
    while (i < len) {
        h0 = sf4_arx_mix32(h0, (uint32_t)data[i] + 0x9Eu);
        h1 ^= sf4_rotl32(h0, 5u);
        i++;
    }
    return sf4_arx_mix32(h0, h1 ^ 0xC2B2AE35u);
}

SF4_HD void sf4_hwm1_seal(Sf4Hwm1Frame128 *f) {
    f->magic = SF4_HWM1_MAGIC;
    f->version = 4u;
    f->mac32 = 0u;
    uint8_t raw[128];
    memcpy(raw, f, 128);
    f->mac32 = sf4_passh_mac32_bytes(raw, 128, SF4_HWM1_KEY0, SF4_HWM1_KEY1);
}

SF4_HD int sf4_hwm1_verify(const Sf4Hwm1Frame128 *f) {
    if (f->magic != SF4_HWM1_MAGIC || f->version != 4u) return 0;
    uint32_t saved = f->mac32;
    Sf4Hwm1Frame128 tmp;
    memcpy(&tmp, f, 128);
    tmp.mac32 = 0u;
    uint8_t raw[128];
    memcpy(raw, &tmp, 128);
    return (sf4_passh_mac32_bytes(raw, 128, SF4_HWM1_KEY0, SF4_HWM1_KEY1) == saved) ? 1 : 0;
}

SF4_HD void sf4_ruletable_seal(Sf4Hwm1RuleTable8K *rt) {
    rt->magic = SF4_HWM1_RULE_MAGIC;
    rt->version = 4u;
    rt->mac32 = 0u;
    rt->mac32 = sf4_passh_mac32_bytes((const uint8_t *)rt, sizeof(Sf4Hwm1RuleTable8K), SF4_HWM1_KEY0 ^ 0x44u, SF4_HWM1_KEY1 ^ 0x88u);
}

SF4_HD int sf4_ruletable_verify(const Sf4Hwm1RuleTable8K *rt) {
    if (rt->magic != SF4_HWM1_RULE_MAGIC || rt->version != 4u || rt->rule_count > SF4_MAX_RULES) return 0;
    uint32_t saved = rt->mac32;
    Sf4Hwm1RuleTable8K tmp;
    memcpy(&tmp, rt, sizeof(Sf4Hwm1RuleTable8K));
    tmp.mac32 = 0u;
    uint32_t calc = sf4_passh_mac32_bytes((const uint8_t *)&tmp, sizeof(Sf4Hwm1RuleTable8K), SF4_HWM1_KEY0 ^ 0x44u, SF4_HWM1_KEY1 ^ 0x88u);
    return (calc == saved) ? 1 : 0;
}

#define SF4_STRIDE32 0x9E3779B1u
#define SF4_INV32    0x0E8B2F51u
#define SF4_STRIDE64 0x9E3779B97F4A7C15ULL
#define SF4_INV64    0xF1DE83E19937733DULL

SF4_HD uint32_t sf4_biject32_fwd(uint32_t u, uint32_t seed) { return (uint32_t)(u * SF4_STRIDE32 + seed); }
SF4_HD uint32_t sf4_biject32_inv(uint32_t y, uint32_t seed) { return (uint32_t)((y - seed) * SF4_INV32); }
SF4_HD uint64_t sf4_biject64_fwd(uint64_t u, uint64_t seed) { return (uint64_t)(u * SF4_STRIDE64 + seed); }
SF4_HD uint64_t sf4_biject64_inv(uint64_t y, uint64_t seed) { return (uint64_t)((y - seed) * SF4_INV64); }

SF4_HD void sf4_n5_wal_xor(Sf4N5Wal128 *state, const Sf4N5Wal128 *delta) {
    for (int i = 0; i < 16; ++i) state->words[i] ^= delta->words[i];
}

SF4_HD uint32_t sf4_merlin_funnel_tier(uint32_t n3a_trit, uint32_t u58_hit, uint32_t qmc_pass, uint32_t nc_pass) {
    if (n3a_trit == 0u) return 4u;
    if (u58_hit == 0u)  return 3u;
    if (qmc_pass < 64u || nc_pass < 3u) return 2u;
    return 1u;
}

/* ============================================================================
 * 3. Data-Driven LLVM-19 DAG Bytecode ISA (Shared by Extract, GPU, Lean, Apply)
 * ============================================================================ */

enum Sf4Opcode {
    SF4_OP_NOP    = 0,
    SF4_OP_ADD    = 1,  /* s0 + s1 */
    SF4_OP_SUB    = 2,  /* s0 - s1 */
    SF4_OP_AND    = 3,  /* s0 & s1 */
    SF4_OP_OR     = 4,  /* s0 | s1 */
    SF4_OP_XOR    = 5,  /* s0 ^ s1 */
    SF4_OP_SHL    = 6,  /* s0 << (s1 & 31) */
    SF4_OP_LSHR   = 7,  /* s0 >> (s1 & 31) */
    SF4_OP_ASHR   = 8,  /* (int32_t)s0 >> (s1 & 31) */
    SF4_OP_NOT    = 9,  /* ~s0 */
    SF4_OP_NEG    = 10, /* 0 - s0 */
    SF4_OP_ANDN   = 11, /* (~s0) & s1 */
    SF4_OP_ADD1   = 12, /* s0 + 1 */
    SF4_OP_SUB1   = 13, /* s0 - 1 */
    SF4_OP_SHL1   = 14, /* s0 << 1 */
    SF4_OP_LSHR1  = 15, /* s0 >> 1 */
    SF4_OP_LSHR31 = 16, /* s0 >> 31 */
    SF4_OP_ASHR31 = 17, /* (int32_t)s0 >> 31 */
    SF4_OP_MUL    = 18, /* s0 * s1 */
    SF4_OP_SEL_EQ0 = 19 /* (s0 == 0) ? s1 : r2 (select eq 0) */
};

SF4_HD uint32_t sf4_exec_dag_op(uint8_t op, uint32_t a, uint32_t b, uint32_t r2) {
    switch (op) {
        case SF4_OP_NOP:     return a;
        case SF4_OP_ADD:     return a + b;
        case SF4_OP_SUB:     return a - b;
        case SF4_OP_AND:     return a & b;
        case SF4_OP_OR:      return a | b;
        case SF4_OP_XOR:     return a ^ b;
        case SF4_OP_SHL:     return a << (b & 31u);
        case SF4_OP_LSHR:    return a >> (b & 31u);
        case SF4_OP_ASHR:    return (uint32_t)((int32_t)a >> (b & 31u));
        case SF4_OP_NOT:     return ~a;
        case SF4_OP_NEG:     return 0u - a;
        case SF4_OP_ANDN:    return (~a) & b;
        case SF4_OP_ADD1:    return a + 1u;
        case SF4_OP_SUB1:    return a - 1u;
        case SF4_OP_SHL1:    return a << 1;
        case SF4_OP_LSHR1:   return a >> 1;
        case SF4_OP_LSHR31:  return a >> 31;
        case SF4_OP_ASHR31:  return (uint32_t)((int32_t)a >> 31);
        case SF4_OP_MUL:     return a * b;
        case SF4_OP_SEL_EQ0: return (a == 0u) ? b : r2;
        default:             return a;
    }
}

SF4_HD uint32_t sf4_eval_dag_ops(
    const Sf4Inst4 *ops, uint32_t nops, uint32_t imm0,
    uint32_t x0, uint32_t x1, uint32_t x2
) {
    uint32_t regs[16];
    regs[0] = x0; regs[1] = x1; regs[2] = x2;
    for (int i = 3; i < 14; ++i) regs[i] = 0u;
    regs[14] = imm0;
    regs[15] = 1u;
    uint32_t last = x0;
    uint32_t n = (nops > 10u) ? 10u : nops;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t a = regs[ops[i].s0 & 15u];
        uint32_t b = regs[ops[i].s1 & 15u];
        uint32_t v = sf4_exec_dag_op(ops[i].op, a, b, x2);
        uint32_t d = ops[i].dst & 15u;
        if (d >= 3u && d <= 13u) regs[d] = v;
        last = v;
    }
    return last;
}

/* Canonical N6 structural signature of an LHS DAG (commutativity-invariant) */
SF4_HD uint64_t sf4_dag_canonical_sig(const Sf4Inst4 *ops, uint32_t nops, uint32_t imm0) {
    uint64_t h = 0xCBF29CE484222325ULL ^ ((uint64_t)nops << 48) ^ ((uint64_t)imm0 << 16);
    uint32_t n = (nops > 10u) ? 10u : nops;
    for (uint32_t i = 0; i < n; ++i) {
        uint8_t op = ops[i].op;
        uint8_t s0 = ops[i].s0;
        uint8_t s1 = ops[i].s1;
        /* Canonicalize commutative binary ops (ADD, AND, OR, XOR, MUL) */
        if ((op == SF4_OP_ADD || op == SF4_OP_AND || op == SF4_OP_OR || op == SF4_OP_XOR || op == SF4_OP_MUL) && s0 > s1) {
            uint8_t tmp = s0; s0 = s1; s1 = tmp;
        }
        uint32_t word = (uint32_t)op | ((uint32_t)SF4_DST_REG(ops[i].dst) << 8) | ((uint32_t)s0 << 16) | ((uint32_t)s1 << 24);
        h ^= (uint64_t)word;
        h *= 0x100000001B3ULL;
    }
    return h;
}

/* ============================================================================
 * 4. Adversarial 64-pt QMC Bank & Exact Software IEEE-754 Binary16 Reference
 * ============================================================================ */

SF4_HD uint32_t sf4_qmc_x0(uint32_t idx) {
    if (idx == 0u) return 0x00000000u;
    if (idx == 1u) return 0xFFFFFFFFu;
    if (idx == 2u) return 0x80000000u;
    if (idx == 3u) return 0x7FFFFFFFu;
    if (idx == 4u) return 0x00000001u;
    if (idx == 5u) return 0x00000016u;
    if (idx == 6u) return 0x00000116u;
    if (idx == 7u) return 0x55555555u;
    if (idx == 8u) return 0xAAAAAAAAu;
    return sf4_arx_mix32(idx * 0x9E3779B1u, 0x243F6A88u);
}

SF4_HD uint32_t sf4_qmc_x1(uint32_t idx) {
    if (idx == 0u) return 0x12345678u;
    if (idx == 1u) return 0x00000000u;
    if (idx == 2u) return 0x80000001u;
    if (idx == 3u) return 0xFFFFFFFFu;
    if (idx == 4u) return 0x00000002u;
    return sf4_arx_mix32(idx * 0x85EBCA6Bu, 0x85A308D3u);
}

SF4_HD uint32_t sf4_qmc_x2(uint32_t idx) {
    if (idx == 0u) return 0xDEADBEEFu;
    if (idx == 1u) return 0x00000001u;
    if (idx == 2u) return 0x00000000u;
    return sf4_arx_mix32(idx * 0xC2B2AE35u, 0x13198A2Eu);
}

/* Exact pure-integer IEEE-754 binary16 encoding for small signed integers [-16..+16] (0 ULP exact!) */
SF4_HD uint16_t sf4_small_int_to_fp16_bits(int32_t v) {
    if (v == 0) return 0x0000u;
    uint16_t sign = (v < 0) ? 0x8000u : 0x0000u;
    uint32_t mag = (uint32_t)((v < 0) ? -v : v);
    /* Find floor(log2(mag)) for mag in [1..31] */
    uint32_t e = 0u;
    uint32_t tmp = mag;
    while (tmp > 1u) { tmp >>= 1; e++; }
    uint32_t frac = (mag - (1u << e)) << (10u - e);
    uint32_t exp_bits = (15u + e) << 10;
    return (uint16_t)(sign | exp_bits | frac);
}

#endif /* SOFTFORGE_V4_H */
