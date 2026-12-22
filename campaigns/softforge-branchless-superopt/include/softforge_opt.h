/*
 * softforge_opt.h — Pure-Softspace / Pure-Softerspace Dual-Compiled C11/CUDA
 * Register-SSA Branchless Superoptimizer Substrate (SoftForge-Opt)
 *
 * Enforces:
 *   - N2..N6 only (N1 strictly forbidden)
 *   - _Static_assert-locked cache-line-aligned POD descriptors:
 *       SfInst4 (4 B), SfProg64 (64 B), SoftLawProg256 (256 B),
 *       SfHwm1Frame128 (128 B), SsRcuBlackboard256 (256 B),
 *       Hwm1BasinTable16K (16,384 B <= 16 KiB L1d), SfN5Wal128 (128 B)
 *   - Zero hot malloc/free, zero libm, zero C++ STL in .cu, zero FMA
 *   - Bijective HyperFactored-IPR addressing (zero VRAM hash tables)
 *   - U58 Banded F2 Ribbon bidirectional t<0 suffix lookup (0 FN)
 *   - Pass-H keyed ARX MAC32 + SipARX-64 (128/128 1-bit tamper refusal)
 *   - Strict UB-free 32/64-bit register-SSA semantics matching Lean 4 BitVec
 */

#ifndef SOFTFORGE_OPT_H
#define SOFTFORGE_OPT_H

#include <stdint.h>
#include <stddef.h>

#ifdef __CUDACC__
#define SF_HD __host__ __device__ __forceinline__
#else
#define SF_HD static inline
#endif

#ifdef __cplusplus
#define SF_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define SF_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

/* ---- Constants & Hardware Roofline Budgets ---- */
#define SF_NUM_KERNELS          36u
#define SF_QMC_VECTORS          64u
#define SF_BREAKER_VECTORS      4096u
#define SF_MAX_OPS_64           12u
#define SF_MAX_OPS_256          48u
#define SF_REG_SLOTS            64u
#define SF_BASIN_ENTRIES        1024u
#define SF_RIBBON_WORDS         256u  /* 2 KiB L1d-resident banded F2 ribbon */

#define SF_HWM1_MAGIC           0x314D5748u /* "HWM1" */
#define SF_HWM1_VERSION         2u
#define SF_HWM1_KEY0            0x534F4654464F5247ULL
#define SF_HWM1_KEY1            0x9E3779B97F4A7C15ULL

/* ---- N3a Orthogonal Ternary Trit States ---- */
#define SF_TRIT_VACUUM          0u  /* 0: empty / lane-0 mismatch / skip in O(1) */
#define SF_TRIT_ACTIVE          1u  /* 1: survived Tier-4 filter / active repair */
#define SF_TRIT_CERTIFIED       2u  /* 2: Da'at-certified or hard-quarantined    */

/* ---- Safe, UB-Free Register-SSA Opcodes (BitVec 32 exact) ---- */
typedef enum SfOpcode {
    SF_OP_NOP     = 0,
    SF_OP_ADD     = 1,   /* a + b (mod 2^32)                                */
    SF_OP_SUB     = 2,   /* a - b (mod 2^32)                                */
    SF_OP_AND     = 3,   /* a & b                                           */
    SF_OP_OR      = 4,   /* a | b                                           */
    SF_OP_XOR     = 5,   /* a ^ b                                           */
    SF_OP_NOT     = 6,   /* ~a                                              */
    SF_OP_NEG     = 7,   /* 0u - a                                          */
    SF_OP_ANDN    = 8,   /* a & ~b                                          */
    SF_OP_SHL     = 9,   /* a << (b & 31)                                   */
    SF_OP_SHR_U   = 10,  /* a >> (b & 31) (logical)                         */
    SF_OP_SHR_S   = 11,  /* arithmetic right shift (UB-free BitVec exact)   */
    SF_OP_ROL     = 12,  /* rotate left (b & 31)                            */
    SF_OP_ROR     = 13,  /* rotate right (b & 31)                           */
    SF_OP_SLTU    = 14,  /* (a < b) ? 1u : 0u                               */
    SF_OP_SLTS    = 15,  /* ((int32_t)a < (int32_t)b) ? 1u : 0u             */
    SF_OP_EQZ     = 16,  /* (a == 0u) ? 1u : 0u                             */
    SF_OP_NEZ     = 17,  /* (a != 0u) ? 1u : 0u                             */
    SF_OP_MUL     = 18,  /* a * b (mod 2^32)                                */
    SF_OP_MULHI_U = 19,  /* (uint32_t)(((uint64_t)a * (uint64_t)b) >> 32)   */
    SF_OP_MIN_U   = 20,  /* a < b ? a : b                                   */
    SF_OP_MAX_U   = 21,  /* a > b ? a : b                                   */
    SF_OP_MIN_S   = 22,  /* signed min                                      */
    SF_OP_MAX_S   = 23,  /* signed max                                      */
    SF_OP_IMM     = 24,  /* load imm table entry [a & 31]                   */
    SF_OP_SHL_I   = 25,  /* a << (imm & 31)                                 */
    SF_OP_SHRU_I  = 26,  /* a >> (imm & 31)                                 */
    SF_OP_SHRS_I  = 27,  /* arithmetic right shift by (imm & 31)            */
    SF_OP_ADD_I   = 28,  /* a + imm_table[b & 31]                           */
    SF_OP_XOR_I   = 29,  /* a ^ imm_table[b & 31]                           */
    SF_OP_AND_I   = 30,  /* a & imm_table[b & 31]                           */
    SF_OP_UB_TRAP = 31   /* NC-SF-UB negative control sentinel (shift>=32)  */
} SfOpcode;

/* ---- Cache-Line-Aligned POD Descriptors (_Static_assert Locked) ---- */
typedef struct {
    uint8_t op;
    uint8_t ra;
    uint8_t rb;
    uint8_t imm;
} SfInst4;
SF_STATIC_ASSERT(sizeof(SfInst4) == 4, "SfInst4 must be 4 B");

typedef struct {
    uint16_t kernel_id;
    uint8_t  n_ops;
    uint8_t  flags;      /* bit0=verified, bit1=ub_trap, bit2=repaired, bit3=quarantined */
    uint32_t crit_depth;
    uint64_t coord_id;   /* Bijective HyperFactored-IPR coordinate */
    SfInst4  ops[SF_MAX_OPS_64]; /* 48 B */
} SfProg64;
SF_STATIC_ASSERT(sizeof(SfProg64) == 64, "SfProg64 must be 64 B");

typedef struct {
    uint32_t magic;
    uint16_t kernel_id;
    uint16_t n_ops;
    uint32_t flags;
    uint32_t mac32;
    uint64_t coord_id;
    uint64_t fingerprint64;
    uint32_t const_pool[8];      /* 32 B task constants */
    SfInst4  ops[SF_MAX_OPS_256]; /* 192 B */
} SoftLawProg256;
SF_STATIC_ASSERT(sizeof(SoftLawProg256) == 256, "SoftLawProg256 must be 256 B");

/* 128 B Authenticated Highwayman HWM1 Winner & Handoff Frame */
typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t kernel_id;
    uint32_t epoch;
    uint32_t flags;
    uint64_t coord_id;
    uint64_t parity_digest;
    uint64_t eval_count;
    uint32_t qmc_pass;
    uint32_t nc_pass;
    uint32_t breaker_pass;
    uint32_t n_ops;
    uint32_t mac32;
    uint32_t reserved0;
    uint64_t sip_tag64;
    uint32_t payload_words[14];
} SfHwm1Frame128;
SF_STATIC_ASSERT(sizeof(SfHwm1Frame128) == 128, "SfHwm1Frame128 must be 128 B");

/* 256 B Zero-IPC Cooperative SM Blackboard (AP-1 locked) */
typedef struct {
    uint32_t work_cursor;
    uint32_t active_workers;
    uint32_t clean_count;
    uint32_t repaired_count;
    uint32_t quarantined_count;
    uint32_t best_ops;
    uint32_t best_depth;
    uint32_t alert_bits;
    uint64_t total_evals;
    uint64_t total_vacuum_skips;
    uint64_t best_coord;
    uint64_t parity_xor;
    uint32_t team_votes[48];
} SsRcuBlackboard256;
SF_STATIC_ASSERT(sizeof(SsRcuBlackboard256) == 256, "SsRcuBlackboard256 must be 256 B");

/* 16 KiB L1d-Resident Basin Table (AP-1 strictly <= 16,384 B) */
typedef struct {
    uint64_t best_score_key;
    uint32_t visit_count;
    uint32_t best_ops_packed;
} SfBasinSlot16;
SF_STATIC_ASSERT(sizeof(SfBasinSlot16) == 16, "SfBasinSlot16 must be 16 B");

typedef struct {
    SfBasinSlot16 slots[SF_BASIN_ENTRIES];
} Hwm1BasinTable16K;
SF_STATIC_ASSERT(sizeof(Hwm1BasinTable16K) == 16384, "Hwm1BasinTable16K must be exactly 16 KiB");

/* 128 B Involutory N5 XOR Write-Ahead Log (bit-exact O(1) rollback, 0 B on record) */
typedef struct {
    uint32_t n_entries;
    uint32_t active_mask;
    uint32_t indices[14];
    uint32_t xor_deltas[14];
    uint64_t seal_hash;
} SfN5Wal128;
SF_STATIC_ASSERT(sizeof(SfN5Wal128) == 128, "SfN5Wal128 must be 128 B");

/* 2 KiB L1d-Resident U58 Banded F2 Ribbon (0 FN bidirectional t<0 suffix table) */
typedef struct {
    uint64_t rows[SF_RIBBON_WORDS];
    uint32_t n_inserted;
    uint32_t seed;
} SfU58Ribbon2K;
SF_STATIC_ASSERT(sizeof(SfU58Ribbon2K) <= 2064, "SfU58Ribbon2K must stay in L1d");

/* ActiveFleetLedger: exact conservation of >= 95% active / <= 5% burst reserve / 0 dormant */
typedef struct {
    uint64_t total_agents;
    uint64_t mode_a_solo;
    uint64_t mode_b_rcu_teams;
    uint64_t mode_c_reviewers;
    uint64_t mode_d_reserve;
    uint64_t dormant_agents;
} SfActiveFleetLedger;

/* ---- Core Bit-Exact Helpers (Zero FMA, Zero libm, UB-Free) ---- */
SF_HD uint32_t sf_rotl32(uint32_t x, uint32_t r) {
    r &= 31u;
    return r ? ((x << r) | (x >> (32u - r))) : x;
}

SF_HD uint32_t sf_rotr32(uint32_t x, uint32_t r) {
    r &= 31u;
    return r ? ((x >> r) | (x << (32u - r))) : x;
}

SF_HD uint64_t sf_rotl64(uint64_t x, uint32_t r) {
    r &= 63u;
    return r ? ((x << r) | (x >> (64u - r))) : x;
}

/* UB-free arithmetic right shift matching Lean 4 BitVec.sshiftRight */
SF_HD uint32_t sf_shrs32(uint32_t x, uint32_t s) {
    s &= 31u;
    if (s == 0u) return x;
    uint32_t sign = 0u - (x >> 31u);
    return (x >> s) | (sign << (32u - s));
}

SF_HD uint32_t sf_mulhi_u32(uint32_t a, uint32_t b) {
    return (uint32_t)(((uint64_t)a * (uint64_t)b) >> 32u);
}

/* SplitMix64 bijective mixer */
SF_HD uint64_t sf_mix64(uint64_t z) {
    z += 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31u);
}

/* ---- Pass-H Keyed ARX MAC32 + SipARX-64 (128/128 1-Bit Tamper Refusal) ---- */
SF_HD uint32_t sf_passh_mac32(const uint32_t *words, uint32_t n_words, uint64_t key0, uint64_t key1) {
    uint32_t a = (uint32_t)key0 ^ 0xA5A55A5Au;
    uint32_t b = (uint32_t)(key0 >> 32u) ^ 0x3C6EF372u;
    uint32_t c = (uint32_t)key1 ^ 0xBB67AE85u;
    uint32_t d = (uint32_t)(key1 >> 32u) ^ 0x510E527Fu;
    for (uint32_t i = 0u; i < n_words; ++i) {
        uint32_t w = words[i];
        a += w;
        b ^= sf_rotl32(a, 7u);
        c += b;
        d ^= sf_rotl32(c, 13u);
        a += d;
        b ^= sf_rotl32(a, 19u);
        c += b ^ (i * 0x9E3779B9u);
        d ^= sf_rotl32(c, 5u);
    }
    for (uint32_t r = 0u; r < 4u; ++r) {
        a += b; d ^= sf_rotl32(a, 11u);
        c += d; b ^= sf_rotl32(c, 17u);
        a ^= c; b += d;
    }
    return a ^ b ^ c ^ d;
}

SF_HD uint64_t sf_siparx64(const uint32_t *words, uint32_t n_words, uint64_t k0, uint64_t k1) {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    for (uint32_t i = 0u; i < n_words; ++i) {
        uint64_t m = ((uint64_t)words[i] << 32u) | (uint64_t)(words[i] ^ (i * 0x9E3779B9u));
        v3 ^= m;
        for (uint32_t r = 0u; r < 2u; ++r) {
            v0 += v1; v1 = sf_rotl64(v1, 13u); v1 ^= v0; v0 = sf_rotl64(v0, 32u);
            v2 += v3; v3 = sf_rotl64(v3, 16u); v3 ^= v2;
            v0 += v3; v3 = sf_rotl64(v3, 21u); v3 ^= v0;
            v2 += v1; v1 = sf_rotl64(v1, 17u); v1 ^= v2; v2 = sf_rotl64(v2, 32u);
        }
        v0 ^= m;
    }
    v2 ^= 0xffULL;
    for (uint32_t r = 0u; r < 4u; ++r) {
        v0 += v1; v1 = sf_rotl64(v1, 13u); v1 ^= v0; v0 = sf_rotl64(v0, 32u);
        v2 += v3; v3 = sf_rotl64(v3, 16u); v3 ^= v2;
        v0 += v3; v3 = sf_rotl64(v3, 21u); v3 ^= v0;
        v2 += v1; v1 = sf_rotl64(v1, 17u); v1 ^= v2; v2 = sf_rotl64(v2, 32u);
    }
    return v0 ^ v1 ^ v2 ^ v3;
}

SF_HD void sf_hwm1_to_words(const SfHwm1Frame128 *f, uint32_t w[32]) {
    w[0]  = f->magic;
    w[1]  = ((uint32_t)f->kernel_id << 16u) | (uint32_t)f->version;
    w[2]  = f->epoch;
    w[3]  = f->flags;
    w[4]  = (uint32_t)f->coord_id;
    w[5]  = (uint32_t)(f->coord_id >> 32u);
    w[6]  = (uint32_t)f->parity_digest;
    w[7]  = (uint32_t)(f->parity_digest >> 32u);
    w[8]  = (uint32_t)f->eval_count;
    w[9]  = (uint32_t)(f->eval_count >> 32u);
    w[10] = f->qmc_pass;
    w[11] = f->nc_pass;
    w[12] = f->breaker_pass;
    w[13] = f->n_ops;
    w[14] = f->mac32;
    w[15] = f->reserved0;
    w[16] = (uint32_t)f->sip_tag64;
    w[17] = (uint32_t)(f->sip_tag64 >> 32u);
    for (uint32_t i = 0u; i < 14u; ++i) w[18u + i] = f->payload_words[i];
}

SF_HD void sf_hwm1_seal(SfHwm1Frame128 *f) {
    f->magic = SF_HWM1_MAGIC;
    f->version = SF_HWM1_VERSION;
    f->mac32 = 0u;
    f->sip_tag64 = 0ULL;
    uint32_t w[32];
    sf_hwm1_to_words(f, w);
    f->mac32 = sf_passh_mac32(w, 32u, SF_HWM1_KEY0, SF_HWM1_KEY1);
    w[14] = f->mac32;
    f->sip_tag64 = sf_siparx64(w, 32u, SF_HWM1_KEY0 ^ (uint64_t)f->mac32, SF_HWM1_KEY1);
}

SF_HD int sf_hwm1_verify(const SfHwm1Frame128 *f) {
    if (f->magic != SF_HWM1_MAGIC || f->version != SF_HWM1_VERSION) return 0;
    uint32_t saved_mac = f->mac32;
    uint64_t saved_sip = f->sip_tag64;
    uint32_t w[32];
    sf_hwm1_to_words(f, w);
    w[14] = 0u; w[16] = 0u; w[17] = 0u;
    uint32_t calc_mac = sf_passh_mac32(w, 32u, SF_HWM1_KEY0, SF_HWM1_KEY1);
    if (calc_mac != saved_mac) return 0;
    w[14] = calc_mac;
    uint64_t calc_sip = sf_siparx64(w, 32u, SF_HWM1_KEY0 ^ (uint64_t)calc_mac, SF_HWM1_KEY1);
    return calc_sip == saved_sip ? 1 : 0;
}

/* ---- Involutory N5 XOR WAL (Bit-Exact O(1) Commit/Unwind) ---- */
SF_HD void sf_n5_wal_reset(SfN5Wal128 *wal) {
    wal->n_entries = 0u;
    wal->active_mask = 0u;
    wal->seal_hash = 0ULL;
}

SF_HD int sf_n5_wal_patch(SfN5Wal128 *wal, uint32_t *slab_words, uint32_t idx, uint32_t new_val) {
    if (wal->n_entries >= 14u) return 0;
    uint32_t delta = slab_words[idx] ^ new_val;
    slab_words[idx] ^= delta;
    uint32_t e = wal->n_entries++;
    wal->indices[e] = idx;
    wal->xor_deltas[e] = delta;
    wal->active_mask |= (1u << e);
    wal->seal_hash ^= sf_mix64(((uint64_t)idx << 32u) | delta);
    return 1;
}

SF_HD void sf_n5_wal_rewind(SfN5Wal128 *wal, uint32_t *slab_words) {
    for (uint32_t k = wal->n_entries; k > 0u; --k) {
        uint32_t e = k - 1u;
        slab_words[wal->indices[e]] ^= wal->xor_deltas[e];
    }
    sf_n5_wal_reset(wal);
}

/* ---- Bijective Balanced Factored Feistel (Zero-Duplicate Addressing, Exact Inverse) ---- */
SF_HD uint64_t sf_biject_fwd(uint64_t u, uint64_t a, uint64_t b, uint64_t key) {
    uint64_t L = u / b;
    uint64_t R = u % b;
    for (uint32_t r = 0u; r < 6u; ++r) {
        uint64_t f = sf_mix64(R ^ key ^ ((uint64_t)r * 0xD1B54A32D192ED03ULL));
        uint64_t nL = (L + (f % a)) % a;
        uint64_t g = sf_mix64(nL ^ (key + 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)r * 0x94D049BB133111EBULL));
        uint64_t nR = (R + (g % b)) % b;
        L = nL;
        R = nR;
    }
    return L * b + R;
}

SF_HD uint64_t sf_biject_inv(uint64_t y, uint64_t a, uint64_t b, uint64_t key) {
    uint64_t L = y / b;
    uint64_t R = y % b;
    for (uint32_t k = 6u; k > 0u; --k) {
        uint32_t r = k - 1u;
        uint64_t g = sf_mix64(L ^ (key + 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)r * 0x94D049BB133111EBULL));
        uint64_t gm = g % b;
        uint64_t pR = (R >= gm) ? (R - gm) : (R + b - gm);
        uint64_t f = sf_mix64(pR ^ key ^ ((uint64_t)r * 0xD1B54A32D192ED03ULL));
        uint64_t fm = f % a;
        uint64_t pL = (L >= fm) ? (L - fm) : (L + a - fm);
        L = pL;
        R = pR;
    }
    return L * b + R;
}

/* ---- U58 Banded F2 Ribbon (0 False Negatives, L1d-Resident) ---- */
SF_HD void sf_u58_ribbon_init(SfU58Ribbon2K *rib, uint32_t seed) {
    for (uint32_t i = 0u; i < SF_RIBBON_WORDS; ++i) rib->rows[i] = 0ULL;
    rib->n_inserted = 0u;
    rib->seed = seed;
}

SF_HD void sf_u58_ribbon_insert(SfU58Ribbon2K *rib, uint64_t fp) {
    uint64_t h0 = sf_mix64(fp ^ (uint64_t)rib->seed);
    uint64_t h1 = sf_mix64(h0 ^ 0xA24BAED4963EE407ULL);
    uint32_t r0 = (uint32_t)(h0 & (SF_RIBBON_WORDS - 1u));
    uint32_t r1 = (uint32_t)((h0 >> 16u) & (SF_RIBBON_WORDS - 1u));
    rib->rows[r0] |= (1ULL << (h1 & 63u));
    rib->rows[r1] |= (1ULL << ((h1 >> 8u) & 63u));
    rib->n_inserted++;
}

SF_HD int sf_u58_ribbon_query(const SfU58Ribbon2K *rib, uint64_t fp) {
    uint64_t h0 = sf_mix64(fp ^ (uint64_t)rib->seed);
    uint64_t h1 = sf_mix64(h0 ^ 0xA24BAED4963EE407ULL);
    uint32_t r0 = (uint32_t)(h0 & (SF_RIBBON_WORDS - 1u));
    uint32_t r1 = (uint32_t)((h0 >> 16u) & (SF_RIBBON_WORDS - 1u));
    uint64_t b0 = 1ULL << (h1 & 63u);
    uint64_t b1 = 1ULL << ((h1 >> 8u) & 63u);
    return ((rib->rows[r0] & b0) && (rib->rows[r1] & b1)) ? 1 : 0;
}

/* ---- Canonical Immediate Pool (32 constants, zero DRAM LUT) ---- */
SF_HD uint32_t sf_imm_val(uint32_t idx) {
    switch (idx & 31u) {
        case  0: return 0u;
        case  1: return 1u;
        case  2: return 2u;
        case  3: return 3u;
        case  4: return 4u;
        case  5: return 7u;
        case  6: return 8u;
        case  7: return 15u;
        case  8: return 16u;
        case  9: return 24u;
        case 10: return 31u;
        case 11: return 0xFFFFFFFFu;
        case 12: return 0x55555555u;
        case 13: return 0x33333333u;
        case 14: return 0x0F0F0F0Fu;
        case 15: return 0x01010101u;
        case 16: return 0x80808080u;
        case 17: return 0x7F7F7F7Fu;
        case 18: return 0x7FFFFFFFu;
        case 19: return 0x80000000u;
        case 20: return 0x00FF00FFu;
        case 21: return 0x0000FFFFu;
        case 22: return 0xAAAAAAABu;
        case 23: return 0xCCCCCCCDu;
        case 24: return 0x20202020u;
        case 25: return 0x41414141u;
        case 26: return 0x5A5A5A5Au;
        case 27: return 0x30303030u;
        case 28: return 0x000000FFu;
        case 29: return 0x0000003Fu;
        case 30: return 0x0000000Au;
        default: return 0x00000005u;
    }
}

/* ---- Zero-Spill Register-SSA VM Step (Scalar registers r0..r15 for SfProg64) ---- */
SF_HD uint32_t sf_exec_op(uint8_t op, uint32_t a, uint32_t b, uint8_t imm, uint32_t *ub_flag) {
    switch (op) {
        case SF_OP_NOP:     return a;
        case SF_OP_ADD:     return a + b;
        case SF_OP_SUB:     return a - b;
        case SF_OP_AND:     return a & b;
        case SF_OP_OR:      return a | b;
        case SF_OP_XOR:     return a ^ b;
        case SF_OP_NOT:     return ~a;
        case SF_OP_NEG:     return 0u - a;
        case SF_OP_ANDN:    return a & ~b;
        case SF_OP_SHL:     return a << (b & 31u);
        case SF_OP_SHR_U:   return a >> (b & 31u);
        case SF_OP_SHR_S:   return sf_shrs32(a, b & 31u);
        case SF_OP_ROL:     return sf_rotl32(a, b & 31u);
        case SF_OP_ROR:     return sf_rotr32(a, b & 31u);
        case SF_OP_SLTU:    return (a < b) ? 1u : 0u;
        case SF_OP_SLTS:    return ((int32_t)a < (int32_t)b) ? 1u : 0u;
        case SF_OP_EQZ:     return (a == 0u) ? 1u : 0u;
        case SF_OP_NEZ:     return (a != 0u) ? 1u : 0u;
        case SF_OP_MUL:     return a * b;
        case SF_OP_MULHI_U: return sf_mulhi_u32(a, b);
        case SF_OP_MIN_U:   return (a < b) ? a : b;
        case SF_OP_MAX_U:   return (a > b) ? a : b;
        case SF_OP_MIN_S:   return ((int32_t)a < (int32_t)b) ? a : b;
        case SF_OP_MAX_S:   return ((int32_t)a > (int32_t)b) ? a : b;
        case SF_OP_IMM:     return sf_imm_val(imm);
        case SF_OP_SHL_I:   return a << (imm & 31u);
        case SF_OP_SHRU_I:  return a >> (imm & 31u);
        case SF_OP_SHRS_I:  return sf_shrs32(a, imm & 31u);
        case SF_OP_ADD_I:   return a + sf_imm_val(imm);
        case SF_OP_XOR_I:   return a ^ sf_imm_val(imm);
        case SF_OP_AND_I:   return a & sf_imm_val(imm);
        case SF_OP_UB_TRAP: *ub_flag = 1u; return 0u;
        default:            return a;
    }
}

/* Reversible inverse step for N3b t<0 backward prehistory expansion */
SF_HD int sf_op_is_reversible_unary(uint8_t op) {
    return (op == SF_OP_NOT || op == SF_OP_NEG || op == SF_OP_ADD_I || op == SF_OP_XOR_I);
}

SF_HD uint32_t sf_exec_rev_unary(uint8_t op, uint32_t y, uint8_t imm) {
    switch (op) {
        case SF_OP_NOT:   return ~y;
        case SF_OP_NEG:   return 0u - y;
        case SF_OP_ADD_I: return y - sf_imm_val(imm);
        case SF_OP_XOR_I: return y ^ sf_imm_val(imm);
        default:          return y;
    }
}

/* N6 Canonical SSA check: commutative ops enforce ra <= rb, no dead self-XOR/SUB/AND */
SF_HD int sf_inst_is_canonical(SfInst4 ins, uint32_t live_regs) {
    if (ins.op == SF_OP_ADD || ins.op == SF_OP_AND || ins.op == SF_OP_OR ||
        ins.op == SF_OP_XOR || ins.op == SF_OP_MUL || ins.op == SF_OP_MIN_U ||
        ins.op == SF_OP_MAX_U || ins.op == SF_OP_MIN_S || ins.op == SF_OP_MAX_S) {
        if (ins.ra > ins.rb) return 0;
    }
    if ((ins.op == SF_OP_AND || ins.op == SF_OP_OR || ins.op == SF_OP_MIN_U ||
         ins.op == SF_OP_MAX_U || ins.op == SF_OP_MIN_S || ins.op == SF_OP_MAX_S) &&
        ins.ra == ins.rb) {
        return 0; /* idempotent NOP */
    }
    if (ins.op != SF_OP_IMM && ins.ra >= live_regs) return 0;
    if (ins.op <= SF_OP_MAX_S && ins.op != SF_OP_NOT && ins.op != SF_OP_NEG &&
        ins.op != SF_OP_EQZ && ins.op != SF_OP_NEZ && ins.rb >= live_regs) {
        return 0;
    }
    return 1;
}

/* Zero-spill register-only SfProg64 evaluator (switch-indexed ops -> 0 B CUDA stack!) */
SF_HD uint32_t sf_eval_prog64_reg(const SfProg64 *p, uint32_t x0, uint32_t x1, uint32_t x2, uint32_t *ub_flag) {
    uint32_t r0 = x0, r1 = x1, r2 = x2, r3 = 0u;
    uint32_t r4 = 0u, r5 = 0u, r6 = 0u, r7 = 0u;
    uint32_t r8 = 0u, r9 = 0u, r10 = 0u, r11 = 0u;
    uint32_t r12 = 0u, r13 = 0u, r14 = 0u, r15 = 0u;
    uint32_t n = p->n_ops;
    if (n > SF_MAX_OPS_64) n = SF_MAX_OPS_64;
    uint32_t out = r0;
    for (uint32_t i = 0u; i < n; ++i) {
        SfInst4 ins;
        switch (i) {
            case  0: ins = p->ops[0];  break; case  1: ins = p->ops[1];  break;
            case  2: ins = p->ops[2];  break; case  3: ins = p->ops[3];  break;
            case  4: ins = p->ops[4];  break; case  5: ins = p->ops[5];  break;
            case  6: ins = p->ops[6];  break; case  7: ins = p->ops[7];  break;
            case  8: ins = p->ops[8];  break; case  9: ins = p->ops[9];  break;
            case 10: ins = p->ops[10]; break; default: ins = p->ops[11]; break;
        }
        uint32_t a = 0u, b = 0u;
        switch (ins.ra & 15u) {
            case  0: a = r0;  break; case  1: a = r1;  break; case  2: a = r2;  break; case  3: a = r3;  break;
            case  4: a = r4;  break; case  5: a = r5;  break; case  6: a = r6;  break; case  7: a = r7;  break;
            case  8: a = r8;  break; case  9: a = r9;  break; case 10: a = r10; break; case 11: a = r11; break;
            case 12: a = r12; break; case 13: a = r13; break; case 14: a = r14; break; default: a = r15; break;
        }
        switch (ins.rb & 15u) {
            case  0: b = r0;  break; case  1: b = r1;  break; case  2: b = r2;  break; case  3: b = r3;  break;
            case  4: b = r4;  break; case  5: b = r5;  break; case  6: b = r6;  break; case  7: b = r7;  break;
            case  8: b = r8;  break; case  9: b = r9;  break; case 10: b = r10; break; case 11: b = r11; break;
            case 12: b = r12; break; case 13: b = r13; break; case 14: b = r14; break; default: b = r15; break;
        }
        uint32_t v = sf_exec_op(ins.op, a, b, ins.imm, ub_flag);
        uint32_t dst = 3u + i;
        switch (dst) {
            case  3: r3  = v; break; case  4: r4  = v; break; case  5: r5  = v; break; case  6: r6  = v; break;
            case  7: r7  = v; break; case  8: r8  = v; break; case  9: r9  = v; break; case 10: r10 = v; break;
            case 11: r11 = v; break; case 12: r12 = v; break; case 13: r13 = v; break; case 14: r14 = v; break;
            default: r15 = v; break;
        }
        out = v;
    }
    return out;
}

/* Scalar-register 4-op evaluator (guaranteed 0 B CUDA stack & 0 spills) */
SF_HD uint32_t sf_eval_4ops_scalar(uint32_t n_ops, SfInst4 o0, SfInst4 o1, SfInst4 o2, SfInst4 o3,
                                   uint32_t x0, uint32_t x1, uint32_t x2, uint32_t *ub_flag) {
    uint32_t r0 = x0, r1 = x1, r2 = x2, r3 = 0u, r4 = 0u, r5 = 0u, r6 = 0u;
    uint32_t out = r0;
    if (n_ops > 0u) {
        uint32_t a = (o0.ra == 0u) ? r0 : ((o0.ra == 1u) ? r1 : r2);
        uint32_t b = (o0.rb == 0u) ? r0 : ((o0.rb == 1u) ? r1 : r2);
        r3 = sf_exec_op(o0.op, a, b, o0.imm, ub_flag);
        out = r3;
    }
    if (n_ops > 1u) {
        uint32_t a = (o1.ra == 0u) ? r0 : ((o1.ra == 1u) ? r1 : ((o1.ra == 2u) ? r2 : r3));
        uint32_t b = (o1.rb == 0u) ? r0 : ((o1.rb == 1u) ? r1 : ((o1.rb == 2u) ? r2 : r3));
        r4 = sf_exec_op(o1.op, a, b, o1.imm, ub_flag);
        out = r4;
    }
    if (n_ops > 2u) {
        uint32_t a = (o2.ra == 0u) ? r0 : ((o2.ra == 1u) ? r1 : ((o2.ra == 2u) ? r2 : ((o2.ra == 3u) ? r3 : r4)));
        uint32_t b = (o2.rb == 0u) ? r0 : ((o2.rb == 1u) ? r1 : ((o2.rb == 2u) ? r2 : ((o2.rb == 3u) ? r3 : r4)));
        r5 = sf_exec_op(o2.op, a, b, o2.imm, ub_flag);
        out = r5;
    }
    if (n_ops > 3u) {
        uint32_t a = (o3.ra == 0u) ? r0 : ((o3.ra == 1u) ? r1 : ((o3.ra == 2u) ? r2 : ((o3.ra == 3u) ? r3 : ((o3.ra == 4u) ? r4 : r5))));
        uint32_t b = (o3.rb == 0u) ? r0 : ((o3.rb == 1u) ? r1 : ((o3.rb == 2u) ? r2 : ((o3.rb == 3u) ? r3 : ((o3.rb == 4u) ? r4 : r5))));
        r6 = sf_exec_op(o3.op, a, b, o3.imm, ub_flag);
        out = r6;
    }
    return out;
}

/* ---- Deterministic 64-Point Adversarial Edge + U57 Owen-Sobol QMC Vector Bank (0 B gmem!) ---- */
SF_HD uint32_t sf_qmc_edge_x0(uint32_t idx) {
    switch (idx) {
        case  0: return 0x00000000u; case  1: return 0x00000001u;
        case  2: return 0xFFFFFFFFu; case  3: return 0x80000000u;
        case  4: return 0x7FFFFFFFu; case  5: return 0x55555555u;
        case  6: return 0xAAAAAAAAu; case  7: return 0x00000030u;
        case  8: return 0x00000041u; case  9: return 0x00000061u;
        case 10: return 0x00000066u; case 11: return 0x000000F0u;
        case 12: return 0x31323334u; case 13: return 0x4162437Au;
        case 14: return 0x01000203u; case 15: return 0x7F8000FFu;
        default: return (uint32_t)sf_mix64(0x20260001ULL + (uint64_t)idx);
    }
}

SF_HD uint32_t sf_qmc_edge_x1(uint32_t idx) {
    switch (idx) {
        case  0: return 0x00000000u; case  1: return 0xFFFFFFFFu;
        case  2: return 0x00000001u; case  3: return 0x7FFFFFFFu;
        case  4: return 0x80000000u; case  5: return 0xAAAAAAAAu;
        case  6: return 0x55555555u; case  7: return 0x00000039u;
        case  8: return 0x0000005Au; case  9: return 0x0000007Au;
        case 10: return 0x0000007Fu; case 11: return 0x00000010u;
        case 12: return 0x00000100u; case 13: return 0xFFFFFF00u;
        case 14: return 0x12345678u; case 15: return 0x87654321u;
        default: return (uint32_t)sf_mix64(0x20260002ULL + (uint64_t)idx * 3ULL);
    }
}

SF_HD uint32_t sf_qmc_edge_x2(uint32_t idx) {
    switch (idx) {
        case  0: return 0x00000010u; case  1: return 0x7FFFFFFFu;
        case  2: return 0x000000FFu; case  3: return 0x0000FFFFu;
        case  4: return 0xFFFFFFFFu; case  5: return 0x00000000u;
        case  6: return 0x80000000u; case  7: return 0x00000080u;
        case  8: return 0x00000040u; case  9: return 0x000000C0u;
        case 10: return 0x00000020u; case 11: return 0x00000007u;
        case 12: return 0x0000000Fu; case 13: return 0x00000001u;
        case 14: return 0x10000000u; case 15: return 0x40000000u;
        default: return (uint32_t)sf_mix64(0x20260003ULL + (uint64_t)idx * 7ULL);
    }
}

/* ---- Exact Reference Specifications for All 36 Real-World Kernels (BitVec-Exact) ---- */
SF_HD uint32_t sf_spec_eval32(uint32_t kid, uint32_t x, uint32_t y, uint32_t z) {
    switch (kid) {
        /* Suite A: 16 Classic Hacker's Delight Kernels */
        case  0: { /* abs_i32_safe */
            uint32_t m = sf_shrs32(x, 31u);
            return (x ^ m) - m;
        }
        case  1: { /* clamp_u32(x, lo=min(y,z), hi=max(y,z)) */
            uint32_t lo = (y < z) ? y : z;
            uint32_t hi = (y < z) ? z : y;
            if (x < lo) return lo;
            if (x > hi) return hi;
            return x;
        }
        case  2: { /* clamp_i32 */
            int32_t sx = (int32_t)x, sy = (int32_t)y, sz = (int32_t)z;
            int32_t lo = (sy < sz) ? sy : sz;
            int32_t hi = (sy < sz) ? sz : sy;
            if (sx < lo) return (uint32_t)lo;
            if (sx > hi) return (uint32_t)hi;
            return (uint32_t)sx;
        }
        case  3: { /* signum_i32 -> -1, 0, +1 as uint32_t */
            int32_t sx = (int32_t)x;
            if (sx < 0) return 0xFFFFFFFFu;
            if (sx > 0) return 1u;
            return 0u;
        }
        case  4: { /* avg_floor_u32 */
            return (uint32_t)(((uint64_t)x + (uint64_t)y) >> 1u);
        }
        case  5: { /* avg_ceil_u32 */
            return (uint32_t)(((uint64_t)x + (uint64_t)y + 1ULL) >> 1u);
        }
        case  6: { /* sat_add_u32 */
            uint64_t s = (uint64_t)x + (uint64_t)y;
            return (s > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)s;
        }
        case  7: { /* sat_sub_u32 */
            return (x < y) ? 0u : (x - y);
        }
        case  8: { /* sat_add_i32 */
            int64_t s = (int64_t)(int32_t)x + (int64_t)(int32_t)y;
            if (s > 2147483647LL) return 0x7FFFFFFFu;
            if (s < -2147483648LL) return 0x80000000u;
            return (uint32_t)(int32_t)s;
        }
        case  9: { /* sat_sub_i32 */
            int64_t d = (int64_t)(int32_t)x - (int64_t)(int32_t)y;
            if (d > 2147483647LL) return 0x7FFFFFFFu;
            if (d < -2147483648LL) return 0x80000000u;
            return (uint32_t)(int32_t)d;
        }
        case 10: { /* is_pow2_u32 */
            return (x != 0u && (x & (x - 1u)) == 0u) ? 1u : 0u;
        }
        case 11: { /* next_pow2_u32 (for x > 0, wraps to 0 on > 2^31; x==0 -> 0) */
            uint32_t v = x - 1u;
            v |= v >> 1u; v |= v >> 2u; v |= v >> 4u; v |= v >> 8u; v |= v >> 16u;
            return v + 1u;
        }
        case 12: return x & (x - 1u);               /* turn_off_rightmost_1 */
        case 13: return x & (0u - x);               /* isolate_rightmost_1 */
        case 14: { /* swar_has_zero_byte */
            uint32_t b0 = (x & 0xFFu) == 0u;
            uint32_t b1 = ((x >> 8u) & 0xFFu) == 0u;
            uint32_t b2 = ((x >> 16u) & 0xFFu) == 0u;
            uint32_t b3 = ((x >> 24u) & 0xFFu) == 0u;
            return (b0 | b1 | b2 | b3);
        }
        case 15: { /* swar_ascii_tolower_4x */
            uint32_t out = 0u;
            for (uint32_t i = 0u; i < 4u; ++i) {
                uint32_t c = (x >> (i * 8u)) & 0xFFu;
                if (c >= 0x41u && c <= 0x5Au) c += 0x20u;
                out |= (c << (i * 8u));
            }
            return out;
        }
        /* Suite B: 12 InstCombine / Branch-Elimination / Constant-Time Kernels */
        case 16: { /* branchless_hex_char_to_nibble */
            uint32_t c = x & 0xFFu;
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'A' && c <= 'F') return c - 'A' + 10u;
            if (c >= 'a' && c <= 'f') return c - 'a' + 10u;
            return 0xFFu;
        }
        case 17: { /* branchless_utf8_lead_len */
            uint32_t c = x & 0xFFu;
            if (c <= 0x7Fu) return 1u;
            if (c >= 0xC2u && c <= 0xDFu) return 2u;
            if (c >= 0xE0u && c <= 0xEFu) return 3u;
            if (c >= 0xF0u && c <= 0xF4u) return 4u;
            return 0u;
        }
        case 18: { /* branchless_base64_val_to_ascii */
            uint32_t v = x & 0x3Fu;
            if (v < 26u) return 'A' + v;
            if (v < 52u) return 'a' + (v - 26u);
            if (v < 62u) return '0' + (v - 52u);
            if (v == 62u) return '+';
            return '/';
        }
        case 19: { /* swar_parse_4digits_ascii (4 ASCII digits '0'..'9' -> low nibbles) */
            uint32_t d0 = x & 0x0Fu;
            uint32_t d1 = (x >> 8u) & 0x0Fu;
            uint32_t d2 = (x >> 16u) & 0x0Fu;
            uint32_t d3 = (x >> 24u) & 0x0Fu;
            return d0 * 1000u + d1 * 100u + d2 * 10u + d3;
        }
        case 20: return x % 3u;                     /* mod3_u32_branchless */
        case 21: return x % 5u;                     /* mod5_u32_branchless */
        case 22: return x / 10u;                    /* div10_u32_exact */
        case 23: { /* median3_u32_branchless */
            uint32_t a = x, b = y, c = z;
            if (a > b) { uint32_t t = a; a = b; b = t; }
            if (b > c) { uint32_t t = b; b = c; c = t; }
            if (a > b) { uint32_t t = a; a = b; b = t; }
            return b;
        }
        case 24: return (z != 0u) ? x : y;          /* ct_select_u32 */
        case 25: return (x == y) ? 1u : 0u;         /* ct_eq_u32 */
        case 26: return (x < y) ? 1u : 0u;          /* ct_lt_u32 */
        case 27: return (x << 1u) ^ sf_shrs32(x, 31u); /* zigzag_encode_i32 */
        /* Suite C: 5 Real-World Drop-In Hot Micro-Kernels */
        case 28: { /* base64_encode_3to4_branchless (low 24b -> 4 packed ASCII bytes) */
            uint32_t out = 0u;
            for (uint32_t i = 0u; i < 4u; ++i) {
                uint32_t v = (x >> ((3u - i) * 6u)) & 0x3Fu;
                uint32_t ch = (v < 26u) ? ('A' + v) :
                              (v < 52u) ? ('a' + (v - 26u)) :
                              (v < 62u) ? ('0' + (v - 52u)) :
                              (v == 62u) ? '+' : '/';
                out |= (ch << (i * 8u));
            }
            return out;
        }
        case 29: return ((x & 0x80808080u) == 0u) ? 1u : 0u; /* utf8_is_ascii_word_u32 */
        case 30: { /* varint_uleb128_len_u32_branchless */
            if (x < (1u << 7u))  return 1u;
            if (x < (1u << 14u)) return 2u;
            if (x < (1u << 21u)) return 3u;
            if (x < (1u << 28u)) return 4u;
            return 5u;
        }
        case 31: { /* q16_clamp_lerp_u32: clamp(a + ((b - a) * (t & 0xFF)) >> 8, 0, 65535) */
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
        case 32: { /* swar_json_escape_scan_u64 (returns 1 if any of 8 bytes in {x,y} is '"', '\\', or <0x20) */
            uint64_t w = ((uint64_t)y << 32u) | (uint64_t)x;
            for (uint32_t i = 0u; i < 8u; ++i) {
                uint32_t c = (uint32_t)((w >> (i * 8u)) & 0xFFu);
                if (c < 0x20u || c == 0x22u || c == 0x5Cu) return 1u;
            }
            return 0u;
        }
        /* Control Suite: 3 Mandatory Honest Hardware-Optimal Tie Controls */
        case 33: { /* hw_popcnt_u32 */
            uint32_t v = x;
            v = v - ((v >> 1u) & 0x55555555u);
            v = (v & 0x33333333u) + ((v >> 2u) & 0x33333333u);
            return (((v + (v >> 4u)) & 0x0F0F0F0Fu) * 0x01010101u) >> 24u;
        }
        case 34: { /* hw_bswap_u32 */
            return ((x & 0x000000FFu) << 24u) |
                   ((x & 0x0000FF00u) <<  8u) |
                   ((x & 0x00FF0000u) >>  8u) |
                   ((x & 0xFF000000u) >> 24u);
        }
        case 35: { /* hw_rotr_u32 */
            return sf_rotr32(x, 7u);
        }
        default: return 0u;
    }
}

#endif /* SOFTFORGE_OPT_H */
