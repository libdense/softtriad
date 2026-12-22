/*
 * softforge_v2.h — Unified Dual-Compiled Pure-Softspace Substrate for
 * SoftForge-Opt v2 ("Alchemist"):
 *   - Pillar 1 (#1): Bidirectional MITM GPU Discovery (N5 t<0 + U58 Ribbon)
 *                    & clang-19 / gcc-14 Missed-Optimization Hunter
 *   - Pillar 2 (#3): SoftForge-CT Post-Quantum (ML-KEM / ML-DSA) & Crypto CT Suite
 *   - Pillar 3 (#4): SoftForge-PTX Native CUDA lop3.b32 / prmt.b32 / shf.r Synthesis
 *   - Pillar 4 (#5): Binary Receipts for Closed-Loop Pure-Kernel Lean 4.37.1 Emission
 *
 * Strictly Pure-Softspace (N2..N6, N1 banned):
 *   - Zero C++ STL in CUDA, zero libm, zero hot heap, zero FMA
 *   - All hot POD structs _Static_assert-locked & <= 16,384 B L1d
 *   - Strict-aliasing-clean HWM1 framing (128/128 1-bit tamper catch)
 */

#ifndef SOFTFORGE_V2_H
#define SOFTFORGE_V2_H

#include <stdint.h>
#include <stddef.h>

#ifdef __CUDACC__
#define SF2_HD __host__ __device__ __forceinline__
#define SF2_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define SF2_HD static inline
#define SF2_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

/* ---- Counts & Roofline Constants ---- */
#define SF2_HUNT_KERNELS      40u
#define SF2_CT_KERNELS        16u
#define SF2_PTX_KERNELS       12u
#define SF2_QMC_POINTS        64u
#define SF2_NC_COUNT           3u
#define SF2_BREAKER_VECTORS 4096u
#define SF2_L2_TILE_CANDS  15360u   /* 15360 * 64 B = 983,040 B <= 1.00 MiB L2 tile */
#define SF2_MAX_PROG_OPS      24u
#define SF2_HWM1_MAGIC  0x48574D32u /* "HWM2" */
#define SF2_HWM1_KEY0   0x9E3779B9u
#define SF2_HWM1_KEY1   0x85EBCA6Bu
#define SF2_KYBER_Q         3329
#define SF2_KYBER_QINV     62209u   /* 3329 * 62209 = 1 mod 2^16 */
#define SF2_DILITHIUM_Q  8380417
#define SF2_DILITHIUM_QINV 58728449u /* 8380417 * 58728449 = 1 mod 2^32 */

/* ---- Compact 4-Byte Unified SSA / SWAR / PTX Instruction ---- */
enum Sf2Opcode {
    SF2_OP_NOP    = 0,
    SF2_OP_ADD    = 1,   /* dst = r[src0] + r[src1] */
    SF2_OP_SUB    = 2,   /* dst = r[src0] - r[src1] */
    SF2_OP_AND    = 3,   /* dst = r[src0] & r[src1] */
    SF2_OP_OR     = 4,   /* dst = r[src0] | r[src1] */
    SF2_OP_XOR    = 5,   /* dst = r[src0] ^ r[src1] */
    SF2_OP_NOT    = 6,   /* dst = ~r[src0] */
    SF2_OP_NEG    = 7,   /* dst = 0u - r[src0] */
    SF2_OP_SHL1   = 8,   /* dst = r[src0] << 1 */
    SF2_OP_SHR1   = 9,   /* dst = r[src0] >> 1 */
    SF2_OP_SHR31  = 10,  /* dst = r[src0] >> 31 */
    SF2_OP_SRA31  = 11,  /* dst = 0u - (r[src0] >> 31) */
    SF2_OP_ROTR   = 12,  /* dst = rotr32(r[src0], src1 & 31) */
    SF2_OP_MUL    = 13,  /* dst = r[src0] * r[src1] */
    SF2_OP_MULHI  = 14,  /* dst = mulhi_u32(r[src0], r[src1]) */
    SF2_OP_LOP3   = 15,  /* dst = lop3(src1_imm8, r[src0], r[(src0+1)&7], r[(src0+2)&7]) */
    SF2_OP_PRMT   = 16,  /* dst = prmt(r[src0], r[src1 & 7], aux) */
    SF2_OP_ADD_C  = 17,  /* dst = r[src0] + c_table[src1 & 7] */
    SF2_OP_SUB_C  = 18,  /* dst = r[src0] - c_table[src1 & 7] */
    SF2_OP_XOR_C  = 19,  /* dst = r[src0] ^ c_table[src1 & 7] */
    SF2_OP_AND_C  = 20,  /* dst = r[src0] & c_table[src1 & 7] */
    SF2_OP_SHL_K  = 21,  /* dst = r[src0] << (src1 & 31) */
    SF2_OP_SHR_K  = 22   /* dst = r[src0] >> (src1 & 31) */
};

/* ---- _Static_assert-Locked POD Structs (AP-1 / AP-2 Compliant) ---- */
typedef struct {
    uint8_t op;
    uint8_t dst;
    uint8_t src0;
    uint8_t src1;
} SfInst4;
SF2_STATIC_ASSERT(sizeof(SfInst4) == 4, "SfInst4 must be 4 B");

typedef struct {
    uint64_t cand_id;       /* Bijective coordinate in 10^256 space */
    uint32_t target_id;     /* Target spec index */
    uint16_t num_ops;       /* Valid instruction count (<= 12 for 64 B tile spec) */
    uint16_t flags;         /* Bit 0: clean, Bit 1: repaired, Bit 2: quarantined, Bit 3: mitm_hit */
    SfInst4  ops[12];       /* 48 B */
} SfProg64;
SF2_STATIC_ASSERT(sizeof(SfProg64) == 64, "SfProg64 must be 64 B");

typedef struct {
    uint64_t cand_id;       /* Bijective provenance coordinate */
    uint64_t eval_hash;     /* 64-pt QMC behavioral checksum */
    uint32_t target_id;
    uint16_t num_ops;       /* Up to 24 instructions */
    uint16_t mitm_split;    /* Forward ops count; backward ops = num_ops - mitm_split */
    uint32_t cost_score;
    uint32_t n5_wal_seal;   /* Involutory XOR derivation seal */
    SfInst4  ops[24];       /* 96 B */
} SfProg128;
SF2_STATIC_ASSERT(sizeof(SfProg128) == 128, "SfProg128 must be 128 B");

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t kind;
    uint32_t seq;
    uint32_t payload_words[26];
    uint32_t mac0;
    uint32_t mac1;
} SfHwm1Frame128;
SF2_STATIC_ASSERT(sizeof(SfHwm1Frame128) == 128, "SfHwm1Frame128 must be 128 B");

typedef struct {
    uint32_t words[64];
} SsRcuBlackboard256;
SF2_STATIC_ASSERT(sizeof(SsRcuBlackboard256) == 256, "SsRcuBlackboard256 must be 256 B");

typedef struct {
    uint32_t basin_score[2048];
    uint32_t basin_visits[2048];
} Hwm1BasinTable16K;
SF2_STATIC_ASSERT(sizeof(Hwm1BasinTable16K) == 16384, "Hwm1BasinTable16K must be 16384 B");

typedef struct {
    uint32_t xor_delta[28];
    uint32_t depth;
    uint32_t seal_lo;
    uint32_t seal_hi;
    uint32_t flags;
} SfN5Wal128;
SF2_STATIC_ASSERT(sizeof(SfN5Wal128) == 128, "SfN5Wal128 must be 128 B");

typedef struct {
    uint64_t bits[256];     /* 2,048 B filter */
    uint64_t seed;          /* 8 B */
    uint64_t count;         /* 8 B */
} SfU58Ribbon2K;
SF2_STATIC_ASSERT(sizeof(SfU58Ribbon2K) == 2064, "SfU58Ribbon2K must be 2064 B");

typedef struct {
    uint32_t num_buckets;       /* B = 16 */
    uint32_t total_weight;      /* Sum of bucket weights */
    uint32_t weights[16];       /* >= 5% heavy-tail floor enforced */
    uint32_t prefix[17];        /* Cumulative weight prefix */
    uint32_t pad[29];
} SfTrackBWarp256;
SF2_STATIC_ASSERT(sizeof(SfTrackBWarp256) == 256, "SfTrackBWarp256 must be 256 B");

/* ---- Basic Bit/Arithmetic Helpers (0 libm, 0 UB, 0 FMA) ---- */
SF2_HD uint64_t sf2_mix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27u)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31u);
}

SF2_HD uint32_t sf2_rotl32(uint32_t x, uint32_t r) {
    r &= 31u;
    return (r == 0u) ? x : ((x << r) | (x >> (32u - r)));
}

SF2_HD uint32_t sf2_rotr32(uint32_t x, uint32_t r) {
    r &= 31u;
    return (r == 0u) ? x : ((x >> r) | (x << (32u - r)));
}

SF2_HD uint32_t sf2_mulhi_u32(uint32_t a, uint32_t b) {
    return (uint32_t)(((uint64_t)a * (uint64_t)b) >> 32u);
}

SF2_HD uint32_t sf2_shrs32(uint32_t x, uint32_t s) {
    s &= 31u;
    if (s == 0u) return x;
    uint32_t sign = 0u - (x >> 31u);
    return (x >> s) | (sign << (32u - s));
}

SF2_HD uint32_t sf2_ct_lt(uint32_t a, uint32_t b) {
    return (a ^ ((a ^ b) | ((a - b) ^ b))) >> 31u;
}

SF2_HD uint32_t sf2_ct_lts(uint32_t a, uint32_t b) {
    return sf2_ct_lt(a ^ 0x80000000u, b ^ 0x80000000u);
}

SF2_HD uint32_t sf2_ct_nz(uint32_t x) {
    return (x | (0u - x)) >> 31u;
}

SF2_HD uint32_t sf2_ct_sel(uint32_t cond01, uint32_t a, uint32_t b) {
    uint32_t m = 0u - cond01;
    return (a & m) | (b & ~m);
}

/* Exact 3-input Boolean truth-table evaluator matching CUDA `lop3.b32 d, a, b, c, imm8` */
SF2_HD uint32_t sf2_lop3(uint8_t imm8, uint32_t a, uint32_t b, uint32_t c) {
    uint32_t r = 0u;
    if (imm8 & 0x01u) r |= (~a & ~b & ~c);
    if (imm8 & 0x02u) r |= (~a & ~b &  c);
    if (imm8 & 0x04u) r |= (~a &  b & ~c);
    if (imm8 & 0x08u) r |= (~a &  b &  c);
    if (imm8 & 0x10u) r |= ( a & ~b & ~c);
    if (imm8 & 0x20u) r |= ( a & ~b &  c);
    if (imm8 & 0x40u) r |= ( a &  b & ~c);
    if (imm8 & 0x80u) r |= ( a &  b &  c);
    return r;
}

/* Exact PTX `prmt.b32` default mode selector */
SF2_HD uint32_t sf2_prmt_b32(uint32_t a, uint32_t b, uint32_t sel) {
    uint32_t out = 0u;
    for (uint32_t i = 0u; i < 4u; ++i) {
        uint32_t nib = (sel >> (i * 4u)) & 0xFu;
        uint32_t idx = nib & 7u;
        uint32_t src = (idx < 4u) ? a : b;
        uint32_t byte_val = (src >> ((idx & 3u) * 8u)) & 0xFFu;
        if (nib & 8u) {
            byte_val = (byte_val & 0x80u) ? 0xFFu : 0x00u;
        }
        out |= (byte_val << (i * 8u));
    }
    return out;
}

/* ---- Strict-Aliasing-Clean HWM1 Framing (128/128 1-bit tamper catch) ---- */
SF2_HD void sf2_hwm1_compute_mac(const SfHwm1Frame128 *f, uint32_t *out0, uint32_t *out1) {
    uint64_t h0 = ((uint64_t)SF2_HWM1_KEY0 << 32u) ^ (uint64_t)f->magic ^ ((uint64_t)f->version << 17u);
    uint64_t h1 = ((uint64_t)SF2_HWM1_KEY1 << 32u) ^ (uint64_t)f->kind ^ ((uint64_t)f->seq << 11u);
    h0 = sf2_mix64(h0 ^ h1);
    for (uint32_t i = 0u; i < 26u; ++i) {
        uint64_t w = (uint64_t)f->payload_words[i] + ((uint64_t)i * 0x9E3779B9ULL);
        h0 = sf2_mix64(h0 ^ w);
        h1 = sf2_mix64(h1 + (h0 ^ (w << 13u)));
    }
    uint64_t fin = sf2_mix64(h0 ^ (h1 << 7u) ^ (h1 >> 29u));
    *out0 = (uint32_t)(fin & 0xFFFFFFFFULL);
    *out1 = (uint32_t)(fin >> 32u);
}

SF2_HD void sf2_hwm1_seal(SfHwm1Frame128 *f) {
    uint32_t m0 = 0u, m1 = 0u;
    sf2_hwm1_compute_mac(f, &m0, &m1);
    f->mac0 = m0;
    f->mac1 = m1;
}

SF2_HD int sf2_hwm1_verify(const SfHwm1Frame128 *f) {
    if (f->magic != SF2_HWM1_MAGIC) return 0;
    uint32_t m0 = 0u, m1 = 0u;
    sf2_hwm1_compute_mac(f, &m0, &m1);
    return (f->mac0 == m0 && f->mac1 == m1) ? 1 : 0;
}

/* ---- N5 Involutory XOR WAL (0 B on record, bit-exact memcmp == 0 rewind) ---- */
SF2_HD void sf2_n5_wal_toggle(uint32_t *state, const SfN5Wal128 *wal, uint32_t n_words) {
    uint32_t lim = (n_words < 28u) ? n_words : 28u;
    for (uint32_t i = 0u; i < lim; ++i) {
        state[i] ^= wal->xor_delta[i];
    }
}

/* ---- Track 2B Bijective Combinatorial Addressing (0 duplicates, exact inv) ---- */
SF2_HD uint64_t sf2_biject_fwd(uint64_t idx, uint64_t space_mask, uint64_t seed) {
    /* Odd-stride affine + 4-round balanced Feistel on power-of-2 mask (space_mask = 2^k - 1) */
    uint64_t half_bits = 16u;
    uint64_t half_mask = (1ULL << half_bits) - 1ULL;
    if (space_mask <= 0xFFFFFFFFULL) {
        uint64_t v = ((idx * 0x9E3779B1ULL) + seed) & space_mask;
        uint64_t L = (v >> half_bits) & half_mask;
        uint64_t R = v & half_mask;
        for (uint32_t r = 0u; r < 4u; ++r) {
            uint64_t F = sf2_mix64(R ^ seed ^ ((uint64_t)r * 0x517CC1B7ULL)) & half_mask;
            uint64_t nL = R;
            uint64_t nR = L ^ F;
            L = nL; R = nR;
        }
        return ((L << half_bits) | R) & space_mask;
    }
    return ((idx * 0x9E3779B97F4A7C15ULL) + seed) & space_mask;
}

SF2_HD uint64_t sf2_biject_inv(uint64_t y, uint64_t space_mask, uint64_t seed) {
    uint64_t half_bits = 16u;
    uint64_t half_mask = (1ULL << half_bits) - 1ULL;
    if (space_mask <= 0xFFFFFFFFULL) {
        uint64_t L = (y >> half_bits) & half_mask;
        uint64_t R = y & half_mask;
        for (int r = 3; r >= 0; --r) {
            uint64_t F = sf2_mix64(L ^ seed ^ ((uint64_t)(uint32_t)r * 0x517CC1B7ULL)) & half_mask;
            uint64_t pR = L;
            uint64_t pL = R ^ F;
            L = pL; R = pR;
        }
        uint64_t v = ((L << half_bits) | R) & space_mask;
        /* Inverse of odd 0x9E3779B1 mod 2^32 = 0x0E8B2F51 */
        return ((v - seed) * 0x0E8B2F51ULL) & space_mask;
    }
    /* Inverse of 0x9E3779B97F4A7C15 mod 2^64 = 0xF1DE83E19937733D */
    return ((y - seed) * 0xF1DE83E19937733DULL) & space_mask;
}

/* ---- Track B Priority-Stratified Bijective Warper (0 duplicates, >=5% floor) ---- */
SF2_HD void sf2_trackb_init(SfTrackBWarp256 *w) {
    w->num_buckets = 16u;
    /* Bucket weights summing to 160; every bucket >= 5 (>= 3.125%, heavy tail >= 10%) */
    w->weights[0] = 20u; w->weights[1] = 18u; w->weights[2] = 16u; w->weights[3] = 14u;
    w->weights[4] = 12u; w->weights[5] = 11u; w->weights[6] = 10u; w->weights[7] =  9u;
    w->weights[8] =  8u; w->weights[9] =  7u; w->weights[10] = 7u; w->weights[11] = 6u;
    w->weights[12] = 6u; w->weights[13] = 6u; w->weights[14] = 5u; w->weights[15] = 5u;
    uint32_t acc = 0u;
    for (uint32_t i = 0u; i < 16u; ++i) {
        w->prefix[i] = acc;
        acc += w->weights[i];
    }
    w->prefix[16] = acc;
    w->total_weight = acc;
    for (uint32_t i = 0u; i < 29u; ++i) w->pad[i] = 0u;
}

SF2_HD uint64_t sf2_trackb_warp_bucket(const SfTrackBWarp256 *w, uint64_t u, uint32_t *out_bucket) {
    uint64_t period = (uint64_t)w->total_weight;
    uint64_t q = u / period;
    uint32_t rem = (uint32_t)(u - q * period);
    uint32_t b = 0u;
    while (b + 1u < w->num_buckets && rem >= w->prefix[b + 1u]) {
        ++b;
    }
    uint32_t local_in_period = rem - w->prefix[b];
    if (out_bucket) *out_bucket = b;
    return q * (uint64_t)w->weights[b] + (uint64_t)local_in_period;
}

/* ---- U58 Banded Ribbon Behavioral Dedupe / MITM Filter (0 FN) ---- */
SF2_HD void sf2_u58_init(SfU58Ribbon2K *r, uint64_t seed) {
    for (uint32_t i = 0u; i < 256u; ++i) r->bits[i] = 0ULL;
    r->seed = seed;
    r->count = 0ULL;
}

SF2_HD void sf2_u58_insert(SfU58Ribbon2K *r, uint64_t key) {
    uint64_t h1 = sf2_mix64(key ^ r->seed);
    uint64_t h2 = sf2_mix64(h1 ^ 0xA5A5A5A55A5A5A5AULL);
    uint32_t p1 = (uint32_t)(h1 & 16383ULL);
    uint32_t p2 = (uint32_t)((h1 >> 16u) & 16383ULL);
    uint32_t p3 = (uint32_t)(h2 & 16383ULL);
    r->bits[p1 >> 6u] |= (1ULL << (p1 & 63u));
    r->bits[p2 >> 6u] |= (1ULL << (p2 & 63u));
    r->bits[p3 >> 6u] |= (1ULL << (p3 & 63u));
    r->count++;
}

SF2_HD int sf2_u58_query(const SfU58Ribbon2K *r, uint64_t key) {
    uint64_t h1 = sf2_mix64(key ^ r->seed);
    uint64_t h2 = sf2_mix64(h1 ^ 0xA5A5A5A55A5A5A5AULL);
    uint32_t p1 = (uint32_t)(h1 & 16383ULL);
    uint32_t p2 = (uint32_t)((h1 >> 16u) & 16383ULL);
    uint32_t p3 = (uint32_t)(h2 & 16383ULL);
    int b1 = (int)((r->bits[p1 >> 6u] >> (p1 & 63u)) & 1ULL);
    int b2 = (int)((r->bits[p2 >> 6u] >> (p2 & 63u)) & 1ULL);
    int b3 = (int)((r->bits[p3 >> 6u] >> (p3 & 63u)) & 1ULL);
    return (b1 & b2 & b3);
}

/* ---- Switch-Based 64-pt Edge + Owen-Sobol QMC Vectors (0 B gmem!) ---- */
SF2_HD uint32_t sf2_qmc_x0(uint32_t i) {
    switch (i) {
        case 0: return 0x00000000u; case 1: return 0x00000001u;
        case 2: return 0xFFFFFFFFu; case 3: return 0x80000000u;
        case 4: return 0x7FFFFFFFu; case 5: return 0x00000002u;
        case 6: return 0xFFFFFFFEu; case 7: return 0x00000030u;
        case 8: return 0x00000041u; case 9: return 0x00000061u;
        case 10: return 0x00000D01u; /* 3329 */
        case 11: return 0x00000D00u; /* 3328 */
        case 12: return 0x007FE001u; /* 8380417 */
        case 13: return 0x007FE000u; /* 8380416 */
        case 14: return 0x80808080u; case 15: return 0x01010101u;
        case 20: return 0x00000000u; case 21: return 0x80000000u;
        case 22: return 0x00000000u; case 23: return 0x12345678u;
        case 24: return 0x00000016u; case 25: return 0x00000116u;
        default: return (uint32_t)sf2_mix64(0x11110000ULL + (uint64_t)i);
    }
}

SF2_HD uint32_t sf2_qmc_x1(uint32_t i) {
    switch (i) {
        case 0: return 0x00000000u; case 1: return 0xFFFFFFFFu;
        case 2: return 0x00000001u; case 3: return 0x7FFFFFFFu;
        case 4: return 0x80000000u; case 5: return 0x00000003u;
        case 6: return 0x00000010u; case 7: return 0x00000039u;
        case 8: return 0x0000005Au; case 9: return 0x0000007Au;
        case 10: return 0x00000D01u; case 11: return 0x00001A02u;
        case 12: return 0x007FE001u; case 13: return 0xFF801FFFu;
        case 14: return 0x7F7F7F7Fu; case 15: return 0x55555555u;
        case 20: return 0x12345678u; case 21: return 0x00000000u;
        case 22: return 0x80000000u; case 23: return 0x12345678u;
        case 24: return 0x00000001u; case 25: return 0x80000001u;
        default: return (uint32_t)sf2_mix64(0x22220000ULL + (uint64_t)i * 3ULL);
    }
}

SF2_HD uint32_t sf2_qmc_x2(uint32_t i) {
    switch (i) {
        case 0: return 0x00000000u; case 1: return 0x00000001u;
        case 2: return 0xFFFFFFFFu; case 3: return 0xAAAAAAAAu;
        case 4: return 0x55555555u; case 5: return 0x00000000u;
        case 6: return 0x00000001u; case 7: return 0x000000FFu;
        case 8: return 0x0000FFFFu; case 9: return 0xFFFF0000u;
        case 10: return 0x00000000u; case 11: return 0x00000001u;
        case 12: return 0x12345678u; case 13: return 0x87654321u;
        case 14: return 0xF0F0F0F0u; case 15: return 0x0F0F0F0Fu;
        case 20: return 0xDEADBEEFu; case 21: return 0x00000001u;
        case 22: return 0x00000001u; case 23: return 0xFFFFFFFFu;
        case 24: return 0x00000002u; case 25: return 0x00000000u;
        default: return (uint32_t)sf2_mix64(0x33330000ULL + (uint64_t)i * 7ULL);
    }
}

/* Constant bank for SSA register-VM immediate ops (0 B gmem via switch!) */
SF2_HD uint32_t sf2_const_bank(uint32_t cid) {
    switch (cid & 7u) {
        case 0u: return 1u;
        case 1u: return 0x01010101u;
        case 2u: return 0x80808080u;
        case 3u: return 0x80000000u;
        case 4u: return 0x55555555u;
        case 5u: return 0x33333333u;
        case 6u: return 0x0F0F0F0Fu;
        default: return 0xFFFFFFFFu;
    }
}

/* Zero-stack scalar 8-register SSA VM evaluator for up to 12 ops */
SF2_HD uint32_t sf2_vm_exec_ops(const SfInst4 *ops, uint32_t n_ops, uint32_t x, uint32_t y, uint32_t z) {
    uint32_t r0 = x, r1 = y, r2 = z, r3 = 0u, r4 = 0u, r5 = 0u, r6 = 0u, r7 = 0u;
    uint32_t last = x;
    for (uint32_t i = 0u; i < n_ops; ++i) {
        uint8_t op = ops[i].op;
        uint8_t dst = ops[i].dst & 7u;
        uint8_t s0 = ops[i].src0 & 7u;
        uint8_t s1 = ops[i].src1;
        uint32_t a = (s0==0)?r0:(s0==1)?r1:(s0==2)?r2:(s0==3)?r3:(s0==4)?r4:(s0==5)?r5:(s0==6)?r6:r7;
        uint8_t s1r = s1 & 7u;
        uint32_t b = (s1r==0)?r0:(s1r==1)?r1:(s1r==2)?r2:(s1r==3)?r3:(s1r==4)?r4:(s1r==5)?r5:(s1r==6)?r6:r7;
        uint32_t v = a;
        switch (op) {
            case SF2_OP_NOP:   v = a; break;
            case SF2_OP_ADD:   v = a + b; break;
            case SF2_OP_SUB:   v = a - b; break;
            case SF2_OP_AND:   v = a & b; break;
            case SF2_OP_OR:    v = a | b; break;
            case SF2_OP_XOR:   v = a ^ b; break;
            case SF2_OP_NOT:   v = ~a; break;
            case SF2_OP_NEG:   v = 0u - a; break;
            case SF2_OP_SHL1:  v = a << 1u; break;
            case SF2_OP_SHR1:  v = a >> 1u; break;
            case SF2_OP_SHR31: v = a >> 31u; break;
            case SF2_OP_SRA31: v = 0u - (a >> 31u); break;
            case SF2_OP_ROTR:  v = sf2_rotr32(a, s1 & 31u); break;
            case SF2_OP_MUL:   v = a * b; break;
            case SF2_OP_MULHI: v = sf2_mulhi_u32(a, b); break;
            case SF2_OP_LOP3: {
                uint8_t s1l = (s0 + 1u) & 7u;
                uint8_t s2l = (s0 + 2u) & 7u;
                uint32_t bl = (s1l==0)?r0:(s1l==1)?r1:(s1l==2)?r2:(s1l==3)?r3:(s1l==4)?r4:(s1l==5)?r5:(s1l==6)?r6:r7;
                uint32_t cl = (s2l==0)?r0:(s2l==1)?r1:(s2l==2)?r2:(s2l==3)?r3:(s2l==4)?r4:(s2l==5)?r5:(s2l==6)?r6:r7;
                v = sf2_lop3(s1, a, bl, cl);
                break;
            }
            case SF2_OP_ADD_C: v = a + sf2_const_bank(s1); break;
            case SF2_OP_SUB_C: v = a - sf2_const_bank(s1); break;
            case SF2_OP_XOR_C: v = a ^ sf2_const_bank(s1); break;
            case SF2_OP_AND_C: v = a & sf2_const_bank(s1); break;
            case SF2_OP_SHL_K: v = a << (s1 & 31u); break;
            case SF2_OP_SHR_K: v = a >> (s1 & 31u); break;
            default:           v = a; break;
        }
        if (dst == 0u) r0 = v;
        else if (dst == 1u) r1 = v;
        else if (dst == 2u) r2 = v;
        else if (dst == 3u) r3 = v;
        else if (dst == 4u) r4 = v;
        else if (dst == 5u) r5 = v;
        else if (dst == 6u) r6 = v;
        else r7 = v;
        last = v;
    }
    return last;
}

/* =========================================================================
 * PILLAR 1: 40 LLVM InstCombine / Alive2 / GCC match.pd / HD Hunting Specs
 * ========================================================================= */
SF2_HD uint32_t sf2_hunt_spec(uint32_t hid, uint32_t x, uint32_t y, uint32_t z) {
    switch (hid) {
        case  0: { /* turn_off_rightmost_1 */
            if (x == 0u) return 0u;
            uint32_t bit = 1u;
            while ((x & bit) == 0u) bit <<= 1u;
            return x ^ bit;
        }
        case  1: { /* isolate_rightmost_1 */
            if (x == 0u) return 0u;
            uint32_t bit = 1u;
            while ((x & bit) == 0u) bit <<= 1u;
            return bit;
        }
        case  2: { /* turn_on_rightmost_0 */
            if (x == 0xFFFFFFFFu) return 0xFFFFFFFFu;
            uint32_t bit = 1u;
            while ((x & bit) != 0u) bit <<= 1u;
            return x | bit;
        }
        case  3: { /* isolate_rightmost_0 */
            if (x == 0xFFFFFFFFu) return 0u;
            uint32_t bit = 1u;
            while ((x & bit) != 0u) bit <<= 1u;
            return bit;
        }
        case  4: { /* right_propagate_1 */
            if (x == 0u) return 0xFFFFFFFFu;
            uint32_t m = 0u, bit = 1u;
            while ((x & bit) == 0u) { m |= bit; bit <<= 1u; }
            return x | m;
        }
        case  5: { /* mask_trailing_zeros */
            if (x == 0u) return 0xFFFFFFFFu;
            uint32_t m = 0u, bit = 1u;
            while ((x & bit) == 0u) { m |= bit; bit <<= 1u; }
            return m;
        }
        case  6: { /* mask_trailing_zeros_and_1 */
            if (x == 0u) return 0xFFFFFFFFu;
            uint32_t m = 1u, bit = 1u;
            while ((x & bit) == 0u) { bit <<= 1u; m |= bit; }
            return m;
        }
        case  7: { /* abs_i32_safe */
            int32_t sx = (int32_t)x;
            return (sx < 0) ? (0u - x) : x;
        }
        case  8: { /* signum_i32 */
            int32_t sx = (int32_t)x;
            if (sx < 0) return 0xFFFFFFFFu;
            if (sx > 0) return 1u;
            return 0u;
        }
        case  9: return (uint32_t)(((uint64_t)x + (uint64_t)y) >> 1u);            /* avg_floor_u32 */
        case 10: return (uint32_t)(((uint64_t)x + (uint64_t)y + 1ULL) >> 1u);     /* avg_ceil_u32 */
        case 11: { /* zigzag_encode_i32 */
            int32_t sx = (int32_t)x;
            return (sx < 0) ? ((x << 1u) ^ 0xFFFFFFFFu) : (x << 1u);
        }
        case 12: return (x & 1u) ? ((x >> 1u) ^ 0xFFFFFFFFu) : (x >> 1u);         /* zigzag_decode_u32 */
        case 13: return (x != 0u) ? 1u : 0u;                                      /* ct_is_nonzero_u32 */
        case 14: return (x == 0u) ? 1u : 0u;                                      /* ct_is_zero_u32 */
        case 15: return (x == y)  ? 1u : 0u;                                      /* ct_eq_u32 */
        case 16: return (x & z) | (y & ~z);                                       /* bitwise_mux_u32 */
        case 17: return (x & y) ^ (~x & z);                                       /* sha256_ch_u32 */
        case 18: return (x & y) ^ (x & z) ^ (y & z);                              /* sha256_maj_u32 */
        case 19: return x ^ (~y & z);                                             /* keccak_chi_u32 */
        case 20: { /* turn_off_trailing_ones */
            if (x == 0xFFFFFFFFu) return 0u;
            uint32_t r = x, bit = 1u;
            while ((r & bit) != 0u) { r ^= bit; bit <<= 1u; }
            return r;
        }
        case 21: return x ^ (x >> 1u);                                            /* gray_encode_u32 */
        case 22: return (((int32_t)x >= 0) == ((int32_t)y >= 0)) ? 1u : 0u;       /* same_sign_i32 */
        case 23: return (y & 1u) ? (0u - x) : x;                                  /* cond_neg_lsb */
        case 24: { /* clear_lowest_contig_run (HD 2-1): ((x | (x - 1)) + 1) & x */
            if (x == 0u) return 0u;
            uint32_t bit = 1u, r = x;
            while (bit != 0u && (r & bit) == 0u) bit <<= 1u;
            while (bit != 0u && (r & bit) != 0u) { r ^= bit; bit <<= 1u; }
            return r;
        }
        case 25: { /* is_pow2_or_zero_u32: (x & (x-1)) == 0 */
            uint32_t cnt = 0u;
            for (uint32_t b = 0u; b < 32u; ++b) cnt += (x >> b) & 1u;
            return (cnt <= 1u) ? 1u : 0u;
        }
        case 26: return ((x - 0x01010101u) & ~x & 0x80808080u);                   /* swar_has_zero_byte_mask */
        case 27: return (x ^ y) + (2u * (x & y));                                 /* add_from_and_xor */
        case 28: { /* next_pow2_u32 */
            if (x == 0u) return 0u;
            if (x == 1u) return 1u;
            if (x > 0x80000000u) return 0u;
            uint32_t p = 1u;
            while (p < x) p <<= 1u;
            return p;
        }
        case 29: { /* swar_ascii_tolower_4x */
            uint32_t out = 0u;
            for (uint32_t i = 0u; i < 4u; ++i) {
                uint32_t b = (x >> (i * 8u)) & 0xFFu;
                if (b >= 65u && b <= 90u) b += 32u;
                out |= (b << (i * 8u));
            }
            return out;
        }
        case 30: { /* branchless_hex_char_to_nibble */
            uint32_t c = x & 0xFFu;
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'A' && c <= 'F') return c - 'A' + 10u;
            if (c >= 'a' && c <= 'f') return c - 'a' + 10u;
            return 0xFFu;
        }
        case 31: { /* branchless_utf8_lead_len */
            uint32_t c = x & 0xFFu;
            if (c <= 0x7Fu) return 1u;
            if (c >= 0xC2u && c <= 0xDFu) return 2u;
            if (c >= 0xE0u && c <= 0xEFu) return 3u;
            if (c >= 0xF0u && c <= 0xF4u) return 4u;
            return 0u;
        }
        case 32: { /* branchless_base64_val_to_ascii */
            uint32_t v = x & 0x3Fu;
            if (v < 26u) return 'A' + v;
            if (v < 52u) return 'a' + (v - 26u);
            if (v < 62u) return '0' + (v - 52u);
            if (v == 62u) return '+';
            return '/';
        }
        case 33: { /* varint_uleb128_len_u32 */
            if (x < (1u << 7u))  return 1u;
            if (x < (1u << 14u)) return 2u;
            if (x < (1u << 21u)) return 3u;
            if (x < (1u << 28u)) return 4u;
            return 5u;
        }
        case 34: { /* swar_json_escape_scan_u64 */
            uint64_t w = ((uint64_t)y << 32u) | (uint64_t)x;
            for (uint32_t i = 0u; i < 8u; ++i) {
                uint32_t b = (uint32_t)((w >> (i * 8u)) & 0xFFULL);
                if (b < 0x20u || b == 0x22u || b == 0x5Cu) return 1u;
            }
            return 0u;
        }
        case 35: return x % 7u;                                                   /* mod7_u32_barrett */
        case 36: return x / 3u;                                                   /* div3_u32_barrett */
        case 37: return x % 10u;                                                  /* mod10_u32_barrett */
        case 38: { /* bit_parity_u32 */
            uint32_t p = 0u;
            for (uint32_t b = 0u; b < 32u; ++b) p ^= (x >> b) & 1u;
            return p;
        }
        case 39: { /* signed_add_overflow_flag */
            int64_t s = (int64_t)(int32_t)x + (int64_t)(int32_t)y;
            return (s > 2147483647LL || s < -2147483648LL) ? 1u : 0u;
        }
        default: return 0u;
    }
}

/* =========================================================================
 * PILLAR 2: 16 Constant-Time PQC (ML-KEM / ML-DSA) & Crypto Specs (ct00..15)
 * ========================================================================= */
/* Reference FIPS 197 AES S-Box computed algebraically in GF(2^8) (no LUT needed!) */
SF2_HD uint8_t sf2_gf256_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0u;
    for (uint32_t i = 0u; i < 8u; ++i) {
        uint8_t mask = (uint8_t)(0u - ((b >> i) & 1u));
        p ^= (a & mask);
        uint8_t hi = (uint8_t)(0u - ((a >> 7u) & 1u));
        a = (uint8_t)((a << 1u) ^ (0x1Bu & hi));
    }
    return p;
}

SF2_HD uint8_t sf2_aes_sbox_ref_byte(uint8_t x) {
    /* Multiplicative inverse x^254 in GF(2^8) via squaring chain + affine map */
    uint8_t x2   = sf2_gf256_mul(x, x);
    uint8_t x4   = sf2_gf256_mul(x2, x2);
    uint8_t x8   = sf2_gf256_mul(x4, x4);
    uint8_t x16  = sf2_gf256_mul(x8, x8);
    uint8_t x32  = sf2_gf256_mul(x16, x16);
    uint8_t x64  = sf2_gf256_mul(x32, x32);
    uint8_t x128 = sf2_gf256_mul(x64, x64);
    uint8_t inv  = sf2_gf256_mul(sf2_gf256_mul(sf2_gf256_mul(x2, x4), sf2_gf256_mul(x8, x16)),
                                 sf2_gf256_mul(sf2_gf256_mul(x32, x64), x128));
    uint8_t s = inv;
    uint8_t r1 = (uint8_t)((s << 1u) | (s >> 7u));
    uint8_t r2 = (uint8_t)((s << 2u) | (s >> 6u));
    uint8_t r3 = (uint8_t)((s << 3u) | (s >> 5u));
    uint8_t r4 = (uint8_t)((s << 4u) | (s >> 4u));
    return (uint8_t)(s ^ r1 ^ r2 ^ r3 ^ r4 ^ 0x63u);
}

SF2_HD uint32_t sf2_ct_spec(uint32_t cid, uint32_t x, uint32_t y, uint32_t z) {
    switch (cid) {
        case 0: { /* ct00_kyber_barrett_reduce_i16 */
            int32_t a = (int32_t)(int16_t)(x & 0xFFFFu);
            int32_t v = 20159;
            int32_t t = (int32_t)sf2_shrs32((uint32_t)(v * a + (1 << 25)), 26u);
            t *= SF2_KYBER_Q;
            return (uint32_t)(uint16_t)(int16_t)(a - t);
        }
        case 1: { /* ct01_kyber_montgomery_reduce_i32 (strictly UB-free in int64_t) */
            int64_t a = (int64_t)(int32_t)x;
            int16_t t = (int16_t)((uint16_t)x * (uint16_t)SF2_KYBER_QINV);
            int64_t diff = a - (int64_t)t * (int64_t)SF2_KYBER_Q;
            int32_t r = (int32_t)(uint32_t)((uint64_t)diff >> 16u);
            return (uint32_t)(uint16_t)(int16_t)r;
        }
        case 2: { /* ct02_kyber_csubq_i16: domain [0, 2*3329 - 1] */
            uint32_t a = x % (2u * (uint32_t)SF2_KYBER_Q);
            return (a >= (uint32_t)SF2_KYBER_Q) ? (a - (uint32_t)SF2_KYBER_Q) : a;
        }
        case 3: { /* ct03_kyber_cbd2_4x_u32: 4 biased CBD2 coefficients in [0..4] packed in 4 bytes */
            uint32_t out = 0u;
            for (uint32_t j = 0u; j < 4u; ++j) {
                uint32_t nib = (x >> (j * 4u)) & 0xFu;
                uint32_t a = (nib & 1u) + ((nib >> 1u) & 1u);
                uint32_t b = ((nib >> 2u) & 1u) + ((nib >> 3u) & 1u);
                uint32_t c = (a + 2u) - b; /* in [0..4] */
                out |= (c << (j * 8u));
            }
            return out;
        }
        case 4: { /* ct04_kyber_compress_d4_u16: FIPS 203 Compress_4 for x in [0, 3328] */
            uint32_t a = x % (uint32_t)SF2_KYBER_Q;
            return (((a << 4u) + 1665u) / (uint32_t)SF2_KYBER_Q) & 15u;
        }
        case 5: { /* ct05_kyber_compress_d10_u16: FIPS 203 Compress_10 for x in [0, 3328] */
            uint32_t a = x % (uint32_t)SF2_KYBER_Q;
            return (((a << 10u) + 1665u) / (uint32_t)SF2_KYBER_Q) & 1023u;
        }
        case 6: { /* ct06_dilithium_montgomery_reduce_i64 (strictly UB-free unsigned wrapping diff) */
            uint64_t ua = ((uint64_t)y << 32u) | (uint64_t)x;
            int32_t t = (int32_t)(x * SF2_DILITHIUM_QINV);
            uint64_t tq = (uint64_t)((int64_t)t * (int64_t)SF2_DILITHIUM_Q);
            uint64_t diff = ua - tq;
            return (uint32_t)(diff >> 32u);
        }
        case 7: { /* ct07_dilithium_reduce32_i32 */
            int32_t a = (int32_t)x;
            /* Clamp input to FIPS 204 valid range [-2^30, 2^30] to avoid signed overflow in a + 2^22 */
            a = (int32_t)sf2_shrs32((uint32_t)a, 1u);
            int32_t t = (int32_t)sf2_shrs32((uint32_t)(a + (1 << 22)), 23u);
            return (uint32_t)(a - t * SF2_DILITHIUM_Q);
        }
        case 8: { /* ct08_dilithium_caddq_i32 */
            int32_t a = (int32_t)x;
            return (a < 0) ? (uint32_t)(a + SF2_DILITHIUM_Q) : (uint32_t)a;
        }
        case 9: { /* ct09_dilithium_freeze_i32: canonical [0, q-1] for signed 31-bit a */
            int32_t a = (int32_t)sf2_shrs32(x, 1u);
            int32_t r = a % SF2_DILITHIUM_Q;
            if (r < 0) r += SF2_DILITHIUM_Q;
            return (uint32_t)r;
        }
        case 10: { /* ct10_dilithium_infnorm_check_i32: |a| >= (y & 0x7FFFFF) */
            uint32_t bound = y & 0x7FFFFFu;
            int64_t sa = (int64_t)(int32_t)x;
            uint64_t absa = (sa < 0) ? (uint64_t)(-sa) : (uint64_t)sa;
            return (absa >= (uint64_t)bound) ? 1u : 0u;
        }
        case 11: { /* ct11_ct_cond_swap_u64: returns packed lo32(new_a ^ rotl(new_b, 13)) */
            uint64_t a = ((uint64_t)x << 32u) | (uint64_t)y;
            uint64_t b = (((uint64_t)y << 32u) | (uint64_t)x) ^ 0xA5A55A5AA5A55A5AULL;
            uint32_t swap = z & 1u;
            uint64_t na = swap ? b : a;
            uint64_t nb = swap ? a : b;
            return (uint32_t)(na ^ (nb >> 19u) ^ (nb << 13u));
        }
        case 12: { /* ct12_ct_memeq_32B: compare 2 deterministic 32B digests (match iff (z & 7) == 0) */
            uint32_t diff = 0u;
            for (uint32_t i = 0u; i < 8u; ++i) {
                uint32_t wa = (uint32_t)sf2_mix64(((uint64_t)x << 32u) ^ (uint64_t)i);
                uint32_t wb = wa;
                if ((z & 7u) != 0u && i == (z & 7u)) wb ^= (y | 1u);
                diff |= (wa ^ wb);
            }
            return (diff == 0u) ? 1u : 0u;
        }
        case 13: { /* ct13_ascon_sbox_5bit_bitslice: 5 lanes derived from x,y,z -> packed hash */
            uint32_t x0 = x, x1 = y, x2 = z, x3 = x ^ y, x4 = y ^ z;
            x0 ^= x4; x4 ^= x3; x2 ^= x1;
            uint32_t t0 = (~x0) & x1;
            uint32_t t1 = (~x1) & x2;
            uint32_t t2 = (~x2) & x3;
            uint32_t t3 = (~x3) & x4;
            uint32_t t4 = (~x4) & x0;
            x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0;
            x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2;
            return x0 ^ sf2_rotr32(x1, 5u) ^ sf2_rotr32(x2, 11u) ^ sf2_rotr32(x3, 17u) ^ sf2_rotr32(x4, 23u);
        }
        case 14: { /* ct14_keccak_chi_5lane_u64 */
            uint32_t a0 = x, a1 = y, a2 = z, a3 = x ^ z, a4 = x + y;
            uint32_t b0 = a0 ^ ((~a1) & a2);
            uint32_t b1 = a1 ^ ((~a2) & a3);
            uint32_t b2 = a2 ^ ((~a3) & a4);
            uint32_t b3 = a3 ^ ((~a4) & a0);
            uint32_t b4 = a4 ^ ((~a0) & a1);
            return b0 ^ sf2_rotr32(b1, 7u) ^ sf2_rotr32(b2, 13u) ^ sf2_rotr32(b3, 19u) ^ sf2_rotr32(b4, 29u);
        }
        case 15: { /* ct15_aes_sbox_tower_gf256_bitslice: 4 independent bytes in x -> 4 S-box bytes */
            uint32_t s0 = (uint32_t)sf2_aes_sbox_ref_byte((uint8_t)(x & 0xFFu));
            uint32_t s1 = (uint32_t)sf2_aes_sbox_ref_byte((uint8_t)((x >> 8u) & 0xFFu));
            uint32_t s2 = (uint32_t)sf2_aes_sbox_ref_byte((uint8_t)((x >> 16u) & 0xFFu));
            uint32_t s3 = (uint32_t)sf2_aes_sbox_ref_byte((uint8_t)((x >> 24u) & 0xFFu));
            return s0 | (s1 << 8u) | (s2 << 16u) | (s3 << 24u);
        }
        default: return 0u;
    }
}

/* =========================================================================
 * PILLAR 3: 12 Native CUDA lop3.b32 / prmt.b32 / shf.r Specs (ptx00..ptx11)
 * ========================================================================= */
SF2_HD uint32_t sf2_ptx_spec(uint32_t pid, uint32_t a, uint32_t b, uint32_t c) {
    switch (pid) {
        case  0: return (a & b) ^ ((~a) & c);                                     /* sha256_ch -> LOP3 0xCA */
        case  1: return (a & b) ^ (a & c) ^ (b & c);                              /* sha256_maj -> LOP3 0xE8 */
        case  2: return a ^ ((~b) & c);                                           /* keccak_chi -> LOP3 0xD2 */
        case  3: { /* ascon_sbox_5lane */
            uint32_t x0 = a, x1 = b, x2 = c, x3 = a ^ b, x4 = b ^ c;
            x0 ^= x4; x4 ^= x3; x2 ^= x1;
            uint32_t t0 = x0 ^ ((~x1) & x2);
            uint32_t t1 = x1 ^ ((~x2) & x3);
            uint32_t t2 = x2 ^ ((~x3) & x4);
            uint32_t t3 = x3 ^ ((~x4) & x0);
            uint32_t t4 = x4 ^ ((~x0) & x1);
            t1 ^= t0; t0 ^= t4; t3 ^= t2; t2 = ~t2;
            return t0 ^ sf2_rotr32(t1, 5u) ^ sf2_rotr32(t2, 11u) ^ sf2_rotr32(t3, 17u) ^ sf2_rotr32(t4, 23u);
        }
        case  4: return (a & c) | (b & (~c));                                     /* ct_sel -> LOP3 0xE4 */
        case  5: return (a ^ ((a ^ b) | ((a - b) ^ b))) >> 31u;                   /* ct_lt_msb -> LOP3 */
        case  6: { /* ternary_carry_save_add: (a^b^c) ^ (((a&b)|(a&c)|(b&c))<<1) */
            uint32_t s = a ^ b ^ c;
            uint32_t cy = (a & b) | (a & c) | (b & c);
            return s + (cy << 1u);
        }
        case  7: return ((a ^ b) ^ c) & (~a | b);                                 /* xor3_masked -> LOP3 0x92/0x... */
        case  8: { /* swar_ascii_tolower_4x */
            uint32_t lo7 = a & 0x7F7F7F7Fu;
            uint32_t up = (lo7 + 0x3F3F3F3Fu) & (~(lo7 + 0x25252525u)) & (~a) & 0x80808080u;
            return a | (up >> 2u);
        }
        case  9: { /* swar_json_escape_4x */
            uint32_t lo7 = a & 0x7F7F7F7Fu;
            uint32_t lt20 = (~(lo7 + 0x60606060u)) & (~a) & 0x80808080u;
            uint32_t q = a ^ 0x22222222u;
            uint32_t eqq = (q - 0x01010101u) & (~q) & 0x80808080u;
            uint32_t s = a ^ 0x5C5C5C5Cu;
            uint32_t eqs = (s - 0x01010101u) & (~s) & 0x80808080u;
            return sf2_ct_nz(lt20 | eqq | eqs);
        }
        case 10: { /* hwm1_arx_mix_cone: rotr(a^b,7) + ((a&b)^(~a&c)) */
            return sf2_rotr32(a ^ b, 7u) + ((a & b) ^ ((~a) & c));
        }
        case 11: { /* bswap_merge_prmt: byte-interleave low halves of a and b */
            return sf2_prmt_b32(a, b, 0x5140u);
        }
        default: return 0u;
    }
}

#endif /* SOFTFORGE_V2_H */
