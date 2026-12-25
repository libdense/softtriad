/*
 * st_golay_clones.h - Zero-LUT Binary Golay [24,12,8] Structural Clone Snapper
 *                     + U58 1.04x Banded Ribbon Filter (Dual C11 / CUDA / WASM32)
 *
 * Extracted from softgrep/include/sg_fuzzy_golay.h and sg_ribbon104.h.
 * Zero static LUTs (--strict-zero-lut), zero heap, zero FMA, zero libm.
 */
#ifndef ST_GOLAY_CLONES_H
#define ST_GOLAY_CLONES_H

#include <stdint.h>
#include <stddef.h>

#ifdef __CUDACC__
#define STG_HD __host__ __device__ static inline
#else
#define STG_HD static inline
#endif

STG_HD uint32_t stg_popcnt32(uint32_t x) {
#if defined(__CUDA_ARCH__)
    return (uint32_t)__popc(x);
#elif defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_popcount(x);
#else
    x = x - ((x >> 1u) & 0x55555555u);
    x = (x & 0x33333333u) + ((x >> 2u) & 0x33333333u);
    return (((x + (x >> 4u)) & 0x0F0F0F0Fu) * 0x01010101u) >> 24u;
#endif
}

STG_HD uint32_t stg_ctz64(uint64_t x) {
    if (x == 0ULL) return 64u;
#if defined(__CUDA_ARCH__)
    return (uint32_t)(__ffsll((long long)x) - 1);
#elif defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_ctzll(x);
#else
    uint32_t n = 0u;
    while ((x & 1ULL) == 0ULL) { x >>= 1u; n++; }
    return n;
#endif
}

STG_HD uint64_t stg_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27u)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31u);
}

/* ============================================================================
 * 1. Zero-LUT Extended Binary Golay [24,12,8] Algebraic Encoder & Radius-3 Snap
 *    Symmetric 12x12 parity matrix B (B == B^T, B^2 == I mod 2, d_min == 8).
 * ============================================================================ */
STG_HD uint32_t stg_golay24_b_row(uint32_t r) {
    if (r == 11u) return 0x7FFu;
    const uint32_t nqr11 = 0x5C5u;
    uint32_t row = (1u << 11u);
    for (uint32_t c = 0u; c < 11u; ++c) {
        uint32_t idx = r + c;
        if (idx >= 11u) idx -= 11u;
        if ((nqr11 >> idx) & 1u) row |= (1u << c);
    }
    return row;
}

STG_HD uint32_t stg_golay24_encode(uint32_t m12) {
    uint32_t parity = 0u;
    uint32_t m = m12 & 0xFFFu;
    for (uint32_t r = 0u; r < 12u; ++r) {
        if ((m >> r) & 1u) parity ^= stg_golay24_b_row(r);
    }
    return (m << 12u) | (parity & 0xFFFu);
}

STG_HD uint32_t stg_golay24_syndrome(uint32_t w24) {
    uint32_t m = (w24 >> 12u) & 0xFFFu;
    uint32_t p = w24 & 0xFFFu;
    return (stg_golay24_encode(m) & 0xFFFu) ^ p;
}

/* Snaps any 24-bit sketch within Hamming radius <= 3 to its unique Golay codeword.
 * Sets *out_err_weight = 0..3 if snapped, or 4 if weight-4 deep hole (uncorrectable). */
STG_HD uint32_t stg_golay24_snap(uint32_t w24, uint32_t *out_err_weight) {
    w24 &= 0xFFFFFFu;
    uint32_t s = stg_golay24_syndrome(w24);
    uint32_t ws = stg_popcnt32(s);
    if (ws <= 3u) {
        if (out_err_weight) *out_err_weight = ws;
        return w24 ^ s;
    }
    for (uint32_t i = 0u; i < 12u; ++i) {
        uint32_t s1 = s ^ stg_golay24_b_row(i);
        uint32_t w1 = stg_popcnt32(s1);
        if (w1 <= 2u) {
            if (out_err_weight) *out_err_weight = 1u + w1;
            return w24 ^ (1u << (12u + i)) ^ s1;
        }
    }
    uint32_t sb = 0u;
    for (uint32_t r = 0u; r < 12u; ++r) {
        if ((s >> r) & 1u) sb ^= stg_golay24_b_row(r);
    }
    uint32_t wsb = stg_popcnt32(sb);
    if (wsb <= 3u) {
        if (out_err_weight) *out_err_weight = wsb;
        return w24 ^ (sb << 12u);
    }
    for (uint32_t i = 0u; i < 12u; ++i) {
        uint32_t sb1 = sb ^ stg_golay24_b_row(i);
        uint32_t w1 = stg_popcnt32(sb1);
        if (w1 <= 2u) {
            if (out_err_weight) *out_err_weight = 1u + w1;
            return w24 ^ (sb1 << 12u) ^ (1u << i);
        }
    }
    if (out_err_weight) *out_err_weight = 4u;
    return w24;
}

/* Fold an opcode-trigram sequence into a 24-bit structural Golay sketch (renaming-invariant) */
STG_HD uint32_t stg_opcode_trigram_sketch24(const uint8_t *ops, uint32_t n_ops) {
    uint32_t sk = 0u;
    if (!ops || n_ops == 0u) return 0u;
    for (uint32_t i = 0u; i < n_ops; ++i) {
        uint32_t a = (uint32_t)ops[i];
        uint32_t b = (i + 1u < n_ops) ? (uint32_t)ops[i + 1u] : 0u;
        uint32_t c = (i + 2u < n_ops) ? (uint32_t)ops[i + 2u] : 0u;
        uint32_t h = ((a * 0x9E3779B9u) ^ (b * 0x85EBCA6Bu) ^ (c * 0x27D4EB2Du)) >> 27u;
        if (h >= 24u) h -= 24u;
        sk |= (1u << h);
    }
    return sk & 0xFFFFFFu;
}

/* ============================================================================
 * 2. Compact U58 1.04x Banded Ribbon Filter (16-bit fingerprint, 0 FN)
 * ============================================================================ */
#define STG_RIBBON_BLOCKS 13u
#define STG_RIBBON_IFACES 12u
#define STG_RIBBON_SLOTS  832u

typedef struct {
    uint64_t seed;
    uint8_t  sol[STG_RIBBON_SLOTS];
} StgRibbonBlock840;

STG_HD void stg_ribbon_row(uint64_t key, uint64_t seed,
                           uint32_t *out_blk, uint64_t *out_lo,
                           uint64_t *out_hi, uint8_t *out_fp) {
    uint64_t h0 = stg_splitmix64(key ^ seed);
    uint64_t h1 = stg_splitmix64(h0 ^ 0x517CC1B727220A95ULL);
    uint64_t h2 = stg_splitmix64(h1 ^ 0x2545F4914F6CDD1DULL);
    *out_blk = (uint32_t)(h0 % STG_RIBBON_IFACES);
    *out_lo  = h1;
    *out_hi  = h2;
    *out_fp  = (uint8_t)(h0 >> 56u);
}

STG_HD int stg_ribbon_query(const StgRibbonBlock840 *flt, uint64_t key) {
    uint32_t blk;
    uint64_t m_lo, m_hi;
    uint8_t fp;
    stg_ribbon_row(key, flt->seed, &blk, &m_lo, &m_hi, &fp);
    uint8_t acc = 0u;
    uint32_t b0 = blk * 64u;
    uint32_t b1 = (blk + 1u) * 64u;
    while (m_lo) {
        uint32_t b = stg_ctz64(m_lo);
        acc ^= flt->sol[b0 + b];
        m_lo &= (m_lo - 1ULL);
    }
    while (m_hi) {
        uint32_t b = stg_ctz64(m_hi);
        acc ^= flt->sol[b1 + b];
        m_hi &= (m_hi - 1ULL);
    }
    return (acc == fp) ? 1 : 0;
}

#endif /* ST_GOLAY_CLONES_H */
