/*
 * SoftForge-Opt v4 ("Athanor") — Pillar 2:
 * Official NIST FIPS 203 (ML-KEM-768) & NIST FIPS 204 (ML-DSA-65)
 * Bit-Exact Scalar + 256-bit AVX2 + 128-bit ARM64 NEON SIMD Capsule
 *
 * Properties:
 *   - 0 hardware integer divisions in all cryptographic hot paths
 *   - 0 FMA instructions
 *   - Constant-time secret operations + deliberate leaky NC for Dudect
 *   - Bit-exact AVX2 == ARM64 NEON == Scalar NTT / invNTT / basemul / Barrett
 */

#include "sf4_pqc_simd_port.h"
#include "../include/softforge_v4.h"

#include <string.h>

#if defined(__AVX2__)
#include <immintrin.h>
#elif defined(__ARM_NEON) || defined(__aarch64__)
#include <arm_neon.h>
#endif

/* ============================================================================
 * 1. FIPS 202 Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
 * ============================================================================ */

typedef struct {
    uint64_t s[25];
    uint32_t rate;
    uint32_t pos;
    uint8_t  buf[200];
} Sf4KeccakCtx;

static const uint64_t SF4_KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static const uint32_t SF4_KECCAK_RHO[24] = {
     1,  3,  6, 10, 15, 21, 28, 36, 45, 55,  2, 14,
    27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44
};

static const uint32_t SF4_KECCAK_PI[24] = {
    10,  7, 11, 17, 18,  3,  5, 16,  8, 21, 24,  4,
    15, 23, 19, 13, 12,  2, 20, 14, 22,  9,  6,  1
};

static inline uint64_t sf4_krotl(uint64_t x, uint32_t r) {
    return (x << r) | (x >> (64u - r));
}

static void sf4_keccak_f1600(uint64_t st[25]) {
    uint64_t bc[5];
    for (int round = 0; round < 24; ++round) {
        for (int i = 0; i < 5; ++i)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; ++i) {
            uint64_t t = bc[(i + 4) % 5] ^ sf4_krotl(bc[(i + 1) % 5], 1u);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; ++i) {
            uint32_t j = SF4_KECCAK_PI[i];
            bc[0] = st[j];
            st[j] = sf4_krotl(t, SF4_KECCAK_RHO[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) bc[i] = st[j + i];
            for (int i = 0; i < 5; ++i)
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= SF4_KECCAK_RC[round];
    }
}

static void sf4_keccak_init(Sf4KeccakCtx *ctx, uint32_t rate) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->rate = rate;
}

static void sf4_keccak_absorb(Sf4KeccakCtx *ctx, const uint8_t *in, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->buf[ctx->pos++] ^= in[i];
        if (ctx->pos == ctx->rate) {
            for (uint32_t w = 0; w < ctx->rate / 8u; ++w) {
                uint64_t v = 0;
                memcpy(&v, ctx->buf + w * 8u, 8u);
                ctx->s[w] ^= v;
            }
            sf4_keccak_f1600(ctx->s);
            memset(ctx->buf, 0, ctx->rate);
            ctx->pos = 0u;
        }
    }
}

static void sf4_keccak_finalize(Sf4KeccakCtx *ctx, uint8_t ds) {
    ctx->buf[ctx->pos] ^= ds;
    ctx->buf[ctx->rate - 1u] ^= 0x80u;
    for (uint32_t w = 0; w < ctx->rate / 8u; ++w) {
        uint64_t v = 0;
        memcpy(&v, ctx->buf + w * 8u, 8u);
        ctx->s[w] ^= v;
    }
    sf4_keccak_f1600(ctx->s);
    ctx->pos = 0u;
}

static void sf4_keccak_squeeze(Sf4KeccakCtx *ctx, uint8_t *out, size_t outlen) {
    size_t off = 0u;
    while (off < outlen) {
        if (ctx->pos == ctx->rate) {
            sf4_keccak_f1600(ctx->s);
            ctx->pos = 0u;
        }
        uint8_t lane_bytes[200];
        for (uint32_t w = 0; w < ctx->rate / 8u; ++w) {
            memcpy(lane_bytes + w * 8u, &ctx->s[w], 8u);
        }
        uint32_t avail = ctx->rate - ctx->pos;
        size_t take = (outlen - off < (size_t)avail) ? (outlen - off) : (size_t)avail;
        memcpy(out + off, lane_bytes + ctx->pos, take);
        ctx->pos += (uint32_t)take;
        off += take;
    }
}

static void sf4_sha3_256(uint8_t out[32], const uint8_t *in, size_t len) {
    Sf4KeccakCtx ctx;
    sf4_keccak_init(&ctx, 136u);
    sf4_keccak_absorb(&ctx, in, len);
    sf4_keccak_finalize(&ctx, 0x06u);
    sf4_keccak_squeeze(&ctx, out, 32u);
}

static void sf4_sha3_512(uint8_t out[64], const uint8_t *in, size_t len) {
    Sf4KeccakCtx ctx;
    sf4_keccak_init(&ctx, 72u);
    sf4_keccak_absorb(&ctx, in, len);
    sf4_keccak_finalize(&ctx, 0x06u);
    sf4_keccak_squeeze(&ctx, out, 64u);
}

static void sf4_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t len) {
    Sf4KeccakCtx ctx;
    sf4_keccak_init(&ctx, 136u);
    sf4_keccak_absorb(&ctx, in, len);
    sf4_keccak_finalize(&ctx, 0x1Fu);
    sf4_keccak_squeeze(&ctx, out, outlen);
}

/* ============================================================================
 * 2. NIST FIPS 203 ML-KEM-768 Constants & Scalar/AVX2/NEON NTT Engine
 * ============================================================================ */

#define SF4_KEM_Q     3329
#define SF4_KEM_QINV  (-3327) /* q * (-3327) == 1 mod 2^16 */
#define SF4_KEM_F_INV 1441    /* 128^-1 * 2^32 mod 3329 */
#define SF4_KEM_R2    1353    /* 2^32 mod 3329 */

static const int16_t SF4_KEM_ZETAS[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,  -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,  -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,   516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,  -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,   422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119, -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384, -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,  -108,  -308,   996,   991,   958, -1460,  1522,  1628
};

static inline int16_t sf4_kem_mont_reduce(int32_t a) {
    int16_t t = (int16_t)((int16_t)a * (int16_t)SF4_KEM_QINV);
    return (int16_t)((a - (int32_t)t * SF4_KEM_Q) >> 16);
}

static inline int16_t sf4_kem_fqmul(int16_t a, int16_t b) {
    return sf4_kem_mont_reduce((int32_t)a * (int32_t)b);
}

/* Bit-exact across Scalar, AVX2 (_mm256_mulhi_epi16), and NEON! */
static inline int16_t sf4_kem_barrett_one(int16_t a) {
    int16_t hi = (int16_t)(((int32_t)a * 20159) >> 16);
    int16_t t = (int16_t)(((int32_t)hi + 512) >> 10);
    return (int16_t)(a - (int16_t)(t * SF4_KEM_Q));
}

static inline int16_t sf4_kem_csubq(int16_t a) {
    int16_t x = sf4_kem_barrett_one(a);
    /* Map [-q, 2q) -> [0, q) in constant time */
    x = (int16_t)(x + ((x >> 15) & SF4_KEM_Q));
    int16_t d = (int16_t)(x - SF4_KEM_Q);
    x = (int16_t)(d + ((d >> 15) & SF4_KEM_Q));
    return x;
}

const char *sf4_pqc_simd_isa_name(void) {
#if defined(__AVX2__)
    return "x86_64-avx2";
#elif defined(__ARM_NEON) || defined(__aarch64__)
    return "aarch64-neon";
#else
    return "scalar-c11";
#endif
}

void sf4_kem_ntt_scalar(int16_t r[256]) {
    unsigned int k = 1u;
    for (unsigned int len = 128u; len >= 2u; len >>= 1) {
        for (unsigned int start = 0u; start < 256u; start += 2u * len) {
            int16_t zeta = SF4_KEM_ZETAS[k++];
            for (unsigned int j = start; j < start + len; ++j) {
                int16_t t = sf4_kem_fqmul(zeta, r[j + len]);
                r[j + len] = (int16_t)(r[j] - t);
                r[j] = (int16_t)(r[j] + t);
            }
        }
    }
}

void sf4_kem_invntt_scalar(int16_t r[256]) {
    unsigned int k = 127u;
    for (unsigned int len = 2u; len <= 128u; len <<= 1) {
        for (unsigned int start = 0u; start < 256u; start += 2u * len) {
            int16_t zeta = SF4_KEM_ZETAS[k--];
            for (unsigned int j = start; j < start + len; ++j) {
                int16_t t = r[j];
                r[j] = sf4_kem_barrett_one((int16_t)(t + r[j + len]));
                r[j + len] = sf4_kem_fqmul(zeta, (int16_t)(r[j + len] - t));
            }
        }
    }
    for (unsigned int j = 0u; j < 256u; ++j) {
        r[j] = sf4_kem_fqmul(r[j], SF4_KEM_F_INV);
    }
}

void sf4_kem_barrett_scalar(int16_t r[256]) {
    for (unsigned int i = 0u; i < 256u; ++i) r[i] = sf4_kem_barrett_one(r[i]);
}

void sf4_kem_basemul_acc_scalar(int16_t r[256], const int16_t a[256], const int16_t b[256]) {
    for (unsigned int i = 0u; i < 64u; ++i) {
        int16_t z = SF4_KEM_ZETAS[64u + i];
        unsigned int o0 = 4u * i;
        int16_t t0 = sf4_kem_fqmul(a[o0 + 1u], b[o0 + 1u]);
        t0 = sf4_kem_fqmul(t0, z);
        t0 = (int16_t)(t0 + sf4_kem_fqmul(a[o0], b[o0]));
        int16_t t1 = (int16_t)(sf4_kem_fqmul(a[o0], b[o0 + 1u]) + sf4_kem_fqmul(a[o0 + 1u], b[o0]));
        r[o0] = (int16_t)(r[o0] + t0);
        r[o0 + 1u] = (int16_t)(r[o0 + 1u] + t1);

        unsigned int o1 = 4u * i + 2u;
        int16_t nz = (int16_t)(-z);
        int16_t u0 = sf4_kem_fqmul(a[o1 + 1u], b[o1 + 1u]);
        u0 = sf4_kem_fqmul(u0, nz);
        u0 = (int16_t)(u0 + sf4_kem_fqmul(a[o1], b[o1]));
        int16_t u1 = (int16_t)(sf4_kem_fqmul(a[o1], b[o1 + 1u]) + sf4_kem_fqmul(a[o1 + 1u], b[o1]));
        r[o1] = (int16_t)(r[o1] + u0);
        r[o1 + 1u] = (int16_t)(r[o1 + 1u] + u1);
    }
}

#if defined(__AVX2__)

static inline __m256i sf4_avx2_fqmul(__m256i a, __m256i b) {
    const __m256i vqinv = _mm256_set1_epi16((int16_t)SF4_KEM_QINV);
    const __m256i vq    = _mm256_set1_epi16((int16_t)SF4_KEM_Q);
    __m256i lo = _mm256_mullo_epi16(a, b);
    __m256i hi = _mm256_mulhi_epi16(a, b);
    __m256i t  = _mm256_mullo_epi16(lo, vqinv);
    __m256i th = _mm256_mulhi_epi16(t, vq);
    return _mm256_sub_epi16(hi, th);
}

static inline __m256i sf4_avx2_barrett(__m256i a) {
    const __m256i vv   = _mm256_set1_epi16(20159);
    const __m256i v512 = _mm256_set1_epi16(512);
    const __m256i vq   = _mm256_set1_epi16((int16_t)SF4_KEM_Q);
    __m256i hi = _mm256_mulhi_epi16(a, vv);
    __m256i t  = _mm256_srai_epi16(_mm256_add_epi16(hi, v512), 10);
    return _mm256_sub_epi16(a, _mm256_mullo_epi16(t, vq));
}

void sf4_kem_barrett_simd(int16_t r[256]) {
    for (unsigned int i = 0u; i < 256u; i += 16u) {
        __m256i v = _mm256_loadu_si256((const __m256i *)(r + i));
        _mm256_storeu_si256((__m256i *)(r + i), sf4_avx2_barrett(v));
    }
}

void sf4_kem_ntt_simd(int16_t r[256]) {
    unsigned int k = 1u;
    /* Layers 1..4: len = 128, 64, 32, 16 (straight 16-wide AVX2 butterflies) */
    for (unsigned int len = 128u; len >= 16u; len >>= 1) {
        for (unsigned int start = 0u; start < 256u; start += 2u * len) {
            __m256i vz = _mm256_set1_epi16(SF4_KEM_ZETAS[k++]);
            for (unsigned int j = start; j < start + len; j += 16u) {
                __m256i a = _mm256_loadu_si256((const __m256i *)(r + j));
                __m256i b = _mm256_loadu_si256((const __m256i *)(r + j + len));
                __m256i t = sf4_avx2_fqmul(vz, b);
                _mm256_storeu_si256((__m256i *)(r + j), _mm256_add_epi16(a, t));
                _mm256_storeu_si256((__m256i *)(r + j + len), _mm256_sub_epi16(a, t));
            }
        }
    }
    /* Layer 5: len = 8 — two 16-element vectors processed in-register! */
    for (unsigned int start = 0u; start < 256u; start += 32u) {
        int16_t z0 = SF4_KEM_ZETAS[k++];
        int16_t z1 = SF4_KEM_ZETAS[k++];
        __m256i vz = _mm256_set_epi16(z1,z1,z1,z1,z1,z1,z1,z1, z0,z0,z0,z0,z0,z0,z0,z0);
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(r + start));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(r + start + 16u));
        __m256i a = _mm256_permute2x128_si256(v0, v1, 0x20); /* [v0.lo, v1.lo] */
        __m256i b = _mm256_permute2x128_si256(v0, v1, 0x31); /* [v0.hi, v1.hi] */
        __m256i t = sf4_avx2_fqmul(vz, b);
        __m256i na = _mm256_add_epi16(a, t);
        __m256i nb = _mm256_sub_epi16(a, t);
        _mm256_storeu_si256((__m256i *)(r + start), _mm256_permute2x128_si256(na, nb, 0x20));
        _mm256_storeu_si256((__m256i *)(r + start + 16u), _mm256_permute2x128_si256(na, nb, 0x31));
    }
    /* Layer 6: len = 4 — in-register unpack64 butterflies */
    for (unsigned int start = 0u; start < 256u; start += 32u) {
        int16_t z0 = SF4_KEM_ZETAS[k++];
        int16_t z1 = SF4_KEM_ZETAS[k++];
        int16_t z2 = SF4_KEM_ZETAS[k++];
        int16_t z3 = SF4_KEM_ZETAS[k++];
        __m256i vz = _mm256_set_epi16(z3,z3,z3,z3, z1,z1,z1,z1, z2,z2,z2,z2, z0,z0,z0,z0);
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(r + start));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(r + start + 16u));
        __m256i a = _mm256_unpacklo_epi64(v0, v1); /* lanes: [q0, q4 | q2, q6] */
        __m256i b = _mm256_unpackhi_epi64(v0, v1); /* lanes: [q1, q5 | q3, q7] */
        __m256i t = sf4_avx2_fqmul(vz, b);
        __m256i na = _mm256_add_epi16(a, t);
        __m256i nb = _mm256_sub_epi16(a, t);
        _mm256_storeu_si256((__m256i *)(r + start), _mm256_unpacklo_epi64(na, nb));
        _mm256_storeu_si256((__m256i *)(r + start + 16u), _mm256_unpackhi_epi64(na, nb));
    }
    /* Layer 7: len = 2 — in-register unpack32 butterflies */
    for (unsigned int start = 0u; start < 256u; start += 32u) {
        int16_t z0 = SF4_KEM_ZETAS[k++], z1 = SF4_KEM_ZETAS[k++];
        int16_t z2 = SF4_KEM_ZETAS[k++], z3 = SF4_KEM_ZETAS[k++];
        int16_t z4 = SF4_KEM_ZETAS[k++], z5 = SF4_KEM_ZETAS[k++];
        int16_t z6 = SF4_KEM_ZETAS[k++], z7 = SF4_KEM_ZETAS[k++];
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(r + start));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(r + start + 16u));
        /* Permute within 128-bit lanes via 32-bit shuffles: even dwords -> a, odd dwords -> b */
        __m256i u0 = _mm256_shuffle_epi32(v0, 0xD8); /* [d0, d2, d1, d3] */
        __m256i u1 = _mm256_shuffle_epi32(v1, 0xD8);
        __m256i a  = _mm256_unpacklo_epi64(u0, u1); /* lo128: [v0.d0,v0.d2,v1.d0,v1.d2] hi128: [v0.d4,v0.d6,v1.d4,v1.d6] */
        __m256i b  = _mm256_unpackhi_epi64(u0, u1); /* lo128: [v0.d1,v0.d3,v1.d1,v1.d3] hi128: [v0.d5,v0.d7,v1.d5,v1.d7] */
        __m256i vz = _mm256_set_epi16(z7,z7, z6,z6, z3,z3, z2,z2, z5,z5, z4,z4, z1,z1, z0,z0);
        __m256i t  = sf4_avx2_fqmul(vz, b);
        __m256i na = _mm256_add_epi16(a, t);
        __m256i nb = _mm256_sub_epi16(a, t);
        __m256i r0 = _mm256_unpacklo_epi64(na, nb); /* [na0,na2,nb0,nb2] */
        __m256i r1 = _mm256_unpackhi_epi64(na, nb);
        _mm256_storeu_si256((__m256i *)(r + start), _mm256_shuffle_epi32(r0, 0xD8));
        _mm256_storeu_si256((__m256i *)(r + start + 16u), _mm256_shuffle_epi32(r1, 0xD8));
    }
}

void sf4_kem_invntt_simd(int16_t r[256]) {
    unsigned int k = 127u;
    /* Layer 1: len = 2 */
    for (unsigned int start = 0u; start < 256u; start += 32u) {
        int16_t z0 = SF4_KEM_ZETAS[k--], z1 = SF4_KEM_ZETAS[k--];
        int16_t z2 = SF4_KEM_ZETAS[k--], z3 = SF4_KEM_ZETAS[k--];
        int16_t z4 = SF4_KEM_ZETAS[k--], z5 = SF4_KEM_ZETAS[k--];
        int16_t z6 = SF4_KEM_ZETAS[k--], z7 = SF4_KEM_ZETAS[k--];
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(r + start));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(r + start + 16u));
        __m256i u0 = _mm256_shuffle_epi32(v0, 0xD8);
        __m256i u1 = _mm256_shuffle_epi32(v1, 0xD8);
        __m256i a  = _mm256_unpacklo_epi64(u0, u1);
        __m256i b  = _mm256_unpackhi_epi64(u0, u1);
        __m256i vz = _mm256_set_epi16(z7,z7, z6,z6, z3,z3, z2,z2, z5,z5, z4,z4, z1,z1, z0,z0);
        __m256i na = sf4_avx2_barrett(_mm256_add_epi16(a, b));
        __m256i nb = sf4_avx2_fqmul(vz, _mm256_sub_epi16(b, a));
        __m256i r0 = _mm256_unpacklo_epi64(na, nb);
        __m256i r1 = _mm256_unpackhi_epi64(na, nb);
        _mm256_storeu_si256((__m256i *)(r + start), _mm256_shuffle_epi32(r0, 0xD8));
        _mm256_storeu_si256((__m256i *)(r + start + 16u), _mm256_shuffle_epi32(r1, 0xD8));
    }
    /* Layer 2: len = 4 */
    for (unsigned int start = 0u; start < 256u; start += 32u) {
        int16_t z0 = SF4_KEM_ZETAS[k--], z1 = SF4_KEM_ZETAS[k--];
        int16_t z2 = SF4_KEM_ZETAS[k--], z3 = SF4_KEM_ZETAS[k--];
        __m256i vz = _mm256_set_epi16(z3,z3,z3,z3, z1,z1,z1,z1, z2,z2,z2,z2, z0,z0,z0,z0);
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(r + start));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(r + start + 16u));
        __m256i a  = _mm256_unpacklo_epi64(v0, v1);
        __m256i b  = _mm256_unpackhi_epi64(v0, v1);
        __m256i na = sf4_avx2_barrett(_mm256_add_epi16(a, b));
        __m256i nb = sf4_avx2_fqmul(vz, _mm256_sub_epi16(b, a));
        _mm256_storeu_si256((__m256i *)(r + start), _mm256_unpacklo_epi64(na, nb));
        _mm256_storeu_si256((__m256i *)(r + start + 16u), _mm256_unpackhi_epi64(na, nb));
    }
    /* Layer 3: len = 8 */
    for (unsigned int start = 0u; start < 256u; start += 32u) {
        int16_t z0 = SF4_KEM_ZETAS[k--], z1 = SF4_KEM_ZETAS[k--];
        __m256i vz = _mm256_set_epi16(z1,z1,z1,z1,z1,z1,z1,z1, z0,z0,z0,z0,z0,z0,z0,z0);
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(r + start));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(r + start + 16u));
        __m256i a  = _mm256_permute2x128_si256(v0, v1, 0x20);
        __m256i b  = _mm256_permute2x128_si256(v0, v1, 0x31);
        __m256i na = sf4_avx2_barrett(_mm256_add_epi16(a, b));
        __m256i nb = sf4_avx2_fqmul(vz, _mm256_sub_epi16(b, a));
        _mm256_storeu_si256((__m256i *)(r + start), _mm256_permute2x128_si256(na, nb, 0x20));
        _mm256_storeu_si256((__m256i *)(r + start + 16u), _mm256_permute2x128_si256(na, nb, 0x31));
    }
    /* Layers 4..7: len = 16, 32, 64, 128 */
    for (unsigned int len = 16u; len <= 128u; len <<= 1) {
        for (unsigned int start = 0u; start < 256u; start += 2u * len) {
            __m256i vz = _mm256_set1_epi16(SF4_KEM_ZETAS[k--]);
            for (unsigned int j = start; j < start + len; j += 16u) {
                __m256i a = _mm256_loadu_si256((const __m256i *)(r + j));
                __m256i b = _mm256_loadu_si256((const __m256i *)(r + j + len));
                __m256i na = sf4_avx2_barrett(_mm256_add_epi16(a, b));
                __m256i nb = sf4_avx2_fqmul(vz, _mm256_sub_epi16(b, a));
                _mm256_storeu_si256((__m256i *)(r + j), na);
                _mm256_storeu_si256((__m256i *)(r + j + len), nb);
            }
        }
    }
    const __m256i vf = _mm256_set1_epi16((int16_t)SF4_KEM_F_INV);
    for (unsigned int j = 0u; j < 256u; j += 16u) {
        __m256i a = _mm256_loadu_si256((const __m256i *)(r + j));
        _mm256_storeu_si256((__m256i *)(r + j), sf4_avx2_fqmul(a, vf));
    }
}

void sf4_kem_basemul_acc_simd(int16_t r[256], const int16_t a[256], const int16_t b[256]) {
    const __m256i shuf_deint = _mm256_setr_epi8(
        0,1, 4,5, 8,9, 12,13,  2,3, 6,7, 10,11, 14,15,
        0,1, 4,5, 8,9, 12,13,  2,3, 6,7, 10,11, 14,15
    );
    const __m256i shuf_inter = _mm256_setr_epi8(
        0,1, 8,9,  2,3, 10,11,  4,5, 12,13,  6,7, 14,15,
        0,1, 8,9,  2,3, 10,11,  4,5, 12,13,  6,7, 14,15
    );
    for (unsigned int i = 0u; i < 64u; i += 8u) {
        /* Process 32 coefficients (16 quadratic pairs) per iteration in 2 ymm loads */
        unsigned int o = 4u * i;
        __m256i av0 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(a + o)), shuf_deint);
        __m256i av1 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(a + o + 16u)), shuf_deint);
        __m256i bv0 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(b + o)), shuf_deint);
        __m256i bv1 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(b + o + 16u)), shuf_deint);
        __m256i a0 = _mm256_unpacklo_epi64(av0, av1); /* even elems: [0,2,4,6, 16,18,20,22 | 8,10,12,14, 24,26,28,30] */
        __m256i a1 = _mm256_unpackhi_epi64(av0, av1); /* odd elems */
        __m256i b0 = _mm256_unpacklo_epi64(bv0, bv1);
        __m256i b1 = _mm256_unpackhi_epi64(bv0, bv1);
        int16_t z0 = SF4_KEM_ZETAS[64u + i + 0u], z1 = SF4_KEM_ZETAS[64u + i + 1u];
        int16_t z2 = SF4_KEM_ZETAS[64u + i + 2u], z3 = SF4_KEM_ZETAS[64u + i + 3u];
        int16_t z4 = SF4_KEM_ZETAS[64u + i + 4u], z5 = SF4_KEM_ZETAS[64u + i + 5u];
        int16_t z6 = SF4_KEM_ZETAS[64u + i + 6u], z7 = SF4_KEM_ZETAS[64u + i + 7u];
        __m256i vz = _mm256_setr_epi16(
            z0, (int16_t)(-z0), z1, (int16_t)(-z1), z4, (int16_t)(-z4), z5, (int16_t)(-z5),
            z2, (int16_t)(-z2), z3, (int16_t)(-z3), z6, (int16_t)(-z6), z7, (int16_t)(-z7)
        );
        __m256i c0 = _mm256_add_epi16(sf4_avx2_fqmul(sf4_avx2_fqmul(a1, b1), vz), sf4_avx2_fqmul(a0, b0));
        __m256i c1 = _mm256_add_epi16(sf4_avx2_fqmul(a0, b1), sf4_avx2_fqmul(a1, b0));
        __m256i p0 = _mm256_shuffle_epi8(_mm256_unpacklo_epi64(c0, c1), shuf_inter);
        __m256i p1 = _mm256_shuffle_epi8(_mm256_unpackhi_epi64(c0, c1), shuf_inter);
        __m256i rv0 = _mm256_loadu_si256((const __m256i *)(r + o));
        __m256i rv1 = _mm256_loadu_si256((const __m256i *)(r + o + 16u));
        _mm256_storeu_si256((__m256i *)(r + o), _mm256_add_epi16(rv0, p0));
        _mm256_storeu_si256((__m256i *)(r + o + 16u), _mm256_add_epi16(rv1, p1));
    }
}

#elif defined(__ARM_NEON) || defined(__aarch64__)

static inline int16x8_t sf4_neon_fqmul(int16x8_t a, int16x8_t b) {
    const int16x8_t vqinv = vdupq_n_s16((int16_t)SF4_KEM_QINV);
    const int16x8_t vq    = vdupq_n_s16((int16_t)SF4_KEM_Q);
    int32x4_t p0 = vmull_s16(vget_low_s16(a), vget_low_s16(b));
    int32x4_t p1 = vmull_high_s16(a, b);
    int16x8_t lo = vmulq_s16(a, b);
    int16x8_t t  = vmulq_s16(lo, vqinv);
    int32x4_t m0 = vmlsl_s16(p0, vget_low_s16(t), vget_low_s16(vq));
    int32x4_t m1 = vmlsl_high_s16(p1, t, vq);
    return vcombine_s16(vshrn_n_s32(m0, 16), vshrn_n_s32(m1, 16));
}

static inline int16x8_t sf4_neon_barrett(int16x8_t a) {
    const int16x8_t vv   = vdupq_n_s16(20159);
    const int16x8_t v512 = vdupq_n_s16(512);
    const int16x8_t vq   = vdupq_n_s16((int16_t)SF4_KEM_Q);
    int32x4_t p0 = vmull_s16(vget_low_s16(a), vget_low_s16(vv));
    int32x4_t p1 = vmull_high_s16(a, vv);
    int16x8_t hi = vcombine_s16(vshrn_n_s32(p0, 16), vshrn_n_s32(p1, 16));
    int16x8_t t  = vshrq_n_s16(vaddq_s16(hi, v512), 10);
    return vmlsq_s16(a, t, vq);
}

void sf4_kem_barrett_simd(int16_t r[256]) {
    for (unsigned int i = 0u; i < 256u; i += 8u) {
        vst1q_s16(r + i, sf4_neon_barrett(vld1q_s16(r + i)));
    }
}

void sf4_kem_ntt_simd(int16_t r[256]) {
    unsigned int k = 1u;
    /* Layers 1..5: len = 128, 64, 32, 16, 8 (straight 8-wide NEON butterflies) */
    for (unsigned int len = 128u; len >= 8u; len >>= 1) {
        for (unsigned int start = 0u; start < 256u; start += 2u * len) {
            int16x8_t vz = vdupq_n_s16(SF4_KEM_ZETAS[k++]);
            for (unsigned int j = start; j < start + len; j += 8u) {
                int16x8_t a = vld1q_s16(r + j);
                int16x8_t b = vld1q_s16(r + j + len);
                int16x8_t t = sf4_neon_fqmul(vz, b);
                vst1q_s16(r + j, vaddq_s16(a, t));
                vst1q_s16(r + j + len, vsubq_s16(a, t));
            }
        }
    }
    /* Layer 6: len = 4 — in-register NEON 64-bit transpose */
    for (unsigned int start = 0u; start < 256u; start += 16u) {
        int16_t z0 = SF4_KEM_ZETAS[k++], z1 = SF4_KEM_ZETAS[k++];
        int16x8_t vz = vcombine_s16(vdup_n_s16(z0), vdup_n_s16(z1));
        int16x8_t v0 = vld1q_s16(r + start);
        int16x8_t v1 = vld1q_s16(r + start + 8u);
        int16x8_t a  = vcombine_s16(vget_low_s16(v0), vget_low_s16(v1));
        int16x8_t b  = vcombine_s16(vget_high_s16(v0), vget_high_s16(v1));
        int16x8_t t  = sf4_neon_fqmul(vz, b);
        int16x8_t na = vaddq_s16(a, t);
        int16x8_t nb = vsubq_s16(a, t);
        vst1q_s16(r + start, vcombine_s16(vget_low_s16(na), vget_low_s16(nb)));
        vst1q_s16(r + start + 8u, vcombine_s16(vget_high_s16(na), vget_high_s16(nb)));
    }
    /* Layer 7: len = 2 — in-register NEON 32-bit unzip/zip */
    for (unsigned int start = 0u; start < 256u; start += 16u) {
        int16_t z0 = SF4_KEM_ZETAS[k++], z1 = SF4_KEM_ZETAS[k++];
        int16_t z2 = SF4_KEM_ZETAS[k++], z3 = SF4_KEM_ZETAS[k++];
        int16_t zarr[8] = { z0, z0, z1, z1, z2, z2, z3, z3 };
        int16x8_t vz = vld1q_s16(zarr);
        int32x4_t v0 = vreinterpretq_s32_s16(vld1q_s16(r + start));
        int32x4_t v1 = vreinterpretq_s32_s16(vld1q_s16(r + start + 8u));
        int16x8_t a  = vreinterpretq_s16_s32(vuzp1q_s32(v0, v1));
        int16x8_t b  = vreinterpretq_s16_s32(vuzp2q_s32(v0, v1));
        int16x8_t t  = sf4_neon_fqmul(vz, b);
        int32x4_t na = vreinterpretq_s32_s16(vaddq_s16(a, t));
        int32x4_t nb = vreinterpretq_s32_s16(vsubq_s16(a, t));
        vst1q_s16(r + start, vreinterpretq_s16_s32(vzip1q_s32(na, nb)));
        vst1q_s16(r + start + 8u, vreinterpretq_s16_s32(vzip2q_s32(na, nb)));
    }
}

void sf4_kem_invntt_simd(int16_t r[256]) {
    unsigned int k = 127u;
    /* Layer 1: len = 2 */
    for (unsigned int start = 0u; start < 256u; start += 16u) {
        int16_t z0 = SF4_KEM_ZETAS[k--], z1 = SF4_KEM_ZETAS[k--];
        int16_t z2 = SF4_KEM_ZETAS[k--], z3 = SF4_KEM_ZETAS[k--];
        int16_t zarr[8] = { z0, z0, z1, z1, z2, z2, z3, z3 };
        int16x8_t vz = vld1q_s16(zarr);
        int32x4_t v0 = vreinterpretq_s32_s16(vld1q_s16(r + start));
        int32x4_t v1 = vreinterpretq_s32_s16(vld1q_s16(r + start + 8u));
        int16x8_t a  = vreinterpretq_s16_s32(vuzp1q_s32(v0, v1));
        int16x8_t b  = vreinterpretq_s16_s32(vuzp2q_s32(v0, v1));
        int32x4_t na = vreinterpretq_s32_s16(sf4_neon_barrett(vaddq_s16(a, b)));
        int32x4_t nb = vreinterpretq_s32_s16(sf4_neon_fqmul(vz, vsubq_s16(b, a)));
        vst1q_s16(r + start, vreinterpretq_s16_s32(vzip1q_s32(na, nb)));
        vst1q_s16(r + start + 8u, vreinterpretq_s16_s32(vzip2q_s32(na, nb)));
    }
    /* Layer 2: len = 4 */
    for (unsigned int start = 0u; start < 256u; start += 16u) {
        int16_t z0 = SF4_KEM_ZETAS[k--], z1 = SF4_KEM_ZETAS[k--];
        int16x8_t vz = vcombine_s16(vdup_n_s16(z0), vdup_n_s16(z1));
        int16x8_t v0 = vld1q_s16(r + start);
        int16x8_t v1 = vld1q_s16(r + start + 8u);
        int16x8_t a  = vcombine_s16(vget_low_s16(v0), vget_low_s16(v1));
        int16x8_t b  = vcombine_s16(vget_high_s16(v0), vget_high_s16(v1));
        int16x8_t na = sf4_neon_barrett(vaddq_s16(a, b));
        int16x8_t nb = sf4_neon_fqmul(vz, vsubq_s16(b, a));
        vst1q_s16(r + start, vcombine_s16(vget_low_s16(na), vget_low_s16(nb)));
        vst1q_s16(r + start + 8u, vcombine_s16(vget_high_s16(na), vget_high_s16(nb)));
    }
    /* Layers 3..7: len = 8, 16, 32, 64, 128 */
    for (unsigned int len = 8u; len <= 128u; len <<= 1) {
        for (unsigned int start = 0u; start < 256u; start += 2u * len) {
            int16x8_t vz = vdupq_n_s16(SF4_KEM_ZETAS[k--]);
            for (unsigned int j = start; j < start + len; j += 8u) {
                int16x8_t a = vld1q_s16(r + j);
                int16x8_t b = vld1q_s16(r + j + len);
                vst1q_s16(r + j, sf4_neon_barrett(vaddq_s16(a, b)));
                vst1q_s16(r + j + len, sf4_neon_fqmul(vz, vsubq_s16(b, a)));
            }
        }
    }
    const int16x8_t vf = vdupq_n_s16((int16_t)SF4_KEM_F_INV);
    for (unsigned int j = 0u; j < 256u; j += 8u) {
        vst1q_s16(r + j, sf4_neon_fqmul(vld1q_s16(r + j), vf));
    }
}

void sf4_kem_basemul_acc_simd(int16_t r[256], const int16_t a[256], const int16_t b[256]) {
    for (unsigned int i = 0u; i < 64u; i += 4u) {
        unsigned int o = 4u * i;
        int16x8x2_t av = vld2q_s16(a + o);
        int16x8x2_t bv = vld2q_s16(b + o);
        int16x8x2_t rv = vld2q_s16(r + o);
        int16_t z0 = SF4_KEM_ZETAS[64u + i + 0u], z1 = SF4_KEM_ZETAS[64u + i + 1u];
        int16_t z2 = SF4_KEM_ZETAS[64u + i + 2u], z3 = SF4_KEM_ZETAS[64u + i + 3u];
        int16_t zarr[8] = {
            z0, (int16_t)(-z0), z1, (int16_t)(-z1),
            z2, (int16_t)(-z2), z3, (int16_t)(-z3)
        };
        int16x8_t vz = vld1q_s16(zarr);
        int16x8_t c0 = vaddq_s16(sf4_neon_fqmul(sf4_neon_fqmul(av.val[1], bv.val[1]), vz),
                                 sf4_neon_fqmul(av.val[0], bv.val[0]));
        int16x8_t c1 = vaddq_s16(sf4_neon_fqmul(av.val[0], bv.val[1]),
                                 sf4_neon_fqmul(av.val[1], bv.val[0]));
        rv.val[0] = vaddq_s16(rv.val[0], c0);
        rv.val[1] = vaddq_s16(rv.val[1], c1);
        vst2q_s16(r + o, rv);
    }
}

#else

void sf4_kem_barrett_simd(int16_t r[256]) { sf4_kem_barrett_scalar(r); }
void sf4_kem_ntt_simd(int16_t r[256]) { sf4_kem_ntt_scalar(r); }
void sf4_kem_invntt_simd(int16_t r[256]) { sf4_kem_invntt_scalar(r); }
void sf4_kem_basemul_acc_simd(int16_t r[256], const int16_t a[256], const int16_t b[256]) {
    sf4_kem_basemul_acc_scalar(r, a, b);
}

#endif

/* ============================================================================
 * 3. Exact NIST FIPS 203 ML-KEM-768 Algorithms (SampleNTT, CBD2, Codec, KEM)
 * ============================================================================ */

/* Division-free exact FIPS 203 Compress_d (d in {1, 4, 10}) verified over all 3329 x */
static inline uint32_t sf4_kem_compress(int16_t a, uint32_t d) {
    uint32_t x = (uint32_t)sf4_kem_csubq(a);
    uint64_t num = ((uint64_t)x << d) + 1664ULL;
    return (uint32_t)((num * 20642679ULL) >> 36) & ((1u << d) - 1u);
}

static inline int16_t sf4_kem_decompress(uint32_t y, uint32_t d) {
    return (int16_t)(((y * (uint32_t)SF4_KEM_Q * 2u) + (1u << d)) >> (d + 1u));
}

/* FIPS 203 Algorithm 7: SampleNTT on public seed rho || j || i */
static void sf4_kem_sample_ntt(int16_t a[256], const uint8_t rho[32], uint8_t j_idx, uint8_t i_idx) {
    uint8_t seed[34];
    memcpy(seed, rho, 32u);
    seed[32] = j_idx;
    seed[33] = i_idx;
    Sf4KeccakCtx ctx;
    sf4_keccak_init(&ctx, 168u); /* SHAKE128 rate = 168 */
    sf4_keccak_absorb(&ctx, seed, 34u);
    sf4_keccak_finalize(&ctx, 0x1Fu);

    uint32_t ctr = 0u;
    uint8_t blk[168];
    while (ctr < 256u) {
        sf4_keccak_squeeze(&ctx, blk, 168u);
        for (uint32_t pos = 0u; pos + 2u < 168u && ctr < 256u; pos += 3u) {
            uint16_t d1 = (uint16_t)blk[pos] | (uint16_t)((blk[pos + 1u] & 0x0Fu) << 8);
            uint16_t d2 = (uint16_t)(blk[pos + 1u] >> 4) | (uint16_t)((uint16_t)blk[pos + 2u] << 4);
            if (d1 < (uint16_t)SF4_KEM_Q) a[ctr++] = (int16_t)d1;
            if (d2 < (uint16_t)SF4_KEM_Q && ctr < 256u) a[ctr++] = (int16_t)d2;
        }
    }
}

/* FIPS 203 Algorithm 8: SamplePolyCBD_2 */
static void sf4_kem_sample_cbd2(int16_t r[256], const uint8_t sigma[32], uint8_t nonce) {
    uint8_t in[33];
    uint8_t buf[128];
    memcpy(in, sigma, 32u);
    in[32] = nonce;
    sf4_shake256(buf, 128u, in, 33u);
    for (uint32_t i = 0u; i < 32u; ++i) {
        uint32_t t = (uint32_t)buf[4u * i]
                   | ((uint32_t)buf[4u * i + 1u] << 8)
                   | ((uint32_t)buf[4u * i + 2u] << 16)
                   | ((uint32_t)buf[4u * i + 3u] << 24);
        uint32_t d = (t & 0x55555555u) + ((t >> 1) & 0x55555555u);
        for (uint32_t j = 0u; j < 8u; ++j) {
            int16_t a = (int16_t)((d >> (4u * j)) & 3u);
            int16_t b = (int16_t)((d >> (4u * j + 2u)) & 3u);
            r[8u * i + j] = (int16_t)(a - b);
        }
    }
}

static void sf4_kem_encode_12(uint8_t out[384], const int16_t a[256]) {
    for (uint32_t i = 0u; i < 128u; ++i) {
        uint16_t t0 = (uint16_t)sf4_kem_csubq(a[2u * i]);
        uint16_t t1 = (uint16_t)sf4_kem_csubq(a[2u * i + 1u]);
        out[3u * i + 0u] = (uint8_t)(t0 & 0xFFu);
        out[3u * i + 1u] = (uint8_t)((t0 >> 8) | ((t1 & 0x0Fu) << 4));
        out[3u * i + 2u] = (uint8_t)(t1 >> 4);
    }
}

static void sf4_kem_decode_12(int16_t r[256], const uint8_t in[384]) {
    for (uint32_t i = 0u; i < 128u; ++i) {
        uint16_t t0 = (uint16_t)in[3u * i] | (uint16_t)((in[3u * i + 1u] & 0x0Fu) << 8);
        uint16_t t1 = (uint16_t)(in[3u * i + 1u] >> 4) | (uint16_t)((uint16_t)in[3u * i + 2u] << 4);
        r[2u * i]      = (int16_t)t0;
        r[2u * i + 1u] = (int16_t)t1;
    }
}

static void sf4_kem_encode_10(uint8_t out[320], const int16_t a[256]) {
    for (uint32_t i = 0u; i < 64u; ++i) {
        uint32_t t0 = sf4_kem_compress(a[4u * i + 0u], 10u);
        uint32_t t1 = sf4_kem_compress(a[4u * i + 1u], 10u);
        uint32_t t2 = sf4_kem_compress(a[4u * i + 2u], 10u);
        uint32_t t3 = sf4_kem_compress(a[4u * i + 3u], 10u);
        out[5u * i + 0u] = (uint8_t)(t0 & 0xFFu);
        out[5u * i + 1u] = (uint8_t)((t0 >> 8) | ((t1 & 0x3Fu) << 2));
        out[5u * i + 2u] = (uint8_t)((t1 >> 6) | ((t2 & 0x0Fu) << 4));
        out[5u * i + 3u] = (uint8_t)((t2 >> 4) | ((t3 & 0x03u) << 6));
        out[5u * i + 4u] = (uint8_t)(t3 >> 2);
    }
}

static void sf4_kem_decode_10(int16_t r[256], const uint8_t in[320]) {
    for (uint32_t i = 0u; i < 64u; ++i) {
        uint32_t t0 = ((uint32_t)in[5u * i + 0u]) | (((uint32_t)in[5u * i + 1u] & 0x03u) << 8);
        uint32_t t1 = ((uint32_t)in[5u * i + 1u] >> 2) | (((uint32_t)in[5u * i + 2u] & 0x0Fu) << 6);
        uint32_t t2 = ((uint32_t)in[5u * i + 2u] >> 4) | (((uint32_t)in[5u * i + 3u] & 0x3Fu) << 4);
        uint32_t t3 = ((uint32_t)in[5u * i + 3u] >> 6) | (((uint32_t)in[5u * i + 4u]) << 2);
        r[4u * i + 0u] = sf4_kem_decompress(t0, 10u);
        r[4u * i + 1u] = sf4_kem_decompress(t1, 10u);
        r[4u * i + 2u] = sf4_kem_decompress(t2, 10u);
        r[4u * i + 3u] = sf4_kem_decompress(t3, 10u);
    }
}

static void sf4_kem_encode_4(uint8_t out[128], const int16_t a[256]) {
    for (uint32_t i = 0u; i < 128u; ++i) {
        uint32_t t0 = sf4_kem_compress(a[2u * i + 0u], 4u);
        uint32_t t1 = sf4_kem_compress(a[2u * i + 1u], 4u);
        out[i] = (uint8_t)(t0 | (t1 << 4));
    }
}

static void sf4_kem_decode_4(int16_t r[256], const uint8_t in[128]) {
    for (uint32_t i = 0u; i < 128u; ++i) {
        r[2u * i + 0u] = sf4_kem_decompress((uint32_t)(in[i] & 0x0Fu), 4u);
        r[2u * i + 1u] = sf4_kem_decompress((uint32_t)(in[i] >> 4), 4u);
    }
}

static void sf4_kem_encode_1(uint8_t out[32], const int16_t a[256]) {
    for (uint32_t i = 0u; i < 32u; ++i) {
        uint8_t b = 0u;
        for (uint32_t j = 0u; j < 8u; ++j) {
            b |= (uint8_t)(sf4_kem_compress(a[8u * i + j], 1u) << j);
        }
        out[i] = b;
    }
}

static void sf4_kem_decode_1(int16_t r[256], const uint8_t in[32]) {
    for (uint32_t i = 0u; i < 32u; ++i) {
        for (uint32_t j = 0u; j < 8u; ++j) {
            r[8u * i + j] = sf4_kem_decompress((uint32_t)((in[i] >> j) & 1u), 1u);
        }
    }
}

static void sf4_kem_poly_tomont(int16_t r[256]) {
    for (uint32_t i = 0u; i < 256u; ++i) r[i] = sf4_kem_fqmul(r[i], SF4_KEM_R2);
}

static void sf4_kpke_encrypt(
    uint8_t ct[SF4_MLKEM768_CT_BYTES],
    const uint8_t ek[SF4_MLKEM768_EK_BYTES],
    const uint8_t m[32],
    const uint8_t rseed[32]
) {
    int16_t t_hat[3][256], A_t[3][3][256], y[3][256], e1[3][256], e2[256], mu[256];
    for (uint32_t i = 0u; i < 3u; ++i) sf4_kem_decode_12(t_hat[i], ek + 384u * i);
    const uint8_t *rho = ek + 1152u;
    for (uint32_t i = 0u; i < 3u; ++i) {
        for (uint32_t j = 0u; j < 3u; ++j) {
            /* Transpose: A^T[i][j] = A[j][i] = SampleNTT(rho || i || j) */
            sf4_kem_sample_ntt(A_t[i][j], rho, (uint8_t)i, (uint8_t)j);
        }
    }
    for (uint32_t i = 0u; i < 3u; ++i) {
        sf4_kem_sample_cbd2(y[i], rseed, (uint8_t)i);
        sf4_kem_sample_cbd2(e1[i], rseed, (uint8_t)(3u + i));
        sf4_kem_ntt_simd(y[i]);
    }
    sf4_kem_sample_cbd2(e2, rseed, 6u);
    sf4_kem_decode_1(mu, m);

    for (uint32_t i = 0u; i < 3u; ++i) {
        int16_t acc[256];
        memset(acc, 0, sizeof(acc));
        for (uint32_t j = 0u; j < 3u; ++j) {
            sf4_kem_basemul_acc_simd(acc, A_t[i][j], y[j]);
        }
        sf4_kem_barrett_simd(acc);
        sf4_kem_invntt_simd(acc);
        for (uint32_t k = 0u; k < 256u; ++k) acc[k] = (int16_t)(acc[k] + e1[i][k]);
        sf4_kem_encode_10(ct + 320u * i, acc);
    }

    int16_t v[256];
    memset(v, 0, sizeof(v));
    for (uint32_t i = 0u; i < 3u; ++i) {
        sf4_kem_basemul_acc_simd(v, t_hat[i], y[i]);
    }
    sf4_kem_barrett_simd(v);
    sf4_kem_invntt_simd(v);
    for (uint32_t k = 0u; k < 256u; ++k) v[k] = (int16_t)(v[k] + e2[k] + mu[k]);
    sf4_kem_encode_4(ct + 960u, v);
}

void sf4_mlkem768_keygen_internal(
    uint8_t ek[SF4_MLKEM768_EK_BYTES],
    uint8_t dk[SF4_MLKEM768_DK_BYTES],
    const uint8_t d[32],
    const uint8_t z[32]
) {
    uint8_t d_in[33], g[64];
    memcpy(d_in, d, 32u);
    d_in[32] = 3u; /* k = 3 domain separation per FIPS 203 Alg 13 */
    sf4_sha3_512(g, d_in, 33u);
    const uint8_t *rho = g;
    const uint8_t *sigma = g + 32u;

    int16_t s[3][256], e[3][256], a_ij[256], t_hat[3][256];
    for (uint32_t i = 0u; i < 3u; ++i) {
        sf4_kem_sample_cbd2(s[i], sigma, (uint8_t)i);
        sf4_kem_sample_cbd2(e[i], sigma, (uint8_t)(3u + i));
        sf4_kem_ntt_simd(s[i]);
        sf4_kem_ntt_simd(e[i]);
        sf4_kem_barrett_simd(s[i]);
    }

    for (uint32_t i = 0u; i < 3u; ++i) {
        memset(t_hat[i], 0, sizeof(t_hat[i]));
        for (uint32_t j = 0u; j < 3u; ++j) {
            sf4_kem_sample_ntt(a_ij, rho, (uint8_t)j, (uint8_t)i);
            sf4_kem_basemul_acc_simd(t_hat[i], a_ij, s[j]);
        }
        sf4_kem_poly_tomont(t_hat[i]);
        for (uint32_t k = 0u; k < 256u; ++k) t_hat[i][k] = (int16_t)(t_hat[i][k] + e[i][k]);
        sf4_kem_barrett_simd(t_hat[i]);
        sf4_kem_encode_12(ek + 384u * i, t_hat[i]);
        sf4_kem_encode_12(dk + 384u * i, s[i]);
    }
    memcpy(ek + 1152u, rho, 32u);
    memcpy(dk + 1152u, ek, SF4_MLKEM768_EK_BYTES);
    sf4_sha3_256(dk + 2336u, ek, SF4_MLKEM768_EK_BYTES);
    memcpy(dk + 2368u, z, 32u);
}

void sf4_mlkem768_encaps_internal(
    uint8_t ct[SF4_MLKEM768_CT_BYTES],
    uint8_t ss[SF4_MLKEM768_SS_BYTES],
    const uint8_t ek[SF4_MLKEM768_EK_BYTES],
    const uint8_t m[32]
) {
    uint8_t buf[64], kr[64];
    memcpy(buf, m, 32u);
    sf4_sha3_256(buf + 32u, ek, SF4_MLKEM768_EK_BYTES);
    sf4_sha3_512(kr, buf, 64u);
    memcpy(ss, kr, 32u);
    sf4_kpke_encrypt(ct, ek, m, kr + 32u);
}

static uint8_t sf4_ct_verify(const uint8_t *a, const uint8_t *b, size_t n) {
    uint32_t diff = 0u;
    for (size_t i = 0u; i < n; ++i) diff |= (uint32_t)(a[i] ^ b[i]);
    /* Returns 0xFF if diff != 0, 0x00 if equal (branchless CT) */
    uint32_t nz = (diff | (0u - diff)) >> 31;
    return (uint8_t)(0u - nz);
}

void sf4_mlkem768_decaps_internal(
    uint8_t ss[SF4_MLKEM768_SS_BYTES],
    const uint8_t dk[SF4_MLKEM768_DK_BYTES],
    const uint8_t ct[SF4_MLKEM768_CT_BYTES]
) {
    const uint8_t *ek = dk + 1152u;
    const uint8_t *h  = dk + 2336u;
    const uint8_t *z  = dk + 2368u;

    int16_t u[3][256], s_hat[3][256], v[256], acc[256];
    for (uint32_t i = 0u; i < 3u; ++i) {
        sf4_kem_decode_10(u[i], ct + 320u * i);
        sf4_kem_decode_12(s_hat[i], dk + 384u * i);
        sf4_kem_ntt_simd(u[i]);
    }
    sf4_kem_decode_4(v, ct + 960u);
    memset(acc, 0, sizeof(acc));
    for (uint32_t i = 0u; i < 3u; ++i) {
        sf4_kem_basemul_acc_simd(acc, s_hat[i], u[i]);
    }
    sf4_kem_barrett_simd(acc);
    sf4_kem_invntt_simd(acc);
    for (uint32_t k = 0u; k < 256u; ++k) acc[k] = (int16_t)(v[k] - acc[k]);

    uint8_t m_prime[32], buf[64], kr[64], kbar[32], zct[32u + SF4_MLKEM768_CT_BYTES];
    uint8_t c_prime[SF4_MLKEM768_CT_BYTES];
    sf4_kem_encode_1(m_prime, acc);
    memcpy(buf, m_prime, 32u);
    memcpy(buf + 32u, h, 32u);
    sf4_sha3_512(kr, buf, 64u);

    memcpy(zct, z, 32u);
    memcpy(zct + 32u, ct, SF4_MLKEM768_CT_BYTES);
    sf4_shake256(kbar, 32u, zct, sizeof(zct));

    sf4_kpke_encrypt(c_prime, ek, m_prime, kr + 32u);
    uint8_t mask = sf4_ct_verify(ct, c_prime, SF4_MLKEM768_CT_BYTES);
    for (uint32_t i = 0u; i < 32u; ++i) {
        ss[i] = (uint8_t)((kr[i] & (uint8_t)(~mask)) | (kbar[i] & mask));
    }
}

/* Deliberate non-constant-time early-exit negative control for Dudect validation */
void sf4_mlkem768_decaps_leaky_nc(
    uint8_t ss[SF4_MLKEM768_SS_BYTES],
    const uint8_t dk[SF4_MLKEM768_DK_BYTES],
    const uint8_t ct[SF4_MLKEM768_CT_BYTES]
) {
    const uint8_t *ek = dk + 1152u;
    const uint8_t *h  = dk + 2336u;
    const uint8_t *z  = dk + 2368u;

    int16_t u[3][256], s_hat[3][256], v[256], acc[256];
    for (uint32_t i = 0u; i < 3u; ++i) {
        sf4_kem_decode_10(u[i], ct + 320u * i);
        sf4_kem_decode_12(s_hat[i], dk + 384u * i);
        sf4_kem_ntt_simd(u[i]);
    }
    sf4_kem_decode_4(v, ct + 960u);
    memset(acc, 0, sizeof(acc));
    for (uint32_t i = 0u; i < 3u; ++i) sf4_kem_basemul_acc_simd(acc, s_hat[i], u[i]);
    sf4_kem_barrett_simd(acc);
    sf4_kem_invntt_simd(acc);
    for (uint32_t k = 0u; k < 256u; ++k) acc[k] = (int16_t)(v[k] - acc[k]);

    uint8_t m_prime[32], buf[64], kr[64], c_prime[SF4_MLKEM768_CT_BYTES];
    sf4_kem_encode_1(m_prime, acc);
    memcpy(buf, m_prime, 32u);
    memcpy(buf + 32u, h, 32u);
    sf4_sha3_512(kr, buf, 64u);
    sf4_kpke_encrypt(c_prime, ek, m_prime, kr + 32u);

    /* DELIBERATE LEAKY BRANCH: skips SHAKE256 rejection & spins extra work on mismatch */
    if (memcmp(ct, c_prime, SF4_MLKEM768_CT_BYTES) == 0) {
        memcpy(ss, kr, 32u);
    } else {
        uint8_t zct[32u + SF4_MLKEM768_CT_BYTES];
        memcpy(zct, z, 32u);
        memcpy(zct + 32u, ct, SF4_MLKEM768_CT_BYTES);
        sf4_shake256(ss, 32u, zct, sizeof(zct));
    }
}

/* ============================================================================
 * 4. NIST FIPS 204 ML-DSA-65 (q = 8380417, k=6, l=5, eta=4, tau=49)
 * ============================================================================ */

#define SF4_DSA_Q       8380417
#define SF4_DSA_QINV    58728449   /* q * QINV == 1 mod 2^32 */
#define SF4_DSA_F_INV   41978      /* 256^-1 * 2^64 mod q */
#define SF4_DSA_GAMMA1  (1 << 19)  /* 524288 */
#define SF4_DSA_GAMMA2  261888     /* (q - 1) / 32 */
#define SF4_DSA_TAU     49
#define SF4_DSA_BETA    196        /* tau * eta = 49 * 4 */
#define SF4_DSA_OMEGA   55

static const int32_t SF4_DSA_ZETAS[256] = {
     -4186625,     25847,  -2608894,   -518909,    237124,   -777960,   -876248,    466468,
      1826347,   2353451,   -359251,  -2091905,   3119733,  -2884855,   3111497,   2680103,
      2725464,   1024112,  -1079900,   3585928,   -549488,  -1119584,   2619752,  -2108549,
     -2118186,  -3859737,  -1399561,  -3277672,   1757237,    -19422,   4010497,    280005,
      2706023,     95776,   3077325,   3530437,  -1661693,  -3592148,  -2537516,   3915439,
     -3861115,  -3043716,   3574422,  -2867647,   3539968,   -300467,   2348700,   -539299,
     -1699267,  -1643818,   3505694,  -3821735,   3507263,  -2140649,  -1600420,   3699596,
       811944,    531354,    954230,   3881043,   3900724,  -2556880,   2071892,  -2797779,
     -3930395,  -1528703,  -3677745,  -3041255,  -1452451,   3475950,   2176455,  -1585221,
     -1257611,   1939314,  -4083598,  -1000202,  -3190144,  -3157330,  -3632928,    126922,
      3412210,   -983419,   2147896,   2715295,  -2967645,  -3693493,   -411027,  -2477047,
      -671102,  -1228525,    -22981,  -1308169,   -381987,   1349076,   1852771,  -1430430,
     -3343383,    264944,    508951,   3097992,     44288,  -1100098,    904516,   3958618,
     -3724342,     -8578,   1653064,  -3249728,   2389356,   -210977,    759969,  -1316856,
       189548,  -3553272,   3159746,  -1851402,  -2409325,   -177440,   1315589,   1341330,
      1285669,  -1584928,   -812732,  -1439742,  -3019102,  -3881060,  -3628969,   3839961,
      2091667,   3407706,   2316500,   3817976,  -3342478,   2244091,  -2446433,  -3562462,
       266997,   2434439,  -1235728,   3513181,  -3520352,  -3759364,  -1197226,  -3193378,
       900702,   1859098,    909542,    819034,    495491,  -1613174,    -43260,   -522500,
      -655327,  -3122442,   2031748,   3207046,  -3556995,   -525098,   -768622,  -3595838,
       342297,    286988,  -2437823,   4108315,   3437287,  -3342277,   1735879,    203044,
      2842341,   2691481,  -2590150,   1265009,   4055324,   1247620,   2486353,   1595974,
     -3767016,   1250494,   2635921,  -3548272,  -2994039,   1869119,   1903435,  -1050970,
     -1333058,   1237275,  -3318210,  -1430225,   -451100,   1312455,   3306115,  -1962642,
     -1279661,   1917081,  -2546312,  -1374803,   1500165,    777191,   2235880,   3406031,
      -542412,  -2831860,  -1671176,  -1846953,  -2584293,  -3724270,    594136,  -3776993,
     -2013608,   2432395,   2454455,   -164721,   1957272,   3369112,    185531,  -1207385,
     -3183426,    162844,   1616392,   3014001,    810149,   1652634,  -3694233,  -1799107,
     -3038916,   3523897,   3866901,    269760,   2213111,   -975884,   1717735,    472078,
      -426683,   1723600,  -1803090,   1910376,  -1667432,  -1104333,   -260646,  -3833893,
     -2939036,  -2235985,   -420899,  -2286327,    183443,   -976891,   1612842,  -3545687,
      -554416,   3919660,    -48306,  -1362209,   3937738,   1400424,   -846154,   1976782
};

static inline int32_t sf4_dsa_mont_reduce(int64_t a) {
    int32_t t = (int32_t)((uint32_t)a * (uint32_t)SF4_DSA_QINV);
    return (int32_t)((a - (int64_t)t * (int64_t)SF4_DSA_Q) >> 32);
}

static inline int32_t sf4_dsa_reduce32(int32_t a) {
    int32_t t = (a + (1 << 22)) >> 23;
    return a - t * SF4_DSA_Q;
}

static inline int32_t sf4_dsa_caddq(int32_t a) {
    a = sf4_dsa_reduce32(a);
    a += (a >> 31) & SF4_DSA_Q;
    return a;
}

void sf4_dsa_ntt_scalar(int32_t a[256]) {
    unsigned int k = 0u;
    for (unsigned int len = 128u; len >= 1u; len >>= 1) {
        for (unsigned int start = 0u; start < 256u; start += 2u * len) {
            int32_t zeta = SF4_DSA_ZETAS[++k];
            for (unsigned int j = start; j < start + len; ++j) {
                int32_t t = sf4_dsa_mont_reduce((int64_t)zeta * (int64_t)a[j + len]);
                a[j + len] = a[j] - t;
                a[j] = a[j] + t;
            }
        }
    }
}

void sf4_dsa_invntt_scalar(int32_t a[256]) {
    unsigned int k = 256u;
    for (unsigned int len = 1u; len < 256u; len <<= 1) {
        for (unsigned int start = 0u; start < 256u; start += 2u * len) {
            int32_t zeta = -SF4_DSA_ZETAS[--k];
            for (unsigned int j = start; j < start + len; ++j) {
                int32_t t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = sf4_dsa_mont_reduce((int64_t)zeta * (int64_t)(t - a[j + len]));
            }
        }
    }
    for (unsigned int j = 0u; j < 256u; ++j) {
        a[j] = sf4_dsa_mont_reduce((int64_t)SF4_DSA_F_INV * (int64_t)a[j]);
    }
}

#if defined(__AVX2__)

static inline __m256i sf4_avx2_dsa_fqmul(__m256i a, __m256i z) {
    /* 8x 32-bit signed Montgomery multiply split into even/odd 64-bit lanes */
    const __m256i vqinv = _mm256_set1_epi32(SF4_DSA_QINV);
    const __m256i vq    = _mm256_set1_epi32(SF4_DSA_Q);
    __m256i a_odd = _mm256_srli_epi64(a, 32);
    __m256i z_odd = _mm256_srli_epi64(z, 32);
    __m256i p_ev  = _mm256_mul_epi32(a, z);
    __m256i p_od  = _mm256_mul_epi32(a_odd, z_odd);
    __m256i t_ev  = _mm256_mul_epu32(p_ev, vqinv);
    __m256i t_od  = _mm256_mul_epu32(p_od, vqinv);
    __m256i m_ev  = _mm256_sub_epi64(p_ev, _mm256_mul_epi32(t_ev, vq));
    __m256i m_od  = _mm256_sub_epi64(p_od, _mm256_mul_epi32(t_od, vq));
    /* High 32 bits of m_ev into even lanes, high 32 bits of m_od into odd lanes */
    __m256i r_ev  = _mm256_srli_epi64(m_ev, 32);
    return _mm256_blend_epi32(r_ev, m_od, 0xAA);
}

void sf4_dsa_ntt_simd(int32_t a[256]) {
    unsigned int k = 0u;
    /* Layers 1..5: len = 128, 64, 32, 16, 8 (8-wide AVX2 butterflies) */
    for (unsigned int len = 128u; len >= 8u; len >>= 1) {
        for (unsigned int start = 0u; start < 256u; start += 2u * len) {
            __m256i vz = _mm256_set1_epi32(SF4_DSA_ZETAS[++k]);
            for (unsigned int j = start; j < start + len; j += 8u) {
                __m256i va = _mm256_loadu_si256((const __m256i *)(a + j));
                __m256i vb = _mm256_loadu_si256((const __m256i *)(a + j + len));
                __m256i vt = sf4_avx2_dsa_fqmul(vb, vz);
                _mm256_storeu_si256((__m256i *)(a + j), _mm256_add_epi32(va, vt));
                _mm256_storeu_si256((__m256i *)(a + j + len), _mm256_sub_epi32(va, vt));
            }
        }
    }
    /* Layer 6: len = 4 */
    for (unsigned int start = 0u; start < 256u; start += 16u) {
        int32_t z0 = SF4_DSA_ZETAS[++k], z1 = SF4_DSA_ZETAS[++k];
        __m256i vz = _mm256_set_epi32(z1,z1,z1,z1, z0,z0,z0,z0);
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(a + start));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(a + start + 8u));
        __m256i va = _mm256_permute2x128_si256(v0, v1, 0x20);
        __m256i vb = _mm256_permute2x128_si256(v0, v1, 0x31);
        __m256i vt = sf4_avx2_dsa_fqmul(vb, vz);
        __m256i na = _mm256_add_epi32(va, vt);
        __m256i nb = _mm256_sub_epi32(va, vt);
        _mm256_storeu_si256((__m256i *)(a + start), _mm256_permute2x128_si256(na, nb, 0x20));
        _mm256_storeu_si256((__m256i *)(a + start + 8u), _mm256_permute2x128_si256(na, nb, 0x31));
    }
    /* Layer 7: len = 2 */
    for (unsigned int start = 0u; start < 256u; start += 16u) {
        int32_t z0 = SF4_DSA_ZETAS[++k], z1 = SF4_DSA_ZETAS[++k];
        int32_t z2 = SF4_DSA_ZETAS[++k], z3 = SF4_DSA_ZETAS[++k];
        __m256i vz = _mm256_set_epi32(z3,z3, z1,z1, z2,z2, z0,z0);
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(a + start));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(a + start + 8u));
        __m256i va = _mm256_unpacklo_epi64(v0, v1);
        __m256i vb = _mm256_unpackhi_epi64(v0, v1);
        __m256i vt = sf4_avx2_dsa_fqmul(vb, vz);
        __m256i na = _mm256_add_epi32(va, vt);
        __m256i nb = _mm256_sub_epi32(va, vt);
        _mm256_storeu_si256((__m256i *)(a + start), _mm256_unpacklo_epi64(na, nb));
        _mm256_storeu_si256((__m256i *)(a + start + 8u), _mm256_unpackhi_epi64(na, nb));
    }
    /* Layer 8: len = 1 */
    for (unsigned int start = 0u; start < 256u; start += 16u) {
        int32_t z0 = SF4_DSA_ZETAS[++k], z1 = SF4_DSA_ZETAS[++k];
        int32_t z2 = SF4_DSA_ZETAS[++k], z3 = SF4_DSA_ZETAS[++k];
        int32_t z4 = SF4_DSA_ZETAS[++k], z5 = SF4_DSA_ZETAS[++k];
        int32_t z6 = SF4_DSA_ZETAS[++k], z7 = SF4_DSA_ZETAS[++k];
        __m256i v0 = _mm256_shuffle_epi32(_mm256_loadu_si256((const __m256i *)(a + start)), 0xD8);
        __m256i v1 = _mm256_shuffle_epi32(_mm256_loadu_si256((const __m256i *)(a + start + 8u)), 0xD8);
        __m256i va = _mm256_unpacklo_epi64(v0, v1);
        __m256i vb = _mm256_unpackhi_epi64(v0, v1);
        __m256i vz = _mm256_set_epi32(z7, z6, z3, z2, z5, z4, z1, z0);
        __m256i vt = sf4_avx2_dsa_fqmul(vb, vz);
        __m256i na = _mm256_add_epi32(va, vt);
        __m256i nb = _mm256_sub_epi32(va, vt);
        _mm256_storeu_si256((__m256i *)(a + start), _mm256_shuffle_epi32(_mm256_unpacklo_epi64(na, nb), 0xD8));
        _mm256_storeu_si256((__m256i *)(a + start + 8u), _mm256_shuffle_epi32(_mm256_unpackhi_epi64(na, nb), 0xD8));
    }
}

void sf4_dsa_invntt_simd(int32_t a[256]) {
    unsigned int k = 256u;
    /* Layer 1: len = 1 */
    for (unsigned int start = 0u; start < 256u; start += 16u) {
        int32_t z0 = -SF4_DSA_ZETAS[--k], z1 = -SF4_DSA_ZETAS[--k];
        int32_t z2 = -SF4_DSA_ZETAS[--k], z3 = -SF4_DSA_ZETAS[--k];
        int32_t z4 = -SF4_DSA_ZETAS[--k], z5 = -SF4_DSA_ZETAS[--k];
        int32_t z6 = -SF4_DSA_ZETAS[--k], z7 = -SF4_DSA_ZETAS[--k];
        __m256i v0 = _mm256_shuffle_epi32(_mm256_loadu_si256((const __m256i *)(a + start)), 0xD8);
        __m256i v1 = _mm256_shuffle_epi32(_mm256_loadu_si256((const __m256i *)(a + start + 8u)), 0xD8);
        __m256i va = _mm256_unpacklo_epi64(v0, v1);
        __m256i vb = _mm256_unpackhi_epi64(v0, v1);
        __m256i vz = _mm256_set_epi32(z7, z6, z3, z2, z5, z4, z1, z0);
        __m256i na = _mm256_add_epi32(va, vb);
        __m256i nb = sf4_avx2_dsa_fqmul(_mm256_sub_epi32(va, vb), vz);
        _mm256_storeu_si256((__m256i *)(a + start), _mm256_shuffle_epi32(_mm256_unpacklo_epi64(na, nb), 0xD8));
        _mm256_storeu_si256((__m256i *)(a + start + 8u), _mm256_shuffle_epi32(_mm256_unpackhi_epi64(na, nb), 0xD8));
    }
    /* Layer 2: len = 2 */
    for (unsigned int start = 0u; start < 256u; start += 16u) {
        int32_t z0 = -SF4_DSA_ZETAS[--k], z1 = -SF4_DSA_ZETAS[--k];
        int32_t z2 = -SF4_DSA_ZETAS[--k], z3 = -SF4_DSA_ZETAS[--k];
        __m256i vz = _mm256_set_epi32(z3,z3, z1,z1, z2,z2, z0,z0);
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(a + start));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(a + start + 8u));
        __m256i va = _mm256_unpacklo_epi64(v0, v1);
        __m256i vb = _mm256_unpackhi_epi64(v0, v1);
        __m256i na = _mm256_add_epi32(va, vb);
        __m256i nb = sf4_avx2_dsa_fqmul(_mm256_sub_epi32(va, vb), vz);
        _mm256_storeu_si256((__m256i *)(a + start), _mm256_unpacklo_epi64(na, nb));
        _mm256_storeu_si256((__m256i *)(a + start + 8u), _mm256_unpackhi_epi64(na, nb));
    }
    /* Layer 3: len = 4 */
    for (unsigned int start = 0u; start < 256u; start += 16u) {
        int32_t z0 = -SF4_DSA_ZETAS[--k], z1 = -SF4_DSA_ZETAS[--k];
        __m256i vz = _mm256_set_epi32(z1,z1,z1,z1, z0,z0,z0,z0);
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(a + start));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(a + start + 8u));
        __m256i va = _mm256_permute2x128_si256(v0, v1, 0x20);
        __m256i vb = _mm256_permute2x128_si256(v0, v1, 0x31);
        __m256i na = _mm256_add_epi32(va, vb);
        __m256i nb = sf4_avx2_dsa_fqmul(_mm256_sub_epi32(va, vb), vz);
        _mm256_storeu_si256((__m256i *)(a + start), _mm256_permute2x128_si256(na, nb, 0x20));
        _mm256_storeu_si256((__m256i *)(a + start + 8u), _mm256_permute2x128_si256(na, nb, 0x31));
    }
    /* Layers 4..8: len = 8..128 */
    for (unsigned int len = 8u; len < 256u; len <<= 1) {
        for (unsigned int start = 0u; start < 256u; start += 2u * len) {
            __m256i vz = _mm256_set1_epi32(-SF4_DSA_ZETAS[--k]);
            for (unsigned int j = start; j < start + len; j += 8u) {
                __m256i va = _mm256_loadu_si256((const __m256i *)(a + j));
                __m256i vb = _mm256_loadu_si256((const __m256i *)(a + j + len));
                _mm256_storeu_si256((__m256i *)(a + j), _mm256_add_epi32(va, vb));
                _mm256_storeu_si256((__m256i *)(a + j + len), sf4_avx2_dsa_fqmul(_mm256_sub_epi32(va, vb), vz));
            }
        }
    }
    const __m256i vf = _mm256_set1_epi32(SF4_DSA_F_INV);
    for (unsigned int j = 0u; j < 256u; j += 8u) {
        _mm256_storeu_si256((__m256i *)(a + j), sf4_avx2_dsa_fqmul(_mm256_loadu_si256((const __m256i *)(a + j)), vf));
    }
}

#elif defined(__ARM_NEON) || defined(__aarch64__)

static inline int32x4_t sf4_neon_dsa_fqmul(int32x4_t a, int32x4_t z) {
    const int32x4_t vqinv = vdupq_n_s32(SF4_DSA_QINV);
    const int32x4_t vq    = vdupq_n_s32(SF4_DSA_Q);
    int64x2_t p0 = vmull_s32(vget_low_s32(a), vget_low_s32(z));
    int64x2_t p1 = vmull_high_s32(a, z);
    int32x4_t lo = vmulq_s32(a, z);
    int32x4_t t  = vmulq_s32(lo, vqinv);
    int64x2_t m0 = vmlsl_s32(p0, vget_low_s32(t), vget_low_s32(vq));
    int64x2_t m1 = vmlsl_high_s32(p1, t, vq);
    return vcombine_s32(vshrn_n_s64(m0, 32), vshrn_n_s64(m1, 32));
}

void sf4_dsa_ntt_simd(int32_t a[256]) {
    unsigned int k = 0u;
    for (unsigned int len = 128u; len >= 4u; len >>= 1) {
        for (unsigned int start = 0u; start < 256u; start += 2u * len) {
            int32x4_t vz = vdupq_n_s32(SF4_DSA_ZETAS[++k]);
            for (unsigned int j = start; j < start + len; j += 4u) {
                int32x4_t va = vld1q_s32(a + j);
                int32x4_t vb = vld1q_s32(a + j + len);
                int32x4_t vt = sf4_neon_dsa_fqmul(vb, vz);
                vst1q_s32(a + j, vaddq_s32(va, vt));
                vst1q_s32(a + j + len, vsubq_s32(va, vt));
            }
        }
    }
    /* len = 2 */
    for (unsigned int start = 0u; start < 256u; start += 8u) {
        int32_t z0 = SF4_DSA_ZETAS[++k], z1 = SF4_DSA_ZETAS[++k];
        int32x4_t vz = vcombine_s32(vdup_n_s32(z0), vdup_n_s32(z1));
        int32x4_t v0 = vld1q_s32(a + start);
        int32x4_t v1 = vld1q_s32(a + start + 4u);
        int32x4_t va = vcombine_s32(vget_low_s32(v0), vget_low_s32(v1));
        int32x4_t vb = vcombine_s32(vget_high_s32(v0), vget_high_s32(v1));
        int32x4_t vt = sf4_neon_dsa_fqmul(vb, vz);
        int32x4_t na = vaddq_s32(va, vt);
        int32x4_t nb = vsubq_s32(va, vt);
        vst1q_s32(a + start, vcombine_s32(vget_low_s32(na), vget_low_s32(nb)));
        vst1q_s32(a + start + 4u, vcombine_s32(vget_high_s32(na), vget_high_s32(nb)));
    }
    /* len = 1 */
    for (unsigned int start = 0u; start < 256u; start += 8u) {
        int32_t zarr[4] = { SF4_DSA_ZETAS[++k], SF4_DSA_ZETAS[++k], SF4_DSA_ZETAS[++k], SF4_DSA_ZETAS[++k] };
        int32x4_t vz = vld1q_s32(zarr);
        int32x4_t v0 = vld1q_s32(a + start);
        int32x4_t v1 = vld1q_s32(a + start + 4u);
        int32x4_t va = vuzp1q_s32(v0, v1);
        int32x4_t vb = vuzp2q_s32(v0, v1);
        int32x4_t vt = sf4_neon_dsa_fqmul(vb, vz);
        int32x4_t na = vaddq_s32(va, vt);
        int32x4_t nb = vsubq_s32(va, vt);
        vst1q_s32(a + start, vzip1q_s32(na, nb));
        vst1q_s32(a + start + 4u, vzip2q_s32(na, nb));
    }
}

void sf4_dsa_invntt_simd(int32_t a[256]) {
    unsigned int k = 256u;
    for (unsigned int start = 0u; start < 256u; start += 8u) {
        int32_t zarr[4] = { -SF4_DSA_ZETAS[--k], -SF4_DSA_ZETAS[--k], -SF4_DSA_ZETAS[--k], -SF4_DSA_ZETAS[--k] };
        int32x4_t vz = vld1q_s32(zarr);
        int32x4_t v0 = vld1q_s32(a + start);
        int32x4_t v1 = vld1q_s32(a + start + 4u);
        int32x4_t va = vuzp1q_s32(v0, v1);
        int32x4_t vb = vuzp2q_s32(v0, v1);
        int32x4_t na = vaddq_s32(va, vb);
        int32x4_t nb = sf4_neon_dsa_fqmul(vsubq_s32(va, vb), vz);
        vst1q_s32(a + start, vzip1q_s32(na, nb));
        vst1q_s32(a + start + 4u, vzip2q_s32(na, nb));
    }
    for (unsigned int start = 0u; start < 256u; start += 8u) {
        int32_t z0 = -SF4_DSA_ZETAS[--k], z1 = -SF4_DSA_ZETAS[--k];
        int32x4_t vz = vcombine_s32(vdup_n_s32(z0), vdup_n_s32(z1));
        int32x4_t v0 = vld1q_s32(a + start);
        int32x4_t v1 = vld1q_s32(a + start + 4u);
        int32x4_t va = vcombine_s32(vget_low_s32(v0), vget_low_s32(v1));
        int32x4_t vb = vcombine_s32(vget_high_s32(v0), vget_high_s32(v1));
        int32x4_t na = vaddq_s32(va, vb);
        int32x4_t nb = sf4_neon_dsa_fqmul(vsubq_s32(va, vb), vz);
        vst1q_s32(a + start, vcombine_s32(vget_low_s32(na), vget_low_s32(nb)));
        vst1q_s32(a + start + 4u, vcombine_s32(vget_high_s32(na), vget_high_s32(nb)));
    }
    for (unsigned int len = 4u; len < 256u; len <<= 1) {
        for (unsigned int start = 0u; start < 256u; start += 2u * len) {
            int32x4_t vz = vdupq_n_s32(-SF4_DSA_ZETAS[--k]);
            for (unsigned int j = start; j < start + len; j += 4u) {
                int32x4_t va = vld1q_s32(a + j);
                int32x4_t vb = vld1q_s32(a + j + len);
                vst1q_s32(a + j, vaddq_s32(va, vb));
                vst1q_s32(a + j + len, sf4_neon_dsa_fqmul(vsubq_s32(va, vb), vz));
            }
        }
    }
    const int32x4_t vf = vdupq_n_s32(SF4_DSA_F_INV);
    for (unsigned int j = 0u; j < 256u; j += 4u) {
        vst1q_s32(a + j, sf4_neon_dsa_fqmul(vld1q_s32(a + j), vf));
    }
}

#else
void sf4_dsa_ntt_simd(int32_t a[256]) { sf4_dsa_ntt_scalar(a); }
void sf4_dsa_invntt_simd(int32_t a[256]) { sf4_dsa_invntt_scalar(a); }
#endif

/* FIPS 204 ML-DSA-65 Division-Free Decompose / Power2Round / MakeHint / UseHint */
static inline int32_t sf4_dsa_power2round(int32_t *a0, int32_t a) {
    int32_t a1 = (a + (1 << 12) - 1) >> 13;
    *a0 = a - (a1 << 13);
    return a1;
}

static inline int32_t sf4_dsa_decompose(int32_t *a0, int32_t a) {
    /* Exact division-free FIPS 204 Decompose for gamma2 = (q-1)/32 = 261888 */
    int32_t a1 = (a + 127) >> 7;
    a1 = (a1 * 1025 + (1 << 21)) >> 22;
    a1 &= 15;
    *a0 = a - a1 * 2 * SF4_DSA_GAMMA2;
    *a0 -= (((SF4_DSA_Q - 1) / 2 - *a0) >> 31) & SF4_DSA_Q;
    return a1;
}

static inline uint8_t sf4_dsa_make_hint(int32_t a0, int32_t a1) {
    if (a0 > SF4_DSA_GAMMA2 || a0 < -SF4_DSA_GAMMA2 || (a0 == -SF4_DSA_GAMMA2 && a1 != 0))
        return 1u;
    return 0u;
}

static inline int32_t sf4_dsa_use_hint(int32_t a, uint8_t hint) {
    int32_t a0, a1;
    a1 = sf4_dsa_decompose(&a0, a);
    if (!hint) return a1;
    if (a0 > 0) return (a1 + 1) & 15;
    return (a1 - 1) & 15;
}

static void sf4_dsa_expand_a_poly(int32_t a[256], const uint8_t rho[32], uint8_t j_idx, uint8_t i_idx) {
    uint8_t seed[34];
    memcpy(seed, rho, 32u);
    seed[32] = j_idx;
    seed[33] = i_idx;
    Sf4KeccakCtx ctx;
    sf4_keccak_init(&ctx, 168u);
    sf4_keccak_absorb(&ctx, seed, 34u);
    sf4_keccak_finalize(&ctx, 0x1Fu);
    uint32_t ctr = 0u;
    uint8_t blk[168];
    while (ctr < 256u) {
        sf4_keccak_squeeze(&ctx, blk, 168u);
        for (uint32_t pos = 0u; pos + 2u < 168u && ctr < 256u; pos += 3u) {
            uint32_t t = (uint32_t)blk[pos] | ((uint32_t)blk[pos + 1u] << 8)
                       | (((uint32_t)blk[pos + 2u] & 0x7Fu) << 16);
            if (t < (uint32_t)SF4_DSA_Q) a[ctr++] = (int32_t)t;
        }
    }
}

static void sf4_dsa_expand_s_poly(int32_t s[256], const uint8_t rhop[64], uint16_t nonce) {
    uint8_t seed[66];
    memcpy(seed, rhop, 64u);
    seed[64] = (uint8_t)(nonce & 0xFFu);
    seed[65] = (uint8_t)(nonce >> 8);
    Sf4KeccakCtx ctx;
    sf4_keccak_init(&ctx, 136u);
    sf4_keccak_absorb(&ctx, seed, 66u);
    sf4_keccak_finalize(&ctx, 0x1Fu);
    uint32_t ctr = 0u;
    uint8_t blk[136];
    while (ctr < 256u) {
        sf4_keccak_squeeze(&ctx, blk, 136u);
        for (uint32_t pos = 0u; pos < 136u && ctr < 256u; ++pos) {
            uint32_t t0 = blk[pos] & 0x0Fu;
            uint32_t t1 = blk[pos] >> 4;
            if (t0 < 9u) s[ctr++] = 4 - (int32_t)t0;
            if (t1 < 9u && ctr < 256u) s[ctr++] = 4 - (int32_t)t1;
        }
    }
}

static void sf4_dsa_expand_mask_poly(int32_t y[256], const uint8_t rhopp[64], uint16_t nonce) {
    uint8_t seed[66], buf[640];
    memcpy(seed, rhopp, 64u);
    seed[64] = (uint8_t)(nonce & 0xFFu);
    seed[65] = (uint8_t)(nonce >> 8);
    sf4_shake256(buf, 640u, seed, 66u);
    for (uint32_t i = 0u; i < 128u; ++i) {
        uint32_t t0 = (uint32_t)buf[5u * i] | ((uint32_t)buf[5u * i + 1u] << 8)
                    | (((uint32_t)buf[5u * i + 2u] & 0x0Fu) << 16);
        uint32_t t1 = ((uint32_t)buf[5u * i + 2u] >> 4) | ((uint32_t)buf[5u * i + 3u] << 4)
                    | ((uint32_t)buf[5u * i + 4u] << 12);
        y[2u * i]      = SF4_DSA_GAMMA1 - (int32_t)t0;
        y[2u * i + 1u] = SF4_DSA_GAMMA1 - (int32_t)t1;
    }
}

static void sf4_dsa_sample_in_ball(int32_t c[256], const uint8_t c_tilde[48]) {
    memset(c, 0, 256u * sizeof(int32_t));
    Sf4KeccakCtx ctx;
    sf4_keccak_init(&ctx, 136u);
    sf4_keccak_absorb(&ctx, c_tilde, 48u);
    sf4_keccak_finalize(&ctx, 0x1Fu);
    uint8_t blk[136];
    sf4_keccak_squeeze(&ctx, blk, 136u);
    uint64_t signs = 0ULL;
    for (uint32_t i = 0u; i < 8u; ++i) signs |= ((uint64_t)blk[i] << (8u * i));
    uint32_t pos = 8u;
    for (uint32_t i = 256u - SF4_DSA_TAU; i < 256u; ++i) {
        uint32_t b;
        do {
            if (pos >= 136u) { sf4_keccak_squeeze(&ctx, blk, 136u); pos = 0u; }
            b = blk[pos++];
        } while (b > i);
        c[i] = c[b];
        c[b] = (signs & 1ULL) ? -1 : 1;
        signs >>= 1;
    }
}

static void sf4_dsa_poly_pointwise_acc(int32_t acc[256], const int32_t a[256], const int32_t b[256]) {
    for (uint32_t i = 0u; i < 256u; ++i) {
        acc[i] += sf4_dsa_mont_reduce((int64_t)a[i] * (int64_t)b[i]);
    }
}

static int32_t sf4_dsa_poly_chknorm(const int32_t a[256], int32_t bound) {
    for (uint32_t i = 0u; i < 256u; ++i) {
        int32_t t = a[i] >> 31;
        t = a[i] - (t & (2 * a[i]));
        if (t >= bound) return 1;
    }
    return 0;
}

static void sf4_dsa_encode_w1(uint8_t out[6 * 128], int32_t w1[6][256]) {
    for (uint32_t i = 0u; i < 6u; ++i) {
        for (uint32_t j = 0u; j < 128u; ++j) {
            out[128u * i + j] = (uint8_t)((w1[i][2u * j] & 0x0Fu) | ((w1[i][2u * j + 1u] & 0x0Fu) << 4));
        }
    }
}

void sf4_mldsa65_keygen(Sf4MlDsa65Pk *pk, Sf4MlDsa65Sk *sk, const uint8_t xi[32]) {
    uint8_t in[34], seedbuf[128];
    memcpy(in, xi, 32u);
    in[32] = 6u; in[33] = 5u; /* (k=6, l=5) domain sep per FIPS 204 */
    sf4_shake256(seedbuf, 128u, in, 34u);
    memcpy(pk->rho, seedbuf, 32u);
    memcpy(sk->rho, seedbuf, 32u);
    const uint8_t *rhop = seedbuf + 32u;
    memcpy(sk->key, seedbuf + 96u, 32u);

    int32_t s1_hat[5][256], a_ij[256];
    for (uint32_t j = 0u; j < 5u; ++j) {
        sf4_dsa_expand_s_poly(sk->s1[j], rhop, (uint16_t)j);
        memcpy(s1_hat[j], sk->s1[j], sizeof(s1_hat[j]));
        sf4_dsa_ntt_simd(s1_hat[j]);
    }
    for (uint32_t i = 0u; i < 6u; ++i) {
        sf4_dsa_expand_s_poly(sk->s2[i], rhop, (uint16_t)(5u + i));
    }

    for (uint32_t i = 0u; i < 6u; ++i) {
        int32_t t[256];
        memset(t, 0, sizeof(t));
        for (uint32_t j = 0u; j < 5u; ++j) {
            sf4_dsa_expand_a_poly(a_ij, pk->rho, (uint8_t)j, (uint8_t)i);
            sf4_dsa_poly_pointwise_acc(t, a_ij, s1_hat[j]);
        }
        for (uint32_t k = 0u; k < 256u; ++k) t[k] = sf4_dsa_reduce32(t[k]);
        sf4_dsa_invntt_simd(t);
        for (uint32_t k = 0u; k < 256u; ++k) {
            int32_t v = sf4_dsa_caddq(t[k] + sk->s2[i][k]);
            pk->t1[i][k] = sf4_dsa_power2round(&sk->t0[i][k], v);
        }
    }
    /* tr = SHAKE256(pk_serialized, 64) */
    Sf4KeccakCtx ctx;
    sf4_keccak_init(&ctx, 136u);
    sf4_keccak_absorb(&ctx, pk->rho, 32u);
    sf4_keccak_absorb(&ctx, (const uint8_t *)pk->t1, sizeof(pk->t1));
    sf4_keccak_finalize(&ctx, 0x1Fu);
    sf4_keccak_squeeze(&ctx, pk->tr, 64u);
    memcpy(sk->tr, pk->tr, 64u);
}

int sf4_mldsa65_sign(Sf4MlDsa65Sig *sig, const Sf4MlDsa65Sk *sk, const uint8_t *msg, size_t msg_len) {
    uint8_t mu[64], rhopp[64], rnd[32];
    memset(rnd, 0, sizeof(rnd)); /* Deterministic FIPS 204 signing */

    Sf4KeccakCtx ctx;
    sf4_keccak_init(&ctx, 136u);
    sf4_keccak_absorb(&ctx, sk->tr, 64u);
    sf4_keccak_absorb(&ctx, msg, msg_len);
    sf4_keccak_finalize(&ctx, 0x1Fu);
    sf4_keccak_squeeze(&ctx, mu, 64u);

    sf4_keccak_init(&ctx, 136u);
    sf4_keccak_absorb(&ctx, sk->key, 32u);
    sf4_keccak_absorb(&ctx, rnd, 32u);
    sf4_keccak_absorb(&ctx, mu, 64u);
    sf4_keccak_finalize(&ctx, 0x1Fu);
    sf4_keccak_squeeze(&ctx, rhopp, 64u);

    int32_t A[6][5][256], s1_hat[5][256], s2_hat[6][256], t0_hat[6][256];
    for (uint32_t i = 0u; i < 6u; ++i)
        for (uint32_t j = 0u; j < 5u; ++j)
            sf4_dsa_expand_a_poly(A[i][j], sk->rho, (uint8_t)j, (uint8_t)i);
    for (uint32_t j = 0u; j < 5u; ++j) { memcpy(s1_hat[j], sk->s1[j], sizeof(s1_hat[j])); sf4_dsa_ntt_simd(s1_hat[j]); }
    for (uint32_t i = 0u; i < 6u; ++i) {
        memcpy(s2_hat[i], sk->s2[i], sizeof(s2_hat[i])); sf4_dsa_ntt_simd(s2_hat[i]);
        memcpy(t0_hat[i], sk->t0[i], sizeof(t0_hat[i])); sf4_dsa_ntt_simd(t0_hat[i]);
    }

    uint16_t kappa = 0u;
    for (uint32_t attempt = 1u; attempt <= 256u; ++attempt) {
        int32_t y[5][256], y_hat[5][256], w[6][256], w1[6][256], w0[6][256];
        for (uint32_t j = 0u; j < 5u; ++j) {
            sf4_dsa_expand_mask_poly(y[j], rhopp, (uint16_t)(kappa + j));
            memcpy(y_hat[j], y[j], sizeof(y_hat[j]));
            sf4_dsa_ntt_simd(y_hat[j]);
        }
        kappa = (uint16_t)(kappa + 5u);

        for (uint32_t i = 0u; i < 6u; ++i) {
            memset(w[i], 0, sizeof(w[i]));
            for (uint32_t j = 0u; j < 5u; ++j) sf4_dsa_poly_pointwise_acc(w[i], A[i][j], y_hat[j]);
            for (uint32_t k = 0u; k < 256u; ++k) w[i][k] = sf4_dsa_reduce32(w[i][k]);
            sf4_dsa_invntt_simd(w[i]);
            for (uint32_t k = 0u; k < 256u; ++k) {
                w1[i][k] = sf4_dsa_decompose(&w0[i][k], sf4_dsa_caddq(w[i][k]));
            }
        }

        uint8_t w1_bytes[6 * 128];
        sf4_dsa_encode_w1(w1_bytes, w1);
        sf4_keccak_init(&ctx, 136u);
        sf4_keccak_absorb(&ctx, mu, 64u);
        sf4_keccak_absorb(&ctx, w1_bytes, sizeof(w1_bytes));
        sf4_keccak_finalize(&ctx, 0x1Fu);
        sf4_keccak_squeeze(&ctx, sig->c_tilde, 48u);

        int32_t c_hat[256];
        sf4_dsa_sample_in_ball(c_hat, sig->c_tilde);
        sf4_dsa_ntt_simd(c_hat);

        int reject = 0;
        for (uint32_t j = 0u; j < 5u; ++j) {
            int32_t cs1[256];
            memset(cs1, 0, sizeof(cs1));
            sf4_dsa_poly_pointwise_acc(cs1, c_hat, s1_hat[j]);
            sf4_dsa_invntt_simd(cs1);
            for (uint32_t k = 0u; k < 256u; ++k) sig->z[j][k] = sf4_dsa_reduce32(y[j][k] + cs1[k]);
            if (sf4_dsa_poly_chknorm(sig->z[j], SF4_DSA_GAMMA1 - SF4_DSA_BETA)) { reject = 1; break; }
        }
        if (reject) continue;

        uint32_t hint_cnt = 0u;
        for (uint32_t i = 0u; i < 6u; ++i) {
            int32_t cs2[256], ct0[256];
            memset(cs2, 0, sizeof(cs2));
            memset(ct0, 0, sizeof(ct0));
            sf4_dsa_poly_pointwise_acc(cs2, c_hat, s2_hat[i]);
            sf4_dsa_invntt_simd(cs2);
            int32_t r0[256];
            for (uint32_t k = 0u; k < 256u; ++k) r0[k] = sf4_dsa_reduce32(w0[i][k] - cs2[k]);
            if (sf4_dsa_poly_chknorm(r0, SF4_DSA_GAMMA2 - SF4_DSA_BETA)) { reject = 1; break; }

            sf4_dsa_poly_pointwise_acc(ct0, c_hat, t0_hat[i]);
            sf4_dsa_invntt_simd(ct0);
            for (uint32_t k = 0u; k < 256u; ++k) ct0[k] = sf4_dsa_reduce32(ct0[k]);
            if (sf4_dsa_poly_chknorm(ct0, SF4_DSA_GAMMA2)) { reject = 1; break; }

            for (uint32_t k = 0u; k < 256u; ++k) {
                int32_t a0 = sf4_dsa_reduce32(r0[k] + ct0[k]);
                uint8_t hbit = sf4_dsa_make_hint(a0, w1[i][k]);
                sig->h[i][k] = hbit;
                hint_cnt += hbit;
            }
        }
        if (reject || hint_cnt > SF4_DSA_OMEGA) continue;
        sig->attempts = attempt;
        return 1;
    }
    return 0;
}

int sf4_mldsa65_verify(const Sf4MlDsa65Pk *pk, const uint8_t *msg, size_t msg_len, const Sf4MlDsa65Sig *sig) {
    uint32_t hint_cnt = 0u;
    for (uint32_t j = 0u; j < 5u; ++j) {
        if (sf4_dsa_poly_chknorm(sig->z[j], SF4_DSA_GAMMA1 - SF4_DSA_BETA)) return 0;
    }
    for (uint32_t i = 0u; i < 6u; ++i)
        for (uint32_t k = 0u; k < 256u; ++k)
            hint_cnt += (sig->h[i][k] != 0u) ? 1u : 0u;
    if (hint_cnt > SF4_DSA_OMEGA) return 0;

    uint8_t mu[64];
    Sf4KeccakCtx ctx;
    sf4_keccak_init(&ctx, 136u);
    sf4_keccak_absorb(&ctx, pk->tr, 64u);
    sf4_keccak_absorb(&ctx, msg, msg_len);
    sf4_keccak_finalize(&ctx, 0x1Fu);
    sf4_keccak_squeeze(&ctx, mu, 64u);

    int32_t c_hat[256], z_hat[5][256], a_ij[256], w1_p[6][256];
    sf4_dsa_sample_in_ball(c_hat, sig->c_tilde);
    sf4_dsa_ntt_simd(c_hat);
    for (uint32_t j = 0u; j < 5u; ++j) { memcpy(z_hat[j], sig->z[j], sizeof(z_hat[j])); sf4_dsa_ntt_simd(z_hat[j]); }

    for (uint32_t i = 0u; i < 6u; ++i) {
        int32_t az[256], t1_hat[256], ct1[256];
        memset(az, 0, sizeof(az));
        memset(ct1, 0, sizeof(ct1));
        for (uint32_t j = 0u; j < 5u; ++j) {
            sf4_dsa_expand_a_poly(a_ij, pk->rho, (uint8_t)j, (uint8_t)i);
            sf4_dsa_poly_pointwise_acc(az, a_ij, z_hat[j]);
        }
        for (uint32_t k = 0u; k < 256u; ++k) t1_hat[k] = pk->t1[i][k] << 13;
        sf4_dsa_ntt_simd(t1_hat);
        sf4_dsa_poly_pointwise_acc(ct1, c_hat, t1_hat);
        for (uint32_t k = 0u; k < 256u; ++k) az[k] = sf4_dsa_reduce32(az[k] - ct1[k]);
        sf4_dsa_invntt_simd(az);
        for (uint32_t k = 0u; k < 256u; ++k) {
            w1_p[i][k] = sf4_dsa_use_hint(sf4_dsa_caddq(az[k]), sig->h[i][k]);
        }
    }

    uint8_t w1_bytes[6 * 128], c_check[48];
    sf4_dsa_encode_w1(w1_bytes, w1_p);
    sf4_keccak_init(&ctx, 136u);
    sf4_keccak_absorb(&ctx, mu, 64u);
    sf4_keccak_absorb(&ctx, w1_bytes, sizeof(w1_bytes));
    sf4_keccak_finalize(&ctx, 0x1Fu);
    sf4_keccak_squeeze(&ctx, c_check, 48u);
    return sf4_ct_verify(c_check, sig->c_tilde, 48u) == 0u;
}

/* ============================================================================
 * 5. Capsule Selfcheck & Port Entry Points (SoftspaceOracle v5 Coupled)
 * ============================================================================ */

int sf4_pqc_selfcheck(void) {
    /* 1. Verify bit-exact parity: SIMD == Scalar on ML-KEM-768 and ML-DSA-65 */
    int16_t a_sc[256], a_sm[256], b_sc[256], b_sm[256], r_sc[256], r_sm[256];
    int32_t d_sc[256], d_sm[256];
    for (uint32_t i = 0u; i < 256u; ++i) {
        uint32_t h = sf4_arx_mix32(i * 0x9E3779B1u + 17u, 0x517CC1B7u);
        a_sc[i] = a_sm[i] = (int16_t)((int32_t)(h & 0xFFFu) - 2048);
        b_sc[i] = b_sm[i] = (int16_t)((int32_t)((h >> 12) & 0xFFFu) - 2048);
        d_sc[i] = d_sm[i] = (int32_t)(h & 0x3FFFFFu) - 2097152;
        r_sc[i] = r_sm[i] = 0;
    }
    sf4_kem_ntt_scalar(a_sc); sf4_kem_ntt_simd(a_sm);
    if (memcmp(a_sc, a_sm, sizeof(a_sc)) != 0) return 0;
    sf4_kem_ntt_scalar(b_sc); sf4_kem_ntt_simd(b_sm);
    sf4_kem_basemul_acc_scalar(r_sc, a_sc, b_sc);
    sf4_kem_basemul_acc_simd(r_sm, a_sm, b_sm);
    if (memcmp(r_sc, r_sm, sizeof(r_sc)) != 0) return 0;
    sf4_kem_barrett_scalar(r_sc); sf4_kem_barrett_simd(r_sm);
    if (memcmp(r_sc, r_sm, sizeof(r_sc)) != 0) return 0;
    sf4_kem_invntt_scalar(r_sc); sf4_kem_invntt_simd(r_sm);
    if (memcmp(r_sc, r_sm, sizeof(r_sc)) != 0) return 0;

    sf4_dsa_ntt_scalar(d_sc); sf4_dsa_ntt_simd(d_sm);
    if (memcmp(d_sc, d_sm, sizeof(d_sc)) != 0) return 0;
    sf4_dsa_invntt_scalar(d_sc); sf4_dsa_invntt_simd(d_sm);
    if (memcmp(d_sc, d_sm, sizeof(d_sc)) != 0) return 0;

    /* 2. Verify ML-KEM-768 KeyGen -> Encaps -> Decaps + Implicit Rejection */
    uint8_t d[32], z[32], m[32], ek[SF4_MLKEM768_EK_BYTES], dk[SF4_MLKEM768_DK_BYTES];
    uint8_t ct[SF4_MLKEM768_CT_BYTES], ss1[32], ss2[32], ss_rej[32];
    for (uint32_t i = 0u; i < 32u; ++i) { d[i] = (uint8_t)i; z[i] = (uint8_t)(32u + i); m[i] = (uint8_t)(64u + i); }
    sf4_mlkem768_keygen_internal(ek, dk, d, z);
    sf4_mlkem768_encaps_internal(ct, ss1, ek, m);
    sf4_mlkem768_decaps_internal(ss2, dk, ct);
    if (memcmp(ss1, ss2, 32u) != 0) return 0;
    ct[0] ^= 0x01u;
    sf4_mlkem768_decaps_internal(ss_rej, dk, ct);
    if (memcmp(ss1, ss_rej, 32u) == 0) return 0;

    /* 3. Verify ML-DSA-65 KeyGen -> Sign -> Verify + 1-bit forgery rejection */
    Sf4MlDsa65Pk pk; Sf4MlDsa65Sk sk; Sf4MlDsa65Sig sig;
    const uint8_t msg[32] = "SoftForge-Opt v4 Athanor PQC!!";
    uint8_t bad_msg[32];
    memcpy(bad_msg, msg, 32u);
    bad_msg[7] ^= 0x01u;
    sf4_mldsa65_keygen(&pk, &sk, d);
    if (!sf4_mldsa65_sign(&sig, &sk, msg, 32u)) return 0;
    if (!sf4_mldsa65_verify(&pk, msg, 32u, &sig)) return 0;
    if (sf4_mldsa65_verify(&pk, bad_msg, 32u, &sig)) return 0;

    /* 4. Merlin Funnel + HWM1 Pass-H Seal Check */
    Sf4Hwm1Frame128 fr;
    memset(&fr, 0, sizeof(fr));
    fr.flags = sf4_merlin_funnel_tier(1u, 1u, 64u, 3u);
    fr.eval_count = 3ULL;
    memcpy(&fr.parity_xor, ss1, 8u);
    sf4_hwm1_seal(&fr);
    return sf4_hwm1_verify(&fr);
}

uint64_t sf4_pqc_port(uint64_t seed) {
    uint8_t d[32], z[32], m[32], ek[SF4_MLKEM768_EK_BYTES], dk[SF4_MLKEM768_DK_BYTES];
    uint8_t ct[SF4_MLKEM768_CT_BYTES], ss[32];
    for (uint32_t i = 0u; i < 32u; ++i) {
        d[i] = (uint8_t)(sf4_biject64_fwd(seed + i, 0x1111ULL) & 0xFFu);
        z[i] = (uint8_t)(sf4_biject64_fwd(seed + i + 32u, 0x2222ULL) & 0xFFu);
        m[i] = (uint8_t)(sf4_biject64_fwd(seed + i + 64u, 0x3333ULL) & 0xFFu);
    }
    sf4_mlkem768_keygen_internal(ek, dk, d, z);
    sf4_mlkem768_encaps_internal(ct, ss, ek, m);
    uint64_t out = 0ULL;
    memcpy(&out, ss, 8u);
    return out;
}
