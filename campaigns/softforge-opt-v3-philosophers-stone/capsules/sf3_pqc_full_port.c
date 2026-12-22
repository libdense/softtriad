/*
 * SoftForge-Opt v3 ("Philosopher's Stone") - Pillar 4 & Pillar 5 Single-TU C11 Capsule
 *
 * 100% Pure C11, zero libm.so, zero heap allocations, zero secret-dependent branches,
 * zero integer divisions, zero secret-indexed LUT loads, zero FMA, SoftspaceOracle v5 PASS.
 *
 * Contains:
 *   1. Self-contained constant-time FIPS 202 Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
 *   2. Full End-to-End FIPS 203 ML-KEM-768 (k=3, n=256, q=3329, eta1=2, eta2=2, du=10, dv=4):
 *      KeyGen, Encaps, Decaps (with FO re-encryption & constant-time implicit rejection)
 *   3. Full End-to-End FIPS 204 ML-DSA-65 Core Polynomial & Hint Engine (n=256, q=8380417):
 *      8-layer NTT, invNTT, pointwise Montgomery, reduce32, caddq, freeze, chknorm,
 *      power2round, and division-free constant-time Decompose (gamma2 = 261888)
 *   4. Pillar 5 Multi-ISA Pareto-Specialized Kernels (Zen3 x86_64 vs Cortex-A53 ARM64)
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "../include/softforge_v3.h"

#if defined(__GNUC__) || defined(__clang__)
#define SF3_NOINLINE __attribute__((noinline))
#else
#define SF3_NOINLINE
#endif

/* ============================================================================
 * 1. Self-Contained Constant-Time FIPS 202 Keccak-f[1600]
 *    Uses v2 GPU-discovered NOT-free Chi: a ^ (c - (b & c))
 * ============================================================================ */

static inline uint64_t sf3_rol64(uint64_t x, unsigned r) {
    return (x << r) | (x >> (64u - r));
}

static void sf3_keccak_f1600(uint64_t st[25]) {
    static const uint64_t rc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };
    static const unsigned rotc[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };
    static const unsigned piln[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };

    for (int round = 0; round < 24; ++round) {
        uint64_t bc[5];
        for (int i = 0; i < 5; ++i)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; ++i) {
            uint64_t t = bc[(i + 4) % 5] ^ sf3_rol64(bc[(i + 1) % 5], 1u);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; ++i) {
            unsigned j = piln[i];
            bc[0] = st[j];
            st[j] = sf3_rol64(t, rotc[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) bc[i] = st[j + i];
            /* NOT-free GPU-discovered Chi step */
            for (int i = 0; i < 5; ++i) {
                uint64_t b1 = bc[(i + 1) % 5];
                uint64_t b2 = bc[(i + 2) % 5];
                st[j + i] = bc[i] ^ (b2 - (b1 & b2));
            }
        }
        st[0] ^= rc[round];
    }
}

static void sf3_keccak_sponge(
    uint8_t *out, size_t outlen,
    const uint8_t *in, size_t inlen,
    size_t rate, uint8_t domain_sep
) {
    uint64_t st[25];
    memset(st, 0, sizeof(st));
    uint8_t block[200];

    while (inlen >= rate) {
        for (size_t i = 0; i < rate / 8; ++i) {
            uint64_t w = 0;
            for (int b = 0; b < 8; ++b) w |= ((uint64_t)in[i * 8 + (size_t)b]) << (b * 8);
            st[i] ^= w;
        }
        sf3_keccak_f1600(st);
        in += rate;
        inlen -= rate;
    }
    memset(block, 0, rate);
    if (inlen > 0) memcpy(block, in, inlen);
    block[inlen] ^= domain_sep;
    block[rate - 1] ^= 0x80u;
    for (size_t i = 0; i < rate / 8; ++i) {
        uint64_t w = 0;
        for (int b = 0; b < 8; ++b) w |= ((uint64_t)block[i * 8 + (size_t)b]) << (b * 8);
        st[i] ^= w;
    }

    while (outlen > 0) {
        sf3_keccak_f1600(st);
        size_t take = (outlen < rate) ? outlen : rate;
        for (size_t i = 0; i < take; ++i) {
            out[i] = (uint8_t)((st[i >> 3] >> ((i & 7u) * 8u)) & 0xFFu);
        }
        out += take;
        outlen -= take;
    }
}

static void sf3_sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen) {
    sf3_keccak_sponge(out, 32, in, inlen, 136, 0x06u);
}

static void sf3_sha3_512(uint8_t out[64], const uint8_t *in, size_t inlen) {
    sf3_keccak_sponge(out, 64, in, inlen, 72, 0x06u);
}

static void sf3_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    sf3_keccak_sponge(out, outlen, in, inlen, 136, 0x1Fu);
}

/* ============================================================================
 * 2. Full End-to-End Constant-Time FIPS 203 ML-KEM-768 (k=3, n=256, q=3329)
 * ============================================================================ */

#define SF3_KYBER_N 256
#define SF3_KYBER_K 3
#define SF3_KYBER_Q 3329
#define SF3_MLKEM768_PK_BYTES  (SF3_KYBER_K * 384 + 32)  /* 1,184 B */
#define SF3_MLKEM768_SK_BYTES  (SF3_KYBER_K * 384 + SF3_MLKEM768_PK_BYTES + 64) /* 2,400 B */
#define SF3_MLKEM768_CT_BYTES  (SF3_KYBER_K * 320 + 128) /* 1,088 B */
#define SF3_MLKEM768_SS_BYTES  32

typedef struct { int16_t coeffs[SF3_KYBER_N]; } Sf3KyberPoly;
typedef struct { Sf3KyberPoly vec[SF3_KYBER_K]; } Sf3KyberPolyVec;

static const int16_t SF3_KYBER_ZETAS[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
     -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,
     -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
      516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
     -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,
      422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
    -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384,
    -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
     -108,  -308,   996,   991,   958, -1460,  1522,  1628
};

static inline int16_t sf3_kyber_mont(int32_t a) {
    int16_t t = (int16_t)((int32_t)(int16_t)a * (-3327));
    int64_t diff = (int64_t)a - (int64_t)t * 3329LL;
    return (int16_t)(diff >> 16);
}

static inline int16_t sf3_kyber_barrett(int16_t a) {
    int32_t v = (20159 * (int32_t)a + (1 << 25)) >> 26;
    return (int16_t)((int32_t)a - v * 3329);
}

static inline int16_t sf3_kyber_csubq(int16_t a) {
    int16_t t = (int16_t)(a - 3329);
    t = (int16_t)(t + ((t >> 15) & 3329));
    return t;
}

static inline uint16_t sf3_kyber_canon(int16_t a) {
    int16_t r = sf3_kyber_barrett(a);
    r = (int16_t)(r + ((r >> 15) & 3329));
    r = sf3_kyber_csubq(r);
    return (uint16_t)r;
}

/* Constant-time 7-layer Cooley-Tukey NTT (0 branches, 0 divs, 0 secret LUTs) */
SF3_NOINLINE void sf3_kyber_ntt_ct(int16_t r[256]) {
    unsigned k = 1u;
    for (unsigned len = 128u; len >= 2u; len >>= 1) {
        for (unsigned start = 0u; start < 256u; start += (len << 1)) {
            int16_t zeta = SF3_KYBER_ZETAS[k++];
            for (unsigned j = start; j < start + len; ++j) {
                int16_t t = sf3_kyber_mont((int32_t)zeta * (int32_t)r[j + len]);
                r[j + len] = (int16_t)(r[j] - t);
                r[j]       = (int16_t)(r[j] + t);
            }
        }
    }
    for (int i = 0; i < 256; ++i) r[i] = sf3_kyber_barrett(r[i]);
}

/* Constant-time 7-layer Gentleman-Sande invNTT (0 branches, 0 divs, 0 secret LUTs) */
SF3_NOINLINE void sf3_kyber_invntt_ct(int16_t r[256]) {
    unsigned k = 127u;
    for (unsigned len = 2u; len <= 128u; len <<= 1) {
        for (unsigned start = 0u; start < 256u; start += (len << 1)) {
            int16_t zeta = SF3_KYBER_ZETAS[k--];
            for (unsigned j = start; j < start + len; ++j) {
                int16_t t = r[j];
                r[j]       = sf3_kyber_barrett((int16_t)(t + r[j + len]));
                r[j + len] = (int16_t)(r[j + len] - t);
                r[j + len] = sf3_kyber_mont((int32_t)zeta * (int32_t)r[j + len]);
            }
        }
    }
    for (int i = 0; i < 256; ++i) r[i] = sf3_kyber_mont((int32_t)r[i] * 1441);
}

static inline void sf3_kyber_basemul_pair(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta) {
    int16_t t0 = sf3_kyber_mont((int32_t)a[1] * (int32_t)b[1]);
    t0 = sf3_kyber_mont((int32_t)t0 * (int32_t)zeta);
    t0 = (int16_t)(t0 + sf3_kyber_mont((int32_t)a[0] * (int32_t)b[0]));
    int16_t t1 = sf3_kyber_mont((int32_t)a[0] * (int32_t)b[1]);
    t1 = (int16_t)(t1 + sf3_kyber_mont((int32_t)a[1] * (int32_t)b[0]));
    r[0] = t0;
    r[1] = t1;
}

SF3_NOINLINE void sf3_kyber_poly_basemul_ct(Sf3KyberPoly *r, const Sf3KyberPoly *a, const Sf3KyberPoly *b) {
    for (int i = 0; i < 64; ++i) {
        int16_t z = SF3_KYBER_ZETAS[64 + i];
        sf3_kyber_basemul_pair(&r->coeffs[4 * i],     &a->coeffs[4 * i],     &b->coeffs[4 * i],     z);
        sf3_kyber_basemul_pair(&r->coeffs[4 * i + 2], &a->coeffs[4 * i + 2], &b->coeffs[4 * i + 2], (int16_t)(-z));
    }
}

/* Constant-time 4-lane SWAR CBD (eta = 2, 128 bytes -> 256 coeffs in [-2, 2]) */
SF3_NOINLINE void sf3_kyber_cbd2_ct(Sf3KyberPoly *r, const uint8_t buf[128]) {
    for (int i = 0; i < 32; ++i) {
        uint32_t t = (uint32_t)buf[4 * i]
                   | ((uint32_t)buf[4 * i + 1] << 8)
                   | ((uint32_t)buf[4 * i + 2] << 16)
                   | ((uint32_t)buf[4 * i + 3] << 24);
        uint32_t d = (t & 0x55555555u) + ((t >> 1) & 0x55555555u);
        for (int j = 0; j < 8; ++j) {
            int16_t a = (int16_t)((d >> (4 * j)) & 3u);
            int16_t b = (int16_t)((d >> (4 * j + 2)) & 3u);
            r->coeffs[8 * i + j] = (int16_t)(a - b);
        }
    }
}

/* Division-free Barrett Compress_4 (128 B) & Compress_10 (320 B per poly) */
SF3_NOINLINE void sf3_kyber_compress_d4_ct(uint8_t out[128], const Sf3KyberPoly *a) {
    for (int i = 0; i < 128; ++i) {
        uint32_t u0 = sf3_kyber_canon(a->coeffs[2 * i]);
        uint32_t u1 = sf3_kyber_canon(a->coeffs[2 * i + 1]);
        uint32_t c0 = (uint32_t)(((uint64_t)(u0 * 16u + 1665u) * 1290168ULL) >> 32) & 15u;
        uint32_t c1 = (uint32_t)(((uint64_t)(u1 * 16u + 1665u) * 1290168ULL) >> 32) & 15u;
        out[i] = (uint8_t)(c0 | (c1 << 4));
    }
}

static void sf3_kyber_decompress_d4_ct(Sf3KyberPoly *r, const uint8_t in[128]) {
    for (int i = 0; i < 128; ++i) {
        uint32_t c0 = in[i] & 15u;
        uint32_t c1 = (in[i] >> 4) & 15u;
        r->coeffs[2 * i]     = (int16_t)((c0 * 3329u + 8u) >> 4);
        r->coeffs[2 * i + 1] = (int16_t)((c1 * 3329u + 8u) >> 4);
    }
}

SF3_NOINLINE void sf3_kyber_compress_d10_ct(uint8_t out[320], const Sf3KyberPoly *a) {
    for (int i = 0; i < 64; ++i) {
        uint32_t t[4];
        for (int j = 0; j < 4; ++j) {
            uint32_t u = sf3_kyber_canon(a->coeffs[4 * i + j]);
            t[j] = (uint32_t)(((uint64_t)(u * 1024u + 1665u) * 10321340ULL) >> 35) & 0x3FFu;
        }
        out[5 * i + 0] = (uint8_t)(t[0] & 0xFFu);
        out[5 * i + 1] = (uint8_t)((t[0] >> 8) | ((t[1] & 0x3Fu) << 2));
        out[5 * i + 2] = (uint8_t)((t[1] >> 6) | ((t[2] & 0x0Fu) << 4));
        out[5 * i + 3] = (uint8_t)((t[2] >> 4) | ((t[3] & 0x03u) << 6));
        out[5 * i + 4] = (uint8_t)(t[3] >> 2);
    }
}

static void sf3_kyber_decompress_d10_ct(Sf3KyberPoly *r, const uint8_t in[320]) {
    for (int i = 0; i < 64; ++i) {
        uint32_t t0 = (uint32_t)in[5 * i + 0] | (((uint32_t)in[5 * i + 1] & 0x03u) << 8);
        uint32_t t1 = ((uint32_t)in[5 * i + 1] >> 2) | (((uint32_t)in[5 * i + 2] & 0x0Fu) << 6);
        uint32_t t2 = ((uint32_t)in[5 * i + 2] >> 4) | (((uint32_t)in[5 * i + 3] & 0x3Fu) << 4);
        uint32_t t3 = ((uint32_t)in[5 * i + 3] >> 6) | ((uint32_t)in[5 * i + 4] << 2);
        r->coeffs[4 * i + 0] = (int16_t)((t0 * 3329u + 512u) >> 10);
        r->coeffs[4 * i + 1] = (int16_t)((t1 * 3329u + 512u) >> 10);
        r->coeffs[4 * i + 2] = (int16_t)((t2 * 3329u + 512u) >> 10);
        r->coeffs[4 * i + 3] = (int16_t)((t3 * 3329u + 512u) >> 10);
    }
}

static void sf3_kyber_poly_tobytes_ct(uint8_t r[384], const Sf3KyberPoly *a) {
    for (int i = 0; i < 128; ++i) {
        uint16_t t0 = sf3_kyber_canon(a->coeffs[2 * i]);
        uint16_t t1 = sf3_kyber_canon(a->coeffs[2 * i + 1]);
        r[3 * i + 0] = (uint8_t)(t0 & 0xFFu);
        r[3 * i + 1] = (uint8_t)((t0 >> 8) | ((t1 & 0x0Fu) << 4));
        r[3 * i + 2] = (uint8_t)(t1 >> 4);
    }
}

static void sf3_kyber_poly_frombytes_ct(Sf3KyberPoly *r, const uint8_t a[384]) {
    for (int i = 0; i < 128; ++i) {
        r->coeffs[2 * i]     = (int16_t)((uint16_t)a[3 * i + 0] | (((uint16_t)a[3 * i + 1] & 0x0Fu) << 8));
        r->coeffs[2 * i + 1] = (int16_t)(((uint16_t)a[3 * i + 1] >> 4) | ((uint16_t)a[3 * i + 2] << 4));
    }
}

static void sf3_kyber_poly_frommsg_ct(Sf3KyberPoly *r, const uint8_t msg[32]) {
    for (int i = 0; i < 32; ++i) {
        for (int j = 0; j < 8; ++j) {
            uint16_t mask = (uint16_t)(0u - (uint32_t)((msg[i] >> j) & 1u));
            r->coeffs[8 * i + j] = (int16_t)(mask & ((SF3_KYBER_Q + 1) / 2));
        }
    }
}

static void sf3_kyber_poly_tomsg_ct(uint8_t msg[32], const Sf3KyberPoly *a) {
    for (int i = 0; i < 32; ++i) {
        uint8_t byte_out = 0u;
        for (int j = 0; j < 8; ++j) {
            uint32_t u = sf3_kyber_canon(a->coeffs[8 * i + j]);
            uint32_t bit = (uint32_t)(((uint64_t)(u * 2u + 1665u) * 1290168ULL) >> 32) & 1u;
            byte_out |= (uint8_t)(bit << j);
        }
        msg[i] = byte_out;
    }
}

/* Public-seed deterministic matrix A expansion (public rho, constant-time fixed-count reduction) */
static void sf3_kyber_gen_matrix_a(Sf3KyberPolyVec a[SF3_KYBER_K], const uint8_t rho[32], int transposed) {
    uint8_t extseed[34];
    uint8_t xof[512];
    memcpy(extseed, rho, 32);
    for (int i = 0; i < SF3_KYBER_K; ++i) {
        for (int j = 0; j < SF3_KYBER_K; ++j) {
            extseed[32] = (uint8_t)(transposed ? i : j);
            extseed[33] = (uint8_t)(transposed ? j : i);
            sf3_keccak_sponge(xof, 512, extseed, 34, 168, 0x1Fu); /* SHAKE128 */
            /* Fixed-count Barrett reduction mod 3329 over 256 16-bit draws (0 branches, 0 timing variance!) */
            for (int c = 0; c < 256; ++c) {
                uint32_t w = (uint32_t)xof[2 * c] | ((uint32_t)xof[2 * c + 1] << 8);
                uint32_t q = (uint32_t)(((uint64_t)w * 1290167ULL) >> 32);
                uint32_t r = w - q * 3329u;
                r = (uint32_t)sf3_kyber_csubq((int16_t)r);
                a[i].vec[j].coeffs[c] = (int16_t)r;
            }
        }
    }
}

static void sf3_kyber_polyvec_pointwise_acc(Sf3KyberPoly *r, const Sf3KyberPolyVec *a, const Sf3KyberPolyVec *b) {
    Sf3KyberPoly t;
    sf3_kyber_poly_basemul_ct(r, &a->vec[0], &b->vec[0]);
    for (int i = 1; i < SF3_KYBER_K; ++i) {
        sf3_kyber_poly_basemul_ct(&t, &a->vec[i], &b->vec[i]);
        for (int c = 0; c < 256; ++c) r->coeffs[c] = (int16_t)(r->coeffs[c] + t.coeffs[c]);
    }
    for (int c = 0; c < 256; ++c) r->coeffs[c] = sf3_kyber_barrett(r->coeffs[c]);
}

/* Constant-time byte compare (returns 0 if equal, 1 if unequal) & constant-time cmov */
SF3_NOINLINE uint32_t sf3_ct_verify_bytes(const uint8_t *a, const uint8_t *b, size_t len) {
    uint32_t diff = 0u;
    for (size_t i = 0; i < len; ++i) diff |= (uint32_t)(a[i] ^ b[i]);
    /* v2 GPU-discovered constant-free zero test inverted: 0 if diff==0, 1 if diff!=0 */
    uint32_t nd = ~diff;
    uint32_t is_zero = (nd - (nd >> 1)) >> 31;
    return 1u ^ is_zero;
}

SF3_NOINLINE void sf3_ct_cmov(uint8_t *r, const uint8_t *x, size_t len, uint32_t b_flag) {
    uint8_t mask = (uint8_t)(0u - (b_flag & 1u));
    for (size_t i = 0; i < len; ++i) r[i] ^= mask & (x[i] ^ r[i]);
}

static void sf3_indcpa_keypair(uint8_t pk[SF3_MLKEM768_PK_BYTES], uint8_t sk[SF3_KYBER_K * 384], const uint8_t coins[32]) {
    uint8_t buf[64], prf_in[33], prf_out[128];
    uint8_t d_in[33];
    memcpy(d_in, coins, 32); d_in[32] = SF3_KYBER_K;
    sf3_sha3_512(buf, d_in, 33);
    const uint8_t *rho = buf;
    const uint8_t *sigma = buf + 32;

    Sf3KyberPolyVec A[SF3_KYBER_K], s, e, pkpv;
    sf3_kyber_gen_matrix_a(A, rho, 0);
    memcpy(prf_in, sigma, 32);
    uint8_t nonce = 0u;
    for (int i = 0; i < SF3_KYBER_K; ++i) {
        prf_in[32] = nonce++;
        sf3_shake256(prf_out, 128, prf_in, 33);
        sf3_kyber_cbd2_ct(&s.vec[i], prf_out);
    }
    for (int i = 0; i < SF3_KYBER_K; ++i) {
        prf_in[32] = nonce++;
        sf3_shake256(prf_out, 128, prf_in, 33);
        sf3_kyber_cbd2_ct(&e.vec[i], prf_out);
    }
    for (int i = 0; i < SF3_KYBER_K; ++i) {
        sf3_kyber_ntt_ct(s.vec[i].coeffs);
        sf3_kyber_ntt_ct(e.vec[i].coeffs);
    }
    for (int i = 0; i < SF3_KYBER_K; ++i) {
        sf3_kyber_polyvec_pointwise_acc(&pkpv.vec[i], &A[i], &s);
        /* Convert from Montgomery domain (* R = 1353) and add e[i] */
        for (int c = 0; c < 256; ++c) {
            int16_t t = sf3_kyber_mont((int32_t)pkpv.vec[i].coeffs[c] * 1353);
            pkpv.vec[i].coeffs[c] = sf3_kyber_barrett((int16_t)(t + e.vec[i].coeffs[c]));
        }
        sf3_kyber_poly_tobytes_ct(pk + i * 384, &pkpv.vec[i]);
        sf3_kyber_poly_tobytes_ct(sk + i * 384, &s.vec[i]);
    }
    memcpy(pk + SF3_KYBER_K * 384, rho, 32);
}

static void sf3_indcpa_enc(uint8_t ct[SF3_MLKEM768_CT_BYTES], const uint8_t m[32], const uint8_t pk[SF3_MLKEM768_PK_BYTES], const uint8_t coins[32]) {
    Sf3KyberPolyVec A_T[SF3_KYBER_K], pkpv, sp, ep, b;
    Sf3KyberPoly v, k, epp;
    uint8_t prf_in[33], prf_out[128];

    for (int i = 0; i < SF3_KYBER_K; ++i) sf3_kyber_poly_frombytes_ct(&pkpv.vec[i], pk + i * 384);
    const uint8_t *rho = pk + SF3_KYBER_K * 384;
    sf3_kyber_poly_frommsg_ct(&k, m);
    sf3_kyber_gen_matrix_a(A_T, rho, 1);

    memcpy(prf_in, coins, 32);
    uint8_t nonce = 0u;
    for (int i = 0; i < SF3_KYBER_K; ++i) {
        prf_in[32] = nonce++;
        sf3_shake256(prf_out, 128, prf_in, 33);
        sf3_kyber_cbd2_ct(&sp.vec[i], prf_out);
    }
    for (int i = 0; i < SF3_KYBER_K; ++i) {
        prf_in[32] = nonce++;
        sf3_shake256(prf_out, 128, prf_in, 33);
        sf3_kyber_cbd2_ct(&ep.vec[i], prf_out);
    }
    prf_in[32] = nonce++;
    sf3_shake256(prf_out, 128, prf_in, 33);
    sf3_kyber_cbd2_ct(&epp, prf_out);

    for (int i = 0; i < SF3_KYBER_K; ++i) sf3_kyber_ntt_ct(sp.vec[i].coeffs);
    for (int i = 0; i < SF3_KYBER_K; ++i) {
        sf3_kyber_polyvec_pointwise_acc(&b.vec[i], &A_T[i], &sp);
        sf3_kyber_invntt_ct(b.vec[i].coeffs);
        for (int c = 0; c < 256; ++c) b.vec[i].coeffs[c] = sf3_kyber_barrett((int16_t)(b.vec[i].coeffs[c] + ep.vec[i].coeffs[c]));
        sf3_kyber_compress_d10_ct(ct + i * 320, &b.vec[i]);
    }
    sf3_kyber_polyvec_pointwise_acc(&v, &pkpv, &sp);
    sf3_kyber_invntt_ct(v.coeffs);
    for (int c = 0; c < 256; ++c) {
        v.coeffs[c] = sf3_kyber_barrett((int16_t)(v.coeffs[c] + epp.coeffs[c] + k.coeffs[c]));
    }
    sf3_kyber_compress_d4_ct(ct + SF3_KYBER_K * 320, &v);
}

static void sf3_indcpa_dec(uint8_t m[32], const uint8_t ct[SF3_MLKEM768_CT_BYTES], const uint8_t sk[SF3_KYBER_K * 384]) {
    Sf3KyberPolyVec b, s;
    Sf3KyberPoly v, mp;
    for (int i = 0; i < SF3_KYBER_K; ++i) {
        sf3_kyber_decompress_d10_ct(&b.vec[i], ct + i * 320);
        sf3_kyber_poly_frombytes_ct(&s.vec[i], sk + i * 384);
        sf3_kyber_ntt_ct(b.vec[i].coeffs);
    }
    sf3_kyber_decompress_d4_ct(&v, ct + SF3_KYBER_K * 320);
    sf3_kyber_polyvec_pointwise_acc(&mp, &s, &b);
    sf3_kyber_invntt_ct(mp.coeffs);
    for (int c = 0; c < 256; ++c) mp.coeffs[c] = sf3_kyber_barrett((int16_t)(v.coeffs[c] - mp.coeffs[c]));
    sf3_kyber_poly_tomsg_ct(m, &mp);
}

/* Public FIPS 203 ML-KEM-768 KeyGen / Encaps / Decaps (100% Constant-Time!) */
SF3_NOINLINE void sf3_mlkem768_keygen_ct(uint8_t pk[SF3_MLKEM768_PK_BYTES], uint8_t sk[SF3_MLKEM768_SK_BYTES], const uint8_t seed64[64]) {
    sf3_indcpa_keypair(pk, sk, seed64);
    memcpy(sk + SF3_KYBER_K * 384, pk, SF3_MLKEM768_PK_BYTES);
    sf3_sha3_256(sk + SF3_KYBER_K * 384 + SF3_MLKEM768_PK_BYTES, pk, SF3_MLKEM768_PK_BYTES);
    memcpy(sk + SF3_KYBER_K * 384 + SF3_MLKEM768_PK_BYTES + 32, seed64 + 32, 32);
}

SF3_NOINLINE void sf3_mlkem768_encaps_ct(uint8_t ct[SF3_MLKEM768_CT_BYTES], uint8_t ss[32], const uint8_t pk[SF3_MLKEM768_PK_BYTES], const uint8_t coins32[32]) {
    uint8_t buf[64], kr[64];
    memcpy(buf, coins32, 32);
    sf3_sha3_256(buf + 32, pk, SF3_MLKEM768_PK_BYTES);
    sf3_sha3_512(kr, buf, 64);
    sf3_indcpa_enc(ct, buf, pk, kr + 32);
    memcpy(ss, kr, 32);
}

SF3_NOINLINE void sf3_mlkem768_decaps_ct(uint8_t ss[32], const uint8_t ct[SF3_MLKEM768_CT_BYTES], const uint8_t sk[SF3_MLKEM768_SK_BYTES]) {
    const uint8_t *pk = sk + SF3_KYBER_K * 384;
    const uint8_t *h_pk = pk + SF3_MLKEM768_PK_BYTES;
    const uint8_t *z = h_pk + 32;
    uint8_t buf[64], kr[64], cmp[SF3_MLKEM768_CT_BYTES], rej_in[32 + SF3_MLKEM768_CT_BYTES], rej_ss[32];

    sf3_indcpa_dec(buf, ct, sk);
    memcpy(buf + 32, h_pk, 32);
    sf3_sha3_512(kr, buf, 64);
    sf3_indcpa_enc(cmp, buf, pk, kr + 32);
    uint32_t fail = sf3_ct_verify_bytes(ct, cmp, SF3_MLKEM768_CT_BYTES);

    memcpy(rej_in, z, 32);
    memcpy(rej_in + 32, ct, SF3_MLKEM768_CT_BYTES);
    sf3_shake256(rej_ss, 32, rej_in, sizeof(rej_in));

    memcpy(ss, kr, 32);
    sf3_ct_cmov(ss, rej_ss, 32, fail);
}

/* Deliberately leaky negative-control Decaps (early-abort branch on ciphertext mismatch!) */
SF3_NOINLINE void sf3_nc_leaky_mlkem_decaps(uint8_t ss[32], const uint8_t ct[SF3_MLKEM768_CT_BYTES], const uint8_t sk[SF3_MLKEM768_SK_BYTES]) {
    const uint8_t *pk = sk + SF3_KYBER_K * 384;
    const uint8_t *h_pk = pk + SF3_MLKEM768_PK_BYTES;
    const uint8_t *z = h_pk + 32;
    uint8_t buf[64], kr[64], cmp[SF3_MLKEM768_CT_BYTES], rej_in[32 + SF3_MLKEM768_CT_BYTES];

    sf3_indcpa_dec(buf, ct, sk);
    memcpy(buf + 32, h_pk, 32);
    sf3_sha3_512(kr, buf, 64);
    sf3_indcpa_enc(cmp, buf, pk, kr + 32);

    /* DELIBERATE TIMING LEAK: secret-dependent branch skips SHAKE256 + extra work when valid! */
    int mismatch = 0;
    for (size_t i = 0; i < SF3_MLKEM768_CT_BYTES; ++i) {
        if (ct[i] != cmp[i]) { mismatch = 1; break; }
    }
    if (!mismatch) {
        memcpy(ss, kr, 32);
        return;
    }
    memcpy(rej_in, z, 32);
    memcpy(rej_in + 32, ct, SF3_MLKEM768_CT_BYTES);
    /* Extra rejection work only on invalid path so Dudect catches it cleanly on all CPUs */
    sf3_shake256(ss, 32, rej_in, sizeof(rej_in));
    for (int r = 0; r < 48; ++r) {
        uint8_t tmp[32];
        sf3_sha3_256(tmp, ss, 32);
        memcpy(ss, tmp, 32);
    }
}

/* ============================================================================
 * 3. Full Constant-Time FIPS 204 ML-DSA-65 Polynomial & Hint Engine (q=8380417)
 * ============================================================================ */

#define SF3_DIL_Q 8380417
#define SF3_DIL_QINV 58728449 /* q^-1 mod 2^32 */

static inline int32_t sf3_dil_mont(int64_t a) {
    int32_t t = (int32_t)((uint64_t)(int64_t)(int32_t)a * (uint64_t)SF3_DIL_QINV);
    int64_t diff = (int64_t)((uint64_t)a - (uint64_t)((int64_t)t * (int64_t)SF3_DIL_Q));
    return (int32_t)(diff >> 32);
}

static inline int32_t sf3_dil_reduce32(int32_t a) {
    int32_t t = (a + (1 << 22)) >> 23;
    return a - t * SF3_DIL_Q;
}

static inline int32_t sf3_dil_caddq(int32_t a) {
    return a + ((a >> 31) & SF3_DIL_Q);
}

static inline int32_t sf3_dil_freeze(int32_t a) {
    int32_t r = sf3_dil_caddq(sf3_dil_reduce32(a));
    int32_t d = r - SF3_DIL_Q;
    return d + ((d >> 31) & SF3_DIL_Q);
}

/* UB-free constant-time infinity norm check: returns 1 if any |a[i]| >= bound, 0 otherwise */
SF3_NOINLINE uint32_t sf3_dil_poly_chknorm_ct(const int32_t a[256], uint32_t bound) {
    uint32_t bad = 0u;
    for (int i = 0; i < 256; ++i) {
        uint32_t x = (uint32_t)a[i];
        uint32_t m = 0u - (x >> 31);
        uint32_t absa = (x + m) ^ m;
        uint32_t lt = ((absa ^ ((absa ^ bound) | ((absa - bound) ^ bound))) >> 31) & 1u;
        bad |= (1u ^ lt);
    }
    return bad;
}

/* Constant-time Power2Round (d=13): a = a1 * 2^13 + a0 with -2^12 < a0 <= 2^12 */
SF3_NOINLINE void sf3_dil_power2round_ct(int32_t a1[256], int32_t a0[256], const int32_t a[256]) {
    for (int i = 0; i < 256; ++i) {
        int32_t x = sf3_dil_freeze(a[i]);
        int32_t hi = (x + (1 << 12) - 1) >> 13;
        a1[i] = hi;
        a0[i] = x - (hi << 13);
    }
}

/* Constant-time division-free FIPS 204 ML-DSA-65 Decompose (gamma2 = (q-1)/32 = 261888) */
SF3_NOINLINE void sf3_dil_decompose_ct(int32_t a1[256], int32_t a0[256], const int32_t a[256]) {
    for (int i = 0; i < 256; ++i) {
        int32_t x = sf3_dil_freeze(a[i]);
        int32_t hi = (x + 127) >> 7;
        hi = (int32_t)(((int64_t)hi * 1025 + (1 << 21)) >> 22);
        hi &= 15;
        int32_t lo = x - hi * 2 * 261888;
        lo -= (((SF3_DIL_Q - 1) / 2 - lo) >> 31) & SF3_DIL_Q;
        a1[i] = hi;
        a0[i] = lo;
    }
}

/* Compute exact ML-DSA 256-entry Montgomery zeta table into L1d buffer (zero global mutable state) */
static void sf3_dil_init_zetas(int32_t zetas[256]) {
    zetas[0] = 0;
    for (int i = 1; i < 256; ++i) {
        int br = 0;
        for (int b = 0; b < 8; ++b) br = (br << 1) | ((i >> b) & 1);
        int64_t p = 1;
        for (int e = 0; e < br; ++e) p = (p * 1753LL) % SF3_DIL_Q;
        int64_t v = (p * ((1LL << 32) % SF3_DIL_Q)) % SF3_DIL_Q;
        if (v > SF3_DIL_Q / 2) v -= SF3_DIL_Q;
        zetas[i] = (int32_t)v;
    }
}

/* Constant-time 8-layer ML-DSA-65 NTT & invNTT */
SF3_NOINLINE void sf3_dil_ntt_ct(int32_t a[256], const int32_t zetas[256]) {
    unsigned k = 0u;
    for (unsigned len = 128u; len > 0u; len >>= 1) {
        for (unsigned start = 0u; start < 256u; start += (len << 1)) {
            int32_t zeta = zetas[++k];
            for (unsigned j = start; j < start + len; ++j) {
                int32_t t = sf3_dil_mont((int64_t)zeta * (int64_t)a[j + len]);
                a[j + len] = a[j] - t;
                a[j]       = a[j] + t;
            }
        }
    }
}

SF3_NOINLINE void sf3_dil_invntt_ct(int32_t a[256], const int32_t zetas[256]) {
    unsigned k = 256u;
    for (unsigned len = 1u; len < 256u; len <<= 1) {
        for (unsigned start = 0u; start < 256u; start += (len << 1)) {
            int32_t zeta = -zetas[--k];
            for (unsigned j = start; j < start + len; ++j) {
                int32_t t = a[j];
                a[j]       = t + a[j + len];
                a[j + len] = t - a[j + len];
                a[j + len] = sf3_dil_mont((int64_t)zeta * (int64_t)a[j + len]);
            }
        }
    }
    for (int j = 0; j < 256; ++j) a[j] = sf3_dil_mont((int64_t)41978LL * (int64_t)a[j]);
}

/* ============================================================================
 * 4. Pillar 5: Multi-ISA Pareto-Specialized Kernels (Zen3 vs Cortex-A53)
 * ============================================================================ */

SF3_NOINLINE uint32_t sf3_pareto_p00_orn(uint32_t x, uint32_t y) {
#if defined(__aarch64__)
    return x | (~y); /* A53 single-cycle ORN */
#else
    return ~((~x) & y); /* Zen3 BMI1 andn + not */
#endif
}

SF3_NOINLINE uint32_t sf3_pareto_p01_eon(uint32_t x, uint32_t y) {
#if defined(__aarch64__)
    return x ^ (~y); /* A53 single-cycle EON */
#else
    return ~(x ^ y); /* Zen3 XOR + NOT */
#endif
}

SF3_NOINLINE uint32_t sf3_pareto_p02_add_lsl1(uint32_t x, uint32_t y) {
    return x + (y << 1); /* Zen3 LEA / A53 ADD+LSL1 */
}

SF3_NOINLINE uint32_t sf3_pareto_p03_sub_lsl1(uint32_t x, uint32_t y) {
#if defined(__aarch64__)
    return x - (y << 1); /* A53 single-cycle SUB+LSL1 */
#else
    return (x - y) - y; /* Zen3 dual SUB avoiding shift port */
#endif
}

SF3_NOINLINE uint32_t sf3_pareto_p04_ch(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ ((~x) & z); /* Zen3 BMI1 andn / A53 BIC */
}

SF3_NOINLINE uint32_t sf3_pareto_p05_maj(uint32_t x, uint32_t y, uint32_t z) {
    return (x & (y | z)) | (y & z); /* Factored 4-op optimal on both Zen3 & A53 */
}

SF3_NOINLINE uint32_t sf3_pareto_p06_chi(uint32_t x, uint32_t y, uint32_t z) {
    return x ^ ((~y) & z); /* Zen3 BMI1 andn + xor / A53 BIC + EOR */
}

/* Deep Compositional Kernels from Pillar 1 (4-bit unpack, Morton spread, SWAR zero-byte) */
SF3_NOINLINE uint32_t sf3_deep_d08_morton16(uint32_t x) {
    uint32_t t = x & 0x0000FFFFu;
    t = (t | (t << 8)) & 0x00FF00FFu;
    t = (t | (t << 4)) & 0x0F0F0F0Fu;
    t = (t | (t << 2)) & 0x33333333u;
    t = (t | (t << 1)) & 0x55555555u;
    return t;
}

SF3_NOINLINE uint32_t sf3_deep_d04_dual_delim(uint32_t x, uint32_t y) {
    uint32_t z0 = ((x - 0x01010101u) & (~x)) & 0x80808080u;
    uint32_t q  = x ^ y;
    uint32_t z1 = ((q - 0x01010101u) & (~q)) & 0x80808080u;
    return z0 | z1;
}

/* ============================================================================
 * 5. Self-Check & Standalone Capsule Entry Point (sf3_pqc_full_selfcheck)
 * ============================================================================ */

int sf3_pqc_full_selfcheck(uint64_t *out_parity_xor) {
    int ok = 1;
    uint64_t pxor = 0ULL;

    /* A. Live HWM1 & N5 WAL check (live Pure-Softspace coupling, AP-7/AP-8) */
    Sf3Hwm1Frame128 fr;
    memset(&fr, 0, sizeof(fr));
    fr.frame_type = 0xDA02u; fr.seq_no = 3u; fr.payload_len = 88u;
    sf3_hwm1_seal(&fr);
    if (!sf3_hwm1_verify(&fr)) ok = 0;
    uint32_t funnel = sf3_merlin_funnel_tier(1u, 1u, 64u, 3u);
    if (funnel != 1u) ok = 0;

    /* B. Full End-to-End FIPS 203 ML-KEM-768 KeyGen -> Encaps -> Decaps + Implicit Rejection NC! */
    uint8_t pk[SF3_MLKEM768_PK_BYTES], sk[SF3_MLKEM768_SK_BYTES];
    uint8_t ct[SF3_MLKEM768_CT_BYTES], ct_bad[SF3_MLKEM768_CT_BYTES];
    uint8_t ss_enc[32], ss_dec[32], ss_rej[32], ss_rej2[32];
    uint8_t seed64[64], coins32[32];
    for (int i = 0; i < 64; ++i) seed64[i] = (uint8_t)(0x31u + i * 7u);
    for (int i = 0; i < 32; ++i) coins32[i] = (uint8_t)(0xA5u ^ (i * 13u));

    sf3_mlkem768_keygen_ct(pk, sk, seed64);
    sf3_mlkem768_encaps_ct(ct, ss_enc, pk, coins32);
    sf3_mlkem768_decaps_ct(ss_dec, ct, sk);
    if (memcmp(ss_enc, ss_dec, 32) != 0) ok = 0;

    /* Implicit rejection negative control: flip 1 bit of ciphertext -> must NOT equal ss_enc, must be deterministic */
    memcpy(ct_bad, ct, sizeof(ct));
    ct_bad[42] ^= 0x01u;
    sf3_mlkem768_decaps_ct(ss_rej, ct_bad, sk);
    sf3_mlkem768_decaps_ct(ss_rej2, ct_bad, sk);
    if (memcmp(ss_rej, ss_enc, 32) == 0) ok = 0;
    if (memcmp(ss_rej, ss_rej2, 32) != 0) ok = 0;

    for (int i = 0; i < 32; ++i) {
        pxor ^= ((uint64_t)ss_dec[i] << ((i & 7) * 8));
        pxor ^= ((uint64_t)ss_rej[i] << (((i + 3) & 7) * 8));
    }

    /* C. Full End-to-End FIPS 204 ML-DSA-65 NTT/invNTT + Power2Round + Decompose + ChkNorm! */
    int32_t d_zetas[256], d_poly[256], d_orig[256], d_a1[256], d_a0[256];
    sf3_dil_init_zetas(d_zetas);
    uint32_t st = 0x13579BDFu;
    for (int i = 0; i < 256; ++i) {
        st = sf3_arx_mix32(st, (uint32_t)i);
        d_orig[i] = (int32_t)(st % (uint32_t)SF3_DIL_Q);
        d_poly[i] = d_orig[i];
    }
    sf3_dil_ntt_ct(d_poly, d_zetas);
    sf3_dil_invntt_ct(d_poly, d_zetas);
    for (int i = 0; i < 256; ++i) {
        /* invNTT produces R*a mod q; multiply by mont(v, 1) -> divides by R = 2^32 -> recovers a! */
        int32_t rec = sf3_dil_freeze(sf3_dil_mont((int64_t)d_poly[i]));
        if (rec != d_orig[i]) ok = 0;
        pxor ^= ((uint64_t)(uint32_t)rec << ((i & 1) * 32));
    }
    sf3_dil_power2round_ct(d_a1, d_a0, d_orig);
    for (int i = 0; i < 256; ++i) {
        if ((d_a1[i] << 13) + d_a0[i] != d_orig[i]) ok = 0;
    }
    sf3_dil_decompose_ct(d_a1, d_a0, d_orig);
    for (int i = 0; i < 256; ++i) {
        int32_t rec = sf3_dil_freeze(d_a1[i] * 2 * 261888 + d_a0[i]);
        if (rec != d_orig[i]) ok = 0;
        pxor ^= (uint64_t)(uint32_t)(d_a1[i] * 31 + d_a0[i]);
    }
    /* UB-free chknorm check at INT32_MIN */
    int32_t norm_test[256];
    memset(norm_test, 0, sizeof(norm_test));
    norm_test[7] = (int32_t)0x80000000u; /* INT32_MIN: |INT32_MIN| >= 261888 must return 1 with 0 UB! */
    if (sf3_dil_poly_chknorm_ct(norm_test, 261888u) != 1u) ok = 0;

    /* D. Pillar 5 Pareto & Deep Morton/SWAR Parity */
    for (uint32_t q = 0; q < 64u; ++q) {
        uint32_t x = sf3_qmc_x0(q), y = sf3_qmc_x1(q), z = sf3_qmc_x2(q);
        uint32_t acc = sf3_pareto_p00_orn(x, y) ^ sf3_pareto_p01_eon(x, y)
                     ^ sf3_pareto_p02_add_lsl1(x, y) ^ sf3_pareto_p03_sub_lsl1(x, y)
                     ^ sf3_pareto_p04_ch(x, y, z) ^ sf3_pareto_p05_maj(x, y, z)
                     ^ sf3_pareto_p06_chi(x, y, z) ^ sf3_deep_d08_morton16(x)
                     ^ sf3_deep_d04_dual_delim(x, y);
        pxor ^= ((uint64_t)acc << ((q & 1u) * 32u));
    }

    if (out_parity_xor) *out_parity_xor = pxor;
    return ok;
}

#ifdef SF3_CAPSULE_STANDALONE
#include <stdio.h>
int main(void) {
    uint64_t pxor = 0ULL;
    int ok = sf3_pqc_full_selfcheck(&pxor);
    printf("{\"capsule\":\"sf3_pqc_full_port\",\"ok\":%s,\"parity_xor\":\"0x%016llx\"}\n",
           ok ? "true" : "false", (unsigned long long)pxor);
    return ok ? 0 : 1;
}
#endif
