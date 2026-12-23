/*
 * softtriad_core.c - Shared Pure-softspace / softerspace C11 Implementation
 *
 * Strictly zero-warning under:
 *   cc -O3 -march=native -std=c11 -fopenmp -Wall -Wextra -Werror
 */
#define _POSIX_C_SOURCE 200809L
#include "softtriad_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ============================================================================
 * 1. Timing, /proc/self/io 0 B Hot-Disk Audit, PeakRSS & PRNG
 * ============================================================================ */
double st_now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}

int st_read_proc_io_write_bytes(uint64_t *out_bytes) {
    if (!out_bytes) return -1;
    *out_bytes = 0;
    FILE *f = fopen("/proc/self/io", "r");
    if (!f) return -1;
    char line[256];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "write_bytes:", 12) == 0) {
            char *p = line + 12;
            while (*p == ' ' || *p == '\t') p++;
            char *end = NULL;
            unsigned long long v = strtoull(p, &end, 10);
            if (end != p) {
                *out_bytes = (uint64_t)v;
                found = 1;
            }
            break;
        }
    }
    fclose(f);
    return found ? 0 : -1;
}

uint64_t st_read_peak_rss_kb(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return 0;
    char line[256];
    uint64_t kb = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmHWM:", 6) == 0) {
            kb = (uint64_t)strtoull(line + 6, NULL, 10);
            break;
        }
    }
    fclose(f);
    return kb;
}

uint64_t st_splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

static inline uint32_t rotl32(uint32_t x, uint32_t r) { return (x << r) | (x >> (32u - r)); }
static inline uint32_t rotr32(uint32_t x, uint32_t r) { return (x >> r) | (x << (32u - r)); }
static inline uint64_t rotl64(uint64_t x, uint32_t r) { return (x << r) | (x >> (64u - r)); }

static inline uint64_t load_le64(const uint8_t *p) {
    return (uint64_t)p[0]
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48)
         | ((uint64_t)p[7] << 56);
}

static inline void store_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (8 * i)) & 0xFFu);
}

static inline uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

/* ============================================================================
 * 2. SHA-256 & SipHash-2-4-128 (Zero-LUT AP-4 Compliant)
 * ============================================================================ */
uint32_t st_sha256_k(uint32_t i) {
    switch (i) {
        case  0: return 0x428a2f98u; case  1: return 0x71374491u; case  2: return 0xb5c0fbcfu; case  3: return 0xe9b5dba5u;
        case  4: return 0x3956c25bu; case  5: return 0x59f111f1u; case  6: return 0x923f82a4u; case  7: return 0xab1c5ed5u;
        case  8: return 0xd807aa98u; case  9: return 0x12835b01u; case 10: return 0x243185beu; case 11: return 0x550c7dc3u;
        case 12: return 0x72be5d74u; case 13: return 0x80deb1feu; case 14: return 0x9bdc06a7u; case 15: return 0xc19bf174u;
        case 16: return 0xe49b69c1u; case 17: return 0xefbe4786u; case 18: return 0x0fc19dc6u; case 19: return 0x240ca1ccu;
        case 20: return 0x2de92c6fu; case 21: return 0x4a7484aau; case 22: return 0x5cb0a9dcu; case 23: return 0x76f988dau;
        case 24: return 0x983e5152u; case 25: return 0xa831c66du; case 26: return 0xb00327c8u; case 27: return 0xbf597fc7u;
        case 28: return 0xc6e00bf3u; case 29: return 0xd5a79147u; case 30: return 0x06ca6351u; case 31: return 0x14292967u;
        case 32: return 0x27b70a85u; case 33: return 0x2e1b2138u; case 34: return 0x4d2c6dfcu; case 35: return 0x53380d13u;
        case 36: return 0x650a7354u; case 37: return 0x766a0abbu; case 38: return 0x81c2c92eu; case 39: return 0x92722c85u;
        case 40: return 0xa2bfe8a1u; case 41: return 0xa81a664bu; case 42: return 0xc24b8b70u; case 43: return 0xc76c51a3u;
        case 44: return 0xd192e819u; case 45: return 0xd6990624u; case 46: return 0xf40e3585u; case 47: return 0x106aa070u;
        case 48: return 0x19a4c116u; case 49: return 0x1e376c08u; case 50: return 0x2748774cu; case 51: return 0x34b0bcb5u;
        case 52: return 0x391c0cb3u; case 53: return 0x4ed8aa4au; case 54: return 0x5b9cca4fu; case 55: return 0x682e6ff3u;
        case 56: return 0x748f82eeu; case 57: return 0x78a5636fu; case 58: return 0x84c87814u; case 59: return 0x8cc70208u;
        case 60: return 0x90befffau; case 61: return 0xa4506cebu; case 62: return 0xbef9a3f7u; default: return 0xc67178f2u;
    }
}

static void sha256_block(uint32_t *h, const uint8_t *blk) {
    uint32_t w[16];
    for (int i = 0; i < 16; i++) w[i] = load_be32(blk + 4 * i);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t wi;
        if (i < 16) {
            wi = w[i];
        } else {
            uint32_t w15 = w[(i - 15) & 15];
            uint32_t w2  = w[(i - 2)  & 15];
            uint32_t s0  = rotr32(w15, 7) ^ rotr32(w15, 18) ^ (w15 >> 3);
            uint32_t s1  = rotr32(w2, 17) ^ rotr32(w2, 19) ^ (w2 >> 10);
            wi = w[i & 15] + s0 + w[(i - 7) & 15] + s1;
            w[i & 15] = wi;
        }
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = k + S1 + ch + st_sha256_k((uint32_t)i) + wi;
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        k = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += k;
}

void st_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    size_t pos = 0;
    while (len - pos >= 64u) {
        sha256_block(h, data + pos);
        pos += 64u;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - pos;
    if (rem > 0) memcpy(tail, data + pos, rem);
    tail[rem] = 0x80u;
    size_t pad_len = (rem < 56u) ? 64u : 128u;
    uint64_t bit_len = (uint64_t)len * 8ull;
    for (int i = 0; i < 8; i++) tail[pad_len - 1u - (size_t)i] = (uint8_t)((bit_len >> (8 * i)) & 0xFFu);
    sha256_block(h, tail);
    if (pad_len == 128u) sha256_block(h, tail + 64);
    for (int i = 0; i < 8; i++) store_be32(out + 4 * i, h[i]);
}

#define SIPROUND() do { \
    v0 += v1; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32); \
    v2 += v3; v3 = rotl64(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = rotl64(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32); \
} while (0)

void st_siphash24_128(const uint8_t key[16], const uint8_t *data, size_t len, uint8_t out[16]) {
    uint64_t k0 = load_le64(key);
    uint64_t k1 = load_le64(key + 8);
    uint64_t v0 = 0x736f6d6570736575ull ^ k0;
    uint64_t v1 = 0x646f72616e646f6dull ^ k1 ^ 0xeeull;
    uint64_t v2 = 0x6c7967656e657261ull ^ k0;
    uint64_t v3 = 0x7465646279746573ull ^ k1;

    size_t blocks = len / 8u;
    for (size_t i = 0; i < blocks; i++) {
        uint64_t m = load_le64(data + i * 8u);
        v3 ^= m;
        SIPROUND(); SIPROUND();
        v0 ^= m;
    }
    uint64_t b = ((uint64_t)len & 0xFFull) << 56;
    const uint8_t *rem = data + blocks * 8u;
    switch (len & 7u) {
        case 7: b |= ((uint64_t)rem[6]) << 48; /* fallthrough */
        case 6: b |= ((uint64_t)rem[5]) << 40; /* fallthrough */
        case 5: b |= ((uint64_t)rem[4]) << 32; /* fallthrough */
        case 4: b |= ((uint64_t)rem[3]) << 24; /* fallthrough */
        case 3: b |= ((uint64_t)rem[2]) << 16; /* fallthrough */
        case 2: b |= ((uint64_t)rem[1]) << 8;  /* fallthrough */
        case 1: b |= ((uint64_t)rem[0]);       /* fallthrough */
        default: break;
    }
    v3 ^= b;
    SIPROUND(); SIPROUND();
    v0 ^= b;

    v2 ^= 0xeeull;
    SIPROUND(); SIPROUND(); SIPROUND(); SIPROUND();
    uint64_t h0 = v0 ^ v1 ^ v2 ^ v3;
    v1 ^= 0xddull;
    SIPROUND(); SIPROUND(); SIPROUND(); SIPROUND();
    uint64_t h1 = v0 ^ v1 ^ v2 ^ v3;
    store_le64(out, h0);
    store_le64(out + 8, h1);
}

void st_hex_encode(const uint8_t *in, size_t len, char *out_hex) {
    for (size_t i = 0; i < len; i++) {
        uint8_t hi = (uint8_t)((in[i] >> 4) & 0xFu);
        uint8_t lo = (uint8_t)(in[i] & 0xFu);
        out_hex[2u * i]      = (hi < 10u) ? (char)('0' + hi) : (char)('a' + (hi - 10u));
        out_hex[2u * i + 1u] = (lo < 10u) ? (char)('0' + lo) : (char)('a' + (lo - 10u));
    }
    out_hex[2u * len] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int st_hex_decode(const char *hex, uint8_t *out, size_t expected_len) {
    if (!hex || !out) return -1;
    if (strlen(hex) != expected_len * 2u) return -1;
    for (size_t i = 0; i < expected_len; i++) {
        int hi = hex_nibble(hex[2u * i]);
        int lo = hex_nibble(hex[2u * i + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/* ============================================================================
 * 3. Pass-H Particle16 (56b + N3a trit + IMP-3 MAC32) & IMP-2 128-bit Seal
 * ============================================================================ */
static uint32_t arx_mac32(uint32_t a, uint32_t b, uint32_t c, uint32_t slot_idx, uint64_t key) {
    uint32_t k0 = (uint32_t)(key & 0xFFFFFFFFu);
    uint32_t k1 = (uint32_t)(key >> 32);
    uint32_t s0 = a ^ k0 ^ 0x9E3779B9u;
    uint32_t s1 = b ^ k1 ^ 0x85EBCA6Bu;
    uint32_t s2 = c ^ (slot_idx * 0xC2B2AE35u);
    for (int r = 0; r < 4; r++) {
        s0 += s1; s1 = rotl32(s1, 7) ^ s0;
        s1 += s2; s2 = rotl32(s2, 13) ^ s1;
        s2 += s0; s0 = rotl32(s0, 19) ^ s2;
        s0 ^= (uint32_t)(r + 1) * 0x27D4EB2Du;
    }
    return s0 ^ rotl32(s1, 11) ^ rotl32(s2, 23);
}

StParticle16 st_passh_encode_56b(uint64_t payload56, uint8_t n3a_trit, uint32_t slot_idx, uint64_t key) {
    uint64_t p56 = payload56 & 0x00FFFFFFFFFFFFFFull;
    uint8_t trit = (uint8_t)(n3a_trit % 3u);
    uint32_t m0 = (uint32_t)(p56 & 0x7FFFFFu);               /* 23 bits */
    uint32_t m1 = (uint32_t)((p56 >> 23) & 0x7FFFFFu);       /* 23 bits */
    uint32_t m2_lo = (uint32_t)((p56 >> 46) & 0x3FFu);       /* 10 bits */
    uint32_t parity = (uint32_t)(__builtin_popcount(m0) + __builtin_popcount(m1) + __builtin_popcount(m2_lo) + trit) & 1u;
    uint32_t m2 = m2_lo | ((uint32_t)trit << 10) | (parity << 12) | ((slot_idx & 0x3FFu) << 13);

    StParticle16 out;
    out.c0 = ST_PASSH_EXP_MASK | (m0 & ST_PASSH_MANT_MASK);
    out.c1 = ST_PASSH_EXP_MASK | (m1 & ST_PASSH_MANT_MASK);
    out.c2 = ST_PASSH_EXP_MASK | (m2 & ST_PASSH_MANT_MASK);
    out.c3 = arx_mac32(out.c0, out.c1, out.c2, slot_idx, key);
    return out;
}

int st_passh_decode_56b(StParticle16 p, uint32_t slot_idx, uint64_t key, uint64_t *out_payload56, uint8_t *out_trit) {
    if ((p.c0 & ~ST_PASSH_MANT_MASK) != ST_PASSH_EXP_MASK) return -1;
    if ((p.c1 & ~ST_PASSH_MANT_MASK) != ST_PASSH_EXP_MASK) return -1;
    if ((p.c2 & ~ST_PASSH_MANT_MASK) != ST_PASSH_EXP_MASK) return -1;
    if (p.c3 != arx_mac32(p.c0, p.c1, p.c2, slot_idx, key)) return -1;

    uint32_t m0 = p.c0 & ST_PASSH_MANT_MASK;
    uint32_t m1 = p.c1 & ST_PASSH_MANT_MASK;
    uint32_t m2 = p.c2 & ST_PASSH_MANT_MASK;
    uint32_t m2_lo = m2 & 0x3FFu;
    uint8_t  trit  = (uint8_t)((m2 >> 10) & 3u);
    uint32_t par   = (m2 >> 12) & 1u;
    uint32_t s_chk = (m2 >> 13) & 0x3FFu;
    if (trit > 2u || s_chk != (slot_idx & 0x3FFu)) return -1;
    uint32_t exp_par = (uint32_t)(__builtin_popcount(m0) + __builtin_popcount(m1) + __builtin_popcount(m2_lo) + trit) & 1u;
    if (par != exp_par) return -1;

    if (out_payload56) {
        *out_payload56 = (uint64_t)m0 | ((uint64_t)m1 << 23) | ((uint64_t)m2_lo << 46);
    }
    if (out_trit) *out_trit = trit;
    return 0;
}

/* Quotient-Preserving 128-Bit Bijective Seal (IMP-2): 4-round ARX Feistel */
static inline uint64_t seal_f(uint64_t x, uint64_t rk) {
    uint64_t z = x ^ rk;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = rotl64(z, 27) + 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

StParticle16 st_seal_v2_fwd(StParticle16 p, uint64_t epoch, uint64_t key) {
    uint64_t L = ((uint64_t)p.c0) | ((uint64_t)p.c1 << 32);
    uint64_t R = ((uint64_t)p.c2) | ((uint64_t)p.c3 << 32);
    uint64_t rk0 = key ^ (epoch * 0x9E3779B97F4A7C15ull);
    uint64_t rk1 = rotl64(rk0, 17) ^ 0xA0761D6478BD642Full;
    uint64_t rk2 = rotl64(rk1, 23) ^ 0xE7037ED1A0B428DBull;
    uint64_t rk3 = rotl64(rk2, 31) ^ 0x8EBC6AF09C88C6E3ull;

    L ^= seal_f(R, rk0);
    R ^= seal_f(L, rk1);
    L ^= seal_f(R, rk2);
    R ^= seal_f(L, rk3);

    StParticle16 out;
    out.c0 = (uint32_t)(L & 0xFFFFFFFFu);
    out.c1 = (uint32_t)(L >> 32);
    out.c2 = (uint32_t)(R & 0xFFFFFFFFu);
    out.c3 = (uint32_t)(R >> 32);
    return out;
}

StParticle16 st_seal_v2_inv(StParticle16 p, uint64_t epoch, uint64_t key) {
    uint64_t L = ((uint64_t)p.c0) | ((uint64_t)p.c1 << 32);
    uint64_t R = ((uint64_t)p.c2) | ((uint64_t)p.c3 << 32);
    uint64_t rk0 = key ^ (epoch * 0x9E3779B97F4A7C15ull);
    uint64_t rk1 = rotl64(rk0, 17) ^ 0xA0761D6478BD642Full;
    uint64_t rk2 = rotl64(rk1, 23) ^ 0xE7037ED1A0B428DBull;
    uint64_t rk3 = rotl64(rk2, 31) ^ 0x8EBC6AF09C88C6E3ull;

    R ^= seal_f(L, rk3);
    L ^= seal_f(R, rk2);
    R ^= seal_f(L, rk1);
    L ^= seal_f(R, rk0);

    StParticle16 out;
    out.c0 = (uint32_t)(L & 0xFFFFFFFFu);
    out.c1 = (uint32_t)(L >> 32);
    out.c2 = (uint32_t)(R & 0xFFFFFFFFu);
    out.c3 = (uint32_t)(R >> 32);
    return out;
}

/* ============================================================================
 * 4. dense88 (11 B/particle + 16b MAC) & SsVault Ordered Anti-Splice
 * ============================================================================ */
static uint16_t dense88_mac16(const uint8_t payload[11], uint8_t n3a_trit, uint16_t seq16, uint64_t key) {
    uint32_t w0 = (uint32_t)payload[0] | ((uint32_t)payload[1] << 8) | ((uint32_t)payload[2] << 16) | ((uint32_t)payload[3] << 24);
    uint32_t w1 = (uint32_t)payload[4] | ((uint32_t)payload[5] << 8) | ((uint32_t)payload[6] << 16) | ((uint32_t)payload[7] << 24);
    uint32_t w2 = (uint32_t)payload[8] | ((uint32_t)payload[9] << 8) | ((uint32_t)payload[10] << 16) | ((uint32_t)n3a_trit << 24);
    uint32_t m = arx_mac32(w0, w1, w2, (uint32_t)seq16, key ^ 0xD88100D881ull);
    return (uint16_t)((m ^ (m >> 16)) & 0xFFFFu);
}

StDense88 st_dense88_encode(const uint8_t payload[11], uint8_t n3a_trit, uint16_t seq16, uint64_t key) {
    StDense88 d;
    memcpy(d.payload, payload, 11);
    d.n3a_trit = (uint8_t)(n3a_trit % 3u);
    d.seq16    = seq16;
    d.mac16    = dense88_mac16(d.payload, d.n3a_trit, seq16, key);
    return d;
}

int st_dense88_decode(StDense88 d, uint16_t seq16, uint64_t key, uint8_t out_payload[11], uint8_t *out_trit) {
    if (d.n3a_trit > 2u || d.seq16 != seq16) return -1;
    if (d.mac16 != dense88_mac16(d.payload, d.n3a_trit, seq16, key)) return -1;
    if (out_payload) memcpy(out_payload, d.payload, 11);
    if (out_trit) *out_trit = d.n3a_trit;
    return 0;
}

void st_ssvault_seal(const uint8_t key[16], const void *slab, size_t count, size_t elem_size, uint64_t epoch, uint8_t out_tag[16]) {
    /* Chain ordered slot hashes so any swap, reorder, or cross-epoch splice fails closed */
    uint8_t acc[48];
    memset(acc, 0, sizeof(acc));
    store_le64(acc, (uint64_t)count);
    store_le64(acc + 8, (uint64_t)elem_size);
    store_le64(acc + 16, epoch);
    uint8_t running[32];
    st_sha256(acc, 24u, running);

    const uint8_t *bytes = (const uint8_t *)slab;
    uint8_t item_buf[64];
    for (size_t i = 0; i < count; i++) {
        uint8_t elem_hash[32];
        st_sha256(bytes + i * elem_size, elem_size, elem_hash);
        memcpy(item_buf, running, 32);
        memcpy(item_buf + 32, elem_hash, 24);
        store_le64(item_buf + 56, (uint64_t)i ^ epoch);
        st_sha256(item_buf, 64u, running);
    }
    st_siphash24_128(key, running, 32u, out_tag);
}

int st_ssvault_verify(const uint8_t key[16], const void *slab, size_t count, size_t elem_size, uint64_t epoch, const uint8_t tag[16]) {
    uint8_t calc[16];
    st_ssvault_seal(key, slab, count, elem_size, epoch, calc);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(calc[i] ^ tag[i]);
    return diff == 0 ? 0 : -1;
}

/* ============================================================================
 * 5. IMP-5 Coalescing Interval Free-List
 * ============================================================================ */
void st_freelist_init(StFreeList *fl, uint32_t total_slots) {
    memset(fl, 0, sizeof(*fl));
    fl->total_slots = total_slots;
    if (total_slots > 0) {
        fl->intervals[0].start = 0;
        fl->intervals[0].len   = total_slots;
        fl->count = 1;
    }
}

int st_freelist_alloc(StFreeList *fl, uint32_t len, uint32_t *out_start) {
    if (!fl || len == 0 || !out_start) return -1;
    for (size_t i = 0; i < fl->count; i++) {
        if (fl->intervals[i].len >= len) {
            *out_start = fl->intervals[i].start;
            fl->intervals[i].start += len;
            fl->intervals[i].len   -= len;
            fl->allocated_slots    += len;
            if (fl->intervals[i].len == 0) {
                for (size_t j = i + 1; j < fl->count; j++) {
                    fl->intervals[j - 1] = fl->intervals[j];
                }
                fl->count--;
            }
            return 0;
        }
    }
    return -1;
}

int st_freelist_free(StFreeList *fl, uint32_t start, uint32_t len) {
    if (!fl || len == 0 || start + len > fl->total_slots) return -1;
    if (fl->allocated_slots < len) return -1;
    size_t pos = 0;
    while (pos < fl->count && fl->intervals[pos].start < start) pos++;

    /* Reject double-free overlap */
    if (pos > 0 && fl->intervals[pos - 1].start + fl->intervals[pos - 1].len > start) return -1;
    if (pos < fl->count && start + len > fl->intervals[pos].start) return -1;

    int merge_left  = (pos > 0 && fl->intervals[pos - 1].start + fl->intervals[pos - 1].len == start);
    int merge_right = (pos < fl->count && start + len == fl->intervals[pos].start);

    if (merge_left && merge_right) {
        fl->intervals[pos - 1].len += len + fl->intervals[pos].len;
        for (size_t j = pos + 1; j < fl->count; j++) fl->intervals[j - 1] = fl->intervals[j];
        fl->count--;
    } else if (merge_left) {
        fl->intervals[pos - 1].len += len;
    } else if (merge_right) {
        fl->intervals[pos].start = start;
        fl->intervals[pos].len  += len;
    } else {
        if (fl->count >= ST_FREELIST_CAP) return -1;
        for (size_t j = fl->count; j > pos; j--) fl->intervals[j] = fl->intervals[j - 1];
        fl->intervals[pos].start = start;
        fl->intervals[pos].len   = len;
        fl->count++;
    }
    fl->allocated_slots -= len;
    return 0;
}

/* ============================================================================
 * 6. W10N5Frame Sparse XOR Speculative Rollback
 * ============================================================================ */
void st_n5_begin(StN5Frame *f, uint64_t parent_epoch) {
    f->count        = 0;
    f->parent_epoch = parent_epoch;
    f->overflowed   = 0;
}

int st_n5_write_particle(StN5Frame *f, StParticle16 *slab, uint32_t pid, StParticle16 new_val) {
    if (f->count >= ST_N5_FRAME_CAP) {
        f->overflowed = 1;
        return -1;
    }
    StParticle16 old_val = slab[pid];
    StParticle16 xmask;
    xmask.c0 = old_val.c0 ^ new_val.c0;
    xmask.c1 = old_val.c1 ^ new_val.c1;
    xmask.c2 = old_val.c2 ^ new_val.c2;
    xmask.c3 = old_val.c3 ^ new_val.c3;
    f->deltas[f->count].pid      = pid;
    f->deltas[f->count].xor_mask = xmask;
    f->count++;
    slab[pid] = new_val;
    return 0;
}

void st_n5_unfold_exact(StN5Frame *f, StParticle16 *slab) {
    for (size_t i = f->count; i > 0; i--) {
        uint32_t pid = f->deltas[i - 1].pid;
        StParticle16 m = f->deltas[i - 1].xor_mask;
        slab[pid].c0 ^= m.c0;
        slab[pid].c1 ^= m.c1;
        slab[pid].c2 ^= m.c2;
        slab[pid].c3 ^= m.c3;
    }
    f->count      = 0;
    f->overflowed = 0;
}

/* ============================================================================
 * 7. Highwayman Canonical Egress Quartet & SL(2, F_65521) Algebra
 * ============================================================================ */
void st_daat_seal(StDaatSep20 *d, uint8_t tag, uint8_t arity, uint32_t ref_id, uint32_t epoch, uint32_t rel_code, uint64_t key) {
    d->magic    = ST_MAGIC_DAAT;
    d->tag      = tag;
    d->arity    = arity;
    d->ref_id   = ref_id;
    d->epoch    = epoch;
    d->rel_code = rel_code;
    uint32_t hdr = (uint32_t)d->magic | ((uint32_t)d->tag << 16) | ((uint32_t)d->arity << 24);
    d->mac32 = arx_mac32(hdr, d->ref_id, d->epoch ^ rotl32(d->rel_code, 7), d->rel_code, key ^ 0xDA02DA02ull);
}

int st_daat_verify(const StDaatSep20 *d, uint64_t key) {
    if (d->magic != ST_MAGIC_DAAT) return -1;
    uint32_t hdr = (uint32_t)d->magic | ((uint32_t)d->tag << 16) | ((uint32_t)d->arity << 24);
    uint32_t exp = arx_mac32(hdr, d->ref_id, d->epoch ^ rotl32(d->rel_code, 7), d->rel_code, key ^ 0xDA02DA02ull);
    return (d->mac32 == exp) ? 0 : -1;
}

/* Fixed SL(2, F_65521) generator: M = [[2, 1], [1, 1]], det = 2*1 - 1*1 = 1 mod 65521 */
typedef struct { uint32_t a, b, c, d; } Sl2Mat;

static Sl2Mat sl2_mul(Sl2Mat x, Sl2Mat y) {
    const uint32_t P = ST_SL2_PRIME;
    Sl2Mat r;
    r.a = (uint32_t)(((uint64_t)x.a * y.a + (uint64_t)x.b * y.c) % P);
    r.b = (uint32_t)(((uint64_t)x.a * y.b + (uint64_t)x.b * y.d) % P);
    r.c = (uint32_t)(((uint64_t)x.c * y.a + (uint64_t)x.d * y.c) % P);
    r.d = (uint32_t)(((uint64_t)x.c * y.b + (uint64_t)x.d * y.d) % P);
    return r;
}

static Sl2Mat sl2_inv(Sl2Mat x) {
    const uint32_t P = ST_SL2_PRIME;
    Sl2Mat r;
    r.a = x.d % P;
    r.b = (P - (x.b % P)) % P;
    r.c = (P - (x.c % P)) % P;
    r.d = x.a % P;
    return r;
}

static Sl2Mat sl2_pow(Sl2Mat base, uint32_t e) {
    Sl2Mat res = {1u, 0u, 0u, 1u};
    Sl2Mat cur = base;
    while (e > 0) {
        if (e & 1u) res = sl2_mul(res, cur);
        cur = sl2_mul(cur, cur);
        e >>= 1u;
    }
    return res;
}

void st_sl2_step(uint16_t *q, uint16_t *p, uint16_t a, uint16_t b, uint16_t c, uint16_t d) {
    const uint32_t P = ST_SL2_PRIME;
    uint32_t nq = (uint32_t)(((uint64_t)a * (*q) + (uint64_t)b * (*p)) % P);
    uint32_t np = (uint32_t)(((uint64_t)c * (*q) + (uint64_t)d * (*p)) % P);
    *q = (uint16_t)nq;
    *p = (uint16_t)np;
}

void st_sl2_inv_step(uint16_t *q, uint16_t *p, uint16_t a, uint16_t b, uint16_t c, uint16_t d) {
    Sl2Mat inv = sl2_inv((Sl2Mat){a, b, c, d});
    st_sl2_step(q, p, (uint16_t)inv.a, (uint16_t)inv.b, (uint16_t)inv.c, (uint16_t)inv.d);
}

void st_sl2_pow_step(uint16_t *q, uint16_t *p, uint16_t a, uint16_t b, uint16_t c, uint16_t d, int32_t steps) {
    Sl2Mat base = {a, b, c, d};
    uint32_t mag = (steps < 0) ? (uint32_t)(-(int64_t)steps) : (uint32_t)steps;
    if (steps < 0) base = sl2_inv(base);
    Sl2Mat m = sl2_pow(base, mag);
    st_sl2_step(q, p, (uint16_t)m.a, (uint16_t)m.b, (uint16_t)m.c, (uint16_t)m.d);
}

void st_hwm1_sl2_seal(StHwm1Sl2_88 *h, int32_t signed_epoch, uint16_t q0, uint16_t p0,
                      uint64_t policy_u64, uint64_t wave_id, const uint8_t state_root[32],
                      uint64_t mac_key, const uint8_t sip_key[16]) {
    memset(h, 0, sizeof(*h));
    h->magic        = ST_MAGIC_HWM1;
    h->signed_epoch = signed_epoch;
    Sl2Mat gen = {2u, 1u, 1u, 1u};
    uint32_t mag = (signed_epoch < 0) ? (uint32_t)(-(int64_t)signed_epoch) : (uint32_t)signed_epoch;
    Sl2Mat m = sl2_pow((signed_epoch < 0) ? sl2_inv(gen) : gen, mag);
    uint16_t q = (uint16_t)(q0 % ST_SL2_PRIME);
    uint16_t p = (uint16_t)(p0 % ST_SL2_PRIME);
    st_sl2_step(&q, &p, (uint16_t)m.a, (uint16_t)m.b, (uint16_t)m.c, (uint16_t)m.d);
    h->sl2_q = q;
    h->sl2_p = p;
    h->sl2_a = (uint16_t)m.a;
    h->sl2_b = (uint16_t)m.b;
    h->sl2_c = (uint16_t)m.c;
    h->sl2_d = (uint16_t)m.d;
    h->policy_u64 = policy_u64;
    h->wave_id    = wave_id;
    memcpy(h->state_root, state_root, 32);

    uint32_t w0 = h->magic ^ (uint32_t)h->signed_epoch;
    uint32_t w1 = ((uint32_t)h->sl2_q << 16) | h->sl2_p;
    uint32_t w2 = ((uint32_t)h->sl2_a << 16) | h->sl2_d;
    uint32_t w3 = (uint32_t)(policy_u64 ^ (policy_u64 >> 32) ^ wave_id ^ (wave_id >> 32));
    h->mac32 = arx_mac32(w0, w1, w2, w3, mac_key ^ 0x48574D31ull);

    st_siphash24_128(sip_key, (const uint8_t *)h, offsetof(StHwm1Sl2_88, siphash128), h->siphash128);
}

int st_hwm1_sl2_verify(const StHwm1Sl2_88 *h, uint64_t mac_key, const uint8_t sip_key[16]) {
    if (h->magic != ST_MAGIC_HWM1) return -1;
    const uint32_t P = ST_SL2_PRIME;
    if (h->sl2_q >= P || h->sl2_p >= P || h->sl2_a >= P || h->sl2_b >= P || h->sl2_c >= P || h->sl2_d >= P) {
        return -1;
    }
    int64_t det = ((int64_t)h->sl2_a * h->sl2_d - (int64_t)h->sl2_b * h->sl2_c) % (int64_t)P;
    if (det < 0) det += (int64_t)P;
    if (det != 1) return -1;

    uint32_t w0 = h->magic ^ (uint32_t)h->signed_epoch;
    uint32_t w1 = ((uint32_t)h->sl2_q << 16) | h->sl2_p;
    uint32_t w2 = ((uint32_t)h->sl2_a << 16) | h->sl2_d;
    uint32_t w3 = (uint32_t)(h->policy_u64 ^ (h->policy_u64 >> 32) ^ h->wave_id ^ (h->wave_id >> 32));
    if (h->mac32 != arx_mac32(w0, w1, w2, w3, mac_key ^ 0x48574D31ull)) return -1;

    uint8_t calc[16];
    st_siphash24_128(sip_key, (const uint8_t *)h, offsetof(StHwm1Sl2_88, siphash128), calc);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(calc[i] ^ h->siphash128[i]);
    return diff == 0 ? 0 : -1;
}

void st_hwm1_oracle_seal(StHwm1Oracle160 *o, uint32_t flags, uint64_t epoch,
                         const uint8_t dk_chain[32], const uint8_t prev_hash[32],
                         const uint8_t world_root[32], const uint8_t payload_merkle16[32],
                         const uint8_t sip_key[16]) {
    memset(o, 0, sizeof(*o));
    o->magic = ST_MAGIC_HWMO;
    o->flags = flags;
    o->epoch = epoch;
    memcpy(o->dk_chain, dk_chain, 32);
    memcpy(o->prev_hash, prev_hash, 32);
    memcpy(o->world_root, world_root, 32);
    memcpy(o->payload_merkle16, payload_merkle16, 32);
    st_siphash24_128(sip_key, (const uint8_t *)o, offsetof(StHwm1Oracle160, siphash128), o->siphash128);
}

int st_hwm1_oracle_verify(const StHwm1Oracle160 *o, const uint8_t sip_key[16]) {
    if (o->magic != ST_MAGIC_HWMO) return -1;
    uint8_t calc[16];
    st_siphash24_128(sip_key, (const uint8_t *)o, offsetof(StHwm1Oracle160, siphash128), calc);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(calc[i] ^ o->siphash128[i]);
    return diff == 0 ? 0 : -1;
}

static void merkle16_root(const uint8_t (*leaves)[32], uint8_t *out_root) {
    uint8_t lvl[512];
    memcpy(lvl, leaves, 512u);
    for (int width = 16; width > 1; width >>= 1) {
        for (int i = 0; i < width / 2; i++) {
            uint8_t pair[64];
            memcpy(pair, lvl + (size_t)(2 * i) * 32u, 32u);
            memcpy(pair + 32, lvl + (size_t)(2 * i + 1) * 32u, 32u);
            st_sha256(pair, 64u, lvl + (size_t)i * 32u);
        }
    }
    memcpy(out_root, lvl, 32u);
}

void st_ssz2_seal(StSsz2_728 *s, uint64_t addressable_cells, uint64_t pruned_n3a,
                  uint64_t collapsed_n6, uint64_t evaluated_exact,
                  const uint8_t shard_roots[16][32], const uint8_t track_digest[32],
                  const uint8_t model_root[32], const uint8_t safety_tag[32],
                  const uint8_t merkle_meta[32], const uint8_t sip_key[16]) {
    memset(s, 0, sizeof(*s));
    s->magic             = ST_MAGIC_SSZ2;
    s->shard_groups      = 16u;
    s->addressable_cells = addressable_cells;
    s->pruned_n3a        = pruned_n3a;
    s->collapsed_n6      = collapsed_n6;
    s->evaluated_exact   = evaluated_exact;
    memcpy(s->shard_roots, shard_roots, sizeof(s->shard_roots));
    merkle16_root(s->shard_roots, s->global_root);
    memcpy(s->track_digest, track_digest, 32);
    memcpy(s->model_root, model_root, 32);
    memcpy(s->safety_tag, safety_tag, 32);
    memcpy(s->merkle_meta, merkle_meta, 32);
    st_siphash24_128(sip_key, (const uint8_t *)s, offsetof(StSsz2_728, siphash128), s->siphash128);
}

int st_ssz2_verify(const StSsz2_728 *s, const uint8_t sip_key[16]) {
    if (s->magic != ST_MAGIC_SSZ2 || s->shard_groups != 16u) return -1;
    if (s->pruned_n3a + s->collapsed_n6 + s->evaluated_exact > s->addressable_cells) return -1;
    uint8_t calc_root[32];
    merkle16_root(s->shard_roots, calc_root);
    if (memcmp(calc_root, s->global_root, 32) != 0) return -1;
    uint8_t calc[16];
    st_siphash24_128(sip_key, (const uint8_t *)s, offsetof(StSsz2_728, siphash128), calc);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(calc[i] ^ s->siphash128[i]);
    return diff == 0 ? 0 : -1;
}

/* ============================================================================
 * 8. 16 KiB L1d Wait-Free RCU Blackboard (0 B IPC)
 * ============================================================================ */
void st_rcu_init(StRcuBlackboard256 *bb) {
    memset(bb, 0, sizeof(*bb));
    for (uint32_t i = 0; i < ST_RCU_TOTAL_SHARDS; i++) {
        bb->shards[i].shard_id = i;
    }
}

void st_rcu_publish_shard(StRcuBlackboard256 *bb, uint32_t shard_id, uint32_t division_id,
                          uint64_t completed_waves, uint64_t quorum_q16, uint64_t phi_q16,
                          uint64_t witness_u64, uint32_t n3a_trit, uint32_t phase_id,
                          const uint8_t hwm_prefix[16]) {
    StRcuShard64 *sh = &bb->shards[shard_id & (ST_RCU_TOTAL_SHARDS - 1u)];
    sh->division_id = division_id;
    if (hwm_prefix) memcpy(sh->hwm88_prefix, hwm_prefix, 16);
    __atomic_store_n(&sh->quorum_signal_q16, quorum_q16, __ATOMIC_RELAXED);
    __atomic_store_n(&sh->hydrostatic_phi_q16, phi_q16, __ATOMIC_RELAXED);
    __atomic_store_n(&sh->best_witness_u64, witness_u64, __ATOMIC_RELAXED);
    __atomic_store_n(&sh->n3a_trit, n3a_trit, __ATOMIC_RELAXED);
    __atomic_store_n(&sh->phase_id, phase_id, __ATOMIC_RELAXED);
    __atomic_store_n(&sh->completed_waves, completed_waves, __ATOMIC_RELEASE);
    __atomic_fetch_add(&bb->global_epoch, 1ull, __ATOMIC_RELEASE);
}

/* ============================================================================
 * 9. frac 64-Bit Fibonacci Zeckendorf (92 Fib bits -> full uint64_t / 10^15 B) & Skilling 3D Hilbert
 * ============================================================================ */
#define ST_FIB_COUNT 92

static void st_build_fib_local(uint64_t fib[ST_FIB_COUNT]) {
    fib[0] = 1ull;
    fib[1] = 2ull;
    for (int i = 2; i < ST_FIB_COUNT; i++) {
        fib[i] = fib[i - 1] + fib[i - 2];
    }
}

StZeck128 st_zeck_encode(uint64_t n) {
    uint64_t fib[ST_FIB_COUNT];
    st_build_fib_local(fib);
    StZeck128 z = {0ull, 0u};
    for (int i = ST_FIB_COUNT - 1; i >= 0; i--) {
        if (fib[i] <= n) {
            n -= fib[i];
            if (i < 64) z.lo |= (1ull << i);
            else        z.hi |= (1u << (i - 64));
        }
    }
    return z;
}

uint64_t st_zeck_decode(StZeck128 z) {
    uint64_t fib[ST_FIB_COUNT];
    st_build_fib_local(fib);
    uint64_t n = 0;
    for (int i = 0; i < 64; i++) {
        if (z.lo & (1ull << i)) n += fib[i];
    }
    for (int i = 64; i < ST_FIB_COUNT; i++) {
        if (z.hi & (1u << (i - 64))) n += fib[i];
    }
    return n;
}

int st_zeck_valid_nonadjacent(StZeck128 z) {
    if ((z.lo & (z.lo << 1)) != 0ull) return 0;
    if ((z.hi & (z.hi << 1)) != 0u)   return 0;
    if (((z.lo >> 63) & 1ull) && (z.hi & 1u)) return 0;
    return 1;
}

uint64_t st_hilbert3d_key(uint32_t x, uint32_t y, uint32_t z) {
    /* 16-bit/axis Skilling transpose + Morton interleave (48-bit locality key) */
    uint32_t X[3] = {x & 0xFFFFu, y & 0xFFFFu, z & 0xFFFFu};
    uint32_t M = 1u << 15;
    for (uint32_t Q = M; Q > 1u; Q >>= 1u) {
        uint32_t P = Q - 1u;
        for (int i = 0; i < 3; i++) {
            if (X[i] & Q) {
                X[0] ^= P;
            } else {
                uint32_t t = (X[0] ^ X[i]) & P;
                X[0] ^= t;
                X[i] ^= t;
            }
        }
    }
    for (int i = 1; i < 3; i++) X[i] ^= X[i - 1];
    uint32_t t = 0;
    for (uint32_t Q = M; Q > 1u; Q >>= 1u) {
        if (X[2] & Q) t ^= Q - 1u;
    }
    for (int i = 0; i < 3; i++) X[i] ^= t;

    uint64_t key = 0;
    for (int b = 15; b >= 0; b--) {
        key = (key << 3)
            | (((uint64_t)((X[0] >> b) & 1u)) << 2)
            | (((uint64_t)((X[1] >> b) & 1u)) << 1)
            | ((uint64_t)((X[2] >> b) & 1u));
    }
    return key;
}

uint32_t st_b1_4b_hamming256(const uint64_t a[4], const uint64_t b[4]) {
    return (uint32_t)(__builtin_popcountll(a[0] ^ b[0])
                    + __builtin_popcountll(a[1] ^ b[1])
                    + __builtin_popcountll(a[2] ^ b[2])
                    + __builtin_popcountll(a[3] ^ b[3]));
}

/* ============================================================================
 * 10. Full Self-Test & Tamper-Catch Audit (Zero Hot Disk I/O)
 * ============================================================================ */
int st_core_run_audit(StCoreAuditReport *rep) {
    memset(rep, 0, sizeof(*rep));
    uint64_t io_before = 0, io_after = 0;
    st_read_proc_io_write_bytes(&io_before);

    const uint64_t key = 0x534F465454524941ull;
    const uint8_t sip_key[16] = {
        0x73,0x6f,0x66,0x74,0x74,0x72,0x69,0x61,0x64,0x5f,0x63,0x61,0x6e,0x6f,0x6e,0x32
    };

    /* 1. Pass-H 128/128 1-bit tamper catch */
    StParticle16 p0 = st_passh_encode_56b(0x123456789ABCDEull, 2u, 42u, key);
    uint64_t dec_p = 0; uint8_t dec_t = 0;
    if (st_passh_decode_56b(p0, 42u, key, &dec_p, &dec_t) != 0 || dec_p != 0x123456789ABCDEull || dec_t != 2u) {
        return -1;
    }
    for (int bit = 0; bit < 128; bit++) {
        StParticle16 bad = p0;
        uint8_t *raw = (uint8_t *)&bad;
        raw[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        if (st_passh_decode_56b(bad, 42u, key, &dec_p, &dec_t) != 0) rep->passh_tamper_caught++;
    }

    /* 2. IMP-2 128-bit quotient-preserving bijection */
    uint64_t rng = 0xCAFEBABE12345678ull;
    for (int i = 0; i < 4096; i++) {
        StParticle16 orig = {
            (uint32_t)st_splitmix64(&rng), (uint32_t)st_splitmix64(&rng),
            (uint32_t)st_splitmix64(&rng), (uint32_t)st_splitmix64(&rng)
        };
        StParticle16 s = st_seal_v2_fwd(orig, (uint64_t)i, key);
        StParticle16 u = st_seal_v2_inv(s, (uint64_t)i, key);
        if (memcmp(&orig, &u, sizeof(orig)) != 0) rep->imp2_bijection_errors++;
    }

    /* 3. dense88 1024/1024 1-bit tamper catch (8 particles x 128 bits) */
    for (uint16_t s = 0; s < 8; s++) {
        uint8_t pl[11];
        for (int j = 0; j < 11; j++) pl[j] = (uint8_t)(s * 17u + j * 13u + 5u);
        StDense88 d = st_dense88_encode(pl, (uint8_t)(s % 3u), s, key);
        uint8_t out_pl[11]; uint8_t out_t = 0;
        if (st_dense88_decode(d, s, key, out_pl, &out_t) != 0 || memcmp(pl, out_pl, 11) != 0) return -1;
        for (int bit = 0; bit < 128; bit++) {
            StDense88 bad = d;
            uint8_t *raw = (uint8_t *)&bad;
            raw[bit / 8] ^= (uint8_t)(1u << (bit % 8));
            if (st_dense88_decode(bad, s, key, out_pl, &out_t) != 0) rep->dense88_tamper_caught++;
        }
    }

    /* 4. SsVault 64/64 ordered anti-splice catch */
    StParticle16 vault[16];
    for (uint32_t i = 0; i < 16; i++) vault[i] = st_passh_encode_56b(0x1000ull + i * 97ull, (uint8_t)(i % 3u), i, key);
    uint8_t vtag[16];
    st_ssvault_seal(sip_key, vault, 16u, sizeof(StParticle16), 77ull, vtag);
    if (st_ssvault_verify(sip_key, vault, 16u, sizeof(StParticle16), 77ull, vtag) != 0) return -1;
    for (int t = 0; t < 64; t++) {
        StParticle16 spliced[16];
        memcpy(spliced, vault, sizeof(vault));
        if (t < 32) {
            /* Swap adjacent or strided slots */
            size_t a = (size_t)(t % 15);
            size_t b = (a + 1u + (size_t)(t / 16)) % 16u;
            StParticle16 tmp = spliced[a]; spliced[a] = spliced[b]; spliced[b] = tmp;
            if (st_ssvault_verify(sip_key, spliced, 16u, sizeof(StParticle16), 77ull, vtag) != 0) rep->ssvault_splice_caught++;
        } else {
            /* Cross-epoch replay splice */
            if (st_ssvault_verify(sip_key, spliced, 16u, sizeof(StParticle16), 78ull + (uint64_t)(t - 32), vtag) != 0) {
                rep->ssvault_splice_caught++;
            }
        }
    }

    /* 5. Da'at 20 B 160/160 1-bit tamper catch */
    StDaatSep20 daat;
    st_daat_seal(&daat, 3u, 2u, 1001u, 55u, 0xCAFEu, key);
    if (st_daat_verify(&daat, key) != 0) return -1;
    for (int bit = 0; bit < 160; bit++) {
        StDaatSep20 bad = daat;
        ((uint8_t *)&bad)[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        if (st_daat_verify(&bad, key) != 0) rep->daat_tamper_caught++;
    }

    /* 6. HWM1-SL2 88 B 704/704 1-bit tamper catch + 1024-step exact rewind */
    uint8_t root32[32];
    st_sha256((const uint8_t *)"softfuzz-base-cavity-v1", 23u, root32);
    StHwm1Sl2_88 hwm;
    st_hwm1_sl2_seal(&hwm, 1024, 1337u, 4242u, 0xDEADBEEF0001ull, 0x00010002ull, root32, key, sip_key);
    if (st_hwm1_sl2_verify(&hwm, key, sip_key) != 0) return -1;
    /* Exact 1024-step rewind back to (1337, 4242) */
    uint16_t rq = hwm.sl2_q, rp = hwm.sl2_p;
    st_sl2_inv_step(&rq, &rp, hwm.sl2_a, hwm.sl2_b, hwm.sl2_c, hwm.sl2_d);
    if (rq != 1337u || rp != 4242u) rep->sl2_rewind_errors++;
    for (int bit = 0; bit < 704; bit++) {
        StHwm1Sl2_88 bad = hwm;
        ((uint8_t *)&bad)[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        if (st_hwm1_sl2_verify(&bad, key, sip_key) != 0) rep->hwm88_tamper_caught++;
    }

    /* 7. HWM1-ORACLE 160 B 64/64 tamper catch */
    StHwm1Oracle160 hwmo;
    st_hwm1_oracle_seal(&hwmo, 1u, 10ull, root32, root32, root32, root32, sip_key);
    if (st_hwm1_oracle_verify(&hwmo, sip_key) != 0) return -1;
    for (int i = 0; i < 64; i++) {
        StHwm1Oracle160 bad = hwmo;
        ((uint8_t *)&bad)[(i * 2) % 160] ^= (uint8_t)(1u << (i % 8));
        if (st_hwm1_oracle_verify(&bad, sip_key) != 0) rep->hwmo_tamper_caught++;
    }

    /* 8. SSZ2 728 B 5/5 tamper catch */
    uint8_t sroots[16][32];
    for (int i = 0; i < 16; i++) {
        uint8_t b = (uint8_t)i;
        st_sha256(&b, 1u, sroots[i]);
    }
    StSsz2_728 ssz;
    st_ssz2_seal(&ssz, ST_VIRTUAL_1M_AGENTS, 400000ull, 200000ull, 150000ull, sroots, root32, root32, root32, root32, sip_key);
    if (st_ssz2_verify(&ssz, sip_key) != 0) return -1;
    const size_t ssz_pos[5] = {0, 24, 128, 600, 720};
    for (int i = 0; i < 5; i++) {
        StSsz2_728 bad = ssz;
        ((uint8_t *)&bad)[ssz_pos[i]] ^= 0x01u;
        if (st_ssz2_verify(&bad, sip_key) != 0) rep->ssz2_tamper_caught++;
    }

    /* 9. W10N5Frame sparse XOR exact unfold (memcmp == 0) */
    StParticle16 base_copy[16];
    memcpy(base_copy, vault, sizeof(vault));
    StN5Frame frame;
    st_n5_begin(&frame, 77ull);
    for (uint32_t i = 0; i < 12; i++) {
        st_n5_write_particle(&frame, vault, (i * 5u) & 15u, st_passh_encode_56b(99999ull + i, 1u, (i * 5u) & 15u, key));
    }
    st_n5_unfold_exact(&frame, vault);
    rep->n5_unfold_memcmp = memcmp(base_copy, vault, sizeof(vault));

    /* 10. IMP-5 Coalescing Interval Free-List */
    StFreeList fl;
    st_freelist_init(&fl, 1024u);
    uint32_t s1 = 0, s2 = 0, s3 = 0, s4 = 0;
    st_freelist_alloc(&fl, 128u, &s1);
    st_freelist_alloc(&fl, 256u, &s2);
    st_freelist_alloc(&fl, 64u, &s3);
    st_freelist_alloc(&fl, 512u, &s4);
    st_freelist_free(&fl, s2, 256u);
    st_freelist_free(&fl, s4, 512u);
    st_freelist_free(&fl, s1, 128u);
    st_freelist_free(&fl, s3, 64u);
    rep->freelist_frags = (int)fl.count;
    rep->freelist_leaks = (int)fl.allocated_slots;

    /* 11. frac 64-bit Fibonacci Zeckendorf bijection up to 10^15 */
    const uint64_t ztests[6] = {0ull, 1ull, 42ull, 1000000ull, 9876543210123ull, ST_FRAC_VIRTUAL_SPACE};
    for (int i = 0; i < 6; i++) {
        StZeck128 z = st_zeck_encode(ztests[i]);
        if (!st_zeck_valid_nonadjacent(z) || st_zeck_decode(z) != ztests[i]) rep->zeck_errors++;
    }

    st_read_proc_io_write_bytes(&io_after);
    rep->hot_disk_delta = (io_after >= io_before) ? (io_after - io_before) : 0ull;

    int ok = (rep->passh_tamper_caught == 128)
          && (rep->dense88_tamper_caught == 1024)
          && (rep->ssvault_splice_caught == 64)
          && (rep->daat_tamper_caught == 160)
          && (rep->hwm88_tamper_caught == 704)
          && (rep->hwmo_tamper_caught == 64)
          && (rep->ssz2_tamper_caught == 5)
          && (rep->imp2_bijection_errors == 0)
          && (rep->sl2_rewind_errors == 0)
          && (rep->n5_unfold_memcmp == 0)
          && (rep->freelist_frags == 1)
          && (rep->freelist_leaks == 0)
          && (rep->zeck_errors == 0)
          && (rep->hot_disk_delta == 0ull);
    return ok ? 0 : -1;
}
