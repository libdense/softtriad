/*
 * x86_64_o0_seeds.c - Real unoptimized (-O0) x86-64 ELF64 binary seed corpus
 * Compiled with `gcc -O0 -std=c11 -c` into a real ELF64 .o lifted by SoftDecomp-v3.
 */
#include <stddef.h>
#include <stdint.h>

uint32_t k1_bitpop_mix32(uint32_t x) {
    uint32_t c = 0u;
    uint32_t t = x;
    for (int i = 0; i < 32; i++) {
        c += (t & 1u);
        t >>= 1u;
    }
    return (x ^ (x >> 16)) + c * 0x9E3779B9u;
}

uint32_t k2_crc32_stream(const uint8_t *buf, size_t n) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        crc ^= (uint32_t)buf[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

void k3_fwht32_int(int32_t a[32]) {
    for (int len = 1; len < 32; len <<= 1) {
        for (int i = 0; i < 32; i += (len << 1)) {
            for (int j = 0; j < len; j++) {
                int32_t u = a[i + j];
                int32_t v = a[i + j + len];
                a[i + j]       = u + v;
                a[i + j + len] = u - v;
            }
        }
    }
}

uint32_t k4_fnv_sipmix(const uint8_t *buf, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint32_t)buf[i];
        h *= 16777619u;
        h ^= (h >> 13);
    }
    return h;
}

int64_t k5_matvec_dot(const int32_t *a, const int32_t *b, size_t n) {
    int64_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc += (int64_t)a[i] * (int64_t)b[i];
    }
    return acc;
}

uint32_t m1_struct_fsm(const uint8_t *ops, size_t n) {
    uint32_t s = 0x12345678u;
    for (size_t i = 0; i < n; i++) {
        uint8_t op = ops[i] & 3u;
        if (op == 0u)      s = (s + 0x9E3779B9u) ^ (s >> 7);
        else if (op == 1u) s = (s * 2654435761u) + 17u;
        else if (op == 2u) s = ((s << 5) | (s >> 27)) ^ 0xA5A55A5Au;
        else               s = (s ^ (s >> 11)) - 0x45D9F3Bu;
    }
    return s;
}

uint32_t n1_irreducible_cfg(uint32_t x, uint32_t steps) {
    uint32_t st = x & 3u;
    uint32_t acc = x ^ 0x5555AAAAu;
    for (uint32_t i = 0; i < steps; i++) {
        if (st == 0u)      { acc = (acc + 3u) ^ (i * 7u); st = (acc & 1u) ? 2u : 1u; }
        else if (st == 1u) { acc = (acc * 5u) + 11u;      st = (acc & 2u) ? 3u : 0u; }
        else if (st == 2u) { acc = (acc ^ (acc >> 3)) + 1u; st = (acc & 1u) ? 1u : 3u; }
        else               { acc = (acc - 13u) ^ 0x33u;   st = (acc & 2u) ? 0u : 2u; }
    }
    return acc;
}

size_t k6_bsearch_branchless(const uint32_t *arr, size_t n, uint32_t target) {
    size_t lo = 0u, hi = n;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        if (arr[mid] < target) lo = mid + 1u;
        else                   hi = mid;
    }
    return lo;
}

