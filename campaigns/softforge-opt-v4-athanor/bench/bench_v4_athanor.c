/*
 * SoftForge-Opt v4 ("Athanor") — Cross-ISA Benchmark, NIST FIPS 203/204 KAT
 * & Full-Decaps Dudect Constant-Time Verifier (x86_64 AVX2 / ARM64 NEON / Scalar)
 */

#include "../include/softforge_v4.h"
#include "../capsules/sf4_pqc_simd_port.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double sf4_ns_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static inline uint64_t sf4_read_cycles(void) {
#if defined(__x86_64__)
    uint32_t lo, hi;
    __asm__ __volatile__("lfence\n\trdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#elif defined(__aarch64__)
    uint64_t v;
    __asm__ __volatile__("isb\n\tmrs %0, cntvct_el0" : "=r"(v));
    return v;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

/* Minimal SHA3-256 wrapper exposed via local Keccak for KAT digest output */
static const uint64_t B_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};
static const uint32_t B_RHO[24] = { 1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44 };
static const uint32_t B_PI[24]  = { 10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1 };

static void b_sha3_256(uint8_t out[32], const uint8_t *in, size_t len) {
    uint64_t st[25]; memset(st, 0, sizeof(st));
    uint8_t buf[136]; memset(buf, 0, sizeof(buf));
    uint32_t pos = 0u;
    for (size_t i = 0; i <= len; ++i) {
        if (i < len) {
            buf[pos++] ^= in[i];
            if (pos < 136u) continue;
        } else {
            buf[pos] ^= 0x06u;
            buf[135] ^= 0x80u;
        }
        for (uint32_t w = 0u; w < 17u; ++w) { uint64_t v = 0; memcpy(&v, buf + w * 8u, 8u); st[w] ^= v; }
        uint64_t bc[5];
        for (int r = 0; r < 24; ++r) {
            for (int k = 0; k < 5; ++k) bc[k] = st[k] ^ st[k+5] ^ st[k+10] ^ st[k+15] ^ st[k+20];
            for (int k = 0; k < 5; ++k) {
                uint64_t x = bc[(k+1)%5];
                uint64_t t = bc[(k+4)%5] ^ ((x << 1) | (x >> 63));
                for (int j = 0; j < 25; j += 5) st[j+k] ^= t;
            }
            uint64_t t = st[1];
            for (int k = 0; k < 24; ++k) {
                uint32_t j = B_PI[k]; bc[0] = st[j];
                uint32_t sh = B_RHO[k];
                st[j] = (t << sh) | (t >> (64u - sh));
                t = bc[0];
            }
            for (int j = 0; j < 25; j += 5) {
                for (int k = 0; k < 5; ++k) bc[k] = st[j+k];
                for (int k = 0; k < 5; ++k) st[j+k] ^= (~bc[(k+1)%5]) & bc[(k+2)%5];
            }
            st[0] ^= B_RC[r];
        }
        memset(buf, 0, sizeof(buf));
        pos = 0u;
    }
    for (uint32_t w = 0u; w < 4u; ++w) memcpy(out + w * 8u, &st[w], 8u);
}

static void print_hex(const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; ++i) printf("%02x", b[i]);
}

static int run_kat_json(void) {
    uint8_t ds[3][32], zs[3][32], ms[3][32];
    const char *names[3] = { "kat0_all_zero", "kat1_ramp", "kat2_nist_drbg_like" };
    memset(ds[0], 0, 32); memset(zs[0], 0, 32); memset(ms[0], 0, 32);
    for (uint32_t i = 0; i < 32; ++i) { ds[1][i] = (uint8_t)i; zs[1][i] = (uint8_t)(32u + i); ms[1][i] = (uint8_t)(64u + i); }
    const char *sd = "FIPS-203-ML-KEM-768-KAT-D-2";
    const char *sz = "FIPS-203-ML-KEM-768-KAT-Z-2";
    const char *sm = "FIPS-203-ML-KEM-768-KAT-M-2";
    b_sha3_256(ds[2], (const uint8_t *)sd, strlen(sd));
    b_sha3_256(zs[2], (const uint8_t *)sz, strlen(sz));
    b_sha3_256(ms[2], (const uint8_t *)sm, strlen(sm));

    printf("{\n  \"isa\": \"%s\",\n  \"selfcheck_ok\": %s,\n  \"mlkem768_kats\": [\n",
           sf4_pqc_simd_isa_name(), sf4_pqc_selfcheck() ? "true" : "false");
    for (int k = 0; k < 3; ++k) {
        uint8_t ek[SF4_MLKEM768_EK_BYTES], dk[SF4_MLKEM768_DK_BYTES], ct[SF4_MLKEM768_CT_BYTES];
        uint8_t ss[32], ss_dec[32], ss_rej[32], ek_h[32], dk_h[32], ct_h[32];
        sf4_mlkem768_keygen_internal(ek, dk, ds[k], zs[k]);
        sf4_mlkem768_encaps_internal(ct, ss, ek, ms[k]);
        sf4_mlkem768_decaps_internal(ss_dec, dk, ct);
        b_sha3_256(ek_h, ek, sizeof(ek));
        b_sha3_256(dk_h, dk, sizeof(dk));
        b_sha3_256(ct_h, ct, sizeof(ct));
        uint8_t ct_bad[SF4_MLKEM768_CT_BYTES];
        memcpy(ct_bad, ct, sizeof(ct));
        ct_bad[0] ^= 0x01u;
        sf4_mlkem768_decaps_internal(ss_rej, dk, ct_bad);

        printf("    {\"name\": \"%s\", \"decaps_match\": %s, \"ek_sha3_256\": \"",
               names[k], (memcmp(ss, ss_dec, 32) == 0) ? "true" : "false");
        print_hex(ek_h, 32); printf("\", \"dk_sha3_256\": \"");
        print_hex(dk_h, 32); printf("\", \"ct_sha3_256\": \"");
        print_hex(ct_h, 32); printf("\", \"ss_hex\": \"");
        print_hex(ss, 32); printf("\", \"ss_rej_hex\": \"");
        print_hex(ss_rej, 32); printf("\"}%s\n", (k < 2) ? "," : "");
    }
    printf("  ],\n");

    Sf4MlDsa65Pk pk; Sf4MlDsa65Sk sk; Sf4MlDsa65Sig sig;
    const uint8_t msg[32] = "SoftForge-Opt v4 Athanor PQC!!";
    uint8_t bad_msg[32]; memcpy(bad_msg, msg, 32); bad_msg[5] ^= 0x01u;
    sf4_mldsa65_keygen(&pk, &sk, ds[1]);
    int signed_ok = sf4_mldsa65_sign(&sig, &sk, msg, 32u);
    int verify_ok = signed_ok && sf4_mldsa65_verify(&pk, msg, 32u, &sig);
    int forged_rej = signed_ok && !sf4_mldsa65_verify(&pk, bad_msg, 32u, &sig);
    Sf4MlDsa65Sig bad_sig = sig; bad_sig.c_tilde[0] ^= 0x01u;
    int sig_forged_rej = signed_ok && !sf4_mldsa65_verify(&pk, msg, 32u, &bad_sig);

    printf("  \"mldsa65_sign_attempts\": %u,\n", sig.attempts);
    printf("  \"mldsa65_sign_verify_ok\": %s,\n", verify_ok ? "true" : "false");
    printf("  \"mldsa65_forgery_rejected\": %s,\n", (forged_rej && sig_forged_rej) ? "true" : "false");
    printf("  \"port_checksum\": \"0x%016llx\"\n}\n", (unsigned long long)sf4_pqc_port(0x415448414E4F52ULL));
    return (verify_ok && forged_rej && sig_forged_rej) ? 0 : 1;
}

static double welch_t_dudect(int leaky, uint32_t samples) {
    uint8_t d[32], z[32], m[32], ek[SF4_MLKEM768_EK_BYTES], dk[SF4_MLKEM768_DK_BYTES];
    uint8_t ct_valid[SF4_MLKEM768_CT_BYTES], ct_bad[SF4_MLKEM768_CT_BYTES], ss[32];
    for (uint32_t i = 0; i < 32; ++i) { d[i] = (uint8_t)(i + 3u); z[i] = (uint8_t)(i + 77u); m[i] = (uint8_t)(i + 111u); }
    sf4_mlkem768_keygen_internal(ek, dk, d, z);
    sf4_mlkem768_encaps_internal(ct_valid, ss, ek, m);
    memcpy(ct_bad, ct_valid, sizeof(ct_bad));
    ct_bad[0] ^= 0x01u;

    /* Warmup */
    for (uint32_t i = 0; i < 32u; ++i) sf4_mlkem768_decaps_internal(ss, dk, ct_valid);

    double n0 = 0.0, mean0 = 0.0, m2_0 = 0.0;
    double n1 = 0.0, mean1 = 0.0, m2_1 = 0.0;
    uint32_t rng = 0x13579BDFu;
    volatile uint8_t sink = 0;
    for (uint32_t i = 0; i < samples; ++i) {
        rng = sf4_arx_mix32(rng, i);
        uint32_t cls = rng & 1u;
        const uint8_t *ct = cls ? ct_bad : ct_valid;
        uint64_t t0 = sf4_read_cycles();
        if (leaky) sf4_mlkem768_decaps_leaky_nc(ss, dk, ct);
        else       sf4_mlkem768_decaps_internal(ss, dk, ct);
        uint64_t t1 = sf4_read_cycles();
        sink ^= ss[0];
        double dt = (double)(t1 - t0);
        if (cls == 0u) {
            n0 += 1.0; double delta = dt - mean0; mean0 += delta / n0; m2_0 += delta * (dt - mean0);
        } else {
            n1 += 1.0; double delta = dt - mean1; mean1 += delta / n1; m2_1 += delta * (dt - mean1);
        }
    }
    (void)sink;
    double v0 = m2_0 / (n0 - 1.0);
    double v1 = m2_1 / (n1 - 1.0);
    double denom = sqrt(v0 / n0 + v1 / n1);
    return (denom > 1e-9) ? fabs((mean0 - mean1) / denom) : 0.0;
}

static int run_bench_json(uint32_t dudect_samples) {
    int self_ok = sf4_pqc_selfcheck();
    int16_t a_sc[256], a_sm[256], b_sc[256], r_sc[256], r_sm[256];
    int32_t d_sc[256], d_sm[256];
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t h = sf4_arx_mix32(i * 0x9E3779B1u + 5u, 0xA55A1234u);
        a_sc[i] = a_sm[i] = (int16_t)((int32_t)(h & 0xFFFu) - 2048);
        b_sc[i] = (int16_t)((int32_t)((h >> 12) & 0xFFFu) - 2048);
        d_sc[i] = d_sm[i] = (int32_t)(h & 0x3FFFFFu) - 2097152;
        r_sc[i] = r_sm[i] = 0;
    }

    const uint32_t kem_iters = 40000u;
    double t0 = sf4_ns_now();
    for (uint32_t i = 0; i < kem_iters; ++i) { sf4_kem_ntt_scalar(a_sc); sf4_kem_invntt_scalar(a_sc); }
    double t1 = sf4_ns_now();
    double kem_sc_ns = (t1 - t0) / (double)kem_iters;

    t0 = sf4_ns_now();
    for (uint32_t i = 0; i < kem_iters; ++i) { sf4_kem_ntt_simd(a_sm); sf4_kem_invntt_simd(a_sm); }
    t1 = sf4_ns_now();
    double kem_sm_ns = (t1 - t0) / (double)kem_iters;
    int kem_parity = (memcmp(a_sc, a_sm, sizeof(a_sc)) == 0);

    const uint32_t dsa_iters = 20000u;
    t0 = sf4_ns_now();
    for (uint32_t i = 0; i < dsa_iters; ++i) { sf4_dsa_ntt_scalar(d_sc); sf4_dsa_invntt_scalar(d_sc); }
    t1 = sf4_ns_now();
    double dsa_sc_ns = (t1 - t0) / (double)dsa_iters;

    t0 = sf4_ns_now();
    for (uint32_t i = 0; i < dsa_iters; ++i) { sf4_dsa_ntt_simd(d_sm); sf4_dsa_invntt_simd(d_sm); }
    t1 = sf4_ns_now();
    double dsa_sm_ns = (t1 - t0) / (double)dsa_iters;
    int dsa_parity = (memcmp(d_sc, d_sm, sizeof(d_sc)) == 0);

    /* Full ML-KEM-768 KeyGen+Encaps+Decaps throughput */
    uint8_t d[32], z[32], m[32], ek[SF4_MLKEM768_EK_BYTES], dk[SF4_MLKEM768_DK_BYTES], ct[SF4_MLKEM768_CT_BYTES], ss[32];
    for (uint32_t i = 0; i < 32; ++i) { d[i] = (uint8_t)i; z[i] = (uint8_t)(i + 32u); m[i] = (uint8_t)(i + 64u); }
    sf4_mlkem768_keygen_internal(ek, dk, d, z);
    sf4_mlkem768_encaps_internal(ct, ss, ek, m);
    const uint32_t dec_iters = 500u;
    t0 = sf4_ns_now();
    for (uint32_t i = 0; i < dec_iters; ++i) sf4_mlkem768_decaps_internal(ss, dk, ct);
    t1 = sf4_ns_now();
    double decaps_us = ((t1 - t0) / (double)dec_iters) / 1000.0;

    double t_ct = welch_t_dudect(0, dudect_samples);
    double t_nc = welch_t_dudect(1, dudect_samples);

    /* Bit-exact cross-ISA parity checksum */
    uint64_t xarch = sf4_pqc_port(0x415448414E4F52ULL);
    for (uint32_t i = 0; i < 256; ++i) xarch = sf4_biject64_fwd(xarch ^ (uint64_t)(uint16_t)a_sm[i], (uint64_t)(uint32_t)d_sm[i]);
    (void)b_sc; (void)r_sc; (void)r_sm;

    printf("{\n");
    printf("  \"isa\": \"%s\",\n", sf4_pqc_simd_isa_name());
    printf("  \"selfcheck_ok\": %s,\n", self_ok ? "true" : "false");
    printf("  \"kem_simd_scalar_parity\": %s,\n", kem_parity ? "true" : "false");
    printf("  \"dsa_simd_scalar_parity\": %s,\n", dsa_parity ? "true" : "false");
    printf("  \"kem_ntt_pair_scalar_ns\": %.1f,\n", kem_sc_ns);
    printf("  \"kem_ntt_pair_simd_ns\": %.1f,\n", kem_sm_ns);
    printf("  \"kem_ntt_speedup_x\": %.3f,\n", kem_sc_ns / kem_sm_ns);
    printf("  \"dsa_ntt_pair_scalar_ns\": %.1f,\n", dsa_sc_ns);
    printf("  \"dsa_ntt_pair_simd_ns\": %.1f,\n", dsa_sm_ns);
    printf("  \"dsa_ntt_speedup_x\": %.3f,\n", dsa_sc_ns / dsa_sm_ns);
    printf("  \"mlkem768_decaps_us\": %.2f,\n", decaps_us);
    printf("  \"dudect_samples\": %u,\n", dudect_samples);
    printf("  \"dudect_ct_abs_t\": %.3f,\n", t_ct);
    printf("  \"dudect_leaky_nc_abs_t\": %.3f,\n", t_nc);
    printf("  \"xarch_parity_checksum\": \"0x%016llx\"\n", (unsigned long long)xarch);
    printf("}\n");
    return (self_ok && kem_parity && dsa_parity) ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--kat-json") == 0) return run_kat_json();
    uint32_t samples = 2000u;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--dudect-samples") == 0 && i + 1 < argc) samples = (uint32_t)atoi(argv[++i]);
    }
    return run_bench_json(samples);
}
