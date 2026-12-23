#ifndef SF4_PQC_SIMD_PORT_H
#define SF4_PQC_SIMD_PORT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* NIST FIPS 203 ML-KEM-768 exact parameter sizes */
#define SF4_MLKEM768_EK_BYTES  1184u
#define SF4_MLKEM768_DK_BYTES  2400u
#define SF4_MLKEM768_CT_BYTES  1088u
#define SF4_MLKEM768_SS_BYTES  32u

/* NIST FIPS 204 ML-DSA-65 exact parameter sizes */
#define SF4_MLDSA65_PK_BYTES   1952u
#define SF4_MLDSA65_SK_BYTES   4032u
#define SF4_MLDSA65_SIG_BYTES  3309u

/* ISA active SIMD tag */
const char *sf4_pqc_simd_isa_name(void);

/* ML-KEM-768 Scalar Reference vs SIMD (AVX2 / ARM64 NEON) NTT & Basemul */
void sf4_kem_ntt_scalar(int16_t r[256]);
void sf4_kem_invntt_scalar(int16_t r[256]);
void sf4_kem_basemul_acc_scalar(int16_t r[256], const int16_t a[256], const int16_t b[256]);
void sf4_kem_barrett_scalar(int16_t r[256]);

void sf4_kem_ntt_simd(int16_t r[256]);
void sf4_kem_invntt_simd(int16_t r[256]);
void sf4_kem_basemul_acc_simd(int16_t r[256], const int16_t a[256], const int16_t b[256]);
void sf4_kem_barrett_simd(int16_t r[256]);

/* Exact NIST FIPS 203 ML-KEM-768 internal APIs (deterministic KAT-compatible) */
void sf4_mlkem768_keygen_internal(
    uint8_t ek[SF4_MLKEM768_EK_BYTES],
    uint8_t dk[SF4_MLKEM768_DK_BYTES],
    const uint8_t d[32],
    const uint8_t z[32]
);
void sf4_mlkem768_encaps_internal(
    uint8_t ct[SF4_MLKEM768_CT_BYTES],
    uint8_t ss[SF4_MLKEM768_SS_BYTES],
    const uint8_t ek[SF4_MLKEM768_EK_BYTES],
    const uint8_t m[32]
);
void sf4_mlkem768_decaps_internal(
    uint8_t ss[SF4_MLKEM768_SS_BYTES],
    const uint8_t dk[SF4_MLKEM768_DK_BYTES],
    const uint8_t ct[SF4_MLKEM768_CT_BYTES]
);
/* Deliberately leaky (non-CT early-exit memcmp) negative control for Dudect */
void sf4_mlkem768_decaps_leaky_nc(
    uint8_t ss[SF4_MLKEM768_SS_BYTES],
    const uint8_t dk[SF4_MLKEM768_DK_BYTES],
    const uint8_t ct[SF4_MLKEM768_CT_BYTES]
);

/* ML-DSA-65 Scalar Reference vs SIMD (AVX2 / ARM64 NEON) NTT */
void sf4_dsa_ntt_scalar(int32_t a[256]);
void sf4_dsa_invntt_scalar(int32_t a[256]);
void sf4_dsa_ntt_simd(int32_t a[256]);
void sf4_dsa_invntt_simd(int32_t a[256]);

/* Complete Deterministic NIST FIPS 204 ML-DSA-65 KeyGen / Sign / Verify */
typedef struct {
    uint8_t rho[32];
    int32_t t1[6][256];
    uint8_t tr[64];
} Sf4MlDsa65Pk;

typedef struct {
    uint8_t rho[32];
    uint8_t key[32];
    uint8_t tr[64];
    int32_t s1[5][256];
    int32_t s2[6][256];
    int32_t t0[6][256];
} Sf4MlDsa65Sk;

typedef struct {
    uint8_t c_tilde[48];
    int32_t z[5][256];
    uint8_t h[6][256];
    uint32_t attempts;
} Sf4MlDsa65Sig;

void sf4_mldsa65_keygen(Sf4MlDsa65Pk *pk, Sf4MlDsa65Sk *sk, const uint8_t xi[32]);
int  sf4_mldsa65_sign(Sf4MlDsa65Sig *sig, const Sf4MlDsa65Sk *sk, const uint8_t *msg, size_t msg_len);
int  sf4_mldsa65_verify(const Sf4MlDsa65Pk *pk, const uint8_t *msg, size_t msg_len, const Sf4MlDsa65Sig *sig);

/* Capsule self-check & checksum port */
int      sf4_pqc_selfcheck(void);
uint64_t sf4_pqc_port(uint64_t seed);

#ifdef __cplusplus
}
#endif

#endif /* SF4_PQC_SIMD_PORT_H */
