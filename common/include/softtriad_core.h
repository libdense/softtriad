/*
 * softtriad_core.h - Shared Pure-softspace / softerspace C11 ABI Substrate
 *
 * Implements Canon v2 (INV-049) primitives for SoftFuzz, SoftDecomp-v3,
 * Lean dso-ss, and the 1M IPR Hybrid Swarm:
 *   - Pass-H Particle16 (56b + N3a 0 B trit + IMP-3 keyed MAC32)
 *   - Quotient-Preserving 128-bit Bijective Seal (IMP-2)
 *   - dense88 (11 B/particle + 16b MAC) & SsVault ordered SipHash-2-4-128
 *   - IMP-5 Coalescing Interval Free-List (frags == 1, leaks == 0)
 *   - W10N5Frame Sparse XOR Undo-Log (O(|touched|) memcmp == 0 unfold)
 *   - Highwayman Canonical Quartet: 20 B Da'at, 88 B HWM1-SL2, 160 B HWM1-ORACLE, 728 B SSZ2
 *   - 16 KiB L1d Wait-Free RCU Blackboard (256 x 64 B, 0 B IPC)
 *   - frac 64-bit Fibonacci Zeckendorf 10^15 B O(1) lazy virtual addressing
 *   - Strict /proc/self/io write_bytes == 0 B hot-gate audit & PeakRSS probe
 */
#ifndef SOFTTRIAD_CORE_H
#define SOFTTRIAD_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ============================================================================
 * 1. Canonical Constants & Roofline Bounds
 * ============================================================================ */
#define ST_SL2_PRIME             65521u
#define ST_RCU_TOTAL_SHARDS      256u            /* 256 x 64 B = 16,384 B (50% of 32 KiB L1d) */
#define ST_FREELIST_CAP          4096u
#define ST_N5_FRAME_CAP          1024u           /* 1024 x 20 B = 20 KiB <= 34 KiB L2 arena */
#define ST_VIRTUAL_1M_AGENTS     1000000ull
#define ST_VIRTUAL_10M_AGENTS    10000000ull
#define ST_VIRTUAL_1B_AGENTS     1000000000ull
#define ST_FRAC_VIRTUAL_SPACE    1000000000000000ull /* 10^15 B Zeckendorf virtual space */
#define ST_MAGIC_DAAT            0xDA02u
#define ST_MAGIC_HWM1            0x314D5748u     /* "HWM1" LE */
#define ST_MAGIC_HWMO            0x4F4D5748u     /* "HWMO" LE */
#define ST_MAGIC_SSZ2            0x325A5353u     /* "SSZ2" LE */
#define ST_PASSH_EXP_MASK        0x3F000000u     /* IEEE-754 finite float in [0.5, 1.0) */
#define ST_PASSH_MANT_MASK       0x007FFFFFu

/* ============================================================================
 * 2. Core Particle16, dense88, FreeList & W10N5Frame Types
 * ============================================================================ */
typedef struct {
    uint32_t c0;
    uint32_t c1;
    uint32_t c2;
    uint32_t c3; /* Keyed IMP-3 ARX MAC32 */
} StParticle16;
_Static_assert(sizeof(StParticle16) == 16, "StParticle16 must be 16 B");

typedef struct {
    uint8_t  payload[11]; /* 88 bits */
    uint8_t  n3a_trit;    /* 0, 1, 2 (orthogonal metadata) */
    uint16_t mac16;       /* Keyed 16-bit ARX MAC */
    uint16_t seq16;       /* Slot sequence binding */
} StDense88;
_Static_assert(sizeof(StDense88) == 16, "StDense88 must be 16 B");

typedef struct {
    uint32_t start;
    uint32_t len;
} StFreeInterval;

typedef struct {
    StFreeInterval intervals[ST_FREELIST_CAP];
    size_t         count;
    uint32_t       total_slots;
    uint32_t       allocated_slots;
} StFreeList;

typedef struct {
    uint32_t     pid;
    StParticle16 xor_mask;
} StXorDelta;

typedef struct {
    StXorDelta deltas[ST_N5_FRAME_CAP];
    size_t     count;
    uint64_t   parent_epoch;
    int        overflowed;
} StN5Frame;

/* ============================================================================
 * 3. Canonical Highwayman Egress Quartet (20 B, 88 B, 160 B, 728 B)
 * ============================================================================ */
typedef struct {
    uint16_t magic;      /* 0xDA02 */
    uint8_t  tag;
    uint8_t  arity;
    uint32_t ref_id;
    uint32_t epoch;
    uint32_t rel_code;
    uint32_t mac32;
} StDaatSep20;
_Static_assert(sizeof(StDaatSep20) == 20, "StDaatSep20 must be 20 B");

/* Exact 88-byte HWM1-SL2 deterministic replay handle (SoftFuzz & IPR rewind) */
typedef struct {
    uint32_t magic;          /* "HWM1" (0x314D5748) */
    int32_t  signed_epoch;   /* t < 0 <-> t = 0 <-> t > 0 */
    uint16_t sl2_q, sl2_p;   /* Symplectic phase state mod 65521 */
    uint16_t sl2_a, sl2_b;   /* SL(2, F_65521) matrix row 0 (a*d - b*c == 1 mod 65521) */
    uint16_t sl2_c, sl2_d;   /* SL(2, F_65521) matrix row 1 */
    uint32_t mac32;          /* Keyed IMP-3 ARX MAC */
    uint64_t policy_u64;     /* Deterministic mutator/PRNG coordinate */
    uint64_t wave_id;        /* (virtual_agent_id << 16) | fault_syndrome_code */
    uint8_t  state_root[32]; /* SHA-256 of base cavity + input + fault syndrome */
    uint8_t  siphash128[16]; /* SipHash-2-4-128 envelope tag */
} StHwm1Sl2_88;
_Static_assert(sizeof(StHwm1Sl2_88) == 88, "StHwm1Sl2_88 must be 88 B");

typedef struct {
    uint32_t magic;                /* "HWMO" */
    uint32_t flags;
    uint64_t epoch;
    uint8_t  dk_chain[32];
    uint8_t  prev_hash[32];
    uint8_t  world_root[32];
    uint8_t  payload_merkle16[32];
    uint8_t  siphash128[16];
} StHwm1Oracle160;
_Static_assert(sizeof(StHwm1Oracle160) == 160, "StHwm1Oracle160 must be 160 B");

typedef struct {
    uint32_t magic;                /* "SSZ2" */
    uint32_t shard_groups;         /* 16 */
    uint64_t addressable_cells;    /* 1,000,000 (1M) */
    uint64_t pruned_n3a;
    uint64_t collapsed_n6;
    uint64_t evaluated_exact;      /* dormant = addressable - (pruned + collapsed + evaluated) */
    uint8_t  shard_roots[16][32];
    uint8_t  global_root[32];
    uint8_t  track_digest[32];
    uint8_t  model_root[32];
    uint8_t  safety_tag[32];
    uint8_t  merkle_meta[32];
    uint8_t  siphash128[16];
} StSsz2_728;
_Static_assert(sizeof(StSsz2_728) == 728, "StSsz2_728 must be 728 B");

/* ============================================================================
 * 4. 16 KiB L1d-Resident Wait-Free RCU Blackboard (256 x 64 B, 0 B IPC)
 * ============================================================================ */
typedef struct __attribute__((aligned(64))) {
    volatile uint64_t completed_waves;
    volatile uint64_t quorum_signal_q16;
    volatile uint64_t hydrostatic_phi_q16;
    volatile uint64_t best_witness_u64;
    volatile uint32_t n3a_trit;   /* 0=void/saturated, 1=steady, 2=breakthrough/fault */
    volatile uint32_t phase_id;   /* 0=SCOUT 1=FUZZ 2=LIFT 3=SUPEROPT 4=VERIFY */
    uint32_t          division_id;
    uint32_t          shard_id;
    uint8_t           hwm88_prefix[16]; /* First 16 B of latest 88 B HWM1-SL2 handle */
} StRcuShard64;
_Static_assert(sizeof(StRcuShard64) == 64, "StRcuShard64 must be 64 B");

typedef struct {
    StRcuShard64      shards[ST_RCU_TOTAL_SHARDS];
    volatile uint64_t global_epoch;
    volatile uint64_t counterexample_count;
    volatile uint64_t internal_ipc_messages; /* MUST stay == 0 */
    volatile uint64_t internal_ipc_bytes;    /* MUST stay == 0 */
} StRcuBlackboard256;
_Static_assert(sizeof(((StRcuBlackboard256 *)0)->shards) == 16384, "RCU shards must be 16 KiB");

/* ============================================================================
 * 5. API Declarations
 * ============================================================================ */

/* Timing, /proc/self/io 0 B audit, PeakRSS & deterministic PRNG */
double   st_now_us(void);
int      st_read_proc_io_write_bytes(uint64_t *out_bytes);
uint64_t st_read_peak_rss_kb(void);
uint64_t st_splitmix64(uint64_t *state);

/* Crypto: SHA-256 & SipHash-2-4-128 */
void st_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void st_siphash24_128(const uint8_t key[16], const uint8_t *data, size_t len, uint8_t out[16]);
void st_hex_encode(const uint8_t *in, size_t len, char *out_hex);
int  st_hex_decode(const char *hex, uint8_t *out, size_t expected_len);

/* Pass-H Particle16 (56b + N3a trit + IMP-3 MAC32) & IMP-2 128-bit Bijective Seal */
StParticle16 st_passh_encode_56b(uint64_t payload56, uint8_t n3a_trit, uint32_t slot_idx, uint64_t key);
int          st_passh_decode_56b(StParticle16 p, uint32_t slot_idx, uint64_t key, uint64_t *out_payload56, uint8_t *out_trit);
StParticle16 st_seal_v2_fwd(StParticle16 p, uint64_t epoch, uint64_t key);
StParticle16 st_seal_v2_inv(StParticle16 p, uint64_t epoch, uint64_t key);

/* dense88 (11 B/particle + 16b MAC) & SsVault ordered anti-splice */
StDense88 st_dense88_encode(const uint8_t payload[11], uint8_t n3a_trit, uint16_t seq16, uint64_t key);
int       st_dense88_decode(StDense88 d, uint16_t seq16, uint64_t key, uint8_t out_payload[11], uint8_t *out_trit);
void      st_ssvault_seal(const uint8_t key[16], const void *slab, size_t count, size_t elem_size, uint64_t epoch, uint8_t out_tag[16]);
int       st_ssvault_verify(const uint8_t key[16], const void *slab, size_t count, size_t elem_size, uint64_t epoch, const uint8_t tag[16]);

/* IMP-5 Coalescing Interval Free-List */
void     st_freelist_init(StFreeList *fl, uint32_t total_slots);
int      st_freelist_alloc(StFreeList *fl, uint32_t len, uint32_t *out_start);
int      st_freelist_free(StFreeList *fl, uint32_t start, uint32_t len);

/* W10N5Frame Sparse XOR Speculative Rollback */
void st_n5_begin(StN5Frame *f, uint64_t parent_epoch);
int  st_n5_write_particle(StN5Frame *f, StParticle16 *slab, uint32_t pid, StParticle16 new_val);
void st_n5_unfold_exact(StN5Frame *f, StParticle16 *slab);

/* Highwayman Egress Quartet + SL(2, F_65521) exact algebra */
void st_daat_seal(StDaatSep20 *d, uint8_t tag, uint8_t arity, uint32_t ref_id, uint32_t epoch, uint32_t rel_code, uint64_t key);
int  st_daat_verify(const StDaatSep20 *d, uint64_t key);

void st_sl2_step(uint16_t *q, uint16_t *p, uint16_t a, uint16_t b, uint16_t c, uint16_t d);
void st_sl2_inv_step(uint16_t *q, uint16_t *p, uint16_t a, uint16_t b, uint16_t c, uint16_t d);
void st_sl2_pow_step(uint16_t *q, uint16_t *p, uint16_t a, uint16_t b, uint16_t c, uint16_t d, int32_t steps);

void st_hwm1_sl2_seal(StHwm1Sl2_88 *h, int32_t signed_epoch, uint16_t q0, uint16_t p0,
                      uint64_t policy_u64, uint64_t wave_id, const uint8_t state_root[32],
                      uint64_t mac_key, const uint8_t sip_key[16]);
int  st_hwm1_sl2_verify(const StHwm1Sl2_88 *h, uint64_t mac_key, const uint8_t sip_key[16]);

void st_hwm1_oracle_seal(StHwm1Oracle160 *o, uint32_t flags, uint64_t epoch,
                         const uint8_t dk_chain[32], const uint8_t prev_hash[32],
                         const uint8_t world_root[32], const uint8_t payload_merkle16[32],
                         const uint8_t sip_key[16]);
int  st_hwm1_oracle_verify(const StHwm1Oracle160 *o, const uint8_t sip_key[16]);

void st_ssz2_seal(StSsz2_728 *s, uint64_t addressable_cells, uint64_t pruned_n3a,
                  uint64_t collapsed_n6, uint64_t evaluated_exact,
                  const uint8_t shard_roots[16][32], const uint8_t track_digest[32],
                  const uint8_t model_root[32], const uint8_t safety_tag[32],
                  const uint8_t merkle_meta[32], const uint8_t sip_key[16]);
int  st_ssz2_verify(const StSsz2_728 *s, const uint8_t sip_key[16]);

/* 16 KiB L1d RCU Blackboard */
void st_rcu_init(StRcuBlackboard256 *bb);
void st_rcu_publish_shard(StRcuBlackboard256 *bb, uint32_t shard_id, uint32_t division_id,
                          uint64_t completed_waves, uint64_t quorum_q16, uint64_t phi_q16,
                          uint64_t witness_u64, uint32_t n3a_trit, uint32_t phase_id,
                          const uint8_t hwm_prefix[16]);

/* frac 64-bit Fibonacci Zeckendorf O(1) Lazy Mount (92 bits cover up to 2^64-1 > 10^15 B) & SSTen-B1-4B SWAR */
typedef struct {
    uint64_t lo; /* Fib bits 0..63 */
    uint32_t hi; /* Fib bits 64..91 (F_92 = 12,200,160,415,121,876,738) */
} StZeck128;

StZeck128 st_zeck_encode(uint64_t n);
uint64_t  st_zeck_decode(StZeck128 z);
int       st_zeck_valid_nonadjacent(StZeck128 z);
uint64_t  st_hilbert3d_key(uint32_t x, uint32_t y, uint32_t z);
uint32_t  st_b1_4b_hamming256(const uint64_t a[4], const uint64_t b[4]);

/* Full self-test suite for Canon v2 invariants & tamper sweeps */
static inline void st_unpack_key16(uint64_t k0, uint64_t k1, uint8_t out[16]) {
    for (int i = 0; i < 8; i++) {
        out[i]     = (uint8_t)((k0 >> (8 * i)) & 0xFFu);
        out[8 + i] = (uint8_t)((k1 >> (8 * i)) & 0xFFu);
    }
}

uint32_t st_sha256_k(uint32_t i);

typedef struct {
    int passh_tamper_caught;    /* out of 128 */
    int dense88_tamper_caught;  /* out of 1024 */
    int ssvault_splice_caught;  /* out of 64 */
    int daat_tamper_caught;     /* out of 160 */
    int hwm88_tamper_caught;    /* out of 704 */
    int hwmo_tamper_caught;     /* out of 64 */
    int ssz2_tamper_caught;     /* out of 5 */
    int imp2_bijection_errors;  /* MUST be 0 */
    int sl2_rewind_errors;      /* MUST be 0 */
    int n5_unfold_memcmp;       /* MUST be 0 */
    int freelist_frags;         /* MUST be 1 */
    int freelist_leaks;         /* MUST be 0 */
    int zeck_errors;            /* MUST be 0 */
    uint64_t hot_disk_delta;    /* MUST be 0 */
} StCoreAuditReport;

int st_core_run_audit(StCoreAuditReport *rep);

#endif
