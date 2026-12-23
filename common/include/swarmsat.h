#ifndef SWARMSAT_H
#define SWARMSAT_H

/*
 * swarmsat.h — Pure-Softspace / Pure-Softerspace SAT & MaxSAT SwarmChamber Header
 *
 * Dual C11 / CUDA (sm_86 + sm_75) / Freestanding WASM32 header.
 * Enforces:
 *   - N2..N6 softerspace cavities (N1 strictly banned)
 *   - Canonical Pass H 16 B carriers (4 x 16-bit agent records, 128/128 tamper refusal,
 *     {1,1,1,1} vacuum involution, IMP-3 keyed ARX MAC32, 26-bit standalone tag)
 *   - Canonical Highwayman framing everywhere (Da'at-20, HWM1-SL2-88 with t < 0,
 *     HWM1-Oracle160, SSZ2-728, T-N2 sparse XOR tunnel, 16 KiB L1d SsRcuBlackboard256)
 *   - Zero hot heap allocations, zero static const LUTs >= 16 elems (AP-4), zero FMA,
 *     zero C++ STL (Clause 6), zero 64-bit hardware divisions in hot loops
 *   - Zero-LUT bit-exact algebraic pbit sigmoid threshold (P(D=+2,T=1) ~ 88.1%, P(0)=50%)
 *   - qbit 4 KiB pair-mode joint sampler with O(1) mod-4 clocks + zkqx role-B phase schedule
 *   - N5 1,072 B transactional involutory XOR cavity (memcmp == 0 rollback)
 *   - N3a 0 B vacuum-skipping trit plane + N6/U58 2 KiB banded ribbon deduplication
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __CUDACC__
#define SWS_HD static __host__ __device__ __forceinline__
#else
#define SWS_HD static inline
#endif

#ifdef __cplusplus
#define SWS_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
extern "C" {
#else
#define SWS_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

/* ============================================================================
 * 1. Canonical Magics, Constants & Roofline Caps
 * ============================================================================ */

#define SWS_SL2_PRIME            65521u
#define SWS_MAGIC_DAAT           0xDA02u
#define SWS_MAGIC_HWM1           0x314D5748u /* "HWM1" LE */
#define SWS_MAGIC_HWMO           0x4F4D5748u /* "HWMO" LE */
#define SWS_MAGIC_SSZ2           0x325A5353u /* "SSZ2" LE */
#define SWS_MAGIC_TN2            0x324E5453u /* "STN2" LE */
#define SWS_MAGIC_CAND           0x54415353u /* "SSAT" LE */

#define SWS_DEFAULT_K0           0x535741524D534154ULL /* "SWARMSAT" */
#define SWS_DEFAULT_K1           0x534F465453504143ULL /* "SOFTSPAC" */
#define SWS_DEFAULT_SEED         0x5A17D1005EEDA731ULL /* Swarmdream 3.0.0 seed */

#define SWS_VACUUM_WORD          0x3F800000u /* IEEE-754 +1.0f normal-shell base */
#define SWS_MANT_MASK            0x007FFFFFu /* 23-bit mantissa mask */

#define SWS_COEXIST_VRAM_CAP     167772160ULL /* 160 MiB coexistence VRAM cap */
#define SWS_L2_TILE_CAP_BYTES    1572864ULL   /* 1.50 MiB < 4 MiB RTX 3070 L2 */
#define SWS_RCU_TOTAL_SHARDS     240u         /* 240 x 64 B + 64 B ctrl = 15,424 B <= 16 KiB */

/* N3a 2-bit trits */
#define SWS_N3A_VACUUM           0u /* Satisfied / skip */
#define SWS_N3A_ACTIVE           1u /* Unsatisfied / active search frontier */
#define SWS_N3A_CERTIFIED        2u /* Da'at-certified witness / repaired */
#define SWS_N3A_QUARANTINE       3u /* Fatal / Byzantine negative control */

/* Feature flags for controlled Stage 0-5 ablations */
#define SWS_FEAT_PBIT            (1u << 0u)
#define SWS_FEAT_QBIT            (1u << 1u)
#define SWS_FEAT_ZKQX            (1u << 2u)
#define SWS_FEAT_LEARN           (1u << 3u)
#define SWS_FEAT_EVOLVE          (1u << 4u)
#define SWS_FEAT_MATCHED_CTRL    (1u << 5u) /* Matched cheaper control without qbit/zkqx */

/* Soundness verdict codes (exact Section 4 contract) */
#define SWS_VERDICT_UNKNOWN      0u
#define SWS_VERDICT_SAT          1u
#define SWS_VERDICT_UNSAT        2u
#define SWS_VERDICT_FEASIBLE     3u /* MaxSAT feasible with independently checked cost */
#define SWS_VERDICT_OPTIMUM      4u /* MaxSAT verified lower bound == verified cost */

/* Roofline bus-skip modes */
#define SWS_BUS_STAY_LOCAL       0u
#define SWS_BUS_CPU_LOCAL        1u
#define SWS_BUS_TUNNEL_TN2       2u
#define SWS_BUS_SCALAR_DAAT20    3u
#define SWS_BUS_N3A_VACUUM       4u

/* Custom SAT micro-opcode flags for SwsCandSpec64 */
#define SWS_OP_PBIT_SWEEP        0u
#define SWS_OP_QBIT_RESTART      1u
#define SWS_OP_ZKQX_TEMP_KICK    2u
#define SWS_OP_LEARN_REINFORCE   3u
#define SWS_OP_EVOLVE_SELECT     4u
#define SWS_OP_N5_ROLLBACK       5u
#define SWS_OP_N3A_VACUUM_SKIP   6u
#define SWS_OP_U58_DEDUP_GUARD   7u

/* Compact L2-resident N4 formula limits for GPU/WASM hot slabs */
#define SWS_HOT_MAX_VARS         1024u
#define SWS_HOT_MAX_CLAUSES      4608u
#define SWS_HOT_MAX_LITS         16384u
#define SWS_HOT_MAX_QUADS        (SWS_HOT_MAX_VARS / 4u) /* 256 Pass-H carriers = 4 KiB/replica */

/* ============================================================================
 * 2. Exact-Size Pure-Softspace POD Structs (_Static_assert Locked)
 * ============================================================================ */

/* 16 B Pass-H Particle Carrier (packs 4 x 16-bit SwarmSAT agent records = 64 B-bits) */
typedef struct {
    uint32_t lane[4];
} SwsParticle16;
SWS_STATIC_ASSERT(sizeof(SwsParticle16) == 16u, "SwsParticle16 must be 16 B");

/* 20 B Da'at-20 Scalar/Shard Sign-Off Frame */
typedef struct {
    uint16_t magic;
    uint8_t  tag;
    uint8_t  arity;
    uint32_t ref_id;
    uint32_t epoch;
    uint32_t rel_code;
    uint32_t mac32;
} SwsDaatSep20;
SWS_STATIC_ASSERT(sizeof(SwsDaatSep20) == 20u, "SwsDaatSep20 must be 20 B");

/* 88 B HWM1-SL2 Reversible Bidirectional Seam Frame (t < 0 supported) */
typedef struct {
    uint32_t magic;
    int32_t  signed_epoch;
    uint16_t sl2_q, sl2_p;
    uint16_t sl2_a, sl2_b;
    uint16_t sl2_c, sl2_d;
    uint32_t mac32;
    uint64_t policy_u64;
    uint64_t wave_id;
    uint8_t  state_root[32];
    uint8_t  siphash128[16];
} SwsHwm1Sl2_88;
SWS_STATIC_ASSERT(sizeof(SwsHwm1Sl2_88) == 88u, "SwsHwm1Sl2_88 must be 88 B");

/* 160 B HWM1-Oracle160 Bulk Witness / Plate Egress Frame */
typedef struct {
    uint32_t magic;
    uint32_t flags;
    uint64_t epoch;
    uint8_t  dk_chain[32];
    uint8_t  prev_hash[32];
    uint8_t  world_root[32];
    uint8_t  payload_merkle16[32];
    uint8_t  siphash128[16];
} SwsHwm1Oracle160;
SWS_STATIC_ASSERT(sizeof(SwsHwm1Oracle160) == 160u, "SwsHwm1Oracle160 must be 160 B");

/* 728 B SSZ2 Epoch & ActiveFleetLedger Conservation Frame */
typedef struct {
    uint32_t magic;
    uint32_t shard_groups;
    uint64_t addressable_agents;
    uint64_t pruned_agents;
    uint64_t collapsed_agents;
    uint64_t evaluated_agents;
    uint8_t  shard_roots[16][32];
    uint8_t  global_root[32];
    uint8_t  track_digest[32];
    uint8_t  model_root[32];
    uint8_t  safety_tag[32];
    uint8_t  merkle_meta[32];
    uint8_t  siphash128[16];
} SwsSsz2_728;
SWS_STATIC_ASSERT(sizeof(SwsSsz2_728) == 728u, "SwsSsz2_728 must be 728 B");

/* 64 B Cache-Line-Aligned SwarmChamber Candidate / Strategy Spec (Phase 0..2c) */
typedef struct {
    uint32_t magic;         /* "SSAT" */
    uint32_t cand_id;
    uint64_t replica_seed;
    uint64_t op_word;       /* 8 x 8-bit custom SAT micro-opcodes */
    uint32_t temp_q8;       /* Temperature in Q8 (256 = 1.0) */
    uint32_t restart_period;
    uint32_t feat_flags;    /* SWS_FEAT_* */
    uint32_t cohort_kind;   /* 0=clean, 1=repairable_defect, 2=fatal_byzantine_nc */
    uint32_t n3a_trit;      /* SWS_N3A_* */
    uint32_t patch_mask;    /* Applied N2 repair patch */
    uint32_t best_unsat;    /* Independently evaluated minimum violated clauses */
    uint32_t qmc_pass;      /* Must equal 64 for Da'at sign-off */
    uint32_t nc_pass;       /* Must equal 3 for Da'at sign-off */
    uint32_t signed_off;    /* 1 iff qmc_pass == 64 && nc_pass == 3 */
} SwsCandSpec64;
SWS_STATIC_ASSERT(sizeof(SwsCandSpec64) == 64u, "SwsCandSpec64 must be 64 B");

/* 40 B N2 Zero-Copy Counterfactual Branch Capsule */
typedef struct {
    uint64_t branch_id;
    uint32_t replica_idx;
    uint32_t cavity_id;
    uint32_t patch_mask;
    uint32_t unsat_after;
    int32_t  delta_cost;
    uint32_t qmc_score_q16;
    uint32_t n3a_trit;
    uint32_t mac32;
} SwsBranchCapsule40;
SWS_STATIC_ASSERT(sizeof(SwsBranchCapsule40) == 40u, "SwsBranchCapsule40 must be 40 B");

/* 16 B N3a Vacuum-Skipping Trit Plane (64 items x 2 bits) */
typedef struct {
    uint64_t lo;
    uint64_t hi;
} SwsTritPlane64;
SWS_STATIC_ASSERT(sizeof(SwsTritPlane64) == 16u, "SwsTritPlane64 must be 16 B");

/* 2 KiB U58 Banded Ribbon Filter (O(1) duplicate assignment / policy dedup) */
typedef struct {
    uint64_t words[256];
} SwsU58Ribbon2K;
SWS_STATIC_ASSERT(sizeof(SwsU58Ribbon2K) == 2048u, "SwsU58Ribbon2K must be 2048 B");

/* 1,072 B N5 Transactional Involutory XOR Cavity (<= 16 KiB L1d) */
typedef struct {
    uint32_t active;
    uint32_t len_bytes;
    uint32_t commits;
    uint32_t rollbacks;
    uint32_t pre_mac32;
    uint32_t post_mac32;
    uint32_t xor_mac32;
    uint32_t epoch;
    uint64_t reserved[2];
    uint8_t  xor_delta[1024];
} SwsN5Cavity;
SWS_STATIC_ASSERT(sizeof(SwsN5Cavity) == 1072u, "SwsN5Cavity must be 1072 B");

/* 16 KiB L1d Single-Writer RCU Blackboard (0 B internal IPC) */
typedef struct {
    uint64_t completed_waves;
    uint64_t verified_waves;
    uint64_t best_unsat;
    uint64_t best_policy_u64;
    uint32_t n3a_trit;
    uint32_t peer_ok;
    uint32_t cavity_id;
    uint32_t shard_id;
    uint8_t  digest16[16];
} SwsRcuShard64;
SWS_STATIC_ASSERT(sizeof(SwsRcuShard64) == 64u, "SwsRcuShard64 must be 64 B");

typedef struct {
    SwsRcuShard64 shards[SWS_RCU_TOTAL_SHARDS]; /* 240 x 64 B = 15,360 B */
    uint64_t      commander_epoch;
    uint64_t      commander_order_u64;
    uint64_t      internal_ipc_messages; /* MUST stay == 0 */
    uint64_t      internal_ipc_bytes;    /* MUST stay == 0 */
    uint64_t      pad[4];
} SwsRcuBlackboard256;
SWS_STATIC_ASSERT(sizeof(SwsRcuBlackboard256) == 15424u, "SwsRcuBlackboard256 must fit <= 16 KiB L1d");

/* T-N2 Sparse XOR Delta Tunnel Headers */
typedef struct {
    uint32_t magic; /* "STN2" */
    uint32_t flags;
    uint64_t base_epoch;
    uint32_t total_particles;
    uint32_t delta_count;
    uint32_t shard_id;
    uint32_t mac32;
} SwsTunnelN2Header;
SWS_STATIC_ASSERT(sizeof(SwsTunnelN2Header) == 32u, "SwsTunnelN2Header must be 32 B");

typedef struct {
    uint32_t idx;
    uint32_t reserved;
    uint64_t xor_lo;
    uint64_t xor_hi;
} SwsTunnelN2Entry;
SWS_STATIC_ASSERT(sizeof(SwsTunnelN2Entry) == 24u, "SwsTunnelN2Entry must be 24 B");

/* 4,096 B qbit Pair-Mode Longitudinal Cavity + zkqx Role-B Clock (Exact Swarmdream/Pulsar Fit) */
typedef struct {
    uint32_t phase_a;      /* mod 4 */
    uint32_t phase_b;      /* mod 4 */
    int32_t  clock_a;      /* signed 28-bit clock */
    int32_t  clock_b;      /* signed 28-bit clock */
    int32_t  clock_outer;  /* signed 28-bit coupled clock */
    uint32_t schmidt_rank; /* 1 or 2 */
    uint32_t link_mode;    /* 0=free, 1=sync, 2=mirror */
    uint32_t zkqx_prev;    /* role-B differential receiver state */
    uint64_t seed;
    uint64_t step_count;
    SwsParticle16 carriers[253]; /* 253 x 16 B + 48 B header = 4096 B exact! */
} SwsQbitReg4K;
SWS_STATIC_ASSERT(sizeof(SwsQbitReg4K) == 4096u, "SwsQbitReg4K must be 4096 B");

/* Compact 3-SAT / General CNF N4 Shared Immutable Slab (read-only across all replicas) */
typedef struct {
    uint32_t n_vars;
    uint32_t n_clauses;
    uint32_t n_lits;
    uint32_t max_clause_len;
    uint64_t formula_digest;
    const int32_t  *lits;       /* signed DIMACS literals (+v / -v) */
    const uint32_t *cl_off;     /* n_clauses + 1 offsets */
    const uint32_t *occ_cl;     /* variable-to-clause occurrence list */
    const uint32_t *occ_off;    /* n_vars + 1 offsets (1-based indexing) */
} SwsFormulaViewN4;

/* ActiveFleetLedger Conservation Record */
typedef struct {
    uint64_t total_agents;
    uint64_t mode_a_solo;       /* 20% */
    uint64_t mode_b_rcu_teams;  /* 25% */
    uint64_t mode_c_reviewers;  /* 50% */
    uint64_t mode_d_reserve;    /* <= 5% */
    uint64_t active_executed;   /* >= 95% */
    uint64_t dormant_hidden;    /* MUST be 0 */
    uint64_t clean_cands;
    uint64_t repaired_cands;
    uint64_t quarantined_cands;
    uint64_t phase1_evals;
    uint64_t phase2a_evals;
    uint64_t phase2b_evals;
    uint64_t duplicate_count;   /* MUST be 0 */
} SwsActiveFleetLedger;

/* ============================================================================
 * 3. Bitwise, ARX Crypto, SplitMix64, SipHash-2-4-128 & Pass H Integrity
 * ============================================================================ */

SWS_HD uint64_t sws_rotl64(uint64_t x, unsigned r) {
    unsigned s = r & 63u;
    return (x << s) | (x >> ((64u - s) & 63u));
}

SWS_HD uint32_t sws_rotl32(uint32_t x, unsigned r) {
    unsigned s = r & 31u;
    return (x << s) | (x >> ((32u - s) & 31u));
}

SWS_HD uint32_t sws_ctz64(uint64_t x) {
    if (x == 0ULL) return 64u;
#ifdef __CUDA_ARCH__
    return (uint32_t)(__ffsll((long long)x) - 1);
#elif defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_ctzll(x);
#else
    uint32_t n = 0u;
    while ((x & 1ULL) == 0ULL) { x >>= 1u; n++; }
    return n;
#endif
}

SWS_HD uint32_t sws_clz32(uint32_t x) {
    if (x == 0u) return 32u;
#ifdef __CUDA_ARCH__
    return (uint32_t)__clz((int)x);
#elif defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_clz(x);
#else
    uint32_t n = 0u;
    while ((x & 0x80000000u) == 0u) { x <<= 1u; n++; }
    return n;
#endif
}

SWS_HD uint64_t sws_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27u)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31u);
}

SWS_HD uint64_t sws_load_le64(const uint8_t *p) {
    return ((uint64_t)p[0])        | ((uint64_t)p[1] << 8u)  |
           ((uint64_t)p[2] << 16u) | ((uint64_t)p[3] << 24u) |
           ((uint64_t)p[4] << 32u) | ((uint64_t)p[5] << 40u) |
           ((uint64_t)p[6] << 48u) | ((uint64_t)p[7] << 56u);
}

SWS_HD void sws_store_le64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
    p[4] = (uint8_t)((v >> 32u) & 0xFFu);
    p[5] = (uint8_t)((v >> 40u) & 0xFFu);
    p[6] = (uint8_t)((v >> 48u) & 0xFFu);
    p[7] = (uint8_t)((v >> 56u) & 0xFFu);
}

SWS_HD uint32_t sws_load_le32(const uint8_t *p) {
    return ((uint32_t)p[0])        | ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
}

SWS_HD void sws_store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

/* IMP-3 Keyed ARX MAC32 over arbitrary bytes (strict-aliasing safe, 0 LUT) */
SWS_HD uint32_t sws_mac32_bytes(const uint8_t *data, size_t len, uint64_t k0, uint64_t k1) {
    uint64_t v0 = 0x736F6D6570736575ULL ^ k0;
    uint64_t v1 = 0x646F72616E646F6DULL ^ k1;
    uint64_t v2 = 0x6C7967656E657261ULL ^ k0 ^ (uint64_t)len;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    size_t i = 0u;
    while (i + 8u <= len) {
        uint64_t m = sws_load_le64(data + i);
        v3 ^= m;
        for (int r = 0; r < 2; ++r) {
            v0 += v1; v1 = sws_rotl64(v1, 13u) ^ v0; v0 = sws_rotl64(v0, 32u);
            v2 += v3; v3 = sws_rotl64(v3, 16u) ^ v2;
            v0 += v3; v3 = sws_rotl64(v3, 21u) ^ v0;
            v2 += v1; v1 = sws_rotl64(v1, 17u) ^ v2; v2 = sws_rotl64(v2, 32u);
        }
        v0 ^= m;
        i += 8u;
    }
    uint64_t last = ((uint64_t)len & 0xFFULL) << 56u;
    for (size_t b = 0u; i + b < len; ++b) {
        last |= ((uint64_t)data[i + b]) << (b * 8u);
    }
    v3 ^= last;
    for (int r = 0; r < 2; ++r) {
        v0 += v1; v1 = sws_rotl64(v1, 13u) ^ v0; v0 = sws_rotl64(v0, 32u);
        v2 += v3; v3 = sws_rotl64(v3, 16u) ^ v2;
        v0 += v3; v3 = sws_rotl64(v3, 21u) ^ v0;
        v2 += v1; v1 = sws_rotl64(v1, 17u) ^ v2; v2 = sws_rotl64(v2, 32u);
    }
    v0 ^= last;
    v2 ^= 0xFFULL;
    for (int r = 0; r < 4; ++r) {
        v0 += v1; v1 = sws_rotl64(v1, 13u) ^ v0; v0 = sws_rotl64(v0, 32u);
        v2 += v3; v3 = sws_rotl64(v3, 16u) ^ v2;
        v0 += v3; v3 = sws_rotl64(v3, 21u) ^ v0;
        v2 += v1; v1 = sws_rotl64(v1, 17u) ^ v2; v2 = sws_rotl64(v2, 32u);
    }
    uint64_t h = v0 ^ v1 ^ v2 ^ v3;
    return (uint32_t)(h ^ (h >> 32u));
}

SWS_HD void sws_siphash24_128(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t out16[16]) {
    uint64_t k0 = sws_load_le64(key);
    uint64_t k1 = sws_load_le64(key + 8u);
    uint64_t v0 = 0x736F6D6570736575ULL ^ k0;
    uint64_t v1 = 0x646F72616E646F6DULL ^ k1;
    uint64_t v2 = 0x6C7967656E657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    v1 ^= 0xEEULL;
    size_t i = 0u;
    while (i + 8u <= len) {
        uint64_t m = sws_load_le64(msg + i);
        v3 ^= m;
        for (int r = 0; r < 2; ++r) {
            v0 += v1; v1 = sws_rotl64(v1, 13u) ^ v0; v0 = sws_rotl64(v0, 32u);
            v2 += v3; v3 = sws_rotl64(v3, 16u) ^ v2;
            v0 += v3; v3 = sws_rotl64(v3, 21u) ^ v0;
            v2 += v1; v1 = sws_rotl64(v1, 17u) ^ v2; v2 = sws_rotl64(v2, 32u);
        }
        v0 ^= m;
        i += 8u;
    }
    uint64_t b = ((uint64_t)len & 0xFFULL) << 56u;
    for (size_t j = 0u; i + j < len; ++j) b |= ((uint64_t)msg[i + j]) << (j * 8u);
    v3 ^= b;
    for (int r = 0; r < 2; ++r) {
        v0 += v1; v1 = sws_rotl64(v1, 13u) ^ v0; v0 = sws_rotl64(v0, 32u);
        v2 += v3; v3 = sws_rotl64(v3, 16u) ^ v2;
        v0 += v3; v3 = sws_rotl64(v3, 21u) ^ v0;
        v2 += v1; v1 = sws_rotl64(v1, 17u) ^ v2; v2 = sws_rotl64(v2, 32u);
    }
    v0 ^= b;
    v2 ^= 0xEEULL;
    for (int r = 0; r < 4; ++r) {
        v0 += v1; v1 = sws_rotl64(v1, 13u) ^ v0; v0 = sws_rotl64(v0, 32u);
        v2 += v3; v3 = sws_rotl64(v3, 16u) ^ v2;
        v0 += v3; v3 = sws_rotl64(v3, 21u) ^ v0;
        v2 += v1; v1 = sws_rotl64(v1, 17u) ^ v2; v2 = sws_rotl64(v2, 32u);
    }
    uint64_t h0 = v0 ^ v1 ^ v2 ^ v3;
    v1 ^= 0xDDULL;
    for (int r = 0; r < 4; ++r) {
        v0 += v1; v1 = sws_rotl64(v1, 13u) ^ v0; v0 = sws_rotl64(v0, 32u);
        v2 += v3; v3 = sws_rotl64(v3, 16u) ^ v2;
        v0 += v3; v3 = sws_rotl64(v3, 21u) ^ v0;
        v2 += v1; v1 = sws_rotl64(v1, 17u) ^ v2; v2 = sws_rotl64(v2, 32u);
    }
    uint64_t h1 = v0 ^ v1 ^ v2 ^ v3;
    sws_store_le64(out16, h0);
    sws_store_le64(out16 + 8u, h1);
}

SWS_HD bool sws_ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0u;
    for (size_t i = 0u; i < len; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

/* Canonical Pass H {1,1,1,1} Vacuum Involution: applying twice restores exact bits */
SWS_HD SwsParticle16 sws_passh_vacuum_involute16(SwsParticle16 p) {
    SwsParticle16 out;
    out.lane[0] = p.lane[0] ^ 0x00155555u;
    out.lane[1] = p.lane[1] ^ 0x002AAAAAu;
    out.lane[2] = p.lane[2] ^ 0x00155555u;
    out.lane[3] = p.lane[3] ^ 0x002AAAAAu;
    return out;
}

/* 26-bit standalone Pass H tag */
SWS_HD uint32_t sws_passh_tag26(uint64_t seed, uint64_t bank, uint64_t coord, uint64_t payload, uint32_t n3a) {
    uint64_t h = sws_splitmix64(payload ^ sws_rotl64(coord, 17u) ^ sws_rotl64(bank, 37u) ^ ((uint64_t)n3a << 58u) ^ seed);
    return (uint32_t)(h & 0x03FFFFFFu);
}

SWS_HD SwsParticle16 sws_passh_encode(uint64_t seed, uint64_t bank, uint64_t coord, uint64_t payload, uint32_t n3a) {
    uint32_t tr = n3a & 3u;
    uint32_t salt = (uint32_t)((coord ^ bank) & 7u);
    uint32_t tag26 = sws_passh_tag26(seed, bank, coord, payload, tr);
    uint32_t par17 = tag26 & 0x1FFFFu;
    uint32_t tag6  = (tag26 >> 17u) & 0x3Fu;
    SwsParticle16 p;
    p.lane[0] = SWS_VACUUM_WORD | (uint32_t)(payload & SWS_MANT_MASK);
    p.lane[1] = SWS_VACUUM_WORD | (uint32_t)((payload >> 23u) & SWS_MANT_MASK);
    p.lane[2] = SWS_VACUUM_WORD | (uint32_t)((payload >> 46u) & 0x3FFFFu) | (tr << 18u) | (salt << 20u);
    p.lane[3] = SWS_VACUUM_WORD | par17 | (tag6 << 17u);
    return p;
}

SWS_HD bool sws_passh_decode(uint64_t seed, uint64_t bank, uint64_t coord, SwsParticle16 p,
                             uint64_t *payload_out, uint32_t *n3a_out) {
    for (int i = 0; i < 4; ++i) {
        if ((p.lane[i] & ~SWS_MANT_MASK) != SWS_VACUUM_WORD) return false;
    }
    uint64_t lo  = (uint64_t)(p.lane[0] & SWS_MANT_MASK);
    uint64_t mid = (uint64_t)(p.lane[1] & SWS_MANT_MASK);
    uint64_t hi  = (uint64_t)(p.lane[2] & 0x3FFFFu);
    uint32_t tr  = (p.lane[2] >> 18u) & 3u;
    uint32_t slt = (p.lane[2] >> 20u) & 7u;
    uint32_t p17 = p.lane[3] & 0x1FFFFu;
    uint32_t t6  = (p.lane[3] >> 17u) & 0x3Fu;
    uint64_t payload = lo | (mid << 23u) | (hi << 46u);
    if (slt != (uint32_t)((coord ^ bank) & 7u)) return false;
    uint32_t tag26 = sws_passh_tag26(seed, bank, coord, payload, tr);
    if (p17 != (tag26 & 0x1FFFFu)) return false;
    if (t6  != ((tag26 >> 17u) & 0x3Fu)) return false;
    *payload_out = payload;
    *n3a_out = tr;
    return true;
}

/* ============================================================================
 * 4. SwarmSAT 16-Bit Agent Record (Swarmdream-Compatible 4-per-Pass-H Carrier)
 *    Bit 0     : current Boolean value x in {0, 1}
 *    Bits 1..3 : 3 recent decisions history
 *    Bits 4..6 : 3-bit learned preference q0 (for x = 0)
 *    Bits 7..9 : 3-bit learned preference q1 (for x = 1)
 *    Bits 10..11: 2-bit stagnation counter
 *    Bits 12..15: 4-bit bounded policy/temperature genome
 * ============================================================================ */

SWS_HD uint16_t sws_agent_pack(uint32_t val, uint32_t hist, uint32_t q0, uint32_t q1,
                               uint32_t stag, uint32_t policy) {
    return (uint16_t)((val & 1u) | ((hist & 7u) << 1u) | ((q0 & 7u) << 4u) |
                      ((q1 & 7u) << 7u) | ((stag & 3u) << 10u) | ((policy & 15u) << 12u));
}

SWS_HD uint32_t sws_agent_val(uint16_t a)    { return (uint32_t)(a & 1u); }
SWS_HD uint32_t sws_agent_hist(uint16_t a)   { return (uint32_t)((a >> 1u) & 7u); }
SWS_HD uint32_t sws_agent_q0(uint16_t a)     { return (uint32_t)((a >> 4u) & 7u); }
SWS_HD uint32_t sws_agent_q1(uint16_t a)     { return (uint32_t)((a >> 7u) & 7u); }
SWS_HD uint32_t sws_agent_stag(uint16_t a)   { return (uint32_t)((a >> 10u) & 3u); }
SWS_HD uint32_t sws_agent_policy(uint16_t a) { return (uint32_t)((a >> 12u) & 15u); }

SWS_HD uint16_t sws_quad_get(uint64_t payload64, uint32_t lane) {
    return (uint16_t)((payload64 >> ((lane & 3u) * 16u)) & 0xFFFFu);
}

SWS_HD uint64_t sws_quad_set(uint64_t payload64, uint32_t lane, uint16_t a) {
    uint32_t sh = (lane & 3u) * 16u;
    return (payload64 & ~(0xFFFFULL << sh)) | ((uint64_t)a << sh);
}

/* ============================================================================
 * 5. Zero-LUT, Zero-FMA, Zero-Div Algebraic pbit Sigmoid Threshold
 *    P(x = 1) = 1 / (1 + exp(-field_q8 / 256)) scaled to [0, 2^32 - 1]
 *    Exact bit-parity across GCC, Clang, CUDA sm_86/sm_75, and WASM32!
 * ============================================================================ */

/* Division-free Q32 ratio: floor((num << 32) / den) for 0 < num <= den, den > 0 */
SWS_HD uint32_t sws_div_q32_nodiv(uint64_t num, uint64_t den) {
    if (den == 0ULL) return 0xFFFFFFFFu;
    if (num >= den) return 0xFFFFFFFFu;
    /* Normalize den into [2^31, 2^32) so 32-bit Newton reciprocal converges in 5 steps */
    uint32_t hi = (uint32_t)(den >> 32u);
    uint32_t shift_down = 0u;
    if (hi != 0u) {
        shift_down = 32u - sws_clz32(hi);
        den >>= shift_down;
        num >>= shift_down;
    }
    uint32_t d32 = (uint32_t)den;
    uint32_t lz = sws_clz32(d32);
    uint64_t dn = (uint64_t)d32 << lz; /* in [2^31, 2^32) */
    uint64_t nn = num << lz;
    /* Exact safe initial guess in [0.75 * 2^31, 2^31] so dn * x in [1.0, 1.5] * 2^62 */
    uint64_t x = 0x80000000ULL - ((dn - 0x80000000ULL) >> 2u);
    for (int it = 0; it < 6; ++it) {
        uint64_t prod = (dn * x) >> 31u;
        uint64_t corr = 0x100000000ULL - prod;
        x = (x * corr) >> 31u;
    }
    /* Now dn * x ~ 2^62, so (nn * x) >> 30 ~ (nn << 32) / dn */
    uint64_t q = (nn * x) >> 30u;
    uint64_t target = nn << 32u;
    while (q < 0xFFFFFFFFULL && (q + 1ULL) * dn <= target) q++;
    while (q > 0ULL && q * dn > target) q--;
    return (uint32_t)q;
}

SWS_HD uint32_t sws_pbit_threshold_u32(int32_t field_q8) {
    if (field_q8 == 0) return 0x80000000u; /* Exact 50.0% tie */
    bool neg = (field_q8 < 0);
    uint32_t mag_q8 = neg ? (uint32_t)(-field_q8) : (uint32_t)field_q8;
    if (mag_q8 >= 4096u) return neg ? 0u : 0xFFFFFFFFu; /* |z| >= 16 saturates */

    /* Range reduction: z_q16 = k * LN2_Q16 + r_q16, LN2_Q16 = 45426 */
    uint32_t z_q16 = mag_q8 << 8u;
    uint32_t k = (uint32_t)(((uint64_t)z_q16 * 94548ULL) >> 32u);
    uint32_t r = z_q16 - k * 45426u;
    if (r >= 45426u) { r -= 45426u; k++; }
    if (k > 24u) return neg ? 0u : 0xFFFFFFFFu;

    /* [2/2] Pade for exp(-r) = num / den, r in [0, ln 2) */
    uint64_t r2 = ((uint64_t)r * (uint64_t)r) >> 16u;
    uint64_t base = 12ULL * 65536ULL;
    uint64_t six_r = 6ULL * (uint64_t)r;
    uint64_t num = base - six_r + r2;
    uint64_t den = base + six_r + r2;

    /* 1 / (1 + exp(-z)) = (den << k) / ((den << k) + num) */
    uint64_t d_sh = den << k;
    uint32_t prob = sws_div_q32_nodiv(d_sh, d_sh + num);
    return neg ? (0xFFFFFFFFu - prob) : prob;
}

/* Counter-based deterministic draw keyed by (seed, replica, restart, sweep, var, purpose) */
SWS_HD uint32_t sws_draw_u32(uint64_t seed, uint32_t replica, uint32_t restart,
                             uint32_t sweep, uint32_t var_idx, uint32_t purpose) {
    uint64_t k0 = seed ^ ((uint64_t)replica * 0x9E3779B97F4A7C15ULL);
    uint64_t k1 = ((uint64_t)restart << 32u) | (uint64_t)sweep;
    uint64_t k2 = ((uint64_t)var_idx << 8u) | (uint64_t)(purpose & 0xFFu);
    return (uint32_t)(sws_splitmix64(k0 ^ sws_splitmix64(k1 ^ sws_rotl64(k2, 19u))) >> 32u);
}

SWS_HD uint32_t sws_pbit_sample_bit(uint64_t seed, uint32_t replica, uint32_t restart,
                                    uint32_t sweep, uint32_t var_idx, uint32_t purpose,
                                    int32_t field_q8) {
    uint32_t thr = sws_pbit_threshold_u32(field_q8);
    uint32_t u = sws_draw_u32(seed, replica, restart, sweep, var_idx, purpose);
    return (u < thr) ? 1u : 0u;
}

/* ============================================================================
 * 6. N3a Trit Plane, N5 Transactional XOR Cavity, U58 Ribbon & U57 QMC
 * ============================================================================ */

SWS_HD void sws_trit_plane_clear(SwsTritPlane64 *tp) { tp->lo = 0ULL; tp->hi = 0ULL; }

SWS_HD void sws_trit_plane_set(SwsTritPlane64 *tp, uint32_t idx, uint32_t trit) {
    uint32_t i = idx & 63u;
    uint64_t mask = 1ULL << i;
    if (trit & 1u) tp->lo |= mask; else tp->lo &= ~mask;
    if (trit & 2u) tp->hi |= mask; else tp->hi &= ~mask;
}

SWS_HD uint32_t sws_trit_plane_get(const SwsTritPlane64 *tp, uint32_t idx) {
    uint32_t i = idx & 63u;
    return (uint32_t)(((tp->lo >> i) & 1ULL) | (((tp->hi >> i) & 1ULL) << 1u));
}

/* Non-vacuum active mask (skip all 0=VACUUM items in O(1) via sws_ctz64) */
SWS_HD uint64_t sws_trit_plane_active_mask(const SwsTritPlane64 *tp) {
    return tp->lo | tp->hi;
}

SWS_HD void sws_n5_cavity_init(SwsN5Cavity *c) {
    c->active = 0u; c->len_bytes = 0u; c->commits = 0u; c->rollbacks = 0u;
    c->pre_mac32 = 0u; c->post_mac32 = 0u; c->xor_mac32 = 0u; c->epoch = 0u;
    c->reserved[0] = 0ULL; c->reserved[1] = 0ULL;
    for (uint32_t i = 0u; i < 1024u; ++i) c->xor_delta[i] = 0u;
}

SWS_HD int sws_n5_cavity_begin(SwsN5Cavity *c, uint8_t *live, const uint8_t *proposed,
                               uint32_t len, uint64_t k0, uint64_t k1) {
    if (c->active != 0u || len == 0u || len > 1024u) return -1;
    c->pre_mac32 = sws_mac32_bytes(live, len, k0, k1);
    for (uint32_t i = 0u; i < len; ++i) {
        uint8_t d = (uint8_t)(live[i] ^ proposed[i]);
        c->xor_delta[i] = d;
        live[i] ^= d;
    }
    c->post_mac32 = sws_mac32_bytes(live, len, k0, k1);
    c->xor_mac32  = sws_mac32_bytes(c->xor_delta, len, k0, k1);
    c->len_bytes  = len;
    c->active     = 1u;
    c->epoch++;
    return 0;
}

SWS_HD int sws_n5_cavity_commit(SwsN5Cavity *c, const uint8_t *live, uint64_t k0, uint64_t k1) {
    if (c->active == 0u) return -1;
    if (sws_mac32_bytes(live, c->len_bytes, k0, k1) != c->post_mac32) return -2;
    c->active = 0u;
    c->commits++;
    return 0;
}

SWS_HD int sws_n5_cavity_rollback(SwsN5Cavity *c, uint8_t *live, uint64_t k0, uint64_t k1) {
    if (c->active == 0u) return -1;
    if (sws_mac32_bytes(c->xor_delta, c->len_bytes, k0, k1) != c->xor_mac32) return -2;
    for (uint32_t i = 0u; i < c->len_bytes; ++i) {
        live[i] ^= c->xor_delta[i];
    }
    if (sws_mac32_bytes(live, c->len_bytes, k0, k1) != c->pre_mac32) return -3;
    c->active = 0u;
    c->rollbacks++;
    return 0;
}

/* U58 Banded Ribbon 2 KiB duplicate-signature detector */
SWS_HD void sws_u58_clear(SwsU58Ribbon2K *r) {
    for (uint32_t i = 0u; i < 256u; ++i) r->words[i] = 0ULL;
}

SWS_HD bool sws_u58_query_or_insert(SwsU58Ribbon2K *r, uint64_t sig) {
    uint64_t h1 = sws_splitmix64(sig ^ 0x5535385249424231ULL);
    uint64_t h2 = sws_splitmix64(sig ^ 0x5535385249424232ULL);
    uint32_t w1 = (uint32_t)(h1 & 255u), b1 = (uint32_t)((h1 >> 8u) & 63u);
    uint32_t w2 = (uint32_t)(h2 & 255u), b2 = (uint32_t)((h2 >> 8u) & 63u);
    uint64_t m1 = 1ULL << b1, m2 = 1ULL << b2;
    bool present = ((r->words[w1] & m1) != 0ULL) && ((r->words[w2] & m2) != 0ULL);
    r->words[w1] |= m1;
    r->words[w2] |= m2;
    return present;
}

/* U57 Bit-Reversed Laine-Karras / Owen-Sobol QMC probe in [0, 2^32 - 1] */
SWS_HD uint32_t sws_u57_qmc_probe(uint32_t idx, uint32_t seed) {
    uint32_t x = idx;
    x = ((x & 0x55555555u) << 1u) | ((x & 0xAAAAAAAAu) >> 1u);
    x = ((x & 0x33333333u) << 2u) | ((x & 0xCCCCCCCCu) >> 2u);
    x = ((x & 0x0F0F0F0Fu) << 4u) | ((x & 0xF0F0F0F0u) >> 4u);
    x = ((x & 0x00FF00FFu) << 8u) | ((x & 0xFF00FF00u) >> 8u);
    x = (x << 16u) | (x >> 16u);
    x += seed;
    x ^= x * 0x6C50B47Cu;
    x ^= x * 0xB82F1E52u;
    x ^= x * 0xC7AFE638u;
    x ^= x * 0x8D22F6E6u;
    x = ((x & 0x55555555u) << 1u) | ((x & 0xAAAAAAAAu) >> 1u);
    x = ((x & 0x33333333u) << 2u) | ((x & 0xCCCCCCCCu) >> 2u);
    x = ((x & 0x0F0F0F0Fu) << 4u) | ((x & 0xF0F0F0F0u) >> 4u);
    x = ((x & 0x00FF00FFu) << 8u) | ((x & 0xFF00FF00u) >> 8u);
    return (x << 16u) | (x >> 16u);
}

/* ============================================================================
 * 7. qbit Pair-Mode 4 KiB Register (O(1) mod-4 Clock) + zkqx Role-B Schedule
 * ============================================================================ */

SWS_HD void sws_qbit_init(SwsQbitReg4K *q, uint64_t seed, uint32_t link_mode) {
    q->phase_a = 0u; q->phase_b = 0u;
    q->clock_a = 0;  q->clock_b = 0; q->clock_outer = 0;
    q->schmidt_rank = (link_mode != 0u) ? 2u : 1u;
    q->link_mode = link_mode;
    q->zkqx_prev = 0u;
    q->seed = seed;
    q->step_count = 0ULL;
    for (uint32_t i = 0u; i < 253u; ++i) {
        q->carriers[i] = sws_passh_encode(seed, 0x51424954ULL, i, 0ULL, SWS_N3A_ACTIVE);
    }
}

/* O(1) periodic mod-4 horizon jump for signed +/-steps */
SWS_HD void sws_qbit_drive_o1(SwsQbitReg4K *q, uint32_t which, int32_t steps) {
    uint32_t m = (uint32_t)(steps & 3);
    if (which == 0u || which == 2u) {
        q->clock_a = (int32_t)(((q->clock_a + steps) & 0x0FFFFFFF));
        q->phase_a = (q->phase_a + m) & 3u;
    }
    if (which == 1u || which == 2u) {
        q->clock_b = (int32_t)(((q->clock_b + steps) & 0x0FFFFFFF));
        q->phase_b = (q->phase_b - m) & 3u; /* conjugate Sdg */
    }
    if (which == 2u) {
        q->clock_outer = (int32_t)(((q->clock_outer + steps) & 0x0FFFFFFF));
        if (m & 1u) q->schmidt_rank = (q->schmidt_rank == 1u) ? 2u : 1u;
    }
    q->step_count++;
}

/* Simulated joint paired restart bit (outcome in 0..3: bit0=side_a, bit1=side_b) */
SWS_HD uint32_t sws_qbit_paired_restart_bits(const SwsQbitReg4K *q, uint32_t pair_id, uint32_t sweep) {
    uint32_t r = sws_draw_u32(q->seed ^ ((uint64_t)q->phase_a << 32u) ^ (uint64_t)q->phase_b,
                              pair_id, (uint32_t)q->clock_outer, sweep, q->schmidt_rank, 0x51u);
    uint32_t a_bit = r & 1u;
    if (q->link_mode == 1u && q->schmidt_rank == 2u) {
        return a_bit | (a_bit << 1u); /* Sync */
    }
    if (q->link_mode == 2u && q->schmidt_rank == 2u) {
        return a_bit | ((a_bit ^ 1u) << 1u); /* Mirror (anti-correlated restart diversity!) */
    }
    return r & 3u; /* Free / independent */
}

/* zkqx Role-B deterministic clock bit & bounded temperature modulation */
SWS_HD uint32_t sws_zkqx_clock_bit(uint64_t seed, uint32_t tick) {
    uint32_t phase = ((tick & 1u) ^ ((tick >> 2u) & 1u)) & 1u;
    uint64_t h = sws_splitmix64(seed ^ ((uint64_t)(tick >> 3u) * 0x9E3779B97F4A7C15ULL));
    return (uint32_t)(((h >> (tick & 63u)) & 1ULL) ^ phase);
}

/* Bounded zkqx temperature kick in Q8: modulates base_temp_q8 within [0.75x, 1.50x] */
SWS_HD uint32_t sws_zkqx_temp_q8(uint64_t seed, uint32_t tick, uint32_t base_temp_q8) {
    uint32_t b0 = sws_zkqx_clock_bit(seed, tick);
    uint32_t b1 = sws_zkqx_clock_bit(seed, tick + 1u);
    uint32_t mult = (b0 == 0u && b1 == 0u) ? 3u : (b0 == 1u && b1 == 1u) ? 6u : 4u;
    uint32_t t = (base_temp_q8 * mult) >> 2u;
    return (t < 64u) ? 64u : (t > 2048u) ? 2048u : t;
}

/* ============================================================================
 * 8. Canonical Highwayman Framing (Fail-Closed Inbound + Outbound + Bus Rule)
 * ============================================================================ */

SWS_HD uint32_t sws_tunnel_decide_bus(uint64_t working_set_bytes, uint32_t batch_size,
                                      uint32_t n3a_trit, bool scalar_only) {
    if (n3a_trit == SWS_N3A_VACUUM) return SWS_BUS_N3A_VACUUM;
    if (scalar_only) return SWS_BUS_SCALAR_DAAT20;
    if (working_set_bytes <= 524288ULL && batch_size <= 4096u) return SWS_BUS_CPU_LOCAL;
    if (working_set_bytes <= SWS_L2_TILE_CAP_BYTES) return SWS_BUS_STAY_LOCAL;
    return SWS_BUS_TUNNEL_TN2;
}

SWS_HD void sws_daat20_seal(SwsDaatSep20 *d, uint64_t k0, uint64_t k1) {
    d->magic = SWS_MAGIC_DAAT;
    d->mac32 = sws_mac32_bytes((const uint8_t *)d, 16u, k0, k1);
}

SWS_HD bool sws_daat20_verify(const SwsDaatSep20 *d, uint64_t k0, uint64_t k1) {
    if (d->magic != SWS_MAGIC_DAAT) return false;
    return d->mac32 == sws_mac32_bytes((const uint8_t *)d, 16u, k0, k1);
}

SWS_HD bool sws_sl2_det_is_one(uint16_t a, uint16_t b, uint16_t c, uint16_t d) {
    uint64_t ad = ((uint64_t)a * (uint64_t)d) % SWS_SL2_PRIME;
    uint64_t bc = ((uint64_t)b * (uint64_t)c) % SWS_SL2_PRIME;
    uint64_t det = (ad + SWS_SL2_PRIME - bc) % SWS_SL2_PRIME;
    return det == 1ULL;
}

SWS_HD bool sws_hwm1_seal_sl2(SwsHwm1Sl2_88 *env, int32_t signed_epoch,
                              uint16_t q, uint16_t p,
                              uint16_t a, uint16_t b, uint16_t c, uint16_t d,
                              uint64_t policy_u64, uint64_t wave_id,
                              const uint8_t state_root[32],
                              const uint8_t sip_key[16], uint64_t k0, uint64_t k1) {
    if (!sws_sl2_det_is_one(a, b, c, d)) return false;
    env->magic = SWS_MAGIC_HWM1;
    env->signed_epoch = signed_epoch;
    env->sl2_q = (uint16_t)(q % SWS_SL2_PRIME);
    env->sl2_p = (uint16_t)(p % SWS_SL2_PRIME);
    env->sl2_a = a; env->sl2_b = b; env->sl2_c = c; env->sl2_d = d;
    env->policy_u64 = policy_u64;
    env->wave_id = wave_id;
    for (uint32_t i = 0u; i < 32u; ++i) env->state_root[i] = state_root[i];
    env->mac32 = 0u;
    env->mac32 = sws_mac32_bytes((const uint8_t *)env, 20u, k0, k1);
    sws_siphash24_128(sip_key, (const uint8_t *)env, 72u, env->siphash128);
    return true;
}

SWS_HD bool sws_hwm1_verify_sl2(const SwsHwm1Sl2_88 *env, const uint8_t sip_key[16],
                                uint64_t k0, uint64_t k1) {
    if (env->magic != SWS_MAGIC_HWM1) return false;
    if (!sws_sl2_det_is_one(env->sl2_a, env->sl2_b, env->sl2_c, env->sl2_d)) return false;
    if (env->mac32 != sws_mac32_bytes((const uint8_t *)env, 20u, k0, k1)) return false;
    uint8_t expect[16];
    sws_siphash24_128(sip_key, (const uint8_t *)env, 72u, expect);
    return sws_ct_eq(expect, env->siphash128, 16u);
}

SWS_HD void sws_hwm1_step_sl2(SwsHwm1Sl2_88 *env, bool forward,
                              const uint8_t sip_key[16], uint64_t k0, uint64_t k1) {
    uint64_t q = env->sl2_q, p = env->sl2_p;
    uint64_t nq, np;
    if (forward) {
        nq = (env->sl2_a * q + env->sl2_b * p) % SWS_SL2_PRIME;
        np = (env->sl2_c * q + env->sl2_d * p) % SWS_SL2_PRIME;
        env->signed_epoch += 1;
    } else {
        uint64_t nb = (SWS_SL2_PRIME - (env->sl2_b % SWS_SL2_PRIME)) % SWS_SL2_PRIME;
        uint64_t nc = (SWS_SL2_PRIME - (env->sl2_c % SWS_SL2_PRIME)) % SWS_SL2_PRIME;
        nq = (env->sl2_d * q + nb * p) % SWS_SL2_PRIME;
        np = (nc * q + env->sl2_a * p) % SWS_SL2_PRIME;
        env->signed_epoch -= 1;
    }
    env->sl2_q = (uint16_t)nq;
    env->sl2_p = (uint16_t)np;
    env->mac32 = sws_mac32_bytes((const uint8_t *)env, 20u, k0, k1);
    sws_siphash24_128(sip_key, (const uint8_t *)env, 72u, env->siphash128);
}

/* ============================================================================
 * 9. Bijective Combinatorial Addressing (0 Duplicates, 0 VRAM Hash Table)
 * ============================================================================ */

SWS_HD uint64_t sws_bijective_cand_id(uint64_t idx, uint64_t prime_stride, uint64_t offset, uint64_t space) {
    if (space == 0ULL) return 0ULL;
    /* Assumes gcd(prime_stride, space) == 1 */
    return ((idx * prime_stride) + offset) % space;
}

/* ============================================================================
 * 10. Phase IV Outermost-Edge Softerspace Cavities (16 KiB L1d, 832 Zero-Copy Branches)
 *     250,000+ regimes x 16,384 limbs -> 10^65,536,000,000 > (10^250,000)^250,000
 *     logical addressable hyperfactored scout manifold at 0 B vacuum!
 * ============================================================================ */

#define SWS_HYBRID_HUBS          64u       /*  64 x 64 B =  4,096 B hubs */
#define SWS_HYBRID_LEAVES        768u      /* 768 x 16 B = 12,288 B micro-leaves */
#define SWS_HYBRID_TOTAL         832u      /* 832 concurrent zero-copy branches in exact 16 KiB L1d! */
#define SWS_CAVITY_MAX_DEPTH     8u        /* Squash depth <= 8 keeps O(1) Bloom hit rate >= 94% */
#define SWS_REGIME_ADDR_SPACE    250000u   /* 250,000 regimes x 10^262,144 = 10^65.536B > (10^250k)^250k */
#define SWS_LIMBS_PER_REGIME     16384u    /* 16,384 limbs x 16 decimal digits = 10^262,144 per regime */

/* 64 B Cache-Line Zero-Copy Cavity Hub (0 B copy of ambient N4 formula/assignment slab!) */
typedef struct {
    uint16_t parent_id;      /* 0xFFFF = root; else [0..63] */
    uint8_t  depth;          /* [0..8] */
    uint8_t  n_deltas;       /* [0..2] active sparse XOR deltas */
    uint8_t  hwm1_state;     /* [2b N3a | 2b tier | 2b cache | 2b route] */
    uint8_t  regime_class;   /* SAT search regime class [0..3] */
    uint16_t mdl_tax_bits;   /* Sparse delta description length (Hutter 2x MDL) */
    uint32_t regime_id;      /* Hierarchical regime coordinate [0..250,000+) */
    uint32_t limb_idx[2];    /* Sparse limb/word coordinates */
    uint64_t cum_bloom64;    /* Cumulative OR-bloom -> 1-instruction O(1) clean read! */
    uint64_t xor_mask[2];    /* Involutory N2/N5 XOR flip deltas */
    uint64_t score_q16;      /* Exact Q16 unsat/energy score */
    uint32_t epoch;
    uint32_t pass_h_mac;     /* IMP-3 ARX MAC32 binding hub to parent chain */
} SwsCavityNode64;
SWS_STATIC_ASSERT(sizeof(SwsCavityNode64) == 64u, "SwsCavityNode64 must be exact 64 B");

/* 16 B Micro-Leaf Scout (768 micro-leaves in 12 KiB L1d!) */
typedef struct {
    uint16_t parent_id;      /* [0..831] */
    uint8_t  depth;
    uint8_t  hwm1_state;
    uint16_t limb_idx;       /* Word/limb coordinate [0..16383] */
    uint16_t mdl_tax_bits;
    uint32_t xor_delta32;    /* 32-bit involutory XOR variable-flip delta */
    uint32_t mini_bloom32;   /* Cumulative 32-bit OR-bloom for O(1) clean read */
} SwsCavityMicro16;
SWS_STATIC_ASSERT(sizeof(SwsCavityMicro16) == 16u, "SwsCavityMicro16 must be exact 16 B");

/* Exact 16,384 B L1d Hybrid Zero-Copy Cavity Tree (832 concurrent SAT scout branches!) */
typedef struct {
    SwsCavityNode64  hubs[SWS_HYBRID_HUBS];     /*  64 x 64 B =  4,096 B */
    SwsCavityMicro16 leaves[SWS_HYBRID_LEAVES]; /* 768 x 16 B = 12,288 B */
} SwsCavityHybrid16K;
SWS_STATIC_ASSERT(sizeof(SwsCavityHybrid16K) == 16384u, "AP-1: SwsCavityHybrid16K must be exact 16 KiB L1d");

typedef struct {
    uint32_t hub_count;
    uint32_t leaf_count;
    uint32_t bloom_fast_hits;
    uint32_t overlay_walks;
    uint32_t mdl_accepted;
    uint32_t mdl_rejected;
    uint32_t squash_count;
    uint32_t reserved;
    uint64_t key;
} SwsHybridMeta40;
SWS_STATIC_ASSERT(sizeof(SwsHybridMeta40) == 40u, "SwsHybridMeta40 must be 40 B");

SWS_HD uint32_t sws_cavity_node_mac32(const SwsCavityNode64 *n, uint64_t key) {
    return sws_mac32_bytes((const uint8_t *)n, 60u, key, SWS_DEFAULT_K1);
}

SWS_HD void sws_hybrid_init(SwsCavityHybrid16K *hy, SwsHybridMeta40 *meta, uint64_t key) {
    meta->hub_count = 1u;
    meta->leaf_count = 0u;
    meta->bloom_fast_hits = 0u;
    meta->overlay_walks = 0u;
    meta->mdl_accepted = 0u;
    meta->mdl_rejected = 0u;
    meta->squash_count = 0u;
    meta->reserved = 0u;
    meta->key = key;
    SwsCavityNode64 *root = &hy->hubs[0];
    root->parent_id = 0xFFFFu;
    root->depth = 0u;
    root->n_deltas = 0u;
    root->hwm1_state = (uint8_t)SWS_N3A_CERTIFIED;
    root->regime_class = 0u;
    root->mdl_tax_bits = 0u;
    root->regime_id = 0u;
    root->limb_idx[0] = 0u; root->limb_idx[1] = 0u;
    root->cum_bloom64 = 0ULL;
    root->xor_mask[0] = 0ULL; root->xor_mask[1] = 0ULL;
    root->score_q16 = 0ULL;
    root->epoch = 0u;
    root->pass_h_mac = sws_cavity_node_mac32(root, key);
}

SWS_HD int32_t sws_hybrid_fork_hub(SwsCavityHybrid16K *hy, SwsHybridMeta40 *meta,
                                   uint16_t parent_hub, uint32_t regime_id, uint8_t rcls,
                                   uint32_t limb_idx, uint64_t xor_mask, uint64_t score_q16,
                                   uint32_t epoch) {
    if (meta->hub_count >= SWS_HYBRID_HUBS || parent_hub >= meta->hub_count) return -1;
    const SwsCavityNode64 *par = &hy->hubs[parent_hub];
    if (par->depth >= SWS_CAVITY_MAX_DEPTH) return -1;
    uint32_t hid = meta->hub_count++;
    SwsCavityNode64 *nd = &hy->hubs[hid];
    nd->parent_id = parent_hub;
    nd->depth = (uint8_t)(par->depth + 1u);
    nd->n_deltas = 1u;
    nd->hwm1_state = (uint8_t)(SWS_N3A_ACTIVE | ((rcls & 3u) << 2u));
    nd->regime_class = rcls;
    nd->mdl_tax_bits = (uint16_t)(par->mdl_tax_bits + 16u);
    nd->regime_id = regime_id;
    nd->limb_idx[0] = limb_idx;
    nd->limb_idx[1] = 0u;
    nd->cum_bloom64 = par->cum_bloom64 | (1ULL << (limb_idx & 63u));
    nd->xor_mask[0] = xor_mask;
    nd->xor_mask[1] = 0ULL;
    nd->score_q16 = score_q16;
    nd->epoch = epoch;
    nd->pass_h_mac = sws_cavity_node_mac32(nd, meta->key);
    return (int32_t)hid;
}

SWS_HD int32_t sws_hybrid_fork_leaf(SwsCavityHybrid16K *hy, SwsHybridMeta40 *meta,
                                    uint16_t parent_id, uint16_t limb_idx, uint32_t xor_delta32,
                                    uint16_t mdl_tax_bits) {
    if (meta->leaf_count >= SWS_HYBRID_LEAVES) return -1;
    uint32_t p_bloom32 = 0u;
    uint8_t p_depth = 0u;
    if (parent_id < meta->hub_count) {
        uint64_t b64 = hy->hubs[parent_id].cum_bloom64;
        p_bloom32 = (uint32_t)(b64 | (b64 >> 32u));
        p_depth = hy->hubs[parent_id].depth;
    } else if (parent_id >= SWS_HYBRID_HUBS && (uint32_t)(parent_id - SWS_HYBRID_HUBS) < meta->leaf_count) {
        const SwsCavityMicro16 *pl = &hy->leaves[parent_id - SWS_HYBRID_HUBS];
        p_bloom32 = pl->mini_bloom32;
        p_depth = pl->depth;
    } else {
        return -1;
    }
    if (p_depth >= 15u) return -1;
    uint32_t slot = meta->leaf_count++;
    SwsCavityMicro16 *lf = &hy->leaves[slot];
    lf->parent_id = parent_id;
    lf->depth = (uint8_t)(p_depth + 1u);
    lf->hwm1_state = (uint8_t)SWS_N3A_ACTIVE;
    lf->limb_idx = limb_idx;
    lf->mdl_tax_bits = mdl_tax_bits;
    lf->xor_delta32 = xor_delta32;
    lf->mini_bloom32 = p_bloom32 | (1u << (limb_idx & 31u));
    return (int32_t)(SWS_HYBRID_HUBS + slot);
}

/* Sound 1-Instruction O(1) Cumulative-Bloom Virtual Read over 832 zero-copy branches (0 FN!) */
SWS_HD uint64_t sws_hybrid_read_limb_o1(const SwsCavityHybrid16K *hy, SwsHybridMeta40 *meta,
                                        uint16_t node_id, uint32_t limb_idx, uint64_t root_val) {
    if (node_id < SWS_HYBRID_HUBS) {
        if ((hy->hubs[node_id].cum_bloom64 & (1ULL << (limb_idx & 63u))) == 0ULL) {
            if (meta != NULL) meta->bloom_fast_hits++;
            return root_val;
        }
    } else {
        if ((hy->leaves[node_id - SWS_HYBRID_HUBS].mini_bloom32 & (1u << (limb_idx & 31u))) == 0u) {
            if (meta != NULL) meta->bloom_fast_hits++;
            return root_val;
        }
    }
    if (meta != NULL) meta->overlay_walks++;
    uint64_t v = root_val;
    uint16_t cid = node_id;
    for (uint32_t step = 0u; step <= 16u && cid != 0xFFFFu; ++step) {
        if (cid < SWS_HYBRID_HUBS) {
            const SwsCavityNode64 *nd = &hy->hubs[cid];
            if ((nd->cum_bloom64 & (1ULL << (limb_idx & 63u))) == 0ULL) break;
            for (uint32_t d = 0u; d < nd->n_deltas; ++d) {
                if (nd->limb_idx[d] == limb_idx) v ^= nd->xor_mask[d];
            }
            cid = nd->parent_id;
        } else {
            const SwsCavityMicro16 *lf = &hy->leaves[cid - SWS_HYBRID_HUBS];
            if ((lf->mini_bloom32 & (1u << (limb_idx & 31u))) == 0u) break;
            if ((uint32_t)lf->limb_idx == limb_idx) v ^= (uint64_t)lf->xor_delta32;
            cid = lf->parent_id;
        }
    }
    return v;
}

/* Strict Hutter 2x Outermost-Edge MDL Cutoff (accepts iff trial + 2*tax < base) */
SWS_HD bool sws_outermost_mdl_accept(uint64_t base_q16, uint64_t trial_q16,
                                     uint32_t extra_delta_bits, SwsHybridMeta40 *meta) {
    uint64_t tax_q16 = (uint64_t)extra_delta_bits * 2ULL * 65536ULL;
    if (trial_q16 + tax_q16 < base_q16) {
        if (meta != NULL) meta->mdl_accepted++;
        return true;
    }
    if (meta != NULL) meta->mdl_rejected++;
    return false;
}

/* Zero-LUT, Zero-FMA, Zero-Div ProbSAT/pbit exponential break-count weight in Q24:
 *   w(b) = floor(2^24 * exp(-b * cb_q8 / 256)) for b >= 0, cb_q8 in [128..1536]
 *   (Exact bit-parity across GCC, Clang, CUDA sm_86/sm_75, and WASM32!) */
SWS_HD uint32_t sws_pbit_break_weight_u32(uint32_t break_cnt, uint32_t cb_q8) {
    if (break_cnt == 0u) return (1u << 24u); /* Freebie flip gets full weight 1.0 */
    uint32_t z_q8 = break_cnt * cb_q8;
    if (z_q8 >= 3584u) return 1u; /* exp(-14) floor > 0 so ergodic exploration never deadlocks */
    uint32_t z_q16 = z_q8 << 8u;
    uint32_t k = (uint32_t)(((uint64_t)z_q16 * 94548ULL) >> 32u);
    uint32_t r = z_q16 - k * 45426u;
    if (r >= 45426u) { r -= 45426u; k++; }
    if (k >= 23u) return 1u;
    uint64_t r2 = ((uint64_t)r * (uint64_t)r) >> 16u;
    uint64_t base = 12ULL * 65536ULL;
    uint64_t six_r = 6ULL * (uint64_t)r;
    uint64_t num = base - six_r + r2;
    uint64_t den = base + six_r + r2;
    /* num/den in (0.5, 1.0] scaled to Q24 then shifted right by k */
    uint32_t q32 = sws_div_q32_nodiv(num, den);
    uint32_t w = (q32 >> (8u + k));
    return (w == 0u) ? 1u : w;
}

/* ============================================================================
 * 11. Core C11 / WASM32 Exported API
 * ============================================================================ */

uint32_t sws_eval_clause_unsat(const SwsFormulaViewN4 *f, const uint8_t *assign01);
uint32_t sws_merlin_pbit_sweep_cpu(const SwsFormulaViewN4 *f,
                                   SwsParticle16 *carriers,
                                   uint32_t n_vars,
                                   uint64_t seed,
                                   uint32_t replica_id,
                                   uint32_t restart_id,
                                   uint32_t sweep_id,
                                   uint32_t base_temp_q8,
                                   uint32_t feat_flags,
                                   SwsQbitReg4K *qreg,
                                   SwsN5Cavity *n5_cav,
                                   SwsTritPlane64 *trit_plane,
                                   SwsU58Ribbon2K *u58_ribbon,
                                   uint64_t *state_digest_out);

bool sws_tn2_pack_carriers(const SwsParticle16 *base_slab, const SwsParticle16 *cur_slab,
                           uint32_t count, uint64_t epoch, uint32_t shard_id,
                           uint64_t k0, uint64_t k1,
                           SwsTunnelN2Header *hdr_out, SwsTunnelN2Entry *entries_out,
                           uint32_t max_entries);

bool sws_tn2_apply_carriers(const SwsTunnelN2Header *hdr, const SwsTunnelN2Entry *entries,
                            SwsParticle16 *slab_inout, uint32_t count,
                            uint64_t k0, uint64_t k1);

void sws_hwm_oracle160_seal(SwsHwm1Oracle160 *o, const uint8_t *payload, size_t payload_len,
                            const uint8_t sip_key[16]);
bool sws_hwm_oracle160_verify(const SwsHwm1Oracle160 *o, const uint8_t *payload, size_t payload_len,
                              const uint8_t sip_key[16]);

void sws_rcu_bb_init(SwsRcuBlackboard256 *bb);
bool sws_rcu_bb_publish(SwsRcuBlackboard256 *bb, uint32_t shard_idx,
                        uint64_t best_unsat, uint64_t best_policy,
                        uint32_t n3a_trit, uint32_t peer_ok,
                        const uint8_t digest16[16],
                        SwsDaatSep20 *daat_out, uint64_t k0, uint64_t k1);

/* Freestanding WASM32 / C11 self-contained parity & selftest entry points */
uint64_t sws_wasm_parity_digest(uint64_t seed, uint32_t n_vars, uint32_t n_sweeps);
uint32_t sws_wasm_selftest(uint64_t seed);

#ifdef __cplusplus
}
#endif

#endif /* SWARMSAT_H */
