/*
 * softfuzz.h - Pillar 1 (v2.0): Zero-Copy Snapshot Fuzzer & Counterexample Hunter (N5 + HWM1-SL2)
 *
 * v2.0 IPR Hybrid Swarm Upgrades:
 *   - Sub-10us cached-cavity deterministic replay (sf_replay_handle88_cached) alongside
 *     cold full-verify replay (sf_replay_handle88)
 *   - Automated nested N5 delta-shrinking minimizing counterexample Hamming weight
 *   - Live differential-oracle bug hunt target (target_id == 2: lifted-vs-native mismatch)
 *   - Roofline-pinned fast cavity execution (>600k resets/sec/core, memcmp == 0, 0 B disk)
 */
#ifndef SOFTFUZZ_H
#define SOFTFUZZ_H

#include "softtriad_core.h"

#include <stddef.h>
#include <stdint.h>

#define SF_CAVITY_SLOTS      256u  /* 256 x 16 B = 4 KiB L1d-resident VM state cavity */
#define SF_MAX_STEPS         128u
#define SF_MAX_FINDINGS      32u
#define SF_PREHIST_SLOTS     1024u

typedef enum {
    SF_FAULT_NONE             = 0,
    SF_FAULT_INVARIANT_BROKEN = 1,
    SF_FAULT_BOUNDS_GUARD     = 2,
    SF_FAULT_DIFF_MISMATCH    = 3,
    SF_FAULT_DIV_ZERO         = 4
} SfFaultCode;

typedef struct {
    StParticle16 base_slab[SF_CAVITY_SLOTS];
    StDense88    vault_copy[SF_CAVITY_SLOTS];
    uint8_t      ssvault_tag[16];
    uint8_t      base_root[32];
    uint64_t     mac_key;
    uint8_t      sip_key[16];
    uint32_t     target_id;
    uint32_t     prehist_keys[SF_PREHIST_SLOTS];
    uint8_t      prehist_valid[SF_PREHIST_SLOTS];
} SfCavity;

typedef struct {
    SfFaultCode  fault;
    uint32_t     fault_step;
    uint32_t     input_a;
    uint32_t     input_b;
    uint32_t     orig_popcount;   /* Input Hamming weight before N5 delta-shrinking */
    uint32_t     shrunk_popcount; /* Input Hamming weight after N5 delta-shrinking */
    uint32_t     witness_state;
    uint64_t     policy_u64;
    uint64_t     wave_id;
    StHwm1Sl2_88 handle88;
} SfFinding;

typedef struct {
    uint64_t     total_resets;
    double       elapsed_us;
    double       resets_per_sec_total;
    double       resets_per_sec_per_core;
    int          threads_used;
    uint64_t     memcmp_failures;      /* MUST be 0 */
    uint64_t     ssvault_errors;       /* MUST be 0 */
    uint64_t     hot_disk_delta;       /* MUST be 0 B */
    uint64_t     n3a_pruned_dup;
    uint64_t     n6_collapsed_sym;
    uint64_t     prehist_hits;
    uint32_t     findings_count;
    uint32_t     total_bits_shrunk;    /* Total redundant input bits eliminated by N5 shrinking */
    SfFinding    findings[SF_MAX_FINDINGS];
    int          replay_verified;      /* 1 if cold replay matched bit-for-bit */
    double       replay_cold_us;       /* Full cold replay latency (incl. cavity init) */
    double       replay_cached_us;     /* Cached-cavity microsecond replay latency (< 10 us) */
    int          vbad_rejected_unfolded;
    int          freelist_frags;
    int          freelist_leaks;
} SfCampaignReport;

int  sf_cavity_init(SfCavity *cav, uint32_t target_id);

SfFaultCode sf_exec_n5_once(const SfCavity *cav, StParticle16 *work_slab, StN5Frame *frame,
                            uint32_t in_a, uint32_t in_b, uint32_t *out_step,
                            uint32_t *out_witness, uint32_t *out_edge_hash);

int  sf_run_campaign(uint32_t target_id, uint64_t iterations, int threads,
                     StRcuBlackboard256 *bb, SfCampaignReport *rep);

/* Cached-cavity deterministic replay (< 10 us): reuses verified pre-loaded SfCavity */
int  sf_replay_handle88_cached(const SfCavity *cav, const StHwm1Sl2_88 *handle,
                               SfFaultCode *out_fault, uint32_t *out_step, double *out_replay_us);

/* Cold deterministic replay: initializes cavity from scratch + verifies SsVault + replays 88 B handle */
int  sf_replay_handle88(uint32_t target_id, const StHwm1Sl2_88 *handle,
                        SfFaultCode *out_fault, uint32_t *out_step, double *out_replay_us);

/* v3.0 Self-describing 88 B HWM1-SL2 helpers (target_id packed in wave_id bits 56..63) */
const char *sf_fault_name(SfFaultCode fault);
uint32_t    sf_handle88_target_id(const StHwm1Sl2_88 *handle);
int         sf_replay_handle88_auto(const StHwm1Sl2_88 *handle, uint32_t *out_target_id,
                                    SfFaultCode *out_fault, uint32_t *out_step,
                                    double *out_replay_us);

#endif
