/*
 * dso_ss.h - Lean Pure-softspace Superoptimizer (dso-ss)
 *
 * Surgically stripped & upgraded from dense-superoptimizer v0.0.10:
 *   - Retains crown-jewel modules: dso_common, dso_json, dso_proc, dso_sandbox
 *     (Landlock + seccomp + namespaces), dso_host, and dso_verdict (paired
 *     median + bootstrap CI).
 *   - Strips ~85% bloat: SDL3/OpenGL GUI, fonts, screenshots, lab/PySR,
 *     serial curl LLM generator, GUI snapshot thread, and disk-heavy archive.
 *   - Adds 6 Pure-softspace swarm upgrades:
 *       1. Volatile N2/N5 RAM slab (0 B /proc/self/io hot disk during screening)
 *       2. Dynamic Auto-Task Synthesis + 5 auto-controls (A/A, slower, incorrect, unsafe, overfit)
 *       3. SSTen-B1-4B SWAR pre-timing screen
 *       4. Holm-Bonferroni FWER campaign-wide multiple-testing guard
 *       5. Stack-poisoning anti-cache SANITIZE + optional bit-exact PROVED check
 *       6. Decoupled 88 B HWM1-SL2 counterexample ring (does not void timing calibration)
 */
#ifndef DSO_SS_H
#define DSO_SS_H

#include "dso_common.h"
#include "dso_host.h"
#include "dso_proc.h"
#include "dso_sandbox.h"
#include "dso_verdict.h"
#include "softtriad_core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DSO_SS_MAX_CX_RING    256u
#define DSO_SS_MAX_INCLUDES   8u
#define DSO_SS_MAX_SRC_BYTES  (256u * 1024u)

typedef enum {
    DSO_SS_OUTCOME_QUALIFIED = 0,
    DSO_SS_OUTCOME_SCOPE,
    DSO_SS_OUTCOME_BUILD,
    DSO_SS_OUTCOME_INCORRECT,
    DSO_SS_OUTCOME_UNSAFE,
    DSO_SS_OUTCOME_SLOWER,
    DSO_SS_OUTCOME_NO_GAIN,
    DSO_SS_OUTCOME_UNCONFIRMED,
    DSO_SS_OUTCOME_EVAL_ERROR
} DsoSsOutcome;

typedef enum {
    DSO_SS_EQUIV_CERTIFIED = 0, /* >= 100k differential fuzzing + ASan/UBSan + HWM1-SL2 ring */
    DSO_SS_EQUIV_PROVED    = 1  /* Exhaustive / algebraic equivalence proved on domain */
} DsoSsEquivTag;

typedef struct {
    char     task_id[64];
    char     export_symbol[64];
    char     signature[160];        /* e.g. "uint32_t k1_bitpop_mix32(uint32_t x)" */
    char     allowed_includes[DSO_SS_MAX_INCLUDES][32];
    int      include_count;
    uint32_t swar_target_fp[8];     /* 256-bit SSTen-B1-4B semantic fingerprint of reference */
    int      allow_exhaustive_proof;
    double   floor_pct;             /* Minimum gain floor (e.g. 2.0%) */
    double   noise_multiplier;      /* 3.0 x A/A noise */
} DsoSsAutoTask;

typedef struct {
    StHwm1Sl2_88 handles[DSO_SS_MAX_CX_RING];
    uint32_t     inputs[DSO_SS_MAX_CX_RING]; /* Reconstructed compact witness inputs */
    size_t       count;
    uint64_t     generation;
} DsoSsCounterexampleRing;

typedef struct {
    DsoSsOutcome  outcome;
    DsoSsEquivTag equiv_tag;
    char          reason[256];
    double        screen_pct;
    double        screen_lo;
    double        screen_hi;
    double        confirm_pct;
    double        confirm_lo;
    double        confirm_hi;
    double        fwer_confidence;
    uint64_t      hot_screen_disk_delta;
    int           swar_hamming;
    int           sandbox_active;
    char          sandbox_summary[DSO_TEXT_MAX];
} DsoSsResult;

typedef struct {
    dso_host                host;
    dso_sandbox             sandbox;
    DsoSsCounterexampleRing cx_ring;
    double                  aa_noise_pct;
    double                  threshold_pct;
    int                     calibrated;
    uint32_t                finalists_tested; /* Used for Holm-Bonferroni FWER adjustment */
    uint64_t                mac_key;
    uint8_t                 sip_key[16];
} DsoSsContext;

const char *dso_ss_outcome_name(DsoSsOutcome o);

int  dso_ss_init(DsoSsContext *ctx, const char *sandbox_root, dso_error *err);
void dso_ss_free(DsoSsContext *ctx);

/* Dynamic Auto-Task Synthesis from any decompiled C11 function */
void dso_ss_autotask_init(DsoSsAutoTask *task, const char *task_id, const char *export_symbol,
                          const char *signature, const uint64_t ref_fp256[4], int allow_proof);

/* 1. SCOPE gate (pure in-RAM, 0 B disk): ASCII, allow-list includes, no forbidden tokens/asm/state */
int dso_ss_scope_check(const DsoSsAutoTask *task, const char *src, size_t len, char *why, size_t why_cap);

/* 2. SSTen-B1-4B SWAR pre-timing filter (pure in-RAM, 0 B disk) */
int dso_ss_swar_screen(const DsoSsAutoTask *task, const uint64_t cand_fp256[4], int *out_hamming);

/* 3. Decoupled 88 B HWM1-SL2 counterexample ring (does NOT void timing calibration) */
int dso_ss_cx_ring_push(DsoSsContext *ctx, const StHwm1Sl2_88 *handle, uint32_t witness_input);

/* 4. Holm-Bonferroni FWER confidence calculator + dso_verdict_evaluate wrapper */
double dso_ss_fwer_confidence(double base_conf, uint32_t m_finalists);
int    dso_ss_verdict_paired(const double *baseline_ns, const double *candidate_ns, size_t n,
                             double threshold_pct, double base_conf, uint32_t m_finalists,
                             uint64_t seed, double *out_pct, double *out_lo, double *out_hi,
                             char *out_verdict, size_t verdict_cap, dso_error *err);

/* 5. Full native evaluation for u32->u32 AND (const uint8_t*, size_t)->u32 kernels */
int dso_ss_evaluate_u32_kernel(DsoSsContext *ctx, const DsoSsAutoTask *task,
                               const char *baseline_src, const char *cand_src,
                               const char *work_dir, int run_timing, DsoSsResult *out, dso_error *err);

int dso_ss_evaluate_buf_kernel(DsoSsContext *ctx, const DsoSsAutoTask *task,
                               const char *baseline_src, const char *cand_src,
                               const char *work_dir, int run_timing, DsoSsResult *out, dso_error *err);

/* 6. Run all 6 auto-controls (scope, build, incorrect, unsafe, slower, overfit) + dual K1+K2 qualification */
int dso_ss_run_selftest(const char *work_dir, char *json_out, size_t json_cap);

#endif
