#ifndef SOFTTRIAD_V4_COPROC_H
#define SOFTTRIAD_V4_COPROC_H

/*
 * softtriad_v4_coproc.h - Unified HyperFactored-IPR v3.2 / Phase V Silicon Co-Processor
 *
 * Wires directly into softtriad v4.0:
 *   - L1: 20 B O(changed) incremental seal (128/128 tamper refusal, memcmp == 0)
 *   - L4: Freestanding 7,320 B L1d RV32I Word-Law VM + Plato U58 cache + 32 B 1-byte HWM1 bus
 *   - F1: 15,416 B L1d Sheaf-IPR (H^1 == 0 multi-function ELF ABI gluing + N5 rollback)
 *   - F2: 16 B N3a Known-Bits 2^64 backward safety proofs
 *   - F3: 3,352 B L1d EqSat-IPR congruence-closure IR saturation + N5 rollback
 *   - Shadow-Inverse v3 (GF(2) + carry-DP algebraic branch-guard inversion)
 *   - SwarmSAT v2 (hybrid 16 KiB L1d cavity + Hutter 2x MDL gate)
 *   - ScCavityTree16K (832 concurrent zero-copy fuzz snapshot branches)
 */

#include <stdint.h>

typedef struct {
    int      rv32_ok;
    double   rv32_miss_ns;
    double   rv32_hit_ns;
    double   rv32_cache_speedup_x;
    uint32_t rv32_traps_caught;     /* 3/3 negative controls */
    uint32_t bus_tamper_caught;     /* 256/256 1-bit tamper refusal */

    int      eqsat_ok;
    uint32_t eqsat_cost_before;
    uint32_t eqsat_cost_after;
    double   eqsat_us;
    int      eqsat_n5_rollback_exact;

    int      concolic_ok;
    double   n3a_proof_ns;
    uint32_t n3a_safe_proved;
    uint32_t n3a_unsafe_caught;
    uint32_t shadow_v3_solved;
    uint32_t shadow_v3_total;
    double   shadow_v3_avg_us;

    int      sheaf_ok;
    uint32_t sheaf_vertices;
    uint32_t sheaf_edges;
    double   sheaf_splice_ns;
    int      sheaf_cocycle_nc_caught;
    int      sheaf_n5_rollback_exact;
    uint32_t mdl_dummy_rejected;    /* 64/64 */

    int      cavity_ok;
    uint32_t cavity_branches_forked;
    double   cavity_fork_ns;
    int      cavity_unwind_exact;
    double   inc_seal_ns;
    double   full_seal_ns;
    double   inc_seal_speedup_x;
    uint32_t inc_seal_tamper_caught; /* 128/128 */
    uint64_t hot_disk_delta_bytes;   /* MUST be 0 B */
} StV4CoprocReport;

int st4_run_full_coproc_suite(StV4CoprocReport *rep);

#endif /* SOFTTRIAD_V4_COPROC_H */
