/*
 * softtriad_swarm.h - Phase 3 (v2.0): Unified 10M IPR Hybrid Swarm Coordinator
 *
 * Coordinates 10,000,000 (10M) addressable virtual agents (0 B/agent persistent RAM,
 * exact 4-counter uint64_t conservation) across 6 Divisions and 2 Hydrostatic IPR
 * Epochs over Roofline-pinned physical wave rings (W <= floor(L1d/16) = 1,024),
 * 16 KiB L1d RCU blackboard (0 B IPC), SoftFuzz v2.0 (Targets 0 & 2), SoftDecomp-v3.1,
 * and Lean dso-ss v2.0, sealed under the Highwayman Quartet (20 B / 88 B / 160 B / 728 B).
 */
#ifndef SOFTTRIAD_SWARM_H
#define SOFTTRIAD_SWARM_H

#include "softdecomp_v3.h"
#include "softfuzz.h"
#include "softtriad_core.h"

#define ST_SWARM_DIVISIONS     6u
#define ST_ROOFLINE_WAVE_W     1024u /* <= floor(32768 / 16) = 2048 */

typedef struct {
    const char *name;
    uint64_t    virtual_lanes;
    uint64_t    epoch1_eval;
    uint64_t    epoch2_eval;
    uint64_t    pruned_n3a;
    uint64_t    collapsed_n6;
    uint64_t    evaluated_exact;
    uint64_t    dormant_unactivated;
    double      hydrostatic_phi;
    double      diversity_reserve_pct;
} StDivisionStats;

typedef struct {
    uint64_t        addressable_cells;
    uint64_t        pruned_n3a;
    uint64_t        collapsed_n6;
    uint64_t        evaluated_exact;
    uint64_t        dormant_unactivated;
    int             conservation_exact;
    uint32_t        ipr_epochs;
    int             hydrostatic_rebalanced; /* 1 if Epoch 2 shifted lanes toward breakthrough divisions */
    uint32_t        wave_width;
    double          merlin_diversity_pct;
    double          peak_rss_ratio;
    uint64_t        hot_disk_delta_bytes;
    uint64_t        rcu_ipc_messages;
    uint64_t        rcu_ipc_bytes;
    int             vbad_rejected_unfolded;
    int             quartet_verified;
    StDivisionStats divs[ST_SWARM_DIVISIONS];
    StCoreAuditReport core_audit;
    SfCampaignReport  sf_rep;
    SfCampaignReport  sf_diff_rep; /* Target 2: Differential lifted-vs-native bug hunt */
    Sd3Report         sd_rep;
    StDaatSep20       daat20;
    StSsz2_728        ssz728;
} StSwarmReport;

int st_swarm_run_10m(const char *elf_path, uint64_t total_agents, int threads,
                     const char *emit_dir, StSwarmReport *rep);

#endif
