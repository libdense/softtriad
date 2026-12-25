/*
 * softtriad_v7_tier1.h - softtriad v7.0 Tier-1 SoftGrep Silicon Extraction POD ABIs
 *
 * Waves G1-G6:
 *   G1: C5 T4 W^X Native x86-64 Micro-JIT (dso-ss real RDTSC + binary-only N5 fuzz)
 *   G2: Transparent inotify + 32 B HWM1 Unix-Socket Resident Daemon (softtriadd)
 *   G3: Persistent Incremental .gitw.hwm1 Git Time-Travel Vault (bisect-time)
 *   G4: Zero-LUT Binary Golay [24,12,8] Clone Recognition & Cross-Repo Superopt Transfer
 *   G5: 128 B/iter AVX2 vpshufb Teddy + io_uring + 50k .rib.hwm1 + Zero-zlib .sshp/-z
 *   G6: Live Multi-Node libsoftdeck --cluster Fan-Out
 */
#ifndef SOFTTRIAD_V7_TIER1_H
#define SOFTTRIAD_V7_TIER1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ST7_DAEMON_MAGIC   0x37445453u /* "STD7" LE */
#define ST7_GITW_MAGIC     0x31575447u /* "GTW1" LE */
#define ST7_RIB_MAGIC      0x31424952u /* "RIB1" LE */
#define ST7_SSHP_MAGIC     0x50485353u /* "SSHP" LE */

#define ST7_OP_PING        0x01u
#define ST7_OP_ACK         0x02u
#define ST7_OP_REJECT      0x03u
#define ST7_OP_QUERY_JIT   0x04u
#define ST7_OP_QUERY_CLONE 0x05u
#define ST7_OP_QUERY_RIB   0x06u
#define ST7_OP_SHUTDOWN    0x07u

/* Exact 32 B Bidirectional HWM1 Daemon Bus Frame (256/256 1-bit tamper catch) */
typedef struct {
    uint32_t magic;
    uint8_t  opcode;
    uint8_t  n3a_trit;
    uint16_t flags;
    uint32_t seq_id;
    uint32_t mac32;
    uint64_t arg0;
    uint64_t arg1;
} StDaemonFrame32;
_Static_assert(sizeof(StDaemonFrame32) == 32u, "AP-2: StDaemonFrame32 must be exact 32 B");

/* Exact 64 B Persistent Incremental .gitw.hwm1 Header */
typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t num_commits;
    uint32_t slab_bytes;
    uint32_t blooms_off;
    uint32_t metas_off;
    uint32_t shas_off;
    uint32_t slab_off;
    uint64_t l1_seal_lo;
    uint64_t l1_seal_hi;
    char     head_sha[12];
    uint32_t mac32;
} StGitWorldHdr64;
_Static_assert(sizeof(StGitWorldHdr64) == 64u, "AP-2: StGitWorldHdr64 must be exact 64 B");

/* Exact 16 B Golay [24,12,8] Structural Function-Clone Descriptor */
typedef struct {
    uint32_t raw_sketch24;
    uint32_t golay_cw24;
    uint32_t func_id;
    uint32_t err_weight_and_flags;
} StCloneSig16;
_Static_assert(sizeof(StCloneSig16) == 16u, "AP-2: StCloneSig16 must be exact 16 B");

typedef struct {
    int      ok;
    int      wx_jit_active;
    uint32_t candidates_jitted;
    uint32_t parity_exact_count;
    int      vbad_fallback_caught;
    double   avg_jit_us;
    double   speedup_vs_gcc_dso_x;
    uint64_t base_rdtsc_cyc;
    uint64_t best_rdtsc_cyc;
    double   real_silicon_speedup_x;
    uint32_t elf_jit_fuzz_iters;
    int      elf_jit_bug_found;
} StV7JitReport;

typedef struct {
    int      ok;
    uint32_t socket_queries;
    uint32_t tamper_caught_256;
    int      inotify_live_edit_caught;
    int      l1_inc_matches_full;
    double   avg_socket_us;
    double   speedup_vs_cold_cli_x;
} StV7DaemonReport;

typedef struct {
    int      ok;
    uint32_t commits_indexed;
    uint32_t appended_commits;
    int      blame_first_found;
    char     introducing_sha[16];
    int      truncated_nc_rejected;
    double   query_us;
    double   speedup_vs_git_bisect_x;
} StV7GitBisectReport;

typedef struct {
    int      ok;
    uint32_t golay_radius3_healed;
    uint32_t golay_weight4_detected;
    uint32_t funcs_fingerprinted;
    uint32_t clones_matched;
    uint32_t superopt_transferred;
    int      sheaf_h1_zero;
} StV7CloneReport;

typedef struct {
    int      ok;
    uint32_t teddy_patterns;
    uint32_t teddy_hits;
    uint32_t rib_patterns_packed;
    uint32_t rib_queries_ok;
    int      rib_truncated_nc_rejected;
    int      iouring_or_pread_ok;
    uint32_t sshp_raw_bytes;
    uint32_t sshp_packed_bytes;
    uint32_t sshp_hits;
    int      corrupt_gz_nc_safe;
    double   teddy_gb_per_s;
    double   sshp_speedup_vs_rgz_x;
} StV7ScanCorpusReport;

typedef struct {
    int      ok;
    uint32_t nodes;
    uint32_t total_shards;
    uint32_t assigned_unique;
    uint32_t duplicate_shards;
    int      cross_arch_parity_ok;
} StV7ClusterReport;

typedef struct {
    int                  status_ok;
    uint64_t             hot_disk_delta_bytes;
    StV7JitReport        g1_jit;
    StV7DaemonReport     g2_daemon;
    StV7GitBisectReport  g3_gitw;
    StV7CloneReport      g4_clones;
    StV7ScanCorpusReport g5_scan_corpus;
    StV7ClusterReport    g6_cluster;
} StV7Tier1Report;

int st7_run_wx_jit(StV7JitReport *out);
int st7_run_daemon_selftest(StV7DaemonReport *out);
int st7_run_git_bisect_vault(StV7GitBisectReport *out);
int st7_run_golay_clones(StV7CloneReport *out);
int st7_run_scan_and_corpus(const char *elf_path, StV7ScanCorpusReport *out);
int st7_run_cluster_fanout(StV7ClusterReport *out);
int st7_run_all(const char *elf_path, StV7Tier1Report *rep);

#ifdef __cplusplus
}
#endif

#endif /* SOFTTRIAD_V7_TIER1_H */
