#ifndef SOFTTRIAD_V6_FUSION_H
#define SOFTTRIAD_V6_FUSION_H

/*
 * softtriad_v6_fusion.h - Wave Z1-Z5 Zero-Subprocess Silicon Fusion Engine (softtriad v6.0)
 *
 * Eliminates subprocess/compiler/inner-loop-MAC/noisy-dudect Amdahl walls across softtriad:
 *   Z1. Persistent HWM1 1-byte opcode bus daemon + 1,000,000-loop Audit10K silicon engine
 *   Z2. dso-ss zero-compiler hot funnel (RV32I + EqSat-IPR + L1d analytical Zen-3/ARM64 cost model)
 *   Z3. 64-lane S15 SWAR broadword fuzzer + live t < 0 Shadow-Inverse v3 64-bit guard cracker
 *   Z4. Direct ELF64 binary-to-IR slab (0 fprintf) + Live-Flag DCE + binary-level N3a CT taint audit
 *   Z5. Incremental 256-module repo slab re-audit (L1 20 B seal + Sheaf-IPR dirty-cone + uOp model)
 */

#include <stdint.h>
#include <stddef.h>

/* Z1: Persistent Daemon / Audit10K 1,000,000-Loop Report */
typedef struct {
    int      ok;
    uint32_t total_loops;
    uint32_t warm_cache_hits;
    uint32_t bus_tamper_caught;     /* 256/256 single-bit HWM1 bus tamper refusal */
    double   total_ms;
    double   ns_per_loop;
    double   loops_per_sec;
    double   speedup_vs_cold_cli_x; /* vs 89.95 ms measured cold CLI baseline */
} StV6Audit10kReport;

/* Z2: dso-ss Zero-Compiler Hot Funnel + L1d Analytical Zen-3/ARM64 uOp Cost Model */
typedef struct {
    int      ok;
    uint32_t candidates_screened;
    uint32_t rv32_equiv_passed;
    uint32_t buggy_nc_rejected;
    uint32_t eqsat_reduced;
    uint32_t base_znver3_uops;
    uint32_t best_znver3_uops;
    uint32_t base_arm64_uops;
    uint32_t best_arm64_uops;
    double   total_ms;
    double   ns_per_candidate;
    double   speedup_vs_gcc_dso_x;  /* vs 472.4 ms/cand measured dso-ss gcc baseline */
} StV6DsoFunnelReport;

/* Z3: 64-Lane S15 SWAR Broadword Fuzzer + Live t < 0 Shadow-Inverse v3 Guard Cracker */
typedef struct {
    int      ok;
    uint32_t swar_batches;
    uint64_t total_lane_evals;      /* 64 parallel bit-sliced lanes per register op */
    uint32_t swar_bugs_found;
    double   swar_ms;
    double   gevals_per_sec_cpu;
    int      t0_64bit_guard_cracked;
    uint64_t cracked_witness_x;
    double   t0_crack_us;
} StV6SwarFuzzReport;

/* Z4: Direct ELF64 Binary-to-IR Slab + Live-Flag DCE + Binary-Level N3a CT Taint Audit */
typedef struct {
    int      ok;
    uint32_t elf_funcs_decoded;
    uint32_t raw_ir_ops;
    uint32_t flag_ops_before_dce;
    uint32_t flag_ops_eliminated;
    double   dead_flag_cut_pct;
    double   lift_and_dce_us;
    int      in_mem_equiv_ok;
    double   equiv_us;
    double   speedup_vs_gcc_equiv_x; /* vs 138.55 ms measured gcc --check-equiv baseline */
    int      elf_ct_clean_funcs;
    int      elf_ct_leaky_nc_caught;
    uint64_t ct_leak_secret_a;
    uint64_t ct_leak_secret_b;
    double   ct_audit_us;
    double   speedup_vs_dudect_x;    /* vs 1,446.37 ms measured dudect baseline */
} StV6BinaryIrReport;

/* Z5: Incremental 256-Module Repo Slab Re-Audit (L1 Seal + Sheaf Dirty-Cone + uOp Model) */
typedef struct {
    int      ok;
    uint32_t modules_total;
    uint32_t dirty_cone_visited;
    uint32_t clean_modules_skipped;
    double   inc_reaudit_us;
    double   l1_seal_ns;
    double   sheaf_splice_ns;
    int      tamper_caught_128;
    double   speedup_vs_athanor_subproc_x; /* vs 11,000 ms measured athanor subprocess baseline */
} StV6RepoAuditReport;

typedef struct {
    int                 status_ok;
    uint64_t            hot_disk_delta_bytes;
    StV6Audit10kReport  audit10k;
    StV6DsoFunnelReport dso_funnel;
    StV6SwarFuzzReport  swar_fuzz;
    StV6BinaryIrReport  binary_ir;
    StV6RepoAuditReport repo_audit;
} StV6FusionReport;

/* Compact 16 B Binary IR Op (Zero fprintf, 4 ops per cache line!) */
typedef struct {
    uint8_t  opcode;      /* 0=NOP, 1=MOV, 2=ADD, 3=SUB, 4=XOR, 5=AND, 6=OR, 7=SHF, 8=CMP, 9=JCC, 10=DIV, 11=RET */
    uint8_t  dst_reg;     /* 0..15 */
    uint8_t  src_reg;     /* 0..15 */
    uint8_t  flags_rw;    /* bit0=writes_flags, bit1=reads_flags, bit2=flag_dead_eliminated, bit3=secret_tainted */
    uint32_t vaddr_off;
    int64_t  imm64;
} StV6IrOp16;
_Static_assert(sizeof(StV6IrOp16) == 16u, "AP-2: StV6IrOp16 must be exact 16 B");

/* L1d Analytical Zen-3 / ARM64 Micro-Op Cost Model (0 LUTs, 0 llvm-mca subprocesses) */
typedef struct {
    uint32_t znver3_uops;
    uint32_t znver3_crit_cyc;
    uint32_t arm64_uops;
    uint32_t arm64_crit_cyc;
} StV6UopCost;

int st6_run_audit10k(StV6Audit10kReport *out);
int st6_run_dso_funnel(StV6DsoFunnelReport *out);
int st6_run_swar_fuzz(StV6SwarFuzzReport *out);
int st6_run_binary_ir_and_ct(const char *elf_path, StV6BinaryIrReport *out);
int st6_run_repo_audit(StV6RepoAuditReport *out);
int st6_run_all(const char *elf_path, StV6FusionReport *rep);
int st6_run_daemon_loop(void);

#endif /* SOFTTRIAD_V6_FUSION_H */
