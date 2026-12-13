/*
 * softdecomp_v3.h - Pillar 2: Instant Massively Parallel Decompiler to Superoptimized C11
 *
 * Extends INV-010 v2.0 SoftDecomp-HWM across:
 *   - Real Linux ELF64 x86-64 .text/.symtab parser + RV32IM + RV64I multi-ISA lifter
 *   - Pure-softspace cavities: O(1) frac 10^15 B lazy mount, OpenMP per-function
 *     Particle16 SSA lifting, Theorem A0 contraction, N2 zero-copy CFG branching,
 *     N6 canonical dedup, SSTen-B1-4B SWAR & MCT21 pruning
 *   - Hybrid airlocked cavities: deterministic C11 hygiene/normalizer pass,
 *     zero-allocation streaming C11 emitter, superoptimized C11 emission, and
 *     160 B HWM1-ORACLE signed boundary egress
 */
#ifndef SOFTDECOMP_V3_H
#define SOFTDECOMP_V3_H

#include "softtriad_core.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define SD3_MAX_FUNCS   128u

typedef enum {
    SD3_ISA_X86_64 = 0,
    SD3_ISA_RV32IM = 1,
    SD3_ISA_RV64I  = 2
} Sd3Isa;

typedef struct {
    char     name[64];
    uint64_t vaddr;
    uint64_t file_off;
    uint32_t byte_len;
    uint32_t raw_insns;
    uint32_t contracted_insns;
    uint8_t  n3a_trit; /* 0=cold/thunk, 1=normal, 2=hot compute kernel */
    uint8_t  is_n6_dup;
    uint64_t ir_digest;
} Sd3FuncInfo;

typedef struct {
    /* Axis 1: Mount & Multi-ISA Decompile Speed */
    double   o1_virtual_mount_us;
    uint32_t elf_funcs_lifted;
    uint32_t elf_x86_raw_insns;
    uint32_t elf_x86_a0_insns;
    double   elf_a0_contraction_x;
    uint32_t rv32_raw_insns;
    uint32_t rv32_a0_insns;
    uint32_t rv64_raw_insns;
    uint32_t rv64_a0_insns;
    double   m2_decompile_mb_per_s;    /* 1,024-func 1.0 MiB .text parallel lift */
    double   m2_decompile_m_insns_s;
    double   m2_a0_contraction_x;
    uint32_t n6_dedup_count;

    /* Axis 2: N2 CFG Branching & SWAR/MCT21 Superopt Screening */
    double   n2_branch_speedup_x;
    int      n2_unfold_memcmp;
    double   b1_4b_gbit_ops_s;
    double   b1_4b_m_cands_s;
    double   mct21_prune_speedup_x;
    int      mct21_false_negatives;

    /* Axis 3: Streaming C11 Codegen + Hygiene + Highwayman Egress */
    double   c11_codegen_mb_per_s;
    double   c11_emit_m_loc_s;
    size_t   m2_c11_bytes;
    size_t   m2_c11_loc;
    int      hygiene_scope_clean;      /* 1 if all emitted units pass ASCII/SCOPE hygiene */
    int      hwmo_verified;            /* 1 if 160 B HWM1-ORACLE verifies */
    uint64_t hot_disk_delta;           /* MUST be 0 B inside hot window */
    int      inv_errors;               /* MUST be 0 */
    int      freelist_frags;           /* MUST be 1 */
    int      freelist_leaks;           /* MUST be 0 */

    Sd3FuncInfo funcs[SD3_MAX_FUNCS];
    StHwm1Oracle160 egress_oracle;
} Sd3Report;

/* Parse and lift a real ELF64 x86-64 object file (.o) in Pure-softspace */
int sd3_lift_elf64_x86_64(const char *elf_path, Sd3Report *rep);

/* Emit executable x86-64 -> C11 lifted functions for an ELF64 binary (optional func_filter) */
int sd3_emit_elf64_target_c11(const char *elf_path, const char *func_filter,
                              const Sd3Report *rep, FILE *out);

/* Run full multi-ISA benchmark (ELF64 x86-64 + RV32IM + RV64I + 1,024-func M2 + N2 + SWAR + MCT21 + C11 emit) */
int sd3_run_pipeline(const char *elf_path, int threads, const char *emit_dir, Sd3Report *rep);

#endif
