/*
 * softdecomp_v3_main.c - CLI for Pillar 2: SoftDecomp-v3
 */
#define _POSIX_C_SOURCE 200809L
#include "softdecomp_v3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *elf_path = NULL;
    const char *emit_dir = NULL;
    int threads = 2;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--elf") == 0 && i + 1 < argc) {
            elf_path = argv[++i];
        } else if (strcmp(argv[i], "--emit-dir") == 0 && i + 1 < argc) {
            emit_dir = argv[++i];
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            threads = atoi(argv[++i]);
        }
    }

    Sd3Report rep;
    int rc = sd3_run_pipeline(elf_path, threads, emit_dir, &rep);

    printf("{\n"
           "  \"component\": \"softdecomp-v3\",\n"
           "  \"status\": \"%s\",\n"
           "  \"o1_virtual_mount_us\": %.4f,\n"
           "  \"elf_x86_64\": {\"funcs\": %u, \"raw_insns\": %u, \"a0_insns\": %u, \"a0_contraction_x\": %.3f},\n"
           "  \"rv32im\": {\"raw_insns\": %u, \"a0_insns\": %u},\n"
           "  \"rv64i\": {\"raw_insns\": %u, \"a0_insns\": %u},\n"
           "  \"m2_1024_funcs\": {\"mb_per_s\": %.2f, \"m_insns_per_s\": %.2f, \"a0_contraction_x\": %.3f, \"n6_dedup\": %u},\n"
           "  \"n2_cfg_branch_speedup_x\": %.2f,\n"
           "  \"n2_unfold_memcmp\": %d,\n"
           "  \"b1_4b_swar\": {\"gbit_ops_s\": %.3f, \"m_cands_s\": %.2f},\n"
           "  \"mct21\": {\"prune_speedup_x\": %.3f, \"false_negatives\": %d},\n"
           "  \"c11_codegen\": {\"mb_per_s\": %.2f, \"m_loc_per_s\": %.2f, \"m2_bytes\": %zu, \"m2_loc\": %zu},\n"
           "  \"hygiene_scope_clean\": %d,\n"
           "  \"hwmo_160b_verified\": %d,\n"
           "  \"inv_errors\": %d,\n"
           "  \"freelist_frags\": %d,\n"
           "  \"freelist_leaks\": %d,\n"
           "  \"hot_disk_delta_bytes\": %llu\n"
           "}\n",
           (rc == 0) ? "PASS" : "FAIL",
           rep.o1_virtual_mount_us,
           rep.elf_funcs_lifted, rep.elf_x86_raw_insns, rep.elf_x86_a0_insns, rep.elf_a0_contraction_x,
           rep.rv32_raw_insns, rep.rv32_a0_insns,
           rep.rv64_raw_insns, rep.rv64_a0_insns,
           rep.m2_decompile_mb_per_s, rep.m2_decompile_m_insns_s, rep.m2_a0_contraction_x, rep.n6_dedup_count,
           rep.n2_branch_speedup_x, rep.n2_unfold_memcmp,
           rep.b1_4b_gbit_ops_s, rep.b1_4b_m_cands_s,
           rep.mct21_prune_speedup_x, rep.mct21_false_negatives,
           rep.c11_codegen_mb_per_s, rep.c11_emit_m_loc_s, rep.m2_c11_bytes, rep.m2_c11_loc,
           rep.hygiene_scope_clean, rep.hwmo_verified, rep.inv_errors,
           rep.freelist_frags, rep.freelist_leaks,
           (unsigned long long)rep.hot_disk_delta);
    return (rc == 0) ? 0 : 1;
}
