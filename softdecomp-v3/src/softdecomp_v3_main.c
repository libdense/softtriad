/*
 * softdecomp_v3_main.c - CLI for Pillar 2 (v3.2): SoftDecomp-v3.2
 */
#define _POSIX_C_SOURCE 200809L
#include "softdecomp_v3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *elf_path    = NULL;
    const char *emit_dir    = NULL;
    const char *func_filter = NULL;
    int threads     = 2;
    int emit_stdout = 0;
    int inspect_js  = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--elf") == 0 && i + 1 < argc) {
            elf_path = argv[++i];
        } else if (strcmp(argv[i], "--emit-dir") == 0 && i + 1 < argc) {
            emit_dir = argv[++i];
        } else if (strcmp(argv[i], "--func") == 0 && i + 1 < argc) {
            func_filter = argv[++i];
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            threads = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--emit-stdout") == 0) {
            emit_stdout = 1;
        } else if (strcmp(argv[i], "--inspect") == 0) {
            inspect_js = 1;
        }
    }

    if (emit_stdout) {
        if (!elf_path) {
            fprintf(stderr, "[ERROR] --emit-stdout requires --elf <path>\n");
            return 2;
        }
        Sd3Report rep;
        memset(&rep, 0, sizeof(rep));
        if (sd3_lift_elf64_x86_64(elf_path, &rep) != 0) {
            fprintf(stderr, "[ERROR] Failed to lift ELF64 x86-64 binary: %s\n", elf_path);
            return 1;
        }
        if (sd3_emit_elf64_target_c11(elf_path, func_filter, &rep, stdout) != 0) {
            fprintf(stderr, "[ERROR] Function not found in ELF64 binary: %s\n",
                    func_filter ? func_filter : "(any)");
            return 1;
        }
        return 0;
    }

    if (inspect_js) {
        if (!elf_path) {
            fprintf(stderr, "[ERROR] --inspect requires --elf <path>\n");
            return 2;
        }
        Sd3Report rep;
        memset(&rep, 0, sizeof(rep));
        uint64_t io0 = 0, io1 = 0;
        st_read_proc_io_write_bytes(&io0);
        int rc = sd3_lift_elf64_x86_64(elf_path, &rep);
        st_read_proc_io_write_bytes(&io1);
        if (rc != 0) {
            fprintf(stderr, "[ERROR] Failed to parse ELF64 x86-64 binary: %s\n", elf_path);
            return 1;
        }
        printf("{\n"
               "  \"component\": \"softdecomp-v3.2-inspect\",\n"
               "  \"status\": \"PASS\",\n"
               "  \"funcs\": %u,\n"
               "  \"raw_insns\": %u,\n"
               "  \"a0_insns\": %u,\n"
               "  \"a0_contraction_x\": %.3f,\n"
               "  \"hot_disk_delta_bytes\": %llu,\n"
               "  \"functions\": [\n",
               rep.elf_funcs_lifted, rep.elf_x86_raw_insns, rep.elf_x86_a0_insns,
               rep.elf_a0_contraction_x,
               (unsigned long long)((io1 >= io0) ? (io1 - io0) : 0ull));
        for (uint32_t i = 0; i < rep.elf_funcs_lifted && i < SD3_MAX_FUNCS; i++) {
            const Sd3FuncInfo *fi = &rep.funcs[i];
            printf("    {\"name\":\"%s\",\"vaddr\":\"0x%llx\",\"bytes\":%u,"
                   "\"raw_insns\":%u,\"a0_insns\":%u,\"n3a_trit\":%u,\"ir_digest\":\"0x%016llx\"}%s\n",
                   fi->name, (unsigned long long)fi->vaddr, fi->byte_len,
                   fi->raw_insns, fi->contracted_insns, (unsigned)fi->n3a_trit,
                   (unsigned long long)fi->ir_digest,
                   (i + 1u < rep.elf_funcs_lifted) ? "," : "");
        }
        printf("  ]\n}\n");
        return 0;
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
