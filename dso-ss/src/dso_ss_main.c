/*
 * dso_ss_main.c - Headless CLI Worker for Lean dso-ss Superoptimizer (v3.0)
 *
 * Modes:
 *   --selftest [work_dir]
 *   --core-audit
 *   --eval-u32 <baseline.c> <candidate.c> <symbol> <work_dir>
 *   --eval-buf <baseline.c> <candidate.c> <symbol> <work_dir>
 */
#define _POSIX_C_SOURCE 200809L
#include "dso_ss.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *read_text_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0 || sz > (long)DSO_SS_MAX_SRC_BYTES) { fclose(f); return NULL; }
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1u, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return NULL; }
    buf[sz] = '\0';
    fclose(f);
    return buf;
}

static int run_user_eval(int is_buf, const char *base_path, const char *cand_path,
                         const char *sym, const char *work_dir) {
    char *base_src = read_text_file(base_path);
    char *cand_src = read_text_file(cand_path);
    if (!base_src || !cand_src) {
        free(base_src); free(cand_src);
        fprintf(stderr, "[ERROR] Unable to read baseline/candidate C11 files.\n");
        return 2;
    }

    DsoSsContext ctx;
    dso_error err;
    memset(&err, 0, sizeof(err));
    if (dso_ss_init(&ctx, work_dir, &err) != 0) {
        free(base_src); free(cand_src);
        fprintf(stderr, "[ERROR] dso_ss_init failed: %s\n", err.message);
        return 2;
    }

    DsoSsAutoTask task;
    uint64_t fp[4] = {0, 0, 0, 0};
    char sig[160];
    if (is_buf) snprintf(sig, sizeof(sig), "uint32_t %s(const uint8_t *buf, size_t n)", sym);
    else        snprintf(sig, sizeof(sig), "uint32_t %s(uint32_t x)", sym);
    dso_ss_autotask_init(&task, "user_eval", sym, sig, fp, is_buf ? 0 : 1);

    DsoSsResult res;
    memset(&res, 0, sizeof(res));
    int rc = is_buf
        ? dso_ss_evaluate_buf_kernel(&ctx, &task, base_src, cand_src, work_dir, 1, &res, &err)
        : dso_ss_evaluate_u32_kernel(&ctx, &task, base_src, cand_src, work_dir, 1, &res, &err);

    printf("{\n"
           "  \"component\": \"dso-ss-v3-user-eval\",\n"
           "  \"symbol\": \"%s\",\n"
           "  \"kind\": \"%s\",\n"
           "  \"outcome\": \"%s\",\n"
           "  \"equiv\": \"%s\",\n"
           "  \"screen_pct\": %.2f,\n"
           "  \"confirm_pct\": %.2f,\n"
           "  \"fwer_confidence\": %.6f,\n"
           "  \"hot_screen_disk_delta_bytes\": %llu,\n"
           "  \"sandbox\": \"%s\",\n"
           "  \"reason\": \"%s\"\n"
           "}\n",
           sym, is_buf ? "buf_u32" : "u32_u32",
           dso_ss_outcome_name(res.outcome),
           (res.equiv_tag == DSO_SS_EQUIV_PROVED) ? "PROVED" : "CERTIFIED",
           res.screen_pct, res.confirm_pct, res.fwer_confidence,
           (unsigned long long)res.hot_screen_disk_delta,
           res.sandbox_summary, res.reason);

    dso_ss_free(&ctx);
    free(base_src);
    free(cand_src);
    return (rc == 0 && res.outcome == DSO_SS_OUTCOME_QUALIFIED) ? 0 : 1;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "--selftest";
    const char *work_dir = (argc > 2) ? argv[2] : "/tmp/dso_ss_work";

    if (strcmp(mode, "--selftest") == 0) {
        char json[4096];
        int rc = dso_ss_run_selftest(work_dir, json, sizeof(json));
        fputs(json, stdout);
        return (rc == 0) ? 0 : 1;
    }

    if (strcmp(mode, "--core-audit") == 0) {
        StCoreAuditReport rep;
        int rc = st_core_run_audit(&rep);
        printf("{\"passh\":%d,\"dense88\":%d,\"ssvault\":%d,\"daat\":%d,\"hwm88\":%d,"
               "\"hwmo\":%d,\"ssz2\":%d,\"imp2_err\":%d,\"sl2_err\":%d,\"n5_memcmp\":%d,"
               "\"frags\":%d,\"leaks\":%d,\"zeck_err\":%d,\"hot_disk_bytes\":%llu,\"status\":\"%s\"}\n",
               rep.passh_tamper_caught, rep.dense88_tamper_caught, rep.ssvault_splice_caught,
               rep.daat_tamper_caught, rep.hwm88_tamper_caught, rep.hwmo_tamper_caught,
               rep.ssz2_tamper_caught, rep.imp2_bijection_errors, rep.sl2_rewind_errors,
               rep.n5_unfold_memcmp, rep.freelist_frags, rep.freelist_leaks, rep.zeck_errors,
               (unsigned long long)rep.hot_disk_delta, (rc == 0) ? "PASS" : "FAIL");
        return (rc == 0) ? 0 : 1;
    }

    if ((strcmp(mode, "--eval-u32") == 0 || strcmp(mode, "--eval-buf") == 0) && argc >= 6) {
        int is_buf = (strcmp(mode, "--eval-buf") == 0);
        return run_user_eval(is_buf, argv[2], argv[3], argv[4], argv[5]);
    }

    fprintf(stderr, "Usage: dso_ss [--selftest [work_dir] | --core-audit | --eval-u32 base.c cand.c sym dir | --eval-buf base.c cand.c sym dir]\n");
    return 2;
}
