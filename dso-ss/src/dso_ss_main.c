/*
 * dso_ss_main.c - Headless CLI Worker for Lean dso-ss Superoptimizer
 */
#define _POSIX_C_SOURCE 200809L
#include "dso_ss.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

    fprintf(stderr, "Usage: dso_ss [--selftest [work_dir] | --core-audit]\n");
    return 2;
}
