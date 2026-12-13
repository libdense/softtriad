/*
 * softfuzz_main.c - CLI for Pillar 1 (v2.0): SoftFuzz
 */
#define _POSIX_C_SOURCE 200809L
#include "softfuzz.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    uint32_t target_id  = 0u;
    int      target_set = 0;
    uint64_t iterations = 200000ull;
    int      threads    = 2;
    const char *replay_hex = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) {
            target_id = (uint32_t)strtoul(argv[++i], NULL, 10);
            target_set = 1;
        } else if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            iterations = (uint64_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            threads = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--replay") == 0 && i + 1 < argc) {
            replay_hex = argv[++i];
        }
    }

    if (replay_hex) {
        StHwm1Sl2_88 h;
        if (st_hex_decode(replay_hex, (uint8_t *)&h, sizeof(h)) != 0) {
            fprintf(stderr, "invalid 88-byte HWM1-SL2 hex string\n");
            return 2;
        }
        uint32_t use_tid = target_set ? target_id : sf_handle88_target_id(&h);
        SfCavity cav;
        sf_cavity_init(&cav, use_tid);
        uint64_t io0 = 0, io1 = 0;
        st_read_proc_io_write_bytes(&io0);
        SfFaultCode fault = SF_FAULT_NONE;
        uint32_t step = 0;
        double r_cached = 0.0, r_cold = 0.0;
        int rc1 = sf_replay_handle88_cached(&cav, &h, &fault, &step, &r_cached);
        int rc2 = sf_replay_handle88(use_tid, &h, &fault, &step, &r_cold);
        st_read_proc_io_write_bytes(&io1);
        uint32_t in_a = (uint32_t)(h.policy_u64 & 0xFFFFFFFFull);
        uint32_t in_b = (uint32_t)(h.policy_u64 >> 32);
        int ok = (rc1 == 0 && rc2 == 0);
        printf("{\"mode\":\"replay\",\"status\":\"%s\",\"target_id\":%u,\"auto_target\":%d,"
               "\"fault\":%u,\"fault_name\":\"%s\",\"step\":%u,\"in_a\":%u,\"in_b\":%u,"
               "\"replay_cached_us\":%.2f,\"replay_cold_us\":%.2f,"
               "\"handle_bytes\":%zu,\"hot_disk_bytes\":%llu}\n",
               ok ? "PASS" : "FAIL", use_tid, target_set ? 0 : 1,
               (unsigned)fault, sf_fault_name(fault), step, in_a, in_b,
               r_cached, r_cold, sizeof(h),
               (unsigned long long)((io1 >= io0) ? (io1 - io0) : 0ull));
        return ok ? 0 : 1;
    }

    StRcuBlackboard256 bb;
    st_rcu_init(&bb);
    SfCampaignReport rep;
    int rc = sf_run_campaign(target_id, iterations, threads, &bb, &rep);

    char hex88[177];
    memset(hex88, 0, sizeof(hex88));
    if (rep.findings_count > 0) {
        st_hex_encode((const uint8_t *)&rep.findings[0].handle88, sizeof(StHwm1Sl2_88), hex88);
    }

    printf("{\n"
           "  \"component\": \"softfuzz-v2\",\n"
           "  \"status\": \"%s\",\n"
           "  \"target_id\": %u,\n"
           "  \"threads\": %d,\n"
           "  \"total_resets\": %llu,\n"
           "  \"elapsed_us\": %.2f,\n"
           "  \"resets_per_sec_total\": %.1f,\n"
           "  \"resets_per_sec_per_core\": %.1f,\n"
           "  \"memcmp_failures\": %llu,\n"
           "  \"ssvault_errors\": %llu,\n"
           "  \"vbad_rejected_unfolded\": %d,\n"
           "  \"freelist_frags\": %d,\n"
           "  \"freelist_leaks\": %d,\n"
           "  \"hot_disk_delta_bytes\": %llu,\n"
           "  \"n3a_pruned_dup\": %llu,\n"
           "  \"n6_collapsed_sym\": %llu,\n"
           "  \"prehist_hits\": %llu,\n"
           "  \"findings_count\": %u,\n"
           "  \"total_bits_shrunk\": %u,\n"
           "  \"replay_verified\": %d,\n"
           "  \"replay_cached_us\": %.2f,\n"
           "  \"replay_cold_us\": %.2f,\n"
           "  \"rcu_ipc_messages\": %llu,\n"
           "  \"rcu_ipc_bytes\": %llu,\n"
           "  \"first_handle_88b_hex\": \"%s\"\n"
           "}\n",
           (rc == 0 && rep.findings_count > 0 && rep.replay_verified == 1) ? "PASS" : "FAIL",
           target_id, rep.threads_used,
           (unsigned long long)rep.total_resets, rep.elapsed_us,
           rep.resets_per_sec_total, rep.resets_per_sec_per_core,
           (unsigned long long)rep.memcmp_failures, (unsigned long long)rep.ssvault_errors,
           rep.vbad_rejected_unfolded, rep.freelist_frags, rep.freelist_leaks,
           (unsigned long long)rep.hot_disk_delta,
           (unsigned long long)rep.n3a_pruned_dup,
           (unsigned long long)rep.n6_collapsed_sym,
           (unsigned long long)rep.prehist_hits,
           rep.findings_count, rep.total_bits_shrunk,
           rep.replay_verified, rep.replay_cached_us, rep.replay_cold_us,
           (unsigned long long)bb.internal_ipc_messages,
           (unsigned long long)bb.internal_ipc_bytes,
           hex88);
    return (rc == 0 && rep.findings_count > 0 && rep.replay_verified == 1) ? 0 : 1;
}
