/*
 * softfuzz_target.h - 5-Line BYO-Code C11 SDK for SoftFuzz v3.0 (N5 + 88 B HWM1-SL2)
 *
 * Usage in any user C11 file:
 *
 *   #include "softfuzz_target.h"
 *
 *   SOFTFUZZ_TARGET(my_parser, const uint8_t *data, size_t len) {
 *       uint32_t a = sf_read_u32(data, 0);
 *       uint32_t b = sf_read_u32(data, 4);
 *       SOFTFUZZ_CHECK((a ^ b) != 0x00001337u);
 *   }
 *
 * Compile & run automatically via:
 *   softtriad fuzz my_parser.c
 *
 * Every run executes inside an isolated N5 zero-copy snapshot cavity (memcmp == 0 unfold,
 * 0 B /proc/self/io hot disk), delta-shrinks counterexamples, and exports self-describing
 * 88 B HWM1-SL2 deterministic replay handles (target_id = 250).
 */
#ifndef SOFTFUZZ_TARGET_H
#define SOFTFUZZ_TARGET_H

#include "softfuzz.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _OPENMP
#include <omp.h>
#endif

#define SF_USER_TARGET_ID   250u
#define SF_USER_INPUT_LEN   8u

typedef struct {
    SfFaultCode fault;
    uint32_t    line;
    uint32_t    witness;
} SfUserCtx;

static inline uint32_t sf_read_u32(const uint8_t *data, size_t off) {
    if (!data || off + 4u > SF_USER_INPUT_LEN) return 0u;
    return (uint32_t)data[off]
         | ((uint32_t)data[off + 1u] << 8)
         | ((uint32_t)data[off + 2u] << 16)
         | ((uint32_t)data[off + 3u] << 24);
}

static inline uint16_t sf_read_u16(const uint8_t *data, size_t off) {
    if (!data || off + 2u > SF_USER_INPUT_LEN) return 0u;
    return (uint16_t)data[off] | ((uint16_t)data[off + 1u] << 8);
}

#define SOFTFUZZ_FAIL(code, wval)                                            \
    do {                                                                     \
        sf_ctx->fault   = (code);                                            \
        sf_ctx->line    = (uint32_t)__LINE__;                                \
        sf_ctx->witness = (uint32_t)(wval);                                  \
        return;                                                              \
    } while (0)

#define SOFTFUZZ_CHECK(cond)                                                 \
    do {                                                                     \
        if (!(cond)) {                                                       \
            SOFTFUZZ_FAIL(SF_FAULT_INVARIANT_BROKEN, (uint32_t)__LINE__);    \
        }                                                                    \
    } while (0)

#define SOFTFUZZ_BOUNDS(idx, limit)                                          \
    do {                                                                     \
        if ((size_t)(idx) >= (size_t)(limit)) {                              \
            SOFTFUZZ_FAIL(SF_FAULT_BOUNDS_GUARD, (uint32_t)(idx));           \
        }                                                                    \
    } while (0)

#define SOFTFUZZ_DIFF(a, b)                                                  \
    do {                                                                     \
        uint64_t _sf_a = (uint64_t)(a);                                      \
        uint64_t _sf_b = (uint64_t)(b);                                      \
        if (_sf_a != _sf_b) {                                                \
            SOFTFUZZ_FAIL(SF_FAULT_DIFF_MISMATCH, (uint32_t)(_sf_a ^ _sf_b));\
        }                                                                    \
    } while (0)

static inline void sf_user_pack_bytes(uint32_t in_a, uint32_t in_b, uint8_t out[SF_USER_INPUT_LEN]) {
    out[0] = (uint8_t)(in_a & 0xFFu);        out[1] = (uint8_t)((in_a >> 8) & 0xFFu);
    out[2] = (uint8_t)((in_a >> 16) & 0xFFu); out[3] = (uint8_t)((in_a >> 24) & 0xFFu);
    out[4] = (uint8_t)(in_b & 0xFFu);        out[5] = (uint8_t)((in_b >> 8) & 0xFFu);
    out[6] = (uint8_t)((in_b >> 16) & 0xFFu); out[7] = (uint8_t)((in_b >> 24) & 0xFFu);
}

static inline void sf_user_fault_root(const SfCavity *cav, uint32_t in_a, uint32_t in_b,
                                      SfFaultCode fault, uint32_t line, uint32_t witness,
                                      uint8_t out_root[32]) {
    uint8_t buf[48];
    memcpy(buf, cav->base_root, 32u);
    sf_user_pack_bytes(in_a, in_b, buf + 32u);
    buf[40] = (uint8_t)fault;
    buf[41] = (uint8_t)(line & 0xFFu);
    buf[42] = (uint8_t)((line >> 8) & 0xFFu);
    buf[43] = (uint8_t)SF_USER_TARGET_ID;
    buf[44] = (uint8_t)(witness & 0xFFu);        buf[45] = (uint8_t)((witness >> 8) & 0xFFu);
    buf[46] = (uint8_t)((witness >> 16) & 0xFFu); buf[47] = (uint8_t)((witness >> 24) & 0xFFu);
    st_sha256(buf, 48u, out_root);
}

static inline int sf_user_omp_tid(void) {
#ifdef _OPENMP
    return omp_get_thread_num();
#else
    return 0;
#endif
}

#ifdef SOFTFUZZ_USER_RUNNER
#define SOFTFUZZ_TARGET(fn_name, data_arg, len_arg)                                           \
    static void sf_user_impl_##fn_name(data_arg, len_arg, SfUserCtx *sf_ctx);                 \
    static SfFaultCode sf_user_exec_n5(const SfCavity *cav, StParticle16 *work_slab,          \
                                       StN5Frame *frame, uint32_t in_a, uint32_t in_b,        \
                                       uint32_t *out_line, uint32_t *out_witness) {           \
        st_n5_begin(frame, 1ull);                                                             \
        uint8_t buf[SF_USER_INPUT_LEN];                                                       \
        sf_user_pack_bytes(in_a, in_b, buf);                                                  \
        uint64_t pl0 = ((uint64_t)in_a) | (((uint64_t)(in_b & 0xFFFFFFu)) << 32);             \
        StParticle16 p0 = st_passh_encode_56b(pl0, 1u, 0u, cav->mac_key);                     \
        st_n5_write_particle(frame, work_slab, 0u, p0);                                       \
        SfUserCtx ctx;                                                                        \
        ctx.fault = SF_FAULT_NONE; ctx.line = 0u; ctx.witness = 0u;                           \
        sf_user_impl_##fn_name(buf, SF_USER_INPUT_LEN, &ctx);                                 \
        if (ctx.fault != SF_FAULT_NONE) {                                                     \
            StParticle16 pf = st_passh_encode_56b(((uint64_t)ctx.line << 32) | ctx.witness,   \
                                                  2u, 1u, cav->mac_key);                      \
            st_n5_write_particle(frame, work_slab, 1u, pf);                                   \
        }                                                                                     \
        st_n5_unfold_exact(frame, work_slab);                                                 \
        if (out_line)    *out_line    = ctx.line;                                             \
        if (out_witness) *out_witness = ctx.witness;                                          \
        return ctx.fault;                                                                     \
    }                                                                                         \
    static void sf_user_shrink_n5(const SfCavity *cav, StParticle16 *work_slab,               \
                                  StN5Frame *frame, SfFaultCode target_fault,                 \
                                  uint32_t target_line, uint32_t *io_a, uint32_t *io_b,       \
                                  uint32_t *io_witness) {                                     \
        uint32_t a = *io_a, b = *io_b;                                                        \
        for (int bit = 31; bit >= 0; bit--) {                                                 \
            uint32_t ln = 0u, w = 0u;                                                         \
            if (b & (1u << bit)) {                                                            \
                uint32_t nb = b & ~(1u << bit);                                               \
                if (sf_user_exec_n5(cav, work_slab, frame, a, nb, &ln, &w) == target_fault    \
                    && ln == target_line) { b = nb; *io_witness = w; }                        \
            }                                                                                 \
            if (a & (1u << bit)) {                                                            \
                uint32_t na = a & ~(1u << bit);                                               \
                if (sf_user_exec_n5(cav, work_slab, frame, na, b, &ln, &w) == target_fault    \
                    && ln == target_line) { a = na; *io_witness = w; }                        \
            }                                                                                 \
        }                                                                                     \
        *io_a = a; *io_b = b;                                                                 \
    }                                                                                         \
    static int sf_user_replay(const SfCavity *cav, const StHwm1Sl2_88 *h,                     \
                              SfFaultCode *out_f, uint32_t *out_ln, double *out_us) {         \
        double t0 = st_now_us();                                                              \
        if (st_hwm1_sl2_verify(h, cav->mac_key, cav->sip_key) != 0) return -1;                \
        uint32_t in_a = (uint32_t)(h->policy_u64 & 0xFFFFFFFFull);                            \
        uint32_t in_b = (uint32_t)(h->policy_u64 >> 32);                                      \
        StParticle16 work[SF_CAVITY_SLOTS];                                                   \
        memcpy(work, cav->base_slab, sizeof(work));                                           \
        StN5Frame frame;                                                                      \
        uint32_t ln = 0u, w = 0u;                                                             \
        SfFaultCode f = sf_user_exec_n5(cav, work, &frame, in_a, in_b, &ln, &w);              \
        if (memcmp(work, cav->base_slab, sizeof(work)) != 0) return -1;                       \
        if ((uint32_t)f != (uint32_t)(h->wave_id & 0xFFFFu)) return -1;                       \
        if ((int32_t)ln != h->signed_epoch) return -1;                                        \
        uint8_t calc[32];                                                                     \
        sf_user_fault_root(cav, in_a, in_b, f, ln, w, calc);                                  \
        if (memcmp(calc, h->state_root, 32u) != 0) return -1;                                 \
        uint16_t rq = h->sl2_q, rp = h->sl2_p;                                                \
        st_sl2_inv_step(&rq, &rp, h->sl2_a, h->sl2_b, h->sl2_c, h->sl2_d);                    \
        if (rq != (uint16_t)((in_a ^ 0x1337u) % ST_SL2_PRIME)                                 \
         || rp != (uint16_t)((in_b ^ 0x4242u) % ST_SL2_PRIME)) return -1;                     \
        if (out_f)  *out_f  = f;                                                              \
        if (out_ln) *out_ln = ln;                                                             \
        if (out_us) *out_us = st_now_us() - t0;                                               \
        return 0;                                                                             \
    }                                                                                         \
    int main(int argc, char **argv) {                                                         \
        uint64_t iterations = 200000ull;                                                      \
        int threads = 2;                                                                      \
        const char *replay_hex = NULL;                                                        \
        for (int i = 1; i < argc; i++) {                                                      \
            if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc)                              \
                iterations = (uint64_t)strtoull(argv[++i], NULL, 10);                         \
            else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc)                       \
                threads = atoi(argv[++i]);                                                    \
            else if (strcmp(argv[i], "--replay") == 0 && i + 1 < argc)                        \
                replay_hex = argv[++i];                                                       \
        }                                                                                     \
        if (threads < 1) threads = 1;                                                         \
        SfCavity cav;                                                                         \
        sf_cavity_init(&cav, SF_USER_TARGET_ID);                                              \
        if (replay_hex) {                                                                     \
            StHwm1Sl2_88 h;                                                                   \
            if (st_hex_decode(replay_hex, (uint8_t *)&h, sizeof(h)) != 0) return 2;           \
            uint64_t io0 = 0, io1 = 0; st_read_proc_io_write_bytes(&io0);                     \
            SfFaultCode f = SF_FAULT_NONE; uint32_t ln = 0u; double us = 0.0;                 \
            int rc = sf_user_replay(&cav, &h, &f, &ln, &us);                                  \
            st_read_proc_io_write_bytes(&io1);                                                \
            printf("{\"mode\":\"replay\",\"status\":\"%s\",\"target_id\":%u,"                 \
                   "\"target_name\":\"%s\",\"fault\":%u,\"fault_name\":\"%s\","               \
                   "\"step\":%u,\"in_a\":%u,\"in_b\":%u,\"replay_cached_us\":%.2f,"           \
                   "\"handle_bytes\":%zu,\"hot_disk_bytes\":%llu}\n",                         \
                   rc == 0 ? "PASS" : "FAIL", SF_USER_TARGET_ID, #fn_name,                    \
                   (unsigned)f, sf_fault_name(f), ln,                                         \
                   (unsigned)(h.policy_u64 & 0xFFFFFFFFull),                                  \
                   (unsigned)(h.policy_u64 >> 32), us, sizeof(h),                             \
                   (unsigned long long)((io1 >= io0) ? (io1 - io0) : 0ull));                  \
            return rc == 0 ? 0 : 1;                                                           \
        }                                                                                     \
        uint64_t io0 = 0, io1 = 0; st_read_proc_io_write_bytes(&io0);                         \
        double t0 = st_now_us();                                                              \
        uint64_t memcmp_fail = 0;                                                             \
        uint32_t found_n = 0, bits_shrunk = 0;                                                \
        SfFinding finds[SF_MAX_FINDINGS];                                                     \
        memset(finds, 0, sizeof(finds));                                                      \
        _Pragma("omp parallel num_threads(threads) reduction(+:memcmp_fail)")                 \
        {                                                                                     \
            int tid = sf_user_omp_tid();                                                      \
            StParticle16 work[SF_CAVITY_SLOTS];                                               \
            memcpy(work, cav.base_slab, sizeof(work));                                        \
            StN5Frame frame;                                                                  \
            uint64_t my_n = iterations / (uint64_t)threads;                                   \
            if (tid == 0) my_n += iterations % (uint64_t)threads;                             \
            for (uint64_t it = 0; it < my_n; it++) {                                          \
                uint64_t g_it = (uint64_t)tid + it * (uint64_t)threads;                       \
                uint64_t rng = 0x55E1F022ull ^ (g_it * 0x9E3779B97F4A7C15ull);                \
                uint64_t r = st_splitmix64(&rng);                                             \
                uint32_t a = (uint32_t)(r & 0xFFFFFFFFu);                                     \
                uint32_t b = (uint32_t)(r >> 32);                                             \
                if ((g_it & 3u) == 0u) a &= 0xFFFFu;                                          \
                if ((g_it & 7u) == 0u) b &= 0xFFFFu;                                          \
                uint32_t ln = 0u, w = 0u;                                                     \
                SfFaultCode f = sf_user_exec_n5(&cav, work, &frame, a, b, &ln, &w);           \
                if ((it & 255u) == 0u || it + 1u == my_n) {                                   \
                    if (memcmp(work, cav.base_slab, sizeof(work)) != 0) memcmp_fail++;        \
                }                                                                             \
                if (f != SF_FAULT_NONE) {                                                     \
                    uint32_t op = (uint32_t)(__builtin_popcount(a) + __builtin_popcount(b));  \
                    uint32_t sa = a, sb = b, sw = w;                                          \
                    sf_user_shrink_n5(&cav, work, &frame, f, ln, &sa, &sb, &sw);              \
                    uint32_t sp = (uint32_t)(__builtin_popcount(sa) + __builtin_popcount(sb));\
                    _Pragma("omp critical(sf_user_find)")                                     \
                    {                                                                         \
                        if (found_n < SF_MAX_FINDINGS) {                                      \
                            SfFinding *dst = &finds[found_n++];                               \
                            dst->fault = f; dst->fault_step = ln;                             \
                            dst->input_a = sa; dst->input_b = sb;                             \
                            dst->orig_popcount = op; dst->shrunk_popcount = sp;               \
                            if (op > sp) bits_shrunk += (op - sp);                            \
                            dst->witness_state = sw;                                          \
                            dst->policy_u64 = ((uint64_t)sb << 32) | (uint64_t)sa;            \
                            dst->wave_id = ((uint64_t)SF_USER_TARGET_ID << 56)                \
                                         | ((it & 0xFFFFFFFFFFull) << 16) | (uint64_t)f;      \
                            uint8_t fr[32];                                                   \
                            sf_user_fault_root(&cav, sa, sb, f, ln, sw, fr);                  \
                            uint16_t q0 = (uint16_t)((sa ^ 0x1337u) % ST_SL2_PRIME);          \
                            uint16_t p0 = (uint16_t)((sb ^ 0x4242u) % ST_SL2_PRIME);          \
                            st_hwm1_sl2_seal(&dst->handle88, (int32_t)ln, q0, p0,             \
                                             dst->policy_u64, dst->wave_id, fr,               \
                                             cav.mac_key, cav.sip_key);                       \
                        }                                                                     \
                    }                                                                         \
                }                                                                             \
            }                                                                                 \
        }                                                                                     \
        double elapsed = st_now_us() - t0;                                                    \
        int rep_ok = (found_n == 0) ? 1 : 0;                                                  \
        double rep_us = 0.0;                                                                  \
        char hex88[177]; memset(hex88, 0, sizeof(hex88));                                     \
        if (found_n > 0) {                                                                    \
            SfFaultCode rf = SF_FAULT_NONE; uint32_t rln = 0u;                                \
            rep_ok = (sf_user_replay(&cav, &finds[0].handle88, &rf, &rln, &rep_us) == 0);     \
            st_hex_encode((const uint8_t *)&finds[0].handle88, sizeof(StHwm1Sl2_88), hex88);  \
        }                                                                                     \
        st_read_proc_io_write_bytes(&io1);                                                    \
        double rate = (double)iterations * 1e6 / (elapsed > 1.0 ? elapsed : 1.0);             \
        printf("{\"component\":\"softfuzz-user-v3\",\"status\":\"%s\","                       \
               "\"target_name\":\"%s\",\"target_id\":%u,\"threads\":%d,"                      \
               "\"total_resets\":%llu,\"elapsed_us\":%.2f,"                                   \
               "\"resets_per_sec_total\":%.1f,\"resets_per_sec_per_core\":%.1f,"              \
               "\"memcmp_failures\":%llu,\"hot_disk_delta_bytes\":%llu,"                      \
               "\"findings_count\":%u,\"total_bits_shrunk\":%u,"                              \
               "\"replay_verified\":%d,\"replay_cached_us\":%.2f,"                            \
               "\"first_handle_88b_hex\":\"%s\"}\n",                                          \
               (memcmp_fail == 0 && rep_ok && io1 == io0) ? "PASS" : "FAIL",                  \
               #fn_name, SF_USER_TARGET_ID, threads,                                          \
               (unsigned long long)iterations, elapsed, rate, rate / (double)threads,         \
               (unsigned long long)memcmp_fail,                                               \
               (unsigned long long)((io1 >= io0) ? (io1 - io0) : 0ull),                       \
               found_n, bits_shrunk, rep_ok, rep_us, hex88);                                  \
        return (memcmp_fail == 0 && rep_ok && io1 == io0) ? 0 : 1;                            \
    }                                                                                         \
    static void sf_user_impl_##fn_name(data_arg, len_arg, SfUserCtx *sf_ctx)
#else
#define SOFTFUZZ_TARGET(fn_name, data_arg, len_arg)                                           \
    void fn_name(data_arg, len_arg, SfUserCtx *sf_ctx)
#endif

#endif
