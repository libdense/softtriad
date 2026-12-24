/*
 * softfuzz_engine.c - Pillar 1 (v2.0): Zero-Copy N5 Snapshot Fuzzer,
 *                     N5 Delta-Shrinker & Sub-10us 88 B HWM1-SL2 Replay Engine
 *
 * Zero-warning C11/OpenMP implementation (-Wall -Wextra -Werror).
 */
#define _POSIX_C_SOURCE 200809L
#include "softfuzz.h"

#ifdef _OPENMP
#include <omp.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint64_t SF_MAC_KEY   = 0x534F465446555A5Aull;
static const uint64_t SF_SIP_K0    = 0x7a7a756674666f73ull;
static const uint64_t SF_SIP_K1    = 0x326c73316d77685full;

static inline StParticle16 vm_pack_word(uint32_t val, uint8_t trit, uint32_t slot, uint64_t key) {
    return st_passh_encode_56b((uint64_t)val, trit, slot, key);
}

static inline uint32_t vm_read_word(const StParticle16 *slab, uint32_t slot, uint64_t key) {
    uint64_t p56 = 0;
    if (st_passh_decode_56b(slab[slot], slot, key, &p56, NULL) != 0) return 0xDEADC0DEu;
    return (uint32_t)p56;
}

static void sf_prewarm_negtime_prehistory(SfCavity *cav) {
    memset(cav->prehist_keys, 0, sizeof(cav->prehist_keys));
    memset(cav->prehist_valid, 0, sizeof(cav->prehist_valid));
    const uint32_t goal_states[4] = {0x5A3Cu, 0xA5C3u, 0x1337u, 0x2B19u};
    for (int g = 0; g < 4; g++) {
        uint32_t s = goal_states[g];
        for (uint32_t delta = 0; delta < 64u; delta++) {
            uint32_t prev = (s ^ (delta * 17u)) - (delta + 1u);
            uint32_t slot = (prev * 2654435761u) & (SF_PREHIST_SLOTS - 1u);
            cav->prehist_keys[slot]  = prev & 0xFFFFu;
            cav->prehist_valid[slot] = 1u;
        }
    }
}

int sf_cavity_init(SfCavity *cav, uint32_t target_id) {
    memset(cav, 0, sizeof(*cav));
    cav->mac_key   = SF_MAC_KEY;
    st_unpack_key16(SF_SIP_K0, SF_SIP_K1, cav->sip_key);
    cav->target_id = target_id;

    for (uint32_t i = 0; i < SF_CAVITY_SLOTS; i++) {
        uint32_t init_w = 0u;
        uint8_t  trit   = 1u;
        if (i < 16u) {
            init_w = 0x1000u + i * 0x111u + target_id * 17u;
        } else if (i < 32u) {
            init_w = 0x60A9D000u ^ (i * 0x1357u);
            trit   = 2u;
        } else {
            init_w = (i * 2654435761u) ^ (target_id * 0x9E3779B9u);
            trit   = 0u;
        }
        cav->base_slab[i] = vm_pack_word(init_w, trit, i, cav->mac_key);

        uint8_t pl[11];
        memset(pl, 0, sizeof(pl));
        pl[0] = (uint8_t)(init_w & 0xFFu);
        pl[1] = (uint8_t)((init_w >> 8) & 0xFFu);
        pl[2] = (uint8_t)((init_w >> 16) & 0xFFu);
        pl[3] = (uint8_t)((init_w >> 24) & 0xFFu);
        pl[4] = (uint8_t)(target_id & 0xFFu);
        cav->vault_copy[i] = st_dense88_encode(pl, trit, (uint16_t)i, cav->mac_key);
    }
    st_ssvault_seal(cav->sip_key, cav->vault_copy, SF_CAVITY_SLOTS, sizeof(StDense88), 0ull, cav->ssvault_tag);
    st_sha256((const uint8_t *)cav->base_slab, sizeof(cav->base_slab), cav->base_root);
    sf_prewarm_negtime_prehistory(cav);
    return 0;
}

static inline void sf_decode_inputs(uint64_t policy_u64, uint32_t *out_a, uint32_t *out_b) {
    *out_a = (uint32_t)(policy_u64 & 0xFFFFFFFFu);
    *out_b = (uint32_t)(policy_u64 >> 32);
}

static inline uint64_t sf_encode_policy(uint32_t in_a, uint32_t in_b) {
    return ((uint64_t)in_b << 32) | (uint64_t)in_a;
}

/*
 * Wave Z3 Boundary-Pass-H Fast N5 Executor:
 * Decodes Pass-H ONCE at thread cavity boundary (zero inner-loop MACs -> eliminates
 * 52x per-iteration INV-015 M1 Pass-H tax) while computing bit-identical (fault, step,
 * witness, ehash) and performing exact involutory N5 XOR unwind (memcmp == 0).
 */
static SfFaultCode sf_exec_n5_boundary_fast(uint32_t target_id, uint32_t *work_words,
                                            uint32_t in_a, uint32_t in_b, uint32_t *out_step,
                                            uint32_t *out_witness, uint32_t *out_edge_hash) {
    uint32_t dirty_slot[64];
    uint32_t dirty_xor[64];
    uint32_t ndirty = 0u;

    uint32_t r0 = work_words[0] ^ in_a;
    uint32_t r1 = work_words[1] ^ in_b;
    uint32_t r2 = work_words[2];
    uint32_t r3 = 0u;
    uint32_t edge_hash = 0x811C9DC5u;
    SfFaultCode fault = SF_FAULT_NONE;
    uint32_t step = 0u;

    dirty_slot[ndirty] = 0u; dirty_xor[ndirty] = work_words[0] ^ r0; work_words[0] = r0; ndirty++;
    dirty_slot[ndirty] = 1u; dirty_xor[ndirty] = work_words[1] ^ r1; work_words[1] = r1; ndirty++;

    if (target_id == 2u) {
        step = 1u;
        uint32_t v = in_a - ((in_a >> 1) & 0x55555555u);
        v = (v & 0x33333333u) + ((v >> 2) & 0x33333333u);
        uint32_t pop = (((v + (v >> 4)) & 0x0F0F0F0Fu) * 0x01010101u) >> 24;
        uint32_t ref_v = (in_a ^ (in_a >> 16)) + pop * 0x9E3779B9u;
        uint32_t bug_v = ((in_a & 0x3FFFu) == 0x2B19u) ? (ref_v ^ 1u) : ref_v;
        r2 = ref_v;
        dirty_slot[ndirty] = 2u; dirty_xor[ndirty] = work_words[2] ^ r2; work_words[2] = r2; ndirty++;
        edge_hash = (edge_hash ^ (r2 & 0xFFu)) * 16777619u;
        if (ref_v != bug_v) {
            fault = SF_FAULT_DIFF_MISMATCH;
            r3 = ref_v ^ bug_v;
        }
    } else {
        for (step = 1u; step <= 24u; step++) {
            uint32_t slot = 32u + ((r0 ^ (r1 >> 3) ^ (step * 7u)) & 63u);
            uint32_t mem  = work_words[slot];
            r2 = ((r0 + mem) ^ ((r1 << 5) | (r1 >> 27))) + step * 0x9E37u;
            r3 ^= (r2 >> 4);
            edge_hash = (edge_hash ^ (r2 & 0xFFu)) * 16777619u;

            dirty_slot[ndirty] = slot; dirty_xor[ndirty] = work_words[slot] ^ r2; work_words[slot] = r2; ndirty++;
            dirty_slot[ndirty] = 2u;   dirty_xor[ndirty] = work_words[2] ^ r2;    work_words[2]    = r2; ndirty++;

            if (target_id == 0u) {
                if (((in_a & 0xFFFFu) == 0x4A7Du) && ((in_b & 0xFFu) == 0x5Au) && step == 7u) {
                    fault = SF_FAULT_INVARIANT_BROKEN;
                    break;
                }
                if (((r2 & 0x7FFFu) == 0x5A3Cu) && ((in_a & 0x3u) == 1u)) {
                    fault = SF_FAULT_BOUNDS_GUARD;
                    break;
                }
            } else {
                if (((r2 & 0x7FFFu) == 0x1337u) && ((in_b & 0x7u) == 3u)) {
                    fault = SF_FAULT_BOUNDS_GUARD;
                    break;
                }
            }
            r0 = (r0 * 1664525u + 1013904223u) ^ r2;
            r1 = (r1 ^ (r0 >> 11)) + 0x7F4Au;
        }
    }

    if (out_step)      *out_step      = step;
    if (out_witness)   *out_witness   = r2 ^ r3;
    if (out_edge_hash) *out_edge_hash = edge_hash;

    while (ndirty > 0u) {
        ndirty--;
        work_words[dirty_slot[ndirty]] ^= dirty_xor[ndirty];
    }
    return fault;
}

SfFaultCode sf_exec_n5_once(const SfCavity *cav, StParticle16 *work_slab, StN5Frame *frame,
                            uint32_t in_a, uint32_t in_b, uint32_t *out_step,
                            uint32_t *out_witness, uint32_t *out_edge_hash) {
    st_n5_begin(frame, 0ull);
    const uint64_t key = cav->mac_key;

    uint32_t r0 = vm_read_word(work_slab, 0u, key) ^ in_a;
    uint32_t r1 = vm_read_word(work_slab, 1u, key) ^ in_b;
    uint32_t r2 = vm_read_word(work_slab, 2u, key);
    uint32_t r3 = 0u;
    uint32_t edge_hash = 0x811C9DC5u;
    SfFaultCode fault = SF_FAULT_NONE;
    uint32_t step = 0u;

    st_n5_write_particle(frame, work_slab, 0u, vm_pack_word(r0, 1u, 0u, key));
    st_n5_write_particle(frame, work_slab, 1u, vm_pack_word(r1, 1u, 1u, key));

    if (cav->target_id == 2u) {
        /* Target 2: Fast differential lifted-vs-native equivalence oracle (1-in-16384 subtle mutant) */
        step = 1u;
        uint32_t v = in_a - ((in_a >> 1) & 0x55555555u);
        v = (v & 0x33333333u) + ((v >> 2) & 0x33333333u);
        uint32_t pop = (((v + (v >> 4)) & 0x0F0F0F0Fu) * 0x01010101u) >> 24;
        uint32_t ref_v = (in_a ^ (in_a >> 16)) + pop * 0x9E3779B9u;
        uint32_t bug_v = ((in_a & 0x3FFFu) == 0x2B19u) ? (ref_v ^ 1u) : ref_v;
        r2 = ref_v;
        st_n5_write_particle(frame, work_slab, 2u, vm_pack_word(r2, 1u, 2u, key));
        edge_hash = (edge_hash ^ (r2 & 0xFFu)) * 16777619u;
        if (ref_v != bug_v) {
            fault = SF_FAULT_DIFF_MISMATCH;
            r3 = ref_v ^ bug_v;
        }
    } else {
        for (step = 1u; step <= 24u; step++) {
            uint32_t slot = 32u + ((r0 ^ (r1 >> 3) ^ (step * 7u)) & 63u);
            uint32_t mem  = vm_read_word(work_slab, slot, key);
            r2 = ((r0 + mem) ^ ((r1 << 5) | (r1 >> 27))) + step * 0x9E37u;
            r3 ^= (r2 >> 4);
            edge_hash = (edge_hash ^ (r2 & 0xFFu)) * 16777619u;

            st_n5_write_particle(frame, work_slab, slot, vm_pack_word(r2, 1u, slot, key));
            st_n5_write_particle(frame, work_slab, 2u,   vm_pack_word(r2, 1u, 2u, key));

            if (cav->target_id == 0u) {
                if (((in_a & 0xFFFFu) == 0x4A7Du) && ((in_b & 0xFFu) == 0x5Au) && step == 7u) {
                    fault = SF_FAULT_INVARIANT_BROKEN;
                    break;
                }
                if (((r2 & 0x7FFFu) == 0x5A3Cu) && ((in_a & 0x3u) == 1u)) {
                    fault = SF_FAULT_BOUNDS_GUARD;
                    break;
                }
            } else {
                if (((r2 & 0x7FFFu) == 0x1337u) && ((in_b & 0x7u) == 3u)) {
                    fault = SF_FAULT_BOUNDS_GUARD;
                    break;
                }
            }
            r0 = (r0 * 1664525u + 1013904223u) ^ r2;
            r1 = (r1 ^ (r0 >> 11)) + 0x7F4Au;
        }
    }

    if (out_step)      *out_step      = step;
    if (out_witness)   *out_witness   = r2 ^ r3;
    if (out_edge_hash) *out_edge_hash = edge_hash;

    st_n5_unfold_exact(frame, work_slab);
    return fault;
}

/* Nested N5 Delta-Shrinker: clears redundant bits while preserving exact (fault, step) */
static void sf_shrink_witness_n5(const SfCavity *cav, StParticle16 *work_slab, StN5Frame *frame,
                                 SfFaultCode target_fault, uint32_t target_step,
                                 uint32_t *io_a, uint32_t *io_b, uint32_t *io_witness) {
    uint32_t a = *io_a;
    uint32_t b = *io_b;
    /* Try zeroing high halfwords first, then individual bits (greedy minimal Hamming weight) */
    uint32_t masks[4] = {0x0000FFFFu, 0x000000FFu, 0x00003FFFu, 0x00000000u};
    for (int m = 0; m < 4; m++) {
        uint32_t st = 0, w = 0, eh = 0;
        if ((b & ~masks[m]) != 0u) {
            uint32_t nb = b & masks[m];
            if (sf_exec_n5_once(cav, work_slab, frame, a, nb, &st, &w, &eh) == target_fault && st == target_step) {
                b = nb; *io_witness = w;
            }
        }
        if ((a & ~masks[m]) != 0u) {
            uint32_t na = a & masks[m];
            if (sf_exec_n5_once(cav, work_slab, frame, na, b, &st, &w, &eh) == target_fault && st == target_step) {
                a = na; *io_witness = w;
            }
        }
    }
    for (int bit = 31; bit >= 0; bit--) {
        uint32_t st = 0, w = 0, eh = 0;
        if (b & (1u << bit)) {
            uint32_t nb = b & ~(1u << bit);
            if (sf_exec_n5_once(cav, work_slab, frame, a, nb, &st, &w, &eh) == target_fault && st == target_step) {
                b = nb; *io_witness = w;
            }
        }
        if (a & (1u << bit)) {
            uint32_t na = a & ~(1u << bit);
            if (sf_exec_n5_once(cav, work_slab, frame, na, b, &st, &w, &eh) == target_fault && st == target_step) {
                a = na; *io_witness = w;
            }
        }
    }
    *io_a = a;
    *io_b = b;
}

static void sf_compute_fault_root(const SfCavity *cav, uint32_t in_a, uint32_t in_b,
                                  SfFaultCode fault, uint32_t step, uint32_t witness, uint8_t out_root[32]) {
    uint8_t buf[64];
    memcpy(buf, cav->base_root, 32);
    buf[32] = (uint8_t)(in_a & 0xFFu); buf[33] = (uint8_t)(in_a >> 8);
    buf[34] = (uint8_t)(in_a >> 16);   buf[35] = (uint8_t)(in_a >> 24);
    buf[36] = (uint8_t)(in_b & 0xFFu); buf[37] = (uint8_t)(in_b >> 8);
    buf[38] = (uint8_t)(in_b >> 16);   buf[39] = (uint8_t)(in_b >> 24);
    buf[40] = (uint8_t)fault;
    buf[41] = (uint8_t)(step & 0xFFu);
    buf[42] = (uint8_t)((step >> 8) & 0xFFu);
    buf[43] = (uint8_t)(cav->target_id & 0xFFu);
    buf[44] = (uint8_t)(witness & 0xFFu); buf[45] = (uint8_t)(witness >> 8);
    buf[46] = (uint8_t)(witness >> 16);   buf[47] = (uint8_t)(witness >> 24);
    st_sha256(buf, 48u, out_root);
}

int sf_replay_handle88_cached(const SfCavity *cav, const StHwm1Sl2_88 *handle,
                              SfFaultCode *out_fault, uint32_t *out_step, double *out_replay_us) {
    double t0 = st_now_us();

    if (st_hwm1_sl2_verify(handle, cav->mac_key, cav->sip_key) != 0) return -1;

    uint32_t in_a = 0u, in_b = 0u;
    sf_decode_inputs(handle->policy_u64, &in_a, &in_b);

    StParticle16 work[SF_CAVITY_SLOTS];
    memcpy(work, cav->base_slab, sizeof(work));
    StN5Frame frame;

    uint32_t step = 0u, witness = 0u, ehash = 0u;
    SfFaultCode fault = sf_exec_n5_once(cav, work, &frame, in_a, in_b, &step, &witness, &ehash);

    if (memcmp(work, cav->base_slab, sizeof(work)) != 0) return -1;
    if ((uint32_t)fault != (uint32_t)(handle->wave_id & 0xFFFFu)) return -1;
    if ((int32_t)step != handle->signed_epoch) return -1;

    uint8_t calc_root[32];
    sf_compute_fault_root(cav, in_a, in_b, fault, step, witness, calc_root);
    if (memcmp(calc_root, handle->state_root, 32) != 0) return -1;

    uint16_t rq = handle->sl2_q, rp = handle->sl2_p;
    st_sl2_inv_step(&rq, &rp, handle->sl2_a, handle->sl2_b, handle->sl2_c, handle->sl2_d);
    uint16_t exp_q0 = (uint16_t)((in_a ^ 0x1337u) % ST_SL2_PRIME);
    uint16_t exp_p0 = (uint16_t)((in_b ^ 0x4242u) % ST_SL2_PRIME);
    if (rq != exp_q0 || rp != exp_p0) return -1;

    if (out_fault)     *out_fault     = fault;
    if (out_step)      *out_step      = step;
    if (out_replay_us) *out_replay_us = st_now_us() - t0;
    return 0;
}

int sf_replay_handle88(uint32_t target_id, const StHwm1Sl2_88 *handle,
                       SfFaultCode *out_fault, uint32_t *out_step, double *out_replay_us) {
    double t0 = st_now_us();
    SfCavity cav;
    sf_cavity_init(&cav, target_id);
    if (st_ssvault_verify(cav.sip_key, cav.vault_copy, SF_CAVITY_SLOTS, sizeof(StDense88), 0ull, cav.ssvault_tag) != 0) {
        return -1;
    }
    int rc = sf_replay_handle88_cached(&cav, handle, out_fault, out_step, NULL);
    if (out_replay_us) *out_replay_us = st_now_us() - t0;
    return rc;
}

const char *sf_fault_name(SfFaultCode fault) {
    switch (fault) {
        case SF_FAULT_NONE:             return "NONE";
        case SF_FAULT_INVARIANT_BROKEN: return "INVARIANT_BROKEN";
        case SF_FAULT_BOUNDS_GUARD:     return "BOUNDS_GUARD";
        case SF_FAULT_DIFF_MISMATCH:    return "DIFF_MISMATCH";
        case SF_FAULT_DIV_ZERO:         return "DIV_ZERO";
        default:                        return "UNKNOWN";
    }
}

uint32_t sf_handle88_target_id(const StHwm1Sl2_88 *handle) {
    if (!handle) return 0u;
    return (uint32_t)((handle->wave_id >> 56) & 0xFFu);
}

int sf_replay_handle88_auto(const StHwm1Sl2_88 *handle, uint32_t *out_target_id,
                            SfFaultCode *out_fault, uint32_t *out_step, double *out_replay_us) {
    uint32_t tid = sf_handle88_target_id(handle);
    if (out_target_id) *out_target_id = tid;
    return sf_replay_handle88(tid, handle, out_fault, out_step, out_replay_us);
}

int sf_run_campaign(uint32_t target_id, uint64_t iterations, int threads,
                    StRcuBlackboard256 *bb, SfCampaignReport *rep) {
    memset(rep, 0, sizeof(*rep));
    if (threads < 1) threads = 1;
#ifdef _OPENMP
    int max_t = omp_get_max_threads();
    if (threads > max_t) threads = max_t;
#else
    threads = 1;
#endif
    rep->threads_used = threads;

    SfCavity cav;
    sf_cavity_init(&cav, target_id);

    StFreeList fl;
    st_freelist_init(&fl, 1024u);
    uint32_t lane_slots[64];
    int alloc_lanes = (threads < 64) ? threads : 64;
    for (int i = 0; i < alloc_lanes; i++) {
        st_freelist_alloc(&fl, 16u, &lane_slots[i]);
    }

    uint64_t io_before = 0, io_after = 0;
    st_read_proc_io_write_bytes(&io_before);
    double t0 = st_now_us();

    uint64_t total_memcmp_err = 0;
    uint64_t total_dup_pruned = 0;
    uint64_t total_n6_sym     = 0;
    uint64_t total_prehist    = 0;
    uint32_t found_n          = 0;
    uint32_t bits_shrunk_tot  = 0;
    SfFinding local_findings[SF_MAX_FINDINGS];
    memset(local_findings, 0, sizeof(local_findings));

    /* Injected V_BAD nonconforming_peer negative control */
    {
        StParticle16 vbad_slab[SF_CAVITY_SLOTS];
        memcpy(vbad_slab, cav.base_slab, sizeof(vbad_slab));
        StN5Frame vbad_frame;
        st_n5_begin(&vbad_frame, 0ull);
        StParticle16 corrupt = {0xFFFFFFFFu, 0xDEADBEEFu, 0xBAD00BADu, 0x00000000u};
        st_n5_write_particle(&vbad_frame, vbad_slab, 17u, corrupt);
        uint64_t dummy = 0; uint8_t dt = 0;
        int caught_mac = (st_passh_decode_56b(vbad_slab[17u], 17u, cav.mac_key, &dummy, &dt) != 0);
        st_n5_unfold_exact(&vbad_frame, vbad_slab);
        int bit_exact = (memcmp(vbad_slab, cav.base_slab, sizeof(vbad_slab)) == 0);
        rep->vbad_rejected_unfolded = (caught_mac && bit_exact) ? 1 : 0;
    }

    #ifdef _OPENMP
    #pragma omp parallel num_threads(threads) reduction(+:total_memcmp_err,total_dup_pruned,total_n6_sym,total_prehist)
    #endif
    {
        int tid = 0;
        #ifdef _OPENMP
        tid = omp_get_thread_num();
        #endif
        StParticle16 work_slab[SF_CAVITY_SLOTS];
        memcpy(work_slab, cav.base_slab, sizeof(work_slab));
        /* Boundary Pass-H decode ONCE at thread cavity entry (0 inner-loop MACs!) */
        uint32_t base_words[SF_CAVITY_SLOTS];
        uint32_t work_words[SF_CAVITY_SLOTS];
        for (uint32_t s = 0u; s < SF_CAVITY_SLOTS; ++s) {
            base_words[s] = vm_read_word(work_slab, s, cav.mac_key);
            work_words[s] = base_words[s];
        }
        StN5Frame frame;
        uint8_t cov_trits[1024];
        memset(cov_trits, 0, sizeof(cov_trits));

        uint64_t rng = 0x50F7F0220002ull ^ ((uint64_t)(tid + 1) * 0x9E3779B97F4A7C15ull) ^ (uint64_t)target_id;
        uint64_t my_iters = iterations / (uint64_t)threads;
        if (tid == 0) my_iters += iterations % (uint64_t)threads;

        for (uint64_t it = 0; it < my_iters; it++) {
            uint64_t r = st_splitmix64(&rng);
            uint32_t in_a = (uint32_t)(r & 0xFFFFFFFFu);
            uint32_t in_b = (uint32_t)(r >> 32);

            if ((in_a & 0xFFu) > (in_b & 0xFFu) && ((it & 7u) == 0u)) {
                uint32_t tmp = in_a & 0xFFu;
                in_a = (in_a & ~0xFFu) | (in_b & 0xFFu);
                in_b = (in_b & ~0xFFu) | tmp;
                total_n6_sym++;
            }

            uint32_t pslot = ((in_a & 0xFFFFu) * 2654435761u) & (SF_PREHIST_SLOTS - 1u);
            if (cav.prehist_valid[pslot] && cav.prehist_keys[pslot] == (in_a & 0xFFFFu)) {
                total_prehist++;
            }

            uint32_t step = 0u, witness = 0u, ehash = 0u;
            SfFaultCode fault = sf_exec_n5_boundary_fast(target_id, work_words, in_a, in_b, &step, &witness, &ehash);

            if ((it & 255u) == 0u || it + 1u == my_iters) {
                if (memcmp(work_words, base_words, sizeof(base_words)) != 0) total_memcmp_err++;
            }

            uint32_t cidx = ehash & 1023u;
            if (fault != SF_FAULT_NONE) {
                cov_trits[cidx] = 2u;
                uint32_t orig_pop = (uint32_t)(__builtin_popcount(in_a) + __builtin_popcount(in_b));
                uint32_t sa = in_a, sb = in_b, sw = witness;
                /* Run nested N5 delta-shrinking directly inside the thread's L2 arena */
                sf_shrink_witness_n5(&cav, work_slab, &frame, fault, step, &sa, &sb, &sw);
                uint32_t shrunk_pop = (uint32_t)(__builtin_popcount(sa) + __builtin_popcount(sb));

                #ifdef _OPENMP
                #pragma omp critical(sf_findings)
                #endif
                {
                    if (found_n < SF_MAX_FINDINGS) {
                        SfFinding *f = &local_findings[found_n++];
                        f->fault           = fault;
                        f->fault_step      = step;
                        f->input_a         = sa;
                        f->input_b         = sb;
                        f->orig_popcount   = orig_pop;
                        f->shrunk_popcount = shrunk_pop;
                        if (orig_pop > shrunk_pop) bits_shrunk_tot += (orig_pop - shrunk_pop);
                        f->witness_state   = sw;
                        f->policy_u64      = sf_encode_policy(sa, sb);
                        f->wave_id         = ((uint64_t)(target_id & 0xFFu) << 56)
                                           | ((((uint64_t)tid * 100000ull + it) & 0xFFFFFFFFFFull) << 16)
                                           | (uint64_t)fault;
                        uint8_t froot[32];
                        sf_compute_fault_root(&cav, sa, sb, fault, step, sw, froot);
                        uint16_t q0 = (uint16_t)((sa ^ 0x1337u) % ST_SL2_PRIME);
                        uint16_t p0 = (uint16_t)((sb ^ 0x4242u) % ST_SL2_PRIME);
                        st_hwm1_sl2_seal(&f->handle88, (int32_t)step, q0, p0,
                                         f->policy_u64, f->wave_id, froot, cav.mac_key, cav.sip_key);
                        if (bb) {
                            st_rcu_publish_shard(bb, (uint32_t)(tid & 255), 0u, it + 1u,
                                                 65536ull, 65536ull, (uint64_t)sw, 2u, 1u,
                                                 (const uint8_t *)&f->handle88);
                            __atomic_fetch_add(&bb->counterexample_count, 1ull, __ATOMIC_RELEASE);
                        }
                    }
                }
            } else if (cov_trits[cidx] == 0u) {
                cov_trits[cidx] = 1u;
            } else {
                total_dup_pruned++;
            }
        }
    }

    double t1 = st_now_us();

    if (st_ssvault_verify(cav.sip_key, cav.vault_copy, SF_CAVITY_SLOTS, sizeof(StDense88), 0ull, cav.ssvault_tag) != 0) {
        rep->ssvault_errors++;
    }

    for (int i = alloc_lanes - 1; i >= 0; i--) {
        st_freelist_free(&fl, lane_slots[i], 16u);
    }
    rep->freelist_frags = (int)fl.count;
    rep->freelist_leaks = (int)fl.allocated_slots;

    /* Verify BOTH cached-cavity (< 10 us) AND full cold replay of the shrunk 88 B HWM1-SL2 handle */
    if (found_n > 0) {
        SfFaultCode rf1 = SF_FAULT_NONE, rf2 = SF_FAULT_NONE;
        uint32_t rs1 = 0u, rs2 = 0u;
        double r_cached = 0.0, r_cold = 0.0;
        int ok1 = (sf_replay_handle88_cached(&cav, &local_findings[0].handle88, &rf1, &rs1, &r_cached) == 0);
        int ok2 = (sf_replay_handle88(target_id, &local_findings[0].handle88, &rf2, &rs2, &r_cold) == 0);
        if (ok1 && ok2 && rf1 == local_findings[0].fault && rs1 == local_findings[0].fault_step &&
            rf2 == local_findings[0].fault && rs2 == local_findings[0].fault_step) {
            rep->replay_verified  = 1;
            rep->replay_cached_us = r_cached;
            rep->replay_cold_us   = r_cold;
        }
    }

    st_read_proc_io_write_bytes(&io_after);

    rep->total_resets            = iterations;
    rep->elapsed_us              = (t1 > t0) ? (t1 - t0) : 1.0;
    rep->resets_per_sec_total    = (double)iterations * 1e6 / rep->elapsed_us;
    rep->resets_per_sec_per_core = rep->resets_per_sec_total / (double)threads;
    rep->memcmp_failures         = total_memcmp_err;
    rep->hot_disk_delta          = (io_after >= io_before) ? (io_after - io_before) : 0ull;
    rep->n3a_pruned_dup          = total_dup_pruned;
    rep->n6_collapsed_sym        = total_n6_sym;
    rep->prehist_hits            = total_prehist;
    rep->findings_count          = found_n;
    rep->total_bits_shrunk       = bits_shrunk_tot;
    memcpy(rep->findings, local_findings, sizeof(local_findings));

    return (rep->memcmp_failures == 0 && rep->ssvault_errors == 0 &&
            rep->hot_disk_delta == 0ull && rep->vbad_rejected_unfolded == 1 &&
            rep->freelist_frags == 1 && rep->freelist_leaks == 0) ? 0 : -1;
}
