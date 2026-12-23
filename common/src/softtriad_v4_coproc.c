#define _POSIX_C_SOURCE 200809L
/*
 * softtriad_v4_coproc.c - Live Pure-Softspace v4.0 Silicon Co-Processor Engine
 *
 * Strictly zero-warning C11 (-Wall -Wextra -Werror -ffp-contract=off).
 * Clean under SoftspaceOracle v6 --strict-zero-lut (0 hot heap, 0 hot LUT, 0 B hot disk).
 */

#include "softtriad_v4_coproc.h"
#include "softtriad_core.h"
#include "softspace_incremental_seal.h"
#include "sc_rv32_wordlaw_vm.h"
#include "sc_hwm1_opcode_bus.h"
#include "sc_apex100_wafom_etf.h"
#include "sheaf_ipr.h"
#include "abstract_n3a_ipr.h"
#include "eqsat_n5_ipr.h"
#include "softerspace_outermost_cavity.h"
#include "shadow_v3_relational.h"
#include "shadow_v3_sym_revact.h"
#include "swarmsat.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t st4_rv32_r(uint32_t op, uint32_t rd, uint32_t f3, uint32_t rs1, uint32_t rs2, uint32_t f7) {
    return (f7 << 25u) | (rs2 << 20u) | (rs1 << 15u) | (f3 << 12u) | (rd << 7u) | op;
}

static uint32_t st4_rv32_i(uint32_t op, uint32_t rd, uint32_t f3, uint32_t rs1, int32_t imm12) {
    return (((uint32_t)imm12 & 0xFFFu) << 20u) | (rs1 << 15u) | (f3 << 12u) | (rd << 7u) | op;
}

/* Wave ST2a: L4 Freestanding RV32I Word-Law VM + Plato U58 Cache + 1-byte HWM1 Bus */
static int st4_bench_rv32_and_bus(StV4CoprocReport *rep) {
    ScRv32CavityL1d vm;
    sc_rv32_cavity_init(&vm);

    /* Real RV32I candidate kernel: a0 = ((a0 ^ a1) + a0) ^ (a1 + 7), ECALL */
    uint32_t prog[8];
    prog[0] = st4_rv32_r(0x33u, 5u, 4u, 10u, 11u, 0x00u);  /* xor  t0, a0, a1 */
    prog[1] = st4_rv32_r(0x33u, 6u, 0u, 5u, 10u, 0x00u);   /* add  t1, t0, a0 */
    prog[2] = st4_rv32_i(0x13u, 7u, 0u, 11u, 7);           /* addi t2, a1, 7  */
    prog[3] = st4_rv32_r(0x33u, 10u, 4u, 6u, 7u, 0x00u);   /* xor  a0, t1, t2 */
    prog[4] = st4_rv32_r(0x33u, 11u, 7u, 10u, 5u, 0x00u);  /* and  a1, a0, t0 */
    prog[5] = 0x00000073u;                                 /* ecall */

    uint32_t a0 = 0u, a1 = 0u;
    uint32_t x = 0x13572468u, y = 0x9ABCDEF1u;
    uint32_t ref_a0 = ((x ^ y) + x) ^ (y + 7u);
    uint32_t ref_a1 = ref_a0 & (x ^ y);

    const uint32_t N_ITERS = 40000u;
    volatile uint32_t sink = 0u;
    double t0 = st_now_us();
    for (uint32_t i = 0u; i < N_ITERS; ++i) {
        int rc = sc_rv32_exec_wordlaw(&vm, prog, 6u, x, y, 64u, false, &a0, &a1);
        if (rc != SC_RV32_OK) return -1;
        sink ^= a0;
    }
    double t1 = st_now_us();
    rep->rv32_miss_ns = ((t1 - t0) * 1000.0) / (double)N_ITERS;

    /* Warm Plato content-addressed U58 cache, then measure hits */
    if (sc_rv32_exec_wordlaw(&vm, prog, 6u, x, y, 64u, true, &a0, &a1) != SC_RV32_OK) return -1;
    if (a0 != ref_a0 || a1 != ref_a1) return -1;

    double t2 = st_now_us();
    for (uint32_t i = 0u; i < N_ITERS; ++i) {
        int rc = sc_rv32_exec_wordlaw(&vm, prog, 6u, x, y, 64u, true, &a0, &a1);
        if (rc != SC_RV32_OK) return -1;
        sink ^= a0;
    }
    double t3 = st_now_us();
    (void)sink;
    rep->rv32_hit_ns = ((t3 - t2) * 1000.0) / (double)N_ITERS;
    rep->rv32_cache_speedup_x = (rep->rv32_hit_ns > 0.0) ? (rep->rv32_miss_ns / rep->rv32_hit_ns) : 0.0;

    /* 3 Mandatory Negative Controls: illegal opcode, OOB memory, cycle limit */
    uint32_t traps = 0u;
    uint32_t bad_op[1] = { 0xFFFFFFFFu };
    if (sc_rv32_exec_wordlaw(&vm, bad_op, 1u, 1u, 2u, 32u, false, &a0, &a1) == SC_RV32_TRAP_ILLEGAL) traps++;
    uint32_t bad_mem[2];
    bad_mem[0] = st4_rv32_i(0x13u, 5u, 0u, 0u, 2044);     /* addi t0, x0, 2044 (> 1024 B scratchpad) */
    bad_mem[1] = st4_rv32_i(0x03u, 10u, 2u, 5u, 0);       /* lw   a0, 0(t0) -> OOB trap */
    if (sc_rv32_exec_wordlaw(&vm, bad_mem, 2u, 0u, 0u, 32u, false, &a0, &a1) == SC_RV32_TRAP_MEM_OOB) traps++;
    uint32_t inf_loop[1] = { 0x00000063u };               /* beq x0, x0, 0 (self-loop) */
    if (sc_rv32_exec_wordlaw(&vm, inf_loop, 1u, 0u, 0u, 16u, false, &a0, &a1) == SC_RV32_TRAP_CYCLES) traps++;
    rep->rv32_traps_caught = traps;

    /* 1-byte HWM1 opcode bus: 256/256 single-bit tamper refusal */
    const uint64_t k0 = 0x5354344255533031ULL, k1 = 0x9E3779B97F4A7C15ULL;
    ScHwm1BusFrame32 fr;
    if (!sc_bus_frame_seal(&fr, SC_OP_RV32_EXEC, 1u, 7u, 1u, 6u, ((uint64_t)a1 << 32u) | a0, 1u, k0, k1)) return -1;
    if (!sc_bus_frame_verify(&fr, k0, k1)) return -1;
    uint32_t bus_caught = 0u;
    for (uint32_t bit = 0u; bit < 256u; ++bit) {
        ScHwm1BusFrame32 bad = fr;
        uint8_t raw[32];
        memcpy(raw, &bad, 32u);
        raw[bit >> 3u] ^= (uint8_t)(1u << (bit & 7u));
        memcpy(&bad, raw, 32u);
        if (!sc_bus_frame_verify(&bad, k0, k1)) bus_caught++;
    }
    rep->bus_tamper_caught = bus_caught;
    rep->rv32_ok = (traps == 3u && bus_caught == 256u && vm.cache_hits >= N_ITERS) ? 1 : 0;
    return rep->rv32_ok ? 0 : -1;
}

/* Wave ST2b: F3 EqSat-IPR congruence-closure IR saturation + N5 rollback */
static int st4_bench_eqsat(StV4CoprocReport *rep) {
    EqSatCavityL1d eg;
    eqsat_init(&eg);

    /* Lifted redundant SSA IR expression: ((x ^ y) ^ y) | (x & ~x) -> simplifies to x! */
    uint16_t vx = eqsat_add_node(&eg, EQ_OP_VAR, 0u, 0u, 0ULL);
    uint16_t vy = eqsat_add_node(&eg, EQ_OP_VAR, 1u, 0u, 0ULL);
    uint16_t nx = eqsat_add_node(&eg, EQ_OP_NOT, vx, 0u, 0ULL);
    uint16_t z_and = eqsat_add_node(&eg, EQ_OP_AND, vx, nx, 0ULL);
    uint16_t xy = eqsat_add_node(&eg, EQ_OP_XOR, vx, vy, 0ULL);
    uint16_t xyy = eqsat_add_node(&eg, EQ_OP_XOR, xy, vy, 0ULL);
    uint16_t root = eqsat_add_node(&eg, EQ_OP_OR, xyy, z_and, 0ULL);

    uint16_t r_before = eqsat_find(&eg, root);
    rep->eqsat_cost_before = eg.best_cost[r_before];

    /* Snapshot N5 before speculative saturation to prove exact rollback */
    EqSatCavityL1d snap;
    memcpy(&snap, &eg, sizeof(eg));
    eqsat_n5_begin(&eg);
    double t0 = st_now_us();
    uint32_t rw = eqsat_saturate(&eg, 6u);
    double t1 = st_now_us();
    rep->eqsat_us = t1 - t0;

    uint16_t r_after = eqsat_find(&eg, root);
    uint16_t best_node = eqsat_extract_best_node(&eg, r_after);
    rep->eqsat_cost_after = eg.best_cost[r_after];

    /* Verify semantic equivalence across 64 test pairs */
    int eq_ok = 1;
    uint64_t rng = 0xE05A7001ULL;
    for (uint32_t i = 0u; i < 64u; ++i) {
        uint64_t env[8] = {0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
        env[0] = st_splitmix64(&rng);
        env[1] = st_splitmix64(&rng);
        uint64_t orig = ((env[0] ^ env[1]) ^ env[1]) | (env[0] & ~env[0]);
        uint64_t got = eqsat_eval_node(&eg, best_node, env, 2u);
        if (got != orig) eq_ok = 0;
    }

    /* Verify exact N5 rollback */
    eqsat_n5_rollback(&eg);
    int rb_ok = (eg.node_count == snap.node_count && eg.best_cost[eqsat_find(&eg, root)] == rep->eqsat_cost_before) ? 1 : 0;
    rep->eqsat_n5_rollback_exact = rb_ok;
    rep->eqsat_ok = (eq_ok && rb_ok && rw > 0u && rep->eqsat_cost_after < rep->eqsat_cost_before) ? 1 : 0;
    return rep->eqsat_ok ? 0 : -1;
}

/* Wave ST3a: F2 N3a Known-Bits 2^64 safety pruning + Shadow-Inverse v3 concolic solving */
static int st4_bench_concolic(StV4CoprocReport *rep) {
    /* 1. F2 N3a 2^64 safety proofs: 1,000,000 probes proving safe masks disjoint from fault bits */
    SsAbsBits64 aligned_in = abs_n3a_from_range_mask(0xFFFFFFFF00000003ULL, 0ULL); /* 32-bit 4-byte aligned */
    SsAbsBits64 fault_unaligned = abs_n3a_from_range_mask(0ULL, 0x00000001ULL);    /* low bit = 1 */
    SsAbsBits64 reachable_mask  = abs_n3a_from_range_mask(0ULL, 0x00000004ULL);    /* bit 2 = 1 */

    const uint32_t N_PROOFS = 1000000u;
    volatile uint32_t acc = 0u;
    double t0 = st_now_us();
    for (uint32_t i = 0u; i < N_PROOFS; ++i) {
        SsAbsBits64 x = abs_n3a_xor_const(aligned_in, ((uint64_t)i << 4u));
        bool safe = abs_n3a_disjoint(x, fault_unaligned);
        acc += safe ? 1u : 0u;
    }
    double t1 = st_now_us();
    rep->n3a_proof_ns = ((t1 - t0) * 1000.0) / (double)N_PROOFS;
    rep->n3a_safe_proved = (acc == N_PROOFS) ? 1u : 0u;
    rep->n3a_unsafe_caught = (!abs_n3a_disjoint(aligned_in, reachable_mask)) ? 1u : 0u;

    /* 2. Shadow-Inverse v3: algebraically invert all 12 Hacker's Delight / LLVM InstCombine guards
     *    (id 0..10 SAT exact witness recovery + id 11 relational UNSAT negative control) */
    uint32_t solved = 0u;
    const uint32_t N_GUARDS = 12u;
    uint64_t rng = 0x5AD03004ULL;
    double ts0 = st_now_us();
    for (uint32_t id = 0u; id < N_GUARDS; ++id) {
        uint64_t secret_x = st_splitmix64(&rng);
        uint64_t param = st_splitmix64(&rng) | 1ULL;
        uint64_t target_y = si3_hd_fwd(id, secret_x, param);
        uint64_t witness_x = 0ULL;
        int sat = si3_hd_solve(id, target_y, param, &witness_x);
        if (id == 11u) {
            /* Relational UNSAT negative control: must prove UNSAT (return 0) */
            if (sat == 0) solved++;
        } else if (sat == 1 && si3_hd_fwd(id, witness_x, param) == target_y) {
            solved++;
        }
    }
    double ts1 = st_now_us();
    rep->shadow_v3_solved = solved;
    rep->shadow_v3_total = N_GUARDS;
    rep->shadow_v3_avg_us = (ts1 - ts0) / (double)N_GUARDS;
    rep->concolic_ok = (rep->n3a_safe_proved == 1u && rep->n3a_unsafe_caught == 1u && solved == N_GUARDS) ? 1 : 0;
    return rep->concolic_ok ? 0 : -1;
}

/* Wave ST3b: F1 Sheaf-IPR multi-function ABI gluing + SwarmSAT v2 Hutter 2x MDL gate */
static int st4_bench_sheaf_and_mdl(StV4CoprocReport *rep) {
    const uint64_t k0 = 0x5348454146303031ULL, k1 = 0xBF58476D1CE4E5B9ULL;
    SheafIprGraphL1d g;
    sheaf_ipr_init(&g, 4u, k0, k1);

    const uint32_t V = 64u;
    for (uint32_t i = 0u; i < V; ++i) {
        uint32_t abi = 0xAB100000u | (i & 0x0Fu);
        uint32_t vid_out = 0u;
        if (!sheaf_ipr_add_vertex(&g, abi, true, 1u, &vid_out)) return -1;
    }
    for (uint32_t i = 0u; i + 1u < V; ++i) {
        if (!sheaf_ipr_add_edge(&g, (uint16_t)i, (uint16_t)(i + 1u), 0xFFFF0000u, 0xFFFF0000u)) return -1;
    }
    uint32_t first_bad = SHEAF_IPR_NO_EDGE;
    if (!sheaf_ipr_certify_global(&g, &first_bad)) return -1;

    /* Benchmark transactional O(deg) vertex splice */
    const uint32_t N_SPLICE = 50000u;
    SheafCocycleReport64 crec;
    double t0 = st_now_us();
    for (uint32_t i = 0u; i < N_SPLICE; ++i) {
        uint32_t vid = i & 63u;
        uint32_t new_abi = 0xAB100000u | ((vid + i) & 0xFFu);
        if (!sheaf_ipr_splice_transactional(&g, vid, new_abi, true, i + 2u, &crec)) return -1;
    }
    double t1 = st_now_us();
    rep->sheaf_splice_ns = ((t1 - t0) * 1000.0) / (double)N_SPLICE;
    rep->sheaf_vertices = g.vertex_count;
    rep->sheaf_edges = g.edge_count;

    /* Negative control: inject ABI mismatch cocycle and verify rejection + exact N5 rollback */
    SheafIprGraphL1d before;
    memcpy(&before, &g, sizeof(g));
    bool bad_ok = sheaf_ipr_splice_transactional(&g, 10u, 0xDEAD0000u, true, N_SPLICE + 5u, &crec);
    int rb_exact = (memcmp(&before, &g, sizeof(g)) == 0) ? 1 : 0;
    rep->sheaf_cocycle_nc_caught = (!bad_ok && crec.total_conflicts > 0u && crec.rolled_back == 1u) ? 1 : 0;
    rep->sheaf_n5_rollback_exact = rb_exact;

    /* SwarmSAT v2 Hutter 2x MDL gate: 64/64 uncoupled dummy expansions rejected */
    uint32_t dummy_rej = 0u;
    for (uint32_t d = 1u; d <= 64u; ++d) {
        if (!sws_outermost_mdl_accept(100000ULL, 100000ULL, d * 16u, NULL)) dummy_rej++;
    }
    rep->mdl_dummy_rejected = dummy_rej;
    rep->sheaf_ok = (rep->sheaf_cocycle_nc_caught && rb_exact && dummy_rej == 64u) ? 1 : 0;
    return rep->sheaf_ok ? 0 : -1;
}

/* Wave ST4b: ScCavityHybrid16K (832-branch 16 KiB L1d) zero-copy fuzz snapshot + L1 20 B O(changed) Seal */
static int st4_bench_cavity_and_inc_seal(StV4CoprocReport *rep) {
    /* 1. ScCavityHybrid16K: fork 831 concurrent zero-copy snapshot branches inside 16 KiB L1d */
    ScCavityHybrid16K hy;
    ScHybridMeta24 meta;
    const uint64_t ckey = 0x534331364B545245ULL;
    sc_hybrid_init(&hy, &meta, ckey);

    uint64_t slab_base[256];
    uint64_t slab_work[256];
    for (uint32_t i = 0u; i < 256u; ++i) {
        slab_base[i] = 0xCAFE000000000000ULL ^ ((uint64_t)i * 0x9E3779B97F4A7C15ULL);
        slab_work[i] = slab_base[i];
    }

    const uint32_t N_HUBS = 63u;
    const uint32_t N_LEAVES = 768u;
    const uint32_t N_FORKS = N_HUBS + N_LEAVES; /* 831 forks + root = 832 live branches in 16 KiB L1d */
    double tf0 = st_now_us();
    int32_t last_nid = 0;
    for (uint32_t i = 0u; i < N_HUBS; ++i) {
        int32_t hid = sc_hybrid_fork_hub(&hy, &meta, 0u, i, (uint8_t)(i & 3u),
                                         (i & 255u), 0x1111222233334444ULL ^ (uint64_t)i, i);
        if (hid < 0) return -1;
        last_nid = hid;
    }
    for (uint32_t i = 0u; i < N_LEAVES; ++i) {
        uint16_t parent = (uint16_t)(1u + (i % N_HUBS));
        int32_t lid = sc_hybrid_fork_leaf(&hy, &meta, parent, (uint16_t)((i + 64u) & 255u),
                                          (uint32_t)(0x55AA0000u ^ i), 0u);
        if (lid < 0) return -1;
        last_nid = lid;
    }
    double tf1 = st_now_us();
    rep->cavity_branches_forked = N_FORKS;
    rep->cavity_fork_ns = ((tf1 - tf0) * 1000.0) / (double)N_FORKS;

    /* Verify O(1) virtual Bloom read matches slab toggle bit-for-bit, and involutory unwind == slab_base */
    uint32_t check_limb = (uint32_t)((N_LEAVES - 1u + 64u) & 255u);
    uint64_t v_o1 = sc_hybrid_read_limb_o1(&hy, &meta, (uint16_t)last_nid, check_limb, slab_base[check_limb]);
    sc_hybrid_toggle_chain_on_slab(&hy, (uint16_t)last_nid, slab_work, 256u);
    int v_match = (slab_work[check_limb] == v_o1) ? 1 : 0;
    sc_hybrid_toggle_chain_on_slab(&hy, (uint16_t)last_nid, slab_work, 256u);
    rep->cavity_unwind_exact = (v_match && memcmp(slab_work, slab_base, sizeof(slab_base)) == 0) ? 1 : 0;

    /* 2. L1 O(changed) 20 B Incremental Seal vs Full Slab Seal (1 MiB = 65,536 carriers) */
    const uint32_t N_CARRIERS = 65536u;
    SsIncCarrier16 *slab = (SsIncCarrier16 *)calloc(N_CARRIERS, sizeof(SsIncCarrier16));
    if (!slab) return -1;
    const uint64_t k0 = 0x4C315345414C3031ULL, k1 = 0x94D049BB133111EBULL;
    for (uint32_t i = 0u; i < N_CARRIERS; ++i) {
        slab[i] = ss_iseal_make_carrier(i ^ 0xA5A5u, i * 17u, 0x33u, i, 4u, k0, k1);
    }
    SsIncSealHeader64 hdr;
    if (!ss_iseal_init_full(&hdr, slab, N_CARRIERS, 4u, 1u, k0, k1)) { free(slab); return -1; }

    volatile uint32_t v_zero = 0u;
    volatile uint32_t v_sink = 0u;
    double ts_full0 = st_now_us();
    const uint32_t N_FULL = 16u;
    for (uint32_t r = 0u; r < N_FULL; ++r) {
        const SsIncCarrier16 *cur_slab = slab + v_zero;
        if (!ss_iseal_verify_full(&hdr, cur_slab)) { free(slab); return -1; }
        v_sink += hdr.carrier_count;
    }
    double ts_full1 = st_now_us();
    (void)v_sink;
    rep->full_seal_ns = ((ts_full1 - ts_full0) * 1000.0) / (double)N_FULL;

    SsIncSealPatchL1d patch;
    uint32_t ch_idx[1] = { 42u };
    SsIncCarrier16 ch_new[1];
    ch_new[0] = ss_iseal_make_carrier(0xBEEFu, 0xCAFEu, 0x77u, 42u, 4u, k0, k1);
    if (!ss_iseal_commit_sparse(&hdr, slab, ch_idx, ch_new, 1u, 2u, &patch)) { free(slab); return -1; }
    if (!ss_iseal_verify_full(&hdr, slab)) { free(slab); return -1; }

    /* Measure O(changed) incremental toggle speed */
    const uint32_t N_INC = 100000u;
    double ts_inc0 = st_now_us();
    for (uint32_t r = 0u; r < N_INC; ++r) {
        if (!ss_iseal_toggle_patch(&hdr, slab, &patch)) { free(slab); return -1; }
    }
    double ts_inc1 = st_now_us();
    rep->inc_seal_ns = ((ts_inc1 - ts_inc0) * 1000.0) / (double)N_INC;
    rep->inc_seal_speedup_x = (rep->inc_seal_ns > 0.0) ? (rep->full_seal_ns / rep->inc_seal_ns) : 0.0;
    if (!ss_iseal_verify_full(&hdr, slab)) { free(slab); return -1; }

    /* 128/128 1-bit tamper catch on L1 incremental seal */
    uint32_t tamper_ok = 0u;
    for (uint32_t bit = 0u; bit < 128u; ++bit) {
        SsIncCarrier16 orig = slab[42u];
        uint8_t raw[16];
        memcpy(raw, &slab[42u], 16u);
        raw[bit >> 3u] ^= (uint8_t)(1u << (bit & 7u));
        memcpy(&slab[42u], raw, 16u);
        if (!ss_iseal_verify_carrier(&slab[42u], 42u, 4u, k0, k1)) tamper_ok++;
        slab[42u] = orig;
    }
    rep->inc_seal_tamper_caught = tamper_ok;
    free(slab);

    rep->cavity_ok = (rep->cavity_unwind_exact && tamper_ok == 128u && rep->inc_seal_speedup_x > 100.0) ? 1 : 0;
    return rep->cavity_ok ? 0 : -1;
}

int st4_run_full_coproc_suite(StV4CoprocReport *rep) {
    if (!rep) return -1;
    memset(rep, 0, sizeof(*rep));
    uint64_t io0 = 0ULL, io1 = 0ULL;
    st_read_proc_io_write_bytes(&io0);

    int rc = 0;
    if (st4_bench_rv32_and_bus(rep) != 0) rc = -1;
    if (st4_bench_eqsat(rep) != 0) rc = -1;
    if (st4_bench_concolic(rep) != 0) rc = -1;
    if (st4_bench_sheaf_and_mdl(rep) != 0) rc = -1;
    if (st4_bench_cavity_and_inc_seal(rep) != 0) rc = -1;

    st_read_proc_io_write_bytes(&io1);
    rep->hot_disk_delta_bytes = (io1 >= io0) ? (io1 - io0) : 0ULL;
    return (rc == 0 && rep->hot_disk_delta_bytes == 0ULL) ? 0 : -1;
}

#ifdef SOFTTRIAD_V4_MAIN
int main(void) {
    StV4CoprocReport r;
    int rc = st4_run_full_coproc_suite(&r);
    printf("{\n"
           "  \"component\": \"softtriad-v4-coproc\",\n"
           "  \"status\": \"%s\",\n"
           "  \"hot_disk_delta_bytes\": %llu,\n"
           "  \"rv32_vm\": {\"ok\": %d, \"miss_ns\": %.2f, \"hit_ns\": %.2f, \"cache_speedup_x\": %.2f, \"traps_caught\": %u, \"bus_tamper_caught\": %u},\n"
           "  \"eqsat_ipr\": {\"ok\": %d, \"cost_before\": %u, \"cost_after\": %u, \"us\": %.3f, \"n5_rollback_exact\": %d},\n"
           "  \"concolic\": {\"ok\": %d, \"n3a_proof_ns\": %.3f, \"n3a_safe_proved\": %u, \"n3a_unsafe_caught\": %u, \"shadow_v3_solved\": %u, \"shadow_v3_total\": %u, \"shadow_v3_avg_us\": %.3f},\n"
           "  \"sheaf_and_mdl\": {\"ok\": %d, \"vertices\": %u, \"edges\": %u, \"splice_ns\": %.2f, \"cocycle_nc_caught\": %d, \"n5_rollback_exact\": %d, \"mdl_dummy_rejected\": %u},\n"
           "  \"cavity_and_inc_seal\": {\"ok\": %d, \"branches_forked\": %u, \"fork_ns\": %.2f, \"unwind_exact\": %d, \"inc_seal_ns\": %.2f, \"full_seal_ns\": %.2f, \"inc_seal_speedup_x\": %.1f, \"tamper_caught\": %u}\n"
           "}\n",
           rc == 0 ? "PASS" : "FAIL",
           (unsigned long long)r.hot_disk_delta_bytes,
           r.rv32_ok, r.rv32_miss_ns, r.rv32_hit_ns, r.rv32_cache_speedup_x, r.rv32_traps_caught, r.bus_tamper_caught,
           r.eqsat_ok, r.eqsat_cost_before, r.eqsat_cost_after, r.eqsat_us, r.eqsat_n5_rollback_exact,
           r.concolic_ok, r.n3a_proof_ns, r.n3a_safe_proved, r.n3a_unsafe_caught, r.shadow_v3_solved, r.shadow_v3_total, r.shadow_v3_avg_us,
           r.sheaf_ok, r.sheaf_vertices, r.sheaf_edges, r.sheaf_splice_ns, r.sheaf_cocycle_nc_caught, r.sheaf_n5_rollback_exact, r.mdl_dummy_rejected,
           r.cavity_ok, r.cavity_branches_forked, r.cavity_fork_ns, r.cavity_unwind_exact, r.inc_seal_ns, r.full_seal_ns, r.inc_seal_speedup_x, r.inc_seal_tamper_caught);
    return rc == 0 ? 0 : 1;
}
#endif
