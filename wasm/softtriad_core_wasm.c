/*
 * softtriad_core_wasm.c - Wave ST5 + V3: Zero-Import Freestanding WASM32 Core
 *
 * Compiles with:
 *   clang --target=wasm32 -nostdlib -O3 -ffp-contract=off -Icommon/include
 *         -Wl,--no-entry -Wl,--export-all wasm/softtriad_core_wasm.c -o bin/softtriad_core.wasm
 *
 * Zero libc, zero host imports, zero heap, zero LUT, zero FMA.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "softspace_incremental_seal.h"
#include "abstract_n3a_ipr.h"
#include "sc_hwm1_opcode_bus.h"
#include "st_golay_clones.h"
#include "hyperfactored_ipr_v3_unified.h"

uint32_t st_wasm_n3a_prove_aligned_safe(uint64_t xor_const_shifted4) {
    SsAbsBits64 aligned = abs_n3a_from_range_mask(0xFFFFFFFF00000003ULL, 0ULL);
    SsAbsBits64 unaligned_fault = abs_n3a_from_range_mask(0ULL, 0x00000001ULL);
    SsAbsBits64 x = abs_n3a_xor_const(aligned, xor_const_shifted4 << 4u);
    return abs_n3a_disjoint(x, unaligned_fault) ? 1u : 0u;
}

uint32_t st_wasm_inc_seal_roundtrip(uint32_t w0, uint32_t w1, uint32_t w2, uint32_t idx) {
    const uint64_t k0 = 0x5741534D33323031ULL;
    const uint64_t k1 = 0x9E3779B97F4A7C15ULL;
    SsIncCarrier16 c = ss_iseal_make_carrier(w0, w1, w2, idx, 4u, k0, k1);
    if (!ss_iseal_verify_carrier(&c, idx, 4u, k0, k1)) return 0u;
    c.w[1] ^= 0x00000080u;
    if (ss_iseal_verify_carrier(&c, idx, 4u, k0, k1)) return 0u;
    return 1u;
}

uint32_t st_wasm_bus_frame_roundtrip(uint32_t opcode, uint32_t arg0, uint64_t payload64) {
    const uint64_t k0 = 0x5741534D42555331ULL;
    const uint64_t k1 = 0xBF58476D1CE4E5B9ULL;
    ScHwm1BusFrame32 f;
    if (!sc_bus_frame_seal(&f, (uint8_t)opcode, 1u, 3u, 1u, arg0, payload64, 1u, k0, k1)) return 0u;
    if (!sc_bus_frame_verify(&f, k0, k1)) return 0u;
    f.payload64 ^= 1ULL;
    if (sc_bus_frame_verify(&f, k0, k1)) return 0u;
    return 1u;
}

uint32_t st_wasm_mba_deobf_check(uint64_t x, uint64_t y) {
    uint64_t add_obf = (x ^ y) + 2ULL * (x & y);
    uint64_t xor_obf = (x | y) - (x & y);
    uint64_t id_obf  = ((x ^ y) ^ y) | (x & ~x);
    return (add_obf == (x + y) && xor_obf == (x ^ y) && id_obf == x) ? 1u : 0u;
}

uint32_t st_wasm_rg_splice_roundtrip(uint64_t delta) {
    Hf3UnifiedCavityL1d cav;
    hf3_cavity_init(&cav, 0x5741534D52473031ULL, 0x9E3779B97F4A7C15ULL);
    uint64_t orig_slot = cav.prefix_xor[11];
    uint64_t orig_mac  = cav.macro_summary[1];
    if (!hf3_rg_interval_splice(&cav, 11u, delta, 1u)) return 0u;
    if (delta != 0ULL && cav.prefix_xor[11] == orig_slot) return 0u;
    if (!hf3_rg_n5_rollback(&cav, 1u)) return 0u;
    return (cav.prefix_xor[11] == orig_slot && cav.macro_summary[1] == orig_mac) ? 1u : 0u;
}

uint32_t st_wasm_swar64_fuzz_step(uint64_t p0, uint64_t p1, uint64_t p2, uint64_t p3) {
    uint64_t q0 = p0 ^ p2;
    uint64_t q1 = p1 ^ p3;
    uint64_t q2 = p2 ^ (q0 & q1);
    uint64_t q3 = p3 ^ (q1 | q2);
    uint64_t u3 = q3 ^ (q1 | q2);
    uint64_t u2 = q2 ^ (q0 & q1);
    uint64_t u1 = q1 ^ u3;
    uint64_t u0 = q0 ^ u2;
    return (u0 == p0 && u1 == p1 && u2 == p2 && u3 == p3) ? 1u : 0u;
}

uint32_t st_wasm_uop_cost_score(uint32_t base_ops, uint32_t dead_flags_elim) {
    return (dead_flags_elim <= base_ops) ? (base_ops - dead_flags_elim) : 0u;
}

uint32_t st_wasm_golay24_snap(uint32_t m12, uint32_t flip_mask) {
    uint32_t cw = stg_golay24_encode(m12 & 0xFFFu);
    uint32_t ew = 0u;
    uint32_t snapped = stg_golay24_snap(cw ^ (flip_mask & 0xFFFFFFu), &ew);
    return (snapped == cw && ew <= 3u) ? 1u : 0u;
}

uint32_t st_wasm_ribbon16_probe(uint64_t key) {
    uint32_t blk; uint64_t lo, hi; uint8_t fp;
    stg_ribbon_row(key, 0x52494235304BULL, &blk, &lo, &hi, &fp);
    return (blk < STG_RIBBON_IFACES && (lo | hi) != 0ULL) ? 1u : 0u;
}

uint32_t st_wasm_selfcheck(void) {
    uint32_t ok = 1u;
    ok &= st_wasm_n3a_prove_aligned_safe(0x12345ULL);
    ok &= st_wasm_inc_seal_roundtrip(0x1111u, 0x2222u, 0x3333u, 7u);
    ok &= st_wasm_bus_frame_roundtrip(SC_OP_RV32_EXEC, 6u, 0xCAFEBABE12345678ULL);
    ok &= st_wasm_mba_deobf_check(0x123456789ABCDEF0ULL, 0xFEDCBA9876543210ULL);
    ok &= st_wasm_rg_splice_roundtrip(0xDEADBEEFCAFEBABEULL);
    ok &= st_wasm_swar64_fuzz_step(0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL,
                                   0xCAFEBABE12345678ULL, 0xDEADBEEF87654321ULL);
    ok &= (st_wasm_uop_cost_score(10u, 7u) == 3u) ? 1u : 0u;
    ok &= st_wasm_golay24_snap(0xA5Au, (1u << 2u) | (1u << 9u) | (1u << 19u));
    ok &= st_wasm_ribbon16_probe(0xDEADBEEF12345678ULL);
    return ok;
}
