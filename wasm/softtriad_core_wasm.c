/*
 * softtriad_core_wasm.c - Wave ST5: Zero-Import Freestanding WASM32 Core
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
    /* Flip 1 bit and verify tamper catch */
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

uint32_t st_wasm_selfcheck(void) {
    uint32_t ok = 1u;
    ok &= st_wasm_n3a_prove_aligned_safe(0x12345ULL);
    ok &= st_wasm_inc_seal_roundtrip(0x1111u, 0x2222u, 0x3333u, 7u);
    ok &= st_wasm_bus_frame_roundtrip(SC_OP_RV32_EXEC, 6u, 0xCAFEBABE12345678ULL);
    return ok;
}
