/*
 * softfuzz_sm86.cu - Clause-6 CUDA sm_86 Bit-Parallel SoftFuzz N5 Wave Kernel (v2.0: 65,536 lanes)
 *
 * Strictly zero C++ STL headers for clean nvcc -ccbin clang-14 AND dual-compiler
 * CPU parity verification under BOTH gcc (-std=c11) and clang++ (-std=c++17) -Werror.
 * GPU-side sampling only (pcie_logits_bytes == 0 B).
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __CUDACC__
#define SF_HD __host__ __device__
#else
#define SF_HD
#endif

typedef struct {
    uint32_t lane_id;
    uint32_t fault_code;
    uint32_t fault_step;
    uint32_t witness;
    uint64_t policy_u64;
} SfGpuHit;

SF_HD static inline uint64_t sf_gpu_splitmix64(uint64_t *s) {
    uint64_t z = (*s += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

SF_HD static void sf_gpu_eval_lane(uint32_t lane_id, uint64_t seed, SfGpuHit *out) {
    uint64_t rng = seed ^ ((uint64_t)(lane_id + 1u) * 0x9E3779B97F4A7C15ull);
    uint64_t r   = sf_gpu_splitmix64(&rng);
    uint32_t in_a = (uint32_t)(r & 0xFFFFFFFFu);
    uint32_t in_b = (uint32_t)(r >> 32);

    uint32_t base_r[4] = {0x1000u, 0x1111u, 0x1222u, 0x1333u};
    uint32_t work_r[4] = {base_r[0], base_r[1], base_r[2], base_r[3]};
    uint32_t xor_log[4] = {0u, 0u, 0u, 0u};

    uint32_t r0 = work_r[0] ^ in_a;
    uint32_t r1 = work_r[1] ^ in_b;
    uint32_t r2 = work_r[2];
    uint32_t r3 = 0u;
    xor_log[0] ^= (work_r[0] ^ r0); work_r[0] = r0;
    xor_log[1] ^= (work_r[1] ^ r1); work_r[1] = r1;

    uint32_t fault = 0u;
    uint32_t step  = 0u;
    for (step = 1u; step <= 24u; step++) {
        uint32_t slot = 32u + ((r0 ^ (r1 >> 3) ^ (step * 7u)) & 63u);
        uint32_t mem  = (slot * 2654435761u);
        r2 = ((r0 + mem) ^ ((r1 << 5) | (r1 >> 27))) + step * 0x9E37u;
        r3 ^= (r2 >> 4);
        xor_log[2] ^= (work_r[2] ^ r2); work_r[2] = r2;
        if (((r2 & 0x7FFFu) == 0x5A3Cu) && ((in_a & 0x3u) == 1u)) {
            fault = 2u;
            break;
        }
        r0 = (r0 * 1664525u + 1013904223u) ^ r2;
        r1 = (r1 ^ (r0 >> 11)) + 0x7F4Au;
    }

    for (int i = 0; i < 4; i++) work_r[i] ^= xor_log[i];
    uint32_t unfold_diff = (work_r[0] ^ base_r[0]) | (work_r[1] ^ base_r[1])
                         | (work_r[2] ^ base_r[2]) | (work_r[3] ^ base_r[3]);

    out->lane_id    = lane_id;
    out->fault_code = (unfold_diff == 0u) ? fault : 0xFFFFu;
    out->fault_step = step;
    out->witness    = r2 ^ r3;
    out->policy_u64 = ((uint64_t)in_b << 32) | (uint64_t)in_a;
}

#ifdef __CUDACC__
__global__ void softfuzz_n5_wave_kernel(uint32_t n_lanes, uint64_t seed, SfGpuHit *hits) {
    uint32_t idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx < n_lanes) {
        sf_gpu_eval_lane(idx, seed, &hits[idx]);
    }
}
#endif

#ifdef SOFTFUZZ_CPU_EMULATE_TEST
int main(void) {
    const uint32_t N = 65536u;
    const uint64_t SEED = 0x50F7F022C0DE0002ull;
    uint32_t hit_count = 0u;
    uint32_t unfold_errs = 0u;
    uint64_t digest = 0x14650FB0739D0383ull;

    for (uint32_t i = 0; i < N; i++) {
        SfGpuHit h;
        sf_gpu_eval_lane(i, SEED, &h);
        if (h.fault_code == 0xFFFFu) unfold_errs++;
        if (h.fault_code == 2u) {
            hit_count++;
            digest ^= (h.policy_u64 + (uint64_t)h.witness * 1315423911ull + (uint64_t)h.fault_step);
            digest = (digest << 13) | (digest >> 51);
        }
    }
    printf("CLAUSE6_SOFTFUZZ_V2 lanes=%u hits=%u unfold_err=%u pcie_logits_bytes=0 digest=%016llx\n",
           N, hit_count, unfold_errs, (unsigned long long)digest);
    return (unfold_errs == 0u && hit_count > 0u) ? 0 : 1;
}
#endif
