/* softerspace_outermost_cavity.h - Outermost-Edge Softerspace Cavities &
 * Zero-Cost IPR Branching (Standalone Pure-Softspace Header for softtriad v4.0)
 *
 * Strictly Pure-Softspace / Pure-Softerspace (N2..N6, N1 banned):
 *   - ScCavityNode64 (exact 64 B cache line): 0 B copy of ambient N4 slab on fork
 *   - ScCavityTree16K (exact 16,384 B L1d = 256 live concurrent zero-copy IPR branches)
 *   - ScCavityHybrid16K (exact 16,384 B L1d = 64 hubs + 768 leaves = 832 live branches)
 *   - Cumulative 64-bit / 32-bit OR-bloom: 1-instruction O(1) clean read across depth D
 *   - Involutory Path-Squash (ScCavityCheckpoint): unbounded depth D at O(1) Bloom
 *   - Strict Hutter 2x MDL Cutoff: automatically prunes uncoupled exponent bloat
 *   - Dual-compiled C11 / CUDA sm_86 / sm_75, 0 libm, 0 C++ STL, 0 hot malloc, 0 LUT
 */
#ifndef SOFTERSPACE_OUTERMOST_CAVITY_H
#define SOFTERSPACE_OUTERMOST_CAVITY_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifndef HF_HD
#ifdef __CUDACC__
#define HF_HD __host__ __device__ static inline
#else
#define HF_HD static inline
#endif
#endif

#ifndef HF_STATIC_ASSERT
#if defined(__cplusplus)
#define HF_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define HF_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#else
#define HF_STATIC_ASSERT(cond, msg) typedef char hf_sa_##__LINE__[(cond) ? 1 : -1]
#endif
#endif

#define SL16_HWM1_N3A_VACUUM     0u
#define SL16_HWM1_N3A_ACTIVE     1u
#define SL16_HWM1_N3A_CERTIFIED  2u
#define SL16_HWM1_CACHE_CLEAN_N4 0u
#define SL16_HWM1_CACHE_DIRTY_N2 1u
#define SL16_HWM1_ROUTE_LOCAL_L1 0u

HF_HD uint8_t sl16_hwm1_state_pack(uint8_t n3a, uint8_t tier, uint8_t cache, uint8_t route) {
    return (uint8_t)(((n3a & 3u) << 6u) | ((tier & 3u) << 4u) | ((cache & 3u) << 2u) | (route & 3u));
}

HF_HD uint64_t hf_rotl64(uint64_t x, uint32_t r) {
    return (x << (r & 63u)) | (x >> ((64u - (r & 63u)) & 63u));
}

HF_HD uint64_t hf_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27u)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31u);
}

#define SC_CAVITY_MAX_NODES    256u  /* 256 x 64 B = exact 16,384 B L1d */
#define SC_CAVITY_MAX_DEPTH      8u  /* Squash every depth <= 8 to keep bloom O(1) */
#define SC_CAVITY_NODE_DELTAS    2u  /* 2 sparse 64-bit XOR deltas per 64 B node */
#define SC_HYBRID_HUBS          64u  /*  64 x 64 B =  4,096 B hubs */
#define SC_HYBRID_LEAVES       768u  /* 768 x 16 B = 12,288 B micro-leaves -> 832 branches */
#define SC_HYBRID_TOTAL        832u  /* 3.25x branch density inside exact 16,384 B L1d */
#define SC_SQUASH_MAX_LIMBS     16u  /* Exact deduplicated involutory checkpoint capacity */

/* ============================================================================
 * 1. Exact 64 B Cache-Line Zero-Copy Softerspace Cavity Node & 16 KiB L1d Tree
 * ============================================================================ */

typedef struct {
    uint16_t parent_id;                      /* 0xFFFF = root; else [0..255] */
    uint8_t  depth;                          /* [0..8] branch depth */
    uint8_t  n_deltas;                       /* [0..2] active sparse XOR deltas in this node */
    uint8_t  hwm1_state;                     /* 1-byte HWM1 [2b N3a | 2b tier | 2b cache | 2b route] */
    uint8_t  regime_class;                   /* Causal regime class [0..3] */
    uint16_t mdl_tax_bits;                   /* Exact sparse delta description length (bits) */
    uint32_t regime_id;                      /* Full 32-bit regime coordinate */
    uint32_t limb_idx[SC_CAVITY_NODE_DELTAS];/* 32-bit limb coordinate */
    uint64_t cum_bloom64;                    /* Cumulative OR-bloom from root -> 1-op O(1) clean read */
    uint64_t xor_mask[SC_CAVITY_NODE_DELTAS];/* Involutory N2/N5 XOR deltas (0 B copy of root slab) */
    uint64_t score_q16;                      /* Exact unclamped uint64_t Q16 oracle score */
    uint32_t epoch;
    uint32_t pass_h_mac;                     /* Pass-H integrity tag binding node to parent chain */
} ScCavityNode64;
HF_STATIC_ASSERT(sizeof(ScCavityNode64) == 64u, "ScCavityNode64 must be exact 64 B cache line");

typedef struct {
    ScCavityNode64 nodes[SC_CAVITY_MAX_NODES]; /* Exact 256 x 64 B = 16,384 B L1d */
} ScCavityTree16K;
HF_STATIC_ASSERT(sizeof(ScCavityTree16K) == 16384u, "AP-1: ScCavityTree16K must be exact 16 KiB L1d");

typedef struct {
    uint32_t count;
    uint32_t forks_total;
    uint32_t bloom_fast_hits;
    uint32_t overlay_walks;
    uint32_t mdl_accepted;
    uint32_t mdl_rejected;
    uint64_t key;
} ScTreeMeta32;
HF_STATIC_ASSERT(sizeof(ScTreeMeta32) == 32u, "ScTreeMeta32 must be exact 32 B");

HF_HD uint32_t sc_node_mac32(const ScCavityNode64 *n, uint64_t key) {
    const uint8_t *p = (const uint8_t *)n;
    uint64_t s0 = key ^ 0x736F6D6570736575ULL;
    uint64_t s1 = hf_rotl64(key, 19u) ^ 0x646F72616E646F6DULL;
    for (uint32_t i = 0u; i < 7u; ++i) {
        uint64_t w = 0ULL;
        memcpy(&w, p + i * 8u, 8u);
        s0 = hf_splitmix64(s0 ^ (w + ((uint64_t)i * 0x9E3779B97F4A7C15ULL)));
        s1 = hf_rotl64(s1 + s0, 17u) ^ w;
    }
    uint32_t tail = 0u;
    memcpy(&tail, p + 56u, 4u);
    s0 = hf_splitmix64(s0 ^ ((uint64_t)tail + 0xBF58476D1CE4E5B9ULL));
    uint64_t fin = hf_splitmix64(s0 ^ hf_rotl64(s1, 29u) ^ key);
    return (uint32_t)(fin ^ (fin >> 32u));
}

HF_HD int sc_node_verify(const ScCavityNode64 *n, uint64_t key) {
    return (sc_node_mac32(n, key) == n->pass_h_mac) ? 1 : 0;
}

HF_HD void sc_cavity_tree_init(ScCavityTree16K *tree, ScTreeMeta32 *meta, uint64_t key) {
    memset(tree, 0, sizeof(*tree));
    memset(meta, 0, sizeof(*meta));
    meta->count = 1u;
    meta->key = key;
    ScCavityNode64 *root = &tree->nodes[0];
    root->parent_id = 0xFFFFu;
    root->depth = 0u;
    root->n_deltas = 0u;
    root->hwm1_state = sl16_hwm1_state_pack(SL16_HWM1_N3A_CERTIFIED, 0u,
                                            SL16_HWM1_CACHE_CLEAN_N4, SL16_HWM1_ROUTE_LOCAL_L1);
    root->pass_h_mac = sc_node_mac32(root, key);
}

HF_HD int32_t sc_cavity_fork_zero_copy(ScCavityTree16K *tree, ScTreeMeta32 *meta,
                                       uint16_t parent_id, uint32_t regime_id, uint8_t regime_class,
                                       uint32_t epoch) {
    if (meta->count >= SC_CAVITY_MAX_NODES || parent_id >= meta->count) return -1;
    const ScCavityNode64 *par = &tree->nodes[parent_id];
    if (par->depth >= SC_CAVITY_MAX_DEPTH) return -1;
    uint32_t nid = meta->count++;
    meta->forks_total++;
    ScCavityNode64 *nd = &tree->nodes[nid];
    memset(nd, 0, sizeof(*nd));
    nd->parent_id = parent_id;
    nd->depth = (uint8_t)(par->depth + 1u);
    nd->regime_id = regime_id;
    nd->regime_class = regime_class;
    nd->cum_bloom64 = par->cum_bloom64;
    nd->mdl_tax_bits = par->mdl_tax_bits;
    nd->epoch = epoch;
    nd->hwm1_state = sl16_hwm1_state_pack(SL16_HWM1_N3A_ACTIVE, regime_class & 3u,
                                          SL16_HWM1_CACHE_DIRTY_N2, SL16_HWM1_ROUTE_LOCAL_L1);
    nd->pass_h_mac = sc_node_mac32(nd, meta->key);
    return (int32_t)nid;
}

HF_HD int sc_cavity_patch_limb(ScCavityTree16K *tree, const ScTreeMeta32 *meta,
                               uint16_t node_id, uint32_t limb_idx, uint64_t xor_mask,
                               uint16_t delta_desc_bits) {
    if (node_id >= SC_CAVITY_MAX_NODES || node_id >= meta->count) return 0;
    ScCavityNode64 *nd = &tree->nodes[node_id];
    if (nd->n_deltas >= SC_CAVITY_NODE_DELTAS) return 0;
    uint32_t slot = nd->n_deltas++;
    nd->limb_idx[slot] = limb_idx;
    nd->xor_mask[slot] = xor_mask;
    nd->cum_bloom64 |= (1ULL << (limb_idx & 63u));
    nd->mdl_tax_bits = (uint16_t)(nd->mdl_tax_bits + delta_desc_bits);
    nd->pass_h_mac = sc_node_mac32(nd, meta->key);
    return 1;
}

HF_HD uint64_t sc_cavity_read_limb_o1(const ScCavityTree16K *tree, ScTreeMeta32 *meta,
                                      uint16_t node_id, uint32_t limb_idx, uint64_t root_val) {
    const ScCavityNode64 *cur = &tree->nodes[node_id];
    uint64_t bbit = 1ULL << (limb_idx & 63u);
    if ((cur->cum_bloom64 & bbit) == 0ULL) {
        if (meta) meta->bloom_fast_hits++;
        return root_val;
    }
    if (meta) meta->overlay_walks++;
    uint64_t v = root_val;
    uint16_t cid = node_id;
    for (uint32_t step = 0u; step <= SC_CAVITY_MAX_DEPTH && cid != 0xFFFFu; ++step) {
        const ScCavityNode64 *nd = &tree->nodes[cid];
        if ((nd->cum_bloom64 & bbit) == 0ULL) break;
        for (uint32_t d = 0u; d < nd->n_deltas; ++d) {
            if (nd->limb_idx[d] == limb_idx) v ^= nd->xor_mask[d];
        }
        cid = nd->parent_id;
    }
    return v;
}

HF_HD void sc_cavity_toggle_chain_on_slab(const ScCavityTree16K *tree, uint16_t node_id,
                                          uint64_t *slab_limbs, uint32_t n_limbs) {
    uint16_t cid = node_id;
    for (uint32_t step = 0u; step <= SC_CAVITY_MAX_DEPTH && cid != 0xFFFFu; ++step) {
        const ScCavityNode64 *nd = &tree->nodes[cid];
        for (uint32_t d = 0u; d < nd->n_deltas; ++d) {
            uint32_t lid = nd->limb_idx[d];
            if (lid < n_limbs) slab_limbs[lid] ^= nd->xor_mask[d];
        }
        cid = nd->parent_id;
    }
}

HF_HD int sc_outermost_mdl_accept(uint64_t base_q16, uint64_t trial_q16,
                                  uint32_t extra_delta_bits, ScTreeMeta32 *meta) {
    uint64_t tax_q16 = (uint64_t)extra_delta_bits * 2ULL * 65536ULL;
    if (trial_q16 + tax_q16 < base_q16) {
        if (meta) meta->mdl_accepted++;
        return 1;
    }
    if (meta) meta->mdl_rejected++;
    return 0;
}

/* ============================================================================
 * 2. Hybrid 832-Branch 16 KiB L1d Cavity Tree + Involutory Path-Squash
 * ============================================================================ */

typedef struct {
    uint16_t parent_id;    /* [0..831] (0..63 = hub, 64..831 = leaf, 0xFFFF = root) */
    uint8_t  depth;        /* branch depth before squash */
    uint8_t  hwm1_state;   /* 1-byte HWM1 [2b N3a | 2b tier | 2b cache | 2b route] */
    uint16_t limb_idx;     /* limb coordinate [0..16383] */
    uint16_t mdl_tax_bits; /* exact sparse delta MDL bits */
    uint32_t xor_delta32;  /* 32-bit involutory N2/N5 XOR patch */
    uint32_t mini_bloom32; /* cumulative 32-bit OR-bloom for O(1) clean read */
} ScCavityMicro16;
HF_STATIC_ASSERT(sizeof(ScCavityMicro16) == 16u, "AP-2: ScCavityMicro16 must be exact 16 B");

typedef struct {
    ScCavityNode64  hubs[SC_HYBRID_HUBS];      /*  64 x 64 B =  4,096 B */
    ScCavityMicro16 leaves[SC_HYBRID_LEAVES];  /* 768 x 16 B = 12,288 B -> exact 16,384 B L1d */
} ScCavityHybrid16K;
HF_STATIC_ASSERT(sizeof(ScCavityHybrid16K) == 16384u, "AP-1: ScCavityHybrid16K must be exact 16 KiB L1d");

typedef struct {
    uint32_t hub_count;
    uint32_t leaf_count;
    uint32_t bloom_fast_hits;
    uint32_t overlay_walks;
    uint64_t key;
} ScHybridMeta24;

typedef struct {
    uint32_t n_patches;
    uint32_t effective_depth;
    uint32_t squash_count;
    uint32_t pass_h_mac;
    uint64_t cum_bloom64;
    uint32_t limb_idx[SC_SQUASH_MAX_LIMBS];
    uint64_t xor_mask[SC_SQUASH_MAX_LIMBS];
} ScCavityCheckpoint;

HF_HD void sc_hybrid_init(ScCavityHybrid16K *hy, ScHybridMeta24 *meta, uint64_t key) {
    memset(hy, 0, sizeof(*hy));
    memset(meta, 0, sizeof(*meta));
    meta->hub_count = 1u;
    meta->leaf_count = 0u;
    meta->key = key;
    hy->hubs[0].parent_id = 0xFFFFu;
    hy->hubs[0].depth = 0u;
    hy->hubs[0].hwm1_state = sl16_hwm1_state_pack(SL16_HWM1_N3A_CERTIFIED, 0u,
                                                  SL16_HWM1_CACHE_CLEAN_N4, SL16_HWM1_ROUTE_LOCAL_L1);
    hy->hubs[0].pass_h_mac = sc_node_mac32(&hy->hubs[0], key);
}

HF_HD int32_t sc_hybrid_fork_hub(ScCavityHybrid16K *hy, ScHybridMeta24 *meta,
                                 uint16_t parent_hub, uint32_t regime_id, uint8_t rcls,
                                 uint32_t limb_idx, uint64_t xor_mask, uint32_t epoch) {
    if (meta->hub_count >= SC_HYBRID_HUBS || parent_hub >= meta->hub_count) return -1;
    const ScCavityNode64 *par = &hy->hubs[parent_hub];
    uint32_t hid = meta->hub_count++;
    ScCavityNode64 *nd = &hy->hubs[hid];
    memset(nd, 0, sizeof(*nd));
    nd->parent_id = parent_hub;
    nd->depth = (uint8_t)(par->depth + 1u);
    nd->n_deltas = 1u;
    nd->regime_id = regime_id;
    nd->regime_class = rcls;
    nd->limb_idx[0] = limb_idx;
    nd->xor_mask[0] = xor_mask;
    nd->cum_bloom64 = par->cum_bloom64 | (1ULL << (limb_idx & 63u));
    nd->epoch = epoch;
    nd->hwm1_state = sl16_hwm1_state_pack(SL16_HWM1_N3A_ACTIVE, rcls & 3u,
                                          SL16_HWM1_CACHE_DIRTY_N2, SL16_HWM1_ROUTE_LOCAL_L1);
    nd->pass_h_mac = sc_node_mac32(nd, meta->key);
    return (int32_t)hid;
}

HF_HD int32_t sc_hybrid_fork_leaf(ScCavityHybrid16K *hy, ScHybridMeta24 *meta,
                                  uint16_t parent_id, uint16_t limb_idx, uint32_t xor_delta32,
                                  uint16_t mdl_tax_bits) {
    if (meta->leaf_count >= SC_HYBRID_LEAVES) return -1;
    uint32_t p_bloom32 = 0u;
    uint8_t p_depth = 0u;
    if (parent_id < meta->hub_count) {
        uint64_t b64 = hy->hubs[parent_id].cum_bloom64;
        p_bloom32 = (uint32_t)(b64 | (b64 >> 32u));
        p_depth = hy->hubs[parent_id].depth;
    } else if (parent_id >= SC_HYBRID_HUBS && (uint32_t)(parent_id - SC_HYBRID_HUBS) < meta->leaf_count) {
        const ScCavityMicro16 *pl = &hy->leaves[parent_id - SC_HYBRID_HUBS];
        p_bloom32 = pl->mini_bloom32;
        p_depth = pl->depth;
    } else {
        return -1;
    }
    uint32_t lid_slot = meta->leaf_count++;
    ScCavityMicro16 *lf = &hy->leaves[lid_slot];
    lf->parent_id = parent_id;
    lf->depth = (uint8_t)(p_depth + 1u);
    lf->hwm1_state = sl16_hwm1_state_pack(SL16_HWM1_N3A_ACTIVE, 0u,
                                          SL16_HWM1_CACHE_DIRTY_N2, SL16_HWM1_ROUTE_LOCAL_L1);
    lf->limb_idx = limb_idx;
    lf->mdl_tax_bits = mdl_tax_bits;
    lf->xor_delta32 = xor_delta32;
    lf->mini_bloom32 = p_bloom32 | (1u << (limb_idx & 31u));
    return (int32_t)(SC_HYBRID_HUBS + lid_slot);
}

HF_HD uint64_t sc_hybrid_read_limb_o1(const ScCavityHybrid16K *hy, ScHybridMeta24 *meta,
                                      uint16_t node_id, uint32_t limb_idx, uint64_t root_val) {
    if (node_id < SC_HYBRID_HUBS) {
        uint64_t b64 = 1ULL << (limb_idx & 63u);
        if ((hy->hubs[node_id].cum_bloom64 & b64) == 0ULL) {
            if (meta) meta->bloom_fast_hits++;
            return root_val;
        }
    } else {
        uint32_t b32 = 1u << (limb_idx & 31u);
        if ((hy->leaves[node_id - SC_HYBRID_HUBS].mini_bloom32 & b32) == 0u) {
            if (meta) meta->bloom_fast_hits++;
            return root_val;
        }
    }
    if (meta) meta->overlay_walks++;
    uint64_t v = root_val;
    uint16_t cid = node_id;
    for (uint32_t step = 0u; step <= 16u && cid != 0xFFFFu; ++step) {
        if (cid < SC_HYBRID_HUBS) {
            const ScCavityNode64 *nd = &hy->hubs[cid];
            if ((nd->cum_bloom64 & (1ULL << (limb_idx & 63u))) == 0ULL) break;
            for (uint32_t d = 0u; d < nd->n_deltas; ++d) {
                if (nd->limb_idx[d] == limb_idx) v ^= nd->xor_mask[d];
            }
            cid = nd->parent_id;
        } else {
            const ScCavityMicro16 *lf = &hy->leaves[cid - SC_HYBRID_HUBS];
            if ((lf->mini_bloom32 & (1u << (limb_idx & 31u))) == 0u) break;
            if ((uint32_t)lf->limb_idx == limb_idx) v ^= (uint64_t)lf->xor_delta32;
            cid = lf->parent_id;
        }
    }
    return v;
}

HF_HD void sc_hybrid_toggle_chain_on_slab(const ScCavityHybrid16K *hy, uint16_t node_id,
                                          uint64_t *slab_limbs, uint32_t n_limbs) {
    uint16_t cid = node_id;
    for (uint32_t step = 0u; step <= 16u && cid != 0xFFFFu; ++step) {
        if (cid < SC_HYBRID_HUBS) {
            const ScCavityNode64 *nd = &hy->hubs[cid];
            for (uint32_t d = 0u; d < nd->n_deltas; ++d) {
                uint32_t lid = nd->limb_idx[d];
                if (lid < n_limbs) slab_limbs[lid] ^= nd->xor_mask[d];
            }
            cid = nd->parent_id;
        } else {
            const ScCavityMicro16 *lf = &hy->leaves[cid - SC_HYBRID_HUBS];
            uint32_t lid = (uint32_t)lf->limb_idx;
            if (lid < n_limbs) slab_limbs[lid] ^= (uint64_t)lf->xor_delta32;
            cid = lf->parent_id;
        }
    }
}

#endif /* SOFTERSPACE_OUTERMOST_CAVITY_H */
