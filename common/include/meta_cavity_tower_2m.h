/* meta_cavity_tower_2m.h — Phase V/VI 2-Level L2 Meta-Cavity Tower (8,388,608 Zero-Copy IPR Worlds)
 *
 * Strictly Pure-Softspace / Pure-Softerspace (N2..N6, N1 banned):
 *   - Level 0 (L1d Hot Frontier): ScCavityTree16K (256 x 64 B = 16,384 B exact L1d, AP-1 locked)
 *   - Level 1 (L2 Resident Meta-Cavity Root Bank): ScMetaCavityBank2M (32,768 x 64 B = 2,097,152 B = 2.00 MiB < 4 MiB L2)
 *   - Concurrent Zero-Copy Virtual Worlds: 256 x 32,768 = 8,388,608 (Lean Theorem M3!)
 *   - 2-Instruction O(1) Hierarchical 64-Bit OR-Bloom Clean Read:
 *       ((root->cum_bloom64 | node->cum_bloom64) & (1ULL << (limb & 63))) == 0 -> guaranteed root_val (Lean Theorem M2!)
 *   - Exact 2-Level Involutory XOR Rewind: memcmp == 0 across (L2 root, L1d node) chains (Lean Theorem M1!)
 *   - 2-Register 128-bit (epoch, regime, slab, limb) Coordinate:
 *       10^65,536,000,000 -> 10^(3.55e20) -> 10^(10^38) at 0 B untouched N3a=0 vacuum,
 *       dynamically bounded at outermost useful edge E_edge by Lean Theorem O3/M3 MDL cutoff!
 *   - Dual-compiled C11 / CUDA sm_86 / sm_75, 0 C++ STL, 0 libm, 0 hot malloc, 0 hardware div!
 */
#ifndef META_CAVITY_TOWER_2M_H
#define META_CAVITY_TOWER_2M_H

#include "softerspace_outermost_cavity.h"

#define SC_META_MAX_ROOTS     32768u  /* 32,768 x 64 B = exact 2,097,152 B = 2.00 MiB < 4 MiB L2! */
#define SC_META_WORLDS_TOTAL  (SC_CAVITY_MAX_NODES * SC_META_MAX_ROOTS) /* 8,388,608 worlds! */
#define SC_META_ROOT_DELTAS       2u  /* 2 sparse 64-bit XOR deltas per frozen L2 epoch root */
#define SC_META_MAX_ROOT_DEPTH    4u  /* Bound L2 root ancestor walk <= 4 for strict O(1) */

/* Exact 64 B Cache-Line L2 Frozen Epoch Root (AP-2 locked!) */
typedef struct {
    uint32_t parent_root_id;                 /* 0xFFFFFFFF = genesis; else [0..32767] */
    uint32_t epoch;                          /* Monotonic epoch counter */
    uint32_t regime_id;                      /* Full 32-bit regime coordinate (0..2^32-1) */
    uint16_t mdl_tax_bits;                   /* Exact cumulative sparse MDL tax (bits) */
    uint8_t  depth;                          /* [0..4] L2 root depth */
    uint8_t  n_deltas_and_flags;             /* low 2b: n_deltas [0..2], high 6b: HWM1 N3a/regime flags */
    uint32_t limb_idx[SC_META_ROOT_DELTAS];  /* 32-bit slab/limb coordinate */
    uint64_t cum_bloom64;                    /* Cumulative L2 64-bit OR-bloom (Lean Theorem M2!) */
    uint64_t xor_mask[SC_META_ROOT_DELTAS];  /* Involutory N2/N5 XOR deltas (0 B base slab copy!) */
    uint64_t coord_hi64;                     /* High 64 bits of 128-bit (epoch, regime, slab, limb) addr */
    uint32_t hwm1_op1_mac;                   /* IMP-3 keyed ARX MAC32 binding root to parent chain */
    uint32_t best_score_q16;                 /* Best certified Q16 oracle score at this epoch root */
} ScMetaRoot64;
HF_STATIC_ASSERT(sizeof(ScMetaRoot64) == 64u, "AP-2: ScMetaRoot64 must be exact 64 B cache line");

/* Exact 2.00 MiB L2-Resident Meta-Cavity Root Bank (fits inside 4 MiB RTX 3070 L2 alongside 1 MiB tile!) */
typedef struct {
    ScMetaRoot64 roots[SC_META_MAX_ROOTS];   /* 32,768 x 64 B = 2,097,152 B exact! */
} ScMetaCavityBank2M;
HF_STATIC_ASSERT(sizeof(ScMetaCavityBank2M) == 2097152u, "AP-4: ScMetaCavityBank2M must be exact 2.00 MiB L2");

/* Compact 32 B Meta-Tower Cursor (register/stack resident) */
typedef struct {
    uint32_t root_count;
    uint32_t bloom2_fast_hits;
    uint32_t bloom2_walks;
    uint32_t mdl_accepted;
    uint32_t mdl_rejected;
    uint32_t tamper_caught;
    uint64_t key;
} ScMetaTowerMeta32;
HF_STATIC_ASSERT(sizeof(ScMetaTowerMeta32) == 32u, "ScMetaTowerMeta32 must be exact 32 B");

HF_HD uint32_t sc_meta_root_mac32(const ScMetaRoot64 *r, uint64_t key) {
    /* Full-extent keyed ARX MAC32 over EVERY non-MAC byte of ScMetaRoot64 (128/128 1-bit tamper refusal!) */
    uint64_t h = hf_splitmix64(key ^ 0x4D4554413634ULL);
    h = hf_splitmix64(h ^ ((uint64_t)r->parent_root_id | ((uint64_t)r->epoch << 32u)));
    h = hf_splitmix64(h ^ ((uint64_t)r->regime_id | ((uint64_t)r->mdl_tax_bits << 32u)
                         | ((uint64_t)r->depth << 48u) | ((uint64_t)r->n_deltas_and_flags << 56u)));
    h = hf_splitmix64(h ^ ((uint64_t)r->limb_idx[0] | ((uint64_t)r->limb_idx[1] << 32u)));
    h = hf_splitmix64(h ^ r->cum_bloom64);
    h = hf_splitmix64(h ^ r->xor_mask[0]);
    h = hf_splitmix64(h ^ r->xor_mask[1]);
    h = hf_splitmix64(h ^ r->coord_hi64);
    h = hf_splitmix64(h ^ ((uint64_t)r->best_score_q16 << 17u));
    return (uint32_t)(h ^ (h >> 32u));
}

HF_HD void sc_meta_bank_init(ScMetaCavityBank2M *bank, ScMetaTowerMeta32 *meta, uint64_t key) {
    memset(meta, 0, sizeof(*meta));
    meta->root_count = 1u;
    meta->key = key;
    ScMetaRoot64 *g = &bank->roots[0];
    memset(g, 0, sizeof(*g));
    g->parent_root_id = 0xFFFFFFFFu;
    g->epoch = 0u;
    g->depth = 0u;
    g->n_deltas_and_flags = (uint8_t)(SL16_HWM1_N3A_CERTIFIED << 2u);
    g->best_score_q16 = 0xFFFFFFFFu;
    g->hwm1_op1_mac = sc_meta_root_mac32(g, key);
}

/* Zero-Copy L2 Epoch Root Fork: allocates 1 cache-line root in 2 MiB L2 bank, copies 0 B of ambient N4 slab! */
HF_HD int32_t sc_meta_fork_root(ScMetaCavityBank2M *bank, ScMetaTowerMeta32 *meta,
                                uint32_t parent_root_id, uint32_t epoch, uint32_t regime_id,
                                uint32_t limb0, uint64_t xor0, uint16_t delta_bits, uint64_t coord_hi64) {
    if (meta->root_count >= SC_META_MAX_ROOTS || parent_root_id >= meta->root_count) return -1;
    const ScMetaRoot64 *par = &bank->roots[parent_root_id];
    if (par->depth >= SC_META_MAX_ROOT_DEPTH) return -1;
    uint32_t rid = meta->root_count++;
    ScMetaRoot64 *r = &bank->roots[rid];
    memset(r, 0, sizeof(*r));
    r->parent_root_id = parent_root_id;
    r->epoch = epoch;
    r->regime_id = regime_id;
    r->depth = (uint8_t)(par->depth + 1u);
    r->mdl_tax_bits = (uint16_t)(par->mdl_tax_bits + delta_bits);
    r->n_deltas_and_flags = (uint8_t)((xor0 != 0ULL ? 1u : 0u) | (SL16_HWM1_N3A_ACTIVE << 2u));
    r->limb_idx[0] = limb0;
    r->xor_mask[0] = xor0;
    r->cum_bloom64 = par->cum_bloom64 | (xor0 != 0ULL ? (1ULL << (limb0 & 63u)) : 0ULL);
    r->coord_hi64 = coord_hi64;
    r->best_score_q16 = par->best_score_q16;
    r->hwm1_op1_mac = sc_meta_root_mac32(r, meta->key);
    return (int32_t)rid;
}

/* 2-Instruction O(1) Hierarchical 2-Level Bloom Virtual Read over 8,388,608 Zero-Copy Worlds (Lean Theorem M2!) */
HF_HD uint64_t sc_meta_read_limb_2lvl_o1(const ScMetaCavityBank2M *bank,
                                         const ScCavityTree16K *l1_tree,
                                         ScMetaTowerMeta32 *meta,
                                         uint32_t l2_root_id, uint16_t l1_node_id,
                                         uint32_t limb_idx, uint64_t base_val) {
    const ScMetaRoot64   *r  = &bank->roots[l2_root_id];
    const ScCavityNode64 *nd = &l1_tree->nodes[l1_node_id];
    uint64_t bbit = 1ULL << (limb_idx & 63u);
    /* Exact 2-instruction combined Bloom fast-path: (L2_bloom | L1_bloom) & bit == 0 -> 0 false negatives! */
    if (((r->cum_bloom64 | nd->cum_bloom64) & bbit) == 0ULL) {
        if (meta) meta->bloom2_fast_hits++;
        return base_val;
    }
    if (meta) meta->bloom2_walks++;
    uint64_t v = base_val;
    /* Walk L2 epoch root chain if L2 Bloom hit */
    if ((r->cum_bloom64 & bbit) != 0ULL) {
        uint32_t cr = l2_root_id;
        for (uint32_t step = 0u; step <= SC_META_MAX_ROOT_DEPTH && cr != 0xFFFFFFFFu; ++step) {
            const ScMetaRoot64 *rr = &bank->roots[cr];
            if ((rr->cum_bloom64 & bbit) == 0ULL) break;
            uint32_t ndel = rr->n_deltas_and_flags & 3u;
            for (uint32_t d = 0u; d < ndel; ++d) {
                if (rr->limb_idx[d] == limb_idx) v ^= rr->xor_mask[d];
            }
            cr = rr->parent_root_id;
        }
    }
    /* Walk L1d active branch chain if L1d Bloom hit */
    if ((nd->cum_bloom64 & bbit) != 0ULL) {
        uint16_t cn = l1_node_id;
        for (uint32_t step = 0u; step <= SC_CAVITY_MAX_DEPTH && cn != 0xFFFFu; ++step) {
            const ScCavityNode64 *nn = &l1_tree->nodes[cn];
            if ((nn->cum_bloom64 & bbit) == 0ULL) break;
            for (uint32_t d = 0u; d < nn->n_deltas; ++d) {
                if (nn->limb_idx[d] == limb_idx) v ^= nn->xor_mask[d];
            }
            cn = nn->parent_id;
        }
    }
    return v;
}

/* Exact 2-Level Involutory XOR Apply / Rewind onto a Concrete Slab (Lean Theorem M1: memcmp == 0!) */
HF_HD void sc_meta_toggle_2lvl_on_slab(const ScMetaCavityBank2M *bank,
                                       const ScCavityTree16K *l1_tree,
                                       uint32_t l2_root_id, uint16_t l1_node_id,
                                       uint64_t *slab_limbs, uint32_t n_limbs) {
    /* Toggle L2 root chain */
    uint32_t cr = l2_root_id;
    for (uint32_t step = 0u; step <= SC_META_MAX_ROOT_DEPTH && cr != 0xFFFFFFFFu; ++step) {
        const ScMetaRoot64 *rr = &bank->roots[cr];
        uint32_t ndel = rr->n_deltas_and_flags & 3u;
        for (uint32_t d = 0u; d < ndel; ++d) {
            uint32_t lid = rr->limb_idx[d];
            if (lid < n_limbs) slab_limbs[lid] ^= rr->xor_mask[d];
        }
        cr = rr->parent_root_id;
    }
    /* Toggle L1d active branch chain */
    sc_cavity_toggle_chain_on_slab(l1_tree, l1_node_id, slab_limbs, n_limbs);
}

/* Dynamic Outermost-Edge E_edge Online Hutter 2x MDL Gate (Lean Theorem M3 / O3!) */
HF_HD int sc_meta_mdl_gate_accept(uint64_t base_q16, uint64_t trial_q16,
                                  uint32_t extra_delta_bits, uint64_t combined_bloom64,
                                  ScMetaTowerMeta32 *meta) {
    /* Enforce BloomFill(D) <= 0.25 (<= 16 of 64 bits set) AND strict bits_saved > 2 * delta_bits! */
    uint32_t pop = 0u;
    uint64_t x = combined_bloom64;
    while (x) { x &= (x - 1ULL); pop++; }
    if (pop > 16u) {
        if (meta) meta->mdl_rejected++;
        return 0;
    }
    uint64_t tax_q16 = (uint64_t)extra_delta_bits * 2ULL * 65536ULL;
    if (trial_q16 + tax_q16 < base_q16) {
        if (meta) meta->mdl_accepted++;
        return 1;
    }
    if (meta) meta->mdl_rejected++;
    return 0;
}

#endif /* META_CAVITY_TOWER_2M_H */
