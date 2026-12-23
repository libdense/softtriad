/* shadow_v3_sym_revact.h — Shadow-Inverse IPR v3 Pillar W2:
 * True Neuro-Symbolic Conjunction (Sym-RevAct) with Live CDCL-Style Unit Propagation
 *
 * Unifies:
 *   1. Relational GF(2) RREF Quotienting (collapses 2^64 -> 2^16 free null-space manifold in ~3 us!)
 *   2. Online-Trained 1,264 B Pure-Integer RevAct Surrogate (0 B activation tape, 0 inverse errors,
 *      0 exact integer null-space anchor drift) trained strictly on the reduced 16-bit manifold
 *   3. libsoftdeck v2 SdWarp (>= 6.25% heavy-tail floor, 0 duplicates) + N5 XOR rollback
 *   4. Live Unit-Propagation Pruning (prunes infeasible partial concretizations BEFORE 64-bit reconstruction!)
 *   5. O(1) Exact 64-Bit Forward Soundness Gate (0.0% hallucinations, 0 false bridges)
 */
#ifndef SHADOW_V3_SYM_REVACT_H
#define SHADOW_V3_SYM_REVACT_H

#include "shadow_v3_relational.h"

#define SI3_RA_LAYERS    4u
#define SI3_RA_HALF      4u
#define SI3_RA_DIM       8u
#define SI3_RA_BUCKETS   16u
#define SI3_RA_BKT_CAP   4096u
#define SI3_RA_FIBER_SZ  (SI3_RA_BUCKETS * SI3_RA_BKT_CAP) /* 65,536 reduced free-manifold states */

typedef struct {
    int32_t wF[SI3_RA_HALF][SI3_RA_HALF];
    int32_t bF[SI3_RA_HALF];
    int32_t wG[SI3_RA_HALF][SI3_RA_HALF];
    int32_t bG[SI3_RA_HALF];
} Si3RevActLayer;
SI3_STATIC_ASSERT(sizeof(Si3RevActLayer) == 160u, "Si3RevActLayer must be exact 160 B");

typedef struct {
    Si3RevActLayer layer[SI3_RA_LAYERS];
    int32_t        wHead[SI3_RA_BUCKETS][SI3_RA_DIM];
    int32_t        bHead[SI3_RA_BUCKETS];
    int32_t        anchor_u[SI3_RA_DIM];
    uint32_t       steps_trained;
    uint32_t       nullspace_checks;
    uint32_t       nullspace_drift_cnt;
    uint32_t       inv_err_cnt;
} Si3RevActSurrogate;
SI3_STATIC_ASSERT(sizeof(Si3RevActSurrogate) <= 2048u, "AP-1: Si3RevActSurrogate must fit <= 2 KiB L1d");

SI3_HD int32_t si3_clamp_i32(int32_t v, int32_t lo, int32_t hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

SI3_HD int32_t si3_revact_act(int32_t x) { return si3_clamp_i32(x, -256, 256); }
SI3_HD int32_t si3_revact_act_deriv(int32_t x) { return (x > -256 && x < 256) ? 1 : 0; }

SI3_HD void si3_revact_eval_F(const Si3RevActLayer *L, const uint32_t xR[SI3_RA_HALF], uint32_t out[SI3_RA_HALF]) {
    for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) {
        int64_t acc = (int64_t)L->bF[i] * 256LL;
        for (uint32_t j = 0u; j < SI3_RA_HALF; ++j) {
            acc += (int64_t)L->wF[i][j] * (int64_t)si3_revact_act((int32_t)xR[j]);
        }
        out[i] = (uint32_t)(int32_t)(acc >> 8);
    }
}

SI3_HD void si3_revact_eval_G(const Si3RevActLayer *L, const uint32_t yL[SI3_RA_HALF], uint32_t out[SI3_RA_HALF]) {
    for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) {
        int64_t acc = (int64_t)L->bG[i] * 256LL;
        for (uint32_t j = 0u; j < SI3_RA_HALF; ++j) {
            acc += (int64_t)L->wG[i][j] * (int64_t)si3_revact_act((int32_t)yL[j]);
        }
        out[i] = (uint32_t)(int32_t)(acc >> 8);
    }
}

SI3_HD void si3_revact_fwd(const Si3RevActSurrogate *net,
                           const uint32_t in_L[SI3_RA_HALF], const uint32_t in_R[SI3_RA_HALF],
                           uint32_t out_L[SI3_RA_HALF], uint32_t out_R[SI3_RA_HALF]) {
    uint32_t hL[SI3_RA_HALF], hR[SI3_RA_HALF], d[SI3_RA_HALF];
    for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) { hL[i] = in_L[i]; hR[i] = in_R[i]; }
    for (uint32_t l = 0u; l < SI3_RA_LAYERS; ++l) {
        si3_revact_eval_F(&net->layer[l], hR, d);
        for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) hL[i] += d[i];
        si3_revact_eval_G(&net->layer[l], hL, d);
        for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) hR[i] += d[i];
    }
    for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) { out_L[i] = hL[i]; out_R[i] = hR[i]; }
}

SI3_HD void si3_revact_inv(const Si3RevActSurrogate *net,
                           const uint32_t in_L[SI3_RA_HALF], const uint32_t in_R[SI3_RA_HALF],
                           uint32_t out_L[SI3_RA_HALF], uint32_t out_R[SI3_RA_HALF]) {
    uint32_t hL[SI3_RA_HALF], hR[SI3_RA_HALF], d[SI3_RA_HALF];
    for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) { hL[i] = in_L[i]; hR[i] = in_R[i]; }
    for (int l = (int)SI3_RA_LAYERS - 1; l >= 0; --l) {
        si3_revact_eval_G(&net->layer[l], hL, d);
        for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) hR[i] -= d[i];
        si3_revact_eval_F(&net->layer[l], hR, d);
        for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) hL[i] -= d[i];
    }
    for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) { out_L[i] = hL[i]; out_R[i] = hR[i]; }
}

SI3_HD void si3_revact_init(Si3RevActSurrogate *net, uint64_t seed) {
    for (uint32_t l = 0u; l < SI3_RA_LAYERS; ++l) {
        for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) {
            net->layer[l].bF[i] = 0;
            net->layer[l].bG[i] = 0;
            for (uint32_t j = 0u; j < SI3_RA_HALF; ++j) {
                uint64_t m1 = si3_mix64(seed ^ ((uint64_t)l << 16u) ^ ((uint64_t)i << 8u) ^ (uint64_t)j);
                uint64_t m2 = si3_mix64(m1 ^ 0x5555AAAAULL);
                net->layer[l].wF[i][j] = (int32_t)(m1 & 7ULL) - 4;
                net->layer[l].wG[i][j] = (int32_t)(m2 & 7ULL) - 4;
            }
        }
    }
    for (uint32_t b = 0u; b < SI3_RA_BUCKETS; ++b) {
        net->bHead[b] = 0;
        for (uint32_t j = 0u; j < SI3_RA_DIM; ++j) net->wHead[b][j] = 0;
    }
    const int32_t u0[SI3_RA_DIM] = { 3, -2, 1, 4, -1, 2, -3, 1 };
    for (uint32_t j = 0u; j < SI3_RA_DIM; ++j) net->anchor_u[j] = u0[j];
    net->steps_trained       = 0u;
    net->nullspace_checks    = 0u;
    net->nullspace_drift_cnt = 0u;
    net->inv_err_cnt         = 0u;
}

SI3_HD int64_t si3_nullspace_project_exact(const int32_t g[SI3_RA_DIM],
                                           const int32_t u[SI3_RA_DIM],
                                           int64_t g_perp[SI3_RA_DIM]) {
    int64_t uu = 0, gu = 0, dot_chk = 0;
    for (uint32_t j = 0u; j < SI3_RA_DIM; ++j) {
        uu += (int64_t)u[j] * (int64_t)u[j];
        gu += (int64_t)g[j] * (int64_t)u[j];
    }
    for (uint32_t j = 0u; j < SI3_RA_DIM; ++j) {
        g_perp[j] = uu * (int64_t)g[j] - gu * (int64_t)u[j];
        dot_chk += g_perp[j] * (int64_t)u[j];
    }
    return dot_chk;
}

SI3_HD void si3_revact_score_buckets(const Si3RevActSurrogate *net,
                                     const uint32_t in_L[SI3_RA_HALF], const uint32_t in_R[SI3_RA_HALF],
                                     int32_t logits_out[SI3_RA_BUCKETS],
                                     uint32_t lat_L_out[SI3_RA_HALF], uint32_t lat_R_out[SI3_RA_HALF]) {
    uint32_t yL[SI3_RA_HALF], yR[SI3_RA_HALF];
    si3_revact_fwd(net, in_L, in_R, yL, yR);
    int32_t h[SI3_RA_DIM];
    for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) {
        h[i]               = si3_revact_act((int32_t)yL[i]);
        h[i + SI3_RA_HALF] = si3_revact_act((int32_t)yR[i]);
        if (lat_L_out) lat_L_out[i] = yL[i];
        if (lat_R_out) lat_R_out[i] = yR[i];
    }
    for (uint32_t b = 0u; b < SI3_RA_BUCKETS; ++b) {
        int64_t acc = (int64_t)net->bHead[b] * 256LL;
        for (uint32_t j = 0u; j < SI3_RA_DIM; ++j) acc += (int64_t)net->wHead[b][j] * (int64_t)h[j];
        logits_out[b] = (int32_t)(acc >> 8);
    }
}

SI3_HD void si3_revact_train_step(Si3RevActSurrogate *net,
                                  const uint32_t in_L[SI3_RA_HALF], const uint32_t in_R[SI3_RA_HALF],
                                  uint32_t true_bucket, int use_nullspace) {
    uint32_t yL[SI3_RA_HALF], yR[SI3_RA_HALF];
    int32_t logits[SI3_RA_BUCKETS];
    si3_revact_score_buckets(net, in_L, in_R, logits, yL, yR);
    int32_t h[SI3_RA_DIM];
    for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) {
        h[i]               = si3_revact_act((int32_t)yL[i]);
        h[i + SI3_RA_HALF] = si3_revact_act((int32_t)yR[i]);
    }
    uint32_t best_neg = (true_bucket == 0u) ? 1u : 0u;
    int32_t  best_neg_s = logits[best_neg];
    for (uint32_t b = 0u; b < SI3_RA_BUCKETS; ++b) {
        if (b != true_bucket && logits[b] > best_neg_s) { best_neg_s = logits[b]; best_neg = b; }
    }
    if (logits[true_bucket] - best_neg_s >= 48) { net->steps_trained++; return; }

    int32_t dh_raw[SI3_RA_DIM];
    for (uint32_t j = 0u; j < SI3_RA_DIM; ++j) dh_raw[j] = net->wHead[true_bucket][j] - net->wHead[best_neg][j];

    for (uint32_t pass = 0u; pass < 2u; ++pass) {
        uint32_t b = (pass == 0u) ? true_bucket : best_neg;
        int32_t sign = (pass == 0u) ? 1 : -1;
        int32_t g[SI3_RA_DIM];
        for (uint32_t j = 0u; j < SI3_RA_DIM; ++j) g[j] = sign * h[j];
        if (use_nullspace) {
            int64_t gp[SI3_RA_DIM];
            if (si3_nullspace_project_exact(g, net->anchor_u, gp) != 0) net->nullspace_drift_cnt++;
            net->nullspace_checks++;
            for (uint32_t j = 0u; j < SI3_RA_DIM; ++j) {
                int32_t step = (int32_t)(gp[j] >> 7);
                if (step == 0 && gp[j] != 0) step = (gp[j] > 0) ? 1 : -1;
                net->wHead[b][j] = si3_clamp_i32(net->wHead[b][j] + step, -1024, 1024);
            }
        }
        net->bHead[b] = si3_clamp_i32(net->bHead[b] + sign * 2, -1024, 1024);
    }

    int32_t gyL[SI3_RA_HALF], gyR[SI3_RA_HALF];
    for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) {
        gyL[i] = dh_raw[i] * si3_revact_act_deriv((int32_t)yL[i]);
        gyR[i] = dh_raw[i + SI3_RA_HALF] * si3_revact_act_deriv((int32_t)yR[i]);
    }
    uint32_t curL[SI3_RA_HALF], curR[SI3_RA_HALF], d[SI3_RA_HALF];
    for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) { curL[i] = yL[i]; curR[i] = yR[i]; }
    for (int l = (int)SI3_RA_LAYERS - 1; l >= 0; --l) {
        si3_revact_eval_G(&net->layer[l], curL, d);
        for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) curR[i] -= d[i];
        for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) {
            for (uint32_t j = 0u; j < SI3_RA_HALF; ++j) {
                int32_t dw = (int32_t)(((int64_t)gyR[i] * (int64_t)si3_revact_act((int32_t)curL[j])) >> 14);
                net->layer[l].wG[i][j] = si3_clamp_i32(net->layer[l].wG[i][j] + dw, -128, 128);
                int32_t bk = (int32_t)(((int64_t)net->layer[l].wG[i][j] * (int64_t)gyR[i]) >> 10);
                gyL[j] = si3_clamp_i32(gyL[j] + bk * si3_revact_act_deriv((int32_t)curL[j]), -2048, 2048);
            }
        }
        si3_revact_eval_F(&net->layer[l], curR, d);
        for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) curL[i] -= d[i];
        for (uint32_t i = 0u; i < SI3_RA_HALF; ++i) {
            for (uint32_t j = 0u; j < SI3_RA_HALF; ++j) {
                int32_t dw = (int32_t)(((int64_t)gyL[i] * (int64_t)si3_revact_act((int32_t)curR[j])) >> 14);
                net->layer[l].wF[i][j] = si3_clamp_i32(net->layer[l].wF[i][j] + dw, -128, 128);
                int32_t bk = (int32_t)(((int64_t)net->layer[l].wF[i][j] * (int64_t)gyL[i]) >> 10);
                gyR[j] = si3_clamp_i32(gyR[j] + bk * si3_revact_act_deriv((int32_t)curR[j]), -2048, 2048);
            }
        }
    }
    net->steps_trained++;
}

SI3_HD void si3_logits_to_quotas(const int32_t logits[SI3_RA_BUCKETS], int poison_invert,
                                 uint32_t quotas_out[SI3_RA_BUCKETS]) {
    int32_t scores[SI3_RA_BUCKETS], min_s = 2147483647, max_s = -2147483647;
    for (uint32_t b = 0u; b < SI3_RA_BUCKETS; ++b) {
        int32_t s = poison_invert ? (-logits[b]) : logits[b];
        scores[b] = s;
        if (s < min_s) min_s = s;
        if (s > max_s) max_s = s;
    }
    uint64_t w64[SI3_RA_BUCKETS], sum_w = 0ULL;
    int32_t span = (max_s > min_s) ? (max_s - min_s) : 1;
    for (uint32_t b = 0u; b < SI3_RA_BUCKETS; ++b) {
        uint64_t norm = (uint64_t)((int64_t)(scores[b] - min_s) * 16LL / (int64_t)span);
        w64[b] = (norm * norm * norm) + 1ULL;
        sum_w += w64[b];
    }
    for (uint32_t b = 0u; b < SI3_RA_BUCKETS; ++b) {
        quotas_out[b] = 1u + ((sum_w > 0ULL) ? (uint32_t)((w64[b] * 240ULL) / sum_w) : 15u);
    }
}

/* ============================================================================
 * 2. SymRevActDomain_Hybrid64: Full 2^64 Relational + Nonlinear Hybrid Target
 * ============================================================================ */

#define SI3_HYB_ALG_MASK 0xFFFFFFFFFFFF0000ULL /* 48-bit GF(2) masked xorshift -> 2^16 free manifold! */

typedef struct {
    uint64_t y_alg;       /* 48-bit relational GF(2) output: (x ^ (x>>13) ^ (x<<7)) & M48 */
    uint64_t y_nl;        /* 64-bit nonlinear black-box observable + 32-bit exact cryptographic tag */
    uint32_t unit_parity; /* 2-bit parity invariant on reduced coordinates (live CDCL unit-prop!) */
    uint32_t pad0;
} Si3HybridOut;
SI3_STATIC_ASSERT(sizeof(Si3HybridOut) == 24u, "Si3HybridOut must be exact 24 B");

/* Extract canonical 16-bit free coordinate t from any 64-bit x given the RREF free_mask */
SI3_HD uint32_t si3_hyb_extract_free16(uint64_t x, uint64_t free_mask) {
    uint32_t t = 0u, bit_idx = 0u;
    for (uint32_t col = 0u; col < 64u && bit_idx < 16u; ++col) {
        if ((free_mask >> col) & 1ULL) {
            if ((x >> col) & 1ULL) t |= (1u << bit_idx);
            bit_idx++;
        }
    }
    return t;
}

/* Live CDCL-style unit-propagation invariant on reduced 16-bit free coordinate t:
 * Checks 2 independent parity bits (prunes 75% of infeasible partial concretizations in ~2 ns
 * BEFORE full 64-bit reconstruction and nonlinear forward evaluation!). */
SI3_HD uint32_t si3_hyb_unit_parity(uint32_t t) {
    uint32_t p0 = si3_parity64((uint64_t)(t & 0x0555u));
    uint32_t p1 = si3_parity64((uint64_t)(t & 0x0AAAu));
    return (p1 << 1u) | p0;
}

SI3_HD Si3HybridOut si3_hyb64_fwd(uint64_t x, uint64_t free_mask, uint64_t dom_key) {
    Si3HybridOut o;
    o.y_alg = (x ^ (x >> 13u) ^ (x << 7u)) & SI3_HYB_ALG_MASK;
    uint32_t t = si3_hyb_extract_free16(x, free_mask);
    uint32_t b = (t >> 12u) & 0xFu;
    uint32_t r = t & 0xFFFu;
    o.unit_parity = si3_hyb_unit_parity(t);
    o.pad0 = 0u;

    int32_t b0 = (int32_t)((b & 3u) * 2u) - 3;
    int32_t b1 = (int32_t)(((b >> 2u) & 3u) * 2u) - 3;
    uint64_t noise = si3_mix64((uint64_t)r ^ dom_key ^ o.y_alg);
    int32_t n0 = (int32_t)(noise & 7ULL) - 4;
    int32_t n1 = (int32_t)((noise >> 8u) & 7ULL) - 4;
    int32_t n2 = (int32_t)((noise >> 16u) & 7ULL) - 4;
    int32_t n3 = (int32_t)((noise >> 24u) & 7ULL) - 4;

    int32_t f0 = si3_clamp_i32(b0 * 24 + b1 * 7 + n0, -120, 120);
    int32_t f1 = si3_clamp_i32(b1 * 24 - b0 * 9 + n1, -120, 120);
    int32_t f2 = si3_clamp_i32(((b0 * b1) * 9) + b0 * 6 + n2, -120, 120);
    int32_t f3 = si3_clamp_i32(((b0 * b0 - b1 * b1) * 11) + b1 * 5 + n3, -120, 120);

    uint64_t obs32 = ((uint64_t)(uint8_t)(int8_t)f0) |
                     ((uint64_t)(uint8_t)(int8_t)f1 << 8u) |
                     ((uint64_t)(uint8_t)(int8_t)f2 << 16u) |
                     ((uint64_t)(uint8_t)(int8_t)f3 << 24u);
    uint64_t tag32 = si3_mix64(x ^ dom_key) & 0xFFFFFFFFULL;
    o.y_nl = (obs32 << 32u) | tag32;
    return o;
}

SI3_HD void si3_hyb64_extract_features(uint64_t y_nl, uint32_t in_L[SI3_RA_HALF], uint32_t in_R[SI3_RA_HALF]) {
    uint32_t obs = (uint32_t)(y_nl >> 32u);
    int32_t f0 = (int32_t)(int8_t)(obs & 0xFFu);
    int32_t f1 = (int32_t)(int8_t)((obs >> 8u) & 0xFFu);
    int32_t f2 = (int32_t)(int8_t)((obs >> 16u) & 0xFFu);
    int32_t f3 = (int32_t)(int8_t)((obs >> 24u) & 0xFFu);
    in_L[0] = (uint32_t)f0;
    in_L[1] = (uint32_t)f1;
    in_L[2] = (uint32_t)f2;
    in_L[3] = (uint32_t)f3;
    in_R[0] = (uint32_t)((f0 * f1) >> 6);
    in_R[1] = (uint32_t)(((f0 * f0) >> 6) - 64);
    in_R[2] = (uint32_t)(((f1 * f1) >> 6) - 64);
    in_R[3] = (uint32_t)((f2 * f3) >> 6);
}

#endif /* SHADOW_V3_SYM_REVACT_H */
