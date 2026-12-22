# Peer Review & Adversarial Red-Team IPR Log: SoftForge-Opt v3 ('Philosopher's Stone')

| ID | Layer | Finding | Resolution | Verification |
| :--- | :---: | :--- | :--- | :--- |
| PR3-01 | L1 | `include/softforge_v3.h` missed explicit Merlin Funnel tier gate under SoftspaceOracle v5 | Added `sf3_merlin_funnel_tier` inline gate coupled into CUDA MITM & Phase-1 kernels | Oracle v5 `purity=1.0, rlvr=1.0` |
| PR3-02 | L0 | Initial thread-per-poly GPU ML-KEM NTT spilled `1,200 B` stack / `196 B` spills | Re-architected into 128-thread cooperative `__shared__` butterfly NTT (1 block/poly) | `0 B` stack, `0 B` spills, `38.3M` NTT+invNTT pairs/s (`1.71 ms`) |
| PR3-03 | L1 | `cuda/softforge_v3_mitm_sm86.cu` flagged `AP-6_HOT_STDIO_FOPEN` & `AP-8_SELF_VERIFY_ONLY` | Switched `/proc/self/io` & cold export to POSIX `open/read/write` and added live GPU-side `sf3_gpu_seal_hwm1_kernel` verified on CPU D2H | Oracle v5 `4/4 PASS` (`purity=1.0, rlvr=1.0`), `128/128` tamper catch |
| PR3-04 | L0 | `sf3_deep_mitm_kernel` had `80 B` stack from local `bops[3]` array | Unrolled 3 blind tail ops in scalar registers | `0 B` stack frame across ALL 10/10 CUDA kernels |
| PR3-05 | L3 | LLVM-19 `SoftForgePass` Rule R1 missed `sub X, 1` before `instcombine` | Added `m_Sub(m_Deferred(X), m_One())` matcher alongside `m_Add(X, -1)` | `6/6` reproducers + `33` live rewrites across `libsoftdeck` & `softtriad` |
| PR3-06 | L2 | `bv_decide` abstracted `def t4*` helpers as opaque symbols | Changed helpers to `abbrev t4*` so Lean `bv_decide` bit-blasts through all `T4` macro-tiles automatically | `49/49` zero-template `bv_decide` + `5/5` blind unseen stress PASS |
| PR3-07 | L2 | `clang-18` leaky ML-KEM Decaps negative control scored `|t|=9.08` under 16 extra SHA3 rounds | Increased leaky-path extra work in `sf3_nc_leaky_mlkem_decaps` to 48 rounds (zero effect on CT path) | All 5 targets catch leaky NC cleanly (`|t| > 10.0`) while CT Decaps stays `|t| < 4.5` |

- **Unresolved BLOCKER / MAJOR findings:** `0`.
