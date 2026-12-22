# DAAT CAMPAIGN RECEIPT: SoftForge-Opt Real-World Branchless Superoptimizer

- **Timestamp (UTC):** `2026-12-22T21:16:54Z`
- **Status:** `PASS (GATE 1 + GATE 2 CERTIFIED)`
- **Hard Boundaries:** Local staging only (`0` pushes executed; `hyperfactored-ipr` untouched; awaiting Gemini 4 Neon push sign-off).

## 1. Bare-Silicon SwarmChamber Telemetry (`1B` Agents, RTX 3070 `sm_86`)
- **Total Candidates / Agents:** `10,000,000` candidates x `100` agents/cand = **`1,000,000,000` agents**
- **Active Fleet Conservation:** `980,000,000` active (`98.0%`), `20,000,000` burst reserve (`2.0%`), `0` dormant
- **Fused CUDA Graph & Warp Reduction:** `cudaGraph_t`/`cudaGraphExec_t` = `True`, `__ballot_sync`/`__popc`/`__shfl_down_sync` = `True` (`0` shared atomics)
- **Roofline & Zero-Copy Hard Zeros:** `l2_tile_bytes = 983,040 B <= 1,048,576 B`, `h2d_law_upload_bytes = 0 B`, `pcie_logits_bytes = 0 B`, `rcu_internal_ipc_bytes = 0 B`, `hot_disk_write_bytes_delta = 0 B`, `duplicate_count = 0`, `inverse_errors = 0`
- **5-Phase Conservation:** `clean (9,000,000) + repaired (800,000) + quarantined (200,000) == 10,000,000`; `phase1 (670,000,000) + phase2a (1,600,000) + phase2b (53,600,000) == 725,200,000`
- **Split Timing Budget:** `T_hot_GPU = 243.741 ms`, `T_hot_wall = 243.753 ms`, `T_cold_bin = 0.166 ms`
- **Throughput:** **`2.975B` candidate-vector evals/s** (**`4.021B` active agents/s**)
- **Highwayman HWM1 Integrity:** `hwm1_ok = True`, `hwm1_1bit_tamper_caught = 128/128`
- **PTXAS / SASS / Portability:** `0 B` CUDA stack, `0` spill stores/loads, `0 B` gmem across all 5 kernels; `0` `LDGSTS` in `sm_75` PTX; `0` FMA in `sm_86` SASS and all 4 CPU disassemblies; `0` `libm.so` links
- **SoftspaceOracle v5:** `5/5 PASS` (`purity=1.0`, `rlvr=1.0`, `v=[]`, `bn=[]`)

## 2. Formal Verification Spine (`Lean 4.37.1`, Pure Core, Zero Mathlib)
- **File:** `lean/SoftForgeBranchlessProofs.lean`
- **Build:** `lean -DwarningAsError=true` -> `0` errors, `0` warnings
- **Theorems:** `38/38` (`36` universal kernel equivalence theorems `k00..k35` + `sf_swarm_bijection_coprime` + `sf_n5_xor_wal_involution`)
- **Axiom Audit (`#print axioms`):** `0 sorryAx`, `0 native_decide`, `0 Lean.ofReduceBool`, `0 Lean.trustCompiler`, `0` custom axioms (strictly `[propext, Classical.choice, Quot.sound]` or empty).

## 3. Cross-Architecture Parity & Bare-Silicon Shootout (`36/36` Kernels)
- **4-Target Grand Parity XOR:** `0x583e802b4ed7bbc6` (`x86_64 GCC == x86_64 Clang == aarch64 renegade1 == aarch64 lepotato1`)
- **Single-TU Capsule Selfcheck (`sf_opt_selfcheck()`):** `0x50a39327decfe576` (`36 x 4,096 = 147,456` vectors bit-exact across GCC, Clang, renegade1, lepotato1)
- **SBC PeakRSS:** `renegade1 = 1424 KiB`, `lepotato1 = 1428 KiB` (strictly `< 100 MiB`)
- **Synthesized Branch / Div Totals (all 36 kernels x 4 targets):** `0` conditional branches, `0` integer divisions
- **Reference Branches Eliminated:** `41` (GCC x86_64), `98` (Clang x86_64), `60` (GCC aarch64)
- **Classifications:** `BEATS_BOTH_COMPILERS=18`, `BEATS_GCC=0`, `BEATS_CLANG=8`, `ZERO_BRANCH_CT_WIN=5`, `OPTIMAL_TIE=5`

| Kernel | Class | GCC insns/br | GCC unpred | Clang insns/br | Clang unpred | ARM64 insns/br | ARM64 unpred | Lean 4 Theorem |
| :--- | :--- | :--- | ---: | :--- | ---: | :--- | ---: | :--- |
| `abs_i32_safe` | `BEATS_CLANG` | `4->6` (br `0->0`) | **1.01x** | `4->4` (br `0->0`) | **1.08x** | `3->3` (br `0->0`) | **1.02x** | `sf_k00_abs_i32_safe_exact` |
| `clamp_u32` | `ZERO_BRANCH_CT_WIN` | `10->50` (br `0->0`) | **0.45x** | `10->48` (br `0->0`) | **0.40x** | `10->34` (br `1->0`) | **0.52x** | `sf_k01_clamp_u32_exact` |
| `clamp_i32` | `ZERO_BRANCH_CT_WIN` | `11->56` (br `0->0`) | **0.74x** | `10->61` (br `0->0`) | **0.44x** | `11->40` (br `1->0`) | **0.48x** | `sf_k02_clamp_i32_exact` |
| `signum_i32` | `BEATS_CLANG` | `6->6` (br `0->0`) | **1.00x** | `6->6` (br `0->0`) | **1.17x** | `4->4` (br `0->0`) | **1.09x** | `sf_k03_signum_i32_exact` |
| `avg_floor_u32` | `BEATS_CLANG` | `5->6` (br `0->0`) | **0.63x** | `5->6` (br `0->0`) | **1.29x** | `4->4` (br `0->0`) | **1.02x** | `sf_k04_avg_floor_u32_exact` |
| `avg_ceil_u32` | `BEATS_BOTH_COMPILERS` | `5->6` (br `0->0`) | **1.07x** | `5->6` (br `0->0`) | **1.26x** | `5->4` (br `0->0`) | **1.08x** | `sf_k05_avg_ceil_u32_exact` |
| `sat_add_u32` | `BEATS_BOTH_COMPILERS` | `9->11` (br `0->0`) | **1.50x** | `8->10` (br `0->0`) | **1.14x** | `7->7` (br `0->0`) | **0.98x** | `sf_k06_sat_add_u32_exact` |
| `sat_sub_u32` | `BEATS_CLANG` | `6->13` (br `0->0`) | **1.00x** | `4->12` (br `0->0`) | **1.13x** | `3->9` (br `0->0`) | **0.67x** | `sf_k07_sat_sub_u32_exact` |
| `sat_add_i32` | `BEATS_BOTH_COMPILERS` | `11->17` (br `1->0`) | **1.40x** | `7->16` (br `0->0`) | **1.13x** | `11->12` (br `1->0`) | **1.02x** | `sf_k08_sat_add_i32_exact` |
| `sat_sub_i32` | `BEATS_BOTH_COMPILERS` | `11->18` (br `1->0`) | **1.07x** | `8->18` (br `0->0`) | **1.11x** | `10->12` (br `1->0`) | **1.04x** | `sf_k09_sat_sub_i32_exact` |
| `is_pow2_u32` | `BEATS_CLANG` | `8->12` (br `1->0`) | **1.00x** | `5->5` (br `0->0`) | **1.29x** | `7->10` (br `1->0`) | **0.78x** | `sf_k10_is_pow2_u32_exact` |
| `next_pow2_u32` | `BEATS_BOTH_COMPILERS` | `13->19` (br `3->0`) | **6.14x** | `11->18` (br `2->0`) | **5.03x** | `14->8` (br `3->0`) | **2.92x** | `sf_k11_next_pow2_u32_exact` |
| `turn_off_rightmost_1` | `BEATS_BOTH_COMPILERS` | `21->4` (br `4->0`) | **2.28x** | `102->4` (br `33->0`) | **2.47x** | `141->3` (br `15->0`) | **4.34x** | `sf_k12_turn_off_rightmost_1_exact` |
| `isolate_rightmost_1` | `BEATS_BOTH_COMPILERS` | `18->4` (br `4->0`) | **1.53x** | `100->4` (br `31->0`) | **2.05x** | `140->3` (br `15->0`) | **4.24x** | `sf_k13_isolate_rightmost_1_exact` |
| `swar_has_zero_byte` | `BEATS_BOTH_COMPILERS` | `15->8` (br `3->0`) | **1.13x** | `13->8` (br `0->0`) | **1.28x** | `23->9` (br `4->0`) | **1.63x** | `sf_k14_swar_has_zero_byte_exact` |
| `swar_ascii_tolower_4x` | `BEATS_BOTH_COMPILERS` | `30->12` (br `0->0`) | **1.10x** | `31->12` (br `0->0`) | **1.52x** | `22->11` (br `0->0`) | **2.18x** | `sf_k15_swar_ascii_tolower_4x_exact` |
| `branchless_hex_char_to_nibble` | `BEATS_BOTH_COMPILERS` | `18->23` (br `2->0`) | **1.16x** | `16->24` (br `2->0`) | **1.01x** | `15->21` (br `2->0`) | **1.04x** | `sf_k16_hex_char_to_nibble_exact` |
| `branchless_utf8_lead_len` | `BEATS_BOTH_COMPILERS` | `19->25` (br `3->0`) | **1.46x** | `20->24` (br `3->0`) | **1.30x** | `17->23` (br `3->0`) | **1.03x** | `sf_k17_utf8_lead_len_exact` |
| `branchless_base64_val_to_ascii` | `BEATS_BOTH_COMPILERS` | `22->23` (br `3->0`) | **1.52x** | `19->17` (br `3->0`) | **1.50x** | `18->23` (br `3->0`) | **1.05x** | `sf_k18_base64_val_to_ascii_exact` |
| `swar_parse_4digits_ascii` | `BEATS_BOTH_COMPILERS` | `17->12` (br `0->0`) | **1.07x** | `15->12` (br `0->0`) | **1.04x** | `12->10` (br `0->0`) | **0.96x** | `sf_k19_swar_parse_4digits_exact` |
| `mod3_u32_branchless` | `BEATS_CLANG` | `9->12` (br `0->0`) | **0.67x** | `9->11` (br `0->0`) | **1.07x** | `7->9` (br `0->0`) | **0.95x** | `sf_k20_mod3_u32_exact` |
| `mod5_u32_branchless` | `OPTIMAL_TIE` | `9->11` (br `0->0`) | **1.01x** | `9->11` (br `0->0`) | **0.96x** | `7->9` (br `0->0`) | **0.95x** | `sf_k21_mod5_u32_exact` |
| `div10_u32_exact` | `OPTIMAL_TIE` | `5->5` (br `0->0`) | **1.00x** | `5->5` (br `0->0`) | **1.02x** | `5->5` (br `0->0`) | **1.01x** | `sf_k22_div10_u32_exact` |
| `median3_u32_branchless` | `ZERO_BRANCH_CT_WIN` | `11->52` (br `0->0`) | **0.70x** | `10->49` (br `0->0`) | **0.45x** | `8->34` (br `0->0`) | **0.39x** | `sf_k23_median3_u32_exact` |
| `ct_select_u32` | `BEATS_CLANG` | `4->11` (br `0->0`) | **0.94x** | `4->4` (br `0->0`) | **1.19x** | `3->8` (br `0->0`) | **0.80x** | `sf_k24_ct_select_u32_exact` |
| `ct_eq_u32` | `BEATS_CLANG` | `4->7` (br `0->0`) | **0.67x** | `4->4` (br `0->0`) | **1.17x** | `3->6` (br `0->0`) | **0.85x** | `sf_k25_ct_eq_u32_exact` |
| `ct_lt_u32` | `BEATS_BOTH_COMPILERS` | `4->8` (br `0->0`) | **1.10x** | `4->8` (br `0->0`) | **1.17x** | `3->7` (br `0->0`) | **0.84x** | `sf_k26_ct_lt_u32_exact` |
| `zigzag_encode_i32` | `BEATS_BOTH_COMPILERS` | `5->4` (br `0->0`) | **1.50x** | `4->4` (br `0->0`) | **1.23x** | `3->3` (br `0->0`) | **0.99x** | `sf_k27_zigzag_encode_i32_exact` |
| `base64_encode_3to4_branchless` | `ZERO_BRANCH_CT_WIN` | `23->40` (br `0->0`) | **0.92x** | `23->32` (br `0->0`) | **0.93x** | `15->37` (br `0->0`) | **0.73x** | `sf_k28_base64_encode_3to4_exact` |
| `utf8_is_ascii_word_u32` | `BEATS_BOTH_COMPILERS` | `13->9` (br `0->0`) | **1.38x** | `4->7` (br `0->0`) | **1.22x** | `18->6` (br `0->0`) | **1.84x** | `sf_k29_utf8_is_ascii_word_exact` |
| `varint_uleb128_len_u32` | `BEATS_BOTH_COMPILERS` | `10->27` (br `2->0`) | **1.49x** | `12->14` (br `2->0`) | **1.94x** | `9->23` (br `2->0`) | **1.30x** | `sf_k30_varint_uleb128_len_exact` |
| `q16_clamp_lerp_u32` | `ZERO_BRANCH_CT_WIN` | `16->32` (br `0->0`) | **0.82x** | `14->28` (br `0->0`) | **0.80x** | `11->24` (br `0->0`) | **0.59x** | `sf_k31_q16_clamp_lerp_exact` |
| `swar_json_escape_scan_u64` | `BEATS_BOTH_COMPILERS` | `95->40` (br `14->0`) | **2.01x** | `64->29` (br `22->0`) | **2.78x** | `99->29` (br `8->0`) | **2.59x** | `sf_k32_swar_json_escape_scan_exact` |
| `hw_popcnt_u32` | `OPTIMAL_TIE` | `3->3` (br `0->0`) | **1.00x** | `3->3` (br `0->0`) | **1.25x** | `5->5` (br `0->0`) | **0.99x** | `sf_k33_hw_popcnt_u32_exact` |
| `hw_bswap_u32` | `OPTIMAL_TIE` | `5->4` (br `0->0`) | **1.00x** | `4->4` (br `0->0`) | **1.22x** | `2->2` (br `0->0`) | **1.01x** | `sf_k34_hw_bswap_u32_exact` |
| `hw_rotr_u32` | `OPTIMAL_TIE` | `3->3` (br `0->0`) | **1.00x** | `3->3` (br `0->0`) | **1.32x** | `2->2` (br `0->0`) | **1.01x** | `sf_k35_hw_rotr_u32_exact` |
