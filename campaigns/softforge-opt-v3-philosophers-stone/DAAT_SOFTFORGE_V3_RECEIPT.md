# Da'at Campaign Receipt: SoftForge-Opt v3 ('Philosopher's Stone')

- **Generated (UTC):** 2026-12-22T23:34:57Z
- **Status:** Gate 1 (L0..L3) + Gate 2 Clean-Room Replay **20/20 (100%) PASSED**
- **Dual-Tier Lean 4.37.1 Formal Spine:** **79 theorems** = **30 Tier-A Pure-Kernel** (`0` extra axioms, SHA-256 `aed55670a34ff96b...`) + **49 Tier-B Zero-Template `bv_decide`** (`0 sorryAx`, SHA-256 `e7b0780ed61ab0ee...`, plus **`5/5` blind unseen stress targets** proved on fresh seed `0x9F1E2D3C`)
- **SoftspaceOracle v5:** **4/4 PASSED** (`purity=1.0`, `rlvr=1.0`, `0` violations, `0` bottlenecks)
- **5-Target Bit-Exact Parity:** `0x93fe0300ae3e460f` across `gcc-12`, `clang-18`, `clang-19`, `renegade1` (`aarch64`), `lepotato1` (`aarch64`)

## 1. Split Timing Budget & 1B-Agent L2-Resident GPU Swarm Wave

| Metric | Measured Value |
| :--- | :--- |
| Active / Reserve / Dormant Fleet | `980,000,000` (`98%`) / `20,000,000` (`2%`) / `0` (`0%`) |
| L2 Tile / H2D Upload / Hot Disk | `983,040 B` (`< 1 MiB`) / `0 B` / `0 B` |
| Live GPU->CPU HWM1 Tamper Audit | `hwm1_gpu_to_cpu_ok=True`, `128/128` 1-bit tamper catch |
| `T_hot_GPU` / `T_hot_wall` / `T_cold_bin` | `71.159 ms` / `71.169 ms` / `0.898 ms` |
| Throughput | `1.020e+10` evals/s (`1.377e+10` active agents/s) |
| Duplicates / Inverse Errors | `0` / `0` |

## 2. Pillar 1 & Pillar 5: Deep Depth 8-16 Compositional T4 MITM + 3-ISA Pareto Frontier

- **GPU Deep MITM:** `14/16` deep targets (up to effective depth `12`) + `5/5` blind unseen targets discovered from scratch in `9.088 ms` (`0 B` hot disk, `0 B` ptxas stack/spills/gmem).
- **3-ISA Pareto Divergence:** `6/8` targets selected distinct optimal sequences across `Zen3` / `Cortex-A53` / `sm_86`.
- **Geomean Speedup Across All 5 Targets:** `gcc12`=2.458x, `clang18`=1.927x, `clang19`=1.922x, `renegade1`=3.952x, `lepotato1`=3.95x (ARM64 min across all 9 kernels: `1.179x` — **zero ARM64 regressions!**).

## 3. Pillar 3: Live Loadable LLVM-19 Plugin (`libSoftForgePass.so`) & Real Codebase Mining

- **HWM1 1-Bit Tamper Refusal:** `True`.
- **Reproducers:** `6/6` rewritten, `llvm::verifyModule == PASS`, `100%` runtime bit-exact parity.
- **Real Codebase TUs Mined (`libsoftdeck`, `softtriad v2`, `softtriad v3`):** `3/3` verified with `33` live IR rewrites.

## 4. Pillar 4: Full End-to-End FIPS 203 ML-KEM-768 & FIPS 204 ML-DSA-65 CT Pipeline

- **RTX 3070 Cooperative `__shared__` ML-KEM-768 NTT+invNTT Batch:** `65,536` polynomials (`16,777,216` coeffs), `0` mismatches, `3.83e+07` pairs/s in `1.712 ms` (`0 B` stack/spills).
- **`objdump -d` CT Audit (`gcc-12` & `clang-19`):** `13/13` PQC CT symbols audited -> `0` integer divisions, `0` FMA.

| Target | ML-KEM-768 KeyGen/s | Encaps/s | Decaps/s | ML-DSA-65 Core/s | Dudect KEM Decaps `|t|` | Dudect DSA `|t|` | Leaky NC `|t|` | Peak RSS |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `gcc12` | 22,311.6 | 20,249.1 | 18,559.2 | 456,429.1 | `0.119` | `0.855` | `154.49` | `42428 KiB` |
| `clang18` | 24,627.0 | 21,232.2 | 19,676.2 | 671,937.8 | `0.187` | `1.837` | `245.76` | `42428 KiB` |
| `clang19` | 26,781.6 | 25,598.7 | 23,620.7 | 1,112,839.1 | `0.792` | `1.176` | `485.16` | `42428 KiB` |
| `renegade1` | 2,351.4 | 2,147.2 | 1,952.6 | 37,232.8 | `1.803` | `1.704` | `167.78` | `4596 KiB` |
| `lepotato1` | 2,573.6 | 2,355.7 | 2,137.5 | 40,676.0 | `0.805` | `1.027` | `226.17` | `4596 KiB` |

## 5. Push-Gate Status

- Staged locally in `softtriad/campaigns/softforge-opt-v3-philosophers-stone/` and `swarmchamber/campaigns/hyperfactored-ipr-256/handoffs/softforge_opt_v3/`.
- `hyperfactored-ipr` untouched. Zero `git push` executed; awaiting user request and Gemini 4 Neon push sign-off.
