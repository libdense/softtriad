# Da'at Campaign Receipt: SoftForge-Opt v2 ('Alchemist')

- **Generated (UTC):** 2026-12-22T22:06:05Z
- **Status:** Gate 1 (L0..L3) + Gate 2 Clean-Room Replay **100% PASSED**
- **Lean 4.37.1 Formal Spine:** **56/56 pure-kernel theorems** (`0` errors, `0` warnings, `0` sorryAx, `0` native_decide, `0` custom axioms, deterministic SHA-256 `9229d47182c888d69e519e49775239f7deb25b3697d62e8dfd2e46c3810b72cb`)
- **SoftspaceOracle v5:** **4/4 PASSED** (`purity=1.0`, `rlvr=1.0`, `0` violations, `0` bottlenecks)
- **5-Target Bit-Exact Parity:** `0x7eb35abc54de6e2b` across `gcc-12`, `clang-18`, `clang-19`, `renegade1` (`aarch64 gcc-14.2`), and `lepotato1` (`aarch64 gcc-14.2`)
- **Single-TU C11 Capsule 3-Way Parity:** `0x46ed877b002f7cf7` (`gcc -O0 == gcc -O3 == clang-19 -O3`)

## 1. Split Timing Budget & 1B-Agent L2-Resident GPU Swarm Wave

| Metric | Measured Value |
| :--- | :--- |
| Active / Reserve / Dormant Fleet | `980,000,000` (`98.0%`) / `20,000,000` (`2.0%`) / `0` (`0.0%`) |
| L2-Resident Active Tile | `983,040 B` (`<= 1.00 MiB < 4 MiB` RTX 3070 L2) |
| H2D Upload / Hot Disk Delta | `0 B` / `0 B` |
| Duplicates / Inverse Errors | `0` / `0` |
| `T_hot_GPU` / `T_hot_wall` / `T_cold_bin` | `71.846 ms` / `71.888 ms` / `0.107 ms` |
| Effective Candidate-Vector Throughput | `1.010e+10` evals/s (`1.364e+10` active agents/s) |
| Highwayman HWM1 Tamper Audit | `128/128` 1-bit tamper catch (`hwm1_ok=true`) |

## 2. Pillar 1: Zero-Hint Bidirectional MITM GPU Discovery & 5-Target Compiler Shootout

- **GPU Discovery:** `26/28` real bit-manipulation & crypto kernels autonomously discovered from scratch (`0` hints) in `13.994 ms` GPU hot time (`0 B` hot disk, `100%` 4,096-vector Breaker verified).
- **Headline Constant-Free Discoveries:**
  - `h24 clear_lowest_contig_run`: `(x - (x | (x + x))) & x` (0 constants vs Hacker's Delight 2-1's two constants)
  - `h14 ct_is_zero_u32`: `((~x) - ((~x) >> 1)) >> 31` (0 constants)
  - `h12 zigzag_decode_u32`: `(x >> 1) ^ (((x >> 1) + (x >> 1)) - x)` (0 constants)
  - `h19 keccak_chi_notfree`: `x ^ (z - (y & z))` (0 NOT ops)

| Kernel | Suite | gcc-12 | clang-18 | clang-19 | renegade1 (ARM64) | lepotato1 (ARM64) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `ct00_kyber_barrett_reduce_i16` | `SuiteCT_PQC` | 0.88x | 0.81x | 0.94x | 1.00x | 1.02x |
| `ct01_kyber_montgomery_reduce` | `SuiteCT_PQC` | 1.16x | 0.83x | 1.18x | 0.99x | 0.97x |
| `ct02_kyber_csubq_i16` | `SuiteCT_PQC` | 1.16x | 0.76x | 1.29x | 0.89x | 0.86x |
| `ct03_kyber_cbd2_4x_u32` | `SuiteCT_PQC` | 0.93x | 1.28x | 1.04x | 1.76x | 1.76x |
| `ct04_kyber_compress_d4_u16` | `SuiteCT_PQC` | 0.80x | 0.92x | 1.00x | 1.14x | 1.14x |
| `ct05_kyber_compress_d10_u16` | `SuiteCT_PQC` | 0.92x | 0.94x | 1.11x | 1.25x | 1.25x |
| `ct06_dilithium_montgomery_i64` | `SuiteCT_PQC` | 0.90x | 0.80x | 1.23x | 1.00x | 0.99x |
| `ct07_dilithium_reduce32_i32` | `SuiteCT_PQC` | 1.01x | 0.88x | 1.33x | 1.00x | 1.00x |
| `ct08_dilithium_caddq_i32` | `SuiteCT_PQC` | 1.00x | 0.58x | 1.13x | 0.97x | 0.98x |
| `ct09_dilithium_freeze_i32` | `SuiteCT_PQC` | 1.00x | 0.71x | 1.11x | 0.76x | 0.75x |
| `ct10_dilithium_infnorm_i32` | `SuiteCT_PQC` | 0.76x | 0.88x | 1.54x | 0.76x | 0.77x |
| `ct11_ct_cond_swap_u64` | `SuiteCT_Crypto` | 0.70x | 0.75x | 1.11x | 0.92x | 0.91x |
| `ct12_ct_memeq_32B` | `SuiteCT_Crypto` | 0.62x | 0.62x | 1.13x | 1.09x | 1.09x |
| `ct13_ascon_sbox_5bit_bitslice` | `SuiteCT_Crypto` | 1.10x | 0.92x | 1.02x | 1.00x | 1.00x |
| `ct14_keccak_chi_5lane_u64` | `SuiteCT_Crypto` | 1.00x | 0.96x | 1.19x | 1.00x | 1.00x |
| `ct15_aes_sbox_tower_bitslice` | `SuiteCT_Crypto` | 0.10x | 0.08x | 0.12x | 0.14x | 0.13x |
| `p1_00_turn_off_rightmost_1` | `SuiteP1_MITM` | 2.08x | 1.76x | 1.73x | 2.04x | 2.11x |
| `p1_01_isolate_rightmost_1` | `SuiteP1_MITM` | 2.06x | 1.56x | 1.82x | 2.08x | 2.16x |
| `p1_02_clear_lowest_contig_run` | `SuiteP1_MITM` | 2.37x | 2.27x | 2.97x | 4.56x | 4.79x |
| `p1_03_ct_is_zero_u32` | `SuiteP1_MITM` | 1.00x | 0.72x | 1.20x | 0.97x | 0.96x |
| `p1_04_zigzag_decode_u32` | `SuiteP1_MITM` | 0.91x | 0.82x | 1.12x | 0.99x | 0.99x |
| `p1_05_signum_i32` | `SuiteP1_MITM` | 0.78x | 0.81x | 1.12x | 1.00x | 1.03x |
| `p1_06_next_pow2_u32` | `SuiteP1_MissedOpt` | 4.97x | 4.59x | 4.62x | 3.05x | 3.12x |
| `p1_07_swar_ascii_tolower_4x` | `SuiteP1_MissedOpt` | 1.10x | 1.12x | 1.70x | 2.08x | 2.13x |
| `p1_08_hex_char_to_nibble` | `SuiteP1_MissedOpt` | 1.07x | 1.23x | 1.39x | 0.84x | 0.83x |
| `p1_09_utf8_lead_len` | `SuiteP1_MissedOpt` | 1.24x | 0.70x | 1.22x | 0.98x | 0.97x |
| `p1_10_varint_uleb128_len_u32` | `SuiteP1_MissedOpt` | 1.00x | 0.97x | 1.11x | 0.87x | 0.86x |
| `p1_11_swar_json_escape_scan_u64` | `SuiteP1_MissedOpt` | 1.42x | 1.49x | 2.35x | 2.73x | 2.73x |

## 3. Pillar 2: SoftForge-CT PQC & Crypto Constant-Time Audit (16 Kernels)

- **`objdump -d` Binary Audit (`gcc-12` & `clang-19`):** `16/16` CT symbols audited -> **`0` conditional branches, `0` integer divisions, `0` LUT loads, `0` FMA**.
- **Dudect Paired Randomized Welch $|t|$-Test (100,000 samples/kernel, `lfence+rdtsc` / `isb+cntvct_el0`):**

| Target | CT Kernels | Max CT $|t|$ (Gate `< 4.5`) | Leaky NC $|t|$ (Gate `> 10.0`) | Peak RSS |
| :--- | ---: | ---: | ---: | ---: |
| `gcc12` | 16/16 | `1.660` | `6305.99` (CAUGHT) | `940 KiB` |
| `clang18` | 16/16 | `2.279` | `1700.18` (CAUGHT) | `952 KiB` |
| `clang19` | 16/16 | `2.552` | `5337.47` (CAUGHT) | `944 KiB` |
| `renegade1` | 16/16 | `1.397` | `105.23` (CAUGHT) | `1436 KiB` |
| `lepotato1` | 16/16 | `3.105` | `95.08` (CAUGHT) | `1440 KiB` |

## 4. Pillar 3: SoftForge-PTX Native CUDA `lop3.b32` / `prmt.b32` Silicon Synthesis (12 Kernels)

- `ptxas -v`: **`0 B` gmem, `0 B` stack frame, `0` spill stores, `0` spill loads** across all 31 CUDA kernels.
- `sm_75` PTX: **`0` `LDGSTS`/`cp.async`, `0` FMA**. `sm_86` SASS: **`0` FMA**.

| Kernel | Match | Speedup | Throughput | Ref SASS (`LOP3`/`PRMT`/`SHF`/`ALU`) | Syn SASS (`LOP3`/`PRMT`/`SHF`/`ALU`) |
| :--- | :---: | ---: | ---: | :---: | :---: |
| `ptx00_sha256_ch_lop3` | PASS | 0.99x | 112.2 Gops/s | 2/0/0/5 | 1/0/0/4 |
| `ptx01_sha256_maj_lop3` | PASS | 1.06x | 112.0 Gops/s | 3/0/0/6 | 1/0/0/4 |
| `ptx02_keccak_chi_lop3` | PASS | 1.05x | 106.4 Gops/s | 2/0/0/5 | 1/0/0/4 |
| `ptx03_ascon_sbox_lop3` | PASS | 0.99x | 79.2 Gops/s | 16/0/4/25 | 15/0/4/25 |
| `ptx04_ct_sel_lop3` | PASS | 1.07x | 106.3 Gops/s | 2/0/0/5 | 1/0/0/4 |
| `ptx05_ct_lt_msb_lop3` | PASS | 1.06x | 98.5 Gops/s | 2/0/1/8 | 1/0/1/6 |
| `ptx06_ternary_add_carry_lop3` | PASS | 1.03x | 100.8 Gops/s | 5/0/0/10 | 2/0/0/6 |
| `ptx07_xor3_masked_lop3` | PASS | 1.06x | 104.9 Gops/s | 3/0/0/6 | 1/0/0/4 |
| `ptx08_swar_ascii_tolower_ptx` | PASS | 1.03x | 92.2 Gops/s | 4/0/1/11 | 4/0/1/11 |
| `ptx09_swar_json_escape_ptx` | PASS | 0.96x | 82.1 Gops/s | 1/0/1/14 | 1/0/1/15 |
| `ptx10_hwm1_arx_mix_ptx` | PASS | 1.00x | 93.4 Gops/s | 3/0/0/7 | 2/0/0/6 |
| `ptx11_bswap_merge_prmt_ptx` | PASS | 1.07x | 92.3 Gops/s | 0/3/2/10 | 0/1/0/4 |

## 5. Push-Gate Status

- Staged locally in `softtriad/campaigns/softforge-opt-v2-alchemist/` and `swarmchamber/campaigns/hyperfactored-ipr-256/handoffs/softforge_opt_v2/`.
- `hyperfactored-ipr` untouched. Zero `git push` executed; awaiting user approval and Gemini 4 Neon push sign-off.
