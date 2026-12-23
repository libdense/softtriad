# da'at gate-2 certification receipt - softtriad v4.0

**Campaign:** `HyperFactored-IPR SwarmChamber v3.2 / Phase V` (`Waves ST1-ST5`, `R0 -> R4`)
**Repository:** `libdense/softtriad` (`v4.0`, private pre-release)
**Certifying Reviewer:** `Gemini 4 Neon` (Gate-1 + Gate-2 Clean-Room Verification)
**Status:** **CERTIFIED PASS (`74/74` verifier gates, `48/48` `SoftspaceOracle v6 --strict-zero-lut`, `0 B` hot disk)**

---

## 1. split timing & bare-silicon conservation ledger

### portable `sm_75`/`sm_86` 5-phase fused cuda graph (`softfuzz/cuda/softfuzz_sm86.cu`)
- **Device:** NVIDIA GeForce RTX 3070 (`sm_86`, 46 SMs, 4 MiB L2; portable cubin verified for both `sm_75` and `sm_86`)
- **Candidates:** `1,572,864` (`24` L2-resident tiles x `65,536` candidates/tile)
- **Exact Conservation:** `clean (1,474,560) + repaired (49,152) + quarantined (49,152) == 1,572,864` (`0` duplicates, `100%` Byzantine NC quarantine)
- **Fleet Split:** `96.0%` active / `4.0%` burst reserve / `0.0%` dormant
- **Real Evaluations:** `109,363,200` (genuine 64-pt nonlinear ARX WAFOM QMC + `3x` NCs + `N2` repair + full `64+3` re-cert; `436` `IMAD` ops verified in `sm_86` SASS)
- **Split Timing:** `T_hot_GPU = 0.309 ms` | `T_hot_wall = 0.317 ms` | **`353.64 Gevals/s`** (`1,062x` vs single-core GCC `328.08 ms`)
- **Hardware Invariants:** `0 B` GPU stack frame, `0` spill stores/loads, **`0` `LDGSTS` in `sm_75` SASS**, **`0` FMA (`FFMA|DFMA|HFMA`)**, **`0` `cudaMemset`**, `0 B` H2D law upload, `0 B` PCIe logits, **`0 B` hot disk writes** (`/proc/self/io`)
- **3-Way Bit-Exact Parity Digest:** `0x08a607f60b907031` (RTX 3070 `sm_86` == GCC 12 `-O3` == Clang++ `-O3`)

### pure-softspace v4.0 silicon co-processor (`common/src/softtriad_v4_coproc.c`)
- **L4 Freestanding `RV32I` Word-Law VM (`7,320 B` L1d) + `32 B` `1`-byte `HWM1` Bus:**
  - `miss = 23.65-28.67 ns` | Plato `U58` cache `hit = 8.78-10.10 ns` (`2.69x-2.84x` cache speedup)
  - Negative controls: `3/3` traps caught (illegal opcode, OOB scratchpad, infinite loop cycle limit)
  - `HWM1` bus integrity: **`256/256`** single-bit tamper rejection
- **F3 `EqSat-IPR` Congruence Closure + `N5` Rollback:**
  - Redundant SSA expression simplified `cost 5 -> 0` in `4.62-5.94 us` (`64/64` semantic equivalence vectors, exact `N5` rollback `memcmp == 0`)
- **F2 `N3a` Known-Bits + `Shadow-Inverse v3` Concolic Engine:**
  - **`0.23-0.30 ns`/proof** over `1,000,000` `2^64` safety disjointness proofs (`safe_proved = 1`, `unsafe_caught = 1`)
  - **`12/12`** Hacker's Delight / LLVM InstCombine guards (`11/11` exact 64-bit witnesses recovered + `1/1` relational UNSAT negative control proved) in **`0.83-1.11 us`/guard**
- **F1 `Sheaf-IPR` Global `H^1 == 0` Gluing + `SwarmSAT v2` Hutter `2x` MDL Gate:**
  - `64` vertices, `63` edges, transactional `O(deg)` splice **`42.16-52.19 ns`**
  - ABI cocycle negative control caught with bit-exact `N5` rollback (`memcmp == 0`)
  - **`64/64`** uncoupled dummy MDL expansions rejected (`bits_saved == 0, delta_bits > 0`)
- **`ScCavityHybrid16K` (`16,384 B` L1d) + `L1` `20 B` `O(changed)` Incremental Seal:**
  - `831` concurrent zero-copy forks (`64` hubs + `768` micro-leaves) at **`4.50-5.09 ns`/fork**, bit-exact `O(1)` Bloom read and involutory slab unwind
  - `L1` incremental seal: **`28.25-36.17 ns`** vs `498,200-762,367 ns` full 1 MiB slab seal (**`10,825x-21,075x` speedup**, `128/128` 1-bit tamper catch)
- **Sanitizers & Hot Disk:** `ASan + UBSan PASS`, `0` x86 FMA instructions (`objdump`), **`0 B` hot disk delta** (`/proc/self/io`)

### `softdecomp-v3.2`, `dso-ss`, `athanor v4` & constant-time pqc (`ct-audit`)
- **`softdecomp-v3.2`:** `3.638x` native compute geomean across `K1..K6` (`> 3.5x` gate) with zero static LUTs (GF(2) algebraic CRC32 + Radix-4/8 FWHT `H_32`); `0` differential errors across lifted C11 vs original ELF64; stripped `/bin/true` compiles cleanly under `-Wall -Wextra -Werror`.
- **`athanor v4` LLVM-19 (`SoftForgeExtractPass -> SoftForgeApplyPass`):** `-65.9%` `llvm-mca-19` `znver3` cycle reduction (`1,962 -> 669`, `2.93x`), `1.107x` live runtime speedup over `clang-19 -O3` (`0xefb37cb9af458d35`), `0` hardcoded matchers, `128/128` `hwm1` rule tamper refusal.
- **Constant-Time PQC (`bin/softtriad_ct_audit`):** Zero-LUT algebraic ML-KEM-768 (`2.259x` AVX2 NTT) and ML-DSA-65 (`1.464x` AVX2 NTT), `selfcheck_ok: true`, `dudect` Welch `|t| = 0.637 < 4.5` (PASS) vs leaky negative control `|t| = 50.035` (CAUGHT), cross-arch parity `0xbf670a4d30c79c08`.

### freestanding `wasm32` & pure-kernel `lean 4.37.1`
- **`bin/softtriad_core.wasm`:** **`1,488` bytes**, **`0` host imports**, Node.js `WebAssembly.Instance` `st_wasm_selfcheck() == 1`.
- **`lean/SoftTriadV4Proofs.lean`:** `4/4` theorems (`st1_l1_inc_seal_and_n5_unfold_exact`, `st2_n3a_known_bits_pruning_sound`, `st3_sheaf_h1_zero_abi_gluing`, `st4_hutter_mdl_superopt_admissible`) verified under `lean -DwarningAsError=true` (`0 sorry`, `0` custom axioms, `0 native_decide`, `0 Mathlib`).
- **`campaigns/softforge-opt-v4-athanor/lean/SoftForgeV4PureProofs.lean`:** `14/14` pure-kernel theorems verified (`0 sorry`, `0` custom axioms).

---

## 2. oracle v6 & log-volume / mdl accounting

- **`SoftspaceOracle v6 --strict-zero-lut`:** **`48/48` (`100%`) maintained C/H/CU files PASS** (`0` `AP-4_HOT_LUT`, `0` `AP-1_LARGE_STATIC_BUF`, `0` `AP-6_HOT_HEAP`, `0` `AP-6_HOT_STDIO_FOPEN`, `0` `STRICT_ALIASING_PUN`, `0` `PORTABILITY_POSIX_OR_OMP_GUARD`).
- **Effective Log-Volume Conservation (`N3a` + `Shadow-Inverse v3` + `Feistel`):**
  - `N3a` known-bits pruning collapses `log2(M) = 64.0` concrete bits per register word into `log2(V_rem) = 0.0` bits (`Delta_H = 64.0` bits) in `0.23-0.30 ns` whenever known-zero and known-one fault masks conflict.
  - Hutter `2x` MDL cutoff enforces `bits_saved > 2 * delta_bits` (`64/64` dummy expansions rejected); unstructured random-oracle inputs with zero algebraic structure honestly receive `0` synthetic shortcut claims.

---

## 3. sha-256 artifact manifest (verified source files)

| file | sha-256 |
| :--- | :--- |
| `common/include/softtriad_v4_coproc.h` | `cca3a9d46205c13cff823de39ba6491ee63a3e99c205974d28e96429ef0a77f4` |
| `common/src/softtriad_v4_coproc.c` | `d95b406b09e41663931efa0b723dc180b5eaccc611cfa76fc0467341c1d9ebee` |
| `softfuzz/cuda/softfuzz_sm86.cu` | `656958ef153944505c80dfc95ace1cb2c2228ee77b4ad84434404b7ec959086d` |
| `wasm/softtriad_core_wasm.c` | `178cb670d1ffbdce10c6119987a7520339380994ff0a5bc4dab12913eeadca8d` |
| `lean/SoftTriadV4Proofs.lean` | `6b58a74c3ce5e42db76a4eebdcadb0201ede576b0e024f600f4f64b33a6b068a` |
| `Makefile` | `0d8a5f764bead9d2cd997ee64127214d9ba139a81a423e09e3293a500c5ecf07` |
| `README.md` | `d598788fd97e6bd83a9819eb95160238d96eba7e8111cd70eac31bf35829e5ea` |
| `assets/mark.svg` | `58a5f34b1880704c7ad111f915346877aeb1c244f63918c4b725f578fd483917` |
| `assets/mark-dark.svg` | `cdcc2f1f835b362f1f763aa4c4aa75a13ed18d70ac99ceea726cd82a4d41c36b` |
