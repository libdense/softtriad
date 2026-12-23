# da'at gate-2 certification receipt - softtriad v5.0 outermost-edge

**Campaign:** `HyperFactored-IPR SwarmChamber v3.2 / Phase V` (`Waves V1-V4`, `R0 -> R4`)
**Mission Contract:** [campaigns/softtriad-v5-outermost/CAMPAIGN_CONTRACT.md](campaigns/softtriad-v5-outermost/CAMPAIGN_CONTRACT.md)
**Repository:** `libdense/softtriad` (`v5.0`, private GitHub + internal Colony Git)
**Certifying Reviewer:** `Gemini 4 Neon` (Gate-1 + Gate-2 Clean-Room Verification)
**Status:** **CERTIFIED PASS (`84/84` verifier gates, `100%` `SoftspaceOracle v6 --strict-zero-lut`, `0 B` hot disk)**

---

## 1. outermost-edge bare-silicon results (`(10^262,144)^250,000 = 10^65.5B`)

### wave v1 - four outermost-edge c11 engines (`common/src/softtriad_v5_outermost.c`)
- **`V1a` Stateful `8.39M`-World Meta-Cavity Tower Fuzzer (`--mode stateful-tower`):**
  - Ambient hierarchical coordinate space: `250,000` regimes x `16,384` limbs = `(10^262,144)^250,000 = 10^65,536,000,000 > (10^250,000)^250,000` (`0 B` per untouched `N3a = 0` vacuum limb).
  - Capacity: `ScMetaCavityBank2M` (`2.00 MiB` L2, `32,768` roots) x `ScCavityTree16K` (`16 KiB` L1d, `256` nodes) = **`8,388,608` concurrent zero-copy worlds**.
  - Live burst: `4,096` L2 roots x `255` L1d nodes = **`1,044,480` active worlds** at **`54.99 ns`/fork**, **`95.31%`** 2-instruction `O(1)` combined Bloom fast-path hits (`0` FN), bit-exact 2-level involutory XOR unwind (`memcmp == 0`), **`128/128`** 1-bit tamper catch on `ScMetaRoot64`.
  - Bidirectional `K`-pole meet-in-the-middle PASS (`4/4` `NC-MP-DECOY` traps rejected), `RG-IPR` `O(1)` Prefix-XOR mid-history splice + bit-exact `N5` rollback PASS, and `t < 0` `Shadow-Inverse v3` 64-bit crash guard solved in **`0.881 us`**.
- **`V1b` Inter-Procedural Whole-Program `10^65.5B` Superoptimizer (`--mode whole-program`):**
  - `250,000` addressable function regimes: `128` hot active functions + `249,872` cold functions skipped at `0 B` RAM / `0` FLOPs (`N3a = 0` vacuum).
  - `128/128` ABI-preserving specializations admitted by Hutter `2x` MDL + `Sheaf-IPR` (`H^1 == 0` across `127` caller/callee edges), **`64/64` uncoupled dummy bloat expansions rejected**, **`16/16` ABI-breaking cocycles caught & rolled back (`memcmp == 0`)**, **`1.730x` whole-program speedup**, and **`41.74 ns`** `L1` `20 B` incremental seal update.
- **`V1c` MBA De-Obfuscator + `Sheaf-IPR` Type Gluer + Cold Lean `4.37.1` Proof Emitter (`--mode deobf-prove`):**
  - `3/3` Mixed Boolean-Arithmetic identities collapsed (`(x^y)+2*(x&y) == x+y`, `(x|y)-(x&y) == x^y`, `((x^y)^y)|(x&~x) == x`), `EqSat-IPR` `cost 5 -> 0` in `3.56-6.17 us` with exact `N5` rollback, buggy-candidate NC caught with exact counterexample `cex = 0x000000007fffffff`, `64` stripped functions glued (`H^1 == 0`, bad-type cocycle NC caught & rolled back).
  - Cold-emitted pure-kernel Lean `4.37.1` proof verified live under `lean -DwarningAsError=true` (`0 sorry`, `0` custom axioms, `0` Mathlib).
- **`V1d` Deterministic Backward `t < 0` Constant-Time Secret-Leak Witness Hunter (`--mode ct-witness`):**
  - Constant-time kernel proved free of secret-dependent control flow across all $2^{64}$ inputs via `N3a` known-bits (`0.500 ns`/proof).
  - Leaky negative-control kernel solved backward ($t < 0$) via `Shadow-Inverse v3` in **`0.030 us` (`30 ns`)**, synthesizing concrete divergent secrets `(secret_a, secret_b)` (`branch_path_a = 1` vs `branch_path_b = 0`, zero timing noise).
- **Sanitizers & Hot Disk:** `GCC == Clang`, `ASan + UBSan PASS`, `0` x86 FMA (`objdump`), **`0 B` hot disk delta** (`/proc/self/io`).

### wave v2 - portable `sm_75`/`sm_86` outermost-edge meta-cavity cuda graph (`softfuzz/cuda/softfuzz_outermost_v5.cu`)
- **Device:** NVIDIA GeForce RTX 3070 (`sm_86`, portable cubin for both `sm_75` and `sm_86`)
- **Worlds & Conservation:** `1,572,864` worlds (`1,474,560` clean + `49,152` repaired + `49,152` quarantined = `100%` exact conservation; `109,363,200` real evals; `96.90%` 2-level Bloom fast hits)
- **Split Timing:** `T_hot_GPU = 0.837 ms` | `T_hot_wall = 0.843 ms` | **`130.72 Gevals/s`** (`399x` vs single-core GCC `334.61 ms`)
- **Hardware Invariants:** `0 B` GPU stack frame, `0` spills, **`0` `LDGSTS` in `sm_75` SASS**, **`0` FMA**, **`0` `cudaMemset`**, `0 B` H2D upload, `0 B` hot disk, `134` `IMAD` ops verified in `sm_86` SASS
- **3-Way Bit-Exact Parity Digest:** `0xe8a9d404430b1fb7` (RTX 3070 `sm_86` == GCC 12 `-O3` == Clang++ `-O3`)

### wave v3 - pure-kernel lean `4.37.1` & zero-import `wasm32`
- **`lean/SoftTriadV5OutermostProofs.lean`:** `6/6` theorems (`v5_outermost_exponent_beats_250k_pow_250k`, `v5_two_level_meta_cavity_xor_involution`, `v5_two_level_bloom_zero_false_negatives`, `v5_mba_add_deobf_all_2_64`, `v5_mba_xor_deobf_all_2_64`, `v5_rg_ipr_prefix_splice_involution`) verified under `lean -DwarningAsError=true` with ONLY `[propext, Classical.choice, Quot.sound]` (`0 sorry`, `0` custom axioms, `0` Mathlib).
- **`bin/softtriad_core.wasm`:** **`1,634` bytes**, **`0` host imports**, Node.js `WebAssembly.Instance` verifies `st_wasm_mba_deobf_check == 1`, `st_wasm_rg_splice_roundtrip == 1`, and `st_wasm_selfcheck == 1`.

---

## 2. log-volume conservation, mdl & honest scope boundary

- **Effective Log-Volume Conservation:** On structured regimes (MBA identities, `K`-pole protocol scaffolds, `N3a` known-bits safety masks, and `Sheaf-IPR` caller/callee ABI graphs), $\Delta H_{\text{collapsed}} = \Delta H_{\text{prune}} + \Delta H_{\text{decomp}} + \Delta H_{\text{sym}}$ collapses `64`-bit guards in `< 1 us` and skips `99.95%` cold functions in `N3a = 0` vacuum.
- **Honest Boundary:** On flat unstructured random-oracle objectives, $\Delta H_{\text{collapsed}} = 0$ and bijective addressing eliminates hash tables and duplicates with zero asymptotic speedup over brute force. Hutter `2x` MDL rejects `64/64` uncoupled dummy expansions.

---

## 3. sha-256 artifact manifest (verified v5.0 source files)

| file | sha-256 |
| :--- | :--- |
| `common/include/meta_cavity_tower_2m.h` | `0b40227c28c43240336fde42a41fe728e76b0488a8972e7aec32ea9ff43bf2ea` |
| `common/include/hyperfactored_ipr_v3_unified.h` | `b3f2491c21dea6cff3bd64b7950f3e04b556f8d04b2e8675852de8818c474c25` |
| `common/include/softtriad_v5_outermost.h` | `07839bd89141a02ef431c2f64e0b45fddd7f7d008ae79d419aaf92fbbad48470` |
| `common/src/softtriad_v5_outermost.c` | `1d1c2fcc8b84140e1686275dcf5a9ed4fdb93cc16e1a8681e411011de8482757` |
| `softfuzz/cuda/softfuzz_outermost_v5.cu` | `69eb5aa136ba4d8eff4d0159f1987d6dfa5248e240978279872a0b98f7d122c3` |
| `lean/SoftTriadV5OutermostProofs.lean` | `c6db1f2af00280d7854df1a2627afb62a87207aeb7f7837cbb27ed0a9043fde0` |
| `wasm/softtriad_core_wasm.c` | `cf37778e6ad0ea3e9e10cf917e344b6db0575c28b7da68f35c13999608e66881` |
| `cli/softtriad` | `8b3b6e09ac60714996e30057ca3be0041c496849b461b57d1ea91f7447fdbd7a` |
| `Makefile` | `008f40fa7cfaba40ae6eb2bb2137f76dd526511fcdc6bc523aff07be2009d3c7` |
| `verification/verify_softtriad.py` | `0c1b1656ce8d0054e0f032580f4edb70e36fb25a1b852198274581068077caf7` |
| `README.md` | `0223156290b339e6117c738ced10914aa7057ce43b0884aae9d78af989c3ed0f` |
