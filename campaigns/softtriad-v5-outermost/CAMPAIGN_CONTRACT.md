# SYSTEM / MISSION CONTRACT - IDEAL PURE-SOFTSPACE HYPERFACTORED-IPR HYBRID SWARMCHAMBER CAMPAIGN (v3.2 / PHASE V)
# TARGET: `softtriad v5.0` ("Outermost-Edge `(10^250,000)^250,000+` Hierarchical Cavities, 8.39M-World Stateful Tower Fuzzing, MBA De-Obfuscation + All-2^64 Lean 4.37.1 Proofs, Inter-Procedural Whole-Program Sheaf-IPR Superoptimization, and Backward Constant-Time Secret-Leak Witness Synthesis")
# OBJECTIVE: Unify `hyperfactor-ipr`'s Phase IV/V outermost-edge hierarchical cavity stack (`MetaCavityTower2M` 8,388,608 worlds in 2 MiB L2 + `ScCavityTree16K` 16 KiB L1d, `(10^262,144)^250,000 = 10^65.5B > (10^250,000)^250,000` ambient zero-cost vacuum up to `10^3.55e20`, Hutter `2x` MDL cutoff, `IPR v2` K-Pole + `NC-MP-DECOY`, `RG-IPR` `O(1)` Prefix-XOR mid-history splicing, `IPR-Proof` cold Lean 4.37.1 proof emitter, `Shadow-Inverse v3` `t < 0` concolic inversion, `N3a` known-bits `2^64` safety proofs, and `Sheaf-IPR` `H^1 == 0` gluing) directly into `softtriad` across Waves V1-V4 (`R0 -> R4`) with `84/84` clean-room verifier gates, `100%` `SoftspaceOracle v6 --strict-zero-lut`, portable `sm_75`/`sm_86` CUDA Graphs, zero-import `wasm32`, and pure-kernel Lean `4.37.1` formal proofs.
# HARDWARE ROOFLINE: `desktop3070` (NVIDIA GeForce RTX 3070 8 GiB `sm_86`, 46 SMs, 4 MiB L2, `<= 2.00 MiB` Meta-Cavity L2 bank + `<= 1.00 MiB` active tile `< 4 MiB` L2, `<= 160 MiB` standalone coexistence VRAM cap, P0 clock warmup, `0` `sm_75 LDGSTS`, `0` FMA, `0 B` GPU stack/spills, `0` `cudaMemset`) + AMD Ryzen 5 5600X (`6C` AVX2/BMI2, `gcc`, `clang`, `clang++`, `clang --target=wasm32`, `opt-19`, `Lean 4.37.1`, `OMP_WAIT_POLICY=PASSIVE`, `0 B` hot disk via `/proc/self/io`).

## 1. PURE-SOFTSPACE HYPERFACTORED-IPR SWARMCHAMBER EXECUTION CONTRACT

1. **Elastic Outermost-Edge Virtual Addressing (`10^34 -> 10^65.5B -> 10^3.55e20`) Over ONE Immutable `N4` Slab (`0 B` Per-Agent Copies):**
   - `250,000+` hierarchical regimes (`regime_id`: function ID, protocol state, or stripped basic-block graph) x `16,384` local 64-bit limbs = `(10^262,144)^250,000 = 10^65,536,000,000 > (10^250,000)^250,000` at `0 B` for every untouched `N3a = 0` vacuum limb.
   - `ScCavityTree16K` (`16,384 B` L1d) + `ScMetaCavityBank2M` (`2,097,152 B` L2 `< 4 MiB` L2) = **`8,388,608` concurrent zero-copy virtual worlds** with 2-instruction `O(1)` combined 64-bit OR-bloom clean reads (`0` FN) and exact 2-level involutory XOR rollback (`memcmp == 0`).
   - **Strict Hutter `2x` MDL Cutoff (Lean Thm `O3`/`M3`):** Accept regime specialization **iff** `bits_saved > 2 * delta_bits` AND `BloomFill(D) <= 0.25`. Reject `64/64` uncoupled dummy bloat expansions.
2. **Active Fleet Conservation (`>= 95%` Active / `<= 5%` Burst Reserve, `0%` Dormant):**
   - `Mode A (20%)`: Zero-LUT `APEX-100` WAFOM QMC + `N3a` $2^{64}$ backward safety + `>= 3` negative controls (`NC-MP-DECOY`, ABI cocycle, leaky branch, dummy MDL).
   - `Mode B (25%)`: Cooperative `SM-RCU` teams (`0 B` IPC) running `Sheaf-IPR` gluing, `RG-IPR` mid-history splicing, and `EqSat-IPR` MBA saturation.
   - `Mode C (50%)`: 4-layer live reviewers wrapping active writers.
   - `Mode D (<= 5% Reserve)`: Burst `N2` repair + `S13` `Breaker` adversarial witness siege.
3. **6 Silicon Laws Enforced Across All Waves:**
   - Cache-line-aligned `_Static_assert`-locked POD structs (`16 B`/`32 B`/`64 B`), zero hot JSON/C generation.
   - Bijective combinatorial addressing (`libsoftdeck` Feistel, `0` duplicates, `0` VRAM hash tables).
   - L2-resident tiling (`<= 2.00 MiB + 1.00 MiB < 4 MiB` L2) + fused CUDA Graphs + `0` `cudaMemset` + `0 B` GPU stack/spills + `0` `sm_75 LDGSTS` + `0` FMA + P0 clock warmup + `0 B` H2D upload.
   - Mandatory 5-phase in-VRAM verification (`Phase 0` synthesis -> `Phase 1` 64-pt WAFOM QMC + `3x` NC -> `Phase 2a` `N2` repair + `100%` Byzantine quarantine -> `Phase 2b` full `64+3` re-cert -> `Phase 2c` Da'at sign-off + bit-exact CPU == GPU parity).
   - Strict hot/cold separation (`hot_disk_write_bytes_delta == 0 B` verified via `/proc/self/io` before cold Lean emission or receipt writes).
   - Exact split timing budget (`T_hot_GPU`, `T_hot_wall`), candidate/eval conservation, Hutter `2x` MDL accounting, and log-volume conservation (`log2 M = log2 V_rem + Delta H_collapsed`, explicitly documenting `Delta H = 0` on unstructured flat random oracles).

## 2. WAVE BLUEPRINT (`V1 -> V4`)

- **Wave V1 (`common/include/softtriad_v5_outermost.h`, `common/src/softtriad_v5_outermost.c`, `bin/softtriad_v5`):**
  - `V1a` Stateful `8.39M`-World Tower Fuzzer (`MetaCavityTower2M` + `RG-IPR` `O(1)` Prefix-XOR splice + `t < 0` `Shadow-Inverse v3` crash hunter + `K`-Pole `NC-MP-DECOY` rejection).
  - `V1b` Inter-Procedural Whole-Program `10^65.5B` Superoptimizer (`250,000` addressable function regimes, `N3a = 0` cold vacuum skip, `Sheaf-IPR` `H^1 == 0` ABI gluing, Hutter `2x` MDL gate, `L1` `20 B` incremental seal).
  - `V1c` MBA De-Obfuscator + `Sheaf-IPR` Stripped Type Gluer + `IPR-Proof` Cold Pure-Kernel Lean `4.37.1` Proof Emitter (`(x^y)+2*(x&y) == x+y`, `(x|y)-(x&y) == x^y`, `((x^y)^y)|(x&~x) == x`).
  - `V1d` Deterministic `t < 0` Constant-Time Secret-Leak Witness Synthesizer (`N3a` all-$2^{64}$ safe proof on CT kernel + exact concrete `(secret_A, secret_B)` divergent witness recovery on leaky kernel).
- **Wave V2 (`softfuzz/cuda/softfuzz_outermost_v5.cu` -> `bin/softfuzz_outermost_v5`):**
  - Portable `sm_75`/`sm_86` fused CUDA Graph executing 2-level Meta-Cavity 64-bit Bloom reads, `K`-pole decoy quarantine, Hutter `2x` MDL, and 5-phase `64+3` verification over `1,572,864` worlds with bit-exact GPU == GCC == Clang++ parity.
- **Wave V3 (`lean/SoftTriadV5OutermostProofs.lean`, `wasm/softtriad_core_wasm.c`):**
  - 6 pure-kernel Lean `4.37.1` theorems (`0 sorry`, `0` custom axioms, `0` Mathlib, `-DwarningAsError=true`) proving outermost exponent bound, 2-level XOR involution, 2-level Bloom `0` FN, all-$2^{128}$ MBA identities, and `RG-IPR` splice involution.
  - Zero-import `wasm32` core extended with MBA de-obfuscation and `RG-IPR` splice roundtrip self-checks.
- **Wave V4 (CLI, `Makefile`, `84`-Gate Verifier, Receipts, Dual Push):**
  - Wire `--stateful-tower`, `--whole-program`, `--prove-equiv [--emit-lean]`, `--witness`, and `--outermost` into `cli/softtriad` and `Makefile`.
  - Extend `verification/verify_softtriad.py` to `84/84` fail-closed gates.
  - Gate-2 Da'at verification (`SoftspaceOracle v6 --strict-zero-lut` `100% PASS`, `84/84` gates PASS, `0` em dashes, `0` host path leaks), Gemini 4 Neon push sign-off, and push to private GitHub (`libdense/softtriad`, kept PRIVATE) + internal colony git.
