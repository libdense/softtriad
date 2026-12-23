# Da'at Final Campaign Receipt — SoftForge-Opt v4 ("Athanor")

- **Campaign:** `SoftForge-Opt v4 ("Athanor")` — Data-Driven LLVM-19 Superoptimizer + NIST FIPS 203/204 AVX2/NEON SIMD PQC + Formally Verified GPU PTX FP16 Dequantizer
- **Primary Workspace:** `libdense/softtriad/campaigns/softforge-opt-v4-athanor`
- **Master Clean-Room Gate Verdict:** **`18/18 PASS`** (`python3 -B -O verify_softforge_v4.py`, `all_pass = true`)
- **Review Status:** Gate 1 (`L0..L3`) + Gate 2 Da'at Board APPROVED (local staging complete; awaiting explicit user push request and Gemini 4 Neon `colony_router_issue_push_signoff`)

---

## 1. Pillar 1 — Data-Driven LLVM-19 `Extract -> GPU -> Lean Alive2 -> Apply` Superoptimizer

- **Architecture:** Two loadable LLVM-19 New-Pass-Manager plugins:
  - `llvm_pass/SoftForgeExtractPass.cpp` (`bin/libSoftForgeExtractPass.so`, pass `"softforge-extract"`)
  - `llvm_pass/SoftForgeApplyPass.cpp` (`bin/libSoftForgeApplyPass.so`, pass `"softforge-apply"`) — **ZERO hardcoded C++ pattern matchers** (`zero_hardcoded_matchers_in_apply_pass = true`). Matches dynamically via canonical `N6` `dag_sig64` + exact `Sf4Inst4` LHS bytecode + per-instruction Alive2 flag subsumption (`nsw`/`nuw`/`exact`), lowering RHS bytecode via `IRBuilder<>`.
- **Live Pipeline Receipts:**
  - **DAGs Extracted (from `clang-19 -O3` bitcode):** `24` unique integer DAGs (`16` from `bench/sf4_llvm_targets.c`, `8` from real production `libsoftdeck/src/softdeck.c`).
  - **RTX 3070 GPU Superoptimization (`--llvm-superopt`):** `230,400` candidates probed in **`34.97 ms`** (`hot_disk_write_bytes_delta = 0 B`), discovering **`15`** strictly cheaper rewrites.
  - **Lean `4.37.1` Alive2 Gate:** `15/15` GPU-discovered rules formally proved via `Std.Tactic.BVDecide` with exact per-instruction `PoisonOr` side-conditions (`5` with load-bearing `nsw`/`nuw`/`exact` flags + `2` concrete counterexample theorems proving dropping `nsw`/`nuw` breaks soundness), gating sealing of `bin/sf4_verified_rules.hwm1`.
  - **1-Bit `.hwm1` Tamper Refusal:** PASS (`opt-19` aborts with fatal HWM1 MAC32 error on 1-bit flip).
  - **Dynamic Rewrites Applied (`llvm::verifyModule = PASS`):** **`13`** target rewrites (`4` Alive2 `nsw`/`nuw`/`exact` + `9` general, **`41` IR instructions eliminated**) + **`1` real production rewrite on `libsoftdeck/src/softdeck.c`**.
  - **`llvm-mca-19 -mcpu=znver3` Audit (100 iterations):**
    - Instructions: `64 -> 27` (`-57.8%`)
    - Total Cycles: **`1,962 -> 669` (`-65.9%` cycle reduction / `2.93×` higher MCA throughput vs `clang-19 -O3`)**
  - **Bare-Silicon Runtime Benchmark (`20,000,000` iters):** `clang-19 -O3` vs `SoftForgeApplyPass` **`1.112×` speedup** (even with 13 `noinline` function calls/iter) with 100% bit-exact parity (`0xefb37cb9af458d35`).

---

## 2. Pillar 2 — NIST FIPS 203/204 KAT-Compliant `AVX2` + `ARM64 NEON` SIMD PQC

- **Official NIST FIPS 203 `ML-KEM-768` ACVP KAT Verification (`tools/sf4_nist_kat_check.py`):**
  - Exact FIPS 203 Algorithm 7 `SampleNTT` (`SHAKE128(rho || j || i)`), Algorithm 8 `SamplePolyCBD_2`, division-free `Compress_{1,4,10}`, `ML-KEM.KeyGen_internal`, `Encaps_internal`, `Decaps_internal` + constant-time `cmov` implicit rejection.
  - **`3/3` KATs 100% byte-exact (`0` mismatches)** against independent clean-room Python FIPS 203 reference (`ek_sha3_256`, `dk_sha3_256`, `ct_sha3_256`, `ss_hex`, and 1-bit tampered implicit rejection `ss_rej_hex`).
  - `kat0_all_zero` digests: `ek_sha3_256 = 07f81a8b0e266a3ee92d3a63cdae5cff921905544c9dd797a849e1d054180eca`, `ss = b4d29cd55bab43e16554b74b9098cdfce583996c968bcd2cfd1ad9455e351fbf`.
- **Complete Deterministic NIST FIPS 204 `ML-DSA-65` (`KeyGen -> Sign -> Verify`):**
  - End-to-end signing, verification (`PASS`), 1-bit message forgery refusal (`100%`), and 1-bit signature forgery refusal (`100%`).
- **5-Target Cross-ISA SIMD Benchmark, CT `objdump`, & Full-Decaps Dudect:**

| Target | ISA / SIMD | ML-KEM NTT+invNTT Scalar -> SIMD | Speedup | ML-DSA NTT Speedup | ML-KEM Decaps | Dudect CT `\|t\|` | Dudect Leaky NC `\|t\|` | Cross-ISA Checksum |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `desktop` (`gcc-12`) | `x86_64-avx2` | `2,090.4 -> 189.4 ns` | **`11.04×`** | `4.79×` | `38.84 µs` | `0.411` | `70.78` | `0xbf670a4d30c79c08` |
| `desktop` (`clang-18`) | `x86_64-avx2` | `637.9 -> 105.9 ns` | **`6.02×`** | `1.62×` | `36.95 µs` | `0.435` | `256.34` | `0xbf670a4d30c79c08` |
| `desktop` (`clang-19`) | `x86_64-avx2` | `626.9 -> 105.9 ns` | **`5.92×`** | `1.60×` | `36.58 µs` | `1.416` | `161.07` | `0xbf670a4d30c79c08` |
| `renegade1` (`gcc-14`) | `aarch64-neon` | `19,915.8 -> 6,468.4 ns` | **`3.08×`** | `1.71×` | `391.86 µs` | `0.966` | `102.40` | `0xbf670a4d30c79c08` |
| `lepotato1` (`gcc-14`) | `aarch64-neon` | `18,239.0 -> 5,933.7 ns` | **`3.07×`** | `1.71×` | `358.79 µs` | `1.152` | `117.08` | `0xbf670a4d30c79c08` |

- **Binary & Sanitizer Audits:** `objdump -d` (`x86_64`): `0` divisions, `0` FMA, `1,050` AVX2 `vpmul*` ops. `objdump -d` (`aarch64`): `0` `[su]div`, `302` NEON multiply ops. `ASan + UBSan`: `PASS`.

---

## 3. Pillar 3 — Formally Verified `INT4`/`INT2 -> IEEE-754 FP16x2` GPU PTX Dequantizer & W4A16 GEMV

- **SASS Audit (`cuobjdump --dump-sass`):** **`I2F -> 0`** across all 6 kernels (`dq00..dq05`: `2->0, 2->0, 8->0, 2->0, 2->0, 2->0`), replaced with `LOP3.LUT 0xEA` + `PRMT` + `HADD2`.
- **`ptxas -v` & `sm_75` Portability:** `0 B` gmem, `0 B` stack frame, `0 B` spill stores/loads across all `24` kernels; **`0` `LDGSTS`** in `bin/softforge_v4_sm75.ptx`.
- **Exhaustive IEEE-754 Verification & RTX 3070 Speedup vs `nvcc -O3 __int2half_rn` (`0` mismatches / `0` ULPs):**
  - `dq00_u4_to_fp16x2`: **`2.96×`** (`3.57 T weights/s`)
  - `dq01_s4_to_fp16x2`: **`3.02×`** (`3.64 T weights/s`)
  - `dq02_8x_s4_marlin_unpack`: **`3.12×`** (**`3.79 T weights/s`**)
  - `dq03_u2_to_fp16x2`: **`1.77×`** (`3.67 T weights/s`)
  - `dq04_ternary_int2_to_fp16x2`: **`2.13×`** (`3.67 T weights/s`)
  - `dq05_s4_scale_fp16x2`: **`2.96×`** (`3.52 T weights/s`)
- **Live `4096×4096` W4A16 GEMV on RTX 3070:** `nvcc -O3` `342.1 GB/s` $\to$ SoftForge **`374.5 GB/s`** (**`1.095×`**, `0` bit mismatches).

---

## 4. Formal Verification Spine (`Lean 4.37.1`, 2× Deterministic, `-DwarningAsError=true`)

- **Total Theorems Verified:** **`40`** (`0 sorry`, `0` warnings, 2× identical replay).
  - `lean/SoftForgeV4PureProofs.lean`: **`17` Tier-A Pure-Kernel Theorems** (`0` reflection/extra axioms; only `propext`, `Classical.choice`, `Quot.sound`).
  - `lean/SoftForgeV4Alive2Proofs.lean`: **`15` Zero-Template `bv_decide` Alive2 Rule Theorems** (`5` with load-bearing `nsw`/`nuw`/`exact` side-conditions) + **`2` Concrete Counterexample Theorems**.
  - `lean/SoftForgeV4FP16Proofs.lean`: **`6/6` IEEE-754 Binary16 Bit-Exactness Theorems** covering all $2^{32}$ inputs for `dq00..dq05`.

---

## 5. Pure-Softspace SwarmChamber & Anti-Shortcut Certification

- **`SoftspaceOracle v5`:** **`4/4 PASS`** (`include/softforge_v4.h`, `cuda/softforge_v4_athanor_sm86.cu`, `capsules/sf4_pqc_simd_port.c`, `bench/bench_v4_athanor.c` — all `purity = 1.0`, `rlvr = 1.0`, `v = []`, `bn = []`).
- **RTX 3070 `1B`-Agent SwarmChamber (`--swarm-1b --cands 10000000`):** **`18.98B` active agents/sec**, `983,040 B` (`0.9375 MiB < 1 MiB`) L2 tile, `0 B` H2D law upload, `0 B` hot disk write delta, **`128/128`** 1-bit GPU-to-CPU `HWM1` tamper refusal, `N5` WAL XOR involution exact (`memcmp == 0`), `0` duplicates, `0` inverse errors.
- **Security & Repo Boundaries:** Zero Pillar 2 crypto code routed to Claude; `libdense/hyperfactored-ipr` untouched; zero `git push` executed.
