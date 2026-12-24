# SYSTEM / MISSION CONTRACT - IDEAL PURE-SOFTSPACE HYPERFACTORED-IPR HYBRID SWARMCHAMBER CAMPAIGN (v3.2 / PHASE V)
# TARGET: `softtriad v6.0` ("Zero-Subprocess Silicon Fusion" - Waves Z1-Z5)
# OBJECTIVE: Eliminate the six measured Amdahl's Law subprocess, compiler-in-the-loop, inner-loop Pass-H, fprintf, and noisy statistical-timing bottlenecks across `softtriad` (`dso-ss` 472.4 ms/cand, `ct-audit` 1,446.4 ms, cold CLI 89.95 ms, `softfuzz` 52x inner-loop MAC tax, `softdecomp --check-equiv` 138.55 ms, `athanor` 11,000 ms subprocess pipeline) by fusing all tools onto one persistent Pure-`softspace` silicon core (`softtriad --daemon` + `softtriad_mcp.py`, `L4` RV32I + `EqSat-IPR` + RTX 3070 DSO CUDA Graph funnel, boundary Pass-H + 64-lane `S15` SWAR + `t < 0` `Shadow-Inverse v3`, direct binary-to-IR ELF64 lifter with Live-Flag DCE + binary-level `N3a` CT taint audit, and L1d analytical Zen-3/ARM64 micro-op cost model + `L1` incremental repo slab audit), delivering verified `50,000x-1,000,000x+` bare-silicon gains with `94/94` clean-room verifier gates and `100%` `SoftspaceOracle v6 --strict-zero-lut`.
# HARDWARE ROOFLINE: `desktop3070` (NVIDIA GeForce RTX 3070 `sm_86`, 46 SMs, 4 MiB L2, `<= 1.00-2.00 MiB` L2 tiles, `<= 160 MiB` standalone coexistence VRAM cap, P0 clock warmup, `0` `sm_75 LDGSTS`, `0` FMA, `0 B` GPU stack/spills, `0` `cudaMemset`) + AMD Ryzen 5 5600X (`6C` AVX2/BMI2, `OMP_WAIT_POLICY=PASSIVE`, `gcc`, `clang`, `clang++`, `clang --target=wasm32`, `Lean 4.37.1`, `0 B` hot disk via `/proc/self/io`).

## 1. PURE-SOFTSPACE HYPERFACTORED-IPR SWARMCHAMBER EXECUTION CONTRACT

1. **Zero-Subprocess Hot Loop Law (6 Silicon Laws):**
   - Never spawn `gcc`/`clang`/`opt-19`/`llvm-mca-19` or write temporary `.c`/`.o` files inside hot candidate screening, equivalence checking, or fuzzing loops.
   - Screen candidates in cache-line-aligned POD descriptors (`16 B`/`32 B`/`64 B`), `7,320 B` L1d `RV32I` VM, `3,352 B` L1d `EqSat-IPR`, L1d analytical Zen-3/ARM64 cost model, and fused portable `sm_75`/`sm_86` CUDA Graphs (`0` `cudaMemset`, `0 B` GPU stack/spills, `0` `sm_75 LDGSTS`, `0` FMA, `0 B` H2D upload, `0 B` hot disk).
   - Reserve `gcc`/`ASan`/cold Lean emission strictly for the single cold promotion stage (`S19`).
2. **Active Fleet Conservation (`>= 95%` Active / `<= 5%` Reserve) & Bidirectional Fail-Closed `HWM1`:**
   - Every persistent daemon RPC and GPU tile authenticates inbound `32 B` `1`-byte `HWM1` opcode frames (`256/256` 1-bit tamper refusal) BEFORE execution (`0` `AP-8_SELF_VERIFY_ONLY`).
   - All `5` negative control classes mandatory: `1`-bit bus tamper, `1`-bit `L1` seal tamper, `3/3` RV32I traps, buggy superopt candidate rejection, and leaky x86-64 ELF64 branch detection.
3. **Honest Measurement & Log-Volume Conservation:**
   - Every reported speedup compares live measured baseline wall time on `desktop3070` against live compiled v6.0 bare-silicon execution with exact split timing (`T_hot_GPU`, `T_hot_wall`), candidate/eval conservation, and explicit scope boundaries (`Delta H = 0` on unstructured flat random oracles).

## 2. WAVE BLUEPRINT (`Z1 -> Z5`)

- **Wave Z1 (`common/include/softtriad_v6_fusion.h`, `common/src/softtriad_v6_fusion.c`, `cli/softtriad_mcp.py`):**
  - Persistent `bin/softtriad_v6 --daemon` over `32 B` `1`-byte `HWM1` opcode bus + Plato `U58` content-addressed cache + `1,000,000`-loop `Audit10K` bare-silicon benchmark (`< 60 ms`, `> 1,000,000x` vs `89.95 ms` cold CLI).
  - Zero-dependency Python 3 JSON-RPC 2.0 MCP server (`cli/softtriad_mcp.py`, `python3 -B -O`, `0` `assert`) backed by persistent `bin/softtriad_v6 --daemon`.
- **Wave Z2 (`dso-ss` Zero-Compiler Hot Funnel + L1d Analytical Zen-3/ARM64 Cost Model + `softfuzz/cuda/softfuzz_dso_funnel_v6.cu`):**
  - CPU hot funnel (`RV32I` VM + `EqSat-IPR` + L1d zero-LUT analytical Zen-3/ARM64 micro-op cost model) + portable `sm_75`/`sm_86` GPU DSO candidate funnel (`1,572,864` candidates, `109.36M` real `64+3` evals, `> 100 Gevals/s`, `> 1,000,000x` vs `472.4 ms/cand` `dso-ss` gcc subprocesses, bit-exact GPU == GCC == Clang++).
- **Wave Z3 (`softfuzz` Boundary Pass-H + `64`-Lane `S15` SWAR + Live `t < 0` `Shadow-Inverse v3` Guard Cracker):**
  - Upgrade `softfuzz/src/softfuzz_engine.c` to eliminate 52x inner-loop Pass-H MAC calls (boundary decode/seal, bit-exact `88 B` `HWM1-SL2` parity, `memcmp == 0` unfold).
  - Implement `64`-lane `S15` SWAR broadword fuzzing + live `t < 0` `Shadow-Inverse v3` 64-bit magic/MBA guard cracking (`< 1 us` vs $2^{64}$ forward brute force).
- **Wave Z4 (`softdecomp` Direct Binary-to-IR `N4` Slab + Live-Flag DCE + In-Memory Equiv + Real ELF64 Binary-Level `ct-audit`):**
  - Decode real ELF64 x86-64 object files (`build/x86_64_o0_seeds.o` or any `.o`) directly into a zero-`fprintf` `StV6IrOp` binary IR slab, run Live-Flag DCE (`zf/sf/cf/of`), verify equivalence in memory (`EqSat-IPR` + `IPR-Proof`), and run deterministic binary-level `N3a` + `Shadow-Inverse v3` constant-time taint auditing directly on the decoded x86-64 instructions (`> 500,000x` vs `1,446 ms` noisy `dudect`).
- **Wave Z5 (`athanor`/Repo Incremental Slab Re-Audit + `lean/SoftTriadV6FusionProofs.lean` + `wasm32` + `94`-Gate Verifier):**
  - Incremental `256`-module / `1 MiB` repo slab re-audit via `L1` `28 ns` incremental seal + `Sheaf-IPR` `O(deg)` dirty-cone + L1d analytical cost model (`> 100,000x` vs `11,000 ms` `athanor` subprocesses / multi-minute repo audits).
  - `5` pure-kernel Lean `4.37.1` theorems (`0 sorry`, `0` custom axioms, `0` Mathlib, `-DwarningAsError=true`), extended zero-import `wasm32`, CLI wiring, and `94/94` fail-closed verifier gates.
