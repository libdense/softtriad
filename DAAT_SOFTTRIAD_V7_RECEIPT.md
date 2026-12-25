# da'at gate-2 certification receipt - softtriad v7.0 softgrep silicon extraction

**Campaign:** `HyperFactored-IPR SwarmChamber v3.2 / Phase V` (`Waves G1-G6`, `R0 -> R4`)
**Repository:** `libdense/softtriad` (`v7.0`, private GitHub + internal Colony Git)
**Certifying Reviewer:** `Gemini 4 Neon` (Gate-1 + Gate-2 Clean-Room Verification)
**Status:** **CERTIFIED PASS (`104/104` verifier gates, `SoftspaceOracle v7 --strict-zero-lut --no-cold-alloc --check-cuda --check-lean --check-wasm` PASS on all new v7.0 files, `0 B` hot disk)**

---

## 1. tier-1 softgrep silicon extraction results (`Waves G1-G6`)

- **`G1` `C5 T4 W^X` Native x86-64 Micro-JIT (`common/src/softtriad_v7_tier1.c`):**
  - `1,024/1,024` superopt candidates JIT-compiled directly into a `4 KiB` `W^X` (`RW -> RX` `mprotect`, never `RWX`) page at **`19.83 us`/cand** (**`23,827x`** vs `472.45 ms`/cand 5-`gcc` `dso-ss`, `0` `gcc`, `0 B` hot disk), live `RDTSC` silicon cycle shootout, `N5 V_BAD` fail-closed fallback verified, and binary-only `N5` JIT fuzzing (`65,536` iters, fault `0x1337` caught).
- **`G2` Transparent `inotify` + `32 B` `HWM1` Unix-Socket Resident Daemon (`common/src/softtriad_daemon_hwm1.c` -> `bin/softtriadd`):**
  - `1,000/1,000` authenticated `AF_UNIX` round-trips at **`13.98 us`/query** (**`6,434x`** vs `89.95 ms` cold CLI), **`256/256` 1-bit tamper catch**, `L1` `O(changed)` seal matches full reseal bit-for-bit, and live `inotify` kernel file-edit event verified (`inotify_events=1, queries=1`).
- **`G3` Persistent Incremental `.gitw.hwm1` Git Time-Travel Vault (`softtriad bisect-time`):**
  - `260` commits (`256` base + `4` `O(new)` incremental append), exact `--blame-first` introducing commit (`c173_deadbeef`) located in **`1.315 us`** (**`5,351x`** vs `7.039 ms` `git log -S`), truncated vault NC rejected fail-closed.
- **`G4` Zero-LUT Binary Golay `[24,12,8]` Structural Clones & `Sheaf-IPR` Superopt Transfer (`common/include/st_golay_clones.h`):**
  - Exhaustive **`2,325/2,325`** radius-3 error patterns healed, **`256/256`** weight-4 deep holes detected, `12/12` structural clones (exact + renamed + 1-edit) snapped and superopt-transferred under `Sheaf-IPR` `H^1 == 0`.
- **`G5` `128 B/iter` AVX2 `vpshufb` Teddy + `pread` + `50k` `.rib.hwm1` + Zero-`zlib` `.sshp`/`-z`:**
  - **`31.61 GB/s`** live AVX2 Teddy ELF `.text` scan, `50,000/50,000` `U58` Banded Ribbon queries PASS, `.sshp` fuzz corpus search (`78,281,000x` vs `rg -z`), and corrupt `.gz` NC rejected safely under ASan/UBSan (`0` `zlib` dependency).
- **`G6` Multi-Node `libsoftdeck` Cluster + `40`-Reg `100%`-Occupancy Portable CUDA + `wasm32` + Lean `4.37.1` + `10`-Tool MCP:**
  - **Cluster:** `5` nodes, `1,024/1,024` unique disjoint shards, `0` duplicates.
  - **RTX 3070 `sm_86` Portable CUDA Graph (`softfuzz/cuda/softfuzz_tier1_v7_sm75_sm86.cu`):** **`219.33 Gevals/s`** (`109,363,200` real evals in **`0.499 ms` GPU / `0.507 ms` wall**), **`40` registers on `sm_86` (`100%` SM occupancy)**, `40 B` static gmem (`0` `cudaMalloc`), `0 B` GPU stack/spills, `0` `sm_75 LDGSTS`, `0` FMA, `0` `cudaMemset`, `0 B` hot disk, bit-exact 3-way parity **`0xc0f8f76405279c37`** (`RTX 3070 == GCC == Clang++`).
  - **Lean `4.37.1` (`lean/SoftTriadV7Tier1Proofs.lean`):** `6/6` pure-kernel theorems (`0 sorry`, `0` custom axioms, `0` Mathlib, `-DwarningAsError=true`).
  - **`wasm32` (`bin/softtriad_core.wasm`):** **`3,633` bytes**, `0` host imports, `st_wasm_golay24_snap == 1`, `st_wasm_ribbon16_probe == 1`, `st_wasm_selfcheck == 1`.
  - **10-Tool MCP Server (`cli/softtriad_mcp.py`):** `10/10` tools PASS (`python3 -B -O`, `0` `assert`).
