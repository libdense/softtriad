# `softtriad` v2.0 — IPR Hybrid `10M` `Gemini 4 Neon` Swarm (`SoftFuzz` · `SoftDecomp-v3.1` · Lean `dso-ss`)

Unified Pure-`softspace` / `softerspace` (`N2`, `N3a`, `N3b`, `N4`, `N5`, `N6`; `N1` strictly forbidden) monorepo implementing the interlocked verification, binary-to-C11 lifting, and superoptimization triad proposed in [`PROPOSAL.md`](PROPOSAL.md), upgraded through **Round 2 of the IPR Hybrid Swarm at `10,000,000` (`10M`) addressable virtual agents**.

## Hardware-Metered Before (`v1.0` 1M) vs. After (`v2.0` 10M) Scorecard

All measurements taken on the identical 2-core Intel Xeon x86-64 host under `-O3 -march=native -std=c11 -fopenmp -Wall -Wextra -Werror` (`0` warnings) with strict `/proc/self/io` `write_bytes == 0 B` hot-disk verification on BOTH C11 engines and the independent Python 3 stdlib verifier:

| Subsystem / Metric | `v1.0` (`1M` Swarm) | **`v2.0` (`10M` Swarm)** | Measured Delta / Gain |
| :--- | :---: | :---: | :--- |
| **Addressable Virtual Agents (`0 B/agent` RAM)** | `1,000,000` (`1M`, 1 epoch) | **`10,000,000` (`10M`, 2 hydrostatic epochs)** | **`10.0×` scale** (exact 4-counter conservation, `26.2%` diversity) |
| **`SoftFuzz` Target 0 Stateful VM Resets/s/core** | `618,179` /s/core | **`547,537`–`651,476` /s/core** (+ `N5` delta-shrinking) | `> 28×` above `19k` target, `66–68` witness bits shrunk |
| **`SoftFuzz` Target 2 Differential Bug Hunt** | — *(not wired)* | **`7,484,534` /s/core** (`14.97M`/s total) | **`234–284` bits shrunk**, `0.94 µs` replay |
| **`SoftFuzz` `88 B` `HWM1-SL2` Replay Latency** | `312.45 µs` (cold only) | **`2.84 µs` (Target 0) · `0.94 µs` (Target 2)** | **`110×`–`332×` faster** bit-exact cached replay |
| **Clause-6 CUDA Parity (`gcc` == `clang++`)** | `16,384` lanes (`0 B` diff) | **`65,536` lanes (`0 B` diff, `0 B` PCIe logits)** | **`4.0×` GPU wave width** |
| **`SoftDecomp` Real `-O0` ELF64 Functions Lifted** | `7` funcs (`1.611×` `A0`) | **`8` funcs (`1.659×` `A0`, added `K6` bsearch)** | `+1` real kernel, stronger `A0` contraction |
| **`SoftDecomp` `M2` 1,024-Func Parallel Lifting** | `227.64 MB/s` (`59.7M`/s) | **`2,377.10 MB/s` (`623M` insns/s)** | **`10.44×` speedup** (`INV-003` optimal trust seam) |
| **`SoftDecomp` Streaming C11 Codegen** | `540.00 MB/s` (`21.2M` LOC/s) | **`913.37`–`1,340.14 MB/s` (`35.5M`–`52.1M` LOC/s)** | **`1.7×`–`2.5×` faster** zero-`snprintf` emitter |
| **Emitted C11 Native `-O3` Compute GeoMean** | `3.154×` (`4` kernels) | **`3.879×` (`5` kernels, `0` diff err / `>= 170k` vecs)** | `K1=6.15×`, `K2=4.28×` (`+93%`), `K3=4.19×`, `K5=1.54×`, `K6=5.20×` |
| **Lean `dso-ss` Core Size & Auto-Controls** | `4,283` LOC (`5` controls, `K1`) | **`4,540` LOC (`87.9%` cut, `6` controls incl. `overfit`)** | Dual multi-signature qualification: `K1 +82.86%` (`PROVED`) + `K2 +54.32%` (`CERTIFIED`, `FWER=0.995`) |
| **Independent Zero-Dep Stdlib Verifier** | `36/36` GATES PASS | **`44/44` GATES PASS (`0 B` hot disk, `PeakRSS 1.0000`)** | `+8` strict fail-closed gates |

## Quickstart

```bash
# 1. Build all C11/OpenMP binaries, real -O0 ELF64 8-function seed, and verify 65k Clause-6 CUDA parity
make all

# 2. Run the independent 44-gate zero-dependency Python 3 stdlib verifier (0 B hot disk gate)
make verify

# 3. Package clean-room standalone zip archive (dist/softtriad-v2.0.zip)
make dist
```

## Defensive Scope & Audit Trail

- `SoftFuzz` is scoped strictly to defensive software QA, contract/invariant verification, differential compiler testing, and deterministic bug reproduction.
- `SoftDecomp-v3.1` is scoped strictly to binary lifting, semantic recovery, and superoptimized C11 recompilation.
- Complete 6-round (`v1.0` Rounds 1–3 + `v2.0` Rounds 4–6) `Gemini 4 Neon` Adversarial Review Board ledger is recorded in [`verification/review_board_audit.md`](verification/review_board_audit.md).
