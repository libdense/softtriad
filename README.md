<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/mark-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/mark.svg">
  <img alt="softtriad" src="assets/mark.svg" width="112">
</picture>

# softtriad

**One zero-dependency c11, portable cuda (`sm_75`/`sm_86`), zero-import webassembly, and pure-kernel lean 4.37.1 systems suite for reversible snapshot fuzzing, elf64-to-c11 binary lifting, inter-procedural superoptimization, and constant-time cryptographic auditing.**

Software verification, binary analysis, and compiler optimization usually split across heavy, disconnected toolchains that thrash disk, leak state across runs, or treat every function and protocol state in isolation.

`softtriad` (`v7.0`) unifies three core engines (`softfuzz`, `softdecomp`, `dso-ss`) with the `hyperfactor-ipr` silicon co-processor (`rv32i` word-law vm, `eqsat-ipr`, `n3a` known-bits, `shadow-inverse v3`, `sheaf-ipr`, `20 b` incremental sealing), `athanor v4` llvm-19 data-driven superoptimization, constant-time post-quantum (`ml-kem-768` / `ml-dsa-65`) `dudect` auditing, the **v5.0 outermost-edge hierarchical cavity suite** (`10^65.5b` vacuum, `8,388,608` worlds), **v6.0 zero-subprocess silicon fusion** (`10.9 ms` `1m`-loop daemon, `157.99 gevals/s` gpu dso funnel, `6.56m/s/core` boundary pass-h `softfuzz`, direct binary ir + `76.8%` live-flag dce), and **v7.0 tier-1 `softgrep` silicon extraction** (`c5 t4 w^x` native x86-64 micro-jit, transparent `inotify` + `32 b` `hwm1` unix-socket `softtriadd` daemon, `.gitw.hwm1` `bisect-time`, zero-lut binary golay `[24,12,8]` clone recognition & cross-repo superopt transfer, `31.61 gb/s` avx2 teddy + `50k` `.rib.hwm1` + zero-`zlib` `.sshp`, `40`-reg `100%`-occupancy `219.33 gevals/s` rtx 3070 cuda graph, `10`-tool mcp server, and `35` pure-kernel lean `4.37.1` theorems). Every maintained c11 and cuda file passes `softspace oracle v6/v7 --strict-zero-lut` with zero static lookup tables, zero hot-loop heap allocations, zero fma drift (`-ffp-contract=off` / `--fmad=false`), zero ampere-only `ldgsts` instructions, and `0 b` hot-loop disk writes metered via `/proc/self/io`.

[v7.0 da'at receipt](DAAT_SOFTTRIAD_V7_RECEIPT.md) · [v6.0 da'at receipt](DAAT_SOFTTRIAD_V6_RECEIPT.md) · [v5.0 da'at receipt](DAAT_SOFTTRIAD_V5_RECEIPT.md) · [v4.0 da'at receipt](DAAT_SOFTTRIAD_V4_RECEIPT.md) · [peer review log](PEER_REVIEW_IPR_LOG.md) · [pure-kernel lean 4.37.1 proofs](lean/) · [athanor v4 llvm-19](campaigns/softforge-opt-v4-athanor/) · [audits](audit_results/)

---

## quickstart

Build all c11/openmp engines, the unified `softtriad` cli, v4.0 co-processor, v5.0 outermost-edge engines, constant-time `ml-kem-768`/`ml-dsa-65` auditor, and gcc vs clang++ bit-exact parity checks:

```sh
git clone https://github.com/libdense/softtriad.git
cd softtriad
make all
make verify
```

Optional bare-silicon targets (nvidia `sm_75`/`sm_86` gpu, zero-import `wasm32`, and pure-kernel `lean 4.37.1`):

```sh
make cuda        # portable sm_75 + sm_86 fused cuda graph engines (v4 + v5 outermost, 0 ldgsts, 0 fma)
make wasm        # 1,634-byte zero-import wasm32 core (bin/softtriad_core.wasm)
make lean        # pure-kernel lean 4.37.1 spine (-DwarningAsError=true, 0 sorry, 0 custom axioms)
make install     # install softtriad cli + engines + completions into ~/.local
```

### common commands

```sh
# 1. check local compilers, cpu isa, and /proc/self/io readiness
./bin/softtriad doctor

# 2. run the full v5.0 outermost-edge (10^65.5b / 8.39m worlds) suite
./bin/softtriad outermost

# 3. stateful 8.39m-world meta-cavity tower fuzzer + rg-ipr + t<0 shadow-inverse v3 crash hunter
./bin/softtriad fuzz --stateful-tower

# 4. inter-procedural whole-program 10^65.5b sheaf-ipr + hutter 2x mdl superoptimizer
./bin/softtriad optimize --whole-program
./bin/softtriad optimize --llvm-athanor

# 5. mba de-obfuscation + sheaf-ipr type gluing + cold pure-kernel lean 4.37.1 equivalence proof emitter
./bin/softtriad decompile --prove-equiv --emit-lean /tmp/lifted_equiv.lean
./bin/softtriad decompile build/x86_64_o0_seeds.o --check-equiv -o /tmp/lifted.c

# 6. deterministic backward t<0 secret-leak witness synthesis + pqc dudect audit
./bin/softtriad ct-audit --witness
./bin/softtriad ct-audit

# 7. portable sm_75/sm_86 5-phase cuda graph fuzzers (v4 + v5 outermost 2-level bloom)
./bin/softtriad gpu-fuzz
./bin/softtriad gpu-fuzz --outermost

# 8. v4.0 silicon co-processor + classic n5 fuzzing & 88 b hwm1-sl2 replay
./bin/softtriad coproc
./bin/softtriad fuzz builtin:0 --fast --save-handles /tmp/bug.hwm88
./bin/softtriad replay /tmp/bug.hwm88 --verify-negative-control
```

---

## verified bare-silicon results (v7.0)

All measurements come from live compiled runs on an amd ryzen 5 5600x + nvidia rtx 3070 (`sm_86`) with `0 b` hot disk writes and `-Wall -Wextra -Werror -ffp-contract=off`:

| subsystem | verified capability | measured bare-silicon result | integrity / formal gate |
| :--- | :--- | :--- | :--- |
| **`v7.0 w^x micro-jit`** | `c5 t4 w^x` native x86-64 micro-jit for `dso-ss` real `rdtsc` timing & binary-only `n5` `softfuzz` | **`19.83 us`/cand** (`23,827x` vs 5-`gcc` `dso-ss`, `1,024/1,024` exact parity, `0` `gcc`, `0 b` disk) | strict `rw -> rx` (`0` `rwx`), `v_bad` fallback caught, lean thm `v7_wx_jit_vbad_fallback_sound` |
| **`v7.0 softtriadd` + `.gitw`** | transparent `inotify` + `32 b` `hwm1` `af_unix` daemon + incremental `.gitw.hwm1` `bisect-time` | **`13.98 us`** socket (`6,434x` vs cold cli); **`1.315 us`** `bisect-time` (`5,351x` vs `git log -S`) | `256/256` tamper catch, live `inotify` edit caught, `l1` matches full, truncated vault nc rejected |
| **`v7.0 golay + teddy + rib`** | zero-lut golay `[24,12,8]` clones + `sheaf-ipr` transfer + `128 b/iter` avx2 teddy + `50k` `.rib` + `.sshp` | **`2,325/2,325`** radius-3 heal, `12/12` `sheaf` transfer; **`31.61 gb/s`** avx2 teddy; `50,000` ribbon ok | `256/256` weight-4 deep-hole detect, corrupt `.gz` nc asan-clean (`0` `zlib`), `0` static luts |
| **`v6.0 silicon fusion`** | `audit10k` daemon, zero-compiler `rv32i` dso funnel, `s15` 64-lane swar, direct binary ir + ct audit | **`10.9 ms`** `1m` loops; **`22.1 ns`/cand** dso; **`6.89 gevals/s`** swar cpu; **`0.25 us`** binary ct (`5.78m x`) | `76.8%` dead-flag dce on real elf64, `6.56m/s/core` `softfuzz`, `10`-tool mcp server pass |
| **`gpu-fuzz` (`v4`..`v7`)** | portable `sm_75`/`sm_86` 5-phase fused cuda graphs (`1,572,864` cands / `109.36m` evals) | **`354.82 gevals/s`** (`v4`), **`130.40`** (`v5`), **`157.99`** (`v6`), **`219.33 gevals/s`** (`v7`, **`40` regs `sm_86`**) | bit-exact rtx 3070 == gcc == clang++; `0` `sm_75 ldgsts`; `0` fma; `0` `cudaMemset`; `0 b` stack |
| **`wasm32` + `lean 4.37.1`** | freestanding zero-import webassembly core + pure-kernel formal proof spine | **`3,633 bytes`** (`0` host imports); **35** pure-kernel lean theorems (`v4` + `v5` + `v6` + `v7` + athanor) | `0 sorry`, `0` custom axioms, `0` mathlib, `-DwarningAsError=true`; **`104/104`** verifier gates pass |

---

## architecture & honest scope boundary

All modules adhere strictly to pure-softspace invariants (`n2..n6`, `n1` banned) inside explicit hardware rooflines:

- **outermost hierarchical cavities (`10^65.5b`):** `ScMetaCavityBank2M` (`2.00 mib` l2) + `ScCavityTree16K` (`16 kib` l1d) address `250,000+` regimes x `16,384` limbs (`8,388,608` concurrent worlds) at `0 b` per untouched `n3a=0` vacuum limb, with 2-instruction `o(1)` combined 64-bit bloom reads (`0` fn) and exact 2-level involutory xor unwind (`memcmp == 0`).
- **where big exponents stop:** on unstructured flat random-oracle objectives ($\Delta H_{\text{collapsed}} = 0$), hierarchical bijections remove duplicates and hash tables with zero speedup over brute force. Hutter `2x` mdl (`bits_saved > 2 * delta_bits`) rejects `64/64` uncoupled dummy expansions.
- **strict oracle compliance (`softspace oracle v6 --strict-zero-lut`):** every maintained c11, header, and cuda file passes strict zero-lut auditing (`0` static luts, `0` hot heap/stdio, `0` strict-aliasing punning, `0` fma, `0` `sm_75 ldgsts`, `0 b` hot disk).

---

## repository layout

```text
softtriad/
  assets/               dark/light geometric svg marks
  cli/                  zero-dependency python 3 unified front-end & html reporter
  common/               shared core, v4.0 coproc, v5.0 outermost engines, certified headers
  softfuzz/             n5 cpu fuzzer & portable sm_75/sm_86 cuda graph engines (v4 + v5)
  softdecomp-v3/        elf64 x86-64 lifter, theorem a0 reducer, and zero-lut c11 emitter
  dso-ss/               sandboxed c11 superoptimizer & statistical fwer verifier
  swarm/                1b virtual-agent hydrostatic ipr hybrid swarm coordinator
  wasm/                 zero-import freestanding wasm32 verification core
  lean/                 pure-kernel lean 4.37.1 proof spines (v4 + v5 outermost)
  campaigns/            athanor v4 llvm-19 campaign & softtriad v5.0 mission contract
  verification/         84-gate fail-closed verification harness (verify_softtriad.py)
  audits/               real-world open-source library audit drivers
```

---

## companion projects

- [hyperfactored-ipr](https://github.com/libdense/hyperfactored-ipr) - companion research monograph and `hyperfactor-ipr` bare-silicon substrate
- [softspace-local-ai](https://github.com/libdense/softspace-local-ai) - local 8 gb gpu inference and zero-token silicon verification suite

## license

Apache-2.0. See repository headers and accompanying artifacts for details.
