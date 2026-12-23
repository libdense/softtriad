<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/mark-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/mark.svg">
  <img alt="softtriad" src="assets/mark.svg" width="112">
</picture>

# softtriad

**One zero-dependency c11, portable cuda (`sm_75`/`sm_86`), zero-import webassembly, and pure-kernel lean 4.37.1 systems suite for reversible snapshot fuzzing, elf64-to-c11 binary lifting, sandboxed superoptimization, and constant-time cryptographic auditing.**

Software verification, binary analysis, and compiler optimization usually split across heavy, disconnected toolchains that thrash disk, leak state across runs, or skip formal verification.

`softtriad` (`v4.0`) unifies three core engines (`softfuzz`, `softdecomp`, `dso-ss`) with the `hyperfactor-ipr` v4.0 silicon co-processor (`rv32i` word-law vm, `eqsat-ipr`, `n3a` known-bits, `shadow-inverse v3`, `sheaf-ipr`, `20 b` incremental sealing, and `832`-branch `16 kib` l1d zero-copy cavities), `athanor v4` llvm-19 data-driven superoptimization, and constant-time post-quantum (`ml-kem-768` / `ml-dsa-65`) `dudect` auditing. Every maintained c11 and cuda source file passes `softspace oracle v6 --strict-zero-lut` with zero static lookup tables, zero hot-loop heap allocations, zero fused multiply-add drift (`-ffp-contract=off` / `--fmad=false`), zero ampere-only `ldgsts` instructions, and `0 b` hot-loop disk writes metered directly via `/proc/self/io`.

[v4.0 da'at receipt](DAAT_SOFTTRIAD_V4_RECEIPT.md) · [peer review log](PEER_REVIEW_IPR_LOG.md) · [pure-kernel lean 4.37.1 proofs](lean/SoftTriadV4Proofs.lean) · [athanor v4 llvm-19 campaign](campaigns/softforge-opt-v4-athanor/) · [audits](audit_results/)

---

## quickstart

Build all c11/openmp engines, the unified `softtriad` cli, the v4.0 silicon co-processor, constant-time `ml-kem-768`/`ml-dsa-65` auditor, and gcc vs clang++ bit-exact parity checks:

```sh
git clone https://github.com/libdense/softtriad.git
cd softtriad
make all
make verify
```

Optional bare-silicon targets (nvidia `sm_75`/`sm_86` gpu, zero-import `wasm32`, and pure-kernel `lean 4.37.1`):

```sh
make cuda        # portable sm_75 + sm_86 fused cuda graph engine (0 ldgsts, 0 fma, 0 b stack)
make wasm        # 1,488-byte zero-import wasm32 core (bin/softtriad_core.wasm)
make lean        # pure-kernel lean 4.37.1 spine (-DwarningAsError=true, 0 sorry, 0 custom axioms)
make install     # install softtriad cli + engines + completions into ~/.local
```

### common commands

```sh
# 1. check local compilers, cpu isa, and /proc/self/io readiness
./bin/softtriad doctor

# 2. run the v4.0 silicon co-processor (rv32i vm, eqsat-ipr, n3a, shadow-v3, sheaf-ipr, l1 seal)
./bin/softtriad coproc

# 3. run portable sm_75/sm_86 5-phase cuda graph fuzzer (or bit-exact cpu parity fallback)
./bin/softtriad gpu-fuzz

# 4. audit constant-time ml-kem-768 & ml-dsa-65 kernels (nist kats + dudect welch t-test)
./bin/softtriad ct-audit

# 5. inspect and lift an x86-64 elf64 binary into clean c11 with differential equivalence check
./bin/softtriad inspect build/x86_64_o0_seeds.o
./bin/softtriad decompile build/x86_64_o0_seeds.o --check-equiv -o /tmp/lifted.c

# 6. run n5 zero-copy snapshot fuzzing and deterministically replay an 88 b hwm1-sl2 handle
./bin/softtriad fuzz builtin:0 --fast --save-handles /tmp/bug.hwm88
./bin/softtriad replay /tmp/bug.hwm88 --verify-negative-control

# 7. superoptimize a c11 function via sandboxed dso-ss or athanor v4 llvm-19 passes
./bin/softtriad optimize target.c --func my_kernel --patch
./bin/softtriad optimize --llvm-athanor
```

---

## verified bare-silicon results (v4.0)

All measurements below come from live compiled runs on an amd ryzen 5 5600x + nvidia rtx 3070 (`sm_86`) with `0 b` hot disk writes and `-Wall -Wextra -Werror -ffp-contract=off`:

| subsystem | verified capability | measured bare-silicon result | integrity / formal gate |
| :--- | :--- | :--- | :--- |
| **`softfuzz` (cpu + gpu)** | reversible `n5` snapshot fuzzing & portable `sm_75`/`sm_86` 5-phase fused cuda graph | **353.64 gevals/s** (`109.36m` evals in `0.309 ms` gpu); `0 b` stack/spills, `0` `cudaMemset` | bit-exact `0x08a607f60b907031` across rtx 3070 == gcc == clang++; `0` `sm_75 ldgsts`; `0` fma |
| **`softdecomp-v3.2`** | elf64 x86-64 binary-to-c11 lifting + theorem `a0` contraction | **3.638x** native compute geomean speedup across `k1..k6` (`> 3.5x` gate); zero static luts | `0` differential errors across lifted c11 vs original elf64; stripped `/bin/true` `-Werror` clean |
| **`dso-ss` + `athanor v4`** | sandboxed c11 & llvm-19 data-driven superoptimization (`extract -> apply`) | **-65.9%** `llvm-mca-19` `znver3` cycles (`1,962 -> 669`, `2.93x`); **1.107x** runtime vs `clang-19 -O3` | `128/128` 1-bit `hwm1` rule tamper refusal; `0` hardcoded matchers; `40` athanor lean theorems |
| **`softtriad coproc`** | `l4` `rv32i` vm (`7.3 kib` l1d), `f3` `eqsat-ipr`, `f2` `n3a` + `shadow-v3`, `f1` `sheaf-ipr`, `l1` `20 b` seal | `10.1 ns` rv32 hit; `0.30 ns` `2^64` `n3a` proof; `1.11 us` `shadow-v3` (`12/12`); `42 ns` `sheaf` splice; `28 ns` `l1` seal (**10,825x–21,075x**); `4.5 ns`/fork (`831` branches in `16 kib`) | `3/3` rv32 traps; `256/256` bus tamper; `128/128` seal tamper; `64/64` hutter `2x` mdl dummy reject; exact `n5` rollback |
| **`ct-audit` (`ml-kem`/`ml-dsa`)** | zero-lut algebraic constant-time pqc ntt (`avx2` + scalar) & `dudect` leak check | **2.259x** `ml-kem-768` & **1.464x** `ml-dsa-65` ntt speedup; `127.3 us` decaps; `dudect |t| = 0.637` | `selfcheck_ok: true`; leaky negative control caught at `|t| = 50.035`; bit-exact `0xbf670a4d30c79c08` |
| **`wasm32` core** | freestanding zero-import webassembly verification kernel (`wasm/softtriad_core_wasm.c`) | **1,488 bytes** total binary size | **`0` host imports**; node.js `WebAssembly.Instance` `st_wasm_selfcheck() == 1` |
| **`lean 4.37.1` spine** | formal verification (`lean/SoftTriadV4Proofs.lean` + athanor lean modules) | **4/4** core v4.0 theorems + **14/14** pure athanor theorems (`-DwarningAsError=true`) | `0 sorry`, `0` custom axioms, `0 native_decide`, `0` mathlib |

---

## architecture

All modules adhere strictly to pure-softspace invariants (`n2..n6`, `n1` banned) inside explicit hardware rooflines:

- **zero-copy reversible cavities (`n2` / `n5`):** `ScCavityHybrid16K` packs `64` cache-line hubs and `768` micro-leaves (`832` concurrent branches) inside exact `16,384 b` l1d with `o(1)` cumulative-bloom reads and involutory xor rollback (`memcmp == 0`).
- **known-bits & algebraic inversion (`n3a` / `shadow-inverse v3`):** proves `2^64` state-space safety disjointness in sub-nanosecond register logic and algebraically inverts 64-bit bit-mixing guards without external smt solvers.
- **incremental sealing & authenticated framing (`l1` / `hwm1`):** `20 b` unpadded sparse seal patches update 1 mib carrier slabs in ~`28 ns` (`10,000x+` faster than full re-sealing) while rejecting `128/128` single-bit corruptions; the `32 b` `1`-byte opcode `hwm1` bus rejects `256/256` single-bit frame flips.
- **transactional multi-module gluing (`sheaf-ipr` / `eqsat-ipr`):** validates global `h^1 == 0` abi compatibility in `o(deg)` time with automatic `n5` rollback on abi cocycles, paired with l1d congruence-closure ir simplification.
- **strict oracle compliance (`softspace oracle v6 --strict-zero-lut`):** every maintained c11, header, and cuda source file is audited to enforce zero static luts, zero hot heap/stdio calls, zero strict-aliasing punning, and strict portability guards.

---

## repository layout

```text
softtriad/
  assets/               dark/light geometric svg marks
  cli/                  zero-dependency python 3 unified front-end & html reporter
  common/               shared core, hwm1/n5 primitives, and v4.0 silicon co-processor
  softfuzz/             n5 zero-copy cpu fuzzer & portable sm_75/sm_86 cuda graph engine
  softdecomp-v3/        elf64 x86-64 lifter, theorem a0 reducer, and zero-lut c11 emitter
  dso-ss/               sandboxed c11 superoptimizer & statistical fwer verifier
  swarm/                1b virtual-agent hydrostatic ipr hybrid swarm coordinator
  wasm/                 zero-import freestanding wasm32 verification core
  lean/                 pure-kernel lean 4.37.1 proof spine (SoftTriadV4Proofs.lean)
  campaigns/            athanor v4 llvm-19 superoptimization & constant-time pqc campaign
  verification/         74-gate fail-closed verification harness (verify_softtriad.py)
  audits/               real-world open-source library audit drivers
```

---

## companion projects

- [hyperfactored-ipr](https://github.com/libdense/hyperfactored-ipr) - companion research monograph and `hyperfactor-ipr` bare-silicon substrate
- [softspace-local-ai](https://github.com/libdense/softspace-local-ai) - local 8 gb gpu inference and zero-token silicon verification suite

## license

Apache-2.0. See repository headers and accompanying artifacts for details.
