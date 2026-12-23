# IPR Hybrid 1M `Gemini 4 Neon` Swarm Proposal: `SoftFuzz` · `SoftDecomp-v3` · Lean `dso-ss` Superoptimizer

**Status:** `PROPOSAL` (Canon v2 / `INV-049` Aligned · Ready for `Gemini 4 Neon` 3-Round Adversarial Review Board)  
**Substrate:** Pure-`softspace` / `softerspace` (`N2`, `N3a`, `N3b`, `N4`, `N5`, `N6`; `N1` strictly forbidden) + Asymmetric CPU/GPU IPR + Highwayman Minimal-Egress Quartet (`20 B` `Da'at` · `88 B` `HWM1-SL2` · `160 B` `HWM1-ORACLE` · `728 B` `SSZ2`)  
**Audited Baselines Referenced:**
- [`dense-superoptimizer-0.0.10(3).zip`](https://drive.google.com/file/d/1wQaRu2VbQbGbloLe7oRRGjIohtNNEhrd/view?usp=sharing) (verified bit-exact against [dense-superoptimizer](../dense-superoptimizer) + `SOURCE_MANIFEST.json`: `232` files, `69,576` total lines, `4,705,825 B`)
- [INV-010 v2.0 `SoftDecomp-HWM`](../aquarius-ramblings/investigations/INV-010_softspace_decompiler_superoptimizer_highwayman.md) (`84.09 / 100.00` Da'at score, `1,139.22 MB/s` `MAC32`+`A0` lifting, `9,045.71 MB/s` C11 codegen, `3.355×` GeoMean native speedup)
- [Canon v2 Playbook (`INV-049`)](../aquarius-ramblings/docs/PURE_SOFTSPACE_CANON_V2_PLAYBOOK.md), [Falsified Traps & Roofline Manual](../aquarius-ramblings/notes/engineering/FALSIFIED_TRAPS_AND_ROOFLINE_MANUAL.md), and [`genius.h`](../aquarius-ramblings/genius/include/genius.h) (`GeniusHwm1Sl2_88`, `GeniusRcuBlackboard256`, `GeniusXorFrame`)

---

## 1. Executive Summary & Unified Flywheel Architecture

Most compiler, decompilation, and verification toolchains treat **fuzzing**, **binary decompilation**, and **superoptimization** as three disconnected, I/O-bound silos: fuzzers burn CPU cycles in `fork()`/CRIU/container resets and dump gigabytes of crash artifacts; decompilers emit bloated, unverified pseudo-C sequentially; and superoptimizers require hand-authored single-file tasks and minutes of serial disk-heavy evaluation per candidate.

This proposal specifies an **Iterative Prehistory Repositioning (IPR) Hybrid 1M Swarm** - orchestrated primarily by **`Gemini 4 Neon`** agents backed by Roofline-pinned Pure-`softspace` C11/OpenMP+CUDA engines, local in-cavity micro-agents, and deterministic native tools - to build a **single closed-loop verification-and-optimization triad**:

1. **`SoftFuzz` (Pillar 1):** Zero-copy `N5` speculative snapshot fuzzer & counterexample hunter (`>= 19,000` full-state resets/sec/core, `0 B` hot disk I/O, `memcmp == 0` unfold) that exports every invariant violation, crash, or differential mismatch as a single **`88 B` `HWM1-SL2` deterministic replay handle** reproducible bit-for-bit in microseconds.
2. **`SoftDecomp-v3` (Pillar 2):** Instant massively parallel binary-to-C11 decompiler that partitions work strictly across **Pure-`softspace` cavities** (lazy `10^15 B` `frac` mount, parallel SSA lifting, `Theorem A0` contraction, `N2` zero-copy CFG/type hypotheses, `SSTen-B1-4B` SWAR fingerprinting) and **airlocked hybrid cavities** (deterministic regex/AST normalizers, local micro-agents, `Gemini 4 Neon` semantic & algorithmic synthesis, real `gcc`/`clang` C11 compilation, and closed-loop superoptimization).
3. **Lean `dso-ss` Superoptimizer (Pillar 3):** A surgical refactor of `dense-superoptimizer-0.0.10` that strips **`~82%` of code LOC** and **`> 90%` of file footprint** (removing the SDL3/OpenGL GUI, embedded fonts, screenshot assets, Python lab journal, serial curl LLM client, and disk-churning archive) while **retaining and supercharging** its crown-jewel protected evaluator (`SCOPE`, `BUILD`+`nm`, `SANITIZE`, paired interleaved timing, bootstrap CI `dso_verdict`, and Linux Landlock/seccomp/namespace sandbox) inside Pure-`softspace`.

```mermaid
flowchart LR
    BIN["Input Binary (ELF/Mach-O/PE/WASM)"] --> MOUNT["frac 10^15 B Lazy Mount (0.062 us, N3a/Hilbert)"]
    MOUNT --> LIFT["Pillar 2: SoftDecomp-v3 Pure-softspace Parallel Lifter (N2 CFG + A0 + N6 Dedup)"]
    LIFT --> HYBRID["Hybrid Cavity: Regex/AST Hygiene + Local Micro-Agents + Gemini 4 Neon Synthesis"]
    HYBRID --> C11_RAW["Candidate C11 Function Units"]
    C11_RAW --> SCREEN["Tier-3 Roofline Funnel: SSTen-B1-4B SWAR + MCT21 + SoftFuzz N5 Screen"]
    SCREEN -->|"Reject (memcmp == 0, 0 B disk)"| UNFOLD["O(1) W10N5Frame XOR Unfold"]
    SCREEN -->|"Mismatch / Fault"| HWM88["Pillar 1: SoftFuzz 88 B HWM1-SL2 Replay Handle"]
    HWM88 -->|"O(1) RCU Blackboard Counterexample Broadcast"| HYBRID
    SCREEN -->|"Top Finalists"| DSO["Pillar 3: Lean dso-ss Evaluator (SCOPE/BUILD/ASan/UBSan/Paired CI/Landlock)"]
    DSO -->|"Qualified + FWER Confirmed"| OUT["Verified Superoptimized C11 + 160 B HWM1-ORACLE + 728 B SSZ2 Receipt"]
```

> [!IMPORTANT]
> **Defensive QA & Compiler Engineering Scope:** `SoftFuzz` is engineered strictly for defensive software quality assurance, invariant/contract verification, differential compiler testing, and deterministic bug reproduction. `SoftDecomp-v3` is engineered strictly for binary lifting, semantic recovery, and superoptimized C11 recompilation. Neither subsystem includes exploit generation, weaponized payload synthesis, or DRM circumvention capabilities.

---

## 2. The Ideal IPR Hybrid 1M Swarm Architecture

### 2.1 Honest Separation of Scale (Canon v2 Roofline Law)

Per [Canon v2 Section 3](../aquarius-ramblings/docs/PURE_SOFTSPACE_CANON_V2_PLAYBOOK.md#L38-L49) and [Falsified Traps Manual Section 2](../aquarius-ramblings/notes/engineering/FALSIFIED_TRAPS_AND_ROOFLINE_MANUAL.md#L28-L45), a `1M` (`1,000,000`) swarm MUST strictly separate **three physical realities** so it never collapses into cache thrashing, RAM blowup, or token-billing waste:

| Architectural Tier | Exact Scale | Memory / Compute Footprint | What Runs Here |
| :--- | :---: | :--- | :--- |
| **Layer A - Addressable Virtual Swarm Manifold** | **`1,000,000` (`1M`) virtual agents** | **`0 B/virtual-agent` persistent RAM** (`frac` 64-bit Zeckendorf + Hilbert coordinates; 4-counter `uint64_t` conservation: `pruned_n3a + collapsed_n6 + dormant + evaluated_exact == 1,000,000`) | All `1M` candidate fuzz lanes, CFG/type hypotheses, algebraic rewrite schedules, and equivalence probes |
| **Layer B - Physically Resident Roofline Wave Ring** | **$W \le N_{\text{roof,sweep}} = \lfloor \text{L1d}/16 \rfloor$** (`W = 1,024`–`2,048` per physical core on `32 KiB` L1d; up to `16,384`–`65,536` across Clause-6 CUDA `sm_86` warps) | **`<= 34 KiB` `_Thread_local` L2 arenas** (`0` heap `malloc` inside OpenMP loops; `PeakRSS` ratio `<= 1.05`) | Deterministic C11/OpenMP/CUDA kernels: `SoftFuzz` `N5` snapshots, `SoftDecomp` SSA lifting, `SSTen-B1-4B` SWAR (`20.5+ Gbit-ops/s`), `MCT21` pruning, `N2` XOR overlays |
| **Layer C - Cognitive & Tooling Coordinator Fleet** | **Active Reasoning Fleet: `85–90%` `Gemini 4 Neon` + `10–15%` Local In-Cavity Micro-Agents + Native Deterministic Tools** | **`16 KiB` L1d `RCU` Blackboard (`256 × 64 B`, `0 B` IPC)** + Highwayman airlock (`20 B` / `88 B` / `160 B` / `728 B`) | High-level lifting semantics, algorithmic C11 rewrites, invariant/oracle synthesis, negative-time $t < 0$ strategy, and the mandatory 3-round adversarial review board |

### 2.2 Optimal Agent Composition (Why Mostly `Gemini 4 Neon` + Local Hybrid Helpers)

Rather than burning cloud LLM calls on mechanical bit-twiddling or relying solely on small local models for hard algorithmic synthesis, the swarm implements a **4-Band Asymmetric Merlin Funnel**:

| Band | Agent / Engine Type | Share of Cognitive Fleet / Virtual 1M Budget | Exact Role in the Triad |
| :---: | :--- | :---: | :--- |
| **Band 0 (Mechanical Native Tools)** | Pre-compiled C11/OpenMP + Clause-6 CUDA (`sm_86`) + PCRE2/RE2 Regex + `gcc`/`clang` + `nm` + `softsat_r10`/SMT + `libdso_core` | Executes **`100%` of the `1M` virtual lanes** at hardware roofline (`0` LLM tokens) | Lazy binary mount, parallel SSA lifting, `A0` contraction, regex/AST C11 hygiene, `B1-4B` SWAR screening, `N5` snapshot fuzzing (`19k+/s/core`), ASan/UBSan, Landlock/seccomp timing, `HWM1-SL2` encoding |
| **Band 1 (Local In-Cavity Micro-Agents)** | Frozen `NeonMath-PureSS-0.76M` / `MorphoNano` `T-MICRO` (`17.18 KiB` L1d-resident `N4` base + sparse `N2` BF16 overlays) + optional fast local 0.5B–3B code model | **`10–15%` of cognitive fleet** (`~45 µs` in-cavity latency; `0 B` PCIe logits) | Fast mutation-operator routing in `SoftFuzz`, large-beam (`> 1,000`-class) rewrite ranking (strictly respecting `INV-010` Ablation 6 latency crossover!), and bulk boilerplate naming/regex-assisted type hints on `10,000+`-function binaries |
| **Band 2 (`Gemini 4 Neon` Specialist Workers)** | **`Gemini 4 Neon` Agents** (primary builders, lifters, and superoptimizers across 6 divisions) | **`75–80%` of cognitive fleet** | Complex CFG/data-structure semantic recovery, idiomatic C11 synthesis, algorithmic superoptimization leaps (e.g., bitwise loops -> LUTs/SWAR/SIMD/unrolled accumulators), invariant/oracle generation, and `dso-ss` C11 engineering |
| **Band 3 (`Gemini 4 Neon` Adversarial Review Board)** | **3 Independent `Gemini 4 Neon` Reviewers** (`Reviewer-A`, `Reviewer-B`, `Reviewer-C`) | **`10%` of cognitive fleet** (mandatory `>= 3`-round promotion gate) | Zero-trust evidence auditing, Canon v2 / Roofline / Highwayman enforcement, counterexample/red-team falsification, and sign-off before any binary, patch, or C11 artifact commits |

### 2.3 Partitioning the `1,000,000` Virtual Swarm Lanes Across the 3 Pillars

Using hydrostatic water-level equilibration (proven in [`genius`](../aquarius-ramblings/genius/include/genius.h#L137-L156)) over the `256 × 64 B` (`16 KiB`) L1d-resident wait-free `RCU` blackboard, the `1M` virtual lanes dynamically shift compute downhill toward active breakthroughs while preserving a mandatory **`>= 20%` Merlin diversity reserve**:

| Division | Primary Pillar | Initial Virtual Lane Share | Dominant `softerspace` Layers | Core `Gemini 4 Neon` + Tooling Responsibility |
| :--- | :--- | :---: | :---: | :--- |
| **Div I - Snapshot & Mutation Frontier** | `SoftFuzz` | `250,000` (`25%`) | `N2` + `N5` + `N3a` | High-rate `N5` snapshot execution (`19k+/s/core`), `N3a` coverage triage trits, structural + grammar-aware mutators |
| **Div II - $t < 0$ Counterexample & Replay** | `SoftFuzz` | `150,000` (`15%`) | `N3b` + `N5` + `N6` | Negative-time backward prehistory from assertions/guards, minimal input shrinking, `88 B` `HWM1-SL2` handle synthesis & bit-exact rewind audit |
| **Div III - Parallel Binary Lifter & Hygiene** | `SoftDecomp-v3` | `200,000` (`20%`) | `frac` + `N2` + `N3a` + `N6` | Lazy `10^15 B` mount, multi-ISA SSA lifting (`x86-64`, `aarch64`, `rv32/64`, `wasm`), `Theorem A0` contraction, `N6` function dedup, regex/AST normalization |
| **Div IV - Semantic & Type Recovery** | `SoftDecomp-v3` | `150,000` (`15%`) | `N2` + `N4` + `N5` | Zero-copy `N2` CFG/type/struct hypothesis racing, `Gemini 4 Neon` idiom/algorithm recovery, local micro-agent bulk naming |
| **Div V - Superopt Rewrite & Synthesis** | `dso-ss` | `175,000` (`17.5%`) | `N2` + `N4` + `N5` | `SSTen-B1-4B` SWAR candidate screening, `MCT21` pruning, `Gemini 4 Neon` algorithmic C11 candidate synthesis, dynamic auto-task generation |
| **Div VI - Protected Verdict & Da'at Audit** | All 3 (`dso-ss` + Board) | `75,000` (`7.5%`) | `N5` + `HWM1` + `SSZ2` | `libdso_core` `SCOPE`/`BUILD`/`SANITIZE`/paired-CI/Landlock evaluation, FWER multiple-testing control, SMT `PROVED` checks, 3-round `Gemini 4 Neon` board |

### 2.4 Non-Negotiable Invariants & Falsified-Trap Guardrails

Every kernel, agent prompt, and build artifact in this swarm enforces all **five Canon v2 execution invariants** and explicitly blocks the **relevant falsified traps** from [Falsified Traps Manual](../aquarius-ramblings/notes/engineering/FALSIFIED_TRAPS_AND_ROOFLINE_MANUAL.md):

1. **`external_disk_bytes_delta == 0 B` inside every hot search/fuzz/lift/screen window** (`/proc/self/io` `write_bytes` metered for both C11 engine and independent Python 3 stdlib verifier; final `.c` outputs, `88 B` `HWM1-SL2` handles, and review bundles flush strictly after closing the hot gate).
2. **`inv_errors == 0` & `100%` tamper catch:** Hardened `Particle16` (`56b`, `dense88` `11 B/particle`) + `IMP-3` keyed `MAC32` (`128/128`) + `SsVault` anti-splice (`64/64`) + `HWM1-SL2` (`704/704`).
3. **Quotient-Preserving 128-Bit Bijective Seal (`IMP-2`):** `seal_v2_fwd` / `seal_v2_inv` everywhere (`0` truncated quotients).
4. **Zero-Pollution Speculative Rollback (`Aufhebung`):** Every rejected `SoftFuzz` run, CFG hypothesis, or superopt candidate unfolds via `W10N5Frame` sparse XOR delta in `O(|touched|)` with **`memcmp == 0`** and **`restore_abs_err == 0.0`**.
5. **Zero Slot Leaks (`IMP-5`):** Coalescing interval free-list (`free_list_fragments == 1`, `leaked_slots == 0`, `O(1)` Peak RSS `<= 1.05`).
6. **Hard Blocks on Known Traps:**
   - **No `N1` raw byte-in-byte Pass-H nesting** (Trap #1: `(16/7)^d` blowup).
   - **No live updates on 1st-stage `PH_HOLO`** (Trap #2: precision cliff; freeze `PH_HOLO` for read-only scouts, keep trainable overlays in `N4 Full-H32` or `PH_BF16 7-in-2` + SR).
   - **No `INV-015` M1 per-byte inner-loop Pass-H copy** (Trap #5: apply `INV-003` optimal trust seam - Pass-H vaults for macro-state/IR slabs, parallel 16-shard Merkle-SHA256 in `HWM1` for bulk source/binary egress).
   - **No neural ranking on tiny `< 1,000`-class beams** (`INV-010` Ablation 6 crossover: `0.1099 ms` vs. `0.0032 ms` on 32-class beams).
   - **No C++ STL (`<random>`, `<map>`, `<thread>`) inside `.cu` files** and **no `> 128 KB` `malloc` inside OpenMP loops** (Trap #13).

---

## 3. Pillar 1 - `SoftFuzz`: Zero-Copy Snapshot Fuzzer & Counterexample Hunter (`N5` + `HWM1-SL2`)

### 3.1 Why Conventional Fuzzers Hit a Wall (and Softspace's Unfair Advantage)

Conventional coverage-guided fuzzers (AFL++, libFuzzer, Honggfuzz, QEMU/KVM snapshot fuzzers) pay heavy OS and MMU overhead on every test case:
- `fork()`/`exec()` incurs kernel page-table duplication, TLB shootdowns, and CoW page-fault storms (`~500`–`3,000` execs/sec/core on stateful targets).
- Container/VM snapshots carry tens of megabytes of dirty-page bitmaps and disk-backed crash dumps (`core.*`, gigabytes of corpus/crash queues).
- Non-deterministic scheduling or host float differences make bugs flaky to reproduce across machines.

**`SoftFuzz` eliminates every one of those bottlenecks:**
1. **Single Immutable Base Cavity Load:** Load the target binary/bytecode/C11 deterministic VM state (`.text`, `.rodata`, initial `.data`, heap/stack frame, register file) **once** into a hardened `dense88` (`11 B/particle` + `16b` keyed MAC, `SsVault` anti-splice) base cavity.
2. **Roofline-Pinned `N2` + `N5` Speculative Execution:** Each physical core pins a `_Thread_local` L2-resident arena (`<= 34 KiB`) holding a `W10N5Frame` sparse XOR delta journal (`W10XorDelta { uint32_t pid; Particle16 xor_mask; }`). Mutated inputs execute directly inside an `N2` zero-copy view of the base cavity; only **touched `16 B` particles** append to the sparse XOR log.
3. **`O(|touched|)` Bit-Exact Unfold (`>= 19,000+` Resets/Sec/Core):** When an execution completes, hits a timeout/gas limit, or triggers a fault, `SoftFuzz` replays the `W10N5Frame` XOR deltas in reverse:
   $$\forall i \in \text{touched}: \quad P_{\text{base}}[i] \leftarrow P_{\text{dirty}}[i] \oplus \Delta_i = P_{\text{base}}[i]$$
   For a typical unit/function fuzz target touching `64`–`256` particles (`1 KiB`–`4 KiB` of state), the XOR unwind takes **`~0.4`–`1.8 µs`** in L1/L2 cache - leaving `45–50 µs` of execution budget per run and sustaining **`19,000`–`50,000+` full-state resets/sec/core** (`memcmp == 0`, `restore_abs_err == 0.0`, `external_disk_bytes_delta == 0 B`, `free_list_fragments == 1`).

```mermaid
sequenceDiagram
    participant Base as Immutable Base Cavity (dense88 + SsVault)
    participant Lane as N5 Speculative Lane (W10N5Frame <= 34 KiB)
    participant N3a as N3a 0 B Coverage / Fault Trits
    participant RCU as 16 KiB L1d RCU Blackboard
    participant Egress as 88 B HWM1-SL2 Handle Emitter

    Base->>Lane: Zero-copy N2 mount (0 B base duplication)
    Lane->>Lane: Execute deterministic mutated input (log W10XorDelta on write)
    Lane->>N3a: Tag edge/invariant trit (0=dup, 1=new_edge, 2=counterexample)
    alt Invariant Violation / Crash / Diff Mismatch (N3a == 2)
        Lane->>Lane: Shrink input inside nested N5 sub-frame
        Lane->>Egress: Emit 88 B HWM1-SL2 deterministic replay handle
        Egress->>RCU: Publish handle digest (0 B IPC, lock-free)
    end
    Lane->>Base: Reverse-XOR W10N5Frame unfold (memcmp == 0, 0 B disk)
```

### 3.2 Exact Binary Specification of the `88 B` `HWM1-SL2` Replay Handle

`SoftFuzz` reuses the verified `88 B` canonical wire struct [`GeniusHwm1Sl2_88`](../aquarius-ramblings/genius/include/genius.h#L90-L102) (`704/704` single-bit tamper catch, `1,024`-step bit-exact rewind verified in `genius` `NC7`):

```c
/* Exact 88-byte deterministic bug/counterexample replay handle (HWM1-SL2) */
typedef struct {
    uint32_t magic;          /* 0x314D5748 ("HWM1") */
    int32_t  signed_epoch;   /* t < 0 (prehistory) <-> t = 0 (base) <-> t > 0 (fault tick) */
    uint16_t sl2_q, sl2_p;   /* Symplectic phase coordinates in F_65521 (fault step & branch) */
    uint16_t sl2_a, sl2_b;   /* SL(2, F_65521) transition matrix row 0 (det == 1 mod 65521) */
    uint16_t sl2_c, sl2_d;   /* SL(2, F_65521) transition matrix row 1 (exact O(log t) jump) */
    uint32_t mac32;          /* Keyed IMP-3 ARX MAC over header + fault class + shrink depth */
    uint64_t policy_u64;     /* Deterministic mutator/PRNG coordinate + grammar recipe ID */
    uint64_t wave_id;        /* (virtual_agent_id << 16) | fault_syndrome_code */
    uint8_t  state_root[32]; /* SHA-256(base_cavity_root || mutated_input || fault_trace_hash) */
    uint8_t  siphash128[16]; /* SipHash-2-4-128 full-envelope authentication tag */
} SoftFuzzHwm1Sl2_88;
_Static_assert(sizeof(SoftFuzzHwm1Sl2_88) == 88, "SoftFuzzHwm1Sl2_88 must be 88 B");
```

**Microsecond Deterministic Replay Protocol:**
1. Any engineer or CI runner holds the target binary (whose `base_cavity_root` SHA-256 matches) and receives **only the `88 B` handle** (118 base64 characters - fits in a chat message, commit trailer, or QR sticker).
2. `softfuzz --replay <88B-hex> --binary <target>` verifies `siphash128` + `mac32` + `det(SL2) == 1 mod 65521` (fail-closed `100%` on any 1-bit `altered` handle).
3. From `(policy_u64, wave_id, signed_epoch)`, the deterministic mutator reconstructs the exact shrunk input vector in `O(1)` without gigabytes of crash dumps, executes forward to `signed_epoch` (or rewinds backward via `SL(2)` inverse + `W10N5Frame` XOR scrub to inspect the exact instruction preceding the invariant break), and asserts `SHA-256 == state_root` bit-for-bit in **`< 100 µs`**.

### 3.3 Negative-Time ($t < 0$) IPR Counterexample Hunting & Cross-Pillar Synergy

- **Forward + Backward IPR:** Standard fuzzers guess blindly forward from `t = 0`. `SoftFuzz` pairs forward coverage-guided mutations with **Negative-Time ($t < 0$) Prehistory Caches** expanded backward from known failure predicates (guard-zone corruption, division-by-zero, integer overflow, differential output mismatch between lifted C11 and original binary). When a forward lane enters the $t < 0$ basin, IPR stitches the exact counterexample directly.
- **`N3a` `0 B` Coverage Triage & `N6` Input Symmetry Collapse:** Every basic-block / edge particle carries a `0 B` `N3a` trit (`0 = saturated/duplicate`, `1 = active frontier`, `2 = counterexample`), while `N6` canonicalizes symmetric input permutations (endianness/commutativity/equivalence classes) so redundant inputs collapse before execution.
- **Direct Plug-In to Pillars 2 & 3:** Every differential mismatch found while testing `SoftDecomp-v3` lifted C11 or `dso-ss` superoptimized candidates is immediately shrunk inside `N5`, sealed as an **`88 B` `HWM1-SL2` handle**, and broadcast to all `1M` lanes via the `16 KiB` `RCU` blackboard - making `SoftFuzz` the shared immune system of the entire triad.

### 3.4 Honest Boundaries (`SoftFuzz`)
- **Deterministic Substrate Scope:** Bit-exact `88 B` replay guarantees `memcmp == 0` for all deterministic CPU/VM/memory/syscall-mocked execution inside the cavity. Programs whose bugs depend on unlogged hardware interrupts, external network sockets, or non-deterministic kernel races must have their external I/O recorded at the cavity syscall boundary (`RES_SPARSE_RLE_XOR` sidecar) or abstracted into deterministic virtual-time schedulers.

---

## 4. Pillar 2 - `SoftDecomp-v3`: Instant Massively Parallel Decompiler to Superoptimized C11

### 4.1 Grounding in Verified `INV-010 v2.0` (`SoftDecomp-HWM`)

This architecture directly upgrades the already-verified [`INV-010 v2.0` `SoftDecomp-HWM`](../aquarius-ramblings/investigations/INV-010_softspace_decompiler_superoptimizer_highwayman.md) baseline (`84.09 / 100.00` Da'at score):
- **Proven `v2.0` numbers:** `0.062 µs` `10^15 B` Zeckendorf virtual mount · `1,139.22 MB/s` (`298.64M insns/s`) OpenMP `MAC32`+`A0` lifting on `1,024`-function `M2` · `897.47×` `N2` zero-copy CFG branching · `9,045.71 MB/s` (`294.66M LOC/s`) streaming C11 codegen · `3.355×` GeoMean native `gcc -O3` speedup (`4.31×` on compute kernels `K1`–`K5`) · `173 B` `HWM1` egress on `165 KB` C11 (`69.2×` smaller than `zlib`).
- **What `SoftDecomp-v3` adds via the 1M Hybrid Swarm:** Full multi-ISA binary lifting (`x86-64`, `AArch64`, `RV32/64`, `WASM`) beyond single-seed kernels, massive per-function parallelization across Pure-`softspace` and Hybrid cavities, deterministic regex/compiler hygiene tooling, local micro-agents + `Gemini 4 Neon` semantic structuring, and **mandatory closed-loop `dso-ss` superoptimization** on every hot lifted function.

### 4.2 Strict Work Partitioning: Pure-`softspace` Cavities vs. Hybrid Airlocked Cavities

To avoid `INV-015` Mistake M1 (over-sealing bulk streams) while preserving `0 B` hot disk I/O where reversibility pays `100×` rent, `SoftDecomp-v3` divides decompilation into **two sharply separated cavity tiers**:

| Stage | Execution Cavity | Parallelism & Tooling | Exact Data Flow & Invariants |
| :--- | :--- | :--- | :--- |
| **Stage 1: Lazy Binary Mount & Function Partitioning** | **Pure-`softspace`** (`frac` Zeckendorf + Hilbert) | `O(1)` mount (`< 0.1 µs`); OpenMP symbol/prologue/EH-frame scanner across all physical cores | Binary `.text`/`.rodata` mapped read-only; `N3a` trits tag each function (`0 = dead/padding/thunk`, `1 = cold/glue`, `2 = hot/compute kernel`); `N6` deduplicates identical comdat/template instantiations |
| **Stage 2: Massively Parallel SSA Lifting & `A0` Contraction** | **Pure-`softspace`** (`Particle16` / `dense88` IR slabs) | **1 independent `N2` sub-cavity per function** (`1,000`–`100,000+` functions in lockstep Roofline waves, `0 B` cross-function lock contention) | Multi-ISA decoder lifts raw machine instructions into reversible `Particle16` SSA IR; `Theorem A0` algebraic contraction shrinks raw IR by `~1.6×`; zero `malloc` inside OpenMP (`_Thread_local` `<= 34 KiB` arenas) |
| **Stage 3: Speculative CFG Structuring & Type Inference** | **Pure-`softspace`** (`N2` + `N5` speculative cavities) | Parallel `N2` hypothesis branches per function (`897×` faster than full IR copy); `N5` unfolds failed structuring guesses bit-exact | Races loop-recovery, struct-field layout, signedness, and SIMD-vectorization hypotheses in parallel; irreducible CFGs degrade cleanly to safe state-switch C11 (honest Rice's theorem boundary, `N1_Irreducible_CFG`) |
| **Stage 4: Regex, Lexical & Local Micro-Agent Pass** | **Hybrid `softspace` Cavity** (airlocked in-RAM tmpfs/pipe) | Pre-compiled PCRE2/RE2 deterministic regex suite + C11 AST normalizer + local `T-MICRO` / fast local code agent | Deterministic regexes & AST passes immediately strip dead SSA temporaries, canonicalize `stdint.h` types, enforce `dso-ss` `SCOPE` hygiene (ASCII-only, allow-listed headers, zero UB idioms), and let local micro-agents handle high-volume boilerplate naming on `10,000+` cold functions at `~0` cloud cost |
| **Stage 5: `Gemini 4 Neon` Semantic Lifting & Algorithmic Synthesis** | **Hybrid `softspace` Cavity** (`Gemini 4 Neon` Div IV & V) | Dispatched **only** to `N3a == 2` hot/complex functions + ambiguous indirect-jump regions (Merlin funnel culling!) | `Gemini 4 Neon` agents recognize high-level algorithms (CRC tables, FWHT, hash mixers, sorting, parsers, crypto/math loops), reconstruct clean readable C11 structs/names, and propose **bold algorithmic superoptimization replacements** |
| **Stage 6: Closed-Loop `dso-ss` Superopt + `SoftFuzz` Equivalence Gate** | **Pure-`softspace` (`N5` screen) -> Sandboxed `libdso_core` (native verify)** | `SSTen-B1-4B` SWAR (`20.5+ Gbit-ops/s`) + `SoftFuzz` differential fuzzing (`>= 100k` vectors vs. original binary) + `dso-ss` (`gcc`/`clang -O3 -Werror`, ASan/UBSan, paired CI) | Every emitted function MUST compile with **0 warnings** (`-std=c11 -Wall -Wextra -Werror`), pass `0` differential errors against the original binary (`PROVED` via SMT on pure/linear kernels, `CERTIFIED` via `SoftFuzz` on general kernels), and retain only statistically verified (`qualified`) speedups |

### 4.3 Why the Emitted C11 Is "Massively Superoptimized" (Not Just Re-Lifted)

Ordinary decompilers (Ghidra, Hex-Rays, RetDec) emit literal register-machine translations (`v1 = *(uint32_t*)(a1 + 4); ...`) that **regress** performance when recompiled because stack frames, flag computations, and aliasing kill compiler optimizations. `SoftDecomp-v3` breaks that ceiling in four stacked layers:
1. **Algebraic Lifting (`Theorem A0` + `N6`):** Eliminates dead flag-register chains, redundant stack spills, and compiler prologue/epilogue artifacts *before* C11 emission (`1.60×`–`1.61×` immediate IR contraction).
2. **Algorithmic Uplift (`Gemini 4 Neon` + `SSTen-B1-4B`):** Replaces low-level lifted instruction loops with canonical high-throughput C11 idioms (e.g., bitwise CRC -> 256-entry LUT `4.47×`, nested butterfly loops -> unrolled stages `6.10×`, scalar reductions -> 4-way independent ILP accumulators `5.94×`, `restrict`-qualified pointer aliasing recovery).
3. **Host-Calibrated Microarchitectural Tuning (`dso-ss`):** Automatically tests unroll factors, branchless `cmov`/SWAR encodings, and cache-blocking schedules against the **actual target compiler (`gcc`/`clang -O3`) and host CPU** via `libdso_core`'s paired interleaved statistical harness.
4. **Guaranteed Zero Silent Miscompilation:** Any candidate rewrite - whether from regex, local micro-agent, or `Gemini 4 Neon` - that diverges on even 1 bit against the original binary under `SoftFuzz` or triggers ASan/UBSan is instantly rejected, unfolded via `W10N5Frame` (`memcmp == 0`), and logged as an `88 B` `HWM1-SL2` counterexample so the swarm never repeats the bug.

---

## 5. Pillar 3 - Lean `dso-ss` Superoptimizer: Forensic Audit, Bloat Removal & Pure-`softspace` Upgrade

### 5.1 Forensic Footprint Audit of `dense-superoptimizer-0.0.10(3).zip`

Downloading and diffing [`dense-superoptimizer-0.0.10(3).zip`](https://drive.google.com/file/d/1wQaRu2VbQbGbloLe7oRRGjIohtNNEhrd/view?usp=sharing) against [dense-superoptimizer](../dense-superoptimizer) confirms they are **bit-for-bit identical** (with `SOURCE_MANIFEST.json` added in the release zip). Its exact breakdown (`232` files, `69,576` lines, `4,705,825 B`) reveals that **over 80% of the repository is GUI, static demo tasks, and non-swarm plumbing**:

| Component / Directory | Files | Lines | Bytes | Verdict for `dso-ss` | Rationale |
| :--- | :---: | ---: | ---: | :---: | :--- |
| **`docs/` (incl. `docs/screens/*.png`)** | `16` | `7,449` | `1,962,586` | **REMOVE (`100%`)** | `~1.8 MB` of GUI screenshots + tutorial prose; replace with one concise ABI reference |
| **`src/view/` (`view_font_data.h`, `view_gl.c`, SDL3)** | `15` | `10,400` | `658,056` | **REMOVE (`100%`)** | Entire OpenGL 3.3 / SDL3 / FreeType windowing stack + `517 KB` embedded font bitmap; zero value to a headless 1M swarm |
| **`src/app/` (`dso_plates.c`, `dso_scene.c`, widgets)** | `6` | `2,776` | `122,951` | **REMOVE (`100%`)** | Desktop GUI plates, window main loop, frame-rate throttling |
| **`lab/` (`dso_lab.py`, `symbolic_pilot.py`, PySR)** | `26` | `2,216` | `119,450` | **REMOVE (`100%`)** | Human hypothesis journal + Julia/PySR pilot; superseded by `RCU` blackboard + `SSZ2` Merkle receipts |
| **`tasks/` (`libdense-*`, `base64`, `bitcount32`) & `examples/`** | `89` | `19,276` | `624,538` | **REMOVE (`95%`)** | Static project-specific tasks & demo projects; keep only a minimal 2-file self-test harness (`< 300` LOC) and replace static tasks with **Dynamic Auto-Task Synthesis** |
| **`src/cli/dso_cli.c`** | `1` | `1,161` | `53,854` | **REPLACE (`~200` LOC)** | Strip interactive human formatting; expose a thin headless C11 ABI (`libdso_core.so` / `dso-ss` JSON/Highwayman worker) |
| **`src/engine/dso_gen.c` & `.h`** | `2` | `1,738` | `75,631` | **REMOVE (`100%`)** | Serial `curl` LLM API client, filesystem inbox watcher, and 1D coordinate knob tuner; superseded by the 1M IPR Hybrid Swarm |
| **`src/engine/dso_engine.c` & `.h`** | `2` | `2,131` | `89,587` | **REMOVE (`100%`)** | Background command queue + GUI snapshot polling thread; replaced by lock-free `RCU` blackboard + direct C11 API calls |
| **`src/engine/dso_archive.c` & `.h`** | `2` | `1,064` | `46,618` | **REPLACE (`N2`/`N5` RAM)** | Heavy disk-writing archive (`attempts/`, `runs/`, `campaign.jsonl`, `fcntl` locks) violates Pure-`softspace` `0 B` hot disk! Replace with in-RAM `Particle16` slab + post-gate flush |
| **`src/engine/` Core Capabilities (`dso_eval`, `dso_verdict`, `dso_sandbox`, `dso_proc`, `dso_host`, `dso_task`, `dso_evidence`, `dso_common`, `dso_json`, `dso_config`)** | `20` | **`9,453`** | `420,488` | **KEEP, TRIM & UPGRADE (`~5,800` LOC)** | **The Crown Jewels:** Protected `SCOPE` + `BUILD`/`nm` + `SANITIZE` + paired interleaved timing + A/A noise calibration + bootstrap CI `dso_verdict` + Linux Landlock/seccomp/namespace sandbox |
| **`third_party/cjson/`** | `4` | `3,631` | `102,545` | **OPTIONAL / KEEP SMALL** | Keep only for outer-gate JSON export; inner swarm hot loop uses zero-parse fixed binary `HWM1`/`Da'at` structs |

**Net Bloat Cut:** From **`69,576` lines / `4.71 MB` (`37,468` code LOC)** down to **`~6,000`–`6,500` core C11 LOC (`< 260 KB`)** - an **`~82%` reduction in code surface** and **`> 94%` reduction in repository weight** with **zero loss of statistical rigor or containment strength**.

### 5.2 Six Targeted Upgrades Transforming `dso 0.0.10` into `dso-ss`

Every upgrade directly resolves a documented limitation in [`KNOWN_ISSUES.md`](../dense-superoptimizer/KNOWN_ISSUES.md) and adapts the evaluator to the 1M Swarm + `SoftDecomp-v3` + `SoftFuzz` workflow:

| # | Limitation in `dso 0.0.10` ([`KNOWN_ISSUES.md`](../dense-superoptimizer/KNOWN_ISSUES.md)) | Concrete `dso-ss` Upgrade |
| :---: | :--- | :--- |
| **1** | **Disk-Heavy Archive & Attempt Churn** (`dso_archive.c` writes `attempts/`, `runs/`, `campaign.jsonl`, and scratch builds to disk on every candidate) | **Pure-`softspace` Zero-Hot-Disk Evaluation Buffer:** Keep all candidate sources, counterexample handles, and timing samples in volatile `N2`/`N5` RAM slabs (`memfd_create` / RAM-backed tmpfs for unavoidable `gcc` compiles inside the Landlock sandbox) so **host persistent disk writes stay `0 B`** during hot search; flush only `qualified` review bundles + `SSZ2` Merkle receipts post-gate. |
| **2** | **Single Static Hand-Authored Task Per File** (requires manual `tasks/<id>/task.json`, oracle, runner, and 5 hand-written controls) | **Dynamic Auto-Task Synthesizer (`dso_autotask.c`):** Given any lifted function from `SoftDecomp-v3`, automatically derives the `SCOPE` allow-list, exact `nm` export/import signature, zero-writable-state check, baseline binary reference oracle, and **5 synthetic auto-controls** (A/A identical, injected volatile delay `slower`, 1-bit flip `incorrect`, OOB read `unsafe`, seed-keyed `overfit`) in `< 50 ms`! |
| **3** | **Serial 1–2 Minute Per-Candidate Bottleneck** (compiling and timing every weak proposal wastes minutes per idea) | **3-Tier Pre-Timing Merlin Funnel:** Before touching `gcc` or exclusive CPU-pinned timing, every candidate must survive: **(a)** `dso_eval_scope` (`< 20 µs`), **(b)** `SSTen-B1-4B` SWAR algebraic/semantic fingerprint screen (`80M+` cands/s, `30×` filter), and **(c)** `SoftFuzz` `N5` differential fuzzing (`19k+` resets/s/core against the original binary). Only verified, non-duplicate, high-potential finalists enter `BUILD` -> `SANITIZE` -> `SCREEN` -> `CONFIRM`. |
| **4** | **No Campaign-Wide Multiple-Testing Control** (*"the more candidates a campaign measures, the more chances for a false qualification"*) | **FWER / Benjamini-Hochberg Campaign Guard + Held-Out Budget Reserve:** Track total finalists measured per function `M` and automatically widen the `CONFIRM` bootstrap confidence level (`alpha_eff = alpha / max(1, M_confirmed)` via Holm-Bonferroni) plus reserve dedicated held-out seeds so a 1M swarm cannot p-hack a noise spike into a false `qualified` verdict. |
| **5** | **Finite Testing Only (`dso does not prove equivalence`) & Uninitialized-Stack Loophole** | **Dual-Track Equivalence + Stack-Hygiene Gate:** Add an optional bounded SMT/bit-vector equivalence stage (`softsat_r10` / Bitwuzla/Z3) for loop-free, bitwise, and linear kernels to earn **`PROVED`** (leaving general loops as **`CERTIFIED`** under `SoftFuzz` + ASan/UBSan). Compile `CHECK`/`SANITIZE` runners with `-Wuninitialized -Werror -ftrivial-auto-var-init=pattern` (and alternate `0xAA`/`0x55` stack-poisoning calls inside the runner) to close the uninitialized-stack hidden-cache channel documented in `KNOWN_ISSUES.md` Section "Safety". |
| **6** | **Counterexample Growth Invalidates Whole Disk Calibration** (every archived failure forces a multi-minute recalibration) | **Decoupled `HWM1-SL2` Counterexample Ring:** Separate *timing calibration identity* (CPU, compiler, kernel, governor, baseline runner) from the *living `88 B` `HWM1-SL2` counterexample ring*. New counterexamples from `SoftFuzz` immediately harden `CHECK` and trigger instant `O(1)` background re-check of existing finalists **without** forcing a redundant hardware A/A noise recalibration. |

---

## 6. End-to-End Integration, Verification Gates & Delivery Roadmap

### 6.1 Closed-Loop Interaction Protocol (All Three Pillars Together)

When given a target binary `B` (ELF64/AArch64/RV32/WASM):
1. **Mount & Partition (`< 1 ms`):** `SoftDecomp-v3` mounts `B` lazily in `frac` Zeckendorf space (`0.062 µs`), discovers all functions, collapses duplicates via `N6`, and tags hot compute kernels (`N3a == 2`).
2. **Parallel Lift & Clean (`ms`–`s`):** `1,000`–`100,000+` functions lift in parallel inside isolated `N2` cavities (`Theorem A0` contraction), pass through the deterministic regex/AST normalizer and local micro-agents, and emit baseline `gcc -O3 -Werror`-clean C11.
3. **Differential Proof & Bug Hunt (`SoftFuzz`):** `SoftFuzz` mounts the original binary `B` and the lifted C11 side-by-side inside `N5` cavities (`19,000+` resets/s/core). Any semantic lifting discrepancy emits an **`88 B` `HWM1-SL2` replay handle** straight onto the `16 KiB` `RCU` blackboard so `Gemini 4 Neon` Div IV repairs the lifter immediately (`0` silent mis-lifts).
4. **Massively Parallel Superoptimization (`dso-ss` + `Gemini 4 Neon`):** For every `N3a == 2` hot function, `dso-ss` auto-synthesizes a micro-task and launches `Gemini 4 Neon` Div V + `SSTen-B1-4B`/`MCT21` scouts to propose algorithmic rewrites. Survivors pass `SoftFuzz` (`>= 100k` vectors + `HWM1-SL2` corpus), optional SMT (`PROVED`), ASan/UBSan (`SANITIZE`), and exclusive CPU-pinned `libdso_core` paired interleaved `SCREEN` + FWER-adjusted `CONFIRM`.
5. **Final Airlock Commit:** Only `qualified` functions commit to the output C11 translation unit, sealed with a **`160 B` `HWM1-ORACLE`** frame, a **`728 B` `SSZ2`** Merkle receipt, and any discovered **`88 B` `HWM1-SL2`** counterexample handles.

### 6.2 Phased Implementation Roadmap

| Phase | Deliverable | Key Engineering Milestones | Hard Exit Gate |
| :---: | :--- | :--- | :--- |
| **Phase 0** | **Lean `dso-ss` (`libdso_core`)** | Strip `src/view/`, `src/app/`, `lab/`, `docs/screens/`, `dso_gen.c`, `dso_engine.c`, static tasks (`~82%` LOC cut); replace `dso_archive.c` with RAM `N2`/`N5` slab; add `dso_autotask.c`, FWER `CONFIRM` guard, stack-poisoning anti-cache check, and `HWM1-SL2` corpus ring | `cc -O3 -std=c11 -Wall -Wextra -Werror` (`0` warnings), all 5 auto-controls verified (`slower`, `incorrect`, `unsafe`, `overfit`, `A/A`), `external_disk_bytes_delta == 0 B` during screening |
| **Phase 1** | **`SoftFuzz` Engine (`N5` + `HWM1-SL2`)** | Build `dense88` + `SsVault` base cavity loader, `W10N5Frame` sparse XOR unwind, `N3a` coverage trits, $t < 0$ prehistory hunter, `88 B` `SoftFuzzHwm1Sl2_88` encoder/microsecond replayer, and Clause-6 CUDA `sm_86` parity | **`>= 19,000` full-state resets/sec/core** metered (`CLOCK_MONOTONIC_RAW`), `memcmp == 0` on `100%` unfolds, `704/704` `HWM1-SL2` 1-bit tamper catch, `0` CUDA vs. CPU byte diffs under both `gcc` and `clang++` |
| **Phase 2** | **`SoftDecomp-v3` Parallel C11 Pipeline** | Upgrade `INV-010 v2.0` lifter to multi-ISA (`x86-64`, `aarch64`, `rv32/64`, `wasm`), wire Pure-`softspace` `N2` CFG/type cavities -> PCRE2/RE2 regex/AST pass -> local micro-agent + `Gemini 4 Neon` semantic pass -> `SoftFuzz` differential gate -> `dso-ss` superopt bridge | Beat `INV-010 v2.0` (`> 84.09` Da'at score, `> 3.355×` GeoMean native speedup on expanded multi-ISA corpus), `0` `gcc -O3 -Werror` warnings, `0` differential errors across `>= 100k` unseen `SPLIT_TEST` vectors/kernel |
| **Phase 3** | **1M IPR Hybrid Swarm & 3-Round Neon Board** | Integrate `1,000,000` virtual lanes (4-counter conservation) over Roofline wave rings (`W <= floor(L1d/16)`), `16 KiB` L1d `RCU` blackboard (`0 B` IPC), `V_BAD` injected `nonconforming_peer` negative controls, and run **3 consecutive rounds of the `Gemini 4 Neon` Adversarial Review Board** | `>= 32` independent Python 3 stdlib verifier gates PASS, `0` unresolved `BLOCKER`/`MAJOR` defects, `0 B` hot disk across engine AND verifier, `PeakRSS` ratio `<= 1.05`, clean-room zip verified from fresh `/tmp` unpack |

### 6.3 Mandatory Tier-0 & Tier-1 Verification Gate Matrix

| Gate ID | Category | Exact Assertion (Fail-Closed) | Target |
| :---: | :--- | :--- | :---: |
| **G1** | Pure-`softspace` Disk Gate | `/proc/self/io` `write_bytes` delta inside hot loop (both C11 engine AND Python verifier) | `== 0 B` |
| **G2** | Integrity & Anti-Splice | Pass-H `MAC32` (`128/128`), `dense88` (`1,024/1,024`), `SsVault` (`64/64`), `HWM1-SL2` (`704/704`), `Da'at` (`160/160`), `SSZ2` (`5/5`) | `100.00%` caught |
| **G3** | Speculative Rollback (`N5`) | Injected `V_BAD` `nonconforming_peer` (miscompiled candidate + corrupted fuzz lane) rejected & unfolded | `memcmp == 0`, `restore_abs_err == 0.0` |
| **G4** | Slot & Memory Conservation | `IMP-5` coalescing free-list + `1M` virtual 4-counter conservation + `O(1)` Peak RSS | `frags == 1`, `leaks == 0`, `sum == 1,000,000`, `RSS <= 1.05` |
| **G5** | `SoftFuzz` Throughput & Replay | Measured resets/s/core + independent `88 B` `HWM1-SL2` cold replay parity | `>= 19,000/s/core`, `< 100 µs` bit-exact replay |
| **G6** | `SoftDecomp-v3` Correctness & Speed | Real `gcc`/`clang -O3 -std=c11 -Wall -Wextra -Werror` compile + `>= 100k` unseen `SPLIT_TEST` vectors + paired speedup | `0` warnings, `0` diff err, `>= 3.35×` GeoMean compute speedup |
| **G7** | `dso-ss` Bloat & Calibration Audit | Core LOC `<= 6,500`, zero SDL/OpenGL/curl/PySR deps, all 5 auto-controls pass, FWER-adjusted `CONFIRM` + stack-poison check | `PASS` |
| **G8** | Clause-6 CUDA & Review Board | `g++` vs. `clang++` (`-Wall -Wextra -Werror`) CUDA emulation `diff -u == 0 B` + 3-round `Gemini 4 Neon` board (`Reviewer-A/B/C`) | `0 B` diff, `0` `BLOCKER`/`MAJOR` |

---

## 7. Ready-to-Run IPR Hybrid 1M `Gemini 4 Neon` Swarm Launch Prompt

Copy and execute the prompt below to dispatch the swarm directly under Canon v2 (`INV-049`) governance:

```text
Deploy a Pure-softspace / softerspace IPR Hybrid 1M Swarm (1,000,000 addressable virtual
agents under exact 4-counter uint64_t conservation, streamed over Roofline-pinned wave rings
W <= floor(L1d / 16) with <= 34 KiB _Thread_local arenas and 0 B/virtual-agent persistent RAM),
staffed 85–90% by Gemini 4 Neon agents + 10–15% local in-cavity micro-agents (MorphoNano /
NeonMath-PureSS-0.76M strictly above the >1,000-class beam crossover) + deterministic native
tooling (PCRE2/RE2 regex, gcc/clang -O3 -Werror, nm, SSTen-B1-4B SWAR, MCT21, softsat_r10/SMT)
to engineer, integrate, and certify three interlocked deliverables:

1. SoftFuzz (Pillar 1 - Defensive QA & Counterexample Hunter):
   - Immutable dense88 + SsVault base cavity + W10N5Frame sparse XOR N5 speculative lanes
     achieving >= 19,000 full-state resets/sec/core with memcmp == 0 unfold and 0 B hot disk.
   - Export every crash, invariant violation, or differential mismatch as a single 88 B
     HWM1-SL2 deterministic replay handle (GeniusHwm1Sl2_88 layout, 704/704 1-bit tamper catch)
     capable of bit-exact microsecond rewind/replay on any clean verifier.
   - Include negative-time (t < 0) prehistory expansion from fault/mismatch predicates and
     O(1) broadcast over the 16 KiB L1d wait-free RCU blackboard (0 B IPC).

2. SoftDecomp-v3 (Pillar 2 - Instant Parallel Binary-to-Superoptimized-C11 Decompiler):
   - Upgrade INV-010 v2.0 SoftDecomp-HWM: Pure-softspace cavities handle frac 10^15 B lazy
     mount, parallel per-function multi-ISA SSA lifting, Theorem A0 contraction, N6 dedup,
     and N2 zero-copy CFG/type hypothesis racing; hybrid airlocked cavities run deterministic
     regex/AST hygiene, local micro-agent bulk naming, Gemini 4 Neon algorithmic synthesis,
     and real gcc/clang -O3 -Werror verification.
   - Verify 0 differential errors against original binaries via SoftFuzz (>= 100k unseen
     SPLIT_TEST vectors) + optional SMT PROVED checks on pure/linear kernels.

3. Lean dso-ss Superoptimizer (Pillar 3 - De-Bloated dense-superoptimizer-0.0.10):
   - Start from dense-superoptimizer-0.0.10(3).zip; strip src/view/, src/app/, docs/screens/,
     lab/, examples/, static project tasks, dso_gen.c, dso_engine.c, and interactive dso_cli.c
     (~82% code LOC cut -> <= 6,500 LOC libdso_core).
   - Retain and harden SCOPE, BUILD+nm, SANITIZE (ASan/UBSan + stack-poisoning anti-cache),
     paired interleaved timing, A/A calibration, bootstrap CI dso_verdict, and Landlock/seccomp/
     namespace sandboxing.
   - Replace disk-churning dso_archive.c with volatile N2/N5 RAM slabs (0 B hot disk), add
     Dynamic Auto-Task Synthesis for any decompiled function, wire SSTen-B1-4B + SoftFuzz as
     the pre-timing screen, add Holm-Bonferroni FWER campaign control, and decouple the living
     88 B HWM1-SL2 counterexample ring from hardware timing calibration.

MANDATORY CANON V2 & REVIEW BOARD GATES:
- Enforce all 5 Pure-softspace invariants (0 B /proc/self/io hot disk for engine AND verifier,
  inv_errors == 0, IMP-2 bijective seal, memcmp == 0 N5 unfold with injected V_BAD mutant,
  IMP-5 free_list_fragments == 1, leaked_slots == 0, O(1) Peak RSS <= 1.05).
- N1 raw byte-in-byte nesting FORBIDDEN; apply INV-003 optimal trust seam; zero warnings under
  cc -O3 -march=native -std=c11 -fopenmp -Wall -Wextra -Werror; Clause-6 CUDA parity (0 B diff
  under gcc AND clang++).
- Gate final promotion through >= 3 consecutive rounds of the Gemini 4 Neon Adversarial Review
  Board (Reviewer-A Evidence/Anti-Pareidolia, Reviewer-B Pure-softspace/Roofline/Highwayman
  Purist, Reviewer-C Coherence/Cleanliness) with 0 unresolved BLOCKER/MAJOR defects and >= 32
  independent Python 3 stdlib verifier gates PASS from a clean-room /tmp unpack.
```
