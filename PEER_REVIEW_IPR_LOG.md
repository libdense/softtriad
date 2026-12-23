# peer review & ipr campaign log (softtriad v4.0)

**Target:** `softtriad v4.0` (`Waves ST1-ST5`, Rounds `R0 -> R4`)
**Reviewer Authority:** `gemini-4-neon` (final approving eyes, Gate-1 + Gate-2 clean-room verification)
**Routing Compliance:** Hard guardrails enforced (zero security/decompiler/crypto routing to prohibited external agents; all bare-silicon execution run locally on `desktop3070` x86-64 AVX2 + RTX 3070 `sm_86`).

---

## round-by-round findings and remediations

### round r0 (baseline audit & workspace hygiene)
- **Finding 1 (Oracle v6 Strict-Zero-LUT Violations):** Baseline scan flagged `AP-4_HOT_LUT` (`ST_SHA256_K[64]`, `dso_k256[64]`, `HEX[]`, `SF_SIP_KEY`, `SW_SIP_KEY`, `SD3_SIP_KEY`, `SF4_KEM_ZETAS[128]`, `SF4_DSA_ZETAS[256]`, Keccak round constants, emitted CRC32 static tables), `AP-1_LARGE_STATIC_BUF`, `AP-6_HOT_HEAP`, `AP-6_HOT_STDIO_FOPEN`, `STRICT_ALIASING_PUN`, and `PORTABILITY_POSIX_OR_OMP_GUARD`.
- **Finding 2 (Superseded Campaign Bloat):** Superseded v1-v3 superopt scratch campaigns (`softforge-branchless-superopt`, `softforge-opt-v2-alchemist`, `softforge-opt-v3-philosophers-stone`) duplicated the flagship `campaigns/softforge-opt-v4-athanor`.
- **Finding 3 (Host Path & Portability Traps):** Hardcoded `/usr/bin/true` broke Debian/Ubuntu `/bin/true`; `x86_64_lifter.c` triggered GCC 12 `-Werror=stringop-overflow=` on stripped `/bin/true`; `softfuzz_target.h` indexed fuzz seeds by thread ID, causing 12-thread runs to miss deterministic triggers.

### round r1 (wave st1: 100% oracle v6 remediation & algebraic zero-lut math)
- Replaced every static LUT across `common/`, `dso-ss/`, `softfuzz/`, `softdecomp-v3/`, `swarm/`, and `campaigns/softforge-opt-v4-athanor/` with exact algebraic generators:
  - ML-KEM-768 `q = 3329`: `Mont(17^{bitrev7(k)} mod 3329)` (`0/128` mismatches, `selfcheck_ok: true`).
  - ML-DSA-65 `q = 8380417`: `Mont(1753^{bitrev8(k)} mod 8380417)` (`0/256` mismatches; initial constant bug caught by NIST FIPS 204 KAT selfcheck and corrected to `base = 2091667`).
  - Zero-static-LUT IEEE CRC32 (8-step GF(2) doubling on local stack) + register-fused Radix-4/Radix-8 Walsh-Hadamard `H_32` (`K3` speedup jumped `1.81x -> 2.94x`, pushing `G44` native geomean to `3.638x > 3.5x`).
- Added `-ffp-contract=off` globally across `Makefile`, fixed strict-aliasing casts with `memcpy`, extracted cold file I/O helpers, and fixed thread-independent seed indexing in `softfuzz_target.h`.
- **Gate Result:** `48/48` maintained C/H/CU files `PASS` under `softspace_oracle_v6 --strict-zero-lut`.

### round r2 (waves st2-st4: v4.0 silicon co-processor & portable sm_75/sm_86 cuda graph)
- **Finding 4 (Anti-Shortcut SASS Audit on `softfuzz_sm86.cu`):** Initial GPU build ran at `1,161 Gevals/s`, which triggered an immediate `cuobjdump --dump-sass` inspection revealing `ptxas` had partially folded a linear XOR check inside the 64-pt loop. Replaced with a genuine nonlinear 64-step ARX cavity transition + `N5` XOR unwind + multiplicative trace fold (`436` `IMAD` instructions verified in `sm_86` SASS). Re-measured honest bare-silicon throughput: **`353.64 Gevals/s`** (`109,363,200` real evals in `0.309 ms` GPU), **`0 B` stack/spills**, **`0` `sm_75 LDGSTS`**, **`0` FMA**, **`0` `cudaMemset`**, and bit-exact 3-way parity (`0x08a607f60b907031` across RTX 3070 == GCC == Clang++).
- **Finding 5 (Clang Pure-Loop Hoisting on `L1` Full-Slab Baseline):** Initial `softtriad_v4` benchmark revealed Clang hoisted the repeated read-only `ss_iseal_verify_full` loop (`2.86 us` vs GCC `125.8 us`). Added portable C11 `volatile` pointer barrier + 1 MiB (`65,536`-carrier) slab so both GCC (`16,653.5x`) and Clang (`21,075.5x`) measure honest `O(changed)` vs `O(N)` scaling.
- **Finding 6 (Zero-Dependency Standalone Headers):** Made `common/include/softerspace_outermost_cavity.h` 100% self-contained (`ScCavityHybrid16K` 832 branches inside exact `16,384 B` L1d) with zero external relative includes.

### round r3 (wave st5: wasm32, pure-kernel lean 4.37.1, cli & release polish)
- Built freestanding zero-import `bin/softtriad_core.wasm` (**`1,488` bytes**, `0` host imports, verified live via Node.js `WebAssembly.Instance` `st_wasm_selfcheck() == 1`).
- Verified `lean/SoftTriadV4Proofs.lean` (`4/4` theorems) and `campaigns/softforge-opt-v4-athanor/lean/SoftForgeV4PureProofs.lean` (`14/14` theorems) under `lean -DwarningAsError=true` with `0 sorry`, `0` custom axioms, `0 native_decide`, and `0` Mathlib.
- Added `softtriad coproc`, `softtriad ct-audit`, `softtriad gpu-fuzz`, and `softtriad optimize --llvm-athanor` to `cli/softtriad`; upgraded `cli/softtriad` CRC32 candidate synthesis to zero-static-LUT GF(2) doubling.
- Added light/dark SVG marks (`assets/mark.svg`, `assets/mark-dark.svg`), rewrote `README.md` with lowercase protocol typography, purged all em dashes across markdown docs, and verified zero hardcoded host-directory path leaks.

### round r4 (gate-2 clean-room da'at certification - v4.0)
- Executed full clean-room `make clean && make all && make cuda && make wasm && make lean && make verify` (`74/74` gates) and `softspace_oracle_v6 --strict-zero-lut` (`48/48` C/H/CU files).
- **Verdict:** **APPROVED FOR PRIVATE REPOSITORY PUSH (`github.com/libdense/softtriad`, visibility kept PRIVATE).**

---

## v5.0 outermost-edge campaign (`Waves V1-V4`, `R0 -> R4`)

### round r0-r2 (outermost cavities, `8.39M` worlds, mba de-obf & ct witness)
- Synced `meta_cavity_tower_2m.h` and `hyperfactored_ipr_v3_unified.h` (`Oracle v6 --strict-zero-lut PASS`) and built `common/src/softtriad_v5_outermost.c` (`V1a` Stateful Tower, `V1b` Whole-Program `10^65.5B` `Sheaf-IPR` + Hutter `2x` MDL, `V1c` MBA De-Obfuscation + `Sheaf-IPR` Type Gluing + Cold Lean `4.37.1` Emitter, `V1d` Deterministic `t < 0` Secret-Leak Witness Hunter) plus portable `sm_75`/`sm_86` `softfuzz/cuda/softfuzz_outermost_v5.cu` (`130.72 Gevals/s`, `96.90%` 2-level Bloom, `0` `sm_75 LDGSTS`, `0` FMA, `0 B` stack, bit-exact `0xe8a9d404430b1fb7`).
- **Finding 7 (Lean 4.37.1 Pure-Kernel MBA Proofs):** Initial `bv_omega` tactic did not close nonlinear bitwise MBA identities (`(x ^^^ y) + 2*(x &&& y) = x + y` and `(x ||| y) - (x &&& y) = x ^^^ y`). Replaced with a pure-kernel strong-induction `Nat` binary proof (`nat_xor_add_two_and`, `nat_xor_add_and_eq_or`) using `Nat.xor_div_two`, `Nat.and_div_two`, `Nat.or_div_two`, and `Nat.mod_two_eq_zero_or_one` - proving all `6/6` theorems in `SoftTriadV5OutermostProofs.lean` AND all `3/3` cold-emitted theorems with ONLY `[propext, Classical.choice, Quot.sound]` (`0 sorry`, `0` custom axioms, `0` warnings under `-DwarningAsError=true`).

### round r3-r4 (cli wiring, 84-gate verification & dual push)
- Wired `--stateful-tower`, `--whole-program`, `--prove-equiv [--emit-lean]`, `--witness`, `--outermost`, and `softtriad outermost` into `cli/softtriad` and `Makefile`.
- Extended `verification/verify_softtriad.py` to **`84/84` fail-closed gates** (`G01..G84`), verified **`100%` `SoftspaceOracle v6 --strict-zero-lut`** across all maintained C/H/CU files, zero em dashes across all `.md` files, and zero host-directory path leaks.
- **Verdict:** **APPROVED FOR DUAL PUSH (private `github.com/libdense/softtriad` kept PRIVATE + internal Colony Git `merlin/softtriad`).**
