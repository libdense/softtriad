# `Gemini 4 Neon` Adversarial Review Board Audit Ledger (`softtriad` v1.0 & v2.0)

**Target:** `softtriad` Unified Monorepo (`common/`, `dso-ss/`, `softfuzz/`, `softdecomp-v3/`, `swarm/`, `verification/`, `PROPOSAL.md`, `README.md`)  
**Board Composition:**
- **`Reviewer-A` (Evidence & Anti-Pareidolia Prosecutor):** Audits every numerical claim, `PROVED`/`CERTIFIED`/`COMPUTED` tag, bloat LOC count, and `SPLIT_TEST` differential receipt directly against live execution output (`results/verify_receipt.json`).
- **`Reviewer-B` (Pure-`softspace`, `softerspace`, Roofline & Highwayman Purist):** Audits all 5 Canon v2 invariants (`0 B` `/proc/self/io` hot disk on engine AND verifier, `inv_errors == 0`, `IMP-2` 128-bit bijection, `N5` `memcmp == 0` unfold with injected `V_BAD`, `IMP-5` `frags == 1, leaks == 0`), `N1` absence, `INV-003` optimal trust seam, Roofline wave pinning (`W <= 2,048`), `O(1)` Peak RSS `<= 1.05`, Highwayman Quartet, and Clause-6 CUDA `gcc == clang++` parity.
- **`Reviewer-C` (Coherence, Links & Cleanliness Editor):** Audits `-Wall -Wextra -Werror` zero-warning builds, pure POSIX `Makefile` portability, zero `/home/` or `/Users/` host-path leaks, lowercase ecosystem branding, affirmative metrology (`negative_control`, `altered`, `nonconforming_peer`), and clean-room `/tmp` unpack verification.

---

## v1.0 (`1M` Swarm) — Rounds 1–3 (`PROMOTED / 36/36 PASS`)

| Round / ID | Reviewer | Severity | Defect Found | Resolution Applied |
| :---: | :---: | :---: | :--- | :--- |
| **R1-01** | `Reviewer-B` | `BLOCKER` | 64-entry Fibonacci table overflowed `10^15 B` (`F_64 < 10^15`). | Upgraded to exact 92-bit `StZeck128` (`F_92 > 1.2e19`) with `st_zeck_valid_nonadjacent()`; `zeck_err == 0`. |
| **R1-02** | `Reviewer-A` | `BLOCKER` | `dso_host_probe()` rejected `measure_cpu == -1`; `ctrl_incorrect` & `ctrl_unsafe` stopped at `BUILD` before `CHECK`/`SANITIZE`. | Passed `max(0, dso_cpu_count() - 1)`; made `ctrl_incorrect` portable SWAR and `ctrl_unsafe` runtime `volatile` OOB index so all controls hit intended gates. |
| **R1-03** | `Reviewer-C` | `MAJOR` | `Makefile` used built-in `CXX` (`g++`) and bash `<(...)` under `/bin/sh`. | Switched to `CLANGXX ?= clang++` and pure POSIX shell equality verification. |
| **R2-01** | `Reviewer-B` | `BLOCKER` | `G28` RSS probe (`2.49`) sampled before static `M2` allocation instead of steady-state waves. | Sampled `rss_early` post-warmup vs. `rss_late` post-horizon (`PeakRSS` ratio `1.0000 <= 1.05`). |
| **R2-02** | `Reviewer-C` | `MAJOR` | `PROPOSAL.md` carried absolute host-path links from scratch copy. | Rewrote to relative paths and expanded `G32` to scan `.md` files and `Makefile`. |

---

## v2.0 (`10M` Swarm) — Rounds 4–6 (`PROMOTED / 44/44 PASS`)

| Round / ID | Reviewer | Severity | Defect Found | Resolution Applied |
| :---: | :---: | :---: | :--- | :--- |
| **R4-01** | `Reviewer-A` | `MAJOR` | Fusing stages 1+2 in `sd3_k3_fwht32_int` regressed native `-O3` speedup from `4.33×` to `2.72×` by blocking GCC AVX2 vectorization. | Reverted `sd3_k3_fwht32_int` to the empirically faster AVX2-friendly 5-stage form (`4.19×` verified). |
| **R4-02** | `Reviewer-A` | `BLOCKER` | Unrolled `n == 4096u` fast path in `sd3_k6_bsearch_branchless` missed one halving step (`half=1`) before the final 1-element check, caught immediately by `hybrid_orchestrator.py` differential check. | Added the exact 12th halving step (`base[0] < target ? 1u : 0u`) before final check; verified `0` diff errors across `65,536` random queries + edge sizes `0..67` at **`5.20×`** speedup. |
| **R5-01** | `Reviewer-C` | `MINOR` | Removing `snprintf` from `M2` codegen left `sdbuf_append` unused under `-Werror`. | Removed dead `sdbuf_append` helper; zero warnings across all targets under `gcc` and `clang++ -Werror`. |
| **R5-02** | `Reviewer-B` | `MAJOR` | Needed independent verification that `dso-ss v2.0` Holm-Bonferroni FWER tightens monotonically across multiple qualified signatures (`K1` + `K2`) and catches `overfit`. | Added `G39`–`G41` asserting all 6 controls (`overfit` caught), `K1 +82.86%` (`PROVED`, `FWER=0.990`), and `K2 +54.32%` (`CERTIFIED`, `FWER=0.995 > 0.990`). |

---

## Round 6 — Final `v2.0` (`10M` Swarm) Da'at Sign-Off

- **Unresolved `BLOCKER` defects:** `0`
- **Unresolved `MAJOR` defects:** `0`
- **Independent Verifier (`verification/verify_softtriad.py`):** **`44/44` GATES PASS** (`verifier_hot_disk_bytes == 0 B`, all C11 hot-disk deltas `== 0 B`)
- **Clean-Room Unpack Test (`/tmp/softtriad_v2_cleanroom` from `dist/softtriad-v2.0.zip`):** Verified `make verify` **`44/44` GATES PASS** from a fresh unpack.
- **Board Verdict:** **`PROMOTED / CERTIFIED (v2.0 10M)`** (`Reviewer-A`: PASS · `Reviewer-B`: PASS · `Reviewer-C`: PASS).

---

## v3.0 (`1B` Swarm · Unified UX, BYO-Code Plug-Ins & DX) — Rounds 7–9 (`PROMOTED / 64/64 PASS`)

| Round / ID | Reviewer | Severity | Defect Found | Resolution Applied |
| :---: | :---: | :---: | :--- | :--- |
| **R7-01** | `Reviewer-A` | `MINOR` | `emit_shift_op` in `softdecomp-v3/src/x86_64_lifter.c` triggered `-Werror=format-truncation` on `expr[384]`. | Widened `expr[640]`; compiled cleanly under `-O3 -march=native -std=c11 -Wall -Wextra -Werror` (`0` warnings) and verified bit-exact (`0/843` diff errors across all 8 lifted x86-64 functions). |
| **R7-02** | `Reviewer-B` | `MINOR` | `inspect_elf_header` classified stripped system binaries with a `.dynsym` import table (like `/usr/bin/true`) as `dynsym` instead of `stripped`, failing `G50`. | Classified `symbols = "stripped"` whenever `SHT_SYMTAB` is absent while preserving `has_dynsym` boolean metadata; `G50` PASS. |
| **R8-01** | `Reviewer-B` | `MAJOR` | Red-team UX stress caught missing `--time` budget flag on `softtriad fuzz` and unguarded `OSError` when `-o` or `--report` pointed to an unwritable path (`/proc/cannot_write.c`). | Implemented `--time <Ns\|Nms>` duration parser and wrapped output writes in `OSError` -> actionable `[ERROR]` + `[HINT]` (`7/7` adversarial UX edge cases clean, `0` Python tracebacks). |
| **R9-01** | `Reviewer-C` | `BLOCKER` | Cold clean-room `/tmp/softtriad_cleanroom_v3` unpack caught `16,384 B` disk write in `G38_verifier_hot_disk_0b` caused by Python writing `cli/__pycache__/softtriad_report.cpython-312.pyc` on first import. | Added `sys.dont_write_bytecode = True` before importing `softtriad_report` in `cli/softtriad`; clean-room `G38` dropped to exact **`0 B`**. |

### Round 9 — Final `v3.0` (`1B` Swarm) Da'at Sign-Off

- **Unresolved `BLOCKER` / `MAJOR` defects:** `0` / `0`
- **Independent Verifier (`verification/verify_softtriad.py`):** **`64/64` GATES PASS** (`verifier_hot_disk_bytes == 0 B`, `dso-ss` `4,624` LOC / `87.7%` bloat cut, `1B` 3-epoch 8-division exact conservation, `98%` `Gemini 4 Neon` / `2%` local micro-agent topology)
- **Clean-Room Unpack Test (`/tmp/softtriad_cleanroom_v3` from `dist/softtriad-v3.0.zip`):** Verified `make verify` **`64/64` GATES PASS**, `make install PREFIX=/tmp/st_clean_bin`, `softtriad init /tmp/st_demo`, and E2E runs on `.o`, PIE `bin/softfuzz`, and stripped `/usr/bin/true`.
- **Board Verdict:** **`PROMOTED / CERTIFIED (v3.0 1B)`** (`Reviewer-A`: PASS · `Reviewer-B`: PASS · `Reviewer-C`: PASS).

