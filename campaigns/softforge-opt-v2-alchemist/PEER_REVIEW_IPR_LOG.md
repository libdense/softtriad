# Peer Review & Adversarial Red-Team IPR Log: SoftForge-Opt v2 ('Alchemist')

## Stacked L0..L3 Gate Findings & Resolutions (R0 -> R4)

| ID | Layer | Finding | Resolution | Verification |
| :--- | :---: | :--- | :--- | :--- |
| PR-01 | L0 | `SfTrackBWarp256` padding mismatch & CUDA narrowing warnings | Adjusted `pad[29]` and explicit `(uint8_t)` casts | `_Static_assert` + `-Werror` PASS |
| PR-02 | L1 | CUDA `static const` array placed `64 B` in `gmem`; `cudaMemset` flagged by SoftspaceOracle v5 | Replaced with register initialization + `cudaMemcpyAsync` on `tn2_stream` | `ptxas -v` `0 B gmem`; Oracle v5 `4/4 PASS` (`purity=1.0, rlvr=1.0`) |
| PR-03 | L2 | `ptx05_ct_lt_msb_lop3` wrong `LOP3` truth table (`0x2B` vs `0x8E`) | Derived exact `(~a & b) | ((~(a ^ b)) & (a - b))` -> `0x8E` | `12/12 all_match: true` + Lean `sf2_ptx05` proved |
| PR-04 | L2 | Spurious GPU MITM matches on `h14`/`h15` under 64-pt QMC bank lacking `0`/`INT32_MIN` corners | Added adversarial corner probes `(0, 0x12345678, 0xDEADBEEF)`, `(0x80000000, 0, 1)`, `(0x16, 1, 2)` | GPU discovered universal constant-free `h14` & `h24`, proved over all `2^32` in Lean 4.37.1 |
| PR-05 | L2 | `sf2_biject_inv` modular inverse constant error (`0x144CBC89` -> `99,999` errors) | Corrected to exact `0x0E8B2F51` (`0x9E3779B1 * 0x0E8B2F51 == 1 mod 2^32`) | `inverse_errors == 0` on 10M candidates + Lean `sf2_bijection_coprime` proved |
| PR-06 | L2 | `ct02_kyber_csubq_i16` mismatch on `0xFFFFFFFF` from ceil-rounded Barrett constant | Switched to floor Barrett `645083` + single CT `csubq` | `28/28` exact parity across all 5 targets + Lean `sf2_ct02` proved |
| PR-07 | L0 | UBSan signed overflow / negative left-shift in `ct01` & `ct06` | Widened `ct01` diff to `int64_t` and `ct06` diff to wrapping `uint64_t` | `ASan+UBSan` `0` runtime errors |
| PR-08 | L2 | Dudect P-state drift false positives on `gcc-12` & Clang folding leaky negative control | Added compiler barrier in `nc_leaky_branch_sbox` + single-call-site paired randomized AB/BA `lfence+rdtsc` / `isb+cntvct_el0` | All 5 targets: `max_CT_|t| <= 3.10` and `NC_leaky_|t| >= 95.08` |
| PR-09 | L3 | Auto-emitted Lean 4.37.1 proof of constant-free GPU discovery `h24` (`(x - (x | (x + x))) & x`) | Proved universally over arbitrary bit-width `w` by induction on `w` (even/odd + bit-1 case split) | `56/56` pure-kernel theorems, `0` warnings, `0` sorryAx, `0` native_decide |

## Gate 1 & Gate 2 Sign-Off

- **Unresolved BLOCKER / MAJOR findings:** `0`.
- **Disposition:** Approved for clean-room staging and public-hygiene preprint handoff.
