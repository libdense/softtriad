# Defensive Pure-`softspace` Audit Summary: `softcrypt`

- **Timestamp (UTC):** `2026-12-13T18:12:05Z`
- **Repository:** https://github.com/libdense/softcrypt.git (`c14770eea62b` on `main`)
- **Security / Disclosure Policy:** https://github.com/libdense/softcrypt
- **Workspace Isolation:** Cloned locally into `.gitignore`'d `audit_workspaces/softcrypt` (third-party source NOT committed to `softtriad`)
- **Receipt Digest (`softcrypt-imp9-daat-v3`):** `SHA3-512=166788bbc4da61583349c58f06414634...` · `KMAC256-256=572e12b25e60a32673d202cf5b21e993...`

---

## 1. `softcrypt` (`IMP-9`) Cryptographic & Memory-Safety Source Audit

- **Source files scanned:** `9` (`7` crypto-path files)
- **Production-path candidates flagged:** `0` (`test/bench` hits suppressed: `4`)

| Rule | Meaning | Prod Hits |
| :--- | :--- | :---: |
| `SC-01` | Plain `memset(0)` on potential secret buffer (dead-store risk) | `0` |
| `SC-02` | Non-constant-time `memcmp`/`bcmp` on tag/MAC/sig/key | `0` |
| `SC-03` | Weak libc PRNG (`rand`/`random`) in crypto module | `0` |
| `SC-04` | Static/fixed nonce or IV pattern (`N2` reuse risk) | `0` |
| `SC-05` | Unbounded C string API (`strcpy`/`strcat`/`sprintf`/`gets`) | `0` |
| `SC-06` | Unchecked `realloc` self-assignment leak | `0` |

_Zero production-path `SC-01..SC-06` static candidates flagged._

## 2. Pure-`softspace` Dynamic Audit (`SoftFuzz` `N5` / `SC-07` Disassembly Hygiene)

- **Executed:** `true` (exit code `0`)
- **Calibration Verifier:** `SOFTCRYPT_VERIFIER gates=10/10 mutations=16/16 io_fuzz=7/7 py_hwm2_tamper=256/256 py_daat_tamper=64/64 asm=ok verifier_disk=0B`
- **`SC-07` Disassembly Hygiene (`softcrypt_audit`):** symbols_checked=`31`, zeroize_present=`True`, heap_alloc_in_crypto=`0`, var_time_div_in_crypto=`0`, clean=`True`
