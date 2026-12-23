# Defensive Pure-`softspace` Audit Summary: `secp256k1`

- **Timestamp (UTC):** `2026-12-13T18:13:03Z`
- **Repository:** https://github.com/bitcoin-core/secp256k1.git (`813a75ea98aa` on `master`)
- **Security / Disclosure Policy:** https://bitcoincore.org/en/security-advisories/
- **Workspace Isolation:** Cloned locally into `.gitignore`'d `audit_workspaces/secp256k1` (third-party source NOT committed to `softtriad`)
- **Receipt Digest (`softcrypt-imp9-daat-v3`):** `SHA3-512=07b74ebd5463e439157a37035c1911a4...` · `KMAC256-256=799da60efddb93080f69ccd827dc5422...`

---

## 1. `softcrypt` (`IMP-9`) Cryptographic & Memory-Safety Source Audit

- **Source files scanned:** `124` (`29` crypto-path files)
- **Production-path candidates flagged:** `8` (`test/bench` hits suppressed: `88`)

| Rule | Meaning | Prod Hits |
| :--- | :--- | :---: |
| `SC-01` | Plain `memset(0)` on potential secret buffer (dead-store risk) | `7` |
| `SC-02` | Non-constant-time `memcmp`/`bcmp` on tag/MAC/sig/key | `1` |
| `SC-03` | Weak libc PRNG (`rand`/`random`) in crypto module | `0` |
| `SC-04` | Static/fixed nonce or IV pattern (`N2` reuse risk) | `0` |
| `SC-05` | Unbounded C string API (`strcpy`/`strcat`/`sprintf`/`gets`) | `0` |
| `SC-06` | Unchecked `realloc` self-assignment leak | `0` |

### Top Candidate Findings for Manual Triage Before Reporting

> **Responsible-Disclosure Rule:** Manually verify each candidate in context before contacting maintainers; confirm exploitability/impact is real and never submit unverified automated scanner output.

1. **`[HIGH] SC-02`** `src/hash_impl.h:202` - Non-constant-time memcmp/bcmp on authentication tag/MAC/signature/key
   - Code: `return memcmp(accum_expected, out, 32) == 0;`
   - Defensive fix: Replace memcmp/bcmp on MACs, tags, signatures, or secret digests with a constant-time comparison (e.g., softcrypt_ct_eq / CRYPTO_memcmp).
2. **`[MEDIUM] SC-01`** `src/hash_impl.h:281` - Plain memset(0) on potential secret buffer (dead-store elimination risk)
   - Code: `memset(rkey + keylen, 0, sizeof(rkey) - keylen);`
   - Defensive fix: Use volatile scrubbing (e.g., softcrypt_zeroize / explicit_bzero / OPENSSL_cleanse) so the compiler cannot optimize away secret zeroization.
3. **`[MEDIUM] SC-01`** `src/hash_impl.h:287` - Plain memset(0) on potential secret buffer (dead-store elimination risk)
   - Code: `memset(rkey + 32, 0, 32);`
   - Defensive fix: Use volatile scrubbing (e.g., softcrypt_zeroize / explicit_bzero / OPENSSL_cleanse) so the compiler cannot optimize away secret zeroization.
4. **`[MEDIUM] SC-01`** `src/modules/extrakeys/main_impl.h:209` - Plain memset(0) on potential secret buffer (dead-store elimination risk)
   - Code: `memset(keypair, 0, sizeof(*keypair));`
   - Defensive fix: Use volatile scrubbing (e.g., softcrypt_zeroize / explicit_bzero / OPENSSL_cleanse) so the compiler cannot optimize away secret zeroization.
5. **`[MEDIUM] SC-01`** `src/modules/extrakeys/main_impl.h:224` - Plain memset(0) on potential secret buffer (dead-store elimination risk)
   - Code: `memset(seckey, 0, 32);`
   - Defensive fix: Use volatile scrubbing (e.g., softcrypt_zeroize / explicit_bzero / OPENSSL_cleanse) so the compiler cannot optimize away secret zeroization.
6. **`[MEDIUM] SC-01`** `src/modules/extrakeys/main_impl.h:273` - Plain memset(0) on potential secret buffer (dead-store elimination risk)
   - Code: `memset(keypair, 0, sizeof(*keypair));`
   - Defensive fix: Use volatile scrubbing (e.g., softcrypt_zeroize / explicit_bzero / OPENSSL_cleanse) so the compiler cannot optimize away secret zeroization.
7. **`[MEDIUM] SC-01`** `src/modules/musig/session_impl.h:416` - Plain memset(0) on potential secret buffer (dead-store elimination risk)
   - Code: `memset(secnonce, 0, sizeof(*secnonce));`
   - Defensive fix: Use volatile scrubbing (e.g., softcrypt_zeroize / explicit_bzero / OPENSSL_cleanse) so the compiler cannot optimize away secret zeroization.
8. **`[MEDIUM] SC-01`** `src/modules/musig/session_impl.h:447` - Plain memset(0) on potential secret buffer (dead-store elimination risk)
   - Code: `memset(secnonce, 0, sizeof(*secnonce));`
   - Defensive fix: Use volatile scrubbing (e.g., softcrypt_zeroize / explicit_bzero / OPENSSL_cleanse) so the compiler cannot optimize away secret zeroization.

## 2. Pure-`softspace` Dynamic Audit (`SoftFuzz` `N5` / `SC-07` Disassembly Hygiene)

- **Executed:** `true` (exit code `0`)
- **`SoftFuzz` `N5` Metrics:** resets=`5000` (`19582.0` resets/s), findings=`0`, hot_disk=`0 B`, unfold_memcmp_failures=`0`
- **`SC-07` Disassembly Hygiene (`secp256k1_softfuzz_runner`):** symbols_checked=`91`, zeroize_present=`False`, heap_alloc_in_crypto=`0`, var_time_div_in_crypto=`0`, clean=`True`
