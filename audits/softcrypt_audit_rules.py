#!/usr/bin/env python3
"""
softcrypt_audit_rules.py — Defensive Cryptographic & Memory-Safety Source/Build Auditor
Ported and distilled from libdense/softcrypt (IMP-9, AGENTS.md, tests/verify_softcrypt.py).

Features (Python 3 stdlib only, -O-immune, zero asserts):
  - SC-01: Dead-store secret zeroization risk (plain memset(..., 0, ...) on secret/key/priv/seed/nonce buffers)
  - SC-02: Timing side-channel risk (non-constant-time memcmp/bcmp on MAC/tag/sig/key/hmac/digest variables)
  - SC-03: Weak PRNG in crypto paths (rand/srand/random/time(NULL) seeding)
  - SC-04: Nonce/IV reuse anti-pattern (static or all-zero fixed IV/nonce in AEAD/CTR paths; softcrypt N2 rule)
  - SC-05: Classic C memory-safety hazards (strcpy/strcat/sprintf/vsprintf/gets)
  - SC-06: Unchecked realloc self-assignment & integer-overflow allocation patterns
  - SC-07: objdump disassembly hygiene audit (ported from softcrypt/tests/verify_softcrypt.py):
           checks hot crypto symbols for heap malloc/calloc/realloc calls or variable-time div/idiv instructions
  - SC-08: softcrypt-compatible SHA3-512 + KMAC256-256 tamper-evident audit receipt digest
"""
import sys
sys.dont_write_bytecode = True

import hashlib
import os
import re
import struct
import subprocess

SOURCE_EXTS = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".rs")
TEST_PATH_HINTS = (
    "/test/", "/tests/", "/bench/", "/benchmark/", "/examples/", "/example/",
    "/fuzz/", "/redteam/", "/bench_", "bench_", "_test.", "test_", "tests.",
    "tests_", "_tests.", "selftest",
)
CRYPTO_PATH_HINTS = ("crypt", "cipher", "aead", "hmac", "kmac", "sha", "keccak", "ecdsa", "schnorr",
                     "secp256k1", "ed25519", "x25519", "bip352", "bip340", "key", "sign", "mac",
                     "nonce", "kdf", "hkdf", "chacha", "poly1305", "aes", "gcm", "siv", "ntt", "kem", "noise")

SECRET_IDENT_RE = re.compile(
    r"\b[a-zA-Z0-9_]*(?:key|secret|priv|seckey|seed|nonce|entropy|sk|privkey|passphrase|preimage|shared)[a-zA-Z0-9_]*\b",
    re.IGNORECASE,
)
AUTH_IDENT_RE = re.compile(
    r"\b[a-zA-Z0-9_]*(?:mac|tag|hmac|kmac|sig|signature|digest|hash|auth|verify|expected|exp_mac|exp_tag)[a-zA-Z0-9_]*\b",
    re.IGNORECASE,
)

# Rule definitions: (rule_id, severity, title, regex, crypto_only, fix_hint)
STATIC_RULES = [
    (
        "SC-01",
        "MEDIUM",
        "Plain memset(0) on potential secret buffer (dead-store elimination risk)",
        re.compile(r"\bmemset\s*\(\s*([^,]+),\s*0\s*,"),
        False,
        "Use volatile scrubbing (e.g., softcrypt_zeroize / explicit_bzero / OPENSSL_cleanse) so the compiler cannot optimize away secret zeroization.",
    ),
    (
        "SC-02",
        "HIGH",
        "Non-constant-time memcmp/bcmp on authentication tag/MAC/signature/key",
        re.compile(r"\b(?:memcmp|bcmp)\s*\(([^;]+)\)"),
        False,
        "Replace memcmp/bcmp on MACs, tags, signatures, or secret digests with a constant-time comparison (e.g., softcrypt_ct_eq / CRYPTO_memcmp).",
    ),
    (
        "SC-03",
        "HIGH",
        "Weak non-cryptographic PRNG call (rand/srand/random) in cryptographic module",
        re.compile(r"\b(?:rand|srand|random|srandom)\s*\("),
        True,
        "Replace libc rand()/random() with OS CSPRNG (getrandom/arc4random_buf) or a domain-separated SHAKE256/KMAC256 DRBG.",
    ),
    (
        "SC-04",
        "HIGH",
        "Potential static or hardcoded zero IV/nonce in crypto code (N2 nonce-reuse risk)",
        re.compile(r"\bstatic\s+(?:const\s+)?uint8_t\s+[a-zA-Z0-9_]*(?:nonce|iv)[a-zA-Z0-9_]*\s*\["),
        True,
        "Never reuse static nonces across CTR/AEAD calls; use nonce-misuse-resistant SIV (SoftAEAD-512) or strictly fresh domain-separated nonces.",
    ),
    (
        "SC-05",
        "HIGH",
        "Unbounded C string/buffer API (strcpy/strcat/sprintf/vsprintf/gets)",
        re.compile(r"\b(?:strcpy|strcat|sprintf|vsprintf|gets)\s*\("),
        False,
        "Replace with bounded alternatives (snprintf/memcpy with explicit length checks) to prevent buffer overruns.",
    ),
    (
        "SC-06",
        "MEDIUM",
        "Unchecked realloc self-assignment (potential memory leak on OOM)",
        re.compile(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:\([^)]+\)\s*)?realloc\s*\(\s*\1\s*,"),
        False,
        "Assign realloc() to a temporary pointer and check for NULL before overwriting the original pointer.",
    ),
]


def is_test_path(rel_path: str) -> bool:
    low = "/" + rel_path.replace("\\", "/").lower()
    return any(h in low for h in TEST_PATH_HINTS)


def is_crypto_path(rel_path: str) -> bool:
    low = rel_path.replace("\\", "/").lower()
    return any(h in low for h in CRYPTO_PATH_HINTS)


def strip_c_line_comment(line: str) -> str:
    idx = line.find("//")
    if idx >= 0:
        line = line[:idx]
    return line


def scan_repository_source(repo_dir: str, max_findings: int = 250) -> dict:
    """Scan cloned repository source files for softcrypt IMP-9 + memory-safety findings."""
    files_scanned = 0
    crypto_files_scanned = 0
    prod_findings = []
    test_findings_count = 0
    counts_by_rule = {r[0]: 0 for r in STATIC_RULES}

    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = sorted(
            d for d in dirs
            if d not in (".git", "build", "bin", "dist", "target", "node_modules", ".cargo", "vendor", "third_party")
        )
        for fn in sorted(files):
            if not fn.endswith(SOURCE_EXTS):
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, repo_dir)
            in_test = is_test_path(rel)
            in_crypto = is_crypto_path(rel)
            files_scanned += 1
            if in_crypto:
                crypto_files_scanned += 1

            try:
                with open(full, "r", encoding="utf-8", errors="ignore") as fh:
                    lines = fh.readlines()
            except OSError:
                continue

            in_block_comment = False
            for lineno, raw_line in enumerate(lines, start=1):
                s = raw_line
                if in_block_comment:
                    end_c = s.find("*/")
                    if end_c < 0:
                        continue
                    s = s[end_c + 2:]
                    in_block_comment = False
                if "/*" in s:
                    st_c = s.find("/*")
                    en_c = s.find("*/", st_c + 2)
                    if en_c >= 0:
                        s = s[:st_c] + s[en_c + 2:]
                    else:
                        s = s[:st_c]
                        in_block_comment = True
                code = strip_c_line_comment(s).strip()
                if not code or code.startswith("#"):
                    continue

                for rule_id, sev, title, rx, crypto_only, hint in STATIC_RULES:
                    if crypto_only and not in_crypto:
                        continue
                    m = rx.search(code)
                    if not m:
                        continue
                    # Context filters to suppress noise and keep precision high:
                    if rule_id == "SC-01":
                        arg0 = m.group(1)
                        low_a0 = arg0.lower()
                        if "pubkey" in low_a0 or "pubnonce" in low_a0 or "aggnonce" in low_a0:
                            continue
                        if not SECRET_IDENT_RE.search(arg0):
                            continue
                    elif rule_id == "SC-02":
                        args = m.group(1)
                        low_a = args.lower()
                        if "_magic" in low_a or "pubkey" in low_a or "pubnonce" in low_a or "aggnonce" in low_a:
                            continue
                        if not (AUTH_IDENT_RE.search(args) or (in_crypto and SECRET_IDENT_RE.search(args))):
                            continue
                    elif rule_id == "SC-04":
                        if "test" in code.lower() or "kat" in code.lower():
                            continue

                    if in_test:
                        test_findings_count += 1
                        continue

                    counts_by_rule[rule_id] += 1
                    if len(prod_findings) < max_findings:
                        prod_findings.append({
                            "rule_id": rule_id,
                            "severity": sev,
                            "file": rel,
                            "line": lineno,
                            "title": title,
                            "snippet": code[:140],
                            "remediation": hint,
                        })

    return {
        "files_scanned": files_scanned,
        "crypto_files_scanned": crypto_files_scanned,
        "prod_findings_total": sum(counts_by_rule.values()),
        "prod_findings_recorded": len(prod_findings),
        "test_findings_suppressed": test_findings_count,
        "counts_by_rule": counts_by_rule,
        "findings": prod_findings,
    }


def audit_binary_crypto_hygiene(bin_path: str, symbol_prefixes=None) -> dict:
    """
    Ported from libdense/softcrypt/tests/verify_softcrypt.py (audit_disassembly):
    Inspects ELF symbols built from local source for:
      - presence of constant-time / zeroize routines
      - unexpected heap allocation (malloc/calloc/realloc) inside crypto hot routines
      - variable-time integer division (div/idiv) inside crypto hot routines
    """
    if not bin_path or not os.path.exists(bin_path):
        return {"ran": False, "reason": "binary_not_found"}

    proc = subprocess.run(["objdump", "-d", bin_path], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return {"ran": False, "reason": "objdump_failed"}

    asm = proc.stdout
    prefixes = symbol_prefixes or ("secp256k1_", "softcrypt_", "sha256", "keccak", "chacha", "poly1305", "ecdsa", "schnorr")
    has_zeroize = any(tok in asm for tok in ("zeroize", "explicit_bzero", "secp256k1_memclear", "OPENSSL_cleanse"))

    fn_re = re.compile(r"^[0-9a-f]+\s+<([^>]+)>:", re.MULTILINE)
    matches = list(fn_re.finditer(asm))
    checked_syms = 0
    heap_in_crypto = []
    div_in_crypto = []

    for i, m in enumerate(matches):
        sym = m.group(1)
        low = sym.lower()
        if not any(low.startswith(p) for p in prefixes):
            continue
        if "context_create" in low or "context_clone" in low or "scratch_space" in low or "test" in low:
            continue
        checked_syms += 1
        start = m.end()
        end = matches[i + 1].start() if (i + 1 < len(matches)) else len(asm)
        body = asm[start:min(end, start + 16000)]
        if "<malloc" in body or "<calloc" in body or "<realloc" in body:
            heap_in_crypto.append(sym)
        if re.search(r"\t(?:div|divq|divl|idiv|idivq|idivl)\b", body):
            div_in_crypto.append(sym)

    return {
        "ran": True,
        "binary": os.path.basename(bin_path),
        "has_zeroize_symbol": has_zeroize,
        "crypto_symbols_checked": checked_syms,
        "heap_alloc_in_crypto": heap_in_crypto[:20],
        "var_time_div_in_crypto": div_in_crypto[:20],
        "clean": (len(heap_in_crypto) == 0 and len(div_in_crypto) == 0),
    }


def softcrypt_kmac256_256(key: bytes, domain: str, msg: bytes) -> bytes:
    """Identical domain-separated SHAKE256 construction from libdense/softcrypt/tests/verify_softcrypt.py."""
    dom_b = domain.encode("ascii")
    h = hashlib.shake_256()
    h.update(struct.pack("<Q", len(dom_b)))
    h.update(dom_b)
    h.update(struct.pack("<Q", len(key)))
    h.update(key)
    h.update(struct.pack("<Q", len(msg)))
    h.update(msg)
    return h.digest(32)


def sign_audit_receipt(payload_bytes: bytes) -> dict:
    """Produce tamper-evident SHA3-512 + KMAC256-256 (Da'at-v3 style) receipt envelope."""
    audit_key = hashlib.sha3_512(b"softtriad.softcrypt.imp9.audit.key.v1").digest()
    sha3_hex = hashlib.sha3_512(payload_bytes).hexdigest()
    kmac_hex = softcrypt_kmac256_256(audit_key, "softtriad.audit.daat.v3", payload_bytes).hex()
    return {
        "scheme": "softcrypt-imp9-daat-v3",
        "sha3_512": sha3_hex,
        "kmac256_256": kmac_hex,
    }
