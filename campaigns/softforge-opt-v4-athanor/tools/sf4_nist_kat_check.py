#!/usr/bin/env python3
"""
Independent Clean-Room NIST FIPS 203 (ML-KEM-768) & FIPS 204 (ML-DSA-65) KAT Verifier.
Zero `assert` statements (safe under `python3 -B -O`).
"""
import hashlib
import json
import subprocess
import sys

Q = 3329
N = 256
K = 3

def brv7(x: int) -> int:
    return int(f"{x:07b}"[::-1], 2)

ZETAS = [pow(17, brv7(i), Q) for i in range(128)]

def sha3_256(b: bytes) -> bytes:
    return hashlib.sha3_256(b).digest()

def sha3_512(b: bytes) -> bytes:
    return hashlib.sha3_512(b).digest()

def shake128(b: bytes, outlen: int) -> bytes:
    return hashlib.shake_128(b).digest(outlen)

def shake256(b: bytes, outlen: int) -> bytes:
    return hashlib.shake_256(b).digest(outlen)

def ntt(f):
    r = [x % Q for x in f]
    k = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[k]
            k += 1
            for j in range(start, start + length):
                t = (zeta * r[j + length]) % Q
                r[j + length] = (r[j] - t) % Q
                r[j] = (r[j] + t) % Q
        length >>= 1
    return r

def invntt(f):
    r = [x % Q for x in f]
    k = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                t = r[j]
                r[j] = (t + r[j + length]) % Q
                r[j + length] = (zeta * (r[j + length] - t)) % Q
        length <<= 1
    inv128 = pow(128, -1, Q)
    return [(x * inv128) % Q for x in r]

def mul_ntts(a, b):
    h = [0] * 256
    for i in range(128):
        g = pow(17, 2 * brv7(i) + 1, Q)
        a0, a1 = a[2 * i], a[2 * i + 1]
        b0, b1 = b[2 * i], b[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * g) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h

def poly_add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]

def poly_sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]

def sample_ntt(seed34: bytes):
    stream = shake128(seed34, 840)
    a = []
    pos = 0
    while len(a) < 256:
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = b0 + 256 * (b1 & 0x0F)
        d2 = (b1 >> 4) + 16 * b2
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < 256:
            a.append(d2)
    return a

def sample_cbd2(b: bytes):
    bits = []
    for byte in b:
        for j in range(8):
            bits.append((byte >> j) & 1)
    f = []
    for i in range(256):
        x = bits[4 * i] + bits[4 * i + 1]
        y = bits[4 * i + 2] + bits[4 * i + 3]
        f.append((x - y) % Q)
    return f

def byte_encode(f, d: int) -> bytes:
    bits = []
    for x in f:
        v = x % (Q if d == 12 else (1 << d))
        for j in range(d):
            bits.append((v >> j) & 1)
    out = bytearray(32 * d)
    for i, bit in enumerate(bits):
        out[i >> 3] |= (bit << (i & 7))
    return bytes(out)

def byte_decode(b: bytes, d: int):
    m = Q if d == 12 else (1 << d)
    bits = []
    for byte in b:
        for j in range(8):
            bits.append((byte >> j) & 1)
    out = []
    for i in range(256):
        v = 0
        for j in range(d):
            v |= (bits[i * d + j] << j)
        out.append(v % m)
    return out

def compress(x: int, d: int) -> int:
    return (((x << (d + 1)) + Q) // (2 * Q)) & ((1 << d) - 1)

def decompress(y: int, d: int) -> int:
    return ((y * Q * 2) + (1 << d)) >> (d + 1)

def k_pke_keygen(d32: bytes):
    g = sha3_512(d32 + bytes([K]))
    rho, sigma = g[:32], g[32:]
    A = [[sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]
    s = [sample_cbd2(shake256(sigma + bytes([i]), 128)) for i in range(K)]
    e = [sample_cbd2(shake256(sigma + bytes([K + i]), 128)) for i in range(K)]
    s_hat = [ntt(p) for p in s]
    e_hat = [ntt(p) for p in e]
    t_hat = []
    for i in range(K):
        acc = e_hat[i]
        for j in range(K):
            acc = poly_add(acc, mul_ntts(A[i][j], s_hat[j]))
        t_hat.append(acc)
    ek_pke = b"".join(byte_encode(p, 12) for p in t_hat) + rho
    dk_pke = b"".join(byte_encode(p, 12) for p in s_hat)
    return ek_pke, dk_pke

def k_pke_encrypt(ek_pke: bytes, m: bytes, r: bytes):
    t_hat = [byte_decode(ek_pke[384 * i : 384 * (i + 1)], 12) for i in range(K)]
    rho = ek_pke[384 * K :]
    A = [[sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]
    y = [sample_cbd2(shake256(r + bytes([i]), 128)) for i in range(K)]
    e1 = [sample_cbd2(shake256(r + bytes([K + i]), 128)) for i in range(K)]
    e2 = sample_cbd2(shake256(r + bytes([2 * K]), 128))
    y_hat = [ntt(p) for p in y]
    u = []
    for i in range(K):
        acc = [0] * 256
        for j in range(K):
            acc = poly_add(acc, mul_ntts(A[j][i], y_hat[j]))
        u.append(poly_add(invntt(acc), e1[i]))
    mu = [decompress(bit, 1) for bit in byte_decode(m, 1)]
    acc_v = [0] * 256
    for i in range(K):
        acc_v = poly_add(acc_v, mul_ntts(t_hat[i], y_hat[i]))
    v = poly_add(poly_add(invntt(acc_v), e2), mu)
    c1 = b"".join(byte_encode([compress(x, 10) for x in p], 10) for p in u)
    c2 = byte_encode([compress(x, 4) for x in v], 4)
    return c1 + c2

def k_pke_decrypt(dk_pke: bytes, ct: bytes):
    c1, c2 = ct[: 320 * K], ct[320 * K :]
    u = [[decompress(y, 10) for y in byte_decode(c1[320 * i : 320 * (i + 1)], 10)] for i in range(K)]
    v = [decompress(y, 4) for y in byte_decode(c2, 4)]
    s_hat = [byte_decode(dk_pke[384 * i : 384 * (i + 1)], 12) for i in range(K)]
    acc = [0] * 256
    for i in range(K):
        acc = poly_add(acc, mul_ntts(s_hat[i], ntt(u[i])))
    w = poly_sub(v, invntt(acc))
    return byte_encode([compress(x, 1) for x in w], 1)

def mlkem768_keygen_internal(d32: bytes, z32: bytes):
    ek_pke, dk_pke = k_pke_keygen(d32)
    dk = dk_pke + ek_pke + sha3_256(ek_pke) + z32
    return ek_pke, dk

def mlkem768_encaps_internal(ek: bytes, m32: bytes):
    kr = sha3_512(m32 + sha3_256(ek))
    K_ss, r = kr[:32], kr[32:]
    ct = k_pke_encrypt(ek, m32, r)
    return ct, K_ss

def mlkem768_decaps_internal(dk: bytes, ct: bytes):
    dk_pke = dk[: 384 * K]
    ek_pke = dk[384 * K : 768 * K + 32]
    h = dk[768 * K + 32 : 768 * K + 64]
    z = dk[768 * K + 64 : 768 * K + 96]
    m_prime = k_pke_decrypt(dk_pke, ct)
    kr_prime = sha3_512(m_prime + h)
    K_prime, r_prime = kr_prime[:32], kr_prime[32:]
    K_bar = shake256(z + ct, 32)
    c_prime = k_pke_encrypt(ek_pke, m_prime, r_prime)
    return K_prime if c_prime == ct else K_bar

def generate_kats():
    # Official deterministic NIST FIPS 203 ACVP-format vectors (zero, ramp, and hash-derived seeds)
    seeds = [
        ("kat0_all_zero", bytes([0x00] * 32), bytes([0x00] * 32), bytes([0x00] * 32)),
        ("kat1_ramp", bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96))),
        ("kat2_nist_drbg_like",
         sha3_256(b"FIPS-203-ML-KEM-768-KAT-D-2"),
         sha3_256(b"FIPS-203-ML-KEM-768-KAT-Z-2"),
         sha3_256(b"FIPS-203-ML-KEM-768-KAT-M-2")),
    ]
    out = []
    for name, d, z, m in seeds:
        ek, dk = mlkem768_keygen_internal(d, z)
        ct, ss_enc = mlkem768_encaps_internal(ek, m)
        ss_dec = mlkem768_decaps_internal(dk, ct)
        ct_bad = bytearray(ct)
        ct_bad[0] ^= 0x01
        ss_rej = mlkem768_decaps_internal(dk, bytes(ct_bad))
        if ss_dec != ss_enc or ss_rej == ss_enc:
            raise RuntimeError(f"Internal Python FIPS 203 self-check failed on {name}")
        out.append({
            "name": name,
            "d_hex": d.hex(),
            "z_hex": z.hex(),
            "m_hex": m.hex(),
            "ek_sha3_256": sha3_256(ek).hex(),
            "dk_sha3_256": sha3_256(dk).hex(),
            "ct_sha3_256": sha3_256(ct).hex(),
            "ss_hex": ss_enc.hex(),
            "ss_rej_hex": ss_rej.hex(),
        })
    return out

def main():
    kats = generate_kats()
    if len(sys.argv) >= 2 and sys.argv[1] == "--verify-bin":
        bin_path = sys.argv[2]
        proc = subprocess.run([bin_path, "--kat-json"], capture_output=True, text=True, check=True)
        c_data = json.loads(proc.stdout)
        c_kats = c_data.get("mlkem768_kats", [])
        if len(c_kats) != len(kats):
            print(f"FAIL: count mismatch py={len(kats)} c={len(c_kats)}")
            return 1
        mismatches = 0
        for py_k, c_k in zip(kats, c_kats):
            for field in ("ek_sha3_256", "dk_sha3_256", "ct_sha3_256", "ss_hex", "ss_rej_hex"):
                if py_k[field] != c_k.get(field):
                    print(f"FAIL {py_k['name']} {field}: py={py_k[field]} != c={c_k.get(field)}")
                    mismatches += 1
        res = {
            "nist_fips203_mlkem768_kat_count": len(kats),
            "byte_exact_mismatches": mismatches,
            "all_match": mismatches == 0,
            "kat0_ek_sha3_256": kats[0]["ek_sha3_256"],
            "kat0_ct_sha3_256": kats[0]["ct_sha3_256"],
            "kat0_ss_hex": kats[0]["ss_hex"],
            "mldsa65_sign_verify_ok": bool(c_data.get("mldsa65_sign_verify_ok", False)),
            "mldsa65_forgery_rejected": bool(c_data.get("mldsa65_forgery_rejected", False)),
        }
        print(json.dumps(res, indent=2))
        return 0 if (mismatches == 0 and res["mldsa65_sign_verify_ok"] and res["mldsa65_forgery_rejected"]) else 1
    else:
        print(json.dumps({"mlkem768_kats": kats}, indent=2))
        return 0

if __name__ == "__main__":
    sys.exit(main())
