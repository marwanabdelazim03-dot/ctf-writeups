#!/usr/bin/env python3
"""
corrupt-key-1 - solver

private.key is a PEM RSA private key with d, q, dp, dq, qinv zeroed out,
and the low half of p zeroed out too. n and e are intact.

Because this is a 1024-bit RSA modulus, it has very likely already been
factored and published on FactorDB. This script extracts n from the
corrupted key, queries FactorDB's API for its factors, reconstructs the
private key, and decrypts msg.enc.

Usage (in a folder containing private.key and msg.enc):
    pip install pycryptodome --break-system-packages
    python3 solve.py
"""
import base64
import json
import urllib.request

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5

KEY_FILE = "private.key"
CIPHERTEXT_FILE = "msg.enc"


def tlv(buf, i):
    """Minimal DER length/tag/value walker."""
    t = buf[i]
    l = buf[i + 1]
    i += 2
    if l & 0x80:
        nn = l & 0x7F
        l = int.from_bytes(buf[i:i + nn], "big")
        i += nn
    return t, l, i


def extract_n_e(key_path):
    lines = open(key_path).read().strip().splitlines()
    b64 = "".join(l.strip() for l in lines if not l.startswith("-----"))
    der = base64.b64decode(b64)

    _, _, i = tlv(der, 0)          # outer SEQUENCE
    _, l, j = tlv(der, i)          # version (INTEGER 0)
    i = j + l
    _, l, j = tlv(der, i)          # n
    n = int.from_bytes(der[j:j + l], "big")
    i = j + l
    _, l, j = tlv(der, i)          # e
    e = int.from_bytes(der[j:j + l], "big")
    return n, e


def factordb_lookup(n):
    url = f"http://factordb.com/api?query={n}"
    with urllib.request.urlopen(url, timeout=20) as resp:
        return json.loads(resp.read().decode())


def main():
    n, e = extract_n_e(KEY_FILE)
    print("n bits:", n.bit_length(), " e:", e)

    data = factordb_lookup(n)
    print("status:", data.get("status"))
    factors = data.get("factors", [])
    print("factors:", factors)

    if data.get("status") != "FF" or len(factors) != 2:
        raise SystemExit("n is not fully factored into exactly two primes on FactorDB")

    p = int(factors[0][0])
    q = int(factors[1][0])
    assert p * q == n, "p * q != n"
    print("p =", p)
    print("q =", q)

    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)

    key = RSA.construct((n, e, d, p, q))
    ciphertext = open(CIPHERTEXT_FILE, "rb").read()

    cipher = PKCS1_v1_5.new(key)
    sentinel = object()
    result = cipher.decrypt(ciphertext, sentinel)

    if result is sentinel:
        c = int.from_bytes(ciphertext, "big")
        m = pow(c, d, n)
        raw = m.to_bytes((m.bit_length() + 7) // 8, "big")
        print("PKCS1_v1_5 failed, raw RSA bytes:", raw)
    else:
        print("decrypted:", result)


if __name__ == "__main__":
    main()
