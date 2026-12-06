# corrupt-key-1 — Writeup

| | |
|---|---|
| **Platform** | CyLab Security Academy (The Gauntlet learning path) |
| **Original** | picoMini by redpwn |
| **Category** | Cryptography |
| **Difficulty** | Hard |
| **Author** | Tux |

![Challenge page](images/01-challenge-page.png)

## TL;DR

The challenge gives an RSA private key (`private.key`) with most of its fields zeroed out and a ciphertext (`msg.enc`). Only `n`, `e`, and the upper half of `p` survive intact. Rather than trying to recover the missing half of `p` (which sits right at the theoretical limit of a Coppersmith "known high bits" attack and didn't factor in reasonable time with hand-rolled lattice code), the modulus turned out to already be factored on **FactorDB**, since 1024-bit RSA is weak by today's standards. Pulling `p` and `q` from FactorDB, reconstructing the private key, and decrypting `msg.enc` gives the flag directly.

**Flag:** `picoCTF{d741543f172970457e6a9aaa890935b8}`

---

## 1. Files

- `private.key` — a PEM-encoded RSA private key, 902 bytes
- `msg.enc` — 128 bytes, the ciphertext (consistent with a 1024-bit RSA modulus)

```bash
cd ~/Downloads
file private.key
wc -c private.key
cat private.key
```

![Viewing the key and first DER parse](images/02-view-private-key-and-first-parse.png)

`file` confirms it's a standard `PEM RSA PRIVATE KEY`. Looking at the base64 body, large stretches are just `A` characters, which decode to `0x00` bytes — a strong hint that most of the structure has been zeroed.

## 2. Parsing the DER structure

An RSA private key (PKCS#1) is a DER `SEQUENCE` containing, in order:

```
version, n, e, d, p, q, dp (d mod p-1), dq (d mod q-1), qinv (q^-1 mod p)
```

A small hand-rolled TLV (tag-length-value) walker reads each field's length and value without needing a full ASN.1 library, since the corruption might otherwise confuse a strict parser:

```python
def tlv(buf, i):
    t = buf[i]; l = buf[i+1]; i += 2
    if l & 0x80:
        nn = l & 0x7f
        l = int.from_bytes(buf[i:i+nn], 'big')
        i += nn
    return t, l, i
```

Walking all nine fields and printing their bit lengths and non-zero byte ranges:

![Field byte ranges](images/03-field-byte-ranges.png)

Results:

| Field | Bits | Status |
|-------|------|--------|
| `n` | 1024 | intact |
| `e` | 17 | intact (`65537`) |
| `d` | — | **all zero** |
| `p` | 512 | **upper 256 bits intact, lower 256 bits zeroed** |
| `q` | — | **all zero** |
| `dp`, `dq`, `qinv` | — | **all zero** |

Dumping the raw hex of the `p` field confirms exactly where the corruption starts:

![p field hex dump](images/05-p-field-hex-dump.png)

```
00 e700568ff506bd5892af92592125e06cbe9bd45dfeafe931a333c13463023d4f 0000...0000
```

The top 32 bytes (256 bits) of `p` are intact; the bottom 32 bytes are all zero.

## 3. First approach: Coppersmith's attack (dead end here)

Knowing the top half of one RSA prime is a textbook case for **Coppersmith's method with known high-order bits**: if you know enough of the most-significant bits of a factor of `n`, you can recover the rest via lattice reduction (LLL) instead of brute force. The catch: 256 known bits out of 512 is *exactly* the theoretical boundary (50%) where this attack still works in principle, but succeeds with vanishingly small margin — and it's extremely sensitive to the lattice parameters (`m`, `t`) used.

Several hand-rolled implementations (using Sage's built-in `small_roots` with various `beta`/`epsilon`, and a manual Howgrave-Graham lattice construction) were tried:

![Failed Coppersmith attempts](images/04-coppersmith-attempts-fail.png)

Every attempt either returned no roots, or returned a "root" far outside the valid bound (meaning the reduced lattice basis vector wasn't actually short enough — a spurious result, not a real solution). At exactly the theoretical edge case, getting this right requires a carefully tuned, well-tested implementation, which wasn't worth chasing further once a much simpler path turned up.

## 4. Second approach: just factor `n` — it's already public

A key detail: this is 1024-bit RSA, which has been factorable with enough compute for years, and challenge-generated 1024-bit moduli frequently end up already recorded on public factoring databases. Extracting `n` from the key and checking **FactorDB** (factordb.com) confirmed this:

```bash
python3 -c "
import base64
lines = open('private.key').read().strip().splitlines()
b64 = ''.join(l.strip() for l in lines if not l.startswith('-----'))
der = base64.b64decode(b64)
def tlv(buf, i):
    t = buf[i]; l = buf[i+1]; i += 2
    if l & 0x80:
        nn = l & 0x7f; l = int.from_bytes(buf[i:i+nn], 'big'); i += nn
    return t, l, i
t, l, i = tlv(der, 0)
t, l, j = tlv(der, i)   # version
i = j + l
t, l, j = tlv(der, i)   # n
print(int.from_bytes(der[j:j+l], 'big'))
"
```

![Extracting n as a decimal integer](images/06-extract-n-decimal.png)

Pasting `n` into FactorDB's search box:

![FactorDB result — Fully Factored](images/07-factordb-lookup.png)

Status **FF (Fully Factored)**, with `n = p × q` for two 155-digit primes.

## 5. Reconstructing the key and decrypting

Rather than manually copying 155-digit numbers by hand (error-prone), the final script queries **FactorDB's API** directly and parses the JSON response:

```
GET http://factordb.com/api?query=<n>
```

This returns the exact factors as strings, which are then used to rebuild the private key with PyCryptodome and decrypt `msg.enc`:

```bash
pip install pycryptodome --break-system-packages
python3 solve.py
```

![Final solve script output with the flag](images/08-final-solve-and-flag.png)

```
n bits: 1024  e: 65537
status: FF
p = 1072580240311350016090596244560447016717936810901672252316796717620240...5503110781
q = 1209852086459819875729413534146538806208743110928522428344031441468...47051090363
decrypted: b'Here is your flag: picoCTF{d741543f172970457e6a9aaa890935b8}'
```

## 6. Solver

[`solve.py`](solve.py) automates steps 4–5: it extracts `n` and `e` from the corrupted key, queries FactorDB's API, reconstructs the RSA private key, and decrypts `msg.enc`.

```bash
# in a folder containing: private.key, msg.enc
pip install pycryptodome --break-system-packages
python3 solve.py
```

Expected output:

```
n bits: 1024  e: 65537
status: FF
factors: [['<p>', 1], ['<q>', 1]]
p = <p>
q = <q>
decrypted: b'Here is your flag: picoCTF{d741543f172970457e6a9aaa890935b8}'
```

Requires internet access to reach factordb.com.

## Takeaways

- Before reaching for heavy cryptanalysis (lattice attacks, Coppersmith, etc.), check whether the modulus is small enough to already be factored publicly — 1024-bit RSA is within that range today.
- A "known high bits" partial-key-exposure attack is theoretically solvable right up to 50% known bits, but at that exact boundary a naive or hand-rolled implementation can easily fail or return spurious roots; don't burn time tuning lattice parameters before ruling out simpler options.
- A DER/ASN.1 structure can be parsed with a handful of lines (tag, length, value) without pulling in a full parsing library — useful when the data is partially corrupted and a strict parser might choke.
- Automate lookups (e.g. via an API) instead of copying large numbers by hand; a single mistyped digit in a 155-digit prime silently breaks everything downstream.

## Flag

```
picoCTF{d741543f172970457e6a9aaa890935b8}
```
