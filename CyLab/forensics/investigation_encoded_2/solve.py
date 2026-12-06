#!/usr/bin/env python3
"""
investigation_encoded_2 - solver

Builds the encoder's codebook empirically by feeding every valid character
through the recovered binary, then inverts it on the captured output file.

Usage (in a folder containing the executable `mystery` and the target file):
    python3 solve.py
"""
import re
import string
import subprocess

BINARY = "./mystery"
TARGET = "investigation-encoded-2-output"
ALPHABET = string.ascii_lowercase + string.digits  # the encoder's alphabet


def to_bits(path):
    with open(path, "rb") as f:
        return "".join(f"{b:08b}" for b in f.read())


def to_symbols(bitstr):
    """Bitstream -> list of dot/dash strings.
    1 = dot, 111 = dash, 0 = gap inside a symbol, 000 = gap between symbols.
    Trailing zeros are byte padding."""
    tokens = [t for t in re.split(r"0{3,}", bitstr.strip("0")) if t]
    return [
        "".join("-" if len(run) == 3 else "." for run in re.findall(r"1+", tok))
        for tok in tokens
    ]


def encode(text):
    """Run the real binary on `text` and return the symbol list it produced."""
    with open("flag.txt", "w") as f:
        f.write(text)
    subprocess.run([BINARY], capture_output=True)
    return to_symbols(to_bits("output"))


# 1) Build the codebook: the binary needs >= 10 chars, so repeat each char 10x.
codebook = {}
for ch in ALPHABET:
    symbols = encode(ch * 10)
    assert len(set(symbols)) == 1, f"position-dependent code for {ch!r}: {symbols}"
    codebook[ch] = symbols[0]

reverse = {}
for ch, code in codebook.items():
    assert code not in reverse, f"collision: {ch!r} and {reverse[code]!r} -> {code}"
    reverse[code] = ch

# 2) Decode the captured output.
target_symbols = to_symbols(to_bits(TARGET))
decoded = "".join(reverse.get(s, "?") for s in target_symbols)
print("decoded :", decoded)
print("length  :", len(decoded), "| zeros:", decoded.count("0"))

# 3) Verify: re-encode the result with the real binary and compare.
encode(decoded)
ok = open("output", "rb").read() == open(TARGET, "rb").read()
print("verified:", "MATCH" if ok else "MISMATCH")
