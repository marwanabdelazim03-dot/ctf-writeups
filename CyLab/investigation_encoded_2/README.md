# investigation_encoded_2 — Writeup

| | |
|---|---|
| **Platform** | CyLab Security Academy (The Gauntlet learning path) |
| **Original** | picoCTF 2019 |
| **Category** | Forensics |
| **Difficulty** | Hard |
| **Author** | Santiago C |
| **Flag format** | Raw lowercase letters and digits — *not* `academy{...}` |

![Challenge page](images/01-challenge.png)

## TL;DR

The challenge gives an encoder binary and the 57-byte output it produced from a hidden `flag.txt`. The encoder turns each character into a Morse-like symbol, using a **non-standard codebook** (the character's index is transformed arithmetically before the lookup), and writes the symbols as a bitstream. Rather than reverse-engineering the index arithmetic, I built the codebook **black-box** by feeding every valid character through the binary, inverted it, and decoded the captured output. The result was verified by re-encoding it with the binary and comparing byte-for-byte.

**Flag:** `t1m3f1i3500000000000b6157a5c`

---

## 1. Files

The challenge provides two files:

- `no_auth_mistery` — the encoder (ELF 64-bit x86-64, not stripped)
- `investigation-encoded-2-output` — 57 bytes, the encoded flag

![Downloaded files](images/02-downloads.png)

I copied the binary and made it executable:

```bash
cd ~/Downloads
cp no_auth_mistery mystery && chmod +x mystery
file mystery
strings mystery | less
xxd investigation-encoded-2-output
```

![file and xxd output](images/06-file-xxd.png)

`file` confirms a dynamically linked, **not stripped** ELF, so function and variable names are available.

## 2. Static triage with `strings`

![strings part 1](images/03-strings-1.png)
![strings part 2](images/04-strings-2.png)
![strings part 3](images/05-strings-3.png)

Useful findings:

| Strings / symbols | What they tell us |
|---|---|
| `flag.txt`, `output`, `I'm Done, check file ./output` | Reads `./flag.txt`, writes `./output` |
| `Error, min characters in input.txt should be 10` | Input must be **at least 10 characters** |
| `Invalid Characters in flag.txt`, `isValid`, `badChars` | The input alphabet is restricted |
| `lower` | Input is lowercased |
| `encode`, `getValue`, `save`, `indexTable`, `secret` | The encoder logic and its lookup data |
| `buffChar`, `remain`, `fputc` | Bits are buffered and flushed one byte at a time |
| `socket`, `connect`, `gethostbyname`, `Auth: ...`, `Could not connect to Auth Server` | A `login` routine that talks to a server — not needed here (this build is `no_auth`) |

The `buffChar` / `remain` / `fputc` combination points at a **bit-packing encoder**: it produces a variable-length bitstream and writes a byte whenever 8 bits are ready.

## 3. Looking at the output

```
00000000: baa3 aebb 8a3a ab8e aa3a ebb8 ea8e aae2
00000010: eae8 eab8 eab8 eab8 eab8 eab8 eab8 eab8
00000020: eab8 eab8 eab8 eab8 abb8 aeea 3aeb b8ba
00000030: ba3a ba2b bb8b aba2 e0
```

Two observations:

1. The bytes contain only runs of `1`, `111`, `0`, `000` when written in binary. That is **Morse timing**: dot = `1`, dash = `111`, gap inside a symbol = `0`, gap between symbols = `000`.
2. The long repeated `eab8` block (`11101010 10111000`) is one symbol repeated many times, i.e. the same character repeated.

## 4. Black-box testing

Instead of reading the disassembly, I fed the binary known inputs (it needs ≥ 10 characters):

```bash
printf 'aaaaaaaaaa' > flag.txt && ./mystery && xxd output
printf 'aaaaaaaaab' > flag.txt && ./mystery && xxd output
printf 'abcdefghij' > flag.txt && ./mystery && xxd output
...
```

![Black-box test](images/07-blackbox-test.png)

Conclusions:

- The output is a stream of Morse-style symbols, each followed by `000`, then zero-padded to a whole byte.
- The code for a character does **not** depend on its neighbours (changing the last character only changes the last symbol).
- A normal Morse table does not apply: e.g. `a` encodes as `..---`, which is the standard Morse for `2`, not `.-`.

### Padding check

To make sure trailing zeros in the decoded text are real characters and not padding, I encoded a 10-char and an 11-char input:

![Padding test](images/09-padding-test.png)

Both only differ by the final symbol plus bit-padding up to the byte boundary — the encoder never appends a `0` **character** as padding. So any `0` in the decoded text is a genuine input character.

## 5. The hints

Hint 1 confirms the alphabet is **lowercase letters + digits** and that this is not just part 1 again (the first challenge's codebook had no digits):

![Hint 1](images/10-hint1.png)

Hint 3 says the character's alphabet position is not the row it reads from — an **arithmetic transform on the index** is applied in between — and to invert it **when building the codebook**, not after decoding:

![Hint 3](images/11-hint3.png)

That matches what we saw: the encoder maps each character to a Morse symbol from a *shifted* position.

## 6. Building the codebook empirically

Because I can run the encoder, I don't need to recover the index arithmetic. For each character in `a–z0–9` I encode `ch * 10` and record the symbol it produces. Then I invert that mapping.

Resulting codebook (excerpt from the script's output):

![Codebook](images/12-codebook.png)

All 36 characters produce distinct symbols (no collisions), so the mapping is invertible. Some symbols (e.g. `.-...`, `.----.`) do not exist in standard Morse — more evidence that the codebook is non-standard.

## 7. Decoding

Splitting the target bitstream on `000` and converting runs of `1` to dot/dash gives the symbol list, which is then looked up in the inverted codebook:

![First decode](images/08-first-decode.png)

Decoded text:

```
t1m3f1i3500000000000b6157a5c
```

That is `t1m3f1i35` ("time flies"), **eleven** `0` characters, then `b6157a5c` — 28 characters total.

## 8. Verification

The decisive check: write the decoded text into `flag.txt`, run the original encoder and compare against the challenge file.

```bash
python3 -c "open('flag.txt','w').write('t1m3f1i35'+'0'*11+'b6157a5c')"
./mystery
cmp output investigation-encoded-2-output && echo MATCH
```

![cmp MATCH](images/13-cmp-match.png)

`MATCH` and identical `xxd` dumps: the decoded plaintext re-encodes to exactly the 57 bytes we were given.

## 9. Submitting the flag — pitfalls

My first attempts were rejected, for two reasons worth noting:

1. **Wrong wrapper.** I tried `academy{...}` and `picoCTF{...}`. The task explicitly says the flag is *not* in the `academy{XXX}` format, and Hint 1 says it uses only lowercase letters and numbers, so the flag is submitted **raw**, with no prefix or braces.
2. **Wrong number of zeros.** The flag contains **11** zeros in a row. When typing it by hand, it's easy to enter 10. Counting zeros in code (`decoded.count('0')`) and copy-pasting from the terminal avoids this.

Rejected attempts (wrapped in a prefix, and with only 10 zeros):

![Rejected: picoCTF wrapper](images/15-rejected-picoctf.png)
![Rejected: academy wrapper](images/16-rejected-academy.png)

Submitting the raw string with exactly 11 zeros solved it:

![Challenge solved](images/14-solved.png)

Final accepted answer:

```
t1m3f1i3500000000000b6157a5c
```

## 10. Solver

[`solve.py`](solve.py) automates the whole process: it builds the codebook from the binary, decodes the target, and verifies by re-encoding.

```bash
# in a folder containing: mystery (executable) and investigation-encoded-2-output
python3 solve.py
```

Expected output:

```
decoded : t1m3f1i3500000000000b6157a5c
length  : 28 | zeros: 11
verified: MATCH
```

## Takeaways

- When you have the encoder, treat it as an **oracle**: build the mapping empirically and invert it instead of fully reversing the code.
- Use **known-plaintext** inputs (`aaaa…`, `abcdefghij`) to learn per-character codes, position dependence and padding behaviour.
- Always **verify** a decode by re-encoding it and comparing to the original artefact.
- Read the challenge text and hints carefully for the **flag format** — here, raw lowercase + digits.
- Count repeated characters programmatically; don't trust your eyes.

## Flag

```
t1m3f1i3500000000000b6157a5c
```
