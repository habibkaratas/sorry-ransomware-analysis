# Analysis Methodology

How the IOCs and YARA rule in this repo were derived. Fully reproducible with
the scripts in `scripts/`.

## Inputs
- 4 in-the-wild `.sorry` files from a single victim (sizes 2,422 / 3,617 / 5,483
  / 5,949 bytes). The samples themselves are not published in this repo for
  victim privacy; only derived IOCs.

## Steps

### 1. Byte-level diff
Pairwise `cmp -l` across all 4 samples. First byte that differs: **offset 2058**
in every pair → first 2057 bytes are byte-identical = a fixed structural prefix.

```
$ cmp -l a.sorry b.sorry | head -1
2058  30 306
```

### 2. Header structure
- 16-byte magic at offset 0
- 9-byte trailer at offset 0x800: `F4 0B 00 B4 27 00 00 01 00`
- The last 4 bytes interpreted as `u32 LE` = `0x00010000` = 65,536, the 64KB
  intermittent-encryption chunk size.
- No PEM/DER/PE/ELF magic found inside the prefix → likely raw RSA-OAEP output
  + binary metadata.

Reproduce with `scripts/header_parse.py <file.sorry>`.

### 3. Cipher fingerprinting
Ciphertext (offset 0x809 to EOF-4) length modulo 16 across observed samples:
`{2, 4, 8, 13}` → not block-aligned → stream cipher. Public reporting confirms
ChaCha20.

Shannon entropy of the ciphertext region: ~7.95 bits/byte (max 8.0 for uniform
random over a byte alphabet) → cipher output is statistically indistinguishable
from random.

### 4. Keystream-reuse test
For every pair of ciphertexts `(A, B)`:
```
XOR(ct_A, ct_B) == XOR(pt_A, pt_B)   if (key, nonce) was reused
```
Two text plaintexts XORed produce a low-entropy, high-printable-ratio result.

Observed across all pairs:

| Pair | Length | Entropy | Printable% | Verdict |
|---|---|---|---|---|
| sample 1 ⊕ sample 2 | 361 | 7.42 | 35.7% | independent |
| sample 1 ⊕ sample 3 | 361 | 7.43 | 41.0% | independent |
| sample 1 ⊕ sample 4 | 361 | 7.48 | 41.3% | independent |
| sample 2 ⊕ sample 3 | 1556 | 7.88 | 39.1% | independent |
| sample 2 ⊕ sample 4 | 3422 | 7.95 | 39.9% | independent |
| sample 3 ⊕ sample 4 | 1556 | 7.86 | 40.1% | independent |

All entries indistinguishable from random → no keystream reuse.

Reproduce with `scripts/keystream_test.py <dir_or_files>`.

### 5. Known-plaintext keystream recovery
For each sample, computed
```
keystream_prefix = ct[:N] XOR guess(N)
```
for plausible file-start strings (`<?php`, `<?xml`, `{`). Then attempted to use
the recovered keystream to decrypt the start of every other sample → all
outputs non-printable → keystream is per-file unique. Confirms that nonces
differ even though the RSA-wrapped key blob is the same across files (i.e.
**same per-victim master key, different per-file nonce**, likely deterministic
from filename or path).

## Conclusion
The cipher is implemented correctly. Without the operator's RSA-2048 private
key, the files cannot be decrypted via known weakness vectors.

## Tooling
All steps reproducible with `scripts/analyze.py`, `scripts/header_parse.py`,
`scripts/keystream_test.py`. **Pure-Python stdlib only — no third-party
dependencies.**

## What we did NOT do
- Reverse-engineer the encryptor binary (binary was not in our possession at
  the time of this analysis)
- Network capture / sandbox detonation
- RSA modulus extraction from the binary (would require the binary)

If you have the encryptor ELF, please:
1. Submit its SHA-256 to <https://bazaar.abuse.ch/> tagged `sorry`
2. Open a PR adding the hash to `iocs/hashes.txt`
