#!/usr/bin/env python3
"""Test for ChaCha20 keystream / nonce reuse across .sorry-encrypted files.

Two independent tests:

1. Pairwise ciphertext-XOR
   If the same (key, nonce) was reused for two files, then
       XOR(ct_A, ct_B) == XOR(pt_A, pt_B)
   For two text plaintexts the result has low entropy (<7) and high
   printable-character ratio (>60%). Independent keystreams produce a result
   indistinguishable from random (entropy ~7.9, printable ~33%).

2. Known-plaintext keystream extraction + cross-file decrypt
   Recover keystream prefix bytes from one file using a guessed plaintext
   (e.g. PHP files start with `<?php`, JSON with `{`, XML with `<?xml`).
   Apply that keystream to the start of every other file. If output is
   readable text, the keystream was reused.

Usage:
    python3 keystream_test.py <directory_of_sorry_files>
    python3 keystream_test.py <file1.sorry> <file2.sorry> [...]
"""
from __future__ import annotations

import collections
import glob
import math
import os
import sys

HEADER_LEN = 2057
FOOTER_LEN = 4

# Plausible plaintext prefixes by filename suffix (before the .sorry suffix)
PLAINTEXT_GUESSES = {
    ".php":   [b"<?php", b"<?PHP", b"<?"],
    ".xml":   [b"<?xml", b"<?XML", b"<?xm"],
    ".json":  [b"{\n   ", b'{\n  "', b'{"', b"{\n", b"{ "],
    ".html":  [b"<!DOCT", b"<html", b"<HTML", b"<!--"],
    ".js":    [b"//", b"/*", b"\"use", b"const ", b"impor"],
    ".css":   [b"/*", b":root", b".navbar", b"@media", b"body "],
    ".sql":   [b"-- MyS", b"-- pg_", b"DROP T", b"CREATE", b"INSERT"],
    ".yml":   [b"---\n", b"versio", b"name: "],
    ".yaml":  [b"---\n", b"versio", b"name: "],
    ".md":    [b"# ", b"## ", b"---\n"],
    ".txt":   [],
    ".log":   [],
}


def shannon(b: bytes) -> float:
    if not b:
        return 0.0
    n = len(b)
    c = collections.Counter(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    return sum(1 for x in b if 9 <= x <= 13 or 32 <= x <= 126) / len(b)


def expand(args: list[str]) -> list[str]:
    out: list[str] = []
    for a in args:
        if os.path.isdir(a):
            out.extend(sorted(glob.glob(os.path.join(a, "*.sorry"))))
        else:
            out.append(a)
    return out


def guesses_for(filename: str) -> list[bytes]:
    base = filename
    if base.endswith(".sorry"):
        base = base[: -len(".sorry")]
    _, ext = os.path.splitext(base)
    return PLAINTEXT_GUESSES.get(ext.lower(), [])


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2

    paths = expand(argv[1:])
    if len(paths) < 2:
        print("[!] Need at least 2 .sorry files for pairwise comparison", file=sys.stderr)
        return 2

    samples: dict[str, bytes] = {}
    for p in paths:
        with open(p, "rb") as f:
            data = f.read()
        if len(data) <= HEADER_LEN + FOOTER_LEN:
            continue
        samples[os.path.basename(p)] = data[HEADER_LEN:-FOOTER_LEN]

    names = list(samples.keys())

    # --- Test 1: pairwise ct XOR ---
    print("=== Pairwise ciphertext-XOR test ===")
    print("Reuse fingerprint: entropy < 7.0 AND printable > 60%\n")
    print(f"{'pair':<60} {'len':>6} {'entropy':>8} {'printable%':>11} {'verdict':>12}")
    print("-" * 105)
    any_reuse = False
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = samples[names[i]], samples[names[j]]
            n = min(len(a), len(b))
            x = bytes(a[k] ^ b[k] for k in range(n))
            e = shannon(x)
            pr = printable_ratio(x)
            reuse = e < 7.0 and pr > 0.60
            any_reuse = any_reuse or reuse
            verdict = "REUSE!" if reuse else "independent"
            pair = f"{names[i][:28]} ^ {names[j][:28]}"
            print(f"{pair:<60} {n:>6} {e:>8.4f} {pr * 100:>10.1f}% {verdict:>12}")

    # --- Test 2: known-plaintext keystream extraction & cross-decrypt ---
    print("\n=== Known-plaintext keystream extraction ===")
    recovered: dict[str, list[tuple[bytes, bytes]]] = {}
    for fname, ct in samples.items():
        guesses = guesses_for(fname)
        if not guesses:
            continue
        max_g = max(len(g) for g in guesses)
        head = ct[:max_g]
        recovered[fname] = []
        print(f"\n{fname}  ciphertext head: {ct[:8].hex()}")
        for g in guesses:
            ks = bytes(head[i] ^ g[i] for i in range(len(g)))
            recovered[fname].append((g, ks))
            print(f"  guess {g!r:<14} -> keystream prefix: {ks.hex()}")

    print("\n=== Cross-decrypt test ===")
    print("If keystream is shared, applying one file's recovered keystream to")
    print("another file's ciphertext head should produce readable text.\n")
    cross_reuse = False
    for src, lst in recovered.items():
        if not lst:
            continue
        guess, ks = lst[0]
        print(f"-- using keystream derived from {src} (guess {guess!r}) --")
        for fname, ct in samples.items():
            if fname == src:
                continue
            decrypted = bytes(ct[i] ^ ks[i] for i in range(len(ks)))
            ok = printable_ratio(decrypted) > 0.7
            if ok:
                cross_reuse = True
            tag = "  <-- LOOKS LIKE PLAINTEXT!" if ok else ""
            print(f"   {fname:<40} -> {decrypted!r}{tag}")
        print()

    print("=" * 70)
    if any_reuse or cross_reuse:
        print("VERDICT: keystream reuse detected — partial decryption may be possible")
        return 1
    print("VERDICT: no keystream reuse detected — cipher implementation is sound")
    print("Decryption requires the operator's RSA-2048 private key.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
