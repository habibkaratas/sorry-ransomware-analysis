#!/usr/bin/env python3
"""Static structural analysis of .sorry ransomware-encrypted files.

Computes per-file:
  - Total size and ciphertext-region size
  - Ciphertext alignment vs 16 (block-cipher detector)
  - Shannon entropy of full file vs ciphertext region
  - Chi-square uniformity of the ciphertext
  - Trailing-zero footer length
  - Hex dump of magic header and last 32 bytes

Usage:
    python3 analyze.py <file_or_directory> [<file_or_directory> ...]

Exits 0 if all inputs look like Sorry-ransomware encrypted files.
"""
from __future__ import annotations

import collections
import glob
import math
import os
import sys

HEADER_LEN = 2057  # 0x809 — identical fixed prefix across every Sorry-encrypted file


def shannon(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def chi_square_uniform(data: bytes) -> float:
    n = len(data)
    if n == 0:
        return 0.0
    expected = n / 256
    counts = collections.Counter(data)
    return sum(((counts.get(b, 0) - expected) ** 2) / expected for b in range(256))


def looks_like_sorry(data: bytes) -> bool:
    if len(data) <= HEADER_LEN:
        return False
    if data[:8] != b"\x99\x00\x00\x08\x00\x21\xca\x68":
        return False
    if data[0x800:0x809] != b"\xf4\x0b\x00\xb4\x27\x00\x00\x01\x00":
        return False
    if data[-4:] != b"\x00\x00\x00\x00":
        return False
    return True


def expand_paths(args: list[str]) -> list[str]:
    out: list[str] = []
    for a in args:
        if os.path.isdir(a):
            out.extend(sorted(glob.glob(os.path.join(a, "**", "*.sorry"), recursive=True)))
        else:
            out.append(a)
    return out


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2

    paths = expand_paths(argv[1:])
    if not paths:
        print("[!] No input files found", file=sys.stderr)
        return 2

    print(f"{'file':<40} {'size':>7} {'ct_len':>7} {'mod16':>5} "
          f"{'ent_full':>8} {'ent_ct':>7} {'chi':>9} {'tail0':>5} {'is_sorry':>8}")
    print("-" * 110)

    all_match = True
    for path in paths:
        with open(path, "rb") as f:
            data = f.read()
        ct = data[HEADER_LEN:]
        tail0 = 0
        for b in reversed(ct):
            if b == 0:
                tail0 += 1
            else:
                break
        is_sorry = looks_like_sorry(data)
        all_match = all_match and is_sorry
        print(f"{os.path.basename(path):<40} {len(data):>7} {len(ct):>7} "
              f"{len(ct) % 16:>5} {shannon(data):>8.4f} {shannon(ct):>7.4f} "
              f"{chi_square_uniform(ct):>9.1f} {tail0:>5} "
              f"{'YES' if is_sorry else 'no':>8}")

    if paths and len(paths) >= 1:
        with open(paths[0], "rb") as f:
            data = f.read()
        print("\n=== Magic header (offset 0, 16 bytes) ===")
        print(" ".join(f"{b:02x}" for b in data[:16]))
        print("\n=== Header tail marker (offset 0x800-0x809) ===")
        print(" ".join(f"{b:02x}" for b in data[0x800:0x809]))
        print("\n=== File footer (last 8 bytes) ===")
        print(" ".join(f"{b:02x}" for b in data[-8:]))

    return 0 if all_match else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
