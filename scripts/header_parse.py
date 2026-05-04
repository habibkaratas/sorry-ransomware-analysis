#!/usr/bin/env python3
"""Parse the 2057-byte fixed header of Sorry-ransomware-encrypted files.

Looks for:
  - Embedded RSA public-key blobs (DER/PEM markers)
  - PE/ELF/archive magic bytes anywhere inside the prefix
  - ASCII strings (>=4 chars)
  - Repeated byte runs / structural breaks
  - Windowed Shannon entropy to detect low-entropy structured regions
  - Best-fit window for plausible RSA-encrypted-key sizes (128/256/384/512 bytes)

Usage:
    python3 header_parse.py <encrypted_file.sorry>

The script reads only the first 2057 bytes; the rest of the file is ignored.
"""
from __future__ import annotations

import collections
import math
import re
import struct
import sys

HEADER_LEN = 2057  # 0x809


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2

    with open(argv[1], "rb") as f:
        data = f.read(HEADER_LEN)

    if len(data) < HEADER_LEN:
        print(f"[!] File too short: got {len(data)} bytes, expected at least {HEADER_LEN}",
              file=sys.stderr)
        return 1

    print(f"Header size: {len(data)} bytes (0x{len(data):x})\n")

    # 1) ASCII strings
    print("=== ASCII strings (>=4 chars) ===")
    strings = re.findall(rb"[\x20-\x7e]{4,}", data)
    if strings:
        for s in strings[:50]:
            print(f"  {s!r}")
        if len(strings) > 50:
            print(f"  ... ({len(strings) - 50} more)")
    else:
        print("  (none)")

    # 2) Embedded magic
    print("\n=== Embedded magic byte search ===")
    magics = {
        b"MZ":          "DOS/PE",
        b"\x7fELF":     "ELF",
        b"-----BEGIN":  "PEM",
        b"\x30\x82":    "DER SEQUENCE (likely ASN.1 / RSA key)",
        b"ssh-rsa":     "OpenSSH RSA",
        b"PK\x03\x04":  "ZIP",
        b"\x1f\x8b":    "GZIP",
        b"BZh":         "BZIP2",
        b"\xfd7zXZ":    "XZ",
        b"Salted__":    "OpenSSL enc",
    }
    found = False
    for m, name in magics.items():
        idx = data.find(m)
        if idx != -1:
            print(f"  offset 0x{idx:04x}: {name} ({m!r})")
            found = True
    if not found:
        print("  (no known magic embedded)")

    # 3) Windowed entropy
    def window_entropy(buf, size=64, step=32):
        out = []
        for off in range(0, len(buf) - size + 1, step):
            win = buf[off:off + size]
            n = len(win)
            c = collections.Counter(win)
            e = -sum((v / n) * math.log2(v / n) for v in c.values())
            out.append((off, e))
        return out

    print("\n=== Windowed entropy (64-byte window, 32-byte step) ===")
    we = window_entropy(data)
    emin = min(e for _, e in we)
    emax = max(e for _, e in we)
    emean = sum(e for _, e in we) / len(we)
    print(f"  min={emin:.3f}  max={emax:.3f}  mean={emean:.3f}")
    low = [(o, e) for o, e in we if e < 4.5]
    if low:
        print("  windows with entropy < 4.5 (structured):")
        for o, e in low:
            print(f"    0x{o:04x}: {e:.3f}  bytes={data[o:o+16].hex()}")
    else:
        print("  no structured low-entropy regions (header is uniformly high-entropy)")

    # 4) Byte runs
    print("\n=== Byte runs (>=4 of same byte) ===")
    runs = []
    i = 0
    while i < len(data):
        j = i
        while j < len(data) and data[j] == data[i]:
            j += 1
        if j - i >= 4:
            runs.append((i, j - i, data[i]))
        i = j
    if runs:
        for off, n, b in runs:
            print(f"  offset 0x{off:04x}: 0x{b:02x} repeated {n} times")
    else:
        print("  (no runs >= 4)")

    # 5) Tail dump
    print("\n=== Header tail (last 64 bytes) ===")
    tail = data[-64:]
    for off in range(0, len(tail), 16):
        chunk = tail[off:off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"  0x{len(data) - 64 + off:04x}: {hex_part:<48}  {asc_part}")

    # 6) Last 9 bytes interpretation
    print("\n=== Last 9 bytes interpretation: F4 0B 00 B4 27 00 00 01 00 ===")
    last9 = data[-9:]
    print(f"  raw: {last9.hex()}")
    if len(last9) >= 9:
        u32_a = struct.unpack("<I", last9[:4])[0]
        u32_c = struct.unpack("<I", last9[5:])[0]
        print(f"  u32 LE @ -9..-5: 0x{u32_a:08x} = {u32_a}")
        print(f"  u32 LE @ -4..  : 0x{u32_c:08x} = {u32_c}  "
              f"({'64KB chunk size' if u32_c == 0x10000 else 'unknown'})")

    # 7) Best-fit RSA-key window scan
    print("\n=== Plausible RSA-encrypted-key window (max-entropy scan) ===")
    for size_hint in (128, 256, 384, 512):
        if size_hint > len(data):
            continue
        best = None
        for off in range(0, len(data) - size_hint + 1, 16):
            win = data[off:off + size_hint]
            n = len(win)
            c = collections.Counter(win)
            e = -sum((v / n) * math.log2(v / n) for v in c.values())
            if best is None or e > best[1]:
                best = (off, e, win)
        if best:
            print(f"  size {size_hint:>4}: best entropy {best[1]:.4f} at offset 0x{best[0]:04x}")

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
