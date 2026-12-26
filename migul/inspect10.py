#!/usr/bin/env python3
"""Tenth pass: brute-force decrypt all obfuscated const strings.

For every 8-byte aligned address in the const blob, try lengths 4..64 and
seed offsets {8,0x10,0x18,0x20,0x28,0x30,0x38}; keep results that are
printable and NUL-terminated.

Usage: inspect10.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import sys
from pathlib import Path

MASK = (1 << 64) - 1
STATE0 = 0x9E3779B97F4A7C15
MUL1 = 0xBF58476D1CE4E5B9
MUL2 = 0x94D049BB133111EB
STEP = 0x9E3779B1
SEED_OFFS = (0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38)


def decrypt(ct: bytes, seed: int) -> bytes:
    state = STATE0
    out = bytearray()
    for i, b in enumerate(ct):
        h = (state + seed) & MASK
        h ^= h >> 30
        h = (h * MUL1) & MASK
        h ^= h >> 27
        h = (h * MUL2) & MASK
        h ^= h >> 31
        out.append(b ^ ((h >> ((i * 8) & 63)) & 0xFF))
        state = (state + STEP) & MASK
    return bytes(out)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: inspect10.py <Payload-dir> <outdir>", file=sys.stderr)
        return 2
    root, out = Path(argv[1]), Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)
    apps = sorted((p for p in root.rglob("*.app") if p.is_dir()), key=lambda p: len(p.parts))
    if not apps:
        return 3
    app = apps[0]
    blob = (app / "Frameworks/Wine.framework/Wine").read_bytes()

    lo = 0x126F50
    hi = 0x12C000
    found = []
    for addr in range(lo, hi, 8):
        for seed_off in SEED_OFFS:
            seed = int.from_bytes(blob[addr + seed_off : addr + seed_off + 8], "little")
            for length in range(4, 65):
                ct = blob[addr : addr + length]
                if len(ct) < length:
                    break
                plain = decrypt(ct, seed)
                if plain[-1] != 0:
                    continue
                body = plain[:-1]
                if not body or any(b < 0x20 or b > 0x7E for b in body):
                    continue
                text = body.decode("ascii")
                if sum(c.isalnum() for c in text) < 3:
                    continue
                found.append((addr, length, seed_off, text))
                break  # first valid length for this (addr, seed_off)

    lines: list[str] = []
    say = lines.append
    say(f"binary: {len(blob)} bytes; found {len(found)} strings")
    for addr, length, seed_off, text in sorted(found):
        say(f"  {addr:#x} len={length} seed_off={seed_off:#x}: {text!r}")

    (out / "INSPECT10.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
