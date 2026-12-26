#!/usr/bin/env python3
"""Twenty-fourth pass: decrypt VM programs and dump helper constants.

Usage: inspect24.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

MASK = (1 << 64) - 1
S0 = 0x9E3779B97F4A7C15
M1 = 0xBF58476D1CE4E5B9
M2 = 0x94D049BB133111EB
TABLE = 0x2228B48


def mix(x: int) -> int:
    x ^= x >> 30
    x = (x * M1) & MASK
    x ^= x >> 27
    x = (x * M2) & MASK
    x ^= x >> 31
    return x & MASK


def vm_decrypt(ct: bytes, seed: int) -> bytes:
    h = seed
    out = bytearray()
    off = 0
    while off < len(ct):
        h = mix((h + S0) & MASK)
        for j in range(8):
            if off + j >= len(ct):
                break
            out.append(ct[off + j] ^ ((h >> (8 * j)) & 0xFF))
        off += 8
    return bytes(out)


def main(argv):
    if len(argv) != 3:
        return 2
    root, out = Path(argv[1]), Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)
    apps = sorted((p for p in root.rglob("*.app") if p.is_dir()), key=lambda p: len(p.parts))
    if not apps:
        return 3
    blob = (apps[0] / "Frameworks/Wine.framework/Wine").read_bytes()
    lines = []
    say = lines.append

    say("== VM programs ==")
    for i in range(0, 4):
        ptr, ln, seed = struct.unpack_from("<QQQ", blob, TABLE + i * 24)
        if ln > 0x1000:
            continue
        prog = vm_decrypt(blob[ptr : ptr + ln], seed)
        say(f"id={i} len={ln} seed={seed:#x} ptr={ptr:#x}")
        say("  hex: " + prog.hex(" "))
        say("  asc: " + "".join(chr(b) if 32 <= b < 127 else "." for b in prog))

    say("")
    say("== helper constants ==")
    k1 = blob[0x127D49 : 0x127D49 + 32]
    k2 = blob[0x127D69 : 0x127D69 + 32]
    say(f"  0x127d49: {k1.hex()}")
    say(f"  0x127d69: {k2.hex()}")
    say(f"  xor    : {bytes(a ^ b for a, b in zip(k1, k2)).hex()}")
    say("")
    say("  jump table 0x127800 (u16 x 9): " + blob[0x127800 : 0x127812].hex(" "))
    say("  dispatch 0x127812 (4 bytes): " + blob[0x127812 : 0x127816].hex(" "))
    say("")
    say("  raw 0x1277f0..0x127820: " + blob[0x1277F0 : 0x127820].hex(" "))
    say("  cs ops 0x127c30..0x127d50: " + blob[0x127C30 : 0x127D50].hex(" "))

    (out / "INSPECT24.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
