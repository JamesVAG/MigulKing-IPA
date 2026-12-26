#!/usr/bin/env python3
"""Ninth pass: decrypt the obfuscated const strings used by the auth code.

The helpers at 0xe1d0/e2e0/e470/e4f4/e57c/e604 are a splitmix64 byte stream:
  state = 0x9e3779b97f4a7c15
  each byte i:
    h = (state + seed); h ^= h>>30; h *= 0xbf58476d1ce4e5b9;
    h ^= h>>27; h *= 0x94d049bb133111eb; h ^= h>>31
    out[i] = ct[i] ^ ((h >> ((i*8) & 63)) & 0xff)
    state += 0x9e3779b1
seed comes from the descriptor at a helper-specific offset.

Usage: inspect9.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import sys
from pathlib import Path

MASK = (1 << 64) - 1
STATE0 = 0x9E3779B97F4A7C15
MUL1 = 0xBF58476D1CE4E5B9
MUL2 = 0x94D049BB133111EB
STEP = 0x9E3779B1

# descriptor addr, length, seed offset, label (from inspect7/8 disassembly)
TARGETS = [
    (0x127418, 0x34, 0x38, "e1d0 @0x8288 (before URLWithString)"),
    (0x1274B0, 0x0B, 0x10, "e4f4 @0x8d2c"),
    (0x127070, 0x07, 0x08, "e470 @0x8db0"),
    (0x127080, 0x05, 0x08, "e2e0 @0x8f34"),
    (0x1274C8, 0x11, 0x18, "e57c @0x8fb0"),
    (0x1274E8, 0x0D, 0x10, "e604 @0x9000"),
]


def decrypt(blob: bytes, addr: int, length: int, seed_off: int) -> bytes:
    ct = blob[addr : addr + length]
    seed = int.from_bytes(blob[addr + seed_off : addr + seed_off + 8], "little")
    state = STATE0
    out = bytearray()
    for i in range(length):
        h = (state + seed) & MASK
        h ^= h >> 30
        h = (h * MUL1) & MASK
        h ^= h >> 27
        h = (h * MUL2) & MASK
        h ^= h >> 31
        out.append(ct[i] ^ ((h >> ((i * 8) & 63)) & 0xFF))
        state = (state + STEP) & MASK
    return bytes(out)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: inspect9.py <Payload-dir> <outdir>", file=sys.stderr)
        return 2
    root, out = Path(argv[1]), Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)
    apps = sorted((p for p in root.rglob("*.app") if p.is_dir()), key=lambda p: len(p.parts))
    if not apps:
        return 3
    app = apps[0]
    blob = (app / "Frameworks/Wine.framework/Wine").read_bytes()

    lines: list[str] = []
    say = lines.append
    say(f"binary: {len(blob)} bytes")

    for addr, length, seed_off, label in TARGETS:
        plain = decrypt(blob, addr, length, seed_off)
        seed = int.from_bytes(blob[addr + seed_off : addr + seed_off + 8], "little")
        say("")
        say(f"== {label} ==")
        say(f"  addr {addr:#x} len {length} seed_off {seed_off:#x} seed {seed:#x}")
        say(f"  bytes: {plain.hex()}")
        say(f"  ascii: {plain.decode('utf-8', 'replace')!r}")

    (out / "INSPECT9.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
