#!/usr/bin/env python3
"""Re-encrypt the Wine auth URL constant (splitmix64 stream, 52-byte slot).

Usage: patch_wine.py <Wine binary> <new URL (<=51 chars)>
"""
import sys
from pathlib import Path

MASK = (1 << 64) - 1
STATE0 = 0x9E3779B97F4A7C15
MUL1 = 0xBF58476D1CE4E5B9
MUL2 = 0x94D049BB133111EB
STEP = 0x9E3779B1

ADDR = 0x127418
LEN = 0x34
SEED_OFF = 0x38
OLD = b"https://wine.fluorite.info/api/software/auth/monite\x00"


def stream_xor(buf: bytes, seed: int) -> bytes:
    state = STATE0
    out = bytearray()
    for i, b in enumerate(buf):
        h = (state + seed) & MASK
        h ^= h >> 30
        h = (h * MUL1) & MASK
        h ^= h >> 27
        h = (h * MUL2) & MASK
        h ^= h >> 31
        out.append(b ^ ((h >> ((i * 8) & 63)) & 0xFF))
        state = (state + STEP) & MASK
    return bytes(out)


def main(argv):
    if len(argv) != 3:
        print("usage: patch_wine.py <Wine binary> <new URL>", file=sys.stderr)
        return 2
    path = Path(argv[1])
    url = argv[2]
    new = url.encode() + b"\x00"
    if len(new) != LEN:
        print(f"error: URL must be {LEN - 1} chars, got {len(url)}: {url}", file=sys.stderr)
        return 1
    data = bytearray(path.read_bytes())
    seed = int.from_bytes(data[ADDR + SEED_OFF : ADDR + SEED_OFF + 8], "little")
    cur = stream_xor(bytes(data[ADDR : ADDR + LEN]), seed)
    if cur != OLD:
        print(f"error: current URL is not the expected one: {cur!r}", file=sys.stderr)
        return 1
    data[ADDR : ADDR + LEN] = stream_xor(new, seed)
    path.write_bytes(data)
    check = stream_xor(bytes(data[ADDR : ADDR + LEN]), seed)
    if check != new:
        print("error: verification failed", file=sys.stderr)
        return 1
    print(f"patched URL: {check[:-1].decode()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
