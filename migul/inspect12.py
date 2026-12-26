#!/usr/bin/env python3
"""Twelfth pass: annotated disassembly around the response signature check.

Usage: inspect12.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

try:
    import capstone
except Exception:  # noqa: BLE001
    capstone = None

MASK = (1 << 64) - 1
STATE0 = 0x9E3779B97F4A7C15
MUL1 = 0xBF58476D1CE4E5B9
MUL2 = 0x94D049BB133111EB
STEP = 0x9E3779B1
SEED_OFFS = (0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38)

WINDOW = (0xA500, 0xAB00)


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


def try_decrypt(blob: bytes, addr: int):
    for seed_off in SEED_OFFS:
        seed = int.from_bytes(blob[addr + seed_off : addr + seed_off + 8], "little")
        for length in range(4, 65):
            ct = blob[addr : addr + length]
            plain = decrypt(ct, seed)
            if plain[-1] != 0:
                continue
            body = plain[:-1]
            if not body or any(b < 0x20 or b > 0x7E for b in body):
                continue
            text = body.decode("ascii")
            if sum(c.isalnum() for c in text) >= 3:
                return text
    return None


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: inspect12.py <Payload-dir> <outdir>", file=sys.stderr)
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
    say(f"binary: {len(blob)} bytes; capstone: {'yes' if capstone else 'no'}")
    if capstone:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        lo, hi = WINDOW
        code = blob[lo:hi]
        annot = {}
        i = 0
        while i < len(code) - 8:
            w = struct.unpack_from("<I", code, i)[0]
            if (w & 0x9F000000) != 0x90000000:
                i += 4
                continue
            rd = w & 0x1F
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            ipc = lo + i
            page = (ipc & ~0xFFF) + (imm << 12)
            for j in range(1, 5):
                idx = i + j * 4
                if idx + 4 > len(code):
                    break
                w2 = struct.unpack_from("<I", code, idx)[0]
                if (w2 & 0xFF800000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd:
                    shift = (w2 >> 22) & 1
                    tgt = page + (((w2 >> 10) & 0xFFF) << (12 * shift))
                elif (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                    tgt = page + ((w2 >> 10) & 0xFFF) * 8
                else:
                    continue
                if 0x126F50 <= tgt < 0x12C000 and (ipc + j * 4) not in annot:
                    text = try_decrypt(blob, tgt)
                    if text:
                        annot[lo + idx] = text
            i += 4

        say("")
        say(f"== annotated disassembly {lo:#x}..{hi:#x} ==")
        for ins in md.disasm(code, lo):
            note = annot.get(ins.address)
            tail = f'   ; "{note}"' if note else ""
            say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}{tail}")

    (out / "INSPECT12.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
