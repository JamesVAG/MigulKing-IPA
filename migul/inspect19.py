#!/usr/bin/env python3
"""Nineteenth pass: pasteboard reader and key-format parser, annotated.

Usage: inspect19.py <Payload-dir> <outdir>
"""
from __future__ import annotations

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
WINDOWS = [(0x487E0, 0x48A40, "pasteboard"), (0x6C00, 0x7020, "key parser")]


def decrypt(ct, seed):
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


def try_decrypt(blob, addr):
    for seed_off in SEED_OFFS:
        seed = int.from_bytes(blob[addr + seed_off : addr + seed_off + 8], "little")
        for length in range(4, 65):
            plain = decrypt(blob[addr : addr + length], seed)
            if plain[-1] != 0:
                continue
            body = plain[:-1]
            if not body or any(b < 0x20 or b > 0x7E for b in body):
                continue
            t = body.decode("ascii")
            if sum(c.isalnum() for c in t) >= 3:
                return t
    return None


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
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    for lo, hi, label in WINDOWS:
        code = blob[lo:hi]
        annot = {}
        for k in range(0, len(code) - 8, 4):
            w = struct.unpack_from("<I", code, k)[0]
            if (w & 0x9F000000) != 0x90000000:
                continue
            rd = w & 0x1F
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            ipc = lo + k
            page = (ipc & ~0xFFF) + (imm << 12)
            for j in range(1, 5):
                k2 = k + j * 4
                if k2 + 4 > len(code):
                    break
                w2 = struct.unpack_from("<I", code, k2)[0]
                if (w2 & 0xFF800000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd:
                    shift = (w2 >> 22) & 1
                    tgt = page + (((w2 >> 10) & 0xFFF) << (12 * shift))
                elif (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                    tgt = page + ((w2 >> 10) & 0xFFF) * 8
                else:
                    continue
                if 0x126F50 <= tgt < 0x12C000 and (lo + k2) not in annot:
                    t = try_decrypt(blob, tgt)
                    if t:
                        annot[lo + k2] = t
        say("")
        say(f"== {label} {lo:#x}..{hi:#x} ==")
        for ins in md.disasm(code, lo):
            note = annot.get(ins.address)
            say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}" + (f'   ; "{note}"' if note else ""))
    (out / "INSPECT19.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
