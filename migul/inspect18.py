#!/usr/bin/env python3
"""Eighteenth pass: code around UI pasteboard use and prefix checks.

Usage: inspect18.py <Payload-dir> <outdir>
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

SLOTS = {
    0x22348C0: "generalPasteboard",
    0x22348C8: "string",
    0x2234240: "hasPrefix:",
    0x22344C8: "hasSuffix:",
    0x22345B8: "standardUserDefaults",
    0x2234300: "setValue:forHTTPHeaderField:",
}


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
    if capstone:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        hits = []
        for s_off in (0x4620,):
            pass
        # find __text bounds by scanning whole file for adrp+ldr to SLOTS in code range
        lo_scan, hi_scan = 0x4620, 0x107574
        i = lo_scan
        while i < hi_scan - 8:
            w = struct.unpack_from("<I", blob, i)[0]
            if (w & 0x9F000000) == 0x90000000:
                rd = w & 0x1F
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (i & ~0xFFF) + (imm << 12)
                for j in range(1, 5):
                    k = i + j * 4
                    if k + 4 > hi_scan:
                        break
                    w2 = struct.unpack_from("<I", blob, k)[0]
                    if (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                        tgt = page + ((w2 >> 10) & 0xFFF) * 8
                        if tgt in SLOTS:
                            hits.append((k, SLOTS[tgt]))
                            break
            i += 4
        say(f"hits: {len(hits)}")
        for pc, name in hits:
            say(f"  {pc:#x}: {name}")
        for pc, name in hits[:6]:
            start = (pc - 0xA0) & ~3
            code = blob[start : start + 0x180]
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
                ipc = start + k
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
                    if 0x126F50 <= tgt < 0x12C000 and (start + k2) not in annot:
                        t = try_decrypt(blob, tgt)
                        if t:
                            annot[start + k2] = t
            say("")
            say(f"== {name} @ {pc:#x} ==")
            for ins in md.disasm(code, start):
                if ins.address > pc + 0x80:
                    break
                note = annot.get(ins.address)
                say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}" + (f'   ; "{note}"' if note else ""))
    (out / "INSPECT18.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
