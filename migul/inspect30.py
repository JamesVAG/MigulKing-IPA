#!/usr/bin/env python3
"""Thirtieth pass: game base global, il2cpp API usage.

Usage: inspect30.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

try:
    import capstone
except Exception:  # noqa: BLE001
    capstone = None

OP_REG, OP_IMM, OP_MEM = 1, 2, 3
MASK = (1 << 64) - 1
STATE0 = 0x9E3779B97F4A7C15
MUL1 = 0xBF58476D1CE4E5B9
MUL2 = 0x94D049BB133111EB
STEP = 0x9E3779B1
SEED_OFFS = (0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38)
STR_LO, STR_HI = 0x126F50, 0x12C000
TEXT_LO, TEXT_HI = 0x4620, 0x107574

GLOBALS = {
    0x22367D0: "game_base",
    0x22367D8: "game_base2",
    0x2236CC8: "GarenaResetGuest_val",
    0x2236CD0: "ResetGuest_val",
    0x2236450: "vm_seed",
}

STRS = [b"il2cpp_class_get_method_from_name", b"il2cpp_object_get_virtual_method"]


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

    targets = {}
    for s in STRS:
        pos = 0
        while True:
            o = blob.find(s + b"\0", pos)
            if o < 0:
                break
            targets[o] = s.decode()
            pos = o + 1

    hits = {}
    strxrefs = []
    for i in range(TEXT_LO, TEXT_HI - 8, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        if (w & 0x9F000000) == 0x10000000:  # ADR
            rd = w & 0x1F
            if rd == 0:
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                tgt = i + imm
                if tgt in targets:
                    strxrefs.append((i, targets[tgt]))
            continue
        if (w & 0x9F000000) != 0x90000000:
            continue
        rd = w & 0x1F
        immlo = (w >> 29) & 3
        immhi = (w >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        page = (i & ~0xFFF) + (imm << 12)
        for j in range(1, 5):
            k = i + j * 4
            if k + 4 > TEXT_HI:
                break
            w2 = struct.unpack_from("<I", blob, k)[0]
            if (w2 & 0xFF800000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd:
                shift = (w2 >> 22) & 1
                tgt = page + (((w2 >> 10) & 0xFFF) << (12 * shift))
            elif (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                tgt = page + ((w2 >> 10) & 0xFFF) * 8
            else:
                continue
            if tgt in GLOBALS:
                hits.setdefault(tgt, []).append(k)
            if tgt in targets:
                strxrefs.append((k, targets[tgt]))
    say("== globals ==")
    for g, nm in GLOBALS.items():
        say(f"  {nm}: " + ", ".join(hex(p) for p in hits.get(g, [])))
    say("== il2cpp str xrefs ==")
    for pc, nm in strxrefs:
        say(f"  {pc:#x} {nm}")

    if not capstone:
        return 0
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    windows = []
    for pc in hits.get(0x22367D0, [])[:4]:
        windows.append(((pc - 0x120) & ~3, pc + 0x80, f"game_base ref @ {pc:#x}"))
    for pc, nm in strxrefs[:4]:
        windows.append(((pc - 0x80) & ~3, pc + 0x120, f"il2cpp {nm} @ {pc:#x}"))
    for lo, hi, label in windows:
        say("")
        say(f"== {label} ==")
        code = blob[lo:hi]
        for ins in md.disasm(code, lo):
            say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    (out / "INSPECT30.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
