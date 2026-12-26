#!/usr/bin/env python3
"""Thirty-first pass: game base global (0x22357d0) writers and il2cpp name pointers.

Usage: inspect31.py <Payload-dir> <outdir>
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
STR_LO, STR_HI = 0x126F50, 0x12C000
TEXT_LO, TEXT_HI = 0x4620, 0x107574
BASE_REFS = [0x22357D0, 0x22357D8]
STRS = [0x111DAA, 0x111DCC]


def load_sections(blob: bytes):
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    p = 32
    out = []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", blob, p)
        if cmd == 0x19:
            nsects = struct.unpack_from("<I", blob, p + 64)[0]
            q = p + 72
            for _ in range(nsects):
                nm = blob[q : q + 16].split(b"\0", 1)[0].decode(errors="replace")
                addr = struct.unpack_from("<Q", blob, q + 32)[0]
                sz = struct.unpack_from("<Q", blob, q + 40)[0]
                off = struct.unpack_from("<I", blob, q + 48)[0]
                out.append({"name": nm, "addr": addr, "size": sz, "off": off})
                q += 80
        p += size
    return out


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

    say("== pointer tables mentioning il2cpp names ==")
    for s in STRS:
        pat = struct.pack("<Q", s)
        pos = 0
        hits = []
        while True:
            o = blob.find(pat, pos)
            if o < 0:
                break
            hits.append(o)
            pos = o + 1
            if len(hits) > 8:
                break
        say(f"  {s:#x}: {[hex(h) for h in hits]}")

    say("== base global xrefs (adrp+add/ldr) ==")
    refs = []
    for i in range(TEXT_LO, TEXT_HI - 8, 4):
        w = struct.unpack_from("<I", blob, i)[0]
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
            if tgt in BASE_REFS or (0x22357C0 <= tgt <= 0x22357F0):
                refs.append((k, tgt))
    for pc, tgt in refs:
        say(f"  {pc:#x} -> {tgt:#x}")

    if capstone:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = True
        seen = set()
        for pc, tgt in refs:
            lo = (pc - 0xA0) & ~3
            if lo in seen:
                continue
            seen.add(lo)
            say("")
            say(f"== around ref {tgt:#x} @ {pc:#x} ==")
            for ins in md.disasm(blob[lo : pc + 0x60], lo):
                say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    (out / "INSPECT31.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
