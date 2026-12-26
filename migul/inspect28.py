#!/usr/bin/env python3
"""Twenty-eighth pass: menu labels via ADR xrefs + offset-global users.

Usage: inspect28.py <Payload-dir> <outdir>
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

LABELS = [
    b"Master Switch",
    b"Enemy ESP",
    b"Streamproof",
    b"ESP master switch is off",
    b"ESP projection active",
    b"Waiting for master switch, weapon config or trigger",
]

# selected offset globals
GOFFS = {
    0x2235498: "PlayerAvatarInitialized",
    0x22354A0: "TransformGetRotation",
    0x22354C8: "GetHp",
    0x22354F8: "GetCamera",
    0x2235500: "WorldToViewpoint",
    0x2235530: "GetIsSighting",
    0x2235560: "SetAim",
    0x2235488: "GarenaResetGuest",
    0x2235490: "ResetGuest",
    0x2235360: "GgpHashXXH64",
}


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

    found = {}
    targets = {}
    for s in LABELS:
        pos = 0
        addrs = []
        while True:
            o = blob.find(s + b"\0", pos)
            if o < 0:
                break
            addrs.append(o)
            targets[o] = s.decode()
            pos = o + 1
            if len(addrs) > 4:
                break
        found[s.decode()] = addrs
        say(f"string {s.decode()!r}: {[hex(a) for a in addrs]}")

    # scan ADR (pc-relative) and ADRP+ADD
    xrefs = []
    for i in range(TEXT_LO, TEXT_HI - 4, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        if (w & 0x9F000000) == 0x10000000:  # ADR
            rd = w & 0x1F
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            tgt = i + imm
            if tgt in targets:
                xrefs.append((i, tgt))
        elif (w & 0x9F000000) == 0x90000000:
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
                    if tgt in targets:
                        xrefs.append((k, tgt))

    say("")
    say("== label xrefs ==")
    for pc, tgt in xrefs:
        say(f"  {pc:#x} -> {targets[tgt]!r} @ {tgt:#x}")

    # global xrefs (adrp + add/ldr)
    gx = {}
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
            if tgt in GOFFS:
                gx.setdefault(tgt, []).append(k)
    say("")
    say("== offset global xrefs ==")
    for g, nm in GOFFS.items():
        pcs = gx.get(g, [])
        say(f"  {nm} ({g:#x}): " + ", ".join(f"{p:#x}" for p in pcs[:12]))

    if not capstone:
        (out / "INSPECT28.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return 0
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    windows = []
    for pc, tgt in xrefs:
        windows.append(((pc - 0x100) & ~3, pc + 0xC0, f"label {targets[tgt]} @ {pc:#x}"))
    for nm in ("GetHp", "WorldToViewpoint", "GetCamera"):
        for pc in gx.get(next(g for g, n in GOFFS.items() if n == nm), [])[:2]:
            windows.append(((pc - 0xC0) & ~3, pc + 0x60, f"use {nm} @ {pc:#x}"))

    seen = set()
    for lo, hi, label in windows:
        if lo in seen:
            continue
        seen.add(lo)
        say("")
        say(f"== {label} {lo:#x}..{hi:#x} ==")
        code = blob[lo:hi]
        state = {}
        annot = {}
        for ins in md.disasm(code, lo):
            addr = ins.address
            mne = ins.mnemonic
            ops = ins.operands
            note = None
            mb = None
            mdsp = 0
            for op in ops:
                if op.type == OP_MEM:
                    mb = op.mem.base
                    mdsp = op.mem.disp
                    break
            if mb is not None:
                bval = state.get(ins.reg_name(mb))
                if bval is not None:
                    t2 = (bval + mdsp) & MASK
                    if t2 in targets:
                        note = "STR " + targets[t2]
                    elif t2 in GOFFS:
                        note = "global " + GOFFS[t2]
            if note:
                annot[addr] = note
            if mne == "adrp":
                rd = ins.reg_name(ops[0].reg)
                w = struct.unpack_from("<I", blob, addr)[0]
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                state[rd] = (addr & ~0xFFF) + (imm << 12)
            elif mne == "add" and len(ops) >= 3 and ops[2].type == OP_IMM:
                rd = ins.reg_name(ops[0].reg)
                rn = ins.reg_name(ops[1].reg)
                if rn in state:
                    state[rd] = (state[rn] + ops[2].imm) & MASK
                else:
                    state.pop(rd, None)
            elif mne == "mov" and len(ops) >= 2 and ops[1].type == OP_REG:
                rd = ins.reg_name(ops[0].reg)
                rs = ins.reg_name(ops[1].reg)
                if rs in state:
                    state[rd] = state[rs]
                else:
                    state.pop(rd, None)
            elif mne == "bl" or mne.startswith("bl."):
                for k in list(state):
                    if k.startswith("x") and k[1:].isdigit() and int(k[1:]) < 19:
                        state.pop(k, None)
            elif mne in ("b", "ret", "br"):
                state.clear()
            else:
                try:
                    _, wregs = ins.regs_access()
                    for r in wregs:
                        state.pop(ins.reg_name(r), None)
                except Exception:  # noqa: BLE001
                    state.clear()
        for ins in md.disasm(code, lo):
            note = annot.get(ins.address)
            tail = f"   ; {note}" if note else ""
            say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}{tail}")

    (out / "INSPECT28.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
