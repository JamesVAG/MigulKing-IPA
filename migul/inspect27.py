#!/usr/bin/env python3
"""Twenty-seventh pass: menu labels (Master Switch / Enemy ESP / Streamproof) and ESP gate logs.

Usage: inspect27.py <Payload-dir> <outdir>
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
            plain = decrypt(blob[addr : addr + length], seed)
            if plain[-1] != 0:
                continue
            body = plain[:-1]
            if not body or any(b < 0x20 or b > 0x7E for b in body):
                continue
            text = body.decode("ascii")
            if sum(c.isalnum() for c in text) >= 3:
                return text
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

    found = {}
    for s in LABELS:
        pos = 0
        addrs = []
        while True:
            o = blob.find(s + b"\0", pos)
            if o < 0:
                break
            addrs.append(o)
            pos = o + 1
            if len(addrs) > 6:
                break
        found[s.decode()] = addrs
        say(f"string {s.decode()!r}: {[hex(a) for a in addrs]}")

    # xref scan: adrp + add forming target in found addresses
    targets = set()
    for v in found.values():
        targets.update(v)
    xrefs = []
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
                if tgt in targets:
                    xrefs.append((k, tgt))
    say("")
    say("== xrefs ==")
    for pc, tgt in xrefs:
        nm = next((k for k, v in found.items() if tgt in v), "?")
        say(f"  {pc:#x} -> {nm!r} @ {tgt:#x}")

    if not capstone:
        (out / "INSPECT27.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return 0
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    done = set()
    for pc, tgt in xrefs:
        lo = (pc - 0x160) & ~3
        hi = pc + 0x120
        if lo in done:
            continue
        done.add(lo)
        say("")
        say(f"== code around {pc:#x} ==")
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
                        note = "STR " + next(k for k, v in found.items() if t2 in v)
                    elif STR_LO <= t2 < STR_HI:
                        t = try_decrypt(blob, t2)
                        if t:
                            note = f'"{t}"'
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

    (out / "INSPECT27.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
