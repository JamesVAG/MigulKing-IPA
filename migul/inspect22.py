#!/usr/bin/env python3
"""Twenty-second pass: helper functions 0xec00.., request-build xrefs, callers of the response handler.

Usage: inspect22.py <Payload-dir> <outdir>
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
HANDLER = 0x9A14
STRING_TARGETS = {
    0x126FF0: "key",
    0x127000: "hwid",
    0x127498: "app_version",
    0x127010: "region",
    0x127020: "device",
    0x127030: "machine",
    0x127050: "model",
    0x127738: "device?",
}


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


def find_adrp_targets(blob, lo, hi):
    """Return list of (pc, target) for adrp+add/ldr pairs resolving inside STR region or STRING_TARGETS."""
    out = []
    for i in range(lo, hi - 8, 4):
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
            if k + 4 > hi:
                break
            w2 = struct.unpack_from("<I", blob, k)[0]
            if (w2 & 0xFF800000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd:
                shift = (w2 >> 22) & 1
                tgt = page + (((w2 >> 10) & 0xFFF) << (12 * shift))
            elif (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                tgt = page + ((w2 >> 10) & 0xFFF) * 8
            else:
                continue
            out.append((k, tgt))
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

    targets = find_adrp_targets(blob, TEXT_LO, TEXT_HI)
    windows = []
    say("== adrp+ldr/add xrefs to request field strings ==")
    for pc, tgt in targets:
        if tgt in STRING_TARGETS:
            say(f"  {pc:#x} -> {STRING_TARGETS[tgt]} ({tgt:#x})")
            windows.append(((pc - 0x1A0) & ~3, pc + 0x160, f"xref {STRING_TARGETS[tgt]} @ {pc:#x}"))
    say("")
    say("== callers of response handler 0x9a14 ==")
    for i in range(TEXT_LO, TEXT_HI - 4, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        if (w & 0xFC000000) != 0x94000000:
            continue
        imm = w & 0x3FFFFFF
        if imm & (1 << 25):
            imm -= 1 << 26
        tgt = i + imm * 4
        if tgt == HANDLER:
            say(f"  bl at {i:#x}")
            windows.append(((i - 0x1E0) & ~3, i + 0x80, f"caller of handler @ {i:#x}"))

    windows.insert(0, (0xEC00, 0xED80, "helpers ec"))

    if not capstone:
        (out / "INSPECT22.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return 0
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    seen = set()
    for lo, hi, label in windows:
        key = (lo, hi)
        if key in seen:
            continue
        seen.add(key)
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
                    tgt = (bval + mdsp) & MASK
                    if STR_LO <= tgt < STR_HI:
                        t = try_decrypt(blob, tgt)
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

    (out / "INSPECT22.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
