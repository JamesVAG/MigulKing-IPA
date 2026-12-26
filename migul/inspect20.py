#!/usr/bin/env python3
"""Twentieth pass: annotated disassembly of the auth request and response path.

Usage: inspect20.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import base64
import struct
import sys
from pathlib import Path

try:
    import capstone
except Exception:  # noqa: BLE001
    capstone = None

# capstone arm64 operand type ids (stable across v4/v5): 1 reg, 2 imm, 3 mem
OP_REG, OP_IMM, OP_MEM = 1, 2, 3

MASK = (1 << 64) - 1
STATE0 = 0x9E3779B97F4A7C15
MUL1 = 0xBF58476D1CE4E5B9
MUL2 = 0x94D049BB133111EB
STEP = 0x9E3779B1
SEED_OFFS = (0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38)
STR_LO, STR_HI = 0x126F50, 0x12C000

WINDOWS = [
    (0x6BA0, 0x6C40, "key parser prologue"),
    (0x9F80, 0xA200, "response parse front"),
    (0xA200, 0xAA48, "response verification"),
    (0xAA48, 0xAE00, "after verification (state apply)"),
    (0xAE00, 0xB300, "state apply / features"),
    (0xDDC8, 0xE0A0, "pubkey constants"),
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
                sg = blob[q + 16 : q + 32].split(b"\0", 1)[0].decode(errors="replace")
                out.append({"seg": sg, "name": nm, "addr": addr, "size": sz, "off": off})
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

    secs = load_sections(blob)

    def va2off(va):
        for s in secs:
            if s["size"] and s["addr"] <= va < s["addr"] + s["size"] and s["off"]:
                return s["off"] + (va - s["addr"])
        return None

    def cstr(va):
        o = va2off(va)
        if o is None:
            return None
        e = blob.find(b"\0", o, o + 80)
        if e < 0:
            return None
        try:
            return blob[o:e].decode("utf-8")
        except Exception:  # noqa: BLE001
            return None

    # selector table
    selmap = {}
    sel = next((s for s in secs if s["name"] == "__objc_selrefs"), None)
    if sel:
        for i in range(sel["size"] // 8):
            va = sel["addr"] + i * 8
            o = va2off(va)
            if o is None:
                continue
            ptr = struct.unpack_from("<Q", blob, o)[0]
            nm = cstr(ptr)
            if nm:
                selmap[va] = nm

    # class list
    classmap = {}
    for s in secs:
        if s["name"] in ("__objc_classlist", "__objc_nlclslist"):
            for i in range(s["size"] // 8):
                o = s["off"] + i * 8
                cls = struct.unpack_from("<Q", blob, o)[0]
                co = va2off(cls)
                if co is None:
                    continue
                data = struct.unpack_from("<Q", blob, co + 0x20)[0]
                do = va2off(data)
                if do is None:
                    continue
                nameptr = struct.unpack_from("<Q", blob, do + 0x18)[0]
                nm = cstr(nameptr)
                if nm:
                    classmap[cls] = nm
                isa = struct.unpack_from("<Q", blob, co)[0]
                classmap.setdefault(isa, nm + " (meta)")

    def slot_name(slot):
        o = va2off(slot)
        if o is None:
            return None
        val = struct.unpack_from("<Q", blob, o)[0]
        if slot in selmap:
            return "sel " + selmap[slot]
        if val in classmap:
            return "class " + classmap[val]
        return f"slot {slot:#x} -> {val:#x}"

    say("== const dump 0x1275a0..0x127640 ==")
    for a in range(0x1275A0, 0x127640, 16):
        chunk = blob[a : a + 16]
        say(f"  {a:#x}: {chunk.hex(' ')}")
    say("")
    say("== pubkey base64 ==")
    for a, label in ((0x1272D8, "pk1"), (0x127310, "pk2"), (0x127348, "pk3")):
        t = try_decrypt(blob, a)
        if t:
            try:
                raw = base64.b64decode(t + "=" * (-len(t) % 4))
                say(f"  {label} @ {a:#x}: {t} -> {raw.hex()}")
            except Exception as exc:  # noqa: BLE001
                say(f"  {label}: {t} (decode error {exc})")

    if not capstone:
        (out / "INSPECT20.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return 0

    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    for lo, hi, label in WINDOWS:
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
            # memory operand target
            mem_disp = None
            mem_base = None
            for op in ops:
                if op.type == OP_MEM:
                    mem_base = op.mem.base
                    mem_disp = op.mem.disp
                    break
            if mem_base is not None:
                bname = ins.reg_name(mem_base)
                bval = state.get(bname)
                if bval is not None:
                    tgt = (bval + mem_disp) & MASK
                    if tgt in selmap:
                        note = "sel " + selmap[tgt]
                    elif 0x2234000 <= tgt < 0x2236000:
                        note = slot_name(tgt)
                    elif STR_LO <= tgt < STR_HI:
                        t = try_decrypt(blob, tgt)
                        if t:
                            note = f'"{t}"'
                        elif 0x1275A0 <= tgt < 0x127640:
                            note = "data " + blob[tgt : tgt + 16].hex()
            if note:
                annot[addr] = note
            # update state
            if mne == "adrp":
                rd = ins.reg_name(ops[0].reg)
                w = struct.unpack_from("<I", blob, va2off(addr))[0]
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
            elif mne in ("mov",) and len(ops) >= 2 and ops[1].type == OP_REG:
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
                    elif k in ("lr", "x30"):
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

    (out / "INSPECT20.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
