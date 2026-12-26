#!/usr/bin/env python3
"""Thirty-third pass: API struct init mapping and accessor thunks.

Usage: inspect33.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

try:
    import capstone
except Exception:  # noqa: BLE001
    capstone = None

TEXT_LO, TEXT_HI = 0x4620, 0x107574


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
        e = blob.find(b"\0", o, o + 96)
        if e < 0:
            return None
        try:
            return blob[o:e].decode("utf-8")
        except Exception:  # noqa: BLE001
            return None

    names = {}
    for i in range(124):
        o = va2off(0x2229148 + i * 16)
        if o is None:
            break
        namep, dest = struct.unpack_from("<QQ", blob, o)
        nm = cstr(namep)
        if nm and dest:
            names[dest] = nm

    if not capstone:
        say("no capstone")
        return 0
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    # find call sites of 0x1cfe8 (API struct init)
    calls = []
    for i in range(TEXT_LO, TEXT_HI - 4, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        if (w & 0xFC000000) != 0x94000000:
            continue
        imm = w & 0x3FFFFFF
        if imm & (1 << 25):
            imm -= 1 << 26
        if i + imm * 4 == 0x1cfe8:
            calls.append(i)
    say("== calls to 0x1cfe8 ==")
    for c in calls:
        say(f"  {c:#x}")

    def disasm_range(lo, hi, title):
        say("")
        say(f"== {title} ({lo:#x}..{hi:#x}) ==")
        for ins in md.disasm(blob[lo:hi], lo):
            note = ""
            ops = ins.operands
            if ins.mnemonic in ("ldr", "str", "ldrb", "strb") and len(ops) >= 2:
                # annotate known global addresses when adrp value is not tracked statically: show imm only
                pass
            say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}")

    # init function + thunks region
    disasm_range(0x1cfe8, 0x1d3c0, "API struct init")
    disasm_range(0x1dfe0, 0x1e420, "accessor thunks")
    disasm_range(0x1f1b0, 0x1f310, "bone thunk")

    # map globals loaded inside init: track adrp+ldr per reg and stores to x19 struct
    say("")
    say("== init field map (from disasm tracking) ==")
    regs = {}
    for ins in md.disasm(blob[0x1cfe8:0x1d3c0], 0x1cfe8):
        mn = ins.mnemonic
        op = ins.op_str
        if mn == "adrp":
            try:
                regs[ins.reg_name(ins.operands[0].reg)] = "PAGE"
            except Exception:
                pass
        # simple: annotate ldr lines with imm offset based on a running adrp page value
        if mn == "adrp":
            rd = ins.reg_name(ins.operands[0].reg)
            try:
                imm = ins.operands[1].imm
                regs[rd] = imm & ~0xFFF
            except Exception:
                pass
        elif mn == "ldr" and len(ins.operands) >= 2 and ins.operands[1].type == 3:
            base = ins.reg_name(ins.operands[1].mem.base)
            disp = ins.operands[1].mem.disp
            rd = ins.reg_name(ins.operands[0].reg)
            page = regs.get(base)
            if isinstance(page, int):
                addr = page + disp
                nm = names.get(addr)
                if nm:
                    say(f"  {ins.address:#x}: ldr {rd} = {nm} ({addr:#x})")
        elif mn in ("stp", "str") and "[x19" in op:
            say(f"  {ins.address:#x}: {mn} {op}")

    # annotate thunks: show which global each thunk reads and call register
    say("")
    say("== thunk annotations ==")
    for lo, hi in ((0x1dfe0, 0x1e040), (0x1e040, 0x1e0e4), (0x1e0e4, 0x1e1c4), (0x1e1c4, 0x1e2a4), (0x1e2a4, 0x1e3a0), (0x1f1b0, 0x1f310)):
        regs.clear()
        for ins in md.disasm(blob[lo:hi], lo):
            mn = ins.mnemonic
            if mn == "adrp":
                try:
                    regs[ins.reg_name(ins.operands[0].reg)] = ins.operands[1].imm & ~0xFFF
                except Exception:
                    pass
            elif mn == "ldr" and len(ins.operands) >= 2 and ins.operands[1].type == 3:
                base = ins.reg_name(ins.operands[1].mem.base)
                disp = ins.operands[1].mem.disp
                page = regs.get(base)
                if isinstance(page, int):
                    addr = page + disp
                    nm = names.get(addr)
                    if nm:
                        say(f"  {lo:#x}.. {ins.address:#x}: ldr {ins.reg_name(ins.operands[0].reg)} = {nm} ({addr:#x})")

    (out / "INSPECT33.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[:400]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
