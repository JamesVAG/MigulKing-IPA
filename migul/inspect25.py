#!/usr/bin/env python3
"""Twenty-fifth pass: global state xrefs (features/offsets), success/error blocks, storage helpers.

Usage: inspect25.py <Payload-dir> <outdir>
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
    0x2235298: "bypass_enabled",
    0x2235299: "feat_guest_reset",
    0x223529A: "feat_menu_gesture",
    0x223529B: "feat_running_badge",
    0x223529C: "feat_telemetry",
    0x2236DD8: "features_dict",
    0x2236DE0: "exp_i",
    0x2236DE8: "offset_revision",
    0x2236DF0: "hwid_hash",
    0x2236DF8: "unk_df8",
    0x2236E00: "unk_e00",
    0x2236E08: "unk_e08",
    0x2236438: "auth_ok_flag",
    0x2236450: "vm_seed_global",
}

WINDOWS = [
    (0xD188, 0xD420, "success / error async blocks"),
    (0xC9F4, 0xCC00, "feature flag getter"),
    (0x1A7F4, 0x1A900, "offset apply helpers"),
    (0x70C0, 0x7600, "storage helpers"),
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
        e = blob.find(b"\0", o, o + 80)
        if e < 0:
            return None
        try:
            return blob[o:e].decode("utf-8")
        except Exception:  # noqa: BLE001
            return None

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

    # xref scan for globals
    say("== global xrefs ==")
    hits = {}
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
            if tgt in GLOBALS:
                hits.setdefault(tgt, []).append(k)
    for g, name in GLOBALS.items():
        pcs = hits.get(g, [])
        say(f"  {name} ({g:#x}): " + ", ".join(f"{p:#x}" for p in pcs[:20]))

    # merged windows around hits of the feature globals
    extra = []
    for g, name in GLOBALS.items():
        for pc in hits.get(g, [])[:4]:
            extra.append(((pc - 0x100) & ~3, pc + 0x80, f"xref {name} @ {pc:#x}"))

    if not capstone:
        (out / "INSPECT25.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return 0
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    for lo, hi, label in WINDOWS + extra:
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
                    if tgt in selmap:
                        note = "sel " + selmap[tgt]
                    elif tgt in GLOBALS:
                        note = "global " + GLOBALS[tgt]
                    elif STR_LO <= tgt < STR_HI:
                        t = try_decrypt(blob, tgt)
                        if t:
                            note = f'"{t}"'
                    elif 0x2234000 <= tgt < 0x2236000:
                        o = va2off(tgt)
                        if o is not None:
                            val = struct.unpack_from("<Q", blob, o)[0]
                            note = f"slot {tgt:#x} -> {val:#x}"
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

    (out / "INSPECT25.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
