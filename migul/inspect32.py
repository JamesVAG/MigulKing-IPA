#!/usr/bin/env python3
"""Thirty-second pass: how Wine uses each game offset global (call sites).

Usage: inspect32.py <Payload-dir> <outdir>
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

WATCH = {
    "GetHp", "GetPosition", "GetForward", "Name", "GetCamera", "GetLocalPlayer", "SetAim",
    "OnBtnDown", "OnBtnUp", "RendererEnabled", "PhysicsRaycast", "WorldToViewpoint",
    "GarenaResetGuest", "ResetGuest", "TransformGetRotation", "GetHeadPositions", "GetIsLocalTeam",
    "MatchGetActivePlayers", "AimStartPosition", "SpineTF", "ShowPopupNoAnim", "NoRecoilBase",
    "NoRecoilDerived", "OnCalcDamage", "GetITransformNode", "PlayerIsInVehicle", "GetIPTR",
    "SilentMethod_LHNJLFOINDO", "SilentMethod_CIHHEOKFADJ", "SilentMethod_MOHAJFPNAAD",
    "SilentMethod_CHBHFOIAMDE",
}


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

    # offset name table
    dest_to_name = {}
    for i in range(124):
        o = va2off(0x2229148 + i * 16)
        if o is None:
            break
        namep, dest = struct.unpack_from("<QQ", blob, o)
        nm = cstr(namep)
        if nm and dest:
            dest_to_name[dest] = nm

    # find xrefs (adrp + ldr/add) to every table dest
    targets = set(dest_to_name.keys())
    xrefs = {}
    for i in range(TEXT_LO, TEXT_HI - 8, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        if (w & 0x9F000000) != 0x90000000:
            continue
        rd = w & 0x1F
        immlo = (w >> 29) & 3
        immhi = (w >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 20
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
            if tgt in targets:
                xrefs.setdefault(tgt, []).append(k)

    say("== xref counts per offset global ==")
    for dest in sorted(dest_to_name, key=lambda d: dest_to_name[d]):
        nm = dest_to_name[dest]
        pcs = xrefs.get(dest, [])
        say(f"  {nm} @{dest:#x}: {len(pcs)} " + ", ".join(hex(p) for p in pcs[:8]))

    if not capstone:
        (out / "INSPECT32.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print("\n".join(lines))
        return 0

    md = capstone.Cs(capstone.CS_ARCH_AARCH64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    for dest in sorted(dest_to_name, key=lambda d: dest_to_name[d]):
        nm = dest_to_name[dest]
        if nm not in WATCH:
            continue
        pcs = xrefs.get(dest, [])
        if not pcs:
            continue
        for pc in pcs[:2]:
            lo = (pc - 0x50) & ~3
            hi = min(pc + 0x48, TEXT_HI)
            say("")
            say(f"== {nm} xref @ {pc:#x} ({lo:#x}..{hi:#x}) ==")
            for ins in md.disasm(blob[lo:hi], lo):
                say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}")

    (out / "INSPECT32.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
