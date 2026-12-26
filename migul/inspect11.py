#!/usr/bin/env python3
"""Eleventh pass: xrefs to the auth-response const descriptors and code around
the signature / payload verification failures.

Usage: inspect11.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

try:
    import capstone
except Exception:  # noqa: BLE001
    capstone = None

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19

WATCH = {
    0x127090: "valid",
    0x1270A0: "detail",
    0x1270C0: "exp_i",
    0x1270D0: "nonce",
    0x1270F0: "sig",
    0x127110: "offsets",
    0x127130: "FLv2|",
    0x127140: "plan",
    0x127150: "ACTIVE",
    0x127170: "state",
    0x127180: "paused",
    0x1271B0: "reason",
    0x1271C8: "com.monite.auth",
    0x1271E0: "license_key",
    0x1271F8: "license_monite.key",
    0x1272D8: "pubkey1",
    0x127310: "pubkey2",
    0x127348: "pubkey3",
    0x127538: "bypass_enabled",
    0x127550: "offsets_enabled",
    0x127580: "offset_revision",
    0x127598: "offsets_enc",
    0x127608: "Response payload invalid",
    0x127630: "Response signature invalid",
    0x127658: "features",
    0x127688: "disabled",
    0x1276A0: "guest_reset",
}

FOCUS = [0x127630, 0x127608, 0x1272D8, 0x1270F0, 0x1270C0, 0x127130]


def parse_sections(blob: bytes):
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    p = 32
    sections = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", blob, p)
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", blob, p + 64)[0]
            q = p + 72
            for _ in range(nsects):
                sectname = blob[q : q + 16].split(b"\0", 1)[0].decode("ascii", "replace")
                segname = blob[q + 16 : q + 32].split(b"\0", 1)[0].decode("ascii", "replace")
                addr = struct.unpack_from("<Q", blob, q + 32)[0]
                size = struct.unpack_from("<Q", blob, q + 40)[0]
                offset = struct.unpack_from("<I", blob, q + 48)[0]
                sections.append({"seg": segname, "name": sectname, "addr": addr, "size": size, "offset": offset})
                q += 80
        p += cmdsize
    return sections


def scan_region(base_va: int, code: bytes, watch_set: set[int]):
    res = []
    n = len(code)
    for i in range(0, n - 8, 4):
        w = struct.unpack_from("<I", code, i)[0]
        if (w & 0x9F000000) != 0x90000000:
            continue
        rd = w & 0x1F
        immlo = (w >> 29) & 3
        immhi = (w >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        pc = base_va + i
        page = (pc & ~0xFFF) + (imm << 12)
        for j in range(1, 5):
            idx = i + j * 4
            if idx + 4 > n:
                break
            w2 = struct.unpack_from("<I", code, idx)[0]
            if (w2 & 0xFF800000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd:
                shift = (w2 >> 22) & 1
                tgt = page + (((w2 >> 10) & 0xFFF) << (12 * shift))
                if tgt in watch_set:
                    res.append((tgt, "add", base_va + idx))
            elif (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                tgt = page + ((w2 >> 10) & 0xFFF) * 8
                if tgt in watch_set:
                    res.append((tgt, "ldr", base_va + idx))
    return res


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: inspect11.py <Payload-dir> <outdir>", file=sys.stderr)
        return 2
    root, out = Path(argv[1]), Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)
    apps = sorted((p for p in root.rglob("*.app") if p.is_dir()), key=lambda p: len(p.parts))
    if not apps:
        return 3
    app = apps[0]
    blob = (app / "Frameworks/Wine.framework/Wine").read_bytes()
    sections = parse_sections(blob)
    lines: list[str] = []
    say = lines.append
    say(f"binary: {len(blob)} bytes; capstone: {'yes' if capstone else 'no'}")

    refs: dict[int, list[tuple[str, int]]] = {}
    text_secs = [s for s in sections if s["name"] == "__text" and s["size"]]
    for s in text_secs:
        code = blob[s["offset"] : s["offset"] + s["size"]]
        for tgt, kind, pc in scan_region(s["addr"], code, set(WATCH)):
            refs.setdefault(tgt, []).append((kind, pc))

    say("")
    say("== xrefs to auth-response descriptors ==")
    for addr in sorted(WATCH):
        tl = refs.get(addr, [])
        say(f"  {addr:#x} {WATCH[addr]} ({len(tl)}): " + " ".join(f"{pc:#x}" for _k, pc in tl[:8]))

    if capstone:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False

        def file_off(addr: int):
            for s in text_secs:
                if s["addr"] <= addr < s["addr"] + s["size"]:
                    return s["offset"] + (addr - s["addr"])
            return None

        for addr in FOCUS:
            tl = refs.get(addr, [])
            if not tl:
                continue
            pc = tl[0][1]
            va = pc - 0xC0
            off = file_off(va)
            if off is None:
                continue
            code = blob[off : off + 112 * 4]
            annot = {}
            for tgt, _k, ipc in scan_region(va, code, set(WATCH)):
                annot[ipc] = WATCH[tgt]
            say("")
            say(f"== around {pc:#x} for {WATCH[addr]} ==")
            for ins in md.disasm(code, va):
                if ins.address > pc + 0x70:
                    break
                note = annot.get(ins.address)
                tail = f'   ; "{note}"' if note else ""
                say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}{tail}")

    (out / "INSPECT11.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
