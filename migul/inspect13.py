#!/usr/bin/env python3
"""Thirteenth pass: resolve every __stubs entry to its imported symbol name and
print the XOR of the two 32-byte constants at 0x1275c8 / 0x1275e8.

Usage: inspect13.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: inspect13.py <Payload-dir> <outdir>", file=sys.stderr)
        return 2
    root, out = Path(argv[1]), Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)
    apps = sorted((p for p in root.rglob("*.app") if p.is_dir()), key=lambda p: len(p.parts))
    if not apps:
        return 3
    app = apps[0]
    blob = (app / "Frameworks/Wine.framework/Wine").read_bytes()

    ncmds = struct.unpack_from("<I", blob, 16)[0]
    p = 32
    secs = []
    symtab = None
    dysym = None
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", blob, p)
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", blob, p + 64)[0]
            q = p + 72
            for _ in range(nsects):
                name = blob[q : q + 16].split(b"\0", 1)[0].decode("ascii", "replace")
                addr = struct.unpack_from("<Q", blob, q + 32)[0]
                ssize = struct.unpack_from("<Q", blob, q + 40)[0]
                off = struct.unpack_from("<I", blob, q + 48)[0]
                secs.append((name, addr, ssize, off))
                q += 80
        elif cmd == LC_SYMTAB:
            symtab = struct.unpack_from("<IIII", blob, p + 8)
        elif cmd == LC_DYSYMTAB:
            dysym = struct.unpack_from("<II", blob, p + 56)
        p += size

    symoff, nsyms, stroff, strsize = symtab
    indirectsymoff, nindirectsyms = dysym[0], dysym[1]

    def sect(name):
        for n, a, s, o in secs:
            if n == name:
                return a, s, o
        return None

    stubs = sect("__stubs")
    la = sect("__la_symbol_ptr")
    got = sect("__got")
    lines: list[str] = []
    say = lines.append
    say(f"stubs {stubs}; la_symbol_ptr {la}; got {got}")

    def symname(index):
        if index >= nindirectsyms:
            return "?"
        sidx = struct.unpack_from("<I", blob, indirectsymoff + index * 4)[0]
        if sidx == 0x40000000 or sidx >= nsyms:
            return "?"
        n_strx = struct.unpack_from("<I", blob, symoff + sidx * 16)[0]
        end = blob.index(b"\0", stroff + n_strx)
        return blob[stroff + n_strx : end].decode("ascii", "replace")

    stustart, stusize, stuoff = stubs
    for i in range(0, stusize, 12):
        a = stustart + i
        o = stuoff + i
        w1 = struct.unpack_from("<I", blob, o)[0]
        w2 = struct.unpack_from("<I", blob, o + 4)[0]
        if (w1 & 0x9F000000) != 0x90000000 or (w2 & 0xFFC00000) != 0xF9400000:
            say(f"{a:#x}: unexpected stub {w1:#x} {w2:#x}")
            continue
        immlo = (w1 >> 29) & 3
        immhi = (w1 >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        page = (a & ~0xFFF) + (imm << 12)
        slot = page + ((w2 >> 10) & 0xFFF) * 8
        idx = (slot - la[0]) // 8
        say(f"{a:#x} -> slot {slot:#x} -> {symname(idx)}")

    l67 = struct.unpack_from("<QQQQ", blob, 0x1275C8)
    l67b = struct.unpack_from("<QQQQ", blob, 0x1275E8)
    x = bytes(a ^ b for a, b in zip(blob[0x1275C8:0x1275E8], blob[0x1275E8:0x127608]))
    say("")
    say(f"xor32: {x.hex()}")
    say(f"xor32 b64: {__import__('base64').b64encode(x).decode()}")
    say(f"A: {blob[0x1275C8:0x1275E8].hex()}")
    say(f"B: {blob[0x1275E8:0x127608].hex()}")

    (out / "INSPECT13.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
