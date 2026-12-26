#!/usr/bin/env python3
"""Seventh pass: dump the __TEXT/__const data used by the auth request code.

Usage: inspect7.py <Payload-dir> <outdir>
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

CONST_LO = 0x126F50
CONST_HI = 0x127C00
CODE_WINDOWS = [(0x8D00, 0x8E40, "before requestWithURL"), (0x90A0, 0x91C0, "after dataTask")]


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


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: inspect7.py <Payload-dir> <outdir>", file=sys.stderr)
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

    def say(t: str = "") -> None:
        lines.append(t)

    say(f"binary: {len(blob)} bytes")

    say("")
    say("== raw __TEXT/__const 0x126f50..0x127c00 ==")
    for k in range(CONST_LO, CONST_HI, 16):
        chunk = blob[k : k + 16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        say(f"  {k:#x}: {hexs:<48} {asc}")

    say("")
    say("== printable runs in that region ==")
    for m in re.finditer(rb"[\x20-\x7e]{3,}", blob[CONST_LO:CONST_HI]):
        say(f"  {CONST_LO + m.start():#x}: {m.group(0).decode('ascii', 'replace')[:200]}")

    if capstone:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        for lo, hi, label in CODE_WINDOWS:
            say("")
            say(f"== code {label} {lo:#x}..{hi:#x} ==")
            for ins in md.disasm(blob[lo:hi], lo):
                say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}")

    (out / "INSPECT7.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
