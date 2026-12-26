#!/usr/bin/env python3
"""Fifteenth pass: decode every __DATA/__cfstring constant object to its text.

Usage: inspect15.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

LC_SEGMENT_64 = 0x19


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: inspect15.py <Payload-dir> <outdir>", file=sys.stderr)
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
        p += size

    def cstr_at(addr):
        for name, a, s, o in secs:
            if a <= addr < a + s:
                off = o + (addr - a)
                end = blob.index(b"\0", off)
                return blob[off:end].decode("utf-8", "replace")
        return None

    cf = next(s for s in secs if s[0] == "__cfstring")
    _, addr0, size, off0 = cf
    lines = [f"__cfstring {addr0:#x}..{addr0 + size:#x}"]
    for i in range(0, size, 32):
        a = addr0 + i
        flags = struct.unpack_from("<I", blob, off0 + i + 8)[0]
        ptr = struct.unpack_from("<Q", blob, off0 + i + 16)[0]
        ln = struct.unpack_from("<Q", blob, off0 + i + 24)[0]
        txt = cstr_at(ptr)
        show = txt if txt is not None else f"<ptr {ptr:#x}>"
        lines.append(f"  {a:#x} flags={flags:#x} ptr={ptr:#x} len={ln}: {show[:300]!r}")

    (out / "INSPECT15.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
