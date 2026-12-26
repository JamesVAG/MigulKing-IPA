#!/usr/bin/env python3
"""Eighth pass: disassemble the string/const helper functions called before
URLWithString: / requestWithURL: / dataTaskWithRequest:.

Usage: inspect8.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import sys
from pathlib import Path

try:
    import capstone
except Exception:  # noqa: BLE001
    capstone = None

WINDOWS = [
    (0xE1D0, 0x180, "helper e1d0"),
    (0xE2E0, 0x140, "helper e2e0"),
    (0xE470, 0x120, "helper e470"),
    (0xE4F4, 0x120, "helper e4f4"),
    (0xE57C, 0x120, "helper e57c"),
    (0xE604, 0x120, "helper e604"),
]


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: inspect8.py <Payload-dir> <outdir>", file=sys.stderr)
        return 2
    root, out = Path(argv[1]), Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)
    apps = sorted((p for p in root.rglob("*.app") if p.is_dir()), key=lambda p: len(p.parts))
    if not apps:
        return 3
    app = apps[0]
    blob = (app / "Frameworks/Wine.framework/Wine").read_bytes()

    lines: list[str] = []
    say = lines.append
    say(f"binary: {len(blob)} bytes; capstone: {'yes' if capstone else 'no'}")

    if capstone:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        for addr, size, label in WINDOWS:
            say("")
            say(f"== {label} at {addr:#x} ==")
            for ins in md.disasm(blob[addr : addr + size], addr):
                say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}")

    (out / "INSPECT8.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
