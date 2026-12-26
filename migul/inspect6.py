#!/usr/bin/env python3
"""Sixth pass: disassemble around boot-state references and URLSession selectors.

Usage: inspect6.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import bisect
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

BOOT_PCS = [
    (0x486f0, "boot1_pending"),
    (0x48dfc, "boot2_auth"),
    (0x490e0, "boot2_active"),
    (0x4998c, "auth_error"),
    (0x4b7d8, "boot1_extracting"),
    (0x4b864, "boot1_done"),
]

SEL_NAMES = [
    "dataTaskWithRequest:completionHandler:",
    "URLWithString:",
    "requestWithURL:",
    "setHTTPMethod:",
    "setValue:forHTTPHeaderField:",
    "JSONObjectWithData:options:error:",
]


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
        print("usage: inspect6.py <Payload-dir> <outdir>", file=sys.stderr)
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

    tok_starts: list[int] = []
    tok_texts: list[str] = []
    for m in re.finditer(rb"[\x20-\x7e]{4,}", blob):
        tok_starts.append(m.start())
        tok_texts.append(m.group(0)[:200].decode("ascii", "replace"))

    def tok_at(addr: int):
        i = bisect.bisect_right(tok_starts, addr) - 1
        if i >= 0 and tok_starts[i] <= addr < tok_starts[i] + len(tok_texts[i]):
            return tok_texts[i]
        return None

    text_secs = [s for s in sections if s["name"] == "__text" and s["size"]]

    def file_off(addr: int):
        for s in text_secs:
            if s["addr"] <= addr < s["addr"] + s["size"]:
                return s["offset"] + (addr - s["addr"])
        return None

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

    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN) if capstone else None
    md.detail = False

    def disasm_window(pc: int, label: str, before: int = 0xC0, after: int = 0x60) -> None:
        va = pc - before
        off = file_off(va)
        if off is None:
            return
        code = blob[off : off + (before + after + 16) * 4]
        annot: dict[int, str] = {}
        for i in range(0, len(code) - 8, 4):
            w = struct.unpack_from("<I", code, i)[0]
            if (w & 0x9F000000) != 0x90000000:
                continue
            rd = w & 0x1F
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            ipc = va + i
            page = (ipc & ~0xFFF) + (imm << 12)
            for j in range(1, 5):
                idx = i + j * 4
                if idx + 4 > len(code):
                    break
                w2 = struct.unpack_from("<I", code, idx)[0]
                if (w2 & 0xFF800000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd:
                    shift = (w2 >> 22) & 1
                    tgt = page + (((w2 >> 10) & 0xFFF) << (12 * shift))
                elif (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                    tgt = page + ((w2 >> 10) & 0xFFF) * 8
                else:
                    continue
                name = tok_at(tgt)
                if name:
                    annot[va + idx] = name
        say("")
        say(f"== {label} around {pc:#x} ==")
        for ins in md.disasm(code, va):
            if ins.address > pc + after:
                break
            note = annot.get(ins.address)
            tail = f'   ; "{note}"' if note else ""
            say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}{tail}")

    say(f"binary: {len(blob)} bytes, capstone: {'yes' if md else 'no'}")

    if md:
        for pc, label in BOOT_PCS:
            disasm_window(pc, f"boot state {label}")

    # selectors: find methname address -> selref slot -> code xrefs
    methname = next((s for s in sections if s["name"] == "__objc_methname" and s["size"]), None)
    selrefs = next((s for s in sections if s["name"] == "__objc_selrefs" and s["size"]), None)
    say("")
    say(f"methname section: {methname['addr']:#x}..{methname['addr'] + methname['size']:#x}; selrefs {selrefs['addr']:#x}")

    for name in SEL_NAMES:
        raw = name.encode() + b"\0"
        pos = blob.find(raw, methname["offset"], methname["offset"] + methname["size"])
        if pos < 0:
            say(f"{name}: not found in methname")
            continue
        saddr = methname["addr"] + (pos - methname["offset"])
        slots = []
        start = selrefs["offset"]
        end = selrefs["offset"] + selrefs["size"]
        needle = struct.pack("<Q", saddr)
        while True:
            k = blob.find(needle, start, end)
            if k < 0:
                break
            slots.append(k)
            start = k + 1
        say(f"{name}: methname @ {saddr:#x}, selref slots {[hex(s) for s in slots]}")

        code_xrefs = []
        for s in text_secs:
            code = blob[s["offset"] : s["offset"] + s["size"]]
            for tgt, kind, pc in scan_region(s["addr"], code, set(slots)):
                code_xrefs.append(pc)
        say(f"  code xrefs: {[hex(p) for p in code_xrefs[:12]]}")
        if md:
            for pc in code_xrefs[:2]:
                disasm_window(pc, f"selector {name}", before=0x100, after=0x60)

    (out / "INSPECT6.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
