#!/usr/bin/env python3
"""Fifth pass: who references the boot-state table in __DATA/__const.

Usage: inspect5.py <Payload-dir> <outdir>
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
TABLE_LO = 0x2232400
TABLE_HI = 0x2232A00


def parse_sections(blob: bytes):
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    p = 32
    sections = []
    cmds = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", blob, p)
        cmds.append(cmd)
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
    return sections, cmds


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: inspect5.py <Payload-dir> <outdir>", file=sys.stderr)
        return 2
    root, out = Path(argv[1]), Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)
    apps = sorted((p for p in root.rglob("*.app") if p.is_dir()), key=lambda p: len(p.parts))
    if not apps:
        return 3
    app = apps[0]
    blob = (app / "Frameworks/Wine.framework/Wine").read_bytes()
    sections, cmds = parse_sections(blob)

    lines: list[str] = []

    def say(t: str = "") -> None:
        lines.append(t)

    say(f"binary: {len(blob)} bytes, capstone: {'yes' if capstone else 'no'}")
    say("load command ids: " + " ".join(f"{c:#x}" for c in cmds if c not in (LC_SEGMENT_64,)))
    say(f"has LC_DYLD_CHAINED_FIXUPS(0x80000034): {0x80000034 in cmds}")
    say(f"has LC_DYLD_INFO(_ONLY 0x22/0x80000022): {0x22 in cmds or 0x80000022 in cmds}")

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

    # 1) every 8-byte word anywhere in the file whose value lands inside the table
    say("")
    say("== 8-byte values pointing into the table ==")
    hits = []
    for k in range(0, len(blob) - 8, 8):
        v = struct.unpack_from("<Q", blob, k)[0]
        if TABLE_LO <= v < TABLE_HI:
            hits.append((k, v))
    for k, v in hits[:60]:
        say(f"  at {k:#x} -> {v:#x}")

    # 2) wider dump of the table area with string annotation
    say("")
    say("== table area ==")
    for k in range(TABLE_LO, TABLE_HI, 8):
        v = struct.unpack_from("<Q", blob, k)[0]
        tag = ""
        if tok_at(v) is not None:
            tag = f" <{tok_at(v)}>"
        say(f"  {k:#x}: {v:#018x}{tag}")

    watch = {v for _k, v in hits} | set(range(TABLE_LO, TABLE_HI, 8))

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

    refs: dict[int, list[tuple[str, int]]] = {}
    for s in sections:
        if s["name"] != "__text" or not s["size"]:
            continue
        code = blob[s["offset"] : s["offset"] + s["size"]]
        for tgt, kind, pc in scan_region(s["addr"], code, watch):
            refs.setdefault(tgt, []).append((kind, pc))

    say("")
    say("== xrefs to table addresses ==")
    for addr in sorted(refs):
        tl = refs[addr]
        say(f"  {addr:#x}: {len(tl)} " + " ".join(f"{k}@{pc:#x}" for k, pc in tl[:6]))

    if capstone:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        text_secs = [s for s in sections if s["name"] == "__text" and s["size"]]

        def file_off(addr: int):
            for s in text_secs:
                if s["addr"] <= addr < s["addr"] + s["size"]:
                    return s["offset"] + (addr - s["addr"])
            return None

        shown = 0
        for addr in sorted(refs):
            for _kind, pc in refs[addr][:1]:
                if shown >= 8:
                    break
                va = pc - 0xA0
                off = file_off(va)
                if off is None:
                    continue
                code = blob[off : off + 128 * 4]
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
                say(f"== around {pc:#x} (ref to {addr:#x}) ==")
                for ins in md.disasm(code, va):
                    if ins.address > pc + 0x60:
                        break
                    note = annot.get(ins.address)
                    tail = f'   ; "{note}"' if note else ""
                    say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}{tail}")
                shown += 1

    (out / "INSPECT5.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
