#!/usr/bin/env python3
"""Fourth pass (v2): xrefs to licence/boot strings and to their pointer slots.

Usage: inspect4.py <Payload-dir> <outdir>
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

TARGETS = {
    0x112330: "boot2_auth",
    0x112384: "auth_error",
    0x1123c5: "staged.full",
    0x1128de: "Subscription remaining",
    0x11290b: "Subscription status",
    0x112926: "Offline",
}


def parse_sections(blob: bytes):
    if struct.unpack_from("<I", blob, 0)[0] != MH_MAGIC_64:
        raise SystemExit("not a 64-bit little-endian Mach-O")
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
        print("usage: inspect4.py <Payload-dir> <outdir>", file=sys.stderr)
        return 2
    root, out = Path(argv[1]), Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)
    apps = sorted((p for p in root.rglob("*.app") if p.is_dir()), key=lambda p: len(p.parts))
    if not apps:
        print(f"no .app under {root}", file=sys.stderr)
        return 3
    app = apps[0]
    wine = app / "Frameworks/Wine.framework/Wine"
    if not wine.is_file():
        print("Wine binary missing", file=sys.stderr)
        return 4
    blob = wine.read_bytes()
    sections = parse_sections(blob)

    lines: list[str] = []

    def say(text: str = "") -> None:
        lines.append(text)

    cs_sec = next((s for s in sections if s["name"] == "__cstring" and s["size"]), None)
    cs_lo = cs_sec["addr"] if cs_sec else 0
    cs_hi = cs_lo + cs_sec["size"] if cs_sec else 0

    tok_starts: list[int] = []
    tok_texts: list[str] = []
    for m in re.finditer(rb"[\x20-\x7e]{4,}", blob):
        tok_starts.append(m.start())
        tok_texts.append(m.group(0)[:200].decode("ascii", "replace"))

    def tok_at(addr: int) -> str | None:
        i = bisect.bisect_right(tok_starts, addr) - 1
        if i >= 0 and tok_starts[i] <= addr < tok_starts[i] + len(tok_texts[i]):
            return tok_texts[i]
        return None

    def is_cstring_ptr(v: int) -> bool:
        return cs_lo <= v < cs_hi and tok_at(v) is not None

    # pointer slots in data that point at the target strings
    slots: dict[int, list[int]] = {}
    for t in TARGETS:
        needle = struct.pack("<Q", t)
        hits = []
        start = 0
        while True:
            k = blob.find(needle, start)
            if k < 0:
                break
            hits.append(k)
            start = k + 1
        slots[t] = hits

    say(f"binary: {len(blob)} bytes; cstring {cs_lo:#x}..{cs_hi:#x}; capstone: {'yes' if capstone else 'no'}")
    say("")
    say("== pointer slots ==")
    for t, label in TARGETS.items():
        say(f"{label} @ {t:#x}: slots " + " ".join(f"{h:#x}" for h in slots[t][:10]))

    watch = set(TARGETS) | {h for v in slots.values() for h in v}

    # disassemble-style scan of adrp+add / adrp+ldr across __text
    refs: dict[int, list[tuple[str, int]]] = {}

    def scan_region(base_va: int, code: bytes, watch_set: set[int]):
        out_pairs = []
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
                        out_pairs.append((tgt, "add", base_va + idx))
                elif (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                    tgt = page + ((w2 >> 10) & 0xFFF) * 8
                    if tgt in watch_set:
                        out_pairs.append((tgt, "ldr", base_va + idx))
        return out_pairs

    for s in sections:
        if s["name"] != "__text" or not s["size"]:
            continue
        code = blob[s["offset"] : s["offset"] + s["size"]]
        for tgt, kind, pc in scan_region(s["addr"], code, watch):
            refs.setdefault(tgt, []).append((kind, pc))

    say("")
    say("== xrefs to strings and slots ==")
    for addr in sorted(set(TARGETS) | watch):
        label = TARGETS.get(addr, "slot")
        tlist = refs.get(addr, [])
        say(f"{addr:#x} ({label}): {len(tlist)} " + " ".join(f"{k}@{pc:#x}" for k, pc in tlist[:10]))

    say("")
    say("== table around the boot slots ==")
    if slots.get(0x112330):
        centre = slots[0x112330][0]
        base = centre - 0x100
        for k in range(base, base + 0x200, 8):
            v = struct.unpack_from("<Q", blob, k)[0]
            tag = f" <{tok_at(v)}>" if is_cstring_ptr(v) else ""
            say(f"  {k:#x}: {v:#018x}{tag}")

    if capstone:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        text_secs = [s for s in sections if s["name"] == "__text" and s["size"]]

        def file_off(addr: int):
            for s in text_secs:
                if s["addr"] <= addr < s["addr"] + s["size"]:
                    return s["offset"] + (addr - s["addr"])
            return None

        done = 0
        for addr in sorted(watch):
            if done >= 10:
                break
            tlist = refs.get(addr, [])
            if not tlist:
                continue
            pc = tlist[0][1]
            off = file_off(pc - 0xA0)
            if off is None:
                continue
            va = pc - 0xA0
            code = blob[off : off + 128 * 4]
            annot: dict[int, str] = {}
            for tgt, kind, ipc in scan_region(va, code, watch | set(tok_starts)):
                pass
            # annotate any adrp+add/ldr within the window pointing at strings/slots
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
                    text = TARGETS.get(tgt) or tok_at(tgt)
                    if text:
                        annot[va + idx] = text
            say("")
            say(f"== around {tlist[0][0]}@{pc:#x} -> {addr:#x} ({TARGETS.get(addr, 'slot')}) ==")
            for ins in md.disasm(code, va):
                if ins.address > pc + 0x60:
                    break
                note = annot.get(ins.address)
                tail = f'   ; "{note}"' if note else ""
                say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}{tail}")
            done += 1
    else:
        say("")
        say("capstone not installed: disassembly skipped")

    (out / "INSPECT4.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
