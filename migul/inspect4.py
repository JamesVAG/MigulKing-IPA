#!/usr/bin/env python3
"""Fourth pass: section map, selector dump, string xrefs and code around them.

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

    say(f"binary: {len(blob)} bytes; capstone: {'yes' if capstone else 'no'}")
    say("")
    say("== sections ==")
    for s in sections:
        if s["size"]:
            say(f"{s['seg']}/{s['name']} addr={s['addr']:#x} size={s['size']:#x} off={s['offset']:#x}")

    # selectors
    sels: list[str] = []
    for s in sections:
        if s["name"] == "__objc_methname":
            raw = blob[s["offset"] : s["offset"] + s["size"]]
            sels = [t.decode("ascii", "replace") for t in raw.split(b"\0") if t]
    (out / "wine_selectors.txt").write_text("\n".join(sels) + "\n", encoding="utf-8")
    say("")
    say(f"selectors: {len(sels)} (full list in wine_selectors.txt)")
    inter = [s for s in sels if re.search(r"(?i)(url|http|request|session|key|auth|sub|token|json|header|device|licen)", s)]
    say("selectors touching network/key terms:")
    for s in inter[:200]:
        say(f"  sel {s}")

    # token map for annotation
    tok_starts: list[int] = []
    tok_texts: list[str] = []
    for m in re.finditer(rb"[\x20-\x7e]{4,}", blob):
        tok_starts.append(m.start())
        tok_texts.append(m.group(0)[:160].decode("ascii", "replace"))

    def tok_at(addr: int) -> str | None:
        i = bisect.bisect_right(tok_starts, addr) - 1
        if i >= 0 and tok_starts[i] <= addr < tok_starts[i] + len(tok_texts[i]):
            return tok_texts[i]
        return None

    # find adrp+add pairs pointing at any target in the interesting window
    xrefs: dict[int, list[int]] = {t: [] for t in TARGETS}
    adrp_total = 0
    pair_total = 0
    samples: list[str] = []
    for s in sections:
        if s["name"] != "__text" or not s["size"]:
            continue
        base = s["addr"]
        off = s["offset"]
        size = s["size"]
        for i in range(0, size - 8, 4):
            w = struct.unpack_from("<I", blob, off + i)[0]
            if (w & 0x9F000000) != 0x90000000:
                continue
            adrp_total += 1
            rd = w & 0x1F
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            pc = base + i
            page = (pc & ~0xFFF) + (imm << 12)
            for j in range(1, 5):
                idx = i + j * 4
                if idx + 4 > size:
                    break
                w2 = struct.unpack_from("<I", blob, off + idx)[0]
                if (w2 & 0xFF800000) != 0x91000000:
                    continue
                rn = (w2 >> 5) & 0x1F
                if rn != rd:
                    continue
                pair_total += 1
                imm12 = (w2 >> 10) & 0xFFF
                shift = (w2 >> 22) & 1
                target = page + (imm12 << (12 * shift))
                if len(samples) < 12:
                    samples.append(f"{base + idx:#x} -> {target:#x} {tok_at(target)!r}")
                if target in xrefs:
                    xrefs[target].append(base + idx)

    say("")
    say(f"adrp instructions: {adrp_total}, adrp+add pairs: {pair_total}")
    for line in samples:
        say(f"  sample {line}")

    say("")
    say("== raw pointer occurrences of target addresses ==")
    for t, label in TARGETS.items():
        needle = struct.pack("<Q", t)
        hits = []
        start = 0
        while True:
            k = blob.find(needle, start)
            if k < 0:
                break
            hits.append(k)
            start = k + 1
        say(f"{label} @ {t:#x}: {len(hits)} pointers " + " ".join(f"{h:#x}" for h in hits[:10]))

    say("")
    say("== xrefs ==")
    for t, label in TARGETS.items():
        pcs = xrefs[t]
        say(f"{label} @ {t:#x}: {len(pcs)} xrefs " + " ".join(f"{pc:#x}" for pc in pcs[:12]))

    if not capstone:
        say("")
        say("capstone not installed: disassembly skipped")
        (out / "INSPECT4.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print("\n".join(lines))
        return 0

    text_secs = [s for s in sections if s["name"] == "__text" and s["size"]]

    def file_off(addr: int):
        for s in text_secs:
            if s["addr"] <= addr < s["addr"] + s["size"]:
                return s["offset"] + (addr - s["addr"]), addr
        return None

    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False

    for t, label in TARGETS.items():
        for pc in xrefs[t][:2]:
            start = pc - 0xA0
            fo = file_off(start)
            if not fo:
                continue
            off, va = fo
            code = blob[off : off + 128 * 4]
            # annotate adrp+add targets inside this window
            annot: dict[int, str] = {}
            for k in range(0, len(code) - 8, 4):
                w = struct.unpack_from("<I", code, k)[0]
                if (w & 0x9F000000) != 0x90000000:
                    continue
                rd = w & 0x1F
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                ipc = va + k
                page = (ipc & ~0xFFF) + (imm << 12)
                for j in range(1, 4):
                    idx = k + j * 4
                    if idx + 4 > len(code):
                        break
                    w2 = struct.unpack_from("<I", code, idx)[0]
                    if (w2 & 0xFF800000) != 0x91000000:
                        continue
                    if ((w2 >> 5) & 0x1F) != rd:
                        continue
                    shift = (w2 >> 22) & 1
                    tgt = page + (((w2 >> 10) & 0xFFF) << (12 * shift))
                    text = tok_at(tgt)
                    if text:
                        annot[va + idx] = text
            say("")
            say(f"== around 0x{pc:x} ({label}) ==")
            for ins in md.disasm(code, va):
                if ins.address > pc + 0x60:
                    break
                note = annot.get(ins.address)
                tail = f"   ; \"{note}\"" if note else ""
                say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}{tail}")

    (out / "INSPECT4.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
