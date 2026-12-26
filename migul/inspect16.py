#!/usr/bin/env python3
"""Sixteenth pass: every use of JSON-value selectors, with decrypted consts.

Usage: inspect16.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

try:
    import capstone
except Exception:  # noqa: BLE001
    capstone = None

MASK = (1 << 64) - 1
STATE0 = 0x9E3779B97F4A7C15
MUL1 = 0xBF58476D1CE4E5B9
MUL2 = 0x94D049BB133111EB
STEP = 0x9E3779B1
SEED_OFFS = (0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38)

SLOTS = {
    0x2234320: "JSONObjectWithData",
    0x2234328: "statusCode",
    0x2234330: "objectForKeyedSubscript",
    0x2234338: "boolValue",
    0x2234340: "longLongValue",
    0x2234370: "unsignedLongLongValue",
    0x2234348: "dataUsingEncoding",
    0x2234350: "initWithBase64EncodedString",
    0x2234358: "bytes",
    0x22343C8: "initWithData:encoding",
    0x22343B8: "stringWithUTF8String",
    0x22343E8: "appendData",
    0x2234478: "addObject",
}


def decrypt(ct: bytes, seed: int) -> bytes:
    state = STATE0
    out = bytearray()
    for i, b in enumerate(ct):
        h = (state + seed) & MASK
        h ^= h >> 30
        h = (h * MUL1) & MASK
        h ^= h >> 27
        h = (h * MUL2) & MASK
        h ^= h >> 31
        out.append(b ^ ((h >> ((i * 8) & 63)) & 0xFF))
        state = (state + STEP) & MASK
    return bytes(out)


def try_decrypt(blob: bytes, addr: int):
    for seed_off in SEED_OFFS:
        seed = int.from_bytes(blob[addr + seed_off : addr + seed_off + 8], "little")
        for length in range(4, 65):
            ct = blob[addr : addr + length]
            plain = decrypt(ct, seed)
            if plain[-1] != 0:
                continue
            body = plain[:-1]
            if not body or any(b < 0x20 or b > 0x7E for b in body):
                continue
            text = body.decode("ascii")
            if sum(c.isalnum() for c in text) >= 3:
                return text
    return None


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: inspect16.py <Payload-dir> <outdir>", file=sys.stderr)
        return 2
    root, out = Path(argv[1]), Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)
    apps = sorted((p for p in root.rglob("*.app") if p.is_dir()), key=lambda p: len(p.parts))
    if not apps:
        return 3
    app = apps[0]
    blob = (app / "Frameworks/Wine.framework/Wine").read_bytes()

    # find __text bounds
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    p = 32
    text = None
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", blob, p)
        if cmd == 0x19:
            nsects = struct.unpack_from("<I", blob, p + 64)[0]
            q = p + 72
            for _ in range(nsects):
                nm = blob[q : q + 16].split(b"\0", 1)[0].decode()
                if nm == "__text":
                    a = struct.unpack_from("<Q", blob, q + 32)[0]
                    s = struct.unpack_from("<Q", blob, q + 40)[0]
                    o = struct.unpack_from("<I", blob, q + 48)[0]
                    text = (a, s, o)
                q += 80
        p += size
    ta, ts, to = text

    hits = []
    for i in range(0, ts - 8, 4):
        w = struct.unpack_from("<I", blob, to + i)[0]
        if (w & 0x9F000000) != 0x90000000:
            continue
        rd = w & 0x1F
        immlo = (w >> 29) & 3
        immhi = (w >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        pc = ta + i
        page = (pc & ~0xFFF) + (imm << 12)
        for j in range(1, 5):
            idx = i + j * 4
            w2 = struct.unpack_from("<I", blob, to + idx)[0]
            if (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                tgt = page + ((w2 >> 10) & 0xFFF) * 8
                if tgt in SLOTS:
                    hits.append((ta + idx, SLOTS[tgt]))
                    break

    lines: list[str] = []
    say = lines.append
    say(f"json-selector xrefs: {len(hits)}")
    for pc, name in hits:
        say(f"  {pc:#x}: {name}")

    if capstone:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        for pc, name in hits:
            lo = pc & ~0xFFF
            start = (pc - 0x60) & ~3
            off = to + (start - ta)
            code = blob[off : off + 0x100]
            annot = {}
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
                ipc = start + k
                page = (ipc & ~0xFFF) + (imm << 12)
                for j in range(1, 5):
                    k2 = k + j * 4
                    if k2 + 4 > len(code):
                        break
                    w2 = struct.unpack_from("<I", code, k2)[0]
                    if (w2 & 0xFF800000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd:
                        shift = (w2 >> 22) & 1
                        tgt = page + (((w2 >> 10) & 0xFFF) << (12 * shift))
                    elif (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                        tgt = page + ((w2 >> 10) & 0xFFF) * 8
                    else:
                        continue
                    if 0x126F50 <= tgt < 0x12C000 and (start + k2) not in annot:
                        t = try_decrypt(blob, tgt)
                        if t:
                            annot[start + k2] = t
            say("")
            say(f"== {name} @ {pc:#x} ==")
            for ins in md.disasm(code, start):
                if ins.address > pc + 0x70:
                    break
                note = annot.get(ins.address)
                tail = f'   ; "{note}"' if note else ""
                say(f"  {ins.address:#x}: {ins.mnemonic} {ins.op_str}{tail}")

    (out / "INSPECT16.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
