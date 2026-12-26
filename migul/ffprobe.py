#!/usr/bin/env python3
"""Probe the built IPA: IL2CPP registration symbols and metadata header.

Usage: ffprobe.py [root-dir]
"""
from __future__ import annotations

import struct
import sys
import zipfile
from pathlib import Path


def find_ipa(root: Path):
    best = None
    for p in root.rglob("*.ipa"):
        if best is None or p.stat().st_size > best.stat().st_size:
            best = p
    return best


def macho_symtab(blob: bytes):
    magic = struct.unpack_from("<I", blob, 0)[0]
    print(f"  mach magic {magic:#x} size {len(blob)}")
    off = 0
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        nfat = struct.unpack_from(">I", blob, 4)[0]
        print("  fat nfat", nfat)
        for i in range(nfat):
            base = 8 + i * 20
            cputype, cpusub = struct.unpack_from(">II", blob, base)
            foff, fsize = struct.unpack_from(">II", blob, base + 8)
            print(f"   arch {cputype:#x} off {foff:#x} size {fsize:#x}")
            if cputype == 0x0100000C:
                off = foff
                break
    blob64 = blob[off:]
    magic = struct.unpack_from("<I", blob64, 0)[0]
    if magic != 0xFEEDFACF:
        print("  not thin 64-bit LE")
        return
    ncmds = struct.unpack_from("<I", blob64, 16)[0]
    p = 32
    symtab = None
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", blob64, p)
        if cmd == 2:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", blob64, p + 8)
            symtab = (symoff, nsyms, stroff, strsize)
        p += size
    if not symtab:
        print("  no symtab")
        return
    symoff, nsyms, stroff, strsize = symtab
    print(f"  nsyms {nsyms} strsize {strsize}")
    wanted = []
    for i in range(nsyms):
        q = symoff + i * 16
        n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBHQ", blob64, q)
        if n_strx >= strsize or not n_value:
            continue
        end = blob64.find(b"\0", stroff + n_strx, stroff + strsize)
        name = blob64[stroff + n_strx : end].decode("utf-8", "replace")
        low = name.lower()
        if ("coderegistration" in low or "metadataregistration" in low or "il2cpp_init" in low
                or "codegenmodules" in low or "metadata_cache" in low or "s_GlobalMetadata" in name):
            wanted.append((name, n_value))
    for name, val in wanted[:60]:
        print(f"   sym {name} = {val:#x}")
    print(f"  total wanted {len(wanted)}")


def main(argv):
    root = Path(argv[1] if len(argv) > 1 else ".")
    ipa = find_ipa(root)
    print("ipa:", ipa, ipa.stat().st_size if ipa else None)
    if not ipa:
        return 1
    z = zipfile.ZipFile(ipa)
    names = z.namelist()
    targets = [n for n in names if ("UnityFramework.framework/UnityFramework" in n or "global-metadata" in n
                                    or n.endswith("FreeFire.app/FreeFire") or "Managed" in n)]
    for n in targets[:40]:
        print("  member", n, z.getinfo(n).file_size)

    meta = next((n for n in names if n.endswith("global-metadata.dat")), None)
    if meta:
        data = z.read(meta)
        magic, ver = struct.unpack_from("<II", data, 0)
        print(f"  metadata {meta} size {len(data)} magic {magic:#x} version {ver}")
        # dump a few header ints
        hdr = struct.unpack_from("<32I", data, 0)
        print("  header:", " ".join(str(x) for x in hdr[:24]))

    uf = next((n for n in names if n.endswith("UnityFramework.framework/UnityFramework")), None)
    if uf:
        blob = z.read(uf)
        print(f"  UnityFramework size {len(blob)}")
        macho_symtab(blob)

    app = next((n for n in names if n.endswith("FreeFire.app/FreeFire")), None)
    if app:
        blob = z.read(app)
        print(f"  FreeFire size {len(blob)}")
        macho_symtab(blob)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
