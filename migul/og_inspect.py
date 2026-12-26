#!/usr/bin/env python3
"""Inspect an IPA: structure, plists, binary strings and links.

Usage: og_inspect.py <ipa>
"""
from __future__ import annotations

import plistlib
import re
import struct
import sys
import zipfile
from pathlib import Path

MAGICS = (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce")


def printable_strings(data: bytes, minlen=5, maxn=6000):
    out = []
    cur = bytearray()
    for b in data:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= minlen:
                out.append(cur.decode("ascii", "replace"))
                if len(out) >= maxn:
                    return out
            cur.clear()
    if len(cur) >= minlen and len(out) < maxn:
        out.append(cur.decode("ascii", "replace"))
    return out


def macho_info(data: bytes):
    info = {"size": len(data)}
    if len(data) < 32:
        return info
    magic = struct.unpack_from("<I", data, 0)[0]
    info["magic"] = hex(magic)
    hdr = struct.unpack_from("<IiiIIII", data, 0)
    ncmds = hdr[4]
    p = 32
    libs = []
    for _ in range(ncmds):
        if p + 8 > len(data):
            break
        cmd, size = struct.unpack_from("<II", data, p)
        if cmd in (0xC, 0x8000001C, 0x80000018, 0x20, 0x8000001F):
            off = struct.unpack_from("<I", data, p + 8)[0]
            end = data.find(b"\0", p + off)
            libs.append(data[p + off : end].decode(errors="replace"))
        p += size
    info["libs"] = libs
    return info


KEYWORDS = re.compile(
    r"freefire|free fire|garena|bundle|inject|dylib|ipa|tweak|substrate|ellekit|"
    r"license|licen|premium|activ|expire|expir|device|hwid|udid|"
    r"https?://|api\.|login|auth|token|server|telegram|bot|"
    r"esp|aimbot|silent|hologram|holo|overlay|offset|"
    r"vanguardia|migul|mod menu|patch|sideload|esign|assemble",
    re.I,
)


def main(argv):
    if len(argv) < 2:
        print("usage: og_inspect.py <ipa>")
        return 2
    ipa = Path(argv[1])
    z = zipfile.ZipFile(ipa)
    items = z.infolist()
    print("== ZIP entries ==", len(items))
    for it in items[:500]:
        print(f"  {it.file_size:10d} {it.filename}")

    print("\n== plists ==")
    for it in items:
        n = it.filename
        if not n.endswith(".plist") or it.file_size > 300000:
            continue
        raw = z.read(n)
        if raw.startswith(b"bplist"):
            strs = [s for s in printable_strings(raw, 4, 120) if len(s) > 3]
            print(" ", n, "(bplist)", strs[:30])
            continue
        try:
            pl = plistlib.loads(raw)
            keys = ["CFBundleIdentifier", "CFBundleName", "CFBundleDisplayName", "CFBundleShortVersionString",
                    "CFBundleVersion", "CFBundleExecutable", "MinimumOSVersion", "CFBundleURLTypes",
                    "CFBundleDocumentTypes", "LSApplicationQueriesSchemes", "UIFileSharingEnabled",
                    "LSSupportsOpeningDocumentsInPlace", "UIDeviceFamily"]
            out = {k: pl.get(k) for k in keys if k in pl}
            print(" ", n, out)
        except Exception as e:  # noqa: BLE001
            print(" ", n, "err", e)

    print("\n== macho binaries ==")
    for it in items:
        n = it.filename
        if it.file_size < 4096 or it.file_size > 60_000_000:
            continue
        with z.open(n) as f:
            head = f.read(4)
        if head not in MAGICS:
            continue
        data = z.read(n)
        inf = macho_info(data)
        print(f"  {n} size {len(data)} magic {inf.get('magic')} libs {inf.get('libs')}")
        strs = printable_strings(data, 5, 8000)
        kept = []
        seen = set()
        for s in strs:
            if KEYWORDS.search(s) and s not in seen:
                seen.add(s)
                kept.append(s[:180])
        print(f"    strings {len(strs)} keywords {len(kept)}")
        for s in kept[:140]:
            print("      |", s)

    print("\n== url strings anywhere ==")
    urlre = re.compile(r"https?://[^\s\"'<>\\]{6,160}")
    found = {}
    for it in items:
        if it.file_size > 6_000_000 or it.filename.endswith("/"):
            continue
        try:
            data = z.read(it.filename)
        except Exception:
            continue
        for m in urlre.findall(data.decode("latin1", "ignore")):
            if m not in found:
                found[m] = it.filename
    for u, f in list(found.items())[:150]:
        print(f"  {u}  <- {f}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
