#!/usr/bin/env python3
"""Static pass over an unpacked IPA before rebranding it.

Reads the Payload directory, finds the .app bundle, reports every Mach-O image
with its FairPlay cryptid and linked libraries, and dumps the URL and keyword
strings of the non-Apple binaries. Writes SUMMARY.txt plus per-binary string
files to the output directory. Read-only on the bundle.

Usage: analyze.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import os
import plistlib
import re
import struct
import sys
from pathlib import Path

MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
MH_MAGICS = (MH_MAGIC, MH_MAGIC_64)
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LAZY_LOAD_DYLIB = 0x20
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_RPATH = 0x8000001C

DYLIB_CMDS = {
    LC_LOAD_DYLIB: "load",
    LC_LOAD_WEAK_DYLIB: "weak",
    LC_REEXPORT_DYLIB: "reexport",
    LC_LAZY_LOAD_DYLIB: "lazy",
}

URL_RE = re.compile(rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+")
STR_RE = re.compile(rb"[\x20-\x7e]{4,}")
KEYWORD_RE = re.compile(
    r"(?i)(key|llave|licen|video|migul|king|server|servidor|api\.|https?://|"
    r"telegram|t\.me|youtube|youtu\.be|tiktok|instagram|generador|whatsapp|"
    r"discord|panel|token|auth|login|vence|venc|expire|activar|activate)"
)


def iter_slices(data: bytes):
    """Yield (label, file offset) for every thin Mach-O slice in the file."""
    if len(data) < 8:
        return
    le = int.from_bytes(data[:4], "little")
    be = int.from_bytes(data[:4], "big")
    if be in (FAT_MAGIC, FAT_MAGIC_64):
        n = struct.unpack_from(">I", data, 4)[0]
        if n == 0 or n > 16:
            return
        for i in range(n):
            if be == FAT_MAGIC_64:
                cpu, _sub, off, _size = struct.unpack_from(">iIQQ", data, 8 + i * 32)
            else:
                cpu, _sub, off, _size = struct.unpack_from(">iIII", data, 8 + i * 20)
            yield f"fat{i}:0x{cpu & 0xffffffff:08x}", off
    elif le in MH_MAGICS:
        yield "thin", 0


def parse_slice(data: bytes, base: int, label: str):
    if base + 32 > len(data):
        return None
    magic, cputype, _cpusub, _filetype = struct.unpack_from("<IIII", data, base)
    if magic not in MH_MAGICS:
        return None
    ncmds, sizeofcmds, _flags, _res = struct.unpack_from("<IIII", data, base + 16)
    p = base + (32 if magic == MH_MAGIC_64 else 28)
    end = min(p + sizeofcmds, len(data))
    loads, rpaths, crypt = [], [], []
    for _ in range(ncmds):
        if p + 8 > end:
            break
        cmd, size = struct.unpack_from("<II", data, p)
        if size < 8 or p + size > end:
            break
        if cmd in DYLIB_CMDS:
            nameoff = struct.unpack_from("<I", data, p + 8)[0]
            if 0 < nameoff < size:
                name = data[p + nameoff : p + size].split(b"\0", 1)[0].decode("utf-8", "replace")
                loads.append((DYLIB_CMDS[cmd], name))
        elif cmd == LC_RPATH:
            nameoff = struct.unpack_from("<I", data, p + 8)[0]
            if 0 < nameoff < size:
                rpaths.append(data[p + nameoff : p + size].split(b"\0", 1)[0].decode("utf-8", "replace"))
        elif cmd == LC_ENCRYPTION_INFO_64 and magic == MH_MAGIC_64:
            off, sz, cid = struct.unpack_from("<III", data, p + 8)
            crypt.append((off, sz, cid))
        elif cmd == LC_ENCRYPTION_INFO and magic == MH_MAGIC:
            off, sz, cid = struct.unpack_from("<III", data, p + 8)
            crypt.append((off, sz, cid))
        p += size
    return {
        "arch": label,
        "cpu": f"0x{cputype:08x}",
        "loads": loads,
        "rpaths": rpaths,
        "crypt": crypt,
    }


def system_path(name: str) -> bool:
    return name.startswith(("/System/Library/", "/System/iOSSupport/", "/usr/lib/"))


def third_party(rel: str) -> bool:
    if rel.startswith("Frameworks/UnityFramework.framework/"):
        return False
    if rel.startswith("Frameworks/DataDomeSDK.framework/"):
        return False
    if rel.startswith("Frameworks/libswift"):
        return False
    return True


def safe_name(rel: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", rel).strip("_") or "image"


def look_macho(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            head = fh.read(4)
    except OSError:
        return False
    if len(head) < 4:
        return False
    le = int.from_bytes(head, "little")
    be = int.from_bytes(head, "big")
    return le in MH_MAGICS or be in (FAT_MAGIC, FAT_MAGIC_64)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: analyze.py <Payload-dir> <outdir>", file=sys.stderr)
        return 2
    root, out = Path(argv[1]), Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)

    apps = sorted(
        (p for p in root.rglob("*.app") if p.is_dir()),
        key=lambda p: len(p.parts),
    )
    if not apps:
        print(f"no .app under {root}", file=sys.stderr)
        return 3
    app = apps[0]

    summary: list[str] = []

    def say(text: str = "") -> None:
        summary.append(text)

    say("== ipa ==")
    if os.environ.get("IPA_SHA256"):
        say(f"sha256: {os.environ['IPA_SHA256']}")
    if os.environ.get("IPA_SIZE"):
        say(f"size: {os.environ['IPA_SIZE']} bytes")
    say(f"app: {app.relative_to(root).as_posix()}")

    info = {}
    ip = app / "Info.plist"
    if ip.is_file():
        try:
            info = plistlib.loads(ip.read_bytes())
        except Exception as exc:  # noqa: BLE001 - report and continue
            say(f"Info.plist unreadable: {exc}")
    say("")
    say("== bundle identity ==")
    for key in (
        "CFBundleIdentifier",
        "CFBundleName",
        "CFBundleDisplayName",
        "CFBundleExecutable",
        "CFBundleShortVersionString",
        "CFBundleVersion",
        "MinimumOSVersion",
    ):
        say(f"{key}: {info.get(key)}")
    say(f"Info.plist keys: {len(info)}")
    say("")
    say("== top-level bundle entries ==")
    for p in sorted(app.iterdir()):
        say(f"  {p.name}{'/' if p.is_dir() else ''}")

    inventory: list[str] = []
    rows: list[tuple[str, list[dict]]] = []
    scan_notes: list[str] = []

    for path in sorted(app.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(app).as_posix()
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if not look_macho(path):
            inventory.append(f"res\t{size}\t{rel}")
            continue

        try:
            data = path.read_bytes()
        except OSError as exc:
            inventory.append(f"macho-unreadable\t{size}\t{rel} ({exc})")
            continue
        slices = [s for s in (parse_slice(data, base, label) for label, base in iter_slices(data)) if s]
        inventory.append(f"macho\t{size}\t{rel}")
        rows.append((rel, slices))

        if not third_party(rel):
            continue
        urls: set[str] = set()
        hits: list[str] = []
        seen: set[str] = set()
        for m in STR_RE.finditer(data):
            raw = m.group()[:400]
            for u in URL_RE.findall(raw):
                urls.add(u.decode("ascii", "replace")[:300])
            s = raw.decode("ascii", "replace")
            if KEYWORD_RE.search(s) and s not in seen:
                seen.add(s)
                hits.append(s)
                if len(hits) >= 1500:
                    break
        base = safe_name(rel)
        if urls:
            (out / f"{base}.urls.txt").write_text("\n".join(sorted(urls)) + "\n", encoding="utf-8")
            scan_notes.append(f"{rel}: {len(urls)} urls -> {base}.urls.txt")
        if hits:
            (out / f"{base}.keywords.txt").write_text("\n".join(hits) + "\n", encoding="utf-8")
            scan_notes.append(f"{rel}: {len(hits)} keyword strings -> {base}.keywords.txt")
        del data

    say("")
    say("== images (rel [arch] cryptid | non-system loads) ==")
    for rel, slices in rows:
        for s in slices:
            crypt = ",".join(str(c[2]) for c in s["crypt"]) if s["crypt"] else "none"
            custom = [(k, n) for k, n in s["loads"] if not system_path(n)]
            say(f"{rel} [{s['arch']}] cryptid={crypt} custom_loads={len(custom)}")
            for kind, name in custom[:60]:
                say(f"    {kind} -> {name}")
            if len(custom) > 60:
                say(f"    ... {len(custom) - 60} more")
            for rp in s["rpaths"]:
                say(f"    rpath -> {rp}")

    say("")
    say("== string scans ==")
    say("\n".join(scan_notes) if scan_notes else "none")

    say("")
    say("== non-Apple bundle entries by extension ==")
    ext_count: dict[str, int] = {}
    for p in app.rglob("*"):
        if p.is_file():
            ext = p.suffix.lower() or "<noext>"
            ext_count[ext] = ext_count.get(ext, 0) + 1
    for ext, n in sorted(ext_count.items(), key=lambda kv: (-kv[1], kv[0]))[:40]:
        say(f"{n:6d}  {ext}")

    say("")
    say("== dylibs present ==")
    for p in sorted(app.rglob("*.dylib")):
        say(f"  {p.relative_to(app).as_posix()} ({p.stat().st_size} bytes)")

    say("")
    say("== files named like the mod ==")
    name_hits = [
        p.relative_to(app).as_posix()
        for p in app.rglob("*")
        if p.is_file() and re.search(r"(?i)(migul|king|modmenu|menu|cheat)", p.name)
    ]
    say("\n".join(f"  {h}" for h in name_hits[:200]) if name_hits else "  none")

    (out / "inventory.txt").write_text("\n".join(inventory) + "\n", encoding="utf-8")
    (out / "SUMMARY.txt").write_text("\n".join(summary) + "\n", encoding="utf-8")
    print("\n".join(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
