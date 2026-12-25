#!/usr/bin/env python3
"""Second pass over the unpacked IPA: Info.plist, wine.zip payload, text
resources and the full string table of Wine.framework.

Usage: inspect2.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import plistlib
import re
import sys
import zipfile
from pathlib import Path

URL_RE = re.compile(rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,}")
KEY_RE = re.compile(
    r"(?i)(key|llave|licen|video|migul|king|wine|server|servidor|api|telegram|"
    r"whatsapp|discord|tiktok|youtube|instagram|generador|panel|token|auth|login|"
    r"expire|vence|activar|password|menu)"
)
TEXT_EXT = {
    ".plist", ".json", ".txt", ".cfg", ".config", ".xml", ".lua", ".js",
    ".strings", ".dat", ".ini", ".md",
}


def scan_blob(blob: bytes, rel: str, say, limit_urls: int = 80, limit_hits: int = 120) -> None:
    if len(blob) > 8_000_000:
        say(f"{rel}: skipped ({len(blob)} bytes)")
        return
    urls = sorted({m.group(0).decode("ascii", "replace")[:300] for m in URL_RE.finditer(blob)})
    hits: list[str] = []
    seen: set[str] = set()
    for m in re.finditer(rb"[\x20-\x7e]{6,}", blob):
        s = m.group(0)[:300].decode("ascii", "replace")
        if KEY_RE.search(s) and s not in seen:
            seen.add(s)
            hits.append(s)
            if len(hits) >= limit_hits:
                break
    if not urls and not hits:
        return
    say(f"--- {rel} ({len(blob)} bytes)")
    for u in urls[:limit_urls]:
        say(f"    url {u}")
    for h in hits:
        say(f"    str {h}")


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: inspect2.py <Payload-dir> <outdir>", file=sys.stderr)
        return 2
    root, out = Path(argv[1]), Path(argv[2])
    out.mkdir(parents=True, exist_ok=True)

    apps = sorted((p for p in root.rglob("*.app") if p.is_dir()), key=lambda p: len(p.parts))
    if not apps:
        print(f"no .app under {root}", file=sys.stderr)
        return 3
    app = apps[0]

    lines: list[str] = []

    def say(text: str = "") -> None:
        lines.append(text)

    say("== Info.plist (all keys) ==")
    try:
        info = plistlib.loads((app / "Info.plist").read_bytes())
        for key in sorted(info):
            val = repr(info[key])
            if len(val) > 220:
                val = val[:220] + "..."
            say(f"{key} = {val}")
    except Exception as exc:  # noqa: BLE001
        say(f"Info.plist unreadable: {exc}")

    say("")
    say("== wine.zip ==")
    zips = sorted(app.rglob("wine.zip"))
    if not zips:
        say("wine.zip not found")
    for zp in zips:
        say(f"file: {zp.relative_to(app).as_posix()} ({zp.stat().st_size} bytes)")
        try:
            with zipfile.ZipFile(zp) as z:
                for zi in z.infolist():
                    say(f"  {zi.file_size:12d}  {zi.filename}")
                for zi in z.infolist()[:400]:
                    if zi.is_dir() or zi.file_size > 2_000_000:
                        continue
                    try:
                        blob = z.read(zi)
                    except Exception as exc:  # noqa: BLE001
                        say(f"  {zi.filename}: unreadable {exc}")
                        continue
                    scan_blob(blob, f"wine.zip::{zi.filename}", say)
        except Exception as exc:  # noqa: BLE001
            say(f"wine.zip unreadable: {exc}")

    say("")
    say("== other files named wine/migul/king/menu/config ==")
    pat = re.compile(r"(?i)(wine|migul|king|menu|cheat|modmenu|license|licencia)")
    shown = 0
    for p in sorted(app.rglob("*")):
        if not p.is_file() or p.name == "Info.plist":
            continue
        rel = p.relative_to(app).as_posix()
        if pat.search(p.name) and not rel.startswith(("Frameworks/Wine.framework/", "Data/Managed/")):
            say(f"  {p.stat().st_size:12d}  {rel}")
            shown += 1
            if shown > 120:
                say("  ... more")
                break

    say("")
    say("== text resources with urls or keywords ==")
    for p in sorted(app.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(app).as_posix()
        if p.suffix.lower() not in TEXT_EXT:
            continue
        if rel.startswith("Frameworks/") or rel.startswith("Data/Managed/Metadata/"):
            continue
        try:
            blob = p.read_bytes()
        except OSError:
            continue
        scan_blob(blob, rel, say, limit_urls=40, limit_hits=60)

    say("")
    say("== Wine.framework binary strings ==")
    wine_bin = app / "Frameworks/Wine.framework/Wine"
    if wine_bin.is_file():
        blob = wine_bin.read_bytes()
        say(f"binary size: {len(blob)} bytes")
        strings = [m.group(0)[:400].decode("ascii", "replace") for m in re.finditer(rb"[\x20-\x7e]{5,}", blob)]
        say(f"strings (len>=5): {len(strings)}")
        (out / "wine_strings.txt").write_text("\n".join(strings) + "\n", encoding="utf-8")
        seen: set[str] = set()
        picked = 0
        for s in strings:
            if s in seen or not KEY_RE.search(s) or "ImGui" in s:
                continue
            seen.add(s)
            say(f"    {s}")
            picked += 1
            if picked >= 800:
                break
        say(f"interesting strings listed: {picked} (full table in wine_strings.txt)")
    else:
        say("Wine binary missing")

    (out / "INSPECT2.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
