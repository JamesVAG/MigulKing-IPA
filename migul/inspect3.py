#!/usr/bin/env python3
"""Third pass: context around Wine's auth/menu strings and candidate menu labels.

Usage: inspect3.py <Payload-dir> <outdir>
"""
from __future__ import annotations

import plistlib
import re
import sys
from pathlib import Path

MARKERS = [
    b"kingredients",
    b"boot2_auth",
    b"auth_error",
    b"[Wine]",
    b"Menu Transparency",
    b"kSecClassGenericPassword",
    b"NSURLSession",
    b"Wine.framework",
    b"wine.zip",
    b"Bearer",
    b"Token",
    b"licen",
    b"Expire",
    b"activate",
    b"Telegram",
    b"YouTube",
    b"TikTok",
    b"Video",
]


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: inspect3.py <Payload-dir> <outdir>", file=sys.stderr)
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

    tokens: list[tuple[int, int, str]] = [
        (m.start(), m.end(), m.group(0).decode("ascii", "replace"))
        for m in re.finditer(rb"[\x20-\x7e]{4,}", blob)
    ]

    lines: list[str] = []

    def say(text: str = "") -> None:
        lines.append(text)

    say(f"binary: {len(blob)} bytes, tokens: {len(tokens)}")

    ip = app / "Frameworks/Wine.framework/Info.plist"
    if ip.is_file():
        try:
            info = plistlib.loads(ip.read_bytes())
            for k in sorted(info):
                say(f"Info.plist {k} = {str(info[k])[:200]!r}")
        except Exception as exc:  # noqa: BLE001
            say(f"Info.plist unreadable: {exc}")

    for marker in MARKERS:
        text = marker.decode("ascii", "replace")
        idx = 0
        seen_occ = 0
        while seen_occ < 3:
            pos = blob.find(marker, idx)
            if pos < 0:
                break
            say("")
            say(f"== {text} @ 0x{pos:x} ==")
            near = [t for t in tokens if t[1] >= pos - 1500 and t[0] <= pos + 1500]
            for t in near[:150]:
                say(f"  {t[0]:#x}: {t[2][:200]}")
            idx = pos + len(marker)
            seen_occ += 1

    label_re = re.compile(r"^[A-Z][A-Za-z0-9 ()%+\-/&.:]{2,39}$")
    seen: set[str] = set()
    labels: list[tuple[int, str]] = []
    for start, _end, t in tokens:
        if t in seen or " " not in t or not label_re.match(t):
            continue
        seen.add(t)
        labels.append((start, t))
    (out / "wine_labels.txt").write_text(
        "\n".join(f"{off:#x}\t{lab}" for off, lab in labels) + "\n", encoding="utf-8"
    )
    say("")
    say(f"candidate labels written: {len(labels)}")

    (out / "INSPECT3.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
