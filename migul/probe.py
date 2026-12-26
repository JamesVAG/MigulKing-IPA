#!/usr/bin/env python3
"""Probe the Wine auth endpoint with a few bodies to learn its JSON schema."""
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

URL = "https://wine.fluorite.info/api/software/auth/monite"
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("PROBE.txt")

TESTS = [
    ("GET", None),
    ("empty", {}),
    ("basic", {
        "key": "AAAA-BBBB-CCCC-DDDD",
        "hwid": "probe-hwid",
        "region": "us",
        "device": "iPhone",
        "machine": "iPhone",
        "model": "iPhone",
        "app_version": "1.135.1",
        "os_version": "17.0",
        "nonce": "00112233445566778899aabbccddeeff",
        "sig": "AA==",
    }),
    ("str", {"key": "AAAA"}),
]


def do(method: str, body):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(URL, data=data, method=method, headers={
        "Content-Type": "application/json",
        "User-Agent": "Wine/1.0 CFNetwork Darwin",
    })
    try:
        r = urllib.request.urlopen(req, timeout=30)
        return r.status, r.read()[:2000].decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()[:2000].decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return -1, f"ERR {exc}"


lines = []
for name, body in TESTS:
    status, text = do("GET" if body is None else "POST", body)
    lines.append(f"== {name}: {status}")
    lines.append(text)
    lines.append("")

OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
