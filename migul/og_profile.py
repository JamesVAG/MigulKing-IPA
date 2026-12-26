#!/usr/bin/env python3
"""Dump the embedded.mobileprovision entitlements and any embedded entitlements XML."""
from __future__ import annotations

import plistlib
import re
import sys
import zipfile


def main(argv):
    z = zipfile.ZipFile(argv[1])
    for it in z.infolist():
        n = it.filename
        data = z.read(n)
        if n.endswith("embedded.mobileprovision") or n.endswith(".mobileprovision"):
            print("== profile", n, len(data))
            m = re.search(rb"<\?xml.*?</plist>", data, re.S)
            if m:
                try:
                    pl = plistlib.loads(m.group(0))
                    for k in ("Name", "TeamIdentifier", "TeamName", "UUID", "ExpirationDate", "ProvisionsAllDevices", "ProvisionedDevices", "ApplicationIdentifierPrefix"):
                        if k in pl:
                            v = pl[k]
                            if k == "ProvisionedDevices":
                                v = f"{len(v)} devices"
                            print(f"  {k}: {v}")
                    ent = pl.get("Entitlements", {})
                    print("  Entitlements:")
                    for k, v in sorted(ent.items()):
                        print(f"    {k}: {v}")
                except Exception as e:  # noqa: BLE001
                    print("  parse error", e)
        if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
            for m in re.finditer(rb"<\?xml[^>]*>\s*<plist.*?</plist>", data, re.S):
                txt = m.group(0)
                if b"com.apple" in txt or b"Entitlements" in txt or b"application-identifier" in txt:
                    print("== embedded entitlements xml in", n, len(txt))
                    try:
                        pl = plistlib.loads(txt)
                        for k, v in sorted(pl.items()):
                            if isinstance(v, dict):
                                print(f"  {k}:")
                                for k2, v2 in sorted(v.items()):
                                    print(f"    {k2}: {v2}")
                            else:
                                print(f"  {k}: {v}")
                    except Exception as e:  # noqa: BLE001
                        print("  raw:", txt[:500], e)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
