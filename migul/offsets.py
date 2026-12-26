#!/usr/bin/env python3
"""Compute Wine mod offsets (UnityFramework method RVAs) from the built IPA.

Usage: offsets.py [root-dir]
"""
from __future__ import annotations

import json
import struct
import sys
import zipfile
from pathlib import Path

TARGETS = [
    "PlayerAvatarInitialized", "TransformGetRotation", "PlayerReallyDead", "LocalPlayerUserID",
    "PlayerUserID", "CurrentMatch", "GetHp", "IsLocalPlayerAlive", "GetLocalPlayer", "GetHeadPositions",
    "GetPosition", "ComponentGetTransform", "GetCamera", "WorldToViewpoint", "GetIsVisible",
    "GetIsLocalTeam", "GetIsDieing", "GetMaxHP", "GetForward", "GetIsSighting", "GetIsFiring",
    "Name", "ShowPopupNoAnim", "GetGameObject", "GetITransformNode", "SetAim", "GetWeaponOnHand1",
    "GetWeaponType", "GetWeaponSubType", "GetAimRotation", "PlayerIsInVehicle", "PlayerFireColliders",
    "HeadTF", "HipTF", "RootTF", "NeckBone", "LeftAnkleTF", "RightAnkleTF", "LeftToeTF", "RightToeTF",
    "LeftHandTF", "RightHandTF", "LeftForeArmTF", "RightForeArmTF", "ArmBoneLeft", "ArmBoneRight",
    "LegBoneLeft", "LegBoneRight", "FootBoneLeft", "FootBoneRight", "HandBoneLeft", "HandBoneRight",
    "SpineTF", "PhysicsRaycast", "PlayerGetHeadCollider", "TransformGetPosition",
    "TransformGetLocalRotation", "TransformSetLocalRotation", "CurrentInGameUIScene", "OnBtnDown",
    "OnBtnUp", "AutoPickUpHelper_DoAutoPickUp", "RenderSettings_set_fog", "RenderSettings_get_fog",
    "RenderSettings_set_fogDensity", "RenderSettings_set_fogEndDist", "RenderSettings_get_fogEndDist",
    "RenderSettings_get_fogDensity", "Camera_set_aspect", "Camera_get_aspect", "AimStartPosition",
    "PlayerIsFiring", "UnityFrameCount", "BeforeCCTUpdate", "MatchGetActivePlayers",
    "GameObjectActiveInHierarchy", "RendererEnabled", "OnCalcDamage", "SilentMethod_LHNJLFOINDO",
    "SilentMethod_CIHHEKOFADJ", "SilentMethod_MOHAJFPNAAD", "SilentMethod_CHBHFOIAMDE", "NoRecoilBase",
    "NoRecoilDerived", "PlayerGetBadgeInfoInGame", "GarenaResetGuest", "ResetGuest",
]


def find_ipa(root: Path):
    best = None
    for p in root.rglob("*.ipa"):
        if best is None or p.stat().st_size > best.stat().st_size:
            best = p
    return best


def main(argv):
    root = Path(argv[1] if len(argv) > 1 else ".")
    ipa = find_ipa(root)
    if not ipa:
        print("no ipa")
        return 1
    z = zipfile.ZipFile(ipa)
    uf = z.read("Payload/FreeFire.app/Frameworks/UnityFramework.framework/UnityFramework")
    md = z.read("Payload/FreeFire.app/Data/Managed/Metadata/global-metadata.dat")
    print("uf", len(uf), "meta", len(md))

    ncmds = struct.unpack_from("<I", uf, 16)[0]
    p = 32
    segs = []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", uf, p)
        if cmd == 0x19:
            nm = uf[p + 8 : p + 24].split(b"\0", 1)[0].decode(errors="replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", uf, p + 24)
            segs.append((nm, vmaddr, vmsize, fileoff, filesize))
        p += size

    def off2va(o):
        for nm, va, vs, fo, fs in segs:
            if fo <= o < fo + fs:
                return va + (o - fo)
        return None

    def va2off(v):
        for nm, va, vs, fo, fs in segs:
            if va <= v < va + vs:
                return fo + (v - va)
        return None

    # metadata header
    hdr = list(struct.unpack_from("<80i", md, 0))
    print("magic", hex(hdr[0] & 0xFFFFFFFF), "version", hdr[1])
    pairs = []
    for k in range(2, 2 + 44, 2):
        pairs.append((hdr[k], hdr[k + 1]))
    names_pairs = ["stringLiteral", "stringLiteralData", "string", "events", "properties", "methods",
                   "parameterDefaultValues", "fieldDefaultValues", "fieldAndParameterDefaultValueData",
                   "fieldMarshaledSizes", "parameters", "fields", "genericParameters",
                   "genericParameterConstraints", "genericContainers", "nestedTypes", "interfaces",
                   "vtableMethods", "interfaceOffsets", "typeDefinitions", "images", "assemblies"]
    H = {}
    for i, nm in enumerate(names_pairs):
        if i < len(pairs):
            H[nm] = pairs[i]
            print(f"  {nm}: off {pairs[i][0]} size {pairs[i][1]}")

    m_off, m_size = H["methods"]
    s_off, s_size = H["string"]
    print("methods bytes per entry candidates:", m_size / 28, m_size / 32)

    def cstr(rel):
        end = md.find(b"\0", s_off + rel)
        return md[s_off + rel : end].decode("utf-8", "replace")

    for esz in (32, 28):
        n = m_size // esz
        print(f"try esz {esz}: {n} methods")
        hits = {}
        for i in range(n):
            q = m_off + i * esz
            if q + esz > len(md):
                break
            name_idx = struct.unpack_from("<i", md, q)[0]
            if not (0 <= name_idx < s_size):
                continue
            nm = cstr(name_idx)
            if nm in TARGETS or nm == "Update":
                hits.setdefault(nm, []).append(i)
        matched = sum(1 for t in TARGETS if t in hits)
        print(f"  matched targets {matched}/{len(TARGETS)}; sample: {list(hits.items())[:3]}")
        if matched > 40:
            # inspect token of first GetHp
            if "GetHp" in hits:
                i = hits["GetHp"][0]
                q = m_off + i * esz
                vals = struct.unpack_from("<" + "i" * 6, md, q)
                print("  GetHp idx", i, "fields", vals)
            break

    # module struct
    mod_str = b"Assembly-CSharp.dll\0"
    o = uf.find(mod_str)
    print("Assembly-CSharp.dll at", hex(o))
    va = off2va(o)
    pat = struct.pack("<Q", va)
    refs = []
    q = 0
    while True:
        r = uf.find(pat, q)
        if r < 0:
            break
        refs.append(r)
        q = r + 1
    print("module struct refs", [hex(x) for x in refs])
    for r in refs[:1]:
        cnt = struct.unpack_from("<I", uf, r + 8)[0]
        mp = struct.unpack_from("<Q", uf, r + 0x10)[0]
        mp_off = va2off(mp)
        print(f"  module @ {r:#x} va {off2va(r):#x}: methodPointerCount {cnt}, methodPointers {mp:#x} off {mp_off:#x}")
        first = struct.unpack_from("<Q", uf, mp_off)[0]
        last = struct.unpack_from("<Q", uf, mp_off + (cnt - 1) * 8)[0]
        print(f"   first {first:#x} last {last:#x}")
        # dump a few words after moduleName to see layout
        print("   module words:", [hex(x) for x in struct.unpack_from("<8Q", uf, r)])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
