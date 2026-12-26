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

    esz = 32
    n = m_size // esz
    exact = {}
    like = {}
    TL = [t.lower() for t in TARGETS]
    for i in range(n):
        q = m_off + i * esz
        name_idx = struct.unpack_from("<i", md, q)[0]
        if not (0 <= name_idx < s_size):
            continue
        nm = cstr(name_idx)
        if nm in TARGETS:
            exact.setdefault(nm, []).append(i)
        low = nm.lower()
        for t in TL:
            if t in low:
                like.setdefault(t, []).append((nm, i))
                break
    print("exact matched:", sorted(exact.keys()))
    print("exact counts:", {k: len(v) for k, v in exact.items()})
    print("like counts:", {k: len(v) for k, v in like.items()})
    for k in sorted(like.keys()):
        if k not in exact:
            print("  like", k, like[k][:4])

    # module struct
    mod_str = b"Assembly-CSharp.dll\0"
    o = uf.find(mod_str)
    va = off2va(o)
    pat = struct.pack("<Q", va)
    mod = uf.find(pat)
    cnt = struct.unpack_from("<I", uf, mod + 8)[0]
    mp = struct.unpack_from("<Q", uf, mod + 0x10)[0]
    mp_off = va2off(mp)
    print(f"module @ {mod:#x}: count {cnt} ptrs {mp:#x} off {mp_off:#x}")

    def ptr(k):
        if 0 <= k < cnt:
            return struct.unpack_from("<Q", uf, mp_off + k * 8)[0]
        return None

    for name, idxs in sorted(exact.items()):
        for i in idxs[:3]:
            v = struct.unpack_from("<6i4H", md, m_off + i * esz)
            tok = v[5]
            c1 = ptr(i)
            print(f"  {name} idx {i} token {tok:#x} ptr[i]={c1 if c1 is None else hex(c1)}")

    # fuzzy resolution for every Wine name
    name_idx = {}
    for i in range(cnt):
        q = m_off + i * esz
        ni = struct.unpack_from("<i", md, q)[0]
        if 0 <= ni < s_size:
            nm = cstr(ni)
            name_idx.setdefault(nm, []).append(i)
    lower = {}
    for nm, idxs in name_idx.items():
        lower.setdefault(nm.lower(), []).extend(idxs)

    resolved = {}
    amb = {}
    missing = []
    for T in TARGETS:
        variants = [T, T.lower(), "get_" + T, "get_" + T.lower(), "get" + T, "set_" + T.lower()]
        if T.startswith("Get") and len(T) > 3:
            rest = T[3:]
            variants += [rest, rest.lower(), "get_" + rest, "get_" + rest.lower(), "get__" + rest.lower()]
        if T.startswith("Is") and len(T) > 2:
            rest = T[2:]
            variants += ["get_" + T, "get_" + T.lower(), "get_" + rest.lower(), "get_Is" + rest]
        if T.startswith("Player") and len(T) > 6:
            rest = T[6:]
            variants += ["get_" + rest, "get_" + rest.lower(), "get_Is" + rest]
        seen = {}
        for v in variants:
            if v in name_idx:
                for i in name_idx[v]:
                    seen[i] = v
            else:
                for i in lower.get(v.lower(), []):
                    seen[i] = v
        if len(seen) == 1:
            i = list(seen)[0]
            p = ptr(i)
            if p:
                resolved[T] = p
        elif len(seen) > 1:
            amb[T] = [(i, hex(ptr(i) or 0)) for i in list(seen)[:8]]
        else:
            missing.append(T)
    print("resolved:", len(resolved))
    for k, v in sorted(resolved.items()):
        print(f"  R {k} = {v:#x}")
    print("ambiguous:")
    for k, v in sorted(amb.items()):
        print(f"  A {k}: {v}")
    print("missing:", missing)
    print("OFFSETS_JSON=" + json.dumps({k: v for k, v in sorted(resolved.items())}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
