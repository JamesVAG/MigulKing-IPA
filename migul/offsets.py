#!/usr/bin/env python3
"""Compute Wine mod offsets (UnityFramework method RVAs) from the built IPA.

Usage: offsets.py [root-dir]
"""
from __future__ import annotations

import json
import re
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
    "SilentMethod_CIHHEOKFADJ", "SilentMethod_MOHAJFPNAAD", "SilentMethod_CHBHFOIAMDE", "NoRecoilBase",
    "NoRecoilDerived", "PlayerGetBadgeInfoInGame", "GarenaResetGuest", "ResetGuest",
]

UNITY_CLASSES = ["Transform", "Component", "GameObject", "RenderSettings", "Camera", "Physics",
                 "Time", "Screen", "Application", "Input", "QualitySettings", "Behaviour"]

# method index in the metadata methods table, chosen from candidate reports
PICK_IDX = {
    "Camera_get_aspect": 326582,
    "Camera_set_aspect": 326583,
    "ComponentGetTransform": 329268,
    "GameObjectActiveInHierarchy": 329372,
    "TransformGetRotation": 329774,
    "TransformGetPosition": 329760,
    "TransformGetLocalRotation": 329776,
    "TransformSetLocalRotation": 329777,
    "UnityFrameCount": 329696,
    "WorldToViewpoint": 326627,
    "RenderSettings_get_fog": 327384,
    "RenderSettings_set_fog": 327385,
    "RenderSettings_get_fogDensity": 327394,
    "RenderSettings_set_fogDensity": 327395,
    "RenderSettings_get_fogEndDist": 327388,
    "RenderSettings_set_fogEndDist": 327389,
    "LocalPlayerUserID": 38050,
    "GetWeaponType": 225362,
    "GetWeaponSubType": 225363,
    "GetAimRotation": 225025,
    "GetMaxHP": 227444,
    "GetIsVisible": 224682,
    "GetIsFiring": 225347,
    "PlayerIsFiring": 225347,
    "BeforeCCTUpdate": 224294,
    "HeadTF": 225266,
    "HipTF": 225267,
    "RootTF": 224497,
    "GetGameObject": 224870,
    "PlayerUserID": 224356,
    "GetForward": 329772,
    "PlayerIsInVehicle": 225442,
    "PlayerGetHeadCollider": 224499,
    "GetWeaponOnHand1": 224782,
    "Name": 224380,
    "SetAim": 224547,
    "SpineTF": 224646,
    "AimStartPosition": 225039,
    "GetLocalPlayer": 38052,
    "GetCamera": 326637,
    "GarenaResetGuest": 290079,
    "ResetGuest": 289846,
    "GetHp": 227442,
    "GetPosition": 225453,
}

PENDING = {
    "GetHeadPositions", "GetIsLocalTeam", "PhysicsRaycast",
    "RendererEnabled", "OnBtnDown", "OnBtnUp", "MatchGetActivePlayers", "GetITransformNode",
    "NoRecoilBase", "NoRecoilDerived", "OnCalcDamage", "ShowPopupNoAnim", "SilentMethod_LHNJLFOINDO",
    "SilentMethod_CIHHEOKFADJ", "SilentMethod_MOHAJFPNAAD", "SilentMethod_CHBHFOIAMDE",
}

PREF = ("COW.GamePlay.", "COW.Gameplay.", "COW.GameFacade", "COW.MatchGame", "UnityEngine.",
        "GarenaMSDK.", "COW.GameConfig")

EXTRA = {
    "WorldToViewpoint": ["WorldToViewportPoint", "WorldToScreenPoint", "WorldToViewpoint"],
    "PhysicsRaycast": ["Raycast"],
    "UnityFrameCount": ["get_frameCount", "get_frameCount64", "get_renderFrameCount"],
    "RendererEnabled": ["get_enabled", "set_enabled", "get_enabledInHierarchy"],
    "PlayerIsInVehicle": ["IsInVehicle", "get_IsInVehicle", "PlayerIsInVehicle", "IsPlayerInVehicle"],
    "PlayerIsFiring": ["IsFiring", "get_IsFiring"],
    "AimStartPosition": ["AimStartPosition", "get_AimStartPosition", "GetAimStartPosition"],
    "GetHeadPositions": ["GetHeadPositions", "GetHeadPosition", "get_HeadPosition", "GetHeadPoint"],
    "SpineTF": ["SpineTF", "get_SpineTF", "GetSpineTF", "SpineBone"],
    "GetITransformNode": ["GetITransformNode", "get_ITransformNode", "GetTransformNode", "GetITransform"],
    "GetWeaponOnHand1": ["GetWeaponOnHand1", "get_WeaponOnHand1", "GetWeaponOnHand", "GetCurrentWeapon"],
    "ShowPopupNoAnim": ["ShowPopupNoAnim", "get_ShowPopupNoAnim", "ShowPopup"],
    "PlayerGetHeadCollider": ["GetHeadCollider", "get_HeadCollider", "PlayerGetHeadCollider"],
    "PlayerGetBadgeInfoInGame": ["GetBadgeInfoInGame", "get_BadgeInfoInGame", "GetBadgeInfo"],
    "MatchGetActivePlayers": ["GetActivePlayers", "get_ActivePlayers", "GetMatchActivePlayers", "GetAllPlayers"],
    "GarenaResetGuest": ["GarenaResetGuest", "ResetGuest", "ResetGarenaGuest"],
    "ResetGuest": ["ResetGuest", "Cmd_ResetGuest", "get_ResetGuest"],
    "OnCalcDamage": ["OnCalcDamage", "CalcDamage"],
    "NoRecoilBase": ["NoRecoilBase", "NoRecoil"],
    "NoRecoilDerived": ["NoRecoilDerived"],
    "GetHp": ["GetHp", "get_Hp", "GetHP"],
    "GetPosition": ["GetPosition", "get_Position", "GetPos"],
    "GetForward": ["GetForward", "get_Forward", "GetForwardVector"],
    "Name": ["GetName", "get_Name", "Name"],
    "GetCamera": ["GetCamera", "get_Camera"],
    "GetLocalPlayer": ["GetLocalPlayer", "get_LocalPlayer"],
    "GetIsLocalTeam": ["GetIsLocalTeam", "IsLocalTeam", "get_IsLocalTeam"],
    "TransformGetRotation": ["get_rotation"],
    "TransformGetPosition": ["get_position"],
    "TransformGetLocalRotation": ["get_localRotation"],
    "TransformSetLocalRotation": ["set_localRotation"],
    "ComponentGetTransform": ["get_transform"],
    "GameObjectActiveInHierarchy": ["get_activeInHierarchy"],
}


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

    m_off, m_size = H["methods"]
    s_off, s_size = H["string"]
    esz = 40
    n = m_size // esz
    print("methods", n, "rem", m_size % esz, "stringTable", s_size)

    def cstr(rel):
        if not (0 <= rel < s_size):
            return None
        end = md.find(b"\0", s_off + rel)
        if end < 0:
            end = s_off + s_size
        return md[s_off + rel : end].decode("utf-8", "replace")

    i_off, i_size = H["images"]
    istride = 40
    images = []
    for k in range(i_size // istride):
        ni, ai, ts, tc, ets, etc, ep, tok = struct.unpack_from("<8I", md, i_off + k * istride)
        images.append({"idx": k, "name": cstr(ni), "typeStart": ts, "typeCount": tc})
    print("images:", len(images))

    t_off, t_size = H["typeDefinitions"]
    tstride = 88
    tcnt = t_size // tstride
    types = []
    total_mc = 0
    for k in range(tcnt):
        q = t_off + k * tstride
        ni, nsi, byval, decl, parent, elem, gc, flags, fstart, mstart, estart, pstart, nstart, istart, vstart, iostart = struct.unpack_from("<16I", md, q)
        mc, pc, fc, ec, ntc, vtc, ic, ioc = struct.unpack_from("<8H", md, q + 64)
        bitfield, ttok = struct.unpack_from("<2I", md, q + 80)
        types.append((ni, nsi, mstart, mc))
        total_mc += mc
    print("types", tcnt, "total method_count", total_mc, "expected", n)

    type_of_method = [-1] * n
    method_image = [-1] * n
    for im in images:
        ts, tc = im["typeStart"], im["typeCount"]
        cnt = 0
        first = None
        last = None
        if 0 <= ts and ts + tc <= tcnt:
            for ti in range(ts, ts + tc):
                _, _, ms, mc = types[ti]
                if mc <= 0 or ms < 0 or ms + mc > n:
                    continue
                for mi in range(ms, ms + mc):
                    type_of_method[mi] = ti
                    method_image[mi] = im["idx"]
                cnt += mc
                first = ms if first is None else min(first, ms)
                last = ms + mc if last is None else max(last, ms + mc)
        im.update({"first": first, "last": last, "mcount": cnt})
    print("covered:", sum(1 for x in type_of_method if x != -1), "of", n)

    mnames = [""] * n
    tokens = [0] * n
    pcounts = [0] * n
    mflags = [0] * n
    for i in range(n):
        q = m_off + i * esz
        ni = struct.unpack_from("<i", md, q)[0]
        s = cstr(ni)
        mnames[i] = s if s is not None else ""
        tokens[i] = struct.unpack_from("<I", md, q + 28)[0]
        mflags[i] = struct.unpack_from("<H", md, q + 32)[0]
        pcounts[i] = struct.unpack_from("<H", md, q + 38)[0]

    # module lookup
    def find_modules(im):
        name = im["name"]
        if not name:
            return []
        pat = re.compile(re.escape(name.encode()) + b"\0")
        out = []
        for mo in pat.finditer(uf):
            va = off2va(mo.start())
            if va is None:
                continue
            pref = struct.pack("<Q", va)
            pos = 0
            while True:
                r = uf.find(pref, pos)
                if r < 0:
                    break
                pos = r + 1
                if r + 24 > len(uf):
                    continue
                cnt = struct.unpack_from("<I", uf, r + 8)[0]
                ptrs = struct.unpack_from("<Q", uf, r + 16)[0]
                po = va2off(ptrs)
                if po is None or cnt == 0 or cnt > 2000000:
                    continue
                out.append({"mod": r, "count": cnt, "ptrs": ptrs, "po": po})
        return out

    for im in images:
        im["mod"] = None
        cands = find_modules(im)
        if cands:
            im["mod"] = cands[0]

    def method_ptr(i):
        k = method_image[i]
        if k < 0:
            return None
        mod = images[k].get("mod")
        if not mod:
            return None
        tk = tokens[i] & 0xFFFFFF
        if tk == 0 or tk == 0xFFFFFF or tk > mod["count"]:
            return None
        return struct.unpack_from("<Q", uf, mod["po"] + (tk - 1) * 8)[0]

    # indexes
    by_name = {}
    lower = {}
    unq = {}
    mlow = [x.lower() for x in mnames]
    for i, nm in enumerate(mnames):
        by_name.setdefault(nm, []).append(i)
        lower.setdefault(nm.lower(), []).append(i)
        u = nm.rsplit(".", 1)[-1].lower()
        unq.setdefault(u, []).append(i)

    def tname(ti):
        if ti is None or ti < 0 or ti >= tcnt:
            return "?"
        ni, nsi = types[ti][0], types[ti][1]
        nm = cstr(ni) or "?"
        ns = cstr(nsi) if nsi >= 0 else None
        return (ns + "." + nm) if ns else nm

    tnames = [None] * tcnt

    def tn(ti):
        if ti < 0 or ti >= tcnt:
            return "?"
        v = tnames[ti]
        if v is None:
            ni, nsi = types[ti][0], types[ti][1]
            nm = cstr(ni) or "?"
            ns = cstr(nsi) if nsi >= 0 else None
            v = (ns + "." + nm) if ns else nm
            tnames[ti] = v
        return v

    def mtype(i):
        return tn(type_of_method[i]) if type_of_method[i] >= 0 else "?"

    def ptr_hex(i):
        pv = method_ptr(i)
        return hex(pv) if pv else "None"

    def info(i):
        k = method_image[i]
        inm = images[k]["name"] if k >= 0 else "?"
        return f"{mnames[i]} @{inm.split('.')[0]}:{mtype(i)} pc{pcounts[i]} {ptr_hex(i)} ({i})"

    def is_pref(i):
        t = mtype(i)
        return any(t.startswith(p) for p in PREF) or ("Player" in t)

    def method_by_type_name(t, nm):
        hits = []
        for i, n2 in enumerate(mnames):
            if n2 == nm and mtype(i) == t and method_ptr(i):
                hits.append(i)
        return hits

    resolved = {}
    amb = {}
    missing = []
    for T in TARGETS:
        if T in PICK_IDX:
            i = PICK_IDX[T]
            if method_ptr(i):
                resolved[T] = i
                continue
        variants = [T, T.lower(), "get_" + T, "get_" + T.lower(), "get" + T, "set_" + T.lower()]
        if T.startswith("Get") and len(T) > 3:
            rest = T[3:]
            variants += [rest, rest.lower(), "get_" + rest, "get_" + rest.lower()]
        if T.startswith("Is") and len(T) > 2:
            rest = T[2:]
            variants += ["get_" + rest.lower(), "get_Is" + rest]
        if T.startswith("Player") and len(T) > 6:
            rest = T[6:]
            variants += ["get_" + rest, "get_" + rest.lower(), "get_Is" + rest]
        if "_" in T:
            tail = T.partition("_")[2]
            variants += [tail, tail.lower(), "get_" + tail, "Do" + tail]
        variants += EXTRA.get(T, [])
        seen = set()
        for v in variants:
            seen.update(by_name.get(v, []))
            seen.update(lower.get(v.lower(), []))
            seen.update(unq.get(v.rsplit(".", 1)[-1].lower(), []))
        # class-prefixed forms like Camera_set_aspect / TransformGetRotation
        for c in UNITY_CLASSES:
            if T.startswith(c) and len(T) > len(c):
                rest = T[len(c):].lstrip("_")
                vs = [rest, rest.lower()]
                if rest.startswith("Get") and len(rest) > 3:
                    x = rest[3:]
                    vs += ["get_" + x, "get_" + x.lower(), "get" + x, x, x.lower()]
                if rest.startswith("Set") and len(rest) > 3:
                    x = rest[3:]
                    vs += ["set_" + x, "set_" + x.lower(), "set" + x, x, x.lower()]
                if rest[0].isupper():
                    vs += ["get_" + rest[0].lower() + rest[1:]]
                for v in vs:
                    for i in by_name.get(v, []) + lower.get(v.lower(), []):
                        if mtype(i) == "UnityEngine." + c:
                            seen.add(i)
        cands = [i for i in seen if method_ptr(i)]
        if T in PENDING:
            if cands:
                amb[T] = cands
            else:
                missing.append(T)
            continue
        if len(cands) == 1:
            resolved[T] = cands[0]
        elif len(cands) > 1:
            amb[T] = cands
        else:
            missing.append(T)

    print("resolved:", len(resolved))
    for k, v in sorted(resolved.items()):
        print(f"  R {k} = {ptr_hex(v)} ({v}) {'static' if mflags[v] & 0x10 else 'inst'} {mtype(v)} :: {mnames[v]}")
    print("ambiguous (gameplay/unity candidates):")
    SHOW_ALL = {"GetCamera", "GetLocalPlayer", "GetIsLocalTeam", "GetHp", "GetPosition", "SetAim",
                "Name", "OnBtnDown", "OnBtnUp", "GarenaResetGuest", "ResetGuest", "PlayerIsInVehicle",
                "PlayerGetHeadCollider", "GetHeadPositions"}
    for k, v in sorted(amb.items()):
        sel = [i for i in v if is_pref(i)]
        show = v if k in SHOW_ALL else (sel if sel else v)
        print(f"  A {k}: total {len(v)} pref {len(sel)}")
        for i in show[:30]:
            print(f"      {info(i)}")
    print("missing candidates:")
    for T in missing:
        cands = []
        for v in EXTRA.get(T, []) + [T, T.lower()]:
            for i in unq.get(v.rsplit(".", 1)[-1].lower(), []):
                if i not in cands and method_ptr(i):
                    cands.append(i)
        sel = [i for i in cands if is_pref(i)]
        print(f"  M {T}: pref {len(sel)} total {len(cands)}")
        for i in (sel if sel else cands)[:15]:
            print(f"      {info(i)}")

    # keyword diagnostics
    print("keyword diagnostics:")
    by_type = {}
    for i in range(n):
        ti = type_of_method[i]
        if ti >= 0:
            by_type.setdefault(tn(ti), []).append(i)

    def dump_type_kw(full, pat, cap=120):
        idxs = by_type.get(full, [])
        rx = re.compile(pat, re.I)
        print(f"== type {full} methods {len(idxs)} ==")
        shown = 0
        for i in idxs:
            if rx.search(mnames[i]):
                print(f"    {i} {mnames[i]} pc{pcounts[i]} {ptr_hex(i)}")
                shown += 1
                if shown >= cap:
                    break
        print(f"    shown {shown}")

    def dump_kw(full, pat, cap=60):
        idxs = by_type.get(full, [])
        rx = re.compile(pat, re.I)
        hits = [i for i in idxs if rx.search(mnames[i])]
        print(f"== {full} /{pat}/: {len(hits)} ==")
        for i in hits[:cap]:
            print(f"    {i} {mnames[i]} pc{pcounts[i]} {ptr_hex(i)}")

    for pat in [r"position", r"forward", r"hp", r"team", r"head", r"camera", r"recoil", r"damage", r"aim"]:
        dump_kw("COW.GamePlay.Player", pat, 130)
    print("== exact get_position/get_forward everywhere ==")
    for i in range(n):
        u = mlow[i].rsplit(".", 1)[-1]
        if u in ("get_position", "getposition", "get_forward", "getforward") and is_pref(i):
            print(f"    {info(i)}")
    for tok in ("lhnjlfoindo", "cihheokfadj", "mohajfpnaad", "chbhfoiamde"):
        hm = [i for i in range(n) if tok in mlow[i]]
        ht = [(ti, tn(ti)) for ti in range(tcnt) if tok in tn(ti).lower()]
        print(f"TOKEN {tok}: methods {[(i, mnames[i], mtype(i), ptr_hex(i)) for i in hm[:8]]} types {ht[:5]}")
    hits = [i for i in range(n) if "resetguest" in mlow[i] or "garenaresetguest" in mlow[i]]
    print("RESETGUEST methods:", [(i, mnames[i], mtype(i), ptr_hex(i)) for i in hits[:20]])

    SUB = {
        "GetHp": ["hp"], "SetAim": ["setaim", "aim"],
        "GetCamera": ["getmain", "maincamera", "getcamera"],
        "GetPosition": ["playerposition", "getposition"],
        "GetForward": ["getforward"],
        "NoRecoilBase": ["recoil"], "NoRecoilDerived": ["recoil"],
        "OnCalcDamage": ["calcdamage", "calc_damage", "oncalcdamage"],
        "MatchGetActivePlayers": ["activeplayer", "getactiveplayers"],
        "SpineTF": ["spinetf", "spine"],
        "ShowPopupNoAnim": ["popupnoanim", "showpopup"],
        "AimStartPosition": ["aimstart"],
        "GetITransformNode": ["transformnode"],
        "GetHeadPositions": ["headposition"],
        "PlayerIsInVehicle": ["invehicle"],
        "OnBtnDown": ["onbtndown"], "OnBtnUp": ["onbtnup"],
        "RendererEnabled": ["rendererenabled", "setenabled"],
        "SilentMethod_LHNJLFOINDO": ["lhnjlfoindo"], "SilentMethod_CIHHEOKFADJ": ["cihheokfadj"],
        "SilentMethod_MOHAJFPNAAD": ["mohajfpnaad"], "SilentMethod_CHBHFOIAMDE": ["chbhfoiamde"],
    }
    for T, cores in SUB.items():
        if T in resolved:
            continue
        hits = []
        for i in range(n):
            nl = mlow[i]
            for c in cores:
                if c in nl:
                    if len(c) <= 4 and not ("_" + c in nl or nl.startswith(c) or c in ("setaim",)):
                        continue
                    if is_pref(i) and method_ptr(i):
                        hits.append(i)
                    break
        # also scan type names for obfuscated tokens
        tnames_hit = []
        for ti in range(tcnt):
            name = tn(ti).lower()
            for c in cores:
                if len(c) >= 6 and c in name:
                    tnames_hit.append((ti, tn(ti)))
                    break
        print(f"  SUB {T}: {len(hits)} hits" + (f" types {tnames_hit[:5]}" if tnames_hit else ""))
        for i in hits[:12]:
            print(f"      {info(i)}")

    print("OFFSETS_JSON=" + json.dumps({k: method_ptr(v) for k, v in sorted(resolved.items()) if method_ptr(v)}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
