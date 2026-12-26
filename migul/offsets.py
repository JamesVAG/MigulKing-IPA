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
    esz = 32
    n = m_size // esz
    print("methods", n, "esz32 rem", m_size % 32, "esz36 div", m_size % 36, "stringTable", s_size)

    def cstr(rel):
        if not (0 <= rel < s_size):
            return None
        end = md.find(b"\0", s_off + rel)
        if end < 0:
            end = s_off + s_size
        return md[s_off + rel : end].decode("utf-8", "replace")

    # ---- images ----
    i_off, i_size = H["images"]
    istride = 40
    images = []
    for k in range(i_size // istride):
        ni, ai, ts, tc, ets, etc, ep, tok = struct.unpack_from("<8I", md, i_off + k * istride)
        images.append({"idx": k, "name": cstr(ni), "typeStart": ts, "typeCount": tc})
    print("images:", len(images), [im["name"] for im in images[:3]], "...")

    # ---- type definitions (v31 layout: nameIndex@0, methodStart@36, method_count@64) ----
    t_off, t_size = H["typeDefinitions"]
    tstride = 88
    tcnt = t_size // tstride
    print("types", tcnt, "rem", t_size % tstride)
    types = []
    total_mc = 0
    bad = 0
    for k in range(tcnt):
        q = t_off + k * tstride
        ni, nsi, byval, decl, parent, elem, gc, flags, fstart, mstart, estart, pstart, nstart, istart, vstart, iostart = struct.unpack_from("<16I", md, q)
        mc, pc, fc, ec, ntc, vtc, ic, ioc = struct.unpack_from("<8H", md, q + 64)
        bitfield, ttok = struct.unpack_from("<2I", md, q + 80)
        types.append((ni, nsi, mstart, mc))
        total_mc += mc
        if mc and not (0 <= mstart < n):
            bad += 1
    print("types total method_count", total_mc, "expected", n, "bad starts", bad)
    print("type sample:", [(cstr(t[0]), cstr(t[1]) if t[1] >= 0 else None, t[2], t[3]) for t in types[:5]])

    # ---- map methods to images via types ----
    type_of_method = [-1] * n
    method_image = [-1] * n
    for im in images:
        ts, tc = im["typeStart"], im["typeCount"]
        cnt = 0
        first = None
        last = None
        overlap = 0
        if 0 <= ts and ts + tc <= tcnt:
            for ti in range(ts, ts + tc):
                _, _, ms, mc = types[ti]
                if mc <= 0 or ms < 0 or ms + mc > n:
                    continue
                for mi in range(ms, ms + mc):
                    if type_of_method[mi] != -1:
                        overlap += 1
                    else:
                        type_of_method[mi] = ti
                        method_image[mi] = im["idx"]
                cnt += mc
                first = ms if first is None else min(first, ms)
                last = ms + mc if last is None else max(last, ms + mc)
        im.update({"first": first, "last": last, "mcount": cnt, "overlap": overlap})
    covered = sum(1 for x in type_of_method if x != -1)
    print("methods covered by types:", covered, "of", n)
    prev = 0
    for im in images:
        if im["mcount"]:
            print(f"  image[{im['idx']:2}] {im['name']}: types {im['typeStart']}+{im['typeCount']} "
                  f"methods {im['first']}..{im['last']} cnt {im['mcount']} ovl {im['overlap']}")

    # ---- method names ----
    mnames = [""] * n
    tokens = [0] * n
    word0 = [0] * n
    for i in range(n):
        q = m_off + i * esz
        ni = struct.unpack_from("<i", md, q)[0]
        word0[i] = ni
        s = cstr(ni)
        mnames[i] = s if s is not None else ""
        tokens[i] = struct.unpack_from("<I", md, q + 28)[0]

    print("token offset stats (0x06xxxxxx count / small / ffff / zero):")
    for o in (12, 16, 20, 24, 28):
        tok6 = small = ffff = zero = 0
        for i in range(0, n, 7):
            v = struct.unpack_from("<I", md, m_off + i * esz + o)[0]
            if (v & 0xFF000000) == 0x06000000:
                tok6 += 1
            if (v & 0xFFFFFF) != 0 and (v & 0xFFFFFF) <= 400000:
                small += 1
            if v == 0xFFFFFFFF:
                ffff += 1
            if v == 0:
                zero += 1
        print(f"  +{o}: tok6 {tok6} small {small} ffff {ffff} zero {zero}")
    print("orphan sample (idx 342786..342800):")
    for i in list(range(342786, 342801)):
        print(f"  {i}: name {mnames[i]!r} raw {[hex(x) for x in struct.unpack_from('<8I', md, m_off + i * esz)]}")
    # find the string-table offsets of a few raw names and search for references in methods
    raw_str_bytes = md[s_off : s_off + s_size]
    for needle in (b"get_NeckBone", b"GetHeadTF", b"get_HeadTF"):
        pos = raw_str_bytes.find(needle + b"\0")
        if pos < 0:
            continue
        hits = [i for i in range(n) if word0[i] == pos]
        print(f"str {needle.decode()} @ {pos}: method word0 hits {hits[:10]}")

    # type COW.GamePlay.Player detail
    for ti, (ni, nsi, ms, mc) in enumerate(types):
        tn = cstr(ni)
        ns = cstr(nsi) if nsi >= 0 else None
        if tn == "Player" and ns and "GamePlay" in ns:
            print(f"type {ns}.{tn} idx {ti} methodStart {ms} count {mc}")
            if 0 <= ms and ms + mc <= n:
                names = mnames[ms:ms + mc]
                kw = re.compile(r"bone|tf|head|hip|root|neck|spine|hand|foot|leg|arm|hp|health|dead|alive|visible|team|fire|vehicle|position|rotation|camera|aim|weapon|name|guest|recoil|damage|render|transform|avatar", re.I)
                sel = [(j, nm) for j, nm in enumerate(names) if kw.search(nm)]
                print("  matching methods:", len(sel), "of", mc)
                for j, nm in sel[:80]:
                    print(f"    {ms + j} {nm} tok {tokens[ms + j]:#x}")
            break

    # ---- find codegen modules ----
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
                out.append({"strva": va, "mod": r, "count": cnt, "ptrs": ptrs, "po": po})
        return out

    token_offset = 20
    for im in images:
        im["mod"] = None
        cands = find_modules(im)
        if cands:
            im["mod"] = cands[0]

    def method_ptr(i):
        k = method_image[i]
        if k < 0:
            return None
        im = images[k]
        mod = im.get("mod")
        if not mod:
            return None
        tk = tokens[i] & 0xFFFFFF
        if tk == 0 or tk == 0xFFFFFF:
            return None
        j = tk - 1
        if not (0 <= j < mod["count"]):
            return None
        return struct.unpack_from("<Q", uf, mod["po"] + j * 8)[0]

    print("module summary:")
    for im in images:
        mod = im.get("mod")
        if mod or im["mcount"]:
            # token validity within this image's methods
            ok = 0
            none = 0
            badt = 0
            if im["first"] is not None:
                for i in range(im["first"], im["last"]):
                    if method_image[i] != im["idx"]:
                        continue
                    tk = tokens[i] & 0xFFFFFF
                    if tk == 0 or tk == 0xFFFFFF:
                        none += 1
                    elif mod and 1 <= tk <= mod["count"]:
                        ok += 1
                    else:
                        badt += 1
            print(f"  image[{im['idx']:2}] {im['name']}: meta_cnt {im['mcount']} module_cnt "
                  f"{mod['count'] if mod else None} tok_ok {ok} tok_none {none} tok_bad {badt}")

    print("sanity:")
    for nm in ("CurrentMatch", "GetCamera", "SetAim", "get_FootBoneRight"):
        for i, v in enumerate(mnames):
            if v == nm:
                k = method_image[i]
                im = images[k] if k >= 0 else None
                pv = method_ptr(i)
                print(f"  {nm} idx {i} img {im['name'] if im else '?'} token {tokens[i]:#x} ptr {hex(pv) if pv else pv}")
                if nm == "CurrentMatch":
                    print("    raw", [hex(x) for x in struct.unpack_from("<8I", md, m_off + i * esz)])
                break

    # ---- index names ----
    by_name = {}
    lower = {}
    for i, nm in enumerate(mnames):
        by_name.setdefault(nm, []).append(i)
        lower.setdefault(nm.lower(), []).append(i)

    def tname(ti):
        if ti is None or ti < 0 or ti >= tcnt:
            return "?"
        ni, nsi = types[ti][0], types[ti][1]
        nm = cstr(ni) or "?"
        ns = cstr(nsi) if nsi >= 0 else None
        return (ns + "." + nm) if ns else nm

    def info(i):
        k = method_image[i]
        inm = images[k]["name"] if k >= 0 else "?"
        tv = type_of_method[i]
        pv = method_ptr(i)
        return f"{i}:{inm.split('.')[0]}:{tname(tv)}:t{tokens[i]:#x}:{hex(pv) if pv else pv}"

    def candidates_for(variants, cls=None):
        seen = {}
        for v in variants:
            for i in by_name.get(v, []):
                seen[i] = True
            for i in lower.get(v.lower(), []):
                seen[i] = True
        if cls:
            out = []
            for i in seen:
                tv = type_of_method[i]
                if tv >= 0:
                    tn = tname(tv)
                    if tn == cls or tn.endswith("." + cls):
                        out.append(i)
            return out
        return list(seen)

    def class_variants(target):
        for c in UNITY_CLASSES:
            if target.startswith(c) and len(target) > len(c):
                rest = target[len(c):]
                vs = [rest, rest.lower()]
                if rest.startswith("Get") and len(rest) > 3:
                    x = rest[3:]
                    vs += ["get_" + x, "get_" + x.lower(), "get" + x, x, x.lower()]
                if rest.startswith("Set") and len(rest) > 3:
                    x = rest[3:]
                    vs += ["set_" + x, "set_" + x.lower(), "set" + x, x, x.lower()]
                if "_" in rest:
                    pre, _, x = rest.partition("_")
                    vs += [pre + "_" + x[0].lower() + x[1:]]
                if rest[0].isupper() and not rest.startswith("Get") and not rest.startswith("Set"):
                    vs += ["get_" + rest[0].lower() + rest[1:], "get" + rest]
                return c, vs
        return None, []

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
        if "_" in T:
            head, _, tail = T.partition("_")
            variants += [tail, tail.lower(), "get_" + tail, "Do" + tail]
        seen = candidates_for(variants)
        cls, cvs = class_variants(T)
        if cls:
            seen += [i for i in candidates_for(cvs, cls) if i not in seen]
        if len(seen) == 1:
            pv = method_ptr(seen[0])
            if pv:
                resolved[T] = pv
        elif len(seen) > 1:
            amb[T] = seen
        else:
            missing.append(T)

    print("resolved:", len(resolved))
    for k, v in sorted(resolved.items()):
        print(f"  R {k} = {v:#x}")
    print("ambiguous:")
    for k, v in sorted(amb.items()):
        print(f"  A {k}: " + ", ".join(info(i) for i in v[:12]))

    # raw string lookup for missing names
    raw = md[s_off : s_off + s_size]
    raw_low = raw.lower()
    nameidx_used_by_methods = set(struct.unpack_from("<i", md, m_off + i * esz)[0] for i in range(n))
    print("missing analysis:")
    for T in missing:
        tl = T.lower()
        hits = []
        if len(tl) >= 4:
            start = 0
            cnt = 0
            while cnt < 5:
                pos = raw_low.find(tl.encode(), start)
                if pos < 0:
                    break
                cnt += 1
                st = raw.rfind(b"\0", 0, pos) + 1
                en = raw.find(b"\0", pos)
                hits.append(raw[st:en].decode("utf-8", "replace"))
                start = pos + 1
        # substring hints in method names
        hints = []
        cores = {tl}
        if T.startswith("Get"):
            cores.add(T[3:].lower())
        if T.startswith("Is"):
            cores.add(T[2:].lower())
        if "_" in T:
            cores.add(T.partition("_")[2].lower())
        for i, nm in enumerate(mnames):
            nl = nm.lower()
            for c in cores:
                if len(c) >= 4 and c in nl and len(hints) < 6:
                    hints.append(info(i))
                    break
        print(f"  M {T} raw={hits[:3]} hints={hints}")

    print("OFFSETS_JSON=" + json.dumps(dict(sorted(resolved.items()))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
