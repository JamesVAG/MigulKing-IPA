// Ruta de auth compatible con Wine (Monite) para el Worker fluorite-bot.
// 1) En el handler fetch, antes de `if (path.startsWith("/api/"))`:
//      if (req.method === "POST" && path === "/monite") return await moniteAuth(req, env);
// 2) Pegar todo lo de abajo al final del worker_fluorite.js.
//
// Protocolo reconstruido del binario Wine:
//   peticion: JSON { app_version, key, region, device:{model,region,os_version,machine}, hwid }
//   respuesta: JSON con valid, detail, exp_i, nonce, sig, bypass_enabled, offsets_enabled,
//              offset_revision, offsets, features, disabled, state, plan, paused
//
// Verificacion que hace Wine (VM en 0xec98, programa id=2):
//   mensaje = "FLv2|" + key + "|" + hwid + "|" + exp_i + "|" + (bypass?"1":"0") + "|" +
//             offset_revision + "|" + offsets_compuestos + "|" + nonce
//   offsets_compuestos = claves ordenadas de `offsets` como "clave:0xVALOR" unidas con ";"
//   sig = base64( HMAC-SHA256( K, mensaje ) ), K = 32 bytes (0x127d49 XOR 0x127d69)
//
// Se responde con `offsets` en claro (sin offsets_enc), asi Wine salta el blob AES/HMAC
// y solo valida la firma HMAC. Los valores son RVAs (VA dentro de UnityFramework) de los
// metodos del juego resueltos desde global-metadata.dat (ver report/OFFSETS.txt).

const MONITE_KEY32 = hexToBytes("7c4e9a1f3b8d2065c8e4a7129f0b3d56e1a8c472903f5d6b8e2a1c4f7d90b3e5");
const MONITE_SIGKEY = hexToBytes("2b09a1972d4277700ef638dca30622d3b58558e6dfc991637b4dce0219a2776d");
const MONITE_ABC = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

// Offsets del mod (metodos de COW.GamePlay.Player, COW.GameFacade, COW.MatchGame,
// GarenaMSDK y UnityEngine.*) para la version del IPA de Free Fire del proyecto.
function MONITE_OFFSETS() {
  return {
    AimStartPosition: 0x5b8f52c,
    ArmBoneLeft: 0x5cd9394,
    ArmBoneRight: 0x5cd9500,
    AutoPickUpHelper_DoAutoPickUp: 0x68fdb04,
    BeforeCCTUpdate: 0x5b0d6a0,
    Camera_get_aspect: 0x8d425e4,
    Camera_set_aspect: 0x8d42634,
    ComponentGetTransform: 0x8d9aa20,
    CurrentInGameUIScene: 0x5db5324,
    CurrentMatch: 0x5db7f50,
    FootBoneLeft: 0x5cd966c,
    FootBoneRight: 0x5cd97d8,
    GameObjectActiveInHierarchy: 0x8d9ce64,
    GarenaResetGuest: 0x733f688,
    GetAimRotation: 0x5b09a1c,
    GetCamera: 0x8d444b8,
    GetForward: 0x8daa85c,
    GetGameObject: 0x5b40424,
    GetHp: 0x5b93e38,
    GetIsDieing: 0x5b03378,
    GetIsFiring: 0x5b05490,
    GetIsSighting: 0x5b0f4bc,
    GetIsVisible: 0x5b21214,
    GetLocalPlayer: 0x5db5b98,
    GetMaxHP: 0x5af5b4c,
    GetPosition: 0x5bd035c,
    GetWeaponOnHand1: 0x5af9898,
    GetWeaponSubType: 0x5bc07fc,
    GetWeaponType: 0x5bc0748,
    HandBoneLeft: 0x5cd9944,
    HandBoneRight: 0x5cd9ab0,
    HeadTF: 0x5bb5d34,
    HipTF: 0x5bb5ee4,
    IsLocalPlayerAlive: 0x5f0e2dc,
    LeftAnkleTF: 0x5bb632c,
    LeftForeArmTF: 0x5b1b580,
    LeftHandTF: 0x5b1b378,
    LeftToeTF: 0x5bb6544,
    LegBoneLeft: 0x5cd90bc,
    LegBoneRight: 0x5cd9228,
    LocalPlayerUserID: 0x5db826c,
    Name: 0x5b15af4,
    NeckBone: 0x5cd9c1c,
    PlayerAvatarInitialized: 0x5b1683c,
    PlayerFireColliders: 0x5b21a9c,
    PlayerGetBadgeInfoInGame: 0x5b22728,
    PlayerGetHeadCollider: 0x5b1a3a8,
    PlayerIsFiring: 0x5b05490,
    PlayerIsInVehicle: 0x5b03640,
    PlayerReallyDead: 0x5b1dd60,
    PlayerUserID: 0x5b15580,
    RenderSettings_get_fog: 0x8d5d430,
    RenderSettings_get_fogDensity: 0x8d5d7d4,
    RenderSettings_get_fogEndDist: 0x8d5d554,
    RenderSettings_set_fog: 0x8d5d470,
    RenderSettings_set_fogDensity: 0x8d5d814,
    RenderSettings_set_fogEndDist: 0x8d5d594,
    ResetGuest: 0x7334e68,
    RightAnkleTF: 0x5bb6438,
    RightForeArmTF: 0x5b1b684,
    RightHandTF: 0x5b1b47c,
    RightToeTF: 0x5bb665c,
    RootTF: 0x5b1a104,
    SetAim: 0x5b1c3e0,
    SpineTF: 0x5b13c70,
    TransformGetLocalRotation: 0x8daa400,
    TransformGetPosition: 0x8da9f3c,
    TransformGetRotation: 0x8daa22c,
    TransformSetLocalRotation: 0x8daa4d8,
    UnityFrameCount: 0x8da6f58,
    WorldToViewpoint: 0x8d43e38,
  };
}

function b64Std(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function moniteHex(n) {
  const b = crypto.getRandomValues(new Uint8Array(n));
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function genShortKey(len) {
  const n = len || 16;
  const b = crypto.getRandomValues(new Uint8Array(n));
  let s = "";
  for (let i = 0; i < n; i++) s += MONITE_ABC[b[i] % MONITE_ABC.length];
  return s;
}

async function sha256Bytes(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

async function hmacSha256(keyBytes, msg) {
  const k = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, msg));
}

async function aesCbcEncrypt(keyBytes, iv, plain) {
  const k = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-CBC" }, false, ["encrypt"]);
  return new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv }, k, plain));
}

// Acepta llaves nuevas (16 caracteres en el registro db) y las viejas FLR1.
async function verifyKeyAny(env, keyText, now = nowSec()) {
  const k = String(keyText || "").trim();
  if (k.toUpperCase().startsWith("FLR1.")) return await verifyKey(await pubKey(env), k, now);
  const db = await loadDb(env);
  const up = k.toUpperCase();
  const rec = db.find((x) => String(x.key || "").toUpperCase() === up);
  if (!rec) return { ok: false, why: "formato", data: {} };
  if (rec.revoked) return { ok: false, why: "deshabilitada", data: {} };
  const dur = Number(recordDur(rec, now)) || 0;
  const act = keyActivatedAt(rec);
  const d = { dur: dur, n: rec.name || "", id: rec.id };
  if (dur > 0) {
    if (act) {
      d.activated = act;
      d.exp = act + dur;
      if (now >= act + dur) return { ok: false, why: "vencida", data: d };
    } else {
      d.pending = true;
      d.exp = -1;
    }
  } else {
    d.exp = 0;
  }
  return { ok: true, why: "ok", data: d };
}

async function moniteAuth(req, env) {
  let body = {};
  try {
    body = await req.json();
  } catch (e) {
    body = {};
  }
  const key = String(body.key || "").trim();
  const hwid = String(body.hwid || "");
  const now = nowSec();
  let ok = false, why = "formato", dur = 0, rec = null, db = null;
  if (key.toUpperCase().startsWith("FLR1.")) {
    const v = await verifyKey(await pubKey(env), key, now);
    if (v.ok) {
      ok = true;
      dur = Number(v.data && v.data.dur) || 0;
    } else why = v.why || "invalid";
  } else {
    db = await loadDb(env);
    const up = key.toUpperCase();
    rec = db.find((x) => String(x.key || "").toUpperCase() === up);
    if (rec) {
      if (rec.revoked) why = "deshabilitada";
      else {
        ok = true;
        dur = Number(recordDur(rec, now)) || 0;
      }
    }
  }
  if (!ok) return jres({ valid: false, detail: why }, 401);
  let act = now;
  if (rec) {
    if (!Array.isArray(rec.devices)) rec.devices = [];
    let a = keyActivatedAt(rec);
    if (!a && hwid) {
      rec.devices.push({ id: hwid, name: String((body.device && body.device.model) || "iPhone"), at: now });
      rec.activated_at = now;
      a = now;
    }
    if (db) await saveDb(env, db);
    act = a || now;
  }
  const exp = dur > 0 ? act + dur : now + 315360000;
  const nonce = moniteHex(8);
  const moniteOffsets = MONITE_OFFSETS();
  const moniteOffsetsJoined = Object.keys(moniteOffsets)
    .sort()
    .map(function (k) { return k + ":0x" + BigInt(moniteOffsets[k]).toString(16).toUpperCase(); })
    .join(";");
  const bypass_enabled = false;
  const offsets_enabled = true;
  const offset_revision = 1;
  const msg = "FLv2|" + key + "|" + hwid + "|" + String(exp) + "|" + (bypass_enabled ? "1" : "0") + "|" +
    String(offset_revision) + "|" + moniteOffsetsJoined + "|" + nonce;
  const sig = await hmacSha256(MONITE_SIGKEY, enc.encode(msg));
  return jres({
    valid: true,
    detail: "ok",
    exp_i: exp,
    nonce: nonce,
    sig: b64Std(sig),
    bypass_enabled: bypass_enabled,
    offsets_enabled: offsets_enabled,
    offset_revision: offset_revision,
    offsets: moniteOffsets,
    // Lista completa de opciones que el menu del juego consulta por nombre
    // (aimbot, esp, lines, box, ..., streamproof, guest_reset, ...); se construye
    // con moniteFeatures(env) a partir de settings.mod (panel -> /api/mod).
    // Un nombre con {state:"disabled"} oculta la opcion; {state:"paused"} la bloquea.
    features: await moniteFeatures(env),
    disabled: [],
    state: "ACTIVE",
    plan: "ACTIVE",
    paused: false,
  });
}
