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
// y solo valida la firma HMAC.

const MONITE_KEY32 = hexToBytes("7c4e9a1f3b8d2065c8e4a7129f0b3d56e1a8c472903f5d6b8e2a1c4f7d90b3e5");
const MONITE_SIGKEY = hexToBytes("2b09a1972d4277700ef638dca30622d3b58558e6dfc991637b4dce0219a2776d");
const MONITE_ABC = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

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
  const bypass_enabled = false;
  const offsets_enabled = false;
  const offset_revision = 1;
  const msg = "FLv2|" + key + "|" + hwid + "|" + String(exp) + "|" + (bypass_enabled ? "1" : "0") + "|" +
    String(offset_revision) + "|" + "|" + nonce;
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
    offsets: {},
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
