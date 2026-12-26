// Ruta de auth compatible con Wine (Monite) para el Worker fluorite-bot.
// 1) En el handler fetch, antes de `if (path.startsWith("/api/"))`:
//      if (req.method === "POST" && path === "/monite") return await moniteAuth(req, env);
// 2) Pegar todo lo de abajo al final del worker_fluorite.js.
//
// Protocolo reconstruido del binario Wine:
//   peticion: JSON { key, hwid, nonce, app_version, os_version, region, device, machine, model, ... }
//   respuesta: JSON con valid, detail, exp_i, nonce, sig, offsets_enc, bypass_enabled,
//              offsets_enabled, offset_revision, state, plan, features, disabled
//   sig/offsets_enc = base64( iv16 || HMAC-SHA256(keyMat, iv||ct) || AES-256-CBC(keyMat, iv, payloadJSON) )
//   keyMat = SHA256(key32 || "|enc|" + nonce + "|" + key)

const MONITE_KEY32 = hexToBytes("7c4e9a1f3b8d2065c8e4a7129f0b3d56e1a8c472903f5d6b8e2a1c4f7d90b3e5");

function b64Std(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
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

async function moniteAuth(req, env) {
  let body = {};
  try { body = await req.json(); } catch (e) { body = {}; }
  const key = String(body.key || "").trim();
  const nonce = String(body.nonce || "");
  const v = await verifyKey(await pubKey(env), key);
  if (!v.ok) {
    return jres({ valid: false, detail: v.why || "invalid" });
  }
  const dur = Number(v.data && v.data.dur) || 0;
  const exp = dur > 0 ? nowSec() + dur : 0;
  const inner = JSON.stringify({ exp_i: exp, plan: dur > 0 ? "ACTIVE" : "NONE", state: "ACTIVE", paused: false });
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const keyMat = await sha256Bytes(concat(MONITE_KEY32, enc.encode("|enc|" + nonce + "|" + key)));
  const ct = await aesCbcEncrypt(keyMat, iv, enc.encode(inner));
  const mac = await hmacSha256(keyMat, concat(iv, ct));
  const blob = b64Std(concat(iv, mac, ct));
  return jres({
    valid: true,
    detail: "ok",
    exp_i: exp,
    nonce: nonce,
    sig: blob,
    offsets_enc: blob,
    bypass_enabled: false,
    offsets_enabled: false,
    offset_revision: 0,
    state: "ACTIVE",
    plan: dur > 0 ? "ACTIVE" : "NONE",
    features: {},
    disabled: [],
  });
}
