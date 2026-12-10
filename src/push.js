const TE = new TextEncoder();

export function b64UrlEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64UrlDecode(str) {
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.byteLength;
  }
  return out;
}

async function hmacSha256(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, dataBytes));
}

async function hkdfExpand1(prkBytes, infoBytes, len) {
  const out = await hmacSha256(prkBytes, concatBytes(infoBytes, new Uint8Array([0x01])));
  return out.slice(0, len);
}

export async function signVapidJwt(audienceOrigin, vapidPrivateJwk) {
  const privKey = await crypto.subtle.importKey(
    "jwk",
    vapidPrivateJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const headerB64 = b64UrlEncode(TE.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const exp = Math.floor(Date.now() / 1000) + 43200;
  const claimsB64 = b64UrlEncode(
    TE.encode(JSON.stringify({ aud: audienceOrigin, exp, sub: "mailto:admin@pathfinder-csa.workers.dev" }))
  );
  const unsigned = `${headerB64}.${claimsB64}`;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privKey, TE.encode(unsigned)));
  return `${unsigned}.${b64UrlEncode(sig)}`;
}

export async function encryptWebPushPayload(payloadObj, subP256dhB64, subAuthB64) {
  const uaPublicBytes = b64UrlDecode(subP256dhB64);
  const authSecret = b64UrlDecode(subAuthB64);
  const uaPubKey = await crypto.subtle.importKey(
    "raw",
    uaPublicBytes,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );

  const asKp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPublicBytes = new Uint8Array(await crypto.subtle.exportKey("raw", asKp.publicKey));
  const ecdhSecret = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: uaPubKey }, asKp.privateKey, 256)
  );

  const prkKey = await hmacSha256(authSecret, ecdhSecret);
  const keyInfo = concatBytes(TE.encode("WebPush: info\0"), uaPublicBytes, asPublicBytes);
  const ikm = await hkdfExpand1(prkKey, keyInfo, 32);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk = await hmacSha256(salt, ikm);
  const cek = await hkdfExpand1(prk, TE.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdfExpand1(prk, TE.encode("Content-Encoding: nonce\0"), 12);

  const plainPadded = concatBytes(TE.encode(JSON.stringify(payloadObj)), new Uint8Array([0x02]));
  const aesKey = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aesKey, plainPadded));

  const rs = new Uint8Array([0x00, 0x00, 0x10, 0x00]); // 4096
  const idlen = new Uint8Array([asPublicBytes.byteLength]); // 65
  const header = concatBytes(salt, rs, idlen, asPublicBytes);
  return concatBytes(header, cipher);
}

export async function dispatchPushBatch(env, { title, body, url = "/" }, offset = 0, limit = 15) {
  const cfgRows = await env.DB.prepare(
    "SELECT key, value FROM app_config WHERE key IN ('vapid_public_key', 'vapid_private_jwk')"
  ).all();
  const cfg = {};
  for (const r of cfgRows.results || []) cfg[r.key] = r.value;
  if (!cfg.vapid_public_key || !cfg.vapid_private_jwk) {
    return { sent: 0, failed: 0, removed: 0, total: 0, nextOffset: null };
  }
  const privJwk = JSON.parse(cfg.vapid_private_jwk);
  const pubKey = cfg.vapid_public_key;

  const countRow = await env.DB.prepare("SELECT COUNT(*) AS cnt FROM push_subscriptions").first();
  const total = Number(countRow?.cnt || 0);
  const rows = await env.DB.prepare(
    "SELECT endpoint, p256dh, auth FROM push_subscriptions ORDER BY created_at ASC LIMIT ? OFFSET ?"
  )
    .bind(limit, offset)
    .all();

  const subs = rows.results || [];
  let sent = 0;
  let failed = 0;
  const expiredEndpoints = [];

  await Promise.all(
    subs.map(async (sub) => {
      try {
        const origin = new URL(sub.endpoint).origin;
        const jwt = await signVapidJwt(origin, privJwk);
        const encrypted = await encryptWebPushPayload({ title, body, url }, sub.p256dh, sub.auth);
        const res = await fetch(sub.endpoint, {
          method: "POST",
          headers: {
            Authorization: `vapid t=${jwt}, k=${pubKey}`,
            TTL: "86400",
            "Content-Encoding": "aes128gcm",
            "Content-Type": "application/octet-stream",
            "Content-Length": String(encrypted.byteLength),
          },
          body: encrypted,
        });
        if (res.status === 201 || res.status === 200 || res.status === 202) {
          sent++;
        } else if (res.status === 404 || res.status === 410) {
          expiredEndpoints.push(sub.endpoint);
        } else {
          failed++;
        }
      } catch {
        failed++;
      }
    })
  );

  for (const ep of expiredEndpoints) {
    await env.DB.prepare("DELETE FROM push_subscriptions WHERE endpoint = ?").bind(ep).run();
  }

  const next = offset + subs.length;
  return {
    sent,
    failed,
    removed: expiredEndpoints.length,
    total,
    nextOffset: next < total ? next : null,
  };
}
