// KGB Just Me API (Cloudflare Worker + D1, gratis tier).
// Publiek: producten bekijken. Beheer alleen met sessie na login.
// Eerste keer: beheerderswachtwoord instellen met eenmalige setupcode
// (alleen de SHA-256-hash + vervaltijd staan in de meta-tabel).

const MAX_BODY = 2_800_000;
const MAX_PHOTOS = 6;
const MAX_PHOTO_CHARS = 420_000; // ~315 KB per foto na verkleining
const SESSION_MS = 30 * 24 * 3600 * 1000;
const MAX_FAILS = 10;
const LOCK_MS = 15 * 60 * 1000;

function json(body, status = 200, extra = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      ...extra,
    },
  });
}
const fail = (status = 400, error = "request_failed") => json({ ok: false, error }, status);

async function sha256Hex(text) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function ctEqual(a, b) {
  a = String(a ?? ""); b = String(b ?? "");
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++)
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return diff === 0;
}
function randomHex(bytes) {
  return [...crypto.getRandomValues(new Uint8Array(bytes))]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function hashPassword(password, saltHex) {
  const salt = Uint8Array.from(saltHex.match(/../g).map((h) => parseInt(h, 16)));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: 100_000 }, key, 256);
  return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function readBody(request) {
  if (Number(request.headers.get("content-length") || 0) > MAX_BODY) return null;
  const text = await request.text();
  if (new TextEncoder().encode(text).length > MAX_BODY) return null;
  try {
    const d = JSON.parse(text);
    return d && typeof d === "object" && !Array.isArray(d) ? d : null;
  } catch { return null; }
}
async function getMeta(db, key) {
  const row = await db.prepare("SELECT value FROM meta WHERE key=?").bind(key).first();
  return row ? row.value : null;
}
async function setMeta(db, key, value) {
  await db.prepare("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
    .bind(key, value).run();
}
async function checkLock(db) {
  const until = Number(await getMeta(db, "lock_until") || 0);
  return until > Date.now();
}
async function registerFail(db) {
  const fails = Number(await getMeta(db, "fail_count") || 0) + 1;
  if (fails >= MAX_FAILS) {
    await setMeta(db, "lock_until", String(Date.now() + LOCK_MS));
    await setMeta(db, "fail_count", "0");
  } else await setMeta(db, "fail_count", String(fails));
}
async function clearFails(db) {
  await setMeta(db, "fail_count", "0");
  await setMeta(db, "lock_until", "0");
}
async function createSession(db) {
  const token = randomHex(32);
  await db.prepare("INSERT INTO sessions(token_hash,expires_at) VALUES(?,?)")
    .bind(await sha256Hex(token), Date.now() + SESSION_MS).run();
  return `jm_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_MS / 1000}`;
}
async function isAdmin(request, db) {
  const m = /(?:^|;\s*)jm_session=([0-9a-f]{64})/.exec(request.headers.get("cookie") || "");
  if (!m) return false;
  const row = await db.prepare("SELECT expires_at FROM sessions WHERE token_hash=?")
    .bind(await sha256Hex(m[1])).first();
  return !!row && row.expires_at > Date.now();
}
function validateProduct(d) {
  const title = typeof d.title === "string" ? d.title.trim() : "";
  const description = typeof d.description === "string" ? d.description.trim() : "";
  const price = Number(d.price);
  if (!title || title.length > 120) return null;
  if (description.length > 3000) return null;
  if (!Number.isFinite(price) || price < 0 || price > 1_000_000) return null;
  const photos = Array.isArray(d.photos) ? d.photos : [];
  if (photos.length > MAX_PHOTOS) return null;
  for (const p of photos) {
    if (typeof p !== "string" || p.length > MAX_PHOTO_CHARS ||
        !/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(p)) return null;
  }
  return {
    title, description,
    price_cents: Math.round(price * 100),
    negotiable: d.negotiable ? 1 : 0,
    sold: d.sold ? 1 : 0,
    photos: JSON.stringify(photos),
  };
}
const rowToProduct = (r) => ({
  id: r.id, title: r.title, description: r.description,
  price: r.price_cents / 100, negotiable: !!r.negotiable, sold: !!r.sold,
  photos: JSON.parse(r.photos || "[]"), created_at: r.created_at, updated_at: r.updated_at,
});

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (!path.startsWith("/api/")) {
      return env.ASSETS ? env.ASSETS.fetch(request) : new Response("Not found", { status: 404 });
    }
    const db = env.DB;
    try {
      if (path === "/api/health" && request.method === "GET") {
        await db.prepare("SELECT 1").first();
        return json({ ok: true });
      }
      if (path === "/api/status" && request.method === "GET") {
        const admin = await getMeta(db, "admin_hash");
        return json({ ok: true, setupNeeded: !admin, loggedIn: await isAdmin(request, db) });
      }
      if (path === "/api/products" && request.method === "GET") {
        const { results } = await db.prepare(
          "SELECT * FROM products ORDER BY sold ASC, created_at DESC LIMIT 200").all();
        return json({ ok: true, products: results.map(rowToProduct) });
      }
      if (path === "/api/setup" && request.method === "POST") {
        if (await getMeta(db, "admin_hash")) return fail(409, "already_setup");
        if (await checkLock(db)) return fail(429, "locked");
        const d = await readBody(request);
        if (!d || typeof d.code !== "string" || typeof d.password !== "string" || d.password.length < 8)
          return fail(400, "invalid_input");
        const hash = await getMeta(db, "setup_hash");
        const expires = Number(await getMeta(db, "setup_expires_at") || 0);
        const given = await sha256Hex(d.code.trim().toUpperCase());
        if (!hash || expires < Date.now() || !ctEqual(given, hash)) {
          await registerFail(db);
          return fail(401, "invalid_code");
        }
        const salt = randomHex(16);
        await setMeta(db, "admin_salt", salt);
        await setMeta(db, "admin_hash", await hashPassword(d.password, salt));
        await db.prepare("DELETE FROM meta WHERE key IN ('setup_hash','setup_expires_at')").run();
        await clearFails(db);
        return json({ ok: true }, 200, { "set-cookie": await createSession(db) });
      }
      if (path === "/api/login" && request.method === "POST") {
        if (await checkLock(db)) return fail(429, "locked");
        const d = await readBody(request);
        const salt = await getMeta(db, "admin_salt");
        const hash = await getMeta(db, "admin_hash");
        if (!d || typeof d.password !== "string" || !salt || !hash) return fail(401, "invalid_login");
        if (!ctEqual(await hashPassword(d.password, salt), hash)) {
          await registerFail(db);
          return fail(401, "invalid_login");
        }
        await clearFails(db);
        return json({ ok: true }, 200, { "set-cookie": await createSession(db) });
      }
      if (path === "/api/logout" && request.method === "POST") {
        const m = /(?:^|;\s*)jm_session=([0-9a-f]{64})/.exec(request.headers.get("cookie") || "");
        if (m) await db.prepare("DELETE FROM sessions WHERE token_hash=?")
          .bind(await sha256Hex(m[1])).run();
        return json({ ok: true }, 200, {
          "set-cookie": "jm_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
        });
      }
      // Beheer hieronder: alleen met geldige sessie.
      const productMatch = /^\/api\/products\/([A-Za-z0-9-]{1,64})$/.exec(path);
      if ((path === "/api/products" && request.method === "POST") ||
          (productMatch && (request.method === "PUT" || request.method === "DELETE"))) {
        if (!(await isAdmin(request, db))) return fail(401, "not_logged_in");
        if (request.method === "DELETE") {
          await db.prepare("DELETE FROM products WHERE id=?").bind(productMatch[1]).run();
          return json({ ok: true });
        }
        const d = await readBody(request);
        const v = d && validateProduct(d);
        if (!v) return fail(400, "invalid_input");
        const now = Date.now();
        if (request.method === "POST") {
          const id = crypto.randomUUID();
          await db.prepare(
            "INSERT INTO products(id,title,description,price_cents,negotiable,sold,photos,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)")
            .bind(id, v.title, v.description, v.price_cents, v.negotiable, v.sold, v.photos, now, now).run();
          return json({ ok: true, id });
        }
        const r = await db.prepare(
          "UPDATE products SET title=?,description=?,price_cents=?,negotiable=?,sold=?,photos=?,updated_at=? WHERE id=?")
          .bind(v.title, v.description, v.price_cents, v.negotiable, v.sold, v.photos, now, productMatch[1]).run();
        if (!r.meta || r.meta.changes === 0) return fail(404, "not_found");
        return json({ ok: true });
      }
      return fail(404, "not_found");
    } catch (e) {
      return fail(500, "server_error");
    }
  },
};
