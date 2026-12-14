// Scampagnando - API commenti (Cloudflare Worker + D1 + R2)
// Pubblico:  POST /api/commenti   GET /api/commenti?meta_id=...   GET /foto/<key>
// Admin:     GET /api/admin/commenti?stato=in_attesa
//            POST /api/admin/commenti/<id>  {"azione":"approva|rifiuta|elimina"}
//            GET /api/admin/foto/<key>
// Segreti: ADMIN_TOKEN, TURNSTILE_SECRET. Variabile: ALLOWED_ORIGINS (separati da virgola).

const MAX_FOTO = 5 * 1024 * 1024;
const TIPI = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp" };
const MAX_COMMENTI_ORA = 3;

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const cors = corsHeaders(req, env);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });

    let res;
    try {
      const p = url.pathname;
      if (p === "/api/commenti" && req.method === "POST") res = await invia(req, env);
      else if (p === "/api/commenti" && req.method === "GET") res = await elenco(url, env);
      else if (p.startsWith("/foto/") && req.method === "GET") res = await foto(p.slice(6), env, false);
      else if (p.startsWith("/api/admin/")) res = await admin(req, url, env);
      else res = json({ errore: "Non trovato" }, 404);
    } catch (e) {
      console.error(e);
      res = json({ errore: "Errore del server" }, 500);
    }
    const out = new Response(res.body, res);
    for (const [k, v] of Object.entries(cors)) out.headers.set(k, v);
    return out;
  },
};

// ---------- pubblico ----------

async function invia(req, env) {
  const f = await req.formData();
  if (f.get("sito")) return json({ ok: true }); // honeypot: i bot compilano questo campo

  const meta_id = pulisci(f.get("meta_id"), 80);
  const nome = pulisci(f.get("nome"), 60);
  const email = pulisci(f.get("email"), 120);
  const testo = pulisci(f.get("testo"), 1500);

  if (!/^[a-z0-9_-]+$/i.test(meta_id)) return json({ errore: "Meta non valida" }, 400);
  if (!nome) return json({ errore: "Inserisci il tuo nome" }, 400);
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json({ errore: "Email non valida" }, 400);
  if (testo.length < 10) return json({ errore: "Scrivi almeno 10 caratteri" }, 400);
  if (f.get("consenso") !== "on") return json({ errore: "Devi accettare l'informativa privacy" }, 400);

  const ip = req.headers.get("CF-Connecting-IP") || "";
  if (!(await verificaTurnstile(f.get("cf-turnstile-response"), ip, env)))
    return json({ errore: "Verifica anti-spam non riuscita, riprova" }, 400);

  const ip_hash = await sha256(ip + env.ADMIN_TOKEN);
  const { n } = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM commenti WHERE ip_hash = ? AND creato_il > datetime('now','-1 hour')"
  ).bind(ip_hash).first();
  if (n >= MAX_COMMENTI_ORA) return json({ errore: "Troppi invii, riprova tra un'ora" }, 429);

  let foto_key = null;
  const file = f.get("foto");
  if (file && typeof file !== "string" && file.size > 0) {
    const ext = TIPI[file.type];
    if (!ext) return json({ errore: "La foto deve essere JPG, PNG o WebP" }, 400);
    if (file.size > MAX_FOTO) return json({ errore: "Foto troppo pesante (max 5 MB)" }, 400);
    const buf = await file.arrayBuffer();
    if (!firmaValida(new Uint8Array(buf), file.type)) return json({ errore: "File immagine non valido" }, 400);
    foto_key = `${crypto.randomUUID()}.${ext}`;
    await env.FOTO.put(foto_key, buf, { httpMetadata: { contentType: file.type } });
  }

  await env.DB.prepare(
    "INSERT INTO commenti (meta_id, nome, email, testo, foto_key, ip_hash) VALUES (?,?,?,?,?,?)"
  ).bind(meta_id, nome, email, testo, foto_key, ip_hash).run();

  return json({ ok: true });
}

async function elenco(url, env) {
  const meta_id = url.searchParams.get("meta_id") || "";
  if (!/^[a-z0-9_-]+$/i.test(meta_id)) return json({ commenti: [] });
  const { results } = await env.DB.prepare(
    "SELECT nome, testo, foto_key, creato_il FROM commenti WHERE meta_id = ? AND stato = 'approvato' ORDER BY id DESC LIMIT 50"
  ).bind(meta_id).all();
  return json({
    commenti: results.map((r) => ({
      nome: r.nome,
      testo: r.testo,
      data: r.creato_il,
      foto: r.foto_key ? `${url.origin}/foto/${r.foto_key}` : null,
    })),
  });
}

async function foto(key, env, admin) {
  if (!/^[a-f0-9-]+\.(jpg|png|webp)$/.test(key)) return json({ errore: "Non trovato" }, 404);
  if (!admin) {
    const ok = await env.DB.prepare("SELECT 1 FROM commenti WHERE foto_key = ? AND stato = 'approvato'").bind(key).first();
    if (!ok) return json({ errore: "Non trovato" }, 404);
  }
  const obj = await env.FOTO.get(key);
  if (!obj) return json({ errore: "Non trovato" }, 404);
  return new Response(obj.body, {
    headers: {
      "Content-Type": obj.httpMetadata?.contentType || "image/jpeg",
      "Cache-Control": admin ? "private, no-store" : "public, max-age=86400",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

// ---------- admin ----------

async function admin(req, url, env) {
  if (!(await autorizzato(req, env))) return json({ errore: "Non autorizzato" }, 401);
  const p = url.pathname;

  if (p === "/api/admin/commenti" && req.method === "GET") {
    const stato = url.searchParams.get("stato") || "in_attesa";
    const { results } = await env.DB.prepare(
      "SELECT id, meta_id, nome, email, testo, foto_key, stato, creato_il FROM commenti WHERE stato = ? ORDER BY id ASC LIMIT 100"
    ).bind(stato).all();
    return json({ commenti: results });
  }

  if (p.startsWith("/api/admin/foto/") && req.method === "GET") return foto(p.slice(16), env, true);

  const m = p.match(/^\/api\/admin\/commenti\/(\d+)$/);
  if (m && req.method === "POST") {
    const id = Number(m[1]);
    const { azione } = await req.json();
    if (azione === "approva" || azione === "rifiuta") {
      await env.DB.prepare("UPDATE commenti SET stato = ? WHERE id = ?")
        .bind(azione === "approva" ? "approvato" : "rifiutato", id).run();
      return json({ ok: true });
    }
    if (azione === "elimina") {
      const r = await env.DB.prepare("SELECT foto_key FROM commenti WHERE id = ?").bind(id).first();
      if (r?.foto_key) await env.FOTO.delete(r.foto_key);
      await env.DB.prepare("DELETE FROM commenti WHERE id = ?").bind(id).run();
      return json({ ok: true });
    }
    return json({ errore: "Azione non valida" }, 400);
  }
  return json({ errore: "Non trovato" }, 404);
}

async function autorizzato(req, env) {
  const token = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (!token || !env.ADMIN_TOKEN) return false;
  const enc = new TextEncoder();
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(token)),
    crypto.subtle.digest("SHA-256", enc.encode(env.ADMIN_TOKEN)),
  ]);
  return crypto.subtle.timingSafeEqual(a, b);
}

// ---------- utilità ----------

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json; charset=utf-8" } });
}

function pulisci(v, max) {
  return String(v || "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "").trim().slice(0, max);
}

function corsHeaders(req, env) {
  const origin = req.headers.get("Origin");
  const ammessi = (env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
  const h = { Vary: "Origin" };
  if (origin && ammessi.includes(origin)) {
    h["Access-Control-Allow-Origin"] = origin;
    h["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
    h["Access-Control-Allow-Headers"] = "Content-Type, Authorization";
  }
  return h;
}

async function verificaTurnstile(token, ip, env) {
  if (!token) return false;
  const body = new FormData();
  body.append("secret", env.TURNSTILE_SECRET);
  body.append("response", token);
  if (ip) body.append("remoteip", ip);
  const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body });
  return (await r.json()).success === true;
}

async function sha256(s) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function firmaValida(b, tipo) {
  if (tipo === "image/jpeg") return b[0] === 0xff && b[1] === 0xd8;
  if (tipo === "image/png") return b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47;
  if (tipo === "image/webp") return b[0] === 0x52 && b[1] === 0x49 && b[8] === 0x57 && b[9] === 0x45;
  return false;
}
