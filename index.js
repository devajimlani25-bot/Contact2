const DAY = 86400;

const json = (data, status = 200, headers = {}) =>
  Response.json(data, { status, headers: { "Cache-Control": "no-store", ...headers } });

const cookie = (value, age) =>
  `session=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${age}`;

const hash = async (text) =>
  [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))]
    .map((b) => b.toString(16).padStart(2, "0")).join("");

const clean = (v, max) => String(v ?? "").trim().slice(0, max);

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    const method = request.method;
    const now = Math.floor(Date.now() / 1000);
    const token = (request.headers.get("Cookie") || "").match(/(?:^|;\s*)session=([a-f0-9-]+)/)?.[1];

    try {
      if (pathname === "/api/login" && method === "POST") {
        const body = await request.json();
        const ok = env.ADMIN_PASSWORD &&
          body.username === env.ADMIN_USERNAME &&
          (await hash(String(body.password))) === (await hash(env.ADMIN_PASSWORD));
        if (!ok) return json({ error: "Wrong username or password." }, 401);

        const fresh = crypto.randomUUID();
        await env.DB.batch([
          env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now),
          env.DB.prepare("INSERT INTO sessions VALUES (?, ?)").bind(await hash(fresh), now + DAY),
        ]);
        return json({ ok: true }, 200, { "Set-Cookie": cookie(fresh, DAY) });
      }

      // Everything below requires a valid session
      const session = token && await env.DB
        .prepare("SELECT 1 FROM sessions WHERE token = ? AND expires_at > ?")
        .bind(await hash(token), now).first();
      if (!session) return json({ error: "Please log in." }, 401);

      if (pathname === "/api/logout" && method === "POST") {
        await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(await hash(token)).run();
        return json({ ok: true }, 200, { "Set-Cookie": cookie("", 0) });
      }

      if (pathname === "/api/contacts" && method === "GET") {
        const { results } = await env.DB
          .prepare("SELECT * FROM contacts ORDER BY name COLLATE NOCASE").all();
        return json(results);
      }

      if (pathname === "/api/contacts" && method === "POST") {
        const body = await request.json();
        const name = clean(body.name, 100);
        if (!name) return json({ error: "Name is required." }, 400);
        await env.DB.prepare("INSERT INTO contacts (name, phone, email) VALUES (?, ?, ?)")
          .bind(name, clean(body.phone, 40), clean(body.email, 150)).run();
        return json({ ok: true }, 201);
      }

      const id = pathname.match(/^\/api\/contacts\/(\d+)$/)?.[1];
      if (id && method === "DELETE") {
        await env.DB.prepare("DELETE FROM contacts WHERE id = ?").bind(Number(id)).run();
        return json({ ok: true });
      }

      return json({ error: "Not found." }, 404);
    } catch (err) {
      console.error(err);
      return json({ error: "Server error. Check that schema.sql has been applied." }, 500);
    }
  },
};
