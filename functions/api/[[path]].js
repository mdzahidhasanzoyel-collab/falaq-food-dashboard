const encoder = new TextEncoder();
const SESSION_DAYS = 7;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...headers
    }
  });
}

function randomBytes(length = 32) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function toHex(bytes) {
  return [...new Uint8Array(bytes)]
    .map(b => b.toString(16).padStart(2, "0")).join("");
}

function toBase64Url(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function sha256(value) {
  return toHex(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}

async function hashPassword(password, saltHex) {
  const salt = Uint8Array.from(
    saltHex.match(/.{2}/g).map(x => parseInt(x, 16))
  );

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations: 210000,
    hash: "SHA-256"
  }, key, 256);

  return toHex(bits);
}

function cookieOptions(maxAge) {
  return `Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

async function getUser(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)ff_session=([^;]+)/);
  if (!match) return null;

  const token = match[1];
  const tokenHash = await sha256(token);

  const session = await env.DB.prepare(`
    SELECT u.id, u.username, u.display_name, u.role, u.is_active,
           s.id AS session_id, s.expires_at
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `).bind(tokenHash).first();

  if (!session || !session.is_active ||
      session.expires_at < Math.floor(Date.now() / 1000)) {
    return null;
  }

  return session;
}

async function requireAdmin(request, env) {
  const user = await getUser(request, env);
  if (!user) return { error: json({ error: "Login required" }, 401) };
  if (user.role !== "admin") {
    return { error: json({ error: "Admin permission required" }, 403) };
  }
  return { user };
}

async function readBody(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

async function handle(request, env) {
  if (!env.DB) return json({ error: "Database binding DB missing" }, 500);

  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "");
  const method = request.method;

  if (method === "OPTIONS") {
    return new Response(null, { status: 204 });
  }

  // Initial admin setup: works only when users table is empty.
  if (path === "/api/auth/setup" && method === "POST") {
    if (!env.SETUP_SECRET) {
      return json({ error: "SETUP_SECRET is not configured" }, 503);
    }

    const body = await readBody(request);
    if (!body || body.setupSecret !== env.SETUP_SECRET) {
      return json({ error: "Invalid setup secret" }, 403);
    }

    const count = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM users"
    ).first();

    if (count.total > 0) {
      return json({ error: "Admin setup already completed" }, 409);
    }

    const username = String(body.username || "").trim().toLowerCase();
    const displayName = String(body.displayName || "").trim();
    const password = String(body.password || "");

    if (!/^[a-z0-9._-]{3,40}$/.test(username) ||
        displayName.length < 2 ||
        password.length < 12) {
      return json({
        error: "Username, display name or password is invalid. Password must be at least 12 characters."
      }, 400);
    }

    const id = crypto.randomUUID();
    const salt = toHex(randomBytes(16));
    const passwordHash = await hashPassword(password, salt);
    const now = Math.floor(Date.now() / 1000);

    await env.DB.prepare(`
      INSERT INTO users
      (id, username, display_name, password_salt, password_hash, role, is_active, created_at)
      VALUES (?, ?, ?, ?, ?, 'admin', 1, ?)
    `).bind(id, username, displayName, salt, passwordHash, now).run();

    return json({ ok: true, message: "Main Admin created. Remove SETUP_SECRET now." }, 201);
  }

  // Login
  if (path === "/api/auth/login" && method === "POST") {
    const body = await readBody(request);
    if (!body) return json({ error: "Invalid request" }, 400);

    const username = String(body.username || "").trim().toLowerCase();
    const password = String(body.password || "");

    const user = await env.DB.prepare(
      "SELECT * FROM users WHERE username = ?"
    ).bind(username).first();

    if (!user || !user.is_active) {
      return json({ error: "Invalid username or password" }, 401);
    }

    const passwordHash = await hashPassword(password, user.password_salt);

    if (passwordHash !== user.password_hash) {
      return json({ error: "Invalid username or password" }, 401);
    }

    const token = toBase64Url(randomBytes(32));
    const tokenHash = await sha256(token);
    const now = Math.floor(Date.now() / 1000);
    const expires = now + SESSION_DAYS * 86400;

    await env.DB.prepare(`
      INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).bind(crypto.randomUUID(), user.id, tokenHash, expires, now).run();

    return json({
      ok: true,
      user: {
        id: user.id,
        username: user.username,
        displayName: user.display_name,
        role: user.role
      }
    }, 200, {
      "Set-Cookie": `ff_session=${token}; ${cookieOptions(SESSION_DAYS * 86400)}`
    });
  }

  // Current user
  if (path === "/api/auth/me" && method === "GET") {
    const user = await getUser(request, env);
    if (!user) return json({ user: null }, 401);

    return json({
      user: {
        id: user.id,
        username: user.username,
        displayName: user.display_name,
        role: user.role
      }
    });
  }

  // Logout
  if (path === "/api/auth/logout" && method === "POST") {
    const user = await getUser(request, env);
    if (user) {
      await env.DB.prepare(
        "DELETE FROM sessions WHERE id = ?"
      ).bind(user.session_id).run();
    }

    return json({ ok: true }, 200, {
      "Set-Cookie": `ff_session=; ${cookieOptions(0)}`
    });
  }

  // Admin: list users
  if (path === "/api/users" && method === "GET") {
    const auth = await requireAdmin(request, env);
    if (auth.error) return auth.error;

    const result = await env.DB.prepare(`
      SELECT id, username, display_name, role, is_active, created_at
      FROM users ORDER BY created_at DESC
    `).all();

    return json({ users: result.results || [] });
  }

  // Admin: create normal viewer
  if (path === "/api/users" && method === "POST") {
    const auth = await requireAdmin(request, env);
    if (auth.error) return auth.error;

    const body = await readBody(request);
    if (!body) return json({ error: "Invalid request" }, 400);

    const username = String(body.username || "").trim().toLowerCase();
    const displayName = String(body.displayName || "").trim();
    const password = String(body.password || "");

    if (!/^[a-z0-9._-]{3,40}$/.test(username) ||
        displayName.length < 2 ||
        password.length < 12) {
      return json({
        error: "Enter a valid username, display name and password of at least 12 characters."
      }, 400);
    }

    const id = crypto.randomUUID();
    const salt = toHex(randomBytes(16));
    const passwordHash = await hashPassword(password, salt);
    const now = Math.floor(Date.now() / 1000);

    try {
      await env.DB.prepare(`
        INSERT INTO users
        (id, username, display_name, password_salt, password_hash, role, is_active, created_at)
        VALUES (?, ?, ?, ?, ?, 'viewer', 1, ?)
      `).bind(id, username, displayName, salt, passwordHash, now).run();
    } catch {
      return json({ error: "Username already exists or user could not be created" }, 409);
    }

    return json({ ok: true, id, message: "Viewer created" }, 201);
  }

  // Admin: activate/deactivate or reset password
  const userMatch = path.match(/^\/api\/users\/([a-f0-9-]+)$/i);

  if (userMatch && method === "PATCH") {
    const auth = await requireAdmin(request, env);
    if (auth.error) return auth.error;

    const targetId = userMatch[1];
    const body = await readBody(request);
    if (!body) return json({ error: "Invalid request" }, 400);

    const target = await env.DB.prepare(
      "SELECT id, role FROM users WHERE id = ?"
    ).bind(targetId).first();

    if (!target) return json({ error: "User not found" }, 404);
    if (target.role === "admin") {
      return json({ error: "Main Admin cannot be changed here" }, 403);
    }

    if (typeof body.isActive === "boolean") {
      await env.DB.prepare(
        "UPDATE users SET is_active = ? WHERE id = ?"
      ).bind(body.isActive ? 1 : 0, targetId).run();

      if (!body.isActive) {
        await env.DB.prepare(
          "DELETE FROM sessions WHERE user_id = ?"
        ).bind(targetId).run();
      }
    }

    if (body.password) {
      const password = String(body.password);
      if (password.length < 12) {
        return json({ error: "Password must be at least 12 characters" }, 400);
      }

      const salt = toHex(randomBytes(16));
      const passwordHash = await hashPassword(password, salt);

      await env.DB.prepare(`
        UPDATE users SET password_salt = ?, password_hash = ?
        WHERE id = ?
      `).bind(salt, passwordHash, targetId).run();

      await env.DB.prepare(
        "DELETE FROM sessions WHERE user_id = ?"
      ).bind(targetId).run();
    }

    return json({ ok: true, message: "User updated" });
  }

  // All authenticated users can read dashboard data
  if (path === "/api/data" && method === "GET") {
    const user = await getUser(request, env);
    if (!user) return json({ error: "Login required" }, 401);

    const row = await env.DB.prepare(
      "SELECT data_json, updated_at FROM app_data WHERE id = 'main'"
    ).first();

    return json({
      data: row ? JSON.parse(row.data_json) : [],
      updatedAt: row?.updated_at || null
    });
  }

  // Only Admin can save/import dashboard data
  if (path === "/api/data" && method === "PUT") {
    const auth = await requireAdmin(request, env);
    if (auth.error) return auth.error;

    const body = await readBody(request);
    if (!body || !Array.isArray(body.data)) {
      return json({ error: "Expected data array" }, 400);
    }

    const now = Math.floor(Date.now() / 1000);

    await env.DB.prepare(`
      INSERT INTO app_data (id, data_json, updated_at, updated_by)
      VALUES ('main', ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        data_json = excluded.data_json,
        updated_at = excluded.updated_at,
        updated_by = excluded.updated_by
    `).bind(JSON.stringify(body.data), now, auth.user.id).run();

    return json({ ok: true, message: "Data saved" });
  }

  // Custom lists: read for all logged-in users
  if (path === "/api/custom-lists" && method === "GET") {
    const user = await getUser(request, env);
    if (!user) return json({ error: "Login required" }, 401);

    const row = await env.DB.prepare(
      "SELECT lists_json FROM custom_lists WHERE id = 'main'"
    ).first();

    return json({ lists: row ? JSON.parse(row.lists_json) : {} });
  }

  // Custom lists: admin only
  if (path === "/api/custom-lists" && method === "PUT") {
    const auth = await requireAdmin(request, env);
    if (auth.error) return auth.error;

    const body = await readBody(request);
    if (!body || typeof body.lists !== "object" || body.lists === null) {
      return json({ error: "Expected lists object" }, 400);
    }

    await env.DB.prepare(`
      INSERT INTO custom_lists (id, lists_json, updated_at)
      VALUES ('main', ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        lists_json = excluded.lists_json,
        updated_at = excluded.updated_at
    `).bind(JSON.stringify(body.lists), Math.floor(Date.now() / 1000)).run();

    return json({ ok: true, message: "Custom lists saved" });
  }

  return json({ error: "API route not found" }, 404);
}

export async function onRequest(context) {
  try {
    return await handle(context.request, context.env);
  } catch (error) {
    console.error("Falaq Food API error:", error);
    return json({ error: "Internal server error" }, 500);
  }
}
