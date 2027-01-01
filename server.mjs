/**
 * 星之地平线 · 账号与云存档后端（入口）
 *
 * 登录方式：
 *   1. 邮箱验证码：POST /api/auth/email/start 发码 → POST /api/auth/email/verify 换 token
 *   2. 邮箱 + 密码：POST /api/auth/password/login
 *   3. Google / Facebook：/auth/{provider}/start → 回调签发一次性码 → /api/auth/exchange
 *   4. 访客：POST /api/auth/guest
 *
 * 登录后拿 Bearer token，可调 /api/me、/api/account/profile（改昵称）、
 * /api/account/password（设/改密码）、/api/save（云存档）。
 *
 * 公共层（配置/存储/鉴权/HTTP 工具）在 lib/core.mjs，邮件与密码在 lib/email-auth.mjs。
 */
import http from "node:http";
import crypto from "node:crypto";
import {
  CFG, VERSION, S, now, rid, sign, verify, safeEqual,
  assertConfig, loadDb, persist,
  cors, json, html, readBody, parseCookies, setCookie, rateLimit, clientIp,
  upsertUser, publicUser, authUser,
} from "./lib/core.mjs";
import { createEmailAuth } from "./lib/email-auth.mjs";

const E = createEmailAuth({ sessionSecret: CFG.sessionSecret, mail: CFG.mail, now });

/* 一次性登录交换码（内存，60 秒） */
const loginCodes = new Map();
function issueLoginCode(userId, provider) {
  const code = rid(24);
  loginCodes.set(code, { userId, provider, exp: now() + 60_000 });
  return code;
}
function consumeLoginCode(code) {
  const rec = loginCodes.get(code);
  loginCodes.delete(code);
  if (!rec || rec.exp < now()) return null;
  return rec;
}
setInterval(() => {
  const t = now();
  for (const [k, v] of loginCodes) if (v.exp < t) loginCodes.delete(k);
}, 30_000).unref();

function issueToken(user, provider) {
  const iat = Math.floor(now() / 1000);
  return sign({ uid: user.id, p: provider || user.provider, iat, exp: iat + CFG.tokenTtlSec });
}

/* ---------------- OAuth ---------------- */
const redirectUri = (provider) => `${CFG.publicBaseUrl}/auth/${provider}/callback`;

async function fetchJson(url, init) {
  const r = await fetch(url, init);
  const text = await r.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }
  if (!r.ok) {
    const e = new Error(`upstream_${r.status}`);
    e.data = data;
    throw e;
  }
  return data;
}

async function googleProfile(code) {
  const body = new URLSearchParams({
    code,
    client_id: CFG.google.clientId,
    client_secret: CFG.google.clientSecret,
    redirect_uri: redirectUri("google"),
    grant_type: "authorization_code",
  });
  const tok = await fetchJson("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  if (!tok.access_token) throw new Error("no_access_token");
  const info = await fetchJson("https://openidconnect.googleapis.com/v1/userinfo", {
    headers: { Authorization: `Bearer ${tok.access_token}` },
  });
  return { id: info.sub, name: info.name || info.email, email: info.email || "", picture: info.picture || "" };
}

async function facebookProfile(code) {
  const q = new URLSearchParams({
    client_id: CFG.facebook.appId,
    client_secret: CFG.facebook.appSecret,
    redirect_uri: redirectUri("facebook"),
    code,
  });
  const tok = await fetchJson(`https://graph.facebook.com/v19.0/oauth/access_token?${q}`);
  if (!tok.access_token) throw new Error("no_access_token");
  const proof = crypto.createHmac("sha256", CFG.facebook.appSecret).update(tok.access_token).digest("hex");
  const q2 = new URLSearchParams({
    fields: "id,name,email,picture.type(large)",
    access_token: tok.access_token,
    appsecret_proof: proof,
  });
  const me = await fetchJson(`https://graph.facebook.com/v19.0/me?${q2}`);
  return { id: me.id, name: me.name || "Facebook 用户", email: me.email || "", picture: me.picture?.data?.url || "" };
}

const AUTH = {
  google: {
    configured: () => !!(CFG.google.clientId && CFG.google.clientSecret),
    url: (state) => `https://accounts.google.com/o/oauth2/v2/auth?${new URLSearchParams({
      client_id: CFG.google.clientId,
      redirect_uri: redirectUri("google"),
      response_type: "code",
      scope: "openid email profile",
      state,
      access_type: "online",
      prompt: "select_account",
    })}`,
    profile: googleProfile,
  },
  facebook: {
    configured: () => !!(CFG.facebook.appId && CFG.facebook.appSecret),
    url: (state) => `https://www.facebook.com/v19.0/dialog/oauth?${new URLSearchParams({
      client_id: CFG.facebook.appId,
      redirect_uri: redirectUri("facebook"),
      response_type: "code",
      scope: "public_profile,email",
      state,
    })}`,
    profile: facebookProfile,
  },
};

/* ---------------- 路由 ---------------- */
async function handle(req, res, url) {
  const { pathname } = url;
  const db = S.db;

  if (pathname === "/api/health") {
    return json(res, 200, {
      ok: true,
      version: VERSION,
      ts: now(),
      providers: { google: AUTH.google.configured(), facebook: AUTH.facebook.configured() },
      devLogin: CFG.devLogin,
      mailDriver: CFG.mail.driver,
    });
  }

  /* OAuth 起点 */
  let m = pathname.match(/^\/auth\/(google|facebook)\/start$/);
  if (m) {
    const provider = m[1];
    if (!AUTH[provider].configured()) {
      const back = CFG.siteUrl ? `${CFG.siteUrl}?loginError=provider_not_configured` : "/";
      res.writeHead(302, { Location: back });
      return res.end();
    }
    if (!rateLimit(`start:${clientIp(req)}`, 20, 60_000)) return json(res, 429, { error: "rate_limited" });
    const state = rid(24);
    const ret = url.searchParams.get("return") || CFG.siteUrl;
    const safeRet = /^https?:\/\//.test(ret) ? ret : CFG.siteUrl;
    const stateToken = sign({ s: state, ret: safeRet, p: provider, exp: Math.floor(now() / 1000) + 600 });
    setCookie(res, "sh_oauth_state", stateToken, { maxAge: 600, sameSite: "Lax" });
    res.writeHead(302, { Location: AUTH[provider].url(state) });
    return res.end();
  }

  /* OAuth 回调 */
  m = pathname.match(/^\/auth\/(google|facebook)\/callback$/);
  if (m) {
    const provider = m[1];
    const code = url.searchParams.get("code");
    const err = url.searchParams.get("error");
    const stateTok = parseCookies(req).sh_oauth_state;
    setCookie(res, "sh_oauth_state", "", { maxAge: 0 });

    if (err) return html(res, 400, `授权被取消或被拒绝：${err}。<a href="${CFG.siteUrl}" style="color:#e8c37a">返回站点</a>`);
    const st = verify(stateTok);
    if (!st || st.p !== provider) return html(res, 400, `登录状态校验失败（state 不匹配或已过期）。<a href="${CFG.siteUrl}" style="color:#e8c37a">重试</a>`);
    if (!safeEqual(url.searchParams.get("state") || "", st.s)) return html(res, 400, "state 参数被篡改。");
    if (!code) return html(res, 400, "缺少授权码。");

    try {
      const profile = await AUTH[provider].profile(code);
      const user = upsertUser(provider, profile);
      const loginCode = issueLoginCode(user.id, provider);
      const ret = new URL(st.ret);
      ret.searchParams.set("login", loginCode);
      ret.searchParams.set("p", provider);
      res.writeHead(302, { Location: ret.toString() });
      return res.end();
    } catch (e) {
      console.error("[oauth]", provider, e.message, e.data ? JSON.stringify(e.data).slice(0, 300) : "");
      const ret = new URL(st.ret);
      ret.searchParams.set("loginError", e.message);
      res.writeHead(302, { Location: ret.toString() });
      return res.end();
    }
  }

  /* 开发用直登（仅 DEV_LOGIN=1） */
  if (pathname === "/auth/dev/login") {
    if (!CFG.devLogin) return json(res, 404, { error: "not_found" });
    const name = url.searchParams.get("name") || "本地测试员";
    const user = upsertUser("dev", { id: url.searchParams.get("id") || "dev-1", name });
    return json(res, 200, { loginCode: issueLoginCode(user.id, "dev"), user: publicUser(user) });
  }

  /* 一次性码换 token */
  if (pathname === "/api/auth/exchange" && req.method === "POST") {
    if (!rateLimit(`ex:${clientIp(req)}`, 30, 60_000)) return json(res, 429, { error: "rate_limited" });
    let body;
    try { body = JSON.parse(await readBody(req, 4096) || "{}"); } catch { return json(res, 400, { error: "bad_json" }); }
    const rec = consumeLoginCode(body.code || "");
    if (!rec) return json(res, 400, { error: "invalid_code" });
    const user = db.users[rec.userId];
    if (!user) return json(res, 400, { error: "invalid_code" });
    return json(res, 200, { token: issueToken(user, rec.provider), user: publicUser(user), expiresIn: CFG.tokenTtlSec });
  }

  /* 访客 */
  if (pathname === "/api/auth/guest" && req.method === "POST") {
    if (!CFG.allowGuest) return json(res, 403, { error: "guest_disabled" });
    if (!rateLimit(`g:${clientIp(req)}`, 10, 60_000)) return json(res, 429, { error: "rate_limited" });
    let body = {};
    try { body = JSON.parse(await readBody(req, 2048) || "{}"); } catch { /* 忽略 */ }
    const user = upsertUser("guest", { id: "g_" + rid(8), name: (body.name || "").slice(0, 20) || "路过的冒险者" });
    return json(res, 200, { token: issueToken(user, "guest"), user: publicUser(user) });
  }

  /* 邮箱验证码：发送 */
  if (pathname === "/api/auth/email/start" && req.method === "POST") {
    if (!rateLimit("email:" + clientIp(req), 10, 10 * 60_000)) return json(res, 429, { error: "rate_limited" });
    let body = {};
    try { body = JSON.parse(await readBody(req, 2048) || "{}"); } catch { return json(res, 400, { error: "bad_json" }); }
    const email = E.normEmail(body.email);
    if (!E.validEmail(email)) return json(res, 400, { error: "invalid_email" });

    const left = E.cooldownLeft(email);
    if (left > 0) return json(res, 429, { error: "cooldown", retryAfter: left });

    const code = E.issueCode(email);
    const mail = await E.sendMail(
      email,
      "星之地平线 · 登录验证码",
      '<div style="font-family:system-ui;line-height:1.8;color:#222"><p>你的登录验证码：</p>' +
      '<p style="font-size:30px;letter-spacing:8px;font-weight:700;margin:18px 0">' + code + '</p>' +
      '<p style="color:#666">10 分钟内有效，只能用一次。不是你本人操作请忽略本邮件。</p></div>'
    );
    if (!mail.ok) return json(res, 502, { error: "send_failed", detail: mail.error });
    const out = { ok: true, cooldown: E.COOLDOWN / 1000, driver: CFG.mail.driver };
    if (mail.logged && CFG.mail.devCode) out.devCode = code;
    return json(res, 200, out);
  }

  /* 邮箱验证码：校验并登录 */
  if (pathname === "/api/auth/email/verify" && req.method === "POST") {
    if (!rateLimit("ev:" + clientIp(req), 30, 10 * 60_000)) return json(res, 429, { error: "rate_limited" });
    let body = {};
    try { body = JSON.parse(await readBody(req, 2048) || "{}"); } catch { return json(res, 400, { error: "bad_json" }); }
    const email = E.normEmail(body.email);
    if (!E.validEmail(email)) return json(res, 400, { error: "invalid_email" });

    const st = E.checkCode(email, String(body.code || "").trim());
    if (st !== "ok") return json(res, 400, { error: "bad_code", reason: st });

    const user = upsertUser("email", {
      id: email,
      email,
      name: String(body.name || "").trim().slice(0, 20) || email.split("@")[0].slice(0, 20),
    });
    return json(res, 200, {
      token: issueToken(user, "email"),
      user: publicUser(user),
      hasPassword: !!user.pass,
      expiresIn: CFG.tokenTtlSec,
    });
  }

  /* 邮箱 + 密码登录 */
  if (pathname === "/api/auth/password/login" && req.method === "POST") {
    if (!rateLimit("pw:" + clientIp(req), 20, 10 * 60_000)) return json(res, 429, { error: "rate_limited" });
    let body = {};
    try { body = JSON.parse(await readBody(req, 2048) || "{}"); } catch { return json(res, 400, { error: "bad_json" }); }
    const email = E.normEmail(body.email);
    const user = Object.values(db.users).find(u => u.key === "email:" + email);
    if (!user || !user.pass || !E.verifyPassword(String(body.password || ""), user.pass)) {
      return json(res, 401, { error: "bad_credentials" });
    }
    user.lastLoginAt = now();
    persist();
    return json(res, 200, {
      token: issueToken(user, "email"),
      user: publicUser(user),
      hasPassword: true,
      expiresIn: CFG.tokenTtlSec,
    });
  }

  /* 改昵称（需登录） */
  if (pathname === "/api/account/profile" && req.method === "POST") {
    const a = authUser(req);
    if (!a) return json(res, 401, { error: "unauthorized" });
    let body = {};
    try { body = JSON.parse(await readBody(req, 2048) || "{}"); } catch { return json(res, 400, { error: "bad_json" }); }
    const name = String(body.name || "").trim().slice(0, 20);
    if (name.length < 1) return json(res, 400, { error: "invalid_name" });
    a.user.name = name;
    persist();
    return json(res, 200, { ok: true, user: publicUser(a.user) });
  }

  /* 设置 / 修改密码（需登录） */
  if (pathname === "/api/account/password" && req.method === "POST") {
    const a = authUser(req);
    if (!a) return json(res, 401, { error: "unauthorized" });
    let body = {};
    try { body = JSON.parse(await readBody(req, 2048) || "{}"); } catch { return json(res, 400, { error: "bad_json" }); }
    if (a.user.pass && !E.verifyPassword(String(body.current || ""), a.user.pass)) {
      return json(res, 403, { error: "wrong_current" });
    }
    if (!E.pwOk(body.password)) return json(res, 400, { error: "weak_password", hint: "密码至少 8 位" });
    a.user.pass = E.hashPassword(body.password);
    a.user.passSetAt = now();
    persist();
    return json(res, 200, { ok: true });
  }

  /* 当前用户 */
  if (pathname === "/api/me" && req.method === "GET") {
    const a = authUser(req);
    if (!a) return json(res, 401, { error: "unauthorized" });
    return json(res, 200, { user: publicUser(a.user) });
  }

  /* 退出（Bearer 无状态，客户端丢 token 即可） */
  if (pathname === "/auth/logout" && req.method === "POST") {
    return json(res, 200, { ok: true });
  }

  /* 云存档 */
  if (pathname === "/api/save") {
    const a = authUser(req);
    if (!a) return json(res, 401, { error: "unauthorized" });

    if (req.method === "GET") {
      const s = db.saves[a.user.id];
      if (!s) return json(res, 200, { rev: 0, updatedAt: null, payload: null });
      return json(res, 200, { rev: s.rev, updatedAt: s.updatedAt, payload: s.payload });
    }

    if (req.method === "PUT" || req.method === "POST") {
      if (!rateLimit(`sv:${a.user.id}`, 60, 60_000)) return json(res, 429, { error: "rate_limited" });
      let body;
      try { body = JSON.parse(await readBody(req, CFG.maxSaveBytes) || "{}"); }
      catch (e) { return json(res, e.code === 413 ? 413 : 400, { error: e.code === 413 ? "payload_too_large" : "bad_json" }); }

      const cur = db.saves[a.user.id];
      const curRev = cur ? cur.rev : 0;
      if (typeof body.rev === "number" && body.rev !== curRev) {
        return json(res, 409, { error: "rev_conflict", rev: curRev, updatedAt: cur?.updatedAt || null });
      }
      const next = { rev: curRev + 1, updatedAt: now(), payload: body.payload ?? null, size: JSON.stringify(body.payload ?? null).length };
      db.saves[a.user.id] = next;
      await persist();
      return json(res, 200, { rev: next.rev, updatedAt: next.updatedAt });
    }

    return json(res, 405, { error: "method_not_allowed" });
  }

  /* 站点根 */
  if (pathname === "/" || pathname === "/index.html") {
    return html(res, 200, `
      <h1 style="font-family:serif">星之地平线 · 账号服务</h1>
      <p>版本 ${VERSION} · 状态正常</p>
      <ul>
        <li>POST <code>/api/auth/email/start</code> · <code>/api/auth/email/verify</code></li>
        <li>POST <code>/api/auth/password/login</code></li>
        <li>POST <code>/api/account/profile</code> · <code>/api/account/password</code></li>
        <li>GET <code>/auth/google/start</code> · <code>/auth/facebook/start</code></li>
        <li>GET/PUT <code>/api/save</code>（需 Bearer）</li>
      </ul>
      <p><a href="${CFG.siteUrl}" style="color:#e8c37a">前往官网</a></p>`);
  }

  return json(res, 404, { error: "not_found" });
}

/* ---------------- 启动 ---------------- */
const server = http.createServer(async (req, res) => {
  cors(req, res, req.headers.origin);
  if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }

  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  try {
    await handle(req, res, url);
  } catch (e) {
    console.error("[error]", req.method, url.pathname, e);
    if (!res.headersSent) json(res, 500, { error: "internal_error" });
    else res.end();
  }
});

assertConfig();
await loadDb();
server.listen(CFG.port, () => {
  console.log(`[ready] 星之地平线账号服务 v${VERSION}  http://127.0.0.1:${CFG.port}`);
  console.log(`[cfg] PUBLIC_BASE_URL=${CFG.publicBaseUrl}`);
  console.log(`[cfg] SITE_URL=${CFG.siteUrl}`);
  console.log(`[cfg] mail=${CFG.mail.driver} google=${AUTH.google.configured() ? "on" : "off"} facebook=${AUTH.facebook.configured() ? "on" : "off"} devLogin=${CFG.devLogin}`);
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    console.log("[exit] 收到信号，正在关闭");
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
  });
}
