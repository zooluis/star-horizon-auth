/**
 * 星之地平线 · 账号与云存档后端
 * 零依赖（只用 Node 18+ 内置模块），单文件即可跑。
 *
 * 登录流程（后端换码 + 一次性交换码，不依赖第三方 Cookie）：
 *   浏览器 → /auth/google/start → 302 Google
 *   Google → /auth/google/callback（服务端用 client_secret 换 token、取用户信息）
 *   后端签发一次性 login code → 302 回站点 ?login=<code>
 *   前端 POST /api/auth/exchange {code} → {token, user}，token 存本地，之后走 Bearer
 *
 * 为什么不用 Cookie 存会话：站点在 doubao.link，接口在另一域名，
 * 第三方 Cookie 会被 Safari / Chrome 拦掉，所以用一次性交换码换 Bearer token。
 */
import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/* 极简 .env 加载（零依赖）：已存在的环境变量优先，不被文件覆盖 */
(function loadDotEnv() {
  try {
    const raw = fs.readFileSync(path.join(__dirname, ".env"), "utf8");
    for (const line of raw.split(/\r?\n/)) {
      const s = line.trim();
      if (!s || s.startsWith("#")) continue;
      const i = s.indexOf("=");
      if (i < 0) continue;
      const k = s.slice(0, i).trim();
      let v = s.slice(i + 1).trim();
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
      if (!(k in process.env)) process.env[k] = v;
    }
  } catch { /* 没有 .env 就用系统环境变量 */ }
})();

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");

/* ---------------- 配置 ---------------- */
const env = (k, d = "") => (process.env[k] ?? d).trim();
const CFG = {
  port: Number(env("PORT", "8787")),
  publicBaseUrl: env("PUBLIC_BASE_URL").replace(/\/+$/, ""),
  siteUrl: env("SITE_URL").replace(/\/+$/, ""),
  sessionSecret: env("SESSION_SECRET"),
  cookieSecure: env("COOKIE_SECURE", "1") !== "0",
  allowOrigins: env("ALLOW_ORIGINS").split(",").map(s => s.trim().replace(/\/+$/, "")).filter(Boolean),
  google: {
    clientId: env("GOOGLE_CLIENT_ID"),
    clientSecret: env("GOOGLE_CLIENT_SECRET"),
  },
  facebook: {
    appId: env("FACEBOOK_APP_ID"),
    appSecret: env("FACEBOOK_APP_SECRET"),
  },
  tokenTtlSec: Number(env("TOKEN_TTL_SEC", String(60 * 60 * 24 * 30))),
  maxSaveBytes: Number(env("MAX_SAVE_BYTES", String(512 * 1024))),
  devLogin: env("DEV_LOGIN", "0") === "1",
  allowGuest: env("ALLOW_GUEST", "1") !== "0",
};

const VERSION = "1.0.0";
const PROVIDERS = ["google", "facebook"];

function assertConfig() {
  const miss = [];
  if (!CFG.publicBaseUrl) miss.push("PUBLIC_BASE_URL");
  if (!CFG.siteUrl) miss.push("SITE_URL");
  if (!CFG.sessionSecret || CFG.sessionSecret.length < 16) miss.push("SESSION_SECRET(≥16 字符)");
  if (miss.length) {
    console.error("[fatal] 缺少环境变量：" + miss.join(", ") + "\n复制 .env.example 为 .env 并填写。");
    process.exit(1);
  }
  const hasGoogle = CFG.google.clientId && CFG.google.clientSecret;
  const hasFb = CFG.facebook.appId && CFG.facebook.appSecret;
  if (!hasGoogle && !hasFb && !CFG.devLogin) {
    console.warn("[warn] Google / Facebook 凭据均未配置，登录入口会返回 503。可设 DEV_LOGIN=1 做本地联调。");
  }
  if (!CFG.cookieSecure) console.warn("[warn] COOKIE_SECURE=0：仅本地 http 调试可用，正式环境务必为 1。");
}

/* ---------------- 极简 JSON 存储（原子写 + 串行队列） ---------------- */
let db = { users: {}, saves: {}, seq: 0 };
let writeChain = Promise.resolve();

async function loadDb() {
  await fsp.mkdir(DATA_DIR, { recursive: true });
  try {
    db = JSON.parse(await fsp.readFile(DB_FILE, "utf8"));
    db.users ||= {};
    db.saves ||= {};
  } catch {
    db = { users: {}, saves: {}, seq: 0 };
    await persist();
  }
}

function persist() {
  writeChain = writeChain.then(async () => {
    const tmp = `${DB_FILE}.${process.pid}.tmp`;
    await fsp.writeFile(tmp, JSON.stringify(db, null, 2), "utf8");
    await fsp.rename(tmp, DB_FILE);
  }).catch(err => console.error("[db] 写入失败", err));
  return writeChain;
}

/* ---------------- 工具 ---------------- */
const now = () => Date.now();
const b64u = (buf) => Buffer.from(buf).toString("base64url");
const safeEqual = (a = "", b = "") => {
  const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
};
const rid = (n = 18) => crypto.randomBytes(n).toString("base64url");

function sign(payload) {
  const body = b64u(JSON.stringify(payload));
  const sig = b64u(crypto.createHmac("sha256", CFG.sessionSecret).update(body).digest());
  return `${body}.${sig}`;
}

function verify(token) {
  if (typeof token !== "string" || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  const expect = b64u(crypto.createHmac("sha256", CFG.sessionSecret).update(body).digest());
  if (!safeEqual(sig, expect)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (!payload.exp || payload.exp < Math.floor(now() / 1000)) return null;
    return payload;
  } catch { return null; }
}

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

/* ---------------- HTTP 工具 ---------------- */
function cors(req, res, origin) {
  const allow = origin && (CFG.allowOrigins.includes(origin) || origin === new URL(CFG.siteUrl).origin);
  if (allow) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS");
    res.setHeader("Access-Control-Max-Age", "600");
  }
  return allow;
}

function json(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders,
  });
  res.end(body);
}

function html(res, status, text) {
  res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
  res.end(`<!doctype html><meta charset="utf-8"><title>提示</title><body style="font-family:system-ui;background:#0b1120;color:#e9edf7;padding:10vh 8vw;line-height:1.8">${text}</body>`);
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let done = false;
    const chunks = [];
    req.on("data", c => {
      if (done) return;
      size += c.length;
      if (size > limit) {
        done = true;
        reject(Object.assign(new Error("payload_too_large"), { code: 413 }));
        return; // 丢弃后续数据，不销毁连接，让上层正常回 413
      }
      chunks.push(c);
    });
    req.on("end", () => { if (!done) { done = true; resolve(Buffer.concat(chunks).toString("utf8")); } });
    req.on("error", e => { if (!done) { done = true; reject(e); } });
  });
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie;
  if (!raw) return out;
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function setCookie(res, name, value, { maxAge = 600, sameSite = "Lax", httpOnly = true, secure = CFG.cookieSecure } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, "Path=/", `Max-Age=${maxAge}`, `SameSite=${sameSite}`];
  if (httpOnly) parts.push("HttpOnly");
  if (secure) parts.push("Secure");
  pushHeader(res, "Set-Cookie", parts.join("; "));
}

function pushHeader(res, name, value) {
  const prev = res.getHeader(name);
  if (!prev) res.setHeader(name, [value]);
  else res.setHeader(name, [...(Array.isArray(prev) ? prev : [prev]), value]);
}

/* 简易限流 */
const buckets = new Map();
function rateLimit(key, limit, windowMs) {
  const t = now();
  const b = buckets.get(key) || { n: 0, reset: t + windowMs };
  if (t > b.reset) { b.n = 0; b.reset = t + windowMs; }
  b.n++;
  buckets.set(key, b);
  return b.n <= limit;
}
setInterval(() => {
  const t = now();
  for (const [k, b] of buckets) if (t > b.reset) buckets.delete(k);
}, 60_000).unref();

const clientIp = (req) =>
  (req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket.remoteAddress || "unknown";

/* ---------------- 用户 ---------------- */
function upsertUser(provider, profile) {
  const key = `${provider}:${profile.id}`;
  let user = Object.values(db.users).find(u => u.key === key);
  if (!user) {
    user = {
      id: "u_" + rid(9),
      key,
      provider,
      providerId: profile.id,
      name: profile.name || "",
      email: profile.email || "",
      picture: profile.picture || "",
      createdAt: now(),
      lastLoginAt: now(),
    };
    db.users[user.id] = user;
  } else {
    user.name = profile.name || user.name;
    user.email = profile.email || user.email;
    user.picture = profile.picture || user.picture;
    user.lastLoginAt = now();
  }
  persist();
  return user;
}

function publicUser(u) {
  return { id: u.id, name: u.name, email: u.email, picture: u.picture, provider: u.provider, createdAt: u.createdAt };
}

function authUser(req) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  const payload = verify(token);
  if (!payload) return null;
  const user = db.users[payload.uid];
  if (!user) return null;
  return { user, payload };
}

/* ---------------- OAuth 端点 ---------------- */
function redirectUri(provider) {
  return `${CFG.publicBaseUrl}/auth/${provider}/callback`;
}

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
    url: (state) => {
      const q = new URLSearchParams({
        client_id: CFG.google.clientId,
        redirect_uri: redirectUri("google"),
        response_type: "code",
        scope: "openid email profile",
        state,
        access_type: "online",
        prompt: "select_account",
      });
      return `https://accounts.google.com/o/oauth2/v2/auth?${q}`;
    },
    profile: googleProfile,
  },
  facebook: {
    configured: () => !!(CFG.facebook.appId && CFG.facebook.appSecret),
    url: (state) => {
      const q = new URLSearchParams({
        client_id: CFG.facebook.appId,
        redirect_uri: redirectUri("facebook"),
        response_type: "code",
        scope: "public_profile,email",
        state,
      });
      return `https://www.facebook.com/v19.0/dialog/oauth?${q}`;
    },
    profile: facebookProfile,
  },
};

/* ---------------- 路由 ---------------- */
async function handle(req, res, url) {
  const { pathname } = url;

  /* 健康检查 */
  if (pathname === "/api/health") {
    return json(res, 200, {
      ok: true,
      version: VERSION,
      ts: now(),
      providers: { google: AUTH.google.configured(), facebook: AUTH.facebook.configured() },
      devLogin: CFG.devLogin,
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
    // state 里绑定返回地址（签名防篡改），同时用独立 Cookie 做 CSRF 校验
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
    const cookies = parseCookies(req);
    const stateTok = cookies.sh_oauth_state;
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
    const loginCode = issueLoginCode(user.id, "dev");
    return json(res, 200, { loginCode, user: publicUser(user) });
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
    const token = sign({ uid: user.id, p: rec.provider, iat: Math.floor(now() / 1000), exp: Math.floor(now() / 1000) + CFG.tokenTtlSec });
    return json(res, 200, { token, user: publicUser(user), expiresIn: CFG.tokenTtlSec });
  }

  /* 访客（服务端建一个匿名账号，方便后续接云存档） */
  if (pathname === "/api/auth/guest" && req.method === "POST") {
    if (!CFG.allowGuest) return json(res, 403, { error: "guest_disabled" });
    if (!rateLimit(`g:${clientIp(req)}`, 10, 60_000)) return json(res, 429, { error: "rate_limited" });
    let body = {};
    try { body = JSON.parse(await readBody(req, 2048) || "{}"); } catch { /* 忽略 */ }
    const gid = "g_" + rid(8);
    const user = upsertUser("guest", { id: gid, name: (body.name || "").slice(0, 20) || "路过的冒险者" });
    const token = sign({ uid: user.id, p: "guest", iat: Math.floor(now() / 1000), exp: Math.floor(now() / 1000) + CFG.tokenTtlSec });
    return json(res, 200, { token, user: publicUser(user) });
  }

  /* 当前用户 */
  if (pathname === "/api/me" && req.method === "GET") {
    const a = authUser(req);
    if (!a) return json(res, 401, { error: "unauthorized" });
    return json(res, 200, { user: publicUser(a.user) });
  }

  /* 退出（Bearer 无状态，客户端丢 token 即可；此处仅记录） */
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

  /* 站点根：给个可读的说明页，避免裸域名空白 */
  if (pathname === "/" || pathname === "/index.html") {
    return html(res, 200, `
      <h1 style="font-family:serif">星之地平线 · 账号服务</h1>
      <p>版本 ${VERSION} · 状态正常</p>
      <ul>
        <li>GET <code>/api/health</code></li>
        <li>GET <code>/auth/google/start</code> · <code>/auth/facebook/start</code></li>
        <li>POST <code>/api/auth/exchange</code></li>
        <li>GET/PUT <code>/api/save</code>（需 Bearer）</li>
      </ul>
      <p><a href="${CFG.siteUrl}" style="color:#e8c37a">前往官网</a></p>`);
  }

  return json(res, 404, { error: "not_found" });
}

/* ---------------- 启动 ---------------- */
const server = http.createServer(async (req, res) => {
  const origin = req.headers.origin;
  cors(req, res, origin);

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    return res.end();
  }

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
  console.log(`[cfg] google=${AUTH.google.configured() ? "on" : "off"} facebook=${AUTH.facebook.configured() ? "on" : "off"} devLogin=${CFG.devLogin}`);
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    console.log("[exit] 收到信号，正在关闭");
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
  });
}
