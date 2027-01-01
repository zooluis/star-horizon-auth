/**
 * 星之地平线 · 后端公共层
 *
 * 配置 / .env 加载 / JSON 存储 / 签名 token / HTTP 工具 / 限流 / 用户读写。
 * 零依赖，只用 Node 内置模块。所有路由层需要的东西都从这里具名导出。
 */
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

/* 极简 .env 加载：已存在的环境变量优先，不被文件覆盖 */
(function loadDotEnv() {
  try {
    const raw = fs.readFileSync(path.join(ROOT, ".env"), "utf8");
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

export const env = (k, d = "") => (process.env[k] ?? d).trim();

export const CFG = {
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
  mail: {
    driver: env("MAIL_DRIVER", "log"),                 // log | resend | sendgrid
    from: env("MAIL_FROM", "Star Horizon <no-reply@example.com>"),
    resendKey: env("RESEND_API_KEY"),
    sendgridKey: env("SENDGRID_API_KEY"),
    devCode: env("MAIL_DEV_CODE", "0") === "1",        // 仅 log 模式：把验证码回给前端便于联调
  },
};

export const VERSION = "1.1.0";
export const PROVIDERS = ["google", "facebook"];

export function assertConfig() {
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
    console.warn("[warn] Google / Facebook 凭据均未配置。可设 DEV_LOGIN=1 做本地联调。");
  }
  if (CFG.mail.driver === "log") {
    console.warn("[warn] MAIL_DRIVER=log：验证码只打印在后端控制台，不会真发邮件。上线前换成 resend / sendgrid。");
  }
  if (CFG.mail.driver === "resend" && !CFG.mail.resendKey) console.warn("[warn] MAIL_DRIVER=resend 但缺 RESEND_API_KEY。");
  if (CFG.mail.driver === "sendgrid" && !CFG.mail.sendgridKey) console.warn("[warn] MAIL_DRIVER=sendgrid 但缺 SENDGRID_API_KEY。");
  if (!CFG.cookieSecure) console.warn("[warn] COOKIE_SECURE=0：仅本地 http 调试可用，正式环境务必为 1。");
}

/* ---------------- 存储：单 JSON 文件 + 原子写 + 串行队列 ---------------- */
export const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");

/* S.db 是可变引用：路由层一律用 S.db，不要在外部缓存快照 */
export const S = { db: { users: {}, saves: {}, seq: 0 } };
let writeChain = Promise.resolve();

export function persist() {
  writeChain = writeChain.then(async () => {
    const tmp = `${DB_FILE}.${process.pid}.tmp`;
    await fsp.writeFile(tmp, JSON.stringify(S.db, null, 2), "utf8");
    await fsp.rename(tmp, DB_FILE);
  }).catch(err => console.error("[db] 写入失败", err));
  return writeChain;
}

export async function loadDb() {
  await fsp.mkdir(DATA_DIR, { recursive: true });
  try {
    S.db = JSON.parse(await fsp.readFile(DB_FILE, "utf8"));
    S.db.users ||= {};
    S.db.saves ||= {};
  } catch {
    S.db = { users: {}, saves: {}, seq: 0 };
    await persist();
  }
}

/* ---------------- 工具 ---------------- */
export const now = () => Date.now();
export const b64u = (buf) => Buffer.from(buf).toString("base64url");
export const rid = (n = 18) => crypto.randomBytes(n).toString("base64url");

export const safeEqual = (a = "", b = "") => {
  const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
};

export function sign(payload) {
  const body = b64u(JSON.stringify(payload));
  const sig = b64u(crypto.createHmac("sha256", CFG.sessionSecret).update(body).digest());
  return `${body}.${sig}`;
}

export function verify(token) {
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

/* ---------------- HTTP 工具 ---------------- */
export function cors(req, res, origin) {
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

export function json(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders,
  });
  res.end(body);
}

export function html(res, status, text) {
  res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
  res.end(`<!doctype html><meta charset="utf-8"><title>提示</title><body style="font-family:system-ui;background:#0b1120;color:#e9edf7;padding:10vh 8vw;line-height:1.8">${text}</body>`);
}

export function readBody(req, limit) {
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

export function parseCookies(req) {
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

export function pushHeader(res, name, value) {
  const prev = res.getHeader(name);
  if (!prev) res.setHeader(name, [value]);
  else res.setHeader(name, [...(Array.isArray(prev) ? prev : [prev]), value]);
}

export function setCookie(res, name, value, { maxAge = 600, sameSite = "Lax", httpOnly = true, secure = CFG.cookieSecure } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, "Path=/", `Max-Age=${maxAge}`, `SameSite=${sameSite}`];
  if (httpOnly) parts.push("HttpOnly");
  if (secure) parts.push("Secure");
  pushHeader(res, "Set-Cookie", parts.join("; "));
}

/* 简易限流 */
const buckets = new Map();
export function rateLimit(key, limit, windowMs) {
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

export const clientIp = (req) =>
  (req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket.remoteAddress || "unknown";

/* ---------------- 用户 ---------------- */
export function upsertUser(provider, profile) {
  const key = `${provider}:${profile.id}`;
  let user = Object.values(S.db.users).find(u => u.key === key);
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
    S.db.users[user.id] = user;
  } else {
    user.name = profile.name || user.name;
    user.email = profile.email || user.email;
    user.picture = profile.picture || user.picture;
    user.lastLoginAt = now();
  }
  persist();
  return user;
}

export function publicUser(u) {
  return {
    id: u.id,
    name: u.name,
    nick: u.name,
    email: u.email,
    picture: u.picture,
    provider: u.provider,
    createdAt: u.createdAt,
    hasPassword: !!u.pass,
  };
}

export function authUser(req) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  const payload = verify(token);
  if (!payload) return null;
  const user = S.db.users[payload.uid];
  if (!user) return null;
  return { user, payload };
}
