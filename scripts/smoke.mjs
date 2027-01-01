/**
 * 后端冒烟测试：CI 和本地都能跑
 *   node scripts/smoke.mjs
 * 起一个临时实例（独立 DATA_DIR），逐项打接口，任一项失败就 exit 1。
 */
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const PORT = Number(process.env.SMOKE_PORT || 8899);
const BASE = `http://127.0.0.1:${PORT}`;
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), "sh-smoke-"));
const env = {
  ...process.env,
  PORT: String(PORT),
  DATA_DIR: DIR,
  PUBLIC_BASE_URL: BASE,
  SITE_URL: "http://127.0.0.1:5173",
  SESSION_SECRET: "smoke_" + crypto.randomBytes(16).toString("hex"),
  COOKIE_SECURE: "0",
  DEV_LOGIN: "1",
  GOOGLE_CLIENT_ID: "",
  GOOGLE_CLIENT_SECRET: "",
};

let pass = 0, fail = 0;
const check = (name, ok, detail = "") => {
  if (ok) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.error(`  ✗ ${name} ${detail}`); }
};

const sleep = ms => new Promise(r => setTimeout(r, ms));

async function waitHealth(tries = 40) {
  for (let i = 0; i < tries; i++) {
    try {
      const r = await fetch(BASE + "/api/health");
      if (r.ok) return await r.json();
    } catch { /* 还没起来 */ }
    await sleep(250);
  }
  throw new Error("server did not become healthy");
}

const srv = spawn(process.execPath, ["server.mjs"], { env, stdio: ["ignore", "pipe", "pipe"] });
let log = "";
srv.stdout.on("data", d => (log += d));
srv.stderr.on("data", d => (log += d));

let code = 0;
try {
  const health = await waitHealth();
  check("GET /api/health", health.ok === true && health.version);
  check("devLogin 已开启", health.devLogin === true);

  console.log("\n[登录链路]");
  const dl = await (await fetch(`${BASE}/auth/dev/login?name=${encodeURIComponent("冒烟测试员")}`)).json();
  check("dev login 返回一次性码", typeof dl.loginCode === "string" && dl.loginCode.length > 10, dl.loginCode);

  const ex = await fetch(`${BASE}/api/auth/exchange`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code: dl.loginCode }),
  });
  const exData = await ex.json();
  check("POST /api/auth/exchange 200", ex.status === 200 && exData.token, JSON.stringify(exData).slice(0, 120));
  const token = exData.token;

  const reuse = await fetch(`${BASE}/api/auth/exchange`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code: dl.loginCode }),
  });
  check("同一个码不能复用（400）", reuse.status === 400, `got ${reuse.status}`);

  console.log("\n[鉴权]");
  const noTok = await fetch(`${BASE}/api/me`);
  check("无 token → 401", noTok.status === 401, `got ${noTok.status}`);
  const badTok = await fetch(`${BASE}/api/me`, { headers: { Authorization: "Bearer " + token + "x" } });
  check("篡改 token → 401", badTok.status === 401, `got ${badTok.status}`);
  const me = await (await fetch(`${BASE}/api/me`, { headers: { Authorization: `Bearer ${token}` } })).json();
  check("带 token 读到本人", me.user?.name === "冒烟测试员", JSON.stringify(me).slice(0, 120));

  console.log("\n[云存档]");
  const empty = await (await fetch(`${BASE}/api/save`, { headers: { Authorization: `Bearer ${token}` } })).json();
  check("空存档 rev=0", empty.rev === 0 && empty.payload === null, JSON.stringify(empty));

  const put1 = await fetch(`${BASE}/api/save`, {
    method: "PUT",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ payload: { gold: 1234, day: 5 }, rev: 0 }),
  });
  check("首次写入 200 / rev=1", put1.status === 200, `got ${put1.status}`);

  const stale = await fetch(`${BASE}/api/save`, {
    method: "PUT",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ payload: { gold: 9 }, rev: 0 }),
  });
  check("旧 rev 写入 → 409", stale.status === 409, `got ${stale.status}`);

  const back = await (await fetch(`${BASE}/api/save`, { headers: { Authorization: `Bearer ${token}` } })).json();
  check("读回数据一致", back.payload?.gold === 1234 && back.rev === 1, JSON.stringify(back));

  console.log("\n[边界]");
  const big = await fetch(`${BASE}/api/save`, {
    method: "PUT",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ payload: { blob: "x".repeat(600 * 1024) } }),
  });
  check("超大存档 → 413", big.status === 413, `got ${big.status}`);

  const pre = await fetch(`${BASE}/api/me`, {
    method: "OPTIONS",
    headers: { Origin: "http://127.0.0.1:5173", "Access-Control-Request-Method": "GET" },
  });
  check("CORS 预检 204 + allow-origin", pre.status === 204 && pre.headers.get("access-control-allow-origin") === "http://127.0.0.1:5173");

  const nf = await fetch(`${BASE}/nope`);
  check("未知路径 → 404", nf.status === 404, `got ${nf.status}`);

  const oauthOff = await fetch(`${BASE}/auth/google/start`, { redirect: "manual" });
  check("Google 未配置 → 302 回站点带 loginError",
    oauthOff.status === 302 && (oauthOff.headers.get("location") || "").includes("loginError=provider_not_configured"),
    oauthOff.headers.get("location") || "");

  const guest = await fetch(`${BASE}/api/auth/guest`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: "访客甲" }),
  });
  const g = await guest.json();
  check("访客登录拿到 token", guest.status === 200 && !!g.token, JSON.stringify(g).slice(0, 100));
} catch (e) {
  fail++;
  code = 1;
  console.error("\n[fatal]", e.message);
} finally {
  srv.kill("SIGTERM");
  await sleep(300);
  try { fs.rmSync(DIR, { recursive: true, force: true }); } catch { /* 忽略 */ }
}

console.log(`\n结果：${pass} 通过 / ${fail} 失败`);
if (fail) {
  console.error("\n--- server log ---\n" + log.slice(-2000));
  process.exit(1);
}
process.exit(code);
