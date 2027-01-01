/**
 * 邮箱验证码 + 密码模块
 *
 * 职责：发信（log / Resend / SendGrid）、验证码生成与校验、scrypt 密码哈希。
 * 不碰用户表和路由，只管「一封邮件一个码」这件事。
 */
import crypto from "node:crypto";

export function createEmailAuth({ sessionSecret, mail, now = Date.now }) {
  const codes = new Map();               // email -> { hash, exp, tries, at }
  const TTL = 10 * 60_000;               // 验证码 10 分钟
  const COOLDOWN = 60_000;               // 同邮箱 60 秒内不可重发
  const MAX_TRIES = 5;                   // 最多试 5 次，超了作废

  const normEmail = (s) => String(s || "").trim().toLowerCase();
  const validEmail = (e) => e.length >= 5 && e.length <= 160 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e);
  const codeHash = (email, code) =>
    crypto.createHmac("sha256", sessionSecret).update(email + ":" + code).digest("hex");
  const safeEqual = (a = "", b = "") => {
    const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
    return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
  };

  async function sendMail(to, subject, html) {
    const m = mail || {};
    const driver = m.driver || "log";
    if (driver === "log") {
      console.log("[mail:log] to=" + to + " subject=" + subject + "\n" +
        html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim());
      return { ok: true, logged: true };
    }
    try {
      if (driver === "resend") {
        const r = await fetch("https://api.resend.com/emails", {
          method: "POST",
          headers: { Authorization: "Bearer " + m.resendKey, "Content-Type": "application/json" },
          body: JSON.stringify({ from: m.from, to: [to], subject, html }),
        });
        if (!r.ok) throw new Error("resend_" + r.status + "_" + (await r.text()).slice(0, 160));
        return { ok: true };
      }
      if (driver === "sendgrid") {
        const r = await fetch("https://api.sendgrid.com/v3/mail/send", {
          method: "POST",
          headers: { Authorization: "Bearer " + m.sendgridKey, "Content-Type": "application/json" },
          body: JSON.stringify({
            personalizations: [{ to: [{ email: to }] }],
            from: { email: m.from },
            subject,
            content: [{ type: "text/html", value: html }],
          }),
        });
        if (!r.ok) throw new Error("sendgrid_" + r.status + "_" + (await r.text()).slice(0, 160));
        return { ok: true };
      }
      throw new Error("unknown_mail_driver:" + driver);
    } catch (e) {
      console.error("[mail]", e.message);
      return { ok: false, error: e.message };
    }
  }

  function issueCode(email) {
    const code = String(crypto.randomInt(0, 1000000)).padStart(6, "0");
    codes.set(email, { hash: codeHash(email, code), exp: now() + TTL, tries: 0, at: now() });
    return code;
  }

  /* ok / no_code / expired / too_many / mismatch */
  function checkCode(email, code) {
    const rec = codes.get(email);
    if (!rec) return "no_code";
    if (rec.exp < now()) { codes.delete(email); return "expired"; }
    if (rec.tries >= MAX_TRIES) { codes.delete(email); return "too_many"; }
    rec.tries++;
    if (!safeEqual(rec.hash, codeHash(email, code))) return "mismatch";
    codes.delete(email);
    return "ok";
  }

  function cooldownLeft(email) {
    const rec = codes.get(email);
    if (!rec) return 0;
    const left = COOLDOWN - (now() - rec.at);
    return left > 0 ? Math.ceil(left / 1000) : 0;
  }

  const timer = setInterval(() => {
    const t = now();
    for (const [k, v] of codes) if (v.exp < t) codes.delete(k);
  }, 60_000);
  if (timer.unref) timer.unref();

  /* ---- 密码：scrypt 加盐 ---- */
  function hashPassword(pw) {
    const salt = crypto.randomBytes(16).toString("base64url");
    const dk = crypto.scryptSync(pw, salt, 32, { N: 16384, r: 8, p: 1 });
    return "scrypt$" + salt + "$" + dk.toString("base64url");
  }

  function verifyPassword(pw, stored) {
    try {
      const parts = String(stored || "").split("$");
      if (parts.length !== 3 || parts[0] !== "scrypt") return false;
      const dk = crypto.scryptSync(pw, parts[1], 32, { N: 16384, r: 8, p: 1 }).toString("base64url");
      return safeEqual(dk, parts[2]);
    } catch { return false; }
  }

  const pwOk = (pw) => typeof pw === "string" && pw.length >= 8 && pw.length <= 72;

  return {
    TTL, COOLDOWN, MAX_TRIES,
    normEmail, validEmail,
    sendMail, issueCode, checkCode, cooldownLeft,
    hashPassword, verifyPassword, pwOk,
  };
}
