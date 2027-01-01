/**
 * 星之地平线 · 云存档桥
 *
 * 用法：把本文件放到游戏目录 js/cloud-save.js，然后在 index.html 里
 *   <script src="js/cloud-save.js" data-api="https://api.your-domain.com"></script>
 * 位置放在 game.js 之后；不修改任何游戏逻辑。
 *
 * 它做什么：
 *   1. 监听游戏对 localStorage 的写入（存档就在里面），1.5 秒防抖后打包上传
 *   2. 用 rev 乐观锁，冲突时拉远端、按键合并、再写回
 *   3. 新设备登录后，若本地为空或落后，自动灌入云端存档并重载一次
 *
 * 依赖：官网站点登录后写在 localStorage 的 sh_auth_v1（里面含 token）。
 */
(function () {
  "use strict";

  var script = document.currentScript;
  var API = (script && script.dataset.api) || "";
  if (!API) return;
  API = API.replace(/\/+$/, "");

  var AUTH_KEY = "sh_auth_v1";      // 站点登录态，不同步
  var META_KEY = "sh_cloud_meta";   // 同步元信息，不同步
  var DEBOUNCE_MS = 1500;
  var MAX_BYTES = 480 * 1024;

  var rev = 0;
  var timer = null;
  var syncing = false;
  var pending = false;

  function token() {
    try {
      var s = JSON.parse(localStorage.getItem(AUTH_KEY) || "null");
      return s && s.token ? s.token : "";
    } catch (e) { return ""; }
  }

  function meta() {
    try { return JSON.parse(localStorage.getItem(META_KEY) || "{}"); } catch (e) { return {}; }
  }

  function setMeta(m) {
    try { localStorage.setItem(META_KEY, JSON.stringify(m)); } catch (e) {}
  }

  // 收集所有游戏键（排除自己的键）
  function snapshot() {
    var out = {};
    for (var i = 0; i < localStorage.length; i++) {
      var k = localStorage.key(i);
      if (k === AUTH_KEY || k === META_KEY) continue;
      out[k] = localStorage.getItem(k);
    }
    return out;
  }

  function payload() {
    return { files: snapshot(), savedAt: Date.now(), ua: navigator.userAgent.slice(0, 80) };
  }

  function api(path, opts) {
    opts = opts || {};
    var h = { "Content-Type": "application/json" };
    var t = token();
    if (t) h.Authorization = "Bearer " + t;
    return fetch(API + path, {
      method: opts.method || "GET",
      headers: h,
      body: opts.body ? JSON.stringify(opts.body) : undefined
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (d) {
        if (!r.ok) throw Object.assign(new Error(d.error || "http_" + r.status), { status: r.status, data: d });
        return d;
      });
    });
  }

  // 按键合并：远端有本地没有的补进来，两边都有就比 savedAt 谁新
  function merge(remote, local) {
    var out = {};
    var keys = {};
    Object.keys(remote || {}).forEach(function (k) { keys[k] = 1; });
    Object.keys(local || {}).forEach(function (k) { keys[k] = 1; });
    Object.keys(keys).forEach(function (k) {
      var a = remote ? remote[k] : undefined;
      var b = local ? local[k] : undefined;
      if (a == null) { out[k] = b; return; }
      if (b == null) { out[k] = a; return; }
      // 都存就用更长的那份（存档一般单调变大，长的那份信息更多）
      out[k] = String(b).length >= String(a).length ? b : a;
    });
    return out;
  }

  function push(force) {
    if (!token() || !navigator.onLine) return Promise.resolve();
    if (syncing) { pending = true; return Promise.resolve(); }
    syncing = true;

    var body = payload();
    var size = JSON.stringify(body).length;
    if (size > MAX_BYTES) {
      console.warn("[cloud-save] 存档过大，跳过本次同步：", size);
      syncing = false;
      return Promise.resolve();
    }

    return api("/api/save", { method: "PUT", body: { payload: body, rev: rev } })
      .then(function (d) {
        rev = d.rev;
        setMeta({ rev: rev, syncedAt: Date.now() });
      })
      .catch(function (e) {
        if (e.status !== 409) { console.warn("[cloud-save] 同步失败", e.message); return; }
        // 冲突：拉远端合并后再写
        return api("/api/save").then(function (d) {
          rev = d.rev || 0;
          var merged = merge(d.payload && d.payload.files, snapshot());
          Object.keys(merged).forEach(function (k) {
            if (merged[k] != null) localStorage.setItem(k, merged[k]);
          });
          return api("/api/save", { method: "PUT", body: { payload: payload(), rev: rev } })
            .then(function (r2) { rev = r2.rev; setMeta({ rev: rev, syncedAt: Date.now() }); });
        });
      })
      .finally(function () {
        syncing = false;
        if (pending) { pending = false; push(); }
      });
  }

  function schedule() {
    clearTimeout(timer);
    timer = setTimeout(function () { push(); }, DEBOUNCE_MS);
  }

  // 恢复：登录态存在且本地没进度时，把云端存档灌下来
  function restore() {
    if (!token()) return Promise.resolve(false);
    return api("/api/save").then(function (d) {
      rev = d.rev || 0;
      setMeta({ rev: rev, syncedAt: Date.now() });
      if (!d.payload || !d.payload.files) return false;

      var local = snapshot();
      var localKeys = Object.keys(local).length;
      var remoteKeys = Object.keys(d.payload.files).length;
      if (localKeys >= remoteKeys && localKeys > 0) return false; // 本地不比云端少，不覆盖

      if (sessionStorage.getItem("sh_cloud_restored") === "1") return false; // 防重载循环
      Object.keys(d.payload.files).forEach(function (k) {
        localStorage.setItem(k, d.payload.files[k]);
      });
      sessionStorage.setItem("sh_cloud_restored", "1");
      location.reload();
      return true;
    }).catch(function () { return false; });
  }

  // 钩住 localStorage 写入，游戏一存档就排队上传
  (function hook() {
    var rawSet = Storage.prototype.setItem;
    Storage.prototype.setItem = function (k, v) {
      rawSet.call(this, k, v);
      if (this === window.localStorage && k !== AUTH_KEY && k !== META_KEY) schedule();
    };
    var rawRemove = Storage.prototype.removeItem;
    Storage.prototype.removeItem = function (k) {
      rawRemove.call(this, k);
      if (this === window.localStorage && k !== AUTH_KEY && k !== META_KEY) schedule();
    };
  })();

  // 退出/切后台前尽量把最后一次写完
  window.addEventListener("pagehide", function () { push(); });
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "hidden") push();
  });

  window.CloudSave = {
    status: function () {
      return { api: API, loggedIn: !!token(), rev: rev, meta: meta() };
    },
    sync: function () { return push(true); },
    restore: restore,
    snapshot: snapshot
  };

  restore();
  console.log("[cloud-save] 已挂载 ·", API);
})();
