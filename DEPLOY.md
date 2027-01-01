# 自动部署 & 自动存档

两部分：**代码推上去就自动上线**（GitHub Actions），**游戏存档自动同步到云端**（cloud-save.js）。

---

## 一、自动部署

- `.github/workflows/ci.yml`：每次 push 跑「语法检查 → 17 项冒烟测试 → Docker 构建」
- `.github/workflows/deploy.yml`：main 分支 push 后「构建镜像推 GHCR → SSH 到服务器拉取重启 → 健康检查」

### 服务器侧准备（一次性，10 分钟）

```bash
mkdir -p ~/star-horizon-auth && cd ~/star-horizon-auth
# 把仓库里的 deploy/docker-compose.prod.yml 拷过来，改名 docker-compose.yml
# 再放一份 .env（PUBLIC_BASE_URL / SITE_URL / SESSION_SECRET / 两个平台密钥）

echo "<有 read:packages 的 PAT>" | docker login ghcr.io -u <用户名> --password-stdin
docker compose up -d
curl -fsS http://127.0.0.1:8787/api/health
```

### 仓库侧配置（一次性）

Settings → **Secrets and variables → Actions**：

| 类型 | 名称 | 值 |
|---|---|---|
| Secret | `SSH_HOST` | 服务器 IP 或域名 |
| Secret | `SSH_USER` | 登录用户，如 `ubuntu` |
| Secret | `SSH_KEY` | 私钥全文 |
| Secret | `SSH_PORT` | SSH 端口，默认 22，可省 |
| Secret | `GHCR_TOKEN` | 有 `read:packages` 的 PAT |
| Variable | `DEPLOY_ENABLED` | `true` —— **不设就只跑 CI，不部署** |
| Variable | `DEPLOY_PATH` | `~/star-horizon-auth` |
| Variable | `HEALTH_URL` | `https://api.your-domain.com` |

配好之后：push 到 main 自动上线；想手动发一次去 Actions → Deploy → Run workflow。

> `DEPLOY_ENABLED` 默认关闭，是因为没有服务器凭据时自动部署必然失败。保持关闭，CI 永远绿。

### 换成托管平台

| 平台 | 做法 |
|---|---|
| **Render** | 新建 Blueprint 指向本仓库（`render.yaml` 已备好），填 4 个 `sync: false` 变量 |
| **Fly.io** | `fly launch --no-deploy` → `fly secrets set ...` → `fly deploy` |
| **Railway** | 新建项目 → Deploy from GitHub repo，挂 Volume 到 `/app/data` |

> 免费实例的文件系统是临时的，**必须挂持久卷**，否则重启丢用户和存档。

---

## 二、自动存档（云存档桥）

`game-bridge/cloud-save.js`。**不改游戏代码**，只在 `index.html` 加一行：

```html
<script src="js/cloud-save.js" data-api="https://api.your-domain.com"></script>
```

放在 `game.js` 之后。

### 怎么工作

1. **钩住写入**：改写 `Storage.prototype.setItem`，游戏一存盘就进 1.5 秒防抖队列
2. **整包上传**：把 localStorage 里所有游戏键打包成 `{files, savedAt}`，PUT 到 `/api/save`
3. **冲突合并**：收到 409 就拉远端，两边按键合并（同键取更长的那份，存档通常单调变大），再带新 `rev` 写回
4. **新设备恢复**：登录后若本地键数少于云端且本地无进度，灌入云端存档并重载一次（`sessionStorage` 标记防死循环）
5. **不偷跑**：没登录、离线、存档超 480 KB 时直接跳过

### 调试

```js
CloudSave.status()   // {api, loggedIn, rev, meta}
CloudSave.sync()     // 立即同步一次
CloudSave.snapshot() // 看当前会被上传的内容
```

### 边界

- **只同步 localStorage**。如果游戏把存档放 IndexedDB，要改 `snapshot()`
- **没有逐键冲突时间戳**，靠「取更长的那份」兜底；要精确合并得让游戏给每个键打 `updatedAt`
- **480 KB 上限**对应后端 512 KB，超了跳过并 warn，不会截断上传
- 首次挂载若云端有档、本地为空，会重载一次页面

---

## 三、本地复现 CI

```bash
node --check server.mjs
node scripts/smoke.mjs        # 17 项，全绿才算过
docker build -t star-horizon-auth:local .
```
