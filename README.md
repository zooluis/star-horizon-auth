# 星之地平线 · 账号与云存档后端

给《星之地平线》官网接 Google / Facebook 登录与云存档的服务端。**零依赖**，只用 Node 18+ 内置模块，`node server.mjs` 就能跑。

- 自动部署与自动存档的完整步骤见 **[DEPLOY.md](./DEPLOY.md)**
- 环境变量清单见 **[.env.example](./.env.example)**
- 游戏端自动存档脚本见 **[game-bridge/cloud-save.js](./game-bridge/cloud-save.js)**

## 登录链路

```
浏览器                       后端                           Google / Meta
  │  GET /auth/google/start    │                                  │
  ├───────────────────────────►│  302 + state Cookie              │
  │◄───────────────────────────┤                                  │
  │  跳到授权页 ─────────────────────────────────────────────────► │
  │                             │◄────── code（服务端换 token）─────┤
  │  302 回官网 ?login=<一次性码>│                                  │
  ├───────────────────────────►│                                  │
  │  POST /api/auth/exchange    │  校验码 → 签发 Bearer token      │
  │◄───────────────────────────┤                                  │
  │  之后带 Authorization: Bearer <token> 调 /api/me、/api/save     │
```

**为什么不用 Cookie 存会话**：官网在 `*.doubao.link`，接口在另一个域名，属于第三方 Cookie，Safari 和 Chrome 都会拦。所以登录完成后后端只回一个 60 秒有效的一次性码，前端拿它换 Bearer token 存本地。

## 本地跑起来

```bash
cp .env.example .env          # 填 PUBLIC_BASE_URL / SITE_URL / SESSION_SECRET
npm start
curl http://127.0.0.1:8787/api/health
```

没有平台凭据时用 `DEV_LOGIN=1` 直登联调：

```bash
curl "http://127.0.0.1:8787/auth/dev/login?name=测试员"
# {"loginCode":"...","user":{...}}
curl -X POST http://127.0.0.1:8787/api/auth/exchange \
  -H 'Content-Type: application/json' -d '{"code":"<上面的 loginCode>"}'
# {"token":"...","user":{...},"expiresIn":2592000}
```

## 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/health` | 健康检查，返回已启用的登录方式 |
| GET | `/auth/google/start` | 302 到 Google 授权页（`?return=` 指定回跳） |
| GET | `/auth/facebook/start` | 302 到 Facebook 授权页 |
| GET | `/auth/{google,facebook}/callback` | 服务端换 token、取资料、签发一次性码 |
| POST | `/api/auth/exchange` | `{code}` → `{token, user, expiresIn}`，码只能用一次 |
| POST | `/api/auth/guest` | `{name}` → 匿名账号 + token |
| GET | `/api/me` | 当前用户（需 Bearer） |
| GET | `/api/save` | 读云存档 `{rev, updatedAt, payload}` |
| PUT | `/api/save` | 写云存档 `{payload, rev}`；`rev` 不匹配回 409 |
| POST | `/auth/logout` | 客户端丢弃 token 即可 |

存档采用乐观锁：带上读到的 `rev`，服务器 `rev` 已变就回 409，前端应拉最新版本合并后再写。

## 测试

```bash
node scripts/smoke.mjs     # 17 项：登录链路 / 鉴权 / 存档 rev / 413 / CORS / 404
```

CI 在每次 push 跑同一套（见 `.github/workflows/ci.yml`）。

## Google 凭据

1. <https://console.cloud.google.com/> → 新建项目
2. 「API 和服务」→「OAuth 同意屏幕」→ External → 填应用名与开发者邮箱
3. 「凭据」→「创建凭据」→「OAuth 客户端 ID」→ **Web 应用**
4. 「已获授权的重定向 URI」填 `<PUBLIC_BASE_URL>/auth/google/callback`
5. Client ID / Secret 写进 `.env`

## Facebook 凭据

1. <https://developers.facebook.com/apps/> → 创建应用 → **消费者**
2. 添加产品「Facebook 登录」→ 设置 → 「有效 OAuth 重定向 URI」填 `<PUBLIC_BASE_URL>/auth/facebook/callback`
3. 「设置 → 基本」拿应用编号 / 应用密钥
4. 上线前把应用从「开发」切到「上线」

> Facebook 的 email 只在用户同意且应用通过审核后返回，拿不到时存空字符串，不影响登录。

## 存储与扩展

当前用单个 JSON 文件（`data/db.json`），原子写 + 串行队列，够几千人用。扩容顺序：

1. 用户表 / 存档表换 SQLite 或 Postgres
2. 会话改 Redis，支持多实例
3. 存档加历史版本表

`upsertUser` / 读存档 / 写存档 三处就是全部存储耦合点，换库只动这三处。

## 安全清单

- [x] `client_secret` 只在服务端，永不进前端
- [x] OAuth `state` 双重校验（Cookie 内签名 + 回跳参数比对）
- [x] 一次性登录码 60 秒过期、用完即删
- [x] Bearer token HMAC 签名 + 过期校验，篡改即 401
- [x] CORS 白名单只放 `SITE_URL` 与 `ALLOW_ORIGINS`
- [x] 请求体大小限制（存档 512 KB、登录 4 KB）
- [x] 按 IP / 用户限流
- [x] 响应 `no-store`、`nosniff`
- [ ] 生产再加：HTTPS 强制、WAF、`data/` 每日快照

## 已知限制

- 一次性码与限流计数在内存，多实例需挪到 Redis
- 没有账号绑定（同一人在 Google / Facebook 会被记成两个账号）
- 存档只保留最新一份，没有历史版本
- 没有排行榜 / 好友接口，只预留了用户体系

## License

MIT
