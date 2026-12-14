# Vaultwarden → Cloudflare Workers 迁移分析

> 分析日期: 2026-06-02
> 目标: 评估将 Vaultwarden 移植到 Cloudflare Workers 的可行性

## 1. Cloudflare Workers 技术限制

### 1.1 运行时限制

| 限制 | 说明 | 对 Vaultwarden 的影响 |
|------|------|----------------------|
| CPU 时间 | 30s (免费), 30s (付费), 可扩展到 30 分钟 | 大数据同步/导入可能超时 |
| 内存 | 128MB (免费), 可扩展到 2GB | 加密操作可能内存不足 |
| 请求大小 | 100MB (付费) | 附件上传可能超限 |
| 响应大小 | 50MB (付费) | 大量数据导出可能超限 |
| 持久连接 | 不支持长期 WebSocket | 需要 Durable Objects |
| 文件系统 | 无 | 无法使用 SQLite、本地存储 |
| TCP 连接 | 不支持 | 无法直接连接 SMTP、LDAP |
| Node.js API | 不完整 | 部分 Rust WASM 可能不兼容 |
| 状态 | 无状态 | 需要外部存储状态 |

### 1.2 Workers 生态服务

| 服务 | 说明 | 用途 |
|------|------|------|
| D1 | SQLite 数据库 | 替代 MySQL/PostgreSQL |
| R2 | 对象存储 | 替代 S3/本地存储 |
| KV | 键值存储 | 缓存、配置、会话 |
| Durable Objects | 有状态对象 | WebSocket、速率限制 |
| Queues | 消息队列 | 异步任务 |
| Cron Triggers | 定时触发器 | 定时任务 |
| Hyperdrive | 数据库连接池 | 连接 PostgreSQL |
| Email Workers | 邮件发送 | 替代 SMTP |
| AI | AI 服务 | 可选增强 |

---

## 2. 核心迁移挑战

### 2.1 数据库迁移

**当前方案**: Diesel ORM + r2d2 连接池 (SQLite/MySQL/PostgreSQL)

**迁移方案**: Cloudflare D1 (SQLite 兼容)

**挑战**:
- Diesel ORM 不支持 D1, 需要替换为 D1 API 或 Drizzle ORM
- r2d2 连接池在无状态 Worker 中不适用
- 数据库迁移需要使用 wrangler CLI
- 56 个 SQLite 迁移文件需要转换

**建议**:
```
┌─────────────────────────────────────────────────────────────┐
│  Diesel ORM  →  Drizzle ORM (TypeScript)  或  原生 SQL     │
│  r2d2 连接池  →  D1 内置连接管理                           │
│  迁移文件    →  wrangler d1 migrations                      │
└─────────────────────────────────────────────────────────────┘
```

**实现步骤**:
1. 将 Diesel schema 转换为 D1 schema
2. 使用 Drizzle ORM 替代 Diesel
3. 重写所有数据库查询为 Drizzle 语法
4. 转换迁移文件为 D1 格式
5. 测试数据一致性

### 2.2 WebSocket 通知

**当前方案**: Rocket WebSocket + DashMap 连接管理

**迁移方案**: Durable Objects

**挑战**:
- Workers 不支持持久 WebSocket 连接
- 需要 Durable Objects 维护用户连接状态
- MessagePack 编码需要 WASM 或手动实现
- 连接生命周期管理需要重写

**建议**:
```
┌─────────────────────────────────────────────────────────────┐
│  DashMap 连接管理  →  Durable Objects 状态管理              │
│  rocket_ws        →  Durable Objects WebSocket API         │
│  MessagePack      →  JSON 或手动 MessagePack 实现          │
└─────────────────────────────────────────────────────────────┘
```

**实现步骤**:
1. 创建 Notification Durable Object
2. 实现用户连接注册/注销
3. 实现消息广播逻辑
4. 处理连接断开和重连
5. 集成到主 Worker

### 2.3 文件存储

**当前方案**: Apache OpenDAL (本地文件系统 + S3)

**迁移方案**: Cloudflare R2

**挑战**:
- OpenDAL 需要替换为 R2 API
- 附件上传需要预签名 URL
- 文件下载需要流式传输
- 图标缓存需要使用 KV

**建议**:
```
┌─────────────────────────────────────────────────────────────┐
│  OpenDAL          →  R2 API                               │
│  本地文件存储      →  R2 存储桶                            │
│  附件上传          →  R2 预签名 URL                        │
│  图标缓存          →  KV 缓存                              │
│  RSA 密钥文件      →  KV 或 Env 加密变量                  │
└─────────────────────────────────────────────────────────────┘
```

**实现步骤**:
1. 创建 R2 存储桶
2. 实现 R2 操作封装
3. 修改附件上传/下载逻辑
4. 实现预签名 URL 生成
5. 迁移图标缓存到 KV

### 2.4 邮件服务

**当前方案**: lettre SMTP/Sendmail

**迁移方案**: Cloudflare Email Workers 或第三方服务 (Resend, Mailchannels)

**挑战**:
- Workers 无法直接连接 SMTP 服务器
- Sendmail 命令无法执行
- OAuth2 XOAUTH2 需要适配
- 30+ 邮件模板需要迁移

**建议**:
```
┌─────────────────────────────────────────────────────────────┐
│  lettre SMTP     →  Resend API 或 Email Workers            │
│  Sendmail        →  不适用, 移除                           │
│  OAuth2 XOAUTH2  →  Resend OAuth2 或 API Key              │
│  邮件模板        →  保持不变, 通过 API 发送               │
└─────────────────────────────────────────────────────────────┘
```

**实现步骤**:
1. 选择邮件服务 (推荐 Resend)
2. 创建邮件发送封装
3. 迁移 30+ 邮件模板
4. 实现 OAuth2 认证 (如需要)
5. 测试邮件发送

### 2.5 密码哈希

**当前方案**: Argon2id (argon2 crate)

**迁移方案**: WASM 版本 或 外部服务

**挑战**:
- Workers 不支持原生 Argon2id
- WASM 版本可能性能不佳
- CPU 时间限制可能影响哈希计算

**建议**:
```
┌─────────────────────────────────────────────────────────────┐
│  argon2 crate    →  argon2-wasm 或 专用微服务             │
│  性能优化        →  调整参数, 使用 Workers 性能优化       │
│  验证逻辑        →  保持不变                              │
└─────────────────────────────────────────────────────────────┘
```

**实现步骤**:
1. 评估 argon2-wasm 性能
2. 如果性能不足, 创建专用微服务
3. 实现 WASM 封装
4. 优化参数以适应 Worker 限制
5. 测试性能和安全性

### 2.6 WebAuthn/FIDO2

**当前方案**: webauthn-rs

**迁移方案**: 需要评估 WASM 兼容性

**挑战**:
- webauthn-rs 依赖可能不兼容 WASM
- 需要 WebCrypto API 替代
- 浏览器兼容性需要验证

**建议**:
```
┌─────────────────────────────────────────────────────────────┐
│  webauthn-rs     →  WebAuthn 标准库 或 手动实现           │
│  WebCrypto       →  Workers 内置 WebCrypto API            │
│  浏览器兼容      →  使用标准 WebAuthn API                 │
└─────────────────────────────────────────────────────────────┘
```

### 2.7 速率限制

**当前方案**: governor crate (内存)

**迁移方案**: Durable Objects 或 KV

**挑战**:
- Workers 无状态, 无法使用内存限速
- 需要外部存储限速状态
- 分布式限速需要考虑一致性

**建议**:
```
┌─────────────────────────────────────────────────────────────┐
│  governor crate  →  Durable Objects (精确) 或 KV (近似)   │
│  登录限速        →  Durable Objects per-IP                │
│  管理限速        →  Durable Objects per-IP                │
└─────────────────────────────────────────────────────────────┘
```

---

## 3. 框架迁移

### 3.1 Web 框架替换

**当前方案**: Rocket 0.5.1

**迁移方案**: Hono (推荐) 或 itty-router

**对比**:

| 特性 | Rocket | Hono | itty-router |
|------|--------|------|-------------|
| 性能 | 高 | 高 | 高 |
| TypeScript | ❌ | ✅ | ✅ |
| Workers 支持 | ❌ | ✅ | ✅ |
| 中间件 | ✅ | ✅ | ✅ |
| 路由 | ✅ | ✅ | ✅ |
| 请求守卫 | ✅ | ⚠️ | ⚠️ |
| WebSocket | ✅ | ✅ | ❌ |

**推荐**: Hono
- 原生 Workers 支持
- TypeScript 支持
- 丰富的中间件生态
- WebSocket 支持 (配合 Durable Objects)

**迁移策略**:
```
┌─────────────────────────────────────────────────────────────┐
│  Rocket 路由     →  Hono 路由                              │
│  Rocket Guards   →  Hono Middleware                        │
│  Rocket Request  →  Hono Context                          │
│  Rocket Response →  Hono Response                         │
│  rocket_ws       →  Durable Objects WebSocket              │
└─────────────────────────────────────────────────────────────┘
```

### 3.2 ORM 替换

**当前方案**: Diesel 2.3.9

**迁移方案**: Drizzle ORM (推荐) 或 原生 SQL

**对比**:

| 特性 | Diesel | Drizzle | 原生 SQL |
|------|--------|---------|----------|
| 类型安全 | ✅ | ✅ | ❌ |
| 迁移支持 | ✅ | ✅ | ⚠️ |
| D1 支持 | ❌ | ✅ | ✅ |
| 学习曲线 | 中 | 低 | 高 |
| 性能 | 高 | 高 | 高 |

**推荐**: Drizzle ORM
- 原生 D1 支持
- TypeScript 类型安全
- 类似 Diesel 的 API 设计
- 良好的迁移支持

---

## 4. 认证系统迁移

### 4.1 JWT 实现

**当前方案**: jsonwebtoken crate (RSA-2048)

**迁移方案**: jose 或手动实现 (WebCrypto API)

**实现**:
```typescript
// 使用 WebCrypto API 替代 RSA 实现
const keyPair = await crypto.subtle.generateKey(
  { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
  true,
  ['sign', 'verify']
)

// JWT 签发
async function signJWT(payload: object, privateKey: CryptoKey): Promise<string> {
  const header = { alg: 'RS256', typ: 'JWT' }
  const encoder = new TextEncoder()
  const headerB64 = btoa(JSON.stringify(header))
  const payloadB64 = btoa(JSON.stringify(payload))
  const data = `${headerB64}.${payloadB64}`
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', privateKey, encoder.encode(data))
  return `${data}.${btoa(String.fromCharCode(...new Uint8Array(signature)))}`
}
```

### 4.2 密钥管理

**当前方案**: RSA 密钥文件存储在数据目录

**迁移方案**: KV 或 Env 加密变量

**建议**:
- 首次启动时生成密钥对
- 存储到 KV (加密)
- 后续请求从 KV 读取
- 支持密钥轮换

---

## 5. 定时任务迁移

### 5.1 任务映射

| 当前任务 | Workers 方案 | 频率 |
|----------|-------------|------|
| Send 清理 | Cron Trigger | `0 * * * *` |
| 垃圾桶清理 | Cron Trigger | `0 0 * * *` |
| 不完整 2FA 通知 | Cron Trigger | `* * * * *` |
| 紧急访问提醒 | Cron Trigger | `0 * * * *` |
| 事件清理 | Cron Trigger | `0 0 * * *` |
| 认证请求清理 | Cron Trigger | `* * * * *` |
| Duo 上下文清理 | Cron Trigger | `* * * * *` |
| SSO 清理 | Cron Trigger | `0 0 * * *` |

### 5.2 实现示例

```typescript
// wrangler.toml
[triggers]
crons = [
  "0 * * * *",   // 每小时: Send 清理, 紧急访问提醒
  "0 0 * * *",   // 每天: 垃圾桶清理, 事件清理, SSO 清理
  "* * * * *"    // 每分钟: 不完整 2FA 通知, 认证请求清理, Duo 上下文清理
]

// Worker 中处理 Cron
export default {
  async scheduled(event, env, ctx) {
    const cron = event.cron
    if (cron === '0 * * * *') {
      await purgeSends(env)
      await remindEmergencyAccess(env)
    } else if (cron === '0 0 * * *') {
      await purgeTrash(env)
      await cleanupEvents(env)
      await cleanupSSOAuth(env)
    } else if (cron === '* * * * *') {
      await notifyIncomplete2FA(env)
      await purgeAuthRequests(env)
      await cleanupDuoContexts(env)
    }
  }
}
```

---

## 6. 存储迁移

### 6.1 数据存储映射

| 当前存储 | Workers 方案 | 用途 |
|----------|-------------|------|
| SQLite 数据库 | D1 | 用户、密码库、组织等数据 |
| 本地文件附件 | R2 | 用户附件 |
| Send 文件 | R2 | Send 文件 |
| 图标缓存 | KV | 网站图标缓存 |
| RSA 密钥 | KV | JWT 签名密钥 |
| 配置文件 | KV 或 Env | 运行时配置 |

### 6.2 R2 存储桶设计

```
vaultwarden-r2/
├── attachments/
│   └── {user_id}/
│       └── {cipher_id}/
│           └── {filename}
├── sends/
│   └── {send_id}
│       └── {filename}
└── icons/
    └── {domain}
        └── favicon.ico
```

---

## 7. 部署架构

### 7.1 推荐架构

```
┌─────────────────────────────────────────────────────────────────┐
│                        Cloudflare Network                       │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────┐        │
│  │   Worker    │    │   Worker    │    │   Worker    │        │
│  │   (API)     │    │   (Admin)   │    │   (Icons)   │        │
│  └──────┬──────┘    └──────┬──────┘    └──────┬──────┘        │
│         │                  │                  │                 │
│         ▼                  ▼                  ▼                 │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────┐        │
│  │     D1      │    │     KV      │    │     R2      │        │
│  │  (Database) │    │   (Cache)   │    │  (Storage)  │        │
│  └─────────────┘    └─────────────┘    └─────────────┘        │
│                                                                 │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────┐        │
│  │  Durable    │    │   Cron      │    │   Queues    │        │
│  │  Objects    │    │  Triggers   │    │             │        │
│  │ (WebSocket) │    │  (Jobs)     │    │ (Async)     │        │
│  └─────────────┘    └─────────────┘    └─────────────┘        │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

### 7.2 wrangler.toml 配置示例

```toml
name = "vaultwarden"
main = "src/index.ts"
compatibility_date = "2026-06-02"
compatibility_flags = ["nodejs_compat"]

[vars]
DOMAIN = "https://vault.example.com"

# D1 数据库
[[d1_databases]]
binding = "DB"
database_name = "vaultwarden-db"
database_id = "xxx"

# R2 存储
[[r2_buckets]]
binding = "R2"
bucket_name = "vaultwarden-storage"

# KV 命名空间
[[kv_namespaces]]
binding = "KV"
id = "xxx"
preview_id = "xxx"

# Durable Objects
[[durable_objects.bindings]]
name = "NOTIFICATIONS"
class_name = "NotificationDO"

[[migrations]]
tag = "v1"
new_classes = ["NotificationDO"]

# Cron Triggers
[triggers]
crons = ["0 * * * *", "0 0 * * *", "* * * * *"]

# 队列
[[queues.producers]]
binding = "QUEUE"
queue_name = "async-tasks"

[[queues.consumers]]
queue_name = "async-tasks"
max_retries = 3
```

---

## 8. 性能考虑

### 8.1 Cold Start 优化

- 使用 Workers Bundler 优化打包
- 最小化依赖
- 使用边缘缓存 (KV)
- 预热常用查询

### 8.2 内存优化

- 流式处理大文件
- 分页查询
- 避免一次性加载所有数据
- 使用 R2 流式下载

### 8.3 CPU 时间优化

- 数据库查询优化
- 索引优化
- 缓存热点数据
- 异步处理耗时任务

---

## 9. 安全考虑

### 9.1 数据安全

- D1 数据加密 (透明)
- R2 服务器端加密
- KV 值加密 (敏感数据)
- Env 变量加密

### 9.2 传输安全

- 强制 HTTPS
- HSTS 头
- CSP 头
- CORS 配置

### 9.3 认证安全

- JWT 签名验证
- 令牌过期管理
- 设备绑定
- IP 限制 (可选)

---

## 10. 迁移路线图

### Phase 1: 核心功能 (4-6 周)

- [ ] 项目初始化 (Hono + TypeScript)
- [ ] D1 数据库 Schema
- [ ] 用户认证 (JWT)
- [ ] 密码库 CRUD
- [ ] 基本 API 路由

### Phase 2: 关键功能 (4-6 周)

- [ ] 组织管理
- [ ] Bitwarden Send
- [ ] 两步验证
- [ ] 文件存储 (R2)
- [ ] 邮件服务

### Phase 3: 高级功能 (4-6 周)

- [ ] WebSocket 通知 (Durable Objects)
- [ ] 紧急访问
- [ ] 事件日志
- [ ] 管理面板
- [ ] 定时任务 (Cron Triggers)

### Phase 4: 优化和测试 (2-4 周)

- [ ] 性能优化
- [ ] 安全审计
- [ ] 客户端兼容性测试
- [ ] 文档编写
- [ ] 部署脚本

---

## 11. 风险评估

| 风险 | 影响 | 概率 | 缓解措施 |
|------|------|------|----------|
| WASM 兼容性问题 | 高 | 中 | 提前评估, 准备替代方案 |
| 性能不达标 | 高 | 中 | 性能测试, 优化策略 |
| 客户端不兼容 | 高 | 低 | 严格遵循 Bitwarden API |
| 数据迁移困难 | 中 | 高 | 设计迁移工具 |
| Workers 限制 | 中 | 低 | 了解限制, 合理设计 |

---

## 12. 结论

### 可行性评估: ⚠️ 有条件可行

**优势**:
- Workers 边缘计算性能优秀
- D1/R2/KV 生态完善
- 全球分布式部署
- 无需服务器维护
- 自动扩展

**挑战**:
- 需要完全重写 (Rust → TypeScript)
- WebSocket 需要 Durable Objects
- 密码哈希需要 WASM
- 部分功能可能不兼容

**建议**:
1. 先实现核心功能 (MVP)
2. 验证客户端兼容性
3. 逐步添加高级功能
4. 性能测试和优化

**预计工作量**: 14-20 周 (全职开发)

**推荐技术栈**:
- Hono (Web 框架)
- Drizzle ORM (数据库)
- D1 (数据库)
- R2 (存储)
- KV (缓存)
- Durable Objects (WebSocket)
- Cron Triggers (定时任务)
