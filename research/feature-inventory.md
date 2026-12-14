# Vaultwarden 功能清单 - Cloudflare Workers 移植评估

> 分析日期: 2026-06-02
> 评估标准:
> - ✅ 适合移植 (可直接或少量修改移植)
> - ⚠️ 需要改造 (需要适配 Worker 运行时)
> - ❌ 不适合移植 (技术限制或不适合 Serverless)
> - 🔄 可用替代方案 (用 Workers 生态替代)

## 评分说明

| 符号 | 含义 | 说明 |
|------|------|------|
| ✅ | 适合 | 可直接移植或少量修改 |
| ⚠️ | 需改造 | 需要适配 Worker 运行时限制 |
| ❌ | 不适合 | 受 Worker 技术限制 |
| 🔄 | 有替代 | 可用 Workers 生态服务替代 |

---

## 1. 核心 API 端点

### 1.1 账户管理 (`/api/accounts/`)

| 功能 | 文件 | 说明 | 适合度 | 备注 |
|------|------|------|--------|------|
| 获取用户资料 | `accounts.rs` | GET profile | ✅ | 标准 CRUD |
| 更新用户资料 | `accounts.rs` | PUT profile | ✅ | 标准 CRUD |
| 更新头像 | `accounts.rs` | PUT avatar | ⚠️ | 需要存储适配 |
| 获取公钥 | `accounts.rs` | GET public_keys | ✅ | 纯 API |
| 提交密钥 | `accounts.rs` | POST keys | ✅ | 纯 API |
| 修改密码 | `accounts.rs` | POST password | ✅ | 纯 API |
| 修改 KDF 设置 | `accounts.rs` | POST kdf | ✅ | 纯 API |
| 轮换密钥 | `accounts.rs` | POST rotatekey | ✅ | 纯 API |
| 修改邮箱 | `accounts.rs` | POST email | ⚠️ | 需要邮件服务集成 |
| 验证邮箱 | `accounts.rs` | POST verify_email | ⚠️ | 需要邮件服务集成 |
| 删除账户 | `accounts.rs` | POST delete_account | ✅ | 纯 API |
| 密码提示 | `accounts.rs` | POST password_hint | ⚠️ | 需要邮件服务集成 |
| 预登录 | `accounts.rs` | POST prelogin | ✅ | 返回 KDF 参数 |
| API 密钥登录 | `accounts.rs` | POST api_key | ✅ | 纯 API |
| 已知设备检查 | `accounts.rs` | GET known_device | ✅ | 纯 API |
| 设备列表 | `accounts.rs` | GET all_devices | ✅ | 纯 API |
| 认证请求 | `accounts.rs` | POST/GET auth_request | ✅ | 纯 API |
| 待处理认证请求 | `accounts.rs` | GET auth_requests_pending | ✅ | 纯 API |
| 任务列表 | `accounts.rs` | GET tasks | ✅ | 纯 API |

### 1.2 密码库条目 (`/api/ciphers/`)

| 功能 | 文件 | 说明 | 适合度 | 备注 |
|------|------|------|--------|------|
| 创建条目 | `ciphers.rs` | POST create | ✅ | 标准 CRUD |
| 获取条目 | `ciphers.rs` | GET/{id} | ✅ | 标准 CRUD |
| 更新条目 | `ciphers.rs` | PUT/{id} | ✅ | 标准 CRUD |
| 删除条目 | `ciphers.rs` | DELETE/{id} | ✅ | 标准 CRUD |
| 同步条目 | `ciphers.rs` | GET sync | ✅ | 纯 API |
| 导入数据 | `ciphers.rs` | POST import | ⚠️ | 大数据量, 需要优化 |
| 导出数据 | `ciphers.rs` | GET export | ⚠️ | 大数据量, 需要优化 |
| 附件上传 v1 | `ciphers.rs` | POST attachment | ⚠️ | 需要存储适配 |
| 附件上传 v2 | `ciphers.rs` | POST attachment/v2 | ⚠️ | 需要存储适配 |
| 下载附件 | `ciphers.rs` | GET attachment | ⚠️ | 需要存储适配 |
| 删除附件 | `ciphers.rs` | DELETE attachment | ✅ | 标准 CRUD |
| 共享条目 | `ciphers.rs` | POST share | ✅ | 纯 API |
| 移动到文件夹 | `ciphers.rs` | POST move | ✅ | 纯 API |
| 归档/取消归档 | `ciphers.rs` | PUT archive | ✅ | 纯 API |
| 恢复 | `ciphers.rs` | PUT restore | ✅ | 纯 API |
| 清空垃圾桶 | `ciphers.rs` | DELETE purge | ✅ | 纯 API |
| 管理收藏 | `ciphers.rs` | POST favorite | ✅ | 纯 API |
| 管理集合 | `ciphers.rs` | PUT/{id}/collections | ✅ | 纯 API |

### 1.3 组织 (`/api/organizations/`)

| 功能 | 文件 | 说明 | 适合度 | 备注 |
|------|------|------|--------|------|
| 创建组织 | `organizations.rs` | POST create | ✅ | 标准 CRUD |
| 获取组织 | `organizations.rs` | GET/{id} | ✅ | 标准 CRUD |
| 更新组织 | `organizations.rs` | PUT/{id} | ✅ | 标准 CRUD |
| 删除组织 | `organizations.rs` | DELETE/{id} | ✅ | 标准 CRUD |
| 邀请成员 | `organizations.rs` | POST invite | ⚠️ | 需要邮件服务 |
| 确认成员 | `organizations.rs` | POST confirm | ✅ | 纯 API |
| 撤销成员 | `organizations.rs` | POST revoke | ✅ | 纯 API |
| 恢复成员 | `organizations.rs` | POST restore | ✅ | 纯 API |
| 获取成员 | `organizations.rs` | GET members | ✅ | 纯 API |
| 更新成员 | `organizations.rs` | PUT members | ✅ | 纯 API |
| 集合管理 | `organizations.rs` | CRUD collections | ✅ | 标准 CRUD |
| 分组管理 | `organizations.rs` | CRUD groups | ✅ | 标准 CRUD (Beta) |
| 组织策略 | `organizations.rs` | CRUD policies | ✅ | 标准 CRUD |
| API 密钥 | `organizations.rs` | CRUD api_key | ✅ | 纯 API |
| LDAP 导入 | `public.rs` | POST import | ⚠️ | 需要外部 LDAP 访问 |
| 组织导出 | `organizations.rs` | GET export | ⚠️ | 大数据量 |

### 1.4 Bitwarden Send (`/api/sends/`)

| 功能 | 文件 | 说明 | 适合度 | 备注 |
|------|------|------|--------|------|
| 创建 Send | `sends.rs` | POST create | ✅ | 标准 CRUD |
| 获取 Send | `sends.rs` | GET/{id} | ✅ | 标准 CRUD |
| 更新 Send | `sends.rs` | PUT/{id} | ✅ | 标准 CRUD |
| 删除 Send | `sends.rs` | DELETE/{id} | ✅ | 标准 CRUD |
| 访问 Send | `sends.rs` | GET access | ✅ | 公开端点 |
| 下载 Send | `sends.rs` | GET download | ⚠️ | 需要存储适配 |
| 上传 Send 文件 | `sends.rs` | POST file | ⚠️ | 需要存储适配 |
| 移除密码 | `sends.rs` | DELETE password | ✅ | 纯 API |
| 清空 Send | `sends.rs` | DELETE purge | ✅ | 纯 API |

### 1.5 紧急访问 (`/api/emergency-access/`)

| 功能 | 文件 | 说明 | 适合度 | 备注 |
|------|------|------|--------|------|
| 邀请紧急联系人 | `emergency_access.rs` | POST invite | ⚠️ | 需要邮件服务 |
| 确认紧急访问 | `emergency_access.rs` | POST confirm | ✅ | 纯 API |
| 发起恢复 | `emergency_access.rs` | POST initiate | ✅ | 纯 API |
| 批准恢复 | `emergency_access.rs` | POST approve | ✅ | 纯 API |
| 拒绝恢复 | `emergency_access.rs` | POST reject | ✅ | 纯 API |
| 接管账户 | `emergency_access.rs` | POST takeover | ✅ | 纯 API |
| 查看账户 | `emergency_access.rs` | GET view | ✅ | 纯 API |
| 获取列表 | `emergency_access.rs` | GET list | ✅ | 纯 API |
| 更新紧急访问 | `emergency_access.rs` | PUT/{id} | ✅ | 纯 API |

### 1.6 两步验证 (`/api/two-factor/`)

| 功能 | 文件 | 说明 | 适合度 | 备注 |
|------|------|------|--------|------|
| TOTP 认证器 | `authenticator.rs` | 启用/禁用/验证 | ✅ | 纯算法 |
| WebAuthn/FIDO2 | `webauthn.rs` | 注册/验证 | ⚠️ | 需要 WebAuthn 库支持 |
| YubiKey OTP | `yubikey.rs` | 验证 | ⚠️ | 需要外部 API 调用 |
| Duo (iframe) | `duo.rs` | 集成 | ⚠️ | 旧模式, 需要适配 |
| Duo (OIDC) | `duo_oidc.rs` | 集成 | ⚠️ | 需要 OAuth2 流程 |
| Email 2FA | `email.rs` | 启用/禁用/验证 | ⚠️ | 需要邮件服务 |
| 恢复代码 | `mod.rs` | 生成/使用 | ✅ | 纯算法 |

### 1.7 SSO/OIDC (`/sso.rs`, `/sso_client.rs`)

| 功能 | 文件 | 说明 | 适合度 | 备注 |
|------|------|------|--------|------|
| OIDC 发现 | `sso.rs` | 配置发现 | ⚠️ | 需要 HTTP 调用 |
| 授权码流程 | `sso.rs` | 授权码交换 | ⚠️ | 需要 HTTP 调用 |
| PKCE 支持 | `sso.rs` | PKCE 验证 | ✅ | 纯算法 |
| 令牌刷新 | `sso_client.rs` | 刷新令牌 | ⚠️ | 需要 HTTP 调用 |

---

## 2. 认证系统

### 2.1 JWT 令牌 (`/auth.rs`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| RSA 密钥对生成 | RSA-2048 密钥生成 | ⚠️ | Worker 无文件系统, 需要外部存储 |
| JWT 签发 | RS256 签发 | ✅ | 可用 WebCrypto API |
| JWT 验证 | RS256 验证 | ✅ | 可用 WebCrypto API |
| 多种令牌类型 | 登录/邀请/紧急访问等 | ✅ | 纯算法 |
| 令牌过期管理 | 可配置过期时间 | ✅ | 纯逻辑 |

### 2.2 请求守卫 (Rocket Guards)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| Headers 守卫 | Bearer token 验证 | ⚠️ | 需要适配到 Hono/itty-router |
| Admin 守卫 | 管理员权限检查 | ⚠️ | 需要适配 |
| OrgMember 守卫 | 组织成员权限检查 | ⚠️ | 需要适配 |
| Secure 守卫 | 敏感操作验证 | ⚠️ | 需要适配 |
| ClientHeaders 守卫 | 客户端类型提取 | ⚠️ | 需要适配 |

### 2.3 速率限制 (`/ratelimit.rs`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| 登录限速 | 基于 IP 的限速 | ⚠️ | Worker 无状态, 需要外部存储 |
| 管理限速 | 基于 IP 的限速 | ⚠️ | Worker 无状态, 需要外部存储 |

---

## 3. 数据库层 (`/db/`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| SQLite | 文件数据库 | ❌ | Worker 无文件系统 |
| MySQL | 远程数据库 | 🔄 | 改用 Cloudflare D1 |
| PostgreSQL | 远程数据库 | 🔄 | 改用 Cloudflare Hyperdrive |
| Diesel ORM | 数据库操作 | ⚠️ | 需要替换 ORM 或用原生 SQL |
| 连接池 (r2d2) | 连接管理 | ⚠️ | Worker 无状态, 需要适配 |
| 数据库迁移 | Schema 管理 | 🔄 | 使用 D1 迁移工具 |

---

## 4. 存储层 (`/storage.rs`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| 本地文件存储 | 文件系统存储 | ❌ | Worker 无文件系统 |
| S3 存储 | Apache OpenDAL | 🔄 | 改用 R2 |
| 附件存储 | 用户附件 | 🔄 | 改用 R2 |
| Send 文件存储 | Send 文件 | 🔄 | 改用 R2 |
| 图标缓存 | 网站图标 | 🔄 | 改用 KV 或 R2 |
| RSA 密钥存储 | 密钥文件 | ⚠️ | 改用 KV 或 Env 加密变量 |

---

## 5. 通知系统

### 5.1 WebSocket 通知 (`/notifications.rs`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| 认证 WebSocket | 用户通知 | ❌ | Workers 不支持持久 WebSocket |
| 匿名 WebSocket | Send 访问通知 | ❌ | Workers 不支持持久 WebSocket |
| MessagePack 编码 | 消息格式 | ✅ | 纯算法 |
| 连接生命周期管理 | RAII 守卫 | ❌ | Worker 无状态 |

### 5.2 推送通知 (`/push.rs`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| Bitwarden 推送服务 | 设备推送 | 🔄 | 改用 FCM/APNs 直接推送或 Durable Objects |
| 令牌管理 | 服务认证 | ⚠️ | 需要 OAuth2 流程 |
| 设备注册 | 推送注册 | ✅ | 纯 API |

---

## 6. 邮件系统 (`/mail.rs`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| SMTP 发送 | 邮件发送 | 🔄 | 改用 Mailchannels 或 Resend |
| Sendmail | 本地邮件 | ❌ | Worker 无法执行本地命令 |
| OAuth2 XOAUTH2 | 邮件认证 | ⚠️ | 需要 OAuth2 流程 |
| 邮件模板 | 30+ 模板 | ✅ | Handlebars 模板可移植 |
| HTML 净化 | XSS 防护 | ✅ | 纯算法 |
| 邮件图片嵌入 | 图片处理 | ⚠️ | 需要适配 |

---

## 7. 图标服务 (`/icons.rs`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| 内部图标获取 | HTML 解析 + favicon 提取 | ⚠️ | 需要 HTML 解析器 |
| SVG 净化 | 安全处理 | ✅ | 纯算法 |
| 图标缓存 | TTL 缓存 | 🔄 | 改用 KV |
| 外部服务重定向 | Bitwarden/Google 等 | ✅ | 纯重定向 |
| Cookie 支持 | 需要 Cookie 的站点 | ⚠️ | Worker 有 Fetch API |

---

## 8. 管理面板 (`/admin.rs`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| Web UI | 管理界面 | ⚠️ | 需要改为静态前端 |
| 用户管理 | CRUD 用户 | ✅ | 标准 CRUD |
| 组织管理 | CRUD 组织 | ✅ | 标准 CRUD |
| 配置管理 | 运行时配置 | ⚠️ | 需要 KV 存储配置 |
| SMTP 测试 | 邮件测试 | ⚠️ | 需要邮件服务集成 |
| 数据库备份 | SQLite 备份 | ❌ | 无 SQLite 文件 |
| 系统诊断 | 系统信息 | ⚠️ | 部分信息无法获取 |

---

## 9. 定时任务 (`/schedule_jobs`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| Send 清理 | 每小时 | 🔄 | 改用 Cron Triggers |
| 垃圾桶清理 | 每天 | 🔄 | 改用 Cron Triggers |
| 不完整 2FA 通知 | 每分钟 | 🔄 | 改用 Cron Triggers |
| 紧急访问提醒 | 每小时 | 🔄 | 改用 Cron Triggers |
| 事件清理 | 每天 | 🔄 | 改用 Cron Triggers |
| 认证请求清理 | 每分钟 | 🔄 | 改用 Cron Triggers |
| Duo 上下文清理 | 每分钟 | 🔄 | 改用 Cron Triggers |
| SSO 清理 | 每天 | 🔄 | 改用 Cron Triggers |

---

## 10. 安全特性

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| CSRF 保护 | 安全头 | ✅ | 可在 Worker 中设置 |
| CSP | 内容安全策略 | ✅ | 可在 Worker 中设置 |
| SSRF 防护 | IP/域名过滤 | ✅ | 纯逻辑 |
| DNS 解析 | hickory-resolver | 🔄 | 支持 DNS-over-HTTPS |
| Argon2id | 密码哈希 | ⚠️ | 需要 WASM 或外部服务 |
| RSA-2048 | JWT 签名 | ✅ | 可用 WebCrypto API |
| Cookie SameSite | 安全 Cookie | ✅ | 可在 Worker 中设置 |
| 设备验证 | 设备管理 | ✅ | 纯逻辑 |
| 新设备通知 | 邮件通知 | ⚠️ | 需要邮件服务 |
| 不完整 2FA 检测 | 安全监控 | ✅ | 纯逻辑 |

---

## 11. 配置系统

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| 环境变量配置 | 所有设置 | ✅ | Worker 支持 Env Vars |
| JSON 配置文件 | DATA_FOLDER/config.json | ⚠️ | 改用 KV |
| 运行时配置更新 | 管理面板修改 | ⚠️ | 需要 KV 存储 |
| make_config! 宏 | 配置生成 | ⚠️ | 需要重构或移除宏 |

---

## 12. HTTP 客户端 (`/http_client.rs`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| reqwest HTTP 客户端 | 外部 API 调用 | 🔄 | 改用 Worker Fetch API |
| SSRF 防护 | IP/域名过滤 | ✅ | 纯逻辑 |
| DNS 解析 | hickory-resolver | ⚠️ | 需要适配 |
| SOCKS 代理 | 代理支持 | ❌ | Worker 不支持 |

---

## 13. 工具函数 (`/util.rs`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| HTTP 安全头 | CSP, CORS 等 | ✅ | 可在 Worker 中设置 |
| CORS 处理 | 跨域请求 | ✅ | 可在 Worker 中设置 |
| 缓存控制 | Cache-Control 头 | ✅ | 可在 Worker 中设置 |
| 版本检测 | 客户端版本 | ✅ | 纯逻辑 |
| 容器检测 | Docker 环境 | ❌ | Worker 无需此功能 |

---

## 14. 加密工具 (`/crypto.rs`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| 随机字节生成 | CSPRNG | ✅ | 可用 WebCrypto API |
| 恒定时间比较 | 安全比较 | ✅ | 纯算法 |

---

## 15. 公共 API (`/public.rs`)

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| LDAP 目录导入 | POST import | ⚠️ | 需要外部 LDAP 访问 |
| 公共 API 密钥验证 | API 密钥 | ✅ | 纯逻辑 |

---

## 16. 其他功能

| 功能 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| SCSS 编译 | CSS 编译 | ⚠️ | 可预编译或用 Workers CSS |
| Handlebars 模板 | HTML 模板 | ⚠️ | 需要适配 |
| 日志系统 | fern 日志 | ⚠️ | 改用 console.log 或 Workers 日志 |
| Syslog | 系统日志 | ❌ | Worker 不支持 |
| CLI 参数 | 命令行参数 | ❌ | Worker 无需 CLI |
| RSS 内存分配 | mimalloc | ❌ | Worker 无内存分配控制 |
| SSH Agent | SSH 密钥管理 | ⚠️ | 需要评估可行性 |

---

## 17. 编译时特性 (Cargo Features)

| Feature | 说明 | 适合度 | 备注 |
|---------|------|--------|------|
| sqlite | SQLite 支持 | ❌ | 改用 D1 |
| mysql | MySQL 支持 | 🔄 | 改用 D1 |
| postgresql | PostgreSQL 支持 | 🔄 | 改用 D1 |
| s3 | S3 存储 | 🔄 | 改用 R2 |
| vendored_openssl | 静态 OpenSSL | ❌ | Worker 使用 WebCrypto |
| enable_mimalloc | 内存分配器 | ❌ | Worker 无此需求 |
| enable_syslog | Syslog 日志 | ❌ | Worker 不支持 |

---

## 18. 依赖库移植评估

| 依赖 | 说明 | 适合度 | 备注 |
|------|------|--------|------|
| rocket | Web 框架 | ❌ | 需要替换 (Hono/itty-router) |
| diesel | 数据库 ORM | ❌ | 需要替换 (D1 API) |
| r2d2 | 连接池 | ❌ | Worker 无状态 |
| jsonwebtoken | JWT | ⚠️ | 可用 jose 库或手动实现 |
| argon2id | 密码哈希 | ⚠️ | 需要 WASM 或外部服务 |
| totp-lite | TOTP | ✅ | 可移植 |
| yubico_ng | YubiKey | ⚠️ | 需要 HTTP 调用 |
| webauthn-rs | WebAuthn | ⚠️ | 需要评估 WASM 兼容性 |
| openidconnect | OIDC | ⚠️ | 需要替换或适配 |
| lettre | SMTP | ❌ | 需要替换邮件服务 |
| reqwest | HTTP 客户端 | 🔄 | 改用 Worker Fetch API |
| rocket_ws | WebSocket | ❌ | 需要 Durable Objects |
| grass_compiler | SCSS | ⚠️ | 需要评估 WASM 兼容性 |
| handlebars | 模板 | ⚠️ | 需要评估 WASM 兼容性 |
| opendal | 存储 | 🔄 | 改用 R2 API |
| governor | 限速 | ❌ | 需要替换 |
| dashmap | 并发 Map | ❌ | Worker 单线程 |
| job_scheduler_ng | 定时任务 | 🔄 | 改用 Cron Triggers |
| fern | 日志 | ⚠️ | 改用 console.log |
| moka | 缓存 | 🔄 | 改用 KV |

---

## 19. 总结统计

| 适合度 | 数量 | 占比 |
|--------|------|------|
| ✅ 适合移植 | ~45 | ~30% |
| ⚠️ 需要改造 | ~60 | ~40% |
| ❌ 不适合移植 | ~25 | ~17% |
| 🔄 有替代方案 | ~20 | ~13% |

### 关键挑战

1. **数据库**: Diesel ORM + r2d2 连接池需要完全替换为 D1
2. **WebSocket**: 需要 Durable Objects 实现
3. **文件存储**: 需要迁移到 R2
4. **SMTP**: 需要替换邮件服务
5. **密码哈希**: Argon2id 需要 WASM 或外部服务
6. **WebAuthn**: 需要评估 WASM 兼容性
7. **定时任务**: 需要改用 Cron Triggers
8. **速率限制**: 需要外部存储 (KV/Durable Objects)

### 推荐优先级

1. **P0 - 核心功能**: 账户管理、密码库 CRUD、认证
2. **P1 - 关键功能**: 组织管理、Send、两步验证
3. **P2 - 辅助功能**: 紧急访问、事件日志、管理面板
4. **P3 - 可选功能**: 图标服务、LDAP 导入、SSO
