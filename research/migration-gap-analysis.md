# CF 移植版现状差距分析（cf_src vs src/）

> 研究日期: 2026-12-03
> 方法: 直接对比 `src/`（Rust，上游当前版本，约 66 个文件 / 1.6MB）与
> `cf_src/src/`（TypeScript 移植版，18 个文件）的文件清单、路由数量、关键逻辑，
> 不依赖 git 历史（本机沙箱环境下 `git` 因 xcode-select 异常不可用，已改用
> 直接读源码 + ripgrep 比对的方式完成本次差距分析）。

## 1. 总体现状

`cf_src` 的 D1 schema（`db/schema.ts`）设计得相当完整，27 张表基本覆盖了
Rust 版 `db/models/` 的全部实体（用户、设备、cipher、组织、分组、2FA、事件、
Send、附件、邀请、紧急访问、组织策略、组织 API Key、收藏、归档、认证请求、
SSO）。**但 API 层的实现进度明显落后于数据层**：18 个 TS 文件只覆盖了
Rust 版 66 个文件里的一部分，且已覆盖的模块里也有不少功能是占位/简化实现。

结论：原 `feature-inventory.md` 给出的"✅ 适合迁移 ~30%"评估在 schema 层面
已经做到了，但在 API/业务逻辑层面，实际完成度明显低于 30%。

## 2. 完全未移植的模块（API 层空白，数据表已就位）

| Rust 模块 | 文件大小 | 功能 | CF 现状 | 影响 |
|------|------|------|------|------|
| `api/core/emergency_access.rs` | 33KB | 紧急访问完整流程 | ❌ 无对应 TS 文件 | 高优先级功能缺失 |
| `api/core/events.rs` | 16.6KB | 组织事件日志 | ❌ 无对应 TS 文件，`event` 表已建 | 合规/审计能力缺失 |
| `api/core/two_factor/*`（6个文件，authenticator/duo/duo_oidc/email/webauthn/yubikey/protected_actions） | 共约75KB | 各类 2FA 的注册、校验 | ❌ 无任何一个 Provider 的真实实现 | **安全阻断级**：见第 3 节 |
| `api/core/webauthn_login.rs` | 18.3KB | WebAuthn 无密码登录 | ❌ 未实现 | 功能缺失 |
| `api/icons.rs` | 31.7KB | 网站图标抓取（含 SSRF 防护） | ❌ 未实现 | 功能缺失，非阻断 |
| `api/push.rs` | 12.4KB | 推送通知收发 | ❌ 未实现 | 移动端通知不可用 |
| `sso.rs` / `sso_client.rs` | 共28.7KB | OIDC/SSO 登录 | ⚠️ `identity.ts` 里有一个分支直接 `return 501 not_implemented` | SSO 用户完全无法登录 |
| `api/core/public.rs` | 9.5KB | LDAP 目录导入 | ❌ 未实现 | 低优先级 |
| `api/web.rs` | 12.7KB | Web Vault 静态资源服务 | ⚠️ 只有一个 `web/login.html` 占位文件 | 需要搭配 Workers Assets 或 R2 来 serve 完整前端 |
| `mail.rs` | 26.4KB | 邮件发送（30+ 模板） | ❌ 无对应 TS 文件 | **级联阻断**：邀请、邮箱验证、密码提示、2FA 邮件、紧急访问通知等全部依赖它，目前全部不可用 |
| `ratelimit.rs` | 2.2KB（对应的分布式实现） | 真正的限速 | ⚠️ `guards.ts` 用进程内 `Map`，不是分布式 | **安全问题**：见第 3 节 |
| `http_client.rs` | 20.3KB | 带 SSRF 防护的外部 HTTP 封装 | ❌ 未实现 | SSO/图标/Webhook 都需要它 |

## 3. 已移植模块里的关键缺口

### 3.1 identity.ts（对应 `api/identity.rs`，11 路由 vs 24 处 `.get/.post` 调用，含非路由代码）

- **2FA 校验形同虚设**：代码里写的是
  `twoFactorProviders.length > 0 && !authRequest` 就返回"需要 2FA"的响应，
  注释原文是 `// For now, require 2FA`，但**没有任何地方真正校验用户提交的
  TOTP/Email code/WebAuthn 断言**——意味着当前版本里 2FA 要么挡住所有人
  （如果没做后续校验端点客户端会卡住），要么（如果校验端点被跳过）等于
  完全没有 2FA。这是本次检查发现的**最高优先级问题**，必须在编码阶段第一个修。
- **SSO 登录直接返回 501**：`handleAuthorizationCode` 函数注释
  "SSO flow - for now return not implemented"。
- 未发现 `remember token`（2FA 记住设备）、`master password policy` 真实计算逻辑
  （目前硬编码 `MasterPasswordPolicy: null`）。

### 3.2 organizations.ts（37 处路由调用 vs Rust 版 71 个 `#[xxx]` 路由）

数量差距接近一半，结合 schema 已有 `groups`/`groups_users`/`collections_groups`/
`org_policies`/`organization_api_key` 表，推测以下子功能大概率缺失或不完整
（需要在编码阶段逐一核实）：
- 分组（Groups）管理的 CRUD（schema 已就位，API 待确认）
- 组织策略（Policies）按具体类型展开的校验逻辑（目前 `org_policies` 只有通用
  `atype`/`data` 字段，没看到针对不同策略类型的业务校验）
- 组织 API Key 的创建/轮换（`organization_api_key` 表已建）
- 成员邀请（依赖邮件模块，目前邮件模块缺失，邀请大概率跑不通）
- LDAP/目录导入、组织导出

### 3.3 ciphers.ts（39 处路由调用 vs Rust 版 62 个路由）

- 附件上传 v1/v2、下载流程需要与 `storage/r2.ts` 对接，需要核实是否完整
  （R2 绑定已在 `env.ts` 里声明）。
- 批量导入/导出、批量操作（share/move/favorite 等）需要核实覆盖度。

### 3.4 accounts.ts（32 处路由调用 vs Rust 版 43 个路由）

- 修改邮箱 / 验证邮箱流程依赖邮件模块，目前邮件模块缺失。
- 密码提示（password hint）依赖邮件模块。
- 需要核实 `rotatekey`（密钥轮换）、`auth_request` 相关端点的完整度。

### 3.5 guards.ts（鉴权与中间件）

- `rateLimitMiddleware` 用的是 **模块级 `Map`**（进程内内存），在 Cloudflare
  Workers 的多 isolate / 无状态执行模型下，**不同请求可能落在不同 isolate，
  内存状态互不共享，限速基本不生效**。这正好与上游 1.37.0/1.37.3 "给
  prelogin/auth-request 补充安全限速"的修复方向相反——上游在加强限速，
  CF 版现在的实现等于没有限速。必须换成 KV 或 Durable Object 实现，
  原 `research/worker-migration-analysis.md` 里已经提到这个方案，但一直没有
  落地到 `guards.ts`。
- `orgMemberMiddleware` 只检查 `status === 0 && enabled === 1`，这部分逻辑
  是对的，但需要在编码阶段确认**所有**访问组织资源的路径（尤其是
  cipher/collection 的直接访问）都经过这个中间件，而不是绕过去直查表——
  这正是上游 1.37.4 那个 High 8.1 安全修复（"组织成员撤销后仍保留访问权限"）
  要防的问题。
- 没有看到 CSRF 防护、安全 Cookie（SameSite 等）的设置，`admin.ts`/`login.html`
  这条链路需要额外核实。

### 3.6 storage/r2.ts

未深入逐行核对，但注意上游 1.37.0 新增了 "OpenDAL S3 parameter support"，
这是 Rust 版 S3 后端的参数扩展，CF 版走的是 R2 原生绑定，不需要照搬，
但如果将来要支持外部 S3 兼容存储，可以参考其暴露的配置项。

## 4. 优先级总结（用于下一份 migration-plan 文档）

| 优先级 | 内容 | 理由 |
|------|------|------|
| **P0 安全阻断** | 2FA 真实校验逻辑、分布式限速、组织成员访问权限统一走中间件 | 当前实现存在安全缺陷或功能性阻断，必须先修 |
| **P1 核心缺失功能** | 邮件发送模块、紧急访问、事件日志、2FA TOTP/Email Provider、组织分组与策略细化 | 影响大量周边功能能否跑通 |
| **P2** | SSO/OIDC、推送通知、图标服务 | 用户体验/生态完整度相关 |
| **P3** | WebAuthn 无密码登录、LDAP 导入、Web Vault 静态资源托管、Admin 面板完整度 | 长尾功能 |
