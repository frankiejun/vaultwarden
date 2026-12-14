# CF 移植计划（2026-12 更新版）

> 制定日期: 2026-12-03
> 最后更新: 2026-12-14（组织管理控制台接口完成后补充；执行进度、待办和注意事项见第 4~6 节，开新会话时请先读这三节）
> 依据: `upstream-changes-2026-12.md`（上游新变更）+
> `migration-gap-analysis.md`（现有移植缺口）+ 原 `feature-inventory.md`（整体适配度评估）
> 执行方式: 本文档确定后，分阶段交给 Claude Code（Opus 模型）编码，
> 关键模块的测试同样由 Claude Code 负责；复杂度较低或需要我（Quick）直接
> 把关的部分可以由我自己编码。
> 实际执行方式（2026-12-06 起）: Quick 写任务简报，用户在终端直接操作 Claude Code。

## 0. 本次要解决的两个问题

1. 上游 1.37.0→1.37.5 的新变更里，哪些值得同步到 CF 版 —— 已在
   `upstream-changes-2026-12.md` 逐项结论，核心是：**新功能大多依赖
   CF 版还没有的模块（SSO/2FA/事件/策略细化），不能孤立地只搬新功能，
   必须先把这些模块的基础版做出来，并直接按修复后的安全行为实现**。
2. 已移植模块本身是否彻底 —— `migration-gap-analysis.md` 发现 **2FA 校验
   形同虚设、限速是进程内 Map 不是分布式**，这两项是安全阻断级问题，
   必须排在最前面。

## 1. 阶段划分

### Phase 0（安全修复，立即做，约 3-5 天）

| 任务 | 说明 | 涉及文件 |
|------|------|------|
| 分布式限速 | 用 Cloudflare KV 或 Durable Object 替换 `guards.ts` 里的内存 `Map`，覆盖 login/prelogin/auth-request 等端点 | `auth/guards.ts`（改造），新增 rate-limit 实现 |
| 统一组织成员访问校验 | 审计 ciphers/organizations 里所有直接查库而未经过 `orgMemberMiddleware` 的路径，补中间件 | `api/ciphers.ts`、`api/organizations.ts`、`auth/guards.ts` |
| IP 解析策略对齐上游 | 如果要支持 `IP_HEADER`/受信代理链，按"从右数第一个非信任代理地址"实现；否则至少明确只信任 `cf-connecting-ip` | `auth/guards.ts` 或新增 `util.ts` |
| 配置启动校验 | `env.ts` 目前只是类型声明，补上数值范围校验（参考上游 1.37.5 的规则） | `env.ts`（可能需要拆成 `config.ts`） |

### Phase 1（补齐 2FA 与邮件两大阻断依赖，约 1.5-2 周）

| 任务 | 说明 |
|------|------|
| 邮件发送模块 | 新增 `mail.ts`，用 Resend 或 MailChannels，先覆盖：邀请、邮箱验证、密码提示、2FA Email 邮件、新设备通知、`email/recover_twofactor`（上游 1.37.4 新增模板）。模板可先用简单 HTML/文本，不用照抄 30+ Handlebars 模板的样式，先保证功能通 |
| 2FA - TOTP (Authenticator) | 用 WebCrypto 实现 TOTP 校验，补全注册/启用/禁用/校验端点，替换 `identity.ts` 里"无条件要求但不校验"的占位逻辑 |
| 2FA - Email | 依赖邮件模块，实现验证码发送与校验 |
| 2FA remember token | 按上游最新行为：修改密码、移除 2FA 时撤销已有 remember token（2026-12-08 核对上游：启用或重新设置 2FA 时不撤销） |
| Admin 重置用户 2FA | 上游 1.37.3 新功能，依赖邮件通知，一起做 |

### Phase 2（核心业务功能补齐，约 2-3 周）

| 任务 | 说明 |
|------|------|
| Emergency Access | 新增 `api/emergency_access.ts`，**直接按 Web 2026.9.0+ 的新 payload 格式实现**，不兼容旧格式 |
| Events（事件日志） | 新增 `api/events.ts`，覆盖组织关键操作审计，顺带补上游 1.37.5 新增的 "HTTP auth / policy revocation" 事件类型 |
| Organizations 补全 | Groups CRUD、Policies 按类型校验（含上游新增的 vault banner policy、`revision_date` 字段）、Organization API Key 创建/轮换（不可逆查看，对齐上游 1.37.4 的安全修复）、成员邀请（依赖邮件模块） |
| Ciphers 补全 | ~~附件 v1/v2 与 R2 对接~~（2026-12-14 完成，见"附件与 Send 文件"小节）、批量导入导出、批量操作 |
| Sync 响应补字段 | `organizationsNew`/`policiesNew`（上游 1.37.4 新增） |

### Phase 3（生态完整性，约 2-3 周，可并行）

| 任务 | 说明 |
|------|------|
| SSO/OIDC | 新增 `sso.ts`/`sso_client.ts` 等价实现，含 `SSO_SIGNUPS_ALLOWED`、`SSO_AUTHORIZE_BODY`，`identity.ts` 里 501 占位替换为真实流程 |
| 推送通知 | 新增 `api/push.ts`，设备注册 + 推送（FCM/APNs 直接推送，或配合 Durable Objects） |
| 图标服务 | 新增 `api/icons.ts`，必须带 SSRF 防护（内网 IP/域名过滤），用 KV 做缓存 |
| 2FA - WebAuthn / YubiKey / Duo | 优先级低于 TOTP/Email，Duo 直接按 OIDC 流程做（上游已移除 iframe 模式） |

### Phase 4（长尾，视需要排期）

- WebAuthn 无密码登录
- LDAP 目录导入
- ~~Web Vault 静态资源托管~~：2026-12-14 完成，见"官方 Web Vault 托管"小节；剩余项见下面"Web Vault 剩余"
- ~~Admin 面板补全~~：页面和主要接口 2026-12-13 完成，见"执行进度"里的"管理面板"小节；剩余项记在下面"Phase 4 剩余"
- Client feature flag 透传（card-scanner / windows-autotype / fill-assist /
  biometrics-sdk-ipc / new-item-types 等，成本低，可在任意阶段顺手加到
  `/api/config` 响应里，但注意上游已移除的那批 flag 不要加）

## 2. 测试安排

- 每个 Phase 完成后，由 Claude Code 编写/运行测试：
  - 单元测试：鉴权中间件、2FA 校验逻辑、限速逻辑优先覆盖（Phase 0/1 属于安全
    相关代码，测试要求最高）。
  - 集成测试：用 `wrangler dev` + D1 本地模拟，跑通"注册→登录→开启2FA→
    带2FA登录→创建cipher→同步"的主链路。
  - 对已有的 `playwright/`（如果适用于 CF 版部署）可以评估复用。
- 我（Quick）负责在每个 Phase 结束后做一次代码审查，核对是否符合本文档的
  安全要求（尤其是 Phase 0 的三项）和上游新 payload 格式，再决定是否进入下一阶段。

## 3. 和原有研究文档的关系

- `architecture-overview.md`、`feature-inventory.md`、
  `worker-migration-analysis.md` 三份原始文档（2026-06-02）在架构层面的结论
  仍然成立，继续作为背景参考。
- 本文档 + `upstream-changes-2026-12.md` + `migration-gap-analysis.md`
  是针对"现在实际要做什么"的更新，后续排期按本文档的 Phase 划分执行。

## 4. 执行进度（截至 2026-12-14）

> **项目状态**：开发阶段，从未上线，没有任何用户和线上数据。表结构、存储格式可以直接改，
> 不需要兼容旧数据，也不需要写数据迁移代码。本文档里的"迁移/移植"指把 vaultwarden 移植到
> Cloudflare Workers，不是用户数据迁移。

当前验证状态（2026-12-14，补完组织管理控制台接口后）：`npx tsc --noEmit` 0 错误；`npm test` 合计 319 项（60 个套件），
其中正式测试 313 项（`security.test.mjs` 308 + `web-vault-css.test.mjs` 5）、`zprobe` 探针 6 项，全部通过；
`npx wrangler deploy --dry-run` 构建通过（Total Upload 769.82 KiB / gzip 149.66 KiB，assets 读取 358 个文件、web-vault 目录 99 MB）。

### Phase 0：已完成（2026-12-07）

| 任务 | 结果 |
|------|------|
| 分布式限速 | 改用 Cloudflare 原生 Rate Limiting Binding（`src/auth/rate-limit.ts`）。最初的 KV 实现已放弃：免费版 KV 每天只有 1000 次写入，每个请求写一次会很快用完。`LOGIN_RATE_LIMITER` 10 次/60 秒，`UNAUTHENTICATED_RATE_LIMITER` 50 次/60 秒，`ADMIN_RATE_LIMITER` 1 次/60 秒（原生 binding 只支持 10 秒或 60 秒窗口，无法表达原来的 3 次/300 秒）；2026-12-13 管理面板完成后改成 10 次/60 秒，否则登录输错一次就要等一分钟。限额是近似值，按 Cloudflare 节点分别计数 |
| 统一组织成员访问校验 | `ciphers.ts`、`organizations.ts` 相关路由都接入了成员状态/角色校验；修复跨组织 ID 替换漏洞，以及 `import`/`purge` 被 `/:id` 路由抢先匹配的问题 |
| IP 解析策略 | 只信任 `cf-connecting-ip`，忽略 `x-forwarded-for`；限速和日志用同一套解析 |
| 配置启动校验 | 新增 `src/config.ts`，非法的限速配置直接报错 |

计划外发现并处理的问题：

- **依赖漏洞**：drizzle-orm 0.31.4 → 0.45.4（SQL 注入，GHSA-gpj5-g38j-94v9），hono 4.12.23 → 4.13.16（CORS 反射等，GHSA-88fw-hqm2-52qc），drizzle-kit → 0.31.11，wrangler → 4.171.0。`npm audit` 0 high；剩 4 个 moderate，都来自 drizzle-kit 依赖链里的旧 esbuild，只影响本地开发服务器
- **未鉴权调试端点**：删除了 `src/index.ts` 里的 `GET /debug/user/:email`（会返回密码哈希）
- **组织私钥过度暴露**：列表和详情接口不再返回 `PrivateKey`，改为只能通过 `GET /api/organizations/:id/private-key` 获取，要求 Owner/Admin（Manager 也被拒绝，和上游一致）
- **类型错误**：`tsc --noEmit` 清零
- **`users.enabled` 缺列**：上游有这一列，cf_src 迁移时漏了，导致"账号停用"检查从来没生效。已补 `migrations/0001_add_user_enabled.sql`，停用的账号登录会返回 "This account has been suspended."
- **admin API 从未挂载**：`src/api/admin.ts` 原来是死代码，现已挂载到 `/admin`
- **admin cookie 认证**：原来的 cookie 校验是"非空即放行"，而且登录成功后根本没有 `Set-Cookie`，浏览器端的 `/admin` 页面一直走不通。现在按上游实现：登录成功后签发 JWT 作为 `VW_ADMIN` cookie（RS256，`sub: "admin_panel"`，20 分钟，`HttpOnly`、`SameSite=Strict`、`Path=/admin`，https 下加 `Secure`），新增 `GET /admin/logout`。内联页面和 admin API 共用 `src/util.ts` 的 `isValidAdminCookie`
- **死代码清理**：删除 `src/middleware/security.ts`（4 个中间件零引用，其中 `adminSessionMiddleware` 有同样的"非空即放行"漏洞）

### Phase 1：进行中

| 任务 | 状态 | 说明 |
|------|------|------|
| 2FA - TOTP | ✅ 完成 | `src/auth/totp.ts`、`src/api/two_factor.ts`。HMAC-SHA1、6 位、30 秒、±1 步容差，secret 解码后 20 字节。端点：`POST /api/two-factor/get-authenticator`，`POST`/`PUT`/`DELETE /api/two-factor/authenticator`。`userVerificationToken` 是 JWT，issuer 为 `${DOMAIN}\|api.2fa`。`migrations/0002_add_twofactor_last_used.sql` 加了 `last_used` 列，用于防重放。2026-12-09 修正了路由路径、get-authenticator 的密码校验、token 有效期和内部类型过滤 |
| 2FA remember token | ✅ 完成 | `migrations/0003_add_devices_twofactor_remember.sql`。JWT issuer 为 `${DOMAIN}\|2faremember`，claims 绑定设备 ID 和用户 ID，有效期 30 天（常量）。登录时 provider = 5 表示用 remember token。请求字段 `twoFactorRemember`、`two_factor_remember`、`twofactorremember` 三种写法都接受。改密码和禁用 authenticator 时会清空该用户所有设备的 token（`src/db/devices.ts` 的 `clearTwoFactorRememberByUser`） |
| 邮件发送模块 | ✅ 主体完成 | `src/mail.ts`，用 Resend HTTP API。已接入：组织邀请、邮箱验证（按上游拆成 `verify-email` 和 `verify-email-token` 两个端点）、密码提示、新设备登录通知。函数已写好但还没有调用方：2FA Email 验证码、`recover_twofactor` 通知。发信失败的处理按上游：邀请和注册验证失败则请求失败；密码提示和验证邮件失败只记日志 |
| 新设备登录通知 | ✅ 完成 | 判断条件是设备的 `created_at == updated_at`；设备在 2FA 通过前不更新，登录成功后才推进 `updated_at`。默认用 `waitUntil` 后台发送；`REQUIRE_DEVICE_EMAIL=true` 时发信失败则登录失败。设备类型名称见 `src/device-types.ts` |
| 2FA - Email | ✅ 完成 | `src/auth/email-two-factor.ts`、`src/api/two_factor.ts`。类型 Email = 1，EmailVerificationChallenge = 1002。`twofactor.data` 存 JSON（email / last_token / token_sent / attempts）。端点：`POST /two-factor/get-email`、`POST /two-factor/send-email`、`PUT /two-factor/email`、`DELETE /two-factor/email`、`POST /two-factor/send-email-login`。验证码 6 位数字，10 分钟有效，最多错 3 次。详见下面"Email 2FA"小节 |
| 2FA 恢复码 | ✅ 完成 | `src/auth/recovery-code.ts`。`users.totp_recover` 列（20 字节随机数 base32，32 个大写字符）。`POST /api/two-factor/get-recover` 查看，登录时 provider=8 用来恢复。详见下面"2FA 恢复码"小节 |
| Admin 重置用户 2FA | ✅ 完成 | `POST /admin/api/users/:id/remove-2fa`，用 `src/db/two-factor.ts` 的 `removeAllTwoFactor()`。恢复码登录也改用它 |
| 管理员停用用户 | ✅ 完成 | 停用时换新的 securityStamp 并删掉该用户所有设备（旧访问令牌和 refresh token 都失效）。组织 2FA 策略和登出通知仍缺 |
| 访问令牌校验 | ✅ 完成 | 每个请求都查用户、比对 security stamp、查设备（上游 `auth.rs:700`）。以前令牌不带 stamp 就什么都不查 |
| 删除用户 | ✅ 完成 | `src/db/users.ts` 的 `deleteUser()`，照上游真删除：一个 batch 按依赖顺序删掉全部子数据。管理员删除和用户自删（POST /accounts/delete、DELETE /accounts）都调它。唯一 Owner 时拒绝 |
| 主密码服务端哈希 | ✅ 完成 | `src/auth/password-verifier.ts`、`src/auth/user-password.ts`。服务端对客户端的 masterPasswordHash 再做一次 PBKDF2-SHA256（100000 次，32 字节随机 salt），存成 `$s2$<迭代次数>$<base64 salt>$<base64 digest>`。参照 NodeWarden 的 `password-verifier.ts`，但不兼容旧格式：不是合法 `$s2$` 值一律判失败。详见下面的"主密码改造"小节 |
| 敏感端点旧密码校验 | ✅ 完成 | 改密码、改 KDF、删账号、rotatekey、改邮箱都先校验旧密码。改邮箱补了上游的两步流程：`POST /accounts/email-token` 发验证码到新地址，`POST /accounts/email` 消费验证码。OTP 那条路（上游 `PasswordOrOtpData` 的 otp 字段）未实现，会明确拒绝 |
| prelogin 修复 | ✅ 完成 | `src/auth/prelogin.ts`。两个 prelogin 端点共用一个函数，读用户真实的 `client_kdf_*` 参数；字段名改成上游的小写（`kdf` / `kdfIterations` / `kdfMemory` / `kdfParallelism` / `kdfSettings` / `salt`）。不存在的邮箱用 HMAC(email) 稳定选一组常见参数，密钥从 RSA 私钥派生（同上游） |
| 内置页面 | ✅ 完成 | `/register` 页关闭，改为提示用官方客户端（它没有 key/keys，注册的账号本来就不能用）；`POST /identity/register` 端点保留。`/login` 页改成按 Bitwarden 协议在浏览器里算 hash：先查 prelogin，再 `PBKDF2(密码, salt=小写邮箱, 迭代=kdfIterations)` 得到 masterKey，再 `base64(PBKDF2(masterKey, salt=明文密码, 1 次))`。只支持 kdf=0，Argon2id 会提示改用官方客户端。2026-12-14 删除了 `/vault` 演示页和未被引用的 `src/web/login.html`：那个页面把录入的条目以明文 JSON 提交给 `/api/ciphers`，会污染库；`/login` 登录成功后只显示提示，不再跳转或把令牌写进 localStorage |
| migrations 合并 | ✅ 完成 | `0001`~`0003` 的列并进 `0000_initial.sql`，三个文件删除。`src/index.ts` 的 `initDatabase()` 改为运行时导入 SQL 文件，不再手写建表语句（见下面"表结构只维护一份"小节） |

### 表结构只维护一份（2026-12-09）

- **单一来源**：`migrations/0000_initial.sql` 是唯一的表结构定义。`src/db/init.ts` 在模块加载时把它拆成语句（`splitSqlStatements`），`src/index.ts` 的 `initDatabase()` 用 `db.batch()` 一次性执行。原来 `src/index.ts` 里那份手写副本和"由 gen-init-statements.mjs 生成"的注释都删了
- **打包**：wrangler 4 默认的 module rules 已经包含 `**/*.sql`（Text 类型），`wrangler.toml` 不用改；测试的 esbuild 打包加了 `loader: { '.sql': 'text' }`；`src/types/sql.d.ts` 声明 `*.sql` 模块
- **发现的不一致**：22 个主键列写的是 `TEXT PRIMARY KEY`，SQLite 对这种写法**不强制 NOT NULL**（`PRAGMA table_info` 报 `notnull=0`），而 Drizzle 的 `.primaryKey()` 声明的是 `notNull=true`，上游 vaultwarden 写的是 `uuid TEXT NOT NULL PRIMARY KEY`。已把 SQL 改成 `NOT NULL PRIMARY KEY`，两边一致
- **比对测试**：`tests/security.test.mjs` 的 "database schema" 套件，在 Miniflare 的 D1 上跑 `initDatabase()`，对每张表跑 `PRAGMA table_info`，和 `getTableConfig()` 读出的 Drizzle 定义逐列比对表名、列名、NOT NULL、类型、默认值。少一列或多一列都会失败，错误信息里写明是哪张表的哪一列


### Email 2FA（2026-12-09）

- **路由修正**：2FA 路由原来挂在 `/api/accounts/two-factor`，官方客户端调不到。改成 `/api/two-factor`，旧路径不保留（上游 core 路由挂在 /api 下，2FA 路径是 `/two-factor/...`）
- **get-authenticator 现在要主密码**：上游用 `PasswordOrOtpData.validate`，只要登录令牌就能读密钥是不对的。otp 那条路（上游支持一次性密码）未实现，明确拒绝
- **userVerificationToken 有效期 5 分钟**（上游 `auth/two_factor.rs:116`），原来误用了 admin session 的 20 分钟
- **排除内部类型**：新增 `src/db/two-factor.ts`，`findTwoFactorMethods()` 只查 `type < 1000`（上游 `db/models/two_factor.rs:133`），登录查 2FA 方式、GET /two-factor 列表、判断"还有没有 2FA"三处统一用它
- **token 函数统一**：`createTwoFactorAuthToken` / `readTwoFactorAuthToken` 改成带 `method` 的 claims，同时支持 authenticator（key）和 email（emailAddress）两种，不复制一份。email 的 claim 叫 `emailAddress` 而不是 `email`，因为 `email` 已经是登录 token 的 claim，含义不同
- **验证码生成**：拒绝采样，不用取模（取模会让 0 出现得更频繁）
- **登录时的提示**：`TwoFactorProviders2` 里 Email 那一项是 `{ Email: 打码后的地址 }`，打码规则照上游 `obscure_email`（@ 前面超过 3 个字符保留前 2 个，其余换成 *；没有 @ 就全部打码）
- **待办**：`send-email-login` 只做了 email + masterPasswordHash 这一条路，上游的 auth request 和 SSO 两条路明确拒绝


### 2FA 恢复码（2026-12-10）

- **存储**：`users.totp_recover`（新增列，可空）。上游也是这一列（`db/models/user.rs:57`）
- **生成**：`ensureRecoveryCode(db, userId)`，只在 `totp_recover` 为空时生成 20 字节随机数的 base32（32 个大写字符）。启用 authenticator 和启用 email 时调用；**已有的码不会被换掉**
- **查看**：`POST /api/two-factor/get-recover`，先验主密码，返回 `{ code, object: "twoFactorRecover" }`，没有码时 code 是 null
- **校验**：提交的码去掉空格、trim、转小写后常量时间比较（上游 `identity.rs:1057`）
- **恢复成功后**（一个 `db.batch`）：删掉该用户所有 twofactor 记录（**包括 1002 这种内部记录**，上游 `delete_all_by_user` 不按 type 过滤）→ 清空所有设备的 remember token → `totp_recover` 置空、`two_factor_enabled` 置 0。通知邮件用 `waitUntil` 后台发，失败只记日志
- **可用方式过滤**：新增 `usableTwoFactorProviders()`，按上游 `is_twofactor_provider_usable` 过滤——Email 只在 `isMailEnabled(env)` 时可用，其余未实现的方式一律不可用。有 2FA 记录但一个都用不了时，登录返回 "No enabled and usable two factor providers are available for this account"
- **待办**：组织 2FA 策略（`enforce_2fa_policy`）、事件日志（`UserRecovered2fa`）


### 管理员 2FA 与停用（2026-12-10）

- **共享函数**：`removeAllTwoFactor(db, userId)`（`src/db/two-factor.ts`）——一个 `db.batch` 做三件事：删该用户所有 twofactor 记录（**含 1002 等内部类型**，上游 `delete_all_by_user` 不按 type 过滤）、清空所有设备的 `twofactor_remember`、`totp_recover` 置空且 `two_factor_enabled` 置 0。恢复码登录（`identity.ts`）和 admin remove-2fa 都调它
- **admin remove-2fa**：`POST /admin/api/users/:id/remove-2fa`，用户不存在返回 404
- **管理员停用用户**：原来只把 `enabled` 改成 0，已发的访问令牌和 refresh token 照样能用。现在照上游：换新的 `securityStamp` + 删掉该用户所有设备（一个 batch）。实测效果：旧访问令牌报 "Security stamp mismatch"（401），旧 refresh token 报 "Device not found."（400）
- **待办**：组织 2FA 策略、登出通知（NotificationDO 有 `/send` 广播端点但没人调用，消息格式也没实现）、事件日志

### 删除用户的现状（2026-12-10 调查，2026-12-11 已按下面"删除用户"小节修好）

- **D1 默认开着外键约束**（实测 `PRAGMA foreign_keys = 1`），而 `0000_initial.sql` 里**一个 `ON DELETE CASCADE` 都没有**（38 处 FOREIGN KEY，全是裸引用）
- **后果**：`DELETE /admin/api/users/:id` 现在**只对没有任何子数据的用户有效**。有 ciphers / folders / twofactor / 组织成员资格 / attachments 的用户，删除会被数据库拒绝，接口返回 500，**用户行和所有子数据都留在原地**（实测确认）
- **上游 `User::delete` 会一并删掉**：sends（含文件本体和 sends_otp）、emergency_access（双向）、组织成员资格（users_organizations、groups_users）、个人条目 ciphers（连带 folders_ciphers、ciphers_collections、attachments 和附件文件本体）、favorites、folders、auth_requests、devices、twofactor、twofactor_incomplete、签名密钥、webauthn 凭据、invitations；**唯一保留的是组织的 My Items collection**（改名为用户邮箱而不是删）
- **cf_src 会留下的孤立数据**：上面这些除了 devices 之外**全部留下**——条目、文件夹、2FA、组织成员资格、紧急访问、send、附件、收藏、auth_request、邀请
- **R2 附件文件**：cf_src 根本没实现附件的上传/下载端点（`src/storage/r2.ts` 的 `delete` 方法零调用），所以现在 R2 里没有附件文件，不存在孤儿文件的问题。以后实现附件时要按上游的路径规则 `{cipher_id}/{attachment_id}` 存，删用户时一并删
- **建议做法**（待定）：照上游在应用层按依赖顺序逐张表删（先子表后父表），用 `db.batch` 保证原子性；R2 文件在数据库删除成功后单独清理，失败只记日志不阻塞


### 访问令牌校验（2026-12-11）

- **每个请求都查**：令牌必须带 `security_stamp`（不带就 401）→ 查用户（不存在 401）→ 比对 stamp（不一致 401）→ 令牌带 `device` 时查设备（不存在或不属于该用户就 401）。照上游 `src/auth.rs:700`
- **每次请求多了 1~2 次查询**：以前只有令牌带 stamp 时才查一次用户，现在无条件查；令牌带设备时再查一次设备
- **签发**：去掉 `|| undefined`。用户的 stamp 为空时（正常不会发生）登录时先生成一个存下再签发
- **不带 device 的令牌**：只有 `client_credentials`（组织 API key）这条路，它用的是另一个 issuer（`ISSUERS.ORG_API_KEY`），本来就不走 authMiddleware。**密码登录没传 deviceIdentifier 时会签出没有 device 的令牌**，而上游要求密码登录必须带 device_identifier（`identity.rs:78`），上游不会出现这种情况。这条待补
- **绕过 authMiddleware 的地方**：`identity.ts` 的 refresh（按设备查，走的是另一套逻辑）、`admin.ts` 的管理员会话（`ISSUERS.ADMIN`）、`accounts.ts` 的邮箱验证 token（`verifyemail` issuer）、`sends.ts` 的 access 路由（根本没有令牌，用的是 send 的密码）。这四处用途不同，都不是访问令牌
- **建用户的地方**：注册会写 stamp（`identity.ts`），测试的 seedUser 之前没写，已补上


### 删除用户（2026-12-11）

- **共享函数**：`deleteUser(db, userId)`（`src/db/users.ts`），管理员删除和用户自删都调它。全部删除放进**一个 `db.batch`**，D1 的 batch 是事务性的（实测：中途失败会整体回滚）
- **唯一 Owner 检查**：`isLastOwner()`，用户是某个组织唯一的已确认 Owner 时拒绝删除，返回 `Can't delete last owner`（上游原文）
- **删除顺序**（先子表后父表）：条目上的收藏/附件 → folders_ciphers、ciphers_collections → 条目本身 → 用户在别人条目上的收藏 → 文件夹、groups_users → emergency_access（授权人/被授权人/按邮箱三个方向）→ sends → 组织成员资格 → twofactor（含内部类型）、twofactor_incomplete、twofactor_duo_ctx → devices、auth_requests、sso_auth、sso_users → archives → event（置空 user_id）→ invitations（按 inviter_id 和按邮箱）→ users 行
- **上游没有、cf_src 多出来的外键**：
  - `event.user_id`：**可空**，置空（上游的 event 表根本没有外键，所以它保留条目，不需要处理）
  - `invitations.inviter_id`：**NOT NULL**，但按上游的做法删掉"这个用户发出的邀请"（`inviter_id = 用户`）是安全的
  - `attachments.user_id`：**NOT NULL**，上游的 attachments 表压根没有这一列。cf_src 也没有附件上传端点，所以这一列的值永远是条目主人，条目删除链会带走它。但如果用户给别人的条目上传过附件，删除用户会因为外键被拒（实测），这时**别人的条目会保住，用户也删不掉**——已加测试记录这个行为
- **My Items 集合**：cf_src 没有这个概念（没有 `users_collections` 表，也没有默认集合），跳过
- **deletedAt 列**：删掉了。原来只写不读，删掉的账号照样能登录；现在改成真删除
- **待办**：登出通知。R2 附件文件清理 2026-12-14 已补（见"附件与 Send 文件"小节）


### sync（2026-12-13）

- **接口**：`GET /api/sync` 挂上了 `authMiddleware`，按上游 `src/api/core/ciphers.rs:127` 返回
  `profile`、`folders`、`collections`、`policies`、`policiesNew`、`ciphers`、`domains`、`sends`、
  `userDecryption`、`object: "sync"`。顺带补了 `GET /api/settings/domains`（同样照上游）。
- **序列化函数**：`src/api/profile-serialize.ts`（profile、profileOrganization）、
  `src/api/list-serialize.ts`（folder、policy、send）、`src/api/sync.ts`（collectionDetails）。单独接口
  改用了同一套函数：`GET /api/accounts/profile`、`GET /api/organizations`、`GET /api/folders`
  （列表和单个）、`GET /api/sends`（列表和单个）。
- **可见条目**：`src/api/cipher-access.ts` 一次查好成员资格、直接授权、组授权、组 access_all，
  再算可见条目和权限。单条目的 `cipherAccessMiddleware` 也走同一个 `canReachCipherWithAccess`，
  所以 sync 列出的条目和 `GET /api/ciphers/:id` 能打开的是同一套规则。条目上下文（文件夹、收藏、
  归档、集合、权限）批量查，一次 sync 共 17 次查询，与条目数无关（测试里钉死了这个数）。
- **表结构**：users 加 `equivalent_domains`（默认 `'[]'`）、`excluded_globals`（默认 `'[]'`）、
  `avatar_color`（可空），删 `two_factor_enabled` 及其 6 个同步更新点。Drizzle 的默认值写成
  `''[]''` 是为了和 PRAGMA 报的 SQL 字面量逐字比对；注册时显式写 `'[]'`，不依赖列默认值。
- **全局域名**：`src/static/global_domains.json`（5405 字节）照上游复制，JSON 导入。打包 555→579 KiB。
- **客户端版本**：之前 `extractClientVersion` 读的是 User-Agent 里的 `version/x.y.z`，而上游读的是
  `Bitwarden-Client-Version` 头。sync 直接读这个头（`parseClientVersion`），低于 2024.12.0 或没有
  该头时去掉 type 5（SSH 密钥）。`guards.ts` 里 User-Agent 那套没动，留着给别处用。
- **删掉的两条路由**：`POST /api/ciphers/share`、`GET /api/ciphers/export`（上游都没有）。
- **顺带修**：`GET /api/sends` 原来把删除日期还没到期的 send 也过滤掉了，上游不过滤，已改；
  `POST /api/admin/users/:id` 的响应去掉了临时加上的字段。
- **上游有、cf_src 没有的输出**：`userDecryption` 的 `userKeyId`/`v2UpgradeToken`/`webAuthnPrfOptions`
  不输出（上游"没有就不输出"）；profile 的 `accountKeys` 在没有 private_key 时为 null，有私钥时
  `signedPublicKey`/`securityState`/`signatureKeyPair` 都是 null（没有 v2 签名密钥）；profileOrganization
  的 `useEvents`/`useGroups` 用上游默认值 false，`hasPublicAndPrivateKeys` 只看私钥（组织表没有公钥），
  `resetPasswordEnrolled` 恒 false；send 的 `authType` 恒为 2（没有 auth_type 列、没有密码）、`password`
  为 null、`disabled`/`emails` 无列可读（会是 false/null）；collectionDetails 的 `defaultUserCollectionEmail`
  为 null（没有 My Items）。
- **待办**：上面的 null 字段要实现都得先加表结构（v2 签名密钥、My Items、send 的 auth_type/emails）；
  `/api/settings/domains` 的 POST/PUT 还没做（sync 只读这一列）。


### 条目存储与序列化（2026-12-13）

- **表结构**：`ciphers` 改成上游的列——加 `data`、`password_history`，删掉 `login`、`card`、`identity`、`secure_note`、`favorite`、`edit`、`view_password`、`attachments`、`collection_ids`。八种类型的内容统一存在 `data` 列（JSON），按 type 区分
- **时间列**：保留了 cf_src 原来的 `creation_date` / `revision_date` / `deleted_date` 三个名字，没改成上游的 `created_at` / `updated_at` / `deleted_at`。理由：cf_src 现有的代码和测试都用这套名字，而语义完全一样；改名只增加改动面，不带来任何好处
- **archives**：改成上游的 `(user_id, cipher_id, archived_at)`，主键 `(user_id, cipher_id)`——归档是按用户的，同一个条目可以被组织的一个成员归档而另一个不归档
- **ciphers_collections**：删掉 `read_only`、`hide_passwords`（上游这两列只在 `users_collections` 和 `collections_groups` 上）
- **users_collections**：新增，照上游五列（`user_id`、`collection_id`、`read_only`、`hide_passwords`、`manage`），主键 `(user_id, collection_id)`
- **collections_groups**：加 `manage` 列
- **序列化**：新增 `src/api/cipher-serialize.ts`。`object` 是 `cipherDetails`，字段全 camelCase，八个类型字段先全给 null 再按 type 填一个。fields 的 type 是字符串就转数字、转不了就当 1（隐藏字段）；passwordHistory 去掉没有 password 的项、日期不合法就用 epoch；库里是 NULL 时返回 null 而不是 `[]`。带 `format_version` 的加密 blob 原样放进 `data`、name 置 null、八个类型字段都不填
- **get_access_restrictions**：实现到个人条目（edit/viewPassword 都是 true）和组织条目（成员角色、access_all、users_collections 和 collections_groups 的 read_only/hide_passwords）。多个集合的标志取 AND（任一集合只读则整个条目只读），manage 取 OR。Owner/Admin 恒为 true
- **接口路径**：导入改成 `POST /ciphers/import`、清空改成 `POST /ciphers/purge`（原来分别是 PUT 和 DELETE）。删掉了 `PUT /:id/favorite`——上游没有这个接口，收藏是随条目更新一起提交的
- **路由顺序**：Hono 按注册顺序匹配，带路径段的路由（`/:id/collections` 等）必须注册在 `/:id` 之前，否则被 `/:id` 吞掉。Rocket 按具体度匹配，没有这个问题。admin 的 `org_type`、`update_revision` 同理
- **顺带修正**：cf_src 的成员资格 status 取值和上游是**反的**——cf_src 用 0 表示已确认，上游用 2（`MembershipStatus::Confirmed = 2`，0 是已邀请）。新增 `src/db/membership.ts` 统一常量，guards、organizations、ciphers、cipher-serialize、db/users 全部改用上游的值
- **待办**：组织管理控制台的那些接口（`-admin` 后缀的一批）、附件的全部接口、部分更新（`partial`）、`shared-folders`、`move`、`collections_v2`、`get-recover` 之外的恢复码相关接口


### 客户端连接与设备模块（2026-12-13）

这一轮补齐官方客户端连上自托管服务器后马上会用到的端点和实时通道。

- **`GET /api/config`**（`src/api/meta.ts`）：返回 `environment`（vault/api/identity/notifications 地址）、`settings.disableUserRegistration`、`push`、`featureStates`、`object: "config"`，形状照上游 `src/api/core/mod.rs:203`。feature flags 只透传上游 `SUPPORTED_FEATURE_FLAGS` 白名单里的名字（`src/config.rs:1567`），未识别的名字启动时记一条警告（`logUnsupportedFeatureFlags`）。新增 env：`EXPERIMENTAL_CLIENT_FEATURE_FLAGS`、`SIGNUPS_ALLOWED`（默认开）、`SUPPRESS_ONBOARDING_INTERSTITIALS`、`FILL_ASSIST_RULES_URL`
- **`GET /api/now`、`GET /api/version`**：日期用 RFC 3339 六位微秒
- **配置校验**：`validateConfig` 现在拒绝不是 https origin 的 `DOMAIN`（上游 `config.rs:1098` 的等价检查）
- **注册新格式**：`POST /identity/register` 同时接受当前格式（`masterPasswordAuthentication` / `masterPasswordUnlock` / `accountKeys`）和旧平铺格式（`masterPasswordHash` / `key` / `keys`）。两份 KDF 设置不一致、或 salt 不是规范化邮箱时返回 422 "Unexpected RegisterData format"（上游 `accounts.rs:196`）。`akey` 存 `masterKeyWrappedUserKey`
- **账户端点**（`src/api/accounts.ts`）：`GET /keys`（无密钥对 404，lower camel，上游 `accounts.rs:896`）、`POST /keys`（已有密钥对拒绝，上游 `:927`）、`GET /revision-date`（毫秒）、`POST /verify-password`（返回合并后的主密码策略，`Object: "masterPasswordPolicy"`）、`api-key` / `rotate-api-key`（30 位字母数字，只在读取或轮换时明文返回）、`PUT /avatar`（7 位 hex 校验）、`POST /security-stamp`（换 stamp + 删设备 + 下发 LogOut）
- **设备端点**（`src/api/devices.ts`）：`GET /api/devices`、`GET /api/devices/identifier/:id`，带 `devicePendingAuthRequest`、`isTrusted: false`，形状照上游 `DeviceWithAuthRequest::to_json`
- **`GET /api/users/:id/public-key`**（`src/api/users.ts`）：共享条目时取对方公钥，无公钥 404
- **登录助手的 auth request**（`src/api/auth-requests.ts`）：`POST /`（未登录、限速，存 access code 的 SHA-256）、`GET /pending`、`GET/PUT /:id`、`GET /:id/response?code=`（校验设备类型、IP、code 常量时间比较）。表结构把 `auth_request_type` 改成上游的 `type`，并补 `response_device_id` 列（`0000_initial.sql` + `schema.ts`）
- **实时通知**（`src/api/notifications.ts` 重写）：`/notifications/hub` 与 `/notifications/anonymous-hub` 的 SignalR MessagePack 协议。自己写的编码器只覆盖通知帧用到的类型；每用户一个 Durable Object（hibernation API），服务端每 15 秒 ping。在 create/update/trash cipher、admin 停用/deauth/改组织角色时下发对应 UpdateType。实测：连接握手返回 `{}`+0x1e，创建条目后收到 Type=1 的 `ReceiveMessage` 帧，时间戳正确；admin deauth 下发 Type=11
- **DO 迁移与队列**：`wrangler.toml` 新增 `AnonymousNotificationDO` 作为独立的 `v2` migration（同一个 tag 下追加类会被 Cloudflare 拒绝）；删掉没有 `queue()` handler 的 `queues.consumers`，留着 producer
- **新测试**：新增 23 项，覆盖 config/now/version、feature flag 白名单、DOMAIN 校验、两种注册格式与 422、SIGNUPS_ALLOWED、keys 404 与拒绝覆盖、verify-password、api-key 轮换、avatar、devices 列表与越权、revision-date、public-key、auth request 全流程、SignalR 帧结构、通知 socket 无 token 401

### 管理面板（2026-12-13）

- **页面**：新增 `src/api/admin-panel.ts`，四个页面 `/admin`（Settings）、`/admin/users`、`/admin/organizations`、`/admin/diagnostics`，`src/index.ts` 里原来的三行占位页删掉。纯字符串 HTML + 页面内脚本调用 `/admin/api`，不引 CDN、不引模板引擎。上游是 Handlebars + Bootstrap，这里只对齐功能和信息，不复刻样式
- **鉴权**：四个页面共用 admin API 同一套 `VW_ADMIN` cookie 校验（`isValidAdminCookie`）。`/admin` 无会话时显示登录表单，其余页面无会话 302 回 `/admin`。登录失败返回带错误提示的表单（原来返回 JSON）
- **登录**：`POST /admin/login` 支持表单和 JSON 两种 body；token 改成常量时间比较；成功后只跟随同源路径的 `redirect`（`//evil.com` 会被忽略），防开放重定向
- **用户 API**：`GET /admin/api/users` 补条目数、附件数和大小、最后活跃（devices.updated_at 的 max）、所属组织及角色、邀请状态（`_status` 的等价物：password_hash 为空即已邀请）；搜索、分页改成服务端做
- **新增接口**：`POST /admin/api/users/:id/deauth`（删设备 + 换 security stamp，账号保持启用）、`POST /admin/api/invite`、`POST /admin/api/users/update_revision`、`POST /admin/api/users/org_type`、`POST /admin/api/organizations/:id/delete`
- **邀请与注册的联动**：以前 `POST /identity/register` 只要邮箱已存在就拒绝，而管理员邀请会先建一个无密码的 users 行，于是受邀人永远注册不了。现在照上游（`accounts.rs:598`、`:380`）区分：已有密码的拒绝，无密码的用 UPDATE 完成这一行并删掉同邮箱的 invitations
- **组织删除**：照上游 `Organization::delete`（`db/models/organization.rs:718`）在应用层按依赖顺序删，一个 `db.batch`：条目上的收藏/归档/附件/集合关联 → 条目 → 集合上的用户/组关联 → 集合 → 组成员和集合关联 → 组 → sends、invitations、policies、organization_api_key、成员资格 → 组织行。event 行保留，`organization_id` 置空（列可空，和删用户时 `user_id` 置空同一处理）
- **组织列表**：补上游 overview 的统计——成员数、条目数、集合数、组数、事件数、附件数和大小，每项一条分组查询
- **路由顺序的坑**：Hono 按注册顺序匹配，`POST /api/users/:id` 会把 `/api/users/org_type` 和 `/api/users/update_revision` 当成 id 吞掉。这两个静态路由必须注册在 `:id` 之前（和 ciphers 里 `import`/`purge` 是同一个坑）
- **配置端点**：`GET /admin/api/config` 不再返回伪造的 signup/events/icon 开关，只报实际存在的 domain、adminToken（打码）、mailEnabled、mailFrom、requireDeviceEmail；`POST /admin/api/config` 返回 501 并说明配置来自 Worker 变量和 secret（原来是永远返回 success 的空实现）
- **新测试**：`tests/security.test.mjs` 新增 9 个 describe、共 27 项，覆盖四个页面鉴权、登录错误与重定向防护、用户列表统计、邀请与注册联动、deauth、改角色、强制作 revision、组织删除级联、组织统计、配置端点


### 附件与 Send 文件（2026-12-14）

补上 Web Vault 条目详情页和 Send 页面直接调用、之前会 404 的文件接口。上游参考：`src/api/core/ciphers.rs:1709-2158`、
`src/api/core/sends.rs`、`src/api/web.rs:228`。

**表结构**（改了 `migrations/0000_initial.sql` 和 `src/db/schema.ts`）

- `attachments` 加 `key TEXT`：上游附件记录只有 `{id, cipher_uuid, file_name, file_size, akey}`，`key`
  是附件自己的加密密钥，客户端靠它解密文件，不存就解不开（上游 `Attachment::to_json` 里有 `"key"`）
- `user_id` 从 `NOT NULL` 改成可空：个人条目的附件记条目主人，组织条目的附件记 `organization_id`、`user_id` 为 null
  （上游附件表没有上传者列，行指向条目而不是上传者）。这样成员离开组织/被删不会因为外键拦住组织删除；
  手工插入指向别人的行仍会被拒，已有测试保留
- `organization_id`、`type`、`created_at` 列保留（上游没有，但 admin 组织统计用 `organization_id`）

**新增文件**

- `src/auth/file-tokens.ts`：`file_download`（`<origin>|file_download`，1 分钟，claims `sub`=条目 id、`fileId`=附件 id，
  上游 `auth.rs:452`）和 `send`（`<origin>|send`，2 分钟，`sub`=`{send_id}/{file_id}`，上游 `auth.rs:580`）两套
  短时下载令牌；另有 Send 访问令牌（`sub`=send id，`POST /identity/connect/token` 的 `send_access` grant 签发）。
  全部用 KV 里那对 RSA 密钥签名/校验
- `src/api/attachments.ts`：附件端点全部实现
  - `POST /api/ciphers/:id/attachment/v2`：`{key,fileName,fileSize,adminRequest?}`，写附件行，回 `attachment-fileUpload`
    （`attachmentId`、`url`、`fileUploadType:0`、`cipherResponse`）
  - `POST /api/ciphers/:id/attachment/:attachmentId`：multipart `data` 文件写入 R2（key `{cipher_id}/{attachment_id}`），
    实际大小与预估差超过 1 MiB 则删行+文件并报 size mismatch（上游 ciphers.rs:1932）
  - `POST /api/ciphers/:id/attachment`：legacy 单请求上传
  - `GET /api/ciphers/:id/attachment/:attachmentId`：回附件对象 + 带 token 的下载 url
  - `DELETE /api/ciphers/:id/attachment/:attachmentId` 及 `POST .../attachment/:attachmentId/delete`：删行+文件
  - 权限：单条读取走 `canReachCipherWithAccess`；写入走 `cipherPermissions().edit`，`adminRequest=true` 时
    Owner/Admin/access_all 可直接写（上游 `CipherAccessScope`）。空间上限用 `USER_ATTACHMENT_LIMIT`（KB，未设不限制，0 禁用）
- `src/api/send-files.ts`：`POST /api/sends/file/v2`（建 Send + 回上传 url）、`POST /api/sends/:id/file/:fileId`
  （multipart 写 R2 `{send_id}/{file_id}`，名字/大小不符按上游报错，大小不符删 Send）、
  `POST /api/sends/access/file/:fileId`（带 send 访问令牌换下载 url，在这里计一次 accessCount，超过上限拒绝）；
  删除 Send/用户的文件清理也在这里
- `src/api/files.ts`：`GET /attachments/:cipherId/:fileId?token=` 和 `GET /api/sends/:sendId/:fileId?t=`，校验令牌后从 R2
  流式返回。挂在 `/` 且注册在 `/api/sends` 之前（否则被 sends 路由的 `/:id` 吞掉）

**修改**

- `src/api/cipher-serialize.ts`：`CipherContext` 加 `attachments`，`addCipherContext` 批量查附件行（sync 的固定查询数
  17→18，测试已更新）；`serializeCipher` 的 `attachments` 从恒 null 改成列表或 null
- `src/api/ciphers.ts`：挂附件路由（在 `/:id` 之前）；删条目/清空回收站时先删 R2 文件再删行
- `src/api/sends.ts`：挂 file/v2 和 upload 路由（显式带 `authMiddleware`，因为注册在 `use('*')` 之前）；
  `accessRouter` 加 `POST /access/file/:fileId`
- `src/api/identity.ts`：`connect/token` 加 `send_access` grant（解码 accessId 为 uuid，查 Send 可达性，签发 send 令牌）
- `src/index.ts`：`accessRouter` 和 `filesRouter` 挂在 `sendsRouter` 之前（匿名路由不能被 sends 的鉴权中间件抢先匹配）；
  定时任务清 Send 文件、回收站条目的附件文件
- `src/db/users.ts`：`deleteUserFiles()` 删用户前清个人条目附件文件和文件 Send 的文件；`accounts.ts`、`admin.ts` 删除用户调它
- `src/api/admin.ts`：删组织时清该组织条目的附件文件
- `src/env.ts`：`USER_ATTACHMENT_LIMIT`
- `tests/worker.ts`：加 `/__test/r2`（读写 R2，供测试断言上传/删除）
- `tests/security.test.mjs`：新增五个套件共 18 项——`item attachments` 8 项（v2/legacy 上传、下载 token、越权、删行删文件、
  超大小删预留、删条目清文件）、`send files` 5 项（建+传+访问令牌+下载、大小/名字/id 不符、过期 Send、非所有者上传）、
  `organization item attachments` 3 项（组织条目附件归属组织、只读成员拒绝、非成员 404）、`send file access limits` 1 项
  （下载计 accessCount、超过上限拒绝）、`attachment key is not rewritten by the v2 upload` 1 项（v2 上传不覆盖预留的 key）。
  sync 固定查询数 17→18

**已知限制**

- Send 只有文本/文件两种类型，仍然没有密码保护和邮件验证（cf_src 的 sends 表没有 `auth_type`/`password_hash`/`emails`
  列），所以 `send_access` 只校验可达性、不校验密码。这部分和"sync"小节里列的 send null 字段是同一批待办
- 附件上限只支持 `USER_ATTACHMENT_LIMIT`（按用户/组织同一额度）；上游的 `ORG_ATTACHMENT_LIMIT`、`USER_SEND_LIMIT` 未接入
- 附件 key 解密由客户端完成，cf_src 只存储和回传
- v2 附件上传时表单里的 `key` 不更新预留行（上游的行为：预留时定下的 key 为准）；legacy 上传才用表单的 `key`
- 下载接口不带 `Content-Disposition`：附件的文件名在加密内容里，Send 的文件名在记录里，客户端自己知道保存成什么
- 组织条目的附件变更只通知操作者本人，未推给其他可见成员（和"实时通知的余项"里 cipher 的现状一致）

### 组织管理控制台接口（2026-12-14）

补上 Web Vault 管理控制台（Admin Console）真正调用、之前会 404 或行为不对的组织接口。上游参考：
`src/api/core/organizations.rs`（成员 :1093-2180、策略 :2543-2890、集合 :421-932、组 :3180-3600、
组织 keys/API key :1134、:3603-4153）、`src/db/models/organization.rs`（`to_json` :388、
`to_json_details_for_admin` :869、`to_json_mini_details` :1009）、`src/db/models/collection.rs`。

**新增文件**

- `src/api/org-admin.ts`：管理控制台路由，挂在 `/api/organizations`（在旧的 `organizations.ts` 之前或之后
  都不影响：旧路由注册在前，先处理 `/` 和 `/:id`；新路由只处理 `users`/`policies`/`groups` 等具体段）
  - 成员：`GET /:id/users`（`includeCollections`/`includeGroups`）、`GET /:id/users/mini-details`、
    `GET /:id/users/:memberId`、`POST /:id/users/invite`、`POST /:id/users/reinvite`、
    `POST /:id/users/:memberId/reinvite`、`POST /:id/users/:memberId/accept`、`POST /:id/users/confirm`、
    `POST /:id/users/:memberId/confirm`、`PUT /:id/users/:memberId`（编辑，注册在所有静态 PUT 之后）、
    `PUT /:id/users/:memberId/revoke`、`PUT /:id/users/revoke`、`PUT /:id/users/revoke-self`、
    `PUT /:id/users/:memberId/restore[/vnext]`、`PUT /:id/users/restore`、`POST /:id/users/public-keys`、
    `DELETE /:id/users/:memberId`、`DELETE /:id/users`、`POST /:id/leave`
  - 策略：`GET /:id/policies`、`GET /:id/policies/token?token=`（邀请 token 读启用策略）、
    `GET|PUT /:id/policies/:type`（未知类型 400；未存储的策略返回 `data: {}`、`enabled: false`；
    实现了 Fill assist ↔ Single organization 的依赖检查）
  - 集合：`GET /:id/collections/details`（`collectionAccessDetails`，含 users/groups）、
    `POST /:id/collections/bulk-access`
  - 组：`GET /:id/groups`、`GET /:id/groups/details`、`POST /:id/groups`、`GET|PUT|DELETE /:id/groups/:groupId`、
    `GET /:id/groups/:groupId/details`、`GET /:id/groups/:groupId/users`、`DELETE /:id/groups`（批量）
  - 组织密钥与 API key：`GET /:id/public-key`、`GET /:id/keys`（`organizationPublicKey`）、
    `POST /:id/keys`（只在没有 keys 时写入）、`POST /:id/api-key`、`POST /:id/rotate-api-key`
    （要求 Owner + 主密码，30 位字母数字，读时复用、rotate 时更换）
  - 固定值：`GET /:id/billing/vnext/warnings`、`GET /:id/billing/vnext/self-host/metadata`
- `src/auth/invite-token.ts`：邀请 token 的签发与校验，issuer 为 `<origin>|invite`
  （签发用 `src/auth/jwt.ts` 新增的 `inviteIssuer`，与 `sendInvite` 现在用同一套）

**表结构**（只改了 `migrations/0000_initial.sql` 和 `src/db/schema.ts`）

- `organizations` 加 `public_key TEXT`：上游 `organizations.public_key`，`public-key`/`keys` 端点与创建组织时
  的 `keys.publicKey` 用它
- `users_organizations` 加 `external_id TEXT`：上游同名列，管理控制台的成员编辑保留它

**修改**

- `src/api/organizations.ts`：
  - `GET /:id`、`POST /`、`PUT /:id` 改为上游 `Organization::to_json` 的完整形状（含 `useGroups`/`usePolicies`/
    `useInviteLinks`/`planType` 等），同时保留旧测试读取的 PascalCase 字段（`Id`/`Key`/`CreationDate` 等）
  - `POST /` 在一个 `db.batch` 里建组织、Owner 成员和初始集合（上游 `create_organization`），接受
    `keys.publicKey`/`keys.encryptedPrivateKey` 和 `collectionName`
  - `PUT /:id` 改为 Owner 才能调（上游 `OwnerHeaders`），`keys` 只在还没有 keys 时写入
  - `DELETE /:id` 要求主密码（上游 `PasswordOrOtpData`；OTP 明确拒绝），放在同一批删除之前
  - 集合创建/更新会写 `collections_groups` 和 `users_collections`（以前完全忽略 `groups`/`users`，成员/组
    权限在控制台设了也不生效）；`users` 的 `id` 是 membership id，写入前解析成 user id
  - `DELETE /:id/collections/:collId` 按依赖顺序删关联行（`users_collections`、`collections_groups`、
    `ciphers_collections`）
  - `GET /:id/members` 保留（旧拼写），返回上游形状并附 PascalCase 的 `Data/Object` 以兼容旧测试
- `src/auth/guards.ts`：`getConfirmedMembership` 额外选出 `externalId`/`key`/`hasPassword`/`confirmed`/
  `createdAt`/`updatedAt`/`accessSecretManager`，并在中间件里 `c.set('orgMembership', …)`，方便路由读取
  完整的 membership 行
- `src/env.ts`：`Variables` 加 `orgMembership`
- `src/mail.ts`：`sendInvite` 接受 `orgUserHasExistingUser`，邀请链接里的该参数改为按用户是否有私钥输出
  （上游行为），之前固定写 `true`
- `src/index.ts`：挂载 `orgAdminRouter`
- `tests/security.test.mjs`：
  - 删掉 `rejects the legacy Manager role on the private key endpoint`（它插入的 `m-manager-a` 是一个
    **status 0、type 3** 的额外行，而 `getConfirmedMembership` 只取 confirmed 行；在完整跑时会让后续的 revoked
    用户拿到错误的 membership，表现为 `GET /api/ciphers/cipher-a` 404。改成"`/keys` 只返回公钥、不返回私钥"
    的用例，不再插入脏行）
  - `/keys` 的旧断言 `404` 改成 `200 + organizationPublicKey`（上游 `get_organization_keys` 是
    `public-key` 的别名）
  - 邀请测试：`/members` 现在返回空体（上游 `EmptyResult`），`orgUserHasExistingUser` 对没有私钥的受邀账号
    是 `false`
  - 新增 `organization admin console` 套件 15 项：成员列表形状与权限、邀请-接受-确认全流程与集合/组权限落库、
    跨组织集合拒绝、Admin 不能授 Owner 与最后 Owner 保护、撤销/恢复（-1 编码）与不能撤销自己、删除成员清关联、
    成员公钥批量、策略读写与未知类型、Fill assist 依赖、组 CRUD 与详情、`collections/details` 与 `bulk-access`
    （membership id → user id）、`public-key` 与 API key 主密码校验/复用/轮换、leave 的最后 Owner 保护、
    创建组织（keys + 初始集合）与带主密码删除、billing 固定值

**和上游的差别**

- **撤销状态用 -1**（确认过的取舍）：上游把撤销存成 `status - 128`（invited→-128、accepted→-127、
  confirmed→-126），恢复时加回来；cf_src 的 `getConfirmedMembership`/`loadUserAccess`/sync 都直接比较 status，
  改编码会波及登录、同步、条目可见性。所以撤销写 -1、恢复一律回到 confirmed，控制台显示 -1。已记入待办。
- **Custom 角色没有细粒度权限**：上游的 `ManageUsers`/`ManageGroups`/`ManagePolicies` 允许 Custom 成员，
  cf_src 没有 `custom_permissions` 列，这些路由按 Owner/Admin（以及组路由的 Manager）处理。请求里的
  `type: 4`（Custom）按上游"未启用自定义角色"的规则存成 Manager（3），`access_all` 由三个"管理所有集合"
  勾选框推导。
- **没有 My Items**：确认/恢复/降级时不创建默认集合；成员的 `collections` 就是他直接拿到的集合列表。
- **组织导入/导出、`-admin` 系列的账户恢复、`v2-upgrades`、`recover-account`**：没有实现（依赖 v2 账户密钥、
  `reset_password_key` 列或组织导入逻辑），控制台调用会 404。控制台的"导出"用 `/api/ciphers/export`。
- **邀请用邮件发送失败时**，会删除刚写的成员、集合/组授权，并在新建账号时删掉账号（上游行为）；没有邮件时
  账号有密码则直接 accepted，没有密码则保持 invited、注册时凭 invitations 行放行。上游在没有邮件时会额外写
  `invitations` 行，cf_src 的 invitations 表 `inviter_id` 非空，功能上注册流程只用 `email`，因此没有写。
- `PUT /:id/users/:memberId` 不实现 My Items 创建、`defaultUserCollectionName` 校验和 `custom_role_conversion_loss`；
  `revoke-self` 一律拒绝（cf_src 没有组织数据所有权策略）。
- `/plans` 仍由别处处理（控制台创建组织只读 `/organizations` 与 `/organizations/:id`，不依赖 `/plans`）。

**测试**：全量 319 项通过（正式 313 + 6 探针）。

### 条目批量操作与组织管理台接口（2026-12-14）

补上 Web Vault 主界面批量操作和 Admin Console 直接调用、之前会 404 的条目接口。上游参考：
`src/api/core/ciphers.rs:494-1280, 1408-1700, 2159-2530`、`src/api/core/organizations.rs:349, 975-1067`。

**新增路由**（都在 `src/api/ciphers.ts`，静态路径全部注册在 `/:id` 之前）

- 批量：`PUT|DELETE /ciphers`（永久删除，`CipherDeleteOptions::HardMulti`）、`POST /ciphers/delete`（永久）、
  `PUT /ciphers/delete`（进回收站，`SoftMulti`）、`PUT /ciphers/restore`、`PUT /ciphers/archive`、`PUT /ciphers/unarchive`、
  `PUT|POST /ciphers/move`。每项都按 `cipherPermissions().edit`（删除/恢复）或 `canReachCipherWithAccess`（归档/移动）逐个校验，
  任一项不通过就返回上游原文错误，不静默跳过；成功后下发一次 `SyncCiphers`（Type 4）
- 部分更新：`PUT|POST /ciphers/:id/partial`，只改当前用户的 `folderId` 和 `favorite`，只读条目也允许（上游原话）
- 共享名：`PUT|POST /ciphers/:id/collections_v2`（回 `optionalCipherDetails`）、`PUT /ciphers/:id/shared-folders`、
  `PUT /ciphers/:id/shared-folders_v2`（读 `sharedFolderIds`，回 `collectionIds` + `sharedFolderIds` 两个键）
- 新建/克隆：`POST /ciphers/create`（组织或个人的新条目）、`POST /ciphers/admin`（要求组织级条目权限），
  请求体是 `{ cipher, collectionIds }` 包装格式，旧的扁平体也接受
- 批量共享：`POST /ciphers/bulk-shared-folders`、`POST /ciphers/bulk-collections`（读 `removeCollections`/`removeSharedFolders`）
- 组织管理台：`GET /ciphers/:id/admin`、`GET /ciphers/:id/details`、`PUT|POST /ciphers/:id/admin`、
  `PUT /ciphers/:id/delete-admin`（回收站）、`POST|DELETE /ciphers/:id/delete-admin` 和 `DELETE /ciphers/:id/admin`（永久删除）、
  `PUT /ciphers/:id/restore-admin`、`DELETE|POST|PUT /ciphers/{admin,delete-admin}` 批量版、
  `GET /ciphers/organization-details`（`includeMemberItems` 被接受；无 My Items 时两种取值一致）和
  `GET /ciphers/organization-details/assigned`（组织级成员额外得到未分到任何集合的条目）
- `GET /collections`（`src/api/organizations.ts` 导出的 `collectionsRouter`）：用户可见集合列表，Web Vault 主界面调用

**权限**

- 新增 `canEditAnyCollection(membership)`（`src/auth/guards.ts`）：Owner、Admin 或 access_all 成员。上游还会放行
  带 "Edit any collection" 的 Custom 成员，cf_src 没有 `custom_permissions` 列，不能表达
- `updateCipher`（`PUT|POST /ciphers/:id`）补上写权限检查：上游 `is_write_accessible_to_user` 要求 `!readOnly || manage`，
  以前只读成员也能改组织条目。管理台路由通过 `cipherAdminScope` 标记跳过这一检查（它们已先验证组织级权限）
- `cipherAccessMiddleware` 拒绝已知静态段（`move`/`delete`/`create`/`admin` 等）作为 `:id`，防止后续路由注册在 `/:id`
  之后时被误解析

**和上游的差别**

- `organization-details` 的 `includeMemberItems=true` 没有额外效果：cf_src 没有 My Items 默认集合，组织条目全都列在同一列表里
- 批量删除/恢复/移动用逐条查询和写入，没有包进 `db.batch`：上游是事务，cf_src 在失败中途会留下已处理的部分
  （和现有 `DELETE /api/ciphers/:id` 的行为一致；后续可以把整批放进 `db.batch`）
- 组织条目的批量变更只通知操作者本人（`SyncCiphers`），没有逐个推给其他可见成员（和"实时通知的余项"同一批待办）

**测试**：`tests/security.test.mjs` 新增 6 个 describe、共 23 项——批量移动/删除/恢复/归档、`partial` 对只读条目、
`collections_v2`/`shared-folders`、`GET /collections`、管理台 view/update/trash/restore/delete、`organization-details` 与
`assigned`、`/ciphers/create` 包装体与 `/ciphers/admin` 权限、`bulk-shared-folders`、写权限校验。原 "cipher and collection
authorization" 里对批量 DELETE 的断言从 200 改成 400（上游对不可写条目报错）。全量 305 项通过。

### 主密码改造（2026-12-09）


### 2FA 现状（2026-12-09）

- **路由**：`/api/two-factor`（`GET /two-factor`、`POST /two-factor/get-authenticator`、`POST|PUT|DELETE /two-factor/authenticator`、`POST /two-factor/get-email`、`POST /two-factor/send-email`、`PUT|DELETE /two-factor/email`、`POST /two-factor/send-email-login`、`POST /two-factor/get-recover`）
- **未实现的**：`get-device-verification-settings`、Duo、YubiKey、WebAuthn、U2F


- **存储格式**：`users.password_hash` 存 `$s2$<iterations>$<base64 salt>$<base64 digest>`，表结构不变。`users.salt` 列删掉了（salt 已在字符串里），`users.password_iterations` 保留并写成服务端的 100000
- **和上游的差别**：上游把 salt 和迭代次数放在各自的列里，cf_src 放进字符串本身，这样以后调迭代次数不用改表也不用写数据迁移
- **和 NodeWarden 的差别**：NodeWarden 对非 `$s2$` 开头的值会直接和提交值比较，cf_src 不兼容任何旧格式
- **登录提示统一为** `Username or password is incorrect. Try again`（上游原文），用户不存在和密码错返回完全一样的响应
- **实测耗时**（Miniflare/workerd）：PBKDF2-SHA256 100000 次约 6.6ms，600000 次约 35.8ms。免费版 Workers CPU 上限 10ms，所以服务端二次哈希取 100000
- **CPU 风险**：改密码、改 KDF 这类请求要算两次（验证旧密码 + 设置新密码），约 13ms，超过免费版 10ms；登录还要加上 RS256 签名。本机耗时也不等于 Cloudflare 线上耗时。NodeWarden 同样如此仍能运行，但首次部署后要看后台 CPU 时间，留意 Error 1102


## 5. 待办

### 建议优先处理

- **管理面板已补全**（2026-12-13）：页面见下面"管理面板"小节；剩余差距列在"Phase 4 剩余"里
- **客户端连接与设备模块已补全**（2026-12-13）：`/api/config`、`/api/now`、`/api/version`、注册新格式、账户 keys/revision-date/verify-password/api-key/avatar/security-stamp、`/api/devices`、`/api/users/:id/public-key`、登录助手 auth request、SignalR 实时通知。详见下面"客户端连接与设备模块"小节

- **`/api/sync` 已实现**（2026-12-13）：挂上了登录校验，照上游返回 profile、folders、collections、policies / policiesNew、ciphers、domains、sends、userDecryption。详见下面"sync"小节
1. **rotatekey 只做了密码校验**：真正的密钥轮换（重新加密所有条目）没实现，客户端密钥通过 `/api/accounts/keys` 存
2. **删账号的 OTP 那条路**：上游 `PasswordOrOtpData` 支持一次性密码，cf_src 只支持主密码，OTP 会被明确拒绝

### Web Vault 剩余（2026-12-14）

- ~~组织成员/组/策略管理、组织 `public-key`/`api-key`、集合权限落库~~：2026-12-14 完成，见"组织管理控制台接口"小节

- **v2 账户密钥（阻断从 Web Vault 注册页新建的账号解锁）**：需要给 `users` 加
  `signed_public_key`/`security_state`/`security_version` 三列，并新增 `user_signature_key_pairs` 表
  （上游 `migrations/sqlite/2026-10-09-120000_user_crypto_v2`）；注册/`post_keys`/`post_set_password`
  要保存 `accountKeys` 的 v2 部分，`accountKeys`/token/profile/sync 响应要带上
  `signedPublicKey`/`signatureKeyPair`/`securityState`。这是表结构改动，做之前要先确认
- `POST /api/accounts/key-management/user-key-id`（key id 回填，上游 `accounts.rs:1879`）：
  现在返回 404，v1 账号每次登录 Web Vault 都会报一次，不影响使用
- ~~Web Vault 用到的附件、Send 文件下载~~：2026-12-14 完成，见"附件与 Send 文件"小节。
  ~~条目批量操作、组织管理台条目接口、`partial`/`move`/`shared-folders`/`collections_v2`~~：2026-12-14 完成，
  见"条目批量操作与组织管理台接口"小节。其余缺失 API（图标服务、组织成员/组/策略管理、组织 `public-key`/`api-key`、
  v2 账户密钥）见 `research/web-vault-hosting-plan-2026-12.md` 阶段 2
- **组织成员撤销编码**：现在撤销写 `status = -1`、恢复一律回到 confirmed（上游是 ±128 编码，恢复会回到原状态）。
  要完全一致需要改 `getConfirmedMembership`、`loadUserAccess`、sync 和 admin 里所有 status 判断，单独立项
- **组织导入/导出、`-admin` 账户恢复、`v2-upgrades`、`recover-account`、`revoke-self`**：未实现，见上一小节
- **Custom 角色细粒度权限**：没有 `custom_permissions` 列，管理控制台的 Custom 相关入口按 Owner/Admin 处理
- 首次真实部署要观察 assets 上传耗时（99 MB / 273 文件，dry-run 只读本地）；若太慢，可按计划只保留
  `locales/en`（45 MB → 约 1 MB）
- Web Vault 首次登录会显示"安装浏览器扩展"引导页（页面自身的 onboarding，可用
  `SUPPRESS_ONBOARDING_INTERSTITIALS` 关掉），以及 `#/setup-extension` 的"稍后添加 → 跳转到网页 App"才能进库

### Phase 4 剩余

- **实时通知的余项**（2026-12-13 已接通 hub）：匿名 hub 只限了每个请求对象 25 个连接，还没按 IP 计数（上游按 IP 限 25）；send / folder 变更尚未逐处下发（已覆盖 cipher create/update/trash、admin 停用/deauth/改角色、auth request）；组织条目的变更只通知了操作者本人，没有推给其他可见成员
- **管理面板**（2026-12-13 完成主要部分，见"管理面板"小节）：剩余——设置页的真实配置读写（Workers 配置来自 env/secret，页面只展示）、Manager 晋升 Custom 时的权限损失校验（上游 `custom_role_conversion_loss`，cf_src 没有 `custom_permissions` 列）、`DELETE /users/:id/sso`（没有 SSO 关联）、`/test/smtp`、逐用户的集合权限编辑、`last_active` 的完整度（cf_src 用 devices.updated_at 近似上游的 device last_active）

### Phase 1 剩余

- Admin 移除用户 2FA 端点（上游 `admin.rs` 的 `remove_2fa`）✅ 已完成；组织管理员重置成员 2FA（上游 `organizations.rs` 约 3748 行）⏳ 未做，也要用 `removeAllTwoFactor()`
- 组织 2FA 策略：用户移除最后一个 2FA 方式后撤销不满足策略的成员资格（上游 `two_factor/mod.rs` 的 `check_2fa_state` 和 `enforce_2fa_policy`）
- 事件日志：上游恢复登录时记 `UserRecovered2fa` 事件，cf_src 还没有事件系统
- 登出通知：管理员停用/删除用户时上游会 `send_logout` 通知客户端下线。cf_src 的 NotificationDO 有 `/send` 广播端点，但没人调用，消息格式（上游 `UpdateType::LogOut = 11`）也没实现
- ~~R2 附件文件清理~~：2026-12-14 完成，删用户/条目/组织时按 `{cipher_id}/{attachment_id}` 清文件（见"附件与 Send 文件"小节）
- **密码登录要 device_identifier**：上游要求密码登录必须带 device_identifier（`identity.rs:78`），cf_src 没强制，会签出没有 device 的访问令牌。上游的每个请求都按设备查，所以这种情况上游不会出现
- ~~`users.twoFactorEnabled`~~：列和 6 个同步更新点已删（2026-12-13），profile、admin 用户列表/详情都改成实时查 twofactor 表（`findTwoFactorMethods`，只算 type < 1000）
- `send-email-login` 的 auth request 和 SSO 两条路（上游 `email.rs:80` 起），cf_src 都没有这两个流程，现在明确拒绝
- ~~条目的组织管理控制台接口~~：2026-12-14 完成，见"条目批量操作与组织管理台接口"小节
- ~~条目的附件与 Send 文件路由~~：2026-12-14 完成（见"附件与 Send 文件"小节）
- ~~`partial`、`shared-folders`、`move`、`collections_v2`~~：2026-12-14 完成（见"条目批量操作与组织管理台接口"小节）。剩余：`get-device-verification-settings`、`/ciphers/:id/collections-admin`、`/ciphers/:id/shared-folders-admin`（管理员改集合的专用名，普通集合路由已覆盖同一能力）、`/ciphers/bulk-shared-folders` 的 `delete-account` 等非条目类路由
- Duo、YubiKey、WebAuthn、U2F 等其余 2FA 方式

### 配置项（cf_src 目前没有布尔/数值配置体系）

- `DISABLE_2FA_REMEMBER`（上游默认 false），目前 remember 功能无法关闭
- `TWO_FACTOR_REMEMBER_DAYS`（上游 1~90，默认 30），目前是 `src/auth/jwt.ts` 里的常量
- `ADMIN_SESSION_LIFETIME`（上游默认 20 分钟），目前是常量

### 安全与代码质量

- ~~安全响应头~~：2026-12-14 完成，`src/api/web-vault.ts` 的 `applyAppHeaders()`，见"官方 Web Vault 托管"小节
- admin JWT 登出后不能立即作废，已签发的 token 在 20 分钟内仍有效（上游也是这样）；要即时作废需要服务端会话存储
- `src/mail.ts` 的 `sendMail` 里有测试用的拦截钩子 `__VAULTWARDEN_MAIL_CAPTURE__`，建议改成通过 env 注入发信函数
- 邀请邮件的 `orgUserHasExistingUser` 写死为 `true`，上游按受邀人是否已有账号动态判断
- `tests/zprobe.test.mjs` 的 6 项只打日志、不做断言，建议删除或改成正式测试
- 组织权限：schema 没有 `custom_permissions`，Custom 角色的"管理用户"权限无法表达；也没有逐用户的集合权限表
- 组织私钥端点目前只允许 Owner/Admin，比上游更严格（上游还允许有"管理用户"权限的 Custom 角色）
- `users.two_factor_remember` 这一列已从表结构里删掉（上游 users 表也没有这一列，remember token 存在 devices 行上）

### 官方 Web Vault 托管（2026-12-14）

按 `research/web-vault-hosting-plan-2026-12.md` 的第一阶段实现：官方 Bitwarden Web Vault 的构建产物由
Workers Static Assets 托管，`/` 从原来的 JSON 端点列表换成了 Web Vault 首页。

**新增文件**

- `scripts/sync-web-vault.sh`：从 `dani-garcia/bw_web_builds` 的 release 下载 `bw_web_v2026.11.2.tar.gz`，
  核对 `sha256sums.txt`，解压到 `web-vault/`（已加进 `.gitignore`，不进 git），删除 `*.map`（最大 54 MiB，
  超过 25 MiB 单文件上限）和 `app-id.json`（由 Worker 生成）。实测 273 个文件、99 MB。不带代理直连 GitHub
  约 3 分钟；本机需要代理时用 `https_proxy=http://127.0.0.1:10808 bash scripts/sync-web-vault.sh`。
- `scripts/build-web-css.mjs` + `scripts/templates/vaultwarden.scss.hbs`（上游 commit `c03195e1` 的副本）：
  用自写的小 Handlebars 子集（`if`/`unless`/`else`/partial/`and`/`or`/`not`/`webver`）渲染模板，再用 `sass`
  编译成 `src/static/web-vault.css`（1314 字节压缩后，进 git）。`npm run build:web-css` 重新生成，
  `tests/web-vault-css.test.mjs` 会检查产物是否过期。固定选项：SSO/YubiKey/WebAuthn/passkey/应急访问
  隐藏，Email 2FA 保留（邮件是可选配置）。
- `src/api/web-vault.ts`：`GET /`（index.html，`public, max-age=600`）、`GET /index.html`（302 到 `/`）、
  `GET /css/vaultwarden.css`（ETag + 304）、`GET /app-id.json`（`ids[0]` 用 DOMAIN 的 origin，
  `application/fido.trusted-apps+json`）、其余 GET 兜底到 `ASSETS`（`public, immutable, max-age=604800`）。
  未命中时：`/api`、`/identity`、`/admin`、`/notifications`、`/alive` 前缀回 JSON 404，其余回 Web Vault 自带的
  `404.html`。`ASSETS` 未绑定时（测试实例）回 JSON 404，不崩。安全头 `applyAppHeaders()` 也在这里：
  照上游 `src/util.rs:28-140` 的 CSP（`*-connector.html` 不带 CSP/X-Frame-Options）、图片用窄 CSP、
  `Permissions-Policy`、`Referrer-Policy`、`nosniff`、`X-Robots-Tag`、`X-XSS-Protection: 0`、
  `Cross-Origin-Resource-Policy`。
- `tests/fixtures/web-vault/`：测试用的小 fixture（`index.html`、`app/main.js`、`404.html`、
  `webauthn-connector.html`、`.well-known/`），不依赖 99 MB 的真实产物。

**修改**

- `wrangler.toml`：`[assets]`（`directory = "./web-vault"`、`binding = "ASSETS"`、`run_worker_first = true`、
  `not_found_handling = "404-page"`），以及把 `**/*.css` 声明为 Text 模块（wrangler 默认规则只含 `.sql`）。
- `src/env.ts`：`ASSETS?: Fetcher`。
- `src/index.ts`：删除 `GET /` JSON、`/login`、`/register` 内联页面；`/login`、`/register` 改为 302 到 `/`；
  全局安全头中间件改用 `applyAppHeaders()`（CSP 现在对 API 也生效，和上游 fairing 一致）；
  Web Vault 路由最后挂载。`Cache-Control` 只在该路由没设置时才补 no-store。
- `tests/security.test.mjs`：`startWorker()` 多一个 `assets` 参数（Miniflare 的 `env.ASSETS = { type: 'assets' }`
  + `assets.directory`，已实测可行）；"built-in pages" 套件换成 "web vault routes" 10 项：
  `/`、`/index.html` 302、静态文件长缓存、CSS/ETag/304、`app-id.json`、404（HTML 与 JSON）、
  CSP 与 connector 例外、API/identity/admin 优先于兜底、`/login` `/register` 302、无 ASSETS 时 404。
- `package.json`：`build:web-css`、`sync-web-vault` 脚本，`sass@1.109.0` devDependency；
  `test:bundle` 不再先跑 `wrangler deploy --dry-run`（`web-vault/` 未同步时它会在测试开始前就失败），
  改由 `tests/build.mjs` 直接用 esbuild 打包（`.sql`、`.css` 都用 text loader）。

**实测（本地 `wrangler dev --local-protocol https`，headless Chrome 加载真实 Web Vault）**

- 页面能打开：`/#/login`、`/#/signup`、`/#/vault` 正常渲染，中文界面，无 404 静态资源。
- 注册：`send-verification-email` → `register/finish` 返回 200（为此放宽了注册请求的 key 解析：
  2026.11 Web Vault 发的是 `accountKeys.publicKeyEncryptionKeyPair`，cf_src 原来只认
  `publicKey`/`encryptedPrivateKey`/`userAsymmetricKeys`；现在两种都接受，v2 签名密钥和 security state
  没有列存，被忽略，账号按 v1 建）。
- 登录 + 解锁：**v1 格式账号**（客户端发 `key` + 扁平 `keys`）可以解锁，创建条目、刷新后条目还在
  （浏览器实测，`POST /api/ciphers` 200）。账号侧边栏会报一个
  `POST /api/accounts/key-management/user-key-id` 404（上游有、cf_src 没有的 key id 回填端点），不影响使用。
- **从 2026.11 Web Vault 的注册页新建的账号解锁不了**：客户端发的是 v2 格式（`signatureKeyPair`
  + `securityState` + `signedPublicKey`），服务端丢掉这些字段后返回的 `AccountKeys` 是 v1 形状，
  Web Vault 的解锁走 SDK，报 "Cryptography Initialization error"。用官方 SDK 交叉验证过：用户 key 和
  私钥本身都能正常解密（说明 Key/PrivateKey 内容没错），是 v2 状态缺失。修复需要加表结构
  （`users.signed_public_key`/`security_state`/`security_version` + `user_signature_key_pairs` 表，
  照上游 `migrations/sqlite/2026-10-09-120000_user_crypto_v2`），当前没有做。


Chrome 插件（Bitwarden 2026.10）报错的具体原因和修复。插件登录链路：`GET /api/devices/knowndevice`（带 X-Request-Email / X-Device-Identifier 头，无会话）→ `POST /identity/accounts/prelogin/password` → `POST /identity/connect/token` → 解析响应里的 `UserDecryptionOptions`，缺了就抛 "User Decryption Options are required for client initialization"。

- **prelogin 路径**：新增 `POST /identity/accounts/prelogin` 和 `/identity/accounts/prelogin/password`（上游 `src/api/identity.rs:1185`、`:1190`），复用现有 `preloginKdfSettings`。旧的 `/identity/prelogin` 保留给内置登录页（上游已不再提供该路径）
- **token 响应**：登录和刷新两处都补上 `UserDecryptionOptions`（`HasMasterPassword`、`MasterPasswordUnlock` 的 `Kdf`/`MasterKeyEncryptedUserKey`/`MasterKeyWrappedUserKey`/`Salt`）、`AccountKeys`（`src/api/identity-keys.ts`，照上游 `src/api/identity.rs:754-771`）；字段名从自造的 `ForcePasswordChange`/`ResetMasterPassword`/`UnofficialServer` 改为上游的 `ForcePasswordReset`，并去掉上游没有的字段
- **JWT claim**：`verified` 改名为 `email_verified`（上游 `src/auth.rs:213`，插件从 access token 里读这个名字）。取值照上游 `User::verified()`：没有配置邮件时一律算已验证
- **refresh token**：`sub` 从用户 id 改为设备 id（上游 `RefreshJwtClaims.device_token`，`src/auth.rs:1492`），否则刷新时按 id 查不到设备。这修掉了此前刷新必定报 "Device not found" 的问题
- **knowndevice**：`GET /api/devices/knowndevice` 注册在鉴权中间件之前，免登录，解析 URL-safe base64 邮箱头，返回布尔值（上游 `src/api/core/accounts.rs:2324-2377`）
- **CORS**：预检不再用固定头列表，改为回显 `Access-Control-Request-Headers`（Hono 不传 `allowHeaders` 时就是上游 `src/util.rs:186-199` 的行为）。这样插件新增的 `Bitwarden-Client-Version`、`Is-Prerelease` 等头不需要逐次加白名单
- **注册链路**：新增上游三个端点 `POST /identity/accounts/register/send-verification-email`、`/accounts/register/verification-email-clicked`、`/accounts/register/finish`（上游 `src/api/identity.rs:1223/1272/1291`）。没有邮件配置时 send-verification-email 直接返回 JWT 字符串（和上游 `SIGNUPS_VERIFY` 关闭时一致）；`register/finish` 要求验证 token 和密钥对，名字取自 token 的 claims。旧的 `/identity/register` 保留，两条路径共用 `createRegisteredUser`
- **注册验证 issuer**：`registerVerifyIssuer` = `<origin>|register_verify`（`src/auth/jwt.ts`，上游 `JWT_REGISTER_VERIFY_ISSUER`）
- **新测试**：`tests/security.test.mjs` 新增 `official client login and registration` 套件，覆盖三个 prelogin 路径、token 响应的解密选项和 AccountKeys、刷新响应、knowndevice（登录前/后/别的设备/未注册邮箱/缺头）、CORS 预检（含回显任意请求头）、完整注册 → 登录、缺 token/错邮箱的注册拒绝、插件格式的 register/finish；测试里同时断言 `users.id` 和 token 的 `sub` 是 GUID 形状

### 插件登录报 "userid is required"（2026-12-14，已修）

Chrome 插件登录时报 `userId is required`，**不是服务端接口的问题**：登录请求本身已经成功（D1 里能看到插件建的新设备），失败在客户端解析响应之后。

- **原因**：插件 `saveAccountInformation`（`popup/main.js`，源码 `libs/auth/src/common/login-strategies/login.strategy.ts` 基类）取 access token 的 `sub`，交给 `AccountService.addAccount`；后者先用 `Utils.isGuid` 校验，不匹配就抛 `"userId is required"`（`libs/common/src/auth/services/account.service.ts`，`libs/guid/src/index.ts` 的 `guidRegex = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i`）。线上种子账号的 `users.id` 是 `test-user-1`，不是 GUID，于是即使登录成功，插件也会停在这一步。上游的 `UserId` 就是 `uuid::Uuid::new_v4()`（`src/util.rs:430`），注册/邀请建的账号本来就是 GUID；cf_src 的注册和管理面板邀请也用 `crypto.randomUUID()`，只有手工种子的测试账号不是。
- **处理**：把远程 D1 里的种子账号 `test-user-1` 改写成 GUID `67ed4265-7c33-491b-9236-b50c44bd1ad4`，并按"先插入新 id 的用户行 → 改 devices/ciphers/folders/sends 的 `user_id` → 删旧行"的顺序执行（D1 开着外键，不能先改父表）。改写前确认其它用户相关表（favorites、emergency_access、event、invitations 等）引用为 0，改动前的行备份在 `/tmp/vw-backup/`。改写后线上登录返回的 `sub` 已是 GUID，sync 的 `profile.id` 与之一致。
- **测试**：注册流程和 token 响应相关的测试补了断言，确认 `users.id` 和 access token 的 `sub` 都是 GUID 形状，避免再次用非 GUID 的 id 种子账号。
- **2026-12-14 重新部署**（Version ID `bdfc599d-903a-41d5-af9d-c2307ab56b0a`）：CORS 改为回显请求头；线上回归通过——prelogin 200、登录 `sub` 为 GUID、`email_verified: true`、`UserDecryptionOptions`/`AccountKeys` 都在、sync 200 且 `profile.id` 与 `sub` 一致、refresh 200、knowndevice 已登录后 true。
- **2026-12-14 删除 `/vault`**（Version ID `fbd904c1-31b1-49e1-aa06-ac4cb920ff35`）：`/vault`、`/vault/` 现在 404，`/login` 登录后不再跳转；线上 `/vault` 404、`/login` 200、`/alive` 200、`/api/config` 200。

### 首次部署（2026-12-14，仅用于测试）

- **部署地址**：https://vaultwarden.xi0ob0h3.workers.dev （Cloudflare 账号 `812154c28952d9fbd973a4a8deec7b73`）
- `wrangler.toml` 已改为指向这个账号下的资源：D1 `vaultwarden-db`（`34b087ab-dbdf-4424-9893-89397e5dcc94`）、R2 `vaultwarden-storage`、KV `vaultwarden-kv`（`138bdec0c2cc4248aed44c8ea3ec727a`）、Queue `async-tasks`；远程 D1 已执行 `0000_initial.sql`
- `DOMAIN` 先设为 workers.dev 地址，2026-12-14 绑定自定义域后改为 `https://bd.paid.us.ci`；`ADMIN_TOKEN` 通过 `wrangler secret put` 设置（随机 43 字符，见下方“测试用账号与凭据”）
- **Durable Objects 必须用 SQLite 后端**：原来 `new_classes` 在免费版上部署会报 `10097: In order to use Durable Objects with a free plan, you must create a namespace using a new_sqlite_classes migration`，两个 DO 都只用 hibernation WebSocket 和 key-value storage API，改成 `new_sqlite_classes` 后部署成功
- **本机 wrangler 的坑**：wrangler 会去找账号 `af47d26089ab17abb80afcaad753c5c9`（"Frankiejun account"，不在当前 OAuth 登录的账号列表里），导致 `d1 list` / `r2 bucket list` 报认证错误；`wrangler whoami` 显示的却是实际账号。工作命令前加 `CLOUDFLARE_ACCOUNT_ID=812154c28952d9fbd973a4a8deec7b73` 绕开
- **本机访问需要代理**：直连 workers.dev 会被 reset，走 `-x http://127.0.0.1:10808`（系统代理），且 HTTP/2 偶发 reset，curl 加 `--http1.1 --retry 3 --retry-all-errors`
- **冒烟结果**（全部通过）：`/alive`、`/api/config`、`/login`、`/admin` 页面；admin token 登录（错误 token 拒绝、正确 token 302 + cookie）与 `/admin/api/users`、`/admin/api/diagnostics`；`/identity/prelogin`（已注册/未注册邮箱都返回）；密码登录拿 access token；`/api/sync`、`/api/accounts/profile`、创建 cipher、创建 folder、创建 Send；WebSocket `/notifications/hub?access_token=…` 返回 101；未登录 401、错误 admin token 401
- **注册路径是 `/identity/register`**，不是 `/identity/accounts/register`（后者 404，上游也是这个路径）
- **待用户确认**：`DOMAIN` 目前是 workers.dev 地址，如果要绑自定义域需要改 `[vars]` 并重新部署；本次部署只用于测试，没配邮件
- **未配置邮件**：没有 `RESEND_API_KEY` / `MAIL_FROM`，邀请、验证邮件、新设备邮件都不会发出，`mailEnabled` 为 false

### 测试用账号与凭据（2026-12-14 部署时写入远程 D1）

- 测试用户：邮箱 `smoke@example.com`，主密码 `DeployTest123!`，KDF PBKDF2 600000（客户端输入主密码，客户端自己算 client hash 后发登录请求）
- `users.id = 67ed4265-7c33-491b-9236-b50c44bd1ad4`（2026-12-14 从 `test-user-1` 改为 GUID，见上面"插件登录报 userid is required"），`security_stamp = stamp-smoke-1`，`email_verified = 1`
- 管理员 token：`Ly3zJUrcT8Pr-zNp_d-4EtmQcg8NU9hKFzHslGujY1g`（Worker secret `ADMIN_TOKEN`）
- **2026-12-14 修正**：此前种子的服务端哈希是按 `deploytest@example.com` 的盐存的，和 `smoke@example.com` 对不上，登录必然失败；已按 `smoke@example.com` 重新生成
- 用户登录用的 client hash（PBKDF2 600000，salt 为小写邮箱）：`2QfdqN05adUQlqAXVstE/e4za/88+SN1JWVsvTt4Iks=`
- 服务端存的 password_hash：`$s2$100000$Vj4jIFAgiGmGckrdUyGw+oguq7p/3kVvobf1bbWBt7s=$6aYYB6Q6gEVMCAXjA42fk+OYnp3rz53eAcx0sIp9Oyo=`
- 2026-12-14 **重新生成**了这个账号的客户端密钥（`akey`、`private_key`、`public_key`）：原来那套是用别的口令加密的，插件登录后解锁时报 "Cryptography error, The decryption operation failed"。新的一套用 Bitwarden 官方 SDK（`@bitwarden/sdk-internal` 的 `PureCrypto.encrypt_user_key_with_master_password` / `make_user_key_aes256_cbc_hmac` / `symmetric_encrypt_bytes`：PBKDF2-SHA256 600000，salt 为小写邮箱）生成，`private_key` 用新用户密钥加密。写回后用同一个 SDK 从线上登录响应里验证：`Key` 解出 64 字节用户密钥、`PrivateKey` 解出 RSA 私钥、导出的公钥与 `public_key` 一致。同一账号下此前冒烟测试写入的占位条目（`2.aBcD`、`2.folder`、`2.send`，不是合法加密串）已删除
- 注意：手写脚本复刻 Bitwarden 的 HKDF 容易错——`stretchKey` 是 **HKDF-Expand**（PRK 直接是主密钥），不是 WebCrypto `HKDF` 的 extract+expand；之前一版就是因此生成了一对"自己验证能过、插件解不开"的密钥。以后重建这类账号直接用 SDK，不要手写
- 这条账号是手工插入 D1 种子出来的，不是走注册流程建的；注册流程已用独立邮箱完整验证过并删掉临时账号

### 首次部署时需要用户自己做

- 注册 Resend，验证发信域名，运行 `wrangler secret put RESEND_API_KEY`，在 `wrangler.toml` 的 `[vars]` 加 `MAIL_FROM`
- 在远程 D1 执行全部 migrations（`wrangler d1 migrations apply vaultwarden-db --remote`）——本次已完成

## 6. 给后续会话的注意事项

- **表结构改两处**：`migrations/0000_initial.sql`（开发阶段只保留这一个文件，直接改它，不新增 migration）和 `src/db/schema.ts`。`src/index.ts` 的 `initDatabase()` 运行时导入这个文件，不再有副本；`src/db/schema.ts` 是 Drizzle 侧的映射，改列名/类型/默认值时两边都要改，"database schema" 那个测试套件会逐列比对，报错信息里写明是哪张表的哪一列。测试用的是 Miniflare 内存 D1，表结构来自 `initDatabase()`，不读 `migrations/`。改完删掉本地 `.wrangler/state/v3/d1` 再 `wrangler d1 migrations apply vaultwarden-db --local`
- **每次改完都跑**：`npx tsc --noEmit`、`npm test`、`npx wrangler deploy --dry-run`。汇报测试数时把正式测试和 `zprobe` 探针分开
- **测试基建的坑**：Miniflare 的 `dispatchFetch` 默认跟随重定向，会吞掉 302 上的 `Set-Cookie`，需要 `redirect: 'manual'`；限速 binding 在测试里是共享的，登录类测试要用不同 IP 或独立实例
- **编码约束**：不用 `any` 或类型断言绕过类型问题；以上游 Rust 代码的实际行为为准，不凭记忆；超出任务范围、会改变业务逻辑或表结构的改动，先停下来问
- **上游参考位置**：Rust 源码在 `/Volumes/data/git/vaultwarden/src/`，2FA 在 `src/api/core/two_factor/`，登录在 `src/api/identity.rs`，邮件在 `src/mail.rs`，配置默认值在 `src/config.rs`
- **执行方式**：Claude Code 由用户在终端直接操作。通过 Quick 远程调度时，auto 权限模式的安全分类器多次故障，长会话还出现过上下文超限，所以改为现在的方式
