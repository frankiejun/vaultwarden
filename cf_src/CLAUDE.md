# cf_src：vaultwarden 的 Cloudflare Workers 移植

这个目录是 vaultwarden（Rust 写的 Bitwarden 兼容服务端）在 Cloudflare Workers 上的 TypeScript 移植。
技术栈：Hono + Drizzle ORM + D1，另有 KV、R2、Durable Objects、原生 Rate Limiting Binding。

## 开始任何任务前

1. 先读 `/Volumes/data/git/vaultwarden/research/migration-plan-2026-12.md` 第 4~6 节（执行进度、待办、注意事项）。
2. 上游 Rust 源码在 `/Volumes/data/git/vaultwarden/src/`，它是行为的标准答案。常用位置：
   - 路由挂载：`src/main.rs`（core 路由挂在 `/api`，identity 挂在 `/identity`，admin 挂在 `/admin`）
   - 账户：`src/api/core/accounts.rs`；条目和 sync：`src/api/core/ciphers.rs`；组织：`src/api/core/organizations.rs`
   - 2FA：`src/api/core/two_factor/`；登录：`src/api/identity.rs`；令牌校验：`src/auth.rs`
   - 数据模型：`src/db/models/`；表结构：`src/db/schema.rs`；配置默认值：`src/config.rs`；邮件：`src/mail.rs`
3. 上游的路径、请求体、返回字段、错误信息原文，都以上游代码为准。结论要写出文件和行号，不要凭记忆。
   以前就出过这种错：凭记忆把 2FA 路由挂到了 `/api/accounts/two-factor`，上游实际是 `/api/two-factor`，官方客户端根本调不到。

## 项目状态

- 开发阶段，**从未上线，没有任何用户和线上数据**。不需要兼容旧数据，也不写数据迁移代码。
- 表结构只有 `migrations/0000_initial.sql` 一个迁移文件，表结构改动直接改它，不新增 migration。

## 工作方式

- **先调查，再动手。** 收到功能任务时，先只读：列出上游对应的实现（接口、请求体、返回格式、关键行为，带文件和行号），
  对照 cf_src 现状列出缺什么、哪里不一致，给出实现方案。然后停下来，等确认后再改代码。
  任务里明确说了"直接实现"时可以跳过这一步。
- **遇到这些情况先停下来问**：要改表结构；有多种合理做法；改动超出任务范围，或者会改变已有的业务逻辑；
  可能删到不属于当前用户的数据；上游代码和任务描述不一致时，指出来，以上游为准。
- cf_src 没有的上游功能（My Items、事件日志、组织 2FA 策略等），照上游"没有就不输出"或输出 null，汇报时列出来，记成待办。
- 一个会话只做一个模块。做完开新会话或 `/clear`，长会话容易超出上下文。

## 编码约束

- 不用 `any`，也不用类型断言绕过类型检查。
- 敏感值（密码 hash、token、验证码、恢复码）的比较一律用常量时间比较。
- 登录失败时，不能让人从响应内容或耗时判断出邮箱是否已注册（用户不存在时也要做同样的哈希计算）。
- 访问令牌每次都要校验 security stamp、用户是否存在、设备是否存在（`src/auth/guards.ts` 的 `authMiddleware`）。
- 多条写操作要么都成功、要么都不生效时，用 `db.batch()`（D1 的 batch 是事务性的）。
- D1 默认开着外键约束，建表语句里没有 `ON DELETE CASCADE`，也不要加。删除数据时在代码里按依赖顺序逐张表删。
- 服务端密码哈希：PBKDF2-SHA256，100000 次，存成 `$s2$<次数>$<salt>$<digest>`（`src/auth/password-verifier.ts`）。
  不要改成上游的 600000 次，免费版 Workers 每个请求只有 10ms CPU。

## 已有的共享代码（优先复用，不要另写一套）

- 主密码：`src/auth/user-password.ts`（`checkValidPassword`、`setUserPassword`）
- JWT 和各种 issuer：`src/auth/jwt.ts`
- 2FA 方式查询（只算类型 < 1000）：`src/db/two-factor.ts`（`findTwoFactorMethods`、`removeAllTwoFactor`）
- 设备的 remember token：`src/db/devices.ts`（`clearTwoFactorRememberByUser`）
- 删除用户：`src/db/users.ts`（`deleteUser`）
- 成员状态和角色常量：`src/db/membership.ts`（状态：撤销 -1、已邀请 0、已接受 1、已确认 2；角色：Owner 0、Admin 1、User 2、Manager 3、Custom 4）
- 条目可见范围和权限：`src/api/cipher-access.ts`；条目序列化：`src/api/cipher-serialize.ts`
- profile / 组织序列化：`src/api/profile-serialize.ts`；文件夹、策略、send：`src/api/list-serialize.ts`
- 邮件：`src/mail.ts`（Resend HTTP API；用 `isMailEnabled(env)` 判断邮件是否已配置）
- 限速：`src/auth/rate-limit.ts`

## 表结构改动

- 只改两处：`migrations/0000_initial.sql` 和 `src/db/schema.ts`。
  `src/index.ts` 的 `initDatabase()` 在运行时直接导入 SQL 文件，不用改。
- 漏改其中一处的话，`tests/security.test.mjs` 里的 "database schema" 测试会报出是哪张表的哪一列。
- 改完后删掉本地 `.wrangler/state/v3/d1`，再运行 `npx wrangler d1 migrations apply vaultwarden-db --local`。

## 测试

- 测试用 Miniflare 内存 D1，表结构来自 `initDatabase()`；入口是 `tests/worker.ts`，主要用例在 `tests/security.test.mjs`。
- 测试专用的端点只加在 `tests/worker.ts` 里，不要放进 `src/`。
- 已知的坑：
  - Miniflare 的 `dispatchFetch` 默认跟随重定向，会吞掉 302 上的 `Set-Cookie`，要传 `redirect: 'manual'`
  - 限速 binding 在测试里是共享的，登录类测试要换不同的 IP 或用独立实例
  - 种子用户必须有 `security_stamp`，否则令牌会被拒
  - `tests/zprobe.test.mjs` 是只打日志、不做断言的诊断探针，不算正式测试
- 新功能要有测试，覆盖正常路径、权限边界（别人的数据、未登录、角色不够）和错误信息。

## 每次改完都要做

1. `npx tsc --noEmit`：0 错误
2. `npm test`：全部通过。汇报时把正式测试数和 zprobe 探针数分开写
3. `npx wrangler deploy --dry-run`：构建通过，写上打包体积
4. 更新 `research/migration-plan-2026-12.md`：第 4 节的验证状态和进度，第 5 节的待办（做完的删掉，新发现的加上）

## 汇报格式

- 新增和修改的文件
- 每一项要求是怎么做的，和上游哪里不一样、为什么
- 记成待办的事项
- 测试结果、dry-run 结果
- 和任务描述不一致的地方，以实际代码为准，如实说明。没做完、没验证过的，直接写没做完、没验证，不要写成"已完成"
