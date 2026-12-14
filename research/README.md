# Vaultwarden → Cloudflare Workers 移植研究

> 研究日期: 2026-06-02（初版）/ 2026-12-03（更新）/ 2026-12-08（执行进度）
> 项目: Vaultwarden（非官方 Bitwarden 服务器实现）
> 目标平台: Cloudflare Workers

## 研究文件

| 文件 | 内容 | 说明 |
|------|------|------|
| [architecture-overview.md](./architecture-overview.md) | Vaultwarden 架构概览 | 技术栈、数据模型、API 结构（2026-06 基线，架构层面结论仍有效） |
| [feature-inventory.md](./feature-inventory.md) | 功能清单与 Worker 适配评估 | 所有功能及迁移适合度（2026-06 基线） |
| [worker-migration-analysis.md](./worker-migration-analysis.md) | 迁移分析 | 挑战、方案、路线图（2026-06 基线） |
| [upstream-changes-2026-12.md](./upstream-changes-2026-12.md) | **上游变更分析（新增）** | 2026-06~2026-12 上游 1.37.0→1.37.5 的安全修复、新功能、破坏性变更，逐项评估是否适合移植 |
| [migration-gap-analysis.md](./migration-gap-analysis.md) | **现状差距分析（新增）** | 直接比对 `src/`（Rust）与 `cf_src/src/`（TS）当前代码，列出完全未移植模块与已移植模块的具体缺口，含安全性问题 |
| [migration-plan-2026-12.md](./migration-plan-2026-12.md) | **移植执行计划与进度** | 按 Phase 0~4 排期；第 4~6 节记录执行进度、待办和给后续会话的注意事项，开新会话时先读这三节 |
| [README.md](./README.md) | 本文件 | 研究摘要和结论 |

## 2026-12 更新摘要

> **进度（2026-12-08）**：Phase 0 已完成，下文提到的两个安全阻断问题都已修复；Phase 1 已完成 TOTP、remember token、邮件模块主体和新设备通知。详见 [migration-plan-2026-12.md](./migration-plan-2026-12.md) 第 4 节。以下是 2026-12-03 的原始分析，保留作背景。

本地仓库在 2026-12-03 执行了一次 `git pull`，上游代码从 2026-06-02 的基线
前进到了 1.37.5（期间发布 1.37.0~1.37.5 共 6 个版本，含两次集中安全修复）。
与此同时，`cf_src` 移植代码在这半年里也有进展（D1 schema 已覆盖全部 27 张表），
但 **API/业务逻辑层的实现进度明显落后于数据层**，且发现两个安全阻断级问题：

1. **2FA 校验形同虚设**：当前 `identity.ts` 只检测用户是否开启了 2FA
   provider，并没有真正校验客户端提交的验证码/断言。
2. **限速是进程内内存 Map，不是分布式实现**：在 Workers 多 isolate 环境下
   基本不生效，与上游"给登录/认证端点加限速"的安全修复方向相反。

详见 [migration-gap-analysis.md](./migration-gap-analysis.md) 第 3 节，
以及 [migration-plan-2026-12.md](./migration-plan-2026-12.md) 的 Phase 0。

### 项目概况（原始评估，架构层面仍有效）

Vaultwarden 是用 Rust 编写的 Bitwarden 兼容服务器，包含:
- **150+** API 端点
- **20+** 数据模型
- **30+** 邮件模板
- **8** 个定时任务
- **7** 种两步验证方式
- **10+** 外部服务集成

### 当前 CF 移植版实际完成度（2026-12 现场核查）

| 状态 | 范围 | 说明 |
|------|------|------|
| ✅ 数据层基本完整 | D1 schema 27 张表 | 覆盖用户/组织/Cipher/2FA/事件/Send/紧急访问/SSO 等全部实体 |
| ⚠️ API 层仅覆盖部分模块 | accounts/ciphers/organizations/identity/sends/admin/folders/notifications（8 个模块，18 个 TS 文件） | 且路由数量普遍少于 Rust 版对应模块（如 organizations: 37 vs 71） |
| ❌ 完全未移植 | 2FA 各 Provider、emergency_access、events、push、icons、sso、public(LDAP)、mail、web 静态资源 | 详见 migration-gap-analysis.md |

### 关键挑战（原始评估，仍然有效）

1. **语言重写**: Rust → TypeScript（完全重写）
2. **数据库替换**: Diesel → Drizzle + D1
3. **WebSocket**: 需要 Durable Objects
4. **文件存储**: OpenDAL → R2
5. **邮件服务**: SMTP → Resend/Email Workers（CF 版尚未实现，见本次更新）
6. **密码哈希**: Argon2id → WASM 或外部服务
7. **定时任务**: job_scheduler_ng → Cron Triggers
8. **速率限制**: governor → Durable Objects/KV（CF 版当前用内存 Map，需改造，见本次更新）

### 推荐技术栈（原始评估，CF 版已基本按此落地）

| 组件 | 当前 | 目标 |
|------|------|------|
| 语言 | Rust | TypeScript |
| 框架 | Rocket | Hono |
| ORM | Diesel | Drizzle |
| 数据库 | SQLite/MySQL/PostgreSQL | D1 |
| 存储 | OpenDAL/S3 | R2 |
| 缓存 | moka | KV |
| WebSocket | rocket_ws | Durable Objects |
| 定时任务 | job_scheduler_ng | Cron Triggers |
| 邮件 | lettre SMTP | Resend |
| 密码哈希 | argon2 crate | argon2-wasm |

### 迁移路线图（2026-12 更新版，详见 migration-plan-2026-12.md）

| 阶段 | 内容 | 预计时间 |
|------|------|------|
| Phase 0 | 安全阻断修复：分布式限速、2FA 占位逻辑、组织成员权限统一校验、IP 解析对齐上游 | 3-5 天 |
| Phase 1 | 邮件模块、2FA（TOTP/Email）真实实现 | 1.5-2 周 |
| Phase 2 | Emergency Access、Events、Organizations/Ciphers 补全 | 2-3 周 |
| Phase 3 | SSO/OIDC、推送通知、图标服务 | 2-3 周（可并行） |
| Phase 4 | WebAuthn 无密码登录、LDAP 导入、Web Vault 静态资源、Admin 面板、长尾 feature flag | 视需要排期 |

### 可行性结论

**⚠️ 有条件可行，且本次更新发现需要先补安全债**

Workers 边缘计算性能优秀，D1/R2/KV 生态完善，数据层设计已经做得比较完整。
但 API 层实现进度落后于数据层，且存在两个安全阻断级缺口（2FA 校验、分布式
限速），建议严格按 Phase 0 → Phase 4 的顺序推进，不要在安全债没还清之前
去追上游的新功能或开始新模块。

## 参考资源

- [Cloudflare Workers 文档](https://developers.cloudflare.com/workers/)
- [D1 数据库文档](https://developers.cloudflare.com/d1/)
- [R2 对象存储文档](https://developers.cloudflare.com/r2/)
- [Durable Objects 文档](https://developers.cloudflare.com/durable-objects/)
- [Hono 框架文档](https://hono.dev/)
- [Drizzle ORM 文档](https://orm.drizzle.team/)
- [Vaultwarden GitHub](https://github.com/dani-garcia/vaultwarden)
- [Vaultwarden Releases](https://github.com/dani-garcia/vaultwarden/releases)
- [Bitwarden API 文档](https://bitwarden.com/help/api/)
