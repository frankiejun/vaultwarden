# 上游 Vaultwarden 变更分析（2026-06 ~ 2026-12）

> 研究日期: 2026-12-03
> 背景: 本地仓库 `git log` 显示今天刚完成一次 `git pull`（fast-forward），
> HEAD 从克隆时的提交 `d626ea8`（2026-06-02，对应原有 research 文档的基线版本）
> 前进到 `e8ad85f`（2026-12-03）。期间上游 dani-garcia/vaultwarden 发布了
> **1.37.0 → 1.37.5** 共 6 个版本。
> 数据来源: GitHub Releases 页面 + 各版本 Discussion（因本机 git 环境
> xcode-select 异常、无法在沙箱里跑 `git log -p`，改用上游公开 changelog
> 逐版核对，结论与本地 `src/` 当前代码内容一致）。

## 1. 版本总览

| 版本 | 发布日期 | 定位 | 需要同步的理由 |
|------|------|------|------|
| 1.37.0 | 2026-07-24 | 功能+安全修复 | 8 个安全公告（SSRF、跨组织访问等） |
| 1.37.1 | 2026-07-29 | 补丁 | 修复邀请链接 bug，Alpine 构建问题 |
| 1.37.2 | 2026-08-22 | 补丁 | 客户端兼容性修复 |
| 1.37.3 | 2026-09-13 | 功能+安全修复 | SSO_SIGNUPS_ALLOWED、2FA 记住令牌撤销、prelogin 限速 |
| 1.37.4 | 2026-10-05 | **重大** | 7 个安全公告（含 1 个 High 8.1），多个破坏性变更 |
| 1.37.5 | 2026-11-01 | **重大** | 2 个安全公告，Emergency Access/2FA 新 payload 格式 |

结论：这半年不是小补丁积累，而是**两次集中的安全修复批次**（1.37.4、1.37.5）
加上若干新功能/新 client feature flag。CF 移植版目前连基础的 2FA 校验、
紧急访问、事件日志都还没做，必须先弄清楚这些安全修复的内容，避免把
"已知有漏洞的旧行为"原样搬到新代码里。

## 2. 安全修复（必须同步，优先级最高）

### 1.37.0（8 项，均为 Medium）
- SSRF via 图标端点（GHSA-hw4g-2v3f-74x5 / GHSA-vh5m-fc9v-m84g）
- 跨组织 Cipher 访问（GHSA-xwf8-pjh7-h589）
- 目录导入绕过组织策略（GHSA-88qc-6ch9-mc3j）
- Send 访问计数绕过（GHSA-rxhg-2pw9-vf25）
- 未认证 WebSocket 洪水 DDoS（GHSA-96f7-78q5-j345）
- 跨组织 Secret 共享（GHSA-455c-vgg9-jxw8）
- 组织导入鉴权缺陷（GHSA-f3qw-qg77-hmm4 / GHSA-jq2g-h4xr-4mcr）
- Manager 角色的组织数据枚举（GHSA-rqf8-2568-r7mc）

**CF 影响**：图标服务、组织导入、Send、组织数据访问 CF 版都还没实现，
属于"还没做所以也不可能复现旧漏洞"，但实现时必须按修复后的逻辑写，
不能按 2026-06 版本的 Rust 代码（修复前）抄。

### 1.37.4（7 项，含 1 个 High）
- **组织成员撤销后仍保留访问权限（High 8.1，GHSA-69q9-v8p6-xvx3）**——
  CF 版 `guards.ts` 的 `orgMemberMiddleware` 目前只在"走中间件的路由"上检查
  `status`/`enabled`，需要确认所有 cipher/collection 访问路径都复用该中间件，
  而不是绕过去直接查库。
- 两步验证缺陷（Medium 6.8）
- 组织邀请缺陷（Medium 6.8）
- 附件缺陷（Medium 6.5，对应 PR #7450 "enforce quota at v2 metadata reservation"）
- 组织事件日志缺陷（Medium 4.3）
- Cipher 共享缺陷（Medium 4.3）
- **组织 API Key 可被 Admin 查看（Low 3.8）**——升级后 Admin 也不能再看到 Key，
  CF 版 `organization_api_key` 表已建，实现时直接按"不可逆查看、只能轮换"设计。

### 1.37.5（2 项，均 Medium）
- 网站图标缺陷（Medium 5.3）
- 紧急访问缺陷（Medium 4.3）—— **直接影响 CF 版即将要做的 emergency_access 模块**，
  实现时必须对照修复后的 Web 2026.9.0 payload 格式（见下节），不要参照旧格式。

### 散落的安全类 PR（1.37.0~1.37.5）
- `fix(security): revoke 2FA remember tokens when credentials or 2FA change`（#7682）
- `fix(security): rate limit prelogin and auth request endpoints`（#7681）
- `Delete auth requests when deleting a user`（#7837）
- `Send logout notification when deleting a user`（#7839）
- `Escape request values in log messages`（#7921，日志注入防护）
- 配置校验收紧：非法配置值直接拒绝启动，数值型选项有更严格的类型限制

**结论**：CF 版 `guards.ts` 当前的限速是"每个 isolate 内存 Map"，和 Workers 的
无状态/多实例特性不兼容，和上游这几次"给 prelogin/auth-request 补限速"的安全修复
方向正好矛盾——补的功能本身在 CF 版里还没有真正生效。这是 P0 问题。

## 3. 新功能（非安全修复，评估是否适合移植）

| 功能 | 来源版本 | CF 适合度 | 理由 |
|------|------|--------|------|
| `SSO_SIGNUPS_ALLOWED` | 1.37.3 | ✅ 适合 | 纯配置开关，`sso_auth`/`sso_users` 表已在 CF schema 里，等 SSO 模块落地时顺带加 |
| `SSO_AUTHORIZE_BODY` | 1.37.0 | ✅ 适合 | 同上，SSO 模块的一部分 |
| Admin 重置用户 2FA | 1.37.3 | ✅ 适合 | 纯逻辑+邮件通知，依赖邮件模块（目前 CF 版缺失） |
| 2FA 记住时长可配置 | 1.37.5 | ✅ 适合 | 配置项，做 2FA 模块时一起加 |
| 2FA `userVerificationToken`（Authenticator/Email/Duo） | 1.37.0 | ✅ 适合 | 做 2FA 模块时按新格式实现，不要做旧格式再改 |
| Vault banner policy | 1.37.4 | ⚠️ 可延后 | 新策略类型，依赖 `org_policies` 表已就位，优先级低于基础策略类型 |
| `organizationsNew`/`policiesNew` sync 字段 | 1.37.4 | ✅ 适合 | sync 响应里加字段，成本低，建议和 ciphers/organizations sync 一起做 |
| 新 client feature flag（card-scanner、windows-autotype、fill-assist、biometrics-sdk-ipc、new-item-types 等） | 1.37.4/1.37.5 | ✅ 适合（低成本） | 本质是把 `EXPERIMENTAL_CLIENT_FEATURE_FLAGS` 透传给客户端，不涉及后端业务逻辑，可顺手在 `/api/config` 一起实现 |
| Emergency Access 新 payload 格式（Web 2026.9.0+） | 1.37.5 | ✅ 必须 | CF 版 emergency_access 还没实现，直接按新格式设计，无需兼容旧格式 |
| 账户恢复新 payload 格式（Web 2026.9.0+） | 1.37.5 | ✅ 必须 | 同上，账户恢复（admin/组织层面重置密码）要按新格式来 |
| 注册邮箱验证"已点击"回调端点 | 1.37.5 | ⚠️ 可延后 | 依赖邮件验证流程先打通 |
| 补充缺失的审计事件（HTTP auth / policy revocation） | 1.37.5 | ✅ 适合 | events 模块落地时一并加全 |
| Org policies 的 `revision_date` | 1.37.5 | ✅ 适合 | `org_policies` 表加一个时间戳字段，client 侧用于判断是否需要重新拉取策略 |
| OpenDAL S3 参数支持 | 1.37.0 | 🔄 不直接适用 | CF 版用 R2 原生绑定（`storage/r2.ts`），不需要抄 OpenDAL 的 S3 参数逻辑，但如果以后要支持"自定义 R2/S3 兼容endpoint"可以参考其参数设计 |

## 4. 破坏性变更（移植时要避免踩坑）

1. **`IP_HEADER` 取 IP 的方向反了**：1.37.4 起，当设置 `IP_HEADER=X-Forwarded-For` 时，
   取"从右数第一个不在 `IP_HEADER_TRUSTED_PROXIES` 里的地址"，而不是最左边那个。
   CF 版如果要在 Workers 里自己解析转发链（而不是直接信任 `cf-connecting-ip`），
   必须按这个新规则实现，否则限流和日志会用错 IP。
2. 以下 feature flag 已被移除（客户端已不再读取）：`ssh-agent`、`ssh-key-vault-item`、
   `mutual-tls`、`anon-addy-self-host-alias`、`simple-login-self-host-alias`、
   `pm-25373-windows-biometrics-v2`、`pm-26340-linux-biometrics-v2`、
   `desktop-ui-migration-milestone-1~4`、`cxp-import-mobile`、`cxp-export-mobile`——
   CF 版做 feature flag 透传时不要再支持这些。
3. `DUO_USE_IFRAME`（旧版 Duo Traditional Prompt）已移除，CF 版做 Duo 2FA 时直接按
   OIDC 流程（`duo_oidc.rs` 对应逻辑）做，不用管 iframe 模式。
4. 新增邮件模板 `email/recover_twofactor`（两步恢复码登录后发送）——CF 版邮件模块
   落地时这个模板要带上。
5. 废弃端点已移除：`POST /identity/accounts/register`、`POST /api/accounts/prelogin`
   旧格式——CF 版 `identity.ts` 现有的 `prelogin` 实现需要核对是不是新格式（返回
   KDF 参数），不要再支持任何旧版兼容字段。
6. 配置校验变严格：非法值直接拒绝启动而不是静默兜底。CF 版 `env.ts` 目前只是一个
   类型声明，没有做校验逻辑，补充配置模块时要把这个规则带上（尤其是各种
   `*_SECONDS`/`*_MAX_BURST`/`*_DAYS` 数值上下限）。
7. 绑定的 Web Vault 升级到 **2026.10.1**（最低兼容 2026.7.1）。CF 版如果要自己
   serve 静态资源（对应 `web.rs`，目前只有一个 `login.html` 占位），需要同步到
   这个版本，否则客户端兼容性修复（本节列的多项）都对不上。

## 5. 结论与建议

- **不建议**现在就去追上游每一个新功能/新 client feature flag；多数新功能
  （SSO 增强、vault banner policy、新 item 类型）都建立在 CF 版目前**完全没有**
  的模块之上（SSO、policies、events），追新功能之前必须先把这些模块的基础实现
  搭起来。
- **必须**在实现 2FA、限速、紧急访问、组织成员权限这几块时，直接按 1.37.4/1.37.5
  修复后的行为设计，不要照抄 2026-06 版本（修复前）的 Rust 逻辑——这是本次升级
  最大的实际价值：把"研究基线"从一个有已知漏洞的版本，更新到当前安全版本。
- 需要同步更新 `feature-inventory.md` 的功能清单（见
  `migration-gap-analysis.md`）和总体路线图（见 `migration-plan-2026-12.md`）。
