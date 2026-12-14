# Vaultwarden 架构概览

> 分析日期: 2026-06-02
> 项目: Vaultwarden (非官方 Bitwarden 服务器实现)
> 语言: Rust (Edition 2024)
> 许可证: AGPL-3.0-only

## 1. 项目简介

Vaultwarden 是一个用 Rust 编写的、与 Bitwarden 客户端完全兼容的服务器实现。它以单二进制文件运行，支持 Web、桌面和移动端的官方 Bitwarden 客户端。

## 2. 技术栈

| 组件 | 技术 |
|------|------|
| Web 框架 | Rocket 0.5.1 |
| 数据库 ORM | Diesel 2.3.9 |
| 连接池 | r2d2 |
| 认证 | JWT (jsonwebtoken), RSA-2048, Argon2id |
| 2FA | totp-lite, yubico_ng, webauthn-rs |
| SSO | openidconnect 4.0.1, moka (缓存) |
| 邮件 | lettre (SMTP/sendmail) |
| HTTP 客户端 | reqwest + hickory-resolver |
| WebSocket | rocket_ws + rmpv (MessagePack) |
| 模板引擎 | Handlebars |
| 存储 | Apache OpenDAL (本地文件系统 + S3) |
| 限速 | governor |
| CSS 编译 | grass_compiler (SCSS) |
| 定时任务 | job_scheduler_ng |
| 并发 | dashmap, tokio, futures |

## 3. 数据库支持

- **SQLite** (默认, 56 个迁移文件)
- **MySQL/MariaDB** (55 个迁移文件)
- **PostgreSQL** (46 个迁移文件)

使用 Diesel 的 `#[derive(MultiConnection)]` 实现多数据库支持，通过编译时 feature flag 选择。

## 4. 核心数据模型

20+ 个数据模型:
- `User` - 用户账户
- `Cipher` - 密码库条目
- `Organization` - 组织
- `Membership` - 组织成员关系
- `Collection` - 集合
- `Device` - 设备
- `Send` - Bitwarden Send
- `Event` - 事件日志
- `EmergencyAccess` - 紧急访问
- `Group` - 组织分组
- `OrgPolicy` - 组织策略
- `TwoFactor` - 两步验证配置
- `Attachment` - 附件
- `AuthRequest` - 认证请求
- `SsoAuth` - SSO 认证
- `Archive` - 创新存档

## 5. API 路由结构

```
{basepath}/
├── /api/                    # 核心 API
│   ├── /api/accounts/       # 账户管理
│   ├── /api/ciphers/        # 密码库条目 CRUD
│   ├── /api/organizations/  # 组织管理
│   ├── /api/sends/          # Bitwarden Send
│   ├── /api/folders/        # 文件夹
│   ├── /api/emergency-access/ # 紧急访问
│   ├── /api/events/         # 事件日志
│   ├── /api/two-factor/     # 两步验证
│   └── /api/public/         # 公共 API (LDAP 导入)
├── /identity/connect/       # 认证/令牌端点
├── /admin/                  # 管理面板
├── /notifications/hub/      # WebSocket 通知
├── /icons/                  # 网站图标服务
└── /                        # Web Vault 静态文件
```

## 6. 定时任务

| 任务 | 默认频率 | 功能 |
|------|----------|------|
| Send 清理 | 每小时 | 清理过期的 Send |
| 垃圾桶清理 | 每天 | 清理超过 N 天的垃圾条目 |
| 不完整 2FA 通知 | 每分钟 | 检测密码正确但 2FA 未完成的登录 |
| 紧急访问通知提醒 | 每小时 | 提醒紧急访问请求 |
| 紧急访问超时授权 | 每小时 | 处理超时的紧急访问请求 |
| 事件清理 | 每天 | 清理超过保留期的事件日志 |
| 认证请求清理 | 每分钟 | 清理过期的认证请求 |
| Duo 上下文清理 | 每分钟 | 清理过期的 Duo 上下文 |
| SSO 未完成认证清理 | 每天 | 清理 SSO 未完成的认证 |

## 7. 外部服务集成

- **Bitwarden 推送服务** (US/EU)
- **SMTP 邮件** (支持 OAuth2 XOAUTH2)
- **Duo Security** (iframe 和 OIDC 两种模式)
- **YubiKey OTP**
- **HaveIBeenPwned** (密码泄露检查)
- **Apache OpenDAL** (S3 存储)
- **LDAP/目录导入**

## 8. 安全特性

- CSRF 保护
- 内容安全策略 (CSP)
- 速率限制 (governor)
- SSRF 防护
- DNS 解析 (hickory-resolver)
- Argon2id 密码哈希
- RSA-2048 JWT 签名
- Cookie SameSite 保护
- 邮件 XSS 防护
- SVG 净化
- 设备验证
- 新设备登录邮件通知
- 不完整 2FA 检测
