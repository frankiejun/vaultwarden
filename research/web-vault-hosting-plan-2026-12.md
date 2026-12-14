# 官方 Web Vault 托管方案（2026-12-14）

> 状态：**阶段 1 与阶段 2 的条目相关部分已完成（2026-12-14）；阶段 2 其余接口待做**
> 结论先行：用 Workers **Static Assets** 托管官方 Web Vault 的构建产物；产物从
> `dani-garcia/bw_web_builds` 的 release tarball 取（已验证与 `vaultwarden/web-vault` 镜像
> `/web-vault` 目录逐字节一致，不需要 Docker）；`/` 由 Worker 返回 `index.html`，
> `/css/vaultwarden.css` 在构建期生成；其余静态文件交给 assets 路由。

---

## 1. 任务与范围

用户要求：把官方 Web Vault 的构建产物托管到 Workers（用静态资源），从而在 cf_src 里拥有
"管理 vault 的网页"，而不只是一个 `/login` 表单。

需要说清楚的范围边界：

- **托管的是官方 Bitwarden Web Vault 的产物**。上游 vaultwarden 的源码仓库里**没有**这份产物
  （`git ls-files` 查过：没有 `index.html`、`.wasm`、`locales/`，也没有 `.gitmodules`；本机上游仓库根
  `.gitignore` 里的 `web-vault` 只是给本地放产物用的）。上游的做法是从 Docker 镜像
  `docker.io/vaultwarden/web-vault:v2026.11.2` 里 `COPY --from=vault /web-vault ./web-vault`
  （`docker/Dockerfile.debian:30,198`、`docker/DockerSettings.yaml:2`）。**镜像是搬运渠道，不是构建来源**：
  同一版本的产物在 `dani-garcia/bw_web_builds` 的 release tarball 里也有，且与镜像内容逐字节一致
  （见 2.1），所以不需要 Docker。
- 不是自己写一个 vault 页面——cf_src 之前删掉的 `/vault` 演示页就是因为"明文提交条目"被删的
  （`research/migration-plan-2026-12.md` 第 4 节"内置页面"）。
- **vault 数据的增删改查仍然由现有 API 完成**。Web Vault 需要的 API 有一部分 cf_src 还没有
  （见 3.2），所以第一阶段的目标是"页面能打开、能登录、能看能改个人条目"，组织管理控制台
  等接口补齐后再开放。
- **不做**：不重新构建 Web Vault 前端源码（那是 Bitwarden clients 仓库，体积和工具链都不适合
  放进本仓库）；不修改产物里的加密逻辑；不引入 Node 运行时依赖到 Worker。

---

## 2. 上游做法（对照）

| 事项 | 上游 vaultwarden | 依据 |
|------|------------------|------|
| 文件来源 | 构建时从 Docker 镜像 `vaultwarden/web-vault:v2026.11.2` 取 `/web-vault`，`COPY --from=vault /web-vault ./web-vault`；镜像内容来自 `dani-garcia/bw_web_builds` | `docker/Dockerfile.debian:30,198`、`docker/DockerSettings.yaml:2` |
| 目录配置 | `WEB_VAULT_FOLDER` 默认 `web-vault/`，`WEB_VAULT_ENABLED` 默认 true | `src/config.rs:575,641` |
| `/` | 返回 `web-vault/index.html`，`Cache-Control: public, max-age=600`（`Cached::short`） | `src/api/web.rs:150-152` |
| `/index.html` | 302 到 `{domain_path}/` | `src/api/web.rs:155-159` |
| 其余文件 | `#[get("/<p..>", rank=10)]` 兜底读文件，`Cache-Control: public, immutable, max-age=604800` | `src/api/web.rs:223-225`、`src/util.rs:206-240` |
| `/css/vaultwarden.css` | **运行时**用 Handlebars 渲染 `scss/vaultwarden.scss`（根据配置隐藏 SSO、2FA Email、Send、密码提示等菜单），再编译 SCSS，带 ETag | `src/api/web.rs:82-148`、`src/static/templates/scss/vaultwarden.scss.hbs` |
| `/app-id.json` | WebAuthn FIDO trusted apps，`application/fido.trusted-apps+json`，7 天缓存 | `src/api/web.rs:166-203` |
| `/.well-known/apple-app-site-association` | JSON，7 天缓存 | `src/api/web.rs:205-219` |
| 安全头 | 全局 fairing：CSP（connector.html 除外）、`X-Frame-Options: SAMEORIGIN`、`Referrer-Policy: same-origin`、`nosniff`、`X-XSS-Protection: 0`、`Cross-Origin-Resource-Policy: same-origin`、默认 `Cache-Control: no-cache, no-store` | `src/util.rs:28-140` |
| 404 | 404.hbs 模板（"return to the web-vault" 链接） | `src/api/web.rs:52-64`、`src/static/templates/404.hbs` |
| 上游路由挂载 | web 路由挂在 `basepath + "/"`，core 挂 `/api`，identity 挂 `/identity`，notifications 挂 `/notifications` | `src/main.rs:583-589` |

### 2.1 产物来源：tarball，不用 Docker

2026-12-14 实测对比：

| | tarball `bw_web_v2026.11.0.tar.gz`（`dani-garcia/bw_web_builds` release，45 MB） | Docker 镜像 `vaultwarden/web-vault:v2026.11.0` 的 `/web-vault` |
|---|---|---|
| 文件清单 | 302 个文件，与镜像**完全相同** | 302 个文件 |
| 抽查 sha256（`index.html`、`app/main.*.js`、`app/vendor.*.js`、`vw-version.json`、`.well-known/apple-app-site-association`、一个懒加载 chunk） | 全部一致 | — |
| 解压方式 | `tar -xzf`，不需要 Docker | 需要 Docker Desktop + `--platform linux/amd64` |
| 去 map 后 | 96 MB / 271 个文件 | 相同 |

- 本机 Docker Desktop 是 arm64，拉这个镜像必须 `--platform linux/amd64`（实测直接拉报
  `no matching manifest for linux/arm64/v8`）。tarball 不需要任何容器运行时，脚本更简单、CI 也能跑。
- **版本选择**：上游 `docker/DockerSettings.yaml:2` 当前钉的是 **v2026.11.2**（digest
  `sha256:bf02077d…`）。`bw_web_builds` 已有 `v2026.11.2`（2026-12-11 发布，48 MB，304 个文件，
  含 `app-id.json` 和 `.well-known/`）。方案里文件数量/体积以 11.2 为准，与 11.0 差异只是
  13 个 chunk 的哈希文件名（非 map 文件数量与结构一致）。
- 早期版本的 tarball（如 v2026.10.1）**没有** `.well-known/`，被 cf_src 拿来举例的 `app-id.json`
  内容也还是 Bitwarden 官方的。11.0 起两者都有，选 11.2 即可。
- 校验：release 附带 `sha256sums.txt` 和 `.asc` 签名；脚本里至少要核对 `sha256sums.txt`。

镜像实测（用 2026.11.0 镜像与 tarball 交叉验证过；11.2 的数字见上）：

- 302 个文件，180 MB；其中 **31 个 `.map` 共 84 MB**（最大 `981.42e8eb5f1cf86999e391.js.map` 54.1 MiB）
- 去掉 sourcemap 之后约 **96 MB / 271 个文件**：67 个语言包目录（`locales/*/messages.json`）45 MB、
  2 个 Rust SDK wasm 约 16 MB、图片 4.8 MB、JS（不含 map）28 MB
- 自带上文列出的 `.well-known/apple-app-site-association`、`vw-version.json`、`version.json`、
  `app-id.json`、`404.html`、7 个 `*-connector.html`（全局路由里 `redirect-connector` 等）
- **没有** `css/` 目录（`index.html` 里 `<link rel="stylesheet" href="css/vaultwarden.css">`
  由上游运行时生成）

---

## 3. cf_src 现状调查

### 3.1 与托管 Web Vault 直接相关的现状

- `src/index.ts:156-165` 的 `GET /` 返回 JSON（"Vaultwarden (Cloudflare Workers)" + 端点列表）。
  上线后 Web Vault 要占用 `/`，这个 JSON 必须让路（建议删掉，`/api/config` 已经承担了同样的作用）。
- `src/index.ts:182-346` 的 `GET /login`、`GET /register` 是内联 HTML；`/login` 的脚本登录成功后
  只显示"请去官方客户端"，不跳转（2026-12-14 删除 `/vault` 时改的）。Web Vault 上线后这两个页面
  应该退役或重定向到 `/`：官方 Web Vault 自己带登录、注册页面，且 AGPL 下它本来就可能被链到
  本服务器（`Web Vault` 注册要求 `publicKey`，cf_src 的 `/login` 也做不到）。
- `wrangler.toml` 目前没有 `[assets]` 配置；`src/env.ts` 的 `Env` 没有 `ASSETS` 绑定。
- 全局中间件（`src/index.ts:110-150`）给**所有**响应加 `Cache-Control: no-store`，并且**没有 CSP**。
  上游的反过来：默认 no-store，但静态文件路由显式覆盖为长缓存；CSP 只在 web 路由上。
- 没有任何"按上游模板渲染 CSS"的代码。
- 测试：`tests/security.test.mjs` 的 "built-in pages" 套件断言 `/login` 的内容和 `/vault` 404；
  测试实例是 Miniflare `dispatchFetch`，没有 Worker 版本级 assets 路由。

### 3.2 Web Vault 对后端接口的实际依赖（当前缺口）

Web Vault 打开后的主链路：`/api/config` → `prelogin` → `login`（`/identity/connect/token`）→
`/api/sync` → 条目/文件夹/组织增删改查。

- **已有**：`/api/config`、`prelogin`、登录/刷新、`/api/sync`、个人条目 CRUD（含 trash/restore/
  archive）、文件夹 CRUD、Send CRUD（含文件，存在 `sends.file` 列）、`/api/settings/domains`、
  `/api/accounts/*`、2FA（TOTP/Email/恢复码）、实时通知 SignalR、组织的基础列表/成员/集合。
- **缺失，会直接影响 Web Vault 功能**（详见第 4 节待办）：
  - **附件**：`POST /api/ciphers/:id/attachment`、v2、`/attachment/:id`、`/attachment/:id/share`，
    以及访问 `/attachments/*` 下载——Web Vault 条目详情页直接调用，现在会 404。
  - **Send 的文件下载**：上游 `GET /api/sends/:id/:fileId` 返回文件流；cf_src 目前只有 JSON。
  - **组织管理控制台**的 `-admin` 系列（`/ciphers/admin`、`/ciphers/:id/admin`、`/ciphers/:id/details`、
    `/collections/:id/details` 等）：组织管理员页面会调用。
  - **组织管理**：成员确认/拒绝/重发邀请、组 CRUD、策略 CRUD、`/organizations/:id/api-key`、
    `/organizations/:id/public-key`、`/organizations/:id/keys`、导入、回收站、`confirm` 流程等。
  - `partial`（`PUT /api/ciphers/:id/partial`）、`move`、`shared-folders`、`collections_v2`。
  - 图标服务 `/icons/:domain/icon.png`（Web Vault 条目列表显示网站图标；没有时条目只是没图标，
    不会报错，但体验差）。

结论：**托管页面本身不难；难的是页面用到的 API 覆盖度**。方案按"先能用、再补全"分两期。

---

## 4. 方案

### 4.1 总体结构

```
cf_src/
  web-vault/                 # 从镜像解出的官方产物（不进 git；见 4.2）
    .assetsignore            # 排除 *.map 和 vw-version.json/version.json（见 4.3）
    .well-known/...
    index.html
    ...
  scripts/sync-web-vault.sh  # 从 bw_web_builds release tarball 同步 web-vault/ 的脚本（不用 Docker）
  scripts/build-web-css.mjs  # 生成 src/static/web-vault.css 的构建脚本（sass，devDependency）
  src/static/web-vault.css   # 构建产物，进 git（见 4.5）
  src/api/web.ts             # GET /、/index.html、/css/vaultwarden.css、/app-id.json
  src/api/web-vault.ts       # 静态文件相关的响应工具（安全头、缓存头）
  wrangler.toml              # [assets] 段
  src/index.ts               # 删 GET /、/login、/register；挂载 web 路由
  src/env.ts                 # ASSETS?: Fetcher
```

`wrangler.toml` 新增：

```toml
[assets]
directory = "./web-vault"
binding = "ASSETS"
run_worker_first = true
not_found_handling = "404-page"
```

**为什么 `run_worker_first = true`**：CSP 和 `Cache-Control` 都要按上游加在静态文件上，而静态文件
路由默认不经过 Worker。用 `run_worker_first = true` 让 Worker 先处理，`ASSETS.fetch()` 取到文件后
加头返回。代价是每个静态请求都算一次 Worker 调用（免费版 10 万/天，个人自用足够；本地与线上行为
一致，测试也好写）。备选：`run_worker_first = ["/"]` + `_headers` 文件给静态文件加固定头。后者
请求数更省，但 `_headers` 的 100 条规则上限和"按路径写死 CSP"与上游"connector.html 不带 CSP"
这类动态规则冲突，且 wrangler 4.171 实测 `.assetsignore` 在这个版本上没生效（见 4.3 的验证），
`_headers` 也不适合承载需要按配置变化的内容。方案选前者。

**为什么 `not_found_handling = "404-page"`**：workspace 里有现成的 `404.html`（Bitwarden 自己的
"Page not found"）。但要注意 `run_worker_first = true` 时未命中文件的请求先到 Worker，所以
Worker 里要显式 `ASSETS.fetch(request)` 再判断 status：404 时回 `404.html`（上游是 Vaultwarden
风格的模板，但用 Web Vault 自带的 404 页更协调；两者都注明"回 web vault"）。

### 4.2 Web Vault 文件来源与更新

- 版本钉死：**v2026.11.2**（与上游 `docker/DockerSettings.yaml:2` 一致；镜像 digest
  `sha256:bf02077dabcc0a4259b1cd0ff8279950c47c58615b7ab503c45dac866c7ff830`）。
- `scripts/sync-web-vault.sh`：从 `dani-garcia/bw_web_builds` 下载对应版本的
  `bw_web_vX.Y.Z.tar.gz` → 核对 `sha256sums.txt` → `tar -xzf` 到 `web-vault/`（tarball 顶层就是
  `web-vault/`）→ 删除 `*.map` 和 `app-id.json` → 写 `.assetsignore`。**不需要 Docker**（见 2.1）。
  上游升级时改脚本里的版本号重跑。
- `web-vault/` 加进 cf_src 的 `.gitignore`（它不进 git，部署前同步）。`wrangler deploy` 在目录
  不存在时会报 "assets.directory does not exist"（实测），提示很明确。
- 本机验证过的体积：去 map 后 96 MB / 271 文件（11.2 是 ~101 MB / 273 文件）。免费版上限
  20,000 文件 / 单文件 25 MiB，两个 wasm 分别 8.3 MB、8.2 MB，均在限制内。**风险**：
  `wrangler deploy` 上传 ~30 MB 静态资源（gzip 前）的耗时和稳定性需要在首次真实部署时观察
  （dry-run 只做本地读取，不验证上传）。

### 4.3 `web-vault/.assetsignore`（sourcemap）

- 必须排除 `*.map`：`981.42e8eb5f1cf86999e391.js.map` 54.1 MiB，**超过单文件 25 MiB 上限**，
  wrangler 直接报 `Asset too large`（实测，无 ignore 时 dry-run 失败）。
- **实测坑**（wrangler 4.171.0）：`.assetsignore` 里写 `*.map`、`**/*.map`、`*.js.map` 都**不生效**，
  dry-run 仍然 "Read 387 files"；把最大两个 map 移走后 `Read 385`，说明 ignore 文件没有被读取。
  因此**不能只依赖 `.assetsignore`**。脚本在解压之后直接删除 `*.map`（这是最稳妥的做法），
  `.assetsignore` 仍然保留一份作为双保险，并在首次部署时用 dry-run 确认 "Read N files" 与预期一致。
  （另：`dotfile` 目录 `.well-known/` 能正常上传，387 = 355 + 31 + 1 个 `.nojekyll`，没有计数异常。）
- `web-vault/.assetsignore` 同时写上 `*.map` 和 `app-id.json`，但真正生效的是脚本里的删除动作
  （原因同上）。
- `vw-version.json` / `version.json` 保留（上游 `get_active_web_release()` 读它们，见 `src/util.rs:659-674`）。
  cf_src 不需要它们，但 Web Vault 的 `version.json` 是公开可见的，留着无害；是否删掉可以在实现时决定。
- tarball 里的 `app-id.json` 要**从 assets 里排除**：它的 `ids[0]` 写死 `https://vault.bitwarden.com`，
  上游 vaultwarden 自己生成这个文件（`src/api/web.rs:166-203`），cf_src 同样由 Worker 生成（见 4.4）。

### 4.4 路由设计（Worker 与 assets 的分工）

| 路径 | 由谁处理 | 行为 |
|------|----------|------|
| `GET /` | Worker | 读 `ASSETS.fetch(request)` 得 `index.html`，用 `HTMLRewriter` 或取 text 后替换标题；插入 `<script>` 让"登录成功后回到 `/`"（Web Vault 自己登录后就去 vault 路由了，**不需要**跳 `/admin`）。返回上游的 `Cache-Control: public, max-age=600`。**如果 `/api/config` 里的 `DOMAIN` 带路径前缀**（cf_src 的 `DOMAIN` 只有 origin，无路径，见 `src/config.ts`），需要同步处理；当前不需要。 |
| `GET /index.html` | Worker | 302 到 `/`（上游行为） |
| `GET /css/vaultwarden.css` | Worker | 返回 `src/static/web-vault.css` 的内容，`Content-Type: text/css`，`ETag: "<sha256>"`，`Cache-Control: public, no-cache`。**方案 A（推荐）**：构建期生成固定的 CSS 文件，内容按"cf_src 的能力"去掉 SSO、YubiKey、WebAuthn、Email 2FA 等菜单（cf_src 只有 TOTP/Email 2FA，Email 2FA 是否可用取决于 `MAIL_FROM`/`RESEND_API_KEY`，是运行时状态；固定 CSS 只能选保守值——**保留 Email 2FA、去掉 SSO/YubiKey/passkey**，Email 2FA 未配置时 Web Vault 点了会报服务端错误，可接受）。方案 B：运行时判断 `isMailEnabled(env)` 二选一返回两份构建产物之一。推荐 A；如果要求 Email 菜单随邮件配置显示，用 B，只是多一份 30 KB 文件。 |
| `GET /app-id.json` | Worker | 上游 `src/api/web.rs:166-203` 的 JSON，`ids` 第一项是 `DOMAIN` 的 origin；`Content-Type: application/fido.trusted-apps+json`；`Cache-Control: public, immutable, max-age=604800` |
| `GET /.well-known/apple-app-site-association` | assets（文件自带） | 上游的版本多几个 app id，cf_src 用镜像里的即可 |
| 其余 `GET *` | Worker → `ASSETS.fetch` | 命中：原样返回，加安全头；静态资源带 `Cache-Control: public, immutable, max-age=604800`（上游 `Cached::long`）。未命中：见下 |
| 未命中 | Worker | `404.html`，状态 404。**注意**：Worker 的 API 路径（`/api/*`、`/identity/*`、`/admin`、`/notifications/*`、`/alive`）都是 Hono 先注册，未命中的 API 路径应由 Hono 的 404 JSON 处理还是 `404.html`？按上游：`/api` 下的 404 走 core catchers（JSON），`/` 下的 404 走 404.hbs。cf_src 目前是统一 JSON。建议第一阶段维持统一 JSON（不改变现有行为），只有浏览器导航请求（`Sec-Fetch-Dest: document`）且不在 API 前缀下时回 `404.html`。 |
| `HEAD /` | Worker | 空 200（上游显式加了 HEAD 路由，避免监控报错，`src/api/web.rs:161-168`） |

Hono 路由顺序：Web Vault 的兜底静态路由必须在**所有 API 路由之后**注册，且不能吃掉 `/api/*`。
建议实现成 `app.get('*', ...)` 放在最后，并在函数内部先判断 `ASSETS` 是否存在（测试里没有 assets）。

### 4.5 `vaultwarden.css` 的生成

上游是运行时 Handlebars + SCSS（`src/api/web.rs:82-148`）。cf_src 的约束是不引 Node 依赖到 Worker，
且免费版 CPU 有限，所以：

- 用 `sass`（npm，`sass@1.109.0`，纯 JS，Node >= 20.19；本机 Node 22.23.2 已验证可编译
  `vaultwarden.scss.hbs` 的静态部分，`@extend %vw-hide` 能正确合并）。
- 把 `src/static/templates/scss/vaultwarden.scss.hbs` 复制进 cf_src 的 `scripts/`，用一个小型
  手写模板替换器处理 `{{#if}}/{{#unless}}`（该模板只用到 `if/unless/and/or/not/webver`，
  没有 partial 之外的复杂语法；`user.vaultwarden.scss` 只是一个注释，直接内联）。
- **模板来源**：从上游当前提交复制（上游当前 `vaultwarden.scss.hbs` 的版本 2026-11-30 之后有过更新，
  但 222 行里的动态条件只有 10 处）。复制时在文件头写明来源 commit 和日期，上游更新后手动 diff。
- 构建脚本 `npm run build:web-css` → `src/static/web-vault.css`（~20-30 KB），产物进 git；
  不在 `wrangler deploy` 时编译（避免部署机需要 Node 依赖）。
- 固定选项（第一阶段）：`sso_enabled=false`、`signup_disabled=!SIGNUPS_ALLOWED`、
  `mail_2fa_enabled=true`（见 4.4 的方案 A 说明）、`remember_2fa_disabled=false`、
  `webauthn_2fa_supported=false`、`yubico_enabled=false`、`emergency_access_allowed=false`
  （cf_src 没有应急访问）、`sends_allowed=true`、`password_hints_allowed=true`、
  `email_change_allowed=true`、`custom_roles_enabled=false`、`passkey_login_available=false`、
  `sso_only=false`、`load_user_scss=false`。
  其中 `signup_disabled` 是运行时变量（`SIGNUPS_ALLOWED`），固定 CSS 处理不了：**方案 A 下该条
  不隐藏注册入口，由 Web Vault 自己读 `/api/config.settings.disableUserRegistration` 隐藏**
  （上游注释也说明当前 Web Vault 已经会这样做，见模板 `vaultwarden.scss.hbs:150-156`）。

### 4.6 安全头（`src/api/web-vault.ts`）

按上游 `src/util.rs:28-140`：

- 所有响应：`X-Content-Type-Options: nosniff`、`Referrer-Policy: same-origin`、
  `X-Robots-Tag: noindex, nofollow`、`X-XSS-Protection: 0`、`Cross-Origin-Resource-Policy: same-origin`。
- HTML（除 `*-connector.html`）：`CSP`（完整串照抄上游，`frame-ancestors 'self'` + 三个浏览器扩展
  的 origin；`img-src 'self' data: https://haveibeenpwned.com`；`connect-src 'self'` +
  pwnedpasswords / 2fa.directory / 邮件别名服务）+ `X-Frame-Options: SAMEORIGIN`。
- `*-connector.html`（webauthn/duo/sso 等 8 个）：**不**加 CSP 和 `X-Frame-Options`（上游注释：
  这些页面要在客户端里弹窗/iframe，加了会坏）。
- 图片/SVG：CSP 换成 `default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'`。
- 现在 `src/index.ts:132-149` 的全局头里没有 CSP；如果 CSP 只加在 web 路由上，`/api` 的 JSON
  响应不带 CSP——与上游一致（上游对所有响应都加 CSP，但 API JSON 上无实际作用）。
  **实现时决定是否把安全头挪到全局中间件**（推荐把 CSP 加在全局，因为上游 `AppHeaders` 是 fairing，
  作用于所有响应；connector.html 的例外也按路径判断——全局中间件可以做同样的判断）。

### 4.7 与现有页面/路由的冲突处理

- **删 `GET /` JSON**：Web Vault 占用根路径。`/api/config` 已有同样的信息。
- **删 `GET /login`、`GET /register`**：Web Vault 自带。**但保留 `/login` 重定向到 `/`** 更平滑
  （旧链接、书签不 404）。`/register` 同样重定向。
- `tests/security.test.mjs` 的 "built-in pages" 套件（`/login` 内容断言、`/vault` 404）删掉，
  换成 Web Vault 路由的测试（见第 6 节）。
- Admin 面板（`/admin`）不动。

### 4.8 测试设计

Miniflare 支持 Worker 版本级 assets（`assets` 配置 + `ASSETS` binding），但 `dispatchFetch` 不会像
线上那样"先匹配 assets 再找 Worker"——在 `run_worker_first = true` 下 Worker 自己 `ASSETS.fetch()`
就够测，行为一致。测试里给 Miniflare 配一个 `assets: { directory: ... }`，目录用**测试专用的小
fixture**（`tests/fixtures/web-vault/`：`index.html`、`app.js`、`404.html`、`.well-known/...`），
不依赖 96 MB 的真实产物。

测试用例（新增套件 `web vault static assets`）：

1. `GET /` 200、`Content-Type: text/html`、`Cache-Control: public, max-age=600`、含 `<app-root>`。
2. `GET /index.html` 302 到 `/`。
3. `GET /app.js` 200、`Cache-Control: public, immutable, max-age=604800`。
4. `GET /css/vaultwarden.css` 200、`text/css`、`ETag`；`If-None-Match` 相同 ETag → 304。
5. `GET /app-id.json` 200、content-type `application/fido.trusted-apps+json`、`ids[0] === DOMAIN origin`。
6. 未命中的导航请求（带 `Sec-Fetch-Dest: document`）→ 404 + `404.html`；未命中的 API 路径
   （`/api/nope`）→ 仍是现有 JSON 404（回归保护）。
7. 安全头：HTML 带 CSP 和 `X-Frame-Options`；`/webauthn-connector.html` 不带 CSP/`X-Frame-Options`。
8. 无 `ASSETS` binding 的实例：`/` 回退为现有 JSON（或按实现返回 501），不能崩（测试实例不带
   assets 时也要能跑现有 251 项测试）。
9. 静态文件不能盖住 API：`/api/sync`、`/identity/connect/token`、`/admin`、`/notifications/hub`
   行为不变（现有测试就是回归）。

### 4.9 部署与体积

- `wrangler deploy` 会先上传 assets 再上传 Worker。dry-run 输出里应看到
  "Read N files"（N ≈ 271）以及 Worker 打包体积（当前 629.98 KiB / gzip 127.42 KiB，加 `web.ts`
  和 CSS 后预计 +30~40 KiB）。
- 首次真实部署后要在线验证：`/`、`/index.html`、`css/vaultwarden.css`、`/app-id.json`、
  一个 JS chunk、`404.html`，以及登录→sync→新建条目→刷新后条目还在。
- 缓存：上游 `/` 10 分钟、文件 7 天 immutable；cf_src 目前全局 no-store 会被路由覆盖。

---

## 5. 备选方案与取舍

| 方案 | 优点 | 缺点 | 结论 |
|------|------|------|------|
| **A. Workers Static Assets（本方案）** | 原生、免费请求额度、与 Worker 同一版本部署、`ASSETS.fetch` 可加头 | 需 `run_worker_first` 才能加 CSP/缓存头；96 MB 上传耗时未知 | **采用** |
| B. R2 + Worker 代理 | 可增量更新文件，不重新部署 | 每个资源一次 R2 读 + Worker 调用；缓存要自己写 Cache API；失去版本一致性 | 不采用 |
| C. Workers Sites（`kv-asset-handler`） | 老方案，wrangler 内置 | 已弃用（文档明确推荐 Static Assets）；KV 有 25 MiB/文件限制和写入成本 | 不采用 |
| D. 自己写一个精简 vault 页面 | 体积小 | 加密/同步/组织逻辑自己实现，等于重写 Web Vault，安全和正确性风险大；cf_src 已删过明文演示页 | 不采用 |

---

## 6. 分阶段实施建议

**阶段 1：托管与页面可用（本方案的核心）**

1. `scripts/sync-web-vault.sh` + `.gitignore`；跑一次，得到 `web-vault/`（96 MB，去 map）。
2. `scripts/build-web-css.mjs` + 上游 SCSS 模板克隆 → `src/static/web-vault.css`；`npm run build:web-css`。
3. `src/api/web-vault.ts`：`GET /`、`/index.html`、`/css/vaultwarden.css`、`/app-id.json`、
   静态兜底、404、安全头。
4. `wrangler.toml` `[assets]`；`src/env.ts` `ASSETS?: Fetcher`；`src/index.ts` 删 `GET /`、
   `/login`、`/register`（或重定向），挂 web 路由。
5. 测试 fixture + 新增测试套件；更新现有 "built-in pages" 套件。
6. 验证：`tsc`、`npm test`、`wrangler deploy --dry-run`（看 Read N files 和体积）、首次真实部署、线上冒烟
   （登录→sync→新建→刷新→改密码→2FA）。
7. 已知限制写进报告：Web Vault 里组织管理、附件、图标暂不可用（见阶段 2）。

**阶段 2（独立任务，按 Web Vault 实际报错顺序补 API）**

- 附件全套（上传/下载/分享/删除，R2 路径 `{cipher_id}/{attachment_id}`，上游 `src/api/core/ciphers.rs`）
- Send 文件下载（`GET /api/sends/:id/:fileId`）
- 图标服务（`/icons/:domain/icon.png`，SSRF 防护 + KV 缓存）
- 组织的 `-admin` 系列、成员确认/拒绝、组、策略、api-key/public-key/keys、回收站、`partial`/`move`/
  `shared-folders`/`collections_v2`
- 这些完成前，可以在 `vaultwarden.css` 里额外隐藏相应菜单（例如组织管理入口），避免用户点进去就报错

---

## 7. 风险与待确认问题

1. **`run_worker_first = true` 的请求量**：所有静态资源（每次打开 Web Vault 约 30~50 个请求）都计入
   Worker 调用；免费版 10 万/天，个人使用足够。若以后多人使用，可改为 `_headers` + 路由前缀方案。
2. **`.assetsignore` 在本机 wrangler 4.171.0 不生效**（实测）。脚本删除 map 作为主手段；
   `wrangler` 升级后重测。
3. **96 MB 上传**：首次真实部署时观察耗时；若超时，可考虑只保留英文语言包（45 MB → 1 MB），
   在 `sync-web-vault.sh` 里加一个"只保留 locales/en，其余删除或替换"的选项（Web Vault 会回落到
   `en`；代价是非英文用户看到英文界面）。**需要用户决定是否裁语言包**。
4. **`/` 的 CSP 和 `frame-ancestors`**：上游允许三个 Bitwarden 浏览器扩展 iframe。cf_src 保留
   （Web Vault 的 Sends/浏览器扩展交互会用到）。
5. **`/app-id.json` 里的 `android:apk-key-hash`** 固定是 Bitwarden 官方的；cf_src 保留原值
   （WebAuthn 在 cf_src 上未实现，这个文件暂时只是"存在"）。要注意 tarball 里这份 `app-id.json`
   的 `ids[0]` 是 `https://vault.bitwarden.com`，不是本服务器的 origin——上游 vaultwarden 不用这个
   文件，是自己运行时生成（`src/api/web.rs:166-203`）。所以 **cf_src 也应该由 Worker 生成
   `/app-id.json`，并把 assets 里那份排除掉**（见 4.3、4.4），否则会对外宣布错误的 facet id。
6. **`/login` `/register` 的去留**：建议 302 到 `/`。如果用户希望保留 `/login` 作为"用官方客户端登录"
   的提示页，也可以不删——但两套登录页并存容易混淆，倾向重定向。
7. **Email 2FA 菜单**：CF 的邮件是可选配置（`MAIL_FROM`/`RESEND_API_KEY`）。固定 CSS 下菜单常显，
   未配置邮件时用户点"Email 两步验证"会看到服务端错误。方案 B（按 `isMailEnabled` 返回两份 CSS）
   可以解决，实现时按用户偏好定。
8. **上游 SCSS 模板的后续更新**：这是唯一需要手动跟上游同步的文件；每次同步时跑
   `build:web-css` 并检查 diff。
9. **DOMAIN 带路径前缀**：上游支持 `DOMAIN=https://host/vault` 这种 path prefix（`domain_path`），
   Web Vault 的静态路由要挂在 base path 下（assets `base_path`）。cf_src 的 `src/config.ts` 目前只接受
   origin，**不准备支持路径前缀**，方案按无前缀实现；若需要，是另一项工作（所有 API 路由也要跟着改）。

---

## 8. 本方案涉及的文件（预估）

新增：
- `scripts/sync-web-vault.sh`、`scripts/build-web-css.mjs`、`scripts/templates/vaultwarden.scss.hbs`
- `src/api/web-vault.ts`（+ `src/static/web-vault.css` 产物）
- `web-vault/`（不入 git）
- `tests/fixtures/web-vault/*`

修改：
- `wrangler.toml`（`[assets]`）
- `src/env.ts`（`ASSETS?`）
- `src/index.ts`（删 `GET /`、`/login`、`/register`；挂载 web 路由；安全头调整）
- `package.json`（`sass` devDependency、`build:web-css` script）
- `.gitignore`（`web-vault/`）
- `tests/security.test.mjs`（删 built-in pages 套件，加 web vault 套件）
- `research/migration-plan-2026-12.md`（第 4、5 节）

---

## 9. 上游参考位置（写代码时按这些行号核对）

- web 路由与静态服务：`/Volumes/data/git/vaultwarden/src/api/web.rs`（`routes()` :26-47、
  `vaultwarden_css` :82-148、`web_index` :150-152、`web_index_direct` :155-159、`app_id` :166-203、
  `apple_app_site_association` :205-219、`web_files` :223-225）
- 缓存策略：`src/util.rs:200-290`（`Cached` :206-248、`EtagCached` :250-290）
- 安全头与 CSP：`src/util.rs:28-140`
- SCSS 模板：`src/static/templates/scss/vaultwarden.scss.hbs`（动态条件在 :23-207）
- 404 模板：`src/static/templates/404.hbs`
- 路由挂载：`src/main.rs:583-589`
- 配置默认值：`src/config.rs:575`（`WEB_VAULT_FOLDER`）、`:641`（`WEB_VAULT_ENABLED`）
- 镜像来源：`docker/Dockerfile.debian:30,198`、`docker/DockerSettings.yaml:2`（版本钉 v2026.11.2）
- 产物 tarball：`dani-garcia/bw_web_builds` release `v2026.11.2` 的 `bw_web_v2026.11.2.tar.gz`
  （与镜像内容逐字节一致，见 2.1）
