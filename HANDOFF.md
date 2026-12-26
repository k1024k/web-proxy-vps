# 项目交接说明（HANDOFF）

> 生成时间：2026-12-27
> 位置：`~/Desktop/code/web-proxy`（Windows 原工作副本：`E:\web-proxy`）
> Git 状态：分支 `main`，基线提交 `7970937`，**以下改动均未提交**（`git status` 可查看全部）。

## 1. 当前项目结构

- `src/`：Rust 服务 `shifter-web`
  - `ROLE=api`：控制页、`/api/*`（仅 `APP_ENV=test` 旧 cookie API）、`/api/v1/*`、SDK 静态资源
  - `ROLE=gateway`：`/wisp/` WebSocket 代理、runtime 静态资源
  - `src/store.rs`：Redis 会话 / 额度 / ticket / identity 存储（Lua 脚本 `store_allowance.lua`、`store_migrate.lua`）
  - `src/relay/`：Wisp 转发、目标策略 `policy.rs`、上游连接抽象 `upstream.rs`、SOCKS5 `socks.rs`、HTTP/HTTPS 代理 `http_proxy.rs`、代理诊断 `proxy_check.rs`
- `web/control/`：控制页（使用 SDK）
- `web/runtime/`：浏览器运行时（Scramjet + bare-mux + libcurl transport），`web/runtime/vendor/` 由 `node scripts/vendor.mjs` 生成（已忽略提交）
- `web/sdk/`：SDK 源码 `src/`、不可变发布目录 `releases/<version>/`、稳定加载器 `v1/shifter-web-proxy.js`
- `scripts/`：`vendor.mjs`、`build-sdk.mjs`、`render-readme.py` 等
- `tests/`：Node 单测（`*.test.mjs`）、Docker 集成脚本
- `deploy/`、`compose*.yaml`：部署模板（本机开发暂未使用）

**Redis 仍然必需**（共享会话/额度/identity/ticket），API 与 gateway 必须连同一个 Redis，且 `SHIFTER_REGION`、`CONTROL_ORIGIN`、`RUNTIME_ORIGIN`、`WEB_DIR` 等保持一致。

---

## 2. 本次会话完成的改动

### 2.1 移除 CAPTCHA（防滥用功能）

只用于个人使用，整套验证码已移除：

- 删除文件：
  - `src/captcha.rs`、`src/captcha_config.rs`、`src/captcha_tests.rs`、`src/captcha_config_tests.rs`
  - `web/sdk/src/captcha.js`
  - `tests/sdk-cap.test.mjs`
- `src/main.rs`：移除 `captcha`、`captcha_config` 模块与 `App.captcha_client`
- `src/config.rs`：移除 `CaptchaSettings` 字段与加载逻辑；不再读取/校验 `RECAPTCHA_*`、`CAP_*`、`CAPTCHA_PROVIDER`；生产环境不再要求真实 reCAPTCHA 凭据
- `src/sdk_api.rs`：
  - `GET /api/v1/config` 只返回 `site`、`countries`、`runtimeOrigin`、`protocolVersion`
  - `POST /api/v1/sessions` 请求体只需要 `{ "country": "us", "proxy"?: "..." }`，不再接受 `captchaToken`
  - 删除 Redis `captcha:<hash>` 一次性占位与 Google/Cap 校验逻辑
- `src/sdk_api_tests.rs`：改为验证 config 公开字段
- `web/sdk/src/client.js`：`search()` 不再请求 `config?captcha=cap`、不再弹验证码；直接建会话
- SDK 发布 **1.0.14**（`web/sdk/releases/1.0.14/`，只有 `client.js` + `manifest.json`），
  `web/sdk/v1/shifter-web-proxy.js` 的 `RELEASE` 更新为 `1.0.14`
- `tests/sdk.test.mjs`：清理验证码相关用例与 mock，新增“无弹窗直接建会话”用例

> 兼容性提醒：旧 SDK 1.0.0–1.0.13 的请求会带 `captchaToken`，服务端 `Start` 使用 `deny_unknown_fields`，会返回 `422`；新页面通过 loader 自动使用 1.0.14，内嵌或固定旧 SDK 的地方需要更新。

### 2.2 网页可选 SOCKS5 代理（留空默认本地网络直连）

- 新增 `src/proxy.rs`：
  - 解析 `socks5://[user:pass@]host:port`（用户名/密码支持 `%xx` 转义，整体 ≤512，凭据各 ≤255）
  - 拒绝：非 `socks5://`、路径/query/fragment、非 ASCII、非法端口、空凭据
  - 代理主机必须是公网 IP：`localhost`、`.local`、`.internal`、`*.shifter.io`、私有/保留/回环/CGNAT/链路本地/ULA 等全部拒绝；域名解析结果**所有地址**都必须是公网；每次连接前重新解析校验（防 DNS rebinding）
  - 错误信息不回显输入内容
- `src/sdk_api.rs`：会话创建接受可选 `proxy` 字段，在创建会话前校验并解析（失败返回 `400 INVALID_PROXY`）；响应包含 `proxyChanged`（活动会话更换代理时为 `true`）
- `src/store.rs`：
  - `Session` 增加 `proxy: Option<Proxy>`，Redis hash 字段 `proxy`（JSON）
  - `Store::start(visitor, country, cfg, proxy)` 返回 `(Session, proxy_changed)`；活动会话代理变化会提升 `rev` 并生成新 `sid`；`change(None)`（Stop）时 `HDEL proxy`
  - ticket 仍序列化整个 `Session`（30 秒 TTL），因此其中会短暂包含代理凭据
- `src/relay/socks.rs`：
  - 有 `session.proxy`：经用户 SOCKS5 连接（无认证发 `0x00`，有 `user:pass` 走 RFC 1929 `0x02`），目标仍是网关本地解析后的 IP
  - 无 `session.proxy` 且 `UPSTREAM_HOST` 未配置：`TcpStream::connect` **直接走网关本机网络**
  - 显式配置 `UPSTREAM_HOST`（可选 `UPSTREAM_PORT`，默认 443）时保留原 Shifter 兼容上游逻辑（`CREDENTIALS_FILE` + `routing_username`）；`APP_ENV=test` 仍走 `mock-upstream:1080` + `fixture`/`fixture-password`
- `src/config.rs`：`UPSTREAM_HOST`/`UPSTREAM_PORT` 可选；默认无上游、gateway 不再要求 Shifter 凭据文件或上游 DNS；`SHIFTER_REGION` 仍校验（默认 `blr`），且会话 region 必须与 gateway 一致
- `src/relay/policy.rs` + `src/relay.rs`：`public_ip` 暴露为 `pub(crate)` 供代理校验复用；目标策略未变（只允许 80/443、公网 IP、屏蔽 `*.shifter.io` 等）
- 前端：
  - `web/control/index.html` + `web/control/style.css`：新增 `SOCKS5 代理（可选）` 输入框（`#proxy`，浏览模式隐藏）
  - `web/control/app.js`：输入非空才把 `proxy` 传给 `proxy.search({url, country, proxy})`
- SDK：
  - `web/sdk/src/client.js`：`search({url,country,proxy})` 支持可选 `proxy`；`proxyChanged` 时像切换国家一样清理 runtime 并重新打开
  - SDK 发布 **1.0.13**（代理功能）与 **1.0.14**（叠加移除 CAPTCHA），旧 release 保留不变
- 测试：
  - `tests/control-page.test.mjs`、`tests/sdk.test.mjs` 新增代理相关用例
  - `src/proxy.rs`、`src/relay/socks.rs` 新增代理解析/匿名握手单测
  - `src/api.rs`、`src/store_tests.rs` 适配 `Store::start(..., None)`

### 2.3 行尾与构建环境修正

- Windows 全局 Git 是 `core.autocrlf=true`，检出后所有文件变 CRLF，导致 `scripts/build-sdk.mjs` 的 SDK manifest SHA-256 校验失败
- 已在 Windows 仓库本地设置 `core.autocrlf=false` 并把 207 个已跟踪文件归一化为 LF（未提交配置；Mac 上一般无此问题）
- `AGENTS.md` 中存在会话开始前已有的本地改动（添加 Keenable 使用规则），已保留

### 2.4 中文极简个人控制页 + 手动输入国家代码

- `web/control/index.html`、`web/control/style.css`、`web/control/app.js`、`web/control/minimal.html` 重写为中文极简个人版：
  - 去掉登录、顶部导航、落地页/FAQ/页脚、国家下拉选择器/国旗/搜索列表、会话弹出菜单
  - 国家改为文本输入 `#country`（默认 `us`，支持两位国家代码或英文国家名，提交时校验并归一化；支持 `change` 时归一化/活动会话非法值回滚）
  - 保留网址输入、可选 SOCKS5 代理（`#proxy`）、后退/前进/刷新/结束会话、状态与剩余时间/流量显示、加载遮罩、额度用尽提示
  - 状态、错误提示全部中文化（SDK 错误 code 映射为中文，未知 code 回退原 message）；浏览中切换国家在提交网址时先 `changeCountry` 再 `navigate`
- 删除不再使用的控制页模块：`web/control/country-picker.js`、`country-marquee.js`、`country-orbits.js`、`country-order.js`、`shifter-reveal.js`
- `src/public_assets.rs`：Control 静态白名单移除上述 5 个旧模块（保留 flags 资源供国家测试使用）
- `tests/control-page.test.mjs`：重写为中文极简页面与手动国家输入相关用例（12 个用例覆盖布局、初始化、状态、控件、额度、加载/错误、提交/导航、国家代码、SOCKS5 代理、切换国家与提示、停止/恢复/pagehide）
- 同步文档：`README.md`、`ENGINEERING.md` 移除国家选择器/验证码旧描述，改为手动国家代码和中文极简控制页；`docs/readme.html`、`docs/engineering.html` 已用 `render-readme.py` 重新生成

### 2.5 修复本地“连接中断”（Clash Verge TUN fake-ip 与目标策略冲突）

- 现象：本地打开网址后状态很快变为“连接中断”，页面无错误提示。
- 根因：本机 Clash Verge（`verge-mihomo`，root 运行）开启了 TUN + `enhanced-mode: fake-ip`（`fake-ip-range: 198.18.0.1/16`），系统 DNS 对 `example.com` 返回 `198.18.0.58`；gateway 本地解析后，目标策略 `src/relay/policy.rs` 将 `198.18.0.0/15` 作为保留地址拒绝（debug 日志 `Destination lookup or policy rejected stream failure=Ok(Err(address blocked))`），随后 runtime 503、`/api/v1/session/recover` 返回 409 `RECOVERY_UNAVAILABLE`。
- 修复（不修改 Clash 设置、不放宽目标策略）：增加可选 `DOH_URL`（HTTPS DNS-over-HTTPS JSON 端点，如 `https://1.1.1.1/dns-query`）：
  - `src/dns.rs`：`Resolver::new(Option<String>)`；配置后同时查询 A/AAAA（`accept: application/dns-json`，8 秒超时，不跟随重定向），解析结果仍完整经过目标策略校验；未配置时保持原系统解析行为；新增 DoH JSON 解析单测
  - `src/config.rs`：读取并校验 `DOH_URL`（仅 https，禁止凭据/query/fragment），新增单测；`src/main.rs` 用配置构造 `Resolver`
  - `.env.example`、`compose.example.yaml`、`compose.production.example.yaml`、`deploy/production.example.env`、`ENGINEERING.md` 增加 `DOH_URL` 可选配置说明
- 本地启动命令已加 `DOH_URL=https://dns.google/resolve`；本机 Clash TUN 直连 `8.8.8.8` 会超时，因此本地还需给进程加 `HTTPS_PROXY=http://127.0.0.1:7897`（Clash 混合端口）访问 dns.google；部署到可直连 dns.google 的服务器时不需要 `HTTPS_PROXY`。验证 headless Chrome 打开 `https://example.com` 状态到“浏览中”，目标 iframe 标题为 `Example Domain`

### 2.6 去掉控制页国家输入（固定 `us`）

- 按用户要求移除控制页的国家输入框：`web/control/index.html`、`web/control/style.css` 删除 `#country` 字段；`web/control/app.js` 固定 `COUNTRY = 'us'`，`search({url, country:'us', proxy?})`，浏览中提交仍只 `navigate`
- `web/control/minimal.html` 同步去掉国家输入，固定 `country:'us'`
- `tests/control-page.test.mjs` 更新为无国家输入用例（11 个用例），`README.md`、`ENGINEERING.md`、`docs/*.html` 同步说明控制页固定 `us`
- 本地服务已按 `DOH_URL=https://dns.google/resolve` 重启（本机配 `HTTPS_PROXY=http://127.0.0.1:7897`）；仍需确认用户浏览器刷新页面后重试
- DoH 注意事项已写入正式文档：`README.md` 的 Self-hosting 段落、`ENGINEERING.md` 新增 `DNS resolution and DoH` 小节及 Common issues 表格，并已重新生成 `docs/readme.html`、`docs/engineering.html`

### 2.7 可选代理支持 `http://` / `https://`，错误分类与「测试代理」

- 代理协议扩展（`src/proxy.rs`、`src/relay/upstream.rs`、新增 `src/relay/http_proxy.rs`）：
  - `parse()` 支持 `socks5://`、`http://`、`https://`（前缀大小写不敏感），格式仍为 `[user:password@]host:port`；旧 Redis 会话 JSON 缺少 `kind` 时默认 `socks5`
  - HTTP 代理：发送 `CONNECT host:port HTTP/1.1` + `Host` + 可选 `Proxy-Authorization: Basic base64(user:pass)`，逐字节读取响应头（上限 16 KiB），`2xx` 成功，`407` 认证失败，其余状态 CONNECT 被拒
  - HTTPS 代理：先与代理主机做 TLS（`tokio-rustls` + `ring` + `webpki-roots`，校验 SNI/证书，支持域名与 IP），再在 TLS 流上发 CONNECT；`Tunnel` 枚举支持明文 TCP 与 TLS 流
  - 代理地址仍只允许公网地址，每次连接前重新解析校验；目标策略 `src/relay/policy.rs` 未放宽
  - `Cargo.toml` 新增 `base64 = "0.22"`、`tokio-rustls`（`default-features = false, features = ["ring","tls12"]`，避免 `aws-lc-rs`）、`webpki-roots = "1"`
- 错误分类（`src/relay/upstream.rs`、`src/relay.rs`、`src/relay/socks.rs`）：
  - `UpstreamError { kind: FailureKind, stage: Stage, transient, message, source }`，`FailureKind`：`Unreachable / AuthFailed / ConnectRejected / Protocol / NoData`；`Stage`：`connect / auth / connect_target / first_byte`
  - 稳定错误码：`PROXY_UNREACHABLE / PROXY_AUTH_FAILED / PROXY_CONNECT_REJECTED / PROXY_PROTOCOL_ERROR / PROXY_NO_DATA`（用户代理）与 `UPSTREAM_*`（配置的 Shifter 上游）；用户自填代理失败为 `transient = false`，不触发 SID 轮换/恢复重试
  - `src/relay.rs` 的 `forward`：`idle_timeout`（默认 15 秒）内未收到任何下载字节时触发 `no_data` watcher，记录 `PROXY_NO_DATA` / `UPSTREAM_NO_DATA` 并关闭流
- 会话失败原因持久化（`src/store.rs`、`src/sdk_api.rs`）：
  - `Session` 新增可选 `failure` 字段（Redis hash `failure`），`Session::public()` 输出 `failure`；`start`（新会话/恢复/代理变化）、`change`、`reconnect`、`recover` 均清除 `failure`；新增 `Store::record_failure`（Lua 校验 `rev` 与 `owner` 后写入）
- 新增 `POST /api/v1/proxy/check`（`src/relay/proxy_check.rs`、`src/sdk_api.rs`）：
  - 请求 `{ "proxy": "..." }`，经 integration/Origin 校验；空值或非法代理返回 `400 INVALID_PROXY`
  - 固定探测目标 `1.1.1.1:443`，四步 `connect → auth → connect_target → first_byte`，每步 5 秒超时；连接/认证/CONNECT 成功后发送 rustls 生成的 TLS ClientHello 并读首个返回字节（不完成握手）
  - 响应 `{ok, failure, stage, message, totalMs, steps:[{name,status,ms}]}`；不创建会话、不消耗额度、不放宽目标策略
- 控制页（`web/control/*`）：
  - 新增「测试代理」按钮（`#test-proxy`）与结果行（`#proxy-result`），调用 `/api/v1/proxy/check` 并展示四步结果与中文失败原因（`PROXY_NO_DATA` 提示“代理已连接，但出口在 15 秒内没有返回数据（该代理可能屏蔽了 HTTPS/443）。”）
  - 代理输入框提示与 `INVALID_PROXY` 文案改为支持 `socks5://`、`http://`、`https://`
  - `subscribe` 在 `interrupted` 状态优先展示会话记录的 `failure` 对应中文原因
- SDK：`web/sdk/src/client.js` 代理校验文案更新为支持三种协议；发布 **1.0.15**，loader `RELEASE = '1.0.15'`
- 测试与文档：
  - `src/proxy.rs`、`src/relay/http_proxy.rs`、`src/relay/proxy_check.rs`、`src/relay/socks.rs`、`src/relay/upstream.rs` 新增/更新单测
  - `tests/control-page.test.mjs` 新增「测试代理」与 interrupted 失败原因用例（13 个用例全部通过）；`tests/sdk.test.mjs` 覆盖三种代理协议透传；`tests/sdk-integration.mjs` 补充 `/api/v1/proxy/check` 用例（未在 Docker 中实际运行）
  - `README.md`、`ENGINEERING.md`、`docs/readme.html`、`docs/engineering.html` 已同步并重新生成

---

## 3. 验证情况

### Windows（已全部跑过）

- `cargo fmt --check` / `cargo clippy --locked --all-targets`：通过
- `cargo test --locked`：**35 passed, 0 failed, 11 ignored**（11 个为需要真实 Redis 的测试）
- `cargo build --release --locked`：通过（`target/release/shifter-web.exe`）
- `node scripts/build-sdk.mjs`：`SDK release 1.0.14 verified`
- `python scripts/render-readme.py --check`：文档 HTML 为最新
- 相关 Node 套件（sdk/control-page/build-sdk/countries/page-loading/repo-policy）：**106 passed**
- 全量 `npm test`：**267 tests，209 pass，58 fail**，失败均为 Windows 环境缺 Linux CI 工具（`jq`、`python3`、GNU tar 不认 `C:\` 路径、OCI/Linux 假设），非代码问题

### Mac（已全部跑过）

- Rustup 已按 `rust-toolchain.toml` 自动安装 **1.94.1-aarch64-apple-darwin**（含 rustfmt/clippy）
- `npm ci --ignore-scripts`、`node scripts/vendor.mjs`、`node scripts/build-sdk.mjs`、`python3 scripts/render-readme.py --check` 通过
- 相关 Node 套件：**119 passed**（含 render-readme/repo-policy）
- `cargo fmt --check` / `cargo clippy --locked --all-targets`：通过
- `cargo test --locked`：**35 passed, 0 failed, 11 ignored**
- `REDIS_TEST_URL=redis://127.0.0.1:6379/15 cargo test --locked -- --include-ignored`：**46 passed, 0 failed**
- `cargo build --release --locked`：通过
- 全量 `npm test`：**267 tests，238 pass，29 fail**，失败均为 Mac 环境问题（`/bin/bash` 3.2 缺 `mapfile` 的 CI 脚本测试、install-tool 环境测试），非代码问题
- 中文极简控制页改动后复验：`cargo test --locked` **35 passed / 11 ignored**、`cargo build --release --locked`、`bash .github/scripts/repo-policy.sh`、`python3 scripts/render-readme.py --check` 均通过；`node --test tests/control-page.test.mjs tests/allowance.test.mjs tests/page-loading.test.mjs tests/countries.test.mjs tests/sdk.test.mjs tests/repo-policy.test.mjs tests/render-readme.test.mjs` **105 passed**
- DoH 解析改动后复验：`cargo fmt --check`、`cargo clippy --locked --all-targets -- -D warnings`、`cargo test --locked` **37 passed / 11 ignored**、`cargo build --release --locked`、`python3 scripts/render-readme.py --check` 通过；本地 headless Chrome 实际打开 `https://example.com` 成功（“浏览中”，iframe 标题 `Example Domain`）
- HTTP/HTTPS 代理、错误分类与测试代理改动后复验：
  - `cargo fmt --check`、`cargo check --all-targets`、`cargo clippy --locked --all-targets -- -D warnings`：通过
  - `cargo test --locked`：**45 passed, 0 failed, 11 ignored**
  - `REDIS_TEST_URL=redis://127.0.0.1:6379/15 cargo test --locked -- --include-ignored`：**56 passed, 0 failed**
  - `cargo build --release --locked`：通过
  - `node scripts/build-sdk.mjs`：`SDK release 1.0.15 verified`
  - 相关 Node 套件（sdk/control-page/build-sdk/countries/page-loading/repo-policy 等）：**106 passed**
  - `bash .github/scripts/repo-policy.sh`、`python3 scripts/render-readme.py --check`：通过
  - 本机已用新 release 二进制重启 API(8080)/gateway(8081)；实测 `GET /api/v1/config` 200、控制页含「测试代理」、`/sdk/v1/shifter-web-proxy.js` 为 `RELEASE = '1.0.15'`；`POST /api/v1/proxy/check` 空值/私网 `socks5://127.0.0.1:1080` → `400 INVALID_PROXY`、`{}` → `422 INVALID_INPUT`、非授权 Origin → 403、公网不可达代理 → 5 秒后 `PROXY_UNREACHABLE` 且 `steps` 为 `connect=failed`、其余 `skipped`
- 运行 cargo 需绕开失效的全局 git 代理：`GIT_CONFIG_GLOBAL=/dev/null CARGO_HTTP_PROXY= cargo ...`

---

## 4. 本机运行方式（Mac，开发模式）

Redis 已在本机运行（检查时 `127.0.0.1:6379` 有 redis-server）：

```sh
brew services start redis   # 如果没启动
cd ~/Desktop/code/web-proxy
cargo build --release --locked
```

两个进程分别启动（终端 1 / 终端 2）：

```sh
# 终端 1：API + 控制页
ROLE=api \
APP_ENV=development \
LISTEN=127.0.0.1:8080 \
CONTROL_ORIGIN=http://127.0.0.1:8080 \
RUNTIME_ORIGIN=http://127.0.0.1:8081 \
REDIS_URL=redis://127.0.0.1:6379/ \
SHIFTER_REGION=blr \
DOH_URL=https://dns.google/resolve \
HTTPS_PROXY=http://127.0.0.1:7897 \
WEB_DIR="$PWD/web" \
./target/release/shifter-web

# 终端 2：Gateway + runtime
ROLE=gateway \
APP_ENV=development \
LISTEN=127.0.0.1:8081 \
CONTROL_ORIGIN=http://127.0.0.1:8080 \
RUNTIME_ORIGIN=http://127.0.0.1:8081 \
REDIS_URL=redis://127.0.0.1:6379/ \
SHIFTER_REGION=blr \
DOH_URL=https://dns.google/resolve \
HTTPS_PROXY=http://127.0.0.1:7897 \
WEB_DIR="$PWD/web" \
./target/release/shifter-web
```

> 本机 Clash Verge 开了 TUN + fake-ip（`198.18.0.0/15`）时，系统 DNS 返回 fake-IP 会被目标策略拒绝并表现为“连接中断”，所以上面的命令加了 `DOH_URL`。本机 Clash TUN 直连 `8.8.8.8` 会超时，需通过 Clash 混合端口 `127.0.0.1:7897` 访问 `dns.google`（即 `HTTPS_PROXY`）；部署到普通服务器可直连 `https://dns.google/resolve`，无需 `HTTPS_PROXY`。如关闭 Clash fake-ip/TUN，可同时去掉 `DOH_URL` 和 `HTTPS_PROXY` 使用系统 DNS；国内网络也可改用 `https://223.5.5.5/resolve`（AliDNS）。

然后浏览器打开 `http://127.0.0.1:8080`：

- 留空代理输入框：走 gateway 本机网络直连目标
- 填写 `socks5://`、`http://` 或 `https://` + `[user:pass@]host:port`：经该代理出网（必须是公网地址）；可点「测试代理」做四步检查
- 不需要任何 `RECAPTCHA_*` / `CREDENTIALS_FILE` 环境变量

注意：
- `APP_ENV=development` 不要求 HTTPS、Redis ACL；`APP_ENV=production` 仍要求 HTTPS origins、`INTEGRATIONS` 显式配置、Redis 必须私有地址 + 命名 ACL 用户/密码 + 可选 `REDIS_CA_FILE`（用 `REDIS_URL` 或 `REDIS_URL_FILE`）
- `INTEGRATIONS` 开发默认是 `[{"origin": CONTROL_ORIGIN, "site": "local"}]`
- 真实 Redis 测试（可选，使用 disposable Redis）：
  `REDIS_TEST_URL=redis://127.0.0.1:6379/0 cargo test --locked -- --include-ignored`
- 文档改动后必须同步 HTML：`python3 scripts/render-readme.py`（仅检查用 `--check`）
- 发布新 SDK 版本：`node scripts/build-sdk.mjs <新版本>`，再改 `web/sdk/v1/shifter-web-proxy.js` 的 `RELEASE`（当前已是 1.0.15）

---

## 5. Mac 上已知环境坑

1. **全局 git 代理失效导致 cargo 拉依赖失败**
   - `~/.gitconfig` 里有 `http.proxy=http://127.0.0.1:7890` 和 `https.proxy=...`，但该代理当前没运行
   - Rustup 下载工具链正常（不走 git），但 cargo 拉 crates.io/git 依赖会报 `Couldn't connect to server (Failed to connect to 127.0.0.1 port 7890)`
   - 解决任选其一：
     - 启动 7890 的代理；或
     - 或临时覆盖环境变量（实测在 Mac 上可用）：
       ```sh
       GIT_CONFIG_GLOBAL=/dev/null CARGO_HTTP_PROXY= cargo test --locked
       ```
     - 或修正 `~/.gitconfig`（如移除代理或按需开关）
2. **系统 `/bin/bash` 是 3.2**，`.github/scripts/ci-parts.sh` 用了 bash 4 的 `mapfile`。要跑全部 CI 脚本测试需 `brew install bash` 并确保 `/opt/homebrew/bin` 在 PATH 前面
3. **`sha256sum`**：macOS 默认没有；`brew install coreutils` 后把 `/opt/homebrew/opt/coreutils/libexec/gnubin` 加进 PATH。`jq`、`python3`、`node 24`、`redis-server`、`docker` 本机已装
4. 系统自带的 `.DS_Store` 等无关文件不要提交
5. **Clash Verge TUN + fake-ip 导致“连接中断”**：本机 `verge-mihomo` 以 root 运行，`enhanced-mode: fake-ip`、`fake-ip-range: 198.18.0.1/16`，系统 `getaddrinfo` 返回 `198.18.x.x`，会被 `src/relay/policy.rs` 的保留地址规则拒绝。启动 gateway/API 时加 `DOH_URL=https://dns.google/resolve` 即可绕过系统 fake-ip 解析（结果仍走目标策略）；本机 Clash TUN 直连 `8.8.8.8` 会超时，需同时加 `HTTPS_PROXY=http://127.0.0.1:7897` 走 Clash 混合端口（部署到可直连的服务器不需要）。国内网络也可改用 `DOH_URL=https://223.5.5.5/resolve`。或者在 Clash Verge 里关闭 TUN / 将 DNS 模式改为真实解析

---

## 6. 未完成 / 后续建议

- **已完成**：中文极简个人控制页（去掉国家输入，固定 `us`，见 2.4/2.6），旧国家选择器模块已删除，控制页不再有登录/导航/落地页/FAQ/页脚
- **已完成**：本地“连接中断”排查并增加可选 `DOH_URL` DoH 解析（见 2.5），本地服务已用 `DOH_URL=https://dns.google/resolve`（本机配 `HTTPS_PROXY=http://127.0.0.1:7897`）重启并验证可正常浏览
- **已完成**：文档与部署模板已同步移除 CAPTCHA（`README.md`、`ENGINEERING.md`、`docs/*.html`、compose 模板、`.env.example`、`deploy/production.example.env`），并删除 `compose.captcha.example.yaml`、`deploy/cap-*`、`scripts/cap-cutover*`、`scripts/native-release-*` 及其测试
- **已完成**：手动集成脚本已同步新流程（`tests/sdk-integration.mjs`、`tests/browser-recovery.mjs`、`tests/run-sdk-tests.mjs`、`tests/configuration.mjs`、`tests/https-deployment.mjs`、`tests/secret-scan.py`）；本机无可用 Docker daemon，未实际运行 Docker 集成脚本，仅通过 `docker compose config` 校验与 `node --check`
- **已完成**：可选代理支持 `socks5://` / `http://` / `https://`，新增 `POST /api/v1/proxy/check` 与控制页「测试代理」，会话持久化失败原因并区分 `PROXY_NO_DATA`（15 秒无下载字节），SDK 1.0.15（见 2.7）；本机已重启验证
- **旧 SDK 版本**（1.0.0–1.0.13）不可变保留；旧 SDK 请求会带 `captchaToken`，服务端返回 422，需使用 1.0.14 及以上（当前 1.0.15）
- **行为限制**：
  - 目标域名由 gateway 本地 DNS 解析成 IP 再交给代理（不支持 `socks5h` 远端解析，HTTP CONNECT 也使用已解析 IP）
  - 代理留空且未设置 `UPSTREAM_HOST` 时出口就是 gateway 服务器本机 IP
  - 用户代理凭据存于 Redis 会话 hash（Stop 时删除）及 30 秒 ticket 中；不会出现在 API 响应和日志
  - 测试代理固定探测 `1.1.1.1:443` 且只读取首个返回字节，不验证完整 TLS 握手；失败分类覆盖代理不可达 / 认证失败 / CONNECT 被拒 / 协议错误 / 连上无数据
  - Docker 集成脚本（`tests/sdk-integration.mjs` 等）尚未在可用 Docker daemon 下运行；真实 Redis 的 ignored 测试本轮未重跑
- **提交建议**：所有改动仍在工作区未提交；可在 Mac 上确认 `cargo test` 通过后自行 commits（`AGENTS.md` 的本地修改按需保留/提交）。

---

## 7. 工作区改动文件清单（相对 HEAD `7970937`）

修改：
- `AGENTS.md`（会话前已有改动）
- `README.md`、`ENGINEERING.md`、`docs/readme.html`、`docs/engineering.html`
- `.env.example`、`compose.example.yaml`、`compose.production.example.yaml`、`deploy/production.example.env`、`scripts/stack.sh`
- `Cargo.toml`、`Cargo.lock`
- `src/api.rs`、`src/config.rs`、`src/dns.rs`、`src/main.rs`、`src/public_assets.rs`、`src/relay.rs`、`src/relay/policy.rs`、`src/relay/socks.rs`
- `src/sdk_api.rs`、`src/sdk_api_tests.rs`、`src/store.rs`、`src/store_tests.rs`
- `tests/browser-recovery.mjs`、`tests/configuration.mjs`、`tests/control-page.test.mjs`、`tests/https-deployment.mjs`、`tests/run-sdk-tests.mjs`、`tests/sdk-integration.mjs`、`tests/secret-scan.py`、`tests/sdk.test.mjs`
- `web/control/app.js`、`web/control/index.html`、`web/control/minimal.html`、`web/control/style.css`
- `web/sdk/src/client.js`、`web/sdk/v1/shifter-web-proxy.js`

新增：
- `src/proxy.rs`
- `src/relay/http_proxy.rs`
- `src/relay/proxy_check.rs`
- `src/relay/upstream.rs`
- `web/sdk/releases/1.0.13/`
- `web/sdk/releases/1.0.14/`
- `web/sdk/releases/1.0.15/`

删除：
- `web/control/country-picker.js`、`web/control/country-marquee.js`、`web/control/country-orbits.js`、`web/control/country-order.js`、`web/control/shifter-reveal.js`
- `src/captcha.rs`、`src/captcha_config.rs`、`src/captcha_config_tests.rs`、`src/captcha_tests.rs`
- `tests/sdk-cap.test.mjs`
- `web/sdk/src/captcha.js`
- `compose.captcha.example.yaml`
- `deploy/cap-production/`、`deploy/cap-staging/`
- `scripts/cap-cutover.py`、`scripts/cap-cutover-node.py`、`scripts/cap-cutover.md`
- `scripts/native-release-node.py`、`scripts/native-release-rollout.py`、`scripts/native-release-rollout.md`
- `tests/test_cap_cutover.py`、`tests/test_native_release.py`
