# 同步说明：HTTP/HTTPS 代理、失败分类与「测试代理」

> 日期：2026-12-27
> 适用前提：另一边已包含此前的改动（移除 CAPTCHA、中文极简控制页固定 `us`、可选 SOCKS5 代理、`DOH_URL`、SDK 1.0.14）。
> 如果另一边仍停留在基线 `7970937`，除本文文件外还需按 `HANDOFF.md` 第 2.1–2.6 节和第 7 节同步全部历史改动。

## 1. 本轮改动概览

### 1.1 可选代理支持 `http://` 与 `https://`

- `src/proxy.rs`
  - `ProxyKind { Socks5, Http, Https }`（`serde(rename_all = "lowercase")`），`Proxy` 增加 `kind` 字段；旧 Redis 会话 JSON 缺少 `kind` 时默认 `socks5`
  - `parse()` 支持 `socks5://`、`http://`、`https://`（前缀大小写不敏感），格式仍为 `[user:password@]host:port`，保留 `%xx` 凭据解码、长度/ASCII 校验、路径/query/fragment 拒绝、公网地址限制
  - 新增 `resolve(resolver, proxy) -> Result<Vec<SocketAddr>, ResolveError>`，区分 `Dns` 与 `Blocked`；每次连接前重新解析校验
- `src/relay/http_proxy.rs`（新增）
  - HTTP 代理：发送 `CONNECT host:port HTTP/1.1`、`Host`、可选 `Proxy-Authorization: Basic base64(user:password)`，读取响应头上限 16 KiB；`2xx` 成功、`407` 认证失败、其余状态为 CONNECT 被拒
  - HTTPS 代理：先与代理主机做 TLS（`tokio-rustls` + `ring` + `webpki-roots`，校验 SNI/证书，支持域名和 IP），再在 TLS 流上发送 CONNECT
  - 提供 `client_config()`、`tls_connect()`、`handshake()`
- `src/relay/upstream.rs`（新增）
  - `Tunnel { Tcp(BufStream<TcpStream>), Tls(Box<BufStream<TlsStream<TcpStream>>>) }`，实现 `AsyncRead`/`AsyncWrite`
  - 按 `ProxyKind` 分派：SOCKS5、HTTP、HTTPS；保留无代理直连与配置的 Shifter 兼容上游（SOCKS5 + 认证）
- `Cargo.toml` / `Cargo.lock`
  - 新增依赖：`base64 = "0.22"`、`tokio-rustls = { version = "0.26", default-features = false, features = ["ring", "tls12"] }`、`webpki-roots = "1"`
  - 必须同步 `Cargo.lock` 并使用 `--locked` 构建

### 1.2 代理失败分类与会话失败原因

- `src/relay/upstream.rs`
  - `FailureKind { Unreachable, AuthFailed, ConnectRejected, Protocol, NoData }`
  - `Stage { Connect, Auth, ConnectTarget, FirstByte }`（`as_str()` 输出 `connect` / `auth` / `connect_target` / `first_byte`）
  - `UpstreamError { kind, stage, transient, message, source }`
  - 稳定错误码 `failure_code(proxy, kind)`：
    - 用户代理：`PROXY_UNREACHABLE`、`PROXY_AUTH_FAILED`、`PROXY_CONNECT_REJECTED`、`PROXY_PROTOCOL_ERROR`、`PROXY_NO_DATA`
    - 配置上游：`UPSTREAM_UNREACHABLE`、`UPSTREAM_AUTH_FAILED`、`UPSTREAM_CONNECT_REJECTED`、`UPSTREAM_PROTOCOL_ERROR`、`UPSTREAM_NO_DATA`
  - 用户自填代理失败 `transient = false`（不触发 SID 轮换/恢复重试）；直连或配置的 Shifter 上游保持原 transient 语义
- `src/relay/socks.rs`
  - 改为纯协议层 `negotiate()` / `request_connect()`，返回 `UpstreamError`；测试用 `handshake()` 加 `#[cfg(test)]`
- `src/relay.rs`
  - `forward` 使用 `upstream::connect(...)`；失败时记录 `failure_code` 到会话，仅 `transient` 时调用 `store.upstream_failed`
  - `copy_charged` 增加 `downloaded: Arc<AtomicBool>`；新增 `no_data` watcher：在 `idle_timeout`（默认 15 秒）内未收到任何下载字节时记录 `PROXY_NO_DATA` / `UPSTREAM_NO_DATA` 并关闭流
- `src/store.rs`
  - `Session` 新增可选 `failure: Option<String>`（Redis hash 字段 `failure`），`Session::public()` 存在时输出 `"failure"`
  - `start`（新会话/恢复/代理变化）、`change`、`reconnect`、`recover` 均清除 `failure`
  - 新增 `Store::record_failure(s, owner, code)`：Lua 校验 `rev` 和 `owner` 后 `HSET failure code`
- `src/sdk_api.rs`
  - `INVALID_PROXY` 文案更新为支持 `socks5://`、`http://`、`https://`

### 1.3 新增 `POST /api/v1/proxy/check` 与控制页「测试代理」

- `src/relay/proxy_check.rs`（新增）
  - 四步检查：`connect → auth → connect_target → first_byte`，每步 5 秒超时
  - 固定探测目标 `1.1.1.1:443`；连接/认证/CONNECT 成功后发送 rustls 生成的 TLS ClientHello 并读取首个返回字节（不完成 TLS 握手）
  - 响应 JSON：`{ ok, failure, stage, message, totalMs, steps: [{ name, status, ms }] }`，未执行步骤 `status = "skipped"`，已执行成功 `"ok"`，失败 `"failed"`
  - 失败码使用 `PROXY_*` 系列；不创建会话、不消耗额度、不放宽目标策略
- `src/sdk_api.rs`
  - 新增路由 `/api/v1/proxy/check`（POST），请求体 `{ "proxy": "..." }`，`#[serde(deny_unknown_fields)]`
  - 走与创建会话相同的 integration/Origin 校验；空值或非法代理返回 `400 INVALID_PROXY`；空请求体/未知字段返回 `422 INVALID_INPUT`
- `web/control/index.html`、`web/control/style.css`、`web/control/app.js`、`web/control/minimal.html`
  - 代理输入框改为支持三种协议的 placeholder，新增「测试代理」按钮 `#test-proxy` 与结果行 `#proxy-result`
  - 点击按钮调用 `${API_ORIGIN}/api/v1/proxy/check`（`credentials: 'omit'`），展示四步结果与中文失败原因；输入变化清除测试结果
  - 新增 `PROXY_*` / `UPSTREAM_*` 中文文案；`PROXY_NO_DATA` 提示：`代理已连接，但出口在 15 秒内没有返回数据（该代理可能屏蔽了 HTTPS/443）。`
  - 会话状态为 `interrupted` 且存在 `state.session.failure` 时优先展示对应中文失败原因
  - `INVALID_PROXY` 文案更新为支持 `socks5://`、`http://`、`https://`

### 1.4 SDK 1.0.15

- `web/sdk/src/client.js`：代理校验错误文案更新为支持三种协议
- 新增不可变发布目录 `web/sdk/releases/1.0.15/`（`client.js` + `manifest.json`，manifest 含 SHA-256）
- `web/sdk/v1/shifter-web-proxy.js`：`RELEASE = '1.0.15'`

### 1.5 文档与测试

- `README.md`、`ENGINEERING.md`、`docs/readme.html`、`docs/engineering.html` 同步更新（`python3 scripts/render-readme.py` 生成）
- `tests/control-page.test.mjs`：新增「测试代理」和 interrupted 失败原因用例（共 13 个用例）
- `tests/sdk.test.mjs`：代理用例覆盖 `socks5://`、`http://`、`https://` 透传
- `tests/sdk-integration.mjs`：补充 `/api/v1/proxy/check` 的校验/Origin/错误码断言（需 Docker 运行）
- `HANDOFF.md`：更新至 SDK 1.0.15、本轮功能与验证记录

## 2. 文件同步清单

### 本轮新增

| 路径 | 说明 |
| --- | --- |
| `src/relay/http_proxy.rs` | HTTP CONNECT 与 HTTPS 代理 TLS/握手 |
| `src/relay/proxy_check.rs` | 四步代理诊断 |
| `src/relay/upstream.rs` | 上游连接抽象、Tunnel、失败分类 |
| `web/sdk/releases/1.0.15/client.js` | SDK 1.0.15 实现 |
| `web/sdk/releases/1.0.15/manifest.json` | SDK 1.0.15 manifest（含 SHA-256） |

### 本轮修改

| 路径 | 说明 |
| --- | --- |
| `Cargo.toml`、`Cargo.lock` | 新增 `base64`、`tokio-rustls`、`webpki-roots` |
| `src/proxy.rs` | 三种协议解析、`ProxyKind`、`resolve`（若另一边还没有该文件，也需一并复制） |
| `src/relay.rs` | 新上游接入、失败码记录、15 秒无数据 watcher |
| `src/relay/socks.rs` | 协议层返回 `UpstreamError` |
| `src/store.rs` | `failure` 字段、`record_failure`、清除逻辑 |
| `src/sdk_api.rs` | `INVALID_PROXY` 文案、`/api/v1/proxy/check` |
| `web/control/index.html`、`web/control/style.css`、`web/control/app.js`、`web/control/minimal.html` | 测试代理按钮、中文错误提示、三协议文案 |
| `web/sdk/src/client.js`、`web/sdk/v1/shifter-web-proxy.js` | SDK 源码文案与 loader 版本 1.0.15 |
| `tests/control-page.test.mjs`、`tests/sdk.test.mjs`、`tests/sdk-integration.mjs` | 测试更新 |
| `README.md`、`ENGINEERING.md`、`docs/readme.html`、`docs/engineering.html` | 文档同步 |
| `HANDOFF.md` | 本地交接文档（未跟踪，可一并复制） |

> 若另一边还没有此前的未跟踪文件，也需要同步 `src/proxy.rs`、`web/sdk/releases/1.0.13/`、`web/sdk/releases/1.0.14/`。

### 不要复制的内容

- `target/`、`node_modules/`、`artifacts/`
- `.env`、`.env.production`、`.secrets/`、`tests/fixtures/credentials.toml` 等本地配置/凭据
- `web/runtime/vendor/`（被忽略的生成目录，在另一边用 `node scripts/vendor.mjs` 重新生成）
- 本机 `compose.yaml`、`deploy/haproxy*.cfg` 等本地生成文件

## 3. 另一边同步步骤

1. 将第 2 节文件按相对路径复制到目标工作副本（保持 LF 行尾，避免 Windows `core.autocrlf` 破坏 SDK manifest 校验）。
2. 安装/更新依赖（首次或依赖缺失时）：
   ```sh
   npm ci --ignore-scripts
   node scripts/vendor.mjs          # 生成 web/runtime/vendor/
   ```
3. 构建并验证 SDK：
   ```sh
   node scripts/build-sdk.mjs       # 期望：SDK release 1.0.15 verified
   ```
4. 构建 Rust（Rust 1.94.1；目标机需 glibc ≥ 2.36 或改用 musl 静态交叉编译，如 CentOS 7）：
   ```sh
   cargo build --release --locked
   ```
5. 验证文档与仓库规则：
   ```sh
   python3 scripts/render-readme.py --check
   bash .github/scripts/repo-policy.sh
   ```
6. 重启 API 与 gateway 两个进程，使新二进制生效；`web/` 为静态资源，复制后刷新页面即可（SDK loader 指向 1.0.15）。
7. Redis 不需要数据迁移：仅新增可选 hash 字段 `failure`，仍使用原有 Lua/EVALSHA 机制；若生产 Redis 使用严格 ACL，确认已包含 `+hset +hdel +script|load +evalsha`（文档中的最小 ACL 已包含）。

## 4. 验证命令与预期结果

本机（macOS arm64）与可用的验证结果：

| 命令 | 预期 |
| --- | --- |
| `cargo fmt --check` | 通过 |
| `cargo clippy --locked --all-targets -- -D warnings` | 通过 |
| `cargo test --locked` | `45 passed; 0 failed; 11 ignored` |
| `REDIS_TEST_URL=redis://127.0.0.1:6379/15 cargo test --locked -- --include-ignored` | `56 passed; 0 failed` |
| `node --test tests/control-page.test.mjs tests/sdk.test.mjs tests/allowance.test.mjs tests/page-loading.test.mjs tests/countries.test.mjs tests/repo-policy.test.mjs tests/render-readme.test.mjs` | 全部通过（本轮选定套件 106 passed） |
| `node scripts/build-sdk.mjs` | `SDK release 1.0.15 verified` |
| `python3 scripts/render-readme.py --check` | `docs/readme.html and docs/engineering.html are current` |
| `cargo build --release --locked` | 构建成功 |

接口冒烟（本地 API 监听 `127.0.0.1:8080`，`Origin` 必须是 `CONTROL_ORIGIN`）：

```sh
# 非法/私网代理 → 400 INVALID_PROXY
curl -sS -X POST http://127.0.0.1:8080/api/v1/proxy/check \
  -H 'Origin: http://127.0.0.1:8080' -H 'Content-Type: application/json' \
  -d '{"proxy":"socks5://127.0.0.1:1080"}'

# 空请求体 → 422 INVALID_INPUT
curl -sS -X POST http://127.0.0.1:8080/api/v1/proxy/check \
  -H 'Origin: http://127.0.0.1:8080' -H 'Content-Type: application/json' -d '{}'

# 公网不可达代理 → 约 5 秒后返回 PROXY_UNREACHABLE 与 steps
curl -sS -X POST http://127.0.0.1:8080/api/v1/proxy/check \
  -H 'Origin: http://127.0.0.1:8080' -H 'Content-Type: application/json' \
  -d '{"proxy":"socks5://1.1.1.1:1080"}'
```

## 5. 兼容性与注意事项

- `POST /api/v1/sessions` 的 `proxy` 字段现在接受 `socks5://`、`http://`、`https://`；旧 Redis 会话 JSON 无 `kind` 时按 `socks5` 读取，无需清理会话数据
- `Session::public()` 新增可选字段 `failure`（仅失败时存在），旧客户端忽略未知字段即可
- 旧 SDK 1.0.0–1.0.13 仍会发送 `captchaToken` 导致服务端 422；1.0.14 可用但不认识 `http://`/`https://` 校验文案，建议统一用 1.0.15
- 用户代理地址仍必须是公网地址（`127.0.0.1`、私网、`localhost` 等返回 `INVALID_PROXY`）；目标策略 `src/relay/policy.rs` 未放宽
- 测试代理固定探测 `1.1.1.1:443`，只读首个返回字节，不验证完整 TLS 握手；每步 5 秒超时
- Redis 仍必须私有；本轮未新增 Redis 命令类别，但新增 `failure` 字段读写依赖已有的 `HSET`/`HDEL`
- Docker 集成脚本（`tests/sdk-integration.mjs`、`tests/https-deployment.mjs`）本轮未在可用 Docker daemon 下实际运行；在 Linux 测试机上启动 Docker 后应补跑
