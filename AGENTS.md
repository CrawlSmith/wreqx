# WREQX 开发规范与代码验收标准（AGENTS.md）

本文档定义了 `wreqx` 全栈仓库（`wreq` / `wreq-util` / `wreq-python` / `vendor/*`）的分支协作模型、**把合并冲突压到最低的 3 条写代码原则**、代码风格约束，以及每次改动的**硬性代码验收标准**。所有人工开发者与 AI Agent 在本仓库提交改动前都必须遵守本规范。

---

## 一、仓库架构与双分支升级模型

### 1.1 目录结构

| 目录 | 角色 | 上游来源 |
| --- | --- | --- |
| `wreq/` | Rust 核心 HTTP/TLS 客户端 | `0x676e67/wreq` |
| `wreq-util/` | 浏览器指纹档案与 `Emulation` 封装 | `0x676e67/wreq-util` |
| `wreq-python/` | PyO3 扩展与 Python `wreqx` 包 | `0x676e67/wreq-python` |
| `vendor/btls/` | BoringSSL Rust 绑定及源码（`deps/boringssl`） | `0x676e67/btls` + `google/boringssl` |
| `vendor/netty/` | HTTP/1.1 / HTTP/2 / HTTP/3 连接与协议引擎 | `0x676e67/netty` |
| `vendor/http2/` | HTTP/2 帧编解码与 HPACK 引擎 | `0x676e67/http2` |
| `vendor/chromium-roots/` | Chromium 根证书集 | `0x676e67/chromium-roots` |
| `vendor/http3/`, `vendor/quic/` | HTTP/3 与 QUIC 协议栈 | `0x676e67/http3`, `0x676e67/quic` |
| `scripts/sync_upstream.py` | 上游同步与快照回写脚本 | `wreqx` 自研基建 |

### 1.2 `upstream` / `main` 双分支流转

- **`upstream` 分支**：始终保持 100% 纯上游快照（基线 commit `ba8a49e`），严禁在 `upstream` 上提交任何业务定制。
- **`main` 分支**：存放 `wreqx` 本地路径补丁、包名重命名与全部协议定制；每次上游升级时通过 `git merge upstream` 自动三方合并。
- **标准升级步骤**：
  1. 检查更新：`python scripts/sync_upstream.py --check`
  2. 同步上游：`python scripts/sync_upstream.py --switch-to-upstream`
  3. 在 `upstream` 提交并推送：`git commit -m "chore: sync upstream wreq stack (YYYY-MM-DD)" && git push origin upstream`
  4. 切回 `main` 合并：`git checkout main && git merge upstream`
  5. 回写版本清单：`python scripts/sync_upstream.py --apply-manifest target/upstream_sync_snapshot.json`
- **环境红线**：
  - 严禁删除根目录 `target/` 缓存目录（内含 BoringSSL 预编译产物，删除会导致重编耗时 5 分钟以上）。
  - 各子 crate 的 `[patch.crates-io]` 必须全部指向本地相对路径，禁止静默回退拉取 crates.io 线上版本。

---

## 二、把合并冲突压到最低的 3 条写代码原则

写定制代码时必须严守以下 3 条原则，将后续跟随上游 `wreq` 升级的冲突率压到 **5% 以下**：

| 原则 | 具体做法 | 效果 |
| --- | --- | --- |
| **1. 新逻辑放新文件，原文件只留 1~3 行入口** | 例如做“自动 H2 优先级映射”时，把映射逻辑放到新建文件 `vendor/netty/src/proto/http2/chromium_priority.rs`，原版 `client.rs` 里只插 1~3 行调用；HPACK 策略辅助放新文件、原版 `encoder.rs` 只留最小调用入口；自定义 Chrome 档案放 `chrome_wreqx.rs`；自研测试统一放 `tests/wreqx_*.py` 或 `tests/wreqx_*.rs`。 | 上游无论如何重构原文件，都几乎不会撞到你的核心定制代码。 |
| **2. 能走上层绝不改底层** | 90% 的指纹定制优先通过 `wreqx.tls.TlsOptions` / `Http2Options` / Python 封装层实现；只有确实无法从上层暴露的协议细节（如 HPACK 明文回退、自动请求级 H2 权重、`http2=False` 同步切 ALPN/ALPS、`Jar.matches` 导出）才允许修改 Rust 底层。 | 底层差异面极小，肉眼 1 分钟就能审查完整份 `git diff upstream..main`。 |
| **3. BoringSSL C++ 永远用独立 `.patch` 文件** | 如需修改 BoringSSL C++，必须新增 `vendor/btls/btls-sys/patches/9001-wreqx-*.patch`（由构建脚本按序打补丁），**绝不直接硬改 `vendor/btls/btls-sys/deps/boringssl/` 源码**。 | 上游升级 BoringSSL 时，补丁能否干净应用在编译期立刻报错提示，一目了然。 |

---

## 三、通用编码与注释规范

1. **修改范围与兼容性**：
   - 用户指定可修改文件时只改指定文件；未指定时改动严格限定在完成当前任务所需的最小范围。
   - 除需求明确要求变更外，保持既有接口、参数、返回结构、同步/异步方式、异常语义和默认行为不变；新增协议开关默认保持向后兼容（例如非 Chrome 档案默认不启用 Chrome 专属策略）。
   - Python 包名与原生扩展模块统一为 `wreqx`，不得在新代码中混入旧 `wreq` 导入路径。
2. **注释与文档字符串**：
   - 新增或修改的代码注释统一使用**中文**，重点说明**业务原因、协议约束和边界条件**，避免复述代码字面含义。
   - Python 的每个类和方法都必须使用**中文多行 docstring**，开头和结尾的 `"""` 各自独占一行，正文写在中间。
3. **资源、状态与缓存隔离**：
   - 连接池 `Group`、TLS Session Ticket 与 Cookie Jar 的作用域必须边界清晰，不同协议模式（如 H1 与 H2）或不同租户状态必须严格隔离、互不污染。
   - 新增定制逻辑若影响构建或上游同步清单，必须同步更新 `vendor/sources.json` 中的 `local_changes` 记录。

---

## 四、代码验收标准（交付前强制门禁）

任何功能新增、协议增强或上游升级合并，在提交与交付前都必须逐项通过以下 5 类验收标准；**严禁仅凭静态阅读或猜测宣称通过**。

### 4.1 低冲突与差异面验收
- [ ] 执行 `git diff upstream..main --stat`，确认核心新增逻辑已拆分为独立新文件，原版上游文件中仅保留最小入口（通常 1~3 行）。
- [ ] 执行 `git diff upstream..main -- vendor/btls/btls-sys/deps/boringssl/`，确认输出为空（零直接修改 BoringSSL 源码）。
- [ ] 确认本次改动未引入无关文件、临时调试日志、`target/` 产物或误改的 `wreq` 残留引用。
- [ ] 确认 `vendor/sources.json` 与相关设计文档（`docs/`）已与代码保持同步。

### 4.2 Rust 编译与单元测试验收
按改动所涉层级，必须实际执行并全部通过（0 failed）：
- [ ] **`vendor/http2`**：
  `cargo test --manifest-path vendor/http2/Cargo.toml --lib hpack` 与 `cargo test --manifest-path vendor/http2/Cargo.toml --lib frame::headers`
- [ ] **`vendor/netty`**：
  `cargo check --manifest-path vendor/netty/Cargo.toml --features full` 与 `cargo test --manifest-path vendor/netty/Cargo.toml --lib`
- [ ] **`wreq-util`**：
  `cargo test --manifest-path wreq-util/Cargo.toml --features tokio-rt,emulation,emulation-compression,emulation-chromium-pki --lib`
- [ ] **`wreq`**：
  `cargo test --manifest-path wreq/Cargo.toml --features chromium-roots --lib`

### 4.3 协议线级实测验收（真实环回抓包 / 字节断言）
涉及协议层或指纹行为的改动，必须有可复现的自动化实测用例验证真实线上字节：
- [ ] **HPACK 编码线序验收**：
  - 短值（如 `?0`、`?1`、`1`、`*/*`、`""`、`~`、`PATCH`）在 `huff_len >= raw_len` 时首字节最高位 `H=0`（7-bit 明文）；
  - 可压缩长值（如域名、User-Agent、长头值）保持 `H=1`（Huffman）；
  - 长度超过 127 字节的头值在明文回退与 Huffman 模式下多字节前缀整数编码均正确且可无损解码；
  - 环回真实 H2 服务端抓包确认 `HEADERS` 帧原始 HPACK 字节符合上述策略。
- [ ] **Cookie 作用域验收（`Jar.matches(url)`）**：
  - 严格区分 host-only 与 `Domain=...` 通配子域，不向无关域或错误子域泄露；
  - 严格遵守路径前缀边界（如 `/app` 不能匹配 `/apple`）；
  - `http://` 请求自动排除 `Secure` Cookie；
  - 已过期或 `Max-Age=0` 删除的 Cookie 被自动剔除；
  - 保留顺序并完整保留 `http_only` 属性，支持调用方一键过滤出浏览器 `document.cookie` 视图。
- [ ] **自动请求级 H2 优先级验收**：
  - 在**同一条复用的 H2 连接**上连续发起导航、Fetch、脚本、图片、音视频、显式 `Priority` 头及无头请求，服务端实际捕获的流权重与预期映射表（`256 / 220 / 183 / 147 / 110 / 74 / 37 / 1`）完全一致；
  - 不篡改调用方原始请求头；
  - 显式传入的 `HeadersPriority` 优先级高于自动推导；
  - 非 Chrome 档案（如 `OkHttp`、`Firefox`、`Safari`）保持连接默认权重，零副作用。
- [ ] **`http2=False` TLS ALPN/ALPS 与连接池隔离验收**：
  - 环回 TLS 抓包解析真实 `ClientHello`，确认 `Emulation(Profile.Chrome*, http2=False)` 时 `ALPN` 仅通告 `["http/1.1"]` 且不存在 `ALPS`（`17613` / `17513`）扩展；
  - 同一 `Client` 交替发送 `http2=True` 与 `http2=False` 请求时，确认建立 2 条独立底层连接且各自复用，TLS Session Ticket 与连接池互不污染。

### 4.4 Python 打包与隔离环境验收
只要涉及 `wreq-python` 或其依赖的任何 Rust crate 改动，都必须完成打包与真环境导入验证：
- [ ] 构建 wheel：`maturin build --profile dev --manifest-path wreq-python/Cargo.toml --out target/wheels`（发布版另跑 `--release`）。
- [ ] 核查 wheel 内部清单：包含原生扩展 `wreqx/*.pyd`（或 `.so`）与全部 `.py` 类型存根，无 `.pyc` 缓存与无关大文件。
- [ ] 在独立隔离环境（`target/smoke-venv`）执行 `pip install --force-reinstall --no-deps target/wheels/wreqx-*.whl`：
  - 验证全部 12 个原生子模块（`wreqx.blocking`、`wreqx.cookie`、`wreqx.dns`、`wreqx.emulation`、`wreqx.exceptions`、`wreqx.header`、`wreqx.http1`、`wreqx.http2`、`wreqx.proxy`、`wreqx.redirect`、`wreqx.runtime`、`wreqx.tls`）均为 Rust 编译扩展而非 `.py` stub；
  - 验证同步 `wreqx.blocking.Client` 与异步 `wreqx.Client` 均可正常收发请求；
  - 运行 `pytest wreq-python/tests/wreqx_enhancements_test.py` 全部通过（0 failed）。

### 4.5 提交与交付验收
- [ ] 按职责拆分清晰的小粒度 Commit（基建/文档、底层增强、测试与清单互不混杂），Commit 信息清楚描述动机与验证结果。
- [ ] 向用户交付时，必须汇报：
  1. 本次改动文件清单（明确标出新建文件与原文件最小入口）；
  2. 实际执行的构建/测试命令及原始通过结果；
  3. 关键协议实测观察数据（如实测流权重序列、ClientHello ALPN/ALPS 抓包结果、HPACK 标志位结果）；
  4. 仍待验证或受限于环境的场景（如有）。
