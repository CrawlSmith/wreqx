# WREQX 全栈底层可修改源码工作区

本工作区拉取了 `0x676e67` 生态最新主分支（`2026-12-02`）的完整源码，并将从最底层 **Google BoringSSL C++ 源码** 到 **Rust 协议栈** 再到 **Python FFI 绑定（`wreqx`）** 的全部依赖链路改为本地 `path` 依赖，支持按层直接修改、重编与验证。

- 所有组件的上游仓库地址、分支、Exact Commit SHA 与本地改动记录见 [`vendor/sources.json`](vendor/sources.json)。
- 开发规范、低冲突 3 条写代码原则与代码验收标准见 [`AGENTS.md`](AGENTS.md)。
- 底层协议一致性与易用性 4 项增强说明见 [`docs/PROTOCOL_ENHANCEMENTS.md`](docs/PROTOCOL_ENHANCEMENTS.md)。
- 上游双分支（`upstream` / `main`）同步工具见 [`scripts/sync_upstream.py`](scripts/sync_upstream.py)。

## 目录架构（从上到下）

```text
d:\TLS\WREQ
├── .cargo/config.toml              # 共享 target/ 目录，避免跨 crate 重复编译 BoringSSL
├── wreq/                           # 核心 Rust HTTP 客户端（v0.16.1）
├── wreq-util/                      # 浏览器/客户端指纹档案（v0.2.1，含 Chrome157 / Safari / Firefox / OkHttp 等）
├── wreq-python/                    # Python 原生扩展绑定（v0.13.0，PyO3 abi3-py311）
└── vendor/
    ├── btls/                       # BoringSSL Rust 绑定工作区（btls / btls-sys / tokio-btls）
    │   └── btls-sys/
    │       ├── build/main.rs       # BoringSSL 复制、打补丁、CMake 编译与 bindgen 生成脚本
    │       ├── patches/            # 17+ 个 BoringSSL 底层 C++ 补丁（扩展顺序、旧套件、PQ、ECH 等）
    │       └── deps/boringssl/     # Google BoringSSL 完整 C/C++ 源码（submodule）
    ├── netty/                      # HTTP/1.1 + HTTP/2 + HTTP/3 连接与代理隧道层
    ├── http2/                      # HTTP/2 帧编码、HPACK、SETTINGS、流优先级与窗口控制
    ├── chromium-roots/             # Chromium Root Store 与 Trust Anchor IDs 生成
    ├── http3/                      # HTTP/3 协议层（QPACK / SETTINGS / PRIORITY_UPDATE）
    └── quic/                       # 基于 btls/BoringSSL 的 QUIC 传输层（Transport Parameters）
```

## 底层指纹可控修改入口（覆盖 Browser / WebView / Android 原生）

| 控制层 | 目标能力（Browser / WebView / Android OkHttp & Conscrypt / HttpURLConnection） | 本地可修改位置 |
| --- | --- | --- |
| **TLS C++ 底层 (BoringSSL)** | ClientHello 字节级结构、自定义/未知扩展、老旧 Android 加密套件（`TLS_RSA_*`/`3DES`）、扩展顺序、GREASE、ECH GREASE 载荷策略、后量子密钥交换（`X25519MLKEM768`）、签名算法（含 `mldsa44/65/87`）、Record Size Limit、Delegated Credentials、`server_padding (4832)` | `vendor/btls/btls-sys/patches/*.patch`<br>`vendor/btls/btls-sys/deps/boringssl/ssl/`<br>`vendor/btls/btls-sys/build/main.rs` |
| **TLS Rust 封装层 (`btls`)** | 将 BoringSSL C API 暴露到 Rust（`SslConnectorBuilder` / `Tls13Cipher` / `EchGrease` / `ExtensionType` / `KeyShare` / QUIC TLS） | `vendor/btls/btls/src/ssl/mod.rs`<br>`vendor/btls/btls/src/ssl/ech_grease.rs`<br>`vendor/btls/btls/src/ssl/quic.rs` |
| **客户端 TLS & 会话隔离 (`wreq`)** | `TlsOptions` 全参数配置、连接池分组隔离（`Group`）、TLS Session Ticket 缓存隔离 | `wreq/src/tls.rs`<br>`wreq/src/tls/conn.rs`<br>`wreq/src/tls/session.rs`<br>`wreq/src/group.rs` |
| **HTTP/1.1 底层 (`netty` / `wreq`)** | 原始 Header 顺序与大小写保留（`OrigHeaderMap`）、强制 HTTP/1.1（用于模拟 `HttpURLConnection` 或老旧客户端） | `vendor/netty/src/proto/http1/encode.rs`<br>`wreq/src/header.rs` |
| **HTTP/2 底层 (`http2` / `netty`)** | `SETTINGS` 顺序与值、连接/流窗口增量（如 OkHttp `16MB` vs Chrome `15MB/6MB`）、伪头顺序（Chrome `:m,:a,:s,:p` vs OkHttp `:m,:p,:a,:s`）、连接级与请求级 `HeadersPriority`、HPACK Huffman 编码策略 | `vendor/http2/src/frame/`<br>`vendor/http2/src/hpack/encoder.rs`<br>`vendor/http2/src/ext.rs`<br>`vendor/netty/src/proto/http2.rs`<br>`vendor/netty/src/proto/http2/client.rs` |
| **HTTP/3 & QUIC 底层 (`http3` / `quic`)** | QUIC Transport Parameters、Initial Packet Padding、HTTP/3 SETTINGS 与伪头顺序（Chrome / Android WebView / Cronet） | `vendor/quic/quic-proto/src/`<br>`vendor/http3/http3/src/`<br>`vendor/netty/src/proto/http3.rs` |
| **档案预设层 (`wreq-util`)** | Chrome（至 157）、Edge、Firefox、Safari、Opera、OkHttp（3.9 ~ 5）与 Android/iOS/Windows/macOS/Linux 平台 Header 模板（如 Android WebView 的 `X-Requested-With` / `Sec-CH-UA*`） | `wreq-util/src/emulate.rs`<br>`wreq-util/src/emulate/profile/` |
| **Python FFI 绑定 (`wreq-python`)** | 将底层 `TlsOptions` / `Http2Options` / `HeadersPriority` / `Tls13Cipher` / `EchGrease` / `Profile` / `Jar.matches` 暴露给 Python 同步与异步客户端 | `wreq-python/src/tls.rs`<br>`wreq-python/src/http2.rs`<br>`wreq-python/src/cookie.rs`<br>`wreq-python/src/emulate.rs`<br>`wreq-python/python/wreqx/` |

## 修改最底层 BoringSSL C++ 源码的两种标准方式

`vendor/btls/btls-sys/build/main.rs` 在默认构建时会把 `deps/boringssl` 复制到 `OUT_DIR/boringssl`，然后依次应用 `patches/*.patch` 并用 CMake 编译与执行 `bindgen`。

1. **推荐：通过 Patch 维护底层改动（可自动触发重编且便于上游同步）**
   - 在临时目录或 `deps/boringssl` 调试好修改后，生成 `.patch` 文件放入 `vendor/btls/btls-sys/patches/`，并在 `vendor/btls/btls-sys/build/main.rs` 的补丁列表登记（或直接编辑已有 `0001~0014` 补丁）。
   - 因为 `build/main.rs` 已声明 `cargo:rerun-if-changed=patches`，修改任意补丁文件后运行 `cargo build` / `maturin build` 会自动重编 BoringSSL 并刷新 Rust FFI 绑定。
2. **直接编辑预打补丁的本地 BoringSSL 目录（高频调试 C++ 时免重复复制）**
   - 将已打完补丁的 BoringSSL 树导出为独立目录，构建时设置环境变量：
     ```powershell
     $env:BORING_BSSL_SOURCE_PATH = "D:\path\to\patched-boringssl"
     $env:BORING_BSSL_ASSUME_PATCHED = "1"
     ```
   - 此时 `btls-sys` 直接编译该目录而跳过补丁步骤。

## 常用构建与验证命令（Windows PowerShell）

环境要求：`rustc 1.100.1+`、CMake、MSVC Build Tools、LLVM (`libclang.dll`)、NASM、Python 3.11+、`maturin`。

```powershell
# 1. 编译与运行 wreq 核心单元测试（验证本地 BoringSSL / btls / netty / http2 / chromium-roots）
cargo test --manifest-path .\wreq\Cargo.toml --features chromium-roots --lib

# 2. 编译与运行 wreq-util 档案层单元测试
cargo test --manifest-path .\wreq-util\Cargo.toml --features tokio-rt,emulation,emulation-compression,emulation-chromium-pki --lib

# 3. 检查 netty 全特性（含本地 http2 / http3 / quic）
cargo check --manifest-path .\vendor\netty\Cargo.toml --features full

# 4. 构建 Python wheel（cp311-abi3）
maturin build --profile dev --manifest-path .\wreq-python\Cargo.toml --out .\target\wheels

# 5. 在隔离虚拟环境中安装并测试
.\target\smoke-venv\Scripts\python.exe -m pip install --no-deps --force-reinstall .\target\wheels\wreqx-0.13.0-cp311-abi3-win_amd64.whl
```

> 说明：本机 CMake 4.x 在 Visual Studio 生成器下启用 `ASM_NASM` 时缺少 `CMAKE_ASM_NASM_COMPILE_OPTIONS_MSVC_RUNTIME_LIBRARY_*` 定义，已在 [`vendor/btls/btls-sys/build/main.rs`](vendor/btls/btls-sys/build/main.rs) 中自动补齐，无需额外环境变量即可直接构建。
