# WREQX 底层协议一致性与易用性增强方案

本文档整理了针对 `wreqx`（基于最新版 `wreq` / `wreq-util` / `wreq-python` / `vendor/http2` / `vendor/netty`）的 **4 项核心底层增强改动**。

这 4 项改动的共同目标是**补齐原版 `wreq` 与真实 Chromium 在协议线序字节、握手协商和 Cookie 作用域上的细节差距**，且全部属于通用的协议一致性与易用性增强——不绑死某个特定 Chrome 版本，后续新增任意 Chrome / WebView 档案均可直接受益。

---

## 一、总览对照表

| 改动项 | 所属层 | 核心解决的问题（原版行为） | 修改完成后达到的效果 |
| --- | --- | --- | --- |
| **1. HPACK 明文回退** | `vendor/http2` | 无条件对所有头值做 Huffman 编码，短值（`?0`/`1`/`*/*` 等）线序字节与真实 Chrome 不一致 | 仅在 Huffman **严格缩短**长度时才压缩，否则回退原文，HPACK 字节流对齐真实 Chromium |
| **2. `Jar.matches(url)`** | `wreq-python` | Python 层只有 `get(name, url)` 和全量 `get_all()`，无法按 URL 查实际生效的 Cookie 集合 | 一行拿到某 URL 应发送的全部 Cookie（自动过滤域名/host-only/路径/Secure/过期） |
| **3. 自动请求级 H2 优先级** | `vendor/netty` | 同一 H2 连接上所有请求固定发同一个权重（全 256），导航和 fetch 无区分 | 复用同一条 H2 连接时，自动按 `Priority` / `Sec-Fetch-*` 头为导航、fetch、图片等发出真实 Chrome 对应流权重 |
| **4. `http2=False` 同步切 ALPN/ALPS** | `wreq-util` | `http2=False` 只省略了 `http2_options`，TLS ClientHello 依然发 `ALPN=h2` 和 `ALPS=h2`，并未真正禁用 H2 | `http2=False` 时 TLS 层同步只通告 `ALPN=http/1.1` 并移除 `ALPS`，实现 TLS 与 HTTP/1.1 完全自洽 |

---

## 二、逐项详细说明

### 1. HPACK 明文回退（`vendor/http2`）

- **涉及文件**：
  - `vendor/http2/src/hpack/encoder.rs`
  - `vendor/http2/src/frame/headers.rs`（同步更新等长字符串的单元断言）
- **为什么要改**：
  - RFC 7541 允许 HPACK 编码器逐字段自主决定是否使用 Huffman 压缩（首字节最高位 `H=1`）还是 7-bit 明文（`H=0`）。
  - 真实 **Chromium（quiche / nghttp2）** 只在 `huffman_len < raw_len`（编码后严格更短）时才启用 Huffman；而原版 `http2` crate 的 `encode_str()` 对所有字面量字符串**一律强制 Huffman**。
  - 浏览器请求中大量高频短头值（如 `sec-ch-ua-mobile: ?0` / `?1`、`upgrade-insecure-requests: 1`、`accept: */*`、方法 `PATCH` 等）经 Huffman 编码后长度**等于甚至大于原文**，会导致 `HEADERS` 帧的原始 HPACK 编码标志位与真实 Chrome 明显不同。
- **修改方案要点**：
  - 在 `encode_str()` 完成 Huffman 试编码并算出 `huff_len` 后，判断 `if huff_len >= val.len()`：若是，则截断缓冲区并回退为 7-bit 明文编码（`encode_int(val.len(), 7, 0, dst); dst.put_slice(val)`）。
- **修改完成后达到的效果**：
  - 对 `?0`、`?1`、`1`、`*/*`、`""`、`~`、`PATCH` 等未缩短的字符串自动回退 7-bit 明文编码（`H=0`）；
  - 对长字符串（如域名、User-Agent、常规 Accept 值等）继续保留 Huffman 压缩（`H=1`）；
  - 服务端解码结果完全不变，零协议兼容性风险，**线级 HPACK 帧编码策略与真实 Chromium 一致**。

---

### 2. `Jar.matches(url)`（`wreq-python`）

- **涉及文件**：
  - `wreq-python/src/cookie.rs`
  - `wreq-python/python/wreqx/cookie.py`
- **为什么要改**：
  - 底层 Rust `wreq::cookie::Jar` 本身已具备符合 RFC 6265 的 `matches(url)` 实现，但原版 `wreq-python` 未将其导出到 Python 层；
  - 仅提供 `get(name, url)`（只能按单个名字查询）和 `get_all()`（导出整个 Jar 全部域名的 Cookie），导致 Python 业务若需获取当前 URL 生效的 Cookie 集合时只能自己手写过滤逻辑，极易在 **host-only 域名匹配、路径前缀边界（如 `/app` 不应匹配 `/apple`）、`Secure` 约束、过期清理与顺序保留** 上出错。
- **修改方案要点**：
  - 在 `#[pymethods] impl Jar` 中新增 `pub fn matches(&self, url: PyBackedStr) -> Vec<Cookie>`，直接委托调用 `self.0.matches(url.as_ref())`，并在类型存根 `cookie.py` 中补充签名与文档。
- **修改完成后达到的效果**：
  - Python 可直接调用 `cookies = jar.matches("https://www.example.com/api/v1")`：
    1. 自动严格区分 `Domain=...` 与 host-only，不跨无关域或错误子域泄露；
    2. 自动按路径作用域筛选；
    3. `http://` URL 自动排除 `Secure` Cookie；
    4. 自动剔除已过期或 `Max-Age=0` 删除的 Cookie；
    5. 保留原有顺序并保留 `http_only` 标记——业务代码若需还原浏览器 `document.cookie`，只需 `[c for c in jar.matches(url) if not c.http_only]` 即可精准得到结果。

---

### 3. 自动请求级 HTTP/2 优先级映射（`vendor/netty`）

- **涉及文件**：
  - `vendor/netty/src/proto/http2.rs`（`Http2Options` 新增默认 `false` 的 `chromium_request_priority` 开关）
  - `vendor/netty/src/conn/http2.rs`（向连接任务透传开关）
  - `vendor/netty/src/proto/http2/client.rs`（请求发送前按头自动推导并注入 `HeadersPriority`）
  - `wreq-util/src/emulate/profile/chrome/http2.rs`（为 Chrome 档案启用该开关）
- **为什么要改**：
  - 真实 Chrome 在**同一条复用的 HTTP/2 连接**上，会根据每次请求的资源类型动态设置 `HEADERS` 帧的流权重（RFC 7540 兼容字段）；
  - 原版最新 `netty` / `http2` 虽然已原生支持单请求手动附加 `HeadersPriority` 扩展，但**不会自动推导**，若调用方未逐请求手动构造，整条连接上所有请求均固定发送默认权重 `256`，导致页面导航请求与后台 XHR/Fetch、图片请求的流权重完全无区分。
- **自动映射规则（对齐真实 Chromium）**：
  1. 若请求未显式携带 `HeadersPriority` 扩展且连接启用了 `chromium_request_priority`：
  2. 优先解析 RFC 9218 `Priority` 请求头中的 `u=<0..7>`（若存在 `Priority` 头但未给出合法 `u`，默认 `u = 3`）；
  3. 否则按 `Sec-Fetch-Dest` 映射：
     - `document | iframe | embed | object | style` → `u = 0`
     - `empty | script | font` → `u = 1`
     - `image | manifest` → `u = 2`
     - `audio | video | track` → `u = 3`
     - `worker` → `u = 4`
  4. 仍未命中则按 `Sec-Fetch-Mode` 映射：
     - `navigate` → `u = 0`
     - `cors | same-origin` → `u = 1`
  5. 线值换算公式：`wire_weight = (255 - u * 73 / 2) as u8`，`exclusive = true`，依赖 `Root`（流 0），对应服务端展示权重（`wire_weight + 1`）：

| `urgency (u)` | 典型场景 | 线值 (`0..255`) | 服务端展示权重 (`1..256`) |
| --- | --- | --- | --- |
| `0` | 页面导航 (`document`)、`style`、`Priority: u=0` | `255` | **256** |
| `1` | Fetch / XHR (`empty`、`cors`/`same-origin`)、`script`、`font` | `219` | **220** |
| `2` | `image`、`manifest` | `182` | **183** |
| `3` | `audio`、`video`、`track`、`Priority: i`（缺省 `u`） | `146` | **147** |
| `4` | `worker` | `109` | **110** |
| `5` | `Priority: u=5` | `73` | **74** |
| `6` | `Priority: u=6` | `36` | **37** |
| `7` | `Priority: u=7` | `0` | **1** |

- **修改完成后达到的效果**：
  - 复用同一条 H2 连接连续发起导航、Fetch API、脚本、图片等请求时，**无需调用方每次手动构造优先级对象**，底层自动按请求已有的 `Priority` / `Sec-Fetch-*` 头发出与真实 Chrome 一致的流权重；
  - 不修改调用方传入的任何 Header 内容；
  - 若某请求显式设置了 `HeadersPriority`，仍以显式配置优先；
  - 非 Chrome 档案（如 OkHttp / Safari / Firefox）默认关闭，零副作用。

---

### 4. `http2=False` 同步切换 TLS ALPN 与 ALPS（`wreq-util`）

- **涉及文件**：
  - `wreq-util/src/emulate/profile.rs` / `wreq-util/src/emulate/profile/chrome.rs`（以及按需推广到其他浏览器档案）
- **为什么要改**：
  - 原版 `wreq-util` 中 `Emulation(..., http2=False)` **仅省略了 `http2_options`，并未同步调整 `TlsOptions`**（原版 docstring 也明确提示 `False does not disable HTTP/2`）；
  - 结果客户端发出的 TLS `ClientHello` 依然通告 `ALPN: ["h2", "http/1.1"]` 和 `ALPS: ["h2"]`——面对支持 H2 的服务端仍会协商为 `h2`，或产生“期望 HTTP/1.1 但握手中仍带 H2 专属 ALPS 扩展”的协议矛盾。
- **修改方案要点**：
  - 当 `emulation.http2 == false` 时：
    1. 将 `tls_options.alpn_protocols` 强制设为仅 `[AlpnProtocol::HTTP1]`；
    2. 将 `tls_options.alps_protocols` 置为 `None`（移除 `h2` 的 ALPS 扩展）；
    3. 连接池分组 `Group` 显式区分 `h2=true` / `h2=false`（避免同一 `Client` 在 H1/H2 间切换时错误复用连接或 TLS 恢复票据）。
- **修改完成后达到的效果**：
  - 设置 `http2=False` 后，TLS `ClientHello` 仅通告 `ALPN: ["http/1.1"]` 且不携带 `ALPS`，与 HTTP/1.1 传输层完全自洽；
  - 同一个 `Client` 逐请求切换 `http2=True` 与 `http2=False` 时，连接池与 TLS Session Ticket 严格隔离，互不污染。

---

## 三、建议回归验收项

实现上述 4 项改动后，建议通过本机环回 HTTPS/H2 服务端逐项验证：

1. **HPACK 编码单测**：验证 `?0`、`?1`、`1`、`*/*`、`""`、`~`、`PATCH` 输出 `H=0` 原文，长域名输出 `H=1` Huffman，并在长值（>127 字节）下编码长度前缀正确。
2. **Cookie 作用域单测**：验证 host-only 与通配子域隔离、路径前缀隔离、`http://` 过滤 `Secure`、`Max-Age=0` 排除、保留 `http_only` 属性供调用方筛选。
3. **H2 环回流权重测试**：同一条复用的 H2 连接连续发送 `document` / `empty` / `image` / `style` / `script` / `Priority: u=7, i` / `Priority: u=0, i` / `Priority: i` / 无头请求，断言服务端实际收到的流权重序列为 `[256, 220, 183, 256, 220, 1, 256, 147, 256]`，且非 Chrome 档案保持连接默认值。
4. **H1/H2 环回握手隔离测试**：验证 `http2=False` 时抓包 `ClientHello` 的 ALPN 仅为 `["http/1.1"]` 且无 ALPS 扩展；同 `Client` 交替发送 `http2=True` 与 `http2=False` 时建立 2 条独立连接且各自正确复用。
