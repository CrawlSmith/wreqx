"""
WREQX 4 项底层协议一致性与易用性增强的端到端验收测试。

覆盖范围：
1. Cookie `Jar.matches(url)` 的 RFC 6265 作用域匹配（host-only、通配子域、路径边界、Secure、过期与 HttpOnly）。
2. HTTP/2 同连接自动请求级流权重映射（Chrome 档案按 `Priority` / `Sec-Fetch-*` 映射，非 Chrome 档案不受影响）。
3. HPACK 短头值明文回退（捕获真实环回 H2 `HEADERS` 帧原始 HPACK 载荷，验证短值 `H=0` 与长值 `H=1`）。
4. `Emulation(..., http2=False)` 同步切换 TLS ALPN 为 `["http/1.1"]`、移除 ALPS 扩展，并与 `http2=True` 严格隔离连接池。
"""

from __future__ import annotations

import asyncio
import ssl
import struct
import threading
from dataclasses import dataclass, field
from pathlib import Path

import h2.config
import h2.connection
import h2.events
import pytest
import trustme

import wreqx
from wreqx import Version
from wreqx.cookie import Jar
from wreqx.emulation import Emulation, Profile
from wreqx.http2 import Http2Options


@dataclass
class ClientHelloInfo:
    """
    从原始 TLS ClientHello 记录中解析出的关键协商信息。
    """

    alpn_protocols: list[str] = field(default_factory=list)
    extension_types: list[int] = field(default_factory=list)


@dataclass
class CapturedH2HeadersFrame:
    """
    原始 HTTP/2 HEADERS 帧的线序抓包记录（在 HPACK 解码之前提取）。
    """

    stream_id: int
    exclusive: bool | None
    dependency: int | None
    weight: int | None
    raw_header_block: bytes
    decoded_headers: dict[str, str]


@dataclass
class ConnectionRecord:
    """
    记录单条入站 TLS 连接的握手信息、协商协议及该连接上处理的请求计数。
    """

    conn_id: int
    client_hello: ClientHelloInfo
    selected_alpn: str | None
    request_count: int = 0
    h2_frames: list[CapturedH2HeadersFrame] = field(default_factory=list)


def parse_tls_client_hello(record: bytes) -> ClientHelloInfo:
    """
    解析单条 TLS ClientHello 明文记录，提取扩展 ID 列表与 ALPN 协议列表。
    """
    if len(record) < 9 or record[0] != 0x16:
        raise ValueError("数据不是有效的 TLS Handshake 记录")

    # 跳过 5 字节 TLS Record Header，读取 Handshake 消息体
    hs = record[5:]
    if hs[0] != 0x01:
        raise ValueError(f"期望 ClientHello (0x01)，实际收到 0x{hs[0]:02x}")
    hs_len = int.from_bytes(hs[1:4], "big")
    body = hs[4 : 4 + hs_len]

    pos = 0
    # client_version (2) + random (32)
    pos += 2 + 32
    # session_id
    sid_len = body[pos]
    pos += 1 + sid_len
    # cipher_suites
    cs_len = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2 + cs_len
    # compression_methods
    cm_len = body[pos]
    pos += 1 + cm_len

    info = ClientHelloInfo()
    if pos + 2 > len(body):
        return info

    ext_total = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    ext_end = pos + ext_total
    while pos + 4 <= ext_end:
        ext_type = int.from_bytes(body[pos : pos + 2], "big")
        ext_len = int.from_bytes(body[pos + 2 : pos + 4], "big")
        ext_data = body[pos + 4 : pos + 4 + ext_len]
        pos += 4 + ext_len
        info.extension_types.append(ext_type)

        # ALPN 扩展 ID 为 0x0010 (16)
        if ext_type == 0x0010 and len(ext_data) >= 2:
            list_len = int.from_bytes(ext_data[:2], "big")
            p = 2
            while p < 2 + list_len and p < len(ext_data):
                plen = ext_data[p]
                p += 1
                info.alpn_protocols.append(ext_data[p : p + plen].decode("ascii", errors="replace"))
                p += plen

    return info


def extract_h2_headers_frames(
    raw_chunk: bytes,
    pending_buf: bytearray,
    preface_seen: list[bool],
) -> list[tuple[int, bool | None, int | None, int | None, bytes]]:
    """
    从解密后的 HTTP/2 客户端字节流中增量切片解析原始 HEADERS 帧的优先级与 HPACK 载荷。
    """
    h2_preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    pending_buf.extend(raw_chunk)
    results: list[tuple[int, bool | None, int | None, int | None, bytes]] = []

    if not preface_seen[0]:
        if len(pending_buf) < len(h2_preface):
            return results
        if bytes(pending_buf[: len(h2_preface)]) == h2_preface:
            del pending_buf[: len(h2_preface)]
        preface_seen[0] = True

    while len(pending_buf) >= 9:
        length = int.from_bytes(pending_buf[0:3], "big")
        frame_type = pending_buf[3]
        flags = pending_buf[4]
        stream_id = int.from_bytes(pending_buf[5:9], "big") & 0x7FFF_FFFF
        if len(pending_buf) < 9 + length:
            break

        payload = bytes(pending_buf[9 : 9 + length])
        del pending_buf[: 9 + length]

        # 0x01 == HEADERS 帧
        if frame_type != 0x01:
            continue

        offset = 0
        pad_len = 0
        if flags & 0x08:  # PADDED
            pad_len = payload[offset]
            offset += 1

        exclusive: bool | None = None
        dep: int | None = None
        weight: int | None = None
        if flags & 0x20:  # PRIORITY
            dep_raw = struct.unpack("!I", payload[offset : offset + 4])[0]
            exclusive = bool(dep_raw & 0x8000_0000)
            dep = dep_raw & 0x7FFF_FFFF
            # RFC 7540 规定线值 weight 范围 0..255，服务端展示权重为 weight + 1 (1..256)
            weight = payload[offset + 4] + 1
            offset += 5

        end = len(payload) - pad_len if pad_len else len(payload)
        header_block = payload[offset:end]
        results.append((stream_id, exclusive, dep, weight, header_block))

    return results


def parse_hpack_literal_values(block: bytes) -> list[tuple[bool, bytes]]:
    """
    顺序扫描单帧 HPACK 载荷，返回所有字面量字符串的 `(is_huffman, raw_encoded_bytes)` 列表。

    用于直接从真实线序字节验证短头值是否回退为 `H=0` 明文、长头值是否保留 `H=1` Huffman。
    """
    pos = 0
    n = len(block)
    strings: list[tuple[bool, bytes]] = []

    def read_int(prefix_bits: int) -> int:
        nonlocal pos
        mask = (1 << prefix_bits) - 1
        val = block[pos] & mask
        pos += 1
        if val == mask:
            shift = 0
            while pos < n:
                b = block[pos]
                pos += 1
                val += (b & 0x7F) << shift
                if (b & 0x80) == 0:
                    break
                shift += 7
        return val

    def read_str() -> tuple[bool, bytes]:
        nonlocal pos
        is_huff = bool(block[pos] & 0x80)
        length = read_int(7)
        raw = block[pos : pos + length]
        pos += length
        return is_huff, raw

    while pos < n:
        b = block[pos]
        if b & 0x80:
            # Indexed Header Field
            read_int(7)
        elif b & 0x40:
            # Literal Header Field with Incremental Indexing
            name_idx = read_int(6)
            if name_idx == 0:
                strings.append(read_str())
            strings.append(read_str())
        elif b & 0x20:
            # Dynamic Table Size Update
            read_int(5)
        else:
            # Literal Header Field without Indexing / Never Indexed
            name_idx = read_int(4)
            if name_idx == 0:
                strings.append(read_str())
            strings.append(read_str())

    return strings


class LoopbackTlsCaptureServer:
    """
    基于 `ssl.MemoryBIO` 的本机环回 TLS / HTTP2 / HTTP1.1 抓包服务端。

    能够在完成真实 TLS 握手的同时，无损捕获客户端原始 `ClientHello` 字节、
    HTTP/2 原始 `HEADERS` 帧（含流权重与未解码 HPACK 载荷）以及底层连接复用次数。
    """

    def __init__(self, tmp_path: Path) -> None:
        """
        初始化临时自签名证书与服务端 TLS 上下文（同时通告 `h2` 与 `http/1.1`）。
        """
        ca = trustme.CA()
        server_cert = ca.issue_cert("127.0.0.1", "localhost")
        cert_file = tmp_path / "server.pem"
        key_file = tmp_path / "server.key"
        server_cert.cert_chain_pems[0].write_to_path(cert_file)
        server_cert.private_key_pem.write_to_path(key_file)

        self._ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ssl_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        self._ssl_ctx.set_alpn_protocols(["h2", "http/1.1"])

        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self.connections: list[ConnectionRecord] = []
        self._writers: set[asyncio.StreamWriter] = set()
        self._next_conn_id = 0

    async def start(self) -> None:
        """
        在随机本机环回端口启动服务端监听。
        """
        self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        self.port = sock.getsockname()[1]

    async def close(self) -> None:
        """
        关闭服务端监听套接字及所有仍在保持连接的客户端流（兼容 Python 3.12 wait_closed 语义）。
        """
        for writer in list(self._writers):
            writer.close()
        if self._server is not None:
            self._server.close()
            if hasattr(self._server, "abort_clients"):
                self._server.abort_clients()
            await self._server.wait_closed()

    @property
    def base_url(self) -> str:
        """
        返回环回测试基础 HTTPS URL。
        """
        return f"https://127.0.0.1:{self.port}"

    async def _tls_handshake(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> tuple[ssl.SSLObject, ssl.MemoryBIO, ssl.MemoryBIO, ClientHelloInfo]:
        """
        使用 MemoryBIO 执行真实 TLS 握手，并在首包落地时解析原始 ClientHello。
        """
        in_bio = ssl.MemoryBIO()
        out_bio = ssl.MemoryBIO()
        ssl_obj = self._ssl_ctx.wrap_bio(in_bio, out_bio, server_side=True)

        # 读取完整的首条 TLS Record（ClientHello）
        record_hdr = await reader.readexactly(5)
        rec_len = int.from_bytes(record_hdr[3:5], "big")
        record_body = await reader.readexactly(rec_len)
        first_record = record_hdr + record_body
        hello_info = parse_tls_client_hello(first_record)
        in_bio.write(first_record)

        while True:
            try:
                ssl_obj.do_handshake()
                break
            except ssl.SSLWantReadError:
                out_data = out_bio.read()
                if out_data:
                    writer.write(out_data)
                    await writer.drain()
                chunk = await reader.read(65536)
                if not chunk:
                    raise EOFError("TLS 握手阶段对端提前断开")
                in_bio.write(chunk)
            except ssl.SSLWantWriteError:
                out_data = out_bio.read()
                if out_data:
                    writer.write(out_data)
                    await writer.drain()

        out_data = out_bio.read()
        if out_data:
            writer.write(out_data)
            await writer.drain()

        return ssl_obj, in_bio, out_bio, hello_info

    async def _tls_read(
        self,
        ssl_obj: ssl.SSLObject,
        in_bio: ssl.MemoryBIO,
        out_bio: ssl.MemoryBIO,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> bytes:
        """
        从 MemoryBIO 解密读取应用层明文数据，同时冲刷 TLS 会话票据等握手后控制记录。
        """
        while True:
            try:
                data = ssl_obj.read(65536)
                out_data = out_bio.read()
                if out_data:
                    writer.write(out_data)
                    await writer.drain()
                return data
            except ssl.SSLWantReadError:
                out_data = out_bio.read()
                if out_data:
                    writer.write(out_data)
                    await writer.drain()
                chunk = await reader.read(65536)
                if not chunk:
                    return b""
                in_bio.write(chunk)
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return b""

    async def _tls_write(
        self,
        ssl_obj: ssl.SSLObject,
        out_bio: ssl.MemoryBIO,
        writer: asyncio.StreamWriter,
        plaintext: bytes,
    ) -> None:
        """
        将应用层明文写入 TLS 流并刷盘到 TCP 套接字。
        """
        if not plaintext:
            return
        ssl_obj.write(plaintext)
        out_data = out_bio.read()
        if out_data:
            writer.write(out_data)
            await writer.drain()

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """
        处理单条入站 TLS 连接，按 ALPN 分派到 HTTP/2 或 HTTP/1.1 处理器。
        """
        self._writers.add(writer)
        try:
            ssl_obj, in_bio, out_bio, hello_info = await self._tls_handshake(reader, writer)
            self._next_conn_id += 1
            alpn = ssl_obj.selected_alpn_protocol()
            record = ConnectionRecord(
                conn_id=self._next_conn_id,
                client_hello=hello_info,
                selected_alpn=alpn,
            )
            self.connections.append(record)

            if alpn == "h2":
                await self._serve_h2(ssl_obj, in_bio, out_bio, reader, writer, record)
            else:
                await self._serve_h1(ssl_obj, in_bio, out_bio, reader, writer, record)
        except Exception:
            pass
        finally:
            self._writers.discard(writer)
            writer.close()

    async def _serve_h2(
        self,
        ssl_obj: ssl.SSLObject,
        in_bio: ssl.MemoryBIO,
        out_bio: ssl.MemoryBIO,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        record: ConnectionRecord,
    ) -> None:
        """
        在单条 TLS 连接上处理 HTTP/2 帧，并记录每条流的原始 HEADERS 优先级与 HPACK 字节。
        """
        h2_conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
        h2_conn.initiate_connection()
        await self._tls_write(ssl_obj, out_bio, writer, h2_conn.data_to_send())

        raw_buf = bytearray()
        preface_seen = [False]
        raw_by_stream: dict[int, tuple[bool | None, int | None, int | None, bytes]] = {}

        while True:
            data = await self._tls_read(ssl_obj, in_bio, out_bio, reader, writer)
            if not data:
                break

            for sid, excl, dep, weight, hpack_block in extract_h2_headers_frames(
                data, raw_buf, preface_seen
            ):
                raw_by_stream[sid] = (excl, dep, weight, hpack_block)

            events = h2_conn.receive_data(data)
            for event in events:
                if isinstance(event, h2.events.RequestReceived):
                    record.request_count += 1
                    decoded = {
                        (k.decode() if isinstance(k, bytes) else k): (
                            v.decode() if isinstance(v, bytes) else v
                        )
                        for k, v in event.headers
                    }
                    excl, dep, weight, hpack_block = raw_by_stream.pop(
                        event.stream_id, (None, None, None, b"")
                    )
                    record.h2_frames.append(
                        CapturedH2HeadersFrame(
                            stream_id=event.stream_id,
                            exclusive=excl,
                            dependency=dep,
                            weight=weight,
                            raw_header_block=hpack_block,
                            decoded_headers=decoded,
                        )
                    )
                    body = f"conn={record.conn_id};proto=h2;stream={event.stream_id}".encode()
                    h2_conn.send_headers(
                        event.stream_id,
                        [
                            (":status", "200"),
                            ("content-type", "text/plain"),
                            ("content-length", str(len(body))),
                        ],
                    )
                    h2_conn.send_data(event.stream_id, body, end_stream=True)

            out = h2_conn.data_to_send()
            if out:
                await self._tls_write(ssl_obj, out_bio, writer, out)

    async def _serve_h1(
        self,
        ssl_obj: ssl.SSLObject,
        in_bio: ssl.MemoryBIO,
        out_bio: ssl.MemoryBIO,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        record: ConnectionRecord,
    ) -> None:
        """
        在单条 TLS 连接上处理支持 Keep-Alive 的 HTTP/1.1 请求。
        """
        buf = bytearray()
        while True:
            while b"\r\n\r\n" not in buf:
                chunk = await self._tls_read(ssl_obj, in_bio, out_bio, reader, writer)
                if not chunk:
                    return
                buf.extend(chunk)

            header_end = buf.index(b"\r\n\r\n") + 4
            del buf[:header_end]
            record.request_count += 1

            body = f"conn={record.conn_id};proto=h1;req={record.request_count}".encode()
            response = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\n".encode()
                + b"Connection: keep-alive\r\n\r\n"
                + body
            )
            await self._tls_write(ssl_obj, out_bio, writer, response)


def test_jar_matches_rfc6265_scope() -> None:
    """
    验证 `Jar.matches(url)` 在域名/host-only、路径边界、Secure、过期与 HttpOnly 上严格符合 RFC 6265。
    """
    jar = Jar()
    jar.add("host_only=1; Path=/", "https://example.com/")
    jar.add("wild=2; Domain=example.com; Path=/", "https://example.com/")
    jar.add("app_path=3; Domain=example.com; Path=/app", "https://example.com/app")
    jar.add("sec=4; Domain=example.com; Path=/; Secure", "https://example.com/")
    jar.add("sid=hidden; Domain=example.com; Path=/; HttpOnly", "https://example.com/")
    jar.add("gone=old; Domain=example.com; Path=/", "https://example.com/")
    jar.add("gone=del; Domain=example.com; Path=/; Max-Age=0", "https://example.com/")
    jar.add("other=9; Domain=other.org; Path=/", "https://other.org/")

    # 1. 主域 + /app/v1 + HTTPS：命中 host_only、wild、app_path、sec、sid，排除 gone 与 other
    matched_app = jar.matches("https://example.com/app/v1")
    names_app = [c.name for c in matched_app]
    assert set(names_app) == {"host_only", "wild", "app_path", "sec", "sid"}
    assert "gone" not in names_app
    assert "other" not in names_app

    # 2. HttpOnly 完整保留，调用方可一行还原浏览器 document.cookie
    doc_cookie_names = [c.name for c in matched_app if not c.http_only]
    assert "sid" not in doc_cookie_names
    assert set(doc_cookie_names) == {"host_only", "wild", "app_path", "sec"}

    # 3. 路径边界校验：/app 不得匹配 /apple
    names_apple = {c.name for c in jar.matches("https://example.com/apple")}
    assert "app_path" not in names_apple
    assert {"host_only", "wild", "sec", "sid"} == names_apple

    # 4. 子域校验：通配 Domain=example.com 生效，host-only 不泄露到子域
    names_sub = {c.name for c in jar.matches("https://sub.example.com/app/x")}
    assert "host_only" not in names_sub
    assert names_sub == {"wild", "app_path", "sec", "sid"}

    # 5. 非 HTTPS 校验：http:// 自动排除 Secure Cookie
    names_http = {c.name for c in jar.matches("http://example.com/app/v1")}
    assert "sec" not in names_http
    assert names_http == {"host_only", "wild", "app_path", "sid"}

    # 6. 无关域后缀伪装校验：evil-example.com 不得匹配 example.com
    assert list(jar.matches("https://evil-example.com/")) == []


@pytest.mark.asyncio
async def test_h2_chromium_request_priority_and_hpack_plaintext_fallback(tmp_path: Path) -> None:
    """
    通过真实环回 HTTP/2 抓包同时验证：
    1. Chrome 档案在同一条复用 H2 连接上按请求头自动发出真实 Chrome 对应流权重；
    2. 非 Chrome 档案（OkHttp5）默认关闭自动映射；
    3. 原始 HPACK 字节流中短头值回退明文（H=0）、长头值保持 Huffman（H=1）。
    """
    server = LoopbackTlsCaptureServer(tmp_path)
    await server.start()
    try:
        chrome_client = wreqx.Client(
            emulation=Emulation(profile=Profile.Chrome157, http2=True, headers=False),
            tls_verify=False,
        )

        # 同一连接连续发送 10 类请求，覆盖全部关键映射与回退规则
        requests_spec: list[tuple[str, dict[str, str], int]] = [
            (
                "/nav",
                {
                    "sec-fetch-dest": "document",
                    "sec-ch-ua-mobile": "?0",
                    "upgrade-insecure-requests": "1",
                    "accept": "*/*",
                    "x-tilde": "~",
                    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/157.0.0.0",
                },
                256,
            ),
            ("/fetch", {"sec-fetch-dest": "empty"}, 220),
            ("/img", {"sec-fetch-dest": "image"}, 183),
            ("/css", {"sec-fetch-dest": "style"}, 256),
            ("/js", {"sec-fetch-dest": "script"}, 220),
            ("/prio-u7", {"sec-fetch-dest": "document", "priority": "u=7, i"}, 1),
            ("/prio-u0", {"sec-fetch-dest": "image", "priority": "u=0, i"}, 256),
            ("/prio-i", {"sec-fetch-dest": "document", "priority": "i"}, 147),
            ("/worker", {"sec-fetch-dest": "worker"}, 110),
            ("/default", {}, 256),
        ]

        for path, hdrs, _ in requests_spec:
            resp = await chrome_client.get(f"{server.base_url}{path}", headers=hdrs)
            assert resp.status == 200
            assert resp.version == Version.HTTP_2
            body = await resp.text()
            assert "proto=h2" in body

        # 1. 验证全部 10 次请求复用了同一条 H2 连接，且流权重序列严格一致
        assert len(server.connections) == 1
        chrome_conn = server.connections[0]
        assert chrome_conn.selected_alpn == "h2"
        assert len(chrome_conn.h2_frames) == len(requests_spec)

        actual_weights = [frame.weight for frame in chrome_conn.h2_frames]
        expected_weights = [expected for _, _, expected in requests_spec]
        assert actual_weights == expected_weights
        assert all(frame.exclusive is True and frame.dependency == 0 for frame in chrome_conn.h2_frames)

        # 验证不篡改调用方原始请求头
        first_frame = chrome_conn.h2_frames[0]
        assert first_frame.decoded_headers["sec-ch-ua-mobile"] == "?0"
        assert first_frame.decoded_headers["upgrade-insecure-requests"] == "1"
        assert first_frame.decoded_headers["accept"] == "*/*"
        assert first_frame.decoded_headers["x-tilde"] == "~"

        # 2. 验证第 1 帧原始 HPACK 字节流：短值 (?0, 1, */*, ~) 为明文 H=0，长 UA 为 Huffman H=1
        literals = parse_hpack_literal_values(first_frame.raw_header_block)
        plaintext_set = {raw for is_huff, raw in literals if not is_huff}
        huffman_values = [raw for is_huff, raw in literals if is_huff]
        for short_val in (b"?0", b"1", b"*/*", b"~"):
            assert short_val in plaintext_set, f"短头值 {short_val!r} 必须以 H=0 明文编码"
        assert any(len(v) > 20 for v in huffman_values), "长头值（如 User-Agent）应保留 H=1 Huffman 压缩"

        # 3. 验证非 Chrome 档案（OkHttp5）默认不开启 chromium_request_priority
        okhttp_client = wreqx.Client(
            emulation=Emulation(profile=Profile.OkHttp5, http2=True, headers=False),
            tls_verify=False,
        )
        r1 = await okhttp_client.get(f"{server.base_url}/ok-img", headers={"sec-fetch-dest": "image"})
        assert r1.status == 200
        await r1.text()
        r2 = await okhttp_client.get(f"{server.base_url}/ok-u7", headers={"priority": "u=7, i"})
        assert r2.status == 200
        await r2.text()
        assert len(server.connections) == 2
        okhttp_weights = [f.weight for f in server.connections[1].h2_frames]
        assert 183 not in okhttp_weights and 1 not in okhttp_weights
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_http2_false_syncs_alpn_alps_and_isolates_pool(tmp_path: Path) -> None:
    """
    通过真实环回 TLS ClientHello 抓包验证：
    1. `Emulation(Profile.Chrome157, http2=False)` 的 ClientHello 仅通告 `ALPN=["http/1.1"]` 且移除 ALPS 扩展；
    2. `Emulation(Profile.Chrome157, http2=True)` 的 ClientHello 通告 `ALPN=["h2", "http/1.1"]` 并保留 ALPS；
    3. 同一个 Client 在 `http2=True` 与 `http2=False` 之间交替请求时，建立 2 条独立连接且各自正确复用。
    """
    server = LoopbackTlsCaptureServer(tmp_path)
    await server.start()
    try:
        client = wreqx.Client(tls_verify=False)
        emu_h2 = Emulation(profile=Profile.Chrome157, http2=True)
        emu_h1 = Emulation(profile=Profile.Chrome157, http2=False)

        # 交替发送：H2 -> H1 -> H2 -> H1（每次读完 body 以确保 H1 Keep-Alive 连接归还连接池）
        r1 = await client.get(f"{server.base_url}/1", emulation=emu_h2)
        b1 = await r1.text()
        r2 = await client.get(f"{server.base_url}/2", emulation=emu_h1)
        b2 = await r2.text()
        r3 = await client.get(f"{server.base_url}/3", emulation=emu_h2)
        b3 = await r3.text()
        r4 = await client.get(f"{server.base_url}/4", emulation=emu_h1)
        b4 = await r4.text()

        assert (r1.status, r1.version) == (200, Version.HTTP_2) and "proto=h2" in b1
        assert (r2.status, r2.version) == (200, Version.HTTP_11) and "proto=h1" in b2
        assert (r3.status, r3.version) == (200, Version.HTTP_2) and "proto=h2" in b3
        assert (r4.status, r4.version) == (200, Version.HTTP_11) and "proto=h1" in b4

        # 必须恰好建立 2 条隔离连接，且每条连接各自复用 2 次请求
        assert len(server.connections) == 2
        h2_conn, h1_conn = server.connections[0], server.connections[1]

        assert h2_conn.selected_alpn == "h2"
        assert h2_conn.client_hello.alpn_protocols == ["h2", "http/1.1"]
        # Chrome 157 使用新版 ALPS 扩展码点 17613 (0x44cd)
        assert 17613 in h2_conn.client_hello.extension_types
        assert h2_conn.request_count == 2

        assert h1_conn.selected_alpn == "http/1.1"
        assert h1_conn.client_hello.alpn_protocols == ["http/1.1"]
        # http2=False 时不得携带任何 ALPS 扩展（旧码点 17513 与新码点 17613 均必须消失）
        assert 17513 not in h1_conn.client_hello.extension_types
        assert 17613 not in h1_conn.client_hello.extension_types
        assert h1_conn.request_count == 2
    finally:
        await server.close()


def test_http2_options_exposes_chromium_request_priority() -> None:
    """
    验证 Python 层 `Http2Options` 构造器支持显式开关 `chromium_request_priority`。
    """
    opts_on = Http2Options(chromium_request_priority=True)
    opts_off = Http2Options(chromium_request_priority=False)
    assert "chromium_request_priority: true" in str(opts_on)
    assert "chromium_request_priority: false" in str(opts_off)


def test_blocking_client_sync_roundtrip_h2_and_h1(tmp_path: Path) -> None:
    """
    验证同步客户端 `wreqx.blocking.Client` 在真环回 HTTPS 上同时正常完成 H2 与 `http2=False` H1 握手。
    """
    ready = threading.Event()
    stop_holder: dict[str, object] = {}

    async def run_server() -> None:
        server = LoopbackTlsCaptureServer(tmp_path)
        await server.start()
        stop_ev = asyncio.Event()
        stop_holder["server"] = server
        stop_holder["loop"] = asyncio.get_running_loop()
        stop_holder["stop_ev"] = stop_ev
        ready.set()
        await stop_ev.wait()
        await server.close()

    thread = threading.Thread(target=lambda: asyncio.run(run_server()), daemon=True)
    thread.start()
    assert ready.wait(timeout=5.0)
    server = stop_holder["server"]
    assert isinstance(server, LoopbackTlsCaptureServer)

    try:
        client = wreqx.blocking.Client(tls_verify=False)
        r_h2 = client.get(
            f"{server.base_url}/sync-h2",
            emulation=Emulation(profile=Profile.Chrome157, http2=True),
        )
        assert r_h2.status == 200 and r_h2.version == Version.HTTP_2 and "proto=h2" in r_h2.text()

        r_h1 = client.get(
            f"{server.base_url}/sync-h1",
            emulation=Emulation(profile=Profile.Chrome157, http2=False),
        )
        assert r_h1.status == 200 and r_h1.version == Version.HTTP_11 and "proto=h1" in r_h1.text()
        assert len(server.connections) == 2
        assert server.connections[1].client_hello.alpn_protocols == ["http/1.1"]
        assert 17613 not in server.connections[1].client_hello.extension_types
    finally:
        loop = stop_holder["loop"]
        stop_ev = stop_holder["stop_ev"]
        assert isinstance(loop, asyncio.AbstractEventLoop)
        assert isinstance(stop_ev, asyncio.Event)
        loop.call_soon_threadsafe(stop_ev.set)
        thread.join(timeout=5.0)


@pytest.mark.asyncio
async def test_chrome_154_to_159_server_padding_and_session_isolation(tmp_path: Path) -> None:
    """
    验证 Chrome154 - Chrome159 全部档案均已补齐、默认携带扩展 4832 (server_padding)，
    并验证同一 session_id 复用连接且 TLS 队列不变、不同 session_id 连接池隔离且显式开关生效。
    """
    server = LoopbackTlsCaptureServer(tmp_path)
    await server.start()
    try:
        # 1. 逐一验证 Chrome154 - Chrome159 默认 ClientHello 均包含扩展 4832 (0x12e0) 与 51764 (0xca34)
        for profile in (
            Profile.Chrome154,
            Profile.Chrome155,
            Profile.Chrome156,
            Profile.Chrome157,
            Profile.Chrome158,
            Profile.Chrome159,
        ):
            client = wreqx.Client(
                emulation=Emulation(profile=profile, platform=wreqx.emulation.Platform.Windows),
                tls_verify=False,
            )
            resp = await client.get(f"{server.base_url}/{str(profile).split('.')[-1]}")
            assert resp.status == 200 and resp.version == Version.HTTP_2
            await resp.text()
            exts = server.connections[-1].client_hello.extension_types
            assert 4832 in exts, f"{profile} 默认必须包含 server_padding 扩展 4832"
            assert 51764 in exts, f"{profile} 必须包含 trust_anchors 扩展 51764"

        # 2. 验证同一 Client 下不同 session_id 隔离连接池，且 server_padding 显式 True/False 生效
        shared = wreqx.Client(tls_verify=False)
        before_conns = len(server.connections)
        emu_a = Emulation(profile=Profile.Chrome159, session_id="sess-A", server_padding=True)
        emu_b = Emulation(profile=Profile.Chrome159, session_id="sess-B", server_padding=False)

        r1 = await shared.get(f"{server.base_url}/a1", emulation=emu_a)
        await r1.text()
        r2 = await shared.get(f"{server.base_url}/b1", emulation=emu_b)
        await r2.text()
        r3 = await shared.get(f"{server.base_url}/a2", emulation=emu_a)
        await r3.text()

        new_conns = server.connections[before_conns:]
        assert len(new_conns) == 2, "不同 session_id 必须建立隔离连接，同 session_id 复用连接"
        assert new_conns[0].request_count == 2
        assert new_conns[1].request_count == 1
        assert 4832 in new_conns[0].client_hello.extension_types
        assert 4832 not in new_conns[1].client_hello.extension_types
    finally:
        await server.close()


@pytest.mark.asyncio
async def test_standard_accept_encoding_and_header_order_only(tmp_path: Path) -> None:
    """
    验证 `Accept-Encoding` 浏览器标准格式（`gzip, deflate, br, zstd`）以及
    `Emulation(..., headers=False, header_order=True)` 仅排头序、不篡改/不注入头值的真实 H2 线序行为。
    """
    server = LoopbackTlsCaptureServer(tmp_path)
    await server.start()
    try:
        # 1. Chrome157 + headers=False + header_order=True：故意打乱入参顺序，验证线序按 Chrome157 重排且不注入额外头
        client157 = wreqx.Client(
            emulation=Emulation(
                profile=Profile.Chrome157,
                platform=wreqx.emulation.Platform.Windows,
                http2=True,
                headers=False,
                header_order=True,
            ),
            gzip=True,
            brotli=True,
            deflate=True,
            zstd=True,
            tls_verify=False,
        )
        scrambled_headers = {
            "priority": "u=1, i",
            "x-custom": "keep-value",
            "accept-language": "en-US,en;q=0.9",
            "referer": "https://www.example.com/",
            "user-agent": "Custom-UA/157",
            "sec-fetch-site": "same-origin",
            "accept": "*/*",
            "sec-ch-ua-platform": '"Windows"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua": '"Google Chrome";v="157"',
        }
        # 连续发两次请求，验证 orig_headers 模板在多请求复用时均生效
        for path in ("/order-1", "/order-2"):
            resp = await client157.get(f"{server.base_url}{path}", headers=scrambled_headers)
            assert resp.status == 200 and resp.version == Version.HTTP_2
            await resp.text()

        conn157 = server.connections[-1]
        assert len(conn157.h2_frames) == 2
        for frame in conn157.h2_frames:
            regular_items = [
                (k, v) for k, v in frame.decoded_headers.items() if not k.startswith(":")
            ]
            regular_names = [k for k, _ in regular_items]
            regular_map = dict(regular_items)
            assert regular_map["accept-encoding"] == "gzip, deflate, br, zstd"
            assert regular_map["user-agent"] == "Custom-UA/157"
            assert regular_map["x-custom"] == "keep-value"
            assert "upgrade-insecure-requests" not in regular_map, "headers=False 时不得注入默认导航头"
            assert regular_names == [
                "sec-ch-ua",
                "sec-ch-ua-mobile",
                "sec-ch-ua-platform",
                "user-agent",
                "accept",
                "sec-fetch-site",
                "referer",
                "accept-encoding",
                "accept-language",
                "priority",
                "x-custom",
            ]

        # 2. Chrome156：accept-language 位于 sec-ch-ua-platform 之后、user-agent 之前，且显式 accept-encoding 不被覆盖
        client156 = wreqx.Client(
            emulation=Emulation(
                profile=Profile.Chrome156,
                platform=wreqx.emulation.Platform.Windows,
                http2=True,
                headers=False,
                header_order=True,
            ),
            gzip=True,
            brotli=True,
            deflate=True,
            zstd=True,
            tls_verify=False,
        )
        headers156 = dict(scrambled_headers)
        headers156["accept-encoding"] = "gzip, br"
        resp156 = await client156.get(f"{server.base_url}/order-156", headers=headers156)
        assert resp156.status == 200
        await resp156.text()

        frame156 = server.connections[-1].h2_frames[-1]
        names156 = [k for k in frame156.decoded_headers if not k.startswith(":")]
        assert frame156.decoded_headers["accept-encoding"] == "gzip, br"
        assert names156.index("sec-ch-ua-platform") < names156.index("accept-language")
        assert names156.index("accept-language") < names156.index("user-agent")
    finally:
        await server.close()



