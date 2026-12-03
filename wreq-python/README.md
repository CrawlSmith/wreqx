# wreqx

An ergonomic, high-fidelity Python HTTP/TLS client with full-stack BoringSSL, HTTP/1.1, and HTTP/2 protocol customization, built on top of the open-source [wreq](https://github.com/0x676e67/wreq) stack.

## Key Enhancements in `wreqx`

- **Complete Chrome 154 – 159 Profiles**: Built-in `Profile.Chrome154`, `Chrome155`, `Chrome156`, `Chrome157`, `Chrome158`, and `Chrome159` aligned with real Chromium TLS (`server_padding` extension `4832`, sorted Trust Anchor IDs `51764`, `X25519MLKEM768`, `mldsa44/65/87`, ALPS `17613`), HTTP/2, and per-version headers (`image/jxl`, `Accept-Language` order, `Sec-CH-UA`).
- **Session-Scoped TLS Consistency**: `Emulation(..., session_id="...", server_padding=...)` locks connection pool, TLS session cache, and real Chrome Finch `server_padding` cohort per session while isolating different sessions.
- **Chromium-Aligned HPACK Literal Policy**: Falls back to 7-bit plaintext (`H=0`) when Huffman encoding does not strictly shorten short header values (`?0`, `?1`, `1`, `*/*`, etc.).
- **Automatic Per-Request HTTP/2 Stream Priority**: Dynamically maps `Priority` / `Sec-Fetch-Dest` / `Sec-Fetch-Mode` headers to Chromium stream weights (`256 / 220 / 183 / 147 / 110 / 74 / 37 / 1`) on reused HTTP/2 connections.
- **Consistent `http2=False` Handshake Downgrade**: Narrowing ALPN to `["http/1.1"]`, stripping ALPS extensions, and isolating H1/H2 connection pools & TLS session tickets.
- **RFC 6265 `Jar.matches(url)`**: Query all effective cookies scoped to a target URL (domain/host-only, path prefix boundary, `Secure`, expiration, preserving `http_only`).

## Installation

```bash
pip install wreqx
```

## Quick Start

```python
import asyncio
import wreqx
from wreqx.cookie import Jar
from wreqx.emulation import Emulation, Platform, Profile


async def main() -> None:
    emulation = Emulation(
        profile=Profile.Chrome159,
        platform=Platform.Windows,
        session_id="session-001",
    )
    jar = Jar()
    client = wreqx.Client(emulation=emulation, cookie_provider=jar)
    resp = await client.get("https://tls.peet.ws/api/all")
    print(resp.status, resp.version)
    print(await resp.text())


if __name__ == "__main__":
    asyncio.run(main())
```

## License

Licensed under the Apache License, Version 2.0 ([LICENSE](./LICENSE)). Derived from [0x676e67/wreq-python](https://github.com/0x676e67/wreq-python).
