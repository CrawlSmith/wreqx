//! HPACK 字面量字符串编码策略：对齐真实 Chromium（quiche / nghttp2），
//! 仅在 Huffman 编码严格缩短长度时才使用 `H=1`，否则回退为 7-bit 明文（`H=0`）。

use bytes::{BufMut, BytesMut};

/// 当 Huffman 试编码结果未严格短于原始字节切片时，回滚缓冲区并改写为 7-bit 明文。
///
/// 返回 `true` 表示已完成明文回退编码，调用方可直接返回；
/// 返回 `false` 表示 Huffman 编码更短，交回调用方写入 `H=1` 长度前缀。
pub(super) fn fallback_plaintext_if_not_shorter(
    val: &[u8],
    idx: usize,
    huff_len: usize,
    dst: &mut BytesMut,
) -> bool {
    // 与 Chromium/nghttp2 一致：仅当 huff_len < val.len() 时保留 Huffman，等长或更长均回退明文
    if huff_len < val.len() {
        return false;
    }

    dst.truncate(idx);
    encode_plaintext_len(val.len(), dst);
    dst.put_slice(val);
    true
}

/// 按 RFC 7541 §5.1 / §5.2 写入 `H=0` 的 7-bit 前缀整数长度。
fn encode_plaintext_len(mut value: usize, dst: &mut BytesMut) {
    const PREFIX_MAX: usize = (1 << 7) - 1;
    if value < PREFIX_MAX {
        dst.put_u8(value as u8);
        return;
    }

    value -= PREFIX_MAX;
    dst.put_u8(PREFIX_MAX as u8);
    while value >= 128 {
        dst.put_u8(0b1000_0000 | (value as u8));
        value >>= 7;
    }
    dst.put_u8(value as u8);
}

#[cfg(test)]
mod tests {
    use std::{io::Cursor, ops::ControlFlow};

    use bytes::BytesMut;
    use http::{HeaderName, HeaderValue, Method};

    use crate::hpack::{Decoder, Encoder, Header};

    fn encode_single_field(name: &str, value: &str) -> BytesMut {
        let mut encoder = Encoder::new(0, 0);
        let mut dst = BytesMut::with_capacity(256);
        encoder.encode(
            vec![Header::Field {
                name: Some(HeaderName::from_bytes(name.as_bytes()).unwrap()),
                value: HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            }],
            &mut dst,
        );
        dst
    }

    /// 解析单条“不索引且使用字面量名称或静态表名称”字段的值起始偏移，返回 `(value_head_byte, raw_slice)`。
    fn inspect_field_value_encoding(name: &str, value: &str) -> (u8, BytesMut) {
        let encoded = encode_single_field(name, value);
        // 解码校验：克隆副本供 Decoder 消费，确保原 encoded 缓冲区保持完整用于检查线序字节
        let mut decode_buf = encoded.clone();
        let mut decoder = Decoder::new(0);
        let mut cursor = Cursor::new(&mut decode_buf);
        let mut decoded_vals = Vec::new();
        decoder
            .decode(&mut cursor, |hdr| {
                if let Header::Field { value, .. } = hdr {
                    decoded_vals.push(value.as_bytes().to_vec());
                }
                ControlFlow::Continue(())
            })
            .expect("HPACK 解码必须成功");
        assert_eq!(decoded_vals, vec![value.as_bytes().to_vec()]);

        // 定位值编码头字节：跳过 0x00 或静态索引前缀以及可选的字面量名称
        let mut pos = 0;
        let first = encoded[pos];
        assert_eq!(first & 0xF0, 0x00, "动态表容量为 0 时应编码为不索引字面量");
        let name_idx = first & 0x0F;
        pos += 1;
        if name_idx == 0x0F {
            // 4-bit 扩展整数
            while encoded[pos] & 0x80 != 0 {
                pos += 1;
            }
            pos += 1;
        } else if name_idx == 0 {
            // 跳过字面量名称字符串
            let name_len = read_7bit_len(&encoded, &mut pos);
            pos += name_len;
        }
        (encoded[pos], encoded)
    }

    fn read_7bit_len(buf: &[u8], pos: &mut usize) -> usize {
        let mut len = (buf[*pos] & 0x7F) as usize;
        *pos += 1;
        if len == 0x7F {
            let mut shift = 0;
            loop {
                let b = buf[*pos];
                *pos += 1;
                len += ((b & 0x7F) as usize) << shift;
                if b & 0x80 == 0 {
                    break;
                }
                shift += 7;
            }
        }
        len
    }

    #[test]
    fn short_non_compressible_values_fall_back_to_plaintext() {
        // 浏览器高频短头值与边界字符：Huffman 长度 >= 原文长度，应回退 H=0 明文
        for val in ["?0", "?1", "1", "*/*", "", "~", "PATCH"] {
            let (head, _) = inspect_field_value_encoding("x-test", val);
            assert_eq!(
                head & 0x80,
                0,
                "值 {val:?} 未被 Huffman 严格缩短，首字节最高位 H 必须为 0，实际: 0x{head:02x}"
            );
        }

        // 方法 PATCH 在静态表命中 :method 后，其字面量值也应为 H=0 明文
        let mut encoder = Encoder::default();
        let mut dst = BytesMut::new();
        encoder.encode(
            vec![Header::Method(Method::from_bytes(b"PATCH").unwrap())],
            &mut dst,
        );
        assert_eq!(dst[0], 0b0100_0000 | 2);
        assert_eq!(dst[1], 5);
        assert_eq!(&dst[2..7], b"PATCH");
    }

    #[test]
    fn compressible_long_values_keep_huffman_encoding() {
        for val in [
            "www.example.com",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        ] {
            let (head, _) = inspect_field_value_encoding("user-agent", val);
            assert_eq!(
                head & 0x80,
                0x80,
                "长值 {val:?} 经 Huffman 严格缩短，首字节最高位 H 必须为 1，实际: 0x{head:02x}"
            );
        }
    }

    #[test]
    fn plaintext_fallback_handles_multi_byte_length_prefix_over_127_bytes() {
        // '~' 在 RFC 7541 Huffman 表中为 13 bits，140 个 '~' 的 Huffman 编码明显长于原文，
        // 必然触发 H=0 明文回退并命中多字节 7-bit 前缀整数（140 = 127 + 13 -> [0x7f, 0x0d]）。
        let long_tilde = "~".repeat(140);
        let (head, encoded) = inspect_field_value_encoding("x-long-tilde", &long_tilde);
        assert_eq!(head, 0x7F, "超过 127 字节的明文首字节应为 0x7F（H=0）");
        // 验证尾部完整包含原始 140 字节明文
        assert!(encoded.ends_with(long_tilde.as_bytes()));
    }
}
