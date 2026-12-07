//! WREQX 标准浏览器 `Accept-Encoding` 规范化补丁（独立新文件，避免侵入上游 `decoder.rs`）。
//!
//! 上游 `tower-http::decompression` 在请求未显式携带 `Accept-Encoding` 时，会按其内部顺序生成
//! 无空格的 `zstd,gzip,deflate,br`，与主流浏览器（Chrome / Firefox / Safari）的标准格式
//! `gzip, deflate, br, zstd` 存在显著指纹差异。
//!
//! 本模块在 `Decompression::call` 委托给 `tower-http` 之前，按当前请求实际启用的解压算法，
//! 以浏览器标准顺序与逗号空格格式补齐 `Accept-Encoding`：
//! - 若调用方已显式传入 `Accept-Encoding`，完全保留原值不覆盖；
//! - 若请求包含 `Range` 头，交给原有逻辑按 RFC 9110 写入 `identity`；
//! - 若所有解压算法均关闭，不写入任何 `Accept-Encoding` 头。

use http::{
    HeaderMap, HeaderValue,
    header::{ACCEPT_ENCODING, RANGE},
};

use super::AcceptEncoding;

/// 根据当前启用的解压算法，按浏览器标准顺序（`gzip, deflate, br, zstd`）补齐缺失的 `Accept-Encoding`。
pub(super) fn apply_standard_accept_encoding(headers: &mut HeaderMap, accept: &AcceptEncoding) {
    if headers.contains_key(ACCEPT_ENCODING) || headers.contains_key(RANGE) {
        return;
    }

    let Some(value) = format_accept_encoding(accept) else {
        return;
    };
    headers.insert(ACCEPT_ENCODING, value);
}

/// 将启用的压缩算法组合格式化为带空格的标准浏览器 `Accept-Encoding` 头值。
fn format_accept_encoding(accept: &AcceptEncoding) -> Option<HeaderValue> {
    let mut parts = [""; 4];
    let mut count = 0usize;

    #[cfg(feature = "gzip")]
    if accept.gzip {
        parts[count] = "gzip";
        count += 1;
    }

    #[cfg(feature = "deflate")]
    if accept.deflate {
        parts[count] = "deflate";
        count += 1;
    }

    #[cfg(feature = "brotli")]
    if accept.brotli {
        parts[count] = "br";
        count += 1;
    }

    #[cfg(feature = "zstd")]
    if accept.zstd {
        parts[count] = "zstd";
        count += 1;
    }

    match count {
        0 => None,
        1 => Some(HeaderValue::from_static(parts[0])),
        // 高频浏览器组合直接走静态字符串，零堆分配
        4 => Some(HeaderValue::from_static("gzip, deflate, br, zstd")),
        3 if parts[0] == "gzip" && parts[1] == "deflate" && parts[2] == "br" => {
            Some(HeaderValue::from_static("gzip, deflate, br"))
        }
        2 if parts[0] == "gzip" && parts[1] == "deflate" => {
            Some(HeaderValue::from_static("gzip, deflate"))
        }
        _ => HeaderValue::from_str(&parts[..count].join(", ")).ok(),
    }
}

#[cfg(test)]
mod tests {
    use http::{
        HeaderMap, HeaderValue,
        header::{ACCEPT_ENCODING, RANGE},
    };

    use super::{AcceptEncoding, apply_standard_accept_encoding};

    #[test]
    fn formats_all_enabled_encodings_in_browser_order() {
        let mut headers = HeaderMap::new();
        let accept = AcceptEncoding::default();
        apply_standard_accept_encoding(&mut headers, &accept);

        let actual = headers
            .get(ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            !actual.is_empty() && !actual.starts_with("zstd"),
            "Accept-Encoding 应按浏览器标准顺序生成，实际值: {actual:?}"
        );
        #[cfg(all(
            feature = "gzip",
            feature = "deflate",
            feature = "brotli",
            feature = "zstd"
        ))]
        assert_eq!(actual, "gzip, deflate, br, zstd");
    }

    #[test]
    fn preserves_explicit_accept_encoding_and_range_requests() {
        let mut explicit = HeaderMap::new();
        explicit.insert(ACCEPT_ENCODING, HeaderValue::from_static("br"));
        apply_standard_accept_encoding(&mut explicit, &AcceptEncoding::default());
        assert_eq!(explicit.get(ACCEPT_ENCODING).unwrap(), "br");

        let mut range_headers = HeaderMap::new();
        range_headers.insert(RANGE, HeaderValue::from_static("bytes=0-1023"));
        apply_standard_accept_encoding(&mut range_headers, &AcceptEncoding::default());
        assert!(
            !range_headers.contains_key(ACCEPT_ENCODING),
            "Range 请求应交由原有逻辑写入 identity，不应提前覆盖"
        );
    }

    #[test]
    fn respects_disabled_encodings() {
        let mut accept = AcceptEncoding::default();
        #[cfg(feature = "gzip")]
        {
            accept.gzip = false;
        }
        #[cfg(feature = "deflate")]
        {
            accept.deflate = false;
        }
        #[cfg(feature = "brotli")]
        {
            accept.brotli = false;
        }
        #[cfg(feature = "zstd")]
        {
            accept.zstd = false;
        }

        let mut headers = HeaderMap::new();
        apply_standard_accept_encoding(&mut headers, &accept);
        assert!(!headers.contains_key(ACCEPT_ENCODING));
    }
}
