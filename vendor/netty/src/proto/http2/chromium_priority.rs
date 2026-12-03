//! 按真实 Chromium 策略，基于请求头自动推导 HTTP/2 `HEADERS` 帧流优先级（RFC 7540 兼容字段）。
//!
//! 设计原则：
//! - 仅在 `Http2Options::chromium_request_priority` 开启且请求未显式携带 `HeadersPriority` 扩展时生效；
//! - 只读检查 `Priority` / `Sec-Fetch-Dest` / `Sec-Fetch-Mode` 头，绝不修改请求自身任何 Header；
//! - 线值权重按 Chromium 映射表 `wire_weight = 255 - floor(u * 36.5)`、`exclusive = true`、依赖 `Root`（流 0）生成。

use http::{HeaderMap, Request};
use http2::ext::{HeadersDependency, HeadersPriority};

/// 当连接开启自动优先级映射且请求未显式指定 `HeadersPriority` 时，按请求头注入推导出的流优先级。
#[inline]
pub(super) fn apply_if_enabled<B>(enabled: bool, req: &mut Request<B>) {
    if !enabled || req.extensions().get::<HeadersPriority>().is_some() {
        return;
    }

    if let Some(priority) = request_priority(req.headers()) {
        req.extensions_mut().insert(priority);
    }
}

/// 根据请求头推导对应的 Chromium 风格 `HeadersPriority`；若所有规则均未命中则返回 `None`（沿用连接默认值）。
pub(super) fn request_priority(headers: &HeaderMap) -> Option<HeadersPriority> {
    let urgency = parse_priority_urgency(headers)
        .or_else(|| urgency_from_sec_fetch_dest(headers))
        .or_else(|| urgency_from_sec_fetch_mode(headers))?;

    Some(urgency_to_headers_priority(urgency))
}

/// 解析 RFC 9218 `Priority` 结构化字典头中的 `u=<0..7>`。
///
/// 若请求携带了 `Priority` 头但未给出合法的 `u` 值（例如 `Priority: i`），按 RFC 9218 §4.1 缺省 `u = 3`。
fn parse_priority_urgency(headers: &HeaderMap) -> Option<u8> {
    let mut saw_priority_header = false;
    let mut urgency = None;

    for raw in headers.get_all("priority") {
        let Ok(text) = raw.to_str() else {
            continue;
        };
        saw_priority_header = true;

        for member in text.split(',') {
            // 剥离结构化字段成员后的参数（如 `u=2;foo=bar`）
            let item = member.split(';').next().unwrap_or("").trim();
            if let Some(val_str) = item.strip_prefix("u=")
                && let Ok(parsed) = val_str.parse::<u8>()
                && parsed <= 7
            {
                urgency = Some(parsed);
            }
        }
    }

    if saw_priority_header {
        Some(urgency.unwrap_or(3))
    } else {
        None
    }
}

/// 按 `Sec-Fetch-Dest` 资源类型映射 Chromium urgency 等级。
fn urgency_from_sec_fetch_dest(headers: &HeaderMap) -> Option<u8> {
    let dest = headers.get("sec-fetch-dest")?.to_str().ok()?.trim();
    if dest.eq_ignore_ascii_case("document")
        || dest.eq_ignore_ascii_case("iframe")
        || dest.eq_ignore_ascii_case("embed")
        || dest.eq_ignore_ascii_case("object")
        || dest.eq_ignore_ascii_case("style")
    {
        Some(0)
    } else if dest.eq_ignore_ascii_case("empty")
        || dest.eq_ignore_ascii_case("script")
        || dest.eq_ignore_ascii_case("font")
    {
        Some(1)
    } else if dest.eq_ignore_ascii_case("image") || dest.eq_ignore_ascii_case("manifest") {
        Some(2)
    } else if dest.eq_ignore_ascii_case("audio")
        || dest.eq_ignore_ascii_case("video")
        || dest.eq_ignore_ascii_case("track")
    {
        Some(3)
    } else if dest.eq_ignore_ascii_case("worker") {
        Some(4)
    } else {
        None
    }
}

/// 当未携带 `Priority` 与可识别的 `Sec-Fetch-Dest` 时，按 `Sec-Fetch-Mode` 回退映射 urgency。
fn urgency_from_sec_fetch_mode(headers: &HeaderMap) -> Option<u8> {
    let mode = headers.get("sec-fetch-mode")?.to_str().ok()?.trim();
    if mode.eq_ignore_ascii_case("navigate") {
        Some(0)
    } else if mode.eq_ignore_ascii_case("cors") || mode.eq_ignore_ascii_case("same-origin") {
        Some(1)
    } else {
        None
    }
}

/// 将 RFC 9218 urgency (`0..=7`) 换算为 Chromium 对应的 HTTP/2 线值权重 (`0..=255`)。
///
/// 对应服务端展示权重（`wire_weight + 1`）：
/// `u=0 -> 256, u=1 -> 220, u=2 -> 183, u=3 -> 147, u=4 -> 110, u=5 -> 74, u=6 -> 37, u=7 -> 1`。
#[inline]
fn urgency_to_headers_priority(urgency: u8) -> HeadersPriority {
    let clamped = urgency.min(7);
    let wire_weight = (255u16 - u16::from(clamped) * 73 / 2) as u8;
    HeadersPriority::new(HeadersDependency::Root, wire_weight, true)
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue, Request};
    use http2::ext::{HeadersDependency, HeadersPriority};

    use super::*;

    fn expected_priority(server_weight: u16) -> HeadersPriority {
        HeadersPriority::new(HeadersDependency::Root, (server_weight - 1) as u8, true)
    }

    #[test]
    fn urgency_table_matches_chromium_weights() {
        let table = [
            (0u8, 256u16),
            (1, 220),
            (2, 183),
            (3, 147),
            (4, 110),
            (5, 74),
            (6, 37),
            (7, 1),
        ];
        for (u, server_weight) in table {
            assert_eq!(
                urgency_to_headers_priority(u),
                expected_priority(server_weight),
                "urgency u={u} 应映射为服务端权重 {server_weight}"
            );
        }
    }

    #[test]
    fn priority_header_precedence_and_defaults() {
        // Priority 头优先于 Sec-Fetch-Dest / Sec-Fetch-Mode
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-dest", HeaderValue::from_static("document"));
        headers.insert("priority", HeaderValue::from_static("u=7, i"));
        assert_eq!(request_priority(&headers), Some(expected_priority(1)));

        // Priority: i 未显式给 u 时回退 RFC 9218 缺省 u=3（服务端权重 147）
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-dest", HeaderValue::from_static("document"));
        headers.insert("priority", HeaderValue::from_static("i"));
        assert_eq!(request_priority(&headers), Some(expected_priority(147)));

        // 超出范围的 u=9 视为无效，但因存在 Priority 头仍回退 u=3（147）
        let mut headers = HeaderMap::new();
        headers.insert("priority", HeaderValue::from_static("u=9, i"));
        assert_eq!(request_priority(&headers), Some(expected_priority(147)));

        // 含参数成员 `u=5;x=1`
        let mut headers = HeaderMap::new();
        headers.insert("priority", HeaderValue::from_static("i, u=5;x=1"));
        assert_eq!(request_priority(&headers), Some(expected_priority(74)));
    }

    #[test]
    fn sec_fetch_dest_and_mode_mapping() {
        let dest_cases = [
            ("document", 256),
            ("iframe", 256),
            ("embed", 256),
            ("object", 256),
            ("style", 256),
            ("empty", 220),
            ("script", 220),
            ("font", 220),
            ("image", 183),
            ("manifest", 183),
            ("audio", 147),
            ("video", 147),
            ("track", 147),
            ("worker", 110),
        ];
        for (dest, weight) in dest_cases {
            let mut headers = HeaderMap::new();
            headers.insert("sec-fetch-dest", HeaderValue::from_static(dest));
            assert_eq!(
                request_priority(&headers),
                Some(expected_priority(weight)),
                "Sec-Fetch-Dest={dest} 应映射为 {weight}"
            );
        }

        // 未命中 Sec-Fetch-Dest 时回退 Sec-Fetch-Mode
        for (mode, weight) in [("navigate", 256), ("cors", 220), ("same-origin", 220)] {
            let mut headers = HeaderMap::new();
            headers.insert("sec-fetch-mode", HeaderValue::from_static(mode));
            assert_eq!(request_priority(&headers), Some(expected_priority(weight)));
        }

        // 无相关头返回 None（保持连接默认值）
        assert_eq!(request_priority(&HeaderMap::new()), None);
    }

    #[test]
    fn apply_respects_flag_and_explicit_extension_without_mutating_headers() {
        // 开关关闭时不注入
        let mut req = Request::builder()
            .header("sec-fetch-dest", "image")
            .body(())
            .unwrap();
        apply_if_enabled(false, &mut req);
        assert!(req.extensions().get::<HeadersPriority>().is_none());

        // 开关开启时自动注入且不改变原请求头
        let headers_before = req.headers().clone();
        apply_if_enabled(true, &mut req);
        assert_eq!(
            req.extensions().get::<HeadersPriority>(),
            Some(&expected_priority(183))
        );
        assert_eq!(req.headers(), &headers_before);

        // 调用方已显式指定 HeadersPriority 时绝不覆盖
        let explicit = HeadersPriority::new(HeadersDependency::Root, 42, false);
        let mut req = Request::builder()
            .header("sec-fetch-dest", "image")
            .body(())
            .unwrap();
        req.extensions_mut().insert(explicit);
        apply_if_enabled(true, &mut req);
        assert_eq!(req.extensions().get::<HeadersPriority>(), Some(&explicit));
    }
}
