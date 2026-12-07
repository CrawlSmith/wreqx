//! WREQX 纯请求头排序策略（独立新文件，避免侵入上游 `emulate.rs`）。
//!
//! 当调用方因需要与外部指纹库 / Node 补环境保持双端一致而设置 `headers=false` 时，
//! 可以单独开启 `header_order=true`：
//! - **不注入、不修改、不删除任何请求头的值**；
//! - 仅向 `wreq::Emulation.orig_headers` 注入对应浏览器档案的标准头序模板；
//! - `netty` 在 HTTP/1.1 / HTTP/2 / HTTP/3 实际写线前（已合并 `Cookie`、`Accept-Encoding`、`Content-Length` 之后）
//!   仅对请求中实际存在的头按该顺序重排，未列入模板的自定义扩展头原样保留在末尾。

use wreq::header::OrigHeaderMap;

use crate::Profile;

/// Chrome 157+ 桌面端标准请求头顺序（`accept-language` 位于 `accept-encoding` 之后）。
const CHROME_157_PLUS_ORDER: &[&str] = &[
    "content-length",
    "cache-control",
    "pragma",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "upgrade-insecure-requests",
    "origin",
    "content-type",
    "user-agent",
    "accept",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-user",
    "sec-fetch-dest",
    "referer",
    "accept-encoding",
    "accept-language",
    "cookie",
    "priority",
];

/// Chrome 154 - 156 桌面端标准请求头顺序（`accept-language` 紧随 `sec-ch-ua-platform` 之后）。
const CHROME_154_TO_156_ORDER: &[&str] = &[
    "content-length",
    "cache-control",
    "pragma",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "accept-language",
    "upgrade-insecure-requests",
    "origin",
    "content-type",
    "user-agent",
    "accept",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-user",
    "sec-fetch-dest",
    "referer",
    "accept-encoding",
    "cookie",
    "priority",
];

/// Firefox 标准请求头顺序。
const FIREFOX_ORDER: &[&str] = &[
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "referer",
    "content-type",
    "content-length",
    "origin",
    "dnt",
    "sec-gpc",
    "connection",
    "cookie",
    "upgrade-insecure-requests",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "priority",
    "te",
];

/// Safari 标准请求头顺序。
const SAFARI_ORDER: &[&str] = &[
    "content-length",
    "sec-fetch-dest",
    "user-agent",
    "accept",
    "origin",
    "content-type",
    "sec-fetch-site",
    "sec-fetch-mode",
    "referer",
    "accept-language",
    "priority",
    "accept-encoding",
    "cookie",
];

/// OkHttp 标准请求头顺序。
const OKHTTP_ORDER: &[&str] = &[
    "content-type",
    "content-length",
    "user-agent",
    "accept",
    "accept-encoding",
    "cookie",
];

/// 根据目标浏览器档案返回纯排序用的 `OrigHeaderMap` 模板（不包含任何头值）。
fn build_profile_header_order(profile: Profile) -> OrigHeaderMap {
    let order = match profile {
        Profile::Chrome154 | Profile::Chrome155 | Profile::Chrome156 => CHROME_154_TO_156_ORDER,
        Profile::Firefox109
        | Profile::Firefox117
        | Profile::Firefox128
        | Profile::Firefox133
        | Profile::Firefox135
        | Profile::FirefoxPrivate135
        | Profile::FirefoxAndroid135
        | Profile::Firefox136
        | Profile::FirefoxPrivate136
        | Profile::Firefox139
        | Profile::Firefox142
        | Profile::Firefox143
        | Profile::Firefox144
        | Profile::Firefox145
        | Profile::Firefox146
        | Profile::Firefox147
        | Profile::Firefox148
        | Profile::Firefox149
        | Profile::Firefox150
        | Profile::Firefox151
        | Profile::Firefox152 => FIREFOX_ORDER,
        Profile::SafariIos17_2
        | Profile::SafariIos17_4_1
        | Profile::SafariIos16_5
        | Profile::Safari15_3
        | Profile::Safari15_5
        | Profile::Safari15_6_1
        | Profile::Safari16
        | Profile::Safari16_5
        | Profile::Safari17_0
        | Profile::Safari17_2_1
        | Profile::Safari17_4_1
        | Profile::Safari17_5
        | Profile::Safari17_6
        | Profile::Safari18
        | Profile::SafariIPad18
        | Profile::Safari18_2
        | Profile::SafariIos18_1_1
        | Profile::Safari18_3
        | Profile::Safari18_3_1
        | Profile::Safari18_5
        | Profile::Safari26
        | Profile::Safari26_1
        | Profile::Safari26_2
        | Profile::Safari26_3
        | Profile::Safari26_4
        | Profile::SafariIPad26
        | Profile::SafariIpad26_2
        | Profile::SafariIos26
        | Profile::SafariIos26_2 => SAFARI_ORDER,
        Profile::OkHttp3_9
        | Profile::OkHttp3_11
        | Profile::OkHttp3_13
        | Profile::OkHttp3_14
        | Profile::OkHttp4_9
        | Profile::OkHttp4_10
        | Profile::OkHttp4_12
        | Profile::OkHttp5 => OKHTTP_ORDER,
        // Chrome 100-153、Chrome 157-159、Edge、Opera 均沿用 Chromium 桌面端标准头序
        _ => CHROME_157_PLUS_ORDER,
    };

    let mut orig = OrigHeaderMap::with_capacity(order.len());
    for &name in order {
        orig.insert(name);
    }
    orig
}

/// 当 `header_order=true` 时，为 `wreq::Emulation` 注入纯头序模板而不触碰任何请求头内容。
pub(crate) fn apply_header_order(
    profile: Profile,
    header_order: bool,
    mut emulation: wreq::Emulation,
) -> wreq::Emulation {
    if header_order && emulation.orig_headers.is_empty() {
        emulation.orig_headers = build_profile_header_order(profile);
    }
    emulation
}

#[cfg(test)]
mod tests {
    use wreq::IntoEmulation;

    use crate::{Emulation, Platform, Profile};

    #[test]
    fn header_order_false_keeps_orig_headers_empty_by_default() {
        let emu = Emulation::builder()
            .profile(Profile::Chrome157)
            .platform(Platform::Windows)
            .headers(false)
            .build()
            .into_emulation();
        assert!(emu.headers.is_empty());
        assert!(emu.orig_headers.is_empty());
    }

    #[test]
    fn header_order_true_populates_order_without_injecting_header_values() {
        let emu157 = Emulation::builder()
            .profile(Profile::Chrome157)
            .platform(Platform::Windows)
            .headers(false)
            .header_order(true)
            .build()
            .into_emulation();
        assert!(
            emu157.headers.is_empty(),
            "header_order=true 且 headers=false 时不得注入任何默认头值"
        );
        let order157: Vec<&str> = emu157
            .orig_headers
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        let pos = |name: &str| order157.iter().position(|&n| n == name).unwrap();
        assert!(pos("sec-ch-ua") < pos("user-agent"));
        assert!(pos("user-agent") < pos("accept"));
        assert!(pos("accept") < pos("sec-fetch-site"));
        assert!(pos("accept-encoding") < pos("accept-language"));
        assert!(pos("cookie") < pos("priority"));

        // Chrome 156 的 accept-language 位于 sec-ch-ua-platform 之后、user-agent 之前
        let emu156 = Emulation::builder()
            .profile(Profile::Chrome156)
            .platform(Platform::Windows)
            .headers(false)
            .header_order(true)
            .build()
            .into_emulation();
        assert!(emu156.headers.is_empty());
        let order156: Vec<&str> = emu156
            .orig_headers
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        let pos156 = |name: &str| order156.iter().position(|&n| n == name).unwrap();
        assert!(pos156("sec-ch-ua-platform") < pos156("accept-language"));
        assert!(pos156("accept-language") < pos156("user-agent"));
    }

    #[test]
    fn header_order_preserves_distinct_browser_families() {
        let ff = Emulation::builder()
            .profile(Profile::Firefox152)
            .headers(false)
            .header_order(true)
            .build()
            .into_emulation();
        assert!(ff.headers.is_empty());
        let ff_keys: Vec<&str> = ff.orig_headers.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(ff_keys.first().copied(), Some("user-agent"));
        assert!(ff_keys.contains(&"te"));

        let safari = Emulation::builder()
            .profile(Profile::Safari26)
            .headers(false)
            .header_order(true)
            .build()
            .into_emulation();
        assert!(safari.headers.is_empty());
        let safari_keys: Vec<&str> = safari
            .orig_headers
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        let pos_s = |name: &str| safari_keys.iter().position(|&n| n == name).unwrap();
        assert!(pos_s("sec-fetch-dest") < pos_s("user-agent"));
        assert!(pos_s("priority") < pos_s("accept-encoding"));
    }
}
