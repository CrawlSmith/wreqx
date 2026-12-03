//! WREQX 扩展的 Chrome 154 - 159 指纹档案与会话级 TLS 策略（独立新文件，避免侵入上游 `chrome.rs`）。
//!
//! 全部参数均对照本机真实 Chromium 154 - 159 抓包与 Chromium 源码核算：
//! 1. TLS 层：Chrome 154 - 159 默认启用 `server_padding(Some(0))`（扩展 `4832 / 0x12e0` = `0000`），
//!    配合排序版 186 字节 `trust_anchors (51764)`、`X25519MLKEM768`、`mldsa44/65/87` + GREASE 签名算法、
//!    ALPS `17613`，使冷握手 `JA4 = t13d1518h2_8daaf6152771_4980c97edce0`、`peetprint_hash = 493a80d6a4267c7820685d29d92aa946`。
//! 2. Header 层：
//!    - Chrome 154：无 `image/jxl`，`accept-language` 位于第 4 个常规头（对齐真实 154）；
//!    - Chrome 155 / 156：含 `image/jxl`，`accept-language` 位于第 4 个常规头（对齐真实 155 / 156）；
//!    - Chrome 157 / 158 / 159：含 `image/jxl`，`accept-language` 位于第 12 个常规头（对齐真实 157 / 158 / 159）；
//!    - `sec-ch-ua` 严格按 Chromium `GenerateBrandVersionList(major, "Google Chrome", major)` 算法生成。
//! 3. 会话级 TLS 控制（`session_id` / `server_padding`）：
//!    - 同一 `session_id` 永远锁定相同的连接池/TLS Session 隔离分组 `Group` 与合法 Chrome Finch `server_padding` 队列，
//!      确保同一会话内 JA4 与 Peetprint 绝对稳定；
//!    - 不同 `session_id` 按确定性哈希分散至真实 Chrome 154–159 合法存在的两个 Finch 队列（18 扩展 `server_padding=0`
//!      与 17 扩展对照组 `server_padding=None`），同时隔离连接池并由 BoringSSL 生成独立随机扩展顺序/GREASE/ECH，
//!      绝不伪造互联网不存在的非法扩展组合。

use wreq::{
    Group,
    header::{ACCEPT, ACCEPT_LANGUAGE, HeaderMap, HeaderName, HeaderValue, USER_AGENT},
    tls::TlsOptions,
};

use super::{
    chrome::{v154, v157},
    *,
};
use crate::Profile;

/// Chrome 155 / 156 专用导航头初始化：`accept-language` 排第 4 位且 `Accept` 包含 `image/jxl`。
fn header_initializer_chrome155_156(
    sec_ch_ua: &'static str,
    ua: &'static str,
    emulation_os: Platform,
) -> HeaderMap {
    let mut headers = HeaderMap::new();
    header_chrome_sec_ch_ua!(
        headers,
        sec_ch_ua,
        emulation_os.platform(),
        emulation_os.is_mobile()
    );
    headers.insert(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US,en;q=0.9"));
    headers.insert(
        HeaderName::from_static("upgrade-insecure-requests"),
        HeaderValue::from_static("1"),
    );
    header_chrome_ua!(headers, ua);
    headers.insert(
        ACCEPT,
        HeaderValue::from_static(
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        ),
    );
    header_chrome_sec_fetch!(headers);
    header_chrome_accept_encoding!(zstd_only, headers);
    headers.insert(
        HeaderName::from_static("priority"),
        HeaderValue::from_static("u=0, i"),
    );
    headers
}

/// Chrome 158 / 159 专用导航头初始化：`accept-language` 排第 12 位且 `Accept` 包含 `image/jxl`。
fn header_initializer_chrome158_159(
    sec_ch_ua: &'static str,
    ua: &'static str,
    emulation_os: Platform,
) -> HeaderMap {
    let mut headers = HeaderMap::new();
    header_chrome_sec_ch_ua!(
        headers,
        sec_ch_ua,
        emulation_os.platform(),
        emulation_os.is_mobile()
    );
    headers.insert(
        HeaderName::from_static("upgrade-insecure-requests"),
        HeaderValue::from_static("1"),
    );
    header_chrome_ua!(headers, ua);
    headers.insert(
        ACCEPT,
        HeaderValue::from_static(
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        ),
    );
    header_chrome_sec_fetch!(headers);
    header_chrome_accept_encoding!(zstd, headers);
    headers.insert(
        HeaderName::from_static("priority"),
        HeaderValue::from_static("u=0, i"),
    );
    headers
}

mod_generator!(
    v155,
    v154::build_emulation,
    header_initializer_chrome155_156,
    [
        (
            MacOS,
            r#""Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24""#,
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
        ),
        (
            Linux,
            r#""Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24""#,
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
        ),
        (
            Android,
            r#""Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24""#,
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Mobile Safari/537.36"
        ),
        (
            Windows,
            r#""Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24""#,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
        ),
        (
            IOS,
            r#""Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24""#,
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/155.0.0.0 Mobile/15E148 Safari/604.1"
        )
    ]
);

mod_generator!(
    v156,
    v154::build_emulation,
    header_initializer_chrome155_156,
    [
        (
            MacOS,
            r#""Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156""#,
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"
        ),
        (
            Linux,
            r#""Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156""#,
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"
        ),
        (
            Android,
            r#""Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156""#,
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Mobile Safari/537.36"
        ),
        (
            Windows,
            r#""Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156""#,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"
        ),
        (
            IOS,
            r#""Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156""#,
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/156.0.0.0 Mobile/15E148 Safari/604.1"
        )
    ]
);

mod_generator!(
    v158,
    v157::build_emulation,
    header_initializer_chrome158_159,
    [
        (
            MacOS,
            r#""Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158""#,
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        (
            Linux,
            r#""Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158""#,
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        (
            Android,
            r#""Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158""#,
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36"
        ),
        (
            Windows,
            r#""Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158""#,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        (
            IOS,
            r#""Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158""#,
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/158.0.0.0 Mobile/15E148 Safari/604.1"
        )
    ]
);

mod_generator!(
    v159,
    v157::build_emulation,
    header_initializer_chrome158_159,
    [
        (
            MacOS,
            r#""Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159""#,
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
        ),
        (
            Linux,
            r#""Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159""#,
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
        ),
        (
            Android,
            r#""Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159""#,
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36"
        ),
        (
            Windows,
            r#""Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159""#,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
        ),
        (
            IOS,
            r#""Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159""#,
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/159.0.0.0 Mobile/15E148 Safari/604.1"
        )
    ]
);

/// 为 Chrome 154 - 159（共用 `v154` / `v157` 底层构建器）应用真机对齐补丁：
/// 1. 启用 `server_padding = Some(0)`（扩展 `4832 / 0x12e0` = `0000`）；
/// 2. 对 `v154`（不含 `image/jxl` 的版本）将 `accept-language` 移至 `sec-ch-ua-platform` 之后第 4 位。
pub(super) fn apply_chrome_154_159_profile_patch(
    group: &'static str,
    tls_options: &mut TlsOptions,
    default_headers: &mut Option<HeaderMap>,
) {
    if !matches!(group, "v154" | "v157") {
        return;
    }

    // 与真实 Chromium 154 - 159 对齐：默认发送 server_padding(0) 扩展 4832 (0x12e0)
    tls_options.server_padding = Some(0);

    // 仅修正 Chrome 154（v155/v156 自身已将 accept-language 排在第 4 位；v157/158/159 真实就在第 12 位）
    if group == "v154"
        && let Some(headers) = default_headers.as_mut()
    {
        let has_jxl = headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.contains("image/jxl"));
        if !has_jxl {
            reorder_accept_language_after_platform(headers);
        }
    }
}

/// 按新建 HeaderMap 的方式将 `accept-language` 放到 `sec-ch-ua-platform` 之后，避免原地 remove 破坏顺序。
fn reorder_accept_language_after_platform(headers: &mut HeaderMap) {
    let Some(accept_lang) = headers.get(ACCEPT_LANGUAGE).cloned() else {
        return;
    };

    let mut rebuilt = HeaderMap::with_capacity(headers.len());
    let mut inserted = false;
    for (name, value) in headers.iter() {
        if name == ACCEPT_LANGUAGE {
            continue;
        }
        rebuilt.append(name.clone(), value.clone());
        if name.as_str() == "sec-ch-ua-platform" && !inserted {
            rebuilt.insert(ACCEPT_LANGUAGE, accept_lang.clone());
            inserted = true;
        }
    }
    if !inserted {
        rebuilt.insert(ACCEPT_LANGUAGE, accept_lang);
    }
    *headers = rebuilt;
}

/// 判断该 Profile 是否属于支持 Chrome 154 - 159 Finch `server_padding (4832)` 双队列的版本。
#[inline]
fn is_chrome_154_to_159(profile: Profile) -> bool {
    matches!(
        profile,
        Profile::Chrome154
            | Profile::Chrome155
            | Profile::Chrome156
            | Profile::Chrome157
            | Profile::Chrome158
            | Profile::Chrome159
    )
}

/// 稳定的 64-bit FNV-1a 哈希，用于将 `(profile, session_id)` 确定性映射到同一会话参数。
fn fnv1a_64(profile_tag: &str, session_id: &str) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut hash = OFFSET_BASIS;
    for byte in profile_tag
        .as_bytes()
        .iter()
        .chain(std::iter::once(&b':'))
        .chain(session_id.as_bytes())
    {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// 在 `Emulation::into_emulation` 出口应用会话级 TLS 一致性与 `server_padding` 显式覆写。
///
/// 行为约束：
/// - `server_padding = Some(true)`：强制开启 `server_padding = Some(0)`（18 扩展 `JA4 = t13d1518h2_8daaf6152771_4980c97edce0`）；
/// - `server_padding = Some(false)`：强制关闭 `server_padding = None`（17 扩展对照组 `JA4 = t13d1517h2_8daaf6152771_cb7bf5808d99`）；
/// - `server_padding = None` 且提供了 `session_id`：对 Chrome 154–159 按 `fnv1a_64(profile, session_id)`
///   确定性分配至合法 Chrome Finch 队列（约 70% 18 扩展、30% 17 扩展），保证**同一 `session_id` 永远不变，不同 `session_id` 会变**；
/// - 提供了 `session_id` 时同步将连接池与 TLS Session 缓存分组隔离到 `<profile>[:h1]:sess:<hash>`，防止跨会话串池或复用他人票据。
pub(crate) fn apply_session_scope(
    profile: Profile,
    http2_enabled: bool,
    session_id: Option<&str>,
    server_padding: Option<bool>,
    mut emulation: wreq::Emulation,
) -> wreq::Emulation {
    // 1. 解析并写入本会话的 server_padding 配置
    if let Some(ref mut tls_options) = emulation.tls_options {
        if let Some(enabled) = server_padding {
            tls_options.server_padding = enabled.then_some(0);
        } else if let Some(sid) = session_id
            && is_chrome_154_to_159(profile)
        {
            let tag = format!("{profile:?}");
            let h = fnv1a_64(&tag, sid);
            // 真实 Chrome 154–159 Finch 放量队列：70% 携带 4832 (0000)，30% 对照组不带 4832
            let enable_padding = (h % 10) < 7;
            tls_options.server_padding = enable_padding.then_some(0);
        }
    }

    // 2. 若未指定 session_id，直接保留原有分组与配置零开销返回
    let Some(sid) = session_id else {
        return emulation;
    };

    // 3. 指定了 session_id 时，重建携带独立会话 Group 键的 Emulation，彻底隔离连接池与 TLS 会话票据
    let tag = format!("{profile:?}");
    let sess_hash = fnv1a_64(&tag, sid);
    let proto_tag = if http2_enabled { "h2" } else { "h1" };
    let sp_tag = emulation
        .tls_options
        .as_ref()
        .and_then(|t| t.server_padding)
        .map_or("sp0", |_| "sp1");
    let group_name = format!("{tag}:{proto_tag}:{sp_tag}:sess:{sess_hash:016x}");

    let mut builder = wreq::Emulation::builder()
        .headers(emulation.headers)
        .orig_headers(emulation.orig_headers);
    if let Some(tls) = emulation.tls_options {
        builder = builder.tls_options(tls);
    }
    if let Some(h1) = emulation.http1_options {
        builder = builder.http1_options(h1);
    }
    if let Some(h2) = emulation.http2_options {
        builder = builder.http2_options(h2);
    }
    builder.build(Group::new(group_name))
}

#[cfg(test)]
mod tests {
    use wreq::{
        IntoEmulation,
        header::{ACCEPT, ACCEPT_LANGUAGE, USER_AGENT},
    };

    use crate::{Emulation, Platform, Profile};

    #[test]
    fn chrome_154_to_159_match_real_chromium_tls_and_headers() {
        let specs = [
            (
                Profile::Chrome154,
                "154",
                r#""Chromium";v="154", "Google Chrome";v="154", "Not A(Brand";v="99""#,
                false,
                3usize, // 第 4 个常规头（0-based index 3）
            ),
            (
                Profile::Chrome155,
                "155",
                r#""Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24""#,
                true,
                3usize,
            ),
            (
                Profile::Chrome156,
                "156",
                r#""Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156""#,
                true,
                3usize,
            ),
            (
                Profile::Chrome157,
                "157",
                r#""Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157""#,
                true,
                11usize, // 第 12 个常规头（accept-encoding 之后、priority 之前）
            ),
            (
                Profile::Chrome158,
                "158",
                r#""Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158""#,
                true,
                11usize,
            ),
            (
                Profile::Chrome159,
                "159",
                r#""Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159""#,
                true,
                11usize,
            ),
        ];

        for (profile, ver, expected_sec_ch_ua, expect_jxl, expected_al_idx) in specs {
            let native = Emulation::builder()
                .profile(profile)
                .platform(Platform::Windows)
                .build()
                .into_emulation();

            let tls = native.tls_options.expect("必须包含 TlsOptions");
            assert_eq!(
                tls.server_padding,
                Some(0),
                "{profile:?} 默认必须启用 server_padding=Some(0) 以对齐真机扩展 4832"
            );
            assert!(
                tls.trust_anchors.is_some(),
                "{profile:?} 必须包含排序后的 Trust Anchor IDs"
            );

            let h2 = native.http2_options.expect("必须包含 Http2Options");
            assert!(h2.chromium_request_priority);

            assert_eq!(
                native
                    .headers
                    .get("sec-ch-ua")
                    .and_then(|v| v.to_str().ok()),
                Some(expected_sec_ch_ua),
                "{profile:?} sec-ch-ua 不匹配官方 Chrome 算法"
            );
            let ua = native
                .headers
                .get(USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap();
            assert!(ua.contains(&format!("Chrome/{ver}.0.0.0")));

            let accept = native
                .headers
                .get(ACCEPT)
                .and_then(|v| v.to_str().ok())
                .unwrap();
            assert_eq!(
                accept.contains("image/jxl"),
                expect_jxl,
                "{profile:?} Accept image/jxl 状态不符"
            );

            let names: Vec<&str> = native.headers.keys().map(|k| k.as_str()).collect();
            let al_pos = names
                .iter()
                .position(|&n| n == ACCEPT_LANGUAGE.as_str())
                .expect("必须包含 accept-language");
            assert_eq!(
                al_pos, expected_al_idx,
                "{profile:?} accept-language 位置应为 {expected_al_idx}，实际顺序: {names:?}"
            );
        }
    }

    #[test]
    fn session_id_keeps_same_session_invariant_and_varies_across_sessions() {
        // 同一 session_id 多次构建必须得到完全一致的 server_padding 配置
        let a1 = Emulation::builder()
            .profile(Profile::Chrome158)
            .platform(Platform::Windows)
            .session_id("session-stable-alpha".to_owned())
            .build()
            .into_emulation();
        let a2 = Emulation::builder()
            .profile(Profile::Chrome158)
            .platform(Platform::Windows)
            .session_id("session-stable-alpha".to_owned())
            .build()
            .into_emulation();
        assert_eq!(
            a1.tls_options.as_ref().unwrap().server_padding,
            a2.tls_options.as_ref().unwrap().server_padding,
            "同一 session_id 多次构造必须锁定相同的 server_padding 队列"
        );

        // 100 个不同 session_id 应自然分散覆盖 18 扩展 (Some(0)) 与 17 扩展 (None) 两个合法 Chrome 队列
        let mut with_padding = 0usize;
        let mut without_padding = 0usize;
        for i in 0..100 {
            let emu = Emulation::builder()
                .profile(Profile::Chrome159)
                .platform(Platform::Windows)
                .session_id(format!("user-session-{i:03}"))
                .build()
                .into_emulation();
            match emu.tls_options.unwrap().server_padding {
                Some(0) => with_padding += 1,
                None => without_padding += 1,
                other => panic!("意外的 server_padding 值: {other:?}"),
            }
        }
        assert!(with_padding > 0 && without_padding > 0, "不同 session_id 应覆盖两个合法 Finch 队列");

        // 显式指定 server_padding 优先级高于 session_id 自动分桶
        let forced_on = Emulation::builder()
            .profile(Profile::Chrome159)
            .session_id("user-session-001".to_owned())
            .server_padding(true)
            .build()
            .into_emulation();
        let forced_off = Emulation::builder()
            .profile(Profile::Chrome159)
            .session_id("user-session-001".to_owned())
            .server_padding(false)
            .build()
            .into_emulation();
        assert_eq!(forced_on.tls_options.unwrap().server_padding, Some(0));
        assert_eq!(forced_off.tls_options.unwrap().server_padding, None);

        // 非 Chrome 档案不得受 Chrome 154-159 默认补丁影响
        let ff = Emulation::builder()
            .profile(Profile::Firefox152)
            .session_id("ff-session-1".to_owned())
            .build()
            .into_emulation();
        assert_eq!(ff.tls_options.unwrap().server_padding, None);
    }
}
