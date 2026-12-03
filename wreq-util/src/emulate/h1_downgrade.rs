//! `http2=false` 时的传输层自洽降级与连接池隔离策略。
//!
//! 原版 `wreq-util` 仅在 `http2=false` 时省略 `http2_options`，但 TLS `ClientHello`
//! 仍通告 `ALPN=["h2", "http/1.1"]` 与 `ALPS=["h2"]`，会导致协议协商矛盾。
//! 本模块统一在 `http2_enabled == false` 时将 ALPN 收窄为 `http/1.1`、移除 ALPS，
//! 并将连接池与 TLS Session 缓存分组隔离到 `<group>:h1`。

use std::borrow::Cow;

use wreq::{
    Group,
    tls::{AlpnProtocol, TlsOptions},
};

/// 根据是否启用 HTTP/2，返回自洽的连接分组 `Group` 与 `TlsOptions`。
pub(super) fn resolve_transport_scope(
    group: &'static str,
    mut tls_options: TlsOptions,
    http2_enabled: bool,
) -> (Group, TlsOptions) {
    if http2_enabled {
        return (Group::new(group), tls_options);
    }

    // 禁用 H2 时同步将 TLS ALPN 收窄为纯 HTTP/1.1，并移除 H2 专属的 ALPS 扩展
    tls_options.alpn_protocols = Some(Cow::Borrowed(&[AlpnProtocol::HTTP1]));
    tls_options.alps_protocols = None;

    // 使用独立分组键隔离 H1/H2 连接池与 TLS Session Ticket 缓存，避免同 Client 切换时串池
    (Group::new(format!("{group}:h1")), tls_options)
}

#[cfg(test)]
mod tests {
    use wreq::{
        Group, IntoEmulation,
        tls::{AlpnProtocol, AlpsProtocol, TlsOptions},
    };

    use super::resolve_transport_scope;
    use crate::{Emulation, Profile};

    #[test]
    fn resolve_scope_downgrades_alpn_clears_alps_and_isolates_group() {
        let base_tls = TlsOptions::builder()
            .alps_protocols([AlpsProtocol::HTTP2])
            .build();

        let (h2_group, h2_tls) = resolve_transport_scope("v157", base_tls.clone(), true);
        let (h1_group, h1_tls) = resolve_transport_scope("v157", base_tls.clone(), false);
        let (h1_group_again, _) = resolve_transport_scope("v157", base_tls, false);

        assert_eq!(h2_group, Group::new("v157"));
        assert_eq!(h1_group, Group::new(String::from("v157:h1")));
        assert_eq!(h1_group, h1_group_again, "同档案多次 http2=false 必须命中相同分组以复用 H1 连接");
        assert_ne!(h2_group, h1_group, "H1 与 H2 分组键必须严格隔离");

        assert_eq!(
            h2_tls.alps_protocols.as_deref(),
            Some(&[AlpsProtocol::HTTP2][..])
        );
        assert_eq!(
            h1_tls.alpn_protocols.as_deref(),
            Some(&[AlpnProtocol::HTTP1][..]),
            "http2=false 时 ALPN 必须仅通告 http/1.1"
        );
        assert!(
            h1_tls.alps_protocols.is_none(),
            "http2=false 时必须移除 ALPS 扩展"
        );
    }

    #[test]
    fn chrome_emulation_applies_priority_and_http2_false_downgrade() {
        let chrome_h2 = Emulation::builder()
            .profile(Profile::Chrome157)
            .http2(true)
            .build()
            .into_emulation();
        let h2_opts = chrome_h2
            .http2_options
            .expect("Chrome http2=true 必须携带 http2_options");
        assert!(
            h2_opts.chromium_request_priority,
            "Chrome 档案默认应开启 chromium_request_priority"
        );
        assert_eq!(
            chrome_h2
                .tls_options
                .as_ref()
                .and_then(|t| t.alps_protocols.as_deref()),
            Some(&[AlpsProtocol::HTTP2][..])
        );

        let chrome_h1 = Emulation::builder()
            .profile(Profile::Chrome157)
            .http2(false)
            .build()
            .into_emulation();
        assert!(chrome_h1.http2_options.is_none());
        let tls_h1 = chrome_h1.tls_options.expect("必须保留 TLS 档案配置");
        assert_eq!(
            tls_h1.alpn_protocols.as_deref(),
            Some(&[AlpnProtocol::HTTP1][..])
        );
        assert!(tls_h1.alps_protocols.is_none());
    }

    #[test]
    fn non_chrome_profiles_keep_chromium_priority_disabled_and_support_h1_downgrade() {
        for profile in [Profile::Firefox152, Profile::Safari26, Profile::OkHttp5] {
            let emu_h2 = Emulation::builder()
                .profile(profile)
                .http2(true)
                .build()
                .into_emulation();
            assert!(
                !emu_h2
                    .http2_options
                    .expect("http2=true 应包含 http2_options")
                    .chromium_request_priority,
                "非 Chrome 档案 {profile:?} 不得默认开启 chromium_request_priority"
            );

            let emu_h1 = Emulation::builder()
                .profile(profile)
                .http2(false)
                .build()
                .into_emulation();
            assert!(emu_h1.http2_options.is_none());
            let tls_h1 = emu_h1.tls_options.expect("应保留 TLS 配置");
            assert_eq!(
                tls_h1.alpn_protocols.as_deref(),
                Some(&[AlpnProtocol::HTTP1][..])
            );
            assert!(tls_h1.alps_protocols.is_none());
        }
    }
}
