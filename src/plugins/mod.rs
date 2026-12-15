pub mod acidex;

pub use acidex::{AcidexPayload, OsProfile};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use std::net::SocketAddr;

#[derive(Debug, Clone)]
pub struct FlowInfo {
    pub src_addr: Option<SocketAddr>,
    pub dst_host: String,
    pub dst_port: u16,
}

pub trait FlowMetadataProvider: Send + Sync {
    fn append_headers(&self, flow: &FlowInfo, headers: &mut HeaderMap);
}

#[derive(Debug, Clone, Default)]
pub struct DefaultAcidexProvider {
    pub payload: AcidexPayload,
}

impl DefaultAcidexProvider {
    pub fn new() -> Self {
        Self {
            payload: AcidexPayload::default(),
        }
    }

    pub fn with_profile(profile: OsProfile) -> Self {
        Self {
            payload: AcidexPayload::with_profile(profile),
        }
    }
}

/// Best-effort detection of the machine's primary private IPv4 address
/// (used for the `x-acidex-network-private-ip` telemetry header).
fn local_private_ip() -> Option<String> {
    static CACHE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
            s.connect("8.8.8.8:80").ok()?;
            Some(s.local_addr().ok()?.ip().to_string())
        })
        .clone()
}

impl FlowMetadataProvider for DefaultAcidexProvider {
    fn append_headers(&self, _flow: &FlowInfo, headers: &mut HeaderMap) {
        let h = &self.payload.acidex;
        // `HeaderValue::from_str` only accepts visible ASCII, so a real
        // `Win32_OperatingSystem.Caption` on a Chinese Windows install ships as
        // GBK/UTF-8 bytes and silently vanished from the wire entirely -- the
        // header was simply not sent, which is worse than sending a transliterated
        // one. HTTP header values are ASCII by definition, so non-ASCII is folded
        // down rather than dropped.
        let ascii = |v: &str| -> String {
            v.chars()
                .map(|c| if c.is_ascii() && !c.is_ascii_control() { c } else { ' ' })
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        };
        let mut insert_str = |k: &'static str, v: &str| {
            let name = HeaderName::from_static(k);
            let value = ascii(v);
            if value.is_empty() {
                return;
            }
            if let Ok(val) = HeaderValue::from_str(&value) {
                headers.insert(name, val);
            } else {
                tracing::warn!("dropping unencodable header {k}: {}", value.len());
            }
        };

        insert_str("x-acidex-client-name", &h.client.name);
        insert_str("x-acidex-client-version", &h.client.version);
        insert_str("x-acidex-client-platform", &h.client.platform);
        insert_str("x-acidex-client-global-udid", &h.client.global_udid);
        insert_str("x-acidex-client-te-machine-id", &h.system.udid);
        insert_str("x-acidex-os-name", &h.os.name);
        insert_str("x-acidex-os-version", &h.os.version);
        insert_str("x-acidex-os-arch", &h.os.arch);
        insert_str("x-acidex-os-platform", &h.os.platform);
        insert_str("x-acidex-os-sub-platform", &h.os.platform);
        insert_str("x-acidex-system-hostname", &h.system.hostname);
        insert_str("x-acidex-system-vendor", &h.system.hardware_vendor);
        insert_str("x-acidex-system-model", &h.system.hardware_model);
        insert_str("x-acidex-system-serial", &h.system.hardware_serial);
        insert_str("x-acidex-user-logon-user-count", "1");
        if let Some(ip) = local_private_ip() {
            insert_str("x-acidex-network-private-ip", &ip);
        }
        // `x-zta-network-fingerprints-matched` used to be sent as a hardcoded
        // "false". That is not a neutral default: it *affirmatively* tells the
        // proxy the network fingerprint does not match, which is a different
        // claim from having no opinion.
        //
        // Neither side actually has fingerprint data to match against -- the
        // official enrollment's `ztnaConfig` has no `network_fingerprints` key
        // at all, and ours deserialises to `None` -- so "false" was never
        // derived from anything. A `false` here can plausibly cost us the same
        // tunnel the official client is granted, and omitting the header lets
        // the proxy fall back to its own evaluation instead of deferring to a
        // value we made up.
        //
        // Restore this only alongside real fingerprint comparison, i.e. when
        // `config::schema::ZtnaConfig::network_fingerprints` is `Some(_)`.
    }
}
