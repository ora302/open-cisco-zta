//! Periodic session keepalive for proxy-only mode.
//!
//! The Cisco ZTNA proxy evaluates "device online" from a posture-cookie session with a
//! TTL of roughly 15 minutes. Every successful CONNECT response carries a fresh
//! posture-cookie (JWE, ~24 h rolling validity), which `proxy_cookies` captures and
//! echoes back on subsequent requests. This module opens a lightweight CONNECT tunnel
//! on a fixed interval so the session stays renewed even when no user traffic flows —
//! without it, an idle client silently goes "offline" after ~15 minutes and every
//! further CONNECT is rejected (403 compliance_issue, then 502) until the official
//! agent re-establishes a session.

use std::sync::Arc;
use std::time::Duration;

use crate::dataplane::steering::MuxSet;

/// Default refresh interval (well below the ~15 min server-side session TTL).
pub const DEFAULT_INTERVAL_SECS: u64 = 600;

/// Environment variable overriding the keepalive CONNECT target.
pub const ENV_AUTHORITY: &str = "ZTA_KEEPALIVE_AUTHORITY";
/// Environment variable overriding the keepalive interval in seconds.
pub const ENV_INTERVAL_SECS: &str = "ZTA_KEEPALIVE_SECS";
/// Set to `1` to disable the keepalive loop entirely.
pub const ENV_DISABLE: &str = "ZTA_KEEPALIVE_DISABLE";

/// Ask the keepalive loop to refresh right away instead of waiting for the
/// next tick. A network change kills the proxy-side session that the posture
/// cookie is bound to, so the refresh cannot wait up to a full interval.
pub fn trigger() {
    wake().notify_one();
}

fn wake() -> &'static tokio::sync::Notify {
    static WAKE: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    WAKE.get_or_init(tokio::sync::Notify::new)
}

/// Spawns the background keepalive task. `authority` is the sampled target from the
/// steering config (see `RouteMatcher::keepalive_authority`); the loop does nothing if
/// it is `None` (no FQDN includes configured) or when explicitly disabled via env.
pub fn spawn(mux: Arc<MuxSet>, authority: Option<String>) {
    if std::env::var(ENV_DISABLE).map(|v| v == "1").unwrap_or(false) {
        tracing::info!("Session keepalive disabled via {ENV_DISABLE}=1");
        return;
    }
    let authority = std::env::var(ENV_AUTHORITY)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .or(authority);
    let Some(authority) = authority else {
        tracing::info!("Session keepalive not started: no FQDN include in steering config to probe");
        return;
    };
    let authority = normalize_authority(&authority);
    let Some(authority) = authority else {
        tracing::info!("Session keepalive not started: no usable FQDN include target");
        return;
    };

    let interval_secs = std::env::var(ENV_INTERVAL_SECS)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|s| *s >= 30)
        .unwrap_or(DEFAULT_INTERVAL_SECS);

    tracing::info!(
        "Session keepalive started: CONNECT {} every {}s to refresh the posture-cookie session",
        authority,
        interval_secs
    );

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick fires immediately: establish a fresh session right at startup.
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                _ = wake().notified() => {
                    tracing::info!("keepalive: network change detected, refreshing session now");
                }
            }
            match mux.default_mux().open_tcp_tunnel(&authority, None).await {
                Ok(_stream) => {
                    // Dropping the tunnel immediately is intentional: the 200 response
                    // already carried a fresh posture-cookie, which proxy_cookies
                    // captured and persisted for all future requests.
                    //
                    // A refreshed session invalidates every cached block verdict:
                    // they were all decided against the previous posture state.
                    crate::dataplane::verdict_cache::clear();
                    tracing::debug!("keepalive: session refreshed via {authority}");
                }
                Err(e) => {
                    tracing::warn!("keepalive: CONNECT {authority} failed: {e:#}");
                }
            }
        }
    });
}

/// Strips ports and normalizes wildcard patterns into a concrete authority usable for
/// a CONNECT request (`host:443`).
fn normalize_authority(raw: &str) -> Option<String> {
    let mut host = raw.trim().to_string();
    if let Some((h, _port)) = host.rsplit_once(':') {
        // Only strip when the suffix is numeric (avoid mangling bare IPv6, which we
        // do not support as keepalive targets anyway).
        if h.rsplit_once(':').is_none() && _port.chars().all(|c| c.is_ascii_digit()) {
            host = h.to_string();
        }
    }
    if host.is_empty() {
        return None;
    }
    Some(format!("{host}:443"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_authority() {
        assert_eq!(
            normalize_authority("xl.co.id").as_deref(),
            Some("xl.co.id:443")
        );
        assert_eq!(
            normalize_authority("xl.co.id:8443").as_deref(),
            Some("xl.co.id:443")
        );
        assert_eq!(normalize_authority("").as_deref(), None);
        assert_eq!(normalize_authority("  ").as_deref(), None);
    }
}
