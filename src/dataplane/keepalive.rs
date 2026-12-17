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

/// Upper bound on candidates tried within a single tick. On failure the loop
/// advances immediately to the next candidate instead of waiting a whole
/// interval before discovering that a target is dead; the cap keeps the probe
/// burst (and its load on the proxy) bounded.
const MAX_PROBES_PER_TICK: usize = 4;

/// Environment variable overriding the keepalive CONNECT target.
pub const ENV_AUTHORITY: &str = "ZTA_KEEPALIVE_AUTHORITY";
/// Environment variable adding known-reachable authority candidate(s) ahead of
/// the auto-discovered ones. Comma-separated; entries are prepended in order.
/// Unlike [`ENV_AUTHORITY`] this does NOT replace the list: a failing fallback
/// simply rotates through to the remaining candidates.
pub const ENV_FALLBACK_AUTHORITY: &str = "ZTA_KEEPALIVE_FALLBACK_AUTHORITY";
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

/// Builds the ordered candidate list for the keepalive probe.
///
/// Normally `authorities` (from the steering config) is used as-is. When
/// [`ENV_FALLBACK_AUTHORITY`] is set, its comma-separated entries are
/// **prepended** so an idle client probes a known-reachable target first and
/// reliably refreshes its posture-cookie session. Fallback entries are ordinary
/// candidates: if one fails, the rotator advances to the next candidate rather
/// than sticking to it. [`ENV_AUTHORITY`] remains a hard single-target override
/// for backwards compatibility and takes precedence over the fallback.
fn assemble_candidates(
    authorities: Vec<String>,
    override_authority: Option<String>,
    fallback_authority: Option<String>,
) -> Vec<String> {
    if let Some(v) = override_authority {
        let v = v.trim();
        if !v.is_empty() {
            return vec![v.to_string()];
        }
    }
    let mut out: Vec<String> = Vec::new();
    if let Some(v) = fallback_authority {
        for entry in v.split(',') {
            let entry = entry.trim();
            if !entry.is_empty() && !out.iter().any(|a| a == entry) {
                out.push(entry.to_string());
            }
        }
    }
    for a in authorities {
        if !out.iter().any(|x| x == &a) {
            out.push(a);
        }
    }
    out
}

/// Round-robin cursor over the validated CONNECT candidates.
///
/// A failed probe advances to the next candidate so a single target that the
/// proxy refuses (e.g. a perpetual `403 compliance_issue`) cannot silently
/// disable session renewal for the process lifetime. A successful probe pins
/// the cursor to the healthy target, so once a good candidate is found the
/// loop keeps using it instead of wandering across the list each tick.
#[derive(Debug, Clone)]
struct CandidateRotator {
    candidates: Vec<String>,
    index: usize,
    pinned: Option<usize>,
}

impl CandidateRotator {
    fn new(candidates: Vec<String>) -> Option<Self> {
        if candidates.is_empty() {
            None
        } else {
            Some(Self {
                candidates,
                index: 0,
                pinned: None,
            })
        }
    }

    /// Candidate to probe on the next tick.
    fn next(&self) -> &str {
        &self.candidates[self.index]
    }

    /// Keep using the target that just worked.
    fn on_success(&mut self) {
        self.pinned = Some(self.index);
    }

    /// Advance past a failing target. A pinned target that starts failing is
    /// unpinned first so the loop does not keep retrying it forever.
    fn on_failure(&mut self) {
        if self.pinned == Some(self.index) {
            self.pinned = None;
        }
        self.index = (self.index + 1) % self.candidates.len();
    }
}

/// Spawns the background keepalive task. `authorities` is the ordered candidate
/// list from the steering config (see `RouteMatcher::keepalive_authorities`);
/// the loop does nothing when it is empty or when explicitly disabled via env.
///
/// `ZTA_KEEPALIVE_AUTHORITY`, when set, still overrides the whole list with a
/// single pinned target. That is the historical escape hatch. For a known-good
/// target that participates in rotation instead, set
/// `ZTA_KEEPALIVE_FALLBACK_AUTHORITY` (comma-separated): it is prepended to the
/// candidate list so an idle client probes it first.
pub fn spawn(mux: Arc<MuxSet>, authorities: Vec<String>) {
    if std::env::var(ENV_DISABLE).map(|v| v == "1").unwrap_or(false) {
        tracing::info!("Session keepalive disabled via {ENV_DISABLE}=1");
        return;
    }
    let raw_candidates = assemble_candidates(
        authorities,
        std::env::var(ENV_AUTHORITY).ok(),
        std::env::var(ENV_FALLBACK_AUTHORITY).ok(),
    );
    if raw_candidates.is_empty() {
        tracing::info!("Session keepalive not started: no FQDN include in steering config to probe");
        return;
    }

    let mut normalized: Vec<String> = Vec::new();
    for raw in &raw_candidates {
        match normalize_authority(raw) {
            Some(a) if !normalized.contains(&a) => normalized.push(a),
            Some(_) => {}
            None => tracing::warn!("keepalive: ignoring invalid authority {raw:?}"),
        }
    }
    let Some(mut rotator) = CandidateRotator::new(normalized) else {
        tracing::info!("Session keepalive not started: no usable CONNECT target after normalization");
        return;
    };

    let interval_secs = std::env::var(ENV_INTERVAL_SECS)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|s| *s >= 30)
        .unwrap_or(DEFAULT_INTERVAL_SECS);

    tracing::info!(
        "Session keepalive started: CONNECT {} ({} candidate(s)) every {}s to refresh the posture-cookie session",
        rotator.next(),
        rotator.candidates.len(),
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
            // Try up to MAX_PROBES_PER_TICK candidates in this tick, stopping at
            // the first 200. This is what turns a permanently-refused first
            // FQDN from a silent, process-lifetime outage into a one-off failed
            // probe: the healthy sibling is found within seconds, not after
            // sleeping through another interval.
            let mut refreshed = false;
            for _ in 0..MAX_PROBES_PER_TICK {
                let authority = rotator.next().to_string();
                match mux.default_mux().open_tcp_tunnel(&authority, None).await {
                    Ok(_stream) => {
                        // Dropping the tunnel immediately is intentional: the 200
                        // response already carried a fresh posture-cookie, which
                        // proxy_cookies captured and persisted for future requests.
                        //
                        // A refreshed session invalidates every cached block verdict:
                        // they were all decided against the previous posture state.
                        crate::dataplane::verdict_cache::clear();
                        rotator.on_success();
                        tracing::debug!("keepalive: session refreshed via {authority}");
                        refreshed = true;
                        break;
                    }
                    Err(e) => {
                        rotator.on_failure();
                        tracing::warn!(
                            "keepalive: CONNECT {authority} failed: {e:#}; rotating to {}",
                            rotator.next()
                        );
                    }
                }
            }
            if !refreshed {
                tracing::warn!(
                    "keepalive: all {} probed candidate(s) failed this tick; next tick starts at {}",
                    MAX_PROBES_PER_TICK.min(rotator.candidates.len()),
                    rotator.next()
                );
            }
        }
    });
}

/// Turns a keepalive target into a valid `host:port` CONNECT authority.
///
/// Rules:
/// - `host` / `host:port` are accepted; an **explicit port is preserved**
///   (the old implementation discarded it and forced `:443`).
/// - A full URL is parsed: scheme, path, query and fragment are stripped and
///   the URL port is used (default `443` for https, `80` for http). The old
///   implementation appended `:443` to the whole URL, producing an authority
///   that could not be sent.
/// - Bare IPv6 literals are bracketed; bracketed IPv6 with a port is preserved.
/// - Empty strings and URL fragments that leave no host are rejected rather
///   than emitted as a malformed authority.
fn normalize_authority(raw: &str) -> Option<String> {
    let mut text = raw.trim();
    if text.is_empty() {
        return None;
    }

    // Strip an optional URL scheme, remembering its default port.
    let default_port: u16 = if let Some(rest) = text.strip_prefix("https://") {
        text = rest;
        443
    } else if let Some(rest) = text.strip_prefix("http://") {
        text = rest;
        80
    } else {
        443
    };

    // Cut path / query / fragment. A bare host:port has none of these.
    let end = text
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(text.len());
    text = &text[..end];
    if text.is_empty() {
        return None;
    }

    // Bracketed IPv6, e.g. "[::1]" or "[::1]:8443".
    let (host, port): (String, u16) = if text.starts_with('[') {
        let close = text.find(']')?;
        let host = &text[1..close];
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let rest = &text[close + 1..];
        let port = if rest.is_empty() {
            default_port
        } else if let Some(p) = rest.strip_prefix(':') {
            if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            p.parse::<u16>().ok()?
        } else {
            return None;
        };
        (format!("[{host}]"), port)
    } else {
        // Count colons to distinguish host:port from a bare IPv6 literal.
        let colons = text.matches(':').count();
        if colons > 1 {
            // Bare IPv6 literal -> bracket it; the old code left it unbracketed.
            if text.parse::<std::net::Ipv6Addr>().is_err() {
                return None;
            }
            (format!("[{text}]"), default_port)
        } else if colons == 1 {
            let (h, p) = text.rsplit_once(':')?;
            if h.is_empty() || p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            (h.to_string(), p.parse::<u16>().ok()?)
        } else {
            (text.to_string(), default_port)
        }
    };

    if port == 0 {
        return None;
    }
    Some(format!("{host}:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_assemble_candidates_fallback_prepended_and_deduped() {
        let list = assemble_candidates(
            vec!["acsfwa-dev:443".to_string(), "xl.co.id:443".to_string()],
            None,
            Some("10.51.115.34:443, acsfwa-dev:443".to_string()),
        );
        // Fallback first, duplicate suppressed, auto candidates follow in order.
        assert_eq!(
            list,
            vec![
                "10.51.115.34:443".to_string(),
                "acsfwa-dev:443".to_string(),
                "xl.co.id:443".to_string(),
            ]
        );
    }

    #[test]
    fn test_assemble_candidates_override_wins_over_fallback() {
        let list = assemble_candidates(
            vec!["auto:443".to_string()],
            Some("pinned:443".to_string()),
            Some("10.51.115.34:443".to_string()),
        );
        // ENV_AUTHORITY remains a hard single-target override.
        assert_eq!(list, vec!["pinned:443".to_string()]);
    }

    #[test]
    fn test_assemble_candidates_empty_fallback_is_noop() {
        let auto = vec!["auto:443".to_string(), "second:443".to_string()];
        assert_eq!(assemble_candidates(auto.clone(), None, None), auto);
        assert_eq!(
            assemble_candidates(auto.clone(), None, Some("  ,, ".to_string())),
            auto
        );
        assert_eq!(
            assemble_candidates(auto.clone(), Some("  ".to_string()), None),
            auto
        );
    }

    #[test]
    fn test_normalize_authority_bare_host_and_explicit_port() {
        assert_eq!(
            normalize_authority("xl.co.id").as_deref(),
            Some("xl.co.id:443")
        );
        // Explicit port is now respected instead of being forced to 443.
        assert_eq!(
            normalize_authority("xl.co.id:8443").as_deref(),
            Some("xl.co.id:8443")
        );
        assert_eq!(
            normalize_authority("10.51.115.34:443").as_deref(),
            Some("10.51.115.34:443")
        );
        assert_eq!(normalize_authority("").as_deref(), None);
        assert_eq!(normalize_authority("  ").as_deref(), None);
        assert_eq!(normalize_authority("host:").as_deref(), None);
        assert_eq!(normalize_authority("host:abc").as_deref(), None);
    }

    #[test]
    fn test_normalize_authority_url() {
        // The exact URL that used to become an illegal authority.
        assert_eq!(
            normalize_authority("http://10.51.115.34:443/portal-web/").as_deref(),
            Some("10.51.115.34:443")
        );
        assert_eq!(
            normalize_authority("https://git.example.corp/x?y=1#z").as_deref(),
            Some("git.example.corp:443")
        );
        // http URL with no explicit port defaults to 80, not 443.
        assert_eq!(
            normalize_authority("http://xl.co.id/portal").as_deref(),
            Some("xl.co.id:80")
        );
        // Query-only URL leaves a host.
        assert_eq!(
            normalize_authority("xl.co.id?x=1").as_deref(),
            Some("xl.co.id:443")
        );
        // Scheme with no host is rejected.
        assert_eq!(normalize_authority("https:///path").as_deref(), None);
    }

    #[test]
    fn test_normalize_authority_ipv6() {
        assert_eq!(
            normalize_authority("[::1]").as_deref(),
            Some("[::1]:443")
        );
        assert_eq!(
            normalize_authority("[2001:db8::5]:8443").as_deref(),
            Some("[2001:db8::5]:8443")
        );
        assert_eq!(
            normalize_authority("2001:db8::5").as_deref(),
            Some("[2001:db8::5]:443")
        );
    }

    /// Simulates the documented failure mode: the first exact FQDN returns
    /// 403 forever, the second returns 200. The loop must rotate away from
    /// the failing target and then stay on the healthy one.
    #[test]
    fn test_rotator_first_403_second_200() {
        let mut rotator = CandidateRotator::new(vec![
            "acsfwa-dev.intra.excelcom.co.id:443".to_string(),
            "acsfwa.intra.excelcom.co.id:443".to_string(),
        ])
        .unwrap();

        // Tick 1: first target refused with 403 -> rotate.
        assert_eq!(
            rotator.next(),
            "acsfwa-dev.intra.excelcom.co.id:443"
        );
        rotator.on_failure();
        assert_eq!(rotator.next(), "acsfwa.intra.excelcom.co.id:443");

        // Tick 2: second target returns 200 -> pin to it.
        rotator.on_success();
        assert_eq!(rotator.next(), "acsfwa.intra.excelcom.co.id:443");

        // Tick 3: keep using the healthy target.
        rotator.on_success();
        assert_eq!(rotator.next(), "acsfwa.intra.excelcom.co.id:443");
    }

    #[test]
    fn test_rotator_pinned_target_failure_unpins() {
        let mut rotator = CandidateRotator::new(vec![
            "a:443".to_string(),
            "b:443".to_string(),
            "c:443".to_string(),
        ])
        .unwrap();
        rotator.on_success(); // pin a
        assert_eq!(rotator.next(), "a:443");
        rotator.on_failure(); // a now fails -> unpin, advance
        assert_eq!(rotator.next(), "b:443");
        rotator.on_failure();
        assert_eq!(rotator.next(), "c:443");
        rotator.on_failure(); // wrap around
        assert_eq!(rotator.next(), "a:443");
    }

    #[test]
    fn test_rotator_single_candidate() {
        let mut rotator = CandidateRotator::new(vec!["only:443".to_string()]).unwrap();
        rotator.on_failure();
        assert_eq!(rotator.next(), "only:443");
        assert!(CandidateRotator::new(vec![]).is_none());
    }
}
