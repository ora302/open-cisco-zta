//! Short-lived cache of block verdicts, modelled on the official agent.
//!
//! The official client does not re-ask the service about a destination it has
//! just been told is blocked: `AppSocketTransport::OnNewCachedVerdict` handles
//! the cached case, driven by `verdict_cache_scope` (`global` / `process`) and
//! `verdict_cache_interval`, and a hit can trigger `handleBypass` /
//! "attempting migration due to bypass".
//!
//! Without it, every attempt at a blocked destination pays the full server
//! round trip. Measured on this host, that is not cheap: the first CONNECT is
//! silently dropped for 12s, the replay waits another ~24s, and only then comes
//! the `403` — a 36s stall for an answer that cannot change inside a minute.
//!
//! Scope of this cache is deliberately narrow:
//!
//! * **Only `authored` verdicts are cached** — `403` and `404`-class answers the
//!   service made a decision about. Transport failures, `502`/`503`/`504` and
//!   `407` are never cached; those are exactly the cases where retrying is the
//!   correct move.
//! * **Keyed by authority** (`host:port`) like the official `process` scope.
//! * **Bounded TTL, and any successful CONNECT clears the entry**, so a posture
//!   fix (the thing that actually resolves `compliance_issue`) takes effect on
//!   the next attempt rather than waiting out the TTL.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Default TTL. The official default is not observable from the strings, but
/// the posture-cookie session it guards lives ~15 minutes and the server's own
/// "device online" verdict is refreshed on a similar cadence, so a minute is
/// conservative: long enough to stop the 36s stall repeating, short enough that
/// a fixed posture is picked up quickly.
pub const DEFAULT_TTL_SECS: u64 = 60;
/// Env var overriding the TTL; `0` disables the cache entirely.
pub const ENV_TTL_SECS: &str = "ZTA_BLOCK_VERDICT_TTL_SECS";

/// A cached refusal for one authority.
#[derive(Debug, Clone)]
pub struct CachedVerdict {
    pub status: u16,
    pub reason: String,
    pub stored_at: Instant,
}

static CACHE: OnceLock<Mutex<HashMap<String, CachedVerdict>>> = OnceLock::new();

fn cache() -> &'static Mutex<HashMap<String, CachedVerdict>> {
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn ttl() -> Duration {
    let secs = std::env::var(ENV_TTL_SECS)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_TTL_SECS);
    Duration::from_secs(secs)
}

/// `true` when a status is a decision worth remembering. Everything else is
/// transient by definition and must be retried.
pub fn is_cacheable_status(status: u16) -> bool {
    matches!(status, 403 | 404)
}

/// Looks up a still-valid verdict. `None` when absent, expired, or disabled.
pub fn lookup(authority: &str) -> Option<CachedVerdict> {
    let ttl = ttl();
    if ttl.is_zero() {
        return None;
    }
    let mut guard = cache().lock().ok()?;
    let verdict = guard.get(authority)?.clone();
    if verdict.stored_at.elapsed() >= ttl {
        guard.remove(authority);
        return None;
    }
    Some(verdict)
}

/// Stores a refusal. No-op for transient statuses and when disabled.
pub fn store(authority: &str, status: u16, reason: impl Into<String>) {
    if !is_cacheable_status(status) {
        return;
    }
    let ttl = ttl();
    if ttl.is_zero() {
        return;
    }
    if let Ok(mut guard) = cache().lock() {
        // Bound the map: a long session can otherwise accumulate one entry per
        // destination ever refused. Expiry sweeps first; if that is not enough,
        // drop arbitrary entries rather than grow without limit.
        if guard.len() >= 256 {
            guard.retain(|_, v| v.stored_at.elapsed() < ttl);
            if guard.len() >= 256 {
                guard.clear();
            }
        }
        guard.insert(
            authority.to_string(),
            CachedVerdict {
                status,
                reason: reason.into(),
                stored_at: Instant::now(),
            },
        );
    }
}

/// Drops the entry for one authority. Called on every successful tunnel, so a
/// fixed posture is not shadowed by a stale refusal.
pub fn invalidate(authority: &str) {
    if let Ok(mut guard) = cache().lock() {
        guard.remove(authority);
    }
}

/// Drops every entry. Used when the posture session is re-established (a fresh
/// keepalive success, a re-auth, or a network change) — the premise of every
/// cached refusal has changed with it.
pub fn clear() {
    if let Ok(mut guard) = cache().lock() {
        guard.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_ttl<T>(secs: u64, f: impl FnOnce() -> T) -> T {
        // Tests share the process env; serialise through the cache lock by
        // clearing between cases instead of relying on ordering.
        std::env::set_var(ENV_TTL_SECS, secs.to_string());
        clear();
        let out = f();
        clear();
        std::env::remove_var(ENV_TTL_SECS);
        out
    }

    #[test]
    fn only_decision_statuses_are_cacheable() {
        assert!(is_cacheable_status(403));
        assert!(is_cacheable_status(404));
        // The whole point: these must always be retried.
        for transient in [0, 200, 407, 502, 503, 504] {
            assert!(!is_cacheable_status(transient), "{transient} must retry");
        }
    }

    #[test]
    fn a_stored_refusal_is_returned_within_the_ttl() {
        with_ttl(60, || {
            store("app.corp:443", 403, "compliance_issue");
            let hit = lookup("app.corp:443").expect("hit");
            assert_eq!(hit.status, 403);
            assert_eq!(hit.reason, "compliance_issue");
        });
    }

    #[test]
    fn transient_statuses_are_never_stored() {
        with_ttl(60, || {
            store("app.corp:443", 503, "upstream");
            assert!(lookup("app.corp:443").is_none());
        });
    }

    #[test]
    fn ttl_zero_disables_the_cache() {
        with_ttl(0, || {
            store("app.corp:443", 403, "x");
            assert!(lookup("app.corp:443").is_none());
        });
    }

    #[test]
    fn a_success_invalidates_only_that_authority() {
        with_ttl(60, || {
            store("a:443", 403, "x");
            store("b:443", 403, "y");
            invalidate("a:443");
            assert!(lookup("a:443").is_none());
            assert!(lookup("b:443").is_some());
        });
    }

    #[test]
    fn clearing_drops_everything() {
        with_ttl(60, || {
            store("a:443", 403, "x");
            clear();
            assert!(lookup("a:443").is_none());
        });
    }
}
