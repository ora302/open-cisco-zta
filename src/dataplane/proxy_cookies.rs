//! Minimal per-host HTTP cookie store for the ZTNA data-plane proxy.
//!
//! The Cisco ZTNA proxy issues a `posture-cookie` (an encrypted JWE) via
//! `Set-Cookie` on successful CONNECT responses. The official client stores
//! these cookies per proxy host and echoes them back on subsequent CONNECT
//! requests (`HttpCookieStore`). Replicating that behavior keeps the proxy
//! session / posture acknowledgement attached to our own flows, which is
//! required for the server to keep treating the device as online.
//!
//! Storage: a small JSON file in the config directory so a restarted client
//! resumes its previous proxy session instead of starting cookie-less.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use http::header::{HeaderMap, SET_COOKIE};

const COOKIE_FILE: &str = "proxy_cookies.json";

/// Cookies without `Max-Age`/`Expires` are treated as 45-minute sessions.
const DEFAULT_TTL_SECS: u64 = 45 * 60;
/// No cookie may live longer than 24 hours from the moment it is parsed.
const MAX_TTL_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct StoredCookie {
    name: String,
    value: String,
    /// Unix epoch seconds after which the cookie must not be sent (0 = legacy
    /// session cookie loaded from an old file; resolved against file mtime).
    #[serde(default)]
    expires: u64,
}

type Store = BTreeMap<String, Vec<StoredCookie>>;

static STORE: OnceLock<RwLock<Store>> = OnceLock::new();
static BASE_DIR: OnceLock<PathBuf> = OnceLock::new();

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn store() -> &'static RwLock<Store> {
    STORE.get_or_init(|| {
        let mut map = Store::new();
        if let Some(dir) = BASE_DIR.get() {
            let path = dir.join(COOKIE_FILE);
            let now = now_epoch();
            if let Ok(text) = fs::read_to_string(&path) {
                let issued_at = fs::metadata(&path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(now);
                if let Ok(parsed) = serde_json::from_str::<Store>(&text) {
                    map = normalize_loaded(parsed, issued_at, now);
                }
            }
        }
        RwLock::new(map)
    })
}

/// Load any persisted cookies and pin the persistence directory.
pub fn init(base_dir: &Path) {
    let _ = BASE_DIR.set(base_dir.to_path_buf());
    let _ = store();
}

fn persist_locked(map: &Store) {
    let Some(dir) = BASE_DIR.get() else { return };
    if let Ok(json) = serde_json::to_string(map) {
        let _ = crate::config::write_private(&dir.join(COOKIE_FILE), json.as_bytes());
    }
}

/// Parse an IMF-fixdate (RFC 1123) timestamp such as
/// `Fri, 04 Dec 2026 09:31:32 GMT` into Unix epoch seconds.
fn parse_http_date_utc(s: &str) -> Option<u64> {
    // Formats: "Fri, 04 Dec 2026 09:31:32 GMT" (day-of-week and optional seconds).
    let body = s.trim().strip_suffix(" GMT").unwrap_or(s.trim());
    let body = body.split_once(", ").map(|(_, rest)| rest).unwrap_or(body);
    let mut it = body.split_whitespace();
    let day: u32 = it.next()?.parse().ok()?;
    let mon = it.next()?;
    let year: i64 = it.next()?.parse().ok()?;
    let hms = it.next()?;
    let mut hms_it = hms.split(':');
    let hour: u64 = hms_it.next()?.parse().ok()?;
    let min: u64 = hms_it.next()?.parse().ok()?;
    let sec: u64 = hms_it.next().and_then(|v| v.parse().ok()).unwrap_or(0);

    let month = match mon.trim_end_matches('.').to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };

    // Days-from-civil algorithm (Howard Hinnant) for UTC.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days as u64 * 86400 + hour * 3600 + min * 60 + sec;
    Some(secs)
}

#[derive(Debug)]
enum ParsedSetCookie {
    Set(StoredCookie),
    Delete(String),
}

/// Parse a `Set-Cookie` value into either a store action or a deletion.
///
/// Precedence and limits:
///   * `Max-Age` wins over `Expires`;
///   * `Max-Age <= 0` deletes the cookie immediately;
///   * a past `Expires` also deletes it;
///   * with neither attribute the cookie gets a 45-minute TTL;
///   * every expiry is capped at 24 hours from `now`.
fn parse_set_cookie(raw: &str, now: u64) -> Option<ParsedSetCookie> {
    let mut parts = raw.split(';');
    let pair = parts.next()?.trim();
    let (name, value) = pair.split_once('=')?;
    let name = name.trim().to_string();
    let value = value.trim().to_string();
    if name.is_empty() {
        return None;
    }

    let mut max_age: Option<i64> = None;
    let mut expires_attr: Option<u64> = None;
    for attr in parts {
        let attr = attr.trim();
        let Some((key, val)) = attr.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.eq_ignore_ascii_case("max-age") {
            if let Ok(age) = val.trim().trim_matches('"').parse::<i64>() {
                max_age = Some(age);
            }
        } else if key.eq_ignore_ascii_case("expires") {
            if let Some(t) = parse_http_date_utc(val) {
                expires_attr = Some(t);
            }
        }
    }

    let expires = if let Some(age) = max_age {
        if age <= 0 {
            return Some(ParsedSetCookie::Delete(name));
        }
        now.saturating_add((age as u64).min(MAX_TTL_SECS))
    } else if let Some(t) = expires_attr {
        if t <= now {
            return Some(ParsedSetCookie::Delete(name));
        }
        t.min(now.saturating_add(MAX_TTL_SECS))
    } else {
        now.saturating_add(DEFAULT_TTL_SECS)
    };

    // An empty value is a deletion even if the attributes were not explicit.
    if value.is_empty() {
        return Some(ParsedSetCookie::Delete(name));
    }

    Some(ParsedSetCookie::Set(StoredCookie {
        name,
        value,
        expires,
    }))
}

/// Apply one `Set-Cookie` to a bucket, removing same-name and expired entries.
/// Returns true when the bucket changed and should be persisted.
fn apply_captured(bucket: &mut Vec<StoredCookie>, raw: &str, now: u64) -> bool {
    let Some(parsed) = parse_set_cookie(raw, now) else {
        return false;
    };
    let before = bucket.clone();
    match parsed {
        ParsedSetCookie::Delete(name) => {
            bucket.retain(|c| c.name != name && c.expires > now);
        }
        ParsedSetCookie::Set(cookie) => {
            bucket.retain(|c| c.name != cookie.name && c.expires > now);
            bucket.push(cookie);
        }
    }
    *bucket != before
}

/// Record every `Set-Cookie` returned by the proxy for `host`.
pub fn capture(host: &str, headers: &HeaderMap) {
    let mut changed = false;
    let now = now_epoch();
    {
        let mut guard = match store().write() {
            Ok(g) => g,
            Err(_) => return,
        };
        let bucket = guard.entry(host.to_string()).or_default();
        for raw in headers.get_all(SET_COOKIE) {
            let Ok(raw) = raw.to_str() else { continue };
            if apply_captured(bucket, raw, now) {
                changed = true;
            }
        }
        if changed {
            persist_locked(&guard);
        }
    }
}

/// Serialize the live cookies of a bucket. Expired entries are never sent.
fn live_cookie_header(bucket: &[StoredCookie], now: u64) -> Option<String> {
    let live: Vec<String> = bucket
        .iter()
        .filter(|c| c.expires > now)
        .map(|c| format!("{}={}", c.name, c.value))
        .collect();
    if live.is_empty() {
        None
    } else {
        Some(live.join("; "))
    }
}

/// A legacy session cookie (`expires == 0`) is anchored to the cookie file's
/// mtime: it gets the default TTL from then, never an unlimited lifetime.
fn normalize_loaded(map: Store, issued_at: u64, now: u64) -> Store {
    let mut out = Store::new();
    for (host, cookies) in map {
        let mut kept = Vec::new();
        for mut cookie in cookies {
            if cookie.expires == 0 {
                cookie.expires = issued_at.saturating_add(DEFAULT_TTL_SECS);
            }
            if cookie.expires > now {
                kept.push(cookie);
            }
        }
        if !kept.is_empty() {
            out.insert(host, kept);
        }
    }
    out
}

/// The `Cookie` header value to echo for `host`, if any live cookies exist.
pub fn cookie_header(host: &str) -> Option<String> {
    let now = now_epoch();
    let guard = store().read().ok()?;
    let bucket = guard.get(host)?;
    live_cookie_header(bucket, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000; // 2027-01-15T08:00:00Z

    fn parsed(raw: &str) -> ParsedSetCookie {
        parse_set_cookie(raw, NOW).expect("cookie should parse")
    }

    fn stored(raw: &str) -> StoredCookie {
        match parsed(raw) {
            ParsedSetCookie::Set(cookie) => cookie,
            ParsedSetCookie::Delete(name) => panic!("expected Set for {name}, got Delete"),
        }
    }

    #[test]
    fn test_parse_set_cookie_posture() {
        let raw = "posture-cookie=value; Expires=Fri, 04 Dec 2026 09:31:32 GMT; Path=/; Secure";
        // 2026-12-04 is in the past relative to NOW, so this deletes.
        match parsed(raw) {
            ParsedSetCookie::Delete(name) => assert_eq!(name, "posture-cookie"),
            ParsedSetCookie::Set(_) => panic!("expired cookie must delete"),
        }
    }

    #[test]
    fn test_parse_http_date() {
        let t = parse_http_date_utc("Fri, 04 Dec 2026 09:31:32 GMT").expect("parse");
        // 2026-12-04 09:31:32 UTC
        assert_eq!(t, 1796376692);
    }

    #[test]
    fn max_age_takes_priority_over_expires() {
        let cookie = stored("a=1; Max-Age=120; Expires=Wed, 09 Jun 2100 10:18:14 GMT");
        assert_eq!(cookie.expires, NOW + 120);
    }

    #[test]
    fn default_ttl_is_45_minutes() {
        let cookie = stored("session=value");
        assert_eq!(cookie.expires, NOW + 45 * 60);
    }

    #[test]
    fn expiry_is_capped_at_24_hours() {
        let by_max_age = stored("a=1; Max-Age=200000");
        assert_eq!(by_max_age.expires, NOW + 24 * 60 * 60);

        let by_expires = stored("b=2; Expires=Wed, 09 Jun 2100 10:18:14 GMT");
        assert_eq!(by_expires.expires, NOW + 24 * 60 * 60);
    }

    #[test]
    fn max_age_zero_or_negative_deletes() {
        assert!(matches!(
            parsed("a=1; Max-Age=0"),
            ParsedSetCookie::Delete(name) if name == "a"
        ));
        assert!(matches!(
            parsed("a=1; Max-Age=-1"),
            ParsedSetCookie::Delete(name) if name == "a"
        ));

        let mut bucket = vec![StoredCookie {
            name: "a".into(),
            value: "old".into(),
            expires: NOW + 60,
        }];
        assert!(apply_captured(&mut bucket, "a=gone; Max-Age=0", NOW));
        assert!(bucket.is_empty());
    }

    #[test]
    fn capture_replaces_same_name_and_drops_expired() {
        let mut bucket = vec![
            StoredCookie {
                name: "a".into(),
                value: "old".into(),
                expires: NOW + 60,
            },
            StoredCookie {
                name: "dead".into(),
                value: "x".into(),
                expires: NOW - 1,
            },
            StoredCookie {
                name: "b".into(),
                value: "keep".into(),
                expires: NOW + 60,
            },
        ];
        assert!(apply_captured(&mut bucket, "a=new; Max-Age=120", NOW));
        assert_eq!(bucket.len(), 2);
        assert!(bucket.iter().any(|c| c.name == "b"));
        let a = bucket.iter().find(|c| c.name == "a").expect("a present");
        assert_eq!(a.value, "new");
        assert_eq!(a.expires, NOW + 120);
        assert!(!bucket.iter().any(|c| c.name == "dead"));
    }

    #[test]
    fn same_name_replacement_is_reported_as_change() {
        let mut bucket = vec![StoredCookie {
            name: "a".into(),
            value: "old".into(),
            expires: NOW + 60,
        }];
        // A same-size replacement still has to be persisted to disk.
        assert!(apply_captured(&mut bucket, "a=new; Max-Age=120", NOW));
        assert_eq!(bucket.len(), 1);
        assert_eq!(bucket[0].value, "new");
    }

    #[test]
    fn old_session_cookie_is_not_replayed_forever() {
        let map: Store = [(
            "proxy".to_string(),
            vec![StoredCookie {
                name: "s".into(),
                value: "v".into(),
                expires: 0,
            }],
        )]
        .into_iter()
        .collect();

        // File written two hours ago: the 45-minute default TTL has elapsed.
        let old = normalize_loaded(map.clone(), NOW - 2 * 60 * 60, NOW);
        assert!(old.is_empty(), "stale session cookie must not load");

        // File written ten minutes ago: still inside the 45-minute window.
        let recent = normalize_loaded(map, NOW - 10 * 60, NOW);
        assert_eq!(recent["proxy"][0].expires, NOW - 10 * 60 + 45 * 60);
    }

    #[test]
    fn expired_cookie_is_not_sent() {
        let bucket = vec![
            StoredCookie {
                name: "live".into(),
                value: "1".into(),
                expires: NOW + 1,
            },
            StoredCookie {
                name: "dead".into(),
                value: "2".into(),
                expires: NOW - 1,
            },
            StoredCookie {
                name: "legacy".into(),
                value: "3".into(),
                expires: 0,
            },
        ];
        assert_eq!(live_cookie_header(&bucket, NOW).as_deref(), Some("live=1"));
    }

    #[test]
    fn cookie_header_order_and_expiry() {
        let bucket = vec![
            StoredCookie {
                name: "a".into(),
                value: "1".into(),
                expires: NOW + 60,
            },
            StoredCookie {
                name: "b".into(),
                value: "2".into(),
                expires: NOW + 120,
            },
            StoredCookie {
                name: "dead".into(),
                value: "3".into(),
                expires: NOW - 10,
            },
        ];
        assert_eq!(live_cookie_header(&bucket, NOW).as_deref(), Some("a=1; b=2"));
    }
}
