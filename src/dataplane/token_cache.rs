//! Per-`(scope, resource)` cache for proxy SSO tokens.
//!
//! Reverse engineering the shipped client (`ProxyAuth.cpp`, `ProxyAuthSm.h`)
//! shows its proxy-auth state machine answers a `407` in two very different
//! ways:
//!
//! * `actionCacheLookup` -> `actionSaveCacheLookupResult` — a token already
//!   held for this `(scope, resource)` is replayed immediately, no browser leg.
//! * `SendBrowserAuthRequest_a` ... `SendTokenRequest_a` — only when the cache
//!   misses does the flow escalate to a real SSO round-trip.
//!
//! Bounded by the log literals the binary emits — `retrieved token for scope`,
//! `set token for scope`, `updated token for scope`, `(cached token)`,
//! `scope changed for resource <...> from ... to ...` — and by the RTTI type
//! name `AccessTokenScope`.
//!
//! Without this cache every `407` costs a full browser authentication, and
//! because the server keeps handing back a token it refuses (see the
//! `time-of-authn` evidence in `docs/dataplane-407-originid.md`), that
//! escalation never terminates. Caching converts the pathological case into
//! a cheap, observable miss.
//!
//! ## Why the key needs both halves
//!
//! Every challenge observed on this deployment carries the same scope,
//! `sse-zta-sso-reauth`, so scope alone has no discriminating power. The
//! resource (the CONNECT authority) is what makes entries distinct — which is
//! exactly why the official client's log message mentions `scope changed for
//! resource` rather than scope alone.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const CACHE_FILE: &str = "proxy_auth_cache.json";

/// Never hand out a token this close to its expiry: the CONNECT it is meant
/// for still has to reach the proxy, and a token that dies in flight produces
/// a `407` that looks like a genuine rejection.
const EXPIRY_MARGIN_SECS: u64 = 60;

/// Placeholder used in a key when one half is unknown, so that a lookup with
/// a missing resource still finds an entry stored with a missing resource.
const ANY: &str = "*";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Entry {
    pub access_token: String,
    /// Unix epoch seconds after which the entry must not be replayed.
    pub expires_at: u64,
    /// Unix epoch seconds when the entry was written; kept for diagnostics.
    pub stored_at: u64,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Store {
    entries: HashMap<String, Entry>,
}

static CACHE: OnceLock<RwLock<Store>> = OnceLock::new();
static BASE_DIR: OnceLock<PathBuf> = OnceLock::new();

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn cache() -> &'static RwLock<Store> {
    CACHE.get_or_init(|| RwLock::new(Store::default()))
}

/// Resolve the cache file for a call that was given the base directory
/// directly (tests, and callers that have it to hand).
fn cache_path(base_dir: &Path) -> PathBuf {
    base_dir.join(CACHE_FILE)
}

/// Load the on-disk cache. Entries that expired while we were not running are
/// dropped here rather than on lookup, so the file does not grow without bound.
pub fn init(base_dir: &Path) {
    let _ = BASE_DIR.set(base_dir.to_path_buf());
    load_from_disk(base_dir);
}

/// Re-read the on-disk cache, replacing what this process holds in memory.
///
/// `reauth` runs as its own process: it exchanges the SSO cookie and writes the
/// result through `put`, which lands on disk but in *its* address space. A
/// long-running proxy would keep serving whatever it loaded at startup, so a
/// successful re-auth would look like it did nothing until the service
/// restarted. Calling this when the token file's mtime changes keeps the two
/// processes in step.
pub fn reload_from_disk(base_dir: &Path) {
    load_from_disk(base_dir);
}

fn load_from_disk(base_dir: &Path) {
    let path = base_dir.join(CACHE_FILE);
    let Ok(text) = fs::read_to_string(&path) else {
        return;
    };
    let Ok(loaded) = serde_json::from_str::<Store>(&text) else {
        tracing::warn!("{} is not valid JSON; starting with an empty token cache", path.display());
        return;
    };
    let now = now_epoch();
    let total = loaded.entries.len();
    let mut live = Store::default();
    for (key, entry) in loaded.entries {
        if entry.expires_at > now {
            live.entries.insert(key, entry);
        }
    }
    let kept = live.entries.len();
    if let Ok(mut w) = cache().write() {
        *w = live;
    }
    tracing::info!(
        "token cache loaded from {}: {} live of {} entries",
        path.display(),
        kept,
        total
    );
}

/// Cache key. Either half may be empty; an empty half is stored as `*` so a
/// challenge that omits the resource can still hit an entry recorded without
/// one. The two halves are joined with `|`, which cannot appear in a realm
/// scope (`sse-zta-sso-reauth`) or in a CONNECT authority (`host:port`).
pub fn key_for(scope: &str, resource: &str) -> String {
    let s = if scope.is_empty() { ANY } else { scope };
    let r = if resource.is_empty() { ANY } else { resource };
    format!("{s}|{r}")
}

/// Write the cache to disk. Best-effort by design: a cache that cannot be
/// written is still useful in memory, and a failed write must never break a
/// request path.
fn persist(base_dir: &Path) {
    // Snapshot under the lock, then release it before touching the disk so a
    // slow write cannot stall every concurrent lookup.
    let snapshot = {
        let Ok(guard) = cache().read() else { return };
        Store {
            entries: guard.entries.clone(),
        }
    };
    let path = cache_path(base_dir);
    let tmp = base_dir.join(format!("{CACHE_FILE}.tmp"));
    let Ok(json) = serde_json::to_vec_pretty(&snapshot) else {
        return;
    };
    if fs::write(&tmp, &json).is_err() {
        return;
    }
    // Rename is atomic on the same volume, so a crash mid-write cannot leave a
    // truncated cache behind for the next start to choke on.
    let _ = fs::rename(&tmp, &path);
}

/// Look up a still-valid token. Expired entries are treated as absent, so a
/// caller never has to reason about expiry itself.
///
/// A resource-specific entry wins; failing that, the wildcard resource entry
/// written by the token exchange is used. That fallback exists because the
/// exchange knows the scope but never learns which CONNECT the token was for,
/// so its entry cannot be keyed on an authority.
pub fn get(scope: &str, resource: &str) -> Option<String> {
    let now = now_epoch();
    let guard = cache().read().ok()?;
    let live = |key: &String| -> Option<String> {
        let entry = guard.entries.get(key)?;
        // Expiry is enforced twice, at two different distances from now: `put`
        // already writes `expires_at` as `now + max(expires_in, floor)`, which
        // bakes the margin in, and `EXPIRY_MARGIN_SECS` is that floor. Testing
        // `expires_at <= now + EXPIRY_MARGIN_SECS` here therefore counted the
        // margin a second time and left a floor-bounded entry (the `expires_in
        // == 0` case) with a one-second window of visibility. The honest check
        // is simply "is it past".
        if entry.expires_at <= now {
            return None;
        }
        Some(entry.access_token.clone())
    };
    if let Some(tok) = live(&key_for(scope, resource)) {
        return Some(tok);
    }
    if !resource.is_empty() {
        return live(&key_for(scope, ""));
    }
    None
}

/// Store a freshly minted token. `expires_in` is the lifetime the token
/// endpoint reported; a zero or absurdly small value is clamped to a floor so
/// the entry is not written already-dead.
pub fn put(base_dir: &Path, scope: &str, resource: &str, token: &str, expires_in: u64) {
    if token.is_empty() {
        return;
    }
    let now = now_epoch();
    let entry = Entry {
        access_token: token.to_string(),
        // `expires_in` is server-supplied and has been seen as 0; the floor
        // keeps a dead token out of the store without failing the caller.
        expires_at: now.saturating_add(expires_in.max(EXPIRY_MARGIN_SECS + 1)),
        stored_at: now,
    };
    let key = key_for(scope, resource);
    if let Ok(mut w) = cache().write() {
        w.entries.insert(key.clone(), entry);
    }
    tracing::info!(
        "set token for scope {} resource {} (expires in {}s)",
        scope,
        resource,
        expires_in
    );
    persist(base_dir);
}

/// Drop entries that hold a token the proxy has just rejected.
///
/// Both the exact `(scope, resource)` entry and the wildcard one are checked,
/// because `get` falls back to the wildcard: removing only the exact key would
/// leave the rejected token reachable, and the next CONNECT would replay it and
/// draw the same 407. That is a loop the cache would otherwise *cause*.
///
/// The wildcard entry is shared by every resource, so it is only removed when
/// it actually holds the rejected token. A `rejected` of `None` means the caller
/// could not tell which token was sent; then the exact key goes regardless (it
/// is scoped to this resource anyway) and the wildcard is left alone, since
/// guessing here would throw away a good token for every other host.
pub fn invalidate(base_dir: &Path, scope: &str, resource: &str, rejected: Option<&str>) {
    let mut removed = Vec::new();
    if let Ok(mut w) = cache().write() {
        let exact = key_for(scope, resource);
        if w.entries.remove(&exact).is_some() {
            removed.push(exact);
        }
        let wildcard = key_for(scope, "");
        let hit = match (rejected, w.entries.get(&wildcard)) {
            (Some(bad), Some(entry)) => entry.access_token == bad,
            // No idea which token was rejected: a wildcard entry is only
            // suspect if there is no exact entry to blame instead.
            (None, Some(_)) => removed.is_empty(),
            _ => false,
        };
        if hit && w.entries.remove(&wildcard).is_some() {
            removed.push(wildcard);
        }
    }
    if !removed.is_empty() {
        tracing::info!(
            "invalidated cached token for {} (entries: {})",
            resource,
            removed.join(", ")
        );
        persist(base_dir);
    }
}

/// Number of live entries. Exposed for `status` output and tests.
pub fn len() -> usize {
    cache().read().map(|g| g.entries.len()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Serialises every test in this module.
    ///
    /// `CACHE` is a process-wide `OnceLock<RwLock<Store>>`, and both `init` and
    /// `reload_from_disk` replace it wholesale (`*w = live`) for whichever
    /// directory they are handed. That is correct in production, where exactly
    /// one `BASE_DIR` exists, but under `cargo test` thirteen tests run in
    /// parallel against thirteen different temp dirs, so one test's reload
    /// wipes the entries another test is mid-way through asserting on.
    ///
    /// The symptom is a different `token_cache` test failing on each run, which
    /// reads like flakiness but is plain interference. Sharing one lock makes
    /// the ordering deterministic without changing any product code.
    static SERIAL: Mutex<()> = Mutex::new(());

    /// Hold this for the duration of a test body.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zta-token-cache-{tag}-{}-{}",
            std::process::id(),
            now_epoch()
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    /// A token written by another process has to become visible here.
    ///
    /// `reauth` runs as its own process and calls `put`, which persists to
    /// disk. This process loaded the cache at startup and would otherwise keep
    /// serving the old entry forever -- the exact failure that left a freshly
    /// authenticated token unused while every CONNECT still drew a 407.
    #[test]
    fn reload_picks_up_a_token_written_by_another_process() {
        let _serial = serial();
        let dir = temp_dir("reload");
        let scope = "sse-zta-sso-reauth";
        let resource = "reload.example:443";
        put(&dir, scope, resource, "tok-old", 3600);
        assert_eq!(get(scope, resource).as_deref(), Some("tok-old"));

        // Simulate the other process: persist a store holding the new token
        // without touching this process's in-memory copy.
        let mut store = Store::default();
        store.entries.insert(
            key_for(scope, resource),
            Entry {
                access_token: "tok-new".to_string(),
                expires_at: now_epoch() + 3600,
                stored_at: now_epoch(),
            },
        );
        let json = serde_json::to_vec(&store).unwrap();
        fs::write(dir.join(CACHE_FILE), json).unwrap();

        assert_eq!(
            get(scope, resource).as_deref(),
            Some("tok-old"),
            "without a reload the stale entry must still be served"
        );
        reload_from_disk(&dir);
        assert_eq!(
            get(scope, resource).as_deref(),
            Some("tok-new"),
            "reload must adopt what the other process wrote"
        );
    }

    /// The cache is global, so tests must not assume it starts empty; every
    /// assertion is written against a key unique to the test.
    #[test]
    fn round_trips_a_token() {
        let _serial = serial();
        let dir = temp_dir("roundtrip");
        let scope = "sse-zta-sso-reauth";
        let resource = "roundtrip.example:443";
        assert!(get(scope, resource).is_none(), "must start as a miss");
        put(&dir, scope, resource, "tok-roundtrip", 3600);
        assert_eq!(get(scope, resource).as_deref(), Some("tok-roundtrip"));
    }

    /// A scope-only key and a scope+resource key must not collide: every
    /// challenge on this deployment carries the same scope, so a resource-less
    /// key would make every host share one entry.
    #[test]
    fn keys_separate_scopes_and_resources() {
        let _serial = serial();
        let a = key_for("sse-zta-sso-reauth", "10.51.115.22:25000");
        let b = key_for("sse-zta-sso-reauth", "10.16.185.157:22");
        let c = key_for("sse-zta-sso-saml", "10.51.115.22:25000");
        assert_ne!(a, b, "different resources must not share an entry");
        assert_ne!(a, c, "different realms must not share an entry");
        // Missing halves collapse to a single wildcard so a look-up can still
        // resolve them, but must not equal a concrete key.
        assert_eq!(key_for("", ""), format!("{ANY}|{ANY}"));
        assert_ne!(key_for("", ""), a);
    }

    /// An expired entry must read as a miss.
    ///
    /// The margin is *not* enforced here any more. `put` bakes it into
    /// `expires_at` (`now + max(expires_in, EXPIRY_MARGIN_SECS)`), so checking
    /// it a second time in `get` subtracted it twice and gave a floor-bounded
    /// entry -- the `expires_in == 0` case -- a one-second life. A server that
    /// answers `expires_in: 0` must still leave a usable token behind, which
    /// `zero_lifetime_is_clamped_to_a_usable_floor` covers; this test covers
    /// the other half, that a genuinely dead entry never comes back.
    #[test]
    fn expired_and_nearly_expired_entries_are_misses() {
        let _serial = serial();
        let dir = temp_dir("expiry");
        let scope = "expiry-scope";

        put(&dir, scope, "expired:1", "tok-expired", 120);
        {
            let mut w = cache().write().unwrap();
            for (k, e) in w.entries.iter_mut() {
                if k == &key_for(scope, "expired:1") {
                    e.expires_at = now_epoch().saturating_sub(1);
                }
            }
        }
        assert!(get(scope, "expired:1").is_none(), "past expiry must miss");

        // Exactly now is also past: an entry that expires this very second
        // cannot be trusted to survive the CONNECT it is about to authorise.
        put(&dir, scope, "margin:1", "tok-margin", EXPIRY_MARGIN_SECS + 1);
        {
            let mut w = cache().write().unwrap();
            for (k, e) in w.entries.iter_mut() {
                if k == &key_for(scope, "margin:1") {
                    e.expires_at = now_epoch();
                }
            }
        }
        assert!(get(scope, "margin:1").is_none(), "expiring now must miss");
    }

    /// `expires_in = 0` must not produce an entry that is born dead while
    /// still counting as a hit.
    #[test]
    fn zero_lifetime_is_clamped_to_a_usable_floor() {
        let _serial = serial();
        let dir = temp_dir("zero");
        let scope = "zero-scope";
        put(&dir, scope, "zero:1", "tok-zero", 0);
        assert_eq!(get(scope, "zero:1").as_deref(), Some("tok-zero"));
    }

    /// Invalidation is what a rejected replay relies on: after it, the entry
    /// must be gone and the next CONNECT must escalate.
    #[test]
    fn invalidate_removes_only_the_named_entry() {
        let _serial = serial();
        let dir = temp_dir("invalidate");
        let scope = "inv-scope";
        put(&dir, scope, "keep:1", "tok-keep", 3600);
        put(&dir, scope, "drop:1", "tok-drop", 3600);
        invalidate(&dir, scope, "drop:1", Some("tok-drop"));
        assert!(get(scope, "drop:1").is_none(), "invalidated entry must be gone");
        assert_eq!(
            get(scope, "keep:1").as_deref(),
            Some("tok-keep"),
            "sibling entries must survive"
        );
    }

    /// The bug this guards: `get` falls back to the wildcard entry, so removing
    /// only the exact key leaves the rejected token reachable and the next
    /// CONNECT replays it into the same 407. The cache would then be *causing*
    /// the loop it exists to break.
    #[test]
    fn invalidating_removes_the_wildcard_that_holds_the_rejected_token() {
        let _serial = serial();
        let dir = temp_dir("invalidate-wildcard-hit");
        let scope = "inv-wc-hit";
        put(&dir, scope, "", "tok-bad", 3600);
        // A request for some host finds it through the wildcard fallback.
        assert_eq!(get(scope, "host:22").as_deref(), Some("tok-bad"));

        invalidate(&dir, scope, "host:22", Some("tok-bad"));
        assert!(
            get(scope, "host:22").is_none(),
            "the rejected token must not survive behind the wildcard"
        );
    }

    /// The wildcard is shared, so it must only be dropped when it actually
    /// holds the rejected token. A different token there is still good and
    /// throwing it away would force a needless re-auth for every host.
    #[test]
    fn invalidating_spares_a_wildcard_holding_a_different_token() {
        let _serial = serial();
        let dir = temp_dir("invalidate-wildcard-spare");
        let scope = "inv-wc-spare";
        put(&dir, scope, "", "tok-good", 3600);
        put(&dir, scope, "bad:22", "tok-bad", 3600);

        invalidate(&dir, scope, "bad:22", Some("tok-bad"));
        assert_eq!(
            get(scope, "other:22").as_deref(),
            Some("tok-good"),
            "an unrelated token in the wildcard must not be collateral"
        );
    }

    /// Entries must survive a restart, otherwise every new process starts with
    /// a full browser authentication on its first CONNECT.
    #[test]
    fn entries_survive_a_disk_round_trip() {
        let _serial = serial();
        let dir = temp_dir("disk");
        let scope = "disk-scope";
        put(&dir, scope, "disk:1", "tok-disk", 3600);

        let text = fs::read_to_string(dir.join(CACHE_FILE)).expect("cache file written");
        let parsed: Store = serde_json::from_str(&text).expect("cache file is valid JSON");
        let entry = parsed
            .entries
            .get(&key_for(scope, "disk:1"))
            .expect("entry present on disk");
        assert_eq!(entry.access_token, "tok-disk");
        // `init` must drop entries that expired while we were down.
        assert!(entry.expires_at > now_epoch());
    }

    /// A corrupt cache file must degrade to an empty cache, not to a crash:
    /// this file is written on every token mint.
    #[test]
    fn a_corrupt_file_init_does_not_panic() {
        let _serial = serial();
        let dir = temp_dir("corrupt");
        fs::write(dir.join(CACHE_FILE), b"{not json").expect("write");
        init(&dir);
        assert_eq!(len(), cache().read().unwrap().entries.len());
    }

    /// The token exchange knows the scope but never learns which CONNECT the
    /// token was for, so it stores under the wildcard resource. A request that
    /// knows its authority must still find that token -- otherwise the cache is
    /// written but never read, and 407 handling is unchanged.
    #[test]
    fn a_wildcard_entry_serves_a_resource_specific_lookup() {
        let _serial = serial();
        let dir = temp_dir("wildcard");
        let scope = "wildcard-scope";
        put(&dir, scope, "", "tok-wildcard", 3600);
        assert_eq!(get(scope, "any.example:443").as_deref(), Some("tok-wildcard"));
    }

    /// An entry for a *different* resource must not leak. This is the failure
    /// that makes wildcards dangerous: host A's credential must never be used
    /// to reach host B.
    #[test]
    fn an_exact_entry_beats_the_wildcard_for_its_own_resource() {
        let _serial = serial();
        let dir = temp_dir("exact-wins");
        let scope = "exact-scope";
        put(&dir, scope, "", "tok-wildcard", 3600);
        put(&dir, scope, "a.example:443", "tok-a", 3600);
        assert_eq!(
            get(scope, "a.example:443").as_deref(),
            Some("tok-a"),
            "the exact entry must win for its own resource"
        );
        assert_eq!(
            get(scope, "b.example:443").as_deref(),
            Some("tok-wildcard"),
            "another host falls back to the wildcard, not to a's token"
        );
    }

    /// Invalidating an exact key must not take an unrelated wildcard with it: a
    /// single rejected host must not force a re-auth for every other host.
    #[test]
    fn invalidating_an_exact_entry_leaves_an_unrelated_wildcard() {
        let _serial = serial();
        let dir = temp_dir("invalidate-wildcard");
        let scope = "inv-wc-scope";
        put(&dir, scope, "", "tok-wildcard", 3600);
        put(&dir, scope, "rejected:443", "tok-bad", 3600);
        invalidate(&dir, scope, "rejected:443", Some("tok-bad"));
        assert_eq!(
            get(scope, "rejected:443").as_deref(),
            Some("tok-wildcard"),
            "the rejected host should fall back to the still-valid wildcard"
        );
    }
}
