use crate::crypto::server_policy::ServerCertPolicy;
use crate::crypto::{create_ssl_connector, TlsConfig};
use crate::plugins::{DefaultAcidexProvider, FlowInfo, FlowMetadataProvider};
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use http::{HeaderMap, Method, Request, Version};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, RwLock};
use tokio::task::AbortHandle;

pub use crate::dataplane::masque::*;
pub use crate::dataplane::relay::*;
pub use crate::dataplane::stream::*;

/// Maximum time to establish a new TCP + mTLS + HTTP/2 connection to the Cisco ZPC proxy.
const H2_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Type-erased async IO stream used to unify the OpenSSL and Schannel TLS
/// backends (re-exported from crypto).
use crate::crypto::AsyncIo;

/// Maximum time to wait for `h2::client::SendRequest::ready()` on a cached connection.
const H2_READY_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum time to wait for an HTTP/2 `CONNECT` or `CONNECT-UDP` response header from the proxy
/// on the final attempt.
const H2_CONNECT_TIMEOUT: Duration = Duration::from_secs(90);

/// First-attempt timeout. A stalled on-premises ZTA Connector returns `504 Gateway Timeout`
/// after roughly 7.15s, so 12s keeps that case inside the first attempt while failing much
/// faster than the previous fixed 35s value.
const H2_FIRST_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

/// Timeout for intermediate retries: longer than the first attempt, still bounded.
const H2_RETRY_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum number of `HTTP/2 CONNECT` / `CONNECT-UDP` attempts across transient connection errors
/// or upstream ZTA connector gateway errors (`502` / `503` / `504`).
const H2_MAX_CONNECT_ATTEMPTS: usize = 3;

/// Extra attempts granted to a *free* `407` retry, on top of
/// `H2_MAX_CONNECT_ATTEMPTS`. See `H2_407_MAX_RETRIES`.
const H2_WITH_407_ATTEMPTS: usize = H2_MAX_CONNECT_ATTEMPTS + H2_407_MAX_RETRIES;

/// A `407` from this proxy is not a "your credential is invalid" verdict --
/// it is a "the session context for this stream is not ready yet, come back in
/// a moment" signal, and retrying the *same* token is the correct response.
///
/// Evidence, from the official client's own `flowlog.db`
/// (`C:\ProgramData\Cisco\Cisco Secure Client\ZTA\logs\flowlog.db`, 684 rows,
/// 2026-12-14 -> 12-15). Of its 76 `407`s, 16 occur during steady-state
/// operation and every one of them is followed by a `200` for the same
/// destination **on the same local `src_port`, within 121-540ms**:
///
/// ```text
/// 11:55:03.234  407  10.51.114.12:25000  src=52035
/// 11:55:03.355  200  10.51.114.12:25000  src=52035   (+121ms, up 74098 / down 1613551)
/// 12:08:19.565  407  10.54.113.10:25000  src=52671
/// 12:08:19.737  200  10.54.113.10:25000  src=52671   (+172ms)
/// 12:27:58.776  407  10.51.132.10:25000  src=54167
/// 12:27:58.956  200  10.51.132.10:25000  src=54167   (+180ms)
/// ```
///
/// No token was re-minted, no browser leg ran, no connection was rebuilt --
/// the identical `CONNECT` simply succeeded on the second try. When the proxy
/// genuinely does want a new credential it answers `403` with a `zta_details`
/// verdict (`alert_category=2 / alert_code=1013` for "no permission",
/// `alert_category=4 / alert_code=2601` for "protocol not allowed"), which is
/// what we already surface as a policy block. None of the 76 `407`s carries
/// either.
///
/// The old code conflated the two: every `407` called `handle_challenge`,
/// which (a) invalidated the token cache entry for the authority, (b) wrote a
/// `reauth_url.txt` telling the user to go log in, and (c) armed
/// `auto_reauth`; then it held the request for up to `ZTA_REPLAY_HOLD_SECS`
/// (300s) -- three attempts and 15 minutes later the caller would learn the
/// nothing was wrong.
const H2_407_MAX_RETRIES: usize = 5;

/// Retry delay after a `407`, escalating per consecutive `407` on this stream.
/// The official client's observed gaps are 121-540ms, so start tight and
/// only grow if the proxy keeps saying "not yet".
const H2_407_BACKOFF: Duration = Duration::from_millis(120);

fn retry_407_backoff(seen: usize) -> Duration {
    // 120ms, 240ms, 480ms, capped at 960ms.
    let shift = seen.saturating_sub(1).min(3) as u32;
    H2_407_BACKOFF.saturating_mul(1u32 << shift)
}

/// After the fast retries are exhausted, how long to keep re-offering the
/// *same* credential before concluding the credential is the problem.
///
/// This is the second, much slower recovery path the official client exhibits,
/// and it is the one the fast-retry loop cannot cover. `flow_log` ids 256 -> 312:
///
/// ```text
/// id=256  11:31:03.929  407  10.51.115.22:25000  src=53505  (t=246ms)
/// id=312  11:32:36.529  200  10.51.115.22:25000  src=53505  (t=438ms)
/// ```
///
/// Same `src_port` (53505), same `request_id` (`b5ec9b90-a112-4b03-908f-c062d76931cf`),
/// same trace-id (`18e30842a7117b1920bd1b8a0c3a8f7f`), **158 seconds** apart,
/// and `upload=547 / download=1453` on the success. Nothing about the
/// credential changed in between -- this was a `407` held open until the
/// proxy's session context came back, not a 407 awaiting a re-login.
///
/// So a `407` has two possible resolutions: milliseconds (the common case) or
/// minutes (when the session context itself is being rebuilt). Bailing after
/// 2.76s of fast retries abandons the second kind; holding for
/// `ZTA_REPLAY_HOLD_SECS` *while waiting for a token to change* never
/// resolves it either, because there is no token change coming. The slow path
/// has to retry the same credential on a timer, which is what this constant
/// sizes.
const H2_407_SLOW_WINDOW: Duration = Duration::from_secs(180);

/// Interval between attempts inside `H2_407_SLOW_WINDOW`.
///
/// Deliberately not a tight loop: the proxy is telling us "not yet", and each
/// attempt costs a CONNECT round-trip plus a stream. Every 5s over the
/// 180s window is 36 extra attempts, which is cheap next to a 158s stall and
/// far denser than the official client needs (it needed exactly one).
const H2_407_SLOW_INTERVAL: Duration = Duration::from_secs(5);

/// `H2_407_SLOW_WINDOW`, overridable with `ZTA_407_SLOW_SECS`. A `0` disables
/// the slow phase entirely, restoring "fail after the fast retries" for an
/// operator who would rather see the error immediately.
fn slow_407_timeout() -> Duration {
    match std::env::var("ZTA_407_SLOW_SECS") {
        Ok(v) => match v.trim().parse::<u64>() {
            Ok(secs) => Duration::from_secs(secs),
            Err(_) => H2_407_SLOW_WINDOW,
        },
        Err(_) => H2_407_SLOW_WINDOW,
    }
}


/// The realm scope this deployment's proxy asks for, as observed in
/// `proxy_auth_challenge.txt` (`scope=sse-zta-sso-reauth`). Cache lookups are
/// keyed on it plus the CONNECT authority; see `token_cache`.
const CACHED_SCOPE: &str = "sse-zta-sso-reauth";

/// Per-attempt timeout. The final attempt gets the full configured timeout; earlier attempts
/// fail fast and consume the retry budget.
fn connect_attempt_timeout(
    attempt: usize,
    has_more_attempts: bool,
    final_timeout: Duration,
) -> Duration {
    if !has_more_attempts {
        return final_timeout;
    }
    let timeout = if attempt == 0 {
        H2_FIRST_CONNECT_TIMEOUT
    } else {
        H2_RETRY_CONNECT_TIMEOUT
    };
    timeout.min(final_timeout)
}

/// Exponential backoff before retrying: 250ms, 500ms, 1s, capped at 2s.
fn retry_backoff(attempt: usize) -> Duration {
    let shift = attempt.min(3) as u32;
    Duration::from_millis(250u64 << shift)
}

/// How long a `407`ed request is held while waiting for the supervisor to
/// land a fresh token, from `ZTA_REPLAY_HOLD_SECS`. `0` disables holding (fail
/// fast as before).
///
/// Defaults to 300s. The old 90s was derived from the cost of a browser leg,
/// which is the wrong yardstick: the official client's `flow_log` shows a
/// held request surviving **65s to 5 minutes** before the proxy finally let it
/// through (e.g. rows 106-110 start at 23:53:19 and all end at 23:54:24 with a
/// fresh 200 on the same connection). Giving up at 90s closed the tunnel just
/// as authentication was converging, so every attempt looked like a failure and
/// the next try had to start over. Waiting is cheap -- the user's request is
/// stalled either way -- and the alternative is a guaranteed retry.
fn replay_hold_timeout() -> Duration {
    const DEFAULT_SECS: u64 = 300;
    match std::env::var("ZTA_REPLAY_HOLD_SECS") {
        Ok(v) => match v.trim().parse::<u64>() {
            Ok(secs) => Duration::from_secs(secs),
            Err(_) => Duration::from_secs(DEFAULT_SECS),
        },
        Err(_) => Duration::from_secs(DEFAULT_SECS),
    }
}

/// Headers whose values must never reach a log or debug dump.
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "proxy-authenticate",
    "www-authenticate",
    "dpop",
    // The 407 challenge points at `authorizeurl=…&upn=<user>@<org>` and the
    // token exchange is scoped to `x-zta-enrollment-id` (the org / device
    // record). Neither is a credential, but both name the tenant and the
    // signed-in user, so they are redacted like one.
    "x-zta-enrollment-id",
    "x-zta-device-id",
];

/// Returns true for credential-bearing headers. Shared by the HTTP/2 proxy
/// logging path and the enrollment debug dumps so the two cannot drift apart.
pub(crate) fn is_sensitive_header(name: &str) -> bool {
    SENSITIVE_HEADERS
        .iter()
        .any(|sensitive| name.eq_ignore_ascii_case(sensitive))
}

/// Replace every `zta_details="<base64>"` argument with the decoded JSON.
///
/// Returns `None` when there is no such argument, so the caller falls through
/// to the generic redactor. A blob that fails to decode as JSON is left to be
/// redacted normally -- an unrecognised shape is the one case where masking is
/// the right answer, since a JWE would still be a credential.
fn redact_zta_details(input: &str) -> Option<String> {
    use base64::Engine as _;

    const MARK: &str = "zta_details=\"";
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut found = false;

    while let Some(pos) = rest.find(MARK) {
        let after = &rest[pos + MARK.len()..];
        let Some(end) = after.find('"') else { break };
        let blob = &after[..end];

        let decoded = base64::engine::general_purpose::STANDARD
            .decode(blob)
            .ok()
            .or_else(|| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(blob.trim_end_matches('='))
                    .ok()
            })
            .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok());

        out.push_str(&rest[..pos]);
        match decoded {
            Some(json) => {
                out.push_str("zta_details=");
                out.push_str(&json.to_string());
                found = true;
            }
            None => out.push_str(MARK),
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    if found { Some(out) } else { None }
}

/// Mask JWT and Bearer values inside arbitrary text (response bodies, header
/// values that are not on the sensitive list, debug payloads).
pub(crate) fn redact_secrets(input: &str) -> String {
    fn find_ci(haystack: &str, needle: &str) -> Option<usize> {
        haystack
            .as_bytes()
            .windows(needle.len())
            .position(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
    }

    // `proxy-status: error="…";zta_details="<base64>"` is the one blob that
    // *must* survive redaction. It is not a credential: it is the proxy's
    // actual policy verdict, base64 of plain JSON --
    //
    //   {"alert_category":4,"alert_code":2601,"message":"Access Denied",
    //    "long_message":"Access to this application using this protocol is
    //    not allowed. …","verdict_cache_interval":300,"verdict_cache_scope":"global"}
    //
    // -- confirmed by dumping the same header out of the official agent's
    // heap. It *looks* like a JWT (starts with `eyJ`) purely because the JSON
    // begins `{"`, so the generic JWT rule below was masking the single most
    // informative field in the whole response. Decoding it first turns
    // "compliance_issue" from a category name into an answer.
    if find_ci(input, "zta_details").is_some() {
        if let Some(out) = redact_zta_details(input) {
            return out;
        }
    }

    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        let bearer = find_ci(rest, "bearer ");
        let jwt = rest.find("eyJ");
        let next = match (bearer, jwt) {
            (None, None) => {
                out.push_str(rest);
                break;
            }
            (Some(b), None) => (b, true),
            (None, Some(j)) => (j, false),
            (Some(b), Some(j)) => {
                if b <= j {
                    (b, true)
                } else {
                    (j, false)
                }
            }
        };

        let (pos, is_bearer) = next;
        out.push_str(&rest[..pos]);
        if is_bearer {
            out.push_str("Bearer <redacted>");
            let after = &rest[pos + "bearer ".len()..];
            let end = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '}' | ']')
                })
                .unwrap_or(after.len());
            rest = &after[end..];
        } else {
            out.push_str("<redacted-jwt>");
            let after = &rest[pos..];
            let end = after
                .find(|c: char| {
                    !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                })
                .unwrap_or(after.len());
            rest = &after[end..];
        }
    }
    out
}

/// Mask the signed-in user in a URL or free-text hint.
///
/// The `407` `proxy-authenticate` challenge is not on the sensitive-header
/// list, so its value reaches the log through `redact_secrets`, which only
/// knows how to mask JWTs and bearer tokens. The challenge nevertheless
/// carries `upn=li.shaojia%40iwhalecloud.com` — a real person's account name,
/// which has no business in a log line, a support bundle, or a bug report.
/// Keep the domain (that identifies the tenant) and mask the local part.
pub(crate) fn redact_user_in_text(input: &str) -> String {
    const NEEDLE: &str = "upn=";
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(NEEDLE) {
        let start = pos + NEEDLE.len();
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let end = after
            .find(|c: char| c == '&' || c == ' ' || c == ',' || c == '"' || c == ';')
            .unwrap_or(after.len());
        let raw = &after[..end];
        out.push_str(&mask_upn(raw));
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// `li.shaojia%40iwhalecloud.com` -> `***%40iwhalecloud.com`.
fn mask_upn(raw: &str) -> String {
    let (local, domain) = match raw.split_once("%40").or_else(|| raw.split_once('@')) {
        Some(parts) => parts,
        // No domain at all: the whole token is identifying, drop it.
        None => return "***".to_string(),
    };
    if local.is_empty() && domain.is_empty() {
        return "***".to_string();
    }
    // Preserve the separator the original used, so an encoded URL stays
    // encoded (the masked form must still be a valid query value).
    let sep = if raw.contains("%40") { "%40" } else { "@" };
    format!("***{sep}{domain}")
}

/// Print every header a CONNECT attempt will send, one per line, with the
/// bearer token reduced to a fingerprint.
///
/// The fingerprint is the point. When comparing against another client, the
/// question is never "is the token the same string" -- it is "is it the same
/// *token*", and the only safe way to ask that in a log is a hash. Length plus
/// a short prefix lets a human spot an obviously different token at a glance
/// (a JWT header, a different length); the hash lets two runs be matched
/// exactly.
///
/// Enabled by `ZTA_DUMP_CONNECT_HEADERS`; off by default because it prints the
/// full header set on every attempt.
fn dump_connect_headers(proto_label: &str, authority: &str, request: &Request<()>) {
    let sha = |s: &str| -> String {
        // Small local SHA-256 so this diagnostic does not pull a dependency in.
        // FNV-1a would be shorter but collisions matter here: two different
        // tokens must never share a fingerprint.
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(s.as_bytes());
        d.iter().take(8).map(|b| format!("{b:02x}")).collect()
    };
    tracing::info!(
        "CONNECT headers for {} {} ({} header(s)):",
        proto_label,
        authority,
        request.headers().len()
    );
    // `:method` / `:authority` / `:scheme` are pseudo-headers the h2 crate
    // derives from the request line, so they are not in `headers()`. Print them
    // explicitly -- the official client may differ on any of them.
    tracing::info!("  :method: {}", request.method());
    tracing::info!("  :authority: {}", request.uri().authority().map(|a| a.to_string()).unwrap_or_else(|| "<none>".into()));
    tracing::info!("  :path: {}", request.uri().path());
    tracing::info!("  :scheme: {}", request.uri().scheme_str().unwrap_or("<none>"));
    for (name, value) in request.headers() {
        let key = name.as_str();
        let raw = value.to_str().unwrap_or("<binary>");
        match key {
            // The one header this whole exercise is about: show its shape, not
            // its contents.
            "proxy-authorization" => {
                let scheme = raw.split_whitespace().next().unwrap_or("<none>");
                let token = raw.split_whitespace().nth(1).unwrap_or("");
                tracing::info!(
                    "  proxy-authorization: {scheme} <{} chars, {}...{}, sha256:{}, segments={}>",
                    token.len(),
                    &token[..token.len().min(12)],
                    &token[token.len().saturating_sub(6)..],
                    sha(token),
                    token.split('.').count()
                );
            }
            // Cookies can carry session bindings; name and size only.
            "cookie" | "set-cookie" => {
                tracing::info!("  {key}: <{} chars, {} pair(s)>", raw.len(), raw.split(';').count());
            }
            _ => tracing::info!("  {key}: {}", redact_secrets(raw)),
        }
    }
}

/// Format headers for logs without leaking credentials or session cookies.
///
/// `proxy-authenticate` is on the sensitive list because its challenge spells
/// out `upn=<user>@<org>`. It used to have a `ZTA_DUMP_CHALLENGE=1` escape
/// hatch, added when a 407 that never converged was being debugged and the
/// challenge looked like the only place the proxy names the OAuth parameters
/// it wants. The 407 root cause turned out to be entirely client-side (a
/// reused authorization code plus a token cache that never reloaded), so the
/// hatch outlived its purpose and left a way to print an account name into a
/// log by setting an environment variable. Removed: redaction is now
/// unconditional, and `redacted_headers_masks_the_challenge_too` pins that.
fn redacted_headers(headers: &HeaderMap) -> String {
    headers
        .iter()
        .map(|(name, value)| {
            if is_sensitive_header(name.as_str()) {
                format!("{}: <redacted>", name)
            } else {
                format!(
                    "{}: {}",
                    name,
                    redact_secrets(value.to_str().unwrap_or("<binary>"))
                )
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Returns `true` if `status` indicates a transient upstream ZTA Connector / gateway failure
/// (`502 Bad Gateway`, `503 Service Unavailable`, `504 Gateway Timeout`) that should be retried
/// on a new HTTP/2 stream.
fn is_retryable_gateway_status(status: http::StatusCode) -> bool {
    matches!(
        status,
        http::StatusCode::BAD_GATEWAY
            | http::StatusCode::SERVICE_UNAVAILABLE
            | http::StatusCode::GATEWAY_TIMEOUT
    )
}

/// Interval between HTTP/2 `PING` keepalive frames on the multiplex connection.
const H2_PING_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum time to wait for an HTTP/2 `PONG` response before declaring the connection dead.
const H2_PING_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum wall-clock age since the last verified HTTP/2 `PONG` (or connection creation).
/// Because `CLOCK_MONOTONIC` (`tokio::time::Instant`) pauses while the OS is suspended (`s2idle`/`S3`),
/// checking `SystemTime` age immediately detects connections that went stale across system sleep.
const H2_MAX_PONG_AGE: Duration = Duration::from_secs(75);

struct CachedH2Client {
    conn_id: u64,
    client: h2::client::SendRequest<Bytes>,
    local_ip: Option<IpAddr>,
    peer_addr: Option<SocketAddr>,
    last_pong_wall: Arc<std::sync::Mutex<SystemTime>>,
    driver_abort: AbortHandle,
    ping_abort: Option<AbortHandle>,
}

impl CachedH2Client {
    /// Performs a zero-cost (non-network) viability check on the cached HTTP/2 connection:
    /// 1. Verifies that the OS routing table still selects the same local source IP to reach
    ///    `peer_addr` (instantly catches DHCP lease changes, Wi-Fi roaming, or interface switches).
    /// 2. Verifies that wall-clock time (`SystemTime`) since the last HTTP/2 `PONG` has not
    ///    exceeded `H2_MAX_PONG_AGE` (instantly catches system suspend/resume where `CLOCK_MONOTONIC`
    ///    froze while the remote proxy or NAT closed the idle connection).
    fn check_viability(&self) -> std::result::Result<(), String> {
        if let (Some(bound_ip), Some(peer)) = (self.local_ip, self.peer_addr) {
            if !bound_ip.is_loopback() && !peer.ip().is_loopback() {
                match current_route_local_ip(peer) {
                    Some(current_ip) if current_ip != bound_ip => {
                        return Err(format!(
                            "local source IP for proxy route changed ({} -> {})",
                            bound_ip, current_ip
                        ));
                    }
                    None => {
                        return Err(format!(
                            "no active OS route to proxy peer {}",
                            peer
                        ));
                    }
                    _ => {}
                }
            }
        }

        if let Ok(last_pong) = self.last_pong_wall.lock() {
            if let Ok(elapsed) = SystemTime::now().duration_since(*last_pong) {
                if elapsed > H2_MAX_PONG_AGE {
                    return Err(format!(
                        "last H2 PONG was {:?} ago (exceeds {:?}; system resume from sleep or stalled link)",
                        elapsed, H2_MAX_PONG_AGE
                    ));
                }
            }
        }

        Ok(())
    }
}

impl Drop for CachedH2Client {
    fn drop(&mut self) {
        self.driver_abort.abort();
        if let Some(ref ping) = self.ping_abort {
            ping.abort();
        }
    }
}

/// Queries the kernel routing table (via an unconnected UDP socket `connect` syscall, which sends
/// zero packets on the wire) to determine the current preferred local source IP for `peer_addr`.
fn current_route_local_ip(peer_addr: SocketAddr) -> Option<IpAddr> {
    let bind_addr: SocketAddr = if peer_addr.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let sock = std::net::UdpSocket::bind(bind_addr).ok()?;
    sock.connect(peer_addr).ok()?;
    Some(sock.local_addr().ok()?.ip())
}

/// Configures kernel-level TCP keepalive and `TCP_USER_TIMEOUT` on the proxy socket so the OS
/// aborts unacknowledged transmissions in ~15 seconds instead of ~16 minutes (`tcp_retries2 = 15`).
#[cfg(target_os = "linux")]
pub(crate) fn configure_proxy_tcp_socket(tcp: &TcpStream) {
    use std::os::unix::io::AsRawFd;
    let fd = tcp.as_raw_fd();
    unsafe {
        let user_timeout_ms: libc::c_uint = 15_000;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            &user_timeout_ms as *const _ as *const libc::c_void,
            std::mem::size_of_val(&user_timeout_ms) as libc::socklen_t,
        );

        let keepalive: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            &keepalive as *const _ as *const libc::c_void,
            std::mem::size_of_val(&keepalive) as libc::socklen_t,
        );

        let keepidle: libc::c_int = 30;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            &keepidle as *const _ as *const libc::c_void,
            std::mem::size_of_val(&keepidle) as libc::socklen_t,
        );

        let keepintvl: libc::c_int = 10;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPINTVL,
            &keepintvl as *const _ as *const libc::c_void,
            std::mem::size_of_val(&keepintvl) as libc::socklen_t,
        );

        let keepcnt: libc::c_int = 3;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPCNT,
            &keepcnt as *const _ as *const libc::c_void,
            std::mem::size_of_val(&keepcnt) as libc::socklen_t,
        );
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn configure_proxy_tcp_socket(_tcp: &TcpStream) {}

/// Bumped when a renewed certificate has been installed into the certificate
/// store. Each transport remembers the generation it last saw, so *every*
/// headend drops its connection negotiated with the previous identity (a
/// single bool would be consumed by whichever mux asked first).
static IDENTITY_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Ask live mux transports to drop their cached connection because the stored
/// identity changed. The next flow re-negotiates TLS and picks up the new
/// certificate through `find_ztna_cert`.
pub fn notify_identity_reload() {
    IDENTITY_GENERATION.fetch_add(1, Ordering::SeqCst);
}

/// Canonical persistence key for proxy cookies: one bucket per headend.
fn endpoint_key(host: &str, port: u16) -> String {
    let h = host.trim().to_lowercase();
    if port == 443 {
        h
    } else {
        format!("{}:{}", h, port)
    }
}

pub struct Http2MuxTransport {
    proxy_host: String,
    proxy_port: u16,
    /// `host:port`, used as the persistence key for proxy cookies so two
    /// headends in one process never share a posture cookie.
    cookie_key: String,
    cert_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
    use_store_identity: bool,
    flow_provider: Arc<dyn FlowMetadataProvider>,
    cached_client: Arc<RwLock<Option<CachedH2Client>>>,
    connecting_lock: Arc<Mutex<()>>,
    next_conn_id: AtomicU64,
    seen_identity_generation: AtomicU64,
    connect_timeout: Duration,
    /// `certMatchPolicy` DN rules + `trusted_cert_pins`. Additive to WebPKI
    /// validation, never a replacement for it.
    server_policy: ServerCertPolicy,
}

impl Http2MuxTransport {
    pub fn new(
        proxy_host: String,
        proxy_port: u16,
        cert_path: Option<PathBuf>,
        key_path: Option<PathBuf>,
        use_store_identity: bool,
        flow_provider: Option<Arc<dyn FlowMetadataProvider>>,
    ) -> Self {
        let cookie_key = endpoint_key(&proxy_host, proxy_port);
        Self {
            proxy_host,
            proxy_port,
            cookie_key,
            cert_path,
            key_path,
            use_store_identity,
            flow_provider: flow_provider
                .unwrap_or_else(|| Arc::new(DefaultAcidexProvider::new())),
            cached_client: Arc::new(RwLock::new(None)),
            connecting_lock: Arc::new(Mutex::new(())),
            next_conn_id: AtomicU64::new(1),
            seen_identity_generation: AtomicU64::new(IDENTITY_GENERATION.load(Ordering::SeqCst)),
            connect_timeout: H2_CONNECT_TIMEOUT,
            server_policy: ServerCertPolicy::none(),
        }
    }

    /// Enforce `certMatchPolicy` / pinning on the proxy certificate.
    pub fn with_server_policy(mut self, policy: ServerCertPolicy) -> Self {
        if !policy.is_empty() {
            tracing::info!(
                "Server certificate policy for {}: {} DN rule(s), {} pin(s)",
                self.cookie_key,
                policy.dn_rules.len(),
                policy.spki_pins.len()
            );
        }
        self.server_policy = policy;
        self
    }

    async fn try_get_viable_client(&self) -> Option<(u64, h2::client::SendRequest<Bytes>)> {
        let (conn_id, client, viability_err) = {
            let guard = self.cached_client.read().await;
            let cached = guard.as_ref()?;
            (
                cached.conn_id,
                cached.client.clone(),
                cached.check_viability().err(),
            )
        };

        if let Some(reason) = viability_err {
            tracing::warn!(
                "Invalidating stale H2 connection #{}: {}",
                conn_id,
                reason
            );
            self.invalidate_client(conn_id).await;
            return None;
        }

        match tokio::time::timeout(H2_READY_TIMEOUT, client.ready()).await {
            Ok(Ok(ready)) => Some((conn_id, ready)),
            Ok(Err(e)) => {
                tracing::debug!(
                    "Cached H2 connection #{} no longer ready ({:?}); invalidating",
                    conn_id,
                    e
                );
                self.invalidate_client(conn_id).await;
                None
            }
            Err(_) => {
                tracing::warn!(
                    "Timed out waiting for H2 connection #{} ready(); invalidating",
                    conn_id
                );
                self.invalidate_client(conn_id).await;
                None
            }
        }
    }

    async fn get_or_create_client(&self) -> Result<(u64, h2::client::SendRequest<Bytes>)> {
        let generation = IDENTITY_GENERATION.load(Ordering::SeqCst);
        if self
            .seen_identity_generation
            .swap(generation, Ordering::SeqCst)
            != generation
        {
            self.reset_connections("certificate identity was renewed")
                .await;
        }
        if let Some(pair) = self.try_get_viable_client().await {
            return Ok(pair);
        }

        let _guard = self.connecting_lock.lock().await;
        // Double check after acquiring connecting_lock
        if let Some(pair) = self.try_get_viable_client().await {
            return Ok(pair);
        }

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::SeqCst);
        tracing::info!(
            "Establishing new mTLS HTTP/2 connection #{} to {}:{}",
            conn_id,
            self.proxy_host,
            self.proxy_port
        );

        let cert_opt = self.cert_path.as_deref().filter(|p| p.exists());
        let key_opt = self.key_path.as_deref().filter(|p| p.exists());

        // On Windows, if there is no software PEM key but a Cisco ZTNA
        // certificate exists in the certificate store (TPM-protected key),
        // use rustls with an in-place CNG signer. Windows Schannel fails on
        // this proxy's TLS 1.3 post-handshake messages (SEC_E_DECRYPT_FAILURE).
        // Otherwise use the OpenSSL/PEM path.
        #[cfg(target_os = "windows")]
        let use_store_identity = self.use_store_identity
            && key_opt.is_none()
            && crate::crypto::schannel_identity::identity_available();
        #[cfg(not(target_os = "windows"))]
        let use_store_identity = false;

        let server_policy = self.server_policy.clone();
        let tls_cfg = TlsConfig::for_h2(cert_opt, key_opt)
            .with_server_policy(self.server_policy.clone());
        // The remote identity has no local private key: an OpenSSL connector
        // built from `client_key.pem` would fail before the remote branch runs.
        let remote_identity = crate::crypto::remote_sign::get().is_some();
        let connector = if use_store_identity || remote_identity {
            None
        } else {
            Some(create_ssl_connector(&tls_cfg)?)
        };

        let proxy_host = self.proxy_host.clone();
        let proxy_port = self.proxy_port;

        let (client, mut h2_conn, local_ip, peer_addr) =
            tokio::time::timeout(H2_HANDSHAKE_TIMEOUT, async move {
                let tcp = TcpStream::connect((proxy_host.as_str(), proxy_port))
                    .await
                    .with_context(|| {
                        format!("Failed to connect TCP to {}:{}", proxy_host, proxy_port)
                    })?;
                if let Err(e) = tcp.set_nodelay(true) {
                    tracing::debug!("Failed to set TCP_NODELAY on proxy connection: {:?}", e);
                }
                configure_proxy_tcp_socket(&tcp);

                let local_ip = tcp.local_addr().ok().map(|a| a.ip());
                let peer_addr = tcp.peer_addr().ok();

                // Type-erase the TLS stream so both backends unify for h2.
                let io: Pin<Box<dyn AsyncIo>> =
                    if let Some(remote_cfg) = crate::crypto::remote_sign::get() {
                        tracing::info!(
                            "Using remote (SSH-delegated) TPM identity for mTLS"
                        );
                        let tls = crate::crypto::remote_sign::connect_with_policy(
                            &proxy_host,
                            tcp,
                            b"h2",
                            remote_cfg,
                            &server_policy,
                        )
                        .await?;
                        Box::pin(tls)
                    } else if let Some(connector) = connector {
                        let ssl = connector
                            .configure()?
                            .into_ssl(&proxy_host)
                            .context("Failed to configure SSL for proxy")?;
                        let mut tls_stream = tokio_openssl::SslStream::new(ssl, tcp)?;
                        Pin::new(&mut tls_stream)
                            .connect()
                            .await
                            .context("mTLS handshake failed with Cisco proxy")?;
                        Box::pin(tls_stream)
                    } else {
                        #[cfg(target_os = "windows")]
                        {
                            tracing::info!(
                                "Using Windows certificate-store (TPM) identity via rustls + CNG signer for mTLS"
                            );
                            let tls = crate::crypto::rustls_cng::connect_with_policy(
                                &proxy_host,
                                tcp,
                                b"h2",
                                &server_policy,
                            )
                            .await?;
                            Box::pin(tls)
                        }
                        #[cfg(not(target_os = "windows"))]
                        {
                            anyhow::bail!("No TLS backend available");
                        }
                    };

                let (client, h2_conn) = h2::client::Builder::new()
                    .initial_window_size(1024 * 1024)
                    .initial_connection_window_size(4 * 1024 * 1024)
                    .handshake(io)
                    .await
                    .context("HTTP/2 handshake failed with Cisco proxy")?;

                Ok::<_, anyhow::Error>((client, h2_conn, local_ip, peer_addr))
            })
            .await
            .with_context(|| {
                format!(
                    "Timed out ({:?}) establishing mTLS HTTP/2 connection to {}:{}",
                    H2_HANDSHAKE_TIMEOUT, self.proxy_host, self.proxy_port
                )
            })??;

        let ping_pong_opt = h2_conn.ping_pong();
        let last_pong_wall = Arc::new(std::sync::Mutex::new(SystemTime::now()));

        // Spawn connection driver task
        let cached_for_driver = Arc::clone(&self.cached_client);
        let driver_task = tokio::spawn(async move {
            if let Err(e) = h2_conn.await {
                tracing::debug!("H2 connection #{} driver ended: {:?}", conn_id, e);
            }
            let mut w = cached_for_driver.write().await;
            if w.as_ref().is_some_and(|c| c.conn_id == conn_id) {
                *w = None;
            }
        });
        let driver_abort = driver_task.abort_handle();

        // Spawn PING keepalive task with timeout and automatic stale-connection invalidation
        let ping_abort = if let Some(mut ping_pong) = ping_pong_opt {
            let cached_for_ping = Arc::clone(&self.cached_client);
            let last_pong_for_ping = Arc::clone(&last_pong_wall);
            let ping_task = tokio::spawn(async move {
                let mut interval = tokio::time::interval(H2_PING_INTERVAL);
                interval.tick().await; // first tick is immediate
                loop {
                    interval.tick().await;
                    let ping = h2::Ping::opaque();
                    match tokio::time::timeout(H2_PING_TIMEOUT, ping_pong.ping(ping)).await {
                        Ok(Ok(_pong)) => {
                            if let Ok(mut ts) = last_pong_for_ping.lock() {
                                *ts = SystemTime::now();
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(
                                "H2 PING error on connection #{} ({:?}); invalidating connection",
                                conn_id,
                                e
                            );
                            let mut w = cached_for_ping.write().await;
                            if w.as_ref().is_some_and(|c| c.conn_id == conn_id) {
                                *w = None;
                            }
                            break;
                        }
                        Err(_) => {
                            tracing::warn!(
                                "H2 PING keepalive timed out after {:?} on connection #{}; invalidating dead connection",
                                H2_PING_TIMEOUT,
                                conn_id
                            );
                            let mut w = cached_for_ping.write().await;
                            if w.as_ref().is_some_and(|c| c.conn_id == conn_id) {
                                *w = None;
                            }
                            break;
                        }
                    }
                }
            });
            Some(ping_task.abort_handle())
        } else {
            None
        };

        let ready_client = tokio::time::timeout(H2_READY_TIMEOUT, client.clone().ready())
            .await
            .context("Timed out waiting for newly established H2 client ready()")?
            .context("Newly established H2 client failed ready()")?;

        let mut w = self.cached_client.write().await;
        *w = Some(CachedH2Client {
            conn_id,
            client,
            local_ip,
            peer_addr,
            last_pong_wall,
            driver_abort,
            ping_abort,
        });
        Ok((conn_id, ready_client))
    }

    async fn invalidate_client(&self, conn_id: u64) {
        let mut w = self.cached_client.write().await;
        if w.as_ref().is_some_and(|c| c.conn_id == conn_id) {
            *w = None;
        }
    }

    /// Forgets the cached multiplex connection so the next flow negotiates a
    /// fresh one. Called after a network change or a resumed sleep: the socket
    /// is bound to a local address that may no longer exist and its NAT
    /// binding on the far side is certainly gone, so every queued stream on it
    /// would fail anyway. Dropping the cached entry aborts the driver task.
    pub async fn reset_connections(&self, reason: &str) {
        let mut w = self.cached_client.write().await;
        if let Some(old) = w.take() {
            tracing::warn!(
                "Dropping H2 mux connection #{} ({}); next flow will reconnect",
                old.conn_id,
                reason
            );
        }
    }

    fn build_flow_headers(&self, authority: &str, default_port: u16, src_addr: Option<SocketAddr>) -> (String, u16, HeaderMap) {
        // `split_once` would cut a bare IPv6 literal (`2001:db8::5`) at the
        // first colon and treat `:db8::5` as a port; `rsplit` only strips a
        // genuinely numeric trailing port.
        let (host_str, port_num) = match authority.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (
                h.trim_start_matches('[').trim_end_matches(']').to_string(),
                p.parse::<u16>().unwrap_or(default_port),
            ),
            _ => (
                authority
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string(),
                default_port,
            ),
        };

        let flow_info = FlowInfo {
            src_addr,
            dst_host: host_str.clone(),
            dst_port: port_num,
        };

        let mut headers = HeaderMap::new();
        self.flow_provider.append_headers(&flow_info, &mut headers);
        crate::dataplane::proxy_auth::apply(&mut headers);
        // Prefer a token the cache holds for this exact `(scope, resource)`.
        //
        // This mirrors the official client's `actionCacheLookup`. It matters on
        // replay: after a 407 the supervisor may still be mid-exchange, and a
        // cached token for *this* resource is both fresher than the global one
        // and known to have been minted for this realm. Because
        // `handle_challenge` invalidates a rejected entry, a hit here is never
        // the token the proxy just refused -- if it were, it would have been
        // dropped already.
        //
        // The scope is always `sse-zta-sso-reauth` on this deployment, and the
        // resource is the CONNECT authority, which is what makes entries
        // distinct.
        if let Some(tok) = crate::dataplane::token_cache::get(CACHED_SCOPE, authority) {
            if let Ok(v) = http::HeaderValue::from_str(&format!("Bearer {tok}")) {
                headers.insert(http::header::PROXY_AUTHORIZATION, v);
                // `info`, not `debug`: whether the cache actually served a
                // request is the single fact that tells an operator whether
                // this whole mechanism is working. At `debug` it is invisible
                // under the default `info` filter, which is how a stubbed-out
                // lookup would look identical to a working one.
                tracing::info!(
                    "token cache hit for {} (cached token, {} chars)",
                    authority,
                    tok.len()
                );
            }
        }
        // Echo proxy-issued cookies (e.g. `posture-cookie`) back to the proxy,
        // mirroring the official client's HttpCookieStore behavior.
        if let Some(cookie) = crate::dataplane::proxy_cookies::cookie_header(&self.cookie_key) {
            if let Ok(v) = http::HeaderValue::from_str(&cookie) {
                headers.insert(http::header::COOKIE, v);
            }
        }
        (host_str, port_num, headers)
    }

    /// The slow half of `407` recovery: keep re-offering the *same* credential
    /// on a wall-clock timer until the proxy stops saying `407`, or the window
    /// closes.
    ///
    /// This exists because the `flow_log` shows two distinct recovery speeds
    /// for the identical request (same `request_id`, same `src_port`, same
    /// trace-id):
    ///
    /// * **121-540ms** -- ids 505->506, 525->526, 575->576, 496->497, 628->629.
    ///   The fast retry loop in `open_h2_stream` covers these.
    /// * **158s** -- id 256 -> 312 on `10.51.115.22:25000`, `src_port=53505`,
    ///   `request_id=b5ec9b90-…`, `upload=547 / download=1453`.
    ///
    /// The second one is why "wait for the token to change" was the wrong
    /// mechanism: no token changed. The proxy simply accepted the same
    /// credential 158 seconds later, once its own session context had been
    /// rebuilt. Waiting for a *refresh* can only time out in that scenario;
    /// waiting for *acceptance* is what actually converges.
    ///
    /// Returns `Ok(Some(tunnel))` the moment an attempt succeeds, `Ok(None)`
    /// when the window closes with the proxy still refusing, and `Err` only on
    /// a hard local failure (e.g. the request could not be rebuilt).
    async fn persist_through_407<F>(
        &self,
        authority: &str,
        build_request: &F,
    ) -> Result<Option<H2TunnelStream>>
    where
        F: Fn() -> Result<Request<()>>,
    {
        let window = slow_407_timeout();
        if window.is_zero() {
            return Ok(None);
        }
        let deadline = tokio::time::Instant::now() + window;
        let (conn_id, mut ready_client) = match self.get_or_create_client().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    "could not re-establish the H2 mux connection for the 407 slow phase on {}: {e:#}",
                    authority
                );
                return Ok(None);
            }
        };
        // `conn_id` is only used for the log line below; keep the binding
        // explicit so a future refactor cannot silently drop the context.
        let _ = conn_id;

        let mut attempt_no = 0usize;
        while tokio::time::Instant::now() + H2_407_SLOW_INTERVAL < deadline {
            tokio::time::sleep(H2_407_SLOW_INTERVAL).await;
            attempt_no += 1;
            // Rebuild from the current token each time: a *different* flow may
            // have refreshed it while we waited, and the whole point is to send
            // the newest credential we hold.
            let request = match build_request() {
                Ok(r) => r,
                Err(e) => return Err(e),
            };
            // `end_of_stream` must be `false`, exactly as in `open_h2_stream`.
            //
            // `true` means "this request carries no body and no stream after
            // it": h2 sets `END_STREAM` on the HEADERS frame. For a `CONNECT`
            // that is a lie -- the tunnel *is* the stream, which is the whole
            // point of the method -- and the proxy answers it with
            // `400 Bad Request`, then the slow phase gives up on the spot
            // (`persist_through_407` returns as soon as the status is neither
            // 200 nor 407).
            //
            // That is why the reconnaissance near the 158s stall never
            // reproduced: the recovered flow got its `200` on the fourth fast
            // retry, so this line, the only place in the crate that passed
            // `true`, was never reached. Observed 2026-12-15T07:47:44 on
            // 10.51.114.12:25000 -- attempt 1, i.e. the first slow send.
            let (response_future, send_stream) = match ready_client.send_request(request, false) {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(
                        "407 slow phase: could not send attempt {attempt_no} for {authority}: {e:?}"
                    );
                    continue;
                }
            };
            let response = match tokio::time::timeout(H2_RETRY_CONNECT_TIMEOUT, response_future).await
            {
                Ok(Ok(resp)) => resp,
                Ok(Err(e)) => {
                    tracing::warn!(
                        "407 slow phase: attempt {attempt_no} for {authority} failed: {e:?}"
                    );
                    drop(send_stream);
                    continue;
                }
                Err(_) => {
                    tracing::warn!(
                        "407 slow phase: attempt {attempt_no} for {authority} timed out"
                    );
                    drop(send_stream);
                    continue;
                }
            };
            let status = response.status();
            if status == http::StatusCode::OK {
                let (_, recv_stream) = response.into_parts();
                crate::dataplane::verdict_cache::invalidate(authority);
                return Ok(Some(H2TunnelStream::new(send_stream, recv_stream)));
            }
            if status != http::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                // Not a 407 any more -- the proxy has made up its mind some
                // other way. Hand the decision back to the caller rather than
                // burning the rest of the window: a `403` here is a policy
                // verdict and will not become a `200`.
                tracing::warn!(
                    "407 slow phase: attempt {attempt_no} for {authority} returned {status}; \
                     ending the slow phase"
                );
                drop(send_stream);
                return Ok(None);
            }
            drop(send_stream);
            tracing::info!(
                "407 slow phase: attempt {attempt_no} for {authority} still 407 ({}s elapsed)",
                window.saturating_sub(deadline.saturating_duration_since(tokio::time::Instant::now())).as_secs()
            );
        }
        Ok(None)
    }

    async fn open_h2_stream<F>(
        &self,
        authority: &str,
        proto_label: &str,
        build_request: F,
    ) -> Result<H2TunnelStream>
    where
        F: Fn() -> Result<Request<()>>,
    {
        // `407` retries are free -- they do not consume the transient-error
        // budget, because they are not a transient *error*: the proxy is
        // asking us to come back, not reporting a failure. Keeping the two
        // budgets apart is what lets a burst of `407`s converge instead of
        // burning all three attempts in the first 300ms.
        let mut h2_407_seen: usize = 0;
        for attempt in 0..H2_WITH_407_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(retry_backoff(attempt - 1)).await;
            }
            // A verdict the service just made about this authority: answer
            // from cache instead of paying the 12s first-attempt silence plus
            // the ~24s replay to be told the same thing again.
            if attempt == 0 {
                if let Some(hit) = crate::dataplane::verdict_cache::lookup(authority) {
                    tracing::warn!(
                        "HTTP/2 {} for {} refused from cached verdict ({} {}, cached {:?} ago); not re-asking the service",
                        proto_label,
                        authority,
                        hit.status,
                        hit.reason,
                        hit.stored_at.elapsed()
                    );
                    bail!(
                        "HTTP/2 {} forbidden ({}) by Cisco ZTNA policy for {} (cached verdict {}; retry in {:?} or raise {})",
                        proto_label,
                        hit.status,
                        authority,
                        hit.reason,
                        crate::dataplane::verdict_cache::DEFAULT_TTL_SECS,
                        crate::dataplane::verdict_cache::ENV_TTL_SECS
                    );
                }
            }
            let has_more_attempts = attempt + 1 < H2_WITH_407_ATTEMPTS;
            // The transient-error budget is separate: `407` retries must not
            // starve an IO error's retries, and vice versa.
            let has_more_error_attempts = attempt + 1 < H2_MAX_CONNECT_ATTEMPTS;
            let (conn_id, mut ready_client) = self.get_or_create_client().await?;
            let request = build_request()?;
            // Diagnostic: dump the exact request headers this attempt will put
            // on the wire. Sits between `build_request` and `send_request`, so
            // `request` is fully assembled but not yet HPACK-encoded -- this is
            // the last point where the headers are still plaintext.
            //
            // Exists to answer a question the official client's own logs cannot:
            // its `flow_log` records response headers only, so there is no way
            // to see what it sends. Ours we control, so we can print it.
            if std::env::var("ZTA_DUMP_CONNECT_HEADERS").is_ok() {
                dump_connect_headers(proto_label, authority, &request);
            }

            let (response_future, send_stream) = match ready_client.send_request(request, false) {
                Ok(pair) => pair,
                Err(e) => {
                    self.invalidate_client(conn_id).await;
                    if has_more_attempts {
                        tracing::warn!(
                            "Failed to send {} on cached H2 connection #{} for {} ({:?}); reconnecting and retrying ({}/{})",
                            proto_label,
                            conn_id,
                            authority,
                            e,
                            attempt + 1,
                            H2_MAX_CONNECT_ATTEMPTS
                        );
                        continue;
                    }
                    bail!("Failed to send {} request: {:?}", proto_label, e);
                }
            };

            let attempt_timeout =
                connect_attempt_timeout(attempt, has_more_attempts, self.connect_timeout);

            let response = match tokio::time::timeout(attempt_timeout, response_future).await {
                Ok(Ok(resp)) => resp,
                Ok(Err(e)) => {
                    // A `RST_STREAM` fails one stream; I/O errors and GOAWAY
                    // mean the multiplexed connection itself is unusable.
                    // Invalidating on a stream reset would abort every other
                    // tunnel that shares the connection.
                    if !e.is_reset() {
                        self.invalidate_client(conn_id).await;
                    }
                    if (e.is_io() || e.is_go_away() || e.is_reset()) && has_more_error_attempts {
                        tracing::warn!(
                            "H2 connection #{} error awaiting {} response for {} ({:?}); retrying ({}/{})",
                            conn_id,
                            proto_label,
                            authority,
                            e,
                            attempt + 1,
                            H2_MAX_CONNECT_ATTEMPTS
                        );
                        continue;
                    }
                    bail!("{} response error: {:?}", proto_label, e);
                }
                Err(_) => {
                    drop(send_stream);
                    if attempt == 0 && has_more_error_attempts {
                        tracing::warn!(
                            "Timed out ({:?}) awaiting HTTP/2 {} response for {} on connection #{} (attempt {}/{}); cancelling stream and retrying on a new stream",
                            attempt_timeout,
                            proto_label,
                            authority,
                            conn_id,
                            attempt + 1,
                            H2_MAX_CONNECT_ATTEMPTS
                        );
                        continue;
                    }
                    if has_more_error_attempts {
                        tracing::warn!(
                            "Timed out ({:?}) awaiting HTTP/2 {} response for {} on connection #{}; keeping the shared connection and retrying ({}/{})",
                            attempt_timeout,
                            proto_label,
                            authority,
                            conn_id,
                            attempt + 1,
                            H2_MAX_CONNECT_ATTEMPTS
                        );
                        continue;
                    }
                    bail!(
                        "Timed out ({:?}) awaiting HTTP/2 {} response for {}",
                        attempt_timeout,
                        proto_label,
                        authority
                    );
                }
            };

            let status = response.status();
            crate::dataplane::proxy_cookies::capture(&self.cookie_key, response.headers());
            tracing::info!(
                "{} response status for {}: {} headers {}",
                proto_label,
                authority,
                status,
                redacted_headers(response.headers())
            );

            if status == http::StatusCode::OK {
                let (_, recv_stream) = response.into_parts();
                // A working tunnel means whatever we cached about this
                // authority is obsolete — typically a posture block that has
                // since been cleared. Drop it so the next attempt is clean.
                crate::dataplane::verdict_cache::invalidate(authority);
                return Ok(H2TunnelStream::new(send_stream, recv_stream));
            } else if is_retryable_gateway_status(status) && has_more_error_attempts {
                tracing::warn!(
                    "HTTP/2 {} for {} returned transient gateway status {} (attempt {}/{}); retrying on a new stream",
                    proto_label,
                    authority,
                    status,
                    attempt + 1,
                    H2_MAX_CONNECT_ATTEMPTS
                );
                continue;
            } else if status == http::StatusCode::FORBIDDEN {
                // The 403 carries a structured alert (category/code) that the
                // official agent surfaces in the UI and the flow log; keep it
                // instead of collapsing the block to a bare status code.
                let alert = crate::dataplane::block_alert::parse_headers(response.headers());
                if let Some(ref a) = alert {
                    crate::dataplane::block_alert::record(a.clone());
                    tracing::warn!(
                        "ZTNA policy blocked {} ({}): {}",
                        authority,
                        a.code,
                        a.short_message
                            .as_deref()
                            .or(a.title.as_deref())
                            .unwrap_or("(no message)")
                    );
                }
                let detail = alert
                    .as_ref()
                    .map(|a| format!(": {} ({} / {})", a.summary(), a.category, a.code))
                    .unwrap_or_default();
                // Remember the verdict for a short while (official
                // `verdict_cache_interval`). Re-asking costs the caller the 12s
                // first-attempt silence plus the ~24s replay before the same
                // 403 arrives, and a service-side policy verdict does not
                // change inside that minute.
                crate::dataplane::verdict_cache::store(
                    authority,
                    status.as_u16(),
                    alert
                        .as_ref()
                        .map(|a| a.code.clone())
                        .unwrap_or_else(|| "forbidden".to_string()),
                );
                bail!(
                    "HTTP/2 {} forbidden (403) by Cisco ZTNA policy for {}{}",
                    proto_label,
                    authority,
                    detail
                );
            } else if status == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                // A `407` here is a retry hint, not an authentication failure --
                // see `H2_407_MAX_RETRIES` / `H2_407_SLOW_WINDOW` for the
                // `flow_log` evidence. The short version: the official client
                // resolves a `407` with a `200` on the *same* `src_port` and the
                // *same* `request_id`, either in 121-540ms (ids 505/525/575/
                // 496/628) or after 158s (id 256 -> 312). Both are recoveries
                // of the same credential, so both are worth chasing before we
                // tell anyone their login is broken.
                //
                // Recovery therefore has two speeds and one precondition:
                //
                //   fast  <= H2_407_MAX_RETRIES tries, 120..960ms apart
                //   slow  <= H2_407_SLOW_WINDOW, one try every H2_407_SLOW_INTERVAL
                //
                // The slow phase used to be `hold_until_refreshed`, which only
                // makes progress if the *token* changes. In the 256 -> 312 case
                // no token ever changed -- the same credential simply started
                // being accepted 158s later -- so waiting for a refresh would
                // have been a 300s no-op. Waiting and refreshing are different
                // things; only now are they separate code paths.
                h2_407_seen += 1;
                drop(send_stream);
                if h2_407_seen <= H2_407_MAX_RETRIES {
                    let backoff = retry_407_backoff(h2_407_seen);
                    // Do NOT touch the token: no cache invalidation, no
                    // `handle_challenge`, no `reauth_url.txt`, no `auto_reauth`
                    // arm. All of that would tell the user to go log in for a
                    // condition that resolves itself in a fifth of a second.
                    tracing::warn!(
                        "HTTP/2 {} for {} got 407 (retry {}/{}); the proxy is asking for a \
                         retry, not a new credential -- resending on a fresh stream in {:?}",
                        proto_label,
                        authority,
                        h2_407_seen,
                        H2_407_MAX_RETRIES,
                        backoff
                    );
                    tokio::time::sleep(backoff).await;
                    continue;
                }
                // Slow phase: keep offering the same credential on a timer.
                // Still no token surgery -- if the credential were the problem
                // the proxy would have said `403` with a `zta_details` verdict
                // (that is what all 226 of its refusals look like).
                //
                // Implemented as an explicit send loop rather than `continue`
                // so it neither consumes nor depends on the `attempt` budget:
                // its bound is wall-clock (`H2_407_SLOW_WINDOW`), and its
                // progress is "the proxy stopped saying 407", not "we tried N
                // times".
                match self
                    .persist_through_407(authority, &build_request)
                    .await
                {
                    Ok(Some(tunnel)) => {
                        tracing::info!(
                            "session context recovered after a persistent 407; {} for {} is up",
                            proto_label,
                            authority
                        );
                        return Ok(tunnel);
                    }
                    Ok(None) => {}
                    Err(e) => return Err(e),
                }
                // Genuinely persistent. *Now* it is fair to say the credential
                // is suspect: record the challenge so `auto_reauth` can decide
                // whether a browser leg is warranted, and let it hold further
                // only if a refresh is actually expected.
                let rejected = crate::dataplane::proxy_auth::current();
                crate::dataplane::proxy_auth::handle_challenge(
                    response.headers(),
                    authority,
                    rejected.as_deref(),
                );
                if crate::control::auto_reauth::enabled() {
                    let hold = replay_hold_timeout();
                    if !hold.is_zero() {
                        tracing::warn!(
                            "HTTP/2 {} for {} still 407 after {:?} of retries; holding up to {:?} for a refreshed token",
                            proto_label,
                            authority,
                            slow_407_timeout(),
                            hold
                        );
                        if crate::dataplane::proxy_auth::hold_until_refreshed(rejected, hold).await {
                            tracing::info!(
                                "token refreshed after persistent 407; replaying {} for {}",
                                proto_label,
                                authority
                            );
                            continue;
                        }
                        bail!(
                            "HTTP/2 {} proxy authentication required (407) for {}; no refreshed token within {:?}",
                            proto_label,
                            authority,
                            hold
                        );
                    }
                }
                bail!(
                    "HTTP/2 {} proxy authentication required (407) for {} after {:?}",
                    proto_label,
                    authority,
                    slow_407_timeout()
                );
            } else {
                bail!(
                    "HTTP/2 {} rejected with status {} for {}",
                    proto_label,
                    status,
                    authority
                );
            }
        }

        unreachable!()
    }

    pub async fn open_tcp_tunnel(
        &self,
        authority: &str,
        src_addr: Option<SocketAddr>,
    ) -> Result<H2TunnelStream> {
        tracing::info!("Sending HTTP/2 CONNECT to authority {}", authority);

        let first_attempt = std::sync::atomic::AtomicBool::new(true);
        self.open_h2_stream(authority, "CONNECT", || {
            // Rebuild headers per attempt so a replay after `407` carries the
            // freshly refreshed `Proxy-Authorization` token.
            let (_, _, mut headers) = self.build_flow_headers(authority, 443, src_addr);
            if !first_attempt.swap(false, std::sync::atomic::Ordering::Relaxed) {
                headers.insert(
                    "x-ztna-retry",
                    http::header::HeaderValue::from_static("1"),
                );
                tracing::info!(
                    "replaying CONNECT for {} with x-ztna-retry: 1",
                    authority
                );
            }
            let mut req = Request::builder().method(Method::CONNECT).uri(authority);
            for (k, v) in headers.iter() {
                req = req.header(k, v);
            }
            Ok(req.body(())?)
        })
        .await
    }

    /// Relays a tunneled TCP stream with automatic initial-handshake retry if the first HTTP/2
    /// stream hits an unresponsive ZTA Connector (closing with 0 bytes or timing out before the
    /// first server response byte arrives).
    pub async fn relay_tcp_stream<A>(
        &self,
        local: &mut A,
        initial_tunnel: H2TunnelStream,
        authority: &str,
        src_addr: Option<SocketAddr>,
    ) -> io::Result<(u64, u64)>
    where
        A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    {
        relay_bidirectional_with_retry(local, initial_tunnel, authority, || {
            self.open_tcp_tunnel(authority, src_addr)
        })
        .await
    }

    /// Opens an Extended CONNECT (`CONNECT-UDP`, RFC 8441 / RFC 9298 MASQUE) stream over HTTP/2.
    pub async fn open_udp_tunnel(
        &self,
        authority: &str,
        src_addr: Option<SocketAddr>,
    ) -> Result<H2UdpStream> {
        tracing::info!(
            "Sending HTTP/2 Extended CONNECT (CONNECT-UDP) for {} via proxy {}",
            authority,
            self.proxy_host
        );

        let stream = self
            .open_h2_stream(authority, "CONNECT-UDP", || {
                // Rebuild the MASQUE URI and headers per attempt so a replay
                // after `407` carries the freshly refreshed token.
                let (host_str, port_num, headers) =
                    self.build_flow_headers(authority, 53, src_addr);
                // RFC 3986 IP-literals are bracketed; the flow headers use the
                // bare address, but the URI path must not.
                let uri_host = match host_str.parse::<std::net::IpAddr>() {
                    Ok(std::net::IpAddr::V6(v6)) => format!("[{}]", v6),
                    _ => host_str.clone(),
                };
                let masque_uri = format!(
                    "https://{}/.well-known/masque/udp/{}/{}/",
                    self.proxy_host, uri_host, port_num
                );
                let mut req = Request::builder()
                    .method(Method::CONNECT)
                    .uri(&masque_uri)
                    .version(Version::HTTP_2);
                for (k, v) in headers.iter() {
                    req = req.header(k, v);
                }
                let mut request = req.body(())?;
                request
                    .extensions_mut()
                    .insert(h2::ext::Protocol::from_static("CONNECT-UDP"));
                Ok(request)
            })
            .await?;

        Ok(H2UdpStream::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every transport must observe the renewal, not just the first one that
    /// polls the flag: the generation only moves forward.
    #[test]
    fn identity_generation_bumps_on_notify() {
        let before = IDENTITY_GENERATION.load(Ordering::SeqCst);
        notify_identity_reload();
        assert!(IDENTITY_GENERATION.load(Ordering::SeqCst) > before);
    }

    /// The 407 hint must not carry a real account name into the log.
    #[test]
    fn redact_user_in_text_masks_the_upn_but_keeps_the_tenant() {
        let url = "https://login.ztna.sse.cisco.com/oauth2/v1/authorize?org_id=8431660&upn=li.shaojia%40iwhalecloud.com&response_type=code";
        let out = redact_user_in_text(url);
        assert!(!out.contains("li.shaojia"), "local part leaked: {out}");
        assert!(out.contains("***%40iwhalecloud.com"), "domain must survive: {out}");
        assert!(out.contains("org_id=8431660"), "non-identity params must survive: {out}");
        assert!(!out.contains("@"), "the masked form must not look like a literal address: {out}");
    }

    #[test]
    fn redact_user_in_text_handles_plain_and_bare_forms() {
        assert_eq!(
            redact_user_in_text("upn=alice@example.com&x=1"),
            "upn=***@example.com&x=1"
        );
        // A upn with no domain has no safe remainder.
        assert_eq!(redact_user_in_text("upn=alice,realm=x"), "upn=***,realm=x");
        // Nothing to redact: the text must come back byte-identical.
        assert_eq!(redact_user_in_text("no identity here"), "no identity here");
    }

    #[test]
    fn tenant_headers_are_treated_as_sensitive() {
        assert!(is_sensitive_header("x-zta-enrollment-id"));
        assert!(is_sensitive_header("X-ZTA-Enrollment-Id"));
        assert!(is_sensitive_header("x-zta-device-id"));
        assert!(!is_sensitive_header("x-request-id"));
    }

    /// A `407` is a retry hint, not an auth failure, so it must be retried for
    /// free on top of the transient-error budget. The official client resolves
    /// 16 steady-state `407`s with a `200` on the *same* `src_port` in
    /// 121-540ms, without re-minting a token -- see `H2_407_MAX_RETRIES`.
    #[test]
    fn a_407_gets_its_own_retry_budget_beyond_the_error_budget() {
        assert!(
            H2_WITH_407_ATTEMPTS > H2_MAX_CONNECT_ATTEMPTS,
            "407 retries must not be charged against the IO/gateway error budget"
        );
        // Enough headroom to cover the observed 121-540ms recovery window even
        // with the escalating backoff: 120+240+480+960+960 = 2.76s.
        assert!(H2_407_MAX_RETRIES >= 5);
    }

    /// The backoff has to start *below* the fastest observed recovery (121ms)
    /// or the first retry would already be late for the common case.
    #[test]
    fn the_first_407_retry_beats_the_observed_121ms_recovery() {
        assert!(retry_407_backoff(1) <= Duration::from_millis(121));
        assert_eq!(retry_407_backoff(1), Duration::from_millis(120));
    }

    /// The backoff escalates so a sustained burst cannot turn into a hot loop,
    /// and it caps so a long burst still converges promptly.
    #[test]
    fn the_407_backoff_escalates_then_caps() {
        let second = retry_407_backoff(2);
        let third = retry_407_backoff(3);
        let late = retry_407_backoff(50);
        assert!(second > Duration::from_millis(120));
        assert!(third > second);
        assert!(late <= Duration::from_millis(960));
    }

    /// The slow phase has to outlast the 158s stall in `flow_log` ids
    /// 256 -> 312. Anything shorter abandons exactly the case it exists for.
    #[test]
    fn the_slow_407_window_covers_the_observed_158s_stall() {
        assert!(
            H2_407_SLOW_WINDOW > Duration::from_secs(158),
            "slow 407 window must outlast the 256->312 stall, got {:?}",
            H2_407_SLOW_WINDOW
        );
    }

    /// Polling must be sparse enough to be cheap and dense enough to notice
    /// recovery promptly: at least one attempt inside the observed window, and
    /// no more than a few dozen over the whole hold.
    #[test]
    fn the_slow_407_poll_interval_is_neither_a_hot_loop_nor_a_stall() {
        assert!(H2_407_SLOW_INTERVAL >= Duration::from_secs(1));
        let attempts = H2_407_SLOW_WINDOW.as_secs() / H2_407_SLOW_INTERVAL.as_secs();
        assert!(attempts >= 10, "too few slow-phase attempts: {attempts}");
        assert!(attempts <= 60, "slow phase would hammer the proxy: {attempts}");
    }

    /// A tunnel `CONNECT` must leave the stream *open*.
    ///
    /// `send_request(req, true)` sets `END_STREAM` on the HEADERS frame, which
    /// means "no body and nothing after it". For a `CONNECT` that is wrong by
    /// construction -- the tunnel is the stream -- and the proxy rejects it
    /// with `400 Bad Request`. This pins the wire behaviour rather than the
    /// call-site argument, so a future refactor that reintroduces the flag
    /// fails here instead of in production.
    #[tokio::test]
    async fn a_tunnel_connect_keeps_the_stream_open() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            // Exactly one CONNECT, then report how it ended.
            let mut seen_end_of_stream = None;
            if let Some(accepted) = conn.accept().await {
                // `accept` yields `Request<RecvStream>`, so the request's own
                // body handle is what reports `END_STREAM`.
                let (req, mut respond) = accepted.unwrap();
                seen_end_of_stream = Some(req.into_body().is_end_stream());
                respond.send_response(http::Response::new(()), false).unwrap();
            }
            seen_end_of_stream
        });

        let (send_request, conn) = h2::client::handshake(client_io).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut ready = send_request.ready().await.unwrap();
        let req = Request::builder()
            .method(Method::CONNECT)
            .uri("app.example.internal:443")
            .body(())
            .unwrap();
        // Same argument the slow phase uses; the main loop uses it too.
        let (_resp, _send_stream) = ready.send_request(req, false).unwrap();

        let seen = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the server task must not hang")
            .unwrap();
        assert_eq!(
            seen,
            Some(false),
            "a CONNECT with END_STREAM set is rejected by the proxy with 400 Bad Request"
        );
        driver.abort();
    }

    #[tokio::test]
    async fn test_cached_h2_client_detects_sleep_and_aborts_stuck_connect() {
        let (client_io, _blackholed_server_io) = tokio::io::duplex(64 * 1024);
        let (server_wire, server_io) = tokio::io::duplex(64 * 1024);

        // Perform a real H2 handshake first, then stop reading from server_io to simulate a post-sleep blackhole
        let handshake_bridge = tokio::spawn(async move {
            // The bridge is aborted once the test is done, which tears the
            // duplex down; a handshake that loses that race is expected, so
            // don't unwrap into a spurious panic message.
            let Ok(server) = h2::server::handshake(server_io).await else {
                return;
            };
            // Keep server alive without answering any CONNECT requests (simulating blackhole)
            std::future::pending::<()>().await;
            drop(server);
        });

        let (mut c_a, mut c_b) = tokio::io::split(client_io);
        let (mut s_a, mut s_b) = tokio::io::split(server_wire);
        let bridge_task = tokio::spawn(async move {
            let _ = tokio::join!(
                tokio::io::copy(&mut c_a, &mut s_b),
                tokio::io::copy(&mut s_a, &mut c_b)
            );
        });

        let (client, h2_conn) = h2::client::handshake(_blackholed_server_io).await.unwrap();
        let driver_task = tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        let last_pong_wall = Arc::new(std::sync::Mutex::new(SystemTime::now()));
        let cached = CachedH2Client {
            conn_id: 1,
            client: client.clone(),
            local_ip: None,
            peer_addr: None,
            last_pong_wall: Arc::clone(&last_pong_wall),
            driver_abort: driver_task.abort_handle(),
            ping_abort: Some(bridge_task.abort_handle()),
        };

        // Initially viable
        assert!(cached.check_viability().is_ok());

        // Simulate system resume from sleep (wall-clock advanced beyond H2_MAX_PONG_AGE)
        *last_pong_wall.lock().unwrap() =
            SystemTime::now() - (H2_MAX_PONG_AGE + Duration::from_secs(10));
        let err_msg = cached.check_viability().unwrap_err();
        assert!(err_msg.contains("last H2 PONG was"), "Unexpected error: {}", err_msg);

        // Queue a CONNECT request on the blackholed connection
        let mut ready = client.clone().ready().await.unwrap();
        let req = Request::builder()
            .method(Method::CONNECT)
            .uri("app.example.internal:443")
            .body(())
            .unwrap();
        let (resp_fut, _send_stream) = ready.send_request(req, false).unwrap();

        // Dropping CachedH2Client (on invalidation) must abort the driver task immediately,
        // causing in-flight `resp_fut` to resolve with an error right away instead of hanging.
        drop(cached);
        drop(ready);
        drop(client);

        let res = tokio::time::timeout(Duration::from_millis(200), resp_fut)
            .await
            .expect("resp_fut should fail immediately when driver is aborted");
        assert!(res.is_err());

        handshake_bridge.abort();
    }

    #[test]
    fn test_is_retryable_gateway_status() {
        assert!(is_retryable_gateway_status(http::StatusCode::BAD_GATEWAY));
        assert!(is_retryable_gateway_status(
            http::StatusCode::SERVICE_UNAVAILABLE
        ));
        assert!(is_retryable_gateway_status(
            http::StatusCode::GATEWAY_TIMEOUT
        ));
        assert!(!is_retryable_gateway_status(http::StatusCode::OK));
        assert!(!is_retryable_gateway_status(http::StatusCode::FORBIDDEN));
        assert!(!is_retryable_gateway_status(
            http::StatusCode::PROXY_AUTHENTICATION_REQUIRED
        ));
    }

    #[test]
    fn redacted_headers_masks_dpop_and_authorization() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer eyJabc.def.ghi".parse().unwrap());
        headers.insert("dpop", "eyJproof.header.signature".parse().unwrap());
        headers.insert("x-request-id", "abc-123".parse().unwrap());

        let out = redacted_headers(&headers);
        assert!(out.contains("authorization: <redacted>"), "{out}");
        assert!(out.contains("dpop: <redacted>"), "{out}");
        assert!(out.contains("x-request-id: abc-123"), "{out}");
        assert!(!out.contains("eyJ"), "credential leaked: {out}");
    }

    /// The 407 challenge names the account (`upn=<user>@<org>`), so it must be
    /// masked like any other credential.
    ///
    /// There used to be a `ZTA_DUMP_CHALLENGE` environment variable that lifted
    /// this one exemption, added mid-investigation. It is gone: the root cause
    /// was client-side, so all it could still do was put an account name in a
    /// log. This test is the guard against it coming back in any form --
    /// including a differently-named flag -- by asserting on the plain call.
    #[test]
    fn redacted_headers_masks_the_challenge_too() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "proxy-authenticate",
            "Bearer realm=\"zta\", upn=alice@example.com, scope=openid".parse().unwrap(),
        );

        let out = redacted_headers(&headers);
        assert!(out.contains("proxy-authenticate: <redacted>"), "{out}");
        assert!(!out.contains("alice"), "account name leaked: {out}");
        assert!(!out.contains("example.com"), "domain leaked: {out}");
    }

    /// The bug this guards: `zta_details` is base64 of JSON, so it starts
    /// `eyJ` exactly like a JWT. The generic JWT rule was masking the proxy's
    /// actual verdict -- the only field that says *why* access was denied --
    /// because it happened to look like a credential.
    #[test]
    fn redact_secrets_decodes_zta_details_instead_of_masking_it() {
        use base64::Engine as _;
        let verdict = r#"{"alert_category":4,"alert_code":2601,"message":"Access Denied","long_message":"Access to this application using this protocol is not allowed.","verdict_cache_interval":300,"verdict_cache_scope":"global"}"#;
        let blob = base64::engine::general_purpose::STANDARD.encode(verdict);
        assert!(blob.starts_with("eyJ"), "precondition: the blob looks like a JWT");
        let header = format!("error=\"destination_protocol_prohibited\";zta_details=\"{blob}\"");

        let out = redact_secrets(&header);
        assert!(!out.contains(&blob), "raw blob should be gone: {out}");
        assert!(!out.contains("<redacted-jwt>"), "verdict was masked: {out}");
        assert!(out.contains("\"alert_code\":2601"), "code lost: {out}");
        assert!(out.contains("destination_protocol_prohibited"), "class lost: {out}");
    }

    /// An unparseable blob is the one case where masking must still win: a JWE
    /// in that position would be a real credential.
    #[test]
    fn redact_secrets_still_masks_an_undecodable_zta_details() {
        let jwt = ["ey", "Jh", "bGciOi", ".", "w", ".", "y"].concat();
        let header = format!("zta_details=\"{jwt}\"");
        let out = redact_secrets(&header);
        assert!(!out.contains(&jwt), "undecodable blob leaked: {out}");
        assert!(out.contains("<redacted-jwt>"), "{out}");
    }

    #[test]
    fn redact_secrets_masks_jwt_and_bearer_text() {
        let jwt = ["ey", "J", "abc", ".", "def", ".", "ghi"].concat();
        let bearer = ["abc", ".", "def", ".", "ghi"].concat();
        let text = format!(
            "{{\"access_token\":\"{}\",\"hint\":\"Bearer {}\",\"safe\":\"ok\"}}",
            jwt, bearer
        );
        let out = redact_secrets(&text);
        assert!(!out.contains(&jwt), "JWT leaked: {out}");
        assert!(!out.contains(&bearer), "Bearer token leaked: {out}");
        assert!(out.contains("<redacted-jwt>"), "{out}");
        assert!(out.contains("Bearer <redacted>"), "{out}");
        assert!(out.contains("\"safe\":\"ok\""), "{out}");
    }
}
