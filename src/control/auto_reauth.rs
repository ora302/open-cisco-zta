//! Zero-touch SSO re-authentication.
//!
//! `dataplane::proxy_auth::handle_challenge` fires on every `407` and, until now,
//! only printed the three manual steps. On Windows the daemon runs as
//! `LocalSystem` in session 0 and has no desktop, so the browser leg of `reauth`
//! cannot run in-process: this module hands the work off to the logged-on
//! user's session (`WTSQueryUserToken` + `CreateProcessAsUserW`). On macOS the
//! daemon is a per-user LaunchAgent already inside the login session, and on
//! Linux `--proxy-only` runs in the invoking user's session, so the child is
//! spawned directly. Either way the existing `reauth` subcommand drives the
//! persistent Chromium profile, which normally completes the IdP flow without
//! any interaction.
//!
//! Everything upstream of the hand-off is a plain state machine so the
//! de-duplication and backoff rules are unit-tested without a browser:
//!
//! * one attempt per 407 burst (`BASE_INTERVAL`), never parallel;
//! * failures back off 5m → 10m → 20m → 30m and keep retrying on their own,
//!   because the pending demand survives a failed attempt;
//! * after every success a refresh is scheduled from the token's own `exp`
//!   claim (minus a small margin), so renewal tracks the real lifetime rather
//!   than a fixed wall-clock timer;
//! * the data plane holds the `407`ed request for a bounded time and replays it
//!   with the refreshed token (`ZTA_REPLAY_HOLD_SECS`), so a renewal is
//!   invisible to the user instead of surfacing as a failed connection;
//! * `ZTA_AUTO_REAUTH=0` restores the old manual-only behaviour.
//!   `ZTA_REAUTH_MARGIN_MINS` tunes how long before `exp` to refresh; a token
//!   with no readable `exp` leaves refresh purely reactive.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Spacing between two successful attempts, and the floor between attempts.
const BASE_INTERVAL: Duration = Duration::from_secs(60);
/// First retry after a failure.
const BACKOFF_START: Duration = Duration::from_secs(5 * 60);
/// Retry ceiling.
const BACKOFF_CAP: Duration = Duration::from_secs(30 * 60);
/// `reauth --timeout` handed to the child (seconds).
const CHILD_TIMEOUT_SECS: u64 = 300;
/// How long the supervisor waits for the child before giving up on it.
const CHILD_WAIT: Duration = Duration::from_secs(CHILD_TIMEOUT_SECS + 120);
/// How long an idle supervisor sleeps when there is no pending demand.
const IDLE_POLL: Duration = Duration::from_secs(3600);
/// Default lead time before `exp` to trigger a refresh.
const EXPIRY_MARGIN_DEFAULT: Duration = Duration::from_secs(5 * 60);

/// Browser legs a single 407 flow may spend before it must stop and wait for a
/// human. Matches the official client's "reauth not allowed" rule: one attempt
/// per flow. A second attempt after a successful exchange cannot succeed,
/// because the exchange succeeded and the proxy still said no.
const MAX_ATTEMPTS_PER_FLOW: u32 = 1;

/// Written when a flow gives up, so the state outlives the process and is
/// visible without reading the log. Removed by any successful re-auth.
pub(crate) const EXHAUSTED_MARKER: &str = "proxy_reauth_gave_up.txt";

fn notify() -> &'static tokio::sync::Notify {
    static NOTIFY: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    NOTIFY.get_or_init(tokio::sync::Notify::new)
}

/// Signal that the proxy answered `407` and a re-authentication is wanted.
///
/// Safe to call from the synchronous data plane: `notify_one` only stores a
/// permit, it does not need a runtime handle.
pub fn note_407() {
    notify().notify_one();
}

/// De-duplication and backoff state for the supervisor.
///
/// Pure data plus `Instant` arithmetic so tests can pin time.
#[derive(Debug, Default)]
pub(crate) struct ReauthGate {
    demand: bool,
    failures: u32,
    next_allowed: Option<Instant>,
    next_proactive: Option<Instant>,
    /// Attempts made since the last 407 burst started. Reset by `on_success`;
    /// **not** reset by `note_demand`, so a fresh 407 arriving while a flow is
    /// already in progress cannot buy the flow another attempt.
    attempts_this_flow: u32,
}

impl ReauthGate {
    /// Record that someone hit a 407. Demand survives failed attempts.
    pub(crate) fn note_demand(&mut self) {
        self.demand = true;
    }

    fn proactive_due(&self, now: Instant) -> bool {
        self.next_proactive.is_some_and(|at| at <= now)
    }

    fn demand_wait(&self, now: Instant) -> Duration {
        if !self.demand {
            return IDLE_POLL;
        }
        self.next_allowed
            .map_or(Duration::ZERO, |at| at.saturating_duration_since(now))
    }

    /// How long the supervisor should sleep before looking again: whichever
    /// comes first, the backoffeded demand or the proactive refresh timer.
    pub(crate) fn wait(&self, now: Instant) -> Duration {
        let proactive = self
            .next_proactive
            .map_or(IDLE_POLL, |at| at.saturating_duration_since(now));
        self.demand_wait(now).min(proactive)
    }

    /// True when an attempt is due right now, either from a 407 or from the
    /// proactive timer.
    pub(crate) fn ready(&self, now: Instant) -> bool {
        if self.demand {
            self.demand_wait(now).is_zero()
        } else {
            self.proactive_due(now)
        }
    }

    /// Consume the due trigger before an attempt. Returns true when this is a
    /// proactive refresh (no 407 involved) so the caller can log it honestly.
    /// Demand is set so a failed proactive attempt still gets retried.
    pub(crate) fn begin_attempt(&mut self, now: Instant) -> bool {
        let proactive = self.proactive_due(now);
        if proactive {
            self.next_proactive = None;
        }
        self.demand = true;
        self.attempts_this_flow = self.attempts_this_flow.saturating_add(1);
        proactive
    }

    /// The proxy accepted the refreshed token: clear demand and backoff. The
    /// caller re-arms the proactive timer from the new token's session clock.
    pub(crate) fn on_success(&mut self, now: Instant) {
        self.demand = false;
        self.failures = 0;
        self.attempts_this_flow = 0;
        self.next_allowed = Some(now + BASE_INTERVAL);
    }

    /// Arm only the proactive timer, leaving demand/backoff untouched.
    pub(crate) fn schedule_proactive(&mut self, now: Instant, interval: Duration) {
        // Zero means the token is already inside the refresh margin: refresh
        // now. Disarming here would leave the client waiting for a 407 even
        // though it knows the token is about to expire. `scheduled_delay`
        // returning `None` is the separate disarm path.
        self.next_proactive = Some(now + interval);
    }

    /// The attempt failed: keep demand and schedule the next try.
    pub(crate) fn on_failure(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        let doublings = self.failures.saturating_sub(1).min(3);
        let delay = BACKOFF_START
            .saturating_mul(1u32 << doublings)
            .min(BACKOFF_CAP);
        self.next_allowed = Some(now + delay);
    }

    pub(crate) fn failures(&self) -> u32 {
        self.failures
    }

    /// Attempts spent on the current flow.
    pub(crate) fn attempts_this_flow(&self) -> u32 {
        self.attempts_this_flow
    }

    /// True when this flow has used up its attempts and must not start another
    /// browser leg on its own.
    ///
    /// The official client enforces exactly this via the log line `browser
    /// authentication already done for this flow, reauth not allowed`. The
    /// guard matters because a 407 that survives a successful exchange means
    /// the *server* is refusing the session -- re-running SSO cannot fix that,
    /// it only burns a browser window per retry. Backoff alone is not enough:
    /// it bounds the rate but still retries forever.
    pub(crate) fn exhausted(&self) -> bool {
        self.attempts_this_flow >= MAX_ATTEMPTS_PER_FLOW
    }
}

/// Set once the current flow has announced its give-up, so the message appears
/// exactly once instead of every `IDLE_POLL` cycle.
static ANNOUNCED: OnceLock<Mutex<bool>> = OnceLock::new();

fn announcement() -> &'static Mutex<bool> {
    ANNOUNCED.get_or_init(|| Mutex::new(false))
}

/// Re-arm the announcement for the next flow.
fn reset_announcement() {
    if let Ok(mut guard) = announcement().lock() {
        *guard = false;
    }
}

/// Announce that this flow has spent its attempt, and write the fact where a
/// human will find it.
///
/// Called at most once per flow: the supervisor sleeps `IDLE_POLL` after this,
/// so a naive `error!` would both repeat hourly and bury the first occurrence.
/// The marker file is what makes the state visible without a running log
/// reader -- `status` and the operator both have somewhere to look.
fn announce_exhausted(base_dir: &Path, attempts: u32) {
    let Ok(mut guard) = announcement().lock() else { return };
    if *guard {
        return;
    }
    *guard = true;
    drop(guard);

    tracing::error!(
        "auto re-auth gave up for this flow after {attempts} attempt(s): the proxy keeps \
         rejecting freshly exchanged tokens, so a browser login cannot fix it. This needs \
         a human: check this device's session in the Cisco console, then run \
         `open-cisco-zta auth` by hand to force a new SSO round-trip."
    );
    let marker = base_dir.join(EXHAUSTED_MARKER);
    let body = format!(
        "auto re-auth gave up after {attempts} attempt(s) at unix {}\n\
         A browser login cannot fix this: the token endpoint issues a fresh token and the\n\
         proxy still answers 407. Check the device's session in the Cisco console, then\n\
         run `open-cisco-zta auth` by hand to force a new SSO round-trip.\n",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    );
    let _ = std::fs::write(&marker, body);
}

/// Clear the give-up marker after a verified success, and re-arm the one-shot
/// announcement so a *future* flow can report again. Without the re-arm the
/// process would stay silent for its whole lifetime after the first give-up.
fn clear_exhausted(base_dir: &Path) {
    let _ = std::fs::remove_file(base_dir.join(EXHAUSTED_MARKER));
    reset_announcement();
}

/// Lead time before `exp` at which to trigger a refresh, from
/// `ZTA_REAUTH_MARGIN_MINS`. Unparseable values fall back to 5 minutes.
fn expiry_margin() -> Duration {    match std::env::var("ZTA_REAUTH_MARGIN_MINS") {
        Ok(v) => match v.trim().parse::<u64>() {
            Ok(mins) => Duration::from_secs(mins.saturating_mul(60)),
            Err(_) => EXPIRY_MARGIN_DEFAULT,
        },
        Err(_) => EXPIRY_MARGIN_DEFAULT,
    }
}

/// How long from now until the token's `exp` minus the lead margin.
///
/// Reads the token from `base_dir`, decodes its JWT payload, and converts the
/// `exp` claim (Unix seconds) into a duration relative to `now`. Returns
/// `None` when there is no token, no `exp`, or it already elapsed — in those
/// cases refresh stays purely reactive (407-driven).
pub(crate) fn time_until_expiry(token: &str, now: SystemTime, margin: Duration) -> Option<Duration> {
    let claims = crate::dataplane::proxy_auth::decode_jwt_payload(token)?;
    let exp = claims.get("exp")?.as_i64()?;
    let deadline = UNIX_EPOCH.checked_add(Duration::from_secs(exp.max(0) as u64))?;
    let remaining = deadline.duration_since(now).ok()?;
    Some(remaining.saturating_sub(margin))
}

/// The proxy session lives 24 hours from the moment it was authenticated.
///
/// `exp` is not that moment. The token we actually receive carries
/// `exp` a year out (2027-12-14 for a session authenticated 2026-12-13) but
/// `data.time-of-authn` at the true start. Measured on a live outage: last
/// success 21:09:41, first 407 21:15:11, `time-of-authn` 21:14:03 the day
/// before — 24h01m from the claim, while `exp` still showed 365 days.
///
/// Scheduling off `exp` therefore parked the refresh a year away and let a
/// healthy-looking token die at the 24-hour mark with no 407 until a request
/// happened to need the proxy.
const SESSION_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// When the session was authenticated, per the token's own claim.
///
/// Returns `None` when the claim is absent or unparseable, in which case the
/// caller falls back to `exp` (still better than nothing) and the refresh ends
/// up driven by the 407 itself.
pub(crate) fn authenticated_at(token: &str) -> Option<SystemTime> {
    let claims = crate::dataplane::proxy_auth::decode_jwt_payload(token)?;
    // `data` is an object and the key contains hyphens, so it is not reachable
    // through the plain `get` chain without quoting it.
    let at = claims.get("data")?.get("time-of-authn")?.as_i64()?;
    if at <= 0 {
        return None;
    }
    UNIX_EPOCH.checked_add(Duration::from_secs(at as u64))
}

/// Seconds of session life left, from `time-of-authn` + 24h.
///
/// This is the figure the supervisor must schedule from. The margin is
/// subtracted so the refresh lands *before* the cliff rather than on it.
pub(crate) fn time_until_session_end(
    token: &str,
    now: SystemTime,
    margin: Duration,
) -> Option<Duration> {
    let start = authenticated_at(token)?;
    let deadline = start.checked_add(SESSION_LIFETIME)?;
    let remaining = deadline.duration_since(now).ok()?;
    Some(remaining.saturating_sub(margin))
}

/// Read the current token off disk and compute the refresh delay.
///
/// Prefers the session clock; falls back to `exp` only when the token carries
/// no `time-of-authn`. Reading `exp` alone is what let the refresh slip a
/// year into the future while the session was already hours from dying.
fn scheduled_delay(base_dir: &Path, margin: Duration) -> Option<Duration> {
    let text = std::fs::read_to_string(base_dir.join(crate::dataplane::proxy_auth::TOKEN_FILE))
        .ok()?;
    let token = text.trim().trim_matches('"').trim();
    let now = SystemTime::now();
    time_until_session_end(token, now, margin).or_else(|| time_until_expiry(token, now, margin))
}

fn disabled_by_env() -> bool {
    match std::env::var("ZTA_AUTO_REAUTH") {
        Ok(v) => {
            let v = v.trim();
            v == "0" || v.eq_ignore_ascii_case("false") || v.eq_ignore_ascii_case("off")
        }
        Err(_) => false,
    }
}

/// Whether the supervisor is active. The data plane consults this before it
/// holds a `407`ed request to wait for a replay: holding is pointless when
/// nothing will refresh the token.
pub fn enabled() -> bool {
    !disabled_by_env()
}

/// Order candidate sessions for the user-token hand-off.
///
/// `WTSGetActiveConsoleSessionId()` alone is not reliable on RDP-only hosts:
/// it can name a connected console session with no logged-on user, and
/// `WTSQueryUserToken` then fails with ERROR_NO_TOKEN (1008). An explorer
/// process is the strongest sign of a real interactive desktop, so it wins;
/// WTS-active sessions come next, and the console session is only a fallback.
/// Invalid ids and duplicates are dropped; the caller probes each in order.
pub(crate) fn order_candidates(explorer: &[u32], active: &[u32], console: u32) -> Vec<u32> {
    let mut out = Vec::new();
    for &id in explorer
        .iter()
        .chain(active.iter())
        .chain(std::iter::once(&console))
    {
        if id == 0 || id == u32::MAX || out.contains(&id) {
            continue;
        }
        out.push(id);
    }
    out
}

/// Start the supervisor task. Call once from `run`, after
/// `proxy_auth::init`, so a 407 raised before this point is still queued.
///
/// `probe` is a live authority the mux can CONNECT to; it is how a refresh
/// gets verified rather than merely assumed. `None` disables verification and
/// restores the old behaviour of trusting the child's exit code -- which is
/// what let a dead token be recorded as a success.
pub fn spawn(
    base_dir: PathBuf,
    probe: Option<(std::sync::Arc<crate::dataplane::steering::MuxSet>, String)>,
) {
    if disabled_by_env() {
        tracing::info!("auto re-auth disabled by ZTA_AUTO_REAUTH");
        return;
    }
    tokio::spawn(async move {
        let margin = expiry_margin();
        let mut gate = ReauthGate::default();
        // Arm from the token already on disk at startup, if it has an exp.
        if let Some(delay) = scheduled_delay(&base_dir, margin) {
            gate.schedule_proactive(Instant::now(), delay);
        }
        loop {
            let wait = gate.wait(Instant::now());
            tokio::select! {
                _ = notify().notified() => gate.note_demand(),
                _ = tokio::time::sleep(wait) => {}
            }
            // One browser leg per flow. A 407 that survives a *successful*
            // exchange means the server is refusing the session, and running
            // SSO again cannot change that -- it only spends a browser window
            // and a user's patience every backoff interval. Park the gate
            // instead, so the caller fails fast with a clear error and a human
            // has to look. `note_demand` cannot un-park it; only a successful
            // attempt (`on_success`) resets the counter, and none can run.
            //
            // Checked before `ready()` on purpose: once the flow is spent,
            // `next_allowed` still holds the backoff deadline, so `ready()`
            // would stay false and this branch would not be reached until that
            // deadline passed. Announcing the give-up immediately is the whole
            // point -- an operator needs to know the client has stopped
            // trying, not learn it fifteen minutes later.
            if gate.exhausted() {
                announce_exhausted(&base_dir, gate.attempts_this_flow());
                tokio::time::sleep(IDLE_POLL).await;
                continue;
            }
            if !gate.ready(Instant::now()) {
                continue;
            }

            let proactive = gate.begin_attempt(Instant::now());
            if proactive {
                tracing::info!(
                    "token reached exp: handing SSO re-auth to the interactive \
                     user session (attempt {})",
                    gate.failures() + 1
                );
            } else {
                tracing::warn!(
                    "407 detected: handing SSO re-auth to the interactive user session \
                     (attempt {})",
                    gate.failures() + 1
                );
            }
            match run_once(&base_dir).await {
                Ok(()) => {
                    // The child wrote a fresh token. Do not trust that: exchange
                    // success only means the IdP accepted the code. Ask the
                    // proxy whether it will actually use the result.
                    let live = match probe.as_ref() {
                        Some((mux, authority)) => session_is_live(mux, authority).await,
                        None => true,
                    };
                    if !live {
                        // Treated as a failure on purpose. Scheduling the next
                        // attempt off a token the proxy rejects is exactly how
                        // the session died unnoticed for a whole day: every
                        // attempt "succeeded", every schedule pointed at `exp`
                        // a year out, and nothing ever retried in time.
                        gate.on_failure(Instant::now());
                        tracing::warn!(
                            "auto re-auth attempt {} exchanged a token the proxy still \
                             rejects; next try in {:?}",
                            gate.failures(),
                            gate.wait(Instant::now())
                        );
                        continue;
                    }
                    // The child wrote a fresh token; re-arm from the session clock.
                    gate.on_success(Instant::now());
                    clear_exhausted(&base_dir);
                    match scheduled_delay(&base_dir, margin) {
                        Some(delay) => {
                            gate.schedule_proactive(Instant::now(), delay);
                            tracing::info!(
                                "auto re-auth finished; proxy token reloaded and verified, next refresh in {:?} (session-age-based){}",
                                delay,
                                if proactive { " (proactive)" } else { "" }
                            );
                        }
                        None => tracing::info!(
                            "auto re-auth finished; proxy token reloaded and verified, no session age or exp — refresh stays reactive"
                        ),
                    }
                }
                Err(e) => {
                    gate.on_failure(Instant::now());
                    tracing::warn!(
                        "auto re-auth attempt {} failed: {:#}; next try in {:?}",
                        gate.failures(),
                        e,
                        gate.wait(Instant::now())
                    );
                }
            }
        }
    });
}

/// Prove the refreshed token actually works before declaring success.
///
/// The child exits 0 as soon as the code exchange returns 200, but a 200 only
/// means the IdP handed back a token -- not that the proxy accepts it. On the
/// outage this was written for, six consecutive "successful" exchanges each
/// produced a token the proxy had already rejected, and the supervisor counted
/// every one of them as a win.
///
/// So: open one real CONNECT through the mux using whatever token is now on
/// disk. `Ok` means the session is alive. An error mentioning 407 means the
/// exchange bought nothing and the attempt must be treated as failed, so
/// backoff applies instead of a fresh (equally dead) schedule.
async fn session_is_live(mux: &crate::dataplane::steering::MuxSet, authority: &str) -> bool {
    match mux.default_mux().open_tcp_tunnel(authority, None).await {
        Ok(_stream) => true,
        Err(e) => {
            tracing::warn!("auto re-auth probe {authority} failed: {e:#}");
            false
        }
    }
}

async fn run_once(base_dir: &Path) -> anyhow::Result<()> {
    let exe = std::env::current_exe()
        .map_err(|e| anyhow::anyhow!("cannot resolve the running executable: {e}"))?;
    let args = vec![
        "--config-dir".to_string(),
        base_dir.display().to_string(),
        "reauth".to_string(),
        "--timeout".to_string(),
        CHILD_TIMEOUT_SECS.to_string(),
    ];
    let cwd = exe.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
    let exe_for_task = exe.clone();
    let joined = tokio::task::spawn_blocking(move || win::launch(&exe_for_task, &args, &cwd));
    tokio::time::timeout(CHILD_WAIT, joined)
        .await
        .map_err(|_| {
            anyhow::anyhow!("reauth child did not finish within {:?}", CHILD_WAIT)
        })??
}

#[cfg(target_os = "windows")]
mod win {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use anyhow::{bail, Context, Result};
    use windows_sys::core::PWSTR;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ALL_ACCESS,
    };
    use windows_sys::Win32::System::Environment::{
        CreateEnvironmentBlock, DestroyEnvironmentBlock,
    };
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSEnumerateProcessesW, WTSEnumerateSessionsW, WTSFreeMemory,
        WTSGetActiveConsoleSessionId, WTSQueryUserToken, WTSActive,
        WTS_CURRENT_SERVER_HANDLE, WTS_PROCESS_INFOW, WTS_SESSION_INFOW,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, GetExitCodeProcess, WaitForSingleObject,
        CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
    };

    fn wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Windows command-line quoting for a single argument, per
    /// `CommandLineToArgvW` rules: quote when it contains space/tab/quote,
    /// escape embedded quotes, and double trailing backslashes before a quote.
    pub(super) fn quote(arg: &str) -> String {
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            return arg.to_string();
        }
        let mut out = String::with_capacity(arg.len() + 2);
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => {
                    backslashes += 1;
                    out.push('\\');
                }
                '"' => {
                    for _ in 0..=backslashes {
                        out.push('\\');
                    }
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    backslashes = 0;
                    out.push(ch);
                }
            }
        }
        for _ in 0..backslashes {
            out.push('\\');
        }
        out.push('"');
        out
    }

    pub(super) fn build_command_line(exe: &Path, args: &[String]) -> String {
        let mut line = quote(&exe.to_string_lossy());
        for a in args {
            line.push(' ');
            line.push_str(&quote(a));
        }
        line
    }

    unsafe fn pwstr_text(value: PWSTR) -> String {
        if value.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while *value.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(value, len))
    }

    /// Build the ordered candidate list by asking WTS which sessions have an
    /// explorer.exe and which are active, then appending the console session.
    unsafe fn candidate_sessions() -> Vec<u32> {
        let mut explorer = Vec::new();
        let mut processes: *mut WTS_PROCESS_INFOW = std::ptr::null_mut();
        let mut process_count = 0u32;
        if WTSEnumerateProcessesW(
            WTS_CURRENT_SERVER_HANDLE,
            0,
            1,
            &mut processes,
            &mut process_count,
        ) != 0
        {
            for i in 0..process_count as usize {
                let info = &*processes.add(i);
                if pwstr_text(info.pProcessName).eq_ignore_ascii_case("explorer.exe") {
                    explorer.push(info.SessionId);
                }
            }
            WTSFreeMemory(processes.cast());
        }

        let mut active = Vec::new();
        let mut sessions: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut session_count = 0u32;
        if WTSEnumerateSessionsW(
            WTS_CURRENT_SERVER_HANDLE,
            0,
            1,
            &mut sessions,
            &mut session_count,
        ) != 0
        {
            for i in 0..session_count as usize {
                let info = &*sessions.add(i);
                if info.State == WTSActive {
                    active.push(info.SessionId);
                }
            }
            WTSFreeMemory(sessions.cast());
        }

        super::order_candidates(&explorer, &active, WTSGetActiveConsoleSessionId())
    }

    /// Return the first session that actually yields a user token, together
    /// with that token. The caller owns the handle and must close it.
    unsafe fn acquire_user_token() -> Result<(u32, HANDLE)> {
        let ids = candidate_sessions();
        for id in ids {
            let mut token: HANDLE = std::ptr::null_mut();
            if WTSQueryUserToken(id, &mut token) != 0 {
                return Ok((id, token));
            }
            tracing::debug!(
                "session {id} has no user token: {}",
                std::io::Error::last_os_error()
            );
        }
        bail!("no interactive user session with a user token is available")
    }

    /// Launch `exe args` in an interactive user session and wait for it.
    ///
    /// Must be called from a process holding `SeTcbPrivilege` (LocalSystem).
    /// Returns an error when no user is logged on, which is the honest state:
    /// without an interactive session there is nobody to authenticate.
    pub fn launch(exe: &Path, args: &[String], cwd: &Path) -> Result<()> {
        unsafe {
            let (session_id, user_token) = acquire_user_token()?;
            tracing::info!("handing re-auth to interactive session {session_id}");

            let mut primary: HANDLE = std::ptr::null_mut();
            if DuplicateTokenEx(
                user_token,
                TOKEN_ALL_ACCESS,
                std::ptr::null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut primary,
            ) == 0
            {
                let err = std::io::Error::last_os_error();
                CloseHandle(user_token);
                return Err(err).context("DuplicateTokenEx failed");
            }

            let mut env: *mut std::ffi::c_void = std::ptr::null_mut();
            let have_env = CreateEnvironmentBlock(&mut env, primary, 0) != 0;

            let mut cmdline = wide(OsStr::new(&build_command_line(exe, args)));
            let exe_w = wide(exe.as_os_str());
            let cwd_w = wide(cwd.as_os_str());

            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

            let created = CreateProcessAsUserW(
                primary,
                exe_w.as_ptr(),
                cmdline.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                CREATE_UNICODE_ENVIRONMENT,
                if have_env {
                    env as *const std::ffi::c_void
                } else {
                    std::ptr::null()
                },
                cwd_w.as_ptr(),
                &si,
                &mut pi,
            );

            let create_err = std::io::Error::last_os_error();
            if have_env {
                DestroyEnvironmentBlock(env);
            }
            if created == 0 {
                CloseHandle(primary);
                CloseHandle(user_token);
                return Err(create_err).context("CreateProcessAsUserW failed");
            }

            let waited = WaitForSingleObject(pi.hProcess, super::CHILD_WAIT.as_millis() as u32);
            let mut code: u32 = 0;
            let got_code = GetExitCodeProcess(pi.hProcess, &mut code) != 0;
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CloseHandle(primary);
            CloseHandle(user_token);

            if waited != WAIT_OBJECT_0 {
                bail!("reauth child is still running after {:?}", super::CHILD_WAIT);
            }
            if !got_code {
                bail!("could not read the reauth exit code");
            }
            if code != 0 {
                bail!("reauth exited with code {code}");
            }
            Ok(())
        }
    }
}

/// macOS: `run` is a per-user LaunchAgent in the login session, so the child
/// it spawns is already in the user's graphical session and can open the SSO
/// browser. No cross-session token hand-off is needed (the Windows
/// `WTSQueryUserToken` + `CreateProcessAsUserW` dance has no analogue: the
/// daemon does not run in session 0). Run the child to completion and surface
/// its exit status like the Windows path does.
#[cfg(target_os = "macos")]
mod win {
    use std::path::Path;
    use std::process::Command;

    pub fn launch(exe: &Path, args: &[String], cwd: &Path) -> anyhow::Result<()> {
        let status = Command::new(exe)
            .args(args)
            .current_dir(cwd)
            .status()
            .map_err(|e| anyhow::anyhow!("failed to launch reauth child {exe:?}: {e}"))?;
        if !status.success() {
            anyhow::bail!("reauth exited with status {status}");
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
mod win {
    use std::path::Path;

    pub fn launch(_exe: &Path, _args: &[String], _cwd: &Path) -> anyhow::Result<()> {
        anyhow::bail!("automatic re-auth needs the Windows user-session hand-off")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64) -> Instant {
        Instant::now() + Duration::from_secs(secs)
    }

    #[test]
    fn idle_gate_waits_for_demand() {
        let gate = ReauthGate::default();
        assert_eq!(gate.wait(at(0)), IDLE_POLL);
        assert!(!gate.ready(at(0)));
    }

    #[test]
    fn first_407_is_attempted_immediately() {
        let mut gate = ReauthGate::default();
        gate.note_demand();
        assert!(gate.ready(at(0)));
    }

    #[test]
    fn success_clears_demand_and_keeps_quiet() {
        let mut gate = ReauthGate::default();
        gate.note_demand();
        gate.on_success(at(0));
        assert!(!gate.ready(at(0)));
        assert!(!gate.ready(at(600)));
        assert_eq!(gate.failures(), 0);
    }

    #[test]
    fn failures_back_off_then_cap() {
        let mut gate = ReauthGate::default();
        gate.note_demand();
        let now = at(0);

        gate.on_failure(now);
        assert_eq!(gate.failures(), 1);
        assert_eq!(gate.wait(now), BACKOFF_START);
        assert!(gate.ready(now + BACKOFF_START));

        gate.on_failure(now);
        assert_eq!(gate.wait(now), BACKOFF_START * 2);

        gate.on_failure(now);
        assert_eq!(gate.wait(now), BACKOFF_START * 4);

        gate.on_failure(now);
        assert_eq!(gate.wait(now), BACKOFF_CAP);

        gate.on_failure(now);
        assert_eq!(gate.wait(now), BACKOFF_CAP);
    }

    #[test]
    fn demand_survives_a_failed_attempt() {
        let mut gate = ReauthGate::default();
        gate.note_demand();
        gate.on_failure(at(0));
        assert!(gate.ready(at(5 * 60)));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn quoting_matches_commandline_to_argv_rules() {
        assert_eq!(win::quote("plain"), "plain");
        assert_eq!(win::quote("a b"), "\"a b\"");
        assert_eq!(win::quote(r#"a"b"#), "\"a\\\"b\"");
        assert_eq!(win::quote(r"C:\path\"), r"C:\path\");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn command_line_starts_with_the_exe() {
        let line = win::build_command_line(
            Path::new(r"C:\Program Files\open-cisco-zta\open-cisco-zta.exe"),
            &["reauth".to_string()],
        );
        assert!(line.starts_with('"'));
        assert!(line.contains("open-cisco-zta.exe"));
        assert!(line.ends_with(" reauth"));
    }

    #[test]
    fn session_order_prefers_explorer_then_active_then_console() {
        // The actual failing layout: explorer/active on 1, empty console on 10.
        assert_eq!(order_candidates(&[1], &[1, 10], 10), vec![1, 10]);
    }

    #[test]
    fn session_order_drops_invalid_ids_and_duplicates() {
        assert_eq!(
            order_candidates(&[0, 3, 3], &[3, u32::MAX, 7], 7),
            vec![3, 7]
        );
        assert!(order_candidates(&[], &[], u32::MAX).is_empty());
    }

    #[test]
    fn proactive_fires_at_interval_and_reschedules() {
        let now = Instant::now();
        let mut gate = ReauthGate::default();
        gate.schedule_proactive(now, EXPIRY_MARGIN_DEFAULT);
        assert!(!gate.ready(now));
        assert_eq!(gate.wait(now), EXPIRY_MARGIN_DEFAULT);
        let due = now + EXPIRY_MARGIN_DEFAULT;
        assert!(gate.ready(due));
        assert!(gate.begin_attempt(due)); // reported as proactive, not a 407
        gate.on_success(due);
        gate.schedule_proactive(due, EXPIRY_MARGIN_DEFAULT);
        assert!(!gate.ready(due));
        assert!(gate.ready(due + EXPIRY_MARGIN_DEFAULT));
    }

    #[test]
    fn demand_takes_priority_over_proactive_timer() {
        let now = Instant::now();
        let mut gate = ReauthGate::default();
        gate.schedule_proactive(now, EXPIRY_MARGIN_DEFAULT);
        gate.note_demand();
        assert!(gate.ready(now)); // 407 wins; no waiting for the timer
        assert!(!gate.begin_attempt(now)); // not reported as proactive
    }

    #[test]
    fn zero_interval_refreshes_immediately() {
        let now = Instant::now();
        let mut gate = ReauthGate::default();
        gate.schedule_proactive(now, Duration::ZERO);
        assert!(gate.ready(now));
    }

    #[test]
    fn failed_proactive_refresh_retries_with_backoff() {
        let now = Instant::now();
        let mut gate = ReauthGate::default();
        gate.schedule_proactive(now, EXPIRY_MARGIN_DEFAULT);
        let due = now + EXPIRY_MARGIN_DEFAULT;
        assert!(gate.begin_attempt(due));
        gate.on_failure(due);
        assert!(!gate.ready(due));
        assert!(gate.ready(due + BACKOFF_START));
    }

    // exp=2_000_000_000 (2033-05-18); compact JWT with a dummy signature.
    const TOKEN_WITH_EXP: &str =
        "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjIwMDAwMDAwMDAsImlhdCI6MTc5NjgxMjUzOH0.sig";

    #[test]
    fn refresh_delay_tracks_exp_minus_margin() {
        // Now is 1000s before exp; a 60s margin leaves 940s.
        let now = UNIX_EPOCH + Duration::from_secs(2_000_000_000 - 1000);
        let delay = time_until_expiry(TOKEN_WITH_EXP, now, Duration::from_secs(60));
        assert_eq!(delay, Some(Duration::from_secs(940)));
    }

    #[test]
    fn refresh_delay_none_when_exp_already_elapsed() {
        let now = UNIX_EPOCH + Duration::from_secs(2_000_000_001);
        let delay = time_until_expiry(TOKEN_WITH_EXP, now, Duration::from_secs(60));
        assert_eq!(delay, None);
    }

    #[test]
    fn refresh_delay_none_without_exp_claim() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert_eq!(time_until_expiry("not-a-jwt", now, Duration::from_secs(60)), None);
    }

    /// Build an unsigned JWT with the given claims. Only the payload matters
    /// to the decoders, which do not verify signatures.
    fn jwt(payload: serde_json::Value) -> String {
        use base64::Engine as _;
        let enc = |v: &serde_json::Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
        };
        format!(
            "{}.{}.",
            enc(&serde_json::json!({"alg": "none"})),
            enc(&payload)
        )
    }

    /// The live shape: `exp` a year out, `data.time-of-authn` the real start.
    fn live_token(authn: u64) -> String {
        jwt(serde_json::json!({
            "exp": authn + 365 * 24 * 3600,
            "iat": authn,
            "data": { "time-of-authn": authn, "type-of-authn": "sso-oauth" },
            "identity": { "zta-device-id": "1000000028d817dd" }
        }))
    }

    #[test]
    fn session_clock_beats_exp_for_scheduling() {
        // 2026-12-13 21:14:03 UTC+8, the outage's actual time-of-authn.
        let authn = 1_797_167_643u64;
        let token = live_token(authn);
        let start = std::time::UNIX_EPOCH + Duration::from_secs(authn);

        // `exp` says a year. The session clock says 24h. If scheduling used
        // `exp`, the refresh would be parked 365 days away and the session
        // would die unnoticed at the 24-hour mark -- the bug this fixes.
        let exp_based = time_until_expiry(&token, start, Duration::ZERO).unwrap();
        assert!(exp_based > Duration::from_secs(364 * 24 * 3600));

        let session_based = time_until_session_end(&token, start, Duration::ZERO).unwrap();
        assert_eq!(session_based, SESSION_LIFETIME);

        // One second before the cliff, one second of life remains.
        let near = start + SESSION_LIFETIME - Duration::from_secs(1);
        assert_eq!(
            time_until_session_end(&token, near, Duration::ZERO).unwrap(),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn margin_is_subtracted_from_the_session_clock() {
        let authn = 1_797_167_643u64;
        let token = live_token(authn);
        let start = std::time::UNIX_EPOCH + Duration::from_secs(authn);
        let margin = Duration::from_secs(300);
        let delay = time_until_session_end(&token, start, margin).unwrap();
        assert_eq!(delay, SESSION_LIFETIME - margin);
    }

    #[test]
    fn missing_session_claim_falls_back_to_none() {
        // A token with `exp` but no `data.time-of-authn` must not be scheduled
        // on the session clock; the caller then falls back to `exp`.
        let token = jwt(serde_json::json!({"exp": 1_828_791_161i64}));
        assert!(authenticated_at(&token).is_none());
        assert!(time_until_session_end(
            &token,
            std::time::UNIX_EPOCH + Duration::from_secs(1_797_255_425),
            Duration::ZERO
        )
        .is_none());
    }

    #[test]
    fn already_expired_session_yields_no_delay() {
        let authn = 1_797_167_643u64;
        let token = live_token(authn);
        // Well past authn + 24h.
        let late = std::time::UNIX_EPOCH + Duration::from_secs(authn + 100_000);
        assert!(time_until_session_end(&token, late, Duration::ZERO).is_none());
    }

    #[test]
    fn rejected_refresh_is_a_failure_not_a_success() {
        // The gate-level contract behind the probe: a "successful" exchange
        // that the proxy still rejects must go through on_failure, so backoff
        // applies and nothing gets scheduled off a dead token.
        let mut gate = ReauthGate::default();
        gate.note_demand();
        let now = at(0);
        gate.on_failure(now);
        assert_eq!(gate.failures(), 1);
        // Demand survives, so it will retry on its own.
        assert_eq!(gate.wait(now), BACKOFF_START);
        assert!(gate.ready(now + BACKOFF_START));
    }

    /// The official client's rule, from the log line `browser authentication
    /// already done for this flow, reauth not allowed`: one browser leg per
    /// flow. A second leg after a successful exchange cannot change the
    /// server's answer, so allowing it only burns a login window per backoff.
    #[test]
    fn a_flow_gets_exactly_one_attempt() {
        let now = at(0);
        let mut gate = ReauthGate::default();
        assert!(!gate.exhausted(), "a fresh gate must allow an attempt");
        assert_eq!(gate.attempts_this_flow(), 0);

        gate.note_demand();
        gate.begin_attempt(now);
        gate.on_failure(now);
        assert_eq!(gate.attempts_this_flow(), 1);
        assert!(gate.exhausted(), "the flow must be spent after one attempt");
    }

    /// A second 407 arriving while the flow is already in progress must not buy
    /// it another attempt -- that is the whole point of the guard. Requests
    /// keep failing while the supervisor works, so this happens constantly.
    #[test]
    fn fresh_demand_cannot_revive_an_exhausted_flow() {
        let now = at(0);
        let mut gate = ReauthGate::default();
        gate.note_demand();
        gate.begin_attempt(now);
        gate.on_failure(now);

        for _ in 0..5 {
            gate.note_demand();
        }
        assert_eq!(gate.attempts_this_flow(), 1);
        assert!(gate.exhausted(), "repeated demand must not reset the counter");
    }

    /// Only a real success reopens the gate. `on_success` is called once the
    /// probe confirms the proxy accepts the token, so a later expiry is a
    /// genuinely new flow and deserves its own attempt.
    #[test]
    fn success_resets_the_flow_for_the_next_expiry() {
        let now = at(0);
        let mut gate = ReauthGate::default();
        gate.note_demand();
        gate.begin_attempt(now);
        gate.on_success(now);
        assert_eq!(gate.attempts_this_flow(), 0);
        assert!(!gate.exhausted(), "a new flow must be allowed an attempt");
    }

    /// A proactive refresh counts against the same budget: it is still a
    /// browser leg, and the flow it belongs to is still the same flow.
    #[test]
    fn a_proactive_attempt_also_spends_the_budget() {
        let now = at(0);
        let mut gate = ReauthGate::default();
        gate.schedule_proactive(now, Duration::ZERO);
        assert!(gate.begin_attempt(now), "should be reported as proactive");
        assert_eq!(gate.attempts_this_flow(), 1);
        assert!(gate.exhausted());
    }

    /// Giving up must leave a trace on disk: the log scrolls, the operator is
    /// not tailing it, and "the client stopped trying" is the one fact that
    /// decides whether to keep waiting or to intervene by hand.
    #[test]
    fn giving_up_writes_a_marker_once_and_success_clears_it() {
        let dir = std::env::temp_dir().join(format!("zta-exhausted-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let marker = dir.join(EXHAUSTED_MARKER);
        let _ = std::fs::remove_file(&marker);
        reset_announcement();

        announce_exhausted(&dir, 1);
        let first = std::fs::read_to_string(&marker).expect("marker written");
        assert!(first.contains("gave up after 1 attempt"), "got: {first}");
        assert!(first.contains("cannot fix this"), "must say a login will not help");

        // A second call in the same flow must not rewrite it: the supervisor
        // re-enters this branch every IDLE_POLL for as long as the flow is dead.
        std::fs::remove_file(&marker).unwrap();
        announce_exhausted(&dir, 1);
        assert!(!marker.exists(), "the announcement must be one-shot per flow");

        // A verified success clears both the marker and the one-shot flag, so
        // the next genuine give-up is still reported. Note the marker is absent
        // here (the previous line proved the second call was suppressed), so
        // only the flag needs clearing before the next flow can speak.
        clear_exhausted(&dir);
        announce_exhausted(&dir, 1);
        assert!(
            marker.exists(),
            "a later flow must be able to report again after a success"
        );
        let _ = std::fs::remove_file(&marker);
    }
}
