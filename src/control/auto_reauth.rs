//! Zero-touch SSO re-authentication.
//!
//! `dataplane::proxy_auth::handle_challenge` fires on every `407` and, until now,
//! only printed the three manual steps. The daemon runs as `LocalSystem` in
//! session 0 and has no desktop, so the browser leg of `reauth` cannot run
//! in-process: this module hands the work off to the logged-on user's session
//! (`WTSQueryUserToken` + `CreateProcessAsUserW`) and lets the existing
//! `reauth` subcommand drive the persistent Chromium profile, which normally
//! completes the IdP flow without any interaction.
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
        proactive
    }

    /// The proxy accepted the refreshed token: clear demand and backoff. The
    /// caller re-arms the proactive timer from the new token's `exp`.
    pub(crate) fn on_success(&mut self, now: Instant) {
        self.demand = false;
        self.failures = 0;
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
}

/// Lead time before `exp` at which to trigger a refresh, from
/// `ZTA_REAUTH_MARGIN_MINS`. Unparseable values fall back to 5 minutes.
fn expiry_margin() -> Duration {
    match std::env::var("ZTA_REAUTH_MARGIN_MINS") {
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

/// Read the current token off disk and compute the refresh delay from `exp`.
fn scheduled_delay(base_dir: &Path, margin: Duration) -> Option<Duration> {
    let text = std::fs::read_to_string(base_dir.join(crate::dataplane::proxy_auth::TOKEN_FILE))
        .ok()?;
    let token = text.trim().trim_matches('"').trim();
    time_until_expiry(token, SystemTime::now(), margin)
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
pub fn spawn(base_dir: PathBuf) {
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
                    // The child wrote a fresh token; re-arm from its exp.
                    gate.on_success(Instant::now());
                    match scheduled_delay(&base_dir, margin) {
                        Some(delay) => {
                            gate.schedule_proactive(Instant::now(), delay);
                            tracing::info!(
                                "auto re-auth finished; proxy token reloaded, next refresh in {:?} (exp-based){}",
                                delay,
                                if proactive { " (proactive)" } else { "" }
                            );
                        }
                        None => tracing::info!(
                            "auto re-auth finished; proxy token reloaded, no exp claim — refresh stays reactive"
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

#[cfg(not(target_os = "windows"))]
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
}
