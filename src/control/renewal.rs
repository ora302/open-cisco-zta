//! Certificate expiry monitoring, ACME renewal and re-installation.
//!
//! The active mTLS identity lives in `LocalMachine\MY` as a non-exportable
//! CNG/TPM key (`cert_source: windows-store`). Renewal therefore has two very
//! different halves:
//!
//! * **Issuing** a new certificate. `acme-renew` replays the ACME
//!   `ztna-c-renew` flow, signing the renewal JWT with the current identity's
//!   CNG key, and writes `client_cert_renewed.pem` + `client_key_renewed.pem`.
//! * **Installing** it. The data plane only reads identities from the store, so
//!   the PEM pair is inert until imported. That import is the step people
//!   forget, and forgetting it turns the renewal window into an outage.
//!
//! This supervisor does both, with the safety rails that matter:
//!
//! * Nothing is attempted outside the renewal window, and only when
//!   `ZTA_AUTO_RENEW=1` is set (the default remains observe-and-warn, because
//!   the CA's issuance policy is not ours to control — a fresh device id is
//!   still answered with `rejectedIdentifier`).
//! * Failures back off exponentially (30 min → 12 h) instead of hammering the
//!   CA every tick.
//! * Before installing, every ZTNA leaf in the store is backed up.
//! * The install is verified through the same lookup path the data plane uses;
//!   on any mismatch the new certificate is deleted again, leaving the previous
//!   identity in place.
//! * Installing is on by default once `ZTA_AUTO_RENEW=1`, and can be disabled
//!   with `ZTA_AUTO_INSTALL_RENEWED=0` to keep generating candidates only.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How many days before expiry the renewal window opens.
pub const DEFAULT_WINDOW_DAYS: i64 = 30;
/// How often the supervisor re-checks expiry.
const CHECK_INTERVAL: Duration = Duration::from_secs(3600);
/// Upper bound for one `acme-renew` child process.
const CHILD_TIMEOUT: Duration = Duration::from_secs(600);
/// First retry delay after a failed attempt.
const BASE_BACKOFF: Duration = Duration::from_secs(30 * 60);
/// Retry delay ceiling.
const MAX_BACKOFF: Duration = Duration::from_secs(12 * 3600);

/// Env switch: opt-in to actually renewing. Detection + warning always run.
pub const AUTO_RENEW_ENV: &str = "ZTA_AUTO_RENEW";
/// Env switch: install the renewed pair into `LocalMachine\MY` (default: on
/// whenever `ZTA_AUTO_RENEW=1`).
pub const AUTO_INSTALL_ENV: &str = "ZTA_AUTO_INSTALL_RENEWED";
/// Env override for the renewal window (days).
pub const WINDOW_DAYS_ENV: &str = "ZTA_RENEW_WINDOW_DAYS";

const STATE_FILE: &str = "renewal_state.json";
const RENEWED_CERT: &str = "client_cert_renewed.pem";
const RENEWED_KEY: &str = "client_key_renewed.pem";

#[derive(Debug, Clone)]
pub struct RenewalStatus {
    /// Whole days until the current leaf cert expires (negative = expired).
    pub days_remaining: i64,
    /// The device id parsed from the leaf cert CN, when available.
    pub device_id: Option<String>,
    /// Whether the cert is inside the renewal window.
    pub in_window: bool,
    /// The window threshold in days.
    pub window_days: i64,
    /// Human-readable identity source ("windows-store" or a PEM path).
    pub identity_source: String,
}

impl RenewalStatus {
    pub fn summary(&self) -> String {
        let state = if self.days_remaining < 0 {
            "EXPIRED"
        } else if self.in_window {
            "RENEWAL WINDOW OPEN"
        } else {
            "OK"
        };
        format!(
            "cert expires in {} day(s) [{}]; window={}d; source={}; device={}",
            self.days_remaining,
            state,
            self.window_days,
            self.identity_source,
            self.device_id.as_deref().unwrap_or("?")
        )
    }
}

/// Persisted outcome of the last attempt, so a restart does not immediately
/// retry a failing renewal.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct RenewalState {
    /// Consecutive failed attempts; reset to zero on success.
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub last_attempt_unix: u64,
    #[serde(default)]
    pub last_error: Option<String>,
    /// Thumbprint of the certificate the supervisor installed, if any.
    #[serde(default)]
    pub installed_thumbprint: Option<String>,
    #[serde(default)]
    pub installed_unix: u64,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl RenewalState {
    fn load(base_dir: &Path) -> Self {
        let path = base_dir.join(STATE_FILE);
        std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    fn save(&self, base_dir: &Path) {
        let path = base_dir.join(STATE_FILE);
        match serde_json::to_vec_pretty(self) {
            Ok(bytes) => {
                if let Err(e) = std::fs::write(&path, bytes) {
                    tracing::warn!("renew-watch: cannot persist {:?}: {:#}", path, e);
                }
            }
            Err(e) => tracing::warn!("renew-watch: cannot serialise state: {:#}", e),
        }
    }

    /// Delay applied before the next attempt, based on consecutive failures.
    fn backoff(&self) -> Duration {
        if self.attempts == 0 {
            return Duration::ZERO;
        }
        let factor = 1u32 << (self.attempts.saturating_sub(1)).min(5);
        (BASE_BACKOFF * factor).min(MAX_BACKOFF)
    }

    /// Wall-clock time before which no new attempt should start.
    fn retry_after_unix(&self) -> u64 {
        self.last_attempt_unix
            .saturating_add(self.backoff().as_secs())
    }

    fn record_failure(&mut self, error: impl ToString) {
        self.attempts = self.attempts.saturating_add(1);
        self.last_attempt_unix = now_unix();
        self.last_error = Some(error.to_string());
    }

    fn record_success(&mut self) {
        self.attempts = 0;
        self.last_attempt_unix = now_unix();
        self.last_error = None;
    }
}

/// Resolve the current leaf certificate DER and its device id.
#[cfg(windows)]
fn current_identity(base_dir: &Path) -> Result<(Vec<u8>, Option<String>, String)> {
    match crate::crypto::schannel_identity::locate_ztna_cng_identity(None) {
        Ok(id) => Ok((id.leaf_der, Some(id.device_id), "windows-store".to_string())),
        Err(e) => {
            // Fall back to a PEM file in the config dir for non-store setups.
            let pem = base_dir.join("client_cert.pem");
            if pem.exists() {
                let der = crate::crypto::cert_pem_to_der(&std::fs::read(&pem)?)?;
                Ok((der, None, pem.display().to_string()))
            } else {
                Err(e).context("No current mTLS identity found (store or PEM)")
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn current_identity(base_dir: &Path) -> Result<(Vec<u8>, Option<String>, String)> {
    // Mirror the TLS layer (crypto/mod.rs): prefer the identity sealed in the
    // macOS Keychain, and fall back to the PEM files written by enrollment.
    // Without this, a cleared PEM makes renewal report "no identity" even
    // though the Keychain still holds one.
    match crate::crypto::keychain::load() {
        Ok(Some((cert_pem, _key_pem))) => match crate::crypto::cert_pem_to_der(cert_pem.as_bytes())
        {
            Ok(der) => return Ok((der, None, "macos-keychain".to_string())),
            Err(e) => tracing::warn!(
                "renew-watch: could not parse the macOS Keychain identity ({e:#}); \
                 falling back to PEM files"
            ),
        },
        Ok(None) => {}
        Err(e) => tracing::warn!(
            "renew-watch: could not read the macOS Keychain identity ({e:#}); \
             falling back to PEM files"
        ),
    }

    let pem = base_dir.join("client_cert.pem");
    if !pem.exists() {
        anyhow::bail!(
            "No client_cert.pem in {:?} and no macOS Keychain identity",
            base_dir
        );
    }
    let der = crate::crypto::cert_pem_to_der(&std::fs::read(&pem)?)?;
    Ok((der, None, pem.display().to_string()))
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn current_identity(base_dir: &Path) -> Result<(Vec<u8>, Option<String>, String)> {
    let pem = base_dir.join("client_cert.pem");
    if !pem.exists() {
        anyhow::bail!(
            "No client_cert.pem in {:?} and no identity store is available on this platform",
            base_dir
        );
    }
    let der = crate::crypto::cert_pem_to_der(&std::fs::read(&pem)?)?;
    Ok((der, None, pem.display().to_string()))
}

/// Compute renewal status from the current identity on disk / in the store.
pub fn check_renewal_status(base_dir: &Path) -> Result<RenewalStatus> {
    let window_days = std::env::var(WINDOW_DAYS_ENV)
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(DEFAULT_WINDOW_DAYS)
        .max(0);

    let (der, device_id, source) = current_identity(base_dir)?;
    let days = crate::crypto::days_until_expiry(&der)?;

    Ok(RenewalStatus {
        days_remaining: days,
        device_id,
        in_window: days <= window_days,
        window_days,
        identity_source: source,
    })
}

fn env_flag(name: &str) -> Option<bool> {
    std::env::var(name)
        .ok()
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

struct Policy {
    auto_renew: bool,
    auto_install: bool,
}

impl Policy {
    fn from_env() -> Self {
        let auto_renew = env_flag(AUTO_RENEW_ENV).unwrap_or(false);
        // Installing is the whole point of enabling auto-renew; allow it to be
        // turned off for operators who want to inspect candidates first.
        let auto_install = env_flag(AUTO_INSTALL_ENV).unwrap_or(auto_renew);
        Self {
            auto_renew,
            auto_install,
        }
    }
}

/// Spawn the renewal supervisor.
///
/// `acme-renew` runs as a child process on purpose: it collects CNG keys and
/// drives the ACME state machine synchronously, and re-entering that inside the
/// running tokio runtime risks locking the same CNG container the data plane
/// signs with.
pub fn spawn_renewal_watch(base_dir: PathBuf) {
    let policy = Policy::from_env();
    tracing::info!(
        "renew-watch: started (auto_renew={}, auto_install={}, window={}d)",
        policy.auto_renew,
        policy.auto_install,
        std::env::var(WINDOW_DAYS_ENV).unwrap_or_else(|_| DEFAULT_WINDOW_DAYS.to_string())
    );

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(CHECK_INTERVAL);
        interval.tick().await; // run the first check immediately at startup
        let mut state = RenewalState::load(&base_dir);
        let mut announced_window = false;

        loop {
            interval.tick().await;

            let status = match check_renewal_status(&base_dir) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("renew-watch: expiry check unavailable: {:#}", e);
                    continue;
                }
            };

            if !status.in_window {
                if announced_window {
                    tracing::info!("renew-watch: left the renewal window: {}", status.summary());
                    announced_window = false;
                } else {
                    tracing::debug!("renew-watch: {}", status.summary());
                }
                if state.attempts != 0 {
                    state = RenewalState::default();
                    state.save(&base_dir);
                }
                continue;
            }

            if !announced_window {
                tracing::warn!(
                    "renew-watch: inside the {}d renewal window ({} day(s) left, source={}).",
                    status.window_days,
                    status.days_remaining,
                    status.identity_source
                );
                announced_window = true;
            }

            if !policy.auto_renew {
                tracing::info!(
                    "renew-watch: automatic renewal disabled (set {}=1 to renew; \
                     manual command: open-cisco-zta acme-renew)",
                    AUTO_RENEW_ENV
                );
                continue;
            }

            let now = now_unix();
            if now < state.retry_after_unix() {
                tracing::debug!(
                    "renew-watch: next attempt in {}s (attempt #{})",
                    state.retry_after_unix() - now,
                    state.attempts + 1
                );
                continue;
            }

            match renew_once(&base_dir).await {
                Ok(()) => {
                    state.record_success();
                    if policy.auto_install {
                        match install_renewed(&base_dir) {
                            Ok(thumbprint) => {
                                state.installed_thumbprint = Some(thumbprint.clone());
                                state.installed_unix = now_unix();
                                // Official parity: `UpdateEnrollmentAfterCertRenewal`.
                                // Without this the store holds the new leaf while
                                // `enrollment.json` still advertises the old expiry,
                                // so `status` lies about the live identity.
                                if let Err(e) = refresh_enrollment_metadata(&base_dir) {
                                    tracing::warn!(
                                        "renew-watch: installed {} but could not refresh \
                                         enrollment metadata: {:#}",
                                        thumbprint,
                                        e
                                    );
                                }
                                tracing::warn!(
                                    "renew-watch: renewed identity installed ({}); \
                                     it takes effect on the next tunnel re-establishment",
                                    thumbprint
                                );
                                crate::dataplane::mux::notify_identity_reload();
                            }
                            Err(e) => {
                                tracing::error!(
                                    "renew-watch: renewed pair written but NOT installed: {:#}. \
                                     The previous identity is still active; install manually with \
                                     `open-cisco-zta acme-install`.",
                                    e
                                );
                                state.record_failure(format!("install: {e:#}"));
                            }
                        }
                    } else {
                        tracing::warn!(
                            "renew-watch: candidate pair written to {:?} but not installed \
                             ({}=0). Install with `open-cisco-zta acme-install`.",
                            base_dir,
                            AUTO_INSTALL_ENV
                        );
                    }
                }
                Err(e) => {
                    state.record_failure(format!("renew: {e:#}"));
                    tracing::warn!(
                        "renew-watch: renewal attempt #{} failed: {:#}; next attempt in {:?}",
                        state.attempts + 1,
                        e,
                        state.backoff()
                    );
                }
            }
            state.save(&base_dir);
        }
    });
}

/// Runs `acme-renew` in a child process.
async fn renew_once(base_dir: &Path) -> Result<()> {
    let exe = std::env::current_exe().context("cannot locate the current executable")?;
    tracing::warn!("renew-watch: spawning {:?} acme-renew", exe);

    let child = tokio::process::Command::new(&exe)
        .arg("-c")
        .arg(base_dir)
        .arg("acme-renew")
        .output();

    let out = tokio::time::timeout(CHILD_TIMEOUT, child)
        .await
        .map_err(|_| anyhow::anyhow!("acme-renew timed out after {:?}", CHILD_TIMEOUT))?
        .context("failed to spawn acme-renew")?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        anyhow::bail!(
            "acme-renew exited with {:?}: {} {}",
            out.status.code(),
            stdout.lines().last().unwrap_or(""),
            stderr.lines().last().unwrap_or("")
        );
    }
    tracing::info!(
        "renew-watch: acme-renew succeeded: {}",
        stdout.lines().last().unwrap_or("(no output)")
    );
    Ok(())
}

/// Replace the active PEM identity with a renewed pair, keeping the previous
/// pair as timestamped backups. PEM renewal needs no Windows certificate store.
fn install_renewed_pem(base_dir: &Path, cert: &Path, key: &Path) -> Result<String> {
    let cert_bytes = std::fs::read(cert).with_context(|| format!("read {}", cert.display()))?;
    let key_bytes = std::fs::read(key).with_context(|| format!("read {}", key.display()))?;
    let der = crate::crypto::cert_pem_to_der(&cert_bytes)?;
    let leaf = openssl::x509::X509::from_der(&der).context("parse renewed leaf certificate")?;
    let device_id = leaf
        .subject_name()
        .entries()
        .find(|e| e.object().nid() == openssl::nid::Nid::COMMONNAME)
        .and_then(|e| e.data().to_string().ok())
        .and_then(|cn| cn.strip_prefix("urn:cisco:sse:ztna:deviceid:").map(str::to_string))
        .context("renewed PEM leaf has no ZTNA device-id CN")?;
    if crate::crypto::days_until_expiry(&der)? <= 0 {
        bail!("renewed PEM certificate is already expired");
    }
    let signing_key = openssl::pkey::PKey::private_key_from_pem(&key_bytes)
        .context("parse renewed PEM private key")?;
    if !leaf.public_key()?.public_eq(&signing_key) {
        bail!("renewed PEM certificate and key do not match");
    }
    let cert_dst = base_dir.join("client_cert.pem");
    let key_dst = base_dir.join("client_key.pem");
    let stamp = now_unix();
    if cert_dst.exists() {
        std::fs::copy(&cert_dst, base_dir.join(format!("client_cert.pem.bak-{stamp}")))?;
    }
    if key_dst.exists() {
        std::fs::copy(&key_dst, base_dir.join(format!("client_key.pem.bak-{stamp}")))?;
    }
    crate::config::write_private(&key_dst, &key_bytes)?;
    std::fs::write(&cert_dst, &cert_bytes)?;
    // On macOS the TLS layer prefers the login-Keychain copy. Renewing only
    // the PEM files would leave the live handshake on the old certificate (and
    // renewal-status would keep reporting the old expiry). Seal the renewed
    // pair into the same Keychain item that enrollment created.
    #[cfg(target_os = "macos")]
    if crate::crypto::keychain::enabled() {
        let cert_pem = std::str::from_utf8(&cert_bytes)
            .context("renewed certificate PEM is not UTF-8")?;
        let key_pem = std::str::from_utf8(&key_bytes)
            .context("renewed private key PEM is not UTF-8")?;
        crate::crypto::keychain::store(cert_pem, key_pem)
            .context("update macOS Keychain after PEM renewal")?;
    }
    tracing::info!(
        "renew-watch: installed renewed PEM identity for device {} ({} days left)",
        device_id,
        crate::crypto::days_until_expiry(&der)?
    );
    Ok(crate::crypto::sha1_thumbprint_hex(&der))
}

/// Imports the renewed pair into the store and returns the new thumbprint.
/// PEM identities keep the renewed pair as the live client_cert/client_key.
fn install_renewed(base_dir: &Path) -> Result<String> {
    let cert = base_dir.join(RENEWED_CERT);
    let key = base_dir.join(RENEWED_KEY);
    if !cert.exists() || !key.exists() {
        anyhow::bail!(
            "renewed pair missing in {:?} (expected {} and {})",
            base_dir,
            RENEWED_CERT,
            RENEWED_KEY
        );
    }
    let is_pem_identity = crate::config::ConfigManager::with_dir(base_dir)
        .load_enrollment()
        .map(|e| e.cert_source.as_deref() == Some("pem"))
        .unwrap_or(false);
    if is_pem_identity {
        install_renewed_pem(base_dir, &cert, &key)
    } else {
        crate::control::cert_install::install_renewed_pair(&cert, &key, base_dir)
    }
}

/// Official parity for `ZtnaEnrollmentService::UpdateEnrollmentAfterCertRenewal`:
/// the enrollment file records the certificate now in force.
fn refresh_enrollment_metadata(base_dir: &Path) -> Result<()> {
    let mgr = crate::config::ConfigManager::with_dir(base_dir);
    let is_pem_identity = mgr
        .load_enrollment()
        .map(|e| e.cert_source.as_deref() == Some("pem"))
        .unwrap_or(false);

    // Re-read the live identity through the same lookup the data plane uses, so
    // the recorded values are observed rather than assumed.
    #[allow(unused_mut)]
    let mut device_id: Option<String> = None;
    #[allow(unused_mut)]
    let mut thumbprint: Option<String> = None;
    #[allow(unused_mut)]
    let mut not_after: Option<String> = None;

    #[cfg(windows)]
    if !is_pem_identity {
        if let Ok(id) = crate::crypto::schannel_identity::locate_ztna_cng_identity(None) {
            device_id = Some(id.device_id.clone());
            thumbprint = Some(crate::crypto::sha1_thumbprint_hex(&id.leaf_der));
            not_after = crate::crypto::not_after_rfc3339(&id.leaf_der).ok();
        }
    }
    if is_pem_identity {
        if let Ok(bytes) = std::fs::read(base_dir.join("client_cert.pem")) {
            if let Ok(der) = crate::crypto::cert_pem_to_der(&bytes) {
                thumbprint = Some(crate::crypto::sha1_thumbprint_hex(&der));
                not_after = crate::crypto::not_after_rfc3339(&der).ok();
                device_id = crate::crypto::inspect_certificate(&base_dir.join("client_cert.pem"))
                    .ok()
                    .and_then(|i| {
                        i.san_entries
                            .iter()
                            .find_map(|s| s.strip_prefix("urn:cisco:sse:ztna:deviceid:").map(str::to_string))
                    });
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        // Same lookup order as the TLS layer and `current_identity`: the
        // Keychain copy wins when present, then the PEM file.
        let der = match crate::crypto::keychain::load() {
            Ok(Some((cert_pem, _))) => crate::crypto::cert_pem_to_der(cert_pem.as_bytes()).ok(),
            _ => None,
        }
        .or_else(|| {
            std::fs::read(base_dir.join("client_cert.pem"))
                .ok()
                .and_then(|bytes| crate::crypto::cert_pem_to_der(&bytes).ok())
        });
        if let Some(der) = der {
            not_after = crate::crypto::not_after_rfc3339(&der).ok();
        }
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let pem = base_dir.join("client_cert.pem");
        if let Ok(bytes) = std::fs::read(&pem) {
            if let Ok(der) = crate::crypto::cert_pem_to_der(&bytes) {
                not_after = crate::crypto::not_after_rfc3339(&der).ok();
            }
        }
    }

    let updated = mgr.refresh_enrollment_cert_metadata(
        device_id.as_deref(),
        thumbprint.as_deref(),
        not_after.as_deref(),
        None,
    )?;
    tracing::info!(
        "renew-watch: enrollment metadata refreshed (expires {}, device {})",
        updated.certificate_expiration_time.as_deref().unwrap_or("?"),
        updated.ztna_device_id
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_exponentially_then_caps() {
        let mut state = RenewalState::default();
        assert_eq!(state.backoff(), Duration::ZERO);

        state.attempts = 1;
        assert_eq!(state.backoff(), BASE_BACKOFF);
        state.attempts = 2;
        assert_eq!(state.backoff(), BASE_BACKOFF * 2);
        state.attempts = 3;
        assert_eq!(state.backoff(), BASE_BACKOFF * 4);
        state.attempts = 20;
        assert_eq!(state.backoff(), MAX_BACKOFF);
    }

    #[test]
    fn failures_gate_the_next_attempt() {
        let mut state = RenewalState::default();
        state.record_failure("acme said no");

        assert_eq!(state.attempts, 1);
        assert_eq!(state.last_error.as_deref(), Some("acme said no"));
        assert!(state.retry_after_unix() > now_unix());

        state.record_success();
        assert_eq!(state.attempts, 0);
        assert!(state.last_error.is_none());
        // With no failures there is no gate.
        assert!(state.retry_after_unix() <= now_unix() + 1);
    }

    #[test]
    fn state_round_trips_through_json() {
        let state = RenewalState {
            attempts: 2,
            last_attempt_unix: 1_700_000_000,
            last_error: Some("boom".into()),
            installed_thumbprint: Some("ABCD".into()),
            installed_unix: 1_700_000_100,
        };
        let json = serde_json::to_vec(&state).unwrap();
        let back: RenewalState = serde_json::from_slice(&json).unwrap();
        assert_eq!(back.attempts, 2);
        assert_eq!(back.installed_thumbprint.as_deref(), Some("ABCD"));
        assert_eq!(back.last_error.as_deref(), Some("boom"));
    }
}
