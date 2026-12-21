//! `pause` / `unpause` / `reenroll` and the shared local state they touch.
//!
//! The official client exposes `InitiatePause` / `InitiateUnpause` /
//! `ApiInitiateReEnrollment`, all keyed by **proxy config**, not by a single
//! global switch. The semantics that matter for us:
//!
//! * a pause is time-boxed (`max_pause_duration_s`) and auto-expires, so an
//!   operator who forgets to unpause cannot brick the machine;
//! * some tenants set `pausable: false` — a user-initiated pause must then be
//!   refused rather than silently applied;
//! * a pause requested by a higher-priority mechanism (MDM, policy) cannot be
//!   overridden by a user pause.
//!
//! The data plane consults the same `PauseBook` on every flow, so the state is
//! enforced even while this command is not running.

use anyhow::{bail, Context, Result};
use open_cisco_zta::config::ConfigManager;
use open_cisco_zta::dataplane::steering::{HeadendSelector, PauseBook};

/// Resolves the proxy config the command applies to. With multiple configs and
/// no explicit `--config`, the command refuses instead of guessing: pausing the
/// wrong headend looks like "ZTNA is broken" to the user.
fn resolve_config_id(
    selector: &HeadendSelector,
    explicit: Option<&str>,
) -> Result<String> {
    if let Some(id) = explicit {
        if !selector.config_ids().iter().any(|c| c == id) {
            bail!(
                "unknown proxy config '{}'; known: {:?}",
                id,
                selector.config_ids()
            );
        }
        return Ok(id.to_string());
    }
    let ids = selector.config_ids();
    match ids.len() {
        0 => bail!(
            "the cached policy has no proxy_configs; nothing to pause. Run `open-cisco-zta sync` first"
        ),
        1 => Ok(ids[0].clone()),
        _ => bail!(
            "{} proxy configs are configured ({:?}); pass --config <id>",
            ids.len(),
            ids
        ),
    }
}

fn selector_for(mgr: &ConfigManager) -> Result<HeadendSelector> {
    let cfg = mgr
        .load_ztna_config()
        .context("no cached ztna_config.json; run `open-cisco-zta sync` first")?;
    Ok(HeadendSelector::from_config(
        &cfg,
        "unused.fallback.invalid".to_string(),
        443,
    ))
}

pub(crate) async fn cmd_pause(
    mgr: &ConfigManager,
    config: Option<String>,
    duration_secs: Option<u64>,
    reason: Option<String>,
) -> Result<()> {
    let selector = selector_for(mgr)?;
    let config_id = resolve_config_id(&selector, config.as_deref())?;
    let (pausable, config_max) = selector.config_meta(&config_id);

    if !pausable {
        bail!(
            "proxy config '{}' is not pausable (policy sets pausable=false)",
            config_id
        );
    }

    let requested = duration_secs.unwrap_or(config_max);
    let effective = requested.min(config_max).max(1);
    if requested > config_max {
        tracing::warn!(
            "requested {}s exceeds the {}s cap for '{}'; clamping",
            requested,
            config_max,
            config_id
        );
    }

    let book = PauseBook::load(mgr.base_dir());
    let entry = book
        .pause(
            &config_id,
            reason.as_deref().unwrap_or("paused by user"),
            "user",
            effective,
        )
        .await?;

    println!("Paused proxy config '{}' for {}s", config_id, effective);
    println!("  reason    : {}", entry.reason);
    println!("  source    : {}", entry.source);
    println!("  expires at: {}", entry.expires_at_unix);
    println!("  (max allowed is {}s{})", config_max,
        if pausable { "" } else { ", pausable=false" });
    Ok(())
}

pub(crate) async fn cmd_unpause(mgr: &ConfigManager, config: Option<String>) -> Result<()> {
    let selector = selector_for(mgr)?;
    let config_id = resolve_config_id(&selector, config.as_deref())?;
    let book = PauseBook::load(mgr.base_dir());
    // A user cannot clear a pause another mechanism owns (captive portal, MDM,
    // policy): only that source may lift it, or it would lift itself anyway.
    if book.unpause_as(&config_id, "user").await? {
        println!("Resumed proxy config '{}'", config_id);
    } else {
        println!("Proxy config '{}' was not paused", config_id);
    }
    Ok(())
}

pub(crate) async fn cmd_pause_list(mgr: &ConfigManager) -> Result<()> {
    let book = PauseBook::load(mgr.base_dir());
    let entries = book.list().await;
    if entries.is_empty() {
        println!("No proxy config is paused.");
        return Ok(());
    }
    println!("{:<28} {:<8} {:<20} reason", "config", "source", "expires_at");
    for e in entries {
        println!(
            "{:<28} {:<8} {:<20} {}",
            e.config_id, e.source, e.expires_at_unix, e.reason
        );
    }
    Ok(())
}

/// `reenroll` reuses the existing enrollment bootstrap (`enroll`) but first
/// clears the local identity so a stale certificate cannot be presented.
///
/// `--dry-run` only reports what would be removed; deletion is never implicit.
pub(crate) async fn cmd_reenroll(
    mgr: &ConfigManager,
    token: Option<String>,
    os_profile: open_cisco_zta::plugins::OsProfile,
    allow_root: bool,
    dry_run: bool,
) -> Result<()> {
    let enrollment = mgr.load_enrollment().ok();
    let keeps_store_identity =
        enrollment.as_ref().and_then(|e| e.cert_source.clone()).as_deref() == Some("windows-store");

    let targets = [
        mgr.base_dir().join("client_cert.pem"),
        mgr.base_dir().join("client_key.pem"),
        mgr.base_dir().join("client_cert_renewed.pem"),
        mgr.base_dir().join("client_key_renewed.pem"),
        mgr.base_dir().join("acme_account.json"),
    ];

    if dry_run {
        println!("=== re-enroll (dry run) ===");
        println!(
            "Identity source: {}",
            enrollment
                .as_ref()
                .and_then(|e| e.cert_source.clone())
                .unwrap_or_else(|| "pem".to_string())
        );
        for t in &targets {
            if t.exists() {
                println!("  would remove {:?}", t);
            }
        }
        println!(
            "{}",
            if keeps_store_identity {
                "Note: the certificate-store identity is owned by the official client and is NOT touched."
            } else {
                "enrollment.json is kept so the SSO/DR tokens can be reused."
            }
        );
        return Ok(());
    }

    if keeps_store_identity {
        tracing::warn!(
            "reenroll: current identity comes from the Windows certificate store; \
             only local PEM candidates will be removed"
        );
    }
    let mut removed = 0usize;
    for t in &targets {
        if t.exists() {
            std::fs::remove_file(t).with_context(|| format!("failed to remove {:?}", t))?;
            removed += 1;
        }
    }
    println!("Removed {} local identity file(s).", removed);

    // Pause state belongs to the previous enrollment; drop it so a fresh
    // registration is not born paused.
    let book = PauseBook::load(mgr.base_dir());
    for id in book.list().await {
        let _ = book.unpause(&id.config_id).await;
    }

    // The identity files were just deleted, so there is nothing to reuse and the
    // user asked for a fresh enrollment: force a new client_generated_id rather
    // than depending on what happens to survive on disk.
    super::enrollment::cmd_enroll(mgr, token, None, os_profile, allow_root, true, true).await
}
