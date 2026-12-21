use anyhow::{Context, Result};
use open_cisco_zta::config::ConfigManager;
use open_cisco_zta::control::{ConfigSync, SyncResult};
use open_cisco_zta::dataplane::mux::Http2MuxTransport;
use open_cisco_zta::dataplane::router::RouteMatcher;
use open_cisco_zta::dataplane::socks5::Socks5Server;
use open_cisco_zta::net::{DnsServer, FakeIpPool};
use open_cisco_zta::plugins::OsProfile;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

async fn wait_for_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())
            .context("Failed to register SIGTERM handler")?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res.context("Failed waiting for Ctrl+C")?;
            }
            _ = sigterm.recv() => {
                tracing::info!("Received SIGTERM, initiating graceful shutdown...");
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.context("Failed waiting for Ctrl+C")
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn cmd_run(
    mgr: &ConfigManager,
    proxy_only: bool,
    socks_addr: SocketAddr,
    dns_addr: SocketAddr,
    upstream_dns: SocketAddr,
    tun_name: String,
    tun_ip: Ipv4Addr,
    tun_ipv6: std::net::Ipv6Addr,
    no_ipv6: bool,
    os_profile: Option<OsProfile>,
    force: bool,
) -> Result<()> {
    // Socket-only mode binds loopback proxy/DNS sockets and never creates a
    // TUN interface or edits system routes, so it must work without sudo.
    open_cisco_zta::control::check_run_privileges(true)?;

    // Name the directory actually in use, not the Unix default. With
    // `--config-dir` the literal sent the user to a path they had just
    // overridden, and on Windows `~/.config/...` does not exist at all
    // (the default there is `%APPDATA%\open-cisco-zta`).
    let enrollment = mgr.load_enrollment().with_context(|| {
        format!(
            "Could not load enrollment. Please check {}",
            mgr.base_dir().join("enrollment.json").display()
        )
    })?;

    // `cert_source = "remote"` delegates TLS CertificateVerify signatures to
    // the host that owns the TPM-bound key. Initialization is best-effort:
    // a failure surfaces on the first handshake with a clear error.
    if let Err(e) = open_cisco_zta::crypto::remote_sign::init(&enrollment, mgr.base_dir()) {
        tracing::warn!("Remote signing identity initialization failed: {e:#}");
    }
    let remote_identity = enrollment.cert_source.as_deref() == Some("remote");

    // When reusing the official client's Windows certificate-store (TPM)
    // identity, the official Cisco agent must remain running: it owns the
    // certificate and the Duo posture that keeps it valid. The same applies
    // when the key is used remotely over SSH (`cert_source = "remote"`).
    let store_identity = matches!(
        enrollment.cert_source.as_deref(),
        Some("windows-store") | Some("remote")
    );
    // The old conflict gate exists for TUN/kernel-filter takeover. A local
    // SOCKS/HTTP socket proxy can coexist with the official daemons, and the
    // `cert_source = windows-store` path intentionally relies on their TPM
    // identity. Only log the identity mode here; never block socket mode.
    let _ = force;
    if store_identity {
        if remote_identity {
            tracing::info!(
                "Using the remote host's TPM identity over SSH; the key owner is expected to stay active"
            );
        } else {
            tracing::info!(
                "Using official client's Windows certificate-store identity; \
                 official Cisco agent is expected to stay active"
            );
        }
    }

    let profile = os_profile.unwrap_or_else(|| {
        enrollment
            .os_profile
            .as_deref()
            .and_then(|p| p.parse::<OsProfile>().ok())
            .unwrap_or_default()
    });
    tracing::info!("Using active OS profile / posture: {:?}", profile);

    let ztna_config = match mgr.load_ztna_config() {
        Ok(cfg) => cfg,
        Err(load_err) => {
            tracing::info!(
                "Cached ztna_config.json not found ({:?}); performing initial ConfigSync...",
                load_err
            );
            let syncer = ConfigSync::with_os_profile(
                ConfigManager::with_dir(mgr.base_dir()),
                Some(profile),
            );
            if let Err(sync_err) = syncer.sync_once().await {
                tracing::warn!("Initial ConfigSync attempt failed: {:?}", sync_err);
            }
            mgr.load_ztna_config().with_context(|| {
                format!(
                    "Could not load ztna_config. Please check {}",
                    mgr.base_dir().join("ztna_config.json").display()
                )
            })?
        }
    };

    let router = Arc::new(RouteMatcher::from_resource_configs(&ztna_config.resource_configs));
    let fake_pool = FakeIpPool::new();

    // DoH endpoint for non-corporate names. Corporate names are answered
    // locally with fake IPs and never leave the device.
    let doh_url = ztna_config
        .global_settings
        .as_ref()
        .and_then(|g| g.doh_url.clone())
        .filter(|u| !u.trim().is_empty());
    if let Some(ref url) = doh_url {
        tracing::info!("Upstream DNS over HTTPS: {}", url);
    }


    if let Some(latest) = open_cisco_zta::control::get_cached_update(mgr.base_dir()) {
        tracing::warn!(
            "A newer release of open-cisco-zta is available: v{} -> v{}. Visit https://github.com/{}/releases/latest",
            env!("CARGO_PKG_VERSION"),
            latest,
            open_cisco_zta::control::update_check::GITHUB_REPO
        );
    }

    // Spawn background SSO token watcher: any AUTHCODE_SSO_JWT cookie pasted
    // into proxy_auth_token_inbox.txt is exchanged (mTLS) and stored
    // automatically, so re-authentication after a 407 needs no manual command.
    super::auth::spawn_auth_watch(mgr);

    // Zero-touch re-auth is spawned further down, once the mux exists: the
    // supervisor verifies each refresh with a real CONNECT, so it cannot be
    // started before the thing it probes.

    // Spawn certificate expiry monitor: warns inside the renewal window and
    // (opt-in via ZTA_AUTO_RENEW=1) generates a renewal candidate. It never
    // replaces the live windows-store identity silently.
    open_cisco_zta::control::renewal::spawn_renewal_watch(mgr.base_dir().to_path_buf());

    // Flow log: one JSON line per flow with process attribution. Writes go
    // through a bounded channel and never block the data plane.
    open_cisco_zta::dataplane::flowlog::init(mgr.base_dir());

    // Spawn periodic 24-hour update checker task for long-running daemon
    let update_base_dir = mgr.base_dir().to_path_buf();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(24 * 3600)).await;
            if let Some(latest) = open_cisco_zta::control::check_now(&update_base_dir).await {
                tracing::warn!(
                    "A new release of open-cisco-zta is available: v{} -> v{}. Visit https://github.com/{}/releases/latest",
                    env!("CARGO_PKG_VERSION"),
                    latest,
                    open_cisco_zta::control::update_check::GITHUB_REPO
                );
            }
        }
    });

    let _ = (proxy_only, tun_name, tun_ip, tun_ipv6, no_ipv6);

    // Spawn periodic ConfigSync background task
    let mut current_interval_mins = enrollment
        .config_sync_interval
        .as_deref()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(10)
        .max(1);
    let sync_base_dir = mgr.base_dir().to_path_buf();
    let sync_router = Arc::clone(&router);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(
            current_interval_mins * 60,
        ));
        interval.tick().await; // first tick is immediate
        loop {
            interval.tick().await;
            let syncer = ConfigSync::with_os_profile(
                ConfigManager::with_dir(&sync_base_dir),
                Some(profile),
            );
            match syncer.sync_once().await {
                Ok(SyncResult::Updated {
                    etag,
                    interval: new_interval,
                    new_config,
                }) => {
                    tracing::info!(
                        "Periodic ConfigSync updated policy ({} resource configs, ETag: {})",
                        new_config.resource_configs.len(),
                        etag
                    );
                    sync_router.update_from_resource_configs(&new_config.resource_configs);
                    if let Some(new_mins) = new_interval {
                        let clamped_mins = (new_mins as u64).max(1);
                        if clamped_mins != current_interval_mins {
                            tracing::info!(
                                "Updating periodic ConfigSync interval from {} min to {} min",
                                current_interval_mins,
                                clamped_mins
                            );
                            current_interval_mins = clamped_mins;
                            interval = tokio::time::interval(std::time::Duration::from_secs(
                                current_interval_mins * 60,
                            ));
                            interval.tick().await;
                        }
                    }
                }
                Ok(SyncResult::NotModified {
                    etag,
                    interval: new_interval,
                }) => {
                    tracing::debug!("Periodic ConfigSync: 304 Not Modified (ETag: {})", etag);
                    if let Some(new_mins) = new_interval {
                        let clamped_mins = (new_mins as u64).max(1);
                        if clamped_mins != current_interval_mins {
                            current_interval_mins = clamped_mins;
                            interval = tokio::time::interval(std::time::Duration::from_secs(
                                current_interval_mins * 60,
                            ));
                            interval.tick().await;
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!("Periodic ConfigSync failed: {:?}", e);
                }
            }
        }
    });

    let proxy_host = url::Url::parse(&enrollment.config_sync_url)
        .ok()
        .and_then(|u| u.host_str().map(|s| s.to_string()))
        .unwrap_or_else(|| format!("proxy-{}.zpc.sse.cisco.com", enrollment.org_id));
    let proxy_port = 443;

    let cert_path = Some(mgr.cert_path());
    let key_path = Some(mgr.key_path());

    // One mux (and therefore one mTLS connection pool + posture-cookie bucket)
    // per headend. `proxy_configs`/`proxy_servers` from the policy decide which
    // one a given resource uses; the config_sync_url host stays the fallback so
    // single-headend tenants behave exactly as before.
    let selector = open_cisco_zta::dataplane::steering::HeadendSelector::from_config(
        &ztna_config,
        proxy_host,
        proxy_port,
    );
    let pause_book = open_cisco_zta::dataplane::steering::PauseBook::load(mgr.base_dir());


    // certMatchPolicy + trusted_cert_pins. Both are additive to WebPKI
    // validation: a valid chain for the *wrong* tenant is still rejected by the
    // DN rules, and a compromised cert with the right CN is caught by the pin.
    let server_policy =
        open_cisco_zta::crypto::server_policy::ServerCertPolicy::from_ztna_config(&ztna_config);
    if !server_policy.is_empty() {
        tracing::info!(
            "Server certificate policy: {} DN rule(s), {} pin(s) from ztnaConfig",
            server_policy.dn_rules.len(),
            server_policy.spki_pins.len()
        );
    }
    let cert_path_for_mux = cert_path.clone();
    let key_path_for_mux = key_path.clone();
    let policy_for_mux = server_policy.clone();
    let mux = Arc::new(open_cisco_zta::dataplane::steering::MuxSet::new_with_policy(
        selector,
        pause_book,
        mgr.base_dir().to_path_buf(),
        policy_for_mux,
        move |endpoint| {
            Http2MuxTransport::new(
                endpoint.host.clone(),
                endpoint.port,
                cert_path_for_mux.clone(),
                key_path_for_mux.clone(),
                store_identity,
                Some(Arc::new(open_cisco_zta::plugins::DefaultAcidexProvider::with_profile(profile))),
            )
        },
    ));

    // Periodic posture-cookie keepalive: refreshes the server-side device-online
    // session even when no user traffic flows (independent of the official agent).
    open_cisco_zta::dataplane::keepalive::spawn(Arc::clone(&mux), router.keepalive_authorities());

    // Zero-touch re-auth: on a 407, hand `reauth` to the interactive user
    // session (the service itself runs in session 0 with no desktop). Each
    // refresh is then verified with one CONNECT through this mux, using the
    // same authority the keepalive uses, so an exchange that returns 200 but
    // produces a token the proxy rejects is counted as a failure instead of a
    // success. See `control::auto_reauth` for why that distinction matters.
    let probe_authority = std::env::var("ZTA_AUTO_REAUTH_PROBE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .or_else(|| router.keepalive_authority());
    open_cisco_zta::control::auto_reauth::spawn(
        mgr.base_dir().to_path_buf(),
        probe_authority.map(|a| (Arc::clone(&mux), a)),
    );
    // Self-reported Duo SSE posture keepalive: builds and posts a fresh health
    // payload from locally collected host facts every ~5 min (the server's
    // replay window), signed by the device key the enrollment registered.
    // Keeps device posture alive with neither Duo Desktop nor the official
    // Cisco agent running. See docs/posture-keepalive.md.
    //
    // With `cert_source = "remote"`, the device record belongs to the host
    // that owns the key; that host keeps posture fresh. Reporting local facts
    // for its device id would contradict the remote record.
    if remote_identity {
        tracing::info!(
            "Remote signing identity: posture is owned by the key's host; skipping local posture reports"
        );
    } else {
        open_cisco_zta::dataplane::posture_report::spawn(
            mgr.base_dir().to_path_buf(),
            posture_attestation(&enrollment),
        );
    }

    // Captive-portal watchdog. On a hotel/airport network the portal intercepts
    // everything, so keeping the TUN takeover active makes the login page
    // unreachable (it resolves to a fake IP). The official agent
    // ("captive portal detected, will disable interception") suspends the
    // dataplane until the portal is cleared; we express that as a
    // `captive-portal`-sourced pause on every proxy config, which `MuxSet`
    // already honours per flow, and re-probe so it lifts automatically.
    let captive_probe_url = ztna_config
        .global_settings
        .as_ref()
        .and_then(|g| g.captive_probe_url.clone());
    spawn_captive_portal_watch(Arc::clone(&mux), captive_probe_url);

    // Start the local socket proxy (SOCKS5h + HTTP CONNECT).
    let socks_server = Socks5Server::new(socks_addr, Arc::clone(&router), Arc::clone(&mux))
        .with_fake_pool(fake_pool.clone());
    tokio::spawn(async move {
        if let Err(e) = socks_server.run().await {
            tracing::error!("SOCKS5/HTTP proxy terminated with error: {:?}", e);
        }
    });

    // A pure socket client: no TUN, no system routes, no admin privileges.
    // DNS runs on the configured loopback address.
    let dns_server = DnsServer::new(dns_addr, upstream_dns, Arc::clone(&router), fake_pool.clone())
        .with_doh(doh_url.clone());
    tokio::spawn(async move {
        if let Err(e) = dns_server.run().await {
            tracing::error!("DNS server error: {:?}", e);
        }
    });

    // Network changes / sleep resume invalidate the cached HTTP/2 connection.
    // Without TUN there are no routes to rebuild; drop only the mux connection
    // and refresh session keepalive/posture.
    let watch_runtime = tokio::runtime::Handle::current();
    let watch_mux = Arc::clone(&mux);
    let _net_watch = match open_cisco_zta::net::netwatch::spawn(move |event| {
        let runtime = watch_runtime.clone();
        let mux = Arc::clone(&watch_mux);
        runtime.spawn(async move {
            let reason = match event {
                open_cisco_zta::net::netwatch::NetEvent::Resumed => "system resumed from sleep",
                open_cisco_zta::net::netwatch::NetEvent::InterfaceChanged => "network interface changed",
            };
            tracing::warn!("{}: resetting proxy connections", reason);
            mux.reset_connections(reason).await;
            open_cisco_zta::dataplane::keepalive::trigger();
            open_cisco_zta::dataplane::posture_report::trigger();
        });
    }) {
        Ok(guard) => Some(guard),
        Err(e) => {
            tracing::warn!("Network-change recovery disabled: {:#}", e);
            None
        }
    };

    tracing::info!(
        "Running socket-only mode: proxies on {}, DNS on {}",
        socks_addr,
        dns_addr
    );
    println!("ZTNA socket proxy running");
    println!("  - SOCKS5h : socks5h://{}", socks_addr);
    println!("  - HTTP    : http://{} (CONNECT)", socks_addr);
    println!("  - DNS     : udp/tcp://{}", dns_addr);
    println!("Press Ctrl+C to stop.");
    wait_for_shutdown_signal().await?;
    println!("Done.");

    Ok(())
}

/// Re-probes the Windows connectivity endpoint and pauses/resumes every proxy
/// config accordingly.
///
/// Runs independently of `Run`'s signal handling so a portal appearing mid-session
/// is noticed even when no config sync happens.
fn spawn_captive_portal_watch(
    mux: Arc<open_cisco_zta::dataplane::steering::MuxSet>,
    probe_url: Option<String>,
) {
    tokio::spawn(async move {
        use open_cisco_zta::dataplane::captive_portal::{self, PortalState};

        let config_ids = mux.selector().config_ids();
        let mut paused: Vec<String> = Vec::new();
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        interval.tick().await; // first tick is immediate

        loop {
            interval.tick().await;
            let state = captive_portal::default_probes(probe_url.as_deref()).await;

            match state {
                PortalState::Active {
                    ref probe_url,
                    ref detail,
                } => {
                    if paused.is_empty() {
                        tracing::warn!(
                            "Captive portal detected via {} ({}); suspending ZTNA interception until it clears",
                            probe_url,
                            detail
                        );
                    }
                    paused.clear();
                    for id in &config_ids {
                        // A generous window: we re-probe every 30 s and refresh
                        // the pause, so the exact expiry only matters if this
                        // task dies while a portal is still up.
                        match mux
                            .pause_book()
                            .pause(id, "captive portal detected", state.as_source(), 600)
                            .await
                        {
                            Ok(_) => paused.push(id.clone()),
                            Err(e) => tracing::debug!("portal pause for {} skipped: {}", id, e),
                        }
                    }
                }
                PortalState::Inactive => {
                    if !paused.is_empty() {
                        tracing::info!("Captive portal cleared; resuming ZTNA interception");
                        for id in paused.drain(..) {
                            let _ = mux.pause_book().unpause(&id).await;
                        }
                        mux.reset_connections("captive portal cleared").await;
                    }
                }
                PortalState::Unknown { detail } => {
                    // No connectivity at all: leave the current state alone.
                    tracing::debug!("captive portal probe inconclusive: {}", detail);
                }
            }
        }
    });
}

/// Builds the posture identity from the enrollment record.
///
/// The report must be attributed to the same device the signing key belongs
/// to, so the ids come straight from `enrollment.json` rather than being
/// re-derived. Numeric ids that fail to parse fall back to 0, which the
/// endpoint treats as "unattributed" instead of failing the whole report.
fn posture_attestation(
    enrollment: &open_cisco_zta::config::schema::EnrollmentState,
) -> open_cisco_zta::dataplane::posture_report::Attestation {
    open_cisco_zta::dataplane::posture_report::Attestation {
        identity: open_cisco_zta::dataplane::posture_payload::ReportingIdentity {
            org_id: enrollment.org_id.parse().unwrap_or(0),
            user_id: enrollment.user_id.parse().unwrap_or(0),
            duo_device_id: enrollment.duo_device_id.clone().unwrap_or_default(),
            ztna_device_id: enrollment.ztna_device_id.clone(),
        },
        ztna_device_key_id: enrollment.ztna_device_id.clone(),
    }
}
