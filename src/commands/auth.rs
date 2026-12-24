use anyhow::{bail, Context, Result};
use open_cisco_zta::config::ConfigManager;
use open_cisco_zta::dataplane::proxy_auth;
use std::path::PathBuf;

/// Resolve a pasted SSO callback cookie (or a plain session token) into the
/// final session token and persist it to `proxy_auth_token`.
///
/// The callback cookie is an alg=none JWT whose payload carries
/// `authorization_code`; that code must be exchanged at the challenge's
/// tokenurl using the TPM device certificate (mTLS). A plain session token
/// (already a 3-segment JWT without `authorization_code`) is stored as-is.
async fn exchange_cookie_and_store(mgr: &ConfigManager, raw: &str) -> Result<String> {
    let token = raw.trim().trim_matches('"').trim().to_string();
    let dir = mgr.base_dir().to_path_buf();

    let effective = if let Some(payload) = proxy_auth::decode_jwt_payload(&token) {
        if let Some(code) = payload.get("authorization_code").and_then(|v| v.as_str()) {
            let (host, path, callback) = proxy_auth::stored_token_endpoint();
            tracing::info!(
                "Detected authorization_code cookie; exchanging at https://{host}{path} (mTLS device identity)..."
            );
            if let Ok(enrollment) = mgr.load_enrollment() {
                let _ = open_cisco_zta::crypto::remote_sign::init(&enrollment, mgr.base_dir());
            }
            let enrollment_id = mgr
                .load_enrollment()
                .map(|e| e.ztna_device_id)
                .unwrap_or_default();
            let grant = proxy_auth::exchange_auth_code(
                code,
                &host,
                &path,
                &callback,
                if enrollment_id.is_empty() {
                    "00000000-0000-0000-0000-000000000000"
                } else {
                    &enrollment_id
                },
            )
            .await?;
            tracing::info!(
                "[+] Exchange succeeded, session token ({} chars, expires_in={}s, scope={})",
                grant.access_token.len(),
                grant.expires_in,
                if grant.scope.is_empty() { "<none>" } else { &grant.scope }
            );
            // Seed the cache the official client fills at `SaveTokenResponse_a`.
            // Without this the cache is never populated and every 407 still
            // costs a browser leg.
            //
            // The exchange does not say which CONNECT this token was for, so
            // there is no resource to key on. Rather than invent one, the entry
            // goes under the wildcard resource (`scope|*`): a request that knows
            // its authority looks up its own exact key first and only falls back
            // to the wildcard, while a request that does not know can still use
            // the token. Writing it under some arbitrary authority would hand
            // host A's credential to host B.
            let scope = if grant.scope.is_empty() {
                // Every challenge on this deployment carries the same scope;
                // `scope_from_challenge` is the authority on it, but the raw
                // token file is all we have here.
                "sse-zta-sso-reauth"
            } else {
                &grant.scope
            };
            open_cisco_zta::dataplane::token_cache::put(
                &dir,
                scope,
                "",
                &grant.access_token,
                grant.expires_in,
            );
            grant.access_token
        } else {
            token
        }
    } else {
        token
    };

    let segments = effective.split('.').count();
    if segments < 2 {
        anyhow::bail!(
            "Token does not look like a JWT ({} chars, {} segments)",
            effective.len(),
            segments
        );
    }
    let path = dir.join(proxy_auth::TOKEN_FILE);
    open_cisco_zta::config::write_private(&path, format!("{}\n", effective).as_bytes())?;
    // Immediately make the running client pick it up.
    proxy_auth::reload_from_disk();
    Ok(effective)
}

/// Background task: poll an "inbox" file for pasted AUTHCODE_SSO_JWT cookies.
/// When a fresh cookie appears, exchange it (mTLS) and store the session token,
/// then archive the inbox file so it is not processed twice. This removes the
/// need to manually run `auth` on every 407.
pub(crate) fn spawn_auth_watch(mgr: &ConfigManager) {
    let dir = mgr.base_dir().to_path_buf();
    let inbox = dir.join("proxy_auth_token_inbox.txt");
    let token_path = dir.join(proxy_auth::TOKEN_FILE);
    let last_sig = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let last_token_mtime = std::sync::Arc::new(std::sync::Mutex::new(
        std::fs::metadata(&token_path).and_then(|m| m.modified()).ok(),
    ));
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3));
        loop {
            interval.tick().await;
            // `reauth` is a separate process: it writes the new token and the
            // token cache, but this process still holds the old entries in
            // memory. Watching the token file's mtime is enough to notice and
            // pull the new cache in, so a successful re-auth takes effect
            // without restarting the proxy.
            if let Ok(mtime) = std::fs::metadata(&token_path).and_then(|m| m.modified()) {
                let changed = {
                    let mut guard = last_token_mtime.lock().unwrap();
                    let changed = guard.as_ref() != Some(&mtime);
                    if changed {
                        *guard = Some(mtime);
                    }
                    changed
                };
                if changed {
                    open_cisco_zta::dataplane::token_cache::reload_from_disk(&dir);
                    proxy_auth::reload_from_disk();
                    tracing::info!("auth-watch: {} changed on disk; token cache reloaded", proxy_auth::TOKEN_FILE);
                }
            }
            let Ok(raw) = std::fs::read_to_string(&inbox) else { continue };
            let content = raw.trim();
            if content.is_empty() {
                continue;
            }
            let sig = {
                use std::hash::{Hash, Hasher};
                let mut h = std::collections::hash_map::DefaultHasher::new();
                content.hash(&mut h);
                format!("{:016x}:{}", h.finish(), content.len())
            };
            if *last_sig.lock().unwrap() == sig {
                continue;
            }
            tracing::info!("auth-watch: new SSO cookie in inbox ({} chars), exchanging...", content.len());
            let mgr = ConfigManager::with_dir(dir.clone());
            match exchange_cookie_and_store(&mgr, content).await {
                Ok(token) => {
                    tracing::info!(
                        "auth-watch: token refreshed ({} chars), proxy SSO will use it on next request",
                        token.len()
                    );
                    let stamp = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let archived = dir.join(format!("proxy_auth_token_inbox.txt.done-{stamp}"));
                    let _ = std::fs::rename(&inbox, &archived);
                    // The archived file still holds the raw SSO cookie.
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(
                            &archived,
                            std::fs::Permissions::from_mode(0o600),
                        );
                    }
                    *last_sig.lock().unwrap() = String::new();
                }
                Err(e) => {
                    tracing::warn!("auth-watch: exchange failed, will retry: {:#}", e);
                    *last_sig.lock().unwrap() = sig;
                }
            }
        }
    });
}

pub(crate) async fn cmd_auth(mgr: &ConfigManager, token_file: Option<PathBuf>) -> Result<()> {
    use std::io::{self, Write as _};

    let dir = mgr.base_dir().to_path_buf();
    let reauth_path = dir.join(proxy_auth::REAUTH_URL_FILE);
    if let Ok(url) = std::fs::read_to_string(&reauth_path) {
        println!("SSO re-authentication URL:");
        println!("  {}", url.trim());
        println!("Open it, finish the corporate login, then copy the AUTHCODE_SSO_JWT cookie.\n");
    } else {
        println!("No 407 challenge recorded yet; run `run --proxy-only` once to obtain one.\n");
    }

    let raw = if let Some(path) = token_file {
        std::fs::read_to_string(&path)
            .with_context(|| format!("Failed to read token file {}", path.display()))?
    } else {
        print!("Paste the 'AUTHCODE_SSO_JWT' token here: ");
        io::stdout().flush()?;
        let mut buf = String::new();
        io::stdin().read_line(&mut buf)?;
        buf
    };

    let effective = exchange_cookie_and_store(mgr, &raw).await?;
    println!(
        "[+] Stored proxy SSO token ({} chars) at {}",
        effective.len(),
        dir.join(proxy_auth::TOKEN_FILE).display()
    );
    println!("    The running client reloads it on the next request.");
    Ok(())
}

pub(crate) async fn cmd_reauth(
    mgr: &ConfigManager,
    timeout: u64,
    no_browser: bool,
    token_file: Option<PathBuf>,
) -> Result<()> {
    if let Some(path) = token_file {
        return cmd_auth(mgr, Some(path)).await;
    }
    if no_browser {
        return cmd_auth(mgr, None).await;
    }

    // The browser capture used to sit behind `#[cfg(target_os = "windows")]`
    // with a "Windows-only; falling back to manual paste" stub on every other
    // platform. The CDP client (`control::cdp`) and the browser discovery
    // (`control::browser::detect_browser`, which already knows the macOS app
    // bundles) are platform-agnostic, so it runs on every desktop OS.
    // `detect_browser` returns `None` when no Chromium-family browser is
    // installed, so a machine without one still reaches the manual paste path.
    {
        use open_cisco_zta::control::cdp;

        let dir = mgr.base_dir().to_path_buf();
        let url_path = dir.join(proxy_auth::REAUTH_URL_FILE);
        let url = match std::fs::read_to_string(&url_path) {
            Ok(u) if !u.trim().is_empty() => u.trim().to_string(),
            _ => anyhow::bail!(
                "No 407 challenge recorded yet at {}. Trigger one through the proxy, or run `reauth --no-browser`.",
                url_path.display()
            ),
        };

        println!("Opening a dedicated browser profile for Cisco SSO...");
        println!("Complete the login in that window; the cookie is captured automatically.");
        let mut session = match cdp::BrowserSession::launch(&url) {
            Ok(session) => session,
            Err(e) => bail!(
                "could not open a browser for automatic capture ({e:#}); \
                 no interactive stdin is available when reauth is launched by the service"
            ),
        };
        // The profile is persistent and `AUTHCODE_SSO_JWT` is a session
        // cookie, so the previous re-auth's code is still sitting there. Read
        // it first and never accept it: re-exchanging a spent code cannot mint
        // a fresh authentication session, it only re-issues a token bound to
        // the old one.
        let stale = session.current_cookie_value(cdp::DEFAULT_COOKIE).await;
        if stale.is_some() {
            tracing::info!(
                "re-auth: ignoring the {} left over from the previous login",
                cdp::DEFAULT_COOKIE
            );
        }
        let captured = session
            .wait_for_cookie(
                cdp::DEFAULT_COOKIE,
                stale.as_deref(),
                std::time::Duration::from_secs(timeout),
            )
            .await;
        let profile = session.profile.clone();
        session.shutdown().await;
        drop(session);

        match captured {
            Ok(Some(cookie)) => {
                let token = exchange_cookie_and_store(mgr, &cookie).await?;
                println!(
                    "[+] Re-authentication complete: stored {} chars at {}",
                    token.len(),
                    dir.join(proxy_auth::TOKEN_FILE).display()
                );
                return Ok(());
            }
            Ok(None) => bail!(
                "timed out after {timeout}s waiting for {}; \
                 no interactive stdin is available when reauth is launched by the service; \
                 browser profile kept at {}",
                cdp::DEFAULT_COOKIE,
                profile.display()
            ),
            Err(e) => bail!(
                "browser capture failed ({e:#}); \
                 no interactive stdin is available when reauth is launched by the service; \
                 browser profile kept at {}",
                profile.display()
            ),
        }
    }
}
